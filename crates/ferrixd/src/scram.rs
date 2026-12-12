//! SASL SCRAM-SHA-256 (RFC 5802), server side.
//!
//! Credentials are stored as the salt, iteration count, `StoredKey`, and
//! `ServerKey` derived from the password (the plaintext is never kept). The
//! server never sees the password during authentication — it verifies the
//! client's proof against `StoredKey` and returns a `ServerSignature`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

const LEN: usize = 32;
/// Iterations advertised for an unknown account (the default for new ones).
pub const DEFAULT_ITERATIONS: u32 = 4096;
type HmacSha256 = Hmac<Sha256>;

/// Stored SCRAM credentials for an account.
#[derive(Debug, Clone)]
pub struct ScramCreds {
    /// Per-account salt.
    pub salt: Vec<u8>,
    /// PBKDF2 iteration count.
    pub iterations: u32,
    /// `SHA256(HMAC(SaltedPassword, "Client Key"))`.
    pub stored_key: [u8; LEN],
    /// `HMAC(SaltedPassword, "Server Key")`.
    pub server_key: [u8; LEN],
}

impl ScramCreds {
    /// Encode the credentials as a single config-pasteable token:
    /// `<iterations>:<b64 salt>:<b64 stored_key>:<b64 server_key>`. Neither the
    /// password nor anything that yields it can be recovered from this.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.iterations,
            STANDARD.encode(&self.salt),
            STANDARD.encode(self.stored_key),
            STANDARD.encode(self.server_key),
        )
    }

    /// Parse the token produced by [`ScramCreds::encode`].
    #[must_use]
    pub fn decode(token: &str) -> Option<ScramCreds> {
        let mut parts = token.split(':');
        let iterations: u32 = parts.next()?.trim().parse().ok()?;
        let salt = STANDARD.decode(parts.next()?.trim()).ok()?;
        let stored_key: [u8; LEN] = STANDARD
            .decode(parts.next()?.trim())
            .ok()?
            .try_into()
            .ok()?;
        let server_key: [u8; LEN] = STANDARD
            .decode(parts.next()?.trim())
            .ok()?
            .try_into()
            .ok()?;
        if parts.next().is_some() || iterations == 0 || salt.is_empty() {
            return None;
        }
        Some(ScramCreds {
            salt,
            iterations,
            stored_key,
            server_key,
        })
    }
}

fn hmac(key: &[u8], msg: &[u8]) -> [u8; LEN] {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return [0; LEN];
    };
    mac.update(msg);
    let mut out = [0u8; LEN];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn sha256(data: &[u8]) -> [u8; LEN] {
    let mut out = [0u8; LEN];
    out.copy_from_slice(&Sha256::digest(data));
    out
}

/// A deterministic 16-byte salt derived from a seed (test fixtures only; real
/// credentials use a random salt — see [`crate::account::AccountStore`]).
#[must_use]
pub fn deterministic_salt(seed: &str) -> Vec<u8> {
    sha256(seed.as_bytes())[..16].to_vec()
}

/// A fresh, unpredictable server nonce (lowercase hex) for a SCRAM exchange.
///
/// RFC 5802 §5.1 requires the server nonce to be unguessable; it is gathered
/// from the OS CSPRNG. Returns `None` if entropy is unavailable, in which case
/// the caller must abort the exchange rather than fall back to anything
/// predictable.
#[must_use]
pub fn random_nonce() -> Option<String> {
    let mut bytes = [0u8; 18];
    getrandom::fill(&mut bytes).ok()?;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Some(out)
}

/// Derive SCRAM credentials from a plaintext password.
#[must_use]
pub fn derive(password: &str, salt: &[u8], iterations: u32) -> ScramCreds {
    let mut salted = [0u8; LEN];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut salted);
    let client_key = hmac(&salted, b"Client Key");
    ScramCreds {
        salt: salt.to_vec(),
        iterations,
        stored_key: sha256(&client_key),
        server_key: hmac(&salted, b"Server Key"),
    }
}

/// Split a client-first message into its GS2 header (with the trailing
/// comma, e.g. `n,,`) and the bare message. Only `n` and `y` are accepted:
/// no channel binding (`p=…`) is offered.
fn split_client_first(client_first: &str) -> Option<(&str, &str)> {
    let first = client_first.find(',')?;
    let second = client_first[first + 1..].find(',')? + first + 1;
    let flag = &client_first[..first];
    if flag != "n" && flag != "y" {
        return None;
    }
    let authzid = &client_first[first + 1..second];
    if !authzid.is_empty() && !authzid.starts_with("a=") {
        return None;
    }
    Some((&client_first[..=second], &client_first[second + 1..]))
}

/// Decode a SCRAM `saslname` (`=2C` → `,`, `=3D` → `=`, RFC 5802 §5.1).
fn decode_saslname(name: &str) -> Option<String> {
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(at) = rest.find('=') {
        out.push_str(&rest[..at]);
        match rest.get(at..at + 3)? {
            "=2C" => out.push(','),
            "=3D" => out.push('='),
            _ => return None,
        }
        rest = &rest[at + 3..];
    }
    out.push_str(rest);
    Some(out)
}

static FAKE_SECRET: std::sync::OnceLock<[u8; LEN]> = std::sync::OnceLock::new();

/// Derive the fake salts of unknown accounts from a long-lived server secret,
/// so they stay the same across restarts like the salts of real accounts.
/// The first seed wins: with persistence, the secret the store keeps seeds
/// them before the cloak key is offered, so the cloak key only counts
/// without persistence (and rotating it then does not change the salts).
/// Call at startup, before the first exchange; without any seed the secret
/// is random per process (and so are the fake salts: fine for a server that
/// keeps no accounts across restarts either).
pub fn seed_fake_salts(secret: &str) {
    seed_fake_salts_from(secret.as_bytes());
}

/// [`seed_fake_salts`] from raw secret bytes (the secret the persistence
/// store keeps, which comes first and so wins over the cloak key; or the
/// configured SCRAM credentials). The first seed wins.
pub fn seed_fake_salts_from(secret: &[u8]) {
    let _ = FAKE_SECRET.set(hmac(secret, b"ferrixd scram fake salt"));
}

/// The secret that derives stable fake salts for unknown accounts.
fn fake_secret() -> &'static [u8; LEN] {
    FAKE_SECRET.get_or_init(|| {
        let mut bytes = [0u8; LEN];
        // Without entropy the salts are merely predictable, never wrong.
        let _ = getrandom::fill(&mut bytes);
        bytes
    })
}

/// An in-progress server-side SCRAM exchange.
#[derive(Debug)]
pub struct Exchange {
    /// The canonical account name, once resolved.
    pub account: String,
    creds: ScramCreds,
    /// No such account: the exchange runs to the end and then fails, so the
    /// server-first message does not reveal which accounts exist.
    unknown: bool,
    /// The client asked to act as another account (a GS2 `a=` authzid that
    /// is not its own). Delegated authorization is not supported, so the
    /// exchange fails at [`Exchange::finish`].
    foreign_authzid: bool,
    gs2_header: String,
    client_first_bare: String,
    server_first: String,
    combined_nonce: String,
}

impl Exchange {
    /// Begin from the client-first message, producing the server-first message.
    /// `lookup` resolves a username to `(canonical account, creds)`. An
    /// unknown username gets a plausible server-first message too (fake salt,
    /// default iterations); its exchange always fails at [`Exchange::finish`].
    /// `None` only for a malformed message.
    #[must_use]
    pub fn start(
        client_first: &str,
        server_nonce: &str,
        lookup: impl FnOnce(&str) -> Option<(String, ScramCreds)>,
    ) -> Option<(Exchange, String)> {
        Self::start_folded(client_first, server_nonce, |name| name.to_owned(), lookup)
    }

    /// [`Exchange::start`] with the server's account case mapping: `fold`
    /// keys the fake salt of an unknown account (so spellings that would name
    /// the same account share one salt, as they do for a real account) and
    /// compares a GS2 authzid with the account.
    #[must_use]
    pub fn start_folded(
        client_first: &str,
        server_nonce: &str,
        fold: impl Fn(&str) -> String,
        lookup: impl FnOnce(&str) -> Option<(String, ScramCreds)>,
    ) -> Option<(Exchange, String)> {
        let (gs2_header, bare) = split_client_first(client_first)?;
        let authzid = gs2_header
            .trim_end_matches(',')
            .split_once(',')
            .and_then(|(_, a)| a.strip_prefix("a="));
        let authzid = match authzid {
            Some(a) => Some(decode_saslname(a)?),
            None => None,
        };
        let mut username = None;
        let mut client_nonce = None;
        for field in bare.split(',') {
            if let Some(u) = field.strip_prefix("n=") {
                username = Some(decode_saslname(u)?);
            } else if let Some(r) = field.strip_prefix("r=") {
                client_nonce = Some(r.to_owned());
            }
        }
        let (username, client_nonce) = (username?, client_nonce?);
        if client_nonce.is_empty() || client_nonce.contains(',') {
            return None;
        }
        let (account, creds, unknown) = match lookup(&username) {
            Some((account, creds)) => (account, creds, false),
            None => {
                let salt = hmac(fake_secret(), fold(&username).as_bytes())[..16].to_vec();
                let creds = ScramCreds {
                    salt,
                    iterations: DEFAULT_ITERATIONS,
                    stored_key: [0; LEN],
                    server_key: [0; LEN],
                };
                (username, creds, true)
            }
        };
        let foreign_authzid = authzid.is_some_and(|a: String| fold(&a) != fold(&account));
        let combined_nonce = format!("{client_nonce}{server_nonce}");
        let server_first = format!(
            "r={combined_nonce},s={},i={}",
            STANDARD.encode(&creds.salt),
            creds.iterations
        );
        Some((
            Exchange {
                account,
                creds,
                unknown,
                foreign_authzid,
                gs2_header: gs2_header.to_owned(),
                client_first_bare: bare.to_owned(),
                server_first: server_first.clone(),
                combined_nonce,
            },
            server_first,
        ))
    }

    /// Verify the client-final message; on success return the server-final
    /// (`v=…`) message, else `None`.
    #[must_use]
    pub fn finish(&self, client_final: &str) -> Option<String> {
        // The proof is the last attribute; everything before it is signed.
        // RFC 5802: `c=` first, `r=` second, extensions after them, `p=`
        // last (and only there).
        let (without_proof, proof_b64) = client_final.rsplit_once(",p=")?;
        if proof_b64.contains(',') {
            return None;
        }
        let mut fields = without_proof.split(',');
        let binding = fields.next()?.strip_prefix("c=")?;
        let nonce = fields.next()?.strip_prefix("r=")?;
        // Extensions are `name=value` with a one-letter name; none may
        // repeat a standard attribute.
        let extensions_ok = fields.all(|f| {
            let b = f.as_bytes();
            b.len() >= 2
                && b[0].is_ascii_alphabetic()
                && b[1] == b'='
                && !matches!(b[0], b'c' | b'r' | b'p')
        });
        if !extensions_ok {
            return None;
        }
        // `c=` must repeat the GS2 header (no channel-binding data follows it).
        if binding != STANDARD.encode(self.gs2_header.as_bytes()) {
            return None;
        }
        if nonce != self.combined_nonce {
            return None;
        }
        let proof = STANDARD.decode(proof_b64).ok()?;
        if proof.len() != LEN {
            return None;
        }
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, self.server_first, without_proof
        );
        let client_signature = hmac(&self.creds.stored_key, auth_message.as_bytes());
        let mut client_key = [0u8; LEN];
        for i in 0..LEN {
            client_key[i] = proof[i] ^ client_signature[i];
        }
        let matches: bool =
            subtle::ConstantTimeEq::ct_eq(&sha256(&client_key)[..], &self.creds.stored_key[..])
                .into();
        if !matches || self.unknown || self.foreign_authzid {
            return None;
        }
        let server_signature = hmac(&self.creds.server_key, auth_message.as_bytes());
        Some(format!("v={}", STANDARD.encode(server_signature)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    // A minimal SCRAM client, to drive the server through a full exchange.
    fn client_final(
        creds: &ScramCreds,
        cf_bare: &str,
        server_first: &str,
        password: &str,
    ) -> String {
        client_final_with(creds, "n,,", cf_bare, server_first, password)
    }

    fn client_final_with(
        creds: &ScramCreds,
        gs2: &str,
        cf_bare: &str,
        server_first: &str,
        password: &str,
    ) -> String {
        let combined = server_first
            .split(',')
            .find_map(|f| f.strip_prefix("r="))
            .unwrap();
        let mut salted = [0u8; LEN];
        pbkdf2::pbkdf2_hmac::<Sha256>(
            password.as_bytes(),
            &creds.salt,
            creds.iterations,
            &mut salted,
        );
        let client_key = hmac(&salted, b"Client Key");
        let stored = sha256(&client_key);
        let without_proof = format!("c={},r={combined}", STANDARD.encode(gs2));
        let auth = format!("{cf_bare},{server_first},{without_proof}");
        let sig = hmac(&stored, auth.as_bytes());
        let mut proof = [0u8; LEN];
        for i in 0..LEN {
            proof[i] = client_key[i] ^ sig[i];
        }
        format!("{without_proof},p={}", STANDARD.encode(proof))
    }

    #[test]
    fn full_exchange_succeeds() {
        let creds = derive("hunter2", &deterministic_salt("alice"), 4096);
        let cf = "n,,n=alice,r=clientnonce";
        let creds_clone = creds.clone();
        let (exchange, server_first) = Exchange::start(cf, "servernonce", |u| {
            (u == "alice").then(|| ("Alice".to_owned(), creds_clone.clone()))
        })
        .unwrap();
        let cfin = client_final(&creds, "n=alice,r=clientnonce", &server_first, "hunter2");
        assert!(exchange.finish(&cfin).is_some());
        assert_eq!(exchange.account, "Alice");
    }

    #[test]
    fn the_client_final_keeps_its_attribute_order() {
        let creds = derive("hunter2", &deterministic_salt("alice"), 4096);
        let cf = "n,,n=alice,r=clientnonce";
        let creds_clone = creds.clone();
        let (exchange, server_first) = Exchange::start(cf, "servernonce", |u| {
            (u == "alice").then(|| ("Alice".to_owned(), creds_clone.clone()))
        })
        .unwrap();
        let cfin = client_final(&creds, "n=alice,r=clientnonce", &server_first, "hunter2");
        let (without_proof, proof) = cfin.rsplit_once(",p=").unwrap();
        let (c, r) = without_proof.split_once(',').unwrap();
        // `r=` before `c=`, or a repeated `c=`, is malformed.
        assert!(exchange.finish(&format!("{r},{c},p={proof}")).is_none());
        assert!(
            exchange
                .finish(&format!("{without_proof},{c},p={proof}"))
                .is_none()
        );
        assert!(exchange.finish(&cfin).is_some());
    }

    #[test]
    fn other_gs2_headers_and_escaped_names_work() {
        let creds = derive("hunter2", &deterministic_salt("a,b"), 4096);
        for gs2 in ["y,,", "n,a=a=2Cb,"] {
            let cf = format!("{gs2}n=a=2Cb,r=cn");
            let creds_clone = creds.clone();
            let (exchange, server_first) = Exchange::start(&cf, "sn", |u| {
                (u == "a,b").then(|| ("a,b".to_owned(), creds_clone.clone()))
            })
            .unwrap();
            let cfin = client_final_with(&creds, gs2, "n=a=2Cb,r=cn", &server_first, "hunter2");
            assert!(exchange.finish(&cfin).is_some(), "{gs2}");
            // A `c=` that does not repeat the header is refused, even with a
            // proof correctly signed over it.
            let other = if gs2 == "y,," { "n,," } else { "y,," };
            let wrong = client_final_with(&creds, other, "n=a=2Cb,r=cn", &server_first, "hunter2");
            assert!(exchange.finish(&wrong).is_none(), "{gs2} vs {other}");
        }
        assert!(Exchange::start("p=tls-unique,,n=a,r=x", "sn", |_| None).is_none());
        assert!(Exchange::start("n,,n=a=41,r=x", "sn", |_| None).is_none());
    }

    #[test]
    fn unknown_accounts_look_like_known_ones() {
        let (exchange, first) = Exchange::start("n,,n=ghost,r=cn", "sn", |_| None).unwrap();
        let (_, again) = Exchange::start("n,,n=ghost,r=cn", "sn", |_| None).unwrap();
        assert_eq!(first, again, "a stable fake salt");
        assert!(first.contains(",i=4096"));
        let creds = derive("x", &deterministic_salt("ghost"), 4096);
        let cfin = client_final(&creds, "n=ghost,r=cn", &first, "x");
        assert!(exchange.finish(&cfin).is_none());
    }

    #[test]
    fn wrong_password_fails() {
        let creds = derive("hunter2", &deterministic_salt("alice"), 4096);
        let creds_clone = creds.clone();
        let (exchange, server_first) = Exchange::start("n,,n=alice,r=cn", "sn", |_| {
            Some(("Alice".to_owned(), creds_clone.clone()))
        })
        .unwrap();
        let cfin = client_final(&creds, "n=alice,r=cn", &server_first, "wrong");
        assert!(exchange.finish(&cfin).is_none());
    }

    #[test]
    fn another_accounts_authzid_is_refused() {
        let creds = derive("hunter2", &deterministic_salt("alice"), 4096);
        let fold = |s: &str| s.to_ascii_lowercase();
        for (gs2, ok) in [("n,a=Bob,", false), ("n,a=ALICE,", true), ("n,,", true)] {
            let cf = format!("{gs2}n=alice,r=cn");
            let creds_clone = creds.clone();
            let (exchange, server_first) = Exchange::start_folded(&cf, "sn", fold, |_| {
                Some(("Alice".to_owned(), creds_clone.clone()))
            })
            .unwrap();
            let cfin = client_final_with(&creds, gs2, "n=alice,r=cn", &server_first, "hunter2");
            assert_eq!(exchange.finish(&cfin).is_some(), ok, "{gs2}");
        }
    }

    #[test]
    fn unknown_spellings_of_one_name_share_a_salt() {
        let fold = |s: &str| s.to_ascii_lowercase();
        let (_, a) = Exchange::start_folded("n,,n=Ghost,r=cn", "sn", fold, |_| None).unwrap();
        let (_, b) = Exchange::start_folded("n,,n=gHOST,r=cn", "sn", fold, |_| None).unwrap();
        assert_eq!(a, b);
    }
}
