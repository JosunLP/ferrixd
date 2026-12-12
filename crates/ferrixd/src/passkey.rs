//! Passkeys: WebAuthn (FIDO2) registration and login.
//!
//! A logged-in user registers a passkey with `ACCOUNT PASSKEY …` (see
//! `command/accounts.rs`); afterwards the SASL mechanism `WEBAUTHN` logs in
//! with it — no password crosses the wire, and nothing the server stores can
//! be replayed elsewhere: the server keeps only the credential's *public*
//! key and checks a signature over a fresh, single-use challenge.
//!
//! What is verified (WebAuthn Level 3, §7.1/§7.2):
//!
//! - `clientDataJSON`: the ceremony `type`, the exact challenge, an allowed
//!   `origin`, and that it is not a cross-origin iframe;
//! - authenticator data: the RP ID hash, user presence (and user
//!   verification, by default required — a passkey is then two factors in
//!   one: the device and its PIN/biometric), and a sign counter that never
//!   goes backwards for authenticators that keep one;
//! - the signature, with ES256 (P-256), ES384 (P-384), EdDSA (Ed25519) or
//!   RS256 — all from `ring`.
//!
//! Attestation statements are not checked (the server asks for `none`):
//! ferrixd does not restrict *which* authenticator a user may use, it only
//! needs the credential's public key bound to this RP and challenge.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use parking_lot::RwLock;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Most passkeys one account may register.
pub const MAX_PASSKEYS: usize = 10;
/// Longest accepted credential id (WebAuthn caps it at 1023 bytes).
const MAX_CREDENTIAL_ID: usize = 1023;
/// The longest passkey label.
pub const MAX_NAME_LEN: usize = 64;
/// How long a challenge stays valid.
pub const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1000;

/// COSE algorithm identifiers ferrixd verifies.
pub const ES256: i64 = -7;
/// ECDSA P-384 with SHA-384.
pub const ES384: i64 = -35;
/// Ed25519.
pub const EDDSA: i64 = -8;
/// RSASSA-PKCS1-v1_5 with SHA-256.
pub const RS256: i64 = -257;

/// `[passkeys]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyConfig {
    /// Offer passkey registration and the `WEBAUTHN` SASL mechanism.
    #[serde(default)]
    pub enabled: bool,
    /// The relying-party id: the web client's host name (or a parent
    /// domain of it). Defaults to the host of `[web] public_url`.
    #[serde(default)]
    pub rp_id: Option<String>,
    /// The name authenticators show. Defaults to the network name.
    #[serde(default)]
    pub rp_name: Option<String>,
    /// Origins allowed to run the ceremony (`https://chat.example.org`).
    /// Defaults to the origin of `[web] public_url`.
    #[serde(default)]
    pub origins: Vec<String>,
    /// Require user verification (PIN or biometric) on every use. On by
    /// default; turn off only to accept bare security keys without a PIN.
    #[serde(default = "default_true")]
    pub require_user_verification: bool,
}

fn default_true() -> bool {
    true
}

impl Default for PasskeyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rp_id: None,
            rp_name: None,
            origins: Vec::new(),
            require_user_verification: true,
        }
    }
}

/// The resolved relying party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    /// RP ID (a host name).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Allowed origins (exact match, no trailing slash).
    pub origins: Vec<String>,
    /// Whether the UV flag is required.
    pub require_uv: bool,
}

impl RelyingParty {
    /// Resolve the configuration against `[web] public_url` and the network
    /// name. `None` when disabled.
    ///
    /// # Errors
    ///
    /// Returns a message when passkeys are enabled but no RP ID can be found.
    pub fn resolve(
        cfg: &PasskeyConfig,
        public_url: Option<&str>,
        network: &str,
    ) -> Result<Option<Self>, String> {
        if !cfg.enabled {
            return Ok(None);
        }
        let public_origin = public_url.map(origin_of).map(|o| canonical_origin(&o));
        let id = match (&cfg.rp_id, &public_origin) {
            (Some(id), _) => id.to_ascii_lowercase(),
            (None, Some(origin)) => host_of(origin).to_owned(),
            (None, None) => {
                return Err("[passkeys] enabled needs rp_id or [web] public_url".to_owned());
            }
        };
        if id.is_empty() || id.contains(['/', ':', ' ']) {
            return Err(format!("[passkeys] rp_id {id:?} must be a bare host name"));
        }
        let mut origins: Vec<String> = Vec::new();
        for configured in &cfg.origins {
            let trimmed = configured.trim_end_matches('/');
            let Some((_, rest)) = trimmed.split_once("://") else {
                return Err(format!(
                    "[passkeys] origin {configured} must be scheme://host[:port]"
                ));
            };
            if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
                return Err(format!(
                    "[passkeys] origin {configured} must be scheme://host[:port], with no path"
                ));
            }
            origins.push(canonical_origin(trimmed));
        }
        if origins.is_empty() {
            origins.extend(public_origin);
        }
        if origins.is_empty() {
            origins.push(format!("https://{id}"));
        }
        for origin in &origins {
            if !(origin.starts_with("https://") || origin.starts_with("http://localhost")) {
                return Err(format!(
                    "[passkeys] origin {origin} must be https:// (or http://localhost)"
                ));
            }
            let host = host_of(origin);
            if host != id && !host.ends_with(&format!(".{id}")) {
                return Err(format!(
                    "[passkeys] origin {origin} is not on the RP ID {id} or a subdomain of it"
                ));
            }
        }
        Ok(Some(Self {
            id,
            name: cfg.rp_name.clone().unwrap_or_else(|| network.to_owned()),
            origins,
            require_uv: cfg.require_user_verification,
        }))
    }
}

/// `scheme://host[:port]` of a URL.
fn origin_of(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let authority = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}://{}", authority.to_ascii_lowercase())
}

/// An origin as browsers serialize it in `clientDataJSON`: lower-case, with
/// the scheme's default port (`:443`, `:80`) left out.
fn canonical_origin(origin: &str) -> String {
    let lower = origin.to_ascii_lowercase();
    if let Some((stripped, port)) = lower.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && let Ok(port) = port.parse::<u16>()
    {
        let default = (port == 443 && stripped.starts_with("https://"))
            || (port == 80 && stripped.starts_with("http://"));
        // Ports compare by number, as browsers write them (`:08443` is
        // `:8443`).
        return if default {
            stripped.to_owned()
        } else {
            format!("{stripped}:{port}")
        };
    }
    lower
}

/// The host of an origin (without port).
fn host_of(origin: &str) -> &str {
    let rest = origin.split_once("://").map_or(origin, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or(rest);
    authority.rsplit_once(':').map_or(authority, |(h, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            authority
        }
    })
}

/// The live passkey policy (swapped on REHASH).
#[derive(Debug, Default)]
pub struct Passkeys {
    rp: RwLock<Option<RelyingParty>>,
}

impl Passkeys {
    /// Install a resolved policy.
    pub fn set(&self, rp: Option<RelyingParty>) {
        *self.rp.write() = rp;
    }

    /// The relying party, when passkeys are enabled.
    #[must_use]
    pub fn rp(&self) -> Option<RelyingParty> {
        self.rp.read().clone()
    }
}

/// Short-lived bearer tokens for the web endpoints (`ACCOUNT TOKEN`): a
/// session that logged in without a password (passkey, certificate) still
/// needs to authenticate uploads. Only a SHA-256 of each token is kept,
/// with the account and its creation time (so a token never outlives the
/// account it was issued for, even if the name is registered again).
#[derive(Debug, Default)]
pub struct WebTokens {
    tokens: dashmap::DashMap<[u8; 32], (String, u64, u64)>,
    /// Each registration's tokens (account, creation time) in the order
    /// they were issued. Its lock serializes [`WebTokens::issue`]: the
    /// per-account count, the eviction and the insert must be one step, or
    /// parallel logins overshoot the limit.
    issuing: parking_lot::Mutex<IssueIndex>,
}

/// Token digests per registration, oldest first.
type IssueIndex = std::collections::HashMap<(String, u64), std::collections::VecDeque<[u8; 32]>>;

/// How long a web token is valid.
pub const WEB_TOKEN_TTL_MS: u64 = 12 * 60 * 60 * 1000;
/// Most live tokens (all accounts).
const MAX_WEB_TOKENS: usize = 100_000;
/// Most live tokens one account holds; issuing another drops its oldest.
pub const MAX_TOKENS_PER_ACCOUNT: usize = 8;

impl WebTokens {
    /// Issue a token for `account` (its folded name: the per-account limit
    /// counts by it), created at `created_ms`: (token, expiry ms).
    ///
    /// # Errors
    ///
    /// Fails only if the CSPRNG fails.
    pub fn issue(
        &self,
        account: &str,
        created_ms: u64,
        now_ms: u64,
    ) -> Result<(String, u64), PasskeyError> {
        let mut index = self.issuing.lock();
        let live = |key: &[u8; 32]| self.tokens.get(key).is_some_and(|e| e.2 > now_ms);
        // One account holds a few live tokens at most: a new one replaces its
        // oldest (by issue order, not expiry, which a clock step can
        // reorder), so no account can use up the shared pool. Counted per
        // registration: a request of an account dropped meanwhile (a stale
        // creation time) never evicts a token of the one registered since.
        let owner = (account.to_owned(), created_ms);
        // Expired digests leave the pool along with the index, so dead
        // tokens do not pile up until the pool is full.
        let held = index.get_mut(&owner).map_or(0, |mine| {
            mine.retain(|k| {
                let keep = live(k);
                if !keep {
                    self.tokens.remove(k);
                }
                keep
            });
            mine.len()
        });
        let replaces = held >= MAX_TOKENS_PER_ACCOUNT;
        // A full pool still lets an account replace one of its own tokens
        // (no net growth); only a new slot is refused.
        if !replaces && self.tokens.len() >= MAX_WEB_TOKENS {
            self.tokens.retain(|_, (_, _, expires)| *expires > now_ms);
            index.retain(|_, mine| {
                mine.retain(|k| self.tokens.contains_key(k));
                !mine.is_empty()
            });
            if self.tokens.len() >= MAX_WEB_TOKENS {
                return Err(PasskeyError::Rejected("too many tokens"));
            }
        }
        // The new token exists before an old one gives way to it, so a
        // failing random source leaves the account's tokens as they were.
        let token = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
        let mine = index.entry(owner).or_default();
        while mine.len() >= MAX_TOKENS_PER_ACCOUNT {
            if let Some(oldest) = mine.pop_front() {
                self.tokens.remove(&oldest);
            }
        }
        let expires = now_ms + WEB_TOKEN_TTL_MS;
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        self.tokens
            .insert(key, (account.to_owned(), created_ms, expires));
        mine.push_back(key);
        Ok((token, expires))
    }

    /// The account a live token belongs to, and that account's creation
    /// time when the token was issued.
    #[must_use]
    pub fn check(&self, token: &str) -> Option<(String, u64)> {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let now = crate::state::now_millis();
        self.tokens
            .get(&key)
            .filter(|e| e.2 > now)
            .map(|e| (e.0.clone(), e.1))
    }

    /// Revoke every token of `account` (logout everywhere, account drop).
    pub fn revoke_account(&self, account_folded: &str, fold: impl Fn(&str) -> String) {
        self.tokens.retain(|_, (a, _, _)| fold(a) != account_folded);
        self.forget_revoked();
    }

    /// Drop the index entries of tokens that are gone.
    fn forget_revoked(&self) {
        self.issuing.lock().retain(|_, mine| {
            mine.retain(|k| self.tokens.contains_key(k));
            !mine.is_empty()
        });
    }

    /// Revoke the tokens of one registration of an account: those issued
    /// to the account named `account_folded` created at `created_ms`.
    pub fn revoke_registration(
        &self,
        account_folded: &str,
        created_ms: u64,
        fold: impl Fn(&str) -> String,
    ) {
        self.tokens
            .retain(|_, (a, c, _)| *c != created_ms || fold(a) != account_folded);
        self.forget_revoked();
    }
}

/// A stored passkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// Credential id (raw bytes).
    pub id: Vec<u8>,
    /// COSE algorithm.
    pub alg: i64,
    /// The public key: SEC1 uncompressed point (ECDSA), raw 32 bytes
    /// (Ed25519) or `len(n) as u16 BE ‖ n ‖ e` (RSA).
    pub public_key: Vec<u8>,
    /// Last signature counter seen.
    pub sign_count: u32,
    /// User-chosen label.
    pub name: String,
    /// Registration time (epoch ms).
    pub created_ms: u64,
    /// Last successful login (epoch ms; 0 = never).
    pub last_used_ms: u64,
    /// The authenticator says this credential is synced (backup state).
    pub synced: bool,
}

impl Credential {
    /// The credential id as unpadded base64url (how WebAuthn spells it).
    #[must_use]
    pub fn id_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.id)
    }

    /// One credential as a `,`-free token for the account record.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{}.{}.{}.{}.{}.{}.{}.{}",
            self.id_b64(),
            self.alg,
            URL_SAFE_NO_PAD.encode(&self.public_key),
            self.sign_count,
            self.created_ms,
            self.last_used_ms,
            u8::from(self.synced),
            URL_SAFE_NO_PAD.encode(self.name.as_bytes()),
        )
    }

    /// The inverse of [`Credential::encode`].
    #[must_use]
    pub fn decode(token: &str) -> Option<Self> {
        let mut it = token.split('.');
        let id = URL_SAFE_NO_PAD.decode(it.next()?).ok()?;
        let alg = it.next()?.parse().ok()?;
        let public_key = URL_SAFE_NO_PAD.decode(it.next()?).ok()?;
        let sign_count = it.next()?.parse().ok()?;
        let created_ms = it.next()?.parse().ok()?;
        let last_used_ms = it.next()?.parse().ok()?;
        let synced = it.next()? == "1";
        let name = String::from_utf8(URL_SAFE_NO_PAD.decode(it.next()?).ok()?).ok()?;
        Some(Self {
            id,
            alg,
            public_key,
            sign_count,
            name,
            created_ms,
            last_used_ms,
            synced,
        })
    }
}

/// Encode a credential list for the account record.
#[must_use]
pub fn encode_list(creds: &[Credential]) -> String {
    creds
        .iter()
        .map(Credential::encode)
        .collect::<Vec<_>>()
        .join(",")
}

/// Decode a credential list (unparseable entries are dropped).
#[must_use]
pub fn decode_list(value: &str) -> Vec<Credential> {
    value
        .split(',')
        .filter(|t| !t.is_empty())
        .filter_map(Credential::decode)
        .collect()
}

/// Why a ceremony failed. Deliberately coarse towards the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyError {
    /// Malformed input.
    Malformed(&'static str),
    /// A check failed.
    Rejected(&'static str),
    /// An algorithm ferrixd does not verify.
    Unsupported,
}

impl std::fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PasskeyError::Malformed(what) => write!(f, "malformed {what}"),
            PasskeyError::Rejected(why) => write!(f, "{why}"),
            PasskeyError::Unsupported => write!(f, "unsupported key algorithm"),
        }
    }
}

/// 32 random bytes.
///
/// # Errors
///
/// Fails only if the system CSPRNG fails.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], PasskeyError> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| PasskeyError::Rejected("no randomness"))?;
    Ok(out)
}

/// A challenge with its expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// The raw challenge.
    pub bytes: [u8; 32],
    /// Expiry (epoch ms).
    pub expires_ms: u64,
}

impl Challenge {
    /// A fresh challenge.
    ///
    /// # Errors
    ///
    /// Fails only if the CSPRNG fails.
    pub fn new(now_ms: u64) -> Result<Self, PasskeyError> {
        Ok(Self {
            bytes: random_bytes()?,
            expires_ms: now_ms + CHALLENGE_TTL_MS,
        })
    }

    /// Base64url, as `clientDataJSON` carries it.
    #[must_use]
    pub fn b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.bytes)
    }
}

// ----------------------------------------------------------------------------
// clientDataJSON
// ----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: bool,
}

fn check_client_data(
    rp: &RelyingParty,
    raw: &[u8],
    kind: &str,
    challenge: &Challenge,
    now_ms: u64,
) -> Result<(), PasskeyError> {
    if now_ms > challenge.expires_ms {
        return Err(PasskeyError::Rejected("challenge expired"));
    }
    let data: ClientData =
        serde_json::from_slice(raw).map_err(|_| PasskeyError::Malformed("clientDataJSON"))?;
    if data.kind != kind {
        return Err(PasskeyError::Rejected("wrong ceremony type"));
    }
    let got = URL_SAFE_NO_PAD
        .decode(data.challenge.trim_end_matches('='))
        .map_err(|_| PasskeyError::Malformed("challenge"))?;
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        got.as_slice(),
        &challenge.bytes[..],
    )) {
        return Err(PasskeyError::Rejected("challenge mismatch"));
    }
    if !rp.origins.contains(&data.origin) {
        return Err(PasskeyError::Rejected("origin not allowed"));
    }
    if data.cross_origin {
        return Err(PasskeyError::Rejected("cross-origin ceremony"));
    }
    Ok(())
}

// ----------------------------------------------------------------------------
// Authenticator data
// ----------------------------------------------------------------------------

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

struct AuthData<'a> {
    rp_id_hash: &'a [u8],
    flags: u8,
    sign_count: u32,
    /// Attested credential data, when `AT` is set: (id, COSE key bytes).
    attested: Option<(&'a [u8], &'a [u8])>,
}

fn parse_auth_data(data: &[u8]) -> Result<AuthData<'_>, PasskeyError> {
    let bad = PasskeyError::Malformed("authenticator data");
    if data.len() < 37 {
        return Err(bad);
    }
    let flags = data[32];
    let sign_count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    let attested = if flags & FLAG_AT != 0 {
        let rest = &data[37..];
        if rest.len() < 18 {
            return Err(bad);
        }
        let id_len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        if id_len == 0 || id_len > MAX_CREDENTIAL_ID || rest.len() < 18 + id_len {
            return Err(bad);
        }
        let id = &rest[18..18 + id_len];
        let key_start = &rest[18 + id_len..];
        let (_, used) = cbor::decode(key_start).map_err(|_| bad.clone())?;
        Some((id, &key_start[..used]))
    } else {
        None
    };
    Ok(AuthData {
        rp_id_hash: &data[..32],
        flags,
        sign_count,
        attested,
    })
}

fn check_auth_data(rp: &RelyingParty, auth: &AuthData<'_>) -> Result<(), PasskeyError> {
    let expected = Sha256::digest(rp.id.as_bytes());
    if auth.rp_id_hash != expected.as_slice() {
        return Err(PasskeyError::Rejected("RP ID mismatch"));
    }
    if auth.flags & FLAG_UP == 0 {
        return Err(PasskeyError::Rejected("user not present"));
    }
    if rp.require_uv && auth.flags & FLAG_UV == 0 {
        return Err(PasskeyError::Rejected("user not verified"));
    }
    Ok(())
}

// ----------------------------------------------------------------------------
// COSE keys
// ----------------------------------------------------------------------------

/// Parse a COSE_Key into (alg, stored public key).
fn cose_key(bytes: &[u8]) -> Result<(i64, Vec<u8>), PasskeyError> {
    let (value, _) = cbor::decode(bytes).map_err(|_| PasskeyError::Malformed("COSE key"))?;
    let cbor::Value::Map(map) = value else {
        return Err(PasskeyError::Malformed("COSE key"));
    };
    let int = |k: i64| match map.get(&cbor::Key::Int(k)) {
        Some(cbor::Value::Int(v)) => Some(*v),
        _ => None,
    };
    let bytes_at = |k: i64| match map.get(&cbor::Key::Int(k)) {
        Some(cbor::Value::Bytes(b)) => Some(b.clone()),
        _ => None,
    };
    let kty = int(1).ok_or(PasskeyError::Malformed("COSE kty"))?;
    let alg = int(3).ok_or(PasskeyError::Malformed("COSE alg"))?;
    match (kty, alg) {
        (2, ES256 | ES384) => {
            let (crv, len) = if alg == ES256 { (1, 32) } else { (2, 48) };
            if int(-1) != Some(crv) {
                return Err(PasskeyError::Unsupported);
            }
            let (Some(x), Some(y)) = (bytes_at(-2), bytes_at(-3)) else {
                return Err(PasskeyError::Malformed("EC2 key"));
            };
            if x.len() != len || y.len() != len {
                return Err(PasskeyError::Malformed("EC2 key"));
            }
            let mut point = vec![0x04];
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            Ok((alg, point))
        }
        (1, EDDSA) => {
            if int(-1) != Some(6) {
                return Err(PasskeyError::Unsupported);
            }
            let x = bytes_at(-2).ok_or(PasskeyError::Malformed("OKP key"))?;
            if x.len() != 32 {
                return Err(PasskeyError::Malformed("OKP key"));
            }
            Ok((alg, x))
        }
        (3, RS256) => {
            let (Some(n), Some(e)) = (bytes_at(-1), bytes_at(-2)) else {
                return Err(PasskeyError::Malformed("RSA key"));
            };
            let n_len = u16::try_from(n.len()).map_err(|_| PasskeyError::Malformed("RSA key"))?;
            if n.len() < 256 {
                return Err(PasskeyError::Rejected("RSA key under 2048 bits"));
            }
            let mut out = n_len.to_be_bytes().to_vec();
            out.extend_from_slice(&n);
            out.extend_from_slice(&e);
            Ok((alg, out))
        }
        _ => Err(PasskeyError::Unsupported),
    }
}

fn verify_signature(alg: i64, public_key: &[u8], message: &[u8], sig: &[u8]) -> bool {
    match alg {
        ES256 => UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, public_key)
            .verify(message, sig)
            .is_ok(),
        ES384 => UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_ASN1, public_key)
            .verify(message, sig)
            .is_ok(),
        EDDSA => UnparsedPublicKey::new(&signature::ED25519, public_key)
            .verify(message, sig)
            .is_ok(),
        RS256 => {
            let Some((len, rest)) = public_key.split_first_chunk::<2>() else {
                return false;
            };
            let n_len = usize::from(u16::from_be_bytes(*len));
            if rest.len() <= n_len {
                return false;
            }
            let (n, e) = rest.split_at(n_len);
            signature::RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, sig)
                .is_ok()
        }
        _ => false,
    }
}

/// A human-readable algorithm name.
#[must_use]
pub fn alg_name(alg: i64) -> &'static str {
    match alg {
        ES256 => "ES256",
        ES384 => "ES384",
        EDDSA => "EdDSA",
        RS256 => "RS256",
        _ => "unknown",
    }
}

// ----------------------------------------------------------------------------
// Ceremonies
// ----------------------------------------------------------------------------

/// Verify a registration (`navigator.credentials.create`) and return the
/// new credential (without a name; the caller sets it).
///
/// # Errors
///
/// Returns why the registration was refused.
pub fn verify_registration(
    rp: &RelyingParty,
    challenge: &Challenge,
    client_data_json: &[u8],
    attestation_object: &[u8],
    now_ms: u64,
) -> Result<Credential, PasskeyError> {
    check_client_data(rp, client_data_json, "webauthn.create", challenge, now_ms)?;
    let (att, _) =
        cbor::decode(attestation_object).map_err(|_| PasskeyError::Malformed("attestation"))?;
    let cbor::Value::Map(att) = att else {
        return Err(PasskeyError::Malformed("attestation"));
    };
    let Some(cbor::Value::Bytes(auth_data)) = att.get(&cbor::Key::Text("authData".to_owned()))
    else {
        return Err(PasskeyError::Malformed("attestation authData"));
    };
    let auth = parse_auth_data(auth_data)?;
    check_auth_data(rp, &auth)?;
    let Some((id, key)) = auth.attested else {
        return Err(PasskeyError::Malformed("attested credential data"));
    };
    let (alg, public_key) = cose_key(key)?;
    Ok(Credential {
        id: id.to_vec(),
        alg,
        public_key,
        sign_count: auth.sign_count,
        name: String::new(),
        created_ms: now_ms,
        last_used_ms: 0,
        synced: auth.flags & FLAG_BS != 0,
    })
}

/// A login assertion (`navigator.credentials.get`), decoded.
#[derive(Debug, Clone, Deserialize)]
pub struct Assertion {
    /// Credential id (base64url).
    pub id: String,
    /// `clientDataJSON` (base64url).
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    /// Authenticator data (base64url).
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: String,
    /// Signature (base64url).
    pub signature: String,
    /// The user handle, for discoverable credentials (base64url).
    #[serde(rename = "userHandle", default)]
    pub user_handle: Option<String>,
}

impl Assertion {
    /// Parse the JSON the `WEBAUTHN` SASL mechanism carries.
    ///
    /// # Errors
    ///
    /// Malformed JSON.
    pub fn parse(json: &[u8]) -> Result<Self, PasskeyError> {
        serde_json::from_slice(json).map_err(|_| PasskeyError::Malformed("assertion"))
    }

    /// The credential id, decoded.
    #[must_use]
    pub fn credential_id(&self) -> Option<Vec<u8>> {
        b64url(&self.id)
    }
}

/// Decode base64url with or without padding (and tolerate standard base64).
#[must_use]
pub fn b64url(text: &str) -> Option<Vec<u8>> {
    let t = text.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(t)
        .ok()
        .or_else(|| STANDARD.decode(text).ok())
}

/// Verify a login assertion against a stored credential. Returns the new
/// signature counter.
///
/// # Errors
///
/// Returns why the assertion was refused.
pub fn verify_assertion(
    rp: &RelyingParty,
    challenge: &Challenge,
    credential: &Credential,
    assertion: &Assertion,
    now_ms: u64,
) -> Result<u32, PasskeyError> {
    let client_data =
        b64url(&assertion.client_data_json).ok_or(PasskeyError::Malformed("clientDataJSON"))?;
    let auth_raw = b64url(&assertion.authenticator_data)
        .ok_or(PasskeyError::Malformed("authenticator data"))?;
    let sig = b64url(&assertion.signature).ok_or(PasskeyError::Malformed("signature"))?;
    check_client_data(rp, &client_data, "webauthn.get", challenge, now_ms)?;
    let auth = parse_auth_data(&auth_raw)?;
    check_auth_data(rp, &auth)?;
    let mut message = auth_raw.clone();
    message.extend_from_slice(&Sha256::digest(&client_data));
    if !verify_signature(credential.alg, &credential.public_key, &message, &sig) {
        return Err(PasskeyError::Rejected("bad signature"));
    }
    // A counter that does not advance may mean a cloned authenticator.
    // Authenticators without a counter (synced passkeys) always send 0.
    if (auth.sign_count != 0 || credential.sign_count != 0)
        && auth.sign_count <= credential.sign_count
    {
        return Err(PasskeyError::Rejected("signature counter went backwards"));
    }
    Ok(auth.sign_count)
}

// ----------------------------------------------------------------------------
// A minimal CBOR decoder (RFC 8949) — enough for attestation objects and
// COSE keys: integers, byte/text strings, arrays, maps, simple values.
// Definite lengths only, as CTAP2's canonical encoding requires.
// ----------------------------------------------------------------------------

pub(crate) mod cbor {
    use super::BTreeMap;

    /// Nesting and size bounds (hostile-input guards).
    const MAX_DEPTH: usize = 8;
    const MAX_ITEMS: u64 = 256;

    /// A map key.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub(crate) enum Key {
        Int(i64),
        Text(String),
        Other,
    }

    /// A decoded value.
    #[derive(Debug, Clone, PartialEq)]
    pub(crate) enum Value {
        Int(i64),
        Bytes(Vec<u8>),
        Text(String),
        Array(Vec<Value>),
        Map(BTreeMap<Key, Value>),
        Simple(u8),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Error;

    /// Decode one item; returns it and the bytes it used.
    pub(crate) fn decode(input: &[u8]) -> Result<(Value, usize), Error> {
        let mut pos = 0;
        let value = item(input, &mut pos, 0)?;
        Ok((value, pos))
    }

    fn take<'a>(input: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], Error> {
        let end = pos.checked_add(n).ok_or(Error)?;
        let out = input.get(*pos..end).ok_or(Error)?;
        *pos = end;
        Ok(out)
    }

    fn argument(input: &[u8], pos: &mut usize, info: u8) -> Result<u64, Error> {
        Ok(match info {
            0..=23 => u64::from(info),
            24 => u64::from(take(input, pos, 1)?[0]),
            25 => {
                let b = take(input, pos, 2)?;
                u64::from(u16::from_be_bytes([b[0], b[1]]))
            }
            26 => {
                let b = take(input, pos, 4)?;
                u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            }
            27 => {
                let b = take(input, pos, 8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                u64::from_be_bytes(a)
            }
            _ => return Err(Error), // indefinite lengths / reserved
        })
    }

    fn item(input: &[u8], pos: &mut usize, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error);
        }
        let head = take(input, pos, 1)?[0];
        let (major, info) = (head >> 5, head & 0x1f);
        if major == 7 {
            return match info {
                0..=23 => Ok(Value::Simple(info)),
                24 => Ok(Value::Simple(take(input, pos, 1)?[0])),
                _ => Err(Error), // floats are not used here
            };
        }
        let arg = argument(input, pos, info)?;
        match major {
            0 => Ok(Value::Int(i64::try_from(arg).map_err(|_| Error)?)),
            1 => Ok(Value::Int(-1 - i64::try_from(arg).map_err(|_| Error)?)),
            2 => {
                let n = usize::try_from(arg).map_err(|_| Error)?;
                Ok(Value::Bytes(take(input, pos, n)?.to_vec()))
            }
            3 => {
                let n = usize::try_from(arg).map_err(|_| Error)?;
                let text = std::str::from_utf8(take(input, pos, n)?).map_err(|_| Error)?;
                Ok(Value::Text(text.to_owned()))
            }
            4 => {
                if arg > MAX_ITEMS {
                    return Err(Error);
                }
                let mut out = Vec::new();
                for _ in 0..arg {
                    out.push(item(input, pos, depth + 1)?);
                }
                Ok(Value::Array(out))
            }
            5 => {
                if arg > MAX_ITEMS {
                    return Err(Error);
                }
                let mut out = BTreeMap::new();
                for _ in 0..arg {
                    let key = match item(input, pos, depth + 1)? {
                        Value::Int(i) => Key::Int(i),
                        Value::Text(t) => Key::Text(t),
                        _ => Key::Other,
                    };
                    let value = item(input, pos, depth + 1)?;
                    out.insert(key, value);
                }
                Ok(Value::Map(out))
            }
            6 => item(input, pos, depth + 1), // a tag: take the tagged item
            _ => Err(Error),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair};

    fn rp() -> RelyingParty {
        RelyingParty {
            id: "chat.example.org".to_owned(),
            name: "Example".to_owned(),
            origins: vec!["https://chat.example.org".to_owned()],
            require_uv: true,
        }
    }

    // --- a tiny CBOR encoder for building test vectors ---
    fn head(major: u8, n: u64, out: &mut Vec<u8>) {
        let m = major << 5;
        if n < 24 {
            out.push(m | n as u8);
        } else if n < 256 {
            out.extend([m | 24, n as u8]);
        } else {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
    }
    fn int(v: i64, out: &mut Vec<u8>) {
        if v >= 0 {
            head(0, v as u64, out);
        } else {
            head(1, (-1 - v) as u64, out);
        }
    }
    fn bytes(b: &[u8], out: &mut Vec<u8>) {
        head(2, b.len() as u64, out);
        out.extend_from_slice(b);
    }
    fn text(t: &str, out: &mut Vec<u8>) {
        head(3, t.len() as u64, out);
        out.extend_from_slice(t.as_bytes());
    }

    fn cose_es256(point: &[u8]) -> Vec<u8> {
        let mut k = Vec::new();
        head(5, 5, &mut k);
        int(1, &mut k);
        int(2, &mut k);
        int(3, &mut k);
        int(ES256, &mut k);
        int(-1, &mut k);
        int(1, &mut k);
        int(-2, &mut k);
        bytes(&point[1..33], &mut k);
        int(-3, &mut k);
        bytes(&point[33..65], &mut k);
        k
    }

    fn cose_ed25519(public: &[u8]) -> Vec<u8> {
        let mut k = Vec::new();
        head(5, 4, &mut k);
        int(1, &mut k);
        int(1, &mut k);
        int(3, &mut k);
        int(EDDSA, &mut k);
        int(-1, &mut k);
        int(6, &mut k);
        int(-2, &mut k);
        bytes(public, &mut k);
        k
    }

    fn auth_data(rp_id: &str, flags: u8, count: u32, attested: Option<(&[u8], &[u8])>) -> Vec<u8> {
        let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
        out.push(flags);
        out.extend(count.to_be_bytes());
        if let Some((id, key)) = attested {
            out.extend([0u8; 16]);
            out.extend((id.len() as u16).to_be_bytes());
            out.extend_from_slice(id);
            out.extend_from_slice(key);
        }
        out
    }

    fn client_data(kind: &str, challenge: &Challenge, origin: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
            challenge.b64()
        )
        .into_bytes()
    }

    fn attestation(auth: &[u8]) -> Vec<u8> {
        let mut a = Vec::new();
        head(5, 3, &mut a);
        text("fmt", &mut a);
        text("none", &mut a);
        text("attStmt", &mut a);
        head(5, 0, &mut a);
        text("authData", &mut a);
        bytes(auth, &mut a);
        a
    }

    struct Es256 {
        pair: EcdsaKeyPair,
    }

    impl Es256 {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                    .unwrap();
            let pair = EcdsaKeyPair::from_pkcs8(
                &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                pkcs8.as_ref(),
                &rng,
            )
            .unwrap();
            Self { pair }
        }
        fn sign(&self, msg: &[u8]) -> Vec<u8> {
            self.pair
                .sign(&SystemRandom::new(), msg)
                .unwrap()
                .as_ref()
                .to_vec()
        }
    }

    fn register(key: &[u8], flags: u8) -> Result<Credential, PasskeyError> {
        let ch = Challenge::new(1000).unwrap();
        let auth = auth_data("chat.example.org", flags, 0, Some((b"cred-1", key)));
        verify_registration(
            &rp(),
            &ch,
            &client_data("webauthn.create", &ch, "https://chat.example.org"),
            &attestation(&auth),
            2000,
        )
    }

    fn login(
        cred: &Credential,
        sign: impl Fn(&[u8]) -> Vec<u8>,
        count: u32,
        origin: &str,
    ) -> Result<u32, PasskeyError> {
        let ch = Challenge::new(1000).unwrap();
        let cd = client_data("webauthn.get", &ch, origin);
        let auth = auth_data("chat.example.org", FLAG_UP | FLAG_UV, count, None);
        let mut msg = auth.clone();
        msg.extend_from_slice(&Sha256::digest(&cd));
        let assertion = Assertion {
            id: cred.id_b64(),
            client_data_json: URL_SAFE_NO_PAD.encode(&cd),
            authenticator_data: URL_SAFE_NO_PAD.encode(&auth),
            signature: URL_SAFE_NO_PAD.encode(sign(&msg)),
            user_handle: None,
        };
        verify_assertion(&rp(), &ch, cred, &assertion, 2000)
    }

    #[test]
    fn es256_register_and_login() {
        let key = Es256::new();
        let cred = register(
            &cose_es256(key.pair.public_key().as_ref()),
            FLAG_UP | FLAG_UV | FLAG_AT,
        )
        .unwrap();
        assert_eq!(cred.alg, ES256);
        assert_eq!(cred.id, b"cred-1");
        assert_eq!(
            login(&cred, |m| key.sign(m), 0, "https://chat.example.org"),
            Ok(0)
        );
        // A wrong origin or a different key is refused.
        assert!(login(&cred, |m| key.sign(m), 0, "https://evil.example").is_err());
        let other = Es256::new();
        assert!(login(&cred, |m| other.sign(m), 0, "https://chat.example.org").is_err());
    }

    #[test]
    fn ed25519_and_counters() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut cred = register(
            &cose_ed25519(pair.public_key().as_ref()),
            FLAG_UP | FLAG_UV | FLAG_AT,
        )
        .unwrap();
        let sign = |m: &[u8]| pair.sign(m).as_ref().to_vec();
        assert_eq!(login(&cred, sign, 5, "https://chat.example.org"), Ok(5));
        cred.sign_count = 5;
        assert!(login(&cred, sign, 5, "https://chat.example.org").is_err());
        assert!(login(&cred, sign, 4, "https://chat.example.org").is_err());
        assert_eq!(login(&cred, sign, 6, "https://chat.example.org"), Ok(6));
    }

    #[test]
    fn registration_requires_presence_and_verification() {
        let key = Es256::new();
        let cose = cose_es256(key.pair.public_key().as_ref());
        assert!(register(&cose, FLAG_UV | FLAG_AT).is_err());
        assert!(register(&cose, FLAG_UP | FLAG_AT).is_err());
        assert!(register(&cose, FLAG_UP | FLAG_UV).is_err()); // no credential
    }

    #[test]
    fn challenge_must_match_and_be_fresh() {
        let key = Es256::new();
        let cose = cose_es256(key.pair.public_key().as_ref());
        let ch = Challenge::new(1000).unwrap();
        let other = Challenge::new(1000).unwrap();
        let auth = auth_data(
            "chat.example.org",
            FLAG_UP | FLAG_UV | FLAG_AT,
            0,
            Some((b"x", &cose)),
        );
        let cd = client_data("webauthn.create", &other, "https://chat.example.org");
        assert!(verify_registration(&rp(), &ch, &cd, &attestation(&auth), 2000).is_err());
        let cd = client_data("webauthn.create", &ch, "https://chat.example.org");
        assert!(
            verify_registration(&rp(), &ch, &cd, &attestation(&auth), ch.expires_ms + 1).is_err()
        );
        let cd = client_data("webauthn.get", &ch, "https://chat.example.org");
        assert!(verify_registration(&rp(), &ch, &cd, &attestation(&auth), 2000).is_err());
    }

    #[test]
    fn one_account_cannot_hoard_web_tokens() {
        let tokens = WebTokens::default();
        let now = crate::state::now_millis();
        let first: Vec<String> = (0..MAX_TOKENS_PER_ACCOUNT as u64)
            .map(|i| tokens.issue("alice", 1, now + i).unwrap().0)
            .collect();
        let newest = tokens.issue("alice", 1, now + 100).unwrap().0;
        tokens.issue("bob", 1, now).unwrap();
        assert!(tokens.check(&first[0]).is_none(), "oldest replaced");
        assert!(tokens.check(&first[1]).is_some());
        assert!(tokens.check(&newest).is_some());
        assert_eq!(tokens.tokens.len(), MAX_TOKENS_PER_ACCOUNT + 1);
    }

    #[test]
    fn a_clock_step_back_does_not_reorder_web_token_eviction() {
        let tokens = WebTokens::default();
        let now = crate::state::now_millis();
        let first = tokens.issue("alice", 1, now).unwrap().0;
        // The clock steps back: later tokens expire earlier than the first.
        let later: Vec<String> = (1..MAX_TOKENS_PER_ACCOUNT as u64)
            .map(|i| tokens.issue("alice", 1, now - 60_000 + i).unwrap().0)
            .collect();
        tokens.issue("alice", 1, now - 50_000).unwrap();
        assert!(tokens.check(&first).is_none(), "the first issued goes");
        assert!(later.iter().all(|t| tokens.check(t).is_some()));
    }

    #[test]
    fn parallel_issuing_keeps_the_account_limit() {
        let tokens = std::sync::Arc::new(WebTokens::default());
        let now = crate::state::now_millis();
        let threads: Vec<_> = (0..32u64)
            .map(|i| {
                let tokens = tokens.clone();
                std::thread::spawn(move || {
                    tokens.issue("alice", 1, now + i).unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(tokens.tokens.len(), MAX_TOKENS_PER_ACCOUNT);
    }

    #[test]
    fn web_tokens_expire_and_map_to_accounts() {
        let tokens = WebTokens::default();
        let now = crate::state::now_millis();
        let (t, exp) = tokens.issue("alice", 7, now).unwrap();
        assert!(exp > now);
        assert_eq!(tokens.check(&t), Some(("alice".to_owned(), 7)));
        assert_eq!(tokens.check("nope"), None);
        let (old, _) = tokens.issue("bob", 7, now - WEB_TOKEN_TTL_MS - 1).unwrap();
        assert_eq!(tokens.check(&old), None);
        tokens.revoke_account("alice", str::to_owned);
        assert_eq!(tokens.check(&t), None);
    }

    #[test]
    fn credential_roundtrip() {
        let cred = Credential {
            id: vec![1, 2, 3, 250],
            alg: ES256,
            public_key: vec![4; 65],
            sign_count: 9,
            name: "Laptop, Touch ID; ü".to_owned(),
            created_ms: 1,
            last_used_ms: 2,
            synced: true,
        };
        let list = encode_list(&[cred.clone(), cred.clone()]);
        assert!(!list.contains(';') && !list.contains(' '));
        assert_eq!(decode_list(&list), vec![cred.clone(), cred]);
    }

    #[test]
    fn resolve_relying_party() {
        let cfg = PasskeyConfig {
            enabled: true,
            ..PasskeyConfig::default()
        };
        let rp = RelyingParty::resolve(&cfg, Some("https://Chat.Example.org:8443/app"), "Net")
            .unwrap()
            .unwrap();
        assert_eq!(rp.id, "chat.example.org");
        assert_eq!(rp.origins, ["https://chat.example.org:8443"]);
        assert_eq!(rp.name, "Net");
        assert!(RelyingParty::resolve(&cfg, None, "Net").is_err());
        let bad = PasskeyConfig {
            enabled: true,
            rp_id: Some("example.org".into()),
            origins: vec!["https://evil.com".into()],
            ..PasskeyConfig::default()
        };
        assert!(RelyingParty::resolve(&bad, None, "Net").is_err());
        // The default port is left out, as browsers report the origin.
        let rp = RelyingParty::resolve(&cfg, Some("https://chat.example.org:443/"), "Net")
            .unwrap()
            .unwrap();
        assert_eq!(rp.origins, ["https://chat.example.org"]);
        let listed = PasskeyConfig {
            enabled: true,
            rp_id: Some("example.org".into()),
            origins: vec![
                "HTTPS://Example.org:443/".into(),
                "https://a.example.org:8443".into(),
                "https://b.example.org:0443".into(),
                "https://c.example.org:08443".into(),
            ],
            ..PasskeyConfig::default()
        };
        let rp = RelyingParty::resolve(&listed, None, "Net")
            .unwrap()
            .unwrap();
        assert_eq!(
            rp.origins,
            [
                "https://example.org",
                "https://a.example.org:8443",
                "https://b.example.org",
                "https://c.example.org:8443"
            ]
        );
        let with_path = PasskeyConfig {
            enabled: true,
            rp_id: Some("example.org".into()),
            origins: vec!["https://example.org/app".into()],
            ..PasskeyConfig::default()
        };
        assert!(RelyingParty::resolve(&with_path, None, "Net").is_err());
        assert_eq!(
            RelyingParty::resolve(&PasskeyConfig::default(), None, "N"),
            Ok(None)
        );
    }

    #[test]
    fn cbor_rejects_hostile_input() {
        assert!(cbor::decode(&[0x9f]).is_err()); // indefinite array
        assert!(cbor::decode(&[0x5a, 0xff, 0xff, 0xff, 0xff]).is_err()); // huge bytes
        let mut deep = vec![0x81; 20];
        deep.push(0x00);
        assert!(cbor::decode(&deep).is_err());
        assert!(cbor::decode(&[]).is_err());
    }
}
