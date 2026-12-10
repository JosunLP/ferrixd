//! Web Push notifications (`draft/webpush`, alias `soju.im/webpush`,
//! `[webpush]`).
//!
//! A logged-in client registers a browser push subscription with
//! `WEBPUSH REGISTER <endpoint> <keys>`; while it is closed, the server sends
//! the IRC messages that would notify the user — direct messages and
//! channel messages that mention their nick — to that endpoint as Web Push
//! messages, so a closed tab or a phone still learns about them.
//!
//! - **Payload encryption** ([RFC 8291], `aes128gcm`): every push is
//!   encrypted to the subscription's P-256 key and auth secret, so the
//!   browser vendor's push service only relays ciphertext — only the
//!   subscribed browser can read the message.
//! - **VAPID** ([RFC 8292]): pushes are signed with the server's P-256 key,
//!   advertised as `ISUPPORT VAPID=<key>`; the push service accepts them
//!   for subscriptions made with that key only.
//! - **No SSRF**: endpoints must be `https://` and must resolve only to
//!   public addresses; the server connects to the address it checked.
//! - Limits: subscriptions per account, pushes per account and minute,
//!   concurrent deliveries; subscriptions that the push service reports as
//!   gone (404/410) or that were not renewed for 30 days are dropped.
//!
//! Subscriptions are per server: they live (persisted) where they were
//! registered, which is where the account's multiclient user lives.
//!
//! [RFC 8291]: https://www.rfc-editor.org/rfc/rfc8291
//! [RFC 8292]: https://www.rfc-editor.org/rfc/rfc8292

use std::collections::VecDeque;
use std::sync::Arc;

use base64::Engine;
use dashmap::DashMap;
use parking_lot::RwLock;
use ring::agreement;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

use crate::config::WebPushConfig;

/// Largest plaintext payload: one 4096-byte record minus the `aes128gcm`
/// header (86 bytes with a 65-byte key id), the GCM tag and the delimiter.
pub const MAX_PAYLOAD: usize = 4096 - 86 - 16 - 1;

/// Record size announced in the `aes128gcm` header.
const RECORD_SIZE: u32 = 4096;

/// Subscriptions not renewed for this long are dropped.
pub const SUBSCRIPTION_TTL_MS: u64 = 30 * 24 * 3600 * 1000;

/// Longest accepted endpoint URL.
const MAX_ENDPOINT: usize = 1024;

/// How long a push service may hold an undelivered push (`TTL`, seconds).
const PUSH_TTL_SECS: u32 = 24 * 3600;

/// VAPID token lifetime (RFC 8292 allows at most 24 h).
const VAPID_TTL_SECS: u64 = 12 * 3600;

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64url(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .ok()
}

/// One registered push subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    /// The push service URL (`https://`).
    pub endpoint: String,
    /// The browser's P-256 public key (65-byte uncompressed point).
    pub p256dh: Vec<u8>,
    /// The browser's 16-byte authentication secret.
    pub auth: Vec<u8>,
    /// Last registration (epoch ms).
    pub updated_ms: u64,
    /// Creation time of the account it was registered for (0 for an
    /// account from the configuration): identifies that account, so a
    /// later account of the same name never receives its pushes.
    pub account_created: u64,
}

impl Subscription {
    /// The keys in `WEBPUSH REGISTER` form (`p256dh=…;auth=…`).
    #[must_use]
    pub fn keys(&self) -> String {
        format!(
            "p256dh={};auth={}",
            b64url(&self.p256dh),
            b64url(&self.auth)
        )
    }
}

/// Concurrent push requests.
const MAX_INFLIGHT: usize = 32;
/// Pushes admitted at once (in flight or waiting); more are dropped.
pub const MAX_ADMITTED: usize = 256;

/// Whether `sub` was last renewed more than [`SUBSCRIPTION_TTL_MS`] ago.
fn expired(sub: &Subscription, now_ms: u64) -> bool {
    now_ms.saturating_sub(sub.updated_ms) >= SUBSCRIPTION_TTL_MS
}

/// Why a registration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    /// Not an `https://` endpoint, or malformed keys.
    Invalid,
    /// The account already has `max_subscriptions` subscriptions.
    TooMany,
    /// The account is gone (deleted or logged out meanwhile).
    NoAccount,
    /// The subscription could not be stored; nothing changed.
    Storage,
}

/// Parse `<keys>` (message-tag format) into `(p256dh, auth)`.
#[must_use]
pub fn parse_keys(keys: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut p256dh = None;
    let mut auth = None;
    for pair in keys.split(';') {
        let (k, v) = pair.split_once('=')?;
        match k {
            "p256dh" => p256dh = unb64url(v),
            "auth" => auth = unb64url(v),
            _ => {}
        }
    }
    let (p256dh, auth) = (p256dh?, auth?);
    // An uncompressed P-256 point and a 16-byte secret (RFC 8291 §3).
    (p256dh.len() == 65 && p256dh[0] == 4 && auth.len() == 16 && valid_point(&p256dh))
        .then_some((p256dh, auth))
}

/// Whether `point` is a valid P-256 public key: one an ECDH agreement
/// accepts (ring validates the point on the curve).
fn valid_point(point: &[u8]) -> bool {
    let rng = ring::rand::SystemRandom::new();
    agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).is_ok_and(|key| {
        agreement::agree_ephemeral(
            key,
            &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, point),
            |_| (),
        )
        .is_ok()
    })
}

/// Whether `endpoint` is an acceptable push endpoint: an `https://` URL
/// with a host (the address check happens when connecting).
#[must_use]
pub fn valid_endpoint(endpoint: &str) -> bool {
    endpoint.len() <= MAX_ENDPOINT
        && !endpoint.contains(|c: char| c.is_whitespace() || c.is_control())
        && crate::netclient::Url::parse(endpoint).is_ok_and(|u| u.tls && !u.host.is_empty())
}

/// The server's VAPID key.
#[derive(Debug)]
pub struct Vapid {
    key: EcdsaKeyPair,
    public: String,
}

impl Vapid {
    /// Load a PKCS#8 key, or generate one (returned for persisting).
    ///
    /// # Errors
    ///
    /// Returns an error if the stored key is unusable and no new one can be
    /// generated.
    pub fn load_or_generate(stored: Option<&[u8]>) -> anyhow::Result<(Self, Option<Vec<u8>>)> {
        let rng = SystemRandom::new();
        if let Some(pkcs8) = stored
            && let Ok(key) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
        {
            return Ok((Self::from_key(key), None));
        }
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| anyhow::anyhow!("generating the VAPID key failed"))?;
        let pkcs8 = doc.as_ref().to_vec();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
            .map_err(|_| anyhow::anyhow!("loading the new VAPID key failed"))?;
        Ok((Self::from_key(key), Some(pkcs8)))
    }

    fn from_key(key: EcdsaKeyPair) -> Self {
        let public = b64url(key.public_key().as_ref());
        Self { key, public }
    }

    /// The public key as advertised in `ISUPPORT VAPID` (base64url of the
    /// uncompressed point).
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public
    }

    /// The `Authorization` header for a push to `endpoint` (RFC 8292 §3):
    /// `vapid t=<ES256 JWT>, k=<public key>`.
    ///
    /// # Errors
    ///
    /// Returns an error for an endpoint without an origin or a signing
    /// failure.
    pub fn authorization(
        &self,
        endpoint: &str,
        subject: &str,
        now_secs: u64,
    ) -> anyhow::Result<String> {
        let url = crate::netclient::Url::parse(endpoint)?;
        let audience = format!(
            "{}://{}",
            if url.tls { "https" } else { "http" },
            url.host_header()
        );
        let header = b64url(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims = b64url(
            serde_json::json!({
                "aud": audience,
                "exp": now_secs + VAPID_TTL_SECS,
                "sub": subject,
            })
            .to_string()
            .as_bytes(),
        );
        let signing_input = format!("{header}.{claims}");
        let signature = self
            .key
            .sign(&SystemRandom::new(), signing_input.as_bytes())
            .map_err(|_| anyhow::anyhow!("VAPID signing failed"))?;
        Ok(format!(
            "vapid t={signing_input}.{}, k={}",
            b64url(signature.as_ref()),
            self.public
        ))
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let mut ctx = ring::hmac::Context::with_key(&key);
    for part in parts {
        ctx.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

/// RFC 8291 §3.4 / RFC 8188: the `aes128gcm` body for `plaintext`, given
/// the ECDH secret, both public keys, the auth secret and the salt.
///
/// # Errors
///
/// Returns an error if the plaintext does not fit one record or the cipher
/// fails.
pub fn encrypt_with(
    ecdh_secret: &[u8],
    ua_public: &[u8],
    as_public: &[u8],
    auth_secret: &[u8],
    salt: &[u8; 16],
    plaintext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(plaintext.len() <= MAX_PAYLOAD, "push payload too large");
    // PRK_key = HMAC(auth_secret, ecdh_secret)
    let prk_key = hmac_sha256(auth_secret, &[ecdh_secret]);
    // IKM = HMAC(PRK_key, "WebPush: info" || 0x00 || ua_public || as_public || 0x01)
    let ikm = hmac_sha256(&prk_key, &[b"WebPush: info\0", ua_public, as_public, &[1]]);
    // PRK = HMAC(salt, IKM); CEK and NONCE are its first 16 / 12 bytes of
    // HKDF-Expand with the RFC 8188 info strings.
    let prk = hmac_sha256(salt, &[&ikm]);
    let cek = hmac_sha256(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]]);
    let nonce = hmac_sha256(&prk, &[b"Content-Encoding: nonce\0", &[1]]);

    let key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &cek[..16])
            .map_err(|_| anyhow::anyhow!("bad content encryption key"))?,
    );
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&nonce[..12]);
    // The single (last) record ends with the 0x02 padding delimiter.
    let mut record = plaintext.to_vec();
    record.push(2);
    key.seal_in_place_append_tag(
        ring::aead::Nonce::assume_unique_for_key(nonce_bytes),
        ring::aead::Aad::empty(),
        &mut record,
    )
    .map_err(|_| anyhow::anyhow!("push encryption failed"))?;

    let id_len = u8::try_from(as_public.len()).map_err(|_| anyhow::anyhow!("key id too long"))?;
    let mut body = Vec::with_capacity(16 + 4 + 1 + as_public.len() + record.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(id_len);
    body.extend_from_slice(as_public);
    body.extend_from_slice(&record);
    Ok(body)
}

/// Encrypt `plaintext` for a subscription with a fresh ephemeral key and
/// salt (RFC 8291).
///
/// # Errors
///
/// Returns an error for an invalid subscription key or a cipher failure.
pub fn encrypt(ua_public: &[u8], auth_secret: &[u8], plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
    let rng = SystemRandom::new();
    let private = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
        .map_err(|_| anyhow::anyhow!("generating an ECDH key failed"))?;
    let as_public = private
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("computing an ECDH public key failed"))?;
    let mut salt = [0u8; 16];
    rng.fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("no randomness for the salt"))?;
    let secret = agree_ephemeral(
        private,
        &UnparsedPublicKey::new(&ECDH_P256, ua_public),
        |s| s.to_vec(),
    )
    .map_err(|_| anyhow::anyhow!("invalid subscription key"))?;
    encrypt_with(
        &secret,
        ua_public,
        as_public.as_ref(),
        auth_secret,
        &salt,
        plaintext,
    )
}

/// Fit an IRC line into a push: drop message tags other than `msgid` (and
/// then the text's tail) until it fits [`MAX_PAYLOAD`].
#[must_use]
pub fn fit_payload(line: &str) -> String {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.len() <= MAX_PAYLOAD {
        return line.to_owned();
    }
    let (tags, rest) = match line.strip_prefix('@').and_then(|l| l.split_once(' ')) {
        Some((tags, rest)) => (Some(tags), rest),
        None => (None, line),
    };
    let msgid = tags.and_then(|t| t.split(';').find(|t| t.starts_with("msgid=")));
    let mut out = match msgid {
        Some(m) => format!("@{m} {rest}"),
        None => rest.to_owned(),
    };
    if out.len() > MAX_PAYLOAD {
        let mut cut = MAX_PAYLOAD;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

/// Whether a message text may trigger a push: plain text and `/me`
/// actions, not other CTCP requests.
#[must_use]
pub fn pushable(text: &str) -> bool {
    !text.starts_with('\u{1}') || text.starts_with("\u{1}ACTION ")
}

/// Whether `text` mentions `nick` as a whole word (case-insensitive).
#[must_use]
pub fn mentions(text: &str, nick: &str) -> bool {
    mentions_folded(&mention_text(text).to_lowercase(), &nick.to_lowercase())
}

/// What a message says, for mention matching: the text of a `/me` without
/// its CTCP framing.
#[must_use]
pub fn mention_text(text: &str) -> &str {
    text.strip_prefix("\u{1}ACTION ")
        .map_or(text, |t| t.strip_suffix('\u{1}').unwrap_or(t))
}

/// Whether `hay` contains `needle` as a whole word; both already folded
/// the same way (the server's casemapping).
#[must_use]
pub fn mentions_folded(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let is_nick_char = |c: char| {
        c.is_alphanumeric()
            || matches!(
                c,
                '[' | ']' | '\\' | '`' | '_' | '^' | '{' | '|' | '}' | '-'
            )
    };
    let mut start = 0;
    while let Some(pos) = hay[start..].find(needle) {
        let at = start + pos;
        let end = at + needle.len();
        let before_ok = hay[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !is_nick_char(c));
        let after_ok = hay[end..].chars().next().is_none_or(|c| !is_nick_char(c));
        if before_ok && after_ok {
            return true;
        }
        start = at + needle.len().max(1);
        while !hay.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

/// What a delivery attempt found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Accepted by the push service.
    Delivered,
    /// The subscription no longer exists (404/410): drop it.
    Gone,
    /// Any other failure (kept; retried with the next message).
    Failed,
}

/// The push subscriptions and their policy.
#[derive(Debug)]
pub struct WebPush {
    config: RwLock<WebPushConfig>,
    vapid: RwLock<Option<Arc<Vapid>>>,
    /// Folded account → its subscriptions.
    subs: DashMap<String, Vec<Subscription>>,
    /// Per-account push windows (epoch ms).
    windows: DashMap<String, VecDeque<u64>>,
    /// Concurrent deliveries in flight.
    inflight: Arc<tokio::sync::Semaphore>,
    /// Deliveries admitted (in flight or waiting for a slot); further ones
    /// are dropped instead of queueing without bound.
    admitted: Arc<tokio::sync::Semaphore>,
    /// Serialises every subscription change together with its persistence,
    /// so memory and the database apply them in the same order.
    mutation: parking_lot::Mutex<()>,
}

impl Default for WebPush {
    fn default() -> Self {
        Self {
            config: RwLock::new(WebPushConfig::default()),
            vapid: RwLock::new(None),
            subs: DashMap::new(),
            windows: DashMap::new(),
            inflight: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT)),
            admitted: Arc::new(tokio::sync::Semaphore::new(MAX_ADMITTED)),
            mutation: parking_lot::Mutex::new(()),
        }
    }
}

impl WebPush {
    /// Replace the policy (config apply / REHASH).
    pub fn set_config(&self, config: WebPushConfig) {
        *self.config.write() = config;
    }

    /// The current policy.
    #[must_use]
    pub fn config(&self) -> WebPushConfig {
        self.config.read().clone()
    }

    /// Install the VAPID key.
    pub fn set_vapid(&self, vapid: Vapid) {
        *self.vapid.write() = Some(Arc::new(vapid));
    }

    /// The VAPID key, once installed.
    #[must_use]
    pub fn vapid(&self) -> Option<Arc<Vapid>> {
        self.vapid.read().clone()
    }

    /// Whether Web Push is offered: enabled, with a key.
    #[must_use]
    pub fn available(&self) -> bool {
        self.config.read().enabled && self.vapid.read().is_some()
    }

    /// Hold while changing subscriptions and persisting the change.
    pub fn lock(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.mutation.lock()
    }

    /// Validate a registration (or renewal) of `account`'s subscription
    /// without applying it: the subscription to store.
    ///
    /// # Errors
    ///
    /// Returns why the subscription was refused.
    pub fn prepare(
        &self,
        account: &str,
        endpoint: &str,
        keys: &str,
        now_ms: u64,
    ) -> Result<Subscription, RegisterError> {
        if !valid_endpoint(endpoint) {
            return Err(RegisterError::Invalid);
        }
        let (p256dh, auth) = parse_keys(keys).ok_or(RegisterError::Invalid)?;
        let max = self.config.read().max_subscriptions;
        let live = self.subs.get(account).map_or(0, |list| {
            list.iter()
                .filter(|s| s.endpoint != endpoint && !expired(s, now_ms))
                .count()
        });
        if live >= max {
            return Err(RegisterError::TooMany);
        }
        // `updated_ms` is also the registration's generation (what a
        // stale delivery or expiry checks before removing it): a renewal
        // within the same millisecond still gets a later one. Prepared
        // and committed under `lock()`, so this cannot race.
        let previous = self
            .subs
            .get(account)
            .and_then(|list| {
                list.iter()
                    .filter(|s| s.endpoint == endpoint)
                    .map(|s| s.updated_ms)
                    .max()
            })
            .unwrap_or(0);
        Ok(Subscription {
            endpoint: endpoint.to_owned(),
            p256dh,
            auth,
            updated_ms: now_ms.max(previous.saturating_add(1)),
            account_created: 0,
        })
    }

    /// Apply a prepared registration (after it was persisted); expired
    /// subscriptions of the account go with it.
    pub fn commit(&self, account: &str, sub: Subscription) {
        let now_ms = sub.updated_ms;
        // The endpoint moves to `account`: one browser subscription
        // belongs to the account that registered it last.
        let others: Vec<String> = self
            .subs
            .iter()
            .filter(|e| e.key() != account && e.value().iter().any(|s| s.endpoint == sub.endpoint))
            .map(|e| e.key().clone())
            .collect();
        for other in others {
            self.remove(&other, &sub.endpoint, None);
        }
        let mut list = self.subs.entry(account.to_owned()).or_default();
        list.retain(|s| s.endpoint != sub.endpoint && !expired(s, now_ms));
        list.push(sub);
    }

    /// Restore a persisted subscription (no limits applied).
    pub fn restore(&self, account: &str, sub: Subscription) {
        let mut list = self.subs.entry(account.to_owned()).or_default();
        list.retain(|s| s.endpoint != sub.endpoint);
        list.push(sub);
    }

    /// Remove one subscription — only the registration made at
    /// `generation` (its `updated_ms`) when given, so a stale clean-up
    /// cannot remove a renewal. Whether it was removed.
    pub fn remove(&self, account: &str, endpoint: &str, generation: Option<u64>) -> bool {
        let removed = self.subs.get_mut(account).is_some_and(|mut list| {
            let before = list.len();
            list.retain(|s| {
                s.endpoint != endpoint || generation.is_some_and(|g| s.updated_ms != g)
            });
            list.len() != before
        });
        // Only if still empty: a registration may have arrived meanwhile.
        self.subs.remove_if(account, |_, list| list.is_empty());
        removed
    }

    /// Whether `account` still holds the registration of `endpoint` made
    /// at `generation`.
    #[must_use]
    pub fn is_current(&self, account: &str, endpoint: &str, generation: u64) -> bool {
        self.subs.get(account).is_some_and(|list| {
            list.iter()
                .any(|s| s.endpoint == endpoint && s.updated_ms == generation)
        })
    }

    /// Remove every subscription of `account`; returns their endpoints.
    pub fn forget_account(&self, account: &str) -> Vec<String> {
        self.windows.remove(account);
        self.subs
            .remove(account)
            .map(|(_, list)| list.into_iter().map(|s| s.endpoint).collect())
            .unwrap_or_default()
    }

    /// `account`'s live subscriptions.
    #[must_use]
    pub fn subscriptions(&self, account: &str) -> Vec<Subscription> {
        self.subs
            .get(account)
            .map(|l| l.clone())
            .unwrap_or_default()
    }

    /// Whether any account has a subscription (cheap pre-check for the
    /// channel-mention scan).
    #[must_use]
    pub fn any(&self) -> bool {
        !self.subs.is_empty()
    }

    /// Whether `account` has a subscription.
    #[must_use]
    pub fn has(&self, account: &str) -> bool {
        self.subs.contains_key(account)
    }

    /// The subscriptions to push one message to for `account`, counted
    /// against its rate limit (empty when over it); expired ones are
    /// returned separately for removal.
    pub fn take_targets(
        &self,
        account: &str,
        now_ms: u64,
    ) -> (Vec<Subscription>, Vec<Subscription>) {
        let Some(list) = self.subs.get(account).map(|l| l.clone()) else {
            return (Vec::new(), Vec::new());
        };
        let (expired, live): (Vec<_>, Vec<_>) = list.into_iter().partition(|s| expired(s, now_ms));
        if live.is_empty() {
            return (live, expired);
        }
        let limit = self.config.read().pushes_per_minute as usize;
        let mut window = self.windows.entry(account.to_owned()).or_default();
        while window
            .front()
            .is_some_and(|&t| now_ms.saturating_sub(t) >= 60_000)
        {
            window.pop_front();
        }
        if window.len() >= limit {
            return (Vec::new(), expired);
        }
        window.push_back(now_ms);
        (live, expired)
    }

    /// The delivery semaphore.
    #[must_use]
    pub fn inflight(&self) -> Arc<tokio::sync::Semaphore> {
        self.inflight.clone()
    }

    /// Admit one delivery, or `None` when [`MAX_ADMITTED`] are already
    /// waiting or in flight (the push is dropped).
    #[must_use]
    pub fn admit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.admitted.clone().try_acquire_owned().ok()
    }
}

/// Encrypt and POST `payload` to one subscription.
pub async fn deliver(vapid: &Vapid, subject: &str, sub: &Subscription, payload: &str) -> Outcome {
    let body = match encrypt(&sub.p256dh, &sub.auth, payload.as_bytes()) {
        Ok(body) => body,
        Err(err) => {
            tracing::warn!(%err, "webpush: encrypting a push failed");
            return Outcome::Failed;
        }
    };
    let now_secs = crate::state::now_millis() / 1000;
    let authorization = match vapid.authorization(&sub.endpoint, subject, now_secs) {
        Ok(a) => a,
        Err(err) => {
            tracing::warn!(%err, "webpush: signing a push failed");
            return Outcome::Failed;
        }
    };
    let ttl = PUSH_TTL_SECS.to_string();
    let response = crate::netclient::request_public(
        "POST",
        &sub.endpoint,
        &[
            ("Authorization", &authorization),
            ("Content-Encoding", "aes128gcm"),
            ("Content-Type", "application/octet-stream"),
            ("TTL", &ttl),
            ("Urgency", "high"),
        ],
        Some(&body),
        crate::netclient::Limits {
            timeout: std::time::Duration::from_secs(15),
            max_body: 64 * 1024,
        },
    )
    .await;
    match response {
        Ok(r) if r.is_success() => Outcome::Delivered,
        Ok(r) if matches!(r.status, 404 | 410) => Outcome::Gone,
        Ok(r) => {
            tracing::debug!(status = r.status, "webpush: push service refused a push");
            Outcome::Failed
        }
        Err(err) => {
            tracing::debug!(%err, "webpush: push delivery failed");
            Outcome::Failed
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};

    /// Decrypt an `aes128gcm` push the way a browser does (RFC 8291 from
    /// the receiving side).
    fn decrypt(
        body: &[u8],
        ua_private: EphemeralPrivateKey,
        ua_public: &[u8],
        auth: &[u8],
    ) -> Vec<u8> {
        let salt: [u8; 16] = body[..16].try_into().unwrap();
        assert_eq!(u32::from_be_bytes(body[16..20].try_into().unwrap()), 4096);
        let id_len = body[20] as usize;
        let as_public = &body[21..21 + id_len];
        let secret = agree_ephemeral(
            ua_private,
            &UnparsedPublicKey::new(&ECDH_P256, as_public),
            |s| s.to_vec(),
        )
        .unwrap();
        let prk_key = hmac_sha256(auth, &[&secret]);
        let ikm = hmac_sha256(&prk_key, &[b"WebPush: info\0", ua_public, as_public, &[1]]);
        let prk = hmac_sha256(&salt, &[&ikm]);
        let cek = hmac_sha256(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]]);
        let nonce = hmac_sha256(&prk, &[b"Content-Encoding: nonce\0", &[1]]);
        let key = ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &cek[..16]).unwrap(),
        );
        let mut record = body[21 + id_len..].to_vec();
        let plain = key
            .open_in_place(
                ring::aead::Nonce::assume_unique_for_key(nonce[..12].try_into().unwrap()),
                ring::aead::Aad::empty(),
                &mut record,
            )
            .unwrap();
        assert_eq!(plain.last(), Some(&2), "last-record delimiter");
        plain[..plain.len() - 1].to_vec()
    }

    #[test]
    fn pushes_decrypt_on_the_receiving_side() {
        let rng = SystemRandom::new();
        let ua_private = EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap();
        let ua_public = ua_private.compute_public_key().unwrap().as_ref().to_vec();
        let auth = [7u8; 16];
        let line = "@msgid=abc :bob!b@host PRIVMSG alice :hi there";
        let body = encrypt(&ua_public, &auth, line.as_bytes()).unwrap();
        assert_eq!(body.len(), 16 + 4 + 1 + 65 + line.len() + 1 + 16);
        assert!(!body.windows(5).any(|w| w == b"hi th"), "ciphertext only");
        assert_eq!(
            decrypt(&body, ua_private, &ua_public, &auth),
            line.as_bytes()
        );
    }

    #[test]
    fn a_wrong_auth_secret_cannot_decrypt() {
        let rng = SystemRandom::new();
        let ua_private = EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap();
        let ua_public = ua_private.compute_public_key().unwrap().as_ref().to_vec();
        let body = encrypt(&ua_public, &[1; 16], b"x").unwrap();
        let result =
            std::panic::catch_unwind(move || decrypt(&body, ua_private, &ua_public, &[2; 16]));
        assert!(result.is_err());
    }

    #[test]
    fn vapid_tokens_verify_with_the_advertised_key() {
        let (vapid, generated) = Vapid::load_or_generate(None).unwrap();
        let pkcs8 = generated.unwrap();
        let (again, none) = Vapid::load_or_generate(Some(&pkcs8)).unwrap();
        assert!(none.is_none());
        assert_eq!(again.public_key(), vapid.public_key());

        let header = vapid
            .authorization(
                "https://push.example.net:8443/send/abc?x=1",
                "mailto:ops@example.org",
                1_000,
            )
            .unwrap();
        let rest = header.strip_prefix("vapid t=").unwrap();
        let (jwt, k) = rest.split_once(", k=").unwrap();
        assert_eq!(k, vapid.public_key());
        let (signed, signature) = jwt.rsplit_once('.').unwrap();
        let public = unb64url(k).unwrap();
        assert_eq!(public.len(), 65);
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &public)
            .verify(signed.as_bytes(), &unb64url(signature).unwrap())
            .unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&unb64url(signed.split('.').nth(1).unwrap()).unwrap()).unwrap();
        assert_eq!(claims["aud"], "https://push.example.net:8443");
        assert_eq!(claims["exp"], 1_000 + VAPID_TTL_SECS);
        assert_eq!(claims["sub"], "mailto:ops@example.org");
    }

    /// A real P-256 public key (uncompressed point).
    fn ua_point() -> Vec<u8> {
        let rng = SystemRandom::new();
        EphemeralPrivateKey::generate(&ECDH_P256, &rng)
            .unwrap()
            .compute_public_key()
            .unwrap()
            .as_ref()
            .to_vec()
    }

    #[test]
    fn keys_and_endpoints_are_validated() {
        let p = b64url(&ua_point());
        let a = b64url(&[9u8; 16]);
        assert!(parse_keys(&format!("p256dh={p};auth={a}")).is_some());
        assert!(parse_keys(&format!("auth={a};p256dh={p};extra=1")).is_some());
        assert!(parse_keys(&format!("p256dh={p}")).is_none());
        assert!(parse_keys(&format!("p256dh={a};auth={a}")).is_none());
        // The right length and prefix, but not a point on the curve.
        let zero = b64url(&{
            let mut z = [0u8; 65];
            z[0] = 4;
            z
        });
        assert!(parse_keys(&format!("p256dh={zero};auth={a}")).is_none());
        assert!(valid_endpoint("https://fcm.googleapis.com/fcm/send/xyz"));
        assert!(!valid_endpoint("http://push.example/x"));
        assert!(!valid_endpoint("https:// x"));
        assert!(!valid_endpoint("file:///etc/passwd"));
    }

    #[test]
    fn registrations_are_bounded_renewed_and_rate_limited() {
        let push = WebPush::default();
        push.set_config(WebPushConfig {
            max_subscriptions: 2,
            pushes_per_minute: 2,
            ..WebPushConfig::default()
        });
        let keys = format!("p256dh={};auth={}", b64url(&ua_point()), b64url(&[9u8; 16]));
        let register = |endpoint: &str, now: u64| {
            push.prepare("alice", endpoint, &keys, now)
                .map(|sub| push.commit("alice", sub))
        };
        register("https://a.example/1", 1).unwrap();
        register("https://a.example/2", 1).unwrap();
        assert_eq!(
            register("https://a.example/3", 1),
            Err(RegisterError::TooMany)
        );
        // Re-registering an endpoint replaces it.
        register("https://a.example/1", 5).unwrap();
        assert_eq!(push.subscriptions("alice").len(), 2);
        assert_eq!(push.take_targets("alice", 10).0.len(), 2);
        assert_eq!(push.take_targets("alice", 11).0.len(), 2);
        assert!(push.take_targets("alice", 12).0.is_empty(), "rate limited");
        assert_eq!(push.take_targets("alice", 60_011).0.len(), 2);
        // Stale subscriptions are handed back for removal, with the
        // registration they were observed at.
        let (live, expired) = push.take_targets("alice", 2 + SUBSCRIPTION_TTL_MS);
        assert_eq!(live.len(), 1);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].endpoint, "https://a.example/2");
        // An expired slot does not count against the limit.
        register("https://a.example/3", 2 + SUBSCRIPTION_TTL_MS).unwrap();
        assert_eq!(push.subscriptions("alice").len(), 2, "the expired one went");
        // A clean-up of an older registration leaves a renewal alone.
        assert!(!push.remove("alice", "https://a.example/1", Some(1)));
        assert!(push.is_current("alice", "https://a.example/1", 5));
        // A renewal within the same millisecond is still a new generation.
        register("https://a.example/1", 5).unwrap();
        assert!(!push.is_current("alice", "https://a.example/1", 5));
        assert!(push.is_current("alice", "https://a.example/1", 6));
        assert!(!push.remove("alice", "https://a.example/1", Some(5)));
        assert!(push.remove("alice", "https://a.example/1", None));
        assert!(!push.remove("alice", "https://a.example/1", None));
        assert_eq!(
            push.forget_account("alice"),
            vec!["https://a.example/3".to_owned()]
        );
        assert!(!push.any());
    }

    #[test]
    fn mentions_are_whole_words() {
        assert!(mentions("hey alice, look", "Alice"));
        assert!(mentions("ALICE: ping", "alice"));
        assert!(mentions("@alice", "alice"));
        assert!(!mentions("malice aforethought", "alice"));
        assert!(!mentions("alice_ is someone else", "alice"));
        assert!(mentions("ok [m]", "[m]"));
        assert!(!mentions("anything", ""));
        // A `/me` is matched on its text, not on the CTCP verb.
        assert!(!mentions("\u{1}ACTION waves\u{1}", "action"));
        assert!(mentions("\u{1}ACTION waves at alice\u{1}", "alice"));
        // Folded with the server's casemapping, `{m}` is the nick `[m]`.
        let fold = |s: &str| crate::casemap::CaseMapping::Rfc1459.fold(s);
        assert!(mentions_folded(&fold("hey {m}"), &fold("[m]")));
        assert!(mentions_folded(&fold("hey [M]"), &fold("[m]")));
    }

    #[test]
    fn payloads_fit_one_record() {
        let short = "@time=x;msgid=m :a PRIVMSG b :hi";
        assert_eq!(fit_payload(short), short);
        let long = format!(
            "@time=x;+huge={};msgid=m :a PRIVMSG b :hi",
            "y".repeat(5000)
        );
        assert_eq!(fit_payload(&long), "@msgid=m :a PRIVMSG b :hi");
        let huge = format!(":a PRIVMSG b :{}", "é".repeat(4000));
        let fitted = fit_payload(&huge);
        assert!(fitted.len() <= MAX_PAYLOAD);
    }
}
