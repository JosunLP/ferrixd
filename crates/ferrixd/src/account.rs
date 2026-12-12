//! Account store: authentication material for SASL.
//!
//! Passwords are stored only as Argon2id PHC hashes (memory-hard, salted), never
//! in plaintext, and verified in constant time. The live store is in-memory,
//! seeded from configuration and from accounts users registered themselves
//! (those are persisted — see [`crate::chanreg`]). `EXTERNAL` (client-certificate)
//! auth maps a SHA-256 certificate fingerprint to an account.
//!
//! Account names are matched case-insensitively via the configured
//! [`crate::casemap::CaseMapping`].

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use dashmap::DashMap;
use subtle::ConstantTimeEq;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::casemap::CaseMapping;
use crate::passkey::Credential;
use crate::scram::{self, ScramCreds};

/// PBKDF2 iterations for SCRAM credential derivation.
const SCRAM_ITERATIONS: u32 = crate::scram::DEFAULT_ITERATIONS;

/// Most client-certificate fingerprints one account may register itself.
pub const MAX_FINGERPRINTS: usize = 16;

/// One account's stored credentials.
#[derive(Debug, Clone)]
struct Account {
    /// The canonical display name (preserving case).
    display: String,
    /// Argon2id PHC hash of the password, if password login is allowed.
    password_hash: Option<String>,
    /// SCRAM-SHA-256 credentials (only when seeded from a plaintext password).
    scram: Option<ScramCreds>,
    /// SHA-256 certificate fingerprints (lowercase hex) permitted for EXTERNAL.
    fingerprints: Vec<String>,
    /// Self-managed (created by `REGISTER`, synced over S2S, changeable with
    /// `ACCOUNT`) rather than seeded from the config, which stays read-only
    /// from IRC.
    managed: bool,
    /// Contact address, if one was given.
    email: Option<String>,
    /// Whether the account may log in. `false` only while a `REGISTER` waits
    /// for its `VERIFY`.
    verified: bool,
    /// An outstanding verification code.
    pending: Option<PendingVerification>,
    /// Creation time (epoch ms).
    created_ms: u64,
    /// Last change (epoch ms) — the S2S sync's last-writer-wins clock.
    updated_ms: u64,
    /// Registered passkeys (WebAuthn).
    passkeys: Vec<Credential>,
    /// The WebAuthn user handle (base64url), fixed at the first passkey.
    user_handle: Option<String>,
    /// Profile fields (`draft/metadata-2` keys bound to the account).
    profile: BTreeMap<String, String>,
    /// "Stay logged in" tokens (hashes only), see [`LoginToken`].
    login_tokens: Vec<LoginToken>,
    /// Login tokens revoked while they were still valid, see [`RevokedToken`].
    revoked_tokens: Vec<RevokedToken>,
    /// Login tokens issued at or before this time (epoch ms) are void.
    tokens_floor_ms: u64,
    /// Login tokens of an earlier generation are void.
    tokens_gen: u64,
    /// The generations `tokens_gen` supersedes (see
    /// [`AccountRecord::tokens_gen_seen`]).
    tokens_gen_seen: Vec<u64>,
    /// This process's revision of the entry: new on every change, also on
    /// a merge that leaves `updated_ms` (the order of account edits) alone.
    /// Rollbacks compare it to tell whether anything changed in between.
    rev: u64,
}

/// The next entry revision ([`Account::rev`]).
fn next_rev() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl Account {
    fn seeded(display: &str) -> Self {
        Self {
            display: display.to_owned(),
            password_hash: None,
            scram: None,
            fingerprints: Vec::new(),
            managed: false,
            email: None,
            verified: true,
            pending: None,
            created_ms: 0,
            updated_ms: 0,
            passkeys: Vec::new(),
            user_handle: None,
            profile: BTreeMap::new(),
            login_tokens: Vec::new(),
            revoked_tokens: Vec::new(),
            tokens_floor_ms: 0,
            tokens_gen: 0,
            tokens_gen_seen: Vec::new(),
            rev: next_rev(),
        }
    }

    fn to_record(&self) -> AccountRecord {
        AccountRecord {
            display: self.display.clone(),
            password_hash: self.password_hash.clone(),
            scram: self.scram.clone(),
            fingerprints: self.fingerprints.clone(),
            email: self.email.clone(),
            verified: self.verified,
            pending: self.pending.clone(),
            created_ms: self.created_ms,
            updated_ms: self.updated_ms,
            passkeys: self.passkeys.clone(),
            user_handle: self.user_handle.clone(),
            profile: self.profile.clone(),
            login_tokens: self.login_tokens.clone(),
            revoked_tokens: self.revoked_tokens.clone(),
            tokens_floor_ms: self.tokens_floor_ms,
            tokens_gen: self.tokens_gen,
            tokens_gen_seen: self.tokens_gen_seen.clone(),
        }
    }

    fn from_record(record: AccountRecord) -> Self {
        Self {
            display: record.display,
            password_hash: record.password_hash,
            scram: record.scram,
            fingerprints: record.fingerprints,
            managed: true,
            email: record.email,
            verified: record.verified,
            pending: record.pending,
            created_ms: record.created_ms,
            updated_ms: record.updated_ms,
            passkeys: record.passkeys,
            user_handle: record.user_handle,
            profile: record.profile,
            login_tokens: record.login_tokens,
            revoked_tokens: record.revoked_tokens,
            tokens_floor_ms: record.tokens_floor_ms,
            tokens_gen: record.tokens_gen,
            tokens_gen_seen: record.tokens_gen_seen,
            rev: next_rev(),
        }
    }
}

/// An outstanding e-mail verification (`VERIFY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingVerification {
    /// SHA-256 (hex) of the code — the code itself is never stored.
    pub code_hash: String,
    /// When the code (and, for a fresh registration, the account) lapses.
    pub expires_ms: u64,
    /// For an `ACCOUNT EMAIL` change: the address that becomes the account's
    /// once verified. `None` for a registration.
    pub new_email: Option<String>,
}

/// The portable form of a self-managed account: what persistence stores and
/// what the S2S account sync carries.
#[derive(Debug, Clone, Default)]
pub struct AccountRecord {
    /// Display name.
    pub display: String,
    /// Argon2id PHC hash.
    pub password_hash: Option<String>,
    /// SCRAM-SHA-256 credentials.
    pub scram: Option<ScramCreds>,
    /// Client-certificate fingerprints for SASL EXTERNAL (lowercase hex).
    pub fingerprints: Vec<String>,
    /// Contact address.
    pub email: Option<String>,
    /// Whether the account may log in.
    pub verified: bool,
    /// Outstanding verification.
    pub pending: Option<PendingVerification>,
    /// Creation time (epoch ms).
    pub created_ms: u64,
    /// Last change (epoch ms).
    pub updated_ms: u64,
    /// Registered passkeys.
    pub passkeys: Vec<Credential>,
    /// WebAuthn user handle (base64url).
    pub user_handle: Option<String>,
    /// Profile fields.
    pub profile: BTreeMap<String, String>,
    /// "Stay logged in" tokens.
    pub login_tokens: Vec<LoginToken>,
    /// Login tokens revoked before they expired (synced, so a linked server
    /// that saved an unrelated change meanwhile cannot bring one back).
    pub revoked_tokens: Vec<RevokedToken>,
    /// Login tokens issued at or before this time (epoch ms) are void, on
    /// every server: set by a password change, a credential removal and
    /// `REVOKE *` (which also covers tokens issued on a linked server that
    /// this one has not seen yet), and raised when a revocation no longer
    /// fits [`MAX_REVOKED_TOKENS`]. Synced as the later of both sides.
    pub tokens_floor_ms: u64,
    /// The login-token generation: a token issued in an earlier one is
    /// void. Raised by a password change, a credential removal and
    /// `REVOKE *`, and synced as the higher of both sides, so a token a
    /// linked server issued before it learnt of the raise ends however far
    /// its clock is ahead (the floor alone compares clocks).
    pub tokens_gen: u64,
    /// The generations `tokens_gen` supersedes (at most
    /// [`GEN_HISTORY`], the latest): a merge tells from them whether one
    /// side's generation already includes the other's invalidation, or the
    /// two invalidated independently (during a split) and a token either
    /// side issued since must end too.
    pub tokens_gen_seen: Vec<u64>,
}

/// A login token revoked before its expiry: the first 16 hex digits of its
/// hash, kept (and synced) until the token would have expired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedToken {
    /// The first 16 hex digits of the token's hash.
    pub id: String,
    /// When the token would have expired (epoch ms).
    pub expires_ms: u64,
    /// Revoked by value on a server that did not hold it: its issue time is
    /// unknown, so no floor is known to cover it. Kept until it expires; if
    /// it must make room, every token ends instead (a new generation).
    pub unheld: bool,
}

/// A long-lived login token ("stay logged in"): a client keeps the token
/// instead of the password and presents it as the SASL `PLAIN` (or HTTP
/// Basic) password. Only its SHA-256 is stored; it is revoked on its own,
/// with every other one on a password change, and with the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginToken {
    /// SHA-256 of the token, lowercase hex.
    pub hash: String,
    /// Issue time (epoch ms).
    pub created_ms: u64,
    /// Expiry (epoch ms).
    pub expires_ms: u64,
    /// The account's token generation it was issued in (see
    /// [`AccountRecord::tokens_gen`]).
    pub generation: u64,
}

/// The prefix that marks a login token where a password is expected.
pub const LOGIN_TOKEN_PREFIX: &str = "fxlt1.";
/// How long a login token is valid.
pub const LOGIN_TOKEN_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Most login tokens one account keeps; a new one replaces the oldest.
pub const MAX_LOGIN_TOKENS: usize = 10;

fn token_hash(token: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn encode_login_tokens(tokens: &[LoginToken]) -> String {
    tokens
        .iter()
        .map(|t| {
            format!(
                "{}:{}:{}:{}",
                t.hash, t.created_ms, t.expires_ms, t.generation
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_login_tokens(value: &str) -> Vec<LoginToken> {
    value
        .split(',')
        .filter_map(|entry| {
            let mut parts = entry.split(':');
            let hash = parts.next()?;
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(LoginToken {
                hash: hash.to_ascii_lowercase(),
                created_ms: parts.next()?.parse().ok()?,
                expires_ms: parts.next()?.parse().ok()?,
                generation: parts.next().map_or(Some(0), |g| g.parse().ok())?,
            })
        })
        .take(MAX_LOGIN_TOKENS)
        .collect()
}

/// Most revocations an account remembers (the ones expiring last are kept).
pub const MAX_REVOKED_TOKENS: usize = 32;

/// How far ahead of this server's clock a linked server's clock may run
/// for a revocation of a token this server does not hold to outlast the
/// token: such a revocation ([`RevokedToken::unheld`]) is kept until this
/// long past a lifetime from now.
pub const MAX_CLOCK_SKEW_MS: u64 = 24 * 60 * 60 * 1000;

fn token_id(hash: &str) -> &str {
    hash.get(..16).unwrap_or(hash)
}

fn encode_revoked(list: &[RevokedToken]) -> String {
    list.iter()
        .map(|r| {
            if r.unheld {
                format!("{}:{}:u", r.id, r.expires_ms)
            } else {
                format!("{}:{}", r.id, r.expires_ms)
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_revoked(value: &str) -> Vec<RevokedToken> {
    value
        .split(',')
        .filter_map(|entry| {
            let (id, rest) = entry.split_once(':')?;
            if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let (expires, unheld) = match rest.strip_suffix(":u") {
                Some(expires) => (expires, true),
                None => (rest, false),
            };
            Some(RevokedToken {
                id: id.to_ascii_lowercase(),
                expires_ms: expires.parse().ok()?,
                unheld,
            })
        })
        .take(MAX_REVOKED_TOKENS)
        .collect()
}

/// Drop elapsed and duplicate revocations and keep at most
/// [`MAX_REVOKED_TOKENS`] (those that stay relevant longest). A revocation
/// that no longer fits is not forgotten: the floor rises past the token's
/// issue time instead, which voids it (and every older token) for good. An
/// [unheld](RevokedToken::unheld) one has no known issue time: it is never
/// read as covered by the floor, makes room last, and if it must, every
/// token ends (a new generation, the same on every server).
fn prune_revoked(record: &mut AccountRecord, now_ms: u64) {
    let list = &mut record.revoked_tokens;
    // A marker outlives its token by the clock difference two linked servers
    // may have (each up to `MAX_CLOCK_SKEW_MS` off): a fast server must not
    // drop it while a slow one still reads the token as unexpired.
    list.retain(|r| r.expires_ms.saturating_add(2 * MAX_CLOCK_SKEW_MS) > now_ms);
    // One entry per token: the latest expiry, unheld only if every entry
    // for it is (a server that held it knew its issue time).
    list.sort_by(|a, b| a.id.cmp(&b.id).then(b.expires_ms.cmp(&a.expires_ms)));
    list.dedup_by(|later, kept| {
        if later.id != kept.id {
            return false;
        }
        kept.unheld &= later.unheld;
        true
    });
    list.sort_by(|a, b| {
        b.unheld
            .cmp(&a.unheld)
            .then(b.expires_ms.cmp(&a.expires_ms))
            .then(a.id.cmp(&b.id))
    });
    let mut void_all = None;
    for dropped in list.drain(list.len().min(MAX_REVOKED_TOKENS)..) {
        if dropped.unheld {
            void_all.get_or_insert(dropped.id);
        } else {
            // Every token lives exactly LOGIN_TOKEN_TTL_MS: this is its
            // issue time.
            record.tokens_floor_ms = record
                .tokens_floor_ms
                .max(dropped.expires_ms.saturating_sub(LOGIN_TOKEN_TTL_MS));
        }
    }
    let floor = record.tokens_floor_ms;
    record
        .revoked_tokens
        .retain(|r| r.unheld || r.expires_ms.saturating_sub(LOGIN_TOKEN_TTL_MS) > floor);
    if let Some(id) = void_all {
        // Derived from what was dropped, so every server that drops the
        // same revocation lands on the same generation.
        let low = id.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
        record.tokens_gen_seen.push(record.tokens_gen);
        cap_gen_history(&mut record.tokens_gen_seen);
        record.tokens_gen =
            (((record.tokens_gen >> 32) + 1) << 32) | ((low ^ record.tokens_gen) & 0xffff_ffff);
        record.login_tokens.clear();
        // The floor moves with it, as for any invalidation: a merge reads an
        // old floor as evidence that a peer already saw this generation (see
        // `merge_generations_at`), and the token the dropped marker named
        // must end on every server, not be kept as a known ancestor's.
        record.tokens_floor_ms = record.tokens_floor_ms.max(now_ms);
    }
}

/// Remember the still-valid tokens of `before` that `record` no longer has
/// as revoked, and drop tokens a revocation or the floor voids.
fn note_revocations(before: &[LoginToken], record: &mut AccountRecord, now_ms: u64) {
    for token in before {
        // A token expired here may still be live on a server whose clock
        // runs behind: its revocation is kept for as long as pruning would.
        if token.expires_ms.saturating_add(2 * MAX_CLOCK_SKEW_MS) > now_ms
            && token.created_ms > record.tokens_floor_ms
            && generation_current(token.generation, record.tokens_gen)
            && !record.login_tokens.iter().any(|t| t.hash == token.hash)
        {
            record.revoked_tokens.push(RevokedToken {
                id: token_id(&token.hash).to_owned(),
                // Issue time + lifetime, which pruning reads the issue time
                // back from (a token moved past a floor expires earlier).
                expires_ms: token.expires_ms.max(token.created_ms + LOGIN_TOKEN_TTL_MS),
                unheld: false,
            });
        }
    }
    prune_revoked(record, now_ms);
    drop_void_tokens(record);
}

/// Drop the tokens of `record` that its floor, generation or revocations
/// void.
fn drop_void_tokens(record: &mut AccountRecord) {
    let revoked = &record.revoked_tokens;
    let floor = record.tokens_floor_ms;
    let generation = record.tokens_gen;
    record.login_tokens.retain(|t| {
        t.created_ms > floor
            && generation_current(t.generation, generation)
            && !revoked.iter().any(|r| r.id == token_id(&t.hash))
    });
}

/// Keep the newest [`MAX_LOGIN_TOKENS`] tokens, in an order every server
/// agrees on (issue time, then hash), so two merges of the same token sets
/// keep the same ones.
fn cap_login_tokens(tokens: &mut Vec<LoginToken>) {
    tokens.sort_by(|a, b| a.created_ms.cmp(&b.created_ms).then(a.hash.cmp(&b.hash)));
    let excess = tokens.len().saturating_sub(MAX_LOGIN_TOKENS);
    tokens.drain(..excess);
}

/// A token generation counts invalidations in its high 32 bits; the low 32
/// bits (random) tell apart invalidations two servers made independently,
/// during a split, from the same generation.
fn next_generation(generation: u64) -> u64 {
    let mut low = [0u8; 4];
    // Without entropy the generation still moves on; only telling apart a
    // concurrent invalidation elsewhere then falls back to the counter.
    let _ = getrandom::fill(&mut low);
    (((generation >> 32) + 1) << 32) | u64::from(u32::from_le_bytes(low))
}

/// Generations a record remembers as superseded.
pub const GEN_HISTORY: usize = 8;

/// Keep the latest [`GEN_HISTORY`] generations, in an order every server
/// agrees on.
fn cap_gen_history(seen: &mut Vec<u64>) {
    seen.sort_unstable();
    seen.dedup();
    let excess = seen.len().saturating_sub(GEN_HISTORY);
    seen.drain(..excess);
}

/// Merge two generations with the generations each supersedes: one that
/// already includes the other's invalidation wins; two independent ones
/// (during a split, whatever their counters) merge to one past both, so a
/// token either side issued after only its own invalidation ends too. The
/// same on every server.
#[cfg(test)]
fn merge_generations(a: (u64, &[u64]), b: (u64, &[u64])) -> (u64, Vec<u64>) {
    merge_generations_at((a.0, a.1, 0), (b.0, b.1, 0))
}

/// [`merge_generations`] with each side's token floor (`tokens_floor_ms`):
/// a generation older than everything the other side still remembers
/// (its history was cut to [`GEN_HISTORY`]) is that side's ancestor when
/// the other's floor is later than its own by more than two servers' clock
/// difference: every token its invalidation meant to end was created
/// before that floor, so the floor (merged as the later one) ends it
/// anyway, and the other side's newer tokens stay. Otherwise it still
/// counts as independent.
fn merge_generations_at(a: (u64, &[u64], u64), b: (u64, &[u64], u64)) -> (u64, Vec<u64>) {
    let mut seen: Vec<u64> = a.1.iter().chain(b.1).copied().collect();
    // `old` is covered by `newer`, whose history no longer names it.
    let compacted = |old: (u64, u64), newer: (u64, &[u64], u64)| {
        newer.1.len() >= GEN_HISTORY
            && newer.1.iter().all(|&g| old.0 >> 32 < g >> 32)
            && old.1.saturating_add(2 * MAX_CLOCK_SKEW_MS) <= newer.2
    };
    let merged = if a.0 == b.0 || b.0 == 0 || a.1.contains(&b.0) || compacted((b.0, b.2), a) {
        a.0
    } else if a.0 == 0 || b.1.contains(&a.0) || compacted((a.0, a.2), b) {
        b.0
    } else {
        independent_generation(a.0, b.0)
    };
    seen.extend([a.0, b.0]);
    seen.retain(|&g| g != merged);
    cap_gen_history(&mut seen);
    (merged, seen)
}

/// The generation two independent invalidations merge to.
fn independent_generation(a: u64, b: u64) -> u64 {
    let (lo, hi) = (a.min(b) & 0xffff_ffff, a.max(b) & 0xffff_ffff);
    // A fixed mix of both (splitmix64), so each server lands on the same one.
    let mut z = (lo << 32 | hi).wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    (((a.max(b) >> 32) + 1) << 32) | (z & 0xffff_ffff)
}

/// Whether a token of generation `token` is still of the account's current
/// generation `current` (or a later one a merge has not caught up with).
fn generation_current(token: u64, current: u64) -> bool {
    token == current || token >> 32 > current >> 32
}

/// End every login token of `record`, including any a linked server issued
/// that this one has not seen yet: a new token generation starts (and the
/// floor moves to now).
pub fn void_login_tokens(record: &mut AccountRecord) {
    record.login_tokens.clear();
    record.tokens_gen_seen.push(record.tokens_gen);
    cap_gen_history(&mut record.tokens_gen_seen);
    record.tokens_gen = next_generation(record.tokens_gen);
    record.tokens_floor_ms = record.tokens_floor_ms.max(crate::state::now_millis());
}

/// Room [`MAX_REVOKED_TOKENS`] revocations take in a `SACCT` line.
const REVOKED_TOKENS_RESERVE: usize =
    MAX_REVOKED_TOKENS * (16 + 20 + 2) + 8 + 24 + GEN_HISTORY_RESERVE;
/// Room the superseded generations (`lth`) take in a `SACCT` line.
const GEN_HISTORY_RESERVE: usize = GEN_HISTORY * 21 + 8;

/// Room an account's profile can take in a `SACCT` line once JSON-encoded
/// and tag-escaped, with every key at its limit and every character the
/// costliest (4 bytes: a backslash, or a 4-byte UTF-8 character).
const PROFILE_RESERVE: usize = 5120;

/// Whether `record` still fits in one `SACCT` link line, so it can be
/// synced: with room for the source prefix and the frame's other
/// parameters, and for a profile filled to every limit (profile changes are
/// not checked again, so the passkeys leave that room).
///
/// Login tokens get the same treatment: room for [`MAX_LOGIN_TOKENS`] of
/// them is kept free, so issuing one never makes the record too big to sync.
#[must_use]
pub fn fits_sync_line(record: &AccountRecord) -> bool {
    let without_reserved = AccountRecord {
        profile: BTreeMap::new(),
        login_tokens: Vec::new(),
        revoked_tokens: Vec::new(),
        tokens_floor_ms: 0,
        tokens_gen: 0,
        tokens_gen_seen: Vec::new(),
        ..record.clone()
    };
    without_reserved.display.len()
        + without_reserved.encode_fields().len()
        + SYNC_FRAME_OVERHEAD
        + PROFILE_RESERVE
        + LOGIN_TOKENS_RESERVE
        + REVOKED_TOKENS_RESERVE
        <= crate::state::LINK_LINE_LIMIT
}

/// Room for the `SACCT` source prefix and the frame's other parameters.
const SYNC_FRAME_OVERHEAD: usize = 128;

/// Room [`MAX_LOGIN_TOKENS`] login tokens take in a `SACCT` line: per token
/// a 64-digit hash, two `u64` times, its generation and four separators,
/// plus the key, the marker field and the account's generation (`ltg`).
const LOGIN_TOKENS_RESERVE: usize = MAX_LOGIN_TOKENS * (64 + 20 + 20 + 20 + 4) + 16 + 25;

/// Whether `record` as it is now fits in one `SACCT` link line.
fn fits_sync_line_now(record: &AccountRecord) -> bool {
    record.display.len() + record.encode_fields().len() + SYNC_FRAME_OVERHEAD
        <= crate::state::LINK_LINE_LIMIT
}

/// A login token just issued by [`AccountStore::issue_login_token`].
#[derive(Debug)]
pub struct IssuedLoginToken {
    /// The token itself (only its hash is stored).
    pub token: String,
    /// Expiry (epoch ms).
    pub expires_ms: u64,
    /// The stored entry.
    pub entry: LoginToken,
    /// Older tokens that gave way to it, to restore if it is withdrawn.
    pub evicted: Vec<LoginToken>,
    /// The account's revision right after issuing.
    pub revision: u64,
    /// The token state before issuing (tokens, revocations, floor): put
    /// back as it was if the token is withdrawn before anything else
    /// changed, so an eviction's revocation (and the floor it may have
    /// raised) does not outlive the issue.
    prior: (Vec<LoginToken>, Vec<RevokedToken>, u64),
}

/// The `SACCT` field that marks a record carrying the 1.6 fields.
const EXTENSIONS_MARKER: &str = "x";
/// The `SACCT` field that marks a record carrying login tokens (`lt`).
const LOGIN_TOKENS_MARKER: &str = "x2";

impl AccountRecord {
    /// Serialise everything but the name and clock as an IRCv3-tag-style
    /// `key=value;…` list (values escaped) — the `SACCT` payload. Unknown
    /// keys are ignored on decode, so the record can grow compatibly.
    #[must_use]
    pub fn encode_fields(&self) -> String {
        use ferrix_protocol::tags::escape_value;
        let mut parts: Vec<String> = Vec::new();
        let mut push = |key: &str, value: &str| {
            parts.push(format!("{key}={}", escape_value(value)));
        };
        if let Some(hash) = &self.password_hash {
            push("ph", hash);
        }
        if let Some(scram) = &self.scram {
            push("sc", &scram.encode());
        }
        if !self.fingerprints.is_empty() {
            push("fp", &self.fingerprints.join(","));
        }
        if let Some(email) = &self.email {
            push("em", email);
        }
        push("v", if self.verified { "1" } else { "0" });
        if let Some(p) = &self.pending {
            push("pc", &p.code_hash);
            push("pe", &p.expires_ms.to_string());
            if let Some(new_email) = &p.new_email {
                push("pn", new_email);
            }
        }
        push("cr", &self.created_ms.to_string());
        if !self.passkeys.is_empty() {
            push("pk", &crate::passkey::encode_list(&self.passkeys));
        }
        if let Some(handle) = &self.user_handle {
            push("uh", handle);
        }
        if !self.profile.is_empty()
            && let Ok(json) = serde_json::to_string(&self.profile)
        {
            push("pf", &json);
        }
        if !self.login_tokens.is_empty() {
            push("lt", &encode_login_tokens(&self.login_tokens));
        }
        if !self.revoked_tokens.is_empty() {
            push("ltr", &encode_revoked(&self.revoked_tokens));
        }
        if self.tokens_floor_ms > 0 {
            push("ltf", &self.tokens_floor_ms.to_string());
        }
        if self.tokens_gen > 0 {
            push("ltg", &self.tokens_gen.to_string());
        }
        if !self.tokens_gen_seen.is_empty() {
            let seen: Vec<String> = self.tokens_gen_seen.iter().map(u64::to_string).collect();
            push("lth", &seen.join(","));
        }
        // Marks a record that carries the 1.6 fields, so an empty `pk`/`pf`
        // means "none" — not "sent by a 1.5 server that does not know them".
        push(EXTENSIONS_MARKER, "1");
        // The same for login tokens (1.8): an empty `lt` means "none".
        push(LOGIN_TOKENS_MARKER, "1");
        parts.join(";")
    }

    /// Whether an encoded record comes from a server that knows the 1.6
    /// fields (passkeys, user handle, profile). A record without the marker
    /// (from a 1.5 server) says nothing about them.
    #[must_use]
    pub fn carries_extensions(fields: &str) -> bool {
        fields
            .split(';')
            .any(|p| p.split_once('=').map_or(p, |(k, _)| k) == EXTENSIONS_MARKER)
    }

    /// Whether an encoded record comes from a server that knows login
    /// tokens; one without the marker says nothing about them.
    #[must_use]
    pub fn carries_login_tokens(fields: &str) -> bool {
        fields
            .split(';')
            .any(|p| p.split_once('=').map_or(p, |(k, _)| k) == LOGIN_TOKENS_MARKER)
    }

    /// The 1.6 additions alone (passkeys, user handle, profile), in the
    /// same `key=value;…` form — the `extra` column of the accounts table.
    /// (The extensions marker is left out: the column holds only these.)
    #[must_use]
    pub fn encode_extra(&self) -> String {
        self.encode_fields()
            .split(';')
            .filter(|p| {
                p.starts_with("pk=")
                    || p.starts_with("uh=")
                    || p.starts_with("pf=")
                    || p.starts_with("lt=")
                    || p.starts_with("ltr=")
                    || p.starts_with("ltf=")
                    || p.starts_with("ltg=")
                    || p.starts_with("lth=")
            })
            .collect::<Vec<_>>()
            .join(";")
    }

    /// Apply an `extra` column value (see [`AccountRecord::encode_extra`]).
    pub fn apply_extra(&mut self, extra: &str) {
        if let Some(parsed) = Self::decode_fields(&self.display, self.updated_ms, extra) {
            self.passkeys = parsed.passkeys;
            self.user_handle = parsed.user_handle;
            self.profile = parsed.profile;
            self.login_tokens = parsed.login_tokens;
            self.revoked_tokens = parsed.revoked_tokens;
            self.tokens_floor_ms = parsed.tokens_floor_ms;
            self.tokens_gen = parsed.tokens_gen;
            self.tokens_gen_seen = parsed.tokens_gen_seen;
        }
    }

    /// The inverse of [`AccountRecord::encode_fields`].
    #[must_use]
    pub fn decode_fields(display: &str, updated_ms: u64, fields: &str) -> Option<Self> {
        use ferrix_protocol::tags::unescape_value;
        let mut record = AccountRecord {
            display: display.to_owned(),
            password_hash: None,
            scram: None,
            fingerprints: Vec::new(),
            email: None,
            verified: true,
            pending: None,
            created_ms: 0,
            updated_ms,
            passkeys: Vec::new(),
            user_handle: None,
            profile: BTreeMap::new(),
            login_tokens: Vec::new(),
            revoked_tokens: Vec::new(),
            tokens_floor_ms: 0,
            tokens_gen: 0,
            tokens_gen_seen: Vec::new(),
        };
        let (mut code, mut expires, mut new_email) = (None, None, None);
        for part in fields.split(';').filter(|p| !p.is_empty()) {
            let (key, raw) = part.split_once('=').unwrap_or((part, ""));
            let value = unescape_value(raw).into_owned();
            match key {
                "ph" => record.password_hash = Some(value),
                "sc" => record.scram = Some(ScramCreds::decode(&value)?),
                "fp" => {
                    record.fingerprints = value
                        .split(',')
                        .filter(|f| !f.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                "em" => record.email = Some(value),
                "v" => record.verified = value == "1",
                "pc" => code = Some(value),
                "pe" => expires = value.parse().ok(),
                "pn" => new_email = Some(value),
                "cr" => record.created_ms = value.parse().unwrap_or(0),
                "pk" => record.passkeys = crate::passkey::decode_list(&value),
                "uh" => record.user_handle = Some(value),
                "pf" => record.profile = serde_json::from_str(&value).unwrap_or_default(),
                "lt" => record.login_tokens = decode_login_tokens(&value),
                "ltr" => record.revoked_tokens = decode_revoked(&value),
                "ltf" => record.tokens_floor_ms = value.parse().unwrap_or(0),
                "ltg" => record.tokens_gen = value.parse().unwrap_or(0),
                "lth" => {
                    record.tokens_gen_seen =
                        value.split(',').filter_map(|g| g.parse().ok()).collect();
                    cap_gen_history(&mut record.tokens_gen_seen);
                }
                _ => {}
            }
        }
        if let (Some(code_hash), Some(expires_ms)) = (code, expires) {
            record.pending = Some(PendingVerification {
                code_hash,
                expires_ms,
                new_email,
            });
        }
        Some(record)
    }
}

/// A read-only view of an account, for `ACCOUNT INFO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    /// Display name.
    pub display: String,
    /// Self-managed (vs. config-seeded).
    pub managed: bool,
    /// Contact address.
    pub email: Option<String>,
    /// Whether the account may log in.
    pub verified: bool,
    /// Registered certificate fingerprints.
    pub fingerprints: Vec<String>,
    /// Creation time (epoch ms; 0 for config accounts).
    pub created_ms: u64,
}

/// An in-memory account store.
#[derive(Debug)]
pub struct AccountStore {
    casemapping: CaseMapping,
    accounts: DashMap<String, Account>,
    /// The last local write to each profile key, by `<folded account>\0<key>`
    /// (in memory only): a failed save is undone only while its write is
    /// still the latest, even when a later one stored the same value.
    profile_revs: DashMap<String, u64>,
    next_profile_rev: AtomicU64,
    /// Held across a local profile save (write, persist, undo on failure).
    profile_save: std::sync::Mutex<()>,
}

/// One profile key written by [`AccountStore::update_profile`]: what it
/// held before, what was written, and the write's revision.
#[derive(Debug, Clone)]
pub struct ProfileWrite {
    pub key: String,
    pub before: Option<String>,
    pub written: Option<String>,
    pub rev: u64,
}

/// Why an authentication attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// No such account, or the credential did not match.
    InvalidCredentials,
}

impl AccountStore {
    /// Create an empty store.
    #[must_use]
    pub fn new(casemapping: CaseMapping) -> Self {
        Self {
            casemapping,
            accounts: DashMap::new(),
            profile_revs: DashMap::new(),
            next_profile_rev: AtomicU64::new(0),
            profile_save: std::sync::Mutex::new(()),
        }
    }

    /// Hash a plaintext password into an Argon2id PHC string for storage, using a
    /// **deterministic** salt derived from `salt_seed`.
    ///
    /// This is retained only for test fixtures and other callers that genuinely
    /// need reproducible output. Production credential creation (`REGISTER`,
    /// config-seeded plaintext accounts and operators) uses
    /// [`hash_password_random`](Self::hash_password_random) so that identical
    /// passwords never yield identical hashes.
    ///
    /// # Errors
    ///
    /// Returns an error string if hashing fails (e.g. bad parameters).
    pub fn hash_password(password: &str, salt_seed: &str) -> Result<String, String> {
        // Normalise the seed to a valid Argon2 salt length.
        let mut seed = salt_seed.as_bytes().to_vec();
        while seed.len() < 16 {
            seed.push(b'.');
        }
        seed.truncate(48);
        Self::hash_with_salt(password, &seed)
    }

    /// Hash a plaintext password into an Argon2id PHC string using a fresh random
    /// per-password salt gathered from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns an error string if entropy cannot be gathered or hashing fails.
    pub fn hash_password_random(password: &str) -> Result<String, String> {
        Self::hash_with_salt(password, &random_salt_bytes()?)
    }

    fn hash_with_salt(password: &str, salt: &[u8]) -> Result<String, String> {
        Argon2::default()
            .hash_password_with_salt(password.as_bytes(), salt)
            .map(|h| h.to_string())
            .map_err(|e| e.to_string())
    }

    /// Register or overwrite an account with a pre-computed password hash (no
    /// SCRAM credentials, since the plaintext is unavailable).
    pub fn upsert_password(&self, name: &str, password_hash: String) {
        let key = self.casemapping.fold(name);
        self.accounts
            .entry(key)
            .and_modify(|a| a.password_hash = Some(password_hash.clone()))
            .or_insert_with(|| Account {
                password_hash: Some(password_hash),
                ..Account::seeded(name)
            });
    }

    /// Attach pre-computed SCRAM-SHA-256 credentials to an account (config
    /// `scram = "…"`). This is how a `password_hash`-only account — whose
    /// plaintext the server never sees — becomes SCRAM-capable.
    pub fn upsert_scram(&self, name: &str, creds: ScramCreds) {
        let key = self.casemapping.fold(name);
        self.accounts
            .entry(key)
            .and_modify(|a| a.scram = Some(creds.clone()))
            .or_insert_with(|| Account {
                scram: Some(creds),
                ..Account::seeded(name)
            });
    }

    /// The SCRAM iteration count used when deriving credentials from plaintext.
    #[must_use]
    pub const fn scram_iterations() -> u32 {
        SCRAM_ITERATIONS
    }

    /// Set an account's password from plaintext, deriving both the Argon2 hash
    /// (for PLAIN) and SCRAM-SHA-256 credentials.
    ///
    /// # Errors
    ///
    /// Returns an error string if Argon2 hashing fails.
    pub fn set_password(&self, name: &str, password: &str) -> Result<(), String> {
        let hash = Self::hash_password_random(password)?;
        // Independent random salt for the SCRAM credentials (RFC 5802 §3): a
        // per-account salt so identical passwords never derive identical keys.
        let scram_salt = random_salt_bytes()?;
        let creds = scram::derive(password, &scram_salt, SCRAM_ITERATIONS);
        let key = self.casemapping.fold(name);
        self.accounts
            .entry(key)
            .and_modify(|a| {
                a.password_hash = Some(hash.clone());
                a.scram = Some(creds.clone());
                a.updated_ms = crate::state::now_millis();
            })
            .or_insert_with(|| Account {
                password_hash: Some(hash),
                scram: Some(creds),
                ..Account::seeded(name)
            });
        Ok(())
    }

    /// SCRAM credentials for an account (canonical name + creds).
    #[must_use]
    pub fn scram_lookup(&self, name: &str) -> Option<(String, ScramCreds)> {
        let key = self.casemapping.fold(name);
        let account = self.accounts.get(&key).filter(|a| a.verified)?;
        account
            .scram
            .as_ref()
            .map(|c| (account.display.clone(), c.clone()))
    }

    /// Add a permitted certificate fingerprint (lowercase hex) to an account.
    pub fn add_fingerprint(&self, name: &str, fingerprint: String) {
        let key = self.casemapping.fold(name);
        self.accounts
            .entry(key)
            .and_modify(|a| a.fingerprints.push(fingerprint.clone()))
            .or_insert_with(|| Account {
                fingerprints: vec![fingerprint],
                ..Account::seeded(name)
            });
    }

    /// Create a self-managed account (`REGISTER`). `pending` is the
    /// outstanding verification when the account must be verified first.
    ///
    /// # Errors
    ///
    /// Returns an error string if the name exists or hashing fails.
    pub fn register(
        &self,
        name: &str,
        password: &str,
        email: Option<String>,
        mut pending: Option<PendingVerification>,
    ) -> Result<(), String> {
        let started = crate::state::now_millis();
        let hash = Self::hash_password_random(password)?;
        let creds = scram::derive(password, &random_salt_bytes()?, SCRAM_ITERATIONS);
        let now = crate::state::now_millis();
        // A code's lifetime counts from the commit, not from before the
        // (slow) derivation.
        if let Some(pending) = pending.as_mut() {
            pending.expires_ms = pending
                .expires_ms
                .saturating_add(now.saturating_sub(started));
        }
        match self.accounts.entry(self.casemapping.fold(name)) {
            dashmap::mapref::entry::Entry::Occupied(_) => Err("account exists".to_owned()),
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(Account {
                    password_hash: Some(hash),
                    scram: Some(creds),
                    managed: true,
                    email,
                    verified: pending.is_none(),
                    pending,
                    created_ms: now,
                    updated_ms: now,
                    ..Account::seeded(name)
                });
                Ok(())
            }
        }
    }

    /// The stored password hash of `name`, if any (binds sessions to the
    /// credentials they were opened with).
    #[must_use]
    pub fn password_hash(&self, name: &str) -> Option<String> {
        self.accounts
            .get(&self.casemapping.fold(name))?
            .password_hash
            .clone()
    }

    /// The portable record of a self-managed account (`None` for unknown or
    /// config-seeded accounts, which are never persisted or synced).
    #[must_use]
    pub fn record(&self, name: &str) -> Option<AccountRecord> {
        let account = self.accounts.get(&self.casemapping.fold(name))?;
        account.managed.then(|| account.to_record())
    }

    /// Every self-managed account's record (S2S burst).
    #[must_use]
    pub fn managed_records(&self) -> Vec<AccountRecord> {
        self.accounts
            .iter()
            .filter(|a| a.managed)
            .map(|a| a.to_record())
            .collect()
    }

    /// Restore a persisted self-managed account, unless the name already
    /// exists (config-defined accounts win over persisted self-registrations).
    pub fn restore_record(&self, record: AccountRecord) {
        let key = self.casemapping.fold(&record.display);
        self.accounts
            .entry(key)
            .or_insert_with(|| Account::from_record(record));
    }

    /// Apply a record from a linked server (last writer wins). A
    /// config-seeded account is never overwritten. Without `extensions` (a
    /// record from a 1.5 server) the stored passkeys, user handle and
    /// profile are kept, since such a record cannot carry them. Returns
    /// whether the store changed.
    pub fn apply_record(&self, record: AccountRecord, extensions: bool) -> bool {
        self.apply_record_with(record, extensions, extensions)
    }

    /// [`AccountStore::apply_record`], saying separately whether the record
    /// carries login tokens (without them, a peer of the same account keeps
    /// ours).
    pub fn apply_record_with(
        &self,
        mut record: AccountRecord,
        extensions: bool,
        login_tokens: bool,
    ) -> bool {
        let key = self.casemapping.fold(&record.display);
        match self.accounts.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(mut o) => {
                let now = crate::state::now_millis();
                let current = o.get();
                if !current.managed {
                    return false;
                }
                let same_account = current.created_ms == record.created_ms;
                if current.updated_ms >= record.updated_ms {
                    // An older record still carries revocations this server
                    // may not have seen: they apply whatever the clocks say.
                    if !(login_tokens && same_account) {
                        return false;
                    }
                    let mut merged = current.to_record();
                    // Expired ones go first (they are not revoked, and must
                    // not push live ones out of the cap).
                    merged.login_tokens.retain(|t| t.expires_ms > now);
                    let before = merged.login_tokens.clone();
                    merged.revoked_tokens.extend(record.revoked_tokens);
                    merged.tokens_floor_ms = merged.tokens_floor_ms.max(record.tokens_floor_ms);
                    (merged.tokens_gen, merged.tokens_gen_seen) = merge_generations_at(
                        (
                            merged.tokens_gen,
                            &merged.tokens_gen_seen,
                            current.tokens_floor_ms,
                        ),
                        (
                            record.tokens_gen,
                            &record.tokens_gen_seen,
                            record.tokens_floor_ms,
                        ),
                    );
                    // ...and tokens the peer issued that this server has not
                    // seen: the email or another field may be older there,
                    // but with the same password both sides keep the same
                    // tokens (the filters below drop void ones).
                    if current.password_hash == record.password_hash {
                        for token in record.login_tokens {
                            if token.expires_ms > now
                                && !merged.login_tokens.iter().any(|t| t.hash == token.hash)
                            {
                                merged.login_tokens.push(token);
                            }
                        }
                        // Void ones first: they must not push valid ones
                        // out of the cap.
                        drop_void_tokens(&mut merged);
                        cap_login_tokens(&mut merged.login_tokens);
                    }
                    note_revocations(&before, &mut merged, now);
                    if merged.login_tokens == current.login_tokens
                        && merged.revoked_tokens == current.revoked_tokens
                        && merged.tokens_floor_ms == current.tokens_floor_ms
                        && merged.tokens_gen == current.tokens_gen
                        && merged.tokens_gen_seen == current.tokens_gen_seen
                    {
                        return false;
                    }
                    // `updated_ms` orders account edits and stays: only the
                    // token state changed (a peer's later edit still wins).
                    // The entry gets a new revision, and saves are written in
                    // the order they are read, so neither a rollback nor an
                    // earlier snapshot puts a revoked token back.
                    merged.updated_ms = current.updated_ms;
                    o.insert(Account::from_record(merged));
                    return true;
                }
                // A record from an older peer lacks the extension fields:
                // keep ours, but only for the same account (not one that was
                // dropped and registered again meanwhile).
                let keeps_profile = !extensions && same_account;
                let same_password = current.password_hash == record.password_hash;
                if login_tokens && same_account {
                    // Tokens issued here that the peer had not seen yet
                    // survive its newer record, unless its password changed;
                    // revocations from either side win.
                    if same_password {
                        for token in &current.login_tokens {
                            if !record.login_tokens.iter().any(|t| t.hash == token.hash) {
                                record.login_tokens.push(token.clone());
                            }
                        }
                    }
                    record
                        .revoked_tokens
                        .extend(current.revoked_tokens.iter().cloned());
                    let floor = record.tokens_floor_ms;
                    record.tokens_floor_ms = record.tokens_floor_ms.max(current.tokens_floor_ms);
                    (record.tokens_gen, record.tokens_gen_seen) = merge_generations_at(
                        (record.tokens_gen, &record.tokens_gen_seen, floor),
                        (
                            current.tokens_gen,
                            &current.tokens_gen_seen,
                            current.tokens_floor_ms,
                        ),
                    );
                    record.login_tokens.retain(|t| t.expires_ms > now);
                    note_revocations(&[], &mut record, now);
                    cap_login_tokens(&mut record.login_tokens);
                } else if !login_tokens && same_account {
                    // ...a peer without login tokens keeps ours, unless the
                    // password changed there, or a certificate (or, from a
                    // peer that carries them, a passkey) was removed: that
                    // ends every "stay logged in" token, on every server.
                    let removed_cert = current
                        .fingerprints
                        .iter()
                        .any(|f| !record.fingerprints.contains(f));
                    let removed_passkey = extensions
                        && current
                            .passkeys
                            .iter()
                            .any(|c| !record.passkeys.iter().any(|p| p.id == c.id));
                    record.revoked_tokens = current.revoked_tokens.clone();
                    record.tokens_floor_ms = current.tokens_floor_ms;
                    record.tokens_gen = current.tokens_gen;
                    record.tokens_gen_seen = current.tokens_gen_seen.clone();
                    if same_password && !removed_cert && !removed_passkey {
                        record.login_tokens = current.login_tokens.clone();
                    } else {
                        void_login_tokens(&mut record);
                    }
                }
                if keeps_profile {
                    record.passkeys = current.passkeys.clone();
                    record.user_handle = current.user_handle.clone();
                    record.profile = current.profile.clone();
                }
                // A linked server's profile supersedes local writes that are
                // still waiting to be saved: their undo must not touch it.
                // Forgotten while the entry is still held, so a local write
                // that follows this record keeps its own revision.
                if !keeps_profile {
                    let folded = o.key().clone();
                    self.forget_profile_revs(&folded);
                }
                o.insert(Account::from_record(record));
                true
            }
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(Account::from_record(record));
                true
            }
        }
    }

    /// Delete a self-managed account. With `older_than`, only if its last
    /// change predates that time (an S2S drop must not undo a newer
    /// re-registration). Returns whether one was removed.
    pub fn remove_managed(&self, name: &str, older_than: Option<u64>) -> bool {
        self.take_managed(name, older_than).is_some()
    }

    /// [`AccountStore::remove_managed`], returning the record it removed.
    pub fn take_managed(&self, name: &str, older_than: Option<u64>) -> Option<AccountRecord> {
        self.take_managed_if(name, older_than, None)
    }

    /// [`AccountStore::take_managed`], and with `checked` only while the
    /// account still has the registration and password that were checked
    /// (compared under the entry lock).
    pub fn take_managed_if(
        &self,
        name: &str,
        older_than: Option<u64>,
        checked: Option<&CheckedPassword>,
    ) -> Option<AccountRecord> {
        let folded = self.casemapping.fold(name);
        match self.accounts.entry(folded) {
            dashmap::mapref::entry::Entry::Occupied(o)
                if o.get().managed
                    && older_than.is_none_or(|t| o.get().updated_ms <= t)
                    && checked.is_none_or(|c| c.matches(o.get())) =>
            {
                // Under the entry lock: a registration of the same name made
                // right after keeps its own revisions.
                self.forget_profile_revs(o.key());
                Some(o.remove().to_record())
            }
            _ => None,
        }
    }

    /// Every account's display name, sorted.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.accounts.iter().map(|a| a.display.clone()).collect();
        names.sort_unstable_by_key(|n| n.to_ascii_lowercase());
        names
    }

    /// Whether `name` is a self-managed account.
    #[must_use]
    pub fn is_managed(&self, name: &str) -> bool {
        self.accounts
            .get(&self.casemapping.fold(name))
            .is_some_and(|a| a.managed)
    }

    /// A read-only view of an account.
    #[must_use]
    pub fn info(&self, name: &str) -> Option<AccountInfo> {
        let a = self.accounts.get(&self.casemapping.fold(name))?;
        Some(AccountInfo {
            display: a.display.clone(),
            managed: a.managed,
            email: a.email.clone(),
            verified: a.verified,
            fingerprints: a.fingerprints.clone(),
            created_ms: a.created_ms,
        })
    }

    /// Apply `change` to a self-managed account and bump its sync clock.
    /// Returns `false` for unknown or config-seeded accounts.
    pub fn update_managed(&self, name: &str, change: impl FnOnce(&mut AccountRecord)) -> bool {
        self.try_update_managed(name, |r| {
            change(r);
            true
        })
    }

    /// Like [`AccountStore::update_managed`], but `change` decides, under the
    /// account's lock, whether its edit is kept (`true`) or dropped. Returns
    /// whether the account changed.
    pub fn try_update_managed(
        &self,
        name: &str,
        change: impl FnOnce(&mut AccountRecord) -> bool,
    ) -> bool {
        self.update_inner(name, change).is_some()
    }

    /// Like [`AccountStore::update_managed`], returning the account's new
    /// revision, so a later rollback can tell whether anything else changed
    /// the account in between (see [`AccountStore::update_managed_at`]).
    pub fn update_managed_rev(
        &self,
        name: &str,
        change: impl FnOnce(&mut AccountRecord),
    ) -> Option<u64> {
        self.update_inner(name, |r| {
            change(r);
            true
        })
    }

    /// The account's current revision (changes with every change, merges
    /// from linked servers included).
    #[must_use]
    pub fn revision(&self, name: &str) -> Option<u64> {
        self.accounts
            .get(&self.casemapping.fold(name))
            .map(|a| a.rev)
    }

    /// [`AccountStore::update_managed`], handing `change` the revision the
    /// account has before it (read under the account's lock).
    pub fn update_managed_at(
        &self,
        name: &str,
        change: impl FnOnce(&mut AccountRecord, u64) -> bool,
    ) -> bool {
        self.update_inner_at(name, change).is_some()
    }

    fn update_inner(
        &self,
        name: &str,
        change: impl FnOnce(&mut AccountRecord) -> bool,
    ) -> Option<u64> {
        self.update_inner_at(name, |r, _| change(r))
    }

    fn update_inner_at(
        &self,
        name: &str,
        change: impl FnOnce(&mut AccountRecord, u64) -> bool,
    ) -> Option<u64> {
        self.update_inner_clocked(name, true, change)
    }

    /// A change of the login-token state only (issue, revocation, their
    /// rollback): a new revision, but the account-fields clock
    /// (`updated_ms`) stays, so a linked server's later edit of the email or
    /// another field still wins over this record. (Token state merges on
    /// its own, whatever the clocks say.)
    fn update_tokens_inner(
        &self,
        name: &str,
        change: impl FnOnce(&mut AccountRecord) -> bool,
    ) -> Option<u64> {
        self.update_inner_clocked(name, false, |r, _| change(r))
    }

    fn update_inner_clocked(
        &self,
        name: &str,
        bump: bool,
        change: impl FnOnce(&mut AccountRecord, u64) -> bool,
    ) -> Option<u64> {
        let mut entry = self.accounts.get_mut(&self.casemapping.fold(name))?;
        if !entry.managed {
            return None;
        }
        let mut record = entry.to_record();
        let before = record.login_tokens.clone();
        if !change(&mut record, entry.rev) {
            return None;
        }
        let now = crate::state::now_millis();
        // Tokens the change took away stay revoked on every server.
        note_revocations(&before, &mut record, now);
        record.updated_ms = if bump {
            now.max(entry.updated_ms + 1)
        } else {
            entry.updated_ms
        };
        *entry = Account::from_record(record);
        Some(entry.rev)
    }

    /// Set a self-managed account's password (Argon2id + fresh SCRAM).
    ///
    /// # Errors
    ///
    /// Returns an error string if hashing fails or the account is not
    /// self-managed.
    pub fn change_password(&self, name: &str, password: &str) -> Result<(), String> {
        self.change_password_if(name, password, None).map(|_| ())
    }

    /// [`AccountStore::change_password`], and with `checked` only while the
    /// account still has the registration and password that were checked
    /// (compared under the account's lock, after the new hash is made).
    ///
    /// # Errors
    ///
    /// As [`AccountStore::change_password`]; also when the checked
    /// credential is no longer the account's.
    pub fn change_password_if(
        &self,
        name: &str,
        password: &str,
        checked: Option<&CheckedPassword>,
    ) -> Result<CheckedPassword, String> {
        let hash = Self::hash_password_random(password)?;
        let creds = scram::derive(password, &random_salt_bytes()?, SCRAM_ITERATIONS);
        let mut set = None;
        if self.try_update_managed(name, |r| {
            if checked.is_some_and(|c| {
                c.created_ms != r.created_ms || r.password_hash.as_deref() != Some(c.hash.as_str())
            }) {
                return false;
            }
            set = Some(CheckedPassword {
                created_ms: r.created_ms,
                hash: hash.clone(),
            });
            r.password_hash = Some(hash);
            r.scram = Some(creds);
            // A new password ends every "stay logged in" session, also
            // those a linked server issued that this one has not seen.
            void_login_tokens(r);
            true
        }) && let Some(set) = set
        {
            // The registration and hash now set: a caller binds its save to
            // them.
            Ok(set)
        } else {
            Err("not a self-managed account".to_owned())
        }
    }

    /// Issue a login token for the verified, self-managed account `name`
    /// whose creation time is `created_ms` (checked under the account's lock,
    /// so a replacement registered under the same name never gets it). The
    /// oldest tokens give way beyond [`MAX_LOGIN_TOKENS`].
    ///
    /// # Errors
    ///
    /// Returns an error string without entropy, for another (or no)
    /// account, or when the record would no longer fit a `SACCT` line.
    pub fn issue_login_token(
        &self,
        name: &str,
        created_ms: u64,
        now_ms: u64,
    ) -> Result<IssuedLoginToken, String> {
        use base64::Engine as _;
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| format!("gathering entropy: {e}"))?;
        let token = format!(
            "{LOGIN_TOKEN_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
        );
        let mut entry = LoginToken {
            hash: token_hash(&token),
            created_ms: now_ms,
            expires_ms: now_ms + LOGIN_TOKEN_TTL_MS,
            generation: 0,
        };
        let mut evicted = Vec::new();
        let mut too_big = false;
        let mut prior = (Vec::new(), Vec::new(), 0);
        let issued = self.update_tokens_inner(name, |r| {
            if !r.verified || r.created_ms != created_ms {
                return false;
            }
            prior = (
                r.login_tokens.clone(),
                r.revoked_tokens.clone(),
                r.tokens_floor_ms,
            );
            entry.generation = r.tokens_gen;
            // Issued after the floor (set in this very millisecond, say, or
            // by a linked server whose clock runs ahead). It still expires
            // a lifetime after it was actually issued.
            if entry.created_ms <= r.tokens_floor_ms {
                entry.created_ms = r.tokens_floor_ms + 1;
            }
            r.login_tokens.retain(|t| t.expires_ms > now_ms);
            r.login_tokens.sort_by_key(|t| t.created_ms);
            while r.login_tokens.len() >= MAX_LOGIN_TOKENS {
                evicted.push(r.login_tokens.remove(0));
            }
            r.login_tokens.push(entry.clone());
            // Checked as it will be stored: with the revocations the
            // evicted tokens leave behind.
            let mut stored = r.clone();
            note_revocations(&prior.0, &mut stored, now_ms);
            if !stored.login_tokens.iter().any(|t| t.hash == entry.hash) {
                // Those revocations overflowed into the floor, past this
                // token's issue time: it is issued after the new floor.
                entry.created_ms = stored.tokens_floor_ms + 1;
                if let Some(token) = r.login_tokens.iter_mut().find(|t| t.hash == entry.hash) {
                    token.created_ms = entry.created_ms;
                }
                stored = r.clone();
                note_revocations(&prior.0, &mut stored, now_ms);
            }
            // Only an issue whose token is in the record as stored succeeds.
            too_big = !fits_sync_line_now(&stored)
                || !stored.login_tokens.iter().any(|t| t.hash == entry.hash);
            !too_big
        });
        if let Some(revision) = issued {
            Ok(IssuedLoginToken {
                token,
                expires_ms: entry.expires_ms,
                entry,
                evicted,
                revision,
                prior,
            })
        } else if too_big {
            Err("no room for another login token on this account".to_owned())
        } else {
            Err("not the current self-managed account".to_owned())
        }
    }

    /// Take back a token [`AccountStore::issue_login_token`] issued (it was
    /// not saved) and restore the tokens that gave way to it, unless the
    /// account changed in between (a password change or revocation that
    /// followed must not be undone).
    pub fn withdraw_login_token(&self, name: &str, issued: &IssuedLoginToken) {
        // Nothing changed since: the token never left this server (it is
        // announced only once saved), so the state before it comes back
        // as it was, revocations and floor included.
        if let Some(mut account) = self.accounts.get_mut(&self.casemapping.fold(name))
            && account.managed
            && account.rev == issued.revision
        {
            let now = crate::state::now_millis();
            let (tokens, revoked, floor) = issued.prior.clone();
            account.login_tokens = tokens.into_iter().filter(|t| t.expires_ms > now).collect();
            account.revoked_tokens = revoked;
            account.tokens_floor_ms = floor;
            // Token state only: the account-fields clock stays.
            account.rev = next_rev();
            return;
        }
        // The account changed meanwhile: take back only this issue. The
        // tokens it evicted stay gone: their revocation markers cannot be
        // told apart from a revocation of the same token a linked server
        // merged in since, and reviving a revoked token is worse than losing
        // an old one after a failed save.
        self.update_tokens_inner(name, |r| {
            r.login_tokens.retain(|t| t.hash != issued.entry.hash);
            true
        });
    }

    /// Revoke one login token of `name` (`Some`) or all of them (`None`),
    /// for the registration created at `created_ms` only (checked under the
    /// account's lock). `Ok(removed)`, or `Err(())` when the account is
    /// another registration (or gone).
    #[allow(clippy::result_unit_err)]
    pub fn revoke_login_tokens(
        &self,
        name: &str,
        token: Option<&str>,
        created_ms: u64,
    ) -> Result<bool, ()> {
        let hash = token.map(token_hash);
        let (mut current, mut removed) = (false, false);
        let now = crate::state::now_millis();
        self.update_tokens_inner(name, |r| {
            current = r.created_ms == created_ms;
            if !current {
                return false;
            }
            let before = r.login_tokens.len();
            match &hash {
                Some(hash) => {
                    let held = r.login_tokens.iter().any(|t| t.hash == *hash);
                    r.login_tokens.retain(|t| t.hash != *hash);
                    if !held {
                        // Named even when it is not held right now (an issue
                        // that evicted it may still be rolled back): the
                        // marker and the new revision keep it from coming
                        // back. (A held one gets its marker, with its real
                        // expiry, from the update itself.)
                        // Its issue time is unknown here (a server whose
                        // clock runs ahead, or whose floor does, may have
                        // stamped it later than anything known here): the
                        // marker is unheld, so no floor ever counts as
                        // covering it. It lasts as long as the token can
                        // (a lifetime from its issuer's clock, which may run
                        // up to `2 * MAX_CLOCK_SKEW_MS` ahead of this one's:
                        // each may be a skew off the same reference).
                        r.revoked_tokens.push(RevokedToken {
                            id: token_id(hash).to_owned(),
                            expires_ms: now + 2 * MAX_CLOCK_SKEW_MS + LOGIN_TOKEN_TTL_MS,
                            unheld: true,
                        });
                    }
                }
                None => void_login_tokens(r),
            }
            removed = r.login_tokens.len() != before;
            // Always a change: the revocation is recorded and synced.
            true
        });
        if current { Ok(removed) } else { Err(()) }
    }

    /// Verify a login secret: a login token ([`LOGIN_TOKEN_PREFIX`]) or the
    /// password. For SASL `PLAIN` and HTTP Basic; self-service changes that
    /// ask for the current password use [`AccountStore::verify_password`],
    /// which a token does not satisfy.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidCredentials`] if neither verifies.
    pub fn verify_login(&self, name: &str, secret: &str) -> Result<String, AuthError> {
        self.verify_login_checked(name, secret)
            .map(|(display, _)| display)
    }

    /// [`AccountStore::verify_login`], also returning the password that was
    /// checked (`None` for a login token, which is compared in one step
    /// under the account's lock): the password hash takes long, so before
    /// admitting the login the caller confirms with
    /// [`AccountStore::password_current`] that it is still the account's.
    ///
    /// # Errors
    ///
    /// As [`AccountStore::verify_login`].
    pub fn verify_login_checked(
        &self,
        name: &str,
        secret: &str,
    ) -> Result<(String, Option<CheckedPassword>), AuthError> {
        if secret.starts_with(LOGIN_TOKEN_PREFIX)
            && let Some(display) = self.login_token_holder(name, secret)
        {
            return Ok((display, None));
        }
        // A password may happen to start like a token: it still works.
        self.verify_password_checked(name, secret)
            .map(|(display, checked)| (display, Some(checked)))
    }

    /// Whether `name` still has the verified registration and the password
    /// that `checked` names.
    #[must_use]
    pub fn password_current(&self, name: &str, checked: &CheckedPassword) -> bool {
        self.accounts
            .get(&self.casemapping.fold(name))
            .is_some_and(|a| a.verified && checked.matches(&a))
    }

    /// The display name of `name` if `secret` is one of its live login
    /// tokens (a hash comparison only, no password check).
    #[must_use]
    pub fn login_token_holder(&self, name: &str, secret: &str) -> Option<String> {
        let hash = token_hash(secret);
        let now = crate::state::now_millis();
        self.accounts
            .get(&self.casemapping.fold(name))
            .filter(|a| a.verified && a.managed)
            .filter(|a| {
                a.login_tokens.iter().any(|t| {
                    t.expires_ms > now
                        && t.created_ms > a.tokens_floor_ms
                        && generation_current(t.generation, a.tokens_gen)
                        && !a.revoked_tokens.iter().any(|r| r.id == token_id(&t.hash))
                        && bool::from(t.hash.as_bytes().ct_eq(hash.as_bytes()))
                })
            })
            .map(|a| a.display.clone())
    }

    /// An account's passkeys and WebAuthn user handle.
    #[must_use]
    pub fn passkeys(&self, name: &str) -> (Vec<Credential>, Option<String>) {
        self.accounts
            .get(&self.casemapping.fold(name))
            .map(|a| (a.passkeys.clone(), a.user_handle.clone()))
            .unwrap_or_default()
    }

    /// The account holding a passkey with this credential id, and the
    /// credential.
    #[must_use]
    pub fn passkey_owner(&self, id: &[u8]) -> Option<(String, Credential)> {
        self.accounts.iter().find_map(|a| {
            if !a.verified {
                return None;
            }
            a.passkeys
                .iter()
                .find(|c| c.id == id)
                .map(|c| (a.display.clone(), c.clone()))
        })
    }

    /// An account's profile fields.
    #[must_use]
    pub fn profile(&self, name: &str) -> BTreeMap<String, String> {
        self.accounts
            .get(&self.casemapping.fold(name))
            .map(|a| a.profile.clone())
            .unwrap_or_default()
    }

    /// Serialize local profile saves: hold the guard across
    /// [`Self::update_profile`], persisting, and [`Self::revert_profile`].
    pub fn profile_save_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.profile_save
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Forget the profile write revisions of `folded` (the account is gone,
    /// or another record replaced its profile): a pending undo then leaves
    /// the profile alone.
    fn forget_profile_revs(&self, folded: &str) {
        let prefix = format!("{folded}\0");
        self.profile_revs.retain(|k, _| !k.starts_with(&prefix));
    }

    /// Write profile keys (`None` removes one) on the registration created
    /// at `created_ms` (any, for `None`). Returns `None` when the account is
    /// gone or was replaced by another registration of the same name;
    /// otherwise whether the change is clocked for the S2S sync (a
    /// self-managed account: persist and sync it; a config-defined account
    /// keeps its profile in memory), and what each key held before. A key
    /// is not added beyond `max_keys`.
    pub fn update_profile(
        &self,
        name: &str,
        created_ms: Option<u64>,
        changes: &[(&str, Option<&str>)],
        max_keys: usize,
    ) -> Option<(bool, Vec<ProfileWrite>)> {
        let folded = self.casemapping.fold(name);
        let mut entry = self.accounts.get_mut(&folded)?;
        if created_ms.is_some_and(|c| c != entry.created_ms) {
            return None;
        }
        let mut writes = Vec::with_capacity(changes.len());
        let mut apply = |p: &mut BTreeMap<String, String>| {
            for &(key, value) in changes {
                let before = p.get(key).cloned();
                match value {
                    Some(v) if p.len() < max_keys || p.contains_key(key) => {
                        p.insert(key.to_owned(), v.to_owned());
                    }
                    Some(_) => {}
                    None => {
                        p.remove(key);
                    }
                }
                let rev = self.next_profile_rev.fetch_add(1, Ordering::Relaxed) + 1;
                self.profile_revs.insert(format!("{folded}\0{key}"), rev);
                writes.push(ProfileWrite {
                    key: key.to_owned(),
                    before,
                    written: p.get(key).cloned(),
                    rev,
                });
            }
        };
        if !entry.managed {
            apply(&mut entry.profile);
            return Some((false, writes));
        }
        let mut record = entry.to_record();
        apply(&mut record.profile);
        record.updated_ms = crate::state::now_millis().max(entry.updated_ms + 1);
        *entry = Account::from_record(record);
        Some((true, writes))
    }

    /// Undo [`Self::update_profile`] writes that could not be saved: a key
    /// is restored only while this write is still its latest (no later
    /// local write, even of the same value) and it still holds the written
    /// value (no linked server's update since), on the same registration.
    pub fn revert_profile(&self, name: &str, created_ms: Option<u64>, writes: &[ProfileWrite]) {
        let folded = self.casemapping.fold(name);
        let Some(mut entry) = self.accounts.get_mut(&folded) else {
            return;
        };
        if created_ms.is_some_and(|c| c != entry.created_ms) {
            return;
        }
        let revert = |p: &mut BTreeMap<String, String>| {
            for w in writes {
                let latest = self
                    .profile_revs
                    .get(&format!("{folded}\0{}", w.key))
                    .is_some_and(|r| *r == w.rev);
                if !latest || p.get(&w.key) != w.written.as_ref() {
                    continue;
                }
                match &w.before {
                    Some(v) => p.insert(w.key.clone(), v.clone()),
                    None => p.remove(&w.key),
                };
            }
        };
        if !entry.managed {
            revert(&mut entry.profile);
            return;
        }
        let mut record = entry.to_record();
        revert(&mut record.profile);
        record.updated_ms = crate::state::now_millis().max(entry.updated_ms + 1);
        *entry = Account::from_record(record);
    }

    /// The account a certificate fingerprint is registered to, if any.
    #[must_use]
    pub fn fingerprint_owner(&self, fingerprint: &str) -> Option<String> {
        self.accounts
            .iter()
            .find(|a| a.fingerprints.iter().any(|fp| fp == fingerprint))
            .map(|a| a.display.clone())
    }

    /// Self-managed accounts whose registration was never verified and whose
    /// code has lapsed by `now_ms`.
    #[must_use]
    pub fn expired_unverified(&self, now_ms: u64) -> Vec<String> {
        self.accounts
            .iter()
            .filter(|a| {
                a.managed
                    && !a.verified
                    && a.pending.as_ref().is_none_or(|p| p.expires_ms <= now_ms)
            })
            .map(|a| a.display.clone())
            .collect()
    }

    /// Remove all accounts (used before re-seeding on `REHASH`).
    pub fn clear(&self) {
        self.accounts.clear();
        self.profile_revs.clear();
    }

    /// Number of accounts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    /// Whether the store has no accounts.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    /// Whether an account with this (folded) name exists.
    #[must_use]
    pub fn exists(&self, name: &str) -> bool {
        self.accounts.contains_key(&self.casemapping.fold(name))
    }

    /// Verify a SASL PLAIN login. On success returns the canonical account name.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidCredentials`] if the account is unknown, has
    /// no password set, or the password does not verify.
    pub fn verify_password(&self, name: &str, password: &str) -> Result<String, AuthError> {
        self.verify_password_hash(name, password)
            .map(|(display, _)| display)
    }

    /// [`AccountStore::verify_password`], also returning the password hash
    /// that was checked, so a caller can tell whether the credential changed
    /// while it was hashed (compare with [`AccountStore::password_hash`]).
    ///
    /// # Errors
    ///
    /// As [`AccountStore::verify_password`].
    pub fn verify_password_hash(
        &self,
        name: &str,
        password: &str,
    ) -> Result<(String, String), AuthError> {
        self.verify_password_checked(name, password)
            .map(|(display, checked)| (display, checked.hash))
    }

    /// [`AccountStore::verify_password`], also returning which registration
    /// and password were checked (see [`AccountStore::password_current`]).
    ///
    /// # Errors
    ///
    /// As [`AccountStore::verify_password`].
    pub fn verify_password_checked(
        &self,
        name: &str,
        password: &str,
    ) -> Result<(String, CheckedPassword), AuthError> {
        let key = self.casemapping.fold(name);
        // Copy what is needed and release the map entry before hashing.
        let found = self
            .accounts
            .get(&key)
            .filter(|a| a.verified)
            .and_then(|a| Some((a.display.clone(), a.password_hash.clone()?, a.created_ms)));
        let Some((display, hash, created_ms)) = found else {
            // An unknown account costs the same hashing work as a known one,
            // so the response time does not tell which accounts exist.
            if let Some(dummy) = dummy_hash() {
                let _ = Argon2::default().verify_password(password.as_bytes(), &dummy);
            }
            return Err(AuthError::InvalidCredentials);
        };
        let parsed = PasswordHash::new(&hash).map_err(|_| AuthError::InvalidCredentials)?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .map_err(|_| AuthError::InvalidCredentials)?;
        Ok((display, CheckedPassword { created_ms, hash }))
    }

    /// Verify a SASL EXTERNAL login by certificate fingerprint. If `name` is
    /// non-empty it must match the account the fingerprint belongs to.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidCredentials`] if no account authorizes the
    /// fingerprint (or the requested `name` does not match).
    pub fn verify_fingerprint(&self, name: &str, fingerprint: &str) -> Result<String, AuthError> {
        for account in self.accounts.iter().filter(|a| a.verified) {
            let matches = account
                .fingerprints
                .iter()
                .any(|fp| fp.as_bytes().ct_eq(fingerprint.as_bytes()).into());
            if matches {
                if !name.is_empty()
                    && self.casemapping.fold(name) != self.casemapping.fold(&account.display)
                {
                    return Err(AuthError::InvalidCredentials);
                }
                return Ok(account.display.clone());
            }
        }
        Err(AuthError::InvalidCredentials)
    }
}

/// The credential a password check verified: the registration (its creation
/// time) and the password hash it was checked against. The check runs
/// outside the account's lock, so what it admits is confirmed against the
/// account afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedPassword {
    created_ms: u64,
    hash: String,
}

impl CheckedPassword {
    /// The registration the password belongs to.
    #[must_use]
    pub fn created_ms(&self) -> u64 {
        self.created_ms
    }

    /// Whether `record` is that registration with that password.
    #[must_use]
    pub fn holds(&self, record: &AccountRecord) -> bool {
        record.created_ms == self.created_ms
            && record.password_hash.as_deref() == Some(self.hash.as_str())
    }

    fn matches(&self, account: &Account) -> bool {
        account.created_ms == self.created_ms
            && account.password_hash.as_deref() == Some(self.hash.as_str())
    }
}

/// Gather 16 random bytes from the OS CSPRNG for use as a credential salt.
fn random_salt_bytes() -> Result<[u8; 16], String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("gathering entropy for salt: {e}"))?;
    Ok(bytes)
}

/// A fixed Argon2 hash with the default parameters, verified against for
/// unknown accounts (see [`AccountStore::verify_password`]).
fn dummy_hash() -> Option<PasswordHash> {
    static HASH: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let hash = HASH
        .get_or_init(|| {
            Argon2::default()
                .hash_password_with_salt(b"ferrixd-dummy", b"ferrixd-dummy-salt")
                .ok()
                .map(|h| h.to_string())
        })
        .as_deref()?;
    PasswordHash::new(hash).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {

    #[test]
    fn a_failed_profile_write_never_undoes_a_later_one() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("alice", "pw", None, None).unwrap();
        let created = store.info("alice").unwrap().created_ms;
        let (_, first) = store
            .update_profile("alice", Some(created), &[("status", Some("busy"))], 9)
            .unwrap();
        // A second session saves the same value before the first one's
        // failed save is undone: the undo must leave it.
        store
            .update_profile("alice", Some(created), &[("status", Some("busy"))], 9)
            .unwrap();
        store.revert_profile("alice", Some(created), &first);
        assert_eq!(
            store.profile("alice").get("status").map(String::as_str),
            Some("busy")
        );
        // Without a later write, the undo restores the old value.
        let (_, last) = store
            .update_profile("alice", Some(created), &[("status", Some("away"))], 9)
            .unwrap();
        store.revert_profile("alice", Some(created), &last);
        assert_eq!(
            store.profile("alice").get("status").map(String::as_str),
            Some("busy")
        );
        // Another registration of the name is not this login's to change.
        assert!(
            store
                .update_profile("alice", Some(created + 1), &[("status", Some("x"))], 9)
                .is_none()
        );
    }

    #[test]
    fn a_linked_servers_profile_outlives_a_failed_local_write() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("alice", "pw", None, None).unwrap();
        let created = store.info("alice").unwrap().created_ms;
        let (_, local) = store
            .update_profile("alice", Some(created), &[("status", Some("busy"))], 9)
            .unwrap();
        // Before the local save is undone, a linked server's newer record
        // arrives with the same value: it must survive the undo.
        let mut remote = store.record("alice").unwrap();
        remote.updated_ms += 1_000;
        assert!(store.apply_record(remote, true));
        store.revert_profile("alice", Some(created), &local);
        assert_eq!(
            store.profile("alice").get("status").map(String::as_str),
            Some("busy")
        );
        // A removed account leaves no revisions behind.
        assert!(store.remove_managed("alice", None));
        assert!(store.profile_revs.is_empty());
    }

    #[test]
    fn the_profile_reserve_covers_the_costliest_profile() {
        // The profile limits (`command::profile::validate`).
        let limits = [
            ("display-name", 64),
            ("pronouns", 32),
            ("status", 128),
            ("bio", 300),
            ("homepage", 256),
            ("location", 64),
            ("timezone", 64),
            ("avatar", 256),
            ("color", 7),
        ];
        let empty = AccountRecord {
            display: "a".into(),
            ..AccountRecord::default()
        };
        let base = empty.encode_fields().len();
        for c in ['\\', '"', ';', ' ', '\u{1F600}', '\u{FFFF}'] {
            let mut record = empty.clone();
            for (key, max) in limits {
                record
                    .profile
                    .insert(key.to_owned(), std::iter::repeat_n(c, max).collect());
            }
            let cost = record.encode_fields().len() - base;
            assert!(cost <= super::PROFILE_RESERVE, "{c:?}: {cost}");
        }
    }
    use super::*;

    #[test]
    fn a_password_that_looks_like_a_login_token_still_logs_in() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store
            .register("carol", "fxlt1.not-a-token", None, None)
            .unwrap();
        assert!(store.verify_login("carol", "fxlt1.not-a-token").is_ok());
        assert!(store.verify_login("carol", "fxlt1.wrong").is_err());
    }

    #[test]
    fn token_only_changes_leave_the_account_fields_clock_alone() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("tess", "pw", None, None).unwrap();
        let before = store.record("tess").unwrap();
        let now = crate::state::now_millis();
        let issued = store
            .issue_login_token("tess", before.created_ms, now)
            .unwrap();
        assert_eq!(store.record("tess").unwrap().updated_ms, before.updated_ms);
        store
            .revoke_login_tokens("tess", Some(&issued.token), before.created_ms)
            .unwrap();
        assert_eq!(store.record("tess").unwrap().updated_ms, before.updated_ms);
        // A linked server's later email edit (made without these tokens)
        // wins over this record, and the revocation survives the merge.
        let mut edit = before.clone();
        edit.email = Some("new@example.org".to_owned());
        edit.updated_ms = before.updated_ms + 1;
        assert!(store.apply_record_with(edit, true, true));
        let merged = store.record("tess").unwrap();
        assert_eq!(merged.email.as_deref(), Some("new@example.org"));
        assert!(store.login_token_holder("tess", &issued.token).is_none());
    }

    #[test]
    fn a_login_token_is_only_issued_to_the_account_it_was_asked_for() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("dave", "pw", None, None).unwrap();
        let created = store.info("dave").unwrap().created_ms;
        let now = crate::state::now_millis();
        assert!(store.issue_login_token("dave", created + 1, now).is_err());
        assert!(store.record("dave").unwrap().login_tokens.is_empty());

        // A withdrawn token takes back its place and restores what it evicted.
        let mut first = Vec::new();
        for i in 0..MAX_LOGIN_TOKENS as u64 {
            first.push(store.issue_login_token("dave", created, now + i).unwrap());
        }
        let extra = store.issue_login_token("dave", created, now + 100).unwrap();
        assert_eq!(extra.evicted, vec![first[0].entry.clone()]);
        store.withdraw_login_token("dave", &extra);
        assert!(store.verify_login("dave", &extra.token).is_err());
        assert!(store.verify_login("dave", &first[0].token).is_ok());
        assert_eq!(
            store.record("dave").unwrap().login_tokens.len(),
            MAX_LOGIN_TOKENS
        );
    }

    #[test]
    fn login_tokens_sync_and_survive_peers_that_do_not_know_them() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("bob", "pw", None, None).unwrap();
        let created = store.info("bob").unwrap().created_ms;
        let token = store
            .issue_login_token("bob", created, crate::state::now_millis())
            .unwrap()
            .token;
        assert!(store.verify_login("bob", &token).is_ok());
        assert!(store.verify_login("bob", "fxlt1.forged").is_err());
        assert!(
            store.verify_password("bob", &token).is_err(),
            "not a password"
        );

        let record = store.record("bob").unwrap();
        let fields = record.encode_fields();
        assert!(AccountRecord::carries_login_tokens(&fields));
        let decoded = AccountRecord::decode_fields("bob", record.updated_ms, &fields).unwrap();
        assert_eq!(decoded.login_tokens, record.login_tokens);

        // A newer record from a peer without login tokens keeps ours.
        let mut older_peer = record.clone();
        older_peer.login_tokens.clear();
        older_peer.updated_ms += 1;
        assert!(store.apply_record_with(older_peer.clone(), true, false));
        assert!(store.verify_login("bob", &token).is_ok());
        // ...but not once the password changed there.
        let mut new_password = older_peer;
        new_password.password_hash =
            Some(AccountStore::hash_password("pw2", "othersaltvalue").unwrap());
        new_password.updated_ms += 1;
        let backup = store.record("bob").unwrap();
        assert!(store.apply_record_with(new_password, true, false));
        assert!(
            store.verify_login("bob", &token).is_err(),
            "password change ends tokens"
        );
        assert!(store.apply_record_with(
            AccountRecord {
                updated_ms: backup.updated_ms + 10,
                ..backup
            },
            true,
            true
        ));
        // Restoring the old password does not bring the ended token back:
        // its generation is over.
        assert!(store.verify_login("bob", &token).is_err());
        let token = store
            .issue_login_token("bob", created, crate::state::now_millis())
            .unwrap()
            .token;
        // A newer record that merely has not seen the token keeps it...
        let mut unaware = store.record("bob").unwrap();
        unaware.login_tokens.clear();
        unaware.updated_ms += 1;
        assert!(store.apply_record_with(unaware, true, true));
        assert!(store.verify_login("bob", &token).is_ok());
        // ...one that revoked it removes it, even when it is older than an
        // unrelated change made here meanwhile.
        let hash = token_hash(&token);
        let mut revoked = store.record("bob").unwrap();
        revoked.login_tokens.clear();
        revoked.revoked_tokens.push(RevokedToken {
            id: token_id(&hash).to_owned(),
            expires_ms: u64::MAX,
            unheld: false,
        });
        revoked.updated_ms -= 1;
        assert!(store.update_managed("bob", |r| r.email = Some("b@example.org".into())));
        assert!(store.apply_record_with(revoked, true, true));
        assert!(store.verify_login("bob", &token).is_err());
        // The revocation then travels on with every newer record.
        assert!(!store.record("bob").unwrap().revoked_tokens.is_empty());
    }

    #[test]
    fn a_local_revocation_is_remembered_for_the_sync() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("erin", "pw", None, None).unwrap();
        let created = store.info("erin").unwrap().created_ms;
        let now = crate::state::now_millis();
        let issued = store.issue_login_token("erin", created, now).unwrap();
        assert_eq!(store.revoke_login_tokens("erin", None, created), Ok(true));
        assert_eq!(
            store.revoke_login_tokens("erin", None, created + 1),
            Err(())
        );
        let record = store.record("erin").unwrap();
        assert!(record.login_tokens.is_empty());
        // `REVOKE *` moves the floor: it also covers tokens a linked server
        // issued that this one has not seen.
        assert!(record.tokens_floor_ms >= issued.entry.created_ms);
        let fields = record.encode_fields();
        let decoded = AccountRecord::decode_fields("erin", record.updated_ms, &fields).unwrap();
        assert_eq!(decoded.tokens_floor_ms, record.tokens_floor_ms);
        // A withdrawn issuance after a later change restores nothing.
        let second = store.issue_login_token("erin", created, now).unwrap();
        store.update_managed("erin", |r| r.email = Some("e@example.org".into()));
        store.withdraw_login_token("erin", &second);
        assert!(store.record("erin").unwrap().login_tokens.is_empty());
    }

    #[test]
    fn a_revocation_that_no_longer_fits_still_voids_its_token() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("finn", "pw", None, None).unwrap();
        let created = store.info("finn").unwrap().created_ms;
        let now = crate::state::now_millis();
        let first = store.issue_login_token("finn", created, now).unwrap();
        // A peer still holding the first token, with a newer unrelated edit.
        let mut peer = store.record("finn").unwrap();
        assert!(
            store
                .revoke_login_tokens("finn", Some(&first.token), created)
                .is_ok()
        );
        // Many later revocations push the first one out of the list...
        for i in 0..=MAX_REVOKED_TOKENS as u64 {
            let t = store
                .issue_login_token("finn", created, now + 1 + i)
                .unwrap();
            store
                .revoke_login_tokens("finn", Some(&t.token), created)
                .unwrap();
        }
        let record = store.record("finn").unwrap();
        assert!(record.revoked_tokens.len() <= MAX_REVOKED_TOKENS);
        assert!(
            record.tokens_floor_ms >= first.entry.created_ms,
            "...into the floor"
        );
        // ...and the peer's newer record cannot bring it back.
        peer.updated_ms = record.updated_ms + 1;
        peer.email = Some("f@example.org".into());
        assert!(store.apply_record_with(peer, true, true));
        assert!(store.login_token_holder("finn", &first.token).is_none());
    }

    #[test]
    fn a_credential_removal_on_a_peer_voids_tokens_it_never_saw() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("gwen", "pw", None, None).unwrap();
        let created = store.info("gwen").unwrap().created_ms;
        let before = store.record("gwen").unwrap();
        // Issued here during a split; the peer never saw it.
        let token = store
            .issue_login_token("gwen", created, crate::state::now_millis())
            .unwrap();
        let mut removal = before;
        void_login_tokens(&mut removal);
        removal.updated_ms = store.record("gwen").unwrap().updated_ms + 1;
        assert!(store.apply_record_with(removal, true, true));
        assert!(store.login_token_holder("gwen", &token.token).is_none());
        // An unrelated edit merges independently issued tokens as before.
        let fresh = store
            .issue_login_token("gwen", created, crate::state::now_millis() + 5)
            .unwrap();
        let mut edit = store.record("gwen").unwrap();
        edit.login_tokens.clear();
        edit.email = Some("g@example.org".into());
        edit.updated_ms += 1;
        assert!(store.apply_record_with(edit, true, true));
        assert!(store.login_token_holder("gwen", &fresh.token).is_some());
    }

    #[test]
    fn a_legacy_peer_removing_a_certificate_ends_the_tokens() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("kim", "pw", None, None).unwrap();
        let created = store.info("kim").unwrap().created_ms;
        assert!(store.update_managed("kim", |r| r.fingerprints = vec!["ab12".into()]));
        let token = store
            .issue_login_token("kim", created, crate::state::now_millis())
            .unwrap();
        // An email-only edit from a peer without login tokens keeps them...
        let mut edit = store.record("kim").unwrap();
        edit.login_tokens.clear();
        edit.email = Some("k@example.org".into());
        edit.updated_ms += 1;
        assert!(store.apply_record_with(edit, true, false));
        assert!(store.login_token_holder("kim", &token.token).is_some());
        // ...a certificate removed there ends them.
        let mut removal = store.record("kim").unwrap();
        removal.login_tokens.clear();
        removal.fingerprints.clear();
        removal.updated_ms += 1;
        assert!(store.apply_record_with(removal, true, false));
        assert!(store.login_token_holder("kim", &token.token).is_none());
    }

    #[test]
    fn an_older_record_still_brings_its_unseen_tokens() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("jo", "pw", None, None).unwrap();
        let created = store.info("jo").unwrap().created_ms;
        // The peer issued a token during a split...
        let peer = AccountStore::new(CaseMapping::Ascii);
        peer.apply_record(store.record("jo").unwrap(), true);
        let token = peer
            .issue_login_token("jo", created, crate::state::now_millis())
            .unwrap();
        let mut older = peer.record("jo").unwrap();
        // ...while this server saved a newer, unrelated edit.
        assert!(store.update_managed("jo", |r| r.email = Some("j@example.org".into())));
        let ours = store.record("jo").unwrap().updated_ms;
        older.updated_ms = ours - 10;
        assert!(older.updated_ms < ours, "the incoming record is older");
        assert!(store.apply_record_with(older, true, true));
        assert!(store.login_token_holder("jo", &token.token).is_some());
        assert_eq!(
            store.info("jo").unwrap().email.as_deref(),
            Some("j@example.org"),
            "the newer email stays"
        );
    }

    #[test]
    fn a_revocation_ends_a_token_whose_issuer_clock_runs_ahead() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("ivy", "pw", None, None).unwrap();
        let created = store.info("ivy").unwrap().created_ms;
        let before = store.record("ivy").unwrap();
        // Issued here with a clock a minute ahead of the peer's; the peer
        // then voids every token (its floor is behind this token's time).
        let ahead = crate::state::now_millis() + 60_000;
        let token = store.issue_login_token("ivy", created, ahead).unwrap();
        let mut removal = before;
        removal.login_tokens.clear();
        removal.tokens_gen += 1;
        removal.tokens_floor_ms = crate::state::now_millis();
        removal.updated_ms = store.record("ivy").unwrap().updated_ms + 1;
        assert!(store.apply_record_with(removal, true, true));
        assert!(store.login_token_holder("ivy", &token.token).is_none());
        // Tokens issued afterwards belong to the new generation.
        let fresh = store.issue_login_token("ivy", created, ahead + 1).unwrap();
        assert!(store.login_token_holder("ivy", &fresh.token).is_some());
    }

    #[test]
    fn a_named_revocation_in_a_split_survives_a_later_floor_rise() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("lou", "pw", None, None).unwrap();
        let created = store.info("lou").unwrap().created_ms;
        // A peer whose clock runs a minute ahead issues a token during a
        // split...
        let peer = AccountStore::new(CaseMapping::Ascii);
        peer.apply_record(store.record("lou").unwrap(), true);
        let ahead = crate::state::now_millis() + 60_000;
        let token = peer.issue_login_token("lou", created, ahead).unwrap();
        // ...that this server revokes by value without holding it...
        assert_eq!(
            store.revoke_login_tokens("lou", Some(&token.token), created),
            Ok(false)
        );
        // ...and then its floor rises past now (other revocations overflowed
        // into it), still below the token's issue time.
        store.update_inner("lou", |r| {
            r.tokens_floor_ms = crate::state::now_millis() + 30_000;
            prune_revoked(r, crate::state::now_millis());
            true
        });
        let mut theirs = peer.record("lou").unwrap();
        theirs.updated_ms = store.record("lou").unwrap().updated_ms + 1;
        assert!(store.apply_record_with(theirs, true, true));
        assert!(store.login_token_holder("lou", &token.token).is_none());
    }

    #[test]
    fn an_unheld_revocation_outlasts_a_floor_rise_from_overflow() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("pat", "pw", None, None).unwrap();
        let created = store.info("pat").unwrap().created_ms;
        let now = crate::state::now_millis();
        // The issuer's floor runs two days ahead (its own overflowed
        // revocations raised it): its token is stamped just above it.
        let peer = AccountStore::new(CaseMapping::Ascii);
        peer.apply_record(store.record("pat").unwrap(), true);
        assert!(peer.update_managed("pat", |r| r.tokens_floor_ms = now + 2 * 86_400_000));
        let token = peer.issue_login_token("pat", created, now).unwrap();
        // This server revokes it without holding it...
        assert_eq!(
            store.revoke_login_tokens("pat", Some(&token.token), created),
            Ok(false)
        );
        // ...then more revocations than fit overflow into its floor, which
        // ends up past now and past a day ahead, still below the token.
        assert!(store.update_managed("pat", |r| {
            r.revoked_tokens
                .extend((0..MAX_REVOKED_TOKENS as u64 + 8).map(|i| RevokedToken {
                    id: format!("{i:016x}"),
                    expires_ms: now + 86_400_000 + 3_600_000 + i + LOGIN_TOKEN_TTL_MS,
                    unheld: false,
                }));
            prune_revoked(r, now);
        }));
        let record = store.record("pat").unwrap();
        assert!(record.tokens_floor_ms > now + 86_400_000);
        assert!(record.revoked_tokens.iter().any(|r| r.unheld));
        let mut theirs = peer.record("pat").unwrap();
        theirs.updated_ms = record.updated_ms + 1;
        assert!(store.apply_record_with(theirs, true, true));
        assert!(store.login_token_holder("pat", &token.token).is_none());
    }

    #[test]
    fn a_revocation_outlives_its_expiry_by_the_clock_difference_of_two_servers() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("uma", "pw", None, None).unwrap();
        let mut record = store.record("uma").unwrap();
        let expires = 1_000_000_000_000;
        record.revoked_tokens = vec![RevokedToken {
            id: "00000000000000aa".into(),
            expires_ms: expires,
            unheld: true,
        }];
        // A server a day fast reaches the expiry while a server a day slow
        // still reads the token as valid: the marker must stay.
        prune_revoked(&mut record, expires + 2 * MAX_CLOCK_SKEW_MS - 1);
        assert_eq!(record.revoked_tokens.len(), 1);
        prune_revoked(&mut record, expires + 2 * MAX_CLOCK_SKEW_MS);
        assert!(record.revoked_tokens.is_empty());
    }

    #[test]
    fn the_generation_history_survives_a_restart() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("rio", "pw", None, None).unwrap();
        assert!(store.update_managed("rio", void_login_tokens));
        assert!(store.update_managed("rio", void_login_tokens));
        let before = store.record("rio").unwrap();
        assert!(!before.tokens_gen_seen.is_empty());
        // The accounts table keeps the record's base columns plus `extra`.
        let mut loaded = before.clone();
        loaded.tokens_gen_seen.clear();
        loaded.tokens_gen = 0;
        loaded.apply_extra(&before.encode_extra());
        assert_eq!(loaded.tokens_gen, before.tokens_gen);
        assert_eq!(loaded.tokens_gen_seen, before.tokens_gen_seen);
        // An older generation it has seen still loses the merge after the
        // restart instead of reading as independent.
        let old = *before.tokens_gen_seen.last().unwrap();
        assert_ne!(old, 0);
        let (merged, _) = merge_generations(
            (loaded.tokens_gen, &loaded.tokens_gen_seen),
            (old, &Vec::new()),
        );
        assert_eq!(merged, before.tokens_gen);
    }

    #[test]
    fn unheld_revocations_that_overflow_end_every_token_the_same_way_everywhere() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("ivo", "pw", None, None).unwrap();
        let now = crate::state::now_millis();
        let mut a = store.record("ivo").unwrap();
        a.revoked_tokens = (0..MAX_REVOKED_TOKENS as u64 + 1)
            .map(|i| RevokedToken {
                id: format!("{i:016x}"),
                expires_ms: now + LOGIN_TOKEN_TTL_MS + i,
                unheld: true,
            })
            .collect();
        let mut b = a.clone();
        b.revoked_tokens.reverse();
        let before = a.tokens_gen;
        prune_revoked(&mut a, now);
        prune_revoked(&mut b, now);
        assert_eq!(a.revoked_tokens.len(), MAX_REVOKED_TOKENS);
        assert!(
            a.tokens_gen >> 32 > before >> 32,
            "a new generation ends them all"
        );
        assert_eq!(
            (a.tokens_gen, &a.revoked_tokens),
            (b.tokens_gen, &b.revoked_tokens)
        );
        // The floor moved too: a peer whose history is full of newer
        // counters cannot take this invalidation for one it already saw.
        assert!(a.tokens_floor_ms >= now);
        let peer_seen: Vec<u64> = (1..=GEN_HISTORY as u64)
            .map(|c| ((before >> 32) + 1 + c) << 32)
            .collect();
        let peer = ((before >> 32) + 2 + GEN_HISTORY as u64) << 32;
        let (merged, _) = merge_generations_at(
            (peer, &peer_seen, now - 3 * MAX_CLOCK_SKEW_MS),
            (a.tokens_gen, &a.tokens_gen_seen, a.tokens_floor_ms),
        );
        assert_ne!(merged, peer, "the overflow invalidation is not an ancestor");
    }

    #[test]
    fn independent_revocations_in_a_split_end_tokens_issued_between_them() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("kim", "pw", None, None).unwrap();
        let created = store.info("kim").unwrap().created_ms;
        let base = store.record("kim").unwrap();
        // This side revokes everything, then issues a token with a clock
        // ahead of the peer's...
        store.update_managed("kim", void_login_tokens);
        let ahead = crate::state::now_millis() + 60_000;
        let token = store.issue_login_token("kim", created, ahead).unwrap();
        // ...while the peer revokes everything on its own.
        let mut peer = base;
        void_login_tokens(&mut peer);
        peer.updated_ms = store.record("kim").unwrap().updated_ms + 1;
        assert!(store.apply_record_with(peer.clone(), true, true));
        assert!(store.login_token_holder("kim", &token.token).is_none());
        // Both sides land on the same generation, and a token issued once
        // both revocations are known stays valid.
        let merged = store.record("kim").unwrap();
        assert_eq!(merged.tokens_gen >> 32, 2);
        let back = merge_generations(
            (peer.tokens_gen, &peer.tokens_gen_seen),
            (merged.tokens_gen, &merged.tokens_gen_seen),
        );
        assert_eq!(back.0, merged.tokens_gen);
        let fresh = store.issue_login_token("kim", created, ahead + 1).unwrap();
        assert!(store.login_token_holder("kim", &fresh.token).is_some());
    }

    #[test]
    fn a_revocation_in_a_split_ends_a_token_of_a_side_with_more_revocations() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("ada", "pw", None, None).unwrap();
        let created = store.info("ada").unwrap().created_ms;
        let base = store.record("ada").unwrap();
        // This side revokes everything twice (a higher counter), then issues
        // a token with a clock ahead of the peer's...
        store.update_managed("ada", void_login_tokens);
        store.update_managed("ada", void_login_tokens);
        let ahead = crate::state::now_millis() + 60_000;
        let token = store.issue_login_token("ada", created, ahead).unwrap();
        // ...while the peer, not knowing either, revokes everything once.
        let mut peer = base;
        void_login_tokens(&mut peer);
        peer.updated_ms = store.record("ada").unwrap().updated_ms + 1;
        assert!(store.apply_record_with(peer, true, true));
        assert!(
            store.login_token_holder("ada", &token.token).is_none(),
            "the peer's revocation ends it, whatever the counters say"
        );
        // A token issued once both are known survives the next sync of the
        // merged record (which already includes both).
        let fresh = store.issue_login_token("ada", created, ahead + 1).unwrap();
        let mut again = store.record("ada").unwrap();
        again.login_tokens.clear();
        again.updated_ms += 1;
        store.apply_record_with(again, true, true);
        assert!(store.login_token_holder("ada", &fresh.token).is_some());
    }

    #[test]
    fn an_ancestor_cut_from_the_history_does_not_end_newer_tokens() {
        // An unchanged peer still at g1 rejoins after this side invalidated
        // more often than its history remembers, long after g1.
        let mut record = AccountRecord::default();
        void_login_tokens(&mut record);
        let g1 = (record.tokens_gen, record.tokens_floor_ms);
        for _ in 0..=GEN_HISTORY {
            void_login_tokens(&mut record);
        }
        assert!(
            !record.tokens_gen_seen.contains(&g1.0),
            "cut from the history"
        );
        let later = g1.1 + 3 * MAX_CLOCK_SKEW_MS;
        let (merged, _) = merge_generations_at(
            (record.tokens_gen, &record.tokens_gen_seen, later),
            (g1.0, &[], g1.1),
        );
        assert_eq!(merged, record.tokens_gen, "the newer generation stays");
        // Within the clock difference it still counts as independent.
        let (close, _) = merge_generations_at(
            (record.tokens_gen, &record.tokens_gen_seen, g1.1 + 1),
            (g1.0, &[], g1.1),
        );
        assert_ne!(close, record.tokens_gen);
    }

    #[test]
    fn a_later_generation_that_includes_the_other_wins_the_merge() {
        // Revoked once (g1), synced, then revoked again (g2) on one side:
        // g2 includes g1, so tokens of g2 stay valid when g1 comes back.
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("eli", "pw", None, None).unwrap();
        let mut record = store.record("eli").unwrap();
        void_login_tokens(&mut record);
        let g1 = (record.tokens_gen, record.tokens_gen_seen.clone());
        void_login_tokens(&mut record);
        let merged = merge_generations((record.tokens_gen, &record.tokens_gen_seen), (g1.0, &g1.1));
        assert_eq!(merged.0, record.tokens_gen);
        let other_way =
            merge_generations((g1.0, &g1.1), (record.tokens_gen, &record.tokens_gen_seen));
        assert_eq!(other_way, merged);
    }

    #[test]
    fn void_tokens_do_not_push_a_valid_one_out_of_an_older_merge() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("max", "pw", None, None).unwrap();
        let created = store.info("max").unwrap().created_ms;
        let older = store.record("max").unwrap();
        let now = crate::state::now_millis();
        for i in 0..MAX_LOGIN_TOKENS as u64 {
            store
                .issue_login_token("max", created, now + 1_000 + i)
                .unwrap();
        }
        // The peer's record is older, but it voided every token and then
        // issued one of the new generation (earlier than ours).
        let mut peer = older;
        void_login_tokens(&mut peer);
        let token = format!("{LOGIN_TOKEN_PREFIX}from-the-peer");
        peer.login_tokens.push(LoginToken {
            hash: token_hash(&token),
            created_ms: peer.tokens_floor_ms + 1,
            expires_ms: peer.tokens_floor_ms + 1 + LOGIN_TOKEN_TTL_MS,
            generation: peer.tokens_gen,
        });
        assert!(store.apply_record_with(peer, true, true));
        assert!(store.login_token_holder("max", &token).is_some());
    }

    #[test]
    fn a_withdrawn_issue_gives_back_the_evicted_token_and_the_floor() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("lee", "pw", None, None).unwrap();
        let created = store.info("lee").unwrap().created_ms;
        let now = crate::state::now_millis();
        // A full revocation list whose entries all outlast the tokens below.
        assert!(store.update_managed("lee", |r| {
            r.revoked_tokens = (0..MAX_REVOKED_TOKENS as u64)
                .map(|i| RevokedToken {
                    id: format!("{i:016x}"),
                    expires_ms: now + LOGIN_TOKEN_TTL_MS + 1_000 + i,
                    unheld: false,
                })
                .collect();
        }));
        let oldest = store.issue_login_token("lee", created, now).unwrap();
        for i in 1..MAX_LOGIN_TOKENS as u64 {
            store.issue_login_token("lee", created, now + i).unwrap();
        }
        let before = store.record("lee").unwrap();
        let issued = store
            .issue_login_token("lee", created, now + MAX_LOGIN_TOKENS as u64)
            .unwrap();
        assert_eq!(issued.evicted.len(), 1);
        assert!(store.login_token_holder("lee", &oldest.token).is_none());
        store.withdraw_login_token("lee", &issued);
        let after = store.record("lee").unwrap();
        assert!(store.login_token_holder("lee", &oldest.token).is_some());
        assert!(store.login_token_holder("lee", &issued.token).is_none());
        assert_eq!(after.tokens_floor_ms, before.tokens_floor_ms);
        assert_eq!(after.revoked_tokens, before.revoked_tokens);
    }

    #[test]
    fn an_explicit_revoke_of_an_evicted_token_survives_a_failed_issue() {
        let store = AccountStore::new(CaseMapping::Ascii);
        store.register("hal", "pw", None, None).unwrap();
        let created = store.info("hal").unwrap().created_ms;
        let now = crate::state::now_millis();
        let oldest = store.issue_login_token("hal", created, now).unwrap();
        for i in 1..MAX_LOGIN_TOKENS as u64 {
            store.issue_login_token("hal", created, now + i).unwrap();
        }
        let issued = store
            .issue_login_token("hal", created, now + MAX_LOGIN_TOKENS as u64)
            .unwrap();
        assert_eq!(issued.evicted.len(), 1);
        // The evicted token is revoked while the issue's save is pending...
        assert!(
            store
                .revoke_login_tokens("hal", Some(&oldest.token), created)
                .is_ok()
        );
        // ...so the failed issue's rollback must not bring it back.
        store.withdraw_login_token("hal", &issued);
        assert!(store.login_token_holder("hal", &oldest.token).is_none());
    }

    fn store() -> AccountStore {
        let store = AccountStore::new(CaseMapping::Ascii);
        let hash = AccountStore::hash_password("s3cret", "fixedsaltvalue").unwrap();
        store.upsert_password("Alice", hash);
        store.add_fingerprint("Alice", "deadbeef".to_owned());
        store
    }

    #[test]
    fn password_roundtrip_and_case_insensitive() {
        let s = store();
        assert_eq!(s.verify_password("alice", "s3cret").unwrap(), "Alice");
        assert_eq!(s.verify_password("ALICE", "s3cret").unwrap(), "Alice");
    }

    #[test]
    fn wrong_password_and_unknown_account_rejected() {
        let s = store();
        assert_eq!(
            s.verify_password("alice", "wrong"),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            s.verify_password("nobody", "s3cret"),
            Err(AuthError::InvalidCredentials)
        );
    }

    #[test]
    fn set_password_uses_distinct_random_salts() {
        let s = AccountStore::new(CaseMapping::Ascii);
        s.set_password("alice", "hunter2").unwrap();
        s.set_password("bob", "hunter2").unwrap();
        // Same password under two accounts must not produce identical hashes.
        let (_, ca) = s.scram_lookup("alice").unwrap();
        let (_, cb) = s.scram_lookup("bob").unwrap();
        assert_ne!(ca.salt, cb.salt, "SCRAM salts must be random per account");
        // ...yet both still verify.
        assert_eq!(s.verify_password("alice", "hunter2").unwrap(), "alice");
        assert_eq!(s.verify_password("bob", "hunter2").unwrap(), "bob");
        // Re-setting the same password re-salts (new hash), still verifies.
        let (_, before) = s.scram_lookup("alice").unwrap();
        s.set_password("alice", "hunter2").unwrap();
        let (_, after) = s.scram_lookup("alice").unwrap();
        assert_ne!(before.salt, after.salt);
        assert_eq!(s.verify_password("alice", "hunter2").unwrap(), "alice");
    }

    #[test]
    fn password_hash_account_can_scram_with_an_explicit_credential() {
        // The production-recommended shape: a hash-only account (the server
        // never sees the plaintext) plus the SCRAM credential minted alongside
        // it. Without the credential SCRAM is impossible; with it, it works.
        let s = AccountStore::new(CaseMapping::Ascii);
        let hash = AccountStore::hash_password("hunter2", "saltyseedvalue").unwrap();
        s.upsert_password("Alice", hash);
        assert!(
            s.scram_lookup("alice").is_none(),
            "a hash-only account has no SCRAM material"
        );

        let creds = scram::derive("hunter2", b"0123456789abcdef", SCRAM_ITERATIONS);
        let token = creds.encode();
        s.upsert_scram("Alice", ScramCreds::decode(&token).unwrap());

        let (display, found) = s.scram_lookup("alice").unwrap();
        assert_eq!(display, "Alice");
        assert_eq!(found.stored_key, creds.stored_key);
        assert_eq!(found.server_key, creds.server_key);
        // PLAIN keeps working from the Argon2 hash.
        assert_eq!(s.verify_password("alice", "hunter2").unwrap(), "Alice");
    }

    #[test]
    fn fingerprint_auth() {
        let s = store();
        assert_eq!(s.verify_fingerprint("", "deadbeef").unwrap(), "Alice");
        assert_eq!(s.verify_fingerprint("alice", "deadbeef").unwrap(), "Alice");
        assert_eq!(
            s.verify_fingerprint("bob", "deadbeef"),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            s.verify_fingerprint("", "0000"),
            Err(AuthError::InvalidCredentials)
        );
    }
}
