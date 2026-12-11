//! Voice/video calls (`ferrix.chat/calls`, `[calls]`).
//!
//! The server never touches media. It carries and polices the signalling,
//! keeps the authoritative state of every call, hands out short-lived
//! STUN/TURN and SFU credentials and enforces moderation:
//!
//! - **1:1 calls** are WebRTC between the two browsers (TURN as relay
//!   fallback). Signalling travels as `TAGMSG` with client tags —
//!   `+ferrix.chat/call=offer|ringing|answer|candidate|reject|hangup|media|part`
//!   plus a `+ferrix.chat/call-id` on every frame; the payload (SDP, ICE
//!   candidates) rides in further client tags the server does not interpret.
//!   Frames only reach connections that negotiated the capability, a call is
//!   bound to the one connection (device) that placed or answered it, and the
//!   server ends calls that ring too long, last too long or lose a party.
//! - **Channel calls** are started, joined and moderated with the `CALL`
//!   command. Media goes through an SFU (the LiveKit token/room-service API,
//!   [`crate::config::SfuConfig`]) or, for small calls without one, a mesh of
//!   1:1 WebRTC connections signalled like 1:1 calls.
//!
//! See `docs/guide/calls-e2ee.md` for the wire protocol.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::RwLock;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::Sha256;

use crate::cap::Cap;
use crate::config::{CallsConfig, ChannelLevel, GroupMedia};
use crate::state::{ClientEntry, MemberPrefix, Server, now_millis, now_unix};
use crate::wire::Line;

/// The signalling protocol version advertised in the capability value.
pub const PROTOCOL_VERSION: u32 = 2;

/// The client tag carrying the call frame kind.
pub const CALL_TAG: &str = "+ferrix.chat/call";
/// The client tag carrying the call id.
pub const CALL_ID_TAG: &str = "+ferrix.chat/call-id";
/// The client tag carrying why a call ended.
pub const REASON_TAG: &str = "+ferrix.chat/call-reason";

/// The signalling frame kinds the server understands.
pub const KINDS: &[&str] = &[
    "offer",
    "ringing",
    "answer",
    "candidate",
    "reject",
    "hangup",
    "media",
    "part",
    "key",
];

/// How long an ended call id is remembered (late frames get `CALL_ENDED`).
const TOMBSTONE_MS: u64 = 5 * 60 * 1000;

/// A valid call id: 1–64 characters of `[A-Za-z0-9_-]`.
#[must_use]
pub fn valid_call_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Who a user is for call purposes: the account when logged in, else the
/// nick (both folded) — so a reconnecting device is recognised.
#[must_use]
pub fn party_key(server: &Server, account: Option<&str>, nick: &str) -> String {
    match account {
        Some(account) => format!("a:{}", server.fold(account)),
        None => format!("n:{}", server.fold(nick)),
    }
}

/// Where a call party is reached: the user entry and the one connection
/// (device) the call is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    /// The user's entry id.
    pub user: u64,
    /// The bound connection's id.
    pub conn: u64,
}

/// A 1:1 call the server is tracking (offered or established).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// Folded nick of the caller (when the call was placed).
    pub caller: String,
    /// Folded nick of the callee (when the call was placed).
    pub callee: String,
    /// The caller's identity ([`party_key`]).
    pub caller_key: String,
    /// The callee's identity, when the callee is local.
    pub callee_key: Option<String>,
    /// The caller's device (meaningless when the caller is remote).
    pub caller_at: Binding,
    /// The caller's network uid when it is a user of another server (this
    /// server then tracks the call for its local callee).
    pub caller_remote: Option<String>,
    /// The local callee's user id (every device of it rings).
    pub callee_user: Option<u64>,
    /// The device that answered.
    pub callee_at: Option<Binding>,
    /// Whether it was answered.
    pub established: bool,
    /// When it was offered (ms).
    pub started_ms: u64,
    /// Since when a party's device has been gone (ms), if one is.
    pub lost_since: Option<u64>,
}

/// Which side of a 1:1 call someone is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Placed the call.
    Caller,
    /// Was called.
    Callee,
}

/// A channel-call participant.
#[derive(Debug, Clone)]
pub struct Participant {
    /// Identity ([`party_key`]): a reconnecting device takes its place.
    pub key: String,
    /// Where it is reached (meaningless for a remote participant).
    pub at: Binding,
    /// The user's network-wide id.
    pub uid: String,
    /// Connected to another server, which is authoritative for it.
    pub remote: bool,
    /// Current nick (display).
    pub nick: String,
    /// The SFU identity (unique per join).
    pub sid: String,
    /// Sending audio.
    pub audio: bool,
    /// Sending video.
    pub video: bool,
    /// Sharing its screen.
    pub screen: bool,
    /// Audio withheld by a moderator (or a moderated channel).
    pub muted: bool,
    /// Muted by a call moderator: kept across a resume. A channel's own
    /// restriction (no voice in a moderated channel, a ban) is worked out
    /// afresh at every join, so it ends once the user may speak again.
    pub mod_muted: bool,
    /// Connection quality the client reports (`ok`, `poor`,
    /// `reconnecting`), or `lost` while its connection is gone.
    pub conn: String,
    /// Since when its connection has been gone (ms), if it is.
    pub lost_since: Option<u64>,
    /// Its public key for end-to-end media encryption, as its client
    /// published it (opaque to the server).
    pub pubkey: Option<String>,
    /// When it joined (ms). If one identity joins on two servers at once,
    /// the later join wins everywhere.
    pub joined_ms: u64,
}

/// A valid E2EE call public key: 1–200 base64url characters.
#[must_use]
pub fn valid_pubkey(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 200
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Participant {
    /// The `PARTICIPANT` flags token:
    /// `audio=on,video=off,muted=no,conn=ok,screen=off,sid=…[,key=…]`.
    #[must_use]
    pub fn flags(&self) -> String {
        let on = |b: bool| if b { "on" } else { "off" };
        let mut flags = format!(
            "audio={},video={},muted={},conn={},screen={},sid={}",
            on(self.audio),
            on(self.video),
            if self.muted { "yes" } else { "no" },
            self.conn,
            on(self.screen),
            self.sid
        );
        if let Some(key) = &self.pubkey {
            flags.push_str(",key=");
            flags.push_str(key);
        }
        flags
    }

    /// The participant as JSON (for `JOINED`).
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut value = json!({
            "nick": self.nick,
            "sid": self.sid,
            "audio": self.audio,
            "video": self.video,
            "screen": self.screen,
            "muted": self.muted,
            "conn": self.conn,
        });
        if let Some(key) = &self.pubkey {
            value["key"] = json!(key);
        }
        value
    }

    /// The participant as an `SCALLP` record.
    #[must_use]
    pub fn to_link_json(&self) -> Value {
        let mut value = self.to_json();
        value["party"] = json!(self.key);
        value["joined"] = json!(self.joined_ms);
        // Why it is muted: a moderator's mute follows the identity to
        // another server, a listen-only seat (a channel ban, say) does not.
        value["mod_muted"] = json!(self.mod_muted);
        value
    }

    /// A remote participant from an `SCALLP` record of user `uid`.
    #[must_use]
    pub fn from_link_json(uid: &str, value: &Value) -> Option<Self> {
        let text = |k: &str| value.get(k).and_then(Value::as_str).map(str::to_owned);
        let flag = |k: &str| value.get(k).and_then(Value::as_bool).unwrap_or(false);
        // Every field may end up in an IRC line: check it against its wire
        // grammar (JSON decoding can produce line delimiters).
        let key = text("party").filter(|k| valid_party_key(k))?;
        let nick = text("nick").filter(|n| n.len() <= 64 && crate::casemap::is_valid_nick(n))?;
        let sid = text("sid").filter(|s| valid_seat_id(s))?;
        let conn = text("conn")
            .filter(|c| matches!(c.as_str(), "ok" | "poor" | "reconnecting" | "lost"))
            .unwrap_or_else(|| "ok".to_owned());
        Some(Self {
            key,
            at: Binding { user: 0, conn: 0 },
            uid: uid.to_owned(),
            remote: true,
            nick,
            sid,
            audio: flag("audio"),
            video: flag("video"),
            screen: flag("screen"),
            muted: flag("muted"),
            // A moderator's mute, sent apart from the effective one; an older
            // peer sends only the latter, treated as one that lasts.
            mod_muted: value
                .get("mod_muted")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| flag("muted")),
            conn,
            lost_since: None,
            pubkey: text("key").filter(|k| valid_pubkey(k)),
            joined_ms: value.get("joined").and_then(Value::as_u64).unwrap_or(0),
        })
    }
}

/// How a channel call carries its media.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupMode {
    /// Through the SFU.
    Sfu,
    /// Peer-to-peer between every pair.
    Mesh,
}

impl GroupMode {
    /// Wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            GroupMode::Sfu => "sfu",
            GroupMode::Mesh => "mesh",
        }
    }
}

/// Bytes of ban decisions (bans and lifted bans) one server lets its own
/// moderators record for a call. A decision already recorded can always be
/// changed (ban ↔ unban) — only new identities count against the limit, so
/// an unban is never lost to make room.
pub const MAX_BAN_BYTES: usize = 6 * 1024;

/// Bytes of ban decisions a call may hold in all, counting those replicated
/// from other servers: several servers that banned independently during a
/// split may together exceed [`MAX_BAN_BYTES`]. Room for 256 servers' full
/// lists (1.5 MiB), so in any real network the merged set holds every
/// decision and converges; only a flood past that drops new identities.
/// Decisions travel one per `SCALLMOD` record, so no link line limits this.
pub const MAX_BAN_BYTES_MERGED: usize = 256 * MAX_BAN_BYTES;

/// The latest decision time (ms) a ban record may carry on the wire — far
/// past any clock, and leaving room below `u64::MAX` for the later local
/// decisions that must follow it ([`Bans::ban`]).
pub const MAX_DECISION_AT: u64 = 1 << 53;

/// The ban decisions of a channel call: per identity ([`party_key`]),
/// whether it is banned and when that was decided. Unbans are kept as
/// decisions too, so a ban one side of a netsplit lifted does not come back
/// from the other side's older copy when the servers reconnect: the later
/// decision wins on every server.
///
/// The list is bounded ([`MAX_BAN_BYTES_MERGED`]): past it the oldest
/// decisions (by decision time, then identity) drop out, and a floor
/// remembers the newest one dropped so that nothing as old comes back in.
/// Every server thus keeps the newest decisions of the whole network, the
/// same set whatever order the records arrive in.
#[derive(Debug, Clone, Default)]
pub struct Bans {
    decisions: HashMap<String, (bool, u64)>,
    /// The identities this server's own moderators added to the list, and
    /// their summed cost: [`MAX_BAN_BYTES`] bounds these, not what other
    /// servers replicated, so a server's moderators always have their share.
    local_keys: HashSet<String>,
    local_bytes: usize,
    /// `decisions` ordered oldest first, for eviction.
    by_age: BTreeSet<(u64, String)>,
    /// The summed [`Bans::cost`] of `decisions`, kept in step so a size
    /// check stays O(1) however large the merged list grows.
    bytes: usize,
    /// The newest decision evicted to keep the list in bounds: a decision
    /// not newer than it is ignored (it would be evicted again, and a
    /// lifted ban's older copy must not come back).
    floor: Option<(u64, String)>,
}

/// Two lists are equal when they hold the same decisions (which server's
/// moderators added them is bookkeeping, not ban state).
impl PartialEq for Bans {
    fn eq(&self, other: &Self) -> bool {
        self.decisions == other.decisions
    }
}

impl Eq for Bans {}

impl Bans {
    fn cost(key: &str) -> usize {
        // `["key",true,1234567890123],` in the record.
        key.len() + 26
    }

    /// Whether identity `key` is banned.
    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        self.decisions.get(key).is_some_and(|(banned, _)| *banned)
    }

    /// The banned identities, sorted.
    #[must_use]
    pub fn active(&self) -> Vec<&str> {
        let mut keys: Vec<&str> = self
            .decisions
            .iter()
            .filter(|(_, (banned, _))| *banned)
            .map(|(k, _)| k.as_str())
            .collect();
        keys.sort_unstable();
        keys
    }

    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.bytes
    }

    /// Whether a decision `(at, key)` is at or below the eviction floor.
    fn below_floor(&self, key: &str, at: u64) -> bool {
        self.floor
            .as_ref()
            .is_some_and(|(f_at, f_key)| (at, key) <= (*f_at, f_key.as_str()))
    }

    /// Ban `key` by a local moderator, decided at `at` ms. Returns the time
    /// recorded (and to replicate): `at`, or just after the decision it
    /// replaces, so a moderator's decision always overrides the one they
    /// saw. `None` — and nothing changes — when the identity is new and
    /// the call's decisions are at their size limit ([`MAX_BAN_BYTES`]), or
    /// when no later time that peers accept ([`MAX_DECISION_AT`]) exists.
    pub fn ban(&mut self, key: &str, at: u64) -> Option<u64> {
        self.local(key, true, at)
    }

    /// Lift a ban on `key` (decided at `at` ms) by a local moderator. Always
    /// recorded for an identity with a decision; for an unknown one only
    /// while there is room (there is nothing to lift here then, but a
    /// server across a split may hold a ban). Returns the time recorded,
    /// as [`Bans::ban`] does.
    pub fn unban(&mut self, key: &str, at: u64) -> Option<u64> {
        self.local(key, false, at)
    }

    fn local(&mut self, key: &str, banned: bool, at: u64) -> Option<u64> {
        let at = match self.decisions.get(key) {
            // No successor of the stored time (only a corrupt record can
            // get there): refuse rather than report a decision that lost.
            Some(&(_, prev)) => at.max(prev.checked_add(1)?),
            None if self.local_bytes + Self::cost(key) > MAX_BAN_BYTES => return None,
            None => at,
        };
        // A new decision must sort after anything evicted (a peer's clock
        // may run ahead), or peers would ignore it.
        let at = match &self.floor {
            Some((f_at, f_key)) => Self::after(key, at, *f_at, f_key)?,
            None => at,
        };
        // A new identity that overfills the merged list evicts the oldest
        // decisions: it must outlive them, or it would evict itself and
        // the moderator's decision would be lost here and on every peer.
        let at = match self.eviction_cutoff(key) {
            Some((cut_at, cut_key)) => Self::after(key, at, cut_at, &cut_key)?,
            None => at,
        };
        // Never record a time peers would reject: the decision would not
        // replicate.
        if at > MAX_DECISION_AT {
            return None;
        }
        if !self.decisions.contains_key(key) && self.local_keys.insert(key.to_owned()) {
            self.local_bytes += Self::cost(key);
        }
        self.decide(key, banned, at);
        self.evict_to_fit();
        Some(at)
    }

    /// The earliest time from `at` on at which a decision on `key` sorts
    /// after decision `(b_at, b_key)` in eviction order (time, then
    /// identity). `None` when no such time exists.
    fn after(key: &str, at: u64, b_at: u64, b_key: &str) -> Option<u64> {
        if (at, key) > (b_at, b_key) {
            Some(at)
        } else if key > b_key {
            // `at` is at most `b_at`: the same instant already sorts after.
            Some(b_at)
        } else {
            b_at.checked_add(1)
        }
    }

    /// When a decision on new identity `key` would overfill the merged
    /// list: the newest decision (time and identity) that adding it
    /// evicts. A decision that sorts after it survives the eviction.
    fn eviction_cutoff(&self, key: &str) -> Option<(u64, String)> {
        if self.decisions.contains_key(key) {
            return None;
        }
        // Exactly full after adding it is still in bounds: nothing goes.
        let excess = (self.bytes + Self::cost(key))
            .checked_sub(MAX_BAN_BYTES_MERGED)
            .filter(|&excess| excess > 0)?;
        let mut freed = 0;
        for (at, old) in &self.by_age {
            freed += Self::cost(old);
            if freed >= excess {
                return Some((*at, old.clone()));
            }
        }
        None
    }

    /// Apply a decision replicated from another server (an `SCALLMOD`
    /// record): the later decision per identity wins (a ban over an unban
    /// at the same instant). Past [`MAX_BAN_BYTES_MERGED`] the oldest
    /// decisions drop out (logged), and a decision not newer than the
    /// newest one dropped is ignored, so every server converges on the same
    /// newest decisions whatever order they arrive in.
    pub fn apply(&mut self, key: &str, banned: bool, at: u64) {
        if self.below_floor(key, at) {
            return;
        }
        self.decide(key, banned, at);
        self.evict_to_fit();
    }

    fn decide(&mut self, key: &str, banned: bool, at: u64) {
        match self.decisions.get_mut(key) {
            // Never let an older decision override a newer one; at the same
            // instant a ban wins.
            Some(entry) => {
                if (at, banned) > (entry.1, entry.0) {
                    if at != entry.1 {
                        self.by_age.remove(&(entry.1, key.to_owned()));
                        self.by_age.insert((at, key.to_owned()));
                    }
                    *entry = (banned, at);
                }
            }
            None => {
                self.bytes += Self::cost(key);
                self.decisions.insert(key.to_owned(), (banned, at));
                self.by_age.insert((at, key.to_owned()));
            }
        }
    }

    /// The eviction floor, if any decision was evicted: `(at, key)`.
    #[must_use]
    pub fn floor(&self) -> Option<(u64, &str)> {
        self.floor.as_ref().map(|(at, key)| (*at, key.as_str()))
    }

    /// Adopt another server's eviction floor (from its burst): it evicted
    /// everything up to `(at, key)` for newer decisions it also sends, so
    /// those decisions are out of the network's newest set here too. Drops
    /// every decision not newer than it; returns whether the floor rose.
    pub fn raise_floor(&mut self, key: &str, at: u64) -> bool {
        if self.below_floor(key, at) {
            return false;
        }
        let floor = (at, key.to_owned());
        while self.by_age.first().is_some_and(|oldest| *oldest <= floor) {
            let Some((_, old)) = self.by_age.pop_first() else {
                break;
            };
            self.decisions.remove(&old);
            self.bytes -= Self::cost(&old);
            if self.local_keys.remove(&old) {
                self.local_bytes -= Self::cost(&old);
            }
        }
        self.floor = Some(floor);
        true
    }

    /// Drop the oldest decisions until the list fits
    /// [`MAX_BAN_BYTES_MERGED`], raising the floor past each.
    fn evict_to_fit(&mut self) {
        let mut evicted = 0usize;
        while self.bytes > MAX_BAN_BYTES_MERGED {
            let Some((at, key)) = self.by_age.pop_first() else {
                break;
            };
            self.decisions.remove(&key);
            self.bytes -= Self::cost(&key);
            if self.local_keys.remove(&key) {
                self.local_bytes -= Self::cost(&key);
            }
            self.floor = Some((at, key));
            evicted += 1;
        }
        if evicted > 0 {
            tracing::warn!(
                event = "calls.ban_limit",
                evicted,
                "the call's ban list is full: its oldest decisions dropped out"
            );
        }
    }

    /// Merge another server's decisions (see [`Bans::apply`]).
    pub fn merge(&mut self, other: &Bans) {
        for (key, banned, at) in other.records() {
            self.apply(&key, banned, at);
        }
    }

    /// Every decision as `(key, banned, at)`, sorted by key — what a burst
    /// sends, one `SCALLMOD` record each.
    #[must_use]
    pub fn records(&self) -> Vec<(String, bool, u64)> {
        let mut list: Vec<(String, bool, u64)> = self
            .decisions
            .iter()
            .map(|(k, &(b, at))| (k.clone(), b, at))
            .collect();
        list.sort_unstable();
        list
    }
}

/// A plausible [`party_key`]: `a:` or `n:` and printable characters without
/// spaces or IRC delimiters. Every key [`party_key`] makes passes: nicks
/// and account names may hold `\\` (an RFC 1459 special character), and a
/// key only ever travels as a link-line parameter or a JSON string.
#[must_use]
pub fn valid_party_key(key: &str) -> bool {
    (key.starts_with("a:") || key.starts_with("n:"))
        && key.len() > 2
        && key.len() <= 128
        && key
            .chars()
            .all(|c| !c.is_control() && !matches!(c, ' ' | ',' | ';' | '='))
}

/// A valid SFU identity of a participant: `<nick>~<server sid><conn id>`.
#[must_use]
pub fn valid_seat_id(sid: &str) -> bool {
    sid.len() <= 128
        && sid.split_once('~').is_some_and(|(nick, rest)| {
            crate::casemap::is_valid_nick(nick)
                && !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

/// A channel call.
#[derive(Debug, Clone)]
pub struct GroupCall {
    /// Server-chosen id.
    pub id: String,
    /// Folded channel name.
    pub channel: String,
    /// Display channel name.
    pub display: String,
    /// Started as a video call (participants may still join audio-only).
    pub video: bool,
    /// Media path.
    pub mode: GroupMode,
    /// The SFU room.
    pub room: String,
    /// Who started it (display nick).
    pub started_by: String,
    /// When (ms).
    pub started_ms: u64,
    /// Current participants.
    pub participants: Vec<Participant>,
    /// Identities ([`party_key`]) a moderator removed for good, and lifted
    /// bans.
    pub banned: Bans,
    /// Most participants.
    pub capacity: usize,
    /// Participants encrypt their media end to end (a client contract: the
    /// server only announces it and relays the encrypted key frames).
    pub e2ee: bool,
    /// The SID of the server that started it.
    pub origin: String,
    /// When this server started or first mirrored it (ms); the grace for a
    /// mirror that has not heard of its participants yet runs from here.
    pub adopted_ms: u64,
}

impl GroupCall {
    /// `audio` or `video`.
    #[must_use]
    pub fn media(&self) -> &'static str {
        if self.video { "video" } else { "audio" }
    }

    /// The participant with this identity.
    #[must_use]
    pub fn participant(&self, key: &str) -> Option<&Participant> {
        self.participants.iter().find(|p| p.key == key)
    }

    /// The (local) participant reached on this user entry.
    #[must_use]
    pub fn participant_by_user(&self, user: u64) -> Option<&Participant> {
        self.participants
            .iter()
            .find(|p| !p.remote && p.at.user == user)
    }

    /// The remote participant that is user `uid`.
    #[must_use]
    pub fn participant_by_uid(&self, uid: &str) -> Option<&Participant> {
        self.participants.iter().find(|p| p.uid == uid)
    }

    /// The call as an `SCALL` state record.
    #[must_use]
    pub fn link_state(&self) -> Value {
        json!({
            "display": self.display,
            "media": self.media(),
            "mode": self.mode.as_str(),
            "e2ee": self.e2ee,
            "startedBy": self.started_by,
            "startedAt": self.started_ms,
            "capacity": self.capacity,
            "origin": self.origin,
        })
    }

    /// A mirrored call from an `SCALL` record.
    #[must_use]
    pub fn from_link_state(id: &str, channel: &str, state: &Value) -> Option<Self> {
        let text = |k: &str| state.get(k).and_then(Value::as_str);
        let mode = match text("mode")? {
            "sfu" => GroupMode::Sfu,
            "mesh" => GroupMode::Mesh,
            _ => return None,
        };
        // `display` and `startedBy` end up as parameters of IRC lines
        // (`STARTED`, `ENDED`): a peer must not smuggle in line breaks or
        // spaces through JSON escapes.
        let display = text("display").unwrap_or(channel);
        let display_ok = !display.is_empty()
            && display.len() <= 200
            && display
                .chars()
                .all(|c| !c.is_control() && !matches!(c, ' ' | ','));
        let started_by = text("startedBy").unwrap_or("*");
        let started_by_ok = started_by == "*"
            || (started_by.len() <= 64 && crate::casemap::is_valid_nick(started_by));
        if !display_ok || !started_by_ok {
            return None;
        }
        // Ban decisions travel as `SCALLMOD` records of their own.
        let banned = Bans::default();
        Some(Self {
            id: id.to_owned(),
            channel: channel.to_owned(),
            display: display.to_owned(),
            video: text("media") == Some("video"),
            mode,
            room: format!("ferrix-{id}"),
            started_by: started_by.to_owned(),
            started_ms: state.get("startedAt").and_then(Value::as_u64)?,
            participants: Vec::new(),
            banned,
            capacity: state
                .get("capacity")
                .and_then(Value::as_u64)
                .map_or(2, |c| usize::try_from(c).unwrap_or(usize::MAX))
                .clamp(2, 1000),
            e2ee: state.get("e2ee").and_then(Value::as_bool).unwrap_or(false),
            origin: text("origin").unwrap_or("").to_owned(),
            adopted_ms: now_millis(),
        })
    }
}

/// What mirroring a remote channel call did.
#[derive(Debug, Clone)]
pub enum Adopted {
    /// New here; it displaced this (younger) local call of the same channel.
    New(Option<GroupCall>),
    /// Already known (its bans were merged).
    Known,
    /// The channel already has an older call, which wins.
    Lost(GroupCall),
}

/// What a remote participant record did.
#[derive(Debug, Clone)]
pub enum Upserted {
    /// A new participant; the seat of the same identity it displaced (a
    /// local device, or one on yet another server).
    Joined(Option<Participant>),
    /// An update of a known one (its previous state).
    Updated(Participant),
    /// Ignored: the same identity joined later here.
    Ignored,
}

/// Why joining a channel call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinError {
    /// No such call.
    NoSuchCall,
    /// At capacity.
    Full,
    /// Banned by a moderator.
    Banned,
}

/// What joining did.
#[derive(Debug, Clone)]
pub struct Joined {
    /// The participant as it is now.
    pub participant: Participant,
    /// A device of the same identity that held the place before (it is
    /// told it left), if it was another connection.
    pub replaced: Option<Binding>,
    /// Whether the identity was already a participant (a resume or a move).
    pub resumed: bool,
    /// The seat this join took over under another `sid` (a move from
    /// another device or server): the others are told it left.
    pub previous: Option<Participant>,
}

/// Incoming-call policy a user chose (`CALL PRIVACY`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Privacy {
    /// Anyone may call.
    #[default]
    All,
    /// Only logged-in users.
    Accounts,
    /// Only users sharing a channel.
    Channels,
    /// Nobody.
    Nobody,
}

impl Privacy {
    /// Parse a wire value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "accounts" => Some(Self::Accounts),
            "channels" => Some(Self::Channels),
            "none" => Some(Self::Nobody),
            _ => None,
        }
    }

    /// Wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Accounts => "accounts",
            Self::Channels => "channels",
            Self::Nobody => "none",
        }
    }
}

/// Call policy, rate windows and every tracked call.
#[derive(Debug, Default)]
pub struct Calls {
    config: RwLock<CallsConfig>,
    offers: DashMap<u64, VecDeque<u64>>,
    invites: DashMap<u64, VecDeque<u64>>,
    active: DashMap<String, Call>,
    ended: DashMap<String, u64>,
    groups: DashMap<String, GroupCall>,
    by_channel: DashMap<String, String>,
    privacy: DashMap<u64, Privacy>,
    sweeper: AtomicBool,
    /// One lane per SFU participant: room-service updates for a seat are
    /// sent one at a time, each re-checked against the state when its turn
    /// comes, so a stale permission can never overtake a newer one.
    /// Each lane counts its outstanding requests (under the map entry's
    /// lock) and is removed when the last one finishes.
    sfu_lanes: DashMap<String, (Arc<tokio::sync::Mutex<()>>, usize)>,
}

fn allow(window: &DashMap<u64, VecDeque<u64>>, id: u64, limit: usize) -> bool {
    let now = now_millis();
    let mut window = window.entry(id).or_default();
    while window
        .front()
        .is_some_and(|&t| now.saturating_sub(t) >= 60_000)
    {
        window.pop_front();
    }
    if window.len() >= limit {
        return false;
    }
    window.push_back(now);
    true
}

/// A random lowercase hex id of `bytes` bytes.
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if getrandom::fill(&mut buf).is_err() {
        // No entropy: fall back to the clock (ids only need to be unique).
        let now = now_millis().to_be_bytes();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = now[i % now.len()] ^ (i as u8);
        }
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

impl Calls {
    /// Replace the policy (config apply / REHASH).
    pub fn set_config(&self, config: CallsConfig) {
        *self.config.write() = config;
    }

    /// The current policy.
    #[must_use]
    pub fn config(&self) -> CallsConfig {
        self.config.read().clone()
    }

    /// The `CAP LS` value: protocol version and features.
    #[must_use]
    pub fn cap_value(&self) -> String {
        let config = self.config.read();
        let mut value = format!("version={PROTOCOL_VERSION}");
        if config.group_calls && self.group_mode_of(&config).is_some() {
            value.push_str(",group");
        }
        value
    }

    /// Count an offer (or call start) by client `id`; `false` past
    /// `offers_per_minute`.
    pub fn allow_offer(&self, id: u64) -> bool {
        let limit = self.config.read().offers_per_minute as usize;
        allow(&self.offers, id, limit)
    }

    /// Count an invitation by client `id`; `false` past `invites_per_minute`.
    pub fn allow_invite(&self, id: u64) -> bool {
        let limit = self.config.read().invites_per_minute as usize;
        allow(&self.invites, id, limit)
    }

    /// Drop a disconnected client's rate windows and preferences.
    pub fn forget_client(&self, id: u64) {
        self.offers.remove(&id);
        self.invites.remove(&id);
        self.privacy.remove(&id);
    }

    /// Set a user's incoming-call policy.
    pub fn set_privacy(&self, user: u64, privacy: Privacy) {
        if privacy == Privacy::All {
            self.privacy.remove(&user);
        } else {
            self.privacy.insert(user, privacy);
        }
    }

    /// A user's incoming-call policy.
    #[must_use]
    pub fn privacy(&self, user: u64) -> Privacy {
        self.privacy.get(&user).map(|p| *p).unwrap_or_default()
    }

    /// Calls (1:1 and channel) currently tracked.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len() + self.groups.len()
    }

    /// Whether another call may be tracked (`max_concurrent_calls`).
    #[must_use]
    pub fn has_capacity(&self) -> bool {
        self.active_count() < self.config.read().max_concurrent_calls
    }

    /// The longest a call may last.
    #[must_use]
    pub fn max_duration(&self) -> Duration {
        Duration::from_secs(self.config.read().max_duration_secs)
    }

    /// Whether `id` belongs to a call that ended recently.
    #[must_use]
    pub fn is_ended(&self, id: &str) -> bool {
        let now = now_millis();
        self.ended
            .get(id)
            .is_some_and(|at| now.saturating_sub(*at) < TOMBSTONE_MS)
    }

    /// Forget tombstones older than [`TOMBSTONE_MS`]. Runs on every new
    /// tombstone and on every sweep, so ids expire even when no other call
    /// ends.
    fn prune_tombstones(&self) {
        let now = now_millis();
        self.ended
            .retain(|_, at| now.saturating_sub(*at) < TOMBSTONE_MS);
    }

    fn tombstone(&self, id: &str) {
        self.prune_tombstones();
        self.ended.insert(id.to_owned(), now_millis());
    }

    // ------------------------------------------------------------ 1:1 calls --

    /// Track a new 1:1 call. `false` if the id is taken (or recently used).
    pub fn offer(&self, id: &str, call: Call) -> bool {
        if self.is_ended(id) || self.groups.contains_key(id) {
            return false;
        }
        match self.active.entry(id.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(_) => false,
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                entry.insert(call);
                true
            }
        }
    }

    /// A snapshot of a tracked 1:1 call.
    #[must_use]
    pub fn call(&self, id: &str) -> Option<Call> {
        self.active.get(id).map(|c| c.clone())
    }

    /// The side of call `id` the identity `key`, local user `user`, is on,
    /// if any. A local party is also recognised by its user entry, so a
    /// guest (whose key follows the nick) keeps its side across a nick
    /// change.
    #[must_use]
    pub fn role(&self, id: &str, key: &str, user: u64) -> Option<Role> {
        let call = self.active.get(id)?;
        let local_caller = call.caller_remote.is_none() && call.caller_at.user == user;
        if call.caller_key == key || local_caller {
            Some(Role::Caller)
        } else if call.callee_key.as_deref() == Some(key) || call.callee_user == Some(user) {
            Some(Role::Callee)
        } else {
            None
        }
    }

    /// Answer call `id` on device `at`. `Ok(true)` when this answered it,
    /// `Ok(false)` when it was already answered on this very device (a
    /// renegotiation), `Err(bound)` when another device holds it.
    ///
    /// # Errors
    ///
    /// Returns the binding of the device that answered first.
    pub fn answer(&self, id: &str, at: Binding) -> Result<bool, Option<Binding>> {
        let Some(mut call) = self.active.get_mut(id) else {
            return Err(None);
        };
        match call.callee_at {
            None => {
                call.callee_at = Some(at);
                call.established = true;
                Ok(true)
            }
            Some(bound) if bound.conn == at.conn => Ok(false),
            Some(bound) => Err(Some(bound)),
        }
    }

    /// Mark call `id` answered (by a callee on another server).
    pub fn mark_established(&self, id: &str) {
        if let Some(mut call) = self.active.get_mut(id) {
            call.established = true;
        }
    }

    /// Move `role` of call `id` to device `at` (a reconnect).
    pub fn rebind(&self, id: &str, role: Role, at: Binding) {
        if let Some(mut call) = self.active.get_mut(id) {
            match role {
                Role::Caller => call.caller_at = at,
                Role::Callee => {
                    call.callee_at = Some(at);
                    call.callee_user = Some(at.user);
                }
            }
            call.lost_since = None;
        }
    }

    /// Forget 1:1 call `id`, returning it.
    pub fn end(&self, id: &str) -> Option<Call> {
        self.end_if(id, |_| true)
    }

    /// Forget 1:1 call `id` only if `still` holds for its current state
    /// (checked under the same lock that removes it), returning it.
    pub fn end_if(&self, id: &str, still: impl FnOnce(&Call) -> bool) -> Option<Call> {
        let call = self.active.remove_if(id, |_, c| still(c)).map(|(_, c)| c);
        if call.is_some() {
            self.tombstone(id);
        }
        call
    }

    /// Ids of tracked 1:1 calls.
    #[must_use]
    pub fn call_ids(&self) -> Vec<String> {
        self.active.iter().map(|e| e.key().clone()).collect()
    }

    /// Mark call `id`'s lost device (`None` clears it); returns the
    /// previous value.
    pub fn set_call_lost(&self, id: &str, since: Option<u64>) -> Option<u64> {
        self.active
            .get_mut(id)
            .and_then(|mut c| std::mem::replace(&mut c.lost_since, since))
    }

    // -------------------------------------------------------- channel calls --

    /// The media mode a new channel call would use now.
    #[must_use]
    pub fn new_group_mode(&self) -> Option<GroupMode> {
        let config = self.config.read().clone();
        self.group_mode_of(&config)
    }

    fn group_mode_of(&self, config: &CallsConfig) -> Option<GroupMode> {
        let sfu_ready = config.sfu.as_ref().is_some_and(|sfu| {
            std::env::var(&sfu.api_secret_env)
                .ok()
                .is_some_and(|s| !s.is_empty())
        });
        match config.group_media {
            GroupMedia::Mesh => Some(GroupMode::Mesh),
            GroupMedia::Sfu => sfu_ready.then_some(GroupMode::Sfu),
            GroupMedia::Auto if sfu_ready => Some(GroupMode::Sfu),
            GroupMedia::Auto => Some(GroupMode::Mesh),
        }
    }

    /// How a new channel call would carry media; `None` when the configured
    /// SFU cannot be used (its secret is missing).
    #[must_use]
    pub fn group_mode(&self) -> Option<GroupMode> {
        let config = self.config.read();
        self.group_mode_of(&config)
    }

    /// Start a channel call. `Err(Some(id))` when the channel already has
    /// one, `Err(None)` when no SFU is usable.
    ///
    /// # Errors
    ///
    /// See above.
    pub fn start_group(
        &self,
        channel: &str,
        display: &str,
        video: bool,
        e2ee: bool,
        started_by: &str,
        origin: &str,
    ) -> Result<GroupCall, Option<String>> {
        let config = self.config.read().clone();
        let mode = self.group_mode_of(&config).ok_or(None)?;
        let capacity = match mode {
            GroupMode::Sfu => config.max_participants,
            GroupMode::Mesh => config.max_participants.min(config.mesh_max_participants),
        };
        let mut index = self.by_channel.entry(channel.to_owned()).or_default();
        // An entry whose call is gone is stale (never reported as active).
        if !index.is_empty() && self.groups.contains_key(index.as_str()) {
            return Err(Some(index.clone()));
        }
        // The SID keeps ids unique network-wide.
        let id = format!("g{}{}", origin.to_ascii_lowercase(), random_hex(8));
        let now = now_millis();
        let call = GroupCall {
            id: id.clone(),
            channel: channel.to_owned(),
            display: display.to_owned(),
            video,
            mode,
            room: format!("ferrix-{id}"),
            started_by: started_by.to_owned(),
            started_ms: now,
            participants: Vec::new(),
            banned: Bans::default(),
            capacity,
            e2ee,
            origin: origin.to_owned(),
            adopted_ms: now,
        };
        index.clone_from(&id);
        self.groups.insert(id, call.clone());
        Ok(call)
    }

    /// The channel call with this id.
    #[must_use]
    pub fn group(&self, id: &str) -> Option<GroupCall> {
        self.groups.get(id).map(|g| g.clone())
    }

    /// The call running in a channel (folded), if any.
    #[must_use]
    pub fn channel_call(&self, channel: &str) -> Option<GroupCall> {
        let id = self.by_channel.get(channel)?.clone();
        self.group(&id)
    }

    /// A channel was renamed (draft/channel-rename): its call, if any, now
    /// lives under the new name.
    pub fn rename_channel(&self, old_folded: &str, new_folded: &str, display: &str) {
        let Some(id) = self.by_channel.get(old_folded).map(|id| id.clone()) else {
            return;
        };
        // Rename the call first: a teardown from here on removes the index
        // entry of the new name.
        let renamed = self.with_group(&id, |call| {
            new_folded.clone_into(&mut call.channel);
            display.clone_into(&mut call.display);
        });
        if old_folded == new_folded {
            return;
        }
        self.by_channel.remove_if(old_folded, |_, v| *v == id);
        if renamed.is_none() {
            return; // the call already ended: drop its stale entry only
        }
        // Check that the call is still live under the new name's index
        // lock: a teardown removes the call first and then this entry, which
        // needs the same lock — so it either ended before (nothing is
        // installed) or removes the entry installed here after.
        let mut index = self.by_channel.entry(new_folded.to_owned()).or_default();
        if self.groups.contains_key(&id) {
            index.clone_from(&id);
        } else if index.is_empty() {
            drop(index);
            self.by_channel.remove_if(new_folded, |_, v| v.is_empty());
        }
    }

    /// Ids of every channel call.
    #[must_use]
    pub fn group_ids(&self) -> Vec<String> {
        self.groups.iter().map(|e| e.key().clone()).collect()
    }

    /// Change a channel call under its lock.
    pub fn with_group<R>(&self, id: &str, f: impl FnOnce(&mut GroupCall) -> R) -> Option<R> {
        self.groups.get_mut(id).map(|mut g| f(&mut g))
    }

    /// Join (or resume, or move to this device) a channel call.
    ///
    /// # Errors
    ///
    /// [`JoinError`] when the call is gone, full or the identity banned.
    pub fn join_group(&self, id: &str, mut participant: Participant) -> Result<Joined, JoinError> {
        let mut call = self.groups.get_mut(id).ok_or(JoinError::NoSuchCall)?;
        if call.banned.contains(&participant.key) {
            return Err(JoinError::Banned);
        }
        // The identity takes part through another server: this join moves
        // it here (that server drops its participant when it hears of it).
        let mut previous = None;
        if let Some(idx) = call
            .participants
            .iter()
            .position(|p| p.remote && p.key == participant.key)
        {
            let old = call.participants.remove(idx);
            participant.muted |= old.mod_muted;
            participant.mod_muted |= old.mod_muted;
            previous = Some(old);
        }
        if let Some(existing) = call
            .participants
            .iter_mut()
            .find(|p| p.key == participant.key)
        {
            let replaced = (existing.at.conn != participant.at.conn).then_some(existing.at);
            // A resume keeps the media state and, above all, a moderator's
            // mute; the channel's restriction is the one just worked out.
            participant.muted |= existing.mod_muted;
            participant.mod_muted |= existing.mod_muted;
            participant.audio &= !participant.muted;
            participant.sid = if replaced.is_some() {
                participant.sid
            } else {
                existing.sid.clone()
            };
            if replaced.is_none() {
                participant.joined_ms = existing.joined_ms;
            }
            let before = std::mem::replace(existing, participant.clone());
            return Ok(Joined {
                previous: (before.sid != participant.sid).then_some(before),
                participant,
                replaced,
                resumed: true,
            });
        }
        if call.participants.len() >= call.capacity {
            return Err(JoinError::Full);
        }
        participant.audio &= !participant.muted;
        call.participants.push(participant.clone());
        Ok(Joined {
            participant,
            replaced: None,
            resumed: false,
            previous,
        })
    }

    /// Remove the participant with identity `key`; returns it and whether
    /// the call is now empty.
    pub fn leave_group(&self, id: &str, key: &str) -> Option<(Participant, bool)> {
        self.leave_group_if(id, key, |_, _| true)
    }

    /// Remove the participant with identity `key` only if `still` holds for
    /// its current seat and the call's ban decisions (checked under the
    /// call's lock): a seat that has meanwhile moved to another device or
    /// server is left alone, as is one whose ban a newer unban lifted.
    pub fn leave_group_if(
        &self,
        id: &str,
        key: &str,
        still: impl FnOnce(&Participant, &Bans) -> bool,
    ) -> Option<(Participant, bool)> {
        self.leave_group_where(id, |p| p.key == key, still)
    }

    /// [`Self::leave_group_if`] for the seat `seat` picks out (the first
    /// that matches) instead of one by identity.
    pub fn leave_group_where(
        &self,
        id: &str,
        seat: impl Fn(&Participant) -> bool,
        still: impl FnOnce(&Participant, &Bans) -> bool,
    ) -> Option<(Participant, bool)> {
        let mut call = self.groups.get_mut(id)?;
        let idx = call.participants.iter().position(seat)?;
        if !still(&call.participants[idx], &call.banned) {
            return None;
        }
        let gone = call.participants.remove(idx);
        Some((gone, call.participants.is_empty()))
    }

    /// End a channel call, returning it.
    pub fn end_group(&self, id: &str) -> Option<GroupCall> {
        self.end_group_if(id, |_| true)
    }

    /// End a channel call only if `still` holds for its current state —
    /// checked under the lock that removes it, so a participant who joins
    /// just before an "empty" end keeps the call alive.
    pub fn end_group_if(
        &self,
        id: &str,
        still: impl FnOnce(&GroupCall) -> bool,
    ) -> Option<GroupCall> {
        let (_, call) = self.groups.remove_if(id, |_, g| still(g))?;
        self.by_channel.remove_if(&call.channel, |_, v| v == id);
        self.tombstone(id);
        Some(call)
    }

    /// The channel calls a (local) user entry takes part in.
    #[must_use]
    pub fn groups_of_user(&self, user: u64) -> Vec<String> {
        self.groups
            .iter()
            .filter(|g| g.participant_by_user(user).is_some())
            .map(|g| g.key().clone())
            .collect()
    }

    /// Local user `user` is now called `nick` (folded `folded`), and its
    /// call identity is `key`: its 1:1 calls follow. Only a guest's key
    /// (`n:`) changes; an account's stays.
    pub fn rename_direct(&self, user: u64, folded: &str, key: &str) {
        for mut call in self.active.iter_mut() {
            if call.caller_remote.is_none() && call.caller_at.user == user {
                folded.clone_into(&mut call.caller);
                if call.caller_key.starts_with("n:") {
                    key.clone_into(&mut call.caller_key);
                }
            }
            if call.callee_user == Some(user) {
                folded.clone_into(&mut call.callee);
                if call
                    .callee_key
                    .as_deref()
                    .is_some_and(|k| k.starts_with("n:"))
                {
                    call.callee_key = Some(key.to_owned());
                }
            }
        }
    }

    /// A user of another server (`uid`) changed nick from `old` to `new`
    /// (both folded): keep the 1:1 calls naming it in step, so its frames
    /// still match the call's peer. `key` is its new [`party_key`]; an
    /// account-backed key stays as it is.
    pub fn rename_remote_direct(&self, uid: &str, old: &str, new: &str, key: &str) {
        for mut call in self.active.iter_mut() {
            if call.caller_remote.as_deref() == Some(uid) {
                new.clone_into(&mut call.caller);
                if call.caller_key.starts_with("n:") {
                    key.clone_into(&mut call.caller_key);
                }
            } else if call.caller_remote.is_none()
                && call.callee_user.is_none()
                && call.callee == old
            {
                // A remote callee is known by nick alone.
                new.clone_into(&mut call.callee);
            }
        }
    }

    /// Mirror a channel call another server announced. Of two calls in one
    /// channel the older one (then the smaller id) wins on every server.
    pub fn adopt_group(&self, call: GroupCall) -> Adopted {
        if let Some(mut known) = self.groups.get_mut(&call.id) {
            known.banned.merge(&call.banned);
            return Adopted::Known;
        }
        if self.is_ended(&call.id) {
            return Adopted::Known;
        }
        // Decide and install under the channel index's entry lock, the same
        // one `start_group` holds: a local start cannot slip in between.
        let mut index = self.by_channel.entry(call.channel.clone()).or_default();
        let current = (!index.is_empty()).then(|| self.group(&index)).flatten();
        let displaced = match current {
            Some(current) if (current.started_ms, &current.id) <= (call.started_ms, &call.id) => {
                return Adopted::Lost(current);
            }
            Some(current) => {
                self.groups.remove(&current.id);
                self.tombstone(&current.id);
                Some(current)
            }
            None => None,
        };
        index.clone_from(&call.id);
        self.groups.insert(call.id.clone(), call);
        Adopted::New(displaced)
    }

    /// Apply a remote participant record to call `id`.
    pub fn upsert_remote(&self, id: &str, p: Participant) -> Option<Upserted> {
        let mut call = self.groups.get_mut(id)?;
        if let Some(existing) = call.participants.iter_mut().find(|q| q.uid == p.uid) {
            let before = std::mem::replace(existing, p);
            return Some(Upserted::Updated(before));
        }
        if call.banned.contains(&p.key) {
            return Some(Upserted::Ignored);
        }
        // The same identity elsewhere in the call: the later join wins.
        let mut displaced = None;
        if let Some(idx) = call.participants.iter().position(|q| q.key == p.key) {
            let other = &call.participants[idx];
            if (other.joined_ms, &other.uid) > (p.joined_ms, &p.uid) {
                return Some(Upserted::Ignored);
            }
            displaced = Some(call.participants.remove(idx));
        }
        call.participants.push(p);
        Some(Upserted::Joined(displaced))
    }

    /// Every (call id, identity, seat id) user `uid` takes part in
    /// remotely.
    #[must_use]
    pub fn remote_seats(&self, uid: &str) -> Vec<(String, String, String)> {
        self.groups
            .iter()
            .filter_map(|g| {
                g.participants
                    .iter()
                    .find(|p| p.remote && p.uid == uid)
                    .map(|p| (g.key().clone(), p.key.clone(), p.sid.clone()))
            })
            .collect()
    }

    /// Whether the sweeper task has to be started (first call only).
    fn claim_sweeper(&self) -> bool {
        !self.sweeper.swap(true, Ordering::SeqCst)
    }

    // ------------------------------------------------------------ ICE / SFU --

    /// The ICE configuration for a client logged in as `account` (TURN
    /// credentials need one), as a WebRTC `RTCConfiguration`-shaped object,
    /// plus `ttl` and `maxBitrateKbps`.
    #[must_use]
    pub fn ice_servers(&self, account: Option<&str>) -> Value {
        let config = self.config.read().clone();
        let mut servers = Vec::new();
        if !config.stun_urls.is_empty() && !config.relay_only {
            servers.push(json!({ "urls": config.stun_urls }));
        }
        let secret = config
            .turn_secret_env
            .as_deref()
            .and_then(|var| std::env::var(var).ok())
            .filter(|s| !s.is_empty());
        if let (false, Some(secret), Some(account)) = (config.turn_urls.is_empty(), secret, account)
        {
            let expiry = now_unix().saturating_add(config.turn_ttl_secs);
            let username = format!("{expiry}:{account}");
            if let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(secret.as_bytes()) {
                mac.update(username.as_bytes());
                let credential =
                    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
                servers.push(json!({
                    "urls": config.turn_urls,
                    "username": username,
                    "credential": credential,
                }));
            }
        }
        let mut ice = json!({ "iceServers": servers, "ttl": config.turn_ttl_secs });
        if config.relay_only {
            ice["iceTransportPolicy"] = json!("relay");
        }
        if config.max_bitrate_kbps > 0 {
            ice["maxBitrateKbps"] = json!(config.max_bitrate_kbps);
        }
        ice
    }

    /// A join token for SFU room `room`: `(client url, token)`. `None`
    /// without a usable SFU.
    #[must_use]
    pub fn sfu_join(
        &self,
        room: &str,
        sid: &str,
        nick: &str,
        may_speak: bool,
    ) -> Option<(String, String)> {
        Some(self.sfu_minter()?.join(room, sid, nick, may_speak))
    }

    /// The SFU settings and secret as they are now, to mint join tokens
    /// with later: a seat change checks with this that it can admit the
    /// device before it changes anything, and a `REHASH` in between cannot
    /// then fail it halfway. `None` without a usable SFU.
    #[must_use]
    pub fn sfu_minter(&self) -> Option<SfuMinter> {
        let (sfu, screen) = {
            let config = self.config.read();
            (config.sfu.clone()?, config.screen_share)
        };
        let secret = std::env::var(&sfu.api_secret_env)
            .ok()
            .filter(|s| !s.is_empty())?;
        Some(SfuMinter {
            url: sfu.url,
            api_key: sfu.api_key,
            ttl_secs: sfu.token_ttl_secs,
            secret,
            screen,
        })
    }

    /// The room-service request for `method` on `room`: `(url, bearer
    /// token)`. `None` without a usable SFU.
    #[must_use]
    pub fn sfu_admin(&self, method: &str, room: &str) -> Option<(String, String)> {
        let sfu = self.config.read().sfu.clone()?;
        let secret = std::env::var(&sfu.api_secret_env)
            .ok()
            .filter(|s| !s.is_empty())?;
        let base = sfu.api_url.clone().unwrap_or_else(|| {
            sfu.url
                .replacen("wss://", "https://", 1)
                .replacen("ws://", "http://", 1)
        });
        let now = now_unix();
        let claims = json!({
            "iss": sfu.api_key,
            "nbf": now.saturating_sub(5),
            "exp": now.saturating_add(60),
            "video": { "room": room, "roomAdmin": true, "roomCreate": true },
        });
        Some((
            format!(
                "{}/twirp/livekit.RoomService/{method}",
                base.trim_end_matches('/')
            ),
            jwt_hs256(&secret, &claims),
        ))
    }
}

/// A compact HS256 JSON Web Token.
#[must_use]
pub fn jwt_hs256(secret: &str, claims: &Value) -> String {
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let header = b64(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = b64(claims.to_string().as_bytes());
    let signing_input = format!("{header}.{payload}");
    let signature = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map(|mut mac| {
            mac.update(signing_input.as_bytes());
            b64(&mac.finalize().into_bytes())
        })
        .unwrap_or_default();
    format!("{signing_input}.{signature}")
}

/// The level a member prefix grants.
#[must_use]
pub fn level_of(prefix: MemberPrefix) -> ChannelLevel {
    if prefix.op {
        ChannelLevel::Op
    } else if prefix.voice {
        ChannelLevel::Voice
    } else {
        ChannelLevel::Member
    }
}

// ------------------------------------------------------------- delivery --

/// The open connections of `user` that negotiated the calls capability
/// (and `message-tags`, for frames), optionally only connection `only`.
#[must_use]
pub fn call_connections(
    user: &Arc<ClientEntry>,
    frames: bool,
    only: Option<u64>,
) -> Vec<Arc<ClientEntry>> {
    user.connections()
        .into_iter()
        .filter(|c| {
            let caps = c.own_caps();
            caps.has(Cap::Calls)
                && (!frames || caps.has(Cap::MessageTags))
                && only.is_none_or(|id| c.id == id)
        })
        .collect()
}

/// Whether connection `conn` of user `user` is still open.
#[must_use]
pub fn binding_alive(server: &Server, at: Binding) -> bool {
    server
        .client_by_id(at.user)
        .is_some_and(|u| u.connections().iter().any(|c| c.id == at.conn))
}

/// Send a server-generated frame (`hangup` with a reason, mostly) to the
/// calls-capable connections of `user` (all, or `only`), except `except`.
pub fn server_frame(
    server: &Server,
    user: &Arc<ClientEntry>,
    only: Option<u64>,
    except: Option<u64>,
    kind: &str,
    call_id: &str,
    reason: Option<&str>,
) {
    let mut tags = format!("{CALL_TAG}={kind};{CALL_ID_TAG}={call_id}");
    if let Some(reason) = reason {
        tags.push_str(&format!(";{REASON_TAG}={reason}"));
    }
    let event = crate::deliver::Event::new(format!(":{} TAGMSG {}", server.info.name, user.nick()))
        .with_client_tags(tags)
        .with_time(crate::state::format_server_time(now_millis()));
    for conn in call_connections(user, true, only) {
        if Some(conn.id) != except {
            conn.send_direct(event.render_for(conn.own_caps()));
        }
    }
}

/// A `:server CALL …` line.
#[must_use]
pub fn call_line(server: &Server, params: &[&str], trailing: Option<&str>) -> Bytes {
    let mut line = Line::server(&server.info.name).command("CALL");
    for p in params {
        line = line.param(p);
    }
    if let Some(t) = trailing {
        line = line.trailing(t);
    }
    line.build()
}

/// Send `line` to every calls-capable connection of every local member of
/// channel `channel` (folded).
pub fn to_channel_members(server: &Server, channel: &str, line: &Bytes) {
    let Some(channel) = server.find_channel(channel) else {
        return;
    };
    let members: Vec<Arc<ClientEntry>> = channel
        .data
        .lock()
        .members
        .values()
        .map(|m| m.entry.clone())
        .collect();
    for member in members {
        for conn in call_connections(&member, false, None) {
            conn.send_direct(line.clone());
        }
    }
}

/// Send `line` to a local participant's bound device (nothing for a
/// remote participant: its own server tells it).
pub fn to_participant(server: &Server, p: &Participant, line: &Bytes) {
    if !p.remote {
        to_binding(server, p.at, line);
    }
}

/// Send `line` to a participant's bound device.
pub fn to_binding(server: &Server, at: Binding, line: &Bytes) {
    if let Some(user) = server.client_by_id(at.user) {
        for conn in call_connections(&user, false, Some(at.conn)) {
            conn.send_direct(line.clone());
        }
    }
}

/// Broadcast a `PARTICIPANT` event of channel call `call`.
pub fn announce_participant(
    server: &Server,
    call: &GroupCall,
    p: &Participant,
    event: &str,
    extra: &str,
) {
    let flags = if event == "LEAVE" {
        format!("reason={extra},sid={}", p.sid)
    } else {
        p.flags()
    };
    let line = call_line(
        server,
        &["PARTICIPANT", &call.id, &p.nick, event, &flags],
        None,
    );
    to_channel_members(server, &call.channel, &line);
}

/// End channel call `id` and tell the channel why. With `propagate` the
/// end is announced to the other servers (`SCALLEND`); calls that end the
/// same way everywhere (empty, too long) or only here (calls switched off
/// on this server) are not.
pub fn finish_group(server: &Server, id: &str, reason: &str, propagate: bool) {
    finish_group_if(server, id, reason, propagate, |_| true);
}

/// [`finish_group`] only if `still` holds for the call's current state,
/// checked under the lock that ends it.
pub fn finish_group_if(
    server: &Server,
    id: &str,
    reason: &str,
    propagate: bool,
    still: impl FnOnce(&GroupCall) -> bool,
) {
    let Some(call) = server.calls.end_group_if(id, still) else {
        return;
    };
    // Ends that hold on every server (propagated, or "empty": nobody is in
    // it anywhere) may close the shared SFU room; a local-only end (this
    // server's duration limit, calls switched off here) must not take the
    // media away from the other servers' participants.
    let network_wide = propagate || reason == "empty";
    announce_end_scoped(server, &call, reason, network_wide);
    if propagate && !crate::casemap::is_local_channel(&call.channel) {
        server.propagate_to_links(
            &crate::s2s::LinkMessage::CallEnd {
                id: call.id.clone(),
                reason: reason.to_owned(),
            }
            .to_line(),
        );
    }
}

/// Tell this server's side of an ended call (and the SFU) it is over; the
/// call ended on every server.
fn announce_end(server: &Server, call: &GroupCall, reason: &str) {
    announce_end_scoped(server, call, reason, true);
}

/// Tell this server's side of an ended call it is over. A `network_wide`
/// end deletes the SFU room; otherwise only this server's participants are
/// removed from it.
fn announce_end_scoped(server: &Server, call: &GroupCall, reason: &str, network_wide: bool) {
    let line = call_line(server, &["ENDED", &call.display, &call.id, reason], None);
    to_channel_members(server, &call.channel, &line);
    // Participants no longer in the channel still need to hear it.
    for p in &call.participants {
        to_participant(server, p, &line);
    }
    if call.mode == GroupMode::Sfu && call.participants.iter().any(|p| !p.remote) {
        if network_wide {
            sfu_request(
                server,
                "DeleteRoom",
                &call.room,
                json!({ "room": call.room }),
            );
        } else {
            for p in call.participants.iter().filter(|p| !p.remote) {
                sfu_request(
                    server,
                    "RemoveParticipant",
                    &call.room,
                    json!({ "room": call.room, "identity": p.sid }),
                );
            }
        }
    }
    tracing::info!(event = "calls.group_ended", call = %call.id, reason, "channel call ended");
}

/// Remove participant `key` from channel call `id` (reason as in
/// `PARTICIPANT … LEAVE reason=…`); ends the call when it empties. A local
/// participant is told it left and the other servers hear of it.
pub fn remove_participant(
    server: &Server,
    id: &str,
    key: &str,
    reason: &str,
) -> Option<Participant> {
    remove_participant_if(server, id, key, reason, |_, _| true)
}

/// [`remove_participant`] only if `still` holds for the identity's current
/// seat (checked under the call's lock): used when the decision was made
/// from a snapshot, so a seat that moved meanwhile is not removed.
pub fn remove_participant_if(
    server: &Server,
    id: &str,
    key: &str,
    reason: &str,
    still: impl FnOnce(&Participant, &Bans) -> bool,
) -> Option<Participant> {
    remove_participant_where(server, id, |p| p.key == key, reason, still)
}

/// [`remove_participant_if`] for the seat `seat` picks out instead of one
/// by identity.
pub fn remove_participant_where(
    server: &Server,
    id: &str,
    seat: impl Fn(&Participant) -> bool,
    reason: &str,
    still: impl FnOnce(&Participant, &Bans) -> bool,
) -> Option<Participant> {
    // A call's media mode and room never change: read them before the
    // seat goes, so its SFU cleanup is scheduled even if the call ends (a
    // sweep, the last seat leaving) right after.
    let media = server.calls.group(id).map(|g| {
        (
            g.mode,
            g.room.clone(),
            crate::casemap::is_local_channel(&g.channel),
        )
    });
    let (gone, empty) = server.calls.leave_group_where(id, seat, still)?;
    if let Some(call) = server.calls.group(id) {
        announce_participant(server, &call, &gone, "LEAVE", reason);
    }
    if !gone.remote {
        to_binding(
            server,
            gone.at,
            &call_line(server, &["LEFT", id, reason], None),
        );
        if !media.as_ref().is_some_and(|m| m.2) {
            publish_leave(server, id, &gone, reason);
        }
        if let Some((GroupMode::Sfu, room, _)) = &media {
            sfu_request(
                server,
                "RemoveParticipant",
                room,
                json!({ "room": room, "identity": gone.sid }),
            );
        }
    }
    if empty {
        // Only if still empty: someone may have joined since.
        finish_group_if(server, id, "empty", false, |g| g.participants.is_empty());
    }
    Some(gone)
}

/// Whether channel call `id` lives on a server-local (`&`) channel, whose
/// calls never leave this server.
fn is_local_call(server: &Server, id: &str) -> bool {
    server
        .calls
        .group(id)
        .is_some_and(|g| crate::casemap::is_local_channel(&g.channel))
}

/// After a remote join, enforce the call's capacity the same way on every
/// server: seats are ordered by join time (then uid) and this server
/// removes those of its own participants that fall past the capacity (each
/// server is authoritative for its own users, so together they converge).
fn enforce_capacity(server: &Server, id: &str) {
    let Some(call) = server.calls.group(id) else {
        return;
    };
    if call.participants.len() <= call.capacity {
        return;
    }
    let mut seats: Vec<&Participant> = call.participants.iter().collect();
    seats.sort_by(|a, b| (a.joined_ms, &a.uid).cmp(&(b.joined_ms, &b.uid)));
    let over: Vec<(String, String)> = seats
        .into_iter()
        .skip(call.capacity)
        .filter(|p| !p.remote)
        .map(|p| (p.key.clone(), p.sid.clone()))
        .collect();
    for (key, sid) in over {
        remove_participant_if(server, id, &key, "full", |p, _| p.sid == sid && !p.remote);
    }
}

// ----------------------------------------------------------- federation --
//
// Channel calls are mirrored on every server of a network. Each server is
// authoritative for its own users' participation and announces it
// (`SCALLP`); the call itself (`SCALL`) is announced by the server that
// started it and in every burst. A moderator's action on a participant of
// another server travels as `SCALLMOD` and is applied by that server.

/// Announce channel call `call` to the other servers.
pub fn publish_group(server: &Server, call: &GroupCall) {
    if crate::casemap::is_local_channel(&call.channel) {
        return;
    }
    server.propagate_to_links(&group_sync(call).to_line());
}

fn group_sync(call: &GroupCall) -> crate::s2s::LinkMessage {
    crate::s2s::LinkMessage::CallSync {
        id: call.id.clone(),
        channel: call.channel.clone(),
        state: call.link_state().to_string(),
    }
}

/// Announce a local participant's (new) state to the other servers.
pub fn publish_participant(server: &Server, id: &str, p: &Participant) {
    if p.remote || is_local_call(server, id) {
        return;
    }
    server.propagate_to_links(&participant_sync(id, p).to_line());
}

fn participant_sync(id: &str, p: &Participant) -> crate::s2s::LinkMessage {
    crate::s2s::LinkMessage::CallParticipant {
        id: id.to_owned(),
        uid: p.uid.clone(),
        joined: true,
        data: p.to_link_json().to_string(),
    }
}

fn publish_leave(server: &Server, id: &str, p: &Participant, reason: &str) {
    if is_local_call(server, id) {
        return;
    }
    server.propagate_to_links(
        &crate::s2s::LinkMessage::CallParticipant {
            id: id.to_owned(),
            uid: p.uid.clone(),
            joined: false,
            data: reason.to_owned(),
        }
        .to_line(),
    );
}

/// Ask the server of remote participant `target` to apply a moderation
/// `action` (or, for `BAN`/`UNBAN`, tell every server about the ban).
#[allow(clippy::too_many_arguments)]
pub fn publish_moderation(
    server: &Server,
    call: &GroupCall,
    source_uid: &str,
    action: &str,
    target_uid: &str,
    key: &str,
    at: u64,
    reason: &str,
) {
    // By the call's channel, not a lookup of the call: a ban of the last
    // participant has already ended the call here.
    if crate::casemap::is_local_channel(&call.channel) {
        return;
    }
    server.propagate_to_links(
        &crate::s2s::LinkMessage::CallModerate {
            id: call.id.clone(),
            source: source_uid.to_owned(),
            action: action.to_owned(),
            target: target_uid.to_owned(),
            key: key.to_owned(),
            at,
            reason: reason.to_owned(),
        }
        .to_line(),
    );
}

/// The calls (and our side of their participants) a new peer gets in its
/// burst: every call, and the participants it does not already route.
pub fn burst(server: &Server, peer_sid: &str) -> Vec<Bytes> {
    let mut out = Vec::new();
    for id in server.calls.group_ids() {
        let Some(call) = server.calls.group(&id) else {
            continue;
        };
        if crate::casemap::is_local_channel(&call.channel) {
            continue;
        }
        out.push(group_sync(&call).to_line());
        // Its eviction floor first (a peer that holds a decision this
        // server evicted drops it), then its ban decisions, one record
        // each (with their original times).
        if let Some((at, key)) = call.banned.floor() {
            out.push(
                crate::s2s::LinkMessage::CallModerate {
                    id: call.id.clone(),
                    source: server.info.sid.clone(),
                    action: "FLOOR".to_owned(),
                    target: "*".to_owned(),
                    key: key.to_owned(),
                    at,
                    reason: String::new(),
                }
                .to_line(),
            );
        }
        for (key, banned, at) in call.banned.records() {
            out.push(
                crate::s2s::LinkMessage::CallModerate {
                    id: call.id.clone(),
                    source: server.info.sid.clone(),
                    action: if banned { "BAN" } else { "UNBAN" }.to_owned(),
                    target: "*".to_owned(),
                    key,
                    at,
                    reason: String::new(),
                }
                .to_line(),
            );
        }
        for p in &call.participants {
            let via_peer = p.remote
                && server
                    .remote_user_by_uid(&p.uid)
                    .and_then(|u| server.route_for(&u.server_sid))
                    .is_some_and(|route| route == peer_sid);
            if !via_peer {
                out.push(participant_sync(&id, p).to_line());
            }
        }
    }
    out
}

/// `SCALL` from `peer_sid`.
pub fn on_link_sync(
    server: &Server,
    peer_sid: &str,
    id: &str,
    channel: &str,
    state: &str,
    raw: &Bytes,
) {
    if !valid_call_id(id) || !server.is_channel(channel) {
        return;
    }
    let Ok(state) = serde_json::from_str::<Value>(state) else {
        return;
    };
    let Some(call) = GroupCall::from_link_state(id, &server.fold(channel), &state) else {
        return;
    };
    // `call_target` checks membership against `display`, while the call is
    // indexed by `channel`: a peer must not pair one channel's call with
    // another channel's name.
    if server.fold(&call.display) != call.channel {
        return;
    }
    ensure_sweeper(server);
    match server.calls.adopt_group(call.clone()) {
        Adopted::Known => {}
        Adopted::Lost(ours) => {
            // Our (older) call wins: make sure the peer learns of it.
            server.send_to_link(peer_sid, group_sync(&ours).to_line());
            for p in &ours.participants {
                if !p.remote {
                    server.send_to_link(peer_sid, participant_sync(&ours.id, p).to_line());
                }
            }
        }
        Adopted::New(displaced) => {
            if let Some(old) = displaced {
                announce_end(server, &old, "replaced");
            }
            let line = call_line(
                server,
                &[
                    "STARTED",
                    &call.display,
                    &call.id,
                    call.media(),
                    &call.started_by,
                ],
                None,
            );
            to_channel_members(server, &call.channel, &line);
            server.forward_to_links(peer_sid, raw);
        }
    }
}

/// `SCALLEND` from `peer_sid`.
pub fn on_link_end(server: &Server, peer_sid: &str, id: &str, reason: &str, raw: &Bytes) {
    let reason = if reason.is_empty() || reason.len() > 32 || reason.contains(' ') {
        "ended"
    } else {
        reason
    };
    if let Some(call) = server.calls.end_group(id) {
        announce_end(server, &call, reason);
        server.forward_to_links(peer_sid, raw);
    }
}

/// `SCALLP` from `peer_sid`.
pub fn on_link_participant(
    server: &Server,
    peer_sid: &str,
    id: &str,
    uid: &str,
    joined: bool,
    data: &str,
    raw: &Bytes,
) {
    if !server.remote_uid_authorized(peer_sid, uid) {
        tracing::warn!(%peer_sid, %uid, "rejecting SCALLP with unauthorised origin");
        return;
    }
    let Some(call) = server.calls.group(id) else {
        return;
    };
    if !joined {
        let reason = if data.is_empty() || data.len() > 32 || data.contains([' ', ',']) {
            "left"
        } else {
            data
        };
        let Some(p) = call.participant_by_uid(uid).filter(|p| p.remote).cloned() else {
            return;
        };
        // Only that remote seat: the identity may have moved to a device
        // here since the lookup.
        remove_participant_if(server, id, &p.key, reason, |q, _| {
            q.remote && q.uid == p.uid && q.sid == p.sid
        });
        server.forward_to_links(peer_sid, raw);
        return;
    }
    let Some(p) = serde_json::from_str::<Value>(data)
        .ok()
        .and_then(|v| Participant::from_link_json(uid, &v))
    else {
        return;
    };
    match server.calls.upsert_remote(id, p.clone()) {
        None | Some(Upserted::Ignored) => return,
        Some(Upserted::Joined(displaced)) => {
            if let Some(old) = displaced {
                // The identity moved to a device on another server.
                announce_participant(server, &call, &old, "LEAVE", "moved");
                if !old.remote {
                    to_binding(
                        server,
                        old.at,
                        &call_line(server, &["LEFT", id, "moved"], None),
                    );
                    if call.mode == GroupMode::Sfu {
                        sfu_request(
                            server,
                            "RemoveParticipant",
                            &call.room,
                            json!({ "room": call.room, "identity": old.sid }),
                        );
                    }
                }
            }
            announce_participant(server, &call, &p, "JOIN", "");
            server.forward_to_links(peer_sid, raw);
            enforce_capacity(server, id);
            return;
        }
        Some(Upserted::Updated(before)) => {
            if before.sid != p.sid {
                // Another connection of the same user took the seat.
                announce_participant(server, &call, &before, "LEAVE", "moved");
                announce_participant(server, &call, &p, "JOIN", "");
            } else if before.flags() != p.flags() || before.nick != p.nick {
                announce_participant(server, &call, &p, "UPDATE", "");
            }
        }
    }
    server.forward_to_links(peer_sid, raw);
}

/// `SCALLMOD` from `peer_sid`.
#[allow(clippy::too_many_arguments)]
pub fn on_link_moderate(
    server: &Server,
    peer_sid: &str,
    id: &str,
    source: &str,
    action: &str,
    target: &str,
    key: &str,
    at: u64,
    reason: &str,
    raw: &Bytes,
) {
    // A burst's ban records come from a server (its sid), not a user: they
    // only carry ban decisions, never act on a participant.
    let from_server = server.route_for(source).as_deref() == Some(peer_sid)
        && server.remote_user_by_uid(source).is_none();
    if from_server {
        if !matches!(action, "BAN" | "UNBAN" | "FLOOR") || target != "*" {
            return;
        }
    } else if !server.remote_uid_authorized(peer_sid, source) {
        tracing::warn!(%peer_sid, %source, "rejecting SCALLMOD with unauthorised origin");
        return;
    }
    let by = server.remote_user_by_uid(source).map(|u| u.nick);
    // Record the decision under the call's lock, and pick out the local
    // participant it acts on: a burst carries one record per decision, so
    // copying the whole call (its ban list included) for each would cost
    // time quadratic in the list.
    let Some(local) = server.calls.with_group(id, |g| {
        // Every replica records the moderator's decision time, so the
        // later decision wins the same way on every server.
        if matches!(action, "BAN" | "UNBAN") && valid_party_key(key) {
            g.banned.apply(key, action == "BAN", at);
        } else if from_server && action == "FLOOR" && valid_party_key(key) {
            g.banned.raise_floor(key, at);
        }
        moderated_seat(&g.participants, by.is_some(), action, target, key).cloned()
    }) else {
        return;
    };
    // Only a decision on a local participant needs the call itself.
    let call = local.as_ref().and_then(|_| server.calls.group(id));
    let Some(by) = by else {
        // A burst's ban record: a participant here who stayed in the call
        // across the split leaves if the ban (still) holds. The server
        // enforces it; the moderator is not known here.
        if let (Some(p), Some(call)) = (&local, &call) {
            apply_kick(server, call, p, &server.info.name, "", true);
        }
        server.forward_to_links(peer_sid, raw);
        return;
    };
    if let (Some(p), Some(call)) = (local, call) {
        match action {
            "MUTE" | "UNMUTE" => apply_mute(server, &call, &p, action == "MUTE", &by),
            "KICK" => apply_kick(server, &call, &p, &by, reason, false),
            // Only an effective ban removes the seat: an older ban that lost
            // to a newer unban leaves the participant in the call.
            "BAN" => apply_kick(server, &call, &p, &by, reason, true),
            _ => {}
        }
    }
    server.forward_to_links(peer_sid, raw);
}

/// The local seat a federated moderation record acts on, by one rule that
/// picks the same seat network-wide (never by roster order or by which
/// server holds which seat). A ban applies to an identity, so it acts on
/// the seat holding `key` (identities are unique within a call). A kick or
/// (un)mute by a moderator acts only on the seat of the user `target`
/// names: falling back to `key` could act on a different participant (one
/// who took a renamed user's old identity) on another server. A burst's
/// record (no moderator) acts only as a ban.
fn moderated_seat<'a>(
    participants: &'a [Participant],
    by_moderator: bool,
    action: &str,
    target: &str,
    key: &str,
) -> Option<&'a Participant> {
    let mut local = participants.iter().filter(|p| !p.remote);
    if action == "BAN" {
        local.find(|p| p.key == key)
    } else if by_moderator {
        local.find(|p| p.uid == target)
    } else {
        None
    }
}

/// `SCALLINV` from `peer_sid`: ring a local user (or pass it on).
pub fn on_link_invite(
    server: &Server,
    peer_sid: &str,
    source: &str,
    target: &str,
    id: &str,
    raw: &Bytes,
) {
    if !server.remote_uid_authorized(peer_sid, source) {
        tracing::warn!(%peer_sid, %source, "rejecting SCALLINV with unauthorised origin");
        return;
    }
    if !server.owns_local_uid(target) {
        if let Some(user) = server.remote_user_by_uid(target) {
            server.send_towards(&user.server_sid, raw.clone());
        }
        return;
    }
    let (Some(call), Some(from), Some(dest)) = (
        server.calls.group(id),
        server.remote_user_by_uid(source),
        server.client_by_uid(target),
    ) else {
        return;
    };
    // The invitee may have parted before the inviting server learned of
    // it: only ring a current member of the call's channel.
    let member = server
        .find_channel(&call.channel)
        .is_some_and(|c| c.data.lock().has_member(dest.id));
    if !member
        || call.participant_by_user(dest.id).is_some()
        || !remote_may_call(server, &from, &dest)
    {
        return;
    }
    let line = Line::user(&from.nick, &from.user, &from.host)
        .command("CALL")
        .param("INVITE")
        .param(&call.id)
        .param(&call.display)
        .param(call.media())
        .build();
    for conn in call_connections(&dest, false, None) {
        conn.send_direct(line.clone());
    }
}

/// Whether a user of another server may ring local user `dest`: its
/// `CALL PRIVACY` and `SILENCE` list.
#[must_use]
pub fn remote_may_call(
    server: &Server,
    from: &crate::state::RemoteUser,
    dest: &Arc<ClientEntry>,
) -> bool {
    if dest.silences(&format!("{}!{}@{}", from.nick, from.user, from.host)) {
        return false;
    }
    match server.calls.privacy(dest.id) {
        Privacy::All => true,
        Privacy::Accounts => from.account.is_some(),
        Privacy::Nobody => false,
        Privacy::Channels => {
            let theirs = dest.data.lock().channels.clone();
            theirs.iter().any(|c| {
                server
                    .find_channel(c)
                    .is_some_and(|ch| ch.data.lock().remote_members.contains_key(&from.uid))
            })
        }
    }
}

/// A remote user left the network (quit, killed, netsplit): it leaves
/// every channel call here.
pub fn remote_user_gone(server: &Server, uid: &str, split: bool) {
    for (id, key, sid) in server.calls.remote_seats(uid) {
        remove_participant_if(
            server,
            &id,
            &key,
            if split { "split" } else { "lost" },
            |q, _| q.remote && q.uid == uid && q.sid == sid,
        );
    }
}

/// Withhold (or allow again) local participant `p`'s audio; `by` is the
/// moderator's nick. It acts on `p`'s user's local seat as it is now,
/// found by UID under the call's lock: a guest who renamed since is still
/// muted, and whoever took its old identity is not.
pub fn apply_mute(server: &Server, call: &GroupCall, p: &Participant, mute: bool, by: &str) {
    let updated = server
        .calls
        .with_group(&call.id, |g| {
            g.participants
                .iter_mut()
                .find(|q| q.uid == p.uid && !q.remote)
                .map(|q| {
                    q.muted = mute;
                    q.mod_muted = mute;
                    if mute {
                        q.audio = false;
                    }
                    q.clone()
                })
        })
        .flatten();
    let Some(updated) = updated else {
        return;
    };
    to_binding(
        server,
        updated.at,
        &call_line(
            server,
            &[if mute { "MUTED" } else { "UNMUTED" }, &call.id, by],
            None,
        ),
    );
    announce_participant(server, call, &updated, "UPDATE", "");
    publish_participant(server, &call.id, &updated);
    if call.mode == GroupMode::Sfu {
        sfu_request(
            server,
            "UpdateParticipant",
            &call.room,
            json!({
                "room": call.room,
                "identity": updated.sid,
                "permission": {
                    "canSubscribe": true,
                    "canPublish": true,
                    "canPublishData": false,
                    "canPublishSources": publish_sources(!mute, server.calls.config().screen_share),
                },
            }),
        );
    }
}

/// The SFU sources a participant may publish (room-service spelling).
#[must_use]
pub fn publish_sources(may_speak: bool, screen: bool) -> Vec<&'static str> {
    let mut sources = vec!["CAMERA"];
    if screen {
        sources.push("SCREEN_SHARE");
    }
    if may_speak {
        sources.push("MICROPHONE");
        if screen {
            sources.push("SCREEN_SHARE_AUDIO");
        }
    }
    sources
}

/// Remove local participant `p` (by any of its local devices). For a ban
/// (`ban`, recorded by the caller first with the moderator's decision time)
/// the seat leaves as `banned`, and only if the identity is still banned
/// when it goes — checked under the call's lock, so a newer unban recorded
/// meanwhile keeps the participant in the call. Otherwise it leaves as
/// `kicked`: `p`'s user's local seat as it is now, found by UID under the
/// same lock, so a guest who renamed since is still kicked, and whoever
/// took its old identity is not.
pub fn apply_kick(
    server: &Server,
    call: &GroupCall,
    p: &Participant,
    by: &str,
    reason: &str,
    ban: bool,
) {
    let notice = call_line(server, &["KICKED", &call.id, by], Some(reason));
    remove_participant_where(
        server,
        &call.id,
        |q| !q.remote && if ban { q.key == p.key } else { q.uid == p.uid },
        if ban { "banned" } else { "kicked" },
        |q, bans| {
            let go = !ban || bans.contains(&q.key);
            if go {
                // Before its `LEFT`, to the device that holds the seat now.
                to_binding(server, q.at, &notice);
            }
            go
        },
    );
}

/// Back-off between attempts of a room-service request that failed in a
/// way a retry can fix (unreachable, 5xx, 429).
const SFU_RETRY_SECS: &[u64] = &[1, 4, 15];

/// Whether a room-service request still expresses what the server wants
/// for that room: the participant is still (un)muted as requested, the
/// removed seat is still gone. A retry of an outdated request (a mute after
/// an unmute, a removal of a seat that came back) would undo a newer
/// decision, so it is dropped instead.
fn sfu_still_wanted(server: &Server, method: &str, room: &str, body: &Value) -> bool {
    let call = room
        .strip_prefix("ferrix-")
        .and_then(|id| server.calls.group(id));
    let identity = body.get("identity").and_then(Value::as_str);
    match method {
        "UpdateParticipant" => {
            let may_speak = body["permission"]["canPublishSources"]
                .as_array()
                .is_some_and(|s| s.iter().any(|v| v == "MICROPHONE"));
            call.and_then(|c| {
                c.participants
                    .iter()
                    .find(|p| Some(p.sid.as_str()) == identity && !p.remote)
                    .map(|p| p.muted != may_speak)
            })
            .unwrap_or(false)
        }
        "RemoveParticipant" => call.is_none_or(|c| {
            !c.participants
                .iter()
                .any(|p| Some(p.sid.as_str()) == identity)
        }),
        // A room is deleted once its call is over; call ids are never
        // reused, so the call stays over.
        "DeleteRoom" => call.is_none(),
        _ => true,
    }
}

/// Send a room-service call to the SFU in the background (moderation
/// enforcement, cleanup). A failure a retry can fix is retried with
/// back-off as long as the request still matches the server's state;
/// failures are logged without the token.
pub fn sfu_request(server: &Server, method: &str, room: &str, body: Value) {
    let Some(arc) = server.arc() else {
        return;
    };
    let weak = Arc::downgrade(&arc);
    let method = method.to_owned();
    let room = room.to_owned();
    // Requests about one participant share a lane (see `Calls::sfu_lanes`).
    let lane = body
        .get("identity")
        .and_then(Value::as_str)
        .map(|identity| format!("{room}\0{identity}"));
    let lock = lane.as_ref().map(|key| {
        let mut entry = server
            .calls
            .sfu_lanes
            .entry(key.clone())
            .or_insert_with(|| (Arc::new(tokio::sync::Mutex::new(())), 0));
        entry.1 += 1;
        Arc::clone(&entry.0)
    });
    tokio::spawn(async move {
        let turn = match &lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        sfu_send(&weak, &method, &room, &body, lane.is_some()).await;
        drop(turn);
        if let (Some(key), Some(server)) = (lane, weak.upgrade()) {
            // The last outstanding request retires the lane.
            if let dashmap::mapref::entry::Entry::Occupied(mut entry) =
                server.calls.sfu_lanes.entry(key)
            {
                entry.get_mut().1 -= 1;
                if entry.get().1 == 0 {
                    entry.remove();
                }
            }
        }
    });
}

/// One room-service request with its retries (see [`sfu_request`]). With
/// `recheck` the request is checked against the current state before every
/// attempt, the first one included: it waited for its lane, and a newer
/// decision may have replaced it meanwhile.
async fn sfu_send(
    weak: &std::sync::Weak<Server>,
    method: &str,
    room: &str,
    body: &Value,
    recheck: bool,
) {
    {
        let body_text = body.to_string();
        for attempt in 0..=SFU_RETRY_SECS.len() {
            let Some(server) = weak.upgrade() else {
                return;
            };
            if (attempt > 0 || recheck) && !sfu_still_wanted(&server, method, room, body) {
                tracing::debug!(event = "calls.sfu_retry_dropped", %method, "a newer decision replaced a failed SFU request");
                return;
            }
            let Some((url, token)) = server.calls.sfu_admin(method, room) else {
                return;
            };
            drop(server);
            let auth = format!("Bearer {token}");
            let result = crate::netclient::request(
                "POST",
                &url,
                &[
                    ("Authorization", &auth),
                    ("Content-Type", "application/json"),
                ],
                Some(body_text.as_bytes()),
                crate::netclient::Limits {
                    timeout: Duration::from_secs(10),
                    max_body: 64 * 1024,
                },
            )
            .await;
            let retry = match result {
                Ok(resp) if resp.is_success() => return,
                Ok(resp) => {
                    tracing::warn!(event = "calls.sfu_error", %method, status = resp.status, attempt, "SFU room service refused a request");
                    resp.status >= 500 || resp.status == 429
                }
                Err(err) => {
                    tracing::warn!(event = "calls.sfu_error", %method, error = %err, attempt, "SFU room service unreachable");
                    true
                }
            };
            let Some(&delay) = SFU_RETRY_SECS.get(attempt).filter(|_| retry) else {
                return;
            };
            tokio::time::sleep(Duration::from_secs(delay)).await;
        }
    }
}

// ------------------------------------------------------------- sweeper --

/// Start the once-a-second call sweeper for `server` (idempotent): ring
/// timeouts, maximum duration, lost devices, members who left the channel,
/// empty calls and the global switch.
pub fn ensure_sweeper(server: &Server) {
    let Some(server) = server.arc() else {
        return;
    };
    if !server.calls.claim_sweeper() {
        return;
    }
    let weak = Arc::downgrade(&server);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let Some(server) = weak.upgrade() else {
                return;
            };
            sweep(&server);
        }
    });
}

/// Send a server-generated call frame to a user of another server.
pub fn remote_server_frame(
    server: &Server,
    user: &crate::state::RemoteUser,
    kind: &str,
    call_id: &str,
    reason: &str,
) {
    let msg = crate::s2s::LinkMessage::TagMessage {
        source: server.info.name.clone(),
        target: user.nick.clone(),
        tags: format!("{CALL_TAG}={kind};{CALL_ID_TAG}={call_id};{REASON_TAG}={reason}"),
        origin: None,
    };
    server.send_towards(&user.server_sid, msg.to_line());
}

/// The value of client tag `key` in a raw tag string (call ids and kinds
/// need no unescaping).
fn tag_value<'a>(tags: &'a str, key: &str) -> Option<&'a str> {
    tags.split(';').find_map(|t| {
        let (k, v) = t.split_once('=').unwrap_or((t, ""));
        (k == key).then_some(v)
    })
}

/// Which connections of local user `dest` a call frame from another server
/// (`source`: `nick!user@host`, or a server name) reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inbound {
    /// None: not a call `dest` takes part in, or refused.
    Drop,
    /// Every calls-capable connection (a call ringing on every device).
    All,
    /// Only the connection the call is bound to.
    Only(u64),
}

/// Police a call frame arriving from another server for local user `dest`,
/// tracking 1:1 calls placed by remote users so they bind to one device
/// here exactly like local calls.
pub fn inbound_frame(
    server: &Server,
    source: &str,
    dest: &Arc<ClientEntry>,
    tags: &str,
) -> Inbound {
    let kind = tag_value(tags, CALL_TAG).unwrap_or("");
    let Some(id) = tag_value(tags, CALL_ID_TAG).filter(|id| valid_call_id(id)) else {
        return Inbound::Drop;
    };
    if !KINDS.contains(&kind) {
        return Inbound::Drop;
    }
    let from_server = !source.contains('!');
    let nick = server.fold(source.split('!').next().unwrap_or(source));

    // A channel call: mesh signalling and media keys between participants.
    if let Some(call) = server.calls.group(id) {
        let Some(p) = call.participant_by_user(dest.id) else {
            return Inbound::Drop;
        };
        let sender_in = call
            .participants
            .iter()
            .any(|q| q.remote && server.fold(&q.nick) == nick);
        return if sender_in && (call.mode == GroupMode::Mesh || kind == "key") {
            Inbound::Only(p.at.conn)
        } else {
            Inbound::Drop
        };
    }

    let dest_nick = dest.nick();
    let dest_account = dest.data.lock().account.clone();
    let dest_key = party_key(server, dest_account.as_deref(), &dest_nick);
    if let Some(call) = server.calls.call(id) {
        let peer_ok = from_server
            || match server.calls.role(id, &dest_key, dest.id) {
                Some(Role::Caller) => nick == call.callee,
                Some(Role::Callee) => nick == call.caller,
                None => false,
            };
        if !peer_ok {
            return Inbound::Drop;
        }
        return match server.calls.role(id, &dest_key, dest.id) {
            Some(Role::Caller) => {
                match kind {
                    "answer" => server.calls.mark_established(id),
                    "hangup" | "reject" => {
                        server.calls.end(id);
                    }
                    _ => {}
                }
                Inbound::Only(call.caller_at.conn)
            }
            Some(Role::Callee) => {
                let target = call
                    .callee_at
                    .map_or(Inbound::All, |at| Inbound::Only(at.conn));
                if kind == "hangup" {
                    server.calls.end(id);
                    // Stop every device ringing, or end it on the bound one.
                    return target;
                }
                target
            }
            None => Inbound::Drop,
        };
    }
    if server.calls.is_ended(id) || from_server || kind != "offer" {
        return Inbound::Drop;
    }

    // A new call from a user of another server.
    let Some(from) = server.find_remote_user(&nick) else {
        return Inbound::Drop;
    };
    let config = server.calls.config();
    let refused = (config.require_account && from.account.is_none())
        || !remote_may_call(server, &from, dest)
        || !server.calls.has_capacity()
        || call_connections(dest, true, None).is_empty();
    if refused {
        remote_server_frame(server, &from, "reject", id, "unavailable");
        return Inbound::Drop;
    }
    let call = Call {
        caller: nick.clone(),
        callee: server.fold(&dest_nick),
        caller_key: party_key(server, from.account.as_deref(), &from.nick),
        callee_key: Some(dest_key),
        caller_at: Binding { user: 0, conn: 0 },
        caller_remote: Some(from.uid.clone()),
        callee_user: Some(dest.id),
        callee_at: None,
        established: false,
        started_ms: now_millis(),
        lost_since: None,
    };
    if !server.calls.offer(id, call) {
        return Inbound::Drop;
    }
    ensure_sweeper(server);
    Inbound::All
}

/// One sweeper pass (also called directly by tests).
/// Local user `user` changed its nick to `nick`. A guest's call identity
/// follows its nick ([`party_key`]), so its seats and 1:1 calls are re-keyed
/// at once: a later switch to another call, or a reconnect under the new
/// nick, still finds them. Other servers learn the new identity from the
/// participant update (they match it by uid).
pub fn follow_nick(server: &Server, user: u64, account: Option<&str>, nick: &str) {
    let key = party_key(server, account, nick);
    server.calls.rename_direct(user, &server.fold(nick), &key);
    for id in server.calls.groups_of_user(user) {
        let updated = server
            .calls
            .with_group(&id, |g| {
                // Never take over the identity of someone else in the call.
                if g.participants
                    .iter()
                    .any(|q| q.key == key && q.at.user != user)
                {
                    return None;
                }
                let q = g
                    .participants
                    .iter_mut()
                    .find(|q| !q.remote && q.at.user == user)?;
                if q.nick == nick && q.key == key {
                    return None;
                }
                nick.clone_into(&mut q.nick);
                if q.key.starts_with("n:") {
                    q.key.clone_from(&key);
                }
                Some(q.clone())
            })
            .flatten();
        if let (Some(updated), Some(call)) = (updated, server.calls.group(&id)) {
            announce_participant(server, &call, &updated, "UPDATE", "");
            publish_participant(server, &id, &updated);
        }
    }
}

pub fn sweep(server: &Server) {
    server.calls.prune_tombstones();
    let config = server.calls.config();
    let now = now_millis();
    let max_ms = config.max_duration_secs.saturating_mul(1000);
    let ring_ms = config.ring_timeout_secs.saturating_mul(1000);
    let grace_ms = config.reconnect_grace_secs.saturating_mul(1000);

    for id in server.calls.call_ids() {
        let Some(call) = server.calls.call(&id) else {
            continue;
        };
        let reason = if !config.enabled {
            Some("disabled")
        } else if now.saturating_sub(call.started_ms) >= max_ms {
            Some("timeout")
        } else if !call.established
            && call.callee_user.is_some()
            && now.saturating_sub(call.started_ms) >= ring_ms
        {
            Some("unanswered")
        } else {
            let caller_ok = match &call.caller_remote {
                Some(uid) => server.remote_user_by_uid(uid).is_some(),
                None => binding_alive(server, call.caller_at),
            };
            let callee_ok = match (call.callee_at, call.callee_user) {
                (Some(at), _) => binding_alive(server, at),
                (None, Some(user)) => server.client_by_id(user).is_some(),
                (None, None) => true, // remote callee: nothing to check here
            };
            if caller_ok && callee_ok {
                server.calls.set_call_lost(&id, None);
                None
            } else if !call.established {
                Some("gone")
            } else {
                match call.lost_since {
                    None => {
                        server.calls.set_call_lost(&id, Some(now));
                        None
                    }
                    Some(since) if now.saturating_sub(since) >= grace_ms => Some("lost"),
                    Some(_) => None,
                }
            }
        };
        if let Some(reason) = reason {
            // Decided from a snapshot: end it only if nothing changed since
            // (a rebind or an answer in between leaves it to the next sweep).
            end_direct_if(server, &id, reason, None, |current| *current == call);
        }
    }

    for id in server.calls.group_ids() {
        let Some(call) = server.calls.group(&id) else {
            continue;
        };
        if !config.enabled || !config.group_calls {
            // Only this server stops taking part; the call goes on elsewhere.
            for p in call.participants.iter().filter(|p| !p.remote) {
                remove_participant(server, &id, &p.key, "disabled");
            }
            finish_group(server, &id, "disabled", false);
            continue;
        }
        if now.saturating_sub(call.started_ms) >= max_ms {
            finish_group(server, &id, "timeout", false);
            continue;
        }
        let channel = server.find_channel(&call.channel);
        // A channel that became quiet or anonymous (+q/+a) hides its
        // members; a call roster would reveal them, so the call ends.
        if channel.as_ref().is_some_and(|c| {
            let d = c.data.lock();
            d.modes.quiet || d.modes.anonymous
        }) {
            finish_group(server, &id, "hidden", true);
            continue;
        }
        // Remote participants are their own servers' business.
        for p in call.participants.iter().filter(|p| !p.remote) {
            let member = channel
                .as_ref()
                .is_some_and(|c| c.data.lock().has_member(p.at.user));
            let user = server.client_by_id(p.at.user);
            let alive = user
                .as_ref()
                .is_some_and(|u| u.connections().iter().any(|c| c.id == p.at.conn));
            let seat = p.sid.clone();
            if user.is_some() && !member {
                remove_participant_if(server, &id, &p.key, "parted", |q, _| q.sid == seat);
                continue;
            }
            if alive {
                // Follow nick changes.
                let nick = user.as_ref().map(|u| u.nick()).unwrap_or_default();
                let changed = server
                    .calls
                    .with_group(&id, |g| {
                        g.participants
                            .iter_mut()
                            .find(|q| q.key == p.key && q.sid == seat)
                            .and_then(|q| {
                                let mut changed = false;
                                if q.nick != nick {
                                    q.nick.clone_from(&nick);
                                    changed = true;
                                }
                                if q.lost_since.take().is_some() {
                                    q.conn = "ok".to_owned();
                                    changed = true;
                                }
                                changed.then(|| q.clone())
                            })
                    })
                    .flatten();
                if let Some(updated) = changed {
                    announce_participant(server, &call, &updated, "UPDATE", "");
                    publish_participant(server, &id, &updated);
                }
                continue;
            }
            match p.lost_since {
                None => {
                    let updated = server
                        .calls
                        .with_group(&id, |g| {
                            g.participants
                                .iter_mut()
                                .find(|q| q.key == p.key && q.sid == seat && q.lost_since.is_none())
                                .map(|q| {
                                    q.lost_since = Some(now);
                                    q.conn = "lost".to_owned();
                                    q.clone()
                                })
                        })
                        .flatten();
                    if let Some(updated) = updated {
                        announce_participant(server, &call, &updated, "UPDATE", "");
                        publish_participant(server, &id, &updated);
                    }
                }
                Some(since) if now.saturating_sub(since) >= grace_ms => {
                    // The seat that was lost, if it is still lost: a rejoin
                    // on a new device has a new seat and is left alone.
                    remove_participant_if(server, &id, &p.key, "lost", |q, _| {
                        q.sid == seat
                            && q.lost_since
                                .is_some_and(|s| now.saturating_sub(s) >= grace_ms)
                    });
                }
                Some(_) => {}
            }
        }
        // A mirrored call may briefly have no participants before the
        // first SCALLP arrives: the grace runs from when this server
        // learned of it, not from when it started elsewhere.
        if server.calls.group(&id).is_some_and(|c| {
            c.participants.is_empty() && now.saturating_sub(c.adopted_ms) >= 30_000
        }) {
            finish_group_if(server, &id, "empty", false, |g| {
                g.participants.is_empty() && now.saturating_sub(g.adopted_ms) >= 30_000
            });
        }
    }
}

/// End 1:1 call `id` and send `hangup` with `reason` to both parties'
/// devices (every ringing device of an unanswered callee), except the
/// connection `except` (the one that ended it).
pub fn end_direct(server: &Server, id: &str, reason: &str, except: Option<u64>) {
    end_direct_if(server, id, reason, except, |_| true);
}

/// [`end_direct`] only if `still` holds for the call's current state,
/// checked under the lock that removes it.
pub fn end_direct_if(
    server: &Server,
    id: &str,
    reason: &str,
    except: Option<u64>,
    still: impl FnOnce(&Call) -> bool,
) {
    let Some(call) = server.calls.end_if(id, still) else {
        return;
    };
    // A party on another server is told through the link.
    if let Some(uid) = &call.caller_remote {
        if let Some(user) = server.remote_user_by_uid(uid) {
            remote_server_frame(server, &user, "hangup", id, reason);
        }
    } else if call.callee_user.is_none()
        && let Some(user) = server.find_remote_user(&call.callee)
    {
        remote_server_frame(server, &user, "hangup", id, reason);
    }
    if call.caller_remote.is_some() {
        // No local caller device.
    } else if let Some(user) = server.client_by_id(call.caller_at.user) {
        server_frame(
            server,
            &user,
            Some(call.caller_at.conn),
            except,
            "hangup",
            id,
            Some(reason),
        );
    }
    match (call.callee_at, call.callee_user) {
        (Some(at), _) => {
            if let Some(user) = server.client_by_id(at.user) {
                server_frame(
                    server,
                    &user,
                    Some(at.conn),
                    except,
                    "hangup",
                    id,
                    Some(reason),
                );
            }
        }
        (None, Some(user)) => {
            if let Some(user) = server.client_by_id(user) {
                server_frame(server, &user, None, except, "hangup", id, Some(reason));
            }
        }
        (None, None) => {}
    }
    tracing::debug!(event = "calls.ended", call = %id, reason, "call ended");
}

/// Mints SFU join tokens from a snapshot of the SFU settings (see
/// [`Calls::sfu_minter`]).
pub struct SfuMinter {
    url: String,
    api_key: String,
    ttl_secs: u64,
    secret: String,
    screen: bool,
}

impl std::fmt::Debug for SfuMinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the secret.
        f.debug_struct("SfuMinter")
            .field("url", &self.url)
            .field("api_key", &self.api_key)
            .field("ttl_secs", &self.ttl_secs)
            .field("screen", &self.screen)
            .finish_non_exhaustive()
    }
}

impl SfuMinter {
    /// A join token for SFU room `room`: `(client url, token)`.
    #[must_use]
    pub fn join(&self, room: &str, sid: &str, nick: &str, may_speak: bool) -> (String, String) {
        let now = now_unix();
        let sources: Vec<String> = publish_sources(may_speak, self.screen)
            .into_iter()
            .map(str::to_ascii_lowercase)
            .collect();
        let claims = json!({
            "iss": self.api_key,
            "sub": sid,
            "jti": sid,
            "name": nick,
            "nbf": now.saturating_sub(5),
            "exp": now.saturating_add(self.ttl_secs),
            "video": {
                "room": room,
                "roomJoin": true,
                "canPublish": true,
                "canSubscribe": true,
                "canPublishData": false,
                "canUpdateOwnMetadata": false,
                "canPublishSources": sources,
            },
        });
        (self.url.clone(), jwt_hs256(&self.secret, &claims))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    /// A record whose user and identity name different seats (the user
    /// renamed, and another took the old identity) acts on one seat chosen
    /// by rule, whatever the roster order.
    #[test]
    fn a_moderation_record_picks_its_seat_by_rule_not_roster_order() {
        // X (uid 1AA1) renamed to bob; Y (1AA2) took X's old identity.
        let x = participant("n:bob", 1);
        let y = participant("n:alice", 2);
        for roster in [vec![x.clone(), y.clone()], vec![y.clone(), x.clone()]] {
            let seat = |action| moderated_seat(&roster, true, action, "1AA1", "n:alice");
            assert_eq!(seat("KICK").unwrap().uid, "1AA1");
            assert_eq!(seat("MUTE").unwrap().uid, "1AA1");
            // A ban is on the identity: it acts on the seat that holds it.
            assert_eq!(seat("BAN").unwrap().uid, "1AA2");
        }
        // The two seats on different servers: on Y's server, X's seat is
        // remote. The kick still acts only on X (on X's server), never on Y.
        let mut x_remote = x.clone();
        x_remote.remote = true;
        let on_y_server = [x_remote, y.clone()];
        for action in ["KICK", "MUTE", "UNMUTE"] {
            assert!(
                moderated_seat(&on_y_server, true, action, "1AA1", "n:alice").is_none(),
                "{action} acted on another server's seat holder"
            );
        }
        let mut y_remote = y.clone();
        y_remote.remote = true;
        let on_x_server = [x.clone(), y_remote];
        assert_eq!(
            moderated_seat(&on_x_server, true, "KICK", "1AA1", "n:alice")
                .unwrap()
                .uid,
            "1AA1"
        );
        // A user with no seat here: nothing to act on.
        let roster = [y.clone()];
        assert!(moderated_seat(&roster, true, "KICK", "1AA9", "n:alice").is_none());
        // A burst's record only bans; a remote seat is never acted on.
        assert!(moderated_seat(&roster, false, "KICK", "1AA2", "n:alice").is_none());
        let mut remote = y;
        remote.remote = true;
        assert!(moderated_seat(&[remote], true, "KICK", "1AA2", "n:alice").is_none());
    }

    #[test]
    fn a_listen_only_seat_is_not_a_moderator_mute_on_another_server() {
        let mut seat = participant("n:alice", 1);
        seat.muted = true;
        let moved = Participant::from_link_json("1AA1", &seat.to_link_json()).unwrap();
        assert!(moved.muted && !moved.mod_muted);
        seat.mod_muted = true;
        let moved = Participant::from_link_json("1AA1", &seat.to_link_json()).unwrap();
        assert!(moved.mod_muted);
        // An older peer sends only the effective mute.
        let mut old = seat.to_link_json();
        old.as_object_mut().unwrap().remove("mod_muted");
        assert!(Participant::from_link_json("1AA1", &old).unwrap().mod_muted);
    }

    fn participant(key: &str, conn: u64) -> Participant {
        Participant {
            key: key.to_owned(),
            at: Binding { user: conn, conn },
            uid: format!("1AA{conn}"),
            remote: false,
            nick: key
                .trim_start_matches(['a', 'n'])
                .trim_start_matches(':')
                .to_owned(),
            sid: format!(
                "{}~1aa{conn}",
                key.trim_start_matches(['a', 'n']).trim_start_matches(':')
            ),
            audio: true,
            video: false,
            screen: false,
            muted: false,
            mod_muted: false,
            conn: "ok".to_owned(),
            lost_since: None,
            pubkey: None,
            joined_ms: 10,
        }
    }

    fn direct(caller: &str, callee: &str) -> Call {
        Call {
            caller: caller.to_owned(),
            callee: callee.to_owned(),
            caller_key: format!("a:{caller}"),
            callee_key: Some(format!("a:{callee}")),
            caller_at: Binding { user: 1, conn: 1 },
            caller_remote: None,
            callee_user: Some(2),
            callee_at: None,
            established: false,
            started_ms: now_millis(),
            lost_since: None,
        }
    }

    #[test]
    fn a_remote_party_renaming_keeps_its_direct_calls() {
        let calls = Calls::default();
        // A guest on another server called a local user.
        let mut inbound = direct("anna", "bob");
        inbound.caller_key = "n:anna".to_owned();
        inbound.caller_remote = Some("2BBaaa".to_owned());
        assert!(calls.offer("c1", inbound));
        // A local user called someone on another server.
        let mut outbound = direct("carol", "anna");
        outbound.callee_user = None;
        outbound.callee_key = None;
        assert!(calls.offer("c2", outbound));
        // An account-backed remote caller keeps its key.
        let mut account = direct("anna", "dave");
        account.caller_remote = Some("2BBaaa".to_owned());
        assert!(calls.offer("c3", account));
        // An unrelated call with a local `anna` is left alone.
        assert!(calls.offer("c4", direct("erin", "anna")));

        calls.rename_remote_direct("2BBaaa", "anna", "anna2", "n:anna2");
        let c1 = calls.call("c1").unwrap();
        assert_eq!(
            (c1.caller.as_str(), c1.caller_key.as_str()),
            ("anna2", "n:anna2")
        );
        assert_eq!(calls.call("c2").unwrap().callee, "anna2");
        let c3 = calls.call("c3").unwrap();
        assert_eq!(
            (c3.caller.as_str(), c3.caller_key.as_str()),
            ("anna2", "a:anna")
        );
        assert_eq!(calls.call("c4").unwrap().callee, "anna");
    }

    #[test]
    fn offers_and_invites_are_rate_limited() {
        let calls = Calls::default();
        calls.set_config(CallsConfig {
            offers_per_minute: 2,
            invites_per_minute: 1,
            ..CallsConfig::default()
        });
        assert!(calls.allow_offer(1));
        assert!(calls.allow_offer(1));
        assert!(!calls.allow_offer(1));
        assert!(calls.allow_offer(2));
        assert!(calls.allow_invite(1));
        assert!(!calls.allow_invite(1));
        calls.forget_client(1);
        assert!(calls.allow_offer(1));
    }

    #[test]
    fn direct_calls_bind_to_one_device() {
        let calls = Calls::default();
        assert!(calls.offer("c1", direct("alice", "bob")));
        assert!(
            !calls.offer("c1", direct("mallory", "bob")),
            "ids are unique"
        );
        assert_eq!(calls.role("c1", "a:alice", 9), Some(Role::Caller));
        assert_eq!(calls.role("c1", "a:bob", 9), Some(Role::Callee));
        assert_eq!(calls.role("c1", "a:mallory", 9), None);
        // A guest renamed mid-call keeps its side: its user entry is the same.
        assert_eq!(calls.role("c1", "n:alice2", 1), Some(Role::Caller));
        assert_eq!(calls.role("c1", "n:bob2", 2), Some(Role::Callee));
        // A renamed guest is re-keyed, so a reconnect under the new nick
        // (a new user entry) is still recognised; an account's key stays.
        let guest = Calls::default();
        let mut call = direct("gina", "bob");
        call.caller_key = "n:gina".to_owned();
        assert!(guest.offer("c2", call));
        guest.rename_direct(1, "gina2", "n:gina2");
        guest.rename_direct(2, "bob2", "n:bob2");
        let call = guest.call("c2").unwrap();
        assert_eq!(
            (call.caller.as_str(), call.caller_key.as_str()),
            ("gina2", "n:gina2")
        );
        assert_eq!(
            (call.callee.as_str(), call.callee_key.as_deref()),
            ("bob2", Some("a:bob"))
        );
        assert_eq!(guest.role("c2", "n:gina2", 77), Some(Role::Caller));
        let phone = Binding { user: 2, conn: 20 };
        let laptop = Binding { user: 2, conn: 21 };
        assert_eq!(calls.answer("c1", phone), Ok(true));
        assert_eq!(calls.answer("c1", phone), Ok(false), "renegotiation");
        assert_eq!(
            calls.answer("c1", laptop),
            Err(Some(phone)),
            "first answer wins"
        );
        calls.rebind("c1", Role::Callee, laptop);
        assert_eq!(calls.call("c1").unwrap().callee_at, Some(laptop));
        assert!(calls.end("c1").is_some());
        assert!(calls.end("c1").is_none(), "ending twice is harmless");
        assert!(calls.is_ended("c1"));
        assert!(
            !calls.offer("c1", direct("alice", "bob")),
            "no reuse of an ended id"
        );
        assert_eq!(calls.active_count(), 0);
        assert!(valid_call_id("a-B_9"));
        assert!(!valid_call_id("has space") && !valid_call_id(""));
    }

    #[test]
    fn a_channel_restriction_is_worked_out_afresh_at_each_join() {
        let calls = Calls::default();
        calls.set_config(CallsConfig {
            enabled: true,
            group_calls: true,
            group_media: GroupMedia::Mesh,
            mesh_max_participants: 4,
            ..CallsConfig::default()
        });
        let id = calls
            .start_group("#q", "#q", true, false, "carol", "1AA")
            .unwrap()
            .id;
        let mut listener = participant("a:carol", 4);
        listener.muted = true;
        calls.join_group(&id, listener).unwrap();
        let back = calls.join_group(&id, participant("a:carol", 5)).unwrap();
        assert!(
            !back.participant.muted,
            "may speak again after the restriction ended"
        );
    }

    #[test]
    fn channel_calls_track_participants() {
        let calls = Calls::default();
        calls.set_config(CallsConfig {
            enabled: true,
            group_calls: true,
            group_media: GroupMedia::Mesh,
            mesh_max_participants: 2,
            ..CallsConfig::default()
        });
        let call = calls
            .start_group("#room", "#Room", true, false, "alice", "1AA")
            .unwrap();
        assert_eq!(call.mode, GroupMode::Mesh);
        assert_eq!(call.capacity, 2);
        assert_eq!(
            calls
                .start_group("#room", "#Room", false, false, "bob", "1AA")
                .unwrap_err(),
            Some(call.id.clone()),
            "one call per channel"
        );
        let id = call.id;
        assert!(
            !calls
                .join_group(&id, participant("a:alice", 1))
                .unwrap()
                .resumed
        );
        // Moving to another device keeps a moderator's mute.
        calls.with_group(&id, |g| {
            g.participants[0].muted = true;
            g.participants[0].mod_muted = true;
        });
        let moved = calls.join_group(&id, participant("a:alice", 3)).unwrap();
        assert!(moved.resumed);
        assert_eq!(moved.replaced, Some(Binding { user: 1, conn: 1 }));
        // … and the others hear the old seat leave.
        assert_eq!(moved.previous.map(|p| p.sid).as_deref(), Some("alice~1aa1"));
        assert!(
            calls
                .join_group(&id, participant("a:alice", 3))
                .unwrap()
                .previous
                .is_none(),
            "a resume keeps the seat"
        );
        assert!(moved.participant.muted && !moved.participant.audio);
        calls.join_group(&id, participant("a:bob", 2)).unwrap();
        assert_eq!(
            calls
                .join_group(&id, participant("a:carol", 4))
                .unwrap_err(),
            JoinError::Full
        );
        calls.with_group(&id, |g| g.banned.ban("a:carol", 1));
        assert_eq!(
            calls
                .join_group(&id, participant("a:carol", 4))
                .unwrap_err(),
            JoinError::Banned
        );
        assert_eq!(calls.groups_of_user(2), vec![id.clone()]);
        let (_, empty) = calls.leave_group(&id, "a:alice").unwrap();
        assert!(!empty);
        let (_, empty) = calls.leave_group(&id, "a:bob").unwrap();
        assert!(empty);
        assert!(calls.end_group(&id).is_some());
        assert!(calls.channel_call("#room").is_none());
        assert!(
            calls
                .start_group("#room", "#Room", false, false, "bob", "1AA")
                .is_ok()
        );
    }

    #[test]
    fn privacy_round_trips() {
        let calls = Calls::default();
        assert_eq!(calls.privacy(7), Privacy::All);
        for p in ["all", "accounts", "channels", "none"] {
            let parsed = Privacy::parse(p).unwrap();
            assert_eq!(parsed.as_str(), p);
            calls.set_privacy(7, parsed);
            assert_eq!(calls.privacy(7), parsed);
        }
        assert!(Privacy::parse("friends").is_none());
    }

    #[test]
    fn sfu_mode_needs_its_secret() {
        let calls = Calls::default();
        let sfu = crate::config::SfuConfig {
            url: "wss://sfu.test".into(),
            api_url: None,
            api_key: "key".into(),
            api_secret_env: "FERRIXD_TEST_SFU_SECRET_UNSET".into(),
            token_ttl_secs: 60,
        };
        calls.set_config(CallsConfig {
            enabled: true,
            group_calls: true,
            group_media: GroupMedia::Sfu,
            sfu: Some(sfu.clone()),
            ..CallsConfig::default()
        });
        assert_eq!(calls.group_mode(), None);
        assert!(!calls.cap_value().contains("group"));
        // PATH is always set; its value doubles as a test secret.
        calls.set_config(CallsConfig {
            enabled: true,
            group_calls: true,
            group_media: GroupMedia::Auto,
            sfu: Some(crate::config::SfuConfig {
                api_secret_env: "PATH".into(),
                ..sfu
            }),
            ..CallsConfig::default()
        });
        assert_eq!(calls.group_mode(), Some(GroupMode::Sfu));
        assert_eq!(calls.cap_value(), "version=2,group");
        let (url, token) = calls
            .sfu_join("ferrix-g1", "alice~1", "alice", false)
            .unwrap();
        assert_eq!(url, "wss://sfu.test");
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["iss"], "key");
        assert_eq!(claims["sub"], "alice~1");
        assert_eq!(claims["video"]["room"], "ferrix-g1");
        assert_eq!(
            claims["video"]["canPublishSources"],
            json!(["camera", "screen_share"]),
            "muted: no microphone"
        );
        let secret = std::env::var("PATH").unwrap();
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{}.{}", parts[0], parts[1]).as_bytes());
        assert_eq!(
            parts[2],
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        );
        let (admin_url, _) = calls.sfu_admin("RemoveParticipant", "ferrix-g1").unwrap();
        assert_eq!(
            admin_url,
            "https://sfu.test/twirp/livekit.RoomService/RemoveParticipant"
        );
        // A snapshot keeps minting after a rehash drops the SFU.
        let minter = calls.sfu_minter().unwrap();
        calls.set_config(CallsConfig::default());
        assert!(calls.sfu_minter().is_none());
        assert_eq!(minter.join("ferrix-g1", "alice~2", "alice", true).0, url);
        assert!(!format!("{minter:?}").contains(&std::env::var("PATH").unwrap()));
    }

    #[test]
    fn turn_credentials_follow_the_coturn_rest_scheme() {
        let calls = Calls::default();
        calls.set_config(CallsConfig {
            stun_urls: vec!["stun:stun.example.org:3478".into()],
            turn_urls: vec!["turn:turn.example.org:3478".into()],
            // PATH is always set; its value doubles as a test secret.
            turn_secret_env: Some("PATH".into()),
            max_bitrate_kbps: 1500,
            ..CallsConfig::default()
        });
        let ice = calls.ice_servers(Some("alice"));
        assert_eq!(ice["maxBitrateKbps"], 1500);
        assert!(ice.get("iceTransportPolicy").is_none());
        let servers = ice["iceServers"].as_array().unwrap();
        assert_eq!(servers.len(), 2);
        let turn = &servers[1];
        let username = turn["username"].as_str().unwrap();
        assert!(username.ends_with(":alice"));
        let secret = std::env::var("PATH").unwrap();
        let mut mac = Hmac::<Sha1>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(username.as_bytes());
        let expected =
            base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
        assert_eq!(turn["credential"], expected);
        // No account, no TURN credentials.
        assert_eq!(
            calls.ice_servers(None)["iceServers"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // Relay-only hides STUN (which would reveal host candidates' public
        // address) and tells the browser to relay everything.
        calls.set_config(CallsConfig {
            relay_only: true,
            ..calls.config()
        });
        let ice = calls.ice_servers(Some("alice"));
        assert_eq!(ice["iceTransportPolicy"], "relay");
        assert_eq!(ice["iceServers"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn remote_records_round_trip_and_validate() {
        let mut p = participant("a:alice", 3);
        p.screen = true;
        p.pubkey = Some("BPk_x-1".to_owned());
        let back = Participant::from_link_json("2BB7", &p.to_link_json()).unwrap();
        assert!(back.remote && back.screen && back.uid == "2BB7" && back.key == "a:alice");
        assert_eq!(back.pubkey.as_deref(), Some("BPk_x-1"));
        assert_eq!(back.flags(), p.flags());
        assert!(p.flags().contains("screen=on,sid=alice~1aa3,key=BPk_x-1"));
        // Garbage is refused, not trusted.
        assert!(Participant::from_link_json("2BB7", &json!({"nick": "x"})).is_none());
        // Fields that end up in IRC lines must match their grammar: no line
        // breaks or spaces smuggled in through JSON escapes.
        for (field, value) in [
            ("nick", "eve\r\nQUIT"),
            ("nick", "has space"),
            ("sid", "alice~1aa3\r\nPRIVMSG"),
            ("sid", "no-tilde"),
            ("party", "a:alice bob"),
            ("party", "x:alice"),
        ] {
            let mut forged = p.to_link_json();
            forged[field] = json!(value);
            assert!(
                Participant::from_link_json("2BB7", &forged).is_none(),
                "{field}={value:?} must be refused"
            );
        }
        let mut bad = p.to_link_json();
        bad["key"] = json!("has spaces");
        assert!(
            Participant::from_link_json("2BB7", &bad)
                .unwrap()
                .pubkey
                .is_none()
        );

        let calls = Calls::default();
        let call = calls
            .start_group("#room", "#Room", true, true, "alice", "1AA")
            .unwrap();
        assert!(call.id.starts_with("g1aa"));
        let mirror = GroupCall::from_link_state(&call.id, "#room", &call.link_state()).unwrap();
        for (field, value) in [
            ("display", "#room\r\nQUIT"),
            ("display", "#room x"),
            ("startedBy", "eve\r\nPRIVMSG"),
            ("startedBy", "eve mallory"),
        ] {
            let mut forged = call.link_state();
            forged[field] = json!(value);
            assert!(
                GroupCall::from_link_state(&call.id, "#room", &forged).is_none(),
                "{field}={value:?} must be refused"
            );
        }
        assert!(mirror.e2ee && mirror.video && mirror.origin == "1AA");
        assert_eq!(mirror.started_ms, call.started_ms);
    }

    fn link_test_server(name: &str, sid: &str) -> std::sync::Arc<Server> {
        Server::new(crate::state::ServerInfo {
            name: name.to_owned(),
            sid: sid.to_owned(),
            network: "n".to_owned(),
            description: "test server".into(),
            icon: None,
            version: "v".to_owned(),
            created: "c".to_owned(),
            casemapping: crate::casemap::CaseMapping::Ascii,
            chantypes: "#&+".to_owned(),
            motd: Vec::new(),
            history_len: 10,
            history_max_targets: 1000,
            max_channels: 50,
            cloak_key: None,
            sts: None,
        })
    }

    /// Feed `lines` (a peer's burst) through this server's link handlers.
    fn receive_call_lines(server: &Server, peer_sid: &str, lines: &[Bytes]) {
        use crate::s2s::LinkMessage;
        for raw in lines {
            let msg = ferrix_protocol::Message::parse(&raw[..raw.len() - 2]).unwrap();
            match LinkMessage::from_message(&msg).unwrap() {
                LinkMessage::CallSync { id, channel, state } => {
                    on_link_sync(server, peer_sid, &id, &channel, &state, raw);
                }
                LinkMessage::CallModerate {
                    id,
                    source,
                    action,
                    target,
                    key,
                    at,
                    reason,
                } => on_link_moderate(
                    server, peer_sid, &id, &source, &action, &target, &key, at, &reason, raw,
                ),
                _ => {}
            }
        }
    }

    /// A relink carries the eviction floor through the real wire handlers,
    /// with guest keys as `party_key` makes them (`\\` is valid in a nick).
    #[tokio::test]
    async fn an_eviction_floor_crosses_a_relink_on_the_wire() {
        let (a, b) = (
            link_test_server("irc.a", "1AA"),
            link_test_server("irc.b", "2BB"),
        );
        let (a_tx, _a_rx) = tokio::sync::mpsc::channel::<Bytes>(256);
        b.register_link(crate::state::LinkHandle::new(
            "1AA".to_owned(),
            "irc.a".to_owned(),
            "A".to_owned(),
            a_tx,
        ));
        let call = a
            .calls
            .start_group("#room", "#room", false, false, "alice", "1AA")
            .unwrap();
        let lifted = party_key(&a, None, "e\\vil");
        let other = party_key(&a, None, "q\\r");
        assert!(valid_party_key(&lifted));
        // irc.a evicted up to `lifted` (its unban); it keeps a newer ban.
        a.calls.with_group(&call.id, |g| {
            g.banned.apply(&lifted, false, 10);
            g.banned.raise_floor(&lifted, 10);
            g.banned.apply("n:newer", true, 50);
        });
        // irc.b learns of the call, and held older bans across the split.
        receive_call_lines(&b, "1AA", &[group_sync(&call).to_line()]);
        b.calls.with_group(&call.id, |g| {
            g.banned.apply(&lifted, true, 5);
            g.banned.apply(&other, true, 7);
        });
        receive_call_lines(&b, "1AA", &burst(&a, "2BB"));
        let (on_a, on_b) = (
            a.calls.group(&call.id).unwrap(),
            b.calls.group(&call.id).unwrap(),
        );
        assert!(!on_b.banned.contains(&lifted), "a lifted ban came back");
        assert!(!on_b.banned.contains(&other));
        assert!(on_b.banned.contains("n:newer"));
        assert_eq!(on_b.banned.floor(), on_a.banned.floor());
        assert_eq!(on_b.banned.records(), on_a.banned.records());
    }

    #[tokio::test]
    async fn a_mirrored_call_must_name_its_own_channel() {
        let server = link_test_server("irc.b", "2BB");
        let origin = Calls::default();
        let call = origin
            .start_group("#room", "#Room", false, false, "alice", "1AA")
            .unwrap();
        let mut forged = call.link_state();
        forged["display"] = json!("#other");
        let raw = Bytes::new();
        on_link_sync(&server, "1AA", &call.id, "#room", &forged.to_string(), &raw);
        assert!(
            server.calls.channel_call("#room").is_none(),
            "a call for #room must not carry #other's name"
        );
        on_link_sync(
            &server,
            "1AA",
            &call.id,
            "#room",
            &call.link_state().to_string(),
            &raw,
        );
        assert_eq!(server.calls.channel_call("#room").unwrap().display, "#Room");
    }

    #[test]
    fn tombstones_expire_by_age_without_another_call_ending() {
        let calls = Calls::default();
        calls.tombstone("c-fresh");
        assert!(calls.is_ended("c-fresh"));
        // An old tombstone no longer counts, and a sweep forgets it.
        calls
            .ended
            .insert("c-old".to_owned(), now_millis() - TOMBSTONE_MS - 1);
        assert!(!calls.is_ended("c-old"));
        calls.prune_tombstones();
        assert!(!calls.ended.contains_key("c-old"));
        assert!(calls.ended.contains_key("c-fresh"));
    }

    /// Far more servers than the old cap allowed (17 full lists overflowed
    /// it) each fill their own list during a split; merged in any order,
    /// every server ends with the same, complete set.
    #[test]
    fn many_servers_full_ban_lists_converge_in_any_order() {
        let sides: Vec<Bans> = (0..64u64)
            .map(|server| {
                let mut side = Bans::default();
                let mut i = 0u64;
                while side
                    .ban(&format!("n:s{server}x{i}"), server * 10_000 + i)
                    .is_some()
                {
                    i += 1;
                }
                assert!(i > 100, "a full list holds many short keys");
                side
            })
            .collect();
        let mut forward = Bans::default();
        for side in &sides {
            forward.merge(side);
        }
        let mut backward = Bans::default();
        for side in sides.iter().rev() {
            backward.merge(side);
        }
        let total: usize = sides.iter().map(|s| s.active().len()).sum();
        assert_eq!(forward.active().len(), total, "no decision was dropped");
        assert_eq!(forward, backward);
    }

    /// A small deterministic shuffle (no rand dependency in unit tests).
    fn shuffled<T: Clone>(items: &[T], seed: u64) -> Vec<T> {
        let mut out = items.to_vec();
        let mut state = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        for i in (1..out.len()).rev() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let j = usize::try_from(state >> 33).unwrap() % (i + 1);
            out.swap(i, j);
        }
        out
    }

    /// Past the cap, servers still agree: each keeps the newest decisions
    /// of the network, whatever order the records arrive in, through
    /// relinks that forward only what a server still holds, and with bans
    /// lifted later in the stream.
    #[test]
    fn ban_lists_past_the_cap_converge_in_any_order() {
        // Records worth twice the cap: bans, plus later unbans of some.
        let key = |n: u64| format!("a:{n:0>120}");
        let mut records: Vec<(String, bool, u64)> =
            (0..30_000u64).map(|n| (key(n), true, 10 + n)).collect();
        records.extend(
            (0..30_000u64)
                .step_by(7)
                .map(|n| (key(n), false, 50_000 + n)),
        );
        assert!(records.len() * Bans::cost(&key(0)) > 2 * MAX_BAN_BYTES_MERGED);

        let mut reference = Bans::default();
        for (k, banned, at) in &records {
            reference.apply(k, *banned, *at);
        }
        assert!(reference.bytes() <= MAX_BAN_BYTES_MERGED);
        for seed in 1..=4u64 {
            let mut server = Bans::default();
            for (k, banned, at) in shuffled(&records, seed) {
                server.apply(&k, banned, at);
            }
            assert_eq!(server.records(), reference.records(), "order {seed}");
        }
        // Split: two servers each see half, then exchange only what they
        // still hold (a relink burst), in both directions.
        let mixed = shuffled(&records, 9);
        let (left, right) = mixed.split_at(mixed.len() / 2);
        let (mut a, mut b) = (Bans::default(), Bans::default());
        for (k, banned, at) in left {
            a.apply(k, *banned, *at);
        }
        for (k, banned, at) in right {
            b.apply(k, *banned, *at);
        }
        let a_burst = a.clone();
        a.merge(&b);
        b.merge(&a_burst);
        assert_eq!(a.records(), b.records());
        assert_eq!(a.records(), reference.records());
    }

    /// What a relink exchanges: each side's floor, then its decisions.
    fn relink(a: &mut Bans, b: &mut Bans) {
        let (a_floor, a_records) = (a.floor().map(|(at, k)| (at, k.to_owned())), a.records());
        let (b_floor, b_records) = (b.floor().map(|(at, k)| (at, k.to_owned())), b.records());
        if let Some((at, key)) = a_floor {
            b.raise_floor(&key, at);
        }
        for (key, banned, at) in a_records {
            b.apply(&key, banned, at);
        }
        if let Some((at, key)) = b_floor {
            a.raise_floor(&key, at);
        }
        for (key, banned, at) in b_records {
            a.apply(&key, banned, at);
        }
    }

    /// A server that evicted a decision tells its peers, so a peer that
    /// still holds an older decision about it (and has room) drops it too:
    /// with mixed sizes, an old ban fitting the room eviction left must
    /// not survive on one side only.
    #[test]
    fn an_eviction_floor_reaches_the_peer_on_relink() {
        let (mut a, mut b) = (Bans::default(), Bans::default());
        b.apply("a:x", true, 5); // an older ban, on b only
        a.apply("a:x", false, 10); // lifted on a
        let slots = u64::try_from(MAX_BAN_BYTES_MERGED / 64).unwrap();
        for n in 0..slots {
            a.apply(&format!("k{n:0>37}"), true, 100 + n);
        }
        // A 65-byte decision evicts the unban and the oldest 64-byte one,
        // leaving room for b's 29-byte ban.
        a.apply(&format!("k{:0>38}", 0), true, 100_000);
        assert!(!a.decisions.contains_key("a:x"));
        assert!(a.bytes() + Bans::cost("a:x") <= MAX_BAN_BYTES_MERGED);
        relink(&mut a, &mut b);
        assert!(!b.contains("a:x"), "b kept a ban the network lifted");
        assert_eq!(a.records(), b.records());
        assert_eq!(a.floor(), b.floor());
    }

    /// Random mixed-size decisions, split across two servers that each
    /// overflow, then relink: both end equal to one server that saw all.
    #[test]
    fn split_servers_with_mixed_sizes_converge_on_relink() {
        // Keys of 30 to 120 bytes; some identities decided more than once.
        let records: Vec<(String, bool, u64)> = (0..100_000u64)
            .map(|n| {
                let id = n % 75_000;
                let pad = "x".repeat(usize::try_from(id * 7919 % 90).unwrap());
                (
                    format!("a:{id}-{pad}"),
                    n % 5 != 0,
                    10 + (n * 104_729) % 1_000_000,
                )
            })
            .collect();
        let mut all = Bans::default();
        for (k, banned, at) in &records {
            all.apply(k, *banned, *at);
        }
        for seed in 1..=3u64 {
            let mixed = shuffled(&records, seed);
            let (left, right) = mixed.split_at(mixed.len() / 2);
            let (mut a, mut b) = (Bans::default(), Bans::default());
            for (k, banned, at) in left {
                a.apply(k, *banned, *at);
            }
            for (k, banned, at) in right {
                b.apply(k, *banned, *at);
            }
            assert!(
                a.floor().is_some() && b.floor().is_some(),
                "both overflowed"
            );
            relink(&mut a, &mut b);
            assert_eq!(a.records(), b.records(), "split {seed}");
            assert_eq!(a.records(), all.records(), "split {seed} vs one server");
        }
    }

    /// A moderator's ban on a new identity, decided while the merged list
    /// is full of newer decisions (a peer's clock runs ahead), must not
    /// evict itself: it is recorded just after the newest decision it
    /// pushes out, and holds.
    #[test]
    fn a_local_ban_on_a_full_list_outlives_what_it_evicts() {
        let mut bans = Bans::default();
        // 64-byte entries (a 38-byte key), filling the list exactly.
        let entries = MAX_BAN_BYTES_MERGED / 64;
        for n in 0..entries {
            bans.apply(&format!("n:{n:0>36}"), true, 100);
        }
        assert_eq!(bans.bytes(), MAX_BAN_BYTES_MERGED);
        assert_eq!(bans.ban("a:late", 99), Some(101));
        assert!(bans.contains("a:late"), "the ban evicted itself");
        assert!(
            bans.records()
                .iter()
                .any(|(k, b, at)| k == "a:late" && *b && *at == 101)
        );
        assert!(bans.bytes() <= MAX_BAN_BYTES_MERGED);
        // A decision already newer than what it evicts keeps its time.
        assert_eq!(bans.ban("a:later", 500), Some(500));
        assert!(bans.contains("a:later") && bans.contains("a:late"));
    }

    /// Eviction orders decisions by time, then identity: at the newest time
    /// peers accept, a new identity that sorts after what it evicts still
    /// survives, and one that sorts before has no later time left.
    #[test]
    fn a_local_ban_at_the_time_limit_outlives_what_it_evicts_by_identity() {
        let mut bans = Bans::default();
        let entries = MAX_BAN_BYTES_MERGED / 64;
        for n in 0..entries {
            bans.apply(&format!("n:{n:0>36}"), true, MAX_DECISION_AT);
        }
        let late = format!("n:{:z>36}", "");
        assert_eq!(bans.ban(&late, 99), Some(MAX_DECISION_AT));
        assert!(bans.contains(&late), "the ban evicted itself");
        assert!(bans.bytes() <= MAX_BAN_BYTES_MERGED);
        let early = format!("a:{:0>36}", "");
        assert_eq!(bans.ban(&early, 99), None);
        assert!(!bans.contains(&early));
    }

    /// A new decision that fills the merged list exactly evicts nothing, so
    /// it keeps its time, older than the list's decisions as it may be.
    #[test]
    fn a_local_ban_that_fills_the_list_exactly_keeps_its_time() {
        let mut bans = Bans::default();
        // 64-byte entries; room left for exactly one more.
        let entries = MAX_BAN_BYTES_MERGED / 64 - 1;
        for n in 0..entries {
            bans.apply(&format!("n:{n:0>36}"), true, MAX_DECISION_AT);
        }
        let key = format!("a:{:0>36}", "fit");
        assert_eq!(bans.ban(&key, 99), Some(99));
        assert_eq!(bans.bytes(), MAX_BAN_BYTES_MERGED);
        assert!(bans.contains(&key));
        assert_eq!(bans.floor(), None, "nothing was evicted");
    }

    #[test]
    fn ban_decisions_merge_by_time_and_stay_bounded() {
        // A ban lifted on one side of a split stays lifted when the other
        // side's older copy comes back, and a later ban wins over an unban.
        let mut a = Bans::default();
        assert_eq!(a.ban("a:carol", 10), Some(10));
        let mut b = a.clone();
        assert_eq!(a.unban("a:carol", 20), Some(20));
        b.merge(&a);
        assert!(!b.contains("a:carol"));
        a.merge(&b);
        assert!(!a.contains("a:carol"));
        b.ban("a:carol", 30);
        a.merge(&b);
        assert!(a.contains("a:carol"));
        // Old decisions never override newer ones, wherever they arrive:
        // a replica applies the moderator's time, not its receipt time.
        a.apply("a:carol", false, 25);
        assert!(a.contains("a:carol"));
        // A local moderator's decision lands after the one it replaces,
        // even within the same millisecond (or behind a skewed clock).
        assert_eq!(a.unban("a:carol", 30), Some(31));
        assert!(!a.contains("a:carol"));
        assert_eq!(a.ban("a:carol", 5), Some(32));
        assert!(a.contains("a:carol"));
        let mut c = Bans::default();
        c.apply("a:dave", false, 50);
        c.apply("a:dave", true, 40); // an older ban arriving late
        assert!(!c.contains("a:dave"));
        // Records carry every decision with its time.
        let mut d = Bans::default();
        for (key, banned, at) in a.records() {
            d.apply(&key, banned, at);
        }
        assert_eq!(d, a);
        // A local moderator cannot grow the list past its limit…
        let mut many = Bans::default();
        let mut refused = false;
        for i in 0..10_000 {
            if many.ban(&format!("a:{i:0>100}"), i).is_none() {
                refused = true;
                break;
            }
        }
        assert!(refused, "bans past the size limit are refused, not dropped");
        // …but can still lift any recorded ban (no growth), and that unban
        // is never pruned to make room.
        assert!(many.unban(&format!("a:{:0>100}", 0), 20_000).is_some());
        assert!(!many.contains(&format!("a:{:0>100}", 0)));
        // What other servers replicated does not use up this server's
        // share: with far more than the local limit replicated, local
        // moderators still record their own, up to that limit.
        let mut shared = Bans::default();
        for i in 0..1_000u64 {
            shared.apply(&format!("a:remote{i:0>100}"), true, i);
        }
        assert!(shared.bytes() > 10 * MAX_BAN_BYTES);
        let mut own = 0usize;
        while shared.ban(&format!("a:own{own:0>100}"), 5_000).is_some() {
            own += 1;
        }
        assert!(own > 0, "replicated bans left local moderators no room");
        assert!(own * Bans::cost(&format!("a:own{:0>100}", 0)) <= MAX_BAN_BYTES);
        assert!((own + 1) * Bans::cost(&format!("a:own{:0>100}", 0)) > MAX_BAN_BYTES);
        // Changing a replicated decision is no new entry for this server.
        assert!(
            shared
                .unban(&format!("a:remote{:0>100}", 0), 6_000)
                .is_some()
        );
        // Replicas of several servers' bans all survive a merge.
        let mut merged = Bans::default();
        for server in 0..3u64 {
            let mut side = Bans::default();
            for i in 0..40u64 {
                assert!(
                    side.ban(&format!("a:s{server}-{i:0>100}"), server * 100 + i)
                        .is_some()
                );
            }
            merged.merge(&side);
        }
        assert_eq!(merged.active().len(), 120);
        // A full list drops its oldest decisions for a newer one, and an
        // evicted unban's older ban cannot come back: it is below the floor.
        let mut full = Bans::default();
        full.apply("a:lifted", false, 1);
        let mut i = 0u64;
        while full.bytes() + Bans::cost(&format!("a:{i:0>200}")) <= MAX_BAN_BYTES_MERGED {
            full.apply(&format!("a:{i:0>200}"), true, 2 + i);
            i += 1;
        }
        // Top up with keys one byte cheaper than the newcomer's, until it no
        // longer fits.
        while full.bytes() + Bans::cost("a:newcomer") <= MAX_BAN_BYTES_MERGED {
            full.apply(&format!("b{i:0>8}"), true, 2 + i);
            i += 1;
        }
        assert!(full.decisions.contains_key("a:lifted"));
        full.apply("a:newcomer", true, 1_000_000);
        assert!(full.contains("a:newcomer"), "the newest decision is kept");
        assert!(
            !full.decisions.contains_key("a:lifted"),
            "the oldest decision made room"
        );
        assert!(full.bytes() <= MAX_BAN_BYTES_MERGED);
        assert_eq!(
            full.bytes(),
            full.decisions.keys().map(|k| Bans::cost(k)).sum::<usize>(),
            "the running size matches the decisions"
        );
        full.apply("a:lifted", true, 0); // the older ban from across a split
        assert!(!full.contains("a:lifted"));
        // Even where it would fit in the room eviction left, nothing as old
        // as an evicted decision comes back (a server that never had to
        // evict it would not hold it either). Filled exactly to the cap
        // with 64-byte decisions, a 65-byte one evicts two, leaving room.
        let mut exact = Bans::default();
        let slots = u64::try_from(MAX_BAN_BYTES_MERGED / 64).unwrap();
        for n in 0..slots {
            let key = format!("k{n:0>37}");
            assert_eq!(Bans::cost(&key), 64);
            exact.apply(&key, true, 10 + n);
        }
        assert_eq!(exact.bytes(), MAX_BAN_BYTES_MERGED);
        exact.apply(&format!("k{:0>38}", 0), true, 10 + slots);
        assert_eq!(exact.bytes(), MAX_BAN_BYTES_MERGED - 128 + 65);
        exact.apply("a:old", true, 5); // older than both evicted decisions
        assert!(!exact.contains("a:old"));
        // A local decision lands above the floor, so peers keep it too.
        let (floor_at, _) = full.floor.clone().unwrap();
        let mut skewed = Bans {
            floor: Some((floor_at + 500, "a:z".to_owned())),
            ..Bans::default()
        };
        assert_eq!(skewed.ban("a:erin", 7), Some(floor_at + 501));
        // A stored decision without a successor time refuses a local one
        // instead of overflowing or reporting a decision that lost.
        let mut last = Bans::default();
        last.apply("a:erin", true, u64::MAX);
        assert_eq!(last.unban("a:erin", 1), None);
        assert!(last.contains("a:erin"));
        // Nor one past the latest time a peer accepts: from the maximum a
        // peer sent there is no later time to replicate…
        let mut edge = Bans::default();
        edge.apply("a:erin", true, MAX_DECISION_AT);
        assert_eq!(edge.unban("a:erin", 1), None);
        assert!(edge.contains("a:erin"));
        // …just below it there is, and peers accept it.
        edge.apply("a:finn", true, MAX_DECISION_AT - 1);
        assert_eq!(edge.unban("a:finn", 1), Some(MAX_DECISION_AT));
    }

    /// A kick or (un)mute acts on the user it was picked for: if that guest
    /// renamed and someone else took its old identity in between, the
    /// renamed guest is still acted on and the newcomer is left alone.
    #[tokio::test]
    async fn a_kick_or_mute_follows_its_user_not_the_identity() {
        let server = link_test_server("irc.a", "1AA");
        let call = server
            .calls
            .start_group("#room", "#Room", false, false, "alice", "1AA")
            .unwrap();
        server
            .calls
            .join_group(&call.id, participant("n:bob", 1))
            .unwrap();
        let picked = server
            .calls
            .group(&call.id)
            .unwrap()
            .participant("n:bob")
            .cloned()
            .unwrap();
        // bob renames; a newcomer takes the nick (and so the identity).
        server.calls.with_group(&call.id, |g| {
            g.participants[0].key = "n:bobby".to_owned();
        });
        server
            .calls
            .join_group(&call.id, participant("n:bob", 2))
            .unwrap();
        apply_mute(&server, &call, &picked, true, "mod");
        let now = server.calls.group(&call.id).unwrap();
        assert!(
            now.participant("n:bobby").unwrap().muted,
            "the renamed guest escaped the mute"
        );
        apply_kick(&server, &call, &picked, "mod", "", false);
        let now = server.calls.group(&call.id).unwrap();
        assert!(
            now.participant("n:bobby").is_none(),
            "the renamed guest escaped the kick"
        );
        let newcomer = now.participant("n:bob").unwrap();
        assert_eq!(newcomer.uid, "1AA2");
        assert!(!newcomer.muted, "the newcomer was muted");
        // The seat as picked is still acted on.
        let again = now.participant("n:bob").cloned().unwrap();
        apply_mute(&server, &call, &again, true, "mod");
        assert!(
            server
                .calls
                .group(&call.id)
                .unwrap()
                .participant("n:bob")
                .unwrap()
                .muted
        );
        apply_kick(&server, &call, &again, "mod", "", false);
        // Its last seat gone, the call may have ended.
        assert!(
            server
                .calls
                .group(&call.id)
                .is_none_or(|g| g.participant("n:bob").is_none())
        );
    }

    #[test]
    fn a_ban_lifted_before_the_removal_keeps_the_seat() {
        let calls = Calls::default();
        let call = calls
            .start_group("#room", "#Room", false, false, "alice", "1AA")
            .unwrap();
        calls.join_group(&call.id, participant("a:bob", 1)).unwrap();
        // A ban is checked, then a newer unban lands before the removal:
        // the removal (as `apply_kick` makes it) re-checks under the lock.
        calls.with_group(&call.id, |g| g.banned.ban("a:bob", 10));
        calls.with_group(&call.id, |g| g.banned.unban("a:bob", 20));
        let banned_only = |q: &Participant, bans: &Bans| !q.remote && bans.contains(&q.key);
        assert!(
            calls
                .leave_group_if(&call.id, "a:bob", banned_only)
                .is_none()
        );
        assert!(
            calls
                .group(&call.id)
                .unwrap()
                .participant("a:bob")
                .is_some()
        );
        // Banned again, the seat goes.
        calls.with_group(&call.id, |g| g.banned.ban("a:bob", 30));
        assert!(
            calls
                .leave_group_if(&call.id, "a:bob", banned_only)
                .is_some()
        );
    }

    #[test]
    fn a_stale_channel_index_entry_does_not_block_a_new_call() {
        let calls = Calls::default();
        let first = calls
            .start_group("#room", "#Room", false, false, "alice", "1AA")
            .unwrap();
        assert_eq!(
            calls
                .start_group("#room", "#Room", false, false, "bob", "1AA")
                .err(),
            Some(Some(first.id.clone()))
        );
        // The call is gone but its index entry is still there (as in the
        // window of a teardown racing a rename).
        calls.groups.remove(&first.id);
        let second = calls
            .start_group("#room", "#Room", false, false, "bob", "1AA")
            .unwrap();
        assert_ne!(second.id, first.id);
        assert_eq!(calls.channel_call("#room").unwrap().id, second.id);
        // A rename of an ended call installs nothing under the new name.
        calls.end_group(&second.id);
        calls
            .by_channel
            .insert("#room".to_owned(), second.id.clone());
        calls.rename_channel("#room", "#hall", "#Hall");
        assert!(calls.by_channel.get("#room").is_none());
        assert!(calls.by_channel.get("#hall").is_none());
        // A live call moves with its channel.
        let third = calls
            .start_group("#room", "#Room", false, false, "bob", "1AA")
            .unwrap();
        calls.rename_channel("#room", "#hall", "#Hall");
        assert!(calls.channel_call("#room").is_none());
        assert_eq!(calls.channel_call("#hall").unwrap().id, third.id);
    }

    #[test]
    fn the_older_of_two_channel_calls_wins_everywhere() {
        let calls = Calls::default();
        let ours = calls
            .start_group("#room", "#Room", false, false, "alice", "1AA")
            .unwrap();
        let mut theirs = ours.clone();
        theirs.id = "g2bbolder".to_owned();
        theirs.started_ms = ours.started_ms - 1;
        match calls.adopt_group(theirs.clone()) {
            Adopted::New(Some(displaced)) => assert_eq!(displaced.id, ours.id),
            other => panic!("{other:?}"),
        }
        assert_eq!(calls.channel_call("#room").unwrap().id, "g2bbolder");
        assert!(matches!(calls.adopt_group(theirs.clone()), Adopted::Known));
        let mut younger = theirs;
        younger.id = "g3ccyounger".to_owned();
        younger.started_ms += 5;
        assert!(matches!(calls.adopt_group(younger), Adopted::Lost(_)));
    }

    #[test]
    fn one_identity_on_two_servers_keeps_the_later_join() {
        let calls = Calls::default();
        let call = calls
            .start_group("#room", "#Room", false, false, "alice", "1AA")
            .unwrap();
        let mut local = participant("a:bob", 4);
        local.joined_ms = 100;
        calls.join_group(&call.id, local).unwrap();
        // An older join elsewhere is ignored …
        let mut remote = participant("a:bob", 9);
        remote.remote = true;
        remote.uid = "2BB9".to_owned();
        remote.joined_ms = 50;
        assert!(matches!(
            calls.upsert_remote(&call.id, remote.clone()),
            Some(Upserted::Ignored)
        ));
        // … a later one displaces the local device.
        remote.joined_ms = 200;
        match calls.upsert_remote(&call.id, remote.clone()) {
            Some(Upserted::Joined(Some(gone))) => assert_eq!(gone.at.conn, 4),
            other => panic!("{other:?}"),
        }
        let call = calls.group(&call.id).unwrap();
        assert_eq!(call.participants.len(), 1);
        assert!(call.participants[0].remote);
        assert_eq!(calls.remote_seats("2BB9").len(), 1);
        // A local join takes the place back.
        let back = calls.join_group(&call.id, participant("a:bob", 5)).unwrap();
        assert!(!back.resumed);
        assert!(back.previous.is_some_and(|p| p.remote));
        assert_eq!(calls.group(&call.id).unwrap().participants.len(), 1);
    }
}
