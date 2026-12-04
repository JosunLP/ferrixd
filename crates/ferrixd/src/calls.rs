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

use std::collections::{HashSet, VecDeque};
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
#[derive(Debug, Clone)]
pub struct Call {
    /// Folded nick of the caller (when the call was placed).
    pub caller: String,
    /// Folded nick of the callee (when the call was placed).
    pub callee: String,
    /// The caller's identity ([`party_key`]).
    pub caller_key: String,
    /// The callee's identity, when the callee is local.
    pub callee_key: Option<String>,
    /// The caller's device.
    pub caller_at: Binding,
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
    /// Where it is reached.
    pub at: Binding,
    /// Current nick (display).
    pub nick: String,
    /// The SFU identity (unique per join).
    pub sid: String,
    /// Sending audio.
    pub audio: bool,
    /// Sending video.
    pub video: bool,
    /// Audio withheld by a moderator (or a moderated channel).
    pub muted: bool,
    /// Connection quality the client reports (`ok`, `poor`,
    /// `reconnecting`), or `lost` while its connection is gone.
    pub conn: String,
    /// Since when its connection has been gone (ms), if it is.
    pub lost_since: Option<u64>,
}

impl Participant {
    /// The `PARTICIPANT` flags token: `audio=on,video=off,muted=no,conn=ok,sid=…`.
    #[must_use]
    pub fn flags(&self) -> String {
        let on = |b: bool| if b { "on" } else { "off" };
        format!(
            "audio={},video={},muted={},conn={},sid={}",
            on(self.audio),
            on(self.video),
            if self.muted { "yes" } else { "no" },
            self.conn,
            self.sid
        )
    }

    /// The participant as JSON (for `JOINED`).
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "nick": self.nick,
            "sid": self.sid,
            "audio": self.audio,
            "video": self.video,
            "muted": self.muted,
            "conn": self.conn,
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
    /// Identities ([`party_key`]) a moderator removed for good.
    pub banned: HashSet<String>,
    /// Most participants.
    pub capacity: usize,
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

    /// The participant reached on this user entry.
    #[must_use]
    pub fn participant_by_user(&self, user: u64) -> Option<&Participant> {
        self.participants.iter().find(|p| p.at.user == user)
    }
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
        self.ended.contains_key(id)
    }

    fn tombstone(&self, id: &str) {
        let now = now_millis();
        self.ended
            .retain(|_, at| now.saturating_sub(*at) < TOMBSTONE_MS);
        self.ended.insert(id.to_owned(), now);
    }

    // ------------------------------------------------------------ 1:1 calls --

    /// Track a new 1:1 call. `false` if the id is taken (or recently used).
    pub fn offer(&self, id: &str, call: Call) -> bool {
        if self.ended.contains_key(id) || self.groups.contains_key(id) {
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

    /// The side of call `id` the identity `key` is on, if any.
    #[must_use]
    pub fn role(&self, id: &str, key: &str) -> Option<Role> {
        let call = self.active.get(id)?;
        if call.caller_key == key {
            Some(Role::Caller)
        } else if call.callee_key.as_deref() == Some(key) {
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
        let call = self.active.remove(id).map(|(_, c)| c);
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
        started_by: &str,
    ) -> Result<GroupCall, Option<String>> {
        let config = self.config.read().clone();
        let mode = self.group_mode_of(&config).ok_or(None)?;
        let capacity = match mode {
            GroupMode::Sfu => config.max_participants,
            GroupMode::Mesh => config.max_participants.min(config.mesh_max_participants),
        };
        match self.by_channel.entry(channel.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(e) => Err(Some(e.get().clone())),
            dashmap::mapref::entry::Entry::Vacant(e) => {
                let id = format!("g{}", random_hex(8));
                let call = GroupCall {
                    id: id.clone(),
                    channel: channel.to_owned(),
                    display: display.to_owned(),
                    video,
                    mode,
                    room: format!("ferrix-{id}"),
                    started_by: started_by.to_owned(),
                    started_ms: now_millis(),
                    participants: Vec::new(),
                    banned: HashSet::new(),
                    capacity,
                };
                e.insert(id.clone());
                self.groups.insert(id, call.clone());
                Ok(call)
            }
        }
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
        if let Some(existing) = call
            .participants
            .iter_mut()
            .find(|p| p.key == participant.key)
        {
            let replaced = (existing.at.conn != participant.at.conn).then_some(existing.at);
            // A resume keeps the media state and, above all, a mute.
            participant.muted |= existing.muted;
            participant.audio &= !participant.muted;
            participant.sid = if replaced.is_some() {
                participant.sid
            } else {
                existing.sid.clone()
            };
            *existing = participant.clone();
            return Ok(Joined {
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
        })
    }

    /// Remove the participant with identity `key`; returns it and whether
    /// the call is now empty.
    pub fn leave_group(&self, id: &str, key: &str) -> Option<(Participant, bool)> {
        let mut call = self.groups.get_mut(id)?;
        let idx = call.participants.iter().position(|p| p.key == key)?;
        let gone = call.participants.remove(idx);
        Some((gone, call.participants.is_empty()))
    }

    /// End a channel call, returning it.
    pub fn end_group(&self, id: &str) -> Option<GroupCall> {
        let (_, call) = self.groups.remove(id)?;
        self.by_channel.remove_if(&call.channel, |_, v| v == id);
        self.tombstone(id);
        Some(call)
    }

    /// The channel calls a user entry takes part in.
    #[must_use]
    pub fn groups_of_user(&self, user: u64) -> Vec<String> {
        self.groups
            .iter()
            .filter(|g| g.participants.iter().any(|p| p.at.user == user))
            .map(|g| g.key().clone())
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
        let sfu = self.config.read().sfu.clone()?;
        let secret = std::env::var(&sfu.api_secret_env)
            .ok()
            .filter(|s| !s.is_empty())?;
        let now = now_unix();
        let mut sources = vec!["camera"];
        if may_speak {
            sources.push("microphone");
        }
        let claims = json!({
            "iss": sfu.api_key,
            "sub": sid,
            "jti": sid,
            "name": nick,
            "nbf": now.saturating_sub(5),
            "exp": now.saturating_add(sfu.token_ttl_secs),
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
        Some((sfu.url, jwt_hs256(&secret, &claims)))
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

/// End channel call `id` and tell the channel why.
pub fn finish_group(server: &Arc<Server>, id: &str, reason: &str) {
    let Some(call) = server.calls.end_group(id) else {
        return;
    };
    let line = call_line(server, &["ENDED", &call.display, &call.id, reason], None);
    to_channel_members(server, &call.channel, &line);
    // Participants no longer in the channel still need to hear it.
    for p in &call.participants {
        to_binding(server, p.at, &line);
    }
    if call.mode == GroupMode::Sfu {
        sfu_request(
            server,
            "DeleteRoom",
            &call.room,
            json!({ "room": call.room }),
        );
    }
    tracing::info!(event = "calls.group_ended", call = %call.id, reason, "channel call ended");
}

/// Remove participant `key` from channel call `id` (reason as in
/// `PARTICIPANT … LEAVE reason=…`); ends the call when it empties.
pub fn remove_participant(
    server: &Arc<Server>,
    id: &str,
    key: &str,
    reason: &str,
) -> Option<Participant> {
    let (gone, empty) = server.calls.leave_group(id, key)?;
    if let Some(call) = server.calls.group(id) {
        announce_participant(server, &call, &gone, "LEAVE", reason);
        to_binding(
            server,
            gone.at,
            &call_line(server, &["LEFT", id, reason], None),
        );
        if call.mode == GroupMode::Sfu {
            sfu_request(
                server,
                "RemoveParticipant",
                &call.room,
                json!({ "room": call.room, "identity": gone.sid }),
            );
        }
    }
    if empty {
        finish_group(server, id, "empty");
    }
    Some(gone)
}

/// Fire-and-forget a room-service call to the SFU (moderation enforcement,
/// cleanup). Failures are logged without the token.
pub fn sfu_request(server: &Server, method: &str, room: &str, body: Value) {
    let Some((url, token)) = server.calls.sfu_admin(method, room) else {
        return;
    };
    let method = method.to_owned();
    tokio::spawn(async move {
        let auth = format!("Bearer {token}");
        let body = body.to_string();
        let result = crate::netclient::request(
            "POST",
            &url,
            &[
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            Some(body.as_bytes()),
            crate::netclient::Limits {
                timeout: Duration::from_secs(10),
                max_body: 64 * 1024,
            },
        )
        .await;
        match result {
            Ok(resp) if resp.is_success() => {}
            Ok(resp) => {
                tracing::warn!(event = "calls.sfu_error", %method, status = resp.status, "SFU room service refused a request")
            }
            Err(err) => {
                tracing::warn!(event = "calls.sfu_error", %method, error = %err, "SFU room service unreachable")
            }
        }
    });
}

// ------------------------------------------------------------- sweeper --

/// Start the once-a-second call sweeper for `server` (idempotent): ring
/// timeouts, maximum duration, lost devices, members who left the channel,
/// empty calls and the global switch.
pub fn ensure_sweeper(server: &Arc<Server>) {
    if !server.calls.claim_sweeper() {
        return;
    }
    let weak = Arc::downgrade(server);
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

/// One sweeper pass (also called directly by tests).
pub fn sweep(server: &Arc<Server>) {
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
            let caller_ok = binding_alive(server, call.caller_at);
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
            end_direct(server, &id, reason, None);
        }
    }

    for id in server.calls.group_ids() {
        let Some(call) = server.calls.group(&id) else {
            continue;
        };
        if !config.enabled || !config.group_calls {
            finish_group(server, &id, "disabled");
            continue;
        }
        if now.saturating_sub(call.started_ms) >= max_ms {
            finish_group(server, &id, "timeout");
            continue;
        }
        let channel = server.find_channel(&call.channel);
        for p in &call.participants {
            let member = channel
                .as_ref()
                .is_some_and(|c| c.data.lock().has_member(p.at.user));
            let user = server.client_by_id(p.at.user);
            let alive = user
                .as_ref()
                .is_some_and(|u| u.connections().iter().any(|c| c.id == p.at.conn));
            if user.is_some() && !member {
                remove_participant(server, &id, &p.key, "parted");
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
                            .find(|q| q.key == p.key)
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
                }
                continue;
            }
            match p.lost_since {
                None => {
                    let updated = server
                        .calls
                        .with_group(&id, |g| {
                            g.participants.iter_mut().find(|q| q.key == p.key).map(|q| {
                                q.lost_since = Some(now);
                                q.conn = "lost".to_owned();
                                q.clone()
                            })
                        })
                        .flatten();
                    if let Some(updated) = updated {
                        announce_participant(server, &call, &updated, "UPDATE", "");
                    }
                }
                Some(since) if now.saturating_sub(since) >= grace_ms => {
                    remove_participant(server, &id, &p.key, "lost");
                }
                Some(_) => {}
            }
        }
        if let Some(call) = server.calls.group(&id)
            && call.participants.is_empty()
        {
            finish_group(server, &id, "empty");
        }
    }
}

/// End 1:1 call `id` and send `hangup` with `reason` to both parties'
/// devices (every ringing device of an unanswered callee), except the
/// connection `except` (the one that ended it).
pub fn end_direct(server: &Server, id: &str, reason: &str, except: Option<u64>) {
    let Some(call) = server.calls.end(id) else {
        return;
    };
    if let Some(user) = server.client_by_id(call.caller_at.user) {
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn participant(key: &str, conn: u64) -> Participant {
        Participant {
            key: key.to_owned(),
            at: Binding { user: conn, conn },
            nick: key.to_owned(),
            sid: format!("{key}~{conn}"),
            audio: true,
            video: false,
            muted: false,
            conn: "ok".to_owned(),
            lost_since: None,
        }
    }

    fn direct(caller: &str, callee: &str) -> Call {
        Call {
            caller: caller.to_owned(),
            callee: callee.to_owned(),
            caller_key: format!("a:{caller}"),
            callee_key: Some(format!("a:{callee}")),
            caller_at: Binding { user: 1, conn: 1 },
            callee_user: Some(2),
            callee_at: None,
            established: false,
            started_ms: now_millis(),
            lost_since: None,
        }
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
        assert_eq!(calls.role("c1", "a:alice"), Some(Role::Caller));
        assert_eq!(calls.role("c1", "a:bob"), Some(Role::Callee));
        assert_eq!(calls.role("c1", "a:mallory"), None);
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
    fn channel_calls_track_participants() {
        let calls = Calls::default();
        calls.set_config(CallsConfig {
            enabled: true,
            group_media: GroupMedia::Mesh,
            mesh_max_participants: 2,
            ..CallsConfig::default()
        });
        let call = calls.start_group("#room", "#Room", true, "alice").unwrap();
        assert_eq!(call.mode, GroupMode::Mesh);
        assert_eq!(call.capacity, 2);
        assert_eq!(
            calls
                .start_group("#room", "#Room", false, "bob")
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
        calls.with_group(&id, |g| g.participants[0].muted = true);
        let moved = calls.join_group(&id, participant("a:alice", 3)).unwrap();
        assert!(moved.resumed);
        assert_eq!(moved.replaced, Some(Binding { user: 1, conn: 1 }));
        assert!(moved.participant.muted && !moved.participant.audio);
        calls.join_group(&id, participant("a:bob", 2)).unwrap();
        assert_eq!(
            calls
                .join_group(&id, participant("a:carol", 4))
                .unwrap_err(),
            JoinError::Full
        );
        calls.with_group(&id, |g| g.banned.insert("a:carol".to_owned()));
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
        assert!(calls.start_group("#room", "#Room", false, "bob").is_ok());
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
            group_media: GroupMedia::Sfu,
            sfu: Some(sfu.clone()),
            ..CallsConfig::default()
        });
        assert_eq!(calls.group_mode(), None);
        assert!(!calls.cap_value().contains("group"));
        // PATH is always set; its value doubles as a test secret.
        calls.set_config(CallsConfig {
            enabled: true,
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
            json!(["camera"]),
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
}
