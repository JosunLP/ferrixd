//! 1:1 voice/video call signalling (`ferrix.chat/calls`, `[calls]`).
//!
//! Media flows peer-to-peer (WebRTC, with STUN/TURN); the server only carries
//! the signalling, as `TAGMSG` with client tags, and polices it:
//!
//! - `+ferrix.chat/call=offer|ringing|answer|candidate|reject|hangup` plus a
//!   `+ferrix.chat/call-id` on every frame (SDP and ICE candidates travel in
//!   further client tags the server does not interpret);
//! - only between two users (never to a channel), from a logged-in sender
//!   when `require_account` is on, with a per-user offer rate limit;
//! - a call that is still up after `max_duration_secs` is ended by the server
//!   with a `hangup` to both sides.
//!
//! `CALL ICE` hands a client the configured STUN/TURN servers, minting
//! short-lived TURN credentials with the coturn REST shared secret
//! (`username = <expiry>:<account>`, `credential = base64(HMAC-SHA1)`).

use std::collections::VecDeque;
use std::time::Duration;

use base64::Engine;
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::RwLock;
use serde_json::{Value, json};
use sha1::Sha1;

use crate::config::CallsConfig;

/// A call the server is tracking (offered or established).
#[derive(Debug, Clone)]
pub struct Call {
    /// Folded nick of the caller.
    pub caller: String,
    /// Folded nick of the callee.
    pub callee: String,
    /// Whether it was answered.
    pub established: bool,
}

/// Call policy, rate windows and tracked calls.
#[derive(Debug, Default)]
pub struct Calls {
    config: RwLock<CallsConfig>,
    offers: DashMap<u64, VecDeque<u64>>,
    active: DashMap<String, Call>,
}

/// The signalling frame kinds the server understands.
pub const KINDS: &[&str] = &[
    "offer",
    "ringing",
    "answer",
    "candidate",
    "reject",
    "hangup",
];

/// A valid call id: 1–64 characters of `[A-Za-z0-9_-]`.
#[must_use]
pub fn valid_call_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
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

    /// Count an offer by client `id`; `false` past `offers_per_minute`.
    pub fn allow_offer(&self, id: u64) -> bool {
        let limit = self.config.read().offers_per_minute as usize;
        let now = crate::state::now_millis();
        let mut window = self.offers.entry(id).or_default();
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

    /// Track an offer from `caller` (folded) to `callee` (folded).
    /// `Some(true)` for a new call, `Some(false)` for a renegotiation of a
    /// call between the same two users, `None` when the id belongs to a call
    /// between other users.
    pub fn offered(&self, call_id: &str, caller: String, callee: String) -> Option<bool> {
        match self.active.entry(call_id.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(entry) => {
                let call = entry.get();
                let same_pair = (call.caller == caller && call.callee == callee)
                    || (call.caller == callee && call.callee == caller);
                same_pair.then_some(false)
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                entry.insert(Call {
                    caller,
                    callee,
                    established: false,
                });
                Some(true)
            }
        }
    }

    /// Whether `who` (folded) is a party to the tracked call `call_id`;
    /// `true` for an untracked id (nothing to protect).
    #[must_use]
    pub fn is_party(&self, call_id: &str, who: &str) -> bool {
        self.active
            .get(call_id)
            .is_none_or(|c| c.caller == who || c.callee == who)
    }

    /// Mark a call answered by `who` (folded, must be a party); returns
    /// whether it was known and now established.
    pub fn answered(&self, call_id: &str, who: &str) -> bool {
        self.active.get_mut(call_id).is_some_and(|mut c| {
            if c.caller != who && c.callee != who {
                return false;
            }
            let first = !c.established;
            c.established = true;
            first
        })
    }

    /// Forget a call (hangup, reject) ended by `who` (folded, must be a
    /// party), returning it.
    pub fn ended_by(&self, call_id: &str, who: &str) -> Option<Call> {
        self.active
            .remove_if(call_id, |_, c| c.caller == who || c.callee == who)
            .map(|(_, c)| c)
    }

    /// Forget a call (watchdog), returning it.
    pub fn ended(&self, call_id: &str) -> Option<Call> {
        self.active.remove(call_id).map(|(_, c)| c)
    }

    /// Drop a disconnected client's rate window.
    pub fn forget_client(&self, id: u64) {
        self.offers.remove(&id);
    }

    /// Calls currently tracked.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// The longest a call may last.
    #[must_use]
    pub fn max_duration(&self) -> Duration {
        Duration::from_secs(self.config.read().max_duration_secs)
    }

    /// The ICE configuration for a client logged in as `account` (TURN
    /// credentials need one), as a WebRTC `RTCConfiguration`-shaped object.
    #[must_use]
    pub fn ice_servers(&self, account: Option<&str>) -> Value {
        let config = self.config.read().clone();
        let mut servers = Vec::new();
        if !config.stun_urls.is_empty() {
            servers.push(json!({ "urls": config.stun_urls }));
        }
        let secret = config
            .turn_secret_env
            .as_deref()
            .and_then(|var| std::env::var(var).ok())
            .filter(|s| !s.is_empty());
        if let (false, Some(secret), Some(account)) = (config.turn_urls.is_empty(), secret, account)
        {
            let expiry = crate::state::now_unix().saturating_add(config.turn_ttl_secs);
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
        json!({ "iceServers": servers, "ttl": config.turn_ttl_secs })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn offers_are_rate_limited_and_calls_tracked() {
        let calls = Calls::default();
        calls.set_config(CallsConfig {
            offers_per_minute: 2,
            ..CallsConfig::default()
        });
        assert!(calls.allow_offer(1));
        assert!(calls.allow_offer(1));
        assert!(!calls.allow_offer(1));
        assert!(calls.allow_offer(2));
        assert_eq!(
            calls.offered("c1", "alice".into(), "bob".into()),
            Some(true)
        );
        assert_eq!(
            calls.offered("c1", "bob".into(), "alice".into()),
            Some(false),
            "renegotiation between the same pair"
        );
        assert_eq!(calls.offered("c1", "mallory".into(), "bob".into()), None);
        assert!(!calls.answered("c1", "mallory"), "only a party answers");
        assert!(calls.answered("c1", "bob"));
        assert!(!calls.answered("c1", "bob"));
        assert!(!calls.is_party("c1", "mallory"));
        assert!(
            calls.ended_by("c1", "mallory").is_none(),
            "only a party ends"
        );
        assert!(calls.ended_by("c1", "alice").is_some());
        assert_eq!(calls.active_count(), 0);
        assert!(valid_call_id("a-B_9"));
        assert!(!valid_call_id("has space") && !valid_call_id(""));
    }

    #[test]
    fn turn_credentials_follow_the_coturn_rest_scheme() {
        let calls = Calls::default();
        calls.set_config(CallsConfig {
            stun_urls: vec!["stun:stun.example.org:3478".into()],
            turn_urls: vec!["turn:turn.example.org:3478".into()],
            // PATH is always set; its value doubles as a test secret.
            turn_secret_env: Some("PATH".into()),
            ..CallsConfig::default()
        });
        let ice = calls.ice_servers(Some("alice"));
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
    }
}
