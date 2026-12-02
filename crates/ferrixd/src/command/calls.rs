//! Call signalling policy (`ferrix.chat/calls`), `CALL ICE`, and the E2EE
//! key directory command `KEYS` (`ferrix.chat/e2ee`).
//!
//! A child module of [`crate::command`]; see [`crate::calls`] and
//! [`crate::e2ee`] for the state behind them.

use super::*;
use crate::e2ee::{DeviceRecord, PublishError};

/// The client tag carrying the call frame kind.
const CALL_TAG: &str = "+ferrix.chat/call";
/// The client tag carrying the call id.
const CALL_ID_TAG: &str = "+ferrix.chat/call-id";

impl Session {
    /// Police a call-signalling `TAGMSG`. Returns whether it may be relayed.
    /// Frames without the call tag, and every frame while `[calls]` is off,
    /// pass untouched.
    pub(super) fn call_policy(&mut self, msg: &Message<'_>, target: &str) -> bool {
        let Some(kind) = msg.tag(CALL_TAG) else {
            return true;
        };
        if !self.server.cap_available(Cap::Calls) {
            return true;
        }
        let kind = kind.map(|v| v.to_string()).unwrap_or_default();
        let call_id = msg
            .tag(CALL_ID_TAG)
            .flatten()
            .map(|v| v.to_string())
            .unwrap_or_default();
        if !crate::calls::KINDS.contains(&kind.as_str()) || !crate::calls::valid_call_id(&call_id) {
            self.fail(
                "TAGMSG",
                "INVALID_CALL",
                &[target],
                "Malformed call signalling frame",
            );
            return false;
        }
        if self.server.is_channel(target) {
            self.fail(
                "TAGMSG",
                "CALL_NOT_ALLOWED",
                &[target],
                "Calls are 1:1 only",
            );
            return false;
        }
        let config = self.server.calls.config();
        if config.require_account && self.account().is_none() {
            self.fail(
                "TAGMSG",
                "ACCOUNT_REQUIRED",
                &[target],
                "You must be logged in to place calls",
            );
            return false;
        }
        let me = self.server.fold(&self.entry.nick());
        // A call id belongs to the two users it was offered between; nobody
        // else may signal on it (or end the server's tracking of it).
        if !self.server.calls.is_party(&call_id, &me) {
            self.fail(
                "TAGMSG",
                "CALL_NOT_ALLOWED",
                &[target],
                "That call belongs to other users",
            );
            return false;
        }
        match kind.as_str() {
            "offer" => {
                if !self.server.calls.allow_offer(self.entry.id) {
                    self.fail(
                        "TAGMSG",
                        "RATE_LIMITED",
                        &[target],
                        "Too many call offers, try again later",
                    );
                    return false;
                }
                let callee = self.server.fold(target);
                match self.server.calls.offered(&call_id, me, callee) {
                    Some(true) => spawn_call_watchdog(self.server.clone(), call_id),
                    Some(false) => {} // renegotiation: the watchdog already runs
                    None => {
                        self.fail(
                            "TAGMSG",
                            "CALL_NOT_ALLOWED",
                            &[target],
                            "That call belongs to other users",
                        );
                        return false;
                    }
                }
            }
            "answer" => {
                self.server.calls.answered(&call_id, &me);
            }
            "reject" | "hangup" => {
                self.server.calls.ended_by(&call_id, &me);
            }
            _ => {}
        }
        true
    }

    /// `CALL ICE` — the STUN/TURN configuration for this client, as JSON:
    /// `:server CALL ICE :{"iceServers":[…],"ttl":…}`.
    pub(super) fn cmd_call(&mut self, params: &[&str]) {
        if !self.server.cap_available(Cap::Calls) {
            self.numeric(ERR_UNKNOWNCOMMAND, &["CALL"], Some("Unknown command"));
            return;
        }
        match params.first().map(|s| s.to_ascii_uppercase()).as_deref() {
            Some("ICE") => {
                let account = self.account();
                if self.server.calls.config().require_account && account.is_none() {
                    self.fail(
                        "CALL",
                        "ACCOUNT_REQUIRED",
                        &["ICE"],
                        "You must be logged in to place calls",
                    );
                    return;
                }
                let ice = self.server.calls.ice_servers(account.as_deref());
                self.send(
                    Line::server(self.server_name())
                        .command("CALL")
                        .param("ICE")
                        .trailing(&ice.to_string()),
                );
            }
            Some(other) => self.fail(
                "CALL",
                "INVALID_PARAMS",
                &[other],
                "Unknown CALL subcommand",
            ),
            None => self.need_more_params("CALL"),
        }
    }

    /// `KEYS <subcommand> …` — the E2EE key directory:
    ///
    /// - `KEYS PUBLISH <device> :<json>` — publish/replace this account's
    ///   device bundle (`identity_key`, `signed_prekey`, `signature`, optional
    ///   `prekeys`); answered with `KEYS PUBLISHED <device> <prekeys>`;
    /// - `KEYS PREKEYS <device> <key> [<key>…]` — top up one-time prekeys;
    /// - `KEYS DEVICES <account>` — `KEYS DEVICE <account> <device>
    ///   <identity_key> <prekeys-left>` per device, then `KEYS ENDDEVICES`;
    /// - `KEYS FETCH <account> <device>` — `KEYS BUNDLE <account> <device>
    ///   :<json>` with at most one one-time prekey, which is consumed;
    /// - `KEYS REMOVE <device>` — withdraw one of this account's devices.
    pub(super) fn cmd_keys(&mut self, params: &[&str]) {
        if !self.server.cap_available(Cap::E2ee) {
            self.numeric(ERR_UNKNOWNCOMMAND, &["KEYS"], Some("Unknown command"));
            return;
        }
        let Some(sub) = params.first().map(|s| s.to_ascii_uppercase()) else {
            self.need_more_params("KEYS");
            return;
        };
        let rest = &params[1..];
        // Account and device names are echoed back as middle parameters, so
        // they must be single tokens (no space, no leading ':').
        let echoed = rest
            .get(..if sub == "FETCH" { 2 } else { 1 })
            .unwrap_or(rest);
        if std::iter::once(&sub.as_str())
            .chain(echoed)
            .any(|p| p.is_empty() || p.starts_with(':') || p.contains(' '))
        {
            self.fail(
                "KEYS",
                "INVALID_PARAMS",
                &[],
                "Malformed subcommand, account or device name",
            );
            return;
        }
        match sub.as_str() {
            "PUBLISH" => self.keys_publish(rest),
            "PREKEYS" => self.keys_prekeys(rest),
            "DEVICES" => self.keys_devices(rest),
            "FETCH" => self.keys_fetch(rest),
            "REMOVE" => self.keys_remove(rest),
            other => self.fail(
                "KEYS",
                "INVALID_PARAMS",
                &[other],
                "Unknown KEYS subcommand",
            ),
        }
    }

    /// The caller's folded account, or a `FAIL KEYS ACCOUNT_REQUIRED`.
    fn keys_account(&self, sub: &str) -> Option<String> {
        match self.account() {
            Some(account) => Some(self.server.fold(&account)),
            None => {
                self.fail(
                    "KEYS",
                    "ACCOUNT_REQUIRED",
                    &[sub],
                    "You must be logged in to publish keys",
                );
                None
            }
        }
    }

    fn keys_reply(&self, verb: &str, params: &[&str], trailing: Option<&str>) {
        let mut line = Line::server(self.server_name()).command("KEYS").param(verb);
        for p in params {
            line = line.param(p);
        }
        if let Some(t) = trailing {
            line = line.trailing(t);
        }
        self.send(line);
    }

    fn keys_publish_error(&self, sub: &str, device: &str, err: PublishError) {
        let (code, text) = match err {
            PublishError::Invalid => ("INVALID_BUNDLE", "Malformed device id, bundle or key"),
            PublishError::TooManyDevices => {
                ("TOO_MANY_DEVICES", "Too many devices for this account")
            }
            PublishError::TooManyPrekeys => ("TOO_MANY_PREKEYS", "Too many one-time prekeys"),
        };
        self.fail("KEYS", code, &[sub, device], text);
    }

    fn keys_publish(&mut self, rest: &[&str]) {
        let (Some(&device), Some(&json)) = (rest.first(), rest.get(1)) else {
            self.need_more_params("KEYS");
            return;
        };
        let Some(account) = self.keys_account("PUBLISH") else {
            return;
        };
        let Ok(record) = serde_json::from_str::<DeviceRecord>(json) else {
            self.keys_publish_error("PUBLISH", device, PublishError::Invalid);
            return;
        };
        match self.server.keys.publish(&account, device, record) {
            Ok(stored) => {
                self.server
                    .sync_device(&account, device, Some(&stored), stored.updated_ms);
                self.keys_reply(
                    "PUBLISHED",
                    &[device, &stored.prekeys.len().to_string()],
                    None,
                );
            }
            Err(err) => self.keys_publish_error("PUBLISH", device, err),
        }
    }

    fn keys_prekeys(&mut self, rest: &[&str]) {
        let Some((&device, keys)) = rest.split_first() else {
            self.need_more_params("KEYS");
            return;
        };
        let Some(account) = self.keys_account("PREKEYS") else {
            return;
        };
        // Accept the keys space-separated in one trailing parameter as well.
        let keys: Vec<&str> = keys.iter().flat_map(|k| k.split_whitespace()).collect();
        match self.server.keys.add_prekeys(&account, device, &keys) {
            Ok(stored) => {
                self.server
                    .sync_device(&account, device, Some(&stored), stored.updated_ms);
                self.keys_reply(
                    "PUBLISHED",
                    &[device, &stored.prekeys.len().to_string()],
                    None,
                );
            }
            Err(err) => self.keys_publish_error("PREKEYS", device, err),
        }
    }

    fn keys_devices(&mut self, rest: &[&str]) {
        let Some(&account) = rest.first() else {
            self.need_more_params("KEYS");
            return;
        };
        let folded = self.server.fold(account);
        for (device, identity, left) in self.server.keys.devices(&folded) {
            self.keys_reply(
                "DEVICE",
                &[account, &device, &identity, &left.to_string()],
                None,
            );
        }
        self.keys_reply("ENDDEVICES", &[account], None);
    }

    fn keys_fetch(&mut self, rest: &[&str]) {
        let (Some(&account), Some(&device)) = (rest.first(), rest.get(1)) else {
            self.need_more_params("KEYS");
            return;
        };
        if !self.server.keys.allow_fetch(self.entry.id) {
            self.fail(
                "KEYS",
                "RATE_LIMITED",
                &["FETCH"],
                "Too many key fetches, try again later",
            );
            return;
        }
        let folded = self.server.fold(account);
        let Some((handed, updated)) = self.server.keys.fetch(&folded, device) else {
            self.fail(
                "KEYS",
                "NO_SUCH_DEVICE",
                &["FETCH", account, device],
                "No such device",
            );
            return;
        };
        self.server
            .sync_device(&folded, device, Some(&updated), updated.updated_ms);
        let json = serde_json::to_string(&handed).unwrap_or_default();
        self.keys_reply("BUNDLE", &[account, device], Some(&json));
    }

    fn keys_remove(&mut self, rest: &[&str]) {
        let Some(&device) = rest.first() else {
            self.need_more_params("KEYS");
            return;
        };
        let Some(account) = self.keys_account("REMOVE") else {
            return;
        };
        match self.server.keys.remove(&account, device) {
            Some(clock) => {
                self.server.sync_device(&account, device, None, clock);
                self.keys_reply("REMOVED", &[device], None);
            }
            None => self.fail(
                "KEYS",
                "NO_SUCH_DEVICE",
                &["REMOVE", device],
                "No such device",
            ),
        }
    }
}

/// End a call that is still tracked after `max_duration_secs` with a server
/// `hangup` to both (local) parties. A call whose hangup the server never
/// saw (the other side is remote) gets a harmless extra hangup for an id the
/// clients have already forgotten; either way the entry is freed.
fn spawn_call_watchdog(server: Arc<state::Server>, call_id: String) {
    let after = server.calls.max_duration();
    tokio::spawn(async move {
        tokio::time::sleep(after).await;
        let Some(call) = server.calls.ended(&call_id) else {
            return;
        };
        let tags =
            format!("{CALL_TAG}=hangup;{CALL_ID_TAG}={call_id};+ferrix.chat/call-reason=timeout");
        for party in [&call.caller, &call.callee] {
            if let Some(dest) = server.find_client(party)
                && dest.caps().has(Cap::MessageTags)
            {
                let event = Event::new(format!(":{} TAGMSG {}", server.info.name, dest.nick()))
                    .with_client_tags(tags.clone())
                    .with_time(state::format_server_time(state::now_millis()));
                deliver::to_client(&dest, &event);
            }
        }
    });
}
