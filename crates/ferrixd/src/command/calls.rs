//! Call signalling (`ferrix.chat/calls`): the `TAGMSG` policy for 1:1
//! calls and mesh channel calls, the `CALL` command, and the E2EE key
//! directory command `KEYS` (`ferrix.chat/e2ee`).
//!
//! A child module of [`crate::command`]; see [`crate::calls`] and
//! [`crate::e2ee`] for the state behind them.

use super::*;
use crate::calls::{
    Binding, CALL_ID_TAG, CALL_TAG, Call, GroupMode, JoinError, Participant, Privacy, Role,
};
use crate::config::ChannelLevel;
use crate::e2ee::{DeviceRecord, PublishError};

/// What the `TAGMSG` handler should do after the call policy ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallVerdict {
    /// Not a call frame (or calls are off): relay as an ordinary `TAGMSG`.
    Relay,
    /// A call frame the policy delivered itself, or refused.
    Done,
}

impl Session {
    /// This user's call identity (see [`crate::calls::party_key`]).
    fn call_key(&self) -> String {
        crate::calls::party_key(&self.server, self.account().as_deref(), &self.entry.nick())
    }

    /// This user's identity in channel call `call`: the seat it already
    /// holds keeps the key it joined with, so a guest (whose key follows
    /// the nick) is still found after a nick change.
    fn group_key(&self, call: &crate::calls::GroupCall) -> String {
        call.participant_by_user(self.entry.id)
            .map_or_else(|| self.call_key(), |p| p.key.clone())
    }

    /// This connection's binding.
    fn call_binding(&self) -> Binding {
        Binding {
            user: self.entry.id,
            conn: self.conn.id,
        }
    }

    fn call_fail(&self, code: &str, context: &[&str], text: &str) {
        self.fail("TAGMSG", code, context, text);
    }

    /// Whether `dest` accepts calls (and call invitations) from this user:
    /// its `CALL PRIVACY`, and its `SILENCE` list. Refusals look exactly like
    /// an unreachable user, so nobody learns they were blocked.
    fn call_permitted(&self, dest: &Arc<state::ClientEntry>) -> bool {
        let (nick, user, host) = self.identity();
        if dest.silences(&format!("{nick}!{user}@{host}")) {
            return false;
        }
        match self.server.calls.privacy(dest.id) {
            Privacy::All => true,
            Privacy::Accounts => self.account().is_some(),
            Privacy::Nobody => false,
            Privacy::Channels => {
                let mine = self.entry.data.lock().channels.clone();
                let theirs = dest.data.lock().channels.clone();
                mine.iter().any(|c| theirs.contains(c))
            }
        }
    }

    /// Deliver this call frame to `dest`'s calls-capable connections (only
    /// `only`, when bound). Returns how many got it.
    fn relay_call_frame(
        &self,
        msg: &Message<'_>,
        dest: &Arc<state::ClientEntry>,
        only: Option<u64>,
    ) -> usize {
        let Some(tagstr) = client_tag_string(msg) else {
            return 0;
        };
        let (nick, user, host) = self.identity();
        let event = Event::new(format!(":{nick}!{user}@{host} TAGMSG {}", dest.nick()))
            .with_client_tags(tagstr)
            .with_time(state::format_server_time(state::now_millis()))
            .with_account(self.account())
            .with_oper(self.entry.data.lock().oper);
        let conns = crate::calls::call_connections(dest, true, only);
        for conn in &conns {
            conn.send_direct(event.render_for(conn.own_caps()));
        }
        conns.len()
    }

    /// Police (and for local users deliver) a call-signalling `TAGMSG`.
    /// Frames without the call tag, and every frame while `[calls]` is off,
    /// are relayed as ordinary `TAGMSG`s.
    pub(super) fn call_policy(&mut self, msg: &Message<'_>, target: &str) -> CallVerdict {
        let Some(kind) = msg.tag(CALL_TAG) else {
            return CallVerdict::Relay;
        };
        if !self.server.cap_available(Cap::Calls) {
            return CallVerdict::Relay;
        }
        let kind = kind.map(|v| v.to_string()).unwrap_or_default();
        let call_id = msg
            .tag(CALL_ID_TAG)
            .flatten()
            .map(|v| v.to_string())
            .unwrap_or_default();
        if !crate::calls::KINDS.contains(&kind.as_str()) || !crate::calls::valid_call_id(&call_id) {
            self.call_fail("INVALID_CALL", &[target], "Malformed call signalling frame");
            return CallVerdict::Done;
        }
        if self.server.is_channel(target) {
            self.call_fail(
                "CALL_NOT_ALLOWED",
                &[target],
                "Call frames go to a user; use CALL for channel calls",
            );
            return CallVerdict::Done;
        }
        let config = self.server.calls.config();
        if config.require_account && self.account().is_none() {
            self.call_fail(
                "ACCOUNT_REQUIRED",
                &[target, &call_id],
                "You must be logged in to place calls",
            );
            return CallVerdict::Done;
        }
        crate::calls::ensure_sweeper(&self.server);
        if let Some(group) = self.server.calls.group(&call_id) {
            self.mesh_frame(msg, &kind, target, &group);
            return CallVerdict::Done;
        }
        let key = self.call_key();
        let me = self.call_binding();
        let folded_target = self.server.fold(target);
        let dest = self.server.find_client(&folded_target);
        let tracked = self.server.calls.call(&call_id);

        let Some(call) = tracked else {
            if self.server.calls.is_ended(&call_id) {
                if !matches!(kind.as_str(), "hangup" | "reject") {
                    self.call_fail("CALL_ENDED", &[target, &call_id], "That call has ended");
                }
                return CallVerdict::Done;
            }
            if kind != "offer" {
                // Not tracked here: a call with a user on a linked server.
                return if dest.is_some() {
                    self.call_fail("NO_SUCH_CALL", &[target, &call_id], "No such call");
                    CallVerdict::Done
                } else {
                    CallVerdict::Relay
                };
            }
            return self.call_offer(msg, target, &call_id, &key, me, dest.as_ref());
        };

        let Some(role) = self.server.calls.role(&call_id, &key, self.entry.id) else {
            self.call_fail(
                "CALL_NOT_ALLOWED",
                &[target, &call_id],
                "That call belongs to other users",
            );
            return CallVerdict::Done;
        };
        // The frame must be addressed to the other party.
        let peer_matches = match role {
            Role::Caller => {
                folded_target == call.callee
                    || dest
                        .as_ref()
                        .is_some_and(|d| Some(d.id) == call.callee_user)
            }
            Role::Callee => match &call.caller_remote {
                Some(_) => folded_target == call.caller,
                None => dest.as_ref().is_some_and(|d| d.id == call.caller_at.user),
            },
        };
        if !peer_matches {
            self.call_fail(
                "CALL_NOT_ALLOWED",
                &[target, &call_id],
                "That call is with someone else",
            );
            return CallVerdict::Done;
        }
        // A call lives on one device per side. Another device of the same
        // user may take over only once the bound one is gone (a reconnect).
        let bound = match role {
            Role::Caller => Some(call.caller_at),
            Role::Callee => call.callee_at,
        };
        if let Some(bound) = bound
            && bound.conn != me.conn
        {
            if crate::calls::binding_alive(&self.server, bound) {
                self.call_fail(
                    "CALL_NOT_ALLOWED",
                    &[target, &call_id],
                    "This call is taking place on another device",
                );
                return CallVerdict::Done;
            }
            self.server.calls.rebind(&call_id, role, me);
        }
        let call = self.server.calls.call(&call_id).unwrap_or(call);

        match (kind.as_str(), role) {
            ("offer" | "media" | "candidate" | "part" | "key", _) | ("ringing", Role::Callee) => {
                if kind == "offer" && !call.established {
                    self.call_fail(
                        "CALL_NOT_ALLOWED",
                        &[target, &call_id],
                        "The call has not been answered yet",
                    );
                    return CallVerdict::Done;
                }
                self.deliver_to_peer(msg, &call, role, dest.as_ref());
                CallVerdict::Done
            }
            ("answer", Role::Callee) => {
                match self.server.calls.answer(&call_id, me) {
                    Ok(first) => {
                        self.deliver_to_peer(msg, &call, role, dest.as_ref());
                        if first {
                            // Stop the other devices ringing.
                            crate::calls::server_frame(
                                &self.server,
                                &self.entry,
                                None,
                                Some(self.conn.id),
                                "hangup",
                                &call_id,
                                Some("answered-elsewhere"),
                            );
                            tracing::debug!(event = "calls.answered", call = %call_id, "call answered");
                        }
                    }
                    Err(_) => self.call_fail(
                        "CALL_NOT_ALLOWED",
                        &[target, &call_id],
                        "The call was already answered on another device",
                    ),
                }
                CallVerdict::Done
            }
            ("answer", Role::Caller) => {
                // The answer to a renegotiation the callee started.
                if call.established {
                    self.deliver_to_peer(msg, &call, role, dest.as_ref());
                } else {
                    self.call_fail(
                        "CALL_NOT_ALLOWED",
                        &[target, &call_id],
                        "You cannot answer your own call",
                    );
                }
                CallVerdict::Done
            }
            ("reject", Role::Callee) if !call.established => {
                // Another device may answer meanwhile: end the call only if
                // it is still ringing, in one step with that check.
                if self
                    .server
                    .calls
                    .end_if(&call_id, |c| !c.established)
                    .is_none()
                {
                    self.call_fail(
                        "CALL_NOT_ALLOWED",
                        &[target, &call_id],
                        "The call was already answered on another device",
                    );
                    return CallVerdict::Done;
                }
                self.deliver_to_peer(msg, &call, role, dest.as_ref());
                crate::calls::server_frame(
                    &self.server,
                    &self.entry,
                    None,
                    Some(self.conn.id),
                    "hangup",
                    &call_id,
                    Some("rejected-elsewhere"),
                );
                CallVerdict::Done
            }
            ("reject" | "hangup", _) => {
                self.deliver_to_peer(msg, &call, role, dest.as_ref());
                self.server.calls.end(&call_id);
                if role == Role::Callee {
                    crate::calls::server_frame(
                        &self.server,
                        &self.entry,
                        None,
                        Some(self.conn.id),
                        "hangup",
                        &call_id,
                        Some("ended"),
                    );
                }
                CallVerdict::Done
            }
            _ => {
                self.call_fail(
                    "CALL_NOT_ALLOWED",
                    &[target, &call_id],
                    "Unexpected call frame",
                );
                CallVerdict::Done
            }
        }
    }

    /// Send a frame of a tracked 1:1 call to the other party: its bound
    /// device, or every ringing device of an unanswered callee. A callee on a
    /// linked server is reached by the ordinary relay (the caller's
    /// `hangup` is handled by the caller of this function).
    fn deliver_to_peer(
        &self,
        msg: &Message<'_>,
        call: &Call,
        role: Role,
        dest: Option<&Arc<state::ClientEntry>>,
    ) {
        match role {
            Role::Callee => {
                if let Some(uid) = &call.caller_remote {
                    // The caller is on a linked server.
                    if let (Some(tagstr), Some(remote)) =
                        (client_tag_string(msg), self.server.remote_user_by_uid(uid))
                    {
                        let (nick, user, host) = self.identity();
                        self.server.send_tagmsg_towards(
                            &remote.server_sid,
                            &format!("{nick}!{user}@{host}"),
                            &remote.nick,
                            &tagstr,
                        );
                    }
                } else if let Some(caller) = self.server.client_by_id(call.caller_at.user) {
                    self.relay_call_frame(msg, &caller, Some(call.caller_at.conn));
                }
            }
            Role::Caller => match (call.callee_at, dest) {
                (Some(at), _) => {
                    if let Some(callee) = self.server.client_by_id(at.user) {
                        self.relay_call_frame(msg, &callee, Some(at.conn));
                    }
                }
                (None, Some(dest)) => {
                    self.relay_call_frame(msg, dest, None);
                }
                (None, None) => {
                    // Remote callee: route like any TAGMSG.
                    if let (Some(tagstr), Some(remote)) = (
                        client_tag_string(msg),
                        self.server.find_remote_user(&call.callee),
                    ) {
                        let (nick, user, host) = self.identity();
                        self.server.send_tagmsg_towards(
                            &remote.server_sid,
                            &format!("{nick}!{user}@{host}"),
                            &remote.nick,
                            &tagstr,
                        );
                    }
                }
            },
        }
    }

    /// A new 1:1 call.
    fn call_offer(
        &mut self,
        msg: &Message<'_>,
        target: &str,
        call_id: &str,
        key: &str,
        me: Binding,
        dest: Option<&Arc<state::ClientEntry>>,
    ) -> CallVerdict {
        if !self.server.calls.allow_offer(self.entry.id) {
            self.call_fail(
                "RATE_LIMITED",
                &[target, call_id],
                "Too many call offers, try again later",
            );
            return CallVerdict::Done;
        }
        if !self.server.calls.has_capacity() {
            self.call_fail(
                "CALL_LIMIT",
                &[target, call_id],
                "Too many calls on this server, try again later",
            );
            return CallVerdict::Done;
        }
        let folded_target = self.server.fold(target);
        // A user behind a TS6 bridge cannot be rung: the bridge drops call
        // frames, so the call would only wait for its ring timeout.
        let remote = dest.is_none()
            && self
                .server
                .find_remote_user(&folded_target)
                .is_some_and(|u| self.server.route_is_native(&u.server_sid));
        let reachable = match dest {
            Some(dest) => {
                dest.id != self.entry.id
                    && self.call_permitted(dest)
                    && !crate::calls::call_connections(dest, true, None).is_empty()
            }
            None => remote,
        };
        if !reachable {
            self.call_fail(
                "CALL_UNAVAILABLE",
                &[target, call_id],
                "That user cannot be called right now",
            );
            return CallVerdict::Done;
        }
        let callee_key = dest.map(|d| {
            let account = d.data.lock().account.clone();
            crate::calls::party_key(&self.server, account.as_deref(), &d.nick())
        });
        let call = Call {
            caller: self.server.fold(&self.entry.nick()),
            callee: folded_target,
            caller_key: key.to_owned(),
            callee_key,
            caller_at: me,
            caller_remote: None,
            callee_user: dest.map(|d| d.id),
            callee_at: None,
            established: false,
            started_ms: state::now_millis(),
            lost_since: None,
        };
        if !self.server.calls.offer(call_id, call) {
            self.call_fail(
                "CALL_NOT_ALLOWED",
                &[target, call_id],
                "That call id is taken",
            );
            return CallVerdict::Done;
        }
        tracing::debug!(event = "calls.offered", call = %call_id, "call offered");
        match dest {
            Some(dest) => {
                self.relay_call_frame(msg, dest, None);
                CallVerdict::Done
            }
            None => CallVerdict::Relay,
        }
    }

    /// A frame between two participants of a channel call: mesh signalling,
    /// or (in any mode) an encrypted media key.
    fn mesh_frame(
        &self,
        msg: &Message<'_>,
        kind: &str,
        target: &str,
        group: &crate::calls::GroupCall,
    ) {
        let me = self.call_binding();
        let sender_ok = (group.mode == GroupMode::Mesh || kind == "key")
            && group
                .participant_by_user(self.entry.id)
                .is_some_and(|p| p.at.conn == me.conn);
        let folded = self.server.fold(target);
        let local = self
            .server
            .find_client(&folded)
            .and_then(|dest| group.participant_by_user(dest.id).map(|p| (dest, p.at)));
        if let (true, Some((dest, at))) = (sender_ok, &local) {
            self.relay_call_frame(msg, dest, Some(at.conn));
            return;
        }
        let remote = self
            .server
            .find_remote_user(&folded)
            .filter(|u| group.participant_by_uid(&u.uid).is_some_and(|p| p.remote));
        if let (true, Some(remote), Some(tagstr)) = (sender_ok, remote, client_tag_string(msg)) {
            let (nick, user, host) = self.identity();
            self.server.send_tagmsg_towards(
                &remote.server_sid,
                &format!("{nick}!{user}@{host}"),
                &remote.nick,
                &tagstr,
            );
            return;
        }
        self.call_fail(
            "CALL_NOT_ALLOWED",
            &[target, &group.id],
            "Both sides must take part in that call",
        );
    }

    // ------------------------------------------------------------- CALL --

    fn call_reply(&self, params: &[&str], trailing: Option<&str>) {
        let mut line = Line::server(self.server_name()).command("CALL");
        for p in params {
            line = line.param(p);
        }
        if let Some(t) = trailing {
            line = line.trailing(t);
        }
        self.send(line);
    }

    fn call_error(&self, code: &str, context: &[&str], text: &str) {
        self.fail("CALL", code, context, text);
    }

    /// `CALL <subcommand> …` — see `docs/guide/calls.md`.
    pub(super) fn cmd_call(&mut self, params: &[&str]) {
        if !self.server.cap_available(Cap::Calls) {
            self.numeric(ERR_UNKNOWNCOMMAND, &["CALL"], Some("Unknown command"));
            return;
        }
        let Some(sub) = params.first().map(|s| s.to_ascii_uppercase()) else {
            self.need_more_params("CALL");
            return;
        };
        let rest = &params[1..];
        if rest
            .iter()
            .take(2)
            .any(|p| p.is_empty() || p.starts_with(':') || p.contains(' '))
        {
            self.call_error("INVALID_PARAMS", &[&sub], "Malformed parameter");
            return;
        }
        let needs_account = !matches!(sub.as_str(), "INFO" | "PRIVACY");
        if needs_account && self.server.calls.config().require_account && self.account().is_none() {
            self.call_error(
                "ACCOUNT_REQUIRED",
                &[&sub],
                "You must be logged in to place calls",
            );
            return;
        }
        match sub.as_str() {
            "ICE" => {
                let ice = self.server.calls.ice_servers(self.account().as_deref());
                if ice["iceTransportPolicy"] == "relay"
                    && ice["iceServers"].as_array().is_none_or(Vec::is_empty)
                {
                    // Relay-only without a relay: the TURN secret variable is
                    // unset or empty. Say so rather than hand out a policy no
                    // client can satisfy.
                    tracing::error!(
                        event = "calls.relay_unavailable",
                        "[calls] relay_only is on but no TURN credential could be minted (is turn_secret_env set?)"
                    );
                    self.call_error(
                        "RELAY_UNAVAILABLE",
                        &["ICE"],
                        "No TURN relay is available for relay-only calls",
                    );
                    return;
                }
                self.call_reply(&["ICE"], Some(&ice.to_string()));
            }
            "INFO" => self.call_info(),
            "PRIVACY" => self.call_privacy(rest),
            "START" => self.call_start(rest),
            "JOIN" => self.call_join(rest),
            "LEAVE" => self.call_leave(rest),
            "STATE" => self.call_state(rest),
            "LIST" => self.call_list(rest),
            "WHO" => self.call_who(rest),
            "INVITE" => self.call_invite(rest),
            "KICK" | "BAN" => self.call_kick(rest, sub == "BAN"),
            "UNBAN" => self.call_unban(rest),
            "MUTE" | "UNMUTE" => self.call_mute(rest, sub == "MUTE"),
            "END" => self.call_end(rest),
            other => self.call_error("INVALID_PARAMS", &[other], "Unknown CALL subcommand"),
        }
    }

    /// `CALL INFO` — `CALL INFO :{json}` with the protocol version and what
    /// this server supports.
    fn call_info(&self) {
        let config = self.server.calls.config();
        let mode = self.server.calls.group_mode();
        let info = serde_json::json!({
            "version": crate::calls::PROTOCOL_VERSION,
            "group": config.group_calls && mode.is_some(),
            "groupMode": mode.map(GroupMode::as_str),
            "maxParticipants": config.max_participants,
            "meshMaxParticipants": config.mesh_max_participants,
            "ringTimeout": config.ring_timeout_secs,
            "reconnectGrace": config.reconnect_grace_secs,
            "requireAccount": config.require_account,
            "relayOnly": config.relay_only,
            "maxBitrateKbps": config.max_bitrate_kbps,
            "startLevel": level_name(config.start_level),
            "moderateLevel": level_name(config.moderate_level),
            "privacy": self.server.calls.privacy(self.entry.id).as_str(),
            "screenShare": config.screen_share,
            "e2ee": config.e2ee.as_str(),
        });
        self.call_reply(&["INFO"], Some(&info.to_string()));
    }

    /// `CALL PRIVACY [all|accounts|channels|none]`.
    fn call_privacy(&self, rest: &[&str]) {
        if let Some(value) = rest.first() {
            let Some(privacy) = Privacy::parse(value) else {
                self.call_error(
                    "INVALID_PARAMS",
                    &["PRIVACY", value],
                    "Expected all, accounts, channels or none",
                );
                return;
            };
            self.server.calls.set_privacy(self.entry.id, privacy);
        }
        self.call_reply(
            &["PRIVACY", self.server.calls.privacy(self.entry.id).as_str()],
            None,
        );
    }

    /// The channel (folded), its entry and this user's level in it, or a
    /// `FAIL` that does not reveal whether a non-member's channel exists.
    fn call_channel(
        &self,
        sub: &str,
        name: &str,
    ) -> Option<(String, Arc<state::ChannelEntry>, ChannelLevel)> {
        let folded = self.server.fold(name);
        let found = self.server.find_channel(&folded).and_then(|channel| {
            let prefix = channel
                .data
                .lock()
                .member(self.entry.id)
                .map(|m| m.prefix)?;
            Some((channel, prefix))
        });
        let Some((channel, prefix)) = found else {
            self.call_error(
                "NOT_ON_CHANNEL",
                &[sub, name],
                "You are not on that channel",
            );
            return None;
        };
        let level = if self.entry.data.lock().oper {
            ChannelLevel::Op
        } else {
            crate::calls::level_of(prefix)
        };
        Some((folded, channel, level))
    }

    /// The channel call `id` names (a call id, or a channel's running call)
    /// when this user is on its channel; with this user's level there.
    fn call_target(
        &self,
        sub: &str,
        id: Option<&&str>,
    ) -> Option<(crate::calls::GroupCall, ChannelLevel)> {
        let Some(&id) = id else {
            self.need_more_params("CALL");
            return None;
        };
        let call = if self.server.is_channel(id) {
            self.server.calls.channel_call(&self.server.fold(id))
        } else {
            self.server.calls.group(id)
        };
        let Some(call) = call else {
            self.call_error("NO_SUCH_CALL", &[sub, id], "No such call");
            return None;
        };
        let (_, _, level) = self.call_channel(sub, &call.display)?;
        Some((call, level))
    }

    /// `CALL START <#channel> [audio|video]` — start the channel's call and
    /// join it.
    fn call_start(&mut self, rest: &[&str]) {
        let Some(&name) = rest.first() else {
            self.need_more_params("CALL");
            return;
        };
        // `CALL START #chan [audio|video] [e2ee] [key=…]`: the media word
        // is optional; anything else must be a known option.
        let (video, options) = match rest.get(1).map(|m| m.to_ascii_lowercase()).as_deref() {
            Some("audio") => (false, rest.get(2..).unwrap_or_default()),
            Some("video") => (true, rest.get(2..).unwrap_or_default()),
            _ => (false, rest.get(1..).unwrap_or_default()),
        };
        if let Some(bad) = options
            .iter()
            .find(|o| !o.eq_ignore_ascii_case("e2ee") && !o.starts_with("key="))
        {
            self.call_error(
                "INVALID_PARAMS",
                &["START", name],
                &format!("Unknown option {bad:?}: media must be audio or video"),
            );
            return;
        }
        let config = self.server.calls.config();
        // The participants encrypt their media end to end (the server
        // policy may force either way).
        let wants_e2ee = options.iter().any(|o| o.eq_ignore_ascii_case("e2ee"));
        let e2ee = match config.e2ee {
            crate::config::MediaE2ee::Off => false,
            crate::config::MediaE2ee::Optional => wants_e2ee,
            crate::config::MediaE2ee::Required => true,
        };
        let pubkey = match join_key(options) {
            Ok(key) => key,
            Err(()) => {
                self.call_error("INVALID_PARAMS", &["START", name], "Malformed key");
                return;
            }
        };
        if e2ee && pubkey.is_none() {
            self.call_error(
                "E2EE_REQUIRED",
                &["START", name],
                "End-to-end encrypted calls need key=",
            );
            return;
        }
        if !config.group_calls {
            self.call_error(
                "CALL_NOT_ALLOWED",
                &["START", name],
                "Channel calls are disabled",
            );
            return;
        }
        let Some((folded, channel, level)) = self.call_channel("START", name) else {
            return;
        };
        if channel_hides_members(&channel) {
            self.call_error(
                "CALL_NOT_ALLOWED",
                &["START", name],
                "Calls would reveal the members of this channel",
            );
            return;
        }
        // A banned member may not speak there, so may not start a call
        // (which notifies the whole channel) either.
        let silenced = {
            let hostmask = self.entry.hostmask();
            let account = self.account();
            let d = channel.data.lock();
            banned_from_speaking(&d, d.member(self.entry.id), &hostmask, account.as_deref())
        };
        if level < config.start_level || (silenced && level < ChannelLevel::Op) {
            self.call_error(
                "NOT_PERMITTED",
                &["START", name],
                "You may not start calls in this channel",
            );
            return;
        }
        if let Some(existing) = self.server.calls.channel_call(&folded) {
            self.call_error(
                "ALREADY_ACTIVE",
                &["START", name, &existing.id],
                "This channel already has a call; join it",
            );
            return;
        }
        if !self.server.calls.allow_offer(self.entry.id) {
            self.call_error(
                "RATE_LIMITED",
                &["START", name],
                "Too many calls started, try again later",
            );
            return;
        }
        if !self.server.calls.has_capacity() {
            self.call_error(
                "CALL_LIMIT",
                &["START", name],
                "Too many calls on this server, try again later",
            );
            return;
        }
        // A mesh call under `relay_only` needs TURN: without it, refuse
        // before a call exists (`CALL ICE` says the same).
        if self.server.calls.new_group_mode() == Some(GroupMode::Mesh) {
            let ice = self.server.calls.ice_servers(self.account().as_deref());
            if ice["iceTransportPolicy"] == "relay"
                && ice["iceServers"].as_array().is_none_or(Vec::is_empty)
            {
                self.call_error(
                    "RELAY_UNAVAILABLE",
                    &["START", name],
                    "No relay server is available for calls",
                );
                return;
            }
        }
        let display = channel.data.lock().name.clone();
        let call = match self.server.calls.start_group(
            &folded,
            &display,
            video,
            e2ee,
            &self.entry.nick(),
            &self.server.info.sid,
        ) {
            Ok(call) => call,
            Err(Some(id)) => {
                self.call_error(
                    "ALREADY_ACTIVE",
                    &["START", name, &id],
                    "This channel already has a call; join it",
                );
                return;
            }
            Err(None) => {
                self.call_error(
                    "SFU_UNAVAILABLE",
                    &["START", name],
                    "The media server is not available",
                );
                return;
            }
        };
        crate::calls::ensure_sweeper(&self.server);
        tracing::info!(event = "calls.group_started", call = %call.id, mode = call.mode.as_str(), "channel call started");
        let nick = self.entry.nick();
        let line = crate::calls::call_line(
            &self.server,
            &["STARTED", &display, &call.id, call.media(), &nick],
            None,
        );
        crate::calls::to_channel_members(&self.server, &folded, &line);
        crate::calls::publish_group(&self.server, &call);
        self.join_group_call(&call.id, video, pubkey);
    }

    /// `CALL JOIN <call-id|#channel> [audio|video]` — join (or resume after
    /// a reconnect, or move to this device).
    fn call_join(&mut self, rest: &[&str]) {
        let Some((call, _)) = self.call_target("JOIN", rest.first()) else {
            return;
        };
        // The media argument is optional: `CALL JOIN <id> key=…` is valid.
        let media = rest
            .get(1)
            .filter(|m| !m.contains('='))
            .map(|m| m.to_ascii_lowercase());
        let video = match media.as_deref() {
            None => call.video,
            Some("video") => true,
            _ => false,
        };
        let options = rest
            .get(if media.is_some() { 2 } else { 1 }..)
            .unwrap_or_default();
        let pubkey = match join_key(options) {
            Ok(key) => key,
            Err(()) => {
                self.call_error("INVALID_PARAMS", &["JOIN", &call.id], "Malformed key");
                return;
            }
        };
        self.join_group_call(&call.id, video, pubkey);
    }

    fn join_group_call(&mut self, id: &str, video: bool, pubkey: Option<String>) {
        let me = self.call_binding();
        let Some(call) = self.server.calls.group(id) else {
            self.call_error("NO_SUCH_CALL", &["JOIN", id], "No such call");
            return;
        };
        let key = self.group_key(&call);
        // In an end-to-end encrypted call everyone needs a key to agree on
        // media keys; a client that cannot encrypt stays out (and stays in
        // the call it is in).
        if call.e2ee && pubkey.is_none() {
            self.call_error(
                "E2EE_REQUIRED",
                &["JOIN", id],
                "This call is end-to-end encrypted; join with key=",
            );
            return;
        }
        // `e2ee = "required"` here: an unencrypted call mirrored from a
        // server with a laxer policy is not joinable from this one.
        if !call.e2ee && self.server.calls.config().e2ee == crate::config::MediaE2ee::Required {
            self.call_error(
                "E2EE_REQUIRED",
                &["JOIN", id],
                "This server only allows end-to-end encrypted calls",
            );
            return;
        }
        // Those who may not speak in the channel listen: a moderated
        // channel without voice, or a ban without voice or exception (as
        // for messages).
        let hostmask = self.entry.hostmask();
        let account = self.account();
        let may_speak = self.server.find_channel(&call.channel).is_some_and(|c| {
            let d = c.data.lock();
            let member = d.member(self.entry.id);
            (!d.modes.moderated || member.is_some_and(|m| m.prefix.op || m.prefix.voice))
                && !banned_from_speaking(&d, member, &hostmask, account.as_deref())
        });
        let nick = self.entry.nick();
        let participant = Participant {
            key: key.clone(),
            at: me,
            uid: self.server.local_uid(self.entry.id),
            remote: false,
            nick: nick.clone(),
            // Unique network-wide: the server's SID and the connection.
            sid: format!(
                "{nick}~{}{}",
                self.server.info.sid.to_ascii_lowercase(),
                self.conn.id
            ),
            audio: true,
            video,
            screen: false,
            muted: !may_speak,
            mod_muted: false,
            conn: "ok".to_owned(),
            lost_since: None,
            pubkey,
            joined_ms: state::now_millis(),
        };
        // Check what the join will need before anything changes: a refusal
        // here leaves the user's current seat (and other call) untouched.
        // One ICE snapshot for the check and the reply: a `REHASH` in
        // between cannot hand the client a relay policy without relays.
        let ice = self.server.calls.ice_servers(self.account().as_deref());
        if call.mode == GroupMode::Mesh
            && ice["iceTransportPolicy"] == "relay"
            && ice["iceServers"].as_array().is_none_or(Vec::is_empty)
        {
            tracing::error!(
                event = "calls.relay_unavailable",
                "[calls] relay_only is on but no TURN credential could be minted (is turn_secret_env set?)"
            );
            self.call_error(
                "RELAY_UNAVAILABLE",
                &["JOIN", id],
                "No relay server is available for this call",
            );
            return;
        }
        // The SFU credentials as they are now: the token for the seat is
        // minted from these after the join, so a `REHASH` in between cannot
        // fail it once the seat (perhaps another device's) has changed.
        let minter = if call.mode == GroupMode::Sfu {
            let Some(minter) = self.server.calls.sfu_minter() else {
                self.call_error(
                    "SFU_UNAVAILABLE",
                    &["JOIN", id],
                    "The media server is not available",
                );
                return;
            };
            Some(minter)
        } else {
            None
        };
        let joined = match self.server.calls.join_group(id, participant) {
            Ok(joined) => joined,
            Err(err) => {
                let (code, text) = match err {
                    JoinError::NoSuchCall => ("NO_SUCH_CALL", "No such call"),
                    JoinError::Full => ("CALL_FULL", "The call is full"),
                    JoinError::Banned => ("BANNED_FROM_CALL", "You were removed from this call"),
                };
                self.call_error(code, &["JOIN", id], text);
                return;
            }
        };
        let p = &joined.participant;
        let call = self.server.calls.group(id).unwrap_or(call);
        let mut info = serde_json::json!({
            "channel": call.display,
            "media": call.media(),
            "mode": call.mode.as_str(),
            "e2ee": call.e2ee,
            "self": p.to_json(),
            "startedBy": call.started_by,
            "startedAt": call.started_ms,
            "capacity": call.capacity,
            "participants": call
                .participants
                .iter()
                .filter(|q| q.key != p.key)
                .map(Participant::to_json)
                .collect::<Vec<_>>(),
            "ice": ice,
        });
        if let Some(minter) = &minter {
            let (url, token) = minter.join(&call.room, &p.sid, &p.nick, !p.muted);
            info["sfu"] = serde_json::json!({ "url": url, "token": token });
        }
        // The seat is ours: only now tell the device it moved away from.
        if let Some(old) = joined.replaced {
            crate::calls::to_binding(
                &self.server,
                old,
                &crate::calls::call_line(&self.server, &["LEFT", id, "moved"], None),
            );
        }
        if let Some(previous) = &joined.previous {
            // The others drop the seat this device took over.
            crate::calls::announce_participant(&self.server, &call, previous, "LEAVE", "moved");
            if call.mode == GroupMode::Sfu && !previous.remote {
                crate::calls::sfu_request(
                    &self.server,
                    "RemoveParticipant",
                    &call.room,
                    serde_json::json!({ "room": call.room, "identity": previous.sid }),
                );
            }
        }
        // One channel call at a time: only now that the new seat is taken
        // (and its media credentials exist) does the previous call go — a
        // full call or an SFU failure leaves the user where they were.
        for other in self.server.calls.groups_of_user(self.entry.id) {
            if other == id {
                continue;
            }
            // That seat's own identity (the one it joined with).
            let seat = self
                .server
                .calls
                .group(&other)
                .and_then(|g| g.participant_by_user(self.entry.id).map(|p| p.key.clone()));
            if let Some(seat) = seat {
                crate::calls::remove_participant(&self.server, &other, &seat, "left");
            }
        }
        self.call_reply(&["JOINED", id, &call.display], Some(&info.to_string()));
        crate::calls::announce_participant(&self.server, &call, p, "JOIN", "");
        crate::calls::publish_participant(&self.server, id, p);
    }

    /// `CALL LEAVE <call-id|#channel>`.
    fn call_leave(&mut self, rest: &[&str]) {
        let Some(&id) = rest.first() else {
            self.need_more_params("CALL");
            return;
        };
        let call = if self.server.is_channel(id) {
            self.server.calls.channel_call(&self.server.fold(id))
        } else {
            self.server.calls.group(id)
        };
        let mine = call.and_then(|c| {
            let key = c
                .participant_by_user(self.entry.id)
                .filter(|p| p.at.conn == self.conn.id)?
                .key
                .clone();
            Some((c, key))
        });
        match mine {
            Some((call, key)) => {
                crate::calls::remove_participant(&self.server, &call.id, &key, "left");
            }
            None => self.call_error("NOT_IN_CALL", &["LEAVE", id], "You are not in that call"),
        }
    }

    /// `CALL STATE <call-id> audio=on|off,video=on|off,conn=ok|poor|reconnecting`.
    fn call_state(&mut self, rest: &[&str]) {
        let (Some(&id), Some(&flags)) = (rest.first(), rest.get(1)) else {
            self.need_more_params("CALL");
            return;
        };
        let me = self.call_binding();
        let mut refused_audio = false;
        let mut refused_screen = false;
        let screen_allowed = self.server.calls.config().screen_share;
        let mut bad = false;
        let updated = self
            .server
            .calls
            .with_group(id, |g| {
                let p = g
                    .participants
                    .iter_mut()
                    .find(|p| !p.remote && p.at == me)?;
                let before = p.flags();
                for pair in flags.split(',') {
                    match pair.split_once('=') {
                        Some(("audio", v @ ("on" | "off"))) => {
                            let on = v == "on";
                            if on && p.muted {
                                refused_audio = true;
                            } else {
                                p.audio = on;
                            }
                        }
                        Some(("video", v @ ("on" | "off"))) => p.video = v == "on",
                        Some(("screen", v @ ("on" | "off"))) => {
                            let on = v == "on";
                            if on && !screen_allowed {
                                refused_screen = true;
                            } else {
                                p.screen = on;
                            }
                        }
                        Some(("key", v)) if crate::calls::valid_pubkey(v) => {
                            p.pubkey = Some(v.to_owned());
                        }
                        Some(("conn", v @ ("ok" | "poor" | "reconnecting"))) => {
                            p.conn = v.to_owned()
                        }
                        _ => bad = true,
                    }
                }
                Some((p.flags() != before, p.clone()))
            })
            .flatten();
        let Some((changed, updated)) = updated else {
            self.call_error("NOT_IN_CALL", &["STATE", id], "You are not in that call");
            return;
        };
        if bad {
            self.call_error("INVALID_PARAMS", &["STATE", id], "Unknown state flag");
        }
        if refused_audio {
            self.call_error("MUTED", &["STATE", id], "A moderator has muted you");
        }
        if refused_screen {
            self.call_error(
                "CALL_NOT_ALLOWED",
                &["STATE", id],
                "Screen sharing is disabled on this server",
            );
        }
        if changed && let Some(call) = self.server.calls.group(id) {
            crate::calls::announce_participant(&self.server, &call, &updated, "UPDATE", "");
            crate::calls::publish_participant(&self.server, id, &updated);
        }
    }

    /// `CALL LIST <#channel>` — `CALL ACTIVE <#channel> <id> <media> <count>
    /// <started-by> <started-at>` per call, then `CALL ENDLIST <#channel>`.
    fn call_list(&mut self, rest: &[&str]) {
        let Some(&name) = rest.first() else {
            self.need_more_params("CALL");
            return;
        };
        let Some((folded, channel, _)) = self.call_channel("LIST", name) else {
            return;
        };
        let display = channel.data.lock().name.clone();
        if let Some(call) = self.server.calls.channel_call(&folded) {
            self.call_reply(
                &[
                    "ACTIVE",
                    &display,
                    &call.id,
                    call.media(),
                    &call.participants.len().to_string(),
                    &call.started_by,
                    &(call.started_ms / 1000).to_string(),
                ],
                None,
            );
        }
        self.call_reply(&["ENDLIST", &display], None);
    }

    /// `CALL WHO <call-id|#channel>` — `CALL PARTICIPANT <id> <nick> STATE
    /// <flags>` each, then `CALL ENDWHO <id>`.
    fn call_who(&mut self, rest: &[&str]) {
        let Some((call, _)) = self.call_target("WHO", rest.first()) else {
            return;
        };
        // A channel that became quiet or anonymous hides its members; the
        // sweeper ends the call, and until then the roster stays hidden.
        if self
            .server
            .find_channel(&call.channel)
            .is_some_and(|c| channel_hides_members(&c))
        {
            self.call_error(
                "CALL_NOT_ALLOWED",
                &["WHO", &call.id],
                "Calls would reveal the members of this channel",
            );
            return;
        }
        for p in &call.participants {
            self.call_reply(
                &["PARTICIPANT", &call.id, &p.nick, "STATE", &p.flags()],
                None,
            );
        }
        self.call_reply(&["ENDWHO", &call.id], None);
    }

    /// `CALL INVITE <call-id|#channel> <nick>` — ring a channel member.
    fn call_invite(&mut self, rest: &[&str]) {
        let Some((call, _)) = self.call_target("INVITE", rest.first()) else {
            return;
        };
        let Some(&nick) = rest.get(1) else {
            self.need_more_params("CALL");
            return;
        };
        if call.participant_by_user(self.entry.id).is_none() {
            self.call_error(
                "NOT_IN_CALL",
                &["INVITE", &call.id],
                "Join the call to invite others",
            );
            return;
        }
        if !self.server.calls.allow_invite(self.entry.id) {
            self.call_error(
                "RATE_LIMITED",
                &["INVITE", &call.id],
                "Too many invitations, try again later",
            );
            return;
        }
        let folded = self.server.fold(nick);
        let dest = self.server.find_client(&folded).filter(|dest| {
            self.server
                .find_channel(&call.channel)
                .is_some_and(|c| c.data.lock().has_member(dest.id))
        });
        if dest.is_none()
            && let Some(remote) = self.server.find_remote_user(&folded).filter(|u| {
                self.server
                    .find_channel(&call.channel)
                    .is_some_and(|c| c.data.lock().remote_members.contains_key(&u.uid))
            })
        {
            // Its server rings it (and applies its privacy settings).
            if call.participant_by_uid(&remote.uid).is_some() {
                self.call_error(
                    "ALREADY_IN_CALL",
                    &["INVITE", &call.id, nick],
                    "They are already in the call",
                );
                return;
            }
            self.server.send_towards(
                &remote.server_sid,
                crate::s2s::LinkMessage::CallInvite {
                    source: self.server.local_uid(self.entry.id),
                    target: remote.uid.clone(),
                    id: call.id.clone(),
                }
                .to_line(),
            );
            self.call_reply(&["INVITED", &call.id, &remote.nick], None);
            return;
        }
        let Some(dest) = dest else {
            self.call_error(
                "USER_NOT_ON_CHANNEL",
                &["INVITE", &call.id, nick],
                "They are not on the channel",
            );
            return;
        };
        if call.participant_by_user(dest.id).is_some() {
            self.call_error(
                "ALREADY_IN_CALL",
                &["INVITE", &call.id, nick],
                "They are already in the call",
            );
            return;
        }
        let conns = crate::calls::call_connections(&dest, false, None);
        if !self.call_permitted(&dest) || conns.is_empty() {
            self.call_error(
                "CALL_UNAVAILABLE",
                &["INVITE", &call.id, nick],
                "That user cannot be called right now",
            );
            return;
        }
        let (me, user, host) = self.identity();
        let line = Line::user(&me, &user, &host)
            .command("CALL")
            .param("INVITE")
            .param(&call.id)
            .param(&call.display)
            .param(call.media())
            .build();
        for conn in conns {
            conn.send_direct(line.clone());
        }
        self.call_reply(&["INVITED", &call.id, &dest.nick()], None);
    }

    /// The participant `nick` of `call`, for a moderator acting on it.
    fn moderated(
        &self,
        sub: &str,
        call: &crate::calls::GroupCall,
        level: ChannelLevel,
        nick: Option<&&str>,
    ) -> Option<Participant> {
        if level < self.server.calls.config().moderate_level {
            self.call_error(
                "NOT_PERMITTED",
                &[sub, &call.id],
                "You may not moderate this call",
            );
            return None;
        }
        let Some(&nick) = nick else {
            self.need_more_params("CALL");
            return None;
        };
        let folded = self.server.fold(nick);
        let found = call
            .participants
            .iter()
            .find(|p| self.server.fold(&p.nick) == folded)
            .cloned();
        if found.is_none() {
            self.call_error(
                "NOT_IN_CALL",
                &[sub, &call.id, nick],
                "They are not in that call",
            );
        }
        found
    }

    /// `CALL KICK|BAN <call-id|#channel> <nick> [:reason]`.
    fn call_kick(&mut self, rest: &[&str], ban: bool) {
        let sub = if ban { "BAN" } else { "KICK" };
        let Some((call, level)) = self.call_target(sub, rest.first()) else {
            return;
        };
        let Some(target) = self.moderated(sub, &call, level, rest.get(1)) else {
            return;
        };
        let reason = rest.get(2).copied().unwrap_or("");
        let me = self.entry.nick();
        // One decision time for the local record and every replica.
        let mut at = state::now_millis();
        if ban {
            match self
                .server
                .calls
                .with_group(&call.id, |g| g.banned.ban(&target.key, at))
                .flatten()
            {
                Some(recorded) => at = recorded,
                None => {
                    self.call_error(
                        "CALL_LIMIT",
                        &[sub, &call.id],
                        "This call cannot hold more bans",
                    );
                    return;
                }
            }
        }
        if target.remote {
            // Its own server removes it; every server records a ban.
            crate::calls::publish_moderation(
                &self.server,
                &call,
                &self.server.local_uid(self.entry.id),
                sub,
                &target.uid,
                &target.key,
                at,
                reason,
            );
        } else {
            crate::calls::apply_kick(&self.server, &call, &target, &me, reason, ban);
            if ban {
                crate::calls::publish_moderation(
                    &self.server,
                    &call,
                    &self.server.local_uid(self.entry.id),
                    "BAN",
                    "*",
                    &target.key,
                    at,
                    reason,
                );
            }
        }
        tracing::info!(event = "calls.moderated", call = %call.id, action = sub, "call participant removed");
    }

    /// `CALL UNBAN <call-id|#channel> <nick>` — lift a ban (by the nick's
    /// current identity).
    fn call_unban(&mut self, rest: &[&str]) {
        let Some((call, level)) = self.call_target("UNBAN", rest.first()) else {
            return;
        };
        if level < self.server.calls.config().moderate_level {
            self.call_error(
                "NOT_PERMITTED",
                &["UNBAN", &call.id],
                "You may not moderate this call",
            );
            return;
        }
        let Some(&nick) = rest.get(1) else {
            self.need_more_params("CALL");
            return;
        };
        let folded = self.server.fold(nick);
        let account = match self.server.find_client(&folded) {
            Some(d) => d.data.lock().account.clone(),
            None => self
                .server
                .find_remote_user(&folded)
                .and_then(|u| u.account),
        };
        let key = crate::calls::party_key(&self.server, account.as_deref(), nick);
        let recorded = self
            .server
            .calls
            .with_group(&call.id, |g| g.banned.unban(&key, state::now_millis()))
            .flatten();
        let Some(at) = recorded else {
            self.call_error(
                "CALL_LIMIT",
                &["UNBAN", &call.id],
                "This call cannot hold more ban decisions",
            );
            return;
        };
        crate::calls::publish_moderation(
            &self.server,
            &call,
            &self.server.local_uid(self.entry.id),
            "UNBAN",
            "*",
            &key,
            at,
            "",
        );
        self.call_reply(&["UNBANNED", &call.id, nick], None);
    }

    /// `CALL MUTE|UNMUTE <call-id|#channel> <nick>` — withhold (or allow
    /// again) a participant's audio. Unmuting never turns a microphone on:
    /// it only lets the participant do so.
    fn call_mute(&mut self, rest: &[&str], mute: bool) {
        let sub = if mute { "MUTE" } else { "UNMUTE" };
        let Some((call, level)) = self.call_target(sub, rest.first()) else {
            return;
        };
        let Some(target) = self.moderated(sub, &call, level, rest.get(1)) else {
            return;
        };
        if target.remote {
            crate::calls::publish_moderation(
                &self.server,
                &call,
                &self.server.local_uid(self.entry.id),
                sub,
                &target.uid,
                &target.key,
                state::now_millis(),
                "",
            );
        } else {
            crate::calls::apply_mute(&self.server, &call, &target, mute, &self.entry.nick());
        }
        tracing::info!(event = "calls.moderated", call = %call.id, action = sub, "call participant audio changed");
    }

    /// `CALL END <call-id|#channel>` — end the call for everyone.
    fn call_end(&mut self, rest: &[&str]) {
        let Some((call, level)) = self.call_target("END", rest.first()) else {
            return;
        };
        if level < self.server.calls.config().moderate_level {
            self.call_error(
                "NOT_PERMITTED",
                &["END", &call.id],
                "You may not end this call",
            );
            return;
        }
        crate::calls::finish_group(&self.server, &call.id, "ended", true);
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

/// The config name of a channel level.
fn level_name(level: ChannelLevel) -> &'static str {
    match level {
        ChannelLevel::Member => "member",
        ChannelLevel::Voice => "voice",
        ChannelLevel::Op => "op",
    }
}

/// The `key=<public key>` option of `CALL START`/`JOIN`, if any.
fn join_key(options: &[&str]) -> Result<Option<String>, ()> {
    match options.iter().find_map(|o| o.strip_prefix("key=")) {
        None => Ok(None),
        Some(key) if crate::calls::valid_pubkey(key) => Ok(Some(key.to_owned())),
        Some(_) => Err(()),
    }
}
