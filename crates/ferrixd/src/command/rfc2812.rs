//! The remaining RFC 2812 commands: `TRACE`, the service interface
//! (`SERVICE`, `SERVLIST`, `SQUERY`), `RESTART`, and the disabled `SUMMON` /
//! `USERS`.
//!
//! A child module of [`crate::command`], so the handlers share its private
//! helpers; see [`crate::service`] for the service registry.

use super::*;
use crate::service::ServiceInfo;

/// Commands a registered service may use. Everything else is refused: a
/// service is not a user (RFC 2812 §3.1.6) and must not join channels or
/// act on them.
const SERVICE_COMMANDS: &[&str] = &[
    "PRIVMSG", "NOTICE", "SQUERY", "SERVLIST", "VERSION", "TIME", "MOTD", "LUSERS", "ADMIN",
    "INFO", "LINKS", "HELP",
];

/// Whether a registered service may issue `verb` (already upper-cased).
pub(super) fn service_may_use(verb: &str) -> bool {
    SERVICE_COMMANDS.contains(&verb)
}

impl Session {
    /// `SERVICE <nickname> <reserved> <distribution> <type> <reserved> :<info>`
    /// (RFC 2812 §3.1.6) — register this connection as a service. Requires a
    /// `[[services]]` entry; its password is the one sent with `PASS`.
    pub(super) fn cmd_service(&mut self, params: &[&str]) {
        if self.registered || self.has_nick() || self.has_user {
            self.numeric(ERR_ALREADYREGISTERED, &[], Some("You may not reregister"));
            return;
        }
        let (Some(&name), Some(&distribution), Some(&kind), Some(&info)) =
            (params.first(), params.get(2), params.get(3), params.get(5))
        else {
            self.need_more_params("SERVICE");
            return;
        };
        if !casemap::is_valid_nick(name) || self.is_reserved_nick(name) {
            self.numeric(ERR_ERRONEUSNICKNAME, &[name], Some("Erroneous nickname"));
            return;
        }
        // Service passwords are guessed like any other: the same per-source
        // failure window as OPER, SASL and the web logins applies, and the
        // check holds its place in it while it runs.
        let ip = self.peer.ip().to_string();
        let mut authorized = false;
        let checked = self.with_auth_slot(|this| {
            if this
                .server
                .services
                .authorize(name, this.pass.as_deref(), &ip)
            {
                authorized = true;
            } else {
                this.note_auth_failure();
            }
        });
        if !checked {
            self.numeric(
                ERR_PASSWDMISMATCH,
                &[],
                Some("Too many failed attempts, try again later"),
            );
            self.quit = Some("Service authorization failed".to_owned());
            return;
        }
        if !authorized {
            tracing::warn!(
                event = "service.rejected",
                peer = %self.peer,
                service = %name,
                "SERVICE registration refused"
            );
            self.numeric(ERR_PASSWDMISMATCH, &[], Some("Password incorrect"));
            self.quit = Some("Service authorization failed".to_owned());
            return;
        }
        let folded = self.server.fold(name);
        if !self.server.claim_nick(&folded, &self.entry) {
            self.numeric(
                ERR_NICKNAMEINUSE,
                &[name],
                Some("Nickname is already in use"),
            );
            return;
        }
        let record = ServiceInfo {
            name: name.to_owned(),
            sid: self.server.info.sid.clone(),
            server: self.server.info.name.clone(),
            distribution: distribution.to_owned(),
            kind: kind.to_owned(),
            info: info.to_owned(),
            local_id: Some(self.entry.id),
        };
        if !self.server.services.insert(folded.clone(), record.clone()) {
            self.server.release_nick(&folded);
            self.numeric(
                ERR_NICKNAMEINUSE,
                &[name],
                Some("Nickname is already in use"),
            );
            return;
        }
        {
            let mut d = self.entry.data.lock();
            d.nick = name.to_owned();
            d.user = "service".to_owned();
            d.realname = info.to_owned();
            d.service = true;
            d.registered = true;
        }
        self.registered = true;
        self.is_service = true;

        let srv = &self.server.info;
        self.numeric(
            RPL_YOURESERVICE,
            &[],
            Some(&format!("You are service {name}")),
        );
        self.numeric(
            RPL_YOURHOST,
            &[],
            Some(&format!(
                "Your host is {}, running version {}",
                srv.name, srv.version
            )),
        );
        let chanmodes = format!("{}kl", state::bool_mode_letters());
        let umodes = format!("iow{BOT_UMODE}");
        self.numeric(
            RPL_MYINFO,
            &[&srv.name, &srv.version, &umodes, &chanmodes],
            None,
        );
        tracing::info!(
            event = "service.up",
            peer = %self.peer,
            service = %name,
            %distribution,
            "service registered"
        );
        if record.network_wide() {
            let frame = crate::s2s::LinkMessage::Service {
                sid: record.sid,
                name: record.name,
                kind: record.kind,
                info: record.info,
            };
            self.server.propagate_to_links(&frame.to_line());
        }
    }

    /// `SERVLIST [<mask> [<type>]]` — list the services visible from here.
    pub(super) fn cmd_servlist(&self, params: &[&str]) {
        let mask = params.first().copied().unwrap_or("*");
        let kind = params.get(1).copied().unwrap_or("*");
        for svc in self.server.services.snapshot() {
            if !crate::mask::matches(mask, &svc.name) || (kind != "*" && kind != svc.kind) {
                continue;
            }
            let hops = if svc.local_id.is_some() { "0" } else { "1" };
            self.numeric(
                RPL_SERVLIST,
                &[&svc.name, &svc.server, &svc.distribution, &svc.kind, hops],
                Some(&svc.info),
            );
        }
        self.numeric(
            RPL_SERVLISTEND,
            &[mask, kind],
            Some("End of service listing"),
        );
    }

    /// `SQUERY <servicename> :<text>` — a message to a service. A service on
    /// another server receives it as a `PRIVMSG` (the relay is the ordinary
    /// private-message frame).
    pub(super) fn cmd_squery(&mut self, params: &[&str]) {
        let (Some(&target), Some(&text)) = (params.first(), params.get(1)) else {
            self.need_more_params("SQUERY");
            return;
        };
        let folded = self.server.fold(target);
        let Some(svc) = self.server.services.find(&folded) else {
            self.numeric(ERR_NOSUCHSERVICE, &[target], Some("No such service"));
            return;
        };
        let (nick, user, host) = self.identity();
        match svc.local_id {
            Some(_) => {
                if let Some(dest) = self.server.find_client(&folded) {
                    dest.send_line(
                        Line::user(&nick, &user, &host)
                            .command("SQUERY")
                            .param(&svc.name)
                            .trailing(text),
                    );
                }
            }
            None => {
                let relayed = crate::s2s::LinkMessage::UserMessage {
                    source: format!("{nick}!{user}@{host}"),
                    target: svc.name.clone(),
                    notice: false,
                    msgid: Some(self.server.history.next_msgid()),
                    time_ms: Some(state::now_millis()),
                    tags: None,
                    text: text.to_owned(),
                };
                self.server.send_towards(&svc.sid, relayed.to_line());
            }
        }
    }

    /// `TRACE [<target>]` (RFC 2812 §3.4.8). Without a target (or with this
    /// server's name) it lists this server's connections and links: IRC
    /// operators see every connection, others only operators, services and
    /// servers. A remote target is answered with the next hop
    /// (`RPL_TRACELINK`) — the trace is not forwarded.
    pub(super) fn cmd_trace(&self, params: &[&str]) {
        let me = self.server.info.name.clone();
        let version = self.server.info.version.clone();
        let is_oper = self.entry.data.lock().oper;
        let target = params
            .first()
            .copied()
            .filter(|t| !t.eq_ignore_ascii_case(&me) && *t != "*");

        if let Some(target) = target {
            let folded = self.server.fold(target);
            // A local client: just that one connection.
            if let Some(entry) = self.server.find_client(&folded) {
                self.trace_client(&entry, true);
            } else if let Some(next) = self.trace_next_hop(target) {
                self.numeric(RPL_TRACELINK, &["Link", &version, target, &next], None);
            } else {
                self.numeric(ERR_NOSUCHSERVER, &[target], Some("No such server"));
                return;
            }
            self.numeric(RPL_TRACEEND, &[&me, &version], Some("End of TRACE"));
            return;
        }

        for entry in self.server.clients_snapshot() {
            self.trace_client(&entry, is_oper);
        }
        for link in self.server.links_snapshot() {
            let (servers, clients) = self.server.counts_behind_link(&link.sid);
            self.numeric(
                RPL_TRACESERVER,
                &[
                    "Serv",
                    "servers",
                    &format!("{servers}S"),
                    &format!("{clients}C"),
                    &link.name,
                    &format!("*!*@{me}"),
                    "V1",
                ],
                None,
            );
        }
        self.numeric(RPL_TRACEEND, &[&me, &version], Some("End of TRACE"));
    }

    /// One `TRACE` line for a local connection; plain users are shown only to
    /// operators (`detailed`).
    fn trace_client(&self, entry: &Arc<ClientEntry>, detailed: bool) {
        let (nick, oper, service, registered, ip) = {
            let d = entry.data.lock();
            (
                d.nick.clone(),
                d.oper,
                d.service,
                d.registered,
                d.real_ip.clone(),
            )
        };
        if service {
            self.numeric(
                RPL_TRACESERVICE,
                &["Service", "services", &nick, "*", "*"],
                None,
            );
        } else if oper {
            self.numeric(RPL_TRACEOPERATOR, &["Oper", "opers", &nick], None);
        } else if detailed && registered {
            self.numeric(RPL_TRACEUSER, &["User", "users", &nick], None);
        } else if detailed {
            self.numeric(RPL_TRACEUNKNOWN, &["????", "unknown", &ip], None);
        }
    }

    /// The directly-linked server a remote nick or server name is reached
    /// through, by name.
    fn trace_next_hop(&self, target: &str) -> Option<String> {
        let folded = self.server.fold(target);
        let sid = if let Some(user) = self.server.find_remote_user(&folded) {
            user.server_sid
        } else if let Some(link) = self
            .server
            .links_snapshot()
            .into_iter()
            .find(|l| l.name.eq_ignore_ascii_case(target))
        {
            link.sid
        } else {
            self.server
                .remote_servers_snapshot()
                .into_iter()
                .find(|s| s.name.eq_ignore_ascii_case(target))?
                .sid
        };
        let route = self.server.route_for(&sid)?;
        self.server
            .links_snapshot()
            .into_iter()
            .find(|l| l.sid == route)
            .map(|l| l.name)
    }

    /// `RESTART` (RFC 2812 §4.4) — operator only: shut down gracefully (the
    /// persistence queue is drained as for `DIE`), then re-execute the same
    /// binary with the same arguments.
    pub(super) fn cmd_restart(&mut self) {
        if !self.require_oper() {
            return;
        }
        let nick = self.entry.nick();
        let line = Line::server(self.server_name())
            .command("WALLOPS")
            .trailing(&format!("Server restarting (RESTART by {nick})"))
            .build();
        self.server.wallops(&line);
        tracing::warn!(event = "server.restart", oper = %nick, "RESTART received; restarting");
        self.server.request_restart();
    }

    /// `SUMMON` — not supported (RFC 2812 §4.5 allows refusing it).
    pub(super) fn cmd_summon(&self) {
        self.numeric(ERR_SUMMONDISABLED, &[], Some("SUMMON has been disabled"));
    }

    /// `USERS` — not supported (RFC 2812 §4.6 allows refusing it).
    pub(super) fn cmd_users(&self) {
        self.numeric(ERR_USERSDISABLED, &[], Some("USERS has been disabled"));
    }
}
