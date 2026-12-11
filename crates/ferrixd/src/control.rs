//! The local administration endpoint behind `ferrixd ctl` (`[control]`).
//!
//! **Transport.** A Unix domain socket (mode `0600` — its file permissions are
//! the authentication) and/or a loopback TCP port that requires a token. One
//! JSON request per line, one JSON response per line:
//!
//! ```text
//! → {"cmd":"kill","args":["mallory","flooding"]}
//! ← {"ok":true,"data":{"killed":"mallory"}}
//! ```
//!
//! **Operations.** [`execute`] is the single implementation of every
//! administrative operation; the web admin API reuses it, so the two
//! surfaces cannot drift. Each call is logged (`control.command`) with its
//! arguments, except secrets (passwords are redacted).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::{info, warn};

use crate::config::ControlConfig;
use crate::state::{NoticeOutcome, Server, now_unix};

/// Largest accepted request line.
const MAX_REQUEST: usize = 64 * 1024;

/// Longest single `drain-wait`; clients loop for longer waits (the request
/// round trip itself times out after two minutes).
pub const MAX_DRAIN_WAIT_SECS: u64 = 60;

/// One-line help per command, also the `help` output.
pub const COMMANDS: &[(&str, &str)] = &[
    ("status", "server summary"),
    ("settings", "runtime switches and their values"),
    (
        "set <setting> <on|off|default>",
        "change a runtime switch (persisted with [admin] overrides)",
    ),
    ("rehash", "reload the configuration file"),
    ("reload-certs", "reload the TLS certificate and key"),
    ("log-level [filter]", "show or change the log filter"),
    ("clients", "local connections"),
    (
        "kill <nick> [reason]",
        "disconnect a user (local or remote)",
    ),
    (
        "kill-id <id> [reason]",
        "disconnect the local connection with that id (from clients)",
    ),
    (
        "notice-id <id> <text>",
        "send a server notice to the local user with that id (from clients)",
    ),
    (
        "notice <nick> <text>",
        "send a server notice to one local user",
    ),
    (
        "announce <text>",
        "send a server notice to every local user",
    ),
    ("channels", "channels on this server"),
    ("links", "linked and known servers"),
    ("connect <name>", "bring up a configured link"),
    ("squit <server> [reason]", "drop a directly-linked server"),
    ("accounts", "all accounts"),
    (
        "account create <name> <password> [email]",
        "create a self-managed account",
    ),
    (
        "account delete <name>",
        "delete a self-managed account and its data",
    ),
    (
        "account set-password <name> <password>",
        "set a self-managed account's password",
    ),
    (
        "channel register <#chan> <founder>",
        "register a channel to an account",
    ),
    ("channel drop <#chan>", "drop a channel registration"),
    ("channel list", "registered channels and their founders"),
    (
        "channel set-modes <#chan> <modes> [args…]",
        "change channel modes as the server",
    ),
    ("plugins", "loaded plugins with grants and counters"),
    (
        "plugin revoke <plugin> <capability>",
        "revoke a grant until the next REHASH",
    ),
    ("bans list", "K-, G- and D-Lines"),
    (
        "bans purge <set-by>",
        "remove every ban set by e.g. plugin:<name>",
    ),
    ("bans add kline|gline|dline <mask> [reason]", "add a ban"),
    ("bans del kline|gline|dline <mask>", "remove a ban"),
    (
        "backup <file>",
        "consistent online copy of the SQLite database",
    ),
    (
        "drain",
        "refuse new connections, move clients off, flush persistence, then shut down (`ferrixd ctl drain --wait [--timeout <secs>]` waits for the verdict)",
    ),
    (
        "drain-status",
        "accepting connections?, clients left, persistence settled?, open step",
    ),
    (
        "drain-wait <secs>",
        "wait up to <secs> (max 60) for a drain to complete; returns drain-status",
    ),
    ("help", "this list"),
];

/// Settings an operation may need beyond the server itself.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// How long `drain` waits for clients to leave.
    pub shutdown_grace: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            shutdown_grace: Duration::from_secs(30),
        }
    }
}

fn arg<'a>(args: &'a [String], i: usize, usage: &str) -> Result<&'a str, String> {
    args.get(i)
        .map(String::as_str)
        .ok_or_else(|| format!("usage: {usage}"))
}

fn rest(args: &[String], from: usize, default: &str) -> String {
    if args.len() > from {
        args[from..].join(" ")
    } else {
        default.to_owned()
    }
}

/// Arguments safe to log (passwords redacted).
///
/// Matched without regard to case, so a mistyped `Account SET-PASSWORD`
/// (which dispatch then refuses) still keeps its password out of the log;
/// for `create`, `set-password` and any unknown `account` subcommand
/// everything after the account name is redacted (a password with spaces
/// arrives split into several arguments).
fn loggable(cmd: &str, args: &[String]) -> String {
    let cmd = cmd.to_ascii_lowercase();
    let sub = args.first().map(|a| a.to_ascii_lowercase());
    // (index of the secret, whether every later argument is part of it)
    let secret = match (cmd.as_str(), sub.as_deref()) {
        // The e-mail address too: a password with spaces would put its
        // second word there.
        ("account", Some("create")) => Some((2, true)),
        ("account", Some("set-password")) => Some((2, true)),
        ("account", Some("delete")) => None,
        // A mistyped subcommand (`set-pasword`) may carry a password too.
        ("account", _) => Some((2, true)),
        _ => None,
    };
    // `channel set-modes <#chan> <modes> [args…]`: with `k` in the modes,
    // the arguments include a channel key.
    let keyed = cmd == "channel"
        && sub.as_deref() == Some("set-modes")
        && args.get(2).is_some_and(|m| m.contains('k'));
    args.iter()
        .enumerate()
        .map(|(i, a)| {
            if secret.is_some_and(|(at, rest)| i == at || (rest && i > at)) || (keyed && i >= 3) {
                "<redacted>"
            } else {
                a.as_str()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Run one administrative operation.
///
/// # Errors
///
/// Returns a human-readable message for bad arguments or a failed operation.
pub async fn execute(
    server: &Arc<Server>,
    cmd: &str,
    args: &[String],
    options: Options,
) -> Result<Value, String> {
    info!(event = "control.command", cmd = %cmd.escape_debug(), args = %loggable(cmd, args).escape_debug(), "control command");
    // Arguments end up in protocol lines (notices, kill and ban reasons,
    // modes) sent to users and linked servers: a CR or LF would start a line
    // of the caller's choosing there. (IRC formatting codes stay allowed.)
    let breaks_line = |s: &str| s.contains(['\r', '\n', '\0']);
    if breaks_line(cmd) || args.iter().any(|a| breaks_line(a)) {
        return Err("arguments must not contain line breaks or NUL".to_owned());
    }
    match cmd {
        "help" => Ok(json!(COMMANDS
            .iter()
            .map(|(usage, what)| json!({"command": usage, "description": what}))
            .collect::<Vec<_>>())),
        "status" => Ok(status(server)),
        "settings" => Ok(server.settings()),
        "set" => server.set_setting(
            arg(args, 0, "set <setting> <on|off|default>")?,
            arg(args, 1, "set <setting> <on|off|default>")?,
        ),
        "rehash" => server.rehash().map(|()| json!({"rehashed": true})),
        "reload-certs" => server
            .reload_tls_material()
            .map(|()| json!({"reloaded": true, "not_after": server.metrics.tls_cert_not_after.load(std::sync::atomic::Ordering::Relaxed)})),
        "log-level" => match args.first() {
            None => Ok(json!({"filter": crate::logctl::current()})),
            Some(filter) => crate::logctl::set_filter(filter).map(|()| json!({"filter": filter})),
        },
        "clients" => Ok(clients(server)),
        "kill" => {
            let nick = arg(args, 0, "kill <nick> [reason]")?;
            let reason = format!("Killed (server administrator: {})", rest(args, 1, "Killed"));
            let folded = server.fold(nick);
            if let Some(client) = server.find_client(&folded) {
                client.request_kill(&reason);
            } else if let Some(remote) = server.find_remote_user(&folded) {
                server.kill_remote(&remote, &reason);
            } else {
                return Err(format!("no such nick: {nick}"));
            }
            Ok(json!({"killed": nick}))
        }
        "kill-id" => {
            let usage = "kill-id <id> [reason]";
            let id: u64 = arg(args, 0, usage)?
                .parse()
                .map_err(|_| format!("usage: {usage}"))?;
            let reason = format!("Killed (server administrator: {})", rest(args, 1, "Killed"));
            // That connection only: other devices of the same user stay
            // (the user-wide `kill` ends them all).
            let Some(nick) = server.close_connection(id, &reason) else {
                return Err(format!("no such connection: {id}"));
            };
            Ok(json!({"killed": nick}))
        }
        "notice-id" => {
            let usage = "notice-id <id> <text>";
            let id: u64 = arg(args, 0, usage)?
                .parse()
                .map_err(|_| format!("usage: {usage}"))?;
            let text = rest(args, 1, "");
            if text.trim().is_empty() {
                return Err(format!("usage: {usage}"));
            }
            let Some((client, _)) = server.connection_by_id(id) else {
                return Err(format!("no such connection: {id}"));
            };
            match server.notice_entry(&client, &text) {
                NoticeOutcome::Queued => Ok(json!({"noticed": client.nick()})),
                NoticeOutcome::NotQueued => Err(format!(
                    "the notice to {} could not be queued (its connection is closing or its SendQ is full)",
                    client.nick()
                )),
                NoticeOutcome::NoUser => Err(format!("no such connection: {id}")),
            }
        }
        "notice" => {
            let usage = "notice <nick> <text>";
            let nick = arg(args, 0, usage)?;
            let text = rest(args, 1, "");
            if text.trim().is_empty() {
                return Err(format!("usage: {usage}"));
            }
            match server
                .find_client(&server.fold(nick))
                .map_or(NoticeOutcome::NoUser, |c| server.notice_entry(&c, &text))
            {
                NoticeOutcome::Queued => Ok(json!({"noticed": nick})),
                NoticeOutcome::NotQueued => Err(format!(
                    "the notice to {nick} could not be queued (its connection is closing or its SendQ is full)"
                )),
                NoticeOutcome::NoUser => Err(format!("no connected local user named {nick}")),
            }
        }
        "announce" => {
            let text = rest(args, 0, "");
            if text.trim().is_empty() {
                return Err("usage: announce <text>".to_owned());
            }
            let recipients = server.notice_local(None, &text);
            server.notice_opers(&format!("Announcement sent to {recipients} user(s) by the administrator"));
            Ok(json!({"recipients": recipients}))
        }
        "channels" => Ok(channels(server)),
        "links" => Ok(links(server)),
        "connect" => connect(server, arg(args, 0, "connect <name>")?),
        "squit" => {
            let target = arg(args, 0, "squit <server> [reason]")?;
            let reason = rest(args, 1, "SQUIT by server administrator");
            server
                .squit_link(target, &reason)
                .map(|name| json!({"squit": name}))
                .ok_or_else(|| format!("{target} is not a directly-linked server"))
        }
        "accounts" => Ok(accounts(server)),
        "plugins" => Ok(plugins(server)),
        "plugin" => {
            let usage = "plugin revoke <plugin> <capability>";
            match arg(args, 0, usage)? {
                "revoke" => {
                    let name = arg(args, 1, usage)?;
                    let capability = arg(args, 2, usage)?;
                    let host = server.plugins().ok_or_else(|| "no plugins are loaded".to_owned())?;
                    if host.revoke(name, capability) {
                        warn!(event = "plugin.revoked", plugin = %name, %capability, "plugin grant revoked by control");
                        server.notice_opers(&format!("Plugin {name}: grant {capability} revoked by the administrator"));
                        Ok(json!({"revoked": capability, "plugin": name}))
                    } else {
                        Err(format!("{name} does not hold {capability}"))
                    }
                }
                _ => Err(format!("usage: {usage}")),
            }
        }
        "account" => account(server, args),
        "channel" => channel(server, args),
        "bans" => bans(server, args),
        "backup" => crate::backup::take(server, arg(args, 0, "backup <file>")?).await,
        "drain" => {
            if server.start_drain(options.shutdown_grace) {
                let mut status = server.drain_status();
                status["grace_secs"] = json!(options.shutdown_grace.as_secs());
                Ok(status)
            } else {
                Err("already draining".to_owned())
            }
        }
        "drain-status" => Ok(server.drain_status()),
        "drain-wait" => {
            let secs: u64 = arg(args, 0, "drain-wait <secs>")?
                .parse()
                .map_err(|_| "usage: drain-wait <secs>".to_owned())?;
            if !server.is_draining() {
                return Err("not draining (start one with `drain`)".to_owned());
            }
            let done = server
                .wait_for_drain(Duration::from_secs(secs.min(MAX_DRAIN_WAIT_SECS)))
                .await;
            let mut status = server.drain_status();
            status["timed_out"] = json!(!done);
            Ok(status)
        }
        other => Err(format!("unknown command {other:?}; try `help`")),
    }
}

/// The `status` summary (also the dashboard's header).
#[must_use]
pub fn status(server: &Server) -> Value {
    let m = &server.metrics;
    let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    json!({
        "name": server.info.name,
        "network": server.info.network,
        "sid": server.info.sid,
        "version": server.info.version,
        "uptime_secs": server.uptime_secs(),
        "clients": server.client_count(),
        "remote_users": server.remote_user_count(),
        "channels": server.channel_count(),
        "links": server.link_count(),
        "servers": 1 + server.remote_server_count() + server.link_count(),
        "opers": server.oper_count(),
        "accounts": server.accounts.len(),
        "services": server.services.len(),
        "draining": server.is_draining(),
        "log_filter": crate::logctl::current(),
        "tls_cert_not_after": load(&m.tls_cert_not_after),
        "connections_total": load(&m.connections_total),
        "commands_total": load(&m.commands_total),
        "messages_total": load(&m.messages_total),
    })
}

fn clients(server: &Server) -> Value {
    let now = now_unix();
    let mut rows: Vec<Value> = server
        .clients_snapshot()
        .iter()
        .map(|entry| {
            // A live connection's id (stable for that connection, as a nick
            // is not): the user's own, or once that closed, a remaining
            // device's. `kill-id` reaches that connection or none.
            let connections: Vec<u64> = entry.connections().iter().map(|c| c.id).collect();
            let id = connections.first().copied().unwrap_or(entry.id);
            let d = entry.data.lock();
            json!({
                "id": id,
                "connections": connections,
                "nick": d.nick,
                "user": d.user,
                "host": d.host,
                "ip": d.real_ip,
                "realname": d.realname,
                "account": d.account,
                "oper": d.oper,
                "secure": d.secure,
                "service": d.service,
                "registered": d.registered,
                "away": d.away.is_some(),
                "channels": d.channels.len(),
                "connected_secs": now.saturating_sub(d.connected_at),
                "idle_secs": now.saturating_sub(d.last_active),
            })
        })
        .collect();
    rows.sort_by(|a, b| a["nick"].as_str().cmp(&b["nick"].as_str()));
    Value::Array(rows)
}

fn channels(server: &Server) -> Value {
    let mut rows: Vec<Value> = server
        .channels_snapshot()
        .iter()
        .map(|channel| {
            let d = channel.data.lock();
            let (modes, _) = d.modes.render(false);
            json!({
                "name": d.name,
                // The case-folded name: the same channel under another
                // spelling (`#[a]`, `#{a}` with rfc1459) has the same key.
                "key": server.fold(&d.name),
                "members": d.members.len(),
                "remote_members": d.remote_members.len(),
                "modes": modes,
                "topic": d.topic.as_ref().map(|t| t.text.clone()),
                "bans": d.bans.len(),
                "created_at": d.created_at,
                "registered": server.is_channel_registered(&server.fold(&d.name)),
                "founder": server.channel_founder(&server.fold(&d.name)),
            })
        })
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Value::Array(rows)
}

fn links(server: &Server) -> Value {
    let mut rows: Vec<Value> = server
        .links_snapshot()
        .iter()
        .map(|l| {
            let (servers, users) = server.counts_behind_link(&l.sid);
            json!({"name": l.name, "sid": l.sid, "direct": true, "uplink": server.info.sid, "servers_behind": servers, "users_behind": users})
        })
        .collect();
    rows.extend(
        server
            .remote_servers_snapshot()
            .iter()
            .map(|s| json!({"name": s.name, "sid": s.sid, "direct": false, "uplink": s.uplink})),
    );
    Value::Array(rows)
}

fn connect(server: &Arc<Server>, name: &str) -> Result<Value, String> {
    server
        .connect_link(name)
        .map(|peer| json!({"connecting": peer}))
}

fn plugins(server: &Server) -> Value {
    let Some(host) = server.plugins() else {
        return json!([]);
    };
    let stats = host.stats();
    Value::Array(
        host.grants_snapshot()
            .into_iter()
            .map(|(name, grants)| {
                let stat = stats.iter().find(|s| s.name == name);
                json!({
                    "name": name,
                    "grants": grants,
                    "calls": stat.map_or(0, |s| s.calls),
                    "blocks": stat.map_or(0, |s| s.blocks),
                    "traps": stat.map_or(0, |s| s.traps),
                    "bot": server.bots.owners().contains(&name),
                })
            })
            .collect(),
    )
}

fn accounts(server: &Server) -> Value {
    Value::Array(
        server
            .accounts
            .names()
            .iter()
            .filter_map(|name| server.accounts.info(name))
            .map(|info| {
                json!({
                    "name": info.display,
                    "managed": info.managed,
                    "email": info.email,
                    "verified": info.verified,
                    "certificates": info.fingerprints.len(),
                })
            })
            .collect(),
    )
}

fn account(server: &Arc<Server>, args: &[String]) -> Result<Value, String> {
    match arg(args, 0, "account create|delete|set-password …")? {
        "create" => {
            let name = arg(args, 1, "account create <name> <password> [email]")?;
            let password = arg(args, 2, "account create <name> <password> [email]")?;
            if !crate::casemap::is_valid_nick(name) {
                return Err(format!("{name} is not a valid account name"));
            }
            // More words: a password with spaces, split by a console (the
            // account would get only its first word as the password).
            if args.len() > 4 {
                return Err(
                    "too many arguments (a password with spaces cannot be given here)".to_owned(),
                );
            }
            let email = args.get(3).cloned();
            if email
                .as_deref()
                .is_some_and(|e| !crate::verify::plausible_email(e))
            {
                return Err("invalid e-mail address".to_owned());
            }
            server
                .accounts
                .register(name, password, email, None)
                .map_err(|_| format!("account {name} already exists"))?;
            server.sync_account(name);
            Ok(json!({"created": name}))
        }
        "delete" => {
            let name = arg(args, 1, "account delete <name>")?;
            if !server.accounts.is_managed(name) {
                return Err(format!(
                    "{name} is not a self-managed account (config accounts are edited in the file)"
                ));
            }
            if !server.drop_account(name, None, true) {
                return Err(format!(
                    "{name} could not be deleted (see the server log); try again"
                ));
            }
            Ok(json!({"deleted": name}))
        }
        "set-password" => {
            let name = arg(args, 1, "account set-password <name> <password>")?;
            let password = arg(args, 2, "account set-password <name> <password>")?;
            // More words: a password with spaces that a console split (it
            // would otherwise be cut to its first word).
            if args.len() > 3 {
                return Err(
                    "account set-password <name> <password>: give the password as one argument"
                        .to_owned(),
                );
            }
            server
                .accounts
                .change_password(name, password)
                .map_err(|_| format!("{name} is not a self-managed account"))?;
            let saved = server.sync_account(name);
            server.revoke_web_tokens(name);
            if !saved {
                return Err(format!(
                    "the new password of {name} is active but could not be saved; set it again"
                ));
            }
            Ok(json!({"password_changed": name}))
        }
        other => Err(format!("unknown account subcommand {other:?}")),
    }
}

fn channel(server: &Server, args: &[String]) -> Result<Value, String> {
    match arg(args, 0, "channel register|drop|set-modes …")? {
        "register" => {
            let name = arg(args, 1, "channel register <#chan> <founder>")?;
            let founder = arg(args, 2, "channel register <#chan> <founder>")?;
            if !server.is_channel(name) {
                return Err(format!("{name} is not a channel name"));
            }
            let Some(created_ms) = server.accounts.info(founder).map(|i| i.created_ms) else {
                return Err(format!("no account named {founder}"));
            };
            // Checked again as the registration commits: an account dropped
            // (or re-created) meanwhile does not become the founder.
            match server.register_channel_for(&server.fold(name), (founder, created_ms)) {
                Some(true) => Ok(json!({"registered": name, "founder": founder})),
                Some(false) => Err(format!("{name} is already registered")),
                None => Err(format!("no account named {founder}")),
            }
        }
        "drop" => {
            let name = arg(args, 1, "channel drop <#chan>")?;
            let folded = server.fold(name);
            if !server.is_channel_registered(&folded) {
                return Err(format!("{name} is not registered"));
            }
            server.drop_channel_registration(&folded);
            Ok(json!({"dropped": name}))
        }
        "set-modes" => {
            let name = arg(args, 1, "channel set-modes <#chan> <modes> [args…]")?;
            let flags = arg(args, 2, "channel set-modes <#chan> <modes> [args…]")?;
            if server.find_channel(&server.fold(name)).is_none() {
                return Err(format!("no such channel: {name}"));
            }
            server.server_mode(name, flags, &args[3..]);
            Ok(json!({"channel": name, "modes": flags}))
        }
        "list" => Ok(Value::Array(
            server
                .registered_channels_snapshot()
                .into_iter()
                .map(|(name, founder)| {
                    json!({"name": name, "key": server.fold(&name), "founder": founder})
                })
                .collect(),
        )),
        other => Err(format!("unknown channel subcommand {other:?}")),
    }
}

fn bans(server: &Server, args: &[String]) -> Result<Value, String> {
    let list = |bans: Vec<crate::state::ServerBan>| -> Vec<Value> {
        bans.iter()
            .map(|b| json!({"mask": b.mask, "reason": b.reason, "set_by": b.set_by, "set_at": b.set_at}))
            .collect()
    };
    let usage = "bans list | bans add|del kline|gline|dline <mask> [reason]";
    match arg(args, 0, usage)? {
        "list" => Ok(json!({
            "klines": list(server.klines_snapshot()),
            "dlines": list(server.dlines_snapshot()),
        })),
        action @ ("add" | "del") => {
            let kind = arg(args, 1, usage)?;
            let raw = arg(args, 2, usage)?;
            let adding = action == "add";
            let reason = rest(args, 3, "Banned");
            let by = "server administrator".to_owned();
            match (kind, adding) {
                ("kline" | "gline", true) => {
                    let mask = crate::command::normalize_ban_mask(raw);
                    if kind == "gline" {
                        server.add_gline(mask.clone(), reason.clone(), by.clone());
                    } else {
                        server.add_kline(mask.clone(), reason.clone(), by.clone());
                    }
                    let affected = server.kill_matching(&mask, &format!("Banned: {reason}"));
                    if kind == "gline" {
                        server.propagate_gline(true, &mask, &by, &reason);
                    }
                    Ok(json!({"added": kind, "mask": mask, "affected": affected}))
                }
                ("kline" | "gline", false) => {
                    let mask = crate::command::normalize_ban_mask(raw);
                    let removed = server.remove_kline(&mask);
                    if kind == "gline" {
                        server.propagate_gline(false, &mask, &by, "");
                    }
                    Ok(json!({"removed": removed, "mask": mask}))
                }
                // The server matches D-lines as wildcards; a CIDR range
                // would be stored and never match.
                ("dline", true) if raw.contains('/') => Err(
                    "CIDR ranges are not supported in D-lines; use wildcards (203.0.113.*)"
                        .to_owned(),
                ),
                ("dline", true) => {
                    server.add_dline(raw.to_owned(), reason.clone(), by);
                    let affected = server.kill_matching_ip(raw, &format!("Banned: {reason}"));
                    Ok(json!({"added": "dline", "mask": raw, "affected": affected}))
                }
                ("dline", false) => Ok(json!({"removed": server.remove_dline(raw), "mask": raw})),
                _ => Err(format!("usage: {usage}")),
            }
        }
        "purge" => {
            let setter = arg(args, 1, "bans purge <set-by>")?;
            let mut masks: Vec<String> = server
                .klines_snapshot()
                .into_iter()
                .filter(|b| b.set_by == setter)
                .map(|b| b.mask)
                .collect();
            masks.sort();
            masks.dedup();
            let mut removed = 0;
            for mask in &masks {
                // Only this setter's entries: another setter's ban on the
                // same mask stays, and so does its effect on the network.
                let (gone, gline) = server.remove_kline_by(mask, setter);
                if gone {
                    removed += 1;
                }
                if gline {
                    // Bulk removal of plugin G-Lines must reach the network
                    // too, for this setter's entry only.
                    server.propagate_gline_by(mask, setter);
                }
            }
            Ok(json!({"removed": removed, "set_by": setter}))
        }
        _ => Err(format!("usage: {usage}")),
    }
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/// Serve the control endpoint(s) configured in `config` until the process
/// exits.
///
/// # Errors
///
/// Returns an error if a configured endpoint cannot be bound.
pub async fn serve(server: Arc<Server>, config: ControlConfig) -> Result<()> {
    let token = match (&config.bind, &config.token_env) {
        (Some(_), Some(var)) => Some(
            std::env::var(var).with_context(|| format!("reading the control token from ${var}"))?,
        ),
        _ => None,
    };
    serve_with_token(server, config, token).await
}

/// [`serve`] with the TCP token supplied directly.
///
/// # Errors
///
/// Returns an error if an endpoint cannot be bound, or the TCP endpoint is
/// configured without a token of at least 16 characters.
pub async fn serve_with_token(
    server: Arc<Server>,
    config: ControlConfig,
    token: Option<String>,
) -> Result<()> {
    let options = Options {
        shutdown_grace: Duration::from_secs(config.shutdown_grace_secs),
    };
    #[cfg(unix)]
    if let Some(path) = &config.socket {
        let listener = bind_unix(path)?;
        info!(socket = %path.display(), "control socket listening");
        let server = server.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(handle(stream, server.clone(), None, options));
            }
        });
    }
    if let Some(addr) = config.bind {
        let token = token.context("the TCP control endpoint needs a token")?;
        if token.len() < 16 {
            bail!("the control token must be at least 16 characters");
        }
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding the control endpoint on {addr}"))?;
        info!(%addr, "control endpoint listening (token required)");
        let token: Arc<str> = token.into();
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    continue;
                };
                if !peer.ip().is_loopback() {
                    continue;
                }
                tokio::spawn(handle(stream, server.clone(), Some(token.clone()), options));
            }
        });
    }
    Ok(())
}

#[cfg(unix)]
fn bind_unix(path: &Path) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    // A stale socket from a previous run would make bind fail.
    if path.exists() {
        std::fs::remove_file(path).with_context(|| format!("removing stale {}", path.display()))?;
    }
    // Bind into a private temporary directory and rename the finished,
    // already restricted socket into place: it never exists at `path` with
    // looser permissions, not even for a moment.
    let staging = staging_dir(path)?;
    let staged = staging.join("s");
    let bound = bind_staged(&staging, &staged).and_then(|listener| {
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting {}", staged.display()))?;
        std::fs::rename(&staged, path)
            .with_context(|| format!("moving the socket to {}", path.display()))?;
        Ok(listener)
    });
    let _ = std::fs::remove_dir(&staging);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match bound {
        // The staged path does not fit (and /proc/self/fd is not usable):
        // in a private directory nobody else can reach the socket, so bind
        // it in place and restrict it there.
        Err(err)
            if staged.as_os_str().len() > MAX_SOCKET_PATH
                && path.as_os_str().len() <= MAX_SOCKET_PATH
                && crate::config::socket_dir_private(parent) =>
        {
            let listener = tokio::net::UnixListener::bind(path)
                .with_context(|| format!("binding {} (after: {err:#})", path.display()))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("restricting {}", path.display()))?;
            Ok(listener)
        }
        other => other,
    }
}

/// Longest socket path (`sun_path` without its NUL).
/// (The same limit `ferrixd check` applies, see `config.rs`.)
#[cfg(unix)]
const MAX_SOCKET_PATH: usize = if cfg!(any(target_os = "linux", target_os = "android")) {
    107
} else {
    103
};

/// Bind the staged socket. Its path is at most one byte longer than a
/// typical final path (see [`staging_dir`]); where it still exceeds the
/// socket address limit, Linux binds through `/proc/self/fd/<dir>/s`, a
/// short path to the same directory, so every path a direct bind accepted
/// still works.
#[cfg(unix)]
fn bind_staged(staging: &Path, staged: &Path) -> Result<tokio::net::UnixListener> {
    if staged.as_os_str().len() > MAX_SOCKET_PATH {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let dir = std::fs::File::open(staging)
                .with_context(|| format!("opening {}", staging.display()))?;
            let short = format!("/proc/self/fd/{}/s", dir.as_raw_fd());
            return tokio::net::UnixListener::bind(&short)
                .with_context(|| format!("binding {}", staged.display()));
        }
        #[cfg(not(target_os = "linux"))]
        bail!(
            "the control socket directory {} is too long: the socket is created as {} \
             first, which must fit a Unix socket address ({} bytes); use a shorter path",
            staged
                .parent()
                .and_then(Path::parent)
                .unwrap_or(staged)
                .display(),
            staged.display(),
            MAX_SOCKET_PATH
        );
    }
    let _ = staging;
    tokio::net::UnixListener::bind(staged).with_context(|| format!("binding {}", staged.display()))
}

/// A fresh `0700` directory next to `path` (same file system, so the
/// socket can be renamed out of it). Its name is short (`.fx` and four hex
/// digits) so the staged socket path stays about as long as `path` itself.
#[cfg(unix)]
fn staging_dir(path: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    for _ in 0..32 {
        let mut suffix = [0u8; 2];
        getrandom::fill(&mut suffix).map_err(|e| anyhow::anyhow!("gathering entropy: {e}"))?;
        let name: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
        let dir = parent.join(format!(".fx{name}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err).with_context(|| format!("creating {}", dir.display())),
        }
    }
    bail!(
        "could not create a private directory next to {}",
        path.display()
    )
}

/// One control connection: requests until EOF, idle timeout or an oversized
/// line.
async fn handle<S>(stream: S, server: Arc<Server>, token: Option<Arc<str>>, options: Options)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read, mut write) = tokio::io::split(stream);
    let mut reader = BufReader::new(read).take(u64::MAX);
    loop {
        let mut line = String::new();
        reader.set_limit(MAX_REQUEST as u64);
        let read =
            tokio::time::timeout(Duration::from_secs(300), reader.read_line(&mut line)).await;
        let Ok(Ok(n)) = read else { return };
        if n == 0 {
            return;
        }
        if !line.ends_with('\n') && n >= MAX_REQUEST {
            let _ = write
                .write_all(b"{\"ok\":false,\"error\":\"request too large\"}\n")
                .await;
            return;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Err(_) => json!({"ok": false, "error": "malformed JSON request"}),
            Ok(request) => {
                let authorised = match &token {
                    None => true,
                    Some(expected) => request["token"]
                        .as_str()
                        .is_some_and(|t| crate::s2s::tokens_match(expected, t)),
                };
                if !authorised {
                    warn!(event = "control.denied", "control request with a bad token");
                    json!({"ok": false, "error": "unauthorised"})
                } else {
                    let cmd = request["cmd"].as_str().unwrap_or("");
                    let args: Vec<String> = request["args"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    match execute(&server, cmd, &args, options).await {
                        Ok(data) => json!({"ok": true, "data": data}),
                        Err(error) => json!({"ok": false, "error": error}),
                    }
                }
            }
        };
        let mut out = reply.to_string();
        out.push('\n');
        if write.write_all(out.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// Where `ferrixd ctl` connects.
#[derive(Debug, Clone)]
pub enum Endpoint {
    /// A Unix domain socket.
    Unix(PathBuf),
    /// A loopback TCP endpoint and its token.
    Tcp(SocketAddr, String),
}

/// Send one request and return the response's `data`.
///
/// # Errors
///
/// Returns an error if the endpoint is unreachable or the server reports a
/// failure.
pub async fn request(endpoint: &Endpoint, cmd: &str, args: &[String]) -> Result<Value> {
    let mut body = json!({"cmd": cmd, "args": args});
    let response = match endpoint {
        #[cfg(unix)]
        Endpoint::Unix(path) => {
            let stream = tokio::net::UnixStream::connect(path)
                .await
                .with_context(|| format!("connecting to the control socket {}", path.display()))?;
            round_trip(stream, &body).await?
        }
        #[cfg(not(unix))]
        Endpoint::Unix(_) => bail!("Unix domain sockets are not available on this platform"),
        Endpoint::Tcp(addr, token) => {
            body["token"] = json!(token);
            let stream = tokio::net::TcpStream::connect(addr)
                .await
                .with_context(|| format!("connecting to the control endpoint {addr}"))?;
            round_trip(stream, &body).await?
        }
    };
    if response["ok"] == true {
        Ok(response["data"].clone())
    } else {
        bail!("{}", response["error"].as_str().unwrap_or("request failed"))
    }
}

async fn round_trip<S: AsyncRead + AsyncWrite + Unpin>(stream: S, body: &Value) -> Result<Value> {
    let (read, mut write) = tokio::io::split(stream);
    let mut line = body.to_string();
    line.push('\n');
    write.write_all(line.as_bytes()).await?;
    let mut reader = BufReader::new(read);
    let mut reply = String::new();
    tokio::time::timeout(Duration::from_secs(120), reader.read_line(&mut reply))
        .await
        .context("the server did not answer")??;
    serde_json::from_str(&reply).context("malformed response")
}

/// Render a response for humans: objects as `key: value` lines, arrays of
/// objects as one `key=value …` line per element.
#[must_use]
pub fn render_human(data: &Value) -> String {
    fn scalar(v: &Value) -> String {
        match v {
            Value::String(s) => s.clone(),
            Value::Null => "-".to_owned(),
            other => other.to_string(),
        }
    }
    match data {
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| match v {
                Value::Array(items) => format!(
                    "{k}:\n{}",
                    indent(&render_human(&Value::Array(items.clone())))
                ),
                Value::Object(_) => format!("{k}:\n{}", indent(&render_human(v))),
                _ => format!("{k}: {}", scalar(v)),
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Array(items) if items.is_empty() => "(none)".to_owned(),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Object(map) => map
                    .iter()
                    .map(|(k, v)| format!("{k}={}", scalar(v)))
                    .collect::<Vec<_>>()
                    .join("  "),
                other => scalar(other),
            })
            .collect::<Vec<_>>()
            .join("\n"),
        other => scalar(other),
    }
}

fn indent(text: &str) -> String {
    text.lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn server() -> Arc<Server> {
        Server::new(crate::state::ServerInfo {
            name: "ctl.test".into(),
            sid: "1AA".into(),
            network: "Net".into(),
            description: "test server".into(),
            icon: None,
            version: "v".into(),
            created: "c".into(),
            casemapping: crate::casemap::CaseMapping::Ascii,
            chantypes: "#&".into(),
            motd: vec![],
            history_len: 10,
            history_max_targets: 10,
            max_channels: 10,
            cloak_key: None,
            sts: None,
        })
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[tokio::test]
    async fn operations_cover_accounts_bans_and_errors() {
        let server = server();
        let opts = Options::default();
        let status = execute(&server, "status", &[], opts).await.unwrap();
        assert_eq!(status["name"], "ctl.test");
        assert_eq!(status["draining"], false);

        execute(&server, "account", &args(&["create", "bob", "pw"]), opts)
            .await
            .unwrap();
        assert!(server.accounts.verify_password("bob", "pw").is_ok());
        let err = execute(&server, "account", &args(&["create", "bob", "pw"]), opts)
            .await
            .unwrap_err();
        assert!(err.contains("exists"), "{err}");
        execute(
            &server,
            "account",
            &args(&["set-password", "bob", "pw2"]),
            opts,
        )
        .await
        .unwrap();
        assert!(server.accounts.verify_password("bob", "pw2").is_ok());
        server.accounts.set_password("cfg", "seed").unwrap();
        let err = execute(&server, "account", &args(&["delete", "cfg"]), opts)
            .await
            .unwrap_err();
        assert!(err.contains("config"), "{err}");
        execute(&server, "account", &args(&["delete", "bob"]), opts)
            .await
            .unwrap();
        assert!(!server.accounts.exists("bob"));

        execute(
            &server,
            "bans",
            &args(&["add", "kline", "*!*@bad.example", "go", "away"]),
            opts,
        )
        .await
        .unwrap();
        let list = execute(&server, "bans", &args(&["list"]), opts)
            .await
            .unwrap();
        assert_eq!(list["klines"][0]["mask"], "*!*@bad.example");
        assert_eq!(list["klines"][0]["reason"], "go away");
        let removed = execute(
            &server,
            "bans",
            &args(&["del", "kline", "*!*@bad.example"]),
            opts,
        )
        .await
        .unwrap();
        assert_eq!(removed["removed"], true);

        assert!(
            execute(&server, "kill", &args(&["nobody"]), opts)
                .await
                .is_err()
        );
        assert!(
            execute(&server, "kill", &[], opts)
                .await
                .unwrap_err()
                .starts_with("usage")
        );
        assert!(
            execute(&server, "backup", &args(&["/tmp/x"]), opts)
                .await
                .unwrap_err()
                .contains("persistence")
        );
        assert!(
            execute(&server, "notice", &args(&["nobody", "hi"]), opts)
                .await
                .unwrap_err()
                .contains("no connected local user")
        );
        assert!(
            execute(&server, "notice", &args(&["nobody"]), opts)
                .await
                .unwrap_err()
                .starts_with("usage")
        );
        assert!(
            execute(&server, "announce", &[], opts)
                .await
                .unwrap_err()
                .starts_with("usage")
        );
        let none = execute(&server, "announce", &args(&["maintenance", "soon"]), opts)
            .await
            .unwrap();
        assert_eq!(none["recipients"], 0);
        assert!(execute(&server, "frobnicate", &[], opts).await.is_err());
        // No line injection through notices, reasons or masks.
        for (cmd, a) in [
            ("announce", vec!["hi\r\n:evil!e@x PRIVMSG #c :spoofed"]),
            ("notice", vec!["nobody", "a\nb"]),
            ("kill", vec!["nobody", "bye\r\nSQUIT x"]),
            ("bans", vec!["add", "kline", "*@x", "r\nSQUIT x"]),
        ] {
            let err = execute(&server, cmd, &args(&a), opts).await.unwrap_err();
            assert!(err.contains("line breaks"), "{cmd}: {err}");
        }
        // IRC formatting codes are not line breaks.
        assert!(
            execute(&server, "announce", &args(&["\u{2}bold\u{2} news"]), opts)
                .await
                .is_ok()
        );
        let help = execute(&server, "help", &[], opts).await.unwrap();
        assert!(help.as_array().unwrap().len() >= 20);
    }

    #[test]
    fn passwords_never_reach_the_audit_log() {
        assert_eq!(
            loggable("account", &args(&["create", "bob", "s3cret", "b@x.y"])),
            "create bob <redacted> <redacted>"
        );
        assert_eq!(
            loggable("account", &args(&["set-password", "bob", "s3cret"])),
            "set-password bob <redacted>"
        );
        assert_eq!(loggable("kill", &args(&["eve", "spam"])), "eve spam");
        assert_eq!(
            loggable("account", &args(&["set-pasword", "bob", "s3cret"])),
            "set-pasword bob <redacted>"
        );
        assert_eq!(loggable("account", &args(&["delete", "bob"])), "delete bob");
        // Any capitalization, and every word of a password with spaces.
        assert_eq!(
            loggable(
                "Account",
                &args(&["SET-PASSWORD", "bob", "correct", "horse"])
            ),
            "SET-PASSWORD bob <redacted> <redacted>"
        );
        assert_eq!(
            loggable("ACCOUNT", &args(&["Create", "bob", "s3cret"])),
            "Create bob <redacted>"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_round_trip() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ferrixd-ctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("ctl.sock");
        serve(
            server(),
            ControlConfig {
                socket: Some(path.clone()),
                bind: None,
                token_env: None,
                shutdown_grace_secs: 1,
            },
        )
        .await
        .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let data = request(&Endpoint::Unix(path.clone()), "status", &[])
            .await
            .unwrap();
        assert_eq!(data["network"], "Net");
        let err = request(&Endpoint::Unix(path), "nope", &[])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unknown command"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_socket_path_at_the_length_limit_still_binds() {
        use std::os::unix::fs::PermissionsExt;
        // The final path uses all 107 bytes; the staged one would not fit.
        let base = std::env::temp_dir().join(format!("fxl{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let prefix = base.as_os_str().len() + 1;
        let dir = base.join("d".repeat(107 - prefix - 3));
        let path = dir.join("cs");
        assert_eq!(path.as_os_str().len(), 107);
        serve(
            server(),
            ControlConfig {
                socket: Some(path.clone()),
                bind: None,
                token_env: None,
                shutdown_grace_secs: 1,
            },
        )
        .await
        .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let data = request(&Endpoint::Unix(path), "status", &[]).await.unwrap();
        assert_eq!(data["network"], "Net");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn tcp_endpoint_requires_the_token() {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let token = "0123456789abcdef-test-token";
        let config = ControlConfig {
            socket: None,
            bind: Some(addr),
            token_env: Some("UNUSED".to_owned()),
            shutdown_grace_secs: 1,
        };
        assert!(
            serve_with_token(server(), config.clone(), Some("short".to_owned()))
                .await
                .is_err()
        );
        serve_with_token(server(), config, Some(token.to_owned()))
            .await
            .unwrap();
        let ok = request(&Endpoint::Tcp(addr, token.to_owned()), "status", &[])
            .await
            .unwrap();
        assert_eq!(ok["name"], "ctl.test");
        let denied = request(
            &Endpoint::Tcp(addr, "wrong-token-value!".to_owned()),
            "status",
            &[],
        )
        .await
        .unwrap_err();
        assert!(denied.to_string().contains("unauthorised"));
    }
}
