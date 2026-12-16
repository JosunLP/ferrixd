//! Command dispatch and handlers.
//!
//! [`dispatch`] routes a parsed [`Message`] to a handler on [`Session`]. A small
//! set of commands works before registration (CAP/AUTHENTICATE/NICK/USER/PING/
//! PONG/QUIT); everything else requires a registered client and otherwise yields
//! `ERR_NOTREGISTERED`.
//!
//! Propagated events (PRIVMSG, JOIN, PART, QUIT, NICK, TOPIC, MODE, AWAY, …) are
//! sent through [`crate::deliver`] so each recipient gets the IRCv3 tags it has
//! negotiated (`server-time`, `account-tag`) and any cap-gated body variation
//! (`extended-join`).
//!
//! Locking note (see [`crate::state`]): "snapshot fields, drop the lock, then
//! act"; only nest ChannelData→ClientData, never the reverse; build [`Event`]s
//! *before* taking a channel lock.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use ferrix_protocol::{Command, Message};

use crate::cap::{self, Cap, CapSet, ReqParse};
use crate::casemap;
use crate::deliver::{self, Event};
use crate::history::{History, MessageKind, Selector, StoredMessage};
use crate::numeric::*;
use crate::sasl::{self, ChunkResult, Mechanism, ScramPhase};
use crate::scram;
use crate::session::{HistoryDestination, MultilineBatch, PendingHistory, Session};
use crate::state::{self, ChannelEntry, ClientEntry, Member, MemberPrefix, Topic, now_unix};
use crate::wire::Line;

mod accounts;
mod calls;
mod rfc2812;
mod search;
mod webpush;

/// Room a `METADATA SYNC` leaves in the SendQ when it queues its reply at
/// once (batch markers, labels, and whatever else is on the way).
const SYNC_HEADROOM: usize = 64;

/// How long `REGISTER`/`RENAME` wait for an earlier channel's history
/// erasure (queued when the channel was created) before refusing.
const ERASE_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// Uppercase a short ASCII command verb into a stack buffer, avoiding a heap
/// allocation on every inbound message. A verb longer than the buffer is never
/// a valid IRC command, so `None` falls through to `ERR_UNKNOWNCOMMAND`.
fn upper_verb<'a>(name: &str, buf: &'a mut [u8; 32]) -> Option<&'a str> {
    let bytes = name.as_bytes();
    let n = bytes.len();
    if n > buf.len() {
        return None;
    }
    for (dst, &src) in buf[..n].iter_mut().zip(bytes) {
        *dst = src.to_ascii_uppercase();
    }
    std::str::from_utf8(&buf[..n]).ok()
}

/// Intern a message's command verb to a stable `&'static str` for metrics
/// labelling. Only the known dispatched verbs are recognised; everything else
/// collapses to `"other"`, so a client cannot inflate metric cardinality with
/// arbitrary command names (a memory-DoS guard on the histogram map).
#[must_use]
pub fn metric_label(msg: &Message<'_>) -> &'static str {
    let Command::Named(name) = msg.command else {
        return "other";
    };
    let mut buf = [0u8; 32];
    let Some(upper) = upper_verb(name, &mut buf) else {
        return "other";
    };
    match upper {
        "CAP" => "CAP",
        "AUTHENTICATE" => "AUTHENTICATE",
        "WEBIRC" => "WEBIRC",
        "PASS" => "PASS",
        "NICK" => "NICK",
        "USER" => "USER",
        "PING" => "PING",
        "PONG" => "PONG",
        "QUIT" => "QUIT",
        "AWAY" => "AWAY",
        "BATCH" => "BATCH",
        "REGISTER" => "REGISTER",
        "VERIFY" => "VERIFY",
        "SEARCH" => "SEARCH",
        "CALL" => "CALL",
        "KEYS" => "KEYS",
        "WEBPUSH" => "WEBPUSH",
        "ACCOUNT" => "ACCOUNT",
        "JOIN" => "JOIN",
        "PART" => "PART",
        "PRIVMSG" => "PRIVMSG",
        "NOTICE" => "NOTICE",
        "TAGMSG" => "TAGMSG",
        "NAMES" => "NAMES",
        "WHO" => "WHO",
        "WHOIS" => "WHOIS",
        "USERHOST" => "USERHOST",
        "ISON" => "ISON",
        "TOPIC" => "TOPIC",
        "MODE" => "MODE",
        "SETNAME" => "SETNAME",
        "KICK" => "KICK",
        "INVITE" => "INVITE",
        "MONITOR" => "MONITOR",
        "WATCH" => "WATCH",
        "SILENCE" => "SILENCE",
        "GLOBOPS" => "GLOBOPS",
        "OPERWALL" => "OPERWALL",
        "MAP" => "MAP",
        "MARKREAD" => "MARKREAD",
        "REDACT" => "REDACT",
        "RENAME" => "RENAME",
        "OPER" => "OPER",
        "WALLOPS" => "WALLOPS",
        "KILL" => "KILL",
        "KLINE" => "KLINE",
        "UNKLINE" => "UNKLINE",
        "GLINE" => "GLINE",
        "UNGLINE" => "UNGLINE",
        "DLINE" => "DLINE",
        "UNDLINE" => "UNDLINE",
        "CHGHOST" => "CHGHOST",
        "REHASH" => "REHASH",
        "CONNECT" => "CONNECT",
        "SQUIT" => "SQUIT",
        "CHATHISTORY" => "CHATHISTORY",
        "METADATA" => "METADATA",
        "LIST" => "LIST",
        "LUSERS" => "LUSERS",
        "MOTD" => "MOTD",
        "VERSION" => "VERSION",
        "ISUPPORT" => "ISUPPORT",
        "TIME" => "TIME",
        "ADMIN" => "ADMIN",
        "INFO" => "INFO",
        "LINKS" => "LINKS",
        "HELP" => "HELP",
        "WHOWAS" => "WHOWAS",
        "STATS" => "STATS",
        "KNOCK" => "KNOCK",
        "DIE" => "DIE",
        "SERVICE" => "SERVICE",
        "SERVLIST" => "SERVLIST",
        "SQUERY" => "SQUERY",
        "TRACE" => "TRACE",
        "RESTART" => "RESTART",
        "SUMMON" => "SUMMON",
        "USERS" => "USERS",
        _ => "other",
    }
}

/// Route a parsed message to its handler.
/// Work a command must await before [`dispatch`] runs it: `REGISTER` and
/// `RENAME` of a channel wait (briefly, without blocking a runtime thread)
/// for an erasure of that name's earlier history that is still queued.
/// Every check of the command runs after this, in [`dispatch`].
pub async fn settle(server: &state::Server, msg: &Message<'_>) {
    let Command::Named(name) = msg.command else {
        return;
    };
    let mut buf = [0u8; 32];
    if !matches!(upper_verb(name, &mut buf), Some("REGISTER" | "RENAME")) {
        return;
    }
    let Some(&target) = msg.params.as_slice().first() else {
        return;
    };
    if !server.is_channel(target) {
        return;
    }
    let folded = server.fold(target);
    if server.history.erase_pending(&folded) {
        server.history.settle_erasure(&folded, ERASE_WAIT).await;
    }
}

pub fn dispatch(session: &mut Session, msg: &Message<'_>) {
    let Command::Named(name) = msg.command else {
        // Clients do not send numerics — but receiving one still counts as
        // traffic, so it closes the WEBIRC first-command window below.
        session.first_command_received = true;
        return;
    };
    let params = msg.params.as_slice();
    let mut verb_buf = [0u8; 32];
    let upper = upper_verb(name, &mut verb_buf);

    // WEBIRC must be the very first command on the connection; cmd_webirc
    // enforces that contract (and marks the connection itself). Every other
    // command — known, unknown, or numeric — closes the window structurally
    // here, so no dispatch arm can forget to.
    if upper == Some("WEBIRC") {
        return session.cmd_webirc(params);
    }
    session.first_command_received = true;

    // Commands allowed before (and after) registration.
    match upper {
        Some("CAP") => return session.cmd_cap(params),
        Some("AUTHENTICATE") => return session.cmd_authenticate(params),
        Some("PASS") => return session.cmd_pass(params),
        Some("NICK") => return session.cmd_nick(params),
        Some("USER") => return session.cmd_user(params),
        Some("PING") => return session.cmd_ping(params),
        // A PONG needs no reply; simply having been read already reset the
        // connection's idle timer (see `crate::connection`).
        Some("PONG") => return,
        Some("QUIT") => return session.cmd_quit(params),
        // RFC 2812 service registration (instead of NICK/USER).
        Some("SERVICE") => return session.cmd_service(params),
        // draft/account-registration advertises `before-connect`: account
        // registration and verification work during the handshake.
        Some("REGISTER") => return session.cmd_register(params),
        Some("VERIFY") => return session.cmd_verify(params),
        // draft/pre-away: a client that negotiated the cap may set its AWAY
        // status before registration completes (bouncers/multi-connection).
        Some("AWAY") if session.entry.caps().has(Cap::PreAway) => {
            return session.cmd_away(params);
        }
        // draft/extended-isupport: the `ISUPPORT` list on request during
        // the handshake for a client that negotiated the cap (once
        // registered, it goes through batch validation below like any
        // other command).
        Some("ISUPPORT")
            if !session.registered && session.entry.caps().has(Cap::ExtendedIsupport) =>
        {
            session.send_isupport();
            session.isupport_sent = true;
            return;
        }
        _ => {}
    }

    if !session.registered {
        session.numeric(ERR_NOTREGISTERED, &[], Some("You have not registered"));
        return;
    }

    // A service is not a user: only a small command set applies to it.
    if session.is_service && !upper.is_some_and(rfc2812::service_may_use) {
        session.numeric(
            ERR_NOPRIVILEGES,
            &[name],
            Some("Services may not use this command"),
        );
        return;
    }

    // Absorb messages belonging to an in-progress draft/multiline batch.
    if session.try_multiline_accumulate(msg) {
        return;
    }

    match upper {
        Some("ISUPPORT") => {
            session.send_isupport();
            session.isupport_sent = true;
        }
        Some("BATCH") => session.cmd_batch(params, client_tag_string(msg)),
        Some("ACCOUNT") => session.cmd_account(params),
        Some("SEARCH") => session.cmd_search(params),
        Some("CALL") => session.cmd_call(params),
        Some("KEYS") => session.cmd_keys(params),
        Some("WEBPUSH") => session.cmd_webpush(params),
        Some("JOIN") => session.cmd_join(params),
        Some("PART") => session.cmd_part(params),
        // Client-only tags ride along with the message across servers, so they
        // are lifted out of the raw frame here.
        Some("PRIVMSG") => session.cmd_message(params, false, client_tag_string(msg)),
        Some("NOTICE") => session.cmd_message(params, true, client_tag_string(msg)),
        Some("TAGMSG") => session.cmd_tagmsg(msg),
        Some("NAMES") => session.cmd_names(params),
        Some("WHO") => session.cmd_who(params),
        Some("WHOIS") => session.cmd_whois(params),
        Some("USERHOST") => session.cmd_userhost(params),
        Some("ISON") => session.cmd_ison(params),
        Some("TOPIC") => session.cmd_topic(params),
        Some("MODE") => session.cmd_mode(params),
        Some("AWAY") => session.cmd_away(params),
        Some("SETNAME") => session.cmd_setname(params),
        Some("KICK") => session.cmd_kick(params),
        Some("INVITE") => session.cmd_invite(params),
        Some("MONITOR") => session.cmd_monitor(params),
        // WATCH is the older spelling of MONITOR; accepted so legacy clients
        // get presence notifications instead of ERR_UNKNOWNCOMMAND.
        Some("WATCH") => session.cmd_watch(params),
        Some("SILENCE") => session.cmd_silence(params),
        Some("GLOBOPS") | Some("OPERWALL") => session.cmd_globops(params),
        Some("MAP") => session.cmd_map(),
        Some("MARKREAD") => session.cmd_markread(params),
        Some("REDACT") => session.cmd_redact(params),
        Some("RENAME") => session.cmd_rename(params),
        Some("OPER") => session.cmd_oper(params),
        Some("WALLOPS") => session.cmd_wallops(params),
        Some("KILL") => session.cmd_kill(params),
        Some("KLINE") => session.cmd_kline(params),
        Some("UNKLINE") => session.cmd_unkline(params),
        // G-Lines are network-wide: applied locally like a K-Line, then
        // propagated to every linked server.
        Some("GLINE") => session.cmd_gline(params),
        Some("UNGLINE") => session.cmd_ungline(params),
        Some("DLINE") => session.cmd_dline(params),
        Some("UNDLINE") => session.cmd_undline(params),
        Some("CHGHOST") => session.cmd_chghost(params),
        Some("REHASH") => session.cmd_rehash(),
        Some("CONNECT") => session.cmd_connect(params),
        Some("SQUIT") => session.cmd_squit(params),
        Some("CHATHISTORY") => session.cmd_chathistory(params),
        Some("METADATA") => session.cmd_metadata(params),
        Some("LIST") => session.cmd_list(params),
        Some("LUSERS") => session.send_lusers(),
        Some("MOTD") => session.send_motd(),
        Some("VERSION") => session.cmd_version(),
        Some("TIME") => session.cmd_time(),
        Some("ADMIN") => session.cmd_admin(),
        Some("INFO") => session.cmd_info(),
        Some("LINKS") => session.cmd_links(),
        Some("HELP") => session.cmd_help(params),
        Some("WHOWAS") => session.cmd_whowas(params),
        Some("STATS") => session.cmd_stats(params),
        Some("KNOCK") => session.cmd_knock(params),
        Some("DIE") => session.cmd_die(),
        Some("RESTART") => session.cmd_restart(),
        Some("TRACE") => session.cmd_trace(params),
        Some("SERVLIST") => session.cmd_servlist(params),
        Some("SQUERY") => session.cmd_squery(params),
        Some("SUMMON") => session.cmd_summon(),
        Some("USERS") => session.cmd_users(),
        _ => session.numeric(ERR_UNKNOWNCOMMAND, &[name], Some("Unknown command")),
    }
}

/// The `HELP` index: one entry per user-visible command, first line is the
/// usage synopsis. Kept in dispatch order of `dispatch` above.
static HELP_TOPICS: &[(&str, &[&str])] = &[
    (
        "CAP",
        &["CAP LS|REQ|END [args]", "IRCv3 capability negotiation."],
    ),
    (
        "AUTHENTICATE",
        &[
            "AUTHENTICATE <mechanism|payload>",
            "SASL login (PLAIN, EXTERNAL, SCRAM-SHA-256).",
        ],
    ),
    (
        "PASS",
        &[
            "PASS <password>",
            "Connection password (before registration).",
        ],
    ),
    ("NICK", &["NICK <nickname>", "Set or change your nickname."]),
    (
        "USER",
        &["USER <user> 0 * :<realname>", "Complete registration."],
    ),
    (
        "PING",
        &["PING <token>", "Keepalive; the server replies with PONG."],
    ),
    ("QUIT", &["QUIT [:<reason>]", "Disconnect from the server."]),
    (
        "JOIN",
        &[
            "JOIN <#chan>[,<#chan>] [key[,key]]",
            "Join one or more channels.",
        ],
    ),
    (
        "PART",
        &[
            "PART <#chan>[,<#chan>] [:<reason>]",
            "Leave one or more channels.",
        ],
    ),
    (
        "PRIVMSG",
        &[
            "PRIVMSG <target>[,<target>] :<text>",
            "Send a message to a user or channel.",
        ],
    ),
    (
        "NOTICE",
        &[
            "NOTICE <target> :<text>",
            "Send a notice (never auto-replied).",
        ],
    ),
    (
        "TAGMSG",
        &[
            "TAGMSG <target>",
            "Send a tags-only message (message-tags).",
        ],
    ),
    (
        "NAMES",
        &["NAMES <#chan>", "List the members of a channel."],
    ),
    (
        "WHO",
        &[
            "WHO <mask> [flags[%fields]]",
            "List users matching a mask (WHOX supported).",
        ],
    ),
    ("WHOIS", &["WHOIS <nick>", "Details about a user."]),
    (
        "WHOWAS",
        &[
            "WHOWAS <nick> [count]",
            "Recently-departed identities for a nick.",
        ],
    ),
    (
        "USERHOST",
        &[
            "USERHOST <nick> [nick ...]",
            "Compact user@host info for up to 5 nicks.",
        ],
    ),
    (
        "ISON",
        &[
            "ISON <nick> [nick ...]",
            "Which of the given nicks are online.",
        ],
    ),
    (
        "TOPIC",
        &["TOPIC <#chan> [:<text>]", "Show or set a channel topic."],
    ),
    (
        "MODE",
        &[
            "MODE <target> [modes] [args]",
            "Show or change user/channel modes.",
        ],
    ),
    (
        "AWAY",
        &["AWAY [:<message>]", "Set or clear your away status."],
    ),
    (
        "SETNAME",
        &[
            "SETNAME :<realname>",
            "Change your real name (IRCv3 setname).",
        ],
    ),
    (
        "KICK",
        &[
            "KICK <#chan> <nick> [:<reason>]",
            "Remove a user from a channel.",
        ],
    ),
    (
        "INVITE",
        &[
            "INVITE [<nick> <#chan>]",
            "Invite a user; no arguments lists your invitations.",
        ],
    ),
    (
        "KNOCK",
        &[
            "KNOCK <#chan>",
            "Ask the operators of an invite-only channel for an invite.",
        ],
    ),
    (
        "MONITOR",
        &[
            "MONITOR +|-|C|L|S [targets]",
            "Track when nicks come on/offline.",
        ],
    ),
    (
        "WATCH",
        &[
            "WATCH [+nick|-nick|C|L|S]...",
            "Presence notifications (the legacy spelling of MONITOR).",
        ],
    ),
    (
        "SILENCE",
        &[
            "SILENCE [+mask|-mask]",
            "Personal ignore list: private messages from a mask are dropped.",
        ],
    ),
    ("MAP", &["MAP", "The network as a tree of servers."]),
    (
        "MARKREAD",
        &[
            "MARKREAD <target> [timestamp=...]",
            "Get or set your read marker (draft/read-marker).",
        ],
    ),
    (
        "REDACT",
        &[
            "REDACT <target> <msgid> [:<reason>]",
            "Delete a sent message from history (draft/message-redaction).",
        ],
    ),
    (
        "RENAME",
        &[
            "RENAME <#old> <#new> [:<reason>]",
            "Rename a channel in place (draft/channel-rename).",
        ],
    ),
    (
        "LIST",
        &[
            "LIST [filters]",
            "List channels (ELIST: >n, <n, C/T comparators, masks).",
        ],
    ),
    ("LUSERS", &["LUSERS", "User / channel / server counts."]),
    ("MOTD", &["MOTD", "The message of the day."]),
    (
        "VERSION",
        &["VERSION", "Server version and ISUPPORT tokens."],
    ),
    (
        "ISUPPORT",
        &["ISUPPORT", "The ISUPPORT (005) tokens of this server."],
    ),
    ("TIME", &["TIME", "Server local time."]),
    ("ADMIN", &["ADMIN", "Administrative contact info."]),
    ("INFO", &["INFO", "About this server."]),
    ("LINKS", &["LINKS", "The servers of this network."]),
    (
        "STATS",
        &[
            "STATS u|o|k|d",
            "Server statistics (most letters are operator-only).",
        ],
    ),
    ("HELP", &["HELP [topic]", "This help."]),
    (
        "BATCH",
        &[
            "BATCH +|-<ref> <type>",
            "Client-initiated batches (draft/multiline).",
        ],
    ),
    (
        "REGISTER",
        &[
            "REGISTER <account|#chan> ...",
            "Register an account or channel.",
        ],
    ),
    (
        "SEARCH",
        &[
            "SEARCH <in=…;from=…;after=…;before=…;text=…;limit=…>",
            "Search message history (soju.im/search).",
        ],
    ),
    (
        "CALL",
        &[
            "CALL ICE|INFO|PRIVACY|START|JOIN|LEAVE|STATE|LIST|WHO|INVITE ...",
            "Voice/video calls (ferrix.chat/calls); moderators: KICK|BAN|UNBAN|MUTE|UNMUTE|END.",
        ],
    ),
    (
        "KEYS",
        &[
            "KEYS PUBLISH|PREKEYS|DEVICES|FETCH|REMOVE ...",
            "The end-to-end encryption key directory (ferrix.chat/e2ee).",
        ],
    ),
    (
        "WEBPUSH",
        &[
            "WEBPUSH REGISTER <endpoint> <keys> | UNREGISTER <endpoint>",
            "Web Push notifications for direct messages and mentions (draft/webpush).",
        ],
    ),
    (
        "VERIFY",
        &[
            "VERIFY <account> <code>",
            "Confirm a registration or e-mail change with the code you were sent.",
        ],
    ),
    (
        "ACCOUNT",
        &[
            "ACCOUNT INFO|PASSWORD|CERT|EMAIL|DROP …",
            "Manage your account: PASSWORD <old> <new>, CERT ADD [fp]|DEL <fp>|LIST, EMAIL <addr|*>, DROP <password>. Operators: ACCOUNT SET <account> …",
        ],
    ),
    (
        "CHATHISTORY",
        &[
            "CHATHISTORY <subcmd> <target> ...",
            "Play back message history.",
        ],
    ),
    (
        "METADATA",
        &[
            "METADATA <target> GET|SET|LIST|CLEAR ...",
            "User/channel metadata.",
        ],
    ),
    (
        "OPER",
        &["OPER <name> <password>", "Become an IRC operator."],
    ),
    (
        "WALLOPS",
        &["WALLOPS :<text>", "Operator broadcast to +w users."],
    ),
    (
        "GLOBOPS",
        &[
            "GLOBOPS :<text>",
            "Operator broadcast, marked [GLOBOPS] (oper only).",
        ],
    ),
    (
        "KILL",
        &[
            "KILL <nick>[,<nick>] [:<reason>]",
            "Operator: forcibly disconnect users.",
        ],
    ),
    (
        "KLINE",
        &[
            "KLINE <mask> [:<reason>]",
            "Operator: ban a nick!user@host mask.",
        ],
    ),
    ("UNKLINE", &["UNKLINE <mask>", "Operator: remove a K-Line."]),
    (
        "GLINE",
        &["GLINE <mask> [:<reason>]", "Operator: network-wide ban."],
    ),
    ("UNGLINE", &["UNGLINE <mask>", "Operator: remove a G-Line."]),
    (
        "DLINE",
        &[
            "DLINE <ip-mask> [:<reason>]",
            "Operator: ban connections by IP.",
        ],
    ),
    (
        "UNDLINE",
        &["UNDLINE <ip-mask>", "Operator: remove a D-Line."],
    ),
    (
        "CHGHOST",
        &[
            "CHGHOST <nick> <newhost>",
            "Operator: change a user's displayed host.",
        ],
    ),
    ("REHASH", &["REHASH", "Operator: reload the configuration."]),
    (
        "CONNECT",
        &[
            "CONNECT <name>",
            "Operator: link to a configured peer at runtime.",
        ],
    ),
    (
        "SQUIT",
        &[
            "SQUIT <server> [:reason]",
            "Operator: disconnect a directly-linked peer.",
        ],
    ),
    ("DIE", &["DIE", "Operator: shut the server down."]),
    (
        "RESTART",
        &[
            "RESTART",
            "Operator: shut down gracefully and re-execute the server.",
        ],
    ),
    (
        "TRACE",
        &[
            "TRACE [<server|nick>]",
            "This server's connections and links (details for operators).",
        ],
    ),
    (
        "SERVICE",
        &[
            "SERVICE <name> * <distribution> <type> * :<info>",
            "Register as an RFC 2812 service (needs a [[services]] entry).",
        ],
    ),
    (
        "SERVLIST",
        &["SERVLIST [<mask> [<type>]]", "List the network's services."],
    ),
    (
        "SQUERY",
        &["SQUERY <service> :<text>", "Send a message to a service."],
    ),
];

/// One `LIST` filter token (advertised as `ELIST=CMNTU`).
enum ListFilter {
    /// `>n` — more than n members.
    MinUsers(usize),
    /// `<n` — fewer than n members.
    MaxUsers(usize),
    /// `C<n` — created within the last n minutes.
    CreatedWithin(u64),
    /// `C>n` — created more than n minutes ago.
    CreatedBefore(u64),
    /// `T<n` — topic changed within the last n minutes.
    TopicWithin(u64),
    /// `T>n` — topic changed more than n minutes ago.
    TopicBefore(u64),
    /// A channel-name glob.
    Mask(String),
    /// `!mask` — name must not match the glob.
    NotMask(String),
}

/// Parse one `LIST` filter token; anything that is not a well-formed
/// comparator is treated as a channel-name mask.
fn parse_list_filter(token: &str) -> ListFilter {
    let parsed = match token.split_at_checked(1) {
        Some((">", n)) => n.parse().ok().map(ListFilter::MinUsers),
        Some(("<", n)) => n.parse().ok().map(ListFilter::MaxUsers),
        Some(("!", mask)) if !mask.is_empty() => Some(ListFilter::NotMask(mask.to_owned())),
        Some(("C" | "c", rest)) => match rest.split_at_checked(1) {
            Some(("<", n)) => n.parse().ok().map(ListFilter::CreatedWithin),
            Some((">", n)) => n.parse().ok().map(ListFilter::CreatedBefore),
            _ => None,
        },
        Some(("T" | "t", rest)) => match rest.split_at_checked(1) {
            Some(("<", n)) => n.parse().ok().map(ListFilter::TopicWithin),
            Some((">", n)) => n.parse().ok().map(ListFilter::TopicBefore),
            _ => None,
        },
        _ => None,
    };
    parsed.unwrap_or_else(|| ListFilter::Mask(token.to_owned()))
}

/// A parsed WHOX request: which fields to return and an optional query type
/// token echoed back in the `t` field.
struct WhoxRequest {
    fields: String,
    querytype: Option<String>,
}

/// One WHO result row, unified across local clients and users on linked
/// servers so the legacy (352) and WHOX (354) renderers cannot drift.
struct WhoRow {
    nick: String,
    user: String,
    host: String,
    /// The real IP, only when the requester may see it (`None` renders as the
    /// WHOX hidden-IP sentinel).
    ip: Option<String>,
    server: String,
    realname: String,
    away: bool,
    oper: bool,
    /// Umode `+B` (bot-mode): renders the `BOT` ISUPPORT character in WHO flags.
    bot: bool,
    account: Option<String>,
    idle: u64,
    hops: u32,
    prefix: MemberPrefix,
}

impl WhoRow {
    /// The WHO status field: `H`/`G` (here/gone), then `*` (oper), the bot-mode
    /// character (`+B`), and finally any channel prefixes (`@`/`+`).
    fn flags(&self, multi: bool) -> String {
        let mut f = String::with_capacity(4);
        f.push(if self.away { 'G' } else { 'H' });
        if self.oper {
            f.push('*');
        }
        if self.bot {
            f.push(BOT_UMODE);
        }
        f.push_str(&self.prefix.render(multi));
        f
    }
}

/// Parse a WHO second parameter of the form `<flags>%<fields>[,<querytype>]`.
/// Returns `None` when there is no `%` (i.e. a legacy WHO).
fn parse_whox(flags: &str) -> Option<WhoxRequest> {
    let pct = flags.find('%')?;
    let after = &flags[pct + 1..];
    let (fields, querytype) = match after.split_once(',') {
        Some((f, q)) => (f.to_owned(), Some(q.to_owned())),
        None => (after.to_owned(), None),
    };
    Some(WhoxRequest { fields, querytype })
}

/// Render a client's active user modes as `+…` (for `RPL_UMODEIS`).
fn render_user_modes(d: &state::ClientData) -> String {
    let mut s = String::from("+");
    if d.invisible {
        s.push('i');
    }
    if d.oper {
        s.push('o');
    }
    if d.wallops {
        s.push('w');
    }
    if d.bot {
        s.push(BOT_UMODE);
    }
    s
}

use crate::history::pair_key;

/// Parse a `chathistory` point selector: `*`, `timestamp=…`, or `msgid=…`.
fn parse_selector(token: &str) -> Option<Selector> {
    if token == "*" {
        return Some(Selector::Latest);
    }
    if let Some(ts) = token.strip_prefix("timestamp=") {
        return state::parse_server_time(ts).map(Selector::Timestamp);
    }
    token
        .strip_prefix("msgid=")
        .map(|id| Selector::MsgId(id.to_owned()))
}

/// Render a stored history message for a recipient, with `@batch`/`@time`/
/// `@msgid`/`@account` tags per capability.
fn render_stored(message: &StoredMessage, caps: CapSet, batch_ref: Option<&str>) -> Bytes {
    render_stored_line(message, caps, batch_ref, &message.text, true, false)
}

/// [`render_stored`] for one line of a stored message: `text` in place of
/// its text (a PRIVMSG/NOTICE line of a multiline message), with or without
/// its msgid, and with `draft/multiline-concat` when `concat`.
fn render_stored_line(
    message: &StoredMessage,
    caps: CapSet,
    batch_ref: Option<&str>,
    text: &str,
    with_msgid: bool,
    concat: bool,
) -> Bytes {
    let mut out = String::with_capacity(text.len() + 96);
    let mut wrote = false;
    let sep = |out: &mut String, w: &mut bool| {
        out.push(if *w { ';' } else { '@' });
        *w = true;
    };
    if let Some(reference) = batch_ref {
        sep(&mut out, &mut wrote);
        out.push_str("batch=");
        out.push_str(reference);
    }
    if concat {
        sep(&mut out, &mut wrote);
        out.push_str("draft/multiline-concat");
    }
    if caps.has(Cap::ServerTime) {
        sep(&mut out, &mut wrote);
        out.push_str("time=");
        out.push_str(&state::format_server_time(message.time_ms));
    }
    if with_msgid && caps.has(Cap::MessageTags) {
        sep(&mut out, &mut wrote);
        out.push_str("msgid=");
        out.push_str(&message.msgid);
    }
    if let Some(account) = &message.account
        && caps.has(Cap::AccountTag)
    {
        sep(&mut out, &mut wrote);
        out.push_str("account=");
        out.push_str(account);
    }
    // A stored TAGMSG keeps its client-only tags (they are the message).
    if message.kind == MessageKind::Tagmsg && caps.has(Cap::MessageTags) && !message.text.is_empty()
    {
        sep(&mut out, &mut wrote);
        out.push_str(&message.text);
    }
    if wrote {
        out.push(' ');
    }
    out.push(':');
    out.push_str(&message.source);
    out.push(' ');
    out.push_str(message.kind.command());
    match message.kind {
        // `:source PRIVMSG/NOTICE/PART/TOPIC <target> :<text>` (PART keeps an
        // empty trailing reason — harmless and shape-stable).
        MessageKind::PrivMsg | MessageKind::Notice => {
            out.push(' ');
            out.push_str(&message.target);
            out.push_str(" :");
            out.push_str(text);
        }
        MessageKind::Part | MessageKind::Topic => {
            out.push(' ');
            out.push_str(&message.target);
            out.push_str(" :");
            out.push_str(&message.text);
        }
        // `:source JOIN <target>` / `:source TAGMSG <target>`
        MessageKind::Join | MessageKind::Tagmsg => {
            out.push(' ');
            out.push_str(&message.target);
        }
        // `:source QUIT :<reason>` / `:source NICK :<newnick>`
        MessageKind::Quit | MessageKind::Nick => {
            out.push_str(" :");
            out.push_str(&message.text);
        }
        // `:source KICK <target> <victim> :<reason>` (text = `victim reason`)
        MessageKind::Kick => {
            let (victim, reason) = message
                .text
                .split_once(' ')
                .unwrap_or((message.text.as_str(), ""));
            out.push(' ');
            out.push_str(&message.target);
            out.push(' ');
            out.push_str(victim);
            out.push_str(" :");
            out.push_str(reason);
        }
        // `:source MODE <target> <flags> [args…]` (text is already wire-form)
        MessageKind::Mode => {
            out.push(' ');
            out.push_str(&message.target);
            out.push(' ');
            out.push_str(&message.text);
        }
    }
    out.push_str("\r\n");
    Bytes::from(out)
}

/// A STATUSMSG target (`@#chan`, `+#chan`) split into whether only ops
/// (`Some(true)`) or ops and voiced (`Some(false)`) get it, and the channel.
fn split_status<'a>(server: &state::Server, target: &'a str) -> (Option<bool>, &'a str) {
    match target.split_at_checked(1) {
        Some(("@", rest)) if server.is_channel(rest) => (Some(true), rest),
        Some(("+", rest)) if server.is_channel(rest) => (Some(false), rest),
        _ => (None, target),
    }
}

/// The lines of a stored PRIVMSG/NOTICE that does not fit one IRC line: a
/// multiline message (its text holds line feeds) or, defensively, one too
/// long for a line. Each line is `(text, concat)`: a piece cut from a line
/// too long for the wire continues it (`draft/multiline-concat`). `None`
/// for a message that is one line.
fn stored_lines(message: &StoredMessage) -> Option<Vec<(&str, bool)>> {
    if !message.kind.is_message() {
        return None;
    }
    let max = crate::history::line_text_max(
        message.source.len(),
        message.kind.command(),
        message.target.len(),
    );
    if !message.text.contains('\n') && message.text.len() <= max.max(crate::history::MIN_PIECE) {
        return None;
    }
    Some(crate::history::text_pieces(&message.text, max))
}

/// Re-serialize a message's client-only (`+`-prefixed) tags into the compact
/// `key=value;key2` form used for delivery and S2S relay. `None` when the
/// message carries none.
fn client_tag_string(msg: &Message<'_>) -> Option<String> {
    let mut out = String::new();
    for tag in msg.tags.iter() {
        if !tag.key.starts_with('+') {
            continue;
        }
        if !out.is_empty() {
            out.push(';');
        }
        out.push_str(tag.key);
        if let Some(value) = &tag.value {
            out.push('=');
            out.push_str(&ferrix_protocol::tags::escape_value(value));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Whether a host name a `WEBIRC` gateway reports is a plain DNS name (or
/// an address) that is safe to put into a `nick!user@host` mask.
fn webirc_hostname_ok(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with([':', '-', '.'])
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

/// The username part of a `nick!user@host` mask from a client's `USER`:
/// at most 10 characters from a conservative set. A `@`, `!` or wildcard
/// there would let a client shape its own mask (`~x@staff.example@host`)
/// and confuse everyone who splits it; control and formatting characters
/// would disguise it. Nothing usable left gives `user`.
fn sanitize_username(raw: &str) -> String {
    let name: String = raw
        .chars()
        .filter(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_' | '.' | '[' | ']' | '{' | '}' | '|' | '^' | '`')
        })
        .take(10)
        .collect();
    if name.is_empty() {
        "user".to_owned()
    } else {
        name
    }
}

/// Minimum time between two delivered `KNOCK`s on one channel.
pub(crate) const KNOCK_DELAY_MS: u64 = 30_000;

/// Whether a ban keeps this sender from speaking in a channel: it matches a
/// `+b` mask, no `+e` exception, and the sender holds neither op nor voice
/// there.
fn banned_from_speaking(
    data: &state::ChannelData,
    member: Option<&state::Member>,
    hostmask: &str,
    account: Option<&str>,
) -> bool {
    !member.is_some_and(|m| m.prefix.op || m.prefix.voice)
        && data.is_banned(hostmask, account)
        && !data.is_excepted(hostmask, account)
}

/// Limits advertised in `RPL_ISUPPORT` and enforced here, so what the server
/// promises and what it accepts cannot drift (see `Session::send_isupport`).
/// Mode changes applied per `MODE` command (`MODES=6`).
pub(crate) const MAX_MODE_CHANGES: usize = 6;
/// Topic length in characters (`TOPICLEN`).
pub(crate) const MAX_TOPIC_LEN: usize = 390;
/// Kick-reason length in characters (`KICKLEN`).
pub(crate) const MAX_KICK_LEN: usize = 300;
/// Away-message length in characters (`AWAYLEN`).
pub(crate) const MAX_AWAY_LEN: usize = 200;
/// Realname length in characters (`NAMELEN`): `USER` truncates to it,
/// `SETNAME` refuses a longer one (`FAIL SETNAME INVALID_REALNAME`).
pub(crate) const MAX_REALNAME_LEN: usize = 150;
/// `SETNAME` changes allowed per [`SETNAME_WINDOW`]; more are refused with
/// `FAIL SETNAME CANNOT_CHANGE_REALNAME` (each change reaches every
/// co-member, so an unthrottled loop floods whole channels).
pub(crate) const SETNAME_BURST: usize = 5;
/// The window [`SETNAME_BURST`] counts over.
pub(crate) const SETNAME_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
/// IRCv3 bot-mode user-mode letter, advertised as `ISUPPORT BOT=B` and enforced
/// here (`MODE <nick> +B`), so the advertisement cannot drift from behaviour.
pub(crate) const BOT_UMODE: char = 'B';

/// Truncate `text` to at most `max` characters (never splitting a UTF-8
/// codepoint), as the advertised `*LEN` tokens promise.
pub(crate) fn truncate_chars(text: &str, max: usize) -> &str {
    match text.char_indices().nth(max) {
        Some((end, _)) => &text[..end],
        None => text,
    }
}

/// Tell `owner`'s co-members (and `owner`) subscribed to `key` that it
/// changed.
fn announce_user_metadata(
    server: &state::Server,
    owner: &Arc<ClientEntry>,
    key: &str,
    value: Option<&str>,
) {
    let mut line = Line::server(&server.info.name)
        .command("METADATA")
        .param(&owner.nick())
        .param(key)
        .param("*");
    if let Some(value) = value {
        line = line.trailing(value);
    }
    let bytes = line.build();
    let deliver_to = |entry: &Arc<ClientEntry>| {
        let subscribed = entry.data.lock().metadata_subs.contains(key);
        if subscribed && entry.caps().has(Cap::Metadata) {
            entry.send(bytes.clone());
        }
    };
    let mut seen: HashSet<u64> = HashSet::new();
    let channels = owner.data.lock().channels.clone();
    for folded in &channels {
        if let Some(channel) = server.find_channel(folded) {
            // +q/+a hide members from each other: no metadata through them.
            if channel_hides_members(&channel) {
                continue;
            }
            for (entry, _) in channel.member_snapshot() {
                if seen.insert(entry.id) {
                    deliver_to(&entry);
                }
            }
        }
    }
    if seen.insert(owner.id) {
        deliver_to(owner);
    }
}

/// Account-bound profile keys: `draft/metadata-2` user metadata that is
/// saved on the account, restored at login and shown in `WHOIS`.
pub mod profile {
    /// The profile keys, in `WHOIS` order.
    pub const KEYS: &[&str] = &[
        "display-name",
        "pronouns",
        "status",
        "bio",
        "homepage",
        "location",
        "timezone",
        "avatar",
        "color",
    ];

    /// The keys `WHOIS` shows, with their labels.
    pub const WHOIS: &[(&str, &str)] = &[
        ("display-name", "display name"),
        ("pronouns", "pronouns"),
        ("status", "status"),
        ("homepage", "homepage"),
        ("location", "location"),
        ("timezone", "time zone"),
    ];

    /// Whether `key` is saved on the account.
    #[must_use]
    pub fn is_profile_key(key: &str) -> bool {
        KEYS.contains(&key)
    }

    /// Check a profile value (other keys are only length-checked by the
    /// caller).
    ///
    /// # Errors
    ///
    /// Why the value is refused.
    pub fn validate(key: &str, value: &str) -> Result<(), &'static str> {
        let max = match key {
            "bio" => 300,
            "avatar" | "homepage" => 256,
            "status" => 128,
            "display-name" | "location" | "timezone" => 64,
            "pronouns" => 32,
            "color" => 7,
            _ => return Ok(()),
        };
        if value.chars().any(char::is_control) {
            return Err("Control characters are not allowed");
        }
        if value.chars().count() > max {
            return Err("Value too long");
        }
        match key {
            "avatar" if !value.starts_with("https://") => Err("The avatar must be an https:// URL"),
            "homepage" if !(value.starts_with("https://") || value.starts_with("http://")) => {
                Err("The homepage must be an http(s) URL")
            }
            "color"
                if !(value.len() == 7
                    && value.starts_with('#')
                    && value[1..].bytes().all(|b| b.is_ascii_hexdigit())) =>
            {
                Err("The colour must be #rrggbb")
            }
            _ => Ok(()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::validate;

        #[test]
        fn profile_values_are_checked() {
            assert!(validate("color", "#a1b2c3").is_ok());
            assert!(validate("color", "red").is_err());
            assert!(validate("avatar", "http://x/a.png").is_err());
            assert!(validate("avatar", "https://x/a.png").is_ok());
            assert!(validate("pronouns", "they/them").is_ok());
            assert!(validate("bio", &"x".repeat(301)).is_err());
            assert!(validate("status", &format!("bad{}", char::from(7))).is_err());
            assert!(validate("custom-key", "anything").is_ok());
        }
    }
}

/// Metadata limits (draft/metadata-2).
pub(crate) const MAX_METADATA_KEYS: usize = 20;
/// Maximum keys one client may subscribe to.
pub(crate) const MAX_METADATA_SUBS: usize = 20;
/// Maximum masks in one client's `SILENCE` list (advertised as `SILENCE=`).
pub(crate) const MAX_SILENCE_ENTRIES: usize = 32;
/// Most nicks one client may watch, with `MONITOR` and `WATCH` together
/// (advertised as `MONITOR=` and `WATCH=`).
pub(crate) const MONITOR_LIMIT: usize = 100;
const MAX_METADATA_KEY_LEN: usize = 32;
pub(crate) const MAX_METADATA_VALUE_LEN: usize = 300;

/// The outcome of a permitted `METADATA SET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataWrite {
    Done,
    /// A removal of a key that is not set.
    NotSet,
    LimitReached,
}

/// Is `key` a valid metadata key?
fn valid_metadata_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_METADATA_KEY_LEN
        && key.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'/')
        })
}

/// Set or unset a user's metadata key, respecting the key-count limit.
/// Profile keys live on the account and do not count against it (the
/// account's profile is always mirrored whole). Returns whether the change
/// was made.
fn apply_metadata(map: &mut HashMap<String, String>, key: &str, value: Option<&str>) -> bool {
    apply_metadata_with(map, key, value, true)
}

/// [`apply_metadata`] for a channel: every key counts against the limit.
fn apply_channel_metadata(
    map: &mut HashMap<String, String>,
    key: &str,
    value: Option<&str>,
) -> bool {
    apply_metadata_with(map, key, value, false)
}

fn apply_metadata_with(
    map: &mut HashMap<String, String>,
    key: &str,
    value: Option<&str>,
    profile_exempt: bool,
) -> bool {
    let exempt = |k: &str| profile_exempt && profile::is_profile_key(k);
    match value {
        Some(v) => {
            let others = map.keys().filter(|k| !exempt(k)).count();
            if exempt(key) || others < MAX_METADATA_KEYS || map.contains_key(key) {
                map.insert(key.to_owned(), v.to_owned());
                true
            } else {
                false
            }
        }
        None => {
            map.remove(key);
            true
        }
    }
}

/// Whether `key` may be a channel key (`+k`): 1–23 bytes, no spaces,
/// commas, colons or control characters (it travels as a middle parameter).
fn valid_channel_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 23
        && !key.starts_with(':')
        && !key
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ',')
}

/// Whether RFC 2811 hides a channel's members from each other (`+q` quiet,
/// `+a` anonymous), so nothing may announce who did what in it.
fn channel_hides_members(channel: &ChannelEntry) -> bool {
    let d = channel.data.lock();
    d.modes.quiet || d.modes.anonymous
}

/// Normalise a ban/K-Line mask to full `nick!user@host` glob form. Extended
/// bans (`~a:…`) and IP masks are left untouched.
pub fn normalize_ban_mask(mask: &str) -> String {
    if mask.starts_with('~') {
        return mask.to_owned();
    }
    if mask.contains('!') {
        if mask.contains('@') {
            mask.to_owned()
        } else {
            format!("{mask}@*")
        }
    } else if mask.contains('@') {
        format!("*!{mask}")
    } else {
        format!("{mask}!*@*")
    }
}

impl Session {
    // ----------------------------------------------------------------- CAP ---

    /// Bytes left for the capability list of a `CAP <target> <sub> * :…`
    /// line within the 512-byte limit.
    fn cap_line_budget(&self, target: &str, sub: &str) -> usize {
        let overhead = format!(":{} CAP {target} {sub} * :\r\n", self.server_name()).len();
        crate::cap::MAX_LINE.saturating_sub(overhead)
    }

    /// Send `CAP <target> <sub>` lines, marking all but the last with `*`
    /// (CAP 302 continuation).
    fn send_cap_lines(&self, target: &str, sub: &str, lines: &[String]) {
        let last = lines.len().saturating_sub(1);
        for (i, chunk) in lines.iter().enumerate() {
            let mut reply = Line::server(self.server_name())
                .command("CAP")
                .param(target)
                .param(sub);
            if i < last {
                reply = reply.param("*");
            }
            self.send(reply.trailing(chunk));
        }
    }

    fn cmd_cap(&mut self, params: &[&str]) {
        let Some(&sub) = params.first() else {
            return;
        };
        let target = self.nick_or_star();
        match sub.to_ascii_uppercase().as_str() {
            "LS" => {
                self.cap_negotiating = true;
                if params.get(1) == Some(&"302") {
                    self.cap_version = 302;
                    // CAP 302 implies cap-notify.
                    self.conn
                        .cap_notify
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
                let sts = self.sts_token();
                let mut line = cap::ls_line(
                    sts.as_deref(),
                    self.server.registration.email_required(),
                    |c| self.server.cap_available(c),
                );
                if self.server.passkeys.rp().is_some() {
                    let mechs = cap::SASL_MECHANISMS.join(",");
                    line = line.replace(
                        &format!("sasl={mechs}"),
                        &format!("sasl={}", self.sasl_mechanisms()),
                    );
                }
                if !self.server.registration.config().before_connect {
                    line = line.replace(
                        "draft/account-registration=before-connect,",
                        "draft/account-registration=",
                    );
                }
                if self.cap_version < 302 {
                    // Capability values are a 302 feature: older clients get
                    // bare names (and no `sts`, which is meaningless without
                    // its value).
                    line = line
                        .split(' ')
                        .map(|t| t.split('=').next().unwrap_or(t))
                        .filter(|t| *t != "sts")
                        .collect::<Vec<_>>()
                        .join(" ");
                }
                // Keep every reply within the 512-byte line limit: CAP 302
                // clients get continuation lines (`CAP * LS * :…`); older
                // clients get one line, shortened if it must be.
                let budget = self.cap_line_budget(&target, "LS");
                let lines = if self.cap_version >= 302 {
                    cap::split_ls(&line, budget)
                } else {
                    vec![cap::fit_ls(&line, budget)]
                };
                self.send_cap_lines(&target, "LS", &lines);
            }
            "LIST" => {
                // The enabled set is never trimmed: 302 clients get
                // continuation lines when it outgrows one line; older
                // clients (which know no continuation marker) get several
                // complete `CAP LIST` replies instead.
                let line = cap::list_line(self.caps());
                let lines = cap::split_ls(&line, self.cap_line_budget(&target, "LIST"));
                if self.cap_version >= 302 {
                    self.send_cap_lines(&target, "LIST", &lines);
                } else {
                    for chunk in lines {
                        self.send_cap_lines(&target, "LIST", &[chunk]);
                    }
                }
            }
            "REQ" => {
                self.cap_negotiating = true;
                let requested = params.get(1).copied().unwrap_or("");
                match cap::parse_req(requested) {
                    // A cap this server does not offer is as unknown as a
                    // misspelt one: the whole request is NAKed.
                    ReqParse::Ok(changes)
                        if changes
                            .iter()
                            .any(|(c, enable)| *enable && !self.server.cap_available(*c)) =>
                    {
                        self.send(
                            Line::server(self.server_name())
                                .command("CAP")
                                .param(&target)
                                .param("NAK")
                                .trailing(requested),
                        );
                    }
                    ReqParse::Ok(changes) => {
                        let mut caps = self.caps();
                        for (c, enable) in changes {
                            if enable {
                                caps.insert(c);
                            } else {
                                caps.remove(c);
                            }
                        }
                        self.conn.set_caps(caps);
                        // A multiclient user renders for all its connections.
                        self.entry.recompute_caps();
                        self.send(
                            Line::server(self.server_name())
                                .command("CAP")
                                .param(&target)
                                .param("ACK")
                                .trailing(requested),
                        );
                    }
                    ReqParse::Unknown => self.send(
                        Line::server(self.server_name())
                            .command("CAP")
                            .param(&target)
                            .param("NAK")
                            .trailing(requested),
                    ),
                }
            }
            "END" => {
                self.cap_negotiating = false;
                // draft/extended-isupport: deliver ISUPPORT during negotiation,
                // before RPL_WELCOME, for clients that asked for it early.
                if !self.registered && !self.isupport_sent && self.caps().has(Cap::ExtendedIsupport)
                {
                    self.send_isupport();
                    self.isupport_sent = true;
                }
                self.maybe_register();
            }
            other => self.numeric(ERR_INVALIDCAPCMD, &[other], Some("Invalid CAP subcommand")),
        }
    }

    // ------------------------------------------------------------ SASL / AUTH ---

    /// The SASL mechanisms on offer right now: the `sasl` capability's value.
    fn sasl_mechanisms(&self) -> String {
        let mut mechs = cap::SASL_MECHANISMS.join(",");
        if self.server.passkeys.rp().is_some() {
            mechs.push(',');
            mechs.push_str(cap::SASL_PASSKEY);
        }
        mechs
    }

    /// `RPL_SASLMECHS` (908), sent before `ERR_SASLFAIL` when a client asks
    /// for a mechanism the server does not offer.
    fn send_sasl_mechs(&self) {
        let mechs = self.sasl_mechanisms();
        self.numeric(
            RPL_SASLMECHS,
            &[&mechs],
            Some("are available SASL mechanisms"),
        );
    }

    fn cmd_authenticate(&mut self, params: &[&str]) {
        // During the pre-registration handshake a client may authenticate only
        // once. After registration, a client that negotiated `sasl` may
        // re-authenticate mid-session to switch to (or add) an account — the new
        // login replaces the old on success, while a failed attempt leaves the
        // existing login untouched (IRCv3 SASL 3.2 reauthentication).
        if !self.registered && self.account().is_some() {
            self.numeric(
                ERR_SASLALREADY,
                &[],
                Some("You have already authenticated using SASL"),
            );
            return;
        }
        if !self.caps().has(Cap::Sasl) {
            self.numeric(ERR_SASLFAIL, &[], Some("SASL authentication failed"));
            return;
        }
        let Some(&arg) = params.first() else {
            self.numeric(ERR_SASLFAIL, &[], Some("SASL authentication failed"));
            return;
        };
        if arg == "*" {
            self.sasl.reset();
            self.numeric(ERR_SASLABORTED, &[], Some("SASL authentication aborted"));
            return;
        }

        if self.sasl.mechanism.is_none() && !self.server.auth_throttle.allowed(self.auth_source()) {
            self.numeric(
                ERR_SASLFAIL,
                &[],
                Some("Too many failed authentication attempts, try again later"),
            );
            return;
        }
        match self.sasl.mechanism {
            None => match Mechanism::from_name(arg) {
                Some(Mechanism::WebAuthn) if self.server.passkeys.rp().is_none() => {
                    self.send_sasl_mechs();
                    self.numeric(ERR_SASLFAIL, &[], Some("SASL authentication failed"));
                }
                Some(mechanism) => {
                    self.sasl.mechanism = Some(mechanism);
                    if mechanism == Mechanism::Scram {
                        self.sasl.scram = ScramPhase::AwaitingClientFirst;
                    }
                    if mechanism == Mechanism::WebAuthn {
                        self.sasl.passkey = sasl::PasskeyPhase::AwaitingUser;
                    }
                    // Tell the client we are ready for the credential payload.
                    self.send(Line::bare().command("AUTHENTICATE").param("+"));
                }
                None => {
                    // SASL 3.1: tell the client which mechanisms do exist.
                    self.send_sasl_mechs();
                    self.numeric(ERR_SASLFAIL, &[], Some("SASL authentication failed"));
                }
            },
            Some(mechanism) => match self.sasl.push_chunk(arg) {
                ChunkResult::NeedMore => {}
                ChunkResult::TooLong => {
                    self.sasl.reset();
                    self.numeric(ERR_SASLTOOLONG, &[], Some("SASL message too long"));
                }
                ChunkResult::Invalid => {
                    self.sasl.reset();
                    self.numeric(ERR_SASLFAIL, &[], Some("SASL authentication failed"));
                }
                ChunkResult::Complete(data) => {
                    // Checked again for every payload, not just when the
                    // exchange starts: an exchange opened before the source
                    // was locked out must not reach the secret afterwards.
                    let ran = self.with_auth_slot(|this| match mechanism {
                        Mechanism::Scram => this.scram_step(&data),
                        Mechanism::WebAuthn => this.passkey_step(&data),
                        _ => this.finish_sasl(mechanism, &data),
                    });
                    if !ran {
                        self.sasl.reset();
                        self.numeric(
                            ERR_SASLFAIL,
                            &[],
                            Some("Too many failed authentication attempts, try again later"),
                        );
                    }
                }
            },
        }
    }

    fn finish_sasl(&mut self, mechanism: Mechanism, data: &[u8]) {
        self.sasl.reset();
        let mut busy = false;
        let result = match mechanism {
            Mechanism::Plain => sasl::decode_plain(data).and_then(|(_authz, authcid, password)| {
                let accounts = &self.server.accounts;
                match crate::authlimit::blocking(|| {
                    accounts.verify_login_checked(&authcid, &password)
                }) {
                    // A password admits the login only while it is still
                    // the account's (it may have changed, or the account
                    // been dropped and registered again, while it was
                    // hashed).
                    Ok(Ok((display, checked))) => checked
                        .is_none_or(|c| accounts.password_current(&authcid, &c))
                        .then_some(display),
                    Ok(Err(_)) => None,
                    Err(crate::authlimit::Busy) => {
                        busy = true;
                        None
                    }
                }
            }),
            Mechanism::External => {
                let requested = String::from_utf8_lossy(data);
                self.cert_fp
                    .as_ref()
                    .and_then(|fp| self.server.accounts.verify_fingerprint(&requested, fp).ok())
            }
            Mechanism::Scram | Mechanism::WebAuthn => None,
        };
        match result {
            Some(account) => self.sasl_success(&account),
            // Too many password checks at once: a temporary refusal that
            // costs no attempt (the slot is given back by the caller).
            None if busy => self.numeric(
                ERR_SASLFAIL,
                &[],
                Some("The server is busy, try again shortly"),
            ),
            None => self.auth_failed(),
        }
    }

    /// A SASL credential check failed: count it (per connection and per
    /// source network), answer `904`, and close a connection that keeps
    /// guessing.
    fn auth_failed(&mut self) {
        self.sasl.reset();
        self.note_auth_failure();
        self.numeric(ERR_SASLFAIL, &[], Some("SASL authentication failed"));
    }

    /// The address failed secrets are counted under: this connection's own,
    /// which behind a trusted WEBIRC gateway is the address the gateway
    /// reported (so one client's failures do not lock out everyone behind
    /// it), never that of the user an attached device became (multiclient).
    pub(crate) fn auth_source(&self) -> std::net::IpAddr {
        self.conn
            .data
            .lock()
            .real_ip
            .parse()
            .unwrap_or_else(|_| self.peer.ip())
    }

    /// Run `check`, which may verify a secret, holding a place in the
    /// source's failure window for its whole duration, so that parallel
    /// connections from one network cannot all pass the throttle before the
    /// first failure is recorded. A failure reported with
    /// [`Session::note_auth_failure`] keeps the place; otherwise it is given
    /// back. Returns `false` (and runs nothing) when the source is locked out.
    pub(crate) fn with_auth_slot(&mut self, check: impl FnOnce(&mut Self)) -> bool {
        let Some(slot) = self.server.auth_throttle.reserve(self.auth_source()) else {
            return false;
        };
        if let Some(previous) = self.auth_slot.replace(slot) {
            self.server.auth_throttle.release(previous);
        }
        check(self);
        if let Some(slot) = self.auth_slot.take() {
            self.server.auth_throttle.release(slot);
        }
        true
    }

    /// Count a failure in the source's window. A check run under
    /// [`Session::with_auth_slot`] already holds its place there: keeping that
    /// place is the failure.
    pub(crate) fn count_source_failure(&mut self) {
        if self.auth_slot.take().is_none() {
            self.server.auth_throttle.record_failure(self.auth_source());
        }
    }

    /// Count a failed credential check (SASL or `OPER`).
    fn note_auth_failure(&mut self) {
        /// Failed credential checks one connection may make.
        const MAX_AUTH_FAILURES: u8 = 3;
        self.count_source_failure();
        self.auth_failures = self.auth_failures.saturating_add(1);
        if self.auth_failures >= MAX_AUTH_FAILURES {
            self.quit = Some("Too many failed authentication attempts".to_owned());
        }
    }

    /// Drive the multi-step SCRAM-SHA-256 exchange.
    fn scram_step(&mut self, data: &[u8]) {
        let Ok(text) = std::str::from_utf8(data) else {
            self.sasl.reset();
            self.numeric(ERR_SASLFAIL, &[], Some("SASL authentication failed"));
            return;
        };
        match std::mem::take(&mut self.sasl.scram) {
            ScramPhase::AwaitingClientFirst => {
                let Some(nonce) = scram::random_nonce() else {
                    self.sasl.reset();
                    self.numeric(ERR_SASLFAIL, &[], Some("SASL authentication failed"));
                    return;
                };
                let accounts = &self.server.accounts;
                let server = &self.server;
                match scram::Exchange::start_folded(
                    text,
                    &nonce,
                    |name| server.fold(name),
                    |user| accounts.scram_lookup(user),
                ) {
                    Some((exchange, server_first)) => {
                        self.send(
                            Line::bare()
                                .command("AUTHENTICATE")
                                .param(&STANDARD.encode(server_first)),
                        );
                        self.sasl.scram = ScramPhase::AwaitingClientFinal(Box::new(exchange));
                    }
                    None => self.auth_failed(),
                }
            }
            ScramPhase::AwaitingClientFinal(exchange) => match exchange.finish(text) {
                Some(server_final) => {
                    self.send(
                        Line::bare()
                            .command("AUTHENTICATE")
                            .param(&STANDARD.encode(server_final)),
                    );
                    self.sasl.scram = ScramPhase::AwaitingFinalAck(exchange.account.clone());
                }
                None => self.auth_failed(),
            },
            ScramPhase::AwaitingFinalAck(account) => {
                self.sasl.reset();
                self.sasl_success(&account);
            }
            ScramPhase::Idle => {
                self.sasl.reset();
                self.numeric(ERR_SASLFAIL, &[], Some("SASL authentication failed"));
            }
        }
    }

    /// Drive the `WEBAUTHN` exchange: account (or none) → challenge →
    /// assertion.
    fn passkey_step(&mut self, data: &[u8]) {
        let fail = |this: &mut Self| {
            this.sasl.reset();
            this.numeric(ERR_SASLFAIL, &[], Some("SASL authentication failed"));
        };
        let Some(rp) = self.server.passkeys.rp() else {
            return fail(self);
        };
        let now = state::now_millis();
        match std::mem::take(&mut self.sasl.passkey) {
            sasl::PasskeyPhase::AwaitingUser => {
                let name = String::from_utf8_lossy(data).trim().to_owned();
                let account = (!name.is_empty()).then_some(name);
                let Ok(challenge) = crate::passkey::Challenge::new(now) else {
                    return fail(self);
                };
                // An unknown account gets an empty allow list, exactly like
                // one without passkeys: the response does not reveal which
                // accounts exist.
                let allow: Vec<String> = account
                    .as_deref()
                    .map(|a| self.server.accounts.passkeys(a).0)
                    .unwrap_or_default()
                    .iter()
                    .map(crate::passkey::Credential::id_b64)
                    .collect();
                let request = serde_json::json!({
                    "challenge": challenge.b64(),
                    "rpId": rp.id,
                    "allowCredentials": allow,
                    "userVerification": if rp.require_uv { "required" } else { "preferred" },
                    "timeout": crate::passkey::CHALLENGE_TTL_MS,
                });
                for chunk in sasl::server_chunks(request.to_string().as_bytes()) {
                    self.send(Line::bare().command("AUTHENTICATE").param(&chunk));
                }
                self.sasl.passkey = sasl::PasskeyPhase::AwaitingAssertion { challenge, account };
            }
            sasl::PasskeyPhase::AwaitingAssertion { challenge, account } => {
                let Ok(assertion) = crate::passkey::Assertion::parse(data) else {
                    return fail(self);
                };
                let Some(id) = assertion.credential_id() else {
                    return fail(self);
                };
                let Some((owner, credential)) = self.server.accounts.passkey_owner(&id) else {
                    return fail(self);
                };
                if account
                    .as_deref()
                    .is_some_and(|a| self.server.fold(a) != self.server.fold(&owner))
                {
                    return fail(self);
                }
                let (_, handle) = self.server.accounts.passkeys(&owner);
                if let (Some(given), Some(stored)) = (&assertion.user_handle, &handle)
                    && !given.is_empty()
                    && crate::passkey::b64url(given) != crate::passkey::b64url(stored)
                {
                    return fail(self);
                }
                match crate::passkey::verify_assertion(
                    &rp,
                    &challenge,
                    &credential,
                    &assertion,
                    now,
                ) {
                    Ok(count) => {
                        self.server.accounts.update_managed(&owner, |r| {
                            if let Some(c) = r.passkeys.iter_mut().find(|c| c.id == id) {
                                c.sign_count = count;
                                c.last_used_ms = now;
                            }
                        });
                        self.server.sync_account(&owner);
                        self.sasl.reset();
                        self.sasl_success(&owner);
                    }
                    Err(err) => {
                        tracing::debug!(account = %owner, %err, "passkey login refused");
                        self.auth_failed();
                    }
                }
            }
            sasl::PasskeyPhase::Idle => fail(self),
        }
    }

    /// Common success path for any SASL mechanism.
    fn sasl_success(&mut self, account: &str) {
        self.entry.data.lock().account = Some(account.to_owned());
        self.announce_account(Some(account));
        let (nick, user, host) = self.identity();
        let nick = if nick == "*" { "*".to_owned() } else { nick };
        let user = if user.is_empty() {
            "*".to_owned()
        } else {
            user
        };
        let hostmask = format!("{nick}!{user}@{host}");
        self.numeric(
            RPL_LOGGEDIN,
            &[&hostmask, account],
            Some(&format!("You are now logged in as {account}")),
        );
        self.numeric(RPL_SASLSUCCESS, &[], Some("SASL authentication successful"));
    }

    // ---------------------------------------------------- batch / register ---

    fn cmd_batch(&mut self, params: &[&str], client_tags: Option<String>) {
        let Some(&reference) = params.first() else {
            self.need_more_params("BATCH");
            return;
        };
        if let Some(name) = reference.strip_prefix('+') {
            let kind = params.get(1).copied().unwrap_or_default();
            // IRCv3 client-batch: a bad reference or an unknown type is
            // refused, and every message in that batch ignored.
            if !crate::session::valid_batch_reference(name) {
                self.fail(
                    "BATCH",
                    "INVALID_REFTAG",
                    &[name],
                    "Invalid batch reference tag",
                );
                self.ignore_batch(name);
                return;
            }
            // Whatever its type: a reference whose close has not arrived yet (a refused or
            // expired batch) stays taken: a late close or line must not land
            // in a new batch of the same name.
            if self.ignored_batches.iter().any(|r| r == name) {
                self.fail(
                    "BATCH",
                    "MULTILINE_INVALID",
                    &[],
                    "This batch reference is still in use",
                );
                return;
            }
            if let Some(open) = self.multiline.as_mut()
                && open.reference == name
            {
                // The open batch's own reference, opened again: ambiguous,
                // so that batch fails too (its close then ends it).
                open.failed = true;
                let label = open.label.take();
                self.under_label(label, |this| {
                    this.fail(
                        "BATCH",
                        "MULTILINE_INVALID",
                        &[],
                        "The batch reference was opened twice",
                    );
                });
                return;
            }
            // Every refused reference is remembered until its close. With no
            // room left to remember this one, the connection ends: a
            // reference the server can no longer tell apart could open a
            // batch later whose close then comes early.
            if self.ignored_batches.len() >= crate::session::MAX_IGNORED_BATCHES {
                self.fail(
                    "BATCH",
                    "MULTILINE_INVALID",
                    &[],
                    "Too many unfinished batches",
                );
                self.quit = Some("Too many unfinished batches".to_owned());
                return;
            }
            let caps = self.caps();
            let multiline_ok =
                kind == "draft/multiline" && caps.has(Cap::Multiline) && caps.has(Cap::Batch);
            if !multiline_ok {
                // The type is echoed only as a single valid token.
                let shown = if !kind.is_empty()
                    && !kind.starts_with(':')
                    && !kind.contains([' ', '\r', '\n', '\0'])
                {
                    kind
                } else {
                    "*"
                };
                self.fail(
                    "BATCH",
                    "UNKNOWN_TYPE",
                    &[name, shown],
                    "Unknown or not negotiated batch type",
                );
                self.ignore_batch(name);
                return;
            }
            // A batch left open past its deadline frees the slot; its late
            // lines stay suppressed.
            if let Some(expired) = self
                .multiline
                .take_if(|m| m.opened.elapsed() > crate::session::CLIENT_BATCH_TIMEOUT)
            {
                if !expired.failed {
                    // Under the expired batch's own label, not this request's.
                    self.under_label(expired.label.clone(), |this| {
                        this.fail(
                            "BATCH",
                            "TIMEOUT",
                            &[&expired.reference],
                            "Batch was left open for too long",
                        );
                    });
                }
                self.ignore_batch(&expired.reference);
            }
            if self.multiline.is_some() {
                // Batches do not nest, and only one may be open. The refused
                // one's lines must not turn into standalone messages.
                self.fail(
                    "BATCH",
                    "MULTILINE_INVALID",
                    &[],
                    "Another batch is still open",
                );
                self.ignore_batch(name);
                return;
            }
            let Some(&target) = params.get(2) else {
                self.fail("BATCH", "MULTILINE_INVALID_TARGET", &[], "Missing target");
                self.ignore_batch(name);
                return;
            };
            let bound = self.bind_batch_target(target);
            self.multiline = Some(MultilineBatch {
                reference: name.to_owned(),
                target: target.to_owned(),
                is_notice: false,
                lines: Vec::new(),
                bytes: 0,
                failed: false,
                // The labeled response to opening a batch is the echo of
                // the whole batch, sent when it closes.
                label: self.take_label(),
                client_tags,
                opened: std::time::Instant::now(),
                closed_at: None,
                bound,
            });
        } else if let Some(name) = reference.strip_prefix('-') {
            match self.multiline.take() {
                Some(batch) if batch.reference == name => {
                    // Judged when the end arrived (see `multiline_end_room`).
                    let closed = batch.closed_at.unwrap_or_else(std::time::Instant::now);
                    if !batch.failed
                        && closed.saturating_duration_since(batch.opened)
                            > crate::session::CLIENT_BATCH_TIMEOUT
                    {
                        self.under_label(batch.label.clone(), |this| {
                            this.fail(
                                "BATCH",
                                "TIMEOUT",
                                &[name],
                                "Batch was left open for too long",
                            );
                        });
                        return;
                    }
                    if batch.failed {
                        // Refused earlier; a label it still holds gets its
                        // answer now.
                        if let Some(label) = batch.label.clone() {
                            self.under_label(Some(label), |_| {});
                        }
                        return;
                    }
                    self.flush_multiline(batch);
                }
                other => {
                    // Not the open batch: a refused one ends here (a
                    // mismatched close leaves the open batch as it is).
                    self.multiline = other;
                    self.ignored_batches.retain(|r| r != name);
                }
            }
        }
    }

    /// Record a message for `CHATHISTORY`. A line of the multiline batch
    /// being delivered is collected instead: the batch is recorded once, as
    /// one message with the batch's msgid and its lines joined by `\n`, when
    /// it ends (see [`Session::flush_multiline`]).
    /// The longest text a PRIVMSG/NOTICE from this client to `wire_target`
    /// (with any STATUSMSG prefix) can carry on one line. On an anonymous
    /// channel the source is the anonymous mask.
    fn message_text_max(&self, command: &str, wire_target: &str) -> usize {
        let (_, target) = split_status(&self.server, wire_target);
        let anonymous = self.server.is_channel(target)
            && self
                .server
                .find_channel(&self.server.fold(target))
                .is_some_and(|c| c.data.lock().modes.anonymous);
        let source_len = if anonymous {
            let (n, u, h) = state::ANONYMOUS;
            n.len() + u.len() + h.len() + 2
        } else {
            let (n, u, h) = self.identity();
            n.len() + u.len() + h.len() + 2
        };
        crate::history::line_text_max(source_len, command, wire_target.len())
    }

    fn record_message(
        &mut self,
        folded: &str,
        destination: HistoryDestination,
        message: StoredMessage,
        batch_line: bool,
    ) {
        let Some(ml) = self.multiline_send.as_ref().filter(|_| batch_line) else {
            self.store_history(folded, destination, message);
            return;
        };
        let concat = ml.concat;
        // A batch has one target: its lines go to the record its first line
        // opened, even if the key the target maps to changed meanwhile (a
        // DM partner who logged in mid-batch).
        match self.multiline_history.as_mut() {
            Some(pending) => {
                if !concat {
                    pending.message.text.push('\n');
                }
                pending.message.text.push_str(&message.text);
            }
            _ => {
                let message = StoredMessage {
                    msgid: ml.msgid.clone(),
                    time_ms: ml.time_ms,
                    ..message
                };
                self.multiline_history = Some(PendingHistory {
                    folded: folded.to_owned(),
                    destination,
                    message,
                });
            }
        }
    }

    /// Write a history record to its destination.
    fn store_history(&self, folded: &str, destination: HistoryDestination, message: StoredMessage) {
        let message = Arc::new(message);
        match destination {
            HistoryDestination::Channel(channel) => {
                self.server
                    .record_channel_history(folded, Some(&channel), message);
            }
            HistoryDestination::Private => self.server.history.record(folded, message),
        }
    }

    /// Deliver a completed multiline batch: `draft/multiline` recipients get the
    /// lines grouped in a real batch, everyone else gets them as individual
    /// messages (the spec's fallback). Both see the same text.
    fn flush_multiline(&mut self, batch: MultilineBatch) {
        if batch.failed || batch.lines.is_empty() {
            return;
        }
        // The concat marker joins a line to the previous one; on a blank
        // line it is meaningless (spec: refuse the batch).
        if batch
            .lines
            .iter()
            .any(|(text, concat)| *concat && text.is_empty())
        {
            self.fail(
                "BATCH",
                "MULTILINE_INVALID",
                &[],
                "The concat tag may not be used on a blank line",
            );
            return;
        }
        // An all-blank batch has nothing to deliver.
        if batch.lines.iter().all(|(text, _)| text.is_empty()) {
            self.fail("BATCH", "MULTILINE_INVALID", &[], "The batch is empty");
            return;
        }
        if let Some(label) = batch.label.clone() {
            self.resume_label(label);
        }
        // One source from the first line to the relay: a nick change on
        // another connection of the user waits (see
        // `ClientEntry::identity_order`).
        let entry = self.entry.clone();
        let _identity = entry.identity_order();
        // A sender who may not speak in the channel gets one refusal, and
        // nobody sees an (empty) batch from them.
        let (status, channel_name) = split_status(&self.server, &batch.target);
        // The channel or user it was opened for, as it is now: one gone
        // since gets nothing, nor whoever took its name meanwhile.
        let recipient = match &batch.bound {
            Some(crate::session::BoundTarget::User(user)) => {
                if self.dm_recipient_nick(user).is_none() {
                    if !batch.is_notice {
                        self.numeric(
                            ERR_NOSUCHNICK,
                            &[&batch.target],
                            Some("No such nick/channel"),
                        );
                    }
                    return;
                }
                Some(user.clone())
            }
            _ => None,
        };
        let batch_channel = match &batch.bound {
            Some(crate::session::BoundTarget::Channel(opened)) => {
                let listed = opened.upgrade().filter(|channel| {
                    let folded = self.server.fold(&channel.data.lock().name);
                    self.server
                        .find_channel(&folded)
                        .is_some_and(|now| Arc::ptr_eq(&now, channel))
                });
                let Some(channel) = listed else {
                    if !batch.is_notice {
                        self.numeric(
                            ERR_NOSUCHNICK,
                            &[&batch.target],
                            Some("No such nick/channel"),
                        );
                    }
                    return;
                };
                Some(channel)
            }
            _ => self
                .server
                .is_channel(channel_name)
                .then(|| self.server.find_channel(&self.server.fold(channel_name)))
                .flatten(),
        };
        if let Some(channel) = &batch_channel
            && let Some((display, reason)) = self.channel_send_refusal(channel)
        {
            if !batch.is_notice {
                self.numeric(ERR_CANNOTSENDTOCHAN, &[&display], Some(reason));
            }
            return;
        }
        let reference = self.server.history.next_msgid();
        let send = crate::session::MultilineSend {
            reference: reference.clone(),
            msgid: self.server.history.next_msgid(),
            time_ms: state::now_millis(),
            msgid_pending: true,
            client_tags: batch.client_tags.clone(),
            pushed: std::collections::HashSet::new(),
            concat: false,
            relay: None,
            channel_push: None,
            recipient,
            channel: batch_channel.clone(),
        };
        self.multiline_send = Some(send.clone());
        self.multiline_history = None;
        // The batch opens where its lines go: to the channel or user it is
        // bound to, under the name it has now.
        let frame_target = match (&batch_channel, &send.recipient) {
            (Some(channel), _) => {
                let name = channel.data.lock().name.clone();
                match status {
                    Some(true) => format!("@{name}"),
                    Some(false) => format!("+{name}"),
                    None => name,
                }
            }
            (None, Some(user)) => self
                .dm_recipient_nick(user)
                .unwrap_or_else(|| batch.target.clone()),
            (None, None) => batch.target.clone(),
        };
        self.multiline_frame(&frame_target, &send, true);
        for (line, concat) in &batch.lines {
            // The concat marker (a spec tag, not a client-only one) rides in
            // the line's tag string, so batch recipients and other servers
            // get it unchanged; fallback recipients never see it.
            let tags = concat.then(|| "draft/multiline-concat".to_owned());
            if let Some(ml) = self.multiline_send.as_mut() {
                ml.concat = *concat;
            }
            // Under the name its channel or user has now: a rename while
            // the lines go out moves the rest with it.
            let bound_user = self
                .multiline_send
                .as_ref()
                .and_then(|ml| ml.recipient.clone());
            let line_target = match (&batch_channel, bound_user) {
                (Some(channel), _) => {
                    let name = channel.data.lock().name.clone();
                    match status {
                        Some(true) => format!("@{name}"),
                        Some(false) => format!("+{name}"),
                        None => name,
                    }
                }
                (None, Some(user)) => match self.dm_recipient_nick(&user) {
                    Some(nick) => nick,
                    // Gone: the rest goes to nobody.
                    None => break,
                },
                (None, None) => batch.target.clone(),
            };
            self.cmd_message_inner(
                &[line_target.as_str(), line.as_str()],
                batch.is_notice,
                tags,
                Some(&reference),
            );
        }
        // The history keeps the batch as the one message it is (its msgid,
        // its whole text), so CHATHISTORY replays it as a batch again.
        // Recorded before the batch closes: a multiline client acts on the
        // message only then, so a REDACT of it always finds it.
        // From the record to the relay, in the history order (see
        // `Server::history_order`): a REDACT that finds the message goes to
        // the links only after its lines, so no server gets them after it.
        // A channel's order is the one of its name as it is now, checked
        // again once held: a rename holds the order of both names. The batch
        // then closes, and goes to linked servers, under that name (with its
        // STATUSMSG prefix): a rename since its lines went out moved them.
        let server = self.server.clone();
        server.note_commit_waiting(true);
        let (order, target) = match &batch_channel {
            Some(channel) => loop {
                let name = channel.data.lock().name.clone();
                let key = server.fold(&name);
                let order = server.history_order(&key);
                if server.fold(&channel.data.lock().name) == key {
                    let target = match status {
                        Some(true) => format!("@{name}"),
                        Some(false) => format!("+{name}"),
                        None => name,
                    };
                    break (Some(order), target);
                }
            },
            None => (
                self.multiline_history
                    .as_ref()
                    .map(|pending| server.history_order(&pending.folded)),
                // A user's batch closes for that user, as it opened.
                send.recipient
                    .as_ref()
                    .and_then(|user| self.dm_recipient_nick(user))
                    .unwrap_or_else(|| batch.target.clone()),
            ),
        };
        server.note_commit_waiting(false);
        self.resolve_dm_relay();
        if let Some(mut pending) = self.multiline_history.take() {
            // A channel's record names the channel as it is now, as the
            // relay does: the line msgids a REDACT names after a restart
            // are cut from the record with its target's length.
            if batch_channel.is_some() {
                pending.folded = server.fold(&target);
                pending.message.target.clone_from(&target);
            }
            self.store_history(&pending.folded, pending.destination, pending.message);
        }
        self.multiline_frame(&target, &send, false);
        self.relay_batch(&target, &send, batch.is_notice);
        drop(order);
        // Web Push for a channel batch: once, on the whole text.
        if let Some(push) = self.multiline_send.take().and_then(|ml| ml.channel_push)
            && let Some(channel) = self.server.find_channel(&push.channel)
        {
            self.server.push_mentions(
                &channel,
                &push.event,
                &push.text,
                Some(self.entry.id),
                push.account.as_deref(),
            );
        }
        self.multiline_send = None;
        if batch.label.is_some() {
            self.end_label();
        }
    }

    /// Who the nick `target` names now (see [`crate::session::DmRecipient`]).
    fn dm_recipient(&self, target: &str) -> crate::session::DmRecipient {
        let folded = self.server.fold(target);
        if let Some(client) = self.server.find_client(&folded) {
            crate::session::DmRecipient::Local(client.id)
        } else if let Some(user) = self.server.find_remote_user(&folded) {
            let (uid, epoch) = self.server.remote_identity(&user);
            crate::session::DmRecipient::Remote(uid, epoch)
        } else {
            crate::session::DmRecipient::Nobody
        }
    }

    /// What a multiline batch opened for `target` is bound to (see
    /// [`crate::session::BoundTarget`]).
    fn bind_batch_target(&self, target: &str) -> Option<crate::session::BoundTarget> {
        let (_, name) = split_status(&self.server, target);
        if self.server.is_channel(name) {
            self.server
                .find_channel(&self.server.fold(name))
                .map(|channel| crate::session::BoundTarget::Channel(Arc::downgrade(&channel)))
        } else {
            Some(crate::session::BoundTarget::User(self.dm_recipient(target)))
        }
    }

    /// The local client a bound recipient is, while it is still connected
    /// and registered under its nick.
    fn bound_local(&self, id: u64) -> Option<Arc<ClientEntry>> {
        self.server.client_by_id(id).filter(|client| {
            self.server
                .find_client(&self.server.fold(&client.nick()))
                .is_some_and(|listed| Arc::ptr_eq(&listed, client))
        })
    }

    /// The nick a bound recipient has now; `None` once it is gone.
    fn dm_recipient_nick(&self, user: &crate::session::DmRecipient) -> Option<String> {
        match user {
            crate::session::DmRecipient::Nobody => None,
            crate::session::DmRecipient::Local(id) => self.bound_local(*id).map(|c| c.nick()),
            crate::session::DmRecipient::Remote(uid, epoch) => {
                self.server.remote_user_in_epoch(uid, epoch).map(|u| u.nick)
            }
        }
    }

    /// The user a private message for `folded` goes to: for a line of a
    /// batch bound to a user, that user, whatever nick it has now (looked
    /// up by its identity, not its nick, so a nick taken over while the
    /// line is handled does not redirect it); else whoever has the nick.
    fn dm_destination(
        &self,
        batch_ref: Option<&str>,
        folded: &str,
    ) -> (Option<Arc<ClientEntry>>, Option<crate::state::RemoteUser>) {
        let bound = self
            .multiline_send
            .as_ref()
            .filter(|_| batch_ref.is_some())
            .and_then(|ml| ml.recipient.as_ref());
        match bound {
            Some(crate::session::DmRecipient::Local(id)) => (self.bound_local(*id), None),
            Some(crate::session::DmRecipient::Remote(uid, epoch)) => {
                (None, self.server.remote_user_in_epoch(uid, epoch))
            }
            Some(crate::session::DmRecipient::Nobody) => (None, None),
            None => match self.server.find_client(folded) {
                Some(client) => (Some(client), None),
                None => (None, self.server.find_remote_user(folded)),
            },
        }
    }

    /// Keep a line of the multiline batch being sent for linked servers, to
    /// relay when the batch ends. `false` when the line is no batch line.
    fn collect_batch_relay(
        &mut self,
        batch_ref: Option<&str>,
        source: &str,
        target: &str,
        dm_uid: Option<&str>,
        text: &str,
    ) -> bool {
        let Some(ml) = self.multiline_send.as_mut().filter(|_| batch_ref.is_some()) else {
            return false;
        };
        let relay = ml.relay.get_or_insert_with(|| crate::session::BatchRelay {
            source: source.to_owned(),
            target: target.to_owned(),
            dm_uid: dm_uid.map(str::to_owned),
            dm_sid: None,
            text: String::new(),
            started: false,
        });
        if relay.started && !ml.concat {
            relay.text.push('\n');
        }
        relay.started = true;
        relay.text.push_str(text);
        true
    }

    /// Find the remote recipient of the private multiline message being sent
    /// by its UID, under the nick it has now, for both its record and its
    /// relay: a nick change since its lines went out (and another user
    /// taking the old nick) does not hand it to someone else. The line
    /// msgids a `REDACT` names after a restart are cut from the record with
    /// its target's length, so the record names the recipient as the relay
    /// does. One that left meanwhile gets no relay.
    pub(crate) fn resolve_dm_relay(&mut self) {
        let Some(ml) = self.multiline_send.as_mut() else {
            return;
        };
        let Some(uid) = ml.relay.as_ref().and_then(|r| r.dm_uid.clone()) else {
            return;
        };
        // A bound recipient while it is the same user (see
        // `DmRecipient::Remote`).
        let user = match &ml.recipient {
            Some(crate::session::DmRecipient::Remote(bound, epoch)) if *bound == uid => {
                self.server.remote_user_in_epoch(&uid, epoch)
            }
            _ => self.server.remote_user_by_uid(&uid),
        };
        let Some(user) = user else {
            ml.relay = None;
            return;
        };
        if let Some(pending) = self.multiline_history.as_mut() {
            pending.message.target.clone_from(&user.nick);
        }
        if let Some(relay) = ml.relay.as_mut() {
            relay.target = user.nick;
            relay.dm_sid = Some(user.server_sid);
        }
    }

    /// Relay the lines of a multiline batch to linked servers, in the pieces
    /// the stored message cuts into (whatever pieces the client cut): their
    /// msgids then follow from the history record alone, so a `REDACT`
    /// names every line a server older than 1.9.1 stored, also after a
    /// restart. The first line carries the batch msgid itself.
    ///
    /// The lines go between `SMULTI` frames, so receivers collect them into
    /// one message, when they fit the limits a receiver holds a batch to. A
    /// plugin may have grown them past those: they then go on their own, as
    /// to a server older than 1.9.1, rather than be dropped there.
    pub(crate) fn relay_batch(
        &mut self,
        target: &str,
        send: &crate::session::MultilineSend,
        notice: bool,
    ) {
        let Some(relay) = self.multiline_send.as_mut().and_then(|ml| ml.relay.take()) else {
            return;
        };
        // A channel message goes under `target`, the channel's name as it is
        // now (see `flush_multiline`); a DM to the user it was sent to, as
        // `resolve_dm_relay` found it: under the nick its record names.
        let (relay_target, dm_sid) = match (&relay.dm_uid, &relay.dm_sid) {
            (None, _) => (target.to_owned(), None),
            (Some(_), Some(sid)) => (relay.target.clone(), Some(sid.clone())),
            (Some(_), None) => return,
        };
        let frame_target = if dm_sid.is_some() {
            relay_target.as_str()
        } else {
            target
        };
        // A channel's peers, found once for the frames and lines alike: of
        // the channel the batch is bound to while it is listed (one reaped
        // since reaches nobody, not the channel that took its name).
        let peers = match (&dm_sid, &send.channel) {
            (Some(_), _) => None,
            (None, Some(channel)) => match self.server.bound_channel_link_peers(channel) {
                Some(peers) => Some(peers),
                None => return,
            },
            (None, None) => match self.server.channel_link_peers(target) {
                Some(peers) => Some(peers),
                None => return,
            },
        };
        let command = if notice { "NOTICE" } else { "PRIVMSG" };
        let max = crate::history::line_text_max(relay.source.len(), command, relay_target.len());
        let pieces = crate::history::text_pieces(&relay.text, max);
        let framed = state::fits_remote_batch(pieces.iter().map(|(text, _)| *text));
        if framed {
            self.relay_multiline_frame(
                frame_target,
                dm_sid.as_deref(),
                peers.as_ref(),
                send,
                notice,
                true,
            );
        }
        for (index, (text, concat)) in pieces.into_iter().enumerate() {
            let msgid = crate::s2s::batch_line_msgid(&send.msgid, index, concat);
            // Remembered too: a plugin may have rewritten a line.
            self.server
                .note_relayed_line(&send.msgid, &msgid, &relay_target);
            // The batch's client tags; a continuation is marked by its msgid.
            let tags = send.client_tags.clone();
            match (&dm_sid, &peers) {
                (None, None) => {}
                (None, Some(peers)) => self.server.relay_channel_message_to(
                    peers,
                    &relay.source,
                    &relay_target,
                    notice,
                    Some(msgid),
                    Some(send.time_ms),
                    tags,
                    text,
                    None,
                ),
                (Some(sid), _) => {
                    let line = crate::s2s::LinkMessage::UserMessage {
                        source: relay.source.clone(),
                        target: relay_target.clone(),
                        notice,
                        msgid: Some(msgid),
                        time_ms: Some(send.time_ms),
                        tags,
                        text: text.to_owned(),
                    };
                    self.server.send_towards(sid, line.to_line());
                }
            }
        }
        if framed {
            self.relay_multiline_frame(
                frame_target,
                dm_sid.as_deref(),
                peers.as_ref(),
                send,
                notice,
                false,
            );
        }
    }

    /// Tell linked servers that a multiline message starts (`SMULTI +`) or
    /// is complete (`SMULTI -`): they collect its lines, relayed in between,
    /// into one message. Sent where its lines go: to the peers with members
    /// of the channel, or towards a remote recipient's server (`dm_sid`).
    fn relay_multiline_frame(
        &self,
        target: &str,
        dm_sid: Option<&str>,
        channel_peers: Option<&HashSet<String>>,
        send: &crate::session::MultilineSend,
        notice: bool,
        open: bool,
    ) {
        // A STATUSMSG target (`@#chan`) is a channel batch too.
        let (_, channel_name) = split_status(&self.server, target);
        let channel = self.server.is_channel(channel_name);
        let peers: Vec<String> = if channel {
            match channel_peers {
                Some(peers) => peers.iter().cloned().collect(),
                None => return,
            }
        } else {
            match dm_sid {
                Some(sid) => vec![sid.to_owned()],
                None => return,
            }
        };
        // The source the lines carry: `+a` channels relay them anonymously.
        let anonymous = channel
            && send
                .channel
                .clone()
                .or_else(|| self.server.find_channel(&self.server.fold(channel_name)))
                .is_some_and(|c| c.data.lock().modes.anonymous);
        let source = if anonymous {
            let (n, u, h) = state::ANONYMOUS;
            format!("{n}!{u}@{h}")
        } else {
            let (n, u, h) = self.identity();
            format!("{n}!{u}@{h}")
        };
        let frame = if open {
            crate::s2s::LinkMessage::MultilineStart {
                msgid: send.msgid.clone(),
                source,
                target: target.to_owned(),
                notice,
                time_ms: send.time_ms,
                tags: send.client_tags.clone(),
            }
        } else {
            crate::s2s::LinkMessage::MultilineEnd {
                msgid: send.msgid.clone(),
                source,
                target: target.to_owned(),
            }
        }
        .to_line();
        for peer in peers {
            if channel {
                self.server.send_to_link(&peer, frame.clone());
            } else {
                self.server.send_towards(&peer, frame.clone());
            }
        }
    }

    /// Send the opening/closing `BATCH` frame of a multiline batch to the
    /// recipients that negotiated `draft/multiline` (nobody else may see it).
    /// Why this client may not speak in `channel` right now (its display
    /// name and the `404` text), or `None` if it may.
    fn channel_send_refusal(&self, channel: &ChannelEntry) -> Option<(String, &'static str)> {
        let hostmask = self.entry.hostmask();
        let account = self.account();
        let data = channel.data.lock();
        let member = data.member(self.entry.id);
        let reason = if data.modes.no_external && member.is_none() {
            "Cannot send to channel"
        } else if data.modes.moderated && !member.is_some_and(|m| m.prefix.op || m.prefix.voice) {
            "Cannot send to channel (+m)"
        } else if banned_from_speaking(&data, member, &hostmask, account.as_deref()) {
            // A banned user who is still in the channel (or outside a `-n`
            // channel) is silenced until voiced, opped or excepted: a ban
            // must not leave its target talking.
            "Cannot send to channel (+b)"
        } else {
            return None;
        };
        Some((data.name.clone(), reason))
    }

    fn multiline_frame(&self, target: &str, send: &crate::session::MultilineSend, open: bool) {
        // A STATUSMSG batch (`@#chan`) goes to the members its lines reach.
        let (status, channel_name) = split_status(&self.server, target);
        // To the channel or user the batch is bound to (see
        // `flush_multiline`), not whatever has its name now.
        let channel = if self.server.is_channel(channel_name) {
            send.channel
                .clone()
                .or_else(|| self.server.find_channel(&self.server.fold(channel_name)))
        } else {
            None
        };
        let dest = if self.server.is_channel(channel_name) {
            None
        } else {
            match &send.recipient {
                Some(crate::session::DmRecipient::Local(id)) => self.bound_local(*id),
                Some(_) => None,
                None => self.server.find_client(&self.server.fold(target)),
            }
        };
        // RFC 2811 `+a`: the frames must not unmask the sender either (the
        // lines inside already come from `anonymous`).
        let anonymous = channel
            .as_ref()
            .is_some_and(|c| c.data.lock().modes.anonymous);
        let (nick, user, host) = if anonymous {
            let (n, u, h) = state::ANONYMOUS;
            (n.to_owned(), u.to_owned(), h.to_owned())
        } else {
            self.identity()
        };
        let reference = &send.reference;
        let mut line = Line::user(&nick, &user, &host).command("BATCH");
        line = if open {
            line.param(&format!("+{reference}"))
                .param("draft/multiline")
                .param(target)
        } else {
            line.param(&format!("-{reference}"))
        };
        let mut event = Event::new(line.body());
        if open {
            // The batch start carries the identity of the whole message.
            event = event
                .with_msgid(send.msgid.clone())
                .with_time(state::format_server_time(send.time_ms))
                .with_account(if anonymous { None } else { self.account() })
                .with_oper(!anonymous && self.entry.data.lock().oper);
            if let Some(tags) = &send.client_tags {
                event = event.with_client_tags(tags.clone());
            }
        }
        if self.server.is_channel(channel_name) {
            if let Some(channel) = channel {
                deliver::to_channel_capped_status(
                    &channel,
                    &event,
                    Cap::Multiline,
                    status,
                    Some(self.entry.id),
                );
            }
        } else if let Some(dest) = dest {
            if dest.id == self.entry.id {
                // A batch to oneself reaches every device once, as its
                // recipient (unless it silenced itself), this one through
                // its own replies (a labeled batch keeps its label): as the
                // lines do.
                let mask = format!("{nick}!{user}@{host}");
                let echo = self.caps().has(Cap::EchoMessage) || !dest.silences(&mask);
                self.deliver_own_capped(&event, echo, Cap::Multiline);
                return;
            }
            // Of a multiclient recipient, only the devices with the cap.
            deliver::to_client_capped(&dest, &event, Cap::Multiline);
        }
        // The sender sees its own batch frames only with echo-message; its
        // other devices see them as they see its lines, each if it reads
        // batches.
        let echo = self.caps().has(Cap::EchoMessage);
        self.deliver_own_capped(&event, echo, Cap::Multiline);
    }

    fn cmd_register(&mut self, params: &[&str]) {
        // A channel name as the first argument registers a channel instead.
        if let Some(&first) = params.first()
            && self.server.is_channel(first)
        {
            self.register_channel_cmd(first);
            return;
        }

        self.register_account(params);
    }

    /// `REGISTER <#channel>` — register the channel to the caller's account.
    /// The caller must be logged in and a channel operator.
    fn register_channel_cmd(&mut self, name: &str) {
        let Some(account) = self.account() else {
            self.fail(
                "REGISTER",
                "ACCOUNT_REQUIRED",
                &[name],
                "You must be logged in to register a channel",
            );
            return;
        };
        let folded = self.server.fold(name);
        let Some(channel) = self.server.find_channel(&folded) else {
            self.fail("REGISTER", "INVALID_CHANNEL", &[name], "No such channel");
            return;
        };
        let (is_op, display) = {
            let data = channel.data.lock();
            (
                data.members
                    .get(&self.entry.id)
                    .is_some_and(|m| m.prefix.op),
                data.name.clone(),
            )
        };
        if !is_op {
            self.fail(
                "REGISTER",
                "CHANOPRIVSNEEDED",
                &[&display],
                "You must be a channel operator to register it",
            );
            return;
        }
        // An earlier channel's history under this name is not erased on
        // disk yet: a registration now would keep it (and a restart would
        // hand it to this channel's members).
        if self.server.history.erase_pending(&folded) {
            self.fail(
                "REGISTER",
                "TEMPORARILY_UNAVAILABLE",
                &[&display],
                "The channel's old history is still being erased; try again later",
            );
            return;
        }
        let founder = self
            .account_created_ms
            .map(|created_ms| (account.as_str(), created_ms));
        let Some(registered) =
            founder.and_then(|founder| self.server.register_channel_for(&folded, founder))
        else {
            // The account was dropped meanwhile (its logout is on its way).
            self.fail(
                "REGISTER",
                "ACCOUNT_REQUIRED",
                &[&display],
                "You must be logged in to register a channel",
            );
            return;
        };
        if !registered {
            self.fail(
                "REGISTER",
                "ALREADY_REGISTERED",
                &[&display],
                "Channel is already registered",
            );
            return;
        }
        self.send(
            Line::server(self.server_name())
                .command("REGISTER")
                .param("SUCCESS")
                .param(&display)
                .trailing(&format!("Channel registered to {account}")),
        );
    }

    // -------------------------------------------------------- registration ---

    fn cmd_nick(&mut self, params: &[&str]) {
        let Some(&nick) = params.first() else {
            self.numeric(ERR_NONICKNAMEGIVEN, &[], Some("No nickname given"));
            return;
        };
        if !casemap::is_valid_nick(nick) || self.is_reserved_nick(nick) {
            self.numeric(ERR_ERRONEUSNICKNAME, &[nick], Some("Erroneous nickname"));
            return;
        }
        self.change_nick(nick, true);
    }

    /// RFC 2811 §4.2.1: `anonymous` is the identity every member of an
    /// anonymous (`+a`) channel speaks as, so no one may take it as a nick —
    /// they could otherwise pass for (and redact as) the anonymous author.
    pub(super) fn is_reserved_nick(&self, nick: &str) -> bool {
        self.server.fold(nick) == self.server.fold(state::ANONYMOUS.0)
    }

    /// The client's account, folded — the key nick holds and reservations
    /// compare against.
    fn folded_account(&self) -> Option<String> {
        self.account().map(|a| self.server.fold(&a))
    }

    /// Whether `folded` is a nick reserved for an account other than the
    /// client's own (`[nicks] reserve_account_nicks`).
    fn reserved_for_other(&self, folded: &str) -> bool {
        self.server.nicks.policy().reserve_account_nicks
            && self.server.accounts.exists(folded)
            && self.folded_account().as_deref() != Some(folded)
    }

    /// Apply a server-forced nick change (see [`state::ForcedNick`]): pick
    /// the requested nick or a fresh guest nick, rename through the ordinary
    /// path without plugin veto or hold checks, then hand the freed nick on.
    pub(crate) fn apply_forced_nick(&mut self, forced: state::ForcedNick) {
        let old = self.entry.nick();
        let mut renamed = false;
        if let Some(nick) = &forced.nick {
            renamed = self.change_nick(nick, false);
        } else {
            let prefix = self.server.nicks.policy().guest_prefix;
            for _ in 0..8 {
                let mut digits = [0u8; 4];
                let _ = getrandom::fill(&mut digits);
                let guest = format!("{prefix}{:05}", u32::from_le_bytes(digits) % 100_000);
                if self.change_nick(&guest, false) {
                    renamed = true;
                    break;
                }
            }
        }
        if !renamed {
            return;
        }
        if !forced.reason.is_empty() {
            self.notice(&forced.reason);
        }
        tracing::info!(
            event = "nick.forced",
            peer = %self.peer,
            old = %old,
            new = %self.entry.nick(),
            reason = %forced.reason,
            "server-forced nick change"
        );
        if let Some((owner, nick)) = forced.handoff {
            owner.force_nick(state::ForcedNick {
                nick: Some(nick),
                reason: String::new(),
                handoff: None,
            });
        }
    }

    /// Change this client's nick (pre- or post-registration). `enforce`
    /// applies the policy a *client* request is subject to — plugin veto,
    /// nick holds and account reservation — and is off for server-forced
    /// renames. Returns whether the nick changed (or was already this one).
    fn change_nick(&mut self, nick: &str, enforce: bool) -> bool {
        // Not while another connection of the user relays a multiline
        // message (see `ClientEntry::identity_order`).
        let entry = self.entry.clone();
        let _identity = entry.identity_order();
        let folded = self.server.fold(nick);
        let current = self.entry.nick();
        let current_folded = if current == "*" {
            String::new()
        } else {
            self.server.fold(&current)
        };

        // RFC 2811 nick delay: a held nick is unavailable to everyone but the
        // account of the user who lost it.
        if enforce
            && folded != current_folded
            && self
                .server
                .nicks
                .blocks(&folded, self.folded_account().as_deref())
        {
            self.numeric(
                ERR_UNAVAILRESOURCE,
                &[nick],
                Some("Nick/channel is temporarily unavailable"),
            );
            return false;
        }

        // Let WASM plugins veto a registered client's nick change (fail-open;
        // pre-registration nick selection during the handshake is not a
        // moderation event and is left untouched).
        if enforce
            && self.registered
            && nick != current
            && let Some(plugin_host) = self.server.plugins()
        {
            let outcome = plugin_host.on_nick(&current, nick);
            self.server.apply_plugin_actions(outcome.actions);
            if outcome.verdict == crate::plugin::Verdict::Block {
                let reason = outcome
                    .reason
                    .as_deref()
                    .unwrap_or("Nickname change refused by server policy");
                self.numeric(ERR_ERRONEUSNICKNAME, &[nick], Some(reason));
                return false;
            }
        }

        // A pure case change of the client's own nick: no re-claim needed.
        if !current_folded.is_empty() && folded == current_folded {
            if current != nick {
                self.entry.data.lock().nick = nick.to_owned();
                if self.registered {
                    self.broadcast_nick_change(&current, nick);
                    self.server.propagate_nick_change(self.entry.id, nick);
                }
            }
            return true;
        }

        if !self.server.claim_nick(&folded, &self.entry) {
            // Multiclient: during the handshake, a connection logged in to
            // the account whose user holds this nick is about to attach to
            // that user — let it name the nick it will share.
            if !self.registered
                && let Some(account) = self.account()
                && self
                    .server
                    .multiclient_target(&account, self.conn.id)
                    .is_some_and(|user| self.server.fold(&user.nick()) == folded)
            {
                self.entry.data.lock().nick = nick.to_owned();
                self.maybe_register();
                return true;
            }
            // The authenticated owner of a reserved nick takes it back: the
            // occupant is renamed to a guest nick on its own task, then the
            // nick is handed over to us.
            if enforce && self.try_reclaim_reserved(nick, &folded) {
                return false;
            }
            if !self.registered {
                self.attempted_nick = Some(nick.to_owned());
            }
            self.numeric(
                ERR_NICKNAMEINUSE,
                &[nick],
                Some("Nickname is already in use"),
            );
            return false;
        }
        if !current_folded.is_empty() {
            self.server.release_nick(&current_folded);
        }
        // The owner is back: its hold has done its job.
        self.server.nicks.release(&folded);
        self.entry.data.lock().nick = nick.to_owned();
        if !current_folded.is_empty() {
            // Multiline messages to us still arriving follow the new nick.
            self.server.retarget_remote_batches(&current_folded, nick);
        }
        if enforce && self.reserved_for_other(&folded) {
            self.start_reservation_grace(nick, &folded);
        }

        if self.registered {
            // The old identity becomes WHOWAS history.
            {
                let d = self.entry.data.lock();
                let (user, host, realname) = (d.user.clone(), d.host.clone(), d.realname.clone());
                drop(d);
                self.server.record_whowas(&current, &user, &host, &realname);
            }
            self.broadcast_nick_change(&current, nick);
            self.server.propagate_nick_change(self.entry.id, nick);
            crate::calls::follow_nick(&self.server, self.entry.id, self.account().as_deref(), nick);
            // MONITOR: the old nick just went offline, the new nick came online.
            self.server.monitor_offline(&current);
            self.server.monitor_online(nick, &self.entry.hostmask());
        } else {
            self.maybe_register();
        }
        true
    }

    /// `NICK <reserved>` from the account owner while a non-owner holds it
    /// locally: ask the occupant's task to move to a guest nick and hand the
    /// nick over. Returns whether a reclaim was started.
    fn try_reclaim_reserved(&self, nick: &str, folded: &str) -> bool {
        if !self.server.nicks.policy().reserve_account_nicks
            || !self.server.accounts.exists(folded)
            || self.folded_account().as_deref() != Some(folded)
        {
            return false;
        }
        let Some(occupant) = self.server.find_client(folded) else {
            return false;
        };
        let occupant_account = occupant.data.lock().account.clone();
        if occupant.id == self.entry.id
            || occupant_account.is_some_and(|a| self.server.fold(&a) == folded)
        {
            return false;
        }
        occupant.force_nick(state::ForcedNick {
            nick: None,
            reason: format!("The nick {nick} was reclaimed by its account owner"),
            handoff: Some((self.entry.clone(), nick.to_owned())),
        });
        self.notice(&format!("Reclaiming {nick} from its current user"));
        true
    }

    /// Someone took a nick reserved for another account: warn them, and
    /// rename them to a guest nick if they have not logged in to that account
    /// when the grace period ends.
    fn start_reservation_grace(&self, nick: &str, folded: &str) {
        let grace = self.server.nicks.policy().reservation_grace_secs;
        self.notice(&format!(
            "The nick {nick} is reserved for a registered account. Log in to it \
             within {grace} seconds or you will be renamed."
        ));
        let entry = Arc::downgrade(&self.entry);
        let server = self.server.clone();
        let folded = folded.to_owned();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(grace)).await;
            let Some(entry) = entry.upgrade() else {
                return;
            };
            let (nick, account) = {
                let d = entry.data.lock();
                (d.nick.clone(), d.account.clone())
            };
            let still_squatting = server.fold(&nick) == folded
                && account.map(|a| server.fold(&a)).as_deref() != Some(folded.as_str());
            if still_squatting {
                entry.force_nick(state::ForcedNick {
                    nick: None,
                    reason: format!("The nick {nick} is reserved for a registered account"),
                    handoff: None,
                });
            }
        });
    }

    /// Announce a nick change to the client itself and everyone sharing a channel.
    fn broadcast_nick_change(&self, old: &str, new: &str) {
        let (user, host) = {
            let d = self.entry.data.lock();
            (d.user.clone(), d.host.clone())
        };
        let body = Line::user(old, &user, &host)
            .command("NICK")
            .trailing(new)
            .body();
        let event = self.event(body);
        self.deliver_self(&event);
        self.propagate(&event, None, false);
        // draft/event-playback: the nick change appears in each shared
        // channel's history.
        let channels = self.entry.data.lock().channels.clone();
        for folded in &channels {
            if let Some(channel) = self.server.find_channel(folded) {
                let display = channel.data.lock().name.clone();
                self.server.record_channel_event(
                    folded,
                    &display,
                    &format!("{old}!{user}@{host}"),
                    MessageKind::Nick,
                    new.to_owned(),
                );
            }
        }
    }

    fn cmd_user(&mut self, params: &[&str]) {
        if self.registered {
            self.numeric(ERR_ALREADYREGISTERED, &[], Some("You may not reregister"));
            return;
        }
        // An empty username or realname is as good as a missing one
        // (modern.ircdocs: "MUST not be empty").
        if params.len() < 4 || params[0].is_empty() || params[3].is_empty() {
            self.need_more_params("USER");
            return;
        }
        let username = sanitize_username(params[0]);
        // Held to the advertised `NAMELEN`, like every other `*LEN`.
        let realname = truncate_chars(params[3], MAX_REALNAME_LEN);
        {
            let mut d = self.entry.data.lock();
            // No ident (RFC 1413) lookup is performed, so the username is
            // marked untrusted with the conventional '~' prefix.
            d.user = format!("~{username}");
            d.realname = realname.to_owned();
        }
        self.has_user = true;
        self.maybe_register();
    }

    fn cmd_ping(&mut self, params: &[&str]) {
        // `PING` needs a token (`PING :` with an empty one is fine).
        let Some(&token) = params.first() else {
            self.need_more_params("PING");
            return;
        };
        self.send(
            Line::server(self.server_name())
                .command("PONG")
                .param(self.server_name())
                .trailing(token),
        );
    }

    fn cmd_quit(&mut self, params: &[&str]) {
        let reason = params.first().copied().unwrap_or("Client Quit");
        self.quit = Some(format!("Quit: {reason}"));
    }

    fn cmd_setname(&mut self, params: &[&str]) {
        let Some(&newname) = params.first() else {
            self.need_more_params("SETNAME");
            return;
        };
        // IRCv3 setname: an invalid realname (empty, or longer than the
        // advertised `NAMELEN`) is refused, never silently cut.
        if newname.is_empty() || newname.chars().count() > MAX_REALNAME_LEN {
            self.fail("SETNAME", "INVALID_REALNAME", &[], "Realname is not valid");
            return;
        }
        let now = std::time::Instant::now();
        self.setname_times
            .retain(|t| now.duration_since(*t) < SETNAME_WINDOW);
        if self.setname_times.len() >= SETNAME_BURST {
            self.fail(
                "SETNAME",
                "CANNOT_CHANGE_REALNAME",
                &[],
                "Slow down your realname changes",
            );
            return;
        }
        self.setname_times.push(now);
        self.entry.data.lock().realname = newname.to_owned();
        let (nick, user, host) = self.identity();
        let body = Line::user(&nick, &user, &host)
            .command("SETNAME")
            .trailing(newname)
            .body();
        let event = self.event(body);
        // Echo to self and to co-members that negotiated `setname`.
        self.propagate_monitored(&event, Cap::SetName, true);
        // Keep linked peers' view of the realname current (S2S).
        self.server.propagate_setname(self.entry.id, newname);
    }

    // ---------------------------------------------------------- channels ---

    fn cmd_join(&mut self, params: &[&str]) {
        let Some(&chanlist) = params.first() else {
            self.need_more_params("JOIN");
            return;
        };
        // `JOIN 0` means "part every channel I am in" (RFC 2812 §3.2.1).
        if chanlist == "0" {
            let mine: Vec<String> = self.entry.data.lock().channels.iter().cloned().collect();
            for folded in mine {
                let display = self
                    .server
                    .find_channel(&folded)
                    .map(|c| c.data.lock().name.clone());
                if let Some(display) = display {
                    self.part_one(&display, Some("Left all channels"));
                }
            }
            return;
        }
        let keys: Vec<&str> = params
            .get(1)
            .map(|k| k.split(',').collect())
            .unwrap_or_default();
        for (i, name) in chanlist.split(',').enumerate() {
            self.join_one(name, keys.get(i).copied());
        }
    }

    pub(crate) fn join_one(&mut self, name: &str, key: Option<&str>) {
        if !self.server.is_channel(name) {
            self.numeric(ERR_NOSUCHCHANNEL, &[name], Some("No such channel"));
            return;
        }
        let folded = self.server.fold(name);
        {
            let d = self.entry.data.lock();
            if d.channels.contains(&folded) {
                return; // already a member
            }
            // Per-client channel cap (memory-amplification guard); opers bypass.
            if !d.oper && d.channels.len() >= self.server.info.max_channels {
                drop(d);
                self.numeric(
                    ERR_TOOMANYCHANNELS,
                    &[name],
                    Some("You have joined too many channels"),
                );
                return;
            }
        }

        // `_join_guard` keeps the channel unreapable until this JOIN finishes
        // inserting its member, closing the create/reap race (see `begin_join`).
        let (channel, created, _join_guard) = self.server.begin_join(&folded, name);

        // Enforce join restrictions (never for the creator of a fresh channel).
        // Operators bypass all; an invite bypasses `+i`.
        let hostmask = self.entry.hostmask();
        let folded_nick = self.server.fold(&self.entry.nick());
        let (is_oper, account) = {
            let d = self.entry.data.lock();
            (d.oper, d.account.clone())
        };
        if !created {
            let mut data = channel.data.lock();
            let invited = data.invited.contains(&folded_nick);
            let rejection: Option<(u16, &str)> = if !is_oper
                && data.is_banned(&hostmask, account.as_deref())
                && !data.is_excepted(&hostmask, account.as_deref())
            {
                Some((ERR_BANNEDFROMCHAN, "Cannot join channel (+b)"))
            } else if data.modes.invite_only
                && !invited
                && !is_oper
                && !data.matches_invex(&hostmask, account.as_deref())
            {
                Some((ERR_INVITEONLYCHAN, "Cannot join channel (+i)"))
            } else if data.modes.key.is_some() && data.modes.key.as_deref() != key {
                Some((ERR_BADCHANNELKEY, "Cannot join channel (+k)"))
            } else if data.modes.limit.is_some_and(|l| data.members.len() >= l) {
                Some((ERR_CHANNELISFULL, "Cannot join channel (+l)"))
            } else {
                None
            };
            if let Some((code, text)) = rejection {
                let display = data.name.clone();
                drop(data);
                self.numeric(code, &[&display], Some(text));
                return;
            }
            data.invited.remove(&folded_nick); // consume the invite
        }

        // Let WASM plugins veto the join (fail-open; the guard reaps a channel
        // this rejected join would have created).
        if let Some(plugin_host) = self.server.plugins() {
            let outcome = plugin_host.on_join(&self.entry.nick(), name);
            self.server.apply_plugin_actions(outcome.actions);
            if outcome.verdict == crate::plugin::Verdict::Block {
                let reason = outcome
                    .reason
                    .as_deref()
                    .unwrap_or("Join blocked by server policy");
                self.fail("JOIN", "JOIN_BLOCKED", &[name], reason);
                return;
            }
        }

        // The creator, or the registered founder, becomes channel operator —
        // except on a modeless (`+`) channel, which has no operators at all.
        let modeless = casemap::is_modeless_channel(name);
        let created = created && !modeless;
        let is_founder = !modeless
            && match self.account() {
                Some(account) => self
                    .server
                    .channel_founder(&folded)
                    .is_some_and(|f| self.server.fold(&f) == self.server.fold(&account)),
                None => false,
            };
        let display = {
            let mut data = channel.data.lock();
            data.members.insert(
                self.entry.id,
                Member {
                    entry: self.entry.clone(),
                    prefix: MemberPrefix {
                        op: created || is_founder,
                        voice: false,
                    },
                },
            );
            data.name.clone()
        };
        self.entry.data.lock().channels.insert(folded);

        // Broadcast JOIN, with the `extended-join` suffix for capable recipients.
        let (nick, user, host, account, realname, oper) = {
            let d = self.entry.data.lock();
            (
                d.nick.clone(),
                d.user.clone(),
                d.host.clone(),
                d.account.clone(),
                d.realname.clone(),
                d.oper,
            )
        };
        let account_token = account.clone().unwrap_or_else(|| "*".to_owned());
        let body = Line::user(&nick, &user, &host)
            .command("JOIN")
            .param(&display)
            .body();
        // draft/oper-tag, as a linked operator's JOIN carries it (an
        // anonymous `+a` channel gets the anonymous event below instead).
        let event = Event::new(body)
            .with_time(self.now_time())
            .with_account(account)
            .with_oper(oper)
            .with_suffix(Cap::ExtendedJoin, format!(" {account_token} :{realname}"));
        // The joiner's own echo goes through the session so a labeled JOIN is
        // answered with a labeled echo (labeled-response).
        self.deliver_membership(&channel, &event, || {
            let (n, u, h) = state::ANONYMOUS;
            Event::new(Line::user(n, u, h).command("JOIN").param(&display).body())
                .with_time(self.now_time())
                .with_suffix(Cap::ExtendedJoin, format!(" * :{n}"))
        });
        self.deliver_self(&event);
        // away-notify: "a user joins and has an away message set" — members
        // learn the status right away (not on +q/+a, which hide members).
        let away = self.entry.data.lock().away.clone();
        if let Some(away) = away
            && !channel_hides_members(&channel)
        {
            let away_event = Event::new(
                Line::user(&nick, &user, &host)
                    .command("AWAY")
                    .trailing(&away)
                    .body(),
            )
            .with_time(self.now_time());
            deliver::to_channel_capped(&channel, &away_event, Cap::AwayNotify, Some(self.entry.id));
        }
        self.server.record_channel_event(
            &self.server.fold(&display),
            &display,
            &format!("{nick}!{user}@{host}"),
            MessageKind::Join,
            String::new(),
        );

        self.send_topic_on_join(&channel, &display);
        self.send_read_marker(&display);
        // no-implicit-names: clients that negotiated the cap skip the automatic
        // NAMES burst on JOIN (they still get it from an explicit NAMES).
        if !self.caps().has(Cap::NoImplicitNames) {
            self.send_names(&channel, &display);
        }
        self.sync_metadata_on_join(&channel);

        // Tell linked peers a local user joined this channel (with its prefix,
        // so a creator/founder's op status is visible network-wide).
        self.server.propagate_sjoin(
            self.entry.id,
            &display,
            MemberPrefix {
                op: created || is_founder,
                voice: false,
            },
        );
    }

    fn cmd_part(&mut self, params: &[&str]) {
        let Some(&chanlist) = params.first() else {
            self.need_more_params("PART");
            return;
        };
        let reason = params.get(1).copied();
        for name in chanlist.split(',') {
            self.part_one(name, reason);
        }
    }

    fn part_one(&mut self, name: &str, reason: Option<&str>) {
        let folded = self.server.fold(name);
        let Some(channel) = self.server.find_channel(&folded) else {
            self.numeric(ERR_NOSUCHCHANNEL, &[name], Some("No such channel"));
            return;
        };
        let display = {
            let data = channel.data.lock();
            if !data.has_member(self.entry.id) {
                let display = data.name.clone();
                drop(data);
                self.numeric(
                    ERR_NOTONCHANNEL,
                    &[&display],
                    Some("You're not on that channel"),
                );
                return;
            }
            data.name.clone()
        };

        // Let WASM plugins veto the part (fail-open) — e.g. a "no drive-by
        // part during a vote" policy. The user stays in the channel.
        if let Some(plugin_host) = self.server.plugins() {
            let outcome = plugin_host.on_part(&self.entry.nick(), &display, reason.unwrap_or(""));
            self.server.apply_plugin_actions(outcome.actions);
            if outcome.verdict == crate::plugin::Verdict::Block {
                let reason = outcome
                    .reason
                    .as_deref()
                    .unwrap_or("Part blocked by server policy");
                self.fail("PART", "PART_BLOCKED", &[&display], reason);
                return;
            }
        }

        let (nick, user, host) = self.identity();
        let mut line = Line::user(&nick, &user, &host)
            .command("PART")
            .param(&display);
        if let Some(reason) = reason {
            line = line.trailing(reason);
        }
        let event = self.event(line.body());
        // Broadcast to everyone (including the parting client) before removal.
        self.deliver_membership(&channel, &event, || {
            let (n, u, h) = state::ANONYMOUS;
            let mut anon = Line::user(n, u, h).command("PART").param(&display);
            if let Some(reason) = reason {
                anon = anon.trailing(reason);
            }
            Event::new(anon.body()).with_time(self.now_time())
        });
        self.deliver_self(&event);
        self.server.record_channel_event(
            &folded,
            &display,
            &format!("{nick}!{user}@{host}"),
            MessageKind::Part,
            reason.unwrap_or("").to_owned(),
        );

        channel.data.lock().members.remove(&self.entry.id);
        self.entry.data.lock().channels.remove(&folded);
        self.server
            .propagate_spart(self.entry.id, &display, reason.unwrap_or("Leaving"));
        self.server.reap_channel(&folded);
    }

    fn cmd_topic(&mut self, params: &[&str]) {
        let Some(&name) = params.first() else {
            self.need_more_params("TOPIC");
            return;
        };
        let folded = self.server.fold(name);
        let Some(channel) = self.server.find_channel(&folded) else {
            self.numeric(ERR_NOSUCHCHANNEL, &[name], Some("No such channel"));
            return;
        };

        match params.get(1) {
            // A secret or private channel's topic is for its members: to
            // anyone else the channel does not exist (as in NAMES/LIST).
            None if !self.may_list_channel(&channel) => {
                self.numeric(ERR_NOSUCHCHANNEL, &[name], Some("No such channel"));
            }
            None => {
                let (display, topic) = {
                    let d = channel.data.lock();
                    (d.name.clone(), d.topic.clone())
                };
                match topic {
                    Some(t) => {
                        self.numeric(RPL_TOPIC, &[&display], Some(&t.text));
                        self.numeric(
                            RPL_TOPICWHOTIME,
                            &[&display, &t.set_by, &t.set_at.to_string()],
                            None,
                        );
                    }
                    None => self.numeric(RPL_NOTOPIC, &[&display], Some("No topic is set")),
                }
            }
            Some(&new_topic) => {
                // TOPICLEN is advertised, so it is enforced.
                let new_topic = truncate_chars(new_topic, MAX_TOPIC_LEN);
                let (display, is_member, is_op, topic_lock) = {
                    let d = channel.data.lock();
                    let m = d.member(self.entry.id);
                    (
                        d.name.clone(),
                        m.is_some(),
                        m.is_some_and(|m| m.prefix.op),
                        d.modes.topic_lock,
                    )
                };
                if !is_member {
                    self.numeric(
                        ERR_NOTONCHANNEL,
                        &[&display],
                        Some("You're not on that channel"),
                    );
                    return;
                }
                if topic_lock && !is_op {
                    self.numeric(
                        ERR_CHANOPRIVSNEEDED,
                        &[&display],
                        Some("You're not channel operator"),
                    );
                    return;
                }
                // Let WASM plugins veto the topic change (fail-open).
                if let Some(plugin_host) = self.server.plugins() {
                    let outcome = plugin_host.on_topic(&self.entry.nick(), &display, new_topic);
                    self.server.apply_plugin_actions(outcome.actions);
                    if outcome.verdict == crate::plugin::Verdict::Block {
                        let reason = outcome
                            .reason
                            .as_deref()
                            .unwrap_or("Topic change blocked by server policy");
                        self.fail("TOPIC", "TOPIC_BLOCKED", &[display.as_str()], reason);
                        return;
                    }
                }
                let set_at = now_unix();
                // RFC 2811 `+a`: the topic is set by `anonymous`, everywhere.
                let anonymous = channel.data.lock().modes.anonymous;
                let nick = if anonymous {
                    state::ANONYMOUS.0.to_owned()
                } else {
                    self.entry.nick()
                };
                {
                    let mut d = channel.data.lock();
                    d.topic = if new_topic.is_empty() {
                        None
                    } else {
                        Some(Topic {
                            text: new_topic.to_owned(),
                            set_by: nick.clone(),
                            set_at,
                        })
                    };
                }
                let (nick, user, host) = if anonymous {
                    let (n, u, h) = state::ANONYMOUS;
                    (n.to_owned(), u.to_owned(), h.to_owned())
                } else {
                    self.identity()
                };
                let body = Line::user(&nick, &user, &host)
                    .command("TOPIC")
                    .param(&display)
                    .trailing(new_topic)
                    .body();
                // The live TOPIC and its history entry share msgid and time.
                let msgid = self.server.history.next_msgid();
                let now_ms = state::now_millis();
                // No account tag on an anonymous channel either.
                let event = Event::new(body)
                    .with_time(state::format_server_time(now_ms))
                    .with_account(if anonymous { None } else { self.account() })
                    .with_oper(!anonymous && self.entry.data.lock().oper)
                    .with_msgid(msgid.clone());
                deliver::to_channel(&channel, &event, Some(self.entry.id));
                self.deliver_self(&event);
                self.server.record_channel_event_as(
                    &folded,
                    &display,
                    &self.entry.hostmask(),
                    MessageKind::Topic,
                    new_topic.to_owned(),
                    msgid,
                    now_ms,
                );
                self.server.persist_registered(&folded);
                self.server
                    .propagate_topic(self.entry.id, &display, &nick, set_at, new_topic);
            }
        }
    }

    // ----------------------------------------------------------- messaging ---

    fn cmd_message(&mut self, params: &[&str], is_notice: bool, client_tags: Option<String>) {
        self.cmd_message_inner(params, is_notice, client_tags, None);
    }

    /// The message path. `batch_ref`, when set, groups the delivered line into
    /// that batch for `draft/multiline` recipients (see [`Session::flush_multiline`]).
    fn cmd_message_inner(
        &mut self,
        params: &[&str],
        is_notice: bool,
        client_tags: Option<String>,
        batch_ref: Option<&str>,
    ) {
        let Some(&target) = params.first() else {
            if !is_notice {
                self.numeric(ERR_NORECIPIENT, &[], Some("No recipient given"));
            }
            return;
        };
        // An empty text is no text (a multiline batch line may be blank).
        let Some(&text) = params
            .get(1)
            .filter(|t| !t.is_empty() || batch_ref.is_some())
        else {
            if !is_notice {
                self.numeric(ERR_NOTEXTTOSEND, &[], Some("No text to send"));
            }
            return;
        };
        crate::metrics::Metrics::incr(&self.server.metrics.messages_total);
        let command = if is_notice { "NOTICE" } else { "PRIVMSG" };
        let kind = if is_notice {
            MessageKind::Notice
        } else {
            MessageKind::PrivMsg
        };
        let (nick, user, host) = self.identity();
        // Compute the sender's hostmask once; it feeds the history record, the
        // channel relay, and the DM relay below.
        let source_mask = format!("{nick}!{user}@{host}");
        let echo = self.caps().has(Cap::EchoMessage);
        let (is_bot, is_oper) = {
            let d = self.entry.data.lock();
            (d.bot, d.oper)
        };
        let msgid = self.server.history.next_msgid();
        // A line of a multiline batch being delivered shares the batch's time;
        // its msgid is on the batch start (fallback recipients see it on the
        // first non-blank line), and blank lines reach only batch recipients.
        // Linked servers get the batch's lines when it ends (see
        // `relay_batch`).
        let (now_ms, shown_msgid, fallback_tags, blank_batch_line) =
            match (batch_ref, self.multiline_send.as_mut()) {
                (Some(_), Some(ml)) => {
                    let blank = text.is_empty();
                    let shown = (!blank && ml.msgid_pending).then(|| {
                        ml.msgid_pending = false;
                        ml.msgid.clone()
                    });
                    (ml.time_ms, shown, ml.client_tags.clone(), blank)
                }
                _ => (state::now_millis(), Some(msgid.clone()), None, false),
            };
        let (relay_msgid, relay_tags) = (msgid.clone(), client_tags.clone());
        let account = self.account();

        // The relayed line (`:<mask> PRIVMSG <target> :<text>`) must fit the
        // 510-byte frame (512 with CRLF): cut the text so it does, for every
        // recipient and the history alike.
        let text_max = self.message_text_max(command, target);
        let text = truncate_to(text, text_max);
        // STATUSMSG: a leading `@`/`+` on a channel target restricts delivery
        // to members holding at least that prefix (ops, or ops+voiced).
        let (status, target) = split_status(&self.server, target);

        if self.server.is_channel(target) {
            // A batch line goes to the channel the batch was opened for,
            // under whatever name it has now.
            let bound = self
                .multiline_send
                .as_ref()
                .filter(|_| batch_ref.is_some())
                .and_then(|ml| ml.channel.clone());
            let folded = match &bound {
                Some(channel) => self.server.fold(&channel.data.lock().name),
                None => self.server.fold(target),
            };
            let Some(channel) = bound.or_else(|| self.server.find_channel(&folded)) else {
                if !is_notice {
                    self.numeric(ERR_NOSUCHNICK, &[target], Some("No such nick/channel"));
                }
                return;
            };
            if let Some((display, reason)) = self.channel_send_refusal(&channel) {
                if !is_notice {
                    self.numeric(ERR_CANNOTSENDTOCHAN, &[&display], Some(reason));
                }
                return;
            }
            let display = {
                let data = channel.data.lock();
                (data.name.clone(), data.modes.anonymous)
            };
            let (display, anonymous) = display;

            // Let WASM plugins veto or rewrite the message before it is
            // recorded or sent. A rewrite replaces the text everywhere: echo,
            // history, and the S2S relay all carry the same rewritten text.
            let plugin_replacement = match self.server.plugins() {
                Some(plugin_host) => {
                    let outcome = plugin_host.on_channel_message(&nick, &display, text);
                    self.server.apply_plugin_actions(outcome.actions);
                    if outcome.verdict == crate::plugin::Verdict::Block {
                        if !is_notice {
                            let reason = outcome
                                .reason
                                .as_deref()
                                .unwrap_or("Message blocked by server policy");
                            self.fail(command, "MSG_BLOCKED", &[&display], reason);
                        }
                        return;
                    }
                    outcome.replacement
                }
                None => None,
            };
            // A plugin's rewrite fits the frame too.
            let text = truncate_to(plugin_replacement.as_deref().unwrap_or(text), text_max);

            // RFC 2811 `+a`: everyone — the sender's own echo and the history
            // included — sees the message as from the anonymous identity, with
            // no account or bot tag that would unmask the author.
            // Web Push still compares the real account (internally only), so
            // an anonymous message never pushes to its own author's devices.
            let push_account = account.clone();
            let (nick, user, host, source_mask, account, is_bot, is_oper) = if anonymous {
                let (n, u, h) = state::ANONYMOUS;
                (
                    n.to_owned(),
                    u.to_owned(),
                    h.to_owned(),
                    format!("{n}!{u}@{h}"),
                    None,
                    false,
                    false,
                )
            } else {
                (nick, user, host, source_mask, account, is_bot, is_oper)
            };

            // Record for chathistory before delivery so the stored msgid matches
            // what recipients see live. STATUSMSG stays out of the shared
            // history: replaying it to the whole channel would leak it.
            if status.is_none() {
                self.record_message(
                    &folded,
                    HistoryDestination::Channel(channel.clone()),
                    StoredMessage {
                        msgid: msgid.clone(),
                        time_ms: now_ms,
                        source: source_mask.clone(),
                        account: account.clone(),
                        kind,
                        target: display.clone(),
                        text: text.to_owned(),
                    },
                    batch_ref.is_some(),
                );
            }

            let wire_target = match status {
                Some(true) => format!("@{display}"),
                Some(false) => format!("+{display}"),
                None => display.clone(),
            };
            let body = Line::user(&nick, &user, &host)
                .command(command)
                .param(&wire_target)
                .trailing(text)
                .body();
            let mut event = Event::new(body)
                .with_time(state::format_server_time(now_ms))
                .with_account(account)
                .with_bot(is_bot)
                .with_oper(is_oper)
                .with_fallback_tags(fallback_tags.clone());
            if let Some(shown) = shown_msgid.clone() {
                event = event.with_msgid(shown);
            }
            if let Some(tags) = client_tags.clone() {
                event = event.with_client_tags(tags);
            }
            if let Some(reference) = batch_ref {
                event = event.with_batch(Cap::Multiline, reference.to_owned());
            }
            match status {
                _ if blank_batch_line => deliver::to_channel_capped_status(
                    &channel,
                    &event,
                    Cap::Multiline,
                    status,
                    Some(self.entry.id),
                ),
                Some(op_only) => {
                    // Deliver to the prefixed members; echo-message echoes to
                    // the sender regardless of its own prefix.
                    deliver::to_channel_status(&channel, &event, op_only, Some(self.entry.id));
                }
                None => deliver::to_channel(&channel, &event, Some(self.entry.id)),
            }
            // Web Push: members this message mentions (never STATUSMSG).
            // A blank batch line still separates the lines around it in the
            // collected text, so they never join into one word.
            if status.is_none()
                && !is_notice
                && blank_batch_line
                && let Some(push) = self
                    .multiline_send
                    .as_mut()
                    .filter(|_| batch_ref.is_some())
                    .and_then(|ml| ml.channel_push.as_mut())
            {
                push.text.push('\n');
            }
            if status.is_none() && !is_notice && !blank_batch_line && crate::webpush::pushable(text)
            {
                match self.multiline_send.as_mut().filter(|_| batch_ref.is_some()) {
                    // A batch line: collected, and pushed once the batch is
                    // complete (a mention may span concatenated lines).
                    Some(ml) => match ml.channel_push.as_mut() {
                        Some(push) => {
                            if !ml.concat {
                                push.text.push('\n');
                            }
                            push.text.push_str(text);
                        }
                        None => {
                            ml.channel_push = Some(crate::session::ChannelPush {
                                channel: folded.clone(),
                                event: event.clone(),
                                account: push_account.clone(),
                                text: text.to_owned(),
                            });
                        }
                    },
                    None => self.server.push_mentions(
                        &channel,
                        &event,
                        text,
                        Some(self.entry.id),
                        push_account.as_deref(),
                    ),
                }
            }
            // The sender's own copy goes through the session, so a labeled
            // PRIVMSG gets a labeled echo instead of a bare ACK. A multiclient
            // user's other devices always see what this one sent.
            if blank_batch_line {
                // A blank batch line does not exist outside the batch: only
                // the connections that read batches get it.
                self.deliver_own_capped(&event, echo, Cap::Multiline);
            } else if echo {
                self.deliver_self(&event);
            } else {
                self.deliver_siblings(&event);
            }
            // Fan out to peers that have members in this channel, carrying our
            // msgid/time/tags so every server shows the same message identity.
            if !self.collect_batch_relay(batch_ref, &source_mask, &wire_target, None, text) {
                self.server.relay_channel_message(
                    &source_mask,
                    &wire_target,
                    is_notice,
                    Some(relay_msgid),
                    Some(now_ms),
                    relay_tags,
                    text,
                    None,
                );
            }
        } else {
            // Private messages reach plugins only when the operator opted in
            // via `expose_private_messages` (a privacy decision the plugin
            // author never makes); then they may veto or rewrite like any
            // channel message.
            let plugin_replacement = match self.server.plugins() {
                Some(plugin_host) => {
                    let outcome = plugin_host.on_private_message(&nick, target, text);
                    self.server.apply_plugin_actions(outcome.actions);
                    if outcome.verdict == crate::plugin::Verdict::Block {
                        if !is_notice {
                            let reason = outcome
                                .reason
                                .as_deref()
                                .unwrap_or("Message blocked by server policy");
                            self.fail(command, "MSG_BLOCKED", &[target], reason);
                        }
                        return;
                    }
                    outcome.replacement
                }
                None => None,
            };
            // A plugin's rewrite fits the frame too.
            let text = truncate_to(plugin_replacement.as_deref().unwrap_or(text), text_max);
            let folded = self.server.fold(target);
            let (local, remote) = self.dm_destination(batch_ref, &folded);
            let Some(dest) = local else {
                // Not local: relay to a remote user over the S2S link if known.
                if let Some(remote) = remote {
                    // Record the outbound DM so CHATHISTORY covers cross-server
                    // conversations from this side too: keyed by the
                    // recipient found, not looked up by its nick again.
                    let key = self.server.dm_key_with_remote(&nick, &remote);
                    self.record_message(
                        &key,
                        HistoryDestination::Private,
                        StoredMessage {
                            msgid: msgid.clone(),
                            time_ms: now_ms,
                            source: source_mask.clone(),
                            account: account.clone(),
                            kind,
                            target: remote.nick.clone(),
                            text: text.to_owned(),
                        },
                        batch_ref.is_some(),
                    );
                    if !self.collect_batch_relay(
                        batch_ref,
                        &source_mask,
                        &remote.nick,
                        Some(&remote.uid),
                        text,
                    ) {
                        let relayed = crate::s2s::LinkMessage::UserMessage {
                            source: source_mask.clone(),
                            target: remote.nick.clone(),
                            notice: is_notice,
                            msgid: Some(relay_msgid),
                            time_ms: Some(now_ms),
                            tags: relay_tags,
                            text: text.to_owned(),
                        };
                        self.server
                            .send_towards(&remote.server_sid, relayed.to_line());
                    }
                    // The sender's copy carries the batch identity, as for a
                    // local recipient: the batch msgid is the one REDACT knows.
                    // Its other devices see it whatever this one negotiated,
                    // as for a local recipient.
                    {
                        let body = Line::user(&nick, &user, &host)
                            .command(command)
                            .param(&remote.nick)
                            .trailing(text)
                            .body();
                        let mut event = Event::new(body)
                            .with_time(state::format_server_time(now_ms))
                            .with_account(account)
                            .with_bot(is_bot)
                            .with_oper(is_oper)
                            .with_fallback_tags(fallback_tags);
                        if let Some(shown) = shown_msgid {
                            event = event.with_msgid(shown);
                        }
                        if let Some(tags) = client_tags {
                            event = event.with_client_tags(tags);
                        }
                        if let Some(reference) = batch_ref {
                            event = event.with_batch(Cap::Multiline, reference.to_owned());
                        }
                        if blank_batch_line {
                            self.deliver_own_capped(&event, echo, Cap::Multiline);
                        } else if echo {
                            self.deliver_self(&event);
                        } else {
                            self.deliver_siblings(&event);
                        }
                    }
                    if !is_notice && let Some(away) = &remote.away {
                        self.numeric(RPL_AWAY, &[&remote.nick], Some(away));
                    }
                } else if !is_notice {
                    self.numeric(ERR_NOSUCHNICK, &[target], Some("No such nick/channel"));
                }
                return;
            };
            let dest_nick = dest.nick();
            // Record the DM under the private conversation key (both parties can
            // replay it via CHATHISTORY of the other's nick).
            // Keyed by the recipient found, not looked up by its nick again.
            let key = crate::history::pair_key(
                &self.server.dm_identity(&nick),
                &self.server.client_dm_identity(&dest),
            );
            self.record_message(
                &key,
                HistoryDestination::Private,
                StoredMessage {
                    msgid: msgid.clone(),
                    time_ms: now_ms,
                    source: source_mask.clone(),
                    account: account.clone(),
                    kind,
                    target: dest_nick.clone(),
                    text: text.to_owned(),
                },
                batch_ref.is_some(),
            );
            let body = Line::user(&nick, &user, &host)
                .command(command)
                .param(&dest_nick)
                .trailing(text)
                .body();
            let mut event = Event::new(body)
                .with_time(state::format_server_time(now_ms))
                .with_account(account)
                .with_bot(is_bot)
                .with_oper(is_oper)
                .with_fallback_tags(fallback_tags);
            if let Some(shown) = shown_msgid {
                event = event.with_msgid(shown);
            }
            if let Some(tags) = client_tags {
                event = event.with_client_tags(tags);
            }
            if let Some(reference) = batch_ref {
                event = event.with_batch(Cap::Multiline, reference.to_owned());
            }
            // A SILENCE'd sender is dropped without telling either side (the
            // point of a server-side ignore).
            let silenced = dest.silences(&source_mask);
            // A line of a batch to oneself goes to every device once, as its
            // recipient, by the sender's own path below (this connection's
            // copy keeps the batch's label).
            let batch_to_self = batch_ref.is_some() && dest.id == self.entry.id;
            if !silenced && !batch_to_self {
                // A blank batch line exists only inside the batch: it goes
                // to the recipient's devices with the cap alone.
                if blank_batch_line {
                    deliver::to_client_capped(&dest, &event, Cap::Multiline);
                } else {
                    deliver::to_client(&dest, &event);
                }
                // One push per multiline batch, not one per line: the
                // first line that would push uses it.
                if !is_notice
                    && !blank_batch_line
                    && dest.id != self.entry.id
                    && crate::webpush::pushable(text)
                    && self
                        .multiline_send
                        .as_mut()
                        .filter(|_| batch_ref.is_some())
                        .is_none_or(|ml| ml.pushed.insert(dest.id))
                {
                    self.server
                        .push_to(&dest, &event, self.account().as_deref());
                }
            }
            // The sender's copy: with echo-message, or as the recipient of
            // its own batch (one it did not silence).
            let echo = echo || (batch_to_self && !silenced);
            if blank_batch_line {
                // A blank batch line does not exist outside the batch: only
                // the connections that read batches get it.
                self.deliver_own_capped(&event, echo, Cap::Multiline);
            } else if echo {
                self.deliver_self(&event);
            } else if dest.id != self.entry.id || batch_to_self {
                self.deliver_siblings(&event);
            }
            if !is_notice && let Some(away) = dest.data.lock().away.clone() {
                self.numeric(RPL_AWAY, &[&dest_nick], Some(&away));
            }
        }
    }

    fn cmd_away(&mut self, params: &[&str]) {
        let (away_msg, ack) = match params.first() {
            Some(&msg) if !msg.is_empty() => (
                // AWAYLEN is advertised, so it is enforced.
                Some(truncate_chars(msg, MAX_AWAY_LEN).to_owned()),
                "You have been marked as being away",
            ),
            _ => (None, "You are no longer marked as being away"),
        };
        self.entry.data.lock().away = away_msg.clone();
        let code = if away_msg.is_some() {
            RPL_NOWAWAY
        } else {
            RPL_UNAWAY
        };
        self.numeric(code, &[], Some(ack));

        // draft/pre-away: a pre-registration AWAY only records the status — the
        // user is not yet in any channel, nor introduced to linked peers, so
        // there is nothing to notify (and the change in nick status, once the
        // user registers, is reported by the normal registration burst).
        if !self.registered {
            return;
        }

        // away-notify: tell capable co-members about the change.
        let (nick, user, host) = self.identity();
        let mut line = Line::user(&nick, &user, &host).command("AWAY");
        if let Some(msg) = &away_msg {
            line = line.trailing(msg);
        }
        let event = self.event(line.body());
        self.propagate_monitored(&event, Cap::AwayNotify, false);
        // Sync the away state to linked peers (remote WHOIS / away-notify).
        self.server
            .propagate_away(self.entry.id, away_msg.as_deref());
        if let Some(plugins) = self.server.plugins() {
            let outcome = plugins.on_away(&nick, away_msg.as_deref());
            self.server.apply_plugin_actions(outcome.actions);
        }
    }

    // -------------------------------------------------------------- queries ---

    /// `TAGMSG <target>` — relay a client's message tags (e.g. `+typing`,
    /// `+reply`, `+draft/react`) to a channel or user with no message body.
    /// Only recipients with `message-tags` receive it.
    fn cmd_tagmsg(&mut self, msg: &Message<'_>) {
        let params = msg.params.as_slice();
        let Some(&target) = params.first() else {
            self.need_more_params("TAGMSG");
            return;
        };
        let Some(tagstr) = client_tag_string(msg) else {
            return; // no client tags to relay — nothing to do
        };
        if self.call_policy(msg, target) == calls::CallVerdict::Done {
            return;
        }
        let (nick, user, host) = self.identity();
        let source_mask = format!("{nick}!{user}@{host}");
        let echo = self.caps().has(Cap::EchoMessage);
        let (is_bot, is_oper) = {
            let d = self.entry.data.lock();
            (d.bot, d.oper)
        };
        let msgid = self.server.history.next_msgid();
        let now_ms = state::now_millis();
        // TAGMSGs meant to last (`+draft/persist`, reactions, and taking a
        // reaction back with `+draft/unreact`) are kept in history and
        // replayed to event-playback clients.
        let persist = tagstr.split(';').any(|t| {
            matches!(
                t.split('=').next(),
                Some("+draft/persist" | "+draft/react" | "+draft/unreact")
            )
        });

        if self.server.is_channel(target) {
            let folded = self.server.fold(target);
            let Some(channel) = self.server.find_channel(&folded) else {
                self.numeric(ERR_NOSUCHNICK, &[target], Some("No such nick/channel"));
                return;
            };
            let hostmask = self.entry.hostmask();
            let account = self.account();
            let (display, blocked, anonymous) = {
                let d = channel.data.lock();
                let member = d.member(self.entry.id);
                (
                    d.name.clone(),
                    (d.modes.no_external && member.is_none())
                        || banned_from_speaking(&d, member, &hostmask, account.as_deref()),
                    d.modes.anonymous,
                )
            };
            if blocked {
                self.numeric(
                    ERR_CANNOTSENDTOCHAN,
                    &[&display],
                    Some("Cannot send to channel"),
                );
                return;
            }
            // RFC 2811 `+a`: typing notices and reactions must not unmask the
            // sender either.
            let (shown, account, is_bot, is_oper) = if anonymous {
                let (n, u, h) = state::ANONYMOUS;
                (format!("{n}!{u}@{h}"), None, false, false)
            } else {
                (source_mask.clone(), self.account(), is_bot, is_oper)
            };
            let event = Event::new(format!(":{shown} TAGMSG {display}"))
                .with_client_tags(tagstr.clone())
                .with_time(state::format_server_time(now_ms))
                .with_msgid(msgid.clone())
                .with_account(account)
                .with_bot(is_bot)
                .with_oper(is_oper);
            deliver::to_channel_capped(&channel, &event, Cap::MessageTags, Some(self.entry.id));
            if echo && self.caps().has(Cap::MessageTags) {
                self.deliver_self(&event);
            }
            if persist && !channel_hides_members(&channel) {
                self.server.record_channel_history(
                    &folded,
                    Some(&channel),
                    Arc::new(StoredMessage {
                        msgid: msgid.clone(),
                        time_ms: now_ms,
                        source: shown.clone(),
                        account: self.account(),
                        kind: MessageKind::Tagmsg,
                        target: display.clone(),
                        text: tagstr.clone(),
                    }),
                );
            }
            // Members on linked servers get it too (typing/react/reply are
            // useless if they stop at the server boundary).
            self.server.relay_tagmsg(
                &source_mask,
                &display,
                &tagstr,
                None,
                Some((msgid.as_str(), now_ms)),
            );
        } else {
            let folded = self.server.fold(target);
            let Some(dest) = self.server.find_client(&folded) else {
                // Not local: route it to the user's server over S2S.
                if let Some(remote) = self.server.find_remote_user(&folded) {
                    // Kept on this side as for a local DM (the target's
                    // server keeps its own copy).
                    if persist {
                        self.server.history.record(
                            &self.server.dm_key(&nick, &folded),
                            Arc::new(StoredMessage {
                                msgid: msgid.clone(),
                                time_ms: now_ms,
                                source: source_mask.clone(),
                                account: self.account(),
                                kind: MessageKind::Tagmsg,
                                target: remote.nick.clone(),
                                text: tagstr.clone(),
                            }),
                        );
                    }
                    self.server.send_tagmsg_towards_as(
                        &remote.server_sid,
                        &source_mask,
                        &remote.nick,
                        &tagstr,
                        Some((msgid.as_str(), now_ms)),
                    );
                    if echo && self.caps().has(Cap::MessageTags) {
                        let event = Event::new(format!(":{source_mask} TAGMSG {}", remote.nick))
                            .with_client_tags(tagstr)
                            .with_time(state::format_server_time(now_ms))
                            .with_msgid(msgid.clone())
                            .with_account(self.account())
                            .with_bot(is_bot)
                            .with_oper(is_oper);
                        self.deliver_self(&event);
                    }
                    return;
                }
                self.numeric(ERR_NOSUCHNICK, &[target], Some("No such nick/channel"));
                return;
            };
            let event = Event::new(format!(":{source_mask} TAGMSG {}", dest.nick()))
                .with_client_tags(tagstr.clone())
                .with_time(state::format_server_time(now_ms))
                .with_msgid(msgid.clone())
                .with_account(self.account())
                .with_bot(is_bot)
                .with_oper(is_oper);
            if persist {
                self.server.history.record(
                    &self.server.dm_key(&nick, &dest.nick()),
                    Arc::new(StoredMessage {
                        msgid: msgid.clone(),
                        time_ms: now_ms,
                        source: source_mask.clone(),
                        account: self.account(),
                        kind: MessageKind::Tagmsg,
                        target: dest.nick(),
                        text: tagstr.clone(),
                    }),
                );
            }
            // To oneself as to anyone: the delivered copy, plus the (labeled)
            // echo with echo-message — like PRIVMSG to oneself.
            if dest.caps().has(Cap::MessageTags) {
                deliver::to_client(&dest, &event);
            }
            if echo && self.caps().has(Cap::MessageTags) {
                self.deliver_self(&event);
            }
        }
    }

    /// Whether this client may see `channel`'s membership (NAMES/WHO): a
    /// secret (`+s`) or private (`+p`) channel discloses it only to members
    /// and operators.
    fn may_list_channel(&self, channel: &Arc<ChannelEntry>) -> bool {
        let (hidden, is_member) = {
            let d = channel.data.lock();
            (
                d.modes.secret || d.modes.private,
                d.members.contains_key(&self.entry.id),
            )
        };
        !hidden || is_member || self.entry.data.lock().oper
    }

    fn cmd_names(&mut self, params: &[&str]) {
        let Some(&target) = params.first() else {
            self.numeric(RPL_ENDOFNAMES, &["*"], Some("End of /NAMES list"));
            return;
        };
        for name in target.split(',') {
            let folded = self.server.fold(name);
            match self.server.find_channel(&folded) {
                Some(channel) if self.may_list_channel(&channel) => {
                    let display = channel.data.lock().name.clone();
                    self.send_names(&channel, &display);
                }
                // Unknown channel, or a secret channel the requester cannot see:
                // reveal nothing beyond the terminator.
                _ => self.numeric(RPL_ENDOFNAMES, &[name], Some("End of /NAMES list")),
            }
        }
    }

    /// A channel's topic and (unless `no-implicit-names`) member list, as
    /// sent after a JOIN — also how an attached multiclient connection
    /// learns the channels its user is already in.
    pub(crate) fn replay_channel(&self, channel: &Arc<ChannelEntry>, display: &str) {
        self.send_topic_on_join(channel, display);
        if !self.caps().has(Cap::NoImplicitNames) {
            self.send_names(channel, display);
        }
    }

    fn send_topic_on_join(&self, channel: &Arc<ChannelEntry>, display: &str) {
        let topic = channel.data.lock().topic.clone();
        if let Some(t) = topic {
            self.numeric(RPL_TOPIC, &[display], Some(&t.text));
            self.numeric(
                RPL_TOPICWHOTIME,
                &[display, &t.set_by, &t.set_at.to_string()],
                None,
            );
        }
    }

    fn send_names(&self, channel: &Arc<ChannelEntry>, display: &str) {
        let multi = self.caps().has(Cap::MultiPrefix);
        let userhost = self.caps().has(Cap::UserhostInNames);
        // Channel status symbol: `@` secret (+s), `*` private (+p), `=` public.
        let (symbol, hide_others) = {
            let d = channel.data.lock();
            let symbol = if d.modes.secret {
                "@"
            } else if d.modes.private {
                "*"
            } else {
                "="
            };
            // RFC 2811: on a quiet or anonymous channel the membership is not
            // disclosed — each member sees only themselves.
            (symbol, d.modes.quiet || d.modes.anonymous)
        };

        let mut names: Vec<String> = Vec::new();
        for (entry, prefix) in channel.member_snapshot() {
            if hide_others && entry.id != self.entry.id {
                continue;
            }
            let d = entry.data.lock();
            names.push(if userhost {
                format!("{}{}!{}@{}", prefix.render(multi), d.nick, d.user, d.host)
            } else {
                format!("{}{}", prefix.render(multi), d.nick)
            });
        }
        for member in channel.remote_member_snapshot() {
            if hide_others {
                break;
            }
            names.push(if userhost {
                format!("{}{}", member.prefix.render(multi), member.hostmask())
            } else {
                format!("{}{}", member.prefix.render(multi), member.nick)
            });
        }

        let mut chunk = String::new();
        for name in &names {
            if !chunk.is_empty() && chunk.len() + 1 + name.len() > 400 {
                self.numeric(RPL_NAMREPLY, &[symbol, display], Some(&chunk));
                chunk.clear();
            }
            if !chunk.is_empty() {
                chunk.push(' ');
            }
            chunk.push_str(name);
        }
        if !chunk.is_empty() {
            self.numeric(RPL_NAMREPLY, &[symbol, display], Some(&chunk));
        }
        self.numeric(RPL_ENDOFNAMES, &[display], Some("End of /NAMES list"));
    }

    fn cmd_who(&mut self, params: &[&str]) {
        // A bare WHO is a mask query over everyone, and must still terminate
        // with RPL_ENDOFWHO like every other form.
        let target = params.first().copied().unwrap_or("0");
        // Second parameter: WHOX `%<fields>[,querytype]` selects the extended
        // RPL_WHOSPCRPL (354) form; a legacy `o` before any `%` limits the
        // result to IRC operators.
        let second = params.get(1).copied().unwrap_or("");
        let whox = parse_whox(second);
        let opers_only = second.split('%').next().unwrap_or("").contains('o');
        let reply = |s: &Self, chan: &str, row: &WhoRow| {
            if opers_only && !row.oper {
                return;
            }
            match &whox {
                Some(req) => s.who_reply_x(chan, row, req),
                None => s.who_reply(chan, row),
            }
        };

        if self.server.is_channel(target) {
            let folded = self.server.fold(target);
            if let Some(channel) = self.server.find_channel(&folded)
                && self.may_list_channel(&channel)
            {
                let (display, hide_others) = {
                    let d = channel.data.lock();
                    (d.name.clone(), d.modes.quiet || d.modes.anonymous)
                };
                for (entry, prefix) in channel.member_snapshot() {
                    // Quiet/anonymous channels disclose only the requester.
                    if hide_others && entry.id != self.entry.id {
                        continue;
                    }
                    reply(self, &display, &self.who_row_local(&entry, prefix));
                }
                // Members on linked servers are part of the channel too.
                for member in channel
                    .remote_member_snapshot()
                    .into_iter()
                    .filter(|_| !hide_others)
                {
                    if let Some(user) = self
                        .server
                        .find_remote_user(&self.server.fold(&member.nick))
                    {
                        reply(self, &display, &Self::who_row_remote(&user, member.prefix));
                    }
                }
            }
        } else if !target.contains('*') && !target.contains('?') && target != "0" {
            // An exact nickname (local or remote).
            let folded = self.server.fold(target);
            if let Some(entry) = self.server.find_client(&folded) {
                reply(
                    self,
                    "*",
                    &self.who_row_local(&entry, MemberPrefix::default()),
                );
            } else if let Some(user) = self.server.find_remote_user(&folded) {
                reply(
                    self,
                    "*",
                    &Self::who_row_remote(&user, MemberPrefix::default()),
                );
            }
        } else {
            // Mask WHO (`0` means everyone). Matches nick, username, host, or
            // realname. Invisible (+i) users are hidden from non-operators who
            // do not share a channel with them.
            let mask = if target == "0" { "*" } else { target };
            let (requester_oper, requester_channels) = {
                let d = self.entry.data.lock();
                (d.oper, d.channels.clone())
            };
            for entry in self.server.clients_snapshot() {
                let visible = {
                    let d = entry.data.lock();
                    // Services are not users: SERVLIST lists them, WHO doesn't.
                    if !d.registered || d.service {
                        continue;
                    }
                    if !(crate::mask::matches(mask, &d.nick)
                        || crate::mask::matches(mask, &d.user)
                        || crate::mask::matches(mask, &d.host)
                        || crate::mask::matches(mask, &d.realname))
                    {
                        continue;
                    }
                    !d.invisible
                        || requester_oper
                        || entry.id == self.entry.id
                        || d.channels.iter().any(|c| requester_channels.contains(c))
                };
                if visible {
                    reply(
                        self,
                        "*",
                        &self.who_row_local(&entry, MemberPrefix::default()),
                    );
                }
            }
            for user in self.server.remote_users_snapshot() {
                if crate::mask::matches(mask, &user.nick)
                    || crate::mask::matches(mask, &user.user)
                    || crate::mask::matches(mask, &user.host)
                    || crate::mask::matches(mask, &user.realname)
                {
                    reply(
                        self,
                        "*",
                        &Self::who_row_remote(&user, MemberPrefix::default()),
                    );
                }
            }
        }
        self.numeric(RPL_ENDOFWHO, &[target], Some("End of /WHO list"));
    }

    /// Build a WHO result row for a local client.
    fn who_row_local(&self, entry: &Arc<ClientEntry>, prefix: MemberPrefix) -> WhoRow {
        let can_see_ip = self.entry.data.lock().oper || entry.id == self.entry.id;
        let d = entry.data.lock();
        WhoRow {
            nick: d.nick.clone(),
            user: d.user.clone(),
            host: d.host.clone(),
            ip: can_see_ip.then(|| d.real_ip.clone()),
            server: self.server_name().to_owned(),
            realname: d.realname.clone(),
            away: d.away.is_some(),
            oper: d.oper,
            bot: d.bot,
            account: d.account.clone(),
            idle: now_unix().saturating_sub(d.last_active),
            hops: 0,
            prefix,
        }
    }

    /// Build a WHO result row for a user on a linked server.
    fn who_row_remote(user: &state::RemoteUser, prefix: MemberPrefix) -> WhoRow {
        WhoRow {
            nick: user.nick.clone(),
            user: user.user.clone(),
            host: user.host.clone(),
            ip: None,
            server: user.server_sid.clone(),
            realname: user.realname.clone(),
            away: user.away.is_some(),
            oper: false,
            bot: user.bot,
            account: user.account.clone(),
            idle: 0,
            hops: 1,
            prefix,
        }
    }

    /// Emit an extended WHOX reply (`RPL_WHOSPCRPL`, 354) with only the requested
    /// fields, in the canonical WHOX order (realname, if requested, is trailing).
    fn who_reply_x(&self, channel: &str, row: &WhoRow, req: &WhoxRequest) {
        let multi = self.caps().has(Cap::MultiPrefix);
        let has = |c: char| req.fields.contains(c);
        let mut fields: Vec<String> = Vec::new();
        if has('t') {
            fields.push(req.querytype.clone().unwrap_or_else(|| "0".to_owned()));
        }
        if has('c') {
            fields.push(channel.to_owned());
        }
        if has('u') {
            fields.push(row.user.clone());
        }
        if has('i') {
            fields.push(
                row.ip
                    .clone()
                    .unwrap_or_else(|| "255.255.255.255".to_owned()),
            );
        }
        if has('h') {
            fields.push(row.host.clone());
        }
        if has('s') {
            fields.push(row.server.clone());
        }
        if has('n') {
            fields.push(row.nick.clone());
        }
        if has('f') {
            fields.push(row.flags(multi));
        }
        if has('d') {
            fields.push(row.hops.to_string());
        }
        if has('l') {
            fields.push(row.idle.to_string());
        }
        if has('a') {
            fields.push(row.account.clone().unwrap_or_else(|| "0".to_owned()));
        }
        if has('o') {
            fields.push(if row.prefix.op { "999" } else { "n/a" }.to_owned());
        }
        let realname = has('r').then(|| row.realname.clone());
        let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
        self.numeric(RPL_WHOSPCRPL, &refs, realname.as_deref());
    }

    fn who_reply(&self, channel: &str, row: &WhoRow) {
        let multi = self.caps().has(Cap::MultiPrefix);
        let flags = row.flags(multi);
        let hop_real = format!("{} {}", row.hops, row.realname);
        self.numeric(
            RPL_WHOREPLY,
            &[
                channel,
                &row.user,
                &row.host,
                &row.server,
                &row.nick,
                &flags,
            ],
            Some(&hop_real),
        );
    }

    /// `WHOIS [<server>] <nicklist>` — the optional first parameter targets a
    /// server (we answer for the whole network anyway, so it is only skipped),
    /// and the nick list may be comma-separated.
    fn cmd_whois(&mut self, params: &[&str]) {
        if params.is_empty() {
            self.numeric(ERR_NONICKNAMEGIVEN, &[], Some("No nickname given"));
            return;
        }
        // Two parameters means `WHOIS <server> <nick>`: the nick is the last.
        let list = params.last().copied().unwrap_or_default();
        for nick in list.split(',').filter(|n| !n.is_empty()) {
            self.whois_one(nick);
        }
    }

    fn whois_one(&mut self, target: &str) {
        let folded = self.server.fold(target);
        let Some(entry) = self.server.find_client(&folded) else {
            // Fall back to a remote (linked) user if we know one.
            if let Some(remote) = self.server.find_remote_user(&folded) {
                self.numeric(
                    RPL_WHOISUSER,
                    &[&remote.nick, &remote.user, &remote.host, "*"],
                    Some(&remote.realname),
                );
                if remote.bot {
                    self.numeric(RPL_WHOISBOT, &[&remote.nick], Some("is a bot"));
                }
                // A linked user's profile travels with its account record
                // (`SACCT`), so it answers for the remote connection.
                if let Some(account) = &remote.account {
                    let stored = self.server.accounts.profile(account);
                    for (key, label) in profile::WHOIS {
                        if let Some(value) = stored.get(*key) {
                            self.numeric(
                                RPL_WHOISSPECIAL,
                                &[&remote.nick],
                                Some(&format!("{label}: {value}")),
                            );
                        }
                    }
                }
                self.numeric(
                    RPL_WHOISSERVER,
                    &[&remote.nick, &remote.server_sid],
                    Some("remote server"),
                );
                if let Some(account) = &remote.account {
                    self.numeric(
                        RPL_WHOISACCOUNT,
                        &[&remote.nick, account],
                        Some("is logged in as"),
                    );
                }
                if remote.oper {
                    self.numeric(
                        RPL_WHOISOPERATOR,
                        &[&remote.nick],
                        Some("is an IRC operator"),
                    );
                }
                if let Some(away) = &remote.away {
                    self.numeric(RPL_AWAY, &[&remote.nick], Some(away));
                }
                self.numeric(RPL_ENDOFWHOIS, &[&remote.nick], Some("End of /WHOIS list"));
                return;
            }
            self.numeric(ERR_NOSUCHNICK, &[target], Some("No such nick/channel"));
            self.numeric(RPL_ENDOFWHOIS, &[target], Some("End of /WHOIS list"));
            return;
        };

        let (
            nick,
            user,
            host,
            real_ip,
            realname,
            away,
            account,
            channels,
            connected_at,
            last_active,
            target_oper,
            target_secure,
        ) = {
            let d = entry.data.lock();
            (
                d.nick.clone(),
                d.user.clone(),
                d.host.clone(),
                d.real_ip.clone(),
                d.realname.clone(),
                d.away.clone(),
                d.account.clone(),
                d.channels.clone(),
                d.connected_at,
                d.last_active,
                d.oper,
                d.secure,
            )
        };
        let requester_oper = self.entry.data.lock().oper;
        let is_self = entry.id == self.entry.id;
        let (target_bot, target_kx, target_meta) = {
            let d = entry.data.lock();
            (d.bot, d.tls_kx.clone(), d.metadata.clone())
        };

        self.numeric(RPL_WHOISUSER, &[&nick, &user, &host, "*"], Some(&realname));
        if target_bot {
            self.numeric(RPL_WHOISBOT, &[&nick], Some("is a bot"));
        }
        for (key, label) in profile::WHOIS {
            if let Some(value) = target_meta.get(*key) {
                self.numeric(
                    RPL_WHOISSPECIAL,
                    &[&nick],
                    Some(&format!("{label}: {value}")),
                );
            }
        }

        // Operators (and the user themselves) see the real IP behind any cloak.
        if requester_oper || is_self {
            let actual = format!("{user}@{real_ip}");
            self.numeric(
                RPL_WHOISACTUALLY,
                &[&nick, &actual, &real_ip],
                Some("Is actually using host"),
            );
        }
        // A `mark` DNSBL listing is operator information only.
        if requester_oper && let Some(zone) = entry.data.lock().dnsbl_mark.clone() {
            self.numeric(
                RPL_WHOISSPECIAL,
                &[&nick],
                Some(&format!("is listed in DNSBL {zone}")),
            );
        }

        let mut chanlist = Vec::new();
        for folded in &channels {
            if let Some(channel) = self.server.find_channel(folded) {
                let data = channel.data.lock();
                // Secret (and RFC 2811 private) channels stay hidden from
                // non-members only: the target themself, a co-member, and
                // operators still see them. Quiet/anonymous channels never
                // reveal who is in them.
                if (data.modes.quiet || data.modes.anonymous) && !is_self && !requester_oper {
                    continue;
                }
                if (data.modes.secret || data.modes.private)
                    && !is_self
                    && !requester_oper
                    && !data.has_member(self.entry.id)
                {
                    continue;
                }
                if let Some(member) = data.member(entry.id) {
                    chanlist.push(format!("{}{}", member.prefix.symbol(), data.name));
                }
            }
        }
        if !chanlist.is_empty() {
            self.numeric(RPL_WHOISCHANNELS, &[&nick], Some(&chanlist.join(" ")));
        }

        self.numeric(
            RPL_WHOISSERVER,
            &[&nick, self.server_name()],
            Some(&self.server.info.description),
        );
        if target_oper {
            self.numeric(RPL_WHOISOPERATOR, &[&nick], Some("is an IRC operator"));
        }
        if target_secure {
            let text = match &target_kx {
                Some(kx) if crate::pqtls::is_hybrid_name(kx) => {
                    format!("is using a secure connection (post-quantum key exchange {kx})")
                }
                Some(kx) => format!("is using a secure connection (key exchange {kx})"),
                None => "is using a secure connection".to_owned(),
            };
            self.numeric(RPL_WHOISSECURE, &[&nick], Some(&text));
        }
        let idle = now_unix().saturating_sub(last_active);
        self.numeric(
            RPL_WHOISIDLE,
            &[&nick, &idle.to_string(), &connected_at.to_string()],
            Some("seconds idle, signon time"),
        );
        if let Some(account) = account {
            self.numeric(
                RPL_WHOISACCOUNT,
                &[&nick, &account],
                Some("is logged in as"),
            );
        }
        if let Some(away) = away {
            self.numeric(RPL_AWAY, &[&nick], Some(&away));
        }
        self.numeric(RPL_ENDOFWHOIS, &[&nick], Some("End of /WHOIS list"));
    }

    // ----------------------------------------------------------------- MODE ---

    fn cmd_mode(&mut self, params: &[&str]) {
        let Some(&target) = params.first() else {
            self.need_more_params("MODE");
            return;
        };
        if self.server.is_channel(target) {
            self.channel_mode(target, &params[1..]);
        } else {
            self.user_mode(target, &params[1..]);
        }
    }

    fn user_mode(&mut self, target: &str, args: &[&str]) {
        if self.server.fold(target) != self.server.fold(&self.entry.nick()) {
            // A nick nobody holds is "no such nick", not "not your modes".
            let folded = self.server.fold(target);
            if self.server.presence_mask(&folded).is_none() {
                self.numeric(ERR_NOSUCHNICK, &[target], Some("No such nick/channel"));
                return;
            }
            self.numeric(
                ERR_USERSDONTMATCH,
                &[],
                Some("Cannot change mode for other users"),
            );
            return;
        }
        // Query form: `MODE <self>` reports the current user modes.
        let Some(&flags) = args.first() else {
            let modes = render_user_modes(&self.entry.data.lock());
            self.numeric(RPL_UMODEIS, &[&modes], None);
            return;
        };

        let mut changed = state::ModeAccum::default();
        let mut unknown: Option<char> = None;
        {
            let mut d = self.entry.data.lock();
            let mut adding = true;
            for c in flags.chars() {
                match c {
                    '+' => adding = true,
                    '-' => adding = false,
                    'i' if d.invisible != adding => {
                        d.invisible = adding;
                        changed.push(adding, 'i');
                    }
                    'w' if d.wallops != adding => {
                        d.wallops = adding;
                        changed.push(adding, 'w');
                    }
                    // Bot-mode (`+B`): a client self-declares as a bot. Freely
                    // settable and clearable, mirroring the IRCv3 spec's example.
                    c if c == BOT_UMODE => {
                        if d.bot != adding {
                            d.bot = adding;
                            changed.push(adding, BOT_UMODE);
                        }
                    }
                    // Users may de-op themselves but can only gain `+o` via OPER.
                    'o' if !adding && d.oper => {
                        d.oper = false;
                        changed.push(false, 'o');
                    }
                    'i' | 'w' | 'o' => {} // no-op change
                    other => unknown = Some(other),
                }
            }
        }
        if let Some(flag) = unknown {
            self.numeric(
                ERR_UMODEUNKNOWNFLAG,
                &[&flag.to_string()],
                Some("Unknown MODE flag"),
            );
        }
        if !changed.is_empty() {
            let (nick, user, host) = self.identity();
            self.send(
                Line::user(&nick, &user, &host)
                    .command("MODE")
                    .param(&nick)
                    .param(&changed.flags),
            );
            // Linked servers track oper status and invisibility (remote WHOIS,
            // LUSERS, oper-only visibility).
            self.server.propagate_umodes(self.entry.id, &changed.flags);
        }
    }

    /// Report one channel list mode (`+b`/`+e`/`+I`) and its terminator.
    fn send_list_mode(&self, channel: &Arc<ChannelEntry>, which: char) {
        let (display, entries) = {
            let d = channel.data.lock();
            let list = match which {
                'b' => &d.bans,
                'e' => &d.exceptions,
                _ => &d.invex,
            };
            (d.name.clone(), list.clone())
        };
        let (item, end, endmsg) = match which {
            'b' => (RPL_BANLIST, RPL_ENDOFBANLIST, "End of channel ban list"),
            'e' => (
                RPL_EXCEPTLIST,
                RPL_ENDOFEXCEPTLIST,
                "End of channel exception list",
            ),
            _ => (
                RPL_INVEXLIST,
                RPL_ENDOFINVEXLIST,
                "End of channel invite exception list",
            ),
        };
        for entry in &entries {
            self.numeric(
                item,
                &[
                    &display,
                    &entry.mask,
                    &entry.set_by,
                    &entry.set_at.to_string(),
                ],
                None,
            );
        }
        self.numeric(end, &[&display], Some(endmsg));
    }

    fn channel_mode(&mut self, target: &str, args: &[&str]) {
        let folded = self.server.fold(target);
        let Some(channel) = self.server.find_channel(&folded) else {
            self.numeric(ERR_NOSUCHCHANNEL, &[target], Some("No such channel"));
            return;
        };
        // A secret or private channel does not exist for outsiders: no
        // modes, no ban lists (which hold members' hostmasks), and no
        // "not an operator" hint either.
        if !self.may_list_channel(&channel) {
            self.numeric(ERR_NOSUCHCHANNEL, &[target], Some("No such channel"));
            return;
        }

        // Query: report current modes.
        if args.is_empty() {
            let (display, flags, margs, created) = {
                let d = channel.data.lock();
                let (flags, margs) = d.modes.render(false);
                (d.name.clone(), flags, margs, d.created_at)
            };
            let mut line = Line::server(self.server_name())
                .code(RPL_CHANNELMODEIS)
                .param(&self.nick_or_star())
                .param(&display)
                .param(&flags);
            for arg in &margs {
                line = line.param(arg);
            }
            self.send(line);
            self.numeric(RPL_CREATIONTIME, &[&display, &created.to_string()], None);
            return;
        }

        // A bare list mode with no mask is a *query*, e.g. `MODE #chan b`,
        // `MODE #chan +b`, or several at once (`MODE #chan +beI`). Allowed for
        // anyone; only a genuine list query (no arguments) takes this path.
        if args.len() == 1 {
            let letters: Vec<char> = args[0]
                .trim_start_matches('+')
                .chars()
                .filter(|c| matches!(c, 'b' | 'e' | 'I'))
                .collect();
            let only_list_modes = !letters.is_empty()
                && args[0].chars().all(|c| matches!(c, 'b' | 'e' | 'I' | '+'))
                && !args[0].starts_with('-');
            if only_list_modes {
                for which in letters {
                    self.send_list_mode(&channel, which);
                }
                return;
            }
        }

        // RFC 2811 §2.2: a modeless channel supports no mode changes at all.
        if casemap::is_modeless_channel(target) {
            let display = channel.data.lock().name.clone();
            self.numeric(
                ERR_NOCHANMODES,
                &[&display],
                Some("Channel doesn't support modes"),
            );
            return;
        }

        // Setting modes requires channel-operator privilege.
        let (display, is_member, is_op) = {
            let d = channel.data.lock();
            let m = d.member(self.entry.id);
            (d.name.clone(), m.is_some(), m.is_some_and(|m| m.prefix.op))
        };
        if !is_member {
            self.numeric(
                ERR_NOTONCHANNEL,
                &[&display],
                Some("You're not on that channel"),
            );
            return;
        }
        if !is_op {
            self.numeric(
                ERR_CHANOPRIVSNEEDED,
                &[&display],
                Some("You're not channel operator"),
            );
            return;
        }

        // Let WASM plugins veto the whole channel mode change (fail-open),
        // after the op check. The payload carries the raw modes + arguments.
        if let Some(plugin_host) = self.server.plugins() {
            let outcome = plugin_host.on_mode(&self.entry.nick(), &display, &args.join(" "));
            self.server.apply_plugin_actions(outcome.actions);
            if outcome.verdict == crate::plugin::Verdict::Block {
                let reason = outcome
                    .reason
                    .as_deref()
                    .unwrap_or("Mode change blocked by server policy");
                self.fail("MODE", "MODE_BLOCKED", &[&display], reason);
                return;
            }
        }
        self.apply_channel_modes(&channel, &display, args);
    }

    fn apply_channel_modes(&self, channel: &Arc<ChannelEntry>, display: &str, args: &[&str]) {
        let modestr = args[0];
        let mut rest = args[1..].iter().copied();
        let mut adding = true;
        let mut accum = state::ModeAccum::default();
        let mut applied_args: Vec<String> = Vec::new();
        // Positions in `applied_args` that are member nicks (`+o`/`+v`),
        // masked on an anonymous (`+a`) channel.
        let mut nick_args: Vec<usize> = Vec::new();
        // Wire form of the applied arguments for S2S: `o`/`v` targets travel as
        // network UIDs (nicks can differ transiently between servers), and a
        // `-k`/`-l` consumes no argument.
        let mut wire_args: Vec<String> = Vec::new();
        // `+q` is reserved for servers by RFC 2811; IRC operators act for the
        // server here. Read before taking the channel lock.
        let is_oper = self.entry.data.lock().oper;

        {
            let mut data = channel.data.lock();
            for c in modestr.chars() {
                // MODES=6 is advertised, so it is enforced: everything past the
                // sixth applied change in one command is ignored.
                if accum.applied_count() >= MAX_MODE_CHANGES {
                    break;
                }
                match c {
                    '+' => adding = true,
                    '-' => adding = false,
                    'o' | 'v' => {
                        let Some(nick) = rest.next() else { continue };
                        let folded = self.server.fold(nick);
                        if let Some(target) = self.server.find_client(&folded) {
                            match data.members.get_mut(&target.id) {
                                Some(member) => {
                                    if c == 'o' {
                                        member.prefix.op = adding;
                                    } else {
                                        member.prefix.voice = adding;
                                    }
                                    accum.push(adding, c);
                                    nick_args.push(applied_args.len());
                                    applied_args.push(target.nick());
                                    wire_args.push(self.server.local_uid(target.id));
                                }
                                None => self.numeric(
                                    ERR_USERNOTINCHANNEL,
                                    &[nick, display],
                                    Some("They aren't on that channel"),
                                ),
                            }
                        } else if let Some(remote) = self.server.find_remote_user(&folded) {
                            // A member on a linked server can be (de)opped too.
                            match data.remote_members.get_mut(&remote.uid) {
                                Some(member) => {
                                    if c == 'o' {
                                        member.prefix.op = adding;
                                    } else {
                                        member.prefix.voice = adding;
                                    }
                                    accum.push(adding, c);
                                    nick_args.push(applied_args.len());
                                    applied_args.push(remote.nick.clone());
                                    wire_args.push(remote.uid.clone());
                                }
                                None => self.numeric(
                                    ERR_USERNOTINCHANNEL,
                                    &[nick, display],
                                    Some("They aren't on that channel"),
                                ),
                            }
                        } else {
                            self.numeric(ERR_NOSUCHNICK, &[nick], Some("No such nick/channel"));
                        }
                    }
                    'k' => {
                        if adding {
                            let Some(key) = rest.next() else { continue };
                            if !valid_channel_key(key) {
                                self.numeric(
                                    ERR_INVALIDMODEPARAM,
                                    &[display, "k", "*"],
                                    Some("Invalid key: no spaces, commas or control characters"),
                                );
                                continue;
                            }
                            data.modes.key = Some(key.to_owned());
                            accum.push(true, 'k');
                            applied_args.push(key.to_owned());
                            wire_args.push(key.to_owned());
                        } else {
                            data.modes.key = None;
                            accum.push(false, 'k');
                            applied_args.push("*".to_owned());
                        }
                    }
                    'l' => {
                        if adding {
                            let Some(raw) = rest.next() else { continue };
                            match raw.parse::<usize>() {
                                Ok(limit) if limit > 0 => {
                                    data.modes.limit = Some(limit);
                                    accum.push(true, 'l');
                                    applied_args.push(limit.to_string());
                                    wire_args.push(limit.to_string());
                                }
                                _ => self.numeric(
                                    ERR_INVALIDMODEPARAM,
                                    &[display, "l", if raw.is_empty() { "*" } else { raw }],
                                    Some("Invalid limit: a positive number is required"),
                                ),
                            }
                        } else {
                            data.modes.limit = None;
                            accum.push(false, 'l');
                        }
                    }
                    'b' | 'e' | 'I' => {
                        let Some(raw) = rest.next() else { continue };
                        let mask = normalize_ban_mask(raw);
                        let by = self.entry.nick();
                        let list = match c {
                            'b' => &mut data.bans,
                            'e' => &mut data.exceptions,
                            _ => &mut data.invex,
                        };
                        let before = applied_args.len();
                        state::apply_list_mode(
                            list,
                            adding,
                            mask,
                            &by,
                            &mut accum,
                            &mut applied_args,
                            c,
                        );
                        if applied_args.len() != before {
                            wire_args.push(applied_args[before].clone());
                        }
                    }
                    // Simple boolean modes (i/m/n/s/t) are driven by the single
                    // `BOOL_MODES` table; anything else is unknown.
                    other => {
                        if let Some(bm) = state::BOOL_MODES.iter().find(|m| m.letter == other) {
                            if !state::bool_mode_allowed(display, other) {
                                self.numeric(
                                    ERR_UNKNOWNMODE,
                                    &[&other.to_string()],
                                    Some(&format!("is unknown mode char to me for {display}")),
                                );
                                continue;
                            }
                            if other == 'q' && !is_oper {
                                self.numeric(
                                    ERR_CHANOPRIVSNEEDED,
                                    &[display],
                                    Some("Only IRC operators may set +q"),
                                );
                                continue;
                            }
                            (bm.set)(&mut data.modes, adding);
                            accum.push(adding, other);
                        } else {
                            self.numeric(
                                ERR_UNKNOWNMODE,
                                &[&other.to_string()],
                                Some("is unknown mode char to me"),
                            );
                        }
                    }
                }
            }
        } // release the channel lock before broadcasting

        if accum.is_empty() {
            return;
        }
        let (nick, user, host) = self.identity();
        let mut line = Line::user(&nick, &user, &host)
            .command("MODE")
            .param(display)
            .param(&accum.flags);
        for arg in &applied_args {
            line = line.param(arg);
        }
        let event = self.event(line.body());
        // RFC 2811 `+a`: the other members see neither who changed the modes
        // nor whom a `+o`/`+v` names.
        let anonymous = channel.data.lock().modes.anonymous;
        let shown_args: Vec<String> = applied_args
            .iter()
            .enumerate()
            .map(|(i, a)| {
                if anonymous && nick_args.contains(&i) {
                    state::ANONYMOUS.0.to_owned()
                } else {
                    a.clone()
                }
            })
            .collect();
        if anonymous {
            let (n, u, h) = state::ANONYMOUS;
            let mut masked = Line::user(n, u, h)
                .command("MODE")
                .param(display)
                .param(&accum.flags);
            for arg in &shown_args {
                masked = masked.param(arg);
            }
            // Without the account and oper tags `self.event` would add.
            let masked = Event::new(masked.body()).with_time(self.now_time());
            deliver::to_channel(channel, &masked, Some(self.entry.id));
        } else {
            deliver::to_channel(channel, &event, Some(self.entry.id));
        }
        self.deliver_self(&event);
        let mode_text = if shown_args.is_empty() {
            accum.flags.clone()
        } else {
            format!("{} {}", accum.flags, shown_args.join(" "))
        };
        self.server.record_channel_event(
            &self.server.fold(display),
            display,
            &format!("{nick}!{user}@{host}"),
            MessageKind::Mode,
            mode_text,
        );
        self.server.persist_registered(&self.server.fold(display));
        self.server
            .propagate_mode(self.entry.id, display, &accum.flags, wire_args);
    }

    // ------------------------------------------------------------- moderation ---

    /// `KICK <chanlist> <userlist> [:<reason>]` — RFC 2812 allows either one
    /// channel with several users, or one channel per user in lockstep.
    fn cmd_kick(&mut self, params: &[&str]) {
        let (Some(&chanlist), Some(&userlist)) = (params.first(), params.get(1)) else {
            self.need_more_params("KICK");
            return;
        };
        let channels: Vec<&str> = chanlist.split(',').filter(|c| !c.is_empty()).collect();
        let users: Vec<&str> = userlist.split(',').filter(|u| !u.is_empty()).collect();
        if channels.len() == 1 {
            for user in users {
                self.kick_one(channels[0], user, params);
            }
        } else {
            for (chan, user) in channels.iter().zip(users.iter()) {
                self.kick_one(chan, user, params);
            }
        }
    }

    fn kick_one(&mut self, chan: &str, target_nick: &str, params: &[&str]) {
        let Some(channel) = self.server.find_channel(&self.server.fold(chan)) else {
            self.numeric(ERR_NOSUCHCHANNEL, &[chan], Some("No such channel"));
            return;
        };
        let target_folded = self.server.fold(target_nick);
        let local_target = self.server.find_client(&target_folded);
        let remote_target = if local_target.is_none() {
            self.server.find_remote_user(&target_folded)
        } else {
            None
        };
        if local_target.is_none() && remote_target.is_none() {
            self.numeric(ERR_NOSUCHNICK, &[target_nick], Some("No such nick/channel"));
            return;
        }

        let (display, is_member, is_op, target_member) = {
            let d = channel.data.lock();
            let target_in = match (&local_target, &remote_target) {
                (Some(target), _) => d.has_member(target.id),
                (None, Some(remote)) => d.remote_members.contains_key(&remote.uid),
                (None, None) => false,
            };
            (
                d.name.clone(),
                d.has_member(self.entry.id),
                d.member(self.entry.id).is_some_and(|m| m.prefix.op),
                target_in,
            )
        };
        if !is_member {
            self.numeric(
                ERR_NOTONCHANNEL,
                &[&display],
                Some("You're not on that channel"),
            );
            return;
        }
        if !is_op {
            self.numeric(
                ERR_CHANOPRIVSNEEDED,
                &[&display],
                Some("You're not channel operator"),
            );
            return;
        }
        if !target_member {
            self.numeric(
                ERR_USERNOTINCHANNEL,
                &[target_nick, &display],
                Some("They aren't on that channel"),
            );
            return;
        }

        let kicker = self.entry.nick();
        // KICKLEN is advertised, so it is enforced.
        let reason = truncate_chars(
            params.get(2).copied().unwrap_or(kicker.as_str()),
            MAX_KICK_LEN,
        );
        let (nick, user, host) = self.identity();
        let target_display = match (&local_target, &remote_target) {
            (Some(target), _) => target.nick(),
            (None, Some(remote)) => remote.nick.clone(),
            (None, None) => unreachable!("target existence checked above"),
        };

        // Let WASM plugins veto the kick (fail-open), after the channel's own
        // permission checks — plugin policy narrows, never widens, authority.
        if let Some(plugin_host) = self.server.plugins() {
            let outcome = plugin_host.on_kick(&kicker, &display, &target_display, reason);
            self.server.apply_plugin_actions(outcome.actions);
            if outcome.verdict == crate::plugin::Verdict::Block {
                let fail_reason = outcome
                    .reason
                    .as_deref()
                    .unwrap_or("Kick blocked by server policy");
                self.fail("KICK", "KICK_BLOCKED", &[&display], fail_reason);
                return;
            }
        }
        let body = Line::user(&nick, &user, &host)
            .command("KICK")
            .param(&display)
            .param(&target_display)
            .trailing(reason)
            .body();
        let event = self.event(body);
        // On a quiet (`+q`) channel only the victim is told it was kicked;
        // the rest of the membership learns nothing (RFC 2811).
        let quiet = channel.data.lock().modes.quiet;
        if quiet {
            if let Some(target) = &local_target
                && target.id != self.entry.id
            {
                deliver::to_client(target, &event);
            }
        } else {
            self.deliver_membership(&channel, &event, || {
                let (n, u, h) = state::ANONYMOUS;
                Event::new(
                    Line::user(n, u, h)
                        .command("KICK")
                        .param(&display)
                        .param(n)
                        .trailing(reason)
                        .body(),
                )
                .with_time(self.now_time())
            });
        }
        self.deliver_self(&event);
        self.server.record_channel_event(
            &self.server.fold(chan),
            &display,
            &format!("{nick}!{user}@{host}"),
            MessageKind::Kick,
            format!("{target_display} {reason}"),
        );

        let folded = self.server.fold(chan);
        // The removal and its relay in one ordered step (see
        // `Server::relay_ordered`).
        let server = self.server.clone();
        server.relay_ordered(|| {
            let target_uid = match (&local_target, &remote_target) {
                (Some(target), _) => {
                    channel.data.lock().members.remove(&target.id);
                    target.data.lock().channels.remove(&folded);
                    self.server.local_uid(target.id)
                }
                (None, Some(remote)) => {
                    channel.data.lock().remote_members.remove(&remote.uid);
                    self.server.remote_channel_removed(&remote.uid, &folded);
                    remote.uid.clone()
                }
                (None, None) => unreachable!("target existence checked above"),
            };
            self.server.reap_channel(&folded);
            // Tell linked peers (the target's own server removes it and shows the
            // KICK to the target).
            self.server
                .propagate_kick(self.entry.id, &display, &target_uid, reason);
        });
    }

    fn cmd_invite(&mut self, params: &[&str]) {
        // `INVITE` with no parameters lists the channels this client has a
        // pending invitation to (RPL_INVITELIST / RPL_ENDOFINVITELIST).
        if params.is_empty() {
            let folded_nick = self.server.fold(&self.entry.nick());
            for channel in self.server.channels_snapshot() {
                let name = {
                    let d = channel.data.lock();
                    d.invited.contains(&folded_nick).then(|| d.name.clone())
                };
                if let Some(name) = name {
                    self.numeric(RPL_INVITELIST, &[&name], None);
                }
            }
            self.numeric(RPL_ENDOFINVITELIST, &[], Some("End of /INVITE list"));
            return;
        }
        let (Some(&target_nick), Some(&chan)) = (params.first(), params.get(1)) else {
            self.need_more_params("INVITE");
            return;
        };
        let Some(target) = self.server.find_client(&self.server.fold(target_nick)) else {
            // A user on a linked server: validate locally, then route the
            // invitation to the target's server, which records it and
            // notifies the target.
            if let Some(remote) = self.server.find_remote_user(&self.server.fold(target_nick)) {
                self.invite_remote(&remote, chan);
                return;
            }
            self.numeric(ERR_NOSUCHNICK, &[target_nick], Some("No such nick/channel"));
            return;
        };
        let Some(channel) = self.server.find_channel(&self.server.fold(chan)) else {
            self.numeric(ERR_NOSUCHCHANNEL, &[chan], Some("No such channel"));
            return;
        };

        let (display, is_member, is_op, invite_only, target_in) = {
            let d = channel.data.lock();
            (
                d.name.clone(),
                d.has_member(self.entry.id),
                d.member(self.entry.id).is_some_and(|m| m.prefix.op),
                d.modes.invite_only,
                d.has_member(target.id),
            )
        };
        if !is_member {
            self.numeric(
                ERR_NOTONCHANNEL,
                &[&display],
                Some("You're not on that channel"),
            );
            return;
        }
        if invite_only && !is_op {
            self.numeric(
                ERR_CHANOPRIVSNEEDED,
                &[&display],
                Some("You're not channel operator"),
            );
            return;
        }
        let target_nick_display = target.nick();
        if target_in {
            self.numeric(
                ERR_USERONCHANNEL,
                &[&target_nick_display, &display],
                Some("is already on channel"),
            );
            return;
        }

        // Let WASM plugins veto the invite (fail-open).
        if let Some(plugin_host) = self.server.plugins() {
            let outcome = plugin_host.on_invite(&self.entry.nick(), &display, &target_nick_display);
            self.server.apply_plugin_actions(outcome.actions);
            if outcome.verdict == crate::plugin::Verdict::Block {
                let reason = outcome
                    .reason
                    .as_deref()
                    .unwrap_or("Invite blocked by server policy");
                self.fail("INVITE", "INVITE_BLOCKED", &[&display], reason);
                return;
            }
        }

        {
            // Bound the pending-invite set so a rapid INVITE flood cannot grow a
            // channel's memory without limit (invites are consumed on JOIN; any
            // that are never accepted would otherwise persist for the channel's
            // whole lifetime). When full, drop an arbitrary older pending invite.
            const MAX_PENDING_INVITES: usize = 256;
            let mut data = channel.data.lock();
            if data.invited.len() >= MAX_PENDING_INVITES
                && let Some(victim) = data.invited.iter().next().cloned()
            {
                data.invited.remove(&victim);
            }
            data.invited.insert(self.server.fold(&target_nick_display));
        }
        self.numeric(RPL_INVITING, &[&target_nick_display, &display], None);

        let (nick, user, host) = self.identity();
        let body = Line::user(&nick, &user, &host)
            .command("INVITE")
            .param(&target_nick_display)
            .param(&display)
            .body();
        let event = self.event(body);
        deliver::to_client(&target, &event);
        // invite-notify: let capable channel members see the invitation —
        // except where RFC 2811 hides members from each other (+q, +a).
        if !channel_hides_members(&channel) {
            deliver::to_channel_capped(&channel, &event, Cap::InviteNotify, Some(self.entry.id));
        }
    }

    /// The cross-server half of INVITE: run the same permission checks against
    /// our copy of the channel, then route an `SINVITE` towards the target's
    /// server.
    fn invite_remote(&mut self, remote: &state::RemoteUser, chan: &str) {
        let Some(channel) = self.server.find_channel(&self.server.fold(chan)) else {
            self.numeric(ERR_NOSUCHCHANNEL, &[chan], Some("No such channel"));
            return;
        };
        let (display, is_member, is_op, invite_only, target_in) = {
            let d = channel.data.lock();
            (
                d.name.clone(),
                d.has_member(self.entry.id),
                d.member(self.entry.id).is_some_and(|m| m.prefix.op),
                d.modes.invite_only,
                d.remote_members.contains_key(&remote.uid),
            )
        };
        if !is_member {
            self.numeric(
                ERR_NOTONCHANNEL,
                &[&display],
                Some("You're not on that channel"),
            );
            return;
        }
        if invite_only && !is_op {
            self.numeric(
                ERR_CHANOPRIVSNEEDED,
                &[&display],
                Some("You're not channel operator"),
            );
            return;
        }
        if target_in {
            self.numeric(
                ERR_USERONCHANNEL,
                &[&remote.nick, &display],
                Some("is already on channel"),
            );
            return;
        }

        // Plugin veto applies to remote-target invites too, so policy does
        // not depend on which server the invitee happens to be on.
        if let Some(plugin_host) = self.server.plugins() {
            let outcome = plugin_host.on_invite(&self.entry.nick(), &display, &remote.nick);
            self.server.apply_plugin_actions(outcome.actions);
            if outcome.verdict == crate::plugin::Verdict::Block {
                let reason = outcome
                    .reason
                    .as_deref()
                    .unwrap_or("Invite blocked by server policy");
                self.fail("INVITE", "INVITE_BLOCKED", &[&display], reason);
                return;
            }
        }
        let msg = crate::s2s::LinkMessage::Sinvite {
            source: self.server.local_uid(self.entry.id),
            target: remote.uid.clone(),
            channel: display.clone(),
        };
        self.server.send_towards(&remote.server_sid, msg.to_line());
        self.numeric(RPL_INVITING, &[&remote.nick, &display], None);

        // invite-notify for local members of the channel.
        let (nick, user, host) = self.identity();
        let body = Line::user(&nick, &user, &host)
            .command("INVITE")
            .param(&remote.nick)
            .param(&display)
            .body();
        let event = self.event(body);
        if !channel_hides_members(&channel) {
            deliver::to_channel_capped(&channel, &event, Cap::InviteNotify, Some(self.entry.id));
        }
    }

    fn cmd_oper(&mut self, params: &[&str]) {
        let (Some(&name), Some(&password)) = (params.first(), params.get(1)) else {
            self.need_more_params("OPER");
            return;
        };
        // The operator block may be restricted to certain hosts.
        let (hostmask, real_ip) = {
            let d = self.entry.data.lock();
            (
                format!("{}!{}@{}", d.nick, d.user, d.host),
                d.real_ip.clone(),
            )
        };
        if !self.server.oper_host_allowed(name, &hostmask, &real_ip) {
            tracing::warn!(
                event = "oper.failed",
                oper = %name,
                mask = %hostmask,
                "OPER attempt from a host outside the block's allowlist"
            );
            self.numeric(ERR_NOOPERHOST, &[], Some("No O-lines for your host"));
            return;
        }
        let (mut verified, mut busy, mut host_refused) = (false, false, false);
        let checked = self.with_auth_slot(|this| {
            let opers = &this.server.opers;
            match crate::authlimit::blocking(|| opers.verify_password_hash(name, password)) {
                // Only while the checked password is still the block's (a
                // REHASH during the hashing may have changed or removed it)
                // and the block, as it is now, still admits this host.
                Ok(Ok((_, hash))) => {
                    if opers.password_hash(name).as_deref() != Some(hash.as_str()) {
                        this.note_auth_failure();
                    } else if this.server.oper_host_allowed(name, &hostmask, &real_ip) {
                        verified = true;
                    } else {
                        host_refused = true;
                    }
                }
                Ok(Err(_)) => this.note_auth_failure(),
                // Too many password checks at once: not a wrong password.
                Err(crate::authlimit::Busy) => busy = true,
            }
        });
        if busy {
            self.numeric(
                ERR_PASSWDMISMATCH,
                &[],
                Some("The server is busy, try again shortly"),
            );
            return;
        }
        if !checked {
            self.numeric(
                ERR_PASSWDMISMATCH,
                &[],
                Some("Too many failed attempts, try again later"),
            );
            return;
        }
        if host_refused {
            // A REHASH while the password was checked took this host off
            // the block's allowlist.
            tracing::warn!(
                event = "oper.failed",
                oper = %name,
                mask = %hostmask,
                "OPER attempt from a host outside the block's allowlist"
            );
            self.numeric(ERR_NOOPERHOST, &[], Some("No O-lines for your host"));
            return;
        }
        if !verified {
            tracing::warn!(
                event = "oper.failed",
                oper = %name,
                mask = %hostmask,
                "OPER attempt with a wrong password"
            );
            self.numeric(ERR_PASSWDMISMATCH, &[], Some("Password incorrect"));
            return;
        }
        tracing::info!(event = "oper.up", oper = %name, mask = %hostmask, "operator authenticated");
        self.entry.data.lock().oper = true;
        let nick = self.entry.nick();
        self.send(
            Line::server(self.server_name())
                .command("MODE")
                .param(&nick)
                .param("+o"),
        );
        self.numeric(RPL_YOUREOPER, &[], Some("You are now an IRC operator"));
        // The whole network must know: remote WHOIS shows 313, and oper-only
        // checks elsewhere depend on it.
        self.server.propagate_umodes(self.entry.id, "+o");
    }

    /// `WALLOPS :message` — operator broadcast to every user with umode `+w`.
    fn cmd_wallops(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&text) = params.first() else {
            self.need_more_params("WALLOPS");
            return;
        };
        let (nick, user, host) = self.identity();
        let line = Line::user(&nick, &user, &host)
            .command("WALLOPS")
            .trailing(text)
            .build();
        self.server.wallops(&line);
        // Operator broadcasts reach +w users network-wide.
        self.server
            .propagate_wallops(&format!("{nick}!{user}@{host}"), text);
    }

    fn cmd_kill(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&targets) = params.first() else {
            self.need_more_params("KILL");
            return;
        };
        let reason = params.get(1).copied().unwrap_or("Killed");
        let killer = self.entry.nick();
        for target_nick in targets.split(',').filter(|s| !s.is_empty()) {
            // A server is not a KILLable target (RFC 2812 §3.7.1).
            if self.is_server_name(target_nick) {
                self.numeric(
                    ERR_CANTKILLSERVER,
                    &[target_nick],
                    Some("You can't kill a server!"),
                );
                continue;
            }
            let folded = self.server.fold(target_nick);
            if let Some(target) = self.server.find_client(&folded) {
                target.request_kill(&format!("Killed ({killer}: {reason})"));
            } else if let Some(remote) = self.server.find_remote_user(&folded) {
                // Route the KILL towards the owning server; it propagates the
                // resulting QUIT back through the tree.
                self.server
                    .kill_remote(&remote, &format!("Killed ({killer}: {reason})"));
                self.notice(&format!("KILL for {target_nick} sent to its server"));
            } else {
                self.numeric(ERR_NOSUCHNICK, &[target_nick], Some("No such nick/channel"));
            }
        }
    }

    /// Whether `name` names a server in the network: ourselves, a direct peer,
    /// or a known multi-hop server.
    fn is_server_name(&self, name: &str) -> bool {
        if name.eq_ignore_ascii_case(self.server_name()) {
            return true;
        }
        self.server
            .links_snapshot()
            .iter()
            .any(|l| l.name.eq_ignore_ascii_case(name))
            || self
                .server
                .remote_servers_snapshot()
                .iter()
                .any(|s| s.name.eq_ignore_ascii_case(name))
    }

    fn cmd_kline(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&raw_mask) = params.first() else {
            self.need_more_params("KLINE");
            return;
        };
        let mask = normalize_ban_mask(raw_mask);
        let reason = params.get(1).copied().unwrap_or("K-Lined").to_owned();
        self.server
            .add_kline(mask.clone(), reason.clone(), self.entry.nick());
        let affected = self
            .server
            .kill_matching(&mask, &format!("K-Lined: {reason}"));
        self.notice(&format!(
            "Added K-Line for {mask} ({affected} user(s) affected)"
        ));
    }

    fn cmd_unkline(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&raw_mask) = params.first() else {
            self.need_more_params("UNKLINE");
            return;
        };
        let mask = normalize_ban_mask(raw_mask);
        if self.server.remove_kline(&mask) {
            self.notice(&format!("Removed K-Line for {mask}"));
        } else {
            self.notice(&format!("No such K-Line: {mask}"));
        }
    }

    /// `GLINE <mask> [:<reason>]` — a network-wide ban: applied here like a
    /// K-Line and propagated to every linked server.
    fn cmd_gline(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&raw_mask) = params.first() else {
            self.need_more_params("GLINE");
            return;
        };
        let mask = normalize_ban_mask(raw_mask);
        let reason = params.get(1).copied().unwrap_or("G-Lined").to_owned();
        let set_by = self.entry.nick();
        self.server
            .add_gline(mask.clone(), reason.clone(), set_by.clone());
        let affected = self
            .server
            .kill_matching(&mask, &format!("G-Lined: {reason}"));
        self.server.propagate_gline(true, &mask, &set_by, &reason);
        self.notice(&format!(
            "Added G-Line for {mask} ({affected} local user(s) affected)"
        ));
    }

    /// `UNGLINE <mask>` — remove a network-wide ban everywhere.
    fn cmd_ungline(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&raw_mask) = params.first() else {
            self.need_more_params("UNGLINE");
            return;
        };
        let mask = normalize_ban_mask(raw_mask);
        let removed = self.server.remove_gline(&mask, None);
        self.server
            .propagate_gline(false, &mask, &self.entry.nick(), "");
        if removed {
            self.notice(&format!("Removed G-Line for {mask}"));
        } else {
            self.notice(&format!("No such G-Line here: {mask} (removal propagated)"));
        }
    }

    fn cmd_dline(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&mask) = params.first() else {
            self.need_more_params("DLINE");
            return;
        };
        let reason = params.get(1).copied().unwrap_or("D-Lined").to_owned();
        self.server
            .add_dline(mask.to_owned(), reason.clone(), self.entry.nick());
        let affected = self
            .server
            .kill_matching_ip(mask, &format!("D-Lined: {reason}"));
        self.notice(&format!(
            "Added D-Line for {mask} ({affected} user(s) affected)"
        ));
    }

    fn cmd_undline(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&mask) = params.first() else {
            self.need_more_params("UNDLINE");
            return;
        };
        if self.server.remove_dline(mask) {
            self.notice(&format!("Removed D-Line for {mask}"));
        } else {
            self.notice(&format!("No such D-Line: {mask}"));
        }
    }

    fn cmd_chghost(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let (Some(&target_nick), Some(&new_host)) = (params.first(), params.get(1)) else {
            self.need_more_params("CHGHOST");
            return;
        };
        let Some(target) = self.server.find_client(&self.server.fold(target_nick)) else {
            self.numeric(ERR_NOSUCHNICK, &[target_nick], Some("No such nick/channel"));
            return;
        };

        let (nick, user, old_host, channels) = {
            let mut d = target.data.lock();
            let old = (
                d.nick.clone(),
                d.user.clone(),
                d.host.clone(),
                d.channels.clone(),
            );
            d.remember_mask();
            d.host = new_host.to_owned();
            old
        };
        // CHGHOST is only meaningful to chghost-capable clients.
        let body = Line::user(&nick, &user, &old_host)
            .command("CHGHOST")
            .param(&user)
            .param(new_host)
            .body();
        let event = Event::new(body).with_time(self.now_time());

        let mut seen: HashSet<u64> = HashSet::new();
        if target.caps().has(Cap::ChgHost) {
            deliver::to_client(&target, &event);
        }
        seen.insert(target.id);
        for folded in &channels {
            if let Some(channel) = self.server.find_channel(folded) {
                let data = channel.data.lock();
                for member in data.members.values() {
                    if member.entry.caps().has(Cap::ChgHost) && seen.insert(member.entry.id) {
                        deliver::to_client(&member.entry, &event);
                    }
                }
            }
        }
        // extended-monitor watchers of the target hear about the change too.
        self.server
            .notify_extended_monitors(&self.server.fold(&nick), &event, Cap::ChgHost, &seen);
        self.notice(&format!("Changed host of {nick} to {new_host}"));
        // Linked peers must see the new host too (display + ban matching).
        self.server.propagate_chghost(target.id, new_host);
    }

    // ------------------------------------------------------------ chathistory ---

    fn cmd_chathistory(&mut self, params: &[&str]) {
        let Some(&sub) = params.first() else {
            self.fail("CHATHISTORY", "NEED_MORE_PARAMS", &[], "Missing subcommand");
            return;
        };
        let sub = sub.to_ascii_uppercase();

        if sub == "TARGETS" {
            self.chathistory_targets(&params[1..]);
            return;
        }

        let Some(&target) = params.get(1) else {
            self.fail("CHATHISTORY", "NEED_MORE_PARAMS", &[&sub], "Missing target");
            return;
        };
        // A nick target maps to the private conversation key between the
        // requester and that user, by identity (account, else nick).
        let folded = if self.server.is_channel(target) {
            self.server.fold(target)
        } else {
            pair_key(
                &self.server.dm_identity(&self.entry.nick()),
                &self.server.dm_identity_lookup(target),
            )
        };

        // Channel history is visible only to members (privacy).
        if self.server.is_channel(target)
            && !self
                .server
                .find_channel(&folded)
                .is_some_and(|c| c.data.lock().has_member(self.entry.id))
        {
            self.fail(
                "CHATHISTORY",
                "INVALID_TARGET",
                &[&sub, target],
                "You are not in that channel",
            );
            return;
        }

        let rest = &params[2..];
        let limit_at = |idx: usize| {
            rest.get(idx)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 100)
        };
        // Parse and validate first: a malformed request is refused without
        // copying the history.
        enum Query {
            Latest(Selector),
            Before(Selector),
            After(Selector),
            Around(Selector),
            Between(Selector, Selector),
        }
        let selector = |idx: usize| rest.get(idx).and_then(|s| parse_selector(s));
        let query = match sub.as_str() {
            // `*` (or nothing) is the unbounded latest page; anything else
            // must be a valid selector, like for BEFORE.
            "LATEST" => match rest.first().copied() {
                None | Some("*") => Query::Latest(Selector::Latest),
                Some(_) => match selector(0) {
                    Some(sel) => Query::Latest(sel),
                    None => {
                        self.fail("CHATHISTORY", "INVALID_PARAMS", &[&sub], "Invalid selector");
                        return;
                    }
                },
            },
            "BEFORE" | "AFTER" | "AROUND" => {
                let Some(sel) = selector(0) else {
                    self.fail("CHATHISTORY", "INVALID_PARAMS", &[&sub], "Invalid selector");
                    return;
                };
                match sub.as_str() {
                    "BEFORE" => Query::Before(sel),
                    "AFTER" => Query::After(sel),
                    _ => Query::Around(sel),
                }
            }
            "BETWEEN" => {
                let (Some(a), Some(b)) = (selector(0), selector(1)) else {
                    self.fail(
                        "CHATHISTORY",
                        "INVALID_PARAMS",
                        &[&sub],
                        "Invalid selectors",
                    );
                    return;
                };
                Query::Between(a, b)
            }
            _ => {
                self.fail(
                    "CHATHISTORY",
                    "INVALID_PARAMS",
                    &[&sub],
                    "Unknown subcommand",
                );
                return;
            }
        };
        // draft/event-playback: only capable clients get JOIN/PART/… events
        // replayed; everyone else sees pure PRIVMSG/NOTICE history.
        let events = self.caps().has(Cap::EventPlayback);
        // One snapshot for resolving the cursor and selecting the page: a
        // message appended between the two must not evict the cursor.
        let view = self.server.history.view(&folded, events);
        // A cursor the history cannot find gives an empty answer, which is
        // not the end of the history.
        let resolves = |sel: &Selector| History::resolves_in(&view, sel);
        let (messages, limit, resolved) = match &query {
            Query::Latest(sel) => {
                let limit = limit_at(1);
                (History::latest_in(&view, sel, limit), limit, resolves(sel))
            }
            Query::Before(sel) => {
                let limit = limit_at(1);
                (History::before_in(&view, sel, limit), limit, resolves(sel))
            }
            Query::After(sel) => {
                let limit = limit_at(1);
                (History::after_in(&view, sel, limit), limit, resolves(sel))
            }
            Query::Around(sel) => {
                let limit = limit_at(1);
                (History::around_in(&view, sel, limit), limit, resolves(sel))
            }
            Query::Between(a, b) => {
                let limit = limit_at(2);
                (
                    History::between_in(&view, a, b, limit),
                    limit,
                    resolves(a) && resolves(b),
                )
            }
        };

        // Fewer messages than asked for: nothing further in that direction
        // (`draft/chathistory-end`). AROUND takes half the limit from each
        // side, so a short answer there says nothing about the ends.
        let end = resolved && sub != "AROUND" && messages.len() < limit;
        self.send_history_batch(target, &messages, end);
    }

    /// The opening line of a history batch, with `draft/chathistory-end`
    /// when no further page exists (for a client with `message-tags`).
    fn history_batch_open(&self, reference: &str, kind: &str, target: Option<&str>, end: bool) {
        self.send_bytes(self.history_batch_line(reference, kind, target, end));
    }

    /// The opener of a history batch, tagged `draft/chathistory-end` when
    /// `end` says the range is exhausted.
    fn history_batch_line(
        &self,
        reference: &str,
        kind: &str,
        target: Option<&str>,
        end: bool,
    ) -> Bytes {
        let mut line = Line::server(self.server_name())
            .command("BATCH")
            .param(&format!("+{reference}"))
            .param(kind);
        if let Some(target) = target {
            line = line.param(target);
        }
        let line = line.build();
        if end && self.caps().has(Cap::MessageTags) {
            crate::session::prepend_tag(&line, "draft/chathistory-end")
        } else {
            line
        }
    }

    /// The frames of one stored message (inside the batch `batch_ref`). A
    /// multiline message goes to a `draft/multiline` client as a nested
    /// multiline batch, as it was delivered live; any other client gets its
    /// non-blank lines as separate messages, the first with the msgid (the
    /// spec's fallback).
    fn stored_frames(
        &self,
        message: &StoredMessage,
        caps: CapSet,
        batch_ref: Option<&str>,
        out: &mut Vec<Bytes>,
    ) {
        let Some(lines) = stored_lines(message) else {
            out.push(render_stored(message, caps, batch_ref));
            return;
        };
        if caps.has(Cap::Multiline) && caps.has(Cap::Batch) {
            let reference = self.server.history.next_msgid();
            // The batch start carries the identity of the whole message.
            let mut start = String::with_capacity(160);
            let mut tags: Vec<String> = Vec::new();
            if let Some(parent) = batch_ref {
                tags.push(format!("batch={parent}"));
            }
            if caps.has(Cap::ServerTime) {
                tags.push(format!(
                    "time={}",
                    state::format_server_time(message.time_ms)
                ));
            }
            if caps.has(Cap::MessageTags) {
                tags.push(format!("msgid={}", message.msgid));
            }
            if let Some(account) = &message.account
                && caps.has(Cap::AccountTag)
            {
                tags.push(format!("account={account}"));
            }
            if !tags.is_empty() {
                start.push('@');
                start.push_str(&tags.join(";"));
                start.push(' ');
            }
            start.push(':');
            start.push_str(&message.source);
            start.push_str(" BATCH +");
            start.push_str(&reference);
            start.push_str(" draft/multiline ");
            start.push_str(&message.target);
            start.push_str("\r\n");
            out.push(Bytes::from(start));
            for (text, concat) in lines {
                out.push(render_stored_line(
                    message,
                    caps,
                    Some(&reference),
                    text,
                    false,
                    concat,
                ));
            }
            let mut end = String::with_capacity(64);
            if let Some(parent) = batch_ref {
                end.push_str("@batch=");
                end.push_str(parent);
                end.push(' ');
            }
            end.push(':');
            end.push_str(&message.source);
            end.push_str(" BATCH -");
            end.push_str(&reference);
            end.push_str("\r\n");
            out.push(Bytes::from(end));
        } else {
            let mut with_msgid = true;
            for (text, _) in lines {
                if text.is_empty() {
                    continue;
                }
                out.push(render_stored_line(
                    message, caps, batch_ref, text, with_msgid, false,
                ));
                with_msgid = false;
            }
        }
    }

    /// Send stored messages in a `kind` batch (`target` its parameter) if
    /// the client has `batch`. A page of multiline messages can expand to
    /// more lines than the SendQ holds: such a reply is streamed as the
    /// client reads it instead of overflowing the queue.
    pub(crate) fn send_stored_batch<'m>(
        &self,
        kind: &str,
        target: Option<&str>,
        end: bool,
        messages: impl IntoIterator<Item = &'m StoredMessage>,
    ) {
        let caps = self.caps();
        let use_batch = caps.has(Cap::Batch);
        let reference = self.server.history.next_msgid();
        let parent = use_batch.then_some(reference.as_str());
        let mut frames = Vec::new();
        for message in messages {
            self.stored_frames(message, caps, parent, &mut frames);
        }
        let close = use_batch.then(|| {
            Line::server(self.server_name())
                .command("BATCH")
                .param(&format!("-{reference}"))
                .build()
        });
        if frames.len() + SYNC_HEADROOM > self.conn.send_room() {
            let open = use_batch.then(|| self.history_batch_line(&reference, kind, target, end));
            self.stream_reply(open, frames, close);
            return;
        }
        if use_batch {
            self.send_bytes(self.history_batch_line(&reference, kind, target, end));
        }
        for frame in frames {
            self.send_bytes(frame);
        }
        if let Some(close) = close {
            self.send_bytes(close);
        }
    }

    /// Send history messages wrapped in a `chathistory` batch (if the client has
    /// `batch`), each tagged per its capabilities.
    fn send_history_batch(&self, target: &str, messages: &[Arc<StoredMessage>], end: bool) {
        self.send_stored_batch(
            "chathistory",
            Some(target),
            end,
            messages.iter().map(AsRef::as_ref),
        );
    }

    fn chathistory_targets(&self, args: &[&str]) {
        // An omitted bound means "from the start" / "until now"; one that is
        // given but does not parse is refused, not read as the default.
        let (after, before) = match (
            args.first().map(|s| parse_selector(s)),
            args.get(1).map(|s| parse_selector(s)),
        ) {
            (Some(None), _) | (_, Some(None)) => {
                self.fail(
                    "CHATHISTORY",
                    "INVALID_PARAMS",
                    &["TARGETS"],
                    "Invalid timestamp selector",
                );
                return;
            }
            (after, before) => (
                after.flatten().unwrap_or(Selector::Timestamp(0)),
                before.flatten().unwrap_or(Selector::Latest),
            ),
        };
        // TARGETS takes timestamps only: a message id names no point in a
        // list of conversations, and a short answer would claim the end of
        // a range that was never resolved.
        if matches!(after, Selector::MsgId(_)) || matches!(before, Selector::MsgId(_)) {
            self.fail(
                "CHATHISTORY",
                "INVALID_PARAMS",
                &["TARGETS"],
                "TARGETS takes timestamp= selectors",
            );
            return;
        }
        let limit = args
            .get(2)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50)
            .clamp(1, 100);
        let mine = self.entry.data.lock().channels.clone();
        let me = self.server.dm_identity(&self.entry.nick());
        let mut found: Vec<(String, u64)> = Vec::new();
        for (key, time_ms) in self.server.history.targets(&after, &before) {
            if found.len() >= limit {
                break;
            }
            // A DM ring is reported as the *other* party; a channel ring only
            // to a member.
            let target = match crate::history::pair_parties(&key) {
                Some((a, b)) if a == me || b == me => {
                    let partner = if a == me { b } else { a };
                    // The partner's current nick (or account name).
                    self.server.dm_party_display(partner)
                }
                Some(_) => continue, // someone else's conversation
                None if mine.contains(&key) => self
                    .server
                    .find_channel(&key)
                    .map(|c| c.data.lock().name.clone())
                    .unwrap_or(key),
                None => continue, // a channel the requester is not in
            };
            found.push((target, time_ms));
        }
        // The replies come in a `draft/chathistory-targets` batch.
        let use_batch = self.caps().has(Cap::Batch);
        let reference = self.server.history.next_msgid();
        if use_batch {
            let end = found.len() < limit;
            self.history_batch_open(&reference, "draft/chathistory-targets", None, end);
        }
        for (target, time_ms) in found {
            let mut line = Line::server(self.server_name())
                .command("CHATHISTORY")
                .param("TARGETS")
                .param(&target)
                .param(&state::format_server_time(time_ms))
                .build();
            if use_batch {
                line = crate::session::prepend_tag(&line, &format!("batch={reference}"));
            }
            self.send_bytes(line);
        }
        if use_batch {
            self.send(
                Line::server(self.server_name())
                    .command("BATCH")
                    .param(&format!("-{reference}")),
            );
        }
    }

    // -------------------------------------------------------------------- LIST ---

    fn cmd_list(&mut self, params: &[&str]) {
        self.numeric(RPL_LISTSTART, &["Channel"], Some("Users  Name"));
        let filters: Vec<ListFilter> = params
            .first()
            .map(|list| {
                list.split(',')
                    .filter(|t| !t.is_empty())
                    .map(parse_list_filter)
                    .collect()
            })
            .unwrap_or_default();
        let now = now_unix();
        for channel in self.server.channels_snapshot() {
            let (name, count, secret, is_member, topic, created_at, topic_at) = {
                let d = channel.data.lock();
                let is_member = d.has_member(self.entry.id);
                (
                    d.name.clone(),
                    d.members.len() + d.remote_members.len(),
                    d.modes.secret,
                    is_member,
                    // RFC 2811 `+p`: a private channel is listed, but its
                    // topic is withheld from non-members.
                    if d.modes.private && !is_member {
                        String::new()
                    } else {
                        d.topic.as_ref().map(|t| t.text.clone()).unwrap_or_default()
                    },
                    d.created_at,
                    d.topic.as_ref().map(|t| t.set_at),
                )
            };
            if secret && !is_member {
                continue; // hide secret channels from non-members
            }
            let matches_all = filters.iter().all(|f| match f {
                ListFilter::MinUsers(n) => count > *n,
                ListFilter::MaxUsers(n) => count < *n,
                // C<n: created within the last n minutes; C>n: older.
                ListFilter::CreatedWithin(mins) => {
                    now.saturating_sub(created_at) < mins.saturating_mul(60)
                }
                ListFilter::CreatedBefore(mins) => {
                    now.saturating_sub(created_at) > mins.saturating_mul(60)
                }
                // T<n: topic changed within the last n minutes; T>n: older.
                ListFilter::TopicWithin(mins) => {
                    topic_at.is_some_and(|at| now.saturating_sub(at) < mins.saturating_mul(60))
                }
                ListFilter::TopicBefore(mins) => {
                    topic_at.is_some_and(|at| now.saturating_sub(at) > mins.saturating_mul(60))
                }
                // mask::matches is already case-insensitive.
                ListFilter::Mask(mask) => crate::mask::matches(mask, &name),
                ListFilter::NotMask(mask) => !crate::mask::matches(mask, &name),
            });
            if !matches_all {
                continue;
            }
            self.numeric(RPL_LIST, &[&name, &count.to_string()], Some(&topic));
        }
        self.numeric(RPL_LISTEND, &[], Some("End of /LIST"));
    }

    // ------------------------------------------------------ rehash / metadata ---

    fn cmd_rehash(&mut self) {
        if !self.require_oper() {
            return;
        }
        self.numeric(RPL_REHASHING, &["config"], Some("Rehashing"));
        let oper = self.entry.nick();
        match self.server.rehash() {
            Ok(()) => {
                tracing::info!(event = "rehash", %oper, ok = true, "configuration reloaded");
                self.notice("Rehash complete");
            }
            Err(err) => {
                tracing::warn!(event = "rehash", %oper, ok = false, %err, "configuration reload failed");
                self.notice(&format!("Rehash failed: {err}"));
            }
        }
    }

    /// `CONNECT <name>`: operator-initiated outbound S2S link to a configured
    /// peer, established at runtime (beyond the config-driven links started at
    /// boot). One attempt is made; its outcome is logged.
    fn cmd_connect(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&name) = params.first() else {
            self.need_more_params("CONNECT");
            return;
        };
        if self.server.link_config_by_name(name).is_none() {
            self.numeric(
                ERR_NOSUCHSERVER,
                &[name],
                Some("No configured link by that name"),
            );
            return;
        }
        match self.server.connect_link(name) {
            Ok(peer) => self.notice(&format!("Connecting to {peer}...")),
            Err(err) => self.notice(&format!("CONNECT: {err}")),
        }
    }

    /// `SQUIT <server> [:reason]`: drop a directly-linked peer (and the
    /// subtree behind it).
    fn cmd_squit(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&target) = params.first() else {
            self.need_more_params("SQUIT");
            return;
        };
        let reason = params
            .get(1)
            .copied()
            .filter(|r| !r.is_empty())
            .unwrap_or("SQUIT requested by operator");
        match self.server.squit_link(target, reason) {
            Some(name) => self.notice(&format!("SQUIT: closing link to {name}")),
            None => self.numeric(
                ERR_NOSUCHSERVER,
                &[target],
                Some("No such directly-linked server"),
            ),
        }
    }

    fn cmd_metadata(&mut self, params: &[&str]) {
        let (Some(&target), Some(&sub)) = (params.first(), params.get(1)) else {
            self.fail("METADATA", "INVALID_PARAMS", &[], "Not enough parameters");
            return;
        };
        match sub.to_ascii_uppercase().as_str() {
            "GET" => {
                let Some(map) = self.metadata_snapshot(target) else {
                    self.fail(
                        "METADATA",
                        "INVALID_TARGET",
                        &[target],
                        "Invalid metadata target",
                    );
                    return;
                };
                // One reply per key, in order, all in a `metadata` batch:
                // the value, `RPL_KEYNOTSET` or `KEY_INVALID`.
                self.open_reply_batch("metadata", &[target]);
                for &key in &params[2..] {
                    if !valid_metadata_key(key) {
                        self.fail("METADATA", "KEY_INVALID", &[key], "Invalid key");
                        continue;
                    }
                    match map.get(key) {
                        Some(value) => self.numeric(RPL_KEYVALUE, &[target, key, "*"], Some(value)),
                        None => self.numeric(RPL_KEYNOTSET, &[target, key], Some("Key not set")),
                    }
                }
                self.close_reply_batch();
            }
            "LIST" => {
                let Some(map) = self.metadata_snapshot(target) else {
                    self.fail(
                        "METADATA",
                        "INVALID_TARGET",
                        &[target],
                        "Invalid metadata target",
                    );
                    return;
                };
                let mut entries: Vec<(&String, &String)> = map.iter().collect();
                entries.sort();
                self.open_reply_batch("metadata", &[target]);
                for (key, value) in entries {
                    self.numeric(RPL_KEYVALUE, &[target, key, "*"], Some(value));
                }
                self.close_reply_batch();
            }
            "SYNC" => self.metadata_sync(target),
            "SET" => {
                let Some(&key) = params.get(2) else {
                    self.fail("METADATA", "INVALID_PARAMS", &["SET"], "Missing key");
                    return;
                };
                if !valid_metadata_key(key) {
                    self.fail("METADATA", "KEY_INVALID", &[key], "Invalid key");
                    return;
                }
                let value = params.get(3).copied().filter(|v| !v.is_empty());
                // Profile keys have their own limits, in characters
                // (`profile::validate`); other keys a byte limit.
                if !profile::is_profile_key(key)
                    && value.is_some_and(|v| v.len() > MAX_METADATA_VALUE_LEN)
                {
                    self.fail("METADATA", "VALUE_INVALID", &[], "Value too long");
                    return;
                }
                if let Some(v) = value
                    && let Err(why) = profile::validate(key, v)
                {
                    self.fail("METADATA", "VALUE_INVALID", &[], why);
                    return;
                }
                let profile_write = self.is_self_target(target) && profile::is_profile_key(key);
                // A profile write holds the profile save lock from the local
                // change through the save and the replies, so no other save
                // (or CLEAR) lands in between and leaves this connection
                // showing something the account does not hold.
                let _saving = profile_write.then(|| self.server.accounts.profile_save_lock());
                let before = if profile_write {
                    self.entry.data.lock().metadata.get(key).cloned()
                } else {
                    None
                };
                match self.metadata_set(target, key, value) {
                    Some(MetadataWrite::Done) => {}
                    // Removing a key that is not set fails (`KEY_NOT_SET`),
                    // once the write itself was permitted.
                    Some(MetadataWrite::NotSet) => {
                        self.fail("METADATA", "KEY_NOT_SET", &[target, key], "Key not set");
                        return;
                    }
                    Some(MetadataWrite::LimitReached) => {
                        self.fail(
                            "METADATA",
                            "LIMIT_REACHED",
                            &[target],
                            "Metadata limit reached",
                        );
                        return;
                    }
                    None => {
                        self.fail(
                            "METADATA",
                            "KEY_NO_PERMISSION",
                            &[target, key],
                            "Permission denied",
                        );
                        return;
                    }
                }
                // A profile key is saved on the account first: if that
                // fails, nothing changes and the client is told.
                if profile_write && !self.store_profile_keys_locked(&[(key, value)]) {
                    // Undo only this write: a later SET that replaced the
                    // value in the meantime stays.
                    let mut data = self.entry.data.lock();
                    if data.metadata.get(key).map(String::as_str) == value {
                        apply_metadata(&mut data.metadata, key, before.as_deref());
                    }
                    drop(data);
                    // Then follow the account (what a linked server may have
                    // left there meanwhile).
                    if let Some(account) = self.account()
                        && self
                            .server
                            .accounts
                            .info(&account)
                            .is_some_and(|i| Some(i.created_ms) == self.account_created_ms)
                    {
                        let stored = self.server.accounts.profile(&account);
                        apply_metadata(
                            &mut self.entry.data.lock().metadata,
                            key,
                            stored.get(key).map(String::as_str),
                        );
                    }
                    self.fail(
                        "METADATA",
                        "TEMPORARILY_UNAVAILABLE",
                        &[target, key],
                        "The profile could not be saved; try again later",
                    );
                    return;
                }
                match value {
                    Some(value) => self.numeric(RPL_KEYVALUE, &[target, key, "*"], Some(value)),
                    None => self.numeric(RPL_KEYNOTSET, &[target, key], Some("Key not set")),
                }
                self.announce_metadata(target, key, value);
            }
            "CLEAR" => {
                // Profile keys live on the account: clearing them only on
                // this connection would bring them back at the next login,
                // and leave them on the account's other sessions. So they
                // leave the account first; if that fails, nothing changes.
                // The whole clear holds the profile save lock, so a save
                // from another session cannot land (and be mirrored here)
                // between the account update and the local clear.
                let own = self.is_self_target(target);
                let _saving = own.then(|| self.server.accounts.profile_save_lock());
                let keys: Vec<String> = self
                    .metadata_snapshot(target)
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                if own && !self.clear_profile_locked() {
                    self.fail(
                        "METADATA",
                        "TEMPORARILY_UNAVAILABLE",
                        &[target],
                        "The profile could not be saved; try again later",
                    );
                    return;
                }
                if self.metadata_clear(target) {
                    let mut keys = keys;
                    keys.sort();
                    self.open_reply_batch("metadata", &[target]);
                    for key in &keys {
                        self.numeric(RPL_KEYNOTSET, &[target, key], Some("Key not set"));
                    }
                    self.close_reply_batch();
                    for key in &keys {
                        self.announce_metadata(target, key, None);
                    }
                } else {
                    self.fail(
                        "METADATA",
                        "KEY_NO_PERMISSION",
                        &[target, "*"],
                        "Permission denied",
                    );
                }
            }
            // Subscriptions: the client asks to be told whenever these keys
            // change on anyone it can see.
            "SUB" => {
                if params.len() < 3 {
                    self.fail("METADATA", "INVALID_PARAMS", &["SUB"], "Missing keys");
                    return;
                }
                for &key in &params[2..] {
                    if !valid_metadata_key(key) {
                        self.fail("METADATA", "KEY_INVALID", &[key], "Invalid key");
                        continue;
                    }
                    let mut d = self.entry.data.lock();
                    if d.metadata_subs.len() >= MAX_METADATA_SUBS && !d.metadata_subs.contains(key)
                    {
                        drop(d);
                        self.fail(
                            "METADATA",
                            "TOO_MANY_SUBS",
                            &[key],
                            "Too many subscriptions",
                        );
                        break;
                    }
                    d.metadata_subs.insert(key.to_owned());
                    drop(d);
                    self.numeric(RPL_METADATASUBOK, &[key], None);
                }
            }
            "UNSUB" => {
                if params.len() < 3 {
                    self.fail("METADATA", "INVALID_PARAMS", &["UNSUB"], "Missing keys");
                    return;
                }
                for &key in &params[2..] {
                    if !valid_metadata_key(key) {
                        self.fail("METADATA", "KEY_INVALID", &[key], "Invalid key");
                        continue;
                    }
                    self.entry.data.lock().metadata_subs.remove(key);
                    self.numeric(RPL_METADATAUNSUBOK, &[key], None);
                }
            }
            "SUBS" => {
                let subs: Vec<String> = self
                    .entry
                    .data
                    .lock()
                    .metadata_subs
                    .iter()
                    .cloned()
                    .collect();
                let mut subs = subs;
                subs.sort();
                self.open_reply_batch("metadata-subs", &[]);
                for chunk in subs.chunks(10) {
                    let refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
                    self.numeric(RPL_METADATASUBS, &refs, None);
                }
                self.close_reply_batch();
            }
            other => self.fail(
                "METADATA",
                "SUBCOMMAND_INVALID",
                &[other],
                "Invalid subcommand",
            ),
        }
    }

    /// Tell subscribers that `target`'s `key` changed (draft/metadata-2). A
    /// channel's metadata goes to its members; a user's to everyone sharing a
    /// channel with them, plus the user itself.
    fn announce_metadata(&self, target: &str, key: &str, value: Option<&str>) {
        let is_channel = self.server.is_channel(target);
        let display = if is_channel {
            self.server
                .find_channel(&self.server.fold(target))
                .map(|c| c.data.lock().name.clone())
        } else if self.is_self_target(target) {
            Some(self.entry.nick())
        } else {
            self.server
                .find_client(&self.server.fold(target))
                .map(|c| c.nick())
        };
        let Some(display) = display else {
            return;
        };
        let mut line = Line::server(self.server_name())
            .command("METADATA")
            .param(&display)
            .param(key)
            .param("*");
        if let Some(value) = value {
            line = line.trailing(value);
        }
        let bytes = line.build();

        let deliver_to = |entry: &Arc<ClientEntry>| {
            let subscribed = entry.data.lock().metadata_subs.contains(key);
            if subscribed && entry.caps().has(Cap::Metadata) {
                entry.send(bytes.clone());
            }
        };
        let mut seen: HashSet<u64> = HashSet::new();
        if is_channel {
            if let Some(channel) = self.server.find_channel(&self.server.fold(target)) {
                for (entry, _) in channel.member_snapshot() {
                    if seen.insert(entry.id) {
                        deliver_to(&entry);
                    }
                }
            }
            return;
        }
        // A user's metadata: co-members across their channels, and themselves.
        let owner = if self.is_self_target(target) {
            Some(self.entry.clone())
        } else {
            self.server.find_client(&self.server.fold(target))
        };
        let Some(owner) = owner else { return };
        announce_user_metadata(&self.server, &owner, key, value);
    }

    /// Whether `target` addresses this client's own metadata.
    fn is_self_target(&self, target: &str) -> bool {
        target == "*"
            || (!self.server.is_channel(target)
                && self.server.fold(target) == self.server.fold(&self.entry.nick()))
    }

    /// A clone of a target's metadata (self, channel, or another user).
    fn metadata_snapshot(&self, target: &str) -> Option<HashMap<String, String>> {
        if self.is_self_target(target) {
            return Some(self.entry.data.lock().metadata.clone());
        }
        if self.server.is_channel(target) {
            // A secret or private channel answers like a missing one to
            // outsiders, as NAMES/WHO/LIST do.
            return self
                .server
                .find_channel(&self.server.fold(target))
                .filter(|c| self.may_list_channel(c))
                .map(|c| c.data.lock().metadata.clone());
        }
        if let Some(client) = self.server.find_client(&self.server.fold(target)) {
            return Some(client.data.lock().metadata.clone());
        }
        // A user on a linked server: its account's profile (synced with the
        // account record) stands in for its connection metadata.
        let remote = self.server.find_remote_user(&self.server.fold(target))?;
        Some(
            remote
                .account
                .map(|a| self.server.accounts.profile(&a).into_iter().collect())
                .unwrap_or_default(),
        )
    }

    /// `METADATA * CLEAR` for a logged-in user: remove every profile key
    /// from the account (persisted and synced once), and from the account's
    /// other local sessions.
    /// The caller holds the profile save lock.
    fn clear_profile_locked(&self) -> bool {
        let Some(account) = self.account() else {
            return true;
        };
        let stored = self.server.accounts.profile(&account);
        let removals: Vec<(&str, Option<&str>)> = profile::KEYS
            .iter()
            .filter(|k| stored.contains_key(**k))
            .map(|k| (*k, None))
            .collect();
        removals.is_empty() || self.store_profile_keys_locked(&removals)
    }

    /// Save profile keys on the logged-in account (persisted and synced to
    /// linked servers, with one account update and one S2S sync), and
    /// mirror them to the account's other local sessions.
    ///
    /// The caller holds the profile save lock
    /// ([`crate::account::AccountStore::profile_save_lock`]) through its whole
    /// change: write, save, (on failure) undo and mirror happen as one step,
    /// so one failed save never takes another's unsaved value as its
    /// baseline, and no other save lands between this connection's own
    /// change and the account's.
    fn store_profile_keys_locked(&self, changes: &[(&str, Option<&str>)]) -> bool {
        let Some(account) = self.account() else {
            return true;
        };
        // Only on the registration this connection logged in to: a later
        // account of the same name (a linked server dropped and recreated
        // it) is not this login's to change.
        // A login whose registration is unknown (the account vanished while
        // logging in) changes nothing.
        let Some(login) = self.account_created_ms else {
            return false;
        };
        {
            let Some((synced, writes)) = self.server.accounts.update_profile(
                &account,
                Some(login),
                changes,
                profile::KEYS.len(),
            ) else {
                return false;
            };
            if synced {
                // A change that could not be saved is undone and not
                // mirrored; only keys this write still holds (see
                // `revert_profile`), so a linked server's update survives.
                if !self.server.persist_account(&account) {
                    self.server
                        .accounts
                        .revert_profile(&account, Some(login), &writes);
                    return false;
                }
                self.server.announce_account(&account);
            }
            self.mirror_profile(&account, login, changes);
        }
        true
    }

    /// Copy saved profile changes to this registration's other sessions.
    fn mirror_profile(&self, account: &str, login: u64, changes: &[(&str, Option<&str>)]) {
        let folded = self.server.fold(account);
        for other in self.server.clients_snapshot() {
            if other.id == self.entry.id {
                continue;
            }
            // Only the same registration's sessions: a session still logged
            // in to an earlier account of this name keeps its own profile.
            // Checked and written under one lock, so a session that logs in
            // to another account meanwhile is never handed this profile.
            let changed: Vec<(&str, Option<&str>)> = {
                let mut data = other.data.lock();
                let same = data.account_created_ms == Some(login)
                    && data
                        .account
                        .as_deref()
                        .is_some_and(|a| self.server.fold(a) == folded);
                if same {
                    changes
                        .iter()
                        .copied()
                        .filter(|&(key, value)| apply_metadata(&mut data.metadata, key, value))
                        .collect()
                } else {
                    Vec::new()
                }
            };
            for (key, value) in changed {
                announce_user_metadata(&self.server, &other, key, value);
            }
        }
    }

    /// After a login: the account's profile becomes this connection's
    /// metadata (the account is the source of truth for profile keys). A key
    /// the client set as a guest, which the account lacks, is kept and saved
    /// to the account; keys loaded from an account the client was logged in
    /// to before are dropped, never copied into the new one.
    pub(crate) fn load_profile(&self, account: &str) {
        let folded = self.server.fold(account);
        let previous = self
            .entry
            .data
            .lock()
            .profile_account
            .replace(folded.clone());
        // Logging in to the same account again still reconciles: the record
        // may have changed meanwhile (a linked server's update).
        let from_guest = previous.is_none();
        // Read, compare and apply in step with saves: one landing in between
        // would otherwise be mirrored here and then overwritten by the older
        // value read before it.
        let _saving = self.server.accounts.profile_save_lock();
        let stored = self.server.accounts.profile(account);
        let mut imported: Vec<(&str, Option<&str>)> = Vec::new();
        let olds: Vec<Option<String>> = {
            let d = self.entry.data.lock();
            profile::KEYS
                .iter()
                .map(|k| d.metadata.get(*k).cloned())
                .collect()
        };
        for (key, old) in profile::KEYS.iter().zip(&olds) {
            let new = stored.get(*key).map(String::as_str);
            if old.as_deref() == new {
                continue;
            }
            match (new, old.as_deref()) {
                (None, Some(v)) if from_guest => imported.push((key, Some(v))),
                _ => {
                    if apply_metadata(&mut self.entry.data.lock().metadata, key, new) {
                        announce_user_metadata(&self.server, &self.entry, key, new);
                    }
                }
            }
        }
        if !imported.is_empty() && !self.store_profile_keys_locked(&imported) {
            // The account could not take them: this connection follows the
            // account (which lacks them) rather than show keys that a later
            // login would silently drop, and the client is told.
            for &(key, _) in &imported {
                if apply_metadata(&mut self.entry.data.lock().metadata, key, None) {
                    announce_user_metadata(&self.server, &self.entry, key, None);
                }
            }
            self.fail(
                "METADATA",
                "TEMPORARILY_UNAVAILABLE",
                &["*"],
                "Your profile could not be saved to the account; set it again later",
            );
        }
    }

    /// After a logout: the account's profile keys leave this connection's
    /// metadata (they stay on the account).
    pub(crate) fn unload_profile(&self) {
        if self.entry.data.lock().profile_account.take().is_none() {
            return;
        }
        for key in profile::KEYS {
            let had = self.entry.data.lock().metadata.remove(*key).is_some();
            if had {
                announce_user_metadata(&self.server, &self.entry, key, None);
            }
        }
    }

    /// `METADATA <target> SYNC`: the subscribed metadata of `target` (for a
    /// channel, also of its members) in a `metadata` batch.
    fn metadata_sync(&self, target: &str) {
        let subs = self.entry.data.lock().metadata_subs.clone();
        let reference;
        let mut out: Vec<(String, String, String)> = Vec::new();
        let mut add = |who: &str, meta: &HashMap<String, String>| {
            let mut keys: Vec<(&String, &String)> =
                meta.iter().filter(|(k, _)| subs.contains(*k)).collect();
            keys.sort();
            for (key, value) in keys {
                out.push((who.to_owned(), key.clone(), value.clone()));
            }
        };
        if self.server.is_channel(target) {
            let Some(channel) = self.server.find_channel(&self.server.fold(target)) else {
                self.fail(
                    "METADATA",
                    "INVALID_TARGET",
                    &[target],
                    "Invalid metadata target",
                );
                return;
            };
            // A +s/+p channel stays hidden from outsiders, as in GET/LIST.
            if !self.may_list_channel(&channel) {
                self.fail(
                    "METADATA",
                    "INVALID_TARGET",
                    &[target],
                    "Invalid metadata target",
                );
                return;
            }
            // The batch opens before anything is read (see
            // [`Session::open_snapshot`]).
            reference = self.open_snapshot("metadata", &[target]);
            let (name, meta, member) = {
                let d = channel.data.lock();
                (
                    d.name.clone(),
                    d.metadata.clone(),
                    d.member(self.entry.id).is_some(),
                )
            };
            add(&name, &meta);
            if member && !channel_hides_members(&channel) {
                for (entry, _) in channel.member_snapshot() {
                    let (nick, meta) = {
                        let d = entry.data.lock();
                        (d.nick.clone(), d.metadata.clone())
                    };
                    add(&nick, &meta);
                }
                // Members on linked servers: their account profile, as a
                // direct `GET` on their nick answers.
                for member in channel.remote_member_snapshot() {
                    if let Some(user) = self
                        .server
                        .find_remote_user(&self.server.fold(&member.nick))
                    {
                        let meta: HashMap<String, String> = user
                            .account
                            .map(|a| self.server.accounts.profile(&a).into_iter().collect())
                            .unwrap_or_default();
                        add(&user.nick, &meta);
                    }
                }
            }
        } else {
            if self.metadata_snapshot(target).is_none() {
                self.fail(
                    "METADATA",
                    "INVALID_TARGET",
                    &[target],
                    "Invalid metadata target",
                );
                return;
            }
            reference = self.open_snapshot("metadata", &[target]);
            // Read again after the opener: a target gone meanwhile has no
            // metadata left to show.
            let map = self.metadata_snapshot(target).unwrap_or_default();
            let who = if self.is_self_target(target) {
                self.entry.nick()
            } else {
                target.to_owned()
            };
            add(&who, &map);
        }
        let lines: Vec<Bytes> = out
            .iter()
            .map(|(who, key, value)| {
                Line::server(self.server_name())
                    .command("METADATA")
                    .param(who)
                    .param(key)
                    .param("*")
                    .trailing(value)
                    .build()
            })
            .collect();
        // A large channel can yield more rows than the SendQ holds at once:
        // stream those instead of overflowing it (and dropping the client).
        let stream = lines.len() + SYNC_HEADROOM > self.conn.send_room();
        self.finish_snapshot(reference, lines, stream);
    }

    /// On JOIN: the joiner learns the subscribed metadata of the channel and
    /// its members, and members learn the joiner's (draft/metadata-2).
    fn sync_metadata_on_join(&self, channel: &Arc<ChannelEntry>) {
        let me_caps = self.caps().has(Cap::Metadata);
        let my_subs = self.entry.data.lock().metadata_subs.clone();
        let (chan_name, chan_meta) = {
            let d = channel.data.lock();
            (d.name.clone(), d.metadata.clone())
        };
        let line = |target: &str, key: &str, value: &str| {
            Line::server(self.server_name())
                .command("METADATA")
                .param(target)
                .param(key)
                .param("*")
                .trailing(value)
                .build()
        };
        let pull = me_caps && !my_subs.is_empty();
        if pull {
            for (key, value) in &chan_meta {
                if my_subs.contains(key) {
                    self.entry.send(line(&chan_name, key, value));
                }
            }
        }
        // +q/+a hide members from each other: no metadata exchange.
        if channel_hides_members(channel) {
            return;
        }
        let my_meta = self.entry.data.lock().metadata.clone();
        let my_nick = self.entry.nick();
        for (member, _) in channel.member_snapshot() {
            if member.id == self.entry.id {
                continue;
            }
            if pull {
                let (nick, meta) = {
                    let d = member.data.lock();
                    (d.nick.clone(), d.metadata.clone())
                };
                for (key, value) in &meta {
                    if my_subs.contains(key) {
                        self.entry.send(line(&nick, key, value));
                    }
                }
            }
            if !my_meta.is_empty() && member.caps().has(Cap::Metadata) {
                let subs = member.data.lock().metadata_subs.clone();
                for (key, value) in &my_meta {
                    if subs.contains(key) {
                        member.send(line(&my_nick, key, value));
                    }
                }
            }
        }
    }

    /// Set metadata on a permitted target. `None` if not permitted,
    /// `Some(false)` if the target is at its key limit.
    /// Set or remove a key on a permitted target; `None` if not permitted.
    fn metadata_set(&self, target: &str, key: &str, value: Option<&str>) -> Option<MetadataWrite> {
        let write =
            |map: &mut HashMap<String, String>,
             apply: fn(&mut HashMap<String, String>, &str, Option<&str>) -> bool| {
                if value.is_none() && !map.contains_key(key) {
                    MetadataWrite::NotSet
                } else if apply(map, key, value) {
                    MetadataWrite::Done
                } else {
                    MetadataWrite::LimitReached
                }
            };
        if self.is_self_target(target) {
            return Some(write(&mut self.entry.data.lock().metadata, apply_metadata));
        }
        if self.server.is_channel(target) {
            let channel = self.server.find_channel(&self.server.fold(target))?;
            let mut data = channel.data.lock();
            if !data.member(self.entry.id).is_some_and(|m| m.prefix.op) {
                return None;
            }
            return Some(write(&mut data.metadata, apply_channel_metadata));
        }
        None // cannot set another user's metadata
    }

    /// Clear metadata on a permitted target. Returns `false` if not permitted.
    fn metadata_clear(&self, target: &str) -> bool {
        if self.is_self_target(target) {
            self.entry.data.lock().metadata.clear();
            return true;
        }
        if self.server.is_channel(target) {
            let Some(channel) = self.server.find_channel(&self.server.fold(target)) else {
                return false;
            };
            let mut data = channel.data.lock();
            if !data.member(self.entry.id).is_some_and(|m| m.prefix.op) {
                return false;
            }
            data.metadata.clear();
            return true;
        }
        false
    }

    // ------------------------------------------------ server-info queries ---

    fn cmd_version(&self) {
        let info = &self.server.info;
        let v = format!("{} {}", info.version, info.name);
        self.numeric(
            RPL_VERSION,
            &[&v],
            Some("ferrixd — a memory-safe, IRCv3 IRC daemon in Rust"),
        );
        self.send_isupport();
    }

    fn cmd_time(&self) {
        let now = state::format_datetime(state::now_unix());
        self.numeric(RPL_TIME, &[&self.server.info.name], Some(&now));
    }

    fn cmd_admin(&self) {
        let info = &self.server.info;
        self.numeric(
            RPL_ADMINME,
            &[&info.name],
            Some("Administrative info about this server"),
        );
        self.numeric(
            RPL_ADMINLOC1,
            &[],
            Some(&format!("Network: {}", info.network)),
        );
        self.numeric(RPL_ADMINLOC2, &[], Some(&format!("Server: {}", info.name)));
        self.numeric(
            RPL_ADMINEMAIL,
            &[],
            Some("Contact your network's operators"),
        );
    }

    fn cmd_info(&self) {
        for line in [
            format!("{} — the Ferrous IRC Daemon", self.server.info.version),
            "A from-scratch, memory-safe, IRCv3-complete IRC server in Rust.".to_owned(),
            "Zero unsafe code; TLS-first; horizontally shardable.".to_owned(),
        ] {
            self.numeric(RPL_INFO, &[], Some(&line));
        }
        self.numeric(RPL_ENDOFINFO, &[], Some("End of /INFO list"));
    }

    /// `PASS <password>` — connection password, only meaningful before
    /// registration; checked when registration completes.
    fn cmd_pass(&mut self, params: &[&str]) {
        if self.registered {
            self.numeric(ERR_ALREADYREGISTERED, &[], Some("You may not reregister"));
            return;
        }
        let Some(&password) = params.first() else {
            self.need_more_params("PASS");
            return;
        };
        self.pass = Some(password.to_owned());
    }

    /// `WEBIRC <password> <gateway> <hostname> <ip> [options…]` — a trusted
    /// web/IRC gateway rewrites this connection's apparent host and IP so users
    /// behind it are seen (and moderated) by their real address rather than the
    /// gateway's.
    ///
    /// Security: the command is refused unless it is the very first thing on the
    /// connection (before CAP/NICK/USER/PASS), the *real* peer address is on the
    /// gateway's allow-list, and the shared secret matches (constant-time). Any
    /// failure closes the connection without disclosing which check failed.
    fn cmd_webirc(&mut self, params: &[&str]) {
        // Must be the first command: a gateway sends it before anything else.
        // `first_command_received` covers registration and repeated WEBIRC too —
        // both require earlier commands, which set the flag in dispatch.
        if self.first_command_received {
            self.quit = Some("WEBIRC command out of sequence".to_owned());
            return;
        }
        // Mark that the first command has been received, so subsequent attempts
        // or other commands will be rejected.
        self.first_command_received = true;
        let (Some(&password), Some(&gateway), Some(&hostname), Some(&ip)) =
            (params.first(), params.get(1), params.get(2), params.get(3))
        else {
            self.quit = Some("WEBIRC: not enough parameters".to_owned());
            return;
        };
        // The address that must be allow-listed is the genuine peer (the
        // gateway), never a value the gateway supplied.
        let source_ip = self.peer.ip().to_string();
        if !self.server.webirc_authorize(&source_ip, gateway, password) {
            self.quit = Some("WEBIRC authentication failed".to_owned());
            return;
        }
        // Validate the spoofed IP so a compromised gateway cannot inject a
        // non-address into hostmasks, D-Line checks, or cloaking.
        let Ok(parsed_ip) = ip.parse::<std::net::IpAddr>() else {
            self.quit = Some("WEBIRC: invalid IP address".to_owned());
            return;
        };
        let real_ip = parsed_ip.to_string();
        // The gateway passed its own D-Line at connect; now enforce the *real*
        // client's IP against the D-Line list too.
        if let Some(reason) = self.server.matches_dline(&real_ip) {
            self.quit = Some(format!("D-Lined: {reason}"));
            return;
        }
        // `secure` in the options marks the client↔gateway leg as TLS.
        let secure = params.get(4..).is_some_and(|opts| opts.contains(&"secure"));
        // The host name goes into every hostmask and ban match: only a
        // plain DNS name is taken, anything else (`!`, `@`, `*`, a leading
        // `:`) falls back to the address.
        let host = if webirc_hostname_ok(hostname) {
            hostname.to_owned()
        } else {
            real_ip.clone()
        };
        {
            let mut d = self.entry.data.lock();
            d.real_ip = real_ip;
            d.host = host;
            if secure {
                d.secure = true;
            }
        }
        tracing::debug!(gateway, hostname, ip, "WEBIRC applied");
    }

    /// `LINKS` — list every server in the network: ourselves, direct peers,
    /// and multi-hop servers, each with its uplink and hop count.
    fn cmd_links(&mut self) {
        let our_name = self.server.info.name.clone();
        let links = self.server.links_snapshot();
        let remotes = self.server.remote_servers_snapshot();

        // SID → name, to render each remote server's uplink and to walk the
        // tree for hop counts.
        let mut names: HashMap<String, String> = HashMap::new();
        names.insert(self.server.info.sid.clone(), our_name.clone());
        for link in &links {
            names.insert(link.sid.clone(), link.name.clone());
        }
        for remote in &remotes {
            names.insert(remote.sid.clone(), remote.name.clone());
        }
        // SID → uplink SID (direct peers hang off us).
        let mut uplinks: HashMap<String, String> = HashMap::new();
        for link in &links {
            uplinks.insert(link.sid.clone(), self.server.info.sid.clone());
        }
        for remote in &remotes {
            uplinks.insert(remote.sid.clone(), remote.uplink.clone());
        }
        let hops = |sid: &str| -> usize {
            let mut count = 0;
            let mut cursor = sid.to_owned();
            while let Some(up) = uplinks.get(&cursor) {
                count += 1;
                cursor = up.clone();
                if count > uplinks.len() {
                    break; // defensive: malformed topology must not spin
                }
            }
            count
        };

        self.numeric(
            RPL_LINKS,
            &[&our_name, &our_name],
            Some(&format!("0 {}", self.server.info.description)),
        );
        for link in &links {
            self.numeric(
                RPL_LINKS,
                &[&link.name, &our_name],
                Some(&format!("1 {}", link.description)),
            );
        }
        for remote in &remotes {
            let uplink_name = names.get(&remote.uplink).cloned().unwrap_or_default();
            self.numeric(
                RPL_LINKS,
                &[&remote.name, &uplink_name],
                Some(&format!("{} {}", hops(&remote.sid), remote.description)),
            );
        }
        self.numeric(RPL_ENDOFLINKS, &["*"], Some("End of /LINKS list"));
    }

    /// `HELP [topic]` — the command index, or usage for one command.
    fn cmd_help(&mut self, params: &[&str]) {
        let topic = params.first().map(|t| t.to_ascii_uppercase());
        match topic.as_deref() {
            None | Some("") => {
                self.numeric(RPL_HELPSTART, &["*"], Some("ferrixd help index"));
                self.numeric(
                    RPL_HELPTXT,
                    &["*"],
                    Some("Use HELP <command> for usage. Available commands:"),
                );
                let names: Vec<&str> = HELP_TOPICS.iter().map(|(name, _)| *name).collect();
                for chunk in names.chunks(8) {
                    self.numeric(RPL_HELPTXT, &["*"], Some(&chunk.join(" ")));
                }
                self.numeric(RPL_ENDOFHELP, &["*"], Some("End of /HELP"));
            }
            Some(subject) => {
                let Some((name, text)) = HELP_TOPICS.iter().find(|(name, _)| *name == subject)
                else {
                    self.numeric(
                        ERR_HELPNOTFOUND,
                        &[subject],
                        Some("No help available on this topic"),
                    );
                    return;
                };
                self.numeric(RPL_HELPSTART, &[name], Some(text[0]));
                for line in &text[1..] {
                    self.numeric(RPL_HELPTXT, &[name], Some(line));
                }
                self.numeric(RPL_ENDOFHELP, &[name], Some("End of /HELP"));
            }
        }
    }

    /// `WHOWAS <nick> [count]` — recently-departed identities for a nick.
    fn cmd_whowas(&mut self, params: &[&str]) {
        let Some(&target) = params.first() else {
            self.numeric(ERR_NONICKNAMEGIVEN, &[], Some("No nickname given"));
            return;
        };
        let limit = params
            .get(1)
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(10)
            .min(10);
        let entries = self.server.whowas_lookup(&self.server.fold(target), limit);
        if entries.is_empty() {
            self.numeric(
                ERR_WASNOSUCHNICK,
                &[target],
                Some("There was no such nickname"),
            );
        }
        for entry in &entries {
            self.numeric(
                RPL_WHOWASUSER,
                &[&entry.nick, &entry.user, &entry.host, "*"],
                Some(&entry.realname),
            );
            self.numeric(
                RPL_WHOISSERVER,
                &[&entry.nick, self.server_name()],
                Some(&state::format_datetime(entry.departed_at)),
            );
        }
        self.numeric(RPL_ENDOFWHOWAS, &[target], Some("End of WHOWAS"));
    }

    /// `STATS <letter>` — server statistics. `u` (uptime) is public; the
    /// ban/operator/link reports require operator privileges.
    fn cmd_stats(&mut self, params: &[&str]) {
        let letter = params.first().copied().unwrap_or("");
        let query = letter.chars().next().unwrap_or('*');
        match query.to_ascii_lowercase() {
            'u' => {
                let up = self.server.uptime_secs();
                let (days, rem) = (up / 86_400, up % 86_400);
                let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
                self.numeric(
                    RPL_STATSUPTIME,
                    &[],
                    Some(&format!("Server Up {days} days {h:02}:{m:02}:{s:02}")),
                );
            }
            'o' if self.require_oper() => {
                for name in self.server.oper_names() {
                    self.numeric(RPL_STATSOLINE, &["O", "*", "*", &name], None);
                }
            }
            'k' if self.require_oper() => {
                for ban in self.server.klines_snapshot() {
                    self.numeric(
                        RPL_STATSKLINE,
                        &["K", &ban.mask, "*"],
                        Some(&format!("{} (set by {})", ban.reason, ban.set_by)),
                    );
                }
            }
            'd' if self.require_oper() => {
                for ban in self.server.dlines_snapshot() {
                    self.numeric(
                        RPL_STATSDLINE,
                        &["D", &ban.mask, "*"],
                        Some(&format!("{} (set by {})", ban.reason, ban.set_by)),
                    );
                }
            }
            'o' | 'k' | 'd' => return, // require_oper already sent 481
            _ => {}
        }
        self.numeric(RPL_ENDOFSTATS, &[letter], Some("End of /STATS report"));
    }

    /// `KNOCK <channel>` — ask the operators of an invite-only channel for an
    /// invitation.
    fn cmd_knock(&mut self, params: &[&str]) {
        let Some(&chan) = params.first() else {
            self.need_more_params("KNOCK");
            return;
        };
        let Some(channel) = self.server.find_channel(&self.server.fold(chan)) else {
            self.numeric(ERR_NOSUCHCHANNEL, &[chan], Some("No such channel"));
            return;
        };
        // A secret channel does not exist for outsiders. A private (+p)
        // one is still listed (without its topic), as in LIST, so an
        // outsider can ask to be invited to it.
        let secret = channel.data.lock().modes.secret;
        if secret && !self.may_list_channel(&channel) {
            self.numeric(ERR_NOSUCHCHANNEL, &[chan], Some("No such channel"));
            return;
        }
        // Read our own identity before taking the channel lock: never hold
        // a channel and a client lock at once from here.
        let hostmask = self.entry.hostmask();
        let account = self.account();
        let (display, is_member, invite_only, banned) = {
            let d = channel.data.lock();
            (
                d.name.clone(),
                d.has_member(self.entry.id),
                d.modes.invite_only,
                d.is_banned(&hostmask, account.as_deref()),
            )
        };
        if is_member {
            self.numeric(ERR_KNOCKONCHAN, &[&display], Some("Is already on channel"));
            return;
        }
        if !invite_only {
            self.numeric(ERR_CHANOPEN, &[&display], Some("Channel is open"));
            return;
        }
        if banned {
            self.numeric(
                ERR_BANNEDFROMCHAN,
                &[&display],
                Some("Cannot knock on channel (+b)"),
            );
            return;
        }
        // One knock per channel per KNOCK_DELAY_MS: each one reaches every
        // operator (and crosses the links), so many connections must not be
        // able to flood them.
        let now = state::now_millis();
        let mut previous_knock = 0;
        let throttled = {
            let mut d = channel.data.lock();
            if now.saturating_sub(d.last_knock_ms) < KNOCK_DELAY_MS {
                true
            } else {
                previous_knock = std::mem::replace(&mut d.last_knock_ms, now);
                false
            }
        };
        if throttled {
            self.numeric(
                ERR_TOOMANYKNOCK,
                &[&display],
                Some("Too many KNOCKs (channel); try again later"),
            );
            return;
        }
        // Tell every channel operator about the knock (numeric 710, addressed
        // per recipient), then confirm delivery to the requester.
        let (nick, user, host) = self.identity();
        let mask = format!("{nick}!{user}@{host}");
        let mut told_here = 0usize;
        for (member, prefix) in channel.member_snapshot() {
            if !prefix.op {
                continue;
            }
            let target_nick = member.nick();
            // Counted only where a connection took it: one that closed or
            // overflowed meanwhile told nobody.
            if member.try_send(
                Line::server(self.server_name())
                    .code(RPL_KNOCK)
                    .param(&target_nick)
                    .param(&display)
                    .param(&mask)
                    .trailing("has asked for an invite")
                    .build(),
            ) {
                told_here += 1;
            }
        }
        // The channel's operators may all be on other servers, so the knock has
        // to cross the link too — otherwise the "delivered" below is a lie.
        let forwarded =
            self.server
                .propagate_knock(&self.server.local_uid(self.entry.id), &display, &mask);
        if told_here == 0 && !forwarded {
            // Nobody to tell: no operator here and no server of a member.
            // The knock did not happen, so it does not hold the channel's
            // cooldown either.
            {
                let mut d = channel.data.lock();
                if d.last_knock_ms == now {
                    d.last_knock_ms = previous_knock;
                }
            }
            self.fail(
                "KNOCK",
                "CANNOT_KNOCK",
                &[&display],
                "No channel operator can be reached",
            );
            return;
        }
        // Delivered only where this server told an operator itself; a linked
        // server may still drop a forwarded knock under its own rate limit.
        self.numeric(
            RPL_KNOCKDLVR,
            &[&display],
            Some(if told_here > 0 {
                "Your KNOCK has been delivered"
            } else {
                "Your KNOCK has been passed on to the channel's servers"
            }),
        );
    }

    /// `DIE` — operator-initiated graceful shutdown of this server.
    fn cmd_die(&mut self) {
        if !self.require_oper() {
            return;
        }
        let nick = self.entry.nick();
        let line = Line::server(self.server_name())
            .command("WALLOPS")
            .trailing(&format!("Server shutting down (DIE by {nick})"))
            .build();
        self.server.wallops(&line);
        tracing::warn!(oper = %nick, "DIE received; requesting shutdown");
        self.server.request_shutdown();
    }

    /// `USERHOST nick [nick ...]` — up to 5 nicks; reply `nick[*]=[+|-]user@host`
    /// (`*` = operator, `+`/`-` = here/away).
    fn cmd_userhost(&self, params: &[&str]) {
        if params.is_empty() {
            self.need_more_params("USERHOST");
            return;
        }
        let mut replies: Vec<String> = Vec::new();
        for &nick in params.iter().take(5) {
            if let Some(client) = self.server.find_client(&self.server.fold(nick)) {
                let (n, user, host, away, oper) = {
                    let d = client.data.lock();
                    (
                        d.nick.clone(),
                        d.user.clone(),
                        d.host.clone(),
                        d.away.is_some(),
                        d.oper,
                    )
                };
                let star = if oper { "*" } else { "" };
                let flag = if away { "-" } else { "+" };
                replies.push(format!("{n}{star}={flag}{user}@{host}"));
            }
        }
        self.numeric(RPL_USERHOST, &[], Some(&replies.join(" ")));
    }

    /// `ISON nick [nick ...]` — reply the subset of the given nicks that are
    /// online (space-separated).
    fn cmd_ison(&self, params: &[&str]) {
        if params.is_empty() {
            self.need_more_params("ISON");
            return;
        }
        let mut online: Vec<String> = Vec::new();
        for &nick in params {
            let folded = self.server.fold(nick);
            // Network-wide, like MONITOR: a nick on a linked server is online.
            if let Some(client) = self.server.find_client(&folded) {
                online.push(client.nick());
            } else if let Some(remote) = self.server.find_remote_user(&folded) {
                online.push(remote.nick);
            }
        }
        self.numeric(RPL_ISON, &[], Some(&online.join(" ")));
    }

    // ---------------------------------------------------------------- utility ---

    /// Snapshot this client's `(nick, user, host)` for building source prefixes.
    /// `MONITOR (+|-|C|L|S) [targets]` — server-side presence notification.
    /// Watched nicks trigger RPL_MONONLINE/RPL_MONOFFLINE as they connect,
    /// disconnect, or change nick.
    fn cmd_monitor(&mut self, params: &[&str]) {
        let Some(&sub) = params.first() else {
            self.need_more_params("MONITOR");
            return;
        };
        let id = self.entry.id;
        match sub {
            "+" => {
                let Some(&list) = params.get(1) else {
                    self.need_more_params("MONITOR");
                    return;
                };
                let mut online: Vec<String> = Vec::new();
                let mut offline: Vec<String> = Vec::new();
                for target in list.split(',').filter(|s| !s.is_empty()) {
                    let folded = self.server.fold(target);
                    {
                        let mut d = self.entry.data.lock();
                        if !d.monitor.contains(&folded) && d.monitor.len() >= MONITOR_LIMIT {
                            drop(d);
                            self.numeric(
                                ERR_MONLISTFULL,
                                &[&MONITOR_LIMIT.to_string(), target],
                                Some("Monitor list is full"),
                            );
                            break;
                        }
                        d.monitor.insert(folded.clone());
                    }
                    self.server.monitor_watch(&folded, id);
                    // Presence is network-wide: a nick on a linked server is
                    // online, not offline.
                    match self.server.presence_mask(&folded) {
                        Some(mask) => online.push(mask),
                        None => offline.push(target.to_owned()),
                    }
                }
                if !online.is_empty() {
                    self.numeric(RPL_MONONLINE, &[], Some(&online.join(",")));
                }
                if !offline.is_empty() {
                    self.numeric(RPL_MONOFFLINE, &[], Some(&offline.join(",")));
                }
            }
            "-" => {
                let Some(&list) = params.get(1) else {
                    return;
                };
                for target in list.split(',').filter(|s| !s.is_empty()) {
                    let folded = self.server.fold(target);
                    self.entry.data.lock().monitor.remove(&folded);
                    self.server.monitor_unwatch(&folded, id);
                }
            }
            "C" | "c" => {
                let watched: Vec<String> = self.entry.data.lock().monitor.drain().collect();
                for folded in watched {
                    self.server.monitor_unwatch(&folded, id);
                }
            }
            "L" | "l" => {
                let watched: Vec<String> = self.entry.data.lock().monitor.iter().cloned().collect();
                for chunk in watched.chunks(10) {
                    self.numeric(RPL_MONLIST, &[], Some(&chunk.join(",")));
                }
                self.numeric(RPL_ENDOFMONLIST, &[], Some("End of MONITOR list"));
            }
            "S" | "s" => {
                let watched: Vec<String> = self.entry.data.lock().monitor.iter().cloned().collect();
                let mut online: Vec<String> = Vec::new();
                let mut offline: Vec<String> = Vec::new();
                for folded in watched {
                    match self.server.presence_mask(&folded) {
                        Some(mask) => online.push(mask),
                        None => offline.push(folded),
                    }
                }
                if !online.is_empty() {
                    self.numeric(RPL_MONONLINE, &[], Some(&online.join(",")));
                }
                if !offline.is_empty() {
                    self.numeric(RPL_MONOFFLINE, &[], Some(&offline.join(",")));
                }
            }
            _ => {}
        }
    }

    /// `RENAME <old> <new> [:<reason>]` — rename a channel in place
    /// (draft/channel-rename): membership, modes, topic, metadata, history and
    /// registration all follow the new name. Requires channel-operator status.
    fn cmd_rename(&mut self, params: &[&str]) {
        let (Some(&old), Some(&new_name)) = (params.first(), params.get(1)) else {
            self.fail(
                "RENAME",
                "NEED_MORE_PARAMS",
                &["*"],
                "Not enough parameters",
            );
            return;
        };
        let reason = params.get(2).copied().unwrap_or("");
        if !self.server.is_channel(new_name) {
            self.fail(
                "RENAME",
                "CANNOT_RENAME",
                &[old, new_name],
                "Invalid channel name",
            );
            return;
        }
        let old_folded = self.server.fold(old);
        let Some(channel) = self.server.find_channel(&old_folded) else {
            self.numeric(ERR_NOSUCHCHANNEL, &[old], Some("No such channel"));
            return;
        };
        let (old_display, is_member, is_op) = {
            let d = channel.data.lock();
            let m = d.member(self.entry.id);
            (d.name.clone(), m.is_some(), m.is_some_and(|m| m.prefix.op))
        };
        if !is_member {
            self.numeric(
                ERR_NOTONCHANNEL,
                &[&old_display],
                Some("You're not on that channel"),
            );
            return;
        }
        if !is_op {
            self.numeric(
                ERR_CHANOPRIVSNEEDED,
                &[&old_display],
                Some("You're not channel operator"),
            );
            return;
        }
        // The channel type stays: a local `&` channel (and its `+a`/`+q`,
        // which only `&` channels may have) must not become a network
        // channel whose traffic goes to linked servers, nor the reverse.
        if old_display.chars().next() != new_name.chars().next() {
            self.fail(
                "RENAME",
                "CANNOT_RENAME",
                &[old, new_name],
                "A channel cannot change its type",
            );
            return;
        }
        // A registered name belongs to its founder even while nobody is in
        // it: taking it over would hand the renamer that channel's
        // registration (topic, modes, key) and its stored history.
        let new_folded = self.server.fold(new_name);
        if new_folded != old_folded && self.server.is_channel_registered(&new_folded) {
            self.fail(
                "RENAME",
                "CHANNEL_NAME_IN_USE",
                &[old, new_name],
                "Channel name already in use",
            );
            return;
        }
        // An earlier channel's history under the old name is not erased on
        // disk yet: it must not move along with this channel's.
        if new_folded != old_folded && self.server.history.erase_pending(&old_folded) {
            self.fail(
                "RENAME",
                "CANNOT_RENAME",
                &[old, new_name],
                "The channel's old history is still being erased; try again later",
            );
            return;
        }
        let (nick, user, host) = self.identity();
        let mask = format!("{nick}!{user}@{host}");
        let server = &self.server;
        let id = self.entry.id;
        // Announced before a multiline message can close under the new name
        // (see `Server::rename_channel_then`).
        let announce = |channel: &Arc<state::ChannelEntry>| {
            server.broadcast_rename(channel, &old_display, &mask, reason);
            server.propagate_rename(id, &old_display, new_name, reason);
        };
        match self
            .server
            .rename_channel_then(&old_folded, new_name, announce)
        {
            Ok(_) => {}
            Err(state::RenameError::NameInUse) => {
                self.fail(
                    "RENAME",
                    "CHANNEL_NAME_IN_USE",
                    &[old, new_name],
                    "Channel name already in use",
                );
            }
            Err(state::RenameError::NoSuchChannel) => {
                self.numeric(ERR_NOSUCHCHANNEL, &[old], Some("No such channel"));
            }
        }
    }

    /// `REDACT <target> <msgid> [:<reason>]` — delete a previously sent message
    /// from server history and tell capable clients (draft/message-redaction).
    /// Channel operators may redact any message; everyone else only their own.
    fn cmd_redact(&mut self, params: &[&str]) {
        let (Some(&target), Some(&msgid)) = (params.first(), params.get(1)) else {
            self.fail(
                "REDACT",
                "NEED_MORE_PARAMS",
                &["*"],
                "Not enough parameters",
            );
            return;
        };
        let reason = params.get(2).copied().unwrap_or("");
        let (nick, user, host) = self.identity();
        // Authorship is the account a message was sent from; a message sent
        // without one belongs to that exact `nick!user@host`. The nick alone
        // proves nothing: whoever takes a nick later must not be able to
        // erase what its earlier owner wrote.
        let my_account = self.account().map(|a| self.server.fold(&a));
        // The nick part compares case-folded (a case-only nick change keeps
        // the session's messages its own); `user@host` exactly.
        let my_nick = self.server.fold(&nick);
        let my_rest = format!("{user}@{host}");
        // A host change (CHGHOST, a cloak) does not make this session's
        // earlier messages someone else's.
        let former = self.entry.data.lock().former_masks.clone();
        let is_author = |stored: &StoredMessage| match &stored.account {
            Some(account) => my_account.as_deref() == Some(self.server.fold(account).as_str()),
            None => stored.source.split_once('!').is_some_and(|(n, rest)| {
                (rest == my_rest || former.iter().any(|f| f == rest))
                    && self.server.fold(n) == my_nick
            }),
        };

        if self.server.is_channel(target) {
            let folded = self.server.fold(target);
            let Some(channel) = self.server.find_channel(&folded) else {
                self.fail("REDACT", "INVALID_TARGET", &[target], "No such channel");
                return;
            };
            let (display, is_member, is_op, anonymous) = {
                let d = channel.data.lock();
                let m = d.member(self.entry.id);
                (
                    d.name.clone(),
                    m.is_some(),
                    m.is_some_and(|m| m.prefix.op),
                    d.modes.anonymous,
                )
            };
            if !is_member {
                self.fail(
                    "REDACT",
                    "INVALID_TARGET",
                    &[target],
                    "You are not in that channel",
                );
                return;
            }
            // From the lookup to the relay, in the channel's history order: a
            // multiline message being committed meanwhile is found only once
            // its lines are on the links, so this goes out after them.
            let server = self.server.clone();
            let _order = server.history_order(&folded);
            let Some(stored) = self.server.history.find(&folded, msgid) else {
                self.fail(
                    "REDACT",
                    "UNKNOWN_MSGID",
                    &[&display, msgid],
                    "Unknown message",
                );
                return;
            };
            if !is_op && !is_author(&stored) {
                self.fail(
                    "REDACT",
                    "REDACT_FORBIDDEN",
                    &[&display, msgid],
                    "You may only redact your own messages",
                );
                return;
            }
            // A batch that came through a server older than 1.9.1 was stored
            // (and shown) line by line: each line goes, under its own msgid.
            let mut removed = self.server.history.redact_all(&folded, msgid);
            if removed.is_empty() {
                // Removed meanwhile by another REDACT: still named.
                removed.push(stored);
            }
            // RFC 2811 `+a`: the redaction must not unmask who made it.
            let (rn, ru, rh) = if anonymous {
                state::ANONYMOUS
            } else {
                (nick.as_str(), user.as_str(), host.as_str())
            };
            for shown in removed.iter().map(|m| m.msgid.as_str()) {
                let mut line = Line::user(rn, ru, rh)
                    .command("REDACT")
                    .param(&display)
                    .param(shown);
                if !reason.is_empty() {
                    line = line.trailing(reason);
                }
                // Nor may its account or oper tag.
                let event = if anonymous {
                    Event::new(line.body()).with_time(self.now_time())
                } else {
                    self.event(line.body())
                };
                deliver::to_channel_capped(
                    &channel,
                    &event,
                    Cap::MessageRedaction,
                    Some(self.entry.id),
                );
                if self.caps().has(Cap::MessageRedaction) {
                    self.deliver_self(&event);
                }
            }
            self.server
                .propagate_redact(self.entry.id, &display, msgid, reason, &removed);
        } else {
            // A direct message: history lives under the symmetric pair key, and
            // only the author may redact.
            let folded_target = self.server.fold(target);
            let pair = pair_key(
                &self.server.dm_identity(&self.entry.nick()),
                &self.server.dm_identity_lookup(target),
            );
            // In the conversation's history order (see the channel case).
            let server = self.server.clone();
            let _order = server.history_order(&pair);
            let Some(stored) = self.server.history.find(&pair, msgid) else {
                self.fail(
                    "REDACT",
                    "UNKNOWN_MSGID",
                    &[target, msgid],
                    "Unknown message",
                );
                return;
            };
            if !is_author(&stored) {
                self.fail(
                    "REDACT",
                    "REDACT_FORBIDDEN",
                    &[target, msgid],
                    "You may only redact your own messages",
                );
                return;
            }
            let mut removed = self.server.history.redact_all(&pair, msgid);
            if removed.is_empty() {
                // Removed meanwhile by another REDACT: still named.
                removed.push(stored);
            }
            for shown in removed.iter().map(|m| m.msgid.as_str()) {
                let mut line = Line::user(&nick, &user, &host)
                    .command("REDACT")
                    .param(target)
                    .param(shown);
                if !reason.is_empty() {
                    line = line.trailing(reason);
                }
                let event = self.event(line.body());
                if let Some(dest) = self.server.find_client(&folded_target)
                    && dest.id != self.entry.id
                    && dest.caps().has(Cap::MessageRedaction)
                {
                    deliver::to_client(&dest, &event);
                }
                if self.caps().has(Cap::MessageRedaction) {
                    self.deliver_self(&event);
                }
            }
            self.server
                .propagate_redact(self.entry.id, target, msgid, reason, &removed);
        }
    }

    /// `WATCH [+nick|-nick|C|L|S]…` — the legacy presence-notification command.
    /// It shares MONITOR's watch list, so a client may use either spelling.
    fn cmd_watch(&mut self, params: &[&str]) {
        if params.is_empty() {
            self.cmd_monitor(&["L"]);
            return;
        }
        let id = self.entry.id;
        for &token in params {
            match token.chars().next() {
                Some('+') => {
                    let nick = &token[1..];
                    if nick.is_empty() {
                        continue;
                    }
                    let folded = self.server.fold(nick);
                    {
                        // The list MONITOR shares, under the same limit:
                        // WATCH must not be a way around it.
                        let mut d = self.entry.data.lock();
                        if !d.monitor.contains(&folded) && d.monitor.len() >= MONITOR_LIMIT {
                            drop(d);
                            self.numeric(
                                ERR_TOOMANYWATCH,
                                &[nick],
                                Some(&format!(
                                    "Maximum size for WATCH-list is {MONITOR_LIMIT} entries"
                                )),
                            );
                            // Only this addition is refused: removals and
                            // the rest of the line still apply.
                            continue;
                        }
                        d.monitor.insert(folded.clone());
                    }
                    self.server.monitor_watch(&folded, id);
                    match self.server.presence_mask(&folded) {
                        Some(mask) => {
                            let (n, rest) = mask.split_once('!').unwrap_or((nick, "*@*"));
                            let (user, host) = rest.split_once('@').unwrap_or(("*", "*"));
                            self.numeric(RPL_NOWON, &[n, user, host, "0"], Some("is online"));
                        }
                        None => {
                            self.numeric(RPL_NOWOFF, &[nick, "*", "*", "0"], Some("is offline"))
                        }
                    }
                }
                Some('-') => {
                    let nick = &token[1..];
                    if nick.is_empty() {
                        continue;
                    }
                    let folded = self.server.fold(nick);
                    self.entry.data.lock().monitor.remove(&folded);
                    self.server.monitor_unwatch(&folded, id);
                    self.numeric(
                        RPL_WATCHOFF,
                        &[nick, "*", "*", "0"],
                        Some("stopped watching"),
                    );
                }
                Some('C' | 'c') => self.cmd_monitor(&["C"]),
                Some('L' | 'l') => {
                    let watched: Vec<String> =
                        self.entry.data.lock().monitor.iter().cloned().collect();
                    for folded in watched {
                        if let Some(mask) = self.server.presence_mask(&folded) {
                            let (n, rest) = mask.split_once('!').unwrap_or((&folded, "*@*"));
                            let (user, host) = rest.split_once('@').unwrap_or(("*", "*"));
                            self.numeric(RPL_WATCHLIST, &[n, user, host, "0"], None);
                        } else {
                            self.numeric(RPL_WATCHLIST, &[&folded, "*", "*", "0"], None);
                        }
                    }
                    self.numeric(RPL_ENDOFWATCHLIST, &["L"], Some("End of WATCH list"));
                }
                Some('S' | 's') => self.cmd_monitor(&["S"]),
                _ => {}
            }
        }
    }

    /// `SILENCE [+mask|-mask]` — a personal ignore list: masks listed here are
    /// refused delivery of private messages to this client.
    fn cmd_silence(&mut self, params: &[&str]) {
        let Some(&token) = params.first() else {
            let masks = self.entry.data.lock().silence.clone();
            for mask in &masks {
                self.numeric(RPL_SILELIST, &[mask], None);
            }
            self.numeric(RPL_ENDOFSILELIST, &[], Some("End of SILENCE list"));
            return;
        };
        match token.split_at_checked(1) {
            Some(("+", mask)) if !mask.is_empty() => {
                let mask = normalize_ban_mask(mask);
                let mut d = self.entry.data.lock();
                if d.silence.len() >= MAX_SILENCE_ENTRIES {
                    drop(d);
                    self.numeric(ERR_SILELISTFULL, &[&mask], Some("Silence list is full"));
                    return;
                }
                d.silence.insert(mask.clone());
                drop(d);
                self.numeric(RPL_SILELIST, &[&mask], None);
            }
            Some(("-", mask)) if !mask.is_empty() => {
                let mask = normalize_ban_mask(mask);
                self.entry.data.lock().silence.remove(&mask);
                self.numeric(RPL_SILELIST, &[&mask], None);
            }
            _ => {
                let masks = self.entry.data.lock().silence.clone();
                for mask in &masks {
                    self.numeric(RPL_SILELIST, &[mask], None);
                }
                self.numeric(RPL_ENDOFSILELIST, &[], Some("End of SILENCE list"));
            }
        }
    }

    /// `GLOBOPS :<message>` — an operator broadcast to `+w` users network-wide,
    /// marked as a globops (WALLOPS carries the plain text).
    fn cmd_globops(&mut self, params: &[&str]) {
        if !self.require_oper() {
            return;
        }
        let Some(&text) = params.first() else {
            self.need_more_params("GLOBOPS");
            return;
        };
        let (nick, user, host) = self.identity();
        let source = format!("{nick}!{user}@{host}");
        let body = format!("[GLOBOPS] {text}");
        let line = Line::server(&source)
            .command("WALLOPS")
            .trailing(&body)
            .build();
        self.server.wallops(&line);
        self.server.propagate_wallops(&source, &body);
    }

    /// `MAP` — the network as a tree, one line per server.
    fn cmd_map(&mut self) {
        let our_sid = self.server.info.sid.clone();
        let our_name = self.server.info.name.clone();
        let links = self.server.links_snapshot();
        let remotes = self.server.remote_servers_snapshot();

        // Children of each SID, so the tree can be walked from us outwards.
        let mut children: HashMap<String, Vec<(String, String)>> = HashMap::new();
        for link in &links {
            children
                .entry(our_sid.clone())
                .or_default()
                .push((link.sid.clone(), link.name.clone()));
        }
        for remote in &remotes {
            children
                .entry(remote.uplink.clone())
                .or_default()
                .push((remote.sid.clone(), remote.name.clone()));
        }
        let users = self.server.client_count();
        self.numeric(RPL_MAP, &[], Some(&format!("{our_name} [{users} users]")));

        // Depth-first walk; the depth cap is a defence against a malformed
        // topology rather than a real limit (the network is a tree).
        let mut stack: Vec<(String, usize)> = vec![(our_sid, 0)];
        let mut emitted = 0usize;
        while let Some((sid, depth)) = stack.pop() {
            let Some(kids) = children.get(&sid) else {
                continue;
            };
            for (child_sid, child_name) in kids.iter().rev() {
                emitted += 1;
                if emitted > 256 || depth > 32 {
                    break;
                }
                let indent = "  ".repeat(depth + 1);
                self.numeric(RPL_MAP, &[], Some(&format!("{indent}`- {child_name}")));
                stack.push((child_sid.clone(), depth + 1));
            }
        }
        self.numeric(RPL_MAPEND, &[], Some("End of /MAP"));
    }

    /// `MARKREAD <target> [timestamp=…]` — get or set the caller's read marker
    /// (draft/read-marker). Markers only move forward; setting one syncs it to
    /// every other connection of the same account that negotiated the cap.
    /// draft/read-marker: after a JOIN (or a multiclient replay of one), the
    /// client learns the channel's read marker.
    pub(crate) fn send_read_marker(&self, display: &str) {
        if !self.caps().has(Cap::ReadMarker) {
            return;
        }
        let owner = self.server.read_marker_owner(&self.entry);
        let value = self
            .server
            .read_marker_get(&owner, &self.server.fold(display))
            .map_or_else(
                || "*".to_owned(),
                |ms| format!("timestamp={}", state::format_server_time(ms)),
            );
        self.send(
            Line::server(self.server_name())
                .command("MARKREAD")
                .param(display)
                .param(&value),
        );
    }

    fn cmd_markread(&mut self, params: &[&str]) {
        let Some(&target) = params.first() else {
            self.fail("MARKREAD", "NEED_MORE_PARAMS", &["*"], "Missing parameters");
            return;
        };
        let folded = self.server.fold(target);
        let owner = self.server.read_marker_owner(&self.entry);
        let stored = match params.get(1) {
            None => self.server.read_marker_get(&owner, &folded),
            Some(&sel) => {
                let Some(ts) = sel
                    .strip_prefix("timestamp=")
                    .and_then(state::parse_server_time)
                else {
                    self.fail(
                        "MARKREAD",
                        "INVALID_PARAMS",
                        &[target, sel],
                        "Invalid timestamp",
                    );
                    return;
                };
                Some(self.server.read_marker_advance(&owner, &folded, ts))
            }
        };
        let value = match stored {
            Some(ms) => format!("timestamp={}", state::format_server_time(ms)),
            None => "*".to_owned(),
        };
        let line = Line::server(self.server_name())
            .command("MARKREAD")
            .param(target)
            .param(&value);
        // A set is echoed to the caller AND to the user's other connections
        // (same account) so all their clients stay in sync; a get only
        // answers the requester.
        if params.get(1).is_some() {
            let bytes = line.clone().build();
            // This user's other devices (multiclient)…
            for conn in self.entry.connections() {
                if conn.id != self.conn.id && conn.own_caps().has(Cap::ReadMarker) {
                    conn.send_direct(bytes.clone());
                }
            }
            // …and other users logged in to the same account.
            for client in self.server.clients_snapshot() {
                if client.id == self.entry.id || !client.caps().has(Cap::ReadMarker) {
                    continue;
                }
                if self.server.read_marker_owner(&client) == owner {
                    client.send(bytes.clone());
                }
            }
        }
        self.send(line);
    }

    fn identity(&self) -> (String, String, String) {
        let d = self.entry.data.lock();
        (d.nick.clone(), d.user.clone(), d.host.clone())
    }

    /// Build a self-sourced [`Event`] carrying `server-time` and this client's
    /// account (for `account-tag`).
    fn event(&self, body: String) -> Event {
        Event::new(body)
            .with_time(self.now_time())
            .with_account(self.account())
            .with_oper(self.entry.data.lock().oper)
    }

    /// Tell co-members with `account-notify` that this client's login state
    /// changed: `:nick!user@host ACCOUNT <account|*>`.
    fn announce_account(&mut self, account: Option<&str>) {
        // A passkey challenge belongs to the login that asked for it.
        self.passkey_reg = None;
        self.account_created_ms =
            account.and_then(|a| self.server.accounts.info(a).map(|i| i.created_ms));
        self.entry.data.lock().account_created_ms = self.account_created_ms;
        match account {
            Some(account) => self.load_profile(account),
            None => self.unload_profile(),
        }
        let (nick, user, host) = self.identity();
        let body = Line::user(&nick, &user, &host)
            .command("ACCOUNT")
            .param(account.unwrap_or("*"))
            .body();
        let event = self.event(body);
        self.propagate_monitored(&event, Cap::AccountNotify, false);
        // Sync the login state to linked peers (remote account-tag/WHOIS).
        self.server.propagate_account(self.entry.id, account);
        if let Some(plugins) = self.server.plugins() {
            let outcome = plugins.on_account(&nick, account);
            self.server.apply_plugin_actions(outcome.actions);
        }
    }

    /// Deliver `event` to every distinct co-member across the client's channels
    /// (deduped, excluding self), optionally requiring a capability, and
    /// optionally echoing to the client itself. Returns the ids of everyone the
    /// event reached (including self), so follow-up fan-outs can dedupe.
    /// Deliver a membership event (JOIN/PART/KICK) on `channel` to the *other*
    /// members, honouring RFC 2811: on a quiet (`+q`) channel they are not
    /// told at all, and on an anonymous (`+a`) channel they are told about
    /// `anonymous` instead — `anon` builds that variant lazily.
    fn deliver_membership(
        &self,
        channel: &Arc<ChannelEntry>,
        event: &Event,
        anon: impl FnOnce() -> Event,
    ) {
        let (quiet, anonymous) = {
            let d = channel.data.lock();
            (d.modes.quiet, d.modes.anonymous)
        };
        if quiet {
            return;
        }
        if anonymous {
            deliver::to_channel(channel, &anon(), Some(self.entry.id));
        } else {
            deliver::to_channel(channel, event, Some(self.entry.id));
        }
    }

    fn propagate(&self, event: &Event, required: Option<Cap>, include_self: bool) -> HashSet<u64> {
        let channels = self.entry.data.lock().channels.clone();
        let mut seen: HashSet<u64> = HashSet::new();
        seen.insert(self.entry.id);
        for folded in &channels {
            if let Some(channel) = self.server.find_channel(folded) {
                let data = channel.data.lock();
                // RFC 2811: a quiet (`+q`) channel tells members nothing about
                // each other, and an anonymous (`+a`) one must not leak who
                // its members are — so identity changes do not flow through
                // either (a co-member in another channel still sees them).
                if data.modes.quiet || data.modes.anonymous {
                    continue;
                }
                for member in data.members.values() {
                    if member.entry.id == self.entry.id {
                        continue;
                    }
                    if required.is_some_and(|cap| !member.entry.caps().has(cap)) {
                        continue;
                    }
                    if seen.insert(member.entry.id) {
                        deliver::to_client(&member.entry, event);
                    }
                }
            }
        }
        if include_self {
            self.deliver_self(event);
        }
        seen
    }

    /// Like [`Session::propagate`], but additionally delivers the event to
    /// clients that MONITOR this nick and negotiated `extended-monitor` plus
    /// `required` — watchers see AWAY/ACCOUNT/SETNAME/CHGHOST changes for
    /// monitored nicks without sharing a channel (IRCv3 extended-monitor).
    fn propagate_monitored(&self, event: &Event, required: Cap, include_self: bool) {
        let seen = self.propagate(event, Some(required), include_self);
        self.server.notify_extended_monitors(
            &self.server.fold(&self.entry.nick()),
            event,
            required,
            &seen,
        );
    }
}

/// `text` cut to at most `max` bytes on a character boundary.
pub(crate) fn truncate_to(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut cut = max;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    &text[..cut]
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod stored_lines_tests {
    use super::*;

    fn stored(text: &str) -> StoredMessage {
        StoredMessage {
            msgid: "m1".to_owned(),
            time_ms: 0,
            source: "a!b@c".to_owned(),
            account: None,
            kind: MessageKind::PrivMsg,
            target: "#c".to_owned(),
            text: text.to_owned(),
        }
    }

    #[test]
    fn one_line_is_not_split() {
        assert!(stored_lines(&stored("hello")).is_none());
    }

    #[test]
    fn line_feeds_split_and_blank_lines_stay() {
        let message = stored("a\n\nb");
        assert_eq!(
            stored_lines(&message).unwrap(),
            vec![("a", false), ("", false), ("b", false)]
        );
    }

    #[test]
    fn an_overlong_line_is_cut_on_char_boundaries_with_concat() {
        let text = "ä".repeat(400);
        let message = stored(&text);
        let lines = stored_lines(&message).unwrap();
        assert!(lines.len() > 1);
        assert!(!lines[0].1 && lines[1..].iter().all(|(_, concat)| *concat));
        let joined: String = lines.iter().map(|(t, _)| *t).collect();
        assert_eq!(joined, text);
        let max = 510 - (1 + 5 + 1 + 7 + 1 + 2 + 2);
        assert!(lines.iter().all(|(t, _)| t.len() <= max));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod batch_recipient_tests {
    use super::*;
    use crate::state::{ClientEntry, Server, ServerInfo};

    fn server() -> Arc<Server> {
        Server::new(ServerInfo {
            name: "irc.a".to_owned(),
            sid: "1AA".to_owned(),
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

    fn client(
        server: &Arc<Server>,
        id: u64,
        nick: &str,
    ) -> (Arc<ClientEntry>, crate::state::MailboxRx) {
        let (entry, rx) = ClientEntry::new(id, "127.0.0.1".to_owned(), 64);
        {
            let mut d = entry.data.lock();
            d.nick = nick.to_owned();
            d.user = nick.to_owned();
            d.host = "h".to_owned();
            d.registered = true;
        }
        assert!(server.claim_nick(&server.fold(nick), &entry));
        (entry, rx)
    }

    fn received(rx: &mut crate::state::MailboxRx) -> String {
        let mut out = String::new();
        while let Ok(item) = rx.try_recv() {
            out.push_str(&format!("{item:?}"));
        }
        out
    }

    fn session_for(server: &Arc<Server>, entry: Arc<ClientEntry>) -> Session {
        let mut session = Session::new(
            server.clone(),
            entry,
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            None,
        );
        session.registered = true;
        session
    }

    /// Bob becomes robert, and eve takes "bob".
    fn swap_nicks(server: &Arc<Server>, bob: &Arc<ClientEntry>, eve: &Arc<ClientEntry>) {
        server.release_nick("bob");
        assert!(server.claim_nick("robert", bob));
        bob.data.lock().nick = "robert".to_owned();
        server.release_nick("eve");
        assert!(server.claim_nick("bob", eve));
        eve.data.lock().nick = "bob".to_owned();
    }

    /// A batch opened by `session` for `target`, with `lines`, ready to end.
    fn open_batch(session: &mut Session, target: &str, lines: &[&str]) {
        session.multiline = Some(crate::session::MultilineBatch {
            reference: "m".to_owned(),
            target: target.to_owned(),
            is_notice: false,
            lines: lines.iter().map(|l| ((*l).to_owned(), false)).collect(),
            bytes: lines.iter().map(|l| l.len()).sum(),
            failed: false,
            label: None,
            client_tags: None,
            opened: std::time::Instant::now(),
            closed_at: None,
            bound: session.bind_batch_target(target),
        });
    }

    fn end_batch(session: &mut Session) {
        let end = ferrix_protocol::Message::parse(b"BATCH -m").expect("parses");
        dispatch(session, &end);
    }

    fn multiline_caps(entry: &Arc<ClientEntry>) {
        let caps = [crate::cap::Cap::Batch, crate::cap::Cap::Multiline];
        entry.set_caps(crate::cap::CapSet::from_bits(
            caps.iter().fold(0, |bits, c| bits | c.bit()),
        ));
    }

    /// A batch opens and closes where its lines go: for the user it was
    /// opened for under the nick it has now, not for whoever took the nick
    /// it named; for the channel it was opened for under its new name, not
    /// for the one that took its old name.
    #[test]
    fn a_batch_s_frames_go_where_its_lines_go() {
        let server = server();
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let (bob, mut bob_rx) = client(&server, 2, "bob");
        let (eve, mut eve_rx) = client(&server, 3, "eve");
        let (carol, mut carol_rx) = client(&server, 4, "carol");
        for entry in [&bob, &eve, &carol] {
            multiline_caps(entry);
        }
        let join = |entry: &Arc<ClientEntry>, name: &str| {
            let (channel, _) = server.get_or_create_channel(&server.fold(name), name);
            channel.data.lock().members.insert(
                entry.id,
                crate::state::Member {
                    entry: entry.clone(),
                    prefix: crate::state::MemberPrefix::default(),
                },
            );
        };
        join(&alice, "#a");
        join(&bob, "#a");
        let mut session = session_for(&server, alice);
        open_batch(&mut session, "bob", &["one"]);
        swap_nicks(&server, &bob, &eve);
        end_batch(&mut session);
        let got = received(&mut bob_rx);
        assert!(got.contains("draft/multiline robert"), "{got}");
        assert!(got.contains("BATCH -"), "{got}");
        let got = received(&mut eve_rx);
        assert!(!got.contains("BATCH"), "{got}");
        open_batch(&mut session, "#a", &["two"]);
        assert!(server.rename_channel("#a", "#b").is_ok());
        join(&carol, "#a");
        end_batch(&mut session);
        let got = received(&mut bob_rx);
        assert!(got.contains("draft/multiline #b"), "{got}");
        assert!(got.contains("BATCH -"), "{got}");
        let got = received(&mut carol_rx);
        assert!(!got.contains("BATCH"), "{got}");
    }

    /// A private batch's relay goes to the remote user it is bound to only
    /// while it is that user: not to another under its uid after its
    /// server restarted.
    #[test]
    fn a_private_batch_s_relay_skips_a_remote_uid_reused_before_it_ends() {
        let server = server();
        assert!(server.route_authorize("3CC", "3CC"));
        assert!(
            server
                .accept_remote_user(remote_user("3CCcarol", "carol"))
                .is_none()
        );
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let mut session = session_for(&server, alice);
        let carol = server.find_remote_user("carol").unwrap();
        let (uid, epoch) = server.remote_identity(&carol);
        session.multiline_send = Some(crate::session::MultilineSend {
            reference: "r".to_owned(),
            msgid: "m".to_owned(),
            time_ms: 0,
            msgid_pending: false,
            client_tags: None,
            pushed: std::collections::HashSet::new(),
            concat: false,
            relay: Some(crate::session::BatchRelay {
                source: "alice!alice@h".to_owned(),
                target: "carol".to_owned(),
                dm_uid: Some(uid.clone()),
                dm_sid: None,
                text: "hi".to_owned(),
                started: true,
            }),
            channel_push: None,
            recipient: Some(crate::session::DmRecipient::Remote(uid, epoch)),
            channel: None,
        });
        server.remote_quit("3CCcarol", "restart");
        assert!(
            server
                .accept_remote_user(remote_user("3CCcarol", "carol"))
                .is_none()
        );
        session.resolve_dm_relay();
        assert!(session.multiline_send.as_ref().unwrap().relay.is_none());
    }

    /// irc.c, with a queue of `room` lines, `filled` of them taken.
    fn link_c(
        server: &Arc<Server>,
        room: usize,
        filled: usize,
    ) -> tokio::sync::mpsc::Receiver<bytes::Bytes> {
        let (tx, rx) = tokio::sync::mpsc::channel(room);
        for _ in 0..filled {
            tx.try_send(bytes::Bytes::from_static(b"filler")).unwrap();
        }
        server.register_link(crate::state::LinkHandle::new(
            "3CC".to_owned(),
            "irc.c".to_owned(),
            "d".to_owned(),
            tx,
        ));
        assert!(server.route_authorize("3CC", "3CC"));
        rx
    }

    /// The room an ending batch waits for is on the links towards where it
    /// goes: its channel under its new name, its user under its new nick,
    /// not whatever has the name it was opened for.
    #[test]
    fn an_ending_batch_waits_for_room_towards_where_it_goes() {
        let server = server();
        let _rx = link_c(&server, 64, 0);
        let (alice, _alice_rx) = client(&server, 1, "alice");
        assert!(
            server
                .accept_remote_user(remote_user("3CCcarol", "carol"))
                .is_none()
        );
        let (channel, _) = server.get_or_create_channel("#old", "#old");
        channel.data.lock().members.insert(
            alice.id,
            crate::state::Member {
                entry: alice.clone(),
                prefix: crate::state::MemberPrefix::default(),
            },
        );
        server.remote_join("#old", "3CCcarol", crate::state::MemberPrefix::default(), 0);
        let mut session = session_for(&server, alice);
        let end = ferrix_protocol::Message::parse(b"BATCH -m").expect("parses");
        open_batch(&mut session, "#old", &["one"]);
        assert!(server.rename_channel("#old", "#new").is_ok());
        let room = session.multiline_end_room(&end);
        assert_eq!(room.map(|(links, _)| links), Some(vec!["3CC".to_owned()]));
        // A user's: carol becomes caro, and a local eve takes "carol".
        open_batch(&mut session, "carol", &["two"]);
        let _ = server.remote_nick_change("3CCcarol", "caro");
        let (_eve, _eve_rx) = client(&server, 3, "carol");
        let room = session.multiline_end_room(&end);
        assert_eq!(room.map(|(links, _)| links), Some(vec!["3CC".to_owned()]));
    }

    /// A KILL while an ending batch waits for room ends the wait: the batch
    /// is not sent, and the kill's reason stays for the teardown.
    #[tokio::test]
    async fn a_kill_ends_an_ending_batch_s_wait_for_room() {
        let server = server();
        let _rx = link_c(&server, 1, 1);
        assert!(
            server
                .accept_remote_user(remote_user("3CCcarol", "carol"))
                .is_none()
        );
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let mut session = session_for(&server, alice.clone());
        open_batch(&mut session, "carol", &["one"]);
        let end = ferrix_protocol::Message::parse(b"BATCH -m").expect("parses");
        let (links, lines) = session.multiline_end_room(&end).expect("room wanted");
        alice.request_kill("Killed (oper (bye))");
        let room = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            crate::connection::room_for_multiline_end(&mut session, &alice, links, lines),
        )
        .await
        .expect("the kill ends the wait");
        assert!(room.is_none());
        assert_eq!(
            alice.take_kill_reason().as_deref(),
            Some("Killed (oper (bye))")
        );
    }

    /// The links an ending batch goes out on can change while it waits for
    /// room: the room it gets is for the links it goes out on then.
    #[tokio::test]
    async fn an_ending_batch_gets_room_on_a_link_that_joined_while_it_waited() {
        let server = server();
        let mut rx_c = link_c(&server, 8, 8);
        assert!(
            server
                .accept_remote_user(remote_user("3CCcarol", "carol"))
                .is_none()
        );
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let (channel, _) = server.get_or_create_channel("#a", "#a");
        channel.data.lock().members.insert(
            alice.id,
            crate::state::Member {
                entry: alice.clone(),
                prefix: crate::state::MemberPrefix::default(),
            },
        );
        server.remote_join("#a", "3CCcarol", crate::state::MemberPrefix::default(), 0);
        let mut session = session_for(&server, alice.clone());
        open_batch(&mut session, "#a", &["one"]);
        let end = ferrix_protocol::Message::parse(b"BATCH -m").expect("parses");
        let (links, lines) = session.multiline_end_room(&end).expect("room wanted");
        let (tx_d, _rx_d) = tokio::sync::mpsc::channel(8);
        let joining = {
            let server = server.clone();
            let tx_d = tx_d.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                // While it waits, a member behind irc.d joins.
                server.register_link(crate::state::LinkHandle::new(
                    "4DD".to_owned(),
                    "irc.d".to_owned(),
                    "d".to_owned(),
                    tx_d,
                ));
                assert!(server.route_authorize("4DD", "4DD"));
                assert!(
                    server
                        .accept_remote_user(remote_user("4DDdave", "dave"))
                        .is_none()
                );
                server.remote_join("#a", "4DDdave", crate::state::MemberPrefix::default(), 0);
                for _ in 0..8 {
                    rx_c.recv().await.expect("filler");
                }
            }
        };
        let (room, ()) = tokio::join!(
            crate::connection::room_for_multiline_end(&mut session, &alice, links, lines),
            joining
        );
        assert!(room.is_some());
        assert_eq!(tx_d.capacity(), 8 - lines, "room held on irc.d too");
    }

    /// A link joining during a wait for room that runs out: the room kept
    /// then is still held on it, not only on the links waited for.
    #[tokio::test]
    async fn an_ending_batch_whose_wait_runs_out_holds_room_on_a_link_that_joined() {
        let server = server();
        // irc.c stays full throughout.
        let _rx_c = link_c(&server, 8, 8);
        assert!(
            server
                .accept_remote_user(remote_user("3CCcarol", "carol"))
                .is_none()
        );
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let (channel, _) = server.get_or_create_channel("#a", "#a");
        channel.data.lock().members.insert(
            alice.id,
            crate::state::Member {
                entry: alice.clone(),
                prefix: crate::state::MemberPrefix::default(),
            },
        );
        server.remote_join("#a", "3CCcarol", crate::state::MemberPrefix::default(), 0);
        let mut session = session_for(&server, alice.clone());
        open_batch(&mut session, "#a", &["one"]);
        let end = ferrix_protocol::Message::parse(b"BATCH -m").expect("parses");
        let (links, lines) = session.multiline_end_room(&end).expect("room wanted");
        let (tx_d, _rx_d) = tokio::sync::mpsc::channel(8);
        let joining = {
            let server = server.clone();
            let tx_d = tx_d.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                server.register_link(crate::state::LinkHandle::new(
                    "4DD".to_owned(),
                    "irc.d".to_owned(),
                    "d".to_owned(),
                    tx_d,
                ));
                assert!(server.route_authorize("4DD", "4DD"));
                assert!(
                    server
                        .accept_remote_user(remote_user("4DDdave", "dave"))
                        .is_none()
                );
                server.remote_join("#a", "4DDdave", crate::state::MemberPrefix::default(), 0);
            }
        };
        let (room, ()) = tokio::join!(
            crate::connection::room_for_multiline_end(&mut session, &alice, links, lines),
            joining
        );
        assert!(room.is_some());
        assert_eq!(tx_d.capacity(), 8 - lines, "room held on irc.d too");
    }

    /// A channel batch's relay goes to the peers of the channel it is bound
    /// to: once that is reaped, to nobody, not to the peers of a channel
    /// that took its name since.
    #[test]
    fn a_channel_batch_s_relay_skips_a_channel_that_took_its_name() {
        let server = server();
        let mut rx_c = link_c(&server, 64, 0);
        assert!(
            server
                .accept_remote_user(remote_user("3CCcarol", "carol"))
                .is_none()
        );
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let (old, _) = server.get_or_create_channel("#a", "#a");
        // It went, and another #a has carol.
        server.reap_channel("#a");
        assert!(server.find_channel("#a").is_none());
        let (_new, _) = server.get_or_create_channel("#a", "#a");
        server.remote_join("#a", "3CCcarol", crate::state::MemberPrefix::default(), 0);
        while rx_c.try_recv().is_ok() {}
        let mut session = session_for(&server, alice);
        let send = crate::session::MultilineSend {
            reference: "r".to_owned(),
            msgid: "m".to_owned(),
            time_ms: 0,
            msgid_pending: false,
            client_tags: None,
            pushed: std::collections::HashSet::new(),
            concat: false,
            relay: Some(crate::session::BatchRelay {
                source: "alice!alice@h".to_owned(),
                target: "#a".to_owned(),
                dm_uid: None,
                dm_sid: None,
                text: "secret".to_owned(),
                started: true,
            }),
            channel_push: None,
            recipient: None,
            channel: Some(old),
        };
        session.multiline_send = Some(send.clone());
        session.relay_batch("#a", &send, false);
        let mut got = String::new();
        while let Ok(line) = rx_c.try_recv() {
            got.push_str(&String::from_utf8_lossy(&line));
        }
        assert!(!got.contains("secret") && !got.contains("SMULTI"), "{got}");
    }

    /// However often the links an ending batch goes out on change while it
    /// waits, the room it gets is for the links it goes out on then: each
    /// wait is looked at again.
    #[tokio::test]
    async fn an_ending_batch_s_room_follows_every_change_of_its_links() {
        let server = server();
        let first = link_c(&server, 8, 8);
        assert!(
            server
                .accept_remote_user(remote_user("3CCcarol", "carol"))
                .is_none()
        );
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let (channel, _) = server.get_or_create_channel("#a", "#a");
        channel.data.lock().members.insert(
            alice.id,
            crate::state::Member {
                entry: alice.clone(),
                prefix: crate::state::MemberPrefix::default(),
            },
        );
        server.remote_join("#a", "3CCcarol", crate::state::MemberPrefix::default(), 0);
        let mut session = session_for(&server, alice.clone());
        open_batch(&mut session, "#a", &["one"]);
        let end = ferrix_protocol::Message::parse(b"BATCH -m").expect("parses");
        let (links, lines) = session.multiline_end_room(&end).expect("room wanted");
        let (last_tx, joining) = {
            let server = server.clone();
            let mut sids = vec!["4DD", "5EE", "6FF", "7GG"];
            // Each joins (full) while the batch waits, then the one before drains.
            let mut txs = Vec::new();
            let mut rxs = Vec::new();
            for _ in &sids {
                let (tx, rx) = tokio::sync::mpsc::channel(8);
                for _ in 0..8 {
                    tx.try_send(bytes::Bytes::from_static(b"filler")).unwrap();
                }
                txs.push(tx);
                rxs.push(rx);
            }
            let last_tx = txs.last().unwrap().clone();
            let joining = async move {
                let mut previous = first;
                for (sid, (tx, rx)) in sids.drain(..).zip(txs.into_iter().zip(rxs)) {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    server.register_link(crate::state::LinkHandle::new(
                        sid.to_owned(),
                        format!("irc.{sid}"),
                        "d".to_owned(),
                        tx,
                    ));
                    assert!(server.route_authorize(sid, sid));
                    let uid = format!("{sid}u");
                    assert!(server.accept_remote_user(remote_user(&uid, &uid)).is_none());
                    server.remote_join("#a", &uid, crate::state::MemberPrefix::default(), 0);
                    for _ in 0..8 {
                        previous.recv().await.expect("filler");
                    }
                    previous = rx;
                }
                for _ in 0..8 {
                    previous.recv().await.expect("filler");
                }
                previous
            };
            (last_tx, joining)
        };
        let (room, _last_rx) = tokio::join!(
            crate::connection::room_for_multiline_end(&mut session, &alice, links, lines),
            joining
        );
        assert!(room.is_some());
        assert_eq!(
            last_tx.capacity(),
            8 - lines,
            "room held on the last link too"
        );
    }

    /// A user on a linked server, `uid`, called `nick`.
    fn remote_user(uid: &str, nick: &str) -> crate::state::RemoteUser {
        crate::state::RemoteUser {
            server_sid: uid[..3].to_owned(),
            uid: uid.to_owned(),
            nick: nick.to_owned(),
            user: "u".to_owned(),
            host: "h".to_owned(),
            account: None,
            realname: "r".to_owned(),
            away: None,
            oper: false,
            invisible: false,
            bot: false,
            epoch: String::new(),
        }
    }

    /// A private batch for a user on another server goes to that user, not
    /// to another one under the same uid after that server restarted.
    #[test]
    fn a_private_batch_skips_a_remote_uid_reused_meanwhile() {
        let server = server();
        let (tx, mut link_rx) = tokio::sync::mpsc::channel(256);
        server.register_link(crate::state::LinkHandle::new(
            "3CC".to_owned(),
            "irc.c".to_owned(),
            "d".to_owned(),
            tx,
        ));
        assert!(server.route_authorize("3CC", "3CC"));
        assert!(
            server
                .accept_remote_user(remote_user("3CCcarol", "carol"))
                .is_none()
        );
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let mut session = session_for(&server, alice);
        open_batch(&mut session, "carol", &["one", "two"]);
        // irc.c restarts: its uid comes back, for another user.
        server.remote_quit("3CCcarol", "restart");
        assert!(
            server
                .accept_remote_user(remote_user("3CCcarol", "carol"))
                .is_none()
        );
        while link_rx.try_recv().is_ok() {}
        end_batch(&mut session);
        let mut got = String::new();
        while let Ok(line) = link_rx.try_recv() {
            got.push_str(&String::from_utf8_lossy(&line));
        }
        assert!(!got.contains("one"), "{got}");
        // A nick change keeps it the same user.
        open_batch(&mut session, "carol", &["three"]);
        let _ = server.remote_nick_change("3CCcarol", "caro");
        end_batch(&mut session);
        let mut got = String::new();
        while let Ok(line) = link_rx.try_recv() {
            got.push_str(&String::from_utf8_lossy(&line));
        }
        assert!(got.contains("three"), "{got}");
    }

    /// A private batch goes to the user it was opened for, under the nick
    /// that user has when it ends: not to whoever took the nick it named.
    #[test]
    fn a_private_batch_goes_to_the_user_it_was_opened_for() {
        let server = server();
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let (bob, mut bob_rx) = client(&server, 2, "bob");
        let (eve, mut eve_rx) = client(&server, 3, "eve");
        let mut session = session_for(&server, alice);
        open_batch(&mut session, "bob", &["one", "two"]);
        swap_nicks(&server, &bob, &eve);
        end_batch(&mut session);
        let got = received(&mut bob_rx);
        assert!(got.contains("one") && got.contains("two"), "{got}");
        assert!(
            !received(&mut eve_rx).contains("one"),
            "eve got bob's batch"
        );
        // One whose recipient left gets nobody, and a "No such nick".
        open_batch(&mut session, "robert", &["three"]);
        server.disconnect(&bob, "gone");
        // Someone else takes the nick before the batch ends.
        let (_other, mut other_rx) = client(&server, 4, "robert");
        end_batch(&mut session);
        assert!(!received(&mut other_rx).contains("three"));
    }

    /// A channel batch goes to the channel it was opened for, under the
    /// name it has when it ends: not to a channel that took its old name.
    #[test]
    fn a_channel_batch_goes_to_the_channel_it_was_opened_for() {
        let server = server();
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let (bob, mut bob_rx) = client(&server, 2, "bob");
        let (carol, mut carol_rx) = client(&server, 3, "carol");
        let join = |entry: &Arc<ClientEntry>, name: &str| {
            let (channel, _) = server.get_or_create_channel(&server.fold(name), name);
            channel.data.lock().members.insert(
                entry.id,
                crate::state::Member {
                    entry: entry.clone(),
                    prefix: crate::state::MemberPrefix {
                        op: false,
                        voice: false,
                    },
                },
            );
        };
        join(&alice, "#a");
        join(&bob, "#a");
        let mut session = session_for(&server, alice);
        open_batch(&mut session, "#a", &["one", "two"]);
        assert!(server.rename_channel("#a", "#b").is_ok());
        join(&carol, "#a");
        end_batch(&mut session);
        let got = received(&mut bob_rx);
        assert!(
            got.contains("PRIVMSG #b :one") && got.contains("two"),
            "{got}"
        );
        assert!(
            !received(&mut carol_rx).contains("one"),
            "the new #a got it"
        );
    }

    /// Each line of a channel batch goes to the channel the batch is bound
    /// to: renamed while the lines go out, and its old name taken by a new
    /// channel, the rest still reaches it, not the new one.
    #[test]
    fn a_channel_batch_is_not_split_by_a_rename_during_its_delivery() {
        let server = server();
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let (bob, mut bob_rx) = client(&server, 2, "bob");
        let (carol, mut carol_rx) = client(&server, 3, "carol");
        let join = |entry: &Arc<ClientEntry>, name: &str| {
            let (channel, _) = server.get_or_create_channel(&server.fold(name), name);
            channel.data.lock().members.insert(
                entry.id,
                crate::state::Member {
                    entry: entry.clone(),
                    prefix: crate::state::MemberPrefix {
                        op: false,
                        voice: false,
                    },
                },
            );
            channel
        };
        join(&alice, "#a");
        let channel = join(&bob, "#a");
        let mut session = session_for(&server, alice);
        session.multiline_send = Some(crate::session::MultilineSend {
            reference: "r".to_owned(),
            msgid: "B".to_owned(),
            time_ms: 1,
            msgid_pending: true,
            client_tags: None,
            pushed: std::collections::HashSet::new(),
            concat: false,
            relay: None,
            channel_push: None,
            recipient: None,
            channel: Some(channel),
        });
        session.cmd_message_inner(&["#a", "first"], false, None, Some("r"));
        assert!(received(&mut bob_rx).contains("first"));
        // The line was cut for "#a"; meanwhile the channel is renamed and
        // a new one takes its old name.
        assert!(server.rename_channel("#a", "#b").is_ok());
        join(&carol, "#a");
        drain(&mut bob_rx);
        session.cmd_message_inner(&["#a", "second"], false, None, Some("r"));
        assert!(
            !received(&mut carol_rx).contains("second"),
            "the new #a got it"
        );
        assert!(received(&mut bob_rx).contains("second"));
    }

    fn drain(rx: &mut crate::state::MailboxRx) {
        while rx.try_recv().is_ok() {}
    }

    /// Each line of a private batch looks its recipient up by its identity,
    /// not by the nick: a nick changing hands while the lines go out does
    /// not send the rest to another user.
    #[test]
    fn a_private_batch_is_not_split_by_a_nick_taken_over_during_its_delivery() {
        let server = server();
        let (alice, _alice_rx) = client(&server, 1, "alice");
        let (bob, mut bob_rx) = client(&server, 2, "bob");
        let (eve, mut eve_rx) = client(&server, 3, "eve");
        let mut session = session_for(&server, alice);
        session.multiline_send = Some(crate::session::MultilineSend {
            reference: "r".to_owned(),
            msgid: "B".to_owned(),
            time_ms: 1,
            msgid_pending: true,
            client_tags: None,
            pushed: std::collections::HashSet::new(),
            concat: false,
            relay: None,
            channel_push: None,
            recipient: Some(session.dm_recipient("bob")),
            channel: None,
        });
        session.cmd_message_inner(&["bob", "first"], false, None, Some("r"));
        assert!(received(&mut bob_rx).contains("first"));
        // The line was cut for "bob"; meanwhile the nick changes hands.
        swap_nicks(&server, &bob, &eve);
        session.cmd_message_inner(&["bob", "second"], false, None, Some("r"));
        assert!(
            !received(&mut eve_rx).contains("second"),
            "eve got bob's batch"
        );
        assert!(received(&mut bob_rx).contains("second"));
    }
}
