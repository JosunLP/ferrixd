//! Per-connection tasks.
//!
//! Each connection is driven by two tasks:
//!  * a **reader** (this function) that frames and parses inbound lines and
//!    dispatches commands, mutating shared state and queueing outbound messages;
//!  * a **writer** that drains the client's bounded SendQ mailbox to the socket.
//!
//! The reader owns the client lifecycle: when its loop ends it runs disconnect
//! cleanup exactly once, then signals the writer to flush and close.
//!
//! DoS controls: a per-IP connection cap, a token-bucket rate
//! limit on inbound commands ("Excess Flood"), and a bounded SendQ that closes a
//! client whose outbound queue overflows.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ferrix_protocol::{Limits, Message};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info};

use crate::codec::IrcCodec;
use crate::command;
use crate::metrics::Metrics;
use crate::session::Session;
use crate::state::{ClientEntry, LinkRoom, MailboxRx, Outbound, Server};

/// Room for the end of `session`'s multiline batch (its `lines`) on the
/// links it goes out on, `links` when it ended (see
/// [`Session::multiline_links`]). Those can change while it waits (its
/// channel renamed, a member joining from another peer): then the room is
/// for the links it goes out on now, waited for again, each time looked at
/// again once found, until they stay the same or [`LINK_ROOM_WAIT`] has
/// passed (then what room the links it goes out on have free is held, at
/// once). `None` when the connection is killed meanwhile: the batch is not
/// sent then, and the kill's reason stays for the teardown.
/// (`&mut`: a `Session` is not `Sync`, and the wait is held across awaits.)
pub(crate) async fn room_for_multiline_end(
    session: &mut Session,
    entry: &ClientEntry,
    links: Vec<String>,
    lines: usize,
) -> Option<LinkRoom> {
    let server = session.server.clone();
    let wait = async move {
        let deadline = Instant::now() + crate::state::LINK_ROOM_WAIT;
        let mut links = links;
        let mut last = false;
        loop {
            let room = server.room_on_links_until(&links, lines, deadline).await;
            let now = session.multiline_links();
            if now == links || last {
                return room;
            }
            // Past the wait, the room is still for the links it goes out on
            // now: what they have free is held once more, without a wait.
            last = Instant::now() >= deadline;
            drop(room);
            links = now;
        }
    };
    tokio::select! {
        biased;
        () = entry.kill.notified() => None,
        room = wait => Some(room),
    }
}
use crate::wire::Line;

/// How long a streamed reply (see `Session::finish_snapshot`) may take to
/// drain into a client's SendQ before the connection is closed.
const STREAM_TIMEOUT: Duration = Duration::from_secs(60);

/// Shared context handed to every connection.
#[derive(Debug, Clone)]
pub struct ConnContext {
    /// The shared server state.
    pub server: Arc<Server>,
    /// Parser length budgets.
    pub limits: Limits,
    /// Fatal frame length for the codec.
    pub max_line: usize,
    /// How long a connection may remain unregistered before being closed.
    pub registration_timeout: Duration,
    /// Maximum simultaneous connections from one source IP.
    pub max_clients_per_ip: u32,
    /// Bounded SendQ depth (queued lines) before a slow client is dropped.
    pub sendq_lines: usize,
    /// Inbound command burst allowance (token-bucket size).
    pub recv_burst: u32,
    /// Sustained inbound command rate per second (token-bucket refill).
    pub recv_rate: u32,
    /// Idle interval after which the server pings a quiet client (and, if the
    /// previous ping went unanswered, disconnects it).
    pub ping_interval: Duration,
}

/// What one line of an open multiline batch costs in the inbound token
/// bucket: a full `max-lines` batch (100) costs as much as 10 commands.
/// Advertised as `ISUPPORT ferrix.chat/MULTILINE-COST`, so clients pace
/// batch lines by it only on a server that charges this.
pub(crate) const MULTILINE_LINE_COST: f64 = 0.1;

/// A simple token bucket for inbound-command rate limiting.
struct TokenBucket {
    tokens: f64,
    burst: f64,
    rate: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(burst: u32, rate: u32, now: Instant) -> Self {
        Self {
            tokens: f64::from(burst),
            burst: f64::from(burst),
            rate: f64::from(rate.max(1)),
            last: now,
        }
    }

    /// Refill for elapsed time and try to consume one token.
    #[cfg(test)]
    fn try_consume(&mut self, now: Instant) -> bool {
        self.try_consume_cost(now, 1.0)
    }

    /// Refill for elapsed time and try to consume `cost` tokens.
    fn try_consume_cost(&mut self, now: Instant, cost: f64) -> bool {
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

/// Drive a single client connection to completion. `cert_fp` is the SHA-256
/// fingerprint of the client's TLS certificate, if it presented one (SASL
/// EXTERNAL); `None` for plaintext or certless connections. `secure` records
/// whether the transport is TLS (for `RPL_WHOISSECURE`), `kx` the TLS key
/// exchange group it negotiated (post-quantum hybrid or classical).
pub async fn serve<S>(
    stream: S,
    peer: SocketAddr,
    ctx: ConnContext,
    cert_fp: Option<String>,
    secure: bool,
    kx: Option<String>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let started = Instant::now();
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IrcCodec::new(ctx.max_line));
    let mut writer = FramedWrite::new(write_half, IrcCodec::new(ctx.max_line));

    // Draining for a rolling restart: no new arrivals.
    if ctx.server.is_draining() {
        let bytes = Line::bare()
            .command("ERROR")
            .trailing("Closing Link: this server is restarting, please try another")
            .build();
        let _ = writer.send(bytes).await;
        let _ = writer.close().await;
        return;
    }

    // D-Line: refuse a banned IP before doing any further work.
    if let Some(reason) = ctx.server.matches_dline(&peer.ip().to_string()) {
        info!(event = "connection.rejected", %peer, cause = "dline", "connection rejected: D-Lined");
        let bytes = Line::bare()
            .command("ERROR")
            .trailing(&format!("Closing Link: D-Lined: {reason}"))
            .build();
        let _ = writer.send(bytes).await;
        let _ = writer.close().await;
        return;
    }

    // Connection throttle: reject if this IP already has too many connections.
    if !ctx
        .server
        .try_add_connection(peer.ip(), ctx.max_clients_per_ip)
    {
        debug!(event = "connection.rejected", %peer, cause = "per_ip_limit", "connection rejected: per-IP limit reached");
        let bytes = Line::bare()
            .command("ERROR")
            .trailing("Too many connections from your IP")
            .build();
        let _ = writer.send(bytes).await;
        let _ = writer.close().await;
        return;
    }

    // DNS blocklists: refuse (or mark) listed addresses before any session
    // state exists. Bounded by per-list timeouts; fails open.
    let dnsbl_mark = match ctx
        .server
        .dnsbl
        .check(
            peer.ip(),
            ctx.server.is_webirc_gateway_ip(&peer.ip().to_string()),
            &ctx.server.metrics,
        )
        .await
    {
        crate::dnsbl::Verdict::Clean => None,
        crate::dnsbl::Verdict::Mark { zone } => Some(zone),
        crate::dnsbl::Verdict::Reject { zone, reason } => {
            info!(event = "connection.rejected", %peer, cause = "dnsbl", %zone, %reason, "connection rejected: DNSBL listing");
            ctx.server.remove_connection(peer.ip());
            let bytes = Line::bare()
                .command("ERROR")
                .trailing(&format!("Closing Link: {reason}"))
                .build();
            let _ = writer.send(bytes).await;
            let _ = writer.close().await;
            return;
        }
    };

    Metrics::incr(&ctx.server.metrics.connections_total);

    // Create the client's registry entry and bounded outbound mailbox.
    let id = ctx.server.alloc_id();
    let (entry, rx) = ClientEntry::new(id, peer.ip().to_string(), ctx.sendq_lines);
    {
        let mut d = entry.data.lock();
        d.secure = secure;
        d.tls_kx = kx;
        d.dnsbl_mark = dnsbl_mark;
    }
    let mut writer_task = tokio::spawn(writer_loop(writer, rx));

    let mut session = Session::new(ctx.server.clone(), entry.clone(), peer, cert_fp);

    let reg_deadline = tokio::time::sleep(ctx.registration_timeout);
    tokio::pin!(reg_deadline);
    let mut bucket = TokenBucket::new(ctx.recv_burst, ctx.recv_rate, started);

    // Idle detection: PING a quiet client, disconnect if it fails to reply.
    let mut ping = tokio::time::interval(ctx.ping_interval);
    ping.tick().await; // consume the immediate first tick
    let mut awaiting_pong = false;

    let reason = loop {
        // The user this connection acts as — itself, or (multiclient) the
        // user it attached to. Server-forced changes are addressed to it.
        let user = session.entry.clone();
        let batch_deadline = session.multiline_deadline();
        tokio::select! {
            // An open multiline batch times out on its own clock, whatever
            // else the client sends meanwhile.
            () = async move {
                match batch_deadline {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {
                session.expire_multiline();
            }

            // Slot guard: a connection that never registers is closed.
            () = &mut reg_deadline, if !session.registered => {
                break "Registration timeout".to_owned();
            }

            // Forced teardown: SendQ overflow, KILL, or K-Line.
            () = entry.kill.notified() => {
                break entry.take_kill_reason().unwrap_or_else(|| "Killed".to_owned());
            }

            // A server-forced nick change (nick reservation), applied here so
            // it runs through this session's ordinary NICK path.
            () = user.nudge.notified() => {
                if user.take_forced_logout() {
                    session.apply_forced_logout();
                }
                if let Some(forced) = user.take_forced_nick() {
                    session.apply_forced_nick(forced);
                }
                if let Some(reason) = session.quit.take() {
                    break reason;
                }
            }

            // Idle ping / ping-timeout.
            _ = ping.tick() => {
                if awaiting_pong {
                    break "Ping timeout".to_owned();
                }
                if session.registered {
                    entry.send_direct(Line::bare().command("PING").trailing(&ctx.server.info.name).build());
                    awaiting_pong = true;
                }
            }

            frame = reader.next() => {
                let Some(frame) = frame else {
                    break "Connection closed".to_owned();
                };
                let line = match frame {
                    Ok(line) => line,
                    Err(err) => break format!("Input error: {err}"),
                };
                awaiting_pong = false; // any inbound traffic clears the ping wait
                let parsed = Message::parse_with(&line, &ctx.limits);
                // Inbound rate limit: sustained flooding drops the connection.
                // A line of an open multiline batch costs a fraction of a
                // command: the batch is one message, bounded by its own
                // advertised `max-lines`/`max-bytes`, and a client that
                // honours those must not be cut off as a flooder.
                let cost = match &parsed {
                    Ok(message) if session.is_multiline_line(message) => MULTILINE_LINE_COST,
                    _ => 1.0,
                };
                if !bucket.try_consume_cost(Instant::now(), cost) {
                    break "Excess Flood".to_owned();
                }
                match parsed {
                    Ok(message) => {
                        Metrics::incr(&ctx.server.metrics.commands_total);
                        session.entry.data.lock().last_active = crate::state::now_unix();
                        command::settle(&ctx.server, &message).await;
                        // A multiline batch ends: room for it on its links,
                        // kept until it is relayed (see `LinkRoom`).
                        let room = match session.multiline_end_room(&message) {
                            Some((links, lines)) => {
                                match room_for_multiline_end(&mut session, &entry, links, lines).await {
                                    Some(room) => Some(room),
                                    // Killed meanwhile: the batch goes nowhere.
                                    None => {
                                        break entry
                                            .take_kill_reason()
                                            .unwrap_or_else(|| "Killed".to_owned());
                                    }
                                }
                            }
                            None => None,
                        };
                        // A logout forced while the command waited (its
                        // account was dropped, say) applies before it runs.
                        if session.entry.take_forced_logout() {
                            session.apply_forced_logout();
                        }
                        session.begin_label(&message);
                        let label = command::metric_label(&message);
                        let started = Instant::now();
                        command::dispatch(&mut session, &message);
                        drop(room);
                        let micros = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
                        ctx.server.metrics.commands.observe(label, micros);
                        session.end_label();
                        // A reply larger than the SendQ goes out as the
                        // client reads it; one that cannot drain in time
                        // ends the connection like any SendQ overflow.
                        if let Some(lines) = session.take_stream() {
                            let conn = session.conn.clone();
                            let drain = tokio::time::timeout(STREAM_TIMEOUT, async move {
                                for line in lines {
                                    if !conn.send_direct_wait(line).await {
                                        return false;
                                    }
                                }
                                true
                            });
                            // A KILL (or K-Line) while the client is slow to
                            // read ends it now, with its own reason.
                            // An open multiline batch keeps its own clock
                            // meanwhile: its TIMEOUT is not held back by
                            // the drain.
                            tokio::pin!(drain);
                            let sent = loop {
                                let batch_deadline = session.multiline_deadline();
                                tokio::select! {
                                    sent = &mut drain => break Some(sent),
                                    () = entry.kill.notified() => break None,
                                    () = async move {
                                        match batch_deadline {
                                            Some(at) => tokio::time::sleep_until(at).await,
                                            None => std::future::pending().await,
                                        }
                                    } => session.expire_multiline(),
                                }
                            };
                            match sent {
                                // The client read the whole reply: the
                                // ticks missed while draining are not an
                                // unanswered ping.
                                Some(Ok(true)) => {
                                    ping.reset();
                                    awaiting_pong = false;
                                }
                                Some(_) => break "SendQ exceeded".to_owned(),
                                None => {
                                    break entry
                                        .take_kill_reason()
                                        .unwrap_or_else(|| "Killed".to_owned());
                                }
                            }
                        }
                    }
                    Err(
                        ferrix_protocol::parser::ParseError::TagsTooLong { .. }
                        | ferrix_protocol::parser::ParseError::BodyTooLong { .. },
                    ) => {
                        // Over-long input is refused, never relayed.
                        session.numeric(
                            crate::numeric::ERR_INPUTTOOLONG,
                            &[],
                            Some("Input line was too long"),
                        );
                    }
                    Err(ferrix_protocol::parser::ParseError::InvalidUtf8 { .. }) => {
                        // UTF8ONLY: refuse the line visibly (IRCv3 utf8only).
                        let verb = command_of(&line);
                        // The utf8only spec mandates this FAIL whatever the
                        // client negotiated.
                        session.send(
                            Line::server(&ctx.server.info.name)
                                .command("FAIL")
                                .param(&verb)
                                .param("INVALID_UTF8")
                                .trailing("Message rejected: not UTF-8"),
                        );
                    }
                    Err(ferrix_protocol::parser::ParseError::InvalidCommand) => {
                        // A command token that is not a valid verb (e.g. with
                        // `_` or digits) is still an unknown command: answer
                        // 421, labeled when the client asked for a label.
                        if let Some((verb, stand_in)) = unknown_command_stand_in(&line)
                            && let Ok(message) = Message::parse_with(&stand_in, &ctx.limits)
                        {
                            session.begin_label(&message);
                            session.numeric(
                                crate::numeric::ERR_UNKNOWNCOMMAND,
                                &[&verb],
                                Some("Unknown command"),
                            );
                            session.end_label();
                        }
                    }
                    Err(err) => debug!(%peer, %err, "ignoring malformed line"),
                }
                if let Some(reason) = session.quit.take() {
                    break reason;
                }
            }
        }
    };

    // Attribute the disconnect for metrics.
    match reason.as_str() {
        "SendQ exceeded" => Metrics::incr(&ctx.server.metrics.sendq_drops_total),
        "Excess Flood" => Metrics::incr(&ctx.server.metrics.flood_disconnects_total),
        "Registration timeout" => Metrics::incr(&ctx.server.metrics.registration_timeouts_total),
        _ => {}
    }

    let user = session.entry.clone();
    let attached = !Arc::ptr_eq(&user, &entry);
    if attached {
        // Another device of a multiclient user left: the user stays unless
        // this was its last connection.
        let remaining = user.detach(entry.id);
        ctx.server.after_connection_left(&user, remaining, &reason);
    } else if ctx.server.user_outlives_connection(&user) {
        // The user's own connection left, but other devices (or always-on)
        // keep it present.
        let remaining = user.mark_primary_closed();
        ctx.server.after_connection_left(&user, remaining, &reason);
    } else {
        // RFC 2811 nick delay: an involuntary departure holds the nick so
        // nobody can take it over before its owner reconnects.
        if reason == "Ping timeout" {
            let (nick, account, registered) = {
                let d = entry.data.lock();
                (d.nick.clone(), d.account.clone(), d.registered)
            };
            if registered {
                ctx.server
                    .hold_departed_nick(&nick, account.as_deref(), true);
            }
        }
        // Exactly-once cleanup: withdraw from linked peers, leave channels,
        // broadcast QUIT, release the nick.
        ctx.server.teardown_user(&entry, &reason);
    }
    ctx.server.remove_connection(peer.ip());

    // Ask the writer to flush queued messages, emit a final ERROR, and close.
    let farewell = Line::bare()
        .command("ERROR")
        .trailing(&format!("Closing link: {reason}"))
        .build();
    entry.close(farewell);
    drop(session);
    // Give the writer a moment to flush; if the socket is wedged (the reason we
    // may be here), abort it rather than hang forever.
    if tokio::time::timeout(Duration::from_secs(2), &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
    }

    info!(event = "connection.closed", %peer, elapsed = ?started.elapsed(), %reason, "connection finished");
}

/// Drain the mailbox to the socket until it closes or a `Close` is processed.
async fn writer_loop<W>(mut writer: FramedWrite<W, IrcCodec>, mut rx: MailboxRx)
where
    W: AsyncWrite + Unpin,
{
    while let Some(message) = rx.recv().await {
        match message {
            Outbound::Line(bytes) => {
                if writer.send(bytes).await.is_err() {
                    break;
                }
            }
            Outbound::Close(bytes) => {
                let _ = writer.send(bytes).await;
                break;
            }
        }
    }
    // Best-effort graceful shutdown (flush + TLS close_notify).
    let _ = writer.close().await;
}

/// The (upper-cased) command of a raw line that failed to parse, or `*`:
/// skips the tag section and the source, then takes the first word if it is
/// a plausible command name.
fn command_of(line: &[u8]) -> String {
    let mut words = line
        .split(|b| *b == b' ')
        .filter(|w| !w.is_empty())
        .skip_while(|w| w.first() == Some(&b'@'));
    let first = words.next().unwrap_or_default();
    let verb = if first.first() == Some(&b':') {
        words.next().unwrap_or_default()
    } else {
        first
    };
    if !verb.is_empty() && verb.len() <= 32 && verb.iter().all(u8::is_ascii_alphanumeric) {
        String::from_utf8_lossy(verb).to_ascii_uppercase()
    } else {
        "*".to_owned()
    }
}

/// For a line whose command token is not a valid verb: that token, and a
/// copy of the line with the token replaced by a stand-in verb, so the rest
/// (tags such as `label`) parses normally. `None` if the token is not a
/// plausible command (printable ASCII, at most 64 bytes).
fn unknown_command_stand_in(line: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut pos = 0;
    let skip_word = |pos: &mut usize| {
        while line.get(*pos).is_some_and(|b| *b != b' ') {
            *pos += 1;
        }
        while line.get(*pos) == Some(&b' ') {
            *pos += 1;
        }
    };
    if line.first() == Some(&b'@') {
        skip_word(&mut pos);
    }
    if line.get(pos) == Some(&b':') {
        skip_word(&mut pos);
    }
    let start = pos;
    let end = line[start..]
        .iter()
        .position(|b| *b == b' ')
        .map_or(line.len(), |i| start + i);
    let token = &line[start..end];
    if token.is_empty() || token.len() > 64 || !token.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    let mut stand_in = Vec::with_capacity(line.len());
    stand_in.extend_from_slice(&line[..start]);
    stand_in.extend_from_slice(b"UNKNOWN");
    stand_in.extend_from_slice(&line[end..]);
    Some((String::from_utf8_lossy(token).into_owned(), stand_in))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod command_of_tests {
    use super::command_of;

    #[test]
    fn finds_the_command_of_a_raw_line() {
        assert_eq!(command_of(b"PRIVMSG bar hi\xaa"), "PRIVMSG");
        assert_eq!(command_of(b"@a=b :n!u@h privmsg #c :x"), "PRIVMSG");
        assert_eq!(command_of(b"\xff\xfe"), "*");
    }

    #[test]
    fn unknown_command_tokens_get_a_stand_in() {
        let (verb, line) = super::unknown_command_stand_in(b"@label=x NON_EXISTENT a b").unwrap();
        assert_eq!(verb, "NON_EXISTENT");
        assert_eq!(line, b"@label=x UNKNOWN a b");
        assert!(super::unknown_command_stand_in(b"@label=x").is_none());
    }
}

#[cfg(test)]
mod token_bucket_tests {
    use super::{MULTILINE_LINE_COST, TokenBucket};
    use std::time::Duration;
    use tokio::time::Instant;

    #[test]
    fn plain_lines_drain_the_burst() {
        let now = Instant::now();
        let mut bucket = TokenBucket::new(20, 10, now);
        for _ in 0..20 {
            assert!(bucket.try_consume(now));
        }
        assert!(!bucket.try_consume(now));
        assert!(bucket.try_consume(now + Duration::from_millis(100)));
    }

    #[test]
    fn multiline_batch_lines_are_cheap() {
        let now = Instant::now();
        let mut bucket = TokenBucket::new(20, 10, now);
        // A full 100-line multiline batch fits in half the burst.
        for _ in 0..100 {
            assert!(bucket.try_consume_cost(now, MULTILINE_LINE_COST));
        }
        assert!(bucket.try_consume(now));
    }
}
