//! Per-connection session: local registration state plus reply helpers.
//!
//! Owned by the connection's reader task, so its fields need no locking. Shared
//! identity (nick/user/host) lives in the client's [`ClientEntry`] data; the
//! session reads it there when building prefixes.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use ferrix_protocol::{Command, Message};

use crate::cap::{self, Cap};
use crate::numeric::*;
use crate::sasl::SaslSession;
use crate::state::{self, ClientEntry, Server};
use crate::wire::Line;

/// A passkey registration in progress on a connection.
#[derive(Debug)]
pub struct PasskeyEnrolment {
    /// The single-use challenge.
    pub challenge: crate::passkey::Challenge,
    /// The registration payload received so far (`DATA`).
    pub data: String,
    /// The folded account that asked for the challenge.
    pub account: String,
    /// That account's creation time (its incarnation).
    pub created_ms: u64,
    /// The WebAuthn user handle sent with the challenge.
    pub user_handle: String,
}

/// State for one client connection through registration and normal operation.
#[derive(Debug)]
pub struct Session {
    /// Shared server state.
    pub server: Arc<Server>,
    /// The user this connection acts as: its registry entry (identity,
    /// channels, nick). For a multiclient connection attached to an existing
    /// user this is that user, not [`Session::conn`].
    pub entry: Arc<ClientEntry>,
    /// This connection: its own mailbox (direct replies) and its own
    /// negotiated capabilities. Same as `entry` unless attached.
    pub conn: Arc<ClientEntry>,
    /// Peer socket address.
    pub peer: SocketAddr,
    /// SHA-256 fingerprint of the client's TLS certificate, if any (EXTERNAL).
    pub cert_fp: Option<String>,
    /// The credential from a pre-registration `PASS`, if any.
    pub pass: Option<String>,
    /// Whether a `USER` command has been accepted.
    pub has_user: bool,
    /// Whether the client is mid `CAP` negotiation (delays registration).
    pub cap_negotiating: bool,
    /// `CAP LS` version the client requested (302 for modern clients).
    pub cap_version: u32,
    /// SASL negotiation state.
    pub sasl: SaslSession,
    /// Whether registration has completed.
    pub registered: bool,
    /// Failed `VERIFY` attempts on this connection (brute-force guard).
    pub verify_failures: u8,
    /// Failed SASL/`OPER` credential checks on this connection; the
    /// connection is closed after a few (see [`crate::authlimit`] for the
    /// per-network count that survives reconnects).
    pub auth_failures: u8,
    /// The place this connection holds in its source's failure window while
    /// a secret is being checked (see [`Session::with_auth_slot`]).
    pub auth_slot: Option<crate::authlimit::Reservation>,
    /// The last nick refused as in use before registration: `REGISTER *`
    /// then means that name (and is refused, since someone holds it).
    pub attempted_nick: Option<String>,
    /// Wrong current passwords given to `ACCOUNT PASSWORD|DROP` on this
    /// connection (brute-force guard for a session logged in another way).
    pub password_failures: u8,
    /// A passkey registration in progress (`ACCOUNT PASSKEY CHALLENGE` →
    /// `DATA` → `ADD`). Cleared on every login and logout, so it never
    /// completes for another account.
    pub passkey_reg: Option<PasskeyEnrolment>,
    /// The creation time of the account this connection logged in to (its
    /// incarnation): a later account registered under the same name is
    /// another account, which this login does not speak for.
    pub account_created_ms: Option<u64>,
    /// Registered as an RFC 2812 service (`SERVICE`), not a user — dispatch
    /// restricts the commands it may use.
    pub is_service: bool,
    /// Whether `RPL_ISUPPORT` has already been sent (draft/extended-isupport
    /// sends it during CAP negotiation; the registration burst then skips it).
    pub isupport_sent: bool,
    /// When this connection's recent `SETNAME` changes happened (rate limit,
    /// see [`crate::command::SETNAME_BURST`]).
    pub setname_times: Vec<std::time::Instant>,
    /// Set by a handler to end the connection with this quit reason.
    pub quit: Option<String>,
    /// Whether any command (or numeric) has been received on this connection —
    /// set structurally in dispatch to enforce the WEBIRC first-command
    /// contract (a successful WEBIRC sets it too, refusing a second one).
    pub first_command_received: bool,
    /// An in-progress inbound `draft/multiline` batch, if any.
    pub multiline: Option<MultilineBatch>,
    /// References of client batches the server refused (or let expire):
    /// their messages are dropped until they close. Bounded by
    /// [`MAX_IGNORED_BATCHES`]: when full, no new batch is opened until a
    /// close frees room (none is forgotten early).
    pub ignored_batches: std::collections::VecDeque<String>,
    /// The multiline batch currently being delivered, if any.
    pub multiline_send: Option<MultilineSend>,
    /// The history record of the multiline batch being delivered: its lines
    /// are collected here and recorded as one message when the batch ends,
    /// so `CHATHISTORY` replays it whole (see `Session::flush_multiline`).
    pub multiline_history: Option<PendingHistory>,
    /// When a labeled command is in progress, its label and a buffer capturing
    /// the direct replies so they can be tagged/batched (labeled-response).
    label: RefCell<Option<String>>,
    label_buffer: RefCell<Option<Vec<Bytes>>>,
    /// The reference of a `labeled-response` batch already opened on the
    /// wire ([`Session::open_label_batch`]): replies go out at once inside
    /// it instead of being buffered, and [`Session::end_label`] closes it.
    label_open: RefCell<Option<String>>,
    /// A reply too large for the SendQ, sent with backpressure once the
    /// command is done ([`Session::finish_snapshot`]).
    stream: RefCell<Option<Vec<Bytes>>>,
    /// The reference of a reply batch this connection's handler has open
    /// (see [`Session::open_reply_batch`]): every reply sent meanwhile is
    /// tagged with it.
    reply_batch: RefCell<Option<String>>,
}

/// An inbound `draft/multiline` batch being assembled.
#[derive(Debug)]
pub struct MultilineBatch {
    /// The batch reference the client chose.
    pub reference: String,
    /// The message target (channel or nick).
    pub target: String,
    /// Whether the messages are NOTICEs (taken from the first line — the spec
    /// requires every line of a batch to use the same command).
    pub is_notice: bool,
    /// Accumulated `(text, concat)` lines; `concat` marks a line the client
    /// tagged `draft/multiline-concat` (join to the previous one on display).
    pub lines: Vec<(String, bool)>,
    /// Total bytes accumulated, against `max-bytes`.
    pub bytes: usize,
    /// Set once a limit was exceeded: the batch is dead and its close is
    /// ignored (the client has already been told with a `FAIL`).
    pub failed: bool,
    /// The `label` the opening `BATCH` carried: the echo of the whole batch
    /// is its labeled response.
    pub label: Option<String>,
    /// Client-only tags on the opening `BATCH`: they belong to the whole
    /// message (on the relayed batch start, and on every fallback line).
    pub client_tags: Option<String>,
    /// When the batch was opened (client-batch `TIMEOUT`).
    pub opened: std::time::Instant,
    /// When its `BATCH -` arrived, if it waited for link room before it
    /// ran (see [`Session::multiline_end_room`]): the `TIMEOUT` is judged
    /// then, not after the server's own wait.
    pub closed_at: Option<std::time::Instant>,
    /// What its target named when it opened: the batch goes to that
    /// channel or user, under the name it has when the batch is delivered,
    /// and never to another that took the name meanwhile (see
    /// [`BoundTarget`]). `None` for a channel that did not exist then.
    pub bound: Option<BoundTarget>,
}

/// The channel or user a multiline batch was opened for.
#[derive(Debug, Clone)]
pub enum BoundTarget {
    /// A channel, by its entry.
    Channel(std::sync::Weak<crate::state::ChannelEntry>),
    /// A user, by its identity.
    User(DmRecipient),
}

/// Which advertised limit a line would exceed, if the batch took it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultilineOverflow {
    Lines,
    Bytes,
}

impl MultilineBatch {
    /// The limit taking a line of `text_len` bytes would exceed (`concat`:
    /// tagged `draft/multiline-concat`, so no line feed joins it), or
    /// `None` when it fits. Each line feed that joins a line to the
    /// previous one counts towards `max-bytes` as well.
    pub fn overflow(&self, text_len: usize, concat: bool) -> Option<MultilineOverflow> {
        let joiner = usize::from(!self.lines.is_empty() && !concat);
        if self.lines.len() >= cap::MULTILINE_MAX_LINES {
            Some(MultilineOverflow::Lines)
        } else if self.bytes + joiner + text_len > cap::MULTILINE_MAX_BYTES {
            Some(MultilineOverflow::Bytes)
        } else {
            None
        }
    }
}

/// Refused client batches remembered at once per connection.
pub const MAX_IGNORED_BATCHES: usize = 8;

/// How long a client-initiated batch may stay open before it is dropped
/// with `FAIL BATCH TIMEOUT` (IRCv3 client-batch).
pub const CLIENT_BATCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether `reference` is a valid batch reference tag: ASCII letters,
/// digits and hyphens only (IRCv3 batch), and not empty.
#[must_use]
pub fn valid_batch_reference(reference: &str) -> bool {
    !reference.is_empty()
        && reference.len() <= 64
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Where a multiline batch's history record goes once the batch is complete.
#[derive(Debug, Clone)]
pub enum HistoryDestination {
    /// A channel's history (recorded only while that channel still lives,
    /// see `ServerState::record_channel_history`).
    Channel(Arc<crate::state::ChannelEntry>),
    /// A private conversation's history key.
    Private,
}

/// A multiline batch's history record, collected line by line.
#[derive(Debug, Clone)]
pub struct PendingHistory {
    /// The folded history key (channel name or private conversation key).
    pub folded: String,
    /// Which history the record goes to.
    pub destination: HistoryDestination,
    /// The record: the batch's msgid and time, its lines joined by `\n`
    /// (a `draft/multiline-concat` line joins without one).
    pub message: crate::history::StoredMessage,
}

/// A multiline batch being delivered (see `Session::flush_multiline`).
#[derive(Debug, Clone)]
pub struct MultilineSend {
    /// The batch's server-chosen reference.
    pub reference: String,
    /// The message id of the whole batch (on its `BATCH` start; fallback
    /// recipients see it on the first line they get).
    pub msgid: String,
    /// The batch's time, shared by all its lines.
    pub time_ms: u64,
    /// The batch msgid is still to be put on a fallback line.
    pub msgid_pending: bool,
    /// The batch's client-only tags, repeated on every fallback line.
    pub client_tags: Option<String>,
    /// Clients already sent a Web Push for this batch's direct message:
    /// one per batch, not one per line.
    pub pushed: std::collections::HashSet<u64>,
    /// Whether the line being delivered continues the previous one
    /// (`draft/multiline-concat`).
    pub concat: bool,
    /// The lines for linked servers, sent when the batch ends (see
    /// [`BatchRelay`]).
    pub relay: Option<BatchRelay>,
    /// A channel batch's mention push, made once when the batch ends, from
    /// the reassembled text (a nick split over concatenated lines still
    /// counts).
    pub channel_push: Option<ChannelPush>,
    /// A private batch's recipient, bound when the batch opened: every line
    /// goes to that user under the nick it has then, or (gone) to nobody,
    /// never to another user who took its nick.
    pub recipient: Option<DmRecipient>,
    /// A channel batch's channel, bound when the batch opened: every line
    /// goes to it under the name it has then.
    pub channel: Option<Arc<crate::state::ChannelEntry>>,
}

/// Who a nick names, for a private multiline batch (see
/// [`MultilineSend::recipient`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DmRecipient {
    /// Nobody has the nick.
    Nobody,
    /// A local client, by its id.
    Local(u64),
    /// A user on a linked server, by its UID and the epoch it has here
    /// (see [`crate::state::Server::remote_identity`]): the uid of a
    /// server that restarted names another user.
    Remote(String, String),
}

/// The lines of a multiline batch for linked servers, collected as they are
/// delivered here and relayed when the batch ends: in the pieces the stored
/// message cuts into ([`crate::history::text_pieces`]), whatever pieces the
/// client cut, so their msgids ([`crate::s2s::batch_line_msgid`]) follow
/// from the history record alone.
#[derive(Debug, Clone)]
pub struct BatchRelay {
    /// The source the lines carry (the anonymous mask on a `+a` channel).
    pub source: String,
    /// The channel (with any STATUSMSG prefix) or the remote user's nick.
    pub target: String,
    /// For a private message, the recipient's UID: the relay goes to that
    /// user under the nick it has then, not to whoever holds `target` by
    /// then (see `Session::resolve_dm_relay`).
    pub dm_uid: Option<String>,
    /// The SID of that user's server, once found for the relay.
    pub dm_sid: Option<String>,
    /// The text so far, lines joined as the history record joins them.
    pub text: String,
    /// Whether a line was added yet.
    pub started: bool,
}

/// The Web Push a multiline channel batch makes once it is complete.
#[derive(Debug, Clone)]
pub struct ChannelPush {
    /// Folded channel name.
    pub channel: String,
    /// The first pushable line, as the payload.
    pub event: crate::deliver::Event,
    /// The sender's real account.
    pub account: Option<String>,
    /// The batch's text so far, lines joined as clients join them.
    pub text: String,
}

impl Session {
    /// Create a session for a freshly-accepted connection.
    #[must_use]
    pub fn new(
        server: Arc<Server>,
        entry: Arc<ClientEntry>,
        peer: SocketAddr,
        cert_fp: Option<String>,
    ) -> Self {
        Self {
            server,
            conn: entry.clone(),
            entry,
            peer,
            cert_fp,
            pass: None,
            has_user: false,
            cap_negotiating: false,
            cap_version: 0,
            sasl: SaslSession::default(),
            registered: false,
            is_service: false,
            verify_failures: 0,
            auth_failures: 0,
            auth_slot: None,
            attempted_nick: None,
            password_failures: 0,
            passkey_reg: None,
            account_created_ms: None,
            isupport_sent: false,
            setname_times: Vec::new(),
            quit: None,
            first_command_received: false,
            multiline: None,
            ignored_batches: std::collections::VecDeque::new(),
            multiline_send: None,
            multiline_history: None,
            label: RefCell::new(None),
            label_buffer: RefCell::new(None),
            label_open: RefCell::new(None),
            stream: RefCell::new(None),
            reply_batch: RefCell::new(None),
        }
    }

    /// Remember a refused client batch so its messages are dropped, never
    /// the reference of the batch that is open (a refused duplicate must not
    /// take over its close).
    pub fn ignore_batch(&mut self, reference: &str) {
        if self
            .multiline
            .as_ref()
            .is_some_and(|m| m.reference == reference)
            || self.ignored_batches.iter().any(|r| r == reference)
        {
            return;
        }
        // Full (an expired batch took the last place before its opener was
        // refused, say): a reference that cannot be remembered must not be
        // forgotten while its close may still come, so the connection ends.
        if self.ignored_batches.len() < MAX_IGNORED_BATCHES {
            self.ignored_batches.push_back(reference.to_owned());
        } else if self.quit.is_none() {
            self.fail(
                "BATCH",
                "MULTILINE_INVALID",
                &[],
                "Too many unfinished batches",
            );
            self.quit = Some("Too many unfinished batches".to_owned());
        }
    }

    /// When the open multiline batch times out (`None` without one, or once
    /// it failed): the connection loop wakes then, so the `TIMEOUT` comes
    /// on time even when the client sends nothing for the batch.
    #[must_use]
    pub fn multiline_deadline(&self) -> Option<tokio::time::Instant> {
        self.multiline
            .as_ref()
            .filter(|m| !m.failed)
            .map(|m| tokio::time::Instant::from_std(m.opened + CLIENT_BATCH_TIMEOUT))
    }

    /// Fail the open multiline batch if it has been open too long: `FAIL
    /// BATCH TIMEOUT` under the opener's label, and its buffered lines are
    /// released. The batch stays as a failed reference, so its late lines
    /// and its close are still absorbed (never delivered on their own).
    pub fn expire_multiline(&mut self) {
        let Some(multiline) = self.multiline.as_mut() else {
            return;
        };
        if multiline.failed || multiline.opened.elapsed() < CLIENT_BATCH_TIMEOUT {
            return;
        }
        multiline.failed = true;
        multiline.lines = Vec::new();
        multiline.bytes = 0;
        let batch_label = multiline.label.take();
        let reference = multiline.reference.clone();
        self.under_label(batch_label, |this| {
            this.fail(
                "BATCH",
                "TIMEOUT",
                &[&reference],
                "Batch was left open for too long",
            );
        });
    }

    /// For the `BATCH -` that ends the open multiline batch: the links it
    /// goes out on and the most link lines it takes there (its lines and
    /// frames). The connection waits for that room before the command runs
    /// (see [`crate::state::Server::room_on_links_for`]), as for a batch
    /// passed on from a peer: a link queue filled past its end by one batch
    /// would be taken for a stalled peer and closed.
    ///
    /// The time the end arrived is kept for the batch's `TIMEOUT`; an end
    /// that comes too late waits for nothing (the batch fails).
    pub fn multiline_end_room(&mut self, msg: &Message<'_>) -> Option<(Vec<String>, usize)> {
        let Command::Named(name) = msg.command else {
            return None;
        };
        if !name.eq_ignore_ascii_case("BATCH") {
            return None;
        }
        let batch = self.multiline.as_mut().filter(|m| {
            !m.failed
                && msg
                    .params
                    .first()
                    .and_then(|p| p.strip_prefix('-'))
                    .is_some_and(|r| r == m.reference)
        })?;
        let now = std::time::Instant::now();
        if now.saturating_duration_since(batch.opened) > CLIENT_BATCH_TIMEOUT {
            return None;
        }
        batch.closed_at = Some(now);
        // At most: each line in pieces of at least `MIN_PIECE` bytes (less
        // the 3 a cut between UTF-8 characters may leave out), and the two
        // frames. A plugin may rewrite a line to its longest text first: the
        // room is for the line it may become, not the one the client sent.
        let grown = self
            .server
            .plugins()
            .map_or(0, |_| crate::plugin::MAX_TEXT_BYTES);
        let lines = 2 + batch
            .lines
            .iter()
            .map(|(text, _)| text.len().max(grown) / (crate::history::MIN_PIECE - 3) + 1)
            .sum::<usize>();
        let links = self.multiline_links();
        (!links.is_empty()).then_some((links, lines))
    }

    /// The links the open multiline batch goes out on now: those towards
    /// the channel or user it is bound to (see [`BoundTarget`]), under the
    /// name it has now; none once that is gone.
    #[must_use]
    pub fn multiline_links(&self) -> Vec<String> {
        let Some(batch) = self.multiline.as_ref() else {
            return Vec::new();
        };
        let target = match &batch.bound {
            None => Some(batch.target.clone()),
            Some(BoundTarget::Channel(opened)) => opened
                .upgrade()
                .filter(|channel| {
                    let folded = self.server.fold(&channel.data.lock().name);
                    self.server
                        .find_channel(&folded)
                        .is_some_and(|listed| std::sync::Arc::ptr_eq(&listed, channel))
                })
                .map(|channel| {
                    let name = channel.data.lock().name.clone();
                    // With the STATUSMSG prefix it was sent with.
                    match batch.target.split_at_checked(1) {
                        Some((sigil @ ("@" | "+"), rest)) if self.server.is_channel(rest) => {
                            format!("{sigil}{name}")
                        }
                        _ => name,
                    }
                }),
            Some(BoundTarget::User(DmRecipient::Remote(uid, epoch))) => self
                .server
                .remote_user_in_epoch(uid, epoch)
                .map(|user| user.nick),
            // A local user, or nobody: no link.
            Some(BoundTarget::User(_)) => None,
        };
        target.map_or_else(Vec::new, |target| {
            let mut links = self.server.links_towards(&target);
            links.sort();
            links
        })
    }

    /// Whether `msg` is a line the open multiline batch will still take: a
    /// PRIVMSG/NOTICE tagged for it that keeps it within both its
    /// `max-lines` and `max-bytes`. (The inbound rate limit charges such
    /// lines only a fraction of a command; a line over either limit, and
    /// every line after it, costs a full one.)
    pub fn is_multiline_line(&self, msg: &Message<'_>) -> bool {
        let Some(batch) = msg.tag("batch").flatten() else {
            return false;
        };
        let Command::Named(name) = msg.command else {
            return false;
        };
        if !name.eq_ignore_ascii_case("PRIVMSG") && !name.eq_ignore_ascii_case("NOTICE") {
            return false;
        }
        let Some(text) = msg.params.get(1) else {
            return false;
        };
        let concat = msg.tag("draft/multiline-concat").is_some();
        self.multiline.as_ref().is_some_and(|m| {
            m.reference == batch.as_ref() && !m.failed && m.overflow(text.len(), concat).is_none()
        })
    }

    /// If `msg` is a PRIVMSG/NOTICE tagged for the open multiline batch, absorb
    /// its text into the batch and return `true` (so dispatch skips it).
    ///
    /// The advertised `max-lines`/`max-bytes` are enforced here: exceeding
    /// either kills the batch with the `FAIL` the spec defines, rather than
    /// silently dropping the overflow.
    pub fn try_multiline_accumulate(&mut self, msg: &Message<'_>) -> bool {
        let Some(batch) = msg.tag("batch").flatten() else {
            return false;
        };
        // A message tagged for a batch that is not the open one (refused,
        // already closed, never opened) belongs to no batch the server
        // accepted: it is ignored, never delivered on its own (IRCv3
        // client-batch). This holds however many refusals the bounded
        // `ignored_batches` list has forgotten.
        let Some(multiline) = self
            .multiline
            .as_mut()
            .filter(|m| m.reference == batch.as_ref())
        else {
            return true;
        };
        if !multiline.failed && multiline.opened.elapsed() >= CLIENT_BATCH_TIMEOUT {
            self.expire_multiline();
            return true;
        }
        let Command::Named(name) = msg.command else {
            return false;
        };
        let is_notice = name.eq_ignore_ascii_case("NOTICE");
        if !is_notice && !name.eq_ignore_ascii_case("PRIVMSG") {
            if multiline.failed {
                return true;
            }
            multiline.failed = true;
            let batch_label = multiline.label.take();
            self.under_label(batch_label, |this| {
                this.fail(
                    "BATCH",
                    "MULTILINE_INVALID",
                    &[],
                    "A multiline batch may only contain PRIVMSG or NOTICE",
                );
            });
            return true;
        }
        if multiline.failed {
            return true; // already told the client; swallow the rest
        }
        let Some(text) = msg.params.get(1) else {
            return true;
        };
        // Every line goes to the batch's own target.
        let line_target = msg.params.first().copied().unwrap_or_default();
        if self.server.fold(line_target) != self.server.fold(&multiline.target) {
            multiline.failed = true;
            let batch_label = multiline.label.take();
            let batch_target = multiline.target.clone();
            self.under_label(batch_label, |this| {
                this.fail(
                    "BATCH",
                    "MULTILINE_INVALID_TARGET",
                    &[&batch_target, line_target],
                    "Mismatched target in a multiline batch",
                );
            });
            return true;
        }
        // The command type is fixed by the batch's first line; mixing
        // PRIVMSG and NOTICE is not allowed.
        if multiline.lines.is_empty() {
            multiline.is_notice = is_notice;
        } else if multiline.is_notice != is_notice {
            multiline.failed = true;
            let batch_label = multiline.label.take();
            self.under_label(batch_label, |this| {
                this.fail(
                    "BATCH",
                    "MULTILINE_INVALID",
                    &[],
                    "A multiline batch may not mix PRIVMSG and NOTICE",
                );
            });
            return true;
        }
        let concat = msg.tag("draft/multiline-concat").is_some();
        if let Some(overflow) = multiline.overflow(text.len(), concat) {
            multiline.failed = true;
            let batch_label = multiline.label.take();
            let (code, limit) = match overflow {
                MultilineOverflow::Lines => ("MULTILINE_MAX_LINES", cap::MULTILINE_MAX_LINES),
                MultilineOverflow::Bytes => ("MULTILINE_MAX_BYTES", cap::MULTILINE_MAX_BYTES),
            };
            let limit = limit.to_string();
            self.under_label(batch_label, |this| {
                this.fail("BATCH", code, &[&limit], "Multiline batch is too large");
            });
            return true;
        }
        multiline.bytes += usize::from(!multiline.lines.is_empty() && !concat) + text.len();
        multiline.lines.push(((*text).to_owned(), concat));
        true
    }

    /// Take the active label away from the current command (its response is
    /// produced later, e.g. by a multiline batch's close).
    pub fn take_label(&self) -> Option<String> {
        // A label whose batch is already on the wire is spent: close it.
        if self.label_open.borrow().is_some() {
            self.end_label();
            return None;
        }
        self.label_buffer.borrow_mut().take();
        self.label.borrow_mut().take()
    }

    /// Send what `f` sends under `label` (a labeled response of its own), or
    /// unlabeled with `None` — either way outside the current command's
    /// label and buffer, which are left as they were. For the answer to a
    /// client batch opened earlier (a timeout or a refusal).
    pub fn under_label(&mut self, label: Option<String>, f: impl FnOnce(&mut Self)) {
        let saved_label = self.label.borrow_mut().take();
        let saved_buffer = self.label_buffer.borrow_mut().take();
        let saved_open = self.label_open.borrow_mut().take();
        if let Some(label) = label {
            self.resume_label(label);
            f(self);
            self.end_label();
        } else {
            f(self);
        }
        *self.label.borrow_mut() = saved_label;
        *self.label_buffer.borrow_mut() = saved_buffer;
        *self.label_open.borrow_mut() = saved_open;
    }

    /// Put the current labeled reply on the wire now, in a
    /// `labeled-response` batch that stays open until [`Session::end_label`]:
    /// what was buffered goes first, later replies follow inside it at once.
    /// For a reply part that must reach the connection before a snapshot is
    /// read (the registration burst's `metadata` batch), so a live update
    /// queued after the read cannot overtake it. No-op without a label.
    pub fn open_label_batch(&self) {
        if self.label_open.borrow().is_some() || self.label.borrow().is_none() {
            return;
        }
        let Some(buffer) = self.label_buffer.borrow_mut().take() else {
            return;
        };
        let label = self.label.borrow().clone().unwrap_or_default();
        let reference = self.server.history.next_msgid();
        let open = Line::server(self.server_name())
            .command("BATCH")
            .param(&format!("+{reference}"))
            .param("labeled-response")
            .build();
        self.conn
            .send_direct(prepend_tag(&open, &format!("label={label}")));
        let batch_tag = format!("batch={reference}");
        for line in buffer {
            if in_batch(&line) {
                self.conn.send_direct(line);
            } else {
                self.conn.send_direct(prepend_tag(&line, &batch_tag));
            }
        }
        *self.label_open.borrow_mut() = Some(reference);
    }

    /// Start buffering replies under `label` (see [`Session::end_label`]).
    pub fn resume_label(&self, label: String) {
        *self.label.borrow_mut() = Some(label);
        *self.label_buffer.borrow_mut() = Some(Vec::new());
    }

    /// If `msg` carries a `@label` and the client negotiated labeled-response,
    /// start buffering direct replies so they can be labeled.
    pub fn begin_label(&self, msg: &Message<'_>) {
        if !self.caps().has(Cap::LabeledResponse) {
            return;
        }
        if let Some(label) = msg.tag("label").flatten() {
            *self.label.borrow_mut() = Some(label.to_string());
            *self.label_buffer.borrow_mut() = Some(Vec::new());
        }
    }

    /// Flush a labeled command's buffered replies: an `ACK` if none, the label
    /// tag on a single reply, or a `labeled-response` batch for several.
    ///
    /// When the handler already framed its own batch (CHATHISTORY), the label
    /// belongs on that `BATCH` reference itself — wrapping it in a second batch
    /// would put two `batch` tags on the same line.
    pub fn end_label(&self) {
        if let Some(reference) = self.label_open.borrow_mut().take() {
            self.label.borrow_mut().take();
            self.label_buffer.borrow_mut().take();
            self.conn.send_direct(
                Line::server(self.server_name())
                    .command("BATCH")
                    .param(&format!("-{reference}"))
                    .build(),
            );
            return;
        }
        let Some(label) = self.label.borrow_mut().take() else {
            return;
        };
        let Some(buffer) = self.label_buffer.borrow_mut().take() else {
            return;
        };
        for line in self.labeled(&label, buffer) {
            self.conn.send_direct(line);
        }
    }

    /// The reply lines `buffer` to the request labeled `label`, carrying the
    /// label as `labeled-response` asks: an `ACK` for none, the tag on a
    /// single line (or on the one batch that holds them all), else wrapped
    /// in a `labeled-response` batch.
    fn labeled(&self, label: &str, buffer: Vec<Bytes>) -> Vec<Bytes> {
        let label_tag = format!("label={label}");
        match buffer.len() {
            0 => {
                let ack = Line::server(self.server_name()).command("ACK").build();
                vec![prepend_tag(&ack, &label_tag)]
            }
            1 => vec![prepend_tag(&buffer[0], &label_tag)],
            _ if one_batch(&buffer) => {
                let mut out = Vec::with_capacity(buffer.len());
                out.push(prepend_tag(&buffer[0], &label_tag));
                out.extend(buffer.into_iter().skip(1));
                out
            }
            _ => {
                let reference = self.server.history.next_msgid();
                let open = Line::server(self.server_name())
                    .command("BATCH")
                    .param(&format!("+{reference}"))
                    .param("labeled-response")
                    .build();
                let mut out = Vec::with_capacity(buffer.len() + 2);
                out.push(prepend_tag(&open, &label_tag));
                let batch_tag = format!("batch={reference}");
                for line in buffer {
                    // A line inside a nested batch (the `metadata` batch of
                    // a registration burst, say) keeps its inner reference;
                    // the nested batch's own markers join the outer one.
                    if in_batch(&line) {
                        out.push(line);
                    } else {
                        out.push(prepend_tag(&line, &batch_tag));
                    }
                }
                out.push(
                    Line::server(self.server_name())
                        .command("BATCH")
                        .param(&format!("-{reference}"))
                        .build(),
                );
                out
            }
        }
    }

    /// Deliver an event to this client itself (an echo of its own JOIN, PART,
    /// PRIVMSG, …). Unlike [`crate::deliver::to_client`] this honours an
    /// in-flight labeled-response buffer, so the echo carries the `label` tag
    /// rather than the client getting an unlabeled echo plus a spurious `ACK`.
    ///
    /// A multiclient user's other connections see it too (it is the user's
    /// own action, done from another device).
    pub fn deliver_self(&self, event: &crate::deliver::Event) {
        self.emit(event.render_for(self.caps()));
        self.deliver_siblings(event);
    }

    /// Deliver an event to this user's *other* connections only (multiclient):
    /// e.g. a message sent from this device, which the others must show even
    /// when this connection did not ask for `echo-message`.
    pub fn deliver_siblings(&self, event: &crate::deliver::Event) {
        if Arc::ptr_eq(&self.entry, &self.conn) && self.entry.live_connections() <= 1 {
            return;
        }
        for conn in self.entry.connections() {
            if conn.id != self.conn.id {
                conn.send_direct(event.render_for(conn.own_caps()));
            }
        }
    }

    /// [`Self::deliver_self`] (with `echo`) or [`Self::deliver_siblings`]
    /// (without), but only to the user's connections that admit `cap`: the
    /// `draft/multiline` frames and blank lines of a batch this device sent
    /// reach each of the others as that one negotiated.
    pub fn deliver_own_capped(
        &self,
        event: &crate::deliver::Event,
        echo: bool,
        cap: crate::cap::Cap,
    ) {
        let caps = self.caps();
        if echo && caps.admits(cap) {
            self.emit(event.render_for(caps));
        }
        if Arc::ptr_eq(&self.entry, &self.conn) && self.entry.live_connections() <= 1 {
            return;
        }
        for conn in self.entry.connections() {
            let caps = conn.own_caps();
            if conn.id != self.conn.id && caps.admits(cap) {
                conn.send_direct(event.render_for(caps));
            }
        }
    }

    /// This connection's negotiated capabilities (what replies to *this*
    /// connection may use).
    #[must_use]
    pub fn caps(&self) -> crate::cap::CapSet {
        self.conn.own_caps()
    }

    /// Queue bytes, capturing them into the labeled-response buffer if one is
    /// open.
    fn emit(&self, bytes: Bytes) {
        let bytes = match self.reply_batch.borrow().as_deref() {
            Some(reference) => prepend_tag(&bytes, &format!("batch={reference}")),
            None => bytes,
        };
        if let Some(reference) = self.label_open.borrow().as_deref() {
            // Inside an open labeled-response batch; a nested batch's own
            // lines keep their inner reference.
            if in_batch(&bytes) {
                self.conn.send_direct(bytes);
            } else {
                self.conn
                    .send_direct(prepend_tag(&bytes, &format!("batch={reference}")));
            }
        } else if let Some(buffer) = self.label_buffer.borrow_mut().as_mut() {
            buffer.push(bytes);
        } else {
            self.conn.send_direct(bytes);
        }
    }

    /// Open the `kind` batch of a snapshot reply (`METADATA SYNC`) on the
    /// connection itself, before the snapshot is read: a live update queued
    /// after the read then arrives inside the open batch, where the client
    /// can tell it is newer than the batch's values (an update queued
    /// before the opener would look older than them). The batch carries
    /// the command's label; whatever the command queued before goes first.
    /// `None` without `batch` (nor a label): the reply goes out plain.
    /// Finish with [`Session::finish_snapshot`].
    pub fn open_snapshot(&self, kind: &str, params: &[&str]) -> Option<String> {
        // A labeled batch already on the wire has spent the label.
        if self.label_open.borrow().is_some() {
            self.end_label();
        }
        let label = self.label.borrow_mut().take();
        if let Some(buffer) = self.label_buffer.borrow_mut().take() {
            for line in buffer {
                self.conn.send_direct(line);
            }
        }
        // A labelled request is answered in a batch that carries the label,
        // as [`Session::end_label`] frames a labelled multi-line reply.
        if !self.caps().has(Cap::Batch) && label.is_none() {
            return None;
        }
        let reference = self.server.history.next_msgid();
        let mut open = Line::server(self.server_name())
            .command("BATCH")
            .param(&format!("+{reference}"))
            .param(kind);
        for param in params {
            open = open.param(param);
        }
        let open = open.build();
        self.conn.send_direct(match &label {
            Some(label) => prepend_tag(&open, &format!("label={label}")),
            None => open,
        });
        Some(reference)
    }

    /// Send the rows of a snapshot [`Session::open_snapshot`] opened, and
    /// close its batch. With `stream` the rows wait for room in the
    /// connection's queue line by line instead of overflowing the SendQ:
    /// the connection sends them once the command is done, before it reads
    /// its next line, so at most one such reply is ever pending.
    pub fn finish_snapshot(&self, reference: Option<String>, lines: Vec<Bytes>, stream: bool) {
        let mut out = Vec::with_capacity(lines.len() + 1);
        if let Some(reference) = &reference {
            let tag = format!("batch={reference}");
            out.extend(lines.iter().map(|line| prepend_tag(line, &tag)));
            out.push(
                Line::server(self.server_name())
                    .command("BATCH")
                    .param(&format!("-{reference}"))
                    .build(),
            );
        } else {
            out.extend(lines);
        }
        if stream {
            // Sent by the connection before it reads its next line (see
            // [`Session::take_stream`]).
            self.stream
                .borrow_mut()
                .get_or_insert_with(Vec::new)
                .extend(out);
        } else {
            for line in out {
                self.conn.send_direct(line);
            }
        }
    }

    /// Answer the current command with `lines` between `open` and `close`,
    /// streamed as the client reads them (see [`Session::take_stream`]):
    /// for a reply larger than the SendQ. The opener carries the command's
    /// label; whatever the command queued before goes first.
    pub fn stream_reply(&self, open: Option<Bytes>, lines: Vec<Bytes>, close: Option<Bytes>) {
        if self.label_open.borrow().is_some() {
            self.end_label();
        }
        let label = self.label.borrow_mut().take();
        let buffered = self.label_buffer.borrow_mut().take();
        let mut stream = self.stream.borrow_mut();
        let out = stream.get_or_insert_with(Vec::new);
        match (label, open) {
            // Without an opener to carry it (no `batch`), the label goes on
            // the whole reply as for any other: queued in the stream too.
            (Some(label), None) => {
                let mut reply = buffered.unwrap_or_default();
                reply.extend(lines);
                reply.extend(close);
                out.extend(self.labeled(&label, reply));
            }
            (label, open) => {
                for line in buffered.into_iter().flatten() {
                    self.conn.send_direct(line);
                }
                out.extend(open.map(|open| match &label {
                    Some(label) => prepend_tag(&open, &format!("label={label}")),
                    None => open,
                }));
                out.extend(lines);
                out.extend(close);
            }
        }
    }

    /// The streamed reply [`Session::finish_snapshot`] left for the
    /// connection to send, waiting for room, before it reads on.
    pub fn take_stream(&self) -> Option<Vec<Bytes>> {
        self.stream.borrow_mut().take()
    }

    /// Open a reply batch of `kind` (with `params`) around the replies that
    /// follow, for a client that negotiated `batch`; without it the replies
    /// go out plain. Close it with [`Session::close_reply_batch`].
    pub fn open_reply_batch(&self, kind: &str, params: &[&str]) {
        if !self.caps().has(Cap::Batch) || self.reply_batch.borrow().is_some() {
            return;
        }
        let reference = self.server.history.next_msgid();
        let mut line = Line::server(self.server_name())
            .command("BATCH")
            .param(&format!("+{reference}"))
            .param(kind);
        for param in params {
            line = line.param(param);
        }
        self.send(line);
        *self.reply_batch.borrow_mut() = Some(reference);
    }

    /// Close the reply batch [`Session::open_reply_batch`] opened, if any.
    pub fn close_reply_batch(&self) {
        let Some(reference) = self.reply_batch.borrow_mut().take() else {
            return;
        };
        self.send(
            Line::server(self.server_name())
                .command("BATCH")
                .param(&format!("-{reference}")),
        );
    }

    /// The client's logged-in account name, if any.
    #[must_use]
    pub fn account(&self) -> Option<String> {
        self.entry.data.lock().account.clone()
    }

    /// A fresh `server-time` timestamp for the current instant.
    #[must_use]
    pub fn now_time(&self) -> String {
        state::format_server_time(state::now_millis())
    }

    /// Replace the displayed host with a cloak (if cloaking is enabled). An
    /// authenticated user gets `account.<network>`; otherwise the IP is HMAC-cloaked.
    fn apply_cloak(&self) {
        let Some(key) = &self.server.info.cloak_key else {
            return;
        };
        let network = &self.server.info.network;
        let mut d = self.entry.data.lock();
        if d.registered {
            d.remember_mask();
        }
        d.host = match &d.account {
            Some(account) => format!("{account}.{network}"),
            None => crate::cloak::cloak_ip(key, &d.real_ip, network),
        };
    }

    /// This server's name.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server.info.name
    }

    /// The `sts=…` CAP LS token for this connection, if a policy is configured.
    /// A plaintext connection is told the TLS port to upgrade to; a TLS
    /// connection is told how long to persist the policy.
    #[must_use]
    pub fn sts_token(&self) -> Option<String> {
        let policy = self.server.info.sts.as_ref()?;
        if self.entry.data.lock().secure {
            let preload = if policy.preload { ",preload" } else { "" };
            Some(format!("sts=duration={}{preload}", policy.duration))
        } else {
            Some(format!("sts=port={}", policy.port))
        }
    }

    /// Current nickname, or `*` if none has been accepted yet.
    #[must_use]
    pub fn nick_or_star(&self) -> String {
        let nick = self.entry.nick();
        if nick.is_empty() {
            "*".to_owned()
        } else {
            nick
        }
    }

    /// Has the client accepted a nickname?
    #[must_use]
    pub fn has_nick(&self) -> bool {
        self.entry.nick() != "*"
    }

    /// Queue a built line to this client. During a labeled command the line is
    /// buffered (to be tagged on flush) instead of sent immediately.
    pub fn send(&self, line: Line) {
        self.emit(line.build());
    }

    /// Queue raw, already-rendered bytes to this client (used by handlers like
    /// CHATHISTORY that frame their own batch). Labeled-response buffering
    /// applies, so a labeled request keeps its lines together and in order.
    pub fn send_bytes(&self, bytes: Bytes) {
        self.emit(bytes);
    }

    /// Send a numeric reply: `:server <code> <nick> [params...] [:trailing]`.
    pub fn numeric(&self, code: u16, params: &[&str], trailing: Option<&str>) {
        let mut line = Line::server(self.server_name())
            .code(code)
            .param(&self.nick_or_star());
        for param in params {
            line = line.param(param);
        }
        if let Some(text) = trailing {
            line = line.trailing(text);
        }
        self.send(line);
    }

    /// Send a server `NOTICE` to this client.
    pub fn notice(&self, text: &str) {
        self.send(
            Line::server(self.server_name())
                .command("NOTICE")
                .param(&self.nick_or_star())
                .trailing(text),
        );
    }

    /// Send an IRCv3 standard reply (`FAIL`/`WARN`/`NOTE`). If the client did not
    /// negotiate `standard-replies`, fall back to a human-readable `NOTICE` so
    /// the information is not silently lost — except for commands whose spec
    /// defines its replies *as* standard replies: commands that exist only
    /// in IRCv3 specs written around `FAIL` (`REGISTER`/`VERIFY`, client
    /// `BATCH`, `REDACT`, `MARKREAD`, `CHATHISTORY`, `RENAME`, `METADATA`,
    /// `SEARCH`) — a client using them understands `FAIL`.
    fn standard_reply(&self, kind: &str, command: &str, code: &str, context: &[&str], text: &str) {
        let caps = self.caps();
        let spec_mandated = matches!(
            command,
            "REGISTER"
                | "VERIFY"
                | "BATCH"
                | "REDACT"
                | "MARKREAD"
                | "CHATHISTORY"
                | "RENAME"
                | "METADATA"
                | "SEARCH"
                | "WEBPUSH"
        );
        // The setname spec defines `FAIL SETNAME` itself: a client that
        // negotiated `setname` handles it without `standard-replies`.
        let setname = command == "SETNAME" && caps.has(Cap::SetName);
        if caps.has(Cap::StandardReplies) || spec_mandated || setname {
            let mut line = Line::server(self.server_name())
                .command(kind)
                .param(command)
                .param(code);
            for item in context {
                line = line.param(item);
            }
            self.send(line.trailing(text));
        } else {
            self.notice(&format!("{command} {code}: {text}"));
        }
    }

    /// Send a `FAIL` standard reply.
    pub fn fail(&self, command: &str, code: &str, context: &[&str], text: &str) {
        self.standard_reply("FAIL", command, code, context, text);
    }

    /// Send a `NOTE` standard reply.
    pub fn note(&self, command: &str, code: &str, context: &[&str], text: &str) {
        self.standard_reply("NOTE", command, code, context, text);
    }

    /// `ERR_NEEDMOREPARAMS` for a command that was missing arguments.
    pub fn need_more_params(&self, command: &str) {
        self.numeric(
            ERR_NEEDMOREPARAMS,
            &[command],
            Some("Not enough parameters"),
        );
    }

    /// Whether this client is an IRC operator. On failure emits
    /// `ERR_NOPRIVILEGES`, so the single call site can be `if !self.require_oper()
    /// { return; }`. This is the one authoritative operator gate — handlers must
    /// use it rather than re-implementing the check.
    pub fn require_oper(&self) -> bool {
        if self.entry.data.lock().oper {
            return true;
        }
        self.numeric(
            ERR_NOPRIVILEGES,
            &[],
            Some("Permission Denied- You're not an IRC operator"),
        );
        false
    }

    /// Attempt to complete registration if all preconditions are met.
    pub fn maybe_register(&mut self) {
        if self.registered || self.cap_negotiating || !self.has_user || !self.has_nick() {
            return;
        }
        self.complete_registration();
    }

    /// Emit the post-registration burst (001–005, LUSERS, MOTD) and flip state.
    fn complete_registration(&mut self) {
        // A configured connection password must have been supplied via PASS.
        if !self.server.client_password_ok(self.pass.as_deref()) {
            self.numeric(ERR_PASSWDMISMATCH, &[], Some("Password incorrect"));
            self.quit = Some("Bad password".to_owned());
            return;
        }
        // Refuse a K-Lined hostmask (real IP) before the client is admitted.
        if let Some(reason) = self.server.matches_kline(&self.entry.real_hostmask()) {
            tracing::info!(
                event = "connection.rejected",
                peer = %self.peer,
                cause = "kline",
                %reason,
                "registration refused: K-Lined"
            );
            self.quit = Some(format!("K-Lined: {reason}"));
            return;
        }

        // Multiclient: a connection logged in to an account that is already
        // online here becomes another device of that user.
        let account = self.entry.data.lock().account.clone();
        if let Some(account) = &account
            && let Some(user) = self.server.multiclient_target(account, self.conn.id)
        {
            self.attach_to(user);
            return;
        }

        // A nick accepted for a multiclient attach that did not happen (the
        // user left, or has no room) must be claimed properly now.
        let nick = self.entry.nick();
        if !self
            .server
            .claim_nick(&self.server.fold(&nick), &self.entry)
        {
            self.numeric(
                ERR_NICKNAMEINUSE,
                &[&nick],
                Some("Nickname is already in use"),
            );
            self.entry.data.lock().nick = "*".to_owned();
            return;
        }

        self.apply_cloak();
        self.registered = true;
        self.entry.data.lock().registered = true;
        self.send_welcome_burst();
        let nick = self.nick_or_star();
        let (user, host) = {
            let d = self.entry.data.lock();
            (d.user.clone(), d.host.clone())
        };

        // Introduce this new local user to any linked peers (S2S).
        self.server.introduce_local(&self.entry);

        // Notify anyone MONITORing this nick that it just came online.
        self.server
            .monitor_online(&self.entry.nick(), &self.entry.hostmask());

        // Observe-only plugin hook: a client finished registration (cannot be
        // vetoed — a K-Line/password refusal already returned above).
        if let Some(plugins) = self.server.plugins() {
            let outcome = plugins.on_connect(&nick, &user, &host, account.as_deref());
            self.server.apply_plugin_actions(outcome.actions);
        }

        // `[multiclient] rejoin`: back into the channels the account was in.
        if let Some(account) = &account
            && self.server.multiclient_policy().rejoin
        {
            for channel in self.server.take_account_channels(account) {
                self.join_one(&channel, None);
            }
        }
    }

    /// Become another connection of the already-online `user` (multiclient):
    /// drop this connection's own identity, take the user's, and replay its
    /// state — welcome burst, then every channel as a JOIN with topic and
    /// names — so the new device looks exactly like the others.
    fn attach_to(&mut self, user: Arc<ClientEntry>) {
        self.server.forget_connection_identity(&self.conn);
        let reattached = user.live_connections() == 0;
        {
            let (nick, uname, host) = {
                let d = user.data.lock();
                (d.nick.clone(), d.user.clone(), d.host.clone())
            };
            let mut d = self.conn.data.lock();
            d.nick = nick;
            d.user = uname;
            d.host = host;
            d.registered = true;
        }
        user.attach(self.conn.clone());
        self.entry = user.clone();
        self.registered = true;
        tracing::info!(
            event = "multiclient.attach",
            peer = %self.peer,
            nick = %user.nick(),
            connections = user.live_connections(),
            "connection attached to an online user"
        );
        self.send_welcome_burst();

        let (nick, uname, host, channels, away, account, realname) = {
            let d = user.data.lock();
            (
                d.nick.clone(),
                d.user.clone(),
                d.host.clone(),
                d.channels.clone(),
                d.away.clone(),
                d.account.clone(),
                d.realname.clone(),
            )
        };
        let extended_join = self.caps().has(Cap::ExtendedJoin);
        for folded in &channels {
            let Some(channel) = self.server.find_channel(folded) else {
                continue;
            };
            let display = channel.data.lock().name.clone();
            let join = Line::user(&nick, &uname, &host)
                .command("JOIN")
                .param(&display);
            self.send(if extended_join {
                join.param(account.as_deref().unwrap_or("*"))
                    .trailing(&realname)
            } else {
                join
            });
            self.replay_channel(&channel, &display);
            self.send_read_marker(&display);
        }
        if reattached
            && user
                .auto_away
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            // Back from always-on: the automatic away goes away.
            self.server.set_away(&user, None);
        } else if away.is_some() {
            self.numeric(RPL_NOWAWAY, &[], Some("You have been marked as being away"));
        }
    }

    /// The registration burst: 001–005, LUSERS and MOTD.
    fn send_welcome_burst(&mut self) {
        let nick = self.nick_or_star();
        let (user, host) = {
            let d = self.entry.data.lock();
            (d.user.clone(), d.host.clone())
        };
        let info = &self.server.info;

        self.numeric(
            RPL_WELCOME,
            &[],
            Some(&format!(
                "Welcome to the {} Network, {nick}!{user}@{host}",
                info.network
            )),
        );
        self.numeric(
            RPL_YOURHOST,
            &[],
            Some(&format!(
                "Your host is {}, running version {}",
                info.name, info.version
            )),
        );
        self.numeric(
            RPL_CREATED,
            &[],
            Some(&format!("This server was created {}", info.created)),
        );
        // Channel modes advertised in MYINFO derive from the single BOOL_MODES
        // table plus the parameterised key/limit modes.
        let chanmodes = format!("{}kl", state::bool_mode_letters());
        let umodes = format!("iow{}", crate::command::BOT_UMODE);
        self.numeric(
            RPL_MYINFO,
            &[&info.name, &info.version, &umodes, &chanmodes],
            None,
        );
        // draft/extended-isupport may have already sent this during CAP
        // negotiation; the spec lets the registration burst skip it then.
        if !self.isupport_sent {
            self.send_isupport();
            self.isupport_sent = true;
        }
        self.send_lusers();
        // draft/metadata-2: a client that negotiated the cap gets its own
        // metadata (profile included) in a `metadata` batch before the end
        // of the MOTD, an empty batch when there is none.
        if self.caps().has(Cap::Metadata) {
            let nick = self.nick_or_star();
            // The opener goes out before the snapshot is read (as for
            // METADATA SYNC): a change queued meanwhile then follows the
            // batch on the wire instead of preceding the older value. A
            // labeled burst goes out first, in its own open batch, so the
            // opener is not held back in the label buffer.
            if self.caps().has(Cap::Batch) {
                self.open_label_batch();
            }
            self.open_reply_batch("metadata", &[&nick]);
            let mut own: Vec<(String, String)> = self
                .entry
                .data
                .lock()
                .metadata
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            own.sort();
            for (key, value) in &own {
                self.send(
                    Line::server(self.server_name())
                        .command("METADATA")
                        .param(&nick)
                        .param(key)
                        .param("*")
                        .trailing(value),
                );
            }
            self.close_reply_batch();
        }
        self.send_motd();
    }

    /// Send `RPL_ISUPPORT` (005) with the tokens we advertise, split across as
    /// many lines as needed (each well under the 512-byte line limit).
    pub(crate) fn send_isupport(&self) {
        let info = &self.server.info;
        let max_ch = info.max_channels;
        // CHANMODES type groups: A=list (b,e,I), B=always-param (k), C=param-when-set
        // (l), D=boolean (derived from the single BOOL_MODES table).
        let chanmodes = format!("CHANMODES=beI,k,l,{}", state::bool_mode_letters());
        let chantypes = &info.chantypes;
        let mut tokens: Vec<String> = vec![
            // Wired to `Server::is_channel`, which every handler consults.
            format!("CHANTYPES={chantypes}"),
            chanmodes,
            "PREFIX=(ov)@+".to_owned(),
            // These four are enforced by the handlers from the same constants,
            // so the advertisement cannot drift from the behaviour.
            format!("MODES={}", crate::command::MAX_MODE_CHANGES),
            "EXCEPTS=e".to_owned(),
            "INVEX=I".to_owned(),
            // Account extban (`~a:<account>`), honoured in +b/+e/+I matching.
            "EXTBAN=~,a".to_owned(),
            // IRCv3 account-extban: `a` is the extban that matches accounts.
            "ACCOUNTEXTBAN=a".to_owned(),
            "MAXLIST=b:100,e:100,I:100".to_owned(),
            format!("MONITOR={}", crate::command::MONITOR_LIMIT),
            format!("WATCH={}", crate::command::MONITOR_LIMIT),
            format!("SILENCE={}", crate::command::MAX_SILENCE_ENTRIES),
            "WHOX".to_owned(),
            "NICKLEN=30".to_owned(),
            "CHANNELLEN=50".to_owned(),
            format!("TOPICLEN={}", crate::command::MAX_TOPIC_LEN),
            format!("KICKLEN={}", crate::command::MAX_KICK_LEN),
            format!("AWAYLEN={}", crate::command::MAX_AWAY_LEN),
            format!("NAMELEN={}", crate::command::MAX_REALNAME_LEN),
            format!("CHANLIMIT={chantypes}:{max_ch}"),
            format!("MAXCHANNELS={max_ch}"),
            "CHATHISTORY=100".to_owned(),
            "MSGREFTYPES=timestamp,msgid".to_owned(),
            "TARGMAX=PRIVMSG:1,NOTICE:1".to_owned(),
            "SAFELIST".to_owned(),
            "ELIST=CMNTU".to_owned(),
            "KNOCK".to_owned(),
            "STATUSMSG=@+".to_owned(),
            "UTF8ONLY".to_owned(),
            format!("BOT={}", crate::command::BOT_UMODE),
            format!("CASEMAPPING={}", info.casemapping.isupport_token()),
            format!("NETWORK={}", info.network),
        ];
        // draft/network-icon: advertise the network's icon URL when configured.
        if let Some(icon) = &info.icon {
            tokens.push(format!("draft/ICON={icon}"));
        }
        // soju.im/filehost: where to upload files.
        if let Some(host) = self.server.filehost.get() {
            tokens.push(format!("soju.im/FILEHOST={}", host.upload_url()));
            // Whether uploads must be end-to-end encrypted (zero knowledge).
            tokens.push(format!(
                "ferrix.chat/FILEHOST-E2EE={}",
                host.config().encryption.as_str()
            ));
        }
        // What a line of a multiline batch costs in the inbound flood limit
        // (a command costs 1): clients may pace batch lines by it.
        tokens.push(format!(
            "ferrix.chat/MULTILINE-COST={}",
            crate::connection::MULTILINE_LINE_COST
        ));
        // draft/webpush: the VAPID public key pushes are signed with.
        if self.server.cap_available(Cap::WebPush)
            && let Some(vapid) = self.server.webpush.vapid()
        {
            tokens.push(format!("VAPID={}", vapid.public_key()));
        }
        // At most 13 tokens and 512 bytes per line.
        let overhead = format!(
            ":{} 005 {} :are supported by this server\r\n",
            self.server_name(),
            self.nick_or_star()
        )
        .len();
        let budget = crate::cap::MAX_LINE.saturating_sub(overhead);
        // A token that cannot fit any line (say, a huge `draft/ICON` URL)
        // is left out rather than sent over the limit.
        tokens.retain(|token| {
            let fits = token.len() < budget;
            if !fits {
                tracing::warn!(
                    len = token.len(),
                    "ISUPPORT token too long for a line; omitted"
                );
            }
            fits
        });
        // draft/extended-isupport: with `batch` as well, every 005 travels in
        // a `draft/isupport` batch (the spec forbids unbatched ones then).
        let caps = self.caps();
        let batch = (caps.has(Cap::Batch) && caps.has(Cap::ExtendedIsupport))
            .then(|| self.server.history.next_msgid());
        if let Some(reference) = &batch {
            self.send(
                Line::server(self.server_name())
                    .command("BATCH")
                    .param(&format!("+{reference}"))
                    .param("draft/isupport"),
            );
        }
        for chunk in crate::cap::group_tokens(&tokens, 13, budget) {
            let mut line = Line::server(self.server_name())
                .code(RPL_ISUPPORT)
                .param(&self.nick_or_star());
            for token in &chunk {
                line = line.param(token);
            }
            let line = line.trailing("are supported by this server").build();
            match &batch {
                Some(reference) => {
                    self.send_bytes(prepend_tag(&line, &format!("batch={reference}")));
                }
                None => self.send_bytes(line),
            }
        }
        if let Some(reference) = &batch {
            self.send(
                Line::server(self.server_name())
                    .command("BATCH")
                    .param(&format!("-{reference}")),
            );
        }
    }

    /// Send the LUSERS burst.
    pub fn send_lusers(&self) {
        let users = self.server.registered_count();
        let channels = self.server.channel_count();
        let invisible = self.server.invisible_count();
        let visible = users.saturating_sub(invisible);
        let links = self.server.link_count();
        let servers = 1 + links + self.server.remote_server_count();
        let global = users + self.server.remote_user_count();
        self.numeric(
            RPL_LUSERCLIENT,
            &[],
            Some(&format!(
                "There are {visible} users and {invisible} invisible on {servers} servers"
            )),
        );
        let opers = self.server.oper_count();
        if opers > 0 {
            self.numeric(
                RPL_LUSEROP,
                &[&opers.to_string()],
                Some("operator(s) online"),
            );
        }
        let unknown = self.server.unknown_count();
        if unknown > 0 {
            self.numeric(
                RPL_LUSERUNKNOWN,
                &[&unknown.to_string()],
                Some("unknown connection(s)"),
            );
        }
        let chan_count = channels.to_string();
        self.numeric(RPL_LUSERCHANNELS, &[&chan_count], Some("channels formed"));
        self.numeric(
            RPL_LUSERME,
            &[],
            Some(&format!("I have {users} clients and {links} servers")),
        );
        let (max_local, max_global) = self.server.user_peaks(users, global);
        self.numeric(
            RPL_LOCALUSERS,
            &[&users.to_string(), &max_local.to_string()],
            Some(&format!("Current local users {users}, max {max_local}")),
        );
        self.numeric(
            RPL_GLOBALUSERS,
            &[&global.to_string(), &max_global.to_string()],
            Some(&format!("Current global users {global}, max {max_global}")),
        );
    }

    /// Send the message of the day (or `ERR_NOMOTD` if none configured).
    pub fn send_motd(&self) {
        let motd = self.server.motd();
        if motd.is_empty() {
            self.numeric(ERR_NOMOTD, &[], Some("MOTD File is missing"));
            return;
        }
        self.numeric(
            RPL_MOTDSTART,
            &[],
            Some(&format!("- {} Message of the day -", self.server.info.name)),
        );
        for line in motd {
            self.numeric(RPL_MOTD, &[], Some(&format!("- {line}")));
        }
        self.numeric(RPL_ENDOFMOTD, &[], Some("End of /MOTD command."));
    }
}

/// Whether a rendered line opens a batch (`… BATCH +<ref> …`) — the handler
/// framed its own batch, so a labeled response labels that reference instead of
/// nesting another batch around it.
/// The first parameter of a `BATCH` line (`+ref` or `-ref`), if it is one.
fn batch_marker(line: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(line).ok()?;
    // Skip any tag section, then the source prefix, then look at the verb.
    let rest = match text.strip_prefix('@') {
        Some(tagged) => tagged.split_once(' ').map_or("", |(_, r)| r),
        None => text,
    };
    let rest = match rest.strip_prefix(':') {
        Some(prefixed) => prefixed.split_once(' ').map_or("", |(_, r)| r),
        None => rest,
    };
    let mut tokens = rest.trim_end_matches(['\r', '\n']).split(' ');
    (tokens.next()? == "BATCH").then(|| tokens.next()).flatten()
}

/// Whether `buffer` is one batch from start to end: it opens a batch first
/// and closes that same batch last, so labelling the opening line labels
/// the whole reply.
fn one_batch(buffer: &[Bytes]) -> bool {
    let (Some(first), Some(last)) = (buffer.first(), buffer.last()) else {
        return false;
    };
    let (Some(open), Some(close)) = (batch_marker(first), batch_marker(last)) else {
        return false;
    };
    let Some(reference) = open.strip_prefix('+') else {
        return false;
    };
    close.strip_prefix('-') == Some(reference)
        && buffer[1..buffer.len() - 1]
            .iter()
            .all(|line| in_batch(line))
}

/// Whether a rendered line already carries a `batch` tag.
fn in_batch(line: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(line) else {
        return false;
    };
    text.strip_prefix('@')
        .and_then(|tagged| tagged.split_once(' '))
        .is_some_and(|(tags, _)| {
            tags.split(';')
                .any(|tag| tag.split_once('=').map_or(tag, |(k, _)| k) == "batch")
        })
}

/// Prepend a message tag to an already-rendered line, merging with any existing
/// leading tags.
pub(crate) fn prepend_tag(line: &[u8], tag: &str) -> Bytes {
    let mut out = Vec::with_capacity(line.len() + tag.len() + 2);
    out.push(b'@');
    out.extend_from_slice(tag.as_bytes());
    if line.first() == Some(&b'@') {
        out.push(b';');
        out.extend_from_slice(&line[1..]);
    } else {
        out.push(b' ');
        out.extend_from_slice(line);
    }
    Bytes::from(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(lines: usize, bytes: usize) -> MultilineBatch {
        MultilineBatch {
            reference: "m".to_owned(),
            target: "#c".to_owned(),
            is_notice: false,
            lines: vec![(String::new(), false); lines],
            bytes,
            failed: false,
            label: None,
            client_tags: None,
            opened: std::time::Instant::now(),
            closed_at: None,
            bound: None,
        }
    }

    #[test]
    fn a_multiline_line_fits_only_within_both_limits() {
        // The first line needs no joining line feed; later ones do,
        // unless they are concatenated.
        assert_eq!(batch(0, 0).overflow(cap::MULTILINE_MAX_BYTES, false), None);
        let full = cap::MULTILINE_MAX_BYTES - 10;
        assert_eq!(batch(1, full).overflow(9, false), None);
        assert_eq!(
            batch(1, full).overflow(10, false),
            Some(MultilineOverflow::Bytes)
        );
        assert_eq!(batch(1, full).overflow(10, true), None);
        assert_eq!(
            batch(cap::MULTILINE_MAX_LINES, 0).overflow(1, false),
            Some(MultilineOverflow::Lines)
        );
    }

    #[test]
    fn lines_in_a_nested_batch_are_recognised() {
        assert!(in_batch(b"@batch=m1 :irc.test 761 a * bio * :hi"));
        assert!(in_batch(b"@time=x;batch=m1 :irc.test 761 a * bio * :hi"));
        assert!(!in_batch(b":irc.test BATCH -m1"));
        assert!(!in_batch(b"@batchy=1 :irc.test 001 a :hi"));
        assert!(!in_batch(b":irc.test 001 a :@batch=x"));
    }

    #[test]
    fn only_a_reply_that_is_one_batch_skips_the_label_batch() {
        let line = |s: &str| Bytes::from(format!("{s}\r\n"));
        let whole = [
            line(":irc.test BATCH +i1 draft/isupport"),
            line("@batch=i1 :irc.test 005 a X=1 :are supported"),
            line(":irc.test BATCH -i1"),
        ];
        assert!(one_batch(&whole));
        // CAP END: the ISUPPORT batch first, then the rest of the burst.
        let more = [
            whole[0].clone(),
            whole[1].clone(),
            whole[2].clone(),
            line(":irc.test 251 a :There are 1 users"),
        ];
        assert!(!one_batch(&more));
    }
}
