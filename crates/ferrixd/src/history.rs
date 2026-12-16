//! Server-side message history for `draft/chathistory`.
//!
//! Hot data lives in a bounded per-target ring in RAM; durable storage
//! (SQLite) is layered on top as write-behind. Each stored message keeps the
//! `msgid` it was delivered with, so a `CHATHISTORY` replay references the exact
//! same ids the client saw live.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::sync::{mpsc, oneshot};

/// An operation queued for durable storage.
#[derive(Debug)]
pub enum PersistOp {
    /// Store a message under a folded target.
    Store(String, Arc<StoredMessage>),
    /// Delete one message by msgid (draft/message-redaction), and the lines
    /// of the batch it names that were stored one by one (`<msgid>/<n>`,
    /// see [`crate::s2s::batch_line_msgid`]), in memory or not.
    Delete {
        /// The folded target the message was stored under.
        folded: String,
        /// The message id to delete.
        msgid: String,
    },
    /// Re-key every row of a target (draft/channel-rename).
    Rename {
        /// The old folded target.
        old: String,
        /// The new folded target.
        new: String,
        /// Set when rows of `old` whose erasure is still pending move along:
        /// the mark this rename put on `new`, cleared once the rename commits
        /// after that earlier erasure did (see [`erase_committed`]).
        fence: Option<(ErasePending, u64)>,
    },
    /// Erase every direct message an account authored (account deletion —
    /// the right to erasure). Channel history is left alone: other people's
    /// conversation there is not the departing account's to delete.
    EraseAccountDms {
        /// The account name, matched case-insensitively.
        account: String,
    },
    /// Delete every row of a target. A channel that is created afresh (no
    /// registration) starts with an empty history: rows left by an earlier
    /// channel of the same name belong to people who are not its members.
    EraseTarget {
        /// The folded target.
        folded: String,
        /// The pending-erasure map and this erasure's sequence number: the
        /// mark is cleared once the latest erasure of the target commits
        /// (see [`History::erase_pending`]).
        pending: Option<(ErasePending, u64)>,
    },
    /// A shutdown barrier: the writer acknowledges it once every operation
    /// queued *before* it has been committed. The queue is FIFO, so this is a
    /// complete drain of everything accepted so far.
    Flush(oneshot::Sender<()>),
}

/// Targets whose stored rows are not (known to be) erased yet, with the
/// sequence number of the latest erasure asked for.
pub type ErasePending = Arc<dashmap::DashMap<String, u64>>;

/// Erasure `seq` of `folded` committed. Its `DELETE` removed every row of the
/// target, so it also covers earlier erasures that failed; a later one still
/// queued keeps the mark.
pub fn erase_committed(pending: &ErasePending, folded: &str, seq: u64) {
    pending.remove_if(folded, |_, latest| *latest == seq);
}

/// A `(folded_target, message)` pair queued for durable storage.
pub type PersistItem = PersistOp;

/// Progress of the write-behind queue, shared between the producers (the
/// [`History`]) and the writer thread.
///
/// **The durability promise.** An operation is *accepted for persistence* the
/// moment it is queued (for a message: when the server assigns its msgid and
/// delivers it). It is *durable* once the writer has committed the
/// transaction that contains it. `enqueued - committed - failed` operations
/// are therefore still at risk; a drain or backup waits for that number to
/// reach zero (see `docs/guide/history.md`, *Durability*).
#[derive(Debug, Default)]
pub struct PersistProgress {
    /// Operations accepted for persistence (flush barriers not counted).
    pub enqueued: AtomicU64,
    /// Operations committed to the database.
    pub committed: AtomicU64,
    /// Operations given up on after the writer's retries were exhausted.
    pub failed: AtomicU64,
    /// Whether the writer is currently retrying a failed transaction (the
    /// database is locked or unavailable).
    pub retrying: AtomicBool,
    /// The history row id of the newest committed message (0 = none yet).
    pub last_row: AtomicU64,
    /// The writer thread has stopped: whatever is still pending will never
    /// be committed.
    pub writer_stopped: AtomicBool,
}

impl PersistProgress {
    /// Operations accepted but neither committed nor given up on.
    #[must_use]
    pub fn pending(&self) -> u64 {
        // `enqueued` is bumped before the send, `committed`/`failed` after the
        // write. Read the completions first: an operation enqueued and
        // completed between the loads then shows up as pending (harmless)
        // instead of a completion hiding an older outstanding write.
        let done = self
            .committed
            .load(Ordering::SeqCst)
            .saturating_add(self.failed.load(Ordering::SeqCst));
        self.enqueued.load(Ordering::SeqCst).saturating_sub(done)
    }
}

/// The producer side of the write-behind queue: the channel to the writer
/// thread plus its progress counters.
#[derive(Debug, Clone)]
pub struct PersistSink {
    tx: mpsc::UnboundedSender<PersistItem>,
    progress: Arc<PersistProgress>,
}

impl PersistSink {
    /// Wrap a writer channel and its progress counters.
    #[must_use]
    pub fn new(tx: mpsc::UnboundedSender<PersistItem>, progress: Arc<PersistProgress>) -> Self {
        Self { tx, progress }
    }

    /// The shared progress counters.
    #[must_use]
    pub fn progress(&self) -> &Arc<PersistProgress> {
        &self.progress
    }

    /// Queue one operation. Returns `false` if the writer has stopped.
    pub fn send(&self, op: PersistOp) -> bool {
        let counted = !matches!(op, PersistOp::Flush(_));
        if counted {
            self.progress.enqueued.fetch_add(1, Ordering::SeqCst);
        }
        if self.tx.send(op).is_ok() {
            return true;
        }
        if counted {
            // Never reaches the writer: it can neither commit nor fail it.
            self.progress.failed.fetch_add(1, Ordering::SeqCst);
        }
        false
    }
}

/// What a stored history entry represents: a message (`PRIVMSG`/`NOTICE`) or a
/// membership/state event replayed only to `draft/event-playback` clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// `PRIVMSG`.
    PrivMsg,
    /// `NOTICE`.
    Notice,
    /// A user joined the channel.
    Join,
    /// A user left the channel (`text` = reason, may be empty).
    Part,
    /// A user quit while in the channel (`text` = reason).
    Quit,
    /// A user changed nick while in the channel (`text` = new nick).
    Nick,
    /// The topic changed (`text` = new topic, empty = cleared).
    Topic,
    /// A user was kicked (`text` = `<victim> <reason>`).
    Kick,
    /// A channel mode change (`text` = `<flags> [args…]`).
    Mode,
    /// A `TAGMSG` worth keeping (`+draft/persist`, reactions); `text` = its
    /// client-only tags in wire form.
    Tagmsg,
}

impl MessageKind {
    /// The IRC command verb.
    #[must_use]
    pub fn command(self) -> &'static str {
        match self {
            MessageKind::PrivMsg => "PRIVMSG",
            MessageKind::Notice => "NOTICE",
            MessageKind::Join => "JOIN",
            MessageKind::Part => "PART",
            MessageKind::Quit => "QUIT",
            MessageKind::Nick => "NICK",
            MessageKind::Topic => "TOPIC",
            MessageKind::Kick => "KICK",
            MessageKind::Mode => "MODE",
            MessageKind::Tagmsg => "TAGMSG",
        }
    }

    /// Whether this is a plain message (always replayed) rather than an event
    /// (replayed only to `draft/event-playback` clients).
    #[must_use]
    pub fn is_message(self) -> bool {
        matches!(self, MessageKind::PrivMsg | MessageKind::Notice)
    }
}

/// A single message retained for history replay.
#[derive(Debug, Clone)]
pub struct StoredMessage {
    /// Unique, monotonically-increasing message id (also the `msgid` tag).
    pub msgid: String,
    /// Delivery time in epoch milliseconds (the `server-time` value).
    pub time_ms: u64,
    /// The sender's `nick!user@host` at send time.
    pub source: String,
    /// The sender's account, for `account-tag`.
    pub account: Option<String>,
    /// PRIVMSG vs NOTICE.
    pub kind: MessageKind,
    /// The display target (channel name).
    pub target: String,
    /// The message text.
    pub text: String,
}

/// The longest text a line `:<source> <COMMAND> <target> :<text>` can carry
/// within the 510-byte frame (512 with CRLF), given the lengths of its
/// source and target.
#[must_use]
pub fn line_text_max(source_len: usize, command: &str, target_len: usize) -> usize {
    let overhead = 1 + source_len + 1 + command.len() + 1 + target_len + 2;
    510usize.saturating_sub(overhead)
}

/// The smallest piece [`text_pieces`] cuts. A source and target long enough
/// to leave less (an absurd `CHGHOST`) get pieces over the frame limit
/// rather than a flood of tiny ones: a multiline message is then at most
/// [`crate::cap::MULTILINE_MAX_LINES`] lines plus its bytes over this many
/// pieces.
pub const MIN_PIECE: usize = 64;

/// The text of a multiline message cut into wire lines: each line (split at
/// line feeds) in pieces of at most `max` (but at least [`MIN_PIECE`])
/// bytes, cut on char boundaries. A
/// piece after a line's first continues it (`draft/multiline-concat`); a
/// blank line is one empty piece.
#[must_use]
pub fn text_pieces(text: &str, max: usize) -> Vec<(&str, bool)> {
    let max = max.max(MIN_PIECE);
    let mut pieces = Vec::new();
    for line in text.split('\n') {
        let mut rest = line;
        let mut concat = false;
        loop {
            let mut cut = rest.len().min(max);
            while !rest.is_char_boundary(cut) {
                cut -= 1;
            }
            let (piece, tail) = rest.split_at(cut);
            pieces.push((piece, concat));
            if tail.is_empty() {
                break;
            }
            rest = tail;
            concat = true;
        }
    }
    pieces
}

/// The wire lines of a stored multiline message, as its sender relayed
/// them: [`text_pieces`] at the length its source and target leave. A
/// multiline message is sent in exactly these pieces (whatever pieces its
/// client cut), so the line msgids it was relayed under follow from the
/// stored message alone, also after a restart.
#[must_use]
pub fn message_pieces(message: &StoredMessage) -> Vec<(&str, bool)> {
    let max = line_text_max(
        message.source.len(),
        message.kind.command(),
        message.target.len(),
    );
    text_pieces(&message.text, max)
}

/// The private history key for a direct-message conversation between two folded
/// nicks (symmetric; contains a NUL so it cannot collide with a channel name).
#[must_use]
pub fn pair_key(a: &str, b: &str) -> String {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    format!("@dm\0{lo}\0{hi}")
}

/// A point selector for a history query: `*`, `timestamp=…`, or `msgid=…`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// `*` — the newest end.
    Latest,
    /// A `server-time` instant in epoch milliseconds.
    Timestamp(u64),
    /// A specific message id.
    MsgId(String),
}

/// The history log: a bounded ring per folded target.
///
/// Two independent bounds keep memory finite: each ring holds at most
/// `max_per_target` messages, and the *number* of rings is capped at
/// `max_targets`. The latter is essential — direct-message history is keyed by
/// a per-conversation pair key, so without a cap the ring count grows as
/// O(users²), and channel rings would otherwise outlive the channels that
/// created them. When a new target would exceed the cap, the least-recently-
/// active rings are evicted.
#[derive(Debug)]
pub struct History {
    max_per_target: usize,
    max_targets: usize,
    log: DashMap<String, Arc<Mutex<VecDeque<Arc<StoredMessage>>>>>,
    next_id: AtomicU64,
    /// Prepended to every minted msgid (the server's SID plus `-`), making ids
    /// unique network-wide — required for cross-server `msgid` references
    /// (replies, reactions, redaction). Empty until [`History::set_msgid_prefix`].
    msgid_prefix: OnceLock<String>,
    persist: OnceLock<PersistSink>,
    /// Targets whose stored rows are being erased: until the writer has
    /// committed that, their rows belong to an earlier channel of the name.
    erasing: ErasePending,
    /// Sequence numbers for [`History::erase_target`].
    erase_seq: std::sync::atomic::AtomicU64,
}

impl History {
    /// Create a history keeping at most `max_per_target` messages per target and
    /// at most `max_targets` distinct targets (rings) in memory.
    #[must_use]
    pub fn new(max_per_target: usize, max_targets: usize) -> Self {
        Self {
            max_per_target: max_per_target.max(1),
            max_targets: max_targets.max(1),
            log: DashMap::new(),
            next_id: AtomicU64::new(1),
            msgid_prefix: OnceLock::new(),
            persist: OnceLock::new(),
            erasing: ErasePending::default(),
            erase_seq: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// Set the msgid prefix (the server's SID; called once at startup). Minted
    /// ids become `<sid>-<counter>` so they cannot collide across servers.
    pub fn set_msgid_prefix(&self, sid: &str) {
        let _ = self.msgid_prefix.set(format!("{sid}-"));
    }

    /// Whether `msgid` was minted by this server (see
    /// [`History::set_msgid_prefix`]).
    #[must_use]
    pub fn is_own_msgid(&self, msgid: &str) -> bool {
        self.msgid_prefix
            .get()
            .is_some_and(|prefix| !prefix.is_empty() && msgid.starts_with(prefix.as_str()))
    }

    /// Attach a write-behind persistence sink (called once at startup).
    pub fn attach_persistence(&self, sink: PersistSink) {
        let _ = self.persist.set(sink);
    }

    /// The write-behind queue's progress, when persistence is attached.
    #[must_use]
    pub fn persist_progress(&self) -> Option<&Arc<PersistProgress>> {
        self.persist.get().map(PersistSink::progress)
    }

    /// Queue a flush barrier; the returned receiver resolves once everything
    /// enqueued before it has been written (committed, or given up on and
    /// counted as failed). `None` only when persistence is not attached
    /// (there is nothing to drain); if the writer has stopped, the receiver
    /// resolves with an error instead.
    pub fn flush_barrier(&self) -> Option<oneshot::Receiver<()>> {
        let sink = self.persist.get()?;
        let (tx, rx) = oneshot::channel();
        // On a stopped writer the barrier is dropped with the failed send,
        // which closes `rx`: the caller sees the error rather than `None`.
        let _ = sink.send(PersistOp::Flush(tx));
        Some(rx)
    }

    /// Seed the msgid counter after loading persisted history so new ids stay
    /// unique and monotonic across restarts.
    pub fn seed_next_id(&self, next: u64) {
        self.next_id.store(next.max(1), Ordering::Relaxed);
    }

    /// Allocate a unique, monotonically-increasing message id.
    pub fn next_msgid(&self) -> String {
        let prefix = self.msgid_prefix.get().map_or("", String::as_str);
        format!(
            "{prefix}{:016x}",
            self.next_id.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// Load a message into memory only (no re-persist); used at startup.
    pub fn load(&self, folded_target: &str, message: Arc<StoredMessage>) {
        self.push(folded_target, message);
    }

    /// Record a message under `folded_target`: keep it in the in-memory ring and
    /// enqueue it for durable storage if persistence is attached.
    pub fn record(&self, folded_target: &str, message: Arc<StoredMessage>) {
        self.push(folded_target, message.clone());
        if let Some(sink) = self.persist.get() {
            sink.send(PersistOp::Store(folded_target.to_owned(), message));
        }
    }

    /// Look up a message by msgid (draft/message-redaction permission checks).
    #[must_use]
    pub fn find(&self, folded_target: &str, msgid: &str) -> Option<Arc<StoredMessage>> {
        let ring = self.log.get(folded_target)?;

        ring.lock().iter().find(|m| m.msgid == msgid).cloned()
    }

    /// Remove a message by msgid from the ring and durable storage
    /// (draft/message-redaction). Returns the removed message, if found.
    /// A multiline message that reached this server line by line (through a
    /// linked server older than 1.9.1) is stored as lines whose msgids are
    /// `<msgid>/<n>`: redacting the batch msgid removes all of them, and the
    /// first is returned.
    pub fn redact(&self, folded_target: &str, msgid: &str) -> Option<Arc<StoredMessage>> {
        self.redact_all(folded_target, msgid).into_iter().next()
    }

    /// [`History::redact`], returning every message removed: the one named
    /// by `msgid` (first), and the stored lines of the batch it names.
    pub fn redact_all(&self, folded_target: &str, msgid: &str) -> Vec<Arc<StoredMessage>> {
        // A target whose ring left memory may still have rows on disk.
        let removed: Vec<Arc<StoredMessage>> = match self.log.get(folded_target) {
            None => Vec::new(),
            Some(ring) => {
                let mut ring = ring.lock();
                let mut removed: Vec<Arc<StoredMessage>> = ring
                    .iter()
                    .position(|m| m.msgid == msgid)
                    .and_then(|index| ring.remove(index))
                    .into_iter()
                    .collect();
                // The other lines of a batch stored line by line (it came
                // through a server older than 1.9.1; its first line is the
                // batch msgid itself).
                let lines = format!("{msgid}/");
                ring.retain(|m| {
                    let line = m.msgid.starts_with(&lines)
                        && crate::s2s::parse_batch_line_msgid(&m.msgid)
                            .is_some_and(|(batch, _)| batch == msgid);
                    if line {
                        removed.push(m.clone());
                    }
                    !line
                });
                removed
            }
        };
        // On disk whatever is still there: a line that left memory may not
        // have left the database.
        if let Some(sink) = self.persist.get() {
            sink.send(PersistOp::Delete {
                folded: folded_target.to_owned(),
                msgid: msgid.to_owned(),
            });
        }
        removed
    }

    /// Move a target's ring to a new key (draft/channel-rename) and re-key the
    /// persisted rows.
    pub fn rename_target(&self, old_folded: &str, new_folded: &str) {
        if let Some((_, ring)) = self.log.remove(old_folded) {
            self.log.insert(new_folded.to_owned(), ring);
        }
        // Rows of the old name whose erasure never committed move along:
        // they stay hidden under the new name until an erasure of it commits.
        // The writer clears that mark once the rename commits behind a
        // committed erasure of the old name; if that erasure failed, the
        // rows moved are still the old channel's and the mark stays until an
        // erasure of the new name commits.
        let fence = self.erasing.contains_key(old_folded).then(|| {
            let seq = self
                .erase_seq
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.erasing.insert(new_folded.to_owned(), seq);
            (self.erasing.clone(), seq)
        });
        if let Some(sink) = self.persist.get() {
            sink.send(PersistOp::Rename {
                old: old_folded.to_owned(),
                new: new_folded.to_owned(),
                fence,
            });
        }
    }

    fn push(&self, folded_target: &str, message: Arc<StoredMessage>) {
        // Soft-bound the ring count before allocating a new target. The check is
        // best-effort under concurrency (a small transient overshoot is fine —
        // this is a memory guard, not an invariant).
        if self.log.len() >= self.max_targets && !self.log.contains_key(folded_target) {
            self.evict_oldest();
        }
        let ring = self
            .log
            .entry(folded_target.to_owned())
            .or_default()
            .clone();
        let mut ring = ring.lock();
        // The ring stays in timestamp order, which the timestamp bounds of
        // CHATHISTORY rely on: a message that arrives late (a linked
        // server's, with its origin time) goes after every one stamped at
        // or before it, so equal times keep their arrival order.
        if ring
            .back()
            .is_none_or(|last| last.time_ms <= message.time_ms)
        {
            ring.push_back(message);
        } else {
            let at = ring.partition_point(|m| m.time_ms <= message.time_ms);
            ring.insert(at, message);
        }
        while ring.len() > self.max_per_target {
            ring.pop_front();
        }
    }

    /// Evict a batch of the least-recently-active rings so that sustained
    /// new-target pressure amortises the O(n) scan across many insertions.
    fn evict_oldest(&self) {
        let batch = (self.max_targets / 32).max(1);
        let mut by_age: Vec<(String, u64)> = self
            .log
            .iter()
            .map(|e| {
                (
                    e.key().clone(),
                    e.value().lock().back().map_or(0, |m| m.time_ms),
                )
            })
            .collect();
        by_age.sort_unstable_by_key(|(_, t)| *t);
        for (key, _) in by_age.into_iter().take(batch) {
            self.log.remove(&key);
        }
    }

    /// Erase, in memory and on disk, every direct message `account` authored
    /// (see [`PersistOp::EraseAccountDms`]). Returns how many in-memory
    /// messages were removed.
    pub fn erase_account_dms(&self, account: &str) -> usize {
        let mut removed = 0;
        for entry in self.log.iter() {
            if pair_parties(entry.key()).is_none() {
                continue;
            }
            let mut ring = entry.value().lock();
            let before = ring.len();
            ring.retain(|m| {
                !m.account
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(account))
            });
            removed += before - ring.len();
        }
        if let Some(sink) = self.persist.get() {
            sink.send(PersistOp::EraseAccountDms {
                account: account.to_owned(),
            });
        }
        removed
    }

    /// Erase a target's history in memory and on disk (see
    /// [`PersistOp::EraseTarget`]).
    pub fn erase_target(&self, folded_target: &str) {
        self.log.remove(folded_target);
        if let Some(sink) = self.persist.get() {
            let seq = self
                .erase_seq
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.erasing.insert(folded_target.to_owned(), seq);
            // A deletion the writer never gets stays pending: fail closed.
            sink.send(PersistOp::EraseTarget {
                folded: folded_target.to_owned(),
                pending: Some((self.erasing.clone(), seq)),
            });
        }
    }

    /// Whether stored rows of `folded_target` are still being erased (the
    /// deletion is queued, or failed): `SEARCH` must not read them as the
    /// current channel's. A failed deletion keeps the target hidden.
    #[must_use]
    pub fn erase_pending(&self, folded_target: &str) -> bool {
        self.erasing.contains_key(folded_target)
    }

    /// Wait, without blocking a runtime thread, up to `limit` for a
    /// pending erasure of `folded_target` to commit. The writer runs on its
    /// own thread, and a channel created a moment ago queued its erasure
    /// just before: the connection awaits this ahead of `REGISTER`/`RENAME`
    /// so a request right after `JOIN` is not refused spuriously. The
    /// command itself still checks [`Self::erase_pending`] (a failed erasure
    /// stays pending) and does all its other checks after this wait.
    pub async fn settle_erasure(&self, folded_target: &str, limit: std::time::Duration) {
        let deadline = tokio::time::Instant::now() + limit;
        while self.erase_pending(folded_target) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// Drop a target's ring entirely (e.g. a channel that has been reaped and
    /// whose history is no longer wanted in memory). Persisted rows are
    /// unaffected.
    pub fn forget(&self, folded_target: &str) {
        self.log.remove(folded_target);
    }

    /// The number of distinct targets currently retained in memory.
    #[must_use]
    pub fn target_count(&self) -> usize {
        self.log.len()
    }

    /// A chronological snapshot of a target's ring. Without `include_events`,
    /// membership/state events are filtered out (draft/event-playback: only
    /// capable clients see them, and limits count the entries actually sent).
    fn snapshot(&self, folded_target: &str, include_events: bool) -> Vec<Arc<StoredMessage>> {
        match self.log.get(folded_target) {
            Some(ring) => ring
                .lock()
                .iter()
                .filter(|m| include_events || m.kind.is_message())
                .cloned()
                .collect(),
            None => Vec::new(),
        }
    }

    /// A chronological snapshot of a target's history (see
    /// [`History::snapshot`]): resolve a cursor and select messages from one
    /// snapshot with the `*_in` functions, so a message appended (and an old
    /// one evicted) in between cannot make them disagree.
    #[must_use]
    pub fn view(&self, folded_target: &str, include_events: bool) -> Vec<Arc<StoredMessage>> {
        self.snapshot(folded_target, include_events)
    }

    /// Whether `selector` names a point this target's history can find: a
    /// `msgid` that aged out (or never existed) cannot, so a short answer
    /// to it says nothing about the end of the history.
    #[must_use]
    pub fn resolves(&self, folded_target: &str, selector: &Selector, include_events: bool) -> bool {
        Self::resolves_in(&self.snapshot(folded_target, include_events), selector)
    }

    /// [`History::resolves`] on a [`History::view`].
    #[must_use]
    pub fn resolves_in(msgs: &[Arc<StoredMessage>], selector: &Selector) -> bool {
        match selector {
            Selector::MsgId(id) => msgs.iter().any(|m| &m.msgid == id),
            _ => true,
        }
    }

    /// The newest `limit` messages more recent than `after` (`*` = no bound).
    #[must_use]
    pub fn latest(
        &self,
        folded_target: &str,
        after: &Selector,
        limit: usize,
        include_events: bool,
    ) -> Vec<Arc<StoredMessage>> {
        Self::latest_in(&self.snapshot(folded_target, include_events), after, limit)
    }

    /// [`History::latest`] on a [`History::view`].
    #[must_use]
    pub fn latest_in(
        msgs: &[Arc<StoredMessage>],
        after: &Selector,
        limit: usize,
    ) -> Vec<Arc<StoredMessage>> {
        take_last(filter_after(msgs, after), limit)
    }

    /// The `limit` messages immediately before `point`, chronological.
    #[must_use]
    pub fn before(
        &self,
        folded_target: &str,
        point: &Selector,
        limit: usize,
        include_events: bool,
    ) -> Vec<Arc<StoredMessage>> {
        Self::before_in(&self.snapshot(folded_target, include_events), point, limit)
    }

    /// [`History::before`] on a [`History::view`].
    #[must_use]
    pub fn before_in(
        msgs: &[Arc<StoredMessage>],
        point: &Selector,
        limit: usize,
    ) -> Vec<Arc<StoredMessage>> {
        take_last(filter_before(msgs, point), limit)
    }

    /// The `limit` messages immediately after `point`, chronological.
    #[must_use]
    pub fn after(
        &self,
        folded_target: &str,
        point: &Selector,
        limit: usize,
        include_events: bool,
    ) -> Vec<Arc<StoredMessage>> {
        Self::after_in(&self.snapshot(folded_target, include_events), point, limit)
    }

    /// [`History::after`] on a [`History::view`].
    #[must_use]
    pub fn after_in(
        msgs: &[Arc<StoredMessage>],
        point: &Selector,
        limit: usize,
    ) -> Vec<Arc<StoredMessage>> {
        take_first(filter_after(msgs, point), limit)
    }

    /// Up to `limit` messages centred on `point` (half before, half after).
    #[must_use]
    pub fn around(
        &self,
        folded_target: &str,
        point: &Selector,
        limit: usize,
        include_events: bool,
    ) -> Vec<Arc<StoredMessage>> {
        Self::around_in(&self.snapshot(folded_target, include_events), point, limit)
    }

    /// [`History::around`] on a [`History::view`].
    #[must_use]
    pub fn around_in(
        msgs: &[Arc<StoredMessage>],
        point: &Selector,
        limit: usize,
    ) -> Vec<Arc<StoredMessage>> {
        let Some(anchor) = resolve_index(msgs, point) else {
            return Vec::new();
        };
        let half = limit / 2;
        let start = anchor.saturating_sub(half);
        let end = anchor.saturating_add(half + 1).min(msgs.len());
        take_first(msgs[start..end].to_vec(), limit)
    }

    /// Up to `limit` messages strictly between the two points, chronological.
    #[must_use]
    pub fn between(
        &self,
        folded_target: &str,
        a: &Selector,
        b: &Selector,
        limit: usize,
        include_events: bool,
    ) -> Vec<Arc<StoredMessage>> {
        Self::between_in(&self.snapshot(folded_target, include_events), a, b, limit)
    }

    /// [`History::between`] on a [`History::view`].
    #[must_use]
    pub fn between_in(
        msgs: &[Arc<StoredMessage>],
        a: &Selector,
        b: &Selector,
        limit: usize,
    ) -> Vec<Arc<StoredMessage>> {
        // Both bounds are exclusive. Going forwards (a before b) the limit
        // counts from a; backwards (a after b) it counts back from a — the
        // result is chronological either way.
        let (Some(pa), Some(pb)) = (bound_index(msgs, a, false), bound_index(msgs, b, false))
        else {
            return Vec::new();
        };
        let forwards = pa <= pb;
        let (from, to) = if forwards { (a, b) } else { (b, a) };
        let (Some(start), Some(end)) =
            (bound_index(msgs, from, true), bound_index(msgs, to, false))
        else {
            return Vec::new();
        };
        if start >= end {
            return Vec::new();
        }
        let range = msgs[start..end].to_vec();
        if forwards {
            take_first(range, limit)
        } else {
            take_last(range, limit)
        }
    }

    /// Targets whose latest message lies strictly between `after` and
    /// `before`, as `(folded_key, latest_ms)`, oldest first (the caller filters
    /// for visibility, then limits). The caller maps each key to what
    /// the requester should see — a channel name, or the *other* party of a DM
    /// conversation (see [`pair_key`]), which the stored `target` alone cannot
    /// give (it names whoever received the last message).
    #[must_use]
    pub fn targets(&self, after: &Selector, before: &Selector) -> Vec<(String, u64)> {
        let lo = selector_time(after).unwrap_or(0);
        let hi = selector_time(before).unwrap_or(u64::MAX);
        let (lo, hi) = (lo.min(hi), lo.max(hi));
        let mut out: Vec<(String, u64)> = Vec::new();
        for entry in self.log.iter() {
            let ring = entry.value().lock();
            // A target belongs to the window by its *latest* message (one that
            // has newer messages after the window is not listed); the bounds
            // are exclusive.
            if let Some(last) = ring.iter().rev().find(|m| m.kind.is_message())
                && last.time_ms > lo
                && last.time_ms < hi
            {
                out.push((entry.key().clone(), last.time_ms));
            }
        }
        out.sort_by_key(|(_, time)| *time);
        out
    }
}

/// The two folded nicks of a direct-message ring key, or `None` for a channel.
#[must_use]
pub fn pair_parties(folded_key: &str) -> Option<(&str, &str)> {
    let rest = folded_key.strip_prefix("@dm\0")?;
    rest.split_once('\0')
}

/// The index of the message matching `selector`, or `None` if unresolved.
fn resolve_index(msgs: &[Arc<StoredMessage>], selector: &Selector) -> Option<usize> {
    match selector {
        Selector::Latest => Some(msgs.len().saturating_sub(1)),
        Selector::Timestamp(ts) => Some(msgs.partition_point(|m| m.time_ms < *ts)),
        Selector::MsgId(id) => msgs.iter().position(|m| &m.msgid == id),
    }
}

/// A position in `msgs` for an exclusive bound at `selector`: with `after`,
/// the index of the first message strictly after it; otherwise the index of
/// the first message at or after it (so `[after(a)..at(b)]` excludes both).
fn bound_index(msgs: &[Arc<StoredMessage>], selector: &Selector, after: bool) -> Option<usize> {
    match selector {
        Selector::Latest => Some(msgs.len()),
        Selector::Timestamp(ts) => Some(if after {
            msgs.partition_point(|m| m.time_ms <= *ts)
        } else {
            msgs.partition_point(|m| m.time_ms < *ts)
        }),
        Selector::MsgId(id) => msgs
            .iter()
            .position(|m| &m.msgid == id)
            .map(|i| if after { i + 1 } else { i }),
    }
}

/// The nominal time of a selector, if it has one.
fn selector_time(selector: &Selector) -> Option<u64> {
    match selector {
        Selector::Timestamp(ts) => Some(*ts),
        _ => None,
    }
}

fn filter_before(msgs: &[Arc<StoredMessage>], point: &Selector) -> Vec<Arc<StoredMessage>> {
    match point {
        Selector::Latest => msgs.to_vec(),
        Selector::Timestamp(ts) => msgs.iter().filter(|m| m.time_ms < *ts).cloned().collect(),
        Selector::MsgId(id) => match msgs.iter().position(|m| &m.msgid == id) {
            Some(i) => msgs[..i].to_vec(),
            None => Vec::new(),
        },
    }
}

fn filter_after(msgs: &[Arc<StoredMessage>], point: &Selector) -> Vec<Arc<StoredMessage>> {
    match point {
        Selector::Latest => msgs.to_vec(),
        Selector::Timestamp(ts) => msgs.iter().filter(|m| m.time_ms > *ts).cloned().collect(),
        Selector::MsgId(id) => match msgs.iter().position(|m| &m.msgid == id) {
            Some(i) => msgs[i + 1..].to_vec(),
            None => Vec::new(),
        },
    }
}

fn take_last(mut v: Vec<Arc<StoredMessage>>, limit: usize) -> Vec<Arc<StoredMessage>> {
    if v.len() > limit {
        v.drain(..v.len() - limit);
    }
    v
}

fn take_first(mut v: Vec<Arc<StoredMessage>>, limit: usize) -> Vec<Arc<StoredMessage>> {
    v.truncate(limit);
    v
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn msg(id: u64, t: u64) -> Arc<StoredMessage> {
        Arc::new(StoredMessage {
            msgid: format!("{id:016x}"),
            time_ms: t,
            source: "n!u@h".to_owned(),
            account: None,
            kind: MessageKind::PrivMsg,
            target: "#c".to_owned(),
            text: format!("m{id}"),
        })
    }

    fn seeded() -> History {
        let h = History::new(100, 1000);
        for i in 1..=5 {
            h.record("#c", msg(i, i * 10));
        }
        h
    }

    fn texts(v: &[Arc<StoredMessage>]) -> Vec<String> {
        v.iter().map(|m| m.text.clone()).collect()
    }

    #[test]
    fn redacting_a_batch_msgid_removes_its_relayed_lines() {
        let h = seeded();
        for (i, id) in ["B", "B/1c", "B/2", "BX/1", "C/1"].iter().enumerate() {
            let mut m = (*msg(10 + i as u64, 100 + i as u64)).clone();
            m.msgid = (*id).to_owned();
            h.record("#c", Arc::new(m));
        }
        let removed: Vec<String> = h
            .redact_all("#c", "B")
            .iter()
            .map(|m| m.msgid.clone())
            .collect();
        assert_eq!(removed, ["B", "B/1c", "B/2"]);
        let left = h.latest("#c", &Selector::Latest, 100, true);
        assert_eq!(left.len(), 7);
        // An exact msgid still names only its own message.
        assert_eq!(h.redact_all("#c", "C/1").len(), 1);
        assert!(h.redact_all("#c", "nothing").is_empty());
    }

    #[test]
    fn a_redaction_reaches_the_disk_when_the_target_left_memory() {
        let h = History::new(100, 1000);
        let (tx, mut rx) = mpsc::unbounded_channel();
        h.attach_persistence(PersistSink::new(tx, Arc::new(PersistProgress::default())));
        // No ring for #gone: its rows are only on disk.
        assert!(h.redact_all("#gone", "B").is_empty());
        let delete = rx.try_recv().ok();
        assert!(
            matches!(&delete, Some(PersistOp::Delete { folded, msgid }) if folded == "#gone" && msgid == "B"),
            "expected a delete, got {delete:?}"
        );
    }

    #[test]
    fn a_message_is_cut_into_the_same_pieces_whoever_cuts_it() {
        assert_eq!(
            text_pieces("ab\n\ncd", 10),
            [("ab", false), ("", false), ("cd", false)]
        );
        let long = format!("{}\nk", "a".repeat(150));
        assert_eq!(
            text_pieces(&long, 70),
            [
                (&long[..70], false),
                (&long[70..140], true),
                (&long[140..150], true),
                ("k", false)
            ]
        );
        // Never inside a char, and never below the floor.
        let accent = format!("{}é", "a".repeat(63));
        assert_eq!(
            text_pieces(&accent, 1),
            [(&accent[..63], false), ("é", true)]
        );
        let mut m = (*msg(1, 1)).clone();
        m.text = "x".repeat(1000);
        let max = line_text_max(m.source.len(), "PRIVMSG", m.target.len());
        let pieces = message_pieces(&m);
        assert_eq!(pieces.len(), 1000usize.div_ceil(max));
        assert!(pieces[1..].iter().all(|(_, concat)| *concat));
    }

    #[test]
    fn latest_returns_newest() {
        let h = seeded();
        assert_eq!(
            texts(&h.latest("#c", &Selector::Latest, 2, true)),
            ["m4", "m5"]
        );
        assert_eq!(
            texts(&h.latest("#c", &Selector::Latest, 100, true)).len(),
            5
        );
    }

    #[test]
    fn before_and_after_by_timestamp() {
        let h = seeded();
        assert_eq!(
            texts(&h.before("#c", &Selector::Timestamp(30), 10, true)),
            ["m1", "m2"]
        );
        assert_eq!(
            texts(&h.after("#c", &Selector::Timestamp(30), 10, true)),
            ["m4", "m5"]
        );
    }

    #[test]
    fn before_and_after_by_msgid() {
        let h = seeded();
        let mid = format!("{:016x}", 3);
        assert_eq!(
            texts(&h.before("#c", &Selector::MsgId(mid.clone()), 10, true)),
            ["m1", "m2"]
        );
        assert_eq!(
            texts(&h.after("#c", &Selector::MsgId(mid), 10, true)),
            ["m4", "m5"]
        );
    }

    #[test]
    fn a_late_message_takes_its_place_by_time() {
        let h = seeded();
        // Arrives last, stamped between m2 and m3.
        h.record("#c", msg(6, 25));
        assert_eq!(
            texts(&h.before("#c", &Selector::Timestamp(30), 10, true)),
            ["m1", "m2", "m6"]
        );
        assert_eq!(
            texts(&h.between(
                "#c",
                &Selector::Timestamp(20),
                &Selector::Timestamp(40),
                10,
                true
            )),
            ["m6", "m3"]
        );
    }

    #[test]
    fn between_is_exclusive() {
        let h = seeded();
        let (a, b) = (format!("{:016x}", 1), format!("{:016x}", 5));
        assert_eq!(
            texts(&h.between("#c", &Selector::MsgId(a), &Selector::MsgId(b), 10, true)),
            ["m2", "m3", "m4"]
        );
    }

    #[test]
    fn ring_is_bounded() {
        let h = History::new(3, 1000);
        for i in 1..=5 {
            h.record("#c", msg(i, i));
        }
        assert_eq!(
            texts(&h.latest("#c", &Selector::Latest, 10, true)),
            ["m3", "m4", "m5"]
        );
    }

    #[test]
    fn ring_count_is_capped() {
        // A cap of 32 → batch eviction of 1 per overflow. Push far more distinct
        // targets than the cap; the ring count must stay bounded, and the most
        // recently active target must survive.
        let h = History::new(10, 32);
        for i in 1..=500u64 {
            h.record(&format!("#c{i}"), msg(i, i));
        }
        assert!(
            h.target_count() <= 32,
            "ring count {} exceeded cap",
            h.target_count()
        );
        // The newest target is still present.
        assert_eq!(h.latest("#c500", &Selector::Latest, 1, true).len(), 1);
        // A long-evicted early target is gone.
        assert!(h.latest("#c1", &Selector::Latest, 1, true).is_empty());
    }
}
