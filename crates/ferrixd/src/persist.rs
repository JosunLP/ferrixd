//! SQLite write-behind persistence for message history.
//!
//! Durability is kept off the hot path: [`crate::history::History::record`]
//! enqueues each message to an unbounded channel, and a dedicated OS thread
//! owns the SQLite connection and drains the queue in batched transactions.
//! On startup the most recent messages are loaded back into the in-memory ring.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use tokio::sync::mpsc;
use tracing::warn;

use crate::history::{
    MessageKind, PersistItem, PersistOp, PersistProgress, PersistSink, StoredMessage,
};

/// Rows kept in the database (older rows are pruned at startup).
const RETAIN_ROWS: i64 = 100_000;
/// Maximum inserts coalesced into a single transaction.
const BATCH: usize = 256;
/// How long one write waits for a lock held by another connection (a
/// registration write, an external `sqlite3` shell, a backup) before failing.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// Back-off between retries of a failed batch; the batch is given up on (and
/// counted as failed) only after every step has been tried.
const RETRY_BACKOFF_MS: &[u64] = &[50, 100, 250, 500, 1000, 2000, 4000, 8000];

/// History loaded from disk at startup.
#[derive(Debug)]
pub struct Loaded {
    /// `(folded_target, message)` in chronological order.
    pub messages: Vec<(String, Arc<StoredMessage>)>,
    /// The next msgid counter (one past the highest loaded).
    pub next_id: u64,
}

fn kind_to_i64(kind: MessageKind) -> i64 {
    match kind {
        MessageKind::PrivMsg => 0,
        MessageKind::Notice => 1,
        MessageKind::Join => 2,
        MessageKind::Part => 3,
        MessageKind::Quit => 4,
        MessageKind::Nick => 5,
        MessageKind::Topic => 6,
        MessageKind::Kick => 7,
        MessageKind::Mode => 8,
        MessageKind::Tagmsg => 9,
    }
}

pub(crate) fn kind_from_i64(value: i64) -> MessageKind {
    match value {
        1 => MessageKind::Notice,
        2 => MessageKind::Join,
        3 => MessageKind::Part,
        4 => MessageKind::Quit,
        5 => MessageKind::Nick,
        6 => MessageKind::Topic,
        7 => MessageKind::Kick,
        8 => MessageKind::Mode,
        9 => MessageKind::Tagmsg,
        _ => MessageKind::PrivMsg,
    }
}

/// Open the database, ensure the schema, prune, load the most recent
/// `load_limit` messages, and spawn the write-behind writer thread.
pub fn open(path: &str, load_limit: usize) -> Result<(Loaded, PersistSink)> {
    let connection = Connection::open(path).with_context(|| format!("opening database {path}"))?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .context("setting the busy timeout")?;
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS history (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                folded  TEXT    NOT NULL,
                msgid   TEXT    NOT NULL,
                time_ms INTEGER NOT NULL,
                source  TEXT    NOT NULL,
                account TEXT,
                kind    INTEGER NOT NULL,
                target  TEXT    NOT NULL,
                body    TEXT    NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_history_folded ON history(folded, id);",
        )
        .context("initialising schema")?;
    ensure_search_index(&connection).context("initialising the search index")?;

    // Bound the table size.
    connection
        .execute(
            "DELETE FROM history WHERE id <= (SELECT COALESCE(MAX(id), 0) FROM history) - ?1",
            params![RETAIN_ROWS],
        )
        .context("pruning history")?;

    let loaded = load(&connection, load_limit).context("loading history")?;

    let progress = Arc::new(PersistProgress::default());
    let last_row: i64 = connection
        .query_row("SELECT COALESCE(MAX(id), 0) FROM history", [], |row| {
            row.get(0)
        })
        .context("reading the history high-water mark")?;
    progress
        .last_row
        .store(u64::try_from(last_row).unwrap_or(0), Ordering::SeqCst);

    let (tx, rx) = mpsc::unbounded_channel();
    let writer_progress = progress.clone();
    thread::Builder::new()
        .name("ferrixd-persist".to_owned())
        .spawn(move || {
            // Mark the writer as stopped however it ends (a closed queue or a
            // panic), so a drain or backup cannot mistake its silence for
            // "nothing left to write".
            struct Stopped<'a>(&'a PersistProgress);
            impl Drop for Stopped<'_> {
                fn drop(&mut self) {
                    self.0.writer_stopped.store(true, Ordering::SeqCst);
                }
            }
            let _stopped = Stopped(&writer_progress);
            writer_loop(connection, rx, &writer_progress);
        })
        .context("spawning persistence thread")?;

    Ok((loaded, PersistSink::new(tx, progress)))
}

/// The full-text index behind `SEARCH` (soju.im/search): an external-content
/// FTS5 table over `history.body`, kept in step by triggers, so every write
/// path (store, redaction, pruning, rename) maintains it without extra code.
/// A database from before 1.4 is indexed once, on first open.
fn ensure_search_index(connection: &Connection) -> rusqlite::Result<()> {
    let existed: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'history_fts')",
        [],
        |row| row.get(0),
    )?;
    connection.execute_batch(
        "CREATE VIRTUAL TABLE IF NOT EXISTS history_fts USING fts5(
            body, content='history', content_rowid='id',
            tokenize='unicode61 remove_diacritics 2'
         );
         CREATE TRIGGER IF NOT EXISTS history_fts_insert AFTER INSERT ON history BEGIN
            INSERT INTO history_fts(rowid, body) VALUES (new.id, new.body);
         END;
         CREATE TRIGGER IF NOT EXISTS history_fts_delete AFTER DELETE ON history BEGIN
            INSERT INTO history_fts(history_fts, rowid, body) VALUES ('delete', old.id, old.body);
         END;
         CREATE TRIGGER IF NOT EXISTS history_fts_update AFTER UPDATE OF body ON history BEGIN
            INSERT INTO history_fts(history_fts, rowid, body) VALUES ('delete', old.id, old.body);
            INSERT INTO history_fts(rowid, body) VALUES (new.id, new.body);
         END;
         CREATE INDEX IF NOT EXISTS idx_history_time ON history(time_ms);",
    )?;
    if !existed {
        connection.execute(
            "INSERT INTO history_fts(history_fts) VALUES ('rebuild')",
            [],
        )?;
    }
    Ok(())
}

fn load(connection: &Connection, load_limit: usize) -> Result<Loaded> {
    let mut stmt = connection.prepare(
        "SELECT folded, msgid, time_ms, source, account, kind, target, body
         FROM history ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![load_limit as i64], |row| {
        let folded: String = row.get(0)?;
        let message = StoredMessage {
            msgid: row.get(1)?,
            time_ms: row.get::<_, i64>(2)? as u64,
            source: row.get(3)?,
            account: row.get(4)?,
            kind: kind_from_i64(row.get(5)?),
            target: row.get(6)?,
            text: row.get(7)?,
        };
        Ok((folded, message))
    })?;

    let mut messages: Vec<(String, Arc<StoredMessage>)> = Vec::new();
    let mut max_counter: u64 = 0;
    for row in rows {
        let (folded, message) = row?;
        // A minted msgid is `<sid>-<hex counter>` (bare hex in old databases);
        // ids from other servers simply fail to parse and are skipped.
        let counter_part = message.msgid.rsplit('-').next().unwrap_or("");
        if let Ok(counter) = u64::from_str_radix(counter_part, 16) {
            max_counter = max_counter.max(counter);
        }
        messages.push((folded, Arc::new(message)));
    }
    messages.reverse(); // oldest-first
    Ok(Loaded {
        messages,
        next_id: max_counter + 1,
    })
}

fn writer_loop(
    connection: Connection,
    mut rx: mpsc::UnboundedReceiver<PersistItem>,
    progress: &PersistProgress,
) {
    // Targets whose last erasure failed: rows of an earlier channel are
    // still stored under them (see `PersistOp::Rename`'s fence).
    let mut stuck: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Renames whose re-key failed (old → new name): the rows are still
    // under the old name but belong to the renamed channel, so an erasure
    // of the old name (a new channel created there) moves them first.
    let mut unmoved: HashMap<String, String> = HashMap::new();
    // Erasures whose batch failed for good, retried until they commit.
    let mut deferred: Vec<DeferredErase> = Vec::new();
    let mut next_retry = std::time::Instant::now();
    loop {
        // While erasures wait, the writer wakes now and then to retry them
        // (an idle queue would otherwise never bring them back).
        let first = if deferred.is_empty() {
            rx.blocking_recv()
        } else {
            loop {
                if std::time::Instant::now() >= next_retry {
                    retry_deferred(&connection, &mut deferred, &mut stuck, &mut unmoved);
                    next_retry = std::time::Instant::now() + ERASE_RETRY;
                    if deferred.is_empty() {
                        break rx.blocking_recv();
                    }
                }
                match rx.try_recv() {
                    Ok(item) => break Some(item),
                    Err(mpsc::error::TryRecvError::Disconnected) => break None,
                    Err(mpsc::error::TryRecvError::Empty) => {
                        thread::sleep(Duration::from_millis(250));
                    }
                }
            }
        };
        let Some(first) = first else { break };
        let mut batch = vec![first];
        while batch.len() < BATCH {
            match rx.try_recv() {
                Ok(item) => batch.push(item),
                Err(_) => break,
            }
        }
        let ops = batch
            .iter()
            .filter(|op| !matches!(op, PersistOp::Flush(_)))
            .count() as u64;
        let committed = write_with_retry(&connection, &batch, &unmoved, &deferred, progress);
        settle_deferred(&batch, committed.is_ok(), &mut deferred, progress, &unmoved);
        settle_erasures(&batch, committed.is_ok(), &mut stuck);
        settle_renames(&batch, committed.is_ok(), &mut unmoved);
        match committed {
            Ok(last_row) => {
                if let Some(row) = last_row {
                    progress.last_row.fetch_max(row, Ordering::SeqCst);
                }
                progress.committed.fetch_add(ops, Ordering::SeqCst);
            }
            Err(err) => {
                warn!(%err, ops, "history persistence write failed; giving up on this batch");
                progress.failed.fetch_add(ops, Ordering::SeqCst);
            }
        }
        // Release any shutdown barrier in this batch only once the rows that
        // preceded it are committed.
        for op in batch {
            if let PersistOp::Flush(ack) = op {
                let _ = ack.send(());
            }
        }
    }
}

/// How often an erasure whose batch failed is tried again.
const ERASE_RETRY: Duration = Duration::from_secs(30);

/// An erasure whose batch failed after its retries: the rows of the earlier
/// channel are still stored. Retried until it commits, and only over the
/// rows that were committed before it failed (`id <= upto`; ids are never
/// reused), so it cannot delete what a new channel of the name wrote since.
#[derive(Debug)]
struct DeferredErase {
    folded: String,
    upto: u64,
    /// The fences that wait for it: its own erasure's, and the fence of
    /// each rename that moved its rows to a new name meanwhile. Each is
    /// cleared only if no newer erasure of that name took its place.
    fences: Vec<(crate::history::ErasePending, String, u64)>,
    /// Whether a failed rename *from* this name came before the erasure
    /// (its rows up to `upto` then belong to the renamed channel and move
    /// on); a failed rename made after the erasure leaves the rows up to
    /// `upto` to be deleted, and only later ones move.
    moved_out: bool,
    /// Names whose failed rename *into* this one came before the erasure:
    /// their rows belonged to the erased channel. A failed rename into it
    /// made after the erasure (the destination cleanup of that very
    /// rename, say) moves the renamed channel's backlog, which stays.
    moved_in: Vec<String>,
}

/// Keep the erasures of a failed batch for later; a committed batch makes
/// a deferred erasure of a name it erased itself unneeded, and one of a
/// name it renamed follows the rows to the new name.
fn settle_deferred(
    batch: &[PersistItem],
    committed: bool,
    deferred: &mut Vec<DeferredErase>,
    progress: &PersistProgress,
    unmoved: &HashMap<String, String>,
) {
    // The failed renames as each operation of a failed batch saw them (as
    // `settle_renames` will record them): what came before an erasure.
    let mut seen = if committed {
        HashMap::new()
    } else {
        unmoved.clone()
    };
    // The fences of failed renames that moved rows of an erasure still
    // pending: released by the recovery that finishes both.
    let mut rename_fences = Vec::new();
    for op in batch {
        match op {
            PersistOp::Rename { old, new, fence } if !committed => {
                if let Some((map, seq)) = fence {
                    rename_fences.push((old.clone(), new.clone(), map.clone(), *seq));
                }
                for target in seen.values_mut() {
                    if target == old {
                        new.clone_into(target);
                    }
                }
                seen.insert(old.clone(), new.clone());
            }
            PersistOp::EraseTarget { folded, pending } if !committed => {
                deferred.push(DeferredErase {
                    folded: folded.clone(),
                    upto: progress.last_row.load(Ordering::SeqCst),
                    fences: pending
                        .iter()
                        .map(|(map, seq)| (map.clone(), folded.clone(), *seq))
                        .collect(),
                    moved_out: seen.contains_key(folded),
                    moved_in: seen
                        .iter()
                        .filter(|(_, new)| *new == folded)
                        .map(|(old, _)| old.clone())
                        .collect(),
                });
            }
            PersistOp::EraseTarget { folded, .. } => {
                // The newer erasure removed these rows too: release the
                // fences the deferred one held (a newer mark stays).
                deferred.retain(|d| {
                    if d.folded != *folded {
                        return true;
                    }
                    for (map, name, seq) in &d.fences {
                        crate::history::erase_committed(map, name, *seq);
                    }
                    false
                });
            }
            PersistOp::Rename { old, new, fence } if committed => {
                // A deferred erasure of the destination ran with the rename
                // (see `write_batch`): done, its fences released.
                deferred.retain(|d| {
                    if d.folded != *new {
                        return true;
                    }
                    for (map, name, seq) in &d.fences {
                        crate::history::erase_committed(map, name, *seq);
                    }
                    false
                });
                for d in deferred.iter_mut().filter(|d| d.folded == *old) {
                    new.clone_into(&mut d.folded);
                    // The new name is fenced until the moved rows are gone.
                    if let Some((map, seq)) = fence {
                        d.fences.push((map.clone(), new.clone(), *seq));
                    }
                }
            }
            _ => {}
        }
    }
    // A failed rename's fence rides on the deferred erasure of its source
    // (or else of its destination): `retry_deferred` settles the two, and
    // the re-key between them, in one commit, and releases it only then
    // (by exact sequence, so a newer erasure's mark stays). Without either
    // it stays (fail closed) until an erasure of the new name commits.
    for (old, new, map, seq) in rename_fences {
        let at = deferred
            .iter()
            .position(|d| d.folded == old)
            .or_else(|| deferred.iter().position(|d| d.folded == new));
        if let Some(i) = at {
            deferred[i].fences.push((map, new, seq));
        }
    }
}

/// How long one sweep of deferred erasures may take before the writer
/// returns to its queue (the rest wait for the next sweep), and how long
/// each attempt waits for a lock held by another connection.
const RETRY_SWEEP_BUDGET: Duration = Duration::from_millis(500);
const RETRY_BUSY_TIMEOUT: Duration = Duration::from_millis(100);

/// Try the deferred erasures again, each in its own transaction; one that
/// commits settles like a committed erasure (see [`settle_erasures`]).
/// Each attempt waits only briefly for a lock, and the sweep stops after
/// [`RETRY_SWEEP_BUDGET`], so a busy database cannot hold queued writes
/// and flush barriers back for long; entries not tried (or failed) keep
/// their fences for the next sweep.
fn retry_deferred(
    connection: &Connection,
    deferred: &mut Vec<DeferredErase>,
    stuck: &mut std::collections::HashSet<String>,
    unmoved: &mut HashMap<String, String>,
) {
    let _ = connection.busy_timeout(RETRY_BUSY_TIMEOUT);
    let started = std::time::Instant::now();
    let mut kept = Vec::new();
    let mut queue: std::collections::VecDeque<DeferredErase> = deferred.drain(..).collect();
    while let Some(first) = queue.pop_front() {
        if started.elapsed() >= RETRY_SWEEP_BUDGET {
            kept.push(first);
            continue;
        }
        // Erasures linked by a failed rename (source and destination) are
        // settled together: every cutoff is applied before any row moves,
        // so no retry deletes rows another one just moved to its name.
        let mut group = vec![first];
        loop {
            let linked = queue.iter().position(|e| {
                group.iter().any(|g| {
                    unmoved.get(&g.folded) == Some(&e.folded)
                        || unmoved.get(&e.folded) == Some(&g.folded)
                })
            });
            match linked.and_then(|i| queue.remove(i)) {
                Some(e) => group.push(e),
                None => break,
            }
        }
        let names: Vec<String> = group.iter().map(|g| g.folded.clone()).collect();
        // Renames into a name made after its erasure: their re-key is
        // completed here, never deleted (a source in the group moves by
        // its own range instead).
        let later_in: Vec<Vec<String>> = group
            .iter()
            .map(|g| {
                unmoved
                    .iter()
                    .filter(|(old, new)| {
                        **new == g.folded && !g.moved_in.contains(old) && !names.contains(old)
                    })
                    .map(|(old, _)| old.clone())
                    .collect()
            })
            .collect();
        let targets: Vec<Option<String>> = group
            .iter()
            .map(|g| unmoved.get(&g.folded).cloned())
            .collect();
        let erased = (|| -> rusqlite::Result<()> {
            let tx = connection.unchecked_transaction()?;
            // First every cutoff: what each erased channel left is deleted.
            for (g, target) in group.iter().zip(&targets) {
                let upto = i64::try_from(g.upto).unwrap_or(i64::MAX);
                // Rows up to a rename that came before the erasure belong
                // to the renamed channel: they move below, not deleted.
                if !(target.is_some() && g.moved_out) {
                    tx.execute(
                        "DELETE FROM history WHERE folded = ?1 AND id <= ?2",
                        params![g.folded, upto],
                    )?;
                }
                for old in &g.moved_in {
                    if unmoved.get(old) == Some(&g.folded) {
                        tx.execute(
                            "DELETE FROM history WHERE folded = ?1 AND id <= ?2",
                            params![old, upto],
                        )?;
                    }
                }
            }
            // Then the moves: up to the erasure the rows belong to the
            // renamed channel only if its rename came first; after it,
            // they do anyway.
            for (g, target) in group.iter().zip(&targets) {
                let Some(new) = target else { continue };
                let upto = i64::try_from(g.upto).unwrap_or(i64::MAX);
                let (lo, hi) = if g.moved_out {
                    (i64::MIN, upto)
                } else {
                    (upto, i64::MAX)
                };
                tx.execute(
                    "UPDATE history SET folded = ?2 WHERE folded = ?1 AND id > ?3 AND id <= ?4",
                    params![g.folded, new, lo, hi],
                )?;
            }
            // With the predecessor's rows gone, the renamed channel's
            // backlog takes the name: all in one commit.
            for (g, olds) in group.iter().zip(&later_in) {
                for old in olds {
                    tx.execute(
                        "UPDATE history SET folded = ?2 WHERE folded = ?1",
                        params![old, g.folded],
                    )?;
                }
            }
            tx.commit()
        })();
        match erased {
            Ok(()) => {
                for ((g, target), olds) in group.iter().zip(&targets).zip(&later_in) {
                    stuck.remove(&g.folded);
                    for (pending, name, seq) in &g.fences {
                        crate::history::erase_committed(pending, name, *seq);
                    }
                    if target.is_some() {
                        unmoved.remove(&g.folded);
                    }
                    for old in g.moved_in.iter().chain(olds) {
                        unmoved.remove_entry(old);
                    }
                }
            }
            Err(err) => {
                warn!(%err, targets = ?names, "history erasure still failing; will retry");
                kept.extend(group);
            }
        }
    }
    *deferred = kept;
    let _ = connection.busy_timeout(BUSY_TIMEOUT);
}

/// After a batch commits (or fails), clear the marks of erasures that are
/// done, so SEARCH may read the target again; a failed one stays pending
/// (fail closed). A rename moves rows of an earlier channel whose erasure
/// failed: its new name stays marked until an erasure of it commits.
fn settle_erasures(
    batch: &[PersistItem],
    committed: bool,
    stuck: &mut std::collections::HashSet<String>,
) {
    for op in batch {
        match op {
            PersistOp::EraseTarget { folded, pending } => {
                if committed {
                    stuck.remove(folded);
                    if let Some((pending, seq)) = pending {
                        crate::history::erase_committed(pending, folded, *seq);
                    }
                } else {
                    stuck.insert(folded.clone());
                }
            }
            PersistOp::Rename { old, new, fence } if committed => {
                if stuck.remove(old) {
                    stuck.insert(new.clone());
                } else if let Some((pending, seq)) = fence {
                    crate::history::erase_committed(pending, new, *seq);
                }
            }
            _ => {}
        }
    }
}

/// Track renames whose re-key did not commit (see `writer_loop`): a failed
/// batch leaves its renames pending; a committed one resolves the erasures
/// that moved them and follows later renames of the new name.
fn settle_renames(batch: &[PersistItem], committed: bool, unmoved: &mut HashMap<String, String>) {
    for op in batch {
        match op {
            PersistOp::Rename { old, new, .. } => {
                // Rows left for `old` by an earlier failed rename belong to
                // the channel now named `new`, whether or not this rename
                // committed.
                for target in unmoved.values_mut() {
                    if target == old {
                        new.clone_into(target);
                    }
                }
                if !committed {
                    unmoved.insert(old.clone(), new.clone());
                }
            }
            PersistOp::EraseTarget { folded, .. } if committed => {
                unmoved.remove(folded);
                unmoved.retain(|_, new| new != folded);
            }
            _ => {}
        }
    }
}

/// Commit a batch, retrying with back-off while the database is locked or
/// briefly unavailable. Returns the row id of the last message inserted.
fn write_with_retry(
    connection: &Connection,
    batch: &[PersistItem],
    unmoved: &HashMap<String, String>,
    deferred: &[DeferredErase],
    progress: &PersistProgress,
) -> rusqlite::Result<Option<u64>> {
    let mut attempt = 0;
    loop {
        match write_batch(connection, batch, unmoved, deferred) {
            Ok(row) => {
                progress.retrying.store(false, Ordering::SeqCst);
                return Ok(row);
            }
            Err(err) => {
                let delay = RETRY_BACKOFF_MS
                    .get(attempt)
                    .copied()
                    .filter(|_| is_transient(&err));
                let Some(delay) = delay else {
                    progress.retrying.store(false, Ordering::SeqCst);
                    return Err(err);
                };
                progress.retrying.store(true, Ordering::SeqCst);
                warn!(%err, attempt, retry_in_ms = delay, "history persistence write failed; retrying");
                thread::sleep(Duration::from_millis(delay));
                attempt += 1;
            }
        }
    }
}

/// Errors worth waiting out (another connection holds the lock, or the
/// disk is briefly full or failing); anything else — a corrupt file, a
/// schema problem — fails the same way on every attempt.
fn is_transient(err: &rusqlite::Error) -> bool {
    use rusqlite::ErrorCode;
    matches!(
        err.sqlite_error_code(),
        Some(
            ErrorCode::DatabaseBusy
                | ErrorCode::DatabaseLocked
                | ErrorCode::SystemIoFailure
                | ErrorCode::DiskFull
                | ErrorCode::CannotOpen
        )
    )
}

fn write_batch(
    connection: &Connection,
    batch: &[PersistItem],
    unmoved: &HashMap<String, String>,
    deferred: &[DeferredErase],
) -> rusqlite::Result<Option<u64>> {
    let mut last_row = None;
    // Advanced after each operation, as a committed batch settles it, so a
    // later erasure in the same batch sees what an earlier one resolved
    // (a second erasure of a name is the new lifetime's). Dropped with the
    // transaction; the writer publishes its own copy only after a commit.
    let mut unmoved = unmoved.clone();
    let tx = connection.unchecked_transaction()?;
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO history (folded, msgid, time_ms, source, account, kind, target, body)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for op in batch {
            match op {
                PersistOp::Store(folded, message) => {
                    insert.execute(params![
                        folded,
                        message.msgid,
                        message.time_ms as i64,
                        message.source,
                        message.account,
                        kind_to_i64(message.kind),
                        message.target,
                        message.text,
                    ])?;
                    last_row = u64::try_from(tx.last_insert_rowid()).ok();
                }
                PersistOp::Delete { folded, msgid } => {
                    // The message, and the lines of the batch it names that
                    // were stored one by one (`<msgid>/<n>`; no other
                    // msgid holds a `/`).
                    let lines = format!("{msgid}/");
                    tx.prepare_cached(
                        "DELETE FROM history WHERE folded = ?1
                         AND (msgid = ?2 OR substr(msgid, 1, ?3) = ?4)",
                    )?
                    .execute(params![
                        folded,
                        msgid,
                        i64::try_from(lines.chars().count()).unwrap_or(i64::MAX),
                        lines
                    ])?;
                }
                PersistOp::Rename { old, new, .. } => {
                    // A deferred erasure of the destination (its earlier
                    // channel's rows) runs first, in the same commit: once
                    // the backlog moved in, the two can no longer be told
                    // apart (ids are not a boundary for moved rows).
                    for d in deferred.iter().filter(|d| d.folded == *new) {
                        let upto = i64::try_from(d.upto).unwrap_or(i64::MAX);
                        tx.prepare_cached("DELETE FROM history WHERE folded = ?1 AND id <= ?2")?
                            .execute(params![new, upto])?;
                        for gone in d.moved_in.iter().filter(|o| unmoved.get(*o) == Some(new)) {
                            tx.prepare_cached(
                                "DELETE FROM history WHERE folded = ?1 AND id <= ?2",
                            )?
                            .execute(params![gone, upto])?;
                        }
                    }
                    tx.prepare_cached("UPDATE history SET folded = ?2 WHERE folded = ?1")?
                        .execute(params![old, new])?;
                }
                PersistOp::EraseTarget { folded, .. } => {
                    // Rows a failed rename left behind are the renamed
                    // channel's: move them now instead of erasing them.
                    if let Some(new) = unmoved.get(folded) {
                        tx.prepare_cached("UPDATE history SET folded = ?2 WHERE folded = ?1")?
                            .execute(params![folded, new])?;
                    }
                    tx.prepare_cached("DELETE FROM history WHERE folded = ?1")?
                        .execute(params![folded])?;
                    // Rows a failed rename left for this name belong to the
                    // channel being erased, not to a later one of the name:
                    // they go too.
                    for (old, _) in unmoved.iter().filter(|(_, new)| *new == folded) {
                        tx.prepare_cached("DELETE FROM history WHERE folded = ?1")?
                            .execute(params![old])?;
                    }
                }
                PersistOp::EraseAccountDms { account } => {
                    tx.prepare_cached(
                        "DELETE FROM history WHERE lower(account) = lower(?1)
                           AND substr(folded, 1, 4) = '@dm' || char(0)",
                    )?
                    .execute(params![account])?;
                }
                // Acknowledged by the caller after this transaction commits.
                PersistOp::Flush(_) => {}
            }
            settle_renames(std::slice::from_ref(op), true, &mut unmoved);
        }
    }
    tx.commit()?;
    Ok(last_row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::ErasePending;

    fn erase(map: &ErasePending, folded: &str, seq: u64) -> PersistOp {
        map.insert(folded.to_owned(), seq);
        PersistOp::EraseTarget {
            folded: folded.to_owned(),
            pending: Some((map.clone(), seq)),
        }
    }

    fn rename(map: &ErasePending, old: &str, new: &str, seq: u64) -> PersistOp {
        map.insert(new.to_owned(), seq);
        PersistOp::Rename {
            old: old.to_owned(),
            new: new.to_owned(),
            fence: Some((map.clone(), seq)),
        }
    }

    #[test]
    fn a_rename_behind_a_committed_erasure_clears_its_fence() {
        let map = ErasePending::default();
        let mut stuck = std::collections::HashSet::new();
        let batch = [erase(&map, "#a", 1), rename(&map, "#a", "#b", 2)];
        settle_erasures(&batch, true, &mut stuck);
        assert!(!map.contains_key("#a"));
        assert!(!map.contains_key("#b"), "the moved name is readable again");
    }

    #[test]
    fn a_rename_behind_a_failed_erasure_keeps_its_fence_until_an_erasure_commits() {
        let map = ErasePending::default();
        let mut stuck = std::collections::HashSet::new();
        settle_erasures(&[erase(&map, "#a", 1)], false, &mut stuck);
        settle_erasures(&[rename(&map, "#a", "#b", 2)], true, &mut stuck);
        assert!(map.contains_key("#b"), "old rows moved under the new name");
        settle_erasures(&[erase(&map, "#b", 3)], true, &mut stuck);
        assert!(!map.contains_key("#b"));
        assert!(stuck.is_empty());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn an_erasure_moves_rows_a_failed_rename_left_behind() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE history (id INTEGER PRIMARY KEY, folded TEXT, msgid TEXT,
                 time_ms INTEGER, source TEXT, account TEXT, kind INTEGER, target TEXT, body TEXT);
                 INSERT INTO history (folded, msgid, time_ms, source, kind, target, body)
                 VALUES ('#a', 'm1', 1, 'x', 0, '#a', 'hi');",
            )
            .unwrap();
        let mut unmoved = HashMap::new();
        let rename = PersistOp::Rename {
            old: "#a".to_owned(),
            new: "#b".to_owned(),
            fence: None,
        };
        // The rename's batch failed: its rows are still under #a.
        settle_renames(&[rename], false, &mut unmoved);
        let erase = PersistOp::EraseTarget {
            folded: "#a".to_owned(),
            pending: None,
        };
        write_batch(&connection, std::slice::from_ref(&erase), &unmoved, &[]).unwrap();
        settle_renames(&[erase], true, &mut unmoved);
        let rows = |name: &str| -> i64 {
            connection
                .query_row(
                    "SELECT COUNT(*) FROM history WHERE folded = ?1",
                    [name],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(
            (rows("#a"), rows("#b")),
            (0, 1),
            "the renamed channel keeps its backlog"
        );
        assert!(unmoved.is_empty());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn erasing_a_rename_target_drops_the_rows_the_rename_left_behind() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE history (id INTEGER PRIMARY KEY, folded TEXT, msgid TEXT,
                 time_ms INTEGER, source TEXT, account TEXT, kind INTEGER, target TEXT, body TEXT);
                 INSERT INTO history (folded, msgid, time_ms, source, kind, target, body)
                 VALUES ('#a', 'm1', 1, 'x', 0, '#a', 'hi');",
            )
            .unwrap();
        let mut unmoved = HashMap::new();
        let rename = PersistOp::Rename {
            old: "#a".to_owned(),
            new: "#b".to_owned(),
            fence: None,
        };
        settle_renames(&[rename], false, &mut unmoved);
        // The renamed channel ends; a new #b must not inherit its rows when
        // #a is erased later.
        let erase_b = PersistOp::EraseTarget {
            folded: "#b".to_owned(),
            pending: None,
        };
        write_batch(&connection, std::slice::from_ref(&erase_b), &unmoved, &[]).unwrap();
        settle_renames(&[erase_b], true, &mut unmoved);
        assert!(unmoved.is_empty());
        let erase_a = PersistOp::EraseTarget {
            folded: "#a".to_owned(),
            pending: None,
        };
        write_batch(&connection, std::slice::from_ref(&erase_a), &unmoved, &[]).unwrap();
        let total: i64 = connection
            .query_row("SELECT COUNT(*) FROM history", [], |r| r.get(0))
            .unwrap();
        assert_eq!(total, 0);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_second_erasure_in_one_batch_erases_the_new_lifetime() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE history (id INTEGER PRIMARY KEY, folded TEXT, msgid TEXT,
                 time_ms INTEGER, source TEXT, account TEXT, kind INTEGER, target TEXT, body TEXT);
                 INSERT INTO history (folded, msgid, time_ms, source, kind, target, body)
                 VALUES ('#a', 'm1', 1, 'x', 0, '#a', 'old');",
            )
            .unwrap();
        let mut unmoved = HashMap::new();
        let rename = PersistOp::Rename {
            old: "#a".to_owned(),
            new: "#b".to_owned(),
            fence: None,
        };
        settle_renames(&[rename], false, &mut unmoved);
        let erase = || PersistOp::EraseTarget {
            folded: "#a".to_owned(),
            pending: None,
        };
        let store = PersistOp::Store(
            "#a".to_owned(),
            std::sync::Arc::new(crate::history::StoredMessage {
                msgid: "m2".to_owned(),
                time_ms: 2,
                source: "x".to_owned(),
                account: None,
                kind: crate::history::MessageKind::PrivMsg,
                target: "#a".to_owned(),
                text: "new".to_owned(),
            }),
        );
        // The first erasure moves the renamed backlog; the second ends the
        // new #a, whose message must not move to #b.
        write_batch(&connection, &[erase(), store, erase()], &unmoved, &[]).unwrap();
        let rows = |name: &str| -> i64 {
            connection
                .query_row(
                    "SELECT COUNT(*) FROM history WHERE folded = ?1",
                    [name],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!((rows("#a"), rows("#b")), (0, 1));
    }

    #[allow(clippy::unwrap_used)]
    fn history_with(rows: &[(&str, &str)]) -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE history (id INTEGER PRIMARY KEY AUTOINCREMENT, folded TEXT, msgid TEXT,
                 time_ms INTEGER, source TEXT, account TEXT, kind INTEGER, target TEXT, body TEXT);",
            )
            .unwrap();
        for (folded, msgid) in rows {
            connection
                .execute(
                    "INSERT INTO history (folded, msgid, time_ms, source, kind, target, body)
                     VALUES (?1, ?2, 1, 'x', 0, ?1, 'hi')",
                    params![folded, msgid],
                )
                .unwrap();
        }
        connection
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_delete_takes_the_lines_its_batch_stored_one_by_one() {
        let connection = history_with(&[
            ("#a", "B"),
            ("#a", "B/1"),
            ("#a", "B/2c"),
            ("#a", "BX/1"),
            ("#b", "B/1"),
        ]);
        let delete = PersistOp::Delete {
            folded: "#a".to_owned(),
            msgid: "B".to_owned(),
        };
        write_batch(&connection, &[delete], &HashMap::new(), &[]).unwrap();
        let left: Vec<String> = connection
            .prepare("SELECT folded || ' ' || msgid FROM history ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(left, ["#a BX/1", "#b B/1"]);
    }

    #[allow(clippy::unwrap_used)]
    fn count(connection: &Connection, name: &str) -> i64 {
        connection
            .query_row(
                "SELECT COUNT(*) FROM history WHERE folded = ?1",
                [name],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_chain_of_failed_renames_keeps_the_backlog_with_the_last_name() {
        let connection = history_with(&[("#a", "m1")]);
        let mut unmoved = HashMap::new();
        let rename = |old: &str, new: &str| PersistOp::Rename {
            old: old.to_owned(),
            new: new.to_owned(),
            fence: None,
        };
        // #a → #b and then #b → #c both fail: the rows under #a are #c's.
        settle_renames(&[rename("#a", "#b")], false, &mut unmoved);
        settle_renames(&[rename("#b", "#c")], false, &mut unmoved);
        assert_eq!(unmoved.get("#a").map(String::as_str), Some("#c"));
        // A new #a is created: its erasure moves the backlog to #c, not #b.
        let erase = PersistOp::EraseTarget {
            folded: "#a".to_owned(),
            pending: None,
        };
        write_batch(&connection, std::slice::from_ref(&erase), &unmoved, &[]).unwrap();
        assert_eq!(
            (
                count(&connection, "#a"),
                count(&connection, "#b"),
                count(&connection, "#c")
            ),
            (0, 0, 1)
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_failed_erasure_is_retried_without_touching_the_new_lifetime() {
        let connection = history_with(&[("#a", "old")]);
        let progress = PersistProgress::default();
        progress.last_row.store(1, Ordering::SeqCst);
        let pending = ErasePending::default();
        let op = erase(&pending, "#a", 1);
        let (mut deferred, mut stuck, mut unmoved) =
            (Vec::new(), Default::default(), HashMap::new());
        // The erasure's batch failed for good.
        settle_deferred(
            std::slice::from_ref(&op),
            false,
            &mut deferred,
            &progress,
            &unmoved,
        );
        settle_erasures(std::slice::from_ref(&op), false, &mut stuck);
        assert_eq!(deferred.len(), 1);
        // The new channel writes meanwhile.
        connection
            .execute(
                "INSERT INTO history (folded, msgid, time_ms, source, kind, target, body)
                 VALUES ('#a', 'new', 2, 'x', 0, '#a', 'hi')",
                [],
            )
            .unwrap();
        retry_deferred(&connection, &mut deferred, &mut stuck, &mut unmoved);
        assert!(deferred.is_empty() && stuck.is_empty());
        assert!(!pending.contains_key("#a"), "the fence clears");
        let left: String = connection
            .query_row("SELECT msgid FROM history", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, "new");
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_retried_erasure_clears_the_fence_of_a_rename_made_meanwhile() {
        let connection = history_with(&[("#a", "old")]);
        let progress = PersistProgress::default();
        progress.last_row.store(1, Ordering::SeqCst);
        let pending = ErasePending::default();
        let op = erase(&pending, "#a", 1);
        let (mut deferred, mut stuck, mut unmoved) =
            (Vec::new(), Default::default(), HashMap::new());
        settle_deferred(
            std::slice::from_ref(&op),
            false,
            &mut deferred,
            &progress,
            &unmoved,
        );
        settle_erasures(std::slice::from_ref(&op), false, &mut stuck);
        // A linked server renames #a to #b before the store recovers.
        let moved = rename(&pending, "#a", "#b", 2);
        write_batch(&connection, std::slice::from_ref(&moved), &unmoved, &[]).unwrap();
        settle_deferred(
            std::slice::from_ref(&moved),
            true,
            &mut deferred,
            &progress,
            &unmoved,
        );
        settle_erasures(std::slice::from_ref(&moved), true, &mut stuck);
        assert!(pending.contains_key("#b"), "fenced while the rows wait");
        retry_deferred(&connection, &mut deferred, &mut stuck, &mut unmoved);
        assert!(deferred.is_empty());
        assert!(pending.is_empty(), "both fences clear: {pending:?}");
        assert_eq!(count(&connection, "#b"), 0);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_newer_erasure_releases_the_fences_of_a_deferred_one() {
        let connection = history_with(&[("#a", "old")]);
        let progress = PersistProgress::default();
        progress.last_row.store(1, Ordering::SeqCst);
        let pending = ErasePending::default();
        let op = erase(&pending, "#a", 1);
        let (mut deferred, mut stuck, unmoved) = (Vec::new(), Default::default(), HashMap::new());
        settle_deferred(
            std::slice::from_ref(&op),
            false,
            &mut deferred,
            &progress,
            &unmoved,
        );
        settle_erasures(std::slice::from_ref(&op), false, &mut stuck);
        let moved = rename(&pending, "#a", "#b", 2);
        write_batch(&connection, std::slice::from_ref(&moved), &unmoved, &[]).unwrap();
        settle_deferred(
            std::slice::from_ref(&moved),
            true,
            &mut deferred,
            &progress,
            &unmoved,
        );
        settle_erasures(std::slice::from_ref(&moved), true, &mut stuck);
        // A newer erasure of #a is queued meanwhile; its mark must stay.
        pending.insert("#a".to_owned(), 4);
        // A later erasure of #b commits before the retry.
        let later = erase(&pending, "#b", 3);
        write_batch(&connection, std::slice::from_ref(&later), &unmoved, &[]).unwrap();
        settle_deferred(
            std::slice::from_ref(&later),
            true,
            &mut deferred,
            &progress,
            &unmoved,
        );
        settle_erasures(std::slice::from_ref(&later), true, &mut stuck);
        assert!(deferred.is_empty());
        assert!(!pending.contains_key("#b"), "no stale fence: {pending:?}");
        assert_eq!(pending.get("#a").map(|v| *v), Some(4), "newer mark kept");
        assert_eq!(count(&connection, "#b"), 0);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_failed_destination_cleanup_never_deletes_the_renamed_backlog() {
        // #b's earlier channel left a row; #a's backlog is renamed onto #b.
        let failed_together = || {
            let connection = history_with(&[("#b", "old"), ("#a", "backlog")]);
            let progress = PersistProgress::default();
            progress.last_row.store(2, Ordering::SeqCst);
            (connection, progress)
        };
        // Cleanup and re-key fail in one batch, then the retry succeeds.
        let (connection, progress) = failed_together();
        let pending = ErasePending::default();
        let batch = [erase(&pending, "#b", 1), rename(&pending, "#a", "#b", 2)];
        let (mut deferred, mut stuck, mut unmoved) =
            (Vec::new(), Default::default(), HashMap::new());
        settle_deferred(&batch, false, &mut deferred, &progress, &unmoved);
        settle_erasures(&batch, false, &mut stuck);
        settle_renames(&batch, false, &mut unmoved);
        retry_deferred(&connection, &mut deferred, &mut stuck, &mut unmoved);
        assert!(deferred.is_empty() && unmoved.is_empty());
        assert_eq!((count(&connection, "#a"), count(&connection, "#b")), (0, 1));
        let kept: String = connection
            .query_row("SELECT msgid FROM history WHERE folded = '#b'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(kept, "backlog");
        // The failed rename's fence rode on the cleanup: released with it.
        assert!(!pending.contains_key("#b"));

        // Only the cleanup fails; the re-key commits in a later batch.
        let (connection, progress) = failed_together();
        let pending = ErasePending::default();
        let cleanup = erase(&pending, "#b", 1);
        let (mut deferred, mut stuck, mut unmoved) =
            (Vec::new(), Default::default(), HashMap::new());
        settle_deferred(
            std::slice::from_ref(&cleanup),
            false,
            &mut deferred,
            &progress,
            &unmoved,
        );
        settle_erasures(std::slice::from_ref(&cleanup), false, &mut stuck);
        let moved = rename(&pending, "#a", "#b", 2);
        write_batch(
            &connection,
            std::slice::from_ref(&moved),
            &unmoved,
            &deferred,
        )
        .unwrap();
        settle_deferred(
            std::slice::from_ref(&moved),
            true,
            &mut deferred,
            &progress,
            &unmoved,
        );
        settle_erasures(std::slice::from_ref(&moved), true, &mut stuck);
        settle_renames(std::slice::from_ref(&moved), true, &mut unmoved);
        assert!(deferred.is_empty(), "the cleanup ran with the rename");
        retry_deferred(&connection, &mut deferred, &mut stuck, &mut unmoved);
        let kept: String = connection
            .query_row("SELECT msgid FROM history WHERE folded = '#b'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!((count(&connection, "#b"), kept.as_str()), (1, "backlog"));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn linked_retries_apply_every_cutoff_before_moving_rows() {
        // #a's creation erasure failed at row 1; the live #a then wrote
        // row 2. The rename onto #b fails with #b's cleanup (cutoff 2).
        let connection = history_with(&[("#a", "old-a"), ("#a", "live-a")]);
        let progress = PersistProgress::default();
        let pending = ErasePending::default();
        let (mut deferred, mut stuck, mut unmoved) =
            (Vec::new(), Default::default(), HashMap::new());
        progress.last_row.store(1, Ordering::SeqCst);
        let first = [erase(&pending, "#a", 1)];
        settle_deferred(&first, false, &mut deferred, &progress, &unmoved);
        settle_erasures(&first, false, &mut stuck);
        settle_renames(&first, false, &mut unmoved);
        progress.last_row.store(2, Ordering::SeqCst);
        let second = [erase(&pending, "#b", 2), rename(&pending, "#a", "#b", 3)];
        settle_deferred(&second, false, &mut deferred, &progress, &unmoved);
        settle_erasures(&second, false, &mut stuck);
        settle_renames(&second, false, &mut unmoved);
        retry_deferred(&connection, &mut deferred, &mut stuck, &mut unmoved);
        assert!(deferred.is_empty() && unmoved.is_empty());
        // The old #a row is gone; the live one moved with the rename.
        let kept: Vec<(String, String)> = connection
            .prepare("SELECT folded, msgid FROM history ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(kept, [("#b".to_owned(), "live-a".to_owned())]);
        assert!(pending.is_empty(), "every fence released");
    }
}
