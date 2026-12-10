//! SQLite write-behind persistence for message history.
//!
//! Durability is kept off the hot path: [`crate::history::History::record`]
//! enqueues each message to an unbounded channel, and a dedicated OS thread
//! owns the SQLite connection and drains the queue in batched transactions.
//! On startup the most recent messages are loaded back into the in-memory ring.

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
    while let Some(first) = rx.blocking_recv() {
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
        let committed = write_with_retry(&connection, &batch, progress);
        settle_erasures(&batch, committed.is_ok(), &mut stuck);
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

/// Commit a batch, retrying with back-off while the database is locked or
/// briefly unavailable. Returns the row id of the last message inserted.
fn write_with_retry(
    connection: &Connection,
    batch: &[PersistItem],
    progress: &PersistProgress,
) -> rusqlite::Result<Option<u64>> {
    let mut attempt = 0;
    loop {
        match write_batch(connection, batch) {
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

fn write_batch(connection: &Connection, batch: &[PersistItem]) -> rusqlite::Result<Option<u64>> {
    let mut last_row = None;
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
                    tx.prepare_cached("DELETE FROM history WHERE folded = ?1 AND msgid = ?2")?
                        .execute(params![folded, msgid])?;
                }
                PersistOp::Rename { old, new, .. } => {
                    tx.prepare_cached("UPDATE history SET folded = ?2 WHERE folded = ?1")?
                        .execute(params![old, new])?;
                }
                PersistOp::EraseTarget { folded, .. } => {
                    tx.prepare_cached("DELETE FROM history WHERE folded = ?1")?
                        .execute(params![folded])?;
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
}
