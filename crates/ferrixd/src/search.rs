//! Server-side message search (`soju.im/search`) over the persisted history,
//! backed by the SQLite FTS5 index maintained in [`crate::persist`].
//!
//! The index is read through its own read-only connection (WAL lets it run
//! beside the write-behind writer). Every query is scoped in SQL to what the
//! caller may see — the channels it is in and its own direct-message
//! conversations — and the search text is turned into quoted FTS5 terms, so
//! user input can never be interpreted as FTS query syntax.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags, params_from_iter, types::Value};

use crate::history::StoredMessage;

/// A search request, already resolved to history keys.
#[derive(Debug, Clone, Default)]
pub struct Query {
    /// Folded history keys to search (channels and/or DM pair keys). Empty
    /// together with `dm_party = None` means "nothing visible".
    pub targets: Vec<String>,
    /// Also search every DM conversation this folded nick is a party of.
    pub dm_party: Option<String>,
    /// Only messages whose sender nick (case-insensitive) is this.
    pub from: Option<String>,
    /// Only messages strictly after this time (epoch ms).
    pub after_ms: Option<u64>,
    /// Only messages strictly before this time (epoch ms).
    pub before_ms: Option<u64>,
    /// Free text; every word must occur (prefix match on the last one).
    pub text: Option<String>,
    /// Maximum results.
    pub limit: usize,
}

/// The read side of the search index.
#[derive(Debug)]
pub struct SearchIndex {
    connection: Mutex<Connection>,
    max_results: usize,
}

impl SearchIndex {
    /// Open the history database read-only.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be opened.
    pub fn open(path: &Path, max_results: usize) -> Result<Arc<Self>> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("opening {} for search", path.display()))?;
        connection
            .busy_timeout(std::time::Duration::from_millis(250))
            .context("configuring the search connection")?;
        Ok(Arc::new(Self {
            connection: Mutex::new(connection),
            max_results: max_results.max(1),
        }))
    }

    /// The configured result cap.
    #[must_use]
    pub fn max_results(&self) -> usize {
        self.max_results
    }

    /// Run `query`, newest matches first, returned oldest-first.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails.
    pub fn search(&self, query: &Query) -> Result<Vec<StoredMessage>> {
        if query.targets.is_empty() && query.dm_party.is_none() {
            return Ok(Vec::new());
        }
        let mut sql = String::from(
            "SELECT h.msgid, h.time_ms, h.source, h.account, h.kind, h.target, h.body \
             FROM history h",
        );
        let mut args: Vec<Value> = Vec::new();
        let fts = query.text.as_deref().and_then(fts_expression);
        if fts.is_some() {
            sql.push_str(" JOIN history_fts f ON f.rowid = h.id");
        }
        // Only messages (PRIVMSG = 0, NOTICE = 1), never membership events.
        sql.push_str(" WHERE h.kind IN (0, 1)");
        // End-to-end encrypted bodies are ciphertext: never search results.
        sql.push_str(" AND substr(h.body, 1, 12) != 'ferrix-e2ee:'");
        if let Some(expr) = fts {
            sql.push_str(" AND history_fts MATCH ?");
            args.push(Value::Text(expr));
        }

        // Visibility scope.
        let mut scope: Vec<String> = Vec::new();
        if !query.targets.is_empty() {
            let marks = vec!["?"; query.targets.len()].join(", ");
            scope.push(format!("h.folded IN ({marks})"));
            args.extend(query.targets.iter().cloned().map(Value::Text));
        }
        if let Some(me) = &query.dm_party {
            // DM keys are `@dm\0<lo>\0<hi>`. SQLite's text functions stop at
            // NUL, so match byte-exactly as BLOBs: we are `lo` when the key
            // starts with `@dm\0me\0`, `hi` when it is a DM key ending `\0me`.
            let lo = format!("@dm\0{me}\0").into_bytes();
            let hi = format!("\0{me}").into_bytes();
            scope.push(format!(
                "substr(CAST(h.folded AS BLOB), 1, {}) = ? \
                 OR (substr(CAST(h.folded AS BLOB), 1, 4) = ? \
                     AND substr(CAST(h.folded AS BLOB), -{}) = ?)",
                lo.len(),
                hi.len()
            ));
            args.push(Value::Blob(lo));
            args.push(Value::Blob(b"@dm\0".to_vec()));
            args.push(Value::Blob(hi));
        }
        sql.push_str(&format!(" AND ({})", scope.join(" OR ")));

        if let Some(from) = &query.from {
            sql.push_str(
                " AND lower(substr(h.source, 1, instr(h.source || '!', '!') - 1)) = lower(?)",
            );
            args.push(Value::Text(from.clone()));
        }
        if let Some(after) = query.after_ms {
            sql.push_str(" AND h.time_ms > ?");
            args.push(Value::Integer(i64::try_from(after).unwrap_or(i64::MAX)));
        }
        if let Some(before) = query.before_ms {
            sql.push_str(" AND h.time_ms < ?");
            args.push(Value::Integer(i64::try_from(before).unwrap_or(i64::MAX)));
        }
        sql.push_str(" ORDER BY h.id DESC LIMIT ?");
        let limit = query.limit.clamp(1, self.max_results);
        args.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));

        let connection = self.connection.lock();
        let mut stmt = connection.prepare_cached(&sql)?;
        let rows = stmt.query_map(params_from_iter(args), |row| {
            Ok(StoredMessage {
                msgid: row.get(0)?,
                time_ms: row.get::<_, i64>(1)? as u64,
                source: row.get(2)?,
                account: row.get(3)?,
                kind: crate::persist::kind_from_i64(row.get(4)?),
                target: row.get(5)?,
                text: row.get(6)?,
            })
        })?;
        let mut out: Vec<StoredMessage> = rows.collect::<rusqlite::Result<_>>()?;
        out.reverse();
        Ok(out)
    }
}

/// Turn free text into a safe FTS5 expression: every word becomes a quoted
/// term (embedded quotes doubled), the last one a prefix match, all ANDed.
/// `None` when the text has no words.
#[must_use]
pub fn fts_expression(text: &str) -> Option<String> {
    let words: Vec<&str> = text.split_whitespace().take(16).collect();
    let last = words.len().checked_sub(1)?;
    Some(
        words
            .iter()
            .enumerate()
            .map(|(i, w)| {
                let quoted = format!("\"{}\"", w.replace('"', "\"\""));
                if i == last {
                    format!("{quoted}*")
                } else {
                    quoted
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn user_text_cannot_inject_fts_syntax() {
        assert_eq!(fts_expression("  ").as_deref(), None);
        assert_eq!(fts_expression("rust").as_deref(), Some("\"rust\"*"));
        assert_eq!(
            fts_expression("a OR b\" NEAR(").as_deref(),
            Some("\"a\" \"OR\" \"b\"\"\" \"NEAR(\"*")
        );
    }

    #[tokio::test]
    async fn search_is_scoped_and_ranked() {
        let path = std::env::temp_dir().join(format!("ferrixd-search-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (_, sink) = crate::persist::open(&path.display().to_string(), 10).unwrap();
        let msg = |n: u64, src: &str, target: &str, text: &str| {
            Arc::new(StoredMessage {
                msgid: format!("m{n}"),
                time_ms: n,
                source: format!("{src}!u@h"),
                account: None,
                kind: crate::history::MessageKind::PrivMsg,
                target: target.to_owned(),
                text: text.to_owned(),
            })
        };
        let dm = crate::history::pair_key("alice", "bob");
        let other_dm = crate::history::pair_key("carol", "dave");
        for (folded, m) in [
            (
                "#rust".to_owned(),
                msg(1, "alice", "#rust", "borrow checker rocks"),
            ),
            (
                "#rust".to_owned(),
                msg(2, "bob", "#rust", "the borrowck again"),
            ),
            (
                "#secret".to_owned(),
                msg(3, "eve", "#secret", "borrow plans"),
            ),
            (dm.clone(), msg(4, "bob", "alice", "borrow my book?")),
            (other_dm, msg(5, "carol", "dave", "borrow nothing")),
        ] {
            assert!(sink.send(crate::history::PersistOp::Store(folded, m)));
        }
        let (ack, done) = tokio::sync::oneshot::channel();
        assert!(sink.send(crate::history::PersistOp::Flush(ack)));
        done.await.unwrap();

        let index = SearchIndex::open(&path, 50).unwrap();
        let alice = Query {
            targets: vec!["#rust".to_owned()],
            dm_party: Some("alice".to_owned()),
            text: Some("borr".to_owned()),
            limit: 10,
            ..Query::default()
        };
        let hits: Vec<String> = index
            .search(&alice)
            .unwrap()
            .into_iter()
            .map(|m| m.msgid)
            .collect();
        // #secret (not a member) and carol/dave's DM stay invisible.
        assert_eq!(hits, ["m1", "m2", "m4"]);

        let from_bob = Query {
            from: Some("BOB".to_owned()),
            ..alice.clone()
        };
        let hits: Vec<String> = index
            .search(&from_bob)
            .unwrap()
            .into_iter()
            .map(|m| m.msgid)
            .collect();
        assert_eq!(hits, ["m2", "m4"]);

        let window = Query {
            after_ms: Some(1),
            before_ms: Some(4),
            text: None,
            ..alice.clone()
        };
        let hits: Vec<String> = index
            .search(&window)
            .unwrap()
            .into_iter()
            .map(|m| m.msgid)
            .collect();
        assert_eq!(hits, ["m2"]);

        let limited = Query { limit: 1, ..alice };
        let hits: Vec<String> = index
            .search(&limited)
            .unwrap()
            .into_iter()
            .map(|m| m.msgid)
            .collect();
        assert_eq!(hits, ["m4"], "the newest match wins the limit");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn an_erased_target_stays_pending_until_the_deletion_commits() {
        let path = std::env::temp_dir().join(format!("ferrixd-erase-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (_, sink) = crate::persist::open(&path.display().to_string(), 10).unwrap();
        let history = crate::history::History::new(10, 10);
        history.attach_persistence(sink.clone());
        history.erase_target("#old");
        let (ack, done) = tokio::sync::oneshot::channel();
        assert!(sink.send(crate::history::PersistOp::Flush(ack)));
        done.await.unwrap();
        assert!(!history.erase_pending("#old"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_erasure_stays_pending_until_its_own_or_a_later_one_commits() {
        // A writer under the test's control: nothing commits on its own.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let sink = crate::history::PersistSink::new(tx, std::sync::Arc::default());
        let history = crate::history::History::new(10, 10);
        history.attach_persistence(sink);
        let mut take = || {
            let op = rx.try_recv().unwrap();
            let crate::history::PersistOp::EraseTarget {
                folded,
                pending: Some((pending, seq)),
            } = op
            else {
                unreachable!("expected an erasure");
            };
            (folded, pending, seq)
        };
        history.erase_target("#old");
        assert!(history.erase_pending("#old"), "queued, not committed");
        let (folded, pending, failed) = take();
        // The first erasure fails (never committed); a later one commits and
        // covers it, as its DELETE removes every row of the target...
        history.erase_target("#old");
        let (_, _, second) = take();
        history.erase_target("#old");
        let (_, _, third) = take();
        let _ = failed;
        crate::history::erase_committed(&pending, &folded, second);
        assert!(
            history.erase_pending("#old"),
            "...but not a newer one still queued"
        );
        crate::history::erase_committed(&pending, &folded, third);
        assert!(!history.erase_pending("#old"));
        // Rows whose erasure never committed stay hidden across a rename.
        history.erase_target("#gone");
        let _ = take();
        history.rename_target("#gone", "#new");
        assert!(history.erase_pending("#new"));
    }
}
