//! Online backups with a stated recovery point, and an isolated restore test.
//!
//! **What a backup promises.** [`take`] first queues a flush barrier on the
//! history write-behind queue and waits until it is acknowledged, so every
//! operation *accepted for persistence before the backup started* (see
//! [`crate::history::PersistProgress`]) is committed — except writes that had
//! already failed (and were lost) before it started, which the manifest
//! counts as `failed_before_backup`; a write failing while the backup waits
//! makes it refuse. Only then does it copy the database with SQLite's online
//! backup API. The copy therefore contains at least every message up to the
//! **guaranteed row** recorded in its manifest that had not already failed;
//! it may contain more (messages committed while the copy ran), never fewer.
//!
//! **The manifest.** The copy gets a `ferrixd_backup` table (`key`/`value`)
//! naming the guaranteed row and msgid, the high-water row actually in the
//! copy, counts, the server and version, and what happened to uploads (which
//! live outside the database). A running server never reads this table.
//!
//! **Verifying.** [`verify`] restores a backup into a fresh, empty scratch
//! directory and boots an *isolated* server on it — no listeners, no links,
//! no plugins, no uploads — then checks integrity, accounts, channel
//! founders and that the guaranteed messages are retrievable by their
//! original msgids. The backup file itself is never opened for writing.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};
use tracing::info;

use crate::config::{PersistenceConfig, StorageConfig};
use crate::state::Server;

/// Manifest format written into every backup.
pub const MANIFEST_VERSION: u32 = 1;

/// How long a backup waits for the write-behind queue to commit what it has
/// accepted before giving up.
const BARRIER_TIMEOUT: Duration = Duration::from_secs(30);

/// How many messages the restore test loads at least.
const DEFAULT_LOAD_LIMIT: usize = 100_000;

/// Open the SQLite persistence for `server`: load recent history, attach the
/// write-behind queue, the search index, channel registrations and
/// self-registered accounts. The one implementation behind `ferrixd run`,
/// [`verify`] and the tests.
///
/// # Errors
///
/// Returns an error if the database cannot be opened or initialised.
pub fn attach_persistence(server: &Arc<Server>, persistence: &PersistenceConfig) -> Result<()> {
    let path = persistence.path.display().to_string();
    server.set_persistence_path(persistence.path.clone());
    let (loaded, sink) = crate::persist::open(&path, persistence.load_limit)
        .context("opening history persistence")?;
    let count = loaded.messages.len();
    for (folded, message) in loaded.messages {
        server.history.load(&folded, message);
    }
    server.history.seed_next_id(loaded.next_id);
    server.history.attach_persistence(sink);
    info!(path = %path, loaded = count, "history persistence enabled");

    // Message search reads the same database through its own read-only
    // connection (the writer thread created the FTS index above).
    if persistence.search {
        let index =
            crate::search::SearchIndex::open(&persistence.path, persistence.search_max_results)
                .context("opening the search index")?;
        server.attach_search(index);
        info!(path = %path, "message search enabled");
    }

    // Channel registrations share the database (separate connection/table).
    let (store, records) =
        crate::chanreg::ChanRegStore::open(&path).context("opening channel registrations")?;
    let registered = records.len();
    server.attach_chanreg(store, records)?;
    info!(path = %path, registered, "channel registration enabled");

    // Self-registered accounts share the same database.
    let restored = server.restore_persisted_accounts();
    info!(path = %path, restored, "account registration enabled");
    Ok(())
}

/// How uploads relate to a backup: they are stored outside the database, so
/// the report states it explicitly instead of implying they are covered.
fn uploads_status(server: &Server) -> Value {
    let Some(host) = server.filehost.get() else {
        return json!({"enabled": false, "status": "not_applicable"});
    };
    let config = host.config();
    match &config.storage {
        StorageConfig::Local { path } => json!({
            "enabled": true,
            "storage": "local",
            "status": "not_included",
            "path": path,
            "note": "upload files and their index.db are outside the database; back the directory up separately",
        }),
        StorageConfig::S3 { bucket, prefix, .. } => json!({
            "enabled": true,
            "storage": "s3",
            "status": "external_reference",
            "bucket": bucket,
            "prefix": prefix,
            "note": "messages reference objects in the bucket; the bucket is not part of this backup",
        }),
    }
}

/// Take a consistent online backup of the server's database into `file`
/// (which must not exist) and return the report (also stored as the copy's
/// manifest).
///
/// # Errors
///
/// Returns a human-readable message if persistence is off, the target exists,
/// the write-behind queue does not drain in time, or the copy fails.
pub async fn take(server: &Server, file: &str) -> Result<Value, String> {
    let source = server
        .persistence_path()
        .cloned()
        .ok_or_else(|| "persistence is not enabled".to_owned())?;
    let target = PathBuf::from(file);
    if target.exists() {
        return Err(format!("{file} already exists; refusing to overwrite"));
    }
    let started = std::time::Instant::now();
    let started_ms = crate::state::now_millis();

    // 1. Everything accepted before this point must be on disk. Writes that
    // fail before the barrier is acknowledged break that promise.
    let failed_before = server
        .history
        .persist_progress()
        .map_or(0, |p| p.failed.load(std::sync::atomic::Ordering::SeqCst));
    if let Some(barrier) = server.history.flush_barrier() {
        match tokio::time::timeout(BARRIER_TIMEOUT, barrier).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err("the persistence writer has stopped".to_owned()),
            Err(_) => {
                return Err(format!(
                    "the persistence queue did not drain within {}s; backup not taken",
                    BARRIER_TIMEOUT.as_secs()
                ));
            }
        }
    }
    let progress = server.history.persist_progress();
    let failed = progress.map_or(0, |p| p.failed.load(std::sync::atomic::Ordering::SeqCst));
    // An acknowledged barrier means "written or given up on", not
    // "committed": refuse a backup whose recovery point would be a lie.
    if failed > failed_before {
        return Err(format!(
            "{} persistence write(s) failed while waiting for the queue; the copy would miss accepted messages, backup not taken",
            failed - failed_before
        ));
    }
    let guaranteed_row =
        progress.map_or(0, |p| p.last_row.load(std::sync::atomic::Ordering::SeqCst));

    // 2. Copy, then stamp the copy with its manifest.
    let mut manifest = json!({
        "format": MANIFEST_VERSION,
        "server": server.info.name,
        "version": server.info.version,
        "started_ms": started_ms,
        "uploads": uploads_status(server),
        "persist_failed_total": failed,
        // Writes that had already failed (and were lost) before this backup
        // started: the recovery point does not bring them back. Non-zero
        // means the history has gaps no backup taken now can close.
        "failed_before_backup": failed_before,
    });
    let result = tokio::task::spawn_blocking(move || -> rusqlite::Result<Value> {
        let copied = (|| -> rusqlite::Result<()> {
            let src = Connection::open_with_flags(&source, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            src.backup(
                rusqlite::MAIN_DB,
                &target,
                None::<fn(rusqlite::backup::Progress)>,
            )?;
            drop(src);
            let copy = Connection::open(&target)?;
            // A self-contained file: no -wal/-shm siblings to forget.
            copy.pragma_update(None, "journal_mode", "DELETE")?;
            stamp_manifest(&copy, &mut manifest, guaranteed_row)
        })();
        if let Err(e) = copied {
            // Never leave a half-written file that looks like a backup.
            let _ = std::fs::remove_file(&target);
            return Err(e);
        }
        manifest["bytes"] = json!(std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0));
        Ok(manifest)
    })
    .await
    .map_err(|e| format!("backup task failed: {e}"))?;
    let mut report = result.map_err(|e| format!("backup failed: {e}"))?;
    report["backup"] = json!(file);
    report["millis"] = json!(started.elapsed().as_millis() as u64);
    info!(
        event = "backup.taken",
        file, guaranteed_row, "online backup taken"
    );
    Ok(report)
}

/// Count, locate the guaranteed and high-water rows, and write the manifest
/// table into the (closed-to-the-server) copy.
fn stamp_manifest(
    copy: &Connection,
    manifest: &mut Value,
    guaranteed_row: u64,
) -> rusqlite::Result<()> {
    let row_of = |sql: &str, bound: i64| -> rusqlite::Result<Option<(i64, String)>> {
        copy.query_row(sql, params![bound], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
    };
    let bound = i64::try_from(guaranteed_row).unwrap_or(i64::MAX);
    // The newest row at or below the guaranteed mark (a later redaction may
    // have deleted the exact row).
    let guaranteed = row_of(
        "SELECT id, msgid FROM history WHERE id <= ?1 ORDER BY id DESC LIMIT 1",
        bound,
    )?;
    let high = row_of(
        "SELECT id, msgid FROM history WHERE id <= ?1 ORDER BY id DESC LIMIT 1",
        i64::MAX,
    )?;
    let count = |sql: &str| -> rusqlite::Result<i64> { copy.query_row(sql, [], |r| r.get(0)) };
    let table_exists = |name: &str| -> rusqlite::Result<bool> {
        copy.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            params![name],
            |r| r.get(0),
        )
    };
    manifest["guaranteed_through"] = json!({
        "row": guaranteed.as_ref().map(|g| g.0),
        "msgid": guaranteed.as_ref().map(|g| g.1.clone()),
    });
    manifest["high_water"] = json!({
        "row": high.as_ref().map(|h| h.0),
        "msgid": high.as_ref().map(|h| h.1.clone()),
    });
    manifest["messages"] = json!(count("SELECT COUNT(*) FROM history")?);
    manifest["accounts"] = json!(if table_exists("accounts")? {
        count("SELECT COUNT(*) FROM accounts")?
    } else {
        0
    });
    manifest["registered_channels"] = json!(if table_exists("channels")? {
        count("SELECT COUNT(*) FROM channels")?
    } else {
        0
    });
    let completed_ms = crate::state::now_millis();
    manifest["completed_ms"] = json!(completed_ms);

    let tx = copy.unchecked_transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS ferrixd_backup (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         DELETE FROM ferrixd_backup;",
    )?;
    tx.execute(
        "INSERT INTO ferrixd_backup (key, value) VALUES ('manifest', ?1)",
        params![manifest.to_string()],
    )?;
    tx.commit()
}

/// Read a backup's manifest without modifying the file.
///
/// # Errors
///
/// Returns an error if the file is not a readable SQLite database.
pub fn read_manifest(file: &Path) -> Result<Option<Value>> {
    let connection = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("opening {}", file.display()))?;
    let has_table: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ferrixd_backup')",
        [],
        |r| r.get(0),
    )?;
    if !has_table {
        return Ok(None);
    }
    let raw: Option<String> = connection
        .query_row(
            "SELECT value FROM ferrixd_backup WHERE key = 'manifest'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(raw.and_then(|r| serde_json::from_str(&r).ok()))
}

/// A server identity for the isolated restore test: no listeners, no links.
fn isolated_server(history_len: usize) -> Arc<Server> {
    Server::new(crate::state::ServerInfo {
        name: "restore-test.invalid".to_owned(),
        sid: "0RT".to_owned(),
        network: "RestoreTest".to_owned(),
        description: "isolated restore test".into(),
        icon: None,
        version: concat!("ferrixd-", env!("CARGO_PKG_VERSION")).to_owned(),
        created: crate::state::format_datetime(crate::state::now_unix()),
        casemapping: crate::casemap::CaseMapping::Rfc1459,
        chantypes: "#&".to_owned(),
        motd: Vec::new(),
        history_len,
        history_max_targets: 1_000_000,
        max_channels: 50,
        cloak_key: None,
        sts: None,
    })
}

/// A fresh, empty scratch directory (never reused).
fn scratch_dir(parent: Option<&Path>) -> Result<PathBuf> {
    let base = parent.map_or_else(std::env::temp_dir, Path::to_path_buf);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = base.join(format!(
        "ferrixd-restore-test-{}-{nanos:x}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(dir)
}

/// Accounts defined in the configuration (`[[accounts]]`), which live in
/// the config file rather than the database. `None` when no configuration
/// could be read, so founders cannot be checked against it.
pub type ConfigAccounts<'a> = Option<&'a [String]>;

/// Restore `file` into an empty scratch directory, boot an isolated server on
/// it and check what a real restore needs. Returns the report; its `ok` field
/// is the verdict. The scratch directory is removed unless `keep` is set (its
/// path is in the report). `config_accounts` are the `[[accounts]]` names of
/// the configuration the backup will be restored under.
///
/// # Errors
///
/// Returns an error if the file cannot be copied or opened at all; failed
/// checks are reported, not returned as errors.
pub fn verify(
    file: &Path,
    scratch_parent: Option<&Path>,
    keep: bool,
    config_accounts: ConfigAccounts<'_>,
) -> Result<Value> {
    let manifest = read_manifest(file)?;
    let dir = scratch_dir(scratch_parent)?;
    let db = dir.join("ferrixd.db");
    std::fs::copy(file, &db)
        .with_context(|| format!("copying {} to {}", file.display(), db.display()))?;
    let report = verify_restored(&db, manifest, config_accounts);
    if !keep {
        let _ = std::fs::remove_dir_all(&dir);
    }
    let mut report = report?;
    report["backup"] = json!(file.display().to_string());
    report["scratch_dir"] = json!(if keep {
        Value::String(dir.display().to_string())
    } else {
        Value::Null
    });
    Ok(report)
}

fn verify_restored(
    db: &Path,
    manifest: Option<Value>,
    config_accounts: ConfigAccounts<'_>,
) -> Result<Value> {
    let mut problems: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // 1. Physical integrity, on the scratch copy.
    let integrity: String = {
        let connection = Connection::open(db)?;
        connection.query_row("PRAGMA integrity_check", [], |r| r.get(0))?
    };
    if integrity != "ok" {
        problems.push(format!("integrity check failed: {integrity}"));
        return Ok(json!({"ok": false, "integrity": integrity, "problems": problems}));
    }

    // 2. Boot an isolated server on it, exactly as `ferrixd run` would. Load
    // at least everything from the guaranteed row on, so the retrieval check
    // below cannot fail just because the message fell outside the window.
    let guaranteed_row = manifest
        .as_ref()
        .and_then(|m| m["guaranteed_through"]["row"].as_i64());
    let load_limit = {
        let connection = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        // A database the server never wrote to has no history table yet.
        let newer: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM history WHERE id >= ?1",
                params![guaranteed_row.unwrap_or(i64::MAX)],
                |r| r.get(0),
            )
            .unwrap_or(0);
        usize::try_from(newer).unwrap_or(0).max(DEFAULT_LOAD_LIMIT)
    };
    let server = isolated_server(load_limit);
    attach_persistence(
        &server,
        &PersistenceConfig {
            path: db.to_path_buf(),
            load_limit,
            search: true,
            search_max_results: 100,
        },
    )?;

    // 3. Accounts: every persisted account restored, and each can still
    // authenticate somehow.
    let names = server.accounts.names();
    let stored_accounts: i64 = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?
        .query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get(0))
        .unwrap_or(0);
    if usize::try_from(stored_accounts).unwrap_or(0) != names.len() {
        problems.push(format!(
            "{stored_accounts} account(s) are stored but {} restored",
            names.len()
        ));
    }
    let without_credentials: Vec<String> = names
        .iter()
        .filter_map(|n| server.accounts.record(n))
        .filter(|r| r.password_hash.is_none() && r.scram.is_none() && r.fingerprints.is_empty())
        .map(|r| r.display)
        .collect();
    if !without_credentials.is_empty() {
        problems.push(format!(
            "{} account(s) have no credential and cannot log in",
            without_credentials.len()
        ));
    }

    // 4. Every registered channel still belongs to an existing account —
    // persisted, or defined in the configuration's `[[accounts]]`.
    let channels = server.registered_channels_snapshot();
    let in_config = |founder: &str| {
        config_accounts.is_some_and(|names| {
            names
                .iter()
                .any(|n| server.info.casemapping.fold(n) == server.info.casemapping.fold(founder))
        })
    };
    let orphaned: Vec<String> = channels
        .iter()
        .filter(|(_, founder)| !server.accounts.exists(founder) && !in_config(founder))
        .map(|(name, founder)| format!("{name} (founder {founder})"))
        .collect();
    for orphan in &orphaned {
        let message = format!("registered channel without its founder account: {orphan}");
        if config_accounts.is_some() {
            problems.push(message);
        } else {
            // Without the configuration the founder may be a config account.
            warnings.push(format!(
                "{message} (no configuration was read; it may be defined in [[accounts]])"
            ));
        }
    }

    // 5. The guaranteed messages are retrievable by their original msgids.
    let connection = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let messages: i64 = connection.query_row("SELECT COUNT(*) FROM history", [], |r| r.get(0))?;
    let guaranteed_msgid = manifest
        .as_ref()
        .and_then(|m| m["guaranteed_through"]["msgid"].as_str().map(str::to_owned));
    let mut guaranteed = json!(null);
    if let Some(lost) = manifest
        .as_ref()
        .and_then(|m| m["failed_before_backup"].as_u64())
        .filter(|&n| n > 0)
    {
        warnings.push(format!(
            "{lost} persistence write(s) had failed before this backup was taken: those messages were lost and are not in it"
        ));
    }
    match (&manifest, guaranteed_row, &guaranteed_msgid) {
        (None, _, _) => warnings.push(
            "no manifest: not taken with `ferrixd ctl backup`, the recovery point is unknown"
                .to_owned(),
        ),
        (Some(_), None, _) | (Some(_), _, None) => {
            guaranteed =
                json!({"row": null, "note": "no messages were persisted when the backup started"});
        }
        (Some(_), Some(row), Some(msgid)) => {
            let found: Option<String> = connection
                .query_row(
                    "SELECT folded FROM history WHERE id = ?1 AND msgid = ?2",
                    params![row, msgid],
                    |r| r.get(0),
                )
                .optional()?;
            let below: i64 = connection.query_row(
                "SELECT COUNT(*) FROM history WHERE id <= ?1",
                params![row],
                |r| r.get(0),
            )?;
            let retrievable = found
                .as_deref()
                .is_some_and(|folded| server.history.find(folded, msgid).is_some());
            if !retrievable {
                problems.push(format!(
                    "the guaranteed message {msgid} (row {row}) is not retrievable after restore"
                ));
            }
            guaranteed = json!({
                "row": row,
                "msgid": msgid,
                "retrievable": retrievable,
                "messages_through": below,
            });
        }
    }

    let uploads = manifest.as_ref().map_or_else(
        || json!({"status": "not_checked"}),
        |m| m["uploads"].clone(),
    );
    Ok(json!({
        "ok": problems.is_empty(),
        "integrity": integrity,
        "manifest": manifest,
        "accounts": names.len(),
        "accounts_without_credentials": without_credentials,
        "registered_channels": channels.len(),
        "orphaned_channels": orphaned,
        "messages": messages,
        "guaranteed": guaranteed,
        "uploads": uploads,
        "isolation": {
            "listeners": false,
            "links": false,
            "plugins": false,
            "source_modified": false,
        },
        "problems": problems,
        "warnings": warnings,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_sqlite_file_verifies_with_a_missing_manifest_warning() {
        let dir = scratch_dir(None).unwrap();
        let db = dir.join("legacy.db");
        {
            let (_, _sink) = crate::persist::open(&db.display().to_string(), 10).unwrap();
        }
        // `open` returns before its writer thread has necessarily created the
        // schema; `verify` must cope either way.
        let report = verify(&db, Some(&dir), false, Some(&[])).unwrap();
        assert_eq!(report["ok"], true, "{report}");
        assert_eq!(report["manifest"], Value::Null);
        assert!(report["warnings"][0].as_str().unwrap().contains("manifest"));
        assert_eq!(report["uploads"]["status"], "not_checked");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_corrupt_file_is_an_error_or_a_failed_report() {
        let dir = scratch_dir(None).unwrap();
        let db = dir.join("junk.db");
        std::fs::write(&db, b"definitely not sqlite").unwrap();
        let outcome = verify(&db, Some(&dir), false, Some(&[]));
        assert!(outcome.map_or(true, |r| r["ok"] == false));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
