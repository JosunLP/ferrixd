//! Channel and account registration persistence.
//!
//! Registered channels have a founder account and retain their topic and modes;
//! self-registered accounts (`REGISTER`) keep their credentials. Unlike message
//! history (a high-frequency write-behind queue), registrations are rare, so
//! this store owns its own SQLite connection behind a `Mutex` and writes
//! synchronously. The live [`crate::state::ChannelEntry`] stays ephemeral
//! — the registration record is the source of truth and re-seeds the channel
//! whenever it is next created.

use anyhow::{Context, Result};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use tracing::warn;

use crate::scram::ScramCreds;

/// `+n` no-external-messages.
pub const MODE_NO_EXTERNAL: u8 = 1;
/// `+t` topic locked to ops.
pub const MODE_TOPIC_LOCK: u8 = 2;
/// `+m` moderated.
pub const MODE_MODERATED: u8 = 4;
/// `+i` invite-only.
pub const MODE_INVITE_ONLY: u8 = 8;
/// `+s` secret.
pub const MODE_SECRET: u8 = 16;
/// `+p` (private, RFC 2811).
pub const MODE_PRIVATE: u8 = 32;
/// `+q` (quiet, RFC 2811).
pub const MODE_QUIET: u8 = 64;
/// `+a` (anonymous, RFC 2811; `&` channels only).
pub const MODE_ANONYMOUS: u8 = 128;

/// A persisted channel registration.
#[derive(Debug, Clone)]
pub struct RegisteredChannel {
    /// Folded channel name (primary key).
    pub folded: String,
    /// Display channel name.
    pub name: String,
    /// Founder account.
    pub founder: String,
    /// Retained topic text, if any.
    pub topic_text: Option<String>,
    /// Who set the topic.
    pub topic_setby: String,
    /// When the topic was set (Unix seconds).
    pub topic_setat: u64,
    /// Bitfield of the boolean channel modes (see the `MODE_*` constants).
    pub mode_flags: u8,
    /// `+k` key.
    pub key: Option<String>,
    /// `+l` member limit.
    pub limit: Option<u64>,
}

pub use crate::account::AccountRecord;

/// A synchronous SQLite store for channel registrations.
#[derive(Debug)]
pub struct ChanRegStore {
    connection: Mutex<Connection>,
}

impl ChanRegStore {
    /// Open (creating if needed) the store and load all registrations.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be opened or the schema/query
    /// fails.
    pub fn open(path: &str) -> Result<(ChanRegStore, Vec<RegisteredChannel>)> {
        let connection =
            Connection::open(path).with_context(|| format!("opening channel db {path}"))?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE IF NOT EXISTS channels (
                    folded      TEXT PRIMARY KEY,
                    name        TEXT NOT NULL,
                    founder     TEXT NOT NULL,
                    topic_text  TEXT,
                    topic_setby TEXT NOT NULL,
                    topic_setat INTEGER NOT NULL,
                    mode_flags  INTEGER NOT NULL,
                    key         TEXT,
                    lim         INTEGER
                 );
                 CREATE TABLE IF NOT EXISTS accounts (
                    folded           TEXT PRIMARY KEY,
                    display          TEXT NOT NULL,
                    password_hash    TEXT,
                    scram_salt       BLOB,
                    scram_iterations INTEGER,
                    scram_stored_key BLOB,
                    scram_server_key BLOB
                 );",
            )
            .context("initialising channel schema")?;
        Self::migrate_accounts(&connection).context("migrating the accounts table")?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS account_channels (
                    folded   TEXT PRIMARY KEY,
                    channels TEXT NOT NULL
                 );",
            )
            .context("initialising the account channel table")?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS e2ee_devices (
                    account    TEXT NOT NULL,
                    device     TEXT NOT NULL,
                    record     TEXT NOT NULL,
                    updated_ms INTEGER NOT NULL,
                    PRIMARY KEY (account, device)
                 );",
            )
            .context("initialising the key directory table")?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS webpush_vapid (
                    id    INTEGER PRIMARY KEY CHECK (id = 1),
                    pkcs8 BLOB NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS webpush_subscriptions (
                    account    TEXT NOT NULL,
                    endpoint   TEXT NOT NULL,
                    p256dh     BLOB NOT NULL,
                    auth       BLOB NOT NULL,
                    updated_ms INTEGER NOT NULL,
                    account_created INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (account, endpoint)
                 );",
            )
            .context("initialising the Web Push tables")?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS server_secrets (
                    name  TEXT PRIMARY KEY,
                    value BLOB NOT NULL
                 );",
            )
            .context("initialising the server secrets table")?;
        // Tables made by a pre-release build lack the account incarnation;
        // their rows read as 0 and no longer match a managed account.
        Self::migrate_pushes(&connection).context("migrating the Web Push table")?;
        let loaded = Self::load(&connection).context("loading channel registrations")?;
        Ok((
            ChanRegStore {
                connection: Mutex::new(connection),
            },
            loaded,
        ))
    }

    fn load(connection: &Connection) -> Result<Vec<RegisteredChannel>> {
        let mut stmt = connection.prepare(
            "SELECT folded, name, founder, topic_text, topic_setby, topic_setat,
                    mode_flags, key, lim FROM channels",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(RegisteredChannel {
                folded: row.get(0)?,
                name: row.get(1)?,
                founder: row.get(2)?,
                topic_text: row.get(3)?,
                topic_setby: row.get(4)?,
                topic_setat: row.get::<_, i64>(5)? as u64,
                mode_flags: row.get::<_, i64>(6)? as u8,
                key: row.get(7)?,
                limit: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Insert or replace a registration (best-effort; logs on failure).
    pub fn upsert(&self, record: &RegisteredChannel) {
        let result = self.connection.lock().execute(
            "INSERT OR REPLACE INTO channels
                (folded, name, founder, topic_text, topic_setby, topic_setat, mode_flags, key, lim)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                record.folded,
                record.name,
                record.founder,
                record.topic_text,
                record.topic_setby,
                record.topic_setat as i64,
                i64::from(record.mode_flags),
                record.key,
                record.limit.map(|v| v as i64),
            ],
        );
        if let Err(err) = result {
            warn!(%err, channel = %record.name, "channel registration write failed");
        }
    }

    /// Delete a registration (best-effort; logs on failure).
    pub fn delete(&self, folded: &str) {
        if let Err(err) = self
            .connection
            .lock()
            .execute("DELETE FROM channels WHERE folded = ?1", params![folded])
        {
            warn!(%err, %folded, "channel registration delete failed");
        }
    }

    /// Add the columns introduced in 1.4 (account self-service and e-mail
    /// verification) to an older database. Purely additive: a 1.3 database
    /// keeps working, and rows written by 1.3 read back as verified accounts
    /// without e-mail or fingerprints.
    fn migrate_pushes(connection: &Connection) -> rusqlite::Result<()> {
        let mut present = false;
        {
            let mut stmt = connection.prepare("PRAGMA table_info(webpush_subscriptions)")?;
            let names = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for name in names {
                present |= name? == "account_created";
            }
        }
        if !present {
            connection.execute_batch(
                "ALTER TABLE webpush_subscriptions ADD COLUMN account_created INTEGER NOT NULL DEFAULT 0",
            )?;
        }
        Ok(())
    }

    fn migrate_accounts(connection: &Connection) -> rusqlite::Result<()> {
        let mut existing = Vec::new();
        {
            let mut stmt = connection.prepare("PRAGMA table_info(accounts)")?;
            let names = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for name in names {
                existing.push(name?);
            }
        }
        for (column, ddl) in [
            ("email", "email TEXT"),
            ("verified", "verified INTEGER NOT NULL DEFAULT 1"),
            ("fingerprints", "fingerprints TEXT NOT NULL DEFAULT ''"),
            ("pending_code", "pending_code TEXT"),
            ("pending_expires", "pending_expires INTEGER"),
            ("pending_email", "pending_email TEXT"),
            ("created_ms", "created_ms INTEGER NOT NULL DEFAULT 0"),
            ("updated_ms", "updated_ms INTEGER NOT NULL DEFAULT 0"),
            // 1.6: passkeys and the account profile, as `SACCT`-style
            // fields (`pk`, `uh`, `pf`) so the record can keep growing
            // without further columns.
            ("extra", "extra TEXT NOT NULL DEFAULT ''"),
        ] {
            if !existing.iter().any(|c| c == column) {
                connection.execute_batch(&format!("ALTER TABLE accounts ADD COLUMN {ddl}"))?;
            }
        }
        Ok(())
    }

    /// Insert or replace a self-registered account. A row with a newer
    /// `updated_ms` is kept: a snapshot read before a later change (two
    /// sessions writing at once) cannot undo that change, a removed passkey
    /// included. Returns whether this record was written: a write skipped
    /// for a newer row is not (the caller's state is not what is stored);
    /// a failure is also logged.
    pub fn upsert_account(&self, folded: &str, record: &AccountRecord) -> bool {
        let (salt, iterations, stored_key, server_key) = match &record.scram {
            Some(creds) => (
                Some(creds.salt.clone()),
                Some(i64::from(creds.iterations)),
                Some(creds.stored_key.to_vec()),
                Some(creds.server_key.to_vec()),
            ),
            None => (None, None, None, None),
        };
        let pending = record.pending.as_ref();
        let result = self.connection.lock().execute(
            "INSERT INTO accounts
                (folded, display, password_hash, scram_salt, scram_iterations,
                 scram_stored_key, scram_server_key, email, verified, fingerprints,
                 pending_code, pending_expires, pending_email, created_ms, updated_ms, extra)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
             ON CONFLICT(folded) DO UPDATE SET
                display = excluded.display,
                password_hash = excluded.password_hash,
                scram_salt = excluded.scram_salt,
                scram_iterations = excluded.scram_iterations,
                scram_stored_key = excluded.scram_stored_key,
                scram_server_key = excluded.scram_server_key,
                email = excluded.email,
                verified = excluded.verified,
                fingerprints = excluded.fingerprints,
                pending_code = excluded.pending_code,
                pending_expires = excluded.pending_expires,
                pending_email = excluded.pending_email,
                created_ms = excluded.created_ms,
                updated_ms = excluded.updated_ms,
                extra = excluded.extra
             WHERE excluded.updated_ms >= accounts.updated_ms",
            params![
                folded,
                record.display,
                record.password_hash,
                salt,
                iterations,
                stored_key,
                server_key,
                record.email,
                i64::from(record.verified),
                record.fingerprints.join(","),
                pending.map(|p| p.code_hash.clone()),
                pending.map(|p| p.expires_ms as i64),
                pending.and_then(|p| p.new_email.clone()),
                record.created_ms as i64,
                record.updated_ms as i64,
                record.encode_extra(),
            ],
        );
        match result {
            // A newer stored row is kept (the write changes nothing): this
            // record was not stored.
            Ok(changed) => changed > 0,
            Err(err) => {
                warn!(%err, account = %record.display, "account registration write failed");
                false
            }
        }
    }

    /// Update the stored row of a registration that must still exist: the
    /// same name and `created_ms`. Unlike [`Self::upsert_account`] this never
    /// inserts, so a snapshot taken before `ACCOUNT DROP` deleted the row
    /// cannot bring the account back. A row with a newer `updated_ms` is kept,
    /// and so is not this record: only a written row counts as stored.
    /// Returns `false` when the registration is gone, a newer row was kept or
    /// the write failed.
    pub fn update_existing_account(&self, folded: &str, record: &AccountRecord) -> bool {
        let (salt, iterations, stored_key, server_key) = match &record.scram {
            Some(creds) => (
                Some(creds.salt.clone()),
                Some(i64::from(creds.iterations)),
                Some(creds.stored_key.to_vec()),
                Some(creds.server_key.to_vec()),
            ),
            None => (None, None, None, None),
        };
        let pending = record.pending.as_ref();
        let connection = self.connection.lock();
        let result = connection
            .execute(
                "UPDATE accounts SET
                    display = ?2, password_hash = ?3, scram_salt = ?4,
                    scram_iterations = ?5, scram_stored_key = ?6, scram_server_key = ?7,
                    email = ?8, verified = ?9, fingerprints = ?10, pending_code = ?11,
                    pending_expires = ?12, pending_email = ?13, updated_ms = ?15, extra = ?16
                 WHERE folded = ?1 AND created_ms = ?14 AND updated_ms <= ?15",
                params![
                    folded,
                    record.display,
                    record.password_hash,
                    salt,
                    iterations,
                    stored_key,
                    server_key,
                    record.email,
                    i64::from(record.verified),
                    record.fingerprints.join(","),
                    pending.map(|p| p.code_hash.clone()),
                    pending.map(|p| p.expires_ms as i64),
                    pending.and_then(|p| p.new_email.clone()),
                    record.created_ms as i64,
                    record.updated_ms as i64,
                    record.encode_extra(),
                ],
            )
            .map(|changed| changed > 0);
        match result {
            Ok(written) => written,
            Err(err) => {
                warn!(%err, account = %record.display, "account write failed");
                false
            }
        }
    }

    /// Store (or with an empty list, clear) the channels an account was in,
    /// for `[multiclient] rejoin` (best-effort; logs on failure).
    pub fn save_account_channels(&self, folded: &str, channels: &[String]) {
        let connection = self.connection.lock();
        let result = if channels.is_empty() {
            connection.execute(
                "DELETE FROM account_channels WHERE folded = ?1",
                params![folded],
            )
        } else {
            connection.execute(
                "INSERT OR REPLACE INTO account_channels (folded, channels) VALUES (?1, ?2)",
                params![folded, channels.join(",")],
            )
        };
        if let Err(err) = result {
            warn!(%err, account = %folded, "saving the account's channels failed");
        }
    }

    /// Store one E2EE device record (`None`: a removal tombstone).
    pub fn save_device(&self, account: &str, device: &str, record: Option<&str>, updated_ms: u64) {
        let connection = self.connection.lock();
        // A removal is kept as a `*` tombstone so its clock survives a
        // restart and still outranks stale copies from peers.
        let result = connection.execute(
            "INSERT OR REPLACE INTO e2ee_devices (account, device, record, updated_ms) VALUES (?1, ?2, ?3, ?4)",
            params![account, device, record.unwrap_or("*"), updated_ms as i64],
        );
        if let Err(err) = result {
            warn!(%err, %account, %device, "saving an E2EE device failed");
        }
    }

    /// The stored VAPID key (PKCS#8): `Ok(None)` when there is none.
    ///
    /// # Errors
    ///
    /// Returns the database error when the key could not be read.
    pub fn load_vapid(&self) -> rusqlite::Result<Option<Vec<u8>>> {
        self.connection
            .lock()
            .query_row("SELECT pkcs8 FROM webpush_vapid WHERE id = 1", [], |row| {
                row.get(0)
            })
            .optional()
    }

    /// The server secret `name` (32 random bytes), created and stored on
    /// first use, so it stays the same across restarts.
    ///
    /// # Errors
    ///
    /// Returns the database error when it could not be read or stored, or
    /// a failure to gather entropy for a new one.
    pub fn server_secret(&self, name: &str) -> anyhow::Result<Vec<u8>> {
        let connection = self.connection.lock();
        let stored: Option<Vec<u8>> = connection
            .query_row(
                "SELECT value FROM server_secrets WHERE name = ?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(value) = stored {
            return Ok(value);
        }
        let mut value = vec![0u8; 32];
        getrandom::fill(&mut value).map_err(|e| anyhow::anyhow!("gathering entropy: {e}"))?;
        connection.execute(
            "INSERT INTO server_secrets (name, value) VALUES (?1, ?2)",
            params![name, value],
        )?;
        Ok(value)
    }

    /// Store the VAPID key (PKCS#8).
    ///
    /// # Errors
    ///
    /// Returns the database error when the key could not be stored.
    pub fn save_vapid(&self, pkcs8: &[u8]) -> rusqlite::Result<()> {
        self.connection
            .lock()
            .execute(
                "INSERT OR REPLACE INTO webpush_vapid (id, pkcs8) VALUES (1, ?1)",
                params![pkcs8],
            )
            .map(|_| ())
    }

    /// Store (or renew) a push subscription and drop the account's
    /// subscriptions last renewed before `expired_before`, in one
    /// transaction.
    ///
    /// # Errors
    ///
    /// Returns the database error; nothing is changed then.
    pub fn save_push(
        &self,
        account: &str,
        sub: &crate::webpush::Subscription,
        expired_before: u64,
    ) -> rusqlite::Result<()> {
        let mut connection = self.connection.lock();
        let tx = connection.transaction()?;
        tx.execute(
            "DELETE FROM webpush_subscriptions WHERE account = ?1 AND updated_ms < ?2",
            params![account, expired_before as i64],
        )?;
        // One browser subscription belongs to one account: the account
        // that registered it last (a shared browser after a re-login).
        tx.execute(
            "DELETE FROM webpush_subscriptions WHERE endpoint = ?1 AND account <> ?2",
            params![sub.endpoint, account],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO webpush_subscriptions (account, endpoint, p256dh, auth, updated_ms, account_created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                account,
                sub.endpoint,
                sub.p256dh,
                sub.auth,
                sub.updated_ms as i64,
                sub.account_created as i64
            ],
        )?;
        tx.commit()
    }

    /// Delete push subscriptions of `account`: one `endpoint` (only the
    /// registration made at `generation`, when given), or all.
    ///
    /// # Errors
    ///
    /// Returns the database error; nothing is deleted then.
    pub fn delete_push(
        &self,
        account: &str,
        endpoint: Option<&str>,
        generation: Option<u64>,
    ) -> rusqlite::Result<()> {
        let connection = self.connection.lock();
        match (endpoint, generation) {
            (Some(endpoint), Some(generation)) => connection.execute(
                "DELETE FROM webpush_subscriptions WHERE account = ?1 AND endpoint = ?2 AND updated_ms = ?3",
                params![account, endpoint, generation as i64],
            ),
            (Some(endpoint), None) => connection.execute(
                "DELETE FROM webpush_subscriptions WHERE account = ?1 AND endpoint = ?2",
                params![account, endpoint],
            ),
            (None, _) => connection.execute(
                "DELETE FROM webpush_subscriptions WHERE account = ?1",
                params![account],
            ),
        }
        .map(|_| ())
    }

    /// Delete every push subscription last renewed before `before` (epoch
    /// ms): ones no client renewed within their lifetime.
    ///
    /// # Errors
    ///
    /// Returns the database error; nothing is deleted then.
    pub fn delete_expired_pushes(&self, before: u64) -> rusqlite::Result<usize> {
        self.connection.lock().execute(
            "DELETE FROM webpush_subscriptions WHERE updated_ms < ?1",
            params![before as i64],
        )
    }

    /// Every stored push subscription: (account, subscription).
    ///
    /// # Errors
    /// A failed query or row read: the caller must not take a partial
    /// result for the complete set.
    pub fn load_pushes(&self) -> rusqlite::Result<Vec<(String, crate::webpush::Subscription)>> {
        let connection = self.connection.lock();
        let mut stmt = connection.prepare(
            "SELECT account, endpoint, p256dh, auth, updated_ms, account_created FROM webpush_subscriptions",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                crate::webpush::Subscription {
                    endpoint: row.get(1)?,
                    p256dh: row.get(2)?,
                    auth: row.get(3)?,
                    updated_ms: row.get::<_, i64>(4)? as u64,
                    account_created: row.get::<_, i64>(5)? as u64,
                },
            ))
        })?;
        rows.collect()
    }

    /// Every stored E2EE device: (account, device, record JSON or `*` for a
    /// removal, updated_ms).
    #[must_use]
    pub fn load_devices(&self) -> Vec<(String, String, String, u64)> {
        let connection = self.connection.lock();
        let Ok(mut stmt) =
            connection.prepare("SELECT account, device, record, updated_ms FROM e2ee_devices")
        else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get::<_, i64>(3)? as u64,
            ))
        });
        match rows {
            Ok(rows) => rows.flatten().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Every account's remembered channels.
    #[must_use]
    pub fn load_account_channels(&self) -> Vec<(String, Vec<String>)> {
        let connection = self.connection.lock();
        let Ok(mut stmt) = connection.prepare("SELECT folded, channels FROM account_channels")
        else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |row| {
            let channels: String = row.get(1)?;
            Ok((
                row.get::<_, String>(0)?,
                channels
                    .split(',')
                    .filter(|c| !c.is_empty())
                    .map(str::to_owned)
                    .collect(),
            ))
        });
        match rows {
            Ok(rows) => rows.flatten().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Delete a self-registered account (best-effort; logs on failure).
    ///
    /// # Errors
    ///
    /// Returns the database error when the row could not be deleted (the
    /// account and its login tokens are then still stored).
    pub fn delete_account(&self, folded: &str) -> anyhow::Result<()> {
        self.connection
            .lock()
            .execute("DELETE FROM accounts WHERE folded = ?1", params![folded])
            .map(|_| ())
            .map_err(|err| {
                warn!(%err, account = %folded, "account deletion failed");
                err.into()
            })
    }

    /// Delete the account row of the registration created at `created_ms`
    /// only (a row of a later registration of the name stays).
    ///
    /// # Errors
    ///
    /// The delete failed.
    pub fn delete_account_created(&self, folded: &str, created_ms: u64) -> anyhow::Result<()> {
        self.connection
            .lock()
            .execute(
                "DELETE FROM accounts WHERE folded = ?1 AND created_ms = ?2",
                params![folded, created_ms as i64],
            )
            .map(|_| ())
            .map_err(|err| {
                warn!(%err, account = %folded, "account deletion failed");
                err.into()
            })
    }

    /// All persisted self-registered accounts (malformed rows are skipped).
    #[must_use]
    pub fn load_accounts(&self) -> Vec<AccountRecord> {
        let connection = self.connection.lock();
        let Ok(mut stmt) = connection.prepare(
            "SELECT display, password_hash, scram_salt, scram_iterations,
                    scram_stored_key, scram_server_key, email, verified, fingerprints,
                    pending_code, pending_expires, pending_email, created_ms, updated_ms, extra
             FROM accounts",
        ) else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |row| {
            let salt: Option<Vec<u8>> = row.get(2)?;
            let iterations: Option<i64> = row.get(3)?;
            let stored_key: Option<Vec<u8>> = row.get(4)?;
            let server_key: Option<Vec<u8>> = row.get(5)?;
            let scram = match (salt, iterations, stored_key, server_key) {
                (Some(salt), Some(iterations), Some(stored), Some(server)) => {
                    match (stored.try_into(), server.try_into()) {
                        (Ok(stored_key), Ok(server_key)) => Some(ScramCreds {
                            salt,
                            iterations: iterations as u32,
                            stored_key,
                            server_key,
                        }),
                        _ => None,
                    }
                }
                _ => None,
            };
            let fingerprints: String = row.get(8)?;
            let pending_code: Option<String> = row.get(9)?;
            let pending_expires: Option<i64> = row.get(10)?;
            let pending = match (pending_code, pending_expires) {
                (Some(code_hash), Some(expires)) => Some(crate::account::PendingVerification {
                    code_hash,
                    expires_ms: expires as u64,
                    new_email: row.get(11)?,
                }),
                _ => None,
            };
            let extra: String = row.get(14)?;
            let mut record = AccountRecord {
                display: row.get(0)?,
                password_hash: row.get(1)?,
                scram,
                email: row.get(6)?,
                verified: row.get::<_, i64>(7)? != 0,
                fingerprints: fingerprints
                    .split(',')
                    .filter(|f| !f.is_empty())
                    .map(str::to_owned)
                    .collect(),
                pending,
                created_ms: row.get::<_, i64>(12)? as u64,
                updated_ms: row.get::<_, i64>(13)? as u64,
                passkeys: Vec::new(),
                user_handle: None,
                profile: std::collections::BTreeMap::new(),
                login_tokens: Vec::new(),
                revoked_tokens: Vec::new(),
                tokens_floor_ms: 0,
                tokens_gen: 0,
                tokens_gen_seen: Vec::new(),
            };
            record.apply_extra(&extra);
            Ok(record)
        });
        match rows {
            Ok(rows) => rows.flatten().collect(),
            Err(_) => Vec::new(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn upsert_survives_reopen() {
        let path = std::env::temp_dir()
            .join(format!("ferrixd-chanreg-{}.db", std::process::id()))
            .display()
            .to_string();
        let _ = std::fs::remove_file(&path);

        let record = RegisteredChannel {
            folded: "#room".to_owned(),
            name: "#Room".to_owned(),
            founder: "alice".to_owned(),
            topic_text: Some("hello".to_owned()),
            topic_setby: "alice".to_owned(),
            topic_setat: 1234,
            mode_flags: MODE_NO_EXTERNAL | MODE_MODERATED,
            key: Some("sekret".to_owned()),
            limit: Some(42),
        };

        {
            let (store, loaded) = ChanRegStore::open(&path).unwrap();
            assert!(loaded.is_empty());
            store.upsert(&record);
        }

        // Reopen a fresh connection: the record must load back verbatim.
        let (_store, loaded) = ChanRegStore::open(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        let got = &loaded[0];
        assert_eq!(got.name, "#Room");
        assert_eq!(got.founder, "alice");
        assert_eq!(got.topic_text.as_deref(), Some("hello"));
        assert_eq!(got.mode_flags, MODE_NO_EXTERNAL | MODE_MODERATED);
        assert_eq!(got.key.as_deref(), Some("sekret"));
        assert_eq!(got.limit, Some(42));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn e2ee_devices_survive_reopen() {
        let path = std::env::temp_dir()
            .join(format!("ferrixd-e2ee-{}.db", std::process::id()))
            .display()
            .to_string();
        let _ = std::fs::remove_file(&path);
        {
            let (store, _) = ChanRegStore::open(&path).unwrap();
            store.save_device("alice", "phone", Some("{}"), 7);
            store.save_device("alice", "laptop", Some("{}"), 8);
            store.save_device("alice", "laptop", None, 9);
        }
        let (store, _) = ChanRegStore::open(&path).unwrap();
        let mut devices = store.load_devices();
        devices.sort();
        assert_eq!(
            devices,
            [
                ("alice".to_owned(), "laptop".to_owned(), "*".to_owned(), 9),
                ("alice".to_owned(), "phone".to_owned(), "{}".to_owned(), 7),
            ],
            "a removal is kept as a tombstone"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn account_upsert_survives_reopen_with_scram_creds() {
        let path = std::env::temp_dir()
            .join(format!("ferrixd-accreg-{}.db", std::process::id()))
            .display()
            .to_string();
        let _ = std::fs::remove_file(&path);

        let creds = crate::scram::derive("hunter2", b"0123456789abcdef", 4096);
        let record = AccountRecord {
            display: "Alice".to_owned(),
            password_hash: Some("$argon2id$fake".to_owned()),
            scram: Some(creds.clone()),
            fingerprints: vec!["ab12".to_owned(), "cd34".to_owned()],
            email: Some("alice@example.test".to_owned()),
            verified: false,
            pending: Some(crate::account::PendingVerification {
                code_hash: "c0de".to_owned(),
                expires_ms: 99,
                new_email: None,
            }),
            created_ms: 1,
            updated_ms: 2,
            passkeys: vec![crate::passkey::Credential {
                id: vec![9, 8, 7],
                alg: crate::passkey::ES256,
                public_key: vec![4; 65],
                sign_count: 3,
                name: "Phone; with spaces".to_owned(),
                created_ms: 5,
                last_used_ms: 6,
                synced: true,
            }],
            user_handle: Some("aGFuZGxl".to_owned()),
            profile: [("pronouns".to_owned(), "they/them; ok".to_owned())].into(),
            login_tokens: vec![crate::account::LoginToken {
                hash: "ab".repeat(32),
                created_ms: 7,
                expires_ms: 8,
                generation: 2,
            }],
            revoked_tokens: vec![crate::account::RevokedToken {
                id: "cd".repeat(8),
                expires_ms: u64::MAX,
                unheld: true,
            }],
            tokens_floor_ms: 5,
            tokens_gen: 2,
            tokens_gen_seen: vec![1],
        };

        {
            let (store, _) = ChanRegStore::open(&path).unwrap();
            assert!(store.load_accounts().is_empty());
            store.upsert_account("alice", &record);
        }

        let (store, _) = ChanRegStore::open(&path).unwrap();
        let loaded = store.load_accounts();
        assert_eq!(loaded.len(), 1);
        let got = &loaded[0];
        assert_eq!(got.display, "Alice");
        assert_eq!(got.passkeys, record.passkeys);
        assert_eq!(got.user_handle, record.user_handle);
        assert_eq!(got.profile, record.profile);
        assert_eq!(got.login_tokens, record.login_tokens);
        assert_eq!(got.revoked_tokens, record.revoked_tokens);
        assert_eq!(got.tokens_floor_ms, 5);
        assert_eq!(got.tokens_gen, 2);
        assert_eq!(got.login_tokens[0].generation, 2);
        assert_eq!(got.password_hash.as_deref(), Some("$argon2id$fake"));
        let got_scram = got.scram.as_ref().unwrap();
        assert_eq!(got_scram.salt, creds.salt);
        assert_eq!(got_scram.iterations, creds.iterations);
        assert_eq!(got_scram.stored_key, creds.stored_key);
        assert_eq!(got_scram.server_key, creds.server_key);
        assert_eq!(got.fingerprints, ["ab12", "cd34"]);
        assert_eq!(got.email.as_deref(), Some("alice@example.test"));
        assert!(!got.verified);
        assert_eq!(got.pending, record.pending);
        assert_eq!((got.created_ms, got.updated_ms), (1, 2));

        // A newer row (here: the passkey removed) is not undone by an older
        // snapshot written after it; a newer write still replaces it.
        let mut newer = record.clone();
        newer.passkeys.clear();
        newer.updated_ms = 3;
        assert!(store.upsert_account("alice", &newer));
        assert!(
            !store.upsert_account("alice", &record),
            "a stale write is skipped, and says so"
        );
        let got = &store.load_accounts()[0];
        assert!(got.passkeys.is_empty());
        assert_eq!(got.updated_ms, 3);

        // An update of the same registration writes; a stale one is kept
        // out and does not count as stored (its content is not on disk).
        let mut later = newer.clone();
        later.updated_ms = 4;
        assert!(store.update_existing_account("alice", &later));
        assert!(!store.update_existing_account("alice", &newer));
        assert_eq!(store.load_accounts()[0].updated_ms, 4);

        store.delete_account("alice").unwrap();
        assert!(store.load_accounts().is_empty());
        // A snapshot taken before the drop never brings the account back.
        later.updated_ms = 5;
        assert!(!store.update_existing_account("alice", &later));
        assert!(store.load_accounts().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_1_3_accounts_table_is_migrated_in_place() {
        let path = std::env::temp_dir()
            .join(format!("ferrixd-accmig-{}.db", std::process::id()))
            .display()
            .to_string();
        let _ = std::fs::remove_file(&path);
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(
                "CREATE TABLE accounts (
                    folded TEXT PRIMARY KEY, display TEXT NOT NULL, password_hash TEXT,
                    scram_salt BLOB, scram_iterations INTEGER,
                    scram_stored_key BLOB, scram_server_key BLOB);
                 INSERT INTO accounts (folded, display, password_hash)
                    VALUES ('bob', 'Bob', '$argon2id$old');",
            )
            .unwrap();
        }
        let (store, _) = ChanRegStore::open(&path).unwrap();
        let loaded = store.load_accounts();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].display, "Bob");
        assert!(loaded[0].verified, "1.3 accounts stay usable");
        assert!(loaded[0].fingerprints.is_empty());
        let _ = std::fs::remove_file(&path);
    }
}
