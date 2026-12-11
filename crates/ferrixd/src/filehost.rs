//! File uploads (`soju.im/FILEHOST`, `[filehost]`).
//!
//! Logged-in users `POST` a file to `<web base>/upload` with HTTP Basic auth
//! (their account credentials) and get back `201 Created` with a `Location`
//! to paste into a message; see [`crate::web`] for the HTTP side and
//! <https://soju.im/filehost> for the spec.
//!
//! Policy: a MIME allow-list (`type/*` wildcards), a size limit, a per-account
//! storage quota and hourly upload rate, retention (expired files are purged
//! hourly), and a duration cap for Ogg/Opus voice messages (read from the
//! last Ogg page's granule position — no decoding).
//!
//! Zero knowledge: by default (`encryption = "required"`) only uploads that
//! the client encrypted end to end are accepted — the [`ENCRYPTED_MIME`]
//! container (see [`is_encrypted_container`]). The client encrypts the file
//! together with its real name and type under a fresh random key that
//! travels only in the link's `#fragment`, which browsers never send to the
//! server; it pads the plaintext so the stored size reveals little. The
//! server therefore stores and serves opaque ciphertext under the neutral
//! name [`ENCRYPTED_NAME`]: it never holds a key, a file name, a file type or
//! content, and neither do the storage backend, the index or backups. The
//! type allow-list and the voice-length check cannot apply to ciphertext;
//! size, quota, rate and retention still do.
//!
//! Storage is a local directory or any S3-compatible object store, spoken to
//! with AWS Signature V4 over the built-in HTTP client. An SQLite index keeps
//! owner, name, type, size and time per file.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::config::{FilehostConfig, StorageConfig, UploadEncryption};
use crate::netclient;

/// Content type of a client-side encrypted upload.
pub const ENCRYPTED_MIME: &str = "application/vnd.ferrix.encrypted";

/// The stored (and URL) name of every encrypted upload: the real name is
/// inside the ciphertext.
pub const ENCRYPTED_NAME: &str = "encrypted";

/// Magic bytes opening the encrypted container (format version 1):
/// `"FXE1" ‖ IV (12) ‖ AES-256-GCM ciphertext ‖ tag (16)`, the magic being
/// the additional authenticated data.
pub const ENCRYPTED_MAGIC: &[u8; 4] = b"FXE1";

/// Smallest well-formed container: magic, IV, a 4-byte header length and
/// the GCM tag.
const ENCRYPTED_MIN_LEN: usize = 4 + 12 + 4 + 16;

/// Whether `body` is shaped like an encrypted container. The server cannot
/// (and must not be able to) check more than the framing.
#[must_use]
pub fn is_encrypted_container(body: &[u8]) -> bool {
    body.len() >= ENCRYPTED_MIN_LEN && body.starts_with(ENCRYPTED_MAGIC)
}

/// One stored upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// Random id (32 hex characters).
    pub id: String,
    /// Owning account (folded).
    pub account: String,
    /// Sanitised file name.
    pub name: String,
    /// MIME type (without parameters).
    pub mime: String,
    /// Size in bytes.
    pub size: u64,
    /// Upload time (epoch ms).
    pub created_ms: u64,
}

/// Why an upload was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadError {
    /// The MIME type is not on the allow-list.
    TypeNotAllowed,
    /// Larger than `max_bytes`.
    TooLarge,
    /// The account's quota would be exceeded.
    QuotaExceeded,
    /// Too many uploads this hour.
    RateLimited,
    /// A voice message longer than `voice_max_secs`, or not valid Ogg.
    VoiceRejected,
    /// A plain upload while `encryption = "required"`.
    EncryptionRequired,
    /// Declared as encrypted but not an encrypted container.
    MalformedCiphertext,
    /// The storage backend failed.
    Storage(String),
    /// The uploading account was deleted while the upload was stored.
    AccountGone,
}

impl UploadError {
    /// The HTTP status and message for this error.
    #[must_use]
    pub fn status(&self) -> (u16, String) {
        match self {
            Self::TypeNotAllowed => (415, "file type not allowed".to_owned()),
            Self::TooLarge => (413, "file too large".to_owned()),
            Self::QuotaExceeded => (413, "storage quota exceeded".to_owned()),
            Self::RateLimited => (429, "too many uploads, try again later".to_owned()),
            Self::VoiceRejected => (
                413,
                "voice message too long or not valid Ogg/Opus".to_owned(),
            ),
            Self::EncryptionRequired => (
                415,
                format!("uploads must be end-to-end encrypted ({ENCRYPTED_MIME})"),
            ),
            Self::MalformedCiphertext => (400, "malformed encrypted upload".to_owned()),
            Self::Storage(_) => (503, "storage unavailable".to_owned()),
            Self::AccountGone => (401, "authentication required".to_owned()),
        }
    }
}

/// The file host.
#[derive(Debug)]
pub struct FileHost {
    config: RwLock<FilehostConfig>,
    storage: Storage,
    index: Mutex<Connection>,
    base_url: String,
    windows: DashMap<String, VecDeque<u64>>,
    /// Bytes of uploads in flight per account (quota reservations), so
    /// concurrent uploads cannot overshoot the quota together.
    reserved: Mutex<std::collections::HashMap<String, u64>>,
}

impl FileHost {
    /// Open the storage and index.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory, index or S3 credentials are
    /// unusable.
    pub fn open(config: &FilehostConfig, base_url: &str) -> Result<Arc<Self>> {
        let (storage, default_index) = match &config.storage {
            StorageConfig::Local { path } => {
                let dir = PathBuf::from(path);
                std::fs::create_dir_all(&dir)
                    .with_context(|| format!("creating upload directory {}", dir.display()))?;
                let index = dir.join("index.db");
                (Storage::Local(dir), Some(index))
            }
            StorageConfig::S3 {
                endpoint,
                region,
                bucket,
                access_key_env,
                secret_key_env,
                path_style,
                prefix,
            } => {
                let env = |var: &str| {
                    std::env::var(var)
                        .ok()
                        .filter(|v| !v.is_empty())
                        .with_context(|| format!("S3 credential variable {var} is not set"))
                };
                let endpoint = netclient::Url::parse(endpoint).context("filehost S3 endpoint")?;
                (
                    Storage::S3(S3 {
                        endpoint,
                        region: region.clone(),
                        bucket: bucket.clone(),
                        access_key: env(access_key_env)?,
                        secret_key: env(secret_key_env)?,
                        path_style: *path_style,
                        prefix: prefix.trim_matches('/').to_owned(),
                        max_body: config.max_bytes,
                    }),
                    None,
                )
            }
        };
        let index_path = config
            .index
            .as_ref()
            .map(PathBuf::from)
            .or(default_index)
            .context("[filehost] needs an index path")?;
        let index = Connection::open(&index_path)
            .with_context(|| format!("opening upload index {}", index_path.display()))?;
        index
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE IF NOT EXISTS uploads (
                    id         TEXT PRIMARY KEY,
                    account    TEXT NOT NULL,
                    name       TEXT NOT NULL,
                    mime       TEXT NOT NULL,
                    size       INTEGER NOT NULL,
                    created_ms INTEGER NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS uploads_account ON uploads(account);
                 CREATE INDEX IF NOT EXISTS uploads_created ON uploads(created_ms);
                 -- Stored objects of refused uploads whose deletion failed:
                 -- never served, retried until the storage lets them go.
                 CREATE TABLE IF NOT EXISTS pending_deletes (id TEXT PRIMARY KEY);",
            )
            .context("initialising the upload index")?;
        Ok(Arc::new(Self {
            config: RwLock::new(config.clone()),
            storage,
            index: Mutex::new(index),
            base_url: base_url.trim_end_matches('/').to_owned(),
            windows: DashMap::new(),
            reserved: Mutex::new(std::collections::HashMap::new()),
        }))
    }

    /// Replace the limits (REHASH). The storage backend is fixed at startup.
    pub fn set_config(&self, config: FilehostConfig) {
        *self.config.write() = config;
    }

    /// The current limits.
    #[must_use]
    pub fn config(&self) -> FilehostConfig {
        self.config.read().clone()
    }

    /// The upload endpoint advertised as `soju.im/FILEHOST`.
    #[must_use]
    pub fn upload_url(&self) -> String {
        format!("{}/upload", self.base_url)
    }

    /// The public URL of an upload.
    #[must_use]
    pub fn file_url(&self, upload: &Upload) -> String {
        format!(
            "{}/files/{}/{}",
            self.base_url,
            upload.id,
            crate::httpd::percent_encode(&upload.name)
        )
    }

    /// The types `Accept-Post` advertises: only the encrypted container
    /// when encryption is required, else it and the allow-list.
    #[must_use]
    pub fn accepted_types(&self) -> Vec<String> {
        let config = self.config.read();
        let mut types = vec![ENCRYPTED_MIME.to_owned()];
        if config.encryption == UploadEncryption::Optional {
            types.extend(config.allowed_types.iter().cloned());
        }
        types
    }

    /// Whether `mime` is on the allow-list.
    #[must_use]
    pub fn type_allowed(&self, mime: &str) -> bool {
        let mime = base_mime(mime);
        self.config.read().allowed_types.iter().any(|pattern| {
            let pattern = pattern.to_ascii_lowercase();
            pattern == "*/*"
                || pattern == mime
                || pattern
                    .strip_suffix("/*")
                    .is_some_and(|top| mime.split('/').next() == Some(top))
        })
    }

    /// Bytes `account` currently stores.
    #[must_use]
    pub fn usage(&self, account: &str) -> u64 {
        self.index
            .lock()
            .query_row(
                "SELECT COALESCE(SUM(size), 0) FROM uploads WHERE account = ?1",
                params![account],
                |row| row.get::<_, i64>(0),
            )
            .map_or(0, |n| n as u64)
    }

    /// Store an upload for `account` (folded).
    ///
    /// # Errors
    ///
    /// Returns why the upload was refused.
    pub async fn upload(
        &self,
        account: &str,
        filename: &str,
        mime: &str,
        body: Vec<u8>,
    ) -> Result<Upload, UploadError> {
        self.upload_for(account, filename, mime, body, &|| true)
            .await
    }

    /// [`FileHost::upload`] for an account that may be deleted meanwhile:
    /// `owner_live` is asked under the index lock right before the upload is
    /// published. If it says no, the stored object is discarded (a purge
    /// that started already would miss it); if it says yes, a purge that
    /// follows the deletion sees the new row.
    ///
    /// # Errors
    ///
    /// As [`FileHost::upload`], and [`UploadError::AccountGone`].
    pub async fn upload_for(
        &self,
        account: &str,
        filename: &str,
        mime: &str,
        body: Vec<u8>,
        owner_live: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<Upload, UploadError> {
        let config = self.config();
        let mime = base_mime(mime);
        if body.len() > config.max_bytes {
            return Err(UploadError::TooLarge);
        }
        let filename = if mime == ENCRYPTED_MIME {
            if !is_encrypted_container(&body) {
                return Err(UploadError::MalformedCiphertext);
            }
            // Never keep a client-supplied name next to ciphertext: it
            // could leak what the encryption hides.
            ENCRYPTED_NAME
        } else {
            if config.encryption == UploadEncryption::Required {
                return Err(UploadError::EncryptionRequired);
            }
            if !self.type_allowed(&mime) {
                return Err(UploadError::TypeNotAllowed);
            }
            if config.voice_max_secs > 0
                && matches!(mime.as_str(), "audio/ogg" | "audio/opus")
                && ogg_opus_duration_secs(&body).is_none_or(|secs| secs > config.voice_max_secs)
            {
                return Err(UploadError::VoiceRejected);
            }
            filename
        };
        let size = body.len() as u64;
        if !self.reserve(account, size, config.quota_bytes) {
            return Err(UploadError::QuotaExceeded);
        }
        let result = self
            .store(account, filename, mime, body, &config, owner_live)
            .await;
        self.release(account, size);
        result
    }

    /// Reserve `size` bytes of `account`'s quota (0 = unlimited) for an
    /// upload in flight; `false` when stored plus in-flight bytes would
    /// exceed it.
    fn reserve(&self, account: &str, size: u64, quota: u64) -> bool {
        let mut reserved = self.reserved.lock();
        let pending = reserved.get(account).copied().unwrap_or(0);
        if quota > 0 && self.usage(account) + pending + size > quota {
            return false;
        }
        *reserved.entry(account.to_owned()).or_default() += size;
        true
    }

    fn release(&self, account: &str, size: u64) {
        let mut reserved = self.reserved.lock();
        if let Some(pending) = reserved.get_mut(account) {
            *pending = pending.saturating_sub(size);
            if *pending == 0 {
                reserved.remove(account);
            }
        }
    }

    async fn store(
        &self,
        account: &str,
        filename: &str,
        mime: String,
        body: Vec<u8>,
        config: &FilehostConfig,
        owner_live: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<Upload, UploadError> {
        if !self.allow_upload(account, config.uploads_per_hour) {
            return Err(UploadError::RateLimited);
        }
        let upload = Upload {
            id: random_id(),
            account: account.to_owned(),
            name: sanitize_filename(filename),
            mime,
            size: body.len() as u64,
            created_ms: crate::state::now_millis(),
        };
        self.storage
            .put(&upload.id, &upload.mime, body)
            .await
            .map_err(|e| {
                warn!(err = %e, "filehost: storing an upload failed");
                UploadError::Storage(e.to_string())
            })?;
        let inserted = {
            // Checked and published in one step under the index lock, which
            // a purge of the account takes to find its uploads.
            let index = self.index.lock();
            if owner_live() {
                index
                    .execute(
                        "INSERT INTO uploads (id, account, name, mime, size, created_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            upload.id,
                            upload.account,
                            upload.name,
                            upload.mime,
                            upload.size as i64,
                            upload.created_ms as i64
                        ],
                    )
                    .map(|_| ())
                    .map_err(|err| UploadError::Storage(err.to_string()))
            } else {
                Err(UploadError::AccountGone)
            }
        };
        if let Err(err) = inserted {
            self.discard(&upload.id).await;
            return Err(err);
        }
        info!(
            event = "filehost.upload",
            id = %upload.id,
            account = %upload.account,
            mime = %upload.mime,
            size = upload.size,
            "file uploaded"
        );
        Ok(upload)
    }

    fn allow_upload(&self, account: &str, per_hour: u32) -> bool {
        let now = crate::state::now_millis();
        let mut window = self.windows.entry(account.to_owned()).or_default();
        while window
            .front()
            .is_some_and(|&t| now.saturating_sub(t) >= 3_600_000)
        {
            window.pop_front();
        }
        if window.len() >= per_hour as usize {
            return false;
        }
        window.push_back(now);
        true
    }

    /// Look an upload up by id.
    #[must_use]
    pub fn find(&self, id: &str) -> Option<Upload> {
        if !valid_id(id) {
            return None;
        }
        self.index
            .lock()
            .query_row(
                "SELECT id, account, name, mime, size, created_ms FROM uploads WHERE id = ?1",
                params![id],
                row_to_upload,
            )
            .optional()
            .ok()
            .flatten()
    }

    /// An upload's metadata and content.
    pub async fn get(&self, id: &str) -> Option<(Upload, Vec<u8>)> {
        let upload = self.find(id)?;
        match self.storage.get(id).await {
            Ok(Some(body)) => Some((upload, body)),
            Ok(None) => None,
            Err(err) => {
                warn!(%err, %id, "filehost: reading an upload failed");
                None
            }
        }
    }

    /// Delete an upload; only its owner (or `force`) may. If the storage
    /// or the index refuses, the upload stays listed so the deletion can be
    /// tried again.
    pub async fn delete(&self, id: &str, account: &str, force: bool) -> DeleteOutcome {
        let Some(upload) = self.find(id) else {
            return DeleteOutcome::NotFound;
        };
        if !force && upload.account != account {
            return DeleteOutcome::NotFound;
        }
        if let Err(err) = self.storage.delete(&upload.id).await {
            warn!(%err, id = %upload.id, "filehost: deleting an upload failed");
            return DeleteOutcome::Failed;
        }
        match self
            .index
            .lock()
            .execute("DELETE FROM uploads WHERE id = ?1", params![upload.id])
        {
            Ok(_) => DeleteOutcome::Deleted,
            Err(err) => {
                warn!(%err, id = %upload.id, "filehost: unlisting a deleted upload failed");
                DeleteOutcome::Failed
            }
        }
    }

    /// Remove an upload nobody asked for by hand (retention, a dropped
    /// account): it is unlisted either way, and an object the storage
    /// refuses to delete is retried by [`FileHost::retry_pending_deletes`].
    async fn remove(&self, upload: &Upload) {
        self.discard(&upload.id).await;
        let _ = self
            .index
            .lock()
            .execute("DELETE FROM uploads WHERE id = ?1", params![upload.id]);
    }

    fn select(&self, sql: &str, arg: rusqlite::types::Value) -> Vec<Upload> {
        let index = self.index.lock();
        let Ok(mut stmt) = index.prepare(sql) else {
            return Vec::new();
        };
        stmt.query_map(params![arg], row_to_upload)
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    /// Delete the stored object of a refused or unlisted upload (not
    /// served). If the storage refuses, it is noted and retried by
    /// [`FileHost::retry_pending_deletes`].
    async fn discard(&self, id: &str) {
        if let Err(err) = self.storage.delete(id).await {
            warn!(event = "filehost.discard_failed", id = %id, error = %err, "could not delete a refused upload; will retry");
            let noted = self.index.lock().execute(
                "INSERT OR IGNORE INTO pending_deletes (id) VALUES (?1)",
                params![id],
            );
            if let Err(err) = noted {
                warn!(event = "filehost.discard_unrecorded", id = %id, error = %err, "could not record a refused upload for deletion");
            }
        }
    }

    /// Retry the deletions [`FileHost::discard`] could not finish. Returns
    /// how many went through.
    pub async fn retry_pending_deletes(&self) -> usize {
        let ids: Vec<String> = {
            let index = self.index.lock();
            index
                .prepare("SELECT id FROM pending_deletes")
                .and_then(|mut stmt| {
                    stmt.query_map([], |row| row.get::<_, String>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap_or_default()
        };
        let mut done = 0;
        for id in ids {
            if self.storage.delete(&id).await.is_ok() {
                let _ = self
                    .index
                    .lock()
                    .execute("DELETE FROM pending_deletes WHERE id = ?1", params![id]);
                done += 1;
            }
        }
        done
    }

    /// Delete uploads past `retention_days`. Returns how many.
    pub async fn purge_expired(&self) -> usize {
        let days = self.config.read().retention_days;
        if days == 0 {
            return 0;
        }
        // Saturating: an absurd retention must mean "keep", never wrap
        // around to a cutoff in the future (which would delete every file).
        let cutoff = crate::state::now_millis().saturating_sub(days.saturating_mul(86_400_000));
        let expired = self.select(
            "SELECT id, account, name, mime, size, created_ms FROM uploads WHERE created_ms < ?1",
            rusqlite::types::Value::Integer(cutoff as i64),
        );
        for upload in &expired {
            self.remove(upload).await;
        }
        expired.len()
    }

    /// Delete every upload of a dropped account. Returns how many.
    pub async fn purge_account(&self, account: &str) -> usize {
        let owned = self.select(
            "SELECT id, account, name, mime, size, created_ms FROM uploads WHERE account = ?1",
            rusqlite::types::Value::Text(account.to_owned()),
        );
        for upload in &owned {
            self.remove(upload).await;
        }
        owned.len()
    }
}

/// What [`FileHost::delete`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// The object and its index row are gone.
    Deleted,
    /// No such upload of that account.
    NotFound,
    /// The storage or the index refused; the upload is still listed.
    Failed,
}

fn row_to_upload(row: &rusqlite::Row<'_>) -> rusqlite::Result<Upload> {
    Ok(Upload {
        id: row.get(0)?,
        account: row.get(1)?,
        name: row.get(2)?,
        mime: row.get(3)?,
        size: row.get::<_, i64>(4)? as u64,
        created_ms: row.get::<_, i64>(5)? as u64,
    })
}

/// Purge expired uploads (and retry failed deletions) hourly, forever.
pub fn spawn_retention(host: Arc<FileHost>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tick.tick().await;
            host.retry_pending_deletes().await;
            let purged = host.purge_expired().await;
            if purged > 0 {
                info!(event = "filehost.purge", purged, "expired uploads deleted");
            }
        }
    });
}

/// The MIME type without parameters, lower-cased.
#[must_use]
pub fn base_mime(mime: &str) -> String {
    mime.split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

/// A safe display file name: the last path component, without control
/// characters, quotes or separators, at most 128 bytes; `upload` if empty.
#[must_use]
pub fn sanitize_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut out = String::new();
    for c in base.chars() {
        // Bidi overrides would let `invoice\u{202E}fdp.exe` pass for
        // `invoiceexe.pdf`; zero-width characters hide what a name is.
        if c.is_control()
            || crate::casemap::is_invisible(c)
            || matches!(c, '"' | '\'' | '<' | '>' | ':' | '|' | '?' | '*')
        {
            continue;
        }
        if out.len() + c.len_utf8() > 128 {
            break;
        }
        out.push(c);
    }
    let out = out.trim().trim_start_matches('.').to_owned();
    if out.is_empty() {
        "upload".to_owned()
    } else {
        out
    }
}

/// The `filename` of a `Content-Disposition` header (`filename*=UTF-8''…`
/// preferred over `filename="…"`).
#[must_use]
pub fn disposition_filename(header: &str) -> Option<String> {
    let mut plain = None;
    for part in header.split(';').map(str::trim) {
        if let Some(v) = part.strip_prefix("filename*=") {
            let encoded = v.split_once("''").map_or(v, |(_, rest)| rest);
            if let Some(decoded) = crate::httpd::percent_decode(encoded) {
                return Some(decoded);
            }
        } else if let Some(v) = part.strip_prefix("filename=") {
            plain = Some(v.trim_matches('"').to_owned());
        }
    }
    plain
}

/// Whether `id` looks like one of ours.
#[must_use]
pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn random_id() -> String {
    let mut bytes = [0u8; 16];
    // Entropy failure is not recoverable in any useful way; a time-derived
    // fallback still keeps ids unique (though guessable) on such a system.
    if getrandom::fill(&mut bytes).is_err() {
        bytes[..8].copy_from_slice(&crate::state::now_millis().to_le_bytes());
    }
    hex(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The playback length of an Ogg/Opus file in whole seconds (rounded up):
/// the last page's granule position minus the `OpusHead` pre-skip, at
/// Opus's fixed 48 kHz granule rate. `None` if it is not Ogg/Opus.
#[must_use]
pub fn ogg_opus_duration_secs(data: &[u8]) -> Option<u64> {
    if !data.starts_with(b"OggS") {
        return None;
    }
    let head = memchr::memmem::find(data, b"OpusHead")?;
    let pre_skip = u64::from(u16::from_le_bytes([
        *data.get(head + 10)?,
        *data.get(head + 11)?,
    ]));
    let last = memchr::memmem::rfind(data, b"OggS")?;
    let granule = u64::from_le_bytes(data.get(last + 6..last + 14)?.try_into().ok()?);
    if granule == u64::MAX {
        return None; // "no packet ends on this page"
    }
    Some(granule.saturating_sub(pre_skip).div_ceil(48_000))
}

// ---------------------------------------------------------------------------
// Storage backends
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum Storage {
    Local(PathBuf),
    S3(S3),
}

impl Storage {
    async fn put(&self, id: &str, mime: &str, body: Vec<u8>) -> std::io::Result<()> {
        match self {
            Self::Local(dir) => {
                let tmp = dir.join(format!(".{id}.tmp"));
                tokio::fs::write(&tmp, body).await?;
                tokio::fs::rename(&tmp, dir.join(id)).await
            }
            Self::S3(s3) => {
                let response = s3.request("PUT", id, Some((&body, mime))).await?;
                s3_check(&response)
            }
        }
    }

    async fn get(&self, id: &str) -> std::io::Result<Option<Vec<u8>>> {
        match self {
            Self::Local(dir) => match tokio::fs::read(dir.join(id)).await {
                Ok(body) => Ok(Some(body)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(err) => Err(err),
            },
            Self::S3(s3) => {
                let response = s3.request("GET", id, None).await?;
                if response.status == 404 {
                    return Ok(None);
                }
                s3_check(&response)?;
                Ok(Some(response.body))
            }
        }
    }

    async fn delete(&self, id: &str) -> std::io::Result<()> {
        match self {
            Self::Local(dir) => match tokio::fs::remove_file(dir.join(id)).await {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
                _ => Ok(()),
            },
            Self::S3(s3) => {
                let response = s3.request("DELETE", id, None).await?;
                if response.status == 404 {
                    return Ok(());
                }
                s3_check(&response)
            }
        }
    }
}

fn s3_check(response: &netclient::Response) -> std::io::Result<()> {
    if response.is_success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "S3 answered {}: {}",
            response.status,
            String::from_utf8_lossy(&response.body)
                .chars()
                .take(200)
                .collect::<String>()
        )))
    }
}

/// An S3-compatible bucket.
struct S3 {
    endpoint: netclient::Url,
    region: String,
    bucket: String,
    access_key: String,
    secret_key: String,
    path_style: bool,
    prefix: String,
    max_body: usize,
}

impl std::fmt::Debug for S3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

impl S3 {
    /// The object URL and canonical URI for `id`.
    fn object(&self, id: &str) -> (netclient::Url, String) {
        let key = if self.prefix.is_empty() {
            id.to_owned()
        } else {
            format!("{}/{id}", self.prefix)
        };
        let key_path: String = key
            .split('/')
            .map(crate::httpd::percent_encode)
            .collect::<Vec<_>>()
            .join("/");
        let base = self.endpoint.path.trim_end_matches('/');
        let mut url = self.endpoint.clone();
        if self.path_style {
            url.path = format!(
                "{base}/{}/{key_path}",
                crate::httpd::percent_encode(&self.bucket)
            );
        } else {
            url.host = format!("{}.{}", self.bucket, self.endpoint.host);
            url.path = format!("{base}/{key_path}");
        }
        let uri = url.path.clone();
        (url, uri)
    }

    async fn request(
        &self,
        method: &str,
        id: &str,
        body: Option<(&[u8], &str)>,
    ) -> std::io::Result<netclient::Response> {
        let (url, uri) = self.object(id);
        let payload_hash = hex(&Sha256::digest(body.map_or(&[][..], |(b, _)| b)));
        let amz_date = amz_date(crate::state::now_millis());
        let host = url.host_header();
        let authorization = sigv4_authorization(&SigV4 {
            method,
            uri: &uri,
            query: "",
            headers: &[
                ("host", &host),
                ("x-amz-content-sha256", &payload_hash),
                ("x-amz-date", &amz_date),
            ],
            payload_hash: &payload_hash,
            amz_date: &amz_date,
            region: &self.region,
            access_key: &self.access_key,
            secret_key: &self.secret_key,
        });
        let scheme = if url.tls { "https" } else { "http" };
        let full = format!("{scheme}://{host}{}", url.path);
        let mut headers: Vec<(&str, &str)> = vec![
            ("x-amz-content-sha256", &payload_hash),
            ("x-amz-date", &amz_date),
            ("Authorization", &authorization),
        ];
        if let Some((_, mime)) = body {
            headers.push(("Content-Type", mime));
        }
        netclient::request(
            method,
            &full,
            &headers,
            body.map(|(b, _)| b),
            netclient::Limits {
                timeout: std::time::Duration::from_secs(120),
                max_body: self.max_body.max(64 * 1024),
            },
        )
        .await
    }
}

/// `YYYYMMDD'T'HHMMSS'Z'` for an epoch-ms instant.
fn amz_date(millis: u64) -> String {
    // format_server_time gives `YYYY-MM-DDTHH:MM:SS.mmmZ`.
    let iso = crate::state::format_server_time(millis);
    let mut out: String = iso
        .chars()
        .take(19)
        .filter(|c| !matches!(c, '-' | ':'))
        .collect();
    out.push('Z');
    out
}

/// Inputs to an AWS Signature V4 `Authorization` header.
struct SigV4<'a> {
    method: &'a str,
    uri: &'a str,
    query: &'a str,
    /// Signed headers, lower-case names, sorted by name.
    headers: &'a [(&'a str, &'a str)],
    payload_hash: &'a str,
    amz_date: &'a str,
    region: &'a str,
    access_key: &'a str,
    secret_key: &'a str,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
        return Vec::new(); // HMAC accepts keys of any length
    };
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn sigv4_authorization(s: &SigV4<'_>) -> String {
    let canonical_headers: String = s
        .headers
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let signed_headers = s
        .headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");
    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        s.method, s.uri, s.query, s.payload_hash
    );
    let date = &s.amz_date[..8];
    let scope = format!("{date}/{}/s3/aws4_request", s.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        s.amz_date,
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let k_date = hmac_sha256(format!("AWS4{}", s.secret_key).as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, s.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex(&hmac_sha256(&k_signing, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        s.access_key
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_matches_the_aws_documentation_example() {
        // "Example: GET Object" from the AWS S3 SigV4 documentation.
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let auth = sigv4_authorization(&SigV4 {
            method: "GET",
            uri: "/test.txt",
            query: "",
            headers: &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                ("x-amz-content-sha256", empty),
                ("x-amz-date", "20130524T000000Z"),
            ],
            payload_hash: empty,
            amz_date: "20130524T000000Z",
            region: "us-east-1",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        });
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(amz_date(1_369_353_600_000), "20130524T000000Z");
    }

    #[test]
    fn s3_object_addressing() {
        let s3 = S3 {
            endpoint: netclient::Url::parse("https://minio.local:9000").unwrap(),
            region: "us-east-1".into(),
            bucket: "chat".into(),
            access_key: "a".into(),
            secret_key: "s".into(),
            path_style: true,
            prefix: "up".into(),
            max_body: 1,
        };
        let (url, uri) = s3.object("abc");
        assert_eq!(url.host_header(), "minio.local:9000");
        assert_eq!(uri, "/chat/up/abc");
        let vhost = S3 {
            path_style: false,
            prefix: String::new(),
            ..s3
        };
        let (url, uri) = vhost.object("abc");
        assert_eq!(url.host_header(), "chat.minio.local:9000");
        assert_eq!(uri, "/abc");
    }

    #[test]
    fn names_and_dispositions_are_sanitised() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("C:\\x\\a\"b.png"), "ab.png");
        assert_eq!(sanitize_filename(".hidden"), "hidden");
        assert_eq!(sanitize_filename("\u{0}\n"), "upload");
        assert_eq!(
            sanitize_filename("invoice\u{202E}fdp.exe"),
            "invoicefdp.exe"
        );
        assert_eq!(sanitize_filename("a\u{200B}b\u{2066}.png"), "ab.png");
        assert_eq!(
            disposition_filename("attachment; filename=\"cat.png\"").as_deref(),
            Some("cat.png")
        );
        assert_eq!(
            disposition_filename("inline; filename=\"x\"; filename*=UTF-8''K%C3%A4tzchen.png")
                .as_deref(),
            Some("Kätzchen.png")
        );
        assert_eq!(base_mime("Audio/Ogg; codecs=opus"), "audio/ogg");
    }

    /// A minimal two-page Ogg/Opus stream ending at `granule`.
    pub(crate) fn ogg(granule: u64) -> Vec<u8> {
        let mut data = b"OggS".to_vec();
        data.extend_from_slice(&[0, 2]);
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&[0; 13]);
        data.extend_from_slice(b"OpusHead\x01\x02");
        data.extend_from_slice(&312u16.to_le_bytes());
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(b"OggS");
        data.extend_from_slice(&[0, 4]);
        data.extend_from_slice(&granule.to_le_bytes());
        data.extend_from_slice(&[0; 13]);
        data
    }

    #[test]
    fn opus_duration_from_the_last_granule() {
        assert_eq!(ogg_opus_duration_secs(&ogg(312 + 48_000 * 10)), Some(10));
        assert_eq!(
            ogg_opus_duration_secs(&ogg(312 + 48_000 * 10 + 1)),
            Some(11)
        );
        assert_eq!(ogg_opus_duration_secs(b"RIFF...."), None);
    }

    #[tokio::test]
    async fn local_uploads_respect_policy() {
        let dir = std::env::temp_dir().join(format!("ferrixd-filehost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = FilehostConfig {
            enabled: true,
            max_bytes: 100,
            quota_bytes: 150,
            uploads_per_hour: 3,
            voice_max_secs: 60,
            encryption: UploadEncryption::Optional,
            storage: StorageConfig::Local {
                path: dir.display().to_string(),
            },
            ..FilehostConfig::default()
        };
        let host = FileHost::open(&config, "https://chat.test/").unwrap();
        assert_eq!(host.upload_url(), "https://chat.test/upload");

        let up = host
            .upload(
                "alice",
                "../a b.txt",
                "text/plain; charset=utf-8",
                b"hello".to_vec(),
            )
            .await
            .unwrap();
        assert_eq!(up.name, "a b.txt");
        assert_eq!(
            host.file_url(&up),
            format!("https://chat.test/files/{}/a%20b.txt", up.id)
        );
        let (meta, body) = host.get(&up.id).await.unwrap();
        assert_eq!(
            (meta.mime.as_str(), body.as_slice()),
            ("text/plain", &b"hello"[..])
        );

        assert_eq!(
            host.upload("alice", "x.html", "text/html", vec![1]).await,
            Err(UploadError::TypeNotAllowed)
        );
        assert_eq!(
            host.upload("alice", "x.txt", "text/plain", vec![0; 101])
                .await,
            Err(UploadError::TooLarge)
        );
        assert_eq!(
            host.upload("alice", "v.ogg", "audio/ogg", ogg(312 + 48_000 * 61))
                .await,
            Err(UploadError::VoiceRejected)
        );
        host.upload("alice", "x.txt", "text/plain", vec![0; 100])
            .await
            .unwrap();
        assert_eq!(
            host.upload("alice", "x.txt", "text/plain", vec![0; 50])
                .await,
            Err(UploadError::QuotaExceeded)
        );
        host.upload("alice", "v.ogg", "audio/ogg", ogg(312 + 48_000))
            .await
            .unwrap_err();
        assert_eq!(
            host.upload("bob", "x.txt", "text/plain", vec![1])
                .await
                .map(|u| u.size),
            Ok(1)
        );

        assert_eq!(
            host.delete(&up.id, "bob", false).await,
            DeleteOutcome::NotFound,
            "not the owner"
        );
        assert_eq!(
            host.delete(&up.id, "alice", false).await,
            DeleteOutcome::Deleted
        );
        assert!(host.get(&up.id).await.is_none());
        assert_eq!(host.purge_account("alice").await, 1);
        assert_eq!(host.usage("alice"), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A well-framed encrypted container of `len` bytes.
    fn sealed(len: usize) -> Vec<u8> {
        let mut body = ENCRYPTED_MAGIC.to_vec();
        body.resize(len, 0xa5);
        body
    }

    #[tokio::test]
    async fn encryption_is_required_by_default() {
        let dir =
            std::env::temp_dir().join(format!("ferrixd-filehost-e2ee-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = FilehostConfig {
            enabled: true,
            max_bytes: 1000,
            storage: StorageConfig::Local {
                path: dir.display().to_string(),
            },
            ..FilehostConfig::default()
        };
        assert_eq!(config.encryption, UploadEncryption::Required);
        let host = FileHost::open(&config, "https://chat.test").unwrap();
        assert_eq!(host.accepted_types(), vec![ENCRYPTED_MIME.to_owned()]);

        // Plain files are refused, whatever their type.
        assert_eq!(
            host.upload("alice", "a.png", "image/png", vec![1; 50])
                .await,
            Err(UploadError::EncryptionRequired)
        );
        // Declared ciphertext must be framed as such.
        assert_eq!(
            host.upload("alice", "x", ENCRYPTED_MIME, b"FXE1short".to_vec())
                .await,
            Err(UploadError::MalformedCiphertext)
        );
        assert_eq!(
            host.upload("alice", "x", ENCRYPTED_MIME, vec![0; 100])
                .await,
            Err(UploadError::MalformedCiphertext)
        );
        assert_eq!(
            host.upload("alice", "x", ENCRYPTED_MIME, sealed(1001))
                .await,
            Err(UploadError::TooLarge)
        );

        // Ciphertext is stored under a neutral name, whatever the client
        // called it, and served back byte for byte.
        let up = host
            .upload("alice", "secret-plans.pdf", ENCRYPTED_MIME, sealed(200))
            .await
            .unwrap();
        assert_eq!(up.name, ENCRYPTED_NAME);
        assert_eq!(up.mime, ENCRYPTED_MIME);
        assert_eq!(
            host.file_url(&up),
            format!("https://chat.test/files/{}/encrypted", up.id)
        );
        let (_, body) = host.get(&up.id).await.unwrap();
        assert_eq!(body, sealed(200));
        let stored = std::fs::read(dir.join(&up.id)).unwrap();
        assert!(is_encrypted_container(&stored));

        // Optional mode still takes ciphertext, bypassing the type list
        // (the server cannot know the type), and plain files again.
        host.set_config(FilehostConfig {
            encryption: UploadEncryption::Optional,
            ..host.config()
        });
        assert!(host.accepted_types().len() > 1);
        host.upload("alice", "a.png", "image/png", vec![1; 50])
            .await
            .unwrap();
        host.upload("alice", "x", ENCRYPTED_MIME, sealed(100))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
