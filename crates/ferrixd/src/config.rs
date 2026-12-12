//! Configuration model and loading.
//!
//! The schema is strict: unknown keys are a hard error (`deny_unknown_fields`),
//! so a typo fails loudly at startup rather than silently disabling a security
//! control.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ferrix_protocol::Limits;
use serde::Deserialize;

/// Top-level daemon configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Server identity and listen addresses.
    pub server: ServerConfig,
    /// TLS material.
    pub tls: TlsConfig,
    /// Wire-length and timing budgets.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Seed accounts for SASL. Self-registered accounts are stored separately
    /// (see `[persistence]`) and merged on top of these.
    #[serde(default)]
    pub accounts: Vec<AccountConfig>,
    /// IRC operator credentials (used by the `OPER` command).
    #[serde(default)]
    pub operators: Vec<OperatorConfig>,
    /// Server bans (K-Lines) applied at startup.
    #[serde(default)]
    pub bans: Vec<BanConfig>,
    /// Optional SQLite persistence for message history.
    #[serde(default)]
    pub persistence: Option<PersistenceConfig>,
    /// Optional Prometheus metrics endpoint.
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
    /// Server-to-server peer links.
    #[serde(default)]
    pub links: Vec<LinkConfig>,
    /// Optional WebAssembly plugin host.
    #[serde(default)]
    pub plugins: Option<PluginsConfig>,
    /// Trusted WEBIRC gateways (web/IRC gateways permitted to spoof a client's
    /// real host and IP). Empty (the default) disables the `WEBIRC` command.
    #[serde(default)]
    pub webirc: Vec<WebircConfig>,
    /// RFC 2812 services allowed to register with `SERVICE`. Empty (the
    /// default) refuses every `SERVICE` registration.
    #[serde(default)]
    pub services: Vec<ServiceConfig>,
    /// Self-registration (`REGISTER`) policy: e-mail verification and rate
    /// limits.
    #[serde(default)]
    pub account_registration: RegistrationConfig,
    /// DNS blocklist checks at connect time.
    #[serde(default)]
    pub dnsbl: DnsblConfig,
    /// The built-in HTTP(S) server (file uploads, web client).
    #[serde(default)]
    pub web: Option<WebConfig>,
    /// The admin dashboard and HTTP API.
    #[serde(default)]
    pub admin: Option<AdminConfig>,
    /// File uploads (`soju.im/FILEHOST`), served by `[web]`.
    #[serde(default)]
    pub filehost: FilehostConfig,
    /// 1:1 call signalling (`ferrix.chat/calls`).
    #[serde(default)]
    pub calls: CallsConfig,
    /// End-to-end encryption key directory (`ferrix.chat/e2ee`).
    #[serde(default)]
    pub e2ee: E2eeConfig,
    /// Web Push notifications (`draft/webpush`, `soju.im/webpush`).
    #[serde(default)]
    pub webpush: WebPushConfig,
    /// Passkey (WebAuthn) registration and the `WEBAUTHN` SASL mechanism.
    #[serde(default)]
    pub passkeys: crate::passkey::PasskeyConfig,
    /// Multiclient, always-on sessions and channel rejoin per account.
    #[serde(default)]
    pub multiclient: MulticlientConfig,
    /// Local administration endpoint for `ferrixd ctl`.
    #[serde(default)]
    pub control: Option<ControlConfig>,
    /// Nick protection: hold delay and account nick reservation.
    #[serde(default)]
    pub nicks: NickConfig,
    /// Log output settings. The `--log` / `--log-format` flags override these.
    #[serde(default)]
    pub logging: LoggingConfig,
}

/// Log output settings (`[logging]`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// Output format. Unset falls back to `--log-format`, then `full`.
    #[serde(default)]
    pub format: Option<LogFormat>,
    /// A tracing filter (`info`, `ferrixd=debug,info`, …). Unset falls back to
    /// `--log`, then `RUST_LOG`, then `info`.
    #[serde(default)]
    pub filter: Option<String>,
}

/// How log records are rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One line per event with fields (the default).
    Full,
    /// Denser single-line output.
    Compact,
    /// Multi-line, human-friendly output.
    Pretty,
    /// One JSON object per line, for log pipelines (Loki, Elasticsearch,
    /// Vector, CloudWatch). Event fields are flattened into the top level;
    /// key events carry a stable `event` field (see the observability guide).
    Json,
}

impl LogFormat {
    /// The lowercase name, as accepted by `--log-format` and `[logging]`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Compact => "compact",
            Self::Pretty => "pretty",
            Self::Json => "json",
        }
    }
}

/// A trusted WEBIRC gateway (IRCv3 `WEBIRC`). A gateway authenticates with a
/// shared password AND must connect from an allow-listed source address; both
/// checks must pass before it may rewrite a client's apparent host/IP.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebircConfig {
    /// Gateway identifier, matched against the WEBIRC `<gateway>` parameter.
    pub name: String,
    /// Shared secret the gateway presents as the WEBIRC `<password>`. Prefer a
    /// long random value; it is compared in constant time.
    pub password: String,
    /// Source-address globs (e.g. `127.0.0.1`, `10.0.0.*`) the gateway is
    /// allowed to connect from. A WEBIRC from any other address is refused.
    pub hosts: Vec<String>,
}

/// Self-registration policy (`[account_registration]`), see
/// [`crate::verify`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationConfig {
    /// How a new account proves its e-mail address. `none` (the default)
    /// creates accounts immediately, as before.
    #[serde(default)]
    pub verification: VerificationMode,
    /// Seconds a verification code stays valid; an account that is still
    /// unverified then is deleted.
    #[serde(default = "default_code_ttl")]
    pub code_ttl_secs: u64,
    /// Length of the generated verification code (6–32 characters).
    #[serde(default = "default_code_length")]
    pub code_length: usize,
    /// Optional link included in the message, with `{account}`, `{code}` and
    /// `{network}` substituted (URL-encoded).
    #[serde(default)]
    pub verify_url: Option<String>,
    /// Subject line of the verification mail (`{network}` substituted).
    #[serde(default = "default_verify_subject")]
    pub subject: String,
    /// Registrations allowed per source IP (IPv6: per /64) per hour; `0`
    /// disables the limit.
    #[serde(default = "default_registrations_per_ip")]
    pub max_per_ip_per_hour: u32,
    /// Allow `REGISTER` before connection registration completes (advertised
    /// as the `before-connect` key of `draft/account-registration`).
    #[serde(default = "default_true")]
    pub before_connect: bool,
    /// SMTP delivery settings (`verification = "smtp"`).
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,
    /// External delivery command (`verification = "command"`): argv, run
    /// with `FERRIXD_ACCOUNT`, `FERRIXD_EMAIL`, `FERRIXD_CODE`,
    /// `FERRIXD_NETWORK` and `FERRIXD_VERIFY_URL` in its environment.
    #[serde(default)]
    pub command: Vec<String>,
}

impl Default for RegistrationConfig {
    fn default() -> Self {
        Self {
            verification: VerificationMode::None,
            code_ttl_secs: default_code_ttl(),
            code_length: default_code_length(),
            verify_url: None,
            subject: default_verify_subject(),
            max_per_ip_per_hour: default_registrations_per_ip(),
            before_connect: true,
            smtp: None,
            command: Vec::new(),
        }
    }
}

/// How a registration's e-mail address is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerificationMode {
    /// No verification: `REGISTER` creates a usable account at once.
    #[default]
    None,
    /// Send the code by e-mail through an SMTP relay.
    Smtp,
    /// Hand the code to an external program (mailer, webhook, SMS gateway).
    Command,
}

/// An SMTP relay (`[account_registration.smtp]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    /// Relay host name (also the TLS server name).
    pub host: String,
    /// Relay port.
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    /// Transport security: `starttls` (default), `tls` (implicit, port 465)
    /// or `none` (only for a relay on localhost).
    #[serde(default)]
    pub security: SmtpSecurity,
    /// Login name for `AUTH PLAIN`, if the relay requires it.
    #[serde(default)]
    pub username: Option<String>,
    /// Name of the environment variable holding the SMTP password — the
    /// secret itself never sits in the config file.
    #[serde(default)]
    pub password_env: Option<String>,
    /// Envelope and header sender address.
    pub from: String,
    /// Overall timeout for one delivery, in seconds.
    #[serde(default = "default_smtp_timeout")]
    pub timeout_secs: u64,
}

/// SMTP transport security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpSecurity {
    /// Plain connection upgraded with `STARTTLS` (required to succeed).
    #[default]
    Starttls,
    /// TLS from the first byte.
    Tls,
    /// No TLS at all.
    None,
}

fn default_code_ttl() -> u64 {
    86_400
}
fn default_code_length() -> usize {
    8
}
fn default_verify_subject() -> String {
    "Your {network} verification code".to_owned()
}
fn default_registrations_per_ip() -> u32 {
    5
}
fn default_smtp_port() -> u16 {
    587
}
fn default_smtp_timeout() -> u64 {
    20
}

/// DNS blocklist settings (`[dnsbl]`), see [`crate::dnsbl`]. No lists (the
/// default) disables the checks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsblConfig {
    /// Seconds a lookup result (listed or not) is cached per address.
    #[serde(default = "default_dnsbl_cache_ttl")]
    pub cache_ttl_secs: u64,
    /// Maximum cached addresses; when full, expired entries are purged and
    /// new results are not cached.
    #[serde(default = "default_dnsbl_cache_entries")]
    pub max_cache_entries: usize,
    /// Maximum connections being checked at once. Beyond it a connection is
    /// admitted unchecked (fail open) rather than queued behind DNS.
    #[serde(default = "default_dnsbl_inflight")]
    pub max_inflight: usize,
    /// The blocklists to query.
    #[serde(default)]
    pub lists: Vec<DnsblList>,
}

impl Default for DnsblConfig {
    fn default() -> Self {
        Self {
            cache_ttl_secs: default_dnsbl_cache_ttl(),
            max_cache_entries: default_dnsbl_cache_entries(),
            max_inflight: default_dnsbl_inflight(),
            lists: Vec::new(),
        }
    }
}

/// One DNS blocklist (`[[dnsbl.lists]]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsblList {
    /// The blocklist zone, e.g. `dnsbl.dronebl.org`.
    pub zone: String,
    /// Which `127.0.0.<code>` answers count as listed. Empty = any.
    #[serde(default)]
    pub codes: Vec<u8>,
    /// What a listing does.
    #[serde(default)]
    pub action: DnsblAction,
    /// For `action = "ban"`: seconds the address stays refused without
    /// further lookups.
    #[serde(default = "default_dnsbl_ban_secs")]
    pub ban_secs: u64,
    /// Reason shown to refused clients; `{zone}` and `{ip}` are substituted.
    #[serde(default = "default_dnsbl_reason")]
    pub reason: String,
    /// Per-lookup timeout in milliseconds; a slow list counts as "not listed".
    #[serde(default = "default_dnsbl_timeout_ms")]
    pub timeout_ms: u64,
}

/// What a DNSBL hit does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsblAction {
    /// Refuse the connection.
    #[default]
    Reject,
    /// Admit the client but mark it (operators see the zone in `WHOIS`).
    Mark,
    /// Refuse, and keep refusing the address for `ban_secs` without lookups.
    Ban,
}

fn default_dnsbl_cache_ttl() -> u64 {
    3600
}
fn default_dnsbl_cache_entries() -> usize {
    65_536
}
fn default_dnsbl_inflight() -> usize {
    256
}
fn default_dnsbl_ban_secs() -> u64 {
    86_400
}
fn default_dnsbl_reason() -> String {
    "Your address is listed in {zone}".to_owned()
}
fn default_dnsbl_timeout_ms() -> u64 {
    1500
}

/// The built-in HTTP(S) server (`[web]`), see [`crate::web`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// Address to listen on.
    pub bind: SocketAddr,
    /// Serve HTTPS with the `[tls]` certificate (default). Plain HTTP is
    /// only allowed on loopback, behind a TLS-terminating reverse proxy.
    #[serde(default = "default_true_cfg")]
    pub tls: bool,
    /// The externally visible base URL (`https://chat.example.org`), used
    /// for upload links and `FILEHOST`. Defaults to `https://<server name>:<port>`.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Accept IRC over WebSocket at `/irc` on this port.
    #[serde(default = "default_true_cfg")]
    pub irc: bool,
    /// Serve the first-party web client from `root`.
    #[serde(default)]
    pub client: bool,
    /// Directory holding the built web client (and admin dashboard).
    #[serde(default = "default_web_root")]
    pub root: String,
}

fn default_web_root() -> String {
    "/usr/share/ferrixd/web".to_owned()
}

/// The admin dashboard and its HTTP API (`[admin]`), see [`crate::admin`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Address to listen on; must be loopback unless `tls` is on.
    pub bind: SocketAddr,
    /// Serve HTTPS with the `[tls]` certificate.
    #[serde(default)]
    pub tls: bool,
    /// Directory holding the built dashboard (`admin.html`); defaults to
    /// `[web] root`, else `/usr/share/ferrixd/web`.
    #[serde(default)]
    pub root: Option<String>,
    /// Session lifetime.
    #[serde(default = "default_admin_session")]
    pub session_secs: u64,
    /// JSON file persisting settings changed at runtime (survive restarts
    /// and REHASH); without it changes last until the next restart.
    #[serde(default)]
    pub overrides: Option<String>,
}

fn default_admin_session() -> u64 {
    8 * 3600
}

impl WebConfig {
    /// The base URL clients reach this server at, without a trailing slash.
    #[must_use]
    pub fn base_url(&self, server_name: &str) -> String {
        match &self.public_url {
            Some(url) => url.trim_end_matches('/').to_owned(),
            None => {
                let scheme = if self.tls { "https" } else { "http" };
                format!("{scheme}://{server_name}:{}", self.bind.port())
            }
        }
    }
}

/// File uploads (`[filehost]`), see [`crate::filehost`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilehostConfig {
    /// Accept uploads and advertise `soju.im/FILEHOST` (needs `[web]`).
    #[serde(default)]
    pub enabled: bool,
    /// Largest accepted upload.
    #[serde(default = "default_upload_max")]
    pub max_bytes: usize,
    /// Accepted MIME types; `type/*` wildcards allowed.
    #[serde(default = "default_upload_types")]
    pub allowed_types: Vec<String>,
    /// Total bytes one account may keep stored (0 = unlimited).
    #[serde(default = "default_upload_quota")]
    pub quota_bytes: u64,
    /// Uploads one account may make per hour.
    #[serde(default = "default_uploads_per_hour")]
    pub uploads_per_hour: u32,
    /// Delete uploads after this many days (0 = keep forever).
    #[serde(default = "default_retention_days")]
    pub retention_days: u64,
    /// Longest accepted Ogg/Opus voice message, in seconds (0 = no limit).
    /// Only enforceable on unencrypted uploads.
    #[serde(default = "default_voice_max")]
    pub voice_max_secs: u64,
    /// Whether uploads must be end-to-end encrypted by the client
    /// (`required`, the default: the server only ever stores ciphertext and
    /// never sees a key, a file name or a file type) or may also be plain
    /// files (`optional`, for clients without encryption support).
    #[serde(default)]
    pub encryption: UploadEncryption,
    /// SQLite file indexing the uploads (owner, name, type, size, time).
    /// Defaults to `index.db` inside a local storage directory; required
    /// for S3 storage.
    #[serde(default)]
    pub index: Option<String>,
    /// Where the files are kept.
    #[serde(default)]
    pub storage: StorageConfig,
}

impl Default for FilehostConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_bytes: default_upload_max(),
            allowed_types: default_upload_types(),
            quota_bytes: default_upload_quota(),
            uploads_per_hour: default_uploads_per_hour(),
            retention_days: default_retention_days(),
            voice_max_secs: default_voice_max(),
            encryption: UploadEncryption::default(),
            index: None,
            storage: StorageConfig::default(),
        }
    }
}

/// Whether uploads must be end-to-end encrypted (`[filehost] encryption`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UploadEncryption {
    /// Only client-side encrypted uploads are accepted (zero knowledge).
    #[default]
    Required,
    /// Encrypted and plain uploads are both accepted.
    Optional,
}

impl UploadEncryption {
    /// The config / ISUPPORT spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
        }
    }
}

/// Upload storage backend (`[filehost.storage]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum StorageConfig {
    /// A local directory.
    Local {
        /// The directory (created if missing).
        path: String,
    },
    /// An S3-compatible object store (AWS S3, MinIO, Garage, R2, …).
    S3 {
        /// Endpoint URL, e.g. `https://s3.eu-central-1.amazonaws.com`.
        endpoint: String,
        /// Signing region (`us-east-1` for most non-AWS stores).
        region: String,
        /// Bucket name.
        bucket: String,
        /// Environment variable holding the access key id.
        access_key_env: String,
        /// Environment variable holding the secret access key.
        secret_key_env: String,
        /// Address the bucket as `<endpoint>/<bucket>` (default, works
        /// everywhere) instead of `<bucket>.<endpoint host>`.
        #[serde(default = "default_true_cfg")]
        path_style: bool,
        /// Object key prefix.
        #[serde(default)]
        prefix: String,
    },
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self::Local {
            path: "/var/lib/ferrixd/uploads".to_owned(),
        }
    }
}

fn default_upload_max() -> usize {
    25 * 1024 * 1024
}
fn default_upload_types() -> Vec<String> {
    [
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "image/avif",
        "audio/ogg",
        "audio/opus",
        "audio/mpeg",
        "audio/webm",
        "audio/mp4",
        "video/mp4",
        "video/webm",
        "application/pdf",
        "text/plain",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}
fn default_upload_quota() -> u64 {
    500 * 1024 * 1024
}
fn default_uploads_per_hour() -> u32 {
    60
}
fn default_retention_days() -> u64 {
    30
}
fn default_voice_max() -> u64 {
    300
}

/// Voice/video calls (`[calls]`), see [`crate::calls`]: 1:1 call
/// signalling, channel (group) calls, STUN/TURN and the SFU.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallsConfig {
    /// Offer the `ferrix.chat/calls` capability.
    #[serde(default)]
    pub enabled: bool,
    /// STUN server URLs handed to clients (`stun:host:port`).
    #[serde(default)]
    pub stun_urls: Vec<String>,
    /// TURN server URLs (`turn:host:port`, `turns:…`).
    #[serde(default)]
    pub turn_urls: Vec<String>,
    /// Environment variable holding the TURN REST shared secret (coturn
    /// `static-auth-secret`), used to mint short-lived credentials.
    #[serde(default)]
    pub turn_secret_env: Option<String>,
    /// Lifetime of a minted TURN credential.
    #[serde(default = "default_turn_ttl")]
    pub turn_ttl_secs: u64,
    /// Relay-only mode: clients are told to use TURN relays exclusively
    /// (`iceTransportPolicy: "relay"`), so no participant learns another's IP
    /// address. Needs `turn_urls` and a TURN secret.
    #[serde(default)]
    pub relay_only: bool,
    /// Only logged-in users may place calls or get TURN credentials.
    #[serde(default = "default_true_cfg")]
    pub require_account: bool,
    /// Call offers (and channel call starts) one user may send per minute.
    #[serde(default = "default_offers_per_minute")]
    pub offers_per_minute: u32,
    /// Call invitations one user may send per minute.
    #[serde(default = "default_invites_per_minute")]
    pub invites_per_minute: u32,
    /// The server ends a call that lasts longer than this.
    #[serde(default = "default_max_call")]
    pub max_duration_secs: u64,
    /// An unanswered 1:1 call stops ringing (and ends) after this long.
    #[serde(default = "default_ring_timeout")]
    pub ring_timeout_secs: u64,
    /// A participant whose connection dropped keeps its place (and may
    /// resume) for this long before it is removed.
    #[serde(default = "default_reconnect_grace")]
    pub reconnect_grace_secs: u64,
    /// Channel (group) calls. Off by default, so enabling `[calls]` on an
    /// existing 1.4 server does not silently add channel calls.
    #[serde(default)]
    pub group_calls: bool,
    /// Most participants in one channel call.
    #[serde(default = "default_max_participants")]
    pub max_participants: usize,
    /// Most calls (1:1 and channel) tracked by this server at once.
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_calls: usize,
    /// Upper bound, in kbit/s, a client should send per media track; `0`
    /// leaves it to the browser. Handed to clients with the ICE servers.
    #[serde(default)]
    pub max_bitrate_kbps: u32,
    /// How channel calls carry media: `sfu` (the configured `[calls.sfu]`),
    /// `mesh` (peer-to-peer between every pair, small calls only) or `auto`
    /// (the SFU when configured, else mesh).
    #[serde(default)]
    pub group_media: GroupMedia,
    /// Most participants of a mesh call (every one sends to every other).
    #[serde(default = "default_mesh_max")]
    pub mesh_max_participants: usize,
    /// Who may start a channel call.
    #[serde(default)]
    pub start_level: ChannelLevel,
    /// Who may remove, mute and ban call participants and end a channel call.
    #[serde(default = "default_moderate_level")]
    pub moderate_level: ChannelLevel,
    /// The selective forwarding unit for channel calls.
    #[serde(default)]
    pub sfu: Option<SfuConfig>,
    /// Whether participants may share their screen.
    #[serde(default = "default_true_cfg")]
    pub screen_share: bool,
    /// End-to-end encryption of call media: `off` (never), `optional`
    /// (clients encrypt whenever every participant can; the default) or
    /// `required` (clients that cannot encrypt may not take part).
    #[serde(default)]
    pub e2ee: MediaE2ee,
}

/// The end-to-end media encryption policy (`[calls] e2ee`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaE2ee {
    /// Media is only transport-encrypted.
    Off,
    /// Encrypted whenever every participant's client can.
    #[default]
    Optional,
    /// Always; clients that cannot encrypt may not join.
    Required,
}

impl MediaE2ee {
    /// Wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Optional => "optional",
            Self::Required => "required",
        }
    }
}

impl CallsConfig {
    /// Check the `[calls]` section.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] for an inconsistent section.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |msg: &str| Err(ConfigError::Invalid(format!("[calls] {msg}")));
        if self
            .turn_secret_env
            .as_deref()
            .is_some_and(|v| v.trim().is_empty())
        {
            return bad("turn_secret_env must name an environment variable");
        }
        if self.relay_only && (self.turn_urls.is_empty() || self.turn_secret_env.is_none()) {
            return bad("relay_only needs turn_urls and turn_secret_env");
        }
        if self.relay_only && !self.require_account {
            // TURN credentials are minted per account; a guest would get a
            // relay-only policy with no relay to use.
            return bad(
                "relay_only needs require_account = true (TURN credentials are per account)",
            );
        }
        if self.max_participants < 2 || self.mesh_max_participants < 2 {
            return bad("max_participants and mesh_max_participants must be at least 2");
        }
        // Mirrors on linked servers clamp a call's capacity to this bound;
        // the origin must use the same one, or the two disagree on "full".
        if self.max_participants > 1000 || self.mesh_max_participants > 1000 {
            return bad("max_participants and mesh_max_participants must be at most 1000");
        }
        if self.group_media == GroupMedia::Sfu && self.sfu.is_none() {
            return bad("group_media = \"sfu\" needs a [calls.sfu] section");
        }
        if let Some(sfu) = &self.sfu {
            let has_host = |url: &str, schemes: &[&str]| {
                schemes.iter().any(|scheme| {
                    url.strip_prefix(scheme)
                        .and_then(|rest| rest.split(['/', '?', '#']).next())
                        .is_some_and(|host| !host.is_empty())
                })
            };
            if !has_host(&sfu.url, &["wss://", "ws://"]) {
                return bad("sfu.url must be a ws(s):// URL with a host");
            }
            if let Some(api) = &sfu.api_url
                && !has_host(api, &["https://", "http://"])
            {
                return bad("sfu.api_url must be an http(s):// URL with a host");
            }
            if sfu.api_key.is_empty() || sfu.api_secret_env.is_empty() || sfu.token_ttl_secs == 0 {
                return bad("sfu needs api_key, api_secret_env and a non-zero token_ttl_secs");
            }
        }
        Ok(())
    }
}

impl Default for CallsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stun_urls: Vec::new(),
            turn_urls: Vec::new(),
            turn_secret_env: None,
            turn_ttl_secs: default_turn_ttl(),
            relay_only: false,
            require_account: true,
            offers_per_minute: default_offers_per_minute(),
            invites_per_minute: default_invites_per_minute(),
            max_duration_secs: default_max_call(),
            ring_timeout_secs: default_ring_timeout(),
            reconnect_grace_secs: default_reconnect_grace(),
            group_calls: false,
            max_participants: default_max_participants(),
            max_concurrent_calls: default_max_concurrent(),
            max_bitrate_kbps: 0,
            group_media: GroupMedia::default(),
            mesh_max_participants: default_mesh_max(),
            start_level: ChannelLevel::default(),
            moderate_level: default_moderate_level(),
            sfu: None,
            screen_share: true,
            e2ee: MediaE2ee::default(),
        }
    }
}

/// How channel calls carry their media (`[calls] group_media`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupMedia {
    /// The SFU when `[calls.sfu]` is configured, else mesh.
    #[default]
    Auto,
    /// Always the SFU (channel calls are refused without one).
    Sfu,
    /// Peer-to-peer between every pair of participants.
    Mesh,
}

/// A channel privilege level (`[calls] start_level`, `moderate_level`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelLevel {
    /// Any channel member.
    #[default]
    Member,
    /// Voiced members (`+v`) and operators.
    Voice,
    /// Channel operators (`+o`).
    Op,
}

/// The SFU channel calls use (`[calls.sfu]`). The server speaks the
/// LiveKit token and room-service API, which other SFUs (and LiveKit
/// itself, self-hosted) implement.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SfuConfig {
    /// The URL clients connect to (`wss://sfu.example.org`).
    pub url: String,
    /// The URL the server calls the room service API at
    /// (`https://sfu.example.org`); defaults to `url` with `wss`→`https`.
    #[serde(default)]
    pub api_url: Option<String>,
    /// The API key (token issuer).
    pub api_key: String,
    /// Environment variable holding the API secret tokens are signed with.
    pub api_secret_env: String,
    /// Lifetime of a join token (the client must connect within it).
    #[serde(default = "default_sfu_token_ttl")]
    pub token_ttl_secs: u64,
}

fn default_turn_ttl() -> u64 {
    3600
}
fn default_true_cfg() -> bool {
    true
}
fn default_offers_per_minute() -> u32 {
    5
}
fn default_invites_per_minute() -> u32 {
    10
}
fn default_max_call() -> u64 {
    4 * 3600
}
fn default_ring_timeout() -> u64 {
    45
}
fn default_reconnect_grace() -> u64 {
    30
}
fn default_max_participants() -> usize {
    25
}
fn default_max_concurrent() -> usize {
    500
}
fn default_mesh_max() -> usize {
    4
}
fn default_moderate_level() -> ChannelLevel {
    ChannelLevel::Op
}
fn default_sfu_token_ttl() -> u64 {
    600
}

/// Web Push notifications (`[webpush]`), see [`crate::webpush`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPushConfig {
    /// Offer `draft/webpush` / `soju.im/webpush` and send pushes.
    #[serde(default)]
    pub enabled: bool,
    /// The VAPID contact (`sub` claim, RFC 8292): a `mailto:` or `https:`
    /// URL push services may use to reach the operator. Defaults to
    /// `https://<server name>`.
    #[serde(default)]
    pub subject: Option<String>,
    /// Push subscriptions one account may register (one per browser).
    #[serde(default = "default_push_subscriptions")]
    pub max_subscriptions: usize,
    /// Pushes one account may receive per minute (further messages in the
    /// minute are not pushed; they are still in the history).
    #[serde(default = "default_pushes_per_minute")]
    pub pushes_per_minute: u32,
}

impl Default for WebPushConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            subject: None,
            max_subscriptions: default_push_subscriptions(),
            pushes_per_minute: default_pushes_per_minute(),
        }
    }
}

fn default_push_subscriptions() -> usize {
    10
}
fn default_pushes_per_minute() -> u32 {
    30
}

/// End-to-end encryption key directory (`[e2ee]`), see [`crate::e2ee`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct E2eeConfig {
    /// Offer the experimental `ferrix.chat/e2ee` capability.
    #[serde(default)]
    pub enabled: bool,
    /// Devices one account may publish.
    #[serde(default = "default_max_devices")]
    pub max_devices: usize,
    /// One-time prekeys one device may hold.
    #[serde(default = "default_max_prekeys")]
    pub max_prekeys: usize,
    /// Bundle fetches one user may make per minute.
    #[serde(default = "default_key_fetches")]
    pub fetches_per_minute: u32,
}

impl Default for E2eeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_devices: default_max_devices(),
            max_prekeys: default_max_prekeys(),
            fetches_per_minute: default_key_fetches(),
        }
    }
}

fn default_max_devices() -> usize {
    10
}
fn default_max_prekeys() -> usize {
    100
}
fn default_key_fetches() -> u32 {
    30
}

/// Several connections per account, bouncer-style (`[multiclient]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MulticlientConfig {
    /// Connections that log in (SASL) to an account already online here
    /// attach to that user — same nick, same channels — instead of becoming
    /// a second user.
    #[serde(default)]
    pub enabled: bool,
    /// Most connections one account may attach.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Keep a logged-in user present (marked away) after its last
    /// connection drops; it resumes on the next login.
    #[serde(default)]
    pub always_on: bool,
    /// Seconds an always-on user without connections stays before it quits.
    #[serde(default = "default_always_on_expiry")]
    pub always_on_expiry_secs: u64,
    /// Away message set while an always-on user has no connection.
    #[serde(default = "default_auto_away")]
    pub auto_away_message: String,
    /// Re-join an account's channels when it logs in again (after a quit or
    /// restart).
    #[serde(default)]
    pub rejoin: bool,
}

impl Default for MulticlientConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_connections: default_max_connections(),
            always_on: false,
            always_on_expiry_secs: default_always_on_expiry(),
            auto_away_message: default_auto_away(),
            rejoin: false,
        }
    }
}

fn default_max_connections() -> usize {
    4
}
fn default_always_on_expiry() -> u64 {
    7 * 86_400
}
fn default_auto_away() -> String {
    "Disconnected".to_owned()
}

/// The local control endpoint (`[control]`), see [`crate::control`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    /// Unix domain socket path (created mode 0600). Unix only.
    #[serde(default)]
    pub socket: Option<PathBuf>,
    /// Loopback TCP address — the alternative for Windows or containers.
    /// Requires `token_env`.
    #[serde(default)]
    pub bind: Option<SocketAddr>,
    /// Name of the environment variable holding the TCP endpoint's token
    /// (every request must carry it). The socket needs none: its file
    /// permissions are the authentication.
    #[serde(default)]
    pub token_env: Option<String>,
    /// Seconds `drain` waits for clients to leave before shutting down.
    #[serde(default = "default_shutdown_grace")]
    pub shutdown_grace_secs: u64,
}

fn default_shutdown_grace() -> u64 {
    30
}

/// Nick protection (`[nicks]`), see [`crate::nickhold`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NickConfig {
    /// Seconds a nick stays unavailable (`437`) after its user left through a
    /// netsplit or ping timeout. `0` (the default) disables the delay.
    #[serde(default)]
    pub delay_secs: u64,
    /// Reserve every registered account's name as a nick for that account.
    #[serde(default)]
    pub reserve_account_nicks: bool,
    /// Seconds a client using someone else's reserved nick has to log in
    /// before it is renamed to a guest nick.
    #[serde(default = "default_reservation_grace")]
    pub reservation_grace_secs: u64,
    /// Prefix of the guest nicks forced renames pick (`Guest12345`).
    #[serde(default = "default_guest_prefix")]
    pub guest_prefix: String,
}

impl Default for NickConfig {
    fn default() -> Self {
        Self {
            delay_secs: 0,
            reserve_account_nicks: false,
            reservation_grace_secs: default_reservation_grace(),
            guest_prefix: default_guest_prefix(),
        }
    }
}

fn default_reservation_grace() -> u64 {
    30
}

fn default_guest_prefix() -> String {
    "Guest".to_owned()
}

/// An authorised RFC 2812 service (`SERVICE` registration).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// The service name it must register as.
    pub name: String,
    /// Password the service presents with `PASS` before `SERVICE`; compared
    /// in constant time.
    pub password: String,
    /// Source-address globs the service may connect from. Empty = any.
    #[serde(default)]
    pub hosts: Vec<String>,
}

/// A configured S2S peer link.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkConfig {
    /// The peer server's name.
    pub name: String,
    /// Address to connect to (outbound); omit for accept-only links.
    #[serde(default)]
    pub connect: Option<SocketAddr>,
    /// The peer's pinned TLS certificate SHA-256 fingerprint (lowercase hex).
    pub fingerprint: String,
    /// A successor pin for a planned certificate rotation: accepted *in
    /// addition to* `fingerprint` until `rotation_ends`, and *instead of* it
    /// from then on (for new handshakes). Requires `rotation_ends`.
    #[serde(default)]
    pub next_fingerprint: Option<String>,
    /// End of the rotation's transition period, as a UTC timestamp
    /// (`2026-12-31T00:00:00Z`, quoted or as a TOML datetime), in epoch ms.
    #[serde(
        default,
        rename = "rotation_ends",
        deserialize_with = "deserialize_utc_ms"
    )]
    pub rotation_ends_ms: Option<u64>,
    /// Shared link password (`PASS` token), in addition to the certificate pin.
    pub password: String,
    /// Wire protocol spoken on this link: the native ferrix protocol
    /// (default), or `ts6` to bridge a charybdis-family IRCd (solanum, …).
    #[serde(default)]
    pub protocol: LinkProtocol,
}

/// Which pin a link handshake matched (see [`LinkConfig::pin_match`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinMatch {
    /// The current `fingerprint` (no rotation, or before it ends).
    Current,
    /// The successor `next_fingerprint` during or after the rotation.
    Next,
    /// The current `fingerprint`, but its rotation has ended: refused.
    Expired,
}

impl LinkConfig {
    /// Match a peer certificate's fingerprint against this link's pins at
    /// `now_ms`. `None` means the certificate is unknown to this link.
    #[must_use]
    pub fn pin_match(&self, fingerprint: &str, now_ms: u64) -> Option<PinMatch> {
        let rotated = self.rotation_ends_ms.is_some_and(|end| now_ms >= end);
        if self.next_fingerprint.as_deref() == Some(fingerprint) {
            return Some(PinMatch::Next);
        }
        if self.fingerprint == fingerprint {
            return Some(if rotated && self.next_fingerprint.is_some() {
                PinMatch::Expired
            } else {
                PinMatch::Current
            });
        }
        None
    }

    /// Whether a new handshake presenting `fingerprint` is accepted at `now_ms`.
    #[must_use]
    pub fn accepts(&self, fingerprint: &str, now_ms: u64) -> bool {
        matches!(
            self.pin_match(fingerprint, now_ms),
            Some(PinMatch::Current | PinMatch::Next)
        )
    }

    /// The pins and rotation window, checked as one unit.
    fn validate_pins(&self) -> Result<(), String> {
        let name = &self.name;
        if !is_fingerprint(&self.fingerprint) {
            return Err(format!(
                "[[links]] {name}: fingerprint must be 64 lowercase hex digits (see `ferrixd fingerprint`)"
            ));
        }
        match (&self.next_fingerprint, self.rotation_ends_ms) {
            (None, None) => Ok(()),
            (Some(_), None) => Err(format!(
                "[[links]] {name}: next_fingerprint needs rotation_ends (an explicit end of the transition)"
            )),
            (None, Some(_)) => Err(format!(
                "[[links]] {name}: rotation_ends without next_fingerprint"
            )),
            (Some(next), Some(_)) if !is_fingerprint(next) => Err(format!(
                "[[links]] {name}: next_fingerprint must be 64 lowercase hex digits"
            )),
            (Some(next), Some(_)) if *next == self.fingerprint => Err(format!(
                "[[links]] {name}: next_fingerprint equals fingerprint"
            )),
            (Some(_), Some(_)) => Ok(()),
        }
    }
}

/// A SHA-256 fingerprint as ferrixd prints and compares them.
fn is_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A UTC timestamp — a TOML offset datetime or an RFC 3339 string ending in
/// `Z` — as epoch milliseconds.
fn deserialize_utc_ms<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;
    let value = toml::Value::deserialize(deserializer)?;
    let text = match value {
        toml::Value::Datetime(datetime) => datetime.to_string(),
        toml::Value::String(text) => text,
        other => {
            return Err(D::Error::custom(format!(
                "expected a UTC timestamp like 2026-12-31T00:00:00Z, got {other}"
            )));
        }
    };
    parse_utc_strict(&text).map(Some).ok_or_else(|| {
        D::Error::custom(format!(
            "{text:?} is not a UTC timestamp like 2026-12-31T00:00:00Z"
        ))
    })
}

/// Strictly parse `YYYY-MM-DDTHH:MM:SS[.f…](Z|+00:00)` into epoch
/// milliseconds: every field in range (no hour 24, no 31 February), and a
/// fraction of any length kept to the millisecond rather than dropped.
fn parse_utc_strict(text: &str) -> Option<u64> {
    let body = text
        .strip_suffix('Z')
        .or_else(|| text.strip_suffix('z'))
        .or_else(|| text.strip_suffix("+00:00"))?;
    let (clock, fraction) = match body.split_once('.') {
        Some((clock, fraction)) => (clock, Some(fraction)),
        None => (body, None),
    };
    let b = clock.as_bytes();
    if b.len() != 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<u32> {
        let part = clock.get(range)?;
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, min, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > days_in_month || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let millis = match fraction {
        None => 0,
        Some(f) if !f.is_empty() && f.bytes().all(|c| c.is_ascii_digit()) => {
            let mut digits: String = f.chars().take(3).collect();
            while digits.len() < 3 {
                digits.push('0');
            }
            digits.parse::<u64>().ok()?
        }
        Some(_) => return None,
    };
    let whole = crate::state::parse_server_time(&format!("{}Z", clock.replace(['t', ' '], "T")))?;
    Some(whole + millis)
}

/// The S2S wire protocol for a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkProtocol {
    /// ferrixd's native protocol (see `crate::s2s`).
    #[default]
    Ferrix,
    /// The TS6 protocol spoken by charybdis-family IRCds (see `crate::ts6`).
    Ts6,
}

/// Prometheus metrics endpoint settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Address to serve `/metrics` on (bind to loopback in production).
    pub bind: SocketAddr,
}

/// SQLite persistence settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistenceConfig {
    /// Path to the SQLite database file.
    pub path: PathBuf,
    /// Number of recent messages to load into memory at startup.
    #[serde(default = "default_load_limit")]
    pub load_limit: usize,
    /// Offer server-side message search (`soju.im/search`) over the stored
    /// history.
    #[serde(default = "default_true")]
    pub search: bool,
    /// Most results one `SEARCH` returns.
    #[serde(default = "default_search_max_results")]
    pub search_max_results: usize,
}

fn default_true() -> bool {
    true
}

fn default_search_max_results() -> usize {
    100
}

/// WebAssembly plugin host settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginsConfig {
    /// Directory of `.wasm` plugin files to load at startup.
    pub dir: PathBuf,
    /// Per-hook-call fuel budget (WASM instructions).
    #[serde(default = "default_plugin_fuel")]
    pub fuel: u64,
    /// Cap on each plugin instance's linear memory, in bytes.
    #[serde(default = "default_plugin_memory")]
    pub max_memory: usize,
    /// Feed user-to-user private messages to the `ferrix_on_private_message`
    /// hook. Off by default: exposing DMs to plugins is the operator's
    /// privacy decision, never the plugin author's.
    #[serde(default)]
    pub expose_private_messages: bool,
    /// Directory for host-managed per-plugin state files (the bounded
    /// key-value store's persistence). Unset → plugin state is in-memory only.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// Capability grants, plugin name (file stem) → capability names
    /// (`send_notice`, `send_message`, `kick`, `mode`, `topic`, `kline`).
    /// Deny-by-default: an ungranted capability's host function refuses and
    /// logs.
    #[serde(default)]
    pub grants: HashMap<String, Vec<String>>,
    /// Per-plugin operator settings, plugin name (file stem) → key/value pairs,
    /// readable by the plugin through `ferrix.config_get`. Lets one `.wasm`
    /// file be deployed with site-specific parameters instead of recompiled.
    #[serde(default)]
    pub config: HashMap<String, HashMap<String, String>>,
    /// Interval in seconds between `ferrix_on_timer` calls. `0` (the default)
    /// disables the tick; the hook is also skipped when no plugin exports it.
    #[serde(default)]
    pub tick_secs: u64,
    /// What to do with a plugin whose manifest requests capabilities it was
    /// not granted: `"refuse"` (default) or `"degrade"` (load with the
    /// granted subset).
    #[serde(default)]
    pub on_missing_grants: MissingGrantsPolicy,
    /// Hosts each plugin may reach with `ferrix.http_request` (plugin name →
    /// host names). Needs the `http` grant as well.
    #[serde(default)]
    pub http: HashMap<String, Vec<String>>,
    /// Bot pseudo-clients, plugin name → bot settings. Needs the `bot` grant.
    #[serde(default)]
    pub bots: HashMap<String, BotConfig>,
}

/// `[plugins] on_missing_grants`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MissingGrantsPolicy {
    /// Do not load the plugin.
    #[default]
    Refuse,
    /// Load it with the granted subset.
    Degrade,
}

/// A plugin-owned bot pseudo-client (`[plugins.bots.<plugin>]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotConfig {
    /// The bot's nick (a `_` is appended if it is taken).
    pub nick: String,
    /// Real name shown in WHOIS.
    #[serde(default = "default_bot_realname")]
    pub realname: String,
    /// Channels joined at startup.
    #[serde(default)]
    pub channels: Vec<String>,
}

fn default_bot_realname() -> String {
    "ferrixd plugin bot".to_owned()
}

fn default_plugin_fuel() -> u64 {
    5_000_000
}

fn default_plugin_memory() -> usize {
    16 * 1024 * 1024
}

fn default_load_limit() -> usize {
    5000
}

/// An IRC operator credential.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorConfig {
    /// Operator name (the first `OPER` argument).
    pub name: String,
    /// Plaintext password (hashed at startup) — prefer `password_hash`.
    #[serde(default)]
    pub password: Option<String>,
    /// Pre-computed Argon2 PHC password hash.
    #[serde(default)]
    pub password_hash: Option<String>,
    /// Hostmask globs (`nick!user@host` or bare IP) allowed to use this block
    /// (`ERR_NOOPERHOST` otherwise). Empty (the default) allows any host.
    #[serde(default)]
    pub hosts: Vec<String>,
}

/// A startup server ban (K-Line).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BanConfig {
    /// Hostmask glob (`nick!user@host`) to refuse at registration.
    pub mask: String,
    /// Reason shown to matched users.
    #[serde(default = "default_ban_reason")]
    pub reason: String,
}

fn default_ban_reason() -> String {
    "Banned".to_owned()
}

/// A seed account for SASL authentication.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConfig {
    /// Account name.
    pub name: String,
    /// Plaintext password (hashed with Argon2id at startup — development
    /// convenience; prefer `password_hash` in production).
    #[serde(default)]
    pub password: Option<String>,
    /// Pre-computed Argon2 PHC password hash.
    #[serde(default)]
    pub password_hash: Option<String>,
    /// Pre-computed SCRAM-SHA-256 credential
    /// (`<iterations>:<b64 salt>:<b64 stored_key>:<b64 server_key>`, printed by
    /// `ferrixd hash-password`). Required for SCRAM logins on an account seeded
    /// with `password_hash`: the server never sees that account's plaintext and
    /// cannot derive them. An account seeded with plaintext `password` gets
    /// SCRAM credentials automatically.
    #[serde(default)]
    pub scram: Option<String>,
    /// Permitted TLS certificate SHA-256 fingerprints (lowercase hex) for
    /// SASL EXTERNAL.
    #[serde(default)]
    pub fingerprints: Vec<String>,
}

/// Server identity and listen addresses.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Advertised server name.
    pub name: String,
    /// Advertised network name (`ISUPPORT NETWORK`).
    #[serde(default = "default_network")]
    pub network: String,
    /// Free-text server description shown in `LINKS` and `WHOIS` and sent to
    /// linked servers (default: the network name).
    #[serde(default)]
    pub description: Option<String>,
    /// Optional network icon URL (IRCv3 `draft/network-icon`), advertised as the
    /// `draft/ICON` ISUPPORT token. Should be an HTTPS URL to a (square) image;
    /// a literal `{size}` template is passed through for clients to substitute.
    #[serde(default)]
    pub icon: Option<String>,
    /// Channel types this server accepts (RFC 2811), advertised as
    /// `CHANTYPES`: any of `#` (network-wide), `&` (server-local, never
    /// linked) and `+` (modeless). Default `#&`.
    #[serde(default = "default_chantypes")]
    pub chantypes: String,
    /// Network-wide case-folding rule for nicks/channels.
    #[serde(default)]
    pub casemapping: crate::casemap::CaseMapping,
    /// Message-of-the-day lines (may be empty).
    #[serde(default)]
    pub motd: Vec<String>,
    /// HMAC key enabling host cloaking (omit to disable). Keep secret.
    #[serde(default)]
    pub cloak_key: Option<String>,
    /// This server's id (SID) for S2S linking.
    #[serde(default = "default_sid")]
    pub sid: String,
    /// Optional listen address for inbound S2S links.
    #[serde(default)]
    pub link_bind: Option<SocketAddr>,
    /// TLS listen address (the primary, mandatory transport).
    pub tls_bind: SocketAddr,
    /// Optional plaintext listen address. Disabled unless set.
    #[serde(default)]
    pub plain_bind: Option<SocketAddr>,
    /// Guard rail: a plaintext bind to a non-loopback address is refused unless
    /// this is explicitly set to `true` (plaintext is loopback-only
    /// by default). Also governs `ws_bind`.
    #[serde(default)]
    pub allow_plain_nonlocal: bool,
    /// Optional plaintext WebSocket (`ws://`) listen address. Like `plain_bind`,
    /// loopback-only unless `allow_plain_nonlocal = true` (prefer `wss_bind`).
    #[serde(default)]
    pub ws_bind: Option<SocketAddr>,
    /// Optional secure WebSocket (`wss://`) listen address, terminating TLS with
    /// the same certificate as `tls_bind` before the WebSocket handshake.
    #[serde(default)]
    pub wss_bind: Option<SocketAddr>,
    /// Optional connection password: clients must send a matching `PASS`
    /// before completing registration (`ERR_PASSWDMISMATCH` otherwise).
    #[serde(default)]
    pub password: Option<String>,
    /// Optional IRCv3 strict transport security (`sts`) policy. When set,
    /// plaintext connections are told the TLS port to upgrade to and TLS
    /// connections are told how long to remember the policy.
    #[serde(default)]
    pub sts: Option<StsConfig>,
}

/// IRCv3 `sts` (strict transport security) policy.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StsConfig {
    /// The TLS port clients should reconnect to (advertised on plaintext
    /// connections as `sts=port=<port>`).
    pub port: u16,
    /// How long (seconds) clients should persist the policy (advertised on TLS
    /// connections as `sts=duration=<secs>`). `0` tells clients to forget it.
    pub duration: u64,
    /// Ask clients to include this server in STS preload lists.
    #[serde(default)]
    pub preload: bool,
}

fn default_chantypes() -> String {
    "#&".to_owned()
}

fn default_network() -> String {
    "ferrixnet".to_owned()
}

fn default_sid() -> String {
    "42F".to_owned()
}

/// TLS certificate material. Either provide `cert` + `key`, or set
/// `self_signed_dev = true` to generate an ephemeral certificate at startup.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Path to a PEM certificate chain.
    #[serde(default)]
    pub cert: Option<PathBuf>,
    /// Path to a PEM private key.
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Generate an ephemeral self-signed certificate at startup (development
    /// only). Ignored when `cert`/`key` are set.
    #[serde(default)]
    pub self_signed_dev: bool,
    /// Subject alternative names for the generated dev certificate.
    #[serde(default = "default_dev_hostnames")]
    pub dev_hostnames: Vec<String>,
    /// Seconds between checks of the certificate/key files for changes (a
    /// renewal by certbot/lego, or by the built-in ACME client); a changed,
    /// valid pair is installed without a restart, a broken one is ignored.
    /// `0` disables the watch.
    #[serde(default = "default_tls_reload_interval")]
    pub reload_interval_secs: u64,
    /// Built-in certificate management (ACME, RFC 8555). Replaces
    /// `cert`/`key`: the certificate lives in `acme.dir`.
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
    /// Post-quantum hybrid key exchange (ML-KEM + ECDH, per BSI TR-02102):
    /// `prefer` (default) offers it first, `require` offers nothing else
    /// (TLS 1.3 only), `off` keeps classical ECDHE only.
    #[serde(default)]
    pub post_quantum: crate::pqtls::PostQuantum,
}

/// Built-in ACME certificate management (`[tls.acme]`), see [`crate::acme`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// The CA's ACME directory URL. Default: Let's Encrypt production.
    #[serde(default = "default_acme_directory")]
    pub directory: String,
    /// DNS names the certificate covers (the first is its subject).
    pub domains: Vec<String>,
    /// Contact URLs for the ACME account, e.g. `mailto:admin@example.org`.
    #[serde(default)]
    pub contact: Vec<String>,
    /// Directory for the account key, certificate and private key.
    pub dir: PathBuf,
    /// Where the HTTP-01 challenge responder listens. The CA connects to
    /// port 80 of every domain, so this must be reachable as such (directly,
    /// or forwarded).
    pub http_bind: SocketAddr,
    /// You must accept the CA's terms of service.
    #[serde(default)]
    pub accept_terms: bool,
    /// Renew when the certificate expires in fewer than this many days.
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u64,
}

fn default_tls_reload_interval() -> u64 {
    60
}
fn default_acme_directory() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_owned()
}
fn default_renew_before_days() -> u64 {
    30
}

/// Wire-length and connection-timing budgets.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// Maximum tag-section length in bytes (see [`Limits::max_tag_bytes`]).
    #[serde(default = "default_max_tag_bytes")]
    pub max_tag_bytes: usize,
    /// Maximum message-body length in bytes (see [`Limits::max_body_bytes`]).
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Fatal frame length: a line longer than this drops the connection.
    #[serde(default = "default_max_line_bytes")]
    pub max_line_bytes: usize,
    /// Seconds a connection may remain unregistered before being closed.
    #[serde(default = "default_registration_timeout_secs")]
    pub registration_timeout_secs: u64,
    /// Seconds allowed for the TLS handshake before the attempt is aborted.
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,
    /// Maximum simultaneous connections from a single source IP (throttling).
    #[serde(default = "default_max_clients_per_ip")]
    pub max_clients_per_ip: u32,
    /// Maximum channels a single client may be in at once (advertised as
    /// `CHANLIMIT`/`MAXCHANNELS`; a memory-amplification guard).
    #[serde(default = "default_max_channels")]
    pub max_channels: usize,
    /// Outbound SendQ depth (bounded mailbox capacity, in lines). A client whose
    /// queue overflows is disconnected.
    #[serde(default = "default_sendq_lines")]
    pub sendq_lines: usize,
    /// Inbound command burst allowance (token-bucket size).
    #[serde(default = "default_recv_burst")]
    pub recv_burst: u32,
    /// Sustained inbound command rate per second (token-bucket refill).
    #[serde(default = "default_recv_rate")]
    pub recv_rate: u32,
    /// Maximum retained messages per target for `chathistory`.
    #[serde(default = "default_history_len")]
    pub history_len: usize,
    /// Maximum number of distinct history targets (channels + DM conversations)
    /// kept in memory. Bounds total history memory regardless of how many
    /// channels or direct-message pairs are active (see [`crate::history`]).
    #[serde(default = "default_history_max_targets")]
    pub history_max_targets: usize,
    /// Idle seconds before the server pings a quiet client (and disconnects it
    /// on a second miss).
    #[serde(default = "default_ping_interval_secs")]
    pub ping_interval_secs: u64,
}

impl LimitsConfig {
    /// Parser budgets derived from this configuration.
    #[must_use]
    pub fn parser_limits(&self) -> Limits {
        Limits {
            max_tag_bytes: self.max_tag_bytes,
            max_body_bytes: self.max_body_bytes,
        }
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_tag_bytes: default_max_tag_bytes(),
            max_body_bytes: default_max_body_bytes(),
            max_line_bytes: default_max_line_bytes(),
            registration_timeout_secs: default_registration_timeout_secs(),
            handshake_timeout_secs: default_handshake_timeout_secs(),
            max_clients_per_ip: default_max_clients_per_ip(),
            max_channels: default_max_channels(),
            sendq_lines: default_sendq_lines(),
            recv_burst: default_recv_burst(),
            recv_rate: default_recv_rate(),
            history_len: default_history_len(),
            history_max_targets: default_history_max_targets(),
            ping_interval_secs: default_ping_interval_secs(),
        }
    }
}

fn default_ping_interval_secs() -> u64 {
    120
}

fn default_max_clients_per_ip() -> u32 {
    10
}
fn default_max_channels() -> usize {
    50
}
fn default_sendq_lines() -> usize {
    2048
}
fn default_recv_burst() -> u32 {
    20
}
fn default_recv_rate() -> u32 {
    10
}
fn default_history_len() -> usize {
    500
}
fn default_history_max_targets() -> usize {
    50_000
}

fn default_dev_hostnames() -> Vec<String> {
    vec!["localhost".to_owned()]
}
fn default_max_tag_bytes() -> usize {
    // IRCv3 message-tags: a client may send at most 4094 bytes of tag data
    // (4096 with the leading `@` and the separating space).
    4094
}
fn default_max_body_bytes() -> usize {
    Limits::RFC1459_BODY_BYTES
}
fn default_max_line_bytes() -> usize {
    Limits::IRCV3_TAG_BYTES + Limits::RFC1459_BODY_BYTES + 1
}
fn default_registration_timeout_secs() -> u64 {
    30
}
fn default_handshake_timeout_secs() -> u64 {
    15
}

/// Errors that can occur while loading configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The config file could not be read.
    // The `source` field is chained automatically by thiserror, so it is NOT
    // interpolated here — doing so would print the underlying error twice under
    // anyhow's `{:#}` chain formatting.
    #[error("reading config {path}")]
    Read {
        /// The path we tried to read.
        path: PathBuf,
        /// The underlying I/O error.
        source: std::io::Error,
    },
    /// The config file could not be parsed / validated.
    #[error("parsing config {path}")]
    Parse {
        /// The path we tried to parse.
        path: PathBuf,
        /// The underlying TOML error. Boxed because `toml::de::Error` is large
        /// (it carries the input span); keeping it inline would bloat every
        /// `Result<_, ConfigError>` on the cold config-loading path
        /// (clippy::result_large_err).
        source: Box<toml::de::Error>,
    },
    /// The configuration was internally inconsistent.
    #[error("invalid config: {0}")]
    Invalid(String),
}

impl Config {
    /// Load and validate configuration from a TOML file.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the file cannot be read, fails to parse, or
    /// is semantically invalid.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let config: Config = toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source: Box::new(source),
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Parse and validate configuration from an in-memory TOML string.
    ///
    /// Used for the built-in `--dev` configuration; [`Config::load`] wraps this
    /// with file I/O and path-aware error messages.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the text fails to parse or is semantically
    /// invalid.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: Config = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: PathBuf::from("<builtin>"),
            source: Box::new(source),
        })?;
        config.validate()?;
        Ok(config)
    }

    /// The passkey relying party (`None` when passkeys are off).
    ///
    /// # Errors
    ///
    /// Invalid `[passkeys]` settings.
    pub fn relying_party(&self) -> Result<Option<crate::passkey::RelyingParty>, ConfigError> {
        let public_url = self.web.as_ref().map(|w| w.base_url(&self.server.name));
        crate::passkey::RelyingParty::resolve(
            &self.passkeys,
            public_url.as_deref(),
            &self.server.network,
        )
        .map_err(ConfigError::Invalid)
    }

    /// Whether the server can create its control socket where it runs (at
    /// startup and in `ferrixd check`; `ferrixd ctl` only connects, so a
    /// missing `/proc` there does not matter). The server first binds
    /// `<dir>/.fxNNNN/s` and moves it into place. Where that staged path is
    /// longer than the socket address limit, it binds the final path
    /// directly if the directory is private (mode `0700`, or created so),
    /// otherwise only Linux can bind it, through `/proc/self/fd`.
    ///
    /// Returns a note when the socket depends on `/proc/self/fd` being
    /// usable in the service's own environment, which `ferrixd check` run
    /// elsewhere cannot prove.
    pub fn check_socket_staging(&self) -> Result<Option<String>, ConfigError> {
        #[cfg(unix)]
        if let Some(path) = self.control.as_ref().and_then(|c| c.socket.as_ref()) {
            use std::os::unix::ffi::OsStrExt as _;
            let max = if cfg!(any(target_os = "linux", target_os = "android")) {
                107
            } else {
                103
            };
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let staged = parent.as_os_str().as_bytes().len() + "/.fx0000/s".len();
            if staged <= max || socket_dir_private(parent) {
                return Ok(None);
            }
            if cfg!(target_os = "linux") && std::path::Path::new("/proc/self/fd").is_dir() {
                return Ok(Some(format!(
                    "control.socket directory {} is too long for the staged socket \
                     (.fxNNNN/s, {max} bytes) and is not private, so the server binds \
                     it through /proc/self/fd: the service must see /proc (systemd \
                     ProtectProc/ProcSubset or a container may hide it). Make the \
                     directory private (chmod 0700) or shorter to drop that need",
                    parent.display()
                )));
            }
            return Err(ConfigError::Invalid(format!(
                "control.socket directory {} is too long: the socket is created in it as \
                 .fxNNNN/s first, which must fit {max} bytes; use a shorter directory or \
                 make it private (chmod 0700)",
                parent.display()
            )));
        }
        Ok(None)
    }

    /// Check cross-field invariants that the type system cannot.
    fn validate(&self) -> Result<(), ConfigError> {
        // Link pins: each block valid as a unit, and no certificate pinned by
        // two links (an inbound handshake must name exactly one peer).
        let mut pinned: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
        for link in &self.links {
            link.validate_pins().map_err(ConfigError::Invalid)?;
            for pin in std::iter::once(&link.fingerprint).chain(link.next_fingerprint.as_ref()) {
                if let Some(other) = pinned.insert(pin.as_str(), link.name.as_str()) {
                    return Err(ConfigError::Invalid(format!(
                        "[[links]] {} and {other} pin the same certificate",
                        link.name
                    )));
                }
            }
        }
        // A plaintext listener on a non-loopback address is refused unless the
        // operator explicitly opts in.
        if let Some(addr) = self.server.plain_bind
            && !addr.ip().is_loopback()
            && !self.server.allow_plain_nonlocal
        {
            return Err(ConfigError::Invalid(format!(
                "plain_bind {addr} is not loopback; set allow_plain_nonlocal = true to permit \
                     cleartext on a public interface (not recommended)"
            )));
        }
        // The plaintext WebSocket listener is held to the same rule.
        if let Some(addr) = self.server.ws_bind
            && !addr.ip().is_loopback()
            && !self.server.allow_plain_nonlocal
        {
            return Err(ConfigError::Invalid(format!(
                "ws_bind {addr} is not loopback; set allow_plain_nonlocal = true to permit \
                     cleartext WebSocket on a public interface (use wss_bind instead)"
            )));
        }

        if let Some(web) = &self.web {
            if !web.tls && !web.bind.ip().is_loopback() {
                return Err(ConfigError::Invalid(format!(
                    "web.bind {} without TLS must be a loopback address (put a TLS-terminating \
                     reverse proxy in front and set web.public_url)",
                    web.bind
                )));
            }
            if let Some(url) = &web.public_url
                && !(url.starts_with("https://") || url.starts_with("http://"))
            {
                return Err(ConfigError::Invalid(format!(
                    "web.public_url {url} must be an http(s) URL"
                )));
            }
        }
        if let Some(admin) = &self.admin
            && !admin.tls
            && !admin.bind.ip().is_loopback()
        {
            return Err(ConfigError::Invalid(format!(
                "admin.bind {} must be a loopback address unless admin.tls = true",
                admin.bind
            )));
        }
        self.calls.validate()?;
        self.relying_party()?;
        if let Some(subject) = &self.webpush.subject
            && !(subject.starts_with("mailto:") || subject.starts_with("https://"))
        {
            return Err(ConfigError::Invalid(
                "[webpush] subject must be a mailto: or https:// URL".to_owned(),
            ));
        }
        if self.filehost.enabled {
            if self.web.is_none() {
                return Err(ConfigError::Invalid(
                    "[filehost] enabled needs a [web] listener".to_owned(),
                ));
            }
            if matches!(self.filehost.storage, StorageConfig::S3 { .. })
                && self.filehost.index.is_none()
            {
                return Err(ConfigError::Invalid(
                    "[filehost] with S3 storage needs an index path".to_owned(),
                ));
            }
        }

        if let Some(control) = &self.control {
            if control.socket.is_none() && control.bind.is_none() {
                return Err(ConfigError::Invalid(
                    "[control] needs a socket path or a loopback bind address".to_owned(),
                ));
            }
            if let Some(addr) = control.bind {
                if !addr.ip().is_loopback() {
                    return Err(ConfigError::Invalid(format!(
                        "control.bind {addr} must be a loopback address"
                    )));
                }
                if control.token_env.is_none() {
                    return Err(ConfigError::Invalid(
                        "control.bind requires control.token_env (the TCP endpoint must be authenticated)"
                            .to_owned(),
                    ));
                }
            }
            // `ferrixd ctl` connects to the configured path itself (the
            // server binds a short staged one and moves it there): a path
            // the platform's socket address cannot hold would start a
            // listener nobody can reach.
            #[cfg(unix)]
            if let Some(path) = &control.socket {
                use std::os::unix::ffi::OsStrExt as _;
                let max = if cfg!(any(target_os = "linux", target_os = "android")) {
                    107
                } else {
                    103
                };
                if path.as_os_str().as_bytes().len() > max {
                    return Err(ConfigError::Invalid(format!(
                        "control.socket {} is longer than {max} bytes, which `ferrixd ctl` cannot connect to",
                        path.display()
                    )));
                }
                // (Whether the server can bind it is checked where it runs:
                // see `Config::check_socket_staging`.)
            }
            #[cfg(not(unix))]
            if control.socket.is_some() {
                return Err(ConfigError::Invalid(
                    "control.socket needs Unix domain sockets; use control.bind + token_env here"
                        .to_owned(),
                ));
            }
        }

        for service in &self.services {
            if service.password.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "[[services]] {}: password must not be empty",
                    service.name
                )));
            }
        }

        let reg = &self.account_registration;
        if !(6..=32).contains(&reg.code_length) {
            return Err(ConfigError::Invalid(
                "account_registration.code_length must be between 6 and 32".to_owned(),
            ));
        }
        match reg.verification {
            VerificationMode::Smtp if reg.smtp.is_none() => {
                return Err(ConfigError::Invalid(
                    "account_registration.verification = \"smtp\" needs an \
                     [account_registration.smtp] section"
                        .to_owned(),
                ));
            }
            VerificationMode::Command if reg.command.is_empty() => {
                return Err(ConfigError::Invalid(
                    "account_registration.verification = \"command\" needs a command".to_owned(),
                ));
            }
            _ => {}
        }
        if let Some(smtp) = &reg.smtp
            && !crate::verify::plausible_email(&smtp.from)
        {
            return Err(ConfigError::Invalid(format!(
                "account_registration.smtp.from {:?} is not an e-mail address",
                smtp.from
            )));
        }

        for list in &self.dnsbl.lists {
            if list.zone.trim_end_matches('.').is_empty() || list.zone.contains(' ') {
                return Err(ConfigError::Invalid(format!(
                    "dnsbl zone {:?} is not a valid DNS zone",
                    list.zone
                )));
            }
            if list.timeout_ms == 0 || list.timeout_ms > 30_000 {
                return Err(ConfigError::Invalid(format!(
                    "dnsbl zone {}: timeout_ms must be between 1 and 30000",
                    list.zone
                )));
            }
        }

        // Guest nicks are `<prefix><5 digits>`; the prefix must leave a valid
        // nick.
        if !crate::casemap::is_valid_nick(&format!("{}12345", self.nicks.guest_prefix)) {
            return Err(ConfigError::Invalid(format!(
                "nicks.guest_prefix {:?} does not form a valid nick",
                self.nicks.guest_prefix
            )));
        }

        // CHANTYPES: a non-empty set of supported prefixes, each once.
        let types = &self.server.chantypes;
        let mut seen = String::new();
        for c in types.chars() {
            if !crate::casemap::SUPPORTED_CHANTYPES.contains(c) || seen.contains(c) {
                return Err(ConfigError::Invalid(format!(
                    "server.chantypes {types:?} must be a non-repeating subset of \"{}\"",
                    crate::casemap::SUPPORTED_CHANTYPES
                )));
            }
            seen.push(c);
        }
        if seen.is_empty() {
            return Err(ConfigError::Invalid(
                "server.chantypes must name at least one channel type".to_owned(),
            ));
        }

        // TLS must have a way to obtain a certificate.
        let has_files = self.tls.cert.is_some() && self.tls.key.is_some();
        let half_files = self.tls.cert.is_some() ^ self.tls.key.is_some();
        if half_files {
            return Err(ConfigError::Invalid(
                "tls.cert and tls.key must be set together".to_owned(),
            ));
        }
        if let Some(acme) = &self.tls.acme {
            if has_files {
                return Err(ConfigError::Invalid(
                    "tls.acme manages the certificate itself; remove tls.cert/tls.key".to_owned(),
                ));
            }
            if !acme.accept_terms {
                return Err(ConfigError::Invalid(
                    "tls.acme.accept_terms must be true: the CA requires agreement to its terms of service"
                        .to_owned(),
                ));
            }
            if acme.domains.is_empty()
                || acme
                    .domains
                    .iter()
                    .any(|d| d.is_empty() || d.contains(['/', ' ', '*']))
            {
                return Err(ConfigError::Invalid(
                    "tls.acme.domains must list plain DNS names (no wildcards: HTTP-01 cannot validate them)"
                        .to_owned(),
                ));
            }
        }
        if !has_files && !self.tls.self_signed_dev && self.tls.acme.is_none() {
            return Err(ConfigError::Invalid(
                "tls requires cert+key, [tls.acme], or self_signed_dev = true".to_owned(),
            ));
        }

        // A SCRAM credential that cannot be parsed would silently disable SCRAM
        // for that account at startup; fail loudly here instead (so `ferrixd
        // check` catches it before a restart does).
        for account in &self.accounts {
            if let Some(token) = &account.scram
                && crate::scram::ScramCreds::decode(token).is_none()
            {
                return Err(ConfigError::Invalid(format!(
                    "account {}: malformed scram credential (expected \
                         <iterations>:<b64 salt>:<b64 stored_key>:<b64 server_key>, \
                         as printed by `ferrixd hash-password --toml`)",
                    account.name
                )));
            }
        }

        if let Some(filter) = &self.logging.filter
            && tracing_subscriber::EnvFilter::try_new(filter).is_err()
        {
            return Err(ConfigError::Invalid(format!(
                "logging.filter {filter:?} is not a valid tracing filter"
            )));
        }

        // The fatal frame length must be able to hold a maximal legal message.
        let min_line = self.limits.max_tag_bytes + self.limits.max_body_bytes;
        if self.limits.max_line_bytes < min_line {
            return Err(ConfigError::Invalid(format!(
                "limits.max_line_bytes ({}) must be >= max_tag_bytes + max_body_bytes ({})",
                self.limits.max_line_bytes, min_line
            )));
        }

        Ok(())
    }
}

/// Whether only its owner can reach `dir` (no group or other permission
/// bits), so a socket bound straight into it is never exposed. A missing
/// directory counts: the server creates it with mode `0700`.
#[cfg(unix)]
pub(crate) fn socket_dir_private(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    match std::fs::metadata(dir) {
        Ok(meta) => meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
        Err(err) => err.kind() == std::io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const BASE: &str = r#"
        [server]
        name = "t.example"
        network = "n"
        tls_bind = "127.0.0.1:6697"
        [tls]
        self_signed_dev = true
    "#;
    const OLD: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const NEW: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const OTHER: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn parse(links: &str) -> Result<Config, ConfigError> {
        Config::from_toml(&format!("{BASE}{links}"))
    }

    fn link(extra: &str) -> String {
        format!(
            "[[links]]\nname = \"peer.example\"\nfingerprint = \"{OLD}\"\npassword = \"pw\"\n{extra}"
        )
    }

    #[test]
    fn a_single_pin_stays_valid_and_never_expires() {
        let config = parse(&link("")).unwrap();
        let peer = &config.links[0];
        assert!(peer.accepts(OLD, 0));
        assert!(peer.accepts(OLD, u64::MAX));
        assert!(!peer.accepts(NEW, 0));
    }

    #[test]
    fn rotation_accepts_both_then_only_the_successor() {
        let quoted = parse(&link(&format!(
            "next_fingerprint = \"{NEW}\"\nrotation_ends = \"2030-01-01T00:00:00Z\"\n"
        )))
        .unwrap();
        let native = parse(&link(&format!(
            "next_fingerprint = \"{NEW}\"\nrotation_ends = 2030-01-01T00:00:00Z\n"
        )))
        .unwrap();
        let peer = &quoted.links[0];
        let end = peer.rotation_ends_ms.unwrap();
        assert_eq!(native.links[0].rotation_ends_ms, Some(end));
        assert_eq!(end, 1_893_456_000_000);
        // Short fractions keep their value; long ones are cut to the ms.
        for (stamp, ms) in [
            ("\"2030-01-01T00:00:00.1Z\"", 100),
            ("\"2030-01-01T00:00:00.25+00:00\"", 250),
            ("2030-01-01T00:00:00.123456Z", 123),
        ] {
            let parsed = parse(&link(&format!(
                "next_fingerprint = \"{NEW}\"\nrotation_ends = {stamp}\n"
            )))
            .unwrap();
            assert_eq!(parsed.links[0].rotation_ends_ms, Some(end + ms), "{stamp}");
        }
        // During the transition: both pins, nothing else.
        assert_eq!(peer.pin_match(OLD, end - 1), Some(PinMatch::Current));
        assert_eq!(peer.pin_match(NEW, end - 1), Some(PinMatch::Next));
        assert_eq!(peer.pin_match(OTHER, end - 1), None);
        // From the end on: only the successor.
        assert_eq!(peer.pin_match(OLD, end), Some(PinMatch::Expired));
        assert!(!peer.accepts(OLD, end));
        assert!(peer.accepts(NEW, end));
        assert!(!peer.accepts(OTHER, end));
    }

    #[test]
    fn call_limits_and_relay_policy_are_validated() {
        let ok = CallsConfig::default();
        assert!(ok.validate().is_ok());
        assert!(!ok.group_calls, "channel calls are opt-in");
        // Mirrors clamp capacity to 1000: the origin may not exceed it.
        let big = CallsConfig {
            max_participants: 1001,
            ..CallsConfig::default()
        };
        assert!(big.validate().is_err());
        let edge = CallsConfig {
            max_participants: 1000,
            ..CallsConfig::default()
        };
        assert!(edge.validate().is_ok());
        let guests = CallsConfig {
            relay_only: true,
            require_account: false,
            turn_urls: vec!["turn:t".into()],
            turn_secret_env: Some("X".into()),
            ..CallsConfig::default()
        };
        assert!(guests.validate().is_err());
        let empty_secret = CallsConfig {
            turn_secret_env: Some("  ".into()),
            ..CallsConfig::default()
        };
        assert!(empty_secret.validate().is_err());
    }

    #[test]
    fn incomplete_or_malformed_pins_reject_the_whole_config() {
        let cases = [
            (format!("next_fingerprint = \"{NEW}\"\n"), "rotation_ends"),
            (
                "rotation_ends = \"2030-01-01T00:00:00Z\"\n".to_owned(),
                "without next_fingerprint",
            ),
            (
                "next_fingerprint = \"XYZ\"\nrotation_ends = \"2030-01-01T00:00:00Z\"\n".to_owned(),
                "64 lowercase hex",
            ),
            (
                format!("next_fingerprint = \"{OLD}\"\nrotation_ends = \"2030-01-01T00:00:00Z\"\n"),
                "equals fingerprint",
            ),
        ];
        for (extra, needle) in cases {
            let err = parse(&link(&extra)).unwrap_err().to_string();
            assert!(err.contains(needle), "{extra}: {err}");
        }
        // Local times and nonsense are parse errors.
        for stamp in [
            "2030-01-01T00:00:00",
            "\"2030-01-01T24:00:00Z\"",
            "\"2030-02-30T00:00:00Z\"",
            "\"2030-01-01T00:60:00Z\"",
            "\"2030-01-01T00:00:00.Z\"",
            "\"tomorrow\"",
            "\"2030-01-01T00:00:00+02:00\"",
        ] {
            assert!(
                parse(&link(&format!(
                    "next_fingerprint = \"{NEW}\"\nrotation_ends = {stamp}\n"
                )))
                .is_err(),
                "{stamp}"
            );
        }
        let bad_current =
            parse("[[links]]\nname = \"p\"\nfingerprint = \"a1b2c3\"\npassword = \"pw\"\n")
                .unwrap_err()
                .to_string();
        assert!(bad_current.contains("ferrixd fingerprint"), "{bad_current}");
        // Two links may not share a pin (inbound matching must be unambiguous).
        let shared = parse(&format!(
            "{}[[links]]\nname = \"other.example\"\nfingerprint = \"{OTHER}\"\npassword = \"pw\"\nnext_fingerprint = \"{OLD}\"\nrotation_ends = \"2030-01-01T00:00:00Z\"\n",
            link("")
        ))
        .unwrap_err()
        .to_string();
        assert!(shared.contains("same certificate"), "{shared}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_long_private_socket_directory_needs_no_procfs() {
        use std::os::unix::fs::PermissionsExt as _;
        // A short, fixed root: a long TMPDIR must not leave no room.
        let base = std::path::Path::new("/tmp").join(format!("fxs{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let prefix = base.as_os_str().len() + 1;
        let fill = 100usize.checked_sub(prefix).expect("short test root");
        let dir = base.join("d".repeat(fill));
        assert_eq!(dir.as_os_str().len(), 100);
        std::fs::create_dir_all(&dir).unwrap();
        let config = Config::from_toml(&format!(
            "{BASE}\n[control]\nsocket = \"{}/cs\"\n",
            dir.display()
        ))
        .unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A shared directory needs /proc/self/fd: a note where it exists,
        // an error where it does not (some sandboxes hide /proc).
        let shared = config.check_socket_staging();
        if std::path::Path::new("/proc/self/fd").is_dir() {
            assert!(
                shared
                    .unwrap()
                    .is_some_and(|note| note.contains("/proc/self/fd"))
            );
        } else {
            assert!(shared.is_err());
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(config.check_socket_staging().unwrap(), None);
        let _ = std::fs::remove_dir_all(&base);
    }
}
