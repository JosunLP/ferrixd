//! Command-line interface.
//!
//! `ferrixd` is primarily a daemon, but a good operator experience needs more
//! than "start the server": validating configuration before a restart, minting
//! development certificates, hashing passwords for the config file, computing
//! the certificate fingerprints used for SASL EXTERNAL and S2S link pinning, and
//! generating shell completions. Those live here as subcommands so the single
//! `ferrixd` binary is self-sufficient — no side scripts, no `openssl` incantations.
//!
//! Running with no subcommand (or `run`) starts the server; every other
//! subcommand is a short-lived utility that prints to stdout and exits.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use argon2::{Argon2, PasswordHasher};
use clap::builder::styling::{AnsiColor, Styles};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use tokio::net::TcpListener;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::config::{Config, LogFormat, LoggingConfig};
use crate::connection::ConnContext;
use crate::state::{self, Server, ServerInfo};
use crate::{listener, tls};

/// Default configuration path when `--config` is not given.
const DEFAULT_CONFIG: &str = "ferrixd.toml";

/// The example configuration, embedded so `gen-config` needs no data files.
const EXAMPLE_CONFIG: &str = include_str!("../../../ferrixd.example.toml");

/// Built-in zero-setup configuration used by `run --dev`.
const DEV_CONFIG: &str = r#"
[server]
name = "dev.ferrixd.local"
network = "ferrixnet-dev"
tls_bind = "127.0.0.1:6697"
plain_bind = "127.0.0.1:6667"
motd = [
    "ferrixd development server.",
    "Ephemeral self-signed TLS — never expose this to a network.",
]

[tls]
self_signed_dev = true
dev_hostnames = ["localhost"]
"#;

/// Worked examples appended to the top-level `--help`.
const EXAMPLES: &str = "\
EXAMPLES:
  ferrixd                          Run using ./ferrixd.toml
  ferrixd -c /etc/ferrixd.toml     Run using a specific config
  ferrixd run --dev                Run a zero-config local dev server
  ferrixd check                    Validate the config and show what it starts
  ferrixd gen-config               Write a starter ferrixd.toml
  ferrixd gen-cert -H irc.me.test  Mint a self-signed cert + key
  ferrixd hash-password            Hash a password for [[accounts]]/[[operators]]
  ferrixd fingerprint cert.pem     Print a cert fingerprint for links/EXTERNAL
  ferrixd ctl status               Ask a running server (needs [control])
  ferrixd ctl drain --wait         Drain, exit 0 once clients and persistence are done
  ferrixd verify-backup b.db       Restore a backup in isolation and check it
  ferrixd completions bash         Print a bash completion script

Set RUST_LOG (or --log) to tune logging, e.g. RUST_LOG=ferrixd=debug.";

/// ferrixd — the Ferrous IRC Daemon.
#[derive(Debug, Parser)]
#[command(
    name = "ferrixd",
    version,
    about = "Ferrous IRC Daemon — a memory-safe, IRCv3-complete IRC server",
    after_help = EXAMPLES,
    styles = help_styles(),
)]
struct Cli {
    #[command(flatten)]
    global: GlobalOpts,
    #[command(subcommand)]
    command: Option<Command>,
}

/// Options shared by every subcommand.
#[derive(Debug, clap::Args)]
struct GlobalOpts {
    /// Path to the TOML configuration file (used by `run` and `check`).
    #[arg(
        short = 'c',
        long,
        value_name = "PATH",
        default_value = DEFAULT_CONFIG,
        global = true
    )]
    config: PathBuf,

    /// Log verbosity, overriding RUST_LOG (error|warn|info|debug|trace, or a
    /// full tracing filter such as `ferrixd=debug,info`).
    #[arg(long, value_name = "FILTER", global = true)]
    log: Option<String>,

    /// Log output format (overrides `[logging] format`; default `full`).
    #[arg(long, value_enum, value_name = "FORMAT", global = true)]
    log_format: Option<LogFormat>,

    /// When to colorize output.
    #[arg(
        long,
        value_enum,
        value_name = "WHEN",
        default_value = "auto",
        global = true
    )]
    color: ColorWhen,
}

/// When colored output is emitted.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum ColorWhen {
    /// Colorize when writing to a terminal and NO_COLOR is unset.
    Auto,
    /// Always colorize.
    Always,
    /// Never colorize.
    Never,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the IRC server (this is the default when no subcommand is given).
    Run {
        /// Ignore the config file and run a zero-setup local dev server
        /// (self-signed TLS on 127.0.0.1:6697, plaintext on 127.0.0.1:6667).
        #[arg(long)]
        dev: bool,
    },

    /// Validate the configuration and print what it would start, then exit.
    Check,

    /// Write a starter configuration file.
    #[command(name = "gen-config", visible_alias = "genconfig")]
    GenConfig {
        /// Where to write the config.
        #[arg(short = 'o', long, value_name = "PATH", default_value = DEFAULT_CONFIG)]
        output: PathBuf,
        /// Overwrite an existing file.
        #[arg(short = 'f', long)]
        force: bool,
    },

    /// Generate a self-signed TLS certificate and private key (PEM).
    #[command(name = "gen-cert", visible_alias = "gencert")]
    GenCert {
        /// Subject alternative name (repeatable; defaults to `localhost`).
        #[arg(short = 'H', long = "host", value_name = "NAME")]
        hosts: Vec<String>,
        /// Where to write the certificate.
        #[arg(long, value_name = "PATH", default_value = "cert.pem")]
        cert: PathBuf,
        /// Where to write the private key.
        #[arg(long, value_name = "PATH", default_value = "key.pem")]
        key: PathBuf,
        /// Overwrite existing files.
        #[arg(short = 'f', long)]
        force: bool,
    },

    /// Hash a password (Argon2id) for an [[accounts]] or [[operators]] entry.
    ///
    /// The password is read without echo from the terminal, or as the first
    /// line of stdin when piped. The printed hash goes in `password_hash`.
    #[command(name = "hash-password", visible_alias = "hashpw")]
    HashPassword {
        /// Prompt twice and require the two entries to match.
        #[arg(long)]
        confirm: bool,
        /// Print ready-to-paste config lines — `password_hash` plus a `scram`
        /// credential, which an account needs for SASL SCRAM-SHA-256 (the
        /// server cannot derive it from the hash).
        #[arg(long)]
        toml: bool,
    },

    /// Print the SHA-256 fingerprint of a certificate.
    ///
    /// Use it for `[[links]].fingerprint` or an account's SASL EXTERNAL
    /// `fingerprints`.
    Fingerprint {
        /// Path to a PEM certificate.
        #[arg(value_name = "CERT.pem")]
        path: PathBuf,
    },

    /// Administer a running server through its control endpoint
    /// (`[control]`). `ferrixd ctl help` lists the commands.
    Ctl {
        /// Control socket path (default: `[control] socket` from the config).
        #[arg(long, value_name = "PATH")]
        socket: Option<PathBuf>,
        /// Loopback TCP endpoint instead of the socket; the token comes from
        /// `$FERRIXD_CTL_TOKEN` (or the variable `[control] token_env` names).
        #[arg(long, value_name = "ADDR")]
        addr: Option<std::net::SocketAddr>,
        /// Print the raw JSON response.
        #[arg(long)]
        json: bool,
        /// The command and its arguments, e.g. `status`, `kill mallory spam`.
        #[arg(
            required = true,
            num_args = 1..,
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        command: Vec<String>,
    },

    /// Restore a backup taken with `ferrixd ctl backup` into an empty
    /// scratch directory, boot an isolated server on it (no listeners, no
    /// links, no plugins) and check integrity, accounts, channel founders and
    /// the guaranteed messages. The backup file itself is not modified.
    /// Exits 0 when the restore is sound, 1 otherwise.
    VerifyBackup {
        /// The backup file.
        #[arg(value_name = "BACKUP.db")]
        file: PathBuf,
        /// Create the scratch directory under this directory (default: the
        /// system temp directory).
        #[arg(long, value_name = "DIR")]
        scratch: Option<PathBuf>,
        /// Keep the scratch directory for inspection.
        #[arg(long)]
        keep: bool,
        /// Print the raw JSON report.
        #[arg(long)]
        json: bool,
    },

    /// Work with plugin modules.
    Plugin {
        #[command(subcommand)]
        action: PluginCommand,
    },

    /// Print a shell completion script for the given shell.
    Completions {
        /// Target shell.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

/// `ferrixd plugin …` subcommands.
#[derive(Debug, Subcommand)]
enum PluginCommand {
    /// Show a plugin's manifest, hooks, host imports and the capabilities
    /// they need — without loading it into a server.
    Inspect {
        /// The `.wasm` module.
        #[arg(value_name = "PLUGIN.wasm")]
        path: PathBuf,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
}

/// clap help color scheme.
fn help_styles() -> Styles {
    Styles::styled()
        .header(AnsiColor::Green.on_default().bold())
        .usage(AnsiColor::Green.on_default().bold())
        .literal(AnsiColor::Cyan.on_default().bold())
        .placeholder(AnsiColor::Cyan.on_default())
}

/// CLI entrypoint. Parses arguments, dispatches to a subcommand, and turns any
/// error into a tidy diagnostic and a non-zero exit code.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    let color = resolve_color(cli.global.color);
    match dispatch(cli) {
        Ok(code) => code,
        Err(err) => {
            let style = Style::new(color);
            eprintln!("{} {err:#}", style.red("error:"));
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode> {
    let color = resolve_color(cli.global.color);
    let Cli { global, command } = cli;
    match command {
        None | Some(Command::Run { dev: false }) => cmd_run(&global, color, false),
        Some(Command::Run { dev: true }) => cmd_run(&global, color, true),
        Some(Command::Check) => cmd_check(&global, color),
        Some(Command::GenConfig { output, force }) => cmd_gen_config(&output, force, color),
        Some(Command::GenCert {
            hosts,
            cert,
            key,
            force,
        }) => cmd_gen_cert(&hosts, &cert, &key, force, color),
        Some(Command::HashPassword { confirm, toml }) => cmd_hash_password(confirm, toml),
        Some(Command::Fingerprint { path }) => cmd_fingerprint(&path),
        Some(Command::Completions { shell }) => cmd_completions(shell),
        Some(Command::Plugin {
            action: PluginCommand::Inspect { path, json },
        }) => cmd_plugin_inspect(&path, json),
        Some(Command::Ctl {
            socket,
            addr,
            json,
            command,
        }) => cmd_ctl(&global, socket, addr, json, &command),
        Some(Command::VerifyBackup {
            file,
            scratch,
            keep,
            json,
        }) => cmd_verify_backup(&global, &file, scratch.as_deref(), keep, json),
    }
}

// ---------------------------------------------------------------------------
// run — start the server
// ---------------------------------------------------------------------------

fn cmd_run(global: &GlobalOpts, color: bool, dev: bool) -> Result<ExitCode> {
    let (config, config_path) = if dev {
        (
            Config::from_toml(DEV_CONFIG).context("loading the built-in dev configuration")?,
            PathBuf::from("<dev>"),
        )
    } else {
        (
            Config::load(&global.config).with_context(|| {
                format!("loading configuration from {}", global.config.display())
            })?,
            global.config.clone(),
        )
    };
    let socket_note = config
        .check_socket_staging()
        .with_context(|| format!("checking configuration {}", config_path.display()))?;

    init_tracing(global, &config.logging, color);
    print_banner(&config, global, color, dev);
    if let Some(note) = socket_note {
        tracing::warn!("{note}");
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building Tokio runtime")?;
    let restart = runtime.block_on(serve(config, config_path))?;
    // Tear the runtime down — closing every listening socket — before a
    // RESTART re-executes the binary on the same addresses.
    runtime.shutdown_timeout(Duration::from_secs(2));
    if restart {
        reexec()?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Replace this process with a fresh copy of the same binary and arguments
/// (`RESTART`). On Unix this is `exec(2)` — same PID, so a supervisor keeps
/// tracking it; elsewhere a child is spawned and this process exits.
fn reexec() -> Result<()> {
    let exe = std::env::current_exe().context("locating the running binary for RESTART")?;
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    info!(event = "server.reexec", exe = %exe.display(), "re-executing for RESTART");
    let mut command = std::process::Command::new(&exe);
    command.args(&args);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // `exec` only returns on failure.
        let err = command.exec();
        Err(anyhow::Error::new(err).context(format!("re-executing {}", exe.display())))
    }
    #[cfg(not(unix))]
    {
        command
            .spawn()
            .with_context(|| format!("re-executing {}", exe.display()))?;
        Ok(())
    }
}

/// Run the server until it is asked to stop. Returns `true` when the stop was
/// a `RESTART` (the caller re-executes the binary).
async fn serve(config: Config, config_path: PathBuf) -> Result<bool> {
    let tls_config = tls::build_server_config(&config.tls).context("configuring TLS")?;
    // A hot-swappable holder so `REHASH` can reload the certificate/key without
    // dropping the process; every TLS listener builds its acceptor from this.
    let shared_tls = tls::SharedServerTls::new(tls_config);

    let server = Server::new(ServerInfo {
        name: config.server.name.clone(),
        sid: config.server.sid.clone(),
        network: config.server.network.clone(),
        description: config
            .server
            .description
            .clone()
            .unwrap_or_else(|| config.server.network.clone()),
        icon: config.server.icon.clone(),
        version: concat!("ferrixd-", env!("CARGO_PKG_VERSION")).to_owned(),
        created: state::format_datetime(state::now_unix()),
        casemapping: config.server.casemapping,
        chantypes: config.server.chantypes.clone(),
        motd: config.server.motd.clone(),
        history_len: config.limits.history_len,
        history_max_targets: config.limits.history_max_targets,
        max_channels: config.limits.max_channels,
        cloak_key: config.server.cloak_key.clone(),
        sts: config.server.sts.clone(),
    });
    server.set_config_path(config_path);
    server
        .apply_config(&config)
        .map_err(|e| anyhow::anyhow!("applying config: {e}"))?;
    // Hand the server the swappable TLS holder so `REHASH` can reload certs.
    server.attach_tls(shared_tls.clone());
    server.note_tls_material(&config.tls);

    // Certificate file watch: install a renewed certificate (certbot, lego,
    // or our own ACME client) without a restart or a REHASH.
    if config.tls.reload_interval_secs > 0
        && let Some((cert, key)) = tls::material_paths(&config.tls)
    {
        let watched = server.clone();
        let interval = Duration::from_secs(config.tls.reload_interval_secs);
        tokio::spawn(crate::acme::watch_material(watched, cert, key, interval));
    }

    // Built-in ACME certificate management.
    if let Some(acme) = config.tls.acme.clone() {
        let acme_server = server.clone();
        tokio::spawn(async move {
            if let Err(err) = crate::acme::run(acme, acme_server).await {
                error!(event = "tls.acme_failed", err = %format!("{err:#}"), "ACME manager stopped");
            }
        });
    }
    info!(
        accounts = server.accounts.len(),
        operators = server.opers.len(),
        bans = config.bans.len(),
        "seeded auth data"
    );

    // Optional SQLite persistence: load recent history and attach write-behind.
    if let Some(persistence) = &config.persistence {
        crate::backup::attach_persistence(&server, persistence)?;
    }
    // Fake SCRAM salts for unknown accounts must stay as stable as the real
    // ones: the secret persistence stored (seeded above, first seed wins),
    // else the cloak key, else a private key the server already keeps (the
    // ACME account key, which renewals do not replace, or the TLS key),
    // which does not change when accounts are added, removed or edited.
    // Only then the configured SCRAM credentials themselves; without any of
    // these the salts change with every start.
    let stable_key = || {
        let acme = config.tls.acme.as_ref().map(|a| a.dir.join("account.key"));
        acme.into_iter()
            .chain(config.tls.key.clone())
            .find_map(|path| std::fs::read(path).ok().filter(|b| !b.is_empty()))
    };
    if let Some(key) = &config.server.cloak_key {
        crate::scram::seed_fake_salts(key);
    } else if let Some(bytes) = stable_key() {
        crate::scram::seed_fake_salts_from(&bytes);
    } else {
        let configured: Vec<&str> = config
            .accounts
            .iter()
            .filter_map(|a| a.scram.as_deref())
            .collect();
        if !configured.is_empty() {
            crate::scram::seed_fake_salts_from(configured.join("\n").as_bytes());
        }
    }

    // Optional WebAssembly plugin host.
    if let Some(plugins_cfg) = &config.plugins {
        let mut host = crate::plugin::PluginHost::new(plugins_cfg.fuel);
        host.set_max_memory(plugins_cfg.max_memory);
        host.set_expose_private_messages(plugins_cfg.expose_private_messages);
        host.set_grants(&plugins_cfg.grants);
        host.set_plugin_config(&resolve_plugin_secrets(&plugins_cfg.config));
        host.set_http_allow(&plugins_cfg.http);
        host.set_missing_grants(match plugins_cfg.on_missing_grants {
            crate::config::MissingGrantsPolicy::Refuse => crate::plugin::MissingGrants::Refuse,
            crate::config::MissingGrantsPolicy::Degrade => crate::plugin::MissingGrants::Degrade,
        });
        if let Some(state_dir) = &plugins_cfg.state_dir {
            if let Err(err) = std::fs::create_dir_all(state_dir) {
                error!(dir = %state_dir.display(), %err, "failed to create plugin state dir");
            } else {
                host.set_state_dir(state_dir.clone());
            }
        }
        match host.load_dir(&plugins_cfg.dir) {
            Ok(count) => info!(count, dir = %plugins_cfg.dir.display(), "WASM plugins loaded"),
            Err(err) => error!(%err, "failed to read plugin directory"),
        }
        // Read-only world view for the query host functions (Weak: the host
        // lives inside the server, so a strong ref would be a cycle).
        host.set_world(Arc::downgrade(&server) as std::sync::Weak<dyn crate::plugin::WorldView>);
        let ticking = plugins_cfg.tick_secs > 0 && host.wants_timer();
        server.attach_plugins(host);
        // Bot pseudo-clients for plugins that are loaded and hold `bot`.
        for (plugin, bot) in &plugins_cfg.bots {
            let granted = server
                .plugins()
                .is_some_and(|h| h.has_capability(plugin, crate::plugin::Capability::Bot));
            if granted {
                crate::bot::spawn(&server, plugin, bot);
            } else {
                warn!(%plugin, "[plugins.bots] entry ignored: plugin not loaded or lacks the `bot` grant");
            }
        }
        // Periodic tick: lets plugins expire cooldowns, flush counters, or post
        // scheduled announcements without an event to ride on. Only spawned
        // when the operator asked for it and a plugin actually exports the hook.
        if ticking {
            let interval = Duration::from_secs(plugins_cfg.tick_secs);
            let ticker_server = server.clone();
            tokio::spawn(async move {
                let mut ticks: u64 = 0;
                let mut timer = tokio::time::interval(interval);
                timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                timer.tick().await; // the first tick completes immediately
                loop {
                    timer.tick().await;
                    ticks += 1;
                    let Some(plugins) = ticker_server.plugins() else {
                        continue;
                    };
                    let outcome = plugins.on_timer(ticks);
                    ticker_server.apply_plugin_actions(outcome.actions);
                }
            });
            info!(secs = plugins_cfg.tick_secs, "plugin timer hook enabled");
        }
    }

    // Housekeeping: expire registrations that were never verified, and
    // forget lapsed nick holds and rate-limit windows.
    {
        let housekeeping = server.clone();
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(60));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                timer.tick().await;
                let expired = housekeeping.expire_unverified_accounts();
                if expired > 0 {
                    info!(
                        event = "account.expired",
                        count = expired,
                        "unverified accounts expired"
                    );
                }
                let ended = housekeeping.expire_always_on();
                if ended > 0 {
                    info!(
                        event = "multiclient.expired",
                        count = ended,
                        "always-on sessions expired"
                    );
                }
                housekeeping.nicks.purge_expired();
                housekeeping.registration.purge();
                housekeeping.auth_throttle.purge();
                housekeeping.web_auth_throttle.purge();
                let pending = housekeeping.retry_account_deletes();
                if pending > 0 {
                    warn!(
                        event = "account.drop_pending",
                        count = pending,
                        "dropped accounts whose stored rows could not be deleted yet"
                    );
                }
            }
        });
    }

    let params = ConnContext {
        server,
        limits: config.limits.parser_limits(),
        max_line: config.limits.max_line_bytes,
        registration_timeout: Duration::from_secs(config.limits.registration_timeout_secs),
        max_clients_per_ip: config.limits.max_clients_per_ip,
        sendq_lines: config.limits.sendq_lines,
        recv_burst: config.limits.recv_burst,
        recv_rate: config.limits.recv_rate,
        ping_interval: Duration::from_secs(config.limits.ping_interval_secs),
    };
    let handshake_timeout = Duration::from_secs(config.limits.handshake_timeout_secs);

    // Optional local control endpoint (`ferrixd ctl`).
    if let Some(control) = config.control.clone() {
        crate::control::serve(params.server.clone(), control)
            .await
            .context("starting the control endpoint")?;
    }

    // Optional Prometheus metrics endpoint.
    if let Some(metrics_cfg) = &config.metrics {
        let addr = metrics_cfg.bind;
        let metrics_server = params.server.clone();
        tokio::spawn(async move {
            if let Err(err) = crate::metrics::serve(addr, metrics_server).await {
                error!(%err, "metrics endpoint exited with error");
            }
        });
    }

    // Optional HTTP(S) server: file uploads (and, later, the web client).
    if let Some(web) = &config.web {
        if config.filehost.enabled {
            let host = crate::filehost::FileHost::open(
                &config.filehost,
                &web.base_url(&config.server.name),
            )
            .context("starting the file host")?;
            crate::filehost::spawn_retention(host.clone());
            let _ = params.server.filehost.set(host);
        }
        let addr = web.bind;
        let web_listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding web listener on {addr}"))?;
        let web_tls = web.tls.then(|| shared_tls.clone());
        let service = crate::web::WebService::new(params.clone(), web.clone());
        info!(%addr, tls = web.tls, "web endpoint listening");
        tokio::spawn(async move {
            if let Err(err) = crate::httpd::serve(web_listener, web_tls, service).await {
                error!(%err, "web listener exited with error");
            }
        });
    }

    // Optional admin dashboard + API (loopback unless TLS).
    if let Some(admin) = &config.admin {
        if let Some(path) = &admin.overrides {
            params
                .server
                .load_overrides(std::path::PathBuf::from(path))
                .map_err(anyhow::Error::msg)
                .context("loading runtime overrides")?;
        }
        let root = admin
            .root
            .clone()
            .or_else(|| config.web.as_ref().map(|w| w.root.clone()))
            .unwrap_or_else(|| "/usr/share/ferrixd/web".to_owned());
        let addr = admin.bind;
        let admin_listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding admin listener on {addr}"))?;
        let admin_tls = admin.tls.then(|| shared_tls.clone());
        let service = crate::admin::AdminService::new(
            params.server.clone(),
            std::path::PathBuf::from(root),
            admin.tls,
            admin.session_secs,
            config
                .web
                .as_ref()
                .filter(|w| w.client)
                .map(|w| w.base_url(&config.server.name)),
        );
        info!(%addr, tls = admin.tls, "admin dashboard listening");
        tokio::spawn(async move {
            if let Err(err) = crate::httpd::serve(admin_listener, admin_tls, service).await {
                error!(%err, "admin listener exited with error");
            }
        });
    }

    // S2S peer links: outbound connectors and an optional listener.
    //
    // Attach the link client TLS unconditionally (TLS material is always present
    // — validated at startup). This lets operator `CONNECT` dial a peer added
    // later by `REHASH` without needing links in the initial config, and keeps
    // the stored config reloadable so reconnects present a `REHASH`ed cert.
    let link_client = tls::build_link_client_config(&config.tls).context("link TLS config")?;
    params.server.attach_link_client(link_client);
    for link in &config.links {
        tokio::spawn(crate::link::run_outbound(
            link.clone(),
            params.server.clone(),
        ));
    }
    if let Some(link_addr) = config.server.link_bind {
        let link_listener = TcpListener::bind(link_addr)
            .await
            .with_context(|| format!("binding link listener on {link_addr}"))?;
        let link_server = params.server.clone();
        let link_tls = shared_tls.clone();
        tokio::spawn(async move {
            if let Err(err) =
                crate::link::run_link_listener(link_listener, link_tls, link_server).await
            {
                error!(%err, "S2S link listener exited with error");
            }
        });
    }

    // Optional secure WebSocket (`wss://`) listener — shares the TLS acceptor.
    if let Some(addr) = config.server.wss_bind {
        let wss_listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding secure WebSocket listener on {addr}"))?;
        let wss_params = params.clone();
        let wss_tls = shared_tls.clone();
        tokio::spawn(async move {
            if let Err(err) =
                listener::run_wss(wss_listener, wss_tls, wss_params, handshake_timeout).await
            {
                error!(%err, "secure WebSocket listener exited with error");
            }
        });
    }

    // Optional plaintext WebSocket (`ws://`) listener (loopback-only by default).
    if let Some(addr) = config.server.ws_bind {
        let ws_listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding WebSocket listener on {addr}"))?;
        let ws_params = params.clone();
        tokio::spawn(async move {
            if let Err(err) = listener::run_ws(ws_listener, ws_params, handshake_timeout).await {
                error!(%err, "WebSocket listener exited with error");
            }
        });
    }

    // Bind the TLS listener up front so a bind failure is fatal at startup.
    let tls_addr = config.server.tls_bind;
    let tls_listener = TcpListener::bind(tls_addr)
        .await
        .with_context(|| format!("binding TLS listener on {tls_addr}"))?;
    let tls_task = tokio::spawn(listener::run_tls(
        tls_listener,
        shared_tls.clone(),
        params.clone(),
        handshake_timeout,
    ));

    // Optionally bind and spawn the plaintext listener.
    let plain_task = match config.server.plain_bind {
        Some(addr) => {
            let plain_listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding plaintext listener on {addr}"))?;
            Some(tokio::spawn(listener::run_plain(
                plain_listener,
                params.clone(),
            )))
        }
        None => None,
    };

    info!("ferrixd is running; press Ctrl-C to stop");

    // Run until a listener fails fatally or the operator interrupts.
    tokio::select! {
        result = tls_task => {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => error!(%err, "TLS listener exited with error"),
                Err(err) => error!(%err, "TLS listener task panicked"),
            }
        }
        result = flatten_optional(plain_task) => {
            if let Err(err) = result {
                error!(%err, "plaintext listener exited with error");
            }
        }
        signal = tokio::signal::ctrl_c() => {
            match signal {
                Ok(()) => info!(event = "server.shutdown", cause = "sigint", "received Ctrl-C; shutting down"),
                Err(err) => error!(%err, "failed to listen for Ctrl-C; shutting down"),
            }
        }
        signal = terminate_signal() => {
            match signal {
                Ok(()) => info!(event = "server.shutdown", cause = "sigterm", "received SIGTERM; shutting down"),
                Err(err) => error!(%err, "failed to listen for SIGTERM; shutting down"),
            }
        }
        () = params.server.shutdown_requested() => {
            if params.server.restart_requested() {
                info!(event = "server.shutdown", cause = "restart", "restart requested by an operator (RESTART); shutting down");
            } else {
                info!(event = "server.shutdown", cause = "die", "shutdown requested by an operator (DIE); shutting down");
            }
        }
    }

    // The history writer runs write-behind on its own thread; give whatever it
    // has already accepted a bounded window to reach disk before the process
    // (and with it that thread) goes away.
    drain_persistence(&params.server).await;
    Ok(params.server.restart_requested())
}

/// How long a graceful shutdown waits for the persistence queue to commit.
const SHUTDOWN_FLUSH_GRACE: Duration = Duration::from_secs(2);

/// Wait (up to [`SHUTDOWN_FLUSH_GRACE`]) for the write-behind persistence queue
/// to commit everything it has accepted. A no-op when persistence is disabled.
async fn drain_persistence(server: &Arc<state::Server>) {
    let Some(drained) = server.history.flush_barrier() else {
        return;
    };
    match tokio::time::timeout(SHUTDOWN_FLUSH_GRACE, drained).await {
        Ok(Ok(())) => info!("history persistence queue drained"),
        Ok(Err(_)) => warn!("history persistence writer stopped before draining the queue"),
        Err(_) => warn!(
            grace_secs = SHUTDOWN_FLUSH_GRACE.as_secs(),
            "history persistence queue did not drain within the grace period"
        ),
    }
}

/// Plugin settings may reference secrets in the environment (`"$env:NAME"`),
/// so API keys need not sit in the config file. An unset variable becomes an
/// empty value (logged).
fn resolve_plugin_secrets(
    config: &std::collections::HashMap<String, std::collections::HashMap<String, String>>,
) -> std::collections::HashMap<String, std::collections::HashMap<String, String>> {
    config
        .iter()
        .map(|(plugin, settings)| {
            let resolved = settings
                .iter()
                .map(|(key, value)| match value.strip_prefix("$env:") {
                    Some(var) => {
                        let secret = std::env::var(var).unwrap_or_else(|_| {
                            warn!(%plugin, %key, %var, "plugin setting refers to an unset environment variable");
                            String::new()
                        });
                        (key.clone(), secret)
                    }
                    None => (key.clone(), value.clone()),
                })
                .collect();
            (plugin.clone(), resolved)
        })
        .collect()
}

/// Resolve when the process receives SIGTERM — what `docker stop`, Kubernetes,
/// and most service managers send — so containers shut down as gracefully as a
/// Ctrl-C. Pends forever on platforms without Unix signals.
async fn terminate_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        sigterm.recv().await;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::future::pending().await
    }
}

/// Await an optional listener task, or pend forever if there is none — so the
/// `select!` arm is inert when no plaintext listener is configured.
async fn flatten_optional(task: Option<tokio::task::JoinHandle<Result<()>>>) -> Result<()> {
    match task {
        Some(handle) => match handle.await {
            Ok(inner) => inner,
            Err(join_err) => Err(anyhow::anyhow!("listener task panicked: {join_err}")),
        },
        None => std::future::pending().await,
    }
}

// ---------------------------------------------------------------------------
// plugin inspect
// ---------------------------------------------------------------------------

fn cmd_plugin_inspect(path: &Path, json: bool) -> Result<ExitCode> {
    let report = crate::pluginpkg::inspect(path)?;
    let source = match &report.source {
        crate::pluginpkg::Source::Sidecar(p) => format!("sidecar {}", p.display()),
        crate::pluginpkg::Source::Embedded => "embedded (ferrix.manifest section)".to_owned(),
        crate::pluginpkg::Source::None => "none (bare module)".to_owned(),
    };
    if json {
        let manifest = report.manifest.as_ref().map(|m| {
            serde_json::json!({
                "name": m.name, "version": m.version, "abi": m.abi,
                "description": m.description, "capabilities": m.capabilities,
                "config": m.config, "sha256": m.sha256,
            })
        });
        let out = serde_json::json!({
            "manifest": manifest, "manifest_source": source, "sha256": report.sha256,
            "hooks": report.hooks, "imports": report.imports, "needs": report.needs,
            "problems": report.problems,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!("{}", path.display());
        println!("  manifest   {source}");
        if let Some(m) = &report.manifest {
            println!("  name       {} {}", m.name, m.version);
            println!(
                "  abi        {} (server provides {})",
                m.abi,
                crate::plugin::ABI_VERSION
            );
            if let Some(d) = &m.description {
                println!("  about      {d}");
            }
            println!(
                "  requests   {}",
                if m.capabilities.is_empty() {
                    "-".to_owned()
                } else {
                    m.capabilities.join(", ")
                }
            );
            for (k, v) in &m.config {
                println!("  default    {k} = {v}");
            }
        }
        println!("  sha256     {}", report.sha256);
        println!("  hooks      {}", report.hooks.join(", "));
        println!("  imports    {}", report.imports.join(", "));
        println!(
            "  needs      {}",
            if report.needs.is_empty() {
                "-".to_owned()
            } else {
                report.needs.join(", ")
            }
        );
        for problem in &report.problems {
            println!("  problem    {problem}");
        }
    }
    Ok(if report.problems.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

// ---------------------------------------------------------------------------
// ctl — talk to a running server
// ---------------------------------------------------------------------------

fn cmd_ctl(
    global: &GlobalOpts,
    socket: Option<PathBuf>,
    addr: Option<std::net::SocketAddr>,
    json: bool,
    command: &[String],
) -> Result<ExitCode> {
    use crate::control::Endpoint;
    let token = |var: &str| {
        std::env::var(var).with_context(|| format!("the control token is read from ${var}"))
    };
    let endpoint = match (socket, addr) {
        (Some(path), _) => Endpoint::Unix(path),
        (None, Some(addr)) => Endpoint::Tcp(addr, token("FERRIXD_CTL_TOKEN")?),
        (None, None) => {
            let config = Config::load(&global.config).with_context(|| {
                format!(
                    "no --socket/--addr given, and the config {} could not be read",
                    global.config.display()
                )
            })?;
            let control = config
                .control
                .context("the configuration has no [control] section")?;
            match (control.socket, control.bind) {
                (Some(path), _) => Endpoint::Unix(path),
                (None, Some(addr)) => {
                    let var = control
                        .token_env
                        .unwrap_or_else(|| "FERRIXD_CTL_TOKEN".to_owned());
                    Endpoint::Tcp(addr, token(&var)?)
                }
                (None, None) => anyhow::bail!("[control] configures no endpoint"),
            }
        }
    };
    let (cmd, args) = command
        .split_first()
        .context("no command given (try `ferrixd ctl help`)")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building Tokio runtime")?;
    if cmd == "drain" && args.iter().any(|a| a == "--wait") {
        let timeout = drain_wait_timeout(args)?;
        return runtime.block_on(ctl_drain_wait(&endpoint, timeout, json));
    }
    let data = runtime.block_on(crate::control::request(&endpoint, cmd, args))?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&data).unwrap_or_default()
        );
    } else {
        println!("{}", crate::control::render_human(&data));
    }
    Ok(ExitCode::SUCCESS)
}

/// Exit code of `ctl drain --wait` when the timeout elapsed first.
pub const EXIT_DRAIN_TIMEOUT: u8 = 3;
/// Exit code of `ctl drain --wait` when the drain finished but persistence
/// writes were given up on during it (those operations are lost).
pub const EXIT_DRAIN_PERSIST_FAILED: u8 = 4;

/// `--timeout <secs>` of `ctl drain --wait` (default 300).
fn drain_wait_timeout(args: &[String]) -> Result<Duration> {
    let mut timeout = Duration::from_secs(300);
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--wait" => {}
            "--timeout" => {
                let secs: u64 = iter
                    .next()
                    .context("--timeout needs a number of seconds")?
                    .parse()
                    .context("--timeout needs a number of seconds")?;
                timeout = Duration::from_secs(secs);
            }
            other => anyhow::bail!("unexpected argument to `drain`: {other}"),
        }
    }
    Ok(timeout)
}

/// Start (or join) a drain and wait for its verdict. Exit 0 once no client
/// is left and every operation accepted for persistence is committed;
/// [`EXIT_DRAIN_TIMEOUT`] naming the open step if `timeout` elapses first.
async fn ctl_drain_wait(
    endpoint: &crate::control::Endpoint,
    timeout: Duration,
    json: bool,
) -> Result<ExitCode> {
    use crate::control::{MAX_DRAIN_WAIT_SECS, request};
    if let Err(err) = request(endpoint, "drain", &[]).await
        && !err.to_string().contains("already draining")
    {
        return Err(err);
    }
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let chunk = left.as_secs().clamp(1, MAX_DRAIN_WAIT_SECS);
        let status = request(endpoint, "drain-wait", &[chunk.to_string()])
            .await
            .context("waiting for the drain (did the server exit early?)")?;
        if status["complete"] == true || std::time::Instant::now() >= deadline {
            break status;
        }
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&status).unwrap_or_default()
        );
    } else {
        println!("{}", crate::control::render_human(&status));
    }
    if status["complete"] != true {
        let step = status["waiting_for"].as_str().unwrap_or("unknown");
        let detail = match step {
            "clients" => format!("{} client(s) still connected", status["clients"]),
            "persistence" => format!(
                "{} operation(s) not yet committed",
                status["persistence"]["pending"]
            ),
            other => other.to_owned(),
        };
        eprintln!(
            "drain did not complete within {}s: waiting for {step} ({detail})",
            timeout.as_secs()
        );
        return Ok(ExitCode::from(EXIT_DRAIN_TIMEOUT));
    }
    let failed = status["persistence"]["failed_during_drain"]
        .as_u64()
        .unwrap_or(0);
    if failed > 0 {
        eprintln!("drain complete, but {failed} persistence operation(s) failed and were lost");
        return Ok(ExitCode::from(EXIT_DRAIN_PERSIST_FAILED));
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// verify-backup — isolated restore test
// ---------------------------------------------------------------------------

fn cmd_verify_backup(
    global: &GlobalOpts,
    file: &Path,
    scratch: Option<&Path>,
    keep: bool,
    json: bool,
) -> Result<ExitCode> {
    if !file.is_file() {
        anyhow::bail!("{} is not a file", file.display());
    }
    // Founders may be `[[accounts]]` from the configuration rather than
    // persisted accounts; check them against the config when one is readable.
    let config_accounts: Option<Vec<String>> = Config::load(&global.config)
        .ok()
        .map(|c| c.accounts.into_iter().map(|a| a.name).collect());
    let report = crate::backup::verify(file, scratch, keep, config_accounts.as_deref())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!("{}", crate::control::render_human(&report));
    }
    Ok(if report["ok"] == true {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

// ---------------------------------------------------------------------------
// check — validate configuration
// ---------------------------------------------------------------------------

fn cmd_check(global: &GlobalOpts, color: bool) -> Result<ExitCode> {
    let config = Config::load(&global.config)
        .with_context(|| format!("loading configuration from {}", global.config.display()))?;
    let socket_note = config
        .check_socket_staging()
        .with_context(|| format!("checking configuration {}", global.config.display()))?;
    // Actually build the TLS material so cert/key problems surface here, not at
    // the next restart.
    tls::build_server_config(&config.tls).context("validating TLS certificate material")?;

    let style = Style::new(color);
    println!(
        "{} {}",
        style.green("✓"),
        style.bold(&format!("{} is valid", global.config.display()))
    );
    if let Some(note) = socket_note {
        println!("  {} {note}", style.yellow("!"));
    }
    println!();
    print_summary(&config, &style);
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// gen-config — write a starter config
// ---------------------------------------------------------------------------

fn cmd_gen_config(output: &Path, force: bool, color: bool) -> Result<ExitCode> {
    guard_new_file(output, force)?;
    std::fs::write(output, EXAMPLE_CONFIG)
        .with_context(|| format!("writing {}", output.display()))?;
    let style = Style::new(color);
    println!(
        "{} wrote starter config to {}",
        style.green("✓"),
        style.bold(&output.display().to_string())
    );
    println!(
        "  {} edit it, then run: {}",
        style.dim("→"),
        style.cyan(&format!("ferrixd -c {}", output.display()))
    );
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// gen-cert — mint a self-signed certificate
// ---------------------------------------------------------------------------

fn cmd_gen_cert(
    hosts: &[String],
    cert_path: &Path,
    key_path: &Path,
    force: bool,
    color: bool,
) -> Result<ExitCode> {
    // Guard both destinations before writing either, so a name clash doesn't
    // leave a half-written pair on disk.
    guard_new_file(cert_path, force)?;
    guard_new_file(key_path, force)?;

    let generated = tls::generate_self_signed_pem(hosts)?;
    std::fs::write(cert_path, &generated.cert_pem)
        .with_context(|| format!("writing {}", cert_path.display()))?;
    std::fs::write(key_path, &generated.key_pem)
        .with_context(|| format!("writing {}", key_path.display()))?;
    restrict_permissions(key_path)?;

    let style = Style::new(color);
    let shown_hosts = if hosts.is_empty() {
        "localhost".to_owned()
    } else {
        hosts.join(", ")
    };
    println!("{} generated self-signed certificate", style.green("✓"));
    println!("  {}   {}", style.dim("hosts      "), shown_hosts);
    println!("  {}   {}", style.dim("cert       "), cert_path.display());
    println!(
        "  {}   {} {}",
        style.dim("key        "),
        key_path.display(),
        style.dim("(mode 0600 on unix)")
    );
    println!(
        "  {}   {}",
        style.dim("fingerprint"),
        style.cyan(&generated.fingerprint)
    );
    println!();
    println!("Point your config at it:");
    println!("{}", style.dim("  [tls]"));
    println!(
        "{}",
        style.dim(&format!("  cert = \"{}\"", cert_path.display()))
    );
    println!(
        "{}",
        style.dim(&format!("  key  = \"{}\"", key_path.display()))
    );
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// hash-password — Argon2id PHC hash for the config file
// ---------------------------------------------------------------------------

fn cmd_hash_password(confirm: bool, toml: bool) -> Result<ExitCode> {
    let password = read_password(confirm)?;
    if password.is_empty() {
        anyhow::bail!("refusing to hash an empty password");
    }
    let hash = hash_argon2(&password)?;
    if !toml {
        println!("{hash}");
        return Ok(ExitCode::SUCCESS);
    }
    // Both credentials for the same password: the Argon2 hash verifies SASL
    // PLAIN, the SCRAM token enables SCRAM-SHA-256 (which cannot be derived
    // from the hash, so it has to be minted here alongside it).
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt)
        .map_err(|e| anyhow::anyhow!("gathering entropy for the SCRAM salt: {e}"))?;
    let creds = crate::scram::derive(
        &password,
        &salt,
        crate::account::AccountStore::scram_iterations(),
    );
    println!("password_hash = \"{hash}\"");
    println!("scram = \"{}\"", creds.encode());
    Ok(ExitCode::SUCCESS)
}

fn read_password(confirm: bool) -> Result<String> {
    if std::io::stdin().is_terminal() {
        let password = rpassword::prompt_password("Password: ").context("reading password")?;
        if confirm {
            let again =
                rpassword::prompt_password("Confirm password: ").context("reading confirmation")?;
            if password != again {
                anyhow::bail!("passwords did not match");
            }
        }
        Ok(password)
    } else {
        // Piped input: take the first line, dropping the trailing newline.
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("reading password from stdin")?;
        Ok(line.trim_end_matches(['\n', '\r']).to_owned())
    }
}

/// Hash a password to an Argon2id PHC string using a fresh random salt.
fn hash_argon2(password: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| anyhow::anyhow!("gathering entropy: {e}"))?;
    Argon2::default()
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("hashing password: {e}"))
}

// ---------------------------------------------------------------------------
// fingerprint — SHA-256 of a certificate
// ---------------------------------------------------------------------------

fn cmd_fingerprint(path: &Path) -> Result<ExitCode> {
    let fingerprint = tls::fingerprint_file(path)?;
    // Print only the value so it composes in shell substitutions.
    println!("{fingerprint}");
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// completions — shell completion script
// ---------------------------------------------------------------------------

fn cmd_completions(shell: clap_complete::Shell) -> Result<ExitCode> {
    let mut cmd = Cli::command();
    let name = cmd.get_name().to_owned();
    clap_complete::generate(shell, &mut cmd, name, &mut std::io::stdout());
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

/// Refuse to clobber an existing file unless `force` is set.
fn guard_new_file(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        anyhow::bail!(
            "{} already exists (pass --force to overwrite)",
            path.display()
        );
    }
    Ok(())
}

/// Tighten a private key file to owner-only on unix; a no-op elsewhere.
#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restricting permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn resolve_color(when: ColorWhen) -> bool {
    match when {
        ColorWhen::Always => true,
        ColorWhen::Never => false,
        ColorWhen::Auto => {
            std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
        }
    }
}

/// The effective log format: the flag wins over `[logging] format`, which wins
/// over the `full` default.
fn effective_log_format(global: &GlobalOpts, logging: &LoggingConfig) -> LogFormat {
    global
        .log_format
        .or(logging.format)
        .unwrap_or(LogFormat::Full)
}

/// The effective log filter directive: `--log`, then `[logging] filter`, then
/// `RUST_LOG`, then `info`.
fn effective_log_filter(global: &GlobalOpts, logging: &LoggingConfig) -> String {
    global
        .log
        .clone()
        .or_else(|| logging.filter.clone())
        .or_else(|| std::env::var("RUST_LOG").ok())
        .unwrap_or_else(|| "info".to_owned())
}

fn init_tracing(global: &GlobalOpts, logging: &LoggingConfig, color: bool) {
    let directive = effective_log_filter(global, logging);
    let filter = EnvFilter::try_new(&directive).unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(color)
        .with_target(false);
    // Every format installs a reloadable filter, so `ferrixd ctl log-level`
    // can change verbosity at runtime; the handle's type depends on the
    // format, hence the macro.
    macro_rules! install {
        ($builder:expr) => {{
            let builder = $builder.with_filter_reloading();
            let handle = builder.reload_handle();
            builder.init();
            crate::logctl::install(
                &directive,
                Box::new(move |d: &str| {
                    let filter = EnvFilter::try_new(d).map_err(|e| e.to_string())?;
                    handle.reload(filter).map_err(|e| e.to_string())
                }),
            );
        }};
    }
    match effective_log_format(global, logging) {
        LogFormat::Full => install!(builder),
        LogFormat::Compact => install!(builder.compact()),
        LogFormat::Pretty => install!(builder.pretty()),
        // JSON is for machines: never ANSI, fields flattened to the top level
        // (`{"timestamp":…,"level":…,"event":"link.up","peer":…}`), and the
        // target kept so pipelines can route by module.
        LogFormat::Json => install!(
            builder
                .json()
                .with_ansi(false)
                .with_target(true)
                .flatten_event(true)
                .with_current_span(false)
                .with_span_list(false)
        ),
    }
}

/// The startup banner: a compact, at-a-glance summary of what is coming up.
fn print_banner(config: &Config, global: &GlobalOpts, color: bool, dev: bool) {
    // A log shipper reading JSON lines from stdout must never see the
    // human banner; emit the same facts as one structured event instead.
    if effective_log_format(global, &config.logging) == LogFormat::Json {
        info!(
            event = "server.start",
            version = env!("CARGO_PKG_VERSION"),
            server = %config.server.name,
            network = %config.server.network,
            sid = %config.server.sid,
            tls_bind = %config.server.tls_bind,
            dev,
            "ferrixd starting"
        );
        return;
    }
    let style = Style::new(color);
    let version = env!("CARGO_PKG_VERSION");
    println!();
    println!(
        "  {} {}  {}",
        style.bold("ferrixd"),
        style.cyan(version),
        style.dim("· Ferrous IRC Daemon")
    );
    if dev {
        println!(
            "  {}",
            style.yellow("development mode — self-signed TLS, do not expose")
        );
    }
    let rule = "─".repeat(52);
    println!("  {}", style.dim(&rule));
    print_summary(config, &style);
    let log = effective_log_filter(global, &config.logging);
    let format = effective_log_format(global, &config.logging);
    banner_row(&style, "log", &format!("{log} ({})", format.name()));
    println!("  {}", style.dim(&rule));
    println!();
}

/// The shared body of the banner and `check` output.
fn print_summary(config: &Config, style: &Style) {
    let server = &config.server;
    banner_row(
        style,
        "server",
        &format!(
            "{}  {}",
            style.bold(&server.name),
            style.dim(&format!("network {} · SID {}", server.network, server.sid))
        ),
    );

    let tls_source = if let Some(acme) = &config.tls.acme {
        format!("ACME [{}]", acme.domains.join(", "))
    } else if config.tls.cert.is_some() {
        "certificate files".to_owned()
    } else {
        format!("self-signed [{}]", config.tls.dev_hostnames.join(", "))
    };
    banner_row(
        style,
        "tls",
        &format!("{}  {}", server.tls_bind, style.dim(&tls_source)),
    );

    match server.plain_bind {
        Some(addr) => banner_row(style, "plain", &addr.to_string()),
        None => banner_row(style, "plain", &style.dim("disabled")),
    }

    if server.link_bind.is_some() || !config.links.is_empty() {
        let listen = server
            .link_bind
            .map(|a| format!("listen {a}"))
            .unwrap_or_else(|| "no listener".to_owned());
        banner_row(
            style,
            "links",
            &format!("{listen} · {} configured", config.links.len()),
        );
    }

    if let Some(metrics) = &config.metrics {
        banner_row(style, "metrics", &format!("{}/metrics", metrics.bind));
    }
    if let Some(web) = &config.web {
        let mut value = web.base_url(&config.server.name);
        if config.filehost.enabled {
            let storage = match &config.filehost.storage {
                crate::config::StorageConfig::Local { path } => path.clone(),
                crate::config::StorageConfig::S3 { bucket, .. } => format!("s3://{bucket}"),
            };
            let encryption = match config.filehost.encryption {
                crate::config::UploadEncryption::Required => "end-to-end encrypted only",
                crate::config::UploadEncryption::Optional => "encryption optional",
            };
            value.push_str(&format!(" · uploads → {storage} ({encryption})"));
        }
        if config.webpush.enabled {
            value.push_str(" · web push");
        }
        banner_row(style, "web", &value);
    }
    if let Some(admin) = &config.admin {
        let scheme = if admin.tls { "https" } else { "http" };
        banner_row(style, "admin", &format!("{scheme}://{}/", admin.bind));
    }

    match &config.persistence {
        Some(p) => banner_row(
            style,
            "history",
            &format!("{} {}", p.path.display(), style.dim("(persistent)")),
        ),
        None => banner_row(style, "history", &style.dim("in-memory")),
    }

    if let Some(plugins) = &config.plugins {
        banner_row(style, "plugins", &plugins.dir.display().to_string());
    }

    banner_row(
        style,
        "auth",
        &format!(
            "{} · {} · {}",
            plural(config.accounts.len(), "account", "accounts"),
            plural(config.operators.len(), "operator", "operators"),
            plural(config.bans.len(), "ban", "bans"),
        ),
    );
}

fn banner_row(style: &Style, label: &str, value: &str) {
    println!("  {}  {value}", style.dim(&format!("{label:<9}")));
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// A tiny ANSI styler that no-ops when color is disabled — enough for the banner
/// and utility output without pulling in a color crate.
#[derive(Debug, Clone, Copy)]
struct Style {
    color: bool,
}

impl Style {
    fn new(color: bool) -> Self {
        Self { color }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }
    fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }
    fn red(&self, text: &str) -> String {
        self.paint("31", text)
    }
    fn green(&self, text: &str) -> String {
        self.paint("32", text)
    }
    fn yellow(&self, text: &str) -> String {
        self.paint("33", text)
    }
    fn cyan(&self, text: &str) -> String {
        self.paint("36", text)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        // clap's own internal consistency checker; catches conflicting args,
        // duplicate flags, bad value parsers, etc. at test time.
        Cli::command().debug_assert();
    }

    #[test]
    fn dev_config_parses_and_validates() {
        let config = Config::from_toml(DEV_CONFIG).expect("built-in dev config must be valid");
        assert!(config.server.plain_bind.is_some());
        assert!(config.tls.self_signed_dev);
    }

    #[test]
    fn web_and_filehost_sections_are_validated() {
        let base = r#"
            [server]
            name = "t.example"
            network = "n"
            tls_bind = "127.0.0.1:6697"
            [tls]
            self_signed_dev = true
        "#;
        let parse = |extra: &str| Config::from_toml(&format!("{base}{extra}"));
        let config = parse(
            r#"
            [web]
            bind = "0.0.0.0:8443"
            [filehost]
            enabled = true
            [filehost.storage]
            kind = "s3"
            endpoint = "https://s3.test"
            region = "us-east-1"
            bucket = "b"
            access_key_env = "A"
            secret_key_env = "S"
            "#,
        );
        assert!(config.is_err(), "S3 without an index must be refused");
        let config = parse(
            r#"
            [web]
            bind = "0.0.0.0:8443"
            public_url = "https://chat.example.org/"
            [filehost]
            enabled = true
            "#,
        )
        .expect("local filehost parses");
        let web = config.web.expect("web section");
        assert_eq!(web.base_url("x"), "https://chat.example.org");
        assert!(
            parse("[filehost]\nenabled = true\n").is_err(),
            "needs [web]"
        );
        assert!(parse("[web]\nbind = \"0.0.0.0:80\"\ntls = false\n").is_err());
        assert!(parse("[web]\nbind = \"127.0.0.1:8080\"\ntls = false\n").is_ok());
    }

    #[test]
    fn plugin_grants_and_settings_parse() {
        let config = Config::from_toml(
            r##"
            [server]
            name = "t.example"
            network = "n"
            tls_bind = "127.0.0.1:6697"
            plain_bind = "127.0.0.1:6667"

            [tls]
            self_signed_dev = true
            dev_hostnames = ["localhost"]

            [plugins]
            dir = "/etc/ferrixd/plugins"
            tick_secs = 30

            [plugins.grants]
            modbot = ["send_notice", "kick", "mode"]

            [plugins.config.modbot]
            report_channel = "#ops"
            "##,
        )
        .expect("plugin block must parse");
        let plugins = config.plugins.expect("plugins section present");
        assert_eq!(plugins.tick_secs, 30);
        assert_eq!(
            plugins.grants.get("modbot").map(Vec::as_slice),
            Some(
                [
                    "send_notice".to_owned(),
                    "kick".to_owned(),
                    "mode".to_owned()
                ]
                .as_slice()
            )
        );
        assert_eq!(plugins.config["modbot"]["report_channel"].as_str(), "#ops");
    }

    #[test]
    fn logging_section_parses_and_flag_wins() {
        let config = Config::from_toml(&format!(
            "{DEV_CONFIG}\n[logging]\nformat = \"json\"\nfilter = \"ferrixd=debug,info\"\n"
        ))
        .expect("logging block must parse");
        assert_eq!(config.logging.format, Some(LogFormat::Json));
        let cli = Cli::parse_from(["ferrixd"]);
        assert_eq!(
            effective_log_format(&cli.global, &config.logging),
            LogFormat::Json
        );
        assert_eq!(
            effective_log_filter(&cli.global, &config.logging),
            "ferrixd=debug,info"
        );
        let cli = Cli::parse_from(["ferrixd", "--log-format", "compact", "--log", "warn"]);
        assert_eq!(
            effective_log_format(&cli.global, &config.logging),
            LogFormat::Compact
        );
        assert_eq!(effective_log_filter(&cli.global, &config.logging), "warn");
    }

    #[test]
    fn invalid_logging_filter_is_rejected() {
        let err = Config::from_toml(&format!(
            "{DEV_CONFIG}\n[logging]\nfilter = \"ferrixd=[\"\n"
        ))
        .expect_err("a malformed filter must fail validation");
        assert!(err.to_string().contains("logging.filter"));
    }

    #[test]
    fn json_format_emits_one_object_per_line_with_flattened_fields() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl Write for Buf {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let sink = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_target(true)
            .flatten_event(true)
            .with_current_span(false)
            .with_span_list(false)
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            info!(event = "link.up", peer = "hub.test", "S2S link established");
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let line = out.lines().next().expect("one line");
        assert!(line.starts_with('{') && line.ends_with('}'), "{line}");
        assert!(line.contains("\"event\":\"link.up\""), "{line}");
        assert!(line.contains("\"peer\":\"hub.test\""), "{line}");
        assert!(line.contains("\"level\":\"INFO\""), "{line}");
    }

    #[test]
    fn embedded_example_config_is_valid() {
        Config::from_toml(EXAMPLE_CONFIG).expect("shipped example config must be valid");
    }

    #[test]
    fn hashing_produces_verifiable_argon2() {
        use argon2::{PasswordHash, PasswordVerifier};
        let hash = hash_argon2("hunter2").expect("hashing should succeed");
        let parsed = PasswordHash::new(&hash).expect("valid PHC string");
        assert!(
            Argon2::default()
                .verify_password(b"hunter2", &parsed)
                .is_ok()
        );
        assert!(
            Argon2::default()
                .verify_password(b"wrong", &parsed)
                .is_err()
        );
    }

    #[test]
    fn style_is_inert_without_color() {
        let plain = Style::new(false);
        assert_eq!(plain.bold("x"), "x");
        let colored = Style::new(true);
        assert!(colored.bold("x").contains("\x1b["));
    }

    #[test]
    fn plural_agrees_with_count() {
        assert_eq!(plural(0, "ban", "bans"), "0 bans");
        assert_eq!(plural(1, "ban", "bans"), "1 ban");
        assert_eq!(plural(3, "ban", "bans"), "3 bans");
    }
}
