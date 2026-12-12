//! Prometheus-style metrics and a minimal scrape endpoint.
//!
//! Counters are `AtomicU64`s incremented at the relevant sites; gauges (current
//! clients, channels) are read live from the registries at scrape time. The
//! `/metrics` endpoint is a hand-rolled HTTP/1.1 responder — no web framework —
//! so it adds no dependencies.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use dashmap::DashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{debug, info};

use crate::state::Server;

/// How long a metrics client has to send its request line before it is dropped
/// (a slow-loris guard: the endpoint must not accumulate silent connections).
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Upper bounds (microseconds) of the per-command latency histogram buckets.
/// Cumulative Prometheus semantics: an observation counts in every bucket whose
/// bound it does not exceed, plus the implicit `+Inf` bucket (== `_count`).
const LATENCY_BUCKETS_US: [u64; 8] = [50, 100, 250, 500, 1_000, 5_000, 25_000, 100_000];

/// The `le` label for each bucket, in seconds (Prometheus base unit).
const LATENCY_BUCKETS_LE: [&str; 8] = [
    "5e-05", "0.0001", "0.00025", "0.0005", "0.001", "0.005", "0.025", "0.1",
];

/// A cumulative latency histogram with fixed buckets (see [`LATENCY_BUCKETS_US`]).
#[derive(Debug)]
pub struct Histogram {
    /// Cumulative bucket counts, aligned with [`LATENCY_BUCKETS_US`].
    buckets: [AtomicU64; 8],
    /// Total number of observations (the `+Inf` bucket).
    count: AtomicU64,
    /// Sum of all observations, in microseconds.
    sum_us: AtomicU64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
        }
    }
}

impl Histogram {
    /// Record one observation of `micros` microseconds.
    fn observe(&self, micros: u64) {
        for (bucket, &bound) in self.buckets.iter().zip(&LATENCY_BUCKETS_US) {
            if micros <= bound {
                bucket.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(micros, Ordering::Relaxed);
    }
}

/// Per-command latency histograms, keyed by an interned command label. The key
/// set is bounded to the known command verbs plus `"other"` (see
/// [`crate::command::metric_label`]), so a client sending arbitrary verbs cannot
/// grow the map without bound.
#[derive(Debug, Default)]
pub struct CommandMetrics {
    per_command: DashMap<&'static str, Histogram>,
}

impl CommandMetrics {
    /// Per-command totals for dashboards: `(command, count, mean µs)`,
    /// busiest first.
    #[must_use]
    pub fn summary(&self) -> Vec<(&'static str, u64, u64)> {
        let mut rows: Vec<(&'static str, u64, u64)> = self
            .per_command
            .iter()
            .map(|e| {
                let count = e.count.load(Ordering::Relaxed);
                let sum = e.sum_us.load(Ordering::Relaxed);
                (*e.key(), count, sum.checked_div(count).unwrap_or(0))
            })
            .collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        rows
    }

    /// Record that handling `command` took `micros` microseconds.
    pub fn observe(&self, command: &'static str, micros: u64) {
        // The common (warm) path is a shard read lock; only the first sighting
        // of each verb takes the write lock to insert its histogram.
        if let Some(histogram) = self.per_command.get(command) {
            histogram.observe(micros);
        } else {
            self.per_command.entry(command).or_default().observe(micros);
        }
    }
}

/// Counters with one label, e.g. `ferrixd_dnsbl_hits_total{zone="…"}`.
///
/// Callers must only pass label values from a bounded, operator-controlled set
/// (configured DNSBL zones, loaded plugin names, …) — never client input — so
/// the series count stays bounded.
#[derive(Debug, Default)]
pub struct LabelledCounters {
    /// `(metric, label value)` → count.
    values: DashMap<(&'static str, String), AtomicU64>,
    /// `metric` → `(help, label name)`.
    meta: DashMap<&'static str, (&'static str, &'static str)>,
}

impl LabelledCounters {
    /// Add `by` to `metric{label=value}`.
    pub fn add(
        &self,
        metric: &'static str,
        help: &'static str,
        label: &'static str,
        value: &str,
        by: u64,
    ) {
        if !self.meta.contains_key(metric) {
            self.meta.insert(metric, (help, label));
        }
        if let Some(counter) = self.values.get(&(metric, value.to_owned())) {
            counter.fetch_add(by, Ordering::Relaxed);
            return;
        }
        self.values
            .entry((metric, value.to_owned()))
            .or_default()
            .fetch_add(by, Ordering::Relaxed);
    }

    /// Increment `metric{label=value}` by one.
    pub fn incr(&self, metric: &'static str, help: &'static str, label: &'static str, value: &str) {
        self.add(metric, help, label, value, 1);
    }

    /// Current value of `metric{label=value}` (tests, dashboards).
    #[must_use]
    pub fn get(&self, metric: &'static str, value: &str) -> u64 {
        self.values
            .get(&(metric, value.to_owned()))
            .map_or(0, |c| c.load(Ordering::Relaxed))
    }

    fn render(&self, out: &mut String) {
        let mut metrics: Vec<(&'static str, &'static str, &'static str)> = self
            .meta
            .iter()
            .map(|r| (*r.key(), r.value().0, r.value().1))
            .collect();
        metrics.sort_unstable();
        for (metric, help, label) in metrics {
            let _ = writeln!(out, "# HELP ferrixd_{metric} {help}");
            let _ = writeln!(out, "# TYPE ferrixd_{metric} counter");
            let mut series: Vec<(String, u64)> = self
                .values
                .iter()
                .filter(|r| r.key().0 == metric)
                .map(|r| (r.key().1.clone(), r.value().load(Ordering::Relaxed)))
                .collect();
            series.sort_unstable();
            for (value, count) in series {
                let _ = writeln!(
                    out,
                    "ferrixd_{metric}{{{label}=\"{}\"}} {count}",
                    escape_label(&value)
                );
            }
        }
    }
}

/// Monotonic server counters.
#[derive(Debug, Default)]
pub struct Metrics {
    /// Total connections accepted (past the per-IP throttle).
    pub connections_total: AtomicU64,
    /// Total commands dispatched.
    pub commands_total: AtomicU64,
    /// Total channel/direct messages relayed.
    pub messages_total: AtomicU64,
    /// Connections closed for SendQ overflow.
    pub sendq_drops_total: AtomicU64,
    /// Connections closed for inbound flooding.
    pub flood_disconnects_total: AtomicU64,
    /// Connections closed for failing to register in time.
    pub registration_timeouts_total: AtomicU64,
    /// Per-command handler-latency histograms.
    pub commands: CommandMetrics,
    /// `notAfter` of the served TLS certificate (Unix seconds; 0 = unknown).
    pub tls_cert_not_after: AtomicU64,
    /// Actions applied on behalf of plugins, by (plugin, action).
    pub plugin_actions: DashMap<(String, &'static str), AtomicU64>,
    /// Single-label counter families (DNSBL per zone, plugin actions, …).
    pub labelled: LabelledCounters,
}

impl Metrics {
    /// Increment a counter by one.
    pub fn incr(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Render the metrics in the Prometheus text exposition format.
#[must_use]
pub fn render(server: &Server) -> String {
    let m = &server.metrics;
    let mut out = String::with_capacity(1024);
    let mut metric = |name: &str, help: &str, kind: &str, value: u64| {
        let _ = writeln!(out, "# HELP ferrixd_{name} {help}");
        let _ = writeln!(out, "# TYPE ferrixd_{name} {kind}");
        let _ = writeln!(out, "ferrixd_{name} {value}");
    };
    let load = |c: &AtomicU64| c.load(Ordering::Relaxed);

    metric(
        "connections_total",
        "Connections accepted",
        "counter",
        load(&m.connections_total),
    );
    metric(
        "commands_total",
        "Commands dispatched",
        "counter",
        load(&m.commands_total),
    );
    metric(
        "messages_total",
        "Messages relayed",
        "counter",
        load(&m.messages_total),
    );
    metric(
        "sendq_drops_total",
        "SendQ-overflow disconnects",
        "counter",
        load(&m.sendq_drops_total),
    );
    metric(
        "flood_disconnects_total",
        "Excess-flood disconnects",
        "counter",
        load(&m.flood_disconnects_total),
    );
    metric(
        "registration_timeouts_total",
        "Registration-timeout disconnects",
        "counter",
        load(&m.registration_timeouts_total),
    );
    metric(
        "clients",
        "Currently connected clients",
        "gauge",
        server.client_count() as u64,
    );
    metric(
        "channels",
        "Currently existing channels",
        "gauge",
        server.channel_count() as u64,
    );
    metric(
        "draining",
        "1 while a drain refuses new connections",
        "gauge",
        u64::from(server.is_draining()),
    );
    if let Some(progress) = server.history.persist_progress() {
        metric(
            "persist_enqueued_total",
            "Operations accepted for persistence",
            "counter",
            progress.enqueued.load(Ordering::SeqCst),
        );
        metric(
            "persist_committed_total",
            "Operations committed to the database",
            "counter",
            progress.committed.load(Ordering::SeqCst),
        );
        metric(
            "persist_failed_total",
            "Operations given up on after retries (lost)",
            "counter",
            progress.failed.load(Ordering::SeqCst),
        );
        metric(
            "persist_pending",
            "Operations accepted but not yet committed",
            "gauge",
            progress.pending(),
        );
    }

    let not_after = load(&m.tls_cert_not_after);
    if not_after > 0 {
        let _ = writeln!(
            out,
            "# HELP ferrixd_tls_cert_not_after_seconds Expiry of the served TLS certificate (Unix time)"
        );
        let _ = writeln!(out, "# TYPE ferrixd_tls_cert_not_after_seconds gauge");
        let _ = writeln!(out, "ferrixd_tls_cert_not_after_seconds {not_after}");
    }

    render_command_histogram(&mut out, &m.commands);
    render_plugin_stats(&mut out, server);
    m.labelled.render(&mut out);
    let mut actions: Vec<((String, &'static str), u64)> = m
        .plugin_actions
        .iter()
        .map(|r| (r.key().clone(), r.value().load(Ordering::Relaxed)))
        .collect();
    if !actions.is_empty() {
        actions.sort();
        let _ = writeln!(
            out,
            "# HELP ferrixd_plugin_actions_total Actions applied on behalf of plugins"
        );
        let _ = writeln!(out, "# TYPE ferrixd_plugin_actions_total counter");
        for ((plugin, action), count) in actions {
            let _ = writeln!(
                out,
                "ferrixd_plugin_actions_total{{plugin=\"{}\",action=\"{action}\"}} {count}",
                escape_label(&plugin)
            );
        }
    }
    out
}

/// Append the per-plugin counters. Operators who grant a plugin `kick` or
/// `kline` want to see it working — and, more importantly, want to alert when
/// it starts trapping, because a trapping plugin fails *open* and silently
/// stops enforcing whatever policy it was loaded for.
fn render_plugin_stats(out: &mut String, server: &Server) {
    let Some(stats) = server.plugins().map(crate::plugin::PluginHost::stats) else {
        return;
    };
    if stats.is_empty() {
        return;
    }
    for (name, help, pick) in [
        (
            "plugin_calls_total",
            "Plugin hook invocations",
            (|s: &crate::plugin::PluginStats| s.calls) as fn(&crate::plugin::PluginStats) -> u64,
        ),
        (
            "plugin_blocks_total",
            "Events blocked by a plugin",
            |s: &crate::plugin::PluginStats| s.blocks,
        ),
        (
            "plugin_traps_total",
            "Plugin traps and fuel exhaustions (each one failed open)",
            |s: &crate::plugin::PluginStats| s.traps,
        ),
    ] {
        let _ = writeln!(out, "# HELP ferrixd_{name} {help}");
        let _ = writeln!(out, "# TYPE ferrixd_{name} counter");
        for stat in &stats {
            let _ = writeln!(
                out,
                "ferrixd_{name}{{plugin=\"{}\"}} {}",
                escape_label(&stat.name),
                pick(stat)
            );
        }
    }
}

/// Escape a Prometheus label value (backslash, quote, newline).
fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Append the per-command latency histogram in Prometheus text format. Commands
/// are emitted in a stable (sorted) order so scrapes diff cleanly.
fn render_command_histogram(out: &mut String, commands: &CommandMetrics) {
    let _ = writeln!(
        out,
        "# HELP ferrixd_command_duration_seconds Command handler latency by command"
    );
    let _ = writeln!(out, "# TYPE ferrixd_command_duration_seconds histogram");

    let mut labels: Vec<&'static str> = commands
        .per_command
        .iter()
        .map(|entry| *entry.key())
        .collect();
    labels.sort_unstable();

    for label in labels {
        let Some(histogram) = commands.per_command.get(label) else {
            continue;
        };
        for (bucket, le) in histogram.buckets.iter().zip(&LATENCY_BUCKETS_LE) {
            let _ = writeln!(
                out,
                "ferrixd_command_duration_seconds_bucket{{command=\"{label}\",le=\"{le}\"}} {}",
                bucket.load(Ordering::Relaxed)
            );
        }
        let count = histogram.count.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "ferrixd_command_duration_seconds_bucket{{command=\"{label}\",le=\"+Inf\"}} {count}"
        );
        // Microsecond sum rendered as seconds (Prometheus base unit).
        let sum_us = histogram.sum_us.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "ferrixd_command_duration_seconds_sum{{command=\"{label}\"}} {:.6}",
            sum_us as f64 / 1_000_000.0
        );
        let _ = writeln!(
            out,
            "ferrixd_command_duration_seconds_count{{command=\"{label}\"}} {count}"
        );
    }
}

/// Scrapes served at once; further connections are closed at once. A
/// scraper needs one, so a flood of connections (the endpoint is often
/// exposed in containers) cannot pin tasks, descriptors and render work.
const MAX_CONCURRENT_SCRAPES: usize = 16;

/// Serve the `/metrics` endpoint until the listener fails.
pub async fn serve(addr: SocketAddr, server: Arc<Server>) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding metrics endpoint on {addr}"))?;
    info!(%addr, "metrics endpoint listening");
    serve_on(listener, server).await;
    Ok(())
}

/// Serve scrapes from an already bound listener (also the test entry point).
pub async fn serve_on(listener: TcpListener, server: Arc<Server>) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SCRAPES));
    loop {
        let (mut stream, _peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                debug!(%err, "metrics accept failed");
                tokio::time::sleep(crate::listener::ACCEPT_ERROR_PAUSE).await;
                continue;
            }
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            debug!("metrics endpoint busy; connection dropped");
            continue;
        };
        let server = server.clone();
        tokio::spawn(async move {
            let _slot = slot;
            // Drain the request line (we serve the same body for any path).
            // The whole exchange is bounded: a peer that never speaks, or
            // never reads the answer, must not pin a task and an fd forever.
            let exchange = async {
                let mut scratch = [0u8; 1024];
                if stream.read(&mut scratch).await.is_err() {
                    return;
                }
                let body = render(&server);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            };
            if tokio::time::timeout(REQUEST_TIMEOUT * 2, exchange)
                .await
                .is_err()
            {
                debug!("metrics client too slow; connection dropped");
            }
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::casemap::CaseMapping;
    use crate::state::ServerInfo;

    fn test_server() -> Arc<Server> {
        Server::new(ServerInfo {
            name: "t".into(),
            sid: "42T".into(),
            network: "n".into(),
            description: "test server".into(),
            icon: None,
            version: "v".into(),
            created: "c".into(),
            casemapping: CaseMapping::Ascii,
            chantypes: "#&+".to_owned(),
            motd: Vec::new(),
            history_len: 10,
            history_max_targets: 1000,
            max_channels: 50,
            cloak_key: None,
            sts: None,
        })
    }

    #[tokio::test]
    async fn silent_scrapers_cannot_pile_up() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_on(listener, test_server()));

        let mut silent = Vec::new();
        for _ in 0..MAX_CONCURRENT_SCRAPES {
            silent.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        // One more is closed straight away instead of waiting in a task.
        let mut extra = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), extra.read(&mut buf))
            .await
            .expect("an over-limit connection must be closed, not held")
            .unwrap_or(0);
        assert_eq!(n, 0);

        // Once the silent ones go away, scrapes work again: polled (bounded)
        // until their handlers have given back their places.
        drop(silent);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let mut scrape = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut out = String::new();
            if scrape
                .write_all(b"GET /metrics HTTP/1.1\r\n\r\n")
                .await
                .is_ok()
            {
                let _ = scrape.read_to_string(&mut out).await;
            }
            if out.starts_with("HTTP/1.1 200 OK") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "scrapes never recovered: {out}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[test]
    fn render_has_expected_series() {
        let server = test_server();
        Metrics::incr(&server.metrics.connections_total);
        let text = render(&server);
        assert!(text.contains("ferrixd_connections_total 1"));
        assert!(text.contains("# TYPE ferrixd_clients gauge"));
        assert!(text.contains("ferrixd_channels 0"));
    }

    #[test]
    fn plugin_counters_appear_only_with_plugins_loaded() {
        let server = test_server();
        // No plugin host attached: not even the HELP lines are emitted.
        assert!(!render(&server).contains("ferrixd_plugin_calls_total"));

        // A plugin that blocks every message it sees.
        const BLOCKER: &str = r#"
            (module
              (memory (export "memory") 1)
              (global $next (mut i32) (i32.const 4096))
              (func (export "alloc") (param i32) (result i32)
                (global.get $next))
              (func (export "ferrix_on_message") (param i32 i32) (result i32)
                (i32.const 1)))
        "#;
        let wasm = wat::parse_str(BLOCKER).unwrap();
        let mut host = crate::plugin::PluginHost::new(crate::plugin::DEFAULT_FUEL);
        host.load_bytes("guard", &wasm).unwrap();
        assert_eq!(host.on_message("hi").verdict, crate::plugin::Verdict::Block);
        server.attach_plugins(host);

        let text = render(&server);
        assert!(text.contains("# TYPE ferrixd_plugin_calls_total counter"));
        assert!(text.contains("ferrixd_plugin_calls_total{plugin=\"guard\"} 1"));
        assert!(text.contains("ferrixd_plugin_blocks_total{plugin=\"guard\"} 1"));
        assert!(text.contains("ferrixd_plugin_traps_total{plugin=\"guard\"} 0"));
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(escape_label(r#"a"b\c"#), r#"a\"b\\c"#);
    }

    #[test]
    fn command_histogram_is_cumulative_and_bounded() {
        let commands = CommandMetrics::default();
        commands.observe("JOIN", 30); // first bucket (<= 50us)
        commands.observe("JOIN", 700); // <= 1000us
        // An unknown verb must have been interned to "other" by the caller; the
        // histogram itself just stores whatever static label it is handed.
        commands.observe("other", 200_000); // beyond the last finite bucket

        let mut out = String::new();
        render_command_histogram(&mut out, &commands);

        // Cumulative: the <=0.001 bucket for JOIN counts both JOIN samples.
        assert!(
            out.contains(
                "ferrixd_command_duration_seconds_bucket{command=\"JOIN\",le=\"0.001\"} 2"
            )
        );
        // The smallest bucket only counts the 30us sample.
        assert!(
            out.contains(
                "ferrixd_command_duration_seconds_bucket{command=\"JOIN\",le=\"5e-05\"} 1"
            )
        );
        assert!(out.contains("ferrixd_command_duration_seconds_count{command=\"JOIN\"} 2"));
        // The over-range sample lands only in +Inf, not any finite bucket.
        assert!(
            out.contains("ferrixd_command_duration_seconds_bucket{command=\"other\",le=\"0.1\"} 0")
        );
        assert!(
            out.contains(
                "ferrixd_command_duration_seconds_bucket{command=\"other\",le=\"+Inf\"} 1"
            )
        );
        assert!(out.contains("# TYPE ferrixd_command_duration_seconds histogram"));
    }
}
