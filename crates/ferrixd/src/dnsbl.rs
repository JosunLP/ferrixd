//! DNS blocklist (DNSBL) checks at connect time (`[dnsbl]`).
//!
//! A connecting address is looked up in every configured zone in parallel —
//! `4.3.2.1.dnsbl.example` for `1.2.3.4`, the reversed-nibble form for IPv6 —
//! and an answer of `127.0.0.<code>` means "listed". Each list chooses what a
//! hit does: refuse the connection, refuse it *and* remember the address for
//! `ban_secs` (no further lookups), or merely mark the client (operators see
//! the mark in `WHOIS`).
//!
//! Lookups are bounded three ways so the blocklist can never become the
//! weakest link: a per-list timeout, a global in-flight cap (when saturated,
//! the check is skipped — fail open), and a result cache with a size cap.
//! Loopback, private and link-local addresses, and connections from trusted
//! WEBIRC gateways, are never looked up.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::RwLock;
use tokio::sync::Semaphore;

use crate::config::{DnsblAction, DnsblConfig, DnsblList};
use crate::metrics::Metrics;

/// A boxed DNS lookup: resolve a name to its addresses.
pub type LookupFuture = Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>>;

/// The resolver used for blocklist queries (injectable for tests).
pub type Resolver = Arc<dyn Fn(String) -> LookupFuture + Send + Sync>;

/// The system resolver (`getaddrinfo` on tokio's blocking pool).
#[must_use]
pub fn system_resolver() -> Resolver {
    Arc::new(|name: String| {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((name.as_str(), 0)).await?;
            Ok(addrs.map(|a| a.ip()).collect())
        })
    })
}

/// What the checks decided about a connecting address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Not listed (or not checked).
    Clean,
    /// Listed in a `mark` list: admit, but flag the client.
    Mark {
        /// The zone that listed the address.
        zone: String,
    },
    /// Listed in a `reject`/`ban` list: refuse the connection.
    Reject {
        /// The zone that listed the address.
        zone: String,
        /// Reason shown to the client.
        reason: String,
    },
}

#[derive(Debug, Clone)]
struct Cached {
    verdict: Verdict,
    expires: Instant,
}

/// The DNSBL checker: configuration, cache, in-flight bound and resolver.
pub struct Dnsbl {
    config: RwLock<DnsblConfig>,
    cache: DashMap<IpAddr, Cached>,
    inflight: Arc<Semaphore>,
    resolver: RwLock<Resolver>,
}

impl std::fmt::Debug for Dnsbl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dnsbl")
            .field("lists", &self.config.read().lists.len())
            .field("cached", &self.cache.len())
            .finish_non_exhaustive()
    }
}

impl Default for Dnsbl {
    fn default() -> Self {
        Self {
            config: RwLock::new(DnsblConfig::default()),
            cache: DashMap::new(),
            inflight: Arc::new(Semaphore::new(DnsblConfig::default().max_inflight)),
            resolver: RwLock::new(system_resolver()),
        }
    }
}

/// Upper bound on the concurrent-lookup cap a config may ask for.
const MAX_INFLIGHT: usize = 4096;

impl Dnsbl {
    /// Replace the configuration (config apply / REHASH). The cache is
    /// cleared: a changed list set invalidates every cached verdict.
    pub fn set_config(&self, config: DnsblConfig) {
        let wanted = config.max_inflight.clamp(1, MAX_INFLIGHT);
        let current = self.config.read().max_inflight.clamp(1, MAX_INFLIGHT);
        if wanted > current {
            self.inflight.add_permits(wanted - current);
        } else if wanted < current {
            // Permits held by lookups in flight cannot be forgotten now; take
            // the rest out of circulation as those lookups finish.
            let excess = current - wanted;
            let forgotten = self.inflight.forget_permits(excess);
            if forgotten < excess
                && let Ok(runtime) = tokio::runtime::Handle::try_current()
                && let Ok(missing) = u32::try_from(excess - forgotten)
            {
                let inflight = self.inflight.clone();
                runtime.spawn(async move {
                    if let Ok(permits) = inflight.acquire_many_owned(missing).await {
                        permits.forget();
                    }
                });
            }
        }
        *self.config.write() = config;
        self.cache.clear();
    }

    /// Replace the resolver (tests).
    pub fn set_resolver(&self, resolver: Resolver) {
        *self.resolver.write() = resolver;
    }

    /// Whether any list is configured.
    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.config.read().lists.is_empty()
    }

    /// Check `ip` against every configured list. `trusted` skips the check
    /// (a WEBIRC gateway's own address). Never errors: DNS trouble, a
    /// timeout or a saturated in-flight cap all yield [`Verdict::Clean`].
    pub async fn check(&self, ip: IpAddr, trusted: bool, metrics: &Metrics) -> Verdict {
        if trusted || !self.enabled() || !is_public(ip) {
            return Verdict::Clean;
        }
        if let Some(hit) = self.cache.get(&ip).map(|c| c.clone()) {
            if hit.expires > Instant::now() {
                return hit.verdict;
            }
            self.cache.remove(&ip);
        }
        // Fail open under load: never queue connections behind DNS.
        let Ok(_permit) = self.inflight.try_acquire() else {
            metrics.labelled.incr(
                "dnsbl_skipped_total",
                "DNSBL checks skipped because the in-flight cap was reached",
                "reason",
                "inflight",
            );
            return Verdict::Clean;
        };
        let config = self.config.read().clone();
        let resolver = self.resolver.read().clone();
        let lookups = config.lists.iter().map(|list| {
            let resolver = resolver.clone();
            let name = query_name(ip, &list.zone);
            async move {
                metrics.labelled.incr(
                    "dnsbl_lookups_total",
                    "DNSBL lookups, per zone",
                    "zone",
                    &list.zone,
                );
                let timeout = Duration::from_millis(list.timeout_ms);
                match tokio::time::timeout(timeout, resolver(name)).await {
                    Ok(Ok(answers)) => listed_code(&answers, list).then_some(list),
                    Ok(Err(_)) => None, // NXDOMAIN and friends: not listed
                    Err(_) => {
                        metrics.labelled.incr(
                            "dnsbl_timeouts_total",
                            "DNSBL lookups that timed out, per zone",
                            "zone",
                            &list.zone,
                        );
                        None
                    }
                }
            }
        });
        let hits: Vec<&DnsblList> = futures_util::future::join_all(lookups)
            .await
            .into_iter()
            .flatten()
            .collect();
        for hit in &hits {
            metrics.labelled.incr(
                "dnsbl_hits_total",
                "Addresses found listed, per zone",
                "zone",
                &hit.zone,
            );
        }
        // A refusing list outranks a marking one.
        let refusing = hits.iter().find(|l| l.action != DnsblAction::Mark);
        let (verdict, ttl) = match (refusing, hits.first()) {
            (Some(list), _) => {
                let ttl = if list.action == DnsblAction::Ban {
                    Duration::from_secs(list.ban_secs)
                } else {
                    Duration::from_secs(config.cache_ttl_secs)
                };
                (
                    Verdict::Reject {
                        zone: list.zone.clone(),
                        reason: list
                            .reason
                            .replace("{zone}", &list.zone)
                            .replace("{ip}", &ip.to_string()),
                    },
                    ttl,
                )
            }
            (None, Some(list)) => (
                Verdict::Mark {
                    zone: list.zone.clone(),
                },
                Duration::from_secs(config.cache_ttl_secs),
            ),
            (None, None) => (Verdict::Clean, Duration::from_secs(config.cache_ttl_secs)),
        };
        self.remember(ip, verdict.clone(), ttl, config.max_cache_entries);
        verdict
    }

    fn remember(&self, ip: IpAddr, verdict: Verdict, ttl: Duration, cap: usize) {
        if ttl.is_zero() {
            return;
        }
        if self.cache.len() >= cap {
            let now = Instant::now();
            self.cache.retain(|_, c| c.expires > now);
            if self.cache.len() >= cap {
                return;
            }
        }
        self.cache.insert(
            ip,
            Cached {
                verdict,
                // `ban_secs` comes from the config: an enormous value
                // must mean "very long", not an overflow panic (which
                // aborts the server on the first listed connection).
                expires: Instant::now()
                    .checked_add(ttl)
                    .or_else(|| Instant::now().checked_add(Duration::from_secs(100 * 365 * 86_400)))
                    .unwrap_or_else(Instant::now),
            },
        );
    }
}

/// Whether an answer set means "listed" for `list`: some `127.0.0.<code>`
/// answer with `code` in the list's `codes` (any code when empty).
fn listed_code(answers: &[IpAddr], list: &DnsblList) -> bool {
    answers.iter().any(|addr| match addr {
        IpAddr::V4(v4) => {
            let [a, b, c, code] = v4.octets();
            (a, b, c) == (127, 0, 0) && (list.codes.is_empty() || list.codes.contains(&code))
        }
        IpAddr::V6(_) => false,
    })
}

/// The DNSBL query name for `ip` in `zone`.
#[must_use]
pub fn query_name(ip: IpAddr, zone: &str) -> String {
    let zone = zone.trim_end_matches('.');
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.{zone}")
        }
        IpAddr::V6(v6) => {
            let mut out = String::with_capacity(64 + zone.len());
            for byte in v6.octets().iter().rev() {
                for nibble in [byte & 0x0f, byte >> 4] {
                    out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
                    out.push('.');
                }
            }
            out.push_str(zone);
            out
        }
    }
}

/// Whether `ip` is a public address worth checking (not loopback, private,
/// link-local, CGNAT, unspecified, …).
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0 // "this network" (0.0.0.0/8)
        || a >= 240 // reserved (240.0.0.0/4)
        || (a == 100 && (64..128).contains(&b)) // shared address space (CGNAT)
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 198 && (18..20).contains(&b))) // benchmarking (198.18.0.0/15)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let embedded =
        |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    // Translation prefixes carry an IPv4 address: judge that one.
    if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return is_public_v4(embedded(seg[6], seg[7])); // NAT64 (64:ff9b::/96)
    }
    if seg[0] == 0x2002 {
        return is_public_v4(embedded(seg[1], seg[2])); // 6to4 (2002::/16)
    }
    // Only global unicast (2000::/3) is public; everything else (loopback,
    // unspecified, IPv4-compatible, discard-only, unique and site local,
    // link local, multicast) lies outside it.
    (seg[0] & 0xe000) == 0x2000
        && !((seg[0] == 0x2001 && seg[1] < 0x0200) // IETF protocol assignments (2001::/23)
            || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation (2001:db8::/32)
            || (seg[0] == 0x3fff && seg[1] < 0x1000)) // documentation (3fff::/20)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn list(zone: &str, action: DnsblAction) -> DnsblList {
        DnsblList {
            zone: zone.to_owned(),
            codes: vec![],
            action,
            ban_secs: 3600,
            reason: "Listed in {zone}".to_owned(),
            timeout_ms: 200,
        }
    }

    fn fake(listed: &'static [&'static str]) -> Resolver {
        Arc::new(move |name: String| {
            Box::pin(async move {
                if listed.contains(&name.as_str()) {
                    Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))])
                } else {
                    Err(std::io::Error::other("NXDOMAIN"))
                }
            })
        })
    }

    #[test]
    fn query_names_reverse_v4_octets_and_v6_nibbles() {
        assert_eq!(
            query_name("203.0.113.7".parse().unwrap(), "dnsbl.example."),
            "7.113.0.203.dnsbl.example"
        );
        let v6 = query_name("2001:db8::1".parse().unwrap(), "z");
        assert!(v6.starts_with("1.0.0.0.0.0.0.0."), "{v6}");
        assert!(v6.ends_with("8.b.d.0.1.0.0.2.z"), "{v6}");
    }

    #[test]
    fn private_and_loopback_are_never_checked() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        assert!(is_public("8.8.8.8".parse().unwrap()));
        assert!(is_public("2a00::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn an_enormous_ban_time_does_not_panic() {
        let dnsbl = Dnsbl::default();
        let mut forever = list("ban.test", DnsblAction::Ban);
        forever.ban_secs = u64::MAX;
        dnsbl.set_config(DnsblConfig {
            lists: vec![forever],
            ..DnsblConfig::default()
        });
        dnsbl.set_resolver(fake(&["9.9.9.198.ban.test"]));
        let metrics = Metrics::default();
        let ip: IpAddr = "198.9.9.9".parse().unwrap();
        assert!(matches!(
            dnsbl.check(ip, false, &metrics).await,
            Verdict::Reject { .. }
        ));
        // Remembered: no second lookup.
        let before = metrics.labelled.get("dnsbl_lookups_total", "ban.test");
        let _ = dnsbl.check(ip, false, &metrics).await;
        assert_eq!(
            metrics.labelled.get("dnsbl_lookups_total", "ban.test"),
            before
        );
    }

    #[tokio::test]
    async fn reject_outranks_mark_and_results_are_cached() {
        let dnsbl = Dnsbl::default();
        dnsbl.set_config(DnsblConfig {
            lists: vec![
                list("mark.test", DnsblAction::Mark),
                list("block.test", DnsblAction::Reject),
            ],
            ..DnsblConfig::default()
        });
        dnsbl.set_resolver(fake(&[
            "9.9.9.198.mark.test",
            "9.9.9.198.block.test",
            "8.8.8.198.mark.test",
        ]));
        let metrics = Metrics::default();
        let ip: IpAddr = "198.9.9.9".parse().unwrap();
        assert_eq!(
            dnsbl.check(ip, false, &metrics).await,
            Verdict::Reject {
                zone: "block.test".to_owned(),
                reason: "Listed in block.test".to_owned()
            }
        );
        assert_eq!(
            dnsbl
                .check("198.8.8.8".parse().unwrap(), false, &metrics)
                .await,
            Verdict::Mark {
                zone: "mark.test".to_owned()
            }
        );
        assert_eq!(
            dnsbl
                .check("198.7.7.7".parse().unwrap(), false, &metrics)
                .await,
            Verdict::Clean
        );
        // Cached: the second check performs no lookups.
        let before = metrics.labelled.get("dnsbl_lookups_total", "block.test");
        let _ = dnsbl.check(ip, false, &metrics).await;
        assert_eq!(
            metrics.labelled.get("dnsbl_lookups_total", "block.test"),
            before
        );
        assert_eq!(metrics.labelled.get("dnsbl_hits_total", "block.test"), 1);
        // A trusted gateway is never checked.
        assert_eq!(
            dnsbl
                .check("198.5.5.5".parse().unwrap(), true, &metrics)
                .await,
            Verdict::Clean
        );
    }

    #[tokio::test]
    async fn codes_filter_and_timeouts_fail_open() {
        let dnsbl = Dnsbl::default();
        let mut only_2 = list("codes.test", DnsblAction::Reject);
        only_2.codes = vec![2];
        let mut slow = list("slow.test", DnsblAction::Reject);
        slow.timeout_ms = 10;
        dnsbl.set_config(DnsblConfig {
            lists: vec![only_2, slow],
            ..DnsblConfig::default()
        });
        dnsbl.set_resolver(Arc::new(|name: String| {
            Box::pin(async move {
                if name.ends_with("slow.test") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))])
            })
        }));
        let metrics = Metrics::default();
        assert_eq!(
            dnsbl
                .check("198.1.1.1".parse().unwrap(), false, &metrics)
                .await,
            Verdict::Clean
        );
        assert_eq!(metrics.labelled.get("dnsbl_timeouts_total", "slow.test"), 1);
    }

    #[test]
    fn reserved_ranges_are_not_public() {
        for ip in [
            "198.18.0.1",
            "198.19.255.1",
            "0.1.2.3",
            "240.0.0.1",
            "224.0.0.1",
            "192.0.0.8",
            "100.64.0.1",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "2001:0:1::1",
            "100::1",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
            "::ffff:127.0.0.1",
            "::7f00:1",
            "fec0::1",
            "2001:2::1",
            "2001:10::1",
            "3fff::1",
            "3fff:fff::1",
            "::",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "198.20.0.1",
            "2606:4700::1111",
            "64:ff9b::101:101",
            "2002:101:101::1",
            "2a00:1450::1",
            "2001:4860:4860::8888",
            "3fff:1000::1",
            "3ff0::1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
