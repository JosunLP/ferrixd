//! Throttling of failed authentication attempts, shared by every surface that
//! checks a secret: SASL, `OPER`, `VERIFY`, the web upload API and the admin
//! dashboard.
//!
//! Failures are counted per source network ([`source_key`]: the IPv4 address,
//! or the IPv6 /64), so an attacker cannot reset the count by reconnecting or
//! by walking through the addresses of one IPv6 prefix. Once a source reaches
//! [`MAX_FAILURES`] within [`WINDOW_MS`] it is refused without the secret
//! being checked at all, which also bounds how much password-hashing work an
//! unauthenticated peer can make the server do.
//!
//! The table is bounded ([`MAX_SOURCES`]) and pruned by [`AuthThrottle::purge`]
//! (hourly housekeeping), so it cannot grow from unauthenticated input.

use std::collections::VecDeque;
use std::net::IpAddr;

use dashmap::DashMap;

/// Failed attempts one source may make per window.
pub const MAX_FAILURES: usize = 10;
/// The window, in milliseconds.
pub const WINDOW_MS: u64 = 10 * 60 * 1000;
/// Most sources tracked at once.
const MAX_SOURCES: usize = 100_000;

/// The network an address is counted under: an IPv4 address (or an
/// IPv4-mapped IPv6 address) as itself, any other IPv6 address as its /64.
#[must_use]
pub fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// Failed-attempt windows per source network.
#[derive(Debug, Default)]
pub struct AuthThrottle {
    failures: DashMap<IpAddr, VecDeque<u64>>,
}

impl AuthThrottle {
    /// Whether `ip` may try a secret now (it has not used up its failures).
    #[must_use]
    pub fn allowed(&self, ip: IpAddr) -> bool {
        self.allowed_at(ip, crate::state::now_millis())
    }

    fn allowed_at(&self, ip: IpAddr, now: u64) -> bool {
        let key = source_key(ip);
        let Some(mut window) = self.failures.get_mut(&key) else {
            return true;
        };
        prune(&mut window, now);
        window.len() < MAX_FAILURES
    }

    /// Record a failed attempt from `ip`.
    pub fn record_failure(&self, ip: IpAddr) {
        self.record_failure_at(ip, crate::state::now_millis());
    }

    fn record_failure_at(&self, ip: IpAddr, now: u64) {
        let key = source_key(ip);
        if self.failures.len() >= MAX_SOURCES && !self.failures.contains_key(&key) {
            self.purge_at(now);
            if self.failures.len() >= MAX_SOURCES {
                return;
            }
        }
        let mut window = self.failures.entry(key).or_default();
        prune(&mut window, now);
        if window.len() < MAX_FAILURES {
            window.push_back(now);
        }
    }

    /// Drop windows that have fully elapsed (housekeeping).
    pub fn purge(&self) {
        self.purge_at(crate::state::now_millis());
    }

    fn purge_at(&self, now: u64) {
        self.failures.retain(|_, window| {
            prune(window, now);
            !window.is_empty()
        });
    }

    /// Sources currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.failures.len()
    }

    /// Whether no source is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.failures.is_empty()
    }
}

fn prune(window: &mut VecDeque<u64>, now: u64) {
    while window
        .front()
        .is_some_and(|&t| now.saturating_sub(t) >= WINDOW_MS)
    {
        window.pop_front();
    }
}

/// Run a CPU-heavy, blocking computation (password hashing) from async
/// context without stalling the other tasks on this worker: on a
/// multi-threaded runtime the worker hands its queue to another thread first.
pub fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_counts_per_prefix() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(source_key(a), source_key(b));
        assert_ne!(source_key(a), source_key(c));
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(source_key(mapped), "192.0.2.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn failures_lock_a_source_out_for_the_window() {
        let t = AuthThrottle::default();
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        let sibling: IpAddr = "2001:db8::2".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(t.allowed_at(ip, 1000));
            t.record_failure_at(ip, 1000);
        }
        assert!(!t.allowed_at(ip, 1000));
        assert!(!t.allowed_at(sibling, 1000), "same /64");
        assert!(t.allowed_at(ip, 1000 + WINDOW_MS));
        t.purge_at(1000 + WINDOW_MS);
        assert!(t.is_empty());
    }
}
