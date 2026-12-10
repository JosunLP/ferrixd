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
//! (housekeeping, every minute), so it cannot grow from unauthenticated
//! input. Windows are measured on a monotonic clock, so a wall-clock step
//! neither extends nor shortens a lockout.

use std::collections::VecDeque;
use std::net::IpAddr;

use dashmap::DashMap;

/// Failed attempts one source may make per window.
pub const MAX_FAILURES: usize = 10;
/// The window, in milliseconds.
pub const WINDOW_MS: u64 = 10 * 60 * 1000;
/// Most sources tracked at once.
const MAX_SOURCES: usize = 100_000;

/// Milliseconds on a monotonic clock (since the first call), for window
/// expiry. Starts at one window, so "elapsed" arithmetic never underflows.
fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let elapsed = START.get_or_init(std::time::Instant::now).elapsed();
    u64::try_from(elapsed.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_add(WINDOW_MS)
}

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
    /// When a full table was last swept on demand (epoch ms): a refused
    /// source must not make every request scan the whole table.
    last_full_purge: std::sync::atomic::AtomicU64,
    /// Serialises the admission of new sources, so two of them cannot both
    /// take the table's last free place.
    admit: parking_lot::Mutex<()>,
}

impl AuthThrottle {
    /// Whether `ip` may try a secret now (it has not used up its failures).
    #[must_use]
    pub fn allowed(&self, ip: IpAddr) -> bool {
        self.allowed_at(ip, monotonic_ms())
    }

    fn allowed_at(&self, ip: IpAddr, now: u64) -> bool {
        let key = source_key(ip);
        let Some(mut window) = self.failures.get_mut(&key) else {
            return true;
        };
        prune(&mut window, now);
        window.len() < MAX_FAILURES
    }

    /// Start checking a secret from `ip`: `None` if the source is locked out,
    /// else an [`Attempt`] that already counts as a failure until it is
    /// [`Attempt::passed`]. Unlike [`AuthThrottle::allowed`] followed by
    /// [`AuthThrottle::record_failure`], parallel requests (an HTTP client may
    /// hold dozens of connections) cannot all pass the check before the first
    /// failure is recorded: each one takes its place in the window up front.
    #[must_use]
    pub fn begin(&self, ip: IpAddr) -> Option<Attempt<'_>> {
        self.begin_at(ip, monotonic_ms())
    }

    fn begin_at(&self, ip: IpAddr, now: u64) -> Option<Attempt<'_>> {
        self.reserve_at(ip, now).map(|reservation| Attempt {
            throttle: self,
            reservation,
        })
    }

    /// Like [`AuthThrottle::begin`], but the place is a plain value that does
    /// not borrow the throttle: hand it back with [`AuthThrottle::release`]
    /// when the secret was right. A reservation that is never released counts
    /// as a failure.
    #[must_use]
    pub fn reserve(&self, ip: IpAddr) -> Option<Reservation> {
        self.reserve_at(ip, monotonic_ms())
    }

    fn reserve_at(&self, ip: IpAddr, now: u64) -> Option<Reservation> {
        let key = source_key(ip);
        // The table is full: refuse rather than check untracked.
        let mut window = self.window(key, now)?;
        prune(&mut window, now);
        if window.len() >= MAX_FAILURES {
            return None;
        }
        window.push_back(now);
        Some(Reservation { key, at: now })
    }

    /// Take a [`Reservation`] back out of the failure window: the secret was
    /// right, or no secret was checked after all.
    pub fn release(&self, reservation: Reservation) {
        if let Some(mut window) = self.failures.get_mut(&reservation.key)
            && let Some(pos) = window.iter().rposition(|&t| t == reservation.at)
        {
            window.remove(pos);
        }
        self.failures
            .remove_if(&reservation.key, |_, window| window.is_empty());
    }

    /// Record a failed attempt from `ip`.
    pub fn record_failure(&self, ip: IpAddr) {
        self.record_failure_at(ip, monotonic_ms());
    }

    fn record_failure_at(&self, ip: IpAddr, now: u64) {
        let Some(mut window) = self.window(source_key(ip), now) else {
            return;
        };
        prune(&mut window, now);
        if window.len() < MAX_FAILURES {
            window.push_back(now);
        }
    }

    /// The window of `key`, admitting it as a new source if the table has
    /// room. `None` when the table is full of live windows.
    fn window(
        &self,
        key: IpAddr,
        now: u64,
    ) -> Option<dashmap::mapref::one::RefMut<'_, IpAddr, VecDeque<u64>>> {
        if let Some(window) = self.failures.get_mut(&key) {
            return Some(window);
        }
        let _admit = self.admit.lock();
        if self.failures.len() >= MAX_SOURCES && !self.failures.contains_key(&key) {
            self.purge_full_at(now);
            if self.failures.len() >= MAX_SOURCES {
                return None;
            }
        }
        Some(self.failures.entry(key).or_default())
    }

    /// [`AuthThrottle::purge_at`] for a full table, at most once a minute.
    fn purge_full_at(&self, now: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        let last = self.last_full_purge.load(Relaxed);
        if now.saturating_sub(last) >= 60_000
            && self
                .last_full_purge
                .compare_exchange(last, now, Relaxed, Relaxed)
                .is_ok()
        {
            self.purge_at(now);
        }
    }

    /// Drop windows that have fully elapsed (housekeeping).
    pub fn purge(&self) {
        self.purge_at(monotonic_ms());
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

/// A place in a source's failure window, taken by [`AuthThrottle::reserve`].
#[derive(Debug)]
#[must_use = "a reservation that is not released counts as a failure"]
pub struct Reservation {
    key: IpAddr,
    at: u64,
}

/// A secret check in progress (see [`AuthThrottle::begin`]): it counts as a
/// failure unless [`Attempt::passed`] is called.
#[derive(Debug)]
#[must_use = "an attempt that is dropped counts as a failure"]
pub struct Attempt<'a> {
    throttle: &'a AuthThrottle,
    reservation: Reservation,
}

impl Attempt<'_> {
    /// The secret was right (or no secret was checked after all): take the
    /// attempt back out of the failure window.
    pub fn passed(self) {
        self.throttle.release(self.reservation);
    }
}

/// Drop the entries of `window` that have elapsed. Callers take their
/// timestamp before the window's lock, so entries are not strictly in order:
/// filter by age instead of popping from the front.
fn prune(window: &mut VecDeque<u64>, now: u64) {
    window.retain(|&t| now.saturating_sub(t) < WINDOW_MS);
}

/// Run a CPU-heavy, blocking computation (password hashing) from async
/// context without stalling the other tasks on this worker: on a
/// multi-threaded runtime the worker hands its queue to another thread first.
///
/// At most [`hash_slots`] such computations run at once; the rest wait their
/// turn. Each Argon2 check holds ~19 MiB and a whole thread, so without the
/// gate every connection that sends a password at the same moment (thousands,
/// from many source networks) would cost that much at once.
pub fn blocking<T>(f: impl FnOnce() -> T) -> T {
    let run = || {
        let _slot = HASH_GATE.enter();
        f()
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(run)
        }
        _ => run(),
    }
}

/// How many password checks may run at once: twice the CPUs, at least 4.
#[must_use]
pub fn hash_slots() -> usize {
    std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .saturating_mul(2)
        .max(4)
}

static HASH_GATE: Gate = Gate::new();

/// A counting semaphore for blocking threads.
struct Gate {
    busy: std::sync::Mutex<usize>,
    freed: std::sync::Condvar,
}

impl Gate {
    const fn new() -> Self {
        Self {
            busy: std::sync::Mutex::new(0),
            freed: std::sync::Condvar::new(),
        }
    }

    fn enter(&self) -> GateSlot<'_> {
        let limit = hash_slots();
        let mut busy = self
            .busy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *busy >= limit {
            busy = self
                .freed
                .wait(busy)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *busy += 1;
        GateSlot(self)
    }
}

struct GateSlot<'a>(&'a Gate);

impl Drop for GateSlot<'_> {
    fn drop(&mut self) {
        let mut busy = self
            .0
            .busy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *busy = busy.saturating_sub(1);
        drop(busy);
        self.0.freed.notify_one();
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

    #[test]
    fn password_checks_run_a_bounded_number_at_once() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let limit = hash_slots();
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..limit * 3)
            .map(|_| {
                let (running, peak) = (running.clone(), peak.clone());
                std::thread::spawn(move || {
                    blocking(|| {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        running.fetch_sub(1, Ordering::SeqCst);
                    });
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(peak.load(Ordering::SeqCst) <= limit, "gate exceeded");
        assert!(
            peak.load(Ordering::SeqCst) >= 2,
            "checks still run in parallel"
        );
    }

    #[test]
    fn parallel_attempts_cannot_overrun_the_window() {
        // Checks that are still running hold their place: the eleventh
        // parallel request is refused before its secret is checked.
        let t = AuthThrottle::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let running: Vec<_> = (0..MAX_FAILURES)
            .map(|_| t.begin_at(ip, 1000).unwrap())
            .collect();
        assert!(
            t.begin_at(ip, 1000).is_none(),
            "budget used by checks in flight"
        );
        // Successful checks give their place back; failed ones keep it.
        let mut running = running.into_iter();
        running.next().unwrap().passed();
        drop(running);
        assert!(t.begin_at(ip, 1000).is_some());
        assert!(t.begin_at(ip, 1000).is_none());
        // A source whose only attempt passed leaves no trace.
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        t.begin_at(other, 1000).unwrap().passed();
        assert!(t.failures.get(&source_key(other)).is_none());
    }

    #[test]
    fn out_of_order_entries_still_expire() {
        // A timestamp taken before the lock can land behind a newer one.
        let t = AuthThrottle::default();
        let ip: IpAddr = "192.0.2.3".parse().unwrap();
        t.record_failure_at(ip, 5000);
        t.record_failure_at(ip, 1000);
        for _ in 2..MAX_FAILURES {
            t.record_failure_at(ip, 5000);
        }
        assert!(!t.allowed_at(ip, 5000));
        assert!(
            t.allowed_at(ip, 1000 + WINDOW_MS),
            "the older entry expired"
        );
    }
}
