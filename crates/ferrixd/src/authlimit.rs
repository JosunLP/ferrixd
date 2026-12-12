//! Throttling of failed authentication attempts, shared by every surface that
//! checks a secret: SASL, `OPER`, `VERIFY` and the admin dashboard. (The web
//! upload API uses a throttle of its own, since behind a reverse proxy all
//! its requests share the proxy's address.)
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
//! input. While it is full of live windows, new sources share one window
//! with a larger limit instead of being refused. Windows are measured on a monotonic clock, so a wall-clock step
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
/// Failed attempts per window shared by every source that arrives while the
/// table is full of live windows (see [`OVERFLOW_KEY`]).
const MAX_OVERFLOW_FAILURES: usize = 1_000;
/// The window that sources share while the table is full: a full table
/// does not refuse a source that never failed, and the shared window keeps
/// those sources from checking secrets without bound. It is a key of its
/// own, so no source network (not even `::/64`, where IPv6 loopback lands)
/// shares its larger limit.
const OVERFLOW_KEY: Key = Key::Overflow;

/// What a failure window is kept under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    /// A source network ([`source_key`]).
    Source(IpAddr),
    /// The shared window of a full table.
    Overflow,
}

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
    failures: DashMap<Key, VecDeque<u64>>,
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
        let key = Key::Source(source_key(ip));
        if let Some(mut window) = self.failures.get_mut(&key) {
            prune(&mut window, now);
            return window.len() < limit(key);
        }
        // A source without its own window shares the overflow one while the
        // table is full, as `reserve_at` would place it.
        if self.dedicated() >= MAX_SOURCES
            && let Some(mut window) = self.failures.get_mut(&OVERFLOW_KEY)
        {
            prune(&mut window, now);
            return window.len() < limit(OVERFLOW_KEY);
        }
        true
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
        let (key, mut window) = self.window(Key::Source(source_key(ip)), now);
        prune(&mut window, now);
        if window.len() >= limit(key) {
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
        let (key, mut window) = self.window(Key::Source(source_key(ip)), now);
        prune(&mut window, now);
        if window.len() < limit(key) {
            window.push_back(now);
        }
    }

    /// The window of `key` (with the key it is kept under), admitting it as
    /// a new source if the table has room. While the table is full of live
    /// windows, a new source shares the [`OVERFLOW_KEY`] window.
    fn window(
        &self,
        key: Key,
        now: u64,
    ) -> (Key, dashmap::mapref::one::RefMut<'_, Key, VecDeque<u64>>) {
        if let Some(window) = self.failures.get_mut(&key) {
            return (key, window);
        }
        let _admit = self.admit.lock();
        if self.dedicated() >= MAX_SOURCES && !self.failures.contains_key(&key) {
            self.purge_full_at(now);
            if self.dedicated() >= MAX_SOURCES {
                // (The one entry past the cap the overflow window may add.)
                return (OVERFLOW_KEY, self.failures.entry(OVERFLOW_KEY).or_default());
            }
        }
        (key, self.failures.entry(key).or_default())
    }

    /// Windows of single sources (the shared overflow window takes no
    /// source's place).
    fn dedicated(&self) -> usize {
        self.failures
            .len()
            .saturating_sub(usize::from(self.failures.contains_key(&OVERFLOW_KEY)))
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
    key: Key,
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

/// The failures a window of `key` may hold.
fn limit(key: Key) -> usize {
    if key == OVERFLOW_KEY {
        MAX_OVERFLOW_FAILURES
    } else {
        MAX_FAILURES
    }
}

/// Drop the entries of `window` that have elapsed. Callers take their
/// timestamp before the window's lock, so entries are not strictly in order:
/// filter by age instead of popping from the front.
fn prune(window: &mut VecDeque<u64>, now: u64) {
    window.retain(|&t| now.saturating_sub(t) < WINDOW_MS);
}

/// The password-check gate is full: the caller answers "try again later"
/// (a temporary refusal, not a failed login).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy;

/// How long an admitted check waits for a free slot before giving up.
const SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Run a CPU-heavy, blocking computation (password hashing) from async
/// context without stalling the other tasks on this worker: on a
/// multi-threaded runtime the worker hands its queue to another thread first.
///
/// At most [`hash_slots`] such computations run at once, and at most as many
/// more wait (each for [`SLOT_WAIT`] at the longest); anything beyond that is
/// refused with [`Busy`] before it takes a thread. Each Argon2 check holds
/// ~19 MiB and a whole thread, so without the gate every connection that
/// sends a password at the same moment would cost that much at once — and
/// waiters without a bound could use up the runtime's blocking threads.
///
/// # Errors
///
/// [`Busy`] when the gate's queue is full or no slot came free in time.
pub fn blocking<T>(f: impl FnOnce() -> T) -> Result<T, Busy> {
    HASH_GATE.run(hash_slots(), SLOT_WAIT, f)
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

/// A counting semaphore for blocking threads, with a bounded queue.
struct Gate {
    /// (admitted: running or waiting, running)
    state: std::sync::Mutex<(usize, usize)>,
    freed: std::sync::Condvar,
}

impl Gate {
    const fn new() -> Self {
        Self {
            state: std::sync::Mutex::new((0, 0)),
            freed: std::sync::Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (usize, usize)> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn run<T>(
        &self,
        limit: usize,
        wait: std::time::Duration,
        f: impl FnOnce() -> T,
    ) -> Result<T, Busy> {
        // Admission happens before any thread is blocked: a full queue is
        // refused right away.
        {
            let mut state = self.lock();
            if state.0 >= limit.saturating_mul(2) {
                return Err(Busy);
            }
            state.0 += 1;
        }
        let ticket = Ticket(self);
        let work = || -> Result<T, Busy> {
            let deadline = std::time::Instant::now() + wait;
            let mut state = self.lock();
            let mut waited = false;
            while state.1 >= limit {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return Err(Busy);
                }
                waited = true;
                state = self
                    .freed
                    .wait_timeout(state, left)
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0;
            }
            // A waiter woken after its deadline gives up even if a slot just
            // came free: its caller was promised an answer by then.
            if waited && std::time::Instant::now() >= deadline {
                // The wake-up it took may have been for a slot another
                // waiter, still in time, can use: pass it on.
                if state.1 < limit {
                    self.freed.notify_one();
                }
                return Err(Busy);
            }
            state.1 += 1;
            drop(state);
            let _slot = Slot(self);
            Ok(f())
        };
        let result = match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(work)
            }
            _ => work(),
        };
        drop(ticket);
        result
    }
}

/// An admitted check (running or waiting); leaves the queue when dropped.
struct Ticket<'a>(&'a Gate);

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.0 = state.0.saturating_sub(1);
    }
}

/// A running check; frees its slot when dropped.
struct Slot<'a>(&'a Gate);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.1 = state.1.saturating_sub(1);
        drop(state);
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
    fn a_full_table_shares_one_window_instead_of_refusing_new_sources() {
        let t = AuthThrottle::default();
        for i in 0..MAX_SOURCES as u32 {
            t.failures.insert(
                Key::Source(IpAddr::V4(std::net::Ipv4Addr::from(i))),
                VecDeque::from([1000]),
            );
        }
        let fresh: IpAddr = "2001:db8::1".parse().unwrap();
        let reservation = t.reserve_at(fresh, 1000).unwrap();
        assert_eq!(reservation.key, OVERFLOW_KEY);
        t.release(reservation);
        for _ in 0..MAX_OVERFLOW_FAILURES {
            t.record_failure_at(fresh, 1000);
        }
        assert!(
            t.reserve_at(fresh, 1000).is_none(),
            "the shared window has a limit"
        );
        assert!(
            !t.allowed_at(fresh, 1000),
            "the check sees the shared window too"
        );
    }

    #[test]
    fn ipv6_loopback_gets_the_ordinary_limit() {
        let t = AuthThrottle::default();
        let loopback: IpAddr = "::1".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            t.record_failure_at(loopback, 1000);
        }
        assert!(!t.allowed_at(loopback, 1000));
        assert!(t.reserve_at(loopback, 1000).is_none());
    }

    #[test]
    fn password_checks_run_a_bounded_number_at_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Condvar, Mutex};
        static GATE: Gate = Gate::new();
        let limit = 3;
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let refused = Arc::new(AtomicUsize::new(0));
        // Running checks hold their slot until released, so the refusals are
        // seen while the gate is full, however the threads are scheduled.
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let threads: Vec<_> = (0..limit * 4)
            .map(|_| {
                let (running, peak, refused, release) = (
                    running.clone(),
                    peak.clone(),
                    refused.clone(),
                    release.clone(),
                );
                std::thread::spawn(move || {
                    let result = GATE.run(limit, std::time::Duration::from_secs(30), || {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        let (lock, cvar) = &*release;
                        let mut go = lock.lock().unwrap();
                        while !*go {
                            go = cvar.wait(go).unwrap();
                        }
                        drop(go);
                        running.fetch_sub(1, Ordering::SeqCst);
                    });
                    if result.is_err() {
                        refused.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        // At most `limit` run and `limit` wait: the rest are refused at
        // once instead of holding a thread.
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while refused.load(Ordering::SeqCst) < limit * 2 || running.load(Ordering::SeqCst) < limit {
            assert!(
                std::time::Instant::now() < until,
                "queue unbounded or stalled"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(refused.load(Ordering::SeqCst), limit * 2, "queue unbounded");
        assert_eq!(*GATE.lock(), (limit * 2, limit));
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), limit, "gate exceeded");
        assert_eq!(refused.load(Ordering::SeqCst), limit * 2);
        assert_eq!(*GATE.lock(), (0, 0), "every place given back");
    }

    #[test]
    fn a_waiting_check_gives_up_after_its_wait() {
        static GATE: Gate = Gate::new();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            GATE.run(1, std::time::Duration::from_secs(5), || {
                started_tx.send(()).unwrap();
                // Holds the place until the waiting check has returned.
                let _ = release_rx.recv();
            })
        });
        started_rx.recv().unwrap();
        let waited = GATE.run(1, std::time::Duration::from_millis(20), || ());
        // Released before asserting, so a failure cannot leave it hanging.
        release_tx.send(()).unwrap();
        assert_eq!(waited, Err(Busy));
        assert!(holder.join().unwrap().is_ok());
        assert_eq!(*GATE.lock(), (0, 0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn other_tasks_keep_running_while_the_gate_is_full() {
        static GATE: Gate = Gate::new();
        let checks: Vec<_> = (0..8)
            .map(|_| {
                tokio::spawn(async {
                    let _ = GATE.run(1, std::time::Duration::from_millis(200), || {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    });
                })
            })
            .collect();
        // An unrelated task still gets polled meanwhile.
        let ticked = tokio::time::timeout(
            std::time::Duration::from_millis(150),
            tokio::spawn(async { tokio::time::sleep(std::time::Duration::from_millis(10)).await }),
        )
        .await;
        assert!(ticked.is_ok(), "the runtime stalled");
        for c in checks {
            c.await.unwrap();
        }
        assert_eq!(*GATE.lock(), (0, 0));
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
        assert!(t.failures.get(&Key::Source(source_key(other))).is_none());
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
