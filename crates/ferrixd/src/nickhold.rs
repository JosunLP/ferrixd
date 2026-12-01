//! Nick protection: the RFC 2811 §3.2 *nick delay* and account nick
//! reservation (`[nicks]`).
//!
//! **Holds.** When a user disappears involuntarily — a netsplit or a ping
//! timeout — their nick is held for `delay_secs`: anyone else trying to take
//! it gets `437 ERR_UNAVAILRESOURCE`, so an impersonator cannot grab it while
//! the owner reconnects. The hold remembers the departed user's account; a
//! client logged into that account may reclaim the nick at once.
//!
//! **Reservation.** With `reserve_account_nicks`, a nick equal to a
//! registered account name belongs to that account: anyone else using it is
//! renamed to a guest nick after `reservation_grace_secs` unless they log in
//! to the account, and the authenticated owner can take it back immediately.

use std::time::Duration;

use dashmap::DashMap;
use parking_lot::RwLock;

use crate::config::NickConfig;
use crate::state::now_millis;

/// One held nick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    /// When the hold lapses (epoch milliseconds).
    pub until_ms: u64,
    /// Folded account of the user who left, if logged in — that account may
    /// reclaim the nick during the hold.
    pub account: Option<String>,
}

/// Nick holds plus the live `[nicks]` policy.
#[derive(Debug, Default)]
pub struct NickGuard {
    policy: RwLock<NickConfig>,
    /// Held nicks, keyed by folded nick.
    holds: DashMap<String, Hold>,
}

/// Upper bound on concurrently held nicks: a mass netsplit holds at most
/// this many, so a huge split cannot balloon memory.
const MAX_HOLDS: usize = 100_000;

impl NickGuard {
    /// Replace the policy (config apply / REHASH).
    pub fn set_policy(&self, policy: NickConfig) {
        *self.policy.write() = policy;
    }

    /// The current policy.
    #[must_use]
    pub fn policy(&self) -> NickConfig {
        self.policy.read().clone()
    }

    /// The hold duration, or `None` when the nick delay is disabled.
    #[must_use]
    pub fn delay(&self) -> Option<Duration> {
        let secs = self.policy.read().delay_secs;
        (secs > 0).then(|| Duration::from_secs(secs))
    }

    /// Hold `folded` for `duration` on behalf of `account` (folded). A
    /// longer existing hold is kept.
    pub fn hold(&self, folded: &str, account: Option<String>, duration: Duration) {
        if self.holds.len() >= MAX_HOLDS {
            self.purge_expired();
            if self.holds.len() >= MAX_HOLDS {
                return;
            }
        }
        let until_ms =
            now_millis().saturating_add(duration.as_millis().min(u128::from(u64::MAX)) as u64);
        let mut entry = self.holds.entry(folded.to_owned()).or_insert(Hold {
            until_ms,
            account: account.clone(),
        });
        if until_ms > entry.until_ms {
            entry.until_ms = until_ms;
            entry.account = account;
        }
    }

    /// Whether `folded` is held against a client logged into `account`
    /// (folded). The hold's own account passes; an expired hold is dropped.
    #[must_use]
    pub fn blocks(&self, folded: &str, account: Option<&str>) -> bool {
        let Some(hold) = self.holds.get(folded).map(|h| h.clone()) else {
            return false;
        };
        if hold.until_ms <= now_millis() {
            self.holds.remove(folded);
            return false;
        }
        !(hold.account.is_some() && hold.account.as_deref() == account)
    }

    /// Drop a hold (the owner took the nick back).
    pub fn release(&self, folded: &str) {
        self.holds.remove(folded);
    }

    /// Remaining hold in whole seconds (for the `SNICKHOLD` hint).
    #[must_use]
    pub fn remaining_secs(&self, folded: &str) -> Option<u64> {
        let hold = self.holds.get(folded)?;
        let left = hold.until_ms.saturating_sub(now_millis());
        (left > 0).then(|| left.div_ceil(1000))
    }

    /// Forget every lapsed hold.
    pub fn purge_expired(&self) {
        let now = now_millis();
        self.holds.retain(|_, hold| hold.until_ms > now);
    }

    /// Number of live holds (lapsed ones may still be counted until purged).
    #[must_use]
    pub fn len(&self) -> usize {
        self.holds.len()
    }

    /// Whether no hold is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.holds.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn holds_block_others_but_not_their_account() {
        let guard = NickGuard::default();
        guard.hold("alice", Some("alice".to_owned()), Duration::from_secs(60));
        guard.hold("bob", None, Duration::from_secs(60));
        assert!(guard.blocks("alice", None));
        assert!(guard.blocks("alice", Some("mallory")));
        assert!(!guard.blocks("alice", Some("alice")));
        // An anonymous hold has no owner: it simply runs out.
        assert!(guard.blocks("bob", Some("bob")));
        assert!(!guard.blocks("carol", None));
        guard.release("alice");
        assert!(!guard.blocks("alice", None));
        assert!(
            guard
                .remaining_secs("bob")
                .is_some_and(|s| s <= 60 && s > 0)
        );
    }

    #[test]
    fn lapsed_holds_disappear() {
        let guard = NickGuard::default();
        guard.hold("alice", None, Duration::ZERO);
        assert!(!guard.blocks("alice", None));
        assert!(guard.is_empty());
    }
}
