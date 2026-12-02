//! End-to-end encryption key directory (`ferrix.chat/e2ee`, `[e2ee]`).
//!
//! A *blind* prekey broker for Signal/OMEMO-style clients: each logged-in
//! account publishes, per device, its public identity key, a signed prekey
//! with its signature, and a batch of one-time prekeys. Anyone may list an
//! account's devices and fetch a device's bundle; each fetch hands out (and
//! removes) one one-time prekey, so it is used once.
//!
//! The server only ever stores **public** material, opaque to it (bounded
//! base64-ish strings); it cannot decrypt anything. Records are persisted and
//! synced over S2S (`SKEY`, last writer wins), so every server answers for
//! every account. Encrypted messages themselves are ordinary `PRIVMSG`s whose
//! text starts with [`CIPHERTEXT_PREFIX`]; history keeps them for offline
//! devices, the search index never sees them.
//!
//! This vendor extension is experimental: it will follow the IRCv3 E2EE work
//! once that stabilises.

use std::collections::VecDeque;

use dashmap::DashMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::config::E2eeConfig;

/// Text prefix marking an end-to-end encrypted message body.
pub const CIPHERTEXT_PREFIX: &str = "ferrix-e2ee:";

/// Longest single key string accepted (base64 of large post-quantum keys fits).
const MAX_KEY_LEN: usize = 2048;

/// One device's published public material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// Long-term public identity key.
    pub identity_key: String,
    /// Medium-term signed prekey.
    pub signed_prekey: String,
    /// Signature over `signed_prekey` by the identity key.
    pub signature: String,
    /// Remaining one-time prekeys.
    #[serde(default)]
    pub prekeys: Vec<String>,
    /// Last change (epoch ms) — the S2S sync clock.
    #[serde(default)]
    pub updated_ms: u64,
}

/// Why a publish was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishError {
    /// Malformed bundle or key.
    Invalid,
    /// The account already has `max_devices` other devices.
    TooManyDevices,
    /// More one-time prekeys than allowed.
    TooManyPrekeys,
}

/// Whether `key` is an acceptable opaque key string.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

/// Whether `id` is an acceptable device id.
#[must_use]
pub fn valid_device(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The key directory.
#[derive(Debug, Default)]
pub struct KeyDirectory {
    config: RwLock<E2eeConfig>,
    /// (folded account, device id) → record.
    devices: DashMap<(String, String), DeviceRecord>,
    /// Per-client bundle-fetch windows (epoch ms).
    fetches: DashMap<u64, VecDeque<u64>>,
    /// Removal clocks of withdrawn devices, so a stale copy from a peer
    /// (netsplit burst, forwarded sync) cannot bring one back.
    removed: DashMap<(String, String), u64>,
}

impl KeyDirectory {
    /// Replace the policy (config apply / REHASH).
    pub fn set_config(&self, config: E2eeConfig) {
        *self.config.write() = config;
    }

    /// The current policy.
    #[must_use]
    pub fn config(&self) -> E2eeConfig {
        self.config.read().clone()
    }

    /// Publish (replace) a device's bundle for `account` (folded).
    ///
    /// # Errors
    ///
    /// Returns why the bundle was refused.
    pub fn publish(
        &self,
        account: &str,
        device: &str,
        mut record: DeviceRecord,
    ) -> Result<DeviceRecord, PublishError> {
        let config = self.config.read().clone();
        if !valid_device(device)
            || ![
                &record.identity_key,
                &record.signed_prekey,
                &record.signature,
            ]
            .iter()
            .all(|k| valid_key(k))
            || !record.prekeys.iter().all(|k| valid_key(k))
        {
            return Err(PublishError::Invalid);
        }
        if record.prekeys.len() > config.max_prekeys {
            return Err(PublishError::TooManyPrekeys);
        }
        let key = (account.to_owned(), device.to_owned());
        let others = self
            .devices
            .iter()
            .filter(|r| r.key().0 == account && r.key().1 != device)
            .count();
        if !self.devices.contains_key(&key) && others >= config.max_devices {
            return Err(PublishError::TooManyDevices);
        }
        let previous = self
            .devices
            .get(&key)
            .map_or(0, |r| r.updated_ms)
            .max(self.removed.get(&key).map_or(0, |t| *t));
        record.updated_ms = crate::state::now_millis().max(previous + 1);
        self.removed.remove(&key);
        self.devices.insert(key, record.clone());
        Ok(record)
    }

    /// Append one-time prekeys to an existing device (bounded by
    /// `max_prekeys`). Returns the updated record to sync.
    ///
    /// # Errors
    ///
    /// Returns why the keys were refused (`Invalid` also for an unknown
    /// device).
    pub fn add_prekeys(
        &self,
        account: &str,
        device: &str,
        keys: &[&str],
    ) -> Result<DeviceRecord, PublishError> {
        if keys.is_empty() || !keys.iter().all(|k| valid_key(k)) {
            return Err(PublishError::Invalid);
        }
        let max = self.config.read().max_prekeys;
        let mut entry = self
            .devices
            .get_mut(&(account.to_owned(), device.to_owned()))
            .ok_or(PublishError::Invalid)?;
        if entry.prekeys.len() + keys.len() > max {
            return Err(PublishError::TooManyPrekeys);
        }
        entry.prekeys.extend(keys.iter().map(|k| (*k).to_owned()));
        entry.updated_ms = crate::state::now_millis().max(entry.updated_ms + 1);
        Ok(entry.clone())
    }

    /// Count a bundle fetch by client `id`; `false` past `fetches_per_minute`.
    pub fn allow_fetch(&self, id: u64) -> bool {
        let limit = self.config.read().fetches_per_minute as usize;
        let now = crate::state::now_millis();
        let mut window = self.fetches.entry(id).or_default();
        while window
            .front()
            .is_some_and(|&t| now.saturating_sub(t) >= 60_000)
        {
            window.pop_front();
        }
        if window.len() >= limit {
            return false;
        }
        window.push_back(now);
        true
    }

    /// Drop a disconnected client's rate window.
    pub fn forget_client(&self, id: u64) {
        self.fetches.remove(&id);
    }

    /// Remove a device. Returns its tombstone clock when it existed.
    pub fn remove(&self, account: &str, device: &str) -> Option<u64> {
        let key = (account.to_owned(), device.to_owned());
        let (_, record) = self.devices.remove(&key)?;
        let clock = crate::state::now_millis().max(record.updated_ms + 1);
        self.removed.insert(key, clock);
        Some(clock)
    }

    /// An account's devices: (device id, identity key, one-time prekeys left).
    #[must_use]
    pub fn devices(&self, account: &str) -> Vec<(String, String, usize)> {
        let mut out: Vec<(String, String, usize)> = self
            .devices
            .iter()
            .filter(|r| r.key().0 == account)
            .map(|r| (r.key().1.clone(), r.identity_key.clone(), r.prekeys.len()))
            .collect();
        out.sort();
        out
    }

    /// Fetch a device's bundle, consuming one one-time prekey (if any is
    /// left). Returns the bundle to hand out and the updated record to sync.
    pub fn fetch(&self, account: &str, device: &str) -> Option<(DeviceRecord, DeviceRecord)> {
        let mut entry = self
            .devices
            .get_mut(&(account.to_owned(), device.to_owned()))?;
        let one_time = if entry.prekeys.is_empty() {
            None
        } else {
            Some(entry.prekeys.remove(0))
        };
        entry.updated_ms = crate::state::now_millis().max(entry.updated_ms + 1);
        let updated = entry.clone();
        let handed = DeviceRecord {
            prekeys: one_time.into_iter().collect(),
            ..updated.clone()
        };
        Some((handed, updated))
    }

    /// Apply a record (or a removal, `None`) from a peer or persistence;
    /// last writer wins. Returns whether it changed anything.
    pub fn apply(
        &self,
        account: &str,
        device: &str,
        record: Option<DeviceRecord>,
        updated_ms: u64,
    ) -> bool {
        let key = (account.to_owned(), device.to_owned());
        let newest = self
            .devices
            .get(&key)
            .map(|r| r.updated_ms)
            .into_iter()
            .chain(self.removed.get(&key).map(|t| *t))
            .max();
        if newest.is_some_and(|t| t >= updated_ms) {
            return false;
        }
        match record {
            Some(mut record) => {
                record.updated_ms = updated_ms;
                self.removed.remove(&key);
                self.devices.insert(key, record);
            }
            None => {
                self.devices.remove(&key);
                self.removed.insert(key, updated_ms);
            }
        }
        true
    }

    /// Every removal tombstone: (account, device, clock) — S2S burst.
    #[must_use]
    pub fn tombstones(&self) -> Vec<(String, String, u64)> {
        self.removed
            .iter()
            .map(|r| (r.key().0.clone(), r.key().1.clone(), *r.value()))
            .collect()
    }

    /// Every record (S2S burst, persistence).
    #[must_use]
    pub fn snapshot(&self) -> Vec<(String, String, DeviceRecord)> {
        self.devices
            .iter()
            .map(|r| (r.key().0.clone(), r.key().1.clone(), r.value().clone()))
            .collect()
    }

    /// Forget every device of an account (account deletion), leaving
    /// tombstones. Returns the devices with their removal clocks.
    pub fn forget_account(&self, account: &str) -> Vec<(String, u64)> {
        let gone: Vec<String> = self
            .devices
            .iter()
            .filter(|r| r.key().0 == account)
            .map(|r| r.key().1.clone())
            .collect();
        gone.into_iter()
            .filter_map(|device| {
                let clock = self.remove(account, &device)?;
                Some((device, clock))
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn bundle(prekeys: &[&str]) -> DeviceRecord {
        DeviceRecord {
            identity_key: "SWRlbnRpdHk=".into(),
            signed_prekey: "c3Br".into(),
            signature: "c2ln".into(),
            prekeys: prekeys.iter().map(|s| (*s).to_owned()).collect(),
            updated_ms: 0,
        }
    }

    #[test]
    fn one_time_prekeys_are_handed_out_once() {
        let dir = KeyDirectory::default();
        dir.set_config(E2eeConfig {
            enabled: true,
            max_devices: 2,
            max_prekeys: 3,
            fetches_per_minute: 30,
        });
        dir.publish("alice", "phone", bundle(&["pk1", "pk2"]))
            .unwrap();
        let (first, _) = dir.fetch("alice", "phone").unwrap();
        assert_eq!(first.prekeys, ["pk1"]);
        let (second, _) = dir.fetch("alice", "phone").unwrap();
        assert_eq!(second.prekeys, ["pk2"]);
        let (third, _) = dir.fetch("alice", "phone").unwrap();
        assert!(third.prekeys.is_empty(), "fallback: signed prekey only");
        dir.add_prekeys("alice", "phone", &["pk3"]).unwrap();
        assert_eq!(
            dir.add_prekeys("alice", "phone", &["a", "b", "c"]),
            Err(PublishError::TooManyPrekeys)
        );
        assert_eq!(
            dir.add_prekeys("alice", "laptop", &["a"]),
            Err(PublishError::Invalid)
        );
        assert_eq!(dir.fetch("alice", "phone").unwrap().0.prekeys, ["pk3"]);
        assert_eq!(
            dir.devices("alice"),
            [("phone".into(), "SWRlbnRpdHk=".into(), 0)]
        );
    }

    #[test]
    fn bounds_and_validation() {
        let dir = KeyDirectory::default();
        dir.set_config(E2eeConfig {
            enabled: true,
            max_devices: 1,
            max_prekeys: 1,
            fetches_per_minute: 30,
        });
        assert_eq!(
            dir.publish("a", "d1", bundle(&["x", "y"])),
            Err(PublishError::TooManyPrekeys)
        );
        dir.publish("a", "d1", bundle(&[])).unwrap();
        assert_eq!(
            dir.publish("a", "d2", bundle(&[])),
            Err(PublishError::TooManyDevices)
        );
        assert_eq!(
            dir.publish("a", "bad id", bundle(&[])),
            Err(PublishError::Invalid)
        );
        let mut evil = bundle(&[]);
        evil.identity_key = "has space".into();
        assert_eq!(dir.publish("a", "d1", evil), Err(PublishError::Invalid));
    }

    #[test]
    fn sync_is_last_writer_wins() {
        let dir = KeyDirectory::default();
        assert!(dir.apply("a", "d", Some(bundle(&[])), 10));
        assert!(!dir.apply("a", "d", Some(bundle(&["old"])), 5));
        assert!(dir.apply("a", "d", None, 11));
        assert!(dir.devices("a").is_empty());
        // A stale copy (e.g. a peer's burst after a netsplit) cannot bring a
        // removed device back; a newer publish can.
        assert!(!dir.apply("a", "d", Some(bundle(&[])), 10));
        assert!(dir.devices("a").is_empty());
        assert_eq!(dir.tombstones(), [("a".to_owned(), "d".to_owned(), 11)]);
        assert!(!dir.apply("a", "d", None, 11), "a repeated removal stops");
        assert!(dir.apply("a", "d", Some(bundle(&[])), 12));
        assert!(dir.tombstones().is_empty());
        // A local removal leaves a tombstone too.
        let clock = dir.remove("a", "d").unwrap();
        assert!(!dir.apply("a", "d", Some(bundle(&[])), clock - 1));
    }
}
