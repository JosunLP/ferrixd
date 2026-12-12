//! RFC 2812 services (`SERVICE`, `SERVLIST`, `SQUERY`).
//!
//! A service is a connection that registers with `SERVICE` instead of
//! `NICK`/`USER`: it claims a name in the nick namespace, joins no channels,
//! is invisible to `WHO`/`NAMES`, and is addressed with `SQUERY`. It is the
//! clean way to attach an external bot (a NickServ-compatible helper, a stats
//! responder, …) without giving it a user identity.
//!
//! Services must be authorised in `[[services]]`: the name, a password
//! presented with `PASS` before `SERVICE` (compared in constant time), and an
//! optional source-host allowlist. A service whose distribution is `*` is
//! announced to the whole network (`SVC`/`SVCQUIT` S2S frames); any narrower
//! distribution keeps it on the server it registered with.

use std::collections::HashSet;

use dashmap::DashMap;
use parking_lot::RwLock;

use crate::config::ServiceConfig;

/// A known service, local or on a linked server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    /// The service name (display case).
    pub name: String,
    /// SID of the server it is registered on.
    pub sid: String,
    /// Name of the server it is registered on.
    pub server: String,
    /// Distribution mask (`*` = the whole network).
    pub distribution: String,
    /// Service type (an opaque token, reserved by RFC 2812).
    pub kind: String,
    /// Free-text description.
    pub info: String,
    /// The local connection id, when the service is on this server.
    pub local_id: Option<u64>,
}

impl ServiceInfo {
    /// Whether this service is announced to linked servers.
    #[must_use]
    pub fn network_wide(&self) -> bool {
        self.distribution == "*"
    }
}

/// Authorised service definitions plus every service currently registered.
#[derive(Debug, Default)]
pub struct ServiceRegistry {
    /// `[[services]]` from the config (swappable by `REHASH`).
    configs: RwLock<Vec<ServiceConfig>>,
    /// Registered services, keyed by folded name.
    known: DashMap<String, ServiceInfo>,
}

impl ServiceRegistry {
    /// Replace the authorised service definitions (config apply / REHASH).
    pub fn set_configs(&self, configs: Vec<ServiceConfig>) {
        *self.configs.write() = configs;
    }

    /// Authorise a `SERVICE` registration: `name` must be configured, the
    /// connection must come from one of its `hosts` globs (if any), and
    /// `password` must match. Every configured entry is checked without an
    /// early return, so timing does not reveal which part failed.
    #[must_use]
    pub fn authorize(&self, name: &str, password: Option<&str>, ip: &str) -> bool {
        let given = password.unwrap_or("");
        let mut ok = false;
        for svc in self.configs.read().iter() {
            let name_ok = svc.name.eq_ignore_ascii_case(name);
            let host_ok =
                svc.hosts.is_empty() || svc.hosts.iter().any(|h| crate::mask::matches(h, ip));
            // An empty configured password never matches: it would let
            // anyone (from an allowed host) register without `PASS`.
            let pass_ok = !svc.password.is_empty() & crate::s2s::tokens_match(&svc.password, given);
            ok |= name_ok & host_ok & pass_ok;
        }
        ok
    }

    /// Record a service. Returns `false` if the folded name is already taken.
    pub fn insert(&self, folded: String, info: ServiceInfo) -> bool {
        match self.known.entry(folded) {
            dashmap::mapref::entry::Entry::Occupied(_) => false,
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(info);
                true
            }
        }
    }

    /// Forget a service by folded name, returning it.
    pub fn remove(&self, folded: &str) -> Option<ServiceInfo> {
        self.known.remove(folded).map(|(_, info)| info)
    }

    /// Forget every service registered on one of `sids` (a netsplit).
    pub fn remove_servers(&self, sids: &HashSet<String>) {
        self.known.retain(|_, info| !sids.contains(&info.sid));
    }

    /// Look a service up by folded name.
    #[must_use]
    pub fn find(&self, folded: &str) -> Option<ServiceInfo> {
        self.known.get(folded).map(|r| r.clone())
    }

    /// Every service, sorted by name.
    #[must_use]
    pub fn snapshot(&self) -> Vec<ServiceInfo> {
        let mut all: Vec<ServiceInfo> = self.known.iter().map(|r| r.clone()).collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all
    }

    /// Number of registered services.
    #[must_use]
    pub fn len(&self) -> usize {
        self.known.len()
    }

    /// Whether no service is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn registry() -> ServiceRegistry {
        let reg = ServiceRegistry::default();
        reg.set_configs(vec![ServiceConfig {
            name: "stats".to_owned(),
            password: "s3cret".to_owned(),
            hosts: vec!["10.0.0.*".to_owned()],
        }]);
        reg
    }

    #[test]
    fn authorisation_needs_name_host_and_password() {
        let reg = registry();
        assert!(reg.authorize("stats", Some("s3cret"), "10.0.0.7"));
        assert!(reg.authorize("STATS", Some("s3cret"), "10.0.0.7"));
        assert!(!reg.authorize("stats", Some("wrong"), "10.0.0.7"));
        assert!(!reg.authorize("stats", None, "10.0.0.7"));
        assert!(!reg.authorize("stats", Some("s3cret"), "192.0.2.1"));
        assert!(!reg.authorize("other", Some("s3cret"), "10.0.0.7"));
    }

    #[test]
    fn netsplit_forgets_the_split_servers_services() {
        let reg = registry();
        let svc = |name: &str, sid: &str| ServiceInfo {
            name: name.to_owned(),
            sid: sid.to_owned(),
            server: format!("{sid}.test"),
            distribution: "*".to_owned(),
            kind: "0".to_owned(),
            info: String::new(),
            local_id: None,
        };
        assert!(reg.insert("a".to_owned(), svc("a", "1AA")));
        assert!(!reg.insert("a".to_owned(), svc("a", "2BB")));
        assert!(reg.insert("b".to_owned(), svc("b", "2BB")));
        reg.remove_servers(&HashSet::from(["2BB".to_owned()]));
        assert_eq!(reg.len(), 1);
        assert!(reg.find("a").is_some());
    }
}
