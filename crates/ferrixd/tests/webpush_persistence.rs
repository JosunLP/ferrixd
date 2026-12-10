//! Web Push persistence and admission tests against the SQLite store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ferrixd::chanreg::ChanRegStore;
use ferrixd::webpush::{Subscription, Vapid, WebPush};
use rusqlite::Connection;

fn subscription(endpoint: &str, updated_ms: u64) -> Subscription {
    Subscription {
        endpoint: format!("https://push.example.test/{endpoint}"),
        p256dh: vec![4; 65],
        auth: vec![5; 16],
        updated_ms,
        account_created: 42,
    }
}

#[test]
fn renewal_survives_stale_cleanup_and_expiry_is_scoped_to_the_account() {
    let (store, _) = ChanRegStore::open(":memory:").unwrap();
    let old = subscription("phone", 10);
    let boundary = subscription("tablet", 20);
    let expired = subscription("laptop", 19);
    store.save_push("alice", &old, 0).unwrap();
    store.save_push("alice", &boundary, 0).unwrap();
    store.save_push("alice", &expired, 0).unwrap();
    // Bob's own browser (an endpoint belongs to one account).
    let bobs = subscription("bobs-phone", 10);
    store.save_push("bob", &bobs, 0).unwrap();

    let mut renewed = subscription("phone", 30);
    renewed.auth = vec![6; 16];
    store.save_push("alice", &renewed, 20).unwrap();
    store
        .delete_push("alice", Some(&old.endpoint), Some(old.updated_ms))
        .unwrap();

    let mut rows = store.load_pushes().unwrap();
    rows.sort_by(|(a, x), (b, y)| (a, &x.endpoint).cmp(&(b, &y.endpoint)));
    assert_eq!(rows.len(), 3);
    let (account, got) = &rows[0];
    assert_eq!(account, "alice");
    assert_eq!(got.endpoint, renewed.endpoint);
    assert_eq!(got.updated_ms, renewed.updated_ms);
    assert_eq!(got.account_created, renewed.account_created);
    assert_eq!(got.auth, renewed.auth);
    assert_eq!(got.p256dh, renewed.p256dh);
    assert_eq!(rows[1].0, "alice");
    assert_eq!(rows[1].1.endpoint, boundary.endpoint);
    assert_eq!(rows[2].0, "bob");
    assert_eq!(rows[2].1.endpoint, bobs.endpoint);

    store
        .delete_push("alice", Some(&renewed.endpoint), Some(renewed.updated_ms))
        .unwrap();
    let remaining = store.load_pushes().unwrap();
    assert_eq!(remaining.len(), 2);
    assert!(
        remaining
            .iter()
            .any(|(account, sub)| account == "bob" && sub.endpoint == bobs.endpoint)
    );

    store.delete_push("alice", None, None).unwrap();
    let remaining = store.load_pushes().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].0, "bob");
}

#[test]
fn vapid_key_and_subscription_survive_reopening_the_database() {
    let path =
        std::env::temp_dir().join(format!("ferrixd-webpush-store-{}.db", std::process::id()));
    let path = path.to_str().unwrap();
    let _ = std::fs::remove_file(path);
    let sub = subscription("phone", 30);
    let advertised_key = {
        let (store, _) = ChanRegStore::open(path).unwrap();
        assert!(store.load_vapid().unwrap().is_none());
        let (key, serialized) = Vapid::load_or_generate(None).unwrap();
        store.save_vapid(&serialized.unwrap()).unwrap();
        store.save_push("alice", &sub, 0).unwrap();
        key.public_key().to_owned()
    };

    {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER reject_push BEFORE INSERT ON webpush_subscriptions
             BEGIN SELECT RAISE(ABORT, 'test write failure'); END;",
            )
            .unwrap();
        let (store, _) = ChanRegStore::open(path).unwrap();
        assert!(
            store
                .save_push("alice", &subscription("new", 40), 35)
                .is_err()
        );
        let serialized = store.load_vapid().unwrap().unwrap();
        let (key, replacement) = Vapid::load_or_generate(Some(&serialized)).unwrap();
        assert!(replacement.is_none());
        assert_eq!(key.public_key(), advertised_key);

        let rows = store.load_pushes().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "alice");
        assert_eq!(rows[0].1.endpoint, sub.endpoint);
        assert_eq!(rows[0].1.updated_ms, sub.updated_ms);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn webpush_admission_recovers_when_a_pending_delivery_releases_its_slot() {
    let push = WebPush::default();
    let mut pending: Vec<_> = (0..256).map(|_| push.admit().unwrap()).collect();
    assert!(push.admit().is_none());
    drop(pending.pop());
    let _next = push.admit().unwrap();
    assert!(push.admit().is_none());
}

#[test]
fn an_endpoint_belongs_to_the_account_that_registered_it_last() {
    // A shared browser: alice registered, then bob logs in on it.
    let (store, _) = ChanRegStore::open(":memory:").unwrap();
    let push = WebPush::default();
    let shared = subscription("shared", 10);
    store.save_push("alice", &shared, 0).unwrap();
    push.commit("alice", shared.clone());
    store
        .save_push("alice", &subscription("phone", 10), 0)
        .unwrap();
    push.commit("alice", subscription("phone", 10));

    let mut moved = subscription("shared", 20);
    moved.auth = vec![7; 16];
    store.save_push("bob", &moved, 0).unwrap();
    push.commit("bob", moved.clone());

    let alice: Vec<_> = push
        .subscriptions("alice")
        .into_iter()
        .map(|s| s.endpoint)
        .collect();
    assert_eq!(alice, vec![subscription("phone", 0).endpoint]);
    assert_eq!(push.subscriptions("bob").len(), 1);
    let mut rows = store.load_pushes().unwrap();
    rows.sort_by(|(a, x), (b, y)| (a, &x.endpoint).cmp(&(b, &y.endpoint)));
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[0].0.as_str(), rows[0].1.endpoint.as_str()),
        ("alice", "https://push.example.test/phone")
    );
    assert_eq!(
        (rows[1].0.as_str(), rows[1].1.endpoint.as_str()),
        ("bob", "https://push.example.test/shared")
    );
}

#[test]
fn expired_subscriptions_are_pruned_from_the_database() {
    let (store, _) = ChanRegStore::open(":memory:").unwrap();
    store
        .save_push("alice", &subscription("old", 5), 0)
        .unwrap();
    store.save_push("bob", &subscription("new", 50), 0).unwrap();
    assert_eq!(store.delete_expired_pushes(10).unwrap(), 1);
    let rows = store.load_pushes().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "bob");
}

#[test]
fn a_pre_release_push_table_gains_the_account_incarnation_once() {
    let path =
        std::env::temp_dir().join(format!("ferrixd-webpush-migrate-{}.db", std::process::id()));
    let path = path.to_str().unwrap();
    let _ = std::fs::remove_file(path);
    {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE webpush_subscriptions (
                    account TEXT NOT NULL, endpoint TEXT NOT NULL,
                    p256dh BLOB NOT NULL, auth BLOB NOT NULL,
                    updated_ms INTEGER NOT NULL,
                    PRIMARY KEY (account, endpoint));
                 INSERT INTO webpush_subscriptions VALUES ('alice', 'https://push.example.test/old', x'04', x'05', 7);",
            )
            .unwrap();
    }
    // First open migrates; the second finds the column and reopens cleanly.
    for _ in 0..2 {
        let (store, _) = ChanRegStore::open(path).unwrap();
        let rows = store.load_pushes().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1.account_created, 0);
    }
    let _ = std::fs::remove_file(path);
}
