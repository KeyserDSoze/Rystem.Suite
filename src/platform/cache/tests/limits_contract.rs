use r_suite_cache::{Budget, Decision, LimitError, Operation, RateLimiter, RatePolicy};
use std::{net::IpAddr, time::Duration};

#[test]
fn policy_rejects_unbounded_or_invalid_budgets() {
    assert!(Budget::new(0, 60).is_err());
    assert!(Budget::new(1, 0).is_err());
    assert!(Budget::new(1, 86401).is_err());
    assert!(Budget::new(1_000_001, 60).is_err());
    assert!(Budget::new(5, 60).is_ok());
}

#[tokio::test]
#[ignore = "isolated Valkey fixture"]
async fn shared_limits_are_atomic_scoped_and_fail_closed() {
    let url = std::env::var("R_SUITE_TEST_VALKEY_URL").unwrap();
    let policy = RatePolicy::new(
        Budget::new(4, 60).unwrap(),
        Budget::new(3, 60).unwrap(),
        Budget::new(2, 60).unwrap(),
    );
    let a = RateLimiter::connect(&url, true, [71; 32]).await.unwrap();
    let b = RateLimiter::connect(&url, true, [71; 32]).await.unwrap();
    let ip: IpAddr = "192.0.2.1".parse().unwrap();
    let ip2: IpAddr = "192.0.2.2".parse().unwrap();
    let ip3: IpAddr = "192.0.2.3".parse().unwrap();
    assert!(RateLimiter::connect("redis://127.0.0.1:1", true, [71; 32])
        .await
        .is_err());
    assert!(RateLimiter::connect(&url, false, [71; 32]).await.is_err());
    assert!(RateLimiter::connect(&url, true, [0; 32]).await.is_err());
    let (x, y, z) = tokio::join!(
        a.admit(Operation::Login, ip, "Alice", policy),
        b.admit(Operation::Login, ip, "alice", policy),
        a.admit(Operation::Login, ip, "ALICE", policy)
    );
    let results = [x.unwrap(), y.unwrap(), z.unwrap()];
    assert_eq!(
        results.iter().filter(|x| **x == Decision::Allowed).count(),
        2
    );
    assert_eq!(
        results
            .iter()
            .filter(|x| matches!(x, Decision::Denied { .. }))
            .count(),
        1
    );
    assert!(matches!(
        b.admit(Operation::Login, ip2, "alice", policy)
            .await
            .unwrap(),
        Decision::Denied { .. }
    ));
    assert_eq!(
        a.admit(Operation::Login, ip, "bob", policy).await.unwrap(),
        Decision::Allowed
    );
    assert!(matches!(
        b.admit(
            Operation::Login,
            "::ffff:192.0.2.1".parse().unwrap(),
            "carol",
            policy
        )
        .await
        .unwrap(),
        Decision::Denied { .. }
    ));
    assert_eq!(
        b.admit(Operation::Login, ip2, "bob", policy).await.unwrap(),
        Decision::Allowed
    );
    assert!(matches!(
        a.admit(Operation::Login, ip3, "carol", policy)
            .await
            .unwrap(),
        Decision::Denied { .. }
    ));
    assert_eq!(
        b.admit(Operation::Recovery, ip, "alice", policy)
            .await
            .unwrap(),
        Decision::Allowed
    );
    let quick = RatePolicy::new(
        Budget::new(1, 1).unwrap(),
        Budget::new(1, 1).unwrap(),
        Budget::new(1, 1).unwrap(),
    );
    assert_eq!(
        a.admit(Operation::Verification, ip, "alice", quick)
            .await
            .unwrap(),
        Decision::Allowed
    );
    assert!(matches!(
        b.admit(Operation::Verification, ip, "alice", quick)
            .await
            .unwrap(),
        Decision::Denied {
            retry_after_ms: 1..=1000
        }
    ));
    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert_eq!(
        b.admit(Operation::Verification, ip, "alice", quick)
            .await
            .unwrap(),
        Decision::Allowed
    );
    assert_eq!(
        a.admit(Operation::Login, ip, &"x".repeat(1025), policy)
            .await,
        Err(LimitError::InvalidSubject)
    );
    let client = redis::Client::open(url.as_str()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg("rsuite:security:v1:*")
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(!keys.is_empty());
    assert!(keys
        .iter()
        .all(|k| !k.contains("alice") && !k.contains("192.0.2.")));
    for key in keys {
        let ttl: i64 = redis::cmd("PTTL")
            .arg(key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert!(ttl > 0 && ttl <= 60000);
    }
    // Corrupt a counter: never silently reset it to grant another attempt.
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg("rsuite:security:v1:login:global")
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(keys.len(), 1);
    let _: () = redis::cmd("SET")
        .arg(&keys[0])
        .arg("bad")
        .arg("PX")
        .arg(60000)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        a.admit(Operation::Login, ip3, "carol", policy).await,
        Err(LimitError::Unavailable)
    );
    // A corrupted response quarantines all clones, not merely this call.
    assert_eq!(
        a.clone()
            .admit(Operation::Recovery, ip2, "carol", policy)
            .await,
        Err(LimitError::Unavailable)
    );
    let fresh = RateLimiter::connect(&url, true, [71; 32]).await.unwrap();
    assert_eq!(
        fresh
            .admit(Operation::Recovery, ip2, "carol", policy)
            .await
            .unwrap(),
        Decision::Allowed
    );
    let _: Result<(), _> = redis::cmd("SHUTDOWN")
        .arg("NOSAVE")
        .query_async(&mut conn)
        .await;
    assert_eq!(
        b.admit(Operation::Recovery, ip, "alice", policy).await,
        Err(LimitError::Unavailable)
    );
}
