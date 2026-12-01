use r_i_domain::{invitations::RecipientEmail, principals::PrincipalId};
use r_i_infrastructure::{
    admission::{AdmissionError, AdmissionPolicies, GuardedIdentity, TrustedSource},
    authentication::{AuthError, AuthService, PasswordEngine},
    recovery::ChallengeLifetime,
};
use r_suite_cache::{Budget, RateLimiter, RatePolicy};
use r_suite_postgres::{CatalogPool, PoolConfig};

fn source(ip: &str) -> TrustedSource {
    TrustedSource::direct_peer(ip.parse().unwrap())
}

#[test]
fn source_groups_ipv6_and_mapped_ipv4() {
    assert_eq!(source("192.0.2.1:1234"), source("[::ffff:192.0.2.1]:4321"));
    assert_eq!(
        source("[2001:db8:1:2::1]:1234"),
        source("[2001:db8:1:2::99]:5678")
    );
    assert_ne!(
        source("[2001:db8:1:2::1]:1234"),
        source("[2001:db8:1:3::1]:1234")
    );
}

#[tokio::test]
#[ignore = "isolated PostgreSQL and Valkey fixture"]
async fn admission_protects_login_and_recovery_before_side_effects() {
    let catalog = CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(4).unwrap(),
    )
    .await
    .unwrap();
    let url = std::env::var("R_SUITE_TEST_VALKEY_URL").unwrap();
    let engine = PasswordEngine::new(4).unwrap();
    let raw = AuthService::new(&catalog, engine.clone());
    let policy = RatePolicy::new(
        Budget::new(100, 60).unwrap(),
        Budget::new(20, 60).unwrap(),
        Budget::new(2, 60).unwrap(),
    );
    let policies = AdmissionPolicies::new(policy, policy, policy, policy, policy, policy);
    let a = GuardedIdentity::new(
        &catalog,
        engine.clone(),
        RateLimiter::connect(&url, true, [85; 32]).await.unwrap(),
        policies,
    );
    let b = GuardedIdentity::new(
        &catalog,
        engine,
        RateLimiter::connect(&url, true, [85; 32]).await.unwrap(),
        policies,
    );
    let id = PrincipalId::from_bytes([161; 16]).unwrap();
    sqlx::query("INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,'admission-alice','Alice')")
        .bind(id.to_string()).execute(catalog.pool()).await.unwrap();
    let original = "fixture admission long passphrase";
    raw.set_password(id, original, id).await.unwrap();
    let ip = source("192.0.2.4:1234");
    let other = source("192.0.2.5:1234");
    assert!(matches!(
        a.login(ip, "ADMISSION-ALICE", "wrong", 3600).await,
        Err(AdmissionError::Auth(AuthError::InvalidCredentials))
    ));
    let session = b
        .login(other, "admission-alice", original, 3600)
        .await
        .unwrap();
    assert!(matches!(
        a.login(ip, "Admission-Alice", original, 3600).await,
        Err(AdmissionError::Throttled { .. })
    ));
    let sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM identity.sessions WHERE principal_id=$1::uuid")
            .bind(id.to_string())
            .fetch_one(catalog.pool())
            .await
            .unwrap();
    assert_eq!(sessions, 1);
    let ttl = ChallengeLifetime::new(600).unwrap();
    let email = RecipientEmail::parse("admission-alice@example.com").unwrap();
    let proof = a
        .request_verification(ip, session.token(), &email, ttl)
        .await
        .unwrap();
    b.request_verification(
        other,
        session.token(),
        &RecipientEmail::parse("another-admission@example.com").unwrap(),
        ttl,
    )
    .await
    .unwrap();
    assert!(matches!(
        a.request_verification(
            ip,
            session.token(),
            &RecipientEmail::parse("third-admission@example.com").unwrap(),
            ttl
        )
        .await,
        Err(AdmissionError::Throttled { .. })
    ));
    a.verify_email(ip, session.token(), proof.token())
        .await
        .unwrap();
    let reset = a
        .request_reset(ip, "admission-alice", ttl)
        .await
        .unwrap()
        .unwrap();
    b.request_reset(other, "ADMISSION-ALICE", ttl)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        a.request_reset(ip, "Admission-Alice", ttl).await,
        Err(AdmissionError::Throttled { .. })
    ));
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM identity.recovery_challenges WHERE principal_id=$1::uuid AND purpose='reset_password'").bind(id.to_string()).fetch_one(catalog.pool()).await.unwrap();
    assert_eq!(count, 2);
    // Repeated malformed login subjects share a single invalid bucket.
    for handle in ["@", "!!"] {
        assert!(matches!(
            a.login(ip, handle, "wrong", 3600).await,
            Err(AdmissionError::Auth(AuthError::InvalidCredentials))
        ));
    }
    assert!(matches!(
        b.login(other, "", original, 3600).await,
        Err(AdmissionError::Throttled { .. })
    ));
    assert!(a.reset_password(ip, reset.token(), "short").await.is_err());
    assert!(b
        .reset_password(other, reset.token(), "short")
        .await
        .is_err());
    assert!(matches!(
        a.reset_password(ip, reset.token(), "fixture new valid passphrase")
            .await,
        Err(AdmissionError::Throttled { .. })
    ));
    assert_eq!(raw.authenticate(session.token()).await.unwrap(), id);
    // Only the isolated Valkey fixture is stopped, not a shared service.
    let client = redis::Client::open(url.as_str()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let _: Result<(), _> = redis::cmd("SHUTDOWN")
        .arg("NOSAVE")
        .query_async(&mut conn)
        .await;
    assert!(matches!(
        a.login(ip, "new-unknown", original, 3600).await,
        Err(AdmissionError::Unavailable)
    ));
    assert!(matches!(
        b.request_reset(other, "new-unknown", ttl).await,
        Err(AdmissionError::Unavailable)
    ));
    assert_eq!(raw.authenticate(session.token()).await.unwrap(), id);
}
