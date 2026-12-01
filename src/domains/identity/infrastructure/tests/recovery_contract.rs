use r_i_domain::{invitations::RecipientEmail, principals::PrincipalId};
use r_i_infrastructure::{
    authentication::{AuthError, AuthService, PasswordEngine},
    recovery::{ChallengeLifetime, RecoveryError, RecoveryService},
};
use r_suite_postgres::{CatalogPool, PoolConfig};
use sqlx::postgres::PgPoolOptions;

#[test]
fn challenge_lifetimes_are_bounded() {
    assert!(ChallengeLifetime::new(0).is_err());
    assert!(ChallengeLifetime::new(3601).is_err());
    assert_eq!(ChallengeLifetime::new(600).unwrap().seconds(), 600);
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn verified_binding_and_password_reset_are_atomic() {
    let catalog = CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(4).unwrap(),
    )
    .await
    .unwrap();
    let owner = PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
        .await
        .unwrap();
    let engine = PasswordEngine::new(4).unwrap();
    let auth = AuthService::new(&catalog, engine.clone());
    let recovery = RecoveryService::new(&catalog, engine);
    let alice = PrincipalId::from_bytes([151; 16]).unwrap();
    let bob = PrincipalId::from_bytes([152; 16]).unwrap();
    let original = "fixture original long passphrase";
    let next = "fixture replacement long passphrase";
    let later = "fixture final long passphrase";
    let ttl = ChallengeLifetime::new(600).unwrap();
    let email = RecipientEmail::parse("RecoveryAlice@EXAMPLE.COM").unwrap();
    for (id, handle) in [(alice, "recovery-alice"), (bob, "recovery-bob")] {
        sqlx::query(
            "INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,$2,$2)",
        )
        .bind(id.to_string())
        .bind(handle)
        .execute(catalog.pool())
        .await
        .unwrap();
        auth.set_password(id, original, id).await.unwrap();
    }
    let a = auth.login("recovery-alice", original, 3600).await.unwrap();
    let b = auth.login("recovery-bob", original, 3600).await.unwrap();
    assert!(recovery
        .request_reset("unknown-account", ttl)
        .await
        .unwrap()
        .is_none());
    assert!(recovery
        .request_reset("recovery-alice", ttl)
        .await
        .unwrap()
        .is_none());
    assert!(recovery
        .request_verification("invalid", &email, ttl)
        .await
        .is_err());
    let expired = recovery
        .request_verification(a.token(), &email, ttl)
        .await
        .unwrap();
    sqlx::query("UPDATE identity.recovery_challenges SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1::uuid")
        .bind(expired.id()).execute(&owner).await.unwrap();
    assert_eq!(
        recovery.verify_email(a.token(), expired.token()).await,
        Err(RecoveryError::InvalidChallenge)
    );
    let proof = recovery
        .request_verification(a.token(), &email, ttl)
        .await
        .unwrap();
    assert_eq!(proof.recipient(), "RecoveryAlice@example.com");
    assert_eq!(proof.token().len(), 43);
    let digest: Vec<u8> = sqlx::query_scalar(
        "SELECT token_digest FROM identity.recovery_challenges WHERE id=$1::uuid",
    )
    .bind(proof.id())
    .fetch_one(catalog.pool())
    .await
    .unwrap();
    assert_eq!(digest.len(), 32);
    assert_ne!(digest, proof.token().as_bytes());
    assert_eq!(
        recovery.verify_email(b.token(), proof.token()).await,
        Err(RecoveryError::InvalidChallenge)
    );
    assert_eq!(
        recovery.reset_password(proof.token(), next).await,
        Err(RecoveryError::InvalidChallenge)
    );
    let (x, y) = tokio::join!(
        recovery.verify_email(a.token(), proof.token()),
        recovery.verify_email(a.token(), proof.token())
    );
    assert!(
        matches!(
            (x, y),
            (Ok(()), Err(RecoveryError::InvalidChallenge))
                | (Err(RecoveryError::InvalidChallenge), Ok(()))
        ),
        "one concurrent consumer must succeed: {x:?}, {y:?}"
    );
    let stored: String = sqlx::query_scalar(
        "SELECT email FROM identity.verified_emails WHERE principal_id=$1::uuid",
    )
    .bind(alice.to_string())
    .fetch_one(catalog.pool())
    .await
    .unwrap();
    assert_eq!(stored, "RecoveryAlice@example.com");
    assert!(recovery
        .request_verification(
            a.token(),
            &RecipientEmail::parse("new@example.com").unwrap(),
            ttl
        )
        .await
        .is_err());
    assert!(sqlx::query("INSERT INTO identity.verified_emails(principal_id,email) VALUES($1::uuid,'fake@example.com')")
        .bind(bob.to_string()).execute(catalog.pool()).await.is_err());
    let duplicate = recovery
        .request_verification(b.token(), &email, ttl)
        .await
        .unwrap();
    assert_eq!(
        recovery.verify_email(b.token(), duplicate.token()).await,
        Err(RecoveryError::InvalidChallenge)
    );
    let reset = recovery
        .request_reset("RECOVERY-ALICE", ttl)
        .await
        .unwrap()
        .unwrap();
    let stale = recovery
        .request_reset("recovery-alice", ttl)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reset.recipient(), "RecoveryAlice@example.com");
    assert_eq!(
        recovery.verify_email(a.token(), reset.token()).await,
        Err(RecoveryError::InvalidChallenge)
    );
    assert!(recovery
        .reset_password(reset.token(), "short")
        .await
        .is_err());
    let (x, y) = tokio::join!(
        recovery.reset_password(reset.token(), next),
        recovery.reset_password(reset.token(), next)
    );
    assert!(
        matches!(
            (x, y),
            (Ok(()), Err(RecoveryError::InvalidChallenge))
                | (Err(RecoveryError::InvalidChallenge), Ok(()))
        ),
        "one concurrent consumer must succeed: {x:?}, {y:?}"
    );
    assert_eq!(
        recovery.reset_password(stale.token(), later).await,
        Err(RecoveryError::InvalidChallenge)
    );
    assert_eq!(
        auth.authenticate(a.token()).await,
        Err(AuthError::InvalidSession)
    );
    assert!(matches!(
        auth.login("recovery-alice", original, 3600).await,
        Err(AuthError::InvalidCredentials)
    ));
    let current = auth.login("recovery-alice", next, 3600).await.unwrap();
    let exp = recovery
        .request_reset("recovery-alice", ttl)
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE identity.recovery_challenges SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1::uuid")
        .bind(exp.id()).execute(&owner).await.unwrap();
    assert_eq!(
        recovery.reset_password(exp.token(), later).await,
        Err(RecoveryError::InvalidChallenge)
    );
    let disabled = recovery
        .request_reset("recovery-alice", ttl)
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE identity.principals SET status='disabled' WHERE id=$1::uuid")
        .bind(alice.to_string())
        .execute(catalog.pool())
        .await
        .unwrap();
    assert!(recovery
        .request_reset("recovery-alice", ttl)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        recovery.reset_password(disabled.token(), later).await,
        Err(RecoveryError::InvalidChallenge)
    );
    assert_eq!(
        auth.authenticate(current.token()).await,
        Err(AuthError::InvalidSession)
    );
    let events:Vec<(String,i64)>=sqlx::query_as("SELECT event,count(*) FROM identity.recovery_events WHERE principal_id=$1::uuid GROUP BY event ORDER BY event")
        .bind(alice.to_string()).fetch_all(catalog.pool()).await.unwrap();
    assert!(events.contains(&("email_verified".into(), 1)));
    assert!(events.contains(&("password_reset".into(), 1)));
    assert!(sqlx::query("DELETE FROM identity.recovery_events")
        .execute(catalog.pool())
        .await
        .is_err());
}
