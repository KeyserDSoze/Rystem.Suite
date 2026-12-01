use r_i_domain::principals::PrincipalId;
use r_i_infrastructure::authentication::{AuthError, AuthService, PasswordEngine};
use r_suite_postgres::{CatalogPool, PoolConfig};
use sqlx::postgres::PgPoolOptions;

#[tokio::test]
async fn password_hashes_are_salted_bounded_and_verified() {
    let engine = PasswordEngine::new(1).unwrap();
    assert!(PasswordEngine::new(0).is_err());
    let first = engine.hash("correct horse battery staple").await.unwrap();
    let second = engine.hash("correct horse battery staple").await.unwrap();
    assert_ne!(first, second);
    assert!(first.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert!(engine
        .verify("correct horse battery staple", &first)
        .await
        .unwrap());
    assert!(!engine.verify("wrong password", &first).await.unwrap());
    assert!(engine.hash("short").await.is_err());
    assert!(engine.hash(&"x".repeat(1025)).await.is_err());
    assert!(engine
        .verify(
            "correct horse battery staple",
            &first.replace("m=19456", "m=99999999")
        )
        .await
        .is_err());
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn credentials_and_sessions_fail_closed() {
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
    let svc = AuthService::new(&catalog, PasswordEngine::new(2).unwrap());
    let principal = PrincipalId::from_bytes([141; 16]).unwrap();
    let actor = PrincipalId::from_bytes([142; 16]).unwrap();
    let password = "correct horse battery staple";
    let next = "another sufficiently long passphrase";
    sqlx::query("INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,'auth-alice','Alice')")
        .bind(principal.to_string()).execute(catalog.pool()).await.unwrap();
    svc.set_password(principal, password, actor).await.unwrap();
    let stored:(String,i64)=sqlx::query_as("SELECT password_hash,credential_version FROM identity.password_credentials WHERE principal_id=$1::uuid").bind(principal.to_string()).fetch_one(catalog.pool()).await.unwrap();
    assert!(stored.0.starts_with("$argon2id$"));
    assert_eq!(stored.1, 1);
    assert_ne!(stored.0, password);
    assert!(matches!(
        svc.login("unknown-user", password, 3600).await,
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        svc.login("auth-alice", "wrong", 3600).await,
        Err(AuthError::InvalidCredentials)
    ));
    let first = svc.login("AUTH-ALICE", password, 3600).await.unwrap();
    let second = svc.login("auth-alice", password, 3600).await.unwrap();
    assert_ne!(first.token(), second.token());
    assert_eq!(first.token().len(), 43);
    assert_eq!(svc.authenticate(first.token()).await.unwrap(), principal);
    let digest: Vec<u8> =
        sqlx::query_scalar("SELECT token_digest FROM identity.sessions WHERE id=$1::uuid")
            .bind(first.id())
            .fetch_one(catalog.pool())
            .await
            .unwrap();
    assert_eq!(digest.len(), 32);
    assert_ne!(digest, first.token().as_bytes());
    assert!(svc.logout(first.token()).await.unwrap());
    assert!(!svc.logout(first.token()).await.unwrap());
    assert_eq!(
        svc.authenticate(first.token()).await,
        Err(AuthError::InvalidSession)
    );
    assert_eq!(svc.authenticate(second.token()).await.unwrap(), principal);
    let expired = svc.login("auth-alice", password, 3600).await.unwrap();
    sqlx::query("UPDATE identity.sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1::uuid").bind(expired.id()).execute(&owner).await.unwrap();
    assert_eq!(
        svc.authenticate(expired.token()).await,
        Err(AuthError::InvalidSession)
    );
    svc.set_password(principal, next, actor).await.unwrap();
    assert_eq!(
        svc.authenticate(second.token()).await,
        Err(AuthError::InvalidSession)
    );
    assert!(matches!(
        svc.login("auth-alice", password, 3600).await,
        Err(AuthError::InvalidCredentials)
    ));
    let current = svc.login("auth-alice", next, 3600).await.unwrap();
    sqlx::query("UPDATE identity.principals SET status='disabled' WHERE id=$1::uuid")
        .bind(principal.to_string())
        .execute(catalog.pool())
        .await
        .unwrap();
    assert_eq!(
        svc.authenticate(current.token()).await,
        Err(AuthError::InvalidSession)
    );
    assert!(matches!(
        svc.login("auth-alice", next, 3600).await,
        Err(AuthError::InvalidCredentials)
    ));
    assert!(svc.set_password(principal, password, actor).await.is_err());
    assert!(sqlx::query("DELETE FROM identity.authentication_events")
        .execute(catalog.pool())
        .await
        .is_err());
    owner.close().await;
    catalog.pool().close().await;
    assert_eq!(
        svc.authenticate(current.token()).await,
        Err(AuthError::Unavailable)
    );
}
