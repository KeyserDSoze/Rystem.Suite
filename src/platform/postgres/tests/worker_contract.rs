#[cfg(unix)]
use r_i_domain::OrganizationId;
use r_suite_postgres::worker::RetryConfig;
#[cfg(unix)]
use r_suite_postgres::{
    provisioning::TenantDatabase,
    secrets::FileSecrets,
    worker::{ProvisioningWorker, Tick},
    CatalogPool, PoolConfig,
};
#[cfg(unix)]
use sqlx::postgres::PgConnectOptions;
use std::time::Duration;
#[cfg(unix)]
use std::{path::PathBuf, str::FromStr};

#[cfg(unix)]
fn id(n: u8) -> OrganizationId {
    OrganizationId::from_bytes([n; 16]).unwrap()
}

#[test]
fn retry_backoff_is_bounded() {
    assert!(RetryConfig::new(0, 60).is_err());
    assert!(RetryConfig::new(10, 5).is_err());
    let retry = RetryConfig::new(2, 10).unwrap();
    assert_eq!(retry.delay(1), Duration::from_secs(2));
    assert_eq!(retry.delay(2), Duration::from_secs(4));
    assert_eq!(retry.delay(1000), Duration::from_secs(10));
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "isolated PostgreSQL fixture and private temporary secret directory"]
async fn worker_reconciles_and_recovers() {
    let path = PathBuf::from(std::env::var("R_SUITE_TEST_SECRET_DIR").unwrap());
    let secrets = FileSecrets::new(path.clone(), true).unwrap();
    // Fixture-only lifecycle transitions; runtime access is tested separately.
    let lifecycle_owner = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
        .await
        .unwrap();
    let catalog = CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(4).unwrap(),
    )
    .await
    .unwrap();
    let control = r_suite_postgres::WorkerCatalogPool::connect(
        &std::env::var("R_SUITE_TEST_WORKER_CATALOG_URL").unwrap(),
        r_suite_postgres::PoolConfig::new(4).unwrap(),
    )
    .await
    .unwrap();
    let admin = PgConnectOptions::from_str(&std::env::var("R_SUITE_TEST_PROVISIONER_URL").unwrap())
        .unwrap();
    // Fixture only: earlier integration tests share this isolated database.
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='archived' WHERE lifecycle_state='pending'")
        .execute(&lifecycle_owner).await.unwrap();
    let a = id(41);
    let b = id(42);
    for (org, slug) in [(a, "worker-a"), (b, "worker-b")] {
        sqlx::query(
            "INSERT INTO identity.organizations (id,slug,display_name) VALUES ($1::uuid,$2,$2)",
        )
        .bind(org.to_string())
        .bind(slug)
        .execute(catalog.pool())
        .await
        .unwrap();
    }
    let retry = RetryConfig::new(60, 120).unwrap();
    let reader = FileSecrets::new(path.clone(), false).unwrap();
    let missing = ProvisioningWorker::new(control.pool().clone(), admin.clone(), reader, retry);
    assert_eq!(missing.tick().await.unwrap(), Tick::Retry(a));
    let state: (i32, String) = sqlx::query_as("SELECT attempts,last_result FROM identity.provisioning_schedule WHERE organization_id=$1::uuid")
        .bind(a.to_string()).fetch_one(catalog.pool()).await.unwrap();
    assert_eq!(state, (1, "secret_unavailable".into()));
    let (one, two) = tokio::join!(secrets.load(a), secrets.load(a));
    let secret = one.unwrap();
    assert_eq!(secret, two.unwrap());
    assert_eq!(
        secret,
        FileSecrets::new(path.clone(), false)
            .unwrap()
            .load(a)
            .await
            .unwrap()
    );
    let worker = ProvisioningWorker::new(
        control.pool().clone(),
        admin.clone(),
        secrets.clone(),
        retry,
    );
    let other = ProvisioningWorker::new(control.pool().clone(), admin.clone(), secrets, retry);
    let (one, two) = tokio::join!(worker.tick(), other.tick());
    let results = [one.unwrap(), two.unwrap()];
    assert!(results.contains(&Tick::Ready(b)));
    assert!(results.iter().any(|t| matches!(t, Tick::Busy | Tick::Idle)));
    assert_eq!(worker.tick().await.unwrap(), Tick::Idle);
    // Make retry due without sleeping.
    sqlx::query("UPDATE identity.provisioning_schedule SET next_attempt_at=now() WHERE organization_id=$1::uuid")
        .bind(a.to_string()).execute(control.pool()).await.unwrap();
    let restarted = ProvisioningWorker::new(
        control.pool().clone(),
        admin.clone(),
        FileSecrets::new(path.clone(), false).unwrap(),
        retry,
    );
    assert_eq!(restarted.tick().await.unwrap(), Tick::Ready(a));
    assert_eq!(restarted.tick().await.unwrap(), Tick::Idle);
    assert!(TenantDatabase::resolve(catalog.pool(), a).await.is_err());
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
        .bind(a.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    let pool = TenantDatabase::resolve(catalog.pool(), a)
        .await
        .unwrap()
        .connect(admin, &secret, 1)
        .await
        .unwrap();
    pool.close().await;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.provisioning_attempts WHERE organization_id=$1::uuid AND outcome='ready'")
        .bind(b.to_string()).fetch_one(catalog.pool()).await.unwrap();
    assert_eq!(count, 1);
    let content = std::fs::read_to_string(path.join(format!("{a}.secret"))).unwrap();
    assert_eq!(content, secret);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(path.join(format!("{a}.secret")))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
