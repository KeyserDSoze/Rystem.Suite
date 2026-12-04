use r_i_domain::OrganizationId;
use r_suite_postgres::{
    provisioning::Provisioner,
    router::{PoolRouter, RouterConfig, RouterError},
    CatalogPool, PoolConfig,
};
use sqlx::{postgres::PgConnectOptions, Connection};
use std::{str::FromStr, time::Duration};

fn id(n: u8) -> OrganizationId {
    OrganizationId::from_bytes([n; 16]).unwrap()
}

#[test]
fn bounds_are_validated() {
    assert!(RouterConfig::new(0, 1, Duration::from_secs(1)).is_err());
    assert!(RouterConfig::new(65, 1, Duration::from_secs(1)).is_err());
    assert!(RouterConfig::new(1, 5, Duration::from_secs(1)).is_err());
    assert!(RouterConfig::new(1, 1, Duration::ZERO).is_err());
    assert!(RouterConfig::new(2, 2, Duration::from_secs(1)).is_ok());
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn bounded_router_reuses_evicts_and_fails_closed() {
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
    let worker = Provisioner::new(control.pool().clone(), admin.clone());
    let a = id(11);
    let b = id(12);
    let c = id(13);
    let sa = "fixture-secret-A-012345678901234567890123456789";
    let sb = "fixture-secret-B-012345678901234567890123456789";
    let sc = "fixture-secret-C-012345678901234567890123456789";
    for (org, slug, secret) in [
        (a, "router-a", sa),
        (b, "router-b", sb),
        (c, "router-c", sc),
    ] {
        sqlx::query(
            "INSERT INTO identity.organizations (id,slug,display_name) VALUES ($1::uuid,$2,$2)",
        )
        .bind(org.to_string())
        .bind(slug)
        .execute(catalog.pool())
        .await
        .unwrap();
        worker.provision(org, secret).await.unwrap();
        sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
            .bind(org.to_string())
            .execute(&lifecycle_owner)
            .await
            .unwrap();
    }
    let router = PoolRouter::new(
        catalog.pool().clone(),
        admin.clone(),
        RouterConfig::new(2, 1, Duration::from_millis(150)).unwrap(),
    )
    .unwrap();
    let (a1, a2) = tokio::join!(router.get(a, sa), router.get(a, sa));
    let a1 = a1.unwrap();
    let a2 = a2.unwrap();
    assert_eq!(router.len().await, 1);
    let pid1: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&a1)
        .await
        .unwrap();
    let pid2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&a2)
        .await
        .unwrap();
    assert_eq!(pid1, pid2);
    assert!(matches!(
        router.get(a, sb).await,
        Err(RouterError::CredentialMismatch)
    ));
    assert!(matches!(
        router.get(id(99), sa).await,
        Err(RouterError::NotRoutable)
    ));
    let b1 = router.get(b, sb).await.unwrap();
    let held = a1.acquire().await.unwrap();
    assert!(matches!(router.get(c, sc).await, Err(RouterError::Busy)));
    assert!(a1.is_closed());
    assert_eq!(router.len().await, 2);
    drop(held);
    let c1 = router.get(c, sc).await.unwrap();
    assert_eq!(router.len().await, 2);
    assert!(!b1.is_closed());
    let marker: String =
        sqlx::query_scalar("SELECT organization_id::text FROM r_suite.organization_identity")
            .fetch_one(&c1)
            .await
            .unwrap();
    assert_eq!(marker, c.to_string());
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
        .bind(b.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert!(matches!(
        router.get(b, sb).await,
        Err(RouterError::NotRoutable)
    ));
    assert!(b1.is_closed());
    assert!(!c1.is_closed());
    router.evict(c).await.unwrap();
    assert!(c1.is_closed());
    assert_eq!(router.len().await, 0);
    // Rotation is an explicit trusted operation; old cached handles are closed.
    let a3 = router.get(a, sa).await.unwrap();
    router.evict(a).await.unwrap();
    assert!(a3.is_closed());
    let new_secret = "fixture-secret-ROTATED-012345678901234567890123456789";
    let mut conn = sqlx::PgConnection::connect_with(&admin).await.unwrap();
    let role = r_suite_postgres::provisioning::DatabaseNames::new(a);
    sqlx::query(&format!(
        "ALTER ROLE {} PASSWORD '{}'",
        role.runtime_role(),
        new_secret
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    assert!(router.get(a, sa).await.is_err());
    let a3 = router.get(a, new_secret).await.unwrap();
    let cached_c = router.get(c, sc).await.unwrap();
    let borrowed = a3.acquire().await.unwrap();
    // Simulate catalog unavailability without stopping either tenant database.
    catalog.pool().close().await;
    // Even a lookup for an uncached organization must invalidate all pools.
    assert!(matches!(
        router.get(id(99), sa).await,
        Err(RouterError::Unavailable)
    ));
    assert!(a3.is_closed());
    assert!(cached_c.is_closed());
    assert!(a3.acquire().await.is_err());
    assert!(cached_c.acquire().await.is_err());
    assert_eq!(router.len().await, 1);
    drop(borrowed);
    assert!(matches!(
        router.get(id(99), sa).await,
        Err(RouterError::Unavailable)
    ));
    assert!(router.is_empty().await);
    router.shutdown().await.unwrap();
    assert!(a3.is_closed());
    assert!(matches!(
        router.get(a, sa).await,
        Err(RouterError::Shutdown)
    ));
}
