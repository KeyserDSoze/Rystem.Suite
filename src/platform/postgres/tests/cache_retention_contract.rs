use r_suite_postgres::{CatalogPool, OwnerCatalogPool, PoolConfig, WorkerCatalogPool};

const PRUNE: &str = "SELECT identity.prune_delivered_cache_invalidations()";

#[tokio::test]
#[ignore = "requires isolated shared catalog fixture"]
async fn cache_retention_is_bounded_and_preserves_pending() {
    let owner = OwnerCatalogPool::connect(&std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
        .await
        .unwrap();
    let runtime = CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(1).unwrap(),
    )
    .await
    .unwrap();
    let worker = WorkerCatalogPool::connect(
        &std::env::var("R_SUITE_TEST_WORKER_CATALOG_URL").unwrap(),
        PoolConfig::new(1).unwrap(),
    )
    .await
    .unwrap();
    let org = "00000000-0000-4000-8000-000000000162";
    sqlx::query("INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,'cache-retention-test','Retention')")
        .bind(org)
        .execute(runtime.pool())
        .await
        .unwrap();
    // Age the initial pending request, and add two pending lease states,
    // a recently acknowledged old request, and 1002 expired acknowledgements.
    sqlx::query("UPDATE identity.cache_invalidation_outbox SET occurred_at=clock_timestamp()-interval '30 days' WHERE organization_id=$1::uuid")
        .bind(org)
        .execute(owner.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO identity.cache_invalidation_outbox
         (organization_id,application,namespace,resource_id,occurred_at,generation,lease_until)
         SELECT $1::uuid,'identity','organization-summary',$1::uuid,
                clock_timestamp()-interval '30 days',1,clock_timestamp()+v*interval '1 minute'
         FROM (VALUES (-1),(1)) AS leases(v)",
    )
    .bind(org)
    .execute(owner.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO identity.cache_invalidation_outbox
         (organization_id,application,namespace,resource_id,occurred_at,generation,delivered_at)
         SELECT $1::uuid,'identity','organization-summary',$1::uuid,
                clock_timestamp()-interval '30 days',1,
                clock_timestamp()-CASE WHEN n=0 THEN interval '1 day' ELSE interval '8 days' END
         FROM generate_series(0,1002) AS g(n)",
    )
    .bind(org)
    .execute(owner.pool())
    .await
    .unwrap();

    let lock_owner =
        OwnerCatalogPool::connect(&std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
            .await
            .unwrap();
    let mut locked = lock_owner.pool().begin().await.unwrap();
    let held: i64 = sqlx::query_scalar(
        "SELECT event_id FROM identity.cache_invalidation_outbox
         WHERE organization_id=$1::uuid AND delivered_at<clock_timestamp()-interval '7 days'
         ORDER BY delivered_at,event_id LIMIT 1 FOR UPDATE",
    )
    .bind(org)
    .fetch_one(&mut *locked)
    .await
    .unwrap();
    let first: i64 = sqlx::query_scalar(PRUNE)
        .fetch_one(owner.pool())
        .await
        .unwrap();
    assert_eq!(first, 1000);
    let second: i64 = sqlx::query_scalar(PRUNE)
        .fetch_one(owner.pool())
        .await
        .unwrap();
    assert_eq!(second, 1);
    let third: i64 = sqlx::query_scalar(PRUNE)
        .fetch_one(owner.pool())
        .await
        .unwrap();
    assert_eq!(third, 0);
    locked.rollback().await.unwrap();
    let fourth: i64 = sqlx::query_scalar(PRUNE)
        .fetch_one(owner.pool())
        .await
        .unwrap();
    assert_eq!(fourth, 1);
    let remaining: (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE delivered_at IS NULL),
                count(*) FILTER (WHERE delivered_at IS NULL AND lease_until IS NOT NULL),
                count(*) FILTER (WHERE delivered_at IS NOT NULL)
         FROM identity.cache_invalidation_outbox WHERE organization_id=$1::uuid",
    )
    .bind(org)
    .fetch_one(owner.pool())
    .await
    .unwrap();
    assert_eq!(remaining, (3, 2, 1));
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM identity.cache_invalidation_outbox WHERE event_id=$1)",
    )
    .bind(held)
    .fetch_one(owner.pool())
    .await
    .unwrap();
    assert!(!exists);
    for role in [
        "rsuite_catalog_runtime",
        "rsuite_catalog_worker",
        "rsuite_catalog_admin",
        "rsuite_catalog_issuer",
        "rsuite_catalog_grantor",
    ] {
        let allowed: bool = sqlx::query_scalar(
            "SELECT has_function_privilege($1,'identity.prune_delivered_cache_invalidations()','EXECUTE')",
        )
        .bind(role)
        .fetch_one(owner.pool())
        .await
        .unwrap();
        assert!(!allowed, "{role}");
    }
    assert!(sqlx::query(PRUNE).execute(worker.pool()).await.is_err());
    assert!(sqlx::query(PRUNE).execute(runtime.pool()).await.is_err());
    // Complete fixture-only requests so later dispatcher tests remain isolated.
    sqlx::query("UPDATE identity.cache_invalidation_outbox SET delivered_at=clock_timestamp(),lease_until=NULL WHERE organization_id=$1::uuid AND delivered_at IS NULL")
        .bind(org)
        .execute(owner.pool())
        .await
        .unwrap();
}
