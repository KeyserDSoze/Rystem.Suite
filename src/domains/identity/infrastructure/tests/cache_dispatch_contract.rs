use r_i_infrastructure::cache_dispatch::{CacheDispatcher, DispatchOutcome};
use r_suite_cache::data::{
    CacheApplication, CacheKey, CachePayload, CacheScope, CacheTtl, DataCache,
};
use r_suite_postgres::{CatalogPool, OwnerCatalogPool, PoolConfig, WorkerCatalogPool};

fn key(org: [u8; 16], app: CacheApplication, namespace: &str, resource: [u8; 16]) -> CacheKey {
    CacheKey::new(CacheScope::new(org, app).unwrap(), namespace, resource).unwrap()
}

#[tokio::test]
#[ignore = "requires isolated catalog and data Valkey fixtures"]
async fn dispatch_invalidates_exact_scope_and_recovers_after_failure() {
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
        PoolConfig::new(2).unwrap(),
    )
    .await
    .unwrap();
    let url = std::env::var("R_SUITE_TEST_DATA_CACHE_URL").unwrap();
    let cache = DataCache::connect(&url, true).await.unwrap();
    let dispatcher = CacheDispatcher::new(&worker, cache.clone());
    let org = "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1";
    let target = key(
        [161; 16],
        CacheApplication::Identity,
        "organization-summary",
        [161; 16],
    );
    let others = [
        key(
            [162; 16],
            CacheApplication::Identity,
            "organization-summary",
            [161; 16],
        ),
        key(
            [161; 16],
            CacheApplication::Mail,
            "organization-summary",
            [161; 16],
        ),
        key([161; 16], CacheApplication::Identity, "other", [161; 16]),
        key(
            [161; 16],
            CacheApplication::Identity,
            "organization-summary",
            [162; 16],
        ),
    ];
    let value = CachePayload::new(b"stale").unwrap();
    let ttl = CacheTtl::new(60).unwrap();
    sqlx::query("UPDATE identity.cache_invalidation_outbox SET delivered_at=clock_timestamp(),lease_until=NULL")
        .execute(owner.pool())
        .await
        .unwrap();
    assert_eq!(dispatcher.tick().await.unwrap(), DispatchOutcome::Idle);
    for address in std::iter::once(&target).chain(others.iter()) {
        cache.put(address, &value, ttl).await.unwrap();
    }
    sqlx::query("INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,'dispatch-fixture','Before')")
        .bind(org)
        .execute(runtime.pool())
        .await
        .unwrap();
    assert_eq!(dispatcher.tick().await.unwrap(), DispatchOutcome::Delivered);
    assert!(cache.get(&target).await.unwrap().is_none());
    for address in &others {
        assert!(cache.get(address).await.unwrap().is_some());
    }
    let change = |name: &'static str| {
        sqlx::query("UPDATE identity.organizations SET display_name=$2 WHERE id=$1::uuid")
            .bind(org)
            .bind(name)
            .execute(runtime.pool())
    };
    change("Missing key").await.unwrap();
    assert_eq!(dispatcher.tick().await.unwrap(), DispatchOutcome::Delivered);
    change("Crash").await.unwrap();
    let event: i64 = sqlx::query_scalar("SELECT event_id FROM identity.claim_cache_invalidation()")
        .fetch_one(worker.pool())
        .await
        .unwrap();
    cache.put(&target, &value, ttl).await.unwrap();
    cache.invalidate(&target).await.unwrap();
    sqlx::query("UPDATE identity.cache_invalidation_outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE event_id=$1")
        .bind(event)
        .execute(owner.pool())
        .await
        .unwrap();
    assert_eq!(dispatcher.tick().await.unwrap(), DispatchOutcome::Delivered);
    let generation: i64 = sqlx::query_scalar("SELECT generation FROM identity.cache_invalidation_outbox WHERE event_id=$1 AND delivered_at IS NOT NULL")
        .bind(event)
        .fetch_one(worker.pool())
        .await
        .unwrap();
    assert_eq!(generation, 2);

    change("Outage").await.unwrap();
    let admin = std::env::var("R_SUITE_TEST_DATA_ADMIN_URL").unwrap();
    let mut conn = redis::Client::open(admin.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let _: Result<(), _> = redis::cmd("SHUTDOWN")
        .arg("NOSAVE")
        .query_async(&mut conn)
        .await;
    assert_eq!(
        dispatcher.tick().await.unwrap(),
        DispatchOutcome::RetryScheduled
    );
    let pending: bool = sqlx::query_scalar(
        "SELECT delivered_at IS NULL AND lease_until IS NULL AND available_at>clock_timestamp()
         FROM identity.cache_invalidation_outbox WHERE organization_id=$1::uuid
         ORDER BY event_id DESC LIMIT 1",
    )
    .bind(org)
    .fetch_one(worker.pool())
    .await
    .unwrap();
    assert!(pending);
    assert_eq!(dispatcher.tick().await.unwrap(), DispatchOutcome::Idle);
}
