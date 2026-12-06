use r_suite_postgres::{CatalogPool, OwnerCatalogPool, PoolConfig, WorkerCatalogPool};

const CLAIM: &str = "SELECT event_id, generation, organization_id::text
                     FROM identity.claim_cache_invalidation()";
const ACK: &str = "SELECT identity.finish_cache_invalidation($1,$2,$3)";

#[tokio::test]
#[ignore = "requires isolated shared catalog fixture"]
async fn cache_delivery_leases_are_fenced_and_recoverable() {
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
    // Complete earlier fixture events as owner, not through runtime capabilities.
    sqlx::query("UPDATE identity.cache_invalidation_outbox SET delivered_at=clock_timestamp()")
        .execute(owner.pool())
        .await
        .unwrap();
    let org = "00000000-0000-4000-8000-000000000160";
    sqlx::query("INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,'cache-lease-test','Lease')")
        .bind(org)
        .execute(runtime.pool())
        .await
        .unwrap();
    let claim = || sqlx::query_as::<_, (i64, i64, String)>(CLAIM).fetch_optional(worker.pool());
    let finish = |id: i64, generation: i64, success: bool| {
        sqlx::query_scalar::<_, bool>(ACK)
            .bind(id)
            .bind(generation)
            .bind(success)
            .fetch_one(worker.pool())
    };
    let (a, b) = tokio::join!(claim(), claim());
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_ne!(a.is_some(), b.is_some());
    let (id, generation, claimed_org) = a.or(b).unwrap();
    assert_eq!(claimed_org, org);
    assert_eq!(generation, 1);
    assert!(claim().await.unwrap().is_none());

    // Simulate process death/lease expiration using the trusted fixture owner.
    sqlx::query("UPDATE identity.cache_invalidation_outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE event_id=$1")
        .bind(id)
        .execute(owner.pool())
        .await
        .unwrap();
    assert!(!finish(id, generation, true).await.unwrap());
    let (reclaimed, next, _) = claim().await.unwrap().unwrap();
    assert_eq!((reclaimed, next), (id, generation + 1));
    assert!(!finish(id, generation, true).await.unwrap());
    assert!(finish(id, next, false).await.unwrap());
    assert!(claim().await.unwrap().is_none());
    assert!(!finish(id, next, true).await.unwrap());
    let delayed: bool = sqlx::query_scalar(
        "SELECT lease_until IS NULL AND delivered_at IS NULL
         AND available_at>clock_timestamp() FROM identity.cache_invalidation_outbox WHERE event_id=$1",
    )
    .bind(id)
    .fetch_one(owner.pool())
    .await
    .unwrap();
    assert!(delayed);
    sqlx::query("UPDATE identity.cache_invalidation_outbox SET available_at=clock_timestamp()-interval '1 second' WHERE event_id=$1")
        .bind(id)
        .execute(owner.pool())
        .await
        .unwrap();
    let (again, last, _) = claim().await.unwrap().unwrap();
    assert_eq!((again, last), (id, next + 1));
    assert!(finish(id, last, true).await.unwrap());
    assert!(!finish(id, last, true).await.unwrap());
    assert!(claim().await.unwrap().is_none());
    assert!(sqlx::query(CLAIM)
        .fetch_optional(runtime.pool())
        .await
        .is_err());
    assert!(sqlx::query(ACK)
        .bind(id)
        .bind(last)
        .bind(true)
        .execute(runtime.pool())
        .await
        .is_err());
    assert!(sqlx::query(
        "UPDATE identity.cache_invalidation_outbox SET delivered_at=NULL WHERE event_id=$1"
    )
    .bind(id)
    .execute(worker.pool())
    .await
    .is_err());
}
