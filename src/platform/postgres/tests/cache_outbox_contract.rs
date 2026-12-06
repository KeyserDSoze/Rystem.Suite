use r_suite_postgres::{CatalogPool, OwnerCatalogPool, PoolConfig, WorkerCatalogPool};

#[tokio::test]
#[ignore = "requires isolated shared catalog fixture"]
async fn organization_summary_changes_enqueue_transactionally() {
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
    let a = "00000000-0000-4000-8000-000000000158";
    let b = "00000000-0000-4000-8000-000000000159";
    for (id, slug) in [(a, "cache-outbox-a"), (b, "cache-outbox-b")] {
        sqlx::query("INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,$2,'Initial')")
            .bind(id)
            .bind(slug)
            .execute(runtime.pool())
            .await
            .unwrap();
    }
    let count = |id: &'static str| {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE organization_id=$1::uuid",
        )
        .bind(id)
        .fetch_one(worker.pool())
    };
    assert_eq!(count(a).await.unwrap(), 1);
    assert_eq!(count(b).await.unwrap(), 1);
    let mut tx = runtime.pool().begin().await.unwrap();
    sqlx::query("UPDATE identity.organizations SET display_name='Rolled back' WHERE id=$1::uuid")
        .bind(a)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(count(a).await.unwrap(), 1);
    sqlx::query("UPDATE identity.organizations SET display_name=display_name WHERE id=$1::uuid")
        .bind(a)
        .execute(runtime.pool())
        .await
        .unwrap();
    assert_eq!(count(a).await.unwrap(), 1);
    sqlx::query("UPDATE identity.organizations SET display_name='Changed' WHERE id=$1::uuid")
        .bind(a)
        .execute(runtime.pool())
        .await
        .unwrap();
    assert_eq!(count(a).await.unwrap(), 2);
    assert_eq!(count(b).await.unwrap(), 1);
    sqlx::query("UPDATE identity.organizations SET updated_at=clock_timestamp() WHERE id=$1::uuid")
        .bind(a)
        .execute(runtime.pool())
        .await
        .unwrap();
    assert_eq!(count(a).await.unwrap(), 2);
    sqlx::query("UPDATE identity.organizations SET slug='cache-outbox-renamed' WHERE id=$1::uuid")
        .bind(a)
        .execute(runtime.pool())
        .await
        .unwrap();
    assert_eq!(count(a).await.unwrap(), 3);
    assert_eq!(count(b).await.unwrap(), 1);
    let scoped: bool = sqlx::query_scalar(
        "SELECT bool_and(application='identity' AND namespace='organization-summary'
         AND resource_id=organization_id) FROM identity.cache_invalidation_outbox
         WHERE organization_id IN ($1::uuid,$2::uuid)",
    )
    .bind(a)
    .bind(b)
    .fetch_one(worker.pool())
    .await
    .unwrap();
    assert!(scoped);
    for role in [
        "rsuite_catalog_runtime",
        "rsuite_catalog_worker",
        "rsuite_catalog_admin",
        "rsuite_catalog_issuer",
        "rsuite_catalog_grantor",
    ] {
        let can_write: bool = sqlx::query_scalar(
            "SELECT has_table_privilege($1,'identity.cache_invalidation_outbox','INSERT,UPDATE,DELETE,TRUNCATE')
             OR has_any_column_privilege($1,'identity.cache_invalidation_outbox','INSERT,UPDATE')",
        )
        .bind(role)
        .fetch_one(owner.pool())
        .await
        .unwrap();
        assert!(!can_write, "{role}");
    }
    for query in [
        "DELETE FROM identity.cache_invalidation_outbox",
        "UPDATE identity.cache_invalidation_outbox SET namespace='other'",
        "INSERT INTO identity.cache_invalidation_outbox(organization_id,application,namespace,resource_id)
         VALUES('00000000-0000-4000-8000-000000000158','identity','organization-summary','00000000-0000-4000-8000-000000000158')",
    ] {
        assert!(sqlx::query(query).execute(worker.pool()).await.is_err());
    }
    assert!(count(a).await.is_ok());
    assert!(
        sqlx::query("SELECT * FROM identity.cache_invalidation_outbox")
            .execute(runtime.pool())
            .await
            .is_err()
    );
}
