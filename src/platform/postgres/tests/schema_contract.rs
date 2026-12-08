use r_i_domain::OrganizationId;
use r_suite_postgres::{
    provisioning::{DatabaseNames, Provisioner, TenantDatabase},
    schemas::{SchemaFleet, APP_SCHEMAS, BASELINE_VERSION},
    CatalogPool, PoolConfig,
};
use sqlx::{postgres::PgConnectOptions, Connection, PgConnection};
use std::str::FromStr;

#[test]
fn schema_names_are_fixed_and_versioned() {
    assert_eq!(APP_SCHEMAS, ["identity", "mail", "drive", "connect"]);
    assert_eq!(BASELINE_VERSION, 1);
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn one_database_per_org_schema_upgrade_and_isolation() {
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
    let a = OrganizationId::from_bytes([61; 16]).unwrap();
    let b = OrganizationId::from_bytes([62; 16]).unwrap();
    let secret = "schema-test-fixture-secret-012345678901234567890";
    for (id, slug) in [(a, "schema-first"), (b, "schema-second")] {
        sqlx::query(
            "INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,$2,$2)",
        )
        .bind(id.to_string())
        .bind(slug)
        .execute(catalog.pool())
        .await
        .unwrap();
        worker.provision(id, secret).await.unwrap();
        sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
            .bind(id.to_string())
            .execute(&lifecycle_owner)
            .await
            .unwrap();
        let names = DatabaseNames::new(id);
        let mut conn = PgConnection::connect_with(&admin.clone().database(names.database()))
            .await
            .unwrap();
        let schemas: Vec<String> = sqlx::query_scalar("SELECT nspname::text FROM pg_namespace WHERE nspname IN ('identity','mail','drive','connect','r_suite') ORDER BY nspname")
            .fetch_all(&mut conn).await.unwrap();
        assert_eq!(schemas, ["connect", "drive", "identity", "mail", "r_suite"]);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM r_suite.schema_migrations")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(count, 7);
        let installed: bool = sqlx::query_scalar("SELECT to_regclass('identity.event_outbox') IS NOT NULL AND EXISTS(SELECT 1 FROM r_suite.schema_migrations WHERE application='identity' AND version=3)")
            .fetch_one(&mut conn).await.unwrap();
        assert!(installed);
        conn.close().await.unwrap();
        let pool = TenantDatabase::resolve(catalog.pool(), id)
            .await
            .unwrap()
            .connect(admin.clone(), secret, 1)
            .await
            .unwrap();
        let db: String = sqlx::query_scalar("SELECT current_database()::text")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(db, names.database());
        assert!(sqlx::query("SELECT * FROM r_suite.schema_migrations")
            .execute(&pool)
            .await
            .is_err());
        assert!(sqlx::query("CREATE TABLE mail.forbidden(id int)")
            .execute(&pool)
            .await
            .is_err());
        assert!(sqlx::query("SELECT * FROM identity.event_outbox")
            .execute(&pool)
            .await
            .is_err());
        assert!(sqlx::query("SELECT identity.claim_outbox($1::uuid,30)")
            .bind(id.to_string())
            .execute(&pool)
            .await
            .is_err());
        pool.close().await;
    }
    let fleet = SchemaFleet::new(control.pool().clone(), admin.clone());
    fleet.upgrade(a).await.unwrap();
    // Simulate older catalog state and corrupt marker in only one organization.
    sqlx::query(
        "UPDATE identity.organizations SET schema_version=0 WHERE id IN ($1::uuid,$2::uuid)",
    )
    .bind(a.to_string())
    .bind(b.to_string())
    .execute(control.pool())
    .await
    .unwrap();
    assert!(TenantDatabase::resolve(catalog.pool(), a).await.is_err());
    let mut broken =
        PgConnection::connect_with(&admin.clone().database(DatabaseNames::new(a).database()))
            .await
            .unwrap();
    sqlx::query("UPDATE r_suite.organization_identity SET organization_id=$1::uuid")
        .bind(b.to_string())
        .execute(&mut broken)
        .await
        .unwrap();
    assert!(fleet.upgrade(a).await.is_err());
    let mut legacy =
        PgConnection::connect_with(&admin.clone().database(DatabaseNames::new(b).database()))
            .await
            .unwrap();
    sqlx::raw_sql("DELETE FROM r_suite.schema_migrations WHERE application IN ('mail','drive','connect'); DROP TABLE mail.settings; DROP SCHEMA mail; DROP SCHEMA drive; DROP SCHEMA connect;")
        .execute(&mut legacy).await.unwrap();
    legacy.close().await.unwrap();
    let page = fleet
        .upgrade_page(Some(OrganizationId::from_bytes([60; 16]).unwrap()), 2)
        .await
        .unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].0, a);
    assert!(page[0].1.is_err());
    assert_eq!(page[1].0, b);
    assert!(page[1].1.is_ok());
    assert!(TenantDatabase::resolve(catalog.pool(), a).await.is_err());
    assert!(TenantDatabase::resolve(catalog.pool(), b).await.is_ok());
    sqlx::query("UPDATE r_suite.organization_identity SET organization_id=$1::uuid")
        .bind(a.to_string())
        .execute(&mut broken)
        .await
        .unwrap();
    // A conflicting migration checksum fails closed; transaction rolls back.
    let original: String = sqlx::query_scalar(
        "SELECT checksum FROM r_suite.schema_migrations WHERE application='mail' AND version=1",
    )
    .fetch_one(&mut broken)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE r_suite.schema_migrations SET checksum='tampered' WHERE application='mail' AND version=1",
    )
    .execute(&mut broken)
    .await
    .unwrap();
    assert!(fleet.upgrade(a).await.is_err());
    sqlx::query(
        "UPDATE r_suite.schema_migrations SET checksum=$1 WHERE application='mail' AND version=1",
    )
    .bind(original)
    .execute(&mut broken)
    .await
    .unwrap();
    broken.close().await.unwrap();
    fleet.upgrade(a).await.unwrap();
    fleet.upgrade(a).await.unwrap();
    assert!(fleet.upgrade_page(None, 0).await.is_err());
    assert!(TenantDatabase::resolve(catalog.pool(), a).await.is_ok());
}
