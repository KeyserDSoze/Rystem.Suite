use r_i_domain::OrganizationId;
use r_suite_postgres::{
    provisioning::{DatabaseNames, Provisioner, TenantDatabase},
    schemas::{MigrationRegistry, SchemaError, SchemaFleet, CURRENT_VERSION},
    CatalogPool, PoolConfig,
};
use sqlx::{postgres::PgConnectOptions, Connection, PgConnection};
use std::str::FromStr;

#[test]
fn registry_has_independent_versions_and_release_target() {
    let registry = MigrationRegistry::builtin();
    assert_eq!(registry.latest("identity"), Some(3));
    assert_eq!(registry.latest("mail"), Some(2));
    assert_eq!(registry.latest("drive"), Some(1));
    assert_eq!(registry.latest("connect"), Some(1));
    assert_eq!(registry.latest("unknown"), None);
    assert_eq!(CURRENT_VERSION, 3);
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn upgrade_v1_preserves_data_and_rejects_drift() {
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
    let id = OrganizationId::from_bytes([71; 16]).unwrap();
    let secret = "registry-fixture-secret-012345678901234567890";
    sqlx::query("INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,'registry-first','Registry')")
        .bind(id.to_string()).execute(catalog.pool()).await.unwrap();
    Provisioner::new(control.pool().clone(), admin.clone())
        .provision(id, secret)
        .await
        .unwrap();
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
        .bind(id.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    let mut conn =
        PgConnection::connect_with(&admin.clone().database(DatabaseNames::new(id).database()))
            .await
            .unwrap();
    // Reconstruct baseline v1 in the disposable fixture, preserving existing app data.
    sqlx::raw_sql("DROP FUNCTION identity.claim_outbox(uuid,integer); DROP FUNCTION identity.release_outbox(uuid,uuid,bigint,integer); DROP FUNCTION identity.complete_outbox(uuid,uuid,bigint,bigint); DROP TABLE identity.event_outbox; ALTER TABLE r_suite.organization_identity DROP CONSTRAINT organization_identity_organization_id_key; DROP TABLE identity.settings; DROP TABLE mail.settings; DELETE FROM r_suite.schema_migrations WHERE version>=2; CREATE TABLE identity.legacy_fixture(value text); INSERT INTO identity.legacy_fixture VALUES('keep me'); CREATE TABLE mail.settings(conflict int);")
        .execute(&mut conn).await.unwrap();
    sqlx::query("UPDATE identity.organizations SET schema_version=1 WHERE id=$1::uuid")
        .bind(id.to_string())
        .execute(control.pool())
        .await
        .unwrap();
    assert!(TenantDatabase::resolve(catalog.pool(), id).await.is_err());
    let fleet = SchemaFleet::new(control.pool().clone(), admin.clone());
    assert!(fleet.upgrade(id).await.is_err());
    let partial: bool = sqlx::query_scalar("SELECT to_regclass('identity.settings') IS NOT NULL")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert!(!partial, "failed release must roll back earlier app DDL");
    sqlx::query("DROP TABLE mail.settings")
        .execute(&mut conn)
        .await
        .unwrap();
    fleet.upgrade(id).await.unwrap();
    fleet.upgrade(id).await.unwrap();
    let data: String = sqlx::query_scalar("SELECT value FROM identity.legacy_fixture")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(data, "keep me");
    let versions: Vec<(String,i32)> = sqlx::query_as("SELECT application,max(version) FROM r_suite.schema_migrations GROUP BY application ORDER BY application")
        .fetch_all(&mut conn).await.unwrap();
    assert_eq!(
        versions,
        vec![
            ("connect".into(), 1),
            ("drive".into(), 1),
            ("identity".into(), 3),
            ("mail".into(), 2)
        ]
    );
    assert!(TenantDatabase::resolve(catalog.pool(), id).await.is_ok());
    // Reconstruct release 2, then prove conflicting release 3 DDL is atomic.
    sqlx::raw_sql("DROP FUNCTION identity.claim_outbox(uuid,integer); DROP FUNCTION identity.release_outbox(uuid,uuid,bigint,integer); DROP FUNCTION identity.complete_outbox(uuid,uuid,bigint,bigint); DROP TABLE identity.event_outbox; ALTER TABLE r_suite.organization_identity DROP CONSTRAINT organization_identity_organization_id_key; DELETE FROM r_suite.schema_migrations WHERE application='identity' AND version=3; INSERT INTO identity.settings(key,value) VALUES('preserve','true'); CREATE TABLE identity.event_outbox(conflict int);")
        .execute(&mut conn).await.unwrap();
    sqlx::query("UPDATE identity.organizations SET schema_version=2 WHERE id=$1::uuid")
        .bind(id.to_string())
        .execute(control.pool())
        .await
        .unwrap();
    assert!(TenantDatabase::resolve(catalog.pool(), id).await.is_err());
    assert_eq!(fleet.upgrade(id).await, Err(SchemaError::MigrationFailed));
    let partial: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='r_suite.organization_identity'::regclass AND conname='organization_identity_organization_id_key') OR EXISTS(SELECT 1 FROM r_suite.schema_migrations WHERE application='identity' AND version=3)")
        .fetch_one(&mut conn).await.unwrap();
    assert!(!partial);
    sqlx::query("DROP TABLE identity.event_outbox")
        .execute(&mut conn)
        .await
        .unwrap();
    fleet.upgrade(id).await.unwrap();
    fleet.upgrade(id).await.unwrap();
    let preserved: bool = sqlx::query_scalar(
        "SELECT value='true'::jsonb FROM identity.settings WHERE key='preserve'",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert!(preserved);
    let secure: bool = sqlx::query_scalar("SELECT count(*)=3 AND bool_and(NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog'] AND pg_get_userbyid(p.proowner)='rsuite_provisioner' AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) WHERE grantee=0 AND privilege_type='EXECUTE')) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity' AND p.proname IN ('claim_outbox','release_outbox','complete_outbox')")
        .fetch_one(&mut conn).await.unwrap();
    assert!(secure);
    assert!(TenantDatabase::resolve(catalog.pool(), id).await.is_ok());
    // An older executable cannot downgrade a catalog from a newer release.
    sqlx::query("UPDATE identity.organizations SET schema_version=4 WHERE id=$1::uuid")
        .bind(id.to_string())
        .execute(control.pool())
        .await
        .unwrap();
    assert!(TenantDatabase::resolve(catalog.pool(), id).await.is_err());
    assert_eq!(
        fleet.upgrade(id).await,
        Err(SchemaError::IncompatibleRelease)
    );
    let version: i32 =
        sqlx::query_scalar("SELECT schema_version FROM identity.organizations WHERE id=$1::uuid")
            .bind(id.to_string())
            .fetch_one(catalog.pool())
            .await
            .unwrap();
    assert_eq!(version, 4);
    sqlx::query("UPDATE identity.organizations SET schema_version=3 WHERE id=$1::uuid")
        .bind(id.to_string())
        .execute(control.pool())
        .await
        .unwrap();
    // A competing fleet job cannot pass the catalog-wide admission lock.
    let mut lock = catalog.pool().begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(0x5253554954450002_i64)
        .execute(&mut *lock)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), fleet.upgrade(id))
            .await
            .is_err()
    );
    lock.rollback().await.unwrap();
    fleet.upgrade(id).await.unwrap();
    sqlx::query("INSERT INTO r_suite.schema_migrations(application,version,checksum) VALUES('mail',99,'future')")
        .execute(&mut conn).await.unwrap();
    assert_eq!(fleet.upgrade(id).await, Err(SchemaError::UnknownMigration));
    assert!(TenantDatabase::resolve(catalog.pool(), id).await.is_err());
    sqlx::query("DELETE FROM r_suite.schema_migrations WHERE version=99")
        .execute(&mut conn)
        .await
        .unwrap();
    // A ledger hole must not silently recreate missing historical objects.
    let checksum: String = sqlx::query_scalar("DELETE FROM r_suite.schema_migrations WHERE application='identity' AND version=1 RETURNING checksum")
        .fetch_one(&mut conn).await.unwrap();
    assert_eq!(fleet.upgrade(id).await, Err(SchemaError::InvalidHistory));
    sqlx::query("INSERT INTO r_suite.schema_migrations(application,version,checksum) VALUES('identity',1,$1)")
        .bind(checksum).execute(&mut conn).await.unwrap();
    fleet.upgrade(id).await.unwrap();
    assert!(TenantDatabase::resolve(catalog.pool(), id).await.is_ok());
}
