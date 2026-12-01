use r_suite_postgres::{migrate_shared, CatalogError, CatalogPool, PoolConfig, WorkerCatalogPool};
use sqlx::{Connection, PgConnection};
use std::env;

#[test]
fn pool_configuration_is_bounded() {
    assert!(PoolConfig::new(0).is_err());
    assert!(PoolConfig::new(65).is_err());
    assert!(PoolConfig::new(1).is_ok());
    assert!(PoolConfig::new(64).is_ok());
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture; CI runs explicitly"]
async fn shared_catalog_migration_and_runtime_permissions() {
    let owner = env::var("R_SUITE_TEST_MIGRATION_URL").unwrap();
    let runtime = env::var("R_SUITE_TEST_CATALOG_URL").unwrap();
    migrate_shared(&owner).await.unwrap();
    migrate_shared(&owner).await.unwrap();
    assert!(migrate_shared(&runtime).await.is_err());
    assert!(CatalogPool::connect(&owner, PoolConfig::new(2).unwrap())
        .await
        .is_err());
    let catalog = CatalogPool::connect(&runtime, PoolConfig::new(2).unwrap())
        .await
        .unwrap();
    let pool = catalog.pool();
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(name, "r_suite_shared");
    sqlx::query("INSERT INTO identity.organizations (id, slug, display_name) VALUES ('00000000-0000-4000-8000-000000000001', 'acme', 'Acme')")
        .execute(pool).await.unwrap();
    let state: (String, String) = sqlx::query_as("SELECT lifecycle_state, provisioning_state FROM identity.organizations WHERE slug = 'acme'")
        .fetch_one(pool).await.unwrap();
    assert_eq!(state, ("pending".into(), "pending".into()));
    for query in [
        "INSERT INTO identity.organizations (id, slug, display_name) VALUES ('00000000-0000-4000-8000-000000000002', 'acme', 'Duplicate')",
        "INSERT INTO identity.organizations (id, slug, display_name) VALUES ('00000000-0000-4000-8000-000000000003', 'INVALID!', 'Invalid')",
        "INSERT INTO identity.organizations (id, slug, display_name) VALUES ('00000000-0000-4000-8000-000000000004', 'blank', '   ')",
        "UPDATE identity.organizations SET lifecycle_state = 'invalid' WHERE slug = 'acme'",
        "UPDATE identity.organizations SET id = '00000000-0000-4000-8000-000000000009' WHERE slug = 'acme'",
        "DELETE FROM identity.organizations WHERE slug = 'acme'",
        "CREATE TABLE identity.forbidden (id integer)",
        "DROP TABLE identity.organizations",
        "SELECT * FROM public._sqlx_migrations",
        "CREATE DATABASE forbidden_catalog",
    ] {
        assert!(sqlx::query(query).execute(pool).await.is_err(), "{query}");
    }
    let mut conn = PgConnection::connect(&runtime).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query(
        "UPDATE identity.organizations SET display_name = 'Uncommitted' WHERE slug = 'acme'",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    catalog.pool().close().await;
    let reopened = CatalogPool::connect(&runtime, PoolConfig::new(1).unwrap())
        .await
        .unwrap();
    let display: String =
        sqlx::query_scalar("SELECT display_name FROM identity.organizations WHERE slug = 'acme'")
            .fetch_one(reopened.pool())
            .await
            .unwrap();
    assert_eq!(display, "Acme");
    reopened.pool().close().await;
    assert!(
        CatalogPool::connect("not a database URL", PoolConfig::new(1).unwrap())
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture after restart"]
async fn persisted_after_restart() {
    let owner = env::var("R_SUITE_TEST_MIGRATION_URL").unwrap();
    let runtime = env::var("R_SUITE_TEST_CATALOG_URL").unwrap();
    migrate_shared(&owner).await.unwrap();
    let catalog = CatalogPool::connect(&runtime, PoolConfig::new(1).unwrap())
        .await
        .unwrap();
    let display: String =
        sqlx::query_scalar("SELECT display_name FROM identity.organizations WHERE slug = 'acme'")
            .fetch_one(catalog.pool())
            .await
            .unwrap();
    assert_eq!(display, "Acme");
    catalog.pool().close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL bootstrap fixture"]
async fn catalog_rejects_role_and_ownership_drift() {
    let owner = env::var("R_SUITE_TEST_MIGRATION_URL").unwrap();
    let runtime = env::var("R_SUITE_TEST_CATALOG_URL").unwrap();
    let bootstrap = env::var("R_SUITE_TEST_BOOTSTRAP_URL").unwrap();
    let mut admin = PgConnection::connect(&bootstrap).await.unwrap();
    let config = PoolConfig::new(1).unwrap();
    let cases = [
        (
            "GRANT pg_read_all_data TO rsuite_catalog_runtime",
            "REVOKE pg_read_all_data FROM rsuite_catalog_runtime",
        ),
        (
            "ALTER ROLE rsuite_catalog_runtime NOINHERIT; GRANT pg_read_all_data TO rsuite_catalog_runtime",
            "REVOKE pg_read_all_data FROM rsuite_catalog_runtime; ALTER ROLE rsuite_catalog_runtime INHERIT",
        ),
        (
            "GRANT CREATE ON DATABASE r_suite_shared TO rsuite_catalog_runtime",
            "REVOKE CREATE ON DATABASE r_suite_shared FROM rsuite_catalog_runtime",
        ),
        (
            "GRANT TEMP ON DATABASE r_suite_shared TO rsuite_catalog_runtime",
            "REVOKE TEMP ON DATABASE r_suite_shared FROM rsuite_catalog_runtime",
        ),
        (
            "GRANT CONNECT ON DATABASE r_suite_shared TO rsuite_catalog_runtime WITH GRANT OPTION",
            "REVOKE GRANT OPTION FOR CONNECT ON DATABASE r_suite_shared FROM rsuite_catalog_runtime",
        ),
        (
            "GRANT CREATE ON SCHEMA identity TO rsuite_catalog_runtime",
            "REVOKE CREATE ON SCHEMA identity FROM rsuite_catalog_runtime",
        ),
        (
            "CREATE SCHEMA role_drift_probe AUTHORIZATION rsuite_catalog_runtime",
            "DROP SCHEMA role_drift_probe",
        ),
        (
            "CREATE TABLE identity.role_drift_probe (id int); ALTER TABLE identity.role_drift_probe OWNER TO rsuite_catalog_runtime",
            "DROP TABLE identity.role_drift_probe",
        ),
        (
            "ALTER DATABASE r_suite_shared OWNER TO postgres",
            "ALTER DATABASE r_suite_shared OWNER TO rsuite_catalog_owner",
        ),
    ];
    for (introduce, restore) in cases {
        sqlx::raw_sql(introduce).execute(&mut admin).await.unwrap();
        let result = CatalogPool::connect(&runtime, config).await;
        sqlx::raw_sql(restore).execute(&mut admin).await.unwrap();
        let rejected = match result {
            Err(CatalogError::WrongIdentity) => true,
            Ok(pool) => {
                pool.pool().close().await;
                false
            }
            Err(_) => false,
        };
        assert!(
            rejected,
            "catalog accepted drift or returned wrong error: {introduce}"
        );
        let healthy = CatalogPool::connect(&runtime, config).await.unwrap();
        healthy.pool().close().await;
    }

    sqlx::query("GRANT pg_read_all_data TO rsuite_catalog_owner")
        .execute(&mut admin)
        .await
        .unwrap();
    let migration = migrate_shared(&owner).await;
    sqlx::query("REVOKE pg_read_all_data FROM rsuite_catalog_owner")
        .execute(&mut admin)
        .await
        .unwrap();
    assert_eq!(migration, Err(CatalogError::WrongIdentity));
    migrate_shared(&owner).await.unwrap();

    let worker = env::var("R_SUITE_TEST_WORKER_CATALOG_URL").unwrap();
    sqlx::query("GRANT pg_read_all_data TO rsuite_catalog_worker")
        .execute(&mut admin)
        .await
        .unwrap();
    let result = WorkerCatalogPool::connect(&worker, config).await;
    sqlx::query("REVOKE pg_read_all_data FROM rsuite_catalog_worker")
        .execute(&mut admin)
        .await
        .unwrap();
    assert!(matches!(result, Err(CatalogError::WrongIdentity)));
    let healthy = WorkerCatalogPool::connect(&worker, config).await.unwrap();
    healthy.pool().close().await;
    admin.close().await.unwrap();
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn worker_catalog_permissions_are_separate() {
    let runtime = env::var("R_SUITE_TEST_CATALOG_URL").unwrap();
    let worker = env::var("R_SUITE_TEST_WORKER_CATALOG_URL").unwrap();
    let config = PoolConfig::new(1).unwrap();
    let runtime_pool = CatalogPool::connect(&runtime, config).await.unwrap();
    let worker_conn = PgConnection::connect(&worker).await;
    assert!(worker_conn.is_ok(), "dedicated worker login must connect");
    let mut worker_conn = worker_conn.unwrap();
    for query in [
        "INSERT INTO identity.provisioning_attempts(organization_id,outcome) SELECT id,'ready' FROM identity.organizations WHERE false",
        "INSERT INTO identity.schema_upgrade_attempts(organization_id,target_version,outcome) SELECT id,2,'ready' FROM identity.organizations WHERE false",
        "INSERT INTO identity.provisioning_schedule(organization_id,attempts,last_result) SELECT id,1,'ready' FROM identity.organizations WHERE false",
        "UPDATE identity.provisioning_schedule SET attempts=1 WHERE false",
        "UPDATE identity.provisioning_attempts SET outcome='ready' WHERE false",
        "UPDATE identity.schema_upgrade_attempts SET outcome='ready' WHERE false",
    ] {
        let result = sqlx::query(query).execute(runtime_pool.pool()).await;
        assert!(
            matches!(result, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501")),
            "runtime must lack write privilege: {query}"
        );
    }
    for query in [
        "SELECT * FROM identity.password_credentials WHERE false",
        "SELECT * FROM identity.sessions WHERE false",
        "SELECT * FROM identity.recovery_challenges WHERE false",
        "SELECT * FROM identity.principals WHERE false",
        "INSERT INTO identity.organizations(id,slug,display_name) SELECT id,slug,display_name FROM identity.organizations WHERE false",
        "UPDATE identity.organizations SET lifecycle_state='active' WHERE false",
        "INSERT INTO subscriptions.organization_subscriptions SELECT * FROM subscriptions.organization_subscriptions WHERE false",
        "UPDATE subscriptions.product_plans SET available=false WHERE false",
    ] {
        let result = sqlx::query(query).execute(&mut worker_conn).await;
        assert!(
            matches!(result, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501")),
            "worker must lack unrelated privilege: {query}"
        );
    }
    for query in [
        "SELECT * FROM identity.provisioning_attempts WHERE false",
        "SELECT * FROM identity.schema_upgrade_attempts WHERE false",
        "SELECT * FROM identity.provisioning_schedule WHERE false",
    ] {
        sqlx::query(query)
            .execute(runtime_pool.pool())
            .await
            .unwrap();
    }
    worker_conn.close().await.unwrap();
    runtime_pool.pool().close().await;
    assert!(CatalogPool::connect(&worker, config).await.is_err());
    assert!(WorkerCatalogPool::connect(&runtime, config).await.is_err());
    let dedicated = WorkerCatalogPool::connect(&worker, config).await.unwrap();
    dedicated.pool().close().await;
}
