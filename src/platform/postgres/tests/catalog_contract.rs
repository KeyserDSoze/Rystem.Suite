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
        "UPDATE identity.provisioning_schedule SET organization_id=organization_id WHERE false",
        "UPDATE identity.provisioning_schedule SET organization_id=organization_id,attempts=1 WHERE false",
        "INSERT INTO identity.provisioning_schedule(organization_id,attempts,last_result,updated_at) SELECT id,1,'ready',now() FROM identity.organizations WHERE false",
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

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn organization_readiness_is_worker_owned() {
    use r_i_domain::OrganizationId;
    use r_suite_postgres::{provisioning::TenantDatabase, schemas::CURRENT_VERSION};

    let config = PoolConfig::new(1).unwrap();
    let runtime = CatalogPool::connect(&env::var("R_SUITE_TEST_CATALOG_URL").unwrap(), config)
        .await
        .unwrap();
    let worker = WorkerCatalogPool::connect(
        &env::var("R_SUITE_TEST_WORKER_CATALOG_URL").unwrap(),
        config,
    )
    .await
    .unwrap();
    // Use the existing pending organization from the catalog migration test.
    let id = "00000000-0000-4000-8000-000000000001";
    let org =
        OrganizationId::from_bytes([0, 0, 0, 0, 0, 0, 64, 0, 128, 0, 0, 0, 0, 0, 0, 1]).unwrap();
    let mut conn = runtime.pool().acquire().await.unwrap();
    let before: (String, String, i32, String) = sqlx::query_as(
        "SELECT lifecycle_state,provisioning_state,schema_version,schema_last_result
         FROM identity.organizations WHERE id=$1::uuid",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(
        before,
        ("pending".into(), "pending".into(), 0, "pending".into())
    );

    // Each probe uses the same already-open runtime connection, with rollback
    // even on the RED implementation so no forged state survives the test.
    for query in [
        "UPDATE identity.organizations SET provisioning_state='ready' WHERE id=$1::uuid",
        "UPDATE identity.organizations SET schema_version=2 WHERE id=$1::uuid",
        "UPDATE identity.organizations SET schema_last_result='ready' WHERE id=$1::uuid",
        "UPDATE identity.organizations SET lifecycle_state='archived' WHERE id=$1::uuid",
        "INSERT INTO identity.organizations(id,slug,display_name,lifecycle_state) SELECT id,'readiness-probe','Probe','pending' FROM identity.organizations WHERE id=$1::uuid AND false",
        "UPDATE identity.organizations SET lifecycle_state='active',provisioning_state='ready',schema_version=2,schema_last_result='ready' WHERE id=$1::uuid",
        "INSERT INTO identity.organizations(id,slug,display_name,provisioning_state) SELECT id,'readiness-probe','Probe','ready' FROM identity.organizations WHERE id=$1::uuid AND false",
        "INSERT INTO identity.organizations(id,slug,display_name,schema_version) SELECT id,'readiness-probe','Probe',2 FROM identity.organizations WHERE id=$1::uuid AND false",
        "INSERT INTO identity.organizations(id,slug,display_name,schema_last_result) SELECT id,'readiness-probe','Probe','ready' FROM identity.organizations WHERE id=$1::uuid AND false",
    ] {
        let mut tx = conn.begin().await.unwrap();
        let result = sqlx::query(query).bind(id).execute(&mut *tx).await;
        tx.rollback().await.unwrap();
        assert!(
            matches!(result, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501")),
            "runtime must lack readiness write privilege: {query}"
        );
    }
    let after: (String, String, i32, String) = sqlx::query_as(
        "SELECT lifecycle_state,provisioning_state,schema_version,schema_last_result
         FROM identity.organizations WHERE id=$1::uuid",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(after, before);
    // The catalog must enforce the graph even for trusted owner maintenance.
    let mut lifecycle_owner =
        PgConnection::connect(&env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
            .await
            .unwrap();
    for state in ["active", "suspended"] {
        let mut tx = lifecycle_owner.begin().await.unwrap();
        let result =
            sqlx::query("UPDATE identity.organizations SET lifecycle_state=$2 WHERE id=$1::uuid")
                .bind(id)
                .bind(state)
                .execute(&mut *tx)
                .await;
        tx.rollback().await.unwrap();
        assert!(
            matches!(result, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("23514")),
            "unready pending organization must not become {state}"
        );
    }
    let mut tx = conn.begin().await.unwrap();
    assert_eq!(
        sqlx::query("UPDATE identity.organizations SET display_name='Probe' WHERE id=$1::uuid")
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap()
            .rows_affected(),
        1
    );
    tx.rollback().await.unwrap();
    drop(conn);
    assert!(matches!(
        TenantDatabase::resolve(runtime.pool(), org).await,
        Err(r_suite_postgres::provisioning::ProvisioningError::NotRoutable)
    ));

    let mut tx = worker.pool().begin().await.unwrap();
    assert_eq!(
        sqlx::query("UPDATE identity.organizations SET provisioning_state='ready',schema_version=$2,schema_last_result='ready' WHERE id=$1::uuid")
            .bind(id).bind(CURRENT_VERSION).execute(&mut *tx).await.unwrap().rows_affected(),
        1
    );
    let ready: (String, i32, String) = sqlx::query_as(
        "SELECT provisioning_state,schema_version,schema_last_result FROM identity.organizations WHERE id=$1::uuid",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(ready, ("ready".into(), CURRENT_VERSION, "ready".into()));
    tx.commit().await.unwrap();

    // Fixture readiness was seeded by the control plane. Owner-only setup
    // exercises the graph; authenticated runtime commands are tested separately.
    let mut tx = lifecycle_owner.begin().await.unwrap();
    for (from, to, allowed) in [
        ("pending", "active", true),
        ("active", "pending", false),
        ("active", "archived", false),
        ("active", "suspended", true),
        ("suspended", "pending", false),
        ("suspended", "active", true),
        ("active", "active", true),
        ("active", "suspended", true),
        ("suspended", "archived", true),
        ("archived", "active", false),
        ("archived", "pending", false),
        ("archived", "suspended", false),
    ] {
        let mut savepoint = sqlx::Acquire::begin(&mut tx).await.unwrap();
        let result = sqlx::query(
            "UPDATE identity.organizations SET lifecycle_state=$3
             WHERE id=$1::uuid AND lifecycle_state=$2",
        )
        .bind(id)
        .bind(from)
        .bind(to)
        .execute(&mut *savepoint)
        .await;
        if allowed {
            assert_eq!(result.unwrap().rows_affected(), 1);
            savepoint.commit().await.unwrap();
        } else {
            savepoint.rollback().await.unwrap();
            assert!(
                matches!(result, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("23514")),
                "invalid lifecycle edge {from} -> {to}"
            );
        }
    }
    tx.rollback().await.unwrap();
    // Restore the original fixture readiness for subsequent contracts.
    sqlx::query("UPDATE identity.organizations SET provisioning_state='pending',schema_version=0,schema_last_result='pending' WHERE id=$1::uuid")
        .bind(id).execute(worker.pool()).await.unwrap();
    for query in [
        "UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid",
        "UPDATE identity.organizations SET display_name='Probe' WHERE id=$1::uuid",
        "UPDATE identity.organizations SET slug='readiness-probe' WHERE id=$1::uuid",
    ] {
        let result = sqlx::query(query).bind(id).execute(worker.pool()).await;
        assert!(
            matches!(result, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501")),
            "worker must lack metadata/lifecycle write privilege: {query}"
        );
    }
    runtime.pool().close().await;
    worker.pool().close().await;
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn subscription_transitions_are_role_scoped() {
    let runtime = CatalogPool::connect(
        &env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(1).unwrap(),
    )
    .await
    .unwrap();
    let worker = WorkerCatalogPool::connect(
        &env::var("R_SUITE_TEST_WORKER_CATALOG_URL").unwrap(),
        PoolConfig::new(1).unwrap(),
    )
    .await
    .unwrap();
    // Existing pending fixture organization; keep this product disabled at the
    // end so the subsequent real worker tests cannot pick it up.
    let id = "00000000-0000-4000-8000-000000000001";
    sqlx::query("INSERT INTO subscriptions.organization_subscriptions(organization_id,product,plan_key,plan_version,price_minor,currency,billing_status,state,last_result,next_attempt_at) VALUES($1::uuid,'identity','free',1,0,'EUR','approved_free','pending','requested',now())")
        .bind(id).execute(runtime.pool()).await.unwrap();

    let runtime_denied = [
        "INSERT INTO subscriptions.organization_subscriptions(organization_id,product,plan_key,plan_version,price_minor,currency,billing_status,state,last_result) VALUES($1::uuid,'drive','free',1,0,'EUR','approved_free','active','ready')",
        "INSERT INTO subscriptions.organization_subscriptions(organization_id,product,plan_key,plan_version,price_minor,currency,billing_status,state,last_result) VALUES($1::uuid,'connect','free',1,0,'EUR','approved_free','disabled','disabled')",
        "UPDATE subscriptions.organization_subscriptions SET state='active',last_result='ready',next_attempt_at=NULL WHERE organization_id=$1::uuid AND product='identity'",
        "UPDATE subscriptions.organization_subscriptions SET attempts=1,last_result='secret_unavailable' WHERE organization_id=$1::uuid AND product='identity'",
        "UPDATE subscriptions.organization_subscriptions SET next_attempt_at=now()+interval '1 day' WHERE organization_id=$1::uuid AND product='identity'",
        "INSERT INTO subscriptions.activation_events(organization_id,product,event,source) VALUES($1::uuid,'identity','activated','worker')",
        "INSERT INTO subscriptions.activation_events(organization_id,product,event,source,actor_id) VALUES($1::uuid,'identity','retry','platform_admin','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')",
    ];
    let worker_denied = [
        "UPDATE subscriptions.organization_subscriptions SET state='disabled',last_result='disabled',next_attempt_at=NULL WHERE organization_id=$1::uuid AND product='identity'",
        "UPDATE subscriptions.organization_subscriptions SET state='active',last_result='ready',next_attempt_at=NULL WHERE organization_id=$1::uuid AND product='identity'",
        "INSERT INTO subscriptions.activation_events(organization_id,product,event,source,actor_id) VALUES($1::uuid,'identity','disabled','platform_admin','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')",
        "INSERT INTO subscriptions.activation_events(organization_id,product,event,source) VALUES($1::uuid,'identity','requested','worker')",
    ];
    for (pool, queries) in [
        (runtime.pool(), runtime_denied.as_slice()),
        (worker.pool(), worker_denied.as_slice()),
    ] {
        for query in queries {
            let mut tx = pool.begin().await.unwrap();
            let result = sqlx::query(query).bind(id).execute(&mut *tx).await;
            tx.rollback().await.unwrap();
            assert!(
                matches!(result, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501")),
                "subscription role must reject: {query}"
            );
        }
    }
    let state: (String, String, i32) = sqlx::query_as(
        "SELECT state,last_result,attempts FROM subscriptions.organization_subscriptions WHERE organization_id=$1::uuid AND product='identity'",
    )
    .bind(id)
    .fetch_one(runtime.pool())
    .await
    .unwrap();
    assert_eq!(state, ("pending".into(), "requested".into(), 0));

    sqlx::query("UPDATE subscriptions.organization_subscriptions SET attempts=1,state='active',last_result='ready',next_attempt_at=NULL WHERE organization_id=$1::uuid AND product='identity'")
        .bind(id).execute(worker.pool()).await.unwrap();
    sqlx::query("INSERT INTO subscriptions.activation_events(organization_id,product,event,source) VALUES($1::uuid,'identity','activated','worker')")
        .bind(id).execute(worker.pool()).await.unwrap();
    sqlx::query("UPDATE subscriptions.organization_subscriptions SET seat_limit=3 WHERE organization_id=$1::uuid AND product='identity'")
        .bind(id).execute(runtime.pool()).await.unwrap();
    sqlx::query("UPDATE subscriptions.organization_subscriptions SET state='disabled',last_result='disabled',next_attempt_at=NULL WHERE organization_id=$1::uuid AND product='identity'")
        .bind(id).execute(runtime.pool()).await.unwrap();
    let denied = sqlx::query("UPDATE subscriptions.organization_subscriptions SET state='pending',last_result='requested',attempts=0,next_attempt_at=now() WHERE organization_id=$1::uuid AND product='identity'")
        .bind(id).execute(worker.pool()).await;
    assert!(
        matches!(denied, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501"))
    );
    let state: (String, String, i32, Option<i32>) = sqlx::query_as(
        "SELECT state,last_result,attempts,seat_limit FROM subscriptions.organization_subscriptions WHERE organization_id=$1::uuid AND product='identity'",
    )
    .bind(id)
    .fetch_one(runtime.pool())
    .await
    .unwrap();
    assert_eq!(state, ("disabled".into(), "disabled".into(), 1, Some(3)));
    runtime.pool().close().await;
    worker.pool().close().await;
}
