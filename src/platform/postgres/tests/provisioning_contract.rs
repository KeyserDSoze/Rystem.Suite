use r_i_domain::OrganizationId;
use r_suite_postgres::provisioning::{
    DatabaseNames, Provisioner, ProvisioningError, TenantDatabase,
};
use sqlx::{postgres::PgConnectOptions, Connection, PgConnection};
use std::str::FromStr;

fn id(n: u8) -> OrganizationId {
    OrganizationId::from_bytes([n; 16]).unwrap()
}

#[test]
fn names_are_derived_only_from_immutable_id() {
    let names = DatabaseNames::new(id(1));
    assert_eq!(names.database(), "rs_org_01010101010101010101010101010101");
    assert_eq!(
        names.runtime_role(),
        "rs_app_01010101010101010101010101010101"
    );
    assert_ne!(names.database(), DatabaseNames::new(id(2)).database());
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn two_organizations_retry_and_isolate() {
    // Fixture-only lifecycle transitions; runtime access is tested separately.
    let lifecycle_owner = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
        .await
        .unwrap();
    let catalog = r_suite_postgres::CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        r_suite_postgres::PoolConfig::new(2).unwrap(),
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
    let a = id(2);
    let b = id(3);
    let unknown = id(4);
    let secret_a = "fixture-secret-A-012345678901234567890123456789";
    let secret_b = "fixture-secret-B-012345678901234567890123456789";
    for (org, slug) in [(a, "tenant-a"), (b, "tenant-b")] {
        sqlx::query(
            "INSERT INTO identity.organizations (id, slug, display_name) VALUES ($1::uuid, $2, $2)",
        )
        .bind(org.to_string())
        .bind(slug)
        .execute(catalog.pool())
        .await
        .unwrap();
    }
    assert!(worker.provision(unknown, secret_a).await.is_err());
    assert!(worker.provision(a, "weak").await.is_err());
    // Simulate a crash after the worker created an empty database but before catalog commit.
    let mut conn = PgConnection::connect_with(&admin).await.unwrap();
    let names = DatabaseNames::new(a);
    sqlx::query(&format!(
        "CREATE DATABASE {} WITH ALLOW_CONNECTIONS false",
        names.database()
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    let ta = worker.provision(a, secret_a).await.unwrap();
    let unavailable = Provisioner::new(control.pool().clone(), admin.clone().port(1));
    assert!(unavailable.provision(b, secret_b).await.is_err());
    let failed: String = sqlx::query_scalar(
        "SELECT provisioning_state FROM identity.organizations WHERE id=$1::uuid",
    )
    .bind(b.to_string())
    .fetch_one(catalog.pool())
    .await
    .unwrap();
    assert_eq!(failed, "failed");
    let tb = worker.provision(b, secret_b).await.unwrap();
    worker.provision(a, secret_a).await.unwrap();
    assert!(worker.provision(a, secret_b).await.is_err());
    assert!(TenantDatabase::resolve(catalog.pool(), a).await.is_err());
    for org in [a, b] {
        sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
            .bind(org.to_string())
            .execute(&lifecycle_owner)
            .await
            .unwrap();
    }
    let pa = ta.connect(admin.clone(), secret_a, 1).await.unwrap();
    let pb = tb.connect(admin.clone(), secret_b, 1).await.unwrap();
    let identity_a: String =
        sqlx::query_scalar("SELECT organization_id::text FROM r_suite.organization_identity")
            .fetch_one(&pa)
            .await
            .unwrap();
    assert_eq!(identity_a, a.to_string());
    let identity_b: String =
        sqlx::query_scalar("SELECT organization_id::text FROM r_suite.organization_identity")
            .fetch_one(&pb)
            .await
            .unwrap();
    assert_eq!(identity_b, b.to_string());
    assert!(TenantDatabase::resolve(catalog.pool(), unknown)
        .await
        .is_err());
    assert!(tb.connect(admin.clone(), secret_a, 1).await.is_err());
    let cross = admin
        .clone()
        .database(DatabaseNames::new(b).database())
        .username(DatabaseNames::new(a).runtime_role())
        .password(secret_a);
    assert!(PgConnection::connect_with(&cross).await.is_err());
    assert!(sqlx::query("CREATE TABLE public.forbidden (id int)")
        .execute(&pa)
        .await
        .is_err());
    assert!(sqlx::query("DELETE FROM r_suite.organization_identity")
        .execute(&pa)
        .await
        .is_err());
    pa.close().await;
    pb.close().await;
    // Introduce one drift at a time using only the isolated fixture owner.
    // Restore it before asserting so the RED run leaves no extra privilege.
    let mut conn = PgConnection::connect_with(&admin.clone().database(names.database()))
        .await
        .unwrap();
    let role = names.runtime_role();
    let database = names.database();
    for (grant, revoke) in [
        (
            format!("GRANT CREATE ON DATABASE {database} TO {role}"),
            format!("REVOKE CREATE ON DATABASE {database} FROM {role}"),
        ),
        (
            format!("GRANT TEMP ON DATABASE {database} TO {role}"),
            format!("REVOKE TEMP ON DATABASE {database} FROM {role}"),
        ),
        (
            format!("GRANT CONNECT ON DATABASE {database} TO {role} WITH GRANT OPTION"),
            format!("REVOKE GRANT OPTION FOR CONNECT ON DATABASE {database} FROM {role}"),
        ),
        (
            format!("GRANT CREATE ON SCHEMA r_suite TO {role}"),
            format!("REVOKE CREATE ON SCHEMA r_suite FROM {role}"),
        ),
        (
            format!("GRANT USAGE ON SCHEMA r_suite TO {role} WITH GRANT OPTION"),
            format!("REVOKE GRANT OPTION FOR USAGE ON SCHEMA r_suite FROM {role}"),
        ),
        (
            format!("ALTER ROLE {role} INHERIT"),
            format!("ALTER ROLE {role} NOINHERIT"),
        ),
    ] {
        sqlx::query(&grant).execute(&mut conn).await.unwrap();
        let rejected = match ta.connect(admin.clone(), secret_a, 1).await {
            Err(ProvisioningError::IdentityMismatch) => true,
            Ok(pool) => {
                pool.close().await;
                false
            }
            Err(_) => false,
        };
        let retry = worker.provision(a, secret_a).await;
        sqlx::query(&revoke).execute(&mut conn).await.unwrap();
        assert!(rejected, "legacy runtime accepted drift: {grant}");
        assert!(
            matches!(retry, Err(ProvisioningError::IdentityMismatch)),
            "ready provisioning retry accepted drift: {grant}"
        );
        ta.connect(admin.clone(), secret_a, 1)
            .await
            .unwrap()
            .close()
            .await;
    }
    conn.close().await.unwrap();
    tb.connect(admin.clone(), secret_b, 1)
        .await
        .unwrap()
        .close()
        .await;
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
        .bind(a.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert!(TenantDatabase::resolve(catalog.pool(), a).await.is_err());
    assert!(worker.provision(a, secret_a).await.is_err());
    assert!(ta.connect(admin.clone(), secret_a, 1).await.is_err());
    let outcomes: Vec<String> = sqlx::query_scalar("SELECT outcome FROM identity.provisioning_attempts WHERE organization_id=$1::uuid ORDER BY id")
        .bind(b.to_string()).fetch_all(catalog.pool()).await.unwrap();
    assert_eq!(outcomes, ["failed", "ready"]);
}
