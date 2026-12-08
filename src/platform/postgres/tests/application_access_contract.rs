use r_i_domain::OrganizationId;
use r_suite_postgres::{
    application_access::{AccessError, Application, ApplicationAccess, ApplicationRouter},
    provisioning::{DatabaseNames, Provisioner, ProvisioningError},
    CatalogPool, PoolConfig,
};
use sqlx::{postgres::PgConnectOptions, Connection, PgConnection};
use std::str::FromStr;

// ACL fixture isolates database-role tests from subscription reconciliation.
// The subscription contract exercises the actual activation worker.
async fn entitlement_fixture(
    catalog: &CatalogPool,
    control: &r_suite_postgres::WorkerCatalogPool,
    id: OrganizationId,
    app: Application,
) {
    sqlx::query("INSERT INTO subscriptions.organization_subscriptions(organization_id,product,plan_key,plan_version,price_minor,currency,billing_status,state,last_result,next_attempt_at) VALUES($1::uuid,$2,'free',1,0,'EUR','approved_free','pending','requested',now())")
        .bind(id.to_string())
        .bind(app.schema())
        .execute(catalog.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE subscriptions.organization_subscriptions SET state='active',last_result='ready',attempts=1,next_attempt_at=NULL WHERE organization_id=$1::uuid AND product=$2")
        .bind(id.to_string()).bind(app.schema()).execute(control.pool()).await.unwrap();
}

// A fixture-only owner operation must commit the DDL but not the temporary
// SET membership or CREATE privilege. The original bootstrap-granted ADMIN
// membership is separate from the provisioner's own SET-only grant.
async fn change_outbox_routine(conn: &mut PgConnection, executor: &str, statement: &str) {
    let mut tx = conn.begin().await.unwrap();
    sqlx::query(&format!(
        "GRANT {executor} TO rsuite_provisioner WITH SET TRUE, INHERIT FALSE, ADMIN FALSE"
    ))
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(&format!("GRANT CREATE ON SCHEMA identity TO {executor}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(&format!("SET LOCAL ROLE {executor}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(statement).execute(&mut *tx).await.unwrap();
    sqlx::query("RESET ROLE").execute(&mut *tx).await.unwrap();
    sqlx::query(&format!("REVOKE CREATE ON SCHEMA identity FROM {executor}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(&format!(
        "REVOKE {executor} FROM rsuite_provisioner GRANTED BY rsuite_provisioner"
    ))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

#[test]
fn application_role_names_are_fixed_and_tenant_scoped() {
    let a = OrganizationId::from_bytes([81; 16]).unwrap();
    let b = OrganizationId::from_bytes([82; 16]).unwrap();
    assert_eq!(Application::Identity.schema(), "identity");
    assert_eq!(Application::Mail.schema(), "mail");
    assert_eq!(Application::Drive.schema(), "drive");
    assert_eq!(Application::Connect.schema(), "connect");
    assert_eq!(
        Application::Identity.role(a),
        "rs_ri_51515151515151515151515151515151"
    );
    assert_ne!(Application::Identity.role(a), Application::Mail.role(a));
    assert_ne!(Application::Identity.role(a), Application::Identity.role(b));
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn application_roles_isolate_schemas_and_organizations() {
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
    let a = OrganizationId::from_bytes([81; 16]).unwrap();
    let b = OrganizationId::from_bytes([82; 16]).unwrap();
    let base = "base-fixture-secret-012345678901234567890";
    let ri = "identity-fixture-secret-012345678901234567890";
    let re = "mail-fixture-secret-012345678901234567890";
    let rd = "drive-fixture-secret-012345678901234567890";
    let rc = "connect-fixture-secret-012345678901234567890";
    let provisioner = Provisioner::new(control.pool().clone(), admin.clone());
    for (id, slug) in [(a, "access-a"), (b, "access-b")] {
        sqlx::query(
            "INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,$2,$2)",
        )
        .bind(id.to_string())
        .bind(slug)
        .execute(catalog.pool())
        .await
        .unwrap();
        provisioner.provision(id, base).await.unwrap();
        sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
            .bind(id.to_string())
            .execute(&lifecycle_owner)
            .await
            .unwrap();
    }
    let access = ApplicationAccess::new(control.pool().clone(), admin.clone());
    let router = ApplicationRouter::new(catalog.pool().clone(), admin.clone());
    for (app, secret) in [
        (Application::Identity, ri),
        (Application::Mail, re),
        (Application::Drive, rd),
        (Application::Connect, rc),
    ] {
        access.enroll(a, app, secret).await.unwrap();
        access.enroll(a, app, secret).await.unwrap();
        entitlement_fixture(&catalog, &control, a, app).await;
        let pool = router.connect(a, app, secret, 1).await.unwrap();
        let db: String = sqlx::query_scalar("SELECT current_database()::text")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(db, DatabaseNames::new(a).database());
        for other in [
            Application::Identity,
            Application::Mail,
            Application::Drive,
            Application::Connect,
        ] {
            let allowed: bool =
                sqlx::query_scalar("SELECT has_schema_privilege(current_user,$1,'USAGE')")
                    .bind(other.schema())
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(allowed, app == other);
        }
        assert!(
            sqlx::query(&format!("CREATE TABLE {}.forbidden(id int)", app.schema()))
                .execute(&pool)
                .await
                .is_err()
        );
        assert!(sqlx::query("SELECT * FROM r_suite.schema_migrations")
            .execute(&pool)
            .await
            .is_err());
        assert!(
            sqlx::query("UPDATE r_suite.organization_identity SET singleton=false")
                .execute(&pool)
                .await
                .is_err()
        );
        // Release 3 installs an owner-only outbox, not new runtime grants.
        for statement in [
            "SELECT * FROM identity.event_outbox",
            "INSERT INTO identity.event_outbox(organization_id,event_id,frame) SELECT organization_id,organization_id,decode('00','hex') FROM r_suite.organization_identity WHERE false",
            "SELECT identity.claim_outbox('00000000-0000-0000-0000-000000000001'::uuid,30)",
        ] {
            let error = sqlx::query(statement).execute(&pool).await.unwrap_err();
            assert_eq!(
                error.as_database_error().unwrap().code().as_deref(),
                Some("42501")
            );
        }
        if matches!(app, Application::Identity | Application::Mail) {
            let own = format!(
                "INSERT INTO {}.settings(key,value) VALUES('test','true'::jsonb)",
                app.schema()
            );
            sqlx::query(&own).execute(&pool).await.unwrap();
            let read = format!(
                "SELECT value::text::boolean FROM {}.settings WHERE key='test'",
                app.schema()
            );
            let value: bool = sqlx::query_scalar(&read).fetch_one(&pool).await.unwrap();
            assert!(value);
            let update = format!(
                "UPDATE {}.settings SET value='false'::jsonb WHERE key='test'",
                app.schema()
            );
            assert_eq!(
                sqlx::query(&update)
                    .execute(&pool)
                    .await
                    .unwrap()
                    .rows_affected(),
                1
            );
            let value: bool = sqlx::query_scalar(&read).fetch_one(&pool).await.unwrap();
            assert!(!value);
            let delete = format!("DELETE FROM {}.settings WHERE key='test'", app.schema());
            assert_eq!(
                sqlx::query(&delete)
                    .execute(&pool)
                    .await
                    .unwrap()
                    .rows_affected(),
                1
            );
            let other = if app == Application::Identity {
                "mail"
            } else {
                "identity"
            };
            assert!(sqlx::query(&format!("SELECT * FROM {other}.settings"))
                .execute(&pool)
                .await
                .is_err());
            assert!(sqlx::query(&format!(
                "INSERT INTO {other}.settings(key,value) VALUES('bad','true'::jsonb)"
            ))
            .execute(&pool)
            .await
            .is_err());
            assert!(sqlx::query(&format!("TRUNCATE {}.settings", app.schema()))
                .execute(&pool)
                .await
                .is_err());
        }
        assert!(sqlx::query("CREATE TEMP TABLE forbidden(id int)")
            .execute(&pool)
            .await
            .is_err());
        let target = if app == Application::Identity {
            Application::Mail
        } else {
            Application::Identity
        };
        assert!(sqlx::query(&format!("SET ROLE {}", target.role(a)))
            .execute(&pool)
            .await
            .is_err());
        pool.close().await;
    }
    assert!(router.connect(a, Application::Mail, ri, 1).await.is_err());
    assert!(access.enroll(a, Application::Identity, re).await.is_err());
    assert!(router
        .connect(b, Application::Identity, ri, 1)
        .await
        .is_err());
    let other_secret = "other-tenant-identity-fixture-012345678901234567890";
    access
        .enroll(b, Application::Identity, other_secret)
        .await
        .unwrap();
    entitlement_fixture(&catalog, &control, b, Application::Identity).await;
    assert!(router
        .connect(b, Application::Identity, ri, 1)
        .await
        .is_err());
    router
        .connect(b, Application::Identity, other_secret, 1)
        .await
        .unwrap()
        .close()
        .await;
    let cross = admin
        .clone()
        .database(DatabaseNames::new(b).database())
        .username(&Application::Identity.role(a))
        .password(ri);
    assert!(PgConnection::connect_with(&cross).await.is_err());
    let mut conn =
        PgConnection::connect_with(&admin.clone().database(DatabaseNames::new(a).database()))
            .await
            .unwrap();
    sqlx::query(&format!(
        "GRANT USAGE ON SCHEMA mail TO {}",
        Application::Identity.role(a)
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    assert!(router
        .connect(a, Application::Identity, ri, 1)
        .await
        .is_err());
    sqlx::query(&format!(
        "REVOKE USAGE ON SCHEMA mail FROM {}",
        Application::Identity.role(a)
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query(&format!(
        "GRANT SELECT ON mail.settings TO {}",
        Application::Identity.role(a)
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    assert!(router
        .connect(a, Application::Identity, ri, 1)
        .await
        .is_err());
    assert!(access.enroll(a, Application::Identity, ri).await.is_err());
    sqlx::query(&format!(
        "REVOKE SELECT ON mail.settings FROM {}",
        Application::Identity.role(a)
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    router
        .connect(a, Application::Identity, ri, 1)
        .await
        .unwrap()
        .close()
        .await;
    // The owner may have additional private schemas; they are not app grants.
    sqlx::query("CREATE SCHEMA acl_probe")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE acl_probe.probe (id integer)")
        .execute(&mut conn)
        .await
        .unwrap();
    // No application sequences or routines are in the current release allowlist.
    // Functions default to PUBLIC EXECUTE; revoke it before testing explicit drift.
    for ddl in [
        "CREATE SEQUENCE identity.acl_probe_seq",
        "CREATE SEQUENCE acl_probe.probe_seq",
        "CREATE FUNCTION identity.acl_probe_fn() RETURNS integer LANGUAGE sql AS 'SELECT 1'",
        "REVOKE EXECUTE ON FUNCTION identity.acl_probe_fn() FROM PUBLIC",
        "CREATE FUNCTION acl_probe.probe_fn() RETURNS integer LANGUAGE sql AS 'SELECT 1'",
        "REVOKE EXECUTE ON FUNCTION acl_probe.probe_fn() FROM PUBLIC",
    ] {
        sqlx::query(ddl).execute(&mut conn).await.unwrap();
    }
    let role = Application::Identity.role(a);
    for (privilege, object, grantee) in [
        ("USAGE", "SCHEMA acl_probe", role.as_str()),
        ("CREATE", "SCHEMA acl_probe", role.as_str()),
        ("SELECT", "TABLE acl_probe.probe", role.as_str()),
        ("SELECT (id)", "TABLE acl_probe.probe", role.as_str()),
        ("USAGE", "SEQUENCE identity.acl_probe_seq", role.as_str()),
        ("SELECT", "SEQUENCE identity.acl_probe_seq", role.as_str()),
        ("UPDATE", "SEQUENCE acl_probe.probe_seq", role.as_str()),
        ("EXECUTE", "FUNCTION identity.acl_probe_fn()", role.as_str()),
        ("EXECUTE", "FUNCTION identity.acl_probe_fn()", "PUBLIC"),
        ("EXECUTE", "FUNCTION acl_probe.probe_fn()", role.as_str()),
    ] {
        let grant = format!("GRANT {privilege} ON {object} TO {grantee}");
        let revoke = format!("REVOKE {privilege} ON {object} FROM {grantee}");
        sqlx::query(&grant).execute(&mut conn).await.unwrap();
        let rejected = match router.connect(a, Application::Identity, ri, 1).await {
            Err(AccessError::IdentityMismatch) => true,
            Ok(pool) => {
                pool.close().await;
                false
            }
            Err(_) => false,
        };
        let retry = access.enroll(a, Application::Identity, ri).await;
        sqlx::query(&revoke).execute(&mut conn).await.unwrap();
        assert!(rejected, "application router accepted drift: {grant}");
        assert!(
            matches!(retry, Err(AccessError::IdentityMismatch)),
            "enrollment retry accepted drift: {grant}"
        );
        router
            .connect(a, Application::Identity, ri, 1)
            .await
            .unwrap()
            .close()
            .await;
    }
    for ddl in [
        "DROP FUNCTION identity.acl_probe_fn()",
        "DROP FUNCTION acl_probe.probe_fn()",
        "DROP SEQUENCE identity.acl_probe_seq",
        "DROP SEQUENCE acl_probe.probe_seq",
    ] {
        sqlx::query(ddl).execute(&mut conn).await.unwrap();
    }
    sqlx::query("DROP TABLE acl_probe.probe")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query("DROP SCHEMA acl_probe")
        .execute(&mut conn)
        .await
        .unwrap();
    router
        .connect(b, Application::Identity, other_secret, 1)
        .await
        .unwrap()
        .close()
        .await;
    assert!(matches!(
        provisioner.revoke_suspended_access(a).await,
        Err(ProvisioningError::NotRoutable)
    ));
    let unknown = OrganizationId::from_bytes([254; 16]).unwrap();
    assert!(matches!(
        provisioner.revoke_suspended_access(unknown).await,
        Err(ProvisioningError::NotRoutable)
    ));
    // Fixture-only future outbox logins. No production enrollment exists yet.
    let outbox_secret = "outbox-fixture-secret-012345678901234567890";
    let outbox_writer = format!("rs_ow_{}", a.to_string().replace('-', ""));
    let outbox_relay = format!("rs_or_{}", a.to_string().replace('-', ""));
    for role in [&outbox_writer, &outbox_relay] {
        sqlx::query(&format!("CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{outbox_secret}'"))
            .execute(&mut conn).await.unwrap();
        sqlx::query(&format!(
            "GRANT CONNECT ON DATABASE {} TO {role}",
            DatabaseNames::new(a).database()
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    }
    // Verify the exact writer contract before giving any service a pool.
    use r_suite_postgres::outbox_access::verify_writer;
    let writer_options = admin
        .clone()
        .database(DatabaseNames::new(a).database())
        .username(&outbox_writer)
        .password(outbox_secret);
    let mut writer = PgConnection::connect_with(&writer_options).await.unwrap();
    assert_eq!(
        verify_writer(&mut writer, a).await,
        Err(AccessError::IdentityMismatch)
    );
    for ddl in [
        format!("GRANT USAGE ON SCHEMA r_suite,identity TO {outbox_writer}"),
        format!("GRANT SELECT ON r_suite.organization_identity TO {outbox_writer}"),
        format!("GRANT INSERT ON identity.settings TO {outbox_writer}"),
        format!("GRANT INSERT (organization_id,event_id,frame) ON identity.event_outbox TO {outbox_writer}"),
    ] {
        sqlx::query(&ddl).execute(&mut conn).await.unwrap();
    }
    verify_writer(&mut writer, a).await.unwrap();
    assert_eq!(
        verify_writer(&mut writer, b).await,
        Err(AccessError::IdentityMismatch)
    );
    assert_eq!(
        verify_writer(&mut conn, a).await,
        Err(AccessError::IdentityMismatch)
    );
    let mut relay = PgConnection::connect_with(
        &admin
            .clone()
            .database(DatabaseNames::new(a).database())
            .username(&outbox_relay)
            .password(outbox_secret),
    )
    .await
    .unwrap();
    assert_eq!(
        verify_writer(&mut relay, a).await,
        Err(AccessError::IdentityMismatch)
    );
    relay.close().await.unwrap();

    for (privilege, object) in [
        ("INSERT", "TABLE identity.event_outbox"),
        ("SELECT (frame)", "TABLE identity.event_outbox"),
        ("INSERT (generation)", "TABLE identity.event_outbox"),
        ("UPDATE (state)", "TABLE identity.event_outbox"),
        ("SELECT", "TABLE identity.settings"),
        ("EXECUTE", "FUNCTION identity.claim_outbox(uuid,integer)"),
        ("USAGE", "SCHEMA mail"),
    ] {
        sqlx::query(&format!("GRANT {privilege} ON {object} TO {outbox_writer}"))
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            verify_writer(&mut writer, a).await,
            Err(AccessError::IdentityMismatch),
            "unexpected privilege: {privilege} on {object}"
        );
        sqlx::query(&format!(
            "REVOKE {privilege} ON {object} FROM {outbox_writer}"
        ))
        .execute(&mut conn)
        .await
        .unwrap();
        // Table-wide REVOKE also clears the original column INSERT grants.
        if privilege == "INSERT" {
            sqlx::query(&format!("GRANT INSERT (organization_id,event_id,frame) ON identity.event_outbox TO {outbox_writer}"))
                .execute(&mut conn).await.unwrap();
        }
        verify_writer(&mut writer, a).await.unwrap();
    }
    sqlx::query(&format!(
        "GRANT INSERT (frame) ON identity.event_outbox TO {outbox_writer} WITH GRANT OPTION"
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    assert_eq!(
        verify_writer(&mut writer, a).await,
        Err(AccessError::IdentityMismatch)
    );
    sqlx::query(&format!(
        "REVOKE GRANT OPTION FOR INSERT (frame) ON identity.event_outbox FROM {outbox_writer}"
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query(&format!(
        "REVOKE INSERT (frame) ON identity.event_outbox FROM {outbox_writer}"
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    assert_eq!(
        verify_writer(&mut writer, a).await,
        Err(AccessError::IdentityMismatch)
    );
    sqlx::query(&format!(
        "GRANT INSERT (frame) ON identity.event_outbox TO {outbox_writer}"
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    let other_db = DatabaseNames::new(b);
    sqlx::query(&format!(
        "GRANT CONNECT ON DATABASE {} TO {outbox_writer}",
        other_db.database()
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    assert_eq!(
        verify_writer(&mut writer, a).await,
        Err(AccessError::IdentityMismatch)
    );
    sqlx::query(&format!(
        "REVOKE CONNECT ON DATABASE {} FROM {outbox_writer}",
        other_db.database()
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    verify_writer(&mut writer, a).await.unwrap();
    writer.close().await.unwrap();
    // Fixture-only relay executor; transfer ownership through a temporary
    // SET membership and revoke schema CREATE before testing the boundary.
    use r_suite_postgres::outbox_access::verify_relay;
    let executor = format!("rs_ox_{}", a.to_string().replace('-', ""));
    let relay_options = admin
        .clone()
        .database(DatabaseNames::new(a).database())
        .username(&outbox_relay)
        .password(outbox_secret);
    let mut relay = PgConnection::connect_with(&relay_options).await.unwrap();
    assert_eq!(
        verify_relay(&mut relay, a).await,
        Err(AccessError::IdentityMismatch)
    );
    for ddl in [
        format!("GRANT USAGE ON SCHEMA r_suite,identity TO {outbox_relay}"),
        format!("GRANT SELECT ON r_suite.organization_identity TO {outbox_relay}"),
        format!("CREATE ROLE {executor} NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"),
        format!("GRANT USAGE,CREATE ON SCHEMA identity TO {executor}"),
        format!("GRANT SELECT ON identity.event_outbox TO {executor}"),
        format!("GRANT UPDATE (state,due_at,generation,lease_until,broker_sequence,published_at) ON identity.event_outbox TO {executor}"),
    ] {
        sqlx::query(&ddl).execute(&mut conn).await.unwrap();
    }
    let routines = [
        "identity.claim_outbox(uuid,integer)",
        "identity.release_outbox(uuid,uuid,bigint,integer)",
        "identity.complete_outbox(uuid,uuid,bigint,bigint)",
    ];
    for routine in routines {
        sqlx::query(&format!(
            "GRANT EXECUTE ON FUNCTION {routine} TO {outbox_relay}"
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    }
    assert_eq!(
        verify_relay(&mut relay, a).await,
        Err(AccessError::IdentityMismatch)
    );
    // The catalog fixture deliberately removes the bootstrap DSN before
    // this test. Use the existing non-superuser provisioner exclusively.
    let mut ownership = conn.begin().await.unwrap();
    sqlx::query(&format!(
        "GRANT {executor} TO rsuite_provisioner WITH SET TRUE, INHERIT FALSE, ADMIN FALSE"
    ))
    .execute(&mut *ownership)
    .await
    .unwrap();
    for routine in routines {
        sqlx::query(&format!("ALTER FUNCTION {routine} SECURITY DEFINER"))
            .execute(&mut *ownership)
            .await
            .unwrap();
        sqlx::query(&format!("ALTER FUNCTION {routine} OWNER TO {executor}"))
            .execute(&mut *ownership)
            .await
            .unwrap();
    }
    sqlx::query(&format!("REVOKE CREATE ON SCHEMA identity FROM {executor}"))
        .execute(&mut *ownership)
        .await
        .unwrap();
    sqlx::query(&format!(
        "REVOKE {executor} FROM rsuite_provisioner GRANTED BY rsuite_provisioner"
    ))
    .execute(&mut *ownership)
    .await
    .unwrap();
    ownership.commit().await.unwrap();
    // Assert the original ADMIN-only membership survived and no SET grant
    // remains, even if a future verifier accidentally omits this check.
    let membership_safe: bool = sqlx::query_scalar(
        "SELECT count(*)=1 AND bool_and(m.admin_option AND NOT m.set_option AND NOT m.inherit_option)
         FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid
         JOIN pg_roles u ON u.oid=m.member
         WHERE r.rolname=$1 AND u.rolname=current_user",
    )
    .bind(&executor)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert!(membership_safe);
    verify_relay(&mut relay, a).await.unwrap();
    assert_eq!(
        verify_relay(&mut relay, b).await,
        Err(AccessError::IdentityMismatch)
    );
    assert_eq!(
        verify_relay(&mut conn, a).await,
        Err(AccessError::IdentityMismatch)
    );
    for (role, privilege, object) in [
        (
            outbox_relay.as_str(),
            "SELECT",
            "TABLE identity.event_outbox",
        ),
        (
            outbox_relay.as_str(),
            "INSERT (frame)",
            "TABLE identity.event_outbox",
        ),
        (outbox_relay.as_str(), "USAGE", "SCHEMA mail"),
        (
            executor.as_str(),
            "UPDATE (frame)",
            "TABLE identity.event_outbox",
        ),
        (executor.as_str(), "SELECT", "TABLE identity.settings"),
        (executor.as_str(), "CREATE", "SCHEMA identity"),
    ] {
        sqlx::query(&format!("GRANT {privilege} ON {object} TO {role}"))
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            verify_relay(&mut relay, a).await,
            Err(AccessError::IdentityMismatch)
        );
        sqlx::query(&format!("REVOKE {privilege} ON {object} FROM {role}"))
            .execute(&mut conn)
            .await
            .unwrap();
        verify_relay(&mut relay, a).await.unwrap();
    }
    sqlx::query(&format!("ALTER ROLE {executor} LOGIN"))
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        verify_relay(&mut relay, a).await,
        Err(AccessError::IdentityMismatch)
    );
    sqlx::query(&format!("ALTER ROLE {executor} NOLOGIN"))
        .execute(&mut conn)
        .await
        .unwrap();
    // Deliberate ACL drift commits only the intended routine change.
    change_outbox_routine(
        &mut conn,
        &executor,
        "GRANT EXECUTE ON FUNCTION identity.claim_outbox(uuid,integer) TO PUBLIC",
    )
    .await;
    assert_eq!(
        verify_relay(&mut relay, a).await,
        Err(AccessError::IdentityMismatch)
    );
    change_outbox_routine(
        &mut conn,
        &executor,
        "REVOKE EXECUTE ON FUNCTION identity.claim_outbox(uuid,integer) FROM PUBLIC",
    )
    .await;
    verify_relay(&mut relay, a).await.unwrap();
    // A routine's ACL must be exclusive, not merely usable by the relay.
    for (grant, revoke) in [
        (
            format!("GRANT EXECUTE ON FUNCTION identity.claim_outbox(uuid,integer) TO {outbox_writer}"),
            format!("REVOKE EXECUTE ON FUNCTION identity.claim_outbox(uuid,integer) FROM {outbox_writer}"),
        ),
        (
            format!("GRANT EXECUTE ON FUNCTION identity.claim_outbox(uuid,integer) TO {outbox_relay} WITH GRANT OPTION"),
            format!("REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION identity.claim_outbox(uuid,integer) FROM {outbox_relay}"),
        ),
    ] {
        change_outbox_routine(&mut conn, &executor, &grant).await;
        assert_eq!(
            verify_relay(&mut relay, a).await,
            Err(AccessError::IdentityMismatch)
        );
        change_outbox_routine(&mut conn, &executor, &revoke).await;
        verify_relay(&mut relay, a).await.unwrap();
    }
    let revoke = format!(
        "REVOKE EXECUTE ON FUNCTION identity.claim_outbox(uuid,integer) FROM {outbox_relay}"
    );
    change_outbox_routine(&mut conn, &executor, &revoke).await;
    assert_eq!(
        verify_relay(&mut relay, a).await,
        Err(AccessError::IdentityMismatch)
    );
    let grant = format!(
        "GRANT EXECUTE ON FUNCTION identity.claim_outbox(uuid,integer) TO {outbox_relay}"
    );
    change_outbox_routine(&mut conn, &executor, &grant).await;
    verify_relay(&mut relay, a).await.unwrap();
    for (changed, repaired) in [
        (
            "ALTER FUNCTION identity.claim_outbox(uuid,integer) SECURITY INVOKER",
            "ALTER FUNCTION identity.claim_outbox(uuid,integer) SECURITY DEFINER",
        ),
        (
            "ALTER FUNCTION identity.claim_outbox(uuid,integer) SET search_path=identity,pg_catalog",
            "ALTER FUNCTION identity.claim_outbox(uuid,integer) SET search_path=pg_catalog",
        ),
    ] {
        change_outbox_routine(&mut conn, &executor, changed).await;
        assert_eq!(
            verify_relay(&mut relay, a).await,
            Err(AccessError::IdentityMismatch)
        );
        change_outbox_routine(&mut conn, &executor, repaired).await;
        verify_relay(&mut relay, a).await.unwrap();
    }
    // Same signature, owner and ACLs are insufficient if the SQL body drifts.
    change_outbox_routine(
        &mut conn,
        &executor,
        "CREATE OR REPLACE FUNCTION identity.claim_outbox(p_org uuid,p_seconds integer) RETURNS SETOF identity.event_outbox LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $$ SELECT * FROM identity.event_outbox WHERE false $$",
    )
    .await;
    assert_eq!(
        verify_relay(&mut relay, a).await,
        Err(AccessError::IdentityMismatch)
    );
    let migration = include_str!("../organization-migrations/identity/0003_outbox.sql");
    let (_, claim) = migration
        .split_once("CREATE FUNCTION identity.claim_outbox(")
        .unwrap();
    let (definition, _) = claim.split_once("$$;").unwrap();
    let restore = format!("CREATE OR REPLACE FUNCTION identity.claim_outbox({definition}$$;")
        .replace("SECURITY INVOKER", "SECURITY DEFINER");
    change_outbox_routine(&mut conn, &executor, &restore).await;
    verify_relay(&mut relay, a).await.unwrap();
    relay.close().await.unwrap();
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
        .bind(a.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert!(router
        .connect(a, Application::Identity, ri, 1)
        .await
        .is_err());
    assert!(access.enroll(a, Application::Identity, ri).await.is_err());
    // Catalog denial alone is not a database-level access barrier.
    let names = DatabaseNames::new(a);
    let roles = [
        (names.runtime_role().to_owned(), base),
        (Application::Identity.role(a), ri),
        (Application::Mail.role(a), re),
        (Application::Drive.role(a), rd),
        (Application::Connect.role(a), rc),
        (outbox_writer.clone(), outbox_secret),
        (outbox_relay.clone(), outbox_secret),
    ];
    let mut held = Vec::new();
    for (role, secret) in &roles {
        let options = admin
            .clone()
            .database(names.database())
            .username(role)
            .password(secret);
        held.push(PgConnection::connect_with(&options).await.unwrap());
    }
    let mut other = PgConnection::connect_with(
        &admin
            .clone()
            .database(DatabaseNames::new(b).database())
            .username(&Application::Identity.role(b))
            .password(other_secret),
    )
    .await
    .unwrap();
    let unavailable = Provisioner::new(control.pool().clone(), admin.clone().port(1));
    assert!(matches!(
        unavailable.revoke_suspended_access(a).await,
        Err(ProvisioningError::Infrastructure)
    ));
    // Exercise removal of an accidental PUBLIC grant, not just direct grants.
    sqlx::query(&format!(
        "GRANT CONNECT ON DATABASE {} TO PUBLIC",
        names.database()
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    provisioner.revoke_suspended_access(a).await.unwrap();
    for session in &mut held {
        assert!(sqlx::query("SELECT 1").execute(session).await.is_err());
    }
    provisioner.revoke_suspended_access(a).await.unwrap();
    assert!(matches!(
        provisioner.restore_active_access(a).await,
        Err(ProvisioningError::NotRoutable)
    ));
    assert!(matches!(
        provisioner.restore_active_access(unknown).await,
        Err(ProvisioningError::NotRoutable)
    ));
    let public_connect: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_database d,
         aclexplode(COALESCE(d.datacl,acldefault('d',d.datdba))) acl
         WHERE d.datname=current_database() AND acl.grantee=0
           AND acl.privilege_type='CONNECT')",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert!(!public_connect);
    sqlx::query("SELECT 1").execute(&mut other).await.unwrap();
    sqlx::query("SELECT 1").execute(&mut conn).await.unwrap();
    for (role, _) in &roles {
        let elevated: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_auth_members m
             JOIN pg_roles r ON r.oid=m.roleid
             JOIN pg_roles u ON u.oid=m.member
             WHERE r.rolname=$1 AND u.rolname='rsuite_provisioner'
               AND (m.set_option OR m.inherit_option))",
        )
        .bind(role)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert!(!elevated);
    }
    for (role, secret) in &roles {
        let options = admin
            .clone()
            .database(names.database())
            .username(role)
            .password(secret);
        assert!(PgConnection::connect_with(&options).await.is_err());
    }
    PgConnection::connect_with(&admin.clone().database(names.database()))
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    router
        .connect(b, Application::Identity, other_secret, 1)
        .await
        .unwrap()
        .close()
        .await;
    // A disabled subscription must not regain direct database access.
    sqlx::query("UPDATE subscriptions.organization_subscriptions SET state='disabled',last_result='disabled',next_attempt_at=NULL WHERE organization_id=$1::uuid AND product='drive'")
        .bind(a.to_string())
        .execute(catalog.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
        .bind(a.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    let mail_role = Application::Mail.role(a);
    sqlx::query(&format!("ALTER ROLE {mail_role} INHERIT"))
        .execute(&mut conn)
        .await
        .unwrap();
    let rejected = provisioner.restore_active_access(a).await;
    sqlx::query(&format!("ALTER ROLE {mail_role} NOINHERIT"))
        .execute(&mut conn)
        .await
        .unwrap();
    assert!(matches!(rejected, Err(ProvisioningError::IdentityMismatch)));
    for (role, _) in &roles {
        let allowed: bool =
            sqlx::query_scalar("SELECT has_database_privilege($1,current_database(),'CONNECT')")
                .bind(role)
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert!(!allowed);
    }
    provisioner.restore_active_access(a).await.unwrap();
    provisioner.restore_active_access(a).await.unwrap();
    for (role, secret) in &roles {
        let options = admin
            .clone()
            .database(names.database())
            .username(role)
            .password(secret);
        if role == &Application::Drive.role(a) || role == &outbox_writer || role == &outbox_relay {
            assert!(PgConnection::connect_with(&options).await.is_err());
        } else {
            PgConnection::connect_with(&options)
                .await
                .unwrap()
                .close()
                .await
                .unwrap();
        }
    }
    assert!(router.connect(a, Application::Drive, rd, 1).await.is_err());
    router
        .connect(a, Application::Identity, ri, 1)
        .await
        .unwrap()
        .close()
        .await;
    sqlx::query("SELECT 1").execute(&mut other).await.unwrap();
    // Successful invocations are recorded, including idempotent retries.
    // Rejected requests and unrelated tenants must not create success events.
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM identity.tenant_access_events
         WHERE organization_id=$1::uuid ORDER BY id",
    )
    .bind(a.to_string())
    .fetch_all(control.pool())
    .await
    .unwrap();
    assert_eq!(events, ["revoked", "revoked", "restored", "restored"]);
    let other_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity.tenant_access_events WHERE organization_id=$1::uuid",
    )
    .bind(b.to_string())
    .fetch_one(control.pool())
    .await
    .unwrap();
    assert_eq!(other_events, 0);
    for statement in [
        "SELECT * FROM identity.tenant_access_events",
        "INSERT INTO identity.tenant_access_events(organization_id,action) SELECT id,'restored' FROM identity.organizations LIMIT 1",
    ] {
        assert!(sqlx::query(statement).execute(catalog.pool()).await.is_err());
    }
    for statement in [
        "UPDATE identity.tenant_access_events SET action='restored'",
        "DELETE FROM identity.tenant_access_events",
        "TRUNCATE identity.tenant_access_events",
        "INSERT INTO identity.tenant_access_events(organization_id,action,occurred_at) SELECT id,'restored',now() FROM identity.organizations LIMIT 1",
        "INSERT INTO identity.tenant_access_events(id,organization_id,action) OVERRIDING SYSTEM VALUE SELECT 999999,id,'restored' FROM identity.organizations LIMIT 1",
        "INSERT INTO identity.tenant_access_events(organization_id,action) SELECT id,'invalid' FROM identity.organizations LIMIT 1",
    ] {
        assert!(sqlx::query(statement).execute(control.pool()).await.is_err());
    }
    // An intent without a completion is durable evidence of uncertain outcome.
    let intents: Vec<(String, bool)> = sqlx::query_as(
        "SELECT i.action,e.id IS NOT NULL FROM identity.tenant_access_intents i
         LEFT JOIN identity.tenant_access_events e ON e.intent_id=i.id
         WHERE i.organization_id=$1::uuid ORDER BY i.id",
    )
    .bind(a.to_string())
    .fetch_all(control.pool())
    .await
    .unwrap();
    assert_eq!(
        intents,
        [
            ("revoked".to_owned(), false),
            ("revoked".to_owned(), true),
            ("revoked".to_owned(), true),
            ("restored".to_owned(), false),
            ("restored".to_owned(), true),
            ("restored".to_owned(), true),
        ]
    );
    // Other process fixtures now generate their own lifecycle access intents.
    // Count both tenants of this contract, not the entire shared catalog.
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity.tenant_access_intents
         WHERE organization_id IN ($1::uuid,$2::uuid)",
    )
    .bind(a.to_string())
    .bind(b.to_string())
    .fetch_one(control.pool())
    .await
    .unwrap();
    assert_eq!(total, 6);
    for statement in [
        "SELECT * FROM identity.tenant_access_intents",
        "INSERT INTO identity.tenant_access_intents(organization_id,action) SELECT id,'restored' FROM identity.organizations LIMIT 1",
    ] {
        assert!(sqlx::query(statement).execute(catalog.pool()).await.is_err());
    }
    for statement in [
        "UPDATE identity.tenant_access_intents SET action='restored'",
        "DELETE FROM identity.tenant_access_intents",
        "TRUNCATE identity.tenant_access_intents",
        "INSERT INTO identity.tenant_access_intents(organization_id,action,occurred_at) SELECT id,'restored',now() FROM identity.organizations LIMIT 1",
        "INSERT INTO identity.tenant_access_intents(id,organization_id,action) OVERRIDING SYSTEM VALUE SELECT 999999,id,'restored' FROM identity.organizations LIMIT 1",
        "INSERT INTO identity.tenant_access_intents(organization_id,action) SELECT id,'invalid' FROM identity.organizations LIMIT 1",
        "INSERT INTO identity.tenant_access_events(organization_id,action,intent_id) SELECT organization_id,action,intent_id FROM identity.tenant_access_events WHERE intent_id IS NOT NULL LIMIT 1",
        "INSERT INTO identity.tenant_access_events(organization_id,action,intent_id) SELECT organization_id,'restored',id FROM identity.tenant_access_intents WHERE action='revoked' LIMIT 1",
        "INSERT INTO identity.tenant_access_events(organization_id,action,intent_id) SELECT o.id,i.action,i.id FROM identity.organizations o CROSS JOIN identity.tenant_access_intents i WHERE o.id<>i.organization_id LIMIT 1",
    ] {
        assert!(sqlx::query(statement).execute(control.pool()).await.is_err());
    }
    // Reconcile only the newest uncertain operation; preserve its history.
    use r_suite_postgres::provisioning::AccessReconcile;
    assert_eq!(
        provisioner.reconcile_latest_access(b).await.unwrap(),
        AccessReconcile::Idle
    );
    assert_eq!(
        provisioner.reconcile_latest_access(a).await.unwrap(),
        AccessReconcile::Idle
    );
    assert!(matches!(
        unavailable.restore_active_access(a).await,
        Err(ProvisioningError::Infrastructure)
    ));
    assert_eq!(
        provisioner.reconcile_latest_access(a).await.unwrap(),
        AccessReconcile::Applied
    );
    assert_eq!(
        provisioner.reconcile_latest_access(a).await.unwrap(),
        AccessReconcile::Idle
    );
    let recent: Vec<(String, bool)> = sqlx::query_as(
        "SELECT i.action,e.id IS NOT NULL FROM identity.tenant_access_intents i
         LEFT JOIN identity.tenant_access_events e ON e.intent_id=i.id
         WHERE i.organization_id=$1::uuid ORDER BY i.id DESC LIMIT 2",
    )
    .bind(a.to_string())
    .fetch_all(control.pool())
    .await
    .unwrap();
    assert_eq!(
        recent,
        [
            ("restored".to_owned(), true),
            ("restored".to_owned(), false)
        ]
    );

    // A previous restoration cannot authorize access after suspension.
    assert!(matches!(
        unavailable.restore_active_access(a).await,
        Err(ProvisioningError::Infrastructure)
    ));
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
        .bind(a.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.tenant_access_intents")
        .fetch_one(control.pool())
        .await
        .unwrap();
    assert_eq!(
        provisioner.reconcile_latest_access(a).await.unwrap(),
        AccessReconcile::Stale
    );
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.tenant_access_intents")
        .fetch_one(control.pool())
        .await
        .unwrap();
    assert_eq!(before, after);
    assert!(router
        .connect(a, Application::Identity, ri, 1)
        .await
        .is_err());
    sqlx::query("SELECT 1").execute(&mut other).await.unwrap();
    provisioner.revoke_suspended_access(a).await.unwrap();
    // An old restore must not survive an active -> suspended -> active cycle.
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
        .bind(a.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    let generation: i64 = sqlx::query_scalar(
        "SELECT lifecycle_generation FROM identity.organizations WHERE id=$1::uuid",
    )
    .bind(a.to_string())
    .fetch_one(catalog.pool())
    .await
    .unwrap();
    assert!(matches!(
        unavailable.restore_active_access(a).await,
        Err(ProvisioningError::Infrastructure)
    ));
    for state in ["suspended", "active"] {
        sqlx::query("UPDATE identity.organizations SET lifecycle_state=$2 WHERE id=$1::uuid")
            .bind(a.to_string())
            .bind(state)
            .execute(&lifecycle_owner)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE identity.organizations SET display_name=display_name WHERE id=$1::uuid")
        .bind(a.to_string())
        .execute(catalog.pool())
        .await
        .unwrap();
    let current: i64 = sqlx::query_scalar(
        "SELECT lifecycle_generation FROM identity.organizations WHERE id=$1::uuid",
    )
    .bind(a.to_string())
    .fetch_one(catalog.pool())
    .await
    .unwrap();
    assert_eq!(current, generation + 2);
    for pool in [catalog.pool(), control.pool()] {
        assert!(sqlx::query(
            "UPDATE identity.organizations SET lifecycle_generation=0 WHERE id=$1::uuid"
        )
        .bind(a.to_string())
        .execute(pool)
        .await
        .is_err());
    }
    assert!(sqlx::query("INSERT INTO identity.tenant_access_intents(organization_id,action,lifecycle_generation) VALUES($1::uuid,'restored',0)")
        .bind(a.to_string())
        .execute(control.pool())
        .await
        .is_err());
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.tenant_access_intents")
        .fetch_one(control.pool())
        .await
        .unwrap();
    assert_eq!(
        provisioner.reconcile_latest_access(a).await.unwrap(),
        AccessReconcile::Stale
    );
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.tenant_access_intents")
        .fetch_one(control.pool())
        .await
        .unwrap();
    assert_eq!(before, after);
    for (role, _) in &roles {
        let allowed: bool =
            sqlx::query_scalar("SELECT has_database_privilege($1,current_database(),'CONNECT')")
                .bind(role)
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert!(!allowed);
    }
    provisioner.restore_active_access(a).await.unwrap();
    let stamped: i64 = sqlx::query_scalar(
        "SELECT lifecycle_generation FROM identity.tenant_access_intents
         WHERE organization_id=$1::uuid ORDER BY id DESC LIMIT 1",
    )
    .bind(a.to_string())
    .fetch_one(control.pool())
    .await
    .unwrap();
    assert_eq!(stamped, current);
    router
        .connect(a, Application::Identity, ri, 1)
        .await
        .unwrap()
        .close()
        .await;
    use r_suite_postgres::worker::{AccessTick, AccessWorker, RetryConfig};
    let retry = RetryConfig::new(300, 450).unwrap();
    let worker = AccessWorker::with_retry(control.pool().clone(), admin.clone(), retry);
    let broken = AccessWorker::with_retry(control.pool().clone(), admin.clone().port(1), retry);
    assert_eq!(worker.tick().await.unwrap(), AccessTick::Idle);

    // An obsolete latest intent cannot be selected, even after an ABA cycle.
    assert!(matches!(
        unavailable.restore_active_access(b).await,
        Err(ProvisioningError::Infrastructure)
    ));
    for state in ["suspended", "active"] {
        sqlx::query("UPDATE identity.organizations SET lifecycle_state=$2 WHERE id=$1::uuid")
            .bind(b.to_string())
            .bind(state)
            .execute(&lifecycle_owner)
            .await
            .unwrap();
    }
    assert_eq!(worker.tick().await.unwrap(), AccessTick::Idle);

    assert!(matches!(
        unavailable.restore_active_access(b).await,
        Err(ProvisioningError::Infrastructure)
    ));
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
        .bind(a.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert!(matches!(
        unavailable.revoke_suspended_access(a).await,
        Err(ProvisioningError::Infrastructure)
    ));
    let mut lock = control.pool().begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(0x5253554954450005_i64)
        .execute(&mut *lock)
        .await
        .unwrap();
    assert_eq!(worker.tick().await.unwrap(), AccessTick::Busy);
    lock.rollback().await.unwrap();

    // A failed attempt creates a newer intent, so the other tenant goes next.
    assert_eq!(broken.tick().await.unwrap(), AccessTick::Retry(b));
    assert_eq!(worker.tick().await.unwrap(), AccessTick::Applied(a));
    let blocked = admin
        .clone()
        .database(names.database())
        .username(&Application::Identity.role(a))
        .password(ri);
    assert!(PgConnection::connect_with(&blocked).await.is_err());
    sqlx::query("SELECT 1").execute(&mut other).await.unwrap();
    // Cooldown is persistent, even when the worker process is recreated.
    let restarted = AccessWorker::with_retry(control.pool().clone(), admin.clone(), retry);
    assert_eq!(restarted.tick().await.unwrap(), AccessTick::Idle);
    let schedule: (i32, bool, f64) = sqlx::query_as(
        "SELECT attempts,next_attempt_at>clock_timestamp(),
                extract(epoch FROM next_attempt_at-updated_at)::float8
         FROM identity.tenant_access_schedule WHERE organization_id=$1::uuid",
    )
    .bind(b.to_string())
    .fetch_one(control.pool())
    .await
    .unwrap();
    assert_eq!(schedule, (1, true, 300.0));
    sqlx::query("UPDATE identity.tenant_access_schedule SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1::uuid")
        .bind(b.to_string())
        .execute(control.pool())
        .await
        .unwrap();
    assert_eq!(broken.tick().await.unwrap(), AccessTick::Retry(b));
    let capped: (i32, f64) = sqlx::query_as(
        "SELECT attempts,extract(epoch FROM next_attempt_at-updated_at)::float8
         FROM identity.tenant_access_schedule WHERE organization_id=$1::uuid",
    )
    .bind(b.to_string())
    .fetch_one(control.pool())
    .await
    .unwrap();
    assert_eq!(capped, (2, 450.0));
    assert_eq!(restarted.tick().await.unwrap(), AccessTick::Idle);
    sqlx::query("UPDATE identity.tenant_access_schedule SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1::uuid")
        .bind(b.to_string())
        .execute(control.pool())
        .await
        .unwrap();
    assert_eq!(restarted.tick().await.unwrap(), AccessTick::Applied(b));
    let cleared: (i32, bool) = sqlx::query_as(
        "SELECT attempts,next_attempt_at IS NULL FROM identity.tenant_access_schedule
         WHERE organization_id=$1::uuid",
    )
    .bind(b.to_string())
    .fetch_one(control.pool())
    .await
    .unwrap();
    assert_eq!(cleared, (0, true));
    assert_eq!(restarted.tick().await.unwrap(), AccessTick::Idle);

    // Old-generation cooldown cannot suppress a current-generation attempt.
    assert!(matches!(
        unavailable.restore_active_access(b).await,
        Err(ProvisioningError::Infrastructure)
    ));
    assert_eq!(broken.tick().await.unwrap(), AccessTick::Retry(b));
    for state in ["suspended", "active"] {
        sqlx::query("UPDATE identity.organizations SET lifecycle_state=$2 WHERE id=$1::uuid")
            .bind(b.to_string())
            .bind(state)
            .execute(&lifecycle_owner)
            .await
            .unwrap();
    }
    assert!(matches!(
        unavailable.restore_active_access(b).await,
        Err(ProvisioningError::Infrastructure)
    ));
    assert_eq!(restarted.tick().await.unwrap(), AccessTick::Applied(b));
    assert_eq!(restarted.tick().await.unwrap(), AccessTick::Idle);
    let old_cooldown: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM identity.tenant_access_schedule s
         JOIN identity.organizations o ON o.id=s.organization_id
         WHERE s.organization_id=$1::uuid AND s.lifecycle_generation<o.lifecycle_generation
           AND s.attempts=1 AND s.next_attempt_at>clock_timestamp())",
    )
    .bind(b.to_string())
    .fetch_one(control.pool())
    .await
    .unwrap();
    assert!(old_cooldown);
    for statement in [
        "SELECT * FROM identity.tenant_access_schedule",
        "UPDATE identity.tenant_access_schedule SET attempts=0",
        "INSERT INTO identity.tenant_access_schedule(organization_id,lifecycle_generation,attempts) SELECT id,lifecycle_generation,0 FROM identity.organizations LIMIT 1",
    ] {
        assert!(sqlx::query(statement).execute(catalog.pool()).await.is_err());
    }
    for statement in [
        "UPDATE identity.tenant_access_schedule SET lifecycle_generation=0",
        "UPDATE identity.tenant_access_schedule SET organization_id=organization_id",
        "DELETE FROM identity.tenant_access_schedule",
        "TRUNCATE identity.tenant_access_schedule",
    ] {
        assert!(sqlx::query(statement)
            .execute(control.pool())
            .await
            .is_err());
    }
    sqlx::query("SELECT 1").execute(&mut other).await.unwrap();
    // Future service logins must also be drained on terminal archival.
    let b_names = DatabaseNames::new(b);
    let mut b_owner = PgConnection::connect_with(&admin.clone().database(b_names.database()))
        .await
        .unwrap();
    let mut outbox_sessions = Vec::new();
    for prefix in ["rs_ow_", "rs_or_"] {
        let role = format!("{prefix}{}", b.to_string().replace('-', ""));
        sqlx::query(&format!("CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{outbox_secret}'"))
            .execute(&mut b_owner).await.unwrap();
        sqlx::query(&format!(
            "GRANT CONNECT ON DATABASE {} TO {role}",
            b_names.database()
        ))
        .execute(&mut b_owner)
        .await
        .unwrap();
        let options = admin
            .clone()
            .database(b_names.database())
            .username(&role)
            .password(outbox_secret);
        let held = PgConnection::connect_with(&options).await.unwrap();
        outbox_sessions.push((options, held));
    }
    // Archival must supersede an incomplete suspension revocation.
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
        .bind(b.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert!(matches!(
        unavailable.revoke_suspended_access(b).await,
        Err(ProvisioningError::Infrastructure)
    ));
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='archived' WHERE id=$1::uuid")
        .bind(b.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert_eq!(
        provisioner.reconcile_latest_access(b).await.unwrap(),
        AccessReconcile::Stale
    );
    assert!(matches!(
        provisioner.revoke_suspended_access(b).await,
        Err(ProvisioningError::NotRoutable)
    ));
    assert!(matches!(
        provisioner.restore_active_access(b).await,
        Err(ProvisioningError::NotRoutable)
    ));
    assert!(matches!(
        provisioner.revoke_archived_access(unknown).await,
        Err(ProvisioningError::NotRoutable)
    ));
    assert!(matches!(
        provisioner.revoke_archived_access(a).await,
        Err(ProvisioningError::NotRoutable)
    ));
    sqlx::query("SELECT 1").execute(&mut other).await.unwrap();
    provisioner.revoke_archived_access(b).await.unwrap();
    assert!(sqlx::query("SELECT 1").execute(&mut other).await.is_err());
    for (options, session) in &mut outbox_sessions {
        assert!(sqlx::query("SELECT 1").execute(session).await.is_err());
        assert!(PgConnection::connect_with(options).await.is_err());
    }
    let archived_login = admin
        .clone()
        .database(DatabaseNames::new(b).database())
        .username(&Application::Identity.role(b))
        .password(other_secret);
    assert!(PgConnection::connect_with(&archived_login).await.is_err());
    provisioner.revoke_archived_access(b).await.unwrap();
    let terminal_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity.tenant_access_events e
         JOIN identity.tenant_access_intents i ON i.id=e.intent_id
         JOIN identity.organizations o ON o.id=e.organization_id
         WHERE o.id=$1::uuid AND o.lifecycle_state='archived'
           AND i.lifecycle_generation=o.lifecycle_generation AND e.action='revoked'",
    )
    .bind(b.to_string())
    .fetch_one(control.pool())
    .await
    .unwrap();
    assert_eq!(terminal_events, 2);
    assert_eq!(restarted.tick().await.unwrap(), AccessTick::Idle);
}
