use r_i_application::lifecycle::{LifecycleAdminError, LifecycleAdministration, LifecycleCommand};
use r_i_domain::{principals::PrincipalId, OrganizationId};
use r_i_infrastructure::authentication::{AuthError, AuthService, PasswordEngine, SessionAudience};
use r_suite_postgres::{CatalogPool, PoolConfig};
use sqlx::postgres::PgPoolOptions;

#[tokio::test]
async fn password_hashes_are_salted_bounded_and_verified() {
    let engine = PasswordEngine::new(1).unwrap();
    assert!(PasswordEngine::new(0).is_err());
    let first = engine.hash("correct horse battery staple").await.unwrap();
    let second = engine.hash("correct horse battery staple").await.unwrap();
    assert_ne!(first, second);
    assert!(first.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert!(engine
        .verify("correct horse battery staple", &first)
        .await
        .unwrap());
    assert!(!engine.verify("wrong password", &first).await.unwrap());
    assert!(engine.hash("short").await.is_err());
    assert!(engine.hash(&"x".repeat(1025)).await.is_err());
    assert!(engine
        .verify(
            "correct horse battery staple",
            &first.replace("m=19456", "m=99999999")
        )
        .await
        .is_err());
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn credentials_and_sessions_fail_closed() {
    let catalog = CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(4).unwrap(),
    )
    .await
    .unwrap();
    let owner = PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
        .await
        .unwrap();
    let svc = AuthService::new(&catalog, PasswordEngine::new(2).unwrap());
    let principal = PrincipalId::from_bytes([141; 16]).unwrap();
    let actor = PrincipalId::from_bytes([142; 16]).unwrap();
    let password = "correct horse battery staple";
    let next = "another sufficiently long passphrase";
    sqlx::query("INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,'auth-alice','Alice')")
        .bind(principal.to_string()).execute(catalog.pool()).await.unwrap();
    svc.set_password(principal, password, actor).await.unwrap();
    let stored:(String,i64)=sqlx::query_as("SELECT password_hash,credential_version FROM identity.password_credentials WHERE principal_id=$1::uuid").bind(principal.to_string()).fetch_one(catalog.pool()).await.unwrap();
    assert!(stored.0.starts_with("$argon2id$"));
    assert_eq!(stored.1, 1);
    assert_ne!(stored.0, password);
    assert!(matches!(
        svc.login("unknown-user", password, 3600).await,
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        svc.login("auth-alice", "wrong", 3600).await,
        Err(AuthError::InvalidCredentials)
    ));
    let first = svc.login("AUTH-ALICE", password, 3600).await.unwrap();
    let second = svc.login("auth-alice", password, 3600).await.unwrap();
    assert_ne!(first.token(), second.token());
    assert_eq!(first.token().len(), 43);
    assert_eq!(svc.authenticate(first.token()).await.unwrap(), principal);

    let admin_catalog = r_suite_postgres::AdminCatalogPool::connect(
        &std::env::var("R_SUITE_TEST_ADMIN_CATALOG_URL").unwrap(),
        PoolConfig::new(2).unwrap(),
    )
    .await
    .unwrap();
    assert!(r_suite_postgres::AdminCatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(1).unwrap()
    )
    .await
    .is_err());
    let admin = r_i_infrastructure::authentication::PrivilegedLifecycleService::new(&admin_catalog);

    // Authentication alone does not grant platform lifecycle authority.
    let organization = OrganizationId::from_bytes([143; 16]).unwrap();
    let unknown = OrganizationId::from_bytes([144; 16]).unwrap();
    sqlx::query("INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,'auth-lifecycle','Lifecycle')")
        .bind(organization.to_string()).execute(catalog.pool()).await.unwrap();
    assert_eq!(
        admin
            .change_lifecycle(first.token(), organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    for statement in [
        "INSERT INTO identity.platform_lifecycle_admins(principal_id) SELECT id FROM identity.principals LIMIT 1",
        "DELETE FROM identity.platform_lifecycle_admins",
        "INSERT INTO identity.organization_lifecycle_admin_events(organization_id,actor_id,session_id,from_state,to_state) SELECT o.id,p.id,s.id,'pending','active' FROM identity.organizations o CROSS JOIN identity.principals p CROSS JOIN identity.sessions s LIMIT 1",
        "UPDATE identity.organization_lifecycle_admin_events SET to_state='archived'",
        "DELETE FROM identity.organization_lifecycle_admin_events",
    ] {
        assert!(sqlx::query(statement).execute(catalog.pool()).await.is_err());
    }
    sqlx::query("INSERT INTO identity.platform_lifecycle_admins(principal_id) VALUES($1::uuid)")
        .bind(principal.to_string())
        .execute(&owner)
        .await
        .unwrap();
    use r_i_infrastructure::privileged_issuance::{
        IssuanceError, IssuanceOperation, PrivilegedGrantAuthority, PrivilegedIssuer,
    };
    let issuer =
        PrivilegedIssuer::connect(&std::env::var("R_SUITE_TEST_ISSUER_CATALOG_URL").unwrap())
            .await
            .unwrap();
    for var in [
        "R_SUITE_TEST_CATALOG_URL",
        "R_SUITE_TEST_ADMIN_CATALOG_URL",
        "R_SUITE_TEST_WORKER_CATALOG_URL",
        "R_SUITE_TEST_MIGRATION_URL",
    ] {
        assert!(PrivilegedIssuer::connect(&std::env::var(var).unwrap())
            .await
            .is_err());
    }
    assert!(matches!(
        issuer.issue(principal, 1, 0).await,
        Err(IssuanceError::InvalidLifetime)
    ));
    assert!(matches!(
        issuer.issue(principal, 1, 901).await,
        Err(IssuanceError::InvalidLifetime)
    ));
    assert!(matches!(
        issuer.issue(actor, 1, 60).await,
        Err(IssuanceError::Denied)
    ));
    let grantor = PrivilegedGrantAuthority::connect(
        &std::env::var("R_SUITE_TEST_GRANTOR_CATALOG_URL").unwrap(),
    )
    .await
    .unwrap();
    assert!(
        PrivilegedIssuer::connect(&std::env::var("R_SUITE_TEST_GRANTOR_CATALOG_URL").unwrap())
            .await
            .is_err()
    );
    for var in [
        "R_SUITE_TEST_ISSUER_CATALOG_URL",
        "R_SUITE_TEST_CATALOG_URL",
        "R_SUITE_TEST_ADMIN_CATALOG_URL",
        "R_SUITE_TEST_WORKER_CATALOG_URL",
        "R_SUITE_TEST_MIGRATION_URL",
    ] {
        assert!(
            PrivilegedGrantAuthority::connect(&std::env::var(var).unwrap())
                .await
                .is_err()
        );
    }
    let grantor_pool =
        sqlx::PgPool::connect(&std::env::var("R_SUITE_TEST_GRANTOR_CATALOG_URL").unwrap())
            .await
            .unwrap();
    for statement in [
        "SELECT * FROM identity.platform_admin_sessions",
        "SELECT * FROM identity.platform_lifecycle_admins",
        "SELECT * FROM identity.platform_admin_issuance_events",
        "SELECT * FROM identity.password_credentials",
        "DELETE FROM identity.platform_lifecycle_admins",
        "UPDATE identity.platform_admin_sessions SET revoked_at=NULL",
        "SELECT identity.issue_platform_admin_session(NULL::uuid,NULL::uuid,NULL::bytea,60,false,1)",
        "SELECT identity.revoke_platform_admin_session(NULL::uuid,NULL::uuid)",
        "SELECT identity.revoke_platform_admin_approval_session(NULL::uuid,1)",
        "SELECT identity.change_privileged_organization_lifecycle(NULL::bytea,NULL::uuid,'active')",
        "CREATE TABLE identity.grantor_probe(id int)",
    ] {
        assert!(sqlx::query(statement).execute(&grantor_pool).await.is_err());
    }
    for (after, limit) in [(-1_i64, 1_i32), (0, 0), (0, 101)] {
        let result = sqlx::query(
            "SELECT * FROM identity.list_pending_platform_admin_approvals($1::uuid,$2,$3)",
        )
        .bind(principal.to_string())
        .bind(after)
        .bind(limit)
        .fetch_all(&grantor_pool)
        .await;
        assert!(
            matches!(result, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("22023"))
        );
    }
    assert!(
        sqlx::query("SELECT * FROM identity.platform_admin_issuance_approvals")
            .execute(&grantor_pool)
            .await
            .is_err()
    );
    grantor_pool.close().await;
    let issuer_pool =
        sqlx::PgPool::connect(&std::env::var("R_SUITE_TEST_ISSUER_CATALOG_URL").unwrap())
            .await
            .unwrap();
    for statement in [
        "SELECT * FROM identity.platform_admin_sessions",
        "SELECT * FROM identity.sessions",
        "SELECT * FROM identity.password_credentials",
        "SELECT * FROM identity.platform_lifecycle_admins",
        "SELECT * FROM identity.platform_admin_issuance_events",
        "UPDATE identity.platform_admin_sessions SET revoked_at=NULL",
        "DELETE FROM identity.platform_lifecycle_admins",
        "INSERT INTO identity.platform_lifecycle_admins(principal_id) SELECT id FROM identity.principals LIMIT 1",
        "UPDATE identity.organizations SET lifecycle_state='active'",
        "SELECT identity.change_privileged_organization_lifecycle(NULL::bytea,NULL::uuid,'active')",
        "CREATE TABLE identity.issuer_probe(id int)",
        "SELECT * FROM identity.platform_admin_issuance_approvals",
        "UPDATE identity.platform_admin_issuance_approvals SET consumed_session_id=NULL",
        "SELECT identity.approve_platform_admin_issuance(NULL::uuid,60,false)",
        "SELECT identity.cancel_platform_admin_issuance(NULL::uuid,1)",
        "SELECT * FROM identity.list_pending_platform_admin_approvals(NULL::uuid,0,10)",
        "UPDATE identity.platform_admin_issuance_approvals SET cancelled_at=NULL",
    ] {
        assert!(sqlx::query(statement).execute(&issuer_pool).await.is_err());
    }
    assert!(
        sqlx::query("SELECT identity.manage_platform_admin_grant(NULL::uuid,true)")
            .execute(&issuer_pool)
            .await
            .is_err()
    );
    for pool in [catalog.pool(), admin_catalog.pool()] {
        assert!(
            sqlx::query("SELECT identity.revoke_platform_admin_approval_session(NULL::uuid,1)")
                .execute(pool)
                .await
                .is_err()
        );
        assert!(sqlx::query(
            "SELECT * FROM identity.list_pending_platform_admin_approvals(NULL::uuid,0,10)"
        )
        .execute(pool)
        .await
        .is_err());
        assert!(
            sqlx::query("SELECT identity.cancel_platform_admin_issuance(NULL::uuid,1)")
                .execute(pool)
                .await
                .is_err()
        );
        assert!(
            sqlx::query("SELECT identity.manage_platform_admin_grant(NULL::uuid,true)")
                .execute(pool)
                .await
                .is_err()
        );
        assert!(sqlx::query("SELECT identity.issue_platform_admin_session(NULL::uuid,NULL::uuid,NULL::bytea,60,false,1)")
            .execute(pool).await.is_err());
    }
    let invalid: String = sqlx::query_scalar(
        "SELECT identity.issue_platform_admin_session($1::uuid,gen_random_uuid(),decode(repeat('00',32),'hex'),901,false,1)",
    )
    .bind(principal.to_string())
    .fetch_one(&issuer_pool)
    .await
    .unwrap();
    assert_eq!(invalid, "invalid_lifetime");
    let retired = sqlx::query(
        "SELECT identity.issue_platform_admin_session(NULL::uuid,NULL::uuid,NULL::bytea,60,false)",
    )
    .execute(&issuer_pool)
    .await;
    assert!(
        matches!(retired, Err(sqlx::Error::Database(ref e)) if e.code().as_deref()==Some("42883"))
    );
    issuer_pool.close().await;
    assert!(matches!(
        issuer.issue(principal, 0, 60).await,
        Err(IssuanceError::Denied)
    ));
    assert!(matches!(
        grantor.approve(actor, 60, IssuanceOperation::Issue).await,
        Err(IssuanceError::Denied)
    ));
    let expired = grantor
        .approve(principal, 61, IssuanceOperation::Issue)
        .await
        .unwrap();
    sqlx::query("UPDATE identity.platform_admin_issuance_approvals SET approved_at=statement_timestamp()-interval '10 minutes',expires_at=statement_timestamp()-interval '5 minutes' WHERE id=$1")
        .bind(expired).execute(&owner).await.unwrap();
    assert!(matches!(
        issuer.issue(principal, expired, 61).await,
        Err(IssuanceError::Denied)
    ));
    assert!(!grantor.cancel_approval(principal, expired).await.unwrap());
    let cancelled = grantor
        .approve(principal, 62, IssuanceOperation::Issue)
        .await
        .unwrap();
    assert!(!grantor.cancel_approval(actor, cancelled).await.unwrap());
    assert!(grantor.cancel_approval(principal, cancelled).await.unwrap());
    assert!(!grantor.cancel_approval(principal, cancelled).await.unwrap());
    let cancellation: (String, bool) = sqlx::query_as(
        "SELECT cancelled_by_role, cancelled_at IS NOT NULL AND consumed_session_id IS NULL
         FROM identity.platform_admin_issuance_approvals WHERE id=$1",
    )
    .bind(cancelled)
    .fetch_one(&owner)
    .await
    .unwrap();
    assert_eq!(cancellation, ("rsuite_catalog_grantor".to_owned(), true));
    let approval = grantor
        .approve(principal, 60, IssuanceOperation::Issue)
        .await
        .unwrap();
    let other = grantor
        .approve(principal, 65, IssuanceOperation::Rotate)
        .await
        .unwrap();
    let first_page = grantor
        .list_pending_approvals(principal, 0, 1)
        .await
        .unwrap();
    assert_eq!(first_page.len(), 1);
    assert_eq!(first_page[0].id, approval);
    assert_eq!(first_page[0].ttl_seconds, 60);
    assert_eq!(first_page[0].operation, IssuanceOperation::Issue);
    assert!(first_page[0].expires_at_unix_seconds > 0);
    let next_page = grantor
        .list_pending_approvals(principal, approval, 1)
        .await
        .unwrap();
    assert_eq!(next_page.len(), 1);
    assert_eq!(next_page[0].id, other);
    assert_eq!(next_page[0].ttl_seconds, 65);
    assert_eq!(next_page[0].operation, IssuanceOperation::Rotate);
    assert!(grantor
        .list_pending_approvals(principal, other, 100)
        .await
        .unwrap()
        .is_empty());
    assert!(grantor
        .list_pending_approvals(actor, 0, 100)
        .await
        .unwrap()
        .is_empty());
    for (after, limit) in [(-1, 1), (0, 0), (0, 101)] {
        assert!(matches!(
            grantor
                .list_pending_approvals(principal, after, limit)
                .await,
            Err(IssuanceError::InvalidPage)
        ));
    }
    assert!(grantor.cancel_approval(principal, other).await.unwrap());
    assert!(matches!(
        issuer.issue(principal, cancelled, 62).await,
        Err(IssuanceError::Denied)
    ));
    assert!(matches!(
        issuer.rotate(principal, approval, 60).await,
        Err(IssuanceError::Denied)
    ));
    let selected = grantor
        .approve(principal, 60, IssuanceOperation::Issue)
        .await
        .unwrap();
    assert!(matches!(
        issuer.issue(actor, selected, 60).await,
        Err(IssuanceError::Denied)
    ));
    assert!(matches!(
        issuer.issue(principal, selected, 62).await,
        Err(IssuanceError::Denied)
    ));
    let cancelled_same_scope = grantor
        .approve(principal, 60, IssuanceOperation::Issue)
        .await
        .unwrap();
    assert!(grantor
        .cancel_approval(principal, cancelled_same_scope)
        .await
        .unwrap());
    assert!(matches!(
        issuer.issue(principal, cancelled_same_scope, 60).await,
        Err(IssuanceError::Denied)
    ));
    let proof = issuer.issue(principal, selected, 60).await.unwrap();
    assert!(matches!(
        issuer.issue(principal, selected, 60).await,
        Err(IssuanceError::Denied)
    ));
    let pending = grantor
        .list_pending_approvals(principal, 0, 100)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, approval);
    assert!(grantor.cancel_approval(principal, approval).await.unwrap());
    let consumed: String = sqlx::query_scalar(
        "SELECT consumed_session_id::text FROM identity.platform_admin_issuance_approvals WHERE id=$1",
    )
    .bind(selected)
    .fetch_one(&owner)
    .await
    .unwrap();
    assert_eq!(consumed, proof.id());
    assert!(grantor
        .list_pending_approvals(principal, 0, 100)
        .await
        .unwrap()
        .is_empty());
    assert!(!grantor.cancel_approval(principal, selected).await.unwrap());
    let cancelled_rotation = grantor
        .approve(principal, 600, IssuanceOperation::Rotate)
        .await
        .unwrap();
    assert!(grantor
        .cancel_approval(principal, cancelled_rotation)
        .await
        .unwrap());
    assert!(matches!(
        issuer.rotate(principal, cancelled_rotation, 600).await,
        Err(IssuanceError::Denied)
    ));
    let rotation_approval = grantor
        .approve(principal, 600, IssuanceOperation::Rotate)
        .await
        .unwrap();
    // Failure after the revoke statement must roll back both state and audit.
    sqlx::query(
        "CREATE FUNCTION identity.fixture_reject_new_proof() RETURNS trigger
         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture insertion denied'; END; $$",
    )
    .execute(&owner)
    .await
    .unwrap();
    sqlx::query("CREATE TRIGGER fixture_reject_new_proof BEFORE INSERT ON identity.platform_admin_sessions FOR EACH ROW EXECUTE FUNCTION identity.fixture_reject_new_proof()")
        .execute(&owner).await.unwrap();
    assert!(matches!(
        issuer.rotate(principal, rotation_approval, 600).await,
        Err(IssuanceError::Unavailable)
    ));
    sqlx::query("DROP TRIGGER fixture_reject_new_proof ON identity.platform_admin_sessions")
        .execute(&owner)
        .await
        .unwrap();
    sqlx::query("DROP FUNCTION identity.fixture_reject_new_proof()")
        .execute(&owner)
        .await
        .unwrap();
    assert_eq!(
        admin
            .change_lifecycle(proof.token(), organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::InvalidTransition)
    );
    let unconsumed: bool = sqlx::query_scalar(
        "SELECT consumed_session_id IS NULL FROM identity.platform_admin_issuance_approvals WHERE id=$1",
    )
    .bind(rotation_approval)
    .fetch_one(&owner)
    .await
    .unwrap();
    assert!(unconsumed);
    let rotated = issuer
        .rotate(principal, rotation_approval, 600)
        .await
        .unwrap();
    assert_ne!(proof.token(), rotated.token());
    assert_eq!(
        admin
            .change_lifecycle(proof.token(), organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    assert_eq!(
        admin
            .change_lifecycle(rotated.token(), organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::InvalidTransition)
    );
    assert!(!issuer.revoke(actor, rotated.id()).await.unwrap());
    assert!(issuer.revoke(principal, rotated.id()).await.unwrap());
    assert!(!issuer.revoke(principal, rotated.id()).await.unwrap());
    assert_eq!(
        admin
            .change_lifecycle(rotated.token(), organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    let audited: Vec<String> = sqlx::query_scalar(
        "SELECT event FROM identity.platform_admin_issuance_events
         WHERE principal_id=$1::uuid ORDER BY id",
    )
    .bind(principal.to_string())
    .fetch_all(&owner)
    .await
    .unwrap();
    assert_eq!(
        audited,
        [
            "grant_added",
            "session_issued",
            "session_revoked",
            "session_issued",
            "session_revoked"
        ]
    );
    let issuer_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity.platform_admin_issuance_events
         WHERE principal_id=$1::uuid AND operator_role='rsuite_catalog_issuer'",
    )
    .bind(principal.to_string())
    .fetch_one(&owner)
    .await
    .unwrap();
    assert_eq!(issuer_events, 4);
    for pool in [catalog.pool(), admin_catalog.pool()] {
        assert!(
            sqlx::query("SELECT * FROM identity.platform_admin_issuance_events")
                .execute(pool)
                .await
                .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM identity.platform_admin_issuance_events")
                .execute(pool)
                .await
                .is_err()
        );
    }
    #[cfg(unix)]
    {
        use r_i_infrastructure::protected_delivery::DeliveryError;
        use std::{
            fs::{self, DirBuilder},
            os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
        };
        let root = std::env::temp_dir().join(format!("rsuite-proof-{}", rotated.id()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let public = root.join("public");
        DirBuilder::new().mode(0o755).create(&public).unwrap();
        let linked = root.join("linked");
        symlink(&root, &linked).unwrap();
        let occupied = root.join("occupied");
        fs::write(&occupied, "sentinel").unwrap();
        let link = root.join("link");
        symlink(&occupied, &link).unwrap();
        let file_approval = grantor
            .approve(principal, 600, IssuanceOperation::Issue)
            .await
            .unwrap();
        for path in [
            public.join("proof"),
            linked.join("proof"),
            occupied.clone(),
            link,
        ] {
            assert_eq!(
                issuer
                    .issue_to_file(principal, file_approval, 600, &path)
                    .await,
                Err(DeliveryError::Destination)
            );
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM identity.platform_admin_issuance_events
             WHERE principal_id=$1::uuid",
        )
        .bind(principal.to_string())
        .fetch_one(&owner)
        .await
        .unwrap();
        assert_eq!(count, 5);
        assert!(fs::read_to_string(&occupied).unwrap() == "sentinel");
        let first_path = root.join("first");
        let first_id = issuer
            .issue_to_file(principal, file_approval, 600, &first_path)
            .await
            .unwrap();
        assert_eq!(
            fs::metadata(&first_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let first_token = fs::read_to_string(&first_path).unwrap();
        assert_eq!(first_token.len(), 43);
        assert_eq!(
            admin
                .change_lifecycle(&first_token, organization, LifecycleCommand::Activate)
                .await,
            Err(LifecycleAdminError::InvalidTransition)
        );
        let file_rotation = grantor
            .approve(principal, 600, IssuanceOperation::Rotate)
            .await
            .unwrap();
        let next_path = root.join("next");
        let next_id = issuer
            .rotate_to_file(principal, file_rotation, 600, &next_path)
            .await
            .unwrap();
        assert_ne!(first_id, next_id);
        assert_eq!(
            admin
                .change_lifecycle(&first_token, organization, LifecycleCommand::Activate)
                .await,
            Err(LifecycleAdminError::Denied)
        );
        let next_token = fs::read_to_string(&next_path).unwrap();
        assert_eq!(
            admin
                .change_lifecycle(&next_token, organization, LifecycleCommand::Activate)
                .await,
            Err(LifecycleAdminError::InvalidTransition)
        );
        assert!(issuer.revoke(principal, &next_id).await.unwrap());
        fs::remove_dir_all(&root).unwrap();
    }
    #[cfg(unix)]
    {
        use std::{fs, os::unix::fs::DirBuilderExt};
        let root = std::env::temp_dir().join(format!("rsuite-operator-{}", rotated.id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let principal_arg = principal.to_string();
        let issuer_url = std::env::var("R_SUITE_TEST_ISSUER_CATALOG_URL").unwrap();
        let grantor_url = std::env::var("R_SUITE_TEST_GRANTOR_CATALOG_URL").unwrap();
        let path = root.join("proof");
        let path_arg = path.to_str().unwrap();
        let before: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM identity.platform_admin_issuance_events WHERE principal_id=$1::uuid",
        )
        .bind(&principal_arg)
        .fetch_one(&owner)
        .await
        .unwrap();
        for var in [
            "R_SUITE_TEST_CATALOG_URL",
            "R_SUITE_TEST_ADMIN_CATALOG_URL",
            "R_SUITE_TEST_WORKER_CATALOG_URL",
            "R_SUITE_TEST_MIGRATION_URL",
        ] {
            let url = std::env::var(var).unwrap();
            let output = operator(&url, &["issue", &principal_arg, "1", "600", path_arg]);
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert!(!path.exists());
        }
        for args in [
            vec!["grant", "not-a-uuid"],
            vec!["issue", &principal_arg, "1", "901", path_arg],
            vec!["issue", &principal_arg, "1", "600", "relative"],
            vec!["grant", &principal_arg, "unexpected"],
        ] {
            let output = operator(&issuer_url, &args);
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
        }
        let after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM identity.platform_admin_issuance_events WHERE principal_id=$1::uuid",
        )
        .bind(&principal_arg)
        .fetch_one(&owner)
        .await
        .unwrap();
        assert_eq!(before, after);
        for output in [
            operator(&issuer_url, &["remove-grant", &principal_arg]),
            operator(&issuer_url, &["grant", &principal_arg]),
            operator(
                &grantor_url,
                &["issue", &principal_arg, "1", "600", path_arg],
            ),
        ] {
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
        }
        assert!(!path.exists());
        let output = operator(&grantor_url, &["remove-grant", &principal_arg]);
        assert!(output.status.success());
        assert_eq!(output.stdout, b"changed\n");
        let denied = operator(
            &issuer_url,
            &["issue", &principal_arg, "1", "600", path_arg],
        );
        assert!(!denied.status.success());
        assert!(!path.exists());
        let output = operator(&grantor_url, &["grant", &principal_arg]);
        assert!(output.status.success());
        assert_eq!(output.stdout, b"changed\n");
        let denied = operator(
            &issuer_url,
            &["issue", &principal_arg, "1", "600", path_arg],
        );
        assert!(!denied.status.success());
        assert!(!path.exists());
        let denied = operator(&issuer_url, &["approve-issue", &principal_arg, "600"]);
        assert!(!denied.status.success());
        let cancelled = operator(&grantor_url, &["approve-issue", &principal_arg, "600"]);
        assert!(cancelled.status.success());
        let cancellation_id = String::from_utf8(cancelled.stdout).unwrap();
        let cancellation_id = cancellation_id.trim();
        let denied = operator(
            &issuer_url,
            &["cancel-approval", &principal_arg, cancellation_id],
        );
        assert!(!denied.status.success());
        let cancelled = operator(
            &grantor_url,
            &["cancel-approval", &principal_arg, cancellation_id],
        );
        assert!(cancelled.status.success());
        assert_eq!(cancelled.stdout, b"changed\n");
        let repeated = operator(
            &grantor_url,
            &["cancel-approval", &principal_arg, cancellation_id],
        );
        assert!(repeated.status.success());
        assert_eq!(repeated.stdout, b"unchanged\n");
        let denied = operator(
            &issuer_url,
            &["issue", &principal_arg, "1", "600", path_arg],
        );
        assert!(!denied.status.success());
        assert!(!path.exists());
        let approved = operator(&grantor_url, &["approve-issue", &principal_arg, "600"]);
        assert!(approved.status.success());
        let approved_id = String::from_utf8(approved.stdout).unwrap();
        let approved_id = approved_id.trim();
        assert!(approved_id.parse::<i64>().unwrap() > 0);
        let listed = operator(&grantor_url, &["list-approvals", &principal_arg, "0", "10"]);
        assert!(listed.status.success());
        let listing = String::from_utf8(listed.stdout).unwrap();
        let fields: Vec<_> = listing.trim().split('\t').collect();
        assert_eq!(fields.len(), 4);
        assert!(fields[0].parse::<i64>().unwrap() > 0);
        assert_eq!(fields[1], "issue");
        assert_eq!(fields[2], "600");
        assert!(fields[3].parse::<i64>().unwrap() > 0);
        let denied = operator(&issuer_url, &["list-approvals", &principal_arg, "0", "10"]);
        assert!(!denied.status.success());
        assert!(denied.stdout.is_empty());
        let legacy = operator(&issuer_url, &["issue", &principal_arg, "600", path_arg]);
        assert!(!legacy.status.success());
        assert!(!path.exists());
        let output = operator(
            &issuer_url,
            &["issue", &principal_arg, approved_id, "600", path_arg],
        );
        assert!(output.status.success());
        let session = String::from_utf8(output.stdout).unwrap();
        let session = session.trim();
        assert_eq!(session.len(), 36);
        let token = fs::read_to_string(&path).unwrap();
        assert!(!session.contains(&token));
        assert_eq!(
            admin
                .change_lifecycle(&token, organization, LifecycleCommand::Activate)
                .await,
            Err(LifecycleAdminError::InvalidTransition)
        );
        let approved = operator(&grantor_url, &["approve-rotate", &principal_arg, "600"]);
        assert!(approved.status.success());
        let rotation_id = String::from_utf8(approved.stdout).unwrap();
        let rotation_id = rotation_id.trim();
        let next_path = root.join("rotated");
        let output = operator(
            &issuer_url,
            &[
                "rotate",
                &principal_arg,
                rotation_id,
                "600",
                next_path.to_str().unwrap(),
            ],
        );
        assert!(output.status.success());
        let next_id = String::from_utf8(output.stdout).unwrap();
        let next_id = next_id.trim();
        let next_token = fs::read_to_string(&next_path).unwrap();
        assert!(!next_id.contains(&next_token));
        assert_ne!(session, next_id);
        assert_eq!(
            admin
                .change_lifecycle(&token, organization, LifecycleCommand::Activate)
                .await,
            Err(LifecycleAdminError::Denied)
        );
        assert_eq!(
            admin
                .change_lifecycle(&next_token, organization, LifecycleCommand::Activate)
                .await,
            Err(LifecycleAdminError::InvalidTransition)
        );
        let wrong_role = operator(
            &grantor_url,
            &["revoke-approval-session", &principal_arg, rotation_id],
        );
        assert!(!wrong_role.status.success());
        assert!(wrong_role.stdout.is_empty());
        let output = operator(
            &issuer_url,
            &["revoke-approval-session", &principal_arg, rotation_id],
        );
        assert!(output.status.success());
        assert_eq!(output.stdout, b"changed\n");
        let output = operator(
            &issuer_url,
            &["revoke-approval-session", &principal_arg, rotation_id],
        );
        assert!(output.status.success());
        assert_eq!(output.stdout, b"unchanged\n");
        let output = operator(&issuer_url, &["revoke", &principal_arg, next_id]);
        assert!(output.status.success());
        assert_eq!(output.stdout, b"unchanged\n");
        assert_eq!(
            admin
                .change_lifecycle(&next_token, organization, LifecycleCommand::Activate)
                .await,
            Err(LifecycleAdminError::Denied)
        );
        fs::remove_dir_all(&root).unwrap();
    }
    // Recover a committed issuance without relying on the session ID returned by
    // the original process. Another approval of identical scope is unaffected.
    let recovery_approval = grantor
        .approve(principal, 600, IssuanceOperation::Issue)
        .await
        .unwrap();
    let retained_approval = grantor
        .approve(principal, 600, IssuanceOperation::Issue)
        .await
        .unwrap();
    for id in [0, i64::MAX, cancelled_same_scope, recovery_approval] {
        assert!(!issuer.revoke_approval_session(principal, id).await.unwrap());
    }
    let recovered = issuer
        .issue(principal, recovery_approval, 600)
        .await
        .unwrap();
    let retained = issuer
        .issue(principal, retained_approval, 600)
        .await
        .unwrap();
    assert!(!issuer
        .revoke_approval_session(actor, recovery_approval)
        .await
        .unwrap());
    assert!(issuer
        .revoke_approval_session(principal, recovery_approval)
        .await
        .unwrap());
    assert!(!issuer
        .revoke_approval_session(principal, recovery_approval)
        .await
        .unwrap());
    assert_eq!(
        admin
            .change_lifecycle(recovered.token(), organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    assert_eq!(
        admin
            .change_lifecycle(retained.token(), organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::InvalidTransition)
    );
    let revocations: Vec<String> = sqlx::query_scalar(
        "SELECT session_id::text FROM identity.platform_admin_issuance_events
         WHERE principal_id=$1::uuid AND event='session_revoked'
           AND session_id IN ($2::uuid,$3::uuid)",
    )
    .bind(principal.to_string())
    .bind(recovered.id())
    .bind(retained.id())
    .fetch_all(&owner)
    .await
    .unwrap();
    assert_eq!(revocations, [recovered.id()]);
    let (admin_session, admin_token) = issue_admin_session(&owner, principal).await;
    assert_eq!(
        admin
            .change_lifecycle(first.token(), organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    assert_eq!(
        admin
            .change_lifecycle(&admin_token, organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::InvalidTransition)
    );
    sqlx::query("UPDATE identity.organizations SET provisioning_state='ready' WHERE id=$1::uuid")
        .bind(organization.to_string())
        .execute(&owner)
        .await
        .unwrap();
    // Even a ready organization cannot be activated by a raw runtime write.
    for statement in [
        "UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid",
        "UPDATE identity.organizations SET lifecycle_state=lifecycle_state WHERE id=$1::uuid",
        "INSERT INTO identity.organizations(id,slug,display_name,lifecycle_state) SELECT id,'forged','Forged','pending' FROM identity.organizations WHERE id=$1::uuid AND false",
    ] {
        let mut tx = catalog.pool().begin().await.unwrap();
        let result = sqlx::query(statement)
            .bind(organization.to_string())
            .execute(&mut *tx)
            .await;
        tx.rollback().await.unwrap();
        assert!(
            matches!(result, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501")),
            "direct lifecycle write must be denied: {statement}"
        );
    }
    sqlx::query("UPDATE identity.organizations SET display_name='Renamed' WHERE id=$1::uuid")
        .bind(organization.to_string())
        .execute(catalog.pool())
        .await
        .unwrap();
    let native = svc
        .login_for("auth-alice", password, 3600, SessionAudience::Native)
        .await
        .unwrap();
    assert_eq!(
        admin
            .change_lifecycle(native.token(), organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    assert_eq!(
        admin
            .change_lifecycle(&admin_token, unknown, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::NotFound)
    );
    for command in [
        LifecycleCommand::Activate,
        LifecycleCommand::Suspend,
        LifecycleCommand::Activate,
        LifecycleCommand::Suspend,
        LifecycleCommand::Archive,
    ] {
        assert_eq!(
            admin
                .change_lifecycle(&admin_token, organization, command)
                .await,
            Ok(true)
        );
    }
    assert_eq!(
        admin
            .change_lifecycle(&admin_token, organization, LifecycleCommand::Archive)
            .await,
        Ok(false)
    );
    assert_eq!(
        admin
            .change_lifecycle(&admin_token, organization, LifecycleCommand::Activate)
            .await,
        Err(LifecycleAdminError::InvalidTransition)
    );
    let events: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT from_state,to_state,actor_id::text,privileged_session_id::text
         FROM identity.organization_lifecycle_admin_events
         WHERE organization_id=$1::uuid ORDER BY id",
    )
    .bind(organization.to_string())
    .fetch_all(&owner)
    .await
    .unwrap();
    assert_eq!(events.len(), 5);
    for ((from, to, actor_id, session_id), (expected_from, expected_to)) in events.iter().zip([
        ("pending", "active"),
        ("active", "suspended"),
        ("suspended", "active"),
        ("active", "suspended"),
        ("suspended", "archived"),
    ]) {
        assert_eq!((from.as_str(), to.as_str()), (expected_from, expected_to));
        assert_eq!(actor_id, &principal.to_string());
        assert_eq!(session_id, &admin_session);
    }
    let former_grant_approval = grantor
        .approve(principal, 63, IssuanceOperation::Issue)
        .await
        .unwrap();
    assert!(grantor.remove_grant(principal).await.unwrap());
    assert!(!grantor.remove_grant(principal).await.unwrap());
    assert_eq!(
        admin
            .change_lifecycle(&admin_token, organization, LifecycleCommand::Archive)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    assert!(grantor.grant(principal).await.unwrap());
    assert!(!grantor.grant(principal).await.unwrap());
    assert!(issuer
        .revoke_approval_session(principal, retained_approval)
        .await
        .unwrap());
    assert!(!issuer
        .revoke_approval_session(principal, retained_approval)
        .await
        .unwrap());
    assert!(grantor
        .list_pending_approvals(principal, 0, 100)
        .await
        .unwrap()
        .is_empty());
    assert!(matches!(
        issuer.issue(principal, former_grant_approval, 63).await,
        Err(IssuanceError::Denied)
    ));
    let wrong_audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity.platform_admin_issuance_events
         WHERE principal_id=$1::uuid
           AND ((event IN ('grant_added','grant_removed') AND operator_role='rsuite_catalog_issuer')
             OR (event IN ('session_issued','session_revoked') AND operator_role='rsuite_catalog_grantor'))",
    )
    .bind(principal.to_string())
    .fetch_one(&owner)
    .await
    .unwrap();
    assert_eq!(wrong_audit, 0);
    let grantor_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity.platform_admin_issuance_events
         WHERE principal_id=$1::uuid AND operator_role='rsuite_catalog_grantor'",
    )
    .bind(principal.to_string())
    .fetch_one(&owner)
    .await
    .unwrap();
    assert_eq!(grantor_events, if cfg!(unix) { 4 } else { 2 });
    assert!(!grantor
        .cancel_approval(principal, former_grant_approval)
        .await
        .unwrap());
    // Two independent logins race on one current approval. Exactly one wins.
    let racing = grantor
        .approve(principal, 64, IssuanceOperation::Issue)
        .await
        .unwrap();
    let (cancellation, issuance) =
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(
                grantor.cancel_approval(principal, racing),
                issuer.issue(principal, racing, 64)
            )
        })
        .await
        .unwrap();
    let cancelled = cancellation.unwrap();
    let state: (bool, bool) = sqlx::query_as(
        "SELECT cancelled_at IS NOT NULL, consumed_session_id IS NOT NULL
         FROM identity.platform_admin_issuance_approvals WHERE id=$1",
    )
    .bind(racing)
    .fetch_one(&owner)
    .await
    .unwrap();
    if cancelled {
        assert!(matches!(issuance, Err(IssuanceError::Denied)));
        assert_eq!(state, (true, false));
    } else {
        let issued = issuance.unwrap();
        assert_eq!(state, (false, true));
        assert!(issuer.revoke(principal, issued.id()).await.unwrap());
    }
    // Regranting the same principal must not resurrect the former grant's token.
    assert_eq!(
        admin
            .change_lifecycle(&admin_token, organization, LifecycleCommand::Archive)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    let (revoked_id, revoked_token) = issue_admin_session(&owner, principal).await;
    sqlx::query("UPDATE identity.platform_admin_sessions SET revoked_at=clock_timestamp() WHERE id=$1::uuid")
        .bind(revoked_id)
        .execute(&owner)
        .await
        .unwrap();
    assert_eq!(
        admin
            .change_lifecycle(&revoked_token, organization, LifecycleCommand::Archive)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    let (expired_id, expired_token) = issue_admin_session(&owner, principal).await;
    sqlx::query("UPDATE identity.platform_admin_sessions SET issued_at=clock_timestamp()-interval '2 minutes',expires_at=clock_timestamp()-interval '1 minute' WHERE id=$1::uuid")
        .bind(expired_id)
        .execute(&owner)
        .await
        .unwrap();
    assert_eq!(
        admin
            .change_lifecycle(&expired_token, organization, LifecycleCommand::Archive)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    let (_, current_admin_token) = issue_admin_session(&owner, principal).await;
    for statement in [
        "SELECT * FROM identity.platform_admin_sessions",
        "INSERT INTO identity.platform_admin_sessions(id,principal_id,grant_id,token_digest,expires_at) SELECT id,principal_id,grant_id,token_digest,expires_at FROM identity.platform_admin_sessions WHERE false",
        "UPDATE identity.platform_admin_sessions SET revoked_at=NULL",
        "SELECT identity.change_privileged_organization_lifecycle(NULL::bytea,NULL::uuid,'active')",
        "SELECT identity.change_organization_lifecycle(NULL::bytea,NULL::uuid,'active')",
    ] {
        assert!(sqlx::query(statement).execute(catalog.pool()).await.is_err());
    }
    for statement in [
        "SELECT * FROM identity.platform_admin_sessions",
        "SELECT * FROM identity.sessions",
        "SELECT * FROM identity.password_credentials",
        "UPDATE identity.organizations SET lifecycle_state='active'",
        "INSERT INTO identity.platform_lifecycle_admins(principal_id) SELECT id FROM identity.principals LIMIT 1",
    ] {
        assert!(sqlx::query(statement)
            .execute(admin_catalog.pool())
            .await
            .is_err());
    }
    let digest: Vec<u8> =
        sqlx::query_scalar("SELECT token_digest FROM identity.sessions WHERE id=$1::uuid")
            .bind(first.id())
            .fetch_one(catalog.pool())
            .await
            .unwrap();
    assert_eq!(digest.len(), 32);
    assert_ne!(digest, first.token().as_bytes());
    let ordinary_proof: String = sqlx::query_scalar(
        "SELECT identity.change_privileged_organization_lifecycle($1,$2::uuid,'archived')",
    )
    .bind(&digest)
    .bind(organization.to_string())
    .fetch_one(admin_catalog.pool())
    .await
    .unwrap();
    assert_eq!(ordinary_proof, "denied");
    assert!(sqlx::query_scalar::<_, String>(
        "SELECT identity.change_privileged_organization_lifecycle($1,$2::uuid,'archived')",
    )
    .bind(&digest)
    .bind(organization.to_string())
    .fetch_one(catalog.pool())
    .await
    .is_err());
    assert!(svc.logout(first.token()).await.unwrap());
    assert!(!svc.logout(first.token()).await.unwrap());
    assert_eq!(
        svc.authenticate(first.token()).await,
        Err(AuthError::InvalidSession)
    );
    assert_eq!(
        admin
            .change_lifecycle(first.token(), organization, LifecycleCommand::Archive)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    assert_eq!(svc.authenticate(second.token()).await.unwrap(), principal);
    let expired = svc.login("auth-alice", password, 3600).await.unwrap();
    sqlx::query("UPDATE identity.sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1::uuid").bind(expired.id()).execute(&owner).await.unwrap();
    assert_eq!(
        svc.authenticate(expired.token()).await,
        Err(AuthError::InvalidSession)
    );
    assert_eq!(
        admin
            .change_lifecycle(expired.token(), organization, LifecycleCommand::Archive)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    svc.set_password(principal, next, actor).await.unwrap();
    // Ordinary password rotation cannot mint, alter or rotate privileged proofs.
    assert_eq!(
        admin
            .change_lifecycle(
                &current_admin_token,
                organization,
                LifecycleCommand::Archive
            )
            .await,
        Ok(false)
    );
    assert_eq!(
        svc.authenticate(second.token()).await,
        Err(AuthError::InvalidSession)
    );
    assert_eq!(
        admin
            .change_lifecycle(second.token(), organization, LifecycleCommand::Archive)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    assert!(matches!(
        svc.login("auth-alice", password, 3600).await,
        Err(AuthError::InvalidCredentials)
    ));
    let current = svc.login("auth-alice", next, 3600).await.unwrap();
    let pending_before_disable = grantor
        .approve(principal, 66, IssuanceOperation::Issue)
        .await
        .unwrap();
    assert_eq!(
        grantor
            .list_pending_approvals(principal, 0, 100)
            .await
            .unwrap()[0]
            .id,
        pending_before_disable
    );
    sqlx::query("UPDATE identity.principals SET status='disabled' WHERE id=$1::uuid")
        .bind(principal.to_string())
        .execute(catalog.pool())
        .await
        .unwrap();
    assert_eq!(
        svc.authenticate(current.token()).await,
        Err(AuthError::InvalidSession)
    );
    assert!(matches!(
        svc.login("auth-alice", next, 3600).await,
        Err(AuthError::InvalidCredentials)
    ));
    assert_eq!(
        admin
            .change_lifecycle(current.token(), organization, LifecycleCommand::Archive)
            .await,
        Err(LifecycleAdminError::Denied)
    );
    assert_eq!(
        admin
            .change_lifecycle(
                &current_admin_token,
                organization,
                LifecycleCommand::Archive
            )
            .await,
        Err(LifecycleAdminError::Denied)
    );
    assert!(grantor
        .list_pending_approvals(principal, 0, 100)
        .await
        .unwrap()
        .is_empty());
    assert!(svc.set_password(principal, password, actor).await.is_err());
    assert!(sqlx::query("DELETE FROM identity.authentication_events")
        .execute(catalog.pool())
        .await
        .is_err());
    let worker = r_suite_postgres::WorkerCatalogPool::connect(
        &std::env::var("R_SUITE_TEST_WORKER_CATALOG_URL").unwrap(),
        PoolConfig::new(1).unwrap(),
    )
    .await
    .unwrap();
    for statement in [
        "SELECT * FROM identity.platform_lifecycle_admins",
        "INSERT INTO identity.platform_lifecycle_admins(principal_id) SELECT id FROM identity.principals LIMIT 1",
        "DELETE FROM identity.platform_lifecycle_admins",
        "SELECT identity.change_privileged_organization_lifecycle(NULL::bytea,NULL::uuid,'active')",
        "SELECT * FROM identity.platform_admin_sessions",
        "SELECT identity.cancel_platform_admin_issuance(NULL::uuid,1)",
        "SELECT identity.revoke_platform_admin_approval_session(NULL::uuid,1)",
        "SELECT * FROM identity.list_pending_platform_admin_approvals(NULL::uuid,0,10)",
        "UPDATE identity.platform_admin_issuance_approvals SET cancelled_at=NULL",
        "UPDATE identity.organization_lifecycle_admin_events SET to_state='archived'",
        "DELETE FROM identity.organization_lifecycle_admin_events",
    ] {
        assert!(sqlx::query(statement).execute(worker.pool()).await.is_err());
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity.organization_lifecycle_admin_events WHERE organization_id=$1::uuid",
    )
    .bind(organization.to_string())
    .fetch_one(&owner)
    .await
    .unwrap();
    assert_eq!(count, 5);
    worker.pool().close().await;
    admin_catalog.pool().close().await;
    owner.close().await;
    catalog.pool().close().await;
    assert_eq!(
        svc.authenticate(current.token()).await,
        Err(AuthError::Unavailable)
    );
}

async fn issue_admin_session(owner: &sqlx::PgPool, principal: PrincipalId) -> (String, String) {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use ring::{
        digest,
        rand::{SecureRandom, SystemRandom},
    };
    let mut secret = [0u8; 32];
    SystemRandom::new().fill(&mut secret).unwrap();
    let hash = digest::digest(&digest::SHA256, &secret);
    let id: String = sqlx::query_scalar(
        "INSERT INTO identity.platform_admin_sessions(id,principal_id,grant_id,token_digest,expires_at)
         SELECT gen_random_uuid(),principal_id,grant_id,$2,clock_timestamp()+interval '10 minutes'
         FROM identity.platform_lifecycle_admins WHERE principal_id=$1::uuid RETURNING id::text",
    )
    .bind(principal.to_string())
    .bind(hash.as_ref())
    .fetch_one(owner)
    .await
    .unwrap();
    (id, URL_SAFE_NO_PAD.encode(secret))
}

#[cfg(unix)]
fn operator(url: &str, args: &[&str]) -> std::process::Output {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_r-suite-privileged-operator"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // An invalid command may exit before reading stdin.
    let _ = child.stdin.take().unwrap().write_all(url.as_bytes());
    let output = child.wait_with_output().unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains(url));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(url));
    output
}
