use r_i_application::operator_registry::{EnrollmentError, OperatorRegistry};
use r_i_domain::{
    operator::{OperatorCommand, OperatorId, OperatorRole},
    principals::PrincipalId,
};
use r_i_infrastructure::{
    operator_registry::PgOperatorRegistry, operator_scope::prepare_operator_scope,
    operator_scope_store::PgOperatorScopeStore,
};

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn independent_enrollment_is_versioned_and_isolated() {
    let owner_url = std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap();
    let registry = PgOperatorRegistry::connect(&owner_url).await.unwrap();
    let owner = sqlx::PgPool::connect(&owner_url).await.unwrap();
    let first = OperatorId::from_bytes([171; 16]).unwrap();
    let second = OperatorId::from_bytes([172; 16]).unwrap();
    let old = [1_u8; 32];
    let new = [2_u8; 32];
    let other = [3_u8; 32];
    // Opaque fixture public material, not a verified WebAuthn credential.
    let key = [4_u8; 64];

    for (id, material) in [
        (&[][..], &key[..]),
        (&old[..], &[][..]),
        (&[0_u8; 1025][..], &key[..]),
        (&old[..], &[0_u8; 4097][..]),
    ] {
        assert_eq!(
            registry
                .register(first, OperatorRole::Grantor, id, material)
                .await,
            Err(EnrollmentError::InvalidInput)
        );
    }
    assert_eq!(
        registry
            .register(first, OperatorRole::Grantor, &old, &key)
            .await,
        Ok(())
    );
    assert_eq!(
        registry
            .register(first, OperatorRole::Issuer, &other, &key)
            .await,
        Err(EnrollmentError::Conflict)
    );
    assert_eq!(
        registry
            .register(second, OperatorRole::Issuer, &old, &key)
            .await,
        Err(EnrollmentError::Conflict)
    );
    assert_eq!(
        registry
            .register(second, OperatorRole::Issuer, &other, &key)
            .await,
        Ok(())
    );
    let current = registry.find_current(&old).await.unwrap().unwrap();
    assert_eq!(current.enrollment.operator, first);
    assert_eq!(current.enrollment.role, OperatorRole::Grantor);
    assert_eq!(current.enrollment.credential_generation, 1);
    assert!(current.enrollment.enabled);
    assert_eq!(current.public_material, key);
    let store = PgOperatorScopeStore::connect(&owner_url).await.unwrap();
    let another_store = PgOperatorScopeStore::connect(&owner_url).await.unwrap();
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&owner)
            .await
            .unwrap();
    let now = u64::try_from(now).unwrap();
    let command = OperatorCommand::Grant {
        principal: PrincipalId::from_bytes([174; 16]).unwrap(),
    };
    let prepare = |now, lifetime| {
        prepare_operator_scope(&current.enrollment, command, &[11; 32], now, lifetime).unwrap()
    };
    let scope = prepare(now, 300);
    let unregistered = prepare(now, 300);
    let stale = prepare(now, 300);
    let expired = prepare(now - 301, 300);
    let future = prepare(now + 600, 300);
    assert!(!store.retire(&unregistered).await.unwrap());
    assert!(!store.record(&expired).await.unwrap());
    assert!(!store.record(&future).await.unwrap());
    assert!(store.record(&scope).await.unwrap());
    assert!(!store.record(&scope).await.unwrap());
    assert!(store.record(&stale).await.unwrap());
    let wrong_commitment: bool =
        sqlx::query_scalar("SELECT identity.retire_platform_operator_scope($1::uuid,$2,$3)")
            .bind(first.to_string())
            .bind(&scope.binding().nonce[..])
            .bind(&[0_u8; 32][..])
            .fetch_one(&owner)
            .await
            .unwrap();
    assert!(!wrong_commitment);
    let wrong_operator: bool =
        sqlx::query_scalar("SELECT identity.retire_platform_operator_scope($1::uuid,$2,$3)")
            .bind(second.to_string())
            .bind(&scope.binding().nonce[..])
            .bind(&scope.commitment()[..])
            .fetch_one(&owner)
            .await
            .unwrap();
    assert!(!wrong_operator);
    let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(store.retire(&scope), another_store.retire(&scope))
    })
    .await
    .unwrap();
    assert_ne!(a.unwrap(), b.unwrap());
    assert!(!store.retire(&scope).await.unwrap());
    assert!(!store.record(&scope).await.unwrap());
    let retired: bool = sqlx::query_scalar(
        "SELECT retired_at IS NOT NULL AND retired_by_role='rsuite_catalog_owner'
         FROM identity.platform_operator_scopes WHERE nonce=$1",
    )
    .bind(&scope.binding().nonce[..])
    .fetch_one(&owner)
    .await
    .unwrap();
    assert!(retired);

    assert_eq!(
        registry.rotate(first, 2, &new, &key).await,
        Err(EnrollmentError::Denied)
    );
    assert_eq!(
        registry.rotate(first, 1, &other, &key).await,
        Err(EnrollmentError::Conflict)
    );
    assert!(registry.find_current(&old).await.unwrap().is_some());
    assert_eq!(registry.rotate(first, 1, &new, &key).await, Ok(2));
    assert!(registry.find_current(&old).await.unwrap().is_none());
    let current = registry.find_current(&new).await.unwrap().unwrap();
    assert_eq!(current.enrollment.credential_generation, 2);
    assert_eq!(current.enrollment.role, OperatorRole::Grantor);
    assert!(!store.retire(&stale).await.unwrap());
    assert!(!store.record(&unregistered).await.unwrap());
    let disable_scope =
        prepare_operator_scope(&current.enrollment, command, &[11; 32], now, 300).unwrap();
    assert!(store.record(&disable_scope).await.unwrap());
    // Simulate expiration using the trusted fixture owner only.
    let timed_out =
        prepare_operator_scope(&current.enrollment, command, &[11; 32], now, 300).unwrap();
    assert!(store.record(&timed_out).await.unwrap());
    sqlx::query(
        "UPDATE identity.platform_operator_scopes
         SET issued_at_seconds=$2,expires_at_seconds=$3 WHERE nonce=$1",
    )
    .bind(&timed_out.binding().nonce[..])
    .bind(i64::try_from(now - 301).unwrap())
    .bind(i64::try_from(now - 1).unwrap())
    .execute(&owner)
    .await
    .unwrap();
    assert!(!store.retire(&timed_out).await.unwrap());
    assert_eq!(
        registry.rotate(second, 1, &old, &key).await,
        Err(EnrollmentError::Conflict)
    );
    assert_eq!(
        registry.disable(first, 1).await,
        Err(EnrollmentError::Denied)
    );
    assert_eq!(registry.disable(first, 2).await, Ok(true));
    assert!(!store.retire(&disable_scope).await.unwrap());
    assert_eq!(registry.disable(first, 2).await, Ok(false));
    assert!(registry.find_current(&new).await.unwrap().is_none());
    assert_eq!(
        registry.rotate(first, 2, &[5; 32], &key).await,
        Err(EnrollmentError::Denied)
    );
    assert!(registry.find_current(&other).await.unwrap().is_some());
    let another = PgOperatorRegistry::connect(&owner_url).await.unwrap();
    let left = [6_u8; 32];
    let right = [7_u8; 32];
    let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            registry.rotate(second, 1, &left, &key),
            another.rotate(second, 1, &right, &key)
        )
    })
    .await
    .unwrap();
    let winner = match (a, b) {
        (Ok(2), Err(EnrollmentError::Denied)) => left,
        (Err(EnrollmentError::Denied), Ok(2)) => right,
        results => panic!("unexpected concurrent rotation outcomes: {results:?}"),
    };
    assert!(registry.find_current(&other).await.unwrap().is_none());
    assert_eq!(
        registry
            .find_current(&winner)
            .await
            .unwrap()
            .unwrap()
            .enrollment
            .credential_generation,
        2
    );
    let invalid =
        sqlx::query("SELECT identity.register_platform_operator($1::uuid,'issuer',$2,$3)")
            .bind(OperatorId::from_bytes([173; 16]).unwrap().to_string())
            .bind(&[] as &[u8])
            .bind(&key[..])
            .execute(&owner)
            .await;
    assert!(
        matches!(invalid, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("23514"))
    );
    let invalid_operator_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM identity.platform_operators WHERE id=$1::uuid")
            .bind(OperatorId::from_bytes([173; 16]).unwrap().to_string())
            .fetch_one(&owner)
            .await
            .unwrap();
    assert_eq!(invalid_operator_count, 0);
    let events: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT event,generation,operator_role FROM identity.platform_operator_enrollment_events
         WHERE operator_id=$1::uuid ORDER BY id",
    )
    .bind(first.to_string())
    .fetch_all(&owner)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            (
                "registered".to_owned(),
                1,
                "rsuite_catalog_owner".to_owned()
            ),
            ("rotated".to_owned(), 2, "rsuite_catalog_owner".to_owned()),
            ("disabled".to_owned(), 2, "rsuite_catalog_owner".to_owned()),
        ]
    );

    for var in [
        "R_SUITE_TEST_CATALOG_URL",
        "R_SUITE_TEST_WORKER_CATALOG_URL",
        "R_SUITE_TEST_ADMIN_CATALOG_URL",
        "R_SUITE_TEST_ISSUER_CATALOG_URL",
        "R_SUITE_TEST_GRANTOR_CATALOG_URL",
    ] {
        let url = std::env::var(var).unwrap();
        assert!(PgOperatorRegistry::connect(&url).await.is_err());
        assert!(PgOperatorScopeStore::connect(&url).await.is_err());
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        for statement in [
            "SELECT * FROM identity.platform_operators",
            "SELECT * FROM identity.platform_operator_credentials",
            "SELECT * FROM identity.platform_operator_enrollment_events",
            "UPDATE identity.platform_operators SET disabled_at=NULL",
            "DELETE FROM identity.platform_operator_credentials",
            "DELETE FROM identity.platform_operator_enrollment_events",
            "SELECT identity.register_platform_operator(NULL::uuid,'issuer',NULL::bytea,NULL::bytea)",
            "SELECT identity.rotate_platform_operator(NULL::uuid,1,NULL::bytea,NULL::bytea)",
            "SELECT identity.disable_platform_operator(NULL::uuid,1)",
            "SELECT * FROM identity.platform_operator_scopes",
            "UPDATE identity.platform_operator_scopes SET retired_at=NULL",
            "DELETE FROM identity.platform_operator_scopes",
            "SELECT identity.record_platform_operator_scope(NULL::uuid,1,'issuer',NULL::bytea,NULL::bytea,0,1)",
            "SELECT identity.retire_platform_operator_scope(NULL::uuid,NULL::bytea,NULL::bytea)",
        ] {
            let result = sqlx::query(statement).execute(&pool).await;
            assert!(matches!(result, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501")));
        }
        pool.close().await;
    }
    owner.close().await;
}
