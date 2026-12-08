use r_i_domain::{principals::PrincipalId, OrganizationId};
use r_i_infrastructure::{
    authentication::{AuthService, PasswordEngine, SessionAudience},
    principals::PgOrganizationSummaryReader,
};
use r_suite_cache::data::{
    CacheApplication, CacheKey, CachePayload, CacheRevision, CacheScope, CacheTtl, DataCache,
    DataCacheError,
};
use r_suite_postgres::{CatalogPool, OwnerCatalogPool, PoolConfig};

#[tokio::test]
#[ignore = "requires isolated catalog and data Valkey"]
async fn member_summary_reads_are_revision_scoped_and_fail_closed() {
    let owner = OwnerCatalogPool::connect(&std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
        .await
        .unwrap();
    let runtime = CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(1).unwrap(),
    )
    .await
    .unwrap();
    let cache = DataCache::connect(
        &std::env::var("R_SUITE_CACHE_WORKER_VALKEY_URL").unwrap(),
        true,
    )
    .await
    .unwrap();
    let org = OrganizationId::from_bytes([167; 16]).unwrap();
    let member = PrincipalId::from_bytes([168; 16]).unwrap();
    let stranger = PrincipalId::from_bytes([169; 16]).unwrap();
    sqlx::query("INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,'summary-reader-fixture','Before')")
        .bind(org.to_string()).execute(runtime.pool()).await.unwrap();
    sqlx::query("UPDATE identity.organizations SET provisioning_state='ready',lifecycle_state='active' WHERE id=$1::uuid")
        .bind(org.to_string()).execute(owner.pool()).await.unwrap();
    for (id, handle) in [
        (member, "summary-reader-member"),
        (stranger, "summary-reader-stranger"),
    ] {
        sqlx::query("INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,$2,'Reader')")
            .bind(id.to_string()).bind(handle).execute(runtime.pool()).await.unwrap();
    }
    sqlx::query(
        "INSERT INTO identity.memberships(principal_id,organization_id) VALUES($1::uuid,$2::uuid)",
    )
    .bind(member.to_string())
    .bind(org.to_string())
    .execute(runtime.pool())
    .await
    .unwrap();
    let reader = PgOrganizationSummaryReader::new(&runtime, cache.clone());
    let revision = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT summary_revision FROM identity.organizations WHERE id=$1::uuid",
        )
        .bind(org.to_string())
        .fetch_one(runtime.pool())
    };
    let key = |value| {
        CacheKey::for_revision(
            CacheScope::new(*org.as_bytes(), CacheApplication::Identity).unwrap(),
            "organization-summary",
            *org.as_bytes(),
            CacheRevision::new(value).unwrap(),
        )
        .unwrap()
    };
    let old = key(revision().await.unwrap());
    assert_eq!(
        reader
            .get(member, org)
            .await
            .unwrap()
            .unwrap()
            .display_name(),
        "Before"
    );
    let payload = cache.get(&old).await.unwrap().unwrap();
    assert!(reader.get(stranger, org).await.unwrap().is_none());
    sqlx::query("UPDATE identity.organizations SET display_name='After' WHERE id=$1::uuid")
        .bind(org.to_string())
        .execute(runtime.pool())
        .await
        .unwrap();
    let current = key(revision().await.unwrap());
    cache
        .put(&old, &payload, CacheTtl::new(60).unwrap())
        .await
        .unwrap();
    assert_eq!(
        reader
            .get(member, org)
            .await
            .unwrap()
            .unwrap()
            .display_name(),
        "After"
    );
    cache
        .put(&current, &payload, CacheTtl::new(60).unwrap())
        .await
        .unwrap();
    assert_eq!(
        reader
            .get(member, org)
            .await
            .unwrap()
            .unwrap()
            .display_name(),
        "After"
    );
    cache
        .put(
            &current,
            &CachePayload::new(b"invalid").unwrap(),
            CacheTtl::new(60).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        reader
            .get(member, org)
            .await
            .unwrap()
            .unwrap()
            .display_name(),
        "After"
    );
    sqlx::query("UPDATE identity.memberships SET status='disabled' WHERE principal_id=$1::uuid AND organization_id=$2::uuid")
        .bind(member.to_string()).bind(org.to_string()).execute(runtime.pool()).await.unwrap();
    assert!(reader.get(member, org).await.unwrap().is_none());
    sqlx::query("UPDATE identity.memberships SET status='active' WHERE principal_id=$1::uuid AND organization_id=$2::uuid")
        .bind(member.to_string()).bind(org.to_string()).execute(owner.pool()).await.unwrap();
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
        .bind(org.to_string())
        .execute(owner.pool())
        .await
        .unwrap();
    assert!(reader.get(member, org).await.unwrap().is_none());
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
        .bind(org.to_string())
        .execute(owner.pool())
        .await
        .unwrap();
    // Session eligibility is evaluated by PostgreSQL, even with a warm key.
    let auth = AuthService::new(&runtime, PasswordEngine::new(1).unwrap());
    let password = "fixture-only-session-password";
    auth.set_password(member, password, member).await.unwrap();
    let session = auth
        .login_for(
            "summary-reader-member",
            password,
            600,
            SessionAudience::Native,
        )
        .await
        .unwrap();
    let token = session.token();
    auth.set_password(stranger, password, stranger)
        .await
        .unwrap();
    let stranger_session = auth
        .login_for(
            "summary-reader-stranger",
            password,
            600,
            SessionAudience::Native,
        )
        .await
        .unwrap();
    assert!(reader
        .get_for_session(stranger_session.token(), SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    assert!(reader
        .get_for_session(token, SessionAudience::Native, org)
        .await
        .unwrap()
        .is_some());
    assert!(reader
        .get_for_session(token, SessionAudience::Web, org)
        .await
        .unwrap()
        .is_none());
    assert!(reader
        .get_for_session("invalid", SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    sqlx::query("UPDATE identity.memberships SET status='disabled' WHERE principal_id=$1::uuid AND organization_id=$2::uuid")
        .bind(member.to_string()).bind(org.to_string()).execute(runtime.pool()).await.unwrap();
    assert!(reader
        .get_for_session(token, SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    sqlx::query("UPDATE identity.memberships SET status='active' WHERE principal_id=$1::uuid AND organization_id=$2::uuid")
        .bind(member.to_string()).bind(org.to_string()).execute(owner.pool()).await.unwrap();
    assert!(auth
        .logout_for(token, SessionAudience::Native)
        .await
        .unwrap());
    assert!(reader
        .get_for_session(token, SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    let expired = auth
        .login_for(
            "summary-reader-member",
            password,
            600,
            SessionAudience::Native,
        )
        .await
        .unwrap();
    sqlx::query(
        "UPDATE identity.sessions SET expires_at=created_at+interval '1 second' WHERE id=$1::uuid",
    )
    .bind(expired.id())
    .execute(owner.pool())
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(reader
        .get_for_session(expired.token(), SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    let rotated = auth
        .login_for(
            "summary-reader-member",
            password,
            600,
            SessionAudience::Native,
        )
        .await
        .unwrap();
    auth.set_password(member, "fixture-only-rotated-password", member)
        .await
        .unwrap();
    assert!(reader
        .get_for_session(rotated.token(), SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    let mut conn = redis::Client::open(std::env::var("R_SUITE_SUMMARY_TEST_ADMIN_URL").unwrap())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let _: Result<(), _> = redis::cmd("SHUTDOWN")
        .arg("NOSAVE")
        .query_async(&mut conn)
        .await;
    assert!(cache.get(&current).await.is_err());
    assert!(matches!(
        DataCache::connect(
            &std::env::var("R_SUITE_CACHE_WORKER_VALKEY_URL").unwrap(),
            true,
        )
        .await,
        Err(DataCacheError::Unavailable)
    ));
    assert_eq!(
        reader
            .get(member, org)
            .await
            .unwrap()
            .unwrap()
            .display_name(),
        "After"
    );
    assert!(reader.get(stranger, org).await.unwrap().is_none());

    // A caller can start without Valkey; never manufacture a cache connection.
    let direct = PgOrganizationSummaryReader::without_cache(&runtime);
    sqlx::query("UPDATE identity.organizations SET display_name='Catalog only' WHERE id=$1::uuid")
        .bind(org.to_string())
        .execute(runtime.pool())
        .await
        .unwrap();
    assert_eq!(
        direct
            .get(member, org)
            .await
            .unwrap()
            .unwrap()
            .display_name(),
        "Catalog only"
    );
    assert!(direct.get(stranger, org).await.unwrap().is_none());
    let fresh = auth
        .login_for(
            "summary-reader-member",
            "fixture-only-rotated-password",
            600,
            SessionAudience::Native,
        )
        .await
        .unwrap();
    assert_eq!(
        direct
            .get_for_session(fresh.token(), SessionAudience::Native, org)
            .await
            .unwrap()
            .unwrap()
            .display_name(),
        "Catalog only"
    );
    assert!(direct
        .get_for_session(fresh.token(), SessionAudience::Web, org)
        .await
        .unwrap()
        .is_none());
    assert!(direct
        .get_for_session(stranger_session.token(), SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    assert!(direct
        .get_for_session(rotated.token(), SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    assert!(direct
        .get_for_session("invalid", SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    sqlx::query("UPDATE identity.memberships SET status='disabled' WHERE principal_id=$1::uuid AND organization_id=$2::uuid")
        .bind(member.to_string()).bind(org.to_string()).execute(runtime.pool()).await.unwrap();
    assert!(direct.get(member, org).await.unwrap().is_none());
    assert!(direct
        .get_for_session(fresh.token(), SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    sqlx::query("UPDATE identity.memberships SET status='active' WHERE principal_id=$1::uuid AND organization_id=$2::uuid")
        .bind(member.to_string()).bind(org.to_string()).execute(owner.pool()).await.unwrap();
    assert!(auth
        .logout_for(fresh.token(), SessionAudience::Native)
        .await
        .unwrap());
    assert!(direct
        .get_for_session(fresh.token(), SessionAudience::Native, org)
        .await
        .unwrap()
        .is_none());
    runtime.pool().close().await;
    assert!(direct.get(member, org).await.is_err());
    assert!(direct
        .get_for_session(stranger_session.token(), SessionAudience::Native, org)
        .await
        .is_err());
}
