use r_i_domain::{principals::PrincipalId, OrganizationId};
use r_suite_postgres::{
    application_access::Application,
    licenses::{LicenseError, LicenseService, SeatLimit},
    schemas::CURRENT_VERSION,
    CatalogPool, PoolConfig,
};

#[test]
fn seat_limit_supports_free_unlimited_and_bounded_quotas() {
    assert_eq!(SeatLimit::new(None).unwrap().value(), None);
    assert_eq!(SeatLimit::new(Some(0)).unwrap().value(), Some(0));
    assert_eq!(SeatLimit::new(Some(20)).unwrap().value(), Some(20));
    assert!(SeatLimit::new(Some(1_000_001)).is_err());
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn licenses_enforce_membership_subscription_and_concurrent_seats() {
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
        PoolConfig::new(1).unwrap(),
    )
    .await
    .unwrap();
    let service = LicenseService::new(catalog.pool().clone());
    let a = OrganizationId::from_bytes([121; 16]).unwrap();
    let b = OrganizationId::from_bytes([122; 16]).unwrap();
    let u = PrincipalId::from_bytes([121; 16]).unwrap();
    let v = PrincipalId::from_bytes([122; 16]).unwrap();
    let foreign = PrincipalId::from_bytes([123; 16]).unwrap();
    let actor = PrincipalId::from_bytes([124; 16]).unwrap();
    let app = Application::Mail;
    for (id, slug) in [(a, "licenses-a"), (b, "licenses-b")] {
        sqlx::query(
            "INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,$2,$2)",
        )
        .bind(id.to_string())
        .bind(slug)
        .execute(catalog.pool())
        .await
        .unwrap();
        // Fixture-only readiness: production readiness comes from provisioning.
        sqlx::query("UPDATE identity.organizations SET provisioning_state='ready',schema_version=$2,schema_last_result='ready' WHERE id=$1::uuid")
            .bind(id.to_string()).bind(CURRENT_VERSION).execute(control.pool()).await.unwrap();
        sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
            .bind(id.to_string())
            .execute(&lifecycle_owner)
            .await
            .unwrap();
    }
    for (id, handle, org) in [
        (u, "license-user-a", a),
        (v, "license-user-b", a),
        (foreign, "license-foreign", b),
    ] {
        sqlx::query(
            "INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,$2,$2)",
        )
        .bind(id.to_string())
        .bind(handle)
        .execute(catalog.pool())
        .await
        .unwrap();
        sqlx::query("INSERT INTO identity.memberships(principal_id,organization_id) VALUES($1::uuid,$2::uuid)")
            .bind(id.to_string()).bind(org.to_string()).execute(catalog.pool()).await.unwrap();
    }
    sqlx::query("INSERT INTO subscriptions.organization_subscriptions(organization_id,product,plan_key,plan_version,price_minor,currency,billing_status,state,last_result,next_attempt_at) VALUES($1::uuid,'mail','free',1,0,'EUR','approved_free','pending','requested',now())")
        .bind(a.to_string()).execute(catalog.pool()).await.unwrap();
    // Fixture-only activation; the actual worker is tested separately.
    sqlx::query("UPDATE subscriptions.organization_subscriptions SET state='active',last_result='ready',attempts=1,next_attempt_at=NULL WHERE organization_id=$1::uuid AND product='mail'")
        .bind(a.to_string()).execute(control.pool()).await.unwrap();
    assert!(!service.can_use(a, app, u).await.unwrap());
    assert_eq!(service.usage(a, app).await.unwrap().limit, None);
    assert_eq!(
        service.grant(a, Application::Drive, u, actor).await,
        Err(LicenseError::NotEligible)
    );
    assert_eq!(
        service.grant(a, app, foreign, actor).await,
        Err(LicenseError::NotEligible)
    );
    assert!(service
        .set_limit(a, app, SeatLimit::new(Some(1)).unwrap(), actor)
        .await
        .unwrap());
    let (x, y) = tokio::join!(
        service.grant(a, app, u, actor),
        service.grant(a, app, v, actor)
    );
    let (winner, loser) = match (x, y) {
        (Ok(true), Err(LicenseError::QuotaExceeded)) => (u, v),
        (Err(LicenseError::QuotaExceeded), Ok(true)) => (v, u),
        other => panic!("expected exactly one seat: {other:?}"),
    };
    assert!(service.can_use(a, app, winner).await.unwrap());
    assert!(!service.can_use(a, app, loser).await.unwrap());
    assert!(!service.grant(a, app, winner, actor).await.unwrap());
    assert_eq!(service.usage(a, app).await.unwrap().assigned, 1);
    assert_eq!(
        service
            .set_limit(a, app, SeatLimit::new(Some(0)).unwrap(), actor)
            .await,
        Err(LicenseError::QuotaExceeded)
    );
    assert!(sqlx::query("INSERT INTO subscriptions.user_licenses(organization_id,product,principal_id) VALUES($1::uuid,'mail',$2::uuid)")
        .bind(a.to_string()).bind(foreign.to_string()).execute(catalog.pool()).await.is_err());
    sqlx::query("UPDATE identity.memberships SET status='disabled' WHERE organization_id=$1::uuid AND principal_id=$2::uuid")
        .bind(a.to_string()).bind(winner.to_string()).execute(catalog.pool()).await.unwrap();
    assert!(!service.can_use(a, app, winner).await.unwrap());
    assert_eq!(service.usage(a, app).await.unwrap().assigned, 1);
    assert!(service.revoke(a, app, winner, actor).await.unwrap());
    assert!(!service.revoke(a, app, winner, actor).await.unwrap());
    assert!(service.grant(a, app, loser, actor).await.unwrap());
    assert!(service.can_use(a, app, loser).await.unwrap());
    sqlx::query("UPDATE identity.principals SET status='disabled' WHERE id=$1::uuid")
        .bind(loser.to_string())
        .execute(catalog.pool())
        .await
        .unwrap();
    assert!(!service.can_use(a, app, loser).await.unwrap());
    assert!(service.revoke(a, app, loser, actor).await.unwrap());
    assert!(service
        .set_limit(a, app, SeatLimit::new(Some(0)).unwrap(), actor)
        .await
        .unwrap());
    assert_eq!(service.usage(a, app).await.unwrap().assigned, 0);
    // Fixture restores user eligibility to exercise subscription and org gates.
    sqlx::query("UPDATE identity.principals SET status='active' WHERE id=$1::uuid")
        .bind(loser.to_string())
        .execute(catalog.pool())
        .await
        .unwrap();
    assert_eq!(
        service.grant(a, app, loser, actor).await,
        Err(LicenseError::QuotaExceeded)
    );
    service
        .set_limit(a, app, SeatLimit::new(None).unwrap(), actor)
        .await
        .unwrap();
    assert!(service.grant(a, app, loser, actor).await.unwrap());
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
        .bind(a.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert!(!service.can_use(a, app, loser).await.unwrap());
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
        .bind(a.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    sqlx::query("UPDATE subscriptions.organization_subscriptions SET state='disabled',last_result='disabled' WHERE organization_id=$1::uuid AND product='mail'")
        .bind(a.to_string()).execute(catalog.pool()).await.unwrap();
    assert!(!service.can_use(a, app, loser).await.unwrap());
    assert!(!service.can_use(b, app, loser).await.unwrap());
    assert_eq!(
        service.grant(a, app, loser, actor).await,
        Err(LicenseError::NotEligible)
    );
    let events:Vec<(String,i64)>=sqlx::query_as("SELECT event,count(*) FROM subscriptions.license_events WHERE organization_id=$1::uuid GROUP BY event ORDER BY event")
        .bind(a.to_string()).fetch_all(catalog.pool()).await.unwrap();
    assert_eq!(
        events,
        vec![
            ("granted".into(), 3),
            ("limit_changed".into(), 3),
            ("revoked".into(), 2)
        ]
    );
    assert!(sqlx::query("DELETE FROM subscriptions.license_events")
        .execute(catalog.pool())
        .await
        .is_err());
    catalog.pool().close().await;
    assert_eq!(
        service.can_use(a, app, loser).await,
        Err(LicenseError::Unavailable)
    );
}
