#[cfg(unix)]
use r_i_domain::OrganizationId;
use r_suite_postgres::subscriptions::approve_free;
#[cfg(unix)]
use r_suite_postgres::{
    application_access::{Application, ApplicationRouter},
    subscriptions::{ActivationSource, SubscriptionService, SubscriptionState},
    CatalogPool, PoolConfig,
};

#[test]
fn free_approval_never_accepts_a_paid_plan() {
    assert!(approve_free(0, "EUR").is_ok());
    assert!(approve_free(1, "EUR").is_err());
    assert!(approve_free(-1, "EUR").is_err());
    assert!(approve_free(0, "invalid").is_err());
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn free_purchase_reconciles_only_enabled_products() {
    use r_suite_postgres::{
        application_access::ApplicationAccess,
        provisioning::Provisioner,
        secrets::FileSecrets,
        subscriptions::{SubscriptionTick, SubscriptionWorker},
        worker::RetryConfig,
    };
    use sqlx::postgres::PgConnectOptions;
    use std::{path::PathBuf, str::FromStr};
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
    let cluster =
        PgConnectOptions::from_str(&std::env::var("R_SUITE_TEST_PROVISIONER_URL").unwrap())
            .unwrap();
    let org = OrganizationId::from_bytes([91; 16]).unwrap();
    let other = OrganizationId::from_bytes([92; 16]).unwrap();
    let actor = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let root = PathBuf::from(std::env::var("R_SUITE_TEST_SECRET_DIR").unwrap());
    let secrets = FileSecrets::new(root.clone(), true).unwrap();
    let svc = SubscriptionService::new(catalog.pool().clone());
    let worker = SubscriptionWorker::new(
        control.pool().clone(),
        cluster.clone(),
        secrets.clone(),
        RetryConfig::new(60, 120).unwrap(),
    );
    let router = ApplicationRouter::new(catalog.pool().clone(), cluster.clone());
    for (id, slug) in [(org, "subscription-a"), (other, "subscription-b")] {
        sqlx::query(
            "INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,$2,$2)",
        )
        .bind(id.to_string())
        .bind(slug)
        .execute(catalog.pool())
        .await
        .unwrap();
    }
    assert_eq!(
        svc.request_free(
            org,
            Application::Mail,
            ActivationSource::OrganizationAdmin,
            actor
        )
        .await
        .unwrap(),
        SubscriptionState::Pending
    );
    assert_eq!(
        svc.request_free(
            org,
            Application::Mail,
            ActivationSource::OrganizationAdmin,
            actor
        )
        .await
        .unwrap(),
        SubscriptionState::Pending
    );
    assert_eq!(svc.state(org, Application::Drive).await.unwrap(), None);
    assert_eq!(worker.tick().await.unwrap(), SubscriptionTick::Idle);
    let base = "subscription-base-secret-012345678901234567890";
    Provisioner::new(control.pool().clone(), cluster.clone())
        .provision(org, base)
        .await
        .unwrap();
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
        .bind(org.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    let read_only = FileSecrets::new(root.clone(), false).unwrap();
    let missing = SubscriptionWorker::new(
        control.pool().clone(),
        cluster.clone(),
        read_only,
        RetryConfig::new(60, 120).unwrap(),
    );
    assert_eq!(
        missing.tick().await.unwrap(),
        SubscriptionTick::Retry(org, Application::Mail)
    );
    assert_eq!(worker.tick().await.unwrap(), SubscriptionTick::Idle);
    // Fixture clock adjustment only; normal retries use worker backoff.
    let owner = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
        .await
        .unwrap();
    sqlx::query("UPDATE subscriptions.organization_subscriptions SET next_attempt_at=now() WHERE organization_id=$1::uuid AND product='mail'")
        .bind(org.to_string()).execute(&owner).await.unwrap();
    owner.close().await;
    let (a, b) = tokio::join!(worker.tick(), worker.tick());
    let outcomes = [a.unwrap(), b.unwrap()];
    assert!(outcomes.contains(&SubscriptionTick::Activated(org, Application::Mail)));
    assert!(outcomes
        .iter()
        .any(|x| matches!(x, SubscriptionTick::Busy | SubscriptionTick::Idle)));
    assert_eq!(
        svc.state(org, Application::Mail).await.unwrap(),
        Some(SubscriptionState::Active)
    );
    assert_eq!(
        svc.request_free(
            org,
            Application::Mail,
            ActivationSource::OrganizationAdmin,
            actor
        )
        .await
        .unwrap(),
        SubscriptionState::Active
    );
    let mail_secret = secrets
        .load_application(org, Application::Mail)
        .await
        .unwrap();
    assert_eq!(
        mail_secret,
        FileSecrets::new(root.clone(), false)
            .unwrap()
            .load_application(org, Application::Mail)
            .await
            .unwrap()
    );
    let pool = router
        .connect(org, Application::Mail, &mail_secret, 1)
        .await
        .unwrap();
    pool.close().await;
    // Even a manually enrolled role cannot bypass product entitlement at runtime.
    let drive_secret = secrets
        .load_application(org, Application::Drive)
        .await
        .unwrap();
    assert_ne!(mail_secret, drive_secret);
    ApplicationAccess::new(control.pool().clone(), cluster.clone())
        .enroll(org, Application::Drive, &drive_secret)
        .await
        .unwrap();
    assert!(router
        .connect(org, Application::Drive, &drive_secret, 1)
        .await
        .is_err());
    assert!(router
        .connect(other, Application::Mail, &mail_secret, 1)
        .await
        .is_err());
    svc.disable(org, Application::Mail, actor).await.unwrap();
    assert!(router
        .connect(org, Application::Mail, &mail_secret, 1)
        .await
        .is_err());
    assert!(svc
        .request_free(
            org,
            Application::Mail,
            ActivationSource::OrganizationAdmin,
            actor
        )
        .await
        .is_err());
    assert_eq!(
        svc.request_free(
            org,
            Application::Mail,
            ActivationSource::PlatformAdmin,
            actor
        )
        .await
        .unwrap(),
        SubscriptionState::Pending
    );
    let restarted = SubscriptionWorker::new(
        control.pool().clone(),
        cluster.clone(),
        FileSecrets::new(root, false).unwrap(),
        RetryConfig::new(60, 120).unwrap(),
    );
    assert_eq!(
        restarted.tick().await.unwrap(),
        SubscriptionTick::Activated(org, Application::Mail)
    );
    router
        .connect(org, Application::Mail, &mail_secret, 1)
        .await
        .unwrap()
        .close()
        .await;
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM subscriptions.activation_events WHERE organization_id=$1::uuid AND product='mail' AND event='requested'")
        .bind(org.to_string()).fetch_one(catalog.pool()).await.unwrap();
    assert_eq!(count, 1);
    let price:(i64,String,String)=sqlx::query_as("SELECT price_minor,currency,billing_status FROM subscriptions.organization_subscriptions WHERE organization_id=$1::uuid AND product='mail'")
        .bind(org.to_string()).fetch_one(catalog.pool()).await.unwrap();
    assert_eq!(price, (0, "EUR".into(), "approved_free".into()));
}
