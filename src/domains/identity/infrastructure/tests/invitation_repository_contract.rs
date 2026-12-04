use r_i_domain::{
    invitations::{InvitationLifetime, RecipientEmail},
    principals::PrincipalId,
    OrganizationId,
};
use r_i_infrastructure::invitations::{InvitationError, PgInvitationService};
use r_suite_postgres::{CatalogPool, PoolConfig};
use sqlx::postgres::PgPoolOptions;

fn user(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16]).unwrap()
}
fn org(n: u8) -> OrganizationId {
    OrganizationId::from_bytes([n; 16]).unwrap()
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn invitation_expiry_recipient_race_and_atomic_membership() {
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
    let owner = PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
        .await
        .unwrap();
    let svc = PgInvitationService::new(&catalog);
    let a = org(131);
    let b = org(132);
    let alice = user(131);
    let bob = user(132);
    let unverified = user(133);
    let actor = user(134);
    let email = RecipientEmail::parse("Alice@example.com").unwrap();
    let ttl = InvitationLifetime::new(3600).unwrap();
    for (id, slug) in [(a, "invite-a"), (b, "invite-b")] {
        sqlx::query(
            "INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,$2,$2)",
        )
        .bind(id.to_string())
        .bind(slug)
        .execute(catalog.pool())
        .await
        .unwrap();
        sqlx::query(
            "UPDATE identity.organizations SET provisioning_state='ready' WHERE id=$1::uuid",
        )
        .bind(id.to_string())
        .execute(control.pool())
        .await
        .unwrap();
        sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
            .bind(id.to_string())
            .execute(&lifecycle_owner)
            .await
            .unwrap();
    }
    for (id, handle) in [
        (alice, "invite-alice"),
        (bob, "invite-bob"),
        (unverified, "invite-unverified"),
    ] {
        sqlx::query(
            "INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,$2,$2)",
        )
        .bind(id.to_string())
        .bind(handle)
        .execute(catalog.pool())
        .await
        .unwrap();
    }
    // Only the trusted owner fixture can seed verified bindings; no caller flag.
    for (id, email) in [(alice, "Alice@example.com"), (bob, "Bob@example.com")] {
        sqlx::query("INSERT INTO identity.verified_emails(principal_id,email) VALUES($1::uuid,$2)")
            .bind(id.to_string())
            .bind(email)
            .execute(&owner)
            .await
            .unwrap();
    }
    assert!(sqlx::query("INSERT INTO identity.verified_emails(principal_id,email) VALUES($1::uuid,'fake@example.com')").bind(unverified.to_string()).execute(catalog.pool()).await.is_err());
    let invite = svc.issue(a, &email, ttl, actor).await.unwrap();
    assert_eq!(invite.token().len(), 43);
    let digest: Vec<u8> =
        sqlx::query_scalar("SELECT token_digest FROM identity.invitations WHERE id=$1::uuid")
            .bind(invite.id())
            .fetch_one(catalog.pool())
            .await
            .unwrap();
    assert_eq!(digest.len(), 32);
    assert_ne!(digest, invite.token().as_bytes());
    assert_eq!(
        svc.accept(invite.token(), bob).await,
        Err(InvitationError::InvalidInvitation)
    );
    assert_eq!(
        svc.accept(invite.token(), unverified).await,
        Err(InvitationError::InvalidInvitation)
    );
    assert_eq!(
        svc.accept("invalid", alice).await,
        Err(InvitationError::InvalidInvitation)
    );
    assert!(!svc.revoke(b, invite.id(), actor).await.unwrap());
    let (x, y) = tokio::join!(
        svc.accept(invite.token(), alice),
        svc.accept(invite.token(), alice)
    );
    assert!(
        matches!((x,y),(Ok(id),Err(InvitationError::InvalidInvitation))|(Err(InvitationError::InvalidInvitation),Ok(id)) if id==a)
    );
    assert_eq!(
        svc.accept(invite.token(), alice).await,
        Err(InvitationError::InvalidInvitation)
    );
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM identity.memberships WHERE principal_id=$1::uuid AND organization_id=$2::uuid AND status='active'").bind(alice.to_string()).bind(a.to_string()).fetch_one(catalog.pool()).await.unwrap();
    assert_eq!(count, 1);
    let expired = svc.issue(b, &email, ttl, actor).await.unwrap();
    sqlx::query("UPDATE identity.invitations SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1::uuid").bind(expired.id()).execute(&owner).await.unwrap();
    assert_eq!(
        svc.accept(expired.token(), alice).await,
        Err(InvitationError::InvalidInvitation)
    );
    let revoked = svc.issue(b, &email, ttl, actor).await.unwrap();
    assert!(svc.revoke(b, revoked.id(), actor).await.unwrap());
    assert!(!svc.revoke(b, revoked.id(), actor).await.unwrap());
    assert_eq!(
        svc.accept(revoked.token(), alice).await,
        Err(InvitationError::InvalidInvitation)
    );
    let suspended = svc.issue(b, &email, ttl, actor).await.unwrap();
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
        .bind(b.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert_eq!(
        svc.accept(suspended.token(), alice).await,
        Err(InvitationError::InvalidInvitation)
    );
    assert!(svc.issue(b, &email, ttl, actor).await.is_err());
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
        .bind(b.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert_eq!(svc.accept(suspended.token(), alice).await.unwrap(), b);
    // Disabled membership must not be silently resurrected by another invite.
    sqlx::query("UPDATE identity.memberships SET status='disabled' WHERE principal_id=$1::uuid AND organization_id=$2::uuid").bind(alice.to_string()).bind(a.to_string()).execute(catalog.pool()).await.unwrap();
    let blocked = svc.issue(a, &email, ttl, actor).await.unwrap();
    assert_eq!(
        svc.accept(blocked.token(), alice).await,
        Err(InvitationError::InvalidInvitation)
    );
    let events:i64=sqlx::query_scalar("SELECT count(*) FROM identity.invitation_events WHERE event='accepted' AND principal_id=$1::uuid").bind(alice.to_string()).fetch_one(catalog.pool()).await.unwrap();
    assert_eq!(events, 2);
    assert!(sqlx::query("DELETE FROM identity.invitation_events")
        .execute(catalog.pool())
        .await
        .is_err());
    owner.close().await;
    catalog.pool().close().await;
}
