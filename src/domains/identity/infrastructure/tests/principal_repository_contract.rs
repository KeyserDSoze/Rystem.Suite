use r_i_application::principals::{create_principal, IdentityRepository, IdentityRepositoryError};
use r_i_domain::{
    principals::{PrincipalId, Status},
    OrganizationId,
};
use r_i_infrastructure::principals::PgIdentityRepository;
use r_suite_postgres::{CatalogPool, PoolConfig};

fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16]).unwrap()
}
fn org(n: u8) -> OrganizationId {
    OrganizationId::from_bytes([n; 16]).unwrap()
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn principals_memberships_and_selection_are_isolated() {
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
    let repo = PgIdentityRepository::new(&catalog);
    let actor = principal(110);
    let alice = principal(111);
    let bob = principal(112);
    let a = org(111);
    let b = org(112);
    let c = org(113);
    // Shared catalog fixture; database provisioning is covered separately.
    for (id, slug, state) in [
        (a, "identity-a", "active"),
        (b, "identity-b", "active"),
        (c, "identity-c", "suspended"),
    ] {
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
        if state == "suspended" {
            sqlx::query(
                "UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid",
            )
            .bind(id.to_string())
            .execute(&lifecycle_owner)
            .await
            .unwrap();
        }
    }
    create_principal(&repo, actor, "fixture-admin", "Admin", actor)
        .await
        .unwrap();
    create_principal(&repo, alice, "Alice.Example", "Alice", actor)
        .await
        .unwrap();
    let restored = repo.get(alice).await.unwrap().unwrap();
    assert_eq!(restored.handle().as_str(), "alice.example");
    let (left, right) = tokio::join!(
        create_principal(&repo, bob, "Bob.Example", "Bob", actor),
        create_principal(&repo, principal(114), "BOB.EXAMPLE", "Duplicate", actor)
    );
    let (winner, loser) = match (left, right) {
        (Ok(p), Err(e)) | (Err(e), Ok(p)) => (p, e),
        _ => panic!("one unique canonical handle must win"),
    };
    assert_eq!(loser, IdentityRepositoryError::DuplicateHandle);
    assert_eq!(repo.organizations(alice).await.unwrap(), vec![]);
    let (x, y) = tokio::join!(
        repo.add_membership(alice, a, actor),
        repo.add_membership(alice, a, actor)
    );
    assert_ne!(x.unwrap(), y.unwrap());
    assert!(repo.add_membership(alice, b, actor).await.unwrap());
    assert!(repo.add_membership(alice, c, actor).await.is_err());
    assert!(repo.add_membership(principal(119), a, actor).await.is_err());
    assert_eq!(repo.organizations(alice).await.unwrap(), vec![a, b]);
    assert!(repo.can_select(alice, a).await.unwrap());
    assert!(repo.can_select(alice, b).await.unwrap());
    assert!(!repo.can_select(winner.id(), a).await.unwrap());
    assert!(!repo.can_select(alice, c).await.unwrap());
    assert!(repo.disable_membership(alice, a, actor).await.unwrap());
    assert!(!repo.disable_membership(alice, a, actor).await.unwrap());
    assert!(repo.add_membership(alice, a, actor).await.is_err());
    assert_eq!(repo.organizations(alice).await.unwrap(), vec![b]);
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
        .bind(b.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert!(!repo.can_select(alice, b).await.unwrap());
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
        .bind(b.to_string())
        .execute(&lifecycle_owner)
        .await
        .unwrap();
    assert!(repo.disable_principal(alice, actor).await.unwrap());
    assert!(!repo.disable_principal(alice, actor).await.unwrap());
    assert_eq!(
        repo.get(alice).await.unwrap().unwrap().status(),
        Status::Disabled
    );
    assert!(repo.organizations(alice).await.unwrap().is_empty());
    assert!(!repo.can_select(alice, b).await.unwrap());
    assert!(repo.add_membership(alice, b, actor).await.is_err());
    let events:Vec<(String,i64)>=sqlx::query_as("SELECT event,count(*) FROM identity.principal_events WHERE principal_id=$1::uuid GROUP BY event ORDER BY event")
        .bind(alice.to_string()).fetch_all(catalog.pool()).await.unwrap();
    assert_eq!(
        events,
        vec![
            ("membership_added".into(), 2),
            ("membership_disabled".into(), 1),
            ("principal_created".into(), 1),
            ("principal_disabled".into(), 1)
        ]
    );
    assert!(sqlx::query("DELETE FROM identity.principal_events")
        .execute(catalog.pool())
        .await
        .is_err());
    catalog.pool().close().await;
    assert_eq!(
        repo.can_select(alice, b).await,
        Err(IdentityRepositoryError::Unavailable)
    );
}
