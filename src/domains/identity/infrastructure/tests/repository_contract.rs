use r_i_application::{
    create_organization, CreateOrganizationError, OrganizationReader, OrganizationRepository,
    RepositoryError,
};
use r_i_domain::{Lifecycle, Organization, OrganizationId, Provisioning};
use r_i_infrastructure::PgOrganizationRepository;
use r_suite_postgres::{CatalogPool, PoolConfig};

fn id(n: u8) -> OrganizationId {
    OrganizationId::from_bytes([n; 16]).unwrap()
}

#[tokio::test]
#[ignore = "isolated PostgreSQL fixture"]
async fn real_repository_round_trip_conflicts_and_corrupt_state() {
    let catalog = CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(4).unwrap(),
    )
    .await
    .unwrap();
    let repo = PgOrganizationRepository::new(&catalog);
    assert!(repo.get(id(30)).await.unwrap().is_none());
    let mut created = create_organization(&repo, id(31), "repo-first", "  Azienda È  ")
        .await
        .unwrap();
    assert_eq!(created.drain_events().len(), 1);
    let mut restored = repo.get(id(31)).await.unwrap().unwrap();
    assert_eq!(restored.id(), id(31));
    assert_eq!(restored.display_name(), "Azienda È");
    assert_eq!(restored.lifecycle(), Lifecycle::Pending);
    assert_eq!(restored.provisioning(), Provisioning::Pending);
    assert!(restored.drain_events().is_empty());
    let dup = create_organization(&repo, id(31), "repo-other", "Other")
        .await
        .unwrap_err();
    assert_eq!(
        dup,
        CreateOrganizationError::Repository(RepositoryError::DuplicateId)
    );
    let (a, b) = tokio::join!(
        create_organization(&repo, id(32), "repo-race", "Race"),
        create_organization(&repo, id(33), "repo-race", "Race")
    );
    let (ok, err) = match (a, b) {
        (Ok(ok), Err(err)) | (Err(err), Ok(ok)) => (ok, err),
        _ => panic!("expected exactly one winner"),
    };
    assert_eq!(
        err,
        CreateOrganizationError::Repository(RepositoryError::DuplicateSlug)
    );
    assert!(repo.get(ok.id()).await.unwrap().is_some());
    let mut invalid = Organization::create(id(34), "repo-invalid", "Invalid").unwrap();
    invalid.start_provisioning().unwrap();
    assert_eq!(
        repo.insert(&invalid).await,
        Err(RepositoryError::InvalidState)
    );
    assert!(repo.get(id(34)).await.unwrap().is_none());
    // Simulate legacy/inconsistent state written outside the aggregate.
    sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
        .bind(id(31).to_string())
        .execute(catalog.pool())
        .await
        .unwrap();
    assert!(matches!(
        repo.get(id(31)).await,
        Err(RepositoryError::CorruptData)
    ));
    catalog.pool().close().await;
    assert!(matches!(
        repo.get(id(31)).await,
        Err(RepositoryError::Unavailable)
    ));
}
