use r_i_application::{
    create_organization, CreateOrganizationError, OrganizationRepository, RepositoryError,
};
use r_i_domain::{Organization, OrganizationError, OrganizationId};
use std::{collections::HashMap, sync::Mutex};

#[derive(Default)]
struct FakeRepository(Mutex<HashMap<OrganizationId, String>>);

impl OrganizationRepository for FakeRepository {
    async fn insert(&self, organization: &Organization) -> Result<(), RepositoryError> {
        let mut rows = self.0.lock().unwrap();
        if rows.contains_key(&organization.id()) {
            return Err(RepositoryError::DuplicateId);
        }
        if rows.values().any(|slug| slug == organization.slug()) {
            return Err(RepositoryError::DuplicateSlug);
        }
        rows.insert(organization.id(), organization.slug().to_owned());
        Ok(())
    }
}

fn id(n: u8) -> OrganizationId {
    OrganizationId::from_bytes([n; 16]).unwrap()
}

#[tokio::test]
async fn validation_precedes_insert_and_duplicate_conflicts_are_typed() {
    let repo = FakeRepository::default();
    let invalid = create_organization(&repo, id(1), "INVALID!", "Acme")
        .await
        .unwrap_err();
    assert_eq!(
        invalid,
        CreateOrganizationError::Domain(OrganizationError::InvalidSlug)
    );
    assert!(repo.0.lock().unwrap().is_empty());
    let org = create_organization(&repo, id(1), "acme", "Acme")
        .await
        .unwrap();
    assert_eq!(org.id(), id(1));
    let duplicate_slug = create_organization(&repo, id(2), "acme", "Other")
        .await
        .unwrap_err();
    assert_eq!(
        duplicate_slug,
        CreateOrganizationError::Repository(RepositoryError::DuplicateSlug)
    );
    let duplicate_id = create_organization(&repo, id(1), "other", "Other")
        .await
        .unwrap_err();
    assert_eq!(
        duplicate_id,
        CreateOrganizationError::Repository(RepositoryError::DuplicateId)
    );
    assert_eq!(repo.0.lock().unwrap().len(), 1);
}
