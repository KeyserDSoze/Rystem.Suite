//! R-I application use cases depend only on the domain and ports.

use r_i_domain::{Organization, OrganizationError, OrganizationId};
use std::future::Future;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepositoryError {
    DuplicateId,
    DuplicateSlug,
    Unavailable,
    InvalidState,
    CorruptData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateOrganizationError {
    Domain(OrganizationError),
    Repository(RepositoryError),
}

/// Insert atomically; storage must enforce ID and slug uniqueness even under concurrency.
/// A durable domain-event outbox is a separate integration requirement.
pub trait OrganizationRepository: Send + Sync {
    fn insert<'a>(
        &'a self,
        organization: &'a Organization,
    ) -> impl Future<Output = Result<(), RepositoryError>> + Send + 'a;
}

/// Read persisted aggregates, without replaying domain events.
pub trait OrganizationReader: Send + Sync {
    fn get(
        &self,
        id: OrganizationId,
    ) -> impl Future<Output = Result<Option<Organization>, RepositoryError>> + Send + '_;
}

pub async fn create_organization<R: OrganizationRepository>(
    repository: &R,
    id: OrganizationId,
    slug: &str,
    display_name: &str,
) -> Result<Organization, CreateOrganizationError> {
    let organization =
        Organization::create(id, slug, display_name).map_err(CreateOrganizationError::Domain)?;
    repository
        .insert(&organization)
        .await
        .map_err(CreateOrganizationError::Repository)?;
    Ok(organization)
}

pub mod principals;

pub mod lifecycle;

pub mod operator_registry;
