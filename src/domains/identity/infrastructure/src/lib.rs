//! SQLx adapter for the R-I application persistence ports.

use r_i_application::{OrganizationReader, OrganizationRepository, RepositoryError};
use r_i_domain::{Lifecycle, Organization, OrganizationId, Provisioning};
use r_suite_postgres::CatalogPool;
use sqlx::PgPool;

pub struct PgOrganizationRepository {
    pool: PgPool,
}

impl PgOrganizationRepository {
    pub fn new(catalog: &CatalogPool) -> Self {
        Self {
            pool: catalog.pool().clone(),
        }
    }
}

impl OrganizationRepository for PgOrganizationRepository {
    async fn insert(&self, organization: &Organization) -> Result<(), RepositoryError> {
        if organization.lifecycle() != Lifecycle::Pending
            || organization.provisioning() != Provisioning::Pending
        {
            return Err(RepositoryError::InvalidState);
        }
        sqlx::query(
            "INSERT INTO identity.organizations (id, slug, display_name) VALUES ($1::uuid, $2, $3)",
        )
        .bind(organization.id().to_string())
        .bind(organization.slug())
        .bind(organization.display_name())
        .execute(&self.pool)
        .await
        .map_err(map_insert_error)?;
        Ok(())
    }
}

impl OrganizationReader for PgOrganizationRepository {
    async fn get(&self, id: OrganizationId) -> Result<Option<Organization>, RepositoryError> {
        let row: Option<(String, String, String, String)> = sqlx::query_as(
            "SELECT slug, display_name, lifecycle_state, provisioning_state
             FROM identity.organizations WHERE id=$1::uuid",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        row.map(|(slug, name, lifecycle, provisioning)| {
            let lifecycle = match lifecycle.as_str() {
                "pending" => Lifecycle::Pending,
                "active" => Lifecycle::Active,
                "suspended" => Lifecycle::Suspended,
                "archived" => Lifecycle::Archived,
                _ => return Err(RepositoryError::CorruptData),
            };
            let provisioning = match provisioning.as_str() {
                "pending" => Provisioning::Pending,
                "running" => Provisioning::Running,
                "ready" => Provisioning::Ready,
                "failed" => Provisioning::Failed,
                _ => return Err(RepositoryError::CorruptData),
            };
            Organization::restore(id, &slug, &name, lifecycle, provisioning)
                .map_err(|_| RepositoryError::CorruptData)
        })
        .transpose()
    }
}

fn map_insert_error(error: sqlx::Error) -> RepositoryError {
    if let Some(database) = error.as_database_error() {
        if database.is_unique_violation() {
            return match database.constraint() {
                Some("organizations_pkey") => RepositoryError::DuplicateId,
                Some("organizations_slug_key") => RepositoryError::DuplicateSlug,
                _ => RepositoryError::Unavailable,
            };
        }
    }
    RepositoryError::Unavailable
}

pub mod principals;

pub mod invitations;

pub mod authentication;

pub mod recovery;

pub mod admission;

pub mod privileged_issuance;

#[cfg(unix)]
pub mod protected_delivery;

pub mod operator_registry;

pub mod operator_scope;

pub mod operator_scope_store;

pub mod cache_dispatch;
