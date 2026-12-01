//! Shared catalog principal/membership adapter. No credentials or public endpoints.

use r_i_application::principals::{IdentityRepository, IdentityRepositoryError as RepoError};
use r_i_domain::{
    principals::{Principal, PrincipalId, Status},
    OrganizationId,
};
use r_suite_postgres::CatalogPool;
use sqlx::{PgPool, Postgres, Transaction};

pub struct PgIdentityRepository {
    pool: PgPool,
}

impl PgIdentityRepository {
    pub fn new(catalog: &CatalogPool) -> Self {
        Self {
            pool: catalog.pool().clone(),
        }
    }
}

const SELECTABLE: &str = "FROM identity.memberships m
    JOIN identity.principals p ON p.id=m.principal_id
    JOIN identity.organizations o ON o.id=m.organization_id
    WHERE m.principal_id=$1::uuid AND m.status='active' AND p.status='active'
    AND o.lifecycle_state='active' AND o.provisioning_state='ready'";

impl IdentityRepository for PgIdentityRepository {
    async fn insert(&self, principal: &Principal, actor: PrincipalId) -> Result<(), RepoError> {
        if principal.status() != Status::Active {
            return Err(RepoError::NotEligible);
        }
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query(
            "INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,$2,$3)",
        )
        .bind(principal.id().to_string())
        .bind(principal.handle().as_str())
        .bind(principal.display_name())
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            match error.as_database_error().and_then(|db| db.constraint()) {
                Some("principals_pkey") => RepoError::DuplicateId,
                Some("principals_login_handle_key") => RepoError::DuplicateHandle,
                _ => RepoError::Unavailable,
            }
        })?;
        audit(&mut tx, principal.id(), None, actor, "principal_created").await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(())
    }

    async fn get(&self, id: PrincipalId) -> Result<Option<Principal>, RepoError> {
        let row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT login_handle,display_name,status FROM identity.principals WHERE id=$1::uuid",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        row.map(|(handle, name, status)| {
            let status = match status.as_str() {
                "active" => Status::Active,
                "disabled" => Status::Disabled,
                _ => return Err(RepoError::CorruptData),
            };
            Principal::restore(id, &handle, &name, status).map_err(|_| RepoError::CorruptData)
        })
        .transpose()
    }

    async fn add_membership(
        &self,
        id: PrincipalId,
        org: OrganizationId,
        actor: PrincipalId,
    ) -> Result<bool, RepoError> {
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        if lock_principal(&mut tx, id).await?.as_deref() != Some("active") {
            return Err(RepoError::NotEligible);
        }
        let eligible: Option<bool> = sqlx::query_scalar(
            "SELECT lifecycle_state='active' AND provisioning_state='ready'
             FROM identity.organizations WHERE id=$1::uuid FOR UPDATE",
        )
        .bind(org.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if eligible != Some(true) {
            return Err(RepoError::NotEligible);
        }
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT status FROM identity.memberships WHERE principal_id=$1::uuid AND organization_id=$2::uuid",
        )
        .bind(id.to_string()).bind(org.to_string())
        .fetch_optional(&mut *tx).await.map_err(unavailable)?;
        match previous.as_deref() {
            Some("active") => {
                tx.commit().await.map_err(unavailable)?;
                return Ok(false);
            }
            Some("disabled") => return Err(RepoError::NotEligible),
            Some(_) => return Err(RepoError::CorruptData),
            None => {}
        }
        sqlx::query("INSERT INTO identity.memberships(principal_id,organization_id) VALUES($1::uuid,$2::uuid)")
            .bind(id.to_string()).bind(org.to_string()).execute(&mut *tx).await.map_err(unavailable)?;
        audit(&mut tx, id, Some(org), actor, "membership_added").await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(true)
    }

    async fn disable_membership(
        &self,
        id: PrincipalId,
        org: OrganizationId,
        actor: PrincipalId,
    ) -> Result<bool, RepoError> {
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        if lock_principal(&mut tx, id).await?.is_none() {
            return Ok(false);
        }
        let result = sqlx::query(
            "UPDATE identity.memberships SET status='disabled',updated_at=now()
             WHERE principal_id=$1::uuid AND organization_id=$2::uuid AND status='active'",
        )
        .bind(id.to_string())
        .bind(org.to_string())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        let changed = result.rows_affected() != 0;
        if changed {
            audit(&mut tx, id, Some(org), actor, "membership_disabled").await?;
        }
        tx.commit().await.map_err(unavailable)?;
        Ok(changed)
    }

    async fn disable_principal(
        &self,
        id: PrincipalId,
        actor: PrincipalId,
    ) -> Result<bool, RepoError> {
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        let result = sqlx::query(
            "UPDATE identity.principals SET status='disabled',updated_at=now()
             WHERE id=$1::uuid AND status='active'",
        )
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        let changed = result.rows_affected() != 0;
        if changed {
            audit(&mut tx, id, None, actor, "principal_disabled").await?;
        }
        tx.commit().await.map_err(unavailable)?;
        Ok(changed)
    }

    async fn can_select(&self, id: PrincipalId, org: OrganizationId) -> Result<bool, RepoError> {
        let statement =
            format!("SELECT EXISTS(SELECT 1 {SELECTABLE} AND m.organization_id=$2::uuid)");
        sqlx::query_scalar(&statement)
            .bind(id.to_string())
            .bind(org.to_string())
            .fetch_one(&self.pool)
            .await
            .map_err(unavailable)
    }

    async fn organizations(&self, id: PrincipalId) -> Result<Vec<OrganizationId>, RepoError> {
        let statement =
            format!("SELECT uuid_send(m.organization_id) {SELECTABLE} ORDER BY m.organization_id");
        let ids: Vec<Vec<u8>> = sqlx::query_scalar(&statement)
            .bind(id.to_string())
            .fetch_all(&self.pool)
            .await
            .map_err(unavailable)?;
        ids.into_iter()
            .map(|bytes| {
                OrganizationId::from_bytes(bytes.try_into().map_err(|_| RepoError::CorruptData)?)
                    .map_err(|_| RepoError::CorruptData)
            })
            .collect()
    }
}

fn unavailable(_: sqlx::Error) -> RepoError {
    RepoError::Unavailable
}

async fn lock_principal(
    tx: &mut Transaction<'_, Postgres>,
    id: PrincipalId,
) -> Result<Option<String>, RepoError> {
    sqlx::query_scalar("SELECT status FROM identity.principals WHERE id=$1::uuid FOR UPDATE")
        .bind(id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unavailable)
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    id: PrincipalId,
    org: Option<OrganizationId>,
    actor: PrincipalId,
    event: &str,
) -> Result<(), RepoError> {
    sqlx::query("INSERT INTO identity.principal_events(principal_id,organization_id,actor_id,event) VALUES($1::uuid,$2::uuid,$3::uuid,$4)")
        .bind(id.to_string()).bind(org.map(|org|org.to_string())).bind(actor.to_string()).bind(event)
        .execute(&mut **tx).await.map_err(unavailable)?;
    Ok(())
}
