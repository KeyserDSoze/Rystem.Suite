//! Offline trusted issuance only. The operator must independently verify the actor.
//! Never load the owner credential into the ordinary API or worker.

use crate::authentication::new_token;
use r_i_domain::principals::PrincipalId;
use r_suite_postgres::OwnerCatalogPool;
use sqlx::{Postgres, Transaction};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceError {
    InvalidLifetime,
    Denied,
    Unavailable,
}

/// A fresh bearer, returned only after commit. No Debug or Display implementation.
pub struct PrivilegedProof {
    id: String,
    token: String,
}

impl PrivilegedProof {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

pub struct PrivilegedIssuer {
    catalog: OwnerCatalogPool,
}

impl PrivilegedIssuer {
    pub async fn connect(url: &str) -> Result<Self, IssuanceError> {
        Ok(Self {
            catalog: OwnerCatalogPool::connect(url)
                .await
                .map_err(|_| IssuanceError::Unavailable)?,
        })
    }

    /// Explicit owner grant; no automatic administrator enrollment.
    pub async fn grant(&self, principal: PrincipalId) -> Result<bool, IssuanceError> {
        let mut tx = self.catalog.pool().begin().await.map_err(unavailable)?;
        if lock_principal(&mut tx, principal).await?.as_deref() != Some("active") {
            return Err(IssuanceError::Denied);
        }
        let changed = sqlx::query(
            "INSERT INTO identity.platform_lifecycle_admins(principal_id)
             VALUES($1::uuid) ON CONFLICT(principal_id) DO NOTHING",
        )
        .bind(principal.to_string())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?
        .rows_affected();
        tx.commit().await.map_err(unavailable)?;
        Ok(changed == 1)
    }

    /// Remove the grant; existing proofs cannot revive after regrant.
    pub async fn remove_grant(&self, principal: PrincipalId) -> Result<bool, IssuanceError> {
        let mut tx = self.catalog.pool().begin().await.map_err(unavailable)?;
        let _ = lock_principal(&mut tx, principal).await?;
        let changed = sqlx::query(
            "DELETE FROM identity.platform_lifecycle_admins WHERE principal_id=$1::uuid",
        )
        .bind(principal.to_string())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?
        .rows_affected();
        tx.commit().await.map_err(unavailable)?;
        Ok(changed == 1)
    }

    pub async fn issue(
        &self,
        principal: PrincipalId,
        ttl_seconds: u32,
    ) -> Result<PrivilegedProof, IssuanceError> {
        self.issue_inner(principal, ttl_seconds, false).await
    }

    /// Revoke all unrevoked sessions for the current grant and issue a new
    /// proof in one transaction. A failed insert rolls back revocation.
    pub async fn rotate(
        &self,
        principal: PrincipalId,
        ttl_seconds: u32,
    ) -> Result<PrivilegedProof, IssuanceError> {
        self.issue_inner(principal, ttl_seconds, true).await
    }

    async fn issue_inner(
        &self,
        principal: PrincipalId,
        ttl_seconds: u32,
        rotate: bool,
    ) -> Result<PrivilegedProof, IssuanceError> {
        if !(60..=900).contains(&ttl_seconds) {
            return Err(IssuanceError::InvalidLifetime);
        }
        let (id, token, hash) = new_token().map_err(|_| IssuanceError::Unavailable)?;
        let mut tx = self.catalog.pool().begin().await.map_err(unavailable)?;
        if lock_principal(&mut tx, principal).await?.as_deref() != Some("active") {
            return Err(IssuanceError::Denied);
        }
        let grant: Option<i64> = sqlx::query_scalar(
            "SELECT grant_id FROM identity.platform_lifecycle_admins
             WHERE principal_id=$1::uuid FOR UPDATE",
        )
        .bind(principal.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let grant = grant.ok_or(IssuanceError::Denied)?;
        if rotate {
            sqlx::query(
                "UPDATE identity.platform_admin_sessions SET revoked_at=clock_timestamp()
                 WHERE principal_id=$1::uuid AND grant_id=$2 AND revoked_at IS NULL",
            )
            .bind(principal.to_string())
            .bind(grant)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        }
        sqlx::query(
            "INSERT INTO identity.platform_admin_sessions
                (id,principal_id,grant_id,token_digest,issued_at,expires_at)
             VALUES($1::uuid,$2::uuid,$3,$4,statement_timestamp(),
                    statement_timestamp()+make_interval(secs=>$5))",
        )
        .bind(&id)
        .bind(principal.to_string())
        .bind(grant)
        .bind(hash.as_ref())
        .bind(f64::from(ttl_seconds))
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(PrivilegedProof { id, token })
    }

    /// Scope revocation to both principal and session; repeat is a no-op.
    pub async fn revoke(
        &self,
        principal: PrincipalId,
        session_id: &str,
    ) -> Result<bool, IssuanceError> {
        let mut tx = self.catalog.pool().begin().await.map_err(unavailable)?;
        let _ = lock_principal(&mut tx, principal).await?;
        let changed = sqlx::query(
            "UPDATE identity.platform_admin_sessions SET revoked_at=clock_timestamp()
             WHERE principal_id=$1::uuid AND id=$2::uuid AND revoked_at IS NULL",
        )
        .bind(principal.to_string())
        .bind(session_id)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?
        .rows_affected();
        tx.commit().await.map_err(unavailable)?;
        Ok(changed == 1)
    }
}

async fn lock_principal(
    tx: &mut Transaction<'_, Postgres>,
    principal: PrincipalId,
) -> Result<Option<String>, IssuanceError> {
    sqlx::query_scalar("SELECT status FROM identity.principals WHERE id=$1::uuid FOR UPDATE")
        .bind(principal.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unavailable)
}

fn unavailable(_: sqlx::Error) -> IssuanceError {
    IssuanceError::Unavailable
}
