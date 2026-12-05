//! Offline trusted issuance only. The operator must independently verify the actor.
//! Never load the issuer credential into the ordinary API or worker.

use crate::authentication::new_token;
use r_i_domain::principals::PrincipalId;
use r_suite_postgres::{GrantorCatalogPool, IssuerCatalogPool};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceError {
    InvalidLifetime,
    InvalidPage,
    Denied,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceOperation {
    Issue,
    Rotate,
}

/// A bounded read-model projection of a currently pending approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingApproval {
    pub id: i64,
    pub ttl_seconds: u32,
    pub operation: IssuanceOperation,
    pub expires_at_unix_seconds: i64,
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

/// Trusted grant management is separate from bearer issuance.
pub struct PrivilegedGrantAuthority {
    catalog: GrantorCatalogPool,
}

impl PrivilegedGrantAuthority {
    pub async fn connect(url: &str) -> Result<Self, IssuanceError> {
        Ok(Self {
            catalog: GrantorCatalogPool::connect(url)
                .await
                .map_err(|_| IssuanceError::Unavailable)?,
        })
    }

    /// Explicit trusted grant; no automatic administrator enrollment.
    pub async fn grant(&self, principal: PrincipalId) -> Result<bool, IssuanceError> {
        self.manage_grant(principal, true).await
    }

    /// Remove the grant; existing proofs cannot revive after regrant.
    pub async fn remove_grant(&self, principal: PrincipalId) -> Result<bool, IssuanceError> {
        self.manage_grant(principal, false).await
    }

    /// Approve exactly one issue or rotation for the current grant and TTL.
    /// The server expires unused approvals after five minutes.
    pub async fn approve(
        &self,
        principal: PrincipalId,
        ttl_seconds: u32,
        operation: IssuanceOperation,
    ) -> Result<i64, IssuanceError> {
        if !(60..=900).contains(&ttl_seconds) {
            return Err(IssuanceError::InvalidLifetime);
        }
        let id: Option<i64> =
            sqlx::query_scalar("SELECT identity.approve_platform_admin_issuance($1::uuid,$2,$3)")
                .bind(principal.to_string())
                .bind(ttl_seconds as i32)
                .bind(operation == IssuanceOperation::Rotate)
                .fetch_one(self.catalog.pool())
                .await
                .map_err(unavailable)?;
        id.ok_or(IssuanceError::Denied)
    }

    /// Snapshot of pending approvals, ordered by ID; pass the last ID as cursor.
    /// No approval is reserved or consumed by this read.
    pub async fn list_pending_approvals(
        &self,
        principal: PrincipalId,
        after: i64,
        limit: u32,
    ) -> Result<Vec<PendingApproval>, IssuanceError> {
        if after < 0 || !(1..=100).contains(&limit) {
            return Err(IssuanceError::InvalidPage);
        }
        let rows: Vec<(i64, i32, bool, i64)> = sqlx::query_as(
            "SELECT approval_id,ttl_seconds,rotate,expires_at_unix_seconds
             FROM identity.list_pending_platform_admin_approvals($1::uuid,$2,$3)
             ORDER BY approval_id",
        )
        .bind(principal.to_string())
        .bind(after)
        .bind(limit as i32)
        .fetch_all(self.catalog.pool())
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|(id, ttl, rotate, expires_at_unix_seconds)| {
                if id <= 0 || !(60..=900).contains(&ttl) {
                    return Err(IssuanceError::Unavailable);
                }
                Ok(PendingApproval {
                    id,
                    ttl_seconds: ttl as u32,
                    operation: if rotate {
                        IssuanceOperation::Rotate
                    } else {
                        IssuanceOperation::Issue
                    },
                    expires_at_unix_seconds,
                })
            })
            .collect()
    }

    /// Cancel an unused, unexpired approval of the current grant.
    /// This does not revoke a session that already consumed the approval.
    pub async fn cancel_approval(
        &self,
        principal: PrincipalId,
        approval_id: i64,
    ) -> Result<bool, IssuanceError> {
        let outcome: String =
            sqlx::query_scalar("SELECT identity.cancel_platform_admin_issuance($1::uuid,$2)")
                .bind(principal.to_string())
                .bind(approval_id)
                .fetch_one(self.catalog.pool())
                .await
                .map_err(unavailable)?;
        changed(&outcome)
    }

    async fn manage_grant(&self, principal: PrincipalId, add: bool) -> Result<bool, IssuanceError> {
        let outcome: String =
            sqlx::query_scalar("SELECT identity.manage_platform_admin_grant($1::uuid,$2)")
                .bind(principal.to_string())
                .bind(add)
                .fetch_one(self.catalog.pool())
                .await
                .map_err(unavailable)?;
        changed(&outcome)
    }
}

pub struct PrivilegedIssuer {
    catalog: IssuerCatalogPool,
}

impl PrivilegedIssuer {
    pub async fn connect(url: &str) -> Result<Self, IssuanceError> {
        Ok(Self {
            catalog: IssuerCatalogPool::connect(url)
                .await
                .map_err(|_| IssuanceError::Unavailable)?,
        })
    }

    pub async fn issue(
        &self,
        principal: PrincipalId,
        approval_id: i64,
        ttl_seconds: u32,
    ) -> Result<PrivilegedProof, IssuanceError> {
        self.issue_inner(principal, approval_id, ttl_seconds, false)
            .await
    }

    /// Revoke all unrevoked sessions for the current grant and issue a new
    /// proof in one database transaction. A failed insert rolls back revocation.
    pub async fn rotate(
        &self,
        principal: PrincipalId,
        approval_id: i64,
        ttl_seconds: u32,
    ) -> Result<PrivilegedProof, IssuanceError> {
        self.issue_inner(principal, approval_id, ttl_seconds, true)
            .await
    }

    async fn issue_inner(
        &self,
        principal: PrincipalId,
        approval_id: i64,
        ttl_seconds: u32,
        rotate: bool,
    ) -> Result<PrivilegedProof, IssuanceError> {
        if !(60..=900).contains(&ttl_seconds) {
            return Err(IssuanceError::InvalidLifetime);
        }
        if approval_id <= 0 {
            return Err(IssuanceError::Denied);
        }
        let (id, token, hash) = new_token().map_err(|_| IssuanceError::Unavailable)?;
        // Wait for explicit commit before returning the bearer.
        let mut tx = self.catalog.pool().begin().await.map_err(unavailable)?;
        let outcome: String = sqlx::query_scalar(
            "SELECT identity.issue_platform_admin_session($1::uuid,$2::uuid,$3,$4,$5,$6)",
        )
        .bind(principal.to_string())
        .bind(&id)
        .bind(hash.as_ref())
        .bind(ttl_seconds as i32)
        .bind(rotate)
        .bind(approval_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
        if !changed(&outcome)? {
            return Err(IssuanceError::Unavailable);
        }
        tx.commit().await.map_err(unavailable)?;
        Ok(PrivilegedProof { id, token })
    }

    /// Revoke the session consumed by an exact approval, even after regrant.
    /// Pending approvals are unaffected; cancel them separately via the grantor.
    pub async fn revoke_approval_session(
        &self,
        principal: PrincipalId,
        approval_id: i64,
    ) -> Result<bool, IssuanceError> {
        let outcome: String =
            sqlx::query_scalar("SELECT identity.revoke_platform_admin_approval_session($1::uuid,$2)")
                .bind(principal.to_string())
                .bind(approval_id)
                .fetch_one(self.catalog.pool())
                .await
                .map_err(unavailable)?;
        changed(&outcome)
    }

    /// Scope revocation to both principal and session; repeat is a no-op.
    pub async fn revoke(
        &self,
        principal: PrincipalId,
        session_id: &str,
    ) -> Result<bool, IssuanceError> {
        let outcome: String =
            sqlx::query_scalar("SELECT identity.revoke_platform_admin_session($1::uuid,$2::uuid)")
                .bind(principal.to_string())
                .bind(session_id)
                .fetch_one(self.catalog.pool())
                .await
                .map_err(unavailable)?;
        changed(&outcome)
    }
}

fn changed(outcome: &str) -> Result<bool, IssuanceError> {
    match outcome {
        "changed" => Ok(true),
        "unchanged" => Ok(false),
        "denied" => Err(IssuanceError::Denied),
        "invalid_lifetime" => Err(IssuanceError::InvalidLifetime),
        _ => Err(IssuanceError::Unavailable),
    }
}

fn unavailable(_: sqlx::Error) -> IssuanceError {
    IssuanceError::Unavailable
}
