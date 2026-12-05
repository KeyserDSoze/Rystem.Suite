//! Owner-only staging store, not an authenticator or command execution port.
//! A successful retirement is only a durable one-time marker. Never use it
//! as proof of identity or authorization.

use crate::operator_scope::PreparedOperatorScope;
use r_i_domain::operator::OperatorRole;
use r_suite_postgres::OwnerCatalogPool;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeStoreError {
    InvalidInput,
    Unavailable,
}

pub struct PgOperatorScopeStore {
    catalog: OwnerCatalogPool,
}

impl PgOperatorScopeStore {
    pub async fn connect(url: &str) -> Result<Self, ScopeStoreError> {
        Ok(Self {
            catalog: OwnerCatalogPool::connect(url)
                .await
                .map_err(|_| ScopeStoreError::Unavailable)?,
        })
    }

    /// Register a fresh scope while its enrollment and time window are valid.
    /// Duplicate nonces never replace or revive an existing record.
    pub async fn record(&self, scope: &PreparedOperatorScope) -> Result<bool, ScopeStoreError> {
        let binding = scope.binding();
        let generation = as_i64(binding.credential_generation)?;
        let (issued, expires) = scope.time_window();
        let role = match binding.role {
            OperatorRole::Grantor => "grantor",
            OperatorRole::Issuer => "issuer",
        };
        sqlx::query_scalar(
            "SELECT identity.record_platform_operator_scope($1::uuid,$2,$3,$4,$5,$6,$7)",
        )
        .bind(binding.operator.to_string())
        .bind(generation)
        .bind(role)
        .bind(&binding.nonce[..])
        .bind(&scope.commitment()[..])
        .bind(as_i64(issued)?)
        .bind(as_i64(expires)?)
        .fetch_one(self.catalog.pool())
        .await
        .map_err(|_| ScopeStoreError::Unavailable)
    }

    /// Retire the exact registered scope once, under the current enrollment
    /// lock. This does not verify a factor or execute an administrative action.
    pub async fn retire(&self, scope: &PreparedOperatorScope) -> Result<bool, ScopeStoreError> {
        sqlx::query_scalar("SELECT identity.retire_platform_operator_scope($1::uuid,$2,$3)")
            .bind(scope.binding().operator.to_string())
            .bind(&scope.binding().nonce[..])
            .bind(&scope.commitment()[..])
            .fetch_one(self.catalog.pool())
            .await
            .map_err(|_| ScopeStoreError::Unavailable)
    }
}

fn as_i64(value: u64) -> Result<i64, ScopeStoreError> {
    i64::try_from(value).map_err(|_| ScopeStoreError::InvalidInput)
}
