//! Durable, single-cluster organization reconciliation.

use crate::{provisioning::Provisioner, secrets::SecretProvider};
use r_i_domain::OrganizationId;
use sqlx::{postgres::PgConnectOptions, PgPool};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerError {
    InvalidConfiguration,
    CatalogUnavailable,
    CorruptCatalog,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick {
    Idle,
    Busy,
    Ready(OrganizationId),
    Retry(OrganizationId),
}

#[derive(Debug, Clone, Copy)]
pub struct RetryConfig {
    base_seconds: u64,
    max_seconds: u64,
}

impl RetryConfig {
    pub fn new(base_seconds: u64, max_seconds: u64) -> Result<Self, WorkerError> {
        if base_seconds == 0 || base_seconds > max_seconds || max_seconds > 86_400 {
            return Err(WorkerError::InvalidConfiguration);
        }
        Ok(Self {
            base_seconds,
            max_seconds,
        })
    }

    pub fn delay(&self, attempt: u32) -> Duration {
        Duration::from_secs(
            self.base_seconds
                .saturating_mul(1_u64 << attempt.saturating_sub(1).min(31))
                .min(self.max_seconds),
        )
    }
}

pub struct ProvisioningWorker<S> {
    catalog: PgPool,
    provisioner: Provisioner,
    secrets: S,
    retry: RetryConfig,
}

impl<S: SecretProvider> ProvisioningWorker<S> {
    /// The catalog pool must allow at least two connections, one for the
    /// scheduler transaction and one for the existing provisioner transaction.
    pub fn new(catalog: PgPool, cluster: PgConnectOptions, secrets: S, retry: RetryConfig) -> Self {
        Self {
            provisioner: Provisioner::new(catalog.clone(), cluster),
            catalog,
            secrets,
            retry,
        }
    }

    /// Reconcile at most one due organization. A transaction-scoped lock
    /// serializes worker instances and releases automatically after a crash.
    pub async fn tick(&self) -> Result<Tick, WorkerError> {
        let mut tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| WorkerError::CatalogUnavailable)?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(0x5253554954450001_i64)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| WorkerError::CatalogUnavailable)?;
        if !locked {
            tx.rollback()
                .await
                .map_err(|_| WorkerError::CatalogUnavailable)?;
            return Ok(Tick::Busy);
        }
        let row: Option<(Vec<u8>, i32)> = sqlx::query_as(
            "SELECT uuid_send(o.id), COALESCE(s.attempts,0)
             FROM identity.organizations o
             LEFT JOIN identity.provisioning_schedule s ON s.organization_id=o.id
             WHERE o.lifecycle_state='pending'
               AND o.provisioning_state IN ('pending','running','failed')
               AND (s.next_attempt_at IS NULL OR s.next_attempt_at <= now())
             ORDER BY COALESCE(s.next_attempt_at,o.created_at),o.id LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| WorkerError::CatalogUnavailable)?;
        let Some((bytes, attempts)) = row else {
            tx.commit()
                .await
                .map_err(|_| WorkerError::CatalogUnavailable)?;
            return Ok(Tick::Idle);
        };
        let id =
            OrganizationId::from_bytes(bytes.try_into().map_err(|_| WorkerError::CorruptCatalog)?)
                .map_err(|_| WorkerError::CorruptCatalog)?;
        let result = match self.secrets.load(id).await {
            Ok(secret) => match self.provisioner.provision(id, &secret).await {
                Ok(_) => "ready",
                Err(_) => "provisioning_failed",
            },
            Err(_) => "secret_unavailable",
        };
        let attempts = attempts.saturating_add(1);
        let delay = self.retry.delay(attempts as u32).as_secs() as f64;
        sqlx::query(
            "INSERT INTO identity.provisioning_schedule
                (organization_id,attempts,last_result,next_attempt_at)
             VALUES ($1::uuid,$2,$3,CASE WHEN $3='ready' THEN NULL
                                        ELSE clock_timestamp()+make_interval(secs => $4) END)
             ON CONFLICT (organization_id) DO UPDATE SET attempts=EXCLUDED.attempts,
                 last_result=EXCLUDED.last_result,next_attempt_at=EXCLUDED.next_attempt_at,
                 updated_at=clock_timestamp()",
        )
        .bind(id.to_string())
        .bind(attempts)
        .bind(result)
        .bind(delay)
        .execute(&mut *tx)
        .await
        .map_err(|_| WorkerError::CatalogUnavailable)?;
        tx.commit()
            .await
            .map_err(|_| WorkerError::CatalogUnavailable)?;
        if result == "ready" {
            Ok(Tick::Ready(id))
        } else {
            Ok(Tick::Retry(id))
        }
    }
}
