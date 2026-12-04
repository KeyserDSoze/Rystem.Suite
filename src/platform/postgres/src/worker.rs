//! Durable, single-cluster organization reconciliation.

use crate::{
    provisioning::{AccessReconcile, Provisioner, ProvisioningError},
    schemas::CURRENT_VERSION,
    secrets::SecretProvider,
};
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

const ACCESS_RECONCILIATION_LOCK: i64 = 0x5253554954450005;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessTick {
    Idle,
    Busy,
    Applied(OrganizationId),
    Stale(OrganizationId),
    Retry(OrganizationId),
}

/// Trusted, bounded reconciliation of already recorded access intents.
pub struct AccessWorker {
    catalog: PgPool,
    provisioner: Provisioner,
    retry: RetryConfig,
}

impl AccessWorker {
    /// Requires at least two catalog connections for the scheduler and operation.
    pub fn new(catalog: PgPool, cluster: PgConnectOptions) -> Self {
        Self::with_retry(
            catalog,
            cluster,
            RetryConfig {
                base_seconds: 30,
                max_seconds: 300,
            },
        )
    }

    pub fn with_retry(catalog: PgPool, cluster: PgConnectOptions, retry: RetryConfig) -> Self {
        Self {
            provisioner: Provisioner::new(catalog.clone(), cluster),
            catalog,
            retry,
        }
    }

    /// Materialize at most one current lifecycle request or historical denial.
    /// Never infer restoration without an explicit current outbox request.
    pub async fn dispatch_lifecycle_intent(&self) -> Result<(), WorkerError> {
        let mut tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| WorkerError::CatalogUnavailable)?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(ACCESS_RECONCILIATION_LOCK)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| WorkerError::CatalogUnavailable)?;
        if locked {
            sqlx::query(
                "INSERT INTO identity.tenant_access_intents (organization_id,action)
                 SELECT o.id,COALESCE(q.action,'revoked')
                 FROM identity.organizations o
                 LEFT JOIN identity.lifecycle_access_outbox q
                   ON q.organization_id=o.id AND q.lifecycle_generation=o.lifecycle_generation
                 WHERE o.provisioning_state='ready'
                   AND ((o.lifecycle_state IN ('suspended','archived')
                         AND (q.action IS NULL OR q.action='revoked'))
                     OR (q.action='restored' AND o.lifecycle_state='active'
                         AND o.schema_version=$1 AND o.schema_last_result='ready'))
                   AND NOT EXISTS (
                       SELECT 1 FROM identity.tenant_access_intents i
                       WHERE i.organization_id=o.id
                         AND i.lifecycle_generation=o.lifecycle_generation
                         AND i.action=COALESCE(q.action,'revoked'))
                 ORDER BY q.occurred_at NULLS FIRST,o.id
                 LIMIT 1 FOR SHARE OF o",
            )
            .bind(CURRENT_VERSION)
            .execute(&mut *tx)
            .await
            .map_err(|_| WorkerError::CatalogUnavailable)?;
        }
        tx.commit()
            .await
            .map_err(|_| WorkerError::CatalogUnavailable)?;
        Ok(())
    }

    /// Process at most one current incomplete intent per tick.
    pub async fn tick(&self) -> Result<AccessTick, WorkerError> {
        let mut tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| WorkerError::CatalogUnavailable)?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(ACCESS_RECONCILIATION_LOCK)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| WorkerError::CatalogUnavailable)?;
        if !locked {
            tx.rollback()
                .await
                .map_err(|_| WorkerError::CatalogUnavailable)?;
            return Ok(AccessTick::Busy);
        }
        let candidate: Option<(Vec<u8>, i64, i32)> = sqlx::query_as(
            "SELECT uuid_send(o.id),o.lifecycle_generation,COALESCE(s.attempts,0)
             FROM identity.organizations o
             JOIN LATERAL (
                 SELECT id,action,lifecycle_generation
                 FROM identity.tenant_access_intents
                 WHERE organization_id=o.id ORDER BY id DESC LIMIT 1
             ) i ON true
             LEFT JOIN identity.tenant_access_schedule s
               ON s.organization_id=o.id AND s.lifecycle_generation=o.lifecycle_generation
             WHERE o.provisioning_state='ready'
               AND (s.next_attempt_at IS NULL OR s.next_attempt_at<=clock_timestamp())
               AND i.lifecycle_generation=o.lifecycle_generation
               AND NOT EXISTS (SELECT 1 FROM identity.tenant_access_events e
                               WHERE e.intent_id=i.id)
               AND ((i.action='revoked' AND o.lifecycle_state IN ('suspended','archived'))
                 OR (i.action='restored' AND o.lifecycle_state='active'
                     AND o.schema_version=$1 AND o.schema_last_result='ready'))
             ORDER BY i.id LIMIT 1",
        )
        .bind(CURRENT_VERSION)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| WorkerError::CatalogUnavailable)?;
        let outcome = if let Some((bytes, generation, attempts)) = candidate {
            let id = OrganizationId::from_bytes(
                bytes.try_into().map_err(|_| WorkerError::CorruptCatalog)?,
            )
            .map_err(|_| WorkerError::CorruptCatalog)?;
            let outcome = match self.provisioner.reconcile_latest_access(id).await {
                Ok(AccessReconcile::Idle) => AccessTick::Idle,
                Ok(AccessReconcile::Stale) => AccessTick::Stale(id),
                Ok(AccessReconcile::Applied) => AccessTick::Applied(id),
                Err(ProvisioningError::CatalogUnavailable) => {
                    return Err(WorkerError::CatalogUnavailable);
                }
                Err(_) => AccessTick::Retry(id),
            };
            let attempts = match outcome {
                AccessTick::Retry(_) => Some(attempts.saturating_add(1)),
                AccessTick::Applied(_) => Some(0),
                _ => None,
            };
            if let Some(attempts) = attempts {
                let delay = self.retry.delay(attempts as u32).as_secs() as f64;
                sqlx::query(
                    "INSERT INTO identity.tenant_access_schedule
                        (organization_id,lifecycle_generation,attempts,next_attempt_at)
                     VALUES ($1::uuid,$2,$3,CASE WHEN $3=0 THEN NULL
                             ELSE statement_timestamp()+make_interval(secs => $4) END)
                     ON CONFLICT (organization_id,lifecycle_generation) DO UPDATE
                     SET attempts=EXCLUDED.attempts,next_attempt_at=EXCLUDED.next_attempt_at,
                         updated_at=statement_timestamp()",
                )
                .bind(id.to_string())
                .bind(generation)
                .bind(attempts)
                .bind(delay)
                .execute(&mut *tx)
                .await
                .map_err(|_| WorkerError::CatalogUnavailable)?;
            }
            outcome
        } else {
            AccessTick::Idle
        };
        tx.commit()
            .await
            .map_err(|_| WorkerError::CatalogUnavailable)?;
        Ok(outcome)
    }
}
