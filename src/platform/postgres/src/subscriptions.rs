//! Trusted control-plane Free subscription activation and durable reconciliation.
//! Source/actor metadata is not an authentication mechanism.

use crate::{
    application_access::{Application, ApplicationAccess},
    schemas::CURRENT_VERSION,
    secrets::ApplicationSecretProvider,
    worker::RetryConfig,
};
use r_i_domain::OrganizationId;
use sqlx::{postgres::PgConnectOptions, PgPool, Postgres, Transaction};

const ACTIVATION_LOCK: i64 = 0x5253554954450003;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionError {
    Unavailable,
    NotEligible,
    Disabled,
    BillingRejected,
    CorruptData,
    NotEntitled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionState {
    Pending,
    Active,
    Disabled,
}

impl SubscriptionState {
    fn parse(value: &str) -> Result<Self, SubscriptionError> {
        match value {
            "pending" => Ok(Self::Pending),
            "active" => Ok(Self::Active),
            "disabled" => Ok(Self::Disabled),
            _ => Err(SubscriptionError::CorruptData),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationSource {
    PlatformAdmin,
    OrganizationAdmin,
}

impl ActivationSource {
    fn code(self) -> &'static str {
        match self {
            Self::PlatformAdmin => "platform_admin",
            Self::OrganizationAdmin => "organization_admin",
        }
    }
}

/// Current simulated billing adapter. A paid plan must never be approved
/// here. Future providers need verified asynchronous checkout and webhooks.
pub fn approve_free(price_minor: i64, currency: &str) -> Result<(), SubscriptionError> {
    if price_minor == 0 && currency == "EUR" {
        Ok(())
    } else {
        Err(SubscriptionError::BillingRejected)
    }
}

pub struct SubscriptionService {
    catalog: PgPool,
}

impl SubscriptionService {
    pub fn new(catalog: PgPool) -> Self {
        Self { catalog }
    }

    /// Internal command. The caller must authenticate and authorize the actor.
    /// Prices are read from the owner-controlled plan catalog, never from clients.
    pub async fn request_free(
        &self,
        id: OrganizationId,
        app: Application,
        source: ActivationSource,
        actor: &str,
    ) -> Result<SubscriptionState, SubscriptionError> {
        let mut tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| SubscriptionError::Unavailable)?;
        lock(&mut tx).await?;
        let eligible: Option<bool> = sqlx::query_scalar(
            "SELECT lifecycle_state IN ('pending','active')
             FROM identity.organizations WHERE id=$1::uuid FOR UPDATE",
        )
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| SubscriptionError::Unavailable)?;
        if eligible != Some(true) {
            return Err(SubscriptionError::NotEligible);
        }
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT state FROM subscriptions.organization_subscriptions
             WHERE organization_id=$1::uuid AND product=$2 FOR UPDATE",
        )
        .bind(id.to_string())
        .bind(app.schema())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| SubscriptionError::Unavailable)?;
        if let Some(state) = existing {
            let state = SubscriptionState::parse(&state)?;
            if state != SubscriptionState::Disabled {
                tx.commit()
                    .await
                    .map_err(|_| SubscriptionError::Unavailable)?;
                return Ok(state);
            }
            if source != ActivationSource::PlatformAdmin {
                return Err(SubscriptionError::Disabled);
            }
            sqlx::query(
                "UPDATE subscriptions.organization_subscriptions
                 SET state='pending',attempts=0,last_result='requested',next_attempt_at=clock_timestamp(),updated_at=clock_timestamp()
                 WHERE organization_id=$1::uuid AND product=$2",
            )
            .bind(id.to_string())
            .bind(app.schema())
            .execute(&mut *tx)
            .await
            .map_err(|_| SubscriptionError::Unavailable)?;
            event(&mut tx, id, app, "reactivated", source.code(), Some(actor)).await?;
        } else {
            let plan: Option<(i32, i64, String, Option<i32>)> = sqlx::query_as(
                "SELECT version,price_minor,currency,seat_limit FROM subscriptions.product_plans
                 WHERE product=$1 AND plan_key='free' AND available ORDER BY version DESC LIMIT 1",
            )
            .bind(app.schema())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| SubscriptionError::Unavailable)?;
            let (version, price, currency, seat_limit) =
                plan.ok_or(SubscriptionError::NotEligible)?;
            approve_free(price, &currency)?;
            sqlx::query(
                "INSERT INTO subscriptions.organization_subscriptions
                 (organization_id,product,plan_key,plan_version,price_minor,currency,billing_status,state,last_result,next_attempt_at,seat_limit)
                 VALUES($1::uuid,$2,'free',$3,$4,$5,'approved_free','pending','requested',clock_timestamp(),$6)",
            )
            .bind(id.to_string())
            .bind(app.schema())
            .bind(version)
            .bind(price)
            .bind(currency)
            .bind(seat_limit)
            .execute(&mut *tx)
            .await
            .map_err(|_| SubscriptionError::Unavailable)?;
            event(&mut tx, id, app, "requested", source.code(), Some(actor)).await?;
        }
        tx.commit()
            .await
            .map_err(|_| SubscriptionError::Unavailable)?;
        Ok(SubscriptionState::Pending)
    }

    pub async fn state(
        &self,
        id: OrganizationId,
        app: Application,
    ) -> Result<Option<SubscriptionState>, SubscriptionError> {
        let state: Option<String> = sqlx::query_scalar(
            "SELECT state FROM subscriptions.organization_subscriptions WHERE organization_id=$1::uuid AND product=$2",
        )
        .bind(id.to_string())
        .bind(app.schema())
        .fetch_optional(&self.catalog)
        .await
        .map_err(|_| SubscriptionError::Unavailable)?;
        state.as_deref().map(SubscriptionState::parse).transpose()
    }

    /// Trusted platform-admin command; blocks new runtime connections.
    /// Existing sessions require distributed revocation (#55/#65).
    pub async fn disable(
        &self,
        id: OrganizationId,
        app: Application,
        actor: &str,
    ) -> Result<(), SubscriptionError> {
        let mut tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| SubscriptionError::Unavailable)?;
        lock(&mut tx).await?;
        let changed = sqlx::query(
            "UPDATE subscriptions.organization_subscriptions SET state='disabled',last_result='disabled',
             next_attempt_at=NULL,updated_at=clock_timestamp()
             WHERE organization_id=$1::uuid AND product=$2 AND state<>'disabled'",
        )
        .bind(id.to_string())
        .bind(app.schema())
        .execute(&mut *tx)
        .await
        .map_err(|_| SubscriptionError::Unavailable)?;
        if changed.rows_affected() != 0 {
            event(&mut tx, id, app, "disabled", "platform_admin", Some(actor)).await?;
        }
        tx.commit()
            .await
            .map_err(|_| SubscriptionError::Unavailable)?;
        Ok(())
    }
}

async fn lock(tx: &mut Transaction<'_, Postgres>) -> Result<(), SubscriptionError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ACTIVATION_LOCK)
        .execute(&mut **tx)
        .await
        .map_err(|_| SubscriptionError::Unavailable)?;
    Ok(())
}

async fn event(
    tx: &mut Transaction<'_, Postgres>,
    id: OrganizationId,
    app: Application,
    event: &str,
    source: &str,
    actor: Option<&str>,
) -> Result<(), SubscriptionError> {
    sqlx::query("INSERT INTO subscriptions.activation_events(organization_id,product,event,source,actor_id) VALUES($1::uuid,$2,$3,$4,$5::uuid)")
        .bind(id.to_string()).bind(app.schema()).bind(event).bind(source).bind(actor)
        .execute(&mut **tx).await.map_err(|_| SubscriptionError::Unavailable)?;
    Ok(())
}

pub(crate) async fn require_entitlement(
    catalog: &PgPool,
    id: OrganizationId,
    app: Application,
) -> Result<(), SubscriptionError> {
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM subscriptions.organization_subscriptions s
         JOIN identity.organizations o ON o.id=s.organization_id
         WHERE s.organization_id=$1::uuid AND s.product=$2 AND s.state='active'
         AND s.billing_status='approved_free' AND o.lifecycle_state='active'
         AND o.provisioning_state='ready' AND o.schema_version=$3 AND o.schema_last_result='ready')",
    )
    .bind(id.to_string()).bind(app.schema()).bind(CURRENT_VERSION)
    .fetch_one(catalog).await.map_err(|_| SubscriptionError::Unavailable)?;
    if allowed {
        Ok(())
    } else {
        Err(SubscriptionError::NotEntitled)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionTick {
    Idle,
    Busy,
    Activated(OrganizationId, Application),
    Retry(OrganizationId, Application),
}

pub struct SubscriptionWorker<S> {
    catalog: PgPool,
    access: ApplicationAccess,
    secrets: S,
    retry: RetryConfig,
}

impl<S: ApplicationSecretProvider> SubscriptionWorker<S> {
    /// Requires at least two catalog pool connections: scheduler + enrollment.
    pub fn new(catalog: PgPool, cluster: PgConnectOptions, secrets: S, retry: RetryConfig) -> Self {
        Self {
            access: ApplicationAccess::new(catalog.clone(), cluster),
            catalog,
            secrets,
            retry,
        }
    }

    /// One pending product at a time across replicas. No external billing
    /// calls or secrets inside SQL. Reconciliation resumes after process loss.
    pub async fn tick(&self) -> Result<SubscriptionTick, SubscriptionError> {
        let mut tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| SubscriptionError::Unavailable)?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(ACTIVATION_LOCK)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| SubscriptionError::Unavailable)?;
        if !locked {
            tx.rollback()
                .await
                .map_err(|_| SubscriptionError::Unavailable)?;
            return Ok(SubscriptionTick::Busy);
        }
        let row: Option<(Vec<u8>,String,i32)> = sqlx::query_as(
            "SELECT uuid_send(s.organization_id),s.product,s.attempts
             FROM subscriptions.organization_subscriptions s JOIN identity.organizations o ON o.id=s.organization_id
             WHERE s.state='pending' AND s.billing_status='approved_free' AND s.next_attempt_at<=now()
             AND o.lifecycle_state='active' AND o.provisioning_state='ready'
             AND o.schema_version=$1 AND o.schema_last_result='ready'
             ORDER BY s.next_attempt_at,s.organization_id,s.product LIMIT 1",
        )
        .bind(CURRENT_VERSION).fetch_optional(&mut *tx).await.map_err(|_| SubscriptionError::Unavailable)?;
        let Some((bytes, product, attempts)) = row else {
            tx.commit()
                .await
                .map_err(|_| SubscriptionError::Unavailable)?;
            return Ok(SubscriptionTick::Idle);
        };
        let id = OrganizationId::from_bytes(
            bytes
                .try_into()
                .map_err(|_| SubscriptionError::CorruptData)?,
        )
        .map_err(|_| SubscriptionError::CorruptData)?;
        let app = match product.as_str() {
            "identity" => Application::Identity,
            "mail" => Application::Mail,
            "drive" => Application::Drive,
            "connect" => Application::Connect,
            _ => return Err(SubscriptionError::CorruptData),
        };
        let result = match self.secrets.load_application(id, app).await {
            Ok(secret) => match self.access.enroll(id, app, &secret).await {
                Ok(()) => "ready",
                Err(_) => "enrollment_failed",
            },
            Err(_) => "secret_unavailable",
        };
        let attempts = attempts.saturating_add(1);
        let delay = self.retry.delay(attempts as u32).as_secs() as f64;
        sqlx::query(
            "UPDATE subscriptions.organization_subscriptions SET state=CASE WHEN $3='ready' THEN 'active' ELSE 'pending' END,
             last_result=$3,attempts=$4,next_attempt_at=CASE WHEN $3='ready' THEN NULL ELSE clock_timestamp()+make_interval(secs=>$5) END,
             updated_at=clock_timestamp() WHERE organization_id=$1::uuid AND product=$2",
        )
        .bind(id.to_string()).bind(app.schema()).bind(result).bind(attempts).bind(delay)
        .execute(&mut *tx).await.map_err(|_| SubscriptionError::Unavailable)?;
        event(
            &mut tx,
            id,
            app,
            if result == "ready" {
                "activated"
            } else {
                "retry"
            },
            "worker",
            None,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| SubscriptionError::Unavailable)?;
        if result == "ready" {
            Ok(SubscriptionTick::Activated(id, app))
        } else {
            Ok(SubscriptionTick::Retry(id, app))
        }
    }
}
