//! Direct user license control-plane operations. Authentication and RBAC
//! must be enforced by the caller; this is not a public authorization API.

use crate::{application_access::Application, schemas::CURRENT_VERSION};
use r_i_domain::{principals::PrincipalId, OrganizationId};
use sqlx::{PgPool, Postgres, Transaction};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseError {
    InvalidLimit,
    NotEligible,
    QuotaExceeded,
    Unavailable,
    CorruptData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeatLimit(Option<i32>);

impl SeatLimit {
    pub fn new(limit: Option<i32>) -> Result<Self, LicenseError> {
        if limit.is_some_and(|n| !(0..=1_000_000).contains(&n)) {
            return Err(LicenseError::InvalidLimit);
        }
        Ok(Self(limit))
    }

    pub fn value(self) -> Option<i32> {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeatUsage {
    pub limit: Option<i32>,
    pub assigned: i64,
}

pub struct LicenseService {
    catalog: PgPool,
}

impl LicenseService {
    pub fn new(catalog: PgPool) -> Self {
        Self { catalog }
    }

    /// The caller authorizes the actor and product. Active assignments
    /// reserve seats even when their user becomes disabled.
    pub async fn grant(
        &self,
        org: OrganizationId,
        app: Application,
        principal: PrincipalId,
        actor: PrincipalId,
    ) -> Result<bool, LicenseError> {
        let mut tx = self.catalog.begin().await.map_err(unavailable)?;
        // Consistent ordering with the identity repository: principal,
        // organization, membership, then subscription. All license writers
        // serialize on the same subscription row. NO KEY UPDATE allows
        // foreign-key checks from a concurrent revocation audit.
        let principal_active: Option<bool> = sqlx::query_scalar(
            "SELECT status='active' FROM identity.principals WHERE id=$1::uuid FOR NO KEY UPDATE",
        )
        .bind(principal.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if principal_active != Some(true) {
            return Err(LicenseError::NotEligible);
        }
        let org_ready: Option<bool> = sqlx::query_scalar(
            "SELECT lifecycle_state='active' AND provisioning_state='ready'
             AND schema_version=$2 AND schema_last_result='ready'
             FROM identity.organizations WHERE id=$1::uuid FOR NO KEY UPDATE",
        )
        .bind(org.to_string())
        .bind(CURRENT_VERSION)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if org_ready != Some(true) {
            return Err(LicenseError::NotEligible);
        }
        let member: Option<bool> = sqlx::query_scalar(
            "SELECT status='active' FROM identity.memberships
             WHERE principal_id=$1::uuid AND organization_id=$2::uuid FOR NO KEY UPDATE",
        )
        .bind(principal.to_string())
        .bind(org.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if member != Some(true) {
            return Err(LicenseError::NotEligible);
        }
        let (limit, active) = lock_subscription(&mut tx, org, app).await?;
        if !active {
            return Err(LicenseError::NotEligible);
        }
        let state: Option<String> = sqlx::query_scalar(
            "SELECT status FROM subscriptions.user_licenses
             WHERE organization_id=$1::uuid AND product=$2 AND principal_id=$3::uuid",
        )
        .bind(org.to_string())
        .bind(app.schema())
        .bind(principal.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        match state.as_deref() {
            Some("active") => {
                tx.commit().await.map_err(unavailable)?;
                return Ok(false);
            }
            Some("revoked") | None => {}
            Some(_) => return Err(LicenseError::CorruptData),
        }
        if let Some(limit) = limit {
            if count_reserved(&mut tx, org, app).await? >= i64::from(limit) {
                return Err(LicenseError::QuotaExceeded);
            }
        }
        sqlx::query(
            "INSERT INTO subscriptions.user_licenses(organization_id,product,principal_id)
             VALUES($1::uuid,$2,$3::uuid)
             ON CONFLICT(organization_id,product,principal_id) DO UPDATE
             SET status='active',updated_at=now()",
        )
        .bind(org.to_string())
        .bind(app.schema())
        .bind(principal.to_string())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        audit(&mut tx, org, app, actor, LicenseEvent::Granted(principal)).await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(true)
    }

    /// Explicit revoke releases a seat even after membership or subscription
    /// disable. Never deletes the license or its audit history.
    pub async fn revoke(
        &self,
        org: OrganizationId,
        app: Application,
        principal: PrincipalId,
        actor: PrincipalId,
    ) -> Result<bool, LicenseError> {
        let mut tx = self.catalog.begin().await.map_err(unavailable)?;
        lock_subscription(&mut tx, org, app).await?;
        let result = sqlx::query(
            "UPDATE subscriptions.user_licenses SET status='revoked',updated_at=now()
             WHERE organization_id=$1::uuid AND product=$2 AND principal_id=$3::uuid AND status='active'",
        )
        .bind(org.to_string()).bind(app.schema()).bind(principal.to_string())
        .execute(&mut *tx).await.map_err(unavailable)?;
        let changed = result.rows_affected() != 0;
        if changed {
            audit(&mut tx, org, app, actor, LicenseEvent::Revoked(principal)).await?;
        }
        tx.commit().await.map_err(unavailable)?;
        Ok(changed)
    }

    /// Trusted platform quota override. NULL means unlimited; zero means no
    /// seats. Reducing the limit below reserved seats is rejected.
    pub async fn set_limit(
        &self,
        org: OrganizationId,
        app: Application,
        limit: SeatLimit,
        actor: PrincipalId,
    ) -> Result<bool, LicenseError> {
        let mut tx = self.catalog.begin().await.map_err(unavailable)?;
        let (previous, _) = lock_subscription(&mut tx, org, app).await?;
        if previous == limit.value() {
            tx.commit().await.map_err(unavailable)?;
            return Ok(false);
        }
        if let Some(n) = limit.value() {
            if count_reserved(&mut tx, org, app).await? > i64::from(n) {
                return Err(LicenseError::QuotaExceeded);
            }
        }
        sqlx::query(
            "UPDATE subscriptions.organization_subscriptions SET seat_limit=$3,updated_at=now()
             WHERE organization_id=$1::uuid AND product=$2",
        )
        .bind(org.to_string())
        .bind(app.schema())
        .bind(limit.value())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        audit(
            &mut tx,
            org,
            app,
            actor,
            LicenseEvent::LimitChanged(previous, limit.value()),
        )
        .await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(true)
    }

    /// Snapshot of reserved seats, not the number of currently active users.
    pub async fn usage(
        &self,
        org: OrganizationId,
        app: Application,
    ) -> Result<SeatUsage, LicenseError> {
        let row: Option<(Option<i32>,i64)> = sqlx::query_as(
            "SELECT s.seat_limit,(SELECT count(*) FROM subscriptions.user_licenses l
             WHERE l.organization_id=s.organization_id AND l.product=s.product AND l.status='active')
             FROM subscriptions.organization_subscriptions s WHERE s.organization_id=$1::uuid AND s.product=$2",
        )
        .bind(org.to_string()).bind(app.schema()).fetch_optional(&self.catalog).await.map_err(unavailable)?;
        let (limit, assigned) = row.ok_or(LicenseError::NotEligible)?;
        Ok(SeatUsage { limit, assigned })
    }

    /// Current user-level product eligibility. A single query checks every
    /// prerequisite; errors must be treated as denial, never as access.
    /// Global R-I sign-in does not call this product-specific check.
    pub async fn can_use(
        &self,
        org: OrganizationId,
        app: Application,
        principal: PrincipalId,
    ) -> Result<bool, LicenseError> {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM subscriptions.user_licenses l
             JOIN subscriptions.organization_subscriptions s USING(organization_id,product)
             JOIN identity.organizations o ON o.id=l.organization_id
             JOIN identity.memberships m ON m.principal_id=l.principal_id AND m.organization_id=l.organization_id
             JOIN identity.principals p ON p.id=l.principal_id
             WHERE l.organization_id=$1::uuid AND l.product=$2 AND l.principal_id=$3::uuid
             AND l.status='active' AND s.state='active' AND s.billing_status='approved_free'
             AND m.status='active' AND p.status='active' AND o.lifecycle_state='active'
             AND o.provisioning_state='ready' AND o.schema_version=$4 AND o.schema_last_result='ready')",
        )
        .bind(org.to_string()).bind(app.schema()).bind(principal.to_string()).bind(CURRENT_VERSION)
        .fetch_one(&self.catalog).await.map_err(unavailable)
    }
}

fn unavailable(_: sqlx::Error) -> LicenseError {
    LicenseError::Unavailable
}

async fn lock_subscription(
    tx: &mut Transaction<'_, Postgres>,
    org: OrganizationId,
    app: Application,
) -> Result<(Option<i32>, bool), LicenseError> {
    sqlx::query_as(
        "SELECT seat_limit,state='active' AND billing_status='approved_free'
         FROM subscriptions.organization_subscriptions WHERE organization_id=$1::uuid AND product=$2 FOR UPDATE",
    )
    .bind(org.to_string()).bind(app.schema()).fetch_optional(&mut **tx).await.map_err(unavailable)?
    .ok_or(LicenseError::NotEligible)
}

async fn count_reserved(
    tx: &mut Transaction<'_, Postgres>,
    org: OrganizationId,
    app: Application,
) -> Result<i64, LicenseError> {
    sqlx::query_scalar("SELECT count(*) FROM subscriptions.user_licenses WHERE organization_id=$1::uuid AND product=$2 AND status='active'")
        .bind(org.to_string()).bind(app.schema()).fetch_one(&mut **tx).await.map_err(unavailable)
}

enum LicenseEvent {
    Granted(PrincipalId),
    Revoked(PrincipalId),
    LimitChanged(Option<i32>, Option<i32>),
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    org: OrganizationId,
    app: Application,
    actor: PrincipalId,
    event: LicenseEvent,
) -> Result<(), LicenseError> {
    let (name, principal, previous, next) = match event {
        LicenseEvent::Granted(id) => ("granted", Some(id.to_string()), None, None),
        LicenseEvent::Revoked(id) => ("revoked", Some(id.to_string()), None, None),
        LicenseEvent::LimitChanged(previous, next) => ("limit_changed", None, previous, next),
    };
    sqlx::query("INSERT INTO subscriptions.license_events(organization_id,product,principal_id,actor_id,event,previous_limit,new_limit) VALUES($1::uuid,$2,$3::uuid,$4::uuid,$5,$6,$7)")
        .bind(org.to_string()).bind(app.schema()).bind(principal).bind(actor.to_string()).bind(name).bind(previous).bind(next)
        .execute(&mut **tx).await.map_err(unavailable)?;
    Ok(())
}
