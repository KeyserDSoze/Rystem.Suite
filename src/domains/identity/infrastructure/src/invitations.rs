//! Trusted internal invitation adapter; no public authentication or mail delivery.
//! The accepting PrincipalId must originate from a verified authenticated session.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use r_i_domain::{
    invitations::{InvitationLifetime, RecipientEmail},
    principals::PrincipalId,
    OrganizationId,
};
use r_suite_postgres::CatalogPool;
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use sqlx::{PgPool, Postgres, Transaction};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitationError {
    InvalidInvitation,
    NotEligible,
    Unavailable,
}

/// Deliberately does not implement Debug or Display. Return once to a
/// trusted delivery component, never serialize into logs or durable events.
pub struct IssuedInvitation {
    id: String,
    token: String,
}

impl IssuedInvitation {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

pub struct PgInvitationService {
    pool: PgPool,
}

impl PgInvitationService {
    pub fn new(catalog: &CatalogPool) -> Self {
        Self {
            pool: catalog.pool().clone(),
        }
    }

    /// Caller must establish actor's permission in the target organization.
    /// Issuing does not query whether an email belongs to an existing account.
    pub async fn issue(
        &self,
        org: OrganizationId,
        email: &RecipientEmail,
        ttl: InvitationLifetime,
        actor: PrincipalId,
    ) -> Result<IssuedInvitation, InvitationError> {
        let random = SystemRandom::new();
        let mut bytes = [0u8; 32];
        let mut id = [0u8; 16];
        random
            .fill(&mut bytes)
            .map_err(|_| InvitationError::Unavailable)?;
        random
            .fill(&mut id)
            .map_err(|_| InvitationError::Unavailable)?;
        id[6] = (id[6] & 0x0f) | 0x40;
        id[8] = (id[8] & 0x3f) | 0x80;
        let id = uuid_text(id);
        let token = URL_SAFE_NO_PAD.encode(bytes);
        let hash = digest::digest(&digest::SHA256, &bytes);
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        if !lock_org(&mut tx, org).await? {
            return Err(InvitationError::NotEligible);
        }
        sqlx::query("INSERT INTO identity.invitations(id,organization_id,recipient_email,token_digest,issued_by,expires_at)
            VALUES($1::uuid,$2::uuid,$3,$4,$5::uuid,clock_timestamp()+make_interval(secs=>$6))")
            .bind(&id).bind(org.to_string()).bind(email.as_str()).bind(hash.as_ref())
            .bind(actor.to_string()).bind(f64::from(ttl.seconds()))
            .execute(&mut *tx).await.map_err(unavailable)?;
        audit(&mut tx, &id, org, actor, None, "issued").await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(IssuedInvitation { id, token })
    }

    /// Verify the actual stored email binding. A caller-provided verified
    /// boolean or email is never accepted. All invalid/replayed/expired/
    /// unauthorized token cases use the same error.
    pub async fn accept(
        &self,
        token: &str,
        principal: PrincipalId,
    ) -> Result<OrganizationId, InvitationError> {
        let hash = token_digest(token)?;
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        let initial: Option<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT id::text,uuid_send(organization_id) FROM identity.invitations WHERE token_digest=$1",
        )
        .bind(hash.as_ref()).fetch_optional(&mut *tx).await.map_err(unavailable)?;
        let (id, org) = initial.ok_or(InvitationError::InvalidInvitation)?;
        let org =
            OrganizationId::from_bytes(org.try_into().map_err(|_| InvitationError::Unavailable)?)
                .map_err(|_| InvitationError::Unavailable)?;
        // Principal -> organization -> invitation. Future email binding
        // writers must also lock the principal before changing the binding.
        let active: Option<bool> = sqlx::query_scalar(
            "SELECT status='active' FROM identity.principals WHERE id=$1::uuid FOR NO KEY UPDATE",
        )
        .bind(principal.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if active != Some(true) || !lock_org(&mut tx, org).await? {
            return Err(InvitationError::InvalidInvitation);
        }
        let valid: Option<bool> = sqlx::query_scalar(
            "SELECT i.state='pending' AND i.expires_at>clock_timestamp()
               AND EXISTS(SELECT 1 FROM identity.verified_emails e
                   WHERE e.principal_id=$2::uuid AND e.email=i.recipient_email)
             FROM identity.invitations i WHERE i.id=$1::uuid FOR NO KEY UPDATE",
        )
        .bind(&id)
        .bind(principal.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if valid != Some(true) {
            return Err(InvitationError::InvalidInvitation);
        }
        let member: Option<String> = sqlx::query_scalar(
            "SELECT status FROM identity.memberships WHERE principal_id=$1::uuid AND organization_id=$2::uuid",
        )
        .bind(principal.to_string()).bind(org.to_string()).fetch_optional(&mut *tx).await.map_err(unavailable)?;
        match member.as_deref() {
            Some("active") => {}
            None => {
                sqlx::query("INSERT INTO identity.memberships(principal_id,organization_id) VALUES($1::uuid,$2::uuid)")
                    .bind(principal.to_string()).bind(org.to_string()).execute(&mut *tx).await.map_err(unavailable)?;
                sqlx::query("INSERT INTO identity.principal_events(principal_id,organization_id,actor_id,event) VALUES($1::uuid,$2::uuid,$1::uuid,'membership_added')")
                    .bind(principal.to_string()).bind(org.to_string()).execute(&mut *tx).await.map_err(unavailable)?;
            }
            Some(_) => return Err(InvitationError::InvalidInvitation),
        }
        let changed = sqlx::query("UPDATE identity.invitations SET state='accepted',accepted_by=$2::uuid,completed_at=clock_timestamp()
            WHERE id=$1::uuid AND state='pending' AND expires_at>clock_timestamp()")
            .bind(&id).bind(principal.to_string()).execute(&mut *tx).await.map_err(unavailable)?;
        if changed.rows_affected() != 1 {
            return Err(InvitationError::InvalidInvitation);
        }
        audit(&mut tx, &id, org, principal, Some(principal), "accepted").await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(org)
    }

    /// Caller must authorize revocation in this exact organization.
    pub async fn revoke(
        &self,
        org: OrganizationId,
        id: &str,
        actor: PrincipalId,
    ) -> Result<bool, InvitationError> {
        if !valid_uuid(id) {
            return Ok(false);
        }
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        let changed = sqlx::query(
            "UPDATE identity.invitations SET state='revoked',completed_at=clock_timestamp()
             WHERE organization_id=$1::uuid AND id=$2::uuid AND state='pending'",
        )
        .bind(org.to_string())
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        if changed.rows_affected() == 0 {
            tx.commit().await.map_err(unavailable)?;
            return Ok(false);
        }
        audit(&mut tx, id, org, actor, None, "revoked").await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(true)
    }
}

fn token_digest(token: &str) -> Result<digest::Digest, InvitationError> {
    if token.len() != 43 {
        return Err(InvitationError::InvalidInvitation);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| InvitationError::InvalidInvitation)?;
    if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != token {
        return Err(InvitationError::InvalidInvitation);
    }
    Ok(digest::digest(&digest::SHA256, &bytes))
}

fn uuid_text(bytes: [u8; 16]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(36);
    for (i, b) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        write!(&mut text, "{b:02x}").expect("writing to String cannot fail");
    }
    text
}

fn valid_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn unavailable(_: sqlx::Error) -> InvitationError {
    InvitationError::Unavailable
}

async fn lock_org(
    tx: &mut Transaction<'_, Postgres>,
    org: OrganizationId,
) -> Result<bool, InvitationError> {
    let ready: Option<bool> = sqlx::query_scalar(
        "SELECT lifecycle_state='active' AND provisioning_state='ready'
        FROM identity.organizations WHERE id=$1::uuid FOR NO KEY UPDATE",
    )
    .bind(org.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(unavailable)?;
    Ok(ready == Some(true))
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    org: OrganizationId,
    actor: PrincipalId,
    principal: Option<PrincipalId>,
    event: &str,
) -> Result<(), InvitationError> {
    sqlx::query("INSERT INTO identity.invitation_events(invitation_id,organization_id,actor_id,principal_id,event) VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5)")
        .bind(id).bind(org.to_string()).bind(actor.to_string()).bind(principal.map(|p|p.to_string())).bind(event)
        .execute(&mut **tx).await.map_err(unavailable)?;
    Ok(())
}
