//! Internal recovery primitives. Never expose tokens or request_reset's
//! optional delivery result in a public HTTP response.
use crate::authentication::{new_token, token_digest, AuthError, PasswordEngine};
use r_i_domain::{invitations::RecipientEmail, principals::LoginHandle};
use r_suite_postgres::CatalogPool;
use sqlx::{PgPool, Postgres, Transaction};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    InvalidChallenge,
    InvalidLifetime,
    InvalidPassword,
    Busy,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeLifetime(u32);

impl ChallengeLifetime {
    pub fn new(seconds: u32) -> Result<Self, RecoveryError> {
        if !(60..=3600).contains(&seconds) {
            return Err(RecoveryError::InvalidLifetime);
        }
        Ok(Self(seconds))
    }

    pub fn seconds(self) -> u32 {
        self.0
    }
}

/// Delivery-only value, intentionally without Debug, Display or serialization.
pub struct IssuedChallenge {
    id: String,
    recipient: String,
    token: String,
}

impl IssuedChallenge {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

pub struct RecoveryService {
    pool: PgPool,
    passwords: PasswordEngine,
}

impl RecoveryService {
    pub fn new(catalog: &CatalogPool, passwords: PasswordEngine) -> Self {
        Self {
            pool: catalog.pool().clone(),
            passwords,
        }
    }

    /// Requires a live session. Initial binding only, never email replacement.
    pub async fn request_verification(
        &self,
        session: &str,
        email: &RecipientEmail,
        ttl: ChallengeLifetime,
    ) -> Result<IssuedChallenge, RecoveryError> {
        let session = token_digest(session).map_err(|_| RecoveryError::InvalidChallenge)?;
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        let principal: Option<String> = sqlx::query_scalar(
            "SELECT principal_id::text FROM identity.sessions WHERE token_digest=$1",
        )
        .bind(session.as_ref())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let principal = principal.ok_or(RecoveryError::InvalidChallenge)?;
        if !lock_active(&mut tx, &principal).await? {
            return Err(RecoveryError::InvalidChallenge);
        }
        let version: Option<i64> = sqlx::query_scalar(
            "SELECT c.credential_version FROM identity.sessions s
             JOIN identity.password_credentials c ON c.principal_id=s.principal_id
             WHERE s.token_digest=$1 AND s.principal_id=$2::uuid AND s.revoked_at IS NULL
             AND s.expires_at>clock_timestamp() AND s.credential_version=c.credential_version
             AND NOT EXISTS(SELECT 1 FROM identity.verified_emails WHERE principal_id=s.principal_id)",
        )
        .bind(session.as_ref())
        .bind(&principal)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let version = version.ok_or(RecoveryError::InvalidChallenge)?;
        let issued = issue(
            &mut tx,
            &principal,
            email.as_str(),
            version,
            "verify_email",
            ttl,
        )
        .await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(issued)
    }

    /// The restricted SQL function checks both proofs and binds the email
    /// atomically; the catalog runtime has no direct verified-email write grant.
    pub async fn verify_email(&self, session: &str, token: &str) -> Result<(), RecoveryError> {
        let session = token_digest(session).map_err(|_| RecoveryError::InvalidChallenge)?;
        let token = token_digest(token).map_err(|_| RecoveryError::InvalidChallenge)?;
        let accepted: bool = sqlx::query_scalar("SELECT identity.confirm_email($1,$2)")
            .bind(session.as_ref())
            .bind(token.as_ref())
            .fetch_one(&self.pool)
            .await
            .map_err(unavailable)?;
        if accepted {
            Ok(())
        } else {
            Err(RecoveryError::InvalidChallenge)
        }
    }

    /// Internal delivery result: None for unknown, disabled, or unverified
    /// identities. A future endpoint MUST return identical public responses.
    pub async fn request_reset(
        &self,
        handle: &str,
        ttl: ChallengeLifetime,
    ) -> Result<Option<IssuedChallenge>, RecoveryError> {
        let handle = LoginHandle::parse(handle).ok();
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        let principal: Option<String> =
            sqlx::query_scalar("SELECT id::text FROM identity.principals WHERE login_handle=$1")
                .bind(handle.as_ref().map(LoginHandle::as_str))
                .fetch_optional(&mut *tx)
                .await
                .map_err(unavailable)?;
        let Some(principal) = principal else {
            return Ok(None);
        };
        if !lock_active(&mut tx, &principal).await? {
            return Ok(None);
        }
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT e.email,c.credential_version FROM identity.verified_emails e
             JOIN identity.password_credentials c USING(principal_id)
             WHERE e.principal_id=$1::uuid",
        )
        .bind(&principal)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let Some((email, version)) = row else {
            return Ok(None);
        };
        let issued = issue(&mut tx, &principal, &email, version, "reset_password", ttl).await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(Some(issued))
    }

    pub async fn reset_password(&self, token: &str, password: &str) -> Result<(), RecoveryError> {
        let hash = token_digest(token).map_err(|_| RecoveryError::InvalidChallenge)?;
        // Cheap preflight; repeat every condition under lock after hashing.
        let principal: Option<String> = sqlx::query_scalar(
            "SELECT principal_id::text FROM identity.recovery_challenges
             WHERE token_digest=$1 AND purpose='reset_password' AND consumed_at IS NULL
             AND expires_at>clock_timestamp()",
        )
        .bind(hash.as_ref())
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        let principal = principal.ok_or(RecoveryError::InvalidChallenge)?;
        let password_hash = self.passwords.hash(password).await.map_err(crypto_error)?;
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        if !lock_active(&mut tx, &principal).await? {
            return Err(RecoveryError::InvalidChallenge);
        }
        let consumed: Option<String> = sqlx::query_scalar(
            "UPDATE identity.recovery_challenges q SET consumed_at=clock_timestamp()
             FROM identity.password_credentials c,identity.verified_emails e
             WHERE q.token_digest=$1 AND q.principal_id=$2::uuid
             AND q.purpose='reset_password' AND q.consumed_at IS NULL AND q.expires_at>clock_timestamp()
             AND c.principal_id=q.principal_id AND c.credential_version=q.credential_version
             AND e.principal_id=q.principal_id AND e.email=q.recipient_email
             RETURNING q.id::text",
        )
        .bind(hash.as_ref())
        .bind(&principal)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let id = consumed.ok_or(RecoveryError::InvalidChallenge)?;
        sqlx::query(
            "UPDATE identity.password_credentials SET password_hash=$2,
             credential_version=credential_version+1,updated_at=clock_timestamp()
             WHERE principal_id=$1::uuid",
        )
        .bind(&principal)
        .bind(password_hash)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        sqlx::query(
            "INSERT INTO identity.authentication_events(principal_id,actor_id,event)
                     VALUES($1::uuid,$1::uuid,'password_set')",
        )
        .bind(&principal)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        audit(&mut tx, &id, &principal, "password_reset").await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(())
    }
}

async fn issue(
    tx: &mut Transaction<'_, Postgres>,
    principal: &str,
    recipient: &str,
    version: i64,
    purpose: &str,
    ttl: ChallengeLifetime,
) -> Result<IssuedChallenge, RecoveryError> {
    let (id, token, hash) = new_token().map_err(crypto_error)?;
    sqlx::query(
        "INSERT INTO identity.recovery_challenges(id,principal_id,recipient_email,credential_version,purpose,token_digest,expires_at)
         VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,clock_timestamp()+make_interval(secs=>$7))",
    )
    .bind(&id)
    .bind(principal)
    .bind(recipient)
    .bind(version)
    .bind(purpose)
    .bind(hash.as_ref())
    .bind(f64::from(ttl.seconds()))
    .execute(&mut **tx)
    .await
    .map_err(unavailable)?;
    let event = if purpose == "verify_email" {
        "verification_requested"
    } else {
        "reset_requested"
    };
    audit(tx, &id, principal, event).await?;
    Ok(IssuedChallenge {
        id,
        recipient: recipient.to_owned(),
        token,
    })
}

async fn lock_active(
    tx: &mut Transaction<'_, Postgres>,
    principal: &str,
) -> Result<bool, RecoveryError> {
    let active: Option<bool> = sqlx::query_scalar(
        "SELECT status='active' FROM identity.principals WHERE id=$1::uuid FOR NO KEY UPDATE",
    )
    .bind(principal)
    .fetch_optional(&mut **tx)
    .await
    .map_err(unavailable)?;
    Ok(active == Some(true))
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    principal: &str,
    event: &str,
) -> Result<(), RecoveryError> {
    sqlx::query(
        "INSERT INTO identity.recovery_events(challenge_id,principal_id,event)
         VALUES($1::uuid,$2::uuid,$3)",
    )
    .bind(id)
    .bind(principal)
    .bind(event)
    .execute(&mut **tx)
    .await
    .map_err(unavailable)?;
    Ok(())
}

fn unavailable(_: sqlx::Error) -> RecoveryError {
    RecoveryError::Unavailable
}

fn crypto_error(error: AuthError) -> RecoveryError {
    match error {
        AuthError::InvalidPassword => RecoveryError::InvalidPassword,
        AuthError::Busy => RecoveryError::Busy,
        _ => RecoveryError::Unavailable,
    }
}
