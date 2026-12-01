//! Internal password authentication and opaque session primitives.
//! Do not expose over HTTP without abuse protection and secure transport.

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use base64::{
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    Engine,
};
use r_i_domain::principals::{LoginHandle, PrincipalId};
use r_suite_postgres::CatalogPool;
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;
use tokio::sync::Semaphore;

const MEMORY_KIB: u32 = 19_456;
const ITERATIONS: u32 = 2;
const LANES: u32 = 1;
const PREFIX: &str = "$argon2id$v=19$m=19456,t=2,p=1$";
const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    InvalidConfiguration,
    InvalidPassword,
    InvalidCredentials,
    InvalidSession,
    NotEligible,
    Busy,
    Unavailable,
}

/// Shared per-process capacity. Work holds a permit even if the caller
/// cancels. No unbounded queue of blocking password computations.
#[derive(Clone)]
pub struct PasswordEngine {
    slots: Arc<Semaphore>,
}

impl PasswordEngine {
    pub fn new(concurrency: usize) -> Result<Self, AuthError> {
        if !(1..=16).contains(&concurrency) {
            return Err(AuthError::InvalidConfiguration);
        }
        Ok(Self {
            slots: Arc::new(Semaphore::new(concurrency)),
        })
    }

    pub async fn hash(&self, password: &str) -> Result<String, AuthError> {
        if password.len() > 1024 || password.chars().count() < 15 {
            return Err(AuthError::InvalidPassword);
        }
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| AuthError::Busy)?;
        let password = password.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut salt = [0u8; 16];
            SystemRandom::new()
                .fill(&mut salt)
                .map_err(|_| AuthError::Unavailable)?;
            let salt = SaltString::encode_b64(&salt).map_err(|_| AuthError::Unavailable)?;
            algorithm()?
                .hash_password(password.as_bytes(), &salt)
                .map(|hash| hash.to_string())
                .map_err(|_| AuthError::Unavailable)
        })
        .await
        .map_err(|_| AuthError::Unavailable)?
    }

    pub async fn verify(&self, password: &str, hash: &str) -> Result<bool, AuthError> {
        if password.len() > 1024 {
            return Err(AuthError::InvalidPassword);
        }
        // Never allow untrusted PHC parameters to request arbitrary CPU/RAM.
        if !valid_phc(hash) {
            return Err(AuthError::Unavailable);
        }
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| AuthError::Busy)?;
        let password = password.to_owned();
        let hash = hash.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let parsed = PasswordHash::new(&hash).map_err(|_| AuthError::Unavailable)?;
            match algorithm()?.verify_password(password.as_bytes(), &parsed) {
                Ok(()) => Ok(true),
                Err(argon2::password_hash::Error::Password) => Ok(false),
                Err(_) => Err(AuthError::Unavailable),
            }
        })
        .await
        .map_err(|_| AuthError::Unavailable)?
    }
}

fn algorithm() -> Result<Argon2<'static>, AuthError> {
    let params = Params::new(MEMORY_KIB, ITERATIONS, LANES, Some(32))
        .map_err(|_| AuthError::InvalidConfiguration)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn valid_phc(hash: &str) -> bool {
    if hash.len() > 256 {
        return false;
    }
    let Some(rest) = hash.strip_prefix(PREFIX) else {
        return false;
    };
    let Some((salt, output)) = rest.split_once('
pub struct IssuedSession {
    id: String,
    token: String,
}

impl IssuedSession {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn token(&self) -> &str {
        &self.token
    }
}

pub struct AuthService {
    pool: PgPool,
    passwords: PasswordEngine,
}

impl AuthService {
    pub fn new(catalog: &CatalogPool, passwords: PasswordEngine) -> Self {
        Self {
            pool: catalog.pool().clone(),
            passwords,
        }
    }

    /// Privileged internal credential enrollment/rotation only. The caller
    /// must establish actor authority or a verified recovery challenge.
    pub async fn set_password(
        &self,
        principal: PrincipalId,
        password: &str,
        actor: PrincipalId,
    ) -> Result<(), AuthError> {
        let hash = self.passwords.hash(password).await?;
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        if !lock_active(&mut tx, &principal.to_string()).await? {
            return Err(AuthError::NotEligible);
        }
        sqlx::query("INSERT INTO identity.password_credentials(principal_id,password_hash)
            VALUES($1::uuid,$2) ON CONFLICT(principal_id) DO UPDATE
            SET password_hash=EXCLUDED.password_hash,credential_version=identity.password_credentials.credential_version+1,updated_at=clock_timestamp()")
            .bind(principal.to_string()).bind(hash).execute(&mut *tx).await.map_err(unavailable)?;
        audit(
            &mut tx,
            &principal.to_string(),
            &actor.to_string(),
            None,
            "password_set",
        )
        .await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(())
    }

    pub async fn login(
        &self,
        handle: &str,
        password: &str,
        ttl_seconds: u32,
    ) -> Result<IssuedSession, AuthError> {
        if !(60..=86400).contains(&ttl_seconds) {
            return Err(AuthError::InvalidConfiguration);
        }
        if password.len() > 1024 {
            return Err(AuthError::InvalidCredentials);
        }
        let handle = LoginHandle::parse(handle).ok();
        let row: Option<(String, String, i64)> = sqlx::query_as(
            "SELECT p.id::text,c.password_hash,c.credential_version FROM identity.principals p
             JOIN identity.password_credentials c ON c.principal_id=p.id
             WHERE p.login_handle=$1 AND p.status='active'",
        )
        .bind(handle.as_ref().map(LoginHandle::as_str))
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        // Unknown/disabled/no-password users get equivalent Argon2 work.
        let hash = row
            .as_ref()
            .map_or(DUMMY_HASH, |(_, hash, _)| hash.as_str());
        let matches = self.passwords.verify(password, hash).await?;
        let Some((principal, _, version)) = row else {
            return Err(AuthError::InvalidCredentials);
        };
        if !matches {
            return Err(AuthError::InvalidCredentials);
        }
        let (id, token, hash) = new_token()?;
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        // Recheck after slow crypto under the same lock used by rotation.
        if !lock_active(&mut tx, &principal).await? {
            return Err(AuthError::InvalidCredentials);
        }
        let current:Option<i64>=sqlx::query_scalar("SELECT credential_version FROM identity.password_credentials WHERE principal_id=$1::uuid")
            .bind(&principal).fetch_optional(&mut *tx).await.map_err(unavailable)?;
        if current != Some(version) {
            return Err(AuthError::InvalidCredentials);
        }
        sqlx::query("INSERT INTO identity.sessions(id,principal_id,token_digest,credential_version,expires_at)
            VALUES($1::uuid,$2::uuid,$3,$4,clock_timestamp()+make_interval(secs=>$5))")
            .bind(&id).bind(&principal).bind(hash.as_ref()).bind(version).bind(f64::from(ttl_seconds))
            .execute(&mut *tx).await.map_err(unavailable)?;
        audit(
            &mut tx,
            &principal,
            &principal,
            Some(&id),
            "session_created",
        )
        .await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(IssuedSession { id, token })
    }

    /// Current global principal only. Organization, license, permission and
    /// session assurance still require separate checks.
    pub async fn authenticate(&self, token: &str) -> Result<PrincipalId, AuthError> {
        let hash = token_digest(token)?;
        let principal: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT uuid_send(p.id) FROM identity.sessions s
             JOIN identity.principals p ON p.id=s.principal_id
             JOIN identity.password_credentials c ON c.principal_id=p.id
             WHERE s.token_digest=$1 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
             AND s.credential_version=c.credential_version AND p.status='active'",
        )
        .bind(hash.as_ref())
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        let bytes = principal.ok_or(AuthError::InvalidSession)?;
        PrincipalId::from_bytes(bytes.try_into().map_err(|_| AuthError::Unavailable)?)
            .map_err(|_| AuthError::Unavailable)
    }

    pub async fn logout(&self, token: &str) -> Result<bool, AuthError> {
        let hash = token_digest(token)?;
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        let row: Option<(String, String)> = sqlx::query_as(
            "UPDATE identity.sessions SET revoked_at=clock_timestamp()
            WHERE token_digest=$1 AND revoked_at IS NULL RETURNING id::text,principal_id::text",
        )
        .bind(hash.as_ref())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let Some((id, principal)) = row else {
            tx.commit().await.map_err(unavailable)?;
            return Ok(false);
        };
        audit(
            &mut tx,
            &principal,
            &principal,
            Some(&id),
            "session_revoked",
        )
        .await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(true)
    }
}

fn new_token() -> Result<(String, String, digest::Digest), AuthError> {
    use std::fmt::Write;
    let random = SystemRandom::new();
    let mut bytes = [0u8; 32];
    let mut id = [0u8; 16];
    random
        .fill(&mut bytes)
        .map_err(|_| AuthError::Unavailable)?;
    random.fill(&mut id).map_err(|_| AuthError::Unavailable)?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let mut text = String::with_capacity(36);
    for (i, b) in id.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        write!(&mut text, "{b:02x}").expect("writing to String cannot fail");
    }
    Ok((
        text,
        URL_SAFE_NO_PAD.encode(bytes),
        digest::digest(&digest::SHA256, &bytes),
    ))
}

fn token_digest(token: &str) -> Result<digest::Digest, AuthError> {
    if token.len() != 43 {
        return Err(AuthError::InvalidSession);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| AuthError::InvalidSession)?;
    if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != token {
        return Err(AuthError::InvalidSession);
    }
    Ok(digest::digest(&digest::SHA256, &bytes))
}

fn unavailable(_: sqlx::Error) -> AuthError {
    AuthError::Unavailable
}

async fn lock_active(
    tx: &mut Transaction<'_, Postgres>,
    principal: &str,
) -> Result<bool, AuthError> {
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
    principal: &str,
    actor: &str,
    session: Option<&str>,
    event: &str,
) -> Result<(), AuthError> {
    sqlx::query("INSERT INTO identity.authentication_events(principal_id,actor_id,session_id,event) VALUES($1::uuid,$2::uuid,$3::uuid,$4)")
        .bind(principal).bind(actor).bind(session).bind(event).execute(&mut **tx).await.map_err(unavailable)?;
    Ok(())
}
) else {
        return false;
    };
    STANDARD_NO_PAD
        .decode(salt)
        .is_ok_and(|b| b.len() == 16 && STANDARD_NO_PAD.encode(b) == salt)
        && STANDARD_NO_PAD
            .decode(output)
            .is_ok_and(|b| b.len() == 32 && STANDARD_NO_PAD.encode(b) == output)
}

/// A bearer token returned only to the trusted caller; not Debug/Display.
pub struct IssuedSession {
    id: String,
    token: String,
}

impl IssuedSession {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn token(&self) -> &str {
        &self.token
    }
}

pub struct AuthService {
    pool: PgPool,
    passwords: PasswordEngine,
}

impl AuthService {
    pub fn new(catalog: &CatalogPool, passwords: PasswordEngine) -> Self {
        Self {
            pool: catalog.pool().clone(),
            passwords,
        }
    }

    /// Privileged internal credential enrollment/rotation only. The caller
    /// must establish actor authority or a verified recovery challenge.
    pub async fn set_password(
        &self,
        principal: PrincipalId,
        password: &str,
        actor: PrincipalId,
    ) -> Result<(), AuthError> {
        let hash = self.passwords.hash(password).await?;
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        if !lock_active(&mut tx, &principal.to_string()).await? {
            return Err(AuthError::NotEligible);
        }
        sqlx::query("INSERT INTO identity.password_credentials(principal_id,password_hash)
            VALUES($1::uuid,$2) ON CONFLICT(principal_id) DO UPDATE
            SET password_hash=EXCLUDED.password_hash,credential_version=identity.password_credentials.credential_version+1,updated_at=clock_timestamp()")
            .bind(principal.to_string()).bind(hash).execute(&mut *tx).await.map_err(unavailable)?;
        audit(
            &mut tx,
            &principal.to_string(),
            &actor.to_string(),
            None,
            "password_set",
        )
        .await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(())
    }

    pub async fn login(
        &self,
        handle: &str,
        password: &str,
        ttl_seconds: u32,
    ) -> Result<IssuedSession, AuthError> {
        if !(60..=86400).contains(&ttl_seconds) {
            return Err(AuthError::InvalidConfiguration);
        }
        if password.len() > 1024 {
            return Err(AuthError::InvalidCredentials);
        }
        let handle = LoginHandle::parse(handle).ok();
        let row: Option<(String, String, i64)> = sqlx::query_as(
            "SELECT p.id::text,c.password_hash,c.credential_version FROM identity.principals p
             JOIN identity.password_credentials c ON c.principal_id=p.id
             WHERE p.login_handle=$1 AND p.status='active'",
        )
        .bind(handle.as_ref().map(LoginHandle::as_str))
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        // Unknown/disabled/no-password users get equivalent Argon2 work.
        let hash = row
            .as_ref()
            .map_or(DUMMY_HASH, |(_, hash, _)| hash.as_str());
        let matches = self.passwords.verify(password, hash).await?;
        let Some((principal, _, version)) = row else {
            return Err(AuthError::InvalidCredentials);
        };
        if !matches {
            return Err(AuthError::InvalidCredentials);
        }
        let (id, token, hash) = new_token()?;
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        // Recheck after slow crypto under the same lock used by rotation.
        if !lock_active(&mut tx, &principal).await? {
            return Err(AuthError::InvalidCredentials);
        }
        let current:Option<i64>=sqlx::query_scalar("SELECT credential_version FROM identity.password_credentials WHERE principal_id=$1::uuid")
            .bind(&principal).fetch_optional(&mut *tx).await.map_err(unavailable)?;
        if current != Some(version) {
            return Err(AuthError::InvalidCredentials);
        }
        sqlx::query("INSERT INTO identity.sessions(id,principal_id,token_digest,credential_version,expires_at)
            VALUES($1::uuid,$2::uuid,$3,$4,clock_timestamp()+make_interval(secs=>$5))")
            .bind(&id).bind(&principal).bind(hash.as_ref()).bind(version).bind(f64::from(ttl_seconds))
            .execute(&mut *tx).await.map_err(unavailable)?;
        audit(
            &mut tx,
            &principal,
            &principal,
            Some(&id),
            "session_created",
        )
        .await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(IssuedSession { id, token })
    }

    /// Current global principal only. Organization, license, permission and
    /// session assurance still require separate checks.
    pub async fn authenticate(&self, token: &str) -> Result<PrincipalId, AuthError> {
        let hash = token_digest(token)?;
        let principal: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT uuid_send(p.id) FROM identity.sessions s
             JOIN identity.principals p ON p.id=s.principal_id
             JOIN identity.password_credentials c ON c.principal_id=p.id
             WHERE s.token_digest=$1 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
             AND s.credential_version=c.credential_version AND p.status='active'",
        )
        .bind(hash.as_ref())
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        let bytes = principal.ok_or(AuthError::InvalidSession)?;
        PrincipalId::from_bytes(bytes.try_into().map_err(|_| AuthError::Unavailable)?)
            .map_err(|_| AuthError::Unavailable)
    }

    pub async fn logout(&self, token: &str) -> Result<bool, AuthError> {
        let hash = token_digest(token)?;
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        let row: Option<(String, String)> = sqlx::query_as(
            "UPDATE identity.sessions SET revoked_at=clock_timestamp()
            WHERE token_digest=$1 AND revoked_at IS NULL RETURNING id::text,principal_id::text",
        )
        .bind(hash.as_ref())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let Some((id, principal)) = row else {
            tx.commit().await.map_err(unavailable)?;
            return Ok(false);
        };
        audit(
            &mut tx,
            &principal,
            &principal,
            Some(&id),
            "session_revoked",
        )
        .await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(true)
    }
}

fn new_token() -> Result<(String, String, digest::Digest), AuthError> {
    use std::fmt::Write;
    let random = SystemRandom::new();
    let mut bytes = [0u8; 32];
    let mut id = [0u8; 16];
    random
        .fill(&mut bytes)
        .map_err(|_| AuthError::Unavailable)?;
    random.fill(&mut id).map_err(|_| AuthError::Unavailable)?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let mut text = String::with_capacity(36);
    for (i, b) in id.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        write!(&mut text, "{b:02x}").expect("writing to String cannot fail");
    }
    Ok((
        text,
        URL_SAFE_NO_PAD.encode(bytes),
        digest::digest(&digest::SHA256, &bytes),
    ))
}

fn token_digest(token: &str) -> Result<digest::Digest, AuthError> {
    if token.len() != 43 {
        return Err(AuthError::InvalidSession);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| AuthError::InvalidSession)?;
    if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != token {
        return Err(AuthError::InvalidSession);
    }
    Ok(digest::digest(&digest::SHA256, &bytes))
}

fn unavailable(_: sqlx::Error) -> AuthError {
    AuthError::Unavailable
}

async fn lock_active(
    tx: &mut Transaction<'_, Postgres>,
    principal: &str,
) -> Result<bool, AuthError> {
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
    principal: &str,
    actor: &str,
    session: Option<&str>,
    event: &str,
) -> Result<(), AuthError> {
    sqlx::query("INSERT INTO identity.authentication_events(principal_id,actor_id,session_id,event) VALUES($1::uuid,$2::uuid,$3::uuid,$4)")
        .bind(principal).bind(actor).bind(session).bind(event).execute(&mut **tx).await.map_err(unavailable)?;
    Ok(())
}
