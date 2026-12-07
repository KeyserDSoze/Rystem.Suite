//! Shared catalog principal/membership adapter. No credentials or public endpoints.

use r_i_application::principals::{IdentityRepository, IdentityRepositoryError as RepoError};
use r_i_domain::{
    principals::{Principal, PrincipalId, Status},
    OrganizationId,
};
use r_suite_postgres::CatalogPool;
use sqlx::{PgPool, Postgres, Transaction};

pub struct PgIdentityRepository {
    pool: PgPool,
}

impl PgIdentityRepository {
    pub fn new(catalog: &CatalogPool) -> Self {
        Self {
            pool: catalog.pool().clone(),
        }
    }
}

const SELECTABLE: &str = "FROM identity.memberships m
    JOIN identity.principals p ON p.id=m.principal_id
    JOIN identity.organizations o ON o.id=m.organization_id
    WHERE m.status='active' AND p.status='active'
    AND o.lifecycle_state='active' AND o.provisioning_state='ready'";

impl IdentityRepository for PgIdentityRepository {
    async fn insert(&self, principal: &Principal, actor: PrincipalId) -> Result<(), RepoError> {
        if principal.status() != Status::Active {
            return Err(RepoError::NotEligible);
        }
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query(
            "INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,$2,$3)",
        )
        .bind(principal.id().to_string())
        .bind(principal.handle().as_str())
        .bind(principal.display_name())
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            match error.as_database_error().and_then(|db| db.constraint()) {
                Some("principals_pkey") => RepoError::DuplicateId,
                Some("principals_login_handle_key") => RepoError::DuplicateHandle,
                _ => RepoError::Unavailable,
            }
        })?;
        audit(&mut tx, principal.id(), None, actor, "principal_created").await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(())
    }

    async fn get(&self, id: PrincipalId) -> Result<Option<Principal>, RepoError> {
        let row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT login_handle,display_name,status FROM identity.principals WHERE id=$1::uuid",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        row.map(|(handle, name, status)| {
            let status = match status.as_str() {
                "active" => Status::Active,
                "disabled" => Status::Disabled,
                _ => return Err(RepoError::CorruptData),
            };
            Principal::restore(id, &handle, &name, status).map_err(|_| RepoError::CorruptData)
        })
        .transpose()
    }

    async fn add_membership(
        &self,
        id: PrincipalId,
        org: OrganizationId,
        actor: PrincipalId,
    ) -> Result<bool, RepoError> {
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        if lock_principal(&mut tx, id).await?.as_deref() != Some("active") {
            return Err(RepoError::NotEligible);
        }
        let eligible: Option<bool> = sqlx::query_scalar(
            "SELECT lifecycle_state='active' AND provisioning_state='ready'
             FROM identity.organizations WHERE id=$1::uuid FOR UPDATE",
        )
        .bind(org.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if eligible != Some(true) {
            return Err(RepoError::NotEligible);
        }
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT status FROM identity.memberships WHERE principal_id=$1::uuid AND organization_id=$2::uuid",
        )
        .bind(id.to_string()).bind(org.to_string())
        .fetch_optional(&mut *tx).await.map_err(unavailable)?;
        match previous.as_deref() {
            Some("active") => {
                tx.commit().await.map_err(unavailable)?;
                return Ok(false);
            }
            Some("disabled") => return Err(RepoError::NotEligible),
            Some(_) => return Err(RepoError::CorruptData),
            None => {}
        }
        sqlx::query("INSERT INTO identity.memberships(principal_id,organization_id) VALUES($1::uuid,$2::uuid)")
            .bind(id.to_string()).bind(org.to_string()).execute(&mut *tx).await.map_err(unavailable)?;
        audit(&mut tx, id, Some(org), actor, "membership_added").await?;
        tx.commit().await.map_err(unavailable)?;
        Ok(true)
    }

    async fn disable_membership(
        &self,
        id: PrincipalId,
        org: OrganizationId,
        actor: PrincipalId,
    ) -> Result<bool, RepoError> {
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        if lock_principal(&mut tx, id).await?.is_none() {
            return Ok(false);
        }
        let result = sqlx::query(
            "UPDATE identity.memberships SET status='disabled',updated_at=now()
             WHERE principal_id=$1::uuid AND organization_id=$2::uuid AND status='active'",
        )
        .bind(id.to_string())
        .bind(org.to_string())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        let changed = result.rows_affected() != 0;
        if changed {
            audit(&mut tx, id, Some(org), actor, "membership_disabled").await?;
        }
        tx.commit().await.map_err(unavailable)?;
        Ok(changed)
    }

    async fn disable_principal(
        &self,
        id: PrincipalId,
        actor: PrincipalId,
    ) -> Result<bool, RepoError> {
        let mut tx = self.pool.begin().await.map_err(unavailable)?;
        let result = sqlx::query(
            "UPDATE identity.principals SET status='disabled',updated_at=now()
             WHERE id=$1::uuid AND status='active'",
        )
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        let changed = result.rows_affected() != 0;
        if changed {
            audit(&mut tx, id, None, actor, "principal_disabled").await?;
        }
        tx.commit().await.map_err(unavailable)?;
        Ok(changed)
    }

    async fn can_select(&self, id: PrincipalId, org: OrganizationId) -> Result<bool, RepoError> {
        let statement =
            format!("SELECT EXISTS(SELECT 1 {SELECTABLE} AND m.principal_id=$1::uuid AND m.organization_id=$2::uuid)");
        sqlx::query_scalar(&statement)
            .bind(id.to_string())
            .bind(org.to_string())
            .fetch_one(&self.pool)
            .await
            .map_err(unavailable)
    }

    async fn organizations(&self, id: PrincipalId) -> Result<Vec<OrganizationId>, RepoError> {
        let statement =
            format!("SELECT uuid_send(m.organization_id) {SELECTABLE} AND m.principal_id=$1::uuid ORDER BY m.organization_id");
        let ids: Vec<Vec<u8>> = sqlx::query_scalar(&statement)
            .bind(id.to_string())
            .fetch_all(&self.pool)
            .await
            .map_err(unavailable)?;
        ids.into_iter()
            .map(|bytes| {
                OrganizationId::from_bytes(bytes.try_into().map_err(|_| RepoError::CorruptData)?)
                    .map_err(|_| RepoError::CorruptData)
            })
            .collect()
    }
}

fn unavailable(_: sqlx::Error) -> RepoError {
    RepoError::Unavailable
}

async fn lock_principal(
    tx: &mut Transaction<'_, Postgres>,
    id: PrincipalId,
) -> Result<Option<String>, RepoError> {
    sqlx::query_scalar("SELECT status FROM identity.principals WHERE id=$1::uuid FOR UPDATE")
        .bind(id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unavailable)
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    id: PrincipalId,
    org: Option<OrganizationId>,
    actor: PrincipalId,
    event: &str,
) -> Result<(), RepoError> {
    sqlx::query("INSERT INTO identity.principal_events(principal_id,organization_id,actor_id,event) VALUES($1::uuid,$2::uuid,$3::uuid,$4)")
        .bind(id.to_string()).bind(org.map(|org|org.to_string())).bind(actor.to_string()).bind(event)
        .execute(&mut **tx).await.map_err(unavailable)?;
    Ok(())
}

/// Display metadata only: no membership, lifecycle, license or credential data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationSummary {
    slug: r_i_domain::OrganizationSlug,
    name: r_i_domain::OrganizationName,
}

impl OrganizationSummary {
    fn parse(slug: &str, name: &str) -> Result<Self, RepoError> {
        let slug = r_i_domain::OrganizationSlug::parse(slug).map_err(|_| RepoError::CorruptData)?;
        let parsed =
            r_i_domain::OrganizationName::parse(name).map_err(|_| RepoError::CorruptData)?;
        if parsed.as_str() != name {
            return Err(RepoError::CorruptData);
        }
        Ok(Self { slug, name: parsed })
    }

    pub fn slug(&self) -> &str {
        self.slug.as_str()
    }

    pub fn display_name(&self) -> &str {
        self.name.as_str()
    }

    fn encode(
        &self,
        org: OrganizationId,
        revision: CacheRevision,
    ) -> Result<CachePayload, RepoError> {
        let mut bytes = vec![1];
        bytes.extend_from_slice(org.as_bytes());
        bytes.extend_from_slice(&revision.value().to_be_bytes());
        bytes.push(self.slug().len() as u8);
        bytes.extend_from_slice(self.slug().as_bytes());
        bytes.extend_from_slice(self.display_name().as_bytes());
        CachePayload::new(&bytes).map_err(|_| RepoError::CorruptData)
    }

    fn decode(
        payload: &CachePayload,
        org: OrganizationId,
        revision: CacheRevision,
    ) -> Option<Self> {
        let bytes = payload.as_bytes();
        if bytes.len() < 26
            || bytes[0] != 1
            || &bytes[1..17] != org.as_bytes()
            || bytes[17..25] != revision.value().to_be_bytes()
        {
            return None;
        }
        let end = 26 + usize::from(bytes[25]);
        let slug = std::str::from_utf8(bytes.get(26..end)?).ok()?;
        let name = std::str::from_utf8(bytes.get(end..)?).ok()?;
        Self::parse(slug, name).ok()
    }
}

use r_suite_cache::data::{
    CacheApplication, CacheKey, CachePayload, CacheRevision, CacheScope, CacheTtl, DataCache,
};

use crate::authentication::{token_digest, AuthError, SessionAudience, CURRENT_SESSION};

enum SummarySubject {
    Principal(PrincipalId),
    Session(ring::digest::Digest, SessionAudience),
}

impl SummarySubject {
    fn bindings(&self) -> (Option<&[u8]>, Option<&'static str>, Option<String>) {
        match self {
            Self::Principal(id) => (None, None, Some(id.to_string())),
            Self::Session(digest, audience) => (Some(digest.as_ref()), Some(audience.code()), None),
        }
    }
}

// Both the session and membership predicates are evaluated by one DB statement.
// The session path never accepts a caller-supplied principal ID.
fn summary_statement(columns: &str) -> String {
    format!(
        "SELECT {columns} {SELECTABLE}
         AND m.principal_id=COALESCE($3::uuid,(SELECT p.id {CURRENT_SESSION}))
         AND m.organization_id=$4::uuid"
    )
}

/// Internal display-only reader. Caller MUST authenticate the principal first.
/// This establishes membership selection, not application/license authorization.
pub struct PgOrganizationSummaryReader {
    pool: PgPool,
    cache: Option<DataCache>,
}

impl PgOrganizationSummaryReader {
    pub fn new(catalog: &CatalogPool, cache: DataCache) -> Self {
        Self {
            pool: catalog.pool().clone(),
            cache: Some(cache),
        }
    }

    /// Explicit catalog-only mode for optional display metadata. No cache I/O.
    /// The caller decides whether an unavailable cache justifies this fallback;
    /// invalid configuration must not silently select it.
    pub fn without_cache(catalog: &CatalogPool) -> Self {
        Self {
            pool: catalog.pool().clone(),
            cache: None,
        }
    }

    pub async fn get(
        &self,
        principal: PrincipalId,
        org: OrganizationId,
    ) -> Result<Option<OrganizationSummary>, RepoError> {
        self.get_for_subject(SummarySubject::Principal(principal), org)
            .await
    }

    /// The caller selects the audience from trusted transport configuration,
    /// never from request data. Denial includes invalid/expired sessions.
    pub async fn get_for_session(
        &self,
        token: &str,
        audience: SessionAudience,
        org: OrganizationId,
    ) -> Result<Option<OrganizationSummary>, RepoError> {
        let digest = match token_digest(token) {
            Ok(digest) => digest,
            Err(AuthError::InvalidSession) => return Ok(None),
            Err(_) => return Err(RepoError::Unavailable),
        };
        self.get_for_subject(SummarySubject::Session(digest, audience), org)
            .await
    }

    async fn get_for_subject(
        &self,
        subject: SummarySubject,
        org: OrganizationId,
    ) -> Result<Option<OrganizationSummary>, RepoError> {
        match &self.cache {
            Some(cache) => {
                self.get_with_lookup(subject, org, |key| async move {
                    cache.get(&key).await.ok().flatten()
                })
                .await
            }
            None => self.authoritative_summary(&subject, org).await,
        }
    }

    async fn get_with_lookup<F, Fut>(
        &self,
        subject: SummarySubject,
        org: OrganizationId,
        lookup: F,
    ) -> Result<Option<OrganizationSummary>, RepoError>
    where
        F: FnOnce(CacheKey) -> Fut,
        Fut: std::future::Future<Output = Option<CachePayload>>,
    {
        let Some(revision) = self.authorized_revision(&subject, org).await? else {
            return Ok(None);
        };
        let key = summary_key(org, revision)?;
        if let Some(payload) = lookup(key).await {
            if let Some(summary) = OrganizationSummary::decode(&payload, org, revision) {
                // The authorization/revision snapshot may have changed during
                // cache I/O. Never serve a hit after observed denial or DB error.
                match self.authorized_revision(&subject, org).await? {
                    None => return Ok(None),
                    Some(current) if current == revision => return Ok(Some(summary)),
                    Some(_) => {}
                }
            }
        }

        self.authoritative_summary(&subject, org).await
    }

    async fn authoritative_summary(
        &self,
        subject: &SummarySubject,
        org: OrganizationId,
    ) -> Result<Option<OrganizationSummary>, RepoError> {
        // Reauthorize and read payload and revision in ONE authoritative snapshot.
        // Never label metadata obtained later with the revision from the first query.
        let statement = summary_statement("o.summary_revision,o.slug,o.display_name");
        let (digest, audience, principal) = subject.bindings();
        let row: Option<(i64, String, String)> = sqlx::query_as(&statement)
            .bind(digest)
            .bind(audience)
            .bind(principal)
            .bind(org.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(unavailable)?;
        let Some((revision, slug, name)) = row else {
            return Ok(None);
        };
        let revision = CacheRevision::new(revision).map_err(|_| RepoError::CorruptData)?;
        let summary = OrganizationSummary::parse(&slug, &name)?;
        if let Some(cache) = &self.cache {
            let payload = summary.encode(org, revision)?;
            let ttl = CacheTtl::new(60).map_err(|_| RepoError::CorruptData)?;
            let _ = cache.put(&summary_key(org, revision)?, &payload, ttl).await;
        }
        Ok(Some(summary))
    }

    async fn authorized_revision(
        &self,
        subject: &SummarySubject,
        org: OrganizationId,
    ) -> Result<Option<CacheRevision>, RepoError> {
        let statement = summary_statement("o.summary_revision");
        let (digest, audience, principal) = subject.bindings();
        let revision: Option<i64> = sqlx::query_scalar(&statement)
            .bind(digest)
            .bind(audience)
            .bind(principal)
            .bind(org.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(unavailable)?;
        revision
            .map(|value| CacheRevision::new(value).map_err(|_| RepoError::CorruptData))
            .transpose()
    }
}

fn summary_key(org: OrganizationId, revision: CacheRevision) -> Result<CacheKey, RepoError> {
    let scope = CacheScope::new(*org.as_bytes(), CacheApplication::Identity)
        .map_err(|_| RepoError::CorruptData)?;
    CacheKey::for_revision(scope, "organization-summary", *org.as_bytes(), revision)
        .map_err(|_| RepoError::CorruptData)
}

#[cfg(test)]
mod summary_race_contract {
    use super::*;
    use r_suite_postgres::{OwnerCatalogPool, PoolConfig};

    #[tokio::test]
    #[ignore = "requires isolated catalog and data Valkey"]
    async fn cache_hit_rechecks_committed_changes() {
        let owner =
            OwnerCatalogPool::connect(&std::env::var("R_SUITE_TEST_MIGRATION_URL").unwrap())
                .await
                .unwrap();
        let runtime = CatalogPool::connect(
            &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
            PoolConfig::new(1).unwrap(),
        )
        .await
        .unwrap();
        let cache = DataCache::connect(
            &std::env::var("R_SUITE_CACHE_WORKER_VALKEY_URL").unwrap(),
            true,
        )
        .await
        .unwrap();
        // Allocate fixture IDs from PostgreSQL, not shared repeated-byte constants.
        let (org_bytes, member_bytes): (Vec<u8>, Vec<u8>) =
            sqlx::query_as("SELECT uuid_send(gen_random_uuid()),uuid_send(gen_random_uuid())")
                .fetch_one(owner.pool())
                .await
                .unwrap();
        let org = OrganizationId::from_bytes(org_bytes.try_into().unwrap()).unwrap();
        let member = PrincipalId::from_bytes(member_bytes.try_into().unwrap()).unwrap();
        sqlx::query("INSERT INTO identity.organizations(id,slug,display_name) VALUES($1::uuid,'summary-race-fixture','Before')")
            .bind(org.to_string()).execute(runtime.pool()).await.unwrap();
        sqlx::query("UPDATE identity.organizations SET provisioning_state='ready',lifecycle_state='active' WHERE id=$1::uuid")
            .bind(org.to_string()).execute(owner.pool()).await.unwrap();
        sqlx::query("INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,'summary-race-member','Reader')")
            .bind(member.to_string()).execute(runtime.pool()).await.unwrap();
        sqlx::query("INSERT INTO identity.memberships(principal_id,organization_id) VALUES($1::uuid,$2::uuid)")
            .bind(member.to_string()).bind(org.to_string()).execute(runtime.pool()).await.unwrap();
        let reader = PgOrganizationSummaryReader::new(&runtime, cache.clone());
        assert!(reader.get(member, org).await.unwrap().is_some());

        let cache = &cache;
        let owner = &owner;
        let runtime = &runtime;
        // The real cache hit has already occurred when the concurrent change commits.
        let result = reader
            .get_with_lookup(SummarySubject::Principal(member), org, |key| async move {
                let payload = cache.get(&key).await.unwrap().unwrap();
                sqlx::query(
                    "UPDATE identity.organizations SET display_name='After' WHERE id=$1::uuid",
                )
                .bind(org.to_string())
                .execute(owner.pool())
                .await
                .unwrap();
                Some(payload)
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.display_name(), "After");

        let result = reader
            .get_with_lookup(SummarySubject::Principal(member), org, |key| async move {
                let payload = cache.get(&key).await.unwrap().unwrap();
                sqlx::query("UPDATE identity.memberships SET status='disabled' WHERE principal_id=$1::uuid AND organization_id=$2::uuid")
                    .bind(member.to_string()).bind(org.to_string()).execute(owner.pool()).await.unwrap();
                Some(payload)
            })
            .await
            .unwrap();
        assert!(result.is_none());
        sqlx::query("UPDATE identity.memberships SET status='active' WHERE principal_id=$1::uuid AND organization_id=$2::uuid")
            .bind(member.to_string()).bind(org.to_string()).execute(owner.pool()).await.unwrap();

        let result = reader
            .get_with_lookup(SummarySubject::Principal(member), org, |key| async move {
                let payload = cache.get(&key).await.unwrap().unwrap();
                sqlx::query("UPDATE identity.principals SET status='disabled' WHERE id=$1::uuid")
                    .bind(member.to_string())
                    .execute(owner.pool())
                    .await
                    .unwrap();
                Some(payload)
            })
            .await
            .unwrap();
        assert!(result.is_none());
        sqlx::query("UPDATE identity.principals SET status='active' WHERE id=$1::uuid")
            .bind(member.to_string())
            .execute(owner.pool())
            .await
            .unwrap();

        let result = reader
            .get_with_lookup(SummarySubject::Principal(member), org, |key| async move {
                let payload = cache.get(&key).await.unwrap().unwrap();
                sqlx::query("UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id=$1::uuid")
                    .bind(org.to_string()).execute(owner.pool()).await.unwrap();
                Some(payload)
            })
            .await
            .unwrap();
        assert!(result.is_none());
        sqlx::query("UPDATE identity.organizations SET lifecycle_state='active' WHERE id=$1::uuid")
            .bind(org.to_string())
            .execute(owner.pool())
            .await
            .unwrap();

        // Revoke the authenticated session after the real cache hit, before revalidation.
        let auth = crate::authentication::AuthService::new(
            runtime,
            crate::authentication::PasswordEngine::new(1).unwrap(),
        );
        let password = "fixture-only-race-password";
        auth.set_password(member, password, member).await.unwrap();
        let session = auth
            .login_for(
                "summary-race-member",
                password,
                600,
                SessionAudience::Native,
            )
            .await
            .unwrap();
        let token = session.token();
        let subject =
            SummarySubject::Session(token_digest(token).unwrap(), SessionAudience::Native);
        let auth = &auth;
        let result = reader
            .get_with_lookup(subject, org, |key| async move {
                let payload = cache.get(&key).await.unwrap().unwrap();
                assert!(auth
                    .logout_for(token, SessionAudience::Native)
                    .await
                    .unwrap());
                Some(payload)
            })
            .await
            .unwrap();
        assert!(result.is_none());

        let result = reader
            .get_with_lookup(SummarySubject::Principal(member), org, |key| async move {
                let payload = cache.get(&key).await.unwrap().unwrap();
                runtime.pool().close().await;
                Some(payload)
            })
            .await;
        assert_eq!(result, Err(RepoError::Unavailable));
    }
}
