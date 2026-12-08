//! Single-cluster provisioning primitive. Only a trusted worker may use this module.

use crate::schemas::{apply_release, CURRENT_VERSION};
use base64::{engine::general_purpose::STANDARD, Engine};
use r_i_domain::OrganizationId;
use ring::{digest, hmac, pbkdf2, rand};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    ConnectOptions, Connection, PgConnection, PgPool,
};
use std::{num::NonZeroU32, time::Duration};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisioningError {
    InvalidConfiguration,
    CatalogUnavailable,
    NotRoutable,
    Infrastructure,
    IdentityMismatch,
}

/// Result of an explicit reconciliation attempt, not a lifecycle transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessReconcile {
    Idle,
    Stale,
    Applied,
}

#[derive(Debug, Clone)]
pub struct DatabaseNames {
    database: String,
    runtime_role: String,
    outbox_writer_role: String,
    outbox_relay_role: String,
}

impl DatabaseNames {
    pub fn new(id: OrganizationId) -> Self {
        let suffix = id.to_string().replace('-', "");
        Self {
            database: format!("rs_org_{suffix}"),
            runtime_role: format!("rs_app_{suffix}"),
            outbox_writer_role: format!("rs_ow_{suffix}"),
            outbox_relay_role: format!("rs_or_{suffix}"),
        }
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    pub fn runtime_role(&self) -> &str {
        &self.runtime_role
    }

    /// Reserved service names; enrollment and grants are separate gates.
    pub fn outbox_roles(&self) -> [&str; 2] {
        [&self.outbox_writer_role, &self.outbox_relay_role]
    }
}

pub struct TenantDatabase {
    id: OrganizationId,
    catalog: PgPool,
}

impl TenantDatabase {
    pub async fn resolve(catalog: &PgPool, id: OrganizationId) -> Result<Self, ProvisioningError> {
        let tenant = Self {
            id,
            catalog: catalog.clone(),
        };
        tenant.require_active().await?;
        Ok(tenant)
    }

    async fn require_active(&self) -> Result<(), ProvisioningError> {
        let allowed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM identity.organizations WHERE id=$1::uuid
             AND lifecycle_state='active' AND provisioning_state='ready'
             AND schema_version=$2 AND schema_last_result='ready')",
        )
        .bind(self.id.to_string())
        .bind(CURRENT_VERSION)
        .fetch_one(&self.catalog)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        if !allowed {
            return Err(ProvisioningError::NotRoutable);
        }
        Ok(())
    }

    /// Check catalog on each acquisition of a new pool; callers must close it.
    /// No pooling cache or automatic fallback across organizations.
    pub async fn connect(
        &self,
        cluster: PgConnectOptions,
        secret: &str,
        max_connections: u32,
    ) -> Result<PgPool, ProvisioningError> {
        self.require_active().await?;
        self.connect_verified(cluster, secret, max_connections)
            .await
    }

    async fn connect_verified(
        &self,
        cluster: PgConnectOptions,
        secret: &str,
        max_connections: u32,
    ) -> Result<PgPool, ProvisioningError> {
        if !(1..=4).contains(&max_connections) || !valid_secret(secret) {
            return Err(ProvisioningError::InvalidConfiguration);
        }
        let names = DatabaseNames::new(self.id);
        let options = cluster
            .database(names.database())
            .username(names.runtime_role())
            .password(secret)
            .disable_statement_logging();
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(options)
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
        let valid: Result<bool, _> = sqlx::query_scalar(
            "SELECT current_database()=$1 AND current_user=$2
             AND session_user=current_user AND rolcanlogin
             AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)
             AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
             AND EXISTS (SELECT 1 FROM pg_database d WHERE d.datname=current_database()
                         AND pg_get_userbyid(d.datdba)='rsuite_provisioner')
             AND NOT has_database_privilege(current_user,current_database(),
                                            'CREATE,TEMP,CONNECT WITH GRANT OPTION')
             AND NOT EXISTS (
                 SELECT 1 FROM pg_namespace n
                 WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                 AND (n.nspowner=pg_roles.oid OR has_schema_privilege(
                      current_user,n.oid,'CREATE,USAGE WITH GRANT OPTION')))
             AND NOT EXISTS (
                 SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                 WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                 AND c.relowner=pg_roles.oid)
             AND EXISTS (SELECT 1 FROM r_suite.organization_identity
                         WHERE singleton AND organization_id=$3::uuid)
             FROM pg_roles WHERE rolname=current_user",
        )
        .bind(names.database())
        .bind(names.runtime_role())
        .bind(self.id.to_string())
        .fetch_one(&pool)
        .await;
        if !matches!(valid, Ok(true)) {
            pool.close().await;
            return Err(ProvisioningError::IdentityMismatch);
        }
        Ok(pool)
    }
}

pub struct Provisioner {
    catalog: PgPool,
    cluster: PgConnectOptions,
}

impl Provisioner {
    pub fn new(catalog: PgPool, cluster: PgConnectOptions) -> Self {
        Self {
            catalog,
            cluster: cluster.disable_statement_logging(),
        }
    }

    /// Reconcile the newest recorded intent, without rewriting historical
    /// attempts. Existing commands recheck lifecycle before tenant effects.
    pub async fn reconcile_latest_access(
        &self,
        id: OrganizationId,
    ) -> Result<AccessReconcile, ProvisioningError> {
        let latest: Option<(String, bool, Option<i64>)> = sqlx::query_as(
            "SELECT i.action, EXISTS(SELECT 1 FROM identity.tenant_access_events e
                                    WHERE e.intent_id=i.id), i.lifecycle_generation
             FROM identity.tenant_access_intents i
             WHERE i.organization_id=$1::uuid ORDER BY i.id DESC LIMIT 1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.catalog)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        let Some((action, false, generation)) = latest else {
            return Ok(AccessReconcile::Idle);
        };
        let Some(generation) = generation else {
            return Ok(AccessReconcile::Stale);
        };
        let result = match action.as_str() {
            "revoked" => self.revoke_access(id, Some(generation), None).await,
            "restored" => self.restore_access(id, Some(generation)).await,
            _ => return Err(ProvisioningError::IdentityMismatch),
        };
        match result {
            Ok(()) => Ok(AccessReconcile::Applied),
            Err(ProvisioningError::NotRoutable) => Ok(AccessReconcile::Stale),
            Err(error) => Err(error),
        }
    }

    /// Trusted control-plane command: revoke new database connections for a
    /// suspended, provisioned organization and drain its established sessions.
    pub async fn revoke_suspended_access(
        &self,
        id: OrganizationId,
    ) -> Result<(), ProvisioningError> {
        self.revoke_access(id, None, Some("suspended")).await
    }

    /// Terminal revocation for a ready archived organization; never restores access.
    pub async fn revoke_archived_access(
        &self,
        id: OrganizationId,
    ) -> Result<(), ProvisioningError> {
        self.revoke_access(id, None, Some("archived")).await
    }

    async fn revoke_access(
        &self,
        id: OrganizationId,
        expected_generation: Option<i64>,
        expected_lifecycle: Option<&str>,
    ) -> Result<(), ProvisioningError> {
        let (intent_id, generation) = self
            .record_access_intent(id, "revoked", expected_generation, expected_lifecycle)
            .await?;
        let mut catalog_tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        let eligible: Option<bool> = sqlx::query_scalar(
            "SELECT lifecycle_state IN ('suspended','archived') AND provisioning_state='ready'
             AND lifecycle_generation=$2 AND ($3::text IS NULL OR lifecycle_state=$3)
             FROM identity.organizations WHERE id=$1::uuid FOR UPDATE",
        )
        .bind(id.to_string())
        .bind(generation)
        .bind(expected_lifecycle)
        .fetch_optional(&mut *catalog_tx)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        if eligible != Some(true) {
            return Err(ProvisioningError::NotRoutable);
        }

        let names = DatabaseNames::new(id);
        let mut conn = open(&self.cluster.clone().database(names.database())).await?;
        let mut tx = conn
            .begin()
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
        let trusted: bool = sqlx::query_scalar(
            "SELECT current_user='rsuite_provisioner' AND session_user=current_user
             AND current_database()=$1
             AND EXISTS (SELECT 1 FROM pg_database WHERE datname=current_database()
                         AND pg_get_userbyid(datdba)=current_user)
             AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user
                         AND rolcreaterole AND rolcreatedb AND NOT (rolsuper OR rolreplication OR rolbypassrls))
             AND EXISTS (SELECT 1 FROM r_suite.organization_identity
                         WHERE singleton AND organization_id=$2::uuid)",
        )
        .bind(names.database())
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::IdentityMismatch)?;
        if !trusted {
            return Err(ProvisioningError::IdentityMismatch);
        }

        // Database and role identifiers come only from the immutable UUID and
        // fixed application enum. No credential material enters this command.
        let database = names.database();
        sqlx::query(&format!(
            "REVOKE CONNECT ON DATABASE {database} FROM PUBLIC"
        ))
        .execute(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
        let mut roles = vec![names.runtime_role().to_owned()];
        for app in [
            crate::application_access::Application::Identity,
            crate::application_access::Application::Mail,
            crate::application_access::Application::Drive,
            crate::application_access::Application::Connect,
        ] {
            roles.push(app.role(id));
        }
        roles.extend(names.outbox_roles().map(str::to_owned));
        let mut existing_roles = Vec::new();
        for role in roles {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)")
                    .bind(&role)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|_| ProvisioningError::Infrastructure)?;
            if !exists {
                continue;
            }
            sqlx::query(&format!(
                "REVOKE CONNECT ON DATABASE {database} FROM {role}"
            ))
            .execute(&mut *tx)
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
            let still_allowed: bool = sqlx::query_scalar(
                "SELECT has_database_privilege($1,current_database(),'CONNECT')",
            )
            .bind(&role)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
            if still_allowed {
                return Err(ProvisioningError::IdentityMismatch);
            }
            existing_roles.push(role);
        }
        tx.commit()
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;

        // CONNECT denial is durable before signalling any existing session.
        // On an incomplete drain, retries retain that access barrier.
        for role in existing_roles {
            drain_tenant_role(&mut conn, database, &role).await?;
        }
        conn.close()
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
        sqlx::query(
            "INSERT INTO identity.tenant_access_events (organization_id,action,intent_id)
             VALUES ($1::uuid,'revoked',$2)",
        )
        .bind(id.to_string())
        .bind(intent_id)
        .execute(&mut *catalog_tx)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        catalog_tx
            .commit()
            .await
            .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        Ok(())
    }

    /// Explicit trusted repair after catalog reactivation. Restore only
    /// CONNECT for existing legacy and currently entitled application logins.
    pub async fn restore_active_access(&self, id: OrganizationId) -> Result<(), ProvisioningError> {
        self.restore_access(id, None).await
    }

    async fn restore_access(
        &self,
        id: OrganizationId,
        expected_generation: Option<i64>,
    ) -> Result<(), ProvisioningError> {
        let (intent_id, generation) = self
            .record_access_intent(id, "restored", expected_generation, Some("active"))
            .await?;
        let mut catalog_tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        let eligible: Option<bool> = sqlx::query_scalar(
            "SELECT lifecycle_state='active' AND provisioning_state='ready'
             AND schema_version=$2 AND schema_last_result='ready'
             AND lifecycle_generation=$3
             FROM identity.organizations WHERE id=$1::uuid FOR UPDATE",
        )
        .bind(id.to_string())
        .bind(CURRENT_VERSION)
        .bind(generation)
        .fetch_optional(&mut *catalog_tx)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        if eligible != Some(true) {
            return Err(ProvisioningError::NotRoutable);
        }
        let subscriptions: Vec<(String, bool)> = sqlx::query_as(
            "SELECT product,state='active' AND billing_status='approved_free'
             FROM subscriptions.organization_subscriptions
             WHERE organization_id=$1::uuid ORDER BY product FOR UPDATE",
        )
        .bind(id.to_string())
        .fetch_all(&mut *catalog_tx)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?;

        let names = DatabaseNames::new(id);
        let mut conn = open(&self.cluster.clone().database(names.database())).await?;
        let mut tx = conn
            .begin()
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
        let trusted: bool = sqlx::query_scalar(
            "SELECT current_user='rsuite_provisioner' AND session_user=current_user
             AND current_database()=$1
             AND EXISTS (SELECT 1 FROM pg_database WHERE datname=current_database()
                         AND pg_get_userbyid(datdba)=current_user)
             AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user
                         AND rolcreaterole AND rolcreatedb AND NOT (rolsuper OR rolreplication OR rolbypassrls))
             AND EXISTS (SELECT 1 FROM r_suite.organization_identity
                         WHERE singleton AND organization_id=$2::uuid)",
        )
        .bind(names.database())
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::IdentityMismatch)?;
        if !trusted {
            return Err(ProvisioningError::IdentityMismatch);
        }

        let database = names.database();
        sqlx::query(&format!(
            "REVOKE CONNECT ON DATABASE {database} FROM PUBLIC"
        ))
        .execute(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
        let mut roles = vec![(names.runtime_role().to_owned(), true)];
        for app in [
            crate::application_access::Application::Identity,
            crate::application_access::Application::Mail,
            crate::application_access::Application::Drive,
            crate::application_access::Application::Connect,
        ] {
            let entitled = subscriptions
                .iter()
                .any(|(product, active)| product == app.schema() && *active);
            roles.push((app.role(id), entitled));
        }
        // No outbox role may be restored until explicit enrollment policy exists.
        roles.extend(names.outbox_roles().map(|role| (role.to_owned(), false)));
        for (role, entitled) in roles {
            let safe: Option<bool> = sqlx::query_scalar(
                "SELECT rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole
                     OR rolreplication OR rolbypassrls OR rolinherit)
                 AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
                 AND EXISTS (SELECT 1 FROM pg_auth_members m
                             JOIN pg_roles u ON u.oid=m.member
                             WHERE m.roleid=pg_roles.oid AND u.rolname=current_user
                               AND m.admin_option AND NOT (m.set_option OR m.inherit_option))
                 AND NOT has_database_privilege(rolname,current_database(),
                                               'CREATE,TEMP,CONNECT WITH GRANT OPTION')
                 FROM pg_roles WHERE rolname=$1",
            )
            .bind(&role)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
            match safe {
                None if !entitled => continue,
                Some(true) => {}
                _ => return Err(ProvisioningError::IdentityMismatch),
            }
            if entitled {
                sqlx::query(&format!("GRANT CONNECT ON DATABASE {database} TO {role}"))
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| ProvisioningError::Infrastructure)?;
            }
            let allowed: bool = sqlx::query_scalar(
                "SELECT has_database_privilege($1,current_database(),'CONNECT')",
            )
            .bind(&role)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
            if allowed != entitled {
                return Err(ProvisioningError::IdentityMismatch);
            }
        }
        tx.commit()
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
        conn.close()
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
        sqlx::query(
            "INSERT INTO identity.tenant_access_events (organization_id,action,intent_id)
             VALUES ($1::uuid,'restored',$2)",
        )
        .bind(id.to_string())
        .bind(intent_id)
        .execute(&mut *catalog_tx)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        catalog_tx
            .commit()
            .await
            .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        Ok(())
    }

    // The intent is committed before the operation acquires its row lock.
    // The operation must recheck eligibility under that lock before tenant DDL.
    async fn record_access_intent(
        &self,
        id: OrganizationId,
        action: &str,
        expected_generation: Option<i64>,
        expected_lifecycle: Option<&str>,
    ) -> Result<(i64, i64), ProvisioningError> {
        sqlx::query_as(
            "INSERT INTO identity.tenant_access_intents (organization_id,action)
             SELECT id,$2 FROM identity.organizations
             WHERE id=$1::uuid AND provisioning_state='ready'
             AND ($4::bigint IS NULL OR lifecycle_generation=$4)
             AND ($5::text IS NULL OR lifecycle_state=$5)
             AND (($2='revoked' AND lifecycle_state IN ('suspended','archived'))
               OR ($2='restored' AND lifecycle_state='active'
                   AND schema_version=$3 AND schema_last_result='ready'))
             FOR SHARE
             RETURNING id,lifecycle_generation",
        )
        .bind(id.to_string())
        .bind(action)
        .bind(CURRENT_VERSION)
        .bind(expected_generation)
        .bind(expected_lifecycle)
        .fetch_optional(&self.catalog)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?
        .ok_or(ProvisioningError::NotRoutable)
    }

    /// Serialize attempts for one immutable ID using a catalog row lock.
    /// The caller supplies the same externally managed secret on retry.
    pub async fn provision(
        &self,
        id: OrganizationId,
        secret: &str,
    ) -> Result<TenantDatabase, ProvisioningError> {
        if !valid_secret(secret) {
            return Err(ProvisioningError::InvalidConfiguration);
        }
        let mut tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        let state: Option<(String, String)> = sqlx::query_as(
            "SELECT lifecycle_state, provisioning_state FROM identity.organizations
             WHERE id=$1::uuid FOR UPDATE",
        )
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        let Some((lifecycle, provisioning)) = state else {
            return Err(ProvisioningError::NotRoutable);
        };
        if !matches!(lifecycle.as_str(), "pending" | "active") {
            return Err(ProvisioningError::NotRoutable);
        }
        let tenant = TenantDatabase {
            id,
            catalog: self.catalog.clone(),
        };
        if provisioning == "ready" {
            let pool = tenant
                .connect_verified(self.cluster.clone(), secret, 1)
                .await?;
            pool.close().await;
            tx.commit()
                .await
                .map_err(|_| ProvisioningError::CatalogUnavailable)?;
            return Ok(tenant);
        }
        if lifecycle != "pending" {
            return Err(ProvisioningError::NotRoutable);
        }
        let result = self.prepare(id, secret).await;
        let outcome = if result.is_ok() { "ready" } else { "failed" };
        sqlx::query(
            "UPDATE identity.organizations SET provisioning_state=$2, updated_at=now(),
             schema_version=CASE WHEN $2='ready' THEN $3 ELSE 0 END,
             schema_last_result=CASE WHEN $2='ready' THEN 'ready' ELSE 'pending' END
             WHERE id=$1::uuid",
        )
        .bind(id.to_string())
        .bind(outcome)
        .bind(CURRENT_VERSION)
        .execute(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        sqlx::query(
            "INSERT INTO identity.provisioning_attempts (organization_id,outcome)
             VALUES ($1::uuid,$2)",
        )
        .bind(id.to_string())
        .bind(outcome)
        .execute(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        tx.commit()
            .await
            .map_err(|_| ProvisioningError::CatalogUnavailable)?;
        result?;
        Ok(tenant)
    }

    async fn prepare(&self, id: OrganizationId, secret: &str) -> Result<(), ProvisioningError> {
        let names = DatabaseNames::new(id);
        let options = self.cluster.clone().database("postgres");
        let mut conn = open(&options).await?;
        let trusted: bool = sqlx::query_scalar(
            "SELECT current_user='rsuite_provisioner' AND session_user=current_user
             AND rolcreatedb AND rolcreaterole AND NOT (rolsuper OR rolreplication OR rolbypassrls)
             FROM pg_roles WHERE rolname=current_user",
        )
        .fetch_one(&mut conn)
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
        if !trusted {
            return Err(ProvisioningError::IdentityMismatch);
        }
        let role_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)")
                .bind(names.runtime_role())
                .fetch_one(&mut conn)
                .await
                .map_err(|_| ProvisioningError::Infrastructure)?;
        if !role_exists {
            // Only UUID-derived identifiers and a SCRAM verifier generated by ring enter DDL.
            let verifier = scram_verifier(secret)?;
            let ddl = format!(
                "CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{}'",
                names.runtime_role(), verifier
            );
            execute(&mut conn, &ddl).await?;
        }
        let role_ok: bool = sqlx::query_scalar(
            "SELECT rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole
             OR rolreplication OR rolbypassrls OR rolinherit)
             AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
             FROM pg_roles WHERE rolname=$1",
        )
        .bind(names.runtime_role())
        .fetch_one(&mut conn)
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
        if !role_ok {
            return Err(ProvisioningError::IdentityMismatch);
        }
        let owned: Option<bool> = sqlx::query_scalar(
            "SELECT pg_get_userbyid(datdba)=current_user FROM pg_database WHERE datname=$1",
        )
        .bind(names.database())
        .fetch_optional(&mut conn)
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
        match owned {
            None => {
                execute(
                    &mut conn,
                    &format!(
                        "CREATE DATABASE {} WITH ALLOW_CONNECTIONS false",
                        names.database()
                    ),
                )
                .await?;
            }
            Some(true) => {}
            Some(false) => return Err(ProvisioningError::IdentityMismatch),
        }
        execute(
            &mut conn,
            &format!("REVOKE ALL ON DATABASE {} FROM PUBLIC", names.database()),
        )
        .await?;
        execute(
            &mut conn,
            &format!(
                "GRANT CONNECT ON DATABASE {} TO {}",
                names.database(),
                names.runtime_role()
            ),
        )
        .await?;
        execute(
            &mut conn,
            &format!("ALTER DATABASE {} ALLOW_CONNECTIONS true", names.database()),
        )
        .await?;
        conn.close()
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;

        let mut conn = open(&self.cluster.clone().database(names.database())).await?;
        let mut tx = conn
            .begin()
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
        for ddl in [
            "REVOKE ALL ON SCHEMA public FROM PUBLIC",
            "CREATE SCHEMA IF NOT EXISTS r_suite",
            "REVOKE ALL ON SCHEMA r_suite FROM PUBLIC",
            "CREATE TABLE IF NOT EXISTS r_suite.organization_identity (
                singleton boolean PRIMARY KEY CHECK (singleton),
                organization_id uuid NOT NULL)",
            "CREATE SCHEMA IF NOT EXISTS identity",
            "REVOKE ALL ON SCHEMA identity FROM PUBLIC",
        ] {
            sqlx::query(ddl)
                .execute(&mut *tx)
                .await
                .map_err(|_| ProvisioningError::Infrastructure)?;
        }
        sqlx::query(
            "INSERT INTO r_suite.organization_identity VALUES (true,$1::uuid)
             ON CONFLICT (singleton) DO NOTHING",
        )
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
        let marker: bool = sqlx::query_scalar(
            "SELECT organization_id=$1::uuid FROM r_suite.organization_identity WHERE singleton",
        )
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
        if !marker {
            return Err(ProvisioningError::IdentityMismatch);
        }
        apply_release(&mut tx, id)
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
        for ddl in [
            format!("GRANT USAGE ON SCHEMA r_suite TO {}", names.runtime_role()),
            format!(
                "GRANT SELECT ON r_suite.organization_identity TO {}",
                names.runtime_role()
            ),
        ] {
            sqlx::query(&ddl)
                .execute(&mut *tx)
                .await
                .map_err(|_| ProvisioningError::Infrastructure)?;
        }
        tx.commit()
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
        conn.close()
            .await
            .map_err(|_| ProvisioningError::Infrastructure)?;
        let tenant = TenantDatabase {
            id,
            catalog: self.catalog.clone(),
        };
        let pool = tenant
            .connect_verified(self.cluster.clone(), secret, 1)
            .await?;
        pool.close().await;
        Ok(())
    }
}

/// PostgreSQL 17 automatically gives a role creator ADMIN membership without
/// SET or INHERIT. A rollback-only grant permits narrowly scoped signalling
/// as the target login without a cluster-wide pg_signal_backend grant.
async fn drain_tenant_role(
    conn: &mut PgConnection,
    database: &str,
    role: &str,
) -> Result<(), ProvisioningError> {
    let mut tx = conn
        .begin()
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
    sqlx::query("SET LOCAL statement_timeout = '5s'")
        .execute(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
    let safe: bool = sqlx::query_scalar(
        "SELECT rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole
             OR rolreplication OR rolbypassrls OR rolinherit)
         AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
         AND EXISTS (SELECT 1 FROM pg_auth_members m
                     JOIN pg_roles u ON u.oid=m.member
                     WHERE m.roleid=pg_roles.oid AND u.rolname=current_user
                       AND m.admin_option)
         FROM pg_roles WHERE rolname=$1",
    )
    .bind(role)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ProvisioningError::IdentityMismatch)?;
    if !safe {
        return Err(ProvisioningError::IdentityMismatch);
    }
    // Other users' backend_type can be NULL in pg_stat_activity. Do not
    // use a privileged-detail filter to decide whether there is work.
    sqlx::query(&format!(
        "GRANT {role} TO rsuite_provisioner WITH SET TRUE, INHERIT FALSE, ADMIN FALSE"
    ))
    .execute(&mut *tx)
    .await
    .map_err(|_| ProvisioningError::Infrastructure)?;
    sqlx::query(&format!("SET LOCAL ROLE {role}"))
        .execute(&mut *tx)
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
    let drained: bool = sqlx::query_scalar(
        "SELECT COALESCE(bool_and(pg_terminate_backend(pid, 1000)), true)
         FROM pg_stat_activity
         WHERE datname=$1 AND usename=current_user
           AND backend_type='client backend' AND pid<>pg_backend_pid()",
    )
    .bind(database)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ProvisioningError::Infrastructure)?;
    if !drained {
        return Err(ProvisioningError::Infrastructure);
    }
    // Signalling is not transactional; the membership grant is. Never commit it.
    tx.rollback()
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
    let remains: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
         WHERE datname=$1 AND usename=$2 AND pid<>pg_backend_pid())",
    )
    .bind(database)
    .bind(role)
    .fetch_one(&mut *conn)
    .await
    .map_err(|_| ProvisioningError::Infrastructure)?;
    if remains {
        return Err(ProvisioningError::Infrastructure);
    }
    Ok(())
}

async fn open(options: &PgConnectOptions) -> Result<PgConnection, ProvisioningError> {
    tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(options))
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?
        .map_err(|_| ProvisioningError::Infrastructure)
}

async fn execute(conn: &mut PgConnection, ddl: &str) -> Result<(), ProvisioningError> {
    sqlx::query(ddl)
        .execute(conn)
        .await
        .map_err(|_| ProvisioningError::Infrastructure)?;
    Ok(())
}

pub(crate) fn valid_secret(secret: &str) -> bool {
    (32..=128).contains(&secret.len())
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// PostgreSQL SCRAM verifier serialization using ring's reviewed primitives.
/// ASCII-only input avoids SASLprep ambiguity. A verifier is sensitive, not a log value.
pub(crate) fn scram_verifier(secret: &str) -> Result<String, ProvisioningError> {
    use rand::SecureRandom;
    // Enforce the ASCII secret contract even for future internal callers.
    if !valid_secret(secret) {
        return Err(ProvisioningError::InvalidConfiguration);
    }
    let mut salt = [0u8; 16];
    rand::SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| ProvisioningError::Infrastructure)?;
    let iterations = NonZeroU32::new(32768).unwrap();
    let mut salted = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        secret.as_bytes(),
        &mut salted,
    );
    let key = hmac::Key::new(hmac::HMAC_SHA256, &salted);
    let client = hmac::sign(&key, b"Client Key");
    let stored = digest::digest(&digest::SHA256, client.as_ref());
    let server = hmac::sign(&key, b"Server Key");
    Ok(format!(
        "SCRAM-SHA-256${iterations}:{}${}:{}",
        STANDARD.encode(salt),
        STANDARD.encode(stored.as_ref()),
        STANDARD.encode(server.as_ref())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scram_generator_rejects_invalid_secrets() {
        for secret in [
            String::new(),
            "a".repeat(31),
            "a".repeat(129),
            "é".repeat(16),
            format!("{} ", "a".repeat(31)),
            format!("{}'", "a".repeat(31)),
            format!("{}\n", "a".repeat(31)),
        ] {
            assert!(matches!(
                scram_verifier(&secret),
                Err(ProvisioningError::InvalidConfiguration)
            ));
        }
    }

    #[test]
    fn scram_generator_accepts_boundaries_and_uses_independent_salts() {
        for secret in ["a".repeat(32), "-_".repeat(64)] {
            let first = scram_verifier(&secret).unwrap();
            let second = scram_verifier(&secret).unwrap();
            for verifier in [&first, &second] {
                let parts: Vec<_> = verifier.split('$').collect();
                assert_eq!(parts.len(), 3);
                assert!(parts[0] == "SCRAM-SHA-256");
                let (iterations, salt) = parts[1].split_once(':').unwrap();
                assert!(iterations == "32768");
                assert!(STANDARD.decode(salt).is_ok_and(|bytes| bytes.len() == 16));
                let (stored, server) = parts[2].split_once(':').unwrap();
                assert!(STANDARD.decode(stored).is_ok_and(|bytes| bytes.len() == 32));
                assert!(STANDARD.decode(server).is_ok_and(|bytes| bytes.len() == 32));
            }
            assert!(first.split('$').nth(1) != second.split('$').nth(1));
        }
    }
}
