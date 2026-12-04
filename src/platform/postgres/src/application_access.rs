//! Explicit, application-scoped database identities; no per-application database.

use crate::provisioning::{scram_verifier, valid_secret, DatabaseNames, TenantDatabase};
use crate::schemas::CURRENT_VERSION;
use r_i_domain::OrganizationId;
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    ConnectOptions, Connection, PgConnection, PgPool,
};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Application {
    Identity,
    Mail,
    Drive,
    Connect,
}

impl Application {
    pub fn schema(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Mail => "mail",
            Self::Drive => "drive",
            Self::Connect => "connect",
        }
    }

    pub fn role(self, id: OrganizationId) -> String {
        let prefix = match self {
            Self::Identity => "ri",
            Self::Mail => "re",
            Self::Drive => "rd",
            Self::Connect => "rc",
        };
        format!("rs_{}_{}", prefix, id.to_string().replace('-', ""))
    }

    fn has_settings(self) -> bool {
        matches!(self, Self::Identity | Self::Mail)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessError {
    InvalidConfiguration,
    NotRoutable,
    Infrastructure,
    IdentityMismatch,
}

/// Trusted control-plane only; never inject this into the public API.
pub struct ApplicationAccess {
    catalog: PgPool,
    cluster: PgConnectOptions,
}

impl ApplicationAccess {
    pub fn new(catalog: PgPool, cluster: PgConnectOptions) -> Self {
        Self {
            catalog,
            cluster: cluster.disable_statement_logging(),
        }
    }

    /// Enroll one login atomically with its exact initial grants.
    /// A retry verifies existing credentials and permissions; it never resets
    /// a password or expands an existing role's grants.
    pub async fn enroll(
        &self,
        id: OrganizationId,
        app: Application,
        secret: &str,
    ) -> Result<(), AccessError> {
        if !valid_secret(secret) {
            return Err(AccessError::InvalidConfiguration);
        }
        let mut catalog_tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| AccessError::Infrastructure)?;
        let ready: Option<bool> = sqlx::query_scalar(
            "SELECT lifecycle_state='active' AND provisioning_state='ready'
             AND schema_version=$2 AND schema_last_result='ready'
             FROM identity.organizations WHERE id=$1::uuid FOR UPDATE",
        )
        .bind(id.to_string())
        .bind(CURRENT_VERSION)
        .fetch_optional(&mut *catalog_tx)
        .await
        .map_err(|_| AccessError::Infrastructure)?;
        if ready != Some(true) {
            return Err(AccessError::NotRoutable);
        }
        let names = DatabaseNames::new(id);
        let role = app.role(id);
        let options = self.cluster.clone().database(names.database());
        let mut conn =
            tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
                .await
                .map_err(|_| AccessError::Infrastructure)?
                .map_err(|_| AccessError::Infrastructure)?;
        let mut tx = conn
            .begin()
            .await
            .map_err(|_| AccessError::Infrastructure)?;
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
        .map_err(|_| AccessError::IdentityMismatch)?;
        if !trusted {
            return Err(AccessError::IdentityMismatch);
        }
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)")
                .bind(&role)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| AccessError::Infrastructure)?;
        if !exists {
            let verifier = scram_verifier(secret).map_err(|_| AccessError::Infrastructure)?;
            // Identifiers are from the fixed enum and immutable UUID. The
            // only credential material in DDL is a sensitive SCRAM verifier.
            let create = format!("CREATE ROLE {role} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{verifier}'");
            let mut grants = vec![
                create,
                format!("GRANT CONNECT ON DATABASE {} TO {role}", names.database()),
                format!("GRANT USAGE ON SCHEMA r_suite TO {role}"),
                format!("GRANT SELECT ON r_suite.organization_identity TO {role}"),
                format!("GRANT USAGE ON SCHEMA {} TO {role}", app.schema()),
            ];
            if app.has_settings() {
                grants.push(format!(
                    "GRANT SELECT, INSERT, UPDATE, DELETE ON {}.settings TO {role}",
                    app.schema()
                ));
            }
            for ddl in grants {
                sqlx::query(&ddl)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| AccessError::Infrastructure)?;
            }
        }
        tx.commit().await.map_err(|_| AccessError::Infrastructure)?;
        conn.close()
            .await
            .map_err(|_| AccessError::Infrastructure)?;
        let pool = connect_scoped(self.cluster.clone(), id, app, secret, 1).await?;
        pool.close().await;
        catalog_tx
            .commit()
            .await
            .map_err(|_| AccessError::Infrastructure)?;
        Ok(())
    }
}

/// Runtime-only router: credentials supplied by a trusted application secret
/// source. No privilege to create roles, and no privileged login retained.
pub struct ApplicationRouter {
    catalog: PgPool,
    cluster: PgConnectOptions,
}

impl ApplicationRouter {
    pub fn new(catalog: PgPool, cluster: PgConnectOptions) -> Self {
        Self {
            catalog,
            cluster: cluster
                .username("rsuite_application_router")
                .password("")
                .database("postgres")
                .disable_statement_logging(),
        }
    }

    pub async fn connect(
        &self,
        id: OrganizationId,
        app: Application,
        secret: &str,
        max_connections: u32,
    ) -> Result<PgPool, AccessError> {
        TenantDatabase::resolve(&self.catalog, id)
            .await
            .map_err(|_| AccessError::NotRoutable)?;
        crate::subscriptions::require_entitlement(&self.catalog, id, app)
            .await
            .map_err(|_| AccessError::NotRoutable)?;
        let pool = connect_scoped(self.cluster.clone(), id, app, secret, max_connections).await?;
        if crate::subscriptions::require_entitlement(&self.catalog, id, app)
            .await
            .is_err()
        {
            pool.close().await;
            return Err(AccessError::NotRoutable);
        }
        Ok(pool)
    }
}

async fn connect_scoped(
    cluster: PgConnectOptions,
    id: OrganizationId,
    app: Application,
    secret: &str,
    max_connections: u32,
) -> Result<PgPool, AccessError> {
    if !valid_secret(secret) || !(1..=4).contains(&max_connections) {
        return Err(AccessError::InvalidConfiguration);
    }
    let names = DatabaseNames::new(id);
    let role = app.role(id);
    let options = cluster
        .database(names.database())
        .username(&role)
        .password(secret)
        .disable_statement_logging();
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await
        .map_err(|_| AccessError::Infrastructure)?;
    let checked = verify(&pool, id, app).await;
    if checked.is_err() {
        pool.close().await;
    }
    checked?;
    Ok(pool)
}

async fn verify(pool: &PgPool, id: OrganizationId, app: Application) -> Result<(), AccessError> {
    let names = DatabaseNames::new(id);
    let valid: Result<bool, _> = sqlx::query_scalar(
        "SELECT current_database()=$1 AND current_user=$2 AND session_user=current_user
         AND rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)
         AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
         AND NOT has_database_privilege(current_user,current_database(),'CREATE,TEMP,CONNECT WITH GRANT OPTION')
         AND EXISTS (SELECT 1 FROM pg_database d WHERE d.datname=current_database()
                     AND pg_get_userbyid(d.datdba)='rsuite_provisioner')
         AND NOT EXISTS (
             SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
               AND c.relowner=pg_roles.oid)
         AND NOT EXISTS (
             SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
               AND c.relkind='S'
               AND has_sequence_privilege(current_user,c.oid,'USAGE,SELECT,UPDATE'))
         AND NOT EXISTS (
             SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
             WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
               AND (p.proowner=pg_roles.oid OR has_function_privilege(current_user,p.oid,'EXECUTE')))
         AND EXISTS (SELECT 1 FROM r_suite.organization_identity WHERE singleton AND organization_id=$3::uuid)
         AND NOT EXISTS (SELECT 1 FROM pg_namespace n
             WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
             AND (has_schema_privilege(current_user,n.oid,'USAGE') <> (n.nspname IN ($4,'r_suite'))
                  OR has_schema_privilege(current_user,n.oid,'CREATE,USAGE WITH GRANT OPTION')
                  OR n.nspowner=pg_roles.oid))
         FROM pg_roles WHERE rolname=current_user",
    )
    .bind(names.database())
    .bind(app.role(id))
    .bind(id.to_string())
    .bind(app.schema())
    .fetch_one(pool)
    .await;
    if !matches!(valid, Ok(true)) {
        return Err(AccessError::IdentityMismatch);
    }
    let tables: Result<bool, _> = sqlx::query_scalar(
        "SELECT NOT EXISTS (
         SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
         WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
           AND c.relkind IN ('r','p','v','m','f')
           AND (
             has_table_privilege(current_user,c.oid,'SELECT') <>
                 ((n.nspname='r_suite' AND c.relname='organization_identity')
                   OR (n.nspname=$1 AND c.relname='settings' AND $2))
             OR has_table_privilege(current_user,c.oid,'INSERT') <> (n.nspname=$1 AND c.relname='settings' AND $2)
             OR has_table_privilege(current_user,c.oid,'UPDATE') <> (n.nspname=$1 AND c.relname='settings' AND $2)
             OR has_table_privilege(current_user,c.oid,'DELETE') <> (n.nspname=$1 AND c.relname='settings' AND $2)
             OR has_table_privilege(current_user,c.oid,'TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
             OR has_table_privilege(current_user,c.oid,'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION,UPDATE WITH GRANT OPTION,DELETE WITH GRANT OPTION')
             OR (has_any_column_privilege(current_user,c.oid,'SELECT') AND NOT has_table_privilege(current_user,c.oid,'SELECT'))
             OR (has_any_column_privilege(current_user,c.oid,'INSERT') AND NOT has_table_privilege(current_user,c.oid,'INSERT'))
             OR (has_any_column_privilege(current_user,c.oid,'UPDATE') AND NOT has_table_privilege(current_user,c.oid,'UPDATE'))
             OR has_any_column_privilege(current_user,c.oid,'REFERENCES')
             OR c.relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)
           ))",
    )
    .bind(app.schema())
    .bind(app.has_settings())
    .fetch_one(pool)
    .await;
    if !matches!(tables, Ok(true)) {
        return Err(AccessError::IdentityMismatch);
    }
    if app.has_settings() {
        let exists: Result<bool, _> = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
            .bind(format!("{}.settings", app.schema()))
            .fetch_one(pool)
            .await;
        if !matches!(exists, Ok(true)) {
            return Err(AccessError::IdentityMismatch);
        }
    }
    Ok(())
}
