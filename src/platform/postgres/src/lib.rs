//! PostgreSQL shared catalog. Organization routing and domain repositories are separate features.

use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool,
};
use std::{error::Error, fmt, time::Duration};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogError {
    InvalidConfiguration,
    Connection,
    WrongIdentity,
    Migration,
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfiguration => "invalid catalog configuration",
            Self::Connection => "catalog connection failed",
            Self::WrongIdentity => "unexpected or privileged database identity",
            Self::Migration => "shared catalog migration failed",
        })
    }
}

impl Error for CatalogError {}

#[derive(Debug, Clone, Copy)]
pub struct PoolConfig {
    max_connections: u32,
}

impl PoolConfig {
    pub fn new(max_connections: u32) -> Result<Self, CatalogError> {
        if !(1..=64).contains(&max_connections) {
            return Err(CatalogError::InvalidConfiguration);
        }
        Ok(Self { max_connections })
    }
}

pub struct CatalogPool(PgPool);

impl CatalogPool {
    pub async fn connect(url: &str, config: PoolConfig) -> Result<Self, CatalogError> {
        Ok(Self(
            connect_checked(url, config, "rsuite_catalog_runtime").await?,
        ))
    }

    pub fn pool(&self) -> &PgPool {
        &self.0
    }
}

/// Dedicated non-DDL catalog identity for trusted reconciliation and schema jobs.
pub struct WorkerCatalogPool(PgPool);

impl WorkerCatalogPool {
    pub async fn connect(url: &str, config: PoolConfig) -> Result<Self, CatalogError> {
        Ok(Self(
            connect_checked(url, config, "rsuite_catalog_worker").await?,
        ))
    }

    pub fn pool(&self) -> &PgPool {
        &self.0
    }
}

/// Separate trusted control-plane login; no ordinary runtime credentials.
pub struct AdminCatalogPool(PgPool);

impl AdminCatalogPool {
    pub async fn connect(url: &str, config: PoolConfig) -> Result<Self, CatalogError> {
        Ok(Self(
            connect_checked(url, config, "rsuite_catalog_admin").await?,
        ))
    }

    pub fn pool(&self) -> &PgPool {
        &self.0
    }
}

/// Offline trusted owner tooling only. Never inject into API or workers.
pub struct OwnerCatalogPool(PgPool);

impl OwnerCatalogPool {
    pub async fn connect(url: &str) -> Result<Self, CatalogError> {
        Ok(Self(
            connect_checked(url, PoolConfig::new(1)?, "rsuite_catalog_owner").await?,
        ))
    }

    pub fn pool(&self) -> &PgPool {
        &self.0
    }
}

/// Transport policy for the isolated maintenance process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceTransport {
    VerifiedTls,
    DevelopmentLoopback,
}

fn maintenance_options(
    url: &str,
    transport: MaintenanceTransport,
) -> Result<PgConnectOptions, CatalogError> {
    let options: PgConnectOptions = url
        .parse()
        .map_err(|_| CatalogError::InvalidConfiguration)?;
    let host = options.get_host();
    if options.get_socket().is_some() || host.is_empty() || host.starts_with('/') {
        return Err(CatalogError::InvalidConfiguration);
    }
    let allowed = match transport {
        MaintenanceTransport::VerifiedTls => {
            matches!(options.get_ssl_mode(), PgSslMode::VerifyFull)
        }
        MaintenanceTransport::DevelopmentLoopback => {
            matches!(options.get_ssl_mode(), PgSslMode::Disable)
                && host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
    };
    if !allowed {
        return Err(CatalogError::InvalidConfiguration);
    }
    Ok(options)
}

/// Explicitly enrolled retention-only login; no owner or general catalog access.
pub struct MaintenanceCatalogPool(PgPool);

impl MaintenanceCatalogPool {
    pub async fn connect(url: &str, transport: MaintenanceTransport) -> Result<Self, CatalogError> {
        // Use the very same parsed options checked by the transport policy.
        let options = maintenance_options(url, transport)?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(options)
            .await
            .map_err(|_| CatalogError::Connection)?;
        let pool = validate_catalog_identity(pool, "rsuite_catalog_maintenance").await?;
        // Check effective privileges, including implicit PUBLIC and column grants.
        // This is a startup contract, not continuous ACL enforcement.
        let allowed: Result<bool, _> = sqlx::query_scalar(
            "SELECT has_schema_privilege(current_user,'identity','USAGE')
             AND EXISTS (
                 SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                 WHERE n.nspname='identity'
                 AND p.proname='prune_delivered_cache_invalidations' AND p.pronargs=0
                 AND p.prosecdef AND pg_get_userbyid(p.proowner)='rsuite_catalog_owner'
                 AND p.proconfig=ARRAY['search_path=pg_catalog']
                 AND has_function_privilege(current_user,p.oid,'EXECUTE')
                 AND NOT has_function_privilege(current_user,p.oid,'EXECUTE WITH GRANT OPTION'))
             AND NOT EXISTS (
                 SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                 WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
                 AND CASE WHEN c.relkind IN ('r','p','v','m','f') THEN
                     has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                     OR has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
                 WHEN c.relkind='S' THEN
                     has_sequence_privilege(current_user,c.oid,'USAGE,SELECT,UPDATE')
                 ELSE false END)
             AND NOT EXISTS (
                 SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                 WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
                 AND NOT (n.nspname='identity'
                     AND p.proname='prune_delivered_cache_invalidations' AND p.pronargs=0)
                 AND has_function_privilege(current_user,p.oid,'EXECUTE'))",
        )
        .fetch_one(&pool)
        .await;
        if !matches!(allowed, Ok(true)) {
            pool.close().await;
            return Err(CatalogError::WrongIdentity);
        }
        Ok(Self(pool))
    }

    pub fn pool(&self) -> &PgPool {
        &self.0
    }
}

/// Dedicated offline issuance identity; no direct access to secret tables.
pub struct IssuerCatalogPool(PgPool);

impl IssuerCatalogPool {
    pub async fn connect(url: &str) -> Result<Self, CatalogError> {
        Ok(Self(
            connect_checked(url, PoolConfig::new(1)?, "rsuite_catalog_issuer").await?,
        ))
    }

    pub fn pool(&self) -> &PgPool {
        &self.0
    }
}

/// Separate authority for administrative grants, without session issuance.
pub struct GrantorCatalogPool(PgPool);

impl GrantorCatalogPool {
    pub async fn connect(url: &str) -> Result<Self, CatalogError> {
        Ok(Self(
            connect_checked(url, PoolConfig::new(1)?, "rsuite_catalog_grantor").await?,
        ))
    }

    pub fn pool(&self) -> &PgPool {
        &self.0
    }
}

async fn connect_checked(
    url: &str,
    config: PoolConfig,
    role: &str,
) -> Result<PgPool, CatalogError> {
    let pool = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect(url)
        .await
        .map_err(|_| CatalogError::Connection)?;
    validate_catalog_identity(pool, role).await
}

async fn validate_catalog_identity(pool: PgPool, role: &str) -> Result<PgPool, CatalogError> {
    // NOINHERIT is not enough: a membership can still permit SET ROLE.
    // The catalog owner may migrate; the runtime must never own objects
    // or hold database/schema DDL privileges. Treat any drift as denial.
    let allowed: Result<bool, _> = sqlx::query_scalar(
        "SELECT current_database() = 'r_suite_shared' AND current_user = $1
         AND session_user = current_user AND rolcanlogin
         AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
         AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=pg_roles.oid)
         AND EXISTS (SELECT 1 FROM pg_database d WHERE d.datname=current_database()
                     AND pg_get_userbyid(d.datdba)='rsuite_catalog_owner')
         AND (NOT $2::boolean OR (
             NOT has_database_privilege(current_user,current_database(),
                                        'CREATE,TEMP,CONNECT WITH GRANT OPTION')
             AND NOT EXISTS (
                 SELECT 1 FROM pg_namespace n
                 WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                 AND (n.nspowner=pg_roles.oid OR has_schema_privilege(
                      current_user,n.oid,'CREATE,USAGE WITH GRANT OPTION')))
             AND NOT EXISTS (
                 SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                 WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                 AND c.relowner=pg_roles.oid)))
         FROM pg_roles WHERE rolname = current_user",
    )
    .bind(role)
    .bind(role != "rsuite_catalog_owner")
    .fetch_one(&pool)
    .await;
    if !matches!(allowed, Ok(true)) {
        pool.close().await;
        return Err(CatalogError::WrongIdentity);
    }
    Ok(pool)
}

/// Run separately from the API with the restricted catalog owner identity.
pub async fn migrate_shared(url: &str) -> Result<(), CatalogError> {
    let pool = connect_checked(url, PoolConfig::new(1)?, "rsuite_catalog_owner").await?;
    let result = MIGRATOR
        .run(&pool)
        .await
        .map_err(|_| CatalogError::Migration);
    pool.close().await;
    result
}

pub mod outbox_access;
pub mod provisioning;

pub mod router;

pub mod secrets;
pub mod worker;

pub mod schemas;

pub mod application_access;

pub mod subscriptions;

pub mod licenses;

#[cfg(test)]
mod maintenance_transport_contract {
    use super::*;

    #[test]
    fn maintenance_transport_requires_verified_tls_or_explicit_loopback() {
        let options = |host: &str, mode: &str, transport| {
            maintenance_options(
                &format!("postgres://rsuite_catalog_maintenance:fixture@{host}/r_suite_shared?sslmode={mode}"),
                transport,
            )
        };
        let tls = MaintenanceTransport::VerifiedTls;
        let dev = MaintenanceTransport::DevelopmentLoopback;
        assert!(options("db.example.test", "verify-full", tls).is_ok());
        for mode in ["disable", "allow", "prefer", "require", "verify-ca"] {
            assert!(options("db.example.test", mode, tls).is_err());
            assert!(options("127.0.0.1", mode, tls).is_err());
        }
        assert!(options("127.0.0.1", "disable", dev).is_ok());
        assert!(options("[::1]", "disable", dev).is_ok());
        assert!(options("localhost", "disable", dev).is_err());
        assert!(options("192.0.2.1", "disable", dev).is_err());
        assert!(options("127.0.0.1", "prefer", dev).is_err());
        assert!(options("%2Ftmp", "verify-full", tls).is_err());
        assert!(options("%2Ftmp", "disable", dev).is_err());
    }
}
