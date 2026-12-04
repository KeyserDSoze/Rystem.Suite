//! PostgreSQL shared catalog. Organization routing and domain repositories are separate features.

use sqlx::{postgres::PgPoolOptions, PgPool};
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

pub mod provisioning;

pub mod router;

pub mod secrets;
pub mod worker;

pub mod schemas;

pub mod application_access;

pub mod subscriptions;

pub mod licenses;
