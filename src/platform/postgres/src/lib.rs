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
    let allowed: Result<bool, _> = sqlx::query_scalar(
        "SELECT current_database() = 'r_suite_shared' AND current_user = $1          AND session_user = current_user          AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)          FROM pg_roles WHERE rolname = current_user",
    )
    .bind(role)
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
