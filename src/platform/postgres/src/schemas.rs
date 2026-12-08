//! One database per organization, versioned schemas per application.

use crate::provisioning::DatabaseNames;
use base64::{engine::general_purpose::STANDARD, Engine};
use r_i_domain::OrganizationId;
use ring::digest;
use sqlx::{
    postgres::PgConnectOptions, ConnectOptions, Connection, PgConnection, PgPool, Postgres,
    Transaction,
};
use std::time::Duration;

pub const APP_SCHEMAS: [&str; 4] = ["identity", "mail", "drive", "connect"];
pub const BASELINE_VERSION: i32 = 1;

pub const CURRENT_VERSION: i32 = 3;

#[derive(Clone, Copy)]
struct Migration {
    application: &'static str,
    version: i32,
    sql: &'static str,
}

const MIGRATIONS: [Migration; 7] = [
    Migration {
        application: "identity",
        version: 1,
        sql: include_str!("../organization-migrations/identity/0001_schema.sql"),
    },
    Migration {
        application: "mail",
        version: 1,
        sql: include_str!("../organization-migrations/mail/0001_schema.sql"),
    },
    Migration {
        application: "drive",
        version: 1,
        sql: include_str!("../organization-migrations/drive/0001_schema.sql"),
    },
    Migration {
        application: "connect",
        version: 1,
        sql: include_str!("../organization-migrations/connect/0001_schema.sql"),
    },
    Migration {
        application: "identity",
        version: 2,
        sql: include_str!("../organization-migrations/identity/0002_settings.sql"),
    },
    Migration {
        application: "mail",
        version: 2,
        sql: include_str!("../organization-migrations/mail/0002_settings.sql"),
    },
    Migration {
        application: "identity",
        version: 3,
        sql: include_str!("../organization-migrations/identity/0003_outbox.sql"),
    },
];

/// The reviewed release manifest is compiled in; no runtime-supplied SQL.
pub struct MigrationRegistry {
    migrations: &'static [Migration],
}

impl MigrationRegistry {
    pub fn builtin() -> Self {
        Self {
            migrations: &MIGRATIONS,
        }
    }

    pub fn latest(&self, application: &str) -> Option<i32> {
        self.migrations
            .iter()
            .filter(|m| m.application == application)
            .map(|m| m.version)
            .max()
    }

    fn validate(&self) -> Result<(), SchemaError> {
        let mut versions = std::collections::BTreeMap::new();
        for migration in self.migrations {
            if !APP_SCHEMAS.contains(&migration.application) || migration.sql.trim().is_empty() {
                return Err(SchemaError::InvalidConfiguration);
            }
            let previous = versions.entry(migration.application).or_insert(0);
            if migration.version != *previous + 1 {
                return Err(SchemaError::InvalidConfiguration);
            }
            *previous = migration.version;
        }
        if versions.len() != APP_SCHEMAS.len() {
            return Err(SchemaError::InvalidConfiguration);
        }
        Ok(())
    }
}

fn checksum(script: &str) -> String {
    STANDARD.encode(digest::digest(&digest::SHA256, script.as_bytes()).as_ref())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaError {
    CatalogUnavailable,
    NotEligible,
    IdentityMismatch,
    MigrationFailed,
    ChecksumMismatch,
    UnknownMigration,
    InvalidHistory,
    IncompatibleRelease,
    InvalidConfiguration,
}

/// Only trusted migrator connections can use this; all release DDL and
/// ledger rows commit together in the organization database.
pub(crate) async fn apply_release(
    tx: &mut Transaction<'_, Postgres>,
    id: OrganizationId,
) -> Result<(), SchemaError> {
    let names = DatabaseNames::new(id);
    let valid: bool = sqlx::query_scalar(
        "SELECT current_database()=$1 AND current_user='rsuite_provisioner'
         AND session_user=current_user
         AND EXISTS (SELECT 1 FROM pg_database WHERE datname=current_database()
                     AND pg_get_userbyid(datdba)=current_user)
         AND EXISTS (SELECT 1 FROM r_suite.organization_identity
                     WHERE singleton AND organization_id=$2::uuid)",
    )
    .bind(names.database())
    .bind(id.to_string())
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| SchemaError::IdentityMismatch)?;
    if !valid {
        return Err(SchemaError::IdentityMismatch);
    }
    for ddl in [
        "SET LOCAL lock_timeout='5s'",
        "SET LOCAL statement_timeout='15s'",
        "CREATE TABLE IF NOT EXISTS r_suite.schema_migrations (
            application text NOT NULL, version integer NOT NULL CHECK(version>0),
            checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY(application,version))",
        "REVOKE ALL ON r_suite.schema_migrations FROM PUBLIC",
    ] {
        sqlx::query(ddl)
            .execute(&mut **tx)
            .await
            .map_err(|_| SchemaError::MigrationFailed)?;
    }
    let registry = MigrationRegistry::builtin();
    registry.validate()?;
    // Validate the full installed history before running any DDL. Unknown
    // versions are not downgraded and missing predecessors are never invented.
    let rows: Vec<(String, i32, String)> = sqlx::query_as(
        "SELECT application,version,checksum FROM r_suite.schema_migrations ORDER BY application,version",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| SchemaError::MigrationFailed)?;
    let mut installed = std::collections::BTreeMap::new();
    for (app, version, stored) in rows {
        let migration = registry
            .migrations
            .iter()
            .find(|m| m.application == app && m.version == version)
            .ok_or(SchemaError::UnknownMigration)?;
        if checksum(migration.sql) != stored {
            return Err(SchemaError::ChecksumMismatch);
        }
        let previous = installed.entry(migration.application).or_insert(0);
        if version != *previous + 1 {
            return Err(SchemaError::InvalidHistory);
        }
        *previous = version;
    }
    for migration in registry.migrations {
        let previous = installed.entry(migration.application).or_insert(0);
        if migration.version > *previous {
            sqlx::raw_sql(migration.sql)
                .execute(&mut **tx)
                .await
                .map_err(|_| SchemaError::MigrationFailed)?;
            sqlx::query("INSERT INTO r_suite.schema_migrations(application,version,checksum) VALUES($1,$2,$3)")
                .bind(migration.application)
                .bind(migration.version)
                .bind(checksum(migration.sql))
                .execute(&mut **tx)
                .await
                .map_err(|_| SchemaError::MigrationFailed)?;
            *previous = migration.version;
        }
    }
    for application in APP_SCHEMAS {
        let private: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_namespace n WHERE nspname=$1
             AND pg_get_userbyid(nspowner)=current_user
             AND NOT EXISTS (SELECT 1 FROM aclexplode(COALESCE(nspacl,acldefault('n',nspowner))) WHERE grantee=0)
             AND NOT has_schema_privilege($2,n.oid,'CREATE')
             AND NOT has_schema_privilege($2,n.oid,'USAGE'))",
        )
        .bind(application)
        .bind(names.runtime_role())
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| SchemaError::MigrationFailed)?;
        if !private {
            return Err(SchemaError::IdentityMismatch);
        }
    }
    Ok(())
}

pub struct SchemaFleet {
    catalog: PgPool,
    cluster: PgConnectOptions,
}

impl SchemaFleet {
    pub fn new(catalog: PgPool, cluster: PgConnectOptions) -> Self {
        Self {
            catalog,
            cluster: cluster.disable_statement_logging(),
        }
    }

    /// The catalog row lock coordinates with provisioning. A failed
    /// migration blocks new routing and is retryable without destroying data.
    pub async fn upgrade(&self, id: OrganizationId) -> Result<(), SchemaError> {
        let mut tx = self
            .catalog
            .begin()
            .await
            .map_err(|_| SchemaError::CatalogUnavailable)?;
        // One fleet migration at a time across invocations sharing this catalog.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(0x5253554954450002_i64)
            .execute(&mut *tx)
            .await
            .map_err(|_| SchemaError::CatalogUnavailable)?;
        let eligible: Option<(bool, i32)> = sqlx::query_as(
            "SELECT provisioning_state='ready' AND lifecycle_state<>'archived',schema_version
             FROM identity.organizations WHERE id=$1::uuid FOR UPDATE",
        )
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| SchemaError::CatalogUnavailable)?;
        let Some((true, version)) = eligible else {
            return Err(SchemaError::NotEligible);
        };
        if version > CURRENT_VERSION {
            return Err(SchemaError::IncompatibleRelease);
        }
        let result = self.apply(id).await;
        let outcome = if result.is_ok() { "ready" } else { "failed" };
        sqlx::query(
            "UPDATE identity.organizations SET schema_version=CASE WHEN $2='ready' THEN $3 ELSE schema_version END,
             schema_last_result=$2,updated_at=now() WHERE id=$1::uuid",
        )
        .bind(id.to_string())
        .bind(outcome)
        .bind(CURRENT_VERSION)
        .execute(&mut *tx)
        .await
        .map_err(|_| SchemaError::CatalogUnavailable)?;
        sqlx::query(
            "INSERT INTO identity.schema_upgrade_attempts(organization_id,target_version,outcome)
             VALUES($1::uuid,$2,$3)",
        )
        .bind(id.to_string())
        .bind(CURRENT_VERSION)
        .bind(outcome)
        .execute(&mut *tx)
        .await
        .map_err(|_| SchemaError::CatalogUnavailable)?;
        tx.commit()
            .await
            .map_err(|_| SchemaError::CatalogUnavailable)?;
        result
    }

    async fn apply(&self, id: OrganizationId) -> Result<(), SchemaError> {
        let names = DatabaseNames::new(id);
        let options = self.cluster.clone().database(names.database());
        let mut conn =
            tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
                .await
                .map_err(|_| SchemaError::MigrationFailed)?
                .map_err(|_| SchemaError::MigrationFailed)?;
        let mut tx = conn
            .begin()
            .await
            .map_err(|_| SchemaError::MigrationFailed)?;
        apply_release(&mut tx, id).await?;
        tx.commit()
            .await
            .map_err(|_| SchemaError::MigrationFailed)?;
        Ok(())
    }

    /// Keyset pagination, sequential upgrades (one in flight per invocation).
    /// Individual failures do not abort the page. Retry by scanning again.
    pub async fn upgrade_page(
        &self,
        after: Option<OrganizationId>,
        limit: u32,
    ) -> Result<Vec<(OrganizationId, Result<(), SchemaError>)>, SchemaError> {
        if !(1..=64).contains(&limit) {
            return Err(SchemaError::InvalidConfiguration);
        }
        let ids: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT uuid_send(id) FROM identity.organizations WHERE provisioning_state='ready'
             AND lifecycle_state<>'archived' AND ($1::uuid IS NULL OR id>$1::uuid)
             ORDER BY id LIMIT $2",
        )
        .bind(after.map(|id| id.to_string()))
        .bind(i64::from(limit))
        .fetch_all(&self.catalog)
        .await
        .map_err(|_| SchemaError::CatalogUnavailable)?;
        let mut outcomes = Vec::with_capacity(ids.len());
        for bytes in ids {
            let id = OrganizationId::from_bytes(
                bytes
                    .try_into()
                    .map_err(|_| SchemaError::IdentityMismatch)?,
            )
            .map_err(|_| SchemaError::IdentityMismatch)?;
            outcomes.push((id, self.upgrade(id).await));
        }
        Ok(outcomes)
    }
}
