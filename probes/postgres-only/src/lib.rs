use sqlx_core::migrate::{Migration, MigrationType, Migrator};
use std::borrow::Cow;

pub fn embedded() -> Migrator {
    Migrator {
        migrations: Cow::Owned(include!(concat!(env!("OUT_DIR"), "/embedded.rs"))),
        ..Migrator::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx_core::{migrate::MigrateError, query::query, query_scalar::query_scalar};
    use sqlx_postgres::{PgPoolOptions, Postgres};
    use std::path::Path;

    #[tokio::test]
    async fn embedded_matches_upstream_resolver() {
        let runtime = Migrator::new(Path::new("migrations")).await.unwrap();
        let embedded = embedded();
        assert_eq!(runtime.iter().count(), embedded.iter().count());
        for (a, b) in runtime.iter().zip(embedded.iter()) {
            assert_eq!(a.version, b.version);
            assert_eq!(a.description, b.description);
            assert_eq!(a.migration_type, b.migration_type);
            assert_eq!(a.sql, b.sql);
            assert_eq!(a.checksum, b.checksum);
            assert_eq!(a.no_tx, b.no_tx);
        }
        assert!(embedded.locking);
        assert!(!embedded.ignore_missing);
        assert!(!embedded.no_tx);
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL fixture"]
    async fn embedded_replays_catalog_ledger_and_rejects_drift() {
        let url = std::env::var("RSUITE_PROBE_DATABASE_URL").unwrap();
        let pool = PgPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
        let runtime = Migrator::new(Path::new("migrations")).await.unwrap();
        runtime.run(&pool).await.unwrap();
        let embedded = embedded();
        embedded.run(&pool).await.unwrap();
        let count = query_scalar::<Postgres, i64>("SELECT count(*) FROM _sqlx_migrations WHERE success")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(count as usize, embedded.iter().count());
        for migration in embedded.iter() {
            let checksum = query_scalar::<Postgres, Vec<u8>>("SELECT checksum FROM _sqlx_migrations WHERE version=$1")
                .bind(migration.version).fetch_one(&pool).await.unwrap();
            assert_eq!(checksum.as_slice(), migration.checksum.as_ref());
        }
        let first = embedded.iter().next().unwrap();
        query::<Postgres>("UPDATE _sqlx_migrations SET checksum=decode('00','hex') WHERE version=$1")
            .bind(first.version).execute(&pool).await.unwrap();
        assert!(matches!(embedded.run(&pool).await, Err(MigrateError::VersionMismatch(version)) if version == first.version));
        pool.close().await;
    }
}
