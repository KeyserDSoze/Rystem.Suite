//! Trusted worker adapter for non-security organization display cache only.
use r_suite_cache::data::{CacheApplication, CacheKey, CacheScope, DataCache};
use r_suite_postgres::WorkerCatalogPool;
use sqlx::PgPool;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchOutcome {
    Idle,
    Delivered,
    RetryScheduled,
    LostLease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchError {
    CatalogUnavailable,
    InvalidEvent,
}

type ClaimedRow = (i64, i64, Vec<u8>, String, String, Vec<u8>);

fn event_key(row: &ClaimedRow) -> Result<CacheKey, DispatchError> {
    let (id, generation, org, application, namespace, resource) = row;
    if *id <= 0
        || *generation <= 0
        || application != "identity"
        || namespace != "organization-summary"
        || org != resource
    {
        return Err(DispatchError::InvalidEvent);
    }
    let bytes: [u8; 16] = org
        .as_slice()
        .try_into()
        .map_err(|_| DispatchError::InvalidEvent)?;
    let scope = CacheScope::new(bytes, CacheApplication::Identity)
        .map_err(|_| DispatchError::InvalidEvent)?;
    CacheKey::new(scope, namespace, bytes).map_err(|_| DispatchError::InvalidEvent)
}

/// One event per tick. The caller owns scheduling and connection lifecycle.
/// Do not construct from an ordinary runtime catalog or security Valkey.
pub struct CacheDispatcher {
    pool: PgPool,
    cache: DataCache,
}

impl CacheDispatcher {
    pub fn new(catalog: &WorkerCatalogPool, cache: DataCache) -> Self {
        Self {
            pool: catalog.pool().clone(),
            cache,
        }
    }

    pub async fn tick(&self) -> Result<DispatchOutcome, DispatchError> {
        // An implicit transaction commits the claim before external I/O.
        let row: Option<ClaimedRow> = sqlx::query_as(
            "SELECT event_id,generation,uuid_send(organization_id),
                    application,namespace,uuid_send(resource_id)
             FROM identity.claim_cache_invalidation()",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| DispatchError::CatalogUnavailable)?;
        let Some(row) = row else {
            return Ok(DispatchOutcome::Idle);
        };
        // Invalid persisted data never produces an arbitrary delete or ack.
        let key = event_key(&row)?;
        let success = self.cache.invalidate(&key).await.is_ok();
        let finished: bool =
            sqlx::query_scalar("SELECT identity.finish_cache_invalidation($1,$2,$3)")
                .bind(row.0)
                .bind(row.1)
                .bind(success)
                .fetch_one(&self.pool)
                .await
                .map_err(|_| DispatchError::CatalogUnavailable)?;
        Ok(if !finished {
            DispatchOutcome::LostLease
        } else if success {
            DispatchOutcome::Delivered
        } else {
            DispatchOutcome::RetryScheduled
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> ClaimedRow {
        (
            1,
            1,
            vec![1; 16],
            "identity".into(),
            "organization-summary".into(),
            vec![1; 16],
        )
    }

    #[test]
    fn exact_event_address_only() {
        assert_eq!(
            event_key(&row()).unwrap().as_str(),
            "rsuite:data:v1:01010101010101010101010101010101:identity:organization-summary:01010101010101010101010101010101"
        );
        let mut bad = row();
        bad.0 = 0;
        assert!(event_key(&bad).is_err());
        let mut bad = row();
        bad.1 = 0;
        assert!(event_key(&bad).is_err());
        let mut bad = row();
        bad.3 = "mail".into();
        assert!(event_key(&bad).is_err());
        let mut bad = row();
        bad.4 = "other".into();
        assert!(event_key(&bad).is_err());
        let mut bad = row();
        bad.5 = vec![2; 16];
        assert!(event_key(&bad).is_err());
        let mut bad = row();
        bad.2 = vec![0; 16];
        bad.5 = bad.2.clone();
        assert!(event_key(&bad).is_err());
        let mut bad = row();
        bad.2 = vec![1; 15];
        bad.5 = bad.2.clone();
        assert!(event_key(&bad).is_err());
    }
}
