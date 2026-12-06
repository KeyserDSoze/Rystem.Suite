//! Standalone non-security cache invalidation worker. No HTTP listener.
use r_i_infrastructure::cache_dispatch::{CacheDispatcher, DispatchOutcome};
use r_suite_cache::data::{DataCache, DataCacheError};
use r_suite_postgres::{PoolConfig, WorkerCatalogPool};
use std::{env, process::ExitCode, time::Duration};

const RETRY_DELAY: Duration = Duration::from_secs(5);
const IDLE_DELAY: Duration = Duration::from_secs(1);
const BUSY_DELAY: Duration = Duration::from_millis(100);
const CATALOG_DEADLINE: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() -> ExitCode {
    if run().await.is_err() {
        eprintln!("Cache worker startup or configuration failed.");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn run() -> Result<(), ()> {
    let catalog_url = env::var("R_SUITE_CACHE_WORKER_CATALOG_URL").map_err(|_| ())?;
    let cache_url = env::var("R_SUITE_CACHE_WORKER_VALKEY_URL").map_err(|_| ())?;
    let plaintext = match env::var("R_SUITE_CACHE_WORKER_MODE").as_deref() {
        Ok("development") => true,
        Ok("tls") | Err(env::VarError::NotPresent) => false,
        _ => return Err(()),
    };
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| ())?;
    let shutdown = async move {
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    };
    tokio::pin!(shutdown);
    let config = PoolConfig::new(1).map_err(|_| ())?;
    let catalog = tokio::time::timeout(
        CATALOG_DEADLINE,
        WorkerCatalogPool::connect(&catalog_url, config),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    let mut dispatcher = None;
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = tokio::time::sleep(delay) => {},
        }
        if dispatcher.is_none() {
            match DataCache::connect(&cache_url, plaintext).await {
                Ok(cache) => dispatcher = Some(CacheDispatcher::new(&catalog, cache)),
                Err(DataCacheError::InvalidConfiguration) => return Err(()),
                Err(DataCacheError::Unavailable) => {
                    eprintln!("Cache worker connection unavailable.");
                    delay = RETRY_DELAY;
                    continue;
                }
            }
        }
        // Do not start a new claim when shutdown was requested during connect.
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = std::future::ready(()) => {},
        }
        let Some(active) = dispatcher.as_ref() else {
            return Err(());
        };
        // Finish the active tick before shutdown. A deadline can leave an
        // ambiguous claim or acknowledgement; persisted leases permit replay.
        match tokio::time::timeout(CATALOG_DEADLINE, active.tick()).await {
            Ok(Ok(DispatchOutcome::Idle)) => delay = IDLE_DELAY,
            Ok(Ok(DispatchOutcome::Delivered)) => delay = BUSY_DELAY,
            Ok(Ok(DispatchOutcome::RetryScheduled | DispatchOutcome::LostLease)) => {
                dispatcher = None;
                delay = RETRY_DELAY;
                eprintln!("Cache worker delivery deferred.");
            }
            _ => {
                dispatcher = None;
                delay = RETRY_DELAY;
                eprintln!("Cache worker tick unavailable.");
            }
        }
    }
    drop(dispatcher);
    // SQLx may still be cleaning up an ambiguous operation after its deadline.
    let _ = tokio::time::timeout(CATALOG_DEADLINE, catalog.pool().close()).await;
    Ok(())
}
