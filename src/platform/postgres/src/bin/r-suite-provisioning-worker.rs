use r_suite_postgres::{
    secrets::FileSecrets,
    subscriptions::{SubscriptionTick, SubscriptionWorker},
    worker::{ProvisioningWorker, RetryConfig, Tick},
    PoolConfig, WorkerCatalogPool,
};
use sqlx::postgres::PgConnectOptions;
use std::{env, path::PathBuf, process::ExitCode, str::FromStr, time::Duration};

#[tokio::main]
async fn main() -> ExitCode {
    if run().await.is_err() {
        eprintln!("Provisioning worker startup failed; check trusted configuration.");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn run() -> Result<(), ()> {
    let catalog_url = env::var("R_SUITE_WORKER_CATALOG_URL").map_err(|_| ())?;
    let cluster_url = env::var("R_SUITE_PROVISIONER_URL").map_err(|_| ())?;
    let root = PathBuf::from(env::var("R_SUITE_SECRET_DIR").map_err(|_| ())?);
    let create = match env::var("R_SUITE_SECRET_MODE").as_deref() {
        Ok("create") => true,
        Ok("read-only") | Err(env::VarError::NotPresent) => false,
        _ => return Err(()),
    };
    let secrets = FileSecrets::new(root, create).map_err(|_| ())?;
    let catalog = WorkerCatalogPool::connect(&catalog_url, PoolConfig::new(4).map_err(|_| ())?)
        .await
        .map_err(|_| ())?;
    let cluster = PgConnectOptions::from_str(&cluster_url).map_err(|_| ())?;
    let worker = ProvisioningWorker::new(
        catalog.pool().clone(),
        cluster.clone(),
        secrets.clone(),
        RetryConfig::new(5, 300).map_err(|_| ())?,
    );
    let subscriptions = SubscriptionWorker::new(
        catalog.pool().clone(),
        cluster,
        secrets,
        RetryConfig::new(5, 300).map_err(|_| ())?,
    );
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
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = tokio::time::sleep(delay) => {},
        }
        delay = match worker.tick().await {
            Ok(Tick::Ready(id)) => {
                println!("provisioning ready: {id}");
                Duration::from_secs(1)
            }
            Ok(Tick::Retry(id)) => {
                println!("provisioning retry scheduled: {id}");
                Duration::from_secs(1)
            }
            Ok(Tick::Idle | Tick::Busy) => Duration::from_secs(2),
            Err(_) => {
                eprintln!("provisioning reconciliation unavailable");
                Duration::from_secs(5)
            }
        };
        match subscriptions.tick().await {
            Ok(SubscriptionTick::Activated(id, app)) => {
                println!("subscription ready: {id} {}", app.schema());
            }
            Ok(SubscriptionTick::Retry(id, app)) => {
                println!("subscription retry scheduled: {id} {}", app.schema());
            }
            Ok(SubscriptionTick::Idle | SubscriptionTick::Busy) => {}
            Err(_) => eprintln!("subscription reconciliation unavailable"),
        }
    }
    catalog.pool().close().await;
    Ok(())
}
