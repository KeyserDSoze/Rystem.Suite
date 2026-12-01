use r_suite_postgres::{schemas::SchemaFleet, PoolConfig, WorkerCatalogPool};
use sqlx::postgres::PgConnectOptions;
use std::{env, process::ExitCode, str::FromStr};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) | Err(()) => {
            eprintln!("Organization schema upgrade incomplete; review catalog audit and retry.");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<bool, ()> {
    let catalog_url = env::var("R_SUITE_WORKER_CATALOG_URL").map_err(|_| ())?;
    let cluster_url = env::var("R_SUITE_PROVISIONER_URL").map_err(|_| ())?;
    let catalog = WorkerCatalogPool::connect(&catalog_url, PoolConfig::new(2).map_err(|_| ())?)
        .await
        .map_err(|_| ())?;
    let cluster = PgConnectOptions::from_str(&cluster_url).map_err(|_| ())?;
    let fleet = SchemaFleet::new(catalog.pool().clone(), cluster);
    let mut after = None;
    let mut success = true;
    loop {
        let page = fleet.upgrade_page(after, 32).await.map_err(|_| ())?;
        if page.is_empty() {
            break;
        }
        for (id, result) in page {
            if result.is_ok() {
                println!("organization schemas ready: {id}");
            } else {
                eprintln!("organization schema upgrade failed: {id}");
                success = false;
            }
            after = Some(id);
        }
    }
    catalog.pool().close().await;
    Ok(success)
}
