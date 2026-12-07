//! Offline one-shot retention command. Dedicated retention-only login, never catalog owner.
use r_suite_postgres::{MaintenanceCatalogPool, MaintenanceTransport};
use std::{env, fs, io::Read, path::Path, process::ExitCode, time::Duration};

const MAX_URL_BYTES: usize = 4096;
const DEADLINE: Duration = Duration::from_secs(20);

#[tokio::main]
async fn main() -> ExitCode {
    if env::args_os().len() != 1 {
        eprintln!("Cache maintenance configuration or operation failed.");
        return ExitCode::FAILURE;
    }
    match tokio::time::timeout(DEADLINE, run()).await {
        Ok(Ok(count)) => {
            println!("cache invalidations pruned: {count}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Cache maintenance configuration or operation failed.");
            ExitCode::FAILURE
        }
    }
}

fn read_url(path: &Path) -> Result<String, ()> {
    let metadata = fs::metadata(path).map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > MAX_URL_BYTES as u64 {
        return Err(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(());
        }
    }
    let mut value = String::new();
    fs::File::open(path)
        .map_err(|_| ())?
        .take((MAX_URL_BYTES + 1) as u64)
        .read_to_string(&mut value)
        .map_err(|_| ())?;
    if value.len() > MAX_URL_BYTES {
        return Err(());
    }
    let url = value.strip_suffix('\n').unwrap_or(&value);
    let url = url.strip_suffix('\r').unwrap_or(url);
    if url.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(());
    }
    Ok(url.to_owned())
}

async fn run() -> Result<i64, ()> {
    let path = env::var_os("R_SUITE_CACHE_MAINTENANCE_URL_FILE").ok_or(())?;
    // The secret path is trusted local deployment configuration, not request input.
    let url = read_url(Path::new(&path))?;
    let transport = match env::var("R_SUITE_CACHE_MAINTENANCE_MODE").as_deref() {
        Ok("tls") | Err(env::VarError::NotPresent) => MaintenanceTransport::VerifiedTls,
        Ok("development") => MaintenanceTransport::DevelopmentLoopback,
        _ => return Err(()),
    };
    let maintenance = MaintenanceCatalogPool::connect(&url, transport)
        .await
        .map_err(|_| ())?;
    let mut tx = maintenance.pool().begin().await.map_err(|_| ())?;
    sqlx::query("SET LOCAL statement_timeout = '5s'")
        .execute(&mut *tx)
        .await
        .map_err(|_| ())?;
    let count: i64 = sqlx::query_scalar("SELECT identity.prune_delivered_cache_invalidations()")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| ())?;
    if !(0..=1000).contains(&count) {
        return Err(());
    }
    tx.commit().await.map_err(|_| ())?;
    maintenance.pool().close().await;
    Ok(count)
}
