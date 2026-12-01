use r_suite_postgres::migrate_shared;
use std::{env, process::ExitCode};

#[tokio::main]
async fn main() -> ExitCode {
    let Ok(url) = env::var("R_SUITE_MIGRATION_URL") else {
        eprintln!("R_SUITE_MIGRATION_URL is required");
        return ExitCode::FAILURE;
    };
    match migrate_shared(&url).await {
        Ok(()) => {
            println!("Shared catalog migrations applied");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
