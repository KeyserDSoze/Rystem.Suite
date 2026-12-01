use r_suite_api::{app, identity::IdentityConfig, Config, Readiness};
use std::{env, io};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> io::Result<()> {
    let bind = match env::var("R_SUITE_BIND") {
        Ok(value) => Some(value),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "R_SUITE_BIND must be valid Unicode",
            ));
        }
    };
    let config = Config::parse(bind.as_deref())?;
    let readiness = Readiness::new(false);
    let mode = match env::var("R_SUITE_IDENTITY_MODE") {
        Ok(value) => Some(value),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid identity mode",
            ));
        }
    };
    let router = match IdentityConfig::parse(mode.as_deref(), config.bind)? {
        Some(identity) => identity.load().await?.router(readiness.clone()),
        None => app(readiness.clone()),
    };
    let listener = TcpListener::bind(config.bind).await?;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let shutdown_readiness = readiness.clone();
    let shutdown = async move {
        #[cfg(unix)]
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                if let Err(error) = result {
                    eprintln!("shutdown signal error: {error}");
                }
            }
            _ = terminate.recv() => {}
        }
        #[cfg(not(unix))]
        if let Err(error) = tokio::signal::ctrl_c().await {
            eprintln!("shutdown signal error: {error}");
        }
        shutdown_readiness.set(false);
    };
    readiness.set(true);
    println!("R-Suite API listening on {}", config.bind);
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
