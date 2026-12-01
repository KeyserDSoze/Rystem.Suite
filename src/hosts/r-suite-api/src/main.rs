use r_suite_api::{
    app,
    identity::IdentityConfig,
    tls::{self, HttpsConfig, ProxyHttpsConfig},
    Config, Readiness,
};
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
    let mut proxy = None;
    let (router, tls_config) = if mode.as_deref() == Some("development-proxy-mtls") {
        let (origin, ingress, tls) = ProxyHttpsConfig::from_env(config.bind)?;
        let identity = IdentityConfig::parse(Some("development-loopback"), config.bind)?
            .ok_or_else(|| io::Error::other("identity configuration unavailable"))?;
        proxy = Some((ingress, tls));
        (
            identity.load().await?.web_router(readiness.clone(), origin),
            None,
        )
    } else if mode.as_deref() == Some("development-web-https") {
        let (origin, tls_config) = HttpsConfig::from_env(config.bind)?;
        let identity = IdentityConfig::parse(Some("development-loopback"), config.bind)?
            .ok_or_else(|| io::Error::other("identity configuration unavailable"))?;
        (
            identity.load().await?.web_router(readiness.clone(), origin),
            Some(tls_config),
        )
    } else {
        let router = match IdentityConfig::parse(mode.as_deref(), config.bind)? {
            Some(identity) => identity.load().await?.router(readiness.clone()),
            None => app(readiness.clone()),
        };
        (router, None)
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
    if let Some((ingress, tls_config)) = proxy {
        println!(
            "R-Suite development mTLS proxy hop listening on {}",
            config.bind
        );
        return tls::serve_proxy(listener, router, ingress, tls_config, shutdown).await;
    }
    if let Some(tls_config) = tls_config {
        println!("R-Suite development HTTPS listening on {}", config.bind);
        return tls::serve(listener, router, tls_config, shutdown).await;
    }
    println!("R-Suite API listening on {}", config.bind);
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
