//! Direct TLS development listener. HTTP/1.1 only, no proxy trust.
use crate::identity::web::WebOrigin;
use axum::{body::Body, extract::ConnectInfo, Router};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig,
};
use std::{
    env,
    fs::File,
    future::Future,
    io::{self, Read},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const MAX_FILE: u64 = 65_536;
const MAX_CONNECTIONS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

pub struct HttpsConfig;

impl HttpsConfig {
    pub fn validate(bind: SocketAddr, origin: &str) -> io::Result<WebOrigin> {
        if !bind.ip().is_loopback() || bind.port() == 0 {
            return Err(invalid());
        }
        let expected = if bind.port() == 443 {
            "https://localhost".to_owned()
        } else {
            format!("https://localhost:{}", bind.port())
        };
        if origin != expected {
            return Err(invalid());
        }
        WebOrigin::parse(origin)
    }

    /// DER leaf certificate and PKCS#8 private key. The TLS stack checks
    /// that the key matches the certificate. Clients must verify trust/name.
    pub fn server_config(cert: Vec<u8>, key: Vec<u8>) -> io::Result<Arc<ServerConfig>> {
        if cert.is_empty()
            || key.is_empty()
            || cert.len() as u64 > MAX_FILE
            || key.len() as u64 > MAX_FILE
        {
            return Err(invalid());
        }
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| invalid())?
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
                )
                .map_err(|_| invalid())?;
        // The current Host boundary is HTTP/1.1; do not negotiate HTTP/2.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.max_early_data_size = 0;
        Ok(Arc::new(config))
    }

    pub fn from_env(bind: SocketAddr) -> io::Result<(WebOrigin, Arc<ServerConfig>)> {
        let origin = env::var("R_SUITE_WEB_ORIGIN").map_err(|_| invalid())?;
        let origin = Self::validate(bind, &origin)?;
        let cert = read_file("R_SUITE_TLS_CERT_DER", false)?;
        let key = read_file("R_SUITE_TLS_KEY_DER", true)?;
        Ok((origin, Self::server_config(cert, key)?))
    }
}

fn read_file(variable: &str, private: bool) -> io::Result<Vec<u8>> {
    let path = env::var_os(variable).ok_or_else(invalid)?;
    let file = File::open(path).map_err(|_| invalid())?;
    let metadata = file.metadata().map_err(|_| invalid())?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_FILE {
        return Err(invalid());
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid());
        }
    }
    // Windows filesystem ACLs are the operator's responsibility.
    #[cfg(not(unix))]
    let _ = private;
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_FILE {
        return Err(invalid());
    }
    Ok(bytes)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid development HTTPS configuration",
    )
}

/// Accept at most MAX_CONNECTIONS live tasks, including handshakes. Stop
/// accepting on shutdown; finish in-flight connections within a bounded drain.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    config: Arc<ServerConfig>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(invalid());
    }
    let acceptor = TlsAcceptor::from(config);
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept(), if tasks.len() < MAX_CONNECTIONS => {
                let (stream, peer) = accepted?;
                let acceptor = acceptor.clone();
                let router = router.clone();
                tasks.spawn(connection(stream, peer, acceptor, router));
            }
        }
    }
    drop(listener);
    if tokio::time::timeout(DRAIN_TIMEOUT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    Ok(())
}

async fn connection(stream: TcpStream, peer: SocketAddr, acceptor: TlsAcceptor, router: Router) {
    let Ok(Ok(stream)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
    else {
        return;
    };
    let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
        let router = router.clone();
        let mut request = request.map(Body::new);
        request.extensions_mut().insert(ConnectInfo(peer));
        async move { router.oneshot(request).await }
    });
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(false)
        .max_buf_size(16_384)
        .max_headers(64)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5));
    // A total deadline also bounds slow request bodies and response writes.
    // Errors are deliberately not logged with request or certificate data.
    let _ = tokio::time::timeout(
        CONNECTION_TIMEOUT,
        builder.serve_connection(TokioIo::new(stream), service),
    )
    .await;
}
