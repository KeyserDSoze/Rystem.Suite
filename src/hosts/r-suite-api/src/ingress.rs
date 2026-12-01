//! Explicit proxy boundary for an authenticated ingress hop.
//!
//! Only the explicit development-proxy-mtls executable mode enables this adapter. An IP allowlist
//! alone does not authenticate a peer; the composition root must authenticate
//! and isolate the proxy hop before using this adapter.

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Json, Router,
};
use serde_json::json;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

const FORWARDED_FOR: &str = "x-forwarded-for";
const FORWARDED_PROTO: &str = "x-forwarded-proto";
const MAX_PEERS: usize = 32;

/// Preserves the transport peer separately from the normalized client source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyPeer(pub SocketAddr);

/// One trusted hop, not a multi-hop chain parser. Exact canonical peer
/// addresses only, no wildcard or implicit trust of private networks.
#[derive(Clone)]
pub struct TrustedIngress {
    peers: Arc<[IpAddr]>,
}

impl TrustedIngress {
    pub fn new(peers: Vec<IpAddr>) -> io::Result<Self> {
        if peers.is_empty() || peers.len() > MAX_PEERS {
            return Err(invalid());
        }
        let mut canonical = Vec::with_capacity(peers.len());
        for peer in peers {
            let peer = peer.to_canonical();
            if !usable(peer) || canonical.contains(&peer) {
                return Err(invalid());
            }
            canonical.push(peer);
        }
        Ok(Self {
            peers: canonical.into(),
        })
    }

    /// The caller must guarantee an authenticated, isolated single proxy hop
    /// that overwrites these fields and strips all other forwarding metadata.
    /// Apply once, outside the existing browser Host/Origin/CSRF boundary.
    /// This does not enable any executable mode or establish TLS by itself.
    pub fn wrap(self, router: Router) -> Router {
        router.layer(middleware::from_fn_with_state(self, boundary))
    }

    fn resolve(&self, request: &Request) -> Result<(SocketAddr, IpAddr), StatusCode> {
        let peer = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .ok_or(StatusCode::FORBIDDEN)?
            .0;
        if !self.peers.contains(&peer.ip().to_canonical()) {
            return Err(StatusCode::FORBIDDEN);
        }
        let headers = request.headers();
        if headers.keys().any(|name| {
            let name = name.as_str();
            name == "forwarded"
                || name == "x-real-ip"
                || (name.starts_with("x-forwarded-")
                    && name != FORWARDED_FOR
                    && name != FORWARDED_PROTO)
        }) {
            return Err(StatusCode::BAD_REQUEST);
        }
        // Never interpret forwarding assertions nominated as hop-by-hop
        // fields by an intermediary or client.
        for value in headers.get_all(header::CONNECTION) {
            let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            if value.split(',').any(|part| {
                let part = part.trim();
                part.eq_ignore_ascii_case(FORWARDED_FOR)
                    || part.eq_ignore_ascii_case(FORWARDED_PROTO)
            }) {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        if single(headers, FORWARDED_PROTO)? != "https" {
            return Err(StatusCode::BAD_REQUEST);
        }
        let raw = single(headers, FORWARDED_FOR)?;
        if raw.is_empty() || raw.len() > 45 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let client = raw
            .parse::<IpAddr>()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .to_canonical();
        if !usable(client) {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok((peer, client))
    }
}

fn usable(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(address) if address.is_broadcast())
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid trusted ingress configuration",
    )
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, StatusCode> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().ok_or(StatusCode::BAD_REQUEST)?;
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    value.to_str().map_err(|_| StatusCode::BAD_REQUEST)
}

async fn boundary(
    State(policy): State<TrustedIngress>,
    mut request: Request,
    next: Next,
) -> Response {
    let mut response = match policy.resolve(&request) {
        Ok((peer, client)) => {
            request.headers_mut().remove(FORWARDED_FOR);
            request.headers_mut().remove(FORWARDED_PROTO);
            request.extensions_mut().insert(ProxyPeer(peer));
            // Existing TrustedSource normalization and distributed rate limits
            // now receive the verified hop's client assertion, never its port.
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(client, 0)));
            next.run(request).await
        }
        Err(status) => (status, Json(json!({"error":"invalid_ingress"}))).into_response(),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
