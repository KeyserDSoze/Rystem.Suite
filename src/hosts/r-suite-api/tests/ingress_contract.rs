use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{Request, StatusCode},
    routing::get,
    Router,
};
use r_suite_api::ingress::TrustedIngress;
use std::net::SocketAddr;
use tower::ServiceExt;

#[test]
fn explicit_peer_allowlist_is_bounded_and_canonical() {
    assert!(TrustedIngress::new(vec![]).is_err());
    assert!(TrustedIngress::new(vec!["0.0.0.0".parse().unwrap()]).is_err());
    assert!(TrustedIngress::new(vec!["224.0.0.1".parse().unwrap()]).is_err());
    assert!(TrustedIngress::new(vec!["10.0.0.1".parse().unwrap(); 33]).is_err());
    assert!(TrustedIngress::new(vec![
        "10.0.0.1".parse().unwrap(),
        "::ffff:10.0.0.1".parse().unwrap()
    ])
    .is_err());
    assert!(TrustedIngress::new(vec!["10.0.0.1".parse().unwrap()]).is_ok());
}

async fn call(
    router: &Router,
    peer: Option<&str>,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut request = Request::builder().uri("/probe");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(Body::empty()).unwrap();
    if let Some(peer) = peer {
        request
            .extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    }
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn proxy_must_be_explicit_and_supply_one_clean_https_assertion() {
    let policy = TrustedIngress::new(vec!["10.0.0.1".parse().unwrap()]).unwrap();
    let router=policy.wrap(Router::new().route("/probe",get(
        |ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: axum::http::HeaderMap| async move {
            assert!(!headers.keys().any(|name|name.as_str()=="forwarded" || name.as_str()=="x-real-ip" || name.as_str().starts_with("x-forwarded-")));
            peer.to_string()
        }
    )));
    let good = [
        ("x-forwarded-for", "192.0.2.3"),
        ("x-forwarded-proto", "https"),
    ];
    let peer = Some("10.0.0.1:1234");
    assert_eq!(
        call(&router, peer, &good).await,
        (StatusCode::OK, "192.0.2.3:0".into())
    );
    assert_eq!(
        call(&router, Some("[::ffff:10.0.0.1]:1234"), &good).await.0,
        StatusCode::OK
    );
    for untrusted in [None, Some("10.0.0.2:1234")] {
        assert_eq!(
            call(&router, untrusted, &good).await.0,
            StatusCode::FORBIDDEN
        );
    }
    for bad in [
        vec![],
        vec![good[0]],
        vec![good[0], ("x-forwarded-proto", "http")],
        vec![("x-forwarded-for", "192.0.2.3, 10.0.0.2"), good[1]],
        vec![("x-forwarded-for", "192.0.2.3:1234"), good[1]],
        vec![("x-forwarded-for", "0.0.0.0"), good[1]],
        vec![("x-forwarded-for", "::"), good[1]],
        vec![("x-forwarded-for", "224.0.0.1"), good[1]],
        vec![good[0], good[0], good[1]],
        vec![good[0], good[1], good[1]],
        vec![good[0], good[1], ("forwarded", "for=192.0.2.3")],
        vec![good[0], good[1], ("x-forwarded-host", "evil.example")],
        vec![good[0], good[1], ("x-real-ip", "192.0.2.4")],
    ] {
        assert_eq!(call(&router, peer, &bad).await.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        call(
            &router,
            peer,
            &[("x-forwarded-for", "::ffff:192.0.2.3"), good[1]]
        )
        .await
        .1,
        "192.0.2.3:0"
    );
    assert_eq!(
        call(
            &router,
            peer,
            &[("x-forwarded-for", "2001:db8::1"), good[1]]
        )
        .await
        .1,
        "[2001:db8::1]:0"
    );
}
