use r_suite_api::tls::HttpsConfig;

#[test]
fn https_requires_loopback_and_exact_local_origin() {
    let bind = "127.0.0.1:18443".parse().unwrap();
    assert!(HttpsConfig::validate(bind, "https://localhost:18443").is_ok());
    for origin in [
        "http://localhost:18443",
        "https://localhost:18444",
        "https://localhost:18443/",
        "https://other.example:18443",
    ] {
        assert!(HttpsConfig::validate(bind, origin).is_err());
    }
    assert!(
        HttpsConfig::validate("0.0.0.0:18443".parse().unwrap(), "https://localhost:18443",)
            .is_err()
    );
}

#[test]
fn malformed_certificate_and_key_are_rejected() {
    assert!(HttpsConfig::server_config(vec![1, 2, 3], vec![4, 5, 6]).is_err());
}

#[test]
fn proxy_mtls_requires_explicit_loopback_and_valid_trust_material() {
    use r_suite_api::tls::ProxyHttpsConfig;
    let bind = "127.0.0.1:18443".parse().unwrap();
    assert!(ProxyHttpsConfig::validate(
        bind,
        "https://identity.example.test",
        vec!["127.0.0.1".parse().unwrap()]
    )
    .is_ok());
    assert!(ProxyHttpsConfig::validate(
        bind,
        "http://identity.example.test",
        vec!["127.0.0.1".parse().unwrap()]
    )
    .is_err());
    assert!(ProxyHttpsConfig::validate(
        bind,
        "https://identity.example.test",
        vec!["10.0.0.1".parse().unwrap()]
    )
    .is_err());
    assert!(ProxyHttpsConfig::validate(bind, "https://identity.example.test", vec![]).is_err());
    assert!(ProxyHttpsConfig::validate(
        "0.0.0.0:18443".parse().unwrap(),
        "https://identity.example.test",
        vec!["127.0.0.1".parse().unwrap()]
    )
    .is_err());
    assert!(ProxyHttpsConfig::server_config(vec![1], vec![2], vec![3], vec![4]).is_err());
}
