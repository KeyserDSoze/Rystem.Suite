use r_suite_cache::data::{CacheApplication, CacheKey, CachePayload, CacheScope, CacheTtl};

#[test]
fn keys_are_canonical_and_isolated() {
    let identity = CacheScope::new([1; 16], CacheApplication::Identity).unwrap();
    let mail = CacheScope::new([1; 16], CacheApplication::Mail).unwrap();
    let other = CacheScope::new([2; 16], CacheApplication::Identity).unwrap();
    let key = CacheKey::new(identity, "profile", [3; 16]).unwrap();
    assert_eq!(
        key.as_str(),
        "rsuite:data:v1:01010101010101010101010101010101:identity:profile:03030303030303030303030303030303"
    );
    for different in [
        CacheKey::new(mail, "profile", [3; 16]).unwrap(),
        CacheKey::new(other, "profile", [3; 16]).unwrap(),
        CacheKey::new(identity, "settings", [3; 16]).unwrap(),
        CacheKey::new(identity, "profile", [4; 16]).unwrap(),
    ] {
        assert_ne!(key, different);
    }
    assert!(CacheScope::new([0; 16], CacheApplication::Identity).is_err());
    assert!(CacheKey::new(identity, "profile", [0; 16]).is_err());
    for invalid in ["", "A", "a:b", "a b", "-a", "a-", "é", "a\0b"] {
        assert!(CacheKey::new(identity, invalid, [3; 16]).is_err());
    }
    assert!(CacheKey::new(identity, &"a".repeat(33), [3; 16]).is_err());
    assert!(CacheKey::new(identity, &"a".repeat(32), [3; 16]).is_ok());
    assert!(!key.as_str().starts_with("rsuite:security:"));
}

#[test]
fn ttl_and_payload_have_hard_bounds() {
    assert!(CacheTtl::new(0).is_err());
    assert!(CacheTtl::new(3601).is_err());
    assert_eq!(CacheTtl::new(1).unwrap().seconds(), 1);
    assert_eq!(CacheTtl::new(3600).unwrap().seconds(), 3600);
    assert_eq!(CachePayload::new(&[]).unwrap().as_bytes(), &[]);
    let valid = vec![0x42; 65_536];
    assert_eq!(CachePayload::new(&valid).unwrap().as_bytes(), valid);
    assert!(CachePayload::new(&[0; 65_537]).is_err());
}
