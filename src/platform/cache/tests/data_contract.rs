use r_suite_cache::data::{
    CacheApplication, CacheKey, CachePayload, CacheRevision, CacheScope, CacheTtl,
};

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

#[test]
fn revision_keys_are_canonical_and_disjoint() {
    let scope = CacheScope::new([1; 16], CacheApplication::Identity).unwrap();
    let revision = CacheRevision::new(1).unwrap();
    assert_eq!(revision.value(), 1);
    assert!(CacheRevision::new(0).is_err());
    assert!(CacheRevision::new(-1).is_err());
    assert!(CacheRevision::new(i64::MIN).is_err());
    let key = CacheKey::for_revision(scope, "profile", [3; 16], revision).unwrap();
    assert_eq!(
        key.as_str(),
        "rsuite:data:v1:01010101010101010101010101010101:identity:profile:03030303030303030303030303030303:rev:1"
    );
    let max = CacheRevision::new(i64::MAX).unwrap();
    assert_eq!(max.value(), i64::MAX);
    let latest = CacheKey::for_revision(scope, "profile", [3; 16], max).unwrap();
    assert!(latest.as_str().ends_with(":rev:9223372036854775807"));
    assert_ne!(key, latest);
    assert_ne!(key, CacheKey::new(scope, "profile", [3; 16]).unwrap());
    assert_ne!(
        key,
        CacheKey::for_revision(scope, "profile", [4; 16], revision).unwrap()
    );
    assert_ne!(
        key,
        CacheKey::for_revision(scope, "settings", [3; 16], revision).unwrap()
    );
    for different in [
        CacheScope::new([2; 16], CacheApplication::Identity).unwrap(),
        CacheScope::new([1; 16], CacheApplication::Mail).unwrap(),
    ] {
        assert_ne!(
            key,
            CacheKey::for_revision(different, "profile", [3; 16], revision).unwrap()
        );
    }
    assert!(CacheKey::for_revision(scope, "profile:rev:1", [3; 16], revision).is_err());
    assert!(CacheKey::for_revision(scope, "profile", [0; 16], revision).is_err());
    assert_eq!(format!("{key:?}"), "CacheKey([redacted])");
}
