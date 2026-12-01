use r_i_domain::{
    principals::{IdentityError, LoginHandle, Membership, Principal, PrincipalId, Status},
    OrganizationId,
};

#[test]
fn principal_and_membership_invariants() {
    assert!(PrincipalId::from_bytes([0; 16]).is_err());
    let id = PrincipalId::from_bytes([101; 16]).unwrap();
    let org = OrganizationId::from_bytes([102; 16]).unwrap();
    assert_eq!(id.to_string(), "65656565-6565-6565-6565-656565656565");
    assert_eq!(
        LoginHandle::parse("Alice.Example").unwrap().as_str(),
        "alice.example"
    );
    for invalid in [
        "",
        "ab",
        "bad@domain",
        " bad",
        "-bad",
        "bad_",
        "àlice",
        "a\nxx",
    ] {
        assert!(LoginHandle::parse(invalid).is_err());
    }
    let mut principal = Principal::create(id, "Alice.Example", " Alice ").unwrap();
    assert_eq!(principal.handle().as_str(), "alice.example");
    assert_eq!(principal.display_name(), "Alice");
    assert_eq!(principal.status(), Status::Active);
    assert_eq!(principal.drain_events().len(), 1);
    let mut membership = Membership::create(id, org);
    assert!(membership.allows(&principal, org));
    assert!(!membership.allows(&principal, OrganizationId::from_bytes([103; 16]).unwrap()));
    assert!(membership.disable());
    assert!(!membership.disable());
    assert!(!membership.allows(&principal, org));
    assert!(principal.disable());
    assert!(!principal.disable());
    assert_eq!(principal.drain_events().len(), 1);
    assert!(!Membership::create(id, org).allows(&principal, org));
    assert_eq!(
        Principal::restore(id, "Alice.Example", "Alice", Status::Active).unwrap_err(),
        IdentityError::InvalidHandle
    );
    let mut restored = Principal::restore(id, "alice.example", "Alice", Status::Disabled).unwrap();
    assert!(restored.drain_events().is_empty());
}
