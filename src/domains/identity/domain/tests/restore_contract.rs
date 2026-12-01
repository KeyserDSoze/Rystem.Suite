use r_i_domain::{Lifecycle, Organization, OrganizationId, Provisioning};

#[test]
fn restored_organizations_validate_invariants_and_do_not_emit_creation() {
    let id = OrganizationId::from_bytes([31; 16]).unwrap();
    let mut org = Organization::restore(
        id,
        "restored",
        "Azienda È",
        Lifecycle::Active,
        Provisioning::Ready,
    )
    .unwrap();
    assert_eq!(org.id(), id);
    assert_eq!(org.slug(), "restored");
    assert_eq!(org.display_name(), "Azienda È");
    assert!(org.drain_events().is_empty());
    org.suspend().unwrap();
    assert_eq!(org.drain_events().len(), 1);
    for (lifecycle, provisioning) in [
        (Lifecycle::Active, Provisioning::Pending),
        (Lifecycle::Suspended, Provisioning::Failed),
        (Lifecycle::Archived, Provisioning::Running),
    ] {
        assert!(Organization::restore(id, "restored", "Valid", lifecycle, provisioning).is_err());
    }
    assert!(Organization::restore(
        id,
        "BAD",
        "Valid",
        Lifecycle::Pending,
        Provisioning::Pending
    )
    .is_err());
    assert!(Organization::restore(
        id,
        "valid",
        "  not canonical  ",
        Lifecycle::Pending,
        Provisioning::Pending
    )
    .is_err());
}
