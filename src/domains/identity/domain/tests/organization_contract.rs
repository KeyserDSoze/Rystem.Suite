use r_i_domain::{
    Lifecycle, Organization, OrganizationError, OrganizationEvent, OrganizationId, Provisioning,
};

fn id() -> OrganizationId {
    OrganizationId::from_bytes([1; 16]).unwrap()
}

fn organization() -> Organization {
    Organization::create(id(), "acme", "Acme").unwrap()
}

#[test]
fn id_name_and_slug_invariants() {
    assert!(OrganizationId::from_bytes([0; 16]).is_err());
    assert_eq!(id().as_bytes(), &[1; 16]);
    assert_eq!(id().to_string(), "01010101-0101-0101-0101-010101010101");
    for slug in ["", "-abc", "abc-", "ABC", "a_b", "a b", "è"] {
        assert_eq!(
            Organization::create(id(), slug, "Acme").unwrap_err(),
            OrganizationError::InvalidSlug
        );
    }
    assert!(Organization::create(id(), &"a".repeat(64), "Acme").is_err());
    for name in ["", "   ", "a\nb", "\u{0000}"] {
        assert_eq!(
            Organization::create(id(), "acme", name).unwrap_err(),
            OrganizationError::InvalidName
        );
    }
    assert!(Organization::create(id(), "acme", &"a".repeat(201)).is_err());
    let org = Organization::create(id(), "acme-1", "  Azienda È  ").unwrap();
    assert_eq!(org.id(), id());
    assert_eq!(org.slug(), "acme-1");
    assert_eq!(org.display_name(), "Azienda È");
}

#[test]
fn new_organization_emits_one_created_event_and_starts_pending() {
    let mut org = organization();
    assert_eq!(org.lifecycle(), Lifecycle::Pending);
    assert_eq!(org.provisioning(), Provisioning::Pending);
    assert_eq!(
        org.drain_events(),
        vec![OrganizationEvent::Created { id: id() }]
    );
    assert!(org.drain_events().is_empty());
}

#[test]
fn provisioning_retries_and_lifecycle_are_explicit() {
    let mut org = organization();
    org.drain_events();
    assert!(org.activate().is_err());
    assert!(org.complete_provisioning().is_err());
    assert!(org.suspend().is_err());
    assert!(org.drain_events().is_empty());
    org.start_provisioning().unwrap();
    assert!(org.start_provisioning().is_err());
    assert!(org.archive().is_err());
    org.fail_provisioning().unwrap();
    assert_eq!(org.provisioning(), Provisioning::Failed);
    assert!(org.activate().is_err());
    org.start_provisioning().unwrap();
    org.complete_provisioning().unwrap();
    org.activate().unwrap();
    assert!(org.archive().is_err());
    assert!(org.start_provisioning().is_err());
    org.suspend().unwrap();
    org.activate().unwrap();
    org.suspend().unwrap();
    org.archive().unwrap();
    assert_eq!(org.lifecycle(), Lifecycle::Archived);
    assert!(org.activate().is_err());
    assert!(org.start_provisioning().is_err());
    let events = org.drain_events();
    assert_eq!(events.len(), 9);
    assert_eq!(
        events[0],
        OrganizationEvent::ProvisioningChanged {
            id: id(),
            from: Provisioning::Pending,
            to: Provisioning::Running
        }
    );
    assert_eq!(
        events[8],
        OrganizationEvent::LifecycleChanged {
            id: id(),
            from: Lifecycle::Suspended,
            to: Lifecycle::Archived
        }
    );
    assert!(org.drain_events().is_empty());
}

#[test]
fn unprovisioned_organization_can_be_archived_but_not_activated() {
    let mut org = organization();
    org.drain_events();
    org.archive().unwrap();
    assert_eq!(org.lifecycle(), Lifecycle::Archived);
    assert_eq!(org.provisioning(), Provisioning::Pending);
    assert!(org.activate().is_err());
    assert!(org.start_provisioning().is_err());
    assert_eq!(org.drain_events().len(), 1);
}
