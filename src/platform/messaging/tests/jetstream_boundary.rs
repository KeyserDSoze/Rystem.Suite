use r_suite_messaging::{
    jetstream::{JetStreamBoundary, TransportError},
    Application, EventEnvelope, EventError, EventId, EventKind, EventScope, EventVersion,
    OrganizationId,
};

fn scope(org: u8, app: Application) -> EventScope {
    EventScope::new(OrganizationId::new([org; 16]).unwrap(), app)
}

fn event(scope: EventScope) -> EventEnvelope {
    EventEnvelope::new(
        EventId::new([1; 16]).unwrap(),
        scope,
        EventKind::new("organization-updated").unwrap(),
        EventVersion::new(1).unwrap(),
        1_700_000_000,
        b"private-payload",
    )
    .unwrap()
}

#[test]
fn publish_derives_wire_metadata_and_reuses_identity_on_retry() {
    let own = scope(2, Application::Identity);
    let boundary = JetStreamBoundary::new(own);
    assert_eq!(boundary.scope(), own);
    let event = event(own);
    let first = boundary.prepare(&event).unwrap();
    let retry = boundary.prepare(&event).unwrap();
    assert_eq!(first.subject(), event.subject());
    assert_eq!(first.message_id(), event.deduplication_id());
    assert_eq!(first.expected_stream(), "EVENTS");
    assert_eq!(first.frame(), event.encode());
    assert_eq!(first.subject(), retry.subject());
    assert_eq!(first.message_id(), retry.message_id());
    assert_eq!(first.frame(), retry.frame());
    let debug = format!("{first:?}");
    assert!(!debug.contains(first.subject()));
    assert!(!debug.contains(first.message_id()));
    assert!(!debug.contains("private-payload"));
    assert!(!debug.contains("112, 114, 105, 118"));
}

#[test]
fn publish_rejects_other_organization_or_application() {
    let boundary = JetStreamBoundary::new(scope(2, Application::Identity));
    for foreign in [scope(3, Application::Identity), scope(2, Application::Mail)] {
        assert_eq!(
            boundary.prepare(&event(foreign)).unwrap_err(),
            TransportError::ScopeMismatch
        );
    }
}

#[test]
fn publish_requires_correlated_valid_broker_ack() {
    let own = scope(2, Application::Identity);
    let event = event(own);
    let boundary = JetStreamBoundary::new(own);
    let request = boundary.prepare(&event).unwrap();
    assert_eq!(
        request.confirm(None).unwrap_err(),
        TransportError::Unconfirmed
    );
    for ack in [("WRONG", 1, false), ("EVENTS", 0, false)] {
        assert_eq!(
            request.confirm(Some(ack)).unwrap_err(),
            TransportError::InvalidAcknowledgement
        );
    }
    for duplicate in [false, true] {
        let receipt = request.confirm(Some(("EVENTS", 7, duplicate))).unwrap();
        assert_eq!(receipt.sequence(), 7);
        assert_eq!(receipt.is_duplicate(), duplicate);
        assert_eq!(receipt.event_id(), event.id());
        assert!(receipt.matches_envelope(&event));
        let altered = EventEnvelope::new(event.id(), own, event.kind().clone(),
            event.version(), event.occurred_at(), b"changed").unwrap();
        assert!(!receipt.matches_envelope(&altered));
        assert!(!format!("{receipt:?}").contains("private-payload"));
        assert!(!format!("{receipt:?}").contains("112, 114, 105, 118"));
        assert!(!format!("{receipt:?}").contains(request.message_id()));
    }
}

#[test]
fn receive_validates_both_canonical_route_and_configured_scope() {
    let own = scope(2, Application::Identity);
    let boundary = JetStreamBoundary::new(own);
    let local = event(own);
    let frame = local.encode();
    let received = boundary.receive(&local.subject(), &frame).unwrap();
    assert_eq!(received.id(), local.id());
    assert_eq!(received.payload(), local.payload());
    for foreign in [scope(3, Application::Identity), scope(2, Application::Mail)] {
        let foreign = event(foreign);
        assert_eq!(
            boundary
                .receive(&foreign.subject(), &foreign.encode())
                .unwrap_err(),
            TransportError::ScopeMismatch
        );
        assert_eq!(
            boundary.receive(&foreign.subject(), &frame).unwrap_err(),
            TransportError::InvalidEnvelope(EventError::SubjectMismatch)
        );
    }
    assert_eq!(
        boundary.receive(&local.subject(), b"broken").unwrap_err(),
        TransportError::InvalidEnvelope(EventError::InvalidEncoding)
    );
}
