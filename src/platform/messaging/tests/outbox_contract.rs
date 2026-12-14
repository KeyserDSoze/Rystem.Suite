use r_suite_messaging::{
    jetstream::{JetStreamBoundary, PublishReceipt},
    outbox::{OutboxError, OutboxRecord, OutboxStatus},
    Application, EventEnvelope, EventId, EventKind, EventScope, EventVersion, OrganizationId,
};

fn scope(org: u8) -> EventScope {
    EventScope::new(
        OrganizationId::new([org; 16]).unwrap(),
        Application::Identity,
    )
}

fn event(scope: EventScope, id: u8) -> EventEnvelope {
    EventEnvelope::new(
        EventId::new([id; 16]).unwrap(),
        scope,
        EventKind::new("organization-updated").unwrap(),
        EventVersion::new(1).unwrap(),
        100,
        b"sensitive payload",
    )
    .unwrap()
}

fn receipt(scope: EventScope, id: u8, duplicate: bool) -> PublishReceipt {
    JetStreamBoundary::new(scope)
        .prepare(&event(scope, id))
        .unwrap()
        .confirm(Some(("EVENTS", 42, duplicate)))
        .unwrap()
}

#[test]
fn retry_after_crash_preserves_frame_and_fences_old_lease() {
    let a = scope(2);
    let mut record = OutboxRecord::new(a, event(a, 1), 100).unwrap();
    let first = record.claim(100, 10).unwrap();
    assert_eq!(record.status(), OutboxStatus::Leased);
    let bytes = record.envelope().encode();
    assert_eq!(record.claim(109, 10).unwrap_err(), OutboxError::NotDue);
    assert_eq!(
        record.complete(&first, 110, &receipt(a, 1, false)),
        Err(OutboxError::LeaseLost)
    );
    let second = record.claim(110, 10).unwrap();
    assert_ne!(first, second);
    assert_eq!(record.envelope().encode(), bytes);
    assert_eq!(
        record.release(&first, 111, 130),
        Err(OutboxError::LeaseLost)
    );
    record.release(&second, 111, 130).unwrap();
    assert_eq!(record.status(), OutboxStatus::Pending);
    assert_eq!(record.claim(129, 10).unwrap_err(), OutboxError::NotDue);
    let third = record.claim(130, 10).unwrap();
    assert_eq!(record.envelope().encode(), bytes);
    record.complete(&third, 131, &receipt(a, 1, true)).unwrap();
    assert_eq!(record.status(), OutboxStatus::Published);
    assert_eq!(record.claim(140, 10).unwrap_err(), OutboxError::NotDue);
}

#[test]
fn completion_and_leases_are_bound_to_event_and_scope() {
    let a = scope(2);
    let b = scope(3);
    assert_eq!(
        OutboxRecord::new(a, event(b, 1), 100).unwrap_err(),
        OutboxError::ScopeMismatch
    );
    let mut record = OutboxRecord::new(a, event(a, 1), 100).unwrap();
    let mut other = OutboxRecord::new(b, event(b, 1), 100).unwrap();
    let lease = record.claim(100, 10).unwrap();
    let foreign = other.claim(100, 10).unwrap();
    assert_eq!(
        record.complete(&foreign, 101, &receipt(a, 1, false)),
        Err(OutboxError::LeaseLost)
    );
    for wrong in [receipt(a, 2, false), receipt(b, 1, false)] {
        assert_eq!(
            record.complete(&lease, 101, &wrong),
            Err(OutboxError::ReceiptMismatch)
        );
    }
    assert_eq!(record.status(), OutboxStatus::Leased);
    assert_eq!(
        record.release(&lease, 99, 120),
        Err(OutboxError::InvalidTime)
    );
    record.complete(&lease, 101, &receipt(a, 1, false)).unwrap();
    assert!(!format!("{record:?}").contains("sensitive payload"));
    assert!(!format!("{lease:?}").contains("020202"));
}

#[test]
fn invalid_times_leave_record_unchanged() {
    let a = scope(2);
    assert_eq!(
        OutboxRecord::new(a, event(a, 1), 0).unwrap_err(),
        OutboxError::InvalidTime
    );
    let mut record = OutboxRecord::new(a, event(a, 1), 100).unwrap();
    for (now, duration) in [(0, 10), (100, 0), (100, 301), (i64::MAX as u64, 1)] {
        assert_eq!(
            record.claim(now, duration).unwrap_err(),
            OutboxError::InvalidTime
        );
        assert_eq!(record.status(), OutboxStatus::Pending);
    }
    let lease = record.claim(100, 10).unwrap();
    assert_eq!(
        record.release(&lease, 101, 100),
        Err(OutboxError::InvalidTime)
    );
    assert_eq!(record.status(), OutboxStatus::Leased);
    record.release(&lease, 101, 101).unwrap();
}

#[test]
fn same_id_altered_request_and_out_of_range_sequence_cannot_complete() {
    let a = scope(2);
    let mut record = OutboxRecord::new(a, event(a, 1), 100).unwrap();
    let lease = record.claim(100, 10).unwrap();
    let altered = EventEnvelope::new(
        record.envelope().id(), a, record.envelope().kind().clone(),
        record.envelope().version(), 101, b"changed payload",
    ).unwrap();
    let boundary = JetStreamBoundary::new(a);
    for duplicate in [false, true] {
        let wrong = boundary.prepare(&altered).unwrap().confirm(Some(("EVENTS", 42, duplicate))).unwrap();
        assert_eq!(record.complete(&lease, 101, &wrong), Err(OutboxError::ReceiptMismatch));
    }
    let too_large = boundary.prepare(record.envelope()).unwrap().confirm(Some(("EVENTS", u64::MAX, false))).unwrap();
    assert_eq!(record.complete(&lease, 101, &too_large), Err(OutboxError::ReceiptMismatch));
    assert_eq!(record.status(), OutboxStatus::Leased);
    record.complete(&lease, 101, &receipt(a, 1, true)).unwrap();
}
