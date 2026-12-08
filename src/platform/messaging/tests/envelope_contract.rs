use r_suite_messaging::{
    Application, EventEnvelope, EventError, EventId, EventKind, EventScope, EventVersion,
    OrganizationId, MAX_PAYLOAD_BYTES,
};

fn envelope(payload: &[u8]) -> EventEnvelope {
    EventEnvelope::new(
        EventId::new([1; 16]).unwrap(),
        EventScope::new(OrganizationId::new([2; 16]).unwrap(), Application::Identity),
        EventKind::new("organization-updated").unwrap(),
        EventVersion::new(1).unwrap(),
        1_700_000_000,
        payload,
    )
    .unwrap()
}

#[test]
fn canonical_wire_and_subject_are_stable_and_scoped() {
    let event = envelope(b"abc");
    assert_eq!(
        event.subject(),
        "rsuite.events.v1.02020202020202020202020202020202.identity.organization-updated.v1"
    );
    assert_eq!(event.deduplication_id(), "01010101010101010101010101010101");
    let mut expected = b"RSE\x01".to_vec();
    expected.extend_from_slice(&[1; 16]);
    expected.extend_from_slice(&[2; 16]);
    expected.extend_from_slice(&[1, 20, 0, 1]);
    expected.extend_from_slice(&1_700_000_000_u64.to_be_bytes());
    expected.extend_from_slice(&3_u32.to_be_bytes());
    expected.extend_from_slice(b"organization-updatedabc");
    assert_eq!(event.encode(), expected);
    let parsed = EventEnvelope::decode_for_subject(&event.subject(), &expected).unwrap();
    assert_eq!(parsed.encode(), expected);
    assert_eq!(parsed.payload(), b"abc");
    assert_eq!(parsed.id(), event.id());
    assert_eq!(parsed.scope(), event.scope());
    assert_eq!(parsed.kind(), event.kind());
    assert_eq!(parsed.version(), event.version());
    assert_eq!(parsed.occurred_at(), 1_700_000_000);
    assert!(!format!("{parsed:?}").contains("abc"));
    assert!(!format!("{parsed:?}").contains("020202"));
    for subject in [
        event.subject().replace(
            "02020202020202020202020202020202",
            "03030303030303030303030303030303",
        ),
        event.subject().replace(".identity.", ".mail."),
        event.subject().replace(".v1", ".v2"),
        "rsuite.events.>".to_owned(),
    ] {
        assert!(matches!(
            EventEnvelope::decode_for_subject(&subject, &expected),
            Err(EventError::SubjectMismatch)
        ));
    }
}

#[test]
fn invalid_values_and_wire_lengths_fail_closed() {
    assert!(EventId::new([0; 16]).is_err());
    assert!(OrganizationId::new([0; 16]).is_err());
    assert!(EventVersion::new(0).is_err());
    for name in [
        "", "A", "a.b", "a*", ">", " a", "-a", "a-", "a--b", "1a", "é",
    ] {
        assert!(EventKind::new(name).is_err(), "{name}");
    }
    assert!(EventKind::new(&"a".repeat(49)).is_err());
    assert!(EventKind::new(&"a".repeat(48)).is_ok());
    let event = envelope(b"abc");
    let bytes = event.encode();
    for end in 0..bytes.len() {
        assert!(
            EventEnvelope::decode(&bytes[..end]).is_err(),
            "length {end}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(EventEnvelope::decode(&trailing).is_err());
    for (offset, value) in [
        (0, 0),
        (3, 2),
        (36, 0),
        (36, 5),
        (37, 49),
        (39, 0),
        (48, 255),
        (52, b'*'),
    ] {
        let mut malformed = bytes.clone();
        malformed[offset] = value;
        assert!(
            EventEnvelope::decode(&malformed).is_err(),
            "offset {offset}"
        );
    }
    let mut zero_id = bytes.clone();
    zero_id[4..20].fill(0);
    assert!(EventEnvelope::decode(&zero_id).is_err());
    let mut zero_org = bytes.clone();
    zero_org[20..36].fill(0);
    assert!(EventEnvelope::decode(&zero_org).is_err());
    let mut zero_time = bytes.clone();
    zero_time[40..48].fill(0);
    assert!(EventEnvelope::decode(&zero_time).is_err());
    for timestamp in [0, u64::MAX] {
        assert!(EventEnvelope::new(
            event.id(),
            event.scope(),
            event.kind().clone(),
            event.version(),
            timestamp,
            b"abc"
        )
        .is_err());
    }
    let max = envelope(&vec![7; MAX_PAYLOAD_BYTES]);
    assert_eq!(
        EventEnvelope::decode(&max.encode())
            .unwrap()
            .payload()
            .len(),
        MAX_PAYLOAD_BYTES
    );
    assert!(matches!(
        EventEnvelope::new(
            event.id(),
            event.scope(),
            event.kind().clone(),
            event.version(),
            event.occurred_at(),
            &vec![0; MAX_PAYLOAD_BYTES + 1]
        ),
        Err(EventError::PayloadTooLarge)
    ));
    assert!(EventEnvelope::decode(&envelope(b"").encode())
        .unwrap()
        .payload()
        .is_empty());
}

#[test]
fn applications_have_distinct_routes_and_wire_tags() {
    for (application, tag, name) in [
        (Application::Identity, 1, "identity"),
        (Application::Mail, 2, "mail"),
        (Application::Drive, 3, "drive"),
        (Application::Connect, 4, "connect"),
    ] {
        let event = EventEnvelope::new(
            EventId::new([1; 16]).unwrap(),
            EventScope::new(OrganizationId::new([0xab; 16]).unwrap(), application),
            EventKind::new("resource-v2").unwrap(),
            EventVersion::new(u16::MAX).unwrap(),
            i64::MAX as u64,
            &[0, 255],
        )
        .unwrap();
        let subject = format!(
            "rsuite.events.v1.{}.{}.resource-v2.v65535",
            "ab".repeat(16),
            name
        );
        assert_eq!(event.subject(), subject);
        let bytes = event.encode();
        assert_eq!(bytes[36], tag);
        let parsed = EventEnvelope::decode_for_subject(&subject, &bytes).unwrap();
        assert_eq!(parsed.scope().application(), application);
        assert_eq!(parsed.payload(), &[0, 255]);
        assert_eq!(parsed.encode(), bytes);
    }
}
