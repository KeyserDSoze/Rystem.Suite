//! Combined real inbox and JetStream contract, disposable workspace only.
#[path = "inbox_ack_candidate/consumer.rs"]
mod consumer;
#[path = "inbox_ack_candidate/producer.rs"]
mod producer;
#[path = "inbox_ack_candidate/repository.rs"]
mod repository;
#[path = "inbox_ack_candidate/coordinator.rs"]
mod coordinator;
#[path = "inbox_ack_candidate/outbox_repository.rs"]
mod outbox_repository;
#[path = "inbox_ack_candidate/outbox_completion.rs"]
mod outbox_completion;

use async_nats::ConnectOptions;
use consumer::{Delivery, RetryDeliveryError, ScopedConsumer};
use coordinator::{commit_delivery, quarantine_delivery, ProcessError};
use producer::ScopedProducer;
use repository::{Disposition, EffectFuture, InboxError, InboxRepository, QuarantineDisposition};
use r_suite_messaging::retry::FailureKind;
use r_suite_messaging::{Application, EventEnvelope, EventId, EventKind, EventScope, EventVersion, OrganizationId};
use sqlx::{postgres::PgPoolOptions, PgConnection, PgPool};
use std::time::{Duration, Instant};

fn scope(org: u8) -> EventScope {
    EventScope::new(OrganizationId::new([org; 16]).unwrap(), Application::Identity)
}

fn event(scope: EventScope, id: u8) -> EventEnvelope {
    EventEnvelope::new(EventId::new([id; 16]).unwrap(), scope,
        EventKind::new("organization-updated").unwrap(),
        EventVersion::new(1).unwrap(), 100, b"commit-before-ack").unwrap()
}

async fn connect(port: u16, user: &str) -> async_nats::Client {
    tokio::time::timeout(Duration::from_secs(5), ConnectOptions::new()
        .user_and_password(user.to_owned(), format!("fixture-{user}"))
        .custom_inbox_prefix(format!("_INBOX.{user}"))
        .connection_timeout(Duration::from_secs(2)).max_reconnects(1)
        .connect(format!("nats://127.0.0.1:{port}")))
        .await.unwrap().unwrap()
}

async fn next(consumer: &mut ScopedConsumer) -> Delivery {
    tokio::time::timeout(Duration::from_secs(18), async {
        loop {
            if let Some(delivery) = consumer.pull().await.unwrap() {
                return delivery;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.unwrap()
}

async fn pool(port: u16, db: &str) -> PgPool {
    PgPoolOptions::new().max_connections(2).acquire_timeout(Duration::from_secs(5))
        .connect(&format!("postgres://outbox_fixture_owner:fixture-outbox-owner@127.0.0.1:{port}/{db}?sslmode=disable"))
        .await.unwrap()
}

fn effect(conn: &mut PgConnection) -> EffectFuture<'_> {
    Box::pin(async move {
        sqlx::query("UPDATE identity.inbox_effects SET applied=applied+1")
            .execute(conn).await.map_err(|_| InboxError::Storage)?;
        Ok(())
    })
}

fn fail(conn: &mut PgConnection) -> EffectFuture<'_> {
    Box::pin(async move { effect(conn).await?; Err(InboxError::HandlerFailed) })
}

fn forbidden(_: &mut PgConnection) -> EffectFuture<'_> {
    panic!("duplicate or invalid delivery ran handler")
}

async fn state(pool: &PgPool) -> (i32, i64) {
    sqlx::query_as("SELECT applied,(SELECT count(*) FROM identity.event_inbox) FROM identity.inbox_effects")
        .fetch_one(pool).await.unwrap()
}

#[tokio::test]
async fn real_commit_before_ack_and_redelivery() {
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let a = scope(2);
    let b = scope(3);
    let owner = pool(pg, "outbox_a").await;
    let other = pool(pg, "outbox_b").await;
    let repo = InboxRepository::new(a, "identity").unwrap();
    let mut producer = ScopedProducer::new(connect(nats, "producer-a").await, a);
    let mut consumer = ScopedConsumer::new(connect(nats, "consumer-a").await, a);
    let original = event(a, 40);
    let published = producer.publish(&original).await.unwrap();
    assert_eq!(published.sequence(), 1);
    let first = next(&mut consumer).await;
    assert_eq!(first.delivery_count(), 1);
    assert_eq!(first.envelope().id(), original.id());
    assert_eq!(commit_delivery(&repo, &other, first, forbidden).await.unwrap_err(),
        ProcessError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(state(&other).await, (0, 0));
    let second = next(&mut consumer).await;
    assert_eq!(second.delivery_count(), 2);
    assert_eq!(commit_delivery(&repo, &owner, second, fail).await.unwrap_err(),
        ProcessError::Inbox(InboxError::HandlerFailed));
    assert_eq!(state(&owner).await, (0, 0));
    let third = next(&mut consumer).await;
    assert_eq!(third.delivery_count(), 3);
    let pending = commit_delivery(&repo, &owner, third, effect).await.unwrap();
    assert_eq!(pending.receipt().disposition(), Disposition::Applied);
    assert_eq!(pending.receipt().event_id(), original.id());
    assert_eq!(state(&owner).await, (1, 1));
    drop(pending); // simulate loss after DB commit but before broker ACK
    let repeated = next(&mut consumer).await;
    assert_eq!(repeated.delivery_count(), 4);
    assert_eq!(repeated.stream_sequence(), 1);
    let pending = commit_delivery(&repo, &owner, repeated, forbidden).await.unwrap();
    assert_eq!(pending.receipt().disposition(), Disposition::Duplicate);
    assert_eq!(state(&owner).await, (1, 1));
    pending.acknowledge().await.unwrap();
    assert!(consumer.pull().await.unwrap().is_none());

    let mut producer_b = ScopedProducer::new(connect(nats, "producer-b").await, b);
    let mut consumer_b = ScopedConsumer::new(connect(nats, "consumer-b").await, b);
    let repo_b = InboxRepository::new(b, "identity").unwrap();
    let original_b = event(b, 40);
    assert_eq!(producer_b.publish(&original_b).await.unwrap().sequence(), 1);
    let delivery = next(&mut consumer_b).await;
    assert_eq!(delivery.delivery_count(), 1);
    let wrong_consumer = InboxRepository::new(b, "unrelated-handler").unwrap();
    assert_eq!(commit_delivery(&wrong_consumer, &other, delivery, forbidden).await.unwrap_err(),
        ProcessError::ReceiptMismatch);
    assert_eq!(state(&other).await, (0, 0));
    let delivery = next(&mut consumer_b).await;
    assert_eq!(delivery.delivery_count(), 2);
    let pending = commit_delivery(&repo_b, &other, delivery, effect).await.unwrap();
    assert_eq!(pending.receipt().scope(), b);
    pending.acknowledge().await.unwrap();
    assert!(consumer_b.pull().await.unwrap().is_none());
    assert_eq!(state(&owner).await, (1, 1));
    assert_eq!(state(&other).await, (1, 1));

    // One remaining slot in each bounded stream; do not purge or expand it.
    let poison = event(a, 41);
    assert_eq!(producer.publish(&poison).await.unwrap().sequence(), 2);
    let first = next(&mut consumer).await;
    assert_eq!(first.delivery_count(), 1);
    assert_eq!(quarantine_delivery(&repo, &owner, first, FailureKind::Transient).await.unwrap_err(),
        ProcessError::Inbox(InboxError::InvalidTerminalDecision));
    let second = next(&mut consumer).await;
    assert_eq!(second.delivery_count(), 2);
    assert_eq!(quarantine_delivery(&repo, &other, second, FailureKind::Permanent).await.unwrap_err(),
        ProcessError::Inbox(InboxError::ScopeMismatch));
    let third = next(&mut consumer).await;
    assert_eq!(third.delivery_count(), 3);
    let unrelated = InboxRepository::new(a, "unrelated-handler").unwrap();
    assert_eq!(quarantine_delivery(&unrelated, &owner, third, FailureKind::Permanent).await.unwrap_err(),
        ProcessError::ReceiptMismatch);
    let fourth = next(&mut consumer).await;
    assert_eq!(fourth.delivery_count(), 4);
    let pending = quarantine_delivery(&repo, &owner, fourth, FailureKind::Permanent).await.unwrap();
    assert_eq!(pending.receipt().disposition(), QuarantineDisposition::Stored);
    assert_eq!(pending.receipt().scope(), a);
    assert_eq!(pending.receipt().consumer(), "identity");
    assert_eq!(pending.receipt().event_id(), poison.id());
    assert_eq!(pending.receipt().stream_sequence(), 2);
    let query = "SELECT reason,delivery_attempt,stream_sequence,frame FROM identity.event_quarantine";
    let recorded: (String, i32, i64, Vec<u8>) = sqlx::query_as(query).fetch_one(&owner).await.unwrap();
    assert_eq!(recorded, ("permanent".to_owned(), 4, 2, poison.encode()));
    assert_eq!(state(&owner).await, (1, 1));
    drop(pending);
    let last = next(&mut consumer).await;
    assert_eq!(last.delivery_count(), 5);
    // Changed terminal classification must not replace the first evidence.
    let pending = quarantine_delivery(&repo, &owner, last, FailureKind::Transient).await.unwrap();
    assert_eq!(pending.receipt().disposition(), QuarantineDisposition::Duplicate);
    pending.acknowledge().await.unwrap();
    assert!(consumer.pull().await.unwrap().is_none());
    let retained: (String, i32, i64, Vec<u8>) = sqlx::query_as(query).fetch_one(&owner).await.unwrap();
    assert_eq!(retained, recorded);

    let poison_b = event(b, 41);
    assert_eq!(producer_b.publish(&poison_b).await.unwrap().sequence(), 2);
    let mut delivery = next(&mut consumer_b).await;
    for (attempt, delay) in [(1, 1), (2, 2), (3, 4), (4, 8)] {
        assert_eq!(delivery.delivery_count(), attempt);
        assert_eq!(delivery.stream_sequence(), 2);
        assert_eq!(delivery.envelope().encode(), poison_b.encode());
        // A terminal classification cannot emit a NAK; the caller retains
        // the original delivery to choose its durable terminal path.
        delivery = match delivery.retry(FailureKind::Permanent).await.unwrap_err() {
            RetryDeliveryError::NotRetryable(original) => original,
            other => panic!("unexpected retry rejection: {other:?}"),
        };
        let started = Instant::now();
        let kind = if attempt == 2 { FailureKind::CommitUncertain } else { FailureKind::Transient };
        assert_eq!(delivery.retry(kind).await.unwrap(), Duration::from_secs(delay));
        delivery = next(&mut consumer_b).await;
        assert!(started.elapsed() >= Duration::from_millis(delay * 1000 - 150),
            "broker delivered before requested delay: {:?}", started.elapsed());
        assert_eq!(state(&other).await, (1, 1));
        let quarantined: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.event_quarantine")
            .fetch_one(&other).await.unwrap();
        assert_eq!(quarantined, 0);
    }
    assert_eq!(delivery.delivery_count(), 5);
    assert_eq!(delivery.stream_sequence(), 2);
    assert_eq!(delivery.envelope().encode(), poison_b.encode());
    let delivery = match delivery.retry(FailureKind::CommitUncertain).await.unwrap_err() {
        RetryDeliveryError::NotRetryable(original) => original,
        other => panic!("unexpected reconciliation rejection: {other:?}"),
    };
    let final_delivery = match delivery.retry(FailureKind::Transient).await.unwrap_err() {
        RetryDeliveryError::NotRetryable(original) => original,
        other => panic!("unexpected exhaustion rejection: {other:?}"),
    };
    assert_eq!(final_delivery.delivery_count(), 5);
    let pending = quarantine_delivery(&repo_b, &other, final_delivery, FailureKind::Transient).await.unwrap();
    assert_eq!(pending.receipt().disposition(), QuarantineDisposition::Stored);
    let exhausted: (String, i32, i64, Vec<u8>) = sqlx::query_as(query).fetch_one(&other).await.unwrap();
    assert_eq!(exhausted, ("exhausted".to_owned(), 5, 2, poison_b.encode()));
    pending.acknowledge().await.unwrap();
    assert!(consumer_b.pull().await.unwrap().is_none());
    assert_eq!(state(&owner).await, (1, 1));
    assert_eq!(state(&other).await, (1, 1));
}


#[path = "inbox_ack_candidate/recovery.rs"]
mod recovery;

fn recovery_pin(suffix: &str) -> recovery::Incarnation {
    let raw = std::env::var(format!("RSUITE_RECOVERY_PIN_{}", suffix.to_uppercase())).unwrap();
    let values: Vec<String> = serde_json::from_str(&raw).unwrap();
    recovery::Incarnation::new(&values[0], &values[1], &values[2]).unwrap()
}

#[tokio::test]
async fn real_exhaustion_discovery_to_resolution() {
    use recovery::{ScopedRecovery, RecoveryError, SourceObservation, AdvisoryObservation, GapLatch};
    use repository::CheckpointResolution;
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let a = scope(2);
    let b = scope(3);
    let owner = pool(pg, "outbox_a").await;
    let other = pool(pg, "outbox_b").await;
    let repo_a = InboxRepository::new(a, "identity").unwrap();
    let repo_b = InboxRepository::new(b, "identity").unwrap();
    let recovery_a = ScopedRecovery::new(connect(nats, "recovery-a").await, a, recovery_pin("a")).unwrap();
    let recovery_b = ScopedRecovery::new(connect(nats, "recovery-b").await, b, recovery_pin("b")).unwrap();
    let wrong = ScopedRecovery::new(connect(nats, "recovery-a").await, b, recovery_pin("b")).unwrap();
    assert_eq!(wrong.discover(1).await.unwrap_err(), RecoveryError::IncarnationMismatch);
    assert_eq!(recovery_a.discover(0).await.unwrap_err(), RecoveryError::InvalidEvidence);
    assert_eq!(recovery_a.discover(2).await.unwrap_err(), RecoveryError::Unavailable);
    assert_eq!(recovery_a.next_advisory(&repo_a, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(recovery_a.inspect_source(&repo_a, &owner, 1).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(recovery_a.inspect_next_advisory(&repo_a, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    let evidence_a = recovery_a.discover(1).await.unwrap();
    let evidence_b = recovery_b.discover(1).await.unwrap();
    assert_eq!(evidence_a.advisory_sequence(), 1);
    assert_eq!(evidence_b.advisory_sequence(), 1);
    assert_eq!(recovery_a.resolve(&evidence_a, &repo_a, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    for (pool, suffix) in [(&owner, "a"), (&other, "b")] {
        let raw = std::env::var(format!("RSUITE_RECOVERY_PIN_{}", suffix.to_uppercase())).unwrap();
        let values: Vec<String> = serde_json::from_str(&raw).unwrap();
        sqlx::query("INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created)
            SELECT organization_id,'identity',$1,$2,$3 FROM r_suite.organization_identity")
            .bind(&values[0]).bind(&values[1]).bind(&values[2]).execute(pool).await.unwrap();
    }
    assert_eq!(recovery_a.next_advisory(&repo_a, &owner).await.unwrap(), 1);
    assert_eq!(recovery_a.next_advisory(&repo_b, &other).await.unwrap_err(), RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_a.next_advisory(&repo_a, &other).await.unwrap_err(), RecoveryError::Inbox(InboxError::ScopeMismatch));
    sqlx::query("UPDATE identity.recovery_checkpoint SET consumer_created='2026-01-01T00:00:00Z'").execute(&owner).await.unwrap();
    assert_eq!(recovery_a.next_advisory(&repo_a, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(recovery_a.resolve(&evidence_a, &repo_a, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(recovery_a.inspect_source(&repo_a, &owner, 1).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    let values: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    sqlx::query("UPDATE identity.recovery_checkpoint SET consumer_created=$1").bind(&values[2]).execute(&owner).await.unwrap();
    assert_eq!(evidence_a.sequence(), 1);
    assert_eq!(evidence_b.sequence(), 1);
    assert_eq!(evidence_a.envelope().id(), EventId::new([71;16]).unwrap());
    assert_eq!(evidence_b.envelope().id(), EventId::new([72;16]).unwrap());
    assert_eq!(evidence_a.envelope().scope(), a);
    assert_eq!(evidence_b.envelope().scope(), b);
    assert_eq!(recovery_b.resolve(&evidence_a, &repo_b, &other).await.unwrap_err(), RecoveryError::IncarnationMismatch);
    let unrelated = InboxRepository::new(a, "unrelated-handler").unwrap();
    assert_eq!(recovery_a.resolve(&evidence_a, &unrelated, &owner).await.unwrap_err(), RecoveryError::InvalidEvidence);
    assert_eq!(recovery_a.resolve(&evidence_a, &repo_a, &other).await.unwrap_err(), RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_a.resolve(&evidence_a, &repo_b, &other).await.unwrap_err(), RecoveryError::Inbox(InboxError::ScopeMismatch));
    // Simulate prior committed domain effect whose ACK never reached the broker.
    let before_a = state(&owner).await;
    let before_b = state(&other).await;
    assert_eq!(recovery_a.latch_next_gap(&repo_a, &owner).await.unwrap(),
        GapLatch::NotObserved);
    let no_incidents: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_incident")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(no_incidents, 0);
    assert_eq!(recovery_a.inspect_next_advisory(&repo_a, &owner).await.unwrap(),
        AdvisoryObservation::Ready { advisory_sequence: 1, source_sequence: 1 });
    assert_eq!(recovery_b.inspect_next_advisory(&repo_b, &other).await.unwrap(),
        AdvisoryObservation::Ready { advisory_sequence: 1, source_sequence: 1 });
    assert_eq!(recovery_a.inspect_next_advisory(&repo_a, &other).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_a.inspect_next_advisory(&repo_b, &other).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_a.inspect_source(&repo_a, &owner, 0).await.unwrap_err(), RecoveryError::InvalidEvidence);
    assert_eq!(recovery_a.inspect_source(&repo_a, &owner, u64::MAX).await.unwrap_err(), RecoveryError::InvalidEvidence);
    assert_eq!(recovery_a.inspect_source(&repo_a, &other, 1).await.unwrap_err(), RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_a.inspect_source(&repo_b, &other, 1).await.unwrap_err(), RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(wrong.inspect_source(&repo_b, &other, 1).await.unwrap_err(), RecoveryError::IncarnationMismatch);
    assert_eq!(recovery_a.inspect_source(&repo_a, &owner, 2).await.unwrap(), SourceObservation::MissingRetainedEvidence { sequence: 2 });
    assert_eq!(recovery_a.inspect_source(&repo_a, &owner, 1).await.unwrap(), SourceObservation::NoTerminalReceipt { sequence: 1 });
    assert_eq!(recovery_b.inspect_source(&repo_b, &other, 1).await.unwrap(), SourceObservation::NoTerminalReceipt { sequence: 1 });
    assert_eq!(state(&owner).await, before_a);
    assert_eq!(state(&other).await, before_b);
    assert_eq!(recovery_a.next_advisory(&repo_a, &owner).await.unwrap(), 1);
    let event_b = evidence_b.envelope();
    repo_b.process(&other, &event_b.subject(), &event_b.encode(), effect).await.unwrap();
    assert_eq!(recovery_b.inspect_source(&repo_b, &other, 1).await.unwrap(), SourceObservation::Applied { sequence: 1 });
    assert_eq!(recovery_b.next_advisory(&repo_b, &other).await.unwrap(), 1);
    assert_eq!(recovery_b.resolve(&evidence_b, &repo_b, &other).await.unwrap(), CheckpointResolution::AlreadyApplied);
    assert_eq!(recovery_a.resolve(&evidence_a, &repo_a, &owner).await.unwrap(), CheckpointResolution::Stored);
    assert_eq!(recovery_a.inspect_source(&repo_a, &owner, 1).await.unwrap(), SourceObservation::Quarantined { sequence: 1 });
    // Both tenants are actually enrolled in this separate fixture.
    let scan_a = recovery_a.start_source_scan(&repo_a, &owner).await.unwrap();
    let scan_b = recovery_b.start_source_scan(&repo_b, &other).await.unwrap();
    let page_a = recovery_a.inspect_source_page(&repo_a, &owner, &scan_a, 32).await.unwrap();
    let page_b = recovery_b.inspect_source_page(&repo_b, &other, &scan_b, 32).await.unwrap();
    assert_eq!(page_a.observations(), &[SourceObservation::Quarantined { sequence: 1 }]);
    assert_eq!(page_b.observations(), &[SourceObservation::Applied { sequence: 1 }]);
    assert!(page_a.continuation().is_none() && page_b.continuation().is_none());
    assert!(matches!(recovery_b.inspect_source_page(&repo_b, &other, &scan_a, 1).await,
        Err(RecoveryError::IncarnationMismatch)));
    let repeated = recovery_a.discover(1).await.unwrap();
    assert_eq!(recovery_a.resolve(&repeated, &repo_a, &owner).await.unwrap(), CheckpointResolution::Duplicate);
    assert_eq!(recovery_b.resolve(&recovery_b.discover(1).await.unwrap(), &repo_b, &other).await.unwrap(),
        CheckpointResolution::Duplicate);
    // A fresh worker must resume from the committed cursor, not memory.
    let restarted = ScopedRecovery::new(connect(nats, "recovery-a").await, a, recovery_pin("a")).unwrap();
    let next = restarted.next_advisory(&repo_a, &owner).await.unwrap();
    assert_eq!(next, 2);
    assert_eq!(restarted.inspect_next_advisory(&repo_a, &owner).await.unwrap(),
        AdvisoryObservation::Idle { next_sequence: 2, high_watermark: 1 });
    assert_eq!(restarted.discover(next).await.unwrap_err(), RecoveryError::Unavailable);
    assert_eq!(restarted.next_advisory(&repo_a, &owner).await.unwrap(), 2);
    assert_eq!(recovery_b.next_advisory(&repo_b, &other).await.unwrap(), 2);
    for pool in [&owner, &other] {
        let journal: (i64, i64) = sqlx::query_as("SELECT count(*),max(advisory_sequence) FROM identity.recovery_journal")
            .fetch_one(pool).await.unwrap();
        assert_eq!(journal, (1, 1));
    }
    assert_eq!(state(&owner).await, before_a);
    assert_eq!(state(&other).await, (before_b.0 + 1, before_b.1 + 1));
    let frame: Vec<u8> = sqlx::query_scalar("SELECT frame FROM identity.event_quarantine WHERE event_id='47474747-4747-4747-4747-474747474747'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(frame, evidence_a.envelope().encode());
    // Deliberate fixture-only corruption preserves the key but changes its frame.
    let conflicting = EventEnvelope::new(evidence_a.envelope().id(), a,
        EventKind::new("organization-updated").unwrap(), EventVersion::new(1).unwrap(),
        101, b"conflicting receipt").unwrap();
    sqlx::query("UPDATE identity.event_quarantine SET frame=$1 WHERE event_id='47474747-4747-4747-4747-474747474747'")
        .bind(conflicting.encode()).execute(&owner).await.unwrap();
    assert_eq!(recovery_a.inspect_source(&repo_a, &owner, 1).await.unwrap_err(), RecoveryError::Inbox(InboxError::Collision));
    sqlx::query("UPDATE identity.event_quarantine SET frame=$1 WHERE event_id='47474747-4747-4747-4747-474747474747'")
        .bind(frame).execute(&owner).await.unwrap();
    assert_eq!(recovery_a.next_advisory(&repo_a, &owner).await.unwrap(), 2);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.event_quarantine WHERE event_id='48484848-4848-4848-4848-484848484848'")
        .fetch_one(&other).await.unwrap();
    assert_eq!(count, 0);
}


// Invoked by the real fixture across finite byte/count pressure and recovery.
#[tokio::test]
async fn real_advisory_saturation_latch() {
    use recovery::{ScopedRecovery, SaturationLatch, RecoveryError, SaturationReview};
    use repository::{IncidentDisposition, IncidentReason, IncidentObservation};
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg: u16 = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let phase = std::env::var("RSUITE_SATURATION_PHASE").unwrap();
    let owner = pool(pg, "outbox_a").await;
    let other = pool(pg, "outbox_b").await;
    let a = scope(2);
    let repo = InboxRepository::new(a, "identity").unwrap();
    let recovery = ScopedRecovery::new(connect(nats, "recovery-a").await, a, recovery_pin("a")).unwrap();
    assert_eq!(recovery.latch_saturation(&repo, &other).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    let before = state(&owner).await;
    let initial = recovery.inspect_incidents(&repo, &owner).await.unwrap();
    let result = recovery.latch_saturation(&repo, &owner).await.unwrap();
    match phase.as_str() {
        "healthy" | "restored" => assert_eq!(result, SaturationLatch::NotObserved),
        "bytes" => assert_eq!(result, SaturationLatch::Latched {
            high_watermark: 1, disposition: IncidentDisposition::Recorded }),
        "count" => assert_eq!(result, SaturationLatch::Latched {
            high_watermark: 1, disposition: IncidentDisposition::Existing }),
        _ => panic!("unexpected saturation fixture phase"),
    }
    let review = recovery.review_saturation(&repo, &owner).await.unwrap();
    match phase.as_str() {
        "healthy" => assert_eq!(review, SaturationReview::NoIncident),
        "bytes" | "count" => assert_eq!(review, SaturationReview::StillSaturated),
        "restored" => assert_eq!(review, SaturationReview::AdvisoryNotDrained),
        _ => unreachable!(),
    }
    assert_eq!(recovery.review_saturation(&repo, &other).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    let final_snapshot = recovery.inspect_incidents(&repo, &owner).await.unwrap();
    assert_eq!((final_snapshot.generation, final_snapshot.current_cursor), (1, 1));
    if phase == "healthy" {
        assert!(final_snapshot.incidents.is_empty());
    } else {
        assert_eq!(final_snapshot.incidents, vec![IncidentObservation {
            reason: IncidentReason::Saturated, observed_cursor: 1, observed_high: 1,
        }]);
    }
    if phase != "bytes" { assert_eq!(initial, final_snapshot); }
    assert_eq!(recovery.next_advisory(&repo, &owner).await.unwrap(), 2);
    let journal: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_journal")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(journal, 1);
    assert_eq!(state(&owner).await, before);
}

// Invoked after the existing cleanup fixture has deleted a real unprocessed advisory.
#[tokio::test]
async fn real_advisory_gap_observation() {
    use recovery::{ScopedRecovery, AdvisoryObservation, SourceObservation, RecoveryError, GapLatch, SaturationReview};
    use repository::{IncidentDisposition, IncidentReason, IncidentObservation, ReviewDisposition};
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg: u16 = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner = pool(pg, "outbox_a").await;
    let other = pool(pg, "outbox_b").await;
    let a = scope(2);
    let b = scope(3);
    let repo_a = InboxRepository::new(a, "identity").unwrap();
    let repo_b = InboxRepository::new(b, "identity").unwrap();
    let recovery_a = ScopedRecovery::new(connect(nats, "recovery-a").await, a, recovery_pin("a")).unwrap();
    let recovery_b = ScopedRecovery::new(connect(nats, "recovery-b").await, b, recovery_pin("b")).unwrap();
    let before = state(&other).await;
    let initial: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_incident")
        .fetch_one(&other).await.unwrap();
    assert_eq!(initial, 0);
    assert_eq!(recovery_b.review_gap(&repo_b, &other).await.unwrap(), recovery::GapReview::NoGapIncident);
    let empty = recovery_b.inspect_incidents(&repo_b, &other).await.unwrap();
    assert_eq!((empty.generation, empty.current_cursor), (1, 1));
    assert!(empty.incidents.is_empty());
    let a_snapshot = recovery_a.inspect_incidents(&repo_a, &owner).await.unwrap();
    assert_eq!((a_snapshot.generation, a_snapshot.current_cursor), (1, 2));
    assert_eq!(a_snapshot.incidents, vec![IncidentObservation {
        reason: IncidentReason::Saturated, observed_cursor: 1, observed_high: 1,
    }]);
    assert_eq!(recovery_b.inspect_incidents(&repo_b, &owner).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_b.inspect_incidents(&repo_a, &owner).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_a.latch_next_gap(&repo_a, &owner).await.unwrap(), GapLatch::NotObserved);
    assert_eq!(recovery_b.latch_next_gap(&repo_b, &owner).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_b.latch_next_gap(&repo_a, &owner).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_a.inspect_next_advisory(&repo_a, &owner).await.unwrap(),
        AdvisoryObservation::Idle { next_sequence: 3, high_watermark: 2 });
    assert_eq!(recovery_b.inspect_next_advisory(&repo_b, &other).await.unwrap(),
        AdvisoryObservation::Gap { advisory_sequence: 2, high_watermark: 2 });
    assert_eq!(recovery_b.inspect_source(&repo_b, &other, 2).await.unwrap(),
        SourceObservation::NoTerminalReceipt { sequence: 2 });
    assert_eq!(recovery_b.discover(2).await.unwrap_err(), RecoveryError::Unavailable);
    assert_eq!(recovery_b.next_advisory(&repo_b, &other).await.unwrap(), 2);
    let journal: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_journal")
        .fetch_one(&other).await.unwrap();
    assert_eq!(recovery_b.latch_next_gap(&repo_b, &other).await.unwrap(),
        GapLatch::Latched { advisory_sequence: 2, high_watermark: 2, disposition: IncidentDisposition::Recorded });
    let recorded: (i64, i64, String) = sqlx::query_as(
        "SELECT observed_cursor,observed_high,observed_at::text FROM identity.recovery_incident WHERE reason='gap'")
        .fetch_one(&other).await.unwrap();
    assert_eq!((recorded.0, recorded.1), (1, 2));
    assert_eq!(recovery_b.latch_next_gap(&repo_b, &other).await.unwrap(),
        GapLatch::Latched { advisory_sequence: 2, high_watermark: 2, disposition: IncidentDisposition::Existing });
    let repeated: (i64, i64, String) = sqlx::query_as(
        "SELECT observed_cursor,observed_high,observed_at::text FROM identity.recovery_incident WHERE reason='gap'")
        .fetch_one(&other).await.unwrap();
    assert_eq!(recorded, repeated);
    let latched = recovery_b.inspect_incidents(&repo_b, &other).await.unwrap();
    assert_eq!((latched.generation, latched.current_cursor), (1, 1));
    assert_eq!(latched.incidents, vec![IncidentObservation {
        reason: IncidentReason::Gap, observed_cursor: 1, observed_high: 2,
    }]);
    assert_eq!(recovery_b.inspect_incidents(&repo_b, &other).await.unwrap(), latched);
    assert_eq!(recovery_a.inspect_incidents(&repo_a, &owner).await.unwrap(), a_snapshot);
    assert_eq!(recovery_a.review_saturation(&repo_a, &owner).await.unwrap(),
        SaturationReview::EvidenceComplete { generation: 1, cursor: 2, source_high: 2 });
    assert_eq!(recovery_b.review_saturation(&repo_b, &other).await.unwrap(),
        SaturationReview::GapPresent);
    assert_eq!(recovery_b.review_gap(&repo_b, &other).await.unwrap(),
        recovery::GapReview::SourceNotTerminal { sequence: 2 });
    assert_eq!(recovery_b.review_gap(&repo_b, &owner).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_a.inspect_incidents(&repo_a, &owner).await.unwrap(), a_snapshot);
    assert_eq!(recovery_b.inspect_incidents(&repo_b, &other).await.unwrap(), latched);
    let review_id = [91; 16];
    assert_eq!(recovery_a.revalidate_saturation_review(&repo_a, &owner, review_id).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(recovery_a.revalidate_saturation_review(&repo_a, &other, review_id).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_b.revalidate_saturation_review(&repo_b, &other, review_id).await.unwrap_err(),
        RecoveryError::InvalidEvidence);
    let no_reviews: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_review")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(no_reviews, 0);
    assert_eq!(recovery_a.record_saturation_review(&repo_a, &other, review_id).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery_b.record_saturation_review(&repo_b, &other, review_id).await.unwrap_err(),
        RecoveryError::InvalidEvidence);
    assert_eq!(recovery_a.record_saturation_review(&repo_a, &owner, [0;16]).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
    assert_eq!(recovery_a.record_saturation_review(&repo_a, &owner, review_id).await.unwrap(),
        ReviewDisposition::Recorded);
    assert_eq!(recovery_a.record_saturation_review(&repo_a, &owner, review_id).await.unwrap(),
        ReviewDisposition::Duplicate);
    let audit: (i64, i64, i64, i64, i64, Vec<String>) = sqlx::query_as(
        "SELECT generation,review_cursor,source_high,observed_cursor,observed_high,outcomes FROM identity.recovery_review")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(audit, (1, 2, 2, 1, 1, vec!["quarantined".to_owned(), "quarantined".to_owned()]));
    for _ in 0..2 {
        assert_eq!(recovery_a.revalidate_saturation_review(&repo_a, &owner, review_id).await.unwrap(),
            SaturationReview::EvidenceComplete { generation: 1, cursor: 2, source_high: 2 });
    }
    assert_eq!(recovery_a.revalidate_saturation_review(&repo_a, &owner, [92;16]).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    let frames: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT frame FROM identity.event_quarantine ORDER BY stream_sequence")
        .fetch_all(&owner).await.unwrap();
    let a_pin: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    let a_pin = [&a_pin[0][..], &a_pin[1][..], &a_pin[2][..]];
    assert_eq!(repo_a.record_saturation_review(&owner, review_id, &a_snapshot, &frames[..1], a_pin).await.unwrap_err(),
        InboxError::Collision);
    assert_eq!(repo_a.revalidate_saturation_review(&owner, review_id, &a_snapshot, &frames[..1], a_pin).await.unwrap_err(),
        InboxError::Collision);
    let mut stale = a_snapshot.clone();
    stale.current_cursor = 1;
    assert_eq!(repo_a.revalidate_saturation_review(&owner, review_id, &stale, &frames, a_pin).await.unwrap_err(),
        InboxError::TerminalConflict);
    assert!(sqlx::query("UPDATE identity.recovery_review SET review_cursor=review_cursor").execute(&owner).await.is_err());
    assert!(sqlx::query("DELETE FROM identity.recovery_review").execute(&owner).await.is_err());
    assert!(sqlx::query("TRUNCATE identity.recovery_review").execute(&owner).await.is_err());
    let reviews: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_review").fetch_one(&owner).await.unwrap();
    assert_eq!(reviews, 1);
    assert_eq!(recovery_a.inspect_incidents(&repo_a, &owner).await.unwrap(), a_snapshot);
    assert_eq!(recovery_b.inspect_incidents(&repo_b, &other).await.unwrap(), latched);
    let pin: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_B").unwrap()).unwrap();
    let pin = [&pin[0][..], &pin[1][..], &pin[2][..]];
    assert_eq!(repo_b.incident_snapshot(&other, [pin[0], pin[1], "2026-01-01T00:00:00Z"]).await.unwrap_err(),
        InboxError::TerminalConflict);
    let unrelated = InboxRepository::new(b, "not-enrolled").unwrap();
    assert_eq!(unrelated.incident_snapshot(&other, pin).await.unwrap_err(), InboxError::TerminalConflict);
    assert_eq!(repo_b.record_gap_incident(&other, 1, 2, pin).await.unwrap_err(), InboxError::TerminalConflict);
    assert_eq!(repo_b.record_gap_incident(&other, 2, 1, pin).await.unwrap_err(), InboxError::InvalidTerminalDecision);
    assert_eq!(repo_b.record_gap_incident(&other, 0, 2, pin).await.unwrap_err(), InboxError::InvalidTerminalDecision);
    let a_gaps: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_incident WHERE reason='gap'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(a_gaps, 0);
    let incidents: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_incident")
        .fetch_one(&other).await.unwrap();
    assert_eq!((journal, incidents), (1, 1));
    assert_eq!(state(&other).await, before);
}


#[tokio::test]
async fn real_recovery_rejects_recreated_topology() {
    use recovery::{ScopedRecovery, RecoveryError};
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let recovery = ScopedRecovery::new(connect(nats, "recovery-a").await, scope(2), recovery_pin("a")).unwrap();
    assert_eq!(recovery.discover(1).await.unwrap_err(), RecoveryError::IncarnationMismatch);
}


// Invoked directly as a separate test executable by the Linux fixture.
// No production fault hook: the parent controls the database barrier and
// kills this process, not the cargo wrapper.
#[tokio::test]
#[ignore = "requires parent process crash fixture"]
async fn real_recovery_crash_worker() {
    use recovery::{ScopedRecovery, RecoveryError};
    use repository::CheckpointResolution;
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg: u16 = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let mode = std::env::var("RSUITE_CRASH_MODE").unwrap();
    let owner = PgPoolOptions::new().max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&format!("postgres://outbox_fixture_owner:fixture-outbox-owner@127.0.0.1:{pg}/outbox_a?sslmode=disable"))
        .await.unwrap();
    sqlx::query("SET application_name='rsuite-crash-worker'").execute(&owner).await.unwrap();
    let a = scope(2);
    let repo = InboxRepository::new(a, "identity").unwrap();
    let recovery = ScopedRecovery::new(connect(nats, "recovery-a").await, a, recovery_pin("a")).unwrap();
    match mode.as_str() {
        "before" | "after" => {
            assert_eq!(recovery.next_advisory(&repo, &owner).await.unwrap(), 2);
            let result = recovery.recover_next(&repo, &owner).await.unwrap();
            assert_eq!(result, CheckpointResolution::Stored);
            assert_eq!(mode, "after", "precommit worker escaped the database barrier");
            // Marker is written only after recover_next returned from commit.
            std::fs::write(std::env::var("RSUITE_CRASH_MARKER").unwrap(), b"committed").unwrap();
            std::future::pending::<()>().await;
        }
        "restart" => {
            assert_eq!(recovery.next_advisory(&repo, &owner).await.unwrap(), 3);
            let prior = recovery.discover(2).await.unwrap();
            assert_eq!(prior.envelope().id(), EventId::new([74;16]).unwrap());
            assert_eq!(recovery.resolve(&prior, &repo, &owner).await.unwrap(), CheckpointResolution::Duplicate);
            assert_eq!(recovery.recover_next(&repo, &owner).await.unwrap_err(), RecoveryError::Unavailable);
            assert_eq!(recovery.next_advisory(&repo, &owner).await.unwrap(), 3);
        }
        _ => panic!("unknown crash fixture mode"),
    }
}


#[tokio::test]
async fn real_admitted_producer_and_uncertain_publication_reconciliation() {
    use recovery::{ScopedRecovery, RecoveryError};
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let a = scope(2);
    let owner = pool(pg, "admission_a").await;
    let other = pool(pg, "outbox_b").await;
    let repo = InboxRepository::new(a, "identity").unwrap();
    let pin = recovery_pin("a");
    let recovery = ScopedRecovery::new(connect(nats, "recovery-a").await, a, pin.clone()).unwrap();
    let mut producer = ScopedProducer::new(connect(nats, "producer-a").await, a);
    let first = event(a, 170);
    let second = event(a, 171);
    use recovery::{PendingReconciliation, PendingAdmissionObservation, SourceObservation};
    let empty_scan = recovery.start_source_scan(&repo, &owner).await.unwrap();
    let empty = recovery.inspect_source_page(&repo, &owner, &empty_scan, 1).await.unwrap();
    assert_eq!(empty.high_watermark(), 0);
    assert!(empty.observations().is_empty());
    assert!(empty.continuation().is_none());
    assert_eq!(recovery.inspect_pending(&repo, &owner).await.unwrap(), PendingAdmissionObservation::Idle);
    assert_eq!(recovery.inspect_pending(&repo, &other).await.unwrap_err(), RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery.reconcile_pending(&repo, &owner).await.unwrap(), PendingReconciliation::Idle);
    assert_eq!(recovery.reconcile_pending(&repo, &other).await.unwrap_err(), RecoveryError::Inbox(InboxError::ScopeMismatch));
    let unrelated = InboxRepository::new(a, "not-enrolled").unwrap();
    assert_eq!(recovery.reconcile_pending(&unrelated, &owner).await.unwrap_err(), RecoveryError::InvalidEvidence);
    sqlx::query("UPDATE identity.recovery_checkpoint SET consumer_created='2026-01-01T00:00:00Z'").execute(&owner).await.unwrap();
    assert_eq!(recovery.reconcile_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(recovery.inspect_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    let values: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    assert_eq!(unrelated.load_pending_admission(&owner, [&values[0], &values[1], &values[2]]).await.unwrap_err(), InboxError::TerminalConflict);
    sqlx::query("UPDATE identity.recovery_checkpoint SET consumer_created=$1").bind(&values[2]).execute(&owner).await.unwrap();
    assert_eq!(recovery.publish_admitted(&repo, &other, &mut producer, &first).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery.publish_admitted(&repo, &owner, &mut producer, &event(scope(3), 170)).await.unwrap_err(),
        RecoveryError::InvalidEvidence);
    assert_eq!(recovery.publish_admitted(&repo, &owner, &mut producer, &first).await.unwrap(), 1);
    let initial_scan = recovery.start_source_scan(&repo, &owner).await.unwrap();
    for invalid in [0, 33] {
        assert!(matches!(recovery.inspect_source_page(&repo, &owner, &initial_scan, invalid).await,
            Err(RecoveryError::InvalidEvidence)));
    }
    assert!(matches!(recovery.inspect_source_page(&repo, &other, &initial_scan, 1).await,
        Err(RecoveryError::Inbox(InboxError::ScopeMismatch))));
    // This isolated broker only enrolls tenant A; a foreign scope must
    // reject the opaque cursor before any broker or database request.
    let foreign = ScopedRecovery::new(connect(nats, "recovery-a").await, scope(3), pin.clone()).unwrap();
    let foreign_repo = InboxRepository::new(scope(3), "identity").unwrap();
    assert!(matches!(foreign.inspect_source_page(&foreign_repo, &other, &initial_scan, 1).await,
        Err(RecoveryError::IncarnationMismatch)));
    // Persist the second reservation, then deliberately split publication
    // and database confirmation to simulate loss of the producer response.
    assert_eq!(recovery.reserve_publication(&repo, &owner, &second).await.unwrap(), 2);
    assert_eq!(recovery.inspect_pending(&repo, &owner).await.unwrap(), PendingAdmissionObservation::MissingRetainedEvidence { sequence: 2 });
    assert_eq!(recovery.reconcile_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Unavailable);
    // Trusted fixture owner deliberately corrupts the persisted evidence.
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_frame=$1")
        .bind(vec![0u8;53]).execute(&owner).await.unwrap();
    assert_eq!(recovery.reconcile_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::InvalidEnvelope));
    assert_eq!(recovery.inspect_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::InvalidEnvelope));
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_frame=$1, admission_event='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'")
        .bind(second.encode()).execute(&owner).await.unwrap();
    assert_eq!(recovery.reconcile_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::Collision));
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_event='abababab-abab-abab-abab-abababababab'").execute(&owner).await.unwrap();
    assert_eq!(recovery.reconcile_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Unavailable);

    assert_eq!(recovery.reconcile_publication(&repo, &owner, &second).await.unwrap_err(), RecoveryError::Unavailable);
    assert_eq!(recovery.reserve_publication(&repo, &owner, &second).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    // The reserved sequence is two: an intentionally incorrect expected
    // last sequence must not create another retained message.
    assert!(producer.publish_expected(&second, 3).await.is_err());
    assert_eq!(recovery.reconcile_publication(&repo, &owner, &second).await.unwrap_err(), RecoveryError::Unavailable);
    assert_eq!(producer.publish_expected(&second, 2).await.unwrap().sequence(), 2);
    assert_eq!(recovery.inspect_pending(&repo, &owner).await.unwrap(), PendingAdmissionObservation::ExactRetainedPublication { sequence: 2 });
    assert_eq!(recovery.inspect_pending_sequence(&repo, &owner).await.unwrap(),
        recovery::PendingSequenceStatus::ExactRetainedPublication { sequence: 2, source_high: 2 });
    assert_eq!(recovery.inspect_pending_terminal(&repo,&owner).await.unwrap(),
        recovery::PendingTerminalObservation::Pending { position:recovery::PendingSequenceStatus::ExactRetainedPublication {
            sequence:2,source_high:2 },terminal:repository::TerminalOutcome::Missing });
    let changed = EventEnvelope::new(second.id(), a, EventKind::new("organization-updated").unwrap(),
        EventVersion::new(1).unwrap(), 101, b"different bytes").unwrap();
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_frame=$1")
        .bind(changed.encode()).execute(&owner).await.unwrap();
    assert_eq!(recovery.inspect_pending(&repo, &owner).await.unwrap_err(), RecoveryError::InvalidEvidence);
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_frame=$1")
        .bind(second.encode()).execute(&owner).await.unwrap();
    let still_pending: (i64, i64, Vec<u8>) = sqlx::query_as("SELECT admission_floor, admission_sequence, admission_frame FROM identity.recovery_checkpoint")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(still_pending, (1, 2, second.encode()));
    // Exact successful publication is not a cancellation fence.
    assert_eq!(recovery.cancel_fenced_pending(&repo, &owner).await.unwrap_err(), RecoveryError::InvalidEvidence);
    drop(producer);
    drop(recovery);
    let restarted = ScopedRecovery::new(connect(nats, "recovery-a").await, a, pin).unwrap();
    assert_eq!(restarted.reconcile_publication(&repo, &owner, &first).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::Collision));
    let receipt_pin = [&values[0][..],&values[1][..],&values[2][..]];
    assert!(repo.inspect_admission_confirmation(&owner,&first,1,1,receipt_pin).await.unwrap());
    assert!(!repo.inspect_admission_confirmation(&owner,&second,1,2,receipt_pin).await.unwrap());
    assert!(matches!(repo.inspect_admission_finalization(&owner,&second,1,2,receipt_pin).await.unwrap(),
        repository::AdmissionFinalization::NoReceipt));
    assert!(matches!(repo.inspect_admission_finalization(&owner,&first,1,1,receipt_pin).await.unwrap(),
        repository::AdmissionFinalization::Confirmed));
    assert_eq!(repo.inspect_admission_confirmation(&other,&second,1,2,receipt_pin).await.unwrap_err(),InboxError::ScopeMismatch);
    // The restarted worker requires no producer credentials or caller event.
    assert_eq!(restarted.reconcile_pending(&repo, &owner).await.unwrap(),
        PendingReconciliation::Confirmed { sequence: 2 });
    assert!(repo.inspect_admission_confirmation(&owner,&second,1,2,receipt_pin).await.unwrap());
    assert!(matches!(repo.inspect_admission_finalization(&owner,&second,1,2,receipt_pin).await.unwrap(),
        repository::AdmissionFinalization::Confirmed));
    assert_eq!(repo.inspect_admission_finalization(&other,&second,1,2,receipt_pin).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_admission_finalization(&owner,&first,1,2,receipt_pin).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_admission_confirmation(&owner,&first,1,2,receipt_pin).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_admission_confirmation(&owner,&changed,1,2,receipt_pin).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_admission_confirmation(&owner,&second,2,2,receipt_pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_admission_confirmation(&owner,&second,1,0,receipt_pin).await.unwrap_err(),InboxError::InvalidTerminalDecision);
    assert_eq!(restarted.reconcile_pending(&repo, &owner).await.unwrap(), PendingReconciliation::Idle);
    let durable: (i64, bool) = sqlx::query_as("SELECT admission_floor, admission_event IS NULL FROM identity.recovery_checkpoint")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(durable, (2, true));
    let fixed = restarted.inspect_source_page(&repo, &owner, &initial_scan, 32).await.unwrap();
    assert_eq!(fixed.high_watermark(), 1);
    assert_eq!(fixed.observations(), &[SourceObservation::NoTerminalReceipt { sequence: 1 }]);
    assert!(fixed.continuation().is_none());
    let scan = restarted.start_source_scan(&repo, &owner).await.unwrap();
    let page = restarted.inspect_source_page(&repo, &owner, &scan, 1).await.unwrap();
    assert_eq!(page.high_watermark(), 2);
    assert_eq!(page.observations(), &[SourceObservation::NoTerminalReceipt { sequence: 1 }]);
    let continuation = page.continuation().unwrap();
    let last = restarted.inspect_source_page(&repo, &owner, continuation, 32).await.unwrap();
    assert_eq!(last.high_watermark(), 2);
    assert_eq!(last.observations(), &[SourceObservation::NoTerminalReceipt { sequence: 2 }]);
    assert!(last.continuation().is_none());
    let all = restarted.inspect_source_page(&repo, &owner, &scan, 32).await.unwrap();
    assert_eq!(all.observations(), &[SourceObservation::NoTerminalReceipt { sequence: 1 },
        SourceObservation::NoTerminalReceipt { sequence: 2 }]);
    // Fixture-only checkpoint movement invalidates the old diagnostic cursor.
    sqlx::query("UPDATE identity.recovery_checkpoint SET last_advisory=1").execute(&owner).await.unwrap();
    assert!(matches!(restarted.inspect_source_page(&repo, &owner, &scan, 1).await,
        Err(RecoveryError::Inbox(InboxError::TerminalConflict))));
    sqlx::query("UPDATE identity.recovery_checkpoint SET last_advisory=0").execute(&owner).await.unwrap();
    assert_eq!(restarted.next_advisory(&repo, &owner).await.unwrap(), 1);
    let journal: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_journal").fetch_one(&owner).await.unwrap();
    assert_eq!(journal, 0);
    assert_eq!(state(&owner).await, (0, 0));
    // Fixture-only trusted observation: the review must never equate a
    // healthy broker with terminal receipts for every retained event.
    let values: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    let pin = [&values[0][..], &values[1][..], &values[2][..]];
    repo.record_saturation_incident(&owner, 0, 0, pin).await.unwrap();
    assert_eq!(restarted.review_saturation(&repo, &owner).await.unwrap(),
        recovery::SaturationReview::SourceNotTerminal { sequence: 1 });
    let incident = restarted.inspect_incidents(&repo, &owner).await.unwrap();
    assert_eq!(incident.incidents.len(), 1);
    assert_eq!(restarted.record_saturation_review(&repo, &owner, [92;16]).await.unwrap_err(),
        RecoveryError::InvalidEvidence);
    // Inject a valid pending tuple only as the trusted fixture owner.
    let third = event(a, 172);
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_event='acacacac-acac-acac-acac-acacacacacac', admission_frame=$1, admission_sequence=3")
        .bind(third.encode()).execute(&owner).await.unwrap();
    assert_eq!(restarted.review_saturation(&repo, &owner).await.unwrap(),
        recovery::SaturationReview::PendingAdmission);
    assert_eq!(restarted.record_saturation_review(&repo, &owner, [92;16]).await.unwrap_err(),
        RecoveryError::InvalidEvidence);
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_event=NULL, admission_frame=NULL, admission_sequence=NULL")
        .execute(&owner).await.unwrap();
    assert_eq!(restarted.inspect_incidents(&repo, &owner).await.unwrap(), incident);
    assert_eq!(restarted.next_advisory(&repo, &owner).await.unwrap(), 1);
    assert_eq!(state(&owner).await, (0, 0));
}


#[tokio::test]
async fn real_admission_cancellation_fences_late_publish() {
    use recovery::{ScopedRecovery, RecoveryError, PendingAdmissionObservation};
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let b = scope(3);
    let owner = pool(pg, "admission_b").await;
    let other = pool(pg, "admission_a").await;
    let repo = InboxRepository::new(b, "identity").unwrap();
    let recovery = ScopedRecovery::new(connect(nats, "recovery-b").await, b, recovery_pin("b")).unwrap();
    let mut producer = ScopedProducer::new(connect(nats, "producer-b").await, b);
    let pending = event(b, 181);
    let occupied = event(b, 182);
    let next = event(b, 183);
    let raw: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_B").unwrap()).unwrap();
    let pin = [&raw[0][..],&raw[1][..],&raw[2][..]];
    assert!(repo.inspect_admission_cancellation(&owner,&pending,1,1,pin).await.unwrap().is_none());
    assert_eq!(repo.inspect_admission_cancellation(&other,&pending,1,1,pin).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(recovery.cancel_fenced_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(recovery.reserve_publication(&repo, &owner, &pending).await.unwrap(), 1);
    assert_eq!(recovery.cancel_fenced_pending(&repo, &other).await.unwrap_err(), RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery.cancel_fenced_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Unavailable);
    assert_eq!(recovery.inspect_pending_sequence(&repo, &owner).await.unwrap(),
        recovery::PendingSequenceStatus::Unallocated { sequence: 1, source_high: 0 });
    // Deliberately simulate a conflicting publisher, outside the trusted
    // admission boundary. This consumes the reserved sequence, not a fake
    // control event or an automatic fence publication.
    assert_eq!(producer.publish_expected(&occupied, 1).await.unwrap().sequence(), 1);
    assert_eq!(recovery.inspect_pending(&repo, &owner).await.unwrap(), PendingAdmissionObservation::DistinctRetainedOccupant { sequence: 1 });
    assert_eq!(recovery.inspect_pending_sequence(&repo, &owner).await.unwrap(),
        recovery::PendingSequenceStatus::DistinctRetainedOccupant { sequence: 1, source_high: 1 });
    let before_cancel: (i64, i64, Vec<u8>) = sqlx::query_as("SELECT admission_floor, admission_sequence, admission_frame FROM identity.recovery_checkpoint")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(before_cancel, (0, 1, pending.encode()));
    let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.admission_cancellation").fetch_one(&owner).await.unwrap();
    assert_eq!(audit_count, 0);
    assert_eq!(recovery.reconcile_pending(&repo, &owner).await.unwrap_err(), RecoveryError::InvalidEvidence);
    assert_eq!(recovery.cancel_fenced_pending(&repo, &owner).await.unwrap(), 1);
    assert!(producer.publish_expected(&pending, 1).await.is_err());
    let audit: (i64, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT source_sequence,pending_frame,occupied_frame FROM identity.admission_cancellation")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(audit, (1, pending.encode(), occupied.encode()));
    let receipt=repo.inspect_admission_cancellation(&owner,&pending,1,1,pin).await.unwrap().unwrap();
    assert_eq!(receipt.generation(),1);
    assert_eq!(receipt.sequence(),1);
    assert_eq!(receipt.occupant().encode(),occupied.encode());
    assert_eq!(repo.inspect_admission_cancellation(&owner,&occupied,1,1,pin).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_admission_cancellation(&owner,&pending,2,1,pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_admission_cancellation(&owner,&pending,1,1,[pin[0],pin[1],"2026-01-01T00:00:00Z"]).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_admission_cancellation(&owner,&pending,1,0,pin).await.unwrap_err(),InboxError::InvalidTerminalDecision);
    assert!(!repo.inspect_admission_confirmation(&owner,&pending,1,1,pin).await.unwrap());
    match repo.inspect_admission_finalization(&owner,&pending,1,1,pin).await.unwrap() {
        repository::AdmissionFinalization::Cancelled(receipt)=>assert_eq!(receipt.occupant().encode(),occupied.encode()),
        _=>panic!("expected exact cancellation"),
    }
    assert_eq!(recovery.cancel_fenced_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(recovery.publish_admitted(&repo, &owner, &mut producer, &next).await.unwrap(), 2);
    assert!(producer.publish_expected(&pending, 1).await.is_err());
    let durable: (i64, bool) = sqlx::query_as("SELECT admission_floor, admission_event IS NULL FROM identity.recovery_checkpoint")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(durable, (2, true));
    assert!(repo.inspect_admission_confirmation(&owner,&next,1,2,pin).await.unwrap());
    assert!(repo.inspect_admission_cancellation(&owner,&next,1,2,pin).await.unwrap().is_none());
    assert_eq!(repo.inspect_admission_cancellation(&owner,&pending,1,1,pin).await.unwrap().unwrap().occupant().encode(),occupied.encode());
    assert_eq!(state(&owner).await, (0, 0));
}


// Separate admitted fixture has two retained events and a latched saturation.
#[tokio::test]
async fn real_maintenance_lifecycle() {
    use recovery::{ScopedRecovery, RecoveryError};
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let a = scope(2);
    let owner = pool(pg, "admission_a").await;
    let repo = InboxRepository::new(a, "identity").unwrap();
    let recovery = ScopedRecovery::new(connect(nats, "recovery-a").await, a, recovery_pin("a")).unwrap();
    use recovery::MaintenanceSeal;
    use repository::{SaturationResolutionCommand, SealDisposition, ReviewDisposition, ResolutionStatus, ActivationStatus};
    let enrolled: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    assert_eq!(repo.inspect_activation(&owner, [&enrolled[0], &enrolled[1], &enrolled[2]]).await.unwrap(),
        ActivationStatus::Ordinary { generation: 1 });
    use repository::{MaintenanceHoldCommand, MaintenanceHoldStatus, MaintenanceDisposition};
    let hold=MaintenanceHoldCommand { hold_id:[250;16], generation:1 };
    use repository::MaintenanceReceipt;
    let original_pin=[&enrolled[0][..],&enrolled[1][..],&enrolled[2][..]];
    use repository::AdmissionBlockers;
    let initial_blockers=AdmissionBlockers { generation:1, cursor:0, sealed:false,
        incident_latched:true, activation_pending:false, maintenance_held:false, pending_reservation:false };
    assert_eq!(repo.inspect_admission_blockers(&owner,original_pin).await.unwrap(),initial_blockers);
    assert!(!initial_blockers.is_clear());
    assert_eq!(repo.inspect_maintenance_receipt(&owner,hold.hold_id,original_pin).await.unwrap(),MaintenanceReceipt::Absent);
    assert_eq!(recovery.inspect_maintenance_hold(&repo,&owner).await.unwrap(),MaintenanceHoldStatus::Clear { generation:1 });
    assert_eq!(recovery.open_maintenance_hold(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Held);
    assert_eq!(recovery.open_maintenance_hold(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Duplicate);
    assert_eq!(repo.inspect_admission_blockers(&owner,original_pin).await.unwrap(),
        AdmissionBlockers { maintenance_held:true,..initial_blockers });
    // Disposable owner corruption: the opening is still unreleased.
    sqlx::query("UPDATE identity.recovery_checkpoint SET maintenance_hold_id=NULL")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_maintenance_hold(&owner,original_pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_maintenance_receipt(&owner,hold.hold_id,original_pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_maintenance_receipt(&owner,[249;16],original_pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_admission_blockers(&owner,original_pin).await.unwrap_err(),InboxError::TerminalConflict);
    sqlx::query("UPDATE identity.recovery_checkpoint SET maintenance_hold_id='fafafafa-fafa-fafa-fafa-fafafafafafa'")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_maintenance_receipt(&owner,hold.hold_id,original_pin).await.unwrap(),
        MaintenanceReceipt::Open { opened_generation:1,current_generation:1 });
    assert_eq!(recovery.release_maintenance_hold(&repo,&owner,hold).await.unwrap_err(),RecoveryError::InvalidEvidence);
    let command = SaturationResolutionCommand { review_id: [231;16],
        fence_id: [232;16], generation: 1, cursor: 0 };
    assert_eq!(recovery.resolve_reviewed_saturation(&repo, &owner, command).await.unwrap_err(),
        RecoveryError::InvalidEvidence);
    let initial = recovery.inspect_drain().await.unwrap();
    assert_eq!((initial.source_high, initial.source_messages, initial.advisory_high), (2, 2, 0));
    assert_eq!(initial.pending, 2);
    assert!(!initial.is_drained());
    let mut consumer = ScopedConsumer::new(connect(nats, "consumer-a").await, a);
    let first = next(&mut consumer).await;
    assert_eq!(first.stream_sequence(), 1);
    let in_flight = recovery.inspect_drain().await.unwrap();
    assert_eq!(in_flight.ack_pending, 1);
    assert!(!in_flight.is_drained());
    commit_delivery(&repo, &owner, first, effect).await.unwrap().acknowledge().await.unwrap();
    let second = next(&mut consumer).await;
    assert_eq!(second.stream_sequence(), 2);
    commit_delivery(&repo, &owner, second, effect).await.unwrap().acknowledge().await.unwrap();
    assert!(consumer.pull().await.unwrap().is_none());
    drop(consumer);
    let drained = recovery.inspect_drain().await.unwrap();
    assert!(drained.is_drained());
    assert_eq!((drained.source_high, drained.delivered, drained.ack_floor), (2, 2, 2));
    assert_eq!(recovery.inspect_drain().await.unwrap(), drained);
    let other = pool(pg, "outbox_b").await;
    assert_eq!(recovery.resolve_reviewed_saturation(&repo, &other, command).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery.resolve_reviewed_saturation(&repo, &owner, command).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(recovery.record_saturation_review(&repo, &owner, command.review_id).await.unwrap(),
        ReviewDisposition::Recorded);
    assert_eq!(recovery.resolve_reviewed_saturation(&repo, &owner,
        SaturationResolutionCommand { fence_id: [0;16], ..command }).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
    assert_eq!(recovery.resolve_reviewed_saturation(&repo, &owner,
        SaturationResolutionCommand { generation: 2, ..command }).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    match recovery.resolve_reviewed_saturation(&repo, &owner, command).await.unwrap() {
        MaintenanceSeal::Committed(receipt) => {
            assert_eq!(receipt.command(), command);
            assert_eq!(receipt.disposition(), SealDisposition::Sealed);
        }
        _ => panic!("expected newly committed seal"),
    }
    let raw: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    let pin = [&raw[0][..], &raw[1][..], &raw[2][..]];
    let status = repo.inspect_resolution(&owner, pin).await.unwrap();
    assert!(matches!(status, ResolutionStatus::Resolved { generation: 1, cursor: 0, source_high: 2, .. }));
    assert_eq!(repo.inspect_admission_blockers(&owner,pin).await.unwrap(),
        AdmissionBlockers { maintenance_held:true,sealed:true,incident_latched:false,..initial_blockers });
    assert!(matches!(recovery.resolve_reviewed_saturation(&repo, &owner, command).await.unwrap(),
        MaintenanceSeal::AlreadyCommitted { source_high: 2 }));
    assert_eq!(recovery.resolve_reviewed_saturation(&repo, &owner,
        SaturationResolutionCommand { fence_id: [233;16], ..command }).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::Collision));
    assert_eq!(recovery.next_advisory(&repo, &owner).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    let audits: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_resolution")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(audits, 1);
    let wrong = ScopedRecovery::new(connect(nats, "recovery-a").await, a,
        recovery::Incarnation::new("2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z", "2026-01-01T00:00:02Z").unwrap()).unwrap();
    assert_eq!(wrong.inspect_drain().await.unwrap_err(), RecoveryError::IncarnationMismatch);
    assert_eq!(state(&owner).await, (2, 2));
}


#[tokio::test]
async fn real_maintenance_rotation() {
    use recovery::{ScopedRecovery, RecoveryError, Incarnation};
    use repository::{SaturationResolutionCommand, ResolutionStatus};
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let phase = std::env::var("RSUITE_ROTATION_PHASE").unwrap();
    let a = scope(2);
    let owner = pool(pg, "admission_a").await;
    let other = pool(pg, "outbox_b").await;
    let repo = InboxRepository::new(a, "identity").unwrap();
    let old = ScopedRecovery::new(connect(nats, "recovery-a").await, a, recovery_pin("a")).unwrap();
    let values: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_FRESH_PIN_A").unwrap()).unwrap();
    let fresh_pin = Incarnation::new(&values[0], &values[1], &values[2]).unwrap();
    let fresh = ScopedRecovery::new(connect(nats, "recovery-a").await, a, fresh_pin).unwrap();
    let command = SaturationResolutionCommand { review_id: [231;16],
        fence_id: [232;16], generation: 1, cursor: 0 };
    assert_eq!(old.rotate_resolved_generation(&old, &repo, &owner, command).await.unwrap_err(),
        RecoveryError::IncarnationMismatch);
    assert_eq!(old.rotate_resolved_generation(&fresh, &repo, &other, command).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(old.rotate_resolved_generation(&fresh, &repo, &owner,
        SaturationResolutionCommand { fence_id: [233;16], ..command }).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::Collision));
    assert_eq!(fresh.next_advisory(&repo, &owner).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    use repository::{ReviewedRotation,RotationRecoveryStatus};
    use recovery::RotationRecovery;
    let reviewed=ReviewedRotation::Saturation(command);
    use recovery::{ReviewedMaintenanceCommand,MaintenanceNextAction};
    let workflow=ReviewedMaintenanceCommand{rotation:reviewed,hold:repository::MaintenanceHoldCommand{hold_id:[250;16],generation:1}};
    assert_eq!(old.inspect_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap(),RotationRecoveryStatus::Sealed);
    if phase == "nonempty" {
        assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::FreshTopologyNotReady);
        assert_eq!(old.recover_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap_err(),RecoveryError::InvalidEvidence);
        assert_eq!(old.rotate_resolved_generation(&fresh, &repo, &owner, command).await.unwrap_err(),
            RecoveryError::InvalidEvidence);
        return;
    }
    assert_eq!(phase, "empty");
    assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Rotate);
    let RotationRecovery::Committed(receipt)=old.recover_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap()
        else { panic!("expected newly committed rotation"); };
    assert!(matches!(old.recover_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap(),
        RotationRecovery::AlreadyCommitted(RotationRecoveryStatus::RotatedHeld)));
    assert_eq!(receipt.scope(), a);
    assert_eq!(receipt.consumer(), "identity");
    assert_eq!(receipt.generation(), 2);
    assert_eq!(receipt.pin(), [&values[0][..], &values[1][..], &values[2][..]]);
    assert_eq!(fresh.next_advisory(&repo, &owner).await.unwrap(), 1);
    assert_eq!(repo.inspect_resolution(&owner, receipt.pin()).await.unwrap(),
        ResolutionStatus::Unsealed { generation: 2, cursor: 0 });
    assert_eq!(old.rotate_resolved_generation(&fresh, &repo, &owner, command).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    let history: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM identity.recovery_resolution),
                (SELECT count(*) FROM identity.recovery_review),
                (SELECT count(*) FROM identity.recovery_retired)")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(history, (1, 1, 1));
    assert_eq!(state(&owner).await, (2, 2));
    // Rotation is not activation: even a fresh healthy broker must not
    // permit a reservation until the explicit activation audit commits.
    use repository::{ActivationDisposition, ActivationStatus};
    let expected_hold = ActivationStatus::Held { generation: 2, previous_generation: 1,
        review_id: "e7e7e7e7-e7e7-e7e7-e7e7-e7e7e7e7e7e7".to_owned(),
        fence_id: "e8e8e8e8-e8e8-e8e8-e8e8-e8e8e8e8e8e8".to_owned() };
    assert_eq!(repo.inspect_activation(&owner, receipt.pin()).await.unwrap(), expected_hold);
    use repository::AdmissionBlockers;
    let rotated_blockers=AdmissionBlockers { generation:2,cursor:0,sealed:false,incident_latched:false,
        activation_pending:true,maintenance_held:true,pending_reservation:false };
    assert_eq!(repo.inspect_admission_blockers(&owner,receipt.pin()).await.unwrap(),rotated_blockers);
    assert!(!rotated_blockers.is_clear());
    assert_eq!(repo.inspect_admission_blockers(&other,receipt.pin()).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_activation(&other, receipt.pin()).await.unwrap_err(), InboxError::ScopeMismatch);
    let old_values: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    assert_eq!(repo.inspect_activation(&owner, [&old_values[0], &old_values[1], &old_values[2]]).await.unwrap_err(), InboxError::TerminalConflict);
    let historical_pin=[&old_values[0][..],&old_values[1][..],&old_values[2][..]];
    assert_eq!(repo.inspect_admission_blockers(&owner,historical_pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert!(matches!(repo.inspect_retired_admission(&owner,&event(a,170),1,1,historical_pin).await.unwrap(),
        repository::RetiredAdmission::Confirmed));
    assert!(matches!(repo.inspect_retired_admission(&owner,&event(a,171),1,2,historical_pin).await.unwrap(),
        repository::RetiredAdmission::Confirmed));
    assert!(matches!(repo.inspect_retired_admission(&owner,&event(a,172),1,3,historical_pin).await.unwrap(),
        repository::RetiredAdmission::NoReceipt));
    assert!(fresh.inspect_activation_hold(&repo, &owner).await.unwrap());
    assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Activate);
    assert_eq!(fresh.inspect_activation_hold(&repo, &other).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    let mut producer = ScopedProducer::new(connect(nats, "producer-a").await, a);
    assert_eq!(fresh.publish_admitted(&repo, &owner, &mut producer, &event(a, 234)).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(fresh.activate_rotated_generation(&repo, &other, command).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(fresh.activate_rotated_generation(&repo, &owner,
        SaturationResolutionCommand { fence_id: [233;16], ..command }).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::Collision));
    assert_eq!(fresh.activate_rotated_generation(&repo, &owner, command).await.unwrap(),
        ActivationDisposition::Activated);
    assert_eq!(fresh.activate_rotated_generation(&repo, &owner, command).await.unwrap(),
        ActivationDisposition::Duplicate);
    let activations: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_activation")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(activations, 1);
    assert!(!fresh.inspect_activation_hold(&repo, &owner).await.unwrap());
    let activated = ActivationStatus::Activated { generation: 2, previous_generation: 1,
        review_id: "e7e7e7e7-e7e7-e7e7-e7e7-e7e7e7e7e7e7".to_owned(),
        fence_id: "e8e8e8e8-e8e8-e8e8-e8e8-e8e8e8e8e8e8".to_owned() };
    assert_eq!(repo.inspect_activation(&owner, receipt.pin()).await.unwrap(), activated);
    use repository::{MaintenanceHoldCommand,MaintenanceHoldStatus,MaintenanceDisposition};
    assert_eq!(repo.inspect_admission_blockers(&owner,receipt.pin()).await.unwrap(),
        AdmissionBlockers { activation_pending:false,..rotated_blockers });
    let hold=MaintenanceHoldCommand { hold_id:[250;16], generation:2 };
    use repository::MaintenanceReceipt;
    assert_eq!(repo.inspect_maintenance_receipt(&owner,hold.hold_id,receipt.pin()).await.unwrap(),
        MaintenanceReceipt::Open { opened_generation:1,current_generation:2 });
    assert_eq!(repo.inspect_maintenance_receipt(&other,hold.hold_id,receipt.pin()).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_maintenance_receipt(&owner,hold.hold_id,historical_pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_maintenance_receipt(&owner,[0;16],receipt.pin()).await.unwrap_err(),InboxError::InvalidTerminalDecision);
    assert_eq!(fresh.inspect_maintenance_hold(&repo,&owner).await.unwrap(),
        MaintenanceHoldStatus::Held { generation:2,opened_generation:1,
            hold_id:"fafafafa-fafa-fafa-fafa-fafafafafafa".to_owned() });
    assert_eq!(fresh.inspect_maintenance_hold(&repo,&other).await.unwrap_err(),RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(fresh.publish_admitted(&repo,&owner,&mut producer,&event(a,234)).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(fresh.release_maintenance_hold(&repo,&owner,MaintenanceHoldCommand { generation:1,..hold }).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(fresh.release_maintenance_hold(&repo,&owner,MaintenanceHoldCommand { hold_id:[251;16],..hold }).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::Collision));
    assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Release);
    assert_eq!(fresh.release_maintenance_hold(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Released);
    assert_eq!(fresh.release_maintenance_hold(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Duplicate);
    let clear=repo.inspect_admission_blockers(&owner,receipt.pin()).await.unwrap();
    assert_eq!(clear,AdmissionBlockers { activation_pending:false,maintenance_held:false,..rotated_blockers });
    assert!(clear.is_clear());
    assert_eq!(repo.inspect_maintenance_receipt(&owner,hold.hold_id,receipt.pin()).await.unwrap(),
        MaintenanceReceipt::Released { opened_generation:1,released_generation:2 });
    assert_eq!(fresh.inspect_maintenance_hold(&repo,&owner).await.unwrap(),MaintenanceHoldStatus::Clear { generation:2 });
    // Fixture operator explicitly releases its external fence only now.
    assert_eq!(fresh.publish_admitted(&repo, &owner, &mut producer, &event(a, 234)).await.unwrap(), 1);
    assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Completed);
    assert_eq!(fresh.recover_maintenance_release(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Duplicate);
    // A committed activation remains observable even after the broker is nonempty.
    assert_eq!(repo.inspect_activation(&owner, receipt.pin()).await.unwrap(), activated);
    assert_eq!(fresh.activate_rotated_generation(&repo,&owner,command).await.unwrap(),ActivationDisposition::Duplicate);
    assert!(matches!(old.recover_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap(),
        RotationRecovery::AlreadyCommitted(RotationRecoveryStatus::Activated)));
    assert_eq!(fresh.inspect_maintenance_hold(&repo,&owner).await.unwrap(),MaintenanceHoldStatus::Clear { generation:2 });
    assert_eq!(repo.inspect_maintenance_receipt(&owner,hold.hold_id,receipt.pin()).await.unwrap(),
        MaintenanceReceipt::Released { opened_generation:1,released_generation:2 });
    // Operator-only recovery of a previously reserved but unallocated frame.
    use recovery::{PendingReplayCommand,PendingReplayReady};
    let next=event(a,235);
    let replay_hold=MaintenanceHoldCommand { hold_id:[251;16],generation:2 };
    let replay=PendingReplayCommand { hold:replay_hold,sequence:2,event_id:[235;16] };
    assert_eq!(fresh.reserve_publication(&repo,&owner,&next).await.unwrap(),2);
    assert_eq!(fresh.preflight_pending_replay(&repo,&owner,replay).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(fresh.open_maintenance_hold(&repo,&owner,replay_hold).await.unwrap(),MaintenanceDisposition::Held);
    assert_eq!(fresh.preflight_pending_replay(&repo,&other,replay).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    for wrong in [
        PendingReplayCommand { sequence:1,..replay },
        PendingReplayCommand { event_id:[236;16],..replay },
        PendingReplayCommand { hold:MaintenanceHoldCommand { generation:1,..replay_hold },..replay },
        PendingReplayCommand { hold:MaintenanceHoldCommand { hold_id:[252;16],..replay_hold },..replay },
    ] {
        assert!(fresh.preflight_pending_replay(&repo,&owner,wrong).await.is_err());
    }
    assert_eq!(fresh.preflight_pending_replay(&repo,&owner,replay).await.unwrap(),
        PendingReplayReady { generation:2,sequence:2 });
    assert_eq!(fresh.inspect_drain().await.unwrap().source_high,1);
    assert!(!repo.inspect_replay_intent(&owner,&next,replay_hold,2,receipt.pin()).await.unwrap());
    assert_eq!(repo.inspect_replay_intent(&other,&next,replay_hold,2,receipt.pin()).await.unwrap_err(),InboxError::ScopeMismatch);
    // Fixture operator independently serializes all producer/topology work.
    assert_eq!(fresh.replay_held_pending(&repo,&owner,&mut producer,replay).await.unwrap(),2);
    assert!(matches!(repo.inspect_admission_finalization(&owner,&next,2,2,receipt.pin()).await.unwrap(),
        repository::AdmissionFinalization::Confirmed));
    assert_eq!(fresh.inspect_drain().await.unwrap().source_high,2);
    assert!(fresh.replay_held_pending(&repo,&owner,&mut producer,replay).await.is_err());
    assert_eq!(fresh.inspect_drain().await.unwrap().source_high,2);
    assert!(repo.inspect_replay_intent(&owner,&next,replay_hold,2,receipt.pin()).await.unwrap());
    assert_eq!(fresh.inspect_interrupted_replay(&repo,&owner,&next,replay).await.unwrap(),recovery::ReplayRecoveryStatus::Confirmed);
    assert_eq!(fresh.reconcile_interrupted_replay(&repo,&owner,&next,replay).await.unwrap(),2);
    assert_eq!(repo.inspect_replay_intent(&owner,&event(a,236),replay_hold,2,receipt.pin()).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_replay_intent(&owner,&next,replay_hold,2,historical_pin).await.unwrap_err(),InboxError::TerminalConflict);
    let intent_count:i64=sqlx::query_scalar("SELECT count(*) FROM identity.pending_replay_intent")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(intent_count,1);
    assert!(matches!(repo.inspect_maintenance_hold(&owner,receipt.pin()).await.unwrap(),
        MaintenanceHoldStatus::Held { generation:2,.. }));
}


#[tokio::test]
async fn real_pending_allocated_hole() {
    use recovery::{ScopedRecovery, RecoveryError, PendingSequenceStatus};
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let phase = std::env::var("RSUITE_PENDING_HOLE_PHASE").unwrap();
    let b = scope(3);
    let owner = pool(pg, "admission_b").await;
    let other = pool(pg, "admission_a").await;
    let repo = InboxRepository::new(b, "identity").unwrap();
    let recovery = ScopedRecovery::new(connect(nats, "recovery-b").await, b, recovery_pin("b")).unwrap();
    let pending = event(b, 236);
    use recovery::PendingTerminalObservation;
    use repository::TerminalOutcome;
    use recovery::ReplayRecoveryStatus;
    let hold=repository::MaintenanceHoldCommand { hold_id:[239;16],generation:1 };
    let command=recovery::PendingReplayCommand { hold,sequence:3,event_id:[236;16] };
    let pins:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_B").unwrap()).unwrap();
    let pin=[&pins[0][..],&pins[1][..],&pins[2][..]];
    if phase == "reserve" {
        assert_eq!(recovery.inspect_pending_terminal(&repo,&owner).await.unwrap(),PendingTerminalObservation::Idle);
        assert_eq!(recovery.inspect_pending_sequence(&repo, &owner).await.unwrap(), PendingSequenceStatus::Idle);
        assert_eq!(recovery.reserve_publication(&repo, &owner, &pending).await.unwrap(), 3);
        let pins: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_B").unwrap()).unwrap();
        let blockers=repo.inspect_admission_blockers(&owner,[&pins[0],&pins[1],&pins[2]]).await.unwrap();
        assert!(blockers.pending_reservation);
        assert!(!blockers.is_clear());
        assert_eq!(recovery.inspect_pending_sequence(&repo, &owner).await.unwrap(),
            PendingSequenceStatus::Unallocated { sequence: 3, source_high: 2 });
        assert_eq!(recovery.inspect_pending_terminal(&repo,&owner).await.unwrap(),
            PendingTerminalObservation::Pending { position:PendingSequenceStatus::Unallocated { sequence:3,source_high:2 },
                terminal:TerminalOutcome::Missing });
        // Reserve stays intact across this phase. A held retry is not authorized by absence alone.
        assert!(recovery.preflight_pending_replay(&repo,&owner,command).await.is_err());
        assert_eq!(recovery.inspect_interrupted_replay(&repo,&owner,&pending,command).await.unwrap(),ReplayRecoveryStatus::NoIntent);
        assert!(recovery.inspect_held_missing_publication(&repo,&owner,&pending,command).await.is_err());
        recovery.open_maintenance_hold(&repo,&owner,hold).await.unwrap();
        assert_eq!(recovery.inspect_held_missing_publication(&repo,&owner,&pending,command).await.unwrap().reason,
            recovery::MissingPublicationReason::UnallocatedWithoutIntent);
        // Simulate process loss after the intent committed, before the send.
        repo.authorize_pending_replay(&owner,&pending,hold,0,3,pin).await.unwrap();
        assert_eq!(recovery.inspect_held_missing_publication(&repo,&owner,&pending,command).await.unwrap().reason,
            recovery::MissingPublicationReason::UnallocatedWithIntent);
        assert_eq!(recovery.inspect_interrupted_replay(&repo,&owner,&pending,command).await.unwrap(),
            ReplayRecoveryStatus::Pending(PendingTerminalObservation::Pending {
                position:PendingSequenceStatus::Unallocated { sequence:3,source_high:2 },terminal:TerminalOutcome::Missing }));
        assert!(recovery.preflight_pending_replay(&repo,&owner,command).await.is_err());
        assert_eq!(recovery.reconcile_interrupted_replay(&repo,&owner,&pending,command).await.unwrap_err(),RecoveryError::InvalidEvidence);
        return;
    }
    assert_eq!(phase, "hole");
    assert_eq!(recovery.inspect_pending_sequence(&repo, &other).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery.inspect_pending_sequence(&repo, &owner).await.unwrap(),
        PendingSequenceStatus::AllocatedMissing { sequence: 3, source_high: 3 });
    assert_eq!(recovery.inspect_pending_terminal(&repo,&other).await.unwrap_err(),RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery.inspect_pending_terminal(&repo,&owner).await.unwrap(),
        PendingTerminalObservation::Pending { position:PendingSequenceStatus::AllocatedMissing { sequence:3,source_high:3 },
            terminal:TerminalOutcome::Missing });
    let missing=recovery.inspect_held_missing_publication(&repo,&owner,&pending,command).await.unwrap();
    assert_eq!(missing.reason,recovery::MissingPublicationReason::AllocatedWithoutTerminalReceipt);
    assert_eq!(missing.source_high,3);
    let review_id=[241;16];
    use repository::ReviewDisposition;
    assert_eq!(recovery.record_held_missing_review(&repo,&owner,&pending,command,review_id,missing).await.unwrap(),ReviewDisposition::Recorded);
    assert_eq!(recovery.record_held_missing_review(&repo,&owner,&pending,command,review_id,missing).await.unwrap(),ReviewDisposition::Duplicate);
    assert_eq!(recovery.inspect_held_missing_review(&repo,&owner,&pending,command,review_id).await.unwrap(),Some(missing));
    assert_eq!(recovery.inspect_held_missing_review(&repo,&owner,&pending,command,[243;16]).await.unwrap(),None);
    assert_eq!(recovery.revalidate_held_missing_review(&repo,&owner,&pending,command,review_id).await.unwrap(),missing);
    assert_eq!(recovery.revalidate_held_missing_review(&repo,&owner,&pending,command,[243;16]).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    assert!(recovery.revalidate_held_missing_review(&repo,&other,&pending,command,review_id).await.is_err());
    assert!(recovery.revalidate_held_missing_review(&repo,&owner,&pending,command,[0;16]).await.is_err());
    assert!(recovery.inspect_held_missing_review(&repo,&other,&pending,command,review_id).await.is_err());
    assert!(recovery.record_held_missing_review(&repo,&owner,&pending,command,[0;16],missing).await.is_err());
    assert!(recovery.record_held_missing_review(&repo,&other,&pending,command,[242;16],missing).await.is_err());
    assert!(recovery.inspect_held_missing_publication(&repo,&other,&pending,command).await.is_err());
    assert!(recovery.inspect_held_missing_publication(&repo,&owner,&pending,
        recovery::PendingReplayCommand{sequence:2,..command}).await.is_err());
    assert!(recovery.inspect_held_missing_publication(&repo,&owner,&pending,
        recovery::PendingReplayCommand{hold:repository::MaintenanceHoldCommand{hold_id:[240;16],..hold},..command}).await.is_err());
    // Separately authorized fixture handler supplies durable evidence;
    // even Applied does not establish a retained publication or cancellation.
    repo.process(&owner,&pending.subject(),&pending.encode(),effect).await.unwrap();
    assert_eq!(recovery.inspect_pending_terminal(&repo,&owner).await.unwrap(),
        PendingTerminalObservation::Pending { position:PendingSequenceStatus::AllocatedMissing { sequence:3,source_high:3 },
            terminal:TerminalOutcome::Applied });
    assert_eq!(recovery.reconcile_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Unavailable);
    assert_eq!(recovery.cancel_fenced_pending(&repo, &owner).await.unwrap_err(), RecoveryError::Unavailable);
    assert_eq!(recovery.inspect_interrupted_replay(&repo,&other,&pending,command).await.unwrap_err(),RecoveryError::Inbox(InboxError::ScopeMismatch));
    assert_eq!(recovery.inspect_interrupted_replay(&repo,&owner,&pending,command).await.unwrap(),
        ReplayRecoveryStatus::Pending(PendingTerminalObservation::Pending {
            position:PendingSequenceStatus::AllocatedMissing { sequence:3,source_high:3 },terminal:TerminalOutcome::Applied }));
    assert_eq!(recovery.reconcile_interrupted_replay(&repo,&owner,&pending,command).await.unwrap_err(),RecoveryError::InvalidEvidence);
    assert_eq!(recovery.preflight_pending_replay(&repo,&owner,command).await.unwrap_err(),RecoveryError::InvalidEvidence);
    let retained: (i64, Vec<u8>) = sqlx::query_as("SELECT admission_sequence,admission_frame FROM identity.recovery_checkpoint")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(retained, (3, pending.encode()));
    let applied=recovery.inspect_held_missing_publication(&repo,&owner,&pending,command).await.unwrap();
    assert_eq!(applied.reason,recovery::MissingPublicationReason::AllocatedWithTerminalReceipt);
    assert_eq!(applied.terminal,TerminalOutcome::Applied);
    assert!(recovery.record_held_missing_review(&repo,&owner,&pending,command,review_id,missing).await.is_err());
    assert_eq!(recovery.record_held_missing_review(&repo,&owner,&pending,command,review_id,applied).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::Collision));
    assert_eq!(recovery.record_held_missing_review(&repo,&owner,&pending,command,[242;16],applied).await.unwrap(),ReviewDisposition::Recorded);
    assert_eq!(recovery.inspect_held_missing_review(&repo,&owner,&pending,command,review_id).await.unwrap(),Some(missing));
    assert_eq!(recovery.inspect_held_missing_review(&repo,&owner,&pending,command,[242;16]).await.unwrap(),Some(applied));
    assert_eq!(recovery.revalidate_held_missing_review(&repo,&owner,&pending,command,review_id).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(recovery.revalidate_held_missing_review(&repo,&owner,&pending,command,[242;16]).await.unwrap(),applied);
    let receipts:Vec<(i64,bool,String)>=sqlx::query_as("SELECT source_high,replay_intent,terminal
        FROM identity.held_missing_publication_review ORDER BY review_id").fetch_all(&owner).await.unwrap();
    assert_eq!(receipts,vec![(3,true,"missing".to_owned()),(3,true,"applied".to_owned())]);
    for operation in ["UPDATE identity.held_missing_publication_review SET source_high=source_high",
        "DELETE FROM identity.held_missing_publication_review","TRUNCATE identity.held_missing_publication_review"] {
        assert!(sqlx::query(operation).execute(&owner).await.is_err());
    }
    assert!(recovery.confirm_held_pending(&repo,&owner,&pending,command).await.is_err());
    assert!(recovery.cancel_held_pending(&repo,&owner,&pending,command,&event(b,237)).await.is_err());
    assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().maintenance_held);
}


#[tokio::test]
async fn real_gap_review_complete_and_missing_source() {
    use recovery::{ScopedRecovery, GapReview, RecoveryError};
    use repository::ReviewDisposition;
    let nats = std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let phase = std::env::var("RSUITE_GAP_REVIEW_PHASE").unwrap();
    let b = scope(3);
    let owner = pool(pg, "outbox_b").await;
    let repo = InboxRepository::new(b, "identity").unwrap();
    let recovery = ScopedRecovery::new(connect(nats, "recovery-b").await, b, recovery_pin("b")).unwrap();
    let snapshot = recovery.inspect_incidents(&repo, &owner).await.unwrap();
    let journal: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_journal")
        .fetch_one(&owner).await.unwrap();
    let review_id = [241;16];
    let raw_pin: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_B").unwrap()).unwrap();
    let pin = [&raw_pin[0][..], &raw_pin[1][..], &raw_pin[2][..]];
    use repository::GapReviewReceipt;
    assert_eq!(repo.inspect_gap_review(&owner,[242;16],pin).await.unwrap(),None);
    use recovery::{GapRetirementCommand,GapRetirementReadiness};
    let hold=repository::MaintenanceHoldCommand { hold_id:[240;16],generation:1 };
    let retirement=GapRetirementCommand { hold,review_id };
    let seal=repository::GapSealCommand { hold,review_id,fence_id:[243;16],cursor:1 };
    if phase=="complete" {
        assert_eq!(recovery.resolve_reviewed_gap(&repo,&owner,seal).await.unwrap_err(),RecoveryError::InvalidEvidence);
        assert_eq!(recovery.inspect_gap_retirement(&repo,&owner,retirement).await.unwrap(),GapRetirementReadiness::HoldRequired);
    }
    assert_eq!(repo.inspect_gap_review(&owner,[0;16],pin).await.unwrap_err(),InboxError::InvalidTerminalDecision);
    if phase == "complete" {
        assert_eq!(repo.inspect_gap_review(&owner,review_id,pin).await.unwrap(),None);
        assert_eq!(recovery.record_gap_review(&repo, &owner, review_id).await.unwrap_err(),
            RecoveryError::InvalidEvidence);
        let other = pool(pg, "outbox_a").await;
        assert_eq!(recovery.record_gap_review(&repo, &other, review_id).await.unwrap_err(),
            RecoveryError::Inbox(InboxError::ScopeMismatch));
        // Fixture simulates a separately authorized committed handler for
        // the exact retained source. No advisory is manufactured or ACKed.
        let exact = EventEnvelope::new(EventId::new([75;16]).unwrap(), b,
            EventKind::new("organization-updated").unwrap(), EventVersion::new(1).unwrap(),
            1_700_000_000, b"gap").unwrap();
        repo.process(&owner, &exact.subject(), &exact.encode(), effect).await.unwrap();
        for _ in 0..2 {
            assert_eq!(recovery.review_gap(&repo, &owner).await.unwrap(),
                GapReview::TerminalEvidenceComplete { generation: 1, missing_advisory: 2,
                    advisory_high: 2, source_high: 2 });
        }
        assert_eq!(recovery.revalidate_gap_review(&repo, &owner, review_id).await.unwrap_err(),
            RecoveryError::Inbox(InboxError::TerminalConflict));
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_gap_review").fetch_one(&owner).await.unwrap();
        assert_eq!(count,0);
        assert_eq!(recovery.record_gap_review(&repo, &owner, [0;16]).await.unwrap_err(),
            RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        assert_eq!(recovery.record_gap_review(&repo, &owner, review_id).await.unwrap(),
            ReviewDisposition::Recorded);
        assert_eq!(recovery.record_gap_review(&repo, &owner, review_id).await.unwrap(),
            ReviewDisposition::Duplicate);
        assert_eq!(recovery.revalidate_gap_review(&repo, &owner, review_id).await.unwrap(),
            GapReview::TerminalEvidenceComplete { generation:1, missing_advisory:2, advisory_high:2, source_high:2 });
        assert_eq!(recovery.revalidate_gap_review(&repo, &owner, [242;16]).await.unwrap_err(),
            RecoveryError::Inbox(InboxError::TerminalConflict));
        recovery.open_maintenance_hold(&repo,&owner,hold).await.unwrap();
        assert_eq!(recovery.inspect_gap_retirement(&repo,&owner,GapRetirementCommand { review_id:[242;16],..retirement }).await.unwrap_err(),
            RecoveryError::Inbox(InboxError::TerminalConflict));
        let drain=recovery.inspect_drain().await.unwrap();
        assert!(!recovery::DrainSnapshot { waiting:1,..drain }.is_gap_retirement_drained(1));
        assert!(!recovery::DrainSnapshot { advisory_messages:1,..drain }.is_gap_retirement_drained(1));
        assert!(!recovery::DrainSnapshot { advisory_high:3,..drain }.is_gap_retirement_drained(1));
        let expected=if drain.is_gap_retirement_drained(1) {
            GapRetirementReadiness::EvidenceReady { generation:1,cursor:1,source_high:2,missing_advisory:2 }
        } else { GapRetirementReadiness::BrokerNotDrained };
        assert_eq!(recovery.inspect_gap_retirement(&repo,&owner,retirement).await.unwrap(),expected);
        let raw: Vec<String> = serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_B").unwrap()).unwrap();
        let pin = [&raw[0][..], &raw[1][..], &raw[2][..]];
        // Tenant B's first exhausted event had already committed its
        // domain effect before recovery, so its original receipt is Applied.
        let first: Vec<u8> = sqlx::query_scalar("SELECT frame FROM identity.recovery_journal WHERE consumer='identity' AND stream_sequence=1")
            .fetch_one(&owner).await.unwrap();
        assert_eq!(repo.record_gap_review(&owner, review_id, &snapshot, 2, &[first.clone()], pin).await.unwrap_err(),
            InboxError::Collision);
        assert_eq!(repo.revalidate_gap_review(&owner, review_id, &snapshot, 2, &[first], pin).await.unwrap_err(),
            InboxError::Collision);
    } else {
        assert_eq!(phase, "missing");
        assert_eq!(recovery.review_gap(&repo, &owner).await.unwrap(),
            GapReview::SourceMissing { sequence: 2 });
        assert_eq!(recovery.inspect_gap_retirement(&repo,&owner,retirement).await.unwrap_err(),RecoveryError::InvalidEvidence);
        assert_eq!(recovery.resolve_reviewed_gap(&repo,&owner,seal).await.unwrap_err(),RecoveryError::InvalidEvidence);
        assert_eq!(recovery.revalidate_gap_review(&repo, &owner, review_id).await.unwrap_err(),
            RecoveryError::InvalidEvidence);
        assert_eq!(recovery.record_gap_review(&repo, &owner, review_id).await.unwrap_err(),
            RecoveryError::InvalidEvidence);
    }
    let receipt = repo.inspect_gap_review(&owner,review_id,pin).await.unwrap().unwrap();
    assert_eq!(receipt,GapReviewReceipt { generation:1, missing_advisory:2, advisory_high:2,
        source_high:2, observed_high:2, outcomes:vec![repository::TerminalOutcome::Applied;2] });
    let other = pool(pg,"outbox_a").await;
    assert_eq!(repo.inspect_gap_review(&other,review_id,pin).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_gap_review(&owner,review_id,[pin[0],pin[1],"2026-01-01T00:00:00Z"]).await.unwrap_err(),InboxError::TerminalConflict);
    let audit: (i64,i64,i64,i64,Vec<String>) = sqlx::query_as(
        "SELECT generation,missing_advisory,advisory_high,source_high,outcomes FROM identity.recovery_gap_review")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(audit, (1,2,2,2,vec!["applied".to_owned(),"applied".to_owned()]));
    for operation in ["UPDATE identity.recovery_gap_review SET advisory_high=advisory_high",
        "DELETE FROM identity.recovery_gap_review", "TRUNCATE identity.recovery_gap_review"] {
        assert!(sqlx::query(operation).execute(&owner).await.is_err());
    }
    assert_eq!(recovery.inspect_incidents(&repo, &owner).await.unwrap(), snapshot);
    assert_eq!(recovery.next_advisory(&repo, &owner).await.unwrap(), 2);
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_journal")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(after, journal);
}


#[test]
fn retired_held_finalization_policy_is_observation_only() {
    use recovery::{classify_retired_held,RetiredAdmissionKind as Kind,RetiredHeldOutcome as Outcome,RecoveryError};
    use repository::ReplayIntentStatus as Intent;
    assert_eq!(classify_retired_held(Kind::NoReceipt,Intent::Absent,false).unwrap(),Outcome::NoReceipt);
    assert_eq!(classify_retired_held(Kind::Confirmed,Intent::Absent,false).unwrap(),Outcome::UnattributedConfirmation);
    assert_eq!(classify_retired_held(Kind::Cancelled,Intent::Absent,false).unwrap(),Outcome::UnattributedCancellation);
    assert_eq!(classify_retired_held(Kind::Confirmed,Intent::Absent,true).unwrap(),Outcome::Confirmed);
    assert_eq!(classify_retired_held(Kind::Cancelled,Intent::Absent,true).unwrap(),Outcome::Cancelled);
    assert_eq!(classify_retired_held(Kind::Confirmed,Intent::Confirmed,false).unwrap(),Outcome::Confirmed);
    assert_eq!(classify_retired_held(Kind::Cancelled,Intent::Cancelled,false).unwrap(),Outcome::Cancelled);
    for kind in [Kind::NoReceipt,Kind::Confirmed,Kind::Cancelled] {
        assert_eq!(classify_retired_held(kind,Intent::Pending,false).unwrap_err(),RecoveryError::Inbox(InboxError::TerminalConflict));
    }
    for (kind,intent,attributed) in [
        (Kind::NoReceipt,Intent::Absent,true),
        (Kind::NoReceipt,Intent::Confirmed,false),
        (Kind::Confirmed,Intent::Cancelled,true),
        (Kind::Cancelled,Intent::Confirmed,true),
    ] {
        assert_eq!(classify_retired_held(kind,intent,attributed).unwrap_err(),RecoveryError::Inbox(InboxError::TerminalConflict));
    }
}

#[tokio::test]
async fn real_held_cancellation_without_intent() {
    use recovery::{ScopedRecovery,RecoveryError,PendingReplayCommand,HeldPendingAction,ReplayRecoveryStatus};
    use repository::{MaintenanceHoldCommand,MaintenanceDisposition,ReplayIntentStatus};
    use recovery::{HeldFinalizationStep as Step,HeldFinalizationOutcome as Outcome};
    let phase=std::env::var("RSUITE_HELD_CANCELLATION_PHASE").unwrap();
    let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg=std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let a=scope(2);
    let owner=pool(pg,"held_cancellation_a").await;
    let repo=InboxRepository::new(a,"identity").unwrap();
    let recovery=ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
    let raw:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    let pin=[&raw[0][..],&raw[1][..],&raw[2][..]];
    let pending=event(a,238);
    let occupied=event(a,237);
    let altered=EventEnvelope::new(occupied.id(),a,EventKind::new("organization-updated").unwrap(),
        EventVersion::new(1).unwrap(),101,b"changed-occupant").unwrap();
    let hold=MaintenanceHoldCommand{hold_id:[239;16],generation:1};
    let command=PendingReplayCommand{hold,sequence:1,event_id:[238;16]};
    let wrong=PendingReplayCommand{hold:MaintenanceHoldCommand{hold_id:[240;16],..hold},..command};
    match phase.as_str() {
        "reserved"=>{
            assert_eq!(recovery.reserve_publication(&repo,&owner,&pending).await.unwrap(),1);
            assert_eq!(recovery.open_maintenance_hold(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Held);
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&pending,command).await.unwrap(),HeldPendingAction::FirstReplayReview);
            assert_eq!(recovery.cancel_held_pending(&repo,&owner,&pending,command,&occupied).await.unwrap_err(),RecoveryError::InvalidEvidence);
            assert!(recovery.execute_held_finalization_step(&repo,&owner,&pending,command,Step::Confirm).await.is_err());
            assert!(recovery.execute_held_finalization_step(&repo,&owner,&pending,command,Step::Cancel{occupied:&occupied}).await.is_err());
        }
        "occupied"=>{
            // Deliberate conflicting publisher outside the trusted admission
            // boundary. Supervisor fences it before the recovery process.
            let mut producer=ScopedProducer::new(connect(nats,"producer-a").await,a);
            assert_eq!(producer.publish_expected(&occupied,1).await.unwrap().sequence(),1);
            assert!(producer.publish_expected(&pending,1).await.is_err());
        }
        "cancel"=>{
            assert_eq!(repo.inspect_replay_status(&owner,&pending,hold,1,pin).await.unwrap(),ReplayIntentStatus::Absent);
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&pending,command).await.unwrap(),HeldPendingAction::DistinctOccupantReviewRequired);
            assert!(recovery.cancel_held_pending(&repo,&owner,&pending,wrong,&occupied).await.is_err());
            assert_eq!(recovery.cancel_held_pending(&repo,&owner,&pending,command,&altered).await.unwrap_err(),RecoveryError::InvalidEvidence);
            assert!(!repo.inspect_held_admission_cancellation(&owner,&pending,hold,1,&occupied,pin).await.unwrap());
            assert!(recovery.execute_held_finalization_step(&repo,&owner,&pending,command,Step::Confirm).await.is_err());
            assert!(recovery.execute_held_finalization_step(&repo,&owner,&pending,command,Step::Cancel{occupied:&altered}).await.is_err());
            assert_eq!(recovery.execute_held_finalization_step(&repo,&owner,&pending,command,Step::Cancel{occupied:&occupied})
                .await.unwrap(),Outcome::Cancelled{sequence:1});
            assert!(recovery.execute_held_finalization_step(&repo,&owner,&pending,command,Step::Cancel{occupied:&occupied}).await.is_err());
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&pending,command).await.unwrap(),HeldPendingAction::Cancelled);
            assert!(repo.inspect_held_admission_cancellation(&owner,&pending,hold,1,&occupied,pin).await.unwrap());
        }
        "drain"=>{
            // Cancellation/confirmation itself never runs a handler.
            assert_eq!(state(&owner).await,(0,0));
            let mut consumer=ScopedConsumer::new(connect(nats,"consumer-a").await,a);
            let delivery=next(&mut consumer).await;
            assert_eq!(delivery.envelope().id(),occupied.id());
            commit_delivery(&repo,&owner,delivery,effect).await.unwrap().acknowledge().await.unwrap();
            drop(consumer);
            assert!(recovery.inspect_drain().await.unwrap().is_drained());
            assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().maintenance_held);
        }
        "finalized"=>{
            assert_eq!(recovery.inspect_drain().await.unwrap_err(),RecoveryError::IncarnationMismatch);
            assert_eq!(recovery.inspect_interrupted_replay(&repo,&owner,&pending,command).await.unwrap(),ReplayRecoveryStatus::NoIntent);
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&pending,command).await.unwrap(),HeldPendingAction::Cancelled);
            assert_eq!(recovery.cancel_held_pending(&repo,&owner,&pending,command,&occupied).await.unwrap(),1);
            assert_eq!(recovery.cancel_held_pending(&repo,&owner,&pending,command,&altered).await.unwrap_err(),RecoveryError::Inbox(InboxError::Collision));
            assert!(recovery.cancel_held_pending(&repo,&owner,&pending,wrong,&occupied).await.is_err());
            assert!(recovery.confirm_held_pending(&repo,&owner,&pending,command).await.is_err());
            assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().maintenance_held);
            let counts:(i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM identity.pending_replay_intent),
                (SELECT count(*) FROM identity.admission_confirmation),
                (SELECT count(*) FROM identity.admission_cancellation),
                (SELECT count(*) FROM identity.held_admission_cancellation)").fetch_one(&owner).await.unwrap();
            assert_eq!(counts,(0,0,1,1));
            assert_eq!(state(&owner).await,(1,1));
            assert_eq!(recovery.inspect_retired_held_pending(&repo,&owner,&pending,command).await.unwrap_err(),
                RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        "retired"=>{
            assert_eq!(recovery.inspect_drain().await.unwrap_err(),RecoveryError::IncarnationMismatch);
            assert_eq!(recovery.inspect_retired_held_pending(&repo,&owner,&pending,command).await.unwrap(),
                recovery::RetiredHeldOutcome::Cancelled);
            let wrong_hold=PendingReplayCommand{hold:MaintenanceHoldCommand{hold_id:[240;16],..hold},..command};
            assert_eq!(recovery.inspect_retired_held_pending(&repo,&owner,&pending,wrong_hold).await.unwrap_err(),
                RecoveryError::Inbox(InboxError::Collision));
            assert!(recovery.inspect_held_pending_plan(&repo,&owner,&pending,command).await.is_err());
            assert_eq!(state(&owner).await,(1,1));
            let checkpoint:(i64,i64,bool)=sqlx::query_as("SELECT generation,admission_floor,maintenance_hold_id IS NOT NULL
                FROM identity.recovery_checkpoint").fetch_one(&owner).await.unwrap();
            assert_eq!(checkpoint,(2,0,true));
        }
        _=>panic!("unknown held cancellation fixture phase"),
    }
}

#[tokio::test]
async fn real_held_confirmation_without_intent() {
    use recovery::{ScopedRecovery,RecoveryError,PendingReplayCommand,HeldPendingAction,ReplayRecoveryStatus};
    use repository::{MaintenanceHoldCommand,MaintenanceDisposition,ReplayIntentStatus};
    use recovery::{HeldFinalizationStep as Step,HeldFinalizationOutcome as Outcome};
    let phase=std::env::var("RSUITE_HELD_CONFIRMATION_PHASE").unwrap();
    let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg=std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let a=scope(2);
    let owner=pool(pg,"held_confirmation_a").await;
    let repo=InboxRepository::new(a,"identity").unwrap();
    let recovery=ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
    let raw:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    let pin=[&raw[0][..],&raw[1][..],&raw[2][..]];
    let original=event(a,238);
    let hold=MaintenanceHoldCommand{hold_id:[239;16],generation:1};
    let command=PendingReplayCommand{hold,sequence:1,event_id:[238;16]};
    let review_id=[241;16];
    let expected=recovery::MissingPublicationDiagnostic{sequence:1,source_high:0,intent:ReplayIntentStatus::Absent,
        terminal:repository::TerminalOutcome::Missing,reason:recovery::MissingPublicationReason::UnallocatedWithoutIntent};
    match phase.as_str() {
        "sent"=>{
            assert_eq!(recovery.reserve_publication(&repo,&owner,&original).await.unwrap(),1);
            // Fixture supervisor serializes producer and hold work.
            assert_eq!(recovery.open_maintenance_hold(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Held);
            assert_eq!(recovery.record_held_missing_review(&repo,&owner,&original,command,review_id,expected)
                .await.unwrap(),repository::ReviewDisposition::Recorded);
            assert_eq!(recovery.revalidate_held_missing_review(&repo,&owner,&original,command,review_id).await.unwrap(),expected);
            assert_eq!(recovery.inspect_held_missing_review(&repo,&owner,&original,command,review_id).await.unwrap(),Some(expected));
            let mut producer=ScopedProducer::new(connect(nats,"producer-a").await,a);
            assert_eq!(producer.publish_expected(&original,1).await.unwrap().sequence(),1);
            drop(producer);
        }
        "confirm"=>{
            assert_eq!(repo.inspect_replay_status(&owner,&original,hold,1,pin).await.unwrap(),ReplayIntentStatus::Absent);
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&original,command).await.unwrap(),HeldPendingAction::ConfirmRetained);
            assert!(recovery.revalidate_held_missing_review(&repo,&owner,&original,command,review_id).await.is_err());
            assert!(!repo.inspect_held_admission_confirmation(&owner,&original,hold,1,pin).await.unwrap());
            assert!(recovery.execute_held_finalization_step(&repo,&owner,&original,command,Step::Cancel{occupied:&event(a,237)}).await.is_err());
            assert_eq!(recovery.execute_held_finalization_step(&repo,&owner,&original,command,Step::Confirm)
                .await.unwrap(),Outcome::Confirmed{sequence:1});
            assert!(recovery.execute_held_finalization_step(&repo,&owner,&original,command,Step::Confirm).await.is_err());
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&original,command).await.unwrap(),HeldPendingAction::Confirmed);
            assert!(repo.inspect_held_admission_confirmation(&owner,&original,hold,1,pin).await.unwrap());
        }
        "drain"=>{
            // Cancellation/confirmation itself never runs a handler.
            assert_eq!(state(&owner).await,(0,0));
            let mut consumer=ScopedConsumer::new(connect(nats,"consumer-a").await,a);
            let delivery=next(&mut consumer).await;
            assert_eq!(delivery.envelope().id(),original.id());
            commit_delivery(&repo,&owner,delivery,effect).await.unwrap().acknowledge().await.unwrap();
            drop(consumer);
            assert!(recovery.inspect_drain().await.unwrap().is_drained());
            assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().maintenance_held);
        }
        "finalized"=>{
            assert_eq!(recovery.inspect_drain().await.unwrap_err(),RecoveryError::IncarnationMismatch);
            assert_eq!(recovery.inspect_interrupted_replay(&repo,&owner,&original,command).await.unwrap(),ReplayRecoveryStatus::NoIntent);
            assert_eq!(recovery.inspect_held_missing_review(&repo,&owner,&original,command,review_id).await.unwrap(),Some(expected));
            assert!(recovery.inspect_retired_held_missing_review(&repo,&owner,&original,command,review_id).await.is_err());
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&original,command).await.unwrap(),HeldPendingAction::Confirmed);
            assert_eq!(recovery.confirm_held_pending(&repo,&owner,&original,command).await.unwrap(),1);
            assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().maintenance_held);
            let counts:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM identity.pending_replay_intent),
                (SELECT count(*) FROM identity.admission_confirmation),
                (SELECT count(*) FROM identity.held_admission_confirmation)").fetch_one(&owner).await.unwrap();
            assert_eq!(counts,(0,1,1));
            assert_eq!(state(&owner).await,(1,1));
            assert_eq!(recovery.inspect_retired_held_pending(&repo,&owner,&original,command).await.unwrap_err(),
                RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        "retired"=>{
            assert_eq!(recovery.inspect_drain().await.unwrap_err(),RecoveryError::IncarnationMismatch);
            assert_eq!(recovery.inspect_retired_held_missing_review(&repo,&owner,&original,command,review_id).await.unwrap(),Some(expected));
            assert!(recovery.revalidate_held_missing_review(&repo,&owner,&original,command,review_id).await.is_err());
            assert!(recovery.inspect_held_missing_review(&repo,&owner,&original,command,review_id).await.is_err());
            assert_eq!(recovery.inspect_retired_held_pending(&repo,&owner,&original,command).await.unwrap(),
                recovery::RetiredHeldOutcome::Confirmed);
            let wrong_hold=PendingReplayCommand{hold:MaintenanceHoldCommand{hold_id:[240;16],..hold},..command};
            assert_eq!(recovery.inspect_retired_held_missing_review(&repo,&owner,&original,wrong_hold,review_id).await.unwrap_err(),
                RecoveryError::Inbox(InboxError::Collision));
            assert_eq!(recovery.inspect_retired_held_pending(&repo,&owner,&original,wrong_hold).await.unwrap_err(),
                RecoveryError::Inbox(InboxError::Collision));
            assert!(recovery.inspect_held_pending_plan(&repo,&owner,&original,command).await.is_err());
            assert_eq!(state(&owner).await,(1,1));
            let checkpoint:(i64,i64,bool)=sqlx::query_as("SELECT generation,admission_floor,maintenance_hold_id IS NOT NULL
                FROM identity.recovery_checkpoint").fetch_one(&owner).await.unwrap();
            assert_eq!(checkpoint,(2,0,true));
        }
        _=>panic!("unknown held confirmation fixture phase"),
    }
}

#[tokio::test]
async fn real_interrupted_replay_exact_confirmation() {
    use recovery::{ScopedRecovery,RecoveryError,PendingReplayCommand,ReplayRecoveryStatus,
        PendingSequenceStatus,PendingTerminalObservation};
    use repository::{MaintenanceHoldCommand,MaintenanceDisposition,ReplayIntentStatus,TerminalOutcome};
    use recovery::HeldPendingAction;
    let phase=std::env::var("RSUITE_REPLAY_RECOVERY_PHASE").unwrap();
    let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg=std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let a=scope(2);
    let owner=pool(pg,"replay_recovery_a").await;
    let repo=InboxRepository::new(a,"identity").unwrap();
    let recovery=ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
    let raw:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    let pin=[&raw[0][..],&raw[1][..],&raw[2][..]];
    let original=event(a,238);
    let hold=MaintenanceHoldCommand { hold_id:[239;16],generation:1 };
    let command=PendingReplayCommand { hold,sequence:1,event_id:[238;16] };
    match phase.as_str() {
        "intent"=>{
            assert_eq!(recovery.reserve_publication(&repo,&owner,&original).await.unwrap(),1);
            assert_eq!(recovery.open_maintenance_hold(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Held);
            recovery.preflight_pending_replay(&repo,&owner,command).await.unwrap();
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&original,command).await.unwrap(),
                HeldPendingAction::FirstReplayReview);
            assert_eq!(recovery.confirm_held_pending(&repo,&owner,&original,command).await.unwrap_err(),RecoveryError::InvalidEvidence);
            repo.authorize_pending_replay(&owner,&original,hold,0,1,pin).await.unwrap();
            assert_eq!(recovery.inspect_interrupted_replay(&repo,&owner,&original,command).await.unwrap(),
                ReplayRecoveryStatus::Pending(PendingTerminalObservation::Pending {
                    position:PendingSequenceStatus::Unallocated { sequence:1,source_high:0 },
                    terminal:TerminalOutcome::Missing }));
            assert_eq!(recovery.reconcile_interrupted_replay(&repo,&owner,&original,command).await.unwrap_err(),RecoveryError::InvalidEvidence);
            assert!(recovery.preflight_pending_replay(&repo,&owner,command).await.is_err());
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&original,command).await.unwrap(),
                HeldPendingAction::InterruptedIntentAmbiguous);
            assert_eq!(recovery.confirm_held_pending(&repo,&owner,&original,command).await.unwrap_err(),RecoveryError::InvalidEvidence);
        }
        "sent"=>{
            // The fixture supervisor owns the independently serialized
            // operator send; the prior process has already exited.
            assert_eq!(repo.inspect_replay_status(&owner,&original,hold,1,pin).await.unwrap(),ReplayIntentStatus::Pending);
            let mut producer=ScopedProducer::new(connect(nats,"producer-a").await,a);
            assert_eq!(producer.publish_expected(&original,1).await.unwrap().sequence(),1);
            assert_eq!(repo.inspect_replay_status(&owner,&original,hold,1,pin).await.unwrap(),ReplayIntentStatus::Pending);
            // Exit without confirmation. No producer capability will be
            // constructed in the next process.
        }
        "reconcile"=>{
            assert_eq!(recovery.inspect_interrupted_replay(&repo,&owner,&original,command).await.unwrap(),
                ReplayRecoveryStatus::Pending(PendingTerminalObservation::Pending {
                    position:PendingSequenceStatus::ExactRetainedPublication { sequence:1,source_high:1 },
                    terminal:TerminalOutcome::Missing }));
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&original,command).await.unwrap(),
                HeldPendingAction::ConfirmRetained);
            let wrong=PendingReplayCommand{hold:MaintenanceHoldCommand{hold_id:[240;16],..hold},..command};
            assert!(recovery.confirm_held_pending(&repo,&owner,&original,wrong).await.is_err());
            assert!(recovery.reconcile_interrupted_replay(&repo,&owner,&original,wrong).await.is_err());
            let wrong_frame=event(a,237);
            assert!(recovery.confirm_held_pending(&repo,&owner,&wrong_frame,command).await.is_err());
            assert!(recovery.reconcile_interrupted_replay(&repo,&owner,&wrong_frame,command).await.is_err());
            assert_eq!(repo.inspect_replay_status(&owner,&original,hold,1,pin).await.unwrap(),ReplayIntentStatus::Pending);
            assert_eq!(recovery.reconcile_interrupted_replay(&repo,&owner,&original,command).await.unwrap(),1);
            assert_eq!(recovery.confirm_held_pending(&repo,&owner,&original,command).await.unwrap(),1);
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&original,command).await.unwrap(),
                HeldPendingAction::Confirmed);
            assert_eq!(repo.inspect_replay_status(&owner,&original,hold,1,pin).await.unwrap(),ReplayIntentStatus::Confirmed);
            assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().maintenance_held);
            assert_eq!(recovery.release_maintenance_hold(&repo,&owner,hold).await.unwrap_err(),RecoveryError::InvalidEvidence);
            let mut consumer=ScopedConsumer::new(connect(nats,"consumer-a").await,a);
            let delivery=next(&mut consumer).await;
            assert_eq!(delivery.stream_sequence(),1);
            commit_delivery(&repo,&owner,delivery,effect).await.unwrap().acknowledge().await.unwrap();
            drop(consumer);
            assert!(recovery.inspect_drain().await.unwrap().is_drained());
            assert_eq!(recovery.release_maintenance_hold(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Released);
            assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().is_clear());
        }
        "finalized"=>{
            assert_eq!(recovery.inspect_drain().await.unwrap_err(),RecoveryError::IncarnationMismatch);
            assert_eq!(recovery.inspect_interrupted_replay(&repo,&owner,&original,command).await.unwrap(),ReplayRecoveryStatus::Confirmed);
            assert_eq!(recovery.reconcile_interrupted_replay(&repo,&owner,&original,command).await.unwrap(),1);
            assert_eq!(recovery.inspect_held_pending_plan(&repo,&owner,&original,command).await.unwrap(),
                HeldPendingAction::Confirmed);
            assert_eq!(recovery.confirm_held_pending(&repo,&owner,&original,command).await.unwrap(),1);
            let counts:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM identity.pending_replay_intent),
                (SELECT count(*) FROM identity.admission_confirmation)").fetch_one(&owner).await.unwrap();
            assert_eq!(counts,(1,1));
            assert_eq!(state(&owner).await,(1,1));
        }
        _=>panic!("unknown replay fixture phase"),
    }
}


#[tokio::test]
async fn real_drained_gap_lifecycle() {
    use recovery::{ScopedRecovery,RecoveryError,GapRetirementCommand,GapRetirementReadiness,GapLatch,Incarnation,RotationRecovery};
    use repository::{GapSealCommand,MaintenanceHoldCommand,MaintenanceDisposition,SealDisposition,
        ReviewDisposition,ReviewedRotation,RotationRecoveryStatus,ActivationDisposition};
    let phase=std::env::var("RSUITE_GAP_LIFECYCLE_PHASE").unwrap();
    let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg=std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let a=scope(2);
    let owner=pool(pg,"gap_lifecycle_a").await;
    let repo=InboxRepository::new(a,"identity").unwrap();
    let old=ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
    let hold=MaintenanceHoldCommand { hold_id:[243;16],generation:1 };
    let command=GapSealCommand { hold,review_id:[244;16],fence_id:[245;16],cursor:0 };
    let request=GapRetirementCommand { hold,review_id:command.review_id };
    let reviewed=ReviewedRotation::Gap(command);
    use recovery::{ReviewedMaintenanceCommand,MaintenanceNextAction,MaintenanceStepOutcome};
    use repository::ReviewedMaintenanceBoundary;
    let workflow=ReviewedMaintenanceCommand{rotation:reviewed,hold};
    let original:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    let old_pin=[&original[0][..],&original[1][..],&original[2][..]];
    if phase=="terminal" {
        for (number,payload) in [(241,b"gap-original".as_slice()),(242,b"gap-following".as_slice())] {
            let frame=EventEnvelope::new(EventId::new([number;16]).unwrap(),a,
                EventKind::new("organization-updated").unwrap(),EventVersion::new(1).unwrap(),1_700_000_000,payload).unwrap();
            repo.process(&owner,&frame.subject(),&frame.encode(),effect).await.unwrap();
        }
        assert_eq!(state(&owner).await,(2,2));
        return;
    }
    if phase=="seal" {
        assert!(matches!(old.latch_next_gap(&repo,&owner).await.unwrap(),
            GapLatch::Latched { advisory_sequence:1,high_watermark:1,.. }));
        assert_eq!(repo.inspect_reviewed_maintenance_boundary(&owner,reviewed,old_pin,None).await.unwrap(),
            ReviewedMaintenanceBoundary::Original);
        assert_eq!(old.inspect_reviewed_maintenance_plan(None,&repo,&owner,workflow).await.unwrap(),
            MaintenanceNextAction::HoldRequired);
        assert_eq!(old.open_maintenance_hold(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Held);
        assert!(old.inspect_drain().await.unwrap().is_gap_retirement_drained(0));
        assert_eq!(old.record_gap_review(&repo,&owner,command.review_id).await.unwrap(),ReviewDisposition::Recorded);
        assert_eq!(old.inspect_gap_retirement(&repo,&owner,request).await.unwrap(),
            GapRetirementReadiness::EvidenceReady { generation:1,cursor:0,source_high:2,missing_advisory:1 });
        assert_eq!(old.inspect_reviewed_maintenance_plan(None,&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Seal);
        assert_eq!(old.execute_reviewed_maintenance_step(None,&repo,&owner,workflow,MaintenanceNextAction::Activate).await.unwrap_err(),
            RecoveryError::InvalidEvidence);
        assert!(matches!(old.execute_reviewed_maintenance_step(None,&repo,&owner,workflow,MaintenanceNextAction::Seal).await.unwrap(),
            MaintenanceStepOutcome::GapSeal(SealDisposition::Sealed)));
        assert_eq!(old.inspect_reviewed_maintenance_plan(None,&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::PrepareFreshTopology);
        assert_eq!(old.resolve_reviewed_gap(&repo,&owner,command).await.unwrap(),SealDisposition::Duplicate);
        let cursor:i64=sqlx::query_scalar("SELECT last_advisory FROM identity.recovery_checkpoint").fetch_one(&owner).await.unwrap();
        let journal:i64=sqlx::query_scalar("SELECT count(*) FROM identity.recovery_journal").fetch_one(&owner).await.unwrap();
        assert_eq!((cursor,journal),(0,0));
        return;
    }
    let raw:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_FRESH_PIN_A").unwrap()).unwrap();
    let fresh=ScopedRecovery::new(connect(nats,"recovery-a").await,a,Incarnation::new(&raw[0],&raw[1],&raw[2]).unwrap()).unwrap();
    let pin=[&raw[0][..],&raw[1][..],&raw[2][..]];
    if phase=="rotate" {
        assert_eq!(old.inspect_drain().await.unwrap_err(),RecoveryError::IncarnationMismatch);
        assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Rotate);
        assert!(matches!(old.execute_reviewed_maintenance_step(Some(&fresh),&repo,&owner,workflow,MaintenanceNextAction::Rotate).await.unwrap(),
            MaintenanceStepOutcome::Rotation(RotationRecovery::Committed(_))));
        assert_eq!(repo.inspect_reviewed_maintenance_boundary(&owner,reviewed,old_pin,Some(pin)).await.unwrap(),
            ReviewedMaintenanceBoundary::Successor);
        assert_eq!(repo.inspect_reviewed_maintenance_boundary(&owner,reviewed,old_pin,None).await.unwrap_err(),InboxError::TerminalConflict);
        assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Activate);
        assert!(matches!(old.recover_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap(),
            RotationRecovery::AlreadyCommitted(RotationRecoveryStatus::RotatedHeld)));
        return;
    }
    assert_eq!(phase,"activate");
    assert_eq!(old.inspect_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap(),RotationRecoveryStatus::RotatedHeld);
    let historical=repo.inspect_retired_gap_resolution(&owner,1,old_pin).await.unwrap().unwrap();
    assert_eq!((historical.cursor,historical.missing_advisory,historical.source_high),(0,1,2));
    assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().activation_pending);
    let current_hold=MaintenanceHoldCommand { generation:2,..hold };
    assert!(fresh.release_maintenance_hold(&repo,&owner,current_hold).await.is_err());
    let mut producer=ScopedProducer::new(connect(nats,"producer-a").await,a);
    let new=event(a,246);
    assert!(fresh.publish_admitted(&repo,&owner,&mut producer,&new).await.is_err());
    assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Activate);
    assert_eq!(old.execute_reviewed_maintenance_step(Some(&fresh),&repo,&owner,workflow,MaintenanceNextAction::Release).await.unwrap_err(),
        RecoveryError::InvalidEvidence);
    assert!(matches!(old.execute_reviewed_maintenance_step(Some(&fresh),&repo,&owner,workflow,MaintenanceNextAction::Activate).await.unwrap(),
        MaintenanceStepOutcome::Activation(ActivationDisposition::Activated)));
    assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Release);
    assert!(matches!(old.execute_reviewed_maintenance_step(Some(&fresh),&repo,&owner,workflow,MaintenanceNextAction::Release).await.unwrap(),
        MaintenanceStepOutcome::Release(MaintenanceDisposition::Released)));
    assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Completed);
    assert_eq!(fresh.publish_admitted(&repo,&owner,&mut producer,&new).await.unwrap(),1);
    assert_eq!(fresh.recover_maintenance_release(&repo,&owner,current_hold).await.unwrap(),MaintenanceDisposition::Duplicate);
    assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Completed);
    assert_eq!(old.execute_reviewed_maintenance_step(Some(&fresh),&repo,&owner,workflow,MaintenanceNextAction::Release).await.unwrap_err(),
        RecoveryError::InvalidEvidence);
    assert_eq!(fresh.activate_gap_generation(&repo,&owner,command).await.unwrap(),ActivationDisposition::Duplicate);
    assert_eq!(old.inspect_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap(),RotationRecoveryStatus::Activated);
    assert_eq!(state(&owner).await,(2,2));
    let counts:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM identity.recovery_gap_resolution),
        (SELECT count(*) FROM identity.recovery_gap_activation),(SELECT count(*) FROM identity.recovery_retired)")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(counts,(1,1,1));
}


#[tokio::test]
async fn real_gap_suffix_observation() {
    use recovery::{ScopedRecovery,RecoveryError,GapSuffixEntry,GapSuffixObservation,GapLatch,Incarnation,
        GapRangeRetirementReadiness,RotationRecovery};
    use repository::{GapSealCommand,GapRangeSealCommand,MaintenanceHoldCommand,ReviewDisposition,
        SealDisposition,ReviewedRotation,RotationRecoveryStatus,ActivationDisposition,MaintenanceDisposition};
    let phase=std::env::var("RSUITE_GAP_SUFFIX_PHASE").unwrap();
    let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg=std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let b=scope(3);
    let owner=pool(pg,"gap_suffix_b").await;
    let other=pool(pg,"outbox_a").await;
    let repo=InboxRepository::new(b,"identity").unwrap();
    let recovery=ScopedRecovery::new(connect(nats,"recovery-b").await,b,recovery_pin("b")).unwrap();
    let hold=MaintenanceHoldCommand{hold_id:[249;16],generation:1};
    let review_id=[250;16];
    let seal=GapSealCommand{hold,review_id,fence_id:[251;16],cursor:0};
    let command=GapRangeSealCommand{seal,missing_advisory_high:2};
    let reviewed=ReviewedRotation::GapRange(command);
    use recovery::{ReviewedMaintenanceCommand,MaintenanceNextAction};
    let workflow=ReviewedMaintenanceCommand{rotation:reviewed,hold};
    use repository::{MixedGapProgressState,MixedGapProgressSlot};
    if phase=="terminal" {
        for (number,payload) in [(247,b"suffix-first".as_slice()),(248,b"suffix-second".as_slice()),(252,b"suffix-drain".as_slice())] {
            let frame=EventEnvelope::new(EventId::new([number;16]).unwrap(),b,
                EventKind::new("organization-updated").unwrap(),EventVersion::new(1).unwrap(),1_700_000_000,payload).unwrap();
            repo.process(&owner,&frame.subject(),&frame.encode(),effect).await.unwrap();
        }
        assert_eq!(state(&owner).await,(3,3));
        return;
    }
    if phase=="rotate" || phase=="activate" {
        let raw:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_FRESH_PIN_B").unwrap()).unwrap();
        let fresh=ScopedRecovery::new(connect(nats,"recovery-b").await,b,Incarnation::new(&raw[0],&raw[1],&raw[2]).unwrap()).unwrap();
        let pin=[&raw[0][..],&raw[1][..],&raw[2][..]];
        if phase=="rotate" {
            assert!(matches!(recovery.recover_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap(),RotationRecovery::Committed(_)));
            assert!(matches!(recovery.recover_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap(),
                RotationRecovery::AlreadyCommitted(RotationRecoveryStatus::RotatedHeld)));
            return;
        }
        let old_raw:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_B").unwrap()).unwrap();
        let old_pin=[&old_raw[0][..],&old_raw[1][..],&old_raw[2][..]];
        let receipt=repo.inspect_retired_gap_resolution(&owner,1,old_pin).await.unwrap().unwrap();
        assert_eq!((receipt.cursor,receipt.missing_advisory,receipt.missing_advisory_high,receipt.source_high),(0,1,2,3));
        assert!(receipt.mixed_suffix);
        let history=repo.inspect_mixed_gap_progress(&owner,command,old_pin,true).await.unwrap().unwrap();
        assert_eq!(history.state,MixedGapProgressState::Retired);
        assert_eq!(history.slots,vec![MixedGapProgressSlot::Missing,
            MixedGapProgressSlot::Retained{source_sequence:2,observed_absent:true}]);
        assert_eq!(repo.inspect_mixed_gap_progress(&owner,command,old_pin,false).await.unwrap_err(),InboxError::TerminalConflict);
        assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().activation_pending);
        assert_eq!(fresh.activate_gap_generation(&repo,&owner,seal).await.unwrap_err(),RecoveryError::Inbox(InboxError::Collision));
        assert_eq!(fresh.activate_gap_range_generation(&repo,&owner,command).await.unwrap(),ActivationDisposition::Activated);
        assert_eq!(fresh.release_maintenance_hold(&repo,&owner,MaintenanceHoldCommand{generation:2,..hold}).await.unwrap(),MaintenanceDisposition::Released);
        let mut producer=ScopedProducer::new(connect(nats,"producer-b").await,b);
        assert_eq!(fresh.publish_admitted(&repo,&owner,&mut producer,&event(b,253)).await.unwrap(),1);
        assert_eq!(fresh.activate_gap_range_generation(&repo,&owner,command).await.unwrap(),ActivationDisposition::Duplicate);
        assert_eq!(recovery.inspect_reviewed_rotation(&fresh,&repo,&owner,reviewed).await.unwrap(),RotationRecoveryStatus::Activated);
        assert_eq!(state(&owner).await,(3,3));
        return;
    }
    let original:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_B").unwrap()).unwrap();
    let pin=[&original[0][..],&original[1][..],&original[2][..]];
    if phase=="unrecorded" {
        let progress=repo.inspect_mixed_gap_progress(&owner,command,pin,false).await.unwrap().unwrap();
        assert_eq!(progress.state,MixedGapProgressState::Held);
        assert_eq!(progress.slots,vec![MixedGapProgressSlot::Missing,
            MixedGapProgressSlot::Retained{source_sequence:2,observed_absent:false}]);
        assert_eq!(recovery.inspect_gap_range_retirement(&repo,&owner,command).await.unwrap(),
            GapRangeRetirementReadiness::CleanupObservationsPending{remaining:1});
        assert_eq!(recovery.inspect_reviewed_maintenance_plan(None,&repo,&owner,workflow).await.unwrap(),
            MaintenanceNextAction::CleanupObservationsPending{remaining:1});
        assert_eq!(recovery.resolve_reviewed_gap_range(&repo,&owner,command).await.unwrap_err(),RecoveryError::InvalidEvidence);
        return;
    }
    if phase=="retained" {
        assert_eq!(repo.inspect_mixed_gap_progress(&owner,command,pin,false).await.unwrap(),None);
        assert_eq!(recovery.inspect_gap_suffix(&repo,&owner).await.unwrap_err(),RecoveryError::InvalidEvidence);
        assert!(matches!(recovery.latch_next_gap(&repo,&owner).await.unwrap(),
            GapLatch::Latched { advisory_sequence:1,high_watermark:2,.. }));
    }
    let expected=GapSuffixObservation { generation:1,cursor:0,high:2,entries:vec![
        GapSuffixEntry::Missing { advisory_sequence:1 },
        if phase=="retained" {
            GapSuffixEntry::Retained { advisory_sequence:2,source_sequence:2,event_id:[248;16] }
        } else {
            assert_eq!(phase,"missing");
            GapSuffixEntry::Missing { advisory_sequence:2 }
        }
    ]};
    assert_eq!(recovery.inspect_gap_suffix(&repo,&owner).await.unwrap(),expected);
    assert_eq!(recovery.inspect_gap_suffix(&repo,&owner).await.unwrap(),expected);
    let retained=if phase=="retained" {1} else {0};
    assert!(expected.validate(retained,2).is_ok());
    let mut invalid=expected.clone();
    invalid.entries[1]=GapSuffixEntry::Retained { advisory_sequence:2,source_sequence:3,event_id:[248;16] };
    assert!(invalid.validate(2,2).is_err());
    invalid.entries=vec![GapSuffixEntry::Missing{advisory_sequence:1},
        GapSuffixEntry::Retained{advisory_sequence:2,source_sequence:1,event_id:[248;16]},
        GapSuffixEntry::Retained{advisory_sequence:3,source_sequence:1,event_id:[248;16]}];
    invalid.high=3;
    assert!(invalid.validate(2,2).is_err());
    invalid.entries[2]=GapSuffixEntry::Retained{advisory_sequence:3,source_sequence:2,event_id:[248;16]};
    assert!(invalid.validate(2,2).is_err());
    invalid.entries[2]=GapSuffixEntry::Retained{advisory_sequence:3,source_sequence:2,event_id:[249;16]};
    assert!(invalid.validate(1,2).is_err());
    assert!(invalid.validate(2,2).is_ok());
    invalid.high=33;
    assert!(invalid.validate(2,2).is_err());
    assert_eq!(recovery.inspect_gap_suffix(&repo,&other).await.unwrap_err(),RecoveryError::Inbox(InboxError::ScopeMismatch));
    let stale=ScopedRecovery::new(connect(nats,"recovery-b").await,b,
        Incarnation::new("2026-01-01T00:00:00Z","2026-01-01T00:00:01Z","2026-01-01T00:00:02Z").unwrap()).unwrap();
    assert_eq!(stale.inspect_gap_suffix(&repo,&owner).await.unwrap_err(),RecoveryError::IncarnationMismatch);
    use recovery::{GapRetirementCommand,GapRetirementReadiness};
    if phase=="retained" {
        recovery.open_maintenance_hold(&repo,&owner,hold).await.unwrap();
        assert_eq!(recovery.record_gap_review(&repo,&owner,review_id).await.unwrap(),ReviewDisposition::Recorded);
        assert_eq!(recovery.inspect_gap_range_retirement(&repo,&owner,command).await.unwrap(),
            GapRangeRetirementReadiness::RetainedAdvisories);
        assert_eq!(recovery.resolve_reviewed_gap_range(&repo,&owner,command).await.unwrap_err(),RecoveryError::InvalidEvidence);
        assert_eq!(recovery.inspect_reviewed_maintenance_plan(None,&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::RecordMixedManifest);
        assert_eq!(recovery.record_mixed_gap_manifest(&repo,&other,command).await.unwrap_err(),RecoveryError::Inbox(InboxError::ScopeMismatch));
        assert_eq!(recovery.record_mixed_gap_manifest(&repo,&owner,command).await.unwrap(),ReviewDisposition::Recorded);
        assert_eq!(recovery.record_mixed_gap_manifest(&repo,&owner,command).await.unwrap(),ReviewDisposition::Duplicate);
        assert_eq!(recovery.inspect_reviewed_maintenance_plan(None,&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::CleanupRequired);
        let progress=repo.inspect_mixed_gap_progress(&owner,command,pin,false).await.unwrap().unwrap();
        assert_eq!(progress.state,MixedGapProgressState::Held);
        assert_eq!(progress.slots,vec![MixedGapProgressSlot::Missing,
            MixedGapProgressSlot::Retained{source_sequence:2,observed_absent:false}]);
        assert_eq!(repo.inspect_mixed_gap_progress(&other,command,pin,false).await.unwrap_err(),InboxError::ScopeMismatch);
        let wrong=GapRangeSealCommand{seal:GapSealCommand{fence_id:[254;16],..seal},..command};
        assert_eq!(recovery.record_mixed_gap_manifest(&repo,&owner,wrong).await.unwrap_err(),RecoveryError::Inbox(InboxError::Collision));
        assert_eq!(repo.inspect_mixed_gap_progress(&owner,wrong,pin,false).await.unwrap_err(),InboxError::Collision);
    }
    assert_eq!(recovery.inspect_gap_retirement(&repo,&owner,GapRetirementCommand{hold,review_id}).await.unwrap(),
        GapRetirementReadiness::BrokerNotDrained);
    assert_eq!(recovery.resolve_reviewed_gap(&repo,&owner,GapSealCommand{hold,review_id,fence_id:[251;16],cursor:0}).await.unwrap_err(),
        RecoveryError::InvalidEvidence);
    let counts:(i64,i64,i64)=sqlx::query_as("SELECT last_advisory,(SELECT count(*) FROM identity.recovery_journal),
        (SELECT count(*) FROM identity.recovery_gap_resolution) FROM identity.recovery_checkpoint")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(counts,(0,0,0));
    assert_eq!(state(&owner).await,(3,3));
    if phase=="missing" {
        assert_eq!(recovery.record_mixed_gap_manifest(&repo,&owner,command).await.unwrap_err(),RecoveryError::InvalidEvidence);
        assert_eq!(repo.inspect_mixed_gap_progress(&owner,command,pin,false).await.unwrap().unwrap().slots,
            vec![MixedGapProgressSlot::Missing,MixedGapProgressSlot::Retained{source_sequence:2,observed_absent:true}]);
        assert_eq!(recovery.inspect_gap_range_retirement(&repo,&owner,command).await.unwrap(),
            GapRangeRetirementReadiness::EvidenceReady{generation:1,cursor:0,source_high:3,missing_advisory_high:2});
        assert_eq!(recovery.inspect_reviewed_maintenance_plan(None,&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Seal);
        assert_eq!(recovery.resolve_reviewed_gap_range(&repo,&owner,command).await.unwrap(),SealDisposition::Sealed);
        assert_eq!(recovery.inspect_reviewed_maintenance_plan(None,&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::PrepareFreshTopology);
        assert_eq!(recovery.resolve_reviewed_gap_range(&repo,&owner,command).await.unwrap(),SealDisposition::Duplicate);
        assert_eq!(repo.inspect_mixed_gap_progress(&owner,command,pin,false).await.unwrap().unwrap().state,
            MixedGapProgressState::Sealed);
        assert_eq!(recovery.resolve_reviewed_gap(&repo,&owner,seal).await.unwrap_err(),RecoveryError::Inbox(InboxError::Collision));
        let cursor:i64=sqlx::query_scalar("SELECT last_advisory FROM identity.recovery_checkpoint").fetch_one(&owner).await.unwrap();
        let journal:i64=sqlx::query_scalar("SELECT count(*) FROM identity.recovery_journal").fetch_one(&owner).await.unwrap();
        assert_eq!((cursor,journal),(0,0));
    }
}


#[tokio::test]
async fn real_saturation_activation_after_broker_loss() {
    use recovery::{ScopedRecovery,RecoveryError,Incarnation,RotationRecovery};
    use repository::{ReviewedRotation,RotationRecoveryStatus,SaturationResolutionCommand,ActivationDisposition};
    let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
    let pg=std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let a=scope(2);
    let owner=pool(pg,"admission_a").await;
    let repo=InboxRepository::new(a,"identity").unwrap();
    let old=ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
    let raw:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_FRESH_PIN_A").unwrap()).unwrap();
    let fresh=ScopedRecovery::new(connect(nats,"recovery-a").await,a,Incarnation::new(&raw[0],&raw[1],&raw[2]).unwrap()).unwrap();
    let command=SaturationResolutionCommand{review_id:[231;16],fence_id:[232;16],generation:1,cursor:0};
    assert_eq!(fresh.inspect_drain().await.unwrap_err(),RecoveryError::IncarnationMismatch);
    use recovery::{ReviewedMaintenanceCommand,MaintenanceNextAction};
    use repository::{MaintenanceHoldCommand,MaintenanceDisposition};
    let hold=MaintenanceHoldCommand{hold_id:[250;16],generation:2};
    let workflow=ReviewedMaintenanceCommand{rotation:ReviewedRotation::Saturation(command),hold:MaintenanceHoldCommand{generation:1,..hold}};
    assert_eq!(fresh.recover_maintenance_release(&repo,&owner,hold).await.unwrap(),MaintenanceDisposition::Duplicate);
    assert_eq!(fresh.recover_maintenance_release(&repo,&owner,MaintenanceHoldCommand{generation:1,..hold}).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    assert_eq!(fresh.recover_maintenance_release(&repo,&owner,MaintenanceHoldCommand{hold_id:[254;16],..hold}).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::Collision));
    assert_eq!(old.inspect_reviewed_maintenance_plan(Some(&fresh),&repo,&owner,workflow).await.unwrap(),MaintenanceNextAction::Completed);
    // Completion of the old named workflow must never release the
    // independent hold opened later for the replay workflow.
    let before:i64=sqlx::query_scalar("SELECT count(*) FROM identity.maintenance_release").fetch_one(&owner).await.unwrap();
    assert_eq!(old.execute_reviewed_maintenance_step(Some(&fresh),&repo,&owner,workflow,MaintenanceNextAction::Release).await.unwrap_err(),
        RecoveryError::InvalidEvidence);
    let after:i64=sqlx::query_scalar("SELECT count(*) FROM identity.maintenance_release").fetch_one(&owner).await.unwrap();
    assert_eq!(before,after);
    assert_eq!(sqlx::query_scalar::<_,String>("SELECT maintenance_hold_id::text FROM identity.recovery_checkpoint")
        .fetch_one(&owner).await.unwrap(),"fbfbfbfb-fbfb-fbfb-fbfb-fbfbfbfbfbfb");
    assert_eq!(fresh.activate_rotated_generation(&repo,&owner,command).await.unwrap(),ActivationDisposition::Duplicate);
    assert_eq!(fresh.activate_rotated_generation(&repo,&owner,SaturationResolutionCommand{fence_id:[233;16],..command}).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::Collision));
    assert_eq!(fresh.activate_rotated_generation(&repo,&owner,SaturationResolutionCommand{cursor:1,..command}).await.unwrap_err(),
        RecoveryError::Inbox(InboxError::TerminalConflict));
    assert!(matches!(old.recover_reviewed_rotation(&fresh,&repo,&owner,ReviewedRotation::Saturation(command)).await.unwrap(),
        RotationRecovery::AlreadyCommitted(RotationRecoveryStatus::Activated)));
    let counts:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM identity.recovery_activation),
        (SELECT count(*) FROM identity.recovery_retired)").fetch_one(&owner).await.unwrap();
    assert_eq!(counts,(1,1));
}


#[test]
fn held_missing_publication_diagnostic_is_conservative() {
    use recovery::{classify_missing_publication,MissingPublicationReason as Reason,PendingSequenceStatus as Position,
        PendingTerminalObservation as Observation};
    use repository::{ReplayIntentStatus as Intent,TerminalOutcome as Terminal};
    let unallocated=Position::Unallocated{sequence:2,source_high:1};
    let allocated=Position::AllocatedMissing{sequence:2,source_high:2};
    for (intent,position,terminal,reason) in [
        (Intent::Absent,unallocated,Terminal::Missing,Reason::UnallocatedWithoutIntent),
        (Intent::Pending,unallocated,Terminal::Missing,Reason::UnallocatedWithIntent),
        (Intent::Absent,unallocated,Terminal::Applied,Reason::ConflictingTerminalEvidence),
        (Intent::Pending,allocated,Terminal::Missing,Reason::AllocatedWithoutTerminalReceipt),
        (Intent::Absent,allocated,Terminal::Applied,Reason::AllocatedWithTerminalReceipt),
        (Intent::Pending,allocated,Terminal::Quarantined,Reason::AllocatedWithTerminalReceipt),
    ] {
        let diagnostic=classify_missing_publication(intent,Observation::Pending{position,terminal}).unwrap();
        assert_eq!(diagnostic.reason,reason);
        assert_eq!(diagnostic.sequence,2);
        assert_eq!(diagnostic.intent,intent);
        assert_eq!(diagnostic.terminal,terminal);
    }
    for position in [Position::Idle,Position::Unallocated{sequence:0,source_high:0},
        Position::AllocatedMissing{sequence:2,source_high:1},
        Position::ExactRetainedPublication{sequence:2,source_high:2},
        Position::DistinctRetainedOccupant{sequence:2,source_high:2}] {
        assert!(classify_missing_publication(Intent::Absent,Observation::Pending{position,terminal:Terminal::Missing}).is_err());
    }
    assert!(classify_missing_publication(Intent::Confirmed,Observation::Pending{position:allocated,terminal:Terminal::Missing}).is_err());
}

#[test]
fn held_pending_plan_policy_is_conservative() {
    use recovery::{classify_held_pending,HeldPendingAction,PendingSequenceStatus as Position,PendingTerminalObservation as Observation};
    use repository::{ReplayIntentStatus as Intent,TerminalOutcome as Terminal};
    let missing=Terminal::Missing;
    let unallocated=Position::Unallocated{sequence:2,source_high:1};
    let hole=Position::AllocatedMissing{sequence:2,source_high:2};
    let exact=Position::ExactRetainedPublication{sequence:2,source_high:2};
    let occupied=Position::DistinctRetainedOccupant{sequence:2,source_high:2};
    for (intent,position,terminal,action) in [
        (Intent::Absent,unallocated,missing,HeldPendingAction::FirstReplayReview),
        (Intent::Pending,unallocated,missing,HeldPendingAction::InterruptedIntentAmbiguous),
        (Intent::Absent,hole,missing,HeldPendingAction::AllocatedEvidenceMissing),
        (Intent::Pending,hole,Terminal::Applied,HeldPendingAction::AllocatedEvidenceMissing),
        (Intent::Pending,exact,missing,HeldPendingAction::ConfirmRetained),
        (Intent::Absent,exact,Terminal::Applied,HeldPendingAction::ConfirmRetained),
        (Intent::Absent,occupied,missing,HeldPendingAction::DistinctOccupantReviewRequired),
        (Intent::Pending,occupied,Terminal::Quarantined,HeldPendingAction::TerminalConflict),
        (Intent::Absent,unallocated,Terminal::Applied,HeldPendingAction::TerminalConflict),
    ] {
        assert_eq!(classify_held_pending(intent,Observation::Pending{position,terminal}).unwrap(),action);
    }
    assert!(classify_held_pending(Intent::Confirmed,Observation::Pending{position:exact,terminal:missing}).is_err());
    assert!(classify_held_pending(Intent::Absent,Observation::Idle).is_err());
}


#[test]
fn reviewed_maintenance_reference_validation() {
    use recovery::{ReviewedMaintenanceCommand,RecoveryError};
    use repository::{ReviewedRotation,GapSealCommand,GapRangeSealCommand,SaturationResolutionCommand,MaintenanceHoldCommand};
    let hold=MaintenanceHoldCommand{hold_id:[1;16],generation:3};
    let seal=GapSealCommand{hold,review_id:[2;16],fence_id:[3;16],cursor:8};
    let saturation=SaturationResolutionCommand{review_id:seal.review_id,fence_id:seal.fence_id,generation:3,cursor:8};
    for rotation in [ReviewedRotation::Gap(seal),ReviewedRotation::GapRange(GapRangeSealCommand{
        seal,missing_advisory_high:10}),ReviewedRotation::Saturation(saturation)] {
        assert_eq!(ReviewedMaintenanceCommand{rotation,hold}.validate().unwrap(),(3,8));
        for invalid in [MaintenanceHoldCommand{generation:4,..hold},MaintenanceHoldCommand{hold_id:[0;16],..hold}] {
            assert_eq!(ReviewedMaintenanceCommand{rotation,hold:invalid}.validate().unwrap_err(),
                RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
    }
    for rotation in [ReviewedRotation::Gap(seal),ReviewedRotation::GapRange(GapRangeSealCommand{
        seal,missing_advisory_high:10})] {
        assert_eq!(ReviewedMaintenanceCommand{rotation,hold:MaintenanceHoldCommand{hold_id:[4;16],..hold}}
            .validate().unwrap_err(),RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
    }
    for high in [8,9,41,u64::MAX] {
        assert!(ReviewedMaintenanceCommand{hold,rotation:ReviewedRotation::GapRange(GapRangeSealCommand{
            seal,missing_advisory_high:high})}.validate().is_err());
    }
    assert!(ReviewedMaintenanceCommand{hold,rotation:ReviewedRotation::Saturation(SaturationResolutionCommand{
        review_id:[0;16],..saturation})}.validate().is_err());
}


#[tokio::test]
async fn real_outbox_admission_completion_recovery() {
    use outbox_repository::{OutboxRepository,RepositoryError};
    use outbox_completion::{complete_confirmed_admission,complete_retired_confirmed_admission,
        inspect_admission_completion,inspect_admission_evidence,complete_discovered_admission,
        recover_claimed_admission,recover_next_confirmed,ClaimRecovery,AdmissionEvidence,AdmissionCompletionError};
    let phase=std::env::var("RSUITE_OUTBOX_ADMISSION_PHASE").unwrap();
    let pg=std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let a=scope(2);
    let owner=pool(pg,"outbox_admission_a").await;
    let outbox=OutboxRepository::new(a).unwrap();
    let inbox=InboxRepository::new(a,"identity").unwrap();
    let original=event(a,235);
    let raw:Vec<String>=serde_json::from_str(&std::env::var("RSUITE_RECOVERY_PIN_A").unwrap()).unwrap();
    let pin=[&raw[0][..],&raw[1][..],&raw[2][..]];
    match phase.as_str() {
        "send"=>{
            let mut tx=owner.begin().await.unwrap();
            sqlx::query("UPDATE identity.outbox_domain_effect SET applied=applied+1").execute(&mut *tx).await.unwrap();
            outbox.enqueue(&mut tx,&original).await.unwrap();
            tx.commit().await.unwrap();
            let claim=outbox.claim(&owner,300).await.unwrap().unwrap();
            assert_eq!(claim.generation(),1);
            assert_eq!(inspect_admission_evidence(&owner,claim.envelope()).await.unwrap(),AdmissionEvidence::Unproven);
            assert_eq!(recover_claimed_admission(&owner,&claim).await.unwrap(),ClaimRecovery::Unproven);
            assert_eq!(complete_discovered_admission(&owner,&claim,&AdmissionEvidence::Unproven).await.unwrap_err(),AdmissionCompletionError::NotConfirmed);
            assert_eq!(complete_confirmed_admission(&owner,&claim,1,1,pin).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
            let recovery=recovery::ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
            let mut producer=ScopedProducer::new(connect(nats,"producer-a").await,a);
            // A rollback of the exact lease-bound reservation leaves no
            // admission state; an expired lease must not reserve at all.
            let reserve="SELECT identity.reserve_outbox_admission(
                o.organization_id,o.event_id,o.frame,o.generation,0,0,0,8,8,$1,$2,$3)
                FROM identity.event_outbox o";
            let mut rollback=owner.begin().await.unwrap();
            let reserved:i64=sqlx::query_scalar(reserve).bind(pin[0]).bind(pin[1]).bind(pin[2])
                .fetch_one(&mut *rollback).await.unwrap();
            assert_eq!(reserved,1);
            rollback.rollback().await.unwrap();
            assert_eq!(inspect_admission_evidence(&owner,claim.envelope()).await.unwrap(),AdmissionEvidence::Unproven);
            let mut expired=owner.begin().await.unwrap();
            sqlx::query("UPDATE identity.event_outbox SET lease_until=clock_timestamp()-interval '1 second'")
                .execute(&mut *expired).await.unwrap();
            let denied=sqlx::query_scalar::<_,i64>(reserve).bind(pin[0]).bind(pin[1]).bind(pin[2])
                .fetch_one(&mut *expired).await.unwrap_err();
            assert_eq!(denied.as_database_error().and_then(|db|db.code()).as_deref(),Some("55000"));
            expired.rollback().await.unwrap();
            assert_eq!(inspect_admission_evidence(&owner,claim.envelope()).await.unwrap(),AdmissionEvidence::Unproven);
            let wrong=reserve.replace("o.generation,0","o.generation+1,0");
            assert!(sqlx::query_scalar::<_,i64>(&wrong).bind(pin[0]).bind(pin[1]).bind(pin[2]).fetch_one(&owner).await.is_err());
            let sequence=recovery.reserve_outbox_publication(&inbox,&owner,&claim).await.unwrap();
            assert_eq!(sequence,1);
            assert!(recovery.reserve_outbox_publication(&inbox,&owner,&claim).await.is_err());
            assert_eq!(inspect_admission_evidence(&owner,claim.envelope()).await.unwrap(),AdmissionEvidence::Pending);
            assert_eq!(recover_claimed_admission(&owner,&claim).await.unwrap(),ClaimRecovery::Pending);
            assert_eq!(complete_discovered_admission(&owner,&claim,&AdmissionEvidence::Pending).await.unwrap_err(),AdmissionCompletionError::NotConfirmed);
            producer.publish_expected(claim.envelope(),sequence).await.unwrap();
            assert_eq!(recovery.reconcile_publication(&inbox,&owner,claim.envelope()).await.unwrap(),1);
            assert!(outbox.inspect_publication(&owner,&original).await.unwrap().is_none());
            assert!(inspect_admission_completion(&owner,&original).await.unwrap().is_none());
            assert!(outbox.claim_for_recovery(&owner,30).await.unwrap().is_none());
            // Exit after admission commit, before outbox completion.
        }
        "expiry-race"=>{
            // Hold the existing row without changing its tuple while the
            // completion waits. Observe the actual lock wait before expiry.
            let mut worker=owner.acquire().await.unwrap();
            let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *worker).await.unwrap();
            sqlx::query("UPDATE identity.event_outbox SET lease_until=clock_timestamp()+interval '5 seconds'")
                .execute(&owner).await.unwrap();
            let mut holder=owner.begin().await.unwrap();
            sqlx::query("SELECT event_id FROM identity.event_outbox FOR UPDATE")
                .execute(&mut *holder).await.unwrap();
            let completion=async {
                sqlx::query_scalar::<_,bool>("SELECT identity.complete_outbox_from_confirmed_admission(
                    o.organization_id,o.event_id,o.frame,o.generation,1,1,$1,$2,$3)
                    FROM identity.event_outbox o")
                    .bind(pin[0]).bind(pin[1]).bind(pin[2]).fetch_one(&mut *worker).await.unwrap()
            };
            let unlock=async {
                tokio::time::timeout(Duration::from_secs(3),async {
                    loop {
                        let waiting:bool=sqlx::query_scalar("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))")
                            .bind(pid).fetch_one(&mut *holder).await.unwrap();
                        if waiting {break;}
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.expect("completion must wait on the held row");
                let live:bool=sqlx::query_scalar("SELECT lease_until>clock_timestamp() FROM identity.event_outbox")
                    .fetch_one(&mut *holder).await.unwrap();
                assert!(live);
                sqlx::query("SELECT pg_sleep(5.1)").execute(&mut *holder).await.unwrap();
                holder.commit().await.unwrap();
            };
            let (changed,())=tokio::join!(completion,unlock);
            assert!(!changed);
            drop(worker);
            assert!(outbox.inspect_publication(&owner,&original).await.unwrap().is_none());
            assert!(inspect_admission_completion(&owner,&original).await.unwrap().is_none());
        }
        "complete"=>{
            let (left,right)=tokio::join!(outbox.claim_for_recovery(&owner,300),
                outbox.claim_for_recovery(&owner,300));
            let claim=match (left.unwrap(),right.unwrap()) {
                (Some(claim),None)|(None,Some(claim))=>claim,
                _=>panic!("only one recovery claimant may win"),
            };
            assert_eq!(claim.generation(),2);
            let evidence=inspect_admission_evidence(&owner,claim.envelope()).await.unwrap();
            let AdmissionEvidence::Current(ref reference)=evidence else {panic!("expected current confirmation")};
            assert_eq!((reference.generation(),reference.sequence()),(1,1));
            assert_eq!(reference.pin(),pin);
            let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
            let recovery=recovery::ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
            assert!(recovery.reserve_outbox_publication(&inbox,&owner,&claim).await.is_err());
            let altered=EventEnvelope::new(original.id(),a,original.kind().clone(),original.version(),101,b"changed").unwrap();
            assert_eq!(inspect_admission_evidence(&owner,&altered).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            assert_eq!(inspect_admission_evidence(&owner,&event(scope(3),235)).await.unwrap_err(),AdmissionCompletionError::ScopeMismatch);
            for (g,seq,p) in [(2,1,pin),(1,2,pin),(1,1,[pin[0],pin[1],pin[0]])] {
                assert_eq!(complete_confirmed_admission(&owner,&claim,g,seq,p).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            }
            assert!(outbox.inspect_publication(&owner,&original).await.unwrap().is_none());
            assert_eq!(complete_retired_confirmed_admission(&owner,&claim,1,1,pin).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            let ClaimRecovery::Completed(completed)=recover_claimed_admission(&owner,&claim).await.unwrap() else {panic!("expected completion")};
            assert_eq!((completed.lease_generation,completed.admission_generation,completed.source_sequence),(2,1,1));
            assert_eq!(recover_claimed_admission(&owner,&claim).await.unwrap(),ClaimRecovery::AlreadyCompleted(completed));
            assert_eq!(complete_confirmed_admission(&owner,&claim,1,1,pin).await.unwrap_err(),AdmissionCompletionError::LeaseLost);
            let receipt=outbox.inspect_publication(&owner,&original).await.unwrap().unwrap();
            assert_eq!((receipt.generation(),receipt.sequence()),(2,1));
            let attributed=inspect_admission_completion(&owner,&original).await.unwrap().unwrap();
            assert_eq!((attributed.lease_generation,attributed.admission_generation,attributed.source_sequence),(2,1,1));
            assert_eq!(attributed.pin,raw);
            assert_eq!(outbox.release(&owner,&claim,0).await.unwrap_err(),RepositoryError::LeaseLost);
        }
        "observe"=>{
            let receipt=outbox.inspect_publication(&owner,&original).await.unwrap().unwrap();
            assert_eq!((receipt.generation(),receipt.sequence()),(2,1));
            assert!(outbox.claim(&owner,30).await.unwrap().is_none());
            assert!(inspect_admission_completion(&owner,&event(a,233)).await.unwrap().is_none());
            let altered=EventEnvelope::new(original.id(),a,original.kind().clone(),original.version(),101,b"changed").unwrap();
            assert_eq!(inspect_admission_completion(&owner,&altered).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            assert_eq!(inspect_admission_completion(&owner,&event(scope(3),235)).await.unwrap_err(),AdmissionCompletionError::ScopeMismatch);
            let effects:i32=sqlx::query_scalar("SELECT applied FROM identity.outbox_domain_effect").fetch_one(&owner).await.unwrap();
            assert_eq!(effects,1);
            assert_eq!(state(&owner).await,(0,0));
        }
        "second-send"=>{
            let second=event(a,234);
            let mut tx=owner.begin().await.unwrap();
            sqlx::query("UPDATE identity.outbox_domain_effect SET applied=applied+1").execute(&mut *tx).await.unwrap();
            outbox.enqueue(&mut tx,&second).await.unwrap();
            tx.commit().await.unwrap();
            let claim=outbox.claim(&owner,300).await.unwrap().unwrap();
            assert_eq!(claim.generation(),1);
            let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
            let recovery=recovery::ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
            let mut producer=ScopedProducer::new(connect(nats,"producer-a").await,a);
            let seq=recovery.reserve_outbox_publication(&inbox,&owner,&claim).await.unwrap();
            assert_eq!(seq,2);
            producer.publish_expected(claim.envelope(),seq).await.unwrap();
            assert_eq!(recovery.reconcile_publication(&inbox,&owner,claim.envelope()).await.unwrap(),2);
            assert!(outbox.inspect_publication(&owner,&second).await.unwrap().is_none());
        }
        "drain"=>{
            let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
            let mut consumer=ScopedConsumer::new(connect(nats,"consumer-a").await,a);
            for expected in [235,234] {
                let delivery=next(&mut consumer).await;
                assert_eq!(delivery.envelope().id(),event(a,expected).id());
                commit_delivery(&inbox,&owner,delivery,effect).await.unwrap().acknowledge().await.unwrap();
            }
            drop(consumer);
            let recovery=recovery::ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
            assert!(recovery.inspect_drain().await.unwrap().is_drained());
        }
        "retired-complete"=>{
            let second=event(a,234);
            let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
            // The configured original incarnation is retired; no live
            // topology lookup is permitted on this observation path.
            let offline=recovery::ScopedRecovery::new(connect(nats,"producer-a").await,a,recovery_pin("a")).unwrap();
            use recovery::RelayFinalizationBoundary as Boundary;
            assert!(matches!(offline.inspect_relay_confirmation_outcome(&inbox,&owner,&second,Boundary::Retired{generation:1},2).await.unwrap(),
                repository::AdmissionFinalization::Confirmed));
            assert!(offline.inspect_relay_confirmation_outcome(&inbox,&owner,&second,Boundary::Current{generation:1},2).await.is_err());
            let wrong_pin=recovery::Incarnation::new("2020-01-01T00:00:00Z",pin[1],pin[2]).unwrap();
            let wrong=recovery::ScopedRecovery::new(connect(nats,"producer-a").await,a,wrong_pin).unwrap();
            assert!(wrong.inspect_relay_confirmation_outcome(&inbox,&owner,&second,Boundary::Retired{generation:1},2).await.is_err());
            let claim=outbox.claim_for_recovery(&owner,300).await.unwrap().unwrap();
            assert_eq!(claim.generation(),2);
            assert_eq!(claim.envelope().encode(),second.encode());
            let AdmissionEvidence::Retired(reference)=inspect_admission_evidence(&owner,&second).await.unwrap() else {panic!("expected retired confirmation")};
            assert_eq!((reference.generation(),reference.sequence()),(1,2));
            assert_eq!(reference.pin(),pin);
            assert_eq!(complete_confirmed_admission(&owner,&claim,1,2,pin).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            for (g,seq,p) in [(2,2,pin),(1,1,pin),(1,2,[pin[0],pin[1],pin[0]])] {
                assert_eq!(complete_retired_confirmed_admission(&owner,&claim,g,seq,p).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            }
            assert!(outbox.inspect_publication(&owner,&second).await.unwrap().is_none());
            assert_eq!(complete_discovered_admission(&owner,&claim,&AdmissionEvidence::Current(reference.clone())).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            let ClaimRecovery::Completed(completed)=recover_claimed_admission(&owner,&claim).await.unwrap() else {panic!("expected retired completion")};
            assert_eq!((completed.lease_generation,completed.admission_generation,completed.source_sequence),(2,1,2));
            assert_eq!(recover_claimed_admission(&owner,&claim).await.unwrap(),ClaimRecovery::AlreadyCompleted(completed));
            assert_eq!(complete_retired_confirmed_admission(&owner,&claim,1,2,pin).await.unwrap_err(),AdmissionCompletionError::LeaseLost);
            let receipt=outbox.inspect_publication(&owner,&second).await.unwrap().unwrap();
            assert_eq!((receipt.generation(),receipt.sequence()),(2,2));
            let first_link=inspect_admission_completion(&owner,&original).await.unwrap().unwrap();
            let second_link=inspect_admission_completion(&owner,&second).await.unwrap().unwrap();
            assert_eq!((first_link.lease_generation,first_link.admission_generation,first_link.source_sequence),(2,1,1));
            assert_eq!((second_link.lease_generation,second_link.admission_generation,second_link.source_sequence),(2,1,2));
            assert_eq!(first_link.pin,raw);
            assert_eq!(second_link.pin,raw);
            let checkpoint:(i64,i64,bool)=sqlx::query_as("SELECT generation,admission_floor,admission_event IS NULL
                FROM identity.recovery_checkpoint").fetch_one(&owner).await.unwrap();
            assert_eq!(checkpoint,(2,0,true));
            assert_eq!(state(&owner).await,(2,2));
        }
        "ordinary"=>{
            // A real ordinary completion in the successor incarnation has
            // no retrospective admission-completion attribution.
            let third=event(a,233);
            let mut tx=owner.begin().await.unwrap();
            outbox.enqueue(&mut tx,&third).await.unwrap();
            tx.commit().await.unwrap();
            let claim=outbox.claim(&owner,300).await.unwrap().unwrap();
            let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
            let recovery=recovery::ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
            let mut producer=ScopedProducer::new(connect(nats,"producer-a").await,a);
            let seq=recovery.reserve_publication(&inbox,&owner,claim.envelope()).await.unwrap();
            assert_eq!(seq,1);
            let ack=producer.publish_expected(claim.envelope(),seq).await.unwrap();
            assert_eq!(recovery.reconcile_publication(&inbox,&owner,claim.envelope()).await.unwrap(),1);
            outbox.complete(&owner,&claim,&ack).await.unwrap();
            assert!(outbox.inspect_publication(&owner,&third).await.unwrap().is_some());
            assert!(inspect_admission_completion(&owner,&third).await.unwrap().is_none());
        }
        "cancelled"=>{
            let cancelled=event(a,232);
            let occupant=event(a,231);
            let mut tx=owner.begin().await.unwrap();
            outbox.enqueue(&mut tx,&cancelled).await.unwrap();
            tx.commit().await.unwrap();
            let claim=outbox.claim(&owner,300).await.unwrap().unwrap();
            let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
            let recovery=recovery::ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
            let mut producer=ScopedProducer::new(connect(nats,"producer-a").await,a);
            let seq=recovery.reserve_outbox_publication(&inbox,&owner,&claim).await.unwrap();
            assert_eq!(seq,2);
            // Deliberate competing publisher outside trusted admission.
            producer.publish_expected(&occupant,seq).await.unwrap();
            assert_eq!(recovery.cancel_fenced_pending(&inbox,&owner).await.unwrap(),seq);
            let observed=inspect_admission_evidence(&owner,claim.envelope()).await.unwrap();
            assert_eq!(observed,AdmissionEvidence::Cancelled);
            assert_eq!(recover_claimed_admission(&owner,&claim).await.unwrap(),ClaimRecovery::Cancelled);
            assert!(recovery.reserve_outbox_publication(&inbox,&owner,&claim).await.is_err());
            assert_eq!(complete_discovered_admission(&owner,&claim,&observed).await.unwrap_err(),AdmissionCompletionError::NotConfirmed);
            assert_eq!(complete_confirmed_admission(&owner,&claim,2,seq,pin).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            assert!(outbox.inspect_publication(&owner,&cancelled).await.unwrap().is_none());
            // The actually retained occupant is not a new event merely
            // because it lacks an admission confirmation of its own.
            let mut tx=owner.begin().await.unwrap();
            outbox.enqueue(&mut tx,&occupant).await.unwrap();
            tx.commit().await.unwrap();
            let occupied_claim=outbox.claim(&owner,300).await.unwrap().unwrap();
            assert_eq!(occupied_claim.envelope().encode(),occupant.encode());
            let occupied=inspect_admission_evidence(&owner,&occupant).await.unwrap();
            assert_eq!(occupied,AdmissionEvidence::Occupied);
            assert_eq!(recover_claimed_admission(&owner,&occupied_claim).await.unwrap(),ClaimRecovery::Occupied);
            assert_eq!(complete_discovered_admission(&owner,&occupied_claim,&occupied).await.unwrap_err(),AdmissionCompletionError::NotConfirmed);
            assert!(recovery.reserve_outbox_publication(&inbox,&owner,&occupied_claim).await.is_err());
            let altered=EventEnvelope::new(occupant.id(),a,occupant.kind().clone(),occupant.version(),101,b"changed").unwrap();
            assert_eq!(inspect_admission_evidence(&owner,&altered).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            assert!(outbox.claim_for_recovery(&owner,30).await.unwrap().is_none());
        }
        "relay"=>{
            use recovery::{OutboxRelayError,FirstPublicationTickError,RelayTick,RelayTickError,RelayReadiness,RelayReadinessError};
            let fresh_event=event(a,230);
            let uncertain=event(a,229);
            let confirmed=event(a,228);
            let unproven=event(a,227);
            let terminal=event(a,226);
            let quarantined=event(a,225);
            let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
            let recovery=recovery::ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
            let mut producer=ScopedProducer::new(connect(nats,"producer-a").await,a);
            // Owner-only fixture injection: terminal history without an
            // admission receipt must never become fresh send permission.
            for (event,is_quarantine) in [(&terminal,false),(&quarantined,true)] {
                let mut tx=owner.begin().await.unwrap();
                outbox.enqueue(&mut tx,event).await.unwrap();
                let statement=if is_quarantine {
                    "SELECT identity.register_quarantine(o.organization_id,'identity',o.event_id,o.frame,1,1,'permanent')
                     FROM identity.event_outbox o WHERE o.frame=$1"
                } else {
                    "SELECT identity.register_inbox(o.organization_id,'identity',o.event_id,o.frame)
                     FROM identity.event_outbox o WHERE o.frame=$1"
                };
                let result:String=sqlx::query_scalar(statement).bind(event.encode()).fetch_one(&mut *tx).await.unwrap();
                assert_eq!(result,"new");
                tx.commit().await.unwrap();
                let claim=outbox.claim(&owner,300).await.unwrap().unwrap();
                assert_eq!(claim.envelope().encode(),event.encode());
                let evidence=inspect_admission_evidence(&owner,event).await.unwrap();
                assert_eq!(evidence,AdmissionEvidence::TerminalOnly);
                assert_eq!(recover_claimed_admission(&owner,&claim).await.unwrap(),ClaimRecovery::TerminalOnly);
                assert_eq!(complete_discovered_admission(&owner,&claim,&evidence).await.unwrap_err(),AdmissionCompletionError::NotConfirmed);
                assert!(recovery.reserve_outbox_publication(&inbox,&owner,&claim).await.is_err());
                assert!(outbox.inspect_publication(&owner,event).await.unwrap().is_none());
                let altered=EventEnvelope::new(event.id(),a,event.kind().clone(),event.version(),101,b"changed").unwrap();
                assert_eq!(inspect_admission_evidence(&owner,&altered).await.unwrap_err(),AdmissionCompletionError::EvidenceConflict);
            }
            let mut tx=owner.begin().await.unwrap();
            outbox.enqueue(&mut tx,&fresh_event).await.unwrap();
            tx.commit().await.unwrap();
            // Older cancelled and occupied rows must not monopolize new
            // work after their leases expire.
            sqlx::query("UPDATE identity.event_outbox SET lease_until=clock_timestamp()-interval '1 second'
                WHERE state='leased'").execute(&owner).await.unwrap();
            let foreign=OutboxRepository::new(scope(3)).unwrap();
            assert_eq!(recovery.publish_next_outbox_once(&foreign,&inbox,&owner,&mut producer,30).await.unwrap_err(),
                FirstPublicationTickError::ScopeMismatch);
            assert_eq!(recovery.relay_tick(&foreign,&inbox,&owner,&mut producer,30).await.unwrap_err(),RelayTickError::ScopeMismatch);
            assert_eq!(recovery.inspect_relay_readiness(&foreign,&inbox,&owner).await.unwrap_err(),RelayReadinessError::ScopeMismatch);
            let before:Vec<(Vec<u8>,i64,String)>=sqlx::query_as(
                "SELECT uuid_send(event_id),generation,state FROM identity.event_outbox ORDER BY event_id")
                .fetch_all(&owner).await.unwrap();
            for foreign_scope in [scope(3),EventScope::new(a.organization(),Application::Mail)] {
                let mut wrong=ScopedProducer::new(connect(nats,"producer-a").await,foreign_scope);
                assert_eq!(recovery.publish_admitted(&inbox,&owner,&mut wrong,&fresh_event).await.unwrap_err(),
                    recovery::RecoveryError::Inbox(InboxError::ScopeMismatch));
                assert_eq!(recovery.publish_next_outbox_once(&outbox,&inbox,&owner,&mut wrong,30).await.unwrap_err(),
                    FirstPublicationTickError::ScopeMismatch);
                assert_eq!(recovery.relay_tick(&outbox,&inbox,&owner,&mut wrong,30).await.unwrap_err(),
                    RelayTickError::ScopeMismatch);
                let mut supervisor=recovery::RelaySupervisor::new(a,recovery_pin("a"),recovery::RelayRunConfig::new(30,10,20,3).unwrap()).unwrap();
                let (_stop,receiver)=recovery::relay_shutdown_channel();
                assert_eq!(recovery.run_supervised_relay(&outbox,&inbox,&owner,&mut wrong,&mut supervisor,receiver).await.unwrap_err(),
                    recovery::RelaySupervisorError::ScopeMismatch);
                assert_eq!(supervisor.state(),recovery::RelaySupervisorState::Ready);
                assert_eq!(inspect_admission_evidence(&owner,&fresh_event).await.unwrap(),AdmissionEvidence::Unproven);
            }
            let ready=recovery.inspect_relay_readiness(&outbox,&inbox,&owner).await.unwrap();
            assert!(matches!(ready,RelayReadiness::ReadyToProbe{generation:2,cursor:0}));
            // Explicitly stopped session with no pending reservation needs
            // neither live topology nor a publication attempt.
            let db_only=recovery::ScopedRecovery::new(connect(nats,"producer-a").await,a,recovery_pin("a")).unwrap();
            let mut stopped=recovery::RelaySupervisor::new(a,recovery_pin("a"),
                recovery::RelayRunConfig::new(30,10,20,1).unwrap()).unwrap();
            let (stop,receiver)=recovery::relay_shutdown_channel();
            stop.request_stop();
            let report=db_only.run_supervised_relay(&outbox,&inbox,&owner,&mut producer,&mut stopped,receiver).await.unwrap();
            assert_eq!(report.exit,recovery::RelayRunExit::Shutdown);
            assert_eq!(report.metrics.ticks,0);
            let evidence=db_only.inspect_relay_post_session_evidence(&outbox,&inbox,&owner,&stopped,32).await.unwrap();
            assert_eq!(evidence.database.outcome,recovery::RelayPostSessionOutcome::Finished(report));
            assert!(evidence.database.blockers.is_clear());
            assert_eq!(evidence.pending,None);
            assert_eq!(evidence.next_review().unwrap(),recovery::RelayRecoveryReview::InspectBacklog);
            let after:Vec<(Vec<u8>,i64,String)>=sqlx::query_as(
                "SELECT uuid_send(event_id),generation,state FROM identity.event_outbox ORDER BY event_id")
                .fetch_all(&owner).await.unwrap();
            assert_eq!(before,after);
            let wrong_pin=recovery::Incarnation::new("2020-01-01T00:00:00Z",pin[1],pin[2]).unwrap();
            let wrong_recovery=recovery::ScopedRecovery::new(connect(nats,"recovery-a").await,a,wrong_pin).unwrap();
            assert_eq!(wrong_recovery.inspect_relay_readiness(&outbox,&inbox,&owner).await.unwrap_err(),
                RelayReadinessError::Database(InboxError::TerminalConflict));
            // Maintenance is a no-claim observation, not an expired lease.
            let mut hold=owner.begin().await.unwrap();
            sqlx::query("UPDATE identity.recovery_checkpoint SET sealed=true")
                .execute(&mut *hold).await.unwrap();
            let count:i64=sqlx::query_scalar("SELECT count(*) FROM identity.claim_unproven_outbox(
                (SELECT organization_id FROM r_suite.organization_identity),30,$1,$2,$3)")
                .bind(pin[0]).bind(pin[1]).bind(pin[2]).fetch_one(&mut *hold).await.unwrap();
            assert_eq!(count,0);
            hold.rollback().await.unwrap();
            assert_eq!(recovery.relay_tick(&outbox,&inbox,&owner,&mut producer,300).await.unwrap(),RelayTick::Published{sequence:3});
            let link=inspect_admission_completion(&owner,&fresh_event).await.unwrap().unwrap();
            assert_eq!((link.lease_generation,link.admission_generation,link.source_sequence),(1,2,3));
            assert_eq!(recovery.relay_tick(&outbox,&inbox,&owner,&mut producer,30).await.unwrap(),RelayTick::Idle);
            let mut tx=owner.begin().await.unwrap();
            outbox.enqueue(&mut tx,&confirmed).await.unwrap();
            tx.commit().await.unwrap();
            let confirmed_claim=outbox.claim_for_first_publication(&owner,300,pin).await.unwrap().unwrap();
            assert_eq!(confirmed_claim.envelope().encode(),confirmed.encode());
            let seq=recovery.reserve_outbox_publication(&inbox,&owner,&confirmed_claim).await.unwrap();
            assert_eq!(seq,4);
            use recovery::{RelayConfirmationReference,RelayPostSessionError as ConfirmationError};
            let reference=RelayConfirmationReference{generation:2,cursor:0,sequence:4};
            use recovery::RelayFinalizationBoundary as Boundary;
            use repository::AdmissionFinalization as Finalization;
            let offline=recovery::ScopedRecovery::new(connect(nats,"producer-a").await,a,recovery_pin("a")).unwrap();
            let boundary=Boundary::Current{generation:2};
            assert!(matches!(offline.inspect_relay_confirmation_outcome(&inbox,&owner,&confirmed,boundary,4).await.unwrap(),
                Finalization::NoReceipt));
            let mut reviewed=recovery::RelaySupervisor::new(a,recovery_pin("a"),
                recovery::RelayRunConfig::new(30,10,20,1).unwrap()).unwrap();
            assert_eq!(recovery.reconcile_reviewed_relay_publication(&outbox,&inbox,&owner,&reviewed,&confirmed,reference).await.unwrap_err(),
                ConfirmationError::NotStarted);
            let (stop,receiver)=recovery::relay_shutdown_channel();
            stop.request_stop();
            recovery.run_supervised_relay(&outbox,&inbox,&owner,&mut producer,&mut reviewed,receiver).await.unwrap();
            assert_eq!(recovery.reconcile_reviewed_relay_publication(&outbox,&inbox,&owner,&reviewed,&confirmed,reference).await.unwrap_err(),
                ConfirmationError::ReviewMismatch);
            producer.publish_expected(confirmed_claim.envelope(),seq).await.unwrap();
            for stale in [RelayConfirmationReference{generation:1,..reference},
                RelayConfirmationReference{cursor:1,..reference},RelayConfirmationReference{sequence:5,..reference}] {
                assert_eq!(recovery.reconcile_reviewed_relay_publication(&outbox,&inbox,&owner,&reviewed,&confirmed,stale).await.unwrap_err(),
                    ConfirmationError::ReviewMismatch);
            }
            let changed=EventEnvelope::new(confirmed.id(),a,confirmed.kind().clone(),confirmed.version(),101,b"changed").unwrap();
            assert!(recovery.reconcile_reviewed_relay_publication(&outbox,&inbox,&owner,&reviewed,&changed,reference).await.is_err());
            // Recheck checkpoint under lock, not just in the earlier broker review.
            for (g,c) in [(1,0),(2,1)] {
                assert_eq!(inbox.confirm_reviewed_admission(&owner,&confirmed,g,c,4,pin).await.unwrap_err(),InboxError::TerminalConflict);
            }
            // Admission confirmation does not complete the outbox lease.
            assert_eq!(inspect_admission_evidence(&owner,&confirmed).await.unwrap(),AdmissionEvidence::Pending);
            assert!(outbox.inspect_publication(&owner,&confirmed).await.unwrap().is_none());
            assert_eq!(recovery.reconcile_reviewed_relay_publication(&outbox,&inbox,&owner,&reviewed,&confirmed,reference).await.unwrap(),4);
            assert!(matches!(inspect_admission_evidence(&owner,&confirmed).await.unwrap(),AdmissionEvidence::Current(_)));
            for _ in 0..2 {
                assert!(matches!(offline.inspect_relay_confirmation_outcome(&inbox,&owner,&confirmed,boundary,4).await.unwrap(),
                    Finalization::Confirmed));
            }
            assert!(offline.inspect_relay_confirmation_outcome(&inbox,&owner,&changed,boundary,4).await.is_err());
            assert!(offline.inspect_relay_confirmation_outcome(&inbox,&owner,&confirmed,Boundary::Current{generation:1},4).await.is_err());
            assert!(offline.inspect_relay_confirmation_outcome(&inbox,&owner,&confirmed,Boundary::Retired{generation:2},4).await.is_err());
            assert_eq!(offline.inspect_relay_confirmation_outcome(&inbox,&owner,&event(scope(3),228),boundary,4).await.unwrap_err(),
                recovery::RecoveryError::Inbox(InboxError::ScopeMismatch));
            assert!(matches!(offline.inspect_relay_confirmation_outcome(&inbox,&owner,&event(a,232),boundary,2).await.unwrap(),
                Finalization::Cancelled(_)));
            assert!(outbox.inspect_publication(&owner,&confirmed).await.unwrap().is_none());
            assert!(recover_next_confirmed(&outbox,&owner,30).await.unwrap().is_none());
            sqlx::query("UPDATE identity.event_outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE state='leased'")
                .execute(&owner).await.unwrap();
            let mut tx=owner.begin().await.unwrap();
            outbox.enqueue(&mut tx,&uncertain).await.unwrap();
            tx.commit().await.unwrap();
            let claim=outbox.claim_for_first_publication(&owner,300,pin).await.unwrap().unwrap();
            assert_eq!(claim.envelope().encode(),uncertain.encode());
            let mut wrong=ScopedProducer::new(connect(nats,"producer-a").await,scope(3));
            assert_eq!(recovery.publish_outbox_once(&inbox,&owner,&mut wrong,&claim).await.unwrap_err(),
                OutboxRelayError::Reservation(recovery::RecoveryError::Inbox(InboxError::ScopeMismatch)));
            assert_eq!(inspect_admission_evidence(&owner,&uncertain).await.unwrap(),AdmissionEvidence::Unproven);
            // Correct configured scope but wrong independently authenticated
            // broker credentials: the send is genuinely unconfirmed.
            let mut wrong_credentials=ScopedProducer::new(connect(nats,"producer-b").await,a);
            assert!(matches!(recovery.publish_outbox_once(&inbox,&owner,&mut wrong_credentials,&claim).await,
                Err(OutboxRelayError::UncertainPublication{sequence:5,..})));
            assert_eq!(inspect_admission_evidence(&owner,&uncertain).await.unwrap(),AdmissionEvidence::Pending);
            assert_eq!(recover_claimed_admission(&owner,&claim).await.unwrap(),ClaimRecovery::Pending);
            assert!(outbox.inspect_publication(&owner,&uncertain).await.unwrap().is_none());
            assert!(matches!(recovery.publish_outbox_once(&inbox,&owner,&mut producer,&claim).await,
                Err(OutboxRelayError::Reservation(_))));
            let mut tx=owner.begin().await.unwrap();
            outbox.enqueue(&mut tx,&unproven).await.unwrap();
            tx.commit().await.unwrap();
            assert!(outbox.claim_for_first_publication(&owner,30,pin).await.unwrap().is_none());
            assert!(recovery.publish_next_outbox_once(&outbox,&inbox,&owner,&mut producer,30).await.unwrap().is_none());
            // The older cancelled lease, the uncertain reservation and an
            // untouched row are all ineligible for a recovery-only claim.
            sqlx::query("UPDATE identity.event_outbox SET lease_until=clock_timestamp()-interval '1 second'
                WHERE state='leased'").execute(&owner).await.unwrap();
            // Even while a new send is blocked, one confirmed event can
            // complete. No second action may follow that recovery tick.
            assert_eq!(recovery.relay_tick(&outbox,&inbox,&owner,&mut wrong,30).await.unwrap_err(),RelayTickError::ScopeMismatch);
            assert!(outbox.inspect_publication(&owner,&confirmed).await.unwrap().is_none());
            let mut pinned_supervisor=recovery::RelaySupervisor::new(a,recovery_pin("a"),
                recovery::RelayRunConfig::new(30,10,20,1).unwrap()).unwrap();
            let (_stop,receiver)=recovery::relay_shutdown_channel();
            assert_eq!(wrong_recovery.run_supervised_relay(&outbox,&inbox,&owner,&mut producer,&mut pinned_supervisor,receiver).await.unwrap_err(),
                recovery::RelaySupervisorError::IncarnationMismatch);
            assert_eq!(pinned_supervisor.state(),recovery::RelaySupervisorState::Ready);
            assert!(outbox.inspect_publication(&owner,&confirmed).await.unwrap().is_none());
            assert!(inspect_admission_completion(&owner,&confirmed).await.unwrap().is_none());
            use recovery::{RelayPostSessionOutcome,RelayPostSessionError,RelayInterruption};
            use outbox_completion::{BacklogLeaseState,BacklogEvidence};
            // Rejected or unstarted invocations have no post-session review.
            assert_eq!(recovery.inspect_relay_post_session(&outbox,&inbox,&owner,&pinned_supervisor,32).await.unwrap_err(),
                RelayPostSessionError::NotStarted);
            assert_eq!(recovery.inspect_relay_post_session_evidence(&outbox,&inbox,&owner,&pinned_supervisor,32).await.unwrap_err(),
                RelayPostSessionError::NotStarted);
            let (_stop,receiver)=recovery::relay_shutdown_channel();
            {
                let reviewed_pin=recovery_pin("a");
                let session=pinned_supervisor.run(a,&reviewed_pin,receiver,async || {
                    std::future::pending::<Result<RelayTick,RelayTickError>>().await
                });
                tokio::pin!(session);
                tokio::select! {
                    biased;
                    _=&mut session=>panic!("pending tick unexpectedly completed"),
                    _=tokio::task::yield_now()=>{},
                }
            }
            let before_review:Vec<(Vec<u8>,i64,String)>=sqlx::query_as(
                "SELECT uuid_send(event_id),generation,state FROM identity.event_outbox ORDER BY event_id")
                .fetch_all(&owner).await.unwrap();
            assert_eq!(wrong_recovery.inspect_relay_post_session(&outbox,&inbox,&owner,&pinned_supervisor,32).await.unwrap_err(),
                RelayPostSessionError::IncarnationMismatch);
            assert_eq!(recovery.inspect_relay_post_session(&foreign,&inbox,&owner,&pinned_supervisor,32).await.unwrap_err(),
                RelayPostSessionError::ScopeMismatch);
            let foreign_supervisor=recovery::RelaySupervisor::new(scope(3),recovery_pin("a"),
                recovery::RelayRunConfig::new(30,10,20,1).unwrap()).unwrap();
            assert_eq!(recovery.inspect_relay_post_session(&outbox,&inbox,&owner,&foreign_supervisor,32).await.unwrap_err(),
                RelayPostSessionError::ScopeMismatch);
            for limit in [0,33] {
                assert_eq!(recovery.inspect_relay_post_session(&outbox,&inbox,&owner,&pinned_supervisor,limit).await.unwrap_err(),
                    RelayPostSessionError::InvalidLimit);
            }
            // Even credentials without topology permissions can review database evidence.
            let review_db_only=recovery::ScopedRecovery::new(connect(nats,"producer-a").await,a,recovery_pin("a")).unwrap();
            let review=review_db_only.inspect_relay_post_session(&outbox,&inbox,&owner,&pinned_supervisor,32).await.unwrap();
            assert_eq!(review.outcome,RelayPostSessionOutcome::Abandoned{
                interruption:RelayInterruption::TickOutcomeUnknown,metrics:recovery::RelayMetrics::default()});
            assert!(review.blockers.pending_reservation);
            assert!(review.backlog.entries().iter().any(|entry| entry.event_id==confirmed.id()
                && entry.evidence==BacklogEvidence::Current && entry.lease_state==BacklogLeaseState::Expired));
            assert!(review.backlog.entries().iter().any(|entry| entry.event_id==uncertain.id()
                && entry.evidence==BacklogEvidence::Pending));
            assert!(review.backlog.continuation().is_none());
            assert_eq!(wrong_recovery.inspect_relay_post_session_evidence(&outbox,&inbox,&owner,&pinned_supervisor,32).await.unwrap_err(),
                RelayPostSessionError::IncarnationMismatch);
            assert_eq!(recovery.inspect_relay_post_session_evidence(&foreign,&inbox,&owner,&pinned_supervisor,32).await.unwrap_err(),
                RelayPostSessionError::ScopeMismatch);
            assert_eq!(recovery.inspect_relay_post_session_evidence(&outbox,&inbox,&owner,&pinned_supervisor,33).await.unwrap_err(),
                RelayPostSessionError::InvalidLimit);
            assert!(matches!(review_db_only.inspect_relay_post_session_evidence(&outbox,&inbox,&owner,&pinned_supervisor,32).await,
                Err(RelayPostSessionError::PendingEvidence(_))));
            let evidence=recovery.inspect_relay_post_session_evidence(&outbox,&inbox,&owner,&pinned_supervisor,32).await.unwrap();
            assert_eq!(evidence.database,review);
            assert_eq!(evidence.pending,Some(recovery::PendingTerminalObservation::Pending{
                position:recovery::PendingSequenceStatus::Unallocated{sequence:5,source_high:4},
                terminal:repository::TerminalOutcome::Missing}));
            assert_eq!(evidence.next_review().unwrap(),recovery::RelayRecoveryReview::InspectUnallocatedReservation);
            assert!(inspect_admission_completion(&owner,&confirmed).await.unwrap().is_none());
            assert_eq!(inspect_admission_evidence(&owner,&uncertain).await.unwrap(),AdmissionEvidence::Pending);
            let after_review:Vec<(Vec<u8>,i64,String)>=sqlx::query_as(
                "SELECT uuid_send(event_id),generation,state FROM identity.event_outbox ORDER BY event_id")
                .fetch_all(&owner).await.unwrap();
            assert_eq!(before_review,after_review);
            let recovered=match recovery.relay_tick(&outbox,&inbox,&owner,&mut producer,30).await.unwrap() {
                RelayTick::Recovered(receipt)=>receipt,
                _=>panic!("recovery must take precedence"),
            };
            assert_eq!((recovered.lease_generation,recovered.admission_generation,recovered.source_sequence),(2,2,4));
            assert_eq!(recover_claimed_admission(&owner,&confirmed_claim).await.unwrap_err(),AdmissionCompletionError::LeaseLost);
            assert!(recover_next_confirmed(&outbox,&owner,30).await.unwrap().is_none());
            let blocked=recovery.relay_tick(&outbox,&inbox,&owner,&mut producer,30).await.unwrap();
            let RelayTick::Blocked(blockers)=blocked else {panic!("expected pending admission blocker")};
            assert_eq!(blockers.generation,2);
            assert!(blockers.pending_reservation && !blockers.is_clear());
            assert!(!blockers.sealed && !blockers.maintenance_held);
            assert_eq!(recovery.inspect_relay_readiness(&outbox,&inbox,&owner).await.unwrap(),RelayReadiness::Blocked(blockers));
            // The producer credential cannot inspect recovery topology;
            // the blocked DB observation must return before using it.
            let no_topology=recovery::ScopedRecovery::new(connect(nats,"producer-a").await,a,recovery_pin("a")).unwrap();
            assert_eq!(no_topology.inspect_relay_readiness(&outbox,&inbox,&owner).await.unwrap(),RelayReadiness::Blocked(blockers));
            let (_stop,receiver)=recovery::relay_shutdown_channel();
            let mut supervisor=recovery::RelaySupervisor::new(a,recovery_pin("a"),recovery::RelayRunConfig::new(30,10,20,3).unwrap()).unwrap();
            let report=recovery.run_supervised_relay(&outbox,&inbox,&owner,&mut producer,&mut supervisor,receiver).await.unwrap();
            assert_eq!(report.exit,recovery::RelayRunExit::Policy(recovery::RelayStopReason::AdmissionBlocked));
            assert_eq!((report.metrics.ticks,report.metrics.blocked),(1,1));
            assert_eq!(supervisor.state(),recovery::RelaySupervisorState::Finished(report));
            let review=no_topology.inspect_relay_post_session(&outbox,&inbox,&owner,&supervisor,2).await.unwrap();
            assert_eq!(review.outcome,RelayPostSessionOutcome::Finished(report));
            assert_eq!(review.blockers,blockers);
            assert_eq!(review.backlog.entries().len(),2);
            assert!(review.backlog.continuation().is_some());
            let (_stop,receiver)=recovery::relay_shutdown_channel();
            assert_eq!(recovery.run_supervised_relay(&outbox,&inbox,&owner,&mut producer,&mut supervisor,receiver).await.unwrap_err(),
                recovery::RelaySupervisorError::AlreadyStarted);
            assert!(outbox.inspect_publication(&owner,&unproven).await.unwrap().is_none());
            assert!(outbox.inspect_publication(&owner,&uncertain).await.unwrap().is_none());
            use outbox_completion::inspect_backlog_page;
            let before:Vec<(Vec<u8>,i64,String)>=sqlx::query_as(
                "SELECT uuid_send(event_id),generation,state FROM identity.event_outbox ORDER BY event_id")
                .fetch_all(&owner).await.unwrap();
            let first=inspect_backlog_page(&outbox,&owner,None,2).await.unwrap();
            assert_eq!(first.entries().len(),2);
            assert_eq!(first.entries()[0].event_id,quarantined.id());
            assert_eq!(first.entries()[1].event_id,terminal.id());
            for entry in first.entries() {
                assert_eq!(entry.evidence,BacklogEvidence::TerminalOnly);
                assert_eq!(entry.lease_state,BacklogLeaseState::Expired);
                assert_eq!(entry.generation,1);
            }
            let cursor=first.continuation().unwrap();
            assert_eq!(inspect_backlog_page(&foreign,&owner,Some(cursor),2).await.unwrap_err(),AdmissionCompletionError::ScopeMismatch);
            assert_eq!(inspect_backlog_page(&outbox,&owner,None,0).await.unwrap_err(),AdmissionCompletionError::InvalidReference);
            assert_eq!(inspect_backlog_page(&outbox,&owner,None,33).await.unwrap_err(),AdmissionCompletionError::InvalidReference);
            let second=inspect_backlog_page(&outbox,&owner,Some(cursor),2).await.unwrap();
            assert_eq!(second.entries()[0].event_id,unproven.id());
            assert_eq!(second.entries()[0].evidence,BacklogEvidence::Unproven);
            assert_eq!(second.entries()[0].lease_state,BacklogLeaseState::Due);
            assert_eq!(second.entries()[1].event_id,uncertain.id());
            assert_eq!(second.entries()[1].evidence,BacklogEvidence::Pending);
            let third=inspect_backlog_page(&outbox,&owner,second.continuation(),2).await.unwrap();
            assert_eq!(third.entries().len(),2);
            assert_eq!(third.entries()[0].evidence,BacklogEvidence::Occupied);
            assert_eq!(third.entries()[1].evidence,BacklogEvidence::Cancelled);
            assert!(third.continuation().is_none());
            let after:Vec<(Vec<u8>,i64,String)>=sqlx::query_as(
                "SELECT uuid_send(event_id),generation,state FROM identity.event_outbox ORDER BY event_id")
                .fetch_all(&owner).await.unwrap();
            assert_eq!(before,after);
        }
        "reviewed-hold-race"=>{
            // The preceding relay phase leaves sequence 5 reserved but
            // unallocated. Supply exact retained evidence only in this final
            // fixture phase, after all preceding stream/backlog assertions.
            let pending=event(a,229);
            let nats=std::env::var("RSUITE_NATS_FIXTURE_PORT").unwrap().parse().unwrap();
            let recovery=recovery::ScopedRecovery::new(connect(nats,"recovery-a").await,a,recovery_pin("a")).unwrap();
            let mut producer=ScopedProducer::new(connect(nats,"producer-a").await,a);
            assert_eq!(inbox.pending_admission(&owner,&pending,pin).await.unwrap(),5);
            producer.publish_expected(&pending,5).await.unwrap();
            assert!(matches!(recovery.inspect_pending_terminal(&inbox,&owner).await.unwrap(),
                recovery::PendingTerminalObservation::Pending{
                    position:recovery::PendingSequenceStatus::ExactRetainedPublication{sequence:5,..},..}));
            let worker=PgPoolOptions::new().max_connections(1).acquire_timeout(Duration::from_secs(5))
                .connect(&format!("postgres://outbox_fixture_owner:fixture-outbox-owner@127.0.0.1:{pg}/outbox_admission_a?sslmode=disable"))
                .await.unwrap();
            let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&worker).await.unwrap();
            let mut holder=owner.begin().await.unwrap();
            let held:String=sqlx::query_scalar("SELECT identity.open_maintenance_hold(
                organization_id,'identity','c7c7c7c7-c7c7-c7c7-c7c7-c7c7c7c7c7c7'::uuid,2,$1,$2,$3)
                FROM r_suite.organization_identity")
                .bind(pin[0]).bind(pin[1]).bind(pin[2]).fetch_one(&mut *holder).await.unwrap();
            assert_eq!(held,"held");
            let confirmation=inbox.confirm_reviewed_admission(&worker,&pending,2,0,5,pin);
            let unlock=async {
                tokio::time::timeout(Duration::from_secs(5),async {
                    loop {
                        let waiting:bool=sqlx::query_scalar("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))")
                            .bind(pid).fetch_one(&mut *holder).await.unwrap();
                        if waiting {break;}
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.expect("reviewed confirmation must wait for the maintenance checkpoint");
                holder.commit().await.unwrap();
            };
            let (result,())=tokio::join!(confirmation,unlock);
            assert_eq!(result.unwrap_err(),InboxError::TerminalConflict);
            let blockers=inbox.inspect_admission_blockers(&owner,pin).await.unwrap();
            assert!(blockers.maintenance_held && blockers.pending_reservation);
            assert_eq!(inbox.pending_admission(&owner,&pending,pin).await.unwrap(),5);
            assert_eq!(inspect_admission_evidence(&owner,&pending).await.unwrap(),AdmissionEvidence::Pending);
            assert!(outbox.inspect_publication(&owner,&pending).await.unwrap().is_none());
            assert!(matches!(recovery.inspect_relay_confirmation_outcome(&inbox,&owner,&pending,
                recovery::RelayFinalizationBoundary::Current{generation:2},5).await.unwrap(),
                repository::AdmissionFinalization::NoReceipt));
            assert_eq!(inbox.inspect_maintenance_receipt(&owner,[199;16],pin).await.unwrap(),
                repository::MaintenanceReceipt::Open{opened_generation:2,current_generation:2});
        }
        _=>panic!("unknown outbox admission phase"),
    }
}


#[test]
fn relay_scheduler_backs_off_only_safe_observations_and_stops_stickily() {
    use recovery::{RelaySchedule,RelayDecision,RelayStopReason,RelayTick,RelayTickError,
        FirstPublicationTickError,OutboxRelayError,RecoveryError};
    use outbox_completion::{AdmissionCompletionError,RecoveryTickError};
    use outbox_repository::RepositoryError;
    assert!(RelaySchedule::new(0,100).is_err());
    assert!(RelaySchedule::new(101,100).is_err());
    assert!(RelaySchedule::new(1,300001).is_err());
    let mut policy=RelaySchedule::new(10,35).unwrap();
    let idle=Ok(RelayTick::Idle);
    let unavailable=Err(RelayTickError::Publication(
        FirstPublicationTickError::Recovery(RecoveryError::Unavailable)));
    for (result,delay) in [(&idle,10),(&unavailable,20),(&idle,35),(&idle,35)] {
        assert_eq!(policy.observe(result),RelayDecision::AgainAfter{milliseconds:delay});
    }
    assert_eq!(policy.observe(&Ok(RelayTick::Published{sequence:1})),RelayDecision::AgainAfter{milliseconds:0});
    assert_eq!(policy.observe(&idle),RelayDecision::AgainAfter{milliseconds:10});
    let failures=[
        (RelayTickError::ScopeMismatch,RelayStopReason::ScopeMismatch),
        (RelayTickError::Publication(FirstPublicationTickError::Recovery(RecoveryError::IncarnationMismatch)),RelayStopReason::ReviewRequired),
        (RelayTickError::Recovery(RecoveryTickError::Claim(RepositoryError::Storage)),RelayStopReason::ReviewRequired),
        (RelayTickError::Publication(FirstPublicationTickError::Claim(RepositoryError::Storage)),RelayStopReason::ReviewRequired),
        (RelayTickError::Publication(FirstPublicationTickError::Publication(
            OutboxRelayError::Reservation(RecoveryError::Unavailable))),RelayStopReason::ReviewRequired),
        (RelayTickError::Publication(FirstPublicationTickError::Publication(
            OutboxRelayError::UncertainPublication{sequence:2,error:RecoveryError::Unavailable})),RelayStopReason::UncertainPublication),
        (RelayTickError::Publication(FirstPublicationTickError::Publication(
            OutboxRelayError::Completion{sequence:2,error:AdmissionCompletionError::Storage})),RelayStopReason::CompletionUncertain),
    ];
    for (failure,reason) in failures {
        let mut policy=RelaySchedule::new(1,300000).unwrap();
        assert_eq!(policy.observe(&Err(failure)),RelayDecision::Stop(reason));
        assert_eq!(policy.observe(&idle),RelayDecision::Stop(reason));
        assert_eq!(policy.observe(&Ok(RelayTick::Published{sequence:3})),RelayDecision::Stop(reason));
    }
    let mut blocked_policy=RelaySchedule::new(10,100).unwrap();
    let blockers=repository::AdmissionBlockers{generation:1,cursor:0,sealed:false,
        incident_latched:false,activation_pending:false,maintenance_held:false,pending_reservation:true};
    assert_eq!(blocked_policy.observe(&Ok(RelayTick::Blocked(blockers))),
        RelayDecision::Stop(RelayStopReason::AdmissionBlocked));
    assert_eq!(blocked_policy.observe(&idle),RelayDecision::Stop(RelayStopReason::AdmissionBlocked));
    let mut policy=RelaySchedule::new(200000,300000).unwrap();
    for _ in 0..100 {
        let RelayDecision::AgainAfter{milliseconds}=policy.observe(&idle) else {panic!("idle cannot stop")};
        assert!(milliseconds<=300000);
    }
}


#[test]
fn relay_metrics_classify_ticks_without_payloads() {
    use recovery::{RelayMetrics,RelayTick,RelayTickError,FirstPublicationTickError,
        OutboxRelayError,RecoveryError};
    use outbox_completion::{OutboxAdmissionReceipt,AdmissionCompletionError};
    let mut metrics=RelayMetrics::default();
    let blockers=repository::AdmissionBlockers{generation:1,cursor:0,sealed:false,
        incident_latched:false,activation_pending:false,maintenance_held:false,pending_reservation:true};
    let results=[
        Ok(RelayTick::Idle),
        Ok(RelayTick::Published{sequence:42}),
        Ok(RelayTick::Recovered(OutboxAdmissionReceipt{lease_generation:2,
            admission_generation:1,source_sequence:43,pin:vec!["private-marker".to_owned()]})),
        Ok(RelayTick::Blocked(blockers)),
        Err(RelayTickError::ScopeMismatch),
        Err(RelayTickError::Publication(FirstPublicationTickError::Recovery(RecoveryError::Unavailable))),
        Err(RelayTickError::Publication(FirstPublicationTickError::Publication(
            OutboxRelayError::UncertainPublication{sequence:44,error:RecoveryError::Unavailable}))),
        Err(RelayTickError::Publication(FirstPublicationTickError::Publication(
            OutboxRelayError::Completion{sequence:45,error:AdmissionCompletionError::Storage}))),
    ];
    for result in &results {metrics.record(result);}
    assert_eq!((metrics.ticks,metrics.idle,metrics.published,metrics.recovered,metrics.blocked,metrics.errors),
        (8,1,1,1,1,4));
    assert_eq!((metrics.preclaim_unavailable,metrics.uncertain_publication,metrics.uncertain_completion),(1,1,1));
    assert!(!format!("{metrics:?}").contains("private-marker"));
    metrics.ticks=u64::MAX;
    metrics.idle=u64::MAX;
    metrics.record(&Ok(RelayTick::Idle));
    assert_eq!((metrics.ticks,metrics.idle),(u64::MAX,u64::MAX));
}


#[tokio::test]
async fn relay_session_is_bounded_and_cooperatively_stopped() {
    use recovery::{drive_relay_session,RelayRunConfig,RelayRunExit,RelayStopReason,RelayTick,RelayTickError,
        FirstPublicationTickError,OutboxRelayError,RecoveryError};
    use tokio::sync::watch;
    assert!(RelayRunConfig::new(0,1,1,1).is_err());
    assert!(RelayRunConfig::new(301,1,1,1).is_err());
    assert!(RelayRunConfig::new(30,0,1,1).is_err());
    assert!(RelayRunConfig::new(30,1,1,0).is_err());
    assert!(RelayRunConfig::new(30,1,1,10001).is_err());
    let config=RelayRunConfig::new(30,1,2,3).unwrap();
    let (tx,rx)=recovery::relay_shutdown_channel();
    let another=tx.clone();
    tx.request_stop();
    another.request_stop();
    drop(tx);
    let report=drive_relay_session(config,rx,async || -> Result<RelayTick,RelayTickError> {
        panic!("pre-signalled session must not tick")
    }).await;
    assert_eq!(report.exit,RelayRunExit::Shutdown);
    assert_eq!(report.metrics.ticks,0);
    let (tx,rx)=recovery::relay_shutdown_channel();
    let another=tx.clone();
    drop(tx);
    drop(another);
    let report=drive_relay_session(config,rx,async || -> Result<RelayTick,RelayTickError> {
        panic!("closed signal must not tick")
    }).await;
    assert_eq!(report.exit,RelayRunExit::Shutdown);
    let (tx,rx)=recovery::relay_shutdown_channel();
    let _remaining=tx.clone();
    drop(tx);
    let mut count=0u64;
    let report=drive_relay_session(config,rx,async || {
        count+=1;
        Ok(RelayTick::Published{sequence:count})
    }).await;
    assert_eq!(report.exit,RelayRunExit::TickBudget);
    assert_eq!((count,report.metrics.ticks,report.metrics.published),(3,3,3));
    // Stop sent during an in-flight tick cannot cancel that future.
    let (tx,rx)=recovery::relay_shutdown_channel();
    let another=tx.clone();
    let mut finished=false;
    let report=drive_relay_session(config,rx,async || {
        tx.request_stop();
        another.request_stop();
        tokio::task::yield_now().await;
        finished=true;
        Ok(RelayTick::Published{sequence:1})
    }).await;
    assert!(finished);
    assert_eq!(report.exit,RelayRunExit::Shutdown);
    assert_eq!(report.metrics.published,1);
    // Policy errors retain precedence over shutdown and budget exhaustion.
    let (tx,rx)=recovery::relay_shutdown_channel();
    let report=drive_relay_session(RelayRunConfig::new(30,1,1,1).unwrap(),rx,async || {
        tx.request_stop();
        Err(RelayTickError::Publication(FirstPublicationTickError::Publication(
            OutboxRelayError::UncertainPublication{sequence:1,error:RecoveryError::Unavailable})))
    }).await;
    assert_eq!(report.exit,RelayRunExit::Policy(RelayStopReason::UncertainPublication));
    assert_eq!(report.metrics.uncertain_publication,1);
    // Wake a long inter-tick wait; no additional work should be selected.
    let (tx,rx)=recovery::relay_shutdown_channel();
    let (started_tx,mut started_rx)=watch::channel(false);
    let signal=async {
        started_rx.changed().await.unwrap();
        tokio::task::yield_now().await;
        tx.request_stop();
    };
    let run=drive_relay_session(RelayRunConfig::new(30,300000,300000,3).unwrap(),rx,async || {
        started_tx.send(true).unwrap();
        Ok(RelayTick::Idle)
    });
    let (report,())=tokio::time::timeout(Duration::from_secs(2),async {
        tokio::join!(run,signal)
    }).await.unwrap();
    assert_eq!(report.exit,RelayRunExit::Shutdown);
    assert_eq!(report.metrics.ticks,1);
}


#[tokio::test]
async fn relay_supervisor_never_restarts_a_started_session() {
    use recovery::{RelaySupervisor,RelaySupervisorState,RelaySupervisorError,RelayRunConfig,
        RelayRunExit,RelayTick,RelayTickError,RelayMetrics,RelayInterruption};
    let a=scope(2);
    let config=RelayRunConfig::new(30,1,1,1).unwrap();
    let mail=EventScope::new(a.organization(),Application::Mail);
    let stamp="2026-01-01T00:00:00Z";
    let other_stamp="2026-01-02T00:00:00Z";
    let pin=recovery::Incarnation::new(stamp,stamp,stamp).unwrap();
    assert!(matches!(RelaySupervisor::new(mail,pin.clone(),config),Err(RelaySupervisorError::ScopeMismatch)));
    let mut supervisor=RelaySupervisor::new(a,pin.clone(),config).unwrap();
    assert_eq!(supervisor.progress(),RelayMetrics::default());
    assert_eq!(supervisor.interruption(),None);
    let (_tx,rx)=recovery::relay_shutdown_channel();
    drop(supervisor.run(a,&pin,rx,async || -> Result<RelayTick,RelayTickError> {
        panic!("unpolled invocation must not tick")
    }));
    assert_eq!(supervisor.state(),RelaySupervisorState::Ready);
    assert_eq!(supervisor.interruption(),None);
    let (_tx,rx)=recovery::relay_shutdown_channel();
    assert_eq!(supervisor.run(scope(3),&pin,rx,async || -> Result<RelayTick,RelayTickError> {
        panic!("foreign scope must not tick")
    }).await.unwrap_err(),RelaySupervisorError::ScopeMismatch);
    assert_eq!(supervisor.state(),RelaySupervisorState::Ready);
    assert_eq!(supervisor.progress(),RelayMetrics::default());
    assert_eq!(supervisor.interruption(),None);
    let (_tx,rx)=recovery::relay_shutdown_channel();
    for parts in [[other_stamp,stamp,stamp],[stamp,other_stamp,stamp],[stamp,stamp,other_stamp]] {
        let wrong_pin=recovery::Incarnation::new(parts[0],parts[1],parts[2]).unwrap();
        let (_tx,wrong_rx)=recovery::relay_shutdown_channel();
        assert_eq!(supervisor.run(a,&wrong_pin,wrong_rx,async || -> Result<RelayTick,RelayTickError> {
            panic!("foreign incarnation must not tick")
        }).await.unwrap_err(),RelaySupervisorError::IncarnationMismatch);
        assert_eq!(supervisor.state(),RelaySupervisorState::Ready);
        assert_eq!(supervisor.progress(),RelayMetrics::default());
        assert_eq!(supervisor.interruption(),None);
    }
    let report=supervisor.run(a,&pin,rx,async || Ok(RelayTick::Idle)).await.unwrap();
    assert_eq!(report.exit,RelayRunExit::TickBudget);
    assert_eq!(report.metrics.ticks,1);
    assert_eq!(supervisor.state(),RelaySupervisorState::Finished(report));
    assert_eq!(supervisor.progress(),report.metrics);
    assert_eq!(supervisor.interruption(),None);
    let (_tx,rx)=recovery::relay_shutdown_channel();
    assert_eq!(supervisor.run(a,&pin,rx,async || -> Result<RelayTick,RelayTickError> {
        panic!("finished session must not restart")
    }).await.unwrap_err(),RelaySupervisorError::AlreadyStarted);

    // Abandon after a returned tick and while the next tick is pending.
    let config=RelayRunConfig::new(30,1,1,3).unwrap();
    let mut supervisor=RelaySupervisor::new(a,pin.clone(),config).unwrap();
    let (_tx,rx)=recovery::relay_shutdown_channel();
    let (entered_tx,entered_rx)=tokio::sync::oneshot::channel();
    let mut entered_tx=Some(entered_tx);
    let mut entered=0;
    {
        let session=supervisor.run(a,&pin,rx,async || {
            entered+=1;
            if entered==1 {return Ok(RelayTick::Published{sequence:42});}
            entered_tx.take().unwrap().send(()).unwrap();
            std::future::pending::<Result<RelayTick,RelayTickError>>().await
        });
        tokio::pin!(session);
        tokio::select! {
            biased;
            _=&mut session=>panic!("pending tick unexpectedly completed"),
            signal=entered_rx=>signal.unwrap(),
            _=tokio::time::sleep(Duration::from_secs(2))=>panic!("second tick not entered"),
        }
    }
    assert_eq!(entered,2);
    assert_eq!(supervisor.state(),RelaySupervisorState::Started);
    assert_eq!(supervisor.interruption(),Some(RelayInterruption::TickOutcomeUnknown));
    let progress=RelayMetrics{ticks:1,published:1,..RelayMetrics::default()};
    assert_eq!(supervisor.progress(),progress);
    let (_tx,rx)=recovery::relay_shutdown_channel();
    assert_eq!(supervisor.run(a,&pin,rx,async || -> Result<RelayTick,RelayTickError> {
        panic!("abandoned session must not restart")
    }).await.unwrap_err(),RelaySupervisorError::AlreadyStarted);
    assert_eq!(supervisor.progress(),progress);
    assert_eq!(supervisor.interruption(),Some(RelayInterruption::TickOutcomeUnknown));

    // The first poll returns an idle result and enters a long inter-tick wait.
    let config=RelayRunConfig::new(30,300000,300000,3).unwrap();
    let mut supervisor=RelaySupervisor::new(a,pin.clone(),config).unwrap();
    let (_tx,rx)=recovery::relay_shutdown_channel();
    let (observed_tx,observed_rx)=tokio::sync::oneshot::channel();
    let mut observed_tx=Some(observed_tx);
    {
        let session=supervisor.run(a,&pin,rx,async || {
            observed_tx.take().expect("only one tick").send(()).unwrap();
            Ok(RelayTick::Idle)
        });
        tokio::pin!(session);
        tokio::select! {
            biased;
            _=&mut session=>panic!("inter-tick wait unexpectedly completed"),
            signal=observed_rx=>signal.unwrap(),
            _=tokio::time::sleep(Duration::from_secs(2))=>panic!("first tick not returned"),
        }
    }
    assert_eq!(supervisor.state(),RelaySupervisorState::Started);
    assert_eq!(supervisor.interruption(),Some(RelayInterruption::BetweenTicks));
    assert_eq!(supervisor.progress(),RelayMetrics{ticks:1,idle:1,..RelayMetrics::default()});
    let (_tx,rx)=recovery::relay_shutdown_channel();
    assert_eq!(supervisor.run(a,&pin,rx,async || -> Result<RelayTick,RelayTickError> {
        panic!("inter-tick abandonment must not restart")
    }).await.unwrap_err(),RelaySupervisorError::AlreadyStarted);
    assert_eq!(supervisor.interruption(),Some(RelayInterruption::BetweenTicks));
}


#[test]
fn relay_post_session_review_policy_is_conservative() {
    use recovery::{classify_relay_recovery_review,RelayRecoveryReview as Review,
        PendingSequenceStatus as Position,PendingTerminalObservation as Observation,RecoveryError};
    use repository::{AdmissionBlockers,TerminalOutcome as Terminal};
    let mut blockers=AdmissionBlockers{generation:2,cursor:0,sealed:false,
        incident_latched:false,activation_pending:false,maintenance_held:false,pending_reservation:false};
    assert_eq!(classify_relay_recovery_review(&blockers,None).unwrap(),Review::InspectBacklog);
    let unallocated=Position::Unallocated{sequence:5,source_high:4};
    let missing=Position::AllocatedMissing{sequence:5,source_high:5};
    let exact=Position::ExactRetainedPublication{sequence:5,source_high:5};
    let distinct=Position::DistinctRetainedOccupant{sequence:5,source_high:5};
    let pending=|position,terminal|Some(Observation::Pending{position,terminal});
    assert_eq!(classify_relay_recovery_review(&blockers,pending(exact,Terminal::Missing)),
        Err(RecoveryError::InvalidEvidence));
    blockers.pending_reservation=true;
    for (position,terminal,expected) in [
        (unallocated,Terminal::Missing,Review::InspectUnallocatedReservation),
        (unallocated,Terminal::Applied,Review::InspectConflictingTerminalEvidence),
        (unallocated,Terminal::Quarantined,Review::InspectConflictingTerminalEvidence),
        (missing,Terminal::Missing,Review::InspectMissingPublication),
        (missing,Terminal::Applied,Review::InspectMissingPublicationWithTerminal),
        (missing,Terminal::Quarantined,Review::InspectMissingPublicationWithTerminal),
        (exact,Terminal::Missing,Review::InspectRetainedConfirmation),
        (exact,Terminal::Applied,Review::InspectRetainedConfirmation),
        (exact,Terminal::Quarantined,Review::InspectRetainedConfirmation),
        (distinct,Terminal::Missing,Review::InspectDistinctOccupant),
        (distinct,Terminal::Applied,Review::InspectConflictingTerminalEvidence),
        (distinct,Terminal::Quarantined,Review::InspectConflictingTerminalEvidence),
    ] {
        assert_eq!(classify_relay_recovery_review(&blockers,pending(position,terminal)).unwrap(),expected);
    }
    for observation in [None,Some(Observation::Idle),
        pending(Position::Idle,Terminal::Missing),
        pending(Position::Unallocated{sequence:0,source_high:0},Terminal::Missing),
        pending(Position::Unallocated{sequence:5,source_high:5},Terminal::Missing),
        pending(Position::Unallocated{sequence:1,source_high:u64::MAX},Terminal::Missing),
        pending(Position::AllocatedMissing{sequence:5,source_high:4},Terminal::Missing),
        pending(Position::ExactRetainedPublication{sequence:0,source_high:5},Terminal::Missing),
        pending(Position::DistinctRetainedOccupant{sequence:5,source_high:4},Terminal::Missing),
        pending(Position::ExactRetainedPublication{sequence:5,source_high:u64::MAX},Terminal::Missing)] {
        assert_eq!(classify_relay_recovery_review(&blockers,observation),Err(RecoveryError::InvalidEvidence));
    }
    for flag in 0..4 {
        let mut held=blockers;
        match flag {0=>held.sealed=true,1=>held.incident_latched=true,
            2=>held.activation_pending=true,_=>held.maintenance_held=true}
        assert_eq!(classify_relay_recovery_review(&held,pending(exact,Terminal::Missing)).unwrap(),
            Review::InspectMaintenanceBoundary);
        assert_eq!(classify_relay_recovery_review(&held,None),Err(RecoveryError::InvalidEvidence));
        held.pending_reservation=false;
        assert_eq!(classify_relay_recovery_review(&held,None).unwrap(),Review::InspectMaintenanceBoundary);
    }
    blockers.pending_reservation=false;
    blockers.generation=0;
    assert_eq!(classify_relay_recovery_review(&blockers,None),Err(RecoveryError::InvalidEvidence));
}
