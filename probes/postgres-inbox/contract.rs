//! Real SQLx inbox transaction contract, candidate only.
#[path = "inbox_repository_candidate/repository.rs"]
mod repository;

use repository::{InboxRepository, InboxError, Disposition, EffectFuture};
use r_suite_messaging::{Application, EventEnvelope, EventId, EventKind, EventScope, EventVersion, OrganizationId};
use sqlx::{postgres::PgPoolOptions, PgConnection, PgPool};
use std::time::Duration;

fn scope(org: u8, app: Application) -> EventScope {
    EventScope::new(OrganizationId::new([org; 16]).unwrap(), app)
}

fn event(scope: EventScope, id: u8, payload: &[u8]) -> EventEnvelope {
    EventEnvelope::new(EventId::new([id; 16]).unwrap(), scope,
        EventKind::new("organization-updated").unwrap(),
        EventVersion::new(1).unwrap(), 100, payload).unwrap()
}

async fn pool(port: u16, db: &str, role: &str, password: &str) -> PgPool {
    PgPoolOptions::new().max_connections(2).acquire_timeout(Duration::from_secs(5))
        .connect(&format!("postgres://{role}:{password}@127.0.0.1:{port}/{db}?sslmode=disable"))
        .await.unwrap()
}

fn effect(conn: &mut PgConnection) -> EffectFuture<'_> {
    Box::pin(async move {
        sqlx::query("UPDATE identity.inbox_effects SET applied=applied+1")
            .execute(conn).await.map_err(|_| InboxError::Storage)?;
        Ok(())
    })
}

fn fail_effect(conn: &mut PgConnection) -> EffectFuture<'_> {
    Box::pin(async move {
        effect(conn).await?;
        Err(InboxError::HandlerFailed)
    })
}

fn swallowed_error(conn: &mut PgConnection) -> EffectFuture<'_> {
    Box::pin(async move {
        effect(conn).await?;
        assert!(sqlx::query("SELECT 1/0").execute(conn).await.is_err());
        Ok(())
    })
}

fn forbidden_effect(_: &mut PgConnection) -> EffectFuture<'_> {
    panic!("duplicate or invalid event invoked domain handler")
}

async fn count(pool: &PgPool) -> i32 {
    sqlx::query_scalar("SELECT applied FROM identity.inbox_effects")
        .fetch_one(pool).await.unwrap()
}

#[tokio::test]
async fn real_inbox_transaction_returns_only_committed_receipt() {
    let port = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner = pool(port, "outbox_a", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let other = pool(port, "outbox_b", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let writer = pool(port, "outbox_a", "outbox_a_writer", "fixture-outbox_a_writer").await;
    let a = scope(2, Application::Identity);
    let b = scope(3, Application::Identity);
    let mail = scope(2, Application::Mail);
    assert_eq!(InboxRepository::new(mail, "settings-projection").unwrap_err(), InboxError::ScopeMismatch);
    assert_eq!(InboxRepository::new(a, "Bad").unwrap_err(), InboxError::InvalidConsumer);
    let repo = InboxRepository::new(a, "settings-projection").unwrap();
    let original = event(a, 30, b"inbox fixture");
    let subject = original.subject();
    let frame = original.encode();
    let base = count(&owner).await;
    let other_base = count(&other).await;
    assert_eq!(repo.process(&owner, &subject, &frame, fail_effect).await.unwrap_err(), InboxError::HandlerFailed);
    assert_eq!(count(&owner).await, base);
    let receipts: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.event_inbox WHERE event_id='1e1e1e1e-1e1e-1e1e-1e1e-1e1e1e1e1e1e'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(receipts, 0);
    // PostgreSQL COMMIT on an aborted transaction can report ROLLBACK
    // without a protocol error. An ignored statement error must not ACK.
    assert_eq!(repo.process(&owner, &subject, &frame, swallowed_error).await.unwrap_err(), InboxError::Storage);
    assert_eq!(count(&owner).await, base);
    let receipts: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.event_inbox WHERE event_id='1e1e1e1e-1e1e-1e1e-1e1e-1e1e1e1e1e1e'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(receipts, 0);
    let receipt = repo.process(&owner, &subject, &frame, effect).await.unwrap();
    assert_eq!(receipt.scope(), a);
    assert_eq!(receipt.event_id(), original.id());
    assert_eq!(receipt.consumer(), "settings-projection");
    assert_eq!(receipt.disposition(), Disposition::Applied);
    assert_eq!(count(&owner).await, base + 1);
    let duplicate = repo.process(&owner, &subject, &frame, forbidden_effect).await.unwrap();
    assert_eq!(duplicate.disposition(), Disposition::Duplicate);
    assert_eq!(duplicate.event_id(), original.id());
    let collision = event(a, 30, b"changed");
    assert_eq!(repo.process(&owner, &collision.subject(), &collision.encode(), forbidden_effect).await.unwrap_err(), InboxError::Collision);
    let wrong = event(b, 31, b"other");
    assert_eq!(repo.process(&owner, &wrong.subject(), &wrong.encode(), forbidden_effect).await.unwrap_err(), InboxError::ScopeMismatch);
    assert_eq!(repo.process(&owner, &wrong.subject(), &frame, forbidden_effect).await.unwrap_err(), InboxError::InvalidEnvelope);
    let mut invalid = frame.clone();
    invalid[38] = 0;
    invalid[39] = 0;
    assert_eq!(repo.process(&owner, &subject, &invalid, forbidden_effect).await.unwrap_err(), InboxError::InvalidEnvelope);
    assert_eq!(repo.process(&other, &subject, &frame, forbidden_effect).await.unwrap_err(), InboxError::ScopeMismatch);
    assert_eq!(repo.process(&writer, &subject, &frame, forbidden_effect).await.unwrap_err(), InboxError::Storage);
    assert_eq!(count(&owner).await, base + 1);
    let second = InboxRepository::new(a, "audit-projection").unwrap();
    assert_eq!(second.process(&owner, &subject, &frame, effect).await.unwrap().disposition(), Disposition::Applied);
    let second_org = InboxRepository::new(b, "settings-projection").unwrap();
    assert_eq!(second_org.process(&other, &wrong.subject(), &wrong.encode(), effect).await.unwrap().disposition(), Disposition::Applied);
    assert_eq!(count(&owner).await, base + 2);
    assert_eq!(count(&other).await, other_base + 1);
    let debug = format!("{receipt:?}");
    assert!(!debug.contains("settings-projection") && !debug.contains("inbox fixture"));
}


#[tokio::test]
async fn real_quarantine_returns_only_committed_terminal_receipt() {
    use r_suite_messaging::retry::{DeliveryAttempt, FailureKind};
    use repository::QuarantineDisposition;

    let port = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner = pool(port, "outbox_a", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let other = pool(port, "outbox_b", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let writer = pool(port, "outbox_a", "outbox_a_writer", "fixture-outbox_a_writer").await;
    let a = scope(2, Application::Identity);
    let repo = InboxRepository::new(a, "quarantine-projection").unwrap();
    let original = event(a, 61, b"private quarantine payload");
    let subject = original.subject();
    let frame = original.encode();
    let first = DeliveryAttempt::new(1).unwrap();
    let last = DeliveryAttempt::new(5).unwrap();
    for (attempt, failure, sequence) in [
        (first, FailureKind::Transient, 71),
        (last, FailureKind::CommitUncertain, 71),
        (first, FailureKind::Permanent, 0),
        (last, FailureKind::Permanent, u64::MAX),
    ] {
        assert_eq!(repo.quarantine(&owner, &subject, &frame, sequence, attempt, failure).await.unwrap_err(), InboxError::InvalidTerminalDecision);
    }
    assert_eq!(repo.quarantine(&other, &subject, &frame, 71, last, FailureKind::Transient).await.unwrap_err(), InboxError::ScopeMismatch);
    assert_eq!(repo.quarantine(&writer, &subject, &frame, 71, last, FailureKind::Transient).await.unwrap_err(), InboxError::Storage);
    let mut invalid = frame.clone();
    invalid[38] = 0;
    invalid[39] = 0;
    assert_eq!(repo.quarantine(&owner, &subject, &invalid, 71, last, FailureKind::Transient).await.unwrap_err(), InboxError::InvalidEnvelope);
    let foreign = event(scope(3, Application::Identity), 61, b"foreign");
    assert_eq!(repo.quarantine(&owner, &foreign.subject(), &foreign.encode(), 71, last, FailureKind::Transient).await.unwrap_err(), InboxError::ScopeMismatch);
    let row_count = "SELECT count(*) FROM identity.event_quarantine WHERE consumer='quarantine-projection'";
    assert_eq!(sqlx::query_scalar::<_, i64>(row_count).fetch_one(&owner).await.unwrap(), 0);

    let receipt = repo.quarantine(&owner, &subject, &frame, 71, last, FailureKind::Transient).await.unwrap();
    assert_eq!(receipt.scope(), a);
    assert_eq!(receipt.event_id(), original.id());
    assert_eq!(receipt.consumer(), "quarantine-projection");
    assert_eq!(receipt.stream_sequence(), 71);
    assert_eq!(receipt.disposition(), QuarantineDisposition::Stored);
    assert_eq!(sqlx::query_scalar::<_, i64>(row_count).fetch_one(&owner).await.unwrap(), 1);
    let duplicate = repo.quarantine(&owner, &subject, &frame, 71, first, FailureKind::Permanent).await.unwrap();
    assert_eq!(duplicate.disposition(), QuarantineDisposition::Duplicate);
    let stored: (String, i32) = sqlx::query_as("SELECT reason,delivery_attempt FROM identity.event_quarantine WHERE consumer='quarantine-projection'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(stored, ("exhausted".to_owned(), 5));
    assert_eq!(repo.quarantine(&owner, &subject, &frame, 72, last, FailureKind::Transient).await.unwrap_err(), InboxError::Collision);
    let collision = event(a, 61, b"changed");
    assert_eq!(repo.quarantine(&owner, &collision.subject(), &collision.encode(), 71, last, FailureKind::Transient).await.unwrap_err(), InboxError::Collision);
    assert_eq!(repo.process(&owner, &subject, &frame, forbidden_effect).await.unwrap_err(), InboxError::TerminalConflict);
    let processed = event(a, 62, b"processed");
    repo.process(&owner, &processed.subject(), &processed.encode(), |_| Box::pin(async { Ok(()) })).await.unwrap();
    assert_eq!(repo.quarantine(&owner, &processed.subject(), &processed.encode(), 73, first, FailureKind::Permanent).await.unwrap_err(), InboxError::TerminalConflict);
    assert_eq!(sqlx::query_scalar::<_, i64>(row_count).fetch_one(&owner).await.unwrap(), 1);
    assert!(!format!("{receipt:?}").contains("quarantine-projection"));
    assert!(!format!("{receipt:?}").contains("private quarantine payload"));
}


#[tokio::test]
async fn real_reconciliation_observes_committed_terminal_state_without_effects() {
    use repository::TerminalOutcome;
    use r_suite_messaging::retry::{DeliveryAttempt, FailureKind};

    let port = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner = pool(port, "outbox_a", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let other = pool(port, "outbox_b", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let writer = pool(port, "outbox_a", "outbox_a_writer", "fixture-outbox_a_writer").await;
    let a = scope(2, Application::Identity);
    let b = scope(3, Application::Identity);
    let repo = InboxRepository::new(a, "recovery-projection").unwrap();
    let applied = event(a, 81, b"applied");
    let rejected = event(a, 82, b"quarantined");
    let missing = event(a, 83, b"missing");
    assert_eq!(repo.reconcile(&owner, &missing.subject(), &missing.encode(), 90).await.unwrap(), TerminalOutcome::Missing);
    assert_eq!(repo.reconcile(&other, &missing.subject(), &missing.encode(), 90).await.unwrap_err(), InboxError::ScopeMismatch);
    assert_eq!(repo.reconcile(&writer, &missing.subject(), &missing.encode(), 90).await.unwrap_err(), InboxError::Storage);
    assert_eq!(repo.reconcile(&owner, &missing.subject(), &missing.encode(), 0).await.unwrap_err(), InboxError::InvalidTerminalDecision);
    assert_eq!(repo.reconcile(&owner, &missing.subject(), &missing.encode(), u64::MAX).await.unwrap_err(), InboxError::InvalidTerminalDecision);
    let foreign = event(b, 83, b"foreign");
    assert_eq!(repo.reconcile(&owner, &foreign.subject(), &foreign.encode(), 90).await.unwrap_err(), InboxError::ScopeMismatch);
    assert_eq!(repo.reconcile(&owner, &foreign.subject(), &missing.encode(), 90).await.unwrap_err(), InboxError::InvalidEnvelope);

    repo.process(&owner, &applied.subject(), &applied.encode(), |_| Box::pin(async { Ok(()) })).await.unwrap();
    repo.quarantine(&owner, &rejected.subject(), &rejected.encode(), 92,
        DeliveryAttempt::new(5).unwrap(), FailureKind::Transient).await.unwrap();
    for _ in 0..2 {
        assert_eq!(repo.reconcile(&owner, &applied.subject(), &applied.encode(), 91).await.unwrap(), TerminalOutcome::Applied);
        assert_eq!(repo.reconcile(&owner, &rejected.subject(), &rejected.encode(), 92).await.unwrap(), TerminalOutcome::Quarantined);
        assert_eq!(repo.reconcile(&owner, &missing.subject(), &missing.encode(), 90).await.unwrap(), TerminalOutcome::Missing);
    }
    let different = event(a, 81, b"changed");
    assert_eq!(repo.reconcile(&owner, &different.subject(), &different.encode(), 91).await.unwrap_err(), InboxError::Collision);
    let different = event(a, 82, b"changed");
    assert_eq!(repo.reconcile(&owner, &different.subject(), &different.encode(), 92).await.unwrap_err(), InboxError::Collision);
    assert_eq!(repo.reconcile(&owner, &rejected.subject(), &rejected.encode(), 93).await.unwrap_err(), InboxError::Collision);
    let unrelated = InboxRepository::new(a, "unrelated-recovery").unwrap();
    assert_eq!(unrelated.reconcile(&owner, &applied.subject(), &applied.encode(), 91).await.unwrap(), TerminalOutcome::Missing);

    // Direct owner DML is outside the routine invariant: detect ambiguous state.
    let mut tx = owner.begin().await.unwrap();
    sqlx::query("INSERT INTO identity.event_quarantine(organization_id,consumer,event_id,frame,stream_sequence,delivery_attempt,reason)
        SELECT organization_id,consumer,event_id,frame,91,5,'exhausted' FROM identity.event_inbox
        WHERE consumer='recovery-projection'")
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(repo.reconcile(&owner, &applied.subject(), &applied.encode(), 91).await.unwrap_err(), InboxError::TerminalConflict);
    sqlx::query("DELETE FROM identity.event_quarantine WHERE consumer='recovery-projection' AND stream_sequence=91")
        .execute(&owner).await.unwrap();

    let rows: (i64, i64) = sqlx::query_as("SELECT
        (SELECT count(*) FROM identity.event_inbox WHERE consumer='recovery-projection'),
        (SELECT count(*) FROM identity.event_quarantine WHERE consumer='recovery-projection')")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(rows, (1, 1));
}


#[tokio::test]
async fn real_exhaustion_resolution_preserves_existing_terminal_outcomes() {
    use repository::ExhaustionResolution;
    use r_suite_messaging::retry::{DeliveryAttempt, FailureKind};

    let port = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner = pool(port, "outbox_a", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let other = pool(port, "outbox_b", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let writer = pool(port, "outbox_a", "outbox_a_writer", "fixture-outbox_a_writer").await;
    let a = scope(2, Application::Identity);
    let repo = InboxRepository::new(a, "exhaustion-projection").unwrap();
    let applied = event(a, 95, b"applied");
    let quarantined = event(a, 96, b"quarantined");
    let missing = event(a, 97, b"missing");
    repo.process(&owner, &applied.subject(), &applied.encode(), |_| Box::pin(async { Ok(()) })).await.unwrap();
    repo.quarantine(&owner, &quarantined.subject(), &quarantined.encode(), 102,
        DeliveryAttempt::new(1).unwrap(), FailureKind::Permanent).await.unwrap();
    assert_eq!(repo.resolve_exhausted(&owner, &applied.subject(), &applied.encode(), 101).await.unwrap(), ExhaustionResolution::AlreadyApplied);
    assert_eq!(repo.resolve_exhausted(&owner, &quarantined.subject(), &quarantined.encode(), 102).await.unwrap(), ExhaustionResolution::AlreadyQuarantined);
    assert_eq!(repo.resolve_exhausted(&other, &missing.subject(), &missing.encode(), 103).await.unwrap_err(), InboxError::ScopeMismatch);
    assert_eq!(repo.resolve_exhausted(&writer, &missing.subject(), &missing.encode(), 103).await.unwrap_err(), InboxError::Storage);
    assert_eq!(repo.resolve_exhausted(&owner, &missing.subject(), &missing.encode(), 0).await.unwrap_err(), InboxError::InvalidTerminalDecision);
    assert_eq!(repo.resolve_exhausted(&owner, &missing.subject(), &missing.encode(), u64::MAX).await.unwrap_err(), InboxError::InvalidTerminalDecision);
    assert_eq!(repo.resolve_exhausted(&owner, &missing.subject(), &missing.encode(), 103).await.unwrap(), ExhaustionResolution::Stored);
    assert_eq!(repo.resolve_exhausted(&owner, &missing.subject(), &missing.encode(), 103).await.unwrap(), ExhaustionResolution::AlreadyQuarantined);
    let changed = event(a, 97, b"changed");
    assert_eq!(repo.resolve_exhausted(&owner, &changed.subject(), &changed.encode(), 103).await.unwrap_err(), InboxError::Collision);
    assert_eq!(repo.resolve_exhausted(&owner, &missing.subject(), &missing.encode(), 104).await.unwrap_err(), InboxError::Collision);
    let rows: Vec<(i64, i32, String)> = sqlx::query_as(
        "SELECT stream_sequence,delivery_attempt,reason FROM identity.event_quarantine
         WHERE consumer='exhaustion-projection' ORDER BY stream_sequence")
        .fetch_all(&owner).await.unwrap();
    assert_eq!(rows, vec![(102, 1, "permanent".to_owned()), (103, 5, "exhausted".to_owned())]);
    let receipts: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.event_inbox WHERE consumer='exhaustion-projection'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(receipts, 1);
}


#[tokio::test]
async fn real_sealed_checkpoint_refuses_rust_cursor_and_old_evidence() {
    use repository::CheckpointResolution;
    let port = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner = pool(port, "outbox_a", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let a = scope(2, Application::Identity);
    let repo = InboxRepository::new(a, "rotation-projection").unwrap();
    let old = ["2026-04-01T00:00:00Z", "2026-04-01T00:00:01Z", "2026-04-01T00:00:02Z"];
    let fresh = ["2026-05-01T00:00:00Z", "2026-05-01T00:00:01Z", "2026-05-01T00:00:02Z"];
    sqlx::query("INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created)
        SELECT organization_id,'rotation-projection',$1,$2,$3 FROM r_suite.organization_identity")
        .bind(old[0]).bind(old[1]).bind(old[2]).execute(&owner).await.unwrap();
    let original = event(a, 110, b"old generation");
    let replacement = event(a, 111, b"new generation");
    assert_eq!(repo.next_advisory(&owner, old).await.unwrap(), 1);
    assert_eq!(repo.resolve_checkpointed(&owner, &original.subject(), &original.encode(), 1, 1, old).await.unwrap(), CheckpointResolution::Stored);
    sqlx::query("SELECT identity.seal_recovery_checkpoint(organization_id,'rotation-projection',1,$1,$2,$3) FROM r_suite.organization_identity")
        .bind(old[0]).bind(old[1]).bind(old[2]).execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_resolution(&owner, old).await.unwrap(),
        repository::ResolutionStatus::SealedWithoutResolution { generation: 1, cursor: 1 });
    assert_eq!(repo.next_advisory(&owner, old).await.unwrap_err(), InboxError::TerminalConflict);
    assert_eq!(repo.resolve_checkpointed(&owner, &original.subject(), &original.encode(), 1, 1, old).await.unwrap_err(), InboxError::TerminalConflict);
    sqlx::query("SELECT identity.rotate_recovery_checkpoint(organization_id,'rotation-projection',1,$1,$2,$3,$4,$5,$6) FROM r_suite.organization_identity")
        .bind(old[0]).bind(old[1]).bind(old[2]).bind(fresh[0]).bind(fresh[1]).bind(fresh[2])
        .execute(&owner).await.unwrap();
    assert_eq!(repo.next_advisory(&owner, old).await.unwrap_err(), InboxError::TerminalConflict);
    assert_eq!(repo.next_advisory(&owner, fresh).await.unwrap(), 1);
    assert_eq!(repo.resolve_checkpointed(&owner, &replacement.subject(), &replacement.encode(), 1, 1, fresh).await.unwrap(), CheckpointResolution::Stored);
    assert_eq!(repo.next_advisory(&owner, fresh).await.unwrap(), 2);
    let rows: Vec<(i64, i64)> = sqlx::query_as("SELECT generation,advisory_sequence FROM identity.recovery_journal
        WHERE consumer='rotation-projection' ORDER BY generation").fetch_all(&owner).await.unwrap();
    assert_eq!(rows, vec![(2, 1)]);
    let retired: (i64, i64, i64) = sqlx::query_as("SELECT generation,last_advisory,pruned_through
        FROM identity.recovery_retired WHERE consumer='rotation-projection'").fetch_one(&owner).await.unwrap();
    assert_eq!(retired, (1, 1, 1));
    assert_eq!(repo.inspect_retired_resolution(&owner, 1, old).await.unwrap(),
        repository::RetiredResolution::WithoutResolution { generation: 1, cursor: 1 });
    let terminal: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.event_quarantine WHERE consumer='rotation-projection'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(terminal, 2);
}


#[tokio::test]
async fn real_resolution_receipt_inspection_after_commit_and_rotation() {
    use repository::{ResolutionStatus, CheckpointResolution, IncidentDisposition, ReviewDisposition, SaturationResolutionCommand, SealDisposition};
    let port = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner = pool(port, "outbox_a", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let other = pool(port, "outbox_b", "outbox_fixture_owner", "fixture-outbox-owner").await;
    let a = scope(2, Application::Identity);
    let repo = InboxRepository::new(a, "rust-resolution-projection").unwrap();
    let old = ["2026-06-01T00:00:00Z", "2026-06-01T00:00:01Z", "2026-06-01T00:00:02Z"];
    let fresh = ["2026-07-01T00:00:00Z", "2026-07-01T00:00:01Z", "2026-07-01T00:00:02Z"];
    assert_eq!(repo.inspect_resolution(&owner, old).await.unwrap_err(), InboxError::TerminalConflict);
    sqlx::query("INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created)
        SELECT organization_id,'rust-resolution-projection',$1,$2,$3 FROM r_suite.organization_identity")
        .bind(old[0]).bind(old[1]).bind(old[2]).execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_resolution(&owner, old).await.unwrap(),
        ResolutionStatus::Unsealed { generation: 1, cursor: 0 });
    assert_eq!(repo.inspect_resolution(&other, old).await.unwrap_err(), InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_resolution(&owner, fresh).await.unwrap_err(), InboxError::TerminalConflict);
    let original = event(a, 220, b"reviewed");
    assert_eq!(repo.resolve_checkpointed(&owner, &original.subject(), &original.encode(), 1, 1, old).await.unwrap(),
        CheckpointResolution::Stored);
    assert_eq!(repo.record_saturation_incident(&owner, 1, 1, old).await.unwrap(), IncidentDisposition::Recorded);
    let snapshot = repo.incident_snapshot(&owner, old).await.unwrap();
    assert_eq!(repo.record_saturation_review(&owner, [221;16], &snapshot, &[original.encode()], old).await.unwrap(),
        ReviewDisposition::Recorded);
    assert_eq!(repo.inspect_resolution(&owner, old).await.unwrap(),
        ResolutionStatus::Unsealed { generation: 1, cursor: 1 });
    // Trusted fixture owner asserts external fencing; the command does
    // not establish that fence itself.
    let command = SaturationResolutionCommand { review_id: [221;16],
        fence_id: [222;16], generation: 1, cursor: 1 };
    assert_eq!(repo.resolve_saturation_and_seal(&other, command, old).await.unwrap_err(), InboxError::ScopeMismatch);
    assert_eq!(repo.resolve_saturation_and_seal(&owner, command, fresh).await.unwrap_err(), InboxError::TerminalConflict);
    for invalid in [
        SaturationResolutionCommand { review_id: [0;16], ..command },
        SaturationResolutionCommand { fence_id: [0;16], ..command },
        SaturationResolutionCommand { generation: 0, ..command },
        SaturationResolutionCommand { generation: u64::MAX, ..command },
        SaturationResolutionCommand { cursor: u64::MAX, ..command },
    ] {
        assert_eq!(repo.resolve_saturation_and_seal(&owner, invalid, old).await.unwrap_err(),
            InboxError::InvalidTerminalDecision);
    }
    for stale in [
        SaturationResolutionCommand { review_id: [223;16], ..command },
        SaturationResolutionCommand { generation: 2, ..command },
        SaturationResolutionCommand { cursor: 0, ..command },
    ] {
        assert_eq!(repo.resolve_saturation_and_seal(&owner, stale, old).await.unwrap_err(),
            InboxError::TerminalConflict);
    }
    assert_eq!(repo.inspect_resolution(&owner, old).await.unwrap(),
        ResolutionStatus::Unsealed { generation: 1, cursor: 1 });
    let sealed = repo.resolve_saturation_and_seal(&owner, command, old).await.unwrap();
    assert_eq!(sealed.scope(), a);
    assert_eq!(sealed.consumer(), "rust-resolution-projection");
    assert_eq!(sealed.command(), command);
    assert_eq!(sealed.disposition(), SealDisposition::Sealed);
    assert_eq!(repo.resolve_saturation_and_seal(&owner, command, old).await.unwrap().disposition(),
        SealDisposition::Duplicate);
    assert_eq!(repo.resolve_saturation_and_seal(&owner,
        SaturationResolutionCommand { fence_id: [224;16], ..command }, old).await.unwrap_err(),
        InboxError::Collision);
    let receipt = ResolutionStatus::Resolved { generation: 1, cursor: 1, source_high: 1,
        review_id: "dddddddd-dddd-dddd-dddd-dddddddddddd".to_owned(),
        fence_id: "dededede-dede-dede-dede-dededededede".to_owned() };
    assert_eq!(repo.inspect_resolution(&owner, old).await.unwrap(), receipt);
    assert_eq!(repo.inspect_resolution(&owner, old).await.unwrap(), receipt);
    assert_eq!(repo.inspect_retired_resolution(&owner, 1, old).await.unwrap_err(),
        InboxError::TerminalConflict);
    // Deliberate trusted fixture corruption, restored before rotation.
    sqlx::query("UPDATE identity.recovery_checkpoint SET sealed=false WHERE consumer='rust-resolution-projection'")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_resolution(&owner, old).await.unwrap_err(), InboxError::TerminalConflict);
    sqlx::query("UPDATE identity.recovery_checkpoint SET sealed=true WHERE consumer='rust-resolution-projection'")
        .execute(&owner).await.unwrap();
    sqlx::query("SELECT identity.rotate_recovery_checkpoint(organization_id,'rust-resolution-projection',1,$1,$2,$3,$4,$5,$6)
        FROM r_suite.organization_identity")
        .bind(old[0]).bind(old[1]).bind(old[2]).bind(fresh[0]).bind(fresh[1]).bind(fresh[2])
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_resolution(&owner, old).await.unwrap_err(), InboxError::TerminalConflict);
    assert_eq!(repo.inspect_resolution(&owner, fresh).await.unwrap(),
        ResolutionStatus::Unsealed { generation: 2, cursor: 0 });
    assert_eq!(repo.resolve_saturation_and_seal(&owner, command, old).await.unwrap_err(),
        InboxError::TerminalConflict);
    use repository::RetiredResolution;
    let historical = RetiredResolution::Resolved { generation: 1, cursor: 1, source_high: 1,
        review_id: "dddddddd-dddd-dddd-dddd-dddddddddddd".to_owned(),
        fence_id: "dededede-dede-dede-dede-dededededede".to_owned() };
    assert_eq!(repo.inspect_retired_resolution(&owner, 1, old).await.unwrap(), historical);
    assert_eq!(repo.inspect_retired_resolution(&owner, 1, old).await.unwrap(), historical);
    assert_eq!(repo.inspect_retired_resolution(&owner, 1, fresh).await.unwrap_err(), InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_resolution(&owner, 2, fresh).await.unwrap_err(), InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_resolution(&other, 1, old).await.unwrap_err(), InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_retired_resolution(&owner, 0, old).await.unwrap_err(), InboxError::InvalidTerminalDecision);
    assert_eq!(repo.inspect_retired_resolution(&owner, u64::MAX, old).await.unwrap_err(), InboxError::InvalidTerminalDecision);
    sqlx::query("UPDATE identity.recovery_retired SET last_advisory=2,pruned_through=2
        WHERE consumer='rust-resolution-projection'").execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_retired_resolution(&owner, 1, old).await.unwrap_err(), InboxError::TerminalConflict);
    sqlx::query("UPDATE identity.recovery_retired SET last_advisory=1,pruned_through=1
        WHERE consumer='rust-resolution-projection'").execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_retired_resolution(&owner, 1, old).await.unwrap(), historical);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.recovery_resolution WHERE consumer='rust-resolution-projection'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(count, 1);
    use repository::{ReviewedRotation,RotationRecoveryStatus,HistoricalRotationReceipt,ActivationDisposition};
    let reviewed=ReviewedRotation::Saturation(command);
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap(),RotationRecoveryStatus::RotatedHeld);
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.activate_rotated_generation(&owner,command,fresh).await.unwrap(),ActivationDisposition::Activated);
    sqlx::query("SELECT identity.seal_recovery_checkpoint(organization_id,'rust-resolution-projection',0,$1,$2,$3)
        FROM r_suite.organization_identity").bind(fresh[0]).bind(fresh[1]).bind(fresh[2]).execute(&owner).await.unwrap();
    let third=["2026-08-01T00:00:00Z","2026-08-01T00:00:01Z","2026-08-01T00:00:02Z"];
    for invalid in [[old[0],third[1],third[2]],[third[0],old[1],third[2]],[third[0],third[1],old[2]]] {
        assert!(sqlx::query("SELECT identity.rotate_recovery_checkpoint(organization_id,'rust-resolution-projection',0,$1,$2,$3,$4,$5,$6)
            FROM r_suite.organization_identity").bind(fresh[0]).bind(fresh[1]).bind(fresh[2])
            .bind(invalid[0]).bind(invalid[1]).bind(invalid[2]).execute(&owner).await.is_err());
    }
    sqlx::query("SELECT identity.rotate_recovery_checkpoint(organization_id,'rust-resolution-projection',0,$1,$2,$3,$4,$5,$6)
        FROM r_suite.organization_identity").bind(fresh[0]).bind(fresh[1]).bind(fresh[2])
        .bind(third[0]).bind(third[1]).bind(third[2]).execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap(),
        HistoricalRotationReceipt { previous_generation:1,generation:2,previous_cursor:1 });
    assert_eq!(repo.inspect_retired_reviewed_rotation(&other,reviewed,old,fresh).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,reviewed,old,third).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,ReviewedRotation::Saturation(SaturationResolutionCommand {
        fence_id:[224;16],..command }),old,fresh).await.unwrap_err(),InboxError::Collision);
    sqlx::query("UPDATE identity.recovery_retired SET admission_floor=2 WHERE consumer='rust-resolution-projection' AND generation=1")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    sqlx::query("UPDATE identity.recovery_retired SET admission_floor=0 WHERE consumer='rust-resolution-projection' AND generation=1")
        .execute(&owner).await.unwrap();
    assert!(repo.inspect_retired_reviewed_rotation(&owner,reviewed,old,fresh).await.is_ok());
}


#[tokio::test]
async fn real_retired_admission_finalization_receipts() {
    use repository::RetiredAdmission;
    let port = std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner = pool(port,"outbox_a","outbox_fixture_owner","fixture-outbox-owner").await;
    let other = pool(port,"outbox_b","outbox_fixture_owner","fixture-outbox-owner").await;
    let a=scope(2,Application::Identity);
    let repo=InboxRepository::new(a,"retired-admission-projection").unwrap();
    let old=["2026-09-01T00:00:00Z","2026-09-01T00:00:01Z","2026-09-01T00:00:02Z"];
    let fresh=["2026-10-01T00:00:00Z","2026-10-01T00:00:01Z","2026-10-01T00:00:02Z"];
    sqlx::query("INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created)
        SELECT organization_id,'retired-admission-projection',$1,$2,$3 FROM r_suite.organization_identity")
        .bind(old[0]).bind(old[1]).bind(old[2]).execute(&owner).await.unwrap();
    let first=event(a,243,b"confirmed");
    let pending=event(a,244,b"cancelled");
    let occupant=event(a,245,b"occupant");
    assert_eq!(repo.reserve_admission(&owner,&first,0,0,0,2,8,old).await.unwrap(),1);
    let hold=repository::MaintenanceHoldCommand { hold_id:[247;16],generation:1 };
    repo.open_maintenance_hold(&owner,hold,old).await.unwrap();
    use repository::ReplayIntentStatus;
    assert!(!repo.inspect_replay_intent(&owner,&first,hold,1,old).await.unwrap());
    assert_eq!(repo.inspect_replay_status(&owner,&first,hold,1,old).await.unwrap(),ReplayIntentStatus::Absent);
    repo.authorize_pending_replay(&owner,&first,hold,0,1,old).await.unwrap();
    assert!(repo.inspect_replay_intent(&owner,&first,hold,1,old).await.unwrap());
    assert_eq!(repo.inspect_replay_status(&owner,&first,hold,1,old).await.unwrap(),ReplayIntentStatus::Pending);
    assert!(repo.inspect_admission_blockers(&owner,old).await.unwrap().pending_reservation);
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_sequence=2 WHERE consumer='retired-admission-projection'")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_admission_blockers(&owner,old).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.load_pending_admission(&owner,old).await.unwrap_err(),InboxError::TerminalConflict);
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_sequence=1 WHERE consumer='retired-admission-projection'")
        .execute(&owner).await.unwrap();
    sqlx::query("UPDATE identity.recovery_checkpoint SET maintenance_hold_id=NULL WHERE consumer='retired-admission-projection'")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_replay_status(&owner,&first,hold,1,old).await.unwrap_err(),InboxError::TerminalConflict);
    sqlx::query("UPDATE identity.recovery_checkpoint SET maintenance_hold_id='f7f7f7f7-f7f7-f7f7-f7f7-f7f7f7f7f7f7' WHERE consumer='retired-admission-projection'")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_retired_replay_intent(&owner,&first,hold,1,old).await.unwrap_err(),InboxError::TerminalConflict);
    repo.confirm_admission(&owner,&first,1,old).await.unwrap();
    assert!(!repo.inspect_held_admission_confirmation(&owner,&first,hold,1,old).await.unwrap());
    assert_eq!(repo.inspect_replay_status(&owner,&first,hold,1,old).await.unwrap(),ReplayIntentStatus::Confirmed);
    repo.release_maintenance_hold(&owner,hold,old).await.unwrap();
    assert_eq!(repo.reserve_admission(&owner,&pending,0,1,1,1,8,old).await.unwrap(),2);
    let cancel_hold=repository::MaintenanceHoldCommand { hold_id:[248;16],generation:1 };
    assert_eq!(repo.cancel_held_admission(&owner,&pending,cancel_hold,2,&occupant,old).await.unwrap_err(),InboxError::TerminalConflict);
    repo.open_maintenance_hold(&owner,cancel_hold,old).await.unwrap();
    // Fault injection: a valid FK and pin do not authorize a different
    // hold than the original committed replay intent.
    let mut tx=owner.begin().await.unwrap();
    sqlx::query("INSERT INTO identity.held_admission_confirmation(organization_id,consumer,generation,source_sequence,hold_id)
        SELECT organization_id,'retired-admission-projection',1,1,'f8f8f8f8-f8f8-f8f8-f8f8-f8f8f8f8f8f8'
        FROM r_suite.organization_identity").execute(&mut *tx).await.unwrap();
    let consistent:bool=sqlx::query_scalar("SELECT identity.replay_intents_consistent(organization_id,'retired-admission-projection',1)
        FROM r_suite.organization_identity").fetch_one(&mut *tx).await.unwrap();
    assert!(!consistent);
    tx.rollback().await.unwrap();
    repo.authorize_pending_replay(&owner,&pending,cancel_hold,0,2,old).await.unwrap();
    for wrong in [repository::MaintenanceHoldCommand{hold_id:[249;16],..cancel_hold},
        repository::MaintenanceHoldCommand{generation:2,..cancel_hold}] {
        assert_eq!(repo.cancel_held_admission(&owner,&pending,wrong,2,&occupant,old).await.unwrap_err(),InboxError::TerminalConflict);
    }
    assert_eq!(repo.cancel_held_admission(&other,&pending,cancel_hold,2,&occupant,old).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.cancel_held_admission(&owner,&pending,cancel_hold,2,&occupant,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.cancel_held_admission(&owner,&pending,cancel_hold,2,&pending,old).await.unwrap_err(),InboxError::InvalidTerminalDecision);
    assert_eq!(repo.cancel_held_admission(&owner,&first,cancel_hold,2,&occupant,old).await.unwrap_err(),InboxError::Collision);
    assert!(!repo.inspect_held_admission_cancellation(&owner,&pending,cancel_hold,2,&occupant,old).await.unwrap());
    repo.cancel_held_admission(&owner,&pending,cancel_hold,2,&occupant,old).await.unwrap();
    assert!(repo.inspect_held_admission_cancellation(&owner,&pending,cancel_hold,2,&occupant,old).await.unwrap());
    assert_eq!(repo.inspect_held_admission_cancellation(&owner,&pending,cancel_hold,2,&first,old).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_held_admission_cancellation(&owner,&pending,hold,2,&occupant,old).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_held_admission_cancellation(&other,&pending,cancel_hold,2,&occupant,old).await.unwrap_err(),InboxError::ScopeMismatch);
    assert!(repo.inspect_admission_blockers(&owner,old).await.unwrap().maintenance_held);
    assert_eq!(repo.cancel_held_admission(&owner,&pending,cancel_hold,2,&occupant,old).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_replay_status(&owner,&pending,cancel_hold,2,old).await.unwrap(),ReplayIntentStatus::Cancelled);
    repo.release_maintenance_hold(&owner,cancel_hold,old).await.unwrap();
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_floor=1 WHERE consumer='retired-admission-projection'")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.open_maintenance_hold(&owner,repository::MaintenanceHoldCommand{hold_id:[249;16],generation:1},old)
        .await.unwrap_err(),InboxError::TerminalConflict);
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_floor=2 WHERE consumer='retired-admission-projection'")
        .execute(&owner).await.unwrap();
    assert!(repo.inspect_admission_blockers(&owner,old).await.unwrap().is_clear());
    assert_eq!(repo.inspect_retired_admission(&owner,&first,1,1,old).await.unwrap_err(),InboxError::TerminalConflict);
    sqlx::query("SELECT identity.seal_recovery_checkpoint(organization_id,'retired-admission-projection',0,$1,$2,$3)
        FROM r_suite.organization_identity").bind(old[0]).bind(old[1]).bind(old[2]).execute(&owner).await.unwrap();
    sqlx::query("SELECT identity.rotate_recovery_checkpoint(organization_id,'retired-admission-projection',0,$1,$2,$3,$4,$5,$6)
        FROM r_suite.organization_identity").bind(old[0]).bind(old[1]).bind(old[2])
        .bind(fresh[0]).bind(fresh[1]).bind(fresh[2]).execute(&owner).await.unwrap();
    assert!(matches!(repo.inspect_retired_admission(&owner,&first,1,1,old).await.unwrap(),RetiredAdmission::Confirmed));
    assert!(!repo.inspect_retired_held_admission_confirmation(&owner,&first,hold,1,old).await.unwrap());
    assert!(repo.inspect_retired_replay_intent(&owner,&first,hold,1,old).await.unwrap());
    assert_eq!(repo.inspect_retired_replay_status(&owner,&first,hold,1,old).await.unwrap(),ReplayIntentStatus::Confirmed);
    assert_eq!(repo.inspect_retired_replay_status(&owner,&pending,cancel_hold,2,old).await.unwrap(),ReplayIntentStatus::Cancelled);
    assert!(repo.inspect_retired_held_admission_cancellation(&owner,&pending,cancel_hold,2,&occupant,old).await.unwrap());
    assert_eq!(repo.inspect_retired_held_admission_cancellation(&owner,&pending,cancel_hold,2,&occupant,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    for operation in ["UPDATE identity.held_admission_cancellation SET hold_id=hold_id",
        "DELETE FROM identity.held_admission_cancellation","TRUNCATE identity.held_admission_cancellation"] {
        assert!(sqlx::query(operation).execute(&owner).await.is_err());
    }
    assert_eq!(repo.inspect_retired_replay_status(&owner,&first,hold,3,old).await.unwrap(),ReplayIntentStatus::Absent);
    assert_eq!(repo.inspect_retired_replay_intent(&other,&first,hold,1,old).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_retired_replay_intent(&owner,&first,hold,1,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_replay_intent(&owner,&first,repository::MaintenanceHoldCommand { generation:2,..hold },1,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_replay_intent(&owner,&pending,hold,1,old).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_retired_replay_intent(&owner,&first,repository::MaintenanceHoldCommand { hold_id:[248;16],..hold },1,old).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_replay_intent(&owner,&first,hold,1,old).await.unwrap_err(),InboxError::TerminalConflict);
    match repo.inspect_retired_admission(&owner,&pending,1,2,old).await.unwrap() {
        RetiredAdmission::Cancelled(receipt)=>assert_eq!(receipt.occupant().encode(),occupant.encode()),
        _=>panic!("expected cancellation evidence"),
    }
    assert!(matches!(repo.inspect_retired_admission(&owner,&first,1,3,old).await.unwrap(),RetiredAdmission::NoReceipt));
    assert_eq!(repo.inspect_retired_admission(&other,&first,1,1,old).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_retired_admission(&owner,&first,1,1,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_admission(&owner,&first,2,1,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_admission(&owner,&pending,1,1,old).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_retired_admission(&owner,&first,0,1,old).await.unwrap_err(),InboxError::InvalidTerminalDecision);
    let floor:i64=sqlx::query_scalar("SELECT admission_floor FROM identity.recovery_retired WHERE consumer='retired-admission-projection'")
        .fetch_one(&owner).await.unwrap();
    assert_eq!(floor,2);

    // Deliberate trusted-owner corruption in this disposable consumer.
    // The historical projection must not choose one of two receipts.
    sqlx::query("INSERT INTO identity.admission_cancellation(organization_id,consumer,generation,source_sequence,
        pending_event,pending_frame,occupied_event,occupied_frame,events_created,exhaustion_created,consumer_created)
        SELECT organization_id,'retired-admission-projection',1,1,
            'f3f3f3f3-f3f3-f3f3-f3f3-f3f3f3f3f3f3',$1,'f5f5f5f5-f5f5-f5f5-f5f5-f5f5f5f5f5f5',$2,$3,$4,$5
        FROM r_suite.organization_identity")
        .bind(first.encode()).bind(occupant.encode()).bind(old[0]).bind(old[1]).bind(old[2])
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_retired_admission(&owner,&first,1,1,old).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_replay_status(&owner,&first,hold,1,old).await.unwrap_err(),InboxError::TerminalConflict);

    let new_event=event(a,246,b"new-confirmed");
    assert_eq!(repo.reserve_admission(&owner,&new_event,0,0,0,2,8,fresh).await.unwrap(),1);
    repo.confirm_admission(&owner,&new_event,1,fresh).await.unwrap();
    sqlx::query("INSERT INTO identity.admission_cancellation(organization_id,consumer,generation,source_sequence,
        pending_event,pending_frame,occupied_event,occupied_frame,events_created,exhaustion_created,consumer_created)
        SELECT organization_id,'retired-admission-projection',2,1,
            'f6f6f6f6-f6f6-f6f6-f6f6-f6f6f6f6f6f6',$1,'f5f5f5f5-f5f5-f5f5-f5f5-f5f5f5f5f5f5',$2,$3,$4,$5
        FROM r_suite.organization_identity")
        .bind(new_event.encode()).bind(occupant.encode()).bind(fresh[0]).bind(fresh[1]).bind(fresh[2])
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_admission_confirmation(&owner,&new_event,2,1,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_admission_cancellation(&owner,&new_event,2,1,fresh).await.unwrap_err(),InboxError::TerminalConflict);
}


#[tokio::test]
async fn real_gap_resolution_current_retired_and_activation() {
    use repository::{GapSealCommand,GapResolutionReceipt,MaintenanceHoldCommand,SealDisposition,ActivationDisposition};
    let port=std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner=pool(port,"outbox_a","outbox_fixture_owner","fixture-outbox-owner").await;
    let other=pool(port,"outbox_b","outbox_fixture_owner","fixture-outbox-owner").await;
    let a=scope(2,Application::Identity);
    let repo=InboxRepository::new(a,"rust-gap-resolution").unwrap();
    let old=["2026-11-01T00:00:00Z","2026-11-01T00:00:01Z","2026-11-01T00:00:02Z"];
    let fresh=["2026-11-02T00:00:00Z","2026-11-02T00:00:01Z","2026-11-02T00:00:02Z"];
    sqlx::query("INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created)
        SELECT organization_id,'rust-gap-resolution',$1,$2,$3 FROM r_suite.organization_identity")
        .bind(old[0]).bind(old[1]).bind(old[2]).execute(&owner).await.unwrap();
    let event=event(a,253,b"gap-resolved");
    repo.resolve_checkpointed(&owner,&event.subject(),&event.encode(),1,1,old).await.unwrap();
    repo.record_gap_incident(&owner,2,2,old).await.unwrap();
    let snapshot=repo.incident_snapshot(&owner,old).await.unwrap();
    let hold=MaintenanceHoldCommand { hold_id:[249;16],generation:1 };
    let command=GapSealCommand { hold,review_id:[250;16],fence_id:[251;16],cursor:1 };
    assert_eq!(repo.inspect_gap_resolution(&owner,old).await.unwrap(),None);
    assert_eq!(repo.inspect_gap_resolution(&other,old).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.resolve_gap_and_seal(&owner,command,old).await.unwrap_err(),InboxError::TerminalConflict);
    repo.open_maintenance_hold(&owner,hold,old).await.unwrap();
    repo.record_gap_review(&owner,command.review_id,&snapshot,2,&[event.encode()],old).await.unwrap();
    assert_eq!(repo.resolve_gap_and_seal(&owner,command,old).await.unwrap(),SealDisposition::Sealed);
    assert_eq!(repo.resolve_gap_and_seal(&owner,command,old).await.unwrap(),SealDisposition::Duplicate);
    assert_eq!(repo.resolve_gap_and_seal(&owner,GapSealCommand { fence_id:[252;16],..command },old).await.unwrap_err(),InboxError::Collision);
    let receipt=GapResolutionReceipt { generation:1,cursor:1,missing_advisory:2,missing_advisory_high:2,source_high:1,mixed_suffix:false,
        review_id:"fafafafa-fafa-fafa-fafa-fafafafafafa".to_owned(),
        fence_id:"fbfbfbfb-fbfb-fbfb-fbfb-fbfbfbfbfbfb".to_owned(),
        hold_id:"f9f9f9f9-f9f9-f9f9-f9f9-f9f9f9f9f9f9".to_owned() };
    assert_eq!(repo.inspect_gap_resolution(&owner,old).await.unwrap(),Some(receipt.clone()));
    sqlx::query("UPDATE identity.recovery_checkpoint SET maintenance_hold_id=NULL WHERE consumer='rust-gap-resolution'")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_gap_resolution(&owner,old).await.unwrap_err(),InboxError::TerminalConflict);
    sqlx::query("UPDATE identity.recovery_checkpoint SET maintenance_hold_id='f9f9f9f9-f9f9-f9f9-f9f9-f9f9f9f9f9f9' WHERE consumer='rust-gap-resolution'")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_resolution(&owner,old).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_gap_resolution(&owner,1,old).await.unwrap_err(),InboxError::TerminalConflict);
    use repository::{ReviewedRotation,RotationRecoveryStatus};
    let reviewed=ReviewedRotation::Gap(command);
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap(),RotationRecoveryStatus::Sealed);
    assert_eq!(repo.inspect_reviewed_rotation(&other,reviewed,old,fresh).await.unwrap_err(),InboxError::ScopeMismatch);
    let rotation=repo.rotate_gap_generation(&owner,command,old,fresh).await.unwrap();
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap(),RotationRecoveryStatus::RotatedHeld);
    assert_eq!(repo.inspect_reviewed_rotation(&owner,ReviewedRotation::Gap(GapSealCommand { fence_id:[252;16],..command }),old,fresh).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,["2026-11-03T00:00:00Z",fresh[1],fresh[2]]).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(rotation.generation(),2);
    assert_eq!(rotation.pin(),fresh);
    assert_eq!(repo.inspect_retired_gap_resolution(&owner,1,old).await.unwrap(),Some(receipt));
    assert_eq!(repo.inspect_retired_gap_resolution(&owner,1,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_resolution(&owner,1,old).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_gap_resolution(&owner,old).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_gap_resolution(&owner,fresh).await.unwrap(),None);
    let status=repo.inspect_gap_activation(&owner,fresh).await.unwrap().unwrap();
    assert_eq!((status.generation,status.previous_generation,status.activated),(2,1,false));
    assert_eq!(repo.inspect_activation(&owner,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert!(repo.activation_pending(&owner,fresh).await.unwrap());
    assert_eq!(repo.activate_gap_generation(&owner,command,fresh).await.unwrap(),ActivationDisposition::Activated);
    assert_eq!(repo.activate_gap_generation(&owner,command,fresh).await.unwrap(),ActivationDisposition::Duplicate);
    assert!(repo.inspect_gap_activation(&owner,fresh).await.unwrap().unwrap().activated);
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap(),RotationRecoveryStatus::Activated);
    assert!(!repo.activation_pending(&owner,fresh).await.unwrap());
    sqlx::query("INSERT INTO identity.recovery_incident(organization_id,consumer,generation,reason,observed_cursor,observed_high)
        SELECT organization_id,'rust-gap-resolution',1,'gap',1,2 FROM r_suite.organization_identity")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_retired_gap_resolution(&owner,1,old).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_gap_activation(&owner,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert!(repo.activation_pending(&owner,fresh).await.unwrap());
    assert_eq!(repo.release_maintenance_hold(&owner,MaintenanceHoldCommand { generation:2,..hold },fresh).await.unwrap_err(),InboxError::TerminalConflict);
    sqlx::query("DELETE FROM identity.recovery_incident WHERE consumer='rust-gap-resolution' AND generation=1")
        .execute(&owner).await.unwrap();
    assert!(!repo.activation_pending(&owner,fresh).await.unwrap());
    repo.release_maintenance_hold(&owner,MaintenanceHoldCommand { generation:2,..hold },fresh).await.unwrap();
    assert!(repo.inspect_gap_activation(&owner,fresh).await.unwrap().unwrap().activated);
    use repository::HistoricalRotationReceipt;
    let third=["2026-11-03T00:00:00Z","2026-11-03T00:00:01Z","2026-11-03T00:00:02Z"];
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    sqlx::query("SELECT identity.seal_recovery_checkpoint(organization_id,'rust-gap-resolution',0,$1,$2,$3)
        FROM r_suite.organization_identity").bind(fresh[0]).bind(fresh[1]).bind(fresh[2]).execute(&owner).await.unwrap();
    sqlx::query("SELECT identity.rotate_recovery_checkpoint(organization_id,'rust-gap-resolution',0,$1,$2,$3,$4,$5,$6)
        FROM r_suite.organization_identity").bind(fresh[0]).bind(fresh[1]).bind(fresh[2])
        .bind(third[0]).bind(third[1]).bind(third[2]).execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap(),
        HistoricalRotationReceipt { previous_generation:1,generation:2,previous_cursor:1 });
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,ReviewedRotation::Gap(GapSealCommand {
        hold:MaintenanceHoldCommand { hold_id:[248;16],..hold },..command }),old,fresh).await.unwrap_err(),InboxError::Collision);
    sqlx::query("INSERT INTO identity.recovery_incident(organization_id,consumer,generation,reason,observed_cursor,observed_high)
        SELECT organization_id,'rust-gap-resolution',2,'gap',0,1 FROM r_suite.organization_identity")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    sqlx::query("DELETE FROM identity.recovery_incident WHERE consumer='rust-gap-resolution' AND generation=2")
        .execute(&owner).await.unwrap();
    assert!(repo.inspect_retired_reviewed_rotation(&owner,reviewed,old,fresh).await.is_ok());
}


#[tokio::test]
async fn real_gap_range_resolution_and_retirement() {
    use repository::{GapSealCommand,GapRangeSealCommand,MaintenanceHoldCommand,SealDisposition,ActivationDisposition};
    let port=std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner=pool(port,"outbox_a","outbox_fixture_owner","fixture-outbox-owner").await;
    let other=pool(port,"outbox_b","outbox_fixture_owner","fixture-outbox-owner").await;
    let a=scope(2,Application::Identity);
    let repo=InboxRepository::new(a,"rust-gap-range").unwrap();
    let old=["2026-11-04T00:00:00Z","2026-11-04T00:00:01Z","2026-11-04T00:00:02Z"];
    let fresh=["2026-11-05T00:00:00Z","2026-11-05T00:00:01Z","2026-11-05T00:00:02Z"];
    sqlx::query("INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created)
        SELECT organization_id,'rust-gap-range',$1,$2,$3 FROM r_suite.organization_identity")
        .bind(old[0]).bind(old[1]).bind(old[2]).execute(&owner).await.unwrap();
    let original=event(a,252,b"range-terminal");
    repo.resolve_checkpointed(&owner,&original.subject(),&original.encode(),1,1,old).await.unwrap();
    repo.record_gap_incident(&owner,2,4,old).await.unwrap();
    let snapshot=repo.incident_snapshot(&owner,old).await.unwrap();
    let hold=MaintenanceHoldCommand { hold_id:[249;16],generation:1 };
    let seal=GapSealCommand { hold,review_id:[250;16],fence_id:[251;16],cursor:1 };
    let command=GapRangeSealCommand { seal,missing_advisory_high:4 };
    repo.open_maintenance_hold(&owner,hold,old).await.unwrap();
    repo.record_gap_review(&owner,seal.review_id,&snapshot,4,&[original.encode()],old).await.unwrap();
    assert_eq!(repo.resolve_gap_and_seal(&owner,seal,old).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.resolve_gap_range_and_seal(&other,command,old).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.resolve_gap_range_and_seal(&owner,GapRangeSealCommand {missing_advisory_high:2,..command},old).await.unwrap_err(),InboxError::InvalidTerminalDecision);
    assert_eq!(repo.resolve_gap_range_and_seal(&owner,GapRangeSealCommand {missing_advisory_high:3,..command},old).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.resolve_gap_range_and_seal(&owner,command,old).await.unwrap(),SealDisposition::Sealed);
    assert_eq!(repo.resolve_gap_range_and_seal(&owner,command,old).await.unwrap(),SealDisposition::Duplicate);
    assert_eq!(repo.resolve_gap_and_seal(&owner,seal,old).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.resolve_gap_range_and_seal(&owner,GapRangeSealCommand {missing_advisory_high:5,..command},old).await.unwrap_err(),InboxError::Collision);
    let receipt=repo.inspect_gap_resolution(&owner,old).await.unwrap().unwrap();
    assert_eq!((receipt.cursor,receipt.missing_advisory,receipt.missing_advisory_high,receipt.source_high),(1,2,4,1));
    use repository::{ReviewedRotation,RotationRecoveryStatus,HistoricalRotationReceipt};
    let reviewed=ReviewedRotation::GapRange(command);
    let wrong=GapRangeSealCommand { missing_advisory_high:3,..command };
    assert_eq!(repo.inspect_reviewed_rotation(&owner,ReviewedRotation::Gap(seal),old,fresh).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_reviewed_rotation(&owner,ReviewedRotation::GapRange(wrong),old,fresh).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap(),RotationRecoveryStatus::Sealed);
    assert_eq!(repo.rotate_gap_generation(&owner,seal,old,fresh).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.rotate_gap_range_generation(&owner,wrong,old,fresh).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.rotate_gap_range_generation(&owner,command,old,fresh).await.unwrap().generation(),2);
    assert_eq!(repo.inspect_retired_gap_resolution(&owner,1,old).await.unwrap(),Some(receipt));
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap(),RotationRecoveryStatus::RotatedHeld);
    assert!(repo.activation_pending(&owner,fresh).await.unwrap());
    assert_eq!(repo.inspect_gap_activation(&owner,fresh).await.unwrap().unwrap().missing_advisory_high,4);
    assert_eq!(repo.activate_gap_generation(&owner,seal,fresh).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.activate_gap_range_generation(&owner,wrong,fresh).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.activate_gap_range_generation(&owner,command,fresh).await.unwrap(),ActivationDisposition::Activated);
    assert!(!repo.activation_pending(&owner,fresh).await.unwrap());
    repo.release_maintenance_hold(&owner,MaintenanceHoldCommand { generation:2,..hold },fresh).await.unwrap();
    assert_eq!(repo.activate_gap_range_generation(&owner,command,fresh).await.unwrap(),ActivationDisposition::Duplicate);
    assert_eq!(repo.inspect_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap(),RotationRecoveryStatus::Activated);
    let third=["2026-11-06T00:00:00Z","2026-11-06T00:00:01Z","2026-11-06T00:00:02Z"];
    sqlx::query("SELECT identity.seal_recovery_checkpoint(organization_id,'rust-gap-range',0,$1,$2,$3)
        FROM r_suite.organization_identity").bind(fresh[0]).bind(fresh[1]).bind(fresh[2]).execute(&owner).await.unwrap();
    sqlx::query("SELECT identity.rotate_recovery_checkpoint(organization_id,'rust-gap-range',0,$1,$2,$3,$4,$5,$6)
        FROM r_suite.organization_identity").bind(fresh[0]).bind(fresh[1]).bind(fresh[2])
        .bind(third[0]).bind(third[1]).bind(third[2]).execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,reviewed,old,fresh).await.unwrap(),
        HistoricalRotationReceipt{previous_generation:1,generation:2,previous_cursor:1});
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,ReviewedRotation::Gap(seal),old,fresh).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_retired_reviewed_rotation(&owner,ReviewedRotation::GapRange(wrong),old,fresh).await.unwrap_err(),InboxError::Collision);
}


#[tokio::test]
async fn real_held_confirmation_requires_exact_current_hold() {
    use repository::MaintenanceHoldCommand;
    let port=std::env::var("RSUITE_INBOX_FIXTURE_PORT").unwrap().parse().unwrap();
    let owner=pool(port,"outbox_a","outbox_fixture_owner","fixture-outbox-owner").await;
    let other=pool(port,"outbox_b","outbox_fixture_owner","fixture-outbox-owner").await;
    let a=scope(2,Application::Identity);
    let repo=InboxRepository::new(a,"rust-held-confirmation").unwrap();
    let pin=["2026-11-07T00:00:00Z","2026-11-07T00:00:01Z","2026-11-07T00:00:02Z"];
    sqlx::query("INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created)
        SELECT organization_id,'rust-held-confirmation',$1,$2,$3 FROM r_suite.organization_identity")
        .bind(pin[0]).bind(pin[1]).bind(pin[2]).execute(&owner).await.unwrap();
    let frame=event(a,251,b"held-confirmation");
    let hold=MaintenanceHoldCommand{hold_id:[250;16],generation:1};
    sqlx::query("SELECT identity.reserve_recovery_admission(organization_id,'rust-held-confirmation',0,0,0,2,8,$1::uuid,$2,$3,$4,$5)
        FROM r_suite.organization_identity").bind("fbfbfbfb-fbfb-fbfb-fbfb-fbfbfbfbfbfb")
        .bind(frame.encode()).bind(pin[0]).bind(pin[1]).bind(pin[2]).execute(&owner).await.unwrap();
    assert_eq!(repo.confirm_held_admission(&owner,&frame,hold,1,pin).await.unwrap_err(),InboxError::TerminalConflict);
    repo.open_maintenance_hold(&owner,hold,pin).await.unwrap();
    assert_eq!(repo.confirm_held_admission(&other,&frame,hold,1,pin).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.confirm_held_admission(&owner,&frame,MaintenanceHoldCommand{hold_id:[249;16],..hold},1,pin)
        .await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.confirm_held_admission(&owner,&frame,MaintenanceHoldCommand{generation:2,..hold},1,pin)
        .await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.confirm_held_admission(&owner,&event(a,252,b"wrong"),hold,1,pin).await.unwrap_err(),InboxError::Collision);
    let review_id=[248;16];
    use repository::{ReplayIntentStatus,TerminalOutcome,ReviewDisposition};
    assert_eq!(repo.inspect_missing_publication_review(&owner,&frame,hold,1,review_id,pin,false).await.unwrap(),None);
    assert_eq!(repo.record_missing_publication_review(&owner,&frame,hold,1,review_id,0,
        ReplayIntentStatus::Absent,TerminalOutcome::Missing,pin).await.unwrap(),ReviewDisposition::Recorded);
    let observed=Some((0,ReplayIntentStatus::Absent,TerminalOutcome::Missing));
    assert_eq!(repo.inspect_missing_publication_review(&owner,&frame,hold,1,review_id,pin,false).await.unwrap(),observed);
    assert_eq!(repo.inspect_missing_publication_review(&other,&frame,hold,1,review_id,pin,false).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_missing_publication_review(&owner,&frame,hold,2,review_id,pin,false).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_missing_publication_review(&owner,&event(a,251,b"wrong"),hold,1,review_id,pin,false).await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_missing_publication_review(&owner,&frame,hold,1,review_id,pin,true).await.unwrap_err(),InboxError::TerminalConflict);
    assert!(!repo.inspect_held_admission_confirmation(&owner,&frame,hold,1,pin).await.unwrap());
    repo.confirm_held_admission(&owner,&frame,hold,1,pin).await.unwrap();
    assert!(repo.inspect_held_admission_confirmation(&owner,&frame,hold,1,pin).await.unwrap());
    // An attributed confirmation above the durable floor must stop all
    // current admission and lifecycle operations, even without intent.
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_floor=0 WHERE consumer='rust-held-confirmation'")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_admission_blockers(&owner,pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.load_pending_admission(&owner,pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.open_maintenance_hold(&owner,hold,pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert!(repo.release_maintenance_hold(&owner,hold,pin).await.is_err());
    assert!(sqlx::query("SELECT identity.seal_recovery_checkpoint(organization_id,'rust-held-confirmation',0,$1,$2,$3)
        FROM r_suite.organization_identity").bind(pin[0]).bind(pin[1]).bind(pin[2]).execute(&owner).await.is_err());
    sqlx::query("UPDATE identity.recovery_checkpoint SET admission_floor=1 WHERE consumer='rust-held-confirmation'")
        .execute(&owner).await.unwrap();
    assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().maintenance_held);
    assert_eq!(repo.inspect_held_admission_confirmation(&other,&frame,hold,1,pin).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_held_admission_confirmation(&owner,&frame,MaintenanceHoldCommand{hold_id:[249;16],..hold},1,pin)
        .await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_held_admission_confirmation(&owner,&frame,MaintenanceHoldCommand{generation:2,..hold},1,pin)
        .await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_held_admission_confirmation(&owner,&frame,hold,1,[pin[0],pin[1],pin[0]])
        .await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_held_admission_confirmation(&owner,&event(a,251,b"wrong"),hold,1,pin)
        .await.unwrap_err(),InboxError::Collision);
    for operation in ["UPDATE identity.held_admission_confirmation SET hold_id=hold_id",
        "DELETE FROM identity.held_admission_confirmation","TRUNCATE identity.held_admission_confirmation"] {
        assert!(sqlx::query(operation).execute(&owner).await.is_err());
    }
    assert_eq!(repo.confirm_held_admission(&owner,&frame,hold,1,pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert!(matches!(repo.inspect_admission_finalization(&owner,&frame,1,1,pin).await.unwrap(),repository::AdmissionFinalization::Confirmed));
    assert!(repo.inspect_admission_blockers(&owner,pin).await.unwrap().maintenance_held);
    assert_eq!(repo.inspect_retired_held_admission_confirmation(&owner,&frame,hold,1,pin).await.unwrap_err(),InboxError::TerminalConflict);
    let fresh=["2026-11-08T00:00:00Z","2026-11-08T00:00:01Z","2026-11-08T00:00:02Z"];
    sqlx::query("SELECT identity.seal_recovery_checkpoint(organization_id,'rust-held-confirmation',0,$1,$2,$3)
        FROM r_suite.organization_identity").bind(pin[0]).bind(pin[1]).bind(pin[2]).execute(&owner).await.unwrap();
    sqlx::query("SELECT identity.rotate_recovery_checkpoint(organization_id,'rust-held-confirmation',0,$1,$2,$3,$4,$5,$6)
        FROM r_suite.organization_identity").bind(pin[0]).bind(pin[1]).bind(pin[2])
        .bind(fresh[0]).bind(fresh[1]).bind(fresh[2]).execute(&owner).await.unwrap();
    assert!(repo.inspect_retired_held_admission_confirmation(&owner,&frame,hold,1,pin).await.unwrap());
    assert_eq!(repo.inspect_missing_publication_review(&owner,&frame,hold,1,review_id,pin,true).await.unwrap(),observed);
    assert_eq!(repo.inspect_missing_publication_review(&owner,&frame,hold,1,review_id,pin,false).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_missing_publication_review(&owner,&frame,hold,1,review_id,fresh,true).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_held_admission_confirmation(&owner,&frame,hold,1,pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_held_admission_confirmation(&other,&frame,hold,1,pin).await.unwrap_err(),InboxError::ScopeMismatch);
    assert_eq!(repo.inspect_retired_held_admission_confirmation(&owner,&frame,hold,1,fresh).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_retired_held_admission_confirmation(&owner,&frame,MaintenanceHoldCommand{hold_id:[249;16],..hold},1,pin)
        .await.unwrap_err(),InboxError::Collision);
    assert_eq!(repo.inspect_retired_held_admission_confirmation(&owner,&event(a,251,b"wrong"),hold,1,pin)
        .await.unwrap_err(),InboxError::Collision);
    assert!(!repo.inspect_retired_held_admission_confirmation(&owner,&frame,hold,2,pin).await.unwrap());
    repo.release_maintenance_hold(&owner,MaintenanceHoldCommand{generation:2,..hold},fresh).await.unwrap();
    assert!(repo.inspect_retired_held_admission_confirmation(&owner,&frame,hold,1,pin).await.unwrap());
    assert!(!repo.inspect_admission_blockers(&owner,fresh).await.unwrap().maintenance_held);
    assert_eq!(repo.inspect_missing_publication_review(&owner,&frame,hold,1,review_id,pin,true).await.unwrap(),observed);
    sqlx::query("UPDATE identity.recovery_retired SET admission_floor=0 WHERE consumer='rust-held-confirmation' AND generation=1")
        .execute(&owner).await.unwrap();
    assert_eq!(repo.inspect_retired_held_admission_confirmation(&owner,&frame,hold,1,pin).await.unwrap_err(),InboxError::TerminalConflict);
    assert_eq!(repo.inspect_missing_publication_review(&owner,&frame,hold,1,review_id,pin,true).await.unwrap_err(),InboxError::TerminalConflict);
}
