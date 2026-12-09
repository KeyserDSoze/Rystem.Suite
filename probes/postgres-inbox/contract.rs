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
