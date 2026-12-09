//! Combined real inbox and JetStream contract, disposable workspace only.
#[path = "inbox_ack_candidate/consumer.rs"]
mod consumer;
#[path = "inbox_ack_candidate/producer.rs"]
mod producer;
#[path = "inbox_ack_candidate/repository.rs"]
mod repository;
#[path = "inbox_ack_candidate/coordinator.rs"]
mod coordinator;

use async_nats::ConnectOptions;
use consumer::{Delivery, ScopedConsumer};
use coordinator::{commit_delivery, ProcessError};
use producer::ScopedProducer;
use repository::{Disposition, EffectFuture, InboxError, InboxRepository};
use r_suite_messaging::{Application, EventEnvelope, EventId, EventKind, EventScope, EventVersion, OrganizationId};
use sqlx::{postgres::PgPoolOptions, PgConnection, PgPool};
use std::time::Duration;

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
    tokio::time::timeout(Duration::from_secs(8), async {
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
    assert_eq!(published.sequence(), 3);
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
    assert_eq!(repeated.stream_sequence(), 3);
    let pending = commit_delivery(&repo, &owner, repeated, forbidden).await.unwrap();
    assert_eq!(pending.receipt().disposition(), Disposition::Duplicate);
    assert_eq!(state(&owner).await, (1, 1));
    pending.acknowledge().await.unwrap();
    assert!(consumer.pull().await.unwrap().is_none());

    let mut producer_b = ScopedProducer::new(connect(nats, "producer-b").await, b);
    let mut consumer_b = ScopedConsumer::new(connect(nats, "consumer-b").await, b);
    let repo_b = InboxRepository::new(b, "identity").unwrap();
    let original_b = event(b, 40);
    assert_eq!(producer_b.publish(&original_b).await.unwrap().sequence(), 2);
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
}
