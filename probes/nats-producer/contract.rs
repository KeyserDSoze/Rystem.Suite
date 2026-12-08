//! Isolated candidate contract, copied into the disposable messaging crate.
#[path = "nats_producer_candidate/producer.rs"]
mod producer;

use async_nats::ConnectOptions;
use producer::ScopedProducer;
use r_suite_messaging::{
    jetstream::TransportError, Application, EventEnvelope, EventId, EventKind, EventScope,
    EventVersion, OrganizationId,
};
use std::time::Duration;

fn scope(org: u8, app: Application) -> EventScope {
    EventScope::new(OrganizationId::new([org; 16]).unwrap(), app)
}

fn event(scope: EventScope, number: u8, payload: &[u8]) -> EventEnvelope {
    EventEnvelope::new(
        EventId::new([number; 16]).unwrap(),
        scope,
        EventKind::new("organization-updated").unwrap(),
        EventVersion::new(1).unwrap(),
        1_700_000_000,
        payload,
    )
    .unwrap()
}

async fn connect(port: u16, tenant: &str) -> async_nats::Client {
    let user = format!("producer-{tenant}");
    tokio::time::timeout(
        Duration::from_secs(5),
        ConnectOptions::new()
            .user_and_password(user.clone(), format!("fixture-{user}"))
            .custom_inbox_prefix(format!("_INBOX.{user}"))
            .connection_timeout(Duration::from_secs(2))
            .max_reconnects(1)
            .connect(format!("nats://127.0.0.1:{port}")),
    )
    .await
    .expect("fixture connection timed out")
    .expect("fixture authentication failed")
}

#[tokio::test]
async fn real_scoped_publish_and_confirmed_ack() {
    let port: u16 = std::env::var("RSUITE_NATS_FIXTURE_PORT")
        .expect("run only through the isolated fixture")
        .parse()
        .unwrap();
    let a = scope(2, Application::Identity);
    let b = scope(3, Application::Identity);
    let client = connect(port, "a").await;
    let mut producer = ScopedProducer::new(client.clone(), a);
    let first = event(a, 1, b"first");
    let receipt = producer.publish(&first).await.unwrap();
    assert_eq!(receipt.sequence(), 1);
    assert_eq!(receipt.event_id(), first.id());
    assert!(!receipt.is_duplicate());
    let duplicate = producer.publish(&first).await.unwrap();
    assert_eq!(duplicate.sequence(), 1);
    assert!(duplicate.is_duplicate());

    for foreign in [b, scope(2, Application::Mail)] {
        assert_eq!(
            producer.publish(&event(foreign, 9, b"foreign")).await.unwrap_err(),
            TransportError::ScopeMismatch
        );
    }

    let second = producer.publish(&event(a, 2, b"second")).await.unwrap();
    assert_eq!(second.sequence(), 2);
    assert_eq!(
        producer.publish(&event(a, 3, b"overflow")).await.unwrap_err(),
        TransportError::Unconfirmed
    );

    let mut wrong_credentials = ScopedProducer::new(client, b);
    assert_eq!(
        wrong_credentials.publish(&event(b, 5, b"wrong-credentials")).await.unwrap_err(),
        TransportError::Unconfirmed
    );
    let mut other = ScopedProducer::new(connect(port, "b").await, b);
    let receipt = other.publish(&event(b, 4, b"other")).await.unwrap();
    assert_eq!(receipt.sequence(), 1);
    assert!(!receipt.is_duplicate());
}
