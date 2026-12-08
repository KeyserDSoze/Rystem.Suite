//! Real consumer contract, copied only into the disposable candidate.
#[path = "nats_consumer_candidate/consumer.rs"]
mod consumer;

use async_nats::ConnectOptions;
use consumer::{ConsumerError, Delivery, ScopedConsumer};
use r_suite_messaging::{
    jetstream::TransportError, Application, EventId, EventScope, OrganizationId,
};
use std::time::Duration;

fn scope(org: u8) -> EventScope {
    EventScope::new(OrganizationId::new([org; 16]).unwrap(), Application::Identity)
}

async fn connect(port: u16, tenant: &str) -> async_nats::Client {
    let user = format!("consumer-{tenant}");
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

async fn next(consumer: &mut ScopedConsumer) -> Delivery {
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(delivery) = consumer.pull().await.unwrap() {
                return delivery;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("expected durable delivery")
}

#[tokio::test]
async fn real_scoped_pull_and_explicit_confirmed_ack() {
    let port: u16 = std::env::var("RSUITE_NATS_FIXTURE_PORT")
        .expect("run only through the isolated fixture")
        .parse()
        .unwrap();
    let mut a = ScopedConsumer::new(connect(port, "a").await, scope(2));
    let first = next(&mut a).await;
    assert_eq!(first.envelope().id(), EventId::new([1; 16]).unwrap());
    assert_eq!(first.envelope().payload(), b"first");
    assert_eq!(first.delivery_count(), 1);
    assert_eq!(first.stream_sequence(), 1);
    first.acknowledge().await.unwrap();

    let second = next(&mut a).await;
    assert_eq!(second.envelope().id(), EventId::new([2; 16]).unwrap());
    assert_eq!(second.envelope().payload(), b"second");
    assert_eq!(second.delivery_count(), 1);
    let id = second.envelope().id();
    assert!(!format!("{second:?}").contains("second"));
    drop(second); // no implicit ACK
    let repeated = next(&mut a).await;
    assert_eq!(repeated.envelope().id(), id);
    assert_eq!(repeated.delivery_count(), 2);
    assert_eq!(repeated.stream_sequence(), 2);
    repeated.acknowledge().await.unwrap();
    assert!(a.pull().await.unwrap().is_none());

    let client = connect(port, "b").await;
    let mut wrong = ScopedConsumer::new(client.clone(), scope(2));
    assert_eq!(
        wrong.pull().await.unwrap_err(),
        ConsumerError::Envelope(TransportError::ScopeMismatch)
    );
    let mut b = ScopedConsumer::new(client, scope(3));
    let other = next(&mut b).await;
    assert_eq!(other.envelope().id(), EventId::new([4; 16]).unwrap());
    assert_eq!(other.envelope().payload(), b"other");
    assert_eq!(other.delivery_count(), 2);
    other.acknowledge().await.unwrap();
    assert!(b.pull().await.unwrap().is_none());
}
