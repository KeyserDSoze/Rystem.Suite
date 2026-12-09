//! Candidate-only pull consumer for the admin-created fixture durable.
use async_nats::{Client, Message, Request, StatusCode, Subject};
use r_suite_messaging::{
    jetstream::{JetStreamBoundary, TransportError},
    retry::{DeliveryAttempt, FailureAction, FailureKind},
    EventEnvelope, EventScope,
};
use std::{fmt, time::Duration};

const PULL: &str = "$JS.API.CONSUMER.MSG.NEXT.EVENTS.IDENTITY";
const ACK_PREFIX: &str = "$JS.ACK.EVENTS.IDENTITY.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumerError {
    Envelope(TransportError),
    InvalidResponse,
    Unconfirmed,
}

/// Rejected policy decisions retain the delivery. Transport uncertainty does
/// not: a NAK may already have reached the server, so await broker redelivery.
#[derive(Debug)]
pub enum RetryDeliveryError {
    NotRetryable(Delivery),
    Unconfirmed,
}

pub struct ScopedConsumer {
    client: Client,
    boundary: JetStreamBoundary,
}

impl ScopedConsumer {
    pub fn new(client: Client, scope: EventScope) -> Self {
        Self {
            client,
            boundary: JetStreamBoundary::new(scope),
        }
    }

    /// One no-wait request; caller owns polling and backoff.
    pub async fn pull(&mut self) -> Result<Option<Delivery>, ConsumerError> {
        let (inbox, message) =
            request(&self.client, PULL, br#"{"batch":1,"no_wait":true}"#).await?;
        if message.status == Some(StatusCode::NOT_FOUND)
            && message.subject.as_str() == inbox
            && message.reply.is_none()
            && message.payload.is_empty()
        {
            return Ok(None);
        }
        if message.status.is_some() {
            return Err(ConsumerError::InvalidResponse);
        }
        let reply = message.reply.ok_or(ConsumerError::InvalidResponse)?;
        let (delivery_count, stream_sequence) = parse_ack(reply.as_str())?;
        let envelope = self
            .boundary
            .receive(message.subject.as_str(), &message.payload)
            .map_err(ConsumerError::Envelope)?;
        Ok(Some(Delivery {
            client: self.client.clone(),
            reply,
            envelope,
            delivery_count,
            stream_sequence,
        }))
    }
}

/// A delivery owns its private ACK target and originating client. Drop
/// performs no acknowledgement; the durable may redeliver the event.
pub struct Delivery {
    client: Client,
    reply: Subject,
    envelope: EventEnvelope,
    delivery_count: u64,
    stream_sequence: u64,
}

impl fmt::Debug for Delivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delivery").finish_non_exhaustive()
    }
}

impl Delivery {
    pub fn envelope(&self) -> &EventEnvelope {
        &self.envelope
    }

    pub fn delivery_count(&self) -> u64 {
        self.delivery_count
    }

    pub fn stream_sequence(&self) -> u64 {
        self.stream_sequence
    }

    /// Send only the delay derived from this delivery's bounded attempt.
    /// Successful publish + flush means the server connection processed the
    /// preceding protocol traffic, not that JetStream confirmed the NAK.
    /// No terminal ACK, database effect or implicit retry is performed.
    pub async fn retry(self, failure: FailureKind) -> Result<Duration, RetryDeliveryError> {
        let delay = match DeliveryAttempt::new(self.delivery_count)
            .map(|attempt| attempt.on_failure(failure))
        {
            Ok(FailureAction::RetryAfter { seconds }) => Duration::from_secs(seconds),
            _ => return Err(RetryDeliveryError::NotRetryable(self)),
        };
        let payload = format!("-NAK {{\"delay\":{}}}", delay.as_nanos());
        tokio::time::timeout(Duration::from_secs(3), async {
            self.client.publish(self.reply.clone(), payload.into()).await
                .map_err(|_| RetryDeliveryError::Unconfirmed)?;
            self.client.flush().await.map_err(|_| RetryDeliveryError::Unconfirmed)
        })
        .await
        .map_err(|_| RetryDeliveryError::Unconfirmed)??;
        Ok(delay)
    }

    /// Invoke only after the caller's durable transaction has committed.
    /// An uncertain outcome must not imply that processing should repeat.
    pub async fn acknowledge(self) -> Result<(), ConsumerError> {
        let (inbox, response) = request(&self.client, self.reply.as_str(), b"+ACK").await?;
        if response.subject.as_str() != inbox
            || response.status.is_some()
            || response.reply.is_some()
            || !response.payload.is_empty()
            || response.headers.is_some()
        {
            return Err(ConsumerError::Unconfirmed);
        }
        Ok(())
    }
}

async fn request(
    client: &Client,
    subject: &str,
    body: &'static [u8],
) -> Result<(String, Message), ConsumerError> {
    let inbox = client.new_inbox();
    let message = tokio::time::timeout(
        Duration::from_secs(3),
        client.send_request(
            subject.to_owned(),
            Request::new().inbox(inbox.clone()).payload(body.into()),
        ),
    )
    .await
    .map_err(|_| ConsumerError::Unconfirmed)?
    .map_err(|_| ConsumerError::Unconfirmed)?;
    Ok((inbox, message))
}

/// Only the legacy no-domain fixture ACK form is supported here.
/// Domain/account-hash variants require a separate reviewed contract.
fn parse_ack(subject: &str) -> Result<(u64, u64), ConsumerError> {
    let tail = subject
        .strip_prefix(ACK_PREFIX)
        .ok_or(ConsumerError::InvalidResponse)?;
    let mut tokens = tail.split('.');
    let mut fields = [0_u64; 5];
    for field in &mut fields {
        let token = tokens.next().ok_or(ConsumerError::InvalidResponse)?;
        if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(ConsumerError::InvalidResponse);
        }
        *field = token.parse().map_err(|_| ConsumerError::InvalidResponse)?;
    }
    if tokens.next().is_some() || fields[..4].contains(&0) {
        return Err(ConsumerError::InvalidResponse);
    }
    Ok((fields[0], fields[1]))
}
