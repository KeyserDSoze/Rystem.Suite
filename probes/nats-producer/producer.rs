//! Candidate-only scoped JetStream producer using the reviewed client API.
use async_nats::{jetstream, Client, HeaderMap};
use r_suite_messaging::{
    jetstream::{JetStreamBoundary, PublishReceipt, TransportError},
    EventEnvelope, EventScope,
};
use std::time::Duration;

/// One scoped client; callers must supply independently authenticated credentials.
/// No management, retries, or domain acknowledgement is performed here.
pub struct ScopedProducer {
    context: jetstream::Context,
    boundary: JetStreamBoundary,
}

impl ScopedProducer {
    pub fn new(client: Client, scope: EventScope) -> Self {
        Self {
            context: jetstream::new(client),
            boundary: JetStreamBoundary::new(scope),
        }
    }

    pub async fn publish(
        &mut self,
        envelope: &EventEnvelope,
    ) -> Result<PublishReceipt, TransportError> {
        let request = self.boundary.prepare(envelope)?;
        let mut headers = HeaderMap::new();
        headers.insert("Nats-Msg-Id", request.message_id());
        headers.insert("Nats-Expected-Stream", request.expected_stream());
        // Bound both admission/send and correlated broker response. A timeout
        // or error is not proof of non-persistence; reuse the persisted ID.
        let acknowledgement = tokio::time::timeout(Duration::from_secs(3), async {
            self.context
                .publish_with_headers(
                    request.subject().to_owned(),
                    headers,
                    request.frame().to_vec().into(),
                )
                .await?
                .await
        })
        .await
        .map_err(|_| TransportError::Unconfirmed)?
        .map_err(|_| TransportError::Unconfirmed)?;
        request.confirm(Some((
            acknowledgement.stream.as_str(),
            acknowledgement.sequence,
            acknowledgement.duplicate,
        )))
    }
}
