//! Isolated read-only broker recovery; fixed reviewed stream incarnation.
use crate::repository::{ExhaustionResolution, InboxError, InboxRepository};
use async_nats::{Client, Request};
use base64::{engine::general_purpose::STANDARD, Engine};
use r_suite_messaging::{Application, EventEnvelope, EventScope};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{fmt, time::Duration};

const ADVISORY: &str = "$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.EVENTS.IDENTITY";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    InvalidEvidence,
    Unavailable,
    Inbox(InboxError),
}

/// Construct with the trusted account's authenticated GET-only client.
/// Stream creation/deletion and incarnation validation are admin concerns.
pub struct ScopedRecovery {
    client: Client,
    scope: EventScope,
}

/// Only discovery can construct evidence. It confers no ACK authority.
pub struct RetainedEvidence {
    envelope: EventEnvelope,
    sequence: u64,
}

impl fmt::Debug for RetainedEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedEvidence").finish_non_exhaustive()
    }
}

impl RetainedEvidence {
    pub fn sequence(&self) -> u64 { self.sequence }
    pub fn envelope(&self) -> &EventEnvelope { &self.envelope }

    pub async fn resolve(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<ExhaustionResolution, RecoveryError>
    {
        if repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        repo.resolve_exhausted(pool, &self.envelope.subject(), &self.envelope.encode(), self.sequence)
            .await.map_err(RecoveryError::Inbox)
    }
}

impl ScopedRecovery {
    pub fn new(client: Client, scope: EventScope) -> Result<Self, RecoveryError> {
        if scope.application() != Application::Identity {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(Self { client, scope })
    }

    pub async fn discover(&self, advisory_sequence: u64) -> Result<RetainedEvidence, RecoveryError> {
        let (subject, body) = self.retained("EXHAUSTION", advisory_sequence, 4096).await?;
        let advisory: Value = serde_json::from_slice(&body).map_err(|_| RecoveryError::InvalidEvidence)?;
        if subject != ADVISORY
            || advisory["type"].as_str() != Some("io.nats.jetstream.advisory.v1.max_deliver")
            || advisory["stream"].as_str() != Some("EVENTS")
            || advisory["consumer"].as_str() != Some("IDENTITY")
            || advisory["deliveries"].as_u64() != Some(5)
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        let sequence = advisory["stream_seq"].as_u64().ok_or(RecoveryError::InvalidEvidence)?;
        let (subject, frame) = self.retained("EVENTS", sequence, 65636).await?;
        let envelope = EventEnvelope::decode_for_subject(&subject, &frame)
            .map_err(|_| RecoveryError::InvalidEvidence)?;
        if envelope.scope() != self.scope || envelope.encode() != frame {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(RetainedEvidence { envelope, sequence })
    }

    async fn retained(&self, stream: &'static str, sequence: u64, limit: usize)
        -> Result<(String, Vec<u8>), RecoveryError>
    {
        if sequence == 0 || sequence > i64::MAX as u64 {
            return Err(RecoveryError::InvalidEvidence);
        }
        let inbox = self.client.new_inbox();
        let body = serde_json::to_vec(&json!({"seq": sequence}))
            .map_err(|_| RecoveryError::InvalidEvidence)?;
        let response = tokio::time::timeout(Duration::from_secs(3),
            self.client.send_request(format!("$JS.API.STREAM.MSG.GET.{stream}"),
                Request::new().inbox(inbox.clone()).payload(body.into())))
            .await.map_err(|_| RecoveryError::Unavailable)?
            .map_err(|_| RecoveryError::Unavailable)?;
        if response.subject.as_str() != inbox || response.status.is_some()
            || response.reply.is_some() || response.payload.len() > 128 * 1024
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        let value: Value = serde_json::from_slice(&response.payload)
            .map_err(|_| RecoveryError::InvalidEvidence)?;
        if value.get("error").is_some() {
            return Err(RecoveryError::Unavailable);
        }
        let message = value.get("message").ok_or(RecoveryError::InvalidEvidence)?;
        if message["seq"].as_u64() != Some(sequence) {
            return Err(RecoveryError::InvalidEvidence);
        }
        let subject = message["subject"].as_str().ok_or(RecoveryError::InvalidEvidence)?;
        let encoded = message["data"].as_str().ok_or(RecoveryError::InvalidEvidence)?;
        if encoded.len() > 4 * limit.div_ceil(3) {
            return Err(RecoveryError::InvalidEvidence);
        }
        let bytes = STANDARD.decode(encoded).map_err(|_| RecoveryError::InvalidEvidence)?;
        if bytes.len() > limit {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok((subject.to_owned(), bytes))
    }
}
