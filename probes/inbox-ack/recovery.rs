//! Isolated read-only broker recovery; fixed reviewed stream incarnation.
use crate::repository::{CheckpointResolution, InboxError, InboxRepository};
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
    IncarnationMismatch,
    Unavailable,
    Inbox(InboxError),
}

/// Exact server creation identities recorded by a trusted administrator.
/// Never derive the expected pin from untrusted discovery responses.
#[derive(Clone, PartialEq, Eq)]
pub struct Incarnation {
    events: String,
    exhaustion: String,
    consumer: String,
}

impl Incarnation {
    fn values(&self) -> [&str; 3] {
        [&self.events, &self.exhaustion, &self.consumer]
    }

    pub fn new(events: &str, exhaustion: &str, consumer: &str) -> Result<Self, RecoveryError> {
        if [events, exhaustion, consumer].iter().any(|value|
            !(20..=64).contains(&value.len()) || !value.is_ascii()
            || !value.ends_with('Z') || !value.contains('T'))
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(Self {
            events: events.to_owned(), exhaustion: exhaustion.to_owned(),
            consumer: consumer.to_owned(),
        })
    }
}

/// Construct with the trusted account's authenticated read-only client and
/// administrator pin. Topology replacement must be serialized externally.
pub struct ScopedRecovery {
    client: Client,
    scope: EventScope,
    pin: Incarnation,
}

/// Only discovery can construct evidence. It confers no ACK authority.
pub struct RetainedEvidence {
    envelope: EventEnvelope,
    sequence: u64,
    advisory_sequence: u64,
    pin: Incarnation,
}

impl fmt::Debug for RetainedEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedEvidence").finish_non_exhaustive()
    }
}

impl RetainedEvidence {
    pub fn sequence(&self) -> u64 { self.sequence }
    pub fn advisory_sequence(&self) -> u64 { self.advisory_sequence }
    pub fn envelope(&self) -> &EventEnvelope { &self.envelope }


}

impl ScopedRecovery {
    pub fn new(client: Client, scope: EventScope, pin: Incarnation) -> Result<Self, RecoveryError> {
        if scope.application() != Application::Identity {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(Self { client, scope, pin })
    }

    pub async fn discover(&self, advisory_sequence: u64) -> Result<RetainedEvidence, RecoveryError> {
        if advisory_sequence == 0 || advisory_sequence > i64::MAX as u64 {
            return Err(RecoveryError::InvalidEvidence);
        }
        self.verify_incarnation().await?;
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
        self.verify_incarnation().await?;
        Ok(RetainedEvidence { envelope, sequence, advisory_sequence, pin: self.pin.clone() })
    }

    pub async fn resolve(&self, evidence: &RetainedEvidence, repo: &InboxRepository, pool: &PgPool)
        -> Result<CheckpointResolution, RecoveryError>
    {
        if evidence.pin != self.pin || evidence.envelope.scope() != self.scope {
            return Err(RecoveryError::IncarnationMismatch);
        }
        if repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        self.verify_incarnation().await?;
        repo.resolve_checkpointed(pool, &evidence.envelope.subject(), &evidence.envelope.encode(),
            evidence.sequence, evidence.advisory_sequence, self.pin.values())
            .await.map_err(RecoveryError::Inbox)
    }

    /// Resume from the committed cursor, not a local counter.
    pub async fn next_advisory(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<u64, RecoveryError>
    {
        if repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        if repo.scope() != self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        self.verify_incarnation().await?;
        repo.next_advisory(pool, self.pin.values()).await.map_err(RecoveryError::Inbox)
    }

    /// One bounded recovery step. Observe the durable cursor, discover its
    /// exact retained evidence, then commit through the checkpoint routine.
    /// No in-memory cursor advance, broker acknowledgement or retry loop.
    pub async fn recover_next(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<CheckpointResolution, RecoveryError>
    {
        let sequence = self.next_advisory(repo, pool).await?;
        let evidence = self.discover(sequence).await?;
        self.resolve(&evidence, repo, pool).await
    }

    async fn verify_incarnation(&self) -> Result<(), RecoveryError> {
        let events = self.request("$JS.API.STREAM.INFO.EVENTS", b"{}".to_vec()).await?;
        let exhaustion = self.request("$JS.API.STREAM.INFO.EXHAUSTION", b"{}".to_vec()).await?;
        let consumer = self.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"{}".to_vec()).await?;
        let organization = self.scope.organization();
        let org = organization.as_bytes();
        let org_hex: String = org.iter().map(|b| format!("{b:02x}")).collect();
        let filter = format!("rsuite.events.v1.{org_hex}.identity.*.*");
        if events["created"].as_str() != Some(self.pin.events.as_str())
            || exhaustion["created"].as_str() != Some(self.pin.exhaustion.as_str())
            || consumer["created"].as_str() != Some(self.pin.consumer.as_str())
            || events["config"]["name"].as_str() != Some("EVENTS")
            || exhaustion["config"]["name"].as_str() != Some("EXHAUSTION")
            || events["config"]["subjects"] != json!([filter])
            || exhaustion["config"]["subjects"] != json!([ADVISORY])
            || consumer["stream_name"].as_str() != Some("EVENTS")
            || consumer["name"].as_str() != Some("IDENTITY")
            || consumer["config"]["durable_name"].as_str() != Some("IDENTITY")
            || consumer["config"]["filter_subject"].as_str() != Some(filter.as_str())
            || consumer["config"]["max_deliver"].as_u64() != Some(5)
            || consumer["config"]["ack_policy"].as_str() != Some("explicit")
        {
            return Err(RecoveryError::IncarnationMismatch);
        }
        Ok(())
    }

    async fn retained(&self, stream: &'static str, sequence: u64, limit: usize)
        -> Result<(String, Vec<u8>), RecoveryError>
    {
        if sequence == 0 || sequence > i64::MAX as u64 {
            return Err(RecoveryError::InvalidEvidence);
        }
        let body = serde_json::to_vec(&json!({"seq": sequence}))
            .map_err(|_| RecoveryError::InvalidEvidence)?;
        let value = self.request(&format!("$JS.API.STREAM.MSG.GET.{stream}"), body).await?;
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

    async fn request(&self, subject: &str, body: Vec<u8>) -> Result<Value, RecoveryError> {
        let inbox = self.client.new_inbox();
        let response = tokio::time::timeout(Duration::from_secs(3),
            self.client.send_request(subject.to_owned(),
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
        Ok(value)
    }

}
