//! Organization-scoped messaging contracts. Broker adapters are separate.
//! The envelope authenticates nothing: trusted producers and consumers must
//! enforce their own scope and payload schema before processing an event.

use std::fmt::{self, Write};

pub const MAX_PAYLOAD_BYTES: usize = 65_536;
const MAX_KIND_BYTES: usize = 48;
const HEADER_BYTES: usize = 52;
const MAGIC: &[u8; 4] = b"RSE\x01";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventError {
    InvalidId,
    InvalidKind,
    InvalidVersion,
    InvalidTimestamp,
    PayloadTooLarge,
    InvalidEncoding,
    SubjectMismatch,
}

macro_rules! event_identifier {
    ($name:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name([u8; 16]);

        impl $name {
            pub fn new(bytes: [u8; 16]) -> Result<Self, EventError> {
                if bytes == [0; 16] {
                    return Err(EventError::InvalidId);
                }
                Ok(Self(bytes))
            }

            pub fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(redacted)"))
            }
        }
    };
}

event_identifier!(EventId);
event_identifier!(OrganizationId);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Application {
    Identity,
    Mail,
    Drive,
    Connect,
}

impl Application {
    fn tag(self) -> u8 {
        match self {
            Self::Identity => 1,
            Self::Mail => 2,
            Self::Drive => 3,
            Self::Connect => 4,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, EventError> {
        match tag {
            1 => Ok(Self::Identity),
            2 => Ok(Self::Mail),
            3 => Ok(Self::Drive),
            4 => Ok(Self::Connect),
            _ => Err(EventError::InvalidEncoding),
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Mail => "mail",
            Self::Drive => "drive",
            Self::Connect => "connect",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventScope {
    organization: OrganizationId,
    application: Application,
}

impl EventScope {
    pub fn new(organization: OrganizationId, application: Application) -> Self {
        Self {
            organization,
            application,
        }
    }

    pub fn organization(&self) -> OrganizationId {
        self.organization
    }

    pub fn application(&self) -> Application {
        self.application
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EventKind(String);

impl EventKind {
    /// Lowercase ASCII, single hyphens between alphanumeric segments;
    /// never arbitrary user text, subject separators or wildcards.
    pub fn new(value: &str) -> Result<Self, EventError> {
        let bytes = value.as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_KIND_BYTES
            || !bytes[0].is_ascii_lowercase()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            || bytes.windows(2).any(|pair| pair == b"--")
        {
            return Err(EventError::InvalidKind);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventVersion(u16);

impl EventVersion {
    pub fn new(value: u16) -> Result<Self, EventError> {
        if value == 0 {
            return Err(EventError::InvalidVersion);
        }
        Ok(Self(value))
    }

    pub fn value(self) -> u16 {
        self.0
    }
}

/// Immutable transport envelope; payload is opaque to this platform layer.
/// The producer must supply a globally unique event ID once and persist it
/// with the event. Retries reuse that exact ID and envelope.
pub struct EventEnvelope {
    id: EventId,
    scope: EventScope,
    kind: EventKind,
    version: EventVersion,
    occurred_at: u64,
    payload: Vec<u8>,
}

impl fmt::Debug for EventEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventEnvelope").finish_non_exhaustive()
    }
}

impl EventEnvelope {
    pub fn new(
        id: EventId,
        scope: EventScope,
        kind: EventKind,
        version: EventVersion,
        occurred_at: u64,
        payload: &[u8],
    ) -> Result<Self, EventError> {
        if occurred_at == 0 || occurred_at > i64::MAX as u64 {
            return Err(EventError::InvalidTimestamp);
        }
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(EventError::PayloadTooLarge);
        }
        Ok(Self {
            id,
            scope,
            kind,
            version,
            occurred_at,
            payload: payload.to_vec(),
        })
    }

    pub fn id(&self) -> EventId {
        self.id
    }

    pub fn scope(&self) -> EventScope {
        self.scope
    }

    pub fn kind(&self) -> &EventKind {
        &self.kind
    }

    pub fn version(&self) -> EventVersion {
        self.version
    }

    pub fn occurred_at(&self) -> u64 {
        self.occurred_at
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn subject(&self) -> String {
        format!(
            "rsuite.events.v1.{}.{}.{}.v{}",
            hex(self.scope.organization.as_bytes()),
            self.scope.application.code(),
            self.kind.as_str(),
            self.version.value()
        )
    }

    pub fn deduplication_id(&self) -> String {
        hex(self.id.as_bytes())
    }

    /// Canonical v1 wire representation, all integers big-endian.
    pub fn encode(&self) -> Vec<u8> {
        let kind = self.kind.as_str().as_bytes();
        let mut bytes = Vec::with_capacity(HEADER_BYTES + kind.len() + self.payload.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(self.id.as_bytes());
        bytes.extend_from_slice(self.scope.organization.as_bytes());
        bytes.push(self.scope.application.tag());
        bytes.push(kind.len() as u8);
        bytes.extend_from_slice(&self.version.value().to_be_bytes());
        bytes.extend_from_slice(&self.occurred_at.to_be_bytes());
        bytes.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(kind);
        bytes.extend_from_slice(&self.payload);
        bytes
    }

    /// Check bounds and exact frame length before allocating any payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, EventError> {
        if bytes.len() < HEADER_BYTES || &bytes[..4] != MAGIC {
            return Err(EventError::InvalidEncoding);
        }
        let kind_len = usize::from(bytes[37]);
        let payload_len = u32::from_be_bytes(read_array(bytes, 48)?) as usize;
        if payload_len > MAX_PAYLOAD_BYTES {
            return Err(EventError::PayloadTooLarge);
        }
        if !(1..=MAX_KIND_BYTES).contains(&kind_len)
            || bytes.len() != HEADER_BYTES + kind_len + payload_len
        {
            return Err(EventError::InvalidEncoding);
        }
        let id = EventId::new(read_array(bytes, 4)?)?;
        let organization = OrganizationId::new(read_array(bytes, 20)?)?;
        let application = Application::from_tag(bytes[36])?;
        let version = EventVersion::new(u16::from_be_bytes(read_array(bytes, 38)?))?;
        let occurred_at = u64::from_be_bytes(read_array(bytes, 40)?);
        let kind_end = HEADER_BYTES + kind_len;
        let kind = std::str::from_utf8(&bytes[HEADER_BYTES..kind_end])
            .map_err(|_| EventError::InvalidKind)?;
        Self::new(
            id,
            EventScope::new(organization, application),
            EventKind::new(kind)?,
            version,
            occurred_at,
            &bytes[kind_end..],
        )
    }

    /// Validate the broker route against the decoded scope and schema version.
    /// This is consistency checking, not sender authentication or authorization.
    pub fn decode_for_subject(subject: &str, bytes: &[u8]) -> Result<Self, EventError> {
        let envelope = Self::decode(bytes)?;
        if envelope.subject() != subject {
            return Err(EventError::SubjectMismatch);
        }
        Ok(envelope)
    }
}

fn read_array<const N: usize>(bytes: &[u8], start: usize) -> Result<[u8; N], EventError> {
    bytes
        .get(start..start + N)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(EventError::InvalidEncoding)
}

fn hex(bytes: &[u8; 16]) -> String {
    let mut result = String::with_capacity(32);
    for byte in bytes {
        write!(&mut result, "{byte:02x}").expect("writing to a String cannot fail");
    }
    result
}

/// Scope and acknowledgement checks shared by future reviewed JetStream clients.
/// No network, client authentication, retries or durable state are provided here.
pub mod jetstream {
    use super::{EventEnvelope, EventError, EventId, EventScope};
    use std::fmt;

    const STREAM: &str = "EVENTS";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TransportError {
        ScopeMismatch,
        InvalidEnvelope(EventError),
        /// No confirmed successful broker response; delivery is uncertain.
        Unconfirmed,
        InvalidAcknowledgement,
    }

    /// Bind one trusted organization/application scope to the transport boundary.
    pub struct JetStreamBoundary {
        scope: EventScope,
    }

    impl JetStreamBoundary {
        pub fn new(scope: EventScope) -> Self {
            Self { scope }
        }

        /// Immutable configured transport scope; not proof of broker authorization.
        pub fn scope(&self) -> EventScope {
            self.scope
        }

        pub fn prepare(&self, event: &EventEnvelope) -> Result<PublishRequest, TransportError> {
            if event.scope() != self.scope {
                return Err(TransportError::ScopeMismatch);
            }
            Ok(PublishRequest {
                id: event.id(),
                scope: event.scope(),
                subject: event.subject(),
                message_id: event.deduplication_id(),
                frame: event.encode(),
            })
        }

        /// A matching route and body alone do not prove tenant authorization.
        pub fn receive(
            &self,
            subject: &str,
            frame: &[u8],
        ) -> Result<EventEnvelope, TransportError> {
            let event = EventEnvelope::decode_for_subject(subject, frame)
                .map_err(TransportError::InvalidEnvelope)?;
            if event.scope() != self.scope {
                return Err(TransportError::ScopeMismatch);
            }
            Ok(event)
        }
    }

    /// Immutable broker request. A retry must reuse the persisted envelope,
    /// not generate another event ID or mutate the payload.
    pub struct PublishRequest {
        id: EventId,
        scope: EventScope,
        subject: String,
        message_id: String,
        frame: Vec<u8>,
    }

    impl fmt::Debug for PublishRequest {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("PublishRequest").finish_non_exhaustive()
        }
    }

    impl PublishRequest {
        pub fn subject(&self) -> &str {
            &self.subject
        }

        /// Value for Nats-Msg-Id.
        pub fn message_id(&self) -> &str {
            &self.message_id
        }

        /// Value for Nats-Expected-Stream.
        pub fn expected_stream(&self) -> &'static str {
            STREAM
        }

        pub fn frame(&self) -> &[u8] {
            &self.frame
        }

        /// Validate a successful response already correlated to this request by
        /// the client: (stream, sequence, duplicate). Never pass a response
        /// containing a broker error. None means no confirmed success, not
        /// proof that the broker rejected or failed to persist the event.
        pub fn confirm(
            &self,
            acknowledgement: Option<(&str, u64, bool)>,
        ) -> Result<PublishReceipt, TransportError> {
            let (stream, sequence, duplicate) =
                acknowledgement.ok_or(TransportError::Unconfirmed)?;
            if stream != self.expected_stream() || sequence == 0 {
                return Err(TransportError::InvalidAcknowledgement);
            }
            Ok(PublishReceipt {
                id: self.id,
                scope: self.scope,
                sequence,
                duplicate,
                frame: self.frame.clone(),
            })
        }
    }

    /// Broker acceptance is not a consumer or domain transaction guarantee.
    pub struct PublishReceipt {
        id: EventId,
        scope: EventScope,
        sequence: u64,
        duplicate: bool,
        frame: Vec<u8>,
    }

    impl fmt::Debug for PublishReceipt {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("PublishReceipt")
                .field("sequence", &self.sequence)
                .field("duplicate", &self.duplicate)
                .finish_non_exhaustive()
        }
    }

    impl PublishReceipt {
        /// Correlation to the original local request, not independent
        /// retained broker-frame proof (including duplicate ACKs).
        pub fn matches_envelope(&self, envelope: &EventEnvelope) -> bool {
            self.id == envelope.id()
                && self.scope == envelope.scope()
                && self.frame == envelope.encode()
        }

        pub fn event_id(&self) -> EventId {
            self.id
        }

        pub fn scope(&self) -> EventScope {
            self.scope
        }

        pub fn sequence(&self) -> u64 {
            self.sequence
        }

        pub fn is_duplicate(&self) -> bool {
            self.duplicate
        }
    }
}

/// Pure outbox lifecycle. The storage adapter must persist each transition
/// atomically and fence updates by the same scope, ID and lease generation.
pub mod outbox {
    use super::{jetstream::PublishReceipt, EventEnvelope, EventId, EventScope};
    use std::fmt;

    const MAX_TIME: u64 = i64::MAX as u64;
    const MAX_LEASE_SECONDS: u64 = 300;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OutboxError {
        ScopeMismatch,
        InvalidTime,
        NotDue,
        LeaseLost,
        ReceiptMismatch,
        GenerationExhausted,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OutboxStatus {
        Pending,
        Leased,
        Published,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Lease {
        scope: EventScope,
        id: EventId,
        generation: u64,
    }

    impl fmt::Debug for Lease {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Lease").finish_non_exhaustive()
        }
    }

    enum State {
        Pending { due: u64 },
        Leased { since: u64, until: u64 },
        Published,
    }

    /// One immutable envelope and monotonic fencing generation. A fresh
    /// record must never replace a previously persisted event with the same ID.
    pub struct OutboxRecord {
        envelope: EventEnvelope,
        generation: u64,
        state: State,
    }

    impl fmt::Debug for OutboxRecord {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("OutboxRecord")
                .field("status", &self.status())
                .finish_non_exhaustive()
        }
    }

    impl OutboxRecord {
        pub fn new(
            scope: EventScope,
            envelope: EventEnvelope,
            due: u64,
        ) -> Result<Self, OutboxError> {
            if envelope.scope() != scope {
                return Err(OutboxError::ScopeMismatch);
            }
            valid_time(due)?;
            Ok(Self {
                envelope,
                generation: 0,
                state: State::Pending { due },
            })
        }

        pub fn envelope(&self) -> &EventEnvelope {
            &self.envelope
        }

        pub fn status(&self) -> OutboxStatus {
            match self.state {
                State::Pending { .. } => OutboxStatus::Pending,
                State::Leased { .. } => OutboxStatus::Leased,
                State::Published => OutboxStatus::Published,
            }
        }

        /// Claim a due event or recover an expired lease. Expiry is exclusive.
        /// Time is supplied by a trusted storage clock, not a request payload.
        pub fn claim(&mut self, now: u64, seconds: u64) -> Result<Lease, OutboxError> {
            valid_time(now)?;
            if !(1..=MAX_LEASE_SECONDS).contains(&seconds) {
                return Err(OutboxError::InvalidTime);
            }
            let until = now
                .checked_add(seconds)
                .filter(|value| *value <= MAX_TIME)
                .ok_or(OutboxError::InvalidTime)?;
            match self.state {
                State::Pending { due } if now >= due => {}
                State::Leased { until, .. } if now >= until => {}
                _ => return Err(OutboxError::NotDue),
            }
            let generation = self
                .generation
                .checked_add(1)
                .filter(|value| *value <= MAX_TIME)
                .ok_or(OutboxError::GenerationExhausted)?;
            self.generation = generation;
            self.state = State::Leased { since: now, until };
            Ok(Lease {
                scope: self.envelope.scope(),
                id: self.envelope.id(),
                generation,
            })
        }

        /// A failed or uncertain send may be retried with the identical frame.
        pub fn release(&mut self, lease: &Lease, now: u64, due: u64) -> Result<(), OutboxError> {
            self.require_lease(lease, now)?;
            valid_time(due)?;
            if due < now {
                return Err(OutboxError::InvalidTime);
            }
            self.state = State::Pending { due };
            Ok(())
        }

        /// Only confirmed broker acceptance completes an active claim.
        /// A duplicate receipt is also successful acceptance, not delivery
        /// or completion of any consumer's domain transaction.
        pub fn complete(
            &mut self,
            lease: &Lease,
            now: u64,
            receipt: &PublishReceipt,
        ) -> Result<(), OutboxError> {
            self.require_lease(lease, now)?;
            if !receipt.matches_envelope(&self.envelope) || receipt.sequence() > MAX_TIME {
                return Err(OutboxError::ReceiptMismatch);
            }
            self.state = State::Published;
            Ok(())
        }

        fn require_lease(&self, lease: &Lease, now: u64) -> Result<(), OutboxError> {
            valid_time(now)?;
            if lease.scope != self.envelope.scope()
                || lease.id != self.envelope.id()
                || lease.generation != self.generation
            {
                return Err(OutboxError::LeaseLost);
            }
            match self.state {
                State::Leased { since, .. } if now < since => Err(OutboxError::InvalidTime),
                State::Leased { until, .. } if now < until => Ok(()),
                _ => Err(OutboxError::LeaseLost),
            }
        }
    }

    fn valid_time(value: u64) -> Result<(), OutboxError> {
        if (1..=MAX_TIME).contains(&value) {
            Ok(())
        } else {
            Err(OutboxError::InvalidTime)
        }
    }
}

/// Pure bounded retry policy for the reviewed five-delivery durable.
/// No transport ACK/NAK/TERM, storage or handler classification is performed.
pub mod retry {
    pub const MAX_DELIVERIES: u64 = 5;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RetryError {
        InvalidAttempt,
    }

    /// The caller classifies failures using trusted processing context.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FailureKind {
        Transient,
        Permanent,
        /// Database commit may already have succeeded. Replay must consult
        /// the inbox before attempting any additional effect.
        CommitUncertain,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum QuarantineReason {
        Permanent,
        Exhausted,
    }

    /// Decisions are not acknowledgements. Quarantine requires a durable
    /// record before a later terminal acknowledgement may be considered.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FailureAction {
        RetryAfter {
            seconds: u64,
        },
        Quarantine(QuarantineReason),
        /// No automatic retry budget remains and the commit outcome is
        /// uncertain. Reconcile persisted state; do not ACK or discard.
        ReconcileCommit,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DeliveryAttempt(u64);

    impl DeliveryAttempt {
        /// Accept only trusted broker delivery counts in the reviewed range.
        pub fn new(number: u64) -> Result<Self, RetryError> {
            if (1..=MAX_DELIVERIES).contains(&number) {
                Ok(Self(number))
            } else {
                Err(RetryError::InvalidAttempt)
            }
        }

        pub fn number(self) -> u64 {
            self.0
        }

        pub fn on_failure(self, failure: FailureKind) -> FailureAction {
            match failure {
                FailureKind::Permanent => FailureAction::Quarantine(QuarantineReason::Permanent),
                FailureKind::CommitUncertain if self.0 == MAX_DELIVERIES => {
                    FailureAction::ReconcileCommit
                }
                FailureKind::Transient if self.0 == MAX_DELIVERIES => {
                    FailureAction::Quarantine(QuarantineReason::Exhausted)
                }
                _ => FailureAction::RetryAfter {
                    seconds: 1 << (self.0 - 1),
                },
            }
        }
    }
}
