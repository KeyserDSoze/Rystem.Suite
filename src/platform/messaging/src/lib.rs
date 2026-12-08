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
