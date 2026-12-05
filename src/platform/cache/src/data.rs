//! Pure, bounded data-cache values. Never use these for authorization or admission.
use std::fmt::{self, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheError {
    InvalidScope,
    InvalidKey,
    InvalidTtl,
    PayloadTooLarge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheApplication {
    Identity,
    Mail,
    Drive,
    Connect,
}

impl CacheApplication {
    fn code(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Mail => "mail",
            Self::Drive => "drive",
            Self::Connect => "connect",
        }
    }
}

/// Construct only from an already authorized organization and application.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheScope {
    organization: [u8; 16],
    application: CacheApplication,
}

impl CacheScope {
    pub fn new(organization: [u8; 16], application: CacheApplication) -> Result<Self, CacheError> {
        if organization == [0; 16] {
            return Err(CacheError::InvalidScope);
        }
        Ok(Self {
            organization,
            application,
        })
    }
}

/// Versioned and unambiguous. IDs are opaque, not secret; do not log keys.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CacheKey(String);

impl fmt::Debug for CacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CacheKey([redacted])")
    }
}

impl CacheKey {
    pub fn new(scope: CacheScope, namespace: &str, resource: [u8; 16]) -> Result<Self, CacheError> {
        let bytes = namespace.as_bytes();
        let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if resource == [0; 16]
            || !(1..=32).contains(&bytes.len())
            || !alphanumeric(bytes[0])
            || !alphanumeric(bytes[bytes.len() - 1])
            || !bytes.iter().all(|&b| alphanumeric(b) || b == b'-')
        {
            return Err(CacheError::InvalidKey);
        }
        let mut key = String::from("rsuite:data:v1:");
        for byte in scope.organization {
            write!(&mut key, "{byte:02x}").expect("writing to String cannot fail");
        }
        write!(&mut key, ":{}:{namespace}:", scope.application.code())
            .expect("writing to String cannot fail");
        for byte in resource {
            write!(&mut key, "{byte:02x}").expect("writing to String cannot fail");
        }
        Ok(Self(key))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheTtl(u32);

impl CacheTtl {
    pub fn new(seconds: u32) -> Result<Self, CacheError> {
        if !(1..=3600).contains(&seconds) {
            return Err(CacheError::InvalidTtl);
        }
        Ok(Self(seconds))
    }

    pub fn seconds(self) -> u32 {
        self.0
    }
}

/// Bound allocations before copying. Do not cache credentials or auth decisions.
#[derive(Clone, PartialEq, Eq)]
pub struct CachePayload(Vec<u8>);

impl CachePayload {
    pub const MAX_BYTES: usize = 65_536;

    pub fn new(bytes: &[u8]) -> Result<Self, CacheError> {
        if bytes.len() > Self::MAX_BYTES {
            return Err(CacheError::PayloadTooLarge);
        }
        Ok(Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
