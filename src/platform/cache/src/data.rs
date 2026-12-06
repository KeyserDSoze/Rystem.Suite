//! Pure, bounded data-cache values. Never use these for authorization or admission.
use std::fmt::{self, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheError {
    InvalidScope,
    InvalidKey,
    InvalidTtl,
    InvalidRevision,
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

/// Positive authoritative revision from the same committed snapshot as the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheRevision(i64);

impl CacheRevision {
    pub fn new(value: i64) -> Result<Self, CacheError> {
        if value <= 0 {
            return Err(CacheError::InvalidRevision);
        }
        Ok(Self(value))
    }

    pub fn value(self) -> i64 {
        self.0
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

    /// A late fill can affect only its own revision, never another revision.
    /// Use the revision of the authoritative payload, not a local counter.
    pub fn for_revision(
        scope: CacheScope,
        namespace: &str,
        resource: [u8; 16],
        revision: CacheRevision,
    ) -> Result<Self, CacheError> {
        let mut key = Self::new(scope, namespace, resource)?;
        write!(&mut key.0, ":rev:{}", revision.value()).expect("writing to String cannot fail");
        Ok(key)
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

// Dedicated, disposable Valkey adapter. Never share credentials or an eviction
// service with the security rate limiter.
use redis::{aio::MultiplexedConnection, ConnectionAddr, FromRedisValue};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::Semaphore;

const CACHE_DEADLINE: Duration = Duration::from_secs(2);
const CACHE_USER: &str = "rsuite_data_cache";
const READ_SCRIPT: &str = "if redis.call('EXISTS', KEYS[1]) == 0 then return false end \
return redis.call('GETRANGE', KEYS[1], 0, ARGV[1])";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataCacheError {
    InvalidConfiguration,
    Unavailable,
}

/// Non-authoritative storage. Miss and backend failure are distinct.
/// Callers may fall back only to an authorized source of truth.
#[derive(Clone)]
pub struct DataCache {
    connection: MultiplexedConnection,
    slots: Arc<Semaphore>,
    unhealthy: Arc<AtomicBool>,
}

impl DataCache {
    pub async fn connect(
        url: &str,
        allow_development_plaintext: bool,
    ) -> Result<Self, DataCacheError> {
        let client = redis::Client::open(url).map_err(|_| DataCacheError::InvalidConfiguration)?;
        let info = client.get_connection_info();
        if info.redis.db != 0
            || info.redis.username.as_deref() != Some(CACHE_USER)
            || info.redis.password.as_ref().is_none_or(String::is_empty)
        {
            return Err(DataCacheError::InvalidConfiguration);
        }
        match &info.addr {
            ConnectionAddr::TcpTls {
                insecure: false, ..
            } => {}
            ConnectionAddr::Tcp(_, _) if allow_development_plaintext => {}
            _ => return Err(DataCacheError::InvalidConfiguration),
        }
        let connection =
            tokio::time::timeout(CACHE_DEADLINE, client.get_multiplexed_async_connection())
                .await
                .map_err(|_| DataCacheError::Unavailable)?
                .map_err(|_| DataCacheError::Unavailable)?;
        let cache = Self {
            connection,
            slots: Arc::new(Semaphore::new(64)),
            unhealthy: Arc::new(AtomicBool::new(false)),
        };
        let pong: String = cache.execute(redis::cmd("PING")).await?;
        if pong != "PONG" {
            return Err(DataCacheError::Unavailable);
        }
        Ok(cache)
    }

    /// The script distinguishes an empty value from a miss and retrieves at
    /// most MAX_BYTES + 1 bytes, even if a different writer stored a large key.
    pub async fn get(&self, key: &CacheKey) -> Result<Option<CachePayload>, DataCacheError> {
        let mut command = redis::cmd("EVAL");
        command
            .arg(READ_SCRIPT)
            .arg(1)
            .arg(key.as_str())
            .arg(CachePayload::MAX_BYTES);
        let value: Option<Vec<u8>> = self.execute(command).await?;
        value
            .map(|bytes| CachePayload::new(&bytes).map_err(|_| DataCacheError::Unavailable))
            .transpose()
    }

    pub async fn put(
        &self,
        key: &CacheKey,
        value: &CachePayload,
        ttl: CacheTtl,
    ) -> Result<(), DataCacheError> {
        let mut command = redis::cmd("SET");
        command
            .arg(key.as_str())
            .arg(value.as_bytes())
            .arg("EX")
            .arg(ttl.seconds());
        let reply: String = self.execute(command).await?;
        if reply != "OK" {
            self.unhealthy.store(true, Ordering::Release);
            return Err(DataCacheError::Unavailable);
        }
        Ok(())
    }

    pub async fn invalidate(&self, key: &CacheKey) -> Result<(), DataCacheError> {
        let mut command = redis::cmd("DEL");
        command.arg(key.as_str());
        let deleted: i64 = self.execute(command).await?;
        if !matches!(deleted, 0 | 1) {
            self.unhealthy.store(true, Ordering::Release);
            return Err(DataCacheError::Unavailable);
        }
        Ok(())
    }

    async fn execute<T: FromRedisValue + Send + 'static>(
        &self,
        command: redis::Cmd,
    ) -> Result<T, DataCacheError> {
        if self.unhealthy.load(Ordering::Acquire) {
            return Err(DataCacheError::Unavailable);
        }
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| DataCacheError::Unavailable)?;
        let mut conn = self.connection.clone();
        let unhealthy = self.unhealthy.clone();
        // Keep the permit until the command finishes even if the caller drops
        // its future. Never retry a write with an ambiguous outcome.
        let result = tokio::spawn(async move {
            let _permit = permit;
            if unhealthy.load(Ordering::Acquire) {
                return Err(DataCacheError::Unavailable);
            }
            match tokio::time::timeout(CACHE_DEADLINE, command.query_async::<T>(&mut conn)).await {
                Ok(Ok(value)) => Ok(value),
                _ => {
                    unhealthy.store(true, Ordering::Release);
                    Err(DataCacheError::Unavailable)
                }
            }
        })
        .await
        .map_err(|_| {
            self.unhealthy.store(true, Ordering::Release);
            DataCacheError::Unavailable
        })?;
        if self.unhealthy.load(Ordering::Acquire) {
            return Err(DataCacheError::Unavailable);
        }
        result
    }
}
