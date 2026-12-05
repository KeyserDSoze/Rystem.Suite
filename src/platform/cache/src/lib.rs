//! Separate data-cache values and distributed fail-closed security admission.

pub mod data;

use redis::{aio::MultiplexedConnection, ConnectionAddr};
use ring::hmac;
use std::{
    fmt::Write,
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::Semaphore;

const DEADLINE: Duration = Duration::from_secs(2);
const SCRIPT: &str = include_str!("admit.lua");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitError {
    InvalidConfiguration,
    InvalidSubject,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Login,
    Recovery,
    Verification,
    VerificationAccount,
    VerificationComplete,
    RecoveryComplete,
}

impl Operation {
    fn code(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Recovery => "recovery",
            Self::Verification => "verification",
            Self::VerificationAccount => "verification-account",
            Self::VerificationComplete => "verification-complete",
            Self::RecoveryComplete => "recovery-complete",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Budget {
    attempts: u32,
    seconds: u32,
}

impl Budget {
    pub fn new(attempts: u32, seconds: u32) -> Result<Self, LimitError> {
        if !(1..=1_000_000).contains(&attempts) || !(1..=86_400).contains(&seconds) {
            return Err(LimitError::InvalidConfiguration);
        }
        Ok(Self { attempts, seconds })
    }
}

/// All replicas MUST share the exact same policy and HMAC key.
#[derive(Debug, Clone, Copy)]
pub struct RatePolicy {
    global: Budget,
    source: Budget,
    subject: Budget,
}

impl RatePolicy {
    pub fn new(global: Budget, source: Budget, subject: Budget) -> Self {
        Self {
            global,
            source,
            subject,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    Denied { retry_after_ms: u64 },
}

/// Dedicated security Valkey, not a general eviction cache.
/// Reuse a single instance per process; no automatic retry after ambiguity.
#[derive(Clone)]
pub struct RateLimiter {
    connection: MultiplexedConnection,
    key: hmac::Key,
    slots: Arc<Semaphore>,
    unhealthy: Arc<AtomicBool>,
}

impl RateLimiter {
    /// Plaintext is explicitly local-development-only. TLS must validate
    /// the peer in other environments. URLs and errors are never logged.
    pub async fn connect(
        url: &str,
        allow_development_plaintext: bool,
        secret: [u8; 32],
    ) -> Result<Self, LimitError> {
        if secret == [0; 32] {
            return Err(LimitError::InvalidConfiguration);
        }
        let client = redis::Client::open(url).map_err(|_| LimitError::InvalidConfiguration)?;
        let info = client.get_connection_info();
        if info.redis.db != 0 || info.redis.password.as_ref().is_none_or(String::is_empty) {
            return Err(LimitError::InvalidConfiguration);
        }
        match &info.addr {
            ConnectionAddr::TcpTls {
                insecure: false, ..
            } => {}
            ConnectionAddr::Tcp(_, _) if allow_development_plaintext => {}
            _ => return Err(LimitError::InvalidConfiguration),
        }
        let mut connection =
            tokio::time::timeout(DEADLINE, client.get_multiplexed_async_connection())
                .await
                .map_err(|_| LimitError::Unavailable)?
                .map_err(|_| LimitError::Unavailable)?;
        let pong: String =
            tokio::time::timeout(DEADLINE, redis::cmd("PING").query_async(&mut connection))
                .await
                .map_err(|_| LimitError::Unavailable)?
                .map_err(|_| LimitError::Unavailable)?;
        if pong != "PONG" {
            return Err(LimitError::Unavailable);
        }
        Ok(Self {
            connection,
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            slots: Arc::new(Semaphore::new(64)),
            unhealthy: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Bounded readiness probe on the same connection. Never clears a
    /// quarantined connection or consumes a security budget.
    pub async fn check_ready(&self) -> bool {
        if self.unhealthy.load(Ordering::Acquire) {
            return false;
        }
        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            return false;
        };
        let mut conn = self.connection.clone();
        let unhealthy = self.unhealthy.clone();
        let result = tokio::spawn(async move {
            let _permit = permit;
            if unhealthy.load(Ordering::Acquire) {
                return false;
            }
            let ready = matches!(
                tokio::time::timeout(DEADLINE, redis::cmd("PING").query_async::<String>(&mut conn)).await,
                Ok(Ok(pong)) if pong == "PONG"
            );
            if !ready {
                unhealthy.store(true, Ordering::Release);
            }
            ready
        }).await;
        if result.is_err() {
            self.unhealthy.store(true, Ordering::Release);
        }
        matches!(result, Ok(true)) && !self.unhealthy.load(Ordering::Acquire)
    }

    /// The caller must establish the trusted network source and canonical
    /// account identifier. Global identities are not organization-scoped.
    /// Invalid or ambiguous backend results deny admission.
    pub async fn admit(
        &self,
        operation: Operation,
        source: IpAddr,
        subject: &str,
        policy: RatePolicy,
    ) -> Result<Decision, LimitError> {
        if subject.is_empty() || subject.len() > 1024 {
            return Err(LimitError::InvalidSubject);
        }
        if self.unhealthy.load(Ordering::Acquire) {
            return Err(LimitError::Unavailable);
        }
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| LimitError::Unavailable)?;
        let prefix = format!("rsuite:security:v1:{}", operation.code());
        let keys = [
            format!("{prefix}:global"),
            format!(
                "{prefix}:source:{}",
                self.tag("source", &source.to_canonical().to_string())
            ),
            format!(
                "{prefix}:subject:{}",
                self.tag("subject", &subject.to_ascii_lowercase())
            ),
        ];
        let budgets = [policy.global, policy.source, policy.subject];
        let mut command = redis::cmd("EVAL");
        command.arg(SCRIPT).arg(3).arg(&keys);
        for budget in budgets {
            command.arg(budget.attempts).arg(budget.seconds * 1000);
        }
        let mut conn = self.connection.clone();
        let unhealthy = self.unhealthy.clone();
        // Keep admission capacity until the command completes even if its
        // caller disconnects. Timeout is not retried: it may have committed.
        // Quarantine this shared connection after any ambiguous result.
        let result = tokio::spawn(async move {
            let _permit = permit;
            if unhealthy.load(Ordering::Acquire) {
                return Err(LimitError::Unavailable);
            }
            match tokio::time::timeout(DEADLINE, command.query_async::<(i64, i64)>(&mut conn)).await
            {
                Ok(Ok((1, 0))) => Ok(Decision::Allowed),
                Ok(Ok((0, wait))) if (1..=86_400_000).contains(&wait) => Ok(Decision::Denied {
                    retry_after_ms: wait as u64,
                }),
                _ => {
                    unhealthy.store(true, Ordering::Release);
                    Err(LimitError::Unavailable)
                }
            }
        })
        .await
        .map_err(|_| {
            self.unhealthy.store(true, Ordering::Release);
            LimitError::Unavailable
        })?;
        if self.unhealthy.load(Ordering::Acquire) {
            return Err(LimitError::Unavailable);
        }
        result
    }

    fn tag(&self, domain: &str, value: &str) -> String {
        let data = format!("{domain}\0{value}");
        let tag = hmac::sign(&self.key, data.as_bytes());
        let mut hex = String::with_capacity(64);
        for byte in tag.as_ref() {
            write!(&mut hex, "{byte:02x}").expect("writing to String cannot fail");
        }
        hex
    }
}
