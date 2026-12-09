//! Candidate-only scoped SQLx inbox. A committed receipt is not a broker ACK.
use r_suite_messaging::{Application, EventEnvelope, EventId, EventKind, EventScope};
use sqlx::{PgConnection, PgPool};
use std::{fmt, fmt::Write, future::Future, pin::Pin};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboxError {
    ScopeMismatch,
    InvalidConsumer,
    InvalidEnvelope,
    Collision,
    Storage,
    HandlerFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Applied,
    Duplicate,
}

pub type EffectFuture<'a> = Pin<Box<dyn Future<Output = Result<(), InboxError>> + Send + 'a>>;

/// A trusted caller supplies a DB-local handler and authenticated pool.
/// The callback must not commit, roll back, change role, or perform external
/// side effects. These are integration invariants, not a SQL sandbox.
pub struct InboxRepository {
    scope: EventScope,
    consumer: EventKind,
    organization: String,
}

impl fmt::Debug for InboxRepository {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboxRepository").finish_non_exhaustive()
    }
}

/// Constructed only after a successful database commit. Not proof of
/// broker delivery identity, ACK success or an external side effect.
pub struct CommittedReceipt {
    scope: EventScope,
    event_id: EventId,
    consumer: String,
    disposition: Disposition,
}

impl fmt::Debug for CommittedReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommittedReceipt")
            .field("disposition", &self.disposition).finish_non_exhaustive()
    }
}

impl CommittedReceipt {
    pub fn scope(&self) -> EventScope { self.scope }
    pub fn event_id(&self) -> EventId { self.event_id }
    pub fn consumer(&self) -> &str { &self.consumer }
    pub fn disposition(&self) -> Disposition { self.disposition }
}

impl InboxRepository {
    pub fn new(scope: EventScope, consumer: &str) -> Result<Self, InboxError> {
        if scope.application() != Application::Identity {
            return Err(InboxError::ScopeMismatch);
        }
        let consumer = EventKind::new(consumer).map_err(|_| InboxError::InvalidConsumer)?;
        Ok(Self { scope, consumer, organization: uuid(scope.organization().as_bytes()) })
    }

    pub fn consumer(&self) -> &str {
        self.consumer.as_str()
    }

    pub async fn process<F>(
        &self, pool: &PgPool, subject: &str, frame: &[u8], handler: F,
    ) -> Result<CommittedReceipt, InboxError>
    where F: for<'a> FnOnce(&'a mut PgConnection) -> EffectFuture<'a> + Send,
    {
        let event = EventEnvelope::decode_for_subject(subject, frame)
            .map_err(|_| InboxError::InvalidEnvelope)?;
        if event.encode() != frame {
            return Err(InboxError::InvalidEnvelope);
        }
        if event.scope() != self.scope {
            return Err(InboxError::ScopeMismatch);
        }
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        let result = async {
            let marker: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM r_suite.organization_identity
                 WHERE singleton AND organization_id=$1::uuid)",
            ).bind(&self.organization).fetch_one(&mut *tx).await
                .map_err(|_| InboxError::Storage)?;
            if !marker {
                return Err(InboxError::ScopeMismatch);
            }
            let status: String = sqlx::query_scalar(
                "SELECT identity.register_inbox($1::uuid,$2,$3::uuid,$4)",
            ).bind(&self.organization).bind(self.consumer.as_str())
                .bind(uuid(event.id().as_bytes())).bind(frame)
                .fetch_one(&mut *tx).await.map_err(|error| {
                    if error.as_database_error().is_some_and(|db| db.is_unique_violation()) {
                        InboxError::Collision
                    } else {
                        InboxError::Storage
                    }
                })?;
            match status.as_str() {
                "new" => {
                    handler(&mut *tx).await?;
                    // A swallowed database error may leave the transaction
                    // aborted; PostgreSQL COMMIT could then mean ROLLBACK.
                    sqlx::query("SELECT 1").execute(&mut *tx).await
                        .map_err(|_| InboxError::Storage)?;
                    Ok(Disposition::Applied)
                }
                "duplicate" => Ok(Disposition::Duplicate),
                _ => Err(InboxError::Storage),
            }
        }.await;
        let disposition = match result {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(|_| InboxError::Storage)?;
                return Err(error);
            }
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(CommittedReceipt {
            scope: self.scope,
            event_id: event.id(),
            consumer: self.consumer.as_str().to_owned(),
            disposition,
        })
    }
}

fn uuid(bytes: &[u8; 16]) -> String {
    let mut value = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            value.push('-');
        }
        write!(&mut value, "{byte:02x}").expect("writing to String cannot fail");
    }
    value
}
