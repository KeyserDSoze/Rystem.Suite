//! Candidate-only SQLx adapter over the isolated scoped outbox SQL contract.
use r_suite_messaging::{
    jetstream::PublishReceipt, Application, EventEnvelope, EventScope,
};
use sqlx::{PgPool, Postgres, Transaction};
use std::fmt::{self, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepositoryError {
    ScopeMismatch,
    InvalidArgument,
    Duplicate,
    Storage,
    CorruptRecord,
    LeaseLost,
    ReceiptMismatch,
}

/// Construct only from a trusted organization/application binding.
/// The caller supplies separately authenticated writer/relay connections.
pub struct OutboxRepository {
    scope: EventScope,
    organization: String,
}

/// Durable outbox state only, not a new broker receipt or lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedOutboxReceipt {
    generation: i64,
    sequence: u64,
}

impl PublishedOutboxReceipt {
    pub fn generation(&self) -> i64 { self.generation }
    pub fn sequence(&self) -> u64 { self.sequence }
}

pub struct ClaimedEvent {
    envelope: EventEnvelope,
    generation: i64,
}

impl fmt::Debug for ClaimedEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimedEvent").finish_non_exhaustive()
    }
}

impl ClaimedEvent {
    pub fn envelope(&self) -> &EventEnvelope {
        &self.envelope
    }

    pub fn generation(&self) -> i64 {
        self.generation
    }
}

impl OutboxRepository {
    pub fn new(scope: EventScope) -> Result<Self, RepositoryError> {
        if scope.application() != Application::Identity {
            return Err(RepositoryError::ScopeMismatch);
        }
        Ok(Self {
            scope,
            organization: uuid(scope.organization().as_bytes()),
        })
    }

    pub fn scope(&self) -> EventScope { self.scope }

    /// The caller owns commit/rollback of the domain transaction.
    pub async fn enqueue(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        event: &EventEnvelope,
    ) -> Result<(), RepositoryError> {
        self.check_scope(event)?;
        sqlx::query("INSERT INTO identity.event_outbox(organization_id,event_id,frame) VALUES($1::uuid,$2::uuid,$3)")
            .bind(&self.organization)
            .bind(uuid(event.id().as_bytes()))
            .bind(event.encode())
            .execute(&mut **tx)
            .await
            .map_err(|error| {
                if error.as_database_error().is_some_and(|db| db.is_unique_violation()) {
                    RepositoryError::Duplicate
                } else {
                    RepositoryError::Storage
                }
            })?;
        Ok(())
    }

    /// Commit only after verifying the claimed row and full canonical envelope.
    /// No transaction remains open while the caller publishes to the broker.
    pub async fn claim(
        &self,
        pool: &PgPool,
        seconds: i32,
    ) -> Result<Option<ClaimedEvent>, RepositoryError> {
        self.claim_using(pool,seconds,
            "SELECT uuid_send(organization_id),uuid_send(event_id),generation,frame
             FROM identity.claim_outbox($1::uuid,$2)",None).await
    }

    /// Combined owner-only candidate. Requires the admission schema and
    /// selects only due work with existing durable confirmation.
    pub async fn claim_for_recovery(
        &self, pool:&PgPool, seconds:i32,
    ) -> Result<Option<ClaimedEvent>,RepositoryError> {
        self.claim_using(pool,seconds,
            "SELECT uuid_send(organization_id),uuid_send(event_id),generation,frame
             FROM identity.claim_confirmed_outbox($1::uuid,$2)",None).await
    }

    /// Combined owner-only first-send selection, pinned to the current
    /// checkpoint. A returned claim is not a reservation or send token.
    pub async fn claim_for_first_publication(
        &self,pool:&PgPool,seconds:i32,pin:[&str;3],
    )->Result<Option<ClaimedEvent>,RepositoryError> {
        self.claim_using(pool,seconds,
            "SELECT uuid_send(organization_id),uuid_send(event_id),generation,frame
             FROM identity.claim_unproven_outbox($1::uuid,$2,$3,$4,$5)",Some(pin)).await
    }

    async fn claim_using(
        &self,pool:&PgPool,seconds:i32,statement:&str,pin:Option<[&str;3]>,
    )->Result<Option<ClaimedEvent>,RepositoryError> {
        if !(1..=300).contains(&seconds) {
            return Err(RepositoryError::InvalidArgument);
        }
        let mut tx = pool.begin().await.map_err(|_| RepositoryError::Storage)?;
        let mut query=sqlx::query_as(statement).bind(&self.organization).bind(seconds);
        if let Some(pin)=pin {
            query=query.bind(pin[0]).bind(pin[1]).bind(pin[2]);
        }
        let row: Option<(Vec<u8>, Vec<u8>, i64, Vec<u8>)> = query.fetch_optional(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Storage)?;
        let claim = match row {
            None => None,
            Some((organization, id, generation, frame)) => {
                match self.decode_claim(&organization, &id, generation, &frame) {
                    Ok(claim) => Some(claim),
                    Err(error) => {
                        tx.rollback().await.map_err(|_| RepositoryError::Storage)?;
                        return Err(error);
                    }
                }
            }
        };
        tx.commit().await.map_err(|_| RepositoryError::Storage)?;
        Ok(claim)
    }

    fn decode_claim(
        &self,
        organization: &[u8],
        id: &[u8],
        generation: i64,
        frame: &[u8],
    ) -> Result<ClaimedEvent, RepositoryError> {
        let envelope = EventEnvelope::decode(frame).map_err(|_| RepositoryError::CorruptRecord)?;
        if generation <= 0
            || envelope.scope() != self.scope
            || organization != envelope.scope().organization().as_bytes()
            || id != envelope.id().as_bytes()
            || envelope.encode() != frame
        {
            return Err(RepositoryError::CorruptRecord);
        }
        Ok(ClaimedEvent { envelope, generation })
    }

    pub async fn release(
        &self,
        pool: &PgPool,
        claim: &ClaimedEvent,
        delay: i32,
    ) -> Result<(), RepositoryError> {
        self.check_scope(claim.envelope())?;
        if !(0..=86400).contains(&delay) {
            return Err(RepositoryError::InvalidArgument);
        }
        let changed: bool = sqlx::query_scalar(
            "SELECT identity.release_outbox($1::uuid,$2::uuid,$3,$4)",
        )
        .bind(&self.organization)
        .bind(uuid(claim.envelope.id().as_bytes()))
        .bind(claim.generation)
        .bind(delay)
        .fetch_one(pool)
        .await
        .map_err(|_| RepositoryError::Storage)?;
        require_changed(changed)
    }

    pub async fn complete(
        &self,
        pool: &PgPool,
        claim: &ClaimedEvent,
        receipt: &PublishReceipt,
    ) -> Result<(), RepositoryError> {
        self.check_scope(claim.envelope())?;
        if !receipt.matches_envelope(claim.envelope()) {
            return Err(RepositoryError::ReceiptMismatch);
        }
        let sequence = i64::try_from(receipt.sequence())
            .ok().filter(|value| *value > 0)
            .ok_or(RepositoryError::ReceiptMismatch)?;
        let changed: bool = sqlx::query_scalar(
            "SELECT identity.complete_outbox($1::uuid,$2::uuid,$3,$4)",
        )
        .bind(&self.organization)
        .bind(uuid(claim.envelope.id().as_bytes()))
        .bind(claim.generation)
        .bind(sequence)
        .fetch_one(pool)
        .await
        .map_err(|_| RepositoryError::Storage)?;
        require_changed(changed)
    }

    /// Inspect exact durable completion without claiming or changing a row.
    /// None is not evidence that no broker publication occurred.
    pub async fn inspect_publication(
        &self, pool: &PgPool, event: &EventEnvelope,
    ) -> Result<Option<PublishedOutboxReceipt>, RepositoryError> {
        self.check_scope(event)?;
        let row: Option<(i64, i64)> = sqlx::query_as(
            "SELECT generation,broker_sequence FROM identity.inspect_outbox_publication($1::uuid,$2::uuid,$3)",
        )
        .bind(&self.organization)
        .bind(uuid(event.id().as_bytes()))
        .bind(event.encode())
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            if error.as_database_error().is_some_and(|db| db.is_unique_violation()) {
                RepositoryError::ReceiptMismatch
            } else {
                RepositoryError::Storage
            }
        })?;
        match row {
            None => Ok(None),
            Some((generation, sequence)) if generation>0 && sequence>0 =>
                Ok(Some(PublishedOutboxReceipt { generation, sequence: sequence as u64 })),
            _ => Err(RepositoryError::CorruptRecord),
        }
    }

    fn check_scope(&self, event: &EventEnvelope) -> Result<(), RepositoryError> {
        if event.scope() != self.scope {
            Err(RepositoryError::ScopeMismatch)
        } else {
            Ok(())
        }
    }
}

fn require_changed(changed: bool) -> Result<(), RepositoryError> {
    if changed { Ok(()) } else { Err(RepositoryError::LeaseLost) }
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
