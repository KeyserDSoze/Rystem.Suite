//! Isolated owner-only bridge. No broker capability or resend path.
use crate::outbox_repository::ClaimedEvent;
use r_suite_messaging::EventEnvelope;
use sqlx::PgPool;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionCompletionError {
    InvalidReference,
    ScopeMismatch,
    EvidenceConflict,
    LeaseLost,
    Storage,
}

/// Complete a live lease only from exact already committed current-generation
/// admission evidence in the same organization database. The result is not
/// a consumer receipt. This does not claim, release or publish an event.
pub async fn complete_confirmed_admission(
    pool: &PgPool, claim: &ClaimedEvent, generation: u64, sequence: u64, pin: [&str; 3],
) -> Result<(), AdmissionCompletionError> {
    complete_at(pool, claim, generation, sequence, pin, false).await
}

/// Historical evidence must name a fully retired generation explicitly.
pub async fn complete_retired_confirmed_admission(
    pool: &PgPool, claim: &ClaimedEvent, generation: u64, sequence: u64, pin: [&str; 3],
) -> Result<(), AdmissionCompletionError> {
    complete_at(pool, claim, generation, sequence, pin, true).await
}

async fn complete_at(
    pool: &PgPool, claim: &ClaimedEvent, generation: u64, sequence: u64, pin: [&str; 3],
    retired: bool,
) -> Result<(), AdmissionCompletionError> {
    let bounded = |value: u64| i64::try_from(value).ok().filter(|n| *n > 0)
        .ok_or(AdmissionCompletionError::InvalidReference);
    let generation = bounded(generation)?;
    let sequence = bounded(sequence)?;
    let event = claim.envelope();
    let statement = if retired {
        "SELECT identity.complete_outbox_from_retired_admission($1::uuid,$2::uuid,$3,$4,$5,$6,$7,$8,$9)"
    } else {
        "SELECT identity.complete_outbox_from_confirmed_admission($1::uuid,$2::uuid,$3,$4,$5,$6,$7,$8,$9)"
    };
    let changed: bool = sqlx::query_scalar(statement)
    .bind(uuid(event.scope().organization().as_bytes()))
    .bind(uuid(event.id().as_bytes()))
    .bind(event.encode())
    .bind(claim.generation())
    .bind(generation)
    .bind(sequence)
    .bind(pin[0]).bind(pin[1]).bind(pin[2])
    .fetch_one(pool)
    .await
    .map_err(storage_error)?;
    if changed { Ok(()) } else { Err(AdmissionCompletionError::LeaseLost) }
}

/// Read-only projection of the durable attribution, not a publication token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxAdmissionReceipt {
    pub lease_generation: u64,
    pub admission_generation: u64,
    pub source_sequence: u64,
    pub pin: Vec<String>,
}

pub async fn inspect_admission_completion(
    pool: &PgPool, event: &EventEnvelope,
) -> Result<Option<OutboxAdmissionReceipt>, AdmissionCompletionError> {
    let row: Option<(i64,i64,i64,String,String,String)> = sqlx::query_as(
        "SELECT lease_generation,admission_generation,source_sequence,events_created,exhaustion_created,consumer_created
         FROM identity.inspect_outbox_admission_completion($1::uuid,$2::uuid,$3)",
    )
    .bind(uuid(event.scope().organization().as_bytes()))
    .bind(uuid(event.id().as_bytes()))
    .bind(event.encode())
    .fetch_optional(pool)
    .await
    .map_err(storage_error)?;
    match row {
        None => Ok(None),
        Some((lease,generation,sequence,events,exhaustion,durable))
            if lease>0 && generation>0 && sequence>0 =>
            Ok(Some(OutboxAdmissionReceipt {
                lease_generation:lease as u64,
                admission_generation:generation as u64,
                source_sequence:sequence as u64,
                pin:vec![events,exhaustion,durable],
            })),
        _ => Err(AdmissionCompletionError::EvidenceConflict),
    }
}

fn storage_error(error: sqlx::Error) -> AdmissionCompletionError {
    match error.as_database_error().and_then(|db| db.code()).as_deref() {
        Some("55000") | Some("23505") => AdmissionCompletionError::EvidenceConflict,
        Some("23503") => AdmissionCompletionError::ScopeMismatch,
        Some("23514") => AdmissionCompletionError::InvalidReference,
        _ => AdmissionCompletionError::Storage,
    }
}

fn uuid(bytes: &[u8; 16]) -> String {
    let mut value = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) { value.push('-'); }
        write!(&mut value, "{byte:02x}").expect("writing to String cannot fail");
    }
    value
}
