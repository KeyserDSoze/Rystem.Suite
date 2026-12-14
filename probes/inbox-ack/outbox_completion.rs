//! Isolated owner-only bridge. No broker capability or resend path.
use crate::outbox_repository::{ClaimedEvent,OutboxRepository,RepositoryError};
use r_suite_messaging::EventEnvelope;
use sqlx::PgPool;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionCompletionError {
    InvalidReference,
    ScopeMismatch,
    EvidenceConflict,
    NotConfirmed,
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
    if event.scope().application()!=r_suite_messaging::Application::Identity {
        return Err(AdmissionCompletionError::ScopeMismatch);
    }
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

/// Exact database observation, never a capability to publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionReference {
    generation: u64,
    sequence: u64,
    pin: [String;3],
}

impl AdmissionReference {
    pub fn generation(&self)->u64 { self.generation }
    pub fn sequence(&self)->u64 { self.sequence }
    pub fn pin(&self)->[&str;3] { [&self.pin[0],&self.pin[1],&self.pin[2]] }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionEvidence {
    Unproven,
    Pending,
    Cancelled,
    Occupied,
    TerminalOnly,
    Current(AdmissionReference),
    Retired(AdmissionReference),
}

pub async fn inspect_admission_evidence(
    pool: &PgPool, event: &EventEnvelope,
) -> Result<AdmissionEvidence, AdmissionCompletionError> {
    use r_suite_messaging::Application;
    if event.scope().application()!=Application::Identity {
        return Err(AdmissionCompletionError::ScopeMismatch);
    }
    let row: (String,Option<i64>,Option<i64>,Option<String>,Option<String>,Option<String>) =
        sqlx::query_as("SELECT status,admission_generation,source_sequence,events_created,exhaustion_created,consumer_created
            FROM identity.inspect_outbox_admission_evidence($1::uuid,$2::uuid,$3)")
        .bind(uuid(event.scope().organization().as_bytes()))
        .bind(uuid(event.id().as_bytes()))
        .bind(event.encode())
        .fetch_one(pool).await.map_err(storage_error)?;
    match row {
        (status,None,None,None,None,None) => match status.as_str() {
            "unproven"=>Ok(AdmissionEvidence::Unproven),
            "pending"=>Ok(AdmissionEvidence::Pending),
            "cancelled"=>Ok(AdmissionEvidence::Cancelled),
            "occupied"=>Ok(AdmissionEvidence::Occupied),
            "terminal-only"=>Ok(AdmissionEvidence::TerminalOnly),
            _=>Err(AdmissionCompletionError::EvidenceConflict),
        },
        (status,Some(g),Some(s),Some(e),Some(x),Some(c)) if g>0 && s>0 => {
            let reference=AdmissionReference { generation:g as u64,sequence:s as u64,pin:[e,x,c] };
            match status.as_str() {
                "current"=>Ok(AdmissionEvidence::Current(reference)),
                "retired"=>Ok(AdmissionEvidence::Retired(reference)),
                _=>Err(AdmissionCompletionError::EvidenceConflict),
            }
        },
        _=>Err(AdmissionCompletionError::EvidenceConflict),
    }
}

/// Execute exactly one non-sending action using an explicitly observed
/// confirmation. The SQL operation revalidates the reference under lock.
pub async fn complete_discovered_admission(
    pool: &PgPool, claim: &ClaimedEvent, observed: &AdmissionEvidence,
) -> Result<(), AdmissionCompletionError> {
    match observed {
        AdmissionEvidence::Current(reference) =>
            complete_confirmed_admission(pool,claim,reference.generation(),reference.sequence(),reference.pin()).await,
        AdmissionEvidence::Retired(reference) =>
            complete_retired_confirmed_admission(pool,claim,reference.generation(),reference.sequence(),reference.pin()).await,
        AdmissionEvidence::Unproven | AdmissionEvidence::Pending | AdmissionEvidence::Cancelled
            | AdmissionEvidence::Occupied | AdmissionEvidence::TerminalOnly =>
            Err(AdmissionCompletionError::NotConfirmed),
    }
}

/// Outcome of an explicit database-only recovery of a previously claimed
/// event. Non-confirmed observations never authorize an external send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimRecovery {
    Unproven,
    Pending,
    Cancelled,
    Occupied,
    TerminalOnly,
    Completed(OutboxAdmissionReceipt),
    AlreadyCompleted(OutboxAdmissionReceipt),
}

fn require_claim_receipt(
    claim: &ClaimedEvent, receipt: OutboxAdmissionReceipt,
) -> Result<OutboxAdmissionReceipt, AdmissionCompletionError> {
    if u64::try_from(claim.generation()).ok()!=Some(receipt.lease_generation) {
        return Err(AdmissionCompletionError::LeaseLost);
    }
    Ok(receipt)
}

/// Reconcile exactly one claim with durable database evidence. The
/// projection validates the complete attribution and event history, even
/// when recovering after an ambiguous response from a previous completion.
pub async fn recover_claimed_admission(
    pool: &PgPool, claim: &ClaimedEvent,
) -> Result<ClaimRecovery, AdmissionCompletionError> {
    let event=claim.envelope();
    if let Some(receipt)=inspect_admission_completion(pool,event).await? {
        return Ok(ClaimRecovery::AlreadyCompleted(require_claim_receipt(claim,receipt)?));
    }
    let evidence=inspect_admission_evidence(pool,event).await?;
    let reference=match &evidence {
        AdmissionEvidence::Unproven=>return Ok(ClaimRecovery::Unproven),
        AdmissionEvidence::Pending=>return Ok(ClaimRecovery::Pending),
        AdmissionEvidence::Cancelled=>return Ok(ClaimRecovery::Cancelled),
        AdmissionEvidence::Occupied=>return Ok(ClaimRecovery::Occupied),
        AdmissionEvidence::TerminalOnly=>return Ok(ClaimRecovery::TerminalOnly),
        AdmissionEvidence::Current(reference) | AdmissionEvidence::Retired(reference)=>reference,
    };
    let completed=match complete_discovered_admission(pool,claim,&evidence).await {
        Ok(())=>true,
        Err(AdmissionCompletionError::LeaseLost)=>false,
        Err(error)=>return Err(error),
    };
    let receipt=inspect_admission_completion(pool,event).await?
        .ok_or(if completed {AdmissionCompletionError::EvidenceConflict} else {AdmissionCompletionError::LeaseLost})?;
    let receipt=require_claim_receipt(claim,receipt)?;
    if receipt.admission_generation!=reference.generation()
        || receipt.source_sequence!=reference.sequence()
        || receipt.pin.iter().map(String::as_str).ne(reference.pin()) {
        return Err(AdmissionCompletionError::EvidenceConflict);
    }
    if completed { Ok(ClaimRecovery::Completed(receipt)) }
    else { Ok(ClaimRecovery::AlreadyCompleted(receipt)) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryTickError {
    Claim(RepositoryError),
    Admission(AdmissionCompletionError),
}

/// At most one durable confirmation is recovered per call. None means no
/// eligible row was claimed in this observation, not an empty global queue.
pub async fn recover_next_confirmed(
    outbox:&OutboxRepository,pool:&PgPool,seconds:i32,
)->Result<Option<OutboxAdmissionReceipt>,RecoveryTickError> {
    let Some(claim)=outbox.claim_for_recovery(pool,seconds).await.map_err(RecoveryTickError::Claim)?
        else {return Ok(None)};
    match recover_claimed_admission(pool,&claim).await.map_err(RecoveryTickError::Admission)? {
        ClaimRecovery::Completed(receipt) | ClaimRecovery::AlreadyCompleted(receipt)=>Ok(Some(receipt)),
        _=>Err(RecoveryTickError::Admission(AdmissionCompletionError::EvidenceConflict)),
    }
}

/// Trusted candidate-only adapter; capacity comes from the pinned recovery
/// observation. The database atomically validates the live lease and history.
pub(crate) async fn reserve_outbox_admission(
    pool: &PgPool, claim: &ClaimedEvent, cursor: i64,
    capacity: (i64,i64,i64,i64), pin: [&str;3],
) -> Result<u64, AdmissionCompletionError> {
    let event=claim.envelope();
    let (high,count,slots,budget)=capacity;
    let sequence:i64=sqlx::query_scalar("SELECT identity.reserve_outbox_admission(
        $1::uuid,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)")
        .bind(uuid(event.scope().organization().as_bytes()))
        .bind(uuid(event.id().as_bytes())).bind(event.encode()).bind(claim.generation())
        .bind(cursor).bind(high).bind(count).bind(slots).bind(budget)
        .bind(pin[0]).bind(pin[1]).bind(pin[2])
        .fetch_one(pool).await.map_err(storage_error)?;
    u64::try_from(sequence).ok().filter(|n|*n>0)
        .ok_or(AdmissionCompletionError::EvidenceConflict)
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


/// Payload-free diagnostics; an observation is not permission to act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacklogLeaseState { Due, Deferred, Expired, Active }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacklogEvidence { Unproven, Pending, Cancelled, Occupied, TerminalOnly, Current, Retired }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacklogEntry {
    pub event_id: r_suite_messaging::EventId,
    pub generation:u64,
    pub lease_state:BacklogLeaseState,
    pub evidence:BacklogEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacklogCursor {
    scope:r_suite_messaging::EventScope,
    after:r_suite_messaging::EventId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacklogPage {
    entries:Vec<BacklogEntry>,
    continuation:Option<BacklogCursor>,
}

impl BacklogPage {
    pub fn entries(&self)->&[BacklogEntry] { &self.entries }
    pub fn continuation(&self)->Option<&BacklogCursor> { self.continuation.as_ref() }
}

pub async fn inspect_backlog_page(
    outbox:&OutboxRepository,pool:&PgPool,cursor:Option<&BacklogCursor>,limit:i32,
)->Result<BacklogPage,AdmissionCompletionError> {
    let scope=outbox.scope();
    if cursor.is_some_and(|c|c.scope!=scope) {return Err(AdmissionCompletionError::ScopeMismatch)}
    if !(1..=32).contains(&limit) {return Err(AdmissionCompletionError::InvalidReference)}
    let after=cursor.map(|c|uuid(c.after.as_bytes()));
    let rows:Vec<(Vec<u8>,i64,String,String)>=sqlx::query_as(
        "SELECT uuid_send(event_id),generation,lease_state,evidence
         FROM identity.inspect_outbox_backlog_page($1::uuid,$2::uuid,$3) ORDER BY event_id")
        .bind(uuid(scope.organization().as_bytes())).bind(after).bind(limit)
        .fetch_all(pool).await.map_err(storage_error)?;
    let limit=limit as usize;
    if rows.len()>limit+1 {return Err(AdmissionCompletionError::EvidenceConflict)}
    let more=rows.len()>limit;
    let mut previous=cursor.map(|c|*c.after.as_bytes());
    let mut entries=Vec::with_capacity(rows.len().min(limit));
    for (bytes,generation,lease,evidence) in rows {
        let bytes:[u8;16]=bytes.try_into().map_err(|_|AdmissionCompletionError::EvidenceConflict)?;
        if previous.is_some_and(|id|id>=bytes) || generation<0 {
            return Err(AdmissionCompletionError::EvidenceConflict);
        }
        previous=Some(bytes);
        let event_id=r_suite_messaging::EventId::new(bytes).map_err(|_|AdmissionCompletionError::EvidenceConflict)?;
        let lease_state=match lease.as_str() {
            "due"=>BacklogLeaseState::Due,
            "deferred"=>BacklogLeaseState::Deferred,
            "expired" if generation>0=>BacklogLeaseState::Expired,
            "active" if generation>0=>BacklogLeaseState::Active,
            _=>return Err(AdmissionCompletionError::EvidenceConflict),
        };
        let evidence=match evidence.as_str() {
            "unproven"=>BacklogEvidence::Unproven,
            "pending"=>BacklogEvidence::Pending,
            "cancelled"=>BacklogEvidence::Cancelled,
            "occupied"=>BacklogEvidence::Occupied,
            "terminal-only"=>BacklogEvidence::TerminalOnly,
            "current"=>BacklogEvidence::Current,
            "retired"=>BacklogEvidence::Retired,
            _=>return Err(AdmissionCompletionError::EvidenceConflict),
        };
        if entries.len()<limit {
            entries.push(BacklogEntry{event_id,generation:generation as u64,lease_state,evidence});
        }
    }
    let continuation=if more {
        Some(BacklogCursor{scope,after:entries.last().ok_or(AdmissionCompletionError::EvidenceConflict)?.event_id})
    } else {None};
    Ok(BacklogPage{entries,continuation})
}
