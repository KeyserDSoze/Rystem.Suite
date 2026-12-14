//! Candidate-only scoped SQLx inbox. A committed receipt is not a broker ACK.
use r_suite_messaging::{
    retry::{DeliveryAttempt, FailureAction, FailureKind, QuarantineReason},
    Application, EventEnvelope, EventId, EventKind, EventScope,
};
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
    InvalidTerminalDecision,
    TerminalConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Applied,
    Duplicate,
}

/// Observation of durable state, not an ACK authorization or claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalOutcome {
    Missing,
    Applied,
    Quarantined,
}

/// Durable exhaustion resolution, not broker acknowledgement authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExhaustionResolution {
    AlreadyApplied,
    AlreadyQuarantined,
    Stored,
}

/// Outcome of an atomic terminal decision and advisory cursor commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointResolution {
    Stored,
    AlreadyApplied,
    AlreadyQuarantined,
    Duplicate,
}

/// Whether a committed generation incident was newly inserted or preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncidentDisposition {
    Recorded,
    Existing,
}

/// Fixed incident vocabulary; unknown persisted reasons fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncidentReason {
    Gap,
    Saturated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncidentObservation {
    pub reason: IncidentReason,
    pub observed_cursor: u64,
    pub observed_high: u64,
}

/// Diagnostic database snapshot, not a repair authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentSnapshot {
    pub generation: u64,
    pub current_cursor: u64,
    pub incidents: Vec<IncidentObservation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewDisposition {
    Recorded,
    Duplicate,
}

/// Durable evidence receipt, not a current broker observation or clearance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapReviewReceipt {
    pub generation: u64,
    pub missing_advisory: u64,
    pub advisory_high: u64,
    pub source_high: u64,
    pub observed_high: u64,
    pub outcomes: Vec<TerminalOutcome>,
}

/// Database-only status for the exact current generation. A receipt is
/// not authority to rotate, release admission or access broker state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionStatus {
    Unsealed { generation: u64, cursor: u64 },
    SealedWithoutResolution { generation: u64, cursor: u64 },
    Resolved { generation: u64, cursor: u64, source_high: u64,
        review_id: String, fence_id: String },
}

/// Historical observation only: the named generation is already retired.
/// Never interpret it as the state of the current broker or checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetiredResolution {
    WithoutResolution { generation: u64, cursor: u64 },
    Resolved { generation: u64, cursor: u64, source_high: u64,
        review_id: String, fence_id: String },
}

/// Exact gap-specific seal reference. Neither the fence nor hold UUID
/// establishes an external broker barrier.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct GapSealCommand {
    pub hold:MaintenanceHoldCommand,
    pub review_id:[u8;16],
    pub fence_id:[u8;16],
    pub cursor:u64,
}

/// Explicit attestation for a bounded wholly missing allocated interval.
/// The trusted broker adapter verifies every position and the drain.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct GapRangeSealCommand {
    pub seal:GapSealCommand,
    pub missing_advisory_high:u64,
}

/// Ordered original suffix slots; missing slots carry no source identity.
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum MixedGapSlot {
    Missing,
    Retained { source_sequence:u64, advisory:Vec<u8> },
}

/// A database-only observation; never permission to delete or seal.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum MixedGapProgressState { Held, Sealed, Retired }

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum MixedGapProgressSlot {
    Missing,
    Retained { source_sequence:u64, observed_absent:bool },
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct MixedGapProgress {
    pub generation:u64,
    pub cursor:u64,
    pub high:u64,
    pub source_high:u64,
    pub state:MixedGapProgressState,
    pub slots:Vec<MixedGapProgressSlot>,
}

impl MixedGapProgress {
    pub fn remaining_observations(&self)->usize {
        self.slots.iter().filter(|slot|matches!(slot,MixedGapProgressSlot::Retained{observed_absent:false,..})).count()
    }
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct GapResolutionReceipt {
    pub generation:u64,
    pub cursor:u64,
    pub missing_advisory:u64,
    pub missing_advisory_high:u64,
    pub source_high:u64,
    pub mixed_suffix:bool,
    pub review_id:String,
    pub fence_id:String,
    pub hold_id:String,
}

impl GapResolutionReceipt {
    pub fn matches_command(&self,command:GapSealCommand)->bool {
        self.generation==command.hold.generation && self.cursor==command.cursor
            && self.review_id==uuid(&command.review_id) && self.fence_id==uuid(&command.fence_id)
            && self.hold_id==uuid(&command.hold.hold_id)
    }
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct GapActivationReceipt {
    pub generation:u64,
    pub previous_generation:u64,
    pub cursor:u64,
    pub missing_advisory_high:u64,
    pub review_id:String,
    pub fence_id:String,
    pub hold_id:String,
    pub activated:bool,
}

impl GapActivationReceipt {
    pub fn matches_command(&self,command:GapSealCommand)->bool {
        self.previous_generation==command.hold.generation && self.cursor==command.cursor
            && self.review_id==uuid(&command.review_id) && self.fence_id==uuid(&command.fence_id)
            && self.hold_id==uuid(&command.hold.hold_id)
    }
}

fn gap_command_bounds(command:GapSealCommand)->Result<(i64,i64),InboxError> {
    if command.review_id==[0;16] || command.fence_id==[0;16] || command.hold.hold_id==[0;16]
        || command.hold.generation==0 || command.hold.generation>=i64::MAX as u64
        || command.cursor>=i64::MAX as u64 {
        return Err(InboxError::InvalidTerminalDecision);
    }
    Ok((command.hold.generation as i64,command.cursor as i64))
}

fn gap_range_command_bounds(command:GapRangeSealCommand)->Result<(i64,i64,i64),InboxError> {
    let (generation,cursor)=gap_command_bounds(command.seal)?;
    let high=i64::try_from(command.missing_advisory_high).map_err(|_|InboxError::InvalidTerminalDecision)?;
    if !matches!(high.checked_sub(cursor),Some(2..=32)) {
        return Err(InboxError::InvalidTerminalDecision);
    }
    Ok((generation,cursor,high))
}

/// Explicit trusted-owner attestation. The fence identifier is not a
/// broker lock or proof that producer and consumer operations are stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaturationResolutionCommand {
    pub review_id: [u8;16],
    pub fence_id: [u8;16],
    pub generation: u64,
    pub cursor: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealDisposition {
    Sealed,
    Duplicate,
}

/// Constructed only after a committed resolution transaction. It confers
/// no authority to rotate the broker or reopen producer admission.
pub struct CommittedSealReceipt {
    scope: EventScope,
    consumer: String,
    command: SaturationResolutionCommand,
    disposition: SealDisposition,
}

impl fmt::Debug for CommittedSealReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommittedSealReceipt")
            .field("disposition", &self.disposition).finish_non_exhaustive()
    }
}

impl CommittedSealReceipt {
    pub fn scope(&self) -> EventScope { self.scope }
    pub fn consumer(&self) -> &str { &self.consumer }
    pub fn command(&self) -> SaturationResolutionCommand { self.command }
    pub fn disposition(&self) -> SealDisposition { self.disposition }
}

/// Explicit reviewed rotation reference, not a broker fence.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ReviewedRotation {
    Saturation(SaturationResolutionCommand),
    Gap(GapSealCommand),
    GapRange(GapRangeSealCommand),
}

/// Database-only recovery of the original seal or exact immediate
/// successor. This observation confers no permission to release admission.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum RotationRecoveryStatus { Sealed, RotatedHeld, Activated }

/// Only an exact current boundary, not a seal or rotation authorization.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ReviewedMaintenanceBoundary { Original, Successor }

impl ReviewedRotation {
    pub fn original_boundary(self)->Result<(u64,u64),InboxError> {
        match self {
            Self::Gap(c)=>{gap_command_bounds(c)?; Ok((c.hold.generation,c.cursor))}
            Self::GapRange(c)=>{gap_range_command_bounds(c)?; Ok((c.seal.hold.generation,c.seal.cursor))}
            Self::Saturation(c)=>{
                if c.review_id==[0;16] || c.fence_id==[0;16] || c.generation==0
                    || c.generation>=i64::MAX as u64 || c.cursor>i64::MAX as u64 {
                    return Err(InboxError::InvalidTerminalDecision);
                }
                Ok((c.generation,c.cursor))
            }
        }
    }
}

/// Historical proof of a reviewed rotation and its committed activation.
/// Both named generations are retired; no live authority is conferred.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct HistoricalRotationReceipt {
    pub previous_generation:u64,
    pub generation:u64,
    pub previous_cursor:u64,
}

/// Receipt for a committed rotation, not evidence that an external fence
/// has been released or permission to publish to the new broker topology.
pub struct CommittedRotationReceipt {
    scope: EventScope,
    consumer: String,
    generation: u64,
    pin: [String;3],
}

impl fmt::Debug for CommittedRotationReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommittedRotationReceipt")
            .field("generation", &self.generation).finish_non_exhaustive()
    }
}

impl CommittedRotationReceipt {
    pub fn scope(&self) -> EventScope { self.scope }
    pub fn consumer(&self) -> &str { &self.consumer }
    pub fn generation(&self) -> u64 { self.generation }
    pub fn pin(&self) -> [&str;3] { [&self.pin[0], &self.pin[1], &self.pin[2]] }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationDisposition {
    Activated,
    Duplicate,
}

/// Current-generation activation observation, independent of broker access.
/// A committed audit does not establish or release an external fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationStatus {
    Ordinary { generation: u64 },
    Held { generation: u64, previous_generation: u64, review_id: String, fence_id: String },
    Activated { generation: u64, previous_generation: u64, review_id: String, fence_id: String },
}

/// Exact occupied-sequence cancellation evidence. Not a terminal receipt
/// or authority to discard the original event.
pub struct AdmissionCancellationReceipt {
    generation:u64,
    sequence:u64,
    occupant:EventEnvelope,
}

impl fmt::Debug for AdmissionCancellationReceipt {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {
        f.debug_struct("AdmissionCancellationReceipt").field("generation",&self.generation)
            .field("sequence",&self.sequence).finish_non_exhaustive()
    }
}
impl AdmissionCancellationReceipt {
    pub fn generation(&self)->u64 { self.generation }
    pub fn sequence(&self)->u64 { self.sequence }
    pub fn occupant(&self)->&EventEnvelope { &self.occupant }
}

/// Historical admission evidence for the exact retired generation and frame.
#[derive(Debug)]
pub enum AdmissionFinalization {
    NoReceipt,
    Confirmed,
    Cancelled(AdmissionCancellationReceipt),
}

impl AdmissionFinalization {
    /// Compare exact scoped evidence, including the canonical occupant
    /// frame for a cancellation. A variant name alone is insufficient.
    pub fn same_evidence(&self,other:&Self)->bool {
        match (self,other) {
            (Self::NoReceipt,Self::NoReceipt) | (Self::Confirmed,Self::Confirmed)=>true,
            (Self::Cancelled(a),Self::Cancelled(b))=>a.generation()==b.generation()
                && a.sequence()==b.sequence() && a.occupant().encode()==b.occupant().encode(),
            _=>false,
        }
    }
}

pub type RetiredAdmission = AdmissionFinalization;

/// One pinned database snapshot of the exact intent and its lifecycle.
/// Pending is not permission to send; absent is not proof of no send.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ReplayIntentStatus { Absent, Pending, Confirmed, Cancelled }

/// Durable database blockers observed together for one pinned generation.
/// Clear means only that these database flags were absent in that snapshot.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct AdmissionBlockers {
    pub generation:u64,
    pub cursor:u64,
    pub sealed:bool,
    pub incident_latched:bool,
    pub activation_pending:bool,
    pub maintenance_held:bool,
    pub pending_reservation:bool,
}

impl AdmissionBlockers {
    pub fn is_clear(&self)->bool {
        !(self.sealed || self.incident_latched || self.activation_pending
            || self.maintenance_held || self.pending_reservation)
    }
}

/// Explicit operator admission hold. This identifier is not a broker fence.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct MaintenanceHoldCommand {
    pub hold_id:[u8;16],
    pub generation:u64,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum MaintenanceDisposition { Held, Released, Duplicate }

#[derive(Debug,Clone,PartialEq,Eq)]
pub enum MaintenanceHoldStatus {
    Clear { generation:u64 },
    Held { generation:u64, opened_generation:u64, hold_id:String },
}

/// Receipt for a named maintenance request, not authority to release
/// a different current hold or any external broker barrier.
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum MaintenanceReceipt {
    Absent,
    Open { opened_generation:u64, current_generation:u64 },
    Released { opened_generation:u64, released_generation:u64 },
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineDisposition {
    Stored,
    Duplicate,
}

/// Private committed terminal receipt, not a broker acknowledgement.
pub struct QuarantineReceipt {
    scope: EventScope,
    event_id: EventId,
    consumer: String,
    stream_sequence: u64,
    disposition: QuarantineDisposition,
}

impl fmt::Debug for QuarantineReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuarantineReceipt")
            .field("disposition", &self.disposition).finish_non_exhaustive()
    }
}

impl QuarantineReceipt {
    pub fn scope(&self) -> EventScope { self.scope }
    pub fn event_id(&self) -> EventId { self.event_id }
    pub fn consumer(&self) -> &str { &self.consumer }
    pub fn stream_sequence(&self) -> u64 { self.stream_sequence }
    pub fn disposition(&self) -> QuarantineDisposition { self.disposition }
}

impl InboxRepository {
    pub fn new(scope: EventScope, consumer: &str) -> Result<Self, InboxError> {
        if scope.application() != Application::Identity {
            return Err(InboxError::ScopeMismatch);
        }
        let consumer = EventKind::new(consumer).map_err(|_| InboxError::InvalidConsumer)?;
        Ok(Self { scope, consumer, organization: uuid(scope.organization().as_bytes()) })
    }

    pub fn scope(&self) -> EventScope {
        self.scope
    }

    pub fn consumer(&self) -> &str {
        self.consumer.as_str()
    }

    pub async fn process<F>(
        &self, pool: &PgPool, subject: &str, frame: &[u8], handler: F,
    ) -> Result<CommittedReceipt, InboxError>
    where F: for<'a> FnOnce(&'a mut PgConnection) -> EffectFuture<'a> + Send,
    {
        let event = self.validate_frame(subject, frame)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        let result = async {
            self.verify_marker(&mut tx).await?;
            let status: String = sqlx::query_scalar(
                "SELECT identity.register_inbox($1::uuid,$2,$3::uuid,$4)",
            ).bind(&self.organization).bind(self.consumer.as_str())
                .bind(uuid(event.id().as_bytes())).bind(frame)
                .fetch_one(&mut *tx).await.map_err(registration_error)?;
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

    /// Persist only a policy-approved terminal quarantine. The trusted
    /// caller supplies broker metadata; the transport must bind it to
    /// the actual delivery before it can consume this receipt.
    pub async fn quarantine(
        &self, pool: &PgPool, subject: &str, frame: &[u8],
        stream_sequence: u64, attempt: DeliveryAttempt, failure: FailureKind,
    ) -> Result<QuarantineReceipt, InboxError> {
        let reason = match attempt.on_failure(failure) {
            FailureAction::Quarantine(QuarantineReason::Permanent) => "permanent",
            FailureAction::Quarantine(QuarantineReason::Exhausted) => "exhausted",
            _ => return Err(InboxError::InvalidTerminalDecision),
        };
        let sequence = i64::try_from(stream_sequence).ok().filter(|n| *n > 0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let event = self.validate_frame(subject, frame)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        let result = async {
            self.verify_marker(&mut tx).await?;
            let status: String = sqlx::query_scalar(
                "SELECT identity.register_quarantine($1::uuid,$2,$3::uuid,$4,$5,$6,$7)",
            ).bind(&self.organization).bind(self.consumer.as_str())
                .bind(uuid(event.id().as_bytes())).bind(frame)
                .bind(sequence).bind(attempt.number() as i32).bind(reason)
                .fetch_one(&mut *tx).await.map_err(registration_error)?;
            match status.as_str() {
                "new" => Ok(QuarantineDisposition::Stored),
                "duplicate" => Ok(QuarantineDisposition::Duplicate),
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
        Ok(QuarantineReceipt {
            scope: self.scope,
            event_id: event.id(),
            consumer: self.consumer.as_str().to_owned(),
            stream_sequence,
            disposition,
        })
    }

    /// Observe terminal state under the same key lock as the writers.
    /// Missing is not a reservation: another transaction may act later.
    pub async fn reconcile(
        &self, pool: &PgPool, subject: &str, frame: &[u8], stream_sequence: u64,
    ) -> Result<TerminalOutcome, InboxError> {
        let sequence = i64::try_from(stream_sequence).ok().filter(|n| *n > 0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let event = self.validate_frame(subject, frame)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        let result = async {
            self.verify_marker(&mut tx).await?;
            let status: String = sqlx::query_scalar(
                "SELECT identity.reconcile_inbox($1::uuid,$2,$3::uuid,$4,$5)",
            ).bind(&self.organization).bind(self.consumer.as_str())
                .bind(uuid(event.id().as_bytes())).bind(frame).bind(sequence)
                .fetch_one(&mut *tx).await.map_err(registration_error)?;
            match status.as_str() {
                "missing" => Ok(TerminalOutcome::Missing),
                "applied" => Ok(TerminalOutcome::Applied),
                "quarantined" => Ok(TerminalOutcome::Quarantined),
                _ => Err(InboxError::Storage),
            }
        }.await;
        let outcome = match result {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(|_| InboxError::Storage)?;
                return Err(error);
            }
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(outcome)
    }

    /// Resolve trusted exhausted evidence atomically; never invoke a handler or ACK.
    /// Broker provenance and stream incarnation must be verified by the caller.
    pub async fn resolve_exhausted(
        &self, pool: &PgPool, subject: &str, frame: &[u8], stream_sequence: u64,
    ) -> Result<ExhaustionResolution, InboxError> {
        let sequence = i64::try_from(stream_sequence).ok().filter(|n| *n > 0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let event = self.validate_frame(subject, frame)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        let result = async {
            self.verify_marker(&mut tx).await?;
            let status: String = sqlx::query_scalar(
                "SELECT identity.resolve_exhausted($1::uuid,$2,$3::uuid,$4,$5)",
            ).bind(&self.organization).bind(self.consumer.as_str())
                .bind(uuid(event.id().as_bytes())).bind(frame).bind(sequence)
                .fetch_one(&mut *tx).await.map_err(registration_error)?;
            match status.as_str() {
                "stored" => Ok(ExhaustionResolution::Stored),
                "applied" => Ok(ExhaustionResolution::AlreadyApplied),
                "quarantined" => Ok(ExhaustionResolution::AlreadyQuarantined),
                _ => Err(InboxError::Storage),
            }
        }.await;
        let outcome = match result {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(|_| InboxError::Storage)?;
                return Err(error);
            }
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(outcome)
    }

    /// Observe the next contiguous advisory from an explicitly enrolled
    /// checkpoint. This is not a reservation; resolution rechecks the row.
    pub async fn next_advisory(
        &self, pool: &PgPool, pin: [&str; 3],
    ) -> Result<u64, InboxError> {
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        let result = async {
            self.verify_marker(&mut tx).await?;
            let cursor: Option<i64> = sqlx::query_scalar(
                "SELECT last_advisory FROM identity.recovery_checkpoint
                 WHERE organization_id=$1::uuid AND consumer=$2 AND NOT sealed
                   AND events_created=$3 AND exhaustion_created=$4 AND consumer_created=$5",
            ).bind(&self.organization).bind(self.consumer.as_str())
                .bind(pin[0]).bind(pin[1]).bind(pin[2])
                .fetch_optional(&mut *tx).await.map_err(|_| InboxError::Storage)?;
            let next = cursor.and_then(|n| n.checked_add(1)).filter(|n| *n > 0)
                .ok_or(InboxError::TerminalConflict)?;
            Ok(next as u64)
        }.await;
        let next = match result {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(|_| InboxError::Storage)?;
                return Err(error);
            }
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(next)
    }

    /// Read an active generation and its bounded incident set in one SQL
    /// statement. LEFT JOIN distinguishes enrolled empty from missing scope.
    pub async fn incident_snapshot(&self, pool: &PgPool, pin: [&str; 3])
        -> Result<IncidentSnapshot, InboxError>
    {
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let rows: Vec<(i64, i64, Option<String>, Option<i64>, Option<i64>)> = sqlx::query_as(
            "SELECT c.generation,c.last_advisory,i.reason,i.observed_cursor,i.observed_high
             FROM identity.recovery_checkpoint c
             LEFT JOIN identity.recovery_incident i ON i.organization_id=c.organization_id
               AND i.consumer=c.consumer AND i.generation=c.generation
             WHERE c.organization_id=$1::uuid AND c.consumer=$2 AND NOT c.sealed
               AND c.events_created=$3 AND c.exhaustion_created=$4 AND c.consumer_created=$5
             ORDER BY i.reason LIMIT 3",
        ).bind(&self.organization).bind(self.consumer.as_str())
            .bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_all(&mut *tx).await.map_err(|_| InboxError::Storage)?;
        let first = rows.first().ok_or(InboxError::TerminalConflict)?;
        let (generation, current) = (first.0, first.1);
        if rows.len() > 2 || generation <= 0 || current < 0 {
            return Err(InboxError::Storage);
        }
        let mut incidents = Vec::with_capacity(rows.len());
        let count = rows.len();
        for (g, c, reason, observed, high) in rows {
            if g != generation || c != current {
                return Err(InboxError::Storage);
            }
            let (reason, observed, high) = match (reason.as_deref(), observed, high) {
                (None, None, None) if count == 1 => continue,
                (Some("gap"), Some(o), Some(h)) if h > o => (IncidentReason::Gap, o, h),
                (Some("saturated"), Some(o), Some(h)) if h >= o => (IncidentReason::Saturated, o, h),
                _ => return Err(InboxError::Storage),
            };
            if observed < 0 || observed > current
                || incidents.iter().any(|i: &IncidentObservation| i.reason == reason)
            {
                return Err(InboxError::Storage);
            }
            incidents.push(IncidentObservation {
                reason, observed_cursor: observed as u64, observed_high: high as u64,
            });
        }
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(IncidentSnapshot { generation: generation as u64,
            current_cursor: current as u64, incidents })
    }

    /// Trusted owner has independently verified the exact gap drain and
    /// external barrier. Only the original cursor is sealed.
    pub async fn resolve_gap_and_seal(&self,pool:&PgPool,command:GapSealCommand,pin:[&str;3])
        ->Result<SealDisposition,InboxError>
    {
        let (generation,cursor)=gap_command_bounds(command)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let status:String=sqlx::query_scalar(
            "SELECT identity.resolve_gap_and_seal($1::uuid,$2,$3::uuid,$4::uuid,$5::uuid,$6,$7,$8,$9,$10)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&command.review_id))
            .bind(uuid(&command.fence_id)).bind(uuid(&command.hold.hold_id)).bind(generation).bind(cursor)
            .bind(pin[0]).bind(pin[1]).bind(pin[2]).fetch_one(&mut *tx).await.map_err(registration_error)?;
        let result=match status.as_str() {
            "sealed"=>SealDisposition::Sealed,"duplicate"=>SealDisposition::Duplicate,
            _=>return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(result)
    }

    /// Observe the exact current or explicitly retired original boundary.
    /// No current manifest is distinct from a stale or malformed reference.
    pub async fn inspect_mixed_gap_progress(&self,pool:&PgPool,command:GapRangeSealCommand,
        pin:[&str;3],retired:bool)->Result<Option<MixedGapProgress>,InboxError>
    {
        let (generation,cursor,high)=gap_range_command_bounds(command)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(Option<String>,Option<i64>,Vec<i64>,Vec<bool>)>=sqlx::query_as(
            "WITH evidence AS MATERIALIZED (
                SELECT CASE WHEN $12::boolean OR identity.mixed_gap_manifest_present($1::uuid,$2,$6)
                    THEN identity.inspect_mixed_gap_progress($1::uuid,$2,$3::uuid,$4::uuid,$5::uuid,
                        $6,$7,$8,$9,$10,$11,$12)
                    ELSE NULL::json END AS p
                FROM identity.recovery_checkpoint c
                WHERE c.organization_id=$1::uuid AND c.consumer=$2
                  AND ($12::boolean OR (c.generation=$6 AND c.last_advisory=$7
                      AND c.events_created=$9 AND c.exhaustion_created=$10 AND c.consumer_created=$11))
             )
             SELECT p->>'state',(p->>'source_high')::bigint,
                ARRAY(SELECT value::bigint FROM json_array_elements_text(p->'source_sequences')
                    WITH ORDINALITY AS x(value,n) ORDER BY n),
                ARRAY(SELECT value::boolean FROM json_array_elements_text(p->'observed_absent')
                    WITH ORDINALITY AS x(value,n) ORDER BY n)
             FROM evidence",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&command.seal.review_id))
            .bind(uuid(&command.seal.fence_id)).bind(uuid(&command.seal.hold.hold_id))
            .bind(generation).bind(cursor).bind(high).bind(pin[0]).bind(pin[1]).bind(pin[2]).bind(retired)
            .fetch_optional(&mut *tx).await.map_err(registration_error)?;
        let (phase,source_high,sources,flags)=row.ok_or(InboxError::TerminalConflict)?;
        let result=match (phase,source_high) {
            (None,None) if !retired && sources.is_empty() && flags.is_empty()=>None,
            (Some(phase),Some(source_high))=>{
                let state=match phase.as_str() {
                    "held" if !retired=>MixedGapProgressState::Held,
                    "sealed" if !retired=>MixedGapProgressState::Sealed,
                    "retired" if retired=>MixedGapProgressState::Retired,
                    _=>return Err(InboxError::TerminalConflict),
                };
                if !(1..=32).contains(&source_high) || sources.len() as i64!=high-cursor
                    || flags.len()!=sources.len() || sources.first()!=Some(&0) {
                    return Err(InboxError::TerminalConflict);
                }
                let mut seen=std::collections::BTreeSet::new();
                let mut slots=Vec::with_capacity(sources.len());
                for (source,observed_absent) in sources.into_iter().zip(flags) {
                    match source {
                        0 if !observed_absent=>slots.push(MixedGapProgressSlot::Missing),
                        n if (1..=source_high).contains(&n) && seen.insert(n)
                            && (state==MixedGapProgressState::Held || observed_absent)=>
                            slots.push(MixedGapProgressSlot::Retained{source_sequence:n as u64,observed_absent}),
                        _=>return Err(InboxError::TerminalConflict),
                    }
                }
                if seen.is_empty() { return Err(InboxError::TerminalConflict); }
                Some(MixedGapProgress{generation:generation as u64,cursor:cursor as u64,high:high as u64,
                    source_high:source_high as u64,state,slots})
            }
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(result)
    }

    /// Store the exact original mixed observation under the active hold.
    /// The caller must independently verify original broker bytes and
    /// source frames; the SQL transaction revalidates the terminal review.
    pub async fn record_mixed_gap_manifest(&self,pool:&PgPool,command:GapRangeSealCommand,
        slots:&[MixedGapSlot],pin:[&str;3])->Result<ReviewDisposition,InboxError>
    {
        let (generation,cursor,high)=gap_range_command_bounds(command)?;
        if slots.len() as i64!=high-cursor || !matches!(slots.first(),Some(MixedGapSlot::Missing)) {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let mut sources=Vec::with_capacity(slots.len());
        let mut bodies=Vec::with_capacity(slots.len());
        let mut seen=std::collections::BTreeSet::new();
        for slot in slots {
            match slot {
                MixedGapSlot::Missing=>{ sources.push(0i64); bodies.push(String::new()); }
                MixedGapSlot::Retained{source_sequence,advisory}=>{
                    if !(1..=32).contains(source_sequence) || !seen.insert(*source_sequence)
                        || advisory.is_empty() || advisory.len()>4096 {
                        return Err(InboxError::InvalidTerminalDecision);
                    }
                    sources.push(*source_sequence as i64);
                    let mut hex=String::with_capacity(advisory.len()*2);
                    for byte in advisory { write!(&mut hex,"{byte:02x}").expect("String write"); }
                    bodies.push(hex);
                }
            }
        }
        if seen.is_empty() { return Err(InboxError::InvalidTerminalDecision); }
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let status:String=sqlx::query_scalar(
            "SELECT identity.record_mixed_gap_manifest($1::uuid,$2,$3::uuid,$4::uuid,$5::uuid,$6,$7,$8,$9,$10,$11,$12,$13)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&command.seal.review_id))
            .bind(uuid(&command.seal.fence_id)).bind(uuid(&command.seal.hold.hold_id)).bind(generation)
            .bind(cursor).bind(high).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .bind(&sources).bind(&bodies).fetch_one(&mut *tx).await.map_err(registration_error)?;
        let result=match status.as_str() {
            "recorded"=>ReviewDisposition::Recorded,"duplicate"=>ReviewDisposition::Duplicate,
            _=>return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(result)
    }

    /// Trusted owner explicit all-missing interval seal; caller must have
    /// established fresh broker drain and exact missing-range evidence.
    pub async fn resolve_gap_range_and_seal(&self,pool:&PgPool,command:GapRangeSealCommand,pin:[&str;3])
        ->Result<SealDisposition,InboxError>
    {
        let (generation,cursor,high)=gap_range_command_bounds(command)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let status:String=sqlx::query_scalar(
            "SELECT identity.resolve_gap_range_and_seal($1::uuid,$2,$3::uuid,$4::uuid,$5::uuid,$6,$7,$8,$9,$10,$11)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&command.seal.review_id))
            .bind(uuid(&command.seal.fence_id)).bind(uuid(&command.seal.hold.hold_id)).bind(generation)
            .bind(cursor).bind(high).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        let result=match status.as_str() {
            "sealed"=>SealDisposition::Sealed,"duplicate"=>SealDisposition::Duplicate,
            _=>return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(result)
    }

    /// Exact gap seal observation, including after the incident was removed.
    pub async fn inspect_gap_resolution(&self,pool:&PgPool,pin:[&str;3])
        ->Result<Option<GapResolutionReceipt>,InboxError>
    {
        self.inspect_gap_resolution_at(pool,None,pin).await
    }

    /// Exact retired gap seal. No live broker or new authorization.
    pub async fn inspect_retired_gap_resolution(&self,pool:&PgPool,generation:u64,pin:[&str;3])
        ->Result<Option<GapResolutionReceipt>,InboxError>
    {
        let generation=i64::try_from(generation).ok().filter(|n|*n>0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        self.inspect_gap_resolution_at(pool,Some(generation),pin).await
    }

    async fn inspect_gap_resolution_at(&self,pool:&PgPool,retired:Option<i64>,pin:[&str;3])
        ->Result<Option<GapResolutionReceipt>,InboxError>
    {
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(i64,i64,Option<i64>,Option<i64>,Option<i64>,Option<bool>,Option<String>,Option<String>,Option<String>,bool)>=sqlx::query_as(
            "WITH boundary AS (
                SELECT c.organization_id,c.consumer,c.generation,c.events_created,c.exhaustion_created,
                    c.consumer_created,c.last_advisory,c.admission_floor,c.sealed,
                    c.admission_event IS NULL AS no_pending,c.maintenance_hold_id
                FROM identity.recovery_checkpoint c
                WHERE $6::bigint IS NULL AND c.organization_id=$1::uuid AND c.consumer=$2
                UNION ALL
                SELECT t.organization_id,t.consumer,t.generation,t.events_created,t.exhaustion_created,
                    t.consumer_created,t.last_advisory,t.admission_floor,true,true,NULL::uuid
                FROM identity.recovery_retired t JOIN identity.recovery_checkpoint c
                    ON c.organization_id=t.organization_id AND c.consumer=t.consumer AND c.generation>t.generation
                WHERE t.organization_id=$1::uuid AND t.consumer=$2 AND t.generation=$6
                  AND t.pruned_through=t.last_advisory
                  AND NOT EXISTS (SELECT 1 FROM identity.recovery_journal j
                    WHERE j.organization_id=t.organization_id AND j.consumer=t.consumer AND j.generation=t.generation)
             )
             SELECT b.generation,b.last_advisory,x.missing_advisory,x.missing_advisory_high,x.source_high,x.mixed_suffix,x.review_id::text,
                x.fence_id::text,x.hold_id::text,
                CASE WHEN x.generation IS NULL THEN true ELSE
                    b.sealed AND b.no_pending
                    AND NOT EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=b.organization_id
                      AND i.consumer=b.consumer AND i.generation=b.generation)
                    AND (CASE WHEN $6::bigint IS NULL THEN coalesce(
                        b.maintenance_hold_id=x.hold_id
                        AND identity.maintenance_openings_consistent(b.organization_id,b.consumer,b.maintenance_hold_id)
                        AND identity.gap_resolution_matches(b.organization_id,b.consumer,b.generation,b.last_advisory,
                            b.admission_floor,b.events_created,b.exhaustion_created,b.consumer_created),false)
                      ELSE identity.gap_retired_resolution_matches(b.organization_id,b.consumer,b.generation) END) END
             FROM boundary b
             JOIN r_suite.organization_identity m ON m.singleton AND m.organization_id=b.organization_id
             LEFT JOIN identity.recovery_gap_resolution x ON x.organization_id=b.organization_id
                AND x.consumer=b.consumer AND x.generation=b.generation
             WHERE b.events_created=$3 AND b.exhaustion_created=$4 AND b.consumer_created=$5",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .bind(retired).fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (generation,cursor,missing,high,source,mixed,review,fence,hold,valid)=row.ok_or(InboxError::TerminalConflict)?;
        if generation<=0 || cursor<0 || !valid { return Err(InboxError::TerminalConflict); }
        let result=match (missing,high,source,mixed,review,fence,hold) {
            (None,None,None,None,None,None,None)=>None,
            (Some(missing),Some(high),Some(source),Some(mixed_suffix),Some(review_id),Some(fence_id),Some(hold_id))
                if missing.checked_sub(1)==Some(cursor) && missing>0
                    && high.checked_sub(missing).is_some_and(|n|(0..=31).contains(&n))
                    && (1..=32).contains(&source)=>
                Some(GapResolutionReceipt { generation:generation as u64,cursor:cursor as u64,
                    missing_advisory:missing as u64,missing_advisory_high:high as u64,
                    source_high:source as u64,mixed_suffix,review_id,fence_id,hold_id }),
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(result)
    }

    /// Select only the original boundary or its exact immediate current
    /// successor. Never infer a new pin from discovery or fall back on
    /// errors from another scoped query. No mutation or audit authority.
    pub async fn inspect_reviewed_maintenance_boundary(&self,pool:&PgPool,command:ReviewedRotation,
        old:[&str;3],fresh:Option<[&str;3]>)->Result<ReviewedMaintenanceBoundary,InboxError>
    {
        let (generation,cursor)=command.original_boundary()?;
        let valid_pin=|pin:[&str;3]| pin.iter().all(|v|(20..=64).contains(&v.len())
            && v.is_ascii() && v.ends_with('Z') && v.contains('T'));
        if !valid_pin(old) || fresh.is_some_and(|pin|!valid_pin(pin)
            || old.iter().zip(pin.iter()).any(|(a,b)|a==b)) {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let status:Option<String>=sqlx::query_scalar(
            "SELECT CASE
                WHEN c.generation=$3 AND c.last_advisory=$4 AND c.events_created=$5
                    AND c.exhaustion_created=$6 AND c.consumer_created=$7 THEN 'original'
                WHEN c.generation=$3+1 AND c.events_created=$8 AND c.exhaustion_created=$9
                    AND c.consumer_created=$10 THEN 'successor'
                ELSE 'conflict' END
             FROM identity.recovery_checkpoint c
             WHERE c.organization_id=$1::uuid AND c.consumer=$2
               AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id)
               AND identity.replay_intents_consistent(c.organization_id,c.consumer,c.generation)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(generation as i64).bind(cursor as i64)
            .bind(old[0]).bind(old[1]).bind(old[2])
            .bind(fresh.map(|p|p[0])).bind(fresh.map(|p|p[1])).bind(fresh.map(|p|p[2]))
            .fetch_optional(&mut *tx).await.map_err(registration_error)?;
        let result=match status.as_deref() {
            Some("original")=>ReviewedMaintenanceBoundary::Original,
            Some("successor")=>ReviewedMaintenanceBoundary::Successor,
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(result)
    }

    /// One pinned database snapshot, independent of broker availability.
    /// No historical successor is substituted for the current generation.
    pub async fn inspect_reviewed_rotation(&self,pool:&PgPool,command:ReviewedRotation,
        old:[&str;3],fresh:[&str;3])->Result<RotationRecoveryStatus,InboxError>
    {
        self.inspect_reviewed_rotation_at(pool,command,old,fresh,false).await
    }

    /// The successor must itself be retired; an active successor belongs
    /// only to the current recovery projection.
    pub async fn inspect_retired_reviewed_rotation(&self,pool:&PgPool,command:ReviewedRotation,
        old:[&str;3],fresh:[&str;3])->Result<HistoricalRotationReceipt,InboxError>
    {
        if self.inspect_reviewed_rotation_at(pool,command,old,fresh,true).await?!=RotationRecoveryStatus::Activated {
            return Err(InboxError::TerminalConflict);
        }
        let (previous_generation,previous_cursor)=match command {
            ReviewedRotation::Saturation(c)=>(c.generation,c.cursor),
            ReviewedRotation::Gap(c)=>(c.hold.generation,c.cursor),
            ReviewedRotation::GapRange(c)=>(c.seal.hold.generation,c.seal.cursor),
        };
        Ok(HistoricalRotationReceipt { previous_generation,generation:previous_generation+1,previous_cursor })
    }

    async fn inspect_reviewed_rotation_at(&self,pool:&PgPool,command:ReviewedRotation,
        old:[&str;3],fresh:[&str;3],retired:bool)->Result<RotationRecoveryStatus,InboxError>
    {
        let (generation,cursor,review,fence,hold,high)=match command {
            ReviewedRotation::Gap(command)=>{
                let (generation,cursor)=gap_command_bounds(command)?;
                (generation,cursor,command.review_id,command.fence_id,Some(uuid(&command.hold.hold_id)),None)
            }
            ReviewedRotation::GapRange(command)=>{
                let (generation,cursor,high)=gap_range_command_bounds(command)?;
                (generation,cursor,command.seal.review_id,command.seal.fence_id,Some(uuid(&command.seal.hold.hold_id)),Some(high))
            }
            ReviewedRotation::Saturation(command)=>{
                if command.review_id==[0;16] || command.fence_id==[0;16] || command.generation==0
                    || command.generation>=i64::MAX as u64 || command.cursor>i64::MAX as u64 {
                    return Err(InboxError::InvalidTerminalDecision);
                }
                (command.generation as i64,command.cursor as i64,command.review_id,command.fence_id,None,None)
            }
        };
        if old.iter().zip(fresh.iter()).any(|(a,b)|a==b)
            || old.iter().chain(fresh.iter()).any(|value|!(20..=64).contains(&value.len())
                || !value.is_ascii() || !value.ends_with('Z') || !value.contains('T')) {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let query=if retired {
            "SELECT identity.inspect_retired_reviewed_rotation($1::uuid,$2,$3,$4,$5::uuid,$6::uuid,$7::uuid,
                $8,$9,$10,$11,$12,$13,$14)"
        } else {
            "SELECT identity.inspect_reviewed_rotation($1::uuid,$2,$3,$4,$5::uuid,$6::uuid,$7::uuid,
                $8,$9,$10,$11,$12,$13,$14)"
        };
        let status:String=sqlx::query_scalar(query).bind(&self.organization).bind(self.consumer.as_str()).bind(generation).bind(cursor)
            .bind(uuid(&review)).bind(uuid(&fence)).bind(hold).bind(old[0]).bind(old[1]).bind(old[2])
            .bind(fresh[0]).bind(fresh[1]).bind(fresh[2]).bind(high)
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        let result=match status.as_str() {
            "sealed"=>RotationRecoveryStatus::Sealed,
            "rotated_held"=>RotationRecoveryStatus::RotatedHeld,
            "activated"=>RotationRecoveryStatus::Activated,
            _=>return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(result)
    }

    /// Caller independently checks a fresh empty broker while keeping the
    /// same hold. The row lock binds the exact gap receipt before rotation.
    pub async fn rotate_gap_generation(&self,pool:&PgPool,command:GapSealCommand,old:[&str;3],fresh:[&str;3])
        ->Result<CommittedRotationReceipt,InboxError>
    {
        let (_,cursor)=gap_command_bounds(command)?;
        self.rotate_gap_interval(pool,command,cursor+1,old,fresh).await
    }

    pub async fn rotate_gap_range_generation(&self,pool:&PgPool,command:GapRangeSealCommand,old:[&str;3],fresh:[&str;3])
        ->Result<CommittedRotationReceipt,InboxError>
    {
        let (_,_,high)=gap_range_command_bounds(command)?;
        self.rotate_gap_interval(pool,command.seal,high,old,fresh).await
    }

    async fn rotate_gap_interval(&self,pool:&PgPool,command:GapSealCommand,high:i64,old:[&str;3],fresh:[&str;3])
        ->Result<CommittedRotationReceipt,InboxError>
    {
        let (generation,cursor)=gap_command_bounds(command)?;
        if old.iter().zip(fresh.iter()).any(|(a,b)|a==b)
            || fresh.iter().any(|value|!(20..=64).contains(&value.len())
                || !value.is_ascii() || !value.ends_with('Z') || !value.contains('T')) {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(String,String,String,i64)>=sqlx::query_as(
            "SELECT x.review_id::text,x.fence_id::text,x.hold_id::text,x.missing_advisory_high FROM identity.recovery_checkpoint c
             JOIN identity.recovery_gap_resolution x ON x.organization_id=c.organization_id
                AND x.consumer=c.consumer AND x.generation=c.generation
             WHERE c.organization_id=$1::uuid AND c.consumer=$2 AND c.sealed
                AND c.generation=$3 AND c.last_advisory=$4
                AND c.events_created=$5 AND c.exhaustion_created=$6 AND c.consumer_created=$7
                AND c.maintenance_hold_id=x.hold_id
                AND identity.gap_resolution_matches(c.organization_id,c.consumer,c.generation,c.last_advisory,
                    c.admission_floor,c.events_created,c.exhaustion_created,c.consumer_created)
             FOR UPDATE OF c",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(generation).bind(cursor)
            .bind(old[0]).bind(old[1]).bind(old[2]).fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (review,fence,hold,stored_high)=row.ok_or(InboxError::TerminalConflict)?;
        if review!=uuid(&command.review_id) || fence!=uuid(&command.fence_id) || hold!=uuid(&command.hold.hold_id)
            || stored_high!=high {
            return Err(InboxError::Collision);
        }
        let status:String=sqlx::query_scalar(
            "SELECT identity.rotate_recovery_checkpoint($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(cursor)
            .bind(old[0]).bind(old[1]).bind(old[2]).bind(fresh[0]).bind(fresh[1]).bind(fresh[2])
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        if status!="rotated" { return Err(InboxError::Storage); }
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(CommittedRotationReceipt { scope:self.scope,consumer:self.consumer.as_str().to_owned(),
            generation:command.hold.generation+1,pin:[fresh[0].to_owned(),fresh[1].to_owned(),fresh[2].to_owned()] })
    }

    /// Explicit gap activation with the same prior review, fence and hold.
    pub async fn activate_gap_generation(&self,pool:&PgPool,command:GapSealCommand,fresh:[&str;3])
        ->Result<ActivationDisposition,InboxError>
    {
        self.activate_gap_interval(pool,command,None,fresh).await
    }

    pub async fn activate_gap_range_generation(&self,pool:&PgPool,command:GapRangeSealCommand,fresh:[&str;3])
        ->Result<ActivationDisposition,InboxError>
    {
        let (_,_,high)=gap_range_command_bounds(command)?;
        self.activate_gap_interval(pool,command.seal,Some(high),fresh).await
    }

    async fn activate_gap_interval(&self,pool:&PgPool,command:GapSealCommand,high:Option<i64>,fresh:[&str;3])
        ->Result<ActivationDisposition,InboxError>
    {
        let (generation,cursor)=gap_command_bounds(command)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let status:String=sqlx::query_scalar(
            "SELECT identity.activate_gap_generation($1::uuid,$2,$3::uuid,$4::uuid,$5::uuid,$6,$7,$8,$9,$10,$11)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&command.review_id))
            .bind(uuid(&command.fence_id)).bind(uuid(&command.hold.hold_id)).bind(generation).bind(cursor)
            .bind(fresh[0]).bind(fresh[1]).bind(fresh[2]).bind(high).fetch_one(&mut *tx).await.map_err(registration_error)?;
        let disposition=match status.as_str() {
            "activated"=>ActivationDisposition::Activated,"duplicate"=>ActivationDisposition::Duplicate,
            _=>return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(disposition)
    }

    /// Database-only observation after gap rotation, including after release.
    pub async fn inspect_gap_activation(&self,pool:&PgPool,pin:[&str;3])
        ->Result<Option<GapActivationReceipt>,InboxError>
    {
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(i64,Option<i64>,Option<i64>,Option<i64>,Option<String>,Option<String>,Option<String>,bool,bool,bool)>=sqlx::query_as(
            "SELECT c.generation,x.generation,x.final_cursor,x.missing_advisory_high,x.review_id::text,x.fence_id::text,x.hold_id::text,
                a.generation IS NOT NULL,identity.gap_activation_matches(c.organization_id,c.consumer,c.generation),
                CASE WHEN x.generation IS NULL THEN true ELSE coalesce(
                    t.pruned_through=t.last_advisory
                    AND t.events_created<>c.events_created AND t.exhaustion_created<>c.exhaustion_created
                    AND t.consumer_created<>c.consumer_created
                    AND identity.gap_retired_resolution_matches(t.organization_id,t.consumer,t.generation)
                    AND (a.generation IS NOT NULL OR (NOT c.sealed AND c.maintenance_hold_id=x.hold_id
                        AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id))),false) END
             FROM identity.recovery_checkpoint c
             JOIN r_suite.organization_identity m ON m.singleton AND m.organization_id=c.organization_id
             LEFT JOIN identity.recovery_gap_resolution x ON x.organization_id=c.organization_id
                AND x.consumer=c.consumer AND x.generation=c.generation-1
             LEFT JOIN identity.recovery_retired t ON t.organization_id=x.organization_id
                AND t.consumer=x.consumer AND t.generation=x.generation
             LEFT JOIN identity.recovery_gap_activation a ON a.organization_id=c.organization_id
                AND a.consumer=c.consumer AND a.generation=c.generation
             WHERE c.organization_id=$1::uuid AND c.consumer=$2
                AND c.events_created=$3 AND c.exhaustion_created=$4 AND c.consumer_created=$5",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (generation,previous,cursor,high,review,fence,hold,present,activated,valid)=row.ok_or(InboxError::TerminalConflict)?;
        if generation<=0 || !valid || present!=activated { return Err(InboxError::TerminalConflict); }
        let result=match (previous,cursor,high,review,fence,hold) {
            (None,None,None,None,None,None) if !present=>None,
            (Some(previous),Some(cursor),Some(high),Some(review_id),Some(fence_id),Some(hold_id))
                if previous>0 && previous==generation-1 && cursor>=0
                    && matches!(high.checked_sub(cursor),Some(1..=32))=>
                Some(GapActivationReceipt { generation:generation as u64,previous_generation:previous as u64,
                    cursor:cursor as u64,missing_advisory_high:high as u64,review_id,fence_id,hold_id,activated }),
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(result)
    }

    /// Trusted owner must independently fence broker activity and revalidate
    /// current retained evidence and drain. The SQL transaction verifies
    /// the durable review and atomically resolves and seals the generation.
    /// On an uncertain commit, inspect_resolution rather than auto-retry.
    pub async fn resolve_saturation_and_seal(&self, pool: &PgPool,
        command: SaturationResolutionCommand, pin: [&str;3])
        -> Result<CommittedSealReceipt, InboxError>
    {
        if command.review_id == [0;16] || command.fence_id == [0;16]
            || command.generation == 0
        {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let generation = i64::try_from(command.generation).map_err(|_| InboxError::InvalidTerminalDecision)?;
        let cursor = i64::try_from(command.cursor).map_err(|_| InboxError::InvalidTerminalDecision)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        let result = async {
            self.verify_marker(&mut tx).await?;
            let status: String = sqlx::query_scalar(
                "SELECT identity.resolve_saturation_and_seal($1::uuid,$2,$3::uuid,$4::uuid,$5,$6,$7,$8,$9)",
            ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&command.review_id))
                .bind(uuid(&command.fence_id)).bind(generation).bind(cursor)
                .bind(pin[0]).bind(pin[1]).bind(pin[2])
                .fetch_one(&mut *tx).await.map_err(registration_error)?;
            match status.as_str() {
                "sealed" => Ok(SealDisposition::Sealed),
                "duplicate" => Ok(SealDisposition::Duplicate),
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
        Ok(CommittedSealReceipt {
            scope: self.scope, consumer: self.consumer.as_str().to_owned(), command, disposition,
        })
    }

    /// Trusted operator has independently replaced and checked the broker
    /// under the same external maintenance fence. No automatic retry.
    pub async fn rotate_resolved_generation(&self, pool: &PgPool,
        command: SaturationResolutionCommand, old: [&str;3], fresh: [&str;3])
        -> Result<CommittedRotationReceipt, InboxError>
    {
        if command.review_id == [0;16] || command.fence_id == [0;16]
            || command.generation == 0 || command.generation >= i64::MAX as u64
            || old.iter().zip(fresh.iter()).any(|(a,b)| a == b)
            || fresh.iter().any(|value| !(20..=64).contains(&value.len())
                || !value.is_ascii() || !value.ends_with('Z') || !value.contains('T'))
        {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let cursor = i64::try_from(command.cursor).map_err(|_| InboxError::InvalidTerminalDecision)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        let result = async {
            self.verify_marker(&mut tx).await?;
            // Pin and lock the exact audited seal, not merely a sealed flag.
            let row: Option<(String, String)> = sqlx::query_as(
                "SELECT x.review_id::text,x.fence_id::text FROM identity.recovery_checkpoint c
                 JOIN identity.recovery_resolution x ON x.organization_id=c.organization_id
                   AND x.consumer=c.consumer AND x.generation=c.generation
                 JOIN identity.recovery_review r ON r.organization_id=x.organization_id
                   AND r.consumer=x.consumer AND r.review_id=x.review_id
                 WHERE c.organization_id=$1::uuid AND c.consumer=$2 AND c.sealed
                   AND c.generation=$3 AND c.last_advisory=$4 AND x.final_cursor=$4
                   AND c.events_created=$5 AND c.exhaustion_created=$6 AND c.consumer_created=$7
                   AND r.generation=c.generation AND r.review_cursor=c.last_advisory
                   AND r.events_created=c.events_created AND r.exhaustion_created=c.exhaustion_created
                   AND r.consumer_created=c.consumer_created AND r.source_high>=c.admission_floor
                 FOR UPDATE OF c",
            ).bind(&self.organization).bind(self.consumer.as_str()).bind(command.generation as i64)
                .bind(cursor).bind(old[0]).bind(old[1]).bind(old[2])
                .fetch_optional(&mut *tx).await.map_err(|_| InboxError::Storage)?;
            let (review, fence) = row.ok_or(InboxError::TerminalConflict)?;
            if review != uuid(&command.review_id) || fence != uuid(&command.fence_id) {
                return Err(InboxError::Collision);
            }
            let status: String = sqlx::query_scalar(
                "SELECT identity.rotate_recovery_checkpoint($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9)",
            ).bind(&self.organization).bind(self.consumer.as_str()).bind(cursor)
                .bind(old[0]).bind(old[1]).bind(old[2]).bind(fresh[0]).bind(fresh[1]).bind(fresh[2])
                .fetch_one(&mut *tx).await.map_err(registration_error)?;
            if status != "rotated" { return Err(InboxError::Storage); }
            Ok(())
        }.await;
        if let Err(error) = result {
            tx.rollback().await.map_err(|_| InboxError::Storage)?;
            return Err(error);
        }
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(CommittedRotationReceipt {
            scope: self.scope, consumer: self.consumer.as_str().to_owned(),
            generation: command.generation + 1,
            pin: [fresh[0].to_owned(), fresh[1].to_owned(), fresh[2].to_owned()],
        })
    }

    /// Inspect exact activation evidence even after publication has resumed.
    /// No implicit mutation or broker emptiness requirement on this read.
    pub async fn inspect_activation(&self, pool: &PgPool, pin: [&str;3])
        -> Result<ActivationStatus, InboxError>
    {
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row: Option<(i64, bool, Option<i64>, Option<String>, Option<String>, bool, bool, bool)> =
            sqlx::query_as(
                "SELECT c.generation,c.sealed,x.generation,x.review_id::text,x.fence_id::text,
                    coalesce(t.last_advisory=x.final_cursor AND t.pruned_through=t.last_advisory
                      AND r.generation=t.generation AND r.review_cursor=t.last_advisory
                      AND r.events_created=t.events_created AND r.exhaustion_created=t.exhaustion_created
                      AND r.consumer_created=t.consumer_created
                      AND t.events_created<>c.events_created AND t.exhaustion_created<>c.exhaustion_created
                      AND t.consumer_created<>c.consumer_created
                      AND x.review_id<>'00000000-0000-0000-0000-000000000000'::uuid
                      AND x.fence_id<>'00000000-0000-0000-0000-000000000000'::uuid
                      AND identity.saturation_retired_resolution_matches(t.organization_id,t.consumer,t.generation),false),
                    a.generation IS NOT NULL,
                    coalesce(a.previous_generation=x.generation AND a.review_id=x.review_id
                      AND a.fence_id=x.fence_id AND a.events_created=c.events_created
                      AND a.exhaustion_created=c.exhaustion_created AND a.consumer_created=c.consumer_created
                      AND identity.saturation_activation_matches(c.organization_id,c.consumer,c.generation),false)
                 FROM identity.recovery_checkpoint c
                 LEFT JOIN identity.recovery_resolution x ON x.organization_id=c.organization_id
                   AND x.consumer=c.consumer AND x.generation=c.generation-1
                 LEFT JOIN identity.recovery_retired t ON t.organization_id=x.organization_id
                   AND t.consumer=x.consumer AND t.generation=x.generation
                 LEFT JOIN identity.recovery_review r ON r.organization_id=x.organization_id
                   AND r.consumer=x.consumer AND r.review_id=x.review_id
                 LEFT JOIN identity.recovery_activation a ON a.organization_id=c.organization_id
                   AND a.consumer=c.consumer AND a.generation=c.generation
                 WHERE c.organization_id=$1::uuid AND c.consumer=$2
                   AND c.events_created=$3 AND c.exhaustion_created=$4 AND c.consumer_created=$5
                   AND NOT EXISTS (SELECT 1 FROM identity.recovery_gap_resolution g
                       WHERE g.organization_id=c.organization_id AND g.consumer=c.consumer AND g.generation=c.generation-1)",
            ).bind(&self.organization).bind(self.consumer.as_str()).bind(pin[0]).bind(pin[1]).bind(pin[2])
                .fetch_optional(&mut *tx).await.map_err(|_| InboxError::Storage)?;
        let (generation,sealed,previous,review,fence,valid,present,matches) =
            row.ok_or(InboxError::TerminalConflict)?;
        if generation <= 0 { return Err(InboxError::TerminalConflict); }
        let status = match (previous,review,fence,present,matches) {
            (None,None,None,false,false) => ActivationStatus::Ordinary { generation: generation as u64 },
            (Some(previous),Some(review_id),Some(fence_id),false,false)
                if valid && !sealed && previous > 0 && previous == generation-1 =>
                ActivationStatus::Held { generation: generation as u64, previous_generation: previous as u64,
                    review_id, fence_id },
            (Some(previous),Some(review_id),Some(fence_id),true,true)
                if valid && previous > 0 && previous == generation-1 =>
                ActivationStatus::Activated { generation: generation as u64, previous_generation: previous as u64,
                    review_id, fence_id },
            _ => return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(status)
    }

    /// One pinned database snapshot, including sealed generations.
    /// No broker observation, reservation, mutation or release authority.
    pub async fn inspect_admission_blockers(&self,pool:&PgPool,pin:[&str;3])
        ->Result<AdmissionBlockers,InboxError>
    {
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(i64,i64,bool,bool,bool,bool,bool)>=sqlx::query_as(
            "SELECT c.generation,c.last_advisory,c.sealed,
                (EXISTS (SELECT 1 FROM identity.recovery_incident i
                    WHERE i.organization_id=c.organization_id AND i.consumer=c.consumer AND i.generation=c.generation)
                    OR identity.mixed_gap_manifest_present(c.organization_id,c.consumer,c.generation)),
                identity.recovery_activation_pending(c.organization_id,c.consumer,c.generation),
                c.maintenance_hold_id IS NOT NULL,c.admission_event IS NOT NULL
             FROM identity.recovery_checkpoint c
             JOIN r_suite.organization_identity m ON m.singleton AND m.organization_id=c.organization_id
             WHERE c.organization_id=$1::uuid AND c.consumer=$2
                AND c.events_created=$3 AND c.exhaustion_created=$4 AND c.consumer_created=$5
                AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id)
                AND identity.replay_intents_consistent(c.organization_id,c.consumer,c.generation)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (generation,cursor,sealed,incident_latched,activation_pending,maintenance_held,pending_reservation)=
            row.ok_or(InboxError::TerminalConflict)?;
        if generation<=0 || cursor<0 { return Err(InboxError::TerminalConflict); }
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(AdmissionBlockers { generation:generation as u64,cursor:cursor as u64,sealed,
            incident_latched,activation_pending,maintenance_held,pending_reservation })
    }

    /// Database-only reconciliation of an explicit hold reference. Both
    /// opening and release must match their current or retired boundaries.
    pub async fn inspect_maintenance_receipt(&self,pool:&PgPool,hold_id:[u8;16],pin:[&str;3])
        ->Result<MaintenanceReceipt,InboxError>
    {
        if hold_id==[0;16] { return Err(InboxError::InvalidTerminalDecision); }
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(i64,Option<i64>,Option<i64>,bool,bool,bool)>=sqlx::query_as(
            "SELECT c.generation,h.generation,r.generation,
                coalesce(c.maintenance_hold_id=$6::uuid,false),
                CASE WHEN h.hold_id IS NULL THEN true ELSE coalesce(
                    h.generation>0 AND h.generation<=c.generation AND (
                      (h.generation=c.generation AND h.events_created=c.events_created
                        AND h.exhaustion_created=c.exhaustion_created AND h.consumer_created=c.consumer_created)
                      OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                        WHERE t.organization_id=c.organization_id AND t.consumer=c.consumer
                          AND t.generation=h.generation AND t.generation<c.generation
                          AND t.events_created=h.events_created AND t.exhaustion_created=h.exhaustion_created
                          AND t.consumer_created=h.consumer_created AND t.pruned_through=t.last_advisory)
                    ),false) END,
                CASE WHEN r.hold_id IS NULL THEN true ELSE coalesce(
                    r.generation>=h.generation AND r.generation<=c.generation AND (
                      (r.generation=c.generation AND r.events_created=c.events_created
                        AND r.exhaustion_created=c.exhaustion_created AND r.consumer_created=c.consumer_created)
                      OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                        WHERE t.organization_id=c.organization_id AND t.consumer=c.consumer
                          AND t.generation=r.generation AND t.generation<c.generation
                          AND t.events_created=r.events_created AND t.exhaustion_created=r.exhaustion_created
                          AND t.consumer_created=r.consumer_created AND t.pruned_through=t.last_advisory)
                    ),false) END
             FROM identity.recovery_checkpoint c
             LEFT JOIN identity.maintenance_hold h ON h.organization_id=c.organization_id
                AND h.consumer=c.consumer AND h.hold_id=$6::uuid
             LEFT JOIN identity.maintenance_release r ON r.organization_id=c.organization_id
                AND r.consumer=c.consumer AND r.hold_id=$6::uuid
             WHERE c.organization_id=$1::uuid AND c.consumer=$2
                AND c.events_created=$3 AND c.exhaustion_created=$4 AND c.consumer_created=$5
                AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .bind(uuid(&hold_id)).fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (generation,opened,released,active,opening_valid,release_valid)=row.ok_or(InboxError::TerminalConflict)?;
        if generation<=0 || !opening_valid || !release_valid { return Err(InboxError::TerminalConflict); }
        let result=match (opened,released,active) {
            (None,None,false)=>MaintenanceReceipt::Absent,
            (Some(opened),None,true) if opened>0 && opened<=generation =>
                MaintenanceReceipt::Open{opened_generation:opened as u64,current_generation:generation as u64},
            (Some(opened),Some(released),false) if opened>0 && released>=opened && released<=generation =>
                MaintenanceReceipt::Released{opened_generation:opened as u64,released_generation:released as u64},
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(result)
    }

    /// Observe the exact current pinned hold, including a sealed generation.
    /// Clear is not proof of permission to admit or of external fence release.
    pub async fn inspect_maintenance_hold(&self,pool:&PgPool,pin:[&str;3])
        -> Result<MaintenanceHoldStatus,InboxError>
    {
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(i64,Option<String>,Option<i64>,bool)>=sqlx::query_as(
            "SELECT c.generation,c.maintenance_hold_id::text,h.generation,
                CASE WHEN c.maintenance_hold_id IS NULL THEN true ELSE coalesce(
                    h.generation>0 AND h.generation<=c.generation
                    AND r.hold_id IS NULL AND (
                        (h.generation=c.generation AND h.events_created=c.events_created
                          AND h.exhaustion_created=c.exhaustion_created AND h.consumer_created=c.consumer_created)
                        OR (h.generation<c.generation AND EXISTS (
                          SELECT 1 FROM identity.recovery_retired t WHERE t.organization_id=c.organization_id
                            AND t.consumer=c.consumer AND t.generation=h.generation
                            AND t.events_created=h.events_created AND t.exhaustion_created=h.exhaustion_created
                            AND t.consumer_created=h.consumer_created AND t.pruned_through=t.last_advisory))
                    ),false) END
             FROM identity.recovery_checkpoint c
             LEFT JOIN identity.maintenance_hold h ON h.organization_id=c.organization_id
                AND h.consumer=c.consumer AND h.hold_id=c.maintenance_hold_id
             LEFT JOIN identity.maintenance_release r ON r.organization_id=h.organization_id
                AND r.consumer=h.consumer AND r.hold_id=h.hold_id
             WHERE c.organization_id=$1::uuid AND c.consumer=$2
                AND c.events_created=$3 AND c.exhaustion_created=$4 AND c.consumer_created=$5
                AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (generation,id,opened,valid)=row.ok_or(InboxError::TerminalConflict)?;
        if generation<=0 || !valid { return Err(InboxError::TerminalConflict); }
        let status=match (id,opened) {
            (None,None)=>MaintenanceHoldStatus::Clear{generation:generation as u64},
            (Some(hold_id),Some(opened)) if opened>0 && opened<=generation =>
                MaintenanceHoldStatus::Held{generation:generation as u64,opened_generation:opened as u64,hold_id},
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(status)
    }

    pub async fn open_maintenance_hold(&self,pool:&PgPool,command:MaintenanceHoldCommand,pin:[&str;3])
        ->Result<MaintenanceDisposition,InboxError>
    {
        self.change_maintenance_hold(pool,command,pin,false).await
    }

    /// Trusted owner must independently maintain the external barrier.
    pub async fn release_maintenance_hold(&self,pool:&PgPool,command:MaintenanceHoldCommand,pin:[&str;3])
        ->Result<MaintenanceDisposition,InboxError>
    {
        self.change_maintenance_hold(pool,command,pin,true).await
    }

    async fn change_maintenance_hold(&self,pool:&PgPool,command:MaintenanceHoldCommand,pin:[&str;3],release:bool)
        ->Result<MaintenanceDisposition,InboxError>
    {
        if command.hold_id==[0;16] { return Err(InboxError::InvalidTerminalDecision); }
        let generation=i64::try_from(command.generation).ok().filter(|n|*n>0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        let result=async {
            self.verify_marker(&mut tx).await?;
            let sql=if release {
                "SELECT identity.release_maintenance_hold($1::uuid,$2,$3::uuid,$4,$5,$6,$7)"
            } else {
                "SELECT identity.open_maintenance_hold($1::uuid,$2,$3::uuid,$4,$5,$6,$7)"
            };
            let status:String=sqlx::query_scalar(sql)
                .bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&command.hold_id))
                .bind(generation).bind(pin[0]).bind(pin[1]).bind(pin[2])
                .fetch_one(&mut *tx).await.map_err(registration_error)?;
            match status.as_str() {
                "held" if !release=>Ok(MaintenanceDisposition::Held),
                "released" if release=>Ok(MaintenanceDisposition::Released),
                "duplicate"=>Ok(MaintenanceDisposition::Duplicate),
                _=>Err(InboxError::Storage),
            }
        }.await;
        let disposition=match result {
            Ok(value)=>value,
            Err(error)=>{
                tx.rollback().await.map_err(|_|InboxError::Storage)?;
                return Err(error);
            }
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(disposition)
    }

    /// Scoped database-only observation; the reservation routine rechecks
    /// the hold under its checkpoint lock. A false result is not admission.
    pub async fn activation_pending(&self, pool: &PgPool, pin: [&str;3])
        -> Result<bool, InboxError>
    {
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let pending: bool = sqlx::query_scalar(
            "SELECT identity.recovery_activation_pending(c.organization_id,c.consumer,c.generation)
             FROM identity.recovery_checkpoint c
             WHERE c.organization_id=$1::uuid AND c.consumer=$2 AND NOT c.sealed
               AND c.events_created=$3 AND c.exhaustion_created=$4 AND c.consumer_created=$5",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_optional(&mut *tx).await.map_err(|_| InboxError::Storage)?
            .ok_or(InboxError::TerminalConflict)?;
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(pending)
    }

    /// Trusted operator independently verifies a fresh empty broker while
    /// retaining the external fence. Only the DB admission hold is lifted.
    pub async fn activate_rotated_generation(&self, pool: &PgPool,
        command: SaturationResolutionCommand, fresh: [&str;3])
        -> Result<ActivationDisposition, InboxError>
    {
        if command.review_id == [0;16] || command.fence_id == [0;16]
            || command.generation == 0 || command.generation >= i64::MAX as u64
        {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let cursor = i64::try_from(command.cursor).map_err(|_| InboxError::InvalidTerminalDecision)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        let result = async {
            self.verify_marker(&mut tx).await?;
            let status: String = sqlx::query_scalar(
                "SELECT identity.activate_rotated_generation($1::uuid,$2,$3::uuid,$4::uuid,$5,$6,$7,$8,$9)",
            ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&command.review_id))
                .bind(uuid(&command.fence_id)).bind(command.generation as i64).bind(cursor)
                .bind(fresh[0]).bind(fresh[1]).bind(fresh[2])
                .fetch_one(&mut *tx).await.map_err(registration_error)?;
            match status.as_str() {
                "activated" => Ok(ActivationDisposition::Activated),
                "duplicate" => Ok(ActivationDisposition::Duplicate),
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
        Ok(disposition)
    }

    /// Observe the exact current pinned generation even after sealing.
    /// No historical receipt is silently substituted after rotation.
    pub async fn inspect_resolution(&self, pool: &PgPool, pin: [&str;3])
        -> Result<ResolutionStatus, InboxError>
    {
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row: Option<(i64, i64, bool, bool, bool, Option<String>, Option<String>,
            Option<i64>, Option<bool>)> = sqlx::query_as(
            "SELECT c.generation,c.last_advisory,c.sealed,c.admission_event IS NOT NULL,
                EXISTS(SELECT 1 FROM identity.recovery_incident i
                    WHERE i.organization_id=c.organization_id AND i.consumer=c.consumer
                      AND i.generation=c.generation),
                x.review_id::text,x.fence_id::text,r.source_high,
                CASE WHEN x.review_id IS NOT NULL THEN
                    coalesce(r.generation=c.generation AND r.review_cursor=c.last_advisory
                      AND x.final_cursor=c.last_advisory AND r.events_created=c.events_created
                      AND r.exhaustion_created=c.exhaustion_created AND r.consumer_created=c.consumer_created
                      AND r.source_high>=c.admission_floor
                      AND cardinality(r.event_ids)=r.source_high AND cardinality(r.frames_hex)=r.source_high
                      AND cardinality(r.outcomes)=r.source_high
                      AND x.review_id<>'00000000-0000-0000-0000-000000000000'::uuid
                      AND x.fence_id<>'00000000-0000-0000-0000-000000000000'::uuid,false)
                ELSE NULL END
             FROM identity.recovery_checkpoint c
             LEFT JOIN identity.recovery_resolution x ON x.organization_id=c.organization_id
               AND x.consumer=c.consumer AND x.generation=c.generation
             LEFT JOIN identity.recovery_review r ON r.organization_id=x.organization_id
               AND r.consumer=x.consumer AND r.review_id=x.review_id
             WHERE c.organization_id=$1::uuid AND c.consumer=$2
               AND c.events_created=$3 AND c.exhaustion_created=$4 AND c.consumer_created=$5
               AND NOT EXISTS (SELECT 1 FROM identity.recovery_gap_resolution g
                   WHERE g.organization_id=c.organization_id AND g.consumer=c.consumer AND g.generation=c.generation)",
        ).bind(&self.organization).bind(self.consumer.as_str())
            .bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_optional(&mut *tx).await.map_err(|_| InboxError::Storage)?;
        let (generation, cursor, sealed, pending, incident, review, fence, high, matches) =
            row.ok_or(InboxError::TerminalConflict)?;
        if generation <= 0 || cursor < 0 || (sealed && (pending || incident)) {
            return Err(InboxError::TerminalConflict);
        }
        let (generation, cursor) = (generation as u64, cursor as u64);
        let status = match (review, fence, high, matches) {
            (None, None, None, None) if !sealed => ResolutionStatus::Unsealed { generation, cursor },
            (None, None, None, None) => ResolutionStatus::SealedWithoutResolution { generation, cursor },
            (Some(review_id), Some(fence_id), Some(high), Some(true))
                if sealed && (1..=32).contains(&high) =>
                ResolutionStatus::Resolved { generation, cursor, source_high: high as u64, review_id, fence_id },
            _ => return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(status)
    }

    /// Read one explicitly named retired generation and its exact audit.
    /// No current generation or historical receipt is silently substituted.
    pub async fn inspect_retired_resolution(&self, pool: &PgPool, generation: u64,
        pin: [&str;3]) -> Result<RetiredResolution, InboxError>
    {
        if generation == 0 { return Err(InboxError::InvalidTerminalDecision); }
        let expected = i64::try_from(generation).map_err(|_| InboxError::InvalidTerminalDecision)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row: Option<(i64, bool, Option<String>, Option<String>, Option<i64>, Option<bool>)> =
            sqlx::query_as(
                "SELECT t.last_advisory,t.pruned_through=t.last_advisory
                    AND NOT EXISTS(SELECT 1 FROM identity.recovery_journal j
                        WHERE j.organization_id=t.organization_id AND j.consumer=t.consumer
                          AND j.generation=t.generation)
                    AND NOT EXISTS(SELECT 1 FROM identity.recovery_incident i
                        WHERE i.organization_id=t.organization_id AND i.consumer=t.consumer
                          AND i.generation=t.generation),
                    x.review_id::text,x.fence_id::text,r.source_high,
                    CASE WHEN x.review_id IS NOT NULL THEN
                        coalesce(r.generation=t.generation AND r.review_cursor=t.last_advisory
                            AND x.final_cursor=t.last_advisory AND r.events_created=t.events_created
                            AND r.exhaustion_created=t.exhaustion_created AND r.consumer_created=t.consumer_created
                            AND r.observed_high BETWEEN r.observed_cursor AND t.last_advisory
                            AND cardinality(r.event_ids)=r.source_high AND cardinality(r.frames_hex)=r.source_high
                            AND cardinality(r.outcomes)=r.source_high
                            AND x.review_id<>'00000000-0000-0000-0000-000000000000'::uuid
                            AND x.fence_id<>'00000000-0000-0000-0000-000000000000'::uuid
                            AND identity.saturation_retired_resolution_matches(t.organization_id,t.consumer,t.generation),false)
                    ELSE NULL END
                 FROM identity.recovery_retired t
                 JOIN identity.recovery_checkpoint c ON c.organization_id=t.organization_id
                   AND c.consumer=t.consumer AND c.generation>t.generation
                 LEFT JOIN identity.recovery_resolution x ON x.organization_id=t.organization_id
                   AND x.consumer=t.consumer AND x.generation=t.generation
                 LEFT JOIN identity.recovery_review r ON r.organization_id=x.organization_id
                   AND r.consumer=x.consumer AND r.review_id=x.review_id
                 WHERE t.organization_id=$1::uuid AND t.consumer=$2 AND t.generation=$3
                   AND t.events_created=$4 AND t.exhaustion_created=$5 AND t.consumer_created=$6
                   AND NOT EXISTS (SELECT 1 FROM identity.recovery_gap_resolution g
                       WHERE g.organization_id=t.organization_id AND g.consumer=t.consumer AND g.generation=t.generation)",
            ).bind(&self.organization).bind(self.consumer.as_str()).bind(expected)
                .bind(pin[0]).bind(pin[1]).bind(pin[2])
                .fetch_optional(&mut *tx).await.map_err(|_| InboxError::Storage)?;
        let (cursor, retired, review, fence, high, matches) = row.ok_or(InboxError::TerminalConflict)?;
        if cursor < 0 || !retired { return Err(InboxError::TerminalConflict); }
        let cursor = cursor as u64;
        let result = match (review, fence, high, matches) {
            (None, None, None, None) => RetiredResolution::WithoutResolution { generation, cursor },
            (Some(review_id), Some(fence_id), Some(high), Some(true)) if (1..=32).contains(&high) =>
                RetiredResolution::Resolved { generation, cursor, source_high: high as u64, review_id, fence_id },
            _ => return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(result)
    }

    /// Persist exact ordered terminal frame evidence; no clearance or admission.
    pub async fn record_saturation_review(&self, pool: &PgPool, review_id: [u8;16],
        snapshot: &IncidentSnapshot, frames: &[Vec<u8>], pin: [&str;3])
        -> Result<ReviewDisposition, InboxError>
    {
        self.check_saturation_review(pool, review_id, snapshot, frames, pin, false).await
    }

    /// Compare exact existing evidence under the same checkpoint and event
    /// locks. A missing review is a conflict, never an implicit insert.
    pub async fn revalidate_saturation_review(&self, pool: &PgPool, review_id: [u8;16],
        snapshot: &IncidentSnapshot, frames: &[Vec<u8>], pin: [&str;3])
        -> Result<(), InboxError>
    {
        match self.check_saturation_review(pool, review_id, snapshot, frames, pin, true).await? {
            ReviewDisposition::Duplicate => Ok(()),
            ReviewDisposition::Recorded => Err(InboxError::Storage),
        }
    }

    async fn check_saturation_review(&self, pool: &PgPool, review_id: [u8;16],
        snapshot: &IncidentSnapshot, frames: &[Vec<u8>], pin: [&str;3], require_existing: bool)
        -> Result<ReviewDisposition, InboxError>
    {
        if review_id == [0;16] || frames.is_empty() || frames.len() > 32
            || snapshot.incidents.len() != 1
            || snapshot.incidents[0].reason != IncidentReason::Saturated
        {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let bounded = |n: u64| i64::try_from(n).map_err(|_| InboxError::InvalidTerminalDecision);
        let incident = snapshot.incidents[0];
        let (ids, encoded) = self.encode_review_frames(frames)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let status: String = sqlx::query_scalar(
            "SELECT identity.record_saturation_review($1::uuid,$2,$3::uuid,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&review_id))
            .bind(bounded(snapshot.generation)?).bind(bounded(snapshot.current_cursor)?)
            .bind(bounded(incident.observed_cursor)?).bind(bounded(incident.observed_high)?)
            .bind(pin[0]).bind(pin[1]).bind(pin[2]).bind(&ids).bind(&encoded).bind(require_existing)
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        let result = match status.as_str() {
            "recorded" if !require_existing => ReviewDisposition::Recorded,
            "duplicate" => ReviewDisposition::Duplicate,
            _ => return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(result)
    }

    fn encode_review_frames(&self, frames: &[Vec<u8>]) -> Result<(Vec<String>,Vec<String>),InboxError> {
        let mut ids = Vec::with_capacity(frames.len());
        let mut encoded = Vec::with_capacity(frames.len());
        for frame in frames {
            let event = EventEnvelope::decode(frame).map_err(|_| InboxError::InvalidEnvelope)?;
            self.validate_frame(&event.subject(), frame)?;
            ids.push(uuid(event.id().as_bytes()));
            let mut hex = String::with_capacity(frame.len()*2);
            for byte in frame { write!(&mut hex, "{byte:02x}").expect("String write"); }
            encoded.push(hex);
        }
        Ok((ids, encoded))
    }

    /// Observe an exact receipt on the active pinned generation. A missing
    /// receipt differs from an inconsistent checkpoint or persisted audit.
    pub async fn inspect_gap_review(&self,pool:&PgPool,review_id:[u8;16],pin:[&str;3])
        -> Result<Option<GapReviewReceipt>,InboxError>
    {
        if review_id==[0;16] { return Err(InboxError::InvalidTerminalDecision); }
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row: Option<(i64,Option<i64>,Option<i64>,Option<i64>,Option<i64>,Option<Vec<String>>,bool)> =
            sqlx::query_as(
                "SELECT c.generation,r.missing_advisory,r.advisory_high,r.source_high,r.observed_high,
                    CASE WHEN r.source_high BETWEEN 1 AND 32 AND cardinality(r.outcomes)=r.source_high
                         THEN r.outcomes ELSE NULL END,
                    CASE WHEN r.review_id IS NULL THEN true ELSE coalesce(
                        r.generation=c.generation AND r.missing_advisory-1=c.last_advisory
                        AND r.events_created=c.events_created AND r.exhaustion_created=c.exhaustion_created
                        AND r.consumer_created=c.consumer_created AND r.observed_cursor=c.last_advisory
                        AND r.observed_cursor=i.observed_cursor AND r.observed_high=i.observed_high
                        AND r.observed_at=i.observed_at AND r.advisory_high>=r.observed_high
                        AND r.source_high>=c.admission_floor
                        AND cardinality(r.event_ids)=r.source_high AND cardinality(r.frames_hex)=r.source_high,false)
                    END
                 FROM identity.recovery_checkpoint c
                 LEFT JOIN identity.recovery_gap_review r ON r.organization_id=c.organization_id
                   AND r.consumer=c.consumer AND r.review_id=$6::uuid
                 LEFT JOIN identity.recovery_incident i ON i.organization_id=c.organization_id
                   AND i.consumer=c.consumer AND i.generation=c.generation AND i.reason='gap'
                 WHERE c.organization_id=$1::uuid AND c.consumer=$2 AND NOT c.sealed
                   AND c.events_created=$3 AND c.exhaustion_created=$4 AND c.consumer_created=$5",
            ).bind(&self.organization).bind(self.consumer.as_str()).bind(pin[0]).bind(pin[1]).bind(pin[2])
                .bind(uuid(&review_id)).fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (generation,missing,high,source,observed,outcomes,valid)=row.ok_or(InboxError::TerminalConflict)?;
        if generation<=0 || !valid { return Err(InboxError::TerminalConflict); }
        let receipt=match (missing,high,source,observed,outcomes) {
            (None,None,None,None,None)=>None,
            (Some(missing),Some(high),Some(source),Some(observed),Some(outcomes))
                if missing>0 && observed>=missing && high>=observed && (1..=32).contains(&source)
                    && outcomes.len()==source as usize => {
                let outcomes=outcomes.iter().map(|value|match value.as_str() {
                    "applied"=>Ok(TerminalOutcome::Applied),
                    "quarantined"=>Ok(TerminalOutcome::Quarantined),
                    _=>Err(InboxError::TerminalConflict),
                }).collect::<Result<Vec<_>,_>>()?;
                Some(GapReviewReceipt { generation:generation as u64, missing_advisory:missing as u64,
                    advisory_high:high as u64, source_high:source as u64, observed_high:observed as u64,outcomes })
            }
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(receipt)
    }

    /// Store exact terminal source evidence for a gap, never a synthetic
    /// advisory or permission to clear the incident.
    pub async fn record_gap_review(&self, pool: &PgPool, review_id: [u8;16],
        snapshot: &IncidentSnapshot, advisory_high: u64, frames: &[Vec<u8>], pin: [&str;3])
        -> Result<ReviewDisposition, InboxError>
    {
        self.check_gap_review(pool,review_id,snapshot,advisory_high,frames,pin,false).await
    }

    /// Existing-only exact evidence check; never creates a receipt.
    pub async fn revalidate_gap_review(&self, pool: &PgPool, review_id: [u8;16],
        snapshot: &IncidentSnapshot, advisory_high: u64, frames: &[Vec<u8>], pin: [&str;3])
        -> Result<(), InboxError>
    {
        match self.check_gap_review(pool,review_id,snapshot,advisory_high,frames,pin,true).await? {
            ReviewDisposition::Duplicate => Ok(()),
            ReviewDisposition::Recorded => Err(InboxError::Storage),
        }
    }

    async fn check_gap_review(&self, pool: &PgPool, review_id: [u8;16],
        snapshot: &IncidentSnapshot, advisory_high: u64, frames: &[Vec<u8>], pin: [&str;3],
        require_existing: bool) -> Result<ReviewDisposition, InboxError>
    {
        if review_id == [0;16] || frames.is_empty() || frames.len()>32
            || advisory_high<=snapshot.current_cursor
        {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let gap = snapshot.incidents.iter().find(|i| i.reason==IncidentReason::Gap)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        if gap.observed_cursor!=snapshot.current_cursor || gap.observed_high>advisory_high {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let bounded = |n: u64| i64::try_from(n).map_err(|_| InboxError::InvalidTerminalDecision);
        let (ids, encoded) = self.encode_review_frames(frames)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let status: String = sqlx::query_scalar(
            "SELECT identity.record_gap_review($1::uuid,$2,$3::uuid,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&review_id))
            .bind(bounded(snapshot.generation)?).bind(bounded(snapshot.current_cursor)?)
            .bind(bounded(gap.observed_cursor)?).bind(bounded(gap.observed_high)?)
            .bind(bounded(advisory_high)?).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .bind(&ids).bind(&encoded).bind(require_existing).fetch_one(&mut *tx).await.map_err(registration_error)?;
        let result = match status.as_str() {
            "recorded" if !require_existing => ReviewDisposition::Recorded,
            "duplicate" => ReviewDisposition::Duplicate,
            _ => return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(result)
    }

    /// Trusted observed allocated gap; the SQL routine locks the active
    /// checkpoint and checks the exact expected cursor and incarnation.
    /// No terminal receipt or recovery journal entry is created.
    pub async fn record_gap_incident(
        &self, pool: &PgPool, missing_sequence: u64, high: u64, pin: [&str; 3],
    ) -> Result<IncidentDisposition, InboxError> {
        let missing = i64::try_from(missing_sequence).ok().filter(|n| *n > 0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let high = i64::try_from(high).ok().filter(|n| *n >= missing)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        self.record_incident(pool, missing - 1, high, IncidentReason::Gap, pin).await
    }

    /// Trusted finite saturation observation; does not release an existing latch.
    pub async fn record_saturation_incident(
        &self, pool: &PgPool, cursor: u64, high: u64, pin: [&str; 3],
    ) -> Result<IncidentDisposition, InboxError> {
        let cursor = i64::try_from(cursor).map_err(|_| InboxError::InvalidTerminalDecision)?;
        let high = i64::try_from(high).ok().filter(|n| *n >= cursor)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        self.record_incident(pool, cursor, high, IncidentReason::Saturated, pin).await
    }

    async fn record_incident(&self, pool: &PgPool, cursor: i64, high: i64,
        reason: IncidentReason, pin: [&str; 3]) -> Result<IncidentDisposition, InboxError>
    {
        let reason = match reason {
            IncidentReason::Gap => "gap",
            IncidentReason::Saturated => "saturated",
        };
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let status: String = sqlx::query_scalar(
            "SELECT identity.record_recovery_incident($1::uuid,$2,$3,$4,$5,$6,$7,$8)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(cursor).bind(high)
            .bind(reason).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        let disposition = match status.as_str() {
            "recorded" => IncidentDisposition::Recorded,
            "existing" => IncidentDisposition::Existing,
            _ => return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(disposition)
    }

    /// Commit the terminal outcome and exact advisory journal together.
    /// The caller must attest the broker evidence and expected incarnation.
    pub async fn resolve_checkpointed(
        &self, pool: &PgPool, subject: &str, frame: &[u8],
        stream_sequence: u64, advisory_sequence: u64, pin: [&str; 3],
    ) -> Result<CheckpointResolution, InboxError> {
        let sequence = i64::try_from(stream_sequence).ok().filter(|n| *n > 0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let advisory = i64::try_from(advisory_sequence).ok().filter(|n| *n > 0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let event = self.validate_frame(subject, frame)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        let result = async {
            self.verify_marker(&mut tx).await?;
            let status: String = sqlx::query_scalar(
                "SELECT identity.resolve_checkpointed($1::uuid,$2,$3::uuid,$4,$5,$6,$7,$8,$9)",
            ).bind(&self.organization).bind(self.consumer.as_str())
                .bind(uuid(event.id().as_bytes())).bind(frame).bind(sequence)
                .bind(advisory).bind(pin[0]).bind(pin[1]).bind(pin[2])
                .fetch_one(&mut *tx).await.map_err(registration_error)?;
            match status.as_str() {
                "stored" => Ok(CheckpointResolution::Stored),
                "applied" => Ok(CheckpointResolution::AlreadyApplied),
                "quarantined" => Ok(CheckpointResolution::AlreadyQuarantined),
                "duplicate" => Ok(CheckpointResolution::Duplicate),
                _ => Err(InboxError::Storage),
            }
        }.await;
        let outcome = match result {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(|_| InboxError::Storage)?;
                return Err(error);
            }
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(outcome)
    }

    /// Trusted, checked broker observation. Commit before publishing.
    pub async fn reserve_admission(
        &self, pool: &PgPool, envelope: &EventEnvelope, cursor: i64,
        source_high: i64, source_count: i64, source_slots: i64, budget: i64,
        pin: [&str; 3],
    ) -> Result<u64, InboxError> {
        let frame = envelope.encode();
        let event = self.validate_frame(&envelope.subject(), &frame)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let sequence: i64 = sqlx::query_scalar(
            "SELECT identity.reserve_recovery_admission($1::uuid,$2,$3,$4,$5,$6,$7,$8::uuid,$9,$10,$11,$12)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(cursor)
            .bind(source_high).bind(source_count).bind(source_slots).bind(budget)
            .bind(uuid(event.id().as_bytes())).bind(&frame).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        let sequence = u64::try_from(sequence).ok().filter(|n| *n>0)
            .ok_or(InboxError::Storage)?;
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(sequence)
    }

    /// Commit an exact one-shot replay intent before the external send.
    /// This is not evidence that the broker received anything.
    pub async fn authorize_pending_replay(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,cursor:u64,sequence:u64,pin:[&str;3])->Result<(),InboxError>
    {
        if hold.hold_id==[0;16] || hold.generation==0 || sequence==0 {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let bounded=|n:u64|i64::try_from(n).map_err(|_|InboxError::InvalidTerminalDecision);
        let frame=envelope.encode();
        let event=self.validate_frame(&envelope.subject(),&frame)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let status:String=sqlx::query_scalar(
            "SELECT identity.authorize_pending_replay($1::uuid,$2,$3::uuid,$4,$5,$6,$7::uuid,$8,$9,$10,$11)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&hold.hold_id))
            .bind(bounded(hold.generation)?).bind(bounded(cursor)?).bind(bounded(sequence)?)
            .bind(uuid(event.id().as_bytes())).bind(&frame).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        if status!="authorized" { return Err(InboxError::Storage); }
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(())
    }

    /// Exact database-only current-generation intent. Remains observable
    /// after finalization; absence never proves that no send took place.
    pub async fn inspect_replay_intent(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,pin:[&str;3])->Result<bool,InboxError>
    {
        Ok(self.inspect_replay_status(pool,envelope,hold,sequence,pin).await?!=ReplayIntentStatus::Absent)
    }

    /// Exact historical intent, never a current reservation or send authority.
    pub async fn inspect_retired_replay_intent(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,pin:[&str;3])->Result<bool,InboxError>
    {
        Ok(self.inspect_retired_replay_status(pool,envelope,hold,sequence,pin).await?!=ReplayIntentStatus::Absent)
    }

    pub async fn inspect_replay_status(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,pin:[&str;3])->Result<ReplayIntentStatus,InboxError>
    {
        self.inspect_replay_intent_at(pool,envelope,hold,sequence,pin,false).await
    }

    pub async fn inspect_retired_replay_status(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,pin:[&str;3])->Result<ReplayIntentStatus,InboxError>
    {
        self.inspect_replay_intent_at(pool,envelope,hold,sequence,pin,true).await
    }

    async fn inspect_replay_intent_at(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,pin:[&str;3],retired:bool)->Result<ReplayIntentStatus,InboxError>
    {
        if hold.hold_id==[0;16] || hold.generation==0 || sequence==0 {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let generation=i64::try_from(hold.generation).map_err(|_|InboxError::InvalidTerminalDecision)?;
        let sequence=i64::try_from(sequence).map_err(|_|InboxError::InvalidTerminalDecision)?;
        let frame=envelope.encode();
        let event=self.validate_frame(&envelope.subject(),&frame)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(Option<String>,Option<String>,Option<Vec<u8>>,bool,String,Option<String>,Option<Vec<u8>>)>=sqlx::query_as(
            "WITH boundary AS (
                SELECT c.organization_id,c.consumer,c.generation,c.events_created,c.exhaustion_created,
                    c.consumer_created,c.last_advisory,c.admission_floor,c.admission_sequence,
                    c.admission_event,c.admission_frame,c.maintenance_hold_id,c.sealed
                FROM identity.recovery_checkpoint c
                WHERE NOT $8::boolean AND c.organization_id=$1::uuid AND c.consumer=$2
                  AND c.generation=$6
                UNION ALL
                SELECT t.organization_id,t.consumer,t.generation,t.events_created,t.exhaustion_created,
                    t.consumer_created,t.last_advisory,t.admission_floor,NULL::bigint,
                    NULL::uuid,NULL::bytea,NULL::uuid,true
                FROM identity.recovery_retired t
                JOIN identity.recovery_checkpoint c ON c.organization_id=t.organization_id AND c.consumer=t.consumer
                WHERE $8::boolean AND t.organization_id=$1::uuid AND t.consumer=$2
                  AND t.generation=$6 AND t.generation<c.generation AND t.pruned_through=t.last_advisory
             )
             SELECT i.hold_id::text,i.event_id::text,i.frame,
                CASE WHEN i.source_sequence IS NULL THEN true ELSE coalesce(
                    i.events_created=b.events_created AND i.exhaustion_created=b.exhaustion_created
                    AND i.consumer_created=b.consumer_created AND i.cursor<=b.last_advisory
                    AND (NOT $8::boolean OR i.source_sequence<=b.admission_floor)
                    AND h.generation>0 AND h.generation<=b.generation
                    AND ((h.generation=b.generation AND h.events_created=b.events_created
                          AND h.exhaustion_created=b.exhaustion_created AND h.consumer_created=b.consumer_created)
                      OR EXISTS (SELECT 1 FROM identity.recovery_retired o
                          WHERE o.organization_id=b.organization_id AND o.consumer=b.consumer
                            AND o.generation=h.generation AND o.generation<b.generation
                            AND o.events_created=h.events_created AND o.exhaustion_created=h.exhaustion_created
                            AND o.consumer_created=h.consumer_created AND o.pruned_through=o.last_advisory)),false) END,
                CASE
                    WHEN i.source_sequence IS NULL THEN 'absent'
                    WHEN a.source_sequence IS NOT NULL AND k.source_sequence IS NOT NULL THEN 'invalid'
                    WHEN a.source_sequence IS NOT NULL THEN
                        CASE WHEN i.source_sequence<=b.admission_floor
                          AND (b.admission_sequence IS NULL OR b.admission_sequence>i.source_sequence)
                          AND a.event_id=i.event_id AND a.frame=i.frame
                          AND a.events_created=b.events_created AND a.exhaustion_created=b.exhaustion_created
                          AND a.consumer_created=b.consumer_created THEN 'confirmed' ELSE 'invalid' END
                    WHEN k.source_sequence IS NOT NULL THEN
                        CASE WHEN i.source_sequence<=b.admission_floor
                          AND (b.admission_sequence IS NULL OR b.admission_sequence>i.source_sequence)
                          AND k.pending_event=i.event_id AND k.pending_frame=i.frame
                          AND k.events_created=b.events_created AND k.exhaustion_created=b.exhaustion_created
                          AND k.consumer_created=b.consumer_created THEN 'cancelled' ELSE 'invalid' END
                    WHEN NOT $8::boolean AND NOT b.sealed AND i.source_sequence>b.admission_floor
                        AND b.admission_sequence=i.source_sequence AND b.admission_event=i.event_id
                        AND b.admission_frame=i.frame AND b.maintenance_hold_id=i.hold_id
                        AND identity.maintenance_openings_consistent(b.organization_id,b.consumer,b.maintenance_hold_id)
                        THEN 'pending'
                    ELSE 'invalid' END,
                k.occupied_event::text,k.occupied_frame
             FROM boundary b
             JOIN r_suite.organization_identity m ON m.singleton AND m.organization_id=b.organization_id
             LEFT JOIN identity.pending_replay_intent i ON i.organization_id=b.organization_id
                AND i.consumer=b.consumer AND i.generation=b.generation AND i.source_sequence=$7
             LEFT JOIN identity.maintenance_hold h ON h.organization_id=i.organization_id
                AND h.consumer=i.consumer AND h.hold_id=i.hold_id
             LEFT JOIN identity.admission_confirmation a ON a.organization_id=i.organization_id
                AND a.consumer=i.consumer AND a.generation=i.generation AND a.source_sequence=i.source_sequence
             LEFT JOIN identity.admission_cancellation k ON k.organization_id=i.organization_id
                AND k.consumer=i.consumer AND k.generation=i.generation AND k.source_sequence=i.source_sequence
             WHERE b.events_created=$3 AND b.exhaustion_created=$4 AND b.consumer_created=$5",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .bind(generation).bind(sequence).bind(retired).fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (stored_hold,stored_id,stored_frame,valid,state,occupant_id,occupant_frame)=
            row.ok_or(InboxError::TerminalConflict)?;
        if !valid { return Err(InboxError::TerminalConflict); }
        let result=match (stored_hold,stored_id,stored_frame) {
            (None,None,None) if state=="absent"=>ReplayIntentStatus::Absent,
            (Some(h),Some(id),Some(f))=>{
                if h!=uuid(&hold.hold_id) || id!=uuid(event.id().as_bytes()) || f!=frame {
                    return Err(InboxError::Collision);
                }
                match (state.as_str(),occupant_id,occupant_frame) {
                    ("pending",None,None)=>ReplayIntentStatus::Pending,
                    ("confirmed",None,None)=>ReplayIntentStatus::Confirmed,
                    ("cancelled",Some(id),Some(frame))=>{
                        let occupant=EventEnvelope::decode(&frame).map_err(|_|InboxError::InvalidEnvelope)?;
                        self.validate_frame(&occupant.subject(),&frame)?;
                        if id!=uuid(occupant.id().as_bytes()) || occupant.id()==event.id() {
                            return Err(InboxError::Collision);
                        }
                        ReplayIntentStatus::Cancelled
                    }
                    _=>return Err(InboxError::TerminalConflict),
                }
            }
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(result)
    }

    /// Read one durable reservation from an active enrolled generation.
    /// None means an enrolled empty slot, never a missing checkpoint.
    pub async fn load_pending_admission(
        &self, pool: &PgPool, pin: [&str; 3],
    ) -> Result<Option<(EventEnvelope, u64)>, InboxError> {
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row: Option<(Option<i64>, Option<String>, Option<Vec<u8>>, i64)> = sqlx::query_as(
            "SELECT admission_sequence,admission_event::text,admission_frame,admission_floor
             FROM identity.recovery_checkpoint c WHERE organization_id=$1::uuid AND consumer=$2
               AND NOT sealed AND events_created=$3
               AND exhaustion_created=$4 AND consumer_created=$5
               AND identity.replay_intents_consistent(c.organization_id,c.consumer,c.generation)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_optional(&mut *tx).await.map_err(|_| InboxError::Storage)?;
        let pending = match row.ok_or(InboxError::TerminalConflict)? {
            (None, None, None, floor) if floor >= 0 => None,
            (Some(sequence), Some(id), Some(frame), floor)
                if floor >= 0 && sequence > floor => {
                let event = EventEnvelope::decode(&frame)
                    .map_err(|_| InboxError::InvalidEnvelope)?;
                if event.encode() != frame {
                    return Err(InboxError::InvalidEnvelope);
                }
                if event.scope() != self.scope {
                    return Err(InboxError::ScopeMismatch);
                }
                if uuid(event.id().as_bytes()) != id {
                    return Err(InboxError::Collision);
                }
                Some((event, sequence as u64))
            }
            _ => return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(pending)
    }

    /// Read the exact pending reservation. Absence or a different envelope
    /// does not authorize a retry or replacement.
    pub async fn pending_admission(
        &self, pool: &PgPool, envelope: &EventEnvelope, pin: [&str; 3],
    ) -> Result<u64, InboxError> {
        self.validate_frame(&envelope.subject(), &envelope.encode())?;
        let (stored, sequence) = self.load_pending_admission(pool, pin).await?
            .ok_or(InboxError::TerminalConflict)?;
        if stored.encode() != envelope.encode() {
            return Err(InboxError::Collision);
        }
        Ok(sequence)
    }

    /// Inspect historical finalization without consulting a replacement broker.
    /// NoReceipt never establishes that publication did not occur.
    pub async fn inspect_retired_admission(&self,pool:&PgPool,envelope:&EventEnvelope,
        generation:u64,sequence:u64,pin:[&str;3])->Result<RetiredAdmission,InboxError>
    {
        self.inspect_finalization(pool,envelope,generation,sequence,pin,true).await
    }

    /// One scoped database snapshot for both mutually exclusive outcomes.
    pub async fn inspect_admission_finalization(&self,pool:&PgPool,envelope:&EventEnvelope,
        generation:u64,sequence:u64,pin:[&str;3])->Result<AdmissionFinalization,InboxError>
    {
        self.inspect_finalization(pool,envelope,generation,sequence,pin,false).await
    }

    async fn inspect_finalization(&self,pool:&PgPool,envelope:&EventEnvelope,
        generation:u64,sequence:u64,pin:[&str;3],retired:bool)->Result<AdmissionFinalization,InboxError>
    {
        let g=i64::try_from(generation).ok().filter(|n|*n>0).ok_or(InboxError::InvalidTerminalDecision)?;
        let seq=i64::try_from(sequence).ok().filter(|n|*n>0).ok_or(InboxError::InvalidTerminalDecision)?;
        let frame=envelope.encode();
        self.validate_frame(&envelope.subject(),&frame)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(i64,Option<String>,Option<Vec<u8>>,Option<String>,Option<Vec<u8>>,
            Option<String>,Option<Vec<u8>>,bool,bool)>=sqlx::query_as(
            "WITH boundary AS (
                SELECT r.organization_id,r.consumer,r.generation,r.events_created,r.exhaustion_created,
                    r.consumer_created,r.admission_floor,NULL::bigint AS admission_sequence
                FROM identity.recovery_retired r JOIN identity.recovery_checkpoint c
                    ON c.organization_id=r.organization_id AND c.consumer=r.consumer AND c.generation>r.generation
                WHERE $8 AND r.organization_id=$1::uuid AND r.consumer=$2 AND r.generation=$3
                    AND r.pruned_through=r.last_advisory
                UNION ALL
                SELECT c.organization_id,c.consumer,c.generation,c.events_created,c.exhaustion_created,
                    c.consumer_created,c.admission_floor,c.admission_sequence
                FROM identity.recovery_checkpoint c
                WHERE NOT $8 AND c.organization_id=$1::uuid AND c.consumer=$2 AND c.generation=$3
             )
             SELECT r.admission_floor,a.event_id::text,a.frame,k.pending_event::text,k.pending_frame,
                    k.occupied_event::text,k.occupied_frame,
                    CASE WHEN a.event_id IS NULL THEN true ELSE
                      a.events_created=r.events_created AND a.exhaustion_created=r.exhaustion_created
                      AND a.consumer_created=r.consumer_created
                      AND (r.admission_sequence IS NULL OR r.admission_sequence>a.source_sequence) END,
                    CASE WHEN k.pending_event IS NULL THEN true ELSE
                      k.events_created=r.events_created AND k.exhaustion_created=r.exhaustion_created
                      AND k.consumer_created=r.consumer_created
                      AND (r.admission_sequence IS NULL OR r.admission_sequence>k.source_sequence) END
             FROM boundary r
             LEFT JOIN identity.admission_confirmation a ON a.organization_id=r.organization_id
               AND a.consumer=r.consumer AND a.generation=r.generation AND a.source_sequence=$4
             LEFT JOIN identity.admission_cancellation k ON k.organization_id=r.organization_id
               AND k.consumer=r.consumer AND k.generation=r.generation AND k.source_sequence=$4
             WHERE r.organization_id=$1::uuid AND r.consumer=$2 AND r.generation=$3
               AND r.events_created=$5 AND r.exhaustion_created=$6 AND r.consumer_created=$7",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(g).bind(seq)
            .bind(pin[0]).bind(pin[1]).bind(pin[2]).bind(retired).fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (floor,confirmed,confirmed_frame,cancelled,cancelled_frame,occupant_id,occupant_frame,a_valid,k_valid)
            =row.ok_or(InboxError::TerminalConflict)?;
        if floor<0 || !a_valid || !k_valid { return Err(InboxError::TerminalConflict); }
        let receipt=match (confirmed,confirmed_frame,cancelled,cancelled_frame,occupant_id,occupant_frame) {
            (None,None,None,None,None,None)=>RetiredAdmission::NoReceipt,
            (Some(id),Some(stored),None,None,None,None) if seq<=floor=>{
                if id!=uuid(envelope.id().as_bytes()) || stored!=frame { return Err(InboxError::Collision); }
                RetiredAdmission::Confirmed
            }
            (None,None,Some(id),Some(stored),Some(occupant_id),Some(occupant_frame)) if seq<=floor=>{
                if id!=uuid(envelope.id().as_bytes()) || stored!=frame { return Err(InboxError::Collision); }
                let occupant=EventEnvelope::decode(&occupant_frame).map_err(|_|InboxError::InvalidEnvelope)?;
                self.validate_frame(&occupant.subject(),&occupant_frame)?;
                if occupant_id!=uuid(occupant.id().as_bytes()) || occupant.id()==envelope.id() {
                    return Err(InboxError::Collision);
                }
                RetiredAdmission::Cancelled(AdmissionCancellationReceipt{generation,sequence,occupant})
            }
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(receipt)
    }

    /// Recover exact current-generation confirmation after an uncertain
    /// database response. Absence is not proof of nonpublication.
    pub async fn inspect_admission_confirmation(&self,pool:&PgPool,envelope:&EventEnvelope,
        generation:u64,sequence:u64,pin:[&str;3]) -> Result<bool,InboxError>
    {
        let generation=i64::try_from(generation).ok().filter(|n|*n>0).ok_or(InboxError::InvalidTerminalDecision)?;
        let sequence=i64::try_from(sequence).ok().filter(|n|*n>0).ok_or(InboxError::InvalidTerminalDecision)?;
        let frame=envelope.encode();
        self.validate_frame(&envelope.subject(),&frame)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(Option<String>,Option<Vec<u8>>,bool)>=sqlx::query_as(
            "SELECT a.event_id::text,a.frame,CASE WHEN a.event_id IS NULL THEN true ELSE
                a.events_created=c.events_created AND a.exhaustion_created=c.exhaustion_created
                AND a.consumer_created=c.consumer_created AND a.source_sequence<=c.admission_floor
                AND (c.admission_sequence IS NULL OR c.admission_sequence>a.source_sequence)
                AND NOT EXISTS(SELECT 1 FROM identity.admission_cancellation x
                    WHERE x.organization_id=c.organization_id AND x.consumer=c.consumer
                      AND x.generation=c.generation AND x.source_sequence=a.source_sequence) END
             FROM identity.recovery_checkpoint c
             LEFT JOIN identity.admission_confirmation a ON a.organization_id=c.organization_id
                AND a.consumer=c.consumer AND a.generation=c.generation AND a.source_sequence=$4
             WHERE c.organization_id=$1::uuid AND c.consumer=$2 AND c.generation=$3
                AND c.events_created=$5 AND c.exhaustion_created=$6 AND c.consumer_created=$7",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(generation).bind(sequence)
            .bind(pin[0]).bind(pin[1]).bind(pin[2]).fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (id,stored,valid)=row.ok_or(InboxError::TerminalConflict)?;
        if !valid { return Err(InboxError::TerminalConflict); }
        let found=match (id,stored) {
            (None,None)=>false,
            (Some(id),Some(stored))=>{
                if id!=uuid(envelope.id().as_bytes()) || stored!=frame { return Err(InboxError::Collision); }
                true
            }
            _=>return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(found)
    }

    /// The trusted transport must verify exact retained evidence first.
    pub async fn confirm_admission(
        &self, pool: &PgPool, envelope: &EventEnvelope, sequence: u64,
        pin: [&str; 3],
    ) -> Result<(), InboxError> {
        let frame = envelope.encode();
        let event = self.validate_frame(&envelope.subject(), &frame)?;
        let sequence = i64::try_from(sequence).ok().filter(|n| *n>0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let result: String = sqlx::query_scalar(
            "SELECT identity.confirm_recovery_admission($1::uuid,$2,$3::uuid,$4,$5,$6,$7,$8)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(event.id().as_bytes()))
            .bind(&frame).bind(sequence).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        if result != "confirmed" {
            return Err(InboxError::Storage);
        }
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(())
    }

    /// Trusted candidate-only confirmation of a reviewed ordinary boundary.
    /// The caller must independently fence broker/topology changes and check
    /// exact retained bytes. Check policy under the checkpoint lock, then
    /// reuse the existing atomic confirmation; do not broaden ordinary ACLs.
    pub async fn confirm_reviewed_admission(
        &self,pool:&PgPool,envelope:&EventEnvelope,generation:u64,cursor:u64,sequence:u64,pin:[&str;3],
    )->Result<(),InboxError> {
        let frame=envelope.encode();
        let event=self.validate_frame(&envelope.subject(),&frame)?;
        let generation=i64::try_from(generation).ok().filter(|n|*n>0).ok_or(InboxError::InvalidTerminalDecision)?;
        let cursor=i64::try_from(cursor).map_err(|_|InboxError::InvalidTerminalDecision)?;
        let sequence=i64::try_from(sequence).ok().filter(|n|*n>0).ok_or(InboxError::InvalidTerminalDecision)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let locked:Option<i64>=sqlx::query_scalar(
            "SELECT generation FROM identity.recovery_checkpoint
             WHERE organization_id=$1::uuid AND consumer=$2 FOR UPDATE",
        ).bind(&self.organization).bind(self.consumer.as_str()).fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        if locked!=Some(generation) {return Err(InboxError::TerminalConflict);}
        // Separate statement after the lock: read the current checkpoint
        // and associated blocker records, not a pre-lock snapshot.
        let allowed:bool=sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM identity.recovery_checkpoint c
             WHERE c.organization_id=$1::uuid AND c.consumer=$2
               AND c.generation=$3 AND c.last_advisory=$4
               AND c.events_created=$5 AND c.exhaustion_created=$6 AND c.consumer_created=$7
               AND NOT c.sealed AND c.maintenance_hold_id IS NULL
               AND c.admission_event IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM identity.recovery_incident i
                   WHERE i.organization_id=c.organization_id AND i.consumer=c.consumer AND i.generation=c.generation)
               AND NOT identity.mixed_gap_manifest_present(c.organization_id,c.consumer,c.generation)
               AND NOT identity.recovery_activation_pending(c.organization_id,c.consumer,c.generation)
               AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id)
               AND identity.replay_intents_consistent(c.organization_id,c.consumer,c.generation))",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(generation).bind(cursor)
            .bind(pin[0]).bind(pin[1]).bind(pin[2]).fetch_one(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        if !allowed {return Err(InboxError::TerminalConflict);}
        let result:String=sqlx::query_scalar(
            "SELECT identity.confirm_recovery_admission($1::uuid,$2,$3::uuid,$4,$5,$6,$7,$8)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(event.id().as_bytes()))
            .bind(&frame).bind(sequence).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        if result!="confirmed" {return Err(InboxError::Storage);}
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(())
    }

    /// Observe only an explicit held confirmation in the exact current
    /// generation. Ordinary confirmation is not evidence of hold attribution.
    pub async fn inspect_held_admission_confirmation(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,pin:[&str;3])->Result<bool,InboxError>
    {
        self.inspect_held_finalization_at(pool,envelope,hold,sequence,pin,false,None).await
    }

    /// Exact fully retired generation; never current admission authority.
    pub async fn inspect_retired_held_admission_confirmation(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,pin:[&str;3])->Result<bool,InboxError>
    {
        self.inspect_held_finalization_at(pool,envelope,hold,sequence,pin,true,None).await
    }

    /// Exact cancellation and independently supplied occupant evidence.
    pub async fn inspect_held_admission_cancellation(&self,pool:&PgPool,pending:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,occupied:&EventEnvelope,pin:[&str;3])->Result<bool,InboxError>
    {
        self.inspect_held_finalization_at(pool,pending,hold,sequence,pin,false,Some(occupied)).await
    }

    /// Retired cancellation observation does not authorize current mutation.
    pub async fn inspect_retired_held_admission_cancellation(&self,pool:&PgPool,pending:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,occupied:&EventEnvelope,pin:[&str;3])->Result<bool,InboxError>
    {
        self.inspect_held_finalization_at(pool,pending,hold,sequence,pin,true,Some(occupied)).await
    }

    async fn inspect_held_finalization_at(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,pin:[&str;3],retired:bool,occupied:Option<&EventEnvelope>)->Result<bool,InboxError>
    {
        if hold.hold_id==[0;16] { return Err(InboxError::InvalidTerminalDecision); }
        let generation=i64::try_from(hold.generation).ok().filter(|n|*n>0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let sequence=i64::try_from(sequence).ok().filter(|n|*n>0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let frame=envelope.encode();
        self.validate_frame(&envelope.subject(),&frame)?;
        if let Some(occupant)=occupied {
            self.validate_frame(&occupant.subject(),&occupant.encode())?;
            if occupant.id()==envelope.id() { return Err(InboxError::InvalidTerminalDecision); }
        }
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(Option<String>,Option<String>,Option<Vec<u8>>,Option<String>,Option<Vec<u8>>,bool)>=sqlx::query_as(
            "WITH boundary AS (
                SELECT c.organization_id,c.consumer,c.generation,c.events_created,c.exhaustion_created,
                    c.consumer_created,c.admission_floor,c.admission_sequence
                FROM identity.recovery_checkpoint c
                WHERE NOT $8 AND c.organization_id=$1::uuid AND c.consumer=$2 AND c.generation=$3
                UNION ALL
                SELECT t.organization_id,t.consumer,t.generation,t.events_created,t.exhaustion_created,
                    t.consumer_created,t.admission_floor,NULL::bigint
                FROM identity.recovery_retired t JOIN identity.recovery_checkpoint c
                    ON c.organization_id=t.organization_id AND c.consumer=t.consumer AND c.generation>t.generation
                WHERE $8 AND t.organization_id=$1::uuid AND t.consumer=$2 AND t.generation=$3
                    AND t.pruned_through=t.last_advisory
             ), attribution AS (
                SELECT organization_id,consumer,generation,source_sequence,hold_id
                FROM identity.held_admission_confirmation WHERE NOT $9
                UNION ALL
                SELECT organization_id,consumer,generation,source_sequence,hold_id
                FROM identity.held_admission_cancellation WHERE $9
             ), finalization AS (
                SELECT organization_id,consumer,generation,source_sequence,event_id,frame,
                    NULL::uuid AS occupied_event,NULL::bytea AS occupied_frame,
                    events_created,exhaustion_created,consumer_created
                FROM identity.admission_confirmation WHERE NOT $9
                UNION ALL
                SELECT organization_id,consumer,generation,source_sequence,pending_event,pending_frame,
                    occupied_event,occupied_frame,events_created,exhaustion_created,consumer_created
                FROM identity.admission_cancellation WHERE $9
             )
             SELECT x.hold_id::text,a.event_id::text,a.frame,a.occupied_event::text,a.occupied_frame,
                CASE WHEN x.hold_id IS NULL THEN true ELSE coalesce(
                    a.source_sequence<=b.admission_floor
                    AND (b.admission_sequence IS NULL OR b.admission_sequence>a.source_sequence)
                    AND a.events_created=b.events_created AND a.exhaustion_created=b.exhaustion_created
                    AND a.consumer_created=b.consumer_created
                    AND h.generation>0 AND h.generation<=b.generation
                    AND ((h.generation=b.generation AND h.events_created=b.events_created
                          AND h.exhaustion_created=b.exhaustion_created AND h.consumer_created=b.consumer_created)
                        OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                            WHERE t.organization_id=b.organization_id AND t.consumer=b.consumer
                              AND t.generation=h.generation AND t.generation<b.generation
                              AND t.events_created=h.events_created AND t.exhaustion_created=h.exhaustion_created
                              AND t.consumer_created=h.consumer_created AND t.pruned_through=t.last_advisory))
                    AND ((r.hold_id IS NULL AND c.maintenance_hold_id=x.hold_id)
                        OR (r.generation>=b.generation AND r.generation<=c.generation
                          AND c.maintenance_hold_id IS DISTINCT FROM x.hold_id
                          AND ((r.generation=c.generation AND r.events_created=c.events_created
                            AND r.exhaustion_created=c.exhaustion_created AND r.consumer_created=c.consumer_created)
                            OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                                WHERE t.organization_id=b.organization_id AND t.consumer=b.consumer
                                  AND t.generation=r.generation AND t.generation<c.generation
                                  AND t.events_created=r.events_created AND t.exhaustion_created=r.exhaustion_created
                                  AND t.consumer_created=r.consumer_created AND t.pruned_through=t.last_advisory))))
                    AND NOT EXISTS (SELECT 1 FROM identity.pending_replay_intent i
                        WHERE i.organization_id=b.organization_id AND i.consumer=b.consumer
                          AND i.generation=b.generation AND i.source_sequence=x.source_sequence
                          AND i.hold_id IS DISTINCT FROM x.hold_id)
                    AND NOT EXISTS (SELECT 1 FROM identity.admission_cancellation k
                        WHERE NOT $9 AND k.organization_id=b.organization_id AND k.consumer=b.consumer
                          AND k.generation=b.generation AND k.source_sequence=x.source_sequence)
                    AND NOT EXISTS (SELECT 1 FROM identity.admission_confirmation k
                        WHERE $9 AND k.organization_id=b.organization_id AND k.consumer=b.consumer
                          AND k.generation=b.generation AND k.source_sequence=x.source_sequence),false) END
             FROM boundary b
             JOIN identity.recovery_checkpoint c ON c.organization_id=b.organization_id AND c.consumer=b.consumer
             LEFT JOIN attribution x ON x.organization_id=b.organization_id
                AND x.consumer=b.consumer AND x.generation=b.generation AND x.source_sequence=$4
             LEFT JOIN finalization a ON a.organization_id=x.organization_id
                AND a.consumer=x.consumer AND a.generation=x.generation AND a.source_sequence=x.source_sequence
             LEFT JOIN identity.maintenance_hold h ON h.organization_id=x.organization_id
                AND h.consumer=x.consumer AND h.hold_id=x.hold_id
             LEFT JOIN identity.maintenance_release r ON r.organization_id=x.organization_id
                AND r.consumer=x.consumer AND r.hold_id=x.hold_id
             WHERE b.events_created=$5 AND b.exhaustion_created=$6 AND b.consumer_created=$7
                AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(generation).bind(sequence)
            .bind(pin[0]).bind(pin[1]).bind(pin[2]).bind(retired).bind(occupied.is_some())
            .fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (stored_hold,id,stored,occupant_id,occupant_frame,valid)=row.ok_or(InboxError::TerminalConflict)?;
        if !valid { return Err(InboxError::TerminalConflict); }
        let found=match (stored_hold,id,stored) {
            (None,None,None) if occupant_id.is_none() && occupant_frame.is_none()=>false,
            (Some(h),Some(id),Some(f))=>{
                if h!=uuid(&hold.hold_id) || id!=uuid(envelope.id().as_bytes()) || f!=frame {
                    return Err(InboxError::Collision);
                }
                match (occupied,occupant_id,occupant_frame) {
                    (None,None,None)=>(),
                    (Some(expected),Some(id),Some(frame))=>{
                        if id!=uuid(expected.id().as_bytes()) || frame!=expected.encode() {
                            return Err(InboxError::Collision);
                        }
                    }
                    _=>return Err(InboxError::TerminalConflict),
                }
                true
            }
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(found)
    }

    /// Read a recorded observation, not the current broker/terminal state.
    pub async fn inspect_missing_publication_review(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,review_id:[u8;16],pin:[&str;3],retired:bool)
        ->Result<Option<(u64,ReplayIntentStatus,TerminalOutcome)>,InboxError>
    {
        if review_id==[0;16] || hold.hold_id==[0;16] || hold.generation==0 || sequence==0 {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let bounded=|n:u64|i64::try_from(n).map_err(|_|InboxError::InvalidTerminalDecision);
        let generation=bounded(hold.generation)?;
        let sequence=bounded(sequence)?;
        let frame=envelope.encode();
        self.validate_frame(&envelope.subject(),&frame)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(Option<i64>,Option<i64>,Option<String>,Option<String>,Option<Vec<u8>>,
            Option<i64>,Option<bool>,Option<String>,bool)>=sqlx::query_as(
            "WITH boundary AS (
                SELECT c.organization_id,c.consumer,c.generation,c.events_created,c.exhaustion_created,
                    c.consumer_created,c.admission_floor,c.admission_sequence,c.admission_event,c.admission_frame
                FROM identity.recovery_checkpoint c
                WHERE NOT $8 AND c.organization_id=$1::uuid AND c.consumer=$2 AND c.generation=$3
                UNION ALL
                SELECT t.organization_id,t.consumer,t.generation,t.events_created,t.exhaustion_created,
                    t.consumer_created,t.admission_floor,NULL::bigint,NULL::uuid,NULL::bytea
                FROM identity.recovery_retired t JOIN identity.recovery_checkpoint c
                    ON c.organization_id=t.organization_id AND c.consumer=t.consumer AND c.generation>t.generation
                WHERE $8 AND t.organization_id=$1::uuid AND t.consumer=$2 AND t.generation=$3
                    AND t.pruned_through=t.last_advisory
             )
             SELECT x.generation,x.source_sequence,x.hold_id::text,x.event_id::text,x.frame,
                x.source_high,x.replay_intent,x.terminal,
                CASE WHEN x.review_id IS NULL THEN true ELSE coalesce(
                    x.generation=b.generation AND x.events_created=b.events_created
                    AND x.exhaustion_created=b.exhaustion_created AND x.consumer_created=b.consumer_created
                    AND x.source_high>=x.source_sequence-1
                    AND h.generation>0 AND h.generation<=b.generation
                    AND ((h.generation=b.generation AND h.events_created=b.events_created
                        AND h.exhaustion_created=b.exhaustion_created AND h.consumer_created=b.consumer_created)
                        OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                            WHERE t.organization_id=b.organization_id AND t.consumer=b.consumer
                              AND t.generation=h.generation AND t.generation<b.generation
                              AND t.events_created=h.events_created AND t.exhaustion_created=h.exhaustion_created
                              AND t.consumer_created=h.consumer_created AND t.pruned_through=t.last_advisory))
                    AND ((r.hold_id IS NULL AND c.maintenance_hold_id=x.hold_id)
                        OR (r.generation>=b.generation AND r.generation<=c.generation
                            AND c.maintenance_hold_id IS DISTINCT FROM x.hold_id
                            AND ((r.generation=c.generation AND r.events_created=c.events_created
                              AND r.exhaustion_created=c.exhaustion_created AND r.consumer_created=c.consumer_created)
                              OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                                WHERE t.organization_id=b.organization_id AND t.consumer=b.consumer
                                  AND t.generation=r.generation AND t.generation<c.generation
                                  AND t.events_created=r.events_created AND t.exhaustion_created=r.exhaustion_created
                                  AND t.consumer_created=r.consumer_created AND t.pruned_through=t.last_advisory))))
                    AND (NOT x.replay_intent OR i.source_sequence IS NOT NULL)
                    AND (i.source_sequence IS NULL OR (i.hold_id=x.hold_id AND i.event_id=x.event_id
                        AND i.frame=x.frame AND i.events_created=b.events_created
                        AND i.exhaustion_created=b.exhaustion_created AND i.consumer_created=b.consumer_created))
                    AND ((NOT $8 AND b.admission_sequence=x.source_sequence AND b.admission_event=x.event_id
                          AND b.admission_frame=x.frame AND x.source_sequence>b.admission_floor
                          AND c.maintenance_hold_id=x.hold_id AND a.source_sequence IS NULL AND k.source_sequence IS NULL)
                        OR (x.source_sequence<=b.admission_floor
                          AND (b.admission_sequence IS NULL OR b.admission_sequence>x.source_sequence)
                          AND ((a.source_sequence IS NOT NULL AND k.source_sequence IS NULL
                            AND a.event_id=x.event_id AND a.frame=x.frame AND a.events_created=b.events_created
                            AND a.exhaustion_created=b.exhaustion_created AND a.consumer_created=b.consumer_created)
                            OR (k.source_sequence IS NOT NULL AND a.source_sequence IS NULL
                            AND k.pending_event=x.event_id AND k.pending_frame=x.frame AND k.events_created=b.events_created
                            AND k.exhaustion_created=b.exhaustion_created AND k.consumer_created=b.consumer_created)))),
                    false) END
             FROM boundary b
             JOIN identity.recovery_checkpoint c ON c.organization_id=b.organization_id AND c.consumer=b.consumer
             LEFT JOIN identity.held_missing_publication_review x ON x.organization_id=b.organization_id
                AND x.consumer=b.consumer AND x.review_id=$4::uuid
             LEFT JOIN identity.maintenance_hold h ON h.organization_id=x.organization_id
                AND h.consumer=x.consumer AND h.hold_id=x.hold_id
             LEFT JOIN identity.maintenance_release r ON r.organization_id=x.organization_id
                AND r.consumer=x.consumer AND r.hold_id=x.hold_id
             LEFT JOIN identity.pending_replay_intent i ON i.organization_id=x.organization_id
                AND i.consumer=x.consumer AND i.generation=x.generation AND i.source_sequence=x.source_sequence
             LEFT JOIN identity.admission_confirmation a ON a.organization_id=x.organization_id
                AND a.consumer=x.consumer AND a.generation=x.generation AND a.source_sequence=x.source_sequence
             LEFT JOIN identity.admission_cancellation k ON k.organization_id=x.organization_id
                AND k.consumer=x.consumer AND k.generation=x.generation AND k.source_sequence=x.source_sequence
             WHERE b.events_created=$5 AND b.exhaustion_created=$6 AND b.consumer_created=$7
                AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id)
                AND ($8 OR identity.replay_intents_consistent(c.organization_id,c.consumer,c.generation))",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(generation).bind(uuid(&review_id))
            .bind(pin[0]).bind(pin[1]).bind(pin[2]).bind(retired)
            .fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (g,seq,h,id,stored,high,intent,terminal,valid)=row.ok_or(InboxError::TerminalConflict)?;
        let found=match (g,seq,h,id,stored,high,intent,terminal) {
            (None,None,None,None,None,None,None,None) if valid=>None,
            (Some(g),Some(seq),Some(h),Some(id),Some(f),Some(high),Some(intent),Some(terminal))=>{
                if g!=generation || seq!=sequence || h!=uuid(&hold.hold_id)
                    || id!=uuid(envelope.id().as_bytes()) || f!=frame { return Err(InboxError::Collision); }
                if !valid || high<sequence-1 { return Err(InboxError::TerminalConflict); }
                let terminal=match terminal.as_str() {
                    "missing"=>TerminalOutcome::Missing,
                    "applied"=>TerminalOutcome::Applied,
                    "quarantined"=>TerminalOutcome::Quarantined,
                    _=>return Err(InboxError::TerminalConflict),
                };
                Some((high as u64,if intent {ReplayIntentStatus::Pending} else {ReplayIntentStatus::Absent},terminal))
            }
            _=>return Err(InboxError::TerminalConflict),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(found)
    }

    /// Append a missing-publication review, without changing admission.
    pub async fn record_missing_publication_review(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,review_id:[u8;16],source_high:u64,
        intent:ReplayIntentStatus,terminal:TerminalOutcome,pin:[&str;3])->Result<ReviewDisposition,InboxError>
    {
        if review_id==[0;16] || hold.hold_id==[0;16] || sequence==0 || source_high<sequence-1 {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let bounded=|n:u64|i64::try_from(n).map_err(|_|InboxError::InvalidTerminalDecision);
        let generation=bounded(hold.generation)?;
        if generation==0 { return Err(InboxError::InvalidTerminalDecision); }
        let sequence=bounded(sequence)?;
        let source_high=bounded(source_high)?;
        let intent=match intent {
            ReplayIntentStatus::Absent=>false,
            ReplayIntentStatus::Pending=>true,
            _=>return Err(InboxError::InvalidTerminalDecision),
        };
        let terminal=match terminal {
            TerminalOutcome::Missing=>"missing",
            TerminalOutcome::Applied=>"applied",
            TerminalOutcome::Quarantined=>"quarantined",
        };
        let frame=envelope.encode();
        self.validate_frame(&envelope.subject(),&frame)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let result:String=sqlx::query_scalar(
            "SELECT identity.record_held_missing_publication_review($1::uuid,$2,$3::uuid,$4::uuid,$5,$6,$7,$8::uuid,$9,$10,$11,$12,$13,$14)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&review_id)).bind(uuid(&hold.hold_id))
            .bind(generation).bind(sequence).bind(source_high).bind(uuid(envelope.id().as_bytes()))
            .bind(&frame).bind(intent).bind(terminal).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        let disposition=match result.as_str() {
            "recorded"=>ReviewDisposition::Recorded,
            "duplicate"=>ReviewDisposition::Duplicate,
            _=>return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(disposition)
    }

    /// Separate held confirmation. The checkpoint lock binds the
    /// exact active maintenance reference as well as frame and sequence.
    pub async fn confirm_held_admission(&self,pool:&PgPool,envelope:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,pin:[&str;3])->Result<(),InboxError>
    {
        if hold.hold_id==[0;16] { return Err(InboxError::InvalidTerminalDecision); }
        let generation=i64::try_from(hold.generation).ok().filter(|n|*n>0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let sequence=i64::try_from(sequence).ok().filter(|n|*n>0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let frame=envelope.encode();
        let event=self.validate_frame(&envelope.subject(),&frame)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let result:String=sqlx::query_scalar(
            "SELECT identity.confirm_held_recovery_admission($1::uuid,$2,$3::uuid,$4,$5::uuid,$6,$7,$8,$9,$10)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&hold.hold_id))
            .bind(generation).bind(uuid(event.id().as_bytes())).bind(&frame).bind(sequence)
            .bind(pin[0]).bind(pin[1]).bind(pin[2]).fetch_one(&mut *tx).await.map_err(registration_error)?;
        if result!="confirmed" { return Err(InboxError::Storage); }
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(())
    }

    /// Recover exact current-generation occupied-sequence cancellation.
    /// No broker request, mutation or implicit release is performed.
    pub async fn inspect_admission_cancellation(&self,pool:&PgPool,pending:&EventEnvelope,
        generation:u64,sequence:u64,pin:[&str;3])->Result<Option<AdmissionCancellationReceipt>,InboxError>
    {
        let g=i64::try_from(generation).ok().filter(|n|*n>0).ok_or(InboxError::InvalidTerminalDecision)?;
        let seq=i64::try_from(sequence).ok().filter(|n|*n>0).ok_or(InboxError::InvalidTerminalDecision)?;
        let frame=pending.encode();
        self.validate_frame(&pending.subject(),&frame)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let row:Option<(Option<String>,Option<Vec<u8>>,Option<String>,Option<Vec<u8>>,bool)>=sqlx::query_as(
            "SELECT a.pending_event::text,a.pending_frame,a.occupied_event::text,a.occupied_frame,
                CASE WHEN a.pending_event IS NULL THEN true ELSE
                    a.events_created=c.events_created AND a.exhaustion_created=c.exhaustion_created
                    AND a.consumer_created=c.consumer_created AND a.source_sequence<=c.admission_floor
                    AND (c.admission_sequence IS NULL OR c.admission_sequence>a.source_sequence)
                AND NOT EXISTS(SELECT 1 FROM identity.admission_confirmation x
                    WHERE x.organization_id=c.organization_id AND x.consumer=c.consumer
                      AND x.generation=c.generation AND x.source_sequence=a.source_sequence) END
             FROM identity.recovery_checkpoint c
             LEFT JOIN identity.admission_cancellation a ON a.organization_id=c.organization_id
                AND a.consumer=c.consumer AND a.generation=c.generation AND a.source_sequence=$4
             WHERE c.organization_id=$1::uuid AND c.consumer=$2 AND c.generation=$3
                AND c.events_created=$5 AND c.exhaustion_created=$6 AND c.consumer_created=$7",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(g).bind(seq)
            .bind(pin[0]).bind(pin[1]).bind(pin[2]).fetch_optional(&mut *tx).await.map_err(|_|InboxError::Storage)?;
        let (id,stored,occupant_id,occupant_frame,valid)=row.ok_or(InboxError::TerminalConflict)?;
        if !valid { return Err(InboxError::TerminalConflict); }
        let receipt=match (id,stored,occupant_id,occupant_frame) {
            (None,None,None,None)=>None,
            (Some(id),Some(stored),Some(occupant_id),Some(occupant_frame))=>{
                if id!=uuid(pending.id().as_bytes()) || stored!=frame { return Err(InboxError::Collision); }
                let occupant=EventEnvelope::decode(&occupant_frame).map_err(|_|InboxError::InvalidEnvelope)?;
                self.validate_frame(&occupant.subject(),&occupant_frame)?;
                if occupant_id!=uuid(occupant.id().as_bytes()) || occupant.id()==pending.id() {
                    return Err(InboxError::Collision);
                }
                Some(AdmissionCancellationReceipt{generation,sequence,occupant})
            }
            _=>return Err(InboxError::Storage),
        };
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(receipt)
    }

    /// Record cancellation only with trusted occupied-sequence evidence.
    /// This does not mark the original event as delivered or processed.
    pub async fn cancel_fenced_admission(
        &self, pool: &PgPool, pending: &EventEnvelope, sequence: u64,
        occupied: &EventEnvelope, pin: [&str; 3],
    ) -> Result<(), InboxError> {
        let pending_frame = pending.encode();
        let occupied_frame = occupied.encode();
        self.validate_frame(&pending.subject(), &pending_frame)?;
        self.validate_frame(&occupied.subject(), &occupied_frame)?;
        if pending.id() == occupied.id() {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let sequence = i64::try_from(sequence).ok().filter(|n| *n>0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let mut tx = pool.begin().await.map_err(|_| InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let result: String = sqlx::query_scalar(
            "SELECT identity.cancel_fenced_admission($1::uuid,$2,$3::uuid,$4,$5,$6::uuid,$7,$8,$9,$10)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(pending.id().as_bytes()))
            .bind(&pending_frame).bind(sequence).bind(uuid(occupied.id().as_bytes()))
            .bind(&occupied_frame).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        if result != "cancelled" {
            return Err(InboxError::Storage);
        }
        tx.commit().await.map_err(|_| InboxError::Storage)?;
        Ok(())
    }

    /// Explicit cancellation binds the active hold at the same checkpoint lock.
    pub async fn cancel_held_admission(&self,pool:&PgPool,pending:&EventEnvelope,
        hold:MaintenanceHoldCommand,sequence:u64,occupied:&EventEnvelope,pin:[&str;3])->Result<(),InboxError>
    {
        if hold.hold_id==[0;16] || pending.id()==occupied.id() {
            return Err(InboxError::InvalidTerminalDecision);
        }
        let generation=i64::try_from(hold.generation).ok().filter(|n|*n>0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let sequence=i64::try_from(sequence).ok().filter(|n|*n>0)
            .ok_or(InboxError::InvalidTerminalDecision)?;
        let pending_frame=pending.encode();
        let occupied_frame=occupied.encode();
        self.validate_frame(&pending.subject(),&pending_frame)?;
        self.validate_frame(&occupied.subject(),&occupied_frame)?;
        let mut tx=pool.begin().await.map_err(|_|InboxError::Storage)?;
        self.verify_marker(&mut tx).await?;
        let result:String=sqlx::query_scalar(
            "SELECT identity.cancel_held_recovery_admission($1::uuid,$2,$3::uuid,$4,$5::uuid,$6,$7,$8::uuid,$9,$10,$11,$12)",
        ).bind(&self.organization).bind(self.consumer.as_str()).bind(uuid(&hold.hold_id))
            .bind(generation).bind(uuid(pending.id().as_bytes())).bind(&pending_frame).bind(sequence)
            .bind(uuid(occupied.id().as_bytes())).bind(&occupied_frame).bind(pin[0]).bind(pin[1]).bind(pin[2])
            .fetch_one(&mut *tx).await.map_err(registration_error)?;
        if result!="cancelled" { return Err(InboxError::Storage); }
        tx.commit().await.map_err(|_|InboxError::Storage)?;
        Ok(())
    }

    fn validate_frame(&self, subject: &str, frame: &[u8]) -> Result<EventEnvelope, InboxError> {
        let event = EventEnvelope::decode_for_subject(subject, frame)
            .map_err(|_| InboxError::InvalidEnvelope)?;
        if event.encode() != frame {
            return Err(InboxError::InvalidEnvelope);
        }
        if event.scope() != self.scope {
            return Err(InboxError::ScopeMismatch);
        }
        Ok(event)
    }

    async fn verify_marker(&self, conn: &mut PgConnection) -> Result<(), InboxError> {
        let marker: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM r_suite.organization_identity
             WHERE singleton AND organization_id=$1::uuid)",
        ).bind(&self.organization).fetch_one(conn).await
            .map_err(|_| InboxError::Storage)?;
        if !marker {
            return Err(InboxError::ScopeMismatch);
        }
        Ok(())
    }
}

fn registration_error(error: sqlx::Error) -> InboxError {
    if let Some(db) = error.as_database_error() {
        if db.is_unique_violation() {
            return InboxError::Collision;
        }
        if db.code().as_deref() == Some("55000") {
            return InboxError::TerminalConflict;
        }
    }
    InboxError::Storage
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
