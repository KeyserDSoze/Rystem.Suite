//! Isolated read-only broker recovery; fixed reviewed stream incarnation.
use crate::producer::ScopedProducer;
use crate::repository::{CheckpointResolution, InboxError, InboxRepository, TerminalOutcome, IncidentDisposition, IncidentSnapshot, IncidentReason, ReviewDisposition, SaturationResolutionCommand, CommittedSealReceipt, CommittedRotationReceipt, ResolutionStatus, ActivationDisposition, MaintenanceHoldCommand, MaintenanceHoldStatus, MaintenanceDisposition, GapSealCommand, GapRangeSealCommand, MixedGapSlot, MixedGapProgressState, MixedGapProgressSlot, SealDisposition, ReplayIntentStatus, ReviewedRotation, ReviewedMaintenanceBoundary, RotationRecoveryStatus, ActivationStatus, MaintenanceReceipt, AdmissionFinalization};
use async_nats::{Client, Request};
use base64::{engine::general_purpose::STANDARD, Engine};
use r_suite_messaging::{Application, EventEnvelope, EventScope};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{fmt, time::Duration};

const ADVISORY: &str = "$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.EVENTS.IDENTITY";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    InvalidEvidence,
    IncarnationMismatch,
    Unavailable,
    Inbox(InboxError),
}

/// The first-send boundary distinguishes failure before reservation,
/// uncertainty after reservation, and failure after durable confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxRelayError {
    Reservation(RecoveryError),
    UncertainPublication { sequence:u64, error:RecoveryError },
    Completion { sequence:u64, error:crate::outbox_completion::AdmissionCompletionError },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstPublicationTickError {
    ScopeMismatch,
    Recovery(RecoveryError),
    Claim(crate::outbox_repository::RepositoryError),
    Publication(OutboxRelayError),
}

/// At most one durable operation per explicit relay tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayTick {
    Recovered(crate::outbox_completion::OutboxAdmissionReceipt),
    Published { sequence:u64 },
    Blocked(crate::repository::AdmissionBlockers),
    Idle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayTickError {
    ScopeMismatch,
    Recovery(crate::outbox_completion::RecoveryTickError),
    Blockers(InboxError),
    Publication(FirstPublicationTickError),
}

/// Read-only readiness observation, not an admission capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayReadiness {
    ReadyToProbe { generation:u64, cursor:u64 },
    Blocked(crate::repository::AdmissionBlockers),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayReadinessError {
    ScopeMismatch,
    Database(InboxError),
    Broker(RecoveryError),
    ObservationChanged,
}

/// Process-local counts of completed tick observations, not broker or
/// database totals. No event ID, payload, scope, pin or error text is retained.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelayMetrics {
    pub ticks:u64,
    pub recovered:u64,
    pub published:u64,
    pub idle:u64,
    pub blocked:u64,
    pub errors:u64,
    pub preclaim_unavailable:u64,
    pub uncertain_publication:u64,
    pub uncertain_completion:u64,
}

impl RelayMetrics {
    pub fn record(&mut self,result:&Result<RelayTick,RelayTickError>) {
        self.ticks=self.ticks.saturating_add(1);
        let counter=match result {
            Ok(RelayTick::Recovered(_))=>&mut self.recovered,
            Ok(RelayTick::Published{..})=>&mut self.published,
            Ok(RelayTick::Idle)=>&mut self.idle,
            Ok(RelayTick::Blocked(_))=>&mut self.blocked,
            Err(error)=>{
                self.errors=self.errors.saturating_add(1);
                match error {
                    RelayTickError::Publication(FirstPublicationTickError::Recovery(RecoveryError::Unavailable))=>
                        &mut self.preclaim_unavailable,
                    RelayTickError::Publication(FirstPublicationTickError::Publication(OutboxRelayError::UncertainPublication{..}))=>
                        &mut self.uncertain_publication,
                    RelayTickError::Publication(FirstPublicationTickError::Publication(OutboxRelayError::Completion{..}))=>
                        &mut self.uncertain_completion,
                    _=>return,
                }
            }
        };
        *counter=counter.saturating_add(1);
    }
}

/// Scheduling policy has no database, clock or publication capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayStopReason {
    ScopeMismatch,
    AdmissionBlocked,
    ReviewRequired,
    UncertainPublication,
    CompletionUncertain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayDecision {
    AgainAfter { milliseconds:u64 },
    Stop(RelayStopReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidRelaySchedule;

/// A stopped scheduler cannot resume itself. The operator must review the
/// durable state and explicitly construct a new scheduler to resume work.
pub struct RelaySchedule {
    initial_ms:u64,
    maximum_ms:u64,
    next_ms:u64,
    stopped:Option<RelayStopReason>,
}

impl RelaySchedule {
    pub fn new(initial_ms:u64,maximum_ms:u64)->Result<Self,InvalidRelaySchedule> {
        if initial_ms==0 || initial_ms>maximum_ms || maximum_ms>300_000 {
            return Err(InvalidRelaySchedule);
        }
        Ok(Self{initial_ms,maximum_ms,next_ms:initial_ms,stopped:None})
    }

    pub fn observe(&mut self,result:&Result<RelayTick,RelayTickError>)->RelayDecision {
        if let Some(reason)=self.stopped {
            return RelayDecision::Stop(reason);
        }
        let reason=match result {
            Ok(RelayTick::Recovered(_) | RelayTick::Published{..})=>{
                self.next_ms=self.initial_ms;
                return RelayDecision::AgainAfter{milliseconds:0};
            }
            // Only the verified pre-claim broker read can be retried on
            // transport unavailability. Claim/commit errors are ambiguous.
            Ok(RelayTick::Idle) | Err(RelayTickError::Publication(
                FirstPublicationTickError::Recovery(RecoveryError::Unavailable)))=>{
                let milliseconds=self.next_ms;
                self.next_ms=self.next_ms.saturating_mul(2).min(self.maximum_ms);
                return RelayDecision::AgainAfter{milliseconds};
            }
            Ok(RelayTick::Blocked(_))=>RelayStopReason::AdmissionBlocked,
            Err(RelayTickError::ScopeMismatch | RelayTickError::Publication(
                FirstPublicationTickError::ScopeMismatch))=>RelayStopReason::ScopeMismatch,
            Err(RelayTickError::Publication(FirstPublicationTickError::Publication(
                OutboxRelayError::UncertainPublication{..})))=>RelayStopReason::UncertainPublication,
            Err(RelayTickError::Publication(FirstPublicationTickError::Publication(
                OutboxRelayError::Completion{..})))=>RelayStopReason::CompletionUncertain,
            Err(_)=>RelayStopReason::ReviewRequired,
        };
        self.stopped=Some(reason);
        RelayDecision::Stop(reason)
    }
}

/// A bounded explicit session. Configuration has no production defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayRunConfig {
    lease_seconds:i32,
    initial_ms:u64,
    maximum_ms:u64,
    max_ticks:u32,
}

impl RelayRunConfig {
    pub fn new(lease_seconds:i32,initial_ms:u64,maximum_ms:u64,max_ticks:u32)
        ->Result<Self,InvalidRelaySchedule> {
        RelaySchedule::new(initial_ms,maximum_ms)?;
        if !(1..=300).contains(&lease_seconds) || !(1..=10_000).contains(&max_ticks) {
            return Err(InvalidRelaySchedule);
        }
        Ok(Self{lease_seconds,initial_ms,maximum_ms,max_ticks})
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayRunExit { Shutdown, TickBudget, Policy(RelayStopReason) }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayRunReport {
    pub exit:RelayRunExit,
    pub metrics:RelayMetrics,
}

/// Cloneable one-way local shutdown capability. No reset or raw sender access.
#[derive(Clone)]
pub struct RelayShutdownHandle(tokio::sync::watch::Sender<bool>);

/// Unique session signal. Dropping every handle also requests shutdown.
pub struct RelayStopSignal(tokio::sync::watch::Receiver<bool>);

pub fn relay_shutdown_channel()->(RelayShutdownHandle,RelayStopSignal) {
    let (sender,receiver)=tokio::sync::watch::channel(false);
    (RelayShutdownHandle(sender),RelayStopSignal(receiver))
}

impl RelayShutdownHandle {
    pub fn request_stop(&self) {
        self.0.send_replace(true);
    }
}

/// Single-use local supervision bound to a reviewed broker incarnation.
/// Started without a report means the invocation may have been abandoned;
/// it cannot be automatically rearmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaySupervisorState {
    Ready,
    Started,
    Finished(RelayRunReport),
}

/// Local classification of an abandoned invocation, never durable evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayInterruption {
    BetweenTicks,
    TickOutcomeUnknown,
}

/// Local termination observation, not a durable recovery receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPostSessionOutcome {
    Finished(RelayRunReport),
    Abandoned { interruption:RelayInterruption, metrics:RelayMetrics },
}

/// Bounded database observation. Not a complete or atomic backlog snapshot
/// and never permission to restart, reconcile or publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPostSessionReview {
    pub outcome:RelayPostSessionOutcome,
    pub blockers:crate::repository::AdmissionBlockers,
    pub backlog:crate::outbox_completion::BacklogPage,
}

/// Explicit enrichment of the database review. None means the pinned
/// database showed no pending reservation; the broker was not consulted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPostSessionEvidence {
    pub database:RelayPostSessionReview,
    pub pending:Option<PendingTerminalObservation>,
}

/// Recommended next investigation, not an executable recovery command.
/// No variant authorizes a restart, confirmation, cancellation or resend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayRecoveryReview {
    InspectBacklog,
    InspectMaintenanceBoundary,
    InspectUnallocatedReservation,
    InspectMissingPublication,
    InspectMissingPublicationWithTerminal,
    InspectRetainedConfirmation,
    InspectDistinctOccupant,
    InspectConflictingTerminalEvidence,
}

impl RelayPostSessionEvidence {
    pub fn next_review(&self)->Result<RelayRecoveryReview,RecoveryError> {
        classify_relay_recovery_review(&self.database.blockers,self.pending)
    }
}

/// Pure classification of an observation, even if supplied by an untrusted
/// caller. Validate the observation shape before considering maintenance.
pub(crate) fn classify_relay_recovery_review(
    blockers:&crate::repository::AdmissionBlockers,pending:Option<PendingTerminalObservation>,
)->Result<RelayRecoveryReview,RecoveryError> {
    use RelayRecoveryReview as Review;
    if blockers.generation==0 || blockers.generation>i64::MAX as u64
        || blockers.cursor>i64::MAX as u64 || blockers.pending_reservation!=pending.is_some() {
        return Err(RecoveryError::InvalidEvidence);
    }
    let review=match pending {
        None=>Review::InspectBacklog,
        Some(PendingTerminalObservation::Pending{position,terminal})=>{
            let allocated=|sequence:u64,high:u64| sequence>0 && sequence<=high && high<=i64::MAX as u64;
            match position {
                PendingSequenceStatus::Unallocated{sequence,source_high}
                    if sequence>0 && sequence<=i64::MAX as u64 && source_high.checked_add(1)==Some(sequence)=>
                    if terminal==TerminalOutcome::Missing {Review::InspectUnallocatedReservation}
                    else {Review::InspectConflictingTerminalEvidence},
                PendingSequenceStatus::AllocatedMissing{sequence,source_high}
                    if allocated(sequence,source_high)=>
                    if terminal==TerminalOutcome::Missing {Review::InspectMissingPublication}
                    else {Review::InspectMissingPublicationWithTerminal},
                PendingSequenceStatus::ExactRetainedPublication{sequence,source_high}
                    if allocated(sequence,source_high)=>Review::InspectRetainedConfirmation,
                PendingSequenceStatus::DistinctRetainedOccupant{sequence,source_high}
                    if allocated(sequence,source_high)=>
                    if terminal==TerminalOutcome::Missing {Review::InspectDistinctOccupant}
                    else {Review::InspectConflictingTerminalEvidence},
                _=>return Err(RecoveryError::InvalidEvidence),
            }
        }
        Some(PendingTerminalObservation::Idle)=>return Err(RecoveryError::InvalidEvidence),
    };
    if blockers.sealed || blockers.incident_latched || blockers.activation_pending || blockers.maintenance_held {
        return Ok(Review::InspectMaintenanceBoundary);
    }
    Ok(review)
}

/// Explicit reviewed checkpoint/sequence, not a broker fence or receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayConfirmationReference {
    pub generation:u64,
    pub cursor:u64,
    pub sequence:u64,
}

/// Exact database generation to inspect with the configured incarnation.
/// The caller selects the original boundary; never discover a replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayFinalizationBoundary {
    Current { generation:u64 },
    Retired { generation:u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPostSessionError {
    ScopeMismatch,
    IncarnationMismatch,
    NotStarted,
    InvalidLimit,
    Database(InboxError),
    Backlog(crate::outbox_completion::AdmissionCompletionError),
    PendingEvidence(RecoveryError),
    ReviewMismatch,
    ObservationChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaySupervisorError {
    ScopeMismatch,
    IncarnationMismatch,
    AlreadyStarted,
}

pub struct RelaySupervisor {
    scope:EventScope,
    pin:Incarnation,
    config:RelayRunConfig,
    state:RelaySupervisorState,
    progress:RelayMetrics,
    phase:RelayInterruption,
}

impl RelaySupervisor {
    pub fn new(scope:EventScope,pin:Incarnation,config:RelayRunConfig)->Result<Self,RelaySupervisorError> {
        if scope.application()!=Application::Identity {
            return Err(RelaySupervisorError::ScopeMismatch);
        }
        Ok(Self{scope,pin,config,state:RelaySupervisorState::Ready,
            progress:RelayMetrics::default(),phase:RelayInterruption::BetweenTicks})
    }

    pub fn state(&self)->RelaySupervisorState { self.state }

    /// Completed tick observations only, including after an abandoned future.
    /// No outcome is inferred for an interrupted tick.
    pub fn progress(&self)->RelayMetrics { self.progress }

    /// Available after an invocation has been abandoned, not during the
    /// exclusive mutable borrow of a running session. Neither outcome
    /// authorizes a restart or proves that a publication did not occur.
    pub fn interruption(&self)->Option<RelayInterruption> {
        if self.state==RelaySupervisorState::Started {Some(self.phase)} else {None}
    }

    pub(crate) async fn run<F>(&mut self,scope:EventScope,pin:&Incarnation,
        stop:RelayStopSignal,tick:F,
    )->Result<RelayRunReport,RelaySupervisorError>
    where F:std::ops::AsyncFnMut()->Result<RelayTick,RelayTickError> {
        if scope!=self.scope {
            return Err(RelaySupervisorError::ScopeMismatch);
        }
        if pin!=&self.pin {
            return Err(RelaySupervisorError::IncarnationMismatch);
        }
        if self.state!=RelaySupervisorState::Ready {
            return Err(RelaySupervisorError::AlreadyStarted);
        }
        self.state=RelaySupervisorState::Started;
        let report=drive_relay_session_with_progress(self.config,stop,tick,&mut self.progress,&mut self.phase).await;
        self.state=RelaySupervisorState::Finished(report);
        Ok(report)
    }
}

fn shutdown_requested(stop:&RelayStopSignal)->bool {
    *stop.0.borrow() || stop.0.has_changed().is_err()
}

/// Interrupt inter-tick waits only. A latched signal or closed channel
/// stops the session; no caller can clear a requested stop.
async fn wait_relay_delay(stop:&mut RelayStopSignal,milliseconds:u64)->bool {
    let delay=tokio::time::sleep(Duration::from_millis(milliseconds));
    tokio::pin!(delay);
    loop {
        if shutdown_requested(stop) {return true;}
        tokio::select! {
            biased;
            changed=stop.0.changed()=>{
                if changed.is_err() || shutdown_requested(stop) {return true;}
            }
            _=&mut delay=>return shutdown_requested(stop),
        }
    }
}

/// A caller-owned future, not a spawned task. The signal is cooperative:
/// never cancel an in-flight tick or convert a lost response into a retry.
pub(crate) async fn drive_relay_session<F>(
    config:RelayRunConfig,stop:RelayStopSignal,tick:F,
)->RelayRunReport
where F:std::ops::AsyncFnMut()->Result<RelayTick,RelayTickError> {
    let mut metrics=RelayMetrics::default();
    let mut phase=RelayInterruption::BetweenTicks;
    drive_relay_session_with_progress(config,stop,tick,&mut metrics,&mut phase).await
}

/// The same driver records each returned tick directly in caller-owned metrics.
/// Both entry points supply fresh counters; this is not a resumable session.
async fn drive_relay_session_with_progress<F>(
    config:RelayRunConfig,mut stop:RelayStopSignal,mut tick:F,metrics:&mut RelayMetrics,
    phase:&mut RelayInterruption,
)->RelayRunReport
where F:std::ops::AsyncFnMut()->Result<RelayTick,RelayTickError> {
    let mut schedule=RelaySchedule::new(config.initial_ms,config.maximum_ms)
        .expect("validated session configuration");
    let exit=loop {
        if shutdown_requested(&stop) {break RelayRunExit::Shutdown;}
        *phase=RelayInterruption::TickOutcomeUnknown;
        let result=tick().await;
        metrics.record(&result);
        *phase=RelayInterruption::BetweenTicks;
        let milliseconds=match schedule.observe(&result) {
            RelayDecision::Stop(reason)=>break RelayRunExit::Policy(reason),
            RelayDecision::AgainAfter{milliseconds}=>milliseconds,
        };
        if shutdown_requested(&stop) {break RelayRunExit::Shutdown;}
        if metrics.ticks>=u64::from(config.max_ticks) {break RelayRunExit::TickBudget;}
        if wait_relay_delay(&mut stop,milliseconds).await {break RelayRunExit::Shutdown;}
    };
    RelayRunReport{exit,metrics:*metrics}
}

/// A new committed rotation or observation of the exact prior commit.
#[derive(Debug)]
pub enum RotationRecovery {
    Committed(CommittedRotationReceipt),
    AlreadyCommitted(RotationRecoveryStatus),
}

/// Result of a single read-only discovery and durable confirmation step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingReconciliation {
    Idle,
    Confirmed { sequence: u64 },
}

/// A read-only observation, never authority to confirm, cancel or resend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingAdmissionObservation {
    Idle,
    MissingRetainedEvidence { sequence: u64 },
    ExactRetainedPublication { sequence: u64 },
    DistinctRetainedOccupant { sequence: u64 },
}

/// A bounded diagnostic against the current pinned source high watermark.
/// Neither absence classification is proof that a late send cannot occur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingSequenceStatus {
    Idle,
    Unallocated { sequence: u64, source_high: u64 },
    AllocatedMissing { sequence: u64, source_high: u64 },
    ExactRetainedPublication { sequence: u64, source_high: u64 },
    DistinctRetainedOccupant { sequence: u64, source_high: u64 },
}

/// Cross-system evidence snapshot, not authority to confirm, resend or cancel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingTerminalObservation {
    Idle,
    Pending { position: PendingSequenceStatus, terminal: TerminalOutcome },
}

/// Durable replay lifecycle with a live observation only while pending.
/// No variant authorizes another send, cancellation or release.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ReplayRecoveryStatus {
    NoIntent,
    Pending(PendingTerminalObservation),
    Confirmed,
    Cancelled,
}

/// A terminal-state snapshot for one retained source sequence.
/// No receipt does not imply exhaustion or confer authority to mutate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceObservation {
    MissingRetainedEvidence { sequence: u64 },
    NoTerminalReceipt { sequence: u64 },
    Applied { sequence: u64 },
    Quarantined { sequence: u64 },
}

/// Read-only observation of the next durable advisory position.
/// Idle does not establish that all exhausted events emitted retained advisories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisoryObservation {
    Idle { next_sequence: u64, high_watermark: u64 },
    Gap { advisory_sequence: u64, high_watermark: u64 },
    Ready { advisory_sequence: u64, source_sequence: u64 },
}

/// A bounded observation of an allocated advisory position, not authority
/// to recreate missing identity or advance the durable cursor.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum GapSuffixEntry {
    Missing { advisory_sequence:u64 },
    Retained { advisory_sequence:u64,source_sequence:u64,event_id:[u8;16] },
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct GapSuffixObservation {
    pub generation:u64,
    pub cursor:u64,
    pub high:u64,
    pub entries:Vec<GapSuffixEntry>,
}

impl GapSuffixObservation {
    /// Validate bounded ordered evidence, without deriving any missing
    /// identity. Previously committed advisories may still be retained,
    /// so the suffix count cannot exceed the total broker message count.
    pub(crate) fn validate(&self,retained_messages:u64,source_high:u64)->Result<(),RecoveryError> {
        let length=self.high.checked_sub(self.cursor).ok_or(RecoveryError::InvalidEvidence)?;
        if self.generation==0 || length==0 || length>MAX_SOURCE_PAGE as u64
            || self.entries.len() as u64!=length
            || !matches!(self.entries.first(),Some(GapSuffixEntry::Missing{..})) {
            return Err(RecoveryError::InvalidEvidence);
        }
        let mut sources=std::collections::BTreeSet::new();
        let mut events=std::collections::BTreeSet::new();
        for (index,entry) in self.entries.iter().enumerate() {
            let expected=self.cursor.checked_add(index as u64+1).ok_or(RecoveryError::InvalidEvidence)?;
            match *entry {
                GapSuffixEntry::Missing{advisory_sequence} if advisory_sequence==expected=>(),
                GapSuffixEntry::Retained{advisory_sequence,source_sequence,event_id}
                    if advisory_sequence==expected && source_sequence>0 && source_sequence<=source_high
                        && event_id!=[0;16] && sources.insert(source_sequence) && events.insert(event_id)=>(),
                _=>return Err(RecoveryError::InvalidEvidence),
            }
        }
        if sources.len() as u64>retained_messages { return Err(RecoveryError::InvalidEvidence); }
        Ok(())
    }
}

/// A committed gap latch, or a fresh observation without an allocated gap.
/// NotObserved does not mean that no earlier incident exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapLatch {
    NotObserved,
    Latched { advisory_sequence: u64, high_watermark: u64, disposition: IncidentDisposition },
}

/// Durable saturation latch; NotObserved never clears an earlier incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaturationLatch {
    NotObserved,
    Latched { high_watermark: u64, disposition: IncidentDisposition },
}

/// Bounded diagnostic preflight; EvidenceComplete is not permission to clear
/// a latch, publish, or rotate. No external maintenance fence is attested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaturationReview {
    NoIncident,
    GapPresent,
    StillSaturated,
    AdvisoryNotDrained,
    PendingAdmission,
    SourceRangeUnsupported,
    SourceMissing { sequence: u64 },
    SourceNotTerminal { sequence: u64 },
    EvidenceComplete { generation: u64, cursor: u64, source_high: u64 },
}

/// A missing advisory has no recoverable identity in this projection.
/// Complete terminal source evidence is not a gap repair or release proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapReview {
    NoGapIncident,
    GapNotCurrent,
    PendingAdmission,
    SourceRangeUnsupported,
    SourceMissing { sequence: u64 },
    SourceNotTerminal { sequence: u64 },
    TerminalEvidenceComplete {
        generation: u64, missing_advisory: u64, advisory_high: u64, source_high: u64,
    },
}

/// Exact operator replay reference; no caller-supplied replacement frame.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct PendingReplayCommand {
    pub hold:MaintenanceHoldCommand,
    pub sequence:u64,
    pub event_id:[u8;16],
}

/// Held reservation recommendation only, never automatic send or
/// cancellation. A finalized intent is linked to the exact original hold;
/// an explicit held confirmation has its own receipt even without intent.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum HeldPendingAction {
    FirstReplayReview,
    InterruptedIntentAmbiguous,
    AllocatedEvidenceMissing,
    ConfirmRetained,
    DistinctOccupantReviewRequired,
    TerminalConflict,
    DurableBlocker,
    Confirmed,
    Cancelled,
    FinalizedWithoutIntent,
}

/// The dispatcher deliberately has no send, release, or diagnostic action.
pub enum HeldFinalizationStep<'a> {
    Confirm,
    Cancel { occupied:&'a EventEnvelope },
}

/// Exact attributed finalization observed after an explicitly selected step.
/// This does not claim that a concurrent trusted operation did not commit it.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum HeldFinalizationOutcome {
    Confirmed { sequence:u64 },
    Cancelled { sequence:u64 },
}

/// Historical evidence only; none of these states authorizes an action.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum RetiredHeldOutcome {
    NoReceipt,
    UnattributedConfirmation,
    UnattributedCancellation,
    Confirmed,
    Cancelled,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(crate) enum RetiredAdmissionKind { NoReceipt, Confirmed, Cancelled }

pub(crate) fn classify_retired_held(kind:RetiredAdmissionKind,intent:ReplayIntentStatus,attributed:bool)
    ->Result<RetiredHeldOutcome,RecoveryError>
{
    use RetiredAdmissionKind as Kind;
    use RetiredHeldOutcome as Outcome;
    match (kind,intent,attributed) {
        (Kind::NoReceipt,ReplayIntentStatus::Absent,false)=>Ok(Outcome::NoReceipt),
        (Kind::Confirmed,ReplayIntentStatus::Absent,false)=>Ok(Outcome::UnattributedConfirmation),
        (Kind::Cancelled,ReplayIntentStatus::Absent,false)=>Ok(Outcome::UnattributedCancellation),
        (Kind::Confirmed,ReplayIntentStatus::Confirmed,_) |
        (Kind::Confirmed,ReplayIntentStatus::Absent,true)=>Ok(Outcome::Confirmed),
        (Kind::Cancelled,ReplayIntentStatus::Cancelled,_) |
        (Kind::Cancelled,ReplayIntentStatus::Absent,true)=>Ok(Outcome::Cancelled),
        _=>Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
    }
}

pub(crate) fn classify_held_pending(intent:ReplayIntentStatus,observation:PendingTerminalObservation)
    ->Result<HeldPendingAction,RecoveryError>
{
    use HeldPendingAction as Action;
    if !matches!(intent,ReplayIntentStatus::Absent|ReplayIntentStatus::Pending) {
        return Err(RecoveryError::InvalidEvidence);
    }
    let PendingTerminalObservation::Pending{position,terminal}=observation else {
        return Err(RecoveryError::InvalidEvidence);
    };
    let missing=terminal==TerminalOutcome::Missing;
    match position {
        PendingSequenceStatus::Unallocated{sequence,source_high}
            if sequence>0 && source_high.checked_add(1)==Some(sequence)=>
            Ok(if !missing {Action::TerminalConflict}
               else if intent==ReplayIntentStatus::Pending {Action::InterruptedIntentAmbiguous}
               else {Action::FirstReplayReview}),
        PendingSequenceStatus::AllocatedMissing{sequence,source_high}
            if sequence>0 && sequence<=source_high=>Ok(Action::AllocatedEvidenceMissing),
        PendingSequenceStatus::ExactRetainedPublication{sequence,source_high}
            if sequence>0 && sequence<=source_high=>Ok(Action::ConfirmRetained),
        PendingSequenceStatus::DistinctRetainedOccupant{sequence,source_high}
            if sequence>0 && sequence<=source_high=>
            Ok(if missing {Action::DistinctOccupantReviewRequired} else {Action::TerminalConflict}),
        _=>Err(RecoveryError::InvalidEvidence),
    }
}

/// Missing publication evidence, not a permission or proof of nonpublication.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum MissingPublicationReason {
    UnallocatedWithoutIntent,
    UnallocatedWithIntent,
    AllocatedWithoutTerminalReceipt,
    AllocatedWithTerminalReceipt,
    ConflictingTerminalEvidence,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct MissingPublicationDiagnostic {
    pub sequence:u64,
    pub source_high:u64,
    pub intent:ReplayIntentStatus,
    pub terminal:TerminalOutcome,
    pub reason:MissingPublicationReason,
}

pub(crate) fn classify_missing_publication(intent:ReplayIntentStatus,observation:PendingTerminalObservation)
    ->Result<MissingPublicationDiagnostic,RecoveryError>
{
    use MissingPublicationReason as Reason;
    if !matches!(intent,ReplayIntentStatus::Absent|ReplayIntentStatus::Pending) {
        return Err(RecoveryError::InvalidEvidence);
    }
    let PendingTerminalObservation::Pending{position,terminal}=observation else {
        return Err(RecoveryError::InvalidEvidence);
    };
    let (sequence,source_high,reason)=match position {
        PendingSequenceStatus::Unallocated{sequence,source_high}
            if sequence>0 && source_high.checked_add(1)==Some(sequence)=>
            (sequence,source_high,if terminal!=TerminalOutcome::Missing {Reason::ConflictingTerminalEvidence}
                else if intent==ReplayIntentStatus::Pending {Reason::UnallocatedWithIntent}
                else {Reason::UnallocatedWithoutIntent}),
        PendingSequenceStatus::AllocatedMissing{sequence,source_high}
            if sequence>0 && sequence<=source_high=>
            (sequence,source_high,if terminal==TerminalOutcome::Missing {Reason::AllocatedWithoutTerminalReceipt}
                else {Reason::AllocatedWithTerminalReceipt}),
        _=>return Err(RecoveryError::InvalidEvidence),
    };
    Ok(MissingPublicationDiagnostic{sequence,source_high,intent,terminal,reason})
}

/// Diagnostic only. The independently enforced producer/topology barrier
/// remains required before an explicit replay.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct PendingReplayReady { pub generation:u64,pub sequence:u64 }

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct GapRetirementCommand {
    pub hold:MaintenanceHoldCommand,
    pub review_id:[u8;16],
}

/// Conservative readiness only; no seal, synthetic advisory or clearance.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum GapRetirementReadiness {
    HoldRequired,
    DurableBlocker,
    BrokerNotDrained,
    EvidenceReady { generation:u64,cursor:u64,source_high:u64,missing_advisory:u64 },
}

/// Read-only readiness for a separate, explicitly bounded range seal.
/// A retained suffix is never eligible for all-missing retirement.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum GapRangeRetirementReadiness {
    HoldRequired,
    DurableBlocker,
    RetainedAdvisories,
    CleanupObservationsPending { remaining:usize },
    BrokerNotDrained,
    EvidenceReady { generation:u64,cursor:u64,source_high:u64,missing_advisory_high:u64 },
}

fn validate_gap_range_command(command:GapRangeSealCommand)->Result<(),RecoveryError> {
    let seal=command.seal;
    if seal.review_id==[0;16] || seal.fence_id==[0;16] || seal.hold.hold_id==[0;16]
        || seal.hold.generation==0 || seal.hold.generation>=i64::MAX as u64
        || command.missing_advisory_high>i64::MAX as u64
        || !matches!(command.missing_advisory_high.checked_sub(seal.cursor),Some(2..=32)) {
        return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
    }
    Ok(())
}

/// A reviewed maintenance request binds the original hold even for
/// saturation, whose low-level reviewed rotation has no hold reference.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct ReviewedMaintenanceCommand {
    pub rotation:ReviewedRotation,
    pub hold:MaintenanceHoldCommand,
}

impl ReviewedMaintenanceCommand {
    pub(crate) fn validate(self)->Result<(u64,u64),RecoveryError> {
        let (generation,cursor)=self.rotation.original_boundary().map_err(RecoveryError::Inbox)?;
        if self.hold.hold_id==[0;16] || self.hold.generation!=generation
            || match self.rotation {
                ReviewedRotation::Gap(c)=>c.hold!=self.hold,
                ReviewedRotation::GapRange(c)=>c.seal.hold!=self.hold,
                ReviewedRotation::Saturation(_)=>false,
            } {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        Ok((generation,cursor))
    }
}

/// A recommendation only. Completed means this named workflow released
/// its hold; another incident or hold may still block current admission.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum MaintenanceNextAction {
    HoldRequired,
    PendingAdmission,
    DurableBlocker,
    BrokerNotDrained,
    RecordMixedManifest,
    CleanupRequired,
    CleanupObservationsPending { remaining:usize },
    Seal,
    PrepareFreshTopology,
    FreshTopologyNotReady,
    Rotate,
    Activate,
    Release,
    Completed,
}

/// Outcome of exactly one explicitly selected maintenance transition.
/// No subsequent action is executed or implied by this result.
#[derive(Debug)]
pub enum MaintenanceStepOutcome {
    SaturationSeal(MaintenanceSeal),
    GapSeal(SealDisposition),
    Rotation(RotationRecovery),
    Activation(ActivationDisposition),
    Release(MaintenanceDisposition),
}

/// A new committed seal or a read-only observation of the exact prior commit.
/// Neither variant is an operational rotation or publication authorization.
#[derive(Debug)]
pub enum MaintenanceSeal {
    Committed(CommittedSealReceipt),
    AlreadyCommitted { source_high: u64 },
}

fn command_uuid(bytes: &[u8;16]) -> String {
    let mut value = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) { value.push('-'); }
        use std::fmt::Write;
        write!(&mut value, "{byte:02x}").expect("String write");
    }
    value
}

/// Bounded, stable broker observation, not an external maintenance fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainSnapshot {
    pub source_high: u64,
    pub source_messages: u64,
    pub advisory_high: u64,
    pub advisory_messages: u64,
    pub pending: u64,
    pub ack_pending: u64,
    pub waiting: u64,
    pub delivered: u64,
    pub ack_floor: u64,
}

impl DrainSnapshot {
    /// Conservative: an exhausted but unacknowledged source may require a
    /// separate operator procedure. Terminal receipts are checked elsewhere.
    pub fn is_drained(&self) -> bool {
        self.source_messages == self.source_high && self.advisory_messages == 0
            && self.pending == 0 && self.ack_pending == 0 && self.waiting == 0
            && self.delivered == self.source_high && self.ack_floor == self.source_high
    }

    /// Only one allocated missing advisory after the original cursor is
    /// eligible. A later retained suffix needs a separate policy.
    pub fn is_gap_retirement_drained(&self,cursor:u64)->bool {
        self.is_drained() && cursor.checked_add(1)==Some(self.advisory_high)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AdvisoryCapacity {
    high: u64,
    messages: u64,
    max_messages: u64,
    bytes: u64,
    max_bytes: u64,
    max_message: u64,
}

impl AdvisoryCapacity {
    fn saturated(self) -> bool {
        // All fields are bounded by i64::MAX and max_message is positive.
        self.messages == self.max_messages
            || self.max_bytes - self.bytes < self.max_message + 512
    }
}

/// Exact server creation identities recorded by a trusted administrator.
/// Never derive the expected pin from untrusted discovery responses.
#[derive(Clone, PartialEq, Eq)]
pub struct Incarnation {
    events: String,
    exhaustion: String,
    consumer: String,
}

impl Incarnation {
    fn values(&self) -> [&str; 3] {
        [&self.events, &self.exhaustion, &self.consumer]
    }

    pub fn new(events: &str, exhaustion: &str, consumer: &str) -> Result<Self, RecoveryError> {
        if [events, exhaustion, consumer].iter().any(|value|
            !(20..=64).contains(&value.len()) || !value.is_ascii()
            || !value.ends_with('Z') || !value.contains('T'))
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(Self {
            events: events.to_owned(), exhaustion: exhaustion.to_owned(),
            consumer: consumer.to_owned(),
        })
    }
}

/// In-process diagnostic continuation, not a durable recovery checkpoint.
/// Private fields prevent callers from extending its original scan boundary.
pub struct SourceScanCursor {
    scope: EventScope,
    pin: Incarnation,
    advisory_next: u64,
    high: u64,
    next: u64,
}

pub struct SourcePage {
    high: u64,
    observations: Vec<SourceObservation>,
    continuation: Option<SourceScanCursor>,
}

impl SourcePage {
    pub fn high_watermark(&self) -> u64 { self.high }
    pub fn observations(&self) -> &[SourceObservation] { &self.observations }
    pub fn continuation(&self) -> Option<&SourceScanCursor> { self.continuation.as_ref() }
    pub fn into_continuation(self) -> Option<SourceScanCursor> { self.continuation }
}

const MAX_SOURCE_PAGE: usize = 32;

/// Construct with the trusted account's authenticated read-only client and
/// administrator pin. Topology replacement must be serialized externally.
pub struct ScopedRecovery {
    client: Client,
    scope: EventScope,
    pin: Incarnation,
}

/// Only discovery can construct evidence. It confers no ACK authority.
pub struct RetainedEvidence {
    envelope: EventEnvelope,
    sequence: u64,
    advisory_sequence: u64,
    pin: Incarnation,
}

impl fmt::Debug for RetainedEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedEvidence").finish_non_exhaustive()
    }
}

impl RetainedEvidence {
    pub fn sequence(&self) -> u64 { self.sequence }
    pub fn advisory_sequence(&self) -> u64 { self.advisory_sequence }
    pub fn envelope(&self) -> &EventEnvelope { &self.envelope }


}

impl ScopedRecovery {
    pub fn new(client: Client, scope: EventScope, pin: Incarnation) -> Result<Self, RecoveryError> {
        if scope.application() != Application::Identity {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(Self { client, scope, pin })
    }

    pub async fn discover(&self, advisory_sequence: u64) -> Result<RetainedEvidence, RecoveryError> {
        if advisory_sequence == 0 || advisory_sequence > i64::MAX as u64 {
            return Err(RecoveryError::InvalidEvidence);
        }
        self.verify_incarnation().await?;
        let (subject, body) = self.retained("EXHAUSTION", advisory_sequence, 4096).await?;
        self.decode_retained_advisory(advisory_sequence, subject, body).await
    }

    async fn decode_retained_advisory(&self, advisory_sequence: u64,
        subject: String, body: Vec<u8>) -> Result<RetainedEvidence, RecoveryError>
    {
        let advisory: Value = serde_json::from_slice(&body).map_err(|_| RecoveryError::InvalidEvidence)?;
        if subject != ADVISORY
            || advisory["type"].as_str() != Some("io.nats.jetstream.advisory.v1.max_deliver")
            || advisory["stream"].as_str() != Some("EVENTS")
            || advisory["consumer"].as_str() != Some("IDENTITY")
            || advisory["deliveries"].as_u64() != Some(5)
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        let sequence = advisory["stream_seq"].as_u64().ok_or(RecoveryError::InvalidEvidence)?;
        let (subject, frame) = self.retained("EVENTS", sequence, 65636).await?;
        let envelope = EventEnvelope::decode_for_subject(&subject, &frame)
            .map_err(|_| RecoveryError::InvalidEvidence)?;
        if envelope.scope() != self.scope || envelope.encode() != frame {
            return Err(RecoveryError::InvalidEvidence);
        }
        self.verify_incarnation().await?;
        Ok(RetainedEvidence { envelope, sequence, advisory_sequence, pin: self.pin.clone() })
    }

    pub async fn resolve(&self, evidence: &RetainedEvidence, repo: &InboxRepository, pool: &PgPool)
        -> Result<CheckpointResolution, RecoveryError>
    {
        if evidence.pin != self.pin || evidence.envelope.scope() != self.scope {
            return Err(RecoveryError::IncarnationMismatch);
        }
        if repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        self.verify_incarnation().await?;
        repo.resolve_checkpointed(pool, &evidence.envelope.subject(), &evidence.envelope.encode(),
            evidence.sequence, evidence.advisory_sequence, self.pin.values())
            .await.map_err(RecoveryError::Inbox)
    }

    /// Resume from the committed cursor, not a local counter.
    pub async fn next_advisory(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<u64, RecoveryError>
    {
        if repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        if repo.scope() != self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        self.verify_incarnation().await?;
        repo.next_advisory(pool, self.pin.values()).await.map_err(RecoveryError::Inbox)
    }

    /// Distinguish idle from an observed hole in allocated advisory sequences.
    /// No observation authorizes mutation or synthetic exhaustion evidence.
    pub async fn inspect_next_advisory(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<AdvisoryObservation, RecoveryError>
    {
        let next = self.next_advisory(repo, pool).await?;
        let high = self.advisory_high_watermark().await?;
        if next == 0 || next > i64::MAX as u64 || high < next - 1 {
            return Err(RecoveryError::InvalidEvidence);
        }
        let observation = if next > high {
            AdvisoryObservation::Idle { next_sequence: next, high_watermark: high }
        } else {
            match self.retained_optional("EXHAUSTION", next, 4096).await? {
                None => AdvisoryObservation::Gap { advisory_sequence: next, high_watermark: high },
                Some((subject, body)) => {
                    let evidence = self.decode_retained_advisory(next, subject, body).await?;
                    AdvisoryObservation::Ready {
                        advisory_sequence: evidence.advisory_sequence(),
                        source_sequence: evidence.sequence(),
                    }
                }
            }
        };
        // Refuse changing observations rather than returning a stale classification.
        if self.advisory_high_watermark().await? != high {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.next_advisory(repo, pool).await? != next {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok(observation)
    }

    /// Inspect the entire bounded allocated suffix starting at the latched
    /// gap. Missing positions deliberately carry no inferred event ID.
    /// Two exact observations of the suffix, source high, capacity and
    /// durable incident must agree. No receipt or cursor is changed.
    pub async fn inspect_gap_suffix(&self,repo:&InboxRepository,pool:&PgPool)
        ->Result<GapSuffixObservation,RecoveryError>
    {
        Ok(self.inspect_gap_suffix_evidence(repo,pool).await?.0)
    }

    async fn inspect_gap_suffix_evidence(&self,repo:&InboxRepository,pool:&PgPool)
        ->Result<(GapSuffixObservation,Vec<(GapSuffixEntry,Option<Vec<u8>>,Option<Vec<u8>>)>),RecoveryError>
    {
        let incident=self.inspect_incidents(repo,pool).await?;
        let gap=incident.incidents.iter().find(|i|i.reason==IncidentReason::Gap)
            .ok_or(RecoveryError::InvalidEvidence)?;
        let next=incident.current_cursor.checked_add(1).ok_or(RecoveryError::InvalidEvidence)?;
        let capacity=self.advisory_capacity().await?;
        if gap.observed_cursor!=incident.current_cursor || capacity.high<gap.observed_high
            || capacity.high<next || capacity.high-next>=MAX_SOURCE_PAGE as u64 {
            return Err(RecoveryError::InvalidEvidence);
        }
        let source_high=self.source_high_watermark().await?;
        let first=self.gap_suffix_entries(next,capacity.high,source_high).await?;
        if !matches!(first.first(),Some((GapSuffixEntry::Missing{..},None,None))) {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.gap_suffix_entries(next,capacity.high,source_high).await?!=first
            || self.advisory_capacity().await?!=capacity
            || self.source_high_watermark().await?!=source_high
            || self.inspect_incidents(repo,pool).await?!=incident
            || self.next_advisory(repo,pool).await?!=next {
            return Err(RecoveryError::InvalidEvidence);
        }
        let observation=GapSuffixObservation { generation:incident.generation,cursor:incident.current_cursor,
            high:capacity.high,entries:first.iter().map(|(entry,_,_)|*entry).collect() };
        observation.validate(capacity.messages,source_high)?;
        Ok((observation,first))
    }

    async fn gap_suffix_entries(&self,next:u64,high:u64,source_high:u64)
        ->Result<Vec<(GapSuffixEntry,Option<Vec<u8>>,Option<Vec<u8>>)>,RecoveryError>
    {
        let mut entries=Vec::with_capacity((high-next+1) as usize);
        for sequence in next..=high {
            match self.retained_optional("EXHAUSTION",sequence,4096).await? {
                None=>entries.push((GapSuffixEntry::Missing{advisory_sequence:sequence},None,None)),
                Some((subject,body))=>{
                    let evidence=self.decode_retained_advisory(sequence,subject,body.clone()).await?;
                    if evidence.sequence()>source_high { return Err(RecoveryError::InvalidEvidence); }
                    entries.push((GapSuffixEntry::Retained { advisory_sequence:sequence,
                        source_sequence:evidence.sequence(),event_id:*evidence.envelope().id().as_bytes() },
                        Some(body),Some(evidence.envelope().encode())));
                }
            }
        }
        Ok(entries)
    }

    /// Persist only a freshly observed allocated gap. Never consume a
    /// caller-supplied diagnostic snapshot as authority to write.
    pub async fn latch_next_gap(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<GapLatch, RecoveryError>
    {
        match self.inspect_next_advisory(repo, pool).await? {
            AdvisoryObservation::Gap { advisory_sequence, high_watermark } => {
                let disposition = repo.record_gap_incident(pool, advisory_sequence,
                    high_watermark, self.pin.values()).await.map_err(RecoveryError::Inbox)?;
                Ok(GapLatch::Latched { advisory_sequence, high_watermark, disposition })
            }
            AdvisoryObservation::Idle { .. } | AdvisoryObservation::Ready { .. } =>
                Ok(GapLatch::NotObserved),
        }
    }

    /// Read the durable first observations, independently of current broker
    /// readiness. An empty snapshot is not permission to admit or rotate.
    pub async fn inspect_incidents(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<IncidentSnapshot, RecoveryError>
    {
        if repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        if repo.scope() != self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        self.verify_incarnation().await?;
        let snapshot = repo.incident_snapshot(pool, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        self.verify_incarnation().await?;
        Ok(snapshot)
    }

    /// Persist only a fresh, stable finite advisory saturation observation.
    /// No headroom observation authorizes admission or clears an incident.
    pub async fn latch_saturation(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<SaturationLatch, RecoveryError>
    {
        let next = self.next_advisory(repo, pool).await?;
        let cursor = next.checked_sub(1).ok_or(RecoveryError::InvalidEvidence)?;
        let capacity = self.advisory_capacity().await?;
        if capacity.high < cursor || self.advisory_capacity().await? != capacity {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.next_advisory(repo, pool).await? != next {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        if !capacity.saturated() {
            return Ok(SaturationLatch::NotObserved);
        }
        let disposition = repo.record_saturation_incident(pool, cursor, capacity.high,
            self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        Ok(SaturationLatch::Latched { high_watermark: capacity.high, disposition })
    }

    /// Evaluate the exact durable first gap against the current allocated
    /// missing advisory and all bounded retained source terminal receipts.
    /// No source is assigned to the missing advisory by inference.
    pub async fn review_gap(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<GapReview, RecoveryError>
    {
        let incident = self.inspect_incidents(repo, pool).await?;
        let Some(gap) = incident.incidents.iter().find(|entry| entry.reason == IncidentReason::Gap) else {
            return Ok(GapReview::NoGapIncident);
        };
        let observed = self.inspect_next_advisory(repo, pool).await?;
        let AdvisoryObservation::Gap { advisory_sequence, high_watermark } = observed else {
            return Ok(GapReview::GapNotCurrent);
        };
        if gap.observed_cursor != incident.current_cursor
            || advisory_sequence.checked_sub(1) != Some(gap.observed_cursor)
        {
            return Ok(GapReview::GapNotCurrent);
        }
        if high_watermark < gap.observed_high {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.inspect_pending(repo, pool).await? != PendingAdmissionObservation::Idle {
            return Ok(GapReview::PendingAdmission);
        }
        let scan = self.start_source_scan(repo, pool).await?;
        if scan.advisory_next != advisory_sequence {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        if scan.high == 0 || scan.high > MAX_SOURCE_PAGE as u64 {
            return Ok(GapReview::SourceRangeUnsupported);
        }
        let page = self.inspect_source_page(repo, pool, &scan, MAX_SOURCE_PAGE).await?;
        if page.continuation().is_some() || page.observations().len() as u64 != scan.high
            || self.source_high_watermark().await? != scan.high
            || self.inspect_next_advisory(repo, pool).await? != observed
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.inspect_pending(repo, pool).await? != PendingAdmissionObservation::Idle
            || self.inspect_incidents(repo, pool).await? != incident
        {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        for item in page.observations() {
            match *item {
                SourceObservation::MissingRetainedEvidence { sequence } =>
                    return Ok(GapReview::SourceMissing { sequence }),
                SourceObservation::NoTerminalReceipt { sequence } =>
                    return Ok(GapReview::SourceNotTerminal { sequence }),
                SourceObservation::Applied { .. } | SourceObservation::Quarantined { .. } => (),
            }
        }
        Ok(GapReview::TerminalEvidenceComplete {
            generation: incident.generation, missing_advisory: advisory_sequence,
            advisory_high: high_watermark, source_high: scan.high,
        })
    }

    /// Evaluate an exact stored gap review under the current operator hold.
    /// The external barrier is independent; this never changes durable state.
    pub async fn inspect_gap_retirement(&self,repo:&InboxRepository,pool:&PgPool,command:GapRetirementCommand)
        ->Result<GapRetirementReadiness,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if command.review_id==[0;16] || command.hold.hold_id==[0;16] || command.hold.generation==0 {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        let blockers=repo.inspect_admission_blockers(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        if blockers.generation!=command.hold.generation {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        let hold=repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        if !matches!(&hold,MaintenanceHoldStatus::Held{generation,hold_id,..}
            if *generation==command.hold.generation && *hold_id==command_uuid(&command.hold.hold_id))
        {
            return Ok(GapRetirementReadiness::HoldRequired);
        }
        if blockers.sealed || blockers.activation_pending || blockers.pending_reservation || !blockers.incident_latched {
            return Ok(GapRetirementReadiness::DurableBlocker);
        }
        let incident=self.inspect_incidents(repo,pool).await?;
        if incident.generation!=blockers.generation || incident.current_cursor!=blockers.cursor
            || incident.incidents.len()!=1 || incident.incidents[0].reason!=IncidentReason::Gap {
            return Ok(GapRetirementReadiness::DurableBlocker);
        }
        let review=self.revalidate_gap_review(repo,pool,command.review_id).await?;
        let GapReview::TerminalEvidenceComplete{generation,missing_advisory,advisory_high,source_high}=review else {
            return Err(RecoveryError::InvalidEvidence);
        };
        let drain=self.inspect_drain().await?;
        if generation!=blockers.generation || missing_advisory.checked_sub(1)!=Some(blockers.cursor)
            || drain.source_high!=source_high || drain.advisory_high!=advisory_high {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.revalidate_gap_review(repo,pool,command.review_id).await?!=review
            || self.inspect_drain().await?!=drain
            || self.inspect_incidents(repo,pool).await?!=incident
            || repo.inspect_admission_blockers(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=blockers
            || repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=hold {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        if !drain.is_gap_retirement_drained(blockers.cursor) {
            return Ok(GapRetirementReadiness::BrokerNotDrained);
        }
        Ok(GapRetirementReadiness::EvidenceReady{generation,cursor:blockers.cursor,source_high,missing_advisory})
    }

    /// Persist the original mixed suffix before any retained advisory is
    /// removed. The read-only broker client never performs cleanup.
    /// Caller must independently fence producer/consumer/topology activity.
    pub async fn record_mixed_gap_manifest(&self,repo:&InboxRepository,pool:&PgPool,
        command:GapRangeSealCommand)->Result<ReviewDisposition,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        validate_gap_range_command(command)?;
        let seal=command.seal;
        let blockers=repo.inspect_admission_blockers(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        if blockers.generation!=seal.hold.generation || blockers.cursor!=seal.cursor || blockers.sealed
            || blockers.activation_pending || blockers.pending_reservation || !blockers.incident_latched {
            return Err(RecoveryError::InvalidEvidence);
        }
        let hold=repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        if !matches!(&hold,MaintenanceHoldStatus::Held{generation,hold_id,..}
            if *generation==seal.hold.generation && *hold_id==command_uuid(&seal.hold.hold_id)) {
            return Err(RecoveryError::InvalidEvidence);
        }
        let (snapshot,review,high,frames)=self.collect_gap_review(repo,pool).await?;
        if snapshot.incidents.len()!=1 || snapshot.incidents[0].reason!=IncidentReason::Gap
            || snapshot.generation!=blockers.generation || snapshot.current_cursor!=seal.cursor
            || high!=command.missing_advisory_high {
            return Err(RecoveryError::InvalidEvidence);
        }
        repo.revalidate_gap_review(pool,seal.review_id,&snapshot,high,&frames,self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        let evidence=self.inspect_gap_suffix_evidence(repo,pool).await?;
        let (suffix,entries)=&evidence;
        let drain=self.inspect_drain().await?;
        if suffix.generation!=snapshot.generation || suffix.cursor!=seal.cursor || suffix.high!=high
            || drain.advisory_high!=high || drain.source_high!=frames.len() as u64
            || !(DrainSnapshot{advisory_messages:0,..drain}).is_drained() {
            return Err(RecoveryError::InvalidEvidence);
        }
        let mut slots=Vec::with_capacity(entries.len());
        let mut retained=0u64;
        for (entry,body,frame) in entries {
            match (entry,body,frame) {
                (GapSuffixEntry::Missing{..},None,None)=>slots.push(MixedGapSlot::Missing),
                (GapSuffixEntry::Retained{source_sequence,..},Some(body),Some(frame))=>{
                    if frames.get((*source_sequence-1) as usize)!=Some(frame) {
                        return Err(RecoveryError::InvalidEvidence);
                    }
                    retained+=1;
                    slots.push(MixedGapSlot::Retained{source_sequence:*source_sequence,advisory:body.clone()});
                }
                _=>return Err(RecoveryError::InvalidEvidence),
            }
        }
        // Earlier journaled advisories must have been cleaned separately.
        // Every currently retained advisory must belong to this suffix.
        if retained==0 || retained!=drain.advisory_messages {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.inspect_gap_suffix_evidence(repo,pool).await?!=evidence
            || self.revalidate_gap_review(repo,pool,seal.review_id).await?!=review
            || self.inspect_drain().await?!=drain
            || self.inspect_incidents(repo,pool).await?!=snapshot
            || repo.inspect_admission_blockers(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=blockers
            || repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=hold {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        repo.record_mixed_gap_manifest(pool,command,&slots,self.pin.values()).await.map_err(RecoveryError::Inbox)
    }

    /// Observe an exact explicitly requested interval under the current
    /// active maintenance hold. Every allocated position must be absent.
    /// No scan result is accepted as caller-supplied authorization.
    pub async fn inspect_gap_range_retirement(&self,repo:&InboxRepository,pool:&PgPool,
        command:GapRangeSealCommand)->Result<GapRangeRetirementReadiness,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        validate_gap_range_command(command)?;
        let seal=command.seal;
        let blockers=repo.inspect_admission_blockers(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        if blockers.generation!=seal.hold.generation || blockers.cursor!=seal.cursor {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        let hold=repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        if !matches!(&hold,MaintenanceHoldStatus::Held{generation,hold_id,..}
            if *generation==seal.hold.generation && *hold_id==command_uuid(&seal.hold.hold_id)) {
            return Ok(GapRangeRetirementReadiness::HoldRequired);
        }
        if blockers.sealed || blockers.activation_pending || blockers.pending_reservation || !blockers.incident_latched {
            return Ok(GapRangeRetirementReadiness::DurableBlocker);
        }
        let incident=self.inspect_incidents(repo,pool).await?;
        if incident.generation!=blockers.generation || incident.current_cursor!=blockers.cursor
            || incident.incidents.len()!=1 || incident.incidents[0].reason!=IncidentReason::Gap {
            return Ok(GapRangeRetirementReadiness::DurableBlocker);
        }
        let suffix=self.inspect_gap_suffix(repo,pool).await?;
        if suffix.generation!=blockers.generation || suffix.cursor!=blockers.cursor
            || suffix.high!=command.missing_advisory_high {
            return Err(RecoveryError::InvalidEvidence);
        }
        let progress=repo.inspect_mixed_gap_progress(pool,command,self.pin.values(),false)
            .await.map_err(RecoveryError::Inbox)?;
        if let Some(ref progress)=progress {
            if progress.state!=MixedGapProgressState::Held || progress.slots.len()!=suffix.entries.len() {
                return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
            }
            for (slot,entry) in progress.slots.iter().zip(&suffix.entries) {
                match (slot,entry) {
                    (_,GapSuffixEntry::Missing{..})=>(),
                    (MixedGapProgressSlot::Retained{source_sequence:original,observed_absent:false},
                        GapSuffixEntry::Retained{source_sequence,..}) if original==source_sequence=>(),
                    _=>return Err(RecoveryError::InvalidEvidence),
                }
            }
        }
        if suffix.entries.iter().any(|entry|matches!(entry,GapSuffixEntry::Retained{..})) {
            return Ok(GapRangeRetirementReadiness::RetainedAdvisories);
        }
        let review=self.revalidate_gap_review(repo,pool,seal.review_id).await?;
        let GapReview::TerminalEvidenceComplete{generation,missing_advisory,advisory_high,source_high}=review else {
            return Err(RecoveryError::InvalidEvidence);
        };
        let drain=self.inspect_drain().await?;
        if generation!=blockers.generation || missing_advisory.checked_sub(1)!=Some(blockers.cursor)
            || advisory_high!=suffix.high || drain.advisory_high!=suffix.high || drain.source_high!=source_high {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.inspect_gap_suffix(repo,pool).await?!=suffix
            || self.revalidate_gap_review(repo,pool,seal.review_id).await?!=review
            || self.inspect_drain().await?!=drain
            || self.inspect_incidents(repo,pool).await?!=incident
            || repo.inspect_admission_blockers(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=blockers
            || repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=hold
            || repo.inspect_mixed_gap_progress(pool,command,self.pin.values(),false).await.map_err(RecoveryError::Inbox)?!=progress {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        if !drain.is_drained() { return Ok(GapRangeRetirementReadiness::BrokerNotDrained); }
        if let Some(progress)=progress {
            if progress.source_high!=source_high { return Err(RecoveryError::InvalidEvidence); }
            let remaining=progress.remaining_observations();
            if remaining>0 { return Ok(GapRangeRetirementReadiness::CleanupObservationsPending{remaining}); }
        }
        Ok(GapRangeRetirementReadiness::EvidenceReady{generation,cursor:blockers.cursor,source_high,
            missing_advisory_high:suffix.high})
    }

    /// Explicit range-only seal. A new mutation requires independent
    /// external producer/topology fencing through commit and repeated
    /// fresh broker observations. An exact duplicate is database-only.
    pub async fn resolve_reviewed_gap_range(&self,repo:&InboxRepository,pool:&PgPool,
        command:GapRangeSealCommand)->Result<SealDisposition,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        validate_gap_range_command(command)?;
        if let Some(receipt)=repo.inspect_gap_resolution(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)? {
            if !receipt.matches_command(command.seal) || receipt.missing_advisory_high!=command.missing_advisory_high {
                return Err(RecoveryError::Inbox(InboxError::Collision));
            }
            return repo.resolve_gap_range_and_seal(pool,command,self.pin.values()).await.map_err(RecoveryError::Inbox);
        }
        let observed=self.inspect_gap_range_retirement(repo,pool,command).await?;
        if !matches!(observed,GapRangeRetirementReadiness::EvidenceReady{..})
            || self.inspect_gap_range_retirement(repo,pool,command).await?!=observed {
            return Err(RecoveryError::InvalidEvidence);
        }
        repo.resolve_gap_range_and_seal(pool,command,self.pin.values()).await.map_err(RecoveryError::Inbox)
    }

    /// Seal only the exact existing gap review under independent fencing.
    /// No missing advisory identity or synthetic journal entry is created.
    pub async fn resolve_reviewed_gap(&self,repo:&InboxRepository,pool:&PgPool,command:GapSealCommand)
        ->Result<SealDisposition,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if command.review_id==[0;16] || command.fence_id==[0;16] || command.hold.hold_id==[0;16]
            || command.hold.generation==0 || command.hold.generation>=i64::MAX as u64
            || command.cursor>=i64::MAX as u64 {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        if let Some(receipt)=repo.inspect_gap_resolution(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)? {
            if !receipt.matches_command(command) || receipt.missing_advisory_high!=receipt.missing_advisory {
                return Err(RecoveryError::Inbox(InboxError::Collision));
            }
            return repo.resolve_gap_and_seal(pool,command,self.pin.values()).await.map_err(RecoveryError::Inbox);
        }
        let request=GapRetirementCommand { hold:command.hold,review_id:command.review_id };
        let observed=self.inspect_gap_retirement(repo,pool,request).await?;
        let GapRetirementReadiness::EvidenceReady{generation,cursor,source_high,missing_advisory}=observed else {
            return Err(RecoveryError::InvalidEvidence);
        };
        if generation!=command.hold.generation || cursor!=command.cursor
            || cursor.checked_add(1)!=Some(missing_advisory) || source_high==0 {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.inspect_gap_retirement(repo,pool,request).await?!=observed {
            return Err(RecoveryError::InvalidEvidence);
        }
        repo.resolve_gap_and_seal(pool,command,self.pin.values()).await.map_err(RecoveryError::Inbox)
    }

    /// Observe an exact old reviewed seal or immediate successor using
    /// only the durable database. Neither broker must be reachable.
    pub async fn inspect_reviewed_rotation(&self,fresh:&ScopedRecovery,repo:&InboxRepository,
        pool:&PgPool,command:ReviewedRotation)->Result<RotationRecoveryStatus,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope || fresh.scope!=self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        if self.pin.values().iter().zip(fresh.pin.values().iter()).any(|(a,b)|a==b) {
            return Err(RecoveryError::IncarnationMismatch);
        }
        repo.inspect_reviewed_rotation(pool,command,self.pin.values(),fresh.pin.values()).await
            .map_err(RecoveryError::Inbox)
    }

    /// One read-only plan, repeated for consistency. The caller must
    /// independently maintain its external fence; the result never grants
    /// authority to mutate, replace topology, release or admit a message.
    pub async fn inspect_reviewed_maintenance_plan(&self,fresh:Option<&ScopedRecovery>,repo:&InboxRepository,
        pool:&PgPool,command:ReviewedMaintenanceCommand)->Result<MaintenanceNextAction,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope || fresh.is_some_and(|f|f.scope!=self.scope) {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        command.validate()?;
        if fresh.is_some_and(|f|self.pin.values().iter().zip(f.pin.values().iter()).any(|(a,b)|a==b)) {
            return Err(RecoveryError::IncarnationMismatch);
        }
        let first=self.inspect_reviewed_maintenance_once(fresh,repo,pool,command).await?;
        if self.inspect_reviewed_maintenance_once(fresh,repo,pool,command).await?!=first {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok(first)
    }

    async fn maintenance_fresh_empty(&self)->Result<bool,RecoveryError> {
        let drain=self.inspect_drain().await?;
        let capacity=self.advisory_capacity().await?;
        Ok(drain.is_drained() && drain.source_high==0 && drain.advisory_high==0
            && !capacity.saturated() && self.inspect_drain().await?==drain
            && self.advisory_capacity().await?==capacity)
    }

    async fn inspect_reviewed_maintenance_once(&self,fresh:Option<&ScopedRecovery>,repo:&InboxRepository,
        pool:&PgPool,command:ReviewedMaintenanceCommand)->Result<MaintenanceNextAction,RecoveryError>
    {
        use MaintenanceNextAction as Next;
        let (generation,cursor)=command.validate()?;
        let boundary=repo.inspect_reviewed_maintenance_boundary(pool,command.rotation,self.pin.values(),
            fresh.map(|f|f.pin.values())).await.map_err(RecoveryError::Inbox)?;
        if boundary==ReviewedMaintenanceBoundary::Successor {
            let fresh=fresh.ok_or(RecoveryError::Inbox(InboxError::TerminalConflict))?;
            let rotation=self.inspect_reviewed_rotation(fresh,repo,pool,command.rotation).await?;
            let receipt=repo.inspect_maintenance_receipt(pool,command.hold.hold_id,fresh.pin.values())
                .await.map_err(RecoveryError::Inbox)?;
            match receipt {
                MaintenanceReceipt::Released{opened_generation,released_generation}
                    if opened_generation==generation && released_generation==generation+1
                        && rotation==RotationRecoveryStatus::Activated=>return Ok(Next::Completed),
                MaintenanceReceipt::Open{opened_generation,current_generation}
                    if opened_generation==generation && current_generation==generation+1=>(),
                _=>return Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
            }
            if rotation==RotationRecoveryStatus::RotatedHeld {
                return Ok(if fresh.maintenance_fresh_empty().await? {Next::Activate} else {Next::FreshTopologyNotReady});
            }
            if rotation!=RotationRecoveryStatus::Activated {
                return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
            }
            let blockers=repo.inspect_admission_blockers(pool,fresh.pin.values()).await.map_err(RecoveryError::Inbox)?;
            if blockers.generation!=generation+1 || !blockers.maintenance_held {
                return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
            }
            if blockers.pending_reservation { return Ok(Next::PendingAdmission); }
            if blockers.sealed || blockers.incident_latched || blockers.activation_pending {
                return Ok(Next::DurableBlocker);
            }
            let drain=fresh.inspect_drain().await?;
            let capacity=fresh.advisory_capacity().await?;
            if !drain.is_drained() || drain.advisory_high!=blockers.cursor || capacity.saturated()
                || fresh.inspect_drain().await?!=drain || fresh.advisory_capacity().await?!=capacity {
                return Ok(Next::BrokerNotDrained);
            }
            if repo.inspect_admission_blockers(pool,fresh.pin.values()).await.map_err(RecoveryError::Inbox)?!=blockers {
                return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
            }
            return Ok(Next::Release);
        }
        let blockers=repo.inspect_admission_blockers(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        if blockers.generation!=generation || blockers.cursor!=cursor {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        let receipt=repo.inspect_maintenance_receipt(pool,command.hold.hold_id,self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        match receipt {
            MaintenanceReceipt::Absent if !blockers.maintenance_held && !blockers.sealed=>return Ok(Next::HoldRequired),
            MaintenanceReceipt::Open{opened_generation,current_generation}
                if opened_generation==generation && current_generation==generation && blockers.maintenance_held=>(),
            _=>return Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
        }
        if blockers.pending_reservation { return Ok(Next::PendingAdmission); }
        if blockers.activation_pending { return Ok(Next::DurableBlocker); }
        if blockers.sealed {
            if let Some(fresh)=fresh {
                if self.inspect_reviewed_rotation(fresh,repo,pool,command.rotation).await?!=RotationRecoveryStatus::Sealed {
                    return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
                }
                return Ok(if fresh.maintenance_fresh_empty().await? {Next::Rotate} else {Next::FreshTopologyNotReady});
            }
            // No fresh pin yet: check only the exact old immutable seal.
            match command.rotation {
                ReviewedRotation::Saturation(c)=>{
                    match repo.inspect_resolution(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)? {
                        ResolutionStatus::Resolved{generation:g,cursor:k,review_id,fence_id,..}
                            if g==generation && k==cursor=>{
                            if review_id!=command_uuid(&c.review_id) || fence_id!=command_uuid(&c.fence_id) {
                                return Err(RecoveryError::Inbox(InboxError::Collision));
                            }
                        }
                        _=>return Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
                    }
                }
                ReviewedRotation::Gap(_) | ReviewedRotation::GapRange(_)=>{
                    let (seal,high)=match command.rotation {
                        ReviewedRotation::Gap(c)=>(c,cursor+1),
                        ReviewedRotation::GapRange(c)=>(c.seal,c.missing_advisory_high),
                        _=>unreachable!(),
                    };
                    let r=repo.inspect_gap_resolution(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?
                        .ok_or(RecoveryError::Inbox(InboxError::TerminalConflict))?;
                    if !r.matches_command(seal) || r.missing_advisory_high!=high {
                        return Err(RecoveryError::Inbox(InboxError::Collision));
                    }
                }
            }
            return Ok(Next::PrepareFreshTopology);
        }
        if !blockers.incident_latched { return Ok(Next::DurableBlocker); }
        match command.rotation {
            ReviewedRotation::Saturation(c)=>{
                let drain=self.inspect_drain().await?;
                if !drain.is_drained() || drain.advisory_high!=cursor { return Ok(Next::BrokerNotDrained); }
                let review=self.revalidate_saturation_review(repo,pool,c.review_id).await?;
                if review!=(SaturationReview::EvidenceComplete{generation,cursor,source_high:drain.source_high})
                    || self.inspect_drain().await?!=drain {
                    return Err(RecoveryError::InvalidEvidence);
                }
                Ok(Next::Seal)
            }
            ReviewedRotation::Gap(c)=>match self.inspect_gap_retirement(repo,pool,GapRetirementCommand{
                hold:c.hold,review_id:c.review_id}).await? {
                GapRetirementReadiness::HoldRequired=>Ok(Next::HoldRequired),
                GapRetirementReadiness::DurableBlocker=>Ok(Next::DurableBlocker),
                GapRetirementReadiness::BrokerNotDrained=>Ok(Next::BrokerNotDrained),
                GapRetirementReadiness::EvidenceReady{generation:g,cursor:k,..} if g==generation && k==cursor=>Ok(Next::Seal),
                _=>Err(RecoveryError::InvalidEvidence),
            },
            ReviewedRotation::GapRange(c)=>match self.inspect_gap_range_retirement(repo,pool,c).await? {
                GapRangeRetirementReadiness::HoldRequired=>Ok(Next::HoldRequired),
                GapRangeRetirementReadiness::DurableBlocker=>Ok(Next::DurableBlocker),
                GapRangeRetirementReadiness::BrokerNotDrained=>Ok(Next::BrokerNotDrained),
                GapRangeRetirementReadiness::CleanupObservationsPending{remaining}=>Ok(Next::CleanupObservationsPending{remaining}),
                GapRangeRetirementReadiness::RetainedAdvisories=>{
                    let progress=repo.inspect_mixed_gap_progress(pool,c,self.pin.values(),false)
                        .await.map_err(RecoveryError::Inbox)?;
                    Ok(if progress.is_some(){Next::CleanupRequired}else{Next::RecordMixedManifest})
                }
                GapRangeRetirementReadiness::EvidenceReady{generation:g,cursor:k,missing_advisory_high,..}
                    if g==generation && k==cursor && missing_advisory_high==c.missing_advisory_high=>Ok(Next::Seal),
                _=>Err(RecoveryError::InvalidEvidence),
            },
        }
    }

    /// Execute only the explicitly selected next mutation. The planner is
    /// repeated immediately before dispatch; the existing strict scoped
    /// operation still checks its own evidence. The caller must enforce
    /// independent external serialization through commit. This does not
    /// open a hold, replace topology, delete advisories or chain actions.
    pub async fn execute_reviewed_maintenance_step(&self,fresh:Option<&ScopedRecovery>,repo:&InboxRepository,
        pool:&PgPool,command:ReviewedMaintenanceCommand,expected:MaintenanceNextAction)
        ->Result<MaintenanceStepOutcome,RecoveryError>
    {
        use MaintenanceNextAction as Next;
        if !matches!(expected,Next::Seal | Next::Rotate | Next::Activate | Next::Release) {
            return Err(RecoveryError::InvalidEvidence);
        }
        let (generation,_)=command.validate()?;
        if self.inspect_reviewed_maintenance_plan(fresh,repo,pool,command).await?!=expected {
            return Err(RecoveryError::InvalidEvidence);
        }
        match expected {
            Next::Seal=>match command.rotation {
                ReviewedRotation::Saturation(c)=>Ok(MaintenanceStepOutcome::SaturationSeal(
                    self.resolve_reviewed_saturation(repo,pool,c).await?)),
                ReviewedRotation::Gap(c)=>Ok(MaintenanceStepOutcome::GapSeal(
                    self.resolve_reviewed_gap(repo,pool,c).await?)),
                ReviewedRotation::GapRange(c)=>Ok(MaintenanceStepOutcome::GapSeal(
                    self.resolve_reviewed_gap_range(repo,pool,c).await?)),
            },
            Next::Rotate=>{
                let fresh=fresh.ok_or(RecoveryError::InvalidEvidence)?;
                Ok(MaintenanceStepOutcome::Rotation(self.recover_reviewed_rotation(fresh,repo,pool,command.rotation).await?))
            }
            Next::Activate=>{
                let fresh=fresh.ok_or(RecoveryError::InvalidEvidence)?;
                let result=match command.rotation {
                    ReviewedRotation::Saturation(c)=>fresh.activate_rotated_generation(repo,pool,c).await?,
                    ReviewedRotation::Gap(c)=>fresh.activate_gap_generation(repo,pool,c).await?,
                    ReviewedRotation::GapRange(c)=>fresh.activate_gap_range_generation(repo,pool,c).await?,
                };
                Ok(MaintenanceStepOutcome::Activation(result))
            }
            Next::Release=>{
                let fresh=fresh.ok_or(RecoveryError::InvalidEvidence)?;
                let release=MaintenanceHoldCommand{generation:generation+1,..command.hold};
                Ok(MaintenanceStepOutcome::Release(fresh.release_maintenance_hold(repo,pool,release).await?))
            }
            _=>Err(RecoveryError::InvalidEvidence),
        }
    }

    /// Explicit restart-safe orchestration. Existing committed evidence
    /// is returned as observation only. A new rotation retains the strict
    /// fresh broker checks and independent external barrier requirement.
    pub async fn recover_reviewed_rotation(&self,fresh:&ScopedRecovery,repo:&InboxRepository,
        pool:&PgPool,command:ReviewedRotation)->Result<RotationRecovery,RecoveryError>
    {
        let observed=self.inspect_reviewed_rotation(fresh,repo,pool,command).await?;
        match observed {
            RotationRecoveryStatus::Sealed=>{
                let receipt=match command {
                    ReviewedRotation::Saturation(command)=>self.rotate_resolved_generation(fresh,repo,pool,command).await?,
                    ReviewedRotation::Gap(command)=>self.rotate_gap_generation(fresh,repo,pool,command).await?,
                    ReviewedRotation::GapRange(command)=>self.rotate_gap_range_generation(fresh,repo,pool,command).await?,
                };
                Ok(RotationRecovery::Committed(receipt))
            }
            RotationRecoveryStatus::RotatedHeld | RotationRecoveryStatus::Activated=>
                Ok(RotationRecovery::AlreadyCommitted(observed)),
        }
    }

    /// The old broker may be gone. The committed gap audit and the
    /// independently controlled fresh empty pinned topology are required.
    pub async fn rotate_gap_generation(&self,fresh:&ScopedRecovery,repo:&InboxRepository,pool:&PgPool,
        command:GapSealCommand)->Result<CommittedRotationReceipt,RecoveryError>
    {
        self.rotate_gap_interval(fresh,repo,pool,command,None).await
    }

    pub async fn rotate_gap_range_generation(&self,fresh:&ScopedRecovery,repo:&InboxRepository,pool:&PgPool,
        command:GapRangeSealCommand)->Result<CommittedRotationReceipt,RecoveryError>
    {
        validate_gap_range_command(command)?;
        self.rotate_gap_interval(fresh,repo,pool,command.seal,Some(command)).await
    }

    async fn rotate_gap_interval(&self,fresh:&ScopedRecovery,repo:&InboxRepository,pool:&PgPool,
        command:GapSealCommand,range:Option<GapRangeSealCommand>)->Result<CommittedRotationReceipt,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope || fresh.scope!=self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        if self.pin.values().iter().zip(fresh.pin.values().iter()).any(|(a,b)|a==b) {
            return Err(RecoveryError::IncarnationMismatch);
        }
        let receipt=repo.inspect_gap_resolution(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?
            .ok_or(RecoveryError::Inbox(InboxError::TerminalConflict))?;
        let expected_high=match range {
            Some(range)=>range.missing_advisory_high,
            None=>command.cursor.checked_add(1).ok_or(RecoveryError::InvalidEvidence)?,
        };
        if !receipt.matches_command(command) || receipt.missing_advisory_high!=expected_high {
            return Err(RecoveryError::Inbox(InboxError::Collision));
        }
        let drain=fresh.inspect_drain().await?;
        if !drain.is_drained() || drain.source_high!=0 || drain.advisory_high!=0
            || fresh.advisory_capacity().await?.saturated() || fresh.inspect_drain().await?!=drain {
            return Err(RecoveryError::InvalidEvidence);
        }
        match range {
            Some(range)=>repo.rotate_gap_range_generation(pool,range,self.pin.values(),fresh.pin.values()).await,
            None=>repo.rotate_gap_generation(pool,command,self.pin.values(),fresh.pin.values()).await,
        }.map_err(RecoveryError::Inbox)
    }

    /// A matching previously committed activation is a database-only
    /// observation. A new activation requires the fresh empty broker and
    /// the original active maintenance hold; external fencing is separate.
    pub async fn activate_gap_generation(&self,repo:&InboxRepository,pool:&PgPool,command:GapSealCommand)
        ->Result<ActivationDisposition,RecoveryError>
    {
        self.activate_gap_interval(repo,pool,command,None).await
    }

    pub async fn activate_gap_range_generation(&self,repo:&InboxRepository,pool:&PgPool,command:GapRangeSealCommand)
        ->Result<ActivationDisposition,RecoveryError>
    {
        validate_gap_range_command(command)?;
        self.activate_gap_interval(repo,pool,command.seal,Some(command)).await
    }

    async fn activate_gap_interval(&self,repo:&InboxRepository,pool:&PgPool,
        command:GapSealCommand,range:Option<GapRangeSealCommand>)->Result<ActivationDisposition,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        let receipt=repo.inspect_gap_activation(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?
            .ok_or(RecoveryError::Inbox(InboxError::TerminalConflict))?;
        let expected_high=match range {
            Some(range)=>range.missing_advisory_high,
            None=>command.cursor.checked_add(1).ok_or(RecoveryError::InvalidEvidence)?,
        };
        if !receipt.matches_command(command) || receipt.missing_advisory_high!=expected_high {
            return Err(RecoveryError::Inbox(InboxError::Collision));
        }
        if receipt.activated {
            return match range {
                Some(range)=>repo.activate_gap_range_generation(pool,range,self.pin.values()).await,
                None=>repo.activate_gap_generation(pool,command,self.pin.values()).await,
            }.map_err(RecoveryError::Inbox);
        }
        let drain=self.inspect_drain().await?;
        if !drain.is_drained() || drain.source_high!=0 || drain.advisory_high!=0
            || self.advisory_capacity().await?.saturated() || self.inspect_drain().await?!=drain
            || repo.inspect_gap_activation(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=Some(receipt) {
            return Err(RecoveryError::InvalidEvidence);
        }
        match range {
            Some(range)=>repo.activate_gap_range_generation(pool,range,self.pin.values()).await,
            None=>repo.activate_gap_generation(pool,command,self.pin.values()).await,
        }.map_err(RecoveryError::Inbox)
    }

    /// Persist the exact current bounded terminal evidence. A review does
    /// not identify the missing advisory or authorize clearing its latch.
    pub async fn record_gap_review(&self, repo: &InboxRepository, pool: &PgPool,
        review_id: [u8;16]) -> Result<ReviewDisposition, RecoveryError>
    {
        let (snapshot, _, advisory_high, frames) = self.collect_gap_review(repo,pool).await?;
        repo.record_gap_review(pool,review_id,&snapshot,advisory_high,&frames,self.pin.values())
            .await.map_err(RecoveryError::Inbox)
    }

    /// Compare fresh evidence with an existing receipt; never insert.
    pub async fn revalidate_gap_review(&self, repo: &InboxRepository, pool: &PgPool,
        review_id: [u8;16]) -> Result<GapReview, RecoveryError>
    {
        let (snapshot, review, advisory_high, frames) = self.collect_gap_review(repo,pool).await?;
        repo.revalidate_gap_review(pool,review_id,&snapshot,advisory_high,&frames,self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        Ok(review)
    }

    async fn collect_gap_review(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<(IncidentSnapshot, GapReview, u64, Vec<Vec<u8>>), RecoveryError>
    {
        let snapshot = self.inspect_incidents(repo, pool).await?;
        let review = self.review_gap(repo, pool).await?;
        let GapReview::TerminalEvidenceComplete { generation, missing_advisory, advisory_high, source_high } = review else {
            return Err(RecoveryError::InvalidEvidence);
        };
        if generation!=snapshot.generation || missing_advisory.checked_sub(1)!=Some(snapshot.current_cursor) {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        let mut frames = Vec::with_capacity(source_high as usize);
        for sequence in 1..=source_high {
            let (subject, frame) = self.retained("EVENTS", sequence, 65636).await?;
            let event = EventEnvelope::decode_for_subject(&subject, &frame)
                .map_err(|_| RecoveryError::InvalidEvidence)?;
            if event.scope()!=self.scope || event.encode()!=frame {
                return Err(RecoveryError::InvalidEvidence);
            }
            frames.push(frame);
        }
        if self.review_gap(repo, pool).await?!=review || self.inspect_incidents(repo,pool).await?!=snapshot {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok((snapshot,review,advisory_high,frames))
    }

    /// Evaluate only saturation incidents with a complete, bounded retained
    /// source range. A gap requires independent reconciliation evidence.
    pub async fn review_saturation(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<SaturationReview, RecoveryError>
    {
        let incident = self.inspect_incidents(repo, pool).await?;
        if incident.incidents.is_empty() {
            return Ok(SaturationReview::NoIncident);
        }
        if incident.incidents.iter().any(|entry| entry.reason == IncidentReason::Gap) {
            return Ok(SaturationReview::GapPresent);
        }
        let capacity = self.advisory_capacity().await?;
        if capacity.high < incident.current_cursor {
            return Err(RecoveryError::InvalidEvidence);
        }
        if capacity.saturated() {
            return Ok(SaturationReview::StillSaturated);
        }
        if capacity.high != incident.current_cursor || capacity.messages != 0
            || incident.incidents.iter().any(|entry| entry.observed_high > incident.current_cursor)
        {
            return Ok(SaturationReview::AdvisoryNotDrained);
        }
        if self.inspect_pending(repo, pool).await? != PendingAdmissionObservation::Idle {
            return Ok(SaturationReview::PendingAdmission);
        }
        let scan = self.start_source_scan(repo, pool).await?;
        if scan.advisory_next.checked_sub(1) != Some(incident.current_cursor) {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        if scan.high == 0 || scan.high > MAX_SOURCE_PAGE as u64 {
            return Ok(SaturationReview::SourceRangeUnsupported);
        }
        let page = self.inspect_source_page(repo, pool, &scan, MAX_SOURCE_PAGE).await?;
        for observation in page.observations() {
            match *observation {
                SourceObservation::MissingRetainedEvidence { sequence } =>
                    return Ok(SaturationReview::SourceMissing { sequence }),
                SourceObservation::NoTerminalReceipt { sequence } =>
                    return Ok(SaturationReview::SourceNotTerminal { sequence }),
                SourceObservation::Applied { .. } | SourceObservation::Quarantined { .. } => (),
            }
        }
        if page.continuation().is_some() || page.observations().len() as u64 != scan.high
            || self.advisory_capacity().await? != capacity
            || self.source_high_watermark().await? != scan.high
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.inspect_pending(repo, pool).await? != PendingAdmissionObservation::Idle
            || self.inspect_incidents(repo, pool).await? != incident
        {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok(SaturationReview::EvidenceComplete {
            generation: incident.generation, cursor: incident.current_cursor, source_high: scan.high,
        })
    }

    /// Record a fresh evidence receipt, retaining the incident latch.
    pub async fn record_saturation_review(&self, repo: &InboxRepository, pool: &PgPool,
        review_id: [u8;16]) -> Result<ReviewDisposition, RecoveryError>
    {
        let (snapshot, _, frames) = self.collect_saturation_review(repo, pool).await?;
        repo.record_saturation_review(pool, review_id, &snapshot, &frames, self.pin.values())
            .await.map_err(RecoveryError::Inbox)
    }

    /// Match an existing review against fresh broker and durable evidence.
    /// No new review, seal or release is created by this observation.
    pub async fn revalidate_saturation_review(&self, repo: &InboxRepository, pool: &PgPool,
        review_id: [u8;16]) -> Result<SaturationReview, RecoveryError>
    {
        let (snapshot, review, frames) = self.collect_saturation_review(repo, pool).await?;
        repo.revalidate_saturation_review(pool, review_id, &snapshot, &frames, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        Ok(review)
    }

    /// Trusted operator must hold an independent external maintenance fence
    /// through this call. The reference does not itself establish that fence.
    /// No broker mutation, implicit review creation or automatic retry.
    pub async fn resolve_reviewed_saturation(&self, repo: &InboxRepository, pool: &PgPool,
        command: SaturationResolutionCommand) -> Result<MaintenanceSeal, RecoveryError>
    {
        if repo.consumer() != "identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope() != self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if command.review_id == [0;16] || command.fence_id == [0;16]
            || command.generation == 0 || command.generation > i64::MAX as u64
            || command.cursor > i64::MAX as u64
        {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        let status = repo.inspect_resolution(pool, self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        match status {
            ResolutionStatus::Resolved { generation, cursor, source_high, review_id, fence_id }
                if generation == command.generation && cursor == command.cursor =>
            {
                if review_id != command_uuid(&command.review_id) || fence_id != command_uuid(&command.fence_id) {
                    return Err(RecoveryError::Inbox(InboxError::Collision));
                }
                // Database-only uncertain-commit reconciliation. No broker
                // access or mutation is needed to observe the prior commit.
                return Ok(MaintenanceSeal::AlreadyCommitted { source_high });
            }
            ResolutionStatus::Unsealed { generation, cursor }
                if generation == command.generation && cursor == command.cursor => (),
            _ => return Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
        }
        let drained = self.inspect_drain().await?;
        if !drained.is_drained() || drained.advisory_high != command.cursor {
            return Err(RecoveryError::InvalidEvidence);
        }
        let review = self.revalidate_saturation_review(repo, pool, command.review_id).await?;
        if review != (SaturationReview::EvidenceComplete {
            generation: command.generation, cursor: command.cursor, source_high: drained.source_high,
        }) || self.inspect_drain().await? != drained {
            return Err(RecoveryError::InvalidEvidence);
        }
        let receipt = repo.resolve_saturation_and_seal(pool, command, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        Ok(MaintenanceSeal::Committed(receipt))
    }

    /// Only a trusted operator may replace topology while holding the
    /// independently established maintenance fence. The old broker may be
    /// gone; only the exact old audit receipt and fresh pinned broker matter.
    pub async fn rotate_resolved_generation(&self, fresh: &ScopedRecovery,
        repo: &InboxRepository, pool: &PgPool, command: SaturationResolutionCommand)
        -> Result<CommittedRotationReceipt, RecoveryError>
    {
        if repo.consumer() != "identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope() != self.scope || fresh.scope != self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        if self.pin.values().iter().zip(fresh.pin.values().iter()).any(|(a,b)| a == b) {
            return Err(RecoveryError::IncarnationMismatch);
        }
        if command.review_id == [0;16] || command.fence_id == [0;16]
            || command.generation == 0 || command.generation >= i64::MAX as u64
            || command.cursor > i64::MAX as u64
        {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        let status = repo.inspect_resolution(pool, self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        match status {
            ResolutionStatus::Resolved { generation, cursor, review_id, fence_id, .. }
                if generation == command.generation && cursor == command.cursor =>
            {
                if review_id != command_uuid(&command.review_id) || fence_id != command_uuid(&command.fence_id) {
                    return Err(RecoveryError::Inbox(InboxError::Collision));
                }
            }
            _ => return Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
        }
        let observed = fresh.inspect_drain().await?;
        if !observed.is_drained() || observed.source_high != 0 || observed.advisory_high != 0
            || fresh.advisory_capacity().await?.saturated()
            || fresh.inspect_drain().await? != observed
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        repo.rotate_resolved_generation(pool, command, self.pin.values(), fresh.pin.values())
            .await.map_err(RecoveryError::Inbox)
    }

    /// Read the durable activation hold without changing it.
    pub async fn inspect_activation_hold(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<bool, RecoveryError>
    {
        if repo.consumer() != "identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope() != self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        self.verify_incarnation().await?;
        let pending = repo.activation_pending(pool, self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        self.verify_incarnation().await?;
        Ok(pending)
    }

    /// Explicit second step after audited rotation. An operator must hold
    /// the independent fence until activation commits and release it
    /// separately. No broker ACL or publication is changed here.
    pub async fn activate_rotated_generation(&self, repo: &InboxRepository,
        pool: &PgPool, command: SaturationResolutionCommand)
        -> Result<ActivationDisposition, RecoveryError>
    {
        if repo.consumer() != "identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope() != self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if command.review_id == [0;16] || command.fence_id == [0;16]
            || command.generation == 0 || command.generation >= i64::MAX as u64
            || command.cursor > i64::MAX as u64
        {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        // A committed activation remains a read-only reconciliation even
        // after source progress or replacement of the pinned broker.
        let activation=repo.inspect_activation(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        match activation {
            ActivationStatus::Activated { generation,previous_generation,review_id,fence_id }
                if generation==command.generation+1 && previous_generation==command.generation=>{
                if review_id!=command_uuid(&command.review_id) || fence_id!=command_uuid(&command.fence_id) {
                    return Err(RecoveryError::Inbox(InboxError::Collision));
                }
                return repo.activate_rotated_generation(pool,command,self.pin.values()).await.map_err(RecoveryError::Inbox);
            }
            ActivationStatus::Held { generation,previous_generation,review_id,fence_id }
                if generation==command.generation+1 && previous_generation==command.generation=>{
                if review_id!=command_uuid(&command.review_id) || fence_id!=command_uuid(&command.fence_id) {
                    return Err(RecoveryError::Inbox(InboxError::Collision));
                }
            }
            _=>return Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
        }
        if repo.inspect_resolution(pool, self.pin.values()).await.map_err(RecoveryError::Inbox)?
            != (ResolutionStatus::Unsealed { generation: command.generation+1, cursor: 0 })
        {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        let observed = self.inspect_drain().await?;
        if !observed.is_drained() || observed.source_high != 0 || observed.advisory_high != 0
            || self.advisory_capacity().await?.saturated()
            || self.inspect_drain().await? != observed
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        repo.activate_rotated_generation(pool, command, self.pin.values())
            .await.map_err(RecoveryError::Inbox)
    }

    /// Observe the durable hold for the exact current pin. No mutation.
    pub async fn inspect_maintenance_hold(&self,repo:&InboxRepository,pool:&PgPool)
        ->Result<MaintenanceHoldStatus,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        self.verify_incarnation().await?;
        let state=repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        self.verify_incarnation().await?;
        Ok(state)
    }

    /// Block new database admission before independent credential revocation.
    /// Existing reservations may still be reconciled; this is not a broker fence.
    pub async fn open_maintenance_hold(&self,repo:&InboxRepository,pool:&PgPool,command:MaintenanceHoldCommand)
        ->Result<MaintenanceDisposition,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        self.verify_incarnation().await?;
        repo.open_maintenance_hold(pool,command,self.pin.values()).await.map_err(RecoveryError::Inbox)
    }

    /// An independent operator barrier must remain in force through commit.
    /// The stable broker observation is a prerequisite, not that barrier.
    /// Recover a named release whose response may have been lost. An
    /// exact committed release is a database-only observation, even if
    /// broker publication has resumed or another hold has since opened.
    /// For an uncommitted release retain the strict live drain checks.
    pub async fn recover_maintenance_release(&self,repo:&InboxRepository,pool:&PgPool,command:MaintenanceHoldCommand)
        ->Result<MaintenanceDisposition,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if command.hold_id==[0;16] || command.generation==0 || command.generation>i64::MAX as u64 {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        let current=repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        let generation=match &current {
            MaintenanceHoldStatus::Clear{generation}|MaintenanceHoldStatus::Held{generation,..}=>*generation,
        };
        if generation!=command.generation { return Err(RecoveryError::Inbox(InboxError::TerminalConflict)); }
        let receipt=repo.inspect_maintenance_receipt(pool,command.hold_id,self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        if repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=current
            || repo.inspect_maintenance_receipt(pool,command.hold_id,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=receipt {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        match receipt {
            MaintenanceReceipt::Released{released_generation,..} if released_generation==generation=>
                Ok(MaintenanceDisposition::Duplicate),
            MaintenanceReceipt::Open{current_generation,..} if current_generation==generation=>
                self.release_maintenance_hold(repo,pool,command).await,
            MaintenanceReceipt::Absent=>Err(RecoveryError::Inbox(InboxError::Collision)),
            _=>Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
        }
    }

    pub async fn release_maintenance_hold(&self,repo:&InboxRepository,pool:&PgPool,command:MaintenanceHoldCommand)
        ->Result<MaintenanceDisposition,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if command.hold_id==[0;16] || command.generation==0 || command.generation>i64::MAX as u64 {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        let status=repo.inspect_resolution(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        let ResolutionStatus::Unsealed{generation,cursor}=status else {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        };
        if generation!=command.generation { return Err(RecoveryError::Inbox(InboxError::TerminalConflict)); }
        let observed=self.inspect_drain().await?;
        if !observed.is_drained() || observed.advisory_high!=cursor
            || self.advisory_capacity().await?.saturated() || self.inspect_drain().await?!=observed
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        if repo.inspect_resolution(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?
            != (ResolutionStatus::Unsealed{generation,cursor})
        {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        repo.release_maintenance_hold(pool,command,self.pin.values()).await.map_err(RecoveryError::Inbox)
    }

    async fn collect_saturation_review(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<(IncidentSnapshot, SaturationReview, Vec<Vec<u8>>), RecoveryError>
    {
        let snapshot = self.inspect_incidents(repo, pool).await?;
        let review = self.review_saturation(repo, pool).await?;
        let SaturationReview::EvidenceComplete { generation, cursor, source_high } = review else {
            return Err(RecoveryError::InvalidEvidence);
        };
        if generation != snapshot.generation || cursor != snapshot.current_cursor {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        let mut frames = Vec::with_capacity(source_high as usize);
        for sequence in 1..=source_high {
            let (subject, frame) = self.retained("EVENTS", sequence, 65636).await?;
            let event = EventEnvelope::decode_for_subject(&subject, &frame)
                .map_err(|_| RecoveryError::InvalidEvidence)?;
            if event.scope() != self.scope || event.encode() != frame {
                return Err(RecoveryError::InvalidEvidence);
            }
            frames.push(frame);
        }
        if self.review_saturation(repo, pool).await? != review
            || self.inspect_incidents(repo, pool).await? != snapshot
        {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok((snapshot, review, frames))
    }

    async fn advisory_capacity(&self) -> Result<AdvisoryCapacity, RecoveryError> {
        let (events, exhaustion) = self.topology().await?;
        for config in [&events["config"], &exhaustion["config"]] {
            if config["retention"].as_str() != Some("limits")
                || config["discard"].as_str() != Some("new")
                || config["storage"].as_str() != Some("file")
                || config["max_age"].as_u64() != Some(0)
                || config["num_replicas"].as_u64() != Some(1)
            {
                return Err(RecoveryError::InvalidEvidence);
            }
        }
        if events["state"]["consumer_count"].as_u64() != Some(1) {
            return Err(RecoveryError::InvalidEvidence);
        }
        let number = |value: &Value| value.as_u64().filter(|n| *n <= i64::MAX as u64)
            .ok_or(RecoveryError::InvalidEvidence);
        let config = &exhaustion["config"];
        let state = &exhaustion["state"];
        let capacity = AdvisoryCapacity {
            high: number(&state["last_seq"])?,
            messages: number(&state["messages"])?,
            max_messages: number(&config["max_msgs"])?,
            bytes: number(&state["bytes"])?,
            max_bytes: number(&config["max_bytes"])?,
            max_message: number(&config["max_msg_size"])?,
        };
        if capacity.max_messages == 0 || capacity.max_bytes == 0 || capacity.max_message == 0
            || capacity.messages > capacity.max_messages || capacity.messages > capacity.high
            || capacity.bytes > capacity.max_bytes || capacity.max_message > capacity.max_bytes
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(capacity)
    }

    async fn advisory_high_watermark(&self) -> Result<u64, RecoveryError> {
        let (_, exhaustion) = self.topology().await?;
        exhaustion["state"]["last_seq"].as_u64()
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or(RecoveryError::InvalidEvidence)
    }

    /// Correlate one exact source frame with its durable terminal receipt
    /// without relying on an advisory. No receipt is not exhaustion proof.
    pub async fn inspect_source(&self, repo: &InboxRepository, pool: &PgPool, sequence: u64)
        -> Result<SourceObservation, RecoveryError>
    {
        if sequence == 0 || sequence > i64::MAX as u64 {
            return Err(RecoveryError::InvalidEvidence);
        }
        let cursor = self.next_advisory(repo, pool).await?;
        let observation = match self.retained_optional("EVENTS", sequence, 65636).await? {
            None => SourceObservation::MissingRetainedEvidence { sequence },
            Some((subject, frame)) => {
                let event = EventEnvelope::decode_for_subject(&subject, &frame)
                    .map_err(|_| RecoveryError::InvalidEvidence)?;
                if event.scope() != self.scope || event.encode() != frame {
                    return Err(RecoveryError::InvalidEvidence);
                }
                match repo.reconcile(pool, &subject, &frame, sequence).await
                    .map_err(RecoveryError::Inbox)?
                {
                    TerminalOutcome::Missing => SourceObservation::NoTerminalReceipt { sequence },
                    TerminalOutcome::Applied => SourceObservation::Applied { sequence },
                    TerminalOutcome::Quarantined => SourceObservation::Quarantined { sequence },
                }
            }
        };
        // Recheck the enrolled pin and cursor, but do not claim atomicity
        // across the broker and the database or reserve the receipt key.
        if self.next_advisory(repo, pool).await? != cursor {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok(observation)
    }

    /// Fix a finite scan boundary without advancing the recovery checkpoint.
    pub async fn start_source_scan(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<SourceScanCursor, RecoveryError>
    {
        let advisory_next = self.next_advisory(repo, pool).await?;
        let high = self.source_high_watermark().await?;
        if self.next_advisory(repo, pool).await? != advisory_next {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok(SourceScanCursor {
            scope: self.scope, pin: self.pin.clone(), advisory_next, high, next: 1,
        })
    }

    /// Inspect at most 32 sequence positions, including absent retained
    /// frames. Any error discards the entire page; no continuation advances.
    /// New publications beyond the original high watermark are excluded.
    pub async fn inspect_source_page(&self, repo: &InboxRepository, pool: &PgPool,
        cursor: &SourceScanCursor, limit: usize) -> Result<SourcePage, RecoveryError>
    {
        if !(1..=MAX_SOURCE_PAGE).contains(&limit) {
            return Err(RecoveryError::InvalidEvidence);
        }
        if cursor.scope != self.scope || cursor.pin != self.pin {
            return Err(RecoveryError::IncarnationMismatch);
        }
        self.verify_scan_boundary(repo, pool, cursor).await?;
        let mut next = cursor.next;
        let mut observations = Vec::with_capacity(limit);
        while next <= cursor.high && observations.len() < limit {
            observations.push(self.inspect_source(repo, pool, next).await?);
            next += 1; // high is bounded by i64::MAX.
        }
        self.verify_scan_boundary(repo, pool, cursor).await?;
        let continuation = if next <= cursor.high {
            Some(SourceScanCursor {
                scope: cursor.scope, pin: cursor.pin.clone(),
                advisory_next: cursor.advisory_next, high: cursor.high, next,
            })
        } else {
            None
        };
        Ok(SourcePage { high: cursor.high, observations, continuation })
    }

    async fn source_high_watermark(&self) -> Result<u64, RecoveryError> {
        let (events, _) = self.topology().await?;
        events["state"]["last_seq"].as_u64()
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or(RecoveryError::InvalidEvidence)
    }

    async fn verify_scan_boundary(&self, repo: &InboxRepository, pool: &PgPool,
        cursor: &SourceScanCursor) -> Result<(), RecoveryError>
    {
        if self.next_advisory(repo, pool).await? != cursor.advisory_next {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        if self.source_high_watermark().await? < cursor.high {
            return Err(RecoveryError::InvalidEvidence);
        }
        // Check the database again after the broker observation.
        if self.next_advisory(repo, pool).await? != cursor.advisory_next {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok(())
    }

    /// One bounded recovery step. Observe the durable cursor, discover its
    /// exact retained evidence, then commit through the checkpoint routine.
    /// No in-memory cursor advance, broker acknowledgement or retry loop.
    pub async fn recover_next(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<CheckpointResolution, RecoveryError>
    {
        let sequence = self.next_advisory(repo, pool).await?;
        let evidence = self.discover(sequence).await?;
        self.resolve(&evidence, repo, pool).await
    }

    /// A single admitted publication. A failed send or verification never
    /// releases the durable reservation and is never automatically retried.
    pub async fn publish_admitted(&self, repo: &InboxRepository, pool: &PgPool,
        producer: &mut ScopedProducer, envelope: &EventEnvelope) -> Result<u64, RecoveryError>
    {
        if producer.scope()!=self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        let sequence = self.reserve_publication(repo, pool, envelope).await?;
        self.verify_incarnation().await?;
        producer.publish_expected(envelope, sequence).await.map_err(|_| RecoveryError::Unavailable)?;
        self.reconcile_publication(repo, pool, envelope).await
    }

    /// Trusted candidate-only split step for publication and crash testing.
    /// The caller must not publish twice or bypass the reservation.
    pub async fn reserve_publication(&self, repo: &InboxRepository, pool: &PgPool,
        envelope: &EventEnvelope) -> Result<u64, RecoveryError>
    {
        if envelope.scope() != self.scope || repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        let cursor = self.next_advisory(repo, pool).await? - 1;
        let (high,count,slots,budget)=self.publication_capacity(cursor,envelope).await?;
        repo.reserve_admission(pool, envelope, cursor as i64, high, count, slots, budget, self.pin.values())
            .await.map_err(RecoveryError::Inbox)
    }

    /// Reserve a first outbox admission only for the exact live fenced claim.
    /// No send or retry is performed; uncertainty leaves the reservation intact.
    pub async fn reserve_outbox_publication(&self, repo:&InboxRepository, pool:&PgPool,
        claim:&crate::outbox_repository::ClaimedEvent) -> Result<u64,RecoveryError>
    {
        use crate::outbox_completion::{reserve_outbox_admission,AdmissionCompletionError};
        let event=claim.envelope();
        if event.scope()!=self.scope || repo.consumer()!="identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        let cursor=self.next_advisory(repo,pool).await?-1;
        let capacity=self.publication_capacity(cursor,event).await?;
        self.verify_incarnation().await?;
        reserve_outbox_admission(pool,claim,cursor as i64,capacity,self.pin.values())
            .await.map_err(|error|match error {
                AdmissionCompletionError::ScopeMismatch=>RecoveryError::Inbox(InboxError::ScopeMismatch),
                AdmissionCompletionError::Storage=>RecoveryError::Inbox(InboxError::Storage),
                _=>RecoveryError::Inbox(InboxError::TerminalConflict),
            })
    }

    /// Perform one explicitly requested first publication for a live claim.
    /// No repeat of this command can reuse the committed reservation.
    pub async fn publish_outbox_once(&self,repo:&InboxRepository,pool:&PgPool,
        producer:&mut ScopedProducer,claim:&crate::outbox_repository::ClaimedEvent)
        ->Result<u64,OutboxRelayError>
    {
        use crate::outbox_completion::{inspect_admission_evidence,complete_discovered_admission,
            AdmissionEvidence,AdmissionCompletionError};
        if producer.scope()!=self.scope {
            return Err(OutboxRelayError::Reservation(RecoveryError::Inbox(InboxError::ScopeMismatch)));
        }
        let event=claim.envelope();
        let sequence=self.reserve_outbox_publication(repo,pool,claim).await
            .map_err(OutboxRelayError::Reservation)?;
        let uncertain=|error|OutboxRelayError::UncertainPublication{sequence,error};
        self.verify_incarnation().await.map_err(uncertain)?;
        producer.publish_expected(event,sequence).await
            .map_err(|_|uncertain(RecoveryError::Unavailable))?;
        let confirmed=self.reconcile_publication(repo,pool,event).await.map_err(uncertain)?;
        if confirmed!=sequence {
            return Err(uncertain(RecoveryError::InvalidEvidence));
        }
        let completion=|error|OutboxRelayError::Completion{sequence,error};
        let evidence=inspect_admission_evidence(pool,event).await.map_err(completion)?;
        match &evidence {
            AdmissionEvidence::Current(reference) | AdmissionEvidence::Retired(reference)
                if reference.sequence()==sequence && reference.pin()==self.pin.values()=>{},
            _=>return Err(completion(AdmissionCompletionError::EvidenceConflict)),
        }
        complete_discovered_admission(pool,claim,&evidence).await.map_err(completion)?;
        Ok(sequence)
    }

    /// Claim and process at most one eligible first-publication event.
    /// No eligible row is an idle observation, not proof of an empty queue.
    pub async fn publish_next_outbox_once(&self,
        outbox:&crate::outbox_repository::OutboxRepository,repo:&InboxRepository,pool:&PgPool,
        producer:&mut ScopedProducer,seconds:i32,
    )->Result<Option<u64>,FirstPublicationTickError> {
        if producer.scope()!=self.scope || outbox.scope()!=self.scope || repo.scope()!=self.scope || repo.consumer()!="identity" {
            return Err(FirstPublicationTickError::ScopeMismatch);
        }
        self.verify_incarnation().await.map_err(FirstPublicationTickError::Recovery)?;
        let Some(claim)=outbox.claim_for_first_publication(pool,seconds,self.pin.values()).await
            .map_err(FirstPublicationTickError::Claim)? else {return Ok(None)};
        self.publish_outbox_once(repo,pool,producer,&claim).await
            .map(Some).map_err(FirstPublicationTickError::Publication)
    }

    /// Prefer durable, non-sending recovery. No fallback to publication
    /// after a recovery failure; a successful tick performs one action.
    pub async fn relay_tick(&self,
        outbox:&crate::outbox_repository::OutboxRepository,repo:&InboxRepository,pool:&PgPool,
        producer:&mut ScopedProducer,seconds:i32,
    )->Result<RelayTick,RelayTickError> {
        use crate::outbox_completion::recover_next_confirmed;
        if producer.scope()!=self.scope || outbox.scope()!=self.scope || repo.scope()!=self.scope || repo.consumer()!="identity" {
            return Err(RelayTickError::ScopeMismatch);
        }
        if let Some(receipt)=recover_next_confirmed(outbox,pool,seconds).await
            .map_err(RelayTickError::Recovery)? {
            return Ok(RelayTick::Recovered(receipt));
        }
        // Database-only pinned observation before any first-send broker
        // access. It cannot grant admission; the claim and reserve paths
        // still validate their own authoritative locks and topology.
        let blockers=repo.inspect_admission_blockers(pool,self.pin.values()).await
            .map_err(RelayTickError::Blockers)?;
        if !blockers.is_clear() {
            return Ok(RelayTick::Blocked(blockers));
        }
        match self.publish_next_outbox_once(outbox,repo,pool,producer,seconds).await
            .map_err(RelayTickError::Publication)? {
            Some(sequence)=>Ok(RelayTick::Published{sequence}),
            None=>{
                // A blocker may have appeared since the initial observation.
                let blockers=repo.inspect_admission_blockers(pool,self.pin.values()).await
                    .map_err(RelayTickError::Blockers)?;
                if blockers.is_clear() {Ok(RelayTick::Idle)}
                else {Ok(RelayTick::Blocked(blockers))}
            }
        }
    }

    /// Inspect pinned readiness without claiming work. A clear observation
    /// permits probing only; the authoritative admission checks remain in
    /// the tick. A durable blocker takes precedence over broker access.
    pub async fn inspect_relay_readiness(&self,
        outbox:&crate::outbox_repository::OutboxRepository,repo:&InboxRepository,pool:&PgPool,
    )->Result<RelayReadiness,RelayReadinessError> {
        if outbox.scope()!=self.scope || repo.scope()!=self.scope || repo.consumer()!="identity" {
            return Err(RelayReadinessError::ScopeMismatch);
        }
        let first=repo.inspect_admission_blockers(pool,self.pin.values()).await
            .map_err(RelayReadinessError::Database)?;
        if !first.is_clear() {
            return Ok(RelayReadiness::Blocked(first));
        }
        self.verify_incarnation().await.map_err(RelayReadinessError::Broker)?;
        let second=repo.inspect_admission_blockers(pool,self.pin.values()).await
            .map_err(RelayReadinessError::Database)?;
        if !second.is_clear() {
            return Ok(RelayReadiness::Blocked(second));
        }
        if first!=second {
            return Err(RelayReadinessError::ObservationChanged);
        }
        Ok(RelayReadiness::ReadyToProbe{generation:second.generation,cursor:second.cursor})
    }

    /// Inspect a stopped or abandoned local session against the pinned
    /// database, without a producer or broker request. Blocker equality
    /// brackets the first backlog page; it is not snapshot isolation.
    pub async fn inspect_relay_post_session(&self,
        outbox:&crate::outbox_repository::OutboxRepository,repo:&InboxRepository,pool:&PgPool,
        supervisor:&RelaySupervisor,limit:i32,
    )->Result<RelayPostSessionReview,RelayPostSessionError> {
        if supervisor.scope!=self.scope || outbox.scope()!=self.scope
            || repo.scope()!=self.scope || repo.consumer()!="identity" {
            return Err(RelayPostSessionError::ScopeMismatch);
        }
        if supervisor.pin!=self.pin {
            return Err(RelayPostSessionError::IncarnationMismatch);
        }
        let outcome=match supervisor.state() {
            RelaySupervisorState::Ready=>return Err(RelayPostSessionError::NotStarted),
            RelaySupervisorState::Started=>RelayPostSessionOutcome::Abandoned{
                interruption:supervisor.phase,metrics:supervisor.progress()},
            RelaySupervisorState::Finished(report)=>RelayPostSessionOutcome::Finished(report),
        };
        if !(1..=32).contains(&limit) {
            return Err(RelayPostSessionError::InvalidLimit);
        }
        let first=repo.inspect_admission_blockers(pool,self.pin.values()).await
            .map_err(RelayPostSessionError::Database)?;
        let backlog=crate::outbox_completion::inspect_backlog_page(outbox,pool,None,limit).await
            .map_err(RelayPostSessionError::Backlog)?;
        let second=repo.inspect_admission_blockers(pool,self.pin.values()).await
            .map_err(RelayPostSessionError::Database)?;
        if first!=second {
            return Err(RelayPostSessionError::ObservationChanged);
        }
        Ok(RelayPostSessionReview{outcome,blockers:second,backlog})
    }

    /// Explicitly enrich a post-session review with retained broker and
    /// terminal evidence only when the pinned database reports a reservation.
    /// No atomic cross-system snapshot or authority to act follows.
    pub async fn inspect_relay_post_session_evidence(&self,
        outbox:&crate::outbox_repository::OutboxRepository,repo:&InboxRepository,pool:&PgPool,
        supervisor:&RelaySupervisor,limit:i32,
    )->Result<RelayPostSessionEvidence,RelayPostSessionError> {
        let first=self.inspect_relay_post_session(outbox,repo,pool,supervisor,limit).await?;
        if !first.blockers.pending_reservation {
            return Ok(RelayPostSessionEvidence{database:first,pending:None});
        }
        let Some((frame,sequence))=repo.load_pending_admission(pool,self.pin.values()).await
            .map_err(RelayPostSessionError::Database)? else {
                return Err(RelayPostSessionError::ObservationChanged);
            };
        let pending=self.inspect_pending_terminal(repo,pool).await
            .map_err(RelayPostSessionError::PendingEvidence)?;
        let observed=match pending {
            PendingTerminalObservation::Pending{position,..}=>match position {
                PendingSequenceStatus::Unallocated{sequence,..} |
                PendingSequenceStatus::AllocatedMissing{sequence,..} |
                PendingSequenceStatus::ExactRetainedPublication{sequence,..} |
                PendingSequenceStatus::DistinctRetainedOccupant{sequence,..}=>sequence,
                PendingSequenceStatus::Idle=>return Err(RelayPostSessionError::ObservationChanged),
            },
            PendingTerminalObservation::Idle=>return Err(RelayPostSessionError::ObservationChanged),
        };
        let second=self.inspect_relay_post_session(outbox,repo,pool,supervisor,limit).await?;
        let after=repo.load_pending_admission(pool,self.pin.values()).await
            .map_err(RelayPostSessionError::Database)?;
        if first!=second || observed!=sequence ||
            !matches!(after,Some((ref current,seq)) if seq==sequence && current.encode()==frame.encode()) {
            return Err(RelayPostSessionError::ObservationChanged);
        }
        Ok(RelayPostSessionEvidence{database:second,pending:Some(pending)})
    }

    /// Explicit one-step ordinary confirmation, never a send or outbox
    /// completion. Independent broker/producer fencing must be held by the
    /// caller through commit. Held maintenance uses its own named API.
    pub async fn reconcile_reviewed_relay_publication(&self,
        outbox:&crate::outbox_repository::OutboxRepository,repo:&InboxRepository,pool:&PgPool,
        supervisor:&RelaySupervisor,event:&EventEnvelope,reference:RelayConfirmationReference,
    )->Result<u64,RelayPostSessionError> {
        if event.scope()!=self.scope {return Err(RelayPostSessionError::ScopeMismatch);}
        if reference.generation==0 || reference.generation>i64::MAX as u64
            || reference.cursor>i64::MAX as u64 || reference.sequence==0 || reference.sequence>i64::MAX as u64 {
            return Err(RelayPostSessionError::ReviewMismatch);
        }
        let evidence=self.inspect_relay_post_session_evidence(outbox,repo,pool,supervisor,1).await?;
        if evidence.database.blockers.generation!=reference.generation
            || evidence.database.blockers.cursor!=reference.cursor
            || evidence.next_review().map_err(RelayPostSessionError::PendingEvidence)?
                !=RelayRecoveryReview::InspectRetainedConfirmation
            || !matches!(evidence.pending,Some(PendingTerminalObservation::Pending{
                position:PendingSequenceStatus::ExactRetainedPublication{sequence,..},..
            }) if sequence==reference.sequence) {
            return Err(RelayPostSessionError::ReviewMismatch);
        }
        if repo.pending_admission(pool,event,self.pin.values()).await
            .map_err(RelayPostSessionError::Database)?!=reference.sequence {
            return Err(RelayPostSessionError::ReviewMismatch);
        }
        let (subject,frame)=self.retained("EVENTS",reference.sequence,65636).await
            .map_err(RelayPostSessionError::PendingEvidence)?;
        if subject!=event.subject() || frame!=event.encode() {
            return Err(RelayPostSessionError::ReviewMismatch);
        }
        self.verify_incarnation().await.map_err(RelayPostSessionError::PendingEvidence)?;
        repo.confirm_reviewed_admission(pool,event,reference.generation,reference.cursor,reference.sequence,self.pin.values())
            .await.map_err(RelayPostSessionError::Database)?;
        Ok(reference.sequence)
    }

    /// Inspect exact durable finalization after a lost response or process.
    /// No local supervisor, advisory cursor or live broker access is needed.
    /// Confirmation proves admission, not which session/route recorded it.
    /// NoReceipt is not proof of no send, nor permission to try again.
    pub async fn inspect_relay_confirmation_outcome(&self,
        repo:&InboxRepository,pool:&PgPool,event:&EventEnvelope,
        boundary:RelayFinalizationBoundary,sequence:u64,
    )->Result<AdmissionFinalization,RecoveryError> {
        if repo.scope()!=self.scope || event.scope()!=self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        if repo.consumer()!="identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        match boundary {
            RelayFinalizationBoundary::Current{generation}=>
                repo.inspect_admission_finalization(pool,event,generation,sequence,self.pin.values()).await,
            RelayFinalizationBoundary::Retired{generation}=>
                repo.inspect_retired_admission(pool,event,generation,sequence,self.pin.values()).await,
        }.map_err(RecoveryError::Inbox)
    }

    /// Run one explicitly bounded session for this scoped candidate.
    /// Dropping the outer future is not a graceful shutdown; use the signal.
    pub async fn run_relay_session(&self,
        outbox:&crate::outbox_repository::OutboxRepository,repo:&InboxRepository,pool:&PgPool,
        producer:&mut ScopedProducer,config:RelayRunConfig,stop:RelayStopSignal,
    )->RelayRunReport {
        drive_relay_session(config,stop,async || {
            self.relay_tick(outbox,repo,pool,producer,config.lease_seconds).await
        }).await
    }

    /// Explicit single-use local supervisor for the scoped relay session.
    /// No implicit restart, including after a dropped in-flight future.
    pub async fn run_supervised_relay(&self,
        outbox:&crate::outbox_repository::OutboxRepository,repo:&InboxRepository,pool:&PgPool,
        producer:&mut ScopedProducer,supervisor:&mut RelaySupervisor,
        stop:RelayStopSignal,
    )->Result<RelayRunReport,RelaySupervisorError> {
        if producer.scope()!=self.scope || outbox.scope()!=self.scope || repo.scope()!=self.scope || repo.consumer()!="identity" {
            return Err(RelaySupervisorError::ScopeMismatch);
        }
        let seconds=supervisor.config.lease_seconds;
        supervisor.run(self.scope,&self.pin,stop,async || {
            self.relay_tick(outbox,repo,pool,producer,seconds).await
        }).await
    }

    /// Shared conservative capacity check for new reservations and explicit
    /// replay of the exact already reserved frame.
    async fn publication_capacity(&self,cursor:u64,envelope:&EventEnvelope)
        ->Result<(i64,i64,i64,i64),RecoveryError>
    {
        let (events, exhaustion) = self.topology().await?;
        let source = &events["config"];
        let advisory = &exhaustion["config"];
        for config in [source, advisory] {
            if config["retention"].as_str() != Some("limits")
                || config["discard"].as_str() != Some("new")
                || config["storage"].as_str() != Some("file")
                || config["max_age"].as_u64() != Some(0)
                || config["num_replicas"].as_u64() != Some(1)
            {
                return Err(RecoveryError::InvalidEvidence);
            }
        }
        let number = |value: &Value| value.as_i64().filter(|n| *n >= 0)
            .ok_or(RecoveryError::InvalidEvidence);
        let source_state = &events["state"];
        let advisory_state = &exhaustion["state"];
        // No new admission while retained advisory work remains. This is
        // deliberately stricter than the isolated capacity telemetry.
        if source_state["consumer_count"].as_u64() != Some(1)
            || advisory_state["last_seq"].as_u64() != Some(cursor)
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        let high = number(&source_state["last_seq"])?;
        let count = number(&source_state["messages"])?;
        let slots = number(&source["max_msgs"])? - count;
        let source_bytes = number(&source["max_bytes"])? - number(&source_state["bytes"])?;
        let frame_size = envelope.encode().len() as i64;
        let advisory_slots = number(&advisory["max_msgs"])? - number(&advisory_state["messages"])?;
        let advisory_bytes = number(&advisory["max_bytes"])? - number(&advisory_state["bytes"])?;
        let advisory_message = number(&advisory["max_msg_size"])?;
        let allowance = advisory_message.checked_add(512).ok_or(RecoveryError::InvalidEvidence)?;
        let budget = advisory_slots.min(advisory_bytes / allowance);
        if count > high || slots <= 0 || source_bytes < frame_size + 512
            || number(&source["max_msg_size"])? < frame_size + 256
            || advisory_message == 0 || budget <= count
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok((high,count,slots,budget))
    }

    /// Read-only, exact operator preflight. No reservation or broker mutation.
    pub async fn preflight_pending_replay(&self,repo:&InboxRepository,pool:&PgPool,command:PendingReplayCommand)
        ->Result<PendingReplayReady,RecoveryError>
    {
        self.pending_replay_evidence(repo,pool,command).await?;
        Ok(PendingReplayReady{generation:command.hold.generation,sequence:command.sequence})
    }

    async fn pending_replay_evidence(&self,repo:&InboxRepository,pool:&PgPool,command:PendingReplayCommand)
        ->Result<(EventEnvelope,u64),RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if command.hold.hold_id==[0;16] || command.event_id==[0;16] || command.hold.generation==0
            || command.sequence==0 || command.sequence>i64::MAX as u64 {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        let blockers=repo.inspect_admission_blockers(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        let hold=repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        if blockers.generation!=command.hold.generation || blockers.sealed || blockers.incident_latched
            || blockers.activation_pending || !blockers.maintenance_held || !blockers.pending_reservation
            || !matches!(&hold,MaintenanceHoldStatus::Held{generation,hold_id,..}
                if *generation==command.hold.generation && *hold_id==command_uuid(&command.hold.hold_id))
        {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        let (event,sequence)=repo.load_pending_admission(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?
            .ok_or(RecoveryError::Inbox(InboxError::TerminalConflict))?;
        if sequence!=command.sequence || event.id().as_bytes()!=&command.event_id {
            return Err(RecoveryError::Inbox(InboxError::Collision));
        }
        let observation=PendingTerminalObservation::Pending {
            position:PendingSequenceStatus::Unallocated{sequence,source_high:sequence-1},
            terminal:TerminalOutcome::Missing,
        };
        if self.inspect_pending_terminal(repo,pool).await?!=observation {
            return Err(RecoveryError::InvalidEvidence);
        }
        let capacity=self.publication_capacity(blockers.cursor,&event).await?;
        if capacity.0 as u64!=sequence-1 || self.inspect_pending_terminal(repo,pool).await?!=observation
            || self.publication_capacity(blockers.cursor,&event).await?!=capacity {
            return Err(RecoveryError::InvalidEvidence);
        }
        if repo.inspect_admission_blockers(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=blockers
            || repo.inspect_maintenance_hold(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=hold
            || repo.pending_admission(pool,&event,self.pin.values()).await.map_err(RecoveryError::Inbox)?!=sequence {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        if repo.inspect_replay_intent(pool,&event,command.hold,sequence,self.pin.values())
            .await.map_err(RecoveryError::Inbox)? {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok((event,blockers.cursor))
    }

    /// Observe an exact held pending reservation or its committed intent
    /// finalization. The planner never issues a send, cancel or release.
    pub async fn inspect_held_pending_plan(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand)->Result<HeldPendingAction,RecoveryError>
    {
        if repo.consumer()!="identity" || event.scope()!=self.scope { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if command.hold.hold_id==[0;16] || command.hold.generation==0 || command.hold.generation>i64::MAX as u64
            || command.sequence==0 || command.sequence>i64::MAX as u64 || command.event_id==[0;16] {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        if event.id().as_bytes()!=&command.event_id { return Err(RecoveryError::Inbox(InboxError::Collision)); }
        let pin=self.pin.values();
        let blockers=repo.inspect_admission_blockers(pool,pin).await.map_err(RecoveryError::Inbox)?;
        if blockers.generation!=command.hold.generation { return Err(RecoveryError::Inbox(InboxError::TerminalConflict)); }
        let hold=repo.inspect_maintenance_receipt(pool,command.hold.hold_id,pin).await.map_err(RecoveryError::Inbox)?;
        let intent=repo.inspect_replay_status(pool,event,command.hold,command.sequence,pin).await.map_err(RecoveryError::Inbox)?;
        let finalization=repo.inspect_admission_finalization(pool,event,command.hold.generation,command.sequence,pin)
            .await.map_err(RecoveryError::Inbox)?;
        let held_confirmation=repo.inspect_held_admission_confirmation(pool,event,command.hold,command.sequence,pin)
            .await.map_err(RecoveryError::Inbox)?;
        let held_cancellation=match &finalization {
            AdmissionFinalization::Cancelled(receipt)=>repo.inspect_held_admission_cancellation(
                pool,event,command.hold,command.sequence,receipt.occupant(),pin).await.map_err(RecoveryError::Inbox)?,
            _=>false,
        };
        let active=matches!(&hold,MaintenanceReceipt::Open{current_generation,..} if *current_generation==blockers.generation)
            && blockers.maintenance_held;
        let named_hold=active || matches!(&hold,MaintenanceReceipt::Released{released_generation,..}
            if *released_generation==blockers.generation);
        if !named_hold { return Err(RecoveryError::Inbox(InboxError::Collision)); }
        let action=match (&finalization,intent) {
            (AdmissionFinalization::Confirmed,ReplayIntentStatus::Confirmed)=>HeldPendingAction::Confirmed,
            (AdmissionFinalization::Confirmed,ReplayIntentStatus::Absent) if held_confirmation=>HeldPendingAction::Confirmed,
            (AdmissionFinalization::Cancelled(_),ReplayIntentStatus::Cancelled)=>HeldPendingAction::Cancelled,
            (AdmissionFinalization::Cancelled(_),ReplayIntentStatus::Absent) if held_cancellation=>HeldPendingAction::Cancelled,
            (AdmissionFinalization::Confirmed|AdmissionFinalization::Cancelled(_),ReplayIntentStatus::Absent) if active=>
                HeldPendingAction::FinalizedWithoutIntent,
            (AdmissionFinalization::NoReceipt,ReplayIntentStatus::Absent|ReplayIntentStatus::Pending)
                if active && !blockers.sealed && blockers.pending_reservation=>{
                if repo.pending_admission(pool,event,pin).await.map_err(RecoveryError::Inbox)?!=command.sequence {
                    return Err(RecoveryError::Inbox(InboxError::Collision));
                }
                let observation=self.inspect_pending_terminal(repo,pool).await?;
                let action=classify_held_pending(intent,observation)?;
                let position=match observation {
                    PendingTerminalObservation::Pending{position,..}=>position,
                    _=>return Err(RecoveryError::InvalidEvidence),
                };
                let observed_sequence=match position {
                    PendingSequenceStatus::Unallocated{sequence,..} | PendingSequenceStatus::AllocatedMissing{sequence,..}
                    | PendingSequenceStatus::ExactRetainedPublication{sequence,..} | PendingSequenceStatus::DistinctRetainedOccupant{sequence,..}=>sequence,
                    _=>return Err(RecoveryError::InvalidEvidence),
                };
                if observed_sequence!=command.sequence { return Err(RecoveryError::Inbox(InboxError::TerminalConflict)); }
                if action==HeldPendingAction::FirstReplayReview {
                    if blockers.activation_pending || blockers.incident_latched {
                        HeldPendingAction::DurableBlocker
                    } else {
                        self.preflight_pending_replay(repo,pool,command).await?;
                        HeldPendingAction::FirstReplayReview
                    }
                } else {
                    if self.inspect_pending_terminal(repo,pool).await?!=observation {
                        return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
                    }
                    action
                }
            }
            _=>return Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
        };
        if matches!(&finalization,AdmissionFinalization::NoReceipt)
            && repo.pending_admission(pool,event,pin).await.map_err(RecoveryError::Inbox)?!=command.sequence {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        if repo.inspect_admission_blockers(pool,pin).await.map_err(RecoveryError::Inbox)?!=blockers
            || repo.inspect_maintenance_receipt(pool,command.hold.hold_id,pin).await.map_err(RecoveryError::Inbox)?!=hold
            || repo.inspect_replay_status(pool,event,command.hold,command.sequence,pin).await.map_err(RecoveryError::Inbox)?!=intent
            || !repo.inspect_admission_finalization(pool,event,command.hold.generation,command.sequence,pin)
                .await.map_err(RecoveryError::Inbox)?.same_evidence(&finalization)
            || repo.inspect_held_admission_confirmation(pool,event,command.hold,command.sequence,pin)
                .await.map_err(RecoveryError::Inbox)?!=held_confirmation {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        if let AdmissionFinalization::Cancelled(receipt)=&finalization {
            if repo.inspect_held_admission_cancellation(pool,event,command.hold,command.sequence,receipt.occupant(),pin)
                .await.map_err(RecoveryError::Inbox)?!=held_cancellation {
                return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
            }
        }
        Ok(action)
    }

    /// Diagnose an exact held missing position without invoking replay
    /// capacity policy, issuing a send, cancelling or releasing a hold.
    pub async fn inspect_held_missing_publication(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand)->Result<MissingPublicationDiagnostic,RecoveryError>
    {
        if repo.consumer()!="identity" || event.scope()!=self.scope { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if command.hold.hold_id==[0;16] || command.hold.generation==0 || command.hold.generation>i64::MAX as u64
            || command.sequence==0 || command.sequence>i64::MAX as u64 || command.event_id==[0;16] {
            return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision));
        }
        if event.id().as_bytes()!=&command.event_id { return Err(RecoveryError::Inbox(InboxError::Collision)); }
        let pin=self.pin.values();
        let blockers=repo.inspect_admission_blockers(pool,pin).await.map_err(RecoveryError::Inbox)?;
        let hold=repo.inspect_maintenance_receipt(pool,command.hold.hold_id,pin).await.map_err(RecoveryError::Inbox)?;
        if blockers.generation!=command.hold.generation || blockers.sealed || !blockers.pending_reservation
            || !blockers.maintenance_held || !matches!(&hold,MaintenanceReceipt::Open{current_generation,..}
                if *current_generation==command.hold.generation) {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        if repo.pending_admission(pool,event,pin).await.map_err(RecoveryError::Inbox)?!=command.sequence {
            return Err(RecoveryError::Inbox(InboxError::Collision));
        }
        let intent=repo.inspect_replay_status(pool,event,command.hold,command.sequence,pin).await.map_err(RecoveryError::Inbox)?;
        let observation=self.inspect_pending_terminal(repo,pool).await?;
        let diagnostic=classify_missing_publication(intent,observation)?;
        if diagnostic.sequence!=command.sequence
            || self.inspect_pending_terminal(repo,pool).await?!=observation
            || repo.inspect_admission_blockers(pool,pin).await.map_err(RecoveryError::Inbox)?!=blockers
            || repo.inspect_maintenance_receipt(pool,command.hold.hold_id,pin).await.map_err(RecoveryError::Inbox)?!=hold
            || repo.inspect_replay_status(pool,event,command.hold,command.sequence,pin).await.map_err(RecoveryError::Inbox)?!=intent
            || repo.pending_admission(pool,event,pin).await.map_err(RecoveryError::Inbox)?!=command.sequence {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok(diagnostic)
    }

    /// Record the independently reviewed diagnostic only when its exact
    /// live observation still matches. This never finalizes admission.
    pub async fn record_held_missing_review(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand,review_id:[u8;16],expected:MissingPublicationDiagnostic)
        ->Result<ReviewDisposition,RecoveryError>
    {
        if review_id==[0;16] { return Err(RecoveryError::Inbox(InboxError::InvalidTerminalDecision)); }
        let actual=self.inspect_held_missing_publication(repo,pool,event,command).await?;
        if actual!=expected { return Err(RecoveryError::Inbox(InboxError::TerminalConflict)); }
        self.verify_incarnation().await?;
        repo.record_missing_publication_review(pool,event,command.hold,command.sequence,review_id,
            actual.source_high,actual.intent,actual.terminal,self.pin.values()).await.map_err(RecoveryError::Inbox)
    }

    /// Read immutable evidence from the named current generation without
    /// consulting NATS. A historical diagnostic is not a live recommendation.
    pub async fn inspect_held_missing_review(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand,review_id:[u8;16])
        ->Result<Option<MissingPublicationDiagnostic>,RecoveryError>
    {
        self.inspect_missing_review_at(repo,pool,event,command,review_id,false).await
    }

    /// Revalidate an existing review against the live held reservation.
    /// No insert, finalization or permission to act follows from equality.
    pub async fn revalidate_held_missing_review(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand,review_id:[u8;16])
        ->Result<MissingPublicationDiagnostic,RecoveryError>
    {
        let receipt=self.inspect_held_missing_review(repo,pool,event,command,review_id).await?
            .ok_or(RecoveryError::Inbox(InboxError::TerminalConflict))?;
        let observed=self.inspect_held_missing_publication(repo,pool,event,command).await?;
        if observed!=receipt
            || self.inspect_held_missing_publication(repo,pool,event,command).await?!=receipt
            || self.inspect_held_missing_review(repo,pool,event,command,review_id).await?!=Some(receipt) {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok(receipt)
    }

    /// Read only a fully retired generation's immutable review.
    pub async fn inspect_retired_held_missing_review(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand,review_id:[u8;16])
        ->Result<Option<MissingPublicationDiagnostic>,RecoveryError>
    {
        self.inspect_missing_review_at(repo,pool,event,command,review_id,true).await
    }

    async fn inspect_missing_review_at(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand,review_id:[u8;16],retired:bool)
        ->Result<Option<MissingPublicationDiagnostic>,RecoveryError>
    {
        if repo.consumer()!="identity" || event.scope()!=self.scope { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if event.id().as_bytes()!=&command.event_id { return Err(RecoveryError::Inbox(InboxError::Collision)); }
        let receipt=repo.inspect_missing_publication_review(pool,event,command.hold,command.sequence,
            review_id,self.pin.values(),retired).await.map_err(RecoveryError::Inbox)?;
        let Some((source_high,intent,terminal))=receipt else { return Ok(None); };
        let sequence=command.sequence;
        let position=if source_high>=sequence {
            PendingSequenceStatus::AllocatedMissing{sequence,source_high}
        } else {
            PendingSequenceStatus::Unallocated{sequence,source_high}
        };
        Ok(Some(classify_missing_publication(intent,PendingTerminalObservation::Pending{position,terminal})?))
    }

    /// Observe the exact retired admission boundary, never the current
    /// checkpoint as authority to replay or cancel. No broker request.
    pub async fn inspect_retired_held_pending(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand)->Result<RetiredHeldOutcome,RecoveryError>
    {
        if repo.consumer()!="identity" || event.scope()!=self.scope { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if event.id().as_bytes()!=&command.event_id { return Err(RecoveryError::Inbox(InboxError::Collision)); }
        let (receipt,intent,attributed)=self.retired_held_evidence(repo,pool,event,command).await?;
        let kind=match &receipt {
            AdmissionFinalization::NoReceipt=>RetiredAdmissionKind::NoReceipt,
            AdmissionFinalization::Confirmed=>RetiredAdmissionKind::Confirmed,
            AdmissionFinalization::Cancelled(_)=>RetiredAdmissionKind::Cancelled,
        };
        let outcome=classify_retired_held(kind,intent,attributed)?;
        let (after,after_intent,after_attribution)=self.retired_held_evidence(repo,pool,event,command).await?;
        if !after.same_evidence(&receipt) || after_intent!=intent || after_attribution!=attributed {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok(outcome)
    }

    async fn retired_held_evidence(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand)
        ->Result<(AdmissionFinalization,ReplayIntentStatus,bool),RecoveryError>
    {
        let pin=self.pin.values();
        let receipt=repo.inspect_retired_admission(pool,event,command.hold.generation,command.sequence,pin)
            .await.map_err(RecoveryError::Inbox)?;
        let intent=repo.inspect_retired_replay_status(pool,event,command.hold,command.sequence,pin)
            .await.map_err(RecoveryError::Inbox)?;
        let confirmed=repo.inspect_retired_held_admission_confirmation(pool,event,command.hold,command.sequence,pin)
            .await.map_err(RecoveryError::Inbox)?;
        let attributed=match &receipt {
            AdmissionFinalization::Cancelled(evidence)=>{
                if confirmed { return Err(RecoveryError::Inbox(InboxError::TerminalConflict)); }
                repo.inspect_retired_held_admission_cancellation(pool,event,command.hold,command.sequence,evidence.occupant(),pin)
                    .await.map_err(RecoveryError::Inbox)?
            }
            _=>confirmed,
        };
        Ok((receipt,intent,attributed))
    }

    /// Execute only the selected non-sending action while its current plan
    /// matches. External producer/topology serialization is still required.
    /// Finalized plans are observations, not executable steps.
    pub async fn execute_held_finalization_step(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand,step:HeldFinalizationStep<'_>)
        ->Result<HeldFinalizationOutcome,RecoveryError>
    {
        let expected=match &step {
            HeldFinalizationStep::Confirm=>HeldPendingAction::ConfirmRetained,
            HeldFinalizationStep::Cancel{..}=>HeldPendingAction::DistinctOccupantReviewRequired,
        };
        if self.inspect_held_pending_plan(repo,pool,event,command).await?!=expected {
            return Err(RecoveryError::InvalidEvidence);
        }
        let pin=self.pin.values();
        match step {
            HeldFinalizationStep::Confirm=>{
                let sequence=self.confirm_held_pending(repo,pool,event,command).await?;
                if sequence!=command.sequence || !repo.inspect_held_admission_confirmation(
                    pool,event,command.hold,sequence,pin).await.map_err(RecoveryError::Inbox)? {
                    return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
                }
                Ok(HeldFinalizationOutcome::Confirmed{sequence})
            }
            HeldFinalizationStep::Cancel{occupied}=>{
                let sequence=self.cancel_held_pending(repo,pool,event,command,occupied).await?;
                if sequence!=command.sequence || !repo.inspect_held_admission_cancellation(
                    pool,event,command.hold,sequence,occupied,pin).await.map_err(RecoveryError::Inbox)? {
                    return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
                }
                Ok(HeldFinalizationOutcome::Cancelled{sequence})
            }
        }
    }

    /// Confirmation-only explicit recovery under the named hold. The
    /// exact committed intent or held-confirmation receipt is observable
    /// without broker access. Ordinary unattributed finalization remains
    /// a distinct observation, not an explicit held confirmation.
    pub async fn confirm_held_pending(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand)->Result<u64,RecoveryError>
    {
        match self.inspect_held_pending_plan(repo,pool,event,command).await? {
            HeldPendingAction::Confirmed=>Ok(command.sequence),
            HeldPendingAction::ConfirmRetained=>{
                if self.inspect_held_pending_plan(repo,pool,event,command).await?!=HeldPendingAction::ConfirmRetained {
                    return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
                }
                // Independent external producer/topology serialization
                // remains required. Bind the exact hold under the same
                // checkpoint lock as the durable confirmation.
                self.confirm_retained_held_publication(repo,pool,event,command).await
            }
            _=>Err(RecoveryError::InvalidEvidence),
        }
    }

    /// Inspect the exact original intent, without producer credentials.
    /// Finalized and absent intents are database-only observations.
    pub async fn inspect_interrupted_replay(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand)->Result<ReplayRecoveryStatus,RecoveryError>
    {
        if repo.consumer()!="identity" || event.scope()!=self.scope {
            return Err(RecoveryError::InvalidEvidence);
        }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        if event.id().as_bytes()!=&command.event_id {
            return Err(RecoveryError::Inbox(InboxError::Collision));
        }
        let status=repo.inspect_replay_status(pool,event,command.hold,command.sequence,self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        match status {
            ReplayIntentStatus::Absent=>Ok(ReplayRecoveryStatus::NoIntent),
            ReplayIntentStatus::Confirmed=>Ok(ReplayRecoveryStatus::Confirmed),
            ReplayIntentStatus::Cancelled=>Ok(ReplayRecoveryStatus::Cancelled),
            ReplayIntentStatus::Pending=>{
                let observation=self.inspect_pending_terminal(repo,pool).await?;
                let PendingTerminalObservation::Pending{position, ..}=observation else {
                    return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
                };
                let sequence=match position {
                    PendingSequenceStatus::Unallocated{sequence,..} |
                    PendingSequenceStatus::AllocatedMissing{sequence,..} |
                    PendingSequenceStatus::ExactRetainedPublication{sequence,..} |
                    PendingSequenceStatus::DistinctRetainedOccupant{sequence,..}=>sequence,
                    PendingSequenceStatus::Idle=>return Err(RecoveryError::InvalidEvidence),
                };
                if sequence!=command.sequence
                    || repo.inspect_replay_status(pool,event,command.hold,command.sequence,self.pin.values())
                        .await.map_err(RecoveryError::Inbox)?!=status {
                    return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
                }
                Ok(ReplayRecoveryStatus::Pending(observation))
            }
        }
    }

    /// Explicit confirmation-only recovery. No resend or cancellation,
    /// even if the original intent is present and the event is terminal.
    /// Existing confirmed evidence is sufficient without the old broker.
    pub async fn reconcile_interrupted_replay(&self,repo:&InboxRepository,pool:&PgPool,
        event:&EventEnvelope,command:PendingReplayCommand)->Result<u64,RecoveryError>
    {
        match self.inspect_interrupted_replay(repo,pool,event,command).await? {
            ReplayRecoveryStatus::Confirmed=>Ok(command.sequence),
            ReplayRecoveryStatus::Pending(PendingTerminalObservation::Pending {
                position:PendingSequenceStatus::ExactRetainedPublication{sequence,..}, ..
            }) if sequence==command.sequence=>{
                self.confirm_retained_held_publication(repo,pool,event,command).await
            }
            _=>Err(RecoveryError::InvalidEvidence),
        }
    }

    /// Explicit same-frame replay only. The trusted operator must keep
    /// independent exclusive producer and topology fencing through send
    /// and confirmation. No automatic retry or absence-based cancellation.
    pub async fn replay_held_pending(&self,repo:&InboxRepository,pool:&PgPool,producer:&mut ScopedProducer,
        command:PendingReplayCommand)->Result<u64,RecoveryError>
    {
        if producer.scope()!=self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        let (event,cursor)=self.pending_replay_evidence(repo,pool,command).await?;
        self.verify_incarnation().await?;
        repo.authorize_pending_replay(pool,&event,command.hold,cursor,command.sequence,self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        // A failure from now on leaves the one-shot intent intact. A new
        // replay is not permitted merely because source evidence is absent.
        self.verify_incarnation().await?;
        producer.publish_expected(&event,command.sequence).await.map_err(|_|RecoveryError::Unavailable)?;
        self.confirm_retained_held_publication(repo,pool,&event,command).await
    }

    /// Reconcile a pending reservation against exact retained source bytes.
    /// Missing evidence or a collision leaves it pending. No resend.
    pub async fn reconcile_publication(&self, repo: &InboxRepository, pool: &PgPool,
        envelope: &EventEnvelope) -> Result<u64, RecoveryError>
    {
        if envelope.scope() != self.scope || repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        self.verify_incarnation().await?;
        let sequence = repo.pending_admission(pool, envelope, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        self.confirm_retained_publication(repo, pool, envelope, sequence).await
    }

    /// Reconcile the reservation stored in this tenant's database without
    /// producer credentials or caller-supplied event. No retry or release
    /// is permitted if exact evidence is absent.
    pub async fn reconcile_pending(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<PendingReconciliation, RecoveryError>
    {
        if repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        if repo.scope() != self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        self.verify_incarnation().await?;
        let Some((envelope, sequence)) = repo.load_pending_admission(pool, self.pin.values())
            .await.map_err(RecoveryError::Inbox)? else {
                return Ok(PendingReconciliation::Idle);
            };
        self.confirm_retained_publication(repo, pool, &envelope, sequence).await?;
        Ok(PendingReconciliation::Confirmed { sequence })
    }

    /// Inspect the durable reservation and exact retained source evidence.
    /// Missing evidence does not establish that publication never occurred.
    /// The result is a snapshot, not an atomic cross-system fence.
    pub async fn inspect_pending(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<PendingAdmissionObservation, RecoveryError>
    {
        if repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        if repo.scope() != self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        self.verify_incarnation().await?;
        let pending = repo.load_pending_admission(pool, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        let observation = match &pending {
            None => PendingAdmissionObservation::Idle,
            Some((expected, sequence)) => match self.retained_optional("EVENTS", *sequence, 65636).await? {
                None => PendingAdmissionObservation::MissingRetainedEvidence { sequence: *sequence },
                Some((subject, frame)) => {
                    let actual = EventEnvelope::decode_for_subject(&subject, &frame)
                        .map_err(|_| RecoveryError::InvalidEvidence)?;
                    if actual.scope() != self.scope || actual.encode() != frame {
                        return Err(RecoveryError::InvalidEvidence);
                    }
                    if actual.id() != expected.id() {
                        PendingAdmissionObservation::DistinctRetainedOccupant { sequence: *sequence }
                    } else if frame == expected.encode() && subject == expected.subject() {
                        PendingAdmissionObservation::ExactRetainedPublication { sequence: *sequence }
                    } else {
                        return Err(RecoveryError::InvalidEvidence);
                    }
                }
            },
        };
        self.verify_incarnation().await?;
        let current = repo.load_pending_admission(pool, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        let same = match (&pending, &current) {
            (None, None) => true,
            (Some((before, a)), Some((after, b))) => a == b && before.encode() == after.encode(),
            _ => false,
        };
        if !same {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        Ok(observation)
    }

    /// Distinguish an allocated hole from a not-yet-allocated reservation.
    /// No cancellation, publication or durable mutation is performed.
    pub async fn inspect_pending_sequence(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<PendingSequenceStatus, RecoveryError>
    {
        if repo.consumer() != "identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope() != self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        self.verify_incarnation().await?;
        let before = repo.load_pending_admission(pool, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        let high = self.source_high_watermark().await?;
        let observation = self.inspect_pending(repo, pool).await?;
        if self.source_high_watermark().await? != high {
            return Err(RecoveryError::InvalidEvidence);
        }
        let after = repo.load_pending_admission(pool, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        let sequence = match (&before, &after) {
            (None, None) if observation == PendingAdmissionObservation::Idle =>
                return Ok(PendingSequenceStatus::Idle),
            (Some((a, first)), Some((b, last))) if first == last && a.encode() == b.encode() => *first,
            _ => return Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
        };
        match observation {
            PendingAdmissionObservation::MissingRetainedEvidence { sequence: observed }
                if observed == sequence && sequence <= high =>
                Ok(PendingSequenceStatus::AllocatedMissing { sequence, source_high: high }),
            PendingAdmissionObservation::MissingRetainedEvidence { sequence: observed }
                if observed == sequence && high.checked_add(1) == Some(sequence) =>
                Ok(PendingSequenceStatus::Unallocated { sequence, source_high: high }),
            PendingAdmissionObservation::ExactRetainedPublication { sequence: observed }
                if observed == sequence && sequence <= high =>
                Ok(PendingSequenceStatus::ExactRetainedPublication { sequence, source_high: high }),
            PendingAdmissionObservation::DistinctRetainedOccupant { sequence: observed }
                if observed == sequence && sequence <= high =>
                Ok(PendingSequenceStatus::DistinctRetainedOccupant { sequence, source_high: high }),
            _ => Err(RecoveryError::InvalidEvidence),
        }
    }

    /// Observe the exact reserved event's durable terminal state even if
    /// the broker position is missing or occupied by a different event.
    /// No terminal receipt proves the reserved publication occurred.
    pub async fn inspect_pending_terminal(&self, repo:&InboxRepository, pool:&PgPool)
        -> Result<PendingTerminalObservation,RecoveryError>
    {
        if repo.consumer()!="identity" { return Err(RecoveryError::InvalidEvidence); }
        if repo.scope()!=self.scope { return Err(RecoveryError::Inbox(InboxError::ScopeMismatch)); }
        self.verify_incarnation().await?;
        let before=repo.load_pending_admission(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        let position=self.inspect_pending_sequence(repo,pool).await?;
        let result=match &before {
            None if position==PendingSequenceStatus::Idle=>PendingTerminalObservation::Idle,
            Some((event,sequence))=>{
                let observed=match position {
                    PendingSequenceStatus::Unallocated{sequence,..} |
                    PendingSequenceStatus::AllocatedMissing{sequence,..} |
                    PendingSequenceStatus::ExactRetainedPublication{sequence,..} |
                    PendingSequenceStatus::DistinctRetainedOccupant{sequence,..}=>sequence,
                    PendingSequenceStatus::Idle=>return Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
                };
                if observed!=*sequence { return Err(RecoveryError::Inbox(InboxError::TerminalConflict)); }
                let terminal=repo.reconcile(pool,&event.subject(),&event.encode(),*sequence)
                    .await.map_err(RecoveryError::Inbox)?;
                if self.inspect_pending_sequence(repo,pool).await?!=position
                    || repo.reconcile(pool,&event.subject(),&event.encode(),*sequence)
                        .await.map_err(RecoveryError::Inbox)?!=terminal
                {
                    return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
                }
                PendingTerminalObservation::Pending{position,terminal}
            }
            _=>return Err(RecoveryError::Inbox(InboxError::TerminalConflict)),
        };
        self.verify_incarnation().await?;
        let after=repo.load_pending_admission(pool,self.pin.values()).await.map_err(RecoveryError::Inbox)?;
        let same=match (&before,&after) {
            (None,None)=>true,
            (Some((a,x)),Some((b,y)))=>x==y && a.encode()==b.encode(),
            _=>false,
        };
        if !same { return Err(RecoveryError::Inbox(InboxError::TerminalConflict)); }
        Ok(result)
    }

    // All explicit held recovery paths retain the exact hold reference
    // through the database checkpoint lock, including after a broker send.
    async fn confirm_retained_held_publication(&self, repo: &InboxRepository, pool: &PgPool,
        envelope: &EventEnvelope, command: PendingReplayCommand) -> Result<u64, RecoveryError>
    {
        if envelope.id().as_bytes() != &command.event_id {
            return Err(RecoveryError::InvalidEvidence);
        }
        let (subject, frame) = self.retained("EVENTS", command.sequence, 65636).await?;
        if subject != envelope.subject() || frame != envelope.encode() {
            return Err(RecoveryError::InvalidEvidence);
        }
        self.verify_incarnation().await?;
        repo.confirm_held_admission(pool, envelope, command.hold, command.sequence, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        Ok(command.sequence)
    }

    // Confirm only the observed reservation, never a later one found by a
    // second scan. The SQL routine rechecks exact frame and sequence under lock.
    async fn confirm_retained_publication(&self, repo: &InboxRepository, pool: &PgPool,
        envelope: &EventEnvelope, sequence: u64) -> Result<u64, RecoveryError>
    {
        let (subject, frame) = self.retained("EVENTS", sequence, 65636).await?;
        if subject != envelope.subject() || frame != envelope.encode() {
            return Err(RecoveryError::InvalidEvidence);
        }
        self.verify_incarnation().await?;
        repo.confirm_admission(pool, envelope, sequence, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        Ok(sequence)
    }

    /// Cancel only the named held reservation against the independently
    /// reviewed exact occupant. The external producer/topology barrier
    /// must remain in force through the checkpoint commit.
    pub async fn cancel_held_pending(&self,repo:&InboxRepository,pool:&PgPool,
        pending:&EventEnvelope,command:PendingReplayCommand,occupied:&EventEnvelope)->Result<u64,RecoveryError>
    {
        if occupied.scope()!=self.scope || occupied.id()==pending.id() {
            return Err(RecoveryError::InvalidEvidence);
        }
        match self.inspect_held_pending_plan(repo,pool,pending,command).await? {
            HeldPendingAction::Cancelled=>{
                if repo.inspect_held_admission_cancellation(pool,pending,command.hold,command.sequence,occupied,self.pin.values())
                    .await.map_err(RecoveryError::Inbox)? {
                    return Ok(command.sequence);
                }
                return Err(RecoveryError::InvalidEvidence);
            }
            HeldPendingAction::DistinctOccupantReviewRequired=>(),
            _=>return Err(RecoveryError::InvalidEvidence),
        }
        let (subject,frame)=self.retained("EVENTS",command.sequence,65636).await?;
        if subject!=occupied.subject() || frame!=occupied.encode() {
            return Err(RecoveryError::InvalidEvidence);
        }
        if self.inspect_held_pending_plan(repo,pool,pending,command).await?
            !=HeldPendingAction::DistinctOccupantReviewRequired {
            return Err(RecoveryError::Inbox(InboxError::TerminalConflict));
        }
        let (subject,frame)=self.retained("EVENTS",command.sequence,65636).await?;
        if subject!=occupied.subject() || frame!=occupied.encode() {
            return Err(RecoveryError::InvalidEvidence);
        }
        self.verify_incarnation().await?;
        repo.cancel_held_admission(pool,pending,command.hold,command.sequence,occupied,self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        Ok(command.sequence)
    }

    /// Explicit trusted administrative action, not an automatic recovery
    /// fallback. A missing message or the same event ID is never a fence.
    pub async fn cancel_fenced_pending(&self, repo: &InboxRepository, pool: &PgPool)
        -> Result<u64, RecoveryError>
    {
        if repo.consumer() != "identity" {
            return Err(RecoveryError::InvalidEvidence);
        }
        if repo.scope() != self.scope {
            return Err(RecoveryError::Inbox(InboxError::ScopeMismatch));
        }
        self.verify_incarnation().await?;
        let (pending, sequence) = repo.load_pending_admission(pool, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?
            .ok_or(RecoveryError::Inbox(InboxError::TerminalConflict))?;
        let (subject, frame) = self.retained("EVENTS", sequence, 65636).await?;
        let occupied = EventEnvelope::decode_for_subject(&subject, &frame)
            .map_err(|_| RecoveryError::InvalidEvidence)?;
        if occupied.scope() != self.scope || occupied.encode() != frame
            || occupied.id() == pending.id()
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        self.verify_incarnation().await?;
        repo.cancel_fenced_admission(pool, &pending, sequence, &occupied, self.pin.values())
            .await.map_err(RecoveryError::Inbox)?;
        Ok(sequence)
    }

    async fn verify_incarnation(&self) -> Result<(), RecoveryError> {
        self.topology().await.map(|_| ())
    }

    /// Compare two consecutive pinned observations. This does not stop
    /// clients or promise that the broker remains unchanged afterwards.
    pub async fn inspect_drain(&self) -> Result<DrainSnapshot, RecoveryError> {
        let first = self.drain_snapshot().await?;
        if self.drain_snapshot().await? != first {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(first)
    }

    async fn drain_snapshot(&self) -> Result<DrainSnapshot, RecoveryError> {
        let (events, exhaustion, consumer) = self.topology_details().await?;
        let number = |value: &Value| value.as_u64().filter(|n| *n <= i64::MAX as u64)
            .ok_or(RecoveryError::InvalidEvidence);
        for stream in [&events, &exhaustion] {
            let config = &stream["config"];
            let state = &stream["state"];
            if config["retention"].as_str() != Some("limits")
                || config["discard"].as_str() != Some("new")
                || config["storage"].as_str() != Some("file")
                || config["max_age"].as_u64() != Some(0)
                || config["num_replicas"].as_u64() != Some(1)
            {
                return Err(RecoveryError::InvalidEvidence);
            }
            let maximum = number(&config["max_msgs"])?;
            let bytes = number(&config["max_bytes"])?;
            let frame = number(&config["max_msg_size"])?;
            let count = number(&state["messages"])?;
            if maximum == 0 || bytes == 0 || frame == 0 || frame > bytes
                || count > maximum || count > number(&state["last_seq"])?
                || number(&state["bytes"])? > bytes
            {
                return Err(RecoveryError::InvalidEvidence);
            }
        }
        if events["state"]["consumer_count"].as_u64() != Some(1)
            || exhaustion["state"]["consumer_count"].as_u64() != Some(0)
            || consumer["config"]["deliver_policy"].as_str() != Some("all")
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        let snapshot = DrainSnapshot {
            source_high: number(&events["state"]["last_seq"])?,
            source_messages: number(&events["state"]["messages"])?,
            advisory_high: number(&exhaustion["state"]["last_seq"])?,
            advisory_messages: number(&exhaustion["state"]["messages"])?,
            pending: number(&consumer["num_pending"])?,
            ack_pending: number(&consumer["num_ack_pending"])?,
            waiting: number(&consumer["num_waiting"])?,
            delivered: number(&consumer["delivered"]["stream_seq"])?,
            ack_floor: number(&consumer["ack_floor"]["stream_seq"])?,
        };
        if snapshot.delivered > snapshot.source_high || snapshot.ack_floor > snapshot.delivered
            || snapshot.pending > snapshot.source_high || snapshot.ack_pending > snapshot.source_high
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(snapshot)
    }

    async fn topology(&self) -> Result<(Value, Value), RecoveryError> {
        let (events, exhaustion, _) = self.topology_details().await?;
        Ok((events, exhaustion))
    }

    async fn topology_details(&self) -> Result<(Value, Value, Value), RecoveryError> {
        let events = self.request("$JS.API.STREAM.INFO.EVENTS", b"{}".to_vec()).await?;
        let exhaustion = self.request("$JS.API.STREAM.INFO.EXHAUSTION", b"{}".to_vec()).await?;
        let consumer = self.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"{}".to_vec()).await?;
        let organization = self.scope.organization();
        let org = organization.as_bytes();
        let org_hex: String = org.iter().map(|b| format!("{b:02x}")).collect();
        let filter = format!("rsuite.events.v1.{org_hex}.identity.*.*");
        if events["created"].as_str() != Some(self.pin.events.as_str())
            || exhaustion["created"].as_str() != Some(self.pin.exhaustion.as_str())
            || consumer["created"].as_str() != Some(self.pin.consumer.as_str())
            || events["config"]["name"].as_str() != Some("EVENTS")
            || exhaustion["config"]["name"].as_str() != Some("EXHAUSTION")
            || events["config"]["subjects"] != json!([filter])
            || exhaustion["config"]["subjects"] != json!([ADVISORY])
            || consumer["stream_name"].as_str() != Some("EVENTS")
            || consumer["name"].as_str() != Some("IDENTITY")
            || consumer["config"]["durable_name"].as_str() != Some("IDENTITY")
            || consumer["config"]["filter_subject"].as_str() != Some(filter.as_str())
            || consumer["config"]["max_deliver"].as_u64() != Some(5)
            || consumer["config"]["ack_policy"].as_str() != Some("explicit")
        {
            return Err(RecoveryError::IncarnationMismatch);
        }
        Ok((events, exhaustion, consumer))
    }

    async fn retained(&self, stream: &'static str, sequence: u64, limit: usize)
        -> Result<(String, Vec<u8>), RecoveryError>
    {
        self.retained_optional(stream, sequence, limit).await?
            .ok_or(RecoveryError::Unavailable)
    }

    async fn retained_optional(&self, stream: &'static str, sequence: u64, limit: usize)
        -> Result<Option<(String, Vec<u8>)>, RecoveryError>
    {
        if sequence == 0 || sequence > i64::MAX as u64 {
            return Err(RecoveryError::InvalidEvidence);
        }
        let body = serde_json::to_vec(&json!({"seq": sequence}))
            .map_err(|_| RecoveryError::InvalidEvidence)?;
        let value = self.request_raw(&format!("$JS.API.STREAM.MSG.GET.{stream}"), body).await?;
        if let Some(error) = value.get("error") {
            if value.get("message").is_none()
                && error["code"].as_u64() == Some(404)
                && error["err_code"].as_u64() == Some(10037)
            {
                return Ok(None);
            }
            return Err(RecoveryError::Unavailable);
        }
        let message = value.get("message").ok_or(RecoveryError::InvalidEvidence)?;
        if message["seq"].as_u64() != Some(sequence) {
            return Err(RecoveryError::InvalidEvidence);
        }
        let subject = message["subject"].as_str().ok_or(RecoveryError::InvalidEvidence)?;
        let encoded = message["data"].as_str().ok_or(RecoveryError::InvalidEvidence)?;
        if encoded.len() > 4 * limit.div_ceil(3) {
            return Err(RecoveryError::InvalidEvidence);
        }
        let bytes = STANDARD.decode(encoded).map_err(|_| RecoveryError::InvalidEvidence)?;
        if bytes.len() > limit {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(Some((subject.to_owned(), bytes)))
    }

    async fn request(&self, subject: &str, body: Vec<u8>) -> Result<Value, RecoveryError> {
        let value = self.request_raw(subject, body).await?;
        if value.get("error").is_some() {
            return Err(RecoveryError::Unavailable);
        }
        Ok(value)
    }

    async fn request_raw(&self, subject: &str, body: Vec<u8>) -> Result<Value, RecoveryError> {
        let inbox = self.client.new_inbox();
        let response = tokio::time::timeout(Duration::from_secs(3),
            self.client.send_request(subject.to_owned(),
                Request::new().inbox(inbox.clone()).payload(body.into())))
            .await.map_err(|_| RecoveryError::Unavailable)?
            .map_err(|_| RecoveryError::Unavailable)?;
        if response.subject.as_str() != inbox || response.status.is_some()
            || response.reply.is_some() || response.payload.len() > 128 * 1024
        {
            return Err(RecoveryError::InvalidEvidence);
        }
        let value: Value = serde_json::from_slice(&response.payload)
            .map_err(|_| RecoveryError::InvalidEvidence)?;
        if !value.is_object() {
            return Err(RecoveryError::InvalidEvidence);
        }
        Ok(value)
    }

}
