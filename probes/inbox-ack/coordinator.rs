//! Candidate-only commit-before-ACK coordinator. No implicit acknowledgement.
use crate::{
    consumer::{ConsumerError, Delivery},
    repository::{CommittedReceipt, EffectFuture, InboxError, InboxRepository, QuarantineReceipt},
};
use r_suite_messaging::retry::{DeliveryAttempt, FailureKind};
use sqlx::{PgConnection, PgPool};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessError {
    Inbox(InboxError),
    ReceiptMismatch,
    Ack(ConsumerError),
}

/// Owns the exact received delivery and its committed receipt. Dropping
/// this value deliberately leaves delivery unacknowledged.
#[must_use]
pub struct PendingAck {
    delivery: Delivery,
    receipt: CommittedReceipt,
}

impl fmt::Debug for PendingAck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAck").finish_non_exhaustive()
    }
}

impl PendingAck {
    pub fn receipt(&self) -> &CommittedReceipt {
        &self.receipt
    }

    pub async fn acknowledge(self) -> Result<(), ProcessError> {
        self.delivery.acknowledge().await.map_err(ProcessError::Ack)
    }
}

/// The durable in this candidate is fixed to IDENTITY; the consumer name
/// is therefore fixed as well. A trusted DB-only handler owns no ACK target.
pub async fn commit_delivery<F>(
    repo: &InboxRepository,
    pool: &PgPool,
    delivery: Delivery,
    handler: F,
) -> Result<PendingAck, ProcessError>
where
    F: for<'a> FnOnce(&'a mut PgConnection) -> EffectFuture<'a> + Send,
{
    if repo.consumer() != "identity" {
        return Err(ProcessError::ReceiptMismatch);
    }
    let event = delivery.envelope();
    let receipt = repo.process(pool, &event.subject(), &event.encode(), handler)
        .await.map_err(ProcessError::Inbox)?;
    if receipt.scope() != event.scope()
        || receipt.event_id() != event.id()
        || receipt.consumer() != "identity"
    {
        return Err(ProcessError::ReceiptMismatch);
    }
    Ok(PendingAck { delivery, receipt })
}


/// Owns the actual broker delivery and its committed quarantine evidence.
/// Drop leaves the message unacknowledged, exactly like PendingAck.
#[must_use]
pub struct PendingQuarantineAck {
    delivery: Delivery,
    receipt: QuarantineReceipt,
}

impl fmt::Debug for PendingQuarantineAck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingQuarantineAck").finish_non_exhaustive()
    }
}

impl PendingQuarantineAck {
    pub fn receipt(&self) -> &QuarantineReceipt {
        &self.receipt
    }

    /// Ordinary confirmed +ACK after durable quarantine, not broker TERM.
    pub async fn acknowledge(self) -> Result<(), ProcessError> {
        self.delivery.acknowledge().await.map_err(ProcessError::Ack)
    }
}

/// The trusted caller classifies the failure; attempt and sequence are
/// derived only from the actual scoped broker delivery, never its payload.
pub async fn quarantine_delivery(
    repo: &InboxRepository,
    pool: &PgPool,
    delivery: Delivery,
    failure: FailureKind,
) -> Result<PendingQuarantineAck, ProcessError> {
    if repo.consumer() != "identity" {
        return Err(ProcessError::ReceiptMismatch);
    }
    let attempt = DeliveryAttempt::new(delivery.delivery_count())
        .map_err(|_| ProcessError::Inbox(InboxError::InvalidTerminalDecision))?;
    let sequence = delivery.stream_sequence();
    let event = delivery.envelope();
    let receipt = repo.quarantine(pool, &event.subject(), &event.encode(), sequence, attempt, failure)
        .await.map_err(ProcessError::Inbox)?;
    if receipt.scope() != event.scope()
        || receipt.event_id() != event.id()
        || receipt.consumer() != "identity"
        || receipt.stream_sequence() != sequence
    {
        return Err(ProcessError::ReceiptMismatch);
    }
    Ok(PendingQuarantineAck { delivery, receipt })
}
