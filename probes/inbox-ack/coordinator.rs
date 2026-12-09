//! Candidate-only commit-before-ACK coordinator. No implicit acknowledgement.
use crate::{
    consumer::{ConsumerError, Delivery},
    repository::{CommittedReceipt, EffectFuture, InboxError, InboxRepository},
};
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
