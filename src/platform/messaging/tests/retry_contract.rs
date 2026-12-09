use r_suite_messaging::retry::{
    DeliveryAttempt, FailureAction, FailureKind, QuarantineReason, RetryError,
};

#[test]
fn retry_budget_matches_durable_and_is_bounded() {
    for invalid in [0, 6, u64::MAX] {
        assert_eq!(
            DeliveryAttempt::new(invalid),
            Err(RetryError::InvalidAttempt)
        );
    }
    for (number, delay) in [(1, 1), (2, 2), (3, 4), (4, 8)] {
        let attempt = DeliveryAttempt::new(number).unwrap();
        assert_eq!(attempt.number(), number);
        assert_eq!(
            attempt.on_failure(FailureKind::Transient),
            FailureAction::RetryAfter { seconds: delay }
        );
        assert_eq!(
            attempt.on_failure(FailureKind::CommitUncertain),
            FailureAction::RetryAfter { seconds: delay }
        );
    }
    let final_attempt = DeliveryAttempt::new(5).unwrap();
    assert_eq!(
        final_attempt.on_failure(FailureKind::Transient),
        FailureAction::Quarantine(QuarantineReason::Exhausted)
    );
    assert_eq!(
        final_attempt.on_failure(FailureKind::CommitUncertain),
        FailureAction::ReconcileCommit
    );
}

#[test]
fn permanent_failures_require_durable_quarantine_not_ack() {
    for number in 1..=5 {
        let attempt = DeliveryAttempt::new(number).unwrap();
        assert_eq!(
            attempt.on_failure(FailureKind::Permanent),
            FailureAction::Quarantine(QuarantineReason::Permanent)
        );
    }
}
