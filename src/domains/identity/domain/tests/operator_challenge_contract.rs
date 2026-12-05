use r_i_domain::{
    operator::{
        ChallengeBinding, ChallengeError, IssuanceKind, OperatorChallenge, OperatorCommand,
        OperatorEnrollment, OperatorId, OperatorRole,
    },
    principals::PrincipalId,
};

fn operator(byte: u8) -> OperatorId {
    OperatorId::from_bytes([byte; 16]).unwrap()
}

fn principal(byte: u8) -> PrincipalId {
    PrincipalId::from_bytes([byte; 16]).unwrap()
}

fn binding(command: OperatorCommand, role: OperatorRole) -> ChallengeBinding {
    ChallengeBinding {
        nonce: [7; 32],
        operator: operator(1),
        credential_generation: 3,
        role,
        command,
    }
}

fn enrollment(role: OperatorRole) -> OperatorEnrollment {
    OperatorEnrollment {
        operator: operator(1),
        credential_generation: 3,
        role,
        enabled: true,
    }
}

fn issue() -> OperatorCommand {
    OperatorCommand::Issue {
        principal: principal(8),
        approval_id: 42,
        ttl_seconds: 600,
        kind: IssuanceKind::Issue,
        destination_commitment: [9; 32],
    }
}

#[test]
fn exact_binding_and_current_enrollment_are_required() {
    let expected = binding(issue(), OperatorRole::Issuer);
    let current = enrollment(OperatorRole::Issuer);
    let mut challenge = OperatorChallenge::new(expected, 100, 160).unwrap();
    let mut wrong = expected;
    wrong.nonce = [8; 32];
    assert_eq!(
        challenge.consume(&wrong, &current, Some(operator(2)), 110),
        Err(ChallengeError::Denied)
    );
    for command in [
        OperatorCommand::Issue {
            principal: principal(9),
            approval_id: 42,
            ttl_seconds: 600,
            kind: IssuanceKind::Issue,
            destination_commitment: [9; 32],
        },
        OperatorCommand::Issue {
            principal: principal(8),
            approval_id: 43,
            ttl_seconds: 600,
            kind: IssuanceKind::Issue,
            destination_commitment: [9; 32],
        },
        OperatorCommand::Issue {
            principal: principal(8),
            approval_id: 42,
            ttl_seconds: 601,
            kind: IssuanceKind::Issue,
            destination_commitment: [9; 32],
        },
        OperatorCommand::Issue {
            principal: principal(8),
            approval_id: 42,
            ttl_seconds: 600,
            kind: IssuanceKind::Rotate,
            destination_commitment: [9; 32],
        },
        OperatorCommand::Issue {
            principal: principal(8),
            approval_id: 42,
            ttl_seconds: 600,
            kind: IssuanceKind::Issue,
            destination_commitment: [10; 32],
        },
    ] {
        wrong = expected;
        wrong.command = command;
        assert_eq!(
            challenge.consume(&wrong, &current, Some(operator(2)), 110),
            Err(ChallengeError::Denied)
        );
    }
    for wrong in [
        OperatorEnrollment {
            enabled: false,
            ..current
        },
        OperatorEnrollment {
            credential_generation: 4,
            ..current
        },
        OperatorEnrollment {
            operator: operator(2),
            ..current
        },
        OperatorEnrollment {
            role: OperatorRole::Grantor,
            ..current
        },
    ] {
        assert_eq!(
            challenge.consume(&expected, &wrong, Some(operator(2)), 110),
            Err(ChallengeError::Denied)
        );
    }
    for approver in [None, Some(operator(1))] {
        assert_eq!(
            challenge.consume(&expected, &current, approver, 110),
            Err(ChallengeError::Denied)
        );
    }
    assert_eq!(
        challenge.consume(&expected, &current, Some(operator(2)), 110),
        Ok(())
    );
    assert_eq!(
        challenge.consume(&expected, &current, Some(operator(2)), 111),
        Err(ChallengeError::Consumed)
    );
}

#[test]
fn freshness_and_role_constraints_fail_closed() {
    let expected = binding(issue(), OperatorRole::Issuer);
    let current = enrollment(OperatorRole::Issuer);
    for (start, end) in [(100, 100), (100, 401), (101, 100)] {
        assert!(matches!(
            OperatorChallenge::new(expected, start, end),
            Err(ChallengeError::InvalidLifetime)
        ));
    }
    let mut challenge = OperatorChallenge::new(expected, 100, 400).unwrap();
    assert_eq!(
        challenge.consume(&expected, &current, Some(operator(2)), 99),
        Err(ChallengeError::Denied)
    );
    assert_eq!(
        challenge.consume(&expected, &current, Some(operator(2)), 400),
        Err(ChallengeError::Expired)
    );
    assert!(matches!(
        OperatorChallenge::new(binding(issue(), OperatorRole::Grantor), 100, 160),
        Err(ChallengeError::InvalidBinding)
    ));
    let grant = binding(
        OperatorCommand::Grant {
            principal: principal(8),
        },
        OperatorRole::Grantor,
    );
    let mut challenge = OperatorChallenge::new(grant, 100, 160).unwrap();
    assert_eq!(
        challenge.consume(&grant, &enrollment(OperatorRole::Grantor), None, 159),
        Ok(())
    );
}

#[test]
fn invalid_scopes_cannot_create_challenges() {
    assert!(OperatorId::from_bytes([0; 16]).is_err());
    let expected = binding(issue(), OperatorRole::Issuer);
    for invalid in [
        ChallengeBinding {
            nonce: [0; 32],
            ..expected
        },
        ChallengeBinding {
            credential_generation: 0,
            ..expected
        },
        ChallengeBinding {
            command: OperatorCommand::Issue {
                principal: principal(8),
                approval_id: 0,
                ttl_seconds: 600,
                kind: IssuanceKind::Issue,
                destination_commitment: [9; 32],
            },
            ..expected
        },
        ChallengeBinding {
            command: OperatorCommand::Issue {
                principal: principal(8),
                approval_id: 42,
                ttl_seconds: 901,
                kind: IssuanceKind::Issue,
                destination_commitment: [9; 32],
            },
            ..expected
        },
        ChallengeBinding {
            command: OperatorCommand::Issue {
                principal: principal(8),
                approval_id: 42,
                ttl_seconds: 600,
                kind: IssuanceKind::Issue,
                destination_commitment: [0; 32],
            },
            ..expected
        },
    ] {
        assert!(matches!(
            OperatorChallenge::new(invalid, 100, 160),
            Err(ChallengeError::InvalidBinding)
        ));
    }
}
