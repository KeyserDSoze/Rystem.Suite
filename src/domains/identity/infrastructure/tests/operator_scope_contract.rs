use r_i_domain::{
    operator::{
        ChallengeBinding, ChallengeError, IssuanceKind, OperatorChallenge, OperatorCommand,
        OperatorEnrollment, OperatorId, OperatorRole,
    },
    principals::PrincipalId,
};
use r_i_infrastructure::operator_scope::{prepare_operator_scope, scope_commitment, ScopeError};

fn principal() -> PrincipalId {
    PrincipalId::from_bytes([8; 16]).unwrap()
}

fn command() -> OperatorCommand {
    OperatorCommand::Issue {
        principal: principal(),
        approval_id: 42,
        ttl_seconds: 600,
        kind: IssuanceKind::Issue,
        destination_commitment: [9; 32],
    }
}

fn enrollment() -> OperatorEnrollment {
    OperatorEnrollment {
        operator: OperatorId::from_bytes([1; 16]).unwrap(),
        credential_generation: 3,
        role: OperatorRole::Issuer,
        enabled: true,
    }
}

fn binding() -> ChallengeBinding {
    ChallengeBinding {
        nonce: [7; 32],
        operator: enrollment().operator,
        credential_generation: 3,
        role: OperatorRole::Issuer,
        command: command(),
    }
}

fn commitment(binding: ChallengeBinding, issued: u64, expires: u64) -> [u8; 32] {
    scope_commitment(
        &OperatorChallenge::new(binding, issued, expires).unwrap(),
        &[11; 32],
    )
    .unwrap()
}

#[test]
fn canonical_scope_has_stable_vector_and_deployment_separation() {
    let binding = binding();
    let challenge = OperatorChallenge::new(binding, 100, 160).unwrap();
    let expected = [
        0x66, 0x28, 0xc5, 0x19, 0x5c, 0x45, 0xce, 0xfb, 0x30, 0x6c, 0xf8, 0x99, 0xc8, 0x16, 0x3d,
        0xf0, 0x06, 0x2b, 0x28, 0xe0, 0x79, 0x60, 0xe3, 0xaf, 0xe3, 0x7b, 0x1a, 0x30, 0x79, 0x51,
        0x8b, 0x31,
    ];
    assert_eq!(commitment(binding, 100, 160), expected);
    assert_ne!(scope_commitment(&challenge, &[12; 32]).unwrap(), expected);
    assert_eq!(
        scope_commitment(&challenge, &[0; 32]),
        Err(ChallengeError::InvalidBinding)
    );
    assert_ne!(commitment(binding, 101, 160), expected);
    assert_ne!(commitment(binding, 100, 161), expected);
    for changed in [
        ChallengeBinding {
            nonce: [8; 32],
            ..binding
        },
        ChallengeBinding {
            operator: OperatorId::from_bytes([2; 16]).unwrap(),
            ..binding
        },
        ChallengeBinding {
            credential_generation: 4,
            ..binding
        },
    ] {
        assert_ne!(commitment(changed, 100, 160), expected);
    }
    for command in [
        OperatorCommand::Issue {
            principal: PrincipalId::from_bytes([9; 16]).unwrap(),
            approval_id: 42,
            ttl_seconds: 600,
            kind: IssuanceKind::Issue,
            destination_commitment: [9; 32],
        },
        OperatorCommand::Issue {
            principal: principal(),
            approval_id: 43,
            ttl_seconds: 600,
            kind: IssuanceKind::Issue,
            destination_commitment: [9; 32],
        },
        OperatorCommand::Issue {
            principal: principal(),
            approval_id: 42,
            ttl_seconds: 601,
            kind: IssuanceKind::Issue,
            destination_commitment: [9; 32],
        },
        OperatorCommand::Issue {
            principal: principal(),
            approval_id: 42,
            ttl_seconds: 600,
            kind: IssuanceKind::Rotate,
            destination_commitment: [9; 32],
        },
        OperatorCommand::Issue {
            principal: principal(),
            approval_id: 42,
            ttl_seconds: 600,
            kind: IssuanceKind::Issue,
            destination_commitment: [10; 32],
        },
    ] {
        assert_ne!(
            commitment(ChallengeBinding { command, ..binding }, 100, 160),
            expected
        );
    }
}

#[test]
fn all_command_variants_have_distinct_scope_commitments() {
    use std::collections::HashSet;
    let principal = principal();
    let commands = [
        OperatorCommand::Grant { principal },
        OperatorCommand::RemoveGrant { principal },
        OperatorCommand::Approve {
            principal,
            ttl_seconds: 60,
            kind: IssuanceKind::Issue,
        },
        OperatorCommand::Approve {
            principal,
            ttl_seconds: 60,
            kind: IssuanceKind::Rotate,
        },
        OperatorCommand::CancelApproval {
            principal,
            approval_id: 42,
        },
        OperatorCommand::ListApprovals {
            principal,
            after: 42,
            limit: 1,
        },
        OperatorCommand::ListApprovals {
            principal,
            after: 43,
            limit: 1,
        },
        OperatorCommand::ListApprovals {
            principal,
            after: 42,
            limit: 2,
        },
        command(),
        OperatorCommand::RevokeSession {
            principal,
            session_id: [8; 16],
        },
        OperatorCommand::RevokeSession {
            principal,
            session_id: [9; 16],
        },
        OperatorCommand::RevokeApprovalSession {
            principal,
            approval_id: 42,
        },
    ];
    let mut seen = HashSet::new();
    for command in commands {
        assert!(seen.insert(commitment(
            ChallengeBinding {
                role: command.required_role(),
                command,
                ..binding()
            },
            100,
            160
        )));
    }
}

#[test]
fn prepare_scope_uses_fresh_random_nonce_and_current_policy() {
    let current = enrollment();
    let first = prepare_operator_scope(&current, command(), &[11; 32], 100, 60).unwrap();
    let second = prepare_operator_scope(&current, command(), &[11; 32], 100, 60).unwrap();
    assert_ne!(first.binding().nonce, [0; 32]);
    assert_ne!(first.binding().nonce, second.binding().nonce);
    assert_ne!(first.commitment(), second.commitment());
    assert_eq!(first.binding().operator, current.operator);
    assert_eq!(
        first.binding().credential_generation,
        current.credential_generation
    );
    assert_eq!(first.binding().command, command());
    assert_eq!(first.commitment(), commitment(*first.binding(), 100, 160));
    for (current, deployment, now, ttl) in [
        (
            OperatorEnrollment {
                enabled: false,
                ..current
            },
            [11; 32],
            100,
            60,
        ),
        (
            OperatorEnrollment {
                role: OperatorRole::Grantor,
                ..current
            },
            [11; 32],
            100,
            60,
        ),
        (
            OperatorEnrollment {
                credential_generation: 0,
                ..current
            },
            [11; 32],
            100,
            60,
        ),
        (current, [0; 32], 100, 60),
        (current, [11; 32], 100, 0),
        (current, [11; 32], 100, 301),
        (current, [11; 32], u64::MAX, 1),
    ] {
        assert!(matches!(
            prepare_operator_scope(&current, command(), &deployment, now, ttl),
            Err(ScopeError::Policy(_))
        ));
    }
}
