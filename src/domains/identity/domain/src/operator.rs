//! Pure operator challenge policy. This is not an authenticator.
//! Infrastructure must verify cryptographic evidence, load trusted enrollment
//! and approval attribution, and persist consumption atomically with execution.
//! Never construct trusted inputs from unverified CLI or HTTP fields.

use crate::principals::PrincipalId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperatorId([u8; 16]);

impl OperatorId {
    /// Stable independently enrolled human identity, not a credential ID.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, ChallengeError> {
        if bytes == [0; 16] {
            return Err(ChallengeError::InvalidBinding);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl std::fmt::Display for OperatorId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorRole {
    Grantor,
    Issuer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceKind {
    Issue,
    Rotate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorCommand {
    Grant {
        principal: PrincipalId,
    },
    RemoveGrant {
        principal: PrincipalId,
    },
    Approve {
        principal: PrincipalId,
        ttl_seconds: u32,
        kind: IssuanceKind,
    },
    CancelApproval {
        principal: PrincipalId,
        approval_id: i64,
    },
    ListApprovals {
        principal: PrincipalId,
        after: i64,
        limit: u32,
    },
    Issue {
        principal: PrincipalId,
        approval_id: i64,
        ttl_seconds: u32,
        kind: IssuanceKind,
        /// Commitment to the destination selected by the trusted service.
        destination_commitment: [u8; 32],
    },
    RevokeSession {
        principal: PrincipalId,
        session_id: [u8; 16],
    },
    RevokeApprovalSession {
        principal: PrincipalId,
        approval_id: i64,
    },
}

impl OperatorCommand {
    pub fn required_role(&self) -> OperatorRole {
        match self {
            Self::Grant { .. }
            | Self::RemoveGrant { .. }
            | Self::Approve { .. }
            | Self::CancelApproval { .. }
            | Self::ListApprovals { .. } => OperatorRole::Grantor,
            Self::Issue { .. }
            | Self::RevokeSession { .. }
            | Self::RevokeApprovalSession { .. } => OperatorRole::Issuer,
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::Grant { .. } | Self::RemoveGrant { .. } => true,
            Self::Approve { ttl_seconds, .. } => (60..=900).contains(ttl_seconds),
            Self::CancelApproval { approval_id, .. }
            | Self::RevokeApprovalSession { approval_id, .. } => *approval_id > 0,
            Self::ListApprovals { after, limit, .. } => *after >= 0 && (1..=100).contains(limit),
            Self::Issue {
                approval_id,
                ttl_seconds,
                destination_commitment,
                ..
            } => {
                *approval_id > 0
                    && (60..=900).contains(ttl_seconds)
                    && *destination_commitment != [0; 32]
            }
            Self::RevokeSession { session_id, .. } => *session_id != [0; 16],
        }
    }
}

/// Data bound to the cryptographic challenge by a future trusted verifier.
/// Constructing this value does not verify a factor or authenticate an operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeBinding {
    pub nonce: [u8; 32],
    pub operator: OperatorId,
    pub credential_generation: u64,
    pub role: OperatorRole,
    pub command: OperatorCommand,
}

/// Trusted current enrollment snapshot, loaded by the application boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorEnrollment {
    pub operator: OperatorId,
    pub credential_generation: u64,
    pub role: OperatorRole,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeError {
    InvalidBinding,
    InvalidLifetime,
    Denied,
    Expired,
    Consumed,
}

/// One-time domain state, not a durable replay store or a cryptographic proof.
/// The trusted application must use a secure random nonce and trusted clock.
/// Do not issue a privileged operation solely because this object accepts input.
#[derive(Debug)]
pub struct OperatorChallenge {
    binding: ChallengeBinding,
    issued_at: u64,
    expires_at: u64,
    consumed: bool,
}

impl OperatorChallenge {
    pub fn new(
        binding: ChallengeBinding,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, ChallengeError> {
        if binding.nonce == [0; 32]
            || binding.credential_generation == 0
            || binding.role != binding.command.required_role()
            || !binding.command.valid()
        {
            return Err(ChallengeError::InvalidBinding);
        }
        if !matches!(expires_at.checked_sub(issued_at), Some(1..=300)) {
            return Err(ChallengeError::InvalidLifetime);
        }
        Ok(Self {
            binding,
            issued_at,
            expires_at,
            consumed: false,
        })
    }

    /// Check already cryptographically verified evidence against trusted state.
    /// For issue/rotate, approver must come from the exact persisted approval,
    /// not a caller-supplied identity. Durable consumption is a separate port.
    pub fn consume(
        &mut self,
        verified_binding: &ChallengeBinding,
        current: &OperatorEnrollment,
        approver: Option<OperatorId>,
        now: u64,
    ) -> Result<(), ChallengeError> {
        if self.consumed {
            return Err(ChallengeError::Consumed);
        }
        if now >= self.expires_at {
            return Err(ChallengeError::Expired);
        }
        if now < self.issued_at
            || *verified_binding != self.binding
            || !current.enabled
            || current.operator != self.binding.operator
            || current.credential_generation != self.binding.credential_generation
            || current.role != self.binding.role
        {
            return Err(ChallengeError::Denied);
        }
        if matches!(self.binding.command, OperatorCommand::Issue { .. })
            && !matches!(approver, Some(id) if id != self.binding.operator)
        {
            return Err(ChallengeError::Denied);
        }
        self.consumed = true;
        Ok(())
    }
}
