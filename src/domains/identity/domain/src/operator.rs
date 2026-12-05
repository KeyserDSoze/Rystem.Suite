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

    /// Version 1 command tags and fixed-width fields. Never reuse a tag for
    /// another semantic operation; introduce a new scope version if needed.
    fn encode_scope(&self, out: &mut Vec<u8>) {
        let (tag, principal) = match *self {
            Self::Grant { principal } => (1, principal),
            Self::RemoveGrant { principal } => (2, principal),
            Self::Approve { principal, .. } => (3, principal),
            Self::CancelApproval { principal, .. } => (4, principal),
            Self::ListApprovals { principal, .. } => (5, principal),
            Self::Issue { principal, .. } => (6, principal),
            Self::RevokeSession { principal, .. } => (7, principal),
            Self::RevokeApprovalSession { principal, .. } => (8, principal),
        };
        out.push(tag);
        out.extend_from_slice(principal.as_bytes());
        match *self {
            Self::Grant { .. } | Self::RemoveGrant { .. } => {}
            Self::Approve {
                ttl_seconds, kind, ..
            } => {
                out.extend_from_slice(&ttl_seconds.to_be_bytes());
                out.push(kind_tag(kind));
            }
            Self::CancelApproval { approval_id, .. }
            | Self::RevokeApprovalSession { approval_id, .. } => {
                out.extend_from_slice(&approval_id.to_be_bytes());
            }
            Self::ListApprovals { after, limit, .. } => {
                out.extend_from_slice(&after.to_be_bytes());
                out.extend_from_slice(&limit.to_be_bytes());
            }
            Self::Issue {
                approval_id,
                ttl_seconds,
                kind,
                destination_commitment,
                ..
            } => {
                out.extend_from_slice(&approval_id.to_be_bytes());
                out.extend_from_slice(&ttl_seconds.to_be_bytes());
                out.push(kind_tag(kind));
                out.extend_from_slice(&destination_commitment);
            }
            Self::RevokeSession { session_id, .. } => {
                out.extend_from_slice(&session_id);
            }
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

fn kind_tag(kind: IssuanceKind) -> u8 {
    match kind {
        IssuanceKind::Issue => 1,
        IssuanceKind::Rotate => 2,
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

    pub fn binding(&self) -> &ChallengeBinding {
        &self.binding
    }

    pub fn time_window(&self) -> (u64, u64) {
        (self.issued_at, self.expires_at)
    }

    /// Canonical server-side scope encoding, not an authenticator challenge.
    /// The deployment ID is a stable nonzero identifier supplied by trusted
    /// configuration. The future verifier must independently enforce RP/origin.
    pub fn canonical_scope(&self, deployment_id: &[u8; 32]) -> Result<Vec<u8>, ChallengeError> {
        if *deployment_id == [0; 32] {
            return Err(ChallengeError::InvalidBinding);
        }
        let mut out = Vec::with_capacity(190);
        out.extend_from_slice(b"rsuite.operator.scope\x00\x01");
        out.extend_from_slice(deployment_id);
        out.extend_from_slice(&self.binding.nonce);
        out.extend_from_slice(self.binding.operator.as_bytes());
        out.extend_from_slice(&self.binding.credential_generation.to_be_bytes());
        out.push(match self.binding.role {
            OperatorRole::Grantor => 1,
            OperatorRole::Issuer => 2,
        });
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        self.binding.command.encode_scope(&mut out);
        Ok(out)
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
