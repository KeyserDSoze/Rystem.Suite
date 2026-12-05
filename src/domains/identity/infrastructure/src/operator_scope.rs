//! Server-side scope preparation, not a WebAuthn verifier.
//! The future authenticator generates its own random WebAuthn challenge and
//! associates its trusted ceremony state with this exact scope.

use r_i_domain::operator::{
    ChallengeBinding, ChallengeError, OperatorChallenge, OperatorCommand, OperatorEnrollment,
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeError {
    Policy(ChallengeError),
    RandomUnavailable,
}

/// Correlation commitment only. Neither this digest nor the scope is
/// authentication evidence; it must never independently authorize a command.
pub fn scope_commitment(
    challenge: &OperatorChallenge,
    deployment_id: &[u8; 32],
) -> Result<[u8; 32], ChallengeError> {
    let bytes = challenge.canonical_scope(deployment_id)?;
    let hash = digest::digest(&digest::SHA256, &bytes);
    let mut result = [0; 32];
    result.copy_from_slice(hash.as_ref());
    Ok(result)
}

pub struct PreparedOperatorScope {
    challenge: OperatorChallenge,
    commitment: [u8; 32],
}

impl PreparedOperatorScope {
    pub fn binding(&self) -> &ChallengeBinding {
        self.challenge.binding()
    }

    pub fn commitment(&self) -> [u8; 32] {
        self.commitment
    }

    pub fn time_window(&self) -> (u64, u64) {
        self.challenge.time_window()
    }

    /// Hand off the domain aggregate to a future durable ceremony store.
    pub fn into_challenge(self) -> OperatorChallenge {
        self.challenge
    }
}

/// The enrollment and clock must come from trusted server state. No caller
/// can establish human identity or user verification by supplying these values.
pub fn prepare_operator_scope(
    current: &OperatorEnrollment,
    command: OperatorCommand,
    deployment_id: &[u8; 32],
    now: u64,
    lifetime_seconds: u64,
) -> Result<PreparedOperatorScope, ScopeError> {
    if !current.enabled || current.role != command.required_role() {
        return Err(ScopeError::Policy(ChallengeError::Denied));
    }
    let expires = now
        .checked_add(lifetime_seconds)
        .ok_or(ScopeError::Policy(ChallengeError::InvalidLifetime))?;
    let mut nonce = [0; 32];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| ScopeError::RandomUnavailable)?;
    let challenge = OperatorChallenge::new(
        ChallengeBinding {
            nonce,
            operator: current.operator,
            credential_generation: current.credential_generation,
            role: current.role,
            command,
        },
        now,
        expires,
    )
    .map_err(ScopeError::Policy)?;
    let commitment = scope_commitment(&challenge, deployment_id).map_err(ScopeError::Policy)?;
    Ok(PreparedOperatorScope {
        challenge,
        commitment,
    })
}
