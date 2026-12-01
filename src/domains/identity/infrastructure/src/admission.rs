//! Request-facing identity facade. Internal auth/recovery primitives must
//! not be wired directly to external handlers. No HTTP transport here.

use crate::{
    authentication::{
        token_digest, AuthError, AuthService, IssuedSession, PasswordEngine, SessionAudience,
    },
    recovery::{ChallengeLifetime, IssuedChallenge, RecoveryError, RecoveryService},
};
use r_i_domain::{
    invitations::RecipientEmail,
    principals::{LoginHandle, PrincipalId},
};
use r_suite_cache::{Decision, Operation, RateLimiter, RatePolicy};
use r_suite_postgres::CatalogPool;
use std::{
    fmt::Write,
    net::{IpAddr, Ipv6Addr, SocketAddr},
};

/// Derive from the transport peer, never a request parameter or untrusted
/// Forwarded/X-Forwarded-For header. Trusted proxy resolution is separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedSource(IpAddr);

impl TrustedSource {
    pub fn direct_peer(peer: SocketAddr) -> Self {
        let ip = match peer.ip().to_canonical() {
            IpAddr::V4(ip) => IpAddr::V4(ip),
            IpAddr::V6(ip) => {
                let mut octets = ip.octets();
                octets[8..].fill(0);
                IpAddr::V6(Ipv6Addr::from(octets))
            }
        };
        Self(ip)
    }
}

/// Policies are set by the composition root, never by request callers.
#[derive(Clone, Copy)]
pub struct AdmissionPolicies {
    login: RatePolicy,
    reset_request: RatePolicy,
    verify_recipient: RatePolicy,
    verify_account: RatePolicy,
    verify_complete: RatePolicy,
    reset_complete: RatePolicy,
}

impl AdmissionPolicies {
    pub fn new(
        login: RatePolicy,
        reset_request: RatePolicy,
        verify_recipient: RatePolicy,
        verify_account: RatePolicy,
        verify_complete: RatePolicy,
        reset_complete: RatePolicy,
    ) -> Self {
        Self {
            login,
            reset_request,
            verify_recipient,
            verify_account,
            verify_complete,
            reset_complete,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionError {
    Throttled { retry_after_ms: u64 },
    Unavailable,
    Auth(AuthError),
    Recovery(RecoveryError),
}

/// Keep one shared PasswordEngine and limiter per process. All replicas
/// must share Valkey, HMAC key and the same configured policies.
pub struct GuardedIdentity {
    auth: AuthService,
    recovery: RecoveryService,
    limiter: RateLimiter,
    policies: AdmissionPolicies,
}

impl GuardedIdentity {
    pub fn new(
        catalog: &CatalogPool,
        passwords: PasswordEngine,
        limiter: RateLimiter,
        policies: AdmissionPolicies,
    ) -> Self {
        Self {
            auth: AuthService::new(catalog, passwords.clone()),
            recovery: RecoveryService::new(catalog, passwords),
            limiter,
            policies,
        }
    }

    pub async fn login(
        &self,
        source: TrustedSource,
        handle: &str,
        password: &str,
        ttl_seconds: u32,
    ) -> Result<IssuedSession, AdmissionError> {
        self.login_for(
            source,
            handle,
            password,
            ttl_seconds,
            SessionAudience::Internal,
        )
        .await
    }

    pub async fn login_for(
        &self,
        source: TrustedSource,
        handle: &str,
        password: &str,
        ttl_seconds: u32,
        audience: SessionAudience,
    ) -> Result<IssuedSession, AdmissionError> {
        let subject = account_subject(handle);
        self.admit(Operation::Login, source, &subject, self.policies.login)
            .await?;
        self.auth
            .login_for(handle, password, ttl_seconds, audience)
            .await
            .map_err(AdmissionError::Auth)
    }

    /// The optional result is for trusted delivery ONLY. Future HTTP must
    /// return the same generic response for known and unknown accounts.
    pub async fn request_reset(
        &self,
        source: TrustedSource,
        handle: &str,
        ttl: ChallengeLifetime,
    ) -> Result<Option<IssuedChallenge>, AdmissionError> {
        let subject = account_subject(handle);
        self.admit(
            Operation::Recovery,
            source,
            &subject,
            self.policies.reset_request,
        )
        .await?;
        self.recovery
            .request_reset(handle, ttl)
            .await
            .map_err(AdmissionError::Recovery)
    }

    /// Gate recipient/source/global before looking up the session, then
    /// gate the authenticated principal across all email addresses.
    pub async fn request_verification(
        &self,
        source: TrustedSource,
        session: &str,
        email: &RecipientEmail,
        ttl: ChallengeLifetime,
    ) -> Result<IssuedChallenge, AdmissionError> {
        self.admit(
            Operation::Verification,
            source,
            email.as_str(),
            self.policies.verify_recipient,
        )
        .await?;
        let principal = self
            .auth
            .authenticate(session)
            .await
            .map_err(AdmissionError::Auth)?;
        self.admit(
            Operation::VerificationAccount,
            source,
            &principal.to_string(),
            self.policies.verify_account,
        )
        .await?;
        self.recovery
            .request_verification(session, email, ttl)
            .await
            .map_err(AdmissionError::Recovery)
    }

    pub async fn verify_email(
        &self,
        source: TrustedSource,
        session: &str,
        token: &str,
    ) -> Result<(), AdmissionError> {
        self.admit(
            Operation::VerificationComplete,
            source,
            &proof_subject(token),
            self.policies.verify_complete,
        )
        .await?;
        self.recovery
            .verify_email(session, token)
            .await
            .map_err(AdmissionError::Recovery)
    }

    pub async fn reset_password(
        &self,
        source: TrustedSource,
        token: &str,
        password: &str,
    ) -> Result<(), AdmissionError> {
        self.admit(
            Operation::RecoveryComplete,
            source,
            &proof_subject(token),
            self.policies.reset_complete,
        )
        .await?;
        self.recovery
            .reset_password(token, password)
            .await
            .map_err(AdmissionError::Recovery)
    }

    pub async fn authenticate(&self, token: &str) -> Result<PrincipalId, AdmissionError> {
        self.auth
            .authenticate(token)
            .await
            .map_err(AdmissionError::Auth)
    }

    pub async fn logout(&self, token: &str) -> Result<bool, AdmissionError> {
        self.auth.logout(token).await.map_err(AdmissionError::Auth)
    }

    pub async fn authenticate_for(
        &self,
        token: &str,
        audience: SessionAudience,
    ) -> Result<PrincipalId, AdmissionError> {
        self.auth
            .authenticate_for(token, audience)
            .await
            .map_err(AdmissionError::Auth)
    }

    pub async fn logout_for(
        &self,
        token: &str,
        audience: SessionAudience,
    ) -> Result<bool, AdmissionError> {
        self.auth
            .logout_for(token, audience)
            .await
            .map_err(AdmissionError::Auth)
    }

    async fn admit(
        &self,
        operation: Operation,
        source: TrustedSource,
        subject: &str,
        policy: RatePolicy,
    ) -> Result<(), AdmissionError> {
        match self
            .limiter
            .admit(operation, source.0, subject, policy)
            .await
        {
            Ok(Decision::Allowed) => Ok(()),
            Ok(Decision::Denied { retry_after_ms }) => {
                Err(AdmissionError::Throttled { retry_after_ms })
            }
            Err(_) => Err(AdmissionError::Unavailable),
        }
    }
}

fn account_subject(handle: &str) -> String {
    // Invalid syntax shares one reserved bucket, avoiding arbitrary keys.
    LoginHandle::parse(handle).map_or_else(|_| "!invalid".to_owned(), |h| h.as_str().to_owned())
}

fn proof_subject(token: &str) -> String {
    // Never pass a raw bearer token to the limiter. Use the canonical
    // digest, then the limiter HMAC-pseudonymizes it again.
    let Ok(digest) = token_digest(token) else {
        return "!invalid".to_owned();
    };
    let mut hex = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(&mut hex, "{byte:02x}").expect("writing to String cannot fail");
    }
    hex
}
