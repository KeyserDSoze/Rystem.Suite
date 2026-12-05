//! Trusted enrollment persistence port; not a public enrollment or authentication API.
use r_i_domain::operator::{OperatorEnrollment, OperatorId, OperatorRole};
use std::future::Future;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentError {
    InvalidInput,
    Conflict,
    Denied,
    Unavailable,
}

/// Opaque bounded public credential material. The future authenticator must
/// validate its format, authenticity, RP binding and enrollment provenance.
pub struct CurrentOperatorCredential {
    pub enrollment: OperatorEnrollment,
    pub public_material: Vec<u8>,
}

/// Owner-only staging operations. Registration and rotation require independent
/// verification of the human and credential outside this storage port.
pub trait OperatorRegistry: Send + Sync {
    fn register<'a>(
        &'a self,
        operator: OperatorId,
        role: OperatorRole,
        credential_id: &'a [u8],
        public_material: &'a [u8],
    ) -> impl Future<Output = Result<(), EnrollmentError>> + Send + 'a;

    fn rotate<'a>(
        &'a self,
        operator: OperatorId,
        expected_generation: u64,
        credential_id: &'a [u8],
        public_material: &'a [u8],
    ) -> impl Future<Output = Result<u64, EnrollmentError>> + Send + 'a;

    fn disable(
        &self,
        operator: OperatorId,
        expected_generation: u64,
    ) -> impl Future<Output = Result<bool, EnrollmentError>> + Send + '_;

    fn find_current<'a>(
        &'a self,
        credential_id: &'a [u8],
    ) -> impl Future<Output = Result<Option<CurrentOperatorCredential>, EnrollmentError>> + Send + 'a;
}
