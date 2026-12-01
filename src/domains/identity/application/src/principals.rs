//! Identity use cases and ports; the actor is a trusted internal identity.

use r_i_domain::{
    principals::{IdentityError, Principal, PrincipalId},
    OrganizationId,
};
use std::future::Future;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityRepositoryError {
    Domain(IdentityError),
    DuplicateId,
    DuplicateHandle,
    NotEligible,
    Unavailable,
    CorruptData,
}

/// Internal control-plane contract. Authorization is a prerequisite at
/// the caller, not established by passing a principal or actor ID.
pub trait IdentityRepository: Send + Sync {
    fn insert<'a>(
        &'a self,
        principal: &'a Principal,
        actor: PrincipalId,
    ) -> impl Future<Output = Result<(), IdentityRepositoryError>> + Send + 'a;
    fn get(
        &self,
        id: PrincipalId,
    ) -> impl Future<Output = Result<Option<Principal>, IdentityRepositoryError>> + Send + '_;
    fn add_membership(
        &self,
        id: PrincipalId,
        org: OrganizationId,
        actor: PrincipalId,
    ) -> impl Future<Output = Result<bool, IdentityRepositoryError>> + Send + '_;
    fn disable_membership(
        &self,
        id: PrincipalId,
        org: OrganizationId,
        actor: PrincipalId,
    ) -> impl Future<Output = Result<bool, IdentityRepositoryError>> + Send + '_;
    fn disable_principal(
        &self,
        id: PrincipalId,
        actor: PrincipalId,
    ) -> impl Future<Output = Result<bool, IdentityRepositoryError>> + Send + '_;
    fn can_select(
        &self,
        id: PrincipalId,
        org: OrganizationId,
    ) -> impl Future<Output = Result<bool, IdentityRepositoryError>> + Send + '_;
    fn organizations(
        &self,
        id: PrincipalId,
    ) -> impl Future<Output = Result<Vec<OrganizationId>, IdentityRepositoryError>> + Send + '_;
}

pub async fn create_principal<R: IdentityRepository>(
    repository: &R,
    id: PrincipalId,
    handle: &str,
    name: &str,
    actor: PrincipalId,
) -> Result<Principal, IdentityRepositoryError> {
    let principal = Principal::create(id, handle, name).map_err(IdentityRepositoryError::Domain)?;
    repository.insert(&principal, actor).await?;
    Ok(principal)
}
