//! Trusted internal organization lifecycle administration port.

use r_i_domain::OrganizationId;
use std::future::Future;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleCommand {
    Activate,
    Suspend,
    Archive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleAdminError {
    Denied,
    NotFound,
    InvalidTransition,
    Unavailable,
}

/// The implementation must authenticate the internal session, authorize the
/// actor and atomically persist the transition and its audit. Never accept a
/// caller-supplied actor identity.
pub trait LifecycleAdministration: Send + Sync {
    fn change_lifecycle<'a>(
        &'a self,
        token: &'a str,
        organization: OrganizationId,
        command: LifecycleCommand,
    ) -> impl Future<Output = Result<bool, LifecycleAdminError>> + Send + 'a;
}
