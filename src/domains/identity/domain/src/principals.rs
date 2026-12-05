//! Global human principal and explicit organization membership invariants.

use crate::OrganizationId;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrincipalId([u8; 16]);

impl PrincipalId {
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, IdentityError> {
        if bytes == [0; 16] {
            return Err(IdentityError::InvalidId);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
pub enum IdentityError {
    InvalidId,
    InvalidHandle,
    InvalidName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginHandle(String);

impl LoginHandle {
    /// A global ASCII login handle, not a verified email address.
    /// Case-fold only ASCII; no whitespace stripping or Unicode ambiguity.
    pub fn parse(raw: &str) -> Result<Self, IdentityError> {
        let bytes = raw.as_bytes();
        if !(3..=64).contains(&bytes.len())
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
        {
            return Err(IdentityError::InvalidHandle);
        }
        Ok(Self(raw.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalEvent {
    Created(PrincipalId),
    Disabled(PrincipalId),
}

#[derive(Debug)]
pub struct Principal {
    id: PrincipalId,
    handle: LoginHandle,
    display_name: String,
    status: Status,
    events: Vec<PrincipalEvent>,
}

impl Principal {
    pub fn create(id: PrincipalId, handle: &str, name: &str) -> Result<Self, IdentityError> {
        let name = validate_name(name)?;
        Ok(Self {
            id,
            handle: LoginHandle::parse(handle)?,
            display_name: name.to_owned(),
            status: Status::Active,
            events: vec![PrincipalEvent::Created(id)],
        })
    }

    pub fn restore(
        id: PrincipalId,
        handle: &str,
        name: &str,
        status: Status,
    ) -> Result<Self, IdentityError> {
        let mut principal = Self::create(id, handle, name)?;
        if principal.handle.as_str() != handle {
            return Err(IdentityError::InvalidHandle);
        }
        if principal.display_name != name {
            return Err(IdentityError::InvalidName);
        }
        principal.status = status;
        principal.events.clear();
        Ok(principal)
    }

    pub fn id(&self) -> PrincipalId {
        self.id
    }
    pub fn handle(&self) -> &LoginHandle {
        &self.handle
    }
    pub fn display_name(&self) -> &str {
        &self.display_name
    }
    pub fn status(&self) -> Status {
        self.status
    }

    pub fn disable(&mut self) -> bool {
        if self.status == Status::Disabled {
            return false;
        }
        self.status = Status::Disabled;
        self.events.push(PrincipalEvent::Disabled(self.id));
        true
    }

    pub fn drain_events(&mut self) -> Vec<PrincipalEvent> {
        std::mem::take(&mut self.events)
    }
}

fn validate_name(raw: &str) -> Result<&str, IdentityError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 200 || raw.chars().any(char::is_control) {
        return Err(IdentityError::InvalidName);
    }
    Ok(name)
}

#[derive(Debug)]
pub struct Membership {
    principal: PrincipalId,
    organization: OrganizationId,
    status: Status,
}

impl Membership {
    pub fn create(principal: PrincipalId, organization: OrganizationId) -> Self {
        Self {
            principal,
            organization,
            status: Status::Active,
        }
    }

    pub fn disable(&mut self) -> bool {
        if self.status == Status::Disabled {
            return false;
        }
        self.status = Status::Disabled;
        true
    }

    /// The caller must additionally verify the organization's lifecycle and
    /// any required license, permission and authenticated session.
    pub fn allows(&self, principal: &Principal, organization: OrganizationId) -> bool {
        self.principal == principal.id()
            && self.organization == organization
            && self.status == Status::Active
            && principal.status() == Status::Active
    }
}
