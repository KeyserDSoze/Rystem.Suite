//! Pure R-I domain. No database, web framework, clock or random generator.

use std::{error::Error, fmt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OrganizationId([u8; 16]);

impl OrganizationId {
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, OrganizationError> {
        if bytes == [0; 16] {
            return Err(OrganizationError::InvalidId);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for OrganizationId {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationSlug(String);

impl OrganizationSlug {
    pub fn parse(raw: &str) -> Result<Self, OrganizationError> {
        let bytes = raw.as_bytes();
        let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if bytes.is_empty()
            || bytes.len() > 63
            || !alphanumeric(bytes[0])
            || !alphanumeric(bytes[bytes.len() - 1])
            || !bytes.iter().all(|&b| alphanumeric(b) || b == b'-')
        {
            return Err(OrganizationError::InvalidSlug);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationName(String);

impl OrganizationName {
    pub fn parse(raw: &str) -> Result<Self, OrganizationError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 200 || raw.chars().any(char::is_control)
        {
            return Err(OrganizationError::InvalidName);
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifecycle {
    Pending,
    Active,
    Suspended,
    Archived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provisioning {
    Pending,
    Running,
    Ready,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrganizationEvent {
    Created {
        id: OrganizationId,
    },
    ProvisioningChanged {
        id: OrganizationId,
        from: Provisioning,
        to: Provisioning,
    },
    LifecycleChanged {
        id: OrganizationId,
        from: Lifecycle,
        to: Lifecycle,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrganizationError {
    InvalidId,
    InvalidSlug,
    InvalidName,
    InvalidTransition,
}

impl fmt::Display for OrganizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidId => "organization ID must not be nil",
            Self::InvalidSlug => "invalid organization slug",
            Self::InvalidName => "invalid organization display name",
            Self::InvalidTransition => "organization transition not allowed",
        })
    }
}

impl Error for OrganizationError {}

#[derive(Debug)]
pub struct Organization {
    id: OrganizationId,
    slug: OrganizationSlug,
    name: OrganizationName,
    lifecycle: Lifecycle,
    provisioning: Provisioning,
    events: Vec<OrganizationEvent>,
}

impl Organization {
    pub fn create(
        id: OrganizationId,
        slug: &str,
        display_name: &str,
    ) -> Result<Self, OrganizationError> {
        Ok(Self {
            id,
            slug: OrganizationSlug::parse(slug)?,
            name: OrganizationName::parse(display_name)?,
            lifecycle: Lifecycle::Pending,
            provisioning: Provisioning::Pending,
            events: vec![OrganizationEvent::Created { id }],
        })
    }

    /// Rehydrate persisted state without replaying creation or transition events.
    pub fn restore(
        id: OrganizationId,
        slug: &str,
        display_name: &str,
        lifecycle: Lifecycle,
        provisioning: Provisioning,
    ) -> Result<Self, OrganizationError> {
        let name = OrganizationName::parse(display_name)?;
        if name.as_str() != display_name {
            return Err(OrganizationError::InvalidName);
        }
        let valid = match lifecycle {
            Lifecycle::Pending => true,
            Lifecycle::Active | Lifecycle::Suspended => provisioning == Provisioning::Ready,
            Lifecycle::Archived => provisioning != Provisioning::Running,
        };
        if !valid {
            return Err(OrganizationError::InvalidTransition);
        }
        Ok(Self {
            id,
            slug: OrganizationSlug::parse(slug)?,
            name,
            lifecycle,
            provisioning,
            events: Vec::new(),
        })
    }

    pub fn id(&self) -> OrganizationId {
        self.id
    }

    pub fn slug(&self) -> &str {
        self.slug.as_str()
    }

    pub fn display_name(&self) -> &str {
        self.name.as_str()
    }

    pub fn lifecycle(&self) -> Lifecycle {
        self.lifecycle
    }

    pub fn provisioning(&self) -> Provisioning {
        self.provisioning
    }

    pub fn start_provisioning(&mut self) -> Result<(), OrganizationError> {
        if self.lifecycle != Lifecycle::Pending
            || !matches!(
                self.provisioning,
                Provisioning::Pending | Provisioning::Failed
            )
        {
            return Err(OrganizationError::InvalidTransition);
        }
        self.change_provisioning(Provisioning::Running);
        Ok(())
    }

    pub fn complete_provisioning(&mut self) -> Result<(), OrganizationError> {
        if self.lifecycle != Lifecycle::Pending || self.provisioning != Provisioning::Running {
            return Err(OrganizationError::InvalidTransition);
        }
        self.change_provisioning(Provisioning::Ready);
        Ok(())
    }

    pub fn fail_provisioning(&mut self) -> Result<(), OrganizationError> {
        if self.lifecycle != Lifecycle::Pending || self.provisioning != Provisioning::Running {
            return Err(OrganizationError::InvalidTransition);
        }
        self.change_provisioning(Provisioning::Failed);
        Ok(())
    }

    pub fn activate(&mut self) -> Result<(), OrganizationError> {
        if self.provisioning != Provisioning::Ready
            || !matches!(self.lifecycle, Lifecycle::Pending | Lifecycle::Suspended)
        {
            return Err(OrganizationError::InvalidTransition);
        }
        self.change_lifecycle(Lifecycle::Active);
        Ok(())
    }

    pub fn suspend(&mut self) -> Result<(), OrganizationError> {
        if self.lifecycle != Lifecycle::Active {
            return Err(OrganizationError::InvalidTransition);
        }
        self.change_lifecycle(Lifecycle::Suspended);
        Ok(())
    }

    pub fn archive(&mut self) -> Result<(), OrganizationError> {
        if !matches!(self.lifecycle, Lifecycle::Pending | Lifecycle::Suspended)
            || self.provisioning == Provisioning::Running
        {
            return Err(OrganizationError::InvalidTransition);
        }
        self.change_lifecycle(Lifecycle::Archived);
        Ok(())
    }

    pub fn drain_events(&mut self) -> Vec<OrganizationEvent> {
        std::mem::take(&mut self.events)
    }

    fn change_provisioning(&mut self, to: Provisioning) {
        let from = self.provisioning;
        self.provisioning = to;
        self.events.push(OrganizationEvent::ProvisioningChanged {
            id: self.id,
            from,
            to,
        });
    }

    fn change_lifecycle(&mut self, to: Lifecycle) {
        let from = self.lifecycle;
        self.lifecycle = to;
        self.events.push(OrganizationEvent::LifecycleChanged {
            id: self.id,
            from,
            to,
        });
    }
}

pub mod principals;

pub mod invitations;

pub mod operator;
