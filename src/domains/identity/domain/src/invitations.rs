//! Conservative ASCII email recipient and bounded invitation lifetime.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitationValidationError {
    InvalidRecipient,
    InvalidLifetime,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RecipientEmail(String);

impl RecipientEmail {
    /// Preserve the case of the local part; canonicalize the DNS domain.
    /// Internationalized local parts and quoted addresses are not supported.
    pub fn parse(raw: &str) -> Result<Self, InvitationValidationError> {
        let invalid = InvitationValidationError::InvalidRecipient;
        if raw.len() > 254 || !raw.is_ascii() {
            return Err(invalid);
        }
        let (local, domain) = raw.split_once('@').ok_or(invalid)?;
        if local.is_empty()
            || local.len() > 64
            || local.starts_with('.')
            || local.ends_with('.')
            || local.contains("..")
            || !local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b))
            || !domain.contains('.')
            || domain.len() > 253
            || !domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(invalid);
        }
        Ok(Self(format!("{local}@{}", domain.to_ascii_lowercase())))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvitationLifetime(u32);

impl InvitationLifetime {
    pub fn new(seconds: u32) -> Result<Self, InvitationValidationError> {
        if !(60..=604_800).contains(&seconds) {
            return Err(InvitationValidationError::InvalidLifetime);
        }
        Ok(Self(seconds))
    }

    pub fn seconds(self) -> u32 {
        self.0
    }
}
