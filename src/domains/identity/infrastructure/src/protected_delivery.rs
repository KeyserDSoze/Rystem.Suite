//! Local delivery for an isolated, trusted Unix operator host.
//! The caller controls the private directory and its stable ancestry.
//! This is not a defense against root, the same UID, or hostile mounts.

use crate::privileged_issuance::{IssuanceError, PrivilegedIssuer};
use r_i_domain::principals::PrincipalId;
use std::{
    fs::{self, File, OpenOptions},
    future::Future,
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryError {
    Destination,
    Issuance(IssuanceError),
    DeliveryRevoked,
    RevocationUnconfirmed { session_id: String },
}

struct ReservedFile {
    path: PathBuf,
    file: File,
    keep: bool,
}

impl ReservedFile {
    fn reserve(path: &Path) -> Result<Self, DeliveryError> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(DeliveryError::Destination);
        }
        let parent = path.parent().ok_or(DeliveryError::Destination)?;
        let metadata = fs::symlink_metadata(parent).map_err(|_| DeliveryError::Destination)?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o7777 != 0o700 {
            return Err(DeliveryError::Destination);
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| DeliveryError::Destination)?;
        let reserved = Self {
            path: path.to_owned(),
            file,
            keep: false,
        };
        let output = reserved
            .file
            .metadata()
            .map_err(|_| DeliveryError::Destination)?;
        if !output.is_file()
            || output.uid() != metadata.uid()
            || output.permissions().mode() & 0o7777 != 0o600
            || output.nlink() != 1
        {
            return Err(DeliveryError::Destination);
        }
        Ok(reserved)
    }

    fn write_proof(&mut self, token: &str) -> io::Result<()> {
        self.file.write_all(token.as_bytes())?;
        self.file.sync_all()
    }
}

impl Drop for ReservedFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl PrivilegedIssuer {
    /// Reserve a new private file before issuing. Return only the session ID.
    pub async fn issue_to_file(
        &self,
        principal: PrincipalId,
        approval_id: i64,
        ttl_seconds: u32,
        destination: &Path,
    ) -> Result<String, DeliveryError> {
        self.deliver_to_file(principal, approval_id, ttl_seconds, destination, false)
            .await
    }

    /// Rotate the current grant and deliver only the new proof.
    /// A delivery failure does not resurrect the previous sessions.
    pub async fn rotate_to_file(
        &self,
        principal: PrincipalId,
        approval_id: i64,
        ttl_seconds: u32,
        destination: &Path,
    ) -> Result<String, DeliveryError> {
        self.deliver_to_file(principal, approval_id, ttl_seconds, destination, true)
            .await
    }

    async fn deliver_to_file(
        &self,
        principal: PrincipalId,
        approval_id: i64,
        ttl_seconds: u32,
        destination: &Path,
        rotate: bool,
    ) -> Result<String, DeliveryError> {
        let mut output = ReservedFile::reserve(destination)?;
        let proof = if rotate {
            self.rotate(principal, approval_id, ttl_seconds).await
        } else {
            self.issue(principal, approval_id, ttl_seconds).await
        }
        .map_err(DeliveryError::Issuance)?;
        let result = output.write_proof(proof.token());
        if result.is_err() {
            // Remove partial output before attempting compensating revocation.
            drop(output);
            return finish_delivery(result, proof.id(), self.revoke(principal, proof.id())).await;
        }
        output.keep = true;
        Ok(proof.id().to_owned())
    }
}

async fn finish_delivery(
    result: io::Result<()>,
    session_id: &str,
    revoke: impl Future<Output = Result<bool, IssuanceError>>,
) -> Result<String, DeliveryError> {
    if result.is_ok() {
        return Ok(session_id.to_owned());
    }
    match revoke.await {
        Ok(true) => Err(DeliveryError::DeliveryRevoked),
        Ok(false) | Err(_) => Err(DeliveryError::RevocationUnconfirmed {
            session_id: session_id.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_delivery_distinguishes_confirmed_and_uncertain_revocation() {
        assert_eq!(
            finish_delivery(Err(io::Error::other("fixture")), "session", async {
                Ok(true)
            })
            .await,
            Err(DeliveryError::DeliveryRevoked)
        );
        assert_eq!(
            finish_delivery(Err(io::Error::other("fixture")), "session", async {
                Err(IssuanceError::Unavailable)
            })
            .await,
            Err(DeliveryError::RevocationUnconfirmed {
                session_id: "session".to_owned()
            })
        );
        assert_eq!(
            finish_delivery(Err(io::Error::other("fixture")), "session", async {
                Ok(false)
            })
            .await,
            Err(DeliveryError::RevocationUnconfirmed {
                session_id: "session".to_owned()
            })
        );
    }
}
