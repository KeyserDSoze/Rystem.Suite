//! Local durable credentials. A trusted private volume is required.

use crate::application_access::Application;
use r_i_domain::OrganizationId;
use std::{future::Future, path::PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretError {
    Unavailable,
    UnsafePermissions,
    InvalidSecret,
    UnsupportedPlatform,
}

/// Trusted infrastructure port; implementations must return stable credentials.
pub trait SecretProvider: Send + Sync {
    fn load(
        &self,
        id: OrganizationId,
    ) -> impl Future<Output = Result<String, SecretError>> + Send + '_;
}

#[derive(Clone)]
pub struct FileSecrets {
    #[cfg(unix)]
    root: PathBuf,
    #[cfg(unix)]
    create: bool,
}

impl FileSecrets {
    pub fn new(root: PathBuf, create: bool) -> Result<Self, SecretError> {
        #[cfg(unix)]
        {
            local::check_root(&root)?;
            Ok(Self { root, create })
        }
        #[cfg(not(unix))]
        {
            let _ = (root, create);
            Err(SecretError::UnsupportedPlatform)
        }
    }

    pub async fn load(&self, id: OrganizationId) -> Result<String, SecretError> {
        #[cfg(unix)]
        {
            let root = self.root.clone();
            let create = self.create;
            tokio::task::spawn_blocking(move || local::load(&root, &format!("{id}.secret"), create))
                .await
                .map_err(|_| SecretError::Unavailable)?
        }
        #[cfg(not(unix))]
        {
            let _ = id;
            Err(SecretError::UnsupportedPlatform)
        }
    }
}

/// Separate stable credential for every organization/product pair.
pub trait ApplicationSecretProvider: Send + Sync {
    fn load_application(
        &self,
        id: OrganizationId,
        app: Application,
    ) -> impl Future<Output = Result<String, SecretError>> + Send + '_;
}

impl FileSecrets {
    pub async fn load_application(
        &self,
        id: OrganizationId,
        app: Application,
    ) -> Result<String, SecretError> {
        #[cfg(unix)]
        {
            let root = self.root.clone();
            let create = self.create;
            let name = format!("{}.secret", app.role(id));
            tokio::task::spawn_blocking(move || local::load(&root, &name, create))
                .await
                .map_err(|_| SecretError::Unavailable)?
        }
        #[cfg(not(unix))]
        {
            let _ = (id, app);
            Err(SecretError::UnsupportedPlatform)
        }
    }
}

impl ApplicationSecretProvider for FileSecrets {
    async fn load_application(
        &self,
        id: OrganizationId,
        app: Application,
    ) -> Result<String, SecretError> {
        FileSecrets::load_application(self, id, app).await
    }
}

impl SecretProvider for FileSecrets {
    async fn load(&self, id: OrganizationId) -> Result<String, SecretError> {
        FileSecrets::load(self, id).await
    }
}

#[cfg(unix)]
mod local {
    use super::SecretError;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use ring::rand::{SecureRandom, SystemRandom};
    use std::{
        fs::{self, File, OpenOptions},
        io::{ErrorKind, Read, Write},
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        path::{Path, PathBuf},
    };

    pub(super) fn check_root(root: &Path) -> Result<(), SecretError> {
        let metadata = fs::symlink_metadata(root).map_err(|_| SecretError::Unavailable)?;
        if !root.is_absolute()
            || !metadata.is_dir()
            || metadata.permissions().mode() & 0o777 != 0o700
        {
            return Err(SecretError::UnsafePermissions);
        }
        Ok(())
    }

    fn read(path: &Path) -> Result<Option<String>, SecretError> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(SecretError::Unavailable),
        };
        if !metadata.is_file() || metadata.permissions().mode() & 0o777 != 0o600 {
            return Err(SecretError::UnsafePermissions);
        }
        let mut bytes = Vec::new();
        File::open(path)
            .map_err(|_| SecretError::Unavailable)?
            .take(129)
            .read_to_end(&mut bytes)
            .map_err(|_| SecretError::Unavailable)?;
        let value = String::from_utf8(bytes).map_err(|_| SecretError::InvalidSecret)?;
        if !(32..=128).contains(&value.len())
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(SecretError::InvalidSecret);
        }
        Ok(Some(value))
    }

    fn sync_root(root: &Path) -> Result<(), SecretError> {
        File::open(root)
            .and_then(|file| file.sync_all())
            .map_err(|_| SecretError::Unavailable)
    }

    struct Temp(PathBuf);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    pub(super) fn load(root: &Path, filename: &str, create: bool) -> Result<String, SecretError> {
        check_root(root)?;
        let path = root.join(filename);
        if let Some(value) = read(&path)? {
            if create {
                sync_root(root)?;
            }
            return Ok(value);
        }
        if !create {
            return Err(SecretError::Unavailable);
        }
        let random = SystemRandom::new();
        let mut bytes = [0; 32];
        let mut suffix = [0; 16];
        random
            .fill(&mut bytes)
            .map_err(|_| SecretError::Unavailable)?;
        random
            .fill(&mut suffix)
            .map_err(|_| SecretError::Unavailable)?;
        let value = URL_SAFE_NO_PAD.encode(bytes);
        let temp_path = root.join(format!(".{}.tmp", URL_SAFE_NO_PAD.encode(suffix)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path)
            .map_err(|_| SecretError::Unavailable)?;
        let temp = Temp(temp_path);
        file.write_all(value.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|_| SecretError::Unavailable)?;
        drop(file);
        // Link is atomic and never replaces an existing credential.
        match fs::hard_link(&temp.0, &path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => return Err(SecretError::Unavailable),
        }
        sync_root(root)?;
        let result = read(&path)?.ok_or(SecretError::Unavailable);
        drop(temp);
        sync_root(root)?;
        result
    }
}
