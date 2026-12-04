//! Bounded per-process organization pool registry, for trusted application callers.

use crate::provisioning::{ProvisioningError, TenantDatabase};
use r_i_domain::OrganizationId;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use sqlx::{postgres::PgConnectOptions, PgPool};
use std::{collections::VecDeque, time::Duration};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterError {
    InvalidConfiguration,
    CredentialMismatch,
    NotRoutable,
    Unavailable,
    Busy,
    Shutdown,
}

#[derive(Clone, Copy, Debug)]
pub struct RouterConfig {
    max_pools: usize,
    connections_per_pool: u32,
    close_timeout: Duration,
}

impl RouterConfig {
    pub fn new(
        max_pools: usize,
        connections_per_pool: u32,
        close_timeout: Duration,
    ) -> Result<Self, RouterError> {
        if !(1..=64).contains(&max_pools)
            || !(1..=4).contains(&connections_per_pool)
            || close_timeout.is_zero()
            || close_timeout > Duration::from_secs(30)
        {
            return Err(RouterError::InvalidConfiguration);
        }
        Ok(Self {
            max_pools,
            connections_per_pool,
            close_timeout,
        })
    }
}

struct Entry {
    id: OrganizationId,
    pool: PgPool,
    credential_tag: hmac::Tag,
}

#[derive(Default)]
struct Registry {
    entries: VecDeque<Entry>,
    shutdown: bool,
}

pub struct PoolRouter {
    catalog: PgPool,
    cluster: PgConnectOptions,
    config: RouterConfig,
    key: hmac::Key,
    registry: Mutex<Registry>,
}

impl PoolRouter {
    /// Cluster options are trusted configuration, never client input.
    pub fn new(
        catalog: PgPool,
        cluster: PgConnectOptions,
        config: RouterConfig,
    ) -> Result<Self, RouterError> {
        let mut key = [0; 32];
        SystemRandom::new()
            .fill(&mut key)
            .map_err(|_| RouterError::Unavailable)?;
        Ok(Self {
            catalog,
            cluster: cluster
                .username("rsuite_router")
                .password("")
                .database("postgres"),
            config,
            key: hmac::Key::new(hmac::HMAC_SHA256, &key),
            registry: Mutex::new(Registry::default()),
        })
    }

    /// The caller must supply an authorized organization ID and trusted secret.
    /// Always check current catalog state, even on a cache hit.
    pub async fn get(&self, id: OrganizationId, secret: &str) -> Result<PgPool, RouterError> {
        let mut registry = self.registry.lock().await;
        if registry.shutdown {
            return Err(RouterError::Shutdown);
        }
        let tenant = match TenantDatabase::resolve(&self.catalog, id).await {
            Ok(tenant) => tenant,
            Err(ProvisioningError::NotRoutable) => {
                // A known lifecycle denial is scoped to this organization.
                if let Some(index) = position(&registry, id) {
                    let _ = self.close_at(&mut registry, index).await;
                }
                return Err(RouterError::NotRoutable);
            }
            Err(_) => {
                // Without a trustworthy catalog, no cached tenant is authorized.
                self.invalidate_all(&mut registry).await;
                return Err(RouterError::Unavailable);
            }
        };
        if let Some(index) = position(&registry, id) {
            let entry = &registry.entries[index];
            if hmac::verify(&self.key, secret.as_bytes(), entry.credential_tag.as_ref()).is_err() {
                return Err(RouterError::CredentialMismatch);
            }
            if entry.pool.is_closed() {
                self.close_at(&mut registry, index).await?;
            } else {
                let entry = registry
                    .entries
                    .remove(index)
                    .expect("known registry index");
                let pool = entry.pool.clone();
                registry.entries.push_back(entry);
                return Ok(pool);
            }
        }
        if registry.entries.len() >= self.config.max_pools {
            // Evict least recently used pool. If outstanding borrowers prevent
            // closing, retain the closing entry and refuse a replacement.
            self.close_at(&mut registry, 0).await?;
        }
        let pool = tenant
            .connect(
                self.cluster.clone(),
                secret,
                self.config.connections_per_pool,
            )
            .await
            .map_err(|error| match error {
                ProvisioningError::NotRoutable => RouterError::NotRoutable,
                ProvisioningError::InvalidConfiguration => RouterError::InvalidConfiguration,
                _ => RouterError::Unavailable,
            })?;
        registry.entries.push_back(Entry {
            id,
            pool: pool.clone(),
            credential_tag: hmac::sign(&self.key, secret.as_bytes()),
        });
        Ok(pool)
    }

    /// Evict before installing rotated credentials. Clones of the closed pool
    /// cannot acquire new connections. Already borrowed connections may finish.
    pub async fn evict(&self, id: OrganizationId) -> Result<(), RouterError> {
        let mut registry = self.registry.lock().await;
        if let Some(index) = position(&registry, id) {
            self.close_at(&mut registry, index).await?;
        }
        Ok(())
    }

    pub async fn len(&self) -> usize {
        self.registry.lock().await.entries.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }

    /// Stop new acquisitions permanently; call again if outstanding borrowers
    /// caused a timeout. Closing entries continue to count against capacity.
    pub async fn shutdown(&self) -> Result<(), RouterError> {
        let mut registry = self.registry.lock().await;
        registry.shutdown = true;
        let mut busy = false;
        for index in (0..registry.entries.len()).rev() {
            if self.close_at(&mut registry, index).await.is_err() {
                busy = true;
            }
        }
        if busy {
            Err(RouterError::Busy)
        } else {
            Ok(())
        }
    }

    /// Close all cached handles concurrently under the existing capacity bound.
    /// Keep entries whose borrowers did not drain before the deadline.
    async fn invalidate_all(&self, registry: &mut Registry) {
        let mut closing = tokio::task::JoinSet::new();
        let timeout = self.config.close_timeout;
        for entry in &registry.entries {
            let id = entry.id;
            let pool = entry.pool.clone();
            closing.spawn(async move {
                tokio::time::timeout(timeout, pool.close())
                    .await
                    .map(|_| id)
            });
        }
        while let Some(result) = closing.join_next().await {
            if let Ok(Ok(id)) = result {
                registry.entries.retain(|entry| entry.id != id);
            }
        }
    }

    async fn close_at(&self, registry: &mut Registry, index: usize) -> Result<(), RouterError> {
        tokio::time::timeout(
            self.config.close_timeout,
            registry.entries[index].pool.close(),
        )
        .await
        .map_err(|_| RouterError::Busy)?;
        registry.entries.remove(index);
        Ok(())
    }
}

fn position(registry: &Registry, id: OrganizationId) -> Option<usize> {
    registry.entries.iter().position(|entry| entry.id == id)
}
