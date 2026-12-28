//! Framework-owned deployment admission cache shared by every API host.
//!
//! The cache is keyed by `(tenant_id, deploy_app_id)` and bounded by the
//! configured refresh interval. A miss, expiry, or owner notification always
//! re-reads the authoritative source; cached values are never treated as
//! authoritative after their deadline. Source failures fail closed instead of
//! reviving a previous `ACTIVE` value.
//!
//! The storage transports (SQL/HTTP source, Redis L2, PostgreSQL notification
//! listener) are injected through the traits in this module so applications
//! compose the same admission semantics without coupling to Deploy storage.

use crate::deploy_app::{DeployAppError, DeployAppPolicy, DeployApplication};
use crate::request_context::WebRequestPrincipal;
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A versioned owner snapshot. Only the owner may change its revision.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionSnapshot {
    pub application: Option<DeployApplication>,
    pub revision: i64,
    pub uuid: Option<String>,
}

/// Validate a shared/wire admission snapshot independently of cache state.
/// Distributed backends use this same rule so malformed rows fail closed.
pub fn validate_deploy_admission_snapshot(
    tenant: &str,
    app: &str,
    snapshot: &AdmissionSnapshot,
) -> Result<Option<DeployApplication>, String> {
    if tenant.is_empty() || app.is_empty() || snapshot.revision < 0 {
        return Err("invalid deploy status owner snapshot".into());
    }
    let Some(loaded) = &snapshot.application else {
        return if snapshot
            .uuid
            .as_deref()
            .is_some_and(|uuid| !uuid.is_empty())
        {
            Ok(None)
        } else {
            Err("invalid deploy status owner snapshot".into())
        };
    };
    if loaded.id != app
        || loaded.tenant_id != tenant
        || snapshot.uuid.as_deref().is_none_or(|uuid| uuid.is_empty())
        || !matches!(
            loaded.app_status.as_str(),
            "ACTIVE" | "DRAFT" | "PAUSED" | "ARCHIVED"
        )
    {
        return Err("invalid deploy status owner snapshot".into());
    }
    Ok(Some(loaded.clone()))
}

#[async_trait]
impl<T: DeployAppSource + ?Sized> DeployAppSource for Arc<T> {
    async fn snapshot(&self, tenant: &str, app: &str) -> Result<AdmissionSnapshot, String> {
        (**self).snapshot(tenant, app).await
    }
    async fn load(&self, tenant: &str, app: &str) -> Result<Option<DeployApplication>, String> {
        (**self).load(tenant, app).await
    }
    async fn listen(&self, invalidator: DeployAppInvalidator) -> Result<(), String> {
        (**self).listen(invalidator).await
    }
}

/// Authoritative lifecycle source supplied by the hosting application.
#[async_trait]
pub trait DeployAppSource: Send + Sync {
    async fn snapshot(&self, tenant: &str, app: &str) -> Result<AdmissionSnapshot, String> {
        let application = self.load(tenant, app).await?;
        Ok(AdmissionSnapshot {
            application,
            revision: 0,
            uuid: None,
        })
    }
    async fn load(&self, tenant: &str, app: &str) -> Result<Option<DeployApplication>, String>;
    async fn listen(&self, invalidator: DeployAppInvalidator) -> Result<(), String> {
        let _ = invalidator;
        std::future::pending().await
    }
}

/// Distributed L2 publication and leases. Each API host can inject its own
/// shared store (Redis adapter in `sdkwork-web-store-redis`).
#[async_trait]
pub trait DeployAppRefreshBackend: Send + Sync {
    async fn read(
        &self,
        tenant: &str,
        app: &str,
        max_ttl_ms: u64,
    ) -> Result<Option<(AdmissionSnapshot, u64)>, String>;
    async fn acquire_lease(
        &self,
        tenant: &str,
        app: &str,
        lease_ms: u64,
    ) -> Result<Option<String>, String>;
    async fn publish(
        &self,
        key: LeaseKey<'_>,
        snapshot: &AdmissionSnapshot,
        ttl_ms: u64,
    ) -> Result<bool, String>;
    async fn publish_revision(
        &self,
        key: LeaseKey<'_>,
        snapshot: &AdmissionSnapshot,
        ttl_ms: u64,
        revision: i64,
    ) -> Result<bool, String>;
    async fn release(&self, key: LeaseKey<'_>) -> Result<(), String>;
    async fn invalidate(&self, tenant: &str, app: &str) -> Result<(), String>;
    async fn fence(&self, tenant: &str, app: &str) -> Result<u64, String>;
    async fn clear(&self) -> Result<(), String>;
    fn foreign_epoch(&self) -> String;
    fn generation(&self) -> String;
}

#[derive(Clone, Copy)]
pub struct LeaseKey<'a> {
    pub tenant: &'a str,
    pub app: &'a str,
    pub owner: &'a str,
    pub epoch: u64,
}

/// Notifications carry no credentials or status. A committed change only drives
/// a fresh SELECT; readers never trust a notification as state.
#[derive(Clone)]
pub struct DeployAppInvalidator {
    cache: Arc<DeployAppPolicyCache>,
}

impl DeployAppInvalidator {
    pub fn invalidate(&self, tenant: &str, app: &str) {
        self.cache
            .remove_local(&(tenant.to_owned(), app.to_owned()));
    }
    pub fn clear(&self) {
        self.cache.clear_local();
    }
    pub async fn shared_clear(&self) -> Result<(), String> {
        self.cache.clear_local();
        if let Some(backend) = &self.cache.backend {
            if let Err(error) = tokio::time::timeout(self.cache.timeout, backend.clear())
                .await
                .map_err(|_| "deploy shared clear timed out".to_owned())?
            {
                self.cache.clear_local();
                return Err(error);
            }
        }
        Ok(())
    }
    /// Re-read the owner and refresh both the local and shared copies.
    pub async fn repopulate(&self, tenant: &str, app: &str) {
        if let Err(error) = self.repopulate_shared(tenant, app).await {
            tracing::warn!(%tenant, %app, %error, "deploy app status invalidation reload failed");
            self.invalidate(tenant, app);
        }
    }
    /// Apply one owner change notification. Returns `Err` only when the shared
    /// transport itself is lost, which asks the caller's listener to reconnect.
    pub async fn handle_change(&self, tenant: &str, app: &str) -> Result<(), String> {
        if let Err(error) = self.repopulate_shared(tenant, app).await {
            self.invalidate(tenant, app);
            self.cache.forget_slot(tenant, app);
            if let Some(backend) = &self.cache.backend {
                if let Err(probe) = self.cache.timeout_call(backend.fence(tenant, app)).await {
                    return Err(format!("deploy invalidation transport lost: {probe}"));
                }
            }
            tracing::warn!(%tenant, %app, %error, "shared deploy invalidation failed; local copy dropped");
        }
        Ok(())
    }
    async fn repopulate_shared(&self, tenant: &str, app: &str) -> Result<(), String> {
        if tenant.is_empty() || app.is_empty() {
            return Ok(());
        }
        let key = (tenant.to_owned(), app.to_owned());
        let _guard = self.cache.lock_slot(&key).await?;
        self.cache.remove_local(&key);
        if self.cache.backend.is_some() {
            self.cache
                .load_owner_shared_locked(&key, None)
                .await
                .map(|_| ())
        } else {
            self.cache
                .load_owner_local_locked(&key, None)
                .await
                .map(|_| ())
        }
    }
}

pub struct DeployAppPolicyCache {
    source: Arc<dyn DeployAppSource>,
    state: Arc<Mutex<CacheState>>,
    ttl: Duration,
    capacity: usize,
    timeout: Duration,
    backend: Option<Arc<dyn DeployAppRefreshBackend>>,
    refreshes: Mutex<HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>>,
    routes: Arc<std::sync::RwLock<Option<crate::route_manifest::HttpRouteManifest>>>,
}

pub(crate) struct CacheState {
    entries: HashMap<(String, String), Entry>,
    generation: u64,
}
#[derive(Clone)]
struct Entry {
    application: Option<DeployApplication>,
    expires_at: Instant,
    revision: u64,
}

enum Lookup {
    Hit(Option<DeployApplication>),
    Miss,
}

enum SharedLookup {
    Hit(Option<DeployApplication>),
    Miss,
}

impl DeployAppPolicyCache {
    pub fn new(source: Arc<dyn DeployAppSource>, ttl_seconds: u64, capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            source,
            state: Arc::new(Mutex::new(CacheState {
                entries: HashMap::new(),
                generation: 0,
            })),
            ttl: Duration::from_secs(ttl_seconds),
            capacity,
            timeout: Duration::from_secs(2),
            backend: None,
            refreshes: Mutex::new(HashMap::new()),
            routes: Arc::new(std::sync::RwLock::new(None)),
        })
    }

    /// Derive a cache sharing the same source/configuration but backed by a
    /// distributed L2 store.
    pub fn with_refresh_backend(
        self: &Arc<Self>,
        backend: Arc<dyn DeployAppRefreshBackend>,
    ) -> Arc<Self> {
        Arc::new(Self {
            source: Arc::clone(&self.source),
            state: Arc::new(Mutex::new(CacheState {
                entries: HashMap::new(),
                generation: 0,
            })),
            refreshes: Mutex::new(HashMap::new()),
            ttl: self.ttl,
            capacity: self.capacity,
            backend: Some(backend),
            timeout: self.timeout,
            routes: Arc::clone(&self.routes),
        })
    }

    pub fn invalidator(self: &Arc<Self>) -> DeployAppInvalidator {
        DeployAppInvalidator {
            cache: Arc::clone(self),
        }
    }

    pub async fn refresh_backend(&self) -> Option<Arc<dyn DeployAppRefreshBackend>> {
        self.backend.clone()
    }

    pub fn with_routes(self: &Arc<Self>, manifest: crate::route_manifest::HttpRouteManifest) {
        *self.routes.write().unwrap_or_else(|e| e.into_inner()) = Some(manifest);
    }

    /// Validate a shared/wire snapshot. The cache must fail closed on any
    /// malformed or foreign row.
    pub fn validate_snapshot(
        &self,
        tenant: &str,
        app: &str,
        snapshot: &AdmissionSnapshot,
    ) -> Result<Option<DeployApplication>, String> {
        validate_deploy_admission_snapshot(tenant, app, snapshot)
    }

    fn validate_owner_snapshot(
        &self,
        tenant: &str,
        app: &str,
        snapshot: &AdmissionSnapshot,
    ) -> Result<Option<DeployApplication>, String> {
        if tenant.is_empty() || app.is_empty() || snapshot.revision < 0 {
            return Err("invalid deploy status owner snapshot".into());
        }
        let Some(loaded) = &snapshot.application else {
            return Ok(None);
        };
        if loaded.id != app
            || loaded.tenant_id != tenant
            || !matches!(
                loaded.app_status.as_str(),
                "ACTIVE" | "DRAFT" | "PAUSED" | "ARCHIVED"
            )
        {
            return Err("invalid deploy status owner snapshot".into());
        }
        Ok(Some(loaded.clone()))
    }

    fn ttl_ms(&self) -> u64 {
        u64::try_from(self.ttl.as_millis())
            .unwrap_or(86_400_000)
            .clamp(1, 86_400_000)
    }
    async fn timeout_call<T>(
        &self,
        future: impl std::future::Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        tokio::time::timeout(self.timeout.min(Duration::from_secs(1)), future)
            .await
            .map_err(|_| "deploy cache operation timed out".to_owned())?
    }
    async fn lock_slot(
        &self,
        key: &(String, String),
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, String> {
        let slot = {
            let mut refreshes = self.refreshes.lock().unwrap_or_else(|e| e.into_inner());
            refreshes
                .entry(key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        // A shared miss may run several bounded owner lookups and Redis
        // publications under the slot; waiters should observe that in-flight
        // refresh instead of failing closed on the 1-second operation timeout.
        let wait = self
            .timeout
            .saturating_mul(3)
            .clamp(Duration::from_secs(1), Duration::from_secs(5));
        tokio::time::timeout(wait, slot.lock_owned())
            .await
            .map_err(|_| "deploy status refresh is busy".to_owned())
    }
    fn forget_slot(&self, tenant: &str, app: &str) {
        self.refreshes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(tenant.to_owned(), app.to_owned()));
    }
    fn remove_local(&self, key: &(String, String)) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.entries.remove(key);
        state.generation = state.generation.wrapping_add(1);
    }
    fn clear_local(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.entries.clear();
        state.generation = state.generation.wrapping_add(1);
    }
    async fn owner_snapshot_raw(
        &self,
        tenant: &str,
        app: &str,
    ) -> Result<AdmissionSnapshot, String> {
        let snapshot = tokio::time::timeout(self.timeout, self.source.snapshot(tenant, app))
            .await
            .map_err(|_| "deploy application lookup timed out".to_owned())??;
        self.validate_owner_snapshot(tenant, app, &snapshot)?;
        Ok(snapshot)
    }
    async fn load_owner_local_locked(
        &self,
        key: &(String, String),
        generation: Option<u64>,
    ) -> Result<Option<DeployApplication>, String> {
        let snapshot = match self.owner_snapshot_raw(&key.0, &key.1).await {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.fail_closed_local(key, generation);
                return Err(error);
            }
        };
        let application = snapshot.application;
        let revision = if application.is_some() {
            u64::try_from(snapshot.revision).unwrap_or(0).max(1)
        } else {
            0
        };
        if !self.commit_at_revision(
            key.clone(),
            application.clone(),
            generation,
            revision,
            self.ttl_ms(),
        ) {
            return Err("deploy status changed while caching local value".into());
        }
        Ok(application)
    }
    fn fail_closed_local(&self, key: &(String, String), generation: Option<u64>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if generation.is_none_or(|value| value == state.generation) {
            state.entries.remove(key);
            state.generation = state.generation.wrapping_add(1);
        }
    }
    async fn read_shared_snapshot_locked(
        &self,
        key: &(String, String),
    ) -> Result<SharedLookup, String> {
        let Some(backend) = &self.backend else {
            return Err("deploy distributed cache is not configured".into());
        };
        let (tenant, app) = (&key.0, &key.1);
        let ttl_ms = self.ttl_ms();
        let generation = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation;
        match self.timeout_call(backend.read(tenant, app, ttl_ms)).await? {
            Some((snapshot, remaining)) if remaining > 0 => {
                let application = self.validate_snapshot(tenant, app, &snapshot)?;
                let revision = u64::try_from(snapshot.revision).unwrap_or(0);
                if !self.commit_at_revision(
                    key.clone(),
                    application.clone(),
                    Some(generation),
                    revision,
                    remaining,
                ) {
                    return Err("deploy status changed during cache lookup".into());
                }
                Ok(SharedLookup::Hit(application))
            }
            Some((_, _)) => Err("invalid deploy cache TTL".into()),
            None => Ok(SharedLookup::Miss),
        }
    }
    async fn load_owner_shared_locked(
        &self,
        key: &(String, String),
        generation: Option<u64>,
    ) -> Result<Option<DeployApplication>, String> {
        let backend = self
            .backend
            .as_ref()
            .ok_or_else(|| "deploy distributed cache is not configured".to_owned())?;
        let (tenant, app) = (&key.0, &key.1);
        let ttl_ms = self.ttl_ms();
        let mut last_error = "deploy status could not commit shared state".to_owned();
        for attempt in 0..2 {
            // Fence the epoch before reading the owner. Any concurrent
            // invalidation changes the epoch and prevents this read from
            // publishing a stale snapshot.
            let epoch = self.timeout_call(backend.fence(tenant, app)).await?;
            let source = self.owner_snapshot_raw(tenant, app).await?;
            let (application, wire, publish_revision, stored_revision) =
                match source.application.clone() {
                    Some(application) => {
                        let revision = if source.revision > 0 {
                            source.revision
                        } else {
                            i64::try_from(epoch.max(1)).unwrap_or(i64::MAX)
                        };
                        let uuid = source
                            .uuid
                            .filter(|value| !value.is_empty())
                            .unwrap_or_else(|| format!("source-{epoch}"));
                        let wire = AdmissionSnapshot {
                            application: Some(application),
                            revision,
                            uuid: Some(uuid),
                        };
                        (
                            source.application,
                            wire,
                            revision,
                            u64::try_from(revision).unwrap_or(0),
                        )
                    }
                    None => {
                        let wire = AdmissionSnapshot {
                            application: None,
                            revision: 0,
                            uuid: Some(format!("absent-{epoch}")),
                        };
                        (None, wire, i64::try_from(epoch).unwrap_or(i64::MAX), 0)
                    }
                };
            let lease_owner = match self
                .timeout_call(backend.acquire_lease(tenant, app, 10_000))
                .await?
            {
                Some(owner) => owner,
                None => {
                    if let Ok(Some((cached, remaining))) =
                        self.timeout_call(backend.read(tenant, app, ttl_ms)).await
                    {
                        if remaining > 0 {
                            let cached_app = self.validate_snapshot(tenant, app, &cached)?;
                            let revision = u64::try_from(cached.revision).unwrap_or(0);
                            if self.commit_at_revision(
                                key.clone(),
                                cached_app.clone(),
                                generation,
                                revision,
                                remaining,
                            ) {
                                return Ok(cached_app);
                            }
                            return Err("deploy status changed during shared publication".into());
                        }
                    }
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                    if self.commit_at_revision(
                        key.clone(),
                        application.clone(),
                        generation,
                        stored_revision,
                        ttl_ms,
                    ) {
                        return Ok(application);
                    }
                    return Err("deploy status changed during shared publication".into());
                }
            };
            let lease = LeaseKey {
                tenant,
                app,
                owner: &lease_owner,
                epoch,
            };
            let published = self
                .timeout_call(backend.publish_revision(lease, &wire, ttl_ms, publish_revision))
                .await;
            match published {
                Ok(true) => {
                    let _ = self.timeout_call(backend.release(lease)).await;
                    if !self.commit_at_revision(
                        key.clone(),
                        application.clone(),
                        generation,
                        stored_revision,
                        ttl_ms,
                    ) {
                        return Err("deploy status changed during shared publication".into());
                    }
                    return Ok(application);
                }
                Ok(false) => {
                    let _ = self.timeout_call(backend.release(lease)).await;
                    last_error = "deploy status could not commit shared state".to_owned();
                }
                Err(error) => {
                    let _ = self.timeout_call(backend.release(lease)).await;
                    last_error = error;
                    if attempt == 1 {
                        return Err(last_error);
                    }
                }
            }
        }
        Err(last_error)
    }
    pub async fn invalidate_shared(&self, tenant: &str, app: &str) -> Result<(), String> {
        self.remove_local(&(tenant.to_owned(), app.to_owned()));
        if let Some(backend) = &self.backend {
            let future = backend.invalidate(tenant, app);
            tokio::time::timeout(self.timeout, future)
                .await
                .map_err(|_| "deploy shared invalidation timed out".to_owned())??;
        }
        Ok(())
    }

    /// A test clock may scale the refresh period without changing production's
    /// 900-second default. Returns a task owned by the caller/test.
    pub fn start_periodic(
        self: &Arc<Self>,
        period: Duration,
        notify: Arc<tokio::sync::Notify>,
    ) -> tokio::task::JoinHandle<()> {
        let cache = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let keys: Vec<_> = {
                    let state = cache.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.entries.keys().cloned().collect()
                };
                for (tenant, app) in keys {
                    if let Err(error) = cache.refresh(&tenant, &app).await {
                        tracing::warn!(%tenant, %app, %error, "deploy application periodic refresh failed");
                    }
                }
                notify.notify_one();
            }
        })
    }

    fn lookup(&self, key: &(String, String)) -> Lookup {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state
            .entries
            .get(key)
            .filter(|entry| entry.expires_at > Instant::now())
        {
            return Lookup::Hit(entry.application.clone());
        }
        state.entries.remove(key);
        Lookup::Miss
    }

    fn commit_at_revision(
        &self,
        key: (String, String),
        application: Option<DeployApplication>,
        generation: Option<u64>,
        revision: u64,
        ttl_ms: u64,
    ) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if generation.is_some_and(|gen| gen != state.generation) {
            return false;
        }
        if let Some(previous) = state.entries.get(&key) {
            if application.is_some()
                && previous.application.is_some()
                && previous.revision > revision
            {
                return false;
            }
        }
        if !state.entries.contains_key(&key) && state.entries.len() >= self.capacity {
            if let Some(oldest) = state
                .entries
                .iter()
                .min_by_key(|(_, item)| item.expires_at)
                .map(|(key, _)| key.clone())
            {
                state.entries.remove(&oldest);
            }
        }
        let expires_at = Instant::now() + Duration::from_millis(ttl_ms).min(self.ttl);
        state.entries.insert(
            key,
            Entry {
                application,
                expires_at,
                revision,
            },
        );
        true
    }

    pub async fn refresh(
        &self,
        tenant: &str,
        app: &str,
    ) -> Result<Option<DeployApplication>, String> {
        if tenant.is_empty() || app.is_empty() {
            return Ok(None);
        }
        let key = (tenant.to_owned(), app.to_owned());
        let _guard = self.lock_slot(&key).await?;
        let generation = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation;
        if self.backend.is_some() {
            self.load_owner_shared_locked(&key, Some(generation)).await
        } else {
            self.load_owner_local_locked(&key, Some(generation)).await
        }
    }

    pub fn start_background(
        self: &Arc<Self>,
    ) -> (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
        let expire = self.start_periodic(self.ttl, Arc::new(tokio::sync::Notify::new()));
        let listener_cache = Arc::clone(self);
        let listener = tokio::spawn(async move {
            let mut delay = Duration::from_millis(100);
            let mut failures: u32 = 0;
            let backoff = |failures: u32| {
                let jitter = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0) as u64
                    % 100;
                let base = 100u64.saturating_mul(1u64 << failures.min(7));
                Duration::from_millis((base / 2 + (base / 2 * jitter / 100)).min(10_000))
            };
            loop {
                tokio::time::sleep(delay).await;
                let started = Instant::now();
                match listener_cache
                    .source
                    .listen(listener_cache.invalidator())
                    .await
                {
                    Ok(()) => {
                        tracing::warn!(
                            "deploy application invalidation listener returned; resubscribing"
                        );
                        delay = backoff(failures);
                        failures = failures.min(7).saturating_add(1);
                    }
                    Err(error) => {
                        if started.elapsed() >= Duration::from_secs(30) {
                            failures = 0;
                        }
                        tracing::warn!(%error, "deploy application invalidation listener disconnected; retrying");
                        delay = backoff(failures);
                        failures = failures.min(7).saturating_add(1);
                    }
                }
            }
        });
        (expire, listener)
    }
}

#[async_trait]
impl DeployAppPolicy for DeployAppPolicyCache {
    async fn check_request(
        &self,
        principal: &WebRequestPrincipal,
        _routes: Option<&crate::route_manifest::HttpRouteManifest>,
    ) -> Result<DeployApplication, DeployAppError> {
        self.check(principal.tenant_id(), principal.app_id()).await
    }

    async fn check(
        &self,
        tenant_id: &str,
        app_id: &str,
    ) -> Result<DeployApplication, DeployAppError> {
        if tenant_id.is_empty() || app_id.is_empty() {
            return Err(DeployAppError::NotFound);
        }
        let key = (tenant_id.to_owned(), app_id.to_owned());
        if self.backend.is_none() {
            if let Lookup::Hit(application) = self.lookup(&key) {
                return application.ok_or(DeployAppError::NotFound);
            }
            let _guard = self
                .lock_slot(&key)
                .await
                .map_err(DeployAppError::Unavailable)?;
            if let Lookup::Hit(application) = self.lookup(&key) {
                return application.ok_or(DeployAppError::NotFound);
            }
            let generation = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .generation;
            return match self.load_owner_local_locked(&key, Some(generation)).await {
                Ok(Some(application)) => Ok(application),
                Ok(None) => Err(DeployAppError::NotFound),
                Err(error) => Err(DeployAppError::Unavailable(error)),
            };
        }
        // Shared reads are lock-free so concurrent requests for the same
        // application are not serialized behind one slot mutex. Only a shared
        // miss takes the slot to refresh from the authoritative owner once.
        match self.read_shared_snapshot_locked(&key).await {
            Ok(SharedLookup::Hit(application)) => {
                return application.ok_or(DeployAppError::NotFound);
            }
            Ok(SharedLookup::Miss) => {}
            Err(error) => return Err(DeployAppError::Unavailable(error)),
        }
        let _guard = self
            .lock_slot(&key)
            .await
            .map_err(DeployAppError::Unavailable)?;
        match self.read_shared_snapshot_locked(&key).await {
            Ok(SharedLookup::Hit(application)) => {
                return application.ok_or(DeployAppError::NotFound);
            }
            Ok(SharedLookup::Miss) => {}
            Err(error) => return Err(DeployAppError::Unavailable(error)),
        }
        let generation = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation;
        match self.load_owner_shared_locked(&key, Some(generation)).await {
            Ok(Some(application)) => Ok(application),
            Ok(None) => Err(DeployAppError::NotFound),
            Err(error) => Err(DeployAppError::Unavailable(error)),
        }
    }
    fn is_enabled(&self, app: &DeployApplication) -> bool {
        app.app_status == "ACTIVE"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;

    struct FixedSource;

    #[async_trait]
    impl DeployAppSource for FixedSource {
        async fn load(&self, tenant: &str, app: &str) -> Result<Option<DeployApplication>, String> {
            Ok(Some(application(tenant, app)))
        }
    }

    struct SlowSharedBackend;

    #[async_trait]
    impl DeployAppRefreshBackend for SlowSharedBackend {
        async fn read(
            &self,
            tenant: &str,
            app: &str,
            _max_ttl_ms: u64,
        ) -> Result<Option<(AdmissionSnapshot, u64)>, String> {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(Some((
                AdmissionSnapshot {
                    application: Some(application(tenant, app)),
                    revision: 7,
                    uuid: Some("snapshot-uuid".to_owned()),
                },
                60_000,
            )))
        }

        async fn acquire_lease(
            &self,
            _tenant: &str,
            _app: &str,
            _lease_ms: u64,
        ) -> Result<Option<String>, String> {
            Err("unused".into())
        }

        async fn publish(
            &self,
            _key: LeaseKey<'_>,
            _snapshot: &AdmissionSnapshot,
            _ttl_ms: u64,
        ) -> Result<bool, String> {
            Err("unused".into())
        }

        async fn publish_revision(
            &self,
            _key: LeaseKey<'_>,
            _snapshot: &AdmissionSnapshot,
            _ttl_ms: u64,
            _revision: i64,
        ) -> Result<bool, String> {
            Err("unused".into())
        }

        async fn release(&self, _key: LeaseKey<'_>) -> Result<(), String> {
            Ok(())
        }

        async fn invalidate(&self, _tenant: &str, _app: &str) -> Result<(), String> {
            Ok(())
        }

        async fn fence(&self, _tenant: &str, _app: &str) -> Result<u64, String> {
            Err("unused".into())
        }

        async fn clear(&self) -> Result<(), String> {
            Ok(())
        }

        fn foreign_epoch(&self) -> String {
            "test-epoch".to_owned()
        }

        fn generation(&self) -> String {
            "test-generation".to_owned()
        }
    }

    fn application(tenant: &str, app: &str) -> DeployApplication {
        DeployApplication {
            id: app.to_owned(),
            tenant_id: tenant.to_owned(),
            app_status: "ACTIVE".to_owned(),
        }
    }

    #[tokio::test]
    async fn shared_cache_hits_run_concurrently_without_lock_timeouts() {
        let cache = DeployAppPolicyCache::new(Arc::new(FixedSource), 900, 64)
            .with_refresh_backend(Arc::new(SlowSharedBackend));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..64 {
            let cache = Arc::clone(&cache);
            tasks.spawn(async move { cache.check("100001", "app").await });
        }
        let mut succeeded = 0_usize;
        while let Some(result) = tasks.join_next().await {
            let application = result
                .expect("task must not panic")
                .expect("shared hit must not time out behind the slot mutex");
            assert_eq!("ACTIVE", application.app_status);
            succeeded += 1;
        }
        assert_eq!(64, succeeded);
    }
}
