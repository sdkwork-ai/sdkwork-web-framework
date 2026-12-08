//! Proactively refreshed catalog snapshot.
//!
//! Catalogue data (plugin, skill, expert and connector markets) is read far more
//! often than it is written, and every read pays the same query, authorisation
//! and serialisation cost. This module holds one immutable snapshot of such a
//! catalogue in the process and republishes it on a timer, so a request reads an
//! [`Arc`] instead of running SQL.
//!
//! Three properties matter and each has a named mechanism:
//!
//! - **Warm before the first request.** [`CatalogRefresher::on_startup`] runs one
//!   fill before the listener accepts traffic, so no reader observes a cold
//!   snapshot.
//! - **Cheap ticks.** A tick reads a generation counter (a primary-key probe on a
//!   `*_catalog_state` row); an unchanged generation ends the tick without
//!   touching the catalogue tables.
//! - **A failed fill never empties the catalogue.** The previous snapshot stays
//!   published and the failure only increments a counter.
//!
//! The shape follows the admin-managed CORS policy refresher that already runs in
//! production (`sdkwork-api-cloud-gateway`'s `cors_dynamic.rs`): fleet jitter
//! before the first tick, `MissedTickBehavior::Delay` so a slow fill cannot
//! stampede, generation comparison before republishing, and last-good retention
//! on error.
//!
//! ```ignore
//! let cache = Arc::new(CatalogCache::<PluginCatalog>::new("plugins"));
//! let refresher = Arc::new(CatalogRefresher::new(cache.clone(), loader, config));
//! // pass `refresher` to serve_with_lifecycle
//! ```

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::lifecycle::{LifecycleFuture, WebFrameworkLifecycle};

/// How long a snapshot may stay unpublished before `/readyz` should degrade.
const STALE_INTERVALS: u32 = 5;

/// One published catalogue snapshot plus the counters that describe it.
///
/// Reads are a read-lock plus one `Arc` clone; publishes swap the whole snapshot
/// so a reader never observes a half-built catalogue.
pub struct CatalogCache<T: Send + Sync + 'static> {
    label: &'static str,
    snapshot: RwLock<Option<Arc<T>>>,
    generation: AtomicU64,
    published_at_millis: AtomicU64,
    dirty: AtomicBool,
    attempts: AtomicU64,
    failures: AtomicU64,
    last_duration_millis: AtomicU64,
    notify: Notify,
}

impl<T: Send + Sync + 'static> CatalogCache<T> {
    /// Create an empty cache. Nothing is published until the first fill.
    pub fn new(label: &'static str) -> Self {
        Self {
            label,
            snapshot: RwLock::new(None),
            generation: AtomicU64::new(0),
            published_at_millis: AtomicU64::new(0),
            dirty: AtomicBool::new(true),
            attempts: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            last_duration_millis: AtomicU64::new(0),
            notify: Notify::new(),
        }
    }

    /// The published snapshot, or `None` before the first successful fill.
    pub fn load(&self) -> Option<Arc<T>> {
        self.snapshot
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// The generation of the published snapshot (0 when nothing is published).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// How long ago the snapshot was published, or `None` before the first fill.
    pub fn age(&self) -> Option<Duration> {
        let published = self.published_at_millis.load(Ordering::Acquire);
        if published == 0 {
            return None;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|now| Duration::from_millis(now.as_millis() as u64 - published))
    }

    /// Publish a freshly built snapshot. Called by the refresher, never by a reader.
    ///
    /// Publishing clears the dirty flag and wakes any waiter so a write-triggered
    /// refresh coalesces with a tick already in flight.
    pub fn publish(&self, generation: u64, value: T) {
        let mut slot = self
            .snapshot
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        *slot = Some(Arc::new(value));
        drop(slot);
        self.generation.store(generation, Ordering::Release);
        let published = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|now| now.as_millis() as u64)
            .unwrap_or(0);
        self.published_at_millis.store(published, Ordering::Release);
        self.dirty.store(false, Ordering::Release);
    }

    /// Mark the snapshot stale and ask the refresher to rebuild it soon.
    ///
    /// A write path calls this after its transaction commits; the refresher debounces
    /// it so a bulk import that touches thousands of rows costs one rebuild.
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    /// Whether a write is waiting for the refresher to catch up.
    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    /// The metric label this cache reports under.
    pub fn label(&self) -> &'static str {
        self.label
    }

    /// Refresh attempts since process start.
    pub fn attempts(&self) -> u64 {
        self.attempts.load(Ordering::Relaxed)
    }

    /// Failed refresh attempts since process start.
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    /// Duration of the most recent fill, in milliseconds.
    pub fn last_duration_millis(&self) -> u64 {
        self.last_duration_millis.load(Ordering::Relaxed)
    }

    /// Whether the snapshot is older than `STALE_INTERVALS` refresh intervals.
    ///
    /// `/readyz` reports not-ready on a stale snapshot while still serving it, so a
    /// degraded refresh surfaces before a reader sees an empty market.
    pub fn is_stale(&self, interval: Duration) -> bool {
        match self.age() {
            None => true,
            Some(age) => age > interval.saturating_mul(STALE_INTERVALS),
        }
    }
}

/// One-line readiness description for `/readyz` and the admin diagnostics route.
pub fn describe_state<T: Send + Sync + 'static>(
    cache: &CatalogCache<T>,
    interval: Duration,
) -> String {
    match cache.age() {
        Some(age) => format!(
            "{}: generation={} age={}ms attempts={} failures={} last={}ms{}",
            cache.label(),
            cache.generation(),
            age.as_millis(),
            cache.attempts(),
            cache.failures(),
            cache.last_duration_millis(),
            if cache.is_stale(interval) {
                " STALE"
            } else {
                ""
            },
        ),
        None => format!("{}: not published yet", cache.label()),
    }
}

/// Builds the catalogue snapshot and reports the store's generation.
///
/// `probe` is the cheap tick: it answers the generation the store currently
/// publishes, usually one primary-key read of a `*_catalog_state` row. `fill`
/// builds the snapshot and returns the generation it represents.
#[async_trait]
pub trait CatalogLoader: Send + Sync + 'static {
    /// The snapshot this loader produces.
    type Item: Send + Sync + 'static;

    /// The generation the store publishes, or `None` when the store keeps no
    /// generation counter — then every tick refills.
    async fn probe(&self) -> Result<Option<u64>, String>;

    /// Build a fresh snapshot; returns `(generation, snapshot)`.
    async fn fill(&self) -> Result<(u64, Self::Item), String>;
}

/// Refresh cadence and switch for one catalogue cache.
#[derive(Debug, Clone)]
pub struct CatalogRefreshConfig {
    /// Seconds between generation probes. `0` disables the refresher.
    pub interval: Duration,
    /// Debounce after a write marks the cache dirty.
    pub dirty_debounce: Duration,
    /// Whether the first fill runs before the listener accepts traffic.
    pub warm_on_startup: bool,
}

impl CatalogRefreshConfig {
    /// Build a config for `seconds`, disabling the refresher when it is `0`.
    pub fn new(seconds: u64) -> Self {
        Self {
            interval: Duration::from_secs(seconds),
            dirty_debounce: Duration::from_millis(200),
            warm_on_startup: true,
        }
    }

    /// Read `<prefix>_CATALOG_REFRESH_SECONDS`, falling back to `default_seconds`.
    ///
    /// The variable name follows the framework's env convention; an unparsable or
    /// negative value falls back to the default rather than disabling the cache.
    pub fn from_env(prefix: &str, default_seconds: u64) -> Self {
        let key = format!("{prefix}_CATALOG_REFRESH_SECONDS");
        let seconds = std::env::var(&key)
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(default_seconds);
        Self::new(seconds)
    }

    /// Whether the refresher should run at all.
    pub fn enabled(&self) -> bool {
        self.interval > Duration::ZERO
    }
}

/// Drives one [`CatalogCache`] from a timer and from write-path signals.
pub struct CatalogRefresher<T: Send + Sync + 'static, L: CatalogLoader<Item = T>> {
    cache: Arc<CatalogCache<T>>,
    loader: Arc<L>,
    config: CatalogRefreshConfig,
    shutdown: Arc<Notify>,
    handle: RwLock<Option<JoinHandle<()>>>,
}

impl<T: Send + Sync + 'static, L: CatalogLoader<Item = T>> CatalogRefresher<T, L> {
    /// Build a refresher for one cache and loader.
    pub fn new(cache: Arc<CatalogCache<T>>, loader: Arc<L>, config: CatalogRefreshConfig) -> Self {
        Self {
            cache,
            loader,
            config,
            shutdown: Arc::new(Notify::new()),
            handle: RwLock::new(None),
        }
    }

    /// The cache this refresher maintains.
    pub fn cache(&self) -> Arc<CatalogCache<T>> {
        self.cache.clone()
    }

    /// Run one fill now and publish it; used by startup and by focused tests.
    pub async fn refresh_once(&self) -> Result<(), String> {
        let started = std::time::Instant::now();
        self.cache.attempts.fetch_add(1, Ordering::Relaxed);
        match self.loader.fill().await {
            Ok((generation, item)) => {
                self.cache.publish(generation, item);
                let elapsed = started.elapsed().as_millis() as u64;
                self.cache
                    .last_duration_millis
                    .store(elapsed, Ordering::Relaxed);
                tracing::debug!(
                    target: "sdkwork.web.catalog_cache",
                    label = self.cache.label(),
                    generation,
                    elapsed_ms = elapsed,
                    "catalog snapshot published"
                );
                Ok(())
            }
            Err(error) => {
                self.cache.failures.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    target: "sdkwork.web.catalog_cache",
                    label = self.cache.label(),
                    error = %error,
                    "catalog snapshot fill failed; keeping the last published snapshot"
                );
                Err(error)
            }
        }
    }

    /// One tick: probe the generation, refill only when it moved or a write asked.
    async fn tick(&self) {
        if !self.cache.is_dirty() {
            match self.loader.probe().await {
                Ok(Some(published)) if published == self.cache.generation() => return,
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(
                        target: "sdkwork.web.catalog_cache",
                        label = self.cache.label(),
                        error = %error,
                        "catalog generation probe failed; refilling to stay correct"
                    );
                }
            }
        }
        let _ = self.refresh_once().await;
    }

    fn spawn_loop(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let interval = self.config.interval;
        let debounce = self.config.dirty_debounce;
        let shutdown = self.shutdown.clone();
        let cache = self.cache.clone();
        let handle = tokio::spawn(async move {
            // Spread replicas across the interval so they never probe in lockstep.
            let jitter = fleet_jitter(interval);
            if !jitter.is_zero() {
                tokio::time::sleep(jitter).await;
            }
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Some(this) = weak.upgrade() {
                            this.tick().await;
                        } else {
                            break;
                        }
                    }
                    _ = cache.notify.notified() => {
                        // A write marked the cache dirty: debounce so a bulk import
                        // that marks thousands of rows costs one rebuild.
                        tokio::time::sleep(debounce).await;
                        if let Some(this) = weak.upgrade() {
                            if this.cache.is_dirty() {
                                let _ = this.refresh_once().await;
                            }
                        } else {
                            break;
                        }
                    }
                    _ = shutdown.notified() => break,
                }
            }
        });
        *self
            .handle
            .write()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(handle);
    }

    async fn stop(&self) {
        self.shutdown.notify_waiters();
        let handle = self
            .handle
            .write()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(10), handle).await;
        }
    }
}

impl<T: Send + Sync + 'static, L: CatalogLoader<Item = T>> WebFrameworkLifecycle
    for CatalogRefresher<T, L>
{
    fn on_startup(&self) -> LifecycleFuture<'_> {
        Box::pin(async move {
            if !self.config.enabled() {
                tracing::info!(
                    target: "sdkwork.web.catalog_cache",
                    label = self.cache.label(),
                    "catalog refresher disabled by configuration"
                );
                return Ok(());
            }
            if self.config.warm_on_startup {
                // A failed warm-up must not fail the boot: readers fall back to the
                // direct statement and the next tick retries.
                if let Err(error) = self.refresh_once().await {
                    tracing::warn!(
                        target: "sdkwork.web.catalog_cache",
                        label = self.cache.label(),
                        error = %error,
                        "catalog warm-up failed; serving direct reads until the next tick"
                    );
                }
            }
            Ok(())
        })
    }

    fn on_shutdown(&self) -> LifecycleFuture<'_> {
        Box::pin(async move {
            self.stop().await;
            Ok(())
        })
    }
}

impl<T: Send + Sync + 'static, L: CatalogLoader<Item = T>> CatalogRefresher<T, L> {
    /// Start the timer immediately instead of waiting for `on_startup`.
    ///
    /// Services that do not use [`crate::serve_with_lifecycle`] call this from
    /// their own bootstrap; the warm fill still runs first.
    pub async fn start(self: &Arc<Self>) {
        if !self.config.enabled() {
            return;
        }
        if self.config.warm_on_startup && self.cache.load().is_none() {
            let _ = self.refresh_once().await;
        }
        self.spawn_loop();
    }
}

/// Per-process start offset inside the refresh interval.
///
/// Replicas share one database, so a fleet that ticks in lockstep turns every
/// interval into a probe burst. The offset is derived from the process id, which
/// is stable for the life of the process and cheap to obtain.
fn fleet_jitter(interval: Duration) -> Duration {
    let millis = interval.as_millis() as u64;
    if millis == 0 {
        return Duration::ZERO;
    }
    let pid = std::process::id() as u64;
    let spread = pid.wrapping_mul(2_654_435_761) % millis.max(1);
    Duration::from_millis(spread)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct FakeLoader {
        generation: AtomicU64,
        fills: AtomicUsize,
        probes: AtomicUsize,
        fail: AtomicBool,
    }

    impl FakeLoader {
        fn new(generation: u64) -> Arc<Self> {
            Arc::new(Self {
                generation: AtomicU64::new(generation),
                fills: AtomicUsize::new(0),
                probes: AtomicUsize::new(0),
                fail: AtomicBool::new(false),
            })
        }
    }

    #[async_trait]
    impl CatalogLoader for FakeLoader {
        type Item = u64;

        async fn probe(&self) -> Result<Option<u64>, String> {
            self.probes.fetch_add(1, Ordering::SeqCst);
            Ok(Some(self.generation.load(Ordering::SeqCst)))
        }

        async fn fill(&self) -> Result<(u64, u64), String> {
            if self.fail.load(Ordering::SeqCst) {
                return Err("boom".to_string());
            }
            self.fills.fetch_add(1, Ordering::SeqCst);
            let generation = self.generation.load(Ordering::SeqCst);
            Ok((generation, generation * 10))
        }
    }

    fn refresher(
        loader: Arc<FakeLoader>,
        seconds: u64,
    ) -> (
        Arc<CatalogCache<u64>>,
        Arc<CatalogRefresher<u64, FakeLoader>>,
    ) {
        let cache = Arc::new(CatalogCache::new("test"));
        let refresher = Arc::new(CatalogRefresher::new(
            cache.clone(),
            loader,
            CatalogRefreshConfig::new(seconds),
        ));
        (cache, refresher)
    }

    #[tokio::test]
    async fn publishes_generation_and_value() {
        let loader = FakeLoader::new(7);
        let (cache, refresher) = refresher(loader.clone(), 60);
        assert!(cache.load().is_none());
        refresher.refresh_once().await.expect("fill");
        assert_eq!(Some(70), cache.load().map(|value| *value));
        assert_eq!(7, cache.generation());
        assert!(!cache.is_dirty());
        assert_eq!(1, loader.fills.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_failed_fill_keeps_the_published_snapshot() {
        let loader = FakeLoader::new(3);
        let (cache, refresher) = refresher(loader.clone(), 60);
        refresher.refresh_once().await.expect("first fill");
        loader.fail.store(true, Ordering::SeqCst);
        assert!(refresher.refresh_once().await.is_err());
        assert_eq!(Some(30), cache.load().map(|value| *value));
        assert_eq!(3, cache.generation());
        assert_eq!(1, cache.failures());
    }

    #[tokio::test]
    async fn an_unchanged_generation_skips_the_fill() {
        let loader = FakeLoader::new(5);
        let (cache, refresher) = refresher(loader.clone(), 60);
        refresher.refresh_once().await.expect("first fill");
        cache.publish(5, 50);
        refresher.tick().await;
        assert_eq!(1, loader.fills.load(Ordering::SeqCst));
        assert_eq!(1, loader.probes.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_moved_generation_refills() {
        let loader = FakeLoader::new(5);
        let (cache, refresher) = refresher(loader.clone(), 60);
        refresher.refresh_once().await.expect("first fill");
        loader.generation.store(6, Ordering::SeqCst);
        refresher.tick().await;
        assert_eq!(2, loader.fills.load(Ordering::SeqCst));
        assert_eq!(6, cache.generation());
        assert_eq!(Some(60), cache.load().map(|value| *value));
    }

    #[tokio::test]
    async fn a_dirty_cache_refills_without_probing() {
        let loader = FakeLoader::new(5);
        let (cache, refresher) = refresher(loader.clone(), 60);
        refresher.refresh_once().await.expect("first fill");
        cache.mark_dirty();
        refresher.tick().await;
        assert_eq!(2, loader.fills.load(Ordering::SeqCst));
        assert_eq!(0, loader.probes.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn age_and_staleness_track_the_publication() {
        let cache: CatalogCache<u64> = CatalogCache::new("age");
        assert!(cache.age().is_none());
        assert!(cache.is_stale(Duration::from_secs(1)));
        cache.publish(1, 1);
        let age = cache.age().expect("published");
        assert!(age < Duration::from_secs(5));
        assert!(!cache.is_stale(Duration::from_secs(1)));
    }

    #[tokio::test]
    async fn zero_interval_disables_the_refresher() {
        let loader = FakeLoader::new(1);
        let (_, refresher) = refresher(loader.clone(), 0);
        refresher.on_startup().await.expect("startup");
        assert_eq!(0, loader.fills.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn startup_warms_the_snapshot_before_returning() {
        let loader = FakeLoader::new(2);
        let (cache, refresher) = refresher(loader.clone(), 60);
        refresher.on_startup().await.expect("startup");
        assert_eq!(Some(20), cache.load().map(|value| *value));
    }

    #[tokio::test]
    async fn env_override_reads_seconds() {
        std::env::set_var("SDKWORK_TEST_CATALOG_REFRESH_SECONDS", "17");
        let config = CatalogRefreshConfig::from_env("SDKWORK_TEST", 30);
        std::env::remove_var("SDKWORK_TEST_CATALOG_REFRESH_SECONDS");
        assert_eq!(Duration::from_secs(17), config.interval);
        assert!(config.enabled());
    }

    #[test]
    fn fleet_jitter_stays_inside_the_interval() {
        let interval = Duration::from_secs(30);
        assert!(fleet_jitter(interval) < interval);
        assert!(fleet_jitter(Duration::ZERO).is_zero());
    }

    #[test]
    fn describe_state_reports_publication() {
        let cache: CatalogCache<u64> = CatalogCache::new("plugins");
        assert!(describe_state(&cache, Duration::from_secs(30)).contains("not published yet"));
        cache.publish(4, 1);
        assert!(describe_state(&cache, Duration::from_secs(30)).contains("generation=4"));
    }
}
