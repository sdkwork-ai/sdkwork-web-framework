//! Dynamic CORS policy source over the deployment's stored policy layer 3.
//!
//! `CORS_SPEC.md` §2 layer 3 is owned by `sdkwork-settings` (`stg_cors_policy`).
//! This source lets **any** framework host apply it without app-specific code:
//! [`install_process_cors_policy_source`] installs one cached source for the
//! process (when a PostgreSQL database is configured) and every mounted layer
//! merges the overlay onto its own static floor.
//!
//! Change propagation is immediate: the writer publishes
//! `sdkwork_cors_policy_changed` in the saving transaction, the listener below
//! invalidates the process cache, and the next request re-reads the row. The TTL
//! only bounds convergence when `LISTEN` is unavailable.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use sdkwork_web_core::{
    cors_policy::{CorsPolicyContext, DynamicCorsPolicySource},
    CachingDynamicCorsPolicySource, CorsPolicy, DynamicPolicyCaches, WebEnvironment,
    WebFrameworkError,
};

use crate::pool::WebStorePool;

/// PostgreSQL channel published by the settings writer after a policy save.
pub const CORS_POLICY_CHANGE_CHANNEL: &str = "sdkwork_cors_policy_changed";

/// Deployment scope shared with the writer (`sdkwork-settings`).
pub const CORS_POLICY_TENANT_SCOPE_ENV: &str = "SDKWORK_CORS_POLICY_TENANT_ID";

/// Default per-process cache TTL; notifications normally refresh sooner.
pub const CORS_POLICY_CACHE_TTL_SECS: u64 = 15;

/// One stored layer-3 row, normalized for the framework merge.
struct StoredPolicy {
    allow_all_origins: bool,
    allowed_origins: Vec<String>,
    allowed_methods: Vec<String>,
    allowed_headers: Vec<String>,
    expose_headers: Vec<String>,
    max_age_seconds: Option<i32>,
    allow_private_network: bool,
    allow_credentials: bool,
}

/// Dynamic CORS policy source backed by SQLx (`postgres` in deployments,
/// `sqlite` in the framework's local test profile).
pub struct SqlxCorsPolicySource {
    pool: WebStorePool,
    /// Whether the "policy store unavailable" warning was already logged.
    warned: AtomicBool,
}

impl SqlxCorsPolicySource {
    pub fn new(pool: WebStorePool) -> Self {
        Self {
            pool,
            warned: AtomicBool::new(false),
        }
    }

    #[cfg(feature = "sqlite")]
    pub fn new_sqlite(pool: sqlx::SqlitePool) -> Self {
        Self {
            pool: WebStorePool::Sqlite(pool),
            warned: AtomicBool::new(false),
        }
    }

    #[cfg(feature = "postgres")]
    pub fn new_postgres(pool: sqlx::PgPool) -> Self {
        Self {
            pool: WebStorePool::Postgres(pool),
            warned: AtomicBool::new(false),
        }
    }

    /// Builds a lazily connected source from the process database configuration.
    ///
    /// `None` means this process has no PostgreSQL database (`stg_cors_policy`
    /// does not exist), so the deployment floor stays authoritative.
    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn from_process_env() -> Option<Arc<Self>> {
        process_env_pool().map(|pool| Arc::new(Self::new_postgres(pool)))
    }
}

/// Deployment scope of the layer-3 row; readers fall back to the platform scope.
fn tenant_scope() -> String {
    let configured = std::env::var(CORS_POLICY_TENANT_SCOPE_ENV).unwrap_or_default();
    let configured = configured.trim();
    if configured.is_empty() {
        "0".to_owned()
    } else {
        configured.to_owned()
    }
}

/// Row environment aliases for one pipeline environment label.
///
/// The console writes the canonical lifecycle label; the pipeline resolves
/// `prod` / `test` / `dev`. Both spellings (and the staging/demo deployments
/// that share a posture) are accepted so an existing row stays effective.
fn environment_candidates(environment: &WebEnvironment) -> Vec<String> {
    let values: &[&str] = match environment {
        WebEnvironment::Prod => &["production", "prod", "staging", "live"],
        WebEnvironment::Test => &["test", "testing", "demo"],
        WebEnvironment::Dev => &["development", "dev"],
    };
    let mut candidates: Vec<String> = values.iter().map(|value| (*value).to_owned()).collect();
    // The SQLite statement binds exactly four environment labels.
    while candidates.len() < 4 {
        candidates.push(candidates[0].clone());
    }
    candidates
}

fn overlay_policy(environment: &WebEnvironment, row: StoredPolicy) -> CorsPolicy {
    CorsPolicy {
        // A production-like environment stays an exact-origin allowlist even if
        // a legacy row stored the wildcard.
        allow_all_origins: row.allow_all_origins && !matches!(environment, WebEnvironment::Prod),
        allowed_origins: row.allowed_origins,
        allowed_methods: row
            .allowed_methods
            .iter()
            .filter_map(|method| method.parse().ok())
            .collect(),
        allowed_headers: row.allowed_headers,
        expose_headers: row.expose_headers,
        allow_credentials: row.allow_credentials,
        max_age: row
            .max_age_seconds
            .filter(|seconds| *seconds >= 0)
            .map(|seconds| u64::try_from(seconds).unwrap_or(0)),
        allow_private_network: row.allow_private_network,
        ..CorsPolicy::default()
    }
}

fn decode_list(payload: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(payload).unwrap_or_default()
}

#[async_trait]
impl DynamicCorsPolicySource for SqlxCorsPolicySource {
    async fn resolve(
        &self,
        ctx: &CorsPolicyContext,
    ) -> Result<Option<CorsPolicy>, WebFrameworkError> {
        let scope = tenant_scope();
        let candidates = environment_candidates(&ctx.environment);
        match &self.pool {
            #[cfg(feature = "sqlite")]
            WebStorePool::Sqlite(pool) => {
                let row = match sqlx::query_as::<
                    _,
                    (i64, String, String, String, String, Option<i32>, i64, i64),
                >(
                    "SELECT allow_all_origins, allowed_origins, allowed_methods, \
                            allowed_headers, expose_headers, max_age_seconds, \
                            allow_private_network, allow_credentials \
                     FROM stg_cors_policy WHERE tenant_id IN (?, '0') \
                     AND environment IN (?, ?, ?, ?) \
                     ORDER BY (tenant_id = ?) DESC, version DESC LIMIT 1",
                )
                .bind(scope.as_str())
                .bind(&candidates[0])
                .bind(&candidates[1])
                .bind(&candidates[2])
                .bind(&candidates[3])
                .bind(scope.as_str())
                .fetch_optional(pool)
                .await
                {
                    Ok(row) => row,
                    Err(error) => {
                        // The deployment may not run the settings application
                        // (so the table does not exist) or may lose the
                        // database briefly. Fall back to the static floor —
                        // CORS never fails open and never fails the request.
                        if !self.warned.swap(true, Ordering::Relaxed) {
                            tracing::warn!(
                                %error,
                                "stored CORS policy unavailable; keeping the static floor",
                            );
                        }
                        return Ok(None);
                    }
                };
                self.warned.store(false, Ordering::Relaxed);
                Ok(row.map(
                    |(
                        allow_all_origins,
                        allowed,
                        methods,
                        headers,
                        expose,
                        max_age_seconds,
                        allow_private_network,
                        allow_credentials,
                    )| {
                        overlay_policy(
                            &ctx.environment,
                            StoredPolicy {
                                allow_all_origins: allow_all_origins != 0,
                                allowed_origins: decode_list(&allowed),
                                allowed_methods: decode_list(&methods),
                                allowed_headers: decode_list(&headers),
                                expose_headers: decode_list(&expose),
                                max_age_seconds,
                                allow_private_network: allow_private_network != 0,
                                allow_credentials: allow_credentials != 0,
                            },
                        )
                    },
                ))
            }
            #[cfg(feature = "postgres")]
            WebStorePool::Postgres(pool) => {
                let row = match sqlx::query_as::<
                    _,
                    (
                        bool,
                        String,
                        String,
                        String,
                        String,
                        Option<i32>,
                        bool,
                        bool,
                    ),
                >(
                    "SELECT allow_all_origins, allowed_origins::text, allowed_methods::text, \
                            allowed_headers::text, expose_headers::text, max_age_seconds, \
                            allow_private_network, allow_credentials \
                     FROM stg_cors_policy WHERE tenant_id IN ($1, '0') \
                     AND environment = ANY($2) \
                     ORDER BY (tenant_id = $1) DESC, version DESC LIMIT 1",
                )
                .bind(scope.as_str())
                .bind(candidates)
                .fetch_optional(pool)
                .await
                {
                    Ok(row) => row,
                    Err(error) => {
                        if !self.warned.swap(true, Ordering::Relaxed) {
                            tracing::warn!(
                                %error,
                                "stored CORS policy unavailable; keeping the static floor",
                            );
                        }
                        return Ok(None);
                    }
                };
                self.warned.store(false, Ordering::Relaxed);
                Ok(row.map(
                    |(
                        allow_all_origins,
                        allowed,
                        methods,
                        headers,
                        expose,
                        max_age_seconds,
                        allow_private_network,
                        allow_credentials,
                    )| {
                        overlay_policy(
                            &ctx.environment,
                            StoredPolicy {
                                allow_all_origins,
                                allowed_origins: decode_list(&allowed),
                                allowed_methods: decode_list(&methods),
                                allowed_headers: decode_list(&headers),
                                expose_headers: decode_list(&expose),
                                max_age_seconds,
                                allow_private_network,
                                allow_credentials,
                            },
                        )
                    },
                ))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Process-wide installation
// ---------------------------------------------------------------------------

/// Installs the deployment's stored CORS policy for this process.
///
/// Idempotent and side-effect free when no database is configured. Returns
/// whether a source is installed for the process (either this one or a host
/// source that was registered earlier — a host-specific source always wins).
#[cfg(feature = "postgres")]
#[must_use]
pub fn install_process_cors_policy_source() -> bool {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    *INSTALLED.get_or_init(|| {
        let Some(pool) = process_env_pool() else {
            return false;
        };
        let caches = DynamicPolicyCaches::new(Duration::from_secs(CORS_POLICY_CACHE_TTL_SECS));
        let cached = Arc::new(CachingDynamicCorsPolicySource::new(
            Arc::new(SqlxCorsPolicySource::new_postgres(pool.clone())),
            caches.cors(),
        ));
        if !sdkwork_web_core::ensure_process_cors_policy_source(cached) {
            return true;
        }
        spawn_change_listener(pool);
        true
    })
}

#[cfg(feature = "postgres")]
fn process_env_pool() -> Option<sqlx::PgPool> {
    use sdkwork_database_config::{DatabaseConfig, DatabaseEngine};

    let config = DatabaseConfig::from_env("WEB_STORE").ok()?;
    if config.engine != DatabaseEngine::Postgres {
        return None;
    }
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy(config.url.as_str())
        .ok()
}

/// Keeps this instance in sync with the writer.
///
/// `LISTEN` on [`CORS_POLICY_CHANGE_CHANNEL`] and invalidate the process cache on
/// every notification; resynchronize after each (re)connect because a change
/// committed while the listener was down is not replayed.
#[cfg(feature = "postgres")]
fn spawn_change_listener(pool: sqlx::PgPool) {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        loop {
            match sqlx::postgres::PgListener::connect_with(&pool).await {
                Ok(mut listener) => {
                    if let Err(error) = listener.listen(CORS_POLICY_CHANGE_CHANNEL).await {
                        tracing::warn!(
                            %error,
                            "failed to LISTEN for CORS policy changes; falling back to the TTL window",
                        );
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                    sdkwork_web_core::invalidate_process_cors_policy_cache();
                    loop {
                        match listener.recv().await {
                            Ok(_notification) => {
                                sdkwork_web_core::invalidate_process_cors_policy_cache();
                            }
                            Err(error) => {
                                tracing::warn!(
                                    %error,
                                    "CORS policy notification listener dropped; reconnecting",
                                );
                                break;
                            }
                        }
                    }
                }
                Err(error) => {
                    tracing::debug!(
                        %error,
                        "CORS policy notification listener unavailable; retrying",
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}
