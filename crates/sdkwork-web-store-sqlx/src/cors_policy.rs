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
/// Row precedence for one pipeline environment.
///
/// The canonical lifecycle label always wins over an alias, and the aliases
/// keep their declared order. Without this, a `staging` row that happens to
/// carry a higher `version` would override the `production` row on a
/// production instance — an alias must never outrank the row it aliases.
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
                     ORDER BY (tenant_id = ?) DESC, \
                              CASE environment \
                                  WHEN ? THEN 0 WHEN ? THEN 1 WHEN ? THEN 2 ELSE 3 \
                              END, \
                              version DESC \
                     LIMIT 1",
                )
                .bind(scope.as_str())
                .bind(&candidates[0])
                .bind(&candidates[1])
                .bind(&candidates[2])
                .bind(&candidates[3])
                .bind(scope.as_str())
                .bind(&candidates[0])
                .bind(&candidates[1])
                .bind(&candidates[2])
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
                     ORDER BY (tenant_id = $1) DESC, \
                              array_position($2::text[], environment), \
                              version DESC \
                     LIMIT 1",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sqlite")]
    mod sqlite {
        use super::*;
        use sdkwork_web_core::request_context::WebApiSurface;
        use sdkwork_web_core::WebEnvironment;

        async fn seeded_pool() -> sqlx::SqlitePool {
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect("sqlite::memory:")
                .await
                .expect("sqlite memory database");
            sqlx::query(
                "CREATE TABLE stg_cors_policy (\
                    tenant_id TEXT NOT NULL,\
                    environment TEXT NOT NULL,\
                    allow_all_origins INTEGER NOT NULL DEFAULT 0,\
                    allowed_origins TEXT NOT NULL DEFAULT '[]',\
                    allowed_methods TEXT NOT NULL DEFAULT '[]',\
                    allowed_headers TEXT NOT NULL DEFAULT '[]',\
                    expose_headers TEXT NOT NULL DEFAULT '[]',\
                    max_age_seconds INTEGER,\
                    allow_private_network INTEGER NOT NULL DEFAULT 0,\
                    allow_credentials INTEGER NOT NULL DEFAULT 1,\
                    version INTEGER NOT NULL DEFAULT 1)",
            )
            .execute(&pool)
            .await
            .expect("create policy table");
            for (environment, origins, version) in [
                ("production", "[\"https://prod.example.com\"]", 1_i64),
                ("staging", "[\"https://staging.example.com\"]", 9_i64),
            ] {
                sqlx::query(
                    "INSERT INTO stg_cors_policy (tenant_id, environment, allowed_origins, version) \
                     VALUES ('0', ?, ?, ?)",
                )
                .bind(environment)
                .bind(origins)
                .bind(version)
                .execute(&pool)
                .await
                .expect("seed policy row");
            }
            pool
        }

        #[tokio::test]
        async fn canonical_environment_outranks_an_alias_with_a_higher_version() {
            let source = SqlxCorsPolicySource::new_sqlite(seeded_pool().await);
            let ctx = CorsPolicyContext {
                tenant_id: Some("0".to_owned()),
                environment: WebEnvironment::Prod,
                api_surface: WebApiSurface::AppApi,
                origin: None,
            };
            let resolved = source
                .resolve(&ctx)
                .await
                .expect("resolve")
                .expect("policy row");
            assert_eq!(
                vec!["https://prod.example.com".to_owned()],
                resolved.allowed_origins,
                "a staging alias must never outrank the production row"
            );
        }
    }

    #[cfg(feature = "postgres")]
    mod postgres {
        use super::*;
        use sdkwork_web_core::cors_policy::{
            invalidate_process_cors_policy_cache, CorsPolicyContext,
        };
        use sdkwork_web_core::request_context::WebApiSurface;
        use sdkwork_web_core::{
            CachingDynamicCorsPolicySource, DynamicPolicyCaches, WebEnvironment,
        };
        use std::time::{Duration, Instant};

        /// `LISTEN`/`NOTIFY` propagation, the exact multi-process mechanism.
        ///
        /// Two instances each own a listener and a cache; this test drives one
        /// source whose cache is primed with the old row, saves a new row, and
        /// publishes the change notification. The cache must re-read the row
        /// immediately even though its TTL is 300 seconds, which is what makes
        /// every gateway/edge replica converge without waiting for the window.
        #[tokio::test]
        #[ignore = "requires SDKWORK_CORS_SMOKE_DATABASE_URL"]
        async fn postgres_notification_refreshes_the_cached_policy_immediately() {
            let url = std::env::var("SDKWORK_CORS_SMOKE_DATABASE_URL")
                .expect("SDKWORK_CORS_SMOKE_DATABASE_URL must point at a scratch database");
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(3)
                .connect(&url)
                .await
                .expect("connect");
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS stg_cors_policy (\
                    id BIGINT PRIMARY KEY,\
                    tenant_id TEXT NOT NULL,\
                    environment TEXT NOT NULL,\
                    allow_all_origins BOOLEAN NOT NULL DEFAULT FALSE,\
                    allowed_origins JSONB NOT NULL DEFAULT '[]'::jsonb,\
                    allowed_methods JSONB NOT NULL DEFAULT '[]'::jsonb,\
                    allowed_headers JSONB NOT NULL DEFAULT '[]'::jsonb,\
                    expose_headers JSONB NOT NULL DEFAULT '[]'::jsonb,\
                    max_age_seconds INTEGER,\
                    allow_private_network BOOLEAN NOT NULL DEFAULT FALSE,\
                    allow_credentials BOOLEAN NOT NULL DEFAULT TRUE,\
                    version BIGINT NOT NULL DEFAULT 1)",
            )
            .execute(&pool)
            .await
            .expect("create table");
            sqlx::query("DELETE FROM stg_cors_policy WHERE id = 990001")
                .execute(&pool)
                .await
                .expect("cleanup id");
            sqlx::query(
                "DELETE FROM stg_cors_policy WHERE tenant_id = '0' AND environment = 'production'",
            )
            .execute(&pool)
            .await
            .expect("cleanup row");
            sqlx::query(
                "INSERT INTO stg_cors_policy (id, tenant_id, environment, allowed_origins, version) \
                 VALUES (990001, '0', 'production', '[\"https://before.example.com\"]'::jsonb, 1)",
            )
            .execute(&pool)
            .await
            .expect("seed row");

            let caches = DynamicPolicyCaches::new(Duration::from_secs(300));
            let source = CachingDynamicCorsPolicySource::new(
                Arc::new(SqlxCorsPolicySource::new_postgres(pool.clone())),
                caches.cors(),
            );
            let ctx = CorsPolicyContext {
                tenant_id: Some("0".to_owned()),
                environment: WebEnvironment::Prod,
                api_surface: WebApiSurface::AppApi,
                origin: None,
            };
            let before = source.resolve(&ctx).await.expect("resolve").expect("row");
            assert_eq!(
                vec!["https://before.example.com".to_owned()],
                before.allowed_origins
            );

            let mut listener = sqlx::postgres::PgListener::connect_with(&pool)
                .await
                .expect("listener");
            listener
                .listen(CORS_POLICY_CHANGE_CHANNEL)
                .await
                .expect("listen");
            let listener_task = tokio::spawn(async move {
                let _ = listener.recv().await;
                invalidate_process_cors_policy_cache();
            });

            sqlx::query(
                "UPDATE stg_cors_policy \
                 SET allowed_origins = '[\"https://after.example.com\"]'::jsonb, version = 2 \
                 WHERE id = 990001",
            )
            .execute(&pool)
            .await
            .expect("save row");
            sqlx::query("SELECT pg_notify($1, '2')")
                .bind(CORS_POLICY_CHANGE_CHANNEL)
                .execute(&pool)
                .await
                .expect("notify");

            let started = Instant::now();
            let deadline = started + Duration::from_secs(5);
            let mut refreshed = false;
            while Instant::now() < deadline {
                let resolved = source.resolve(&ctx).await.expect("resolve").expect("row");
                if resolved.allowed_origins == vec!["https://after.example.com".to_owned()] {
                    refreshed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            listener_task.abort();
            assert!(refreshed, "the notification must refresh the cached policy");
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the refresh must not wait for the 300s TTL"
            );

            sqlx::query("DELETE FROM stg_cors_policy WHERE id = 990001")
                .execute(&pool)
                .await
                .expect("cleanup");
        }
    }
}
