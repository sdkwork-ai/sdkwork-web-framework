//! Owner-change listener shared by every API host using deploy admission.
//!
//! The Deploy owner publishes a transaction-local `pg_notify` on
//! [`DEPLOY_APP_CHANGE_CHANNEL`]. Notifications carry only application identity
//! and version; the handler invalidates local state and re-reads the owner
//! source, so a notification can never inject status or credentials.

use async_trait::async_trait;
use sdkwork_web_core::{
    install_process_deploy_admission_defaults, AdmissionSnapshot, DeployAppInvalidator,
    DeployAppPolicy, DeployAppPolicyCache, DeployAppSource, DeployApplication,
    DeployCredentialVerifier, HttpRouteManifest, ProcessDeployAppAdmissionDefaults,
};
use std::sync::Arc;
use std::time::Duration;

/// PostgreSQL channel published by Deploy owner transactions.
pub const DEPLOY_APP_CHANGE_CHANNEL: &str = "sdkwork_deploy_app_changed";
/// Default admission cache refresh interval shared by every API host.
pub const DEPLOY_APP_REFRESH_INTERVAL_SECONDS: u64 = 900;
/// Default admission cache capacity shared by every API host.
pub const DEPLOY_APP_CACHE_CAPACITY: usize = 4096;

/// Configuration for one API host's deploy application admission cache.
#[derive(Clone, Debug)]
pub struct DeployAppAdmissionConfig {
    pub environment: String,
    pub refresh_seconds: u64,
    pub cache_capacity: usize,
    /// Optional framework Redis adapter URL for distributed replicas.
    pub redis_url: Option<String>,
}

impl DeployAppAdmissionConfig {
    pub fn new(environment: impl Into<String>) -> Self {
        Self {
            environment: environment.into(),
            refresh_seconds: DEPLOY_APP_REFRESH_INTERVAL_SECONDS,
            cache_capacity: DEPLOY_APP_CACHE_CAPACITY,
            redis_url: None,
        }
    }
    pub fn redis_url(mut self, redis_url: Option<String>) -> Self {
        self.redis_url = redis_url;
        self
    }
}

/// Assembled deploy admission runtime: the policy to install on
/// `WebFrameworkBuilder::operation_admission` plus background tasks the host
/// must retain for the process lifetime.
pub struct DeployAppAdmission {
    pub policy: Arc<dyn DeployAppPolicy>,
    pub cache: Arc<DeployAppPolicyCache>,
    pub expire: tokio::task::JoinHandle<()>,
    pub listener: tokio::task::JoinHandle<()>,
}

/// Compose the framework admission cache, optional Redis L2 store, periodic
/// refresh task, and owner-change listener for any API host.
pub async fn build_deploy_app_admission(
    source: Arc<dyn DeployAppSource>,
    routes: HttpRouteManifest,
    config: DeployAppAdmissionConfig,
) -> Result<DeployAppAdmission, String> {
    if !(1..=86400).contains(&config.refresh_seconds) || config.cache_capacity == 0 {
        return Err("invalid deploy status cache configuration".into());
    }
    let base = DeployAppPolicyCache::new(source, config.refresh_seconds, config.cache_capacity);
    let cache = match config
        .redis_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
    {
        Some(url) => {
            #[cfg(feature = "redis")]
            {
                let backend = crate::redis_stores::RedisDeployAppRefreshBackend::connect_staged(
                    url,
                    &config.environment,
                )
                .await?;
                base.with_refresh_backend(Arc::new(backend))
            }
            #[cfg(not(feature = "redis"))]
            {
                let _ = url;
                return Err(
                    "deploy admission Redis requires the web bootstrap `redis` feature".into(),
                );
            }
        }
        None => base,
    };
    cache.with_routes(routes);
    let (expire, listener) = cache.start_background();
    let policy: Arc<dyn DeployAppPolicy> = cache.clone();
    Ok(DeployAppAdmission {
        policy,
        cache,
        expire,
        listener,
    })
}

/// Read-only platform projection of the Deploy owner table used as the default
/// source for independent API hosts. Deploy remains the only writer.
#[derive(Clone)]
pub struct PostgresDeployAppSource {
    pool: sqlx::PgPool,
}

impl PostgresDeployAppSource {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl DeployAppSource for PostgresDeployAppSource {
    async fn load(&self, tenant: &str, app: &str) -> Result<Option<DeployApplication>, String> {
        Ok(DeployAppSource::snapshot(self, tenant, app)
            .await?
            .application)
    }
    async fn snapshot(&self, tenant: &str, app: &str) -> Result<AdmissionSnapshot, String> {
        let tenant_id = tenant
            .parse::<i64>()
            .map_err(|_| "deploy admission tenant must be numeric".to_owned())?;
        if app.is_empty() || !app.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("deploy admission application must be numeric".into());
        }
        let row: Option<(String, String, i64)> = sqlx::query_as(
            "SELECT a.app_status, a.uuid, a.version FROM deploy_app a
             WHERE a.tenant_id = $1 AND CAST(a.id AS TEXT) = $2 AND a.deleted_at IS NULL",
        )
        .bind(tenant_id)
        .bind(app)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| "deploy admission owner lookup failed".to_owned())?;
        Ok(match row {
            Some((status, uuid, version)) => AdmissionSnapshot {
                application: Some(DeployApplication {
                    id: app.to_owned(),
                    tenant_id: tenant.to_owned(),
                    app_status: status,
                }),
                revision: version,
                uuid: Some(uuid),
            },
            None => AdmissionSnapshot {
                application: None,
                revision: 0,
                uuid: None,
            },
        })
    }
    async fn listen(&self, invalidator: DeployAppInvalidator) -> Result<(), String> {
        listen_for_deploy_app_changes(&self.pool, invalidator).await
    }
}

static PROCESS_DEPLOY_ADMISSION_TASKS: std::sync::OnceLock<
    std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
> = std::sync::OnceLock::new();

/// Synchronous variant for resolver constructors that already hold a
/// PostgreSQL pool. Requires an active Tokio runtime for the periodic refresh
/// and owner-change listener tasks.
pub fn install_process_postgres_deploy_admission_sync(
    pool: sqlx::PgPool,
    _environment: &str,
    trusted_issuers: Vec<String>,
    credential_verifier: Arc<dyn DeployCredentialVerifier>,
) -> Result<(), String> {
    if sdkwork_web_core::process_deploy_admission_defaults().is_some() {
        return Ok(());
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return Err("deploy admission defaults require an active Tokio runtime".into());
    }
    let source = Arc::new(PostgresDeployAppSource::new(pool));
    let cache = DeployAppPolicyCache::new(
        source,
        DEPLOY_APP_REFRESH_INTERVAL_SECONDS,
        DEPLOY_APP_CACHE_CAPACITY,
    );
    let (expire, listener) = cache.start_background();
    let tasks = PROCESS_DEPLOY_ADMISSION_TASKS.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    if let Ok(mut guard) = tasks.lock() {
        guard.push(expire);
        guard.push(listener);
    }
    let policy: Arc<dyn DeployAppPolicy> = cache;
    install_process_deploy_admission_defaults(ProcessDeployAppAdmissionDefaults {
        policy,
        trusted_issuers,
        credential_verifier,
    })
}

/// Install the default deploy admission policy for this process from the
/// application's shared PostgreSQL pool. Idempotent per process; subsequent
/// calls leave the first installed policy in place.
pub async fn install_process_postgres_deploy_admission(
    pool: sqlx::PgPool,
    environment: &str,
    trusted_issuers: Vec<String>,
    credential_verifier: Arc<dyn DeployCredentialVerifier>,
) -> Result<(), String> {
    if sdkwork_web_core::process_deploy_admission_defaults().is_some() {
        return Ok(());
    }
    let source = Arc::new(PostgresDeployAppSource::new(pool));
    let mut config = DeployAppAdmissionConfig::new(environment);
    config.redis_url = std::env::var("SDKWORK_WEB_DEPLOY_ADMISSION_REDIS_URL")
        .ok()
        .filter(|url| !url.trim().is_empty());
    let admission = build_deploy_app_admission(source, HttpRouteManifest::new(&[]), config).await?;
    // Keep the periodically refreshing tasks alive for the process lifetime.
    let tasks = PROCESS_DEPLOY_ADMISSION_TASKS.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    if let Ok(mut guard) = tasks.lock() {
        guard.push(admission.expire);
        guard.push(admission.listener);
    }
    install_process_deploy_admission_defaults(ProcessDeployAppAdmissionDefaults {
        policy: admission.policy,
        trusted_issuers,
        credential_verifier,
    })
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Change {
    deploy_application_id: i64,
    uuid: String,
    tenant_id: i64,
    version: i64,
}

/// Subscribe to owner transactions. A reconnection drops copies before reading.
pub async fn listen_for_deploy_app_changes(
    pool: &sqlx::PgPool,
    invalidator: DeployAppInvalidator,
) -> Result<(), String> {
    let mut listener = tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::postgres::PgListener::connect_with(pool),
    )
    .await
    .map_err(|_| "deploy invalidation listener connection timed out".to_owned())?
    .map_err(|error| error.to_string())?;
    tokio::time::timeout(
        Duration::from_secs(2),
        listener.listen(DEPLOY_APP_CHANGE_CHANNEL),
    )
    .await
    .map_err(|_| "deploy invalidation listener subscribe timed out".to_owned())?
    .map_err(|error| error.to_string())?;
    // A missed notification is covered by the bounded entry lifetime.
    // On reconnect, all entries are invalidated unconditionally.
    invalidator.clear();
    if let Err(error) = invalidator.shared_clear().await {
        tracing::warn!(%error, "shared deploy copies could not be cleared on listener reconnect; retrying the connection");
        return Err(error);
    }
    loop {
        let notification =
            match tokio::time::timeout(Duration::from_secs(30), listener.recv()).await {
                Ok(Ok(notification)) => notification,
                Ok(Err(error)) => return Err(error.to_string()),
                // Silence on the notification channel is normal. PgListener owns
                // the underlying connection liveness; timing out here must not
                // tear down the subscription and wipe the admission cache.
                Err(_) => continue,
            };
        let changed = serde_json::from_str::<Change>(notification.payload())
            .map_err(|_| "malformed deploy application change notification".to_owned())?;
        if changed.deploy_application_id > 0 && changed.tenant_id > 0 && changed.version > 0 {
            let tenant = changed.tenant_id.to_string();
            let id = changed.deploy_application_id.to_string();
            // The database row is authoritative, not this payload.
            let _ = (&changed.uuid, changed.version);
            invalidator.handle_change(&tenant, &id).await?;
        }
    }
}
