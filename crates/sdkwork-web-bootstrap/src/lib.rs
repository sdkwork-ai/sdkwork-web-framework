//! Service bootstrap: health, readiness, metrics, contract fallback, and `WebFramework` builder.

#[cfg(feature = "admin-api")]
mod admin_api;
mod api_assembly;
mod catalog_cache;
pub mod deploy_app;
mod env_config;
mod error_log;
mod fallback;
mod framework;
mod health;
mod lifecycle;
mod observability;
mod openapi;
#[cfg(feature = "otel")]
mod otel;
#[cfg(feature = "redis")]
mod redis_readiness;
#[cfg(feature = "redis")]
mod redis_stores;
mod router;
mod serve;
mod sqlx_readiness;
#[cfg(feature = "sqlx")]
mod sqlx_stores;
mod tracing_init;

#[cfg(feature = "admin-api")]
pub use admin_api::{mount_web_framework_admin_api, WebFrameworkAdminMount};
pub use api_assembly::{
    finalize_host_route_manifest, merge_route_manifest_mounts, permission_catalog,
    prepare_host_route_manifest, ApiAssemblyContribution, ApiModuleRegistry, ComposedApiAssembly,
    HostedApiAssembly, RouteManifestMount, WebModule,
};
pub use catalog_cache::{
    describe_state as describe_catalog_state, CatalogCache, CatalogLoader, CatalogRefreshConfig,
    CatalogRefresher,
};
pub use deploy_app::{
    build_deploy_app_admission, install_process_postgres_deploy_admission,
    install_process_postgres_deploy_admission_sync, listen_for_deploy_app_changes,
    DeployAppAdmission, DeployAppAdmissionConfig, PostgresDeployAppSource,
    DEPLOY_APP_CACHE_CAPACITY, DEPLOY_APP_CHANGE_CHANNEL, DEPLOY_APP_REFRESH_INTERVAL_SECONDS,
};
pub use env_config::{
    application_cors_layer_from_env, application_security_policy_from_env,
    cors_allowed_origins_from_env, cors_allowed_origins_from_process_env,
    default_region_code_from_process_env, region_code_from_env, registered_console_hosts_from_env,
    registered_console_hosts_from_lookup, registered_subdomain_hosts_from_env,
    registered_subdomain_hosts_from_lookup, security_policy_for_environment,
    web_environment_from_env, with_registered_console_hosts_from_env,
    with_registered_subdomain_hosts_from_env, WebFrameworkEnv, DEFAULT_REGION_CODE,
    SHARED_CORS_ALLOWED_ORIGINS_ENV_KEY, SHARED_CORS_CONSOLE_HOST_BASE_DOMAINS_ENV_KEY,
    SHARED_CORS_CONSOLE_HOST_LABELS_ENV_KEY, SHARED_CORS_CONSOLE_HOST_SCHEMES_ENV_KEY,
    SHARED_CORS_CONSOLE_HOST_SUFFIX_ENV_KEY, SHARED_CORS_SUBDOMAIN_BASE_DOMAINS_ENV_KEY,
    SHARED_CORS_SUBDOMAIN_SCHEMES_ENV_KEY, SHARED_REGION_CODE_ENV_KEY,
};
pub use error_log::{
    build_error_log_layer, default_application_code, log_directory_env_key,
    resolve_error_log_directory, sanitize_application_code, ErrorLogConfig, ErrorLogError,
    ERROR_LOG_FILE_NAME,
};
pub use fallback::{contract_fallback_handler, ContractFallbackConfig};
pub use framework::{WebFramework, WebFrameworkBuilder};
pub use health::{
    healthz_handler, infra_public_path_prefixes, livez_handler, readyz_handler, AlwaysReady,
    CompositeReadinessCheck, ReadinessCheck, ReadinessFuture, READINESS_DEPENDENCY_UNAVAILABLE,
};
pub use lifecycle::{
    CompositeWebFrameworkLifecycle, NoOpWebFrameworkLifecycle, WebFrameworkLifecycle,
};
pub use observability::{metrics_handler, HttpMetricsRegistry};
pub use openapi::{mount_openapi_json, OpenApiMount};
#[cfg(feature = "otel")]
pub use otel::init_otel_tracing;
#[cfg(feature = "redis")]
pub use redis_readiness::RedisReadinessCheck;
#[cfg(feature = "redis")]
pub use redis_stores::{
    shared_concurrent_admission_store, shared_idempotency_store, shared_rate_limit_store,
    RedisConcurrentAdmissionStore, RedisDeployAppRefreshBackend, RedisIdempotencyStore,
    RedisRateLimitStore,
};
pub use router::{
    assemble_multi_surface_router, mount_infra_routes, service_router, ServiceRouterConfig,
};
#[cfg(feature = "sqlx-sqlite")]
pub use sdkwork_web_store_sqlx::connect_sqlite;
pub use serve::{serve, serve_with_lifecycle};
#[cfg(feature = "sqlx-sqlite")]
pub use sqlx_readiness::SqliteReadinessCheck;
pub use sqlx_readiness::{DatabasePoolReadinessCheck, PgPoolReadinessCheck};
#[cfg(feature = "sqlx")]
pub use sqlx_stores::{
    connect_postgres, shared_audit_emitter as shared_sqlx_audit_emitter,
    shared_idempotency_store as shared_sqlx_idempotency_store,
    shared_rate_limit_store as shared_sqlx_rate_limit_store, shared_security_event_emitter,
    SqlxAuditEmitter, SqlxIdempotencyStore, SqlxRateLimitStore, SqlxSecurityEventEmitter,
};
pub use tracing_init::{init_tracing, init_tracing_from_env};

pub use sdkwork_web_axum::{
    run_websocket_session, with_request_timeout, with_server_request_identity,
    with_web_request_context, AppRequestContextLayer, RequirePrincipal, WebFrameworkLayer,
    WebRequestContextExtractor, WebSocketUpgradeLayer,
};
pub use sdkwork_web_contract::{
    build_openapi_document, build_openapi_operation, build_openapi_path_item,
    infer_api_surface_from_path, openapi_extensions_for_route, ApiSurface, HttpMethod, HttpRoute,
    IamHttpRoute, RouteAuth, OPENAPI_API_SURFACE_EXTENSION, OPENAPI_RATE_LIMIT_TIER_EXTENSION,
    OPENAPI_REQUEST_CONTEXT_EXTENSION, OPENAPI_ROUTE_AUTH_EXTENSION,
};
pub use sdkwork_web_core::*;
