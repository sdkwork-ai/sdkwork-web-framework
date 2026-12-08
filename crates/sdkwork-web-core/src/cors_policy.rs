//! Dynamic CORS policy resolution (extension point EP-16).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use crate::error::WebFrameworkError;
use crate::request_context::{WebApiSurface, WebEnvironment};
use crate::security::CorsPolicy;
use async_trait::async_trait;

/// Inputs available at the Cors pipeline stage (before authentication).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorsPolicyContext {
    pub tenant_id: Option<String>,
    pub environment: WebEnvironment,
    pub api_surface: WebApiSurface,
    pub origin: Option<String>,
}

impl CorsPolicyContext {
    pub fn tenant_scope(&self) -> &str {
        self.tenant_id
            .as_deref()
            .filter(|value| !value.is_empty())
            .unwrap_or("0")
    }

    pub fn environment_label(&self) -> &'static str {
        match self.environment {
            WebEnvironment::Prod => "prod",
            WebEnvironment::Test => "test",
            WebEnvironment::Dev => "dev",
        }
    }
}

/// Optional overlay on top of [`SecurityPolicy::cors`] (EP-16).
#[async_trait]
pub trait DynamicCorsPolicySource: Send + Sync {
    async fn resolve(
        &self,
        ctx: &CorsPolicyContext,
    ) -> Result<Option<CorsPolicy>, WebFrameworkError>;
}

/// No-op dynamic source — static [`SecurityPolicy::cors`] only.
#[derive(Clone, Debug, Default)]
pub struct NoOpDynamicCorsPolicySource;

#[async_trait]
impl DynamicCorsPolicySource for NoOpDynamicCorsPolicySource {
    async fn resolve(
        &self,
        _ctx: &CorsPolicyContext,
    ) -> Result<Option<CorsPolicy>, WebFrameworkError> {
        Ok(None)
    }
}

/// Process-wide dynamic CORS source.
///
/// `WEB_FRAMEWORK_SPEC.md` §12 requires every mounted API router to resolve the
/// same origin set: an outer gateway and the dependency routers embedded inside
/// it must never disagree about an `Origin`. A process host registers the
/// deployment's source here once; every [`WebCallRuntime`](crate::WebCallRuntime)
/// that did not opt into its own source then consults it, so a policy written
/// after startup also reaches embedded modules that were assembled from their
/// own static `SecurityPolicy`.
///
/// Last registration wins: the outer host finalizes its layer last, so its
/// (broader) deployment floor is the one embedded modules inherit.
fn process_source() -> &'static RwLock<Option<Arc<dyn DynamicCorsPolicySource>>> {
    static SOURCE: OnceLock<RwLock<Option<Arc<dyn DynamicCorsPolicySource>>>> = OnceLock::new();
    SOURCE.get_or_init(|| RwLock::new(None))
}

/// Registers the process-wide dynamic CORS source.
pub fn set_process_cors_policy_source(source: Arc<dyn DynamicCorsPolicySource>) {
    let mut guard = process_source()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = Some(source);
}

/// Registers the process-wide source only when the host did not provide one.
///
/// Returns `true` when the given source became the process source.
pub fn ensure_process_cors_policy_source(source: Arc<dyn DynamicCorsPolicySource>) -> bool {
    let mut guard = process_source()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_some() {
        return false;
    }
    *guard = Some(source);
    true
}

/// Removes the process-wide source (test isolation and in-process reload).
pub fn clear_process_cors_policy_source() {
    let mut guard = process_source()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = None;
}

/// Returns the process-wide dynamic CORS source, when one was registered.
#[must_use]
pub fn process_cors_policy_source() -> Option<Arc<dyn DynamicCorsPolicySource>> {
    process_source()
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

fn policy_epoch() -> &'static AtomicU64 {
    static EPOCH: AtomicU64 = AtomicU64::new(0);
    &EPOCH
}

/// Current process-wide policy generation.
///
/// Caching sources compare it against the generation they cached, so a writer
/// (or a `LISTEN` listener) can invalidate every cached decision in one call.
#[must_use]
pub fn process_cors_policy_epoch() -> u64 {
    policy_epoch().load(Ordering::Acquire)
}

/// Invalidates every process-wide cached CORS decision.
///
/// Called by the policy writer when it shares the process, and by the change
/// listener when the database publishes `sdkwork_cors_policy_changed`.
pub fn invalidate_process_cors_policy_cache() {
    policy_epoch().fetch_add(1, Ordering::AcqRel);
}

/// Merges a resolved overlay onto one layer's static floor.
///
/// Origins, methods, and the request/response header allowlists are unioned
/// (floor first, de-duplicated), so an operator can extend what the deployment
/// allows but can never narrow the floor. The boolean flags come from the
/// overlay, which already resolved the production posture; `max-age` is the
/// overlay's explicit value (otherwise the floor's), and Private Network Access
/// is enabled when either layer enables it.
#[must_use]
pub fn merge_cors_policies(floor: &CorsPolicy, overlay: &CorsPolicy) -> CorsPolicy {
    let mut merged = floor.clone();
    for origin in &overlay.allowed_origins {
        if !merged
            .allowed_origins
            .iter()
            .any(|known| known.eq_ignore_ascii_case(origin))
        {
            merged.allowed_origins.push(origin.clone());
        }
    }
    for method in &overlay.allowed_methods {
        if !merged.allowed_methods.contains(method) {
            merged.allowed_methods.push(method.clone());
        }
    }
    merge_header_names(&mut merged.allowed_headers, &overlay.allowed_headers);
    merge_header_names(&mut merged.expose_headers, &overlay.expose_headers);
    merged.allow_all_origins = overlay.allow_all_origins;
    merged.allow_credentials = overlay.allow_credentials;
    merged.max_age = overlay.max_age.or(merged.max_age);
    merged.allow_private_network = overlay.allow_private_network || merged.allow_private_network;
    merged
}

fn merge_header_names(target: &mut Vec<String>, additions: &[String]) {
    for header in additions {
        if !target
            .iter()
            .any(|known| known.eq_ignore_ascii_case(header))
        {
            target.push(header.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(origins: &[&str], allow_all: bool, credentials: bool) -> CorsPolicy {
        CorsPolicy {
            allow_all_origins: allow_all,
            allow_credentials: credentials,
            allowed_origins: origins.iter().map(|value| (*value).to_owned()).collect(),
            ..CorsPolicy::default()
        }
    }

    /// A store overlay as the readers build it: only the fields the operator
    /// configured, everything else empty so the merge stays additive.
    fn overlay(
        origins: &[&str],
        methods: &[&str],
        headers: &[&str],
        expose: &[&str],
        max_age: Option<u64>,
        private_network: bool,
    ) -> CorsPolicy {
        CorsPolicy {
            allow_all_origins: false,
            allowed_origins: origins.iter().map(|value| (*value).to_owned()).collect(),
            allowed_methods: methods
                .iter()
                .filter_map(|value| value.parse().ok())
                .collect(),
            allowed_headers: headers.iter().map(|value| (*value).to_owned()).collect(),
            expose_headers: expose.iter().map(|value| (*value).to_owned()).collect(),
            allow_credentials: true,
            max_age,
            allow_private_network: private_network,
            ..CorsPolicy::default()
        }
    }

    #[test]
    fn merge_unions_origins_and_keeps_the_floor_headers() {
        let mut floor = policy(&["https://app.example.com"], false, true);
        floor.allowed_headers = vec!["x-floor-header".to_owned()];
        let overlay = overlay(
            &["https://added.example.com"],
            &[],
            &["x-operator-header"],
            &[],
            None,
            false,
        );
        let merged = merge_cors_policies(&floor, &overlay);
        assert_eq!(
            vec![
                "https://app.example.com".to_owned(),
                "https://added.example.com".to_owned()
            ],
            merged.allowed_origins
        );
        assert!(merged
            .allowed_headers
            .contains(&"x-floor-header".to_owned()));
        assert!(merged
            .allowed_headers
            .contains(&"x-operator-header".to_owned()));
    }

    #[test]
    fn merge_takes_the_overlay_flags() {
        let floor = policy(&[], true, true);
        let mut overlay = overlay(&[], &[], &[], &[], None, false);
        overlay.allow_credentials = false;
        let merged = merge_cors_policies(&floor, &overlay);
        assert!(!merged.allow_all_origins);
        assert!(!merged.allow_credentials);
    }

    #[test]
    fn merge_is_idempotent_for_an_already_merged_overlay() {
        let floor = policy(&["https://app.example.com"], false, true);
        let overlay = overlay(
            &["https://app.example.com", "https://added.example.com"],
            &["GET"],
            &["x-added"],
            &["etag"],
            Some(600),
            true,
        );
        let once = merge_cors_policies(&floor, &overlay);
        let twice = merge_cors_policies(&floor, &once);
        assert_eq!(once.allowed_origins, twice.allowed_origins);
        assert_eq!(once.allowed_methods, twice.allowed_methods);
        assert_eq!(once.allowed_headers, twice.allowed_headers);
        assert_eq!(once.max_age, twice.max_age);
        assert_eq!(once.allow_private_network, twice.allow_private_network);
    }

    #[test]
    fn merge_carries_methods_expose_headers_max_age_and_private_network() {
        let mut floor = policy(&["https://app.example.com"], false, true);
        floor.expose_headers = vec!["etag".to_owned()];
        let overlay = overlay(
            &[],
            &["GET", "POST"],
            &[],
            &["x-trace-id"],
            Some(7200),
            true,
        );
        let merged = merge_cors_policies(&floor, &overlay);
        assert!(merged.allowed_methods.contains(&axum::http::Method::GET));
        assert!(merged.allowed_methods.contains(&axum::http::Method::POST));
        assert!(merged.expose_headers.contains(&"etag".to_owned()));
        assert!(merged.expose_headers.contains(&"x-trace-id".to_owned()));
        assert_eq!(Some(7200), merged.max_age);
        assert!(merged.allow_private_network);
    }

    /// A dependency layer assembled with its own static `SecurityPolicy` (the
    /// embedded-module case) must admit an origin that only the deployment's
    /// stored policy declares, and must keep rejecting everything else.
    #[tokio::test]
    async fn embedded_layer_without_its_own_source_applies_the_process_source() {
        use crate::api_chain::{WebCallInterceptor, WebCallRuntime, WebCallState};
        use crate::interceptors::{StandardWebCallInterceptor, StandardWebCallInterceptorKind};
        use crate::request_context::WebApiSurface;
        use crate::{DefaultWebRequestContextResolver, SecurityPolicy};
        use axum::body::Body;
        use axum::extract::Request;

        struct OverlaySource;

        #[async_trait]
        impl DynamicCorsPolicySource for OverlaySource {
            async fn resolve(
                &self,
                _ctx: &CorsPolicyContext,
            ) -> Result<Option<CorsPolicy>, WebFrameworkError> {
                Ok(Some(CorsPolicy {
                    allowed_origins: vec!["https://overlay.example".to_owned()],
                    allow_credentials: true,
                    ..CorsPolicy::default()
                }))
            }
        }

        static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        clear_process_cors_policy_source();
        set_process_cors_policy_source(std::sync::Arc::new(OverlaySource));

        let floor = policy(&["https://floor.example"], false, true);
        let runtime = WebCallRuntime::development(DefaultWebRequestContextResolver::default())
            .with_security_policy(SecurityPolicy {
                cors: floor.clone(),
                ..SecurityPolicy::default()
            });
        let interceptor = StandardWebCallInterceptor::new(StandardWebCallInterceptorKind::Cors);

        for (origin, allowed) in [
            ("https://floor.example", true),
            ("https://overlay.example", true),
            ("https://evil.example", false),
        ] {
            let mut request = Request::builder()
                .uri("/app/v3/api/things")
                .header("origin", origin)
                .body(Body::empty())
                .expect("request");
            let mut state = WebCallState::from_request(&request);
            state.api_surface = WebApiSurface::AppApi;
            state.public_path = false;
            let outcome = interceptor.before(&mut state, &mut request, &runtime).await;
            assert_eq!(
                allowed,
                outcome.is_ok(),
                "origin `{origin}` acceptance must follow the merged policy"
            );
            if allowed {
                let effective = runtime.effective_cors(&state);
                assert!(
                    effective.allows_origin_value(origin),
                    "`{origin}` must be present in the effective policy"
                );
            }
        }

        clear_process_cors_policy_source();
    }
}
