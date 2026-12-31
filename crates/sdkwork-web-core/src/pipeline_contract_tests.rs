use crate::{
    access_token_jwt, auth_token_jwt, bootstrap_access_token_jwt, memory_idempotency_store,
    AuditEmitter, AuditFact, AuthorizationPolicy, DefaultOpenApiWebRequestContextResolver,
    DefaultWebRequestContextResolver, DomainContextInjector, HttpRouteManifest, WebAuthMode,
    WebCallInterceptorChain, WebCallRuntime, WebCallState, WebFrameworkError,
    WebFrameworkErrorKind, WebRequestContext, WebRequestContextProfile, WebRequestContextResolver,
};
use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const COMPATIBILITY_SCHEMES: &[sdkwork_web_contract::CompatibilitySecurityScheme] = &[
    sdkwork_web_contract::CompatibilitySecurityScheme::api_key_header("OpenAIKey", "X-OpenAI-Key"),
];
const COMPATIBILITY_REQUIREMENT_NAMES: &[&str] = &["OpenAIKey"];
const COMPATIBILITY_REQUIREMENTS: &[sdkwork_web_contract::CompatibilitySecurityRequirement] = &[
    sdkwork_web_contract::CompatibilitySecurityRequirement::all_of(COMPATIBILITY_REQUIREMENT_NAMES),
];
const COMPATIBILITY_AUTH: sdkwork_web_contract::CompatibilityAuth =
    sdkwork_web_contract::CompatibilityAuth::new(
        "openai-v1",
        COMPATIBILITY_SCHEMES,
        COMPATIBILITY_REQUIREMENTS,
    );

#[derive(Clone, Default)]
struct CompatibilityTestResolver(DefaultWebRequestContextResolver);

#[async_trait::async_trait]
impl WebRequestContextResolver for CompatibilityTestResolver {
    async fn resolve_api_key(
        &self,
        raw_api_key: &str,
    ) -> Result<crate::WebRequestPrincipal, WebFrameworkError> {
        self.0.resolve_api_key(raw_api_key).await
    }

    async fn resolve_dual_token(
        &self,
        raw_auth_token: &str,
        raw_access_token: &str,
    ) -> Result<crate::WebRequestPrincipal, WebFrameworkError> {
        self.0
            .resolve_dual_token(raw_auth_token, raw_access_token)
            .await
    }

    async fn resolve_access_token(
        &self,
        raw_access_token: &str,
    ) -> Result<crate::WebRequestPrincipal, WebFrameworkError> {
        self.0.resolve_access_token(raw_access_token).await
    }

    async fn resolve_compatibility(
        &self,
        external_protocol_id: &str,
        credentials: &[crate::CompatibilityCredential],
    ) -> Result<crate::WebRequestPrincipal, WebFrameworkError> {
        assert_eq!("openai-v1", external_protocol_id);
        assert_eq!("OpenAIKey", credentials[0].scheme_name);
        assert_eq!("external-secret", credentials[0].value);
        self.0.resolve_api_key(fixture_ingress_token()).await
    }
}

fn fixture_auth_header() -> String {
    format!(
        "Bearer {}",
        auth_token_jwt("100001", "30", "s-1", "appbase")
    )
}

fn fixture_access_header() -> String {
    access_token_jwt("100001", "30", "s-1", "appbase")
}

fn fixture_bootstrap_access_header() -> String {
    bootstrap_access_token_jwt("100001", "app_tenant-bootstrap")
}

fn fixture_ingress_token() -> &'static str {
    "api_key_id=internal-1;tenant_id=100001;user_id=service-drive;app_id=knowledgebase"
}

fn security_with_idempotency(
    idempotency: crate::security::IdempotencyPolicy,
) -> crate::security::SecurityPolicy {
    crate::security::SecurityPolicy {
        idempotency,
        ..crate::security::SecurityPolicy::default()
    }
}

struct CountingAuthorizationPolicy {
    calls: Arc<AtomicUsize>,
}

impl AuthorizationPolicy for CountingAuthorizationPolicy {
    fn authorize(
        &self,
        _ctx: &WebRequestContext,
        _operation_id: Option<&str>,
    ) -> Result<(), WebFrameworkError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Clone)]
struct InjectorMarker;

struct MarkerDomainInjector;

impl DomainContextInjector for MarkerDomainInjector {
    fn inject(&self, request: &mut Request, _context: &WebRequestContext) {
        request.extensions_mut().insert(InjectorMarker);
    }
}

#[tokio::test]
async fn manifest_idempotent_requires_key_without_global_policy() {
    use crate::security::IdempotencyPolicy;
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Post,
        "/app/v3/api/orders",
        "Orders",
        "createOrder",
        RouteAuth::DualToken,
    )
    .with_idempotent(true)];

    let security = security_with_idempotency(IdempotencyPolicy {
        require_for_retryable_commands: false,
        retention_secs: 60,
        max_cached_response_bytes: 1024,
        require_body_hash_for_payload: true,
    });
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES))
        .with_security_policy(security);
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/orders")
        .header("content-length", "0")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("missing idempotency key");
    assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
    assert_eq!(Some("createOrder"), state.operation_id.as_deref());
}

#[tokio::test]
async fn manifest_idempotent_bounds_key_before_store_access() {
    use crate::security::IdempotencyPolicy;
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Post,
        "/app/v3/api/orders",
        "Orders",
        "createOrder",
        RouteAuth::DualToken,
    )
    .with_idempotent(true)];

    let security = security_with_idempotency(IdempotencyPolicy {
        require_for_retryable_commands: false,
        retention_secs: 60,
        max_cached_response_bytes: 1024,
        require_body_hash_for_payload: true,
    });
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES))
        .with_security_policy(security);
    let chain = WebCallInterceptorChain::standard();

    let mut accepted_request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/orders")
        .header("content-length", "0")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .header("Idempotency-Key", "a".repeat(128))
        .body(Body::empty())
        .expect("request");
    let mut accepted_state = WebCallState::from_request(&accepted_request);
    chain
        .before(&mut accepted_state, &mut accepted_request, &runtime)
        .await
        .expect("128-byte key");

    let mut rejected_request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/orders")
        .header("content-length", "0")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .header("Idempotency-Key", "b".repeat(129))
        .body(Body::empty())
        .expect("request");
    let mut rejected_state = WebCallState::from_request(&rejected_request);
    let error = chain
        .before(&mut rejected_state, &mut rejected_request, &runtime)
        .await
        .expect_err("129-byte key");
    assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
    assert_eq!(Some("invalid-idempotency-key"), error.reason.as_deref());
}

/// Drives one pre-auth request carrying the credential headers of one kind,
/// the way a credential-stuffing attacker rotates them.
async fn pre_auth_request_with_credential_kind(
    runtime: &WebCallRuntime<DefaultWebRequestContextResolver>,
    kind: usize,
) -> Result<(), WebFrameworkError> {
    let chain = WebCallInterceptorChain::standard();
    let mut builder = Request::builder().uri("/app/v3/api/users");
    builder = match kind % 3 {
        0 => builder.header("Authorization", fixture_auth_header()),
        1 => builder.header("Access-Token", fixture_access_header()),
        _ => builder.header("X-Api-Key", fixture_ingress_token()),
    };
    let mut request = builder.body(Body::empty()).expect("request");
    let mut state = WebCallState::from_request(&request);
    chain.before(&mut state, &mut request, runtime).await
}

fn rate_limit_security(multiplier: Option<u32>) -> crate::security::SecurityPolicy {
    crate::security::SecurityPolicy {
        rate_limit: crate::security::RateLimitPolicy {
            enabled: true,
            max_requests_per_window: 1,
            window_secs: 60,
            pre_auth_rate_limit: true,
            tenant_limit_after_auth: false,
            pre_auth_aggregate_multiplier: multiplier,
        },
        ..crate::security::SecurityPolicy::default()
    }
}

#[tokio::test]
async fn the_pre_auth_aggregate_bucket_bounds_cross_kind_credential_rotation() {
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_security_policy(rate_limit_security(Some(1)))
        .with_rate_limit_store(crate::memory_rate_limit_store());

    // The per-credential key hashes the credential KIND mask, so rotating the
    // header kind (Bearer → Access-Token → X-Api-Key) opens a fresh bucket per
    // kind. With the aggregate opted in, the second kind crosses the shared
    // per-path ceiling even though its own kind bucket is untouched.
    assert!(pre_auth_request_with_credential_kind(&runtime, 0)
        .await
        .is_err());
    let error = pre_auth_request_with_credential_kind(&runtime, 1)
        .await
        .expect_err("aggregate ceiling");
    assert_eq!(WebFrameworkErrorKind::RateLimitExceeded, error.kind);
}

#[tokio::test]
async fn without_the_opt_in_each_credential_kind_has_its_own_bucket() {
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_security_policy(rate_limit_security(None))
        .with_rate_limit_store(crate::memory_rate_limit_store());

    // Default-off keeps the historical kind-mask keying: one request per kind
    // never exhausts anything (each fails later at authentication), so the
    // rejection must not be rate limiting. This is the residual rotation
    // budget the aggregate multiplier exists to bound.
    for kind in 0..3 {
        let error = pre_auth_request_with_credential_kind(&runtime, kind)
            .await
            .expect_err("unresolved credentials fail authentication");
        assert_ne!(
            WebFrameworkErrorKind::RateLimitExceeded,
            error.kind,
            "no aggregate rejection is possible without the opt-in"
        );
    }
}

#[tokio::test]
async fn authorization_policy_is_invoked_for_protected_routes() {
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_authorization_policy(Arc::new(CountingAuthorizationPolicy {
            calls: calls.clone(),
        }));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .uri("/app/v3/api/users")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("pipeline");
    assert_eq!(1, calls.load(Ordering::SeqCst));
}

#[tokio::test]
async fn internal_api_accepts_only_canonical_ingress_token_header() {
    use crate::request_context::WebApiSurface;
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::ingress_token(
        HttpMethod::Get,
        "/internal/v3/api/drive/resources/example",
        "drive",
        "driveResources.retrieve",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("GET")
        .uri("/internal/v3/api/drive/resources/example")
        .header("X-SDKWork-Ingress-Token", fixture_ingress_token())
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("internal-api request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("canonical ingress token should authenticate");
    assert_eq!(WebApiSurface::InternalApi, state.api_surface);
    assert_eq!(WebAuthMode::IngressToken, state.auth_mode);
    assert_eq!(
        Some("100001"),
        state
            .principal
            .as_ref()
            .map(|principal| principal.tenant_id())
    );

    for (header_name, header_value) in [
        ("X-API-Key", fixture_ingress_token().to_string()),
        (
            "Authorization",
            format!("Bearer {}", fixture_ingress_token()),
        ),
        (
            "X-SDKWork-Access-Token",
            fixture_ingress_token().to_string(),
        ),
    ] {
        let mut request = Request::builder()
            .method("GET")
            .uri("/internal/v3/api/drive/resources/example")
            .header(header_name, header_value)
            .body(Body::empty())
            .expect("internal-api request");
        let mut state = WebCallState::from_request(&request);
        let error = chain
            .before(&mut state, &mut request, &runtime)
            .await
            .unwrap_err();
        assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
        assert_eq!(
            Some("credential-profile-contamination"),
            error.reason.as_deref()
        );
    }
}

#[tokio::test]
async fn internal_api_rejects_missing_ingress_token() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::ingress_token(
        HttpMethod::Get,
        "/internal/v3/api/drive/resources/example",
        "drive",
        "driveResources.retrieve",
    )];
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("GET")
        .uri("/internal/v3/api/drive/resources/example")
        .body(Body::empty())
        .expect("internal-api request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("missing ingress token must fail closed");
    assert_eq!(WebFrameworkErrorKind::MissingCredentials, error.kind);
}

#[tokio::test]
async fn idempotency_replays_cached_response_without_duplicate_handler() {
    use crate::idempotency::{
        idempotency_fingerprint, IdempotencyBeginOutcome, IdempotencyResponseRecord,
    };
    use crate::security::IdempotencyPolicy;

    let store = memory_idempotency_store();
    let ttl = std::time::Duration::from_secs(60);
    let fingerprint = idempotency_fingerprint("POST", "/app/v3/api/orders", None);
    let seed_state = WebCallState::from_request(
        &Request::builder()
            .method("POST")
            .uri("/app/v3/api/orders")
            .header("Authorization", fixture_auth_header())
            .header("Access-Token", fixture_access_header())
            .body(Body::empty())
            .expect("request"),
    );
    let store_key = seed_state.scoped_idempotency_store_key("order-1");
    store
        .begin(&store_key, &fingerprint, ttl)
        .await
        .expect("leader");
    store
        .complete(
            &store_key,
            &fingerprint,
            IdempotencyResponseRecord {
                status_code: 201,
                body: br#"{"id":"1"}"#.to_vec(),
                content_type: Some("application/json".to_owned()),
            },
            ttl,
        )
        .await
        .expect("complete");
    let replay = store
        .begin(&store_key, &fingerprint, ttl)
        .await
        .expect("replay");
    assert!(matches!(replay, IdempotencyBeginOutcome::Replay(_)));

    let security = security_with_idempotency(IdempotencyPolicy {
        require_for_retryable_commands: true,
        retention_secs: 60,
        max_cached_response_bytes: 1024,
        require_body_hash_for_payload: true,
    });
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_idempotency_store(store)
        .with_security_policy(security);
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/orders")
        .header("Idempotency-Key", "order-1")
        .header("content-length", "0")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("pipeline");
    assert!(state.idempotency_replay.is_some());
}

/// SSE turns are unbounded in time: the idempotency `after` stage must hand the
/// response back untouched instead of folding it into a replay record.
///
/// The cache limit below is deliberately far smaller than the fixture payload,
/// so the buffering path would surface `payload_too_large` — that is the
/// discriminator proving the streaming branch really ran.
#[tokio::test]
async fn idempotency_skips_streaming_responses_without_buffering_or_caching() {
    use crate::idempotency::IdempotencyBeginOutcome;
    use crate::security::IdempotencyPolicy;

    const CACHE_LIMIT_BYTES: u64 = 16;
    const STREAM_PAYLOAD: &str =
        "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: [DONE]\n\n";

    let store = memory_idempotency_store();
    let security = security_with_idempotency(IdempotencyPolicy {
        require_for_retryable_commands: true,
        retention_secs: 60,
        max_cached_response_bytes: CACHE_LIMIT_BYTES,
        require_body_hash_for_payload: true,
    });
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_idempotency_store(Arc::clone(&store))
        .with_security_policy(security);
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/ai/agents/agent.chat.default/sessions/s-1/turns")
        .header("Idempotency-Key", "turn-1")
        .header("content-length", "0")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("pipeline");
    assert!(
        state.idempotency_leader,
        "the turn must hold the reservation"
    );
    let key = state.idempotency_key.clone().expect("store key");
    let fingerprint = state.idempotency_fingerprint.clone().expect("fingerprint");

    assert!(
        STREAM_PAYLOAD.len() as u64 > CACHE_LIMIT_BYTES,
        "fixture must exceed the idempotency cache limit"
    );
    let mut response = Response::builder()
        .status(200)
        .header("content-type", "text/event-stream; charset=utf-8")
        .body(Body::from(STREAM_PAYLOAD))
        .expect("response");

    chain
        .after(&state, &mut response, &runtime)
        .await
        .expect("a streaming response must never be buffered by the idempotency stage");

    // The body survives verbatim: no capture, no truncation.
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    assert_eq!(
        Some("text/event-stream; charset=utf-8".to_owned()),
        content_type
    );
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    assert_eq!(STREAM_PAYLOAD.as_bytes(), body.as_ref());

    // The reservation is released, so a retry re-executes the turn instead of
    // replaying a truncated capture or failing with "already in progress".
    let retry = store
        .begin(&key, &fingerprint, std::time::Duration::from_secs(60))
        .await
        .expect("a streamed turn must stay retryable");
    assert!(
        matches!(retry, IdempotencyBeginOutcome::Leader),
        "a streamed turn must release its reservation"
    );
}

/// Control case for the streaming exemption: buffered responses must still be
/// captured and replayed, otherwise the exemption silently disabled Stage 9.
#[tokio::test]
async fn idempotency_still_caches_buffered_responses() {
    use crate::idempotency::IdempotencyBeginOutcome;
    use crate::security::IdempotencyPolicy;

    const CACHED_PAYLOAD: &str = r#"{"id":"order-1"}"#;

    let store = memory_idempotency_store();
    let security = security_with_idempotency(IdempotencyPolicy {
        require_for_retryable_commands: true,
        retention_secs: 60,
        max_cached_response_bytes: 1024,
        require_body_hash_for_payload: true,
    });
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_idempotency_store(Arc::clone(&store))
        .with_security_policy(security);
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/orders")
        .header("Idempotency-Key", "order-9")
        .header("content-length", "0")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("pipeline");
    let key = state.idempotency_key.clone().expect("store key");
    let fingerprint = state.idempotency_fingerprint.clone().expect("fingerprint");

    let mut response = Response::builder()
        .status(201)
        .header("content-type", "application/json")
        .body(Body::from(CACHED_PAYLOAD))
        .expect("response");
    chain
        .after(&state, &mut response, &runtime)
        .await
        .expect("buffered responses must still be cached");

    let replay = store
        .begin(&key, &fingerprint, std::time::Duration::from_secs(60))
        .await
        .expect("replay lookup");
    match replay {
        IdempotencyBeginOutcome::Replay(record) => {
            assert_eq!(201, record.status_code);
            assert_eq!(CACHED_PAYLOAD.as_bytes(), record.body.as_slice());
        }
        IdempotencyBeginOutcome::Leader => panic!("non-streaming responses must be cached"),
    }
}

#[tokio::test]
async fn rejects_client_identity_projection_headers_on_protected_paths() {
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default());
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .uri("/app/v3/api/users")
        .header("x-sdkwork-tenant-id", "evil-tenant")
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("forbidden header");
    assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
}

#[tokio::test]
async fn gateway_api_surface_skips_client_identity_projection_rejection_for_strip_at_forward() {
    use crate::request_context::WebApiSurface;
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Get,
        "/im/v3/api/realtime/ws",
        "realtime",
        "realtime.websocket.upgrade",
        RouteAuth::DualToken,
    )];

    let profile = WebRequestContextProfile {
        gateway_api_prefixes: vec!["/im/v3/api".to_owned()],
        ..Default::default()
    };
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_profile(profile)
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("GET")
        .uri("/im/v3/api/realtime/ws")
        .header("x-sdkwork-tenant-id", "evil-tenant")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("gateway must strip projection headers downstream instead of rejecting");
    assert_eq!(WebApiSurface::GatewayApi, state.api_surface);
    assert!(!state.public_path);
}

/// The context-selector guard exists to stop a client from selecting *SDKWork*
/// ambient tenant/app/user context. On a declared vendor-compatibility prefix the
/// same key names are the upstream protocol's payload — mem0 files a memory
/// under `user_id`/`app_id` and deletes by them as query parameters, and its
/// clients are fixed, so renaming is not available to us. The declaration
/// suspends that one guard for that prefix, and only for a declared prefix.
#[tokio::test]
async fn declared_external_protocol_prefix_suspends_the_context_selector_guard() {
    use crate::request_context::WebApiSurface;
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[
        HttpRoute::api_key(
            HttpMethod::Post,
            "/v3/memories/add/",
            "memory",
            "mem0.memory.add",
        ),
        HttpRoute::api_key(
            HttpMethod::Delete,
            "/v1/memories/",
            "memory",
            "mem0.memory.removeAll",
        ),
    ];
    // The configuration the memory open-api host runs with: the upstream
    // prefixes are claimed for the open-api surface and *not* for the gateway
    // surface, which is what makes them guarded in the first place.
    let guarded = WebRequestContextProfile {
        open_api_prefixes: vec!["/v1".to_owned(), "/v3".to_owned()],
        gateway_api_prefixes: Vec::new(),
        ..Default::default()
    };
    assert_eq!(
        WebApiSurface::OpenApi,
        crate::surface::classify_api_surface("/v3/memories/add/", &guarded),
    );

    const API_KEY: &str = "api_key_id=key-1;tenant_id=100001;user_id=30;app_id=appbase";
    const ADD_BODY: &str = r#"{"messages":[{"role":"user","content":"x"}],"user_id":"alice"}"#;

    let runtime = WebCallRuntime::new(DefaultOpenApiWebRequestContextResolver::default())
        .with_profile(guarded.clone())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();

    // Undeclared: both shapes are refused, each by the stage that owns it — the
    // query selector during surface classification, the body selector during the
    // size-limit stage.
    let mut request = Request::builder()
        .method("POST")
        .uri("/v3/memories/add/")
        .header("X-API-Key", API_KEY)
        .header("content-type", "application/json")
        .header("content-length", ADD_BODY.len().to_string())
        .body(Body::from(ADD_BODY))
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("an undeclared upstream body key is still a context selector");
    assert!(error.message.contains("user_id"), "{}", error.message);

    let mut request = Request::builder()
        .method("DELETE")
        .uri("/v1/memories/?user_id=alice")
        .header("X-API-Key", API_KEY)
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("an undeclared upstream query key is still a context selector");
    assert!(error.message.contains("user_id"), "{}", error.message);

    // Declared: the same two requests authenticate normally, and the skipped
    // body inspection leaves the body where the extractor can still read it.
    let declared = WebRequestContextProfile {
        external_protocol_prefixes: vec!["/v1".to_owned(), "/v3".to_owned()],
        ..guarded.clone()
    };
    let runtime = WebCallRuntime::new(DefaultOpenApiWebRequestContextResolver::default())
        .with_profile(declared)
        .with_route_manifest(HttpRouteManifest::new(ROUTES));

    let mut request = Request::builder()
        .method("POST")
        .uri("/v3/memories/add/")
        .header("X-API-Key", API_KEY)
        .header("content-type", "application/json")
        .header("content-length", ADD_BODY.len().to_string())
        .body(Body::from(ADD_BODY))
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("a declared external protocol carries its own body vocabulary");
    assert_eq!(WebAuthMode::ApiKey, state.auth_mode);
    let body = axum::body::to_bytes(request.into_body(), usize::MAX)
        .await
        .expect("body reads");
    assert_eq!(
        ADD_BODY.as_bytes(),
        body.as_ref(),
        "skipping the inspection must not consume the body"
    );

    let mut request = Request::builder()
        .method("DELETE")
        .uri("/v1/memories/?user_id=alice")
        .header("X-API-Key", API_KEY)
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("a declared external protocol carries its own query vocabulary");
    assert_eq!(WebApiSurface::OpenApi, state.api_surface);
}

/// `API_SPEC.md` §4.5.2 / §15: a declared external-wire operation keeps the
/// vendor's own error wire. Normalizing a Cloud Router `503
/// organization_account_group_unavailable` body into a generic `50301`
/// ProblemDetail erased the error code and the actionable sentence before the
/// vendor-error presentation layer could pass it to the caller.
#[tokio::test]
async fn external_wire_route_preserves_vendor_error_body_through_response_identity() {
    use crate::request_context::WebApiSurface;
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const VENDOR_BODY: &str = r#"{"type":"error","error":{"type":"api_error","message":"organization login scope has 16 organization-scoped upstream account group(s), but none is selected as the default; mark one as the default for this capability"},"request_id":"vendor-req-1"}"#;
    const API_KEY: &str = "api_key_id=key-1;tenant_id=100001;user_id=30;app_id=appbase";

    const EXTERNAL_ROUTES: &[HttpRoute] = &[HttpRoute::api_key(
        HttpMethod::Post,
        "/anthropic/v1/messages",
        "Chat",
        "anthropicCreateMessage",
    )
    .with_external_wire_protocol("anthropic-messages")];

    let runtime = WebCallRuntime::new(DefaultOpenApiWebRequestContextResolver::default())
        .with_profile(WebRequestContextProfile {
            open_api_prefixes: vec!["/anthropic/v1".to_owned()],
            external_protocol_prefixes: vec!["/anthropic/v1".to_owned()],
            ..Default::default()
        })
        .with_route_manifest(HttpRouteManifest::new(EXTERNAL_ROUTES));
    let chain = WebCallInterceptorChain::standard();

    let mut request = Request::builder()
        .method("POST")
        .uri("/anthropic/v1/messages")
        .header("X-API-Key", API_KEY)
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("external route authenticates");
    assert_eq!(WebApiSurface::OpenApi, state.api_surface);

    let mut response = Response::builder()
        .status(503)
        .header("content-type", "application/json")
        .header("x-request-id", "vendor-req-1")
        .body(Body::from(VENDOR_BODY))
        .expect("response");
    chain
        .after(&state, &mut response, &runtime)
        .await
        .expect("response identity runs");
    assert_eq!(503, response.status().as_u16());
    assert_eq!(
        "application/json",
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    );
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let payload: serde_json::Value = serde_json::from_slice(&body).expect("vendor json");
    assert_eq!("error", payload["type"]);
    assert_eq!("api_error", payload["error"]["type"]);
    assert!(payload["error"]["message"]
        .as_str()
        .expect("message")
        .contains("organization login scope"));
    assert_eq!(
        VENDOR_BODY.as_bytes(),
        body.as_ref(),
        "the vendor error body must reach the client byte for byte"
    );

    // Control: the same SDKWork-owned path without an external protocol
    // declaration still normalizes to the standard 50301 ProblemDetail.
    const SDKWORK_ROUTES: &[HttpRoute] = &[HttpRoute::api_key(
        HttpMethod::Post,
        "/anthropic/v1/messages",
        "Chat",
        "anthropicCreateMessage",
    )];
    let sdkwork_runtime = WebCallRuntime::new(DefaultOpenApiWebRequestContextResolver::default())
        .with_profile(WebRequestContextProfile {
            open_api_prefixes: vec!["/anthropic/v1".to_owned()],
            ..Default::default()
        })
        .with_route_manifest(HttpRouteManifest::new(SDKWORK_ROUTES));
    let mut request = Request::builder()
        .method("POST")
        .uri("/anthropic/v1/messages")
        .header("X-API-Key", API_KEY)
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &sdkwork_runtime)
        .await
        .expect("SDKWork route authenticates");
    let mut response = Response::builder()
        .status(503)
        .header("content-type", "application/json")
        .body(Body::from(VENDOR_BODY))
        .expect("response");
    chain
        .after(&state, &mut response, &sdkwork_runtime)
        .await
        .expect("response identity runs");
    assert_eq!(
        "application/problem+json",
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    );
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let payload: serde_json::Value = serde_json::from_slice(&body).expect("problem json");
    assert_eq!(50301, payload["code"].as_i64().expect("code"));
}

#[tokio::test]
async fn audit_fact_includes_tenant_and_user_from_principal() {
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct CapturingAuditEmitter {
        facts: Arc<Mutex<Vec<AuditFact>>>,
    }

    #[async_trait::async_trait]
    impl AuditEmitter for CapturingAuditEmitter {
        async fn emit(&self, fact: AuditFact) -> Result<(), WebFrameworkError> {
            self.facts.lock().expect("mutex").push(fact);
            Ok(())
        }
    }

    let facts = Arc::new(Mutex::new(Vec::new()));
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_audit_emitter(Arc::new(CapturingAuditEmitter {
            facts: facts.clone(),
        }));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .uri("/app/v3/api/users")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("pipeline");
    let mut response = Response::new(Body::empty());
    chain
        .after(&state, &mut response, &runtime)
        .await
        .expect("audit after");
    let captured = facts.lock().expect("mutex");
    assert_eq!(1, captured.len());
    assert_eq!(Some("100001".to_owned()), captured[0].tenant_id);
    assert_eq!(Some("30".to_owned()), captured[0].user_id);
    assert_eq!("/app/v3/api/users", captured[0].path.as_str());
    assert_eq!(Some(200), captured[0].status_code);
    assert!(captured[0].duration_ms.is_some());
}

#[tokio::test]
async fn public_route_emits_audit_fact() {
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct CapturingAuditEmitter {
        facts: Arc<Mutex<Vec<AuditFact>>>,
    }

    #[async_trait::async_trait]
    impl AuditEmitter for CapturingAuditEmitter {
        async fn emit(&self, fact: AuditFact) -> Result<(), WebFrameworkError> {
            self.facts.lock().expect("mutex").push(fact);
            Ok(())
        }
    }

    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::credential_entry_bootstrap(
        HttpMethod::Post,
        "/app/v3/api/auth/sessions",
        "Auth",
        "sessions.create",
    )];

    let facts = Arc::new(Mutex::new(Vec::new()));
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES))
        .with_audit_emitter(Arc::new(CapturingAuditEmitter {
            facts: facts.clone(),
        }));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/auth/sessions")
        .header("Access-Token", fixture_bootstrap_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("public credential-entry pipeline");
    let mut response = axum::response::Response::new(Body::empty());
    chain
        .after(&state, &mut response, &runtime)
        .await
        .expect("audit after");
    let captured = facts.lock().expect("mutex");
    assert_eq!(1, captured.len(), "public routes must emit audit facts");
    assert_eq!(
        "sessions.create",
        captured[0].operation_id.as_deref().unwrap()
    );
    assert_eq!(Some(200), captured[0].status_code);
}

#[tokio::test]
async fn domain_injector_runs_at_context_injection() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::credential_entry_bootstrap(
        HttpMethod::Get,
        "/app/v3/api/public/ping",
        "system",
        "system.ping",
    )];
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES))
        .with_domain_injector(Arc::new(MarkerDomainInjector));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .uri("/app/v3/api/public/ping")
        .header("Access-Token", fixture_bootstrap_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("pipeline");
    assert!(request.extensions().get::<InjectorMarker>().is_some());
    assert!(request.extensions().get::<WebRequestContext>().is_some());
}

#[tokio::test]
async fn manifest_credential_entry_route_requires_access_token_jwt() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::credential_entry_bootstrap(
        HttpMethod::Post,
        "/app/v3/api/auth/sessions",
        "Auth",
        "sessions.create",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/auth/sessions")
        .header("Access-Token", fixture_bootstrap_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("credential-entry route accepts bootstrap access token jwt");
    assert_eq!(
        "100001",
        state
            .principal
            .as_ref()
            .expect("tenant isolation")
            .tenant_id()
    );
}

#[tokio::test]
async fn manifest_credential_entry_route_rejects_authorization_header() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::credential_entry_bootstrap(
        HttpMethod::Post,
        "/app/v3/api/auth/sessions",
        "Auth",
        "sessions.create",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/auth/sessions")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_bootstrap_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("credential-entry route with auth token");
    assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
    assert!(error.message.contains("authorization"));
}

#[tokio::test]
async fn manifest_refresh_route_accepts_body_proof_without_credential_headers() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::refresh_token(
        HttpMethod::Post,
        "/app/v3/api/auth/sessions/refresh",
        "Auth",
        "sessions.refresh",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/auth/sessions/refresh")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"refreshToken":"rt-1"}"#))
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("refresh-token route delegates body proof validation to the handler");
    assert_eq!(WebAuthMode::RefreshToken, state.auth_mode);
    assert!(state.principal.is_none());
}

#[tokio::test]
async fn manifest_app_api_public_route_skips_credentials() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::public(
        HttpMethod::Get,
        "/app/v3/api/system/health",
        "system",
        "health.retrieve",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .uri("/app/v3/api/system/health")
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("manifest-declared app-api public route skips credentials");
    assert_eq!(WebAuthMode::Public, state.auth_mode);
    assert!(state.principal.is_none());
    assert!(state.public_path);
}

#[tokio::test]
async fn manifest_app_api_public_route_ignores_malformed_optional_access_token() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::public(
        HttpMethod::Get,
        "/app/v3/api/system/health",
        "system",
        "health.retrieve",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .uri("/app/v3/api/system/health")
        .header(
            "Access-Token",
            "tenant_id=100001;app_id=appbase;environment=prod;deployment_mode=saas",
        )
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("malformed optional access token must not turn an anonymous route into a 4xx");
    assert!(state.public_path);
    assert_eq!(WebAuthMode::Public, state.auth_mode);
    assert!(
        state.principal.is_none(),
        "malformed access token is ignored, not promoted to a principal"
    );
}

#[tokio::test]
async fn manifest_app_api_public_route_resolves_optional_access_token_for_tenant_context() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::public(
        HttpMethod::Post,
        "/app/v3/api/oauth/device_authorizations",
        "oauth",
        "deviceAuthorizations.create",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/oauth/device_authorizations")
        .header("content-type", "application/json")
        .header("Access-Token", fixture_access_header())
        .body(Body::from(r#"{"purpose":"login"}"#))
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("anonymous route must accept the optional application access token");
    assert!(state.public_path);
    assert_eq!(WebAuthMode::Public, state.auth_mode);
    assert_eq!(
        Some("100001"),
        state
            .principal
            .as_ref()
            .map(|principal| principal.tenant_id())
    );
    let context = state.to_context().expect("request context");
    assert_eq!(Some("100001"), context.tenant_id());
}

#[tokio::test]
async fn manifest_app_api_public_route_rejects_non_access_token_credentials() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::public(
        HttpMethod::Post,
        "/app/v3/api/oauth/device_authorizations",
        "oauth",
        "deviceAuthorizations.create",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/oauth/device_authorizations")
        .header("content-type", "application/json")
        .header("Authorization", fixture_auth_header())
        .body(Body::from(r#"{"purpose":"login"}"#))
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("anonymous app-api route still rejects user Authorization");
    assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
    assert_eq!(
        Some("credential-profile-contamination"),
        error.reason.as_deref()
    );
}

#[tokio::test]
async fn manifest_open_api_public_route_still_rejects_access_token() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Get,
        "/im/v3/api/realtime/ws",
        "realtime",
        "realtime.websocket.upgrade",
        RouteAuth::Public,
    )];

    let profile = WebRequestContextProfile {
        open_api_prefixes: vec!["/im/v3/api".to_owned()],
        ..Default::default()
    };
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_profile(profile)
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("GET")
        .uri("/im/v3/api/realtime/ws")
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("open-api public route keeps its closed credential vocabulary");
    assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
    assert_eq!(
        Some("credential-profile-contamination"),
        error.reason.as_deref()
    );
}

#[tokio::test]
async fn manifest_protected_route_still_requires_credentials() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Get,
        "/app/v3/api/users",
        "Users",
        "users.list",
        RouteAuth::DualToken,
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .uri("/app/v3/api/users")
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("protected route without tokens");
    assert_eq!(WebFrameworkErrorKind::MissingCredentials, error.kind);
}

#[tokio::test]
async fn bound_manifest_rejects_unregistered_app_api_route_auth_profile() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Get,
        "/app/v3/api/users",
        "Users",
        "users.list",
        RouteAuth::DualToken,
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .uri("/app/v3/api/system/iam/runtime")
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("unregistered app-api route must not default to dual-token");
    assert_eq!(WebFrameworkErrorKind::NotFound, error.kind);
    assert_eq!(Some("route-not-in-manifest"), error.reason.as_deref());
}

#[tokio::test]
async fn unregistered_generations_app_api_is_not_found_not_auth() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Get,
        "/app/v3/api/image/generations",
        "image",
        "generations.list",
        RouteAuth::DualToken,
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .uri("/app/v3/api/generations")
        .header("Authorization", "Bearer auth")
        .header("Access-Token", "access")
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("unified generations API is not mounted on this host");
    assert_eq!(WebFrameworkErrorKind::NotFound, error.kind);
    assert_eq!(Some("route-not-in-manifest"), error.reason.as_deref());
}

#[test]
fn inbound_request_path_collapses_duplicate_app_api_prefix() {
    let request = Request::builder()
        .uri("/app/v3/api/app/v3/api/assets?page=1")
        .body(Body::empty())
        .expect("request");
    let state = WebCallState::from_request(&request);
    assert_eq!("/app/v3/api/assets", state.path);
}

#[tokio::test]
async fn collapsed_duplicate_app_api_prefix_resolves_manifest_route_auth() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Get,
        "/app/v3/api/assets",
        "drive-app-api",
        "assets.list",
        RouteAuth::DualToken,
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .uri("/app/v3/api/app/v3/api/assets")
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("doubled-prefix route still requires credentials once manifest matches");
    assert_eq!(WebFrameworkErrorKind::MissingCredentials, error.kind);
    assert_ne!(Some("route-not-in-manifest"), error.reason.as_deref());
    assert_eq!(Some(RouteAuth::DualToken), state.route_auth);
}

#[tokio::test]
async fn manifest_backend_api_public_route_skips_credentials() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::public(
        HttpMethod::Post,
        "/backend/v3/api/rtc/provider_webhooks/{provider}/events",
        "rtc",
        "rtc.providerWebhooks.events.receive",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/backend/v3/api/rtc/provider_webhooks/agora/events")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("manifest-declared backend-api public route skips credentials");
    assert!(state.public_path);
    assert_eq!(WebAuthMode::Public, state.auth_mode);
    assert!(state.principal.is_none());
}

#[tokio::test]
async fn manifest_app_api_public_route_with_path_parameter_skips_credentials() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Get,
        "/app/v3/api/oauth/device_authorizations/{deviceAuthorizationId}",
        "oauth",
        "oauth.deviceAuthorizations.retrieve",
        RouteAuth::Public,
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("GET")
        .uri("/app/v3/api/oauth/device_authorizations/qr_session_abc")
        .header("origin", "https://chat.example.test")
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("parameterized app-api public route skips credentials");
    assert!(state.public_path);
    assert_eq!(WebAuthMode::Public, state.auth_mode);
    assert!(state.principal.is_none());
}

#[tokio::test]
async fn manifest_backend_bootstrap_body_route_skips_header_credentials_without_being_public() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::bootstrap_body(
        HttpMethod::Post,
        "/backend/v3/api/iam/access_credentials",
        "iam",
        "accessCredentials.create",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/backend/v3/api/iam/access_credentials")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"username":"owner@example.test","password":"secret"}"#,
        ))
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("backend bootstrap-body route skips framework credential resolution");
    assert!(state.public_path);
    assert_eq!(WebAuthMode::BootstrapBody, state.auth_mode);
    assert!(state.principal.is_none());
}

#[tokio::test]
async fn manifest_open_api_public_route_skips_open_api_credentials() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Get,
        "/im/v3/api/realtime/ws",
        "realtime",
        "realtime.websocket.upgrade",
        RouteAuth::Public,
    )];

    let profile = WebRequestContextProfile {
        open_api_prefixes: vec!["/im/v3/api".to_owned()],
        ..Default::default()
    };
    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_profile(profile)
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("GET")
        .uri("/im/v3/api/realtime/ws")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("open-api public websocket upgrade must skip open-api credentials");
    assert_eq!(WebAuthMode::Public, state.auth_mode);
    assert!(state.public_path);
    assert!(state.principal.is_none());
}

#[tokio::test]
async fn open_api_flexible_route_accepts_oauth_bearer_credentials() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    const ROUTES: &[HttpRoute] = &[HttpRoute::new(
        HttpMethod::Get,
        "/im/v3/api/chat/inbox",
        "conversations",
        "inbox.list",
        RouteAuth::OpenApiFlexible,
    )];

    let profile = WebRequestContextProfile {
        open_api_prefixes: vec!["/im/v3/api".to_owned()],
        ..Default::default()
    };
    let runtime = WebCallRuntime::new(DefaultOpenApiWebRequestContextResolver::default())
        .with_profile(profile)
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("GET")
        .uri("/im/v3/api/chat/inbox")
        .header(
            "Authorization",
            "Bearer token_id=tok-1;tenant_id=100001;user_id=user-oauth;app_id=appbase",
        )
        .body(Body::empty())
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("open-api flexible route must accept OAuth bearer credentials");
    assert_eq!(WebAuthMode::OAuth, state.auth_mode);
    assert!(state.principal.is_some());
}

#[tokio::test]
async fn api_key_or_dual_token_route_accepts_each_complete_alternative() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::api_key_or_dual_token(
        HttpMethod::Get,
        "/im/v3/api/social/contacts",
        "social",
        "social.contacts.list",
    )];
    let profile = WebRequestContextProfile {
        open_api_prefixes: vec!["/im/v3/api".to_owned()],
        ..Default::default()
    };
    let runtime = WebCallRuntime::new(DefaultOpenApiWebRequestContextResolver::default())
        .with_profile(profile)
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();

    let mut api_key_request = Request::builder()
        .method("GET")
        .uri("/im/v3/api/social/contacts")
        .header(
            "X-API-Key",
            "api_key_id=key-1;tenant_id=100001;user_id=30;app_id=appbase",
        )
        .body(Body::empty())
        .expect("api key request");
    let mut api_key_state = WebCallState::from_request(&api_key_request);
    chain
        .before(&mut api_key_state, &mut api_key_request, &runtime)
        .await
        .expect("API key alternative");
    assert_eq!(WebAuthMode::ApiKey, api_key_state.auth_mode);

    let mut dual_token_request = Request::builder()
        .method("GET")
        .uri("/im/v3/api/social/contacts")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("dual token request");
    let mut dual_token_state = WebCallState::from_request(&dual_token_request);
    chain
        .before(&mut dual_token_state, &mut dual_token_request, &runtime)
        .await
        .expect("dual token alternative");
    assert_eq!(WebAuthMode::DualToken, dual_token_state.auth_mode);
}

#[tokio::test]
async fn api_key_or_dual_token_route_rejects_profile_mixing() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::api_key_or_dual_token(
        HttpMethod::Get,
        "/im/v3/api/social/contacts",
        "social",
        "social.contacts.list",
    )];
    let runtime = WebCallRuntime::new(DefaultOpenApiWebRequestContextResolver::default())
        .with_profile(WebRequestContextProfile {
            open_api_prefixes: vec!["/im/v3/api".to_owned()],
            ..Default::default()
        })
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("GET")
        .uri("/im/v3/api/social/contacts")
        .header("X-API-Key", "key-1")
        .header("Authorization", fixture_auth_header())
        .header("Access-Token", fixture_access_header())
        .body(Body::empty())
        .expect("mixed request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("mixed profiles must fail");
    assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
    assert_eq!(
        Some("credential-profile-contamination"),
        error.reason.as_deref()
    );
    assert_eq!(
        Some("surface-classification"),
        error.failed_stage.as_deref()
    );
}

#[tokio::test]
async fn api_key_or_dual_token_route_with_lone_bearer_reports_401_authentication_required() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    // Regression for the production 400/40001 on POST /v1/chat/completions:
    // the caller supplied a single bearer credential, which this profile cannot
    // complete, so the failure is authentication (401/40101), not request
    // validation (400/40001), and the detail must name every form the profile
    // accepts instead of describing only the dual-token branch.
    const ROUTES: &[HttpRoute] = &[HttpRoute::api_key_or_dual_token(
        HttpMethod::Post,
        "/v1/chat/completions",
        "chat",
        "createChatCompletion",
    )];
    let runtime = WebCallRuntime::new(DefaultOpenApiWebRequestContextResolver::default())
        .with_profile(WebRequestContextProfile {
            open_api_prefixes: vec!["/v1".to_owned()],
            ..Default::default()
        })
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("Authorization", fixture_auth_header())
        .body(Body::empty())
        .expect("lone bearer request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("a lone bearer cannot complete the declared profile");
    assert_eq!(WebFrameworkErrorKind::MissingCredentials, error.kind);
    assert_eq!(401, error.status().as_u16());
    assert_eq!(40101, error.result_code());
    assert_eq!(
        Some("incomplete-credential-profile"),
        error.reason.as_deref()
    );
    assert_eq!(
        Some("surface-classification"),
        error.failed_stage.as_deref()
    );
    assert_eq!(Some("api-key-or-dual-token"), error.auth_profile.as_deref());
    assert!(error.message.contains("X-API-Key"), "{}", error.message);
    assert!(error.message.contains("Access-Token"), "{}", error.message);
}

#[tokio::test]
async fn manifest_refresh_token_route_rejects_automatic_credentials() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::refresh_token(
        HttpMethod::Post,
        "/app/v3/api/auth/sessions/refresh",
        "auth",
        "sessions.refresh",
    )];

    let runtime = WebCallRuntime::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/app/v3/api/auth/sessions/refresh")
        .header("content-type", "application/json")
        .header("Access-Token", fixture_bootstrap_access_header())
        .body(Body::from(r#"{"refreshToken":"rt-1"}"#))
        .expect("request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("refresh-token route must reject inherited Access-Token");
    assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
    assert_eq!(
        Some("credential-profile-contamination"),
        error.reason.as_deref()
    );
}

#[tokio::test]
async fn compatibility_route_uses_declared_adapter_and_rejects_profile_contamination() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::compatibility(
        HttpMethod::Post,
        "/openai/v1/chat/completions",
        "OpenAI",
        "openai.chat.completions.create",
        COMPATIBILITY_AUTH,
        r#"{"operationId":"openai.chat.completions.create","responses":{"200":{"description":"ok"}}}"#,
    )];
    let profile = WebRequestContextProfile {
        open_api_prefixes: vec!["/openai/v1".to_owned()],
        ..Default::default()
    };
    let runtime = WebCallRuntime::new(CompatibilityTestResolver::default())
        .with_profile(profile)
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/openai/v1/chat/completions")
        .header("X-OpenAI-Key", "external-secret")
        .body(Body::empty())
        .expect("compatibility request");
    let mut state = WebCallState::from_request(&request);
    chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect("declared compatibility adapter");
    assert_eq!(WebAuthMode::Compatibility, state.auth_mode);
    assert!(state.principal.is_some());

    let mut contaminated = Request::builder()
        .method("POST")
        .uri("/openai/v1/chat/completions")
        .header("X-OpenAI-Key", "external-secret")
        .header("X-API-Key", "undeclared")
        .body(Body::empty())
        .expect("contaminated request");
    let mut state = WebCallState::from_request(&contaminated);
    let error = chain
        .before(&mut state, &mut contaminated, &runtime)
        .await
        .expect_err("undeclared standard credential must fail before adapter");
    assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
    assert_eq!(Some("compatibility"), error.auth_profile.as_deref());
    assert_eq!(
        Some("surface-classification"),
        error.failed_stage.as_deref()
    );
    assert_eq!(
        Some("credential-profile-contamination"),
        error.reason.as_deref()
    );
}

#[tokio::test]
async fn compatibility_route_missing_credentials_is_diagnostic_401() {
    use sdkwork_web_contract::{HttpMethod, HttpRoute};

    const ROUTES: &[HttpRoute] = &[HttpRoute::compatibility(
        HttpMethod::Post,
        "/openai/v1/chat/completions",
        "OpenAI",
        "openai.chat.completions.create",
        COMPATIBILITY_AUTH,
        r#"{"operationId":"openai.chat.completions.create","responses":{"200":{"description":"ok"}}}"#,
    )];
    let runtime = WebCallRuntime::new(CompatibilityTestResolver::default())
        .with_profile(WebRequestContextProfile {
            open_api_prefixes: vec!["/openai/v1".to_owned()],
            ..Default::default()
        })
        .with_route_manifest(HttpRouteManifest::new(ROUTES));
    let chain = WebCallInterceptorChain::standard();
    let mut request = Request::builder()
        .method("POST")
        .uri("/openai/v1/chat/completions")
        .body(Body::empty())
        .expect("compatibility request");
    let mut state = WebCallState::from_request(&request);
    let error = chain
        .before(&mut state, &mut request, &runtime)
        .await
        .expect_err("missing compatibility credential");
    assert_eq!(WebFrameworkErrorKind::MissingCredentials, error.kind);
    assert_eq!(40101, error.result_code());
    assert_eq!(Some("compatibility"), error.auth_profile.as_deref());
    assert_eq!(
        Some("request-context-resolution"),
        error.failed_stage.as_deref()
    );
    assert_eq!(
        Some("missing-compatibility-credential"),
        error.reason.as_deref()
    );
}
