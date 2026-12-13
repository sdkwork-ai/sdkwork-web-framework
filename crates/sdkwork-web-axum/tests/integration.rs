//! Integration tests for HTTP context injection and WebSocket route wiring.

use axum::body::{to_bytes, Body};
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::Extension;
use axum::extract::Query;
use axum::http::Request;
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use sdkwork_web_axum::{
    run_websocket_session, with_web_request_context, WebFrameworkLayer, WebSocketUpgradeLayer,
};
use sdkwork_web_core::{
    encode_unsigned_test_jwt, CorsPolicy, DefaultWebRequestContextResolver, DomainContextInjector,
    EnforcePrincipalTenantIsolationPolicy, HttpMethod, HttpRoute, HttpRouteManifest,
    SecurityPolicy, WebRequestContext, WebRequestContextProfile, WebSocketCallInterceptorChain,
    WebSocketCallRuntime, WebSocketSession, SDKWORK_TRACE_ID_HEADER,
};
use std::sync::Arc;
use tower::ServiceExt;

fn development_cors_layer() -> WebFrameworkLayer<DefaultWebRequestContextResolver> {
    let security = SecurityPolicy {
        cors: CorsPolicy::development_loopback(),
        ..SecurityPolicy::default()
    };
    WebFrameworkLayer::new(DefaultWebRequestContextResolver::default())
        .with_security_policy(security)
}

#[tokio::test]
async fn valid_cors_preflight_short_circuits_with_204_and_headers() {
    use axum::routing::post;

    let app = with_web_request_context(
        Router::new().route(
            "/app/v3/api/memberships/orders",
            post(|| async { "created" }),
        ),
        development_cors_layer(),
    );
    let response = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/app/v3/api/memberships/orders")
                .header("origin", "http://localhost:45678")
                .header("access-control-request-method", "POST")
                .header(
                    "access-control-request-headers",
                    "authorization,access-token,content-type,idempotency-key,x-content-sha256,x-idempotency-fingerprint",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");

    assert_eq!(axum::http::StatusCode::NO_CONTENT, response.status());
    assert_eq!(
        Some("http://localhost:45678"),
        response
            .headers()
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok())
    );
    assert!(response
        .headers()
        .get("access-control-allow-methods")
        .is_some());
    assert!(response
        .headers()
        .get("access-control-allow-headers")
        .is_some());
}

#[tokio::test]
async fn open_api_surface_skips_cors_validation_entirely() {
    use axum::routing::post;

    // Open-api is a server-to-server / generated-SDK surface: preflights and
    // cross-site requests must not be CORS-checked, even for unconfigured
    // origins (WEB_BACKEND_SPEC open-api CORS exemption).
    let app = with_web_request_context(
        Router::new().route("/open/v3/api/echo", post(|| async { "created" })),
        development_cors_layer(),
    );
    let response = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/open/v3/api/echo")
                .header("origin", "https://evil.example")
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "content-type")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");

    assert_eq!(
        axum::http::StatusCode::NO_CONTENT,
        response.status(),
        "open-api preflight must not be CORS-denied"
    );

    let app = with_web_request_context(
        Router::new().route("/open/v3/api/echo", post(|| async { "created" })),
        development_cors_layer(),
    );
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/open/v3/api/echo")
                .header("origin", "https://evil.example")
                .header("content-type", "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");

    assert_ne!(
        axum::http::StatusCode::FORBIDDEN,
        response.status(),
        "open-api state-changing call must not be cross-site/CORS-denied"
    );
}

#[tokio::test]
async fn cors_preflight_rejects_disallowed_origin_method_and_header() {
    use axum::routing::post;

    for (origin, method) in [
        ("https://evil.example", "POST"),
        ("http://127.0.0.1:45679", "TRACE"),
    ] {
        let app = with_web_request_context(
            Router::new().route(
                "/app/v3/api/memberships/orders",
                post(|| async { "created" }),
            ),
            development_cors_layer(),
        );
        let response = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/app/v3/api/memberships/orders")
                    .header("origin", origin)
                    .header("access-control-request-method", method)
                    .header("access-control-request-headers", "content-type")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(axum::http::StatusCode::FORBIDDEN, response.status());
    }
}

#[tokio::test]
async fn cors_preflight_rejects_header_outside_explicit_allowlist() {
    use axum::routing::post;

    // An explicit (non-`*`) header allowlist must still reject unknown
    // preflight headers; only development/loopback policies widen to `*`.
    let security = SecurityPolicy {
        cors: CorsPolicy {
            allowed_origins: vec!["http://127.0.0.1:*".to_owned()],
            ..CorsPolicy::default()
        },
        ..SecurityPolicy::default()
    };
    let app = with_web_request_context(
        Router::new().route(
            "/app/v3/api/memberships/orders",
            post(|| async { "created" }),
        ),
        WebFrameworkLayer::new(DefaultWebRequestContextResolver::default())
            .with_security_policy(security),
    );
    let response = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/app/v3/api/memberships/orders")
                .header("origin", "http://127.0.0.1:45680")
                .header("access-control-request-method", "POST")
                .header(
                    "access-control-request-headers",
                    "content-type,x-not-allowed",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");

    assert_eq!(axum::http::StatusCode::FORBIDDEN, response.status());
}

#[tokio::test]
async fn ordinary_options_request_does_not_bypass_authentication() {
    use axum::routing::options;

    let app = with_web_request_context(
        Router::new().route(
            "/app/v3/api/memberships/orders",
            options(|| async { "options" }),
        ),
        development_cors_layer(),
    );
    let response = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/app/v3/api/memberships/orders")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");

    assert_eq!(axum::http::StatusCode::UNAUTHORIZED, response.status());
}

#[tokio::test]
async fn optional_credential_route_admits_application_credential_anonymous_request() {
    // App-api clients attach their application Access-Token to every request,
    // so a signed-out catalog read reaches an optional-credential route with an
    // application credential and no user Authorization. That is the anonymous
    // tier, not malformed partial credentials.
    let manifest = HttpRouteManifest::new(&[HttpRoute::dual_token_or_anonymous(
        HttpMethod::Get,
        "/app/v3/api/appstore/catalog/templates",
        "catalog",
        "appstore.catalog.templates.list",
    )]);
    let layer = WebFrameworkLayer::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(manifest);
    let app = with_web_request_context(
        Router::new().route(
            "/app/v3/api/appstore/catalog/templates",
            get(|| async { "catalog" }),
        ),
        layer,
    );

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app/v3/api/appstore/catalog/templates")
                .header("access-token", "application-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");
    assert_eq!(
        axum::http::StatusCode::OK,
        response.status(),
        "an application-scoped request must pass an optional-credential route"
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/app/v3/api/appstore/catalog/templates")
                .header("authorization", "Bearer user-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");
    assert_eq!(
        axum::http::StatusCode::UNAUTHORIZED,
        response.status(),
        "a user Authorization without its Access-Token is malformed"
    );
}

#[tokio::test]
async fn optional_credential_route_skips_principal_tenant_isolation_for_anonymous_requests() {
    // The production gateway builder always wires
    // EnforcePrincipalTenantIsolationPolicy; an anonymous optional-credential
    // catalog read carries no principal to isolate and must still pass.
    let manifest = HttpRouteManifest::new(&[HttpRoute::dual_token_or_anonymous(
        HttpMethod::Get,
        "/app/v3/api/appstore/catalog/templates",
        "catalog",
        "appstore.catalog.templates.list",
    )]);
    let layer = WebFrameworkLayer::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(manifest)
        .with_tenant_isolation_policy(Arc::new(EnforcePrincipalTenantIsolationPolicy));
    let app = with_web_request_context(
        Router::new().route(
            "/app/v3/api/appstore/catalog/templates",
            get(|| async { "catalog" }),
        ),
        layer,
    );

    for request in [
        Request::builder()
            .uri("/app/v3/api/appstore/catalog/templates")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri("/app/v3/api/appstore/catalog/templates")
            .header("access-token", "application-token")
            .body(Body::empty())
            .unwrap(),
    ] {
        let response = app.clone().oneshot(request).await.expect("response");
        assert_eq!(
            axum::http::StatusCode::OK,
            response.status(),
            "an anonymous optional-credential read must pass tenant isolation"
        );
    }
}

#[tokio::test]
async fn handler_receives_injected_web_request_context() {
    let layer = WebFrameworkLayer::new(DefaultWebRequestContextResolver::default());
    let app = with_web_request_context(
        Router::new().route(
            "/healthz",
            get(|ctx: WebRequestContext| async move { ctx.request_id.0.clone() }),
        ),
        layer,
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let request_id = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(!request_id.is_empty());
}

#[derive(serde::Deserialize)]
struct PingQuery {
    echo: Option<String>,
}

#[tokio::test]
async fn handler_supports_web_request_context_with_other_extractors() {
    let layer = WebFrameworkLayer::new(DefaultWebRequestContextResolver::default());
    let app = with_web_request_context(
        Router::new().route(
            "/healthz",
            get(
                |Query(query): Query<PingQuery>, ctx: WebRequestContext| async move {
                    format!("{}:{}", ctx.request_id.0, query.echo.unwrap_or_default())
                },
            ),
        ),
        layer,
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz?echo=ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(text.ends_with(":ok"));
}

/// `tower::ServiceExt::oneshot` cannot complete a WebSocket handshake; this test verifies
/// the WS route is registered and the HTTP pipeline runs (`X-SdkWork-Trace-Id` header present).
#[tokio::test]
async fn websocket_route_runs_http_pipeline_before_upgrade_extractor() {
    let resolver = DefaultWebRequestContextResolver::default();
    let profile = WebRequestContextProfile {
        public_path_prefixes: vec!["/ws".to_owned()],
        ..WebRequestContextProfile::default()
    };
    let http_layer = WebFrameworkLayer::new(resolver.clone()).with_profile(profile);
    let ws_layer = WebSocketUpgradeLayer {
        ws_chain: Arc::new(WebSocketCallInterceptorChain::new()),
        http_runtime: Arc::new(WebSocketCallRuntime::new(resolver)),
    };

    let ws_layer_for_route = ws_layer.clone();
    let app = with_web_request_context(
        Router::new().route(
            "/ws",
            get(move |ws: WebSocketUpgrade, ctx: WebRequestContext| {
                let ws_layer = ws_layer_for_route.clone();
                async move { ws_upgrade(ws, ctx, ws_layer).await }
            }),
        ),
        http_layer,
    );

    let response = app
        .oneshot(Request::builder().uri("/ws").body(Body::empty()).unwrap())
        .await
        .expect("response");

    assert!(
        response.status() == axum::http::StatusCode::UPGRADE_REQUIRED
            || response.status() == axum::http::StatusCode::BAD_REQUEST,
        "unexpected status: {}",
        response.status()
    );
    assert!(
        response.headers().get(SDKWORK_TRACE_ID_HEADER).is_some(),
        "HTTP pipeline must run before the upgrade handler"
    );
}

#[tokio::test]
async fn pipeline_problem_response_includes_trace_id_from_traceparent() {
    use axum::routing::post;
    use sdkwork_web_core::TRACEPARENT_HEADER;

    let layer = WebFrameworkLayer::new(DefaultWebRequestContextResolver::default());
    let app = with_web_request_context(
        Router::new().route("/app/v3/api/users", post(|| async { "ok" })),
        layer,
    );

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/app/v3/api/users")
                .header("origin", "https://evil.example")
                .header(
                    TRACEPARENT_HEADER,
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");

    assert_eq!(axum::http::StatusCode::FORBIDDEN, response.status());
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let payload: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(
        "4bf92f35-77b3-4da6-a3ce-929d0e0e4736",
        payload["traceId"].as_str().unwrap()
    );
    assert!(payload.get("requestId").is_none());
    assert!(payload["traceId"].as_str().is_some());
}

#[tokio::test]
async fn extractor_rejection_is_normalized_with_route_identity() {
    use axum::routing::post;

    let manifest = HttpRouteManifest::new(&[HttpRoute::public(
        HttpMethod::Post,
        "/app/v3/api/users",
        "users",
        "users.create",
    )]);
    let layer = WebFrameworkLayer::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(manifest);
    let app = with_web_request_context(
        Router::new().route(
            "/app/v3/api/users",
            post(|Json(_payload): Json<serde_json::Value>| async { "created" }),
        ),
        layer,
    );

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/app/v3/api/users")
                .header("content-type", "application/json")
                .body(Body::from("{"))
                .unwrap(),
        )
        .await
        .expect("response");

    assert_eq!(axum::http::StatusCode::BAD_REQUEST, response.status());
    assert_eq!(
        Some("application/problem+json"),
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
    );
    let trace_id = response
        .headers()
        .get(SDKWORK_TRACE_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .expect("trace header")
        .to_owned();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let payload: serde_json::Value = serde_json::from_slice(&body).expect("problem json");
    assert_eq!(Some(40002), payload["code"].as_i64());
    assert_eq!(Some(trace_id.as_str()), payload["traceId"].as_str());
    assert_eq!(Some("POST /app/v3/api/users"), payload["instance"].as_str());
    assert_eq!(Some("users.create"), payload["operationId"].as_str());
}

#[tokio::test]
async fn extractor_rejection_includes_trace_id_without_pipeline_context() {
    use axum::routing::get;
    use sdkwork_web_core::TRACEPARENT_HEADER;

    let app = Router::new().route(
        "/no-pipeline",
        get(|_ctx: WebRequestContext| async { "ok" }),
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/no-pipeline")
                .header(
                    TRACEPARENT_HEADER,
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");

    assert_eq!(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        response.status()
    );
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let payload: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(
        "https://docs.sdkwork.com/problems/50001",
        payload["type"].as_str().unwrap()
    );
    assert_eq!(
        "4bf92f35-77b3-4da6-a3ce-929d0e0e4736",
        payload["traceId"].as_str().unwrap()
    );
    assert!(payload.get("requestId").is_none());
    assert!(payload["traceId"].as_str().is_some());
}

async fn ws_upgrade(
    ws: WebSocketUpgrade,
    ctx: WebRequestContext,
    ws_layer: WebSocketUpgradeLayer<DefaultWebRequestContextResolver>,
) -> Response {
    run_websocket_session(
        ws,
        ctx,
        ws_layer,
        |_session: WebSocketSession, socket| async move {
            let _ = socket;
        },
    )
    .await
}

/// A prompt-sized JSON body must reach the handler byte for byte.
///
/// Regression: the client-context guard buffers guarded JSON bodies and must
/// hand back exactly the bytes it took. A body beyond the buffer it once used
/// reached the dependent service as an empty body, which that service then
/// reported as a missing request field (`model is required`), blaming the
/// caller for a body the gateway had already dropped.
#[tokio::test]
async fn prompt_sized_json_body_reaches_the_handler_intact() {
    use axum::routing::post;
    use sdkwork_web_core::{HttpMethod, HttpRoute, HttpRouteManifest, RouteAuth};

    // Mirror the relay's own profile and manifest for `/v1/chat/completions`:
    // the OpenAI surface is an open-api prefix whose caller the relay
    // authenticates itself once it has the payload.
    let mut profile = WebRequestContextProfile::default();
    // The relay's own profile: `/v1` is its open-api surface, not a gateway one.
    profile
        .gateway_api_prefixes
        .retain(|prefix| prefix != "/v1");
    profile.open_api_prefixes = vec!["/v1".to_owned()];
    let routes = [HttpRoute::new(
        HttpMethod::Post,
        "/v1/chat/completions",
        "Llm",
        "createChatCompletion",
        RouteAuth::Public,
    )];
    let manifest = HttpRouteManifest::new(&routes);
    let layer = WebFrameworkLayer::new(DefaultWebRequestContextResolver::default())
        .with_profile(profile)
        .with_route_manifest(manifest);
    let app = with_web_request_context(
        Router::new().route(
            "/v1/chat/completions",
            post(|request: Request<Body>| async move {
                let bytes = to_bytes(request.into_body(), 8 * 1024 * 1024)
                    .await
                    .expect("handler body");
                format!("{}", bytes.len())
            }),
        ),
        layer,
    );

    let pad = "x".repeat(300 * 1024);
    let payload = format!(
        r#"{{"model":"deepseek/deepseek-flash","messages":[{{"role":"user","content":"{pad}"}}]}}"#
    );
    let expected = payload.len();

    // Declared length (what the OpenAI SDKs send) and chunked framing (no
    // declared length) must both deliver the same bytes.
    for declared in [Some(expected), None] {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .header("content-type", "application/json");
        if let Some(length) = declared {
            builder = builder.header("content-length", length.to_string());
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::from(payload.clone())).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "declared={declared:?} body={}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            String::from_utf8(body.to_vec()).expect("utf8"),
            expected.to_string(),
            "handler saw a different byte count (declared={declared:?})"
        );
    }
}

/// Domain context a dependency module owns but a composed host cannot build.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NestedModuleRequestContext {
    tenant_id: String,
}

struct NestedModuleContextInjector;

impl DomainContextInjector for NestedModuleContextInjector {
    fn inject(&self, request: &mut axum::extract::Request, context: &WebRequestContext) {
        if let Some(principal) = context.principal.as_ref() {
            request.extensions_mut().insert(NestedModuleRequestContext {
                tenant_id: principal.tenant_id().to_owned(),
            });
        }
    }
}

async fn require_nested_module_context(
    context: Option<Extension<NestedModuleRequestContext>>,
) -> Result<String, axum::http::StatusCode> {
    let Extension(context) = context.ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
    Ok(context.tenant_id)
}

/// A module layer nested under a composed host keeps installing its own domain
/// context.
///
/// The composed host owns surface classification and authentication, so a
/// module whose layer sees the host's resolved context must not re-run the
/// interceptor chain. Skipping the chain must not skip the module's
/// `DomainContextInjector` too: the host cannot build another owner's domain
/// projection, and every handler extracting that extension would otherwise
/// fail closed with `401` (`authenticated <surface> request context is
/// required`) for a perfectly valid session — the failure reported for
/// `GET /backend/v3/api/memory/spaces` on the platform gateway.
#[tokio::test]
async fn nested_module_layer_installs_its_domain_context_under_a_composed_host() {
    let manifest = HttpRouteManifest::new(&[HttpRoute::dual_token(
        HttpMethod::Get,
        "/backend/v3/api/memory/spaces",
        "memory",
        "spaces.list",
    )]);
    let auth_token = encode_unsigned_test_jwt(serde_json::json!({
        "token_type": "auth",
        "tenant_id": "100001",
        "organization_id": "0",
        "login_scope": "TENANT",
        "user_id": "1",
        "session_id": "session-1",
        "app_id": "cloudrouter",
        "auth_level": "password"
    }));
    let access_token = encode_unsigned_test_jwt(serde_json::json!({
        "token_type": "access",
        "tenant_id": "100001",
        "organization_id": "0",
        "login_scope": "TENANT",
        "user_id": "1",
        "session_id": "session-1",
        "app_id": "cloudrouter",
        "environment": "prod",
        "deployment_mode": "saas"
    }));

    // Inner module: its framework layer owns the domain injector, exactly like
    // a dependency surface mounted inside the Cloud Router backend router.
    let module_layer = WebFrameworkLayer::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(manifest.clone())
        .with_domain_injector(Arc::new(NestedModuleContextInjector));
    let module_router = with_web_request_context(
        Router::new().route(
            "/backend/v3/api/memory/spaces",
            get(require_nested_module_context),
        ),
        module_layer,
    );

    // Outer host: the composed host installs the single authenticated pipeline
    // and installs no dependency-owned domain injector of its own.
    let host_layer = WebFrameworkLayer::new(DefaultWebRequestContextResolver::default())
        .with_route_manifest(manifest);
    let app = with_web_request_context(module_router, host_layer);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/backend/v3/api/memory/spaces")
                .header("authorization", format!("Bearer {auth_token}"))
                .header("access-token", access_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("response");

    assert_eq!(
        axum::http::StatusCode::OK,
        response.status(),
        "the nested module handler must receive its domain context"
    );
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    assert_eq!("100001", String::from_utf8(body.to_vec()).expect("utf8"));
}
