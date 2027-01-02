use crate::api_chain::{WebCallInterceptor, WebCallRuntime, WebCallStage, WebCallState};
use crate::constants::IDEMPOTENCY_KEY_HEADER;
use crate::context_injection::inject_web_request_context_with_credentials;
use crate::cors_policy::CorsPolicyContext;
use crate::error::{WebFrameworkError, WebFrameworkErrorKind};
use crate::extractors::header_value;
use crate::idempotency::{resolve_idempotency_fingerprint, IdempotencyBeginOutcome};
use crate::open_api_auth::{resolve_open_api_bearer_flexible, resolve_open_api_request_context};
use crate::policies::{AuditFact, SecurityEvent, SecurityEventKind};
use crate::problem::redact_path_template;
use crate::rate_limit_policy::RateLimitPolicyContext;
use crate::request_context::{WebApiSurface, WebAuthMode};
use crate::request_identity::{new_request_id, ServerRequestId};
use crate::resolvers::WebRequestContextResolver;
use crate::security::SecurityPolicy;
use crate::surface::{classify_api_surface, resolve_public_path};
use crate::tenant_runtime::TenantRuntimeProfileContext;
use crate::trace::resolve_trace_context;
use async_trait::async_trait;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::http::HeaderName;
use axum::response::Response;
use sdkwork_web_contract::{
    CompatibilityAuth, CompatibilitySecuritySchemeKind, HttpRoute, RouteAuth,
};
use std::time::Duration;

const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StandardWebCallInterceptorKind {
    RequestIdentity,
    SurfaceClassification,
    Cors,
    MethodGuard,
    HeaderSecurity,
    CrossSiteRequest,
    SqlInjectionGuard,
    RequestSizeLimit,
    RateLimit,
    Idempotency,
    RequestContextResolution,
    Authentication,
    CredentialBinding,
    Authorization,
    TenantIsolation,
    ContextInjection,
    Logging,
    Audit,
    ResponseIdentity,
}

#[derive(Clone, Debug)]
pub struct StandardWebCallInterceptor {
    pub kind: StandardWebCallInterceptorKind,
}

impl StandardWebCallInterceptor {
    pub fn new(kind: StandardWebCallInterceptorKind) -> Self {
        Self { kind }
    }

    fn stage_for(kind: &StandardWebCallInterceptorKind) -> WebCallStage {
        match kind {
            StandardWebCallInterceptorKind::RequestIdentity => WebCallStage::RequestIdentity,
            StandardWebCallInterceptorKind::SurfaceClassification => {
                WebCallStage::SurfaceClassification
            }
            StandardWebCallInterceptorKind::Cors => WebCallStage::Cors,
            StandardWebCallInterceptorKind::MethodGuard => WebCallStage::MethodGuard,
            StandardWebCallInterceptorKind::HeaderSecurity => WebCallStage::HeaderSecurity,
            StandardWebCallInterceptorKind::CrossSiteRequest => WebCallStage::CrossSiteRequest,
            StandardWebCallInterceptorKind::SqlInjectionGuard => WebCallStage::SqlInjectionGuard,
            StandardWebCallInterceptorKind::RequestSizeLimit => WebCallStage::RequestSizeLimit,
            StandardWebCallInterceptorKind::RateLimit => WebCallStage::RateLimit,
            StandardWebCallInterceptorKind::Idempotency => WebCallStage::Idempotency,
            StandardWebCallInterceptorKind::RequestContextResolution => {
                WebCallStage::RequestContextResolution
            }
            StandardWebCallInterceptorKind::Authentication => WebCallStage::Authentication,
            StandardWebCallInterceptorKind::CredentialBinding => WebCallStage::CredentialBinding,
            StandardWebCallInterceptorKind::Authorization => WebCallStage::Authorization,
            StandardWebCallInterceptorKind::TenantIsolation => WebCallStage::TenantIsolation,
            StandardWebCallInterceptorKind::ContextInjection => WebCallStage::ContextInjection,
            StandardWebCallInterceptorKind::Logging => WebCallStage::Logging,
            StandardWebCallInterceptorKind::Audit => WebCallStage::Audit,
            StandardWebCallInterceptorKind::ResponseIdentity => WebCallStage::ResponseIdentity,
        }
    }

    fn name_for(kind: &StandardWebCallInterceptorKind) -> &'static str {
        match kind {
            StandardWebCallInterceptorKind::RequestIdentity => "request_identity",
            StandardWebCallInterceptorKind::SurfaceClassification => "surface_classification",
            StandardWebCallInterceptorKind::Cors => "cors",
            StandardWebCallInterceptorKind::MethodGuard => "method_guard",
            StandardWebCallInterceptorKind::HeaderSecurity => "header_security",
            StandardWebCallInterceptorKind::CrossSiteRequest => "cross_site_request",
            StandardWebCallInterceptorKind::SqlInjectionGuard => "sql_injection_guard",
            StandardWebCallInterceptorKind::RequestSizeLimit => "request_size_limit",
            StandardWebCallInterceptorKind::RateLimit => "rate_limit",
            StandardWebCallInterceptorKind::Idempotency => "idempotency",
            StandardWebCallInterceptorKind::RequestContextResolution => {
                "request_context_resolution"
            }
            StandardWebCallInterceptorKind::Authentication => "authentication",
            StandardWebCallInterceptorKind::CredentialBinding => "credential_binding",
            StandardWebCallInterceptorKind::Authorization => "authorization",
            StandardWebCallInterceptorKind::TenantIsolation => "tenant_isolation",
            StandardWebCallInterceptorKind::ContextInjection => "context_injection",
            StandardWebCallInterceptorKind::Logging => "logging",
            StandardWebCallInterceptorKind::Audit => "audit",
            StandardWebCallInterceptorKind::ResponseIdentity => "response_identity",
        }
    }
}

#[async_trait]
impl<R> WebCallInterceptor<R> for StandardWebCallInterceptor
where
    R: WebRequestContextResolver + Clone,
{
    fn name(&self) -> &'static str {
        Self::name_for(&self.kind)
    }

    fn stage(&self) -> WebCallStage {
        Self::stage_for(&self.kind)
    }

    async fn before(
        &self,
        state: &mut WebCallState,
        request: &mut Request,
        runtime: &WebCallRuntime<R>,
    ) -> Result<(), WebFrameworkError> {
        match self.kind {
            StandardWebCallInterceptorKind::RequestIdentity => {
                let request_id = new_request_id();
                request.headers_mut().insert(
                    crate::constants::REQUEST_ID_HEADER,
                    axum::http::HeaderValue::from_str(&request_id)
                        .expect("generated request ids are valid header values"),
                );
                state.request_id = Some(ServerRequestId(request_id.clone()));
                let trace = resolve_trace_context(request.headers(), &request_id);
                state.traceparent = Some(trace.traceparent);
                state.tracestate = trace.tracestate;
            }
            StandardWebCallInterceptorKind::SurfaceClassification => {
                state.api_surface = classify_api_surface(&state.path, &runtime.profile);
                state.public_path = resolve_public_path(
                    &state.method,
                    &state.path,
                    &runtime.profile,
                    runtime.route_manifest.as_ref(),
                );
                if let Some(manifest) = runtime.route_manifest.as_ref() {
                    if let Some(route) = manifest.match_route(&state.method, &state.path) {
                        if state.operation_id.is_none() {
                            state.operation_id = Some(route.operation_id.to_owned());
                        }
                        state.route_template = Some(route.path.to_owned());
                        state.rate_limit_tier = route.rate_limit_tier;
                        state.manifest_idempotent = route.idempotent;
                        state.route_auth = Some(route.auth);
                        state.forbid_credential_headers = route.forbid_credential_headers;
                    }
                }
                if let Some(manifest) = runtime.route_manifest.as_ref() {
                    if let Some(route) = manifest.match_route(&state.method, &state.path) {
                        SecurityPolicy::validate_route_auth_credentials_on_surface(
                            route,
                            request.headers(),
                            Some(&state.api_surface),
                        )?;
                    }
                }
                if !matches!(
                    state.api_surface,
                    WebApiSurface::Unknown | WebApiSurface::GatewayApi
                ) {
                    runtime
                        .security_policy
                        .reject_client_identity_projection(request.headers())?;
                    // A declared vendor-compatibility prefix carries the upstream
                    // protocol's own parameter vocabulary, in which these names
                    // are payload rather than tenant selectors — see
                    // `WebRequestContextProfile::external_protocol_prefixes`.
                    // Identity-projection headers above are still rejected: they
                    // are `x-sdkwork-*` names, so no upstream client can send
                    // one by accident.
                    if !runtime.profile.is_external_protocol_path(&state.path) {
                        crate::client_context_guard::reject_client_context_selectors(
                            &state.path,
                            request.uri().query(),
                            state.api_surface.clone(),
                        )?;
                    }
                }
                if runtime.optional_features.dynamic_tenant_runtime_profile {
                    refresh_tenant_runtime_profile(state, runtime).await?;
                }
                let user_agent = request
                    .headers()
                    .get("user-agent")
                    .and_then(|value| value.to_str().ok());
                let explicit_client = request
                    .headers()
                    .get("x-sdkwork-client-kind")
                    .and_then(|value| value.to_str().ok());
                state.client_kind = Some(crate::client_kind::infer_client_kind(
                    user_agent,
                    explicit_client,
                ));
            }
            StandardWebCallInterceptorKind::Cors => {
                // Open-api is a server-to-server / generated-SDK surface: calls
                // carry no browser Origin and must never be CORS-checked
                // (WEB_BACKEND_SPEC, open-api CORS exemption).
                if matches!(
                    state.api_surface,
                    crate::request_context::WebApiSurface::OpenApi
                ) {
                    return Ok(());
                }
                // The layer's own source wins when the host opted in
                // (`dynamic_cors_policy`). Otherwise a dependency router that
                // was assembled with its own static `SecurityPolicy` still
                // consults the process-wide source the host registered, so an
                // outer gateway and its embedded modules cannot disagree about
                // an `Origin` (`WEB_FRAMEWORK_SPEC.md` §12). The overlay is
                // merged onto this layer's static floor rather than replacing
                // it, so a module never inherits an origin set it did not
                // configure except for the deployment-wide additions.
                let source = if runtime.optional_features.dynamic_cors_policy {
                    Some(std::sync::Arc::clone(&runtime.dynamic_cors_policy_source))
                } else {
                    crate::cors_policy::process_cors_policy_source()
                };
                if let Some(source) = source {
                    let ctx = CorsPolicyContext {
                        tenant_id: state
                            .principal
                            .as_ref()
                            .map(|principal| principal.tenant_id().to_owned()),
                        environment: runtime.profile.environment.clone(),
                        api_surface: state.api_surface.clone(),
                        origin: state.origin.clone(),
                    };
                    if let Some(overlay) = source.resolve(&ctx).await? {
                        state.resolved_cors = Some(crate::cors_policy::merge_cors_policies(
                            &runtime.security_policy.cors,
                            &overlay,
                        ));
                    }
                }
                let cors = runtime.effective_cors(state);
                if !state.public_path || is_cors_preflight(state) {
                    if let Err(error) = SecurityPolicy::validate_cors_policy(cors, request) {
                        emit_security_event(
                            runtime,
                            state,
                            SecurityEventKind::CorsDenied,
                            error.message.clone(),
                        )
                        .await?;
                        return Err(error);
                    }
                    if is_cors_preflight(state) {
                        if let Err(error) = cors.validate_preflight(request) {
                            emit_security_event(
                                runtime,
                                state,
                                SecurityEventKind::CorsDenied,
                                error.message.clone(),
                            )
                            .await?;
                            return Err(error);
                        }
                    }
                }
            }
            StandardWebCallInterceptorKind::MethodGuard => {
                runtime.security_policy.validate_method(request)?;
            }
            StandardWebCallInterceptorKind::CrossSiteRequest => {
                if is_cors_preflight(state) {
                    return Ok(());
                }
                // Open-api calls authenticate with API keys / bearer tokens, not
                // cookies, and originate from non-browser clients; cross-site
                // origin enforcement (CSRF guard) does not apply.
                if matches!(
                    state.api_surface,
                    crate::request_context::WebApiSurface::OpenApi
                ) {
                    return Ok(());
                }
                let cors = runtime.effective_cors(state);
                if let Err(error) = SecurityPolicy::validate_cross_site_request_with_cors(
                    &runtime.security_policy.cross_site,
                    cors,
                    request,
                    state.public_path,
                ) {
                    emit_security_event(
                        runtime,
                        state,
                        SecurityEventKind::CorsDenied,
                        error.message.clone(),
                    )
                    .await?;
                    return Err(error);
                }
            }
            StandardWebCallInterceptorKind::SqlInjectionGuard => {
                runtime.security_policy.validate_sql_injection(request)?;
            }
            StandardWebCallInterceptorKind::RequestSizeLimit => {
                runtime.security_policy.validate_content_length_with_limit(
                    request,
                    runtime.effective_max_content_length(state),
                )?;
                if runtime.optional_features.json_content_type_guard {
                    runtime
                        .security_policy
                        .validate_json_content_type(request)?;
                }
                let json_inspect_limit = runtime
                    .effective_max_content_length(state)
                    .or(runtime
                        .security_policy
                        .request_size_limit
                        .max_content_length)
                    .unwrap_or(16 * 1024 * 1024);
                // Same exemption as the query guard in `SurfaceClassification`,
                // and skipped for the same reason: an upstream protocol's
                // top-level keys are its payload schema. Skipping the call also
                // keeps the body unbuffered, which is how a request that is not
                // inspected is expected to reach its extractor.
                if !runtime.profile.is_external_protocol_path(&state.path) {
                    crate::client_context_guard::inspect_json_body_context_selectors(
                        request,
                        json_inspect_limit,
                        state.api_surface.clone(),
                    )
                    .await?;
                }
            }
            StandardWebCallInterceptorKind::RateLimit => {
                // Skip rate limiting for health check and metrics endpoints.
                // These paths are critical for monitoring and orchestration systems
                // and must not be throttled. SECURITY_SPEC §4.3 / WEB_FRAMEWORK_STANDARD §6.
                // CORS preflight requests are metadata probes that the browser
                // issues before every cross-origin call; they must neither
                // consume the anonymous request budget nor be throttled,
                // otherwise a preflight 429 surfaces to the browser as a CORS
                // failure (mirrors the preflight exemptions in the
                // CrossSiteRequest, Idempotency, and Authentication stages).
                let is_health_or_metrics = matches!(
                    state.path.as_str(),
                    "/healthz" | "/readyz" | "/livez" | "/metrics" | "/favicon.ico"
                );
                if !is_health_or_metrics
                    && !is_cors_preflight(state)
                    && runtime.rate_limit_globally_enabled(state)
                    && runtime.security_policy.rate_limit.pre_auth_rate_limit
                {
                    resolve_dynamic_rate_limit(state, runtime).await?;
                    apply_rate_limit(state, runtime).await?;
                }
            }
            StandardWebCallInterceptorKind::Idempotency => {
                let idempotency_required = runtime
                    .security_policy
                    .idempotency
                    .require_for_retryable_commands
                    || state.manifest_idempotent;
                if idempotency_required
                    && is_idempotent_command(&state.method)
                    && !is_cors_preflight(state)
                {
                    // Do not reserve keys for unauthenticated protected requests (auth fails later).
                    if !state.public_path && !state.credentials_present() {
                        return Ok(());
                    }
                    let Some(client_key) = state
                        .idempotency_key
                        .clone()
                        .or_else(|| header_value(request.headers(), IDEMPOTENCY_KEY_HEADER))
                    else {
                        return Err(WebFrameworkError::bad_request(
                            "Idempotency-Key header is required for this command",
                        ));
                    };
                    validate_idempotency_key(&client_key)?;
                    let store_key = state.scoped_idempotency_store_key(&client_key);
                    let fingerprint = resolve_idempotency_fingerprint(
                        &state.method,
                        &state.path,
                        state.operation_id.as_deref(),
                        request.headers(),
                        runtime
                            .security_policy
                            .idempotency
                            .require_body_hash_for_payload,
                    )?;
                    let ttl = Duration::from_secs(
                        runtime.security_policy.idempotency.retention_secs.max(1),
                    );
                    match runtime
                        .idempotency_store
                        .begin(&store_key, &fingerprint, ttl)
                        .await?
                    {
                        IdempotencyBeginOutcome::Leader => {
                            state.idempotency_key = Some(store_key);
                            state.idempotency_fingerprint = Some(fingerprint);
                            state.idempotency_leader = true;
                        }
                        IdempotencyBeginOutcome::Replay(record) => {
                            state.idempotency_replay = Some(record);
                        }
                    }
                }
            }
            StandardWebCallInterceptorKind::RequestContextResolution => {
                let headers = request.headers().clone();
                resolve_request_context(state, &headers, runtime).await?;
                if state.auth_mode == WebAuthMode::DualToken
                    && !is_cors_preflight(state)
                    && !runtime.resolver.uses_custom_dual_token_credentials()
                {
                    let request_verified = matches!(
                        state.principal.as_ref().and_then(|p| p.verification),
                        Some(crate::request_context::WebCredentialVerification::AppJwt)
                    );
                    if request_verified || runtime.auth_require_verified_dual_token_contract() {
                        verify_dual_token_request(state, runtime).await?;
                    } else {
                        state.verified_credential_digest = None;
                    }
                } else {
                    state.verified_credential_digest = None;
                }
            }
            StandardWebCallInterceptorKind::Authentication => {
                if let Err(error) = require_authenticated_context(state) {
                    emit_security_event(
                        runtime,
                        state,
                        SecurityEventKind::AuthenticationFailed,
                        error.message.clone(),
                    )
                    .await?;
                    return Err(error);
                }
                if runtime.optional_features.dynamic_tenant_runtime_profile {
                    refresh_tenant_runtime_profile(state, runtime).await?;
                    try_acquire_tenant_concurrency(state, runtime).await?;
                }
            }
            StandardWebCallInterceptorKind::CredentialBinding => {
                if !state.cors_preflight
                    && state.auth_mode == WebAuthMode::DualToken
                    && !runtime.resolver.uses_custom_dual_token_credentials()
                {
                    let configured = runtime.credential_validator.as_deref().ok_or_else(|| {
                        WebFrameworkError::dependency_unavailable(
                            "Verified application credential binding is not configured",
                        )
                    })?;
                    let runtime_validator = runtime.credential_verifier.verifier_capability();
                    let verified = runtime_validator.map(crate::deploy_app::VerificationValidator);
                    let validator = if configured.available() {
                        configured
                    } else if let Some(capability) = verified.as_ref() {
                        capability
                    } else {
                        configured
                    };
                    let principal = state.principal.as_ref().ok_or_else(|| {
                        WebFrameworkError::missing_credentials(
                            "Authenticated principal is required",
                        )
                    })?;
                    let raw_auth = state.credentials.auth_token.as_deref().ok_or_else(|| {
                        WebFrameworkError::missing_credentials("auth_token is required")
                    })?;
                    let raw_access =
                        state.credentials.access_token.as_deref().ok_or_else(|| {
                            WebFrameworkError::missing_credentials("access_token is required")
                        })?;
                    if state.credentials.api_key.is_some()
                        || state.credentials.oauth_bearer.is_some()
                        || state.credentials.ingress_token.is_some()
                        || state.credentials.agent_token.is_some()
                    {
                        return Err(WebFrameworkError::invalid_credentials(
                            "Mixed credential channels are not allowed",
                        ));
                    }
                    // Request-context verification above already checked the
                    // exact principal against both raw credentials.
                    validator
                        .validate_verified(principal, raw_auth, raw_access)
                        .await?;
                    crate::deploy_app::verify_context_credentials(state)?;
                }
            }
            StandardWebCallInterceptorKind::Authorization => {
                if !state.public_path && !is_cors_preflight(state) {
                    let ctx = state.to_context()?;
                    if let Err(error) = runtime
                        .authorization
                        .authorize(&ctx, state.operation_id.as_deref())
                    {
                        emit_security_event(
                            runtime,
                            state,
                            SecurityEventKind::AuthorizationDenied,
                            error.message.clone(),
                        )
                        .await?;
                        return Err(error);
                    }
                    if runtime.rate_limit_globally_enabled(state)
                        && runtime.security_policy.rate_limit.tenant_limit_after_auth
                    {
                        resolve_dynamic_rate_limit(state, runtime).await?;
                        apply_rate_limit(state, runtime).await?;
                    }
                }
            }
            StandardWebCallInterceptorKind::TenantIsolation => {
                // Optional-credential routes admit anonymous visitors by
                // contract: there is no principal to isolate, and the domain
                // layer resolves the public scope on its own (the catalog
                // services fall back to the platform's public tenant).
                // Signed-in requests on the same route keep every isolation
                // check below.
                let anonymous_optional = state.route_auth == Some(RouteAuth::DualTokenOrAnonymous)
                    && state.principal.is_none();
                if !state.public_path && !anonymous_optional && !is_cors_preflight(state) {
                    let ctx = state.to_context()?;
                    if let Some(manifest) = runtime.route_manifest.as_ref() {
                        if let Some(route) = manifest.match_route(&state.method, &state.path) {
                            // Mirrored external wires (API_SPEC §4.5.2) use the
                            // vendor's own path-parameter vocabulary: an
                            // `{orgId}` on a mem0 route is the vendor's
                            // identifier, never an SDKWork organization id,
                            // so the path-resource guard does not apply.
                            if route.external_wire_protocol.is_none() {
                                if let Err(error) = crate::path_resource_guard::
                                    verify_path_resource_ids_match_principal(
                                        &ctx,
                                        route.path,
                                        route.required_permission,
                                    )
                                {
                                    emit_security_event(
                                        runtime,
                                        state,
                                        SecurityEventKind::TenantIsolationDenied,
                                        error.message.clone(),
                                    )
                                    .await?;
                                    return Err(error);
                                }
                            }
                        }
                    }
                    if let Err(error) = runtime
                        .tenant_isolation
                        .enforce(&ctx, state.operation_id.as_deref())
                    {
                        emit_security_event(
                            runtime,
                            state,
                            SecurityEventKind::TenantIsolationDenied,
                            error.message.clone(),
                        )
                        .await?;
                        return Err(error);
                    }
                }
            }
            StandardWebCallInterceptorKind::ContextInjection => {
                let context = state.to_context()?;
                let request_id = context.request_id.clone();
                // APP_SDK_INTEGRATION_SPEC §5.2.1: the verified caller's dual
                // credentials travel beside the context so an outbound backend
                // SDK call can carry them instead of substituting process
                // credentials. The context itself keeps only presence flags.
                let credentials = crate::CallerCredentials::new(
                    state.credentials.auth_token.clone(),
                    state.credentials.access_token.clone(),
                );
                inject_web_request_context_with_credentials(
                    request,
                    request_id,
                    context,
                    credentials,
                    &runtime.domain_injectors,
                );
            }
            StandardWebCallInterceptorKind::Logging => {
                state.accepted_at = Some(std::time::Instant::now());
                let route_template = redact_path_template(&state.path);
                tracing::info!(
                    request_id = ?state.request_id_value(),
                    api_surface = ?state.api_surface,
                    method = %state.method,
                    route_template = %route_template,
                    operation_id = ?state.operation_id,
                    public_path = state.public_path,
                    "web request accepted"
                );
            }
            StandardWebCallInterceptorKind::Audit => {}
            StandardWebCallInterceptorKind::HeaderSecurity
            | StandardWebCallInterceptorKind::ResponseIdentity => {}
        }
        Ok(())
    }

    async fn after(
        &self,
        state: &WebCallState,
        response: &mut Response,
        runtime: &WebCallRuntime<R>,
    ) -> Result<(), WebFrameworkError> {
        match self.kind {
            StandardWebCallInterceptorKind::Idempotency => {
                if state.idempotency_leader {
                    if let (Some(key), Some(fingerprint)) =
                        (&state.idempotency_key, &state.idempotency_fingerprint)
                    {
                        // Streaming responses must never enter the replay cache.
                        // `to_bytes` would hold the response until the stream
                        // ends — turning an incremental SSE delivery into one
                        // buffered blob (and failing with `payload_too_large`
                        // once the capture exceeds the cache limit). Releasing
                        // the reservation keeps the retry contract sane: a
                        // retried command re-executes instead of replaying a
                        // truncated capture.
                        if is_event_stream_response(response) {
                            if let Err(error) =
                                runtime.idempotency_store.release(key, fingerprint).await
                            {
                                tracing::warn!(
                                    request_id = ?state.request_id_value(),
                                    error = ?error,
                                    "idempotency release failed for a streaming response"
                                );
                            }
                            return Ok(());
                        }
                        let ttl = Duration::from_secs(
                            runtime.security_policy.idempotency.retention_secs.max(1),
                        );
                        let max_bytes = runtime
                            .security_policy
                            .idempotency
                            .max_cached_response_bytes;
                        // Observation must not cost the caller its response. A
                        // body that cannot be proven to fit the cache budget
                        // cannot be replayed once it has been read, so the
                        // response is passed through untouched and only the
                        // reservation is released (a retried command then
                        // re-executes instead of replaying a truncated answer).
                        if !crate::body_contract::may_buffer_whole(
                            response.body(),
                            max_bytes as usize,
                        ) {
                            if let Err(error) =
                                runtime.idempotency_store.release(key, fingerprint).await
                            {
                                tracing::warn!(
                                    request_id = ?state.request_id_value(),
                                    error = ?error,
                                    "idempotency release failed for an uncacheable response"
                                );
                            }
                            return Ok(());
                        }
                        let (parts, body) =
                            std::mem::replace(response, Response::new(axum::body::Body::empty()))
                                .into_parts();
                        // The budget check above proved the declared length fits,
                        // so a failure here is a transport fault, not an
                        // oversized response.
                        let bytes = axum::body::to_bytes(body, max_bytes as usize)
                            .await
                            .map_err(|_| {
                                WebFrameworkError::payload_too_large(
                                    "idempotency response exceeds cache limit",
                                )
                            })?;
                        let content_type = parts
                            .headers
                            .get(axum::http::header::CONTENT_TYPE)
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned);
                        let status_code = parts.status.as_u16();
                        let store_result =
                            if status_code >= 500 || !(200..300).contains(&status_code) {
                                runtime.idempotency_store.release(key, fingerprint).await
                            } else {
                                runtime
                                    .idempotency_store
                                    .complete(
                                        key,
                                        fingerprint,
                                        crate::idempotency::IdempotencyResponseRecord {
                                            status_code,
                                            body: bytes.to_vec(),
                                            content_type,
                                        },
                                        ttl,
                                    )
                                    .await
                            };
                        if let Err(error) = store_result {
                            tracing::warn!(
                                request_id = ?state.request_id_value(),
                                status_code,
                                error = ?error,
                                "idempotency store update failed after handler completed"
                            );
                        }
                        *response = Response::from_parts(parts, axum::body::Body::from(bytes));
                    }
                }
            }
            StandardWebCallInterceptorKind::ResponseIdentity => {
                let trace_id = state
                    .traceparent
                    .as_deref()
                    .and_then(crate::trace::trace_id_from_traceparent)
                    .and_then(crate::trace::normalize_wire_trace_id)
                    .or_else(|| {
                        state.request_id_value().map(|request_id| {
                            crate::trace::resolve_problem_trace_id(request_id, None)
                        })
                    });
                if let Some(trace_id) = trace_id {
                    if let Ok(value) = axum::http::HeaderValue::from_str(&trace_id) {
                        response.headers_mut().insert(
                            HeaderName::from_static(
                                crate::constants::SDKWORK_TRACE_ID_HEADER_LOWER,
                            ),
                            value,
                        );
                    }
                }
                if let Some(traceparent) = &state.traceparent {
                    if let Ok(value) = axum::http::HeaderValue::from_str(traceparent) {
                        response
                            .headers_mut()
                            .insert(crate::trace::TRACEPARENT_HEADER, value);
                    }
                }
                if let Some(tracestate) = &state.tracestate {
                    if let Ok(value) = axum::http::HeaderValue::from_str(tracestate) {
                        response
                            .headers_mut()
                            .insert(crate::trace::TRACESTATE_HEADER, value);
                    }
                }
                // Vendor-compatibility operations (`API_SPEC.md` §4.5.2) mirror
                // the upstream platform's error wire exactly. Normalizing their
                // non-ProblemDetail 4xx/5xx bodies to the SDKWork `50301`
                // ProblemDetail destroys the provider/gateway error code and
                // actionable sentence before the host's vendor-error layer can
                // see it. Preserve every declared external protocol path — both
                // the profile prefix declaration and the operation-level route
                // declaration — exactly as `API_SPEC.md` §15 requires.
                let problem_result = if request_uses_external_wire(state, runtime) {
                    // External protocol bodies already follow their vendor's
                    // schema. A ProblemDetail a framework/host layer produced is
                    // still enriched with correlation fields; non-ProblemDetail
                    // vendor errors are passed through byte for byte.
                    crate::problem::enrich_problem_response(state.problem_correlation(), response)
                        .await
                } else {
                    crate::problem::normalize_problem_response(
                        state.problem_correlation(),
                        response,
                    )
                    .await
                };
                if let Err(error) = problem_result {
                    tracing::warn!(
                        request_id = ?state.request_id_value(),
                        operation_id = ?state.operation_id,
                        error = %error,
                        "problem response enrichment failed"
                    );
                }
            }
            StandardWebCallInterceptorKind::HeaderSecurity => {
                runtime.security_policy.apply_response_headers(response);
            }
            StandardWebCallInterceptorKind::Cors => {
                SecurityPolicy::apply_cors_policy_headers_from_origin(
                    runtime.effective_cors(state),
                    state.origin.as_deref(),
                    response,
                );
            }
            StandardWebCallInterceptorKind::Audit => {
                let fact = AuditFact {
                    request_id: state.request_id_value().unwrap_or("unknown").to_owned(),
                    tenant_id: state
                        .principal
                        .as_ref()
                        .map(|principal| principal.tenant_id().to_owned()),
                    user_id: state
                        .principal
                        .as_ref()
                        .map(|principal| principal.user_id().to_owned()),
                    api_surface: state.api_surface.clone(),
                    path: redact_path_template(&state.path),
                    method: state.method.clone(),
                    operation_id: state.operation_id.clone(),
                    status_code: Some(response.status().as_u16()),
                    duration_ms: state
                        .accepted_at
                        .map(|started| started.elapsed().as_millis() as u64),
                };
                runtime.audit_emitter.emit(fact).await?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// True when the response is a Server-Sent Events stream.
///
/// SSE responses are unbounded in time, so the idempotency `after` stage must
/// skip them: buffering the body would stall incremental delivery for the whole
/// turn (see the `Idempotency` arm of `after`).
fn is_event_stream_response(response: &Response) -> bool {
    response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_ascii_lowercase().starts_with("text/event-stream"))
        .unwrap_or(false)
}

fn validate_idempotency_key(value: &str) -> Result<(), WebFrameworkError> {
    if value.len() > MAX_IDEMPOTENCY_KEY_BYTES {
        return Err(WebFrameworkError::bad_request(
            "Idempotency-Key header must not exceed 128 bytes",
        )
        .with_reason("invalid-idempotency-key"));
    }
    Ok(())
}

/// Verify the exact dual-token pair against the installed credential verifier
/// before the deploy admission contract may consume the principal. The
/// request-context resolver may already authenticate the pair from the
/// authoritative session store without setting the deploy verification marker;
/// the verifier capability is the authority that adds it.
async fn verify_dual_token_request<R>(
    state: &mut WebCallState,
    runtime: &WebCallRuntime<R>,
) -> Result<(), WebFrameworkError>
where
    R: WebRequestContextResolver + Clone,
{
    let existing = state.principal.as_ref().cloned().ok_or_else(|| {
        WebFrameworkError::invalid_credentials("A verified dual-token principal is required")
    })?;
    let raw_auth = state
        .credentials
        .auth_token
        .as_deref()
        .ok_or_else(|| WebFrameworkError::missing_credentials("auth_token is required"))?
        .to_owned();
    let raw_access = state
        .credentials
        .access_token
        .as_deref()
        .ok_or_else(|| WebFrameworkError::missing_credentials("access_token is required"))?
        .to_owned();
    let verifier = &runtime.credential_verifier;
    if !runtime.resolver.uses_verified_signatures()
        || matches!(
            runtime.resolver.resolver_production_profile(),
            crate::resolvers::ResolverProductionProfile::Unspecified
        )
    {
        return Err(WebFrameworkError::invalid_credentials(
            "Deploy admission requires a signature-verifying production resolver",
        ));
    }
    if let Some(capability) = verifier.verifier_capability() {
        let mut resolved = capability
            .resolve_authenticated_pair(&raw_auth, &raw_access)
            .await?;
        if resolved.verification.is_none()
            || resolved.tenancy != existing.tenancy
            || resolved.app != existing.app
            || resolved.subject.user_id != existing.subject.user_id
            || resolved.subject.subject_type != existing.subject.subject_type
            || resolved.auth != existing.auth
        {
            return Err(WebFrameworkError::invalid_credentials(
                "Authenticated deploy identity changed during verification",
            ));
        }
        resolved.verification = Some(crate::request_context::WebCredentialVerification::AppJwt);
        state.principal = Some(resolved);
    } else {
        verifier
            .verify_deploy_pair(&existing, &raw_auth, &raw_access)
            .await?;
        let principal = state.principal.as_mut().ok_or_else(|| {
            WebFrameworkError::invalid_credentials("A verified dual-token principal is required")
        })?;
        principal.verification = Some(crate::request_context::WebCredentialVerification::AppJwt);
    }
    crate::deploy_app::record_verified_credentials(state, &raw_auth, &raw_access);
    Ok(())
}

async fn resolve_request_context<R>(
    state: &mut WebCallState,
    headers: &HeaderMap,
    runtime: &WebCallRuntime<R>,
) -> Result<(), WebFrameworkError>
where
    R: WebRequestContextResolver + Clone,
{
    if is_cors_preflight(state) {
        state.auth_mode = WebAuthMode::Public;
        state.principal = None;
        return Ok(());
    }

    if matches!(state.api_surface, WebApiSurface::Unknown) && state.public_path {
        if state.credentials.auth_token.is_some()
            || state.credentials.access_token.is_some()
            || state.credentials.api_key.is_some()
            || state.credentials.ingress_token.is_some()
            || state.credentials.oauth_bearer.is_some()
            || state.credentials.agent_token.is_some()
        {
            return Err(WebFrameworkError::invalid_credentials(
                "Public routes must not receive credential headers",
            ));
        }
        state.auth_mode = WebAuthMode::Public;
        state.principal = None;
        return Ok(());
    }

    match state.api_surface {
        WebApiSurface::OpenApi => {
            match state.route_auth {
                Some(RouteAuth::Public) => {
                    state.auth_mode = WebAuthMode::Public;
                    state.principal = None;
                    return Ok(());
                }
                Some(RouteAuth::RefreshToken) => {
                    return Err(WebFrameworkError::bad_request(
                        "refresh-token authentication is valid only on app-api routes",
                    )
                    .with_reason("invalid-refresh-token-surface"));
                }
                Some(RouteAuth::CredentialEntryBootstrap) => {
                    return finish_credential_entry_bootstrap_context(state, runtime).await;
                }
                Some(RouteAuth::Compatibility) => {
                    let route = matched_route(state, runtime).ok_or_else(|| {
                        WebFrameworkError::bad_request(
                            "compatibility authentication requires a matched route manifest",
                        )
                        .with_reason("invalid-compatibility-auth-contract")
                    })?;
                    let compatibility = route.compatibility_auth.as_ref().ok_or_else(|| {
                        WebFrameworkError::bad_request(
                            "compatibility route is missing external authentication metadata",
                        )
                        .with_reason("invalid-compatibility-auth-contract")
                    })?;
                    let credentials = extract_compatibility_credentials(compatibility, headers)?;
                    state.principal = Some(
                        runtime
                            .resolver
                            .resolve_compatibility(compatibility.external_protocol_id, &credentials)
                            .await?,
                    );
                    state.auth_mode = WebAuthMode::Compatibility;
                    return Ok(());
                }
                _ => {}
            }
            // OpenApiBearerFlexible: a single bearer credential is classified
            // into the API key channel (sk-/sp-/ok- prefixes) or the auth token
            // channel, resolved by the configured classifier.
            if state.route_auth == Some(RouteAuth::OpenApiBearerFlexible) {
                let (auth_mode, principal) = resolve_open_api_bearer_flexible(
                    &state.credentials,
                    runtime.open_api_bearer_classifier.as_ref(),
                    &runtime.resolver,
                )
                .await?;
                state.auth_mode = auth_mode;
                state.principal = Some(principal);
                return Ok(());
            }
            let route_auth = state.route_auth.or_else(|| {
                if state.credentials.access_token.is_some() {
                    Some(RouteAuth::ApiKeyOrDualToken)
                } else {
                    Some(RouteAuth::OpenApiFlexible)
                }
            });
            let (auth_mode, principal) = resolve_open_api_request_context(
                &state.credentials,
                headers,
                route_auth,
                runtime.open_api_scheme_detector.as_ref(),
                &runtime.resolver,
            )
            .await?;
            state.principal = Some(match auth_mode {
                WebAuthMode::DualToken => {
                    if runtime.resolver.uses_custom_dual_token_credentials() {
                        if !runtime.resolver.uses_verified_signatures() {
                            return Err(WebFrameworkError::invalid_credentials(
                                "Custom dual-token credentials require a signature-verifying resolver",
                            ));
                        }
                        principal
                    } else {
                        crate::deploy_app::check_dual_pair(
                            &runtime.resolver,
                            &state.credentials,
                            principal,
                            runtime.credential_validator.as_deref(),
                        )
                        .await?
                    }
                }
                WebAuthMode::Compatibility => crate::deploy_app::mark_verified(
                    principal,
                    crate::request_context::WebCredentialVerification::Compatibility,
                ),
                WebAuthMode::OAuth | WebAuthMode::ApiKey => crate::deploy_app::mark_verified(
                    principal,
                    crate::request_context::WebCredentialVerification::Machine,
                ),
                _ => principal,
            });
            state.auth_mode = auth_mode;
        }
        WebApiSurface::InternalApi => {
            if state.route_auth != Some(RouteAuth::IngressToken) {
                return Err(WebFrameworkError::missing_credentials(
                    "protected internal-api routes require ingress-token auth",
                ));
            }
            let ingress_token = state.credentials.ingress_token.as_deref().ok_or_else(|| {
                WebFrameworkError::missing_credentials(
                    "internal-api requests require X-SDKWork-Ingress-Token",
                )
                .with_reason("missing-ingress-token")
            })?;
            let access_token = required_non_open_api_access_token(state)?;
            runtime.resolver.resolve_access_token(access_token).await?;
            state.principal = Some(crate::deploy_app::mark_verified(
                runtime.resolver.resolve_api_key(ingress_token).await?,
                crate::request_context::WebCredentialVerification::Machine,
            ));
            state.auth_mode = WebAuthMode::IngressToken;
        }
        WebApiSurface::AppApi | WebApiSurface::BackendApi | WebApiSurface::GatewayApi => {
            if state.route_auth == Some(RouteAuth::DualToken) {
                if state.credentials.api_key.is_some()
                    || state.credentials.oauth_bearer.is_some()
                    || state.credentials.ingress_token.is_some()
                    || state.credentials.agent_token.is_some()
                {
                    return Err(WebFrameworkError::invalid_credentials(
                        "A dual-token route requires only the auth and access token channels",
                    ));
                }
                if state.api_surface == WebApiSurface::GatewayApi && state.public_path {
                    if runtime.auth_require_verified_dual_token_contract() {
                        let a = state.credentials.auth_token.as_deref().ok_or_else(|| {
                            WebFrameworkError::missing_credentials(
                                "Authorization is required by deploy admission",
                            )
                        })?;
                        let b = state.credentials.access_token.as_deref().ok_or_else(|| {
                            WebFrameworkError::missing_credentials(
                                "Access-Token is required by deploy admission",
                            )
                        })?;
                        state.principal = Some(runtime.resolver.resolve_dual_token(a, b).await?);
                        state.auth_mode = WebAuthMode::DualToken;
                        return Ok(());
                    }
                    if state.principal.is_none()
                        && state.credentials.auth_token.is_some()
                        && state.credentials.access_token.is_some()
                    {
                        state.auth_mode = WebAuthMode::DualToken;
                    } else {
                        state.auth_mode = WebAuthMode::Public;
                    }
                    return Ok(());
                }
                let auth_token = state.credentials.auth_token.as_deref().ok_or_else(|| {
                    WebFrameworkError::missing_credentials(
                        "Dual-token authentication requires Authorization",
                    )
                })?;
                let access_token = state.credentials.access_token.as_deref().ok_or_else(|| {
                    WebFrameworkError::missing_credentials(
                        "Dual-token authentication requires Access-Token",
                    )
                })?;
                state.principal = Some(
                    crate::deploy_app::check_dual_pair(
                        &runtime.resolver,
                        &state.credentials,
                        runtime
                            .resolver
                            .resolve_dual_token(auth_token, access_token)
                            .await?,
                        runtime.credential_validator.as_deref(),
                    )
                    .await?,
                );
                state.auth_mode = WebAuthMode::DualToken;
                return Ok(());
            }
            match state.route_auth {
                Some(RouteAuth::Public) => {
                    if matches!(
                        state.api_surface,
                        WebApiSurface::AppApi | WebApiSurface::BackendApi
                    ) {
                        state.auth_mode = WebAuthMode::Public;
                        state.principal = None;
                        // Anonymous routes stay anonymous, but the application
                        // `Access-Token` is the tenant credential that scopes
                        // per-application resources (for example the login QR
                        // code of each application). Resolve it as optional
                        // tenant context when present and valid; an absent,
                        // stale, or malformed token must never turn an
                        // anonymous entry point into a 400/401.
                        let optional_access_token = state.credentials.access_token.clone();
                        if let Some(access_token) = optional_access_token.as_deref() {
                            match runtime.resolver.resolve_access_token(access_token).await {
                                Ok(principal) => {
                                    state.principal = Some(principal);
                                }
                                Err(error) => {
                                    tracing::debug!(
                                        path = %state.path,
                                        error = %error,
                                        "ignoring optional access-token on anonymous route"
                                    );
                                }
                            }
                        }
                        return Ok(());
                    }
                    return Err(WebFrameworkError::missing_credentials(
                        "gateway-api routes must not declare public authentication",
                    )
                    .with_reason("invalid-non-open-api-public-route"));
                }
                Some(RouteAuth::DualTokenOrAnonymous) => {
                    if state.api_surface != WebApiSurface::AppApi {
                        return Err(WebFrameworkError::missing_credentials(
                            "dual-token-or-anonymous authentication is valid only on app-api routes",
                        )
                        .with_reason("invalid-optional-credential-surface"));
                    }
                    if state.credentials.api_key.is_some()
                        || state.credentials.ingress_token.is_some()
                        || state.credentials.agent_token.is_some()
                    {
                        return Err(WebFrameworkError::invalid_credentials(
                            "Optional dual-token routes must not mix credential channels",
                        ));
                    }
                    // Resolve the signed-in principal when a token pair is
                    // supplied; anonymous visitors fall back to a public
                    // context (catalog browsing must never be gated).
                    if state.credentials.access_token.is_some()
                        && state.credentials.auth_token.is_some()
                    {
                        let access_token =
                            state.credentials.access_token.clone().ok_or_else(|| {
                                WebFrameworkError::missing_credentials(
                                    "dual-token-or-anonymous requests require both tokens",
                                )
                            })?;
                        let auth_token = state.credentials.auth_token.clone().ok_or_else(|| {
                            WebFrameworkError::missing_credentials(
                                "dual-token-or-anonymous requests require both tokens",
                            )
                        })?;
                        state.principal = Some(
                            crate::deploy_app::resolve_verified_pair(
                                &runtime.resolver,
                                &runtime.credential_verifier,
                                &auth_token,
                                &access_token,
                            )
                            .await?,
                        );
                        state.auth_mode = WebAuthMode::DualToken;
                    } else {
                        state.auth_mode = WebAuthMode::Public;
                        state.principal = None;
                    }
                    return Ok(());
                }
                Some(RouteAuth::BootstrapBody) => {
                    if state.api_surface != WebApiSurface::BackendApi {
                        return Err(WebFrameworkError::missing_credentials(
                            "bootstrap-body authentication is valid only on backend-api routes",
                        )
                        .with_reason("invalid-bootstrap-body-surface"));
                    }
                    state.auth_mode = WebAuthMode::BootstrapBody;
                    state.principal = None;
                    return Ok(());
                }
                Some(RouteAuth::CredentialEntryBootstrap) => {
                    return finish_credential_entry_bootstrap_context(state, runtime).await;
                }
                Some(RouteAuth::RefreshToken) => {
                    if state.api_surface != WebApiSurface::AppApi {
                        return Err(WebFrameworkError::bad_request(
                            "refresh-token authentication is valid only on app-api routes",
                        )
                        .with_reason("invalid-refresh-token-surface"));
                    }
                    state.auth_mode = WebAuthMode::RefreshToken;
                    state.principal = None;
                    return Ok(());
                }
                _ => {}
            }
            // AgentToken routes resolve via api-key path using X-SDKWork-Agent-Token (C8-C9).
            // Agent token proves the agent identity; Access-Token still supplies app/tenant scope.
            if state.route_auth == Some(RouteAuth::AgentToken) {
                let agent_token = state.credentials.agent_token.as_deref().ok_or_else(|| {
                    WebFrameworkError::missing_credentials(
                        "agent routes require X-SDKWork-Agent-Token header",
                    )
                })?;
                let access_token = required_non_open_api_access_token(state)?;
                runtime.resolver.resolve_access_token(access_token).await?;
                state.principal = Some(crate::deploy_app::mark_verified(
                    runtime.resolver.resolve_api_key(agent_token).await?,
                    crate::request_context::WebCredentialVerification::Machine,
                ));
                state.auth_mode = WebAuthMode::AgentToken;
                return Ok(());
            }
            if runtime.route_manifest.is_some() && state.route_auth.is_none() {
                // Bound manifests are the auth-profile authority. An unmatched
                // app-api/backend-api/gateway-api path is not "missing tokens";
                // it is not a registered route (for example a client SDK whose
                // owner assembly is not embedded in this host).
                return Err(WebFrameworkError::not_found(
                    "route is not registered in the gateway route manifest",
                )
                .with_reason("route-not-in-manifest"));
            }
            let access_token = required_non_open_api_access_token(state)?;
            let auth_token = state.credentials.auth_token.as_deref().ok_or_else(|| {
                WebFrameworkError::missing_credentials(
                    "app-api and backend-api requests require Authorization: Bearer <auth_token>",
                )
                .with_reason("missing-auth-token")
            })?;
            let principal = crate::deploy_app::resolve_verified_pair(
                &runtime.resolver,
                &runtime.credential_verifier,
                auth_token,
                access_token,
            )
            .await?;
            state.principal = Some(principal);
            state.auth_mode = WebAuthMode::DualToken;
        }
        WebApiSurface::Unknown => {
            return Err(WebFrameworkError::missing_credentials(
                "requests on unclassified API surfaces require explicit public_path registration",
            ));
        }
    }
    Ok(())
}

fn is_cors_preflight(state: &WebCallState) -> bool {
    state.cors_preflight
}

/// Whether the response for this request must keep the external platform's
/// wire contract instead of the SDKWork ProblemDetail normalization.
fn request_uses_external_wire<R>(state: &WebCallState, runtime: &WebCallRuntime<R>) -> bool
where
    R: WebRequestContextResolver + Clone,
{
    state.route_auth == Some(RouteAuth::Compatibility)
        || runtime.profile.is_external_protocol_path(&state.path)
        || matched_route(state, runtime).is_some_and(|route| route.external_wire_protocol.is_some())
}

fn matched_route<R>(state: &WebCallState, runtime: &WebCallRuntime<R>) -> Option<HttpRoute>
where
    R: WebRequestContextResolver + Clone,
{
    runtime
        .route_manifest
        .as_ref()
        .and_then(|manifest| manifest.match_route(&state.method, &state.path).copied())
}

fn extract_compatibility_credentials(
    compatibility: &CompatibilityAuth,
    headers: &HeaderMap,
) -> Result<Vec<crate::resolvers::CompatibilityCredential>, WebFrameworkError> {
    compatibility.validate().map_err(|message| {
        WebFrameworkError::bad_request(message).with_reason("invalid-compatibility-auth-contract")
    })?;

    let mut matches = Vec::new();
    for requirement in compatibility.requirements {
        let mut credentials = Vec::new();
        let mut complete = true;
        for scheme_name in requirement.scheme_names {
            let scheme = compatibility.scheme(scheme_name).ok_or_else(|| {
                WebFrameworkError::bad_request(format!(
                    "compatibility requirement references unknown scheme {scheme_name}"
                ))
                .with_reason("invalid-compatibility-auth-contract")
            })?;
            let value = match scheme.kind {
                CompatibilitySecuritySchemeKind::ApiKeyHeader { header_name } => headers
                    .get(header_name)
                    .map(|value| {
                        value.to_str().map(str::to_owned).map_err(|_| {
                            WebFrameworkError::invalid_credentials(format!(
                                "compatibility credential {scheme_name} is not a valid header value"
                            ))
                            .with_reason("invalid-compatibility-credential")
                        })
                    })
                    .transpose()?,
                CompatibilitySecuritySchemeKind::HttpBearer { .. } => {
                    crate::extractors::bearer_token(headers)
                }
            };
            let Some(value) = value else {
                complete = false;
                break;
            };
            credentials.push(crate::resolvers::CompatibilityCredential {
                scheme_name: (*scheme_name).to_owned(),
                value,
            });
        }
        if complete {
            matches.push(credentials);
        }
    }

    match matches.len() {
        0 => Err(WebFrameworkError::missing_credentials(
            "compatibility route requires its declared external protocol credentials",
        )
        .with_reason("missing-compatibility-credential")),
        1 => Ok(matches.pop().expect("one matched requirement")),
        _ => Err(WebFrameworkError::bad_request(
            "compatibility request satisfies multiple credential alternatives",
        )
        .with_reason("ambiguous-compatibility-credentials")),
    }
}

async fn finish_credential_entry_bootstrap_context<R>(
    state: &mut WebCallState,
    runtime: &WebCallRuntime<R>,
) -> Result<(), WebFrameworkError>
where
    R: WebRequestContextResolver + Clone,
{
    finish_access_token_only_context(
        state,
        runtime,
        WebAuthMode::CredentialEntryBootstrap,
        "credential-entry-bootstrap requests require bootstrap Access-Token JWT",
        "missing-bootstrap-access-token",
    )
    .await
}

async fn finish_access_token_only_context<R>(
    state: &mut WebCallState,
    runtime: &WebCallRuntime<R>,
    auth_mode: WebAuthMode,
    missing_message: &'static str,
    missing_reason: &'static str,
) -> Result<(), WebFrameworkError>
where
    R: WebRequestContextResolver + Clone,
{
    let access_token = state.credentials.access_token.as_deref().ok_or_else(|| {
        WebFrameworkError::missing_credentials(missing_message).with_reason(missing_reason)
    })?;
    state.auth_mode = auth_mode;
    state.principal = Some(runtime.resolver.resolve_access_token(access_token).await?);
    Ok(())
}

fn required_non_open_api_access_token(state: &WebCallState) -> Result<&str, WebFrameworkError> {
    state.credentials.access_token.as_deref().ok_or_else(|| {
        WebFrameworkError::missing_credentials(
            "non-open-api requests require Access-Token JWT for tenant isolation",
        )
        .with_reason("missing-access-token")
    })
}

fn is_idempotent_command(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

fn require_authenticated_context(state: &WebCallState) -> Result<(), WebFrameworkError> {
    if state.public_path || is_cors_preflight(state) {
        return Ok(());
    }
    // Optional-credential routes (DualTokenOrAnonymous) resolve to a public
    // context when the request carries no user Authorization: the declared
    // contract authorizes anonymous visitors (policies.rs
    // `is_optional_credential`) and the domain layer decides whether the
    // operation needs an identity. App-api clients send the application
    // Access-Token on every request — it is the anonymous tier's tenant
    // credential — so an application-scoped request passes here too. A user
    // Authorization without the Access-Token it must be paired with is
    // malformed and still requires a resolved principal.
    if state.route_auth == Some(RouteAuth::DualTokenOrAnonymous)
        && state.auth_mode == WebAuthMode::Public
        && state.credentials.auth_token.is_none()
    {
        return Ok(());
    }
    if state.principal.is_none() {
        return Err(WebFrameworkError::missing_credentials(
            "protected routes require authenticated credentials",
        ));
    }
    Ok(())
}

async fn resolve_dynamic_rate_limit<R>(
    state: &mut WebCallState,
    runtime: &WebCallRuntime<R>,
) -> Result<(), WebFrameworkError>
where
    R: WebRequestContextResolver + Clone,
{
    if !runtime.optional_features.dynamic_rate_limit_policy {
        return Ok(());
    }
    let ctx = RateLimitPolicyContext {
        tenant_id: state
            .principal
            .as_ref()
            .map(|principal| principal.tenant_id().to_owned()),
        environment: runtime.profile.environment.clone(),
        api_surface: state.api_surface.clone(),
        rate_limit_tier: state.rate_limit_tier,
        operation_id: state.operation_id.clone(),
    };
    if let Some(overlay) = runtime
        .dynamic_rate_limit_policy_source
        .resolve(&ctx)
        .await?
    {
        state.resolved_rate_limit = Some(overlay);
    }
    Ok(())
}

async fn apply_rate_limit<R>(
    state: &WebCallState,
    runtime: &WebCallRuntime<R>,
) -> Result<(), WebFrameworkError>
where
    R: WebRequestContextResolver + Clone,
{
    if !runtime.rate_limit_globally_enabled(state) {
        return Ok(());
    }
    let resolved = state.resolved_rate_limit.unwrap_or_else(|| {
        runtime
            .rate_limit_resolver
            .resolve(state, &runtime.security_policy.rate_limit)
    });
    if resolved.max_requests == 0 {
        return Ok(());
    }
    if let Err(error) = runtime
        .rate_limit_store
        .check_and_record(
            &state.rate_limit_key(),
            resolved.max_requests,
            Duration::from_secs(resolved.window_secs.max(1)),
        )
        .await
    {
        if error.kind == WebFrameworkErrorKind::RateLimitExceeded {
            emit_security_event(
                runtime,
                state,
                SecurityEventKind::RateLimitExceeded,
                error.message.clone(),
            )
            .await?;
        }
        return Err(error);
    }
    // Pre-auth aggregate ceiling: per-credential keying alone lets a caller
    // fragment the limit by rotating synthetic credentials, each earning a
    // fresh bucket. When the deployment opts in, credential-bearing requests
    // whose principal is not resolved also share one bucket per path+tier, so
    // credential-stuffing is bounded in aggregate. Post-auth traffic is not
    // affected: resolved principals key on their tenant.
    let aggregate_multiplier = runtime
        .security_policy
        .rate_limit
        .pre_auth_aggregate_multiplier;
    if let Some(multiplier) = aggregate_multiplier {
        if state.principal.is_none() && state.credentials_present() && multiplier > 0 {
            use crate::hashing::hash_key_material;
            let path_hash = hash_key_material(&state.path);
            let tier_suffix = state
                .rate_limit_tier
                .map(|tier| format!(":tier:{tier:?}"))
                .unwrap_or_default();
            let aggregate_limit = resolved.max_requests.saturating_mul(multiplier).max(1);
            if let Err(error) = runtime
                .rate_limit_store
                .check_and_record(
                    &format!("preauth:path:{path_hash}{tier_suffix}"),
                    aggregate_limit,
                    Duration::from_secs(resolved.window_secs.max(1)),
                )
                .await
            {
                if error.kind == WebFrameworkErrorKind::RateLimitExceeded {
                    emit_security_event(
                        runtime,
                        state,
                        SecurityEventKind::RateLimitExceeded,
                        error.message.clone(),
                    )
                    .await?;
                }
                return Err(error);
            }
        }
    }
    Ok(())
}

async fn refresh_tenant_runtime_profile<R>(
    state: &mut WebCallState,
    runtime: &WebCallRuntime<R>,
) -> Result<(), WebFrameworkError>
where
    R: WebRequestContextResolver + Clone,
{
    let profile_ctx = TenantRuntimeProfileContext {
        tenant_id: state
            .principal
            .as_ref()
            .map(|principal| principal.tenant_id().to_owned()),
        environment: runtime.profile.environment.clone(),
        api_surface: state.api_surface.clone(),
    };
    if let Some(profile) = runtime
        .dynamic_tenant_runtime_profile_source
        .resolve(&profile_ctx)
        .await?
    {
        state.tenant_runtime_profile = Some(profile);
    }
    Ok(())
}

async fn try_acquire_tenant_concurrency<R>(
    state: &mut WebCallState,
    runtime: &WebCallRuntime<R>,
) -> Result<(), WebFrameworkError>
where
    R: WebRequestContextResolver + Clone,
{
    let Some(limit) = state
        .tenant_runtime_profile
        .as_ref()
        .and_then(|profile| profile.max_concurrent_requests)
    else {
        return Ok(());
    };
    let Some(key) = state.concurrent_admission_scope_key() else {
        return Ok(());
    };
    runtime
        .concurrent_admission_store
        .try_acquire(&key, limit)
        .await?;
    state.concurrent_admission_key = Some(key);
    Ok(())
}

async fn emit_security_event<R>(
    runtime: &WebCallRuntime<R>,
    state: &WebCallState,
    kind: SecurityEventKind,
    detail: String,
) -> Result<(), WebFrameworkError>
where
    R: WebRequestContextResolver + Clone,
{
    let event = SecurityEvent {
        kind,
        request_id: state.request_id_value().map(str::to_owned),
        tenant_id: state
            .principal
            .as_ref()
            .map(|principal| principal.tenant_id().to_owned()),
        path: redact_path_template(&state.path),
        method: state.method.clone(),
        api_surface: state.api_surface.clone(),
        origin: state.origin.clone(),
        detail,
    };
    // fail-closed：安全事件 emit 失败时返回 503 DependencyUnavailable，
    // 而非静默丢弃。SECURITY_SPEC §5.1 / WEB_FRAMEWORK_STANDARD §9。
    runtime.security_event_emitter.emit(event).await
}

#[cfg(test)]
mod optional_credential_auth_tests {
    use super::*;
    use axum::body::Body;

    fn state_for(method: &str, path: &str) -> WebCallState {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .expect("request");
        let mut state = WebCallState::from_request(&request);
        state.api_surface = WebApiSurface::AppApi;
        state
    }

    #[test]
    fn given_optional_credential_route_without_credentials_when_authenticated_stage_runs_then_anonymous_context_passes(
    ) {
        let mut state = state_for("GET", "/app/v3/api/catalog/items");
        state.route_auth = Some(RouteAuth::DualTokenOrAnonymous);
        state.auth_mode = WebAuthMode::Public;
        state.principal = None;
        require_authenticated_context(&state)
            .expect("anonymous optional-credential context passes");
    }

    #[test]
    fn given_optional_credential_route_with_application_credentials_when_authenticated_stage_runs_then_anonymous_context_passes(
    ) {
        let mut state = state_for("GET", "/app/v3/api/catalog/items");
        state.route_auth = Some(RouteAuth::DualTokenOrAnonymous);
        state.auth_mode = WebAuthMode::Public;
        state.principal = None;
        state.credentials.access_token = Some("application-only".to_owned());
        require_authenticated_context(&state)
            .expect("application-scoped optional-credential context passes as anonymous");
    }

    #[test]
    fn given_optional_credential_route_with_user_credentials_only_when_authenticated_stage_runs_then_request_is_rejected(
    ) {
        let mut state = state_for("GET", "/app/v3/api/catalog/items");
        state.route_auth = Some(RouteAuth::DualTokenOrAnonymous);
        state.auth_mode = WebAuthMode::Public;
        state.principal = None;
        state.credentials.auth_token = Some("auth-only".to_owned());
        assert!(require_authenticated_context(&state).is_err());
    }

    #[test]
    fn given_dual_token_route_without_principal_when_authenticated_stage_runs_then_request_is_rejected(
    ) {
        let mut state = state_for("GET", "/app/v3/api/missory/my_profile");
        state.route_auth = Some(RouteAuth::DualToken);
        state.auth_mode = WebAuthMode::DualToken;
        state.principal = None;
        assert!(require_authenticated_context(&state).is_err());
    }
}
