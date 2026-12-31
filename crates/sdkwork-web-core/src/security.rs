use crate::error::WebFrameworkError;
use crate::registered_client_origins::merge_registered_sdkwork_client_origins;
use crate::registered_console_hosts::RegisteredConsoleHosts;
use crate::registered_subdomain_hosts::RegisteredSubdomainHosts;
use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, Method, Uri};
use axum::response::Response;
use percent_encoding::percent_decode_str;
use sdkwork_web_contract::RouteAuth;
use std::net::IpAddr;

const DEVELOPMENT_PRIVATE_NETWORK_HTTP_ORIGIN: &str = "http://private-network:*";
const DEVELOPMENT_PRIVATE_NETWORK_HTTPS_ORIGIN: &str = "https://private-network:*";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorsPolicy {
    pub allow_all_origins: bool,
    pub allowed_origins: Vec<String>,
    /// Registered console host pattern
    /// (`<scheme>://<label><suffix>.<registered base domain>`).
    ///
    /// The platform API edge serves every module browser console from its own
    /// cloud sub-domain, and matching has no sub-domain wildcard, so a
    /// deployment either enumerates thousands of exact origins or declares the
    /// closed pattern. `None` keeps the historical exact-origin-only behavior.
    /// See [`crate::registered_console_hosts`].
    pub registered_console_hosts: Option<RegisteredConsoleHosts>,
    /// Opt-in registered sub-domain origin rule (`CORS_SPEC.md` §5.1).
    ///
    /// Declares whole registered base domains whose entire sub-domain space, at
    /// any depth, is a trusted first-party origin. `None` keeps exact matching
    /// plus the console-host pattern.
    pub registered_subdomain_hosts: Option<RegisteredSubdomainHosts>,
    pub allowed_methods: Vec<Method>,
    pub allowed_headers: Vec<String>,
    /// Response headers exposed to browser clients (written as
    /// `Access-Control-Expose-Headers` when non-empty).
    pub expose_headers: Vec<String>,
    pub allow_credentials: bool,
    /// `Access-Control-Max-Age` for preflight caching. `None` leaves the
    /// browser default (no explicit max-age).
    pub max_age: Option<u64>,
    /// Whether a preflight may opt into Private Network Access
    /// (`Access-Control-Allow-Private-Network`).
    pub allow_private_network: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrossSiteRequestPolicy {
    pub reject_untrusted_state_changing_origins: bool,
    /// Reject state-changing requests that carry session cookies without Origin/Referer (CSRF, catalog C3).
    pub reject_cookie_auth_without_origin: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeaderSecurityPolicy {
    pub content_type_options: bool,
    pub frame_options_deny: bool,
    pub referrer_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub strict_transport_security: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MethodGuardPolicy {
    pub allowed_methods: Vec<Method>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestSizeLimitPolicy {
    pub max_content_length: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RateLimitPolicy {
    pub enabled: bool,
    pub max_requests_per_window: u32,
    pub window_secs: u64,
    /// Stage 8 — anonymous/credential fingerprint limit before auth resolution.
    pub pre_auth_rate_limit: bool,
    /// After authentication, apply an additional tenant-scoped limit (stage 12).
    pub tenant_limit_after_auth: bool,
    /// Pre-auth aggregate ceiling over every credential-bearing request whose
    /// principal is not yet resolved, one shared bucket per path+tier.
    ///
    /// `None` keeps the historical per-credential keying only, which a caller
    /// can fragment by rotating synthetic credentials (each fake key gets a
    /// fresh bucket). `Some(multiplier)` additionally charges a shared bucket
    /// per path+tier whose limit is `max_requests_per_window * multiplier`,
    /// so credential-stuffing is bounded in aggregate; legitimate keys resolve
    /// to their tenant bucket post-auth and only share the aggregate with the
    /// invalid-credential traffic they arrive alongside. Default `None`: no
    /// behavior change unless a deployment opts in.
    pub pre_auth_aggregate_multiplier: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdempotencyPolicy {
    pub require_for_retryable_commands: bool,
    pub retention_secs: u64,
    pub max_cached_response_bytes: u64,
    /// When true, POST/PUT/PATCH with Content-Length > 0 require X-Content-SHA256 (D6).
    pub require_body_hash_for_payload: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SqlInjectionGuardPolicy {
    pub enabled: bool,
    pub inspected_headers: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct JsonContentTypePolicy {
    /// When true, state-changing requests with a body must declare `application/json`.
    pub enabled: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebSocketPolicy {
    pub max_message_bytes: Option<u64>,
    pub message_rate_limit_enabled: bool,
    pub max_messages_per_window: u32,
    pub message_window_secs: u64,
}

impl Default for WebSocketPolicy {
    fn default() -> Self {
        Self {
            max_message_bytes: Some(1024 * 1024),
            message_rate_limit_enabled: true,
            max_messages_per_window: 120,
            message_window_secs: 60,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct SecurityPolicy {
    pub cors: CorsPolicy,
    pub cross_site: CrossSiteRequestPolicy,
    pub header_security: HeaderSecurityPolicy,
    pub method_guard: MethodGuardPolicy,
    pub request_size_limit: RequestSizeLimitPolicy,
    pub rate_limit: RateLimitPolicy,
    pub idempotency: IdempotencyPolicy,
    pub sql_injection_guard: SqlInjectionGuardPolicy,
    pub json_content_type: JsonContentTypePolicy,
    pub websocket: WebSocketPolicy,
}

pub trait RequestSecurityPolicy {
    fn validate_request(&self, request: &Request) -> Result<(), WebFrameworkError>;
}

impl Default for CorsPolicy {
    fn default() -> Self {
        Self {
            allow_all_origins: false,
            allowed_origins: Vec::new(),
            registered_console_hosts: None,
            registered_subdomain_hosts: None,
            allowed_methods: vec![
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ],
            allowed_headers: vec![
                // SDKWork credential and protocol headers.
                "authorization".to_owned(),
                "access-token".to_owned(),
                "content-type".to_owned(),
                "idempotency-key".to_owned(),
                "x-content-sha256".to_owned(),
                "x-idempotency-fingerprint".to_owned(),
                "x-api-key".to_owned(),
                "x-sdkwork-access-token".to_owned(),
                // Industry-common CORS request headers (WEB_FRAMEWORK_SPEC §12):
                // desktop shells, mini program runtimes, API gateways, and
                // tracing agents all send these alongside the protocol headers.
                "accept".to_owned(),
                "accept-language".to_owned(),
                "content-language".to_owned(),
                "x-requested-with".to_owned(),
                "x-request-id".to_owned(),
                "x-correlation-id".to_owned(),
                "x-tenant-id".to_owned(),
                "x-device-id".to_owned(),
                "x-client-version".to_owned(),
                "x-app-version".to_owned(),
                "x-platform".to_owned(),
                "traceparent".to_owned(),
                "tracestate".to_owned(),
                // Standard HTTP conditional-request headers (RFC 9110 §13).
                // Browser SDKs implement optimistic concurrency
                // (`If-Match` / `If-None-Match`) and cache revalidation
                // (`If-Modified-Since` / `If-Unmodified-Since`) directly against
                // the documented `ETag` / `Last-Modified` response headers.
                // Leaving them out of the preflight allowlist rejects every such
                // write with "Request header field if-match is not allowed by
                // Access-Control-Allow-Headers", even though the API declares
                // the header as a required parameter.
                "if-match".to_owned(),
                "if-none-match".to_owned(),
                "if-modified-since".to_owned(),
                "if-unmodified-since".to_owned(),
            ],
            expose_headers: vec![
                "x-request-id".to_owned(),
                "x-sdkwork-trace-id".to_owned(),
                // Conditional and resource-location response headers are not
                // CORS-safelisted, so a browser client cannot read them unless
                // they are exposed. Without `ETag` an optimistic-concurrency
                // client can never obtain the value it must echo in `If-Match`.
                "etag".to_owned(),
                "last-modified".to_owned(),
                "location".to_owned(),
                "retry-after".to_owned(),
            ],
            allow_credentials: true,
            max_age: None,
            allow_private_network: false,
        }
    }
}

impl Default for CrossSiteRequestPolicy {
    fn default() -> Self {
        Self {
            reject_untrusted_state_changing_origins: true,
            reject_cookie_auth_without_origin: true,
        }
    }
}

impl Default for HeaderSecurityPolicy {
    fn default() -> Self {
        Self {
            content_type_options: true,
            frame_options_deny: true,
            referrer_policy: Some("no-referrer".to_owned()),
            permissions_policy: Some("geolocation=(), microphone=(), camera=()".to_owned()),
            strict_transport_security: None,
        }
    }
}

impl Default for MethodGuardPolicy {
    fn default() -> Self {
        Self {
            allowed_methods: vec![
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ],
        }
    }
}

impl Default for RequestSizeLimitPolicy {
    fn default() -> Self {
        Self {
            max_content_length: Some(16 * 1024 * 1024),
        }
    }
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_requests_per_window: 120,
            window_secs: 60,
            pre_auth_rate_limit: true,
            tenant_limit_after_auth: true,
            pre_auth_aggregate_multiplier: None,
        }
    }
}

impl Default for IdempotencyPolicy {
    fn default() -> Self {
        Self {
            require_for_retryable_commands: false,
            retention_secs: 86_400,
            max_cached_response_bytes: 1024 * 1024,
            require_body_hash_for_payload: true,
        }
    }
}

impl Default for SqlInjectionGuardPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            // 扫描所有 inbound 凭证/上下文头，避免攻击者经未扫描头注入 SQL。
            // SECURITY_SPEC §5.1 / OWASP API8。
            inspected_headers: vec![
                "x-api-key".to_owned(),
                "x-sdkwork-access-token".to_owned(),
                "authorization".to_owned(),
                "access-token".to_owned(),
                "idempotency-key".to_owned(),
                "x-idempotency-fingerprint".to_owned(),
                "x-content-sha256".to_owned(),
                "x-sdkwork-agent-token".to_owned(),
                "cookie".to_owned(),
                "referer".to_owned(),
                "x-forwarded-for".to_owned(),
                "x-real-ip".to_owned(),
                "user-agent".to_owned(),
            ],
        }
    }
}

impl CorsPolicy {
    /// Rejects permissive CORS combinations unsafe for production (catalog C1 / maturity §3.2).
    pub fn validate_for_production(&self) -> Result<(), String> {
        if self.allow_all_origins {
            return Err(
                "production CORS policy must not set allow_all_origins; configure an explicit origin allowlist"
                    .into(),
            );
        }
        if let Some(hosts) = &self.registered_console_hosts {
            hosts.validate().map_err(|error| {
                format!("production CORS policy registered console hosts are invalid: {error}")
            })?;
        }
        if let Some(hosts) = &self.registered_subdomain_hosts {
            hosts.validate().map_err(|error| {
                format!("production CORS policy registered sub-domain hosts are invalid: {error}")
            })?;
        }
        if self
            .allowed_origins
            .iter()
            .any(|origin| origin.ends_with(":*"))
        {
            return Err(
                "production CORS policy must not use port wildcard origins; configure exact origins"
                    .into(),
            );
        }
        for origin in &self.allowed_origins {
            if origin.contains("*.") {
                crate::cors_wildcard::validate_host_wildcard_origin_pattern(origin).map_err(
                    |error| format!("production CORS policy wildcard origin is invalid: {error}"),
                )?;
            }
        }
        if self.allowed_headers.iter().any(|header| header == "*") {
            return Err(
                "production CORS policy must not allow all preflight request headers; configure an explicit header allowlist"
                    .into(),
            );
        }
        Ok(())
    }

    /// Development policy for browser apps running on arbitrary local dev-server ports.
    ///
    /// The wildcard syntax is intentionally restricted to loopback hosts and is rejected
    /// by `validate_for_production`.
    pub fn development_loopback() -> Self {
        Self {
            allowed_origins: vec![
                "http://localhost:*".to_owned(),
                "http://127.0.0.1:*".to_owned(),
                "http://[::1]:*".to_owned(),
                "https://localhost:*".to_owned(),
                "https://127.0.0.1:*".to_owned(),
                "https://[::1]:*".to_owned(),
            ],
            // Local browser surfaces never fail preflight because the SDK grows
            // a new request header (see `validate_preflight`); production
            // policies are rejected by `validate_for_production` for `*`.
            allowed_headers: vec!["*".to_owned()],
            ..Self::default()
        }
    }

    /// Development policy for browser apps served from loopback or dynamically assigned
    /// private-network IP addresses on arbitrary numeric dev-server ports.
    ///
    /// The private-network markers are framework directives, never response origins, and are
    /// rejected by `validate_for_production` through the production wildcard guard.
    pub fn development_private_network() -> Self {
        let mut policy = Self::development_loopback();
        policy.allowed_origins.extend([
            DEVELOPMENT_PRIVATE_NETWORK_HTTP_ORIGIN.to_owned(),
            DEVELOPMENT_PRIVATE_NETWORK_HTTPS_ORIGIN.to_owned(),
        ]);
        policy
    }

    /// Ensures registered SDKWork desktop and mini program client origins are
    /// present on this policy without removing configured entries.
    pub fn with_registered_sdkwork_client_origins(mut self) -> Self {
        merge_registered_sdkwork_client_origins(&mut self.allowed_origins);
        self
    }

    /// Attaches the registered console host pattern
    /// (`<scheme>://<label><suffix>.<registered base domain>`).
    ///
    /// Fails closed when the pattern is not valid, so a deployment can never
    /// publish a permissive console rule by accident.
    pub fn with_registered_console_hosts(
        mut self,
        hosts: RegisteredConsoleHosts,
    ) -> Result<Self, String> {
        hosts.validate()?;
        self.registered_console_hosts = Some(hosts);
        Ok(self)
    }

    /// Attaches the opt-in registered sub-domain origin rule
    /// (`CORS_SPEC.md` §5.1): every host under a registered base domain, at any
    /// depth, is a trusted first-party origin.
    ///
    /// Fails closed when the rule is not valid, so a deployment can never widen
    /// the trust boundary to an unregistered domain by accident.
    pub fn with_registered_subdomain_hosts(
        mut self,
        hosts: RegisteredSubdomainHosts,
    ) -> Result<Self, String> {
        hosts.validate()?;
        self.registered_subdomain_hosts = Some(hosts);
        Ok(self)
    }

    /// Returns whether this policy accepts at least one browser origin source.
    ///
    /// A policy satisfied only by the registered console host pattern is a valid
    /// non-permissive configuration and must not be treated as an empty
    /// allowlist by deployment gates.
    pub fn has_origin_configuration(&self) -> bool {
        !self.allowed_origins.is_empty()
            || self.registered_console_hosts.is_some()
            || self.registered_subdomain_hosts.is_some()
    }

    pub fn validate_origin(&self, request: &Request) -> Result<(), WebFrameworkError> {
        let Some(origin) = request
            .headers()
            .get("origin")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            return Ok(());
        };
        self.validate_origin_value(origin)
    }

    /// Validates the method and headers requested by a browser CORS preflight.
    pub fn validate_preflight(&self, request: &Request) -> Result<(), WebFrameworkError> {
        let requested_method = request
            .headers()
            .get("access-control-request-method")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<Method>().ok())
            .ok_or_else(|| {
                WebFrameworkError::forbidden("CORS preflight request method is invalid or missing")
            })?;
        if !self.allowed_methods.contains(&requested_method) {
            return Err(WebFrameworkError::forbidden(
                "CORS preflight request method is not allowed by API policy",
            ));
        }

        // `*` in the header allowlist relaxes the per-header gate entirely.
        // Development/loopback policies use it so local browser surfaces never
        // fail preflight because the SDK grows a new request header; production
        // policies are rejected by `validate_for_production`.
        if self.allowed_headers.iter().any(|allowed| allowed == "*") {
            return Ok(());
        }

        let Some(requested_headers) = request.headers().get("access-control-request-headers")
        else {
            return Ok(());
        };
        let requested_headers = requested_headers.to_str().map_err(|_| {
            WebFrameworkError::forbidden("CORS preflight request headers are invalid")
        })?;
        for requested in requested_headers
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if !self
                .allowed_headers
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(requested))
            {
                return Err(WebFrameworkError::forbidden(
                    "CORS preflight request header is not allowed by API policy",
                ));
            }
        }
        Ok(())
    }

    /// Validates a browser origin value against this policy (CORS allowlist).
    pub fn validate_origin_value(&self, origin: &str) -> Result<(), WebFrameworkError> {
        if self.allows_origin(origin) {
            return Ok(());
        }
        Err(WebFrameworkError::forbidden(
            "CORS origin is not allowed by API policy",
        ))
    }

    pub fn allows_origin_value(&self, origin: &str) -> bool {
        self.allows_origin(origin)
    }

    pub fn apply_headers_from_origin(&self, origin: Option<&str>, response: &mut Response) {
        let Some(origin) = origin.map(str::trim).filter(|value| !value.is_empty()) else {
            return;
        };
        if !self.allows_origin(origin) {
            return;
        }
        if let Ok(value) = HeaderValue::from_str(origin) {
            response.headers_mut().insert(
                HeaderName::from_static("access-control-allow-origin"),
                value,
            );
            merge_vary_origin(response);
        }
        if self.allow_credentials {
            response.headers_mut().insert(
                HeaderName::from_static("access-control-allow-credentials"),
                HeaderValue::from_static("true"),
            );
        }
        let allow_headers_value = if self.allowed_headers.iter().any(|allowed| allowed == "*") {
            // The wildcard is honored by browsers for requests whose
            // credentials mode is not `include`; the SDKWork clients use the
            // default (same-origin) credentials mode and send tokens via
            // headers, so `*` matches their preflights. Production policies
            // are rejected by `validate_for_production`.
            "*".to_owned()
        } else {
            self.allowed_headers
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        };
        if let Ok(value) = HeaderValue::from_str(&allow_headers_value) {
            response.headers_mut().insert(
                HeaderName::from_static("access-control-allow-headers"),
                value,
            );
        }
        if let Ok(value) = HeaderValue::from_str(
            &self
                .allowed_methods
                .iter()
                .map(|method| method.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ) {
            response.headers_mut().insert(
                HeaderName::from_static("access-control-allow-methods"),
                value,
            );
        }
        if !self.expose_headers.is_empty() {
            if let Ok(value) = HeaderValue::from_str(&self.expose_headers.join(", ")) {
                response.headers_mut().insert(
                    HeaderName::from_static("access-control-expose-headers"),
                    value,
                );
            }
        }
    }

    fn allows_origin(&self, origin: &str) -> bool {
        if self.allow_all_origins {
            return true;
        }
        if self
            .allowed_origins
            .iter()
            .any(|allowed| origin_matches_allowed(allowed, origin))
        {
            return true;
        }
        self.registered_console_hosts
            .as_ref()
            .is_some_and(|hosts| hosts.matches(origin))
            || self
                .registered_subdomain_hosts
                .as_ref()
                .is_some_and(|hosts| hosts.matches(origin))
    }
}
fn origin_matches_allowed(allowed: &str, origin: &str) -> bool {
    if allowed == origin {
        return true;
    }

    // Host-wildcard entries (`https://*.example.com`, `https://**.example.com`)
    // let one allowlist line cover an arbitrary number of sub-domain levels.
    if crate::cors_wildcard::is_host_wildcard_origin_pattern(allowed) {
        return crate::cors_wildcard::host_wildcard_origin_matches(allowed, origin);
    }

    if matches!(
        allowed,
        DEVELOPMENT_PRIVATE_NETWORK_HTTP_ORIGIN | DEVELOPMENT_PRIVATE_NETWORK_HTTPS_ORIGIN
    ) {
        let required_scheme = if allowed == DEVELOPMENT_PRIVATE_NETWORK_HTTP_ORIGIN {
            "http"
        } else {
            "https"
        };
        return is_development_private_network_origin_with_scheme(origin, required_scheme);
    }

    if allowed == "app://*" || allowed == "tauri://*" {
        let required_prefix = if allowed == "app://*" {
            "app://"
        } else {
            "tauri://"
        };
        let Some(authority) = origin.strip_prefix(required_prefix) else {
            return false;
        };
        return !(authority.is_empty()
            || authority.contains(['/', '?', '#'])
            || authority.contains('@')
            || origin != origin.trim());
    }

    let Some(base) = allowed.strip_suffix(":*") else {
        return false;
    };
    if !matches!(
        base,
        "http://localhost"
            | "http://127.0.0.1"
            | "http://[::1]"
            | "https://localhost"
            | "https://127.0.0.1"
            | "https://[::1]"
    ) {
        return false;
    }

    let Some(port) = origin
        .strip_prefix(base)
        .and_then(|suffix| suffix.strip_prefix(':'))
    else {
        return origin == base;
    };
    !port.is_empty() && port.bytes().all(|value| value.is_ascii_digit())
}

/// Returns whether an Origin is an HTTP(S) loopback/private-network IP origin.
/// Hostnames and public IP addresses are intentionally excluded.
pub fn is_development_private_network_origin(origin: &str) -> bool {
    is_development_private_network_origin_with_scheme(origin, "http")
        || is_development_private_network_origin_with_scheme(origin, "https")
}

fn is_development_private_network_origin_with_scheme(origin: &str, scheme: &str) -> bool {
    let Ok(uri) = origin.parse::<Uri>() else {
        return false;
    };
    if uri.scheme_str() != Some(scheme)
        || uri.authority().is_none()
        || uri.path() != "/"
        || uri.query().is_some()
    {
        return false;
    }
    let Some(host) = uri.host() else {
        return false;
    };
    let normalized_host = host.trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = normalized_host.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(address) => address.is_private() || address.is_loopback(),
        IpAddr::V6(address) => address.is_unique_local() || address.is_loopback(),
    }
}

fn merge_vary_origin(response: &mut Response) {
    let headers = response.headers_mut();
    let Some(existing) = headers.get("vary") else {
        headers.insert(
            HeaderName::from_static("vary"),
            HeaderValue::from_static("Origin"),
        );
        return;
    };
    let Ok(existing_text) = existing.to_str() else {
        headers.insert(
            HeaderName::from_static("vary"),
            HeaderValue::from_static("Origin"),
        );
        return;
    };
    if existing_text
        .split(',')
        .any(|value| value.trim().eq_ignore_ascii_case("origin"))
    {
        return;
    }
    if let Ok(value) = HeaderValue::from_str(&format!("{existing_text}, Origin")) {
        headers.insert(HeaderName::from_static("vary"), value);
    }
}

impl RequestSecurityPolicy for SecurityPolicy {
    fn validate_request(&self, request: &Request) -> Result<(), WebFrameworkError> {
        self.validate_method(request)?;
        self.validate_content_length(request)?;
        self.validate_cors(request)?;
        self.validate_cross_site_request(request)?;
        self.validate_sql_injection(request)
    }
}

impl SecurityPolicy {
    /// Enforces the credential-header allowlist selected by the matched route profile.
    pub fn validate_route_auth_credentials(
        route: &sdkwork_web_contract::HttpRoute,
        headers: &axum::http::HeaderMap,
    ) -> Result<(), WebFrameworkError> {
        Self::validate_route_auth_credentials_on_surface(route, headers, None)
    }

    /// Surface-aware credential-header allowlist check.
    ///
    /// `RouteAuth::Public` stays anonymous, but on app-api / backend-api the
    /// application `Access-Token` is the tenant credential that scopes
    /// per-application resources (for example each application's login QR
    /// code). It is accepted there as optional context: resolved when valid,
    /// ignored when absent or stale. Other surfaces keep rejecting it so the
    /// open-api / internal-api credential vocabulary stays closed.
    pub fn validate_route_auth_credentials_on_surface(
        route: &sdkwork_web_contract::HttpRoute,
        headers: &axum::http::HeaderMap,
        api_surface: Option<&crate::request_context::WebApiSurface>,
    ) -> Result<(), WebFrameworkError> {
        let route_auth = route.auth;
        if route_auth == RouteAuth::Compatibility {
            let compatibility = route.compatibility_auth.as_ref().ok_or_else(|| {
                WebFrameworkError::bad_request(
                    "compatibility route is missing external authentication metadata",
                )
                .with_reason("invalid-compatibility-auth-contract")
            })?;
            compatibility.validate().map_err(|message| {
                WebFrameworkError::bad_request(message)
                    .with_reason("invalid-compatibility-auth-contract")
            })?;
            for name in crate::constants::STANDARD_CREDENTIAL_HEADERS {
                if headers.contains_key(*name)
                    && !compatibility
                        .schemes
                        .iter()
                        .any(|scheme| {
                            match scheme.kind {
                        sdkwork_web_contract::CompatibilitySecuritySchemeKind::ApiKeyHeader {
                            header_name,
                        } => header_name.eq_ignore_ascii_case(name),
                        sdkwork_web_contract::CompatibilitySecuritySchemeKind::HttpBearer {
                            ..
                        } => *name == "authorization",
                    }
                        })
                {
                    return Err(WebFrameworkError::bad_request(format!(
                        "compatibility routes must not receive undeclared credential header {name}"
                    ))
                    .with_reason("credential-profile-contamination"));
                }
            }
            return Ok(());
        }
        let public_accepts_access_token = route_auth == RouteAuth::Public
            && matches!(
                api_surface,
                Some(
                    crate::request_context::WebApiSurface::AppApi
                        | crate::request_context::WebApiSurface::BackendApi
                )
            );
        Self::validate_standard_route_auth_credentials(
            route_auth,
            headers,
            public_accepts_access_token,
        )
    }

    fn validate_standard_route_auth_credentials(
        route_auth: RouteAuth,
        headers: &axum::http::HeaderMap,
        public_accepts_access_token: bool,
    ) -> Result<(), WebFrameworkError> {
        let allowed: &[&str] = match route_auth {
            // Anonymous routes stay anonymous, but app-api / backend-api callers
            // still send the application `Access-Token` as the tenant credential.
            // It is an optional context input (resolved when valid, ignored when
            // absent or stale), never a gate on the anonymous entry point.
            RouteAuth::Public if public_accepts_access_token => &["access-token"],
            RouteAuth::Public | RouteAuth::BootstrapBody | RouteAuth::RefreshToken => &[],
            RouteAuth::CredentialEntryBootstrap => &["access-token"],
            RouteAuth::DualToken | RouteAuth::DualTokenOrAnonymous => {
                &["authorization", "access-token"]
            }
            RouteAuth::ApiKey => &["x-api-key"],
            RouteAuth::OAuth => &["authorization"],
            RouteAuth::OpenApiFlexible => &["authorization", "x-api-key"],
            RouteAuth::OpenApiBearerFlexible => &["authorization", "x-api-key"],
            RouteAuth::ApiKeyOrDualToken => &["authorization", "access-token", "x-api-key"],
            RouteAuth::IngressToken => &["x-sdkwork-ingress-token", "access-token"],
            RouteAuth::AgentToken => &["x-sdkwork-agent-token", "access-token"],
            RouteAuth::Compatibility => unreachable!("handled by route metadata validation"),
        };
        for name in crate::constants::STANDARD_CREDENTIAL_HEADERS {
            if headers.contains_key(*name) && !allowed.contains(name) {
                return Err(WebFrameworkError::bad_request(format!(
                    "{} routes must not receive credential header {name}",
                    route_auth.auth_profile_label(),
                ))
                .with_reason("credential-profile-contamination"));
            }
        }
        if route_auth == RouteAuth::ApiKeyOrDualToken {
            let has_api_key = headers.contains_key("x-api-key");
            let has_auth_token = headers.contains_key("authorization");
            let has_access_token = headers.contains_key("access-token");
            if has_api_key && (has_auth_token || has_access_token) {
                return Err(WebFrameworkError::bad_request(
                    "api-key-or-dual-token routes require either X-API-Key or the dual-token pair, never both",
                )
                .with_reason("credential-profile-contamination"));
            }
            if has_auth_token != has_access_token {
                // Credentials are incomplete, not malformed: API_SPEC §15.3 maps
                // missing authentication to 401/40101, and the detail names the
                // complete alternatives of the declared profile.
                return Err(WebFrameworkError::missing_credentials(
                    crate::open_api_auth::missing_credentials_detail(Some(
                        RouteAuth::ApiKeyOrDualToken,
                    )),
                )
                .with_reason("incomplete-credential-profile"));
            }
        }
        Ok(())
    }

    pub fn reject_client_identity_projection(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<(), WebFrameworkError> {
        for name in crate::constants::FORBIDDEN_CLIENT_IDENTITY_HEADERS {
            if headers.contains_key(*name) {
                return Err(WebFrameworkError::bad_request(format!(
                    "client must not send identity projection header {name}"
                )));
            }
        }
        Ok(())
    }

    /// Rejects inbound credential and projection headers on credential-entry routes.
    pub fn reject_credential_entry_headers(
        headers: &axum::http::HeaderMap,
    ) -> Result<(), WebFrameworkError> {
        Self::validate_standard_route_auth_credentials(
            RouteAuth::CredentialEntryBootstrap,
            headers,
            false,
        )?;
        for name in crate::constants::FORBIDDEN_CLIENT_IDENTITY_HEADERS {
            if headers.contains_key(*name) {
                return Err(WebFrameworkError::bad_request(format!(
                    "credential-entry routes must not receive identity projection header {name}"
                )));
            }
        }
        Ok(())
    }

    pub fn validate_method(&self, request: &Request) -> Result<(), WebFrameworkError> {
        if self.method_guard.allowed_methods.contains(request.method()) {
            return Ok(());
        }
        Err(WebFrameworkError::method_not_allowed(format!(
            "HTTP method {} is not allowed",
            request.method()
        )))
    }

    pub fn validate_content_length(&self, request: &Request) -> Result<(), WebFrameworkError> {
        self.validate_content_length_with_limit(request, self.request_size_limit.max_content_length)
    }

    pub fn validate_content_length_with_limit(
        &self,
        request: &Request,
        limit: Option<u64>,
    ) -> Result<(), WebFrameworkError> {
        let Some(limit) = limit else {
            return Ok(());
        };
        let Some(value) = request
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
        else {
            if (request.method() == axum::http::Method::POST
                || request.method() == axum::http::Method::PUT
                || request.method() == axum::http::Method::PATCH)
                && request.headers().contains_key("transfer-encoding")
            {
                return Err(WebFrameworkError::bad_request(
                    "requests with transfer-encoding must include content-length for API size policy enforcement",
                ));
            }
            return Ok(());
        };
        if value <= limit {
            return Ok(());
        }
        Err(WebFrameworkError::payload_too_large(
            "request content length exceeds API policy",
        ))
    }

    pub fn validate_cors(&self, request: &Request) -> Result<(), WebFrameworkError> {
        self.cors.validate_origin(request)
    }

    pub fn validate_cors_policy(
        cors: &CorsPolicy,
        request: &Request,
    ) -> Result<(), WebFrameworkError> {
        cors.validate_origin(request)
    }

    pub fn validate_cross_site_request(&self, request: &Request) -> Result<(), WebFrameworkError> {
        Self::validate_cross_site_request_with_cors(&self.cross_site, &self.cors, request, false)
    }

    pub fn validate_cross_site_request_with_cors(
        cross_site: &CrossSiteRequestPolicy,
        cors: &CorsPolicy,
        request: &Request,
        skip_origin_rejection: bool,
    ) -> Result<(), WebFrameworkError> {
        if !cross_site.reject_untrusted_state_changing_origins
            && !cross_site.reject_cookie_auth_without_origin
        {
            return Ok(());
        }
        if !is_state_changing_method(request.method()) {
            return Ok(());
        }
        let has_cookie = request.headers().contains_key(axum::http::header::COOKIE);
        // Cookie-authenticated browser flows always require CORS origin validation (P10/P3).
        let enforce_cors_origin = cross_site.reject_untrusted_state_changing_origins
            && (!skip_origin_rejection || has_cookie);
        if enforce_cors_origin {
            cors.validate_origin(request)?;
        }
        if cross_site.reject_cookie_auth_without_origin && has_cookie {
            validate_cookie_authenticated_source(cors, request)?;
        }
        Ok(())
    }

    pub fn validate_json_content_type(&self, request: &Request) -> Result<(), WebFrameworkError> {
        if !self.json_content_type.enabled {
            return Ok(());
        }
        if !is_state_changing_method(request.method()) {
            return Ok(());
        }
        let has_body = request
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|length| length > 0)
            || request.headers().contains_key("transfer-encoding");
        if !has_body {
            return Ok(());
        }
        let content_type = request
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let mime = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if mime == "application/json" {
            return Ok(());
        }
        Err(WebFrameworkError::bad_request(
            "state-changing JSON API requests require Content-Type: application/json",
        ))
    }

    pub fn validate_sql_injection(&self, request: &Request) -> Result<(), WebFrameworkError> {
        if !self.sql_injection_guard.enabled {
            return Ok(());
        }
        // URL-decode path 与 query 后再匹配，避免 `%27%20or%20` 绕过。
        // SECURITY_SPEC §5.1 / OWASP API8。
        let raw_path = request.uri().path();
        let decoded_path = percent_decode_str(raw_path)
            .decode_utf8_lossy()
            .into_owned();
        let raw_query = request.uri().query().unwrap_or_default();
        let decoded_query = percent_decode_str(raw_query)
            .decode_utf8_lossy()
            .into_owned();
        let mut inspected = vec![decoded_path, decoded_query];
        for header in &self.sql_injection_guard.inspected_headers {
            if let Some(value) = request
                .headers()
                .get(header.as_str())
                .and_then(|value| value.to_str().ok())
            {
                inspected.push(value.to_owned());
            }
        }
        if inspected
            .iter()
            .any(|value| contains_sql_injection_signal(value))
        {
            return Err(WebFrameworkError::bad_request(
                "request contains blocked SQL injection pattern",
            ));
        }
        Ok(())
    }

    pub fn apply_response_headers(&self, response: &mut Response) {
        if self.header_security.content_type_options {
            response.headers_mut().insert(
                HeaderName::from_static("x-content-type-options"),
                HeaderValue::from_static("nosniff"),
            );
        }
        if self.header_security.frame_options_deny {
            response.headers_mut().insert(
                HeaderName::from_static("x-frame-options"),
                HeaderValue::from_static("DENY"),
            );
        }
        if let Some(value) = &self.header_security.referrer_policy {
            if let Ok(value) = HeaderValue::from_str(value) {
                response
                    .headers_mut()
                    .insert(HeaderName::from_static("referrer-policy"), value);
            }
        }
        if let Some(value) = &self.header_security.permissions_policy {
            if let Ok(value) = HeaderValue::from_str(value) {
                response
                    .headers_mut()
                    .insert(HeaderName::from_static("permissions-policy"), value);
            }
        }
        if let Some(value) = &self.header_security.strict_transport_security {
            if let Ok(value) = HeaderValue::from_str(value) {
                response
                    .headers_mut()
                    .insert(HeaderName::from_static("strict-transport-security"), value);
            }
        }
    }

    pub fn apply_cors_headers(&self, request: &Request, response: &mut Response) {
        let origin = request
            .headers()
            .get("origin")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty());
        self.cors.apply_headers_from_origin(origin, response);
        self.insert_cors_allow_methods(response);
    }

    pub fn apply_cors_headers_from_origin(&self, origin: Option<&str>, response: &mut Response) {
        self.cors.apply_headers_from_origin(origin, response);
        self.insert_cors_allow_methods(response);
    }

    pub fn apply_cors_policy_headers_from_origin(
        cors: &CorsPolicy,
        origin: Option<&str>,
        response: &mut Response,
    ) {
        cors.apply_headers_from_origin(origin, response);
        if let Ok(value) = HeaderValue::from_str(
            &cors
                .allowed_methods
                .iter()
                .map(|method| method.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ) {
            response.headers_mut().insert(
                HeaderName::from_static("access-control-allow-methods"),
                value,
            );
        }
    }

    /// Stricter defaults for production SaaS deployments.
    pub fn production() -> Self {
        Self {
            cors: CorsPolicy {
                allow_all_origins: false,
                ..CorsPolicy::default()
            },
            cross_site: CrossSiteRequestPolicy::default(),
            header_security: HeaderSecurityPolicy {
                strict_transport_security: Some("max-age=31536000; includeSubDomains".to_owned()),
                ..HeaderSecurityPolicy::default()
            },
            rate_limit: RateLimitPolicy {
                enabled: true,
                max_requests_per_window: 120,
                window_secs: 60,
                pre_auth_rate_limit: true,
                tenant_limit_after_auth: true,
                pre_auth_aggregate_multiplier: None,
            },
            json_content_type: JsonContentTypePolicy { enabled: true },
            ..Self::default()
        }
    }

    fn insert_cors_allow_methods(&self, response: &mut Response) {
        if let Ok(value) = HeaderValue::from_str(
            &self
                .cors
                .allowed_methods
                .iter()
                .map(|method| method.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ) {
            response.headers_mut().insert(
                HeaderName::from_static("access-control-allow-methods"),
                value,
            );
        }
    }
}

fn validate_cookie_authenticated_source(
    cors: &CorsPolicy,
    request: &Request,
) -> Result<(), WebFrameworkError> {
    let origin = request
        .headers()
        .get("origin")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            request
                .headers()
                .get("referer")
                .and_then(|value| value.to_str().ok())
                .and_then(extract_origin_from_referer)
        });
    let Some(origin) = origin else {
        return Err(WebFrameworkError::forbidden(
            "state-changing cookie-authenticated requests require Origin or Referer",
        ));
    };
    cors.validate_origin_value(&origin)
}

fn extract_origin_from_referer(referer: &str) -> Option<String> {
    let trimmed = referer.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let scheme_end = without_fragment.find("://")?;
    let scheme = &without_fragment[..scheme_end];
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority_start = scheme_end + 3;
    let authority = without_fragment[authority_start..]
        .split(['/', '?'])
        .next()
        .filter(|value| !value.is_empty())?;
    Some(format!("{scheme}://{authority}"))
}

fn is_state_changing_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn contains_sql_injection_signal(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    const CORE_PATTERNS: &[&str] = &[
        "' or ",
        "\" or ",
        " union select ",
        " union all select ",
        " drop table ",
        " truncate table ",
        " information_schema",
        " sleep(",
        " benchmark(",
        " xp_",
    ];
    if CORE_PATTERNS
        .iter()
        .any(|pattern| lowered.contains(pattern))
    {
        return true;
    }
    contains_sql_comment_signal(&lowered)
}

/// Match SQL line/block comment introducers with surrounding syntax context.
///
/// Bare `--` is intentionally excluded: base64url JWT segments and cursor tokens
/// legitimately contain consecutive hyphens.
fn contains_sql_comment_signal(lowered: &str) -> bool {
    ["'--", "\"--", " --", ";--", "#--", "/*", "*/"]
        .iter()
        .any(|pattern| lowered.contains(pattern))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::WebFrameworkErrorKind;
    use axum::body::Body;
    use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};

    fn route(auth: RouteAuth) -> HttpRoute {
        HttpRoute::new(HttpMethod::Get, "/test", "test", "test.get", auth)
    }

    #[test]
    fn route_auth_profile_allowlist_rejects_cross_profile_credentials() {
        let cases: &[(RouteAuth, &[&str])] = &[
            (RouteAuth::Public, &[]),
            (RouteAuth::BootstrapBody, &[]),
            (RouteAuth::RefreshToken, &[]),
            (RouteAuth::CredentialEntryBootstrap, &["access-token"]),
            (RouteAuth::DualToken, &["authorization", "access-token"]),
            (RouteAuth::ApiKey, &["x-api-key"]),
            (RouteAuth::OAuth, &["authorization"]),
            (RouteAuth::OpenApiFlexible, &["authorization", "x-api-key"]),
            (
                RouteAuth::IngressToken,
                &["x-sdkwork-ingress-token", "access-token"],
            ),
            (
                RouteAuth::AgentToken,
                &["x-sdkwork-agent-token", "access-token"],
            ),
        ];

        for (auth, allowed_headers) in cases {
            for header in crate::constants::STANDARD_CREDENTIAL_HEADERS {
                let mut headers = axum::http::HeaderMap::new();
                headers.insert(
                    axum::http::HeaderName::from_bytes(header.as_bytes()).expect("header"),
                    axum::http::HeaderValue::from_static("credential"),
                );
                let result =
                    SecurityPolicy::validate_route_auth_credentials(&route(*auth), &headers);
                if allowed_headers.contains(header) {
                    result.unwrap_or_else(|error| {
                        panic!(
                            "{} should allow {header}: {error}",
                            auth.auth_profile_label()
                        )
                    });
                } else {
                    let error = result.unwrap_err();
                    assert_eq!(WebFrameworkErrorKind::BadRequest, error.kind);
                    assert_eq!(
                        Some("credential-profile-contamination"),
                        error.reason.as_deref()
                    );
                }
            }
        }
    }

    #[test]
    fn public_route_accepts_optional_access_token_only_on_app_and_backend_surfaces() {
        use crate::request_context::WebApiSurface;

        let public = route(RouteAuth::Public);
        let with_header = |name: &'static str| {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                axum::http::HeaderName::from_static(name),
                axum::http::HeaderValue::from_static("credential"),
            );
            headers
        };

        for surface in [WebApiSurface::AppApi, WebApiSurface::BackendApi] {
            SecurityPolicy::validate_route_auth_credentials_on_surface(
                &public,
                &with_header("access-token"),
                Some(&surface),
            )
            .unwrap_or_else(|error| {
                panic!("{surface:?} public route must accept optional access-token: {error}")
            });
            for header in [
                "authorization",
                "x-api-key",
                "x-sdkwork-ingress-token",
                "x-sdkwork-agent-token",
            ] {
                let error = SecurityPolicy::validate_route_auth_credentials_on_surface(
                    &public,
                    &with_header(header),
                    Some(&surface),
                )
                .expect_err("non-access-token credential stays rejected on anonymous routes");
                assert_eq!(
                    Some("credential-profile-contamination"),
                    error.reason.as_deref()
                );
            }
        }

        for surface in [
            WebApiSurface::OpenApi,
            WebApiSurface::InternalApi,
            WebApiSurface::GatewayApi,
            WebApiSurface::Unknown,
        ] {
            let error = SecurityPolicy::validate_route_auth_credentials_on_surface(
                &public,
                &with_header("access-token"),
                Some(&surface),
            )
            .expect_err("access-token stays rejected on non app/backend public routes");
            assert_eq!(
                Some("credential-profile-contamination"),
                error.reason.as_deref()
            );
        }

        // Surface-agnostic callers keep the strict anonymous allowlist.
        SecurityPolicy::validate_route_auth_credentials(&public, &with_header("access-token"))
            .expect_err("surface-agnostic validation keeps anonymous routes credential-free");
    }

    #[test]
    fn api_key_or_dual_token_profile_enforces_exact_credential_alternatives() {
        let route = route(RouteAuth::ApiKeyOrDualToken);
        let cases = [
            (&[("x-api-key", "key")][..], true, None),
            (
                &[("authorization", "Bearer auth"), ("access-token", "access")][..],
                true,
                None,
            ),
            (
                &[("x-api-key", "key"), ("authorization", "Bearer auth")][..],
                false,
                Some("credential-profile-contamination"),
            ),
            (
                &[("x-api-key", "key"), ("access-token", "access")][..],
                false,
                Some("credential-profile-contamination"),
            ),
            (
                &[
                    ("x-api-key", "key"),
                    ("authorization", "Bearer auth"),
                    ("access-token", "access"),
                ][..],
                false,
                Some("credential-profile-contamination"),
            ),
            (
                &[("authorization", "Bearer auth")][..],
                false,
                Some("incomplete-credential-profile"),
            ),
            (
                &[("access-token", "access")][..],
                false,
                Some("incomplete-credential-profile"),
            ),
        ];

        for (entries, accepted, expected_reason) in cases {
            let mut headers = axum::http::HeaderMap::new();
            for (name, value) in entries {
                headers.insert(
                    axum::http::HeaderName::from_bytes(name.as_bytes()).expect("header name"),
                    axum::http::HeaderValue::from_str(value).expect("header value"),
                );
            }
            let result = SecurityPolicy::validate_route_auth_credentials(&route, &headers);
            if accepted {
                result.expect("credential alternative must be accepted");
            } else {
                let error = result.expect_err("invalid credential combination must fail");
                assert_eq!(expected_reason, error.reason.as_deref());
                // API_SPEC §15.3: an incomplete credential is a missing
                // authentication, not a request-validation failure. The detail
                // must name every form the declared profile accepts.
                if error.reason.as_deref() == Some("incomplete-credential-profile") {
                    assert_eq!(
                        crate::error::WebFrameworkErrorKind::MissingCredentials,
                        error.kind
                    );
                    assert_eq!(axum::http::StatusCode::UNAUTHORIZED, error.status());
                    assert_eq!(40101, error.result_code());
                    assert!(error.message.contains("X-API-Key"), "{}", error.message);
                    assert!(error.message.contains("Access-Token"), "{}", error.message);
                }
            }
        }
    }

    #[test]
    fn extract_origin_from_referer_parses_https_authority() {
        assert_eq!(
            Some("https://trusted.example".to_owned()),
            extract_origin_from_referer("https://trusted.example/path?x=1#frag")
        );
    }

    #[test]
    fn validate_for_production_rejects_allow_all_origins() {
        let policy = CorsPolicy {
            allow_all_origins: true,
            ..CorsPolicy::default()
        };
        let error = policy
            .validate_for_production()
            .expect_err("allow_all_origins must be rejected in production");
        assert!(error.contains("allow_all_origins"));
    }

    #[test]
    fn validate_for_production_accepts_explicit_allowlist() {
        let policy = CorsPolicy {
            allow_all_origins: false,
            allowed_origins: vec!["https://app.example".to_owned()],
            ..CorsPolicy::default()
        };
        policy
            .validate_for_production()
            .expect("explicit allowlist is production-safe");
    }

    #[test]
    fn registered_console_hosts_match_without_enumerating_origins() {
        use crate::registered_console_hosts::{
            registered_service_base_domains, RegisteredConsoleHosts,
        };

        let policy = CorsPolicy {
            allow_all_origins: false,
            allowed_origins: vec!["http://127.0.0.1:5173".to_owned()],
            ..CorsPolicy::default()
        }
        .with_registered_console_hosts(RegisteredConsoleHosts::new(
            vec!["im".to_owned(), "server-app".to_owned()],
            "-dev",
            vec!["http".to_owned(), "https".to_owned()],
            registered_service_base_domains(),
        ))
        .expect("valid console host pattern");

        assert!(policy.has_origin_configuration());
        for origin in [
            "http://im-dev.sdkwork.com",
            "https://im-dev.birdcoder.com",
            "https://server-app-dev.86offer.cn",
            "http://127.0.0.1:5173",
        ] {
            policy
                .validate_origin_value(origin)
                .unwrap_or_else(|_| panic!("expected `{origin}` to be allowed"));
        }
        assert!(!policy.allows_origin_value("http://evil.example.com"));
        // the same policy is production-safe: the pattern is a closed registry
        policy
            .validate_for_production()
            .expect("registered console host pattern is production-safe");
    }

    #[test]
    fn registered_console_hosts_reject_unregistered_base_domains_in_production() {
        use crate::registered_console_hosts::RegisteredConsoleHosts;

        let policy = CorsPolicy {
            registered_console_hosts: Some(RegisteredConsoleHosts::new(
                vec!["im".to_owned()],
                "-dev",
                vec!["http".to_owned()],
                vec!["attacker.example".to_owned()],
            )),
            ..CorsPolicy::default()
        };
        let error = policy
            .validate_for_production()
            .expect_err("unregistered base domain must be rejected");
        assert!(error.contains("base domain"), "unexpected error: {error}");
    }

    #[test]
    fn validate_for_production_rejects_wildcard_headers() {
        let policy = CorsPolicy {
            allow_all_origins: false,
            allowed_origins: vec!["https://app.example".to_owned()],
            allowed_headers: vec!["*".to_owned()],
            ..CorsPolicy::default()
        };
        let error = policy
            .validate_for_production()
            .expect_err("wildcard headers must be rejected in production");
        assert!(error.contains("header allowlist"));
    }

    #[test]
    fn preflight_wildcard_headers_allow_any_request_header() {
        let policy = CorsPolicy {
            allowed_headers: vec!["*".to_owned()],
            ..CorsPolicy::default()
        };
        let request = Request::builder()
            .header("origin", "http://127.0.0.1:1520")
            .header("access-control-request-method", "GET")
            .header(
                "access-control-request-headers",
                "x-request-id, x-sdkwork-agent-token, x-device-id",
            )
            .body(Body::empty())
            .expect("build wildcard header preflight request");
        policy
            .validate_preflight(&request)
            .expect("wildcard header policy must accept any requested header");
    }

    #[test]
    fn wildcard_headers_emit_asterisk_allow_headers_response() {
        let policy = CorsPolicy {
            allow_all_origins: true,
            allowed_headers: vec!["*".to_owned()],
            ..CorsPolicy::default()
        };
        let mut response = Response::new(Body::empty());
        policy.apply_headers_from_origin(Some("http://127.0.0.1:1520"), &mut response);
        assert_eq!(
            Some("*"),
            response
                .headers()
                .get("access-control-allow-headers")
                .and_then(|value| value.to_str().ok()),
        );
    }

    #[test]
    fn development_loopback_accepts_any_numeric_port() {
        let policy = CorsPolicy::development_loopback();
        for origin in [
            "http://localhost:3000",
            "http://127.0.0.1:3901",
            "http://[::1]:5173",
            "https://localhost:8443",
        ] {
            policy
                .validate_origin_value(origin)
                .expect("loopback origin should be accepted");
        }
    }

    #[test]
    fn default_policy_preflight_accepts_industry_common_headers() {
        let policy = CorsPolicy::default();
        let request = Request::builder()
            .header("origin", "app://dsh")
            .header("access-control-request-method", "GET")
            .header(
                "access-control-request-headers",
                "authorization,access-token,content-type,x-request-id,x-tenant-id,x-device-id,traceparent,tracestate,x-requested-with",
            )
            .body(Body::empty())
            .expect("build industry header preflight request");
        policy
            .validate_preflight(&request)
            .expect("industry-common request headers must pass preflight");
    }

    #[test]
    fn development_loopback_preflight_never_fails_on_new_headers() {
        let policy = CorsPolicy::development_private_network();
        let request = Request::builder()
            .header("origin", "http://192.168.50.12:5173")
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "x-brand-new-future-header,x-another-one",
            )
            .body(Body::empty())
            .expect("build future-header preflight request");
        policy
            .validate_preflight(&request)
            .expect("development wildcard header policy must accept future headers");
    }

    #[test]
    fn default_policy_exposes_infra_response_headers() {
        // allow_all_origins mirrors a configured production allowlist: header
        // emission only happens for origins the policy already allows.
        let policy = CorsPolicy {
            allow_all_origins: true,
            ..CorsPolicy::default()
        };
        let mut response = Response::new(Body::empty());
        policy.apply_headers_from_origin(Some("app://dsh"), &mut response);
        assert_eq!(
            Some("x-request-id, x-sdkwork-trace-id, etag, last-modified, location, retry-after"),
            response
                .headers()
                .get("access-control-expose-headers")
                .and_then(|value| value.to_str().ok()),
        );
    }

    #[test]
    fn default_policy_allows_conditional_request_headers() {
        // Optimistic concurrency (`If-Match` / `If-None-Match`) and cache
        // revalidation (`If-Modified-Since` / `If-Unmodified-Since`) are standard
        // HTTP semantics: a browser SDK that sends them must not fail preflight.
        let policy = CorsPolicy::default();
        for header in [
            "if-match",
            "if-none-match",
            "if-modified-since",
            "if-unmodified-since",
        ] {
            assert!(
                policy
                    .allowed_headers
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(header)),
                "{header} must be in the default preflight header allow-list"
            );
        }
    }

    #[test]
    fn development_loopback_rejects_lookalike_and_non_numeric_ports() {
        let policy = CorsPolicy::development_loopback();
        for origin in [
            "http://localhost.example:3000",
            "http://127.0.0.2:3901",
            "http://localhost:dev",
            "http://localhost:3000/path",
        ] {
            policy
                .validate_origin_value(origin)
                .expect_err("untrusted origin should be rejected");
        }
    }

    #[test]
    fn development_private_network_accepts_dynamic_private_ip_origins() {
        let policy = CorsPolicy::development_private_network();
        for origin in [
            "http://10.20.30.40:5173",
            "https://172.16.20.5:8443",
            "http://192.168.50.12:3901",
            "https://[fd12:3456:789a::12]:3901",
            "http://127.0.0.2:3901",
        ] {
            policy
                .validate_origin_value(origin)
                .expect("private-network origin should be accepted");
        }
    }

    #[test]
    fn development_private_network_rejects_public_ip_and_host_origins() {
        let policy = CorsPolicy::development_private_network();
        for origin in [
            "http://203.0.113.10:3901",
            "https://evil.example.com:3901",
            "http://192.168.50.12:3901/path",
            "http://172.32.0.1:3901",
        ] {
            policy
                .validate_origin_value(origin)
                .expect_err("untrusted origin should be rejected");
        }
    }

    #[test]
    fn cors_response_headers_vary_by_origin() {
        let policy = CorsPolicy::development_private_network();
        let mut response = Response::new(Body::empty());
        policy.apply_headers_from_origin(Some("http://192.168.50.12:3901"), &mut response);
        assert_eq!(
            Some("http://192.168.50.12:3901"),
            response
                .headers()
                .get("access-control-allow-origin")
                .and_then(|value| value.to_str().ok()),
        );
        assert_eq!(
            Some("Origin"),
            response
                .headers()
                .get("vary")
                .and_then(|value| value.to_str().ok()),
        );
    }

    #[test]
    fn production_rejects_loopback_port_wildcards() {
        let error = CorsPolicy::development_private_network()
            .validate_for_production()
            .expect_err("loopback and private-network directives must be development-only");
        assert!(error.contains("port wildcard"));
    }

    #[test]
    fn sql_injection_guard_allows_base64url_jwt_segments_with_double_hyphen() {
        let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ0b2tlbl90eXBlIjogImFjY2VzcyIsInRlbmFudF9pZCI6IjEwMDAwMSJ9.ab--cd";
        assert!(!contains_sql_injection_signal(token));
    }

    #[test]
    fn sql_injection_guard_blocks_classic_comment_payloads() {
        assert!(contains_sql_injection_signal("' OR 1=1--"));
        assert!(contains_sql_injection_signal("\" OR 1=1--"));
        assert!(contains_sql_injection_signal("admin'--"));
        assert!(contains_sql_injection_signal("1;--"));
    }

    #[test]
    fn validate_cookie_authenticated_source_rejects_untrusted_referer_origin() {
        let cors = CorsPolicy {
            allowed_origins: vec!["https://trusted.example".to_owned()],
            ..CorsPolicy::default()
        };
        let request = Request::builder()
            .method("POST")
            .uri("/app/v3/api/users")
            .header("cookie", "session=abc")
            .header("referer", "https://attacker.example/evil")
            .body(Body::empty())
            .expect("request");
        let error = validate_cookie_authenticated_source(&cors, &request).expect_err("referer");
        assert_eq!(WebFrameworkErrorKind::Forbidden, error.kind);
    }

    #[test]
    fn registered_subdomain_rule_admits_first_party_origins_at_every_depth() {
        // Regression: `iam_web_security_policy` built the pipeline policy with
        // exact origins and console hosts only, so the request-path Cors stage
        // rejected `https://mall.sdkwork.com` with 40301 `failedStage: cors`
        // while the edge layer admitted it.
        let policy = CorsPolicy::default()
            .with_registered_subdomain_hosts(RegisteredSubdomainHosts::new(
                vec!["sdkwork.com".to_owned(), "birdcoder.com".to_owned()],
                vec!["https".to_owned()],
            ))
            .expect("valid sub-domain rule");
        for origin in [
            "https://sdkwork.com",
            "https://mall.sdkwork.com",
            "https://admin.region.sdkwork.com",
            "https://x.y.z.birdcoder.com",
        ] {
            policy
                .validate_origin_value(origin)
                .unwrap_or_else(|_| panic!("expected `{origin}` to be admitted"));
        }
        for origin in [
            "https://evil.example.com",
            "https://evil-sdkwork.com",
            "https://sdkwork.com.attacker.example",
            "http://mall.sdkwork.com",
        ] {
            assert!(
                policy.validate_origin_value(origin).is_err(),
                "expected `{origin}` to stay rejected"
            );
        }
        policy
            .validate_for_production()
            .expect("the sub-domain rule is a production-safe allowlist form");
    }

    #[test]
    fn host_wildcard_allowlist_covers_second_third_and_fourth_level_subdomains() {
        let policy = CorsPolicy {
            allowed_origins: vec![
                "https://**.sdkwork.com".to_owned(),
                "https://*.birdcoder.com".to_owned(),
            ],
            ..CorsPolicy::default()
        };
        for origin in [
            "https://mall.sdkwork.com",
            "https://a.b.sdkwork.com",
            "https://region.console.eu.sdkwork.com",
            "https://platform.birdcoder.com",
        ] {
            policy
                .validate_origin_value(origin)
                .unwrap_or_else(|_| panic!("expected `{origin}` to match a host wildcard"));
        }
        for origin in [
            "https://sdkwork.com",
            "https://evil-sdkwork.com",
            "https://sdkwork.com.attacker.example",
            "https://a.b.birdcoder.com",
            "http://mall.sdkwork.com",
        ] {
            assert!(
                policy.validate_origin_value(origin).is_err(),
                "expected `{origin}` to stay rejected"
            );
        }
        policy
            .validate_for_production()
            .expect("host wildcards are a production-safe allowlist form");
    }

    #[test]
    fn production_policy_rejects_malformed_host_wildcards() {
        let policy = CorsPolicy {
            allowed_origins: vec!["https://**.com".to_owned()],
            ..CorsPolicy::default()
        };
        assert!(policy.validate_for_production().is_err());
    }

    #[test]
    fn custom_scheme_wildcards_allow_registered_desktop_origins() {
        let policy = CorsPolicy {
            allowed_origins: vec!["app://*".to_owned(), "tauri://*".to_owned()],
            ..CorsPolicy::default()
        };
        for origin in ["app://dsh", "app://birdcoder", "tauri://localhost"] {
            policy
                .validate_origin_value(origin)
                .unwrap_or_else(|_| panic!("expected `{origin}` to match custom-scheme wildcard"));
        }
        assert!(policy
            .validate_origin_value("https://evil.example.com")
            .is_err());
    }
}
