use crate::request_identity::ServerRequestId;
use sdkwork_web_contract::RateLimitTier;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WebApiSurface {
    OpenApi,
    AppApi,
    BackendApi,
    InternalApi,
    GatewayApi,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WebAuthMode {
    Public,
    BootstrapBody,
    CredentialEntryBootstrap,
    RefreshToken,
    ApiKey,
    IngressToken,
    AgentToken,
    OAuth,
    DualToken,
    Compatibility,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebCredentialVerification {
    AppJwt,
    InstallerJwt,
    TenantCandidate,
    Machine,
    Compatibility,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebLoginScope {
    Tenant,
    Organization,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebEnvironment {
    Dev,
    Test,
    Prod,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebDeploymentMode {
    Saas,
    Private,
    Local,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebAuthLevel {
    Anonymous,
    Password,
    Mfa,
    System,
    #[serde(rename = "apiKey")]
    ApiKey,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebSubjectType {
    User,
    Service,
    #[serde(rename = "apiKey")]
    ApiKey,
    System,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebTransportFacts {
    pub path: String,
    pub method: String,
    pub auth_token_present: bool,
    pub access_token_present: bool,
    pub api_key_present: bool,
    pub ingress_token_present: bool,
    pub oauth_bearer_present: bool,
    /// Backend agent bootstrap token presence (C8-C9).
    pub agent_token_present: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WebClientKind {
    Browser,
    Mobile,
    Desktop,
    Server,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebOperationBinding {
    pub operation_id: String,
    pub route_template: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit_tier: Option<RateLimitTier>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub idempotent: bool,
}

/// Platform sentinel for a tenant-level organization scope (`API_SPEC.md` §10.4,
/// `DATABASE_SPEC.md` §6.10). Tenant-level access tokens resolve to this value;
/// the scope is never absent and never `NULL`.
pub const TENANT_LEVEL_ORGANIZATION_ID: &str = "0";

/// Normalizes a resolved organization scope to its single runtime representation.
///
/// `API_SPEC.md` §10.2/§10.4 require `WebRequestContext.tenancy.organization_id`
/// to be the access-token scope: the sentinel `0` for a tenant-level token and
/// the extracted organization id for an organization-level token. An absent
/// scope, a blank value, and `"0"` therefore all resolve to the sentinel, so no
/// downstream query, cache key, audit row, or seed has to interpret `None`.
pub fn normalize_organization_scope(value: Option<&str>) -> String {
    match value.map(str::trim) {
        Some(value) if !value.is_empty() && value != TENANT_LEVEL_ORGANIZATION_ID => {
            value.to_owned()
        }
        _ => TENANT_LEVEL_ORGANIZATION_ID.to_owned(),
    }
}

/// True when the resolved scope is the tenant-level sentinel `0`.
pub fn is_tenant_level_organization_scope(value: &str) -> bool {
    value.trim() == TENANT_LEVEL_ORGANIZATION_ID
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebTenancyContext {
    pub tenant_id: String,
    /// Always the resolved scope: `"0"` for tenant-level, otherwise the
    /// organization id from the verified access token or credential record.
    pub organization_id: Option<String>,
    pub login_scope: WebLoginScope,
}

impl WebTenancyContext {
    /// The resolved organization scope with the sentinel applied.
    pub fn organization_scope(&self) -> String {
        normalize_organization_scope(self.organization_id.as_deref())
    }

    /// True when this context is tenant-level (organization scope `0`).
    pub fn is_tenant_level(&self) -> bool {
        is_tenant_level_organization_scope(&self.organization_scope())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebAppContext {
    pub app_id: String,
    pub environment: WebEnvironment,
    pub deployment_mode: WebDeploymentMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub composition_id: Option<String>,
    /// Release scope of the application this request is authenticated against:
    /// `TENANT`, `ORGANIZATION`, or `USER` (`APPLICATION_IDENTITY_SPEC.md` §4.1).
    ///
    /// The identity provider stamps it from the installation that issued the
    /// credential; it is never derived from the request. Downstream data planes
    /// read it to choose the isolation key of the application's rows —
    /// `(tenant_id, app_id)`, `(tenant_id, organization_id, app_id)`, or
    /// `(tenant_id, app_id, user_id)`.
    ///
    /// `None` means the authenticating pipeline does not resolve application
    /// scope (a framework-default JWT/API-key parser, or a host that does not own
    /// installations). A consumer `MUST` then fall back to the legacy derivation
    /// from the organization scope and `MUST NOT` treat `None` as `USER`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership_scope: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebSubjectContext {
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub subject_type: WebSubjectType,
    /// Display-name snapshot of the authenticated subject (`iam_user.display_name`)
    /// resolved when the principal was built. Carried so downstream audit/log
    /// projections can persist a readable name without a second lookup; `None`
    /// for token-only or api-key principals that have no name claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

impl WebSubjectContext {
    pub fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebAuthContext {
    pub auth_level: WebAuthLevel,
    pub api_key_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebScopeContext {
    pub data_scope: Vec<String>,
    pub permission_scope: Vec<String>,
    /// IAM role codes the authenticated subject currently holds, resolved by
    /// the identity provider from its role bindings — never from the request.
    ///
    /// Role-based catalog visibility (`DATA_VISIBILITY_POLICY_SPEC.md`) filters
    /// rows by this list. A credential that resolves no roles (service account,
    /// API key without role bindings) carries an empty list and therefore only
    /// reaches records that are open to every role.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_codes: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebRequestPrincipal {
    #[serde(skip)]
    pub verification: Option<WebCredentialVerification>,
    pub tenancy: WebTenancyContext,
    pub app: WebAppContext,
    pub subject: WebSubjectContext,
    pub auth: WebAuthContext,
    pub scopes: WebScopeContext,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebRequestContext {
    #[serde(rename = "requestId")]
    pub request_id: ServerRequestId,
    pub api_surface: WebApiSurface,
    pub auth_mode: WebAuthMode,
    pub transport: WebTransportFacts,
    pub principal: Option<WebRequestPrincipal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(rename = "clientKind", skip_serializing_if = "Option::is_none")]
    pub client_kind: Option<WebClientKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<WebOperationBinding>,
    /// W3C trace id extracted from `traceparent` at the framework boundary (OBSERVABILITY_SPEC §1).
    #[serde(rename = "traceId", skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Idempotency key normalized by the framework request pipeline. This is intentionally not
    /// serialized because downstream audit/log projections must not expose raw client keys.
    #[serde(skip)]
    pub idempotency_key: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebRequestContextProfile {
    pub app_api_prefix: String,
    pub backend_api_prefix: String,
    pub open_api_prefixes: Vec<String>,
    pub public_path_prefixes: Vec<String>,
    pub gateway_api_prefixes: Vec<String>,
    /// Path prefixes hosting a **vendor-compatibility** protocol, whose request
    /// vocabulary is the upstream's rather than SDKWork's (`API_SPEC.md` §4.5.2
    /// "Vendor Compatibility open-api Exemption").
    ///
    /// The context-selector guard (`crate::client_context_guard`) rejects
    /// `tenant_id` / `organization_id` / `app_id` / `user_id` / `session_id`
    /// when a client supplies them as a query parameter or a top-level JSON
    /// object key. That rule is correct for an SDKWork-owned surface, where
    /// those names can only be an attempt to select ambient tenant context. On
    /// an upstream wire they are ordinary **payload**: mem0's `POST
    /// /v3/memories/add/` body carries `user_id`/`app_id` as the entity the
    /// memory is filed under, and its `DELETE /v1/memories/` takes them as query
    /// parameters — with no way for the caller to select a tenant at all, since
    /// the principal still comes from the credential.
    ///
    /// Requiring the upstream to rename its own parameters is not an option: the
    /// official clients are fixed. Listing a prefix here suspends that one
    /// guard for it, and nothing else — authentication, authorization, tenant
    /// isolation, and the credential-profile allowlist are untouched, and an
    /// undeclared prefix keeps the guard exactly as before. A host declares the
    /// exemption per prefix rather than per route so that a newly added
    /// operation under the same protocol cannot silently lose it.
    pub external_protocol_prefixes: Vec<String>,
    /// Deployment environment for dynamic policy lookups (e.g. EP-16 CORS).
    pub environment: WebEnvironment,
}

impl Default for WebRequestContextProfile {
    fn default() -> Self {
        Self {
            app_api_prefix: crate::constants::APP_API_PREFIX.to_owned(),
            backend_api_prefix: crate::constants::BACKEND_API_PREFIX.to_owned(),
            open_api_prefixes: vec![crate::constants::OPEN_API_PREFIX.to_owned()],
            public_path_prefixes: vec![
                "/healthz".to_owned(),
                "/readyz".to_owned(),
                "/livez".to_owned(),
                "/metrics".to_owned(),
            ],
            gateway_api_prefixes: vec![crate::constants::GATEWAY_API_PREFIX.to_owned()],
            external_protocol_prefixes: Vec::new(),
            environment: WebEnvironment::Dev,
        }
    }
}

impl WebRequestContextProfile {
    /// Whether `path` is served by a declared vendor-compatibility protocol.
    ///
    /// Matched the same way every other prefix in this profile is matched, so a
    /// declared `/v1` covers `/v1/...` and `/v1` alike, and never `/v1beta`.
    pub fn is_external_protocol_path(&self, path: &str) -> bool {
        if self.external_protocol_prefixes.is_empty() {
            return false;
        }
        let normalized = crate::surface::normalize_path(path);
        self.external_protocol_prefixes
            .iter()
            .any(|prefix| crate::surface::matches_prefix(&normalized, prefix))
    }
}

impl WebRequestPrincipal {
    pub fn builder() -> WebRequestPrincipalBuilder {
        WebRequestPrincipalBuilder::default()
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenancy.tenant_id
    }

    pub fn organization_id(&self) -> Option<&str> {
        self.tenancy.organization_id.as_deref()
    }

    /// The resolved organization scope, with the tenant-level sentinel applied.
    ///
    /// Prefer this accessor in SQL binding, cache/audit keys, and database
    /// initialization: it returns `"0"` for a tenant-level principal instead of
    /// an absent value (`API_SPEC.md` §10.4).
    pub fn organization_scope(&self) -> String {
        self.tenancy.organization_scope()
    }

    pub fn is_tenant_level(&self) -> bool {
        self.tenancy.is_tenant_level()
    }

    pub fn login_scope(&self) -> WebLoginScope {
        self.tenancy.login_scope.clone()
    }

    pub fn app_id(&self) -> &str {
        &self.app.app_id
    }

    /// Release scope of the application behind this principal, when the
    /// authenticating resolver knows it (`APPLICATION_IDENTITY_SPEC.md` §4.1).
    ///
    /// `None` means "unknown", never `USER`: a consumer derives the legacy
    /// tenant/organization level from [`Self::organization_scope`] instead.
    pub fn ownership_scope(&self) -> Option<&str> {
        self.app.ownership_scope.as_deref()
    }

    pub fn user_id(&self) -> &str {
        &self.subject.user_id
    }

    pub fn session_id(&self) -> Option<&str> {
        self.subject.session_id.as_deref()
    }

    pub fn display_name(&self) -> Option<&str> {
        self.subject.display_name()
    }

    pub fn auth_level(&self) -> WebAuthLevel {
        self.auth.auth_level.clone()
    }

    pub fn api_key_id(&self) -> Option<&str> {
        self.auth.api_key_id.as_deref()
    }

    /// IAM role codes the authenticated subject holds.
    ///
    /// Empty means the credential carries no role binding; it is not a
    /// wildcard. Visibility checks must treat it as "no role matches".
    pub fn role_codes(&self) -> &[String] {
        &self.scopes.role_codes
    }
}

#[derive(Default)]
pub struct WebRequestPrincipalBuilder {
    tenant_id: Option<String>,
    organization_id: Option<String>,
    login_scope: Option<WebLoginScope>,
    user_id: Option<String>,
    session_id: Option<String>,
    app_id: Option<String>,
    environment: Option<WebEnvironment>,
    deployment_mode: Option<WebDeploymentMode>,
    auth_level: Option<WebAuthLevel>,
    data_scope: Vec<String>,
    permission_scope: Vec<String>,
    role_codes: Vec<String>,
    api_key_id: Option<String>,
    subject_type: Option<WebSubjectType>,
    display_name: Option<String>,
    workspace_id: Option<String>,
    composition_id: Option<String>,
    ownership_scope: Option<String>,
    verification: Option<WebCredentialVerification>,
}

impl WebRequestPrincipalBuilder {
    pub fn tenant_id(mut self, value: impl Into<String>) -> Self {
        self.tenant_id = Some(value.into());
        self
    }

    pub fn organization_id(mut self, value: Option<String>) -> Self {
        self.organization_id = value;
        self
    }

    pub fn login_scope(mut self, value: WebLoginScope) -> Self {
        self.login_scope = Some(value);
        self
    }

    pub fn user_id(mut self, value: impl Into<String>) -> Self {
        self.user_id = Some(value.into());
        self
    }

    pub fn session_id(mut self, value: Option<String>) -> Self {
        self.session_id = value;
        self
    }

    pub fn app_id(mut self, value: impl Into<String>) -> Self {
        self.app_id = Some(value.into());
        self
    }

    pub fn environment(mut self, value: WebEnvironment) -> Self {
        self.environment = Some(value);
        self
    }

    pub fn deployment_mode(mut self, value: WebDeploymentMode) -> Self {
        self.deployment_mode = Some(value);
        self
    }

    pub fn auth_level(mut self, value: WebAuthLevel) -> Self {
        self.auth_level = Some(value);
        self
    }

    pub fn data_scope(mut self, value: Vec<String>) -> Self {
        self.data_scope = value;
        self
    }

    pub fn permission_scope(mut self, value: Vec<String>) -> Self {
        self.permission_scope = value;
        self
    }

    /// IAM role codes resolved by the identity provider for this subject.
    ///
    /// The list is normalized (trimmed, lowercase, sorted, deduped) by the
    /// identity-provider adapter; the framework only carries it so visibility
    /// predicates compare canonical values.
    pub fn role_codes(mut self, value: Vec<String>) -> Self {
        self.role_codes = value;
        self
    }

    pub fn api_key_id(mut self, value: Option<String>) -> Self {
        self.api_key_id = value;
        self
    }

    pub fn subject_type(mut self, value: WebSubjectType) -> Self {
        self.subject_type = Some(value);
        self
    }

    pub fn display_name(mut self, value: Option<String>) -> Self {
        self.display_name = value;
        self
    }

    /// Release scope of the application the credential was issued for
    /// (`APPLICATION_IDENTITY_SPEC.md` §4.1): `TENANT`, `ORGANIZATION`, or
    /// `USER`. Set by an identity-provider resolver that owns installation
    /// records; omitted by generic claim parsers.
    pub fn ownership_scope(mut self, value: Option<String>) -> Self {
        self.ownership_scope = value;
        self
    }

    #[doc(hidden)]
    pub fn verification_marker(mut self, marker: Option<WebCredentialVerification>) -> Self {
        self.verification = marker;
        self
    }

    pub fn build(self) -> WebRequestPrincipal {
        let verification = self.verification;
        let mut principal = Self::build_unverified(self);
        principal.verification = verification;
        principal
    }

    #[doc(hidden)]
    pub fn build_unverified(self) -> WebRequestPrincipal {
        // The resolved organization scope has exactly one representation at the
        // boundary: the sentinel `0` for tenant-level, else the claim/record
        // value. `API_SPEC.md` §10.2 requires the projection to carry that value
        // rather than an absent scope, so a `None` from any construction path is
        // normalized here instead of being interpreted by every consumer.
        let organization_id = normalize_organization_scope(self.organization_id.as_deref());
        let login_scope = self
            .login_scope
            .unwrap_or_else(|| WebLoginScope::from_organization_id(Some(&organization_id)));
        WebRequestPrincipal {
            verification: None,
            tenancy: WebTenancyContext {
                tenant_id: self.tenant_id.unwrap_or_default(),
                organization_id: Some(organization_id),
                login_scope,
            },
            app: WebAppContext {
                app_id: self.app_id.unwrap_or_default(),
                environment: self.environment.unwrap_or(WebEnvironment::Dev),
                deployment_mode: self.deployment_mode.unwrap_or(WebDeploymentMode::Local),
                workspace_id: self.workspace_id,
                composition_id: self.composition_id,
                ownership_scope: self.ownership_scope,
            },
            subject: WebSubjectContext {
                user_id: self.user_id.unwrap_or_default(),
                session_id: self.session_id,
                subject_type: self.subject_type.unwrap_or(WebSubjectType::User),
                display_name: self.display_name,
            },
            auth: WebAuthContext {
                auth_level: self.auth_level.unwrap_or(WebAuthLevel::Anonymous),
                api_key_id: self.api_key_id,
            },
            scopes: WebScopeContext {
                data_scope: self.data_scope,
                permission_scope: self.permission_scope,
                role_codes: self.role_codes,
            },
        }
    }
}

impl WebRequestContext {
    pub fn idempotency_key(&self) -> Option<&str> {
        self.idempotency_key.as_deref()
    }

    pub fn tenant_id(&self) -> Option<&str> {
        self.principal.as_ref().map(WebRequestPrincipal::tenant_id)
    }

    pub fn organization_id(&self) -> Option<&str> {
        self.principal
            .as_ref()
            .and_then(WebRequestPrincipal::organization_id)
    }

    pub fn login_scope(&self) -> Option<WebLoginScope> {
        self.principal
            .as_ref()
            .map(WebRequestPrincipal::login_scope)
    }

    /// Resolved organization scope for the authenticated principal
    /// (`"0"` when tenant-level). `None` only when there is no principal.
    pub fn organization_scope(&self) -> Option<String> {
        self.principal
            .as_ref()
            .map(WebRequestPrincipal::organization_scope)
    }

    pub fn is_tenant_level(&self) -> bool {
        self.principal
            .as_ref()
            .is_some_and(WebRequestPrincipal::is_tenant_level)
    }

    pub fn app_id(&self) -> Option<&str> {
        self.principal.as_ref().map(WebRequestPrincipal::app_id)
    }

    pub fn user_id(&self) -> Option<&str> {
        self.principal.as_ref().map(WebRequestPrincipal::user_id)
    }

    pub fn principal(&self) -> Option<&WebRequestPrincipal> {
        self.principal.as_ref()
    }

    pub fn is_public(&self) -> bool {
        matches!(self.auth_mode, WebAuthMode::Public)
    }

    pub fn require_principal(
        &self,
    ) -> Result<&WebRequestPrincipal, crate::error::WebFrameworkError> {
        self.principal.as_ref().ok_or_else(|| {
            crate::error::WebFrameworkError::missing_credentials(
                "authenticated principal is required",
            )
        })
    }

    pub fn require_tenant_id(&self) -> Result<&str, crate::error::WebFrameworkError> {
        Ok(self.require_principal()?.tenant_id())
    }

    pub fn require_app_id(&self) -> Result<&str, crate::error::WebFrameworkError> {
        Ok(self.require_principal()?.app_id())
    }

    pub fn has_permission(&self, grant: &str) -> bool {
        self.principal.as_ref().is_some_and(|principal| {
            permission_scope_matches_any(&principal.scopes.permission_scope, grant)
        })
    }

    pub fn problem_correlation(&self) -> crate::problem::ProblemCorrelation<'_> {
        crate::problem::ProblemCorrelation::new(
            Some(self.request_id.0.as_str()),
            self.trace_id.as_deref(),
        )
        .with_routing(
            Some(self.transport.method.as_str()),
            self.operation
                .as_ref()
                .map(|operation| operation.route_template.as_str()),
            Some(self.transport.path.as_str()),
            self.operation
                .as_ref()
                .map(|operation| operation.operation_id.as_str()),
        )
        .with_locale(self.locale.as_deref())
    }

    pub fn problem_routing(&self) -> sdkwork_utils_rust::SdkWorkProblemRouting {
        self.problem_correlation().routing()
    }

    /// Server-owned correlation id for success envelopes and Problem+json.
    pub fn resolved_trace_id(&self) -> String {
        self.problem_correlation()
            .resolved_trace_id()
            .unwrap_or_else(|| self.request_id.0.clone())
    }
}

/// Returns true when any granted code authorizes `required` (wildcard-aware).
pub fn permission_scope_matches_any(granted_codes: &[String], required: &str) -> bool {
    granted_codes
        .iter()
        .any(|granted| permission_code_matches(granted, required))
}

/// Returns true when a single granted permission code authorizes `required`.
pub fn permission_code_matches(granted: &str, required: &str) -> bool {
    let granted = granted.trim().to_ascii_lowercase();
    let required = required.trim().to_ascii_lowercase();
    if granted.is_empty() || required.is_empty() {
        return false;
    }
    if granted == "*" || granted == required {
        return true;
    }
    if granted.ends_with(".*") {
        let prefix = granted[..granted.len() - 2].trim_end_matches('.');
        return required == prefix || required.starts_with(&format!("{prefix}."));
    }
    if let Some(action) = granted.strip_prefix("*.") {
        let action = action.trim_start_matches('.');
        return required.ends_with(action) && required.split('.').next_back() == Some(action);
    }
    false
}

impl WebLoginScope {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Tenant => "TENANT",
            Self::Organization => "ORGANIZATION",
        }
    }

    pub fn from_organization_id(organization_id: Option<&str>) -> Self {
        match organization_id.map(str::trim) {
            Some(value) if !value.is_empty() && value != "0" => Self::Organization,
            _ => Self::Tenant,
        }
    }
}

// Migration aliases (API_SPEC §10 transitional vocabulary)
pub type AppRequestContext = WebRequestContext;
pub type AppRequestPrincipal = WebRequestPrincipal;
pub type AppRequestApiSurface = WebApiSurface;
pub type AppRequestAuthMode = WebAuthMode;
pub type AppRequestEnvironment = WebEnvironment;
pub type AppRequestDeploymentMode = WebDeploymentMode;
pub type AppRequestAuthLevel = WebAuthLevel;
pub type AppRequestLoginScope = WebLoginScope;
pub type AppRequestContextProfile = WebRequestContextProfile;

#[cfg(test)]
mod external_protocol_prefix_tests {
    use super::*;

    fn profile_with(prefixes: &[&str]) -> WebRequestContextProfile {
        WebRequestContextProfile {
            external_protocol_prefixes: prefixes.iter().map(|value| (*value).to_owned()).collect(),
            ..WebRequestContextProfile::default()
        }
    }

    #[test]
    fn nothing_is_exempt_until_a_prefix_is_declared() {
        let profile = WebRequestContextProfile::default();
        assert!(profile.external_protocol_prefixes.is_empty());
        assert!(!profile.is_external_protocol_path("/v1/memories/add/"));
    }

    #[test]
    fn a_declared_prefix_covers_itself_and_its_subtree_only() {
        let profile = profile_with(&["/v1"]);
        assert!(profile.is_external_protocol_path("/v1"));
        assert!(profile.is_external_protocol_path("/v1/"));
        assert!(profile.is_external_protocol_path("/v1/memories/add/"));
        assert!(profile.is_external_protocol_path("/v1//memories"));
        // A merely similar sibling is a different protocol and keeps the guard.
        assert!(!profile.is_external_protocol_path("/v1beta/memories"));
        assert!(!profile.is_external_protocol_path("/v10/memories"));
        assert!(!profile.is_external_protocol_path("/mem/v3/api/memory/memories"));
    }
}
