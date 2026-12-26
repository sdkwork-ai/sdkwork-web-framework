//! Application admission policy for authenticated requests. No IAM or Deploy storage dependency.

use crate::error::WebFrameworkError;
use crate::request_context::{WebApiSurface, WebAuthMode, WebRequestPrincipal, WebCredentialVerification};
use async_trait::async_trait;
use serde_json::Value;

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployApplication {
    pub id: String,
    pub tenant_id: String,
    pub app_status: String,
}


#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeployAppError {
    NotFound,
    Unavailable(String),
}

#[async_trait]
pub trait DeployAppPolicy: Send + Sync + 'static {
    async fn check(&self, tenant_id: &str, app_id: &str) -> Result<DeployApplication, DeployAppError>;
    async fn check_request(
        &self,
        principal: &WebRequestPrincipal,
        _route_manifest: Option<&crate::route_manifest::HttpRouteManifest>,
    ) -> Result<DeployApplication, DeployAppError> {
        self.check(principal.tenant_id(), principal.app_id()).await
    }

    fn is_enabled(&self, app: &DeployApplication) -> bool {
        app.app_status == "ACTIVE"
    }
}

/// Type-erased delegation for builders that resolve/admit policies through
/// independent application-selected components.
#[async_trait]
impl<T: DeployAppPolicy + ?Sized> DeployAppPolicy for std::sync::Arc<T> {
    async fn check(&self, tenant_id: &str, app_id: &str) -> Result<DeployApplication, DeployAppError> {
        (**self).check(tenant_id, app_id).await
    }
    async fn check_request(
        &self, principal: &WebRequestPrincipal, routes: Option<&crate::route_manifest::HttpRouteManifest>,
    ) -> Result<DeployApplication, DeployAppError> {
        (**self).check_request(principal, routes).await
    }
    fn is_enabled(&self, app: &DeployApplication) -> bool { (**self).is_enabled(app) }
}

/// Optional resolver-level adapter, separate from the lifecycle/cache policy.
/// Implement it to validate verified claims from the owner service before
/// authorization and handler execution. Failure fails closed.
#[async_trait]
pub trait DeployAppCredentialValidator: Send + Sync {
    /// Authenticate both tokens first and pass the result into
    /// `validate_verified`. The convenience method is only a default for
    /// validators that hold the raw-token verification keys themselves.
    async fn validate_verified(&self, principal: &WebRequestPrincipal, raw_auth: &str, raw_access: &str) -> Result<(), WebFrameworkError> {
        let _ = (principal, raw_auth, raw_access);
        Err(WebFrameworkError::dependency_unavailable("Deploy credential validator is not configured"))
    }
}

pub struct ValidatingDeployResolver<R> {
    resolver: R,
}

impl<R: Clone> Clone for ValidatingDeployResolver<R> {
    fn clone(&self) -> Self { Self { resolver: self.resolver.clone() } }
}

impl<R> ValidatingDeployResolver<R> {
    pub fn with_shared(resolver: R) -> Self { Self { resolver } }
    pub fn new(resolver: R) -> Self { Self { resolver } }
}

fn exact_pair<'a>(
    auth: &'a std::collections::BTreeMap<String, Value>,
    access: &'a std::collections::BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, WebFrameworkError> {
    let value = auth.get(key).and_then(Value::as_str).filter(|v| !v.is_empty() && *v == v.trim());
    if value.is_none() || access.get(key) != auth.get(key) {
        return Err(WebFrameworkError::invalid_credentials(format!("dual tokens disagree or omit {key}")));
    }
    Ok(value.unwrap_or_default())
}

fn verified_pair_view(raw_auth: &str, raw_access: &str, primary: &WebRequestPrincipal)
    -> Result<(String, String, String), WebFrameworkError>
{
    let auth = crate::decode_jwt_observations(raw_auth).map_err(|_| WebFrameworkError::invalid_credentials("Invalid auth JWT"))?;
    let access = crate::decode_jwt_observations(raw_access).map_err(|_| WebFrameworkError::invalid_credentials("Invalid access JWT"))?;
    if exact_pair(&auth, &access, "token_type").ok() != Some("auth")
        || access.get("token_type").and_then(Value::as_str) != Some("access")
    { return Err(WebFrameworkError::invalid_credentials("A dual pair requires auth and access token types")); }
    for claims in [&auth, &access] {
        if !matches!(claims.get("token_version"), Some(Value::Number(n)) if n.as_i64().is_some()) {
            return Err(WebFrameworkError::invalid_credentials("The token version must be numeric"));
        }
    }
    let tenant = exact_pair(&auth, &access, "tenant_id")?;
    let app = exact_pair(&auth, &access, "app_id")?;
    let session = exact_pair(&auth, &access, "session_id")?;
    if tenant != primary.tenant_id() || app != primary.app_id() || primary.session_id() != Some(session) {
        return Err(WebFrameworkError::invalid_credentials("Both tokens must bind the verified tenant, app, and session"));
    }
    Ok((tenant.to_owned(), app.to_owned(), session.to_owned()))
}

#[async_trait]
impl<R> crate::resolvers::WebRequestContextResolver for ValidatingDeployResolver<R>
where
    R: crate::resolvers::WebRequestContextResolver + 'static,
{
    fn resolver_production_profile(&self) -> crate::resolvers::ResolverProductionProfile {
        self.resolver.resolver_production_profile()
    }
    fn jwt_production_claim_policy(&self) -> Option<crate::jwt_claims::JwtProductionClaimPolicy> {
        self.resolver.jwt_production_claim_policy()
    }
    fn uses_default_api_key_lookup(&self) -> bool { self.resolver.uses_default_api_key_lookup() }
    fn uses_default_oauth_token_lookup(&self) -> bool { self.resolver.uses_default_oauth_token_lookup() }
    async fn resolve_api_key(&self, raw: &str) -> Result<WebRequestPrincipal, WebFrameworkError> {
        self.resolver.resolve_api_key(raw).await
    }
    async fn resolve_access_token(&self, raw: &str) -> Result<WebRequestPrincipal, WebFrameworkError> {
        self.resolver.resolve_access_token(raw).await
    }
    async fn resolve_oauth_bearer(&self, raw: &str) -> Result<WebRequestPrincipal, WebFrameworkError> {
        self.resolver.resolve_oauth_bearer(raw).await
    }
    async fn resolve_bearer_auth_token(&self, raw: &str) -> Result<WebRequestPrincipal, WebFrameworkError> {
        self.resolver.resolve_bearer_auth_token(raw).await
    }
    async fn resolve_compatibility(&self, id: &str, credentials: &[crate::resolvers::CompatibilityCredential]) -> Result<WebRequestPrincipal, WebFrameworkError> {
        self.resolver.resolve_compatibility(id, credentials).await
    }
    async fn resolve_dual_token(&self, raw_auth: &str, raw_access: &str) -> Result<WebRequestPrincipal, WebFrameworkError> {
        let primary = self.resolver.resolve_dual_token(raw_auth, raw_access).await?;
        if raw_auth.to_ascii_lowercase().starts_with("bearer ") || raw_access.to_ascii_lowercase().starts_with("bearer ")
            || raw_auth.len() > 6112 || raw_access.len() > 6112
            || raw_auth.len() + raw_access.len() > 16214
        {
            return Err(WebFrameworkError::invalid_credentials("The dual-token wire shape or header budget is invalid"));
        }
        if !matches!(primary.verification, Some(WebCredentialVerification::AppJwt)) {
            return Err(WebFrameworkError::invalid_credentials("The primary resolver must verify both signed tokens"));
        }
        Ok(mark_verified(primary, WebCredentialVerification::AppJwt))
    }
}

impl<P> Clone for WebDeployAppPolicy<P> where P: Clone {
    fn clone(&self) -> Self { Self { policy: self.policy.clone(), trusted_issuers: self.trusted_issuers.clone() } }
}
#[derive(Debug)]
pub struct WebDeployAppPolicy<P> {
    policy: P,
    trusted_issuers: Vec<String>,
}

impl<P: DeployAppPolicy> WebDeployAppPolicy<P> {
    pub fn new(policy: P, trusted_issuers: Vec<String>) -> Self {
        Self { policy, trusted_issuers }
    }

    pub async fn authorize(&self, principal: &WebRequestPrincipal) -> Result<(), WebFrameworkError> {
        if !matches!(principal.verification, Some(WebCredentialVerification::AppJwt)) {
            return Err(WebFrameworkError::invalid_credentials("Verified dual-token credentials are required"));
        }
        let application = self.policy.check(principal.tenant_id(), principal.app_id()).await.map_err(availability_error)?;
        validate_application(principal, application, &self.policy)
    }
}

/// Adapter owns destination admission only; missing, invalid, anonymous, or mixed
/// credentials must be rejected by the authentication pipeline first.
pub fn with_deploy_app_admission<P>(
    chain: crate::api_chain::WebCallInterceptorChain<P>,
    policy: WebDeployAppPolicy<P>,
) -> crate::api_chain::WebCallInterceptorChain<P>
where
    P: crate::resolvers::WebRequestContextResolver + DeployAppPolicy,
{
    chain.with_interceptor(DeployAppInterceptor { policy, stage: crate::api_chain::WebCallStage::Authorization })
}
pub fn with_deploy_app_admission_for<P, R>(
    chain: crate::api_chain::WebCallInterceptorChain<R>,
    policy: WebDeployAppPolicy<P>,
    _: R,
) -> crate::api_chain::WebCallInterceptorChain<R>
where P: DeployAppPolicy, R: crate::resolvers::WebRequestContextResolver {
    chain.with_interceptor(DeployVerifiedGate { policy, stage: crate::api_chain::WebCallStage::Authorization })
}
struct DeployVerifiedGate<P> {
    policy: WebDeployAppPolicy<P>,
    stage: crate::api_chain::WebCallStage,
}
#[async_trait]
impl<P, R> crate::api_chain::WebCallInterceptor<R> for DeployVerifiedGate<P>
where P: DeployAppPolicy, R: crate::resolvers::WebRequestContextResolver {
    fn name(&self) -> &'static str { "deploy_app_admission" }
    fn stage(&self) -> crate::api_chain::WebCallStage { self.stage.clone() }
    async fn before(&self, state: &mut crate::api_chain::WebCallState, _: &mut axum::extract::Request, runtime: &crate::api_chain::WebCallRuntime<R>) -> Result<(), WebFrameworkError> {
        if state.public_path || state.cors_preflight || state.auth_mode != WebAuthMode::DualToken { return Ok(()); }
        let principal = state.principal.as_ref().ok_or_else(|| missing("principal"))?;
        self.policy.verify_checked_pair(principal.verification, &state.credentials, principal)?;
        let app = self.policy.policy.check_request(principal, runtime.route_manifest.as_ref()).await.map_err(availability_error)?;
        validate_application(principal, app, &self.policy.policy)
    }
}
/// Compile-time layering adapter only: it forwards to the same provider P.
/// Do not use as a host fallback: its public constructor requires P explicitly.
pub struct DeployForwardAdapter<P>(P);
#[async_trait]
impl<P: DeployAppPolicy> DeployAppPolicy for DeployForwardAdapter<P> {
    async fn check(&self, tenant: &str, app: &str) -> Result<DeployApplication, DeployAppError> { self.0.check(tenant, app).await }
    async fn check_request(&self, p: &WebRequestPrincipal, r: Option<&crate::route_manifest::HttpRouteManifest>) -> Result<DeployApplication, DeployAppError> { self.0.check_request(p, r).await }
    fn is_enabled(&self, app: &DeployApplication) -> bool { self.0.is_enabled(app) }
}

struct DeployAppInterceptor<P> {
    policy: WebDeployAppPolicy<P>,
    stage: crate::api_chain::WebCallStage,
}

#[async_trait]
impl<P, R> crate::api_chain::WebCallInterceptor<R> for DeployAppInterceptor<P>
where
    P: DeployAppPolicy,
    R: crate::resolvers::WebRequestContextResolver + DeployAppPolicy,
{
    fn name(&self) -> &'static str { "deploy_app_admission" }
    fn stage(&self) -> crate::api_chain::WebCallStage { self.stage.clone() }

    async fn before(
        &self,
        state: &mut crate::api_chain::WebCallState,
        _request: &mut axum::extract::Request,
        runtime: &crate::api_chain::WebCallRuntime<R>,
    ) -> Result<(), WebFrameworkError> {
        if !state.public_path && !state.cors_preflight
            && matches!(state.api_surface, WebApiSurface::AppApi | WebApiSurface::BackendApi | WebApiSurface::OpenApi)
        {
            if state.credentials_present() && state.route_auth.is_none() {
                return Err(WebFrameworkError::invalid_credentials("Credential mode is not declared for this operation"));
            }
            match state.auth_mode {
                WebAuthMode::Public | WebAuthMode::RefreshToken | WebAuthMode::BootstrapBody => Ok(()),
                WebAuthMode::AgentToken | WebAuthMode::IngressToken | WebAuthMode::ApiKey
                | WebAuthMode::OAuth => {
                    if state.credentials.api_key.is_some()
                        || matches!(state.route_auth, Some(sdkwork_web_contract::RouteAuth::ApiKey
                            | sdkwork_web_contract::RouteAuth::AgentToken
                            | sdkwork_web_contract::RouteAuth::IngressToken
                            | sdkwork_web_contract::RouteAuth::OpenApiFlexible
                            | sdkwork_web_contract::RouteAuth::OpenApiBearerFlexible
                            | sdkwork_web_contract::RouteAuth::ApiKeyOrDualToken))
                    {
                        return Err(WebFrameworkError::invalid_credentials("This operation requires a verified dual-token pair"));
                    }
                    return Ok(());
                }
                WebAuthMode::DualToken => {
                    let checked = state.principal.as_ref().ok_or_else(|| missing("principal"))?;
                    self.policy.verify_checked_pair(checked.verification, &state.credentials, checked)?;
                    let app = self.policy.policy.check_request(checked, runtime.route_manifest.as_ref()).await.map_err(availability_error)?;
                    validate_application_strict(checked, app)?;
                    Ok(())
                }
                WebAuthMode::CredentialEntryBootstrap => {
                    let checked = state.principal.as_ref().ok_or_else(|| missing("bootstrap principal"))?;
                    let app = self.policy.policy.check_request(checked, runtime.route_manifest.as_ref()).await.map_err(availability_error)?;
                    validate_application_strict(checked, app)
                }
                WebAuthMode::Compatibility => {
                    match state.principal.as_ref() {
                        Some(checked) if matches!(checked.verification, Some(WebCredentialVerification::AppJwt)) => {
                            let app = self.policy.policy.check_request(checked, runtime.route_manifest.as_ref()).await.map_err(availability_error)?;
                            validate_application_strict(checked, app)
                        }
                        _ => Ok(()),
                    }
                }
            }
        } else { Ok(()) }
    }
}

fn availability_error(error: DeployAppError) -> WebFrameworkError {
    match error {
        DeployAppError::NotFound => WebFrameworkError::forbidden("Deploy application is not available").with_reason("deploy-app-unavailable"),
        DeployAppError::Unavailable(_) => WebFrameworkError::dependency_unavailable("Deploy application status is unavailable").with_reason("deploy-app-status-unavailable"),
    }
}

fn validate_application_strict(principal: &WebRequestPrincipal, app: DeployApplication) -> Result<(), WebFrameworkError> {
    if app.id != principal.app_id() || app.tenant_id != principal.tenant_id() {
        return Err(WebFrameworkError::forbidden("Deploy application binding does not match this credential").with_reason("deploy-app-binding-mismatch"));
    }
    if app.app_status != "ACTIVE" {
        return Err(WebFrameworkError::forbidden("Deploy application is not active").with_reason("deploy-app-inactive"));
    }
    Ok(())
}

fn validate_application<P: DeployAppPolicy>(principal: &WebRequestPrincipal, app: DeployApplication, policy: &P) -> Result<(), WebFrameworkError> {
    validate_application_strict(principal, app.clone())?;
    if !policy.is_enabled(&app) {
        return Err(WebFrameworkError::forbidden("Deploy application is not active").with_reason("deploy-app-inactive"));
    }
    Ok(())
}

pub(crate) fn missing(name: &str) -> WebFrameworkError {
    WebFrameworkError::missing_credentials(format!("A complete verified credential is required; missing {name}"))
}

impl<P: DeployAppPolicy> WebDeployAppPolicy<P> {
    pub(crate) fn verify_checked_pair(
        &self,
        proof: Option<crate::request_context::WebCredentialVerification>,
        state: &crate::api_chain::WebCallCredentials,
        principal: &WebRequestPrincipal,
    ) -> Result<(), WebFrameworkError> {
    let raw_auth = state.auth_token.as_deref().ok_or_else(|| missing("auth_token"))?;
        let raw_access = state.access_token.as_deref().ok_or_else(|| missing("access_token"))?;
        if !matches!(proof, Some(crate::request_context::WebCredentialVerification::AppJwt)) {
            return Err(WebFrameworkError::invalid_credentials("Deploy admission requires an IAM-verified application session"));
        }
    if !matches!(principal.verification, Some(WebCredentialVerification::AppJwt)) {
        return Err(WebFrameworkError::invalid_credentials("Deploy admission requires an authenticated application session"));
    }
        if state.api_key.is_some() || state.ingress_token.is_some()
            || state.agent_token.is_some() || state.oauth_bearer.is_some()
        { return Err(missing("unmixed credentials")); }
        let check = |raw, kind, principal_app: Option<&str>| {
            let claims = crate::decode_jwt_observations(raw)
                .map_err(|_| missing(kind))?;
            let get = |key: &str| claims.get(key).and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty() && *value == value.trim());
            let app = get("app_id").ok_or_else(|| WebFrameworkError::invalid_credentials("Deploy credential is missing app_id"))
                .map_err(|e| e.with_reason("deploy-app-anchor-missing"))?;
            if get("token_type") != Some(kind) {
                return Err(WebFrameworkError::invalid_credentials("Token type is incorrect for its credential channel")
                    .with_reason("deploy-app-token-type-mismatch"));
            }
            let version_ok = matches!(claims.get("token_version"), Some(serde_json::Value::Number(value)) if value.as_i64() == Some(1));
            if !version_ok {
                return Err(WebFrameworkError::invalid_credentials("Deploy credential has an invalid token_version")
                    .with_reason("deploy-app-token-version-invalid"));
            }
            if claims.get("iss").and_then(serde_json::Value::as_str)
                .is_none_or(|issuer| !self.trusted_issuers.iter().any(|allowed| allowed == issuer))
            {
                return Err(WebFrameworkError::invalid_credentials("Deploy credential issuer is not allowed")
                    .with_reason("deploy-app-issuer-mismatch"));
            }
            let audience = get("aud").ok_or_else(|| WebFrameworkError::invalid_credentials("Deploy credential audience is missing")
                .with_reason("deploy-app-audience-missing"))?;
            if audience != app {
                return Err(WebFrameworkError::invalid_credentials("Deploy credential audience differs from app_id")
                    .with_reason("deploy-app-audience-mismatch"));
            }
            for key in ["tenant_id", "user_id", "organization_id", "app_id", "session_id", "login_scope"] {
                let claim = get(key).ok_or_else(|| WebFrameworkError::invalid_credentials(format!("Deploy credential is missing {key}")))?;
                if key == "organization_id" && claim == "0" && principal.organization_scope() == "0" { continue; }
                // Overlapping identity claims must agree with the authenticated principal.
                if claim != principal_value(principal, key) {
                    return Err(WebFrameworkError::invalid_credentials(format!("{kind} token {key} conflicts with the verified principal"))
                        .with_reason("deploy-app-claim-mismatch"));
                }
            }
            if principal_app.is_some_and(|id| id != app) {
                return Err(WebFrameworkError::invalid_credentials("Auth and access tokens name different deploy applications")
                    .with_reason("deploy-app-token-pair-mismatch"));
            }
            Ok::<Option<String>, WebFrameworkError>(Some(app.to_owned()))
        };
        // Evaluate both signed views, then verify the canonical anchor against
        // the session principal. The resolver has already checked token crypto.
        let auth_app = check(raw_auth, "auth", None)?;
        check(raw_access, "access", auth_app.as_deref())?;
        Ok(())
    }
}

pub(crate) fn mark_verified(
    mut principal: WebRequestPrincipal,
    proof: WebCredentialVerification,
) -> WebRequestPrincipal {
    principal.verification = Some(proof);
    principal
}

/// Validates the exact application binding once at request-context resolution.
/// Additive policy components only consume the checked principal and cannot mutate it.
pub(crate) async fn check_dual_pair<R: crate::resolvers::WebRequestContextResolver>(
    resolver: &R,
    credentials: &crate::api_chain::WebCallCredentials,
    principal: WebRequestPrincipal,
    validator: Option<&dyn DeployAppCredentialValidator>,
) -> Result<WebRequestPrincipal, WebFrameworkError> {
    let raw_auth = credentials.auth_token.as_deref().ok_or_else(|| missing("auth_token"))?;
    let raw_access = credentials.access_token.as_deref().ok_or_else(|| missing("access_token"))?;
    let principal = if principal.session_id().is_some_and(|id| !id.is_empty())
        && !principal.app_id().is_empty() && !principal.tenant_id().is_empty()
    { principal } else { return Err(missing("verified session and application")); };
    if credentials.api_key.is_some() || credentials.ingress_token.is_some()
        || credentials.agent_token.is_some() || credentials.oauth_bearer.is_some()
    { return Err(missing("unmixed credentials")); }
    let auth = crate::decode_jwt_observations(raw_auth).map_err(|_| missing("auth JWT"))?;
    let access = crate::decode_jwt_observations(raw_access).map_err(|_| missing("access JWT"))?;
    if raw_auth.to_ascii_lowercase().starts_with("bearer ") || raw_access.to_ascii_lowercase().starts_with("bearer ") {
        return Err(missing("canonical JWT without a transport prefix"));
    }
    fn string<'a>(claims: &'a std::collections::BTreeMap<String, serde_json::Value>, key: &str) -> Result<&'a str, WebFrameworkError> {
        claims.get(key).and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty() && *value == value.trim())
            .ok_or_else(|| WebFrameworkError::invalid_credentials(format!("Deploy credential needs exact {key}")))
    }
    let auth_app: &str = string(&auth, "app_id")?;
    let access_app: &str = string(&access, "app_id")?;
    if auth_app != access_app || auth_app != principal.app_id() {
        return Err(WebFrameworkError::invalid_credentials("Deploy application binding differs between tokens and principal"));
    }
    for (kind, claims) in [("auth", &auth), ("access", &access)] {
        if string(claims, "token_type")? != kind {
            return Err(WebFrameworkError::invalid_credentials("Dual-token channel and credential type differ"));
        }
        let _ = string(claims, "app_id")?.as_bytes();
        for key in ["tenant_id", "user_id", "app_id", "login_scope", "session_id"] {
            if string(claims, key)? != principal_value(&principal, key) {
                return Err(WebFrameworkError::invalid_credentials(format!("{kind} token conflicts on {key}")));
            }
        }
        if let Some(organization) = claims.get("organization_id").filter(|v| !v.is_null()) {
            if organization.as_str() != Some(principal.organization_scope().as_str()) {
                return Err(WebFrameworkError::invalid_credentials("Dual-token organization conflicts with the verified principal"));
            }
        }
        match claims.get("token_version") {
            Some(serde_json::Value::Number(value)) if value.as_i64().is_some() => {}
            _ => return Err(WebFrameworkError::invalid_credentials("Deploy credential token_version must be a number")),
        }
    }
    if !matches!(principal.verification, Some(WebCredentialVerification::AppJwt)) {
        return Err(WebFrameworkError::invalid_credentials("Resolver has not authenticated the pair"));
    }
    if let Some(validator) = validator {
        validator.validate_verified(&principal, raw_auth, raw_access).await?;
    }
    let reproved = resolver.resolve_dual_token(raw_auth, raw_access).await?;
    if reproved.verification != principal.verification {
        return Err(WebFrameworkError::invalid_credentials("Resolver proof disagrees with the authenticated pair"));
    }
    Ok(principal)
}

pub(crate) async fn resolve_verified_pair<R: crate::resolvers::WebRequestContextResolver>(
    resolver: &R, _: Option<&dyn DeployAppCredentialValidator>,
    raw_auth: &str,
    raw_access: &str,
) -> Result<WebRequestPrincipal, WebFrameworkError> {
    let principal = resolver.resolve_dual_token(raw_auth, raw_access).await?;
    let (tenant, app, session) = verified_pair_view(raw_auth, raw_access, &principal)?;
    if matches!(principal.verification, Some(WebCredentialVerification::AppJwt)) {
        return Ok(principal);
    }
    if raw_auth.to_ascii_lowercase().starts_with("bearer ") || raw_access.to_ascii_lowercase().starts_with("bearer ")
        || raw_auth.len() > 6112 || raw_access.len() > 6112 || raw_auth.len() + raw_access.len() > 16214
    { return Err(missing("bounded canonical JWT pair")); }
    Err(WebFrameworkError::dependency_unavailable("Authenticated dual-token credential binding is required"))
}

fn principal_value(p: &WebRequestPrincipal, key: &str) -> String {
    match key {
        "app_id" => p.app_id().to_owned(),
        "session_id" => p.session_id().unwrap_or_default().to_owned(),
        "tenant_id" => p.tenant_id().to_owned(),
        "user_id" => p.user_id().to_owned(),
        "organization_id" => p.organization_scope(),
        "login_scope" => p.tenancy.login_scope.as_str().to_owned(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt_fixtures::encode_unsigned_test_jwt;
    use crate::resolvers::WebRequestContextResolver;
    use serde_json::json;

    fn issuer_payload(kind: &str, app: &str) -> serde_json::Value {
        json!({"token_type":kind,"token_version":1,"tenant_id":"100001","user_id":"42","session_id":"sid",
            "app_id":app,"login_scope":"TENANT","organization_id":"0","iss":"issuer"})
    }
    fn issuer_pair(app: &str) -> (String, String) {
        (encode_unsigned_test_jwt(issuer_payload("auth", app)), encode_unsigned_test_jwt(issuer_payload("access", app)))
    }

    #[derive(Clone)]
    struct StubResolver;
    #[async_trait]
    impl WebRequestContextResolver for StubResolver {
        async fn resolve_api_key(&self, _: &str) -> Result<WebRequestPrincipal, WebFrameworkError> {
            Err(WebFrameworkError::invalid_credentials("not a key route"))
        }
        async fn resolve_dual_token(&self, _: &str, _: &str) -> Result<WebRequestPrincipal, WebFrameworkError> {
            Ok(mark_verified(WebRequestPrincipal::builder().tenant_id("100001").app_id("4150")
                .user_id("42").session_id(Some("sid".into())).build(), WebCredentialVerification::AppJwt))
        }
        async fn resolve_access_token(&self, _: &str) -> Result<WebRequestPrincipal, WebFrameworkError> {
            Err(WebFrameworkError::invalid_credentials("not a bootstrap route"))
        }
    }
    #[derive(Clone)]
    struct Reject;
    #[async_trait]
    impl DeployAppCredentialValidator for Reject {
        async fn validate_verified(&self, _: &WebRequestPrincipal, _: &str, _: &str) -> Result<(), WebFrameworkError> {
            Err(WebFrameworkError::invalid_credentials("company issuer has revoked the pair"))
        }
    }
    #[async_trait]
    impl DeployAppPolicy for Reject {
        async fn check(&self, _: &str, _: &str) -> Result<DeployApplication, DeployAppError> { unreachable!() }
    }

    #[test]
    fn trailing_bits_duplicate_claims_and_non_compact_claims_are_rejected() {
        assert!(crate::decode_jwt_observations("tenant_id=100001;user_id=42").is_err());
        let payload = String::from("eyJ0ZW5hbnRfaWQiOiJhIiwidGVuYW50X2lkIjoiYiJ9");
        let token = format!("e30.{payload}.c2ln");
        assert!(crate::decode_jwt_observations(&token).is_err());
        let token = encode_unsigned_test_jwt(json!({"app_id":"4150"}));
        let (header, payload, sig) = crate::jwt::codec::split_jwt_compact(&token).unwrap_or_default();
        // One non-zero trailing canonical part bit would decode to the same JSON.
        let last = payload.chars().last().unwrap_or('B');
        let payload = if last == 'A' { format!("{}B", &payload[..payload.len()-1]) } else { format!("{payload}A") };
        assert!(crate::decode_jwt_observations(&format!("{header}.{payload}.{sig}")).is_err());
        assert!(crate::decode_jwt_observations(&format!("{header}.{payload}.{sig}=")).is_err());
    }

    #[tokio::test]
    async fn signed_pair_checker_refuses_errors_partial_pairs_and_cross_app_or_claim_mix() {
        let resolver = ValidatingDeployResolver::new(StubResolver);
        let (auth, access) = issuer_pair("4150");
        let (_, wrong) = issuer_pair("4151");
        assert!(resolve_verified_pair(&resolver, Some(&Reject as &dyn DeployAppCredentialValidator), &auth, &access).await.is_err());
        let checked = resolver.resolve_dual_token(&auth, &access).await.unwrap();
        for (id, tenant_id, app_status) in [
            ("4151", checked.tenant_id(), "ACTIVE"),
            ("4150", "other", "ACTIVE"),
            ("4150", checked.tenant_id(), "PAUSED"),
            ("4150", checked.tenant_id(), "DRAFT"),
        ] {
            assert!(validate_application_strict(&checked, DeployApplication { id: id.into(), tenant_id: tenant_id.into(), app_status: app_status.into() }).is_err());
        }
        assert!(validate_application_strict(&checked, DeployApplication { id: "4150".into(), tenant_id: checked.tenant_id().into(), app_status: "ACTIVE".into() }).is_ok());
        assert!(resolve_verified_pair(&resolver, Some(&Reject as &dyn DeployAppCredentialValidator), &auth, &wrong).await.is_err());
    }
}
/// Independently composed admission capability. Authentication remains bound
/// to the project's selected resolver; this wrapper only stores a lifecycle
/// provider behind an Arc for shared use between framework components.
#[derive(Clone)]
pub struct LayeredDeployResolver<P> {
    admission: std::sync::Arc<P>,
}
impl<P> LayeredDeployResolver<P> {
    #[must_use]
    pub fn new(admission: P) -> Self {
        Self { admission: std::sync::Arc::new(admission) }
    }
}
#[async_trait]
impl<P: DeployAppPolicy> DeployAppPolicy for LayeredDeployResolver<P> {
    async fn check(&self, tenant_id: &str, app_id: &str) -> Result<DeployApplication, DeployAppError> {
        self.admission.check(tenant_id, app_id).await
    }
    async fn check_request(
        &self, principal: &WebRequestPrincipal, routes: Option<&crate::route_manifest::HttpRouteManifest>,
    ) -> Result<DeployApplication, DeployAppError> {
        self.admission.check_request(principal, routes).await
    }
    fn is_enabled(&self, app: &DeployApplication) -> bool { self.admission.is_enabled(app) }
}
