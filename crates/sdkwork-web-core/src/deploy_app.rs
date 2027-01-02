//! Application admission policy for authenticated requests. No IAM or Deploy storage dependency.

use crate::error::WebFrameworkError;
use crate::request_context::{
    WebApiSurface, WebAuthMode, WebCredentialVerification, WebRequestPrincipal,
};
use async_trait::async_trait;
use serde_json::Value;
use std::sync::{Arc, OnceLock};

/// Process-wide default deploy admission bundle installed by the IAM adapter
/// when an application has an authoritative database pool. Every API host that
/// does not install a custom admission policy receives this default through
/// `WebFrameworkBuilder::build`, so independent backend applications enforce
/// the same deploy application availability rules without per-application
/// cache/token-validation code.
#[derive(Clone)]
pub struct ProcessDeployAppAdmissionDefaults {
    pub policy: Arc<dyn DeployAppPolicy>,
    pub trusted_issuers: Vec<String>,
    pub credential_verifier: Arc<dyn DeployCredentialVerifier>,
}

static PROCESS_DEPLOY_APP_ADMISSION_DEFAULTS: OnceLock<ProcessDeployAppAdmissionDefaults> =
    OnceLock::new();

/// Install process-wide deploy admission defaults once per process.
pub fn install_process_deploy_admission_defaults(
    defaults: ProcessDeployAppAdmissionDefaults,
) -> Result<(), String> {
    PROCESS_DEPLOY_APP_ADMISSION_DEFAULTS
        .set(defaults)
        .map_err(|_| "process deploy admission defaults are already installed".to_owned())
}

/// Return the installed process-wide deploy admission defaults, if any.
#[must_use]
pub fn process_deploy_admission_defaults() -> Option<&'static ProcessDeployAppAdmissionDefaults> {
    PROCESS_DEPLOY_APP_ADMISSION_DEFAULTS.get()
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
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
    async fn check(
        &self,
        tenant_id: &str,
        app_id: &str,
    ) -> Result<DeployApplication, DeployAppError>;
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
    async fn check(
        &self,
        tenant_id: &str,
        app_id: &str,
    ) -> Result<DeployApplication, DeployAppError> {
        (**self).check(tenant_id, app_id).await
    }
    async fn check_request(
        &self,
        principal: &WebRequestPrincipal,
        routes: Option<&crate::route_manifest::HttpRouteManifest>,
    ) -> Result<DeployApplication, DeployAppError> {
        (**self).check_request(principal, routes).await
    }
    fn is_enabled(&self, app: &DeployApplication) -> bool {
        (**self).is_enabled(app)
    }
}

/// Optional resolver-level adapter, separate from the lifecycle/cache policy.
/// Implement it to validate verified claims from the owner service before
/// authorization and handler execution. Failure fails closed.
#[async_trait]
pub trait DeployAppCredentialValidator: Send + Sync {
    fn available(&self) -> bool {
        true
    }
    /// Authenticate both tokens first and pass the result into
    /// `validate_verified`. The convenience method is only a default for
    /// validators that hold the raw-token verification keys themselves.
    async fn validate_verified(
        &self,
        principal: &WebRequestPrincipal,
        raw_auth: &str,
        raw_access: &str,
    ) -> Result<(), WebFrameworkError> {
        let _ = (principal, raw_auth, raw_access);
        Err(WebFrameworkError::dependency_unavailable(
            "Deploy credential validator is not configured",
        ))
    }
}

/// Confirms the exact credential pair before recording the pipeline's
/// verification marker. A mere identity result from a generic resolver is
/// insufficient for the deploy admission contract.
#[async_trait]
pub trait DeployCredentialVerifier: Send + Sync {
    fn available(&self) -> bool {
        true
    }
    async fn verify_deploy_pair(
        &self,
        principal: &WebRequestPrincipal,
        raw_auth: &str,
        raw_access: &str,
    ) -> Result<(), WebFrameworkError>;

    /// Resolve and verify the exact pair here; never delegate to a request
    /// policy or to a second resolver when the framework has already
    /// authenticated this pair. Only a verifier that owns its signing keys
    /// or keyset lookup (rather than an arbitrary shell around a resolver)
    /// may return a principal from this operation.
    fn verifier_capability(&self) -> Option<Arc<dyn DeployVerificationCapability>> {
        None
    }
}
#[async_trait]
impl<T: DeployAppCredentialValidator + ?Sized> DeployAppCredentialValidator for std::sync::Arc<T> {
    fn available(&self) -> bool {
        (**self).available()
    }
    async fn validate_verified(
        &self,
        principal: &WebRequestPrincipal,
        raw_auth: &str,
        raw_access: &str,
    ) -> Result<(), WebFrameworkError> {
        (**self)
            .validate_verified(principal, raw_auth, raw_access)
            .await
    }
}

pub(crate) struct UnconfiguredDeployVerifier;
#[derive(Debug)]
pub struct PayloadOnlyProofUnavailable;
impl PayloadOnlyProofUnavailable {
    pub fn verify_dual_configuration(&self) -> WebFrameworkError {
        WebFrameworkError::invalid_credentials(
            "Deploy admission requires cryptographic signature verification",
        )
    }
}
#[async_trait]
impl DeployCredentialVerifier for PayloadOnlyProofUnavailable {
    fn available(&self) -> bool {
        false
    }
    async fn verify_deploy_pair(
        &self,
        _: &WebRequestPrincipal,
        _: &str,
        _: &str,
    ) -> Result<(), WebFrameworkError> {
        Err(WebFrameworkError::invalid_credentials(
            "Deploy admission requires cryptographic signature verification",
        ))
    }
}

#[async_trait]
impl DeployCredentialVerifier for UnconfiguredDeployVerifier {
    fn available(&self) -> bool {
        false
    }
    async fn verify_deploy_pair(
        &self,
        _: &WebRequestPrincipal,
        _: &str,
        _: &str,
    ) -> Result<(), WebFrameworkError> {
        Err(WebFrameworkError::dependency_unavailable(
            "Dual-token credential verifier is not configured",
        ))
    }
}

pub use crate::resolvers::{DeployVerificationCapability, ResolverVerificationCapability};
/// Type-erased use of the verifying contract in the pipeline's binding stage.
pub struct VerificationValidator(pub Arc<dyn DeployVerificationCapability>);
#[async_trait]
impl DeployAppCredentialValidator for VerificationValidator {
    fn available(&self) -> bool {
        true
    }
    async fn validate_verified(
        &self,
        principal: &WebRequestPrincipal,
        raw_auth: &str,
        raw_access: &str,
    ) -> Result<(), WebFrameworkError> {
        let verified = self
            .0
            .resolve_authenticated_pair(raw_auth, raw_access)
            .await?;
        if verified.verification.is_none()
            || verified.tenancy != principal.tenancy
            || verified.app != principal.app
            || verified.subject.user_id != principal.subject.user_id
            || verified.subject.subject_type != principal.subject.subject_type
            || verified.auth != principal.auth
        {
            return Err(WebFrameworkError::invalid_credentials(
                "The independently authenticated credential does not match this request",
            ));
        }
        Ok(())
    }
}

/// Authentication seal implemented by a concrete verifying resolver, never by
/// an arbitrary policy wrapper or inferred from a parsed payload.
#[async_trait]
pub trait DeployVerifier: DeployVerificationCapability + Clone + 'static {}

pub struct ValidatingDeployResolver<R> {
    resolver: R,
}

#[async_trait]
impl<T: DeployCredentialVerifier + ?Sized> DeployCredentialVerifier for std::sync::Arc<T> {
    fn available(&self) -> bool {
        (**self).available()
    }
    async fn verify_deploy_pair(
        &self,
        principal: &WebRequestPrincipal,
        raw_auth: &str,
        raw_access: &str,
    ) -> Result<(), WebFrameworkError> {
        (**self)
            .verify_deploy_pair(principal, raw_auth, raw_access)
            .await
    }
    fn verifier_capability(&self) -> Option<Arc<dyn DeployVerificationCapability>> {
        (**self).verifier_capability()
    }
}

#[async_trait]
impl<R: crate::resolvers::WebRequestContextResolver + 'static> DeployCredentialVerifier
    for ValidatingDeployResolver<R>
{
    async fn verify_deploy_pair(
        &self,
        _: &WebRequestPrincipal,
        _: &str,
        _: &str,
    ) -> Result<(), WebFrameworkError> {
        Err(WebFrameworkError::dependency_unavailable(
            "A resolver wrapper cannot attest a deploy signature; install the IAM credential verifier",
        ))
    }
}

impl<R: Clone> Clone for ValidatingDeployResolver<R> {
    fn clone(&self) -> Self {
        Self {
            resolver: self.resolver.clone(),
        }
    }
}
impl<R> ValidatingDeployResolver<R> {
    #[must_use]
    pub fn into_inner(self) -> R {
        self.resolver
    }
}

impl<R> ValidatingDeployResolver<R> {
    pub fn with_shared(resolver: R) -> Self {
        Self { resolver }
    }
    pub fn new(resolver: R) -> Self {
        Self { resolver }
    }
}

fn exact_pair<'a>(
    auth: &'a std::collections::BTreeMap<String, Value>,
    access: &'a std::collections::BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, WebFrameworkError> {
    let value = auth
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty() && *v == v.trim());
    if value.is_none() || access.get(key) != auth.get(key) {
        return Err(WebFrameworkError::invalid_credentials(format!(
            "dual tokens disagree or omit {key}"
        )));
    }
    Ok(value.unwrap_or_default())
}

fn verified_pair_view(
    raw_auth: &str,
    raw_access: &str,
    primary: &WebRequestPrincipal,
) -> Result<(String, String, String), WebFrameworkError> {
    let auth = crate::decode_jwt_observations(raw_auth)
        .map_err(|_| WebFrameworkError::invalid_credentials("Invalid auth JWT"))?;
    let access = crate::decode_jwt_observations(raw_access)
        .map_err(|_| WebFrameworkError::invalid_credentials("Invalid access JWT"))?;
    if auth.get("token_type").and_then(Value::as_str) != Some("auth")
        || access.get("token_type").and_then(Value::as_str) != Some("access")
    {
        return Err(WebFrameworkError::invalid_credentials(
            "A dual pair requires auth and access token types",
        ));
    }
    fn text<'a>(
        claims: &'a std::collections::BTreeMap<String, Value>,
        key: &str,
    ) -> Result<&'a str, WebFrameworkError> {
        claims
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && *value == value.trim())
            .ok_or_else(|| {
                WebFrameworkError::invalid_credentials(format!(
                    "Dual tokens require an exact {key}"
                ))
            })
    }
    for key in [
        "tenant_id",
        "user_id",
        "app_id",
        "session_id",
        "login_scope",
    ] {
        let auth_value = text(&auth, key)?;
        let access_value = text(&access, key)?;
        let expected = principal_value(primary, key);
        if auth_value != access_value || auth_value != expected {
            return Err(WebFrameworkError::invalid_credentials(format!(
                "{key} differs between token pair and verified principal"
            )));
        }
    }
    let organization = primary.organization_scope();
    for (kind, claims) in [("auth", &auth), ("access", &access)] {
        match claims.get("organization_id") {
            None | Some(Value::Null) if organization == "0" => {}
            Some(Value::String(value)) if *value == organization => {}
            _ => {
                return Err(WebFrameworkError::invalid_credentials(format!(
                    "{kind} organization scope differs from verified principal"
                )))
            }
        }
        match claims.get("token_version") {
            Some(Value::Number(number)) if number.as_i64() == Some(1) => {}
            _ => {
                return Err(WebFrameworkError::invalid_credentials(
                    "Dual tokens require token_version 1",
                ))
            }
        }
    }
    match primary.tenancy.login_scope {
        crate::request_context::WebLoginScope::Tenant if organization != "0" => {
            return Err(WebFrameworkError::invalid_credentials(
                "Tenant login cannot use an organization scope",
            ))
        }
        crate::request_context::WebLoginScope::Organization if organization == "0" => {
            return Err(WebFrameworkError::invalid_credentials(
                "Organization login requires an organization scope",
            ))
        }
        _ => {}
    }
    for claims in [&auth, &access] {
        if !matches!(claims.get("token_version"), Some(Value::Number(n)) if n.as_i64().is_some()) {
            return Err(WebFrameworkError::invalid_credentials(
                "The token version must be numeric",
            ));
        }
    }
    let tenant = exact_pair(&auth, &access, "tenant_id")?;
    let app = exact_pair(&auth, &access, "app_id")?;
    let session = exact_pair(&auth, &access, "session_id")?;
    if tenant != primary.tenant_id()
        || app != primary.app_id()
        || primary.session_id() != Some(session)
    {
        return Err(WebFrameworkError::invalid_credentials(
            "Both tokens must bind the verified tenant, app, and session",
        ));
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
    fn uses_verified_signatures(&self) -> bool {
        self.resolver.uses_verified_signatures()
            && self.resolver.resolver_production_profile()
                != crate::resolvers::ResolverProductionProfile::Unspecified
    }
    fn uses_custom_dual_token_credentials(&self) -> bool {
        self.resolver.uses_custom_dual_token_credentials()
    }
    fn uses_default_api_key_lookup(&self) -> bool {
        self.resolver.uses_default_api_key_lookup()
    }
    fn uses_default_oauth_token_lookup(&self) -> bool {
        self.resolver.uses_default_oauth_token_lookup()
    }
    async fn resolve_api_key(&self, raw: &str) -> Result<WebRequestPrincipal, WebFrameworkError> {
        self.resolver.resolve_api_key(raw).await
    }
    async fn resolve_access_token(
        &self,
        raw: &str,
    ) -> Result<WebRequestPrincipal, WebFrameworkError> {
        self.resolver.resolve_access_token(raw).await
    }
    async fn resolve_oauth_bearer(
        &self,
        raw: &str,
    ) -> Result<WebRequestPrincipal, WebFrameworkError> {
        self.resolver.resolve_oauth_bearer(raw).await
    }
    async fn resolve_bearer_auth_token(
        &self,
        raw: &str,
    ) -> Result<WebRequestPrincipal, WebFrameworkError> {
        self.resolver.resolve_bearer_auth_token(raw).await
    }
    async fn resolve_compatibility(
        &self,
        id: &str,
        credentials: &[crate::resolvers::CompatibilityCredential],
    ) -> Result<WebRequestPrincipal, WebFrameworkError> {
        self.resolver.resolve_compatibility(id, credentials).await
    }
    async fn resolve_dual_token(
        &self,
        raw_auth: &str,
        raw_access: &str,
    ) -> Result<WebRequestPrincipal, WebFrameworkError> {
        let primary = self
            .resolver
            .resolve_dual_token(raw_auth, raw_access)
            .await?;
        if raw_auth.to_ascii_lowercase().starts_with("bearer ")
            || raw_access.to_ascii_lowercase().starts_with("bearer ")
            || raw_auth.len() > 6112
            || raw_access.len() > 6112
            || raw_auth.len() + raw_access.len() > 16214
        {
            return Err(WebFrameworkError::invalid_credentials(
                "The dual-token wire shape or header budget is invalid",
            ));
        }
        if !matches!(
            primary.verification,
            Some(WebCredentialVerification::AppJwt)
        ) {
            return Err(WebFrameworkError::invalid_credentials(
                "The primary resolver must verify both signed tokens",
            ));
        }
        Ok(primary)
    }
}

impl<P> Clone for WebDeployAppPolicy<P>
where
    P: Clone,
{
    fn clone(&self) -> Self {
        Self {
            policy: self.policy.clone(),
            trusted_issuers: self.trusted_issuers.clone(),
        }
    }
}
#[derive(Debug)]
pub struct WebDeployAppPolicy<P> {
    #[doc(hidden)]
    pub policy: P,
    trusted_issuers: Vec<String>,
}

impl<P: DeployAppPolicy> WebDeployAppPolicy<P> {
    pub fn new(policy: P, trusted_issuers: Vec<String>) -> Self {
        Self {
            policy,
            trusted_issuers,
        }
    }

    pub async fn authorize(
        &self,
        principal: &WebRequestPrincipal,
    ) -> Result<(), WebFrameworkError> {
        // The installed credential verifier and request proof establish the
        // principal; transport-layer parsing is not itself a verification proof.
        let application = self
            .policy
            .check(principal.tenant_id(), principal.app_id())
            .await
            .map_err(availability_error)?;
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
    chain.with_interceptor(DeployAppInterceptor {
        policy,
        stage: crate::api_chain::WebCallStage::Authorization,
    })
}
pub fn with_deploy_app_admission_for<P, R>(
    chain: crate::api_chain::WebCallInterceptorChain<R>,
    policy: WebDeployAppPolicy<P>,
    _: R,
) -> crate::api_chain::WebCallInterceptorChain<R>
where
    P: DeployAppPolicy,
    R: crate::resolvers::WebRequestContextResolver,
{
    chain.with_interceptor(DeployVerifiedGate {
        policy,
        stage: crate::api_chain::WebCallStage::Authorization,
        verifier: None,
    })
}
struct DeployVerifiedGate<P> {
    policy: WebDeployAppPolicy<P>,
    stage: crate::api_chain::WebCallStage,
    verifier: Option<Arc<dyn DeployCredentialVerifier>>,
}
#[async_trait]
impl<P, R> crate::api_chain::WebCallInterceptor<R> for DeployVerifiedGate<P>
where
    P: DeployAppPolicy,
    R: crate::resolvers::WebRequestContextResolver,
{
    fn name(&self) -> &'static str {
        "deploy_app_admission"
    }
    fn stage(&self) -> crate::api_chain::WebCallStage {
        self.stage.clone()
    }
    fn bind_credential_verifier(&mut self, verifier: Arc<dyn DeployCredentialVerifier>) {
        self.verifier = Some(verifier);
    }
    async fn before(
        &self,
        state: &mut crate::api_chain::WebCallState,
        _: &mut axum::extract::Request,
        runtime: &crate::api_chain::WebCallRuntime<R>,
    ) -> Result<(), WebFrameworkError> {
        if state.cors_preflight || state.public_path {
            return Ok(());
        }
        // Public, bootstrap-body, and refresh-token profiles carry no
        // deploy-app credential of their own; their declared auth pipeline
        // already governs admission.
        if matches!(
            state.route_auth,
            Some(
                sdkwork_web_contract::RouteAuth::Public
                    | sdkwork_web_contract::RouteAuth::BootstrapBody
                    | sdkwork_web_contract::RouteAuth::RefreshToken
            )
        ) {
            return Ok(());
        }
        let application_surface = matches!(
            state.api_surface,
            WebApiSurface::AppApi | WebApiSurface::BackendApi | WebApiSurface::GatewayApi
        );
        // Non-application surfaces (machine open-api keys/OAuth, internal
        // ingress) are not application sessions. A dual-token branch selected
        // on such a route is still enforced below.
        if !application_surface && state.auth_mode != WebAuthMode::DualToken {
            return Ok(());
        }
        // Optional-credential routes accept anonymous callers; only an
        // actually authenticated optional request carries an app session to
        // admit.
        if state.route_auth == Some(sdkwork_web_contract::RouteAuth::DualTokenOrAnonymous)
            && state.principal.is_none()
        {
            return Ok(());
        }
        // Pre-session credential-entry routes carry only their bootstrap
        // Access-Token; they never present an auth_token. Validate that single
        // token's deploy app binding and the application lifecycle.
        if state.route_auth == Some(sdkwork_web_contract::RouteAuth::CredentialEntryBootstrap)
            || state.auth_mode == WebAuthMode::CredentialEntryBootstrap
        {
            if state.auth_mode != WebAuthMode::CredentialEntryBootstrap {
                return Err(WebFrameworkError::invalid_credentials(
                    "Credential-entry admission requires a bootstrap credential context",
                ));
            }
            let principal = state
                .principal
                .as_ref()
                .ok_or_else(|| missing("principal"))?;
            self.policy
                .verify_bootstrap_access(&state.credentials, principal)?;
            return self
                .policy
                .authorize_checked(principal, runtime.route_manifest.as_ref())
                .await;
        }
        if state.principal.is_none() {
            return Err(WebFrameworkError::invalid_credentials(
                "Deploy admission requires an authenticated dual-token pair",
            ));
        }
        if runtime.credential_verifier.verifier_capability().is_none()
            && self
                .verifier
                .as_ref()
                .is_none_or(|verifier| verifier.verifier_capability().is_none())
        {
            return Err(missing("installed cryptographic verifier"));
        }
        let principal = state
            .principal
            .as_ref()
            .ok_or_else(|| missing("principal"))?;
        let raw_auth = state
            .credentials
            .auth_token
            .as_deref()
            .ok_or_else(|| missing("auth_token"))?;
        let raw_access = state
            .credentials
            .access_token
            .as_deref()
            .ok_or_else(|| missing("access_token"))?;
        if state.auth_mode != WebAuthMode::DualToken
            || state.verified_credential_digest != Some(credential_digest(raw_auth, raw_access))
            || !matches!(
                principal.verification,
                Some(WebCredentialVerification::AppJwt)
            )
        {
            return Err(WebFrameworkError::invalid_credentials(
                "A verified, exact dual-token pair is required for Deploy admission",
            ));
        }
        verify_pair_identity(raw_auth, raw_access, principal)?;
        self.policy
            .verify_checked_pair(principal.verification, &state.credentials, principal)?;
        if state.public_path {
            return Ok(());
        }
        let app = self
            .policy
            .policy
            .check_request(principal, runtime.route_manifest.as_ref())
            .await
            .map_err(availability_error)?;
        validate_application(principal, app, &self.policy.policy)
    }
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
    fn name(&self) -> &'static str {
        "deploy_app_admission"
    }
    fn stage(&self) -> crate::api_chain::WebCallStage {
        self.stage.clone()
    }

    async fn before(
        &self,
        state: &mut crate::api_chain::WebCallState,
        _request: &mut axum::extract::Request,
        runtime: &crate::api_chain::WebCallRuntime<R>,
    ) -> Result<(), WebFrameworkError> {
        if !state.public_path
            && !state.cors_preflight
            && matches!(
                state.api_surface,
                WebApiSurface::AppApi
                    | WebApiSurface::BackendApi
                    | WebApiSurface::GatewayApi
                    | WebApiSurface::OpenApi
            )
        {
            if matches!(
                state.route_auth,
                Some(
                    sdkwork_web_contract::RouteAuth::Public
                        | sdkwork_web_contract::RouteAuth::BootstrapBody
                        | sdkwork_web_contract::RouteAuth::RefreshToken
                )
            ) {
                return Ok(());
            }
            let application_surface = matches!(
                state.api_surface,
                WebApiSurface::AppApi | WebApiSurface::BackendApi | WebApiSurface::GatewayApi
            );
            // Machine open-api credentials (API key / OAuth), host-defined
            // non-IAM dual credentials, and internal ingress are not SDKWork
            // application sessions. Only an IAM dual-token branch selected on
            // such a route is enforced below.
            if !application_surface
                && (state.auth_mode != WebAuthMode::DualToken
                    || runtime.resolver.uses_custom_dual_token_credentials())
            {
                return Ok(());
            }
            if state.route_auth == Some(sdkwork_web_contract::RouteAuth::DualTokenOrAnonymous)
                && state.principal.is_none()
            {
                return Ok(());
            }
            if state.route_auth == Some(sdkwork_web_contract::RouteAuth::CredentialEntryBootstrap)
                || state.auth_mode == WebAuthMode::CredentialEntryBootstrap
            {
                if state.auth_mode != WebAuthMode::CredentialEntryBootstrap {
                    return Err(WebFrameworkError::invalid_credentials(
                        "Credential-entry admission requires a bootstrap credential context",
                    ));
                }
                let checked = state
                    .principal
                    .as_ref()
                    .ok_or_else(|| missing("principal"))?;
                self.policy
                    .verify_bootstrap_access(&state.credentials, checked)?;
                return self
                    .policy
                    .authorize_checked(checked, runtime.route_manifest.as_ref())
                    .await;
            }
            if state.credentials_present() && state.route_auth.is_none() {
                return Err(WebFrameworkError::invalid_credentials(
                    "Credential mode is not declared for this operation",
                ));
            }
            match state.auth_mode {
                _ => {
                    let checked = state
                        .principal
                        .as_ref()
                        .ok_or_else(|| missing("principal"))?;
                    self.policy.verify_checked_pair(
                        checked.verification,
                        &state.credentials,
                        checked,
                    )?;
                    verified_context(state)?;
                    let app = self
                        .policy
                        .policy
                        .check_request(checked, runtime.route_manifest.as_ref())
                        .await
                        .map_err(availability_error)?;
                    validate_application(checked, app, &self.policy.policy)
                }
            }
        } else {
            Ok(())
        }
    }
}

fn availability_error(error: DeployAppError) -> WebFrameworkError {
    match error {
        DeployAppError::NotFound => {
            WebFrameworkError::forbidden("Deploy application is not available")
                .with_reason("deploy-app-unavailable")
        }
        DeployAppError::Unavailable(_) => {
            WebFrameworkError::dependency_unavailable("Deploy application status is unavailable")
                .with_reason("deploy-app-status-unavailable")
        }
    }
}

fn verified_context(
    state: &crate::api_chain::WebCallState,
) -> Result<&WebRequestPrincipal, WebFrameworkError> {
    let principal = state
        .principal
        .as_ref()
        .ok_or_else(|| missing("principal"))?;
    let raw_auth = state
        .credentials
        .auth_token
        .as_deref()
        .ok_or_else(|| missing("auth_token"))?;
    let raw_access = state
        .credentials
        .access_token
        .as_deref()
        .ok_or_else(|| missing("access_token"))?;
    verified_pair_view(raw_auth, raw_access, principal)?;
    if state.verified_credential_digest != Some(credential_digest(raw_auth, raw_access)) {
        return Err(WebFrameworkError::invalid_credentials(
            "Dual-token credentials have not been verified",
        ));
    }
    Ok(principal)
}

pub(crate) fn verify_context_credentials(
    state: &crate::api_chain::WebCallState,
) -> Result<(), WebFrameworkError> {
    verified_context(state).map(|_| ())
}

fn credential_digest(raw_auth: &str, raw_access: &str) -> [u8; 32] {
    use sha2::Digest as _;
    let mut digest = sha2::Sha256::new();
    digest.update((raw_auth.len() as u64).to_be_bytes());
    digest.update(raw_auth.as_bytes());
    digest.update(raw_access.as_bytes());
    digest.finalize().into()
}

pub(crate) fn record_verified_credentials(
    state: &mut crate::api_chain::WebCallState,
    raw_auth: &str,
    raw_access: &str,
) {
    state.verified_credential_digest = if raw_auth.is_empty() || raw_access.is_empty() {
        None
    } else {
        Some(credential_digest(raw_auth, raw_access))
    };
}

fn validate_application_strict(
    principal: &WebRequestPrincipal,
    app: DeployApplication,
) -> Result<(), WebFrameworkError> {
    if app.id != principal.app_id() || app.tenant_id != principal.tenant_id() {
        return Err(WebFrameworkError::forbidden(
            "Deploy application binding does not match this credential",
        )
        .with_reason("deploy-app-binding-mismatch"));
    }
    if app.app_status != "ACTIVE" {
        return Err(
            WebFrameworkError::forbidden("Deploy application is not active")
                .with_reason("deploy-app-inactive"),
        );
    }
    Ok(())
}

fn validate_application<P: DeployAppPolicy>(
    principal: &WebRequestPrincipal,
    app: DeployApplication,
    policy: &P,
) -> Result<(), WebFrameworkError> {
    validate_application_strict(principal, app.clone())?;
    if !policy.is_enabled(&app) {
        return Err(
            WebFrameworkError::forbidden("Deploy application is not active")
                .with_reason("deploy-app-inactive"),
        );
    }
    Ok(())
}

pub(crate) fn missing(name: &str) -> WebFrameworkError {
    WebFrameworkError::missing_credentials(format!(
        "A complete verified credential is required; missing {name}"
    ))
}

impl<P: DeployAppPolicy> WebDeployAppPolicy<P> {
    pub(crate) fn verify_checked_pair(
        &self,
        proof: Option<crate::request_context::WebCredentialVerification>,
        state: &crate::api_chain::WebCallCredentials,
        principal: &WebRequestPrincipal,
    ) -> Result<(), WebFrameworkError> {
        let raw_auth = state
            .auth_token
            .as_deref()
            .ok_or_else(|| missing("auth_token"))?;
        let raw_access = state
            .access_token
            .as_deref()
            .ok_or_else(|| missing("access_token"))?;
        if !matches!(
            proof,
            Some(crate::request_context::WebCredentialVerification::AppJwt)
        ) {
            return Err(WebFrameworkError::invalid_credentials(
                "Deploy admission requires an IAM-verified application session",
            ));
        }
        if !matches!(
            principal.verification,
            Some(WebCredentialVerification::AppJwt)
        ) {
            return Err(WebFrameworkError::invalid_credentials(
                "Deploy admission requires an authenticated application session",
            ));
        }
        if state.api_key.is_some()
            || state.ingress_token.is_some()
            || state.agent_token.is_some()
            || state.oauth_bearer.is_some()
        {
            return Err(missing("unmixed credentials"));
        }
        let check = |raw, kind, principal_app: Option<&str>| {
            let claims = crate::decode_jwt_observations(raw).map_err(|_| missing(kind))?;
            let get = |key: &str| {
                claims
                    .get(key)
                    .and_then(serde_json::Value::as_str)
                    .filter(|value| !value.is_empty() && *value == value.trim())
            };
            let app = get("app_id")
                .ok_or_else(|| {
                    WebFrameworkError::invalid_credentials("Deploy credential is missing app_id")
                })
                .map_err(|e| e.with_reason("deploy-app-anchor-missing"))?;
            if get("token_type") != Some(kind) {
                return Err(WebFrameworkError::invalid_credentials(
                    "Token type is incorrect for its credential channel",
                )
                .with_reason("deploy-app-token-type-mismatch"));
            }
            let version_ok = matches!(claims.get("token_version"), Some(serde_json::Value::Number(value)) if value.as_i64() == Some(1));
            if !version_ok {
                return Err(WebFrameworkError::invalid_credentials(
                    "Deploy credential has an invalid token_version",
                )
                .with_reason("deploy-app-token-version-invalid"));
            }
            if claims
                .get("iss")
                .and_then(serde_json::Value::as_str)
                .is_none_or(|issuer| !self.trusted_issuers.iter().any(|allowed| allowed == issuer))
            {
                return Err(WebFrameworkError::invalid_credentials(
                    "Deploy credential issuer is not allowed",
                )
                .with_reason("deploy-app-issuer-mismatch"));
            }
            let audience = get("aud").ok_or_else(|| {
                WebFrameworkError::invalid_credentials("Deploy credential audience is missing")
                    .with_reason("deploy-app-audience-missing")
            })?;
            if audience != app {
                return Err(WebFrameworkError::invalid_credentials(
                    "Deploy credential audience differs from app_id",
                )
                .with_reason("deploy-app-audience-mismatch"));
            }
            match claims.get("organization_id") {
                None | Some(Value::Null) if principal.organization_scope() == "0" => {}
                Some(Value::String(organization))
                    if organization == &principal.organization_scope() => {}
                _ => return Err(WebFrameworkError::invalid_credentials(
                    "Deploy credential organization scope conflicts with the verified principal",
                )
                .with_reason("deploy-app-claim-mismatch")),
            }
            for key in [
                "tenant_id",
                "user_id",
                "app_id",
                "session_id",
                "login_scope",
            ] {
                let claim = get(key).ok_or_else(|| {
                    WebFrameworkError::invalid_credentials(format!(
                        "Deploy credential is missing {key}"
                    ))
                })?;
                if key == "organization_id" && claim == "0" && principal.organization_scope() == "0"
                {
                    continue;
                }
                // Overlapping identity claims must agree with the authenticated principal.
                if claim != principal_value(principal, key) {
                    return Err(WebFrameworkError::invalid_credentials(format!(
                        "{kind} token {key} conflicts with the verified principal"
                    ))
                    .with_reason("deploy-app-claim-mismatch"));
                }
            }
            if principal_app.is_some_and(|id| id != app) {
                return Err(WebFrameworkError::invalid_credentials(
                    "Auth and access tokens name different deploy applications",
                )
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

    /// Validate the single Access-Token credential of a
    /// `credential-entry-bootstrap` route. Such a route never presents an
    /// `auth_token`; its resolver has already authenticated the bootstrap
    /// access credential (public application token or session access token).
    /// Verify the token's deploy app anchor matches the resolved principal and
    /// audience, then let the caller check lifecycle state.
    pub(crate) fn verify_bootstrap_access(
        &self,
        credentials: &crate::api_chain::WebCallCredentials,
        principal: &WebRequestPrincipal,
    ) -> Result<(), WebFrameworkError> {
        let raw_access = credentials
            .access_token
            .as_deref()
            .ok_or_else(|| missing("access_token"))?;
        if credentials.auth_token.is_some()
            || credentials.api_key.is_some()
            || credentials.ingress_token.is_some()
            || credentials.agent_token.is_some()
            || credentials.oauth_bearer.is_some()
        {
            return Err(missing("unmixed credentials"));
        }
        let claims =
            crate::decode_jwt_observations(raw_access).map_err(|_| missing("access JWT"))?;
        let get = |key: &str| {
            claims
                .get(key)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty() && *value == value.trim())
        };
        let app = get("app_id").ok_or_else(|| {
            WebFrameworkError::invalid_credentials("Deploy credential is missing app_id")
                .with_reason("deploy-app-anchor-missing")
        })?;
        if get("token_type") != Some("access") {
            return Err(WebFrameworkError::invalid_credentials(
                "Token type is incorrect for its credential channel",
            )
            .with_reason("deploy-app-token-type-mismatch"));
        }
        let version_ok = matches!(
            claims.get("token_version"),
            Some(Value::Number(value)) if value.as_i64() == Some(1)
        );
        if !version_ok {
            return Err(WebFrameworkError::invalid_credentials(
                "Deploy credential has an invalid token_version",
            )
            .with_reason("deploy-app-token-version-invalid"));
        }
        let public_application = get("token_class") == Some("application");
        if !public_application
            && claims
                .get("iss")
                .and_then(Value::as_str)
                .is_none_or(|issuer| !self.trusted_issuers.iter().any(|allowed| allowed == issuer))
        {
            return Err(WebFrameworkError::invalid_credentials(
                "Deploy credential issuer is not allowed",
            )
            .with_reason("deploy-app-issuer-mismatch"));
        }
        let audience = match get("aud") {
            Some(audience) => Some(audience),
            // The public application access-token parser defaults an omitted
            // audience to app_id; mirror that leniency only for that class.
            None if public_application => None,
            None => {
                return Err(WebFrameworkError::invalid_credentials(
                    "Deploy credential audience is missing",
                )
                .with_reason("deploy-app-audience-missing"))
            }
        };
        if audience.is_some_and(|audience| audience != app) || app != principal.app_id() {
            return Err(WebFrameworkError::invalid_credentials(
                "Deploy credential app anchor conflicts with the verified principal",
            )
            .with_reason("deploy-app-audience-mismatch"));
        }
        for key in ["tenant_id", "app_id"] {
            let claim = get(key).ok_or_else(|| {
                WebFrameworkError::invalid_credentials(format!(
                    "Deploy credential is missing {key}"
                ))
            })?;
            if claim != principal_value(principal, key) {
                return Err(WebFrameworkError::invalid_credentials(format!(
                    "access token {key} conflicts with the verified principal"
                ))
                .with_reason("deploy-app-claim-mismatch"));
            }
        }
        if let Some(claim) = get("login_scope") {
            if claim != principal_value(principal, "login_scope") {
                return Err(WebFrameworkError::invalid_credentials(
                    "access token login_scope conflicts with the verified principal",
                )
                .with_reason("deploy-app-claim-mismatch"));
            }
        } else if !public_application {
            return Err(WebFrameworkError::invalid_credentials(
                "Deploy credential is missing login_scope",
            )
            .with_reason("deploy-app-claim-mismatch"));
        }
        match claims.get("organization_id") {
            None | Some(Value::Null) if principal.organization_scope() == "0" => {}
            Some(Value::String(claim)) if claim == &principal.organization_scope() => {}
            _ => {
                return Err(WebFrameworkError::invalid_credentials(
                    "access token organization_id conflicts with the verified principal",
                )
                .with_reason("deploy-app-claim-mismatch"))
            }
        }
        if let Some(session) = get("session_id") {
            if principal.session_id() != Some(session) {
                return Err(WebFrameworkError::invalid_credentials(
                    "access token session_id conflicts with the verified principal",
                )
                .with_reason("deploy-app-claim-mismatch"));
            }
        } else if !public_application {
            return Err(WebFrameworkError::invalid_credentials(
                "Deploy credential is missing session_id",
            )
            .with_reason("deploy-app-claim-mismatch"));
        }
        if !public_application {
            let user = get("user_id").ok_or_else(|| {
                WebFrameworkError::invalid_credentials("Deploy credential is missing user_id")
            })?;
            if user != principal.user_id() {
                return Err(WebFrameworkError::invalid_credentials(
                    "access token user_id conflicts with the verified principal",
                )
                .with_reason("deploy-app-claim-mismatch"));
            }
        }
        Ok(())
    }

    /// Resolve and validate the deploy application lifecycle for an already
    /// verified principal.
    pub(crate) async fn authorize_checked(
        &self,
        principal: &WebRequestPrincipal,
        routes: Option<&crate::route_manifest::HttpRouteManifest>,
    ) -> Result<(), WebFrameworkError> {
        let app = self
            .policy
            .check_request(principal, routes)
            .await
            .map_err(availability_error)?;
        validate_application(principal, app, &self.policy)
    }
}

pub(crate) fn mark_verified(
    mut principal: WebRequestPrincipal,
    proof: WebCredentialVerification,
) -> WebRequestPrincipal {
    principal.verification = Some(proof);
    principal
}

/// The verifying token parser has validated each signature. Cross-check the
/// exact claims and the resolver's current claim policy synchronously, without
/// wrapping the resolver back through another async interceptor-stage future.
pub(crate) fn verify_checked_pair_with_policy(
    policy: &crate::jwt_claims::JwtProductionClaimPolicy,
    raw_auth: &str,
    raw_access: &str,
    principal: &WebRequestPrincipal,
) -> Result<(), WebFrameworkError> {
    let (tenant, app, session) = verified_pair_view(raw_auth, raw_access, principal)?;
    if tenant != principal.tenant_id()
        || app != principal.app_id()
        || principal.session_id() != Some(session.as_str())
        || !matches!(
            principal.verification,
            Some(WebCredentialVerification::AppJwt)
        )
    {
        return Err(WebFrameworkError::invalid_credentials(
            "Dual-token principal is not a verified session for this application",
        ));
    }
    let claims = crate::decode_jwt_observations(raw_auth).map_err(|_| missing("auth JWT"))?;
    let access = crate::decode_jwt_observations(raw_access).map_err(|_| missing("access JWT"))?;
    let claims = crate::decode_jwt_observations(raw_auth).map_err(|_| missing("auth JWT"))?;
    let access = crate::decode_jwt_observations(raw_access).map_err(|_| missing("access JWT"))?;
    let issuer = claims
        .get("iss")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if (!policy.expected_issuers.is_empty() && !policy.expected_issuers.iter().any(|i| i == issuer))
        || (!policy.expected_audiences.is_empty()
            && !policy.expected_audiences.iter().any(|i| i == &app))
    {
        return Err(WebFrameworkError::invalid_credentials(
            "Dual-token claims require a matching issuer and audience",
        ));
    }
    for (view, kind) in [(&claims, "auth"), (&access, "access")] {
        if view.get("token_type").and_then(Value::as_str) != Some(kind)
            || !matches!(view.get("token_version"), Some(Value::Number(v)) if v.as_u64() == Some(1))
            || view.get("iss").and_then(Value::as_str) != Some(issuer)
            || view.get("aud").and_then(Value::as_str) != Some(app.as_str())
        {
            return Err(WebFrameworkError::invalid_credentials(
                "Deploy credential version, type, issuer or audience is not allowed",
            ));
        }
        if policy.require_exp && (kind == "auth" || view.get("exp").is_some()) {
            let exp = view
                .get("exp")
                .and_then(Value::as_u64)
                .filter(|v| *v > 0)
                .ok_or_else(|| {
                    WebFrameworkError::invalid_credentials(
                        "Deploy credential requires a finite expiry",
                    )
                })?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| WebFrameworkError::invalid_credentials("Clock unavailable"))?
                .as_secs();
            if exp <= now.saturating_add(policy.clock_skew_secs) {
                return Err(WebFrameworkError::invalid_credentials(
                    "Deploy credential expired",
                ));
            }
        }
    }
    Ok(())
}
pub(crate) fn check_dual_pair_now<R: crate::resolvers::WebRequestContextResolver>(
    _: &R,
    policy: &crate::jwt_claims::JwtProductionClaimPolicy,
    raw_auth: &str,
    raw_access: &str,
    principal: WebRequestPrincipal,
    validator: Option<&dyn DeployAppCredentialValidator>,
) -> Result<WebRequestPrincipal, WebFrameworkError> {
    let (tenant, app, session) = verified_pair_view(raw_auth, raw_access, &principal)?;
    if tenant != principal.tenant_id()
        || app != principal.app_id()
        || principal.session_id() != Some(session.as_str())
        || !matches!(
            principal.verification,
            Some(WebCredentialVerification::AppJwt)
        )
    {
        return Err(WebFrameworkError::invalid_credentials(
            "Dual-token principal is not a verified session for this application",
        ));
    }
    let claims = crate::decode_jwt_observations(raw_auth).map_err(|_| missing("auth JWT"))?;
    let access = crate::decode_jwt_observations(raw_access).map_err(|_| missing("access JWT"))?;
    let issuer = claims
        .get("iss")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if (!policy.expected_issuers.is_empty() && !policy.expected_issuers.iter().any(|i| i == issuer))
        || (!policy.expected_audiences.is_empty()
            && !policy.expected_audiences.iter().any(|i| i == &app))
    {
        return Err(WebFrameworkError::invalid_credentials(
            "Dual-token claims require a matching issuer and audience",
        ));
    }
    for (view, kind) in [(&claims, "auth"), (&access, "access")] {
        if view.get("token_type").and_then(Value::as_str) != Some(kind) {
            return Err(WebFrameworkError::invalid_credentials(
                "Incorrect deploy credential token type",
            ));
        }
        // Number only: the verifier's map may stringify numeric claims. A
        // stringified value is not an alternative wire representation.
        if !matches!(view.get("token_version"), Some(Value::Number(v)) if v.as_u64() == Some(1)) {
            return Err(WebFrameworkError::invalid_credentials(
                "Unsupported deploy credential version",
            ));
        }
        if view.get("iss").and_then(Value::as_str) != Some(issuer)
            || view.get("aud").and_then(Value::as_str) != Some(app.as_str())
        {
            return Err(WebFrameworkError::invalid_credentials(
                "Deploy credential issuer or audience is not allowed",
            ));
        }
        if policy.require_exp && (kind == "auth" || view.get("exp").is_some()) {
            let exp = view
                .get("exp")
                .and_then(Value::as_u64)
                .filter(|v| *v > 0)
                .ok_or_else(|| {
                    WebFrameworkError::invalid_credentials(
                        "Deploy credential requires a finite expiry",
                    )
                })?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| WebFrameworkError::invalid_credentials("Clock unavailable"))?
                .as_secs();
            if exp <= now.saturating_add(policy.clock_skew_secs) {
                return Err(WebFrameworkError::invalid_credentials(
                    "Deploy credential expired",
                ));
            }
        }
    }
    let _ = validator;
    Ok(principal)
}

/// Validates the exact application binding once at request-context resolution.
/// Additive policy components only consume the checked principal and cannot mutate it.
pub(crate) async fn check_dual_pair<R: crate::resolvers::WebRequestContextResolver>(
    resolver: &R,
    credentials: &crate::api_chain::WebCallCredentials,
    principal: WebRequestPrincipal,
    validator: Option<&dyn DeployAppCredentialValidator>,
) -> Result<WebRequestPrincipal, WebFrameworkError> {
    let raw_auth = credentials
        .auth_token
        .as_deref()
        .ok_or_else(|| missing("auth_token"))?;
    let raw_access = credentials
        .access_token
        .as_deref()
        .ok_or_else(|| missing("access_token"))?;
    let principal = if principal.session_id().is_some_and(|id| !id.is_empty())
        && !principal.app_id().is_empty()
        && !principal.tenant_id().is_empty()
    {
        principal
    } else {
        return Err(missing("verified session and application"));
    };
    if credentials.api_key.is_some()
        || credentials.ingress_token.is_some()
        || credentials.agent_token.is_some()
        || credentials.oauth_bearer.is_some()
    {
        return Err(missing("unmixed credentials"));
    }
    let auth = crate::decode_jwt_observations(raw_auth).map_err(|_| missing("auth JWT"))?;
    let access = crate::decode_jwt_observations(raw_access).map_err(|_| missing("access JWT"))?;
    if raw_auth.to_ascii_lowercase().starts_with("bearer ")
        || raw_access.to_ascii_lowercase().starts_with("bearer ")
    {
        return Err(missing("canonical JWT without a transport prefix"));
    }
    fn string<'a>(
        claims: &'a std::collections::BTreeMap<String, serde_json::Value>,
        key: &str,
    ) -> Result<&'a str, WebFrameworkError> {
        claims
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty() && *value == value.trim())
            .ok_or_else(|| {
                WebFrameworkError::invalid_credentials(format!(
                    "Deploy credential needs exact {key}"
                ))
            })
    }
    let auth_app: &str = string(&auth, "app_id")?;
    let access_app: &str = string(&access, "app_id")?;
    if auth_app != access_app || auth_app != principal.app_id() {
        return Err(WebFrameworkError::invalid_credentials(
            "Deploy application binding differs between tokens and principal",
        ));
    }
    for (kind, claims) in [("auth", &auth), ("access", &access)] {
        if string(claims, "token_type")? != kind {
            return Err(WebFrameworkError::invalid_credentials(
                "Dual-token channel and credential type differ",
            ));
        }
        let _ = string(claims, "app_id")?.as_bytes();
        for key in [
            "tenant_id",
            "user_id",
            "app_id",
            "login_scope",
            "session_id",
        ] {
            if string(claims, key)? != principal_value(&principal, key) {
                return Err(WebFrameworkError::invalid_credentials(format!(
                    "{kind} token conflicts on {key}"
                )));
            }
        }
        if let Some(organization) = claims.get("organization_id").filter(|v| !v.is_null()) {
            if organization.as_str() != Some(principal.organization_scope().as_str()) {
                return Err(WebFrameworkError::invalid_credentials(
                    "Dual-token organization conflicts with the verified principal",
                ));
            }
        }
        match claims.get("token_version") {
            Some(serde_json::Value::Number(value)) if value.as_i64().is_some() => {}
            _ => {
                return Err(WebFrameworkError::invalid_credentials(
                    "Deploy credential token_version must be a number",
                ))
            }
        }
    }
    if let Some(validator) = validator {
        validator
            .validate_verified(&principal, raw_auth, raw_access)
            .await?;
    }
    let principal_check = principal.clone();
    // Claims, binding and the installed independent verifier finish against
    // this authenticated principal. The primary marker is not a prerequisite
    // for recomputation, otherwise a valid pair with an unmarked identity
    // would be rejected before its proof can be checked.

    let reproved = resolver.resolve_dual_token(raw_auth, raw_access).await?;
    let mut principal = principal_check;
    if matches!(
        reproved.verification,
        Some(WebCredentialVerification::AppJwt)
    ) {
        principal.verification = reproved.verification;
    }
    if reproved.tenant_id() != principal.tenant_id()
        || reproved.app_id() != principal.app_id()
        || reproved.user_id() != principal.user_id()
        || reproved.session_id() != principal.session_id()
        || reproved.organization_scope() != principal.organization_scope()
    {
        return Err(WebFrameworkError::invalid_credentials(
            "Verified identity disagrees with the resolver result",
        ));
    }
    Ok(principal)
}

pub(crate) async fn resolve_verified_pair<R: crate::resolvers::WebRequestContextResolver>(
    resolver: &R,
    verifier: &Arc<dyn DeployCredentialVerifier>,
    raw_auth: &str,
    raw_access: &str,
) -> Result<WebRequestPrincipal, WebFrameworkError> {
    if raw_auth.to_ascii_lowercase().starts_with("bearer ")
        || raw_access.to_ascii_lowercase().starts_with("bearer ")
        || raw_auth.len() > 6112
        || raw_access.len() > 6112
        || raw_auth.len() + raw_access.len() > 16214
    {
        return Err(missing("bounded canonical JWT pair"));
    }
    if !resolver.uses_verified_signatures()
        || matches!(
            resolver.resolver_production_profile(),
            crate::resolvers::ResolverProductionProfile::Unspecified
        )
    {
        return Err(WebFrameworkError::invalid_credentials(
            "Dual-token deploy admission requires an authenticated production resolver",
        ));
    }
    let Some(capability) = verifier.verifier_capability() else {
        return Err(WebFrameworkError::invalid_credentials(
            "Dual-token deploy admission requires an installed cryptographic verifier",
        ));
    };
    let mut principal = capability
        .resolve_authenticated_pair(raw_auth, raw_access)
        .await?;
    if principal.verification.is_none() {
        return Err(WebFrameworkError::invalid_credentials(
            "Dual-token credential proof is missing",
        ));
    }
    principal.verification = Some(WebCredentialVerification::AppJwt);
    Ok(principal)
}

fn verify_pair_identity(
    auth: &str,
    access: &str,
    principal: &WebRequestPrincipal,
) -> Result<(), WebFrameworkError> {
    let a = crate::decode_jwt_observations(auth).map_err(|_| missing("auth JWT"))?;
    let b = crate::decode_jwt_observations(access).map_err(|_| missing("access JWT"))?;
    for key in [
        "tenant_id",
        "user_id",
        "app_id",
        "session_id",
        "login_scope",
    ] {
        let value = a
            .get(key)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty() && *v == v.trim());
        if value.is_none()
            || b.get(key).and_then(Value::as_str) != value
            || principal_value(principal, key) != value.unwrap_or_default()
        {
            return Err(WebFrameworkError::invalid_credentials(
                "The signed pair host bindings disagree",
            ));
        }
    }
    Ok(())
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
        (
            encode_unsigned_test_jwt(issuer_payload("auth", app)),
            encode_unsigned_test_jwt(issuer_payload("access", app)),
        )
    }

    #[derive(Clone)]
    struct StubResolver;
    #[async_trait]
    impl WebRequestContextResolver for StubResolver {
        async fn resolve_api_key(&self, _: &str) -> Result<WebRequestPrincipal, WebFrameworkError> {
            Err(WebFrameworkError::invalid_credentials("not a key route"))
        }
        async fn resolve_dual_token(
            &self,
            _: &str,
            _: &str,
        ) -> Result<WebRequestPrincipal, WebFrameworkError> {
            Ok(mark_verified(
                WebRequestPrincipal::builder()
                    .tenant_id("100001")
                    .app_id("4150")
                    .user_id("42")
                    .session_id(Some("sid".into()))
                    .build(),
                WebCredentialVerification::AppJwt,
            ))
        }
        async fn resolve_access_token(
            &self,
            _: &str,
        ) -> Result<WebRequestPrincipal, WebFrameworkError> {
            Err(WebFrameworkError::invalid_credentials(
                "not a bootstrap route",
            ))
        }
    }
    #[derive(Clone)]
    struct Reject;
    #[async_trait]
    impl DeployAppCredentialValidator for Reject {
        async fn validate_verified(
            &self,
            _: &WebRequestPrincipal,
            _: &str,
            _: &str,
        ) -> Result<(), WebFrameworkError> {
            Err(WebFrameworkError::invalid_credentials(
                "company issuer has revoked the pair",
            ))
        }
    }
    #[async_trait]
    impl DeployAppPolicy for Reject {
        async fn check(&self, _: &str, _: &str) -> Result<DeployApplication, DeployAppError> {
            unreachable!()
        }
    }

    #[test]
    fn trailing_bits_duplicate_claims_and_non_compact_claims_are_rejected() {
        assert!(crate::decode_jwt_observations("tenant_id=100001;user_id=42").is_err());
        let payload = String::from("eyJ0ZW5hbnRfaWQiOiJhIiwidGVuYW50X2lkIjoiYiJ9");
        let token = format!("e30.{payload}.c2ln");
        assert!(crate::decode_jwt_observations(&token).is_err());
        let token = encode_unsigned_test_jwt(json!({"app_id":"4150"}));
        let (header, payload, sig) =
            crate::jwt::codec::split_jwt_compact(&token).unwrap_or_default();
        // One non-zero trailing canonical part bit would decode to the same JSON.
        let last = payload.chars().last().unwrap_or('B');
        let payload = if last == 'A' {
            format!("{}B", &payload[..payload.len() - 1])
        } else {
            format!("{payload}A")
        };
        assert!(crate::decode_jwt_observations(&format!("{header}.{payload}.{sig}")).is_err());
        assert!(crate::decode_jwt_observations(&format!("{header}.{payload}.{sig}=")).is_err());
    }

    #[tokio::test]
    async fn pair_checker_refuses_revoked_pairs_and_matches_final_state_to_identity() {
        let (auth, access) = issuer_pair("4150");
        let credentials = crate::api_chain::WebCallCredentials {
            auth_token: Some(auth.clone()),
            access_token: Some(access.clone()),
            api_key: None,
            ingress_token: None,
            oauth_bearer: None,
            agent_token: None,
        };
        let resolver = ValidatingDeployResolver::new(StubResolver);
        let principal = resolver.resolve_dual_token(&auth, &access).await.unwrap();
        assert!(check_dual_pair(
            &resolver,
            &credentials,
            principal.clone(),
            Some(&Reject as &dyn DeployAppCredentialValidator)
        )
        .await
        .is_err());
        assert!(
            check_dual_pair(&resolver, &credentials, principal.clone(), None)
                .await
                .is_ok()
        );
        let (wrong_auth, wrong_access) = issuer_pair("4151");
        let wrong_credentials = crate::api_chain::WebCallCredentials {
            auth_token: Some(wrong_auth),
            access_token: Some(wrong_access),
            ..credentials
        };
        assert!(
            check_dual_pair(&resolver, &wrong_credentials, principal.clone(), None)
                .await
                .is_err()
        );
        for (id, tenant_id, app_status) in [
            ("4151", principal.tenant_id(), "ACTIVE"),
            ("4150", "other", "ACTIVE"),
            ("4150", principal.tenant_id(), "PAUSED"),
            ("4150", principal.tenant_id(), "DRAFT"),
        ] {
            assert!(validate_application_strict(
                &principal,
                DeployApplication {
                    id: id.into(),
                    tenant_id: tenant_id.into(),
                    app_status: app_status.into()
                }
            )
            .is_err());
        }
        assert!(validate_application_strict(
            &principal,
            DeployApplication {
                id: "4150".into(),
                tenant_id: principal.tenant_id().into(),
                app_status: "ACTIVE".into()
            }
        )
        .is_ok());
    }

    #[derive(Clone)]
    struct AdmissionResolver;
    #[async_trait]
    impl WebRequestContextResolver for AdmissionResolver {
        async fn resolve_api_key(
            &self,
            raw: &str,
        ) -> Result<WebRequestPrincipal, WebFrameworkError> {
            if raw != "sk-fixture" {
                return Err(WebFrameworkError::invalid_credentials("not a key route"));
            }
            Ok(mark_verified(
                WebRequestPrincipal::builder()
                    .tenant_id("100001")
                    .app_id("4150")
                    .user_id("system")
                    .subject_type(crate::request_context::WebSubjectType::ApiKey)
                    .build(),
                WebCredentialVerification::Machine,
            ))
        }
        async fn resolve_access_token(
            &self,
            raw: &str,
        ) -> Result<WebRequestPrincipal, WebFrameworkError> {
            let claims = crate::decode_jwt_observations(raw)
                .map_err(|_| WebFrameworkError::invalid_credentials("bad access JWT"))?;
            let get = |key: &str| claims.get(key).and_then(Value::as_str).unwrap_or("");
            let public_application = get("token_class") == "application";
            let login_scope = match get("login_scope") {
                "ORGANIZATION" => crate::request_context::WebLoginScope::Organization,
                _ => crate::request_context::WebLoginScope::Tenant,
            };
            // A shared public application token projects the service subject.
            let user_id = if public_application && get("user_id") == "0" {
                "system"
            } else {
                get("user_id")
            };
            Ok(WebRequestPrincipal::builder()
                .tenant_id(get("tenant_id"))
                .organization_id(Some(get("organization_id").to_owned()))
                .login_scope(login_scope)
                .app_id(get("app_id"))
                .user_id(user_id)
                .session_id(Some(get("session_id").to_owned()))
                .build())
        }
        async fn resolve_dual_token(
            &self,
            _: &str,
            _: &str,
        ) -> Result<WebRequestPrincipal, WebFrameworkError> {
            Ok(mark_verified(
                WebRequestPrincipal::builder()
                    .tenant_id("100001")
                    .app_id("4150")
                    .user_id("42")
                    .session_id(Some("sid".into()))
                    .build(),
                WebCredentialVerification::AppJwt,
            ))
        }
    }

    #[async_trait]
    impl DeployAppPolicy for AdmissionResolver {
        async fn check(&self, _: &str, _: &str) -> Result<DeployApplication, DeployAppError> {
            Err(DeployAppError::Unavailable(
                "open-api machine routes must not query deploy admission".into(),
            ))
        }
    }

    #[derive(Clone)]
    struct StatusPolicy(Arc<std::sync::Mutex<Result<&'static str, String>>>);
    #[async_trait]
    impl DeployAppPolicy for StatusPolicy {
        async fn check(
            &self,
            tenant_id: &str,
            app_id: &str,
        ) -> Result<DeployApplication, DeployAppError> {
            match self.0.lock().expect("policy lock").clone() {
                Ok(status) if tenant_id == "100001" && app_id == "4150" => Ok(DeployApplication {
                    id: app_id.to_owned(),
                    tenant_id: tenant_id.to_owned(),
                    app_status: status.to_owned(),
                }),
                Ok(_) => Err(DeployAppError::NotFound),
                Err(message) => Err(DeployAppError::Unavailable(message)),
            }
        }
    }

    fn admission_manifest() -> crate::route_manifest::HttpRouteManifest {
        use sdkwork_web_contract::{HttpMethod, HttpRoute, RouteAuth};
        crate::route_manifest::HttpRouteManifest::new(&[
            HttpRoute::credential_entry_bootstrap(
                HttpMethod::Post,
                "/app/v3/api/auth/sessions",
                "auth",
                "sessions.create",
            ),
            HttpRoute::new(
                HttpMethod::Post,
                "/app/v3/api/auth/sessions/current/logout",
                "auth",
                "sessions.current.logout",
                RouteAuth::Public,
            ),
            HttpRoute::new(
                HttpMethod::Get,
                "/app/v3/api/optional-fixture",
                "fixture",
                "optional.read",
                RouteAuth::DualTokenOrAnonymous,
            ),
            HttpRoute::new(
                HttpMethod::Get,
                "/open/v3/api/fixture",
                "fixture",
                "fixture.read",
                RouteAuth::ApiKey,
            ),
        ])
    }

    fn admission_chain(
        status: &Arc<std::sync::Mutex<Result<&'static str, String>>>,
    ) -> crate::api_chain::WebCallInterceptorChain<AdmissionResolver> {
        with_deploy_app_admission_for(
            crate::api_chain::WebCallInterceptorChain::standard(),
            WebDeployAppPolicy::new(
                StatusPolicy(Arc::clone(status)),
                vec!["sdkwork-iam-local".into()],
            ),
            AdmissionResolver,
        )
    }

    fn admission_runtime() -> crate::api_chain::WebCallRuntime<AdmissionResolver> {
        crate::api_chain::WebCallRuntime::new(AdmissionResolver)
            .with_profile(crate::request_context::WebRequestContextProfile {
                public_path_prefixes: vec![],
                ..Default::default()
            })
            .with_route_manifest(admission_manifest())
            .with_authorization_policy(Arc::new(crate::AllowAllAuthorizationPolicy))
            .with_security_policy(crate::security::SecurityPolicy::default())
    }

    fn bootstrap_access_token() -> String {
        encode_unsigned_test_jwt(json!({
            "token_type":"access",
            "token_class":"application",
            "token_version":1,
            "tenant_id":"100001",
            "organization_id":"0",
            "user_id":"0",
            "session_id":"bootstrap-session",
            "app_id":"4150",
            "aud":"4150",
            "login_scope":"TENANT",
            "iss":"sdkwork-iam-public"
        }))
    }

    #[tokio::test]
    async fn public_and_anonymous_routes_skip_deploy_app_admission() {
        let status = Arc::new(std::sync::Mutex::new(Err("must not be queried".to_owned())));
        let chain = admission_chain(&status);
        let runtime = admission_runtime();
        for (method, uri) in [
            ("POST", "/app/v3/api/auth/sessions/current/logout"),
            ("GET", "/app/v3/api/optional-fixture"),
        ] {
            let mut request = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .body(axum::body::Body::empty())
                .expect("request");
            let mut state = crate::api_chain::WebCallState::from_request(&request);
            chain
                .before(&mut state, &mut request, &runtime)
                .await
                .unwrap_or_else(|error| panic!("{method} {uri} must stay public: {error:?}"));
            assert_eq!(state.auth_mode, WebAuthMode::Public, "{method} {uri}");
            assert!(state.principal.is_none(), "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn open_api_machine_routes_skip_deploy_admission() {
        let status = Arc::new(std::sync::Mutex::new(Err("must not be queried".to_owned())));
        let runtime = admission_runtime();
        for (chain, label) in [
            (admission_chain(&status), "web-bootstrap gate"),
            (
                with_deploy_app_admission(
                    crate::api_chain::WebCallInterceptorChain::standard(),
                    WebDeployAppPolicy::new(AdmissionResolver, vec!["sdkwork-iam-local".into()]),
                ),
                "legacy interceptor",
            ),
        ] {
            let mut request = axum::http::Request::builder()
                .method("GET")
                .uri("/open/v3/api/fixture")
                .header("x-api-key", "sk-fixture")
                .body(axum::body::Body::empty())
                .expect("request");
            let mut state = crate::api_chain::WebCallState::from_request(&request);
            chain
                .before(&mut state, &mut request, &runtime)
                .await
                .unwrap_or_else(|error| panic!("{label} must admit open-api API keys: {error:?}"));
            assert_eq!(state.auth_mode, WebAuthMode::ApiKey, "{label}");
            assert!(state.principal.is_some(), "{label}");
        }
    }

    #[tokio::test]
    async fn credential_entry_bootstrap_uses_only_access_token_and_enforces_status() {
        let status = Arc::new(std::sync::Mutex::new(Ok("ACTIVE")));
        let chain = admission_chain(&status);
        let runtime = admission_runtime();
        let run = || {
            let mut request = axum::http::Request::builder()
                .method("POST")
                .uri("/app/v3/api/auth/sessions")
                .header("access-token", bootstrap_access_token())
                .body(axum::body::Body::empty())
                .expect("request");
            let mut state = crate::api_chain::WebCallState::from_request(&request);
            let runtime = runtime.clone();
            let chain = chain.clone();
            async move {
                chain.before(&mut state, &mut request, &runtime).await?;
                assert_eq!(state.auth_mode, WebAuthMode::CredentialEntryBootstrap);
                Ok::<(), WebFrameworkError>(())
            }
        };
        run()
            .await
            .expect("active bootstrap credential is admitted");
        *status.lock().expect("policy lock") = Ok("PAUSED");
        let rejected = run()
            .await
            .expect_err("paused bootstrap credential is rejected");
        assert_eq!(
            rejected.kind,
            crate::error::WebFrameworkErrorKind::Forbidden
        );
        assert_eq!(rejected.reason.as_deref(), Some("deploy-app-inactive"));
        *status.lock().expect("policy lock") = Err("status store offline".into());
        let unavailable = run().await.expect_err("unavailable status fails closed");
        assert_eq!(
            unavailable.kind,
            crate::error::WebFrameworkErrorKind::DependencyUnavailable
        );
        assert_eq!(
            unavailable.reason.as_deref(),
            Some("deploy-app-status-unavailable")
        );
    }

    #[tokio::test]
    async fn credential_entry_bootstrap_requires_access_token_not_auth_token() {
        let status = Arc::new(std::sync::Mutex::new(Ok("ACTIVE")));
        let chain = admission_chain(&status);
        let runtime = admission_runtime();
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri("/app/v3/api/auth/sessions")
            .body(axum::body::Body::empty())
            .expect("request");
        let mut state = crate::api_chain::WebCallState::from_request(&request);
        let error = chain
            .before(&mut state, &mut request, &runtime)
            .await
            .expect_err("bootstrap access token is required");
        assert_eq!(
            error.kind,
            crate::error::WebFrameworkErrorKind::MissingCredentials
        );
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
        Self {
            admission: std::sync::Arc::new(admission),
        }
    }
}
#[async_trait]
impl<P: DeployCredentialVerifier> DeployCredentialVerifier for LayeredDeployResolver<P> {
    async fn verify_deploy_pair(
        &self,
        principal: &WebRequestPrincipal,
        raw_auth: &str,
        raw_access: &str,
    ) -> Result<(), WebFrameworkError> {
        self.admission
            .verify_deploy_pair(principal, raw_auth, raw_access)
            .await
    }
}
#[async_trait]
impl<P: DeployAppPolicy> DeployAppPolicy for LayeredDeployResolver<P> {
    async fn check(
        &self,
        tenant_id: &str,
        app_id: &str,
    ) -> Result<DeployApplication, DeployAppError> {
        self.admission.check(tenant_id, app_id).await
    }
    async fn check_request(
        &self,
        principal: &WebRequestPrincipal,
        routes: Option<&crate::route_manifest::HttpRouteManifest>,
    ) -> Result<DeployApplication, DeployAppError> {
        self.admission.check_request(principal, routes).await
    }
    fn is_enabled(&self, app: &DeployApplication) -> bool {
        self.admission.is_enabled(app)
    }
}
