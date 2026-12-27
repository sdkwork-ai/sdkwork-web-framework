//! Production JWT verification hooks — business supplies crypto; framework maps claims.

use crate::error::WebFrameworkError;
use crate::jwt_claims::validate_jwt_token_type_claim;
use crate::parsers::{
    optional_claim, parse_auth_level, parse_claims, parse_deployment_mode, parse_environment,
    parse_login_scope, require_sdkwork_jwt, required_claim, split_claim, AccessTokenClaims,
    AccessTokenParser, AuthTokenClaims, AuthTokenParser,
};
use crate::token_version::{validate_token_version_claims, TokenVersionPolicy};
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::any::{Any, TypeId};
use std::collections::BTreeMap;
use std::sync::Arc;

type HmacSha256 = Hmac<Sha256>;

pub(crate) mod codec {
    use super::*;
    use crate::error::WebFrameworkError;
    use crate::parsers::require_sdkwork_jwt;

    pub fn split_jwt_compact(jwt: &str) -> Result<(String, String, String), WebFrameworkError> {
        require_sdkwork_jwt(jwt, "token")?;
        let mut parts = jwt.split('.');
        let header_b64 = parts.next().ok_or_else(|| {
            WebFrameworkError::invalid_credentials("JWT compact serialization is incomplete")
        })?;
        let payload_b64 = parts.next().ok_or_else(|| {
            WebFrameworkError::invalid_credentials("JWT compact serialization is incomplete")
        })?;
        let signature_b64 = parts.next().ok_or_else(|| {
            WebFrameworkError::invalid_credentials("JWT compact serialization is incomplete")
        })?;
        if parts.next().is_some() {
            return Err(WebFrameworkError::invalid_credentials(
                "JWT compact serialization has unexpected segments",
            ));
        }
        Ok((
            header_b64.to_owned(),
            payload_b64.to_owned(),
            signature_b64.to_owned(),
        ))
    }

    pub fn verify_hs256_signature(
        secret: &[u8],
        header_b64: &str,
        payload_b64: &str,
        signature_b64: &str,
    ) -> Result<(), WebFrameworkError> {
        let header = decode_base64url_json(header_b64).map_err(|error| {
            WebFrameworkError::invalid_credentials(format!("invalid JWT header: {error}"))
        })?;
        let algorithm = header
            .get("alg")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if algorithm != "HS256" {
            return Err(WebFrameworkError::invalid_credentials(format!(
                "unsupported JWT algorithm `{algorithm}`; expected HS256"
            )));
        }
        let signing_input = format!("{header_b64}.{payload_b64}");
        let mut mac = HmacSha256::new_from_slice(secret).map_err(|error| {
            WebFrameworkError::dependency_unavailable(format!("JWT HMAC key error: {error}"))
        })?;
        mac.update(signing_input.as_bytes());
        let expected = mac.finalize().into_bytes();
        let actual = decode_base64url(signature_b64).map_err(|error| {
            WebFrameworkError::invalid_credentials(format!(
                "invalid JWT signature encoding: {error}"
            ))
        })?;
        if actual.len() != expected.len()
            || !subtle_constant_time_eq(actual.as_slice(), expected.as_slice())
        {
            return Err(WebFrameworkError::invalid_credentials(
                "JWT signature verification failed",
            ));
        }
        Ok(())
    }

    pub fn verify_rs256_signature(
        public_key_spki_der: &[u8],
        header_b64: &str,
        payload_b64: &str,
        signature_b64: &str,
    ) -> Result<(), WebFrameworkError> {
        use rsa::pkcs1v15::VerifyingKey;
        use rsa::pkcs8::DecodePublicKey;
        use rsa::signature::Verifier;
        use sha2::Sha256;

        let public_key =
            rsa::RsaPublicKey::from_public_key_der(public_key_spki_der).map_err(|error| {
                WebFrameworkError::dependency_unavailable(format!(
                    "invalid RS256 tenant public key: {error}"
                ))
            })?;
        let verifying_key = VerifyingKey::<Sha256>::new(public_key);
        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = decode_base64url(signature_b64).map_err(|error| {
            WebFrameworkError::invalid_credentials(format!(
                "invalid JWT signature encoding: {error}"
            ))
        })?;
        let signature = rsa::pkcs1v15::Signature::try_from(signature.as_slice()).map_err(|_| {
            WebFrameworkError::invalid_credentials("JWT RS256 signature has invalid length")
        })?;
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| {
                WebFrameworkError::invalid_credentials("JWT RS256 signature verification failed")
            })
    }

    pub fn decode_base64url_json(input: &str) -> Result<serde_json::Value, String> {
        let bytes = decode_base64url(input)?;
        let text = std::str::from_utf8(&bytes).map_err(|error| error.to_string())?;
        serde_json::from_str(text).map_err(|error| error.to_string())
    }

    pub fn decode_base64url(input: &str) -> Result<Vec<u8>, String> {
        if input.is_empty()
            || input.len() % 4 == 1
            || !input
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        {
            return Err("invalid base64url syntax".to_owned());
        }
        let padding = input.bytes().rev().take_while(|b| *b == b'=').count();
        if padding > 2 {
            return Err("invalid base64url padding".to_owned());
        }
        let unpadded = &input[..input.len() - padding];
        if input != format!("{unpadded}{}", "=".repeat(padding)) {
            return Err("invalid base64url padding".to_owned());
        }
        let mut tail_bits = 0u8;
        let mut output = Vec::with_capacity(input.len() * 3 / 4);
        let mut buffer: u32 = 0;
        let mut bits: u8 = 0;

        for byte in unpadded.bytes() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return Err(format!("invalid base64url character `{byte}`")),
            };
            buffer = (buffer << 6) | u32::from(value);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                output.push((buffer >> bits) as u8);
            }
        }
        let valid_tail = if padding == 0 {
            tail_bits <= 4
                && (tail_bits == 0
                    || output
                        .last()
                        .is_some_and(|last| last & ((1 << tail_bits) - 1) == 0))
        } else {
            (unpadded.len() + padding) % 4 == 0
                && ((tail_bits == 4
                    && padding == 1
                    && output.last().is_some_and(|last| last & 0x0f == 0))
                    || (tail_bits == 2
                        && padding == 2
                        && output.last().is_some_and(|last| last & 0x03 == 0)))
        };
        if tail_bits > 4 || !valid_tail {
            return Err("non-canonical base64url encoding".to_owned());
        }
        Ok(output)
    }

    pub fn subtle_constant_time_eq(left: &[u8], right: &[u8]) -> bool {
        if left.len() != right.len() {
            return false;
        }
        let mut diff = 0u8;
        for (left, right) in left.iter().zip(right.iter()) {
            diff |= left ^ right;
        }
        diff == 0
    }
}

/// Verify JWT signature and return SDKWork-normalized claim strings.
pub trait JwtVerifier: Send + Sync + Clone {
    fn verify_and_decode_claims(
        &self,
        jwt: &str,
    ) -> Result<BTreeMap<String, String>, WebFrameworkError>;
}

pub(crate) fn is_compact_jwt(value: &str) -> bool {
    let mut segments = value.split('.');
    let three = (segments.next(), segments.next(), segments.next());
    matches!(three, (Some(h), Some(p), Some(s)) if !h.is_empty() && !p.is_empty() && !s.is_empty())
        && segments.next().is_none()
        && !value.chars().any(char::is_whitespace)
}

/// Reads the canonical payload as unverified observations, never as an authentication proof.
pub fn decode_jwt_observations(jwt: &str) -> Result<BTreeMap<String, Value>, WebFrameworkError> {
    if !is_compact_jwt(jwt) {
        return Err(WebFrameworkError::invalid_credentials(
            "JWT compact serialization is incomplete",
        ));
    }
    let (header, payload, _signature) = codec::split_jwt_compact(jwt)?;
    let _ = codec::decode_base64url_json(&header)
        .map_err(|_| WebFrameworkError::invalid_credentials("malformed JWT header"))?;
    let payload_bytes = codec::decode_base64url(&payload)
        .map_err(|_| WebFrameworkError::invalid_credentials("malformed JWT payload"))?;
    let payload_json = std::str::from_utf8(&payload_bytes)
        .map_err(|_| WebFrameworkError::invalid_credentials("malformed JWT payload"))?;
    let mut deserializer = serde_json::Deserializer::from_str(payload_json);
    let parse_value = |deserializer: &mut serde_json::Deserializer<serde_json::de::StrRead<'_>>| -> Result<Value, serde_json::Error> {
        #[derive(Default)]
        struct RejectDuplicateKeys;
        impl<'de> serde::Deserialize<'de> for RejectDuplicateKeys {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct Visitor;
                impl<'de> serde::de::Visitor<'de> for Visitor {
                    type Value = RejectDuplicateKeys;
                    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        formatter.write_str("unique JSON object keys")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                        let mut keys = std::collections::BTreeSet::new();
                        while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                            if !keys.insert(key.into_owned()) {
                                return Err(serde::de::Error::custom("duplicate JSON object key"));
                            }
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                        Ok(RejectDuplicateKeys)
                    }
                }
                deserializer.deserialize_map(Visitor)
            }
        }
        struct StrictValue(Value);
        impl<'de> serde::Deserialize<'de> for StrictValue {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct Visitor;
                impl<'de> serde::de::Visitor<'de> for Visitor {
                    type Value = StrictValue;
                    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        formatter.write_str("JSON without duplicate keys")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                        let mut pairs = serde_json::Map::new();
                        while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                            if pairs.contains_key(key.as_ref()) {
                                return Err(serde::de::Error::custom("duplicate JSON object key"));
                            }
                            pairs.insert(key.into_owned(), map.next_value::<StrictValue>()?.0);
                        }
                        Ok(StrictValue(Value::Object(pairs)))
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                        let mut values = Vec::new();
                        while let Some(StrictValue(item)) = seq.next_element()? { values.push(item); }
                        Ok(StrictValue(Value::Array(values)))
                    }
                    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> { Ok(StrictValue(Value::Bool(value))) }
                    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> { Ok(StrictValue(Value::from(value))) }
                    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> { Ok(StrictValue(Value::from(value))) }
                    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E> { Ok(StrictValue(Value::from(value))) }
                    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(value.to_owned()))) }
                    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(value))) }
                    fn visit_unit<E>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
                    fn visit_none<E>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
                    fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { d.deserialize_any(self) }
                }
                deserializer.deserialize_any(Visitor)
            }
        }
        let _ = RejectDuplicateKeys;
        let StrictValue(value) = <StrictValue as serde::Deserialize>::deserialize(deserializer)?;
        Ok(value)
    };
    let claims = parse_value(&mut deserializer)
        .map_err(|_| WebFrameworkError::invalid_credentials("malformed or duplicate JWT claims"))?;
    deserializer
        .end()
        .map_err(|_| WebFrameworkError::invalid_credentials("trailing JWT payload data"))?;
    let object = claims
        .as_object()
        .ok_or_else(|| WebFrameworkError::invalid_credentials("JWT payload must be an object"))?;
    Ok(object
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect())
}

/// Production auth/access parsers that require signature verification.
#[derive(Clone)]
pub struct VerifyingAuthTokenParser<V> {
    verifier: Arc<V>,
}

#[derive(Clone)]
pub struct VerifyingAccessTokenParser<V> {
    verifier: Arc<V>,
}

impl<V> VerifyingAuthTokenParser<V> {
    pub fn new(verifier: Arc<V>) -> Self {
        Self { verifier }
    }
}

impl<V> VerifyingAccessTokenParser<V> {
    pub fn new(verifier: Arc<V>) -> Self {
        Self { verifier }
    }
}

#[async_trait]
impl<V> AuthTokenParser for VerifyingAuthTokenParser<V>
where
    V: JwtVerifier + 'static,
{
    async fn parse_auth_token(&self, raw: &str) -> Result<AuthTokenClaims, WebFrameworkError> {
        let claims = self.verifier.verify_and_decode_claims(raw)?;
        map_auth_token_claims(claims)
    }
}

#[async_trait]
impl<V> AccessTokenParser for VerifyingAccessTokenParser<V>
where
    V: JwtVerifier + 'static,
{
    async fn parse_access_token(&self, raw: &str) -> Result<AccessTokenClaims, WebFrameworkError> {
        let claims = self.verifier.verify_and_decode_claims(raw)?;
        map_access_token_claims(claims)
    }
}

/// Decodes JWT payload segments only — **does not verify signatures**.
/// Production apps must supply a business [`JwtVerifier`] with real crypto.
#[derive(Clone)]
pub struct PayloadOnlyJwtVerifier;

/// Backward-compatible alias — prefer [`PayloadOnlyJwtVerifier`] in new code.
pub type StrictJwtVerifier = PayloadOnlyJwtVerifier;

impl JwtVerifier for PayloadOnlyJwtVerifier {
    fn verify_and_decode_claims(
        &self,
        jwt: &str,
    ) -> Result<BTreeMap<String, String>, WebFrameworkError> {
        require_sdkwork_jwt(jwt, "token")?;
        let claims = parse_claims(jwt)?;
        validate_token_version_claims(&claims, &TokenVersionPolicy::standard())?;
        if claims.is_empty() {
            return Err(WebFrameworkError::invalid_credentials(
                "JWT verification produced no claims",
            ));
        }
        Ok(claims)
    }
}

/// HS256 JWT verifier for standalone/dev deployments using a shared bootstrap secret.
///
/// Production SaaS should prefer tenant-bound signing keys from IAM; this verifier satisfies
/// production assembly when `SDKWORK_WEB_FRAMEWORK_JWT_HS256_SECRET` is configured.
#[derive(Clone)]
pub struct HmacSha256JwtVerifier {
    secret: Arc<Vec<u8>>,
}

impl HmacSha256JwtVerifier {
    pub fn new(secret: impl AsRef<[u8]>) -> Self {
        Self {
            secret: Arc::new(secret.as_ref().to_vec()),
        }
    }
}

impl JwtVerifier for HmacSha256JwtVerifier {
    fn verify_and_decode_claims(
        &self,
        jwt: &str,
    ) -> Result<BTreeMap<String, String>, WebFrameworkError> {
        let (header_b64, payload_b64, signature_b64) = codec::split_jwt_compact(jwt)?;
        codec::verify_hs256_signature(
            self.secret.as_ref(),
            &header_b64,
            &payload_b64,
            &signature_b64,
        )?;
        let claims = parse_claims(jwt)?;
        validate_token_version_claims(&claims, &TokenVersionPolicy::standard())?;
        if claims.is_empty() {
            return Err(WebFrameworkError::invalid_credentials(
                "JWT verification produced no claims",
            ));
        }
        Ok(claims)
    }
}

pub fn is_hmac_sha256_jwt_verifier<V>(verifier: &V) -> bool
where
    V: JwtVerifier + Any,
{
    verifier.type_id() == TypeId::of::<HmacSha256JwtVerifier>()
}

pub fn uses_global_shared_jwt_verifier<V>(verifier: &V) -> bool
where
    V: JwtVerifier + Any,
{
    is_payload_only_jwt_verifier(verifier) || is_hmac_sha256_jwt_verifier(verifier)
}

pub fn is_payload_only_jwt_verifier<V>(verifier: &V) -> bool
where
    V: JwtVerifier + Any,
{
    verifier.type_id() == TypeId::of::<PayloadOnlyJwtVerifier>()
}

pub fn validate_production_jwt_verifier<V>(verifier: &V) -> Result<(), String>
where
    V: JwtVerifier + Any,
{
    if uses_global_shared_jwt_verifier(verifier) {
        return Err(
            "production assembly must not use PayloadOnlyJwtVerifier or HmacSha256JwtVerifier; wire TenantBoundJwtVerifier with TenantSigningKeyLookup".into(),
        );
    }
    Ok(())
}

fn map_auth_token_claims(
    claims: BTreeMap<String, String>,
) -> Result<AuthTokenClaims, WebFrameworkError> {
    validate_token_version_claims(&claims, &TokenVersionPolicy::standard())?;
    validate_jwt_token_type_claim(&claims, "auth")?;
    let organization_id = optional_claim(&claims, "organization_id");
    Ok(AuthTokenClaims {
        tenant_id: optional_claim(&claims, "tenant_id"),
        login_scope: parse_login_scope(
            claims.get("login_scope").map(String::as_str),
            organization_id.as_deref(),
        )?,
        organization_id,
        user_id: required_claim(&claims, "user_id")?,
        session_id: optional_claim(&claims, "session_id"),
        app_id: optional_claim(&claims, "app_id"),
        auth_level: parse_auth_level(claims.get("auth_level").map(String::as_str)),
        // IAM_SPEC §5.2/§5.6: parsing a credential is not an authorization
        // decision. These fields capture whatever the credential happens to
        // carry so the migration fallback can still see it; the decision is made
        // by `AuthorizationScopeProvider`, which resolves scope server-side and
        // defaults to `Deny`. Issuers MUST NOT sign scope (§5.2), so in a
        // compliant deployment these stay empty anyway.
        data_scope: split_claim(claims.get("data_scope")),
        permission_scope: split_claim(claims.get("permission_scope")),
        subject_type: optional_claim(&claims, "subject_type"),
        metadata: claims,
    })
}

fn map_access_token_claims(
    claims: BTreeMap<String, String>,
) -> Result<AccessTokenClaims, WebFrameworkError> {
    validate_token_version_claims(&claims, &TokenVersionPolicy::standard())?;
    validate_jwt_token_type_claim(&claims, "access")?;
    let organization_id = optional_claim(&claims, "organization_id");
    Ok(AccessTokenClaims {
        tenant_id: required_claim(&claims, "tenant_id")?,
        login_scope: parse_login_scope(
            claims.get("login_scope").map(String::as_str),
            organization_id.as_deref(),
        )?,
        organization_id,
        user_id: optional_claim(&claims, "user_id"),
        session_id: optional_claim(&claims, "session_id"),
        app_id: required_claim(&claims, "app_id")?,
        environment: parse_environment(claims.get("environment").map(String::as_str)),
        deployment_mode: parse_deployment_mode(claims.get("deployment_mode").map(String::as_str)),
        // IAM_SPEC §5.2/§5.6: see `map_auth_token_claims`; parsing is not an
        // authorization decision, and compliant issuers sign no scope anyway.
        data_scope: split_claim(claims.get("data_scope")),
        permission_scope: split_claim(claims.get("permission_scope")),
        subject_type: optional_claim(&claims, "subject_type"),
        metadata: claims,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::WebFrameworkErrorKind;
    use serde_json::json;

    #[test]
    fn strict_verifier_rejects_inline_claim_strings() {
        let verifier = PayloadOnlyJwtVerifier;
        let error = verifier
            .verify_and_decode_claims("tenant_id=t1;user_id=u1")
            .expect_err("inline");
        assert_eq!(WebFrameworkErrorKind::InvalidCredentials, error.kind);
    }

    #[test]
    fn hmac_verifier_accepts_valid_hs256_token() {
        use crate::jwt_fixtures::encode_hs256_test_jwt;
        let token = encode_hs256_test_jwt(
            "test-secret",
            json!({
                "token_type": "access",
                "tenant_id": "100001",
                "user_id": "user-1",
                "app_id": "appbase",
                "environment": "prod",
                "deployment_mode": "saas",
                "login_scope": "TENANT",
            }),
        );
        let verifier = HmacSha256JwtVerifier::new("test-secret");
        let claims = verifier
            .verify_and_decode_claims(&token)
            .expect("valid hs256 token");
        assert_eq!(
            "100001",
            claims.get("tenant_id").map(String::as_str).unwrap()
        );
    }

    #[test]
    fn hmac_verifier_rejects_invalid_signature() {
        use crate::jwt_fixtures::encode_hs256_test_jwt;
        let token = encode_hs256_test_jwt(
            "test-secret",
            json!({
                "token_type": "access",
                "tenant_id": "100001",
                "user_id": "user-1",
                "app_id": "appbase",
                "environment": "prod",
                "deployment_mode": "saas",
                "login_scope": "TENANT",
            }),
        );
        let verifier = HmacSha256JwtVerifier::new("other-secret");
        let error = verifier
            .verify_and_decode_claims(&token)
            .expect_err("bad signature");
        assert_eq!(WebFrameworkErrorKind::InvalidCredentials, error.kind);
    }

    #[test]
    fn token_observation_and_verification_reject_noncanonical_encoding_and_duplicates() {
        let valid = crate::jwt_fixtures::encode_unsigned_test_jwt(json!({"app_id":"4150"}));
        let (header, payload, sig) = codec::split_jwt_compact(&valid).expect("fixture shape");
        for malformed in [
            format!("{header}.{payload}.{sig}="),
            format!("{header}.{payload}.{sig}.extra"),
            format!("{header}++.{payload}.{sig}"),
            format!("{header}.{payload}.c2ln="),
            format!("{header}.e30=.{sig}"),
            "e30.eyJhcHBfaWQiOiJhIiwidGVuYW50X2lkIjoiYiJ9.c2ln".replace(
                "eyJhcHBfaWQiOiJhIiwidGVuYW50X2lkIjoiYiJ9",
                "eyJhcHBfaWQiOiJhIiwiYXBwX2lkIjoiYiJ9",
            ),
            format!("{header}.{payload}=.{sig}"),
        ] {
            assert!(
                decode_jwt_observations(&malformed).is_err(),
                "noncanonical token accepted: {malformed}"
            );
            assert!(PayloadOnlyJwtVerifier
                .verify_and_decode_claims(&malformed)
                .is_err());
        }
        // Only payload trailing bits must be zero; changing unused bits keeps the same JSON but changes bytes.
        let symbol = payload.chars().last().expect("payload character");
        let value = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            .iter()
            .position(|ch| *ch == symbol as u8)
            .expect("base64url");
        if value % 16 != 0 {
            let last = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                [value - value % 16] as char;
            let mutated = format!("{header}.{}{last}.{sig}", &payload[..payload.len() - 1]);
            assert_eq!(
                codec::decode_base64url_json(&payload).ok(),
                codec::decode_base64url_json(
                    &mutated[header.len() + 1..header.len() + payload.len()]
                )
                .ok()
            );
            assert!(decode_jwt_observations(&mutated).is_err());
            assert!(PayloadOnlyJwtVerifier
                .verify_and_decode_claims(&mutated)
                .is_err());
        }
        let duplicate = format!("{header}.eyJhcHBfaWQiOiIxIiwiYXBwX2lkIjoiMiJ9.{sig}");
        assert_eq!(
            codec::decode_base64url_json("eyJhcHBfaWQiOiIxIiwiYXBwX2lkIjoiMiJ9")
                .expect("baseline parser")
                .get("app_id")
                .and_then(|v| v.as_str()),
            Some("2")
        );
        assert!(decode_jwt_observations(&duplicate).is_err());
        assert!(PayloadOnlyJwtVerifier
            .verify_and_decode_claims(&duplicate)
            .is_err());
    }
}
