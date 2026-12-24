use crate::openapi::{
    infer_api_surface_from_path, OPENAPI_API_SURFACE_EXTENSION, OPENAPI_AUTH_MODE_EXTENSION,
};
use crate::{ApiSurface, HttpMethod, HttpRoute};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const OPENAPI_LEGACY_CONTRACT_PATH_EXTENSION: &str = "x-sdkwork-legacy-contract-path";

/// Canonical comparison row shared by executable routers, manifests, served OpenAPI, and SDK
/// authorities.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiRouteInventoryEntry {
    pub surface: String,
    pub method: String,
    pub normalized_path: String,
    pub operation_id: String,
    pub auth_profile: String,
}

impl ApiRouteInventoryEntry {
    pub fn from_route(route: &HttpRoute) -> Self {
        Self {
            surface: api_surface_label(infer_api_surface_from_path(route.path)).to_owned(),
            method: http_method_label(route.method).to_owned(),
            normalized_path: normalize_route_path(route.path),
            operation_id: route.operation_id.to_owned(),
            auth_profile: route.auth.auth_profile_label().to_owned(),
        }
    }
}

pub fn route_inventory_from_routes(routes: &[HttpRoute]) -> Vec<ApiRouteInventoryEntry> {
    let mut inventory = routes
        .iter()
        .map(ApiRouteInventoryEntry::from_route)
        .collect::<Vec<_>>();
    inventory.sort();
    inventory
}

pub fn route_inventory_from_openapi(
    document: &Value,
) -> Result<Vec<ApiRouteInventoryEntry>, String> {
    let paths = document
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| "OpenAPI document must contain a paths object".to_owned())?;
    let mut inventory = Vec::new();
    for (path, path_item) in paths {
        let path_item = path_item
            .as_object()
            .ok_or_else(|| format!("OpenAPI path {path} must be an object"))?;
        for (method, operation) in path_item {
            let method = method.to_ascii_uppercase();
            if !matches!(method.as_str(), "DELETE" | "GET" | "PATCH" | "POST" | "PUT") {
                continue;
            }
            let operation = operation
                .as_object()
                .ok_or_else(|| format!("OpenAPI operation {method} {path} must be an object"))?;
            let operation_id = operation
                .get("operationId")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| format!("OpenAPI operation {method} {path} lacks operationId"))?;
            let surface = operation
                .get(OPENAPI_API_SURFACE_EXTENSION)
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    format!(
                        "OpenAPI operation {method} {path} lacks {OPENAPI_API_SURFACE_EXTENSION}"
                    )
                })?;
            let auth_profile = operation
                .get(OPENAPI_AUTH_MODE_EXTENSION)
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    format!("OpenAPI operation {method} {path} lacks {OPENAPI_AUTH_MODE_EXTENSION}")
                })?;
            let entry = ApiRouteInventoryEntry {
                surface: surface.to_owned(),
                method: method.clone(),
                normalized_path: normalize_route_path(path),
                operation_id: operation_id.to_owned(),
                auth_profile: auth_profile.to_owned(),
            };
            if let Some(legacy_path) = operation
                .get(OPENAPI_LEGACY_CONTRACT_PATH_EXTENSION)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|legacy| !legacy.is_empty())
            {
                let normalized_legacy_path = normalize_route_path(legacy_path);
                if normalized_legacy_path != entry.normalized_path {
                    inventory.push(ApiRouteInventoryEntry {
                        surface: api_surface_label(infer_api_surface_from_path(legacy_path))
                            .to_owned(),
                        normalized_path: normalized_legacy_path,
                        ..entry.clone()
                    });
                }
            }
            inventory.push(entry);
        }
    }
    inventory.sort();
    Ok(inventory)
}

/// Normalizes route syntax without erasing path-parameter names needed by generated SDK methods.
pub fn normalize_route_path(path: &str) -> String {
    let normalized = format!("/{}", path.trim().trim_matches('/'));
    let segments = normalized
        .split('/')
        .map(|segment| {
            if let Some(parameter) = segment.strip_prefix(':') {
                format!("{{{parameter}}}")
            } else {
                segment.to_owned()
            }
        })
        .collect::<Vec<_>>();
    let normalized = segments.join("/");
    if normalized.is_empty() {
        "/".to_owned()
    } else {
        normalized
    }
}

fn api_surface_label(surface: ApiSurface) -> &'static str {
    match surface {
        ApiSurface::OpenApi => "open-api",
        ApiSurface::AppApi => "app-api",
        ApiSurface::BackendApi => "backend-api",
        ApiSurface::InternalApi => "internal-api",
        ApiSurface::GatewayApi => "gateway-api",
        ApiSurface::Unknown => "unknown",
    }
}

fn http_method_label(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Delete => "DELETE",
        HttpMethod::Get => "GET",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_openapi_document, RouteAuth};

    #[test]
    fn manifest_and_openapi_inventories_match() {
        let routes = [
            HttpRoute::credential_entry_bootstrap(
                HttpMethod::Post,
                "/app/v3/api/auth/sessions",
                "Auth",
                "sessions.create",
            ),
            HttpRoute::new(
                HttpMethod::Get,
                "/app/v3/api/users/:userId",
                "Users",
                "users.retrieve",
                RouteAuth::DualToken,
            ),
        ];
        let document = build_openapi_document("inventory", &routes);
        assert_eq!(
            route_inventory_from_routes(&routes),
            route_inventory_from_openapi(&document).expect("OpenAPI inventory")
        );
    }

    #[test]
    fn path_normalization_preserves_parameter_name() {
        assert_eq!(
            "/app/v3/api/users/{userId}",
            normalize_route_path("app/v3/api/users/:userId/")
        );
    }

    #[test]
    fn legacy_contract_paths_are_included_in_openapi_inventory() {
        let document = serde_json::json!({
            "openapi": "3.1.0",
            "info": { "title": "legacy aliases", "version": "1" },
            "paths": {
                "/v1/messages": {
                    "post": {
                        "operationId": "messages.create",
                        OPENAPI_API_SURFACE_EXTENSION: "gateway-api",
                        OPENAPI_AUTH_MODE_EXTENSION: "api-key-or-dual-token",
                        OPENAPI_LEGACY_CONTRACT_PATH_EXTENSION: "/anthropic/v1/messages"
                    }
                }
            }
        });

        let mut expected = vec![
            ApiRouteInventoryEntry {
                surface: "open-api".to_owned(),
                method: "POST".to_owned(),
                normalized_path: "/anthropic/v1/messages".to_owned(),
                operation_id: "messages.create".to_owned(),
                auth_profile: "api-key-or-dual-token".to_owned(),
            },
            ApiRouteInventoryEntry {
                surface: "gateway-api".to_owned(),
                method: "POST".to_owned(),
                normalized_path: "/v1/messages".to_owned(),
                operation_id: "messages.create".to_owned(),
                auth_profile: "api-key-or-dual-token".to_owned(),
            },
        ];
        expected.sort();
        assert_eq!(
            route_inventory_from_openapi(&document).expect("OpenAPI inventory"),
            expected,
        );
    }
}
