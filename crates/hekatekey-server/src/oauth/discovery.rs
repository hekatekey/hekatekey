//! Provider metadata: one document, served as OpenID Connect Discovery
//! (`/.well-known/openid-configuration`) and as RFC 8414 authorization-server
//! metadata (`/.well-known/oauth-authorization-server`), so the two can
//! never disagree (RFC 8414 §2, RFC 9068 §4).
//!
//! Only what exists is advertised, and an empty list is omitted rather than
//! published (RFC 8414 §3.2, OpenID Connect Discovery §4.2).
//!
//! # Issuers with a path
//!
//! For an issuer like `https://id.example.com/tenant` the document is also
//! served at every location a client may derive from it:
//! `/.well-known/openid-configuration/tenant` and
//! `/.well-known/oauth-authorization-server/tenant` (RFC 8414 §3 path
//! insertion), and `/tenant/.well-known/openid-configuration` (OpenID
//! Connect Discovery §4.1 path appending) — the three forms the MCP
//! authorization specification tries.

use std::collections::BTreeMap;

use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::client_assertion::ID_JAG_PROFILE;
use hekatekey_identity::jose::JwsAlgorithm;
use hekatekey_identity::oauth_client::{GRANT_JWT_BEARER, GRANT_PASSWORD};
use hekatekey_identity::oidc::{ACR_VALUES, OPENID_SCOPES};
use hekatekey_identity::signing_key::SigningAlgorithm;
use serde::Serialize;
use serde_json::Value;
use utoipa::ToSchema;

use crate::auth::token_routes::{token_config, TokenConfig};
use crate::auth::HekatekeyState;
use crate::clients::settings::{ClientSettings, RegistrationPolicy};
use crate::{ApiError, ErrorResponse};

/// The claims UserInfo and ID tokens can carry.
pub const CLAIMS_SUPPORTED: &[&str] = &[
    "sub",
    "iss",
    "aud",
    "exp",
    "iat",
    "auth_time",
    "nonce",
    "acr",
    "amr",
    "azp",
    "sid",
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "email",
    "email_verified",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "phone_number",
    "phone_number_verified",
    "address",
    "updated_at",
    "org_id",
    "organizations",
];

/// Provider metadata (OpenID Connect Discovery §3, RFC 8414 §2).
#[derive(Serialize, ToSchema)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub introspection_endpoint: String,
    pub revocation_endpoint: String,
    /// RFC 9126 §5.
    pub pushed_authorization_request_endpoint: String,
    /// RFC 9126 §5: every authorization request must be pushed.
    pub require_pushed_authorization_requests: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub response_modes_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub acr_values_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub userinfo_signing_alg_values_supported: Vec<String>,
    /// JARM §4: the algorithms JWT-secured authorization responses are
    /// signed with (encryption is not offered, so its two lists are
    /// absent).
    pub authorization_signing_alg_values_supported: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub request_object_signing_alg_values_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub introspection_endpoint_auth_methods_supported: Vec<String>,
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    /// JWS algorithms accepted for `private_key_jwt` / `client_secret_jwt`
    /// (RFC 8414 §2; never `none`).
    pub token_endpoint_auth_signing_alg_values_supported: Vec<String>,
    pub introspection_endpoint_auth_signing_alg_values_supported: Vec<String>,
    /// RFC 9701 §7: the algorithms JWT introspection responses are signed
    /// with (encryption is not offered).
    pub introspection_signing_alg_values_supported: Vec<String>,
    pub revocation_endpoint_auth_signing_alg_values_supported: Vec<String>,
    /// Dynamic client registration (RFC 7591), unless disabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    /// Whether `https://` client ids (client ID metadata documents) are
    /// accepted.
    pub client_id_metadata_document_supported: bool,
    /// `request_uri` values must be pre-registered (`request_uris`).
    pub require_request_uri_registration: bool,
    pub require_signed_request_object: bool,
    /// Authorization grant profiles on top of the JWT-bearer grant (the
    /// Identity Assertion JWT Authorization Grant).
    pub authorization_grant_profiles_supported: Vec<String>,
    /// OpenID Connect Discovery. Keycloak's default is `none`, `login`,
    /// `consent` (`OIDCWellKnownProvider.getPromptValuesSupported`). It
    /// adds `create` only when the realm allows registration. Registration
    /// is not offered, so `create` stays off this list.
    pub prompt_values_supported: Vec<String>,
    pub display_values_supported: Vec<String>,
    pub claim_types_supported: Vec<String>,
    pub claims_supported: Vec<String>,
    pub claims_parameter_supported: bool,
    pub request_parameter_supported: bool,
    pub request_uri_parameter_supported: bool,
    pub ui_locales_supported: Vec<String>,
    /// PKCE (RFC 7636): `S256` only.
    pub code_challenge_methods_supported: Vec<String>,
    /// RFC 9207.
    pub authorization_response_iss_parameter_supported: bool,
    /// The `alg` access tokens are signed with (not a registered metadata
    /// name; kept for resource servers that read it).
    pub access_token_signing_alg_values_supported: Vec<String>,
    /// Vendor extension: the authorization endpoint accepts
    /// `organization=<id or slug>` (see docs/integration.md).
    pub organization_parameter_supported: bool,
    /// RFC 9449 §5.1: the algorithms accepted on DPoP proofs.
    pub dpop_signing_alg_values_supported: Vec<String>,
    /// RFC 9728 §4: the protected resources this server issues tokens for
    /// (the global entries of the resource registry).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub protected_resources: Vec<String>,
    /// RFC 8705 §3.3: certificate-bound access tokens are offered (while
    /// `mtls.enabled`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tls_client_certificate_bound_access_tokens: bool,
    /// RFC 8705 §5: where clients reach the endpoints with mutual TLS,
    /// when that is not the issuer's host (`mtlsBaseUrl`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtls_endpoint_aliases: Option<BTreeMap<String, String>>,
    /// Metadata other components add (registration endpoint, DPoP, …).
    #[serde(flatten)]
    #[schema(value_type = Object)]
    pub extra: BTreeMap<String, Value>,
}

/// The algorithms this server signs ID tokens, UserInfo, JARM and
/// introspection responses with, `default` first, then post-quantum before
/// classical.
pub(crate) fn signed_response_algorithms(default: SigningAlgorithm) -> Vec<String> {
    const ORDER: [SigningAlgorithm; 5] = [
        SigningAlgorithm::MlDsa65,
        SigningAlgorithm::MlDsa87,
        SigningAlgorithm::Es256,
        SigningAlgorithm::Ps256,
        SigningAlgorithm::Rs256,
    ];
    std::iter::once(default)
        .chain(ORDER.into_iter().filter(|alg| *alg != default))
        .map(|alg| alg.as_str().to_string())
        .collect()
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

/// The document for `config` with the deployment's API scope `catalog`,
/// client settings and provider settings.
pub fn discovery_document(
    config: &TokenConfig,
    catalog: &ScopeSet,
    clients: &ClientSettings,
    oauth: &crate::oauth::OAuthConfig,
) -> DiscoveryDocument {
    let mtls = &config.settings.mtls;
    let mut client_auth = strings(&[
        "client_secret_basic",
        "client_secret_post",
        "client_secret_jwt",
        "private_key_jwt",
    ]);
    if mtls.enabled {
        client_auth.extend(strings(&["tls_client_auth", "self_signed_tls_client_auth"]));
    }
    let mut token_auth = client_auth.clone();
    token_auth.push("none".to_string());
    let jws_algs: Vec<String> = JwsAlgorithm::ALL
        .iter()
        .map(|alg| alg.as_str().to_string())
        .collect();
    // What this server signs with, the configured response default first,
    // then the rest post-quantum first (ML-DSA, then ES256, PS256, RS256:
    // RS256 stays listed, OpenID Connect Discovery §3 requires it).
    let algs = signed_response_algorithms(config.settings.response_signing_algorithm);
    let mut scopes = strings(&OPENID_SCOPES);
    scopes.extend(catalog.to_stored());
    let mut grant_types = strings(&[
        "authorization_code",
        "refresh_token",
        "client_credentials",
        GRANT_JWT_BEARER,
    ]);
    if crate::keycloak::current().is_some() {
        grant_types.push(GRANT_PASSWORD.to_string());
    }
    if config.settings.exchange.enabled {
        grant_types.push(hekatekey_identity::delegation::TOKEN_EXCHANGE_GRANT.to_string());
    }
    let mut document = DiscoveryDocument {
        issuer: config.issuer.clone(),
        authorization_endpoint: config.endpoint_url("/oauth/authorize"),
        token_endpoint: config.endpoint_url("/oauth/token"),
        userinfo_endpoint: config.endpoint_url("/oauth/userinfo"),
        jwks_uri: config.endpoint_url("/.well-known/jwks.json"),
        introspection_endpoint: config.endpoint_url("/oauth/introspect"),
        revocation_endpoint: config.endpoint_url("/oauth/revoke"),
        pushed_authorization_request_endpoint: config.endpoint_url(super::par::PAR_PATH),
        require_pushed_authorization_requests: oauth.require_pushed_authorization_requests,
        scopes_supported: scopes,
        response_types_supported: strings(&["code", "none"]),
        // Keycloak's list (`OIDCWellKnownProvider.java:83`).
        response_modes_supported: strings(&[
            "query",
            "fragment",
            "form_post",
            "query.jwt",
            "fragment.jwt",
            "form_post.jwt",
            "jwt",
        ]),
        grant_types_supported: grant_types,
        acr_values_supported: strings(&ACR_VALUES),
        subject_types_supported: strings(&["public", "pairwise"]),
        id_token_signing_alg_values_supported: algs.clone(),
        userinfo_signing_alg_values_supported: algs.clone(),
        authorization_signing_alg_values_supported: algs.clone(),
        introspection_signing_alg_values_supported: algs,
        request_object_signing_alg_values_supported: if clients.request_by_value
            || clients.request_by_reference
        {
            jws_algs.clone()
        } else {
            Vec::new()
        },
        token_endpoint_auth_methods_supported: token_auth.clone(),
        introspection_endpoint_auth_methods_supported: client_auth,
        revocation_endpoint_auth_methods_supported: token_auth,
        token_endpoint_auth_signing_alg_values_supported: jws_algs.clone(),
        introspection_endpoint_auth_signing_alg_values_supported: jws_algs.clone(),
        revocation_endpoint_auth_signing_alg_values_supported: jws_algs,
        registration_endpoint: (clients.registration_policy != RegistrationPolicy::Disabled)
            .then(|| config.endpoint_url("/oauth/register")),
        client_id_metadata_document_supported: clients.metadata_documents_enabled,
        require_request_uri_registration: true,
        require_signed_request_object: clients.require_signed_request_object,
        authorization_grant_profiles_supported: vec![ID_JAG_PROFILE.to_string()],
        prompt_values_supported: strings(&["none", "login", "consent"]),
        display_values_supported: strings(&["page"]),
        claim_types_supported: strings(&["normal"]),
        claims_supported: strings(CLAIMS_SUPPORTED),
        claims_parameter_supported: true,
        request_parameter_supported: clients.request_by_value,
        request_uri_parameter_supported: clients.request_by_reference,
        ui_locales_supported: crate::ui::render::page_locales()
            .iter()
            .map(|locale| locale.tag().to_string())
            .collect(),
        code_challenge_methods_supported: strings(&["S256"]),
        authorization_response_iss_parameter_supported: true,
        access_token_signing_alg_values_supported: vec![config
            .settings
            .signing_algorithm
            .as_str()
            .to_string()],

        organization_parameter_supported: true,
        dpop_signing_alg_values_supported: config
            .settings
            .dpop
            .algorithms
            .iter()
            .map(|alg| alg.as_str().to_string())
            .collect(),
        protected_resources: Vec::new(),
        tls_client_certificate_bound_access_tokens: mtls.enabled,
        mtls_endpoint_aliases: None,
        extra: BTreeMap::new(),
    };
    document
        .extra
        .extend(crate::logout::discovery_metadata(|path| {
            config.endpoint_url(path)
        }));
    if let Some(base) = &mtls.base_url {
        document.mtls_endpoint_aliases =
            Some(mtls_endpoint_aliases(&document, &config.issuer, base));
    }
    if config.settings.pqc_only {
        restrict_to_pqc(&mut document);
    }
    document
}

/// Restrict every advertised signing algorithm list on `document` to
/// post-quantum signature algorithms (`ML-DSA-65`, `ML-DSA-87`) when
/// `tokens.pqcOnly` is enabled. For `*_endpoint_auth_signing_alg_values_supported`,
/// symmetric HMAC algorithms (`HS256`/`HS384`/`HS512`, >= 128-bit post-quantum
/// security under Grover's algorithm) remain aligned with `client_secret_jwt`
/// registration policy.
pub fn restrict_to_pqc(document: &mut DiscoveryDocument) {
    let auth_jws = |list: &mut Vec<String>| {
        list.retain(|alg| {
            JwsAlgorithm::parse(alg).is_some_and(|alg| alg.is_post_quantum() || alg.is_symmetric())
        })
    };
    auth_jws(&mut document.token_endpoint_auth_signing_alg_values_supported);
    auth_jws(&mut document.introspection_endpoint_auth_signing_alg_values_supported);
    auth_jws(&mut document.revocation_endpoint_auth_signing_alg_values_supported);
    let jws = |list: &mut Vec<String>| {
        list.retain(|alg| JwsAlgorithm::parse(alg).is_some_and(JwsAlgorithm::is_post_quantum))
    };
    jws(&mut document.request_object_signing_alg_values_supported);
    jws(&mut document.dpop_signing_alg_values_supported);
    let signed = |list: &mut Vec<String>| {
        list.retain(|alg| {
            SigningAlgorithm::parse(alg).is_some_and(SigningAlgorithm::is_post_quantum)
        })
    };
    signed(&mut document.id_token_signing_alg_values_supported);
    signed(&mut document.userinfo_signing_alg_values_supported);
    signed(&mut document.authorization_signing_alg_values_supported);
    signed(&mut document.introspection_signing_alg_values_supported);
    signed(&mut document.access_token_signing_alg_values_supported);
    if let Some(algs) = document
        .extra
        .get_mut("backchannel_authentication_request_signing_alg_values_supported")
        .and_then(serde_json::Value::as_array_mut)
    {
        algs.retain(|alg| {
            alg.as_str()
                .and_then(JwsAlgorithm::parse)
                .is_some_and(JwsAlgorithm::is_post_quantum)
        });
    }
}
/// A deployment under a FAPI 2.0 profile advertises only what its clients
/// may use (see `crate::fapi`): `private_key_jwt` and mutual TLS, PS256,
/// ES256 and EdDSA (PS256 and ES256 for what it signs), pushed
/// authorization requests only; and under Message Signing, signed request
/// objects and the JWT response modes.
pub fn restrict_to_fapi(document: &mut DiscoveryDocument, profile: crate::fapi::FapiProfile) {
    let methods = |list: &mut Vec<String>| {
        list.retain(|method| {
            hekatekey_identity::oauth_client::TokenEndpointAuthMethod::parse(method)
                .is_some_and(crate::fapi::is_fapi_auth_method)
        })
    };
    methods(&mut document.token_endpoint_auth_methods_supported);
    methods(&mut document.introspection_endpoint_auth_methods_supported);
    methods(&mut document.revocation_endpoint_auth_methods_supported);
    let jws = |list: &mut Vec<String>| list.retain(|alg| crate::fapi::is_fapi_algorithm_name(alg));
    jws(&mut document.token_endpoint_auth_signing_alg_values_supported);
    jws(&mut document.introspection_endpoint_auth_signing_alg_values_supported);
    jws(&mut document.revocation_endpoint_auth_signing_alg_values_supported);
    jws(&mut document.request_object_signing_alg_values_supported);
    jws(&mut document.dpop_signing_alg_values_supported);
    let signed = |list: &mut Vec<String>| {
        list.retain(|alg| SigningAlgorithm::parse(alg).is_some_and(SigningAlgorithm::is_fapi))
    };
    signed(&mut document.id_token_signing_alg_values_supported);
    signed(&mut document.userinfo_signing_alg_values_supported);
    signed(&mut document.authorization_signing_alg_values_supported);
    signed(&mut document.introspection_signing_alg_values_supported);
    document.require_pushed_authorization_requests = true;
    document
        .response_types_supported
        .retain(|response_type| response_type == "code");
    document
        .grant_types_supported
        .retain(|grant| grant != GRANT_PASSWORD);
    // FAPI-CIBA §5.2.2: poll and ping, signed with PS256, ES256 or EdDSA
    // (see `crate::oauth::ciba`).
    if let Some(modes) = document
        .extra
        .get_mut("backchannel_token_delivery_modes_supported")
        .and_then(serde_json::Value::as_array_mut)
    {
        modes.retain(|mode| mode != "push");
    }
    if let Some(algs) = document
        .extra
        .get_mut("backchannel_authentication_request_signing_alg_values_supported")
        .and_then(serde_json::Value::as_array_mut)
    {
        algs.retain(|alg| {
            alg.as_str()
                .is_some_and(crate::fapi::is_fapi_algorithm_name)
        });
    }
    if profile.signs_messages() {
        document.require_signed_request_object = true;
        document
            .response_modes_supported
            .retain(|mode| mode.ends_with("jwt"));
    }
}

/// Metadata members naming an endpoint a client may call with mutual TLS
/// (RFC 8705 §5), aliased when `mtlsBaseUrl` is set and the member is
/// present.
const MTLS_ALIASED_ENDPOINTS: [&str; 7] = [
    "token_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "device_authorization_endpoint",
    "userinfo_endpoint",
    "pushed_authorization_request_endpoint",
    "backchannel_authentication_endpoint",
];

/// `mtls_endpoint_aliases` for `document`: each aliasable endpoint it
/// publishes, at `base` instead of the issuer.
pub(crate) fn mtls_endpoint_aliases(
    document: &DiscoveryDocument,
    issuer: &str,
    base: &str,
) -> BTreeMap<String, String> {
    let json = serde_json::to_value(document).unwrap_or_default();
    MTLS_ALIASED_ENDPOINTS
        .iter()
        .filter_map(|name| {
            let url = json.get(*name)?.as_str()?;
            let path = url.strip_prefix(issuer)?;
            Some((name.to_string(), format!("{base}{path}")))
        })
        .collect()
}

/// The metadata response (cacheable for an hour).
pub async fn metadata_response(state: &HekatekeyState) -> Result<Response, ApiError> {
    let config = token_config(state, None).await?.ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "access tokens are not configured on this deployment: set the `issuer` or `publicUrl` setting",
        )
    })?;
    let settings = match crate::keycloak::current() {
        Some(realm) => state.org_settings(realm.org_id).await?,
        None => state.global_settings().await?,
    };
    let catalog = settings.scope_catalog.scopes().clone();
    let mut document = discovery_document(&config, &catalog, &settings.clients, &settings.oauth);
    if let Some(realm) = crate::keycloak::current() {
        if let Ok(doc) = realm.keycloak().realm_document(realm.org_id).await {
            let map = hekatekey_identity::oidc::AcrLoaMap::from_attributes(doc.get("attributes"));
            for key in map.keys() {
                if !document
                    .acr_values_supported
                    .iter()
                    .any(|existing| existing == key)
                {
                    document.acr_values_supported.push(key.to_string());
                }
            }
        }
        crate::keycloak::admin::scopes::seed(state.keycloak(), realm.org_id)
            .await
            .map_err(|e| crate::internal_error("the realm's client scopes", e))?;
        let rows = state
            .keycloak()
            .client_scopes(realm.org_id)
            .await
            .map_err(|e| crate::internal_error("the realm's client scopes", e))?;
        document.scopes_supported = hekatekey_identity::keycloak_storage::discovery_scopes(
            &rows,
            &document.scopes_supported,
        );
    }
    // RFC 9728 §4: the deployment-wide registrations (an organization's
    // own resources are its business).
    document.protected_resources = super::resources::registered_resources(state, None).await?;
    super::grant_settings::advertise(&mut document, &config, &settings.grants);
    if settings.fapi_profile.is_fapi() {
        restrict_to_fapi(&mut document, settings.fapi_profile);
    }
    if settings.tokens.pqc_only {
        restrict_to_pqc(&mut document);
    }
    let mut response = Json(document).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    Ok(response)
}

/// OpenID Connect Discovery.
#[utoipa::path(get, path = "/.well-known/openid-configuration", security(()), tag = "tokens",
    responses((status = 200, description = "Provider metadata", body = DiscoveryDocument),
              (status = 404, description = "Not configured", body = ErrorResponse)))]
pub async fn openid_configuration(
    State(state): State<HekatekeyState>,
) -> Result<Response, ApiError> {
    metadata_response(&state).await
}

/// The issuer's path (`/tenant`), empty for none.
pub fn issuer_path(issuer: &str) -> String {
    url::Url::parse(issuer)
        .map(|url| url.path().trim_end_matches('/').to_string())
        .unwrap_or_default()
}

fn not_found() -> Response {
    ApiError::new(StatusCode::NOT_FOUND, "no such metadata document").into_response()
}

/// `/.well-known/openid-configuration/{issuer-path}` (path insertion).
pub async fn openid_configuration_for_issuer_path(
    State(state): State<HekatekeyState>,
    axum::extract::Path(requested): axum::extract::Path<String>,
) -> Response {
    let config = match token_config(&state, None).await {
        Ok(Some(config)) => config,
        Ok(None) => return not_found(),
        Err(e) => return e.into_response(),
    };
    let expected = issuer_path(&config.issuer);
    if expected.is_empty() || expected.trim_start_matches('/') != requested.trim_end_matches('/') {
        return not_found();
    }
    metadata_response(&state).await.into_response()
}

/// The router's fallback: `/{issuer-path}/.well-known/openid-configuration`
/// and `/{issuer-path}/.well-known/oauth-authorization-server` (path
/// appending) for an issuer with a path; 404 for everything else.
pub async fn fallback(State(state): State<HekatekeyState>, uri: Uri) -> Response {
    let path = uri.path().trim_end_matches('/');
    let prefix = path
        .strip_suffix("/.well-known/openid-configuration")
        .or_else(|| path.strip_suffix("/.well-known/oauth-authorization-server"));
    if let Some(prefix) = prefix.filter(|p| !p.is_empty()) {
        if let Ok(Some(config)) = token_config(&state, None).await {
            if issuer_path(&config.issuer) == prefix {
                return metadata_response(&state).await.into_response();
            }
        }
    }
    let mut response = (
        StatusCode::NOT_FOUND,
        Json(ErrorResponse {
            error: "not found".to_string(),
            code: None,
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> TokenConfig {
        TokenConfig::new("https://id.example.test/")
    }

    // req: oidc-discovery-3-a, oidc-discovery-3-d, oidc-discovery-3-e, oidc-discovery-3-g, oidc-discovery-3-p, oidc-discovery-3-v, oidc-discovery-3-w, oidc-discovery-3-x, oidc-discovery-3-n, oidc-core-8-a, rfc8414-2-a, rfc8414-2-b, rfc8414-2-c, rfc8414-2-d, rfc8414-2-g, rfc9207-2.3-c, oauth-2.1-7.10-a, rfc8414-2-k, rfc8414-2-m, rfc8414-2-o, oidc-discovery-3-ah
    // req: rfc9700-2.1.2-a, rfc9700-2.1.1-g, rfc9700-4.7.1-a
    #[test]
    fn the_metadata_advertises_the_provider() {
        let catalog = ScopeSet::parse(&["reports:read"]).unwrap();
        let clients = crate::settings::EffectiveSettings::default().clients;
        let oauth = crate::settings::EffectiveSettings::default().oauth;
        let doc = discovery_document(&config(), &catalog, &clients, &oauth);
        let json = serde_json::to_value(&doc).unwrap();
        assert_eq!(json["issuer"], "https://id.example.test");
        assert_eq!(
            json["authorization_endpoint"],
            "https://id.example.test/oauth/authorize"
        );
        assert_eq!(
            json["token_endpoint"],
            "https://id.example.test/oauth/token"
        );
        assert_eq!(
            json["userinfo_endpoint"],
            "https://id.example.test/oauth/userinfo"
        );
        assert_eq!(
            json["jwks_uri"],
            "https://id.example.test/.well-known/jwks.json"
        );
        assert_eq!(
            json["response_types_supported"],
            serde_json::json!(["code", "none"])
        );
        assert_eq!(
            json["prompt_values_supported"],
            serde_json::json!(["none", "login", "consent"])
        );
        assert!(!json["response_types_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| {
                matches!(
                    value.as_str(),
                    Some(
                        "token"
                            | "id_token"
                            | "id_token token"
                            | "code id_token"
                            | "code token"
                            | "code id_token token"
                    )
                )
            }));
        assert_eq!(
            json["subject_types_supported"],
            serde_json::json!(["public", "pairwise"])
        );
        assert_eq!(
            json["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );
        assert_eq!(json["authorization_response_iss_parameter_supported"], true);
        assert!(json["id_token_signing_alg_values_supported"]
            .as_array()
            .unwrap()
            .contains(&"RS256".into()));
        let scopes = json["scopes_supported"].as_array().unwrap();
        for scope in ["openid", "offline_access", "profile", "reports:read"] {
            assert!(scopes.contains(&scope.into()), "{scope}");
        }
        for algs in [
            "token_endpoint_auth_signing_alg_values_supported",
            "introspection_endpoint_auth_signing_alg_values_supported",
            "revocation_endpoint_auth_signing_alg_values_supported",
        ] {
            let listed = json[algs].as_array().unwrap();
            assert!(!listed.is_empty(), "{algs}");
            assert!(!listed.contains(&"none".into()), "{algs}");
        }
        assert_eq!(json["organization_parameter_supported"], true);
        assert_eq!(
            json["dpop_signing_alg_values_supported"],
            serde_json::json!([
                "RS256",
                "RS384",
                "RS512",
                "PS256",
                "PS384",
                "PS512",
                "ES256",
                "ES384",
                "ES512",
                "EdDSA",
                "ML-DSA-65",
                "ML-DSA-87"
            ])
        );
        let grants = json["grant_types_supported"].as_array().unwrap();
        assert!(grants.contains(&"urn:ietf:params:oauth:grant-type:token-exchange".into()));
        assert!(!grants.contains(&"implicit".into()) && !grants.contains(&"password".into()));
    }

    // req: rfc9126-2-a, rfc9126-2-b, rfc9126-5-a
    #[test]
    fn the_pushed_authorization_request_endpoint_is_published() {
        let settings = crate::settings::EffectiveSettings::default();
        let mut oauth = settings.oauth.clone();
        let doc = discovery_document(&config(), &ScopeSet::empty(), &settings.clients, &oauth);
        let json = serde_json::to_value(&doc).unwrap();
        // Under the issuer, which settings validation keeps https (except
        // on loopback, for development).
        assert_eq!(
            json["pushed_authorization_request_endpoint"],
            "https://id.example.test/oauth/par"
        );
        assert_eq!(json["require_pushed_authorization_requests"], false);
        oauth.require_pushed_authorization_requests = true;
        let mut with_alias = config();
        with_alias.settings.mtls.enabled = true;
        with_alias.settings.mtls.base_url = Some("https://mtls.id.example.test".into());
        let doc = discovery_document(&with_alias, &ScopeSet::empty(), &settings.clients, &oauth);
        let json = serde_json::to_value(&doc).unwrap();
        assert_eq!(json["require_pushed_authorization_requests"], true);
        assert_eq!(
            json["mtls_endpoint_aliases"]["pushed_authorization_request_endpoint"],
            "https://mtls.id.example.test/oauth/par"
        );
    }

    // req: rfc8414-3.2-b, oidc-discovery-4.2-c
    #[test]
    fn empty_lists_are_omitted() {
        let mut clients = crate::settings::EffectiveSettings::default().clients;
        clients.request_by_value = false;
        clients.request_by_reference = false;
        let oauth = crate::settings::EffectiveSettings::default().oauth;
        let doc = discovery_document(&config(), &ScopeSet::empty(), &clients, &oauth);
        let json = serde_json::to_value(&doc).unwrap();
        for (key, value) in json.as_object().unwrap() {
            if let Some(list) = value.as_array() {
                assert!(!list.is_empty(), "{key} is an empty list");
            }
        }
        assert!(json
            .get("request_object_signing_alg_values_supported")
            .is_none());
    }

    #[test]
    fn issuer_paths_are_extracted() {
        assert_eq!(issuer_path("https://id.example.com"), "");
        assert_eq!(issuer_path("https://id.example.com/tenant"), "/tenant");
        assert_eq!(issuer_path("https://id.example.com/a/b/"), "/a/b");
    }
}
