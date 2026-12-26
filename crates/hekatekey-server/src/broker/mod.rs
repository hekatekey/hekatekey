//! Upstream OIDC Identity Brokering & Social Login over HTTP:
//!
//! - [`admin`]: organization Identity Provider CRUD under
//!   `/organizations/current/identity-providers` (and shared preparation logic
//!   for the Keycloak Admin API compatibility layer).
//! - [`flow`]: the browser redirect and callback endpoints
//!   (`GET /auth/broker/{org}/{alias}/login`,
//!   `GET /auth/broker/{org}/{alias}/callback`, and Keycloak realm aliases
//!   `/realms/{realm}/broker/{alias}/login` and `/endpoint`).

pub(crate) mod account;
pub mod admin;
pub mod flow;
mod freshness;

use std::time::Duration as StdDuration;

use axum::http::StatusCode;
use hekatekey_identity::broker::{
    broker_secret_label, discovery_url_for_issuer, parse_discovery_document, validate_alias,
    validate_provider_fields, IdentityProvider, ProviderConfigValidation, ProviderPreset,
    MAX_ALIAS_LEN,
};
use hekatekey_identity::saml::models::SamlIdentityProvider;
use hekatekey_identity::signing_key::SealedPrivateKey;
use uuid::Uuid;

use crate::clients::fetch::{get_json, FetchLimits};
use crate::{internal_error, ApiError, HekatekeyState};

/// Bounds for upstream discovery, token exchange, and userinfo fetches.
pub(crate) const BROKER_FETCH_LIMITS: FetchLimits = FetchLimits {
    max_bytes: 256 * 1024,
    timeout: StdDuration::from_secs(10),
};

/// Input to create or update an Identity Provider, shared between the native
/// HekateKey API and the Keycloak Admin API.
#[derive(Clone, Debug)]
pub(crate) struct ProviderInput {
    pub alias: String,
    pub display_name: Option<String>,
    pub preset: ProviderPreset,
    pub issuer_url: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    /// `None` = keep existing secret on update (no secret on create);
    /// `Some("")` = clear secret; `Some(secret)` = envelope-encrypt under KEK.
    pub client_secret: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub enabled: bool,
    pub jit_provisioning: bool,
    pub link_by_verified_email: bool,
    /// When `true`, fetch `{issuer_url}/.well-known/openid-configuration` to
    /// populate any omitted endpoints.
    pub discover: bool,
}

/// Validated, normalized provider fields ready for persistence.
pub(crate) struct PreparedProvider {
    pub alias: String,
    pub display_name: String,
    pub preset: ProviderPreset,
    pub issuer_url: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    pub encrypted_client_secret: Option<SealedPrivateKey>,
    pub scopes: Vec<String>,
    pub enabled: bool,
    pub jit_provisioning: bool,
    pub link_by_verified_email: bool,
}

/// The alias `kc_idp_hint` names.
pub(crate) fn parse_hint(raw: &str) -> Option<String> {
    Some(raw.trim().to_ascii_lowercase())
        .filter(|alias| !alias.is_empty() && alias.len() <= MAX_ALIAS_LEN)
}

/// A provider the sign-in page offers.
pub(crate) struct Offered {
    pub alias: String,
    pub display_name: String,
    pub preset: &'static str,
}

/// The enabled identity providers of organization `org_id`, of both
/// protocols, by name.
pub(crate) async fn offered(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<Vec<Offered>, ApiError> {
    let failed = |e| internal_error("listing identity providers", e);
    let mut offered: Vec<Offered> = state
        .storage
        .identity_providers
        .list_enabled(org_id)
        .await
        .map_err(failed)?
        .into_iter()
        .map(|p| Offered {
            alias: p.alias,
            display_name: p.display_name,
            preset: p.provider_preset.as_str(),
        })
        .collect();
    let saml = state
        .saml
        .store
        .list_providers(org_id)
        .await
        .map_err(failed)?;
    offered.extend(saml.into_iter().filter(|p| p.enabled).map(|p| Offered {
        alias: p.alias,
        display_name: p.display_name,
        preset: "saml",
    }));
    offered.sort_by_key(|p| p.display_name.to_lowercase());
    Ok(offered)
}

/// Where a browser starts to sign in with provider `alias` of `org_id`, for
/// `interaction`. `base` is the issuer, or its path.
pub(crate) fn sign_in_url(base: &str, org_id: Uuid, alias: &str, interaction: Uuid) -> String {
    let base = base.trim_end_matches('/');
    if crate::keycloak::current().is_some() {
        format!("{base}/broker/{alias}/login?interaction={interaction}")
    } else {
        format!("{base}/auth/broker/{org_id}/{alias}/login?interaction={interaction}")
    }
}

/// Whether organization `org_id` has a provider `alias`, of either protocol.
pub(crate) async fn alias_taken(
    state: &HekatekeyState,
    org_id: Uuid,
    alias: &str,
) -> Result<bool, ApiError> {
    let failed = |e| internal_error("checking an identity provider alias", e);
    let oidc = state.storage.identity_providers.get_by_alias(org_id, alias);
    if oidc.await.map_err(failed)?.is_some() {
        return Ok(true);
    }
    let saml = state.saml.store.get_provider_by_alias(org_id, alias);
    Ok(saml.await.map_err(failed)?.is_some())
}

/// The enabled SAML provider `alias` of organization `org_id`.
pub(crate) async fn saml_provider(
    state: &HekatekeyState,
    org_id: Uuid,
    alias: &str,
) -> Result<Option<SamlIdentityProvider>, ApiError> {
    state
        .saml
        .store
        .get_provider_by_alias(org_id, alias)
        .await
        .map(|provider| provider.filter(|p| p.enabled))
        .map_err(|e| internal_error("loading a SAML provider", e))
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Resolve preset defaults, optionally run OIDC Discovery (SSRF-safe),
/// validate URLs & fields, and envelope-encrypt `client_secret` under the
/// deployment's sealed root key.
pub(crate) async fn prepare_provider(
    state: &HekatekeyState,
    org_id: Uuid,
    provider_id: Uuid,
    input: ProviderInput,
    existing: Option<&IdentityProvider>,
) -> Result<PreparedProvider, ApiError> {
    let alias = validate_alias(&input.alias)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    let defaults = input.preset.defaults();
    let display_name =
        non_empty(input.display_name).unwrap_or_else(|| defaults.display_name.to_string());

    let mut issuer_url = non_empty(input.issuer_url)
        .or_else(|| defaults.issuer_url.map(str::to_string))
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "issuerUrl is required"))?;
    let mut authorization_endpoint = non_empty(input.authorization_endpoint);
    let mut token_endpoint = non_empty(input.token_endpoint);
    let mut jwks_uri = non_empty(input.jwks_uri);
    let mut userinfo_endpoint = non_empty(input.userinfo_endpoint);

    // Optional OIDC Discovery via SSRF-safe fetcher.
    if input.discover
        && (authorization_endpoint.is_none() || token_endpoint.is_none() || jwks_uri.is_none())
    {
        let discovery_url = discovery_url_for_issuer(&issuer_url)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
        let (doc, _) = get_json(
            state.oauth.fetcher.as_ref(),
            &discovery_url,
            BROKER_FETCH_LIMITS,
        )
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("OIDC discovery failed: {e}"),
            )
        })?;
        let discovered = parse_discovery_document(&issuer_url, &doc)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
        issuer_url = discovered.issuer;
        authorization_endpoint.get_or_insert(discovered.authorization_endpoint);
        token_endpoint.get_or_insert(discovered.token_endpoint);
        jwks_uri.get_or_insert(discovered.jwks_uri);
        if userinfo_endpoint.is_none() {
            userinfo_endpoint = discovered.userinfo_endpoint;
        }
    }

    let authorization_endpoint = authorization_endpoint
        .or_else(|| defaults.authorization_endpoint.map(str::to_string))
        .ok_or_else(|| {
            ApiError::new(StatusCode::BAD_REQUEST, "authorizationEndpoint is required")
        })?;
    let token_endpoint = token_endpoint
        .or_else(|| defaults.token_endpoint.map(str::to_string))
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "tokenEndpoint is required"))?;
    let jwks_uri = jwks_uri.or_else(|| defaults.jwks_uri.map(str::to_string));
    let userinfo_endpoint =
        userinfo_endpoint.or_else(|| defaults.userinfo_endpoint.map(str::to_string));

    let client_id = input.client_id.trim().to_string();
    let scopes: Vec<String> = match input.scopes {
        Some(list) if !list.is_empty() => list
            .into_iter()
            .flat_map(|item| {
                item.split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .collect(),
        _ => defaults
            .default_scopes
            .iter()
            .map(|s| s.to_string())
            .collect(),
    };

    validate_provider_fields(&ProviderConfigValidation {
        alias: &alias,
        display_name: &display_name,
        preset: input.preset,
        issuer_url: &issuer_url,
        authorization_endpoint: &authorization_endpoint,
        token_endpoint: &token_endpoint,
        jwks_uri: jwks_uri.as_deref(),
        userinfo_endpoint: userinfo_endpoint.as_deref(),
        client_id: &client_id,
        scopes: &scopes,
    })
    .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;

    let encrypted_client_secret = match input.client_secret {
        None => match existing {
            // The kept secret goes only where it was meant to go.
            Some(before)
                if before.encrypted_client_secret.is_some()
                    && (before.token_endpoint != token_endpoint
                        || before.client_id != client_id) =>
            {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "the client secret must be entered again when the token endpoint or the \
                     client id changes",
                ))
            }
            Some(before) => before.encrypted_client_secret.clone(),
            None => None,
        },
        Some(raw) if raw.is_empty() => None,
        Some(raw) => {
            if state.is_sealed() {
                return Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "this server is sealed; unseal it before storing encrypted provider secrets",
                ));
            }
            let label = broker_secret_label(org_id, provider_id);
            let sealed = state
                .tokens
                .seal_secret(&label, raw.as_bytes())
                .map_err(|e| internal_error("sealing upstream client secret", e))?;
            Some(sealed)
        }
    };

    Ok(PreparedProvider {
        alias,
        display_name,
        preset: input.preset,
        issuer_url,
        authorization_endpoint,
        token_endpoint,
        jwks_uri,
        userinfo_endpoint,
        client_id,
        encrypted_client_secret,
        scopes,
        enabled: input.enabled,
        jit_provisioning: input.jit_provisioning,
        link_by_verified_email: input.link_by_verified_email,
    })
}

/// Resolve an organization identifier from a URL path segment: either a UUID
/// or an organization slug.
pub(crate) async fn resolve_org_id(
    state: &HekatekeyState,
    raw: &str,
) -> Result<Option<Uuid>, ApiError> {
    if let Ok(org_id) = Uuid::parse_str(raw) {
        return Ok(state.orgs_exists(org_id).await?.then_some(org_id));
    }
    state
        .provider
        .oidc
        .organization_by_slug(raw)
        .await
        .map(|found| found.map(|(org_id, _)| org_id))
        .map_err(|e| internal_error("organization lookup", e))
}
