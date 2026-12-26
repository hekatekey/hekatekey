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
mod client;
pub mod flow;
pub(crate) mod token;

use std::time::Duration as StdDuration;

use axum::http::StatusCode;
use hekatekey_core::Error;
use hekatekey_identity::broker::microsoft::Tenant;
use hekatekey_identity::broker::{
    broker_secret_label, discovery_url_for_issuer, microsoft, parse_discovery_document,
    validate_alias, validate_provider_fields, ClientAuthMethod, IdentityProvider,
    NewIdentityProvider, ProviderConfigValidation, ProviderPreset, ProviderSettings, MAX_ALIAS_LEN,
};
use hekatekey_identity::saml::models::SamlIdentityProvider;
use serde_json::Value;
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
    pub settings: ProviderSettings,
    /// When `true`, fetch `{issuer_url}/.well-known/openid-configuration` to
    /// populate any omitted endpoints.
    pub discover: bool,
}

/// The alias `kc_idp_hint` names. An empty one asks for the sign-in page,
/// whatever the default provider.
pub(crate) fn parse_hint(raw: &str) -> Option<String> {
    Some(raw.trim().to_ascii_lowercase()).filter(|alias| alias.len() <= MAX_ALIAS_LEN)
}

/// A provider the sign-in page offers.
pub(crate) struct Offered {
    pub alias: String,
    pub display_name: String,
    pub preset: &'static str,
    /// Not on the page: only a hint names it.
    pub hidden: bool,
    /// Where a sign-in goes when nothing else is said.
    pub is_default: bool,
}

/// The enabled identity providers of organization `org_id`, of both
/// protocols, by name, the hidden ones included.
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
            hidden: p.settings.hide_on_login,
            is_default: p.settings.default_provider,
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
        hidden: false,
        is_default: false,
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

fn refused(error: impl std::fmt::Display) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, error.to_string())
}

fn origin(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    Some(url.origin().ascii_serialization())
}

/// The JSON document a provider describes itself with.
async fn metadata(state: &HekatekeyState, url: &str) -> Result<Value, ApiError> {
    let fetched = get_json(state.oauth.fetcher.as_ref(), url, BROKER_FETCH_LIMITS).await;
    fetched
        .map(|(document, _)| document)
        .map_err(|e| refused(format!("reading {url} failed: {e}")))
}

/// Resolve preset defaults, optionally run OIDC Discovery (SSRF-safe),
/// validate URLs & fields, and envelope-encrypt `client_secret` under the
/// deployment's sealed root key.
///
/// An endpoint that is only what the preset or the settings said before
/// follows them when they change.
pub(crate) async fn prepare_provider(
    state: &HekatekeyState,
    org_id: Uuid,
    provider_id: Uuid,
    input: ProviderInput,
    existing: Option<&IdentityProvider>,
) -> Result<NewIdentityProvider, ApiError> {
    let alias = validate_alias(&input.alias).map_err(refused)?;
    let preset = input.preset;
    let settings = input.settings.normalized();
    let display_name =
        non_empty(input.display_name).unwrap_or_else(|| preset.display_name().to_string());

    let known = preset.endpoints(&settings);
    let asks = preset.authorization_server_metadata_url(&settings);
    let moved_from =
        existing.filter(|e| e.provider_preset != preset || !e.settings.same_place(&settings));
    let given = |value: Option<String>, stored: Option<&str>, derived: bool| {
        let follows = moved_from.is_some() && derived;
        non_empty(value).filter(|v| !follows || Some(v.as_str()) != stored)
    };
    let mut issuer_url = given(
        input.issuer_url,
        moved_from.map(|e| e.issuer_url.as_str()),
        known.issuer.is_some(),
    );
    let mut authorization_endpoint = given(
        input.authorization_endpoint,
        moved_from.map(|e| e.authorization_endpoint.as_str()),
        known.authorization.is_some() || asks.is_some(),
    );
    let mut token_endpoint = given(
        input.token_endpoint,
        moved_from.map(|e| e.token_endpoint.as_str()),
        known.token.is_some() || asks.is_some(),
    );
    let mut jwks_uri = given(
        input.jwks_uri,
        moved_from.and_then(|e| e.jwks_uri.as_deref()),
        known.jwks.is_some(),
    );
    let mut userinfo_endpoint = given(
        input.userinfo_endpoint,
        moved_from.and_then(|e| e.userinfo_endpoint.as_deref()),
        known.userinfo.is_some(),
    );

    if preset == ProviderPreset::GenericOauth2 {
        // An issuer that only is where the server was goes with the server.
        let stood_for = existing.filter(|e| {
            e.provider_preset == preset
                && origin(&e.authorization_endpoint) == Some(e.issuer_url.clone())
        });
        issuer_url = issuer_url.filter(|given| stood_for.is_none_or(|e| &e.issuer_url != given));
    }

    let mut discover = input.discover && preset.signs_id_tokens();
    if preset == ProviderPreset::Microsoft {
        // The tenant decides who may sign in, so nothing contradicts it.
        let stored = existing.filter(|_| moved_from.is_none());
        let unchanged = stored.is_some_and(|e| Some(&e.issuer_url) == issuer_url.as_ref());
        if settings.tenant_id.is_some() && !unchanged {
            let mut told = known.issuer.clone().unwrap_or_default();
            if microsoft::tenant(&told) == Tenant::Domain {
                let document = metadata(state, &microsoft::tenant_metadata_url(&told)).await?;
                told = microsoft::tenant_issuer(&told, &document).map_err(refused)?;
            }
            if issuer_url.is_some_and(|given| given != told) {
                return Err(refused("the issuer is not that of the tenant"));
            }
            issuer_url = Some(told);
        }
        // The document of many directories names none.
        let issuer = issuer_url.as_deref().or(known.issuer.as_deref());
        discover &= issuer.is_some_and(|i| microsoft::tenant(i) == Tenant::Directory);
    }

    // Optional OIDC Discovery via SSRF-safe fetcher.
    let missing = authorization_endpoint.is_none() || token_endpoint.is_none();
    if discover && (missing || jwks_uri.is_none()) {
        let issuer = issuer_url.clone().or_else(|| known.issuer.clone());
        let issuer = issuer.ok_or_else(|| refused("issuerUrl is required"))?;
        let url = discovery_url_for_issuer(&issuer).map_err(refused)?;
        let document = metadata(state, &url).await?;
        let discovered = parse_discovery_document(&issuer, &document).map_err(refused)?;
        issuer_url = Some(discovered.issuer);
        authorization_endpoint.get_or_insert(discovered.authorization_endpoint);
        token_endpoint.get_or_insert(discovered.token_endpoint);
        jwks_uri.get_or_insert(discovered.jwks_uri);
        userinfo_endpoint = userinfo_endpoint.or(discovered.userinfo_endpoint);
    }
    if let Some(url) = asks.filter(|_| missing) {
        let document = metadata(state, &url).await?;
        let told = |name: &str| {
            let value = document.get(name).and_then(Value::as_str);
            value.map(str::to_string)
        };
        authorization_endpoint = authorization_endpoint.or_else(|| told("authorization_endpoint"));
        token_endpoint = token_endpoint.or_else(|| told("token_endpoint"));
    }

    let authorization_endpoint = authorization_endpoint
        .or(known.authorization)
        .ok_or_else(|| refused("authorizationEndpoint is required"))?;
    let token_endpoint = token_endpoint
        .or(known.token)
        .ok_or_else(|| refused("tokenEndpoint is required"))?;
    let issuer_url = issuer_url
        .or(known.issuer)
        // An OAuth 2.0 server need not have an issuer.
        .or_else(|| {
            let oauth2 = preset == ProviderPreset::GenericOauth2;
            origin(&authorization_endpoint).filter(|_| oauth2)
        })
        .ok_or_else(|| refused("issuerUrl is required"))?;
    let jwks_uri = jwks_uri.or(known.jwks).filter(|_| preset.signs_id_tokens());
    let userinfo_endpoint = userinfo_endpoint.or(known.userinfo);

    let client_id = input.client_id.trim().to_string();
    let scopes = input.scopes.unwrap_or_default();
    let mut scopes: Vec<String> = scopes
        .iter()
        .flat_map(|item| item.split_whitespace().map(str::to_string))
        .collect();
    let of_before = existing.is_some_and(|e| e.provider_preset != preset && e.scopes == scopes);
    if scopes.is_empty() || of_before {
        scopes = preset
            .default_scopes()
            .iter()
            .map(|s| s.to_string())
            .collect();
    }

    validate_provider_fields(&ProviderConfigValidation {
        alias: &alias,
        display_name: &display_name,
        preset,
        issuer_url: &issuer_url,
        authorization_endpoint: &authorization_endpoint,
        token_endpoint: &token_endpoint,
        jwks_uri: jwks_uri.as_deref(),
        userinfo_endpoint: userinfo_endpoint.as_deref(),
        client_id: &client_id,
        scopes: &scopes,
        settings: &settings,
    })
    .map_err(refused)?;

    let encrypted_client_secret = match input.client_secret.as_deref() {
        None => match existing {
            // The kept secret goes only where, and as, it was meant to go.
            Some(before)
                if before.encrypted_client_secret.is_some()
                    && (before.token_endpoint != token_endpoint
                        || before.client_id != client_id
                        || before.provider_preset != preset
                        || !before.settings.secret_goes_the_same_way(&settings, preset)) =>
            {
                return Err(refused(
                    "the client secret must be entered again when the kind of provider, the \
                     token endpoint, the client id or the client authentication changes",
                ))
            }
            Some(before) => before.encrypted_client_secret.clone(),
            None => None,
        },
        Some("") => None,
        Some(raw) => {
            settings.check_secret(raw).map_err(refused)?;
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
    let method = settings.client_auth(preset);
    if encrypted_client_secret.is_none()
        && (settings.secret_is_apple_key() || method != ClientAuthMethod::ClientSecretPost)
    {
        return Err(refused(format!(
            "{} needs a client secret",
            method.as_str()
        )));
    }

    Ok(NewIdentityProvider {
        id: provider_id,
        org_id,
        alias,
        display_name,
        provider_preset: preset,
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
        settings,
    })
}

/// Store the changes to `before`. The tokens kept are forgotten when they no
/// longer should be, or would be refreshed elsewhere.
pub(crate) async fn update_provider(
    state: &HekatekeyState,
    before: &IdentityProvider,
    prepared: NewIdentityProvider,
) -> Result<IdentityProvider, Error> {
    let store = &state.storage.identity_providers;
    let updated = store
        .update(before.org_id, &before.alias, prepared.into())
        .await?;
    let kept = updated.settings.store_tokens
        && updated.token_endpoint == before.token_endpoint
        && updated.client_id == before.client_id;
    if before.settings.store_tokens && !kept {
        let tokens = &state.storage.broker_tokens;
        tokens.forget(before.org_id, before.id).await?;
    }
    Ok(updated)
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
