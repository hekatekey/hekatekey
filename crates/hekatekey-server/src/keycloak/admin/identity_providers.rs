//! Keycloak Admin REST API compatibility for Identity Providers:
//!
//! - `GET  /admin/realms/{realm}/identity-provider/instances`
//! - `POST /admin/realms/{realm}/identity-provider/instances`
//! - `GET  /admin/realms/{realm}/identity-provider/instances/{alias}`
//! - `PUT  /admin/realms/{realm}/identity-provider/instances/{alias}`
//! - `DELETE /admin/realms/{realm}/identity-provider/instances/{alias}`
//!
//! Translates Keycloak's `IdentityProviderRepresentation` JSON shape onto
//! HekateKey's [`hekatekey_identity::broker::IdentityProviderStore`]. Secrets
//! are envelope-encrypted under the sealed root key and masked as `"**********"`
//! on read (preserving the existing encrypted secret when `"**********"` or
//! absent is sent back on `PUT`, unless the token endpoint, the client id or the
//! client authentication changes, matching Keycloak's behavior).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    ClaimFilter, ClientAuthMethod, IdentityProvider, NewIdentityProvider, ProviderPreset,
    ProviderSettings,
};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{created, db, log_without_effect, object, without_effect, Admin, KcError, KcResult};
use crate::auth::login_hardening::{self, ClientContext};
use crate::broker::{prepare_provider, ProviderInput};
use crate::HekatekeyState;

/// What Keycloak shows in place of a stored secret.
pub(super) const MASKED_SECRET: &str = "**********";

/// The settings that are a text in Keycloak's `config`, by its names.
fn config_texts(settings: &mut ProviderSettings) -> [(&'static str, &mut Option<String>); 16] {
    let claims = &mut settings.claims;
    [
        (
            "clientAssertionSigningAlg",
            &mut settings.client_assertion_alg,
        ),
        (
            "clientAssertionAudience",
            &mut settings.client_assertion_audience,
        ),
        ("teamId", &mut settings.team_id),
        ("keyId", &mut settings.key_id),
        ("tenantId", &mut settings.tenant_id),
        ("hostedDomain", &mut settings.hosted_domain),
        ("userIDClaim", &mut claims.subject),
        ("userNameClaim", &mut claims.username),
        ("fullNameClaim", &mut claims.name),
        ("givenNameClaim", &mut claims.given_name),
        ("familyNameClaim", &mut claims.family_name),
        ("emailClaim", &mut claims.email),
        ("baseUrl", &mut settings.base_url),
        ("apiUrl", &mut settings.api_url),
        ("key", &mut settings.request_key),
        ("fetchedFields", &mut settings.profile_fields),
    ]
}

/// The settings that are on or off in Keycloak's `config`.
fn config_switches(settings: &mut ProviderSettings) -> [(&'static str, &mut bool); 4] {
    [
        ("confirmsEmails", &mut settings.confirms_emails),
        ("shareRefreshToken", &mut settings.share_refresh_token),
        ("offlineAccess", &mut settings.offline_access),
        ("sandbox", &mut settings.sandbox),
    ]
}

/// The settings outside `config`.
fn switches(settings: &mut ProviderSettings) -> [(&'static str, &mut bool); 4] {
    [
        ("storeToken", &mut settings.store_tokens),
        ("addReadTokenRoleOnCreate", &mut settings.grant_read_token),
        ("authenticateByDefault", &mut settings.default_provider),
        ("hideOnLogin", &mut settings.hide_on_login),
    ]
}

/// What Keycloak would do and this server does not: refused, not ignored.
const UNSUPPORTED: [&str; 3] = ["userIp", "jwtX509HeadersEnabled", "doNotStoreUsers"];

/// The other members of `config` this server reads.
const CONFIG_KNOWN: [&str; 16] = [
    "issuer",
    "authorizationUrl",
    "tokenUrl",
    "jwksUrl",
    "userInfoUrl",
    "clientId",
    "clientSecret",
    "clientAuthMethod",
    "defaultScope",
    "discover",
    "jitProvisioning",
    "linkByVerifiedEmail",
    "filteredByClaim",
    "claimFilterName",
    "claimFilterValue",
    TOKEN_READERS,
];

/// The applications that may read the tokens kept, in one text.
const TOKEN_READERS: &str = "tokenReaders";
const SEPARATOR: &str = "##";

/// What this server does whatever `config` says, and the value that says it.
const CONFIG_IN_FORCE: [(&str, &str); 5] = [
    ("useJwksUrl", "true"),
    ("validateSignature", "true"),
    ("pkceEnabled", "true"),
    ("pkceMethod", "S256"),
    ("syncMode", "IMPORT"),
];

/// The members of an instance this server reads or repeats.
const KNOWN: [&str; 14] = [
    "alias",
    "displayName",
    "internalId",
    "providerId",
    "enabled",
    "trustEmail",
    "linkOnly",
    "config",
    "storeToken",
    "addReadTokenRoleOnCreate",
    "authenticateByDefault",
    "hideOnLogin",
    "firstBrokerLoginFlowAlias",
    "postBrokerLoginFlowAlias",
];

const FIRST_LOGIN_FLOW: &str = "first broker login";

/// Whether the name of an unknown setting says that it keeps somebody out:
/// `hostedDomains`, or the domain of an organization.
fn restricts(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let words = ["domain", "tenant", "filter", "restrict"];
    words.iter().any(|word| name.contains(word))
}

/// `null`, an empty text and a switch that is off ask for nothing.
fn asks(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::String(text) => !matches!(text.trim(), "" | "false"),
        _ => true,
    }
}

/// `body`'s `config`, as Keycloak reads it: all of it text.
fn read_config(body: &Map<String, Value>) -> KcResult<Map<String, Value>> {
    let mut config = match body.get("config") {
        None | Some(Value::Null) => return Ok(Map::new()),
        Some(Value::Object(config)) => config.clone(),
        Some(_) => return Err(KcError::bad_request("`config` must be an object")),
    };
    config.retain(|_, value| !value.is_null());
    for (key, value) in config.iter_mut() {
        match value {
            Value::Bool(_) | Value::Number(_) => *value = json!(value.to_string()),
            Value::String(_) => {}
            _ => {
                return Err(KcError::bad_request(format!(
                    "`config.{key}` must be a text"
                )))
            }
        }
    }
    Ok(config)
}

/// The members of `body` that ask for something this server does not do.
/// Those that would keep somebody out, or add a step to the sign-in, are
/// refused.
fn unread(body: &Map<String, Value>, config: &Map<String, Value>) -> KcResult<Vec<String>> {
    if body.get("postBrokerLoginFlowAlias").is_some_and(asks) {
        return Err(KcError::bad_request(
            "`postBrokerLoginFlowAlias` is not supported",
        ));
    }
    let mut settings = ProviderSettings::default();
    let mut known: Vec<&str> = CONFIG_KNOWN.to_vec();
    known.extend(config_texts(&mut settings).map(|(name, _)| name));
    known.extend(config_switches(&mut settings).map(|(name, _)| name));
    let mut unread = Vec::new();
    for (name, value) in body {
        let default = name == "firstBrokerLoginFlowAlias"
            && value.as_str().is_none_or(|v| v == FIRST_LOGIN_FLOW);
        let known = KNOWN.contains(&name.as_str()) && name != "firstBrokerLoginFlowAlias";
        if !known && !default && asks(value) {
            unread.push(name.clone());
        }
    }
    for (name, value) in config {
        if known.contains(&name.as_str()) {
            continue;
        }
        let in_force = CONFIG_IN_FORCE.iter().find(|(known, _)| known == name);
        let ignored = match in_force {
            Some((_, says)) => value.as_str().is_some_and(|v| !v.is_empty() && v != *says),
            None => asks(value),
        };
        if ignored && restricts(name) {
            return Err(KcError::bad_request(format!(
                "`config.{name}` is not a setting this server knows"
            )));
        }
        if ignored {
            unread.push(format!("config.{name}"));
        }
    }
    Ok(unread)
}

/// The settings in `body`, over what `settings` has already.
fn read_settings(
    body: &Map<String, Value>,
    config: &Map<String, Value>,
    mut settings: ProviderSettings,
) -> KcResult<ProviderSettings> {
    let text = |key: &str| config.get(key).and_then(Value::as_str);
    for key in UNSUPPORTED {
        if switch(config, key)? == Some(true) || switch(body, key)? == Some(true) {
            return Err(KcError::bad_request(format!("`{key}` is not supported")));
        }
    }
    for (key, value) in config_texts(&mut settings) {
        if let Some(given) = text(key) {
            *value = Some(given.to_string());
        }
    }
    for (key, value) in config_switches(&mut settings) {
        *value = switch(config, key)?.unwrap_or(*value);
    }
    for (key, value) in switches(&mut settings) {
        *value = switch(body, key)?.unwrap_or(*value);
    }
    if let Some(readers) = text(TOKEN_READERS) {
        settings.token_readers = readers.split(SEPARATOR).map(str::to_string).collect();
    }
    if let Some(method) = text("clientAuthMethod").filter(|m| !m.is_empty()) {
        let known = ClientAuthMethod::parse(method).ok_or_else(|| {
            KcError::bad_request(match method {
                "private_key_jwt" => "clientAuthMethod private_key_jwt is not supported: a realm \
                                      has no signing key of its own for it"
                    .to_string(),
                _ => format!("unsupported clientAuthMethod {method:?}"),
            })
        })?;
        settings.client_auth = Some(known);
        // What was kept for the method of before goes with it.
        if known != ClientAuthMethod::ClientSecretJwt {
            if text("clientAssertionSigningAlg").is_none() {
                settings.client_assertion_alg = None;
            }
            if text("clientAssertionAudience").is_none() {
                settings.client_assertion_audience = None;
            }
        }
    }
    let part = |key: &str, kept: fn(&ClaimFilter) -> &String| {
        let kept = settings.claim_filter.as_ref().map(kept).cloned();
        text(key).map(str::to_string).or(kept)
    };
    let name = part("claimFilterName", |filter| &filter.name);
    let value = part("claimFilterValue", |filter| &filter.value);
    let filtered = switch(config, "filteredByClaim")?.unwrap_or(settings.claim_filter.is_some());
    settings.claim_filter = filtered.then(|| ClaimFilter {
        name: name.unwrap_or_default(),
        value: value.unwrap_or_default(),
    });
    Ok(settings)
}

fn representation(p: &IdentityProvider) -> Value {
    let mut config = Map::new();
    let mut set = |key: &str, value: &str| {
        config.insert(key.into(), json!(value));
    };
    let on_off = |on: bool| if on { "true" } else { "false" };
    set("issuer", &p.issuer_url);
    set("authorizationUrl", &p.authorization_endpoint);
    set("tokenUrl", &p.token_endpoint);
    if let Some(jwks) = &p.jwks_uri {
        set("jwksUrl", jwks);
        set("useJwksUrl", "true");
    }
    if let Some(userinfo) = &p.userinfo_endpoint {
        set("userInfoUrl", userinfo);
    }
    set("clientId", &p.client_id);
    if p.encrypted_client_secret.is_some() {
        set("clientSecret", MASKED_SECRET);
    }
    set("defaultScope", &p.scopes.join(" "));
    set("jitProvisioning", on_off(p.jit_provisioning));
    set("linkByVerifiedEmail", on_off(p.link_by_verified_email));

    let mut settings = p.settings.clone();
    set(
        "clientAuthMethod",
        settings.client_auth(p.provider_preset).as_str(),
    );
    for (key, value) in config_texts(&mut settings) {
        if let Some(value) = value {
            set(key, value);
        }
    }
    for (key, value) in config_switches(&mut settings) {
        if *value {
            set(key, on_off(true));
        }
    }
    if !settings.token_readers.is_empty() {
        set(TOKEN_READERS, &settings.token_readers.join(SEPARATOR));
    }
    if let Some(filter) = &settings.claim_filter {
        set("filteredByClaim", on_off(true));
        set("claimFilterName", &filter.name);
        set("claimFilterValue", &filter.value);
    }

    let mut representation = json!({
        "alias": p.alias,
        "displayName": p.display_name,
        "internalId": p.id.to_string(),
        "providerId": p.provider_preset.keycloak_id(),
        "enabled": p.enabled,
        "trustEmail": p.link_by_verified_email,
        "linkOnly": !p.jit_provisioning,
        "firstBrokerLoginFlowAlias": FIRST_LOGIN_FLOW,
        "config": Value::Object(config),
    });
    for (key, value) in switches(&mut settings) {
        representation[key] = json!(*value);
    }
    representation
}

fn cfg_str(config: &Map<String, Value>, key: &str) -> Option<String> {
    config
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// A switch of `values`, if it is there. One that is neither on nor off is
/// refused, not taken for the default.
fn switch(values: &Map<String, Value>, key: &str) -> KcResult<Option<bool>> {
    let text = match values.get(key) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Bool(on)) => return Ok(Some(*on)),
        Some(Value::String(text)) => text.trim().to_ascii_lowercase(),
        Some(other) => other.to_string(),
    };
    match text.as_str() {
        "" => Ok(None),
        "true" | "1" => Ok(Some(true)),
        "false" | "0" => Ok(Some(false)),
        _ => Err(KcError::bad_request(format!(
            "`{key}` must be true or false"
        ))),
    }
}

fn parse_kc_input(
    body: &Map<String, Value>,
    alias_override: Option<&str>,
    existing: Option<&IdentityProvider>,
) -> KcResult<(ProviderInput, Vec<String>)> {
    let config = read_config(body)?;
    let unread = unread(body, &config)?;
    let alias = alias_override
        .map(str::to_string)
        .or_else(|| {
            body.get("alias")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .ok_or_else(|| KcError::bad_request("`alias` is required"))?;

    let provider_id_raw = body
        .get("providerId")
        .and_then(Value::as_str)
        .or_else(|| existing.map(|p| p.provider_preset.keycloak_id()))
        .unwrap_or("oidc");
    let preset = ProviderPreset::parse(provider_id_raw).ok_or_else(|| {
        KcError::bad_request(format!("unsupported providerId {provider_id_raw:?}"))
    })?;

    let display_name = body
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| existing.map(|p| p.display_name.clone()));

    let client_id = cfg_str(&config, "clientId")
        .or_else(|| existing.map(|p| p.client_id.clone()))
        .ok_or_else(|| KcError::bad_request("`config.clientId` is required"))?;

    let client_secret = match config.get("clientSecret").and_then(Value::as_str) {
        None => None,
        Some(MASKED_SECRET) => None, // Keep existing sealed secret unchanged.
        Some(other) => Some(other.to_string()),
    };

    let scopes = cfg_str(&config, "defaultScope")
        .map(|s| s.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .or_else(|| existing.map(|p| p.scopes.clone()));

    let enabled = switch(body, "enabled")?
        .or_else(|| existing.map(|p| p.enabled))
        .unwrap_or(true);

    let link_only = switch(body, "linkOnly")?;
    let jit_provisioning = switch(&config, "jitProvisioning")?
        .or_else(|| link_only.map(|lo| !lo))
        .or_else(|| existing.map(|p| p.jit_provisioning))
        .unwrap_or(true);

    let trust_email = switch(body, "trustEmail")?;
    let link_by_verified_email = switch(&config, "linkByVerifiedEmail")?
        .or(trust_email)
        .or_else(|| existing.map(|p| p.link_by_verified_email))
        .unwrap_or(false);

    let discover = switch(&config, "discover")?.unwrap_or(false);
    let settings = existing.map(|p| p.settings.clone()).unwrap_or_default();
    let settings = read_settings(body, &config, settings)?;

    if preset == ProviderPreset::X && existing.is_none_or(|p| p.provider_preset != preset) {
        tracing::warn!(
            alias,
            "keycloak admin: X is OAuth 2.0 here; the consumer key and secret that \
             Keycloak's twitter uses do not work"
        );
    }
    let input = ProviderInput {
        alias,
        display_name,
        preset,
        issuer_url: cfg_str(&config, "issuer").or_else(|| existing.map(|p| p.issuer_url.clone())),
        authorization_endpoint: cfg_str(&config, "authorizationUrl")
            .or_else(|| existing.map(|p| p.authorization_endpoint.clone())),
        token_endpoint: cfg_str(&config, "tokenUrl")
            .or_else(|| existing.map(|p| p.token_endpoint.clone())),
        jwks_uri: cfg_str(&config, "jwksUrl").or_else(|| existing.and_then(|p| p.jwks_uri.clone())),
        userinfo_endpoint: cfg_str(&config, "userInfoUrl")
            .or_else(|| existing.and_then(|p| p.userinfo_endpoint.clone())),
        client_id,
        client_secret,
        scopes,
        enabled,
        jit_provisioning,
        link_by_verified_email,
        settings,
        discover,
    };
    Ok((input, unread))
}

/// An identity provider signs in whoever it vouches for, administrators
/// included. So a caller with less than the whole realm may not add one, nor
/// change who answers for an existing one or have it link members by email.
fn check_trust(
    admin: &Admin,
    before: Option<&IdentityProvider>,
    after: &NewIdentityProvider,
) -> KcResult<()> {
    let Some(before) = before else {
        return admin.check_everything();
    };
    let links = after.link_by_verified_email && !before.link_by_verified_email;
    let moved = before.provider_preset != after.provider_preset
        || before.issuer_url != after.issuer_url
        || before.authorization_endpoint != after.authorization_endpoint
        || before.token_endpoint != after.token_endpoint
        || before.jwks_uri != after.jwks_uri
        || before.userinfo_endpoint != after.userinfo_endpoint
        || before.client_id != after.client_id
        || before.settings.trust() != after.settings.trust();
    if links || moved {
        admin.check_everything()?;
    }
    Ok(())
}

/// `GET /admin/realms/{realm}/identity-provider/instances`.
pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let providers = state
        .storage
        .identity_providers
        .list(realm.org_id)
        .await
        .map_err(db("listing identity providers"))?;
    Ok(Json(Value::Array(
        providers.iter().map(representation).collect(),
    )))
}

/// `POST /admin/realms/{realm}/identity-provider/instances`.
pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client_ctx: ClientContext,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    let (input, unread) = parse_kc_input(&body, None, None)?;
    let id = Uuid::now_v7();
    let prepared = prepare_provider(&state, realm.org_id, id, input, None).await?;
    check_trust(&admin, None, &prepared)?;
    if crate::broker::alias_taken(&state, realm.org_id, &prepared.alias).await? {
        return Err(KcError::conflict(format!(
            "Identity Provider {} already exists.",
            prepared.alias
        )));
    }
    let created_idp = state.storage.identity_providers.create(prepared).await?;

    let mut event = client_ctx
        .event(AuditEventType::IdentityProviderCreated)
        .org(realm.org_id)
        .metadata(json!({
            "providerId": created_idp.id,
            "alias": created_idp.alias,
            "preset": created_idp.provider_preset.as_str(),
            "issuer": created_idp.issuer_url,
        }));
    if let crate::Principal::User { user_id, .. } = admin.principal {
        event = event.actor_user(user_id);
    }
    login_hardening::record(&state, event).await;

    log_without_effect("identity provider", &created_idp.alias, &unread);
    let path = format!(
        "/admin/realms/{}/identity-provider/instances/{}",
        realm.name, created_idp.alias
    );
    Ok(without_effect(created(&state, &path).await, &unread))
}

/// `GET /admin/realms/{realm}/identity-provider/instances/{alias}`.
pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let provider = state
        .storage
        .identity_providers
        .get_by_alias(realm.org_id, &alias)
        .await
        .map_err(db("loading identity provider"))?
        .ok_or_else(|| KcError::not_found("Identity provider not found"))?;
    Ok(Json(representation(&provider)))
}

/// `PUT /admin/realms/{realm}/identity-provider/instances/{alias}`.
pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client_ctx: ClientContext,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let existing = state
        .storage
        .identity_providers
        .get_by_alias(realm.org_id, &alias)
        .await
        .map_err(db("loading identity provider"))?
        .ok_or_else(|| KcError::not_found("Identity provider not found"))?;
    let body = object(body)?;
    let (input, unread) = parse_kc_input(&body, Some(&existing.alias), Some(&existing))?;
    let prepared =
        prepare_provider(&state, realm.org_id, existing.id, input, Some(&existing)).await?;
    check_trust(&admin, Some(&existing), &prepared)?;

    let updated = crate::broker::update_provider(&state, &existing, prepared).await?;

    let mut event = client_ctx
        .event(AuditEventType::IdentityProviderUpdated)
        .org(realm.org_id)
        .metadata(json!({
            "providerId": updated.id,
            "alias": updated.alias,
            "enabled": updated.enabled,
        }));
    if let crate::Principal::User { user_id, .. } = admin.principal {
        event = event.actor_user(user_id);
    }
    login_hardening::record(&state, event).await;

    log_without_effect("identity provider", &updated.alias, &unread);
    Ok(without_effect(
        StatusCode::NO_CONTENT.into_response(),
        &unread,
    ))
}

/// `DELETE /admin/realms/{realm}/identity-provider/instances/{alias}`.
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client_ctx: ClientContext,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let deleted = state
        .storage
        .identity_providers
        .delete(realm.org_id, &alias)
        .await
        .map_err(db("deleting identity provider"))?;
    if !deleted {
        return Err(KcError::not_found("Identity provider not found"));
    }

    let mut event = client_ctx
        .event(AuditEventType::IdentityProviderDeleted)
        .org(realm.org_id)
        .metadata(json!({ "alias": alias }));
    if let crate::Principal::User { user_id, .. } = admin.principal {
        event = event.actor_user(user_id);
    }
    login_hardening::record(&state, event).await;

    Ok(StatusCode::NO_CONTENT)
}
