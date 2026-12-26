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
//! absent is sent back on `PUT`, unless the token endpoint or the client id
//! changes, matching Keycloak's behavior).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    IdentityProvider, NewIdentityProvider, ProviderPreset, UpdateIdentityProvider,
};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{created, db, object, Admin, KcError, KcResult};
use crate::auth::login_hardening::{self, ClientContext};
use crate::broker::{prepare_provider, PreparedProvider, ProviderInput};
use crate::HekatekeyState;

/// What Keycloak shows in place of a stored secret.
pub(super) const MASKED_SECRET: &str = "**********";

fn keycloak_provider_id(preset: ProviderPreset) -> &'static str {
    match preset {
        ProviderPreset::Google => "google",
        ProviderPreset::Github => "github",
        ProviderPreset::Microsoft => "microsoft",
        ProviderPreset::Apple => "apple",
        ProviderPreset::GenericOidc => "oidc",
    }
}

fn representation(p: &IdentityProvider) -> Value {
    let mut config = Map::new();
    config.insert("issuer".into(), json!(p.issuer_url));
    config.insert("authorizationUrl".into(), json!(p.authorization_endpoint));
    config.insert("tokenUrl".into(), json!(p.token_endpoint));
    if let Some(jwks) = &p.jwks_uri {
        config.insert("jwksUrl".into(), json!(jwks));
        config.insert("useJwksUrl".into(), json!("true"));
    }
    if let Some(userinfo) = &p.userinfo_endpoint {
        config.insert("userInfoUrl".into(), json!(userinfo));
    }
    config.insert("clientId".into(), json!(p.client_id));
    if p.encrypted_client_secret.is_some() {
        config.insert("clientSecret".into(), json!(MASKED_SECRET));
    }
    config.insert("defaultScope".into(), json!(p.scopes.join(" ")));
    config.insert(
        "jitProvisioning".into(),
        json!(if p.jit_provisioning { "true" } else { "false" }),
    );
    config.insert(
        "linkByVerifiedEmail".into(),
        json!(if p.link_by_verified_email {
            "true"
        } else {
            "false"
        }),
    );

    json!({
        "alias": p.alias,
        "displayName": p.display_name,
        "internalId": p.id.to_string(),
        "providerId": keycloak_provider_id(p.provider_preset),
        "enabled": p.enabled,
        "trustEmail": p.link_by_verified_email,
        "storeToken": false,
        "addReadTokenRoleOnCreate": false,
        "authenticateByDefault": false,
        "linkOnly": !p.jit_provisioning,
        "firstBrokerLoginFlowAlias": "first broker login",
        "config": Value::Object(config),
    })
}

fn cfg_str(config: &Map<String, Value>, key: &str) -> Option<String> {
    config
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn cfg_bool(config: &Map<String, Value>, key: &str) -> Option<bool> {
    config.get(key).and_then(|v| match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

fn parse_kc_input(
    body: &Map<String, Value>,
    alias_override: Option<&str>,
    existing: Option<&IdentityProvider>,
) -> KcResult<ProviderInput> {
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
        .or_else(|| existing.map(|p| keycloak_provider_id(p.provider_preset)))
        .unwrap_or("oidc");
    let preset = ProviderPreset::parse(provider_id_raw).ok_or_else(|| {
        KcError::bad_request(format!("unsupported providerId {provider_id_raw:?}"))
    })?;

    let config = body
        .get("config")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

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

    let enabled = body
        .get("enabled")
        .and_then(Value::as_bool)
        .or_else(|| existing.map(|p| p.enabled))
        .unwrap_or(true);

    let link_only = body.get("linkOnly").and_then(Value::as_bool);
    let jit_provisioning = cfg_bool(&config, "jitProvisioning")
        .or_else(|| link_only.map(|lo| !lo))
        .or_else(|| existing.map(|p| p.jit_provisioning))
        .unwrap_or(true);

    let link_by_verified_email = cfg_bool(&config, "linkByVerifiedEmail")
        .or_else(|| body.get("trustEmail").and_then(Value::as_bool))
        .or_else(|| existing.map(|p| p.link_by_verified_email))
        .unwrap_or(false);

    let discover = cfg_bool(&config, "discover").unwrap_or(false);

    Ok(ProviderInput {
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
        discover,
    })
}

/// An identity provider signs in whoever it vouches for, administrators
/// included. So a caller with less than the whole realm may not add one, nor
/// change who answers for an existing one or have it link members by email.
fn check_trust(
    admin: &Admin,
    before: Option<&IdentityProvider>,
    after: &PreparedProvider,
) -> KcResult<()> {
    let Some(before) = before else {
        return admin.check_everything();
    };
    let links = after.link_by_verified_email && !before.link_by_verified_email;
    let moved = before.provider_preset != after.preset
        || before.issuer_url != after.issuer_url
        || before.authorization_endpoint != after.authorization_endpoint
        || before.token_endpoint != after.token_endpoint
        || before.jwks_uri != after.jwks_uri
        || before.userinfo_endpoint != after.userinfo_endpoint
        || before.client_id != after.client_id;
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
    let input = parse_kc_input(&body, None, None)?;
    let id = Uuid::now_v7();
    let prepared = prepare_provider(&state, realm.org_id, id, input, None).await?;
    check_trust(&admin, None, &prepared)?;
    if state
        .storage
        .identity_providers
        .get_by_alias(realm.org_id, &prepared.alias)
        .await
        .map_err(db("checking identity provider alias"))?
        .is_some()
    {
        return Err(KcError::conflict(format!(
            "Identity Provider {} already exists.",
            prepared.alias
        )));
    }
    let created_idp = state
        .storage
        .identity_providers
        .create(NewIdentityProvider {
            id,
            org_id: realm.org_id,
            alias: prepared.alias,
            display_name: prepared.display_name,
            provider_preset: prepared.preset,
            issuer_url: prepared.issuer_url,
            authorization_endpoint: prepared.authorization_endpoint,
            token_endpoint: prepared.token_endpoint,
            jwks_uri: prepared.jwks_uri,
            userinfo_endpoint: prepared.userinfo_endpoint,
            client_id: prepared.client_id,
            encrypted_client_secret: prepared.encrypted_client_secret,
            scopes: prepared.scopes,
            enabled: prepared.enabled,
            jit_provisioning: prepared.jit_provisioning,
            link_by_verified_email: prepared.link_by_verified_email,
        })
        .await?;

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

    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/identity-provider/instances/{}",
            realm.name, created_idp.alias
        ),
    )
    .await)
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
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let existing = state
        .storage
        .identity_providers
        .get_by_alias(realm.org_id, &alias)
        .await
        .map_err(db("loading identity provider"))?
        .ok_or_else(|| KcError::not_found("Identity provider not found"))?;
    let body = object(body)?;
    let input = parse_kc_input(&body, Some(&existing.alias), Some(&existing))?;
    let prepared =
        prepare_provider(&state, realm.org_id, existing.id, input, Some(&existing)).await?;
    check_trust(&admin, Some(&existing), &prepared)?;

    let updated = state
        .storage
        .identity_providers
        .update(
            realm.org_id,
            &alias,
            UpdateIdentityProvider {
                display_name: prepared.display_name,
                provider_preset: prepared.preset,
                issuer_url: prepared.issuer_url,
                authorization_endpoint: prepared.authorization_endpoint,
                token_endpoint: prepared.token_endpoint,
                jwks_uri: prepared.jwks_uri,
                userinfo_endpoint: prepared.userinfo_endpoint,
                client_id: prepared.client_id,
                encrypted_client_secret: prepared.encrypted_client_secret,
                scopes: prepared.scopes,
                enabled: prepared.enabled,
                jit_provisioning: prepared.jit_provisioning,
                link_by_verified_email: prepared.link_by_verified_email,
            },
        )
        .await?;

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

    Ok(StatusCode::NO_CONTENT)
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
