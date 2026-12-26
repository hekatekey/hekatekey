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
use hekatekey_identity::broker::{IdentityProvider, NewIdentityProvider, ProviderPreset};
use hekatekey_identity::keycloak_representation::identity_provider::{read, representation};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{created, db, log_without_effect, object, without_effect, Admin, KcError, KcResult};
use crate::auth::login_hardening::{self, ClientContext};
use crate::broker::prepare_provider;
use crate::HekatekeyState;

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

/// Which credentials are OAuth 1.0a's cannot be told from them.
fn warn_of_x(before: Option<&IdentityProvider>, after: &IdentityProvider) {
    let x = ProviderPreset::X;
    if after.provider_preset == x && before.is_none_or(|p| p.provider_preset != x) {
        tracing::warn!(
            alias = after.alias,
            "keycloak admin: X is OAuth 2.0 here; the consumer key and secret that \
             Keycloak's twitter uses do not work"
        );
    }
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
    let (input, unread) = read(&body, None)?;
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

    warn_of_x(None, &created_idp);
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
    let (input, unread) = read(&body, Some(&existing))?;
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

    warn_of_x(Some(&existing), &updated);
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
