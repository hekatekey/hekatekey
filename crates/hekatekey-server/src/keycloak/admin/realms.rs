//! `/admin/realms`: realms are organizations.
//!
//! A RealmRepresentation round-trips: `id`, `realm`, `displayName` and
//! `enabled` are the organization's, the token and session lifetimes are
//! its settings (and only the ones Hekatekey has per organization can be
//! changed), and every other field is kept as written
//! (`hekatekey_postgres::keycloak_admin_store`) and read back, as Terraform
//! and the admin client expect. Embedded collections (`users`, `clients`,
//! `roles`, `groups`, ...) are managed through their own endpoints, as in
//! Keycloak's `RealmAdminResource.updateRealm`, and are not kept.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::admin::{SessionAdminStore, UserAdminStore};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_postgres::keycloak_admin_store as store;
use hekatekey_postgres::settings_store::SettingsScope;
use hekatekey_postgres::{PgAdminStore, PgOidcStore};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{
    created, db, find_realm, object, realm_name, Admin, KcError, KcResult, Realm, MASTER_REALM,
};
use crate::oauth::resources::is_valid_slug;
use crate::{HekatekeyState, Principal};

struct OrgRow {
    org_id: Uuid,
    name: String,
    slug: Option<String>,
    suspended: bool,
}

type OrgTuple = (Uuid, String, Option<String>, Option<DateTime<Utc>>);

fn row((org_id, name, slug, suspended_at): OrgTuple) -> OrgRow {
    OrgRow {
        org_id,
        name,
        slug,
        suspended: suspended_at.is_some(),
    }
}

async fn load(state: &HekatekeyState, org_id: Uuid) -> KcResult<OrgRow> {
    let found: Option<OrgTuple> = sqlx::query_as(
        "SELECT org_id, name, slug, suspended_at FROM hekatekey_organizations WHERE org_id = $1",
    )
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db("loading a realm"))?;
    found
        .map(row)
        .ok_or_else(|| KcError::not_found("Realm not found."))
}

/// A RealmRepresentation, with the organization's effective token and
/// session lifetimes.
async fn representation(state: &HekatekeyState, org: &OrgRow) -> KcResult<Value> {
    let mut realm = realm_json(
        &org.org_id.to_string(),
        &realm_name(org.org_id, org.slug.clone()),
        &org.name,
        !org.suspended,
    );
    if let Value::Object(stored) = store::realm_document(&state.pool, org.org_id).await? {
        for (key, value) in stored {
            realm[key] = value;
        }
    }
    lifetimes(&mut realm, &*state.org_settings(org.org_id).await?);
    Ok(realm)
}

/// The fields that are the organization's or its settings', never kept.
const LIVE: [&str; 4] = ["id", "realm", "displayName", "enabled"];

/// Lifetimes, from the settings (see [`lifetimes`]).
const LIFETIMES: [&str; 7] = [
    "accessTokenLifespan",
    "ssoSessionMaxLifespan",
    "ssoSessionIdleTimeout",
    "clientSessionIdleTimeout",
    "clientSessionMaxLifespan",
    "offlineSessionMaxLifespan",
    "offlineSessionMaxLifespanEnabled",
];

/// Managed through their own endpoints, never kept with the realm.
const COLLECTIONS: [&str; 22] = [
    "users",
    "federatedUsers",
    "clients",
    "roles",
    "groups",
    "defaultRole",
    "defaultGroups",
    "clientScopes",
    "defaultDefaultClientScopes",
    "defaultOptionalClientScopes",
    "scopeMappings",
    "clientScopeMappings",
    "protocolMappers",
    "components",
    "identityProviders",
    "identityProviderMappers",
    "authenticationFlows",
    "authenticatorConfig",
    "requiredActions",
    "organizations",
    "applications",
    "keycloakVersion",
];

/// Set the lifetimes `body` changes. Hekatekey has two per organization:
/// `accessTokenLifespan` (60 seconds to the deployment's lifetime) and
/// `ssoSessionMaxLifespan` (whole hours); the others are the
/// deployment's and must be sent as they are. Changing settings is a
/// platform operator's act, as at `PUT /admin/organizations/{id}/settings`.
async fn apply_lifetimes(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    body: &serde_json::Map<String, Value>,
) -> KcResult<()> {
    let mut current = json!({});
    lifetimes(&mut current, &*state.org_settings(org_id).await?);
    let global = state.global_settings().await?;
    let changed = |key: &str| {
        body.get(key)
            .filter(|v| !v.is_null() && *v != &current[key])
            .cloned()
    };
    let mut access_token_ttl = None;
    if let Some(value) = changed("accessTokenLifespan") {
        let max = global.tokens.access_token_ttl.num_seconds();
        access_token_ttl = Some(
            value
                .as_i64()
                .filter(|s| (60..=max).contains(s))
                .ok_or_else(|| {
                    KcError::bad_request(format!(
                        "accessTokenLifespan: between 60 and {max} seconds"
                    ))
                })?,
        );
    }
    let mut session_hours = None;
    if let Some(value) = changed("ssoSessionMaxLifespan") {
        session_hours = Some(
            value
                .as_i64()
                .filter(|s| s % 3600 == 0)
                .map(|s| s / 3600)
                .filter(|h| (1..=8760).contains(h))
                .ok_or_else(|| {
                    KcError::bad_request("ssoSessionMaxLifespan: whole hours, from 1 to 8760")
                })?,
        );
    }
    for key in &LIFETIMES[2..] {
        if changed(key).is_some() {
            return Err(KcError::bad_request(format!(
                "{key}: Hekatekey has no per-realm value for it; it follows the deployment's \
                 settings ({})",
                current[*key]
            )));
        }
    }
    if access_token_ttl.is_none() && session_hours.is_none() {
        return Ok(());
    }
    if !admin.operator {
        return Err(KcError::forbidden());
    }
    let mut settings: crate::settings::OrganizationSettings = match state
        .settings
        .store()
        .get(SettingsScope::Organization(org_id))
        .await?
    {
        Some(row) => serde_json::from_value(row.document)
            .map_err(|e| KcError::internal("reading organization settings", e))?,
        None => Default::default(),
    };
    if access_token_ttl.is_some() {
        settings.access_token_ttl_seconds = access_token_ttl;
    }
    if session_hours.is_some() {
        settings.session_ttl_hours = session_hours;
    }
    settings
        .validate()
        .map_err(|e| KcError::bad_request(format!("{:?}", e.0)))?;
    let document = serde_json::to_value(&settings)
        .map_err(|e| KcError::internal("writing organization settings", e))?;
    state
        .settings
        .store()
        .put(
            SettingsScope::Organization(org_id),
            &document,
            match &admin.principal {
                Principal::User { user_id, .. } => Some(*user_id),
                _ => None,
            },
        )
        .await?;
    state
        .settings
        .reload()
        .await
        .map_err(|e| KcError::internal("reloading settings", e))?;
    Ok(())
}

/// Keep the fields of `body` that are neither the organization's, its
/// settings' nor a collection, over the ones kept before (a field left
/// out or `null` stays as it was, as in Keycloak's `updateRealm`).
async fn keep_fields(
    state: &HekatekeyState,
    org_id: Uuid,
    body: &serde_json::Map<String, Value>,
) -> KcResult<()> {
    let mut document = store::realm_document(&state.pool, org_id).await?;
    for (key, value) in body {
        let key = key.as_str();
        if value.is_null()
            || LIVE.contains(&key)
            || LIFETIMES.contains(&key)
            || COLLECTIONS.contains(&key)
        {
            continue;
        }
        document[key] = value.clone();
    }
    store::set_realm_document(&state.pool, org_id, &document).await?;
    Ok(())
}

fn lifetimes(realm: &mut Value, settings: &crate::settings::EffectiveSettings) {
    let seconds = |d: chrono::Duration| json!(d.num_seconds());
    realm["accessTokenLifespan"] = seconds(settings.tokens.access_token_ttl);
    realm["ssoSessionMaxLifespan"] = seconds(settings.auth.session_ttl);
    realm["ssoSessionIdleTimeout"] = seconds(settings.tokens.refresh_idle_timeout);
    realm["clientSessionIdleTimeout"] = json!(0);
    realm["clientSessionMaxLifespan"] = json!(0);
    realm["offlineSessionMaxLifespan"] = seconds(settings.tokens.refresh_absolute_lifetime);
    realm["offlineSessionMaxLifespanEnabled"] = json!(true);
    // `defaultSignatureAlgorithm` is left out: the Terraform provider
    // reads any value but its own default as drift. The algorithm is in
    // the discovery document and the JWKS.
}

fn realm_json(id: &str, realm: &str, display_name: &str, enabled: bool) -> Value {
    json!({
        "id": id,
        "realm": realm,
        "displayName": display_name,
        "enabled": enabled,
        "sslRequired": "external",
        "registrationAllowed": false,
        "registrationEmailAsUsername": false,
        "rememberMe": false,
        "verifyEmail": false,
        "loginWithEmailAllowed": true,
        "duplicateEmailsAllowed": false,
        "resetPasswordAllowed": true,
        "editUsernameAllowed": false,
        "bruteForceProtected": true,
        "revokeRefreshToken": true,
        "refreshTokenMaxReuse": 0,
        "notBefore": 0,
        "eventsEnabled": false,
        "adminEventsEnabled": false,
        "internationalizationEnabled": false,
        "attributes": {}
    })
}

/// The platform's own realm, for operators.
fn master() -> Value {
    realm_json(MASTER_REALM, MASTER_REALM, "Hekatekey", true)
}

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
) -> KcResult<Json<Value>> {
    let rows: Vec<OrgTuple> = sqlx::query_as(
        "SELECT org_id, name, slug, suspended_at FROM hekatekey_organizations ORDER BY created_at",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db("listing realms"))?;
    let mut realms = Vec::new();
    if admin.operator {
        realms.push(master());
    }
    for org in rows
        .into_iter()
        .map(row)
        .filter(|org| admin.lists(org.org_id))
    {
        realms.push(representation(&state, &org).await?);
    }
    Ok(Json(Value::Array(realms)))
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    if realm == MASTER_REALM {
        return if admin.operator {
            let mut realm = master();
            lifetimes(&mut realm, &*state.global_settings().await?);
            Ok(Json(realm))
        } else {
            Err(KcError::not_found("Realm not found."))
        };
    }
    let realm = admin.realm(&state, &realm).await?;
    Ok(Json(
        representation(&state, &load(&state, realm.org_id).await?).await?,
    ))
}

fn checked_name(raw: &str) -> KcResult<String> {
    let name = raw.trim();
    if name == MASTER_REALM {
        return Err(KcError::conflict("Conflict detected. See logs for details"));
    }
    if !is_valid_slug(name) {
        return Err(KcError::bad_request(
            "a realm name is the organization's slug: 2 to 63 characters of a-z, 0-9 and -, \
             not starting or ending with -",
        ));
    }
    Ok(name.to_string())
}

/// Create a realm: a new organization with that slug. Platform operators
/// only (a realm is a tenant of the platform).
pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    if !admin.operator {
        return Err(KcError::forbidden());
    }
    let body = object(body)?;
    let name = body
        .get("realm")
        .and_then(Value::as_str)
        .ok_or_else(|| KcError::bad_request("realm is required"))?;
    let name = checked_name(name)?;
    if find_realm(&state, &name).await?.is_some() {
        return Err(KcError::conflict("Conflict detected. See logs for details"));
    }
    let display = body
        .get("displayName")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&name)
        .to_string();
    let org = state.orgs.create_organization(&display).await?;
    if let Err(e) = PgOidcStore::new(state.pool.clone())
        .set_organization_slug(org.org_id, Some(&name))
        .await
    {
        let _ = state.orgs.delete_organization(org.org_id).await;
        return Err(match e.status_code() {
            400 => KcError::conflict("Conflict detected. See logs for details"),
            _ => KcError::internal("setting a realm name", e),
        });
    }
    if body.get("enabled") == Some(&Value::Bool(false)) {
        set_enabled(&state, &admin, org.org_id, false).await?;
    }
    apply_lifetimes(&state, &admin, org.org_id, &body).await?;
    keep_fields(&state, org.org_id, &body).await?;
    tracing::info!(org_id = %org.org_id, actor = %admin.principal.audit_id(), "keycloak admin: realm created");
    Ok(created(&state, &format!("/admin/realms/{name}")).await)
}

async fn set_enabled(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    enabled: bool,
) -> KcResult<()> {
    // Suspending a tenant is a platform operator's act, as at
    // `POST /admin/organizations/{id}/suspend`.
    if !admin.operator {
        return Err(KcError::forbidden());
    }
    let store = PgAdminStore::new(state.pool.clone());
    store.set_organization_suspended(org_id, !enabled).await?;
    if !enabled {
        store.revoke_all_sessions_for_org(org_id).await?;
    }
    Ok(())
}

/// Update a realm: `displayName` renames the organization, `realm` changes
/// its slug, `enabled` suspends or reactivates it (operators), the
/// lifetimes change its settings (see [`apply_lifetimes`]) and every other
/// field is kept (see [`keep_fields`]).
pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    if realm == MASTER_REALM {
        return Err(KcError::not_implemented(
            "the master realm is the platform: configure it with the Hekatekey settings API",
        ));
    }
    let realm: Realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    let current = load(&state, realm.org_id).await?;
    apply_lifetimes(&state, &admin, realm.org_id, &body).await?;
    if let Some(display) = body.get("displayName").and_then(Value::as_str) {
        if !display.trim().is_empty() && display != current.name {
            state
                .orgs
                .rename_organization(realm.org_id, display.trim())
                .await?;
        }
    }
    if let Some(name) = body.get("realm").and_then(Value::as_str) {
        if name != realm.name {
            let name = checked_name(name)?;
            PgOidcStore::new(state.pool.clone())
                .set_organization_slug(realm.org_id, Some(&name))
                .await
                .map_err(|e| match e.status_code() {
                    400 => KcError::conflict("Conflict detected. See logs for details"),
                    _ => KcError::internal("renaming a realm", e),
                })?;
        }
    }
    if let Some(enabled) = body.get("enabled").and_then(Value::as_bool) {
        if enabled == current.suspended {
            set_enabled(&state, &admin, realm.org_id, enabled).await?;
        }
    }
    keep_fields(&state, realm.org_id, &body).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete a realm: the organization and everything in it. Platform
/// operators and the organization's owners.
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Response> {
    if realm == MASTER_REALM {
        return Err(KcError::bad_request("the master realm cannot be deleted"));
    }
    let realm = admin.realm(&state, &realm).await?;
    let owner = matches!(&admin.principal, Principal::User { role, org_id, .. }
        if role.can_delete_org() && *org_id == realm.org_id);
    if !admin.operator && !owner {
        return Err(KcError::forbidden());
    }
    // Accounts the organization created (and only it holds) go with it, as
    // when SCIM deletes such a member.
    let owned: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT user_id FROM hekatekey_scim_users WHERE org_id = $1 AND owns_account",
    )
    .bind(realm.org_id)
    .fetch_all(&state.pool)
    .await
    .map_err(db("listing a realm's accounts"))?;
    state.orgs.delete_organization(realm.org_id).await?;
    let owned: Vec<Uuid> = owned.into_iter().map(|(id,)| id).collect();
    sqlx::query(
        "DELETE FROM hekatekey_users u WHERE u.user_id = ANY($1) \
         AND NOT EXISTS (SELECT 1 FROM hekatekey_memberships m WHERE m.user_id = u.user_id) \
         AND NOT EXISTS (SELECT 1 FROM hekatekey_platform_admins p WHERE p.user_id = u.user_id)",
    )
    .bind(&owned)
    .execute(&state.pool)
    .await
    .map_err(db("deleting a realm's accounts"))?;
    tracing::warn!(org_id = %realm.org_id, actor = %admin.principal.audit_id(), "keycloak admin: realm deleted");
    Ok(StatusCode::NO_CONTENT.into_response())
}
