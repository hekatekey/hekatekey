//! `/admin/realms`: realms are organizations.
//!
//! A RealmRepresentation round-trips: `id`, `realm`, `displayName` and
//! `enabled` are the organization's, the token and session lifetimes are
//! its settings (and only the ones Hekatekey has per organization can be
//! changed), and every other field is kept as written
//! (`hekatekey_identity::keycloak_storage`) and read back, as Terraform
//! and the admin client expect. Embedded collections (`users`, `clients`,
//! `roles`, `groups`, ...) are managed through their own endpoints, as in
//! Keycloak's `RealmAdminResource.updateRealm`, and are not kept.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_storage::KeycloakRealm;
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_identity::storage::SettingsScope;
use serde_json::{json, Value};
use uuid::Uuid;

use super::identity_providers::MASKED_SECRET;
use super::{
    created, db, find_realm, object, realm_name, Admin, KcError, KcResult, Realm, MASTER_REALM,
};
use crate::auth::admin_routes::sign_out_organization;
use crate::oauth::resources::is_valid_slug;
use crate::settings::{load_stored, OrganizationSettings};
use crate::{HekatekeyState, Principal};

/// The members of `smtpServer` that are never read back.
const SMTP_SECRETS: [&str; 2] = ["password", "authTokenClientSecret"];

async fn load(state: &HekatekeyState, org_id: Uuid) -> KcResult<KeycloakRealm> {
    state
        .keycloak()
        .realm(org_id)
        .await
        .map_err(db("loading a realm"))?
        .ok_or_else(|| KcError::not_found("Realm not found."))
}

/// A RealmRepresentation, with the organization's effective token and
/// session lifetimes and any per-realm signing algorithm override.
async fn representation(state: &HekatekeyState, org: &KeycloakRealm) -> KcResult<Value> {
    let mut realm = realm_json(
        &org.org_id.to_string(),
        &realm_name(org.org_id, org.slug.clone()),
        &org.name,
        !org.suspended,
    );
    if let Value::Object(stored) = state.keycloak().realm_document(org.org_id).await? {
        for (key, value) in stored {
            realm[key] = value;
        }
    }
    for secret in SMTP_SECRETS {
        if let Some(value) = realm.pointer_mut(&format!("/smtpServer/{secret}")) {
            *value = json!(MASKED_SECRET);
        }
    }
    realm["notBefore"] = json!(org.tokens_not_before.map_or(0, |at| at.timestamp()));
    let settings = state.org_settings(org.org_id).await?;
    lifetimes(&mut realm, &settings);
    sign_in(&mut realm, &settings);
    if let Some(obj) = realm.as_object_mut() {
        obj.remove(SIGNING_ALGORITHM);
    }
    if let Some(alg) = org_signing_algorithm_override(state, org.org_id).await? {
        realm[SIGNING_ALGORITHM] = json!(alg);
    }
    Ok(realm)
}

async fn org_signing_algorithm_override(
    state: &HekatekeyState,
    org_id: Uuid,
) -> KcResult<Option<String>> {
    let Some(row) = state
        .settings
        .store
        .get(SettingsScope::Organization(org_id))
        .await?
    else {
        return Ok(None);
    };
    let (settings, _) = load_stored::<OrganizationSettings>(&row.document)
        .map_err(|e| KcError::internal("reading organization settings", e))?;
    Ok(settings
        .signing_algorithm
        .as_deref()
        .and_then(SigningAlgorithm::parse)
        .map(|alg| alg.as_str().to_string()))
}

/// The fields that are the organization's or its settings', never kept.
const LIVE: [&str; 5] = ["id", "realm", "displayName", "enabled", "notBefore"];

/// The realm signing algorithm, backed by `OrganizationSettings::signing_algorithm`.
const SIGNING_ALGORITHM: &str = "defaultSignatureAlgorithm";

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

/// How users sign in, from the settings (see [`sign_in`]).
const SIGN_IN: [&str; 3] = [
    "loginWithEmailAllowed",
    "registrationEmailAsUsername",
    "duplicateEmailsAllowed",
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

/// Set the per-organization settings `body` changes: `accessTokenLifespan`
/// (60 seconds to the deployment's lifetime), `ssoSessionMaxLifespan` (whole
/// hours), `defaultSignatureAlgorithm` (`ML-DSA-65`, `ML-DSA-87`, `ES256`,
/// `RS256` or `PS256`) and the sign-in switches (see [`sign_in_switches`]);
/// the other lifetimes are the deployment's and must be sent as they are.
/// Changing settings is a platform operator's act, as at
/// `PUT /admin/organizations/{id}/settings`.
async fn apply_settings(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    body: &serde_json::Map<String, Value>,
) -> KcResult<()> {
    let org_effective = state.org_settings(org_id).await?;
    let mut current = json!({});
    lifetimes(&mut current, &org_effective);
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
    let mut signing_alg: Option<SigningAlgorithm> = None;
    if let Some(value) = body.get(SIGNING_ALGORITHM).filter(|v| !v.is_null()) {
        let raw = value.as_str().ok_or_else(|| {
            KcError::bad_request(
                "defaultSignatureAlgorithm: must be `ML-DSA-65`, `ML-DSA-87`, `ES256`, `RS256` \
                 or `PS256`",
            )
        })?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let parsed = SigningAlgorithm::parse(trimmed).ok_or_else(|| {
                KcError::bad_request(
                    "defaultSignatureAlgorithm: must be `ML-DSA-65`, `ML-DSA-87`, `ES256`, \
                     `RS256` or `PS256`",
                )
            })?;
            if parsed != org_effective.tokens.signing_algorithm {
                signing_alg = Some(parsed);
            } else if admin.operator
                && org_signing_algorithm_override(state, org_id)
                    .await?
                    .is_none()
            {
                // An operator explicitly declared the realm's algorithm (e.g.
                // Terraform setting `default_signature_algorithm`): store the
                // override so GET echoes it back without drift.
                signing_alg = Some(parsed);
            }
        }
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
    let switches = sign_in_switches(body)?;
    let mut current = json!({});
    sign_in(&mut current, &*state.org_settings(org_id).await?);
    let changed = |name: &str, wanted: Option<bool>| {
        wanted.filter(|wanted| current[name] != Value::Bool(*wanted))
    };
    let with_email = changed("loginWithEmailAllowed", switches.login_with_email_allowed);
    let email_as_name = changed(
        "registrationEmailAsUsername",
        switches.registration_email_as_username,
    );
    if access_token_ttl.is_none()
        && session_hours.is_none()
        && signing_alg.is_none()
        && with_email.is_none()
        && email_as_name.is_none()
    {
        return Ok(());
    }
    if !admin.operator {
        return Err(KcError::forbidden());
    }
    let mut settings: OrganizationSettings = match state
        .settings
        .store
        .get(SettingsScope::Organization(org_id))
        .await?
    {
        Some(row) => {
            load_stored(&row.document)
                .map_err(|e| KcError::internal("reading organization settings", e))?
                .0
        }
        None => Default::default(),
    };
    if access_token_ttl.is_some() {
        settings.access_token_ttl_seconds = access_token_ttl;
    }
    if session_hours.is_some() {
        settings.session_ttl_hours = session_hours;
    }
    if let Some(alg) = signing_alg {
        settings.signing_algorithm = Some(alg.as_str().to_string());
        settings.response_signing_algorithm = None;
    }
    if with_email.is_some() {
        settings.login_with_email_allowed = with_email;
    }
    if email_as_name.is_some() {
        settings.registration_email_as_username = email_as_name;
    }
    settings
        .validate()
        .map_err(|e| KcError::bad_request(format!("{:?}", e.0)))?;
    let document = serde_json::to_value(&settings)
        .map_err(|e| KcError::internal("writing organization settings", e))?;
    state
        .settings
        .store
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

struct SignInSwitches {
    login_with_email_allowed: Option<bool>,
    registration_email_as_username: Option<bool>,
}

/// The sign-in switches `body` sets. Two users of a realm never share an
/// email here: an account is one person's in every realm, found by its email.
fn sign_in_switches(body: &serde_json::Map<String, Value>) -> KcResult<SignInSwitches> {
    let switch = |name: &str| match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(KcError::bad_request(format!("{name}: true or false"))),
    };
    if switch("duplicateEmailsAllowed")? == Some(true) {
        return Err(KcError::bad_request(
            "duplicateEmailsAllowed: not supported, because an email names one account in the \
             whole deployment; users who share an address can have none and sign in by username",
        ));
    }
    Ok(SignInSwitches {
        login_with_email_allowed: switch("loginWithEmailAllowed")?,
        registration_email_as_username: switch("registrationEmailAsUsername")?,
    })
}

/// The `notBefore` of `body`, when it has one: whole seconds since the
/// epoch, `0` for none (Keycloak's `int`).
fn not_before(body: &serde_json::Map<String, Value>) -> KcResult<Option<Option<DateTime<Utc>>>> {
    let Some(value) = body.get("notBefore").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let seconds = value
        .as_i64()
        .filter(|s| (0..=i64::from(i32::MAX)).contains(s))
        .ok_or_else(|| {
            KcError::bad_request("notBefore: seconds since the epoch, or 0 for no limit")
        })?;
    Ok(Some(
        DateTime::from_timestamp(seconds, 0).filter(|_| seconds > 0),
    ))
}

/// Keep the fields of `body` that are neither the organization's, its
/// settings' nor a collection, over the ones kept before (a field left
/// out or `null` stays as it was, as in Keycloak's `updateRealm`).
async fn keep_fields(
    state: &HekatekeyState,
    org_id: Uuid,
    body: &serde_json::Map<String, Value>,
) -> KcResult<()> {
    let mut document = state.keycloak().realm_document(org_id).await?;
    if let Some(obj) = document.as_object_mut() {
        obj.remove(SIGNING_ALGORITHM);
    }
    for (key, value) in body {
        let key = key.as_str();
        if value.is_null()
            || key == SIGNING_ALGORITHM
            || LIVE.contains(&key)
            || LIFETIMES.contains(&key)
            || SIGN_IN.contains(&key)
            || COLLECTIONS.contains(&key)
        {
            continue;
        }
        let mut value = value.clone();
        if key == "smtpServer" {
            // A masked secret sent back is the one kept.
            for secret in SMTP_SECRETS {
                if value.get(secret).is_some_and(|v| v == MASKED_SECRET) {
                    value[secret] = document[key][secret].clone();
                }
            }
        }
        document[key] = value;
    }
    state
        .keycloak()
        .set_realm_document(org_id, &document)
        .await?;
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
    // `defaultSignatureAlgorithm` is added by `representation` only when the
    // organization overrides it: when omitted, the Terraform provider sees no
    // drift on realms that leave `default_signature_algorithm` unset.
}

fn sign_in(realm: &mut Value, settings: &crate::settings::EffectiveSettings) {
    realm["loginWithEmailAllowed"] = json!(settings.login_with_email_allowed);
    realm["registrationEmailAsUsername"] = json!(settings.registration_email_as_username);
    realm["duplicateEmailsAllowed"] = json!(false);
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
    let rows = state
        .keycloak()
        .realms()
        .await
        .map_err(db("listing realms"))?;
    let mut realms = Vec::new();
    if admin.operator {
        realms.push(master());
    }
    for org in rows.into_iter().filter(|org| admin.lists(org.org_id)) {
        realms.push(if admin.sees_realm() {
            representation(&state, &org).await?
        } else {
            json!({ "realm": realm_name(org.org_id, org.slug) })
        });
    }
    if realms.is_empty() {
        return Err(KcError::forbidden());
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
    if !admin.sees_realm() {
        // What `RealmAdminResource.getRealm` shows any other administrator.
        let org = load(&state, realm.org_id).await?;
        return Ok(Json(json!({
            "id": org.org_id,
            "realm": realm.name,
            "displayName": org.name,
            "enabled": !org.suspended
        })));
    }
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
    let not_before = not_before(&body)?;
    if find_realm(&state, &name).await?.is_some() {
        return Err(KcError::conflict("Conflict detected. See logs for details"));
    }
    let display = body
        .get("displayName")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&name)
        .to_string();
    // Before anything is created.
    sign_in_switches(&body)?;
    let org = state.orgs.create_organization(&display).await?;
    if let Err(e) = state
        .storage
        .oidc
        .set_organization_slug(org.org_id, Some(&name))
        .await
    {
        let _ = state.orgs.delete_organization(org.org_id).await;
        return Err(match e.status_code() {
            400 => KcError::conflict("Conflict detected. See logs for details"),
            _ => KcError::internal("setting a realm name", e),
        });
    }
    admin
        .audit(
            &state,
            org.org_id,
            AuditEventType::OrganizationCreated,
            None,
            json!({ "name": display }),
        )
        .await;
    if let Some(at) = not_before {
        state
            .storage
            .admin
            .set_tokens_not_before(org.org_id, at)
            .await?;
    }
    if body.get("enabled") == Some(&Value::Bool(false)) {
        set_enabled(&state, &admin, org.org_id, false).await?;
    }
    if let Err(e) = apply_settings(&state, &admin, org.org_id, &body).await {
        let _ = state.orgs.delete_organization(org.org_id).await;
        return Err(e);
    }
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
    let store = &state.storage.admin;
    store.set_organization_suspended(org_id, !enabled).await?;
    if !enabled {
        sign_out_organization(state, org_id).await?;
        crate::ssf::events::organization_sessions_revoked(
            state,
            org_id,
            "The organization was suspended by a platform operator",
        )
        .await;
    }
    let event_type = if enabled {
        AuditEventType::OrganizationReactivated
    } else {
        AuditEventType::OrganizationSuspended
    };
    admin
        .audit(state, org_id, event_type, None, json!({}))
        .await;
    Ok(())
}

/// Update a realm: `displayName` renames the organization, `realm` changes
/// its slug, `enabled` suspends or reactivates it (operators), the
/// lifetimes and sign-in switches change its settings (see
/// [`apply_settings`]), `notBefore` refuses what was issued earlier, and
/// every other field is kept (see [`keep_fields`]).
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
    let before = representation(&state, &current).await?;
    let not_before = not_before(&body)?;
    apply_settings(&state, &admin, realm.org_id, &body).await?;
    if let Some(at) = not_before.filter(|at| *at != current.tokens_not_before) {
        state
            .storage
            .admin
            .set_tokens_not_before(realm.org_id, at)
            .await?;
    }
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
            state
                .storage
                .oidc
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
    let after = representation(&state, &load(&state, realm.org_id).await?).await?;
    let changes: Vec<&String> = after
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, value)| before.get(key.as_str()) != Some(*value))
        .map(|(key, _)| key)
        .collect();
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::OrganizationUpdated,
            None,
            json!({ "changes": changes }),
        )
        .await;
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
    let owned = state
        .keycloak()
        .owned_accounts(realm.org_id)
        .await
        .map_err(db("listing a realm's accounts"))?;
    state.orgs.delete_organization(realm.org_id).await?;
    state
        .keycloak()
        .delete_orphaned_accounts(&owned)
        .await
        .map_err(db("deleting a realm's accounts"))?;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::OrganizationDeleted,
            None,
            json!({}),
        )
        .await;
    tracing::warn!(org_id = %realm.org_id, actor = %admin.principal.audit_id(), "keycloak admin: realm deleted");
    Ok(StatusCode::NO_CONTENT.into_response())
}
