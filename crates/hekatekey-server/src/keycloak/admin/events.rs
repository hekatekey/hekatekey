//! `/admin/realms/{realm}/events`, `/admin-events` and `/events/config`
//! (Keycloak `RealmAdminResource.java:836-1126`), read from Hekatekey's
//! audit log.
//!
//! Hekatekey records every event, whatever `eventsEnabled` says (the audit
//! log is not optional), and the log is append-only: `DELETE /events` and
//! `DELETE /admin-events` are refused. Audit event types are mapped onto
//! Keycloak's `EventType` and, for administration, onto an
//! `OperationType` and `ResourceType`; audit events with no Keycloak
//! counterpart are not listed. The events config is kept with the realm's
//! representation and read back as written.

use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Days, NaiveDate, TimeZone, Utc};
use hekatekey_identity::audit::{AuditEvent, AuditEventType, AuditQuery, MAX_AUDIT_PAGE_SIZE};
use hekatekey_identity::keycloak_representation::client::client_uuid;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::ClientIds;
use super::{object, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

/// Keycloak's default page size (`Constants.DEFAULT_MAX_RESULTS`).
const DEFAULT_MAX: usize = 100;

/// At most this many audit events are read for one listing.
const SCAN_LIMIT: usize = 10_000;

/// The query string as `(key, value)` pairs (Keycloak repeats `type`,
/// `operationTypes` and `resourceTypes`).
fn pairs(raw: Option<String>) -> Vec<(String, String)> {
    form_urlencoded::parse(raw.unwrap_or_default().as_bytes())
        .into_owned()
        .collect()
}

fn one<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

fn many(pairs: &[(String, String)], key: &str) -> Vec<String> {
    pairs
        .iter()
        .filter(|(k, _)| k == key)
        .flat_map(|(_, v)| v.split(','))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

fn number(pairs: &[(String, String)], key: &str) -> KcResult<Option<usize>> {
    one(pairs, key)
        .map(|v| {
            v.parse::<i64>()
                .map(|n| n.max(0) as usize)
                .map_err(|_| KcError::bad_request(format!("Invalid value for {key}")))
        })
        .transpose()
}

/// `dateFrom`/`dateTo`: `yyyy-MM-dd` or epoch milliseconds. A `dateTo` day
/// is inclusive, so the bound is the next midnight.
fn date(
    pairs: &[(String, String)],
    key: &str,
    end_of_day: bool,
) -> KcResult<Option<DateTime<Utc>>> {
    let Some(raw) = one(pairs, key) else {
        return Ok(None);
    };
    let invalid = || {
        KcError::bad_request(format!(
            "Invalid value for '{key}', expected format is yyyy-MM-dd or an Epoch timestamp"
        ))
    };
    if let Ok(millis) = raw.parse::<i64>() {
        let at = Utc
            .timestamp_millis_opt(millis)
            .single()
            .ok_or_else(invalid)?;
        return Ok(Some(if end_of_day {
            at.checked_add_signed(chrono::Duration::milliseconds(1))
                .ok_or_else(invalid)?
        } else {
            at
        }));
    }
    let day = NaiveDate::parse_from_str(raw, "%Y-%m-%d").map_err(|_| invalid())?;
    let day = if end_of_day {
        day.checked_add_days(Days::new(1)).ok_or_else(invalid)?
    } else {
        day
    };
    Ok(Some(
        day.and_hms_opt(0, 0, 0).ok_or_else(invalid)?.and_utc(),
    ))
}

/// The realm's audit events in a window, newest first, at most
/// [`SCAN_LIMIT`].
async fn audit(
    state: &HekatekeyState,
    realm: &Realm,
    user: Option<Uuid>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
) -> KcResult<Vec<AuditEvent>> {
    let mut events = Vec::new();
    let mut cursor = None;
    loop {
        let page = state
            .hardening
            .audit
            .list(&AuditQuery {
                org_id: Some(realm.org_id),
                user_id: user,
                event_type: None,
                since,
                until,
                limit: Some(MAX_AUDIT_PAGE_SIZE),
                cursor,
            })
            .await?;
        events.extend(page.events);
        match page.next_cursor {
            Some(next) if events.len() < SCAN_LIMIT => cursor = Some(next),
            _ => break,
        }
    }
    Ok(events)
}

fn text(metadata: &Value, key: &str) -> Option<String> {
    metadata
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Whether the event is something a user did to their own account.
fn by_themselves(event: &AuditEvent) -> bool {
    event.actor_user_id.is_some() && event.actor_user_id == event.target_user_id
}

/// Keycloak's `EventType` (and `error`) for an audit event.
fn user_event_type(event: &AuditEvent) -> Option<(&'static str, Option<&'static str>)> {
    use AuditEventType as T;
    Some(match event.event_type {
        T::LoginSucceeded | T::BrokerLoginSucceeded => ("LOGIN", None),
        T::LoginFailed | T::MfaFailed => ("LOGIN_ERROR", Some("invalid_user_credentials")),
        T::BrokerLoginFailed => (
            "IDENTITY_PROVIDER_LOGIN_ERROR",
            Some("identity_provider_login_failure"),
        ),
        T::BrokerIdentityLinked => ("IDENTITY_PROVIDER_LINK_ACCOUNT", None),
        T::BrokerTokenRead => ("IDENTITY_PROVIDER_RETRIEVE_TOKEN", None),
        T::BrokerUserProvisioned => ("REGISTER", None),
        T::LockedOut => ("LOGIN_ERROR", Some("user_temporarily_disabled")),
        T::Logout => ("LOGOUT", None),
        // Someone ending their own session from their account.
        T::SessionRevoked if by_themselves(event) => ("LOGOUT", None),
        T::PasswordChanged => ("UPDATE_PASSWORD", None),
        T::MfaEnrolled => ("UPDATE_TOTP", None),
        T::MfaDisabled => ("REMOVE_TOTP", None),
        T::ConsentGranted => ("GRANT_CONSENT", None),
        T::TokenRevoked => ("REVOKE_GRANT", None),
        T::RefreshReuseDetected => ("REFRESH_TOKEN_ERROR", Some("invalid_token")),
        T::AuthorizationCodeReplayed => ("CODE_TO_TOKEN_ERROR", Some("invalid_code")),
        T::TokenExchanged => ("TOKEN_EXCHANGE", None),
        T::UserImpersonated => ("IMPERSONATE", None),
        T::UserImpersonationDenied => ("IMPERSONATE_ERROR", Some("not_allowed")),
        T::TokenIssued => match event.metadata.get("grant").and_then(Value::as_str) {
            Some("authorization_code") => ("CODE_TO_TOKEN", None),
            Some("refresh_token") => ("REFRESH_TOKEN", None),
            Some("client_credentials") => ("CLIENT_LOGIN", None),
            Some("password") => ("LOGIN", None),
            Some("urn:ietf:params:oauth:grant-type:jwt-bearer") => {
                ("JWT_AUTHORIZATION_GRANT", None)
            }
            Some("urn:openid:params:grant-type:ciba") => ("AUTHREQID_TO_TOKEN", None),
            Some("urn:ietf:params:oauth:grant-type:device_code") => {
                ("OAUTH2_DEVICE_CODE_TO_TOKEN", None)
            }
            _ => return None,
        },
        _ => return None,
    })
}

/// Keycloak's `OperationType`, `ResourceType` and resource path (empty for
/// the realm itself) for an audit event about administration.
fn admin_event_type(event: &AuditEvent) -> Option<(&'static str, &'static str, String)> {
    use AuditEventType as T;
    let client = || {
        text(&event.metadata, "clientId")
            .map(|id| format!("clients/{}", client_uuid(&id)))
            .unwrap_or_else(|| "clients".to_string())
    };
    let user = || {
        event
            .target_user_id
            .map(|id| format!("users/{id}"))
            .unwrap_or_else(|| "users".to_string())
    };
    let group = || {
        text(&event.metadata, "groupId")
            .map(|id| format!("groups/{id}"))
            .unwrap_or_else(|| "groups".to_string())
    };
    let idp = || {
        text(&event.metadata, "alias")
            .map(|alias| format!("identity-provider/instances/{alias}"))
            .unwrap_or_else(|| "identity-provider/instances".to_string())
    };
    // A client's part of a path; the realm's own is `realm`.
    let of_client = |realm: &str, of_client: &str| match text(&event.metadata, "clientId") {
        Some(id) => format!("clients/{}{of_client}", client_uuid(&id)),
        None => realm.to_string(),
    };
    let has_client = event.metadata.get("clientId").is_some();
    let named = |key: &str| text(&event.metadata, key).unwrap_or_default();
    let component = || format!("components/{}", named("componentId"));
    let role = |path: &str| {
        let kind = if has_client {
            "CLIENT_ROLE"
        } else {
            "REALM_ROLE"
        };
        let path = format!("roles/{}{path}", named("role"));
        (kind, of_client(&path, &format!("/{path}")))
    };
    let mappings = || {
        let holder = match event.target_user_id {
            Some(_) => user(),
            None => group(),
        };
        if has_client {
            let client = of_client("", "");
            (
                "CLIENT_ROLE_MAPPING",
                format!("{holder}/role-mappings/{client}"),
            )
        } else {
            (
                "REALM_ROLE_MAPPING",
                format!("{holder}/role-mappings/realm"),
            )
        }
    };
    let scope = || format!("client-scopes/{}", named("scopeId"));
    let assigned_scope = || {
        let kind = match event.metadata.get("optional").and_then(Value::as_bool) {
            Some(true) => "optional",
            _ => "default",
        };
        let id = named("scopeId");
        let resource = if has_client {
            "CLIENT_SCOPE_CLIENT_MAPPING"
        } else {
            "CLIENT_SCOPE"
        };
        let path = of_client(
            &format!("default-{kind}-client-scopes/{id}"),
            &format!("/{kind}-client-scopes/{id}"),
        );
        (resource, path)
    };
    let initial_access = || format!("clients-initial-access/{}", named("credentialId"));
    let with = |operation, (resource, path)| (operation, resource, path);
    Some(match event.event_type {
        // What people do to their own account is not administration.
        T::SessionRevoked | T::MemberRemoved if by_themselves(event) => return None,
        T::SessionRevoked => (
            "DELETE",
            "USER_SESSION",
            format!("sessions/{}", named("reference")),
        ),
        T::MemberSignedOut => ("ACTION", "USER", format!("{}/logout", user())),
        T::MemberSuspended | T::MemberReactivated | T::MemberRoleChanged => {
            ("UPDATE", "USER", user())
        }
        T::MemberRemoved => ("DELETE", "USER", user()),
        T::PasswordResetRequested => (
            "ACTION",
            "USER",
            format!("{}/execute-actions-email", user()),
        ),
        T::CredentialRemoved => (
            "ACTION",
            "USER",
            format!("{}/credentials/{}", user(), named("credentialId")),
        ),
        T::CredentialUpdated => (
            "UPDATE",
            "USER",
            format!("{}/credentials/{}", user(), named("credentialId")),
        ),
        T::LockoutCleared => (
            "DELETE",
            "USER_LOGIN_FAILURE",
            format!("attack-detection/brute-force/{}", user()),
        ),
        T::UserImpersonated => ("ACTION", "USER", format!("{}/impersonation", user())),
        T::UserProfileUpdated => ("UPDATE", "USER_PROFILE", "users/profile".to_string()),
        // The events config is the realm's, at a path of its own.
        T::OrganizationUpdated if event.metadata["changes"] == json!(["eventsConfig"]) => {
            ("UPDATE", "REALM", "events/config".to_string())
        }
        T::OrganizationCreated => ("CREATE", "REALM", String::new()),
        T::OrganizationUpdated
        | T::OrganizationSuspended
        | T::OrganizationReactivated
        | T::SettingsUpdated => ("UPDATE", "REALM", String::new()),
        T::OrganizationSignedOut => ("ACTION", "REALM", "logout-all".to_string()),
        T::RoleCreated => with("CREATE", role("")),
        T::RoleDeleted => with("DELETE", role("")),
        // Keycloak creates and deletes composites (`RoleResource.java:140`).
        T::RoleUpdated => match named("composites").as_str() {
            "added" => with("CREATE", role("/composites")),
            "removed" => with("DELETE", role("/composites")),
            _ => with("UPDATE", role("")),
        },
        T::RoleMappingsAdded => with("CREATE", mappings()),
        T::RoleMappingsRemoved => with("DELETE", mappings()),
        T::GroupMemberAdded => (
            "CREATE",
            "GROUP_MEMBERSHIP",
            format!("{}/{}", user(), group()),
        ),
        T::GroupMemberRemoved => (
            "DELETE",
            "GROUP_MEMBERSHIP",
            format!("{}/{}", user(), group()),
        ),
        T::ClientScopeCreated => ("CREATE", "CLIENT_SCOPE", scope()),
        T::ClientScopeUpdated => ("UPDATE", "CLIENT_SCOPE", scope()),
        T::ClientScopeDeleted => ("DELETE", "CLIENT_SCOPE", scope()),
        T::ClientScopeAssigned => with("CREATE", assigned_scope()),
        T::ClientScopeUnassigned => with("DELETE", assigned_scope()),
        T::AuthorizationServicesUpdated => {
            let operation = match named("operation").as_str() {
                "CREATE" => "CREATE",
                "DELETE" => "DELETE",
                _ => "UPDATE",
            };
            let kind = match named("kind").as_str() {
                "resource" => "AUTHORIZATION_RESOURCE",
                "scope" => "AUTHORIZATION_SCOPE",
                "policy" => "AUTHORIZATION_POLICY",
                _ => "AUTHORIZATION_RESOURCE_SERVER",
            };
            let path = format!("{}/authz/resource-server{}", client(), named("path"));
            (operation, kind, path)
        }
        T::InitialAccessTokenCreated => ("CREATE", "CLIENT_INITIAL_ACCESS_MODEL", initial_access()),
        T::InitialAccessTokenRevoked => ("DELETE", "CLIENT_INITIAL_ACCESS_MODEL", initial_access()),
        T::ClientPolicyUpdated => ("UPDATE", "CLIENT", client()),
        T::ClientCreated | T::SamlClientCreated => ("CREATE", "CLIENT", client()),
        T::ClientUpdated | T::SamlClientUpdated => ("UPDATE", "CLIENT", client()),
        T::ClientDeleted | T::SamlClientDeleted => ("DELETE", "CLIENT", client()),
        T::ClientSecretRotated => ("ACTION", "CLIENT", format!("{}/client-secret", client())),
        T::IdentityProviderCreated => ("CREATE", "IDENTITY_PROVIDER", idp()),
        T::IdentityProviderUpdated => ("UPDATE", "IDENTITY_PROVIDER", idp()),
        T::IdentityProviderDeleted => ("DELETE", "IDENTITY_PROVIDER", idp()),
        T::RequiredActionConfigured => (
            "UPDATE",
            "REQUIRED_ACTION",
            format!("authentication/required-actions/{}", named("alias")),
        ),
        T::RequiredActionsDemanded => ("UPDATE", "USER", user()),
        T::ComponentCreated => ("CREATE", "COMPONENT", component()),
        T::ComponentUpdated => ("UPDATE", "COMPONENT", component()),
        T::ComponentDeleted => ("DELETE", "COMPONENT", component()),
        T::DirectoryNameReleased => ("UPDATE", "USER", user()),
        T::DirectorySynchronized => (
            "ACTION",
            "USER_STORAGE_PROVIDER",
            format!("user-storage/{}/sync", named("componentId")),
        ),
        T::BrokerIdentityLinked if named("adminAction") == "link" => (
            "CREATE",
            "USER",
            format!("{}/federated-identity/{}", user(), named("alias")),
        ),
        T::ScimUserCreated => ("CREATE", "USER", user()),
        T::ScimUserUpdated if named("federatedIdentity") == "removed" => (
            "DELETE",
            "USER",
            format!("{}/federated-identity/{}", user(), named("alias")),
        ),
        T::ScimUserUpdated => ("UPDATE", "USER", user()),
        T::ScimUserDeleted => ("DELETE", "USER", user()),
        T::ScimGroupCreated => ("CREATE", "GROUP", group()),
        T::ScimGroupUpdated => ("UPDATE", "GROUP", group()),
        T::ScimGroupDeleted => ("DELETE", "GROUP", group()),
        _ => return None,
    })
}

fn realm_id(realm: &Realm) -> String {
    realm.org_id.to_string()
}

/// Keep `first`..`first + max` of `events`, oldest first when asked.
fn window<T>(mut items: Vec<T>, pairs: &[(String, String)]) -> KcResult<Vec<T>> {
    if one(pairs, "direction").is_some_and(|d| d.eq_ignore_ascii_case("asc")) {
        items.reverse();
    }
    let first = number(pairs, "first")?.unwrap_or(0);
    let max = match one(pairs, "max") {
        None => DEFAULT_MAX,
        Some(raw) => {
            let n = raw
                .parse::<i64>()
                .map_err(|_| KcError::bad_request("Invalid value for max"))?;
            if n < 0 {
                super::MAX_PAGE
            } else {
                (n as usize).min(super::MAX_PAGE)
            }
        }
    };
    Ok(items.into_iter().skip(first).take(max).collect())
}

/// `GET /events`: `type`, `client`, `user`, `dateFrom`, `dateTo`,
/// `ipAddress`, `first`, `max`, `direction`.
pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    RawQuery(query): RawQuery,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let q = pairs(query);
    let types = many(&q, "type");
    let user = match one(&q, "user") {
        Some(raw) => match Uuid::parse_str(raw) {
            Ok(id) => Some(id),
            Err(_) => return Ok(Json(json!([]))),
        },
        None => None,
    };
    let client = one(&q, "client");
    let ip = one(&q, "ipAddress");
    let ids = ClientIds::load(&state, &realm).await?;
    let events = audit(
        &state,
        &realm,
        user,
        date(&q, "dateFrom", false)?,
        date(&q, "dateTo", true)?,
    )
    .await?;
    let mut out = Vec::new();
    for event in &events {
        let Some((kind, error)) = user_event_type(event) else {
            continue;
        };
        if !types.is_empty() && !types.iter().any(|t| t == kind) {
            continue;
        }
        let client_id = text(&event.metadata, "clientId").map(|id| ids.of(&id).to_string());
        if client.is_some() && client_id.as_deref() != client {
            continue;
        }
        if ip.is_some() && event.ip.as_deref() != ip {
            continue;
        }
        let mut details = Map::new();
        for key in ["grant", "reason", "scope"] {
            if let Some(value) = text(&event.metadata, key) {
                details.insert(key.to_string(), Value::String(value));
            }
        }
        let mut rep = json!({
            "id": event.event_id,
            "time": event.created_at.timestamp_millis(),
            "type": kind,
            "realmId": realm_id(&realm),
            "details": details,
        });
        if let Some(client_id) = client_id {
            rep["clientId"] = Value::String(client_id);
        }
        if let Some(user) = event.target_user_id.or(event.actor_user_id) {
            rep["userId"] = json!(user);
        }
        if let Some(session) = text(&event.metadata, "sessionId") {
            rep["sessionId"] = Value::String(session);
        }
        if let Some(ip) = &event.ip {
            rep["ipAddress"] = Value::String(ip.clone());
        }
        if let Some(error) = error {
            rep["error"] = Value::String(error.to_string());
        }
        out.push(rep);
    }
    Ok(Json(Value::Array(window(out, &q)?)))
}

/// `GET /admin-events`: `operationTypes`, `resourceTypes`, `resourcePath`,
/// `authUser`, `authIpAddress`, `dateFrom`, `dateTo`, `first`, `max`,
/// `direction`.
pub(super) async fn list_admin(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    RawQuery(query): RawQuery,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let q = pairs(query);
    let operations = many(&q, "operationTypes");
    let resources = many(&q, "resourceTypes");
    let path = one(&q, "resourcePath");
    let auth_user = one(&q, "authUser");
    let auth_ip = one(&q, "authIpAddress");
    let events = audit(
        &state,
        &realm,
        None,
        date(&q, "dateFrom", false)?,
        date(&q, "dateTo", true)?,
    )
    .await?;
    let mut out = Vec::new();
    for event in &events {
        let Some((operation, resource, resource_path)) = admin_event_type(event) else {
            continue;
        };
        if !operations.is_empty() && !operations.iter().any(|o| o == operation) {
            continue;
        }
        if !resources.is_empty() && !resources.iter().any(|r| r == resource) {
            continue;
        }
        if let Some(path) = path {
            // Keycloak's `*` wildcard.
            let matches = match path.strip_suffix('*') {
                Some(prefix) => resource_path.starts_with(prefix),
                None => resource_path == path,
            };
            if !matches {
                continue;
            }
        }
        let actor = event.actor_user_id.map(|id| id.to_string());
        if auth_user.is_some() && actor.as_deref() != auth_user {
            continue;
        }
        if auth_ip.is_some() && event.ip.as_deref() != auth_ip {
            continue;
        }
        let mut auth = json!({ "realmId": realm_id(&realm) });
        if let Some(actor) = actor {
            auth["userId"] = Value::String(actor);
        }
        if let Some(client) = event.actor_client_id {
            auth["clientId"] = json!(client);
        }
        if let Some(ip) = &event.ip {
            auth["ipAddress"] = Value::String(ip.clone());
        }
        let mut rep = json!({
            "id": event.event_id,
            "time": event.created_at.timestamp_millis(),
            "realmId": realm_id(&realm),
            "authDetails": auth,
            "operationType": operation,
            "resourceType": resource,
        });
        if !resource_path.is_empty() {
            rep["resourcePath"] = Value::String(resource_path);
        }
        out.push(rep);
    }
    Ok(Json(Value::Array(window(out, &q)?)))
}

/// `DELETE /events` and `DELETE /admin-events`.
pub(super) async fn clear(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<StatusCode> {
    admin.realm(&state, &realm).await?;
    Err(KcError::not_implemented(
        "events are Hekatekey's audit log, which is append-only",
    ))
}

/// The fields of a `RealmEventsConfigRepresentation`.
const CONFIG_FIELDS: [&str; 6] = [
    "eventsEnabled",
    "eventsExpiration",
    "eventsListeners",
    "enabledEventTypes",
    "adminEventsEnabled",
    "adminEventsDetailsEnabled",
];

/// The events config of a realm document.
pub(super) fn config(document: &Value) -> Value {
    let field = |key: &str, default: Value| document.get(key).cloned().unwrap_or(default);
    let mut config = json!({
        "eventsEnabled": field("eventsEnabled", json!(false)),
        "eventsListeners": field("eventsListeners", json!(["jboss-logging"])),
        "enabledEventTypes": field("enabledEventTypes", json!([])),
        "adminEventsEnabled": field("adminEventsEnabled", json!(false)),
        "adminEventsDetailsEnabled": field("adminEventsDetailsEnabled", json!(false)),
    });
    if let Some(expiration) = document.get("eventsExpiration") {
        config["eventsExpiration"] = expiration.clone();
    }
    config
}

/// `GET /events/config`.
pub(super) async fn get_config(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    Ok(Json(config(
        &state.keycloak().realm_document(realm.org_id).await?,
    )))
}

/// `PUT /events/config`: the fields given replace the stored ones.
pub(super) async fn put_config(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    let mut document = state.keycloak().realm_document(realm.org_id).await?;
    for key in CONFIG_FIELDS {
        if let Some(value) = body.get(key).filter(|v| !v.is_null()) {
            document[key] = value.clone();
        }
    }
    state
        .keycloak()
        .set_realm_document(realm.org_id, &document)
        .await?;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::OrganizationUpdated,
            None,
            json!({ "changes": ["eventsConfig"] }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}
