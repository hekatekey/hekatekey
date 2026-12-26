//! `/admin/realms/{realm}/users`: the organization's members, written
//! through the SCIM service (see the module doc comment of `super`), and
//! its clients' service accounts ([`super::service_accounts`]).

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_storage::RoleHolder;
use hekatekey_identity::mailer::{password_reset_email, required_actions_email};
use hekatekey_identity::org_store::User;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::required_actions::RequiredAction;
use hekatekey_identity::scim::store::ScimUserRecord;
use hekatekey_identity::scim::token::DEFAULT_PROVISIONING_DOMAIN;
use hekatekey_identity::security_event::InitiatingEntity;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::groups::{group_brief, group_paths};
use super::required_actions;
use super::roles::group_grants;
use super::service_accounts::{self, account, account_to_change, Account};
use super::{created, db, millis, object, page, search_term, Admin, KcError, KcResult, Realm};
use crate::auth::admin_routes::sign_out_in_org;
use crate::auth::login_hardening::ClientContext;
use crate::auth::password_reset_routes::{issue_password_reset, ResetMail};
use crate::auth::required_actions::realm_actions;
use crate::keycloak::mail::mailer_of;
use crate::scim::service;
use crate::HekatekeyState;

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const UPDATE_PASSWORD: &str = "UPDATE_PASSWORD";
const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

// ── reading ──────────────────────────────────────────────────────────────

/// What a UserRepresentation adds to the SCIM record.
#[derive(Default)]
pub(super) struct Extras {
    verified: HashMap<Uuid, bool>,
    required: HashMap<Uuid, Vec<RequiredAction>>,
    attributes: HashMap<Uuid, Map<String, Value>>,
}

impl Extras {
    fn demanded(&self, user_id: Uuid) -> Vec<&'static str> {
        let actions = self.required.get(&user_id);
        let actions = actions.into_iter().flatten();
        actions.map(|action| action.alias()).collect()
    }
}

pub(super) async fn extras(state: &HekatekeyState, org_id: Uuid, ids: &[Uuid]) -> KcResult<Extras> {
    let verified = state
        .keycloak()
        .emails_verified(ids)
        .await
        .map_err(db("reading users"))?;
    let attributes = state
        .keycloak()
        .user_attributes(org_id, ids)
        .await
        .map_err(db("reading user attributes"))?;
    let required = match &state.storage.required_actions {
        Some(store) => store
            .demanded(org_id, ids)
            .await
            .map_err(db("reading required actions"))?,
        None => HashMap::new(),
    };
    Ok(Extras {
        verified,
        required,
        attributes: attributes
            .into_iter()
            .filter_map(|(id, v)| match v {
                Value::Object(map) if !map.is_empty() => Some((id, map)),
                _ => None,
            })
            .collect(),
    })
}

fn text<'a>(document: &'a Map<String, Value>, path: &[&str]) -> Option<&'a str> {
    let mut value = document.get(path[0])?;
    for key in &path[1..] {
        value = value.get(*key)?;
    }
    value.as_str()
}

/// The member's email in this realm: the provisioned primary email, else
/// the account's.
pub(in crate::keycloak) fn email(record: &ScimUserRecord) -> Option<String> {
    record
        .provisioned
        .as_ref()
        .and_then(|p| p.document.get("emails"))
        .and_then(Value::as_array)
        .and_then(|emails| {
            emails
                .iter()
                .find(|e| e.get("primary") == Some(&Value::Bool(true)))
                .or_else(|| emails.first())
        })
        .and_then(|e| e.get("value"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| record.email.clone())
}

/// Whether the email the member has in this realm is verified. The account
/// keeps the mark for its own address only.
pub(in crate::keycloak) fn email_verified(record: &ScimUserRecord, account: Option<bool>) -> bool {
    let lower = |email: Option<String>| email.map(|email| email.to_ascii_lowercase());
    account.unwrap_or(false) && lower(email(record)) == lower(record.email.clone())
}

/// A UserRepresentation.
pub(super) fn representation(record: &ScimUserRecord, extras: &Extras) -> Value {
    let document = record.provisioned.as_ref().map(|p| &p.document);
    let first = document.and_then(|d| text(d, &["name", "givenName"]));
    let last = document.and_then(|d| text(d, &["name", "familyName"]));
    let mut user = json!({
        "id": record.user_id,
        "username": record.user_name(),
        "emailVerified": email_verified(record, extras.verified.get(&record.user_id).copied()),
        "enabled": record.is_active() && record.disabled_at.is_none(),
        "createdTimestamp": millis(record.member_since),
        "totp": false,
        "disableableCredentialTypes": [],
        "requiredActions": extras.demanded(record.user_id),
        "notBefore": 0,
        "access": {
            "manageGroupMembership": true,
            "view": true,
            "mapRoles": true,
            "impersonate": false,
            "manage": true
        }
    });
    if let Some(email) = email(record) {
        user["email"] = Value::String(email);
    }
    if let Some(first) = first {
        user["firstName"] = Value::String(first.to_string());
    }
    if let Some(last) = last {
        user["lastName"] = Value::String(last.to_string());
    }
    if let Some(attributes) = extras.attributes.get(&record.user_id) {
        user["attributes"] = Value::Object(attributes.clone());
    }
    user
}

pub(super) async fn all_records(
    state: &HekatekeyState,
    org_id: Uuid,
) -> KcResult<Vec<ScimUserRecord>> {
    let mut records = state
        .storage
        .scim
        .list_users(org_id, DEFAULT_PROVISIONING_DOMAIN)
        .await?;
    records.sort_by_key(|r| r.user_name().to_lowercase());
    Ok(records)
}

pub(super) async fn record(
    state: &HekatekeyState,
    org_id: Uuid,
    raw_id: &str,
) -> KcResult<ScimUserRecord> {
    let not_found = || KcError::not_found("User not found");
    let id = Uuid::parse_str(raw_id).map_err(|_| not_found())?;
    state
        .storage
        .scim
        .get_user(org_id, DEFAULT_PROVISIONING_DOMAIN, id)
        .await?
        .ok_or_else(not_found)
}

pub(super) async fn representations(
    state: &HekatekeyState,
    org_id: Uuid,
    records: &[ScimUserRecord],
) -> KcResult<Vec<Value>> {
    let ids: Vec<Uuid> = records.iter().map(|r| r.user_id).collect();
    let extras = extras(state, org_id, &ids).await?;
    Ok(records.iter().map(|r| representation(r, &extras)).collect())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct UserQuery {
    search: Option<String>,
    username: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    exact: Option<bool>,
    first: Option<i64>,
    max: Option<i64>,
    #[serde(rename = "emailVerified")]
    #[serde(default, deserialize_with = "super::lenient_bool")]
    email_verified: Option<bool>,
}

impl UserQuery {
    /// Whether service accounts are among the results: only when a field is
    /// asked for, never in the whole list or a `search`
    /// (`JpaUserProvider.java:791,1331`).
    fn includes_service_accounts(&self) -> bool {
        self.search.is_none()
            && (self.username.is_some()
                || self.email.is_some()
                || self.first_name.is_some()
                || self.last_name.is_some()
                || self.enabled.is_some()
                || self.email_verified.is_some()
                || self.exact.is_some())
    }
}

fn matches(user: &Value, q: &UserQuery) -> bool {
    let exact = q.exact.unwrap_or(false);
    let field = |name: &str| {
        user.get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase()
    };
    let test = |value: String, wanted: &str| {
        let wanted = search_term(wanted);
        if exact {
            value == wanted
        } else {
            value.contains(&wanted)
        }
    };
    if let Some(search) = q.search.as_deref() {
        if !search_matches(user, search, exact) {
            return false;
        }
    }
    for (name, wanted) in [
        ("username", &q.username),
        ("email", &q.email),
        ("firstName", &q.first_name),
        ("lastName", &q.last_name),
    ] {
        if let Some(wanted) = wanted {
            if !test(field(name), wanted) {
                return false;
            }
        }
    }
    if let Some(enabled) = q.enabled {
        if user["enabled"] != Value::Bool(enabled) {
            return false;
        }
    }
    if let Some(verified) = q.email_verified {
        if user["emailVerified"] != Value::Bool(verified) {
            return false;
        }
    }
    true
}

/// Keycloak's `search`: prefix by default (`foo`, `foo*`), infix with
/// `*foo*`, exact with `"foo"` or `exact=true`, over the username, email,
/// first and last name; also the id itself.
fn search_matches(user: &Value, raw: &str, exact: bool) -> bool {
    let raw = raw.trim();
    if raw.is_empty() || raw == "*" {
        return true;
    }
    if user["id"].as_str() == Some(raw) {
        return true;
    }
    let quoted = raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"');
    let infix = raw.starts_with('*');
    let term = search_term(raw.trim_matches('"'));
    ["username", "email", "firstName", "lastName"]
        .iter()
        .any(|name| {
            let value = user
                .get(*name)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_lowercase();
            if quoted || exact {
                value == term
            } else if infix {
                value.contains(&term)
            } else {
                value.starts_with(&term)
            }
        })
}

async fn filtered(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    q: &UserQuery,
) -> KcResult<Vec<Value>> {
    // `query-users` alone may ask, and sees nobody.
    if !admin.sees_users() {
        return Ok(Vec::new());
    }
    let records = all_records(state, realm.org_id).await?;
    let mut users = representations(state, realm.org_id, &records).await?;
    if q.includes_service_accounts() {
        users.extend(service_accounts::representations(state, realm).await?);
        users.sort_by_key(|u| {
            u["username"]
                .as_str()
                .map(str::to_lowercase)
                .unwrap_or_default()
        });
    }
    users.retain(|user| matches(user, q));
    Ok(users)
}

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(q): Query<UserQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let users = filtered(&state, &admin, &realm, &q).await?;
    Ok(Json(Value::Array(page(
        users,
        q.first,
        q.max.or(Some(100)),
    ))))
}

pub(super) async fn count(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(q): Query<UserQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    Ok(Json(json!(filtered(&state, &admin, &realm, &q)
        .await?
        .len())))
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    Ok(Json(match account(&state, realm.org_id, &id).await? {
        Account::Member(record) => {
            let extras = extras(&state, realm.org_id, &[record.user_id]).await?;
            let mut user = representation(&record, &extras);
            if let Some(store) = &state.storage.directories {
                if let Some(link) = store.link_of(realm.org_id, record.user_id).await? {
                    user["federationLink"] = json!(link.component_id);
                }
            }
            user
        }
        Account::Service(account) => service_accounts::representation(
            &account,
            &super::clients::ClientIds::load(&state, &realm).await?,
        ),
    }))
}

// ── writing ──────────────────────────────────────────────────────────────

/// The password among a representation's `credentials`, and whether it is
/// temporary.
fn password(body: &Map<String, Value>) -> KcResult<Option<(String, bool)>> {
    let Some(credentials) = body.get("credentials").and_then(Value::as_array) else {
        return Ok(None);
    };
    for credential in credentials {
        let kind = credential
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("password");
        if kind != "password" {
            return Err(KcError::not_implemented(format!(
                "credentials of type {kind:?} are not supported: only password"
            )));
        }
        if let Some(value) = credential.get("value").and_then(Value::as_str) {
            let temporary = credential.get("temporary").and_then(Value::as_bool);
            return Ok(Some((value.to_string(), temporary == Some(true))));
        }
    }
    Ok(None)
}

fn conflict(e: KcError) -> KcError {
    if e.status() == StatusCode::CONFLICT {
        KcError::conflict("User exists with same username or email")
    } else {
        e
    }
}

async fn set_email_verified(state: &HekatekeyState, user_id: Uuid, verified: bool) -> KcResult<()> {
    // A member whose account another organization shares keeps what that
    // account has: every organization's clients read this flag.
    if state.orgs.list_organizations_for_user(user_id).await?.len() > 1 {
        return Ok(());
    }
    state
        .storage
        .oidc
        .set_email_verified(user_id, verified)
        .await?;
    Ok(())
}

/// `attributes` as they are kept: names to lists of strings.
pub(super) fn normalized_attributes(attributes: &Value) -> KcResult<Value> {
    let Value::Object(map) = attributes else {
        return Err(KcError::bad_request(
            "attributes is an object of attribute names to lists of values",
        ));
    };
    let mut normalized = Map::new();
    for (name, value) in map {
        let values = match value {
            Value::Array(items) => items
                .iter()
                .map(|v| match v {
                    Value::String(s) => Value::String(s.clone()),
                    other => Value::String(other.to_string()),
                })
                .collect(),
            Value::String(s) => vec![Value::String(s.clone())],
            Value::Null => continue,
            other => vec![Value::String(other.to_string())],
        };
        normalized.insert(name.clone(), Value::Array(values));
    }
    Ok(Value::Object(normalized))
}

/// What a representation sets beyond the SCIM attributes.
async fn apply_extras(
    state: &HekatekeyState,
    realm: &Realm,
    user_id: Uuid,
    body: &Map<String, Value>,
) -> KcResult<()> {
    if let Some(verified) = body.get("emailVerified").and_then(Value::as_bool) {
        set_email_verified(state, user_id, verified).await?;
    }
    if let Some(attributes) = body.get("attributes").filter(|v| !v.is_null()) {
        state
            .keycloak()
            .set_user_attributes(realm.org_id, user_id, &normalized_attributes(attributes)?)
            .await
            .map_err(db("storing user attributes"))?;
    }
    Ok(())
}

/// An email the account can keep. Any other would be shown and never used.
fn checked_email(email: &str) -> KcResult<String> {
    crate::auth::routes::normalize_email(email)
        .map_err(|_| KcError::bad_request("Invalid email address."))
}

fn string_field<'a>(body: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    body.get(name).and_then(Value::as_str)
}

/// The groups a new user's `groups` names by path, each one the caller may
/// put someone in.
async fn groups_named(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    body: &Map<String, Value>,
) -> KcResult<Vec<Uuid>> {
    let Some(paths) = body.get("groups").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let by_path = group_paths(state, realm.org_id).await?;
    let mut groups = Vec::new();
    for path in paths.iter().filter_map(Value::as_str) {
        let group = by_path
            .iter()
            .find(|(p, _)| p == path || p.trim_start_matches('/') == path)
            .map(|(_, g)| g.group_id)
            .ok_or_else(|| KcError::bad_request(format!("Group {path} not found")))?;
        admin.check_grants(realm, &group_grants(state, realm, group).await?)?;
        groups.push(group);
    }
    Ok(groups)
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    let email = string_field(&body, "email")
        .map(str::trim)
        .filter(|e| !e.is_empty());
    // `UsersResource.java:154`: the realm's setting makes the email the name.
    let settings = state.org_settings(realm.org_id).await?;
    let username = if settings.registration_email_as_username {
        email
    } else {
        string_field(&body, "username")
    };
    let username = username
        .map(|u| u.trim().to_lowercase())
        .filter(|u| !u.is_empty())
        .ok_or_else(|| KcError::bad_request("User name is missing"))?;
    if string_field(&body, "serviceAccountClientId").is_some() {
        return Err(KcError::bad_request(
            "a service account is made by its client: set serviceAccountsEnabled on the client",
        ));
    }
    service_accounts::check_username(&state, &realm, &username).await?;
    let groups = groups_named(&state, &admin, &realm, &body).await?;
    let mut scim = json!({ "schemas": [USER_SCHEMA], "userName": username });
    let mut name = Map::new();
    if let Some(first) = string_field(&body, "firstName") {
        name.insert("givenName".into(), first.into());
    }
    if let Some(last) = string_field(&body, "lastName") {
        name.insert("familyName".into(), last.into());
    }
    if !name.is_empty() {
        scim["name"] = Value::Object(name);
    }
    if let Some(email) = email {
        scim["emails"] =
            json!([{ "value": checked_email(email)?, "primary": true, "type": "work" }]);
    }
    if let Some(enabled) = body.get("enabled").and_then(Value::as_bool) {
        scim["active"] = Value::Bool(enabled);
    }
    let mut aliases = required_actions::listed(&body)?.unwrap_or_default();
    if let Some((password, temporary)) = password(&body)? {
        scim["password"] = Value::String(password);
        aliases.extend(temporary.then(|| UPDATE_PASSWORD.to_string()));
    }
    let actions = realm_actions(&state, realm.org_id).await?;
    let demanded = required_actions::demandable(&actions, &aliases, &[])?;
    required_actions::check_offered(&state, &demanded).await?;
    let asks_email = demanded.contains(&RequiredAction::UpdateProfile);
    if email.is_none() && !asks_email && demanded.contains(&RequiredAction::VerifyEmail) {
        return Err(KcError::bad_request("VERIFY_EMAIL: the user has no email"));
    }
    let ctx = admin.scim(&state, &realm, client).await?;
    let outcome = service::create_user_who_must(&ctx, &scim, &demanded)
        .await
        .map_err(|e| conflict(e.into()))?;
    let user_id = outcome
        .resource
        .get("id")
        .and_then(Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok())
        .ok_or_else(|| KcError::internal("creating a user", "no id in the result"))?;
    required_actions::audit(&state, &admin, realm.org_id, user_id, &demanded, &[]).await;
    apply_extras(&state, &realm, user_id, &body).await?;
    for group in groups {
        state
            .storage
            .groups
            .add_group_member(realm.org_id, group, user_id)
            .await?;
    }
    Ok(created(
        &state,
        &format!("/admin/realms/{}/users/{user_id}", realm.name),
    )
    .await)
}

fn replace(path: &str, value: Value) -> Value {
    json!({ "op": "replace", "path": path, "value": value })
}

/// `email`: what the account's own email must become (`Some(None)`: none),
/// see [`service::patch_user_and_email`].
async fn patch(
    ctx: &service::Ctx,
    id: Uuid,
    operations: Vec<Value>,
    email: Option<Option<&str>>,
) -> KcResult<()> {
    if operations.is_empty() {
        return Ok(());
    }
    let (id, body) = (
        id.to_string(),
        json!({ "schemas": [PATCH_OP], "Operations": operations }),
    );
    match email {
        Some(email) => service::patch_user_and_email(ctx, &id, &body, email).await,
        None => service::patch_user(ctx, &id, &body, None).await,
    }
    .map_err(|e| conflict(e.into()))?;
    Ok(())
}

/// Update a user: the fields present change, the others stay.
pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    let current = match account_to_change(&state, &admin, &realm, &id).await? {
        Account::Member(record) => *record,
        Account::Service(account) => {
            service_accounts::update(&state, account, &body).await?;
            return Ok(StatusCode::NO_CONTENT);
        }
    };
    let mut operations = Vec::new();
    // An empty email removes it; a missing one leaves it as it is.
    let email = match string_field(&body, "email").map(str::trim) {
        Some("") => Some(None),
        Some(email) => Some(Some(checked_email(email)?)),
        None => None,
    };
    // What the account's own email must become, not just this realm's view of
    // the user: said instead of being read back from the view, which may show
    // another address or none.
    let mut account_email = None;
    let settings = state.org_settings(realm.org_id).await?;
    if settings.registration_email_as_username {
        match &email {
            Some(None) => {
                return Err(KcError::bad_request(
                    "email: it is the user name in this realm (registrationEmailAsUsername), so \
                     it cannot be removed",
                ))
            }
            // The name is the account's email, so it only changes with it.
            Some(Some(email)) if current.email.as_ref() != Some(email) => {
                service_accounts::check_username(&state, &realm, email).await?;
                operations.push(replace("userName", Value::String(email.clone())));
                account_email = Some(Some(email.as_str()));
            }
            _ => {}
        }
    } else {
        let username = string_field(&body, "username").map(|u| u.trim().to_lowercase());
        if let Some(username) = username {
            if !username.is_empty() && username != current.user_name() {
                service_accounts::check_username(&state, &realm, &username).await?;
                operations.push(replace("userName", Value::String(username)));
            }
        }
        if email == Some(None) {
            account_email = Some(None);
        }
    }
    if let Some(first) = string_field(&body, "firstName") {
        operations.push(replace("name.givenName", first.into()));
    }
    if let Some(last) = string_field(&body, "lastName") {
        operations.push(replace("name.familyName", last.into()));
    }
    match &email {
        Some(None) => operations.push(json!({ "op": "remove", "path": "emails" })),
        Some(Some(email)) => operations.push(replace(
            "emails",
            json!([{ "value": email, "primary": true, "type": "work" }]),
        )),
        None => {}
    }
    if let Some(enabled) = body.get("enabled").and_then(Value::as_bool) {
        operations.push(replace("active", Value::Bool(enabled)));
    }
    let mut temporary = false;
    if let Some((password, for_now)) = password(&body)? {
        operations.push(replace("password", Value::String(password)));
        temporary = for_now;
    }
    // The list replaces what is demanded; a temporary password adds to it.
    let (org_id, user_id) = (realm.org_id, current.user_id);
    let extras = extras(&state, org_id, &[user_id]).await?;
    let now = extras.required.get(&user_id).cloned().unwrap_or_default();
    let listed = required_actions::listed(&body)?;
    let mut aliases = listed.clone().unwrap_or_default();
    aliases.extend(temporary.then(|| UPDATE_PASSWORD.to_string()));
    let actions = realm_actions(&state, org_id).await?;
    let mut wanted = required_actions::demandable(&actions, &aliases, &now)?;
    let lifted: Vec<RequiredAction> = match listed {
        Some(_) => now
            .iter()
            .filter(|a| !wanted.contains(a))
            .copied()
            .collect(),
        None => Vec::new(),
    };
    wanted.retain(|action| !now.contains(action));
    if !wanted.is_empty() || !lifted.is_empty() {
        required_actions::check_operator(&state, &admin, user_id).await?;
        let kept: Vec<_> = now
            .iter()
            .filter(|a| !lifted.contains(a))
            .copied()
            .collect();
        required_actions::check_possible(&state, org_id, user_id, &wanted, &kept).await?;
    }
    let ctx = admin.scim(&state, &realm, client).await?;
    if current.provisioned.is_none() && !operations.is_empty() {
        // A member no identity provider wrote yet: the SCIM view starts
        // from the account (its email as the userName).
        operations.insert(0, replace("userName", Value::String(current.user_name())));
    }
    // Demanded before the password changes, lifted after everything else.
    let added = required_actions::demand(&state, &admin, org_id, user_id, &wanted, &[]).await?;
    if let Err(e) = patch(&ctx, user_id, operations, account_email).await {
        required_actions::demand(&state, &admin, org_id, user_id, &[], &added).await?;
        return Err(e);
    }
    apply_extras(&state, &realm, user_id, &body).await?;
    required_actions::demand(&state, &admin, org_id, user_id, &[], &lifted).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let current = match account_to_change(&state, &admin, &realm, &id).await? {
        Account::Member(record) => record,
        // Its client keeps the grant and gets a new one, without the roles.
        Account::Service(account) => {
            state
                .keycloak()
                .delete_service_account(realm.org_id, account.user_id)
                .await
                .map_err(db("deleting a service account"))?;
            return Ok(StatusCode::NO_CONTENT);
        }
    };
    let ctx = admin.scim(&state, &realm, client).await?;
    service::delete_user(&ctx, &current.user_id.to_string(), None).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct Credential {
    #[serde(rename = "type")]
    kind: Option<String>,
    value: Option<String>,
    temporary: Option<bool>,
}

/// `PUT /users/{id}/reset-password`: set the password. A `temporary` one has
/// to be changed at the next sign-in to this realm; any other lifts that.
pub(super) async fn reset_password(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Json(credential): Json<Credential>,
) -> KcResult<StatusCode> {
    if credential.kind.as_deref().is_some_and(|k| k != "password") {
        return Err(KcError::bad_request("only a password can be reset"));
    }
    let value = credential
        .value
        .filter(|v| !v.is_empty())
        .ok_or_else(|| KcError::bad_request("Password is missing"))?;
    let realm = admin.realm(&state, &realm).await?;
    let current = account_to_change(&state, &admin, &realm, &id)
        .await?
        .member()?;
    let ctx = admin.scim(&state, &realm, client).await?;
    let mut operations = vec![replace("password", Value::String(value))];
    if current.provisioned.is_none() {
        operations.insert(0, replace("userName", Value::String(current.user_name())));
    }
    let (org_id, user_id) = (realm.org_id, current.user_id);
    let change = [RequiredAction::UpdatePassword];
    let mut added = Vec::new();
    let extras = extras(&state, org_id, &[user_id]).await?;
    let lifts =
        credential.temporary != Some(true) && extras.demanded(user_id).contains(&UPDATE_PASSWORD);
    if lifts || credential.temporary == Some(true) {
        required_actions::check_operator(&state, &admin, user_id).await?;
    }
    if credential.temporary == Some(true) {
        let actions = realm_actions(&state, org_id).await?;
        required_actions::demandable(&actions, &[UPDATE_PASSWORD.to_string()], &[])?;
        required_actions::check_possible(&state, org_id, user_id, &change, &[]).await?;
        added = required_actions::demand(&state, &admin, org_id, user_id, &change, &[]).await?;
    }
    if let Err(e) = patch(&ctx, user_id, operations, None).await {
        required_actions::demand(&state, &admin, org_id, user_id, &[], &added).await?;
        return Err(e);
    }
    if lifts {
        required_actions::demand(&state, &admin, org_id, user_id, &[], &change).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct ActionsQuery {
    lifespan: Option<i64>,
}

/// The address mail to a member goes to: the account's, or the one its
/// directory gives.
async fn address_of(state: &HekatekeyState, org_id: Uuid, account: &User) -> KcResult<String> {
    let address = match &account.email {
        Some(address) => Some(address.clone()),
        None => {
            let (storage, org) = (&state.storage, Some(org_id));
            crate::auth::sign_in_name::directory_email(storage, org, account.user_id).await?
        }
    };
    // `UserResource.java`, `executeActionsEmail`.
    address.ok_or_else(|| KcError::bad_request("User email missing"))
}

/// Ask a member for `aliases` by email. `UPDATE_PASSWORD` is the
/// password-reset link, good for `lifespan`; the others are asked at the
/// next sign-in, which the email says. All or none.
async fn ask_by_email(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    user_id: Uuid,
    aliases: &[String],
    lifespan: Option<i64>,
) -> KcResult<StatusCode> {
    if aliases.is_empty() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let org_id = realm.org_id;
    let actions = realm_actions(state, org_id).await?;
    let mut asked = required_actions::demandable(&actions, aliases, &[])?;
    required_actions::check_operator(state, admin, user_id).await?;
    let now = extras(state, org_id, &[user_id]).await?;
    let now = now.required.get(&user_id).cloned().unwrap_or_default();
    required_actions::check_possible(state, org_id, user_id, &asked, &now).await?;
    let account = state.orgs.get_user(user_id).await?;
    let address = address_of(state, org_id, &account).await?;
    let settings = state.org_settings(org_id).await?;
    let lasting = match lifespan {
        None => settings.admin_link_ttl,
        Some(seconds) if (60..=86_400).contains(&seconds) => chrono::Duration::seconds(seconds),
        Some(_) => {
            return Err(KcError::bad_request(
                "lifespan: between 60 and 86400 seconds",
            ))
        }
    };
    let new_password = asked.contains(&RequiredAction::UpdatePassword);
    asked.retain(|action| *action != RequiredAction::UpdatePassword);
    let added = required_actions::demand(state, admin, org_id, user_id, &asked, &[]).await?;
    let names: Vec<&str> = actions
        .iter()
        .filter(|own| asked.contains(&own.action))
        .map(|own| own.name.as_str())
        .collect();
    // One message for all of them, so that they are asked together or not at
    // all.
    let sent = async {
        let organization = state.orgs.get_organization(org_id).await?.name;
        if new_password {
            let with_link = |to: &str, link: &str, minutes| match names.is_empty() {
                true => password_reset_email(to, link, minutes),
                false => required_actions_email(to, &organization, &names, Some((link, minutes))),
            };
            return match issue_password_reset(state, &account, lasting, &with_link).await? {
                ResetMail::Sent => Ok(()),
                ResetMail::TooMany => Err(KcError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "The account was sent as many password reset emails as it may within an hour",
                )),
                ResetMail::Pointless => Err(KcError::bad_request(
                    "UPDATE_PASSWORD: the user has no password a link could reset, or the \
                     server has no public address to link to",
                )),
            };
        }
        let mailer = mailer_of(state, org_id, &settings).await?;
        let message = required_actions_email(&address, &organization, &names, None);
        mailer.send(&message).await?;
        Ok(())
    };
    if let Err(e) = sent.await {
        required_actions::demand(state, admin, org_id, user_id, &[], &added).await?;
        tracing::warn!(%user_id, status = %e.status(), "a required actions email was not sent");
        return Err(match e.status().is_server_error() {
            true => KcError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to send execute actions email",
            ),
            false => e,
        });
    }
    if new_password {
        let event = AuditEventType::PasswordResetRequested;
        admin
            .audit(state, org_id, event, Some(user_id), json!({}))
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /users/{id}/execute-actions-email` ([`ask_by_email`]).
pub(super) async fn execute_actions_email(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Query(query): Query<ActionsQuery>,
    Json(actions): Json<Vec<String>>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let current = account_to_change(&state, &admin, &realm, &id).await?;
    let user_id = current.member()?.user_id;
    ask_by_email(&state, &admin, &realm, user_id, &actions, query.lifespan).await
}

/// `PUT /users/{id}/send-verify-email`: [`ask_by_email`] for `VERIFY_EMAIL`.
pub(super) async fn send_verify_email(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let current = account_to_change(&state, &admin, &realm, &id).await?;
    let user_id = current.member()?.user_id;
    let actions = [RequiredAction::VerifyEmail.alias().to_string()];
    ask_by_email(&state, &admin, &realm, user_id, &actions, None).await
}

/// `GET /users/{id}/sessions`: the member's active sessions in this
/// organization. A session's `id` is its reference, never the session id
/// itself (which is a bearer credential).
pub(super) async fn sessions(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let current = match account(&state, realm.org_id, &id).await? {
        Account::Member(record) => record,
        // Its tokens have no session behind them.
        Account::Service(_) => return Ok(Json(json!([]))),
    };
    let sessions = state
        .storage
        .admin
        .list_active_sessions_for_org(realm.org_id, Some(current.user_id))
        .await?;
    let sessions = crate::auth::active_sessions(&state, sessions).await?;
    let name = current.user_name();
    Ok(Json(Value::Array(
        sessions
            .iter()
            .map(|s| {
                json!({
                    "id": session_ref(s.session_id),
                    "username": name,
                    "userId": s.user_id,
                    "ipAddress": s.ip_address,
                    "start": millis(s.created_at),
                    "lastAccess": millis(s.last_seen_at),
                    "rememberMe": s.remember_me,
                    "clients": {}
                })
            })
            .collect(),
    )))
}

/// `POST /users/{id}/logout`: end the member's sessions and refresh tokens
/// in this organization, offline ones included (`UserResource.java:829`).
pub(super) async fn logout(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let current = match account_to_change(&state, &admin, &realm, &id).await? {
        Account::Member(record) => record,
        Account::Service(_) => return Ok(StatusCode::NO_CONTENT),
    };
    let user_id = current.user_id;
    sign_out_in_org(
        &state,
        realm.org_id,
        user_id,
        FamilyRevocationReason::Revoked,
    )
    .await?;
    crate::ssf::events::sessions_revoked(
        &state,
        user_id,
        crate::ssf::events::Audience::Organization(realm.org_id),
        InitiatingEntity::Admin,
        "Signed out by an administrator",
    )
    .await;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::MemberSignedOut,
            Some(user_id),
            json!({}),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
pub(super) struct Paging {
    first: Option<i64>,
    max: Option<i64>,
    search: Option<String>,
}

/// The groups a user is a direct member of.
async fn groups_of(
    state: &HekatekeyState,
    realm: &Realm,
    account: &Account,
) -> KcResult<Vec<Uuid>> {
    Ok(match account {
        Account::Member(record) => state
            .storage
            .groups
            .list_groups_for_user(realm.org_id, record.user_id)
            .await?
            .into_iter()
            .map(|g| g.group_id)
            .collect(),
        Account::Service(account) => {
            state
                .keycloak()
                .service_account_groups(account.user_id)
                .await?
        }
    })
}

pub(super) async fn groups(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Query(q): Query<Paging>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let current = account(&state, realm.org_id, &id).await?;
    let mine = groups_of(&state, &realm, &current).await?;
    let paths = group_paths(&state, realm.org_id).await?;
    let term = q.search.as_deref().map(search_term);
    let mut groups: Vec<Value> = paths
        .iter()
        .filter(|(_, g)| mine.contains(&g.group_id))
        .filter(|(_, g)| {
            term.as_deref()
                .is_none_or(|t| g.name.to_lowercase().contains(t))
        })
        .map(|(path, g)| group_brief(g, path))
        .collect();
    groups.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    Ok(Json(Value::Array(page(groups, q.first, q.max))))
}

pub(super) async fn groups_count(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let current = account(&state, realm.org_id, &id).await?;
    let mine = groups_of(&state, &realm, &current).await?;
    Ok(Json(json!({ "count": mine.len() })))
}

async fn group_in_realm(state: &HekatekeyState, realm: &Realm, raw: &str) -> KcResult<Uuid> {
    let not_found = || KcError::not_found("Could not find group by id");
    let id = Uuid::parse_str(raw).map_err(|_| not_found())?;
    state
        .storage
        .groups
        .get_group(realm.org_id, id)
        .await
        .map_err(|e| {
            if e.is_not_found() {
                not_found()
            } else {
                KcError::internal("loading a group", e)
            }
        })
        .map(|g| g.group_id)
}

async fn change_membership(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    id: &str,
    group_id: &str,
    member: bool,
) -> KcResult<StatusCode> {
    let current = account_to_change(state, admin, realm, id).await?;
    let group = group_in_realm(state, realm, group_id).await?;
    // A member of a group holds its roles.
    admin.check_grants(realm, &group_grants(state, realm, group).await?)?;
    let groups = &state.storage.groups;
    let user_id = match current.holder() {
        RoleHolder::User(id) | RoleHolder::ServiceAccount(id) => Some(id),
        RoleHolder::Group(_) => None,
    };
    match (current, member) {
        (Account::Member(record), true) => {
            groups
                .add_group_member(realm.org_id, group, record.user_id)
                .await?
        }
        (Account::Member(record), false) => {
            groups
                .remove_group_member(realm.org_id, group, record.user_id)
                .await?
        }
        (Account::Service(account), member) => {
            state
                .keycloak()
                .set_service_account_group(account.user_id, group, member)
                .await?
        }
    }
    let event = if member {
        AuditEventType::GroupMemberAdded
    } else {
        AuditEventType::GroupMemberRemoved
    };
    admin
        .audit(
            state,
            realm.org_id,
            event,
            user_id,
            json!({ "groupId": group }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn join_group(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, group_id)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    change_membership(&state, &admin, &realm, &id, &group_id, true).await
}

pub(super) async fn leave_group(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, group_id)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    change_membership(&state, &admin, &realm, &id, &group_id, false).await
}
