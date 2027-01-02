//! `/admin/realms/{realm}/users`: the organization's members, written
//! through the SCIM service (see the module doc comment of `super`), and
//! its clients' service accounts ([`super::service_accounts`]).

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{NaiveDate, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_representation::{string, user};
use hekatekey_identity::keycloak_storage::RoleHolder;
use hekatekey_identity::lockout::{is_locked, LockoutKey};
use hekatekey_identity::org_store::User;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::required_actions::RequiredAction;
use hekatekey_identity::role::MemberStatus;
use hekatekey_identity::scim::store::ScimUserRecord;
use hekatekey_identity::scim::token::DEFAULT_PROVISIONING_DOMAIN;
use hekatekey_identity::security_event::InitiatingEntity;
use hekatekey_identity::session::{NewSession, Proof, SessionToken};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::credentials;
use super::federated_identity::{
    optional_string_field, resolve_provider, validate_external_value, ResolvedProvider,
};
use super::groups::{
    check_default_groups_grants, enroll_in_default_groups, group_brief, group_paths,
};
use super::required_actions;
use super::roles::{check_default_role, group_grants};
use super::service_accounts::{self, account, account_to_change, Account};
use super::{
    absolute, created, db, millis, page, search_term, typed, Admin, KcError, KcResult, Kind, Realm,
};
use crate::auth::admin_routes::sign_out_in_org;
use crate::auth::federated::{is_restricted_session, AMR_IMPERSONATION};
use crate::auth::login_hardening::{count_request, ClientContext};
use crate::auth::password_reset_routes::{issue_password_reset, MailedLink, ResetMail, ResetPage};
use crate::auth::required_actions::realm_actions;
use crate::auth::session_cookie;
use crate::keycloak::mail::{mailer_of, sender_about};
use crate::scim::service;
use crate::ui::email_code::an_hour;
use crate::ui::letters::{language_of, Letters};
use crate::HekatekeyState;

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const UPDATE_PASSWORD: &str = "UPDATE_PASSWORD";
const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/// Action emails (other than password resets, which have their own cap)
/// sent to an account within an hour.
const ACTIONS_EMAIL_LIMIT: u32 = 3;

// ── reading ──────────────────────────────────────────────────────────────

/// What a UserRepresentation adds to the SCIM record.
#[derive(Default)]
pub(super) struct Extras {
    verified: HashMap<Uuid, bool>,
    /// The address each proved in this realm, when not their account's.
    proved: HashMap<Uuid, String>,
    required: HashMap<Uuid, Vec<RequiredAction>>,
    attributes: HashMap<Uuid, Map<String, Value>>,
    /// Epoch seconds. Absent means 0.
    not_before: HashMap<Uuid, i64>,
    /// Who has an authenticator app.
    totp: HashSet<Uuid>,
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
    let proved = match &state.storage.required_actions {
        Some(store) => store
            .verified_emails(org_id, ids)
            .await
            .map_err(db("reading verified emails"))?,
        None => HashMap::new(),
    };
    let not_before = state
        .keycloak()
        .user_not_before(org_id, ids)
        .await
        .map_err(db("reading a user's notBefore"))?;
    let totp = state.hardening.mfa.with_otp_device(ids).await;
    Ok(Extras {
        totp: totp.map_err(db("reading second factors"))?,
        verified,
        proved,
        required,
        attributes: attributes
            .into_iter()
            .filter_map(|(id, v)| match v {
                Value::Object(map) if !map.is_empty() => Some((id, map)),
                _ => None,
            })
            .collect(),
        not_before,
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

/// Whether the member's email in this realm is their account's own.
fn is_of_account(record: &ScimUserRecord) -> bool {
    let lower = |email: Option<String>| email.map(|email| email.to_ascii_lowercase());
    lower(email(record)) == lower(record.email.clone())
}

/// Whether the email the member has in this realm is verified. The account
/// keeps the mark for its own address (`account`), the membership for another
/// (`proved`).
pub(in crate::keycloak) fn email_verified(
    record: &ScimUserRecord,
    account: Option<bool>,
    proved: Option<&str>,
) -> bool {
    if is_of_account(record) {
        return account.unwrap_or(false);
    }
    email(record).is_some_and(|email| proved.is_some_and(|p| p.eq_ignore_ascii_case(&email)))
}

/// A UserRepresentation.
pub(super) fn representation(record: &ScimUserRecord, extras: &Extras) -> Value {
    let document = record.provisioned.as_ref().map(|p| &p.document);
    let first = document.and_then(|d| text(d, &["name", "givenName"]));
    let last = document.and_then(|d| text(d, &["name", "familyName"]));
    let mut user = json!({
        "id": record.user_id,
        "username": record.user_name(),
        "emailVerified": email_verified(
            record,
            extras.verified.get(&record.user_id).copied(),
            extras.proved.get(&record.user_id).map(String::as_str),
        ),
        "enabled": record.is_active() && record.disabled_at.is_none(),
        "createdTimestamp": millis(record.member_since),
        "totp": extras.totp.contains(&record.user_id),
        "disableableCredentialTypes": [],
        "requiredActions": extras.demanded(record.user_id),
        "notBefore": extras.not_before.get(&record.user_id).copied().unwrap_or(0),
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

/// Longest `q` attribute-search string accepted on `GET /users` and `/users/count`.
const MAX_ATTR_QUERY_LEN: usize = 1024;
/// Maximum number of `key:value` clauses accepted in `q`.
const MAX_ATTR_QUERY_CLAUSES: usize = 32;
/// Longest `idpAlias` filter accepted on `GET /users`.
const MAX_IDP_ALIAS_LEN: usize = 256;
/// Longest `idpUserId` filter accepted on `GET /users`.
const MAX_IDP_USER_ID_LEN: usize = 512;
/// Largest page size returned by `GET /users`.
const MAX_USER_PAGE_SIZE: i64 = 1000;

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct UserQuery {
    search: Option<String>,
    username: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    q: Option<String>,
    idp_alias: Option<String>,
    idp_user_id: Option<String>,
    created_after: Option<String>,
    created_before: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    exact: Option<bool>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    brief_representation: Option<bool>,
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
                || self.exact.is_some()
                || self.q.as_deref().is_some_and(|s| !s.trim().is_empty())
                || self
                    .idp_alias
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                || self
                    .idp_user_id
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                || self
                    .created_after
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                || self
                    .created_before
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()))
    }
}

struct ParsedUserFilter<'a> {
    attributes: Vec<(String, String)>,
    idp_alias: Option<&'a str>,
    idp_user_id: Option<&'a str>,
    created_after_ms: Option<i64>,
    created_before_ms: Option<i64>,
}

/// Parse Keycloak's `q` attribute query (`key1:val1 key2:"val 2"`), failing
/// closed on malformed syntax, empty keys, oversized queries or excessive
/// clauses.
fn parse_attribute_query(raw: &str) -> KcResult<Vec<(String, String)>> {
    if raw.len() > MAX_ATTR_QUERY_LEN {
        return Err(KcError::bad_request(format!(
            "q exceeds maximum length of {MAX_ATTR_QUERY_LEN} bytes"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0;
    let mut pairs = Vec::new();
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut key = String::new();
        let mut in_quotes = false;
        while i < chars.len() && (in_quotes || (chars[i] != ':' && !chars[i].is_whitespace())) {
            if chars[i] == '\\' {
                i += 1;
                if i >= chars.len() {
                    return Err(KcError::bad_request(
                        "Invalid search query: unterminated escape sequence",
                    ));
                }
                key.push(chars[i]);
            } else if chars[i] == '"' {
                in_quotes = !in_quotes;
            } else {
                key.push(chars[i]);
            }
            i += 1;
        }
        if in_quotes || i >= chars.len() || chars[i] != ':' || key.is_empty() {
            return Err(KcError::bad_request(
                "Invalid search query: expected key:value pairs",
            ));
        }
        i += 1; // skip ':'
        let mut value = String::new();
        in_quotes = false;
        while i < chars.len() && (in_quotes || !chars[i].is_whitespace()) {
            if chars[i] == '\\' {
                i += 1;
                if i >= chars.len() {
                    return Err(KcError::bad_request(
                        "Invalid search query: unterminated escape sequence",
                    ));
                }
                value.push(chars[i]);
            } else if chars[i] == '"' {
                in_quotes = !in_quotes;
            } else {
                value.push(chars[i]);
            }
            i += 1;
        }
        if in_quotes {
            return Err(KcError::bad_request(
                "Invalid search query: unterminated quote",
            ));
        }
        if pairs.len() >= MAX_ATTR_QUERY_CLAUSES {
            return Err(KcError::bad_request(format!(
                "q exceeds maximum of {MAX_ATTR_QUERY_CLAUSES} clauses"
            )));
        }
        pairs.push((key, value));
    }
    Ok(pairs)
}

/// Parse `createdAfter` (start of day for `yyyy-MM-dd`) or `createdBefore`
/// (end of day for `yyyy-MM-dd`), or an epoch millisecond timestamp.
fn parse_created_bound(raw: &str, name: &str, end_of_day: bool) -> KcResult<i64> {
    let trimmed = raw.trim();
    if let Ok(ms) = trimmed.parse::<i64>() {
        return Ok(ms);
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let dt = if end_of_day {
            date.and_hms_milli_opt(23, 59, 59, 999)
        } else {
            date.and_hms_opt(0, 0, 0)
        };
        if let Some(dt) = dt {
            return Ok(dt.and_utc().timestamp_millis());
        }
    }
    Err(KcError::bad_request(format!(
        "Invalid value for '{name}', expected format is yyyy-MM-dd or an Epoch timestamp"
    )))
}

impl<'a> ParsedUserFilter<'a> {
    fn parse(q: &'a UserQuery) -> KcResult<Self> {
        let attributes = match q.q.as_deref() {
            Some(raw) => parse_attribute_query(raw)?,
            None => Vec::new(),
        };
        let idp_alias = match q
            .idp_alias
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(alias)
                if alias.len() > MAX_IDP_ALIAS_LEN || alias.chars().any(char::is_control) =>
            {
                return Err(KcError::bad_request("invalid idpAlias parameter"));
            }
            other => other,
        };
        let idp_user_id = match q
            .idp_user_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(uid) if uid.len() > MAX_IDP_USER_ID_LEN || uid.chars().any(char::is_control) => {
                return Err(KcError::bad_request("invalid idpUserId parameter"));
            }
            other => other,
        };
        let created_after_ms = match q
            .created_after
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(parse_created_bound(raw, "createdAfter", false)?),
            None => None,
        };
        let created_before_ms = match q
            .created_before
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(parse_created_bound(raw, "createdBefore", true)?),
            None => None,
        };
        Ok(Self {
            attributes,
            idp_alias,
            idp_user_id,
            created_after_ms,
            created_before_ms,
        })
    }
}

fn matches_attributes(user: &Value, wanted: &[(String, String)]) -> bool {
    if wanted.is_empty() {
        return true;
    }
    let Some(attrs) = user.get("attributes").and_then(Value::as_object) else {
        return false;
    };
    wanted.iter().all(|(key, expected)| {
        attrs
            .get(key)
            .and_then(Value::as_array)
            .is_some_and(|values| values.iter().any(|v| v.as_str() == Some(expected.as_str())))
    })
}

fn matches(
    user: &Value,
    q: &UserQuery,
    parsed: &ParsedUserFilter<'_>,
    idp_matches: Option<&HashSet<Uuid>>,
) -> bool {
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
    if let Some(after_ms) = parsed.created_after_ms {
        let Some(ts) = user.get("createdTimestamp").and_then(Value::as_i64) else {
            return false;
        };
        if ts < after_ms {
            return false;
        }
    }
    if let Some(before_ms) = parsed.created_before_ms {
        let Some(ts) = user.get("createdTimestamp").and_then(Value::as_i64) else {
            return false;
        };
        if ts > before_ms {
            return false;
        }
    }
    if !matches_attributes(user, &parsed.attributes) {
        return false;
    }
    if let Some(allowed) = idp_matches {
        let Some(uid) = user
            .get("id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            return false;
        };
        if !allowed.contains(&uid) {
            return false;
        }
    }
    true
}

/// Keycloak's `search`: `id:`, `username:`, `email:` exact lookup prefixes, or
/// prefix by default (`foo`, `foo*`), infix with `*foo*`, exact with `"foo"` or
/// `exact=true`, over username, email, first and last name; also the id itself.
fn search_matches(user: &Value, raw: &str, exact: bool) -> bool {
    let raw = raw.trim();
    if raw.is_empty() || raw == "*" {
        return true;
    }
    for (prefix, field) in [
        ("id:", "id"),
        ("username:", "username"),
        ("email:", "email"),
    ] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            let candidate = user.get(field).and_then(Value::as_str).unwrap_or_default();
            return rest.split_whitespace().any(|term| {
                if field == "id" {
                    candidate == term
                } else {
                    candidate.eq_ignore_ascii_case(term)
                }
            });
        }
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

/// Resolve the set of member user IDs in `org_id` that hold a federated
/// identity matching `idp_alias` and/or `idp_user_id` across both OIDC and
/// SAML providers. Returns `None` when neither filter is requested.
async fn idp_matching_users(
    state: &HekatekeyState,
    org_id: Uuid,
    records: &[ScimUserRecord],
    idp_alias: Option<&str>,
    idp_user_id: Option<&str>,
) -> KcResult<Option<HashSet<Uuid>>> {
    if idp_alias.is_none() && idp_user_id.is_none() {
        return Ok(None);
    }
    let mut matched = HashSet::new();
    if let Some(alias) = idp_alias {
        let provider = if let Some(oidc) = state
            .storage
            .identity_providers
            .get_by_alias(org_id, alias)
            .await
            .map_err(db("reading an identity provider"))?
        {
            Some((oidc.id, state.storage.broker_identities.as_ref()))
        } else if let Some(saml) = state
            .saml
            .store
            .get_provider_by_alias(org_id, alias)
            .await
            .map_err(db("reading a SAML identity provider"))?
        {
            Some((saml.id, state.storage.saml_identities.as_ref()))
        } else {
            None
        };
        let Some((provider_id, store)) = provider else {
            return Ok(Some(matched));
        };
        if let Some(subject) = idp_user_id {
            if let Some(link) = store
                .find_by_subject(provider_id, subject)
                .await
                .map_err(db("looking up federated identity"))?
            {
                if link.org_id == org_id {
                    matched.insert(link.account_id);
                }
            }
            return Ok(Some(matched));
        }
        for rec in records {
            let links = store
                .list_for_account(org_id, rec.user_id)
                .await
                .map_err(db("listing federated identities"))?;
            if links.iter().any(|l| l.provider_id == provider_id) {
                matched.insert(rec.user_id);
            }
        }
        return Ok(Some(matched));
    }

    // Only `idpUserId` specified: match any link in this realm across OIDC and SAML.
    let subject = idp_user_id.expect("checked above");
    let oidc_ids: HashSet<Uuid> = state
        .storage
        .identity_providers
        .list(org_id)
        .await
        .map_err(db("listing identity providers"))?
        .into_iter()
        .map(|p| p.id)
        .collect();
    let saml_ids: HashSet<Uuid> = state
        .saml
        .store
        .list_providers(org_id)
        .await
        .map_err(db("listing SAML identity providers"))?
        .into_iter()
        .map(|p| p.id)
        .collect();
    for rec in records {
        let oidc_links = state
            .storage
            .broker_identities
            .list_for_account(org_id, rec.user_id)
            .await
            .map_err(db("listing federated identities"))?;
        if oidc_links
            .iter()
            .any(|l| oidc_ids.contains(&l.provider_id) && l.external_subject == subject)
        {
            matched.insert(rec.user_id);
            continue;
        }
        let saml_links = state
            .storage
            .saml_identities
            .list_for_account(org_id, rec.user_id)
            .await
            .map_err(db("listing SAML federated identities"))?;
        if saml_links
            .iter()
            .any(|l| saml_ids.contains(&l.provider_id) && l.external_subject == subject)
        {
            matched.insert(rec.user_id);
        }
    }
    Ok(Some(matched))
}

/// Project a `UserRepresentation` to Keycloak's `briefRepresentation=true`
/// shape (omitting custom `attributes`).
fn to_brief(mut user: Value) -> Value {
    if let Some(obj) = user.as_object_mut() {
        obj.remove("attributes");
    }
    user
}

async fn filtered(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    q: &UserQuery,
) -> KcResult<Vec<Value>> {
    let parsed = ParsedUserFilter::parse(q)?;
    // `query-users` alone may ask, and sees nobody.
    if !admin.sees_users() {
        return Ok(Vec::new());
    }
    let records = all_records(state, realm.org_id).await?;
    let idp_matches = idp_matching_users(
        state,
        realm.org_id,
        &records,
        parsed.idp_alias,
        parsed.idp_user_id,
    )
    .await?;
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
    users.retain(|user| matches(user, q, &parsed, idp_matches.as_ref()));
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
    let max = q.max.map(|m| m.clamp(0, MAX_USER_PAGE_SIZE)).or(Some(100));
    let mut paged = page(users, q.first, max);
    if q.brief_representation.unwrap_or(false) {
        paged = paged.into_iter().map(to_brief).collect();
    }
    Ok(Json(Value::Array(paged)))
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

fn conflict(e: KcError) -> KcError {
    if e.status() == StatusCode::CONFLICT {
        KcError::conflict("User exists with same username or email")
    } else {
        e
    }
}

/// `address`: the one the caller speaks of, if they say.
async fn set_email_verified(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    user_id: Uuid,
    address: Option<&str>,
    verified: bool,
) -> KcResult<()> {
    let member = state
        .storage
        .scim
        .get_user(realm.org_id, DEFAULT_PROVISIONING_DOMAIN, user_id)
        .await?;
    // An address of this realm alone is this realm's to vouch for.
    if let Some(shown) = member
        .as_ref()
        .filter(|m| !is_of_account(m))
        .and_then(email)
    {
        if let Some(store) = &state.storage.required_actions {
            let proved = verified.then(|| address.unwrap_or(&shown));
            store
                .set_verified_email(realm.org_id, user_id, proved)
                .await?;
        }
        return Ok(());
    }
    // A member whose account another organization shares, who operates the
    // platform, or whose account was not created by this organization keeps
    // what that account has: every organization's clients read this flag.
    let shared = state.orgs.list_organizations_for_user(user_id).await?.len() > 1;
    let owned = member
        .and_then(|u| u.provisioned)
        .is_some_and(|p| p.owns_account);
    if shared
        || (!admin.operator && (!owned || state.storage.admin.is_platform_admin(user_id).await?))
    {
        return Ok(());
    }
    let oidc = &state.storage.oidc;
    match address.filter(|_| verified) {
        Some(address) => {
            oidc.verify_email(user_id, address).await?;
        }
        None => oidc.set_email_verified(user_id, verified).await?,
    }
    Ok(())
}

/// Validate user attributes against cardinality/size ceilings (including any
/// server-preserved `saml.persistent.name.id.for.*` keys on updates) and ensure
/// any incoming `saml.persistent.name.id.for.<target>` key references `*` or a
/// configured SAML Service Provider in the realm.
async fn validate_user_attributes(
    state: &HekatekeyState,
    realm: &Realm,
    existing_user_id: Option<Uuid>,
    raw: &Value,
) -> KcResult<Value> {
    let existing = match existing_user_id {
        Some(uid) => state
            .keycloak()
            .user_attributes(realm.org_id, &[uid])
            .await
            .map_err(db("reading user attributes"))?
            .remove(&uid),
        None => None,
    };
    let normalized = user::merged_attributes(raw, existing.as_ref().and_then(Value::as_object))?;
    let persistent_targets: Vec<&str> = normalized
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, _)| user::persistent_name_id_target(k))
        .filter(|target| *target != "*")
        .collect();
    if !persistent_targets.is_empty() {
        let configured: HashSet<String> = state
            .saml
            .store
            .list_service_providers(realm.org_id)
            .await?
            .into_iter()
            .map(|sp| sp.entity_id)
            .collect();
        for target in persistent_targets {
            if !configured.contains(target) {
                return Err(KcError::bad_request(format!(
                    "attribute '{}{target}' must reference a configured SAML client or '*'",
                    user::PERSISTENT_NAME_ID_PREFIX
                )));
            }
        }
    }
    Ok(normalized)
}

/// What a representation sets beyond the SCIM attributes.
async fn apply_extras(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    user_id: Uuid,
    body: &Map<String, Value>,
    validated_attributes: Option<&Value>,
) -> KcResult<()> {
    if let Some(verified) = body.get("emailVerified").and_then(Value::as_bool) {
        let address = body.get("email").and_then(Value::as_str).map(str::trim);
        set_email_verified(state, admin, realm, user_id, address, verified).await?;
    }
    if let Some(attributes) = validated_attributes {
        state
            .keycloak()
            .set_user_attributes(realm.org_id, user_id, attributes)
            .await
            .map_err(db("storing user attributes"))?;
    }
    Ok(())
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
        admin.check_grants(realm, &group_grants(state, realm.org_id, group).await?)?;
        groups.push(group);
    }
    Ok(groups)
}

struct PendingFederatedLink {
    provider: ResolvedProvider,
    external_subject: String,
    external_email: Option<String>,
}

/// Parse and validate `federatedIdentities` on `POST /users` before creating
/// the account, failing closed if any provider is missing or any external
/// subject is already linked.
async fn parse_federated_identities(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    body: &Map<String, Value>,
) -> KcResult<Vec<PendingFederatedLink>> {
    let Some(items) = body.get("federatedIdentities").filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(items) = items.as_array() else {
        return Err(KcError::bad_request("federatedIdentities must be a list"));
    };
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if let crate::Principal::User { session_id, .. } = &admin.principal {
        if is_restricted_session(state, *session_id).await? {
            return Err(KcError::new(
                StatusCode::FORBIDDEN,
                "changing federated identities requires a direct sign-in",
            ));
        }
    }
    let mut links = Vec::with_capacity(items.len());
    let mut seen_providers = HashSet::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            return Err(KcError::bad_request(
                "federatedIdentities entries must be objects",
            ));
        };
        let alias = optional_string_field(obj, "identityProvider")?
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| KcError::bad_request("identityProvider is required"))?;
        let user_id_raw = optional_string_field(obj, "userId")?
            .ok_or_else(|| KcError::bad_request("userId is required"))?;
        let external_subject =
            validate_external_value(user_id_raw, "userId", true)?.expect("required field");
        let external_email = match optional_string_field(obj, "userName")? {
            Some(raw) => validate_external_value(raw, "userName", false)?.map(str::to_string),
            None => None,
        };
        let provider = resolve_provider(state, realm.org_id, alias)
            .await?
            .ok_or_else(|| {
                KcError::bad_request(format!("Identity provider {alias:?} not found"))
            })?;
        if !seen_providers.insert(provider.id()) {
            return Err(KcError::conflict("User is already linked with provider"));
        }
        if provider
            .store(state)
            .find_by_subject(provider.id(), external_subject)
            .await
            .map_err(db("checking federated identity conflict"))?
            .is_some()
        {
            return Err(KcError::conflict(
                "Federated identity is already linked to another user",
            ));
        }
        links.push(PendingFederatedLink {
            provider,
            external_subject: external_subject.to_string(),
            external_email,
        });
    }
    Ok(links)
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let body = typed(Kind::User, body)?;
    let email = string(&body, "email")
        .map(str::trim)
        .filter(|e| !e.is_empty());
    // `UsersResource.java:154`: the realm's setting makes the email the name.
    let settings = state.org_settings(realm.org_id).await?;
    let username = if settings.registration_email_as_username {
        email
    } else {
        string(&body, "username")
    };
    let username = username
        .map(|u| u.trim().to_lowercase())
        .filter(|u| !u.is_empty())
        .ok_or_else(|| KcError::bad_request("User name is missing"))?;
    if string(&body, "serviceAccountClientId").is_some() {
        return Err(KcError::bad_request(
            "a service account is made by its client: set serviceAccountsEnabled on the client",
        ));
    }
    service_accounts::check_username(&state, &realm, &username).await?;
    check_default_role(&state, &admin, &realm).await?;
    check_default_groups_grants(&state, &admin, &realm).await?;
    let groups = groups_named(&state, &admin, &realm, &body).await?;
    let federated_links = parse_federated_identities(&state, &admin, &realm, &body).await?;
    let mut scim = json!({ "schemas": [USER_SCHEMA], "userName": username });
    let mut name = Map::new();
    if let Some(first) = string(&body, "firstName") {
        name.insert("givenName".into(), first.into());
    }
    if let Some(last) = string(&body, "lastName") {
        name.insert("familyName".into(), last.into());
    }
    if !name.is_empty() {
        scim["name"] = Value::Object(name);
    }
    if let Some(email) = email {
        let email = user::email(email)?;
        // Creating changes nobody who exists (`UsersResource.java:187`).
        match state.orgs.get_user_by_email(&email).await {
            Ok(_) => return Err(conflict(KcError::conflict(""))),
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(e.into()),
        }
        scim["emails"] = json!([{ "value": email, "primary": true, "type": "work" }]);
    }
    if let Some(enabled) = body.get("enabled").and_then(Value::as_bool) {
        scim["active"] = Value::Bool(enabled);
    }
    let mut aliases = user::required_actions(&body)?.unwrap_or_default();
    let mut prehashed_password: Option<String> = None;
    if let Some(password) = user::password_credential(&body)? {
        match password.secret {
            user::PasswordSecret::Plain(value) => {
                scim["password"] = Value::String(value);
            }
            user::PasswordSecret::Hashed(hash) => {
                prehashed_password = Some(hash);
            }
        }
        aliases.extend(password.temporary.then(|| UPDATE_PASSWORD.to_string()));
    }
    let second_factors = user::second_factors(&body)?;
    credentials::check_importable(&state, &second_factors).await?;
    let actions = realm_actions(&state, realm.org_id).await?;
    let demanded = user::demandable(&actions, &aliases, &[])?;
    required_actions::check_offered(&state, &demanded).await?;
    let asks_email = demanded.contains(&RequiredAction::UpdateProfile);
    if email.is_none() && !asks_email && demanded.contains(&RequiredAction::VerifyEmail) {
        return Err(KcError::bad_request("VERIFY_EMAIL: the user has no email"));
    }
    let validated_attributes = match body.get("attributes").filter(|v| !v.is_null()) {
        Some(raw) => Some(validate_user_attributes(&state, &realm, None, raw).await?),
        None => None,
    };
    let ctx = admin.scim(&state, &realm, client).await?;
    // A password comes after the second factors: the user never signs in
    // without them.
    if !second_factors.is_empty() && scim.get("password").is_some() {
        prehashed_password = service::hash_password_of_new(&ctx, &scim).await?;
        if let Some(user) = scim.as_object_mut() {
            user.remove("password");
        }
    }
    let outcome = if second_factors.is_empty() && prehashed_password.is_none() {
        service::create_user_who_must(&ctx, &scim, &demanded).await
    } else {
        service::create_user_who_must_be_new(&ctx, &scim, &demanded).await
    }
    .map_err(|e| conflict(e.into()))?;
    let user_id = outcome
        .resource
        .get("id")
        .and_then(Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok())
        .ok_or_else(|| KcError::internal("creating a user", "no id in the result"))?;
    let stored = async {
        credentials::import(&state, realm.org_id, user_id, &second_factors).await?;
        if let Some(hash) = &prehashed_password {
            let credentials = &state.storage.credentials;
            credentials
                .set_password_hash(user_id, hash, 0, None)
                .await
                .map_err(db("storing imported password hash"))?;
        }
        Ok::<_, KcError>(())
    };
    if let Err(e) = stored.await {
        // Somebody else registered the passkey meanwhile, or the store failed.
        if let Err(undo) = service::delete_user(&ctx, &user_id.to_string(), None).await {
            tracing::error!(%user_id, error = ?undo, "a user without its credentials was left");
        }
        return Err(e);
    }
    required_actions::audit(&state, &admin, realm.org_id, user_id, &demanded, &[]).await;
    required_actions::report_waiting(&state, &admin, realm.org_id, user_id, &demanded).await?;
    apply_extras(
        &state,
        &admin,
        &realm,
        user_id,
        &body,
        validated_attributes.as_ref(),
    )
    .await?;
    for group in groups {
        state
            .storage
            .groups
            .add_group_member(realm.org_id, group, user_id)
            .await?;
    }
    enroll_in_default_groups(&state, realm.org_id, user_id).await?;
    for link in federated_links {
        let linked = link
            .provider
            .store(&state)
            .link(
                user_id,
                realm.org_id,
                link.provider.version(),
                &link.external_subject,
                link.external_email.as_deref(),
            )
            .await
            .map_err(db("linking a federated identity"))?;
        if let Some(linked) = linked.filter(|l| l.account_id == user_id) {
            admin
                .audit(
                    &state,
                    realm.org_id,
                    AuditEventType::BrokerIdentityLinked,
                    Some(user_id),
                    json!({
                        "adminAction": "link",
                        "providerId": link.provider.id(),
                        "alias": link.provider.alias(),
                        "protocol": link.provider.protocol(),
                        "linkId": linked.id,
                    }),
                )
                .await;
        }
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
    let body = typed(Kind::User, body)?;
    let current = match account_to_change(&state, &admin, &realm, &id).await? {
        Account::Member(record) => *record,
        Account::Service(account) => {
            service_accounts::update(&state, account, &body).await?;
            return Ok(StatusCode::NO_CONTENT);
        }
    };
    let mut operations = Vec::new();
    // An empty email removes it; a missing one leaves it as it is.
    let email = match string(&body, "email").map(str::trim) {
        Some("") => Some(None),
        Some(email) => Some(Some(user::email(email)?)),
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
        let stored_username = current.user_name();
        let stored_username_lower = stored_username.to_lowercase();
        let username = string(&body, "username").map(|u| u.trim().to_lowercase());
        if let Some(username) = username {
            if !username.is_empty() && username != stored_username_lower {
                service_accounts::check_username(&state, &realm, &username).await?;
                operations.push(replace("userName", Value::String(username)));
            }
        }
        if email == Some(None) {
            account_email = Some(None);
        }
    }
    if let Some(first) = string(&body, "firstName") {
        operations.push(replace("name.givenName", first.into()));
    }
    if let Some(last) = string(&body, "lastName") {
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
    let enabling = body.get("enabled").and_then(Value::as_bool) == Some(true);
    if let Some(enabled) = body.get("enabled").and_then(Value::as_bool) {
        operations.push(replace("active", Value::Bool(enabled)));
    }
    let mut temporary = false;
    if let Some(password) = user::password(&body)? {
        operations.push(replace("password", Value::String(password.value)));
        temporary = password.temporary;
    }
    // The list replaces what is demanded; a temporary password adds to it.
    let (org_id, user_id) = (realm.org_id, current.user_id);
    let extras = extras(&state, org_id, &[user_id]).await?;
    let now = extras.required.get(&user_id).cloned().unwrap_or_default();
    let listed = user::required_actions(&body)?;
    let mut aliases = listed.clone().unwrap_or_default();
    aliases.extend(temporary.then(|| UPDATE_PASSWORD.to_string()));
    let actions = realm_actions(&state, org_id).await?;
    let mut wanted = user::demandable(&actions, &aliases, &now)?;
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
        let has_email = email.as_ref().map(Option::is_some);
        required_actions::check_possible(&state, org_id, user_id, &wanted, &kept, has_email)
            .await?;
    }
    let ctx = admin.scim(&state, &realm, client).await?;
    if current.provisioned.is_none() && !operations.is_empty() {
        // A member no identity provider wrote yet: the SCIM view starts
        // from the account (its email as the userName).
        operations.insert(0, replace("userName", Value::String(current.user_name())));
    }
    let validated_attributes = match body.get("attributes").filter(|v| !v.is_null()) {
        Some(raw) => Some(validate_user_attributes(&state, &realm, Some(user_id), raw).await?),
        None => None,
    };
    if let Some(profile_cfg) = state.keycloak().user_profile_config(org_id).await? {
        use hekatekey_identity::keycloak_representation::profile::{self, RootUserFields};
        let document = current.provisioned.as_ref().map(|p| &p.document);
        let before_root = RootUserFields {
            username: Some(current.user_name()),
            email: self::email(&current),
            first_name: document
                .and_then(|d| text(d, &["name", "givenName"]))
                .map(str::to_string),
            last_name: document
                .and_then(|d| text(d, &["name", "familyName"]))
                .map(str::to_string),
        };
        let stored_username_lower = before_root.username.as_deref().map(str::to_lowercase);
        let next_username = if settings.registration_email_as_username {
            match &email {
                Some(Some(e))
                    if stored_username_lower.as_deref() != Some(e.to_lowercase().as_str()) =>
                {
                    Some(e.clone())
                }
                _ => before_root.username.clone(),
            }
        } else {
            match string(&body, "username")
                .map(|u| u.trim().to_lowercase())
                .filter(|u| !u.is_empty())
            {
                Some(u) if stored_username_lower.as_deref() != Some(u.as_str()) => Some(u),
                _ => before_root.username.clone(),
            }
        };
        let next_email = match &email {
            Some(Some(e)) => Some(e.clone()),
            Some(None) => None,
            None => before_root.email.clone(),
        };
        let next_first = match string(&body, "firstName") {
            Some(f) => (!f.is_empty()).then(|| f.to_string()),
            None => before_root.first_name.clone(),
        };
        let next_last = match string(&body, "lastName") {
            Some(l) => (!l.is_empty()).then(|| l.to_string()),
            None => before_root.last_name.clone(),
        };
        let after_root = RootUserFields {
            username: next_username,
            email: next_email,
            first_name: next_first,
            last_name: next_last,
        };
        let before_custom = extras.attributes.get(&user_id);
        let after_custom = validated_attributes
            .as_ref()
            .and_then(Value::as_object)
            .or(before_custom);
        profile::validate_admin_update(
            &profile_cfg,
            &before_root,
            &after_root,
            before_custom,
            after_custom,
        )
        .map_err(KcError::profile_validation)?;
    }
    // Demanded before the password changes, lifted after everything else.
    let added = required_actions::demand(&state, &admin, org_id, user_id, &wanted, &[]).await?;
    if let Err(e) = patch(&ctx, user_id, operations, account_email).await {
        required_actions::demand(&state, &admin, org_id, user_id, &[], &added).await?;
        return Err(e);
    }
    // The rest is applied by now, perhaps a new password: what is demanded
    // stays, and nothing is lifted.
    let done = apply_extras(
        &state,
        &admin,
        &realm,
        user_id,
        &body,
        validated_attributes.as_ref(),
    )
    .await;
    done.map_err(|e| e.after("the user was changed, but not the attributes or emailVerified"))?;
    if enabling && super::attack::clear_on_enable(&state, &admin, org_id, user_id).await? {
        admin
            .audit(
                &state,
                org_id,
                AuditEventType::LockoutCleared,
                Some(user_id),
                json!({ "via": "user_enabled" }),
            )
            .await;
    }
    required_actions::demand(&state, &admin, org_id, user_id, &[], &lifted).await?;
    required_actions::report_waiting(&state, &admin, org_id, user_id, &added).await?;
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
        user::demandable(&actions, &[UPDATE_PASSWORD.to_string()], &[])?;
        required_actions::check_possible(&state, org_id, user_id, &change, &[], None).await?;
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
    client: &ClientContext,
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
    let mut asked = user::demandable(&actions, aliases, &[])?;
    required_actions::check_operator(state, admin, user_id).await?;
    let now = extras(state, org_id, &[user_id]).await?;
    let now = now.required.get(&user_id).cloned().unwrap_or_default();
    required_actions::check_possible(state, org_id, user_id, &asked, &now, None).await?;
    let account = state.orgs.get_user(user_id).await?;
    let new_password = asked.contains(&RequiredAction::UpdatePassword);
    let address = match new_password {
        true => crate::auth::password_reset_routes::address_of(state, &account)
            .await?
            .ok_or_else(|| KcError::bad_request("User email missing"))?,
        false => address_of(state, org_id, &account).await?,
    };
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
    asked.retain(|action| *action != RequiredAction::UpdatePassword);
    let mailer = if !new_password {
        let mailer = mailer_of(state, org_id, &settings).await?;
        let account_key = user_id.to_string();
        let limit = an_hour(ACTIONS_EMAIL_LIMIT);
        if count_request(state, "actions_email", &account_key, client, limit)
            .await
            .is_err()
        {
            return Err(KcError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "The account was sent as many action emails as it may within an hour",
            ));
        }
        Some(mailer)
    } else {
        None
    };
    let added = required_actions::demand(state, admin, org_id, user_id, &asked, &[]).await?;
    let chosen: Vec<_> = actions
        .iter()
        .filter(|own| asked.contains(&own.action))
        .collect();
    // One message for all of them, so that they are asked together or not at
    // all.
    let sent = async {
        let organization = state.orgs.get_organization(org_id).await?.name;
        if new_password {
            let global = state.global_settings().await?;
            let issuer = global.auth.public_url.clone().ok_or_else(|| {
                KcError::bad_request("the server has no public address to link to")
            })?;
            let locale = language_of(state, &settings, Some(user_id)).await;
            let sender = sender_about(state, user_id)
                .await
                .map_err(|e| crate::internal_error("actions email: sender", e))?;
            let letters = Letters::of(state, sender, locale).await;
            let page = ResetPage::Hosted {
                issuer,
                interaction: None,
            };
            let with_link = |mailed: &MailedLink| {
                let (to, link, minutes) = (mailed.to, mailed.link, mailed.minutes);
                if !chosen.is_empty() {
                    return letters.required_actions(
                        to,
                        &organization,
                        &chosen,
                        Some((link, minutes)),
                    );
                }
                match mailed.first {
                    true => letters.first_password(to, &organization, link, minutes),
                    false => letters.password_reset(to, link, minutes),
                }
            };
            let sent =
                issue_password_reset(state, &account, lasting, Some(org_id), &page, &with_link)
                    .await?;
            return match sent {
                ResetMail::Sent => Ok(()),
                ResetMail::TooMany => Err(KcError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "The account was sent as many password reset emails as it may within an hour",
                )),
                ResetMail::Pointless => Err(KcError::bad_request(
                    "UPDATE_PASSWORD: a link gives no password to a user who signs in in another \
                     way or belongs to other organizations too, or the server has no public \
                     address to link to",
                )),
            };
        }
        let mailer = mailer.expect("mailer resolved when not sending a reset link");
        let locale = language_of(state, &settings, Some(user_id)).await;
        let letters = Letters::of(state, Some(org_id), locale).await;
        let message = letters.required_actions(&address, &organization, &chosen, None);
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
    required_actions::report_waiting(state, admin, org_id, user_id, &added).await?;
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
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Query(query): Query<ActionsQuery>,
    Json(actions): Json<Vec<String>>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let current = account_to_change(&state, &admin, &realm, &id).await?;
    let user_id = current.member()?.user_id;
    ask_by_email(
        &state,
        &admin,
        &client,
        &realm,
        user_id,
        &actions,
        query.lifespan,
    )
    .await
}

/// `PUT /users/{id}/send-verify-email`: [`ask_by_email`] for `VERIFY_EMAIL`.
pub(super) async fn send_verify_email(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let current = account_to_change(&state, &admin, &realm, &id).await?;
    let user_id = current.member()?.user_id;
    let actions = [RequiredAction::VerifyEmail.alias().to_string()];
    ask_by_email(&state, &admin, &client, &realm, user_id, &actions, None).await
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
    // Keycloak sets the clock to now and then ends the sessions, including
    // offline ones. A service account returned above and keeps no clock.
    state
        .keycloak()
        .set_user_not_before(realm.org_id, user_id, chrono::Utc::now().timestamp())
        .await
        .map_err(db("setting a user's notBefore"))?;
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

/// `POST /users/{id}/impersonation`: open a non-elevating, revocable browser
/// session as a realm member (`UserResource.java:395`).
///
/// Strictly fails closed: refuses service accounts, cross-realm accounts,
/// platform operators (unconditionally), targets holding more privilege than
/// the caller, and disabled, suspended, or locked users. Every attempt
/// (denied or succeeded) is audit-logged, and the minted session carries
/// `amr = ["imp"]` so it can never elevate to operator, org admin, Admin API
/// caller, or account-wide credential/security mutations.
pub(super) async fn impersonate(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let record = match account(&state, realm.org_id, &id).await? {
        Account::Member(record) => record,
        Account::Service(sa) => {
            admin
                .audit(
                    &state,
                    realm.org_id,
                    AuditEventType::UserImpersonationDenied,
                    Some(sa.user_id),
                    json!({ "reason": "service_account" }),
                )
                .await;
            return Err(KcError::bad_request(
                "service accounts cannot be impersonated",
            ));
        }
    };
    let user_id = record.user_id;

    // Platform operators can never be impersonated, even by another operator.
    if state.storage.admin.is_platform_admin(user_id).await? {
        admin
            .audit(
                &state,
                realm.org_id,
                AuditEventType::UserImpersonationDenied,
                Some(user_id),
                json!({ "reason": "platform_operator" }),
            )
            .await;
        return Err(KcError::new(
            StatusCode::FORBIDDEN,
            "platform operators cannot be impersonated",
        ));
    }

    // Never impersonate a user holding more privilege than the caller.
    if let Err(err) = admin
        .check_user(&state, &realm, RoleHolder::User(user_id))
        .await
    {
        admin
            .audit(
                &state,
                realm.org_id,
                AuditEventType::UserImpersonationDenied,
                Some(user_id),
                json!({ "reason": "insufficient_privilege" }),
            )
            .await;
        return Err(err);
    }

    // Refuse disabled, suspended, or locked accounts.
    let access_state = state
        .storage
        .admin
        .access_state(Some(user_id), realm.org_id)
        .await?;
    let membership = state.orgs.get_membership(realm.org_id, user_id).await?;
    let now = Utc::now();
    let realm_lock = state
        .hardening
        .lockouts
        .get_lockout_state(LockoutKey::organization(user_id, realm.org_id))
        .await?;
    let deployment_lock = state
        .hardening
        .lockouts
        .get_lockout_state(LockoutKey::deployment(user_id))
        .await?;
    if access_state.is_blocked()
        || membership.status != MemberStatus::Active
        || is_locked(&realm_lock, now)
        || is_locked(&deployment_lock, now)
    {
        admin
            .audit(
                &state,
                realm.org_id,
                AuditEventType::UserImpersonationDenied,
                Some(user_id),
                json!({ "reason": "user_disabled_or_locked" }),
            )
            .await;
        return Err(KcError::bad_request(
            "cannot impersonate a disabled, suspended, or locked user",
        ));
    }

    let settings = state.org_settings(realm.org_id).await?;
    let limits = settings
        .tokens
        .sessions
        .session_since(false, now, now)
        .ok_or_else(|| KcError::bad_request("unable to establish a session for this realm"))?;
    let token = SessionToken::generate();
    let ip_address = client.ip_string();
    let Some(session) = state
        .sessions
        .create_session(NewSession {
            session_id: token.session_id(),
            user_id,
            org_id: realm.org_id,
            limits,
            ip_address: ip_address.as_deref(),
            user_agent: client.user_agent.as_deref(),
            proof: Proof {
                began_at: access_state.read_at,
                password: None,
                own_event: None,
            },
        })
        .await?
    else {
        admin
            .audit(
                &state,
                realm.org_id,
                AuditEventType::UserImpersonationDenied,
                Some(user_id),
                json!({ "reason": "session_blocked" }),
            )
            .await;
        return Err(KcError::bad_request("cannot open a session for this user"));
    };
    state
        .provider
        .oidc
        .set_session_authentication(session.session_id, now, &[AMR_IMPERSONATION.to_string()])
        .await
        .map_err(db("recording impersonated session authentication"))?;

    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::UserImpersonated,
            Some(user_id),
            json!({ "sessionId": session.session_id }),
        )
        .await;

    let redirect = absolute(&state, &format!("/realms/{}/account", realm.name)).await;
    let cookie = session_cookie(&settings.auth, &token, None);
    let mut response = Json(json!({
        "sameRealm": true,
        "redirect": redirect,
    }))
    .into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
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

#[derive(Deserialize, Default)]
pub(super) struct GroupCountQuery {
    search: Option<String>,
}

pub(super) async fn groups_count(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Query(q): Query<GroupCountQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let current = account(&state, realm.org_id, &id).await?;
    let mine = groups_of(&state, &realm, &current).await?;
    // Keycloak's UserResource.getGroupMembershipCount: a null or empty
    // search counts every group the user belongs to. A non-empty search
    // is an unescaped SQL LIKE of `%search%` on the group name.
    let n = match q.search.as_deref() {
        None | Some("") => mine.len(),
        Some(search) => {
            let paths = group_paths(&state, realm.org_id).await?;
            paths
                .iter()
                .filter(|(_, group)| mine.contains(&group.group_id))
                .filter(|(_, group)| name_like(&group.name, search))
                .count()
        }
    };
    Ok(Json(json!({ "count": n })))
}

/// Keycloak's `getGroupsCount(realm, ids, search)`: case-insensitive
/// `LIKE '%search%'`, with `%` and `_` as wildcards and no escape.
fn name_like(name: &str, search: &str) -> bool {
    let name: Vec<char> = name.to_lowercase().chars().collect();
    let mut pattern = Vec::with_capacity(search.len() + 2);
    pattern.push('%');
    pattern.extend(search.to_lowercase().chars());
    pattern.push('%');
    like_match(&name, &pattern)
}

/// SQL `LIKE` with no escape character. `%` is any run, `_` is one character.
/// Iterative two-pointer matcher in O(|text| * |pattern|) worst-case time.
fn like_match(text: &[char], pattern: &[char]) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;

    while ti < text.len() {
        if pi < pattern.len() {
            if pattern[pi] == '%' {
                while pi + 1 < pattern.len() && pattern[pi + 1] == '%' {
                    pi += 1;
                }
                star = Some((pi, ti));
                pi += 1;
                continue;
            }
            if pattern[pi] == '_' || text[ti] == pattern[pi] {
                ti += 1;
                pi += 1;
                continue;
            }
        }
        if let Some((star_pi, star_ti)) = star {
            let next_ti = star_ti + 1;
            star = Some((star_pi, next_ti));
            ti = next_ti;
            pi = star_pi + 1;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '%' {
        pi += 1;
    }
    pi == pattern.len()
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
    admin.check_grants(realm, &group_grants(state, realm.org_id, group).await?)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribute_query_parser_handles_quotes_and_fails_closed() {
        assert_eq!(parse_attribute_query("").unwrap(), vec![]);
        assert_eq!(
            parse_attribute_query("dept:engineering region:\"us east\" tag:\"a\\\"b\"").unwrap(),
            vec![
                ("dept".into(), "engineering".into()),
                ("region".into(), "us east".into()),
                ("tag".into(), "a\"b".into()),
            ]
        );
        assert!(parse_attribute_query("baretoken").is_err());
        assert!(parse_attribute_query(":emptykey").is_err());
        assert!(parse_attribute_query("k:\"unterminated").is_err());
        assert!(parse_attribute_query("k:val\\").is_err());
        let too_long = "a:b ".repeat(300);
        assert!(parse_attribute_query(&too_long).is_err());
        let too_many = (0..=MAX_ATTR_QUERY_CLAUSES)
            .map(|i| format!("k{i}:v"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(parse_attribute_query(&too_many).is_err());
    }

    #[test]
    fn created_bounds_parse_dates_and_epoch_millis() {
        assert_eq!(
            parse_created_bound("1700000000000", "createdAfter", false).unwrap(),
            1_700_000_000_000
        );
        let start = parse_created_bound("2025-01-01", "createdAfter", false).unwrap();
        let end = parse_created_bound("2025-01-01", "createdBefore", true).unwrap();
        assert_eq!(end - start, 86_399_999);
        assert!(parse_created_bound("not-a-date", "createdAfter", false).is_err());
        assert!(parse_created_bound("2025-13-40", "createdBefore", true).is_err());
    }
}
