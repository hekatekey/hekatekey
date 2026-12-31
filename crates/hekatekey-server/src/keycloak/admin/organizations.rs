//! Keycloak organizations inside a realm.
//!
//! A realm is already one Hekatekey organization. These records are a second
//! list, stored on the realm document under `_hkOrganizations`, and they do
//! not get clients or an issuer of their own. Domains are stored and do not
//! change sign-in.

use std::collections::{BTreeMap, HashMap};

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_core::Error;
use hekatekey_identity::keycloak_contents::partial::{KnownOrganization, ResourceType};
use hekatekey_identity::keycloak_contents::NewOrganization;
use hekatekey_identity::keycloak_import::ImportSummary;
use hekatekey_identity::scim::precis::user_name_key;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::users::{self, representations};
use super::{absolute, page, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

const ORGS: &str = "_hkOrganizations";
const MAX_ORGS: usize = 1_000;
const MAX_MEMBERS: usize = 10_000;
const MAX_DOMAINS: usize = 100;
const MAX_NAME: usize = 255;
const MAX_TEXT: usize = 4_000;

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct OrgQuery {
    search: Option<String>,
    q: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    exact: Option<bool>,
    first: Option<i64>,
    max: Option<i64>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    brief_representation: Option<bool>,
}

#[derive(Deserialize, Default)]
pub(super) struct PageQuery {
    first: Option<i64>,
    max: Option<i64>,
}

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(query): Query<OrgQuery>,
) -> KcResult<Json<Vec<Value>>> {
    let realm = admin.realm(&state, &realm).await?;
    let brief = query.brief_representation.unwrap_or(true);
    let matched = matching(&load(&state, &realm).await?, &query)?;
    let page = page(matched, query.first, query.max.or(Some(100)));
    Ok(Json(page.iter().map(|org| public(org, brief)).collect()))
}

pub(super) async fn count(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(query): Query<OrgQuery>,
) -> KcResult<Json<usize>> {
    let realm = admin.realm(&state, &realm).await?;
    let matched = matching(&load(&state, &realm).await?, &query)?;
    Ok(Json(matched.len()))
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let body = super::object(body)?;
    let id = Uuid::now_v7().to_string();
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| insert(doc, &id, &body))
        .await?;
    let org = one(&load(&state, &realm).await?, &id)?;
    created_at(
        &state,
        &realm,
        &format!("organizations/{id}"),
        public(&org, false),
    )
    .await
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let org = one(&load(&state, &realm).await?, &id)?;
    Ok(Json(public(&org, false)))
}

pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let body = super::object(body)?;
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| revise(doc, &id, &body))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| remove(doc, &id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn members(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Query(query): Query<PageQuery>,
) -> KcResult<Json<Vec<Value>>> {
    let realm = admin.realm(&state, &realm).await?;
    let org = one(&load(&state, &realm).await?, &id)?;
    let ids = member_ids(&org);
    let records = member_records(&state, realm.org_id, &ids).await?;
    let shown = page(records, query.first, query.max.or(Some(100)));
    Ok(Json(representations(&state, realm.org_id, &shown).await?))
}

pub(super) async fn member_count(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<usize>> {
    let realm = admin.realm(&state, &realm).await?;
    let org = one(&load(&state, &realm).await?, &id)?;
    let records = member_records(&state, realm.org_id, &member_ids(&org)).await?;
    Ok(Json(records.len()))
}

pub(super) async fn add_member(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let member = member_body(&body)?;
    users::record(&state, realm.org_id, &member).await?;
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| link_member(doc, &id, &member))
        .await?;
    created_at(
        &state,
        &realm,
        &format!("organizations/{id}/members/{member}"),
        json!({ "id": member }),
    )
    .await
}

pub(super) async fn member(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, member)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let org = one(&load(&state, &realm).await?, &id)?;
    if !member_ids(&org).iter().any(|held| held == &member) {
        return Err(KcError::not_found("User not found"));
    }
    let record = users::record(&state, realm.org_id, &member).await?;
    let shown = representations(&state, realm.org_id, &[record]).await?;
    shown
        .into_iter()
        .next()
        .map(Json)
        .ok_or_else(|| KcError::not_found("User not found"))
}

pub(super) async fn remove_member(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, member)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    users::record(&state, realm.org_id, &member).await?;
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| unlink_member(doc, &id, &member))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn of_member(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, member)): Path<(String, String)>,
) -> KcResult<Json<Vec<Value>>> {
    let realm = admin.realm(&state, &realm).await?;
    users::record(&state, realm.org_id, &member).await?;
    let orgs = load(&state, &realm).await?;
    let found = orgs
        .into_iter()
        .filter(|org| member_ids(org).iter().any(|id| id == &member))
        .map(|org| public(&org, false))
        .collect();
    Ok(Json(found))
}

pub(super) async fn providers(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Vec<Value>>> {
    let realm = admin.realm(&state, &realm).await?;
    let org = one(&load(&state, &realm).await?, &id)?;
    Ok(Json(
        provider_ids(&org).into_iter().map(provider_json).collect(),
    ))
}

pub(super) async fn add_provider(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let alias = provider_body(&body)?;
    let alias = known_provider(&state, realm.org_id, &alias).await?;
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| link_provider(doc, &id, &alias))
        .await?;
    created_at(
        &state,
        &realm,
        &format!("organizations/{id}/identity-providers/{alias}"),
        provider_json(alias),
    )
    .await
}

pub(super) async fn remove_provider(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, alias)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| unlink_provider(doc, &id, &alias))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The stored alias of an identity provider in this realm, OIDC or SAML.
pub(super) async fn known_provider(
    state: &HekatekeyState,
    org_id: Uuid,
    alias: &str,
) -> KcResult<String> {
    let oidc = state.storage.identity_providers.list(org_id).await?;
    if let Some(found) = oidc
        .iter()
        .find(|provider| provider.alias.eq_ignore_ascii_case(alias))
    {
        return Ok(found.alias.clone());
    }
    let saml = state.storage.saml.list_providers(org_id).await?;
    if let Some(found) = saml
        .iter()
        .find(|provider| provider.alias.eq_ignore_ascii_case(alias))
    {
        return Ok(found.alias.clone());
    }
    Err(KcError::not_found("Identity provider not found"))
}

fn insert(doc: &mut Value, id: &str, body: &Map<String, Value>) -> Result<(), Error> {
    let mut orgs = read_orgs(doc);
    if orgs
        .iter()
        .any(|org| text(org, "id").as_deref() == Some(id))
    {
        return Ok(());
    }
    if orgs.len() >= MAX_ORGS {
        return Err(Error::bad_request("too many organizations"));
    }
    let org = draft(id, body)?;
    unique(
        &orgs,
        text(&org, "name").as_deref().unwrap_or(""),
        text(&org, "alias").as_deref().unwrap_or(""),
        None,
    )?;
    orgs.push(org);
    write_orgs(doc, orgs);
    Ok(())
}

fn revise(doc: &mut Value, id: &str, body: &Map<String, Value>) -> Result<(), Error> {
    let mut orgs = read_orgs(doc);
    let Some(index) = position(&orgs, id) else {
        return Err(Error::not_found("Organization", id));
    };
    let mut org = orgs[index].clone();
    apply(&mut org, body)?;
    let name = text(&org, "name").unwrap_or_default();
    let alias = text(&org, "alias").unwrap_or_default();
    unique(&orgs, &name, &alias, Some(id))?;
    orgs[index] = org;
    write_orgs(doc, orgs);
    Ok(())
}

fn remove(doc: &mut Value, id: &str) -> Result<(), Error> {
    let mut orgs = read_orgs(doc);
    let before = orgs.len();
    orgs.retain(|org| text(org, "id").as_deref() != Some(id));
    if orgs.len() == before {
        return Err(Error::not_found("Organization", id));
    }
    write_orgs(doc, orgs);
    Ok(())
}

fn link_member(doc: &mut Value, id: &str, member: &str) -> Result<(), Error> {
    edit(doc, id, |org| {
        let mut members = member_ids(org);
        if members.iter().any(|held| held == member) {
            return Err(Error::Conflict(format!(
                "user {member} is already a member"
            )));
        }
        if members.len() >= MAX_MEMBERS {
            return Err(Error::bad_request("too many members"));
        }
        members.push(member.to_string());
        org["members"] = json!(members);
        Ok(())
    })
}

fn unlink_member(doc: &mut Value, id: &str, member: &str) -> Result<(), Error> {
    edit(doc, id, |org| {
        let mut members = member_ids(org);
        let before = members.len();
        members.retain(|held| held != member);
        if members.len() == before {
            return Err(Error::not_found("Organization member", member));
        }
        org["members"] = json!(members);
        Ok(())
    })
}

fn link_provider(doc: &mut Value, id: &str, alias: &str) -> Result<(), Error> {
    edit(doc, id, |org| {
        let mut aliases = provider_ids(org);
        if aliases.iter().any(|held| held == alias) {
            return Err(Error::Conflict(format!(
                "provider {alias} is already linked"
            )));
        }
        aliases.push(alias.to_string());
        org["identityProviders"] = json!(aliases);
        Ok(())
    })
}

fn unlink_provider(doc: &mut Value, id: &str, alias: &str) -> Result<(), Error> {
    edit(doc, id, |org| {
        let mut aliases = provider_ids(org);
        let before = aliases.len();
        aliases.retain(|held| !held.eq_ignore_ascii_case(alias));
        if aliases.len() == before {
            return Err(Error::not_found("Organization identity provider", alias));
        }
        org["identityProviders"] = json!(aliases);
        Ok(())
    })
}

fn edit(
    doc: &mut Value,
    id: &str,
    change: impl Fn(&mut Value) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut orgs = read_orgs(doc);
    let Some(index) = position(&orgs, id) else {
        return Err(Error::not_found("Organization", id));
    };
    change(&mut orgs[index])?;
    write_orgs(doc, orgs);
    Ok(())
}

fn draft(id: &str, body: &Map<String, Value>) -> Result<Value, Error> {
    let name = required(body, "name")?;
    let alias = match optional(body, "alias")? {
        Some(alias) if !alias.is_empty() => bound(&alias, "alias")?,
        _ => name.clone(),
    };
    let mut org = json!({
        "id": id,
        "name": name,
        "alias": alias,
        "enabled": flag(body)?.unwrap_or(true),
        "domains": domains(body.get("domains"))?,
        "attributes": attributes(body.get("attributes"))?,
        "members": [],
        "identityProviders": [],
    });
    copy_text(&mut org, body, "description")?;
    copy_text(&mut org, body, "redirectUrl")?;
    Ok(org)
}

fn apply(org: &mut Value, body: &Map<String, Value>) -> Result<(), Error> {
    if body.contains_key("name") {
        org["name"] = json!(required(body, "name")?);
    }
    if body.contains_key("alias") {
        let alias = required(body, "alias")?;
        org["alias"] = json!(alias);
    }
    if let Some(enabled) = flag(body)? {
        org["enabled"] = json!(enabled);
    }
    if body.contains_key("domains") {
        org["domains"] = json!(domains(body.get("domains"))?);
    }
    if body.contains_key("attributes") {
        org["attributes"] = attributes(body.get("attributes"))?;
    }
    copy_text(org, body, "description")?;
    copy_text(org, body, "redirectUrl")?;
    Ok(())
}

fn unique(orgs: &[Value], name: &str, alias: &str, except: Option<&str>) -> Result<(), Error> {
    let taken = orgs.iter().any(|org| {
        text(org, "id").as_deref() != except
            && (text(org, "name").as_deref() == Some(name)
                || text(org, "alias").as_deref() == Some(alias)
                || text(org, "name").as_deref() == Some(alias)
                || text(org, "alias").as_deref() == Some(name))
    });
    if taken {
        return Err(Error::Conflict(format!(
            "organization `{name}` already exists"
        )));
    }
    Ok(())
}

fn matching(orgs: &[Value], query: &OrgQuery) -> Result<Vec<Value>, KcError> {
    if query.first.is_some_and(|value| value < 0) || query.max.is_some_and(|value| value < 0) {
        return Err(KcError::bad_request("first and max must be zero or more"));
    }
    let clauses = clauses(query.q.as_deref())?;
    let search = query.search.as_deref().unwrap_or("").trim();
    let exact = query.exact.unwrap_or(false);
    Ok(orgs
        .iter()
        .filter(|org| hits(org, search, exact) && attrs(org, &clauses))
        .cloned()
        .collect())
}

fn hits(org: &Value, search: &str, exact: bool) -> bool {
    if search.is_empty() {
        return true;
    }
    let name = text(org, "name").unwrap_or_default();
    let alias = text(org, "alias").unwrap_or_default();
    if exact {
        return name == search || alias == search;
    }
    let needle = search.to_lowercase();
    name.to_lowercase().contains(&needle)
        || alias.to_lowercase().contains(&needle)
        || domain_names(org)
            .iter()
            .any(|domain| domain.to_lowercase().contains(&needle))
}

fn attrs(org: &Value, clauses: &[(String, String)]) -> bool {
    clauses.iter().all(|(key, wanted)| {
        let Some(Value::Array(values)) = org.get("attributes").and_then(|attrs| attrs.get(key))
        else {
            return false;
        };
        values.iter().any(|value| value.as_str() == Some(wanted))
    })
}

fn clauses(raw: Option<&str>) -> Result<Vec<(String, String)>, KcError> {
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in raw.split_whitespace() {
        let Some((key, value)) = part.split_once(':') else {
            return Err(KcError::bad_request("q must be key:value pairs"));
        };
        if key.is_empty() {
            return Err(KcError::bad_request("q must be key:value pairs"));
        }
        out.push((key.to_string(), value.to_string()));
    }
    Ok(out)
}

fn public(org: &Value, brief: bool) -> Value {
    let mut out = json!({
        "id": org.get("id").cloned().unwrap_or(Value::Null),
        "name": org.get("name").cloned().unwrap_or(Value::Null),
        "alias": org.get("alias").cloned().unwrap_or(Value::Null),
        "enabled": org.get("enabled").cloned().unwrap_or(Value::Bool(true)),
        "domains": org.get("domains").cloned().unwrap_or(json!([])),
    });
    copy_shown(&mut out, org, "description");
    copy_shown(&mut out, org, "redirectUrl");
    if !brief {
        out["attributes"] = org.get("attributes").cloned().unwrap_or(json!({}));
    }
    out
}

fn copy_shown(out: &mut Value, org: &Value, key: &str) {
    if let Some(value) = text(org, key).filter(|value| !value.is_empty()) {
        out[key] = json!(value);
    }
}

fn required(body: &Map<String, Value>, key: &str) -> Result<String, Error> {
    let value = optional(body, key)?.filter(|value| !value.is_empty());
    let Some(value) = value else {
        return Err(Error::bad_request(format!("{key} is required")));
    };
    bound(&value, key)
}

fn optional(body: &Map<String, Value>, key: &str) -> Result<Option<String>, Error> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(Error::bad_request(format!("{key} must be a string"))),
    }
}

fn bound(value: &str, key: &str) -> Result<String, Error> {
    let limit = if key == "name" || key == "alias" {
        MAX_NAME
    } else {
        MAX_TEXT
    };
    if value.len() > limit {
        return Err(Error::bad_request(format!("{key} is too long")));
    }
    Ok(value.to_string())
}

fn copy_text(org: &mut Value, body: &Map<String, Value>, key: &str) -> Result<(), Error> {
    if let Some(value) = optional(body, key)? {
        org[key] = json!(bound(&value, key)?);
    }
    Ok(())
}

fn flag(body: &Map<String, Value>) -> Result<Option<bool>, Error> {
    match body.get("enabled") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(Error::bad_request("enabled must be a boolean")),
    }
}

fn domains(value: Option<&Value>) -> Result<Vec<Value>, Error> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(Error::bad_request("domains must be an array"));
    };
    if items.len() > MAX_DOMAINS {
        return Err(Error::bad_request("too many domains"));
    }
    items.iter().map(one_domain).collect()
}

fn is_valid_dns_domain(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > MAX_NAME
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return false;
    }
    domain.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn normalize_domain_pattern(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_NAME {
        return Err(Error::bad_request("a domain needs a name"));
    }
    if trimmed.eq_ignore_ascii_case("ANY") {
        return Ok("ANY".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(suffix) = lower.strip_prefix("*.") {
        if !is_valid_dns_domain(suffix) {
            return Err(Error::bad_request("invalid wildcard domain pattern"));
        }
        return Ok(format!("*.{suffix}"));
    }
    if !is_valid_dns_domain(&lower) {
        return Err(Error::bad_request("invalid domain name"));
    }
    Ok(lower)
}

fn one_domain(value: &Value) -> Result<Value, Error> {
    let Some(domain) = value.as_object() else {
        return Err(Error::bad_request("a domain must be an object"));
    };
    let raw = domain.get("name").and_then(Value::as_str).unwrap_or("");
    let name = normalize_domain_pattern(raw)?;
    let verified = match domain.get("verified") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err(Error::bad_request("verified must be a boolean")),
    };
    Ok(json!({ "name": name, "verified": verified }))
}

fn attributes(value: Option<&Value>) -> Result<Value, Error> {
    let Some(value) = value else {
        return Ok(json!({}));
    };
    let Some(map) = value.as_object() else {
        return Err(Error::bad_request("attributes must be an object"));
    };
    let mut out = Map::new();
    for (key, item) in map {
        out.insert(key.clone(), Value::Array(attribute_values(item)?));
    }
    Ok(Value::Object(out))
}

fn attribute_values(value: &Value) -> Result<Vec<Value>, Error> {
    match value {
        Value::String(text) => Ok(vec![Value::String(text.clone())]),
        Value::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(|text| Value::String(text.to_string()))
                    .ok_or_else(|| Error::bad_request("attribute values must be strings"))
            })
            .collect(),
        _ => Err(Error::bad_request("attribute values must be strings")),
    }
}

fn member_body(body: &Value) -> Result<String, KcError> {
    let raw = match body {
        Value::String(id) => id.as_str(),
        Value::Object(map) => map
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| KcError::bad_request("member id is required"))?,
        _ => return Err(KcError::bad_request("the body must be a user id")),
    };
    Uuid::parse_str(raw).map_err(|_| KcError::bad_request("member id must be a uuid"))?;
    Ok(raw.to_string())
}

fn provider_body(body: &Value) -> Result<String, KcError> {
    let raw = match body {
        Value::String(alias) => alias.as_str(),
        Value::Object(map) => map
            .get("alias")
            .and_then(Value::as_str)
            .ok_or_else(|| KcError::bad_request("alias is required"))?,
        _ => {
            return Err(KcError::bad_request(
                "the body must name an identity provider",
            ))
        }
    };
    if raw.is_empty() {
        return Err(KcError::bad_request("alias is required"));
    }
    Ok(raw.to_string())
}

fn provider_json(alias: String) -> Value {
    json!({ "alias": alias })
}

async fn member_records(
    state: &HekatekeyState,
    org_id: Uuid,
    ids: &[String],
) -> KcResult<Vec<hekatekey_identity::scim::store::ScimUserRecord>> {
    let mut records = Vec::new();
    for id in ids {
        if let Ok(record) = users::record(state, org_id, id).await {
            records.push(record);
        }
    }
    Ok(records)
}

async fn load(state: &HekatekeyState, realm: &Realm) -> KcResult<Vec<Value>> {
    let doc = state.keycloak().realm_document(realm.org_id).await?;
    Ok(read_orgs(&doc))
}

fn one(orgs: &[Value], id: &str) -> KcResult<Value> {
    orgs.iter()
        .find(|org| text(org, "id").as_deref() == Some(id))
        .cloned()
        .ok_or_else(|| KcError::not_found("Organization not found"))
}

fn read_orgs(doc: &Value) -> Vec<Value> {
    doc.get(ORGS)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn write_orgs(doc: &mut Value, orgs: Vec<Value>) {
    if !doc.is_object() {
        *doc = json!({});
    }
    if let Some(map) = doc.as_object_mut() {
        map.insert(ORGS.to_string(), Value::Array(orgs));
    }
}

fn position(orgs: &[Value], id: &str) -> Option<usize> {
    orgs.iter()
        .position(|org| text(org, "id").as_deref() == Some(id))
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_string)
}

fn member_ids(org: &Value) -> Vec<String> {
    string_list(org.get("members"))
}

fn provider_ids(org: &Value) -> Vec<String> {
    string_list(org.get("identityProviders"))
}

fn domain_names(org: &Value) -> Vec<String> {
    org.get("domains")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|domain| {
                    domain
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Known organizations of `realm` for `partialImport` conflict detection.
pub(super) async fn known(
    state: &HekatekeyState,
    realm: &Realm,
) -> KcResult<Vec<KnownOrganization>> {
    let orgs = load(state, realm).await?;
    Ok(orgs
        .into_iter()
        .filter_map(|org| {
            let id = text(&org, "id").and_then(|raw| Uuid::parse_str(&raw).ok())?;
            let name = text(&org, "name")?;
            let alias = text(&org, "alias").unwrap_or_else(|| name.clone());
            Some(KnownOrganization { id, name, alias })
        })
        .collect())
}

/// Apply imported Keycloak organizations onto the realm document, resolving
/// member usernames/ids and identity provider aliases against the realm.
pub(super) async fn apply_imported(
    state: &HekatekeyState,
    org_id: Uuid,
    imported: &[NewOrganization],
    replaced_ids: &[Uuid],
    summary: &ImportSummary,
) -> KcResult<BTreeMap<String, Uuid>> {
    if imported.is_empty() && replaced_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let records = users::all_records(state, org_id).await?;
    let mut by_id: HashMap<Uuid, String> = HashMap::with_capacity(records.len());
    let mut by_name: HashMap<String, String> = HashMap::with_capacity(records.len());
    for record in &records {
        let id_str = record.user_id.to_string();
        by_id.insert(record.user_id, id_str.clone());
        if let Some(key) = user_name_key(&record.user_name()) {
            by_name.insert(key, id_str);
        }
    }
    for ((kind, name), id) in &summary.written {
        if *kind == ResourceType::User {
            let id_str = id.to_string();
            by_id.entry(*id).or_insert_with(|| id_str.clone());
            if let Some(key) = user_name_key(name) {
                by_name.entry(key).or_insert(id_str);
            }
        }
    }

    let mut provider_aliases: HashMap<String, String> = HashMap::new();
    for provider in state.storage.identity_providers.list(org_id).await? {
        provider_aliases.insert(provider.alias.to_ascii_lowercase(), provider.alias);
    }
    for provider in state.storage.saml.list_providers(org_id).await? {
        provider_aliases.insert(provider.alias.to_ascii_lowercase(), provider.alias);
    }

    let mut drafted = Vec::with_capacity(imported.len());
    let mut written_ids = BTreeMap::new();
    for org in imported {
        let id = org.id.unwrap_or_else(Uuid::now_v7);
        let id_str = id.to_string();
        let mut resolved_members = Vec::with_capacity(org.members.len());
        for member in &org.members {
            let found = member
                .id
                .and_then(|uid| by_id.get(&uid).cloned())
                .or_else(|| {
                    member
                        .username
                        .as_deref()
                        .and_then(user_name_key)
                        .and_then(|key| by_name.get(&key).cloned())
                });
            if let Some(member_id) = found {
                if !resolved_members.contains(&member_id) {
                    resolved_members.push(member_id);
                }
            }
        }
        let mut resolved_providers = Vec::with_capacity(org.identity_providers.len());
        for alias in &org.identity_providers {
            let canonical = provider_aliases
                .get(&alias.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| alias.clone());
            if !resolved_providers
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&canonical))
            {
                resolved_providers.push(canonical);
            }
        }
        let domains: Vec<Value> = org
            .domains
            .iter()
            .map(|d| json!({ "name": d.name, "verified": d.verified }))
            .collect();
        let mut attrs = Map::new();
        for (k, v) in &org.attributes {
            attrs.insert(k.clone(), json!(v));
        }
        let mut entry = json!({
            "id": id_str,
            "name": org.name,
            "alias": org.alias,
            "enabled": org.enabled,
            "domains": domains,
            "attributes": Value::Object(attrs),
            "members": resolved_members,
            "identityProviders": resolved_providers,
        });
        if let Some(description) = &org.description {
            entry["description"] = json!(description);
        }
        if let Some(redirect_url) = &org.redirect_url {
            entry["redirectUrl"] = json!(redirect_url);
        }
        written_ids.insert(org.name.clone(), id);
        drafted.push(entry);
    }

    let replaced_strings: Vec<String> = replaced_ids.iter().map(Uuid::to_string).collect();
    state
        .keycloak()
        .update_realm_document(org_id, &|doc| {
            let mut existing = read_orgs(doc);
            if !replaced_strings.is_empty() {
                existing
                    .retain(|org| text(org, "id").is_none_or(|id| !replaced_strings.contains(&id)));
            }
            if existing.len() + drafted.len() > MAX_ORGS {
                return Err(Error::bad_request("too many organizations"));
            }
            for entry in &drafted {
                let name = text(entry, "name").unwrap_or_default();
                let alias = text(entry, "alias").unwrap_or_default();
                unique(&existing, &name, &alias, None)?;
                existing.push(entry.clone());
            }
            write_orgs(doc, existing);
            Ok(())
        })
        .await?;
    Ok(written_ids)
}

/// Export Keycloak organizations for `POST /partial-export`.
pub(super) async fn export(state: &HekatekeyState, realm: &Realm) -> KcResult<Vec<Value>> {
    let orgs = load(state, realm).await?;
    if orgs.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(orgs.len());
    for org in orgs {
        let mut shown = public(&org, false);
        let providers: Vec<Value> = provider_ids(&org).into_iter().map(provider_json).collect();
        if !providers.is_empty() {
            shown["identityProviders"] = Value::Array(providers);
        }
        out.push(shown);
    }
    Ok(out)
}

async fn created_at(
    state: &HekatekeyState,
    realm: &Realm,
    tail: &str,
    body: Value,
) -> KcResult<Response> {
    let path = format!("/admin/realms/{}/{tail}", realm.name);
    let location = absolute(state, &path).await;
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    Ok(response)
}

/// Extract the lowercase email domain if `email` has the shape `local@domain`
/// with a valid DNS domain part.
fn email_domain(email: &str) -> Option<String> {
    let trimmed = email.trim();
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty() || domain.contains('@') {
        return None;
    }
    let lower = domain.to_ascii_lowercase();
    is_valid_dns_domain(&lower).then_some(lower)
}

/// Specificity score when `pattern` matches `email_domain`:
/// exact match > longest wildcard subdomain suffix > `ANY`.
fn domain_specificity(pattern: &str, email_domain: &str) -> Option<usize> {
    if pattern.eq_ignore_ascii_case("ANY") {
        return Some(0);
    }
    let pattern = pattern.to_ascii_lowercase();
    if pattern == email_domain {
        return Some(usize::MAX);
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if email_domain.len() > suffix.len() + 1
            && email_domain.ends_with(suffix)
            && email_domain.as_bytes()[email_domain.len() - suffix.len() - 1] == b'.'
        {
            return Some(suffix.len() + 1);
        }
    }
    None
}

/// Match `email` against enabled organizations in `orgs` that have verified
/// domains and an enabled linked identity provider from `enabled_aliases`.
fn match_org_provider(orgs: &[Value], enabled_aliases: &[String], email: &str) -> Option<String> {
    let domain = email_domain(email)?;
    let mut best: Option<(usize, String)> = None;
    for org in orgs {
        if org.get("enabled").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        let linked = provider_ids(org).into_iter().find_map(|alias| {
            enabled_aliases
                .iter()
                .find(|enabled| enabled.eq_ignore_ascii_case(&alias))
                .cloned()
        });
        let Some(provider_alias) = linked else {
            continue;
        };
        let Some(domains) = org.get("domains").and_then(Value::as_array) else {
            continue;
        };
        let best_for_org = domains
            .iter()
            .filter(|d| d.get("verified").and_then(Value::as_bool) == Some(true))
            .filter_map(|d| d.get("name").and_then(Value::as_str))
            .filter_map(|pattern| domain_specificity(pattern, &domain))
            .max();
        if let Some(score) = best_for_org {
            if best.as_ref().is_none_or(|(current, _)| score > *current) {
                best = Some((score, provider_alias));
            }
        }
    }
    best.map(|(_, alias)| alias)
}

/// Resolve the linked, enabled identity provider alias for `email` in
/// `realm_org_id` using verified organization email domains.
pub(crate) async fn discover_provider(
    state: &HekatekeyState,
    realm_org_id: Uuid,
    email: &str,
) -> Result<Option<String>, crate::ApiError> {
    if email_domain(email).is_none() {
        return Ok(None);
    }
    let Some(kc) = &state.storage.keycloak else {
        return Ok(None);
    };
    let doc = kc
        .realm_document(realm_org_id)
        .await
        .map_err(|e| crate::internal_error("reading realm organizations", e))?;
    let orgs = read_orgs(&doc);
    if orgs.is_empty() {
        return Ok(None);
    }
    let offered = crate::broker::offered(state, realm_org_id).await?;
    let enabled_aliases: Vec<String> = offered.into_iter().map(|p| p.alias).collect();
    Ok(match_org_provider(&orgs, &enabled_aliases, email))
}

/// Whether `realm_org_id` has at least one enabled organization with a
/// verified domain and an enabled linked identity provider.
pub(crate) async fn has_domain_routing(state: &HekatekeyState, realm_org_id: Uuid) -> bool {
    let Some(kc) = &state.storage.keycloak else {
        return false;
    };
    let Ok(doc) = kc.realm_document(realm_org_id).await else {
        return false;
    };
    let orgs = read_orgs(&doc);
    if orgs.is_empty() {
        return false;
    }
    let Ok(offered) = crate::broker::offered(state, realm_org_id).await else {
        return false;
    };
    let enabled_aliases: Vec<String> = offered.into_iter().map(|p| p.alias).collect();
    orgs.iter().any(|org| {
        org.get("enabled").and_then(Value::as_bool) != Some(false)
            && org
                .get("domains")
                .and_then(Value::as_array)
                .is_some_and(|domains| {
                    domains
                        .iter()
                        .any(|d| d.get("verified").and_then(Value::as_bool) == Some(true))
                })
            && provider_ids(org).iter().any(|alias| {
                enabled_aliases
                    .iter()
                    .any(|enabled| enabled.eq_ignore_ascii_case(alias))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_matching_enforces_verified_wildcard_and_specificity() {
        let orgs = vec![
            json!({
                "id": "1",
                "enabled": true,
                "domains": [{ "name": "ANY", "verified": true }],
                "identityProviders": ["fallback-idp"]
            }),
            json!({
                "id": "2",
                "enabled": true,
                "domains": [{ "name": "*.acme.test", "verified": true }],
                "identityProviders": ["wild-idp"]
            }),
            json!({
                "id": "3",
                "enabled": true,
                "domains": [{ "name": "eng.acme.test", "verified": true }],
                "identityProviders": ["exact-idp"]
            }),
            json!({
                "id": "4",
                "enabled": true,
                "domains": [{ "name": "unverified.test", "verified": false }],
                "identityProviders": ["unverified-idp"]
            }),
            json!({
                "id": "5",
                "enabled": false,
                "domains": [{ "name": "disabled.test", "verified": true }],
                "identityProviders": ["disabled-idp"]
            }),
        ];
        let enabled: Vec<String> = [
            "fallback-idp",
            "wild-idp",
            "exact-idp",
            "unverified-idp",
            "disabled-idp",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        // Exact match beats wildcard and ANY.
        assert_eq!(
            match_org_provider(&orgs, &enabled, "alice@eng.acme.test").as_deref(),
            Some("exact-idp")
        );
        // Wildcard matches subdomain (including nested), not apex or suffix spoof.
        assert_eq!(
            match_org_provider(&orgs, &enabled, "bob@sales.acme.test").as_deref(),
            Some("wild-idp")
        );
        assert_eq!(
            match_org_provider(&orgs, &enabled, "bob@a.b.acme.test").as_deref(),
            Some("wild-idp")
        );
        // Bare apex and suffix spoof fall through to ANY (not wild-idp).
        assert_eq!(
            match_org_provider(&orgs, &enabled, "bob@acme.test").as_deref(),
            Some("fallback-idp")
        );
        assert_eq!(
            match_org_provider(&orgs, &enabled, "bob@evilacme.test").as_deref(),
            Some("fallback-idp")
        );
        // Unverified and disabled orgs are skipped (falling back to ANY only).
        assert_eq!(
            match_org_provider(&orgs, &enabled, "carol@unverified.test").as_deref(),
            Some("fallback-idp")
        );
        assert_eq!(
            match_org_provider(&orgs, &enabled, "dave@disabled.test").as_deref(),
            Some("fallback-idp")
        );
        // Without ANY org, unverified returns None.
        assert_eq!(
            match_org_provider(&orgs[1..], &enabled, "carol@unverified.test"),
            None
        );
    }

    #[test]
    fn domain_pattern_validation_rejects_malformed_inputs() {
        assert_eq!(
            normalize_domain_pattern("Example.COM").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_domain_pattern("*.Sub.Example.COM").unwrap(),
            "*.sub.example.com"
        );
        assert_eq!(normalize_domain_pattern("any").unwrap(), "ANY");
        for bad in [
            "",
            "*",
            "*.*.example.com",
            "foo*bar.com",
            "@example.com",
            "-bad.com",
            "bad-.com",
            "a..b.com",
            "space domain.com",
        ] {
            assert!(normalize_domain_pattern(bad).is_err(), "should fail: {bad}");
        }
    }
}
