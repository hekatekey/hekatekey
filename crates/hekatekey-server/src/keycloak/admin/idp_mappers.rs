//! Identity-provider mapper records on a realm.
//!
//! The objects live on the realm document under `_hkIdpMappers`. Creating
//! one does not apply it at broker sign-in: that is a separate behaviour.

use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_core::Error;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::organizations::known_provider;
use super::{absolute, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

const MAPPERS: &str = "_hkIdpMappers";
const MAX_MAPPERS: usize = 1_000;

struct Kind {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    help: &'static str,
}

const KINDS: &[Kind] = &[
    Kind {
        id: "oidc-user-attribute-idp-mapper",
        name: "Attribute Importer",
        category: "Attribute Importer",
        help: "Imports a claim from the identity provider token into a user attribute.",
    },
    Kind {
        id: "hardcoded-attribute-idp-mapper",
        name: "Hardcoded Attribute",
        category: "Attribute Importer",
        help: "Sets a user attribute to a fixed value when the user signs in through the provider.",
    },
    Kind {
        id: "oidc-hardcoded-role-idp-mapper",
        name: "Hardcoded Role",
        category: "Role Importer",
        help: "Grants a fixed role when the user signs in through the provider.",
    },
    Kind {
        id: "oidc-role-idp-mapper",
        name: "Claim to Role",
        category: "Role Importer",
        help: "Grants a role when a claim in the identity provider token has a given value.",
    },
    Kind {
        id: "oidc-hardcoded-group-idp-mapper",
        name: "Hardcoded Group",
        category: "Group Importer",
        help: "Adds the user to a fixed group when they sign in through the provider.",
    },
    Kind {
        id: "oidc-advanced-group-idp-mapper",
        name: "Advanced Claim to Group",
        category: "Group Importer",
        help: "Adds the user to a group when claims in the identity provider token match.",
    },
    Kind {
        id: "saml-user-attribute-idp-mapper",
        name: "SAML Attribute Importer",
        category: "Attribute Importer",
        help: "Imports a SAML attribute into a user attribute.",
    },
    Kind {
        id: "saml-role-idp-mapper",
        name: "SAML Attribute to Role",
        category: "Role Importer",
        help: "Grants a role when a SAML attribute has a given value.",
    },
];

pub(super) async fn types(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    known_provider(&state, realm.org_id, &alias).await?;
    let mut out = Map::new();
    for kind in KINDS {
        out.insert(
            kind.id.to_string(),
            json!({
                "id": kind.id,
                "name": kind.name,
                "category": kind.category,
                "helpText": kind.help,
            }),
        );
    }
    Ok(Json(Value::Object(out)))
}

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<Json<Vec<Value>>> {
    let realm = admin.realm(&state, &realm).await?;
    let alias = known_provider(&state, realm.org_id, &alias).await?;
    let found = load(&state, &realm)
        .await?
        .into_iter()
        .filter(|mapper| text(mapper, "identityProviderAlias").as_deref() == Some(alias.as_str()))
        .collect();
    Ok(Json(found))
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let alias = known_provider(&state, realm.org_id, &alias).await?;
    let body = super::object(body)?;
    check_alias(&body, &alias)?;
    let id = Uuid::now_v7().to_string();
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| insert(doc, &id, &alias, &body))
        .await?;
    let mapper = one(&load(&state, &realm).await?, &id)?;
    located(&state, &realm, &alias, &id, mapper).await
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias, id)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let alias = known_provider(&state, realm.org_id, &alias).await?;
    let mapper = one(&load(&state, &realm).await?, &id)?;
    same_provider(&mapper, &alias)?;
    Ok(Json(mapper))
}

pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias, id)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let alias = known_provider(&state, realm.org_id, &alias).await?;
    let body = super::object(body)?;
    check_alias(&body, &alias)?;
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| revise(doc, &id, &alias, &body))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias, id)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let alias = known_provider(&state, realm.org_id, &alias).await?;
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| remove(doc, &id, &alias))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn insert(doc: &mut Value, id: &str, alias: &str, body: &Map<String, Value>) -> Result<(), Error> {
    let mut mappers = read(doc);
    if mappers
        .iter()
        .any(|mapper| text(mapper, "id").as_deref() == Some(id))
    {
        return Ok(());
    }
    if mappers.len() >= MAX_MAPPERS {
        return Err(Error::bad_request("too many identity provider mappers"));
    }
    let mapper = draft(id, alias, body)?;
    unique_name(
        &mappers,
        alias,
        text(&mapper, "name").as_deref().unwrap_or(""),
        None,
    )?;
    mappers.push(mapper);
    write(doc, mappers);
    Ok(())
}

fn revise(doc: &mut Value, id: &str, alias: &str, body: &Map<String, Value>) -> Result<(), Error> {
    let mut mappers = read(doc);
    let Some(index) = position(&mappers, id) else {
        return Err(Error::not_found("Identity provider mapper", id));
    };
    if text(&mappers[index], "identityProviderAlias").as_deref() != Some(alias) {
        return Err(Error::not_found("Identity provider mapper", id));
    }
    let mut mapper = mappers[index].clone();
    apply(&mut mapper, body)?;
    let name = text(&mapper, "name").unwrap_or_default();
    unique_name(&mappers, alias, &name, Some(id))?;
    mappers[index] = mapper;
    write(doc, mappers);
    Ok(())
}

fn remove(doc: &mut Value, id: &str, alias: &str) -> Result<(), Error> {
    let mut mappers = read(doc);
    let Some(index) = position(&mappers, id) else {
        return Err(Error::not_found("Identity provider mapper", id));
    };
    if text(&mappers[index], "identityProviderAlias").as_deref() != Some(alias) {
        return Err(Error::not_found("Identity provider mapper", id));
    }
    mappers.remove(index);
    write(doc, mappers);
    Ok(())
}

fn draft(id: &str, alias: &str, body: &Map<String, Value>) -> Result<Value, Error> {
    let name = required(body, "name")?;
    let kind = required(body, "identityProviderMapper")?;
    known_kind(&kind)?;
    Ok(json!({
        "id": id,
        "name": name,
        "identityProviderAlias": alias,
        "identityProviderMapper": kind,
        "config": config(body.get("config"))?,
    }))
}

fn apply(mapper: &mut Value, body: &Map<String, Value>) -> Result<(), Error> {
    if body.contains_key("name") {
        mapper["name"] = json!(required(body, "name")?);
    }
    if body.contains_key("identityProviderMapper") {
        let kind = required(body, "identityProviderMapper")?;
        known_kind(&kind)?;
        mapper["identityProviderMapper"] = json!(kind);
    }
    if body.contains_key("config") {
        mapper["config"] = config(body.get("config"))?;
    }
    Ok(())
}

fn unique_name(
    mappers: &[Value],
    alias: &str,
    name: &str,
    except: Option<&str>,
) -> Result<(), Error> {
    let taken = mappers.iter().any(|mapper| {
        text(mapper, "id").as_deref() != except
            && text(mapper, "identityProviderAlias").as_deref() == Some(alias)
            && text(mapper, "name").as_deref() == Some(name)
    });
    if taken {
        return Err(Error::Conflict(format!("mapper `{name}` already exists")));
    }
    Ok(())
}

fn known_kind(id: &str) -> Result<(), Error> {
    if KINDS.iter().any(|kind| kind.id == id) {
        return Ok(());
    }
    Err(Error::bad_request(format!("unknown mapper type `{id}`")))
}

fn required(body: &Map<String, Value>, key: &str) -> Result<String, Error> {
    match body.get(key).and_then(Value::as_str) {
        Some(value) if !value.is_empty() && value.len() <= 255 => Ok(value.to_string()),
        Some(_) => Err(Error::bad_request(format!(
            "{key} must be 1 to 255 characters"
        ))),
        None => Err(Error::bad_request(format!("{key} is required"))),
    }
}

fn config(value: Option<&Value>) -> Result<Value, Error> {
    match value {
        None | Some(Value::Null) => Ok(json!({})),
        Some(Value::Object(map)) => Ok(Value::Object(map.clone())),
        Some(_) => Err(Error::bad_request("config must be an object")),
    }
}

fn check_alias(body: &Map<String, Value>, alias: &str) -> Result<(), KcError> {
    match body.get("identityProviderAlias").and_then(Value::as_str) {
        None => Ok(()),
        Some(given) if given.eq_ignore_ascii_case(alias) => Ok(()),
        Some(_) => Err(KcError::bad_request(
            "identityProviderAlias does not match the provider",
        )),
    }
}

fn same_provider(mapper: &Value, alias: &str) -> Result<(), KcError> {
    if text(mapper, "identityProviderAlias").as_deref() == Some(alias) {
        return Ok(());
    }
    Err(KcError::not_found("Identity provider mapper not found"))
}

async fn load(state: &HekatekeyState, realm: &Realm) -> KcResult<Vec<Value>> {
    let doc = state.keycloak().realm_document(realm.org_id).await?;
    Ok(read(&doc))
}

fn one(mappers: &[Value], id: &str) -> KcResult<Value> {
    mappers
        .iter()
        .find(|mapper| text(mapper, "id").as_deref() == Some(id))
        .cloned()
        .ok_or_else(|| KcError::not_found("Identity provider mapper not found"))
}

fn read(doc: &Value) -> Vec<Value> {
    doc.get(MAPPERS)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn write(doc: &mut Value, mappers: Vec<Value>) {
    if !doc.is_object() {
        *doc = json!({});
    }
    if let Some(map) = doc.as_object_mut() {
        map.insert(MAPPERS.to_string(), Value::Array(mappers));
    }
}

fn position(mappers: &[Value], id: &str) -> Option<usize> {
    mappers
        .iter()
        .position(|mapper| text(mapper, "id").as_deref() == Some(id))
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_string)
}

async fn located(
    state: &HekatekeyState,
    realm: &Realm,
    alias: &str,
    id: &str,
    body: Value,
) -> KcResult<Response> {
    let path = format!(
        "/admin/realms/{}/identity-provider/instances/{alias}/mappers/{id}",
        realm.name
    );
    let location = absolute(state, &path).await;
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    Ok(response)
}
