//! `/admin/realms/{realm}/localization`: realm message bundle overrides
//! (Keycloak `RealmLocalizationResource.java`).
//!
//! Overrides are persisted inside the realm document's `localizationTexts`
//! map so they round-trip with `GET /admin/realms/{realm}` across all
//! Keycloak storage backends, updated atomically via
//! [`hekatekey_identity::keycloak_storage::KeycloakStore::update_realm_document`]
//! and bounded by [`MAX_REALM_LOCALIZATION_BYTES`] in total per realm.

use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{FromRequest, Multipart, Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::{db, lenient_bool, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

const FIELD: &str = "localizationTexts";
const MAX_LOCALE_LEN: usize = 35;
const MAX_KEY_LEN: usize = 256;
const MAX_VALUE_LEN: usize = 8192;
const MAX_LOCALES_PER_REALM: usize = 64;
const MAX_KEYS_PER_LOCALE: usize = 2000;
const MAX_PAYLOAD_BYTES: usize = 512 * 1024;
/// Aggregate byte cap across all locales and entries stored in a single realm.
pub(super) const MAX_REALM_LOCALIZATION_BYTES: usize = 512 * 1024;

const RESERVED_KEYS: [&str; 3] = ["__proto__", "constructor", "prototype"];

fn is_reserved_key(s: &str) -> bool {
    RESERVED_KEYS.contains(&s)
}

fn validate_locale(locale: &str) -> KcResult<&str> {
    if locale != locale.trim() || locale.is_empty() || locale.len() > MAX_LOCALE_LEN {
        return Err(KcError::bad_request(format!(
            "locale must be between 1 and {MAX_LOCALE_LEN} characters with no surrounding whitespace"
        )));
    }
    if is_reserved_key(locale) {
        return Err(KcError::bad_request("reserved locale identifier"));
    }
    if !locale
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(KcError::bad_request(
            "locale may only contain ASCII letters, digits, '-' and '_'",
        ));
    }
    if !locale
        .split(['-', '_'])
        .all(|subtag| !subtag.is_empty() && subtag.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err(KcError::bad_request("invalid locale tag"));
    }
    Ok(locale)
}

fn validate_key(key: &str) -> KcResult<&str> {
    if key.is_empty() || key.len() > MAX_KEY_LEN {
        return Err(KcError::bad_request(format!(
            "localization key must be between 1 and {MAX_KEY_LEN} bytes"
        )));
    }
    if is_reserved_key(key) {
        return Err(KcError::bad_request("reserved localization key"));
    }
    if key.chars().any(|c| c.is_control()) {
        return Err(KcError::bad_request(
            "localization key must not contain control characters",
        ));
    }
    Ok(key)
}

fn validate_value(value: &str) -> KcResult<()> {
    if value.len() > MAX_VALUE_LEN {
        return Err(KcError::bad_request(format!(
            "localization text must be at most {MAX_VALUE_LEN} bytes"
        )));
    }
    if value.contains('\0') {
        return Err(KcError::bad_request(
            "localization text must not contain NUL bytes",
        ));
    }
    Ok(())
}

fn total_bytes(texts: &BTreeMap<String, BTreeMap<String, String>>) -> usize {
    texts.iter().fold(0usize, |acc, (locale, entries)| {
        let locale_total = entries.iter().fold(locale.len(), |sub, (k, v)| {
            sub.saturating_add(k.len()).saturating_add(v.len())
        });
        acc.saturating_add(locale_total)
    })
}

fn check_realm_limits(texts: &BTreeMap<String, BTreeMap<String, String>>) -> Result<(), Error> {
    if texts.len() > MAX_LOCALES_PER_REALM {
        return Err(Error::bad_request(format!(
            "a realm may hold at most {MAX_LOCALES_PER_REALM} localization locales"
        )));
    }
    for entries in texts.values() {
        if entries.len() > MAX_KEYS_PER_LOCALE {
            return Err(Error::bad_request(format!(
                "a locale may hold at most {MAX_KEYS_PER_LOCALE} localization keys"
            )));
        }
    }
    if total_bytes(texts) > MAX_REALM_LOCALIZATION_BYTES {
        return Err(Error::bad_request(format!(
            "realm localization texts exceed the {MAX_REALM_LOCALIZATION_BYTES}-byte limit"
        )));
    }
    Ok(())
}

/// Validate a `localizationTexts` value carried in a `RealmRepresentation`
/// (`POST /admin/realms` or `PUT /admin/realms/{realm}`).
pub(super) fn validate_realm_field(value: &Value) -> KcResult<()> {
    if value.is_null() {
        return Ok(());
    }
    let Some(locales) = value.as_object() else {
        return Err(KcError::bad_request(
            "localizationTexts must be a JSON object mapping locales to key-value maps",
        ));
    };
    if locales.len() > MAX_LOCALES_PER_REALM {
        return Err(KcError::bad_request(format!(
            "a realm may hold at most {MAX_LOCALES_PER_REALM} localization locales"
        )));
    }
    let mut total = 0usize;
    for (locale, entries_val) in locales {
        validate_locale(locale)?;
        let Some(entries) = entries_val.as_object() else {
            return Err(KcError::bad_request(format!(
                "localizationTexts.{locale} must be a JSON object"
            )));
        };
        if entries.len() > MAX_KEYS_PER_LOCALE {
            return Err(KcError::bad_request(format!(
                "a locale may hold at most {MAX_KEYS_PER_LOCALE} localization keys"
            )));
        }
        total = total.saturating_add(locale.len());
        for (k, v) in entries {
            validate_key(k)?;
            let Some(text) = v.as_str() else {
                return Err(KcError::bad_request(format!(
                    "localizationTexts.{locale}.{k} must be a string"
                )));
            };
            validate_value(text)?;
            crate::ui::email_templates::validate_entry(k, text).map_err(KcError::bad_request)?;
            total = total.saturating_add(k.len()).saturating_add(text.len());
            if total > MAX_REALM_LOCALIZATION_BYTES {
                return Err(KcError::bad_request(format!(
                    "realm localization texts exceed the {MAX_REALM_LOCALIZATION_BYTES}-byte limit"
                )));
            }
        }
    }
    Ok(())
}

/// Extract `localizationTexts` from the realm document as `locale -> (key -> text)`.
fn extract_texts(doc: &Value) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(locales) = doc.get(FIELD).and_then(Value::as_object) else {
        return out;
    };
    for (locale, entries) in locales {
        let Some(map) = entries.as_object() else {
            continue;
        };
        let mut texts = BTreeMap::new();
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                texts.insert(k.clone(), s.to_string());
            }
        }
        if !texts.is_empty() {
            out.insert(locale.clone(), texts);
        }
    }
    out
}

fn store_texts(doc: &mut Value, texts: &BTreeMap<String, BTreeMap<String, String>>) {
    if !doc.is_object() {
        *doc = Value::Object(Map::new());
    }
    let obj = doc.as_object_mut().expect("object");
    if texts.is_empty() {
        obj.remove(FIELD);
        return;
    }
    let mut locales_map = Map::new();
    for (locale, entries) in texts {
        if entries.is_empty() {
            continue;
        }
        let mut inner = Map::new();
        for (k, v) in entries {
            inner.insert(k.clone(), Value::String(v.clone()));
        }
        locales_map.insert(locale.clone(), Value::Object(inner));
    }
    if locales_map.is_empty() {
        obj.remove(FIELD);
    } else {
        obj.insert(FIELD.to_string(), Value::Object(locales_map));
    }
}

async fn load_doc(state: &HekatekeyState, realm: &Realm) -> KcResult<Value> {
    state
        .keycloak()
        .realm_document(realm.org_id)
        .await
        .map_err(db("reading realm localization"))
}

async fn audit_change(state: &HekatekeyState, admin: &Admin, realm: &Realm, locale: &str) {
    admin
        .audit(
            state,
            realm.org_id,
            AuditEventType::OrganizationUpdated,
            None,
            json!({ "changes": [FIELD], "locale": locale }),
        )
        .await;
}

/// `GET /admin/realms/{realm}/localization`.
pub(super) async fn list_locales(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let doc = load_doc(&state, &realm).await?;
    let texts = extract_texts(&doc);
    let locales: Vec<Value> = texts.into_keys().map(Value::String).collect();
    Ok(Json(Value::Array(locales)))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TextsQuery {
    #[serde(default, deserialize_with = "lenient_bool")]
    use_realm_default_locale_fallback: Option<bool>,
}

/// `GET /admin/realms/{realm}/localization/{locale}`.
pub(super) async fn get_locale(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, locale)): Path<(String, String)>,
    Query(query): Query<TextsQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let locale = validate_locale(&locale)?;
    let doc = load_doc(&state, &realm).await?;
    let texts = extract_texts(&doc);

    let mut merged = BTreeMap::new();
    if query.use_realm_default_locale_fallback == Some(true) {
        let settings = state.org_settings(realm.org_id).await?;
        let default_locale = settings
            .languages
            .fallback
            .as_deref()
            .or_else(|| doc.get("defaultLocale").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(default_locale) = default_locale {
            if let Some(fallback) = texts.get(default_locale) {
                merged.extend(fallback.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
        }
    }
    if let Some(own) = texts.get(locale) {
        merged.extend(own.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    let map: Map<String, Value> = merged
        .into_iter()
        .map(|(k, v)| (k, Value::String(v)))
        .collect();
    Ok(Json(Value::Object(map)))
}

/// `POST /admin/realms/{realm}/localization/{locale}` (JSON map or multipart `file`).
pub(super) async fn upsert_locale(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, locale)): Path<(String, String)>,
    request: Request,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let locale = validate_locale(&locale)?.to_string();

    let is_multipart = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("multipart/form-data"));

    let raw_json: Vec<u8> = if is_multipart {
        let mut multipart = Multipart::from_request(request, &state)
            .await
            .map_err(|_| KcError::bad_request("invalid multipart payload"))?;
        let mut file_bytes = None;
        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|_| KcError::bad_request("could not read multipart field"))?
        {
            if field.name() == Some("file") {
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|_| KcError::bad_request("could not read file"))?;
                if bytes.len() > MAX_PAYLOAD_BYTES {
                    return Err(KcError::bad_request(format!(
                        "localization file exceeds {MAX_PAYLOAD_BYTES} bytes"
                    )));
                }
                file_bytes = Some(bytes.to_vec());
                break;
            }
        }
        file_bytes.ok_or_else(|| KcError::bad_request("multipart field `file` is required"))?
    } else {
        let bytes = Bytes::from_request(request, &state)
            .await
            .map_err(|_| KcError::bad_request("could not read request body"))?;
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(KcError::bad_request(format!(
                "localization payload exceeds {MAX_PAYLOAD_BYTES} bytes"
            )));
        }
        bytes.to_vec()
    };

    let incoming: BTreeMap<String, String> = serde_json::from_slice(&raw_json)
        .map_err(|_| KcError::bad_request("expected a JSON object mapping keys to strings"))?;

    if incoming.is_empty() {
        return Ok(StatusCode::NO_CONTENT);
    }

    for (k, v) in &incoming {
        validate_key(k)?;
        validate_value(v)?;
        crate::ui::email_templates::validate_entry(k, v).map_err(KcError::bad_request)?;
    }

    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| {
            let mut texts = extract_texts(doc);
            let entry = texts.entry(locale.clone()).or_default();
            for (k, v) in &incoming {
                entry.insert(k.clone(), v.clone());
            }
            check_realm_limits(&texts)?;
            store_texts(doc, &texts);
            Ok(())
        })
        .await?;
    audit_change(&state, &admin, &realm, &locale).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /admin/realms/{realm}/localization/{locale}`.
pub(super) async fn delete_locale(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, locale)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let locale = validate_locale(&locale)?.to_string();
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| {
            let mut texts = extract_texts(doc);
            if texts.remove(&locale).is_none() {
                return Err(Error::not_found("Localization", &locale));
            }
            store_texts(doc, &texts);
            Ok(())
        })
        .await?;
    audit_change(&state, &admin, &realm, &locale).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /admin/realms/{realm}/localization/{locale}/{key}`.
pub(super) async fn get_key(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, locale, key)): Path<(String, String, String)>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let locale = validate_locale(&locale)?;
    let key = validate_key(&key)?;
    let doc = load_doc(&state, &realm).await?;
    let texts = extract_texts(&doc);
    let Some(text) = texts.get(locale).and_then(|m| m.get(key)) else {
        return Err(KcError::not_found("Localization text not found"));
    };
    let mut response = (StatusCode::OK, text.clone()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    Ok(response)
}

/// `PUT /admin/realms/{realm}/localization/{locale}/{key}`.
pub(super) async fn put_key(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, locale, key)): Path<(String, String, String)>,
    body: Bytes,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let locale = validate_locale(&locale)?.to_string();
    let key = validate_key(&key)?.to_string();
    if body.len() > MAX_VALUE_LEN {
        return Err(KcError::bad_request(format!(
            "localization text must be at most {MAX_VALUE_LEN} bytes"
        )));
    }
    let text = String::from_utf8(body.to_vec())
        .map_err(|_| KcError::bad_request("localization text must be valid UTF-8"))?;
    validate_value(&text)?;
    crate::ui::email_templates::validate_entry(&key, &text).map_err(KcError::bad_request)?;

    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| {
            let mut texts = extract_texts(doc);
            texts
                .entry(locale.clone())
                .or_default()
                .insert(key.clone(), text.clone());
            check_realm_limits(&texts)?;
            store_texts(doc, &texts);
            Ok(())
        })
        .await?;
    audit_change(&state, &admin, &realm, &locale).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /admin/realms/{realm}/localization/{locale}/{key}`.
pub(super) async fn delete_key(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, locale, key)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let locale = validate_locale(&locale)?.to_string();
    let key = validate_key(&key)?.to_string();
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|doc| {
            let mut texts = extract_texts(doc);
            let removed = texts
                .get_mut(&locale)
                .and_then(|entries| entries.remove(&key))
                .is_some();
            if !removed {
                return Err(Error::not_found("Localization text", &key));
            }
            if texts.get(&locale).is_some_and(BTreeMap::is_empty) {
                texts.remove(&locale);
            }
            store_texts(doc, &texts);
            Ok(())
        })
        .await?;
    audit_change(&state, &admin, &realm, &locale).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_and_key_validation_fail_closed() {
        assert_eq!(validate_locale("en").unwrap(), "en");
        assert_eq!(validate_locale("pt-BR").unwrap(), "pt-BR");
        assert_eq!(validate_locale("zh_CN").unwrap(), "zh_CN");
        assert!(validate_locale("").is_err());
        assert!(validate_locale(" en").is_err());
        assert!(validate_locale("en ").is_err());
        assert!(validate_locale("-en").is_err());
        assert!(validate_locale("en--US").is_err());
        assert!(validate_locale("__proto__").is_err());
        assert!(validate_locale("constructor").is_err());
        assert!(validate_locale("../en").is_err());
        assert!(validate_locale("en/us").is_err());
        assert!(validate_locale(&"a".repeat(36)).is_err());

        assert_eq!(validate_key("loginTitle").unwrap(), "loginTitle");
        assert!(validate_key("").is_err());
        assert!(validate_key("__proto__").is_err());
        assert!(validate_key("prototype").is_err());
        assert!(validate_key("bad\nkey").is_err());
        assert!(validate_key(&"k".repeat(257)).is_err());

        assert!(validate_value("hello").is_ok());
        assert!(validate_value("has\0nul").is_err());
    }

    #[test]
    fn aggregate_realm_localization_cap_is_enforced() {
        let mut map = Map::new();
        let big = "x".repeat(8000);
        for i in 0..70 {
            let mut inner = Map::new();
            inner.insert("k".into(), Value::String(big.clone()));
            map.insert(format!("l{i}"), Value::Object(inner));
        }
        assert!(validate_realm_field(&Value::Object(map)).is_err());
    }
}
