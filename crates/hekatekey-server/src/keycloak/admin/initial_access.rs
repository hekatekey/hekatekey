//! `/admin/realms/{realm}/clients-initial-access`
//! (Keycloak `ClientInitialAccessResource.java`).
//!
//! Exposes Hekatekey's RFC 7591 initial access tokens in Keycloak's
//! `ClientInitialAccessCreatePresentation` / `ClientInitialAccessPresentation`
//! shape. Plaintext tokens are returned once on `POST` and never stored or
//! returned again.

use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_postgres::InitialAccessToken;
use rand_core::{OsRng, RngCore as _};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{absolute, db, without_effect, Admin, KcError, KcResult};
use crate::{HekatekeyState, Principal};

const MIN_EXPIRATION_SECONDS: i64 = 60;
const MAX_EXPIRATION_SECONDS: i64 = 31_536_000;
const MAX_COUNT: i32 = 10_000;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CreateInitialAccess {
    expiration: Option<i64>,
    count: Option<i32>,
    #[serde(default)]
    web_origins: Vec<String>,
}

fn sha256_hex(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn representation(token: &InitialAccessToken, plaintext: Option<&str>) -> Value {
    let expiration = (token.expires_at - token.created_at).num_seconds().max(0);
    let count = token.max_uses.unwrap_or(0);
    let remaining = token
        .max_uses
        .map(|max| (max - token.uses).max(0))
        .unwrap_or(0);
    let mut rep = json!({
        "id": token.token_id.to_string(),
        "timestamp": token.created_at.timestamp(),
        "expiration": expiration,
        "count": count,
        "remainingCount": remaining,
    });
    if let Some(secret) = plaintext {
        rep["token"] = Value::String(secret.to_string());
    }
    rep
}

/// `GET /admin/realms/{realm}/clients-initial-access`.
pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let tokens = state
        .oauth
        .initial_tokens
        .list(realm.org_id)
        .await
        .map_err(db("listing initial access tokens"))?;
    let active: Vec<Value> = tokens
        .iter()
        .filter(|t| t.revoked_at.is_none())
        .map(|t| representation(t, None))
        .collect();
    Ok(Json(Value::Array(active)))
}

/// `POST /admin/realms/{realm}/clients-initial-access`.
pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<CreateInitialAccess>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let settings = state.org_settings(realm.org_id).await?;

    let ttl = match body.expiration {
        None | Some(0) => settings.clients.initial_access_token_ttl,
        Some(seconds) if (MIN_EXPIRATION_SECONDS..=MAX_EXPIRATION_SECONDS).contains(&seconds) => {
            Duration::seconds(seconds)
        }
        Some(seconds) if seconds < 0 => {
            return Err(KcError::bad_request(
                "The expiration time interval cannot be less than 0",
            ));
        }
        Some(_) => {
            return Err(KcError::bad_request(format!(
                "expiration must be between {MIN_EXPIRATION_SECONDS} and {MAX_EXPIRATION_SECONDS} seconds"
            )));
        }
    };

    let count = match body.count {
        None => 1,
        Some(c) if (1..=MAX_COUNT).contains(&c) => c,
        Some(c) if c < 0 => {
            return Err(KcError::bad_request("The count cannot be less than 0"));
        }
        Some(_) => {
            return Err(KcError::bad_request(format!(
                "count must be between 1 and {MAX_COUNT}"
            )));
        }
    };

    let mut random = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    let plaintext = format!("wsi_{}", URL_SAFE_NO_PAD.encode(random));
    let created_by = match &admin.principal {
        Principal::User { user_id, .. } => Some(*user_id),
        Principal::ApiKey { .. } | Principal::Agent { .. } => None,
    };

    let stored = state
        .oauth
        .initial_tokens
        .create(
            realm.org_id,
            &sha256_hex(&plaintext),
            Utc::now() + ttl,
            Some(count),
            created_by,
        )
        .await
        .map_err(db("minting initial access token"))?;

    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::InitialAccessTokenCreated,
            None,
            json!({ "credentialId": stored.token_id }),
        )
        .await;

    let location = absolute(
        &state,
        &format!(
            "/admin/realms/{}/clients-initial-access/{}",
            realm.name, stored.token_id
        ),
    )
    .await;
    let mut response = (
        StatusCode::CREATED,
        Json(representation(&stored, Some(&plaintext))),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    let left_out: Vec<String> = if body.web_origins.is_empty() {
        Vec::new()
    } else {
        vec!["webOrigins".to_string()]
    };
    Ok(without_effect(response, &left_out))
}

/// `DELETE /admin/realms/{realm}/clients-initial-access/{id}`.
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let token_id =
        Uuid::parse_str(&id).map_err(|_| KcError::not_found("Initial access token not found"))?;
    let active = state
        .oauth
        .initial_tokens
        .list(realm.org_id)
        .await
        .map_err(db("listing initial access tokens"))?
        .into_iter()
        .any(|t| t.token_id == token_id && t.revoked_at.is_none());
    if !active {
        return Err(KcError::not_found("Initial access token not found"));
    }
    let revoked = state
        .oauth
        .initial_tokens
        .revoke(realm.org_id, token_id)
        .await
        .map_err(db("revoking initial access token"))?;
    if !revoked {
        return Err(KcError::not_found("Initial access token not found"));
    }
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::InitialAccessTokenRevoked,
            None,
            json!({ "credentialId": token_id }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}
