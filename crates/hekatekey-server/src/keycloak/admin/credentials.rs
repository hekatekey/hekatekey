//! `/admin/realms/{realm}/users/{id}/credentials[/{credentialId}]`: a
//! member's password and TOTP as Keycloak `CredentialRepresentation`s
//! (`UserResource.java:960-1040`). Secrets never leave the server: like
//! Keycloak, only the credential's metadata is listed.
//!
//! A credential id is derived from the account and the credential type,
//! so it stays the same until the credential is removed. Removing one
//! changes the account itself, which other organizations may share: only
//! the organization that created the account (or a platform operator)
//! may.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::mfa::MfaStore;
use serde_json::{json, Value};
use uuid::Uuid;

use super::users::record;
use super::{db, millis, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

/// Namespace of credential ids.
const CREDENTIAL_NAMESPACE: Uuid = Uuid::from_u128(0x0b7a_51c3_8e2d_4f60_9c1b_3a5d_7e8f_2c14);

fn credential_id(user_id: Uuid, kind: &str) -> Uuid {
    Uuid::new_v5(
        &CREDENTIAL_NAMESPACE,
        format!("{user_id}:{kind}").as_bytes(),
    )
}

/// The password hash's algorithm, from its PHC string.
fn algorithm(hash: &str) -> &'static str {
    match hash.split('$').nth(1) {
        Some(id) if id.starts_with("argon2") => "argon2",
        Some(id) if id.starts_with("pbkdf2") => "pbkdf2-sha256",
        Some("2a" | "2b" | "2y") => "bcrypt",
        _ => "unknown",
    }
}

struct Stored {
    password: Option<(String, DateTime<Utc>)>,
    otp: Option<DateTime<Utc>>,
}

async fn stored(state: &HekatekeyState, user_id: Uuid) -> KcResult<Stored> {
    let password: Option<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT password_hash, updated_at FROM hekatekey_credentials WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db("reading a password credential"))?;
    let otp: Option<(Option<DateTime<Utc>>,)> =
        sqlx::query_as("SELECT confirmed_at FROM hekatekey_mfa WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(db("reading a TOTP credential"))?;
    Ok(Stored {
        password,
        otp: otp.and_then(|(at,)| at),
    })
}

fn representations(user_id: Uuid, stored: &Stored) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some((hash, at)) = &stored.password {
        out.push(json!({
            "id": credential_id(user_id, "password"),
            "type": "password",
            "createdDate": millis(*at),
            "credentialData": json!({
                "hashIterations": -1,
                "algorithm": algorithm(hash),
                "additionalParameters": {}
            }).to_string(),
            "priority": 10
        }));
    }
    if let Some(at) = stored.otp {
        out.push(json!({
            "id": credential_id(user_id, "otp"),
            "type": "otp",
            "createdDate": millis(at),
            "credentialData": json!({
                "subType": "totp",
                "digits": 6,
                "counter": 0,
                "period": 30,
                "algorithm": "HmacSHA1"
            }).to_string(),
            "priority": 20
        }));
    }
    out
}

/// `GET /users/{id}/credentials`.
pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let user = record(&state, realm.org_id, &id).await?;
    let stored = stored(&state, user.user_id).await?;
    Ok(Json(Value::Array(representations(user.user_id, &stored))))
}

/// Whether `realm` created the account (and so may change its
/// credentials).
async fn owns(state: &HekatekeyState, realm: &Realm, user_id: Uuid) -> KcResult<bool> {
    let row: Option<(bool,)> = sqlx::query_as(
        "SELECT owns_account FROM hekatekey_scim_users WHERE org_id = $1 AND user_id = $2",
    )
    .bind(realm.org_id)
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db("checking who owns an account"))?;
    Ok(row.is_some_and(|(owns,)| owns))
}

/// `DELETE /users/{id}/credentials/{credentialId}`.
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, credential)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let user = record(&state, realm.org_id, &id).await?;
    let not_found = || KcError::not_found("Credential not found");
    let wanted = Uuid::parse_str(&credential).map_err(|_| not_found())?;
    let stored = stored(&state, user.user_id).await?;
    let kind = if stored.password.is_some() && wanted == credential_id(user.user_id, "password") {
        "password"
    } else if stored.otp.is_some() && wanted == credential_id(user.user_id, "otp") {
        "otp"
    } else {
        return Err(not_found());
    };
    if !admin.operator && !owns(&state, &realm, user.user_id).await? {
        return Err(KcError::new(
            StatusCode::FORBIDDEN,
            "the account belongs to another organization as well: only the organization that \
             created it may remove its credentials",
        ));
    }
    match kind {
        "password" => state.credentials.delete_password_hash(user.user_id).await?,
        _ => state.hardening.mfa.disable_totp(user.user_id).await?,
    }
    tracing::info!(org_id = %realm.org_id, user_id = %user.user_id, kind, actor = %admin.principal.audit_id(), "keycloak admin: credential removed");
    Ok(StatusCode::NO_CONTENT)
}
