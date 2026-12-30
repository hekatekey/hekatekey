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
use hekatekey_identity::audit::AuditEventType;
use serde_json::{json, Value};
use uuid::Uuid;

use super::service_accounts::{account, account_to_change, Account};
use super::{db, millis, Admin, KcError, KcResult};
use crate::scim::service::end_all_sessions;
use crate::HekatekeyState;

/// Namespace of credential ids.
const CREDENTIAL_NAMESPACE: Uuid = Uuid::from_u128(0x0b7a_51c3_8e2d_4f60_9c1b_3a5d_7e8f_2c14);

fn credential_id(user_id: Uuid, kind: &str) -> Uuid {
    Uuid::new_v5(
        &CREDENTIAL_NAMESPACE,
        format!("{user_id}:{kind}").as_bytes(),
    )
}

/// The password hash's algorithm by Keycloak's name and its iterations
/// (`-1` where the algorithm has none to tell), from its PHC string.
fn algorithm(hash: &str) -> (&str, i64) {
    let mut parts = hash.split('$').skip(1);
    let id = parts.next().unwrap_or_default();
    let mut cost = |name: &str| {
        parts
            .next()
            .into_iter()
            .flat_map(|params| params.split(','))
            .find_map(|param| param.strip_prefix(name)?.strip_prefix('=')?.parse().ok())
            .unwrap_or(-1)
    };
    match id {
        "pbkdf2-sha1" | "pbkdf2" => ("pbkdf2", cost("i")),
        "pbkdf2-sha256" | "pbkdf2-sha512" => (id, cost("i")),
        "2a" | "2b" | "2y" => ("bcrypt", -1),
        _ if id.starts_with("argon2") => ("argon2", -1),
        _ => ("unknown", -1),
    }
}

struct Stored {
    password: Option<(String, DateTime<Utc>)>,
    otp: Option<DateTime<Utc>>,
}

async fn stored(state: &HekatekeyState, user_id: Uuid) -> KcResult<Stored> {
    let dates = state
        .keycloak()
        .credential_dates(user_id)
        .await
        .map_err(db("reading a user's credentials"))?;
    Ok(Stored {
        password: dates.password,
        otp: dates.totp_confirmed_at,
    })
}

fn representations(user_id: Uuid, stored: &Stored) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some((hash, at)) = &stored.password {
        let (algorithm, iterations) = algorithm(hash);
        out.push(json!({
            "id": credential_id(user_id, "password"),
            "type": "password",
            "createdDate": millis(*at),
            "credentialData": json!({
                "hashIterations": iterations,
                "algorithm": algorithm,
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
    let Account::Member(user) = account(&state, realm.org_id, &id).await? else {
        return Ok(Json(json!([])));
    };
    let stored = stored(&state, user.user_id).await?;
    Ok(Json(Value::Array(representations(user.user_id, &stored))))
}

/// `GET /users/{id}/configured-user-storage-credential-types`
/// (`UserResource.java:991`). A local user has none. An enabled LDAP
/// directory configures `password`; the directory is not contacted.
/// Kerberos is not a credential this server stores. A disabled or missing
/// directory configures none. `enabled` is the word `true`, in any case.
pub(super) async fn storage_credential_types(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let Account::Member(user) = account(&state, realm.org_id, &id).await? else {
        return Ok(Json(json!([])));
    };
    let Some(store) = state.storage.directories.as_ref() else {
        return Ok(Json(json!([])));
    };
    let link = store
        .link_of(realm.org_id, user.user_id)
        .await
        .map_err(db("reading a directory link"))?;
    let Some(link) = link else {
        return Ok(Json(json!([])));
    };
    let components = store
        .components(realm.org_id)
        .await
        .map_err(db("reading directories"))?;
    let configured = components.iter().any(|stored| {
        let component = &stored.component;
        component.id == link.component_id
            && component.is_directory()
            && component.provider_id == hekatekey_identity::ldap::component::LDAP
            && !crate::ldap::is_disabled(component)
    });
    if configured {
        Ok(Json(json!(["password"])))
    } else {
        Ok(Json(json!([])))
    }
}

/// `DELETE /users/{id}/credentials/{credentialId}`: refused where a password
/// could not be set either. Whoever signed in with it signs in again.
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, credential)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let user = account_to_change(&state, &admin, &realm, &id)
        .await?
        .member()?;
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
    let scim = &state.storage.scim;
    if !admin.operator && !scim.may_set_password(realm.org_id, user.user_id).await? {
        return Err(KcError::new(
            StatusCode::FORBIDDEN,
            "credentials can only be removed from an account this organization created and that \
             nothing outside it relies on",
        ));
    }
    match kind {
        "password" => state.credentials.delete_password_hash(user.user_id).await?,
        _ => state.hardening.mfa.disable_totp(user.user_id).await?,
    }
    end_all_sessions(&state, user.user_id).await?;
    tracing::info!(org_id = %realm.org_id, user_id = %user.user_id, kind, actor = %admin.principal.audit_id(), "keycloak admin: credential removed");
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::CredentialRemoved,
            Some(user.user_id),
            json!({ "kind": kind, "credentialId": wanted }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::algorithm;

    #[test]
    fn a_hash_is_described_as_it_is_stored() {
        for (hash, expected) in [
            (
                "$pbkdf2-sha512$i=210000,l=64$c2FsdA$aGFzaA",
                ("pbkdf2-sha512", 210_000),
            ),
            (
                "$pbkdf2-sha256$i=27500$c2FsdA$aGFzaA",
                ("pbkdf2-sha256", 27_500),
            ),
            ("$pbkdf2-sha1$i=20000$c2FsdA$aGFzaA", ("pbkdf2", 20_000)),
            (
                "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA",
                ("argon2", -1),
            ),
            ("$2b$12$abcdefghijklmnopqrstuv", ("bcrypt", -1)),
            ("", ("unknown", -1)),
        ] {
            assert_eq!(algorithm(hash), expected, "{hash}");
        }
    }
}
