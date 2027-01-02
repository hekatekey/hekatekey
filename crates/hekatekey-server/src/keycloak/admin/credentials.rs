//! `/admin/realms/{realm}/users/{id}/credentials[/{credentialId}]`: a
//! member's password, authenticator apps, passkeys and recovery codes as
//! Keycloak `CredentialRepresentation`s (`UserResource.java:960-1120`).
//! Secrets never leave the server: like Keycloak, only the credential's
//! metadata is listed. Only authenticator apps have an order, which says the
//! one asked first, and a name this API changes.
//!
//! A passkey and an authenticator app have ids of their own. That of another credential is derived from
//! the account and the credential type, so it stays the same until the
//! credential is removed. A passkey is `webauthn-passwordless` when it signs in
//! without a password, as every one registered here does. Removing one
//! changes the account itself, which other organizations may share: only
//! the organization that created the account (or a platform operator)
//! may.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_representation::user::SecondFactors;
use hekatekey_identity::keycloak_second_factors::{
    RECOVERY_CODES, WEBAUTHN, WEBAUTHN_PASSWORDLESS,
};
use hekatekey_identity::otp::{OtpDevice, OtpKind};
use hekatekey_identity::webauthn::WebAuthnCredential;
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
    otp: Vec<OtpDevice>,
    passkeys: Vec<WebAuthnCredential>,
    recovery_codes: u32,
}

async fn stored(state: &HekatekeyState, user_id: Uuid) -> KcResult<Stored> {
    let dates = state
        .keycloak()
        .credential_dates(user_id)
        .await
        .map_err(db("reading a user's credentials"))?;
    let otp = state
        .hardening
        .mfa
        .otp_devices(user_id)
        .await
        .map_err(db("reading a user's authenticator apps"))?;
    let passkeys = state
        .storage
        .webauthn
        .list_credentials_for_account(user_id)
        .await
        .map_err(db("reading a user's passkeys"))?;
    let recovery_codes = state
        .hardening
        .mfa
        .count_unused_backup_codes(user_id)
        .await
        .map_err(db("counting a user's recovery codes"))?;
    Ok(Stored {
        password: dates.password,
        otp,
        passkeys,
        recovery_codes,
    })
}

fn representations(user_id: Uuid, stored: &Stored, warning_threshold: Option<u32>) -> Vec<Value> {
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
            }).to_string()
        }));
    }
    for device in &stored.otp {
        let own = device.parameters;
        let mut shown = json!({
            "id": device.id,
            "type": "otp",
            "createdDate": millis(device.created_at),
            "credentialData": json!({
                "subType": own.kind,
                "digits": own.digits,
                "counter": match own.kind {
                    OtpKind::Totp => 0,
                    OtpKind::Hotp => device.next_counter,
                },
                "period": own.period,
                "algorithm": own.algorithm
            }).to_string(),
        });
        if !device.label.is_empty() {
            shown["userLabel"] = json!(device.label);
        }
        out.push(shown);
    }
    for passkey in &stored.passkeys {
        out.push(json!({
            "id": passkey.id,
            "type": if passkey.passwordless { WEBAUTHN_PASSWORDLESS } else { WEBAUTHN },
            "userLabel": passkey.label,
            "createdDate": millis(passkey.created_at),
            "credentialData": json!({
                "credentialId": STANDARD.encode(&passkey.credential_id),
                "counter": passkey.sign_count,
                "credentialPublicKey": URL_SAFE_NO_PAD.encode(&passkey.public_key_cose),
                "transports": passkey.transports
            }).to_string()
        }));
    }
    if stored.recovery_codes > 0 {
        let mut data = json!({ "remaining": stored.recovery_codes });
        if let Some(threshold) = warning_threshold {
            data["warningThreshold"] = json!(threshold);
            data["lowCodesWarning"] = json!(stored.recovery_codes <= threshold);
        }
        out.push(json!({
            "id": credential_id(user_id, RECOVERY_CODES),
            "type": RECOVERY_CODES,
            "credentialData": data.to_string()
        }));
    }
    for (position, credential) in out.iter_mut().enumerate() {
        credential["priority"] = json!((position + 1) * 10);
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
    let warning_threshold = state
        .org_settings(realm.org_id)
        .await?
        .password_rules
        .recovery_codes_warning_threshold();
    Ok(Json(Value::Array(representations(
        user.user_id,
        &stored,
        warning_threshold,
    ))))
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
    } else if stored.otp.iter().any(|device| device.id == wanted) {
        "otp"
    } else if stored.passkeys.iter().any(|passkey| passkey.id == wanted) {
        WEBAUTHN
    } else if stored.recovery_codes > 0 && wanted == credential_id(user.user_id, RECOVERY_CODES) {
        RECOVERY_CODES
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
    let removed = match kind {
        "password" => {
            state.credentials.delete_password_hash(user.user_id).await?;
            true
        }
        WEBAUTHN => {
            let passkeys = &state.storage.webauthn;
            passkeys.delete_credential(user.user_id, wanted).await?
        }
        RECOVERY_CODES => {
            state
                .hardening
                .mfa
                .delete_backup_codes(user.user_id)
                .await?
        }
        _ => {
            let mfa = &state.hardening.mfa;
            mfa.remove_otp_device(user.user_id, wanted).await?
        }
    };
    if !removed {
        // Somebody else was first.
        return Err(not_found());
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

/// The account whose authenticator app `credential` names, which the caller may
/// change as [`delete`] says, and its id.
async fn device_to_change(
    state: &HekatekeyState,
    admin: &Admin,
    (realm, id, credential): &(String, String, String),
) -> KcResult<(Uuid, Uuid, Uuid)> {
    let realm = admin.realm(state, realm).await?;
    let user = account_to_change(state, admin, &realm, id).await?;
    let user_id = user.member()?.user_id;
    let not_found = || KcError::not_found("Credential not found");
    let wanted = Uuid::parse_str(credential).map_err(|_| not_found())?;
    let stored = stored(state, user_id).await?;
    if !stored.otp.iter().any(|device| device.id == wanted) {
        let others = representations(user_id, &stored, None);
        if others.iter().any(|one| one["id"] == json!(wanted)) {
            return Err(KcError::not_implemented(
                "only an otp credential can be named or moved",
            ));
        }
        return Err(not_found());
    }
    let scim = &state.storage.scim;
    if !admin.operator && !scim.may_set_password(realm.org_id, user_id).await? {
        return Err(KcError::new(
            StatusCode::FORBIDDEN,
            "credentials can only be changed in an account this organization created and that \
             nothing outside it relies on",
        ));
    }
    Ok((realm.org_id, user_id, wanted))
}

/// Tell the audit log what was `changed` of a credential.
async fn changed(
    state: &HekatekeyState,
    admin: &Admin,
    (org_id, user_id, credential): (Uuid, Uuid, Uuid),
    changed: &str,
) {
    admin
        .audit(
            state,
            org_id,
            AuditEventType::CredentialUpdated,
            Some(user_id),
            json!({ "kind": "otp", "credentialId": credential, "changed": changed }),
        )
        .await;
}

/// `PUT /users/{id}/credentials/{credentialId}/userLabel`, as plain text
/// (`UserResource.setCredentialUserLabel`).
pub(super) async fn set_label(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String, String)>,
    body: Bytes,
) -> KcResult<StatusCode> {
    let found = device_to_change(&state, &admin, &path).await?;
    let (_, user_id, device) = found;
    let label = std::str::from_utf8(&body)
        .map_err(|_| KcError::bad_request("the label is not UTF-8 text"))?;
    if label.trim().is_empty() {
        return Err(KcError::with_policy_error(
            StatusCode::BAD_REQUEST,
            "missingCredentialLabel",
            "Credential label must not be empty".to_string(),
            Vec::new(),
        ));
    }
    let mfa = &state.hardening.mfa;
    if !mfa.rename_otp_device(user_id, device, label).await? {
        return Err(KcError::not_found("Credential not found"));
    }
    changed(&state, &admin, found, "userLabel").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn move_device(
    state: &HekatekeyState,
    admin: &Admin,
    path: &(String, String, String),
    after: Option<&str>,
) -> KcResult<StatusCode> {
    let found = device_to_change(state, admin, path).await?;
    let (_, user_id, device) = found;
    let not_found = || KcError::not_found("Credential not found");
    let after = after.map(|id| Uuid::parse_str(id).map_err(|_| not_found()));
    let mfa = &state.hardening.mfa;
    if !mfa
        .move_otp_device(user_id, device, after.transpose()?)
        .await?
    {
        return Err(not_found());
    }
    changed(state, admin, found, "priority").await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /users/{id}/credentials/{credentialId}/moveToFirst`.
pub(super) async fn move_to_first(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    move_device(&state, &admin, &path, None).await
}

/// `POST /users/{id}/credentials/{credentialId}/moveAfter/{previous}`.
pub(super) async fn move_after(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, credential, previous)): Path<(String, String, String, String)>,
) -> KcResult<StatusCode> {
    move_device(&state, &admin, &(realm, id, credential), Some(&previous)).await
}

/// Whether [`import`] could store `own` for a new user, asked before there is
/// one.
pub(super) async fn check_importable(state: &HekatekeyState, own: &SecondFactors) -> KcResult<()> {
    let seals = !own.otp.is_empty() || !own.recovery_code_hashes.is_empty();
    if seals && state.is_sealed() {
        return Err(KcError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this server is sealed; unseal it before creating a user with an otp credential or \
             recovery codes",
        ));
    }
    for passkey in &own.passkeys {
        let id = &passkey.credential_id;
        let taken = state
            .storage
            .webauthn
            .get_credential_by_credential_id(id)
            .await
            .map_err(db("looking a passkey up"))?;
        if taken.is_some() {
            return Err(passkey_taken());
        }
    }
    Ok(())
}

fn passkey_taken() -> KcError {
    KcError::conflict("a webauthn credential is registered to another account")
}

/// Give the user just created the second factors `own`.
pub(super) async fn import(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    own: &SecondFactors,
) -> KcResult<()> {
    state
        .hardening
        .mfa
        .import_second_factor(org_id, user_id, &own.otp, &own.recovery_code_hashes)
        .await
        .map_err(db("storing imported second factors"))?;
    for passkey in &own.passkeys {
        let stored = state
            .storage
            .webauthn
            .create_credential(passkey.for_account(user_id))
            .await;
        stored.map_err(|e| match e.status_code() {
            400 => passkey_taken(),
            _ => db("storing an imported passkey")(e),
        })?;
    }
    Ok(())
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
