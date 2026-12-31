//! `GET /admin/realms/{realm}/keys`: the realm's signing keys as
//! Keycloak's `KeysMetadataRepresentation` (`RealmAdminResource.java:1435`,
//! `KeyResource.java`).
//!
//! Hekatekey signs every realm's tokens with the deployment's keys, so each
//! realm lists the same ones: the active key per algorithm is `ACTIVE`, a
//! key published before it signs or while it retires is `PASSIVE`.
//! `publicKey` is the base64 `SubjectPublicKeyInfo`, without PEM armor
//! (`KeyResource.java:96`). There is no `certificate`: Hekatekey issues none
//! for its token keys, and Keycloak leaves it out for a key without one.
//! Keys are managed with Hekatekey's key rotation, not through Keycloak key
//! provider components.

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use hekatekey_identity::signing_key::{is_publishable, SigningKeyState};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{millis, Admin, KcResult};
use crate::HekatekeyState;

/// Namespace of the provider ids derived from key ids.
const PROVIDER_NAMESPACE: Uuid = Uuid::from_u128(0x5c1e_4b8d_9a7f_4e2b_8d3c_6f1a_2b9e_7d40);

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let signing_alg = if realm == super::MASTER_REALM && admin.operator {
        state
            .org_settings(super::MASTER_ORG_ID)
            .await?
            .tokens
            .signing_algorithm
    } else {
        let realm = admin.realm(&state, &realm).await?;
        state
            .org_settings(realm.org_id)
            .await?
            .tokens
            .signing_algorithm
    };
    if !state.tokens.is_sealed() {
        let _ = state.tokens.signer(signing_alg).await;
    }
    let now = Utc::now();
    let keys = state.storage.signing_keys.list_keys().await?;
    let mut active = BTreeMap::new();
    let mut listed = Vec::new();
    for key in keys.iter().filter(|k| is_publishable(k, now)) {
        let alg = key.alg.as_str();
        let status = match key.state {
            SigningKeyState::Active => {
                active.insert(alg.to_string(), Value::String(key.kid.clone()));
                "ACTIVE"
            }
            _ => "PASSIVE",
        };
        let mut entry = json!({
            "providerId": Uuid::new_v5(&PROVIDER_NAMESPACE, key.kid.as_bytes()),
            "providerPriority": match key.state {
                SigningKeyState::Active => 100,
                _ => 0,
            },
            "kid": key.kid,
            "status": status,
            "type": key.public_jwk.kty,
            "algorithm": alg,
            "use": "SIG",
        });
        if let Some(der) = key.public_jwk.spki_der() {
            entry["publicKey"] = json!(STANDARD.encode(der));
        }
        if let Some(until) = key.retire_after {
            entry["validTo"] = json!(millis(until));
        }
        listed.push(entry);
    }
    Ok(Json(json!({ "active": active, "keys": listed })))
}
