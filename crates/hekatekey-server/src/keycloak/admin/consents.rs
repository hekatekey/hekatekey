//! `/admin/realms/{realm}/users/{id}/consents` and
//! `/admin/realms/{realm}/users/{id}/consents/{client}`
//! (Keycloak `UserResource.java:703-805`).
//!
//! Lists the explicit OAuth consent grants and active offline-token grants a
//! user holds in the realm, and revokes both the stored consent and the
//! client's offline refresh-token families.

use std::collections::{BTreeMap, HashSet};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::keycloak_storage::{ClientRefreshPolicy, SessionPage, SessionQuery};
use serde_json::{json, Value};
use uuid::Uuid;

use super::clients::{org_clients, ClientIds};
use super::service_accounts::{account, account_to_change, Account};
use super::{db, millis, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

/// The clients of `realm` with active offline tokens for `user_id` right now,
/// evaluated against the realm's and each client's offline refresh policies.
async fn active_offline_clients(
    state: &HekatekeyState,
    realm: &Realm,
    user_id: Uuid,
    only_client: Option<&str>,
) -> KcResult<HashSet<String>> {
    let query = SessionQuery {
        org_id: realm.org_id,
        user_id: Some(user_id),
        reference: None,
        client_id: only_client,
        now: Utc::now(),
    };
    let candidates = state
        .keycloak()
        .offline_clients(&query)
        .await
        .map_err(db("reading offline clients"))?;
    if candidates.is_empty() {
        return Ok(HashSet::new());
    }
    let settings = state.org_settings(realm.org_id).await?;
    let sessions = &settings.tokens.sessions;
    let policies: Vec<ClientRefreshPolicy> = candidates
        .into_iter()
        .map(|(client_id, own)| ClientRefreshPolicy {
            policy: sessions.refresh(true, false, &own),
            client_id,
        })
        .collect();
    let counts = state
        .keycloak()
        .offline_session_counts(&query, &policies)
        .await
        .map_err(db("counting offline sessions"))?;
    Ok(counts
        .into_iter()
        .filter_map(|(client_id, count)| (count > 0).then_some(client_id))
        .collect())
}

fn offline_grant(client_id: Uuid) -> Value {
    json!({
        "client": client_id.to_string(),
        "key": "Offline Token",
    })
}

/// `GET /admin/realms/{realm}/users/{id}/consents`.
pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let Account::Member(member) = account(&state, realm.org_id, &id).await? else {
        return Ok(Json(json!([])));
    };
    // Keycloak checks `canViewClient` on every consent entry; a caller who
    // cannot view clients sees none.
    if !admin.sees_clients() {
        return Ok(Json(json!([])));
    }
    let user_id = member.user_id;
    let ids = ClientIds::load(&state, &realm).await?;
    let realm_clients: BTreeMap<String, (Uuid, String)> = org_clients(&state, &realm)
        .await?
        .into_iter()
        .map(|c| {
            let uuid = client_uuid(&c.client_id);
            let display = ids.of(&c.client_id).to_string();
            (c.client_id, (uuid, display))
        })
        .collect();

    let offline_clients = active_offline_clients(&state, &realm, user_id, None).await?;
    let consents = state
        .provider
        .authorization
        .list_consents(user_id)
        .await
        .map_err(db("listing user consents"))?;

    let mut seen_clients = HashSet::new();
    let mut rows = Vec::new();
    for consent in consents.into_iter().filter(|c| c.org_id == realm.org_id) {
        let Some((uuid, display)) = realm_clients.get(&consent.client_id) else {
            continue;
        };
        seen_clients.insert(consent.client_id.clone());
        let mut additional_grants = Vec::new();
        if offline_clients.contains(&consent.client_id) {
            additional_grants.push(offline_grant(*uuid));
        }
        rows.push(json!({
            "clientId": display,
            "grantedClientScopes": consent.scopes,
            "createdDate": millis(consent.granted_at),
            "lastUpdatedDate": millis(consent.updated_at),
            "additionalGrants": additional_grants,
        }));
    }

    let mut offline_only: Vec<(&String, &(Uuid, String))> = offline_clients
        .iter()
        .filter(|client_id| !seen_clients.contains(*client_id))
        .filter_map(|client_id| realm_clients.get(client_id).map(|info| (client_id, info)))
        .collect();
    offline_only.sort_by(|(_, (_, a)), (_, (_, b))| a.cmp(b));
    for (_, (uuid, display)) in offline_only {
        rows.push(json!({
            "clientId": display,
            "grantedClientScopes": [],
            "createdDate": Value::Null,
            "lastUpdatedDate": Value::Null,
            "additionalGrants": [offline_grant(*uuid)],
        }));
    }

    Ok(Json(Value::Array(rows)))
}

/// `DELETE /admin/realms/{realm}/users/{id}/consents/{client}`.
pub(super) async fn revoke(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, client)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let Account::Member(member) = account_to_change(&state, &admin, &realm, &id).await? else {
        return Err(KcError::not_found("Consent nor offline token not found"));
    };
    let user_id = member.user_id;

    let ids = ClientIds::load(&state, &realm).await?;
    let oauth_client = org_clients(&state, &realm)
        .await?
        .into_iter()
        .find(|c| ids.of(&c.client_id) == client)
        .ok_or_else(|| KcError::not_found("Client not found"))?;
    let client_id = oauth_client.client_id.clone();

    let had_consent = state
        .provider
        .authorization
        .get_consent(user_id, &client_id, realm.org_id)
        .await
        .map_err(db("reading user consent"))?
        .is_some();

    let had_offline = !active_offline_clients(&state, &realm, user_id, Some(&client_id))
        .await?
        .is_empty();

    if !had_consent && !had_offline {
        return Err(KcError::not_found("Consent nor offline token not found"));
    }

    if had_consent {
        state
            .provider
            .authorization
            .revoke_consent(user_id, &client_id, realm.org_id)
            .await
            .map_err(db("revoking user consent"))?;
    }

    let mut offline_revoked: u64 = 0;
    if had_offline {
        match state
            .keycloak()
            .revoke_client_offline_families(realm.org_id, user_id, &client_id)
            .await
            .map_err(db("revoking offline refresh tokens"))?
        {
            Some(count) => offline_revoked = count,
            None => {
                // Fallback for backends that do not implement per-client
                // offline revocation directly: revoke the offline sessions
                // carrying this client.
                let query = SessionQuery {
                    org_id: realm.org_id,
                    user_id: Some(user_id),
                    reference: None,
                    client_id: Some(&client_id),
                    now: Utc::now(),
                };
                let candidates = state
                    .keycloak()
                    .offline_clients(&query)
                    .await
                    .map_err(db("reading offline clients"))?;
                let settings = state.org_settings(realm.org_id).await?;
                let sessions_cfg = &settings.tokens.sessions;
                let policies: Vec<ClientRefreshPolicy> = candidates
                    .into_iter()
                    .map(|(cid, own)| ClientRefreshPolicy {
                        policy: sessions_cfg.refresh(true, false, &own),
                        client_id: cid,
                    })
                    .collect();
                if !policies.is_empty() {
                    let offline_sessions = state
                        .keycloak()
                        .offline_sessions(
                            &query,
                            &policies,
                            SessionPage {
                                first: 0,
                                max: Some(1000),
                            },
                        )
                        .await
                        .map_err(db("reading offline sessions"))?;
                    for session in offline_sessions {
                        offline_revoked += state
                            .logout
                            .store
                            .revoke_offline_families(session.session_id)
                            .await
                            .map_err(db("revoking offline refresh tokens"))?;
                    }
                }
            }
        }
    }

    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::TokenRevoked,
            Some(user_id),
            json!({
                "clientId": client_id,
                "keycloakClientId": client,
                "consentRevoked": had_consent,
                "offlineFamiliesRevoked": offline_revoked,
            }),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}
