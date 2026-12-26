//! A realm's sessions: `DELETE /sessions/{session}`, `POST /logout-all` and
//! `POST /push-revocation` (Keycloak `RealmAdminResource.java:699-770`).
//!
//! A session's id here is the `sessionRef` the user's `sessions` listing
//! shows, never the session token. Ending a session ends its refresh
//! tokens too and is a Shared Signals `session-revoked` event, as when an
//! administrator ends one through Hekatekey's own API. `logout-all` ends
//! every session and refresh token, offline ones included, and sets the
//! realm's `notBefore`, which refuses the access tokens too. Hekatekey has no
//! client admin URLs to push a revocation policy to (back-channel logout
//! replaces them), so both `logout-all` and `push-revocation` answer an
//! empty `GlobalRequestResult`.
//!
//! As in Keycloak, `manage-users` is enough to end anyone's session, an
//! owner's included (`RealmAdminResource.java:731` and `:755`): it gives
//! nobody a right, and whoever is signed out signs in again.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::SubsecRound;
use hekatekey_identity::admin::find_by_ref;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::security_event::InitiatingEntity;
use hekatekey_identity::session::Session;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{Admin, KcError, KcResult, Realm};
use crate::auth::admin_routes::sign_out_organization;
use crate::HekatekeyState;

/// A `GlobalRequestResult` with no client contacted.
fn nothing_pushed() -> Json<Value> {
    Json(json!({ "successRequests": [], "failedRequests": [] }))
}

async fn end(state: &HekatekeyState, session: &Session) -> KcResult<()> {
    state
        .tokens
        .refresh
        .revoke_families_for_session(session.session_id, FamilyRevocationReason::SessionEnded)
        .await?;
    state.sessions.revoke_session(session.session_id).await?;
    crate::ssf::events::session_row_revoked(
        state,
        session,
        InitiatingEntity::Admin,
        "Signed out by an administrator",
    )
    .await;
    Ok(())
}

async fn active(state: &HekatekeyState, realm: &Realm) -> KcResult<Vec<Session>> {
    let sessions = state
        .storage
        .admin
        .list_active_sessions_for_org(realm.org_id, None)
        .await?;
    Ok(crate::auth::active_sessions(state, sessions).await?)
}

#[derive(Deserialize, Default)]
pub(super) struct DeleteQuery {
    #[serde(default, rename = "isOffline")]
    offline: bool,
}

/// `DELETE /sessions/{session}`: end one session of the realm and the
/// refresh tokens bound to it. Offline ones stay, as in Keycloak, which
/// deletes those only with `isOffline=true` (`RealmAdminResource.java:749`).
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, session)): Path<(String, String)>,
    Query(query): Query<DeleteQuery>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    if query.offline {
        return Err(KcError::not_implemented(
            "Hekatekey does not list offline sessions one by one: POST /users/{id}/logout and \
             POST /logout-all end offline access",
        ));
    }
    // Keycloak's message, typo included (`RealmAdminResource.java:760`).
    let not_found = || KcError::not_found("Sesssion not found");
    let wanted = Uuid::parse_str(&session).map_err(|_| not_found())?;
    let sessions = active(&state, &realm).await?;
    let session = find_by_ref(&sessions, wanted).ok_or_else(not_found)?;
    end(&state, session).await?;
    tracing::info!(org_id = %realm.org_id, actor = %admin.principal.audit_id(), "keycloak admin: session ended");
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::SessionRevoked,
            Some(session.user_id),
            json!({ "reference": wanted }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /logout-all`: end every session and refresh token of the realm,
/// offline ones included, and set the realm's `notBefore` to now, as
/// `RealmAdminResource.logoutAll` does through `ResourceAdminManager.logoutAll`.
pub(super) async fn logout_all(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    // Whole seconds, like the `iat` it is compared with.
    let now = chrono::Utc::now().trunc_subsecs(0);
    state
        .storage
        .admin
        .set_tokens_not_before(realm.org_id, Some(now))
        .await?;
    sign_out_organization(&state, realm.org_id).await?;
    crate::ssf::events::organization_sessions_revoked(
        &state,
        realm.org_id,
        "Signed out by an administrator",
    )
    .await;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::OrganizationSignedOut,
            None,
            json!({}),
        )
        .await;
    tracing::warn!(org_id = %realm.org_id, actor = %admin.principal.audit_id(), "keycloak admin: every session ended");
    Ok(nothing_pushed())
}

/// `POST /push-revocation`.
pub(super) async fn push_revocation(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    admin.realm(&state, &realm).await?;
    Ok(nothing_pushed())
}
