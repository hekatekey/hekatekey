//! A realm's sessions: `DELETE /sessions/{session}`, `POST /logout-all` and
//! `POST /push-revocation` (Keycloak `RealmAdminResource.java:699-770`).
//!
//! A session's id here is the `sessionRef` the user's `sessions` listing
//! shows, never the session token. Ending a session ends its refresh
//! tokens too and is a Shared Signals `session-revoked` event, as when an
//! administrator ends one through Hekatekey's own API. Hekatekey has no
//! client admin URLs to push a revocation policy to (back-channel logout
//! replaces them), so both `logout-all` and `push-revocation` answer an
//! empty `GlobalRequestResult`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use hekatekey_identity::admin::{find_by_ref, SessionAdminStore};
use hekatekey_identity::refresh::{FamilyRevocationReason, RefreshTokenStore};
use hekatekey_identity::security_event::InitiatingEntity;
use hekatekey_identity::session::{Session, SessionStore};
use hekatekey_postgres::keycloak_admin_store as store;
use hekatekey_postgres::PgAdminStore;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{Admin, KcError, KcResult, Realm};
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
    Ok(PgAdminStore::new(state.pool.clone())
        .list_active_sessions_for_org(realm.org_id, None)
        .await?)
}

/// `DELETE /sessions/{session}`: end one session of the realm.
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, session)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    // Keycloak's message, typo included (`RealmAdminResource.java:760`).
    let not_found = || KcError::not_found("Sesssion not found");
    let wanted = Uuid::parse_str(&session).map_err(|_| not_found())?;
    let sessions = active(&state, &realm).await?;
    let session = find_by_ref(&sessions, wanted).ok_or_else(not_found)?;
    end(&state, session).await?;
    tracing::info!(org_id = %realm.org_id, actor = %admin.principal.audit_id(), "keycloak admin: session ended");
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /logout-all`: end every session of the realm and set the realm's
/// `notBefore` to now, as `RealmAdminResource.logoutAll` does through
/// `ResourceAdminManager.logoutAll`.
pub(super) async fn logout_all(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    for session in active(&state, &realm).await? {
        end(&state, &session).await?;
    }
    let mut document = store::realm_document(&state.pool, realm.org_id).await?;
    document["notBefore"] = json!(chrono::Utc::now().timestamp());
    store::set_realm_document(&state.pool, realm.org_id, &document).await?;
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
