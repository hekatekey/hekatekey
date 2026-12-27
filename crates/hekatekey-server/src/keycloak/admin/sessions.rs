//! A realm's sessions: whose they are and the clients they signed in to,
//! `DELETE /sessions/{session}`, `POST /logout-all` and
//! `POST /push-revocation` (Keycloak `RealmAdminResource.java:699-820`,
//! `ClientResource.java:570-670`, `UserResource.java:460-500`).
//!
//! An offline session is the offline access given in one session, whether or
//! not that session still runs. SAML clients have no sessions here.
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
//! `logout-all` ends every session and refresh token of the realm (owners
//! included) and sets `notBefore`, so only an organization owner or a platform
//! operator may invoke it.

use std::collections::{BTreeMap, HashMap};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{SubsecRound, Utc};
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::keycloak_storage::{
    ClientRefreshPolicy, KeycloakSession, RoleHolder, SessionPage, SessionQuery,
};
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::security_event::InitiatingEntity;
use hekatekey_identity::session::Session;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::{any_client_by_uuid, org_clients, ClientIds};
use super::service_accounts::{account, Account};
use super::{db, millis, Admin, KcError, KcResult, Realm};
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

// ── reading ──────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum Kind {
    Online,
    Offline,
}

/// Every session of the realm, now.
fn all(realm: &Realm) -> SessionQuery<'static> {
    SessionQuery {
        org_id: realm.org_id,
        user_id: None,
        reference: None,
        client_id: None,
        now: Utc::now(),
    }
}

/// What is in force for the offline access of each client `query` may find.
async fn offline_policies(
    state: &HekatekeyState,
    realm: &Realm,
    query: &SessionQuery<'_>,
) -> KcResult<Vec<ClientRefreshPolicy>> {
    let clients = state.keycloak().offline_clients(query).await?;
    let settings = state.org_settings(realm.org_id).await?;
    let sessions = &settings.tokens.sessions;
    Ok(clients
        .into_iter()
        .map(|(client_id, own)| ClientRefreshPolicy {
            policy: sessions.refresh(true, false, &own),
            client_id,
        })
        .collect())
}

async fn sessions(
    state: &HekatekeyState,
    realm: &Realm,
    query: &SessionQuery<'_>,
    kind: Kind,
    page: SessionPage,
) -> KcResult<Vec<KeycloakSession>> {
    let store = state.keycloak();
    let found = match kind {
        Kind::Online => {
            let settings = state.org_settings(realm.org_id).await?;
            let rule = settings.tokens.sessions.rule();
            store.online_sessions(query, &rule, page).await
        }
        Kind::Offline => {
            // A session is shown with every client it has.
            let of_any_client = SessionQuery {
                client_id: None,
                ..*query
            };
            let policies = offline_policies(state, realm, &of_any_client).await?;
            if policies.is_empty() {
                return Ok(Vec::new());
            }
            store.offline_sessions(query, &policies, page).await
        }
    };
    found.map_err(db("reading sessions"))
}

/// How many sessions each client has, by Hekatekey id.
async fn counts(
    state: &HekatekeyState,
    realm: &Realm,
    query: &SessionQuery<'_>,
    kind: Kind,
) -> KcResult<HashMap<String, u64>> {
    let store = state.keycloak();
    let found = match kind {
        Kind::Online => {
            let settings = state.org_settings(realm.org_id).await?;
            let rule = settings.tokens.sessions.rule();
            store.online_session_counts(query, &rule).await
        }
        Kind::Offline => {
            let policies = offline_policies(state, realm, query).await?;
            if policies.is_empty() {
                return Ok(HashMap::new());
            }
            store.offline_session_counts(query, &policies).await
        }
    };
    found.map_err(db("counting sessions"))
}

/// The realm's own clients, by Hekatekey id: representation id and `clientId`.
async fn realm_clients(
    state: &HekatekeyState,
    realm: &Realm,
) -> KcResult<BTreeMap<String, (Uuid, String)>> {
    let ids = ClientIds::load(state, realm).await?;
    let clients = org_clients(state, realm).await?.into_iter();
    Ok(clients
        .map(|client| {
            let id = client_uuid(&client.client_id);
            let shown = (id, ids.of(&client.client_id).to_string());
            (client.client_id, shown)
        })
        .collect())
}

/// `sessions` as `UserSessionRepresentation`s
/// (`ModelToRepresentation.java:843`). A session's `id` is its reference,
/// never the session id itself (which is a bearer credential).
async fn representations(
    state: &HekatekeyState,
    realm: &Realm,
    sessions: Vec<KeycloakSession>,
) -> KcResult<Json<Value>> {
    if sessions.is_empty() {
        return Ok(Json(json!([])));
    }
    let clients = realm_clients(state, realm).await?;
    let shown = sessions.iter().map(|session| {
        let signed_in: Map<String, Value> = session
            .clients
            .iter()
            .filter_map(|id| clients.get(id))
            .map(|(id, client_id)| (id.to_string(), json!(client_id)))
            .collect();
        json!({
            "id": session_ref(session.session_id),
            "username": session.username,
            "userId": session.user_id,
            "ipAddress": session.ip_address,
            "start": millis(session.started_at),
            "lastAccess": millis(session.last_access_at),
            "rememberMe": session.remember_me,
            "clients": signed_in,
            "transientUser": false,
        })
    });
    Ok(Json(shown.collect()))
}

/// `GET /client-session-stats`: how many sessions each client has, for the
/// clients that have any and the caller may see.
pub(super) async fn client_stats(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    if !admin.sees_clients() {
        return Ok(Json(json!([])));
    }
    let query = all(&realm);
    let active = counts(&state, &realm, &query, Kind::Online).await?;
    let offline = counts(&state, &realm, &query, Kind::Offline).await?;
    let of = |counts: &HashMap<String, u64>, id: &str| counts.get(id).copied().unwrap_or(0);
    let clients = realm_clients(&state, &realm).await?;
    let stats = clients
        .into_iter()
        .map(|(id, shown)| (shown, of(&active, &id), of(&offline, &id)))
        .filter(|(_, active, offline)| active + offline > 0)
        // Keycloak's numbers are strings.
        .map(|((id, client_id), active, offline)| {
            json!({
                "id": id,
                "clientId": client_id,
                "active": active.to_string(),
                "offline": offline.to_string(),
            })
        });
    Ok(Json(stats.collect()))
}

/// Keycloak's `Constants.DEFAULT_MAX_RESULTS`.
const DEFAULT_MAX: u32 = 100;

/// The most sessions one answer lists.
const LARGEST_PAGE: u32 = 1000;

/// A user's sessions, which Keycloak gives without pages: the newest.
const OF_USER: SessionPage = SessionPage {
    first: 0,
    max: Some(LARGEST_PAGE),
};

#[derive(Deserialize)]
pub(super) struct PageQuery {
    first: Option<i64>,
    max: Option<i64>,
}

impl From<PageQuery> for SessionPage {
    /// A negative `max` asks for as many as there may be, as in Keycloak.
    fn from(query: PageQuery) -> Self {
        let first = query.first.unwrap_or(0).max(0);
        let max = query.max.map_or(DEFAULT_MAX, |max| {
            u32::try_from(max).map_or(LARGEST_PAGE, |max| max.min(LARGEST_PAGE))
        });
        SessionPage {
            first: u32::try_from(first).unwrap_or(u32::MAX),
            max: Some(max),
        }
    }
}

async fn count(
    state: &HekatekeyState,
    admin: &Admin,
    (realm, id): (String, String),
    kind: Kind,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(state, &realm).await?;
    let client = any_client_by_uuid(state, &realm, &id).await?;
    let query = SessionQuery {
        client_id: Some(&client.client_id),
        ..all(&realm)
    };
    let counts = counts(state, &realm, &query, kind).await?;
    let count = counts.get(&client.client_id).copied().unwrap_or(0);
    Ok(Json(json!({ "count": count })))
}

/// One page of a client's sessions; none for a caller who may not see users.
async fn list(
    state: &HekatekeyState,
    admin: &Admin,
    (realm, id): (String, String),
    page: PageQuery,
    kind: Kind,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(state, &realm).await?;
    let client = any_client_by_uuid(state, &realm, &id).await?;
    if !admin.sees_users() {
        return Ok(Json(json!([])));
    }
    let query = SessionQuery {
        client_id: Some(&client.client_id),
        ..all(&realm)
    };
    let sessions = sessions(state, &realm, &query, kind, page.into()).await?;
    representations(state, &realm, sessions).await
}

/// `GET /clients/{id}/session-count`.
pub(super) async fn client_count(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    count(&state, &admin, path, Kind::Online).await
}

/// `GET /clients/{id}/offline-session-count`.
pub(super) async fn client_offline_count(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    count(&state, &admin, path, Kind::Offline).await
}

/// `GET /clients/{id}/user-sessions`.
pub(super) async fn of_client(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String)>,
    Query(page): Query<PageQuery>,
) -> KcResult<Json<Value>> {
    list(&state, &admin, path, page, Kind::Online).await
}

/// `GET /clients/{id}/offline-sessions`.
pub(super) async fn offline_of_client(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String)>,
    Query(page): Query<PageQuery>,
) -> KcResult<Json<Value>> {
    list(&state, &admin, path, page, Kind::Offline).await
}

/// `GET /users/{id}/sessions`: the member's sessions in this organization.
pub(super) async fn of_user(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    // A service account's tokens have no session behind them.
    let Account::Member(user) = account(&state, realm.org_id, &id).await? else {
        return Ok(Json(json!([])));
    };
    let query = SessionQuery {
        user_id: Some(user.user_id),
        ..all(&realm)
    };
    let sessions = sessions(&state, &realm, &query, Kind::Online, OF_USER).await?;
    representations(&state, &realm, sessions).await
}

/// `GET /users/{id}/offline-sessions/{client}`: the member's offline
/// sessions with one client.
pub(super) async fn offline_of_user(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, client)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let user = account(&state, realm.org_id, &id).await?;
    let client = any_client_by_uuid(&state, &realm, &client).await?;
    let Account::Member(user) = user else {
        return Ok(Json(json!([])));
    };
    let query = SessionQuery {
        user_id: Some(user.user_id),
        client_id: Some(&client.client_id),
        ..all(&realm)
    };
    let sessions = sessions(&state, &realm, &query, Kind::Offline, OF_USER).await?;
    representations(&state, &realm, sessions).await
}

// ── ending ───────────────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
pub(super) struct DeleteQuery {
    #[serde(default, rename = "isOffline")]
    offline: bool,
}

/// `DELETE /sessions/{session}`: end one session of the realm and the
/// refresh tokens bound to it. Offline ones stay, as in Keycloak, which
/// deletes those, and only those, with `isOffline=true`
/// (`RealmAdminResource.java:749`).
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, session)): Path<(String, String)>,
    Query(query): Query<DeleteQuery>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    // Keycloak's message, typo included (`RealmAdminResource.java:760`).
    let not_found = || KcError::not_found("Sesssion not found");
    let wanted = Uuid::parse_str(&session).map_err(|_| not_found())?;
    let named = SessionQuery {
        reference: Some(wanted),
        ..all(&realm)
    };
    let kind = if query.offline {
        Kind::Offline
    } else {
        Kind::Online
    };
    let found = sessions(&state, &realm, &named, kind, SessionPage::default()).await?;
    let session = found.first().ok_or_else(not_found)?;
    let holder = RoleHolder::User(session.user_id);
    match admin.check_user(&state, &realm, holder).await {
        // Nobody is signed in with the session of someone who left.
        Err(e) if e.status() == StatusCode::NOT_FOUND => {}
        checked => checked?,
    }
    match kind {
        Kind::Offline => {
            let grants = &state.logout.store;
            if grants.revoke_offline_families(session.session_id).await? == 0 {
                return Err(not_found());
            }
        }
        Kind::Online => {
            let session = state.sessions.get_session(session.session_id).await?;
            end(&state, &session).await?;
        }
    }
    let user_id = session.user_id;
    tracing::info!(org_id = %realm.org_id, offline = query.offline, actor = %admin.principal.audit_id(), "keycloak admin: session ended");
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::SessionRevoked,
            Some(user_id),
            json!({ "reference": wanted, "offline": query.offline }),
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
    if !admin.operator && admin.acting_as != hekatekey_identity::role::Role::Owner {
        return Err(KcError::forbidden());
    }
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
