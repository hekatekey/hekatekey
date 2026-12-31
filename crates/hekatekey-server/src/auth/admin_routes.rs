//! Session and user administration routes.
//!
//! **Your own sessions** (`/auth/sessions`): list every active session of the
//! signed-in user, end one, or end all but the current one.
//!
//! **An organization's members and sessions**
//! (`/admin/organizations/{org_id}/...`): owners and admins of the
//! organization their session is in, and platform operators in any
//! organization, list members (with suspension, account disable, MFA and
//! last-activity state) and sessions, and suspend, reactivate, sign out or
//! remove a member. Who may do what to whom is
//! `hekatekey_identity::admin`'s pure rules: an admin never acts on an owner,
//! nobody acts on themselves here, and the organization always keeps a
//! usable owner. A caller outside the organization gets a 404, exactly as
//! for an organization that does not exist.
//!
//! **Platform operators** (`/admin/users/{user_id}/...`,
//! `/admin/organizations/{org_id}/suspend|reactivate`): disable an account
//! everywhere, or suspend a whole organization. Who is an operator is a row
//! in `hekatekey_platform_admins`, written by `hekatekey init` and operator
//! tooling (`UserAdminStore::grant_platform_admin`), never by a route.
//!
//! **Sessions are never listed by id.** A session id is the bearer token in
//! the session cookie; every listing shows its one-way `session_ref`
//! instead, and every revoke takes that ref.
//!
//! Enforcement lives in two small hooks outside this file: `authenticate`
//! (auth/mod.rs) refuses a session or API key that [`access_blocked`]
//! reports, and `login` (auth/routes.rs) refuses a disabled account and
//! skips organizations the user is blocked in.

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::{
    authorize_admin_read, authorize_member_action, authorize_platform_action, effective_admin_role,
    find_by_ref, session_ref, MemberAction, MemberQuery, MemberRecord, PlatformAction,
    MAX_MEMBER_PAGE,
};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::rules;
use hekatekey_identity::security_event::InitiatingEntity;
use hekatekey_identity::session::Session;
use hekatekey_identity::storage::AdminStorage;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use super::federated::require_direct_sign_in;
use super::login_hardening::{record_action, ClientContext};
use super::{clear_session_cookie, CurrentUser, HekatekeyState};
use crate::{internal_error, ApiError, ErrorResponse};

const DEFAULT_MEMBER_PAGE: u32 = 50;

// ── wire types ───────────────────────────────────────────────────────────

/// One active session. `sessionRef` identifies it for revocation; the
/// session's token is never returned.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub session_ref: Uuid,
    pub user_id: Uuid,
    pub organization_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    /// Whether this is the session making the request.
    pub current: bool,
}

/// How many sessions an operation ended.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RevokedSessions {
    pub revoked: u64,
}

/// A member as the admin console shows them.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdminMemberView {
    pub user_id: Uuid,
    /// `null` for an account without one.
    pub email: Option<String>,
    /// The member's user name in this organization; the email if they have
    /// no other.
    pub user_name: Option<String>,
    pub display_name: Option<String>,
    pub role: String,
    /// `pending` or `active` (the invitation lifecycle).
    pub status: String,
    /// Suspended in this organization by an owner or admin.
    pub suspended_at: Option<DateTime<Utc>>,
    /// The account was disabled by a platform operator.
    pub disabled_at: Option<DateTime<Utc>>,
    /// Whether the member has confirmed TOTP multi-factor authentication.
    pub mfa_enabled: bool,
    pub joined_at: Option<DateTime<Utc>>,
    /// When they last started a session in this organization.
    pub last_sign_in_at: Option<DateTime<Utc>>,
    /// When one of their sessions in this organization was last used.
    pub last_seen_at: Option<DateTime<Utc>>,
}

/// A page of the member directory.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdminMemberPage {
    pub members: Vec<AdminMemberView>,
    /// Matching members across all pages.
    pub total: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListMembersQuery {
    search: Option<String>,
    status: Option<String>,
    suspended: Option<bool>,
    limit: Option<u32>,
    offset: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListSessionsQuery {
    user_id: Option<Uuid>,
}

// ── helpers ──────────────────────────────────────────────────────────────

fn admin_store(auth: &HekatekeyState) -> &dyn AdminStorage {
    auth.storage.admin.as_ref()
}

/// The answer to a change an organization rule refused, if one did.
pub(super) fn refused_by_rule(e: &Error) -> Option<ApiError> {
    let violation = rules::OrgRuleViolation::of(e)?;
    let status = match violation {
        rules::OrgRuleViolation::OnlyOwnerCanTransferOwnership => StatusCode::FORBIDDEN,
        _ => StatusCode::BAD_REQUEST,
    };
    Some(ApiError::new(status, violation.to_string()))
}

/// A `Error` as a response: 400/403/404 keep their message, the
/// rest is a logged 500.
fn platform(context: &str, e: Error) -> ApiError {
    if let Some(refused) = refused_by_rule(&e) {
        return refused;
    }
    match e.status_code() {
        400 => ApiError::new(StatusCode::BAD_REQUEST, e.to_string()),
        403 => ApiError::new(StatusCode::FORBIDDEN, e.to_string()),
        404 => ApiError::new(StatusCode::NOT_FOUND, e.to_string()),
        _ => internal_error(context, e),
    }
}

fn not_found(what: &str) -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, format!("no such {what}"))
}

/// Whether `user_id` (or, for an API key, `None`) is blocked from acting
/// in `org_id`: account disabled, membership suspended or organization
/// suspended. The single gate `authenticate` and `login` call.
pub(crate) async fn access_blocked(
    auth: &HekatekeyState,
    user_id: Option<Uuid>,
    org_id: Uuid,
) -> Result<bool, ApiError> {
    admin_store(auth)
        .access_state(user_id, org_id)
        .await
        .map(|state| state.is_blocked())
        .map_err(|e| internal_error("checking account access", e))
}

/// Whether `session` may not act: its member is blocked in its organization
/// ([`access_blocked`]), or the organization refuses sessions that old.
pub(crate) async fn session_blocked(
    auth: &HekatekeyState,
    session: &Session,
) -> Result<bool, ApiError> {
    admin_store(auth)
        .access_state(Some(session.user_id), session.org_id)
        .await
        .map(|state| state.is_blocked() || state.is_stale(session.created_at))
        .map_err(|e| internal_error("checking account access", e))
}

/// Whether a platform operator disabled `user_id`'s account.
pub(crate) async fn user_disabled(auth: &HekatekeyState, user_id: Uuid) -> Result<bool, ApiError> {
    let record = admin_store(auth)
        .access_state(Some(user_id), Uuid::nil())
        .await
        .map_err(|e| internal_error("checking account access", e))?;
    Ok(record.user_disabled_at.is_some())
}

/// Refuses a login for an account a platform operator disabled. Called only
/// after the password verified, so it tells nothing to someone guessing.
pub(crate) async fn refuse_disabled_account(
    auth: &HekatekeyState,
    user_id: Uuid,
) -> Result<(), ApiError> {
    let record = admin_store(auth)
        .access_state(Some(user_id), Uuid::nil())
        .await
        .map_err(|e| internal_error("checking account access", e))?;
    if record.user_disabled_at.is_some() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this account has been disabled".to_string(),
        ));
    }
    Ok(())
}

fn session_view(session: &Session, current_session: Uuid) -> SessionView {
    SessionView {
        session_ref: session_ref(session.session_id),
        user_id: session.user_id,
        organization_id: session.org_id,
        created_at: session.created_at,
        last_seen_at: session.last_seen_at,
        expires_at: session.expires_at,
        ip_address: session.ip_address.clone(),
        user_agent: session.user_agent.clone(),
        current: session.session_id == current_session,
    }
}

/// The caller's role for administering `org_id` (see
/// `effective_admin_role`), and whether they are a platform operator.
async fn actor_role(
    auth: &HekatekeyState,
    user: &CurrentUser,
    org_id: Uuid,
) -> Result<(Option<Role>, bool), ApiError> {
    let operator = crate::auth::federated::is_operator(auth, user.user_id, user.session_id).await?;
    Ok((
        effective_admin_role(operator, user.org_id, user.role, org_id),
        operator,
    ))
}

/// The target member, or a 404 that reads the same whether they are in
/// another organization or nowhere.
async fn target_member(
    auth: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<MemberRecord, ApiError> {
    admin_store(auth)
        .get_member_record(org_id, user_id)
        .await
        .map_err(|e| match e.status_code() {
            404 => not_found("member"),
            _ => internal_error("loading a member", e),
        })
}

/// Authorizes `action` by the caller on `target_user` in `org_id` and
/// returns the target's record.
async fn authorize_on_member(
    auth: &HekatekeyState,
    user: &CurrentUser,
    org_id: Uuid,
    target_user: Uuid,
    action: MemberAction,
) -> Result<MemberRecord, ApiError> {
    let (role, operator) = actor_role(auth, user, org_id).await?;
    // Read access first, so a non-manager or outsider learns nothing about
    // whether `target_user` exists.
    authorize_admin_read(role).map_err(|denied| platform("authorizing", denied.into()))?;
    let target = target_member(auth, org_id, target_user).await?;
    authorize_member_action(
        role,
        target_user == user.user_id,
        target.membership.role,
        action,
    )
    .map_err(|denied| platform("authorizing", denied.into()))?;
    if !operator && target.membership.role == Role::Owner {
        require_direct_sign_in(auth, user).await?;
    }
    Ok(target)
}

/// End `user_id`'s access to `org_id`: their sessions there, then their
/// refresh-token families, offline ones included. Sessions first, so that
/// none starts another family. Both stay revoked if they are a member again
/// later. Returns how many sessions ended; other organizations of the
/// account are not touched.
pub(crate) async fn sign_out_in_org(
    auth: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    reason: FamilyRevocationReason,
) -> Result<u64, Error> {
    let revoked = admin_store(auth)
        .revoke_sessions_for_user_in_org(org_id, user_id)
        .await?;
    auth.tokens
        .refresh
        .revoke_families_in_org(org_id, Some(user_id), reason)
        .await?;
    Ok(revoked)
}

/// [`sign_out_in_org`] for everyone in `org_id`.
pub(crate) async fn sign_out_organization(
    auth: &HekatekeyState,
    org_id: Uuid,
) -> Result<u64, Error> {
    let revoked = admin_store(auth)
        .revoke_all_sessions_for_org(org_id)
        .await?;
    auth.tokens
        .refresh
        .revoke_families_in_org(org_id, None, FamilyRevocationReason::Revoked)
        .await?;
    Ok(revoked)
}

fn parse_status(raw: Option<&str>) -> Result<Option<MemberStatus>, ApiError> {
    match raw.map(|raw| raw.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => Ok(None),
        Some("pending") => Ok(Some(MemberStatus::Pending)),
        Some("active") => Ok(Some(MemberStatus::Active)),
        Some(other) => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("unknown status {other:?}: use pending or active"),
        )),
    }
}

// ── your own sessions ────────────────────────────────────────────────────

/// The sessions the signed-in user may see and end: all of theirs, or, in a
/// federated session, those of its organization.
async fn own_sessions(
    state: &HekatekeyState,
    user: &CurrentUser,
) -> Result<Vec<Session>, ApiError> {
    let mut sessions = state
        .sessions
        .list_active_sessions_for_user(user.user_id)
        .await
        .map_err(|e| internal_error("listing sessions", e))?;
    if crate::auth::federated::is_restricted_session(state, user.session_id).await? {
        sessions.retain(|session| session.org_id == user.org_id);
    }
    super::active_sessions(state, sessions).await
}

/// The signed-in user's active sessions, newest first: in every
/// organization, or only the current one after a federated sign-in.
#[utoipa::path(
    get,
    path = "/auth/sessions",
    tag = "auth",
    responses(
        (status = 200, description = "Active sessions", body = [SessionView]),
        (status = 401, description = "Not signed in", body = ErrorResponse),
    )
)]
pub async fn list_my_sessions(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<SessionView>>, ApiError> {
    let sessions = own_sessions(&state, &user).await?;
    Ok(Json(
        sessions
            .iter()
            .map(|session| session_view(session, user.session_id))
            .collect(),
    ))
}

/// End one of the signed-in user's sessions. Ending the current one signs
/// out (and clears the cookie).
#[utoipa::path(
    delete,
    path = "/auth/sessions/{session_ref}",
    tag = "auth",
    params(("session_ref" = Uuid, Path, description = "The session's sessionRef")),
    responses(
        (status = 204, description = "Ended"),
        (status = 404, description = "No active session of yours with this ref", body = ErrorResponse),
    )
)]
pub async fn revoke_my_session(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(wanted): Path<Uuid>,
) -> Result<Response, ApiError> {
    let auth = &state;
    let sessions = own_sessions(&state, &user).await?;
    let session = find_by_ref(&sessions, wanted).ok_or_else(|| not_found("session"))?;
    if session.session_id != user.session_id
        && crate::auth::federated::is_impersonated_session(auth, user.session_id).await?
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "an impersonated session cannot revoke other sessions",
        ));
    }
    auth.sessions
        .revoke_session(session.session_id)
        .await
        .map_err(|e| platform("revoking a session", e))?;
    crate::ssf::events::session_row_revoked(
        auth,
        session,
        InitiatingEntity::User,
        "Signed out by the user",
    )
    .await;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::SessionRevoked,
        Some(session.org_id),
        Some(user.user_id),
        json!({ "reference": wanted }),
    )
    .await;
    let mut response = StatusCode::NO_CONTENT.into_response();
    if session.session_id == user.session_id {
        response.headers_mut().append(
            header::SET_COOKIE,
            clear_session_cookie(&auth.global_settings().await?.auth),
        );
    }
    Ok(response)
}

/// End every session of the signed-in user except the current one.
#[utoipa::path(
    post,
    path = "/auth/sessions/revoke-others",
    tag = "auth",
    responses(
        (status = 200, description = "Other sessions ended", body = RevokedSessions),
        (status = 401, description = "Not signed in", body = ErrorResponse),
    )
)]
pub async fn revoke_other_sessions(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
) -> Result<Json<RevokedSessions>, ApiError> {
    let auth = &state;
    if crate::auth::federated::is_impersonated_session(auth, user.session_id).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "an impersonated session cannot revoke other sessions",
        ));
    }
    let federated = crate::auth::federated::is_restricted_session(auth, user.session_id).await?;
    let only = federated.then_some(user.org_id);
    let ended = auth.sessions.end_sign_ins(user.user_id, only).await;
    ended.map_err(|e| internal_error("ending sign-ins in progress", e))?;
    // Listed only now: a sign-in finished before that is among them.
    let sessions = own_sessions(&state, &user).await?;
    let mut revoked = 0;
    for session in sessions
        .iter()
        .filter(|session| session.session_id != user.session_id)
    {
        match auth.sessions.revoke_session(session.session_id).await {
            Ok(()) => {
                revoked += 1;
                crate::ssf::events::session_row_revoked(
                    auth,
                    session,
                    InitiatingEntity::User,
                    "Signed out by the user",
                )
                .await;
            }
            Err(e) if e.status_code() == 404 => {}
            Err(e) => return Err(internal_error("revoking sessions", e)),
        }
    }
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::SessionRevoked,
        Some(user.org_id),
        Some(user.user_id),
        json!({ "count": revoked }),
    )
    .await;
    Ok(Json(RevokedSessions { revoked }))
}

// ── an organization's members ────────────────────────────────────────────

/// The organization's members with their administrative state. Owners and
/// admins of the organization, or platform operators.
#[utoipa::path(
    get,
    path = "/admin/organizations/{org_id}/users",
    tag = "admin",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("search" = Option<String>, Query, description = "Substring of the email or display name, case-insensitive"),
        ("status" = Option<String>, Query, description = "`pending` or `active`"),
        ("suspended" = Option<bool>, Query, description = "Only suspended (`true`) or unsuspended (`false`) members"),
        ("limit" = Option<u32>, Query, description = "Page size (default 50, at most 200)"),
        ("offset" = Option<u32>, Query, description = "Members to skip"),
    ),
    responses(
        (status = 200, description = "A page of members, oldest membership first", body = AdminMemberPage),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn list_org_users(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
    Query(query): Query<ListMembersQuery>,
) -> Result<Json<AdminMemberPage>, ApiError> {
    let auth = &state;
    let (role, _) = actor_role(auth, &user, org_id).await?;
    authorize_admin_read(role).map_err(|denied| platform("authorizing", denied.into()))?;
    let filter = MemberQuery {
        search: query.search,
        status: parse_status(query.status.as_deref())?,
        suspended: query.suspended,
        limit: query
            .limit
            .unwrap_or(DEFAULT_MEMBER_PAGE)
            .clamp(1, MAX_MEMBER_PAGE),
        offset: query.offset.unwrap_or(0),
    };
    let (records, total) = admin_store(auth)
        .list_member_records(org_id, &filter)
        .await
        .map_err(|e| internal_error("listing members", e))?;
    let mfa = &auth.storage.mfa;
    let mut members = Vec::with_capacity(records.len());
    for record in records {
        let mfa_enabled = mfa
            .is_totp_enabled(record.user.user_id)
            .await
            .map_err(|e| internal_error("reading MFA enrollment", e))?;
        members.push(AdminMemberView {
            user_id: record.user.user_id,
            email: record.user.email,
            user_name: record.user_name,
            display_name: record.user.display_name,
            role: record.membership.role.as_str().to_string(),
            status: record.membership.status.as_str().to_string(),
            suspended_at: record.suspended_at,
            disabled_at: record.disabled_at,
            mfa_enabled,
            joined_at: record.membership.joined_at,
            last_sign_in_at: record.last_sign_in_at,
            last_seen_at: record.last_seen_at,
        });
    }
    Ok(Json(AdminMemberPage { members, total }))
}

/// Suspend a member: they can no longer act in this organization, and
/// their sessions in it end. Their other organizations are unaffected.
#[utoipa::path(
    post,
    path = "/admin/organizations/{org_id}/users/{user_id}/suspend",
    tag = "admin",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("user_id" = Uuid, Path, description = "The member"),
    ),
    responses(
        (status = 200, description = "Suspended; sessions ended", body = RevokedSessions),
        (status = 400, description = "Would leave the organization without a usable owner", body = ErrorResponse),
        (status = 403, description = "Not allowed to act on this member", body = ErrorResponse),
        (status = 404, description = "No such organization or member", body = ErrorResponse),
    )
)]
pub async fn suspend_member(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((org_id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<RevokedSessions>, ApiError> {
    let auth = &state;
    authorize_on_member(auth, &user, org_id, user_id, MemberAction::Suspend).await?;
    admin_store(auth)
        .set_member_suspended(org_id, user_id, true)
        .await
        .map_err(|e| platform("suspending a member", e))?;
    let revoked = sign_out_in_org(
        auth,
        org_id,
        user_id,
        FamilyRevocationReason::MembershipEnded,
    )
    .await
    .map_err(|e| internal_error("signing a member out", e))?;
    crate::ssf::events::account_disabled(
        auth,
        user_id,
        crate::ssf::events::Audience::Organization(org_id),
        "Suspended in the organization",
    )
    .await;
    crate::ssf::events::sessions_revoked(
        auth,
        user_id,
        crate::ssf::events::Audience::Organization(org_id),
        InitiatingEntity::Admin,
        "Suspended in the organization",
    )
    .await;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::MemberSuspended,
        Some(org_id),
        Some(user_id),
        json!({}),
    )
    .await;
    tracing::info!(%org_id, target = %user_id, actor = %user.user_id, revoked, "member suspended");
    Ok(Json(RevokedSessions { revoked }))
}

/// Lift a member's suspension.
#[utoipa::path(
    post,
    path = "/admin/organizations/{org_id}/users/{user_id}/reactivate",
    tag = "admin",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("user_id" = Uuid, Path, description = "The member"),
    ),
    responses(
        (status = 204, description = "Reactivated"),
        (status = 403, description = "Not allowed to act on this member", body = ErrorResponse),
        (status = 404, description = "No such organization or member", body = ErrorResponse),
    )
)]
pub async fn reactivate_member(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((org_id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let auth = &state;
    authorize_on_member(auth, &user, org_id, user_id, MemberAction::Reactivate).await?;
    admin_store(auth)
        .set_member_suspended(org_id, user_id, false)
        .await
        .map_err(|e| platform("reactivating a member", e))?;
    crate::ssf::events::account_enabled(
        auth,
        user_id,
        crate::ssf::events::Audience::Organization(org_id),
        "Reactivated in the organization",
    )
    .await;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::MemberReactivated,
        Some(org_id),
        Some(user_id),
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// End every session and refresh token a member has in this organization,
/// offline access included.
#[utoipa::path(
    post,
    path = "/admin/organizations/{org_id}/users/{user_id}/sign-out",
    tag = "admin",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("user_id" = Uuid, Path, description = "The member"),
    ),
    responses(
        (status = 200, description = "Sessions ended", body = RevokedSessions),
        (status = 403, description = "Not allowed to act on this member", body = ErrorResponse),
        (status = 404, description = "No such organization or member", body = ErrorResponse),
    )
)]
pub async fn sign_out_member(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((org_id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<RevokedSessions>, ApiError> {
    let auth = &state;
    authorize_on_member(auth, &user, org_id, user_id, MemberAction::SignOut).await?;
    let revoked = sign_out_in_org(auth, org_id, user_id, FamilyRevocationReason::Revoked)
        .await
        .map_err(|e| internal_error("signing a member out", e))?;
    crate::ssf::events::sessions_revoked(
        auth,
        user_id,
        crate::ssf::events::Audience::Organization(org_id),
        InitiatingEntity::Admin,
        "Signed out by an administrator",
    )
    .await;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::MemberSignedOut,
        Some(org_id),
        Some(user_id),
        json!({}),
    )
    .await;
    Ok(Json(RevokedSessions { revoked }))
}

/// Remove a member from the organization and end their sessions in it.
#[utoipa::path(
    delete,
    path = "/admin/organizations/{org_id}/users/{user_id}",
    tag = "admin",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("user_id" = Uuid, Path, description = "The member"),
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 400, description = "The last owner cannot be removed", body = ErrorResponse),
        (status = 403, description = "Not allowed to act on this member", body = ErrorResponse),
        (status = 404, description = "No such organization or member", body = ErrorResponse),
    )
)]
pub async fn remove_org_member(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((org_id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let auth = &state;
    authorize_on_member(auth, &user, org_id, user_id, MemberAction::Remove).await?;
    let leaving = crate::ssf::events::LeavingMember::read(auth, user_id, org_id).await;
    auth.orgs
        .remove_member(org_id, user_id)
        .await
        .map_err(|e| platform("removing a member", e))?;
    sign_out_in_org(
        auth,
        org_id,
        user_id,
        FamilyRevocationReason::MembershipEnded,
    )
    .await
    .map_err(|e| internal_error("signing a member out", e))?;
    leaving
        .removed(
            auth,
            InitiatingEntity::Admin,
            "Removed from the organization",
        )
        .await;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::MemberRemoved,
        Some(org_id),
        Some(user_id),
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ── an organization's sessions ───────────────────────────────────────────

/// Active sessions in the organization, newest first, optionally only one
/// member's.
#[utoipa::path(
    get,
    path = "/admin/organizations/{org_id}/sessions",
    tag = "admin",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("userId" = Option<Uuid>, Query, description = "Only this member's sessions"),
    ),
    responses(
        (status = 200, description = "Active sessions", body = [SessionView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn list_org_sessions(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
    Query(query): Query<ListSessionsQuery>,
) -> Result<Json<Vec<SessionView>>, ApiError> {
    let auth = &state;
    let (role, _) = actor_role(auth, &user, org_id).await?;
    authorize_admin_read(role).map_err(|denied| platform("authorizing", denied.into()))?;
    let sessions = admin_store(auth)
        .list_active_sessions_for_org(org_id, query.user_id)
        .await
        .map_err(|e| internal_error("listing sessions", e))?;
    let sessions = super::active_sessions(auth, sessions).await?;
    Ok(Json(
        sessions
            .iter()
            .map(|session| session_view(session, user.session_id))
            .collect(),
    ))
}

/// End one session in the organization.
#[utoipa::path(
    delete,
    path = "/admin/organizations/{org_id}/sessions/{session_ref}",
    tag = "admin",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("session_ref" = Uuid, Path, description = "The session's sessionRef"),
    ),
    responses(
        (status = 204, description = "Ended"),
        (status = 403, description = "Not allowed to act on this session's member", body = ErrorResponse),
        (status = 404, description = "No such organization or active session", body = ErrorResponse),
    )
)]
pub async fn revoke_org_session(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((org_id, wanted)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let auth = &state;
    let (role, operator) = actor_role(auth, &user, org_id).await?;
    authorize_admin_read(role).map_err(|denied| platform("authorizing", denied.into()))?;
    let sessions = admin_store(auth)
        .list_active_sessions_for_org(org_id, None)
        .await
        .map_err(|e| internal_error("listing sessions", e))?;
    let session = find_by_ref(&sessions, wanted).ok_or_else(|| not_found("session"))?;
    // A session of someone no longer a member is harmless (authentication
    // re-checks membership), so it can be ended at the lowest protection.
    // Any other failure to read the member leaves the session as it is.
    let target_role = match admin_store(auth)
        .get_member_record(org_id, session.user_id)
        .await
    {
        Ok(record) => record.membership.role,
        Err(e) if e.is_not_found() => Role::Viewer,
        Err(e) => return Err(internal_error("loading a member", e)),
    };
    authorize_member_action(
        role,
        session.user_id == user.user_id,
        target_role,
        MemberAction::RevokeSession,
    )
    .map_err(|denied| platform("authorizing", denied.into()))?;
    if !operator && target_role == Role::Owner {
        require_direct_sign_in(auth, &user).await?;
    }
    auth.sessions
        .revoke_session(session.session_id)
        .await
        .map_err(|e| platform("revoking a session", e))?;
    crate::ssf::events::session_row_revoked(
        auth,
        session,
        InitiatingEntity::Admin,
        "Signed out by an administrator",
    )
    .await;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::SessionRevoked,
        Some(org_id),
        Some(session.user_id),
        json!({ "reference": wanted }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ── platform operators ───────────────────────────────────────────────────

async fn require_operator(
    auth: &HekatekeyState,
    user: &CurrentUser,
    target_user: Option<Uuid>,
    action: PlatformAction,
) -> Result<(), ApiError> {
    let operator = crate::auth::federated::is_operator(auth, user.user_id, user.session_id).await?;
    authorize_platform_action(operator, target_user == Some(user.user_id), action)
        .map_err(|denied| platform("authorizing", denied.into()))
}

/// Disable an account everywhere and end all its sessions. Platform
/// operators only.
#[utoipa::path(
    post,
    path = "/admin/users/{user_id}/disable",
    tag = "admin",
    params(("user_id" = Uuid, Path, description = "The account")),
    responses(
        (status = 200, description = "Disabled; sessions ended", body = RevokedSessions),
        (status = 403, description = "Not a platform operator, or your own account", body = ErrorResponse),
        (status = 404, description = "No such account", body = ErrorResponse),
    )
)]
pub async fn disable_user(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(user_id): Path<Uuid>,
) -> Result<Json<RevokedSessions>, ApiError> {
    let auth = &state;
    require_operator(auth, &user, Some(user_id), PlatformAction::DisableUser).await?;
    admin_store(auth)
        .set_user_disabled(user_id, true)
        .await
        .map_err(|e| platform("disabling an account", e))?;
    auth.tokens
        .refresh
        .revoke_families_for_user(user_id, None)
        .await
        .map_err(|e| internal_error("revoking refresh tokens", e))?;
    let revoked = auth
        .sessions
        .revoke_all_sessions_for_user(user_id)
        .await
        .map_err(|e| internal_error("revoking sessions", e))?;
    crate::ssf::events::account_disabled(
        auth,
        user_id,
        crate::ssf::events::Audience::AllOrganizations,
        "The account was disabled by a platform operator",
    )
    .await;
    crate::ssf::events::sessions_revoked(
        auth,
        user_id,
        crate::ssf::events::Audience::AllOrganizations,
        InitiatingEntity::Admin,
        "The account was disabled by a platform operator",
    )
    .await;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::UserDisabled,
        None,
        Some(user_id),
        json!({}),
    )
    .await;
    tracing::warn!(target = %user_id, actor = %user.user_id, revoked, "account disabled");
    Ok(Json(RevokedSessions { revoked }))
}

/// Re-enable a disabled account. Platform operators only.
#[utoipa::path(
    post,
    path = "/admin/users/{user_id}/enable",
    tag = "admin",
    params(("user_id" = Uuid, Path, description = "The account")),
    responses(
        (status = 204, description = "Enabled"),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
        (status = 404, description = "No such account", body = ErrorResponse),
    )
)]
pub async fn enable_user(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let auth = &state;
    require_operator(auth, &user, Some(user_id), PlatformAction::EnableUser).await?;
    admin_store(auth)
        .set_user_disabled(user_id, false)
        .await
        .map_err(|e| platform("enabling an account", e))?;
    crate::ssf::events::account_enabled(
        auth,
        user_id,
        crate::ssf::events::Audience::AllOrganizations,
        "The account was re-enabled by a platform operator",
    )
    .await;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::UserEnabled,
        None,
        Some(user_id),
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Suspend an organization: none of its members or API keys can act in it,
/// and its sessions end. Platform operators only.
#[utoipa::path(
    post,
    path = "/admin/organizations/{org_id}/suspend",
    tag = "admin",
    params(("org_id" = Uuid, Path, description = "The organization")),
    responses(
        (status = 200, description = "Suspended; sessions ended", body = RevokedSessions),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn suspend_organization(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
) -> Result<Json<RevokedSessions>, ApiError> {
    let auth = &state;
    require_operator(auth, &user, None, PlatformAction::SuspendOrganization).await?;
    admin_store(auth)
        .set_organization_suspended(org_id, true)
        .await
        .map_err(|e| platform("suspending an organization", e))?;
    let revoked = sign_out_organization(auth, org_id)
        .await
        .map_err(|e| internal_error("signing an organization out", e))?;
    crate::ssf::events::organization_sessions_revoked(
        auth,
        org_id,
        "The organization was suspended by a platform operator",
    )
    .await;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::OrganizationSuspended,
        Some(org_id),
        None,
        json!({}),
    )
    .await;
    tracing::warn!(%org_id, actor = %user.user_id, revoked, "organization suspended");
    Ok(Json(RevokedSessions { revoked }))
}

/// Lift an organization's suspension. Platform operators only.
#[utoipa::path(
    post,
    path = "/admin/organizations/{org_id}/reactivate",
    tag = "admin",
    params(("org_id" = Uuid, Path, description = "The organization")),
    responses(
        (status = 204, description = "Reactivated"),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn reactivate_organization(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let auth = &state;
    require_operator(auth, &user, None, PlatformAction::ReactivateOrganization).await?;
    admin_store(auth)
        .set_organization_suspended(org_id, false)
        .await
        .map_err(|e| platform("reactivating an organization", e))?;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::OrganizationReactivated,
        Some(org_id),
        None,
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_parse_strictly() {
        assert_eq!(parse_status(None).unwrap(), None);
        assert_eq!(
            parse_status(Some(" Active ")).unwrap(),
            Some(MemberStatus::Active)
        );
        assert!(parse_status(Some("suspended")).is_err());
    }

    #[test]
    fn a_session_view_never_carries_the_session_token() {
        let now = Utc::now();
        let session = Session {
            session_id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            created_at: now,
            last_seen_at: now,
            expires_at: now,
            revoked_at: None,
            ip_address: None,
            user_agent: None,
            idle_expires_at: None,
            remember_me: false,
            proved_at: now,
            notes: Default::default(),
        };
        let view = session_view(&session, session.session_id);
        assert!(view.current);
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains(&session.session_id.to_string()));
        assert!(json.contains(&session_ref(session.session_id).to_string()));
    }
}
