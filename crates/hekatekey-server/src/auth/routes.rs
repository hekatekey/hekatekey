//! Account, organization, member, invitation and API key routes.
//!
//! Signing up creates a user, their password and a new organization they
//! own, then starts a session. Signing in starts a session in one of the
//! user's organizations; switching organization ends that session and
//! starts another (a session's organization never changes — see
//! `hekatekey-identity`'s session module). Organization management runs the
//! pure guards in `hekatekey_identity::rules` before every write, so the last
//! active owner can never be removed, demoted or leave.
//!
//! Roles: every member can read the organization and its member list;
//! owners and admins manage settings, members, invitations and API keys;
//! only owners change an owner's role, grant ownership or remove an owner.

use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::client::{ScopeCatalog, ScopeSet};
use hekatekey_identity::invitation::{
    generate_invitation_token, hash_invitation_token, invitation_state, validate_invitation_role,
    Invitation, InvitationState, DEFAULT_INVITATION_TTL_DAYS,
};
use hekatekey_identity::lockout::{Cleared, FailedFactor};
use hekatekey_identity::mfa_challenge::FirstFactor;
use hekatekey_identity::oidc::amr_for;
use hekatekey_identity::org_store::{usable_email, Membership};
use hekatekey_identity::password_policy::{
    hibp_k_anonymity_prefix_and_suffix, hibp_response_contains_suffix, PasswordPolicy,
    PasswordPolicyViolation,
};
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::required_actions::RequiredAction;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::rules;
use hekatekey_identity::security_event::{CredentialChangeType, CredentialType, InitiatingEntity};
use hekatekey_identity::session::{self, SessionToken};
use hekatekey_identity::session_lifetimes::SessionLifetimes;
use hekatekey_identity::storage::NewAccount;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::evidence::{self, Evidence, Held};
use super::login_hardening::{self, record_action, ClientContext};
use super::new_password::{self, Holder};
use super::required_actions;
use super::{
    clear_session_cookie, cookie_session_id, format_api_key, is_same_origin, session_cookie,
    CurrentUser, HekatekeyState, Principal, SignupPolicy,
};
use crate::outbound::Outbound;
use crate::{internal_error, ApiError, ErrorResponse};

const MAX_NAME_LEN: usize = 120;
const HIBP_RANGE_BASE_URL: &str = "https://api.pwnedpasswords.com/range";
const HIBP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

// ── wire types ───────────────────────────────────────────────────────────

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserView {
    pub user_id: Uuid,
    /// `null` for an account without one.
    pub email: Option<String>,
    /// The user's name in the current organization, when it is not the
    /// email.
    pub user_name: Option<String>,
    pub display_name: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationView {
    pub organization_id: Uuid,
    pub name: String,
    pub timezone: String,
    /// The signed-in user's role in this organization.
    pub role: String,
}

/// The signed-in user, the organization this session acts in, and every
/// organization they can switch to.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MeResponse {
    pub user: UserView,
    pub organization: OrganizationView,
    pub organizations: Vec<OrganizationView>,
}

/// What the sign-in screen needs to know before anyone is signed in.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthOptions {
    /// Whether a new account can be created without an invitation right now.
    pub signup_open: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignupRequest {
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
    pub organization_name: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    /// Sign in to this organization when the user belongs to it; otherwise
    /// the first one they belong to.
    pub organization_id: Option<Uuid>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SwitchOrganizationRequest {
    pub organization_id: Uuid,
}

/// Deliberately not `Debug`: it carries two plaintext passwords.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangePasswordRequest {
    /// The password the account has now.
    pub current_password: String,
    /// The password to replace it with (8 to 256 characters, different from
    /// the current one).
    pub new_password: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateOrganizationRequest {
    pub name: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateOrganizationRequest {
    pub name: Option<String>,
    /// An IANA time zone name, e.g. `America/Sao_Paulo`.
    pub timezone: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberView {
    pub user_id: Uuid,
    /// `null` for an account without one.
    pub email: Option<String>,
    /// The member's user name in this organization, when it is not the
    /// email.
    pub user_name: Option<String>,
    pub display_name: Option<String>,
    pub role: String,
    pub status: String,
    pub joined_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeRoleRequest {
    /// `owner`, `admin`, `member` or `viewer`.
    pub role: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TransferOwnershipRequest {
    pub user_id: Uuid,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateInvitationRequest {
    pub email: String,
    /// `admin`, `member` or `viewer`.
    pub role: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InvitationView {
    pub invitation_id: Uuid,
    pub email: String,
    pub role: String,
    /// `pending`, `accepted`, `revoked` or `expired`.
    pub state: String,
    pub invited_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// A new invitation and its token. The token is returned only here — it is
/// stored as a hash — so share the link built from it now
/// (`/invite/{token}` in the web application).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreatedInvitation {
    pub invitation: InvitationView,
    pub token: String,
}

/// What someone opening an invitation link is shown before accepting.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InvitationPreview {
    pub organization_name: String,
    pub email: String,
    pub role: String,
    pub state: String,
    /// Whether an account with the invited email exists (then accepting
    /// asks for its password instead of creating one).
    pub account_exists: bool,
}

#[derive(Deserialize, ToSchema, Default)]
#[serde(rename_all = "camelCase")]
pub struct AcceptInvitationRequest {
    /// For a new account.
    pub display_name: Option<String>,
    /// The new account's password, or the existing account's password when
    /// not signed in.
    pub password: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyView {
    pub key_id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// What this key may do: scope names from the deployment's catalog.
    #[schema(value_type = Vec<String>)]
    pub scopes: ScopeSet,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiKeyRequest {
    pub name: String,
    /// Scope names from the deployment's scope catalog (the
    /// `scopeCatalog` setting). Omitted or empty: a key with no scopes.
    pub scopes: Option<Vec<String>>,
}

/// A new API key. `key` is shown only here; send it as
/// `Authorization: Bearer <key>`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreatedApiKey {
    pub api_key: ApiKeyView,
    pub key: String,
}

// ── helpers ──────────────────────────────────────────────────────────────

/// Turns a requested scope list into a [`ScopeSet`], checked against the
/// deployment's scope catalog.
///
/// A malformed or unregistered name is rejected rather than ignored: a
/// caller that asks for `reports:wirte` must be told it does not exist, not
/// handed a key that silently lacks it and fails later at a call site
/// nobody connects to this one. Omitting the list, or sending an empty one,
/// mints a key with no scopes — it still identifies its organization.
fn parse_requested_scopes(
    catalog: &ScopeCatalog,
    requested: Option<&[String]>,
) -> Result<ScopeSet, ApiError> {
    let Some(requested) = requested else {
        return Ok(ScopeSet::empty());
    };
    catalog
        .check(requested)
        .map_err(|e| bad_request(e.to_string()))
}

pub(crate) fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, message.into())
}

fn forbidden(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, message.into())
}

/// A `Error` from the identity stores: its own 400/403/404 message
/// for those, a logged generic 500 for anything else.
fn platform(context: &str, e: Error) -> ApiError {
    if let Some(refused) = super::admin_routes::refused_by_rule(&e) {
        return refused;
    }
    match e.status_code() {
        400 => bad_request(e.to_string()),
        403 => forbidden(e.to_string()),
        404 => ApiError::new(StatusCode::NOT_FOUND, e.to_string()),
        _ => internal_error(context, e),
    }
}

fn role_name(role: Role) -> String {
    role.as_str().to_string()
}

pub(crate) fn parse_role(raw: &str) -> Result<Role, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "owner" => Ok(Role::Owner),
        "admin" => Ok(Role::Admin),
        "member" => Ok(Role::Member),
        "viewer" => Ok(Role::Viewer),
        other => Err(bad_request(format!(
            "unknown role {other:?}: use owner, admin, member or viewer"
        ))),
    }
}

pub(crate) fn normalize_email(raw: &str) -> Result<String, ApiError> {
    usable_email(raw).ok_or_else(|| bad_request("enter a valid email address"))
}

pub(crate) fn validate_password(password: &str) -> Result<(), ApiError> {
    PasswordPolicy::default()
        .validate(password, false)
        .map_err(|v| bad_request(v.to_string()))
}

/// Validate `password` against the deployment's configured [`PasswordPolicy`]
/// (length bounds including optional NIST SP 800-63B-4 `minLengthWithoutMfa`,
/// built-in breached-password blocklist, and optional HIBP k-anonymity range
/// check).
pub(crate) async fn validate_password_for_policy(
    state: &HekatekeyState,
    password: &str,
    has_mfa: bool,
) -> Result<(), ApiError> {
    let policy = state
        .settings
        .snapshot()
        .await
        .map_err(|e| internal_error("loading password policy", e))?
        .global()
        .password_policy
        .clone();
    policy.validate(password, has_mfa).map_err(|v| {
        ApiError::password_policy(v.to_string(), v.keycloak_message_key(), v.keycloak_params())
    })?;
    if policy.hibp_check_enabled {
        check_hibp_pwned_password(&state.outbound, HIBP_RANGE_BASE_URL, password).await?;
    }
    Ok(())
}

/// Query an HIBP-compatible `/range/{prefix5}` endpoint using k-anonymity
/// (only the 5-char SHA-1 prefix is sent; `Add-Padding: true` hides response
/// size). Fails open with a warning if the external API is unreachable so an
/// upstream outage cannot lock out account creation or password recovery.
pub(crate) async fn check_hibp_pwned_password(
    outbound: &Outbound,
    base_url: &str,
    password: &str,
) -> Result<(), ApiError> {
    let (prefix, suffix) = hibp_k_anonymity_prefix_and_suffix(password);
    let url = format!("{}/{prefix}", base_url.trim_end_matches('/'));
    let Ok(url) = url::Url::parse(&url) else {
        tracing::warn!("the HIBP range URL does not parse; continuing with offline policy");
        return Ok(());
    };
    let response = match outbound
        .operator_request(reqwest::Method::GET, url)
        .timeout(HIBP_TIMEOUT)
        .header("Add-Padding", "true")
        .header(header::USER_AGENT, "Hekatekey")
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(e) => {
            tracing::warn!(error = %e, "HIBP breached-password check failed; continuing with offline policy");
            return Ok(());
        }
    };
    if !response.status().is_success() {
        tracing::warn!(
            status = %response.status(),
            "HIBP breached-password check returned non-success status; continuing with offline policy"
        );
        return Ok(());
    }
    let body = match response.text().await {
        Ok(body) => body,
        Err(e) => {
            tracing::warn!(error = %e, "reading HIBP response body failed; continuing with offline policy");
            return Ok(());
        }
    };
    if let Some(count) = hibp_response_contains_suffix(&body, &suffix) {
        let violation = PasswordPolicyViolation::BreachedInHibp { count };
        return Err(ApiError::password_policy(
            violation.to_string(),
            violation.keycloak_message_key(),
            violation.keycloak_params(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_name(raw: &str, what: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(bad_request(format!("enter the {what}")));
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(bad_request(format!("the {what} is too long")));
    }
    Ok(name.to_string())
}

pub(crate) fn optional_display_name(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    match raw.map(str::trim).filter(|name| !name.is_empty()) {
        None => Ok(None),
        Some(name) => validate_name(name, "name").map(Some),
    }
}

/// Argon2id is deliberately slow; keep it off the async executor under the
/// bounded process-wide Argon2id semaphore.
async fn hash_secret(secret: String, for_client: bool) -> Result<String, ApiError> {
    let result = if for_client {
        super::argon2_pool::hash_client_secret(secret).await
    } else {
        super::argon2_pool::hash_password(secret).await
    };
    result.map_err(|e| internal_error("hashing a secret", e))
}

/// Signup and login do not carry a session yet, so the middleware's
/// cross-site check does not cover them; refuse cross-site ones here.
pub(crate) fn require_same_origin(headers: &HeaderMap) -> Result<(), ApiError> {
    if is_same_origin(headers) {
        Ok(())
    } else {
        Err(forbidden("cross-site request refused"))
    }
}

fn require_manager(user: &CurrentUser) -> Result<(), ApiError> {
    if rules::can_manage_org(user.role) {
        Ok(())
    } else {
        Err(forbidden(
            "only owners and admins can manage this organization",
        ))
    }
}

/// How the user of a session that is to start signed in. For a session that
/// replaces another it is that session's ([`SignedIn::by_session`]), so moving
/// between organizations never counts as signing in again.
pub(crate) struct SignedIn {
    pub auth_time: DateTime<Utc>,
    pub amr: Vec<String>,
    /// The user asked for it; it counts only where the organization offers it.
    pub remember_me: bool,
    pub proof: Held,
}

impl SignedIn {
    /// With a password, now, and the second factor used, if any (`totp`, or
    /// another method such as a backup code).
    pub(crate) fn by_password(second_factor: Option<&str>, proof: Held) -> Self {
        SignedIn {
            auth_time: Utc::now(),
            amr: amr_for(second_factor),
            remember_me: false,
            proof,
        }
    }

    /// With an X.509 client certificate, now, and the second factor used, if any.
    pub(crate) fn by_x509(second_factor: Option<&str>, proof: Held) -> Self {
        SignedIn {
            auth_time: Utc::now(),
            amr: crate::mtls::x509_user::amr_for_x509(second_factor),
            remember_me: false,
            proof,
        }
    }

    /// Whether this sign-in used a password.
    fn used_password(&self) -> bool {
        self.amr.iter().any(|method| method == "pwd")
    }

    /// As the user of this open session did.
    pub(crate) async fn by_session(
        auth: &HekatekeyState,
        session_id: Uuid,
    ) -> Result<Self, ApiError> {
        let session = auth.sessions.get_session(session_id).await;
        let session = session.map_err(|e| platform("reading the session", e))?;
        let authentication = auth.provider.oidc.session_authentication(session_id).await;
        let authentication = authentication
            .map_err(|e| platform("reading the session's authentication", e))?
            .ok_or_else(super::unauthorized)?;
        Ok(SignedIn {
            auth_time: authentication.auth_time,
            amr: authentication.amr,
            remember_me: session.remember_me,
            proof: Held::by_session(&session),
        })
    }

    /// When the user signed in here. At an identity provider it may have been
    /// long before, which `auth_time` tells and no session's end counts from.
    pub(crate) fn since(&self) -> DateTime<Utc> {
        self.auth_time.max(self.proof.proof().began_at)
    }

    /// Whether it can still start a session in `org_id`.
    pub(crate) async fn is_usable(
        &self,
        auth: &HekatekeyState,
        user_id: Uuid,
        org_id: Uuid,
    ) -> Result<bool, ApiError> {
        let lifetimes = &auth.org_settings(org_id).await?.tokens.sessions;
        let remember_me = lifetimes.remembers(self.remember_me);
        let limits = lifetimes.session_since(remember_me, self.since(), Utc::now());
        Ok(limits.is_some() && self.proof.holds(auth, user_id, Some(org_id)).await?)
    }

    /// 403 unless it can still start a session: under `lifetimes`, and in
    /// `org_id` if that is there already. Asked before something is done
    /// that cannot be undone when no session follows.
    async fn require_usable(
        &self,
        auth: &HekatekeyState,
        user_id: Uuid,
        org_id: Option<Uuid>,
        lifetimes: &SessionLifetimes,
    ) -> Result<(), ApiError> {
        let remember_me = lifetimes.remembers(self.remember_me);
        lifetimes
            .session_since(remember_me, self.since(), Utc::now())
            .ok_or_else(sign_in_again)?;
        if self.proof.holds(auth, user_id, org_id).await? {
            return Ok(());
        }
        Err(match org_id {
            Some(org_id) => refusal(auth, org_id).await?,
            None => evidence::ended(),
        })
    }
}

/// `body` as JSON with `status`, setting the session cookie.
pub(super) fn with_session<T: Serialize>(
    session: NewSession,
    status: StatusCode,
    body: T,
) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, session.cookie);
    response
}

pub(super) async fn me_response(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<MeResponse, ApiError> {
    let user = auth
        .orgs
        .get_user(user_id)
        .await
        .map_err(|e| platform("loading the user", e))?;
    let organizations = active_organizations(auth, user_id).await?;
    let current = organizations
        .iter()
        .find(|organization| organization.organization_id == org_id)
        .map(|organization| OrganizationView {
            organization_id: organization.organization_id,
            name: organization.name.clone(),
            timezone: organization.timezone.clone(),
            role: organization.role.clone(),
        })
        .ok_or_else(super::unauthorized)?;
    Ok(MeResponse {
        user: UserView {
            user_id: user.user_id,
            email: user.email,
            user_name: super::sign_in_name::user_name(auth, org_id, user_id).await?,
            display_name: user.display_name,
        },
        organization: current,
        organizations,
    })
}

/// With the password of an account made just now.
async fn first_sign_in(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<SignedIn, ApiError> {
    let evidence = Evidence::of(auth, user_id).await?;
    let held = evidence.check(auth, user_id, Some(org_id)).await?;
    let held = held.ok_or_else(evidence::ended)?;
    Ok(SignedIn::by_password(None, held))
}

/// A session just started, and the `Set-Cookie` value that hands it to the
/// browser.
pub(crate) struct NewSession {
    pub session_id: Uuid,
    pub cookie: HeaderValue,
}

/// Start a session for `user_id` in `org_id`, with that organization's
/// session lifetime. It ends as if it had started when the user signed in; a
/// sign-in too old for the organization is refused, one that has ended
/// ([`evidence`]), and that of a member with required actions to do there.
pub(crate) async fn start_session(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    client: &ClientContext,
    signed_in: &SignedIn,
) -> Result<NewSession, ApiError> {
    if let Some(session) = try_start_session(auth, user_id, org_id, client, signed_in).await? {
        return Ok(session);
    }
    Err(refusal(auth, org_id).await?)
}

/// Why a sign-in that has ended starts no session in `org_id`.
async fn refusal(auth: &HekatekeyState, org_id: Uuid) -> Result<ApiError, ApiError> {
    Ok(if evidence::not_yet(auth, org_id).await? {
        forbidden("this organization does not accept sign-ins yet")
    } else {
        evidence::ended()
    })
}

/// [`start_session`], with `None` for a sign-in that has ended.
pub(crate) async fn try_start_session(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    client: &ClientContext,
    signed_in: &SignedIn,
) -> Result<Option<NewSession>, ApiError> {
    let settings = auth.org_settings(org_id).await?;
    let lifetimes = &settings.tokens.sessions;
    let remember_me = lifetimes.remembers(signed_in.remember_me);
    let limits = lifetimes
        .session_since(remember_me, signed_in.since(), Utc::now())
        .ok_or_else(sign_in_again)?;
    let not_asked = required_actions::require_none(auth, org_id, user_id, &signed_in.amr).await?;
    // The address comes from `ClientContext`, which only believes a
    // forwarded-for header when the TCP peer is a trusted proxy — see
    // `super::client_ip`.
    let token = SessionToken::generate();
    let ip_address = client.ip_string();
    let session = auth.sessions.create_session(session::NewSession {
        session_id: token.session_id(),
        user_id,
        org_id,
        limits,
        ip_address: ip_address.as_deref(),
        user_agent: client.user_agent.as_deref(),
        proof: signed_in.proof.proof(),
    });
    let session = session.await;
    let Some(session) = session.map_err(|e| platform("starting a session", e))? else {
        evidence::record_ended(auth, client, user_id, Some(org_id)).await;
        return Ok(None);
    };
    auth.provider
        .oidc
        .set_session_authentication(session.session_id, signed_in.auth_time, &signed_in.amr)
        .await
        .map_err(|e| platform("recording the session's authentication", e))?;
    required_actions::record_not_asked(auth, client, org_id, user_id, &not_asked).await;
    Ok(Some(NewSession {
        session_id: session.session_id,
        cookie: session_cookie(
            &settings.auth,
            &token,
            lifetimes.cookie(remember_me).map(|_| limits.max),
        ),
    }))
}

fn sign_in_again() -> ApiError {
    ApiError::sign_in_again("you signed in too long ago for that organization: sign in again")
}

/// 404 unless organization `org_id` exists.
pub(crate) async fn require_organization(
    auth: &HekatekeyState,
    org_id: Uuid,
) -> Result<(), ApiError> {
    auth.orgs
        .get_organization(org_id)
        .await
        .map(|_| ())
        .map_err(|e| platform("loading the organization", e))
}

/// The organizations `user_id` is an active member of, with their role.
pub(crate) async fn active_organizations(
    auth: &HekatekeyState,
    user_id: Uuid,
) -> Result<Vec<OrganizationView>, ApiError> {
    let organizations = auth
        .orgs
        .list_organizations_for_user(user_id)
        .await
        .map_err(|e| platform("listing organizations", e))?;
    let mut views = Vec::with_capacity(organizations.len());
    for organization in organizations {
        let Ok(membership) = auth.orgs.get_membership(organization.org_id, user_id).await else {
            continue;
        };
        // admin: skip organizations the user is suspended in (or that are
        // suspended), so sign-in never lands in one.
        if membership.status == MemberStatus::Active
            && !super::admin_routes::access_blocked(auth, Some(user_id), organization.org_id)
                .await?
        {
            views.push(OrganizationView {
                organization_id: organization.org_id,
                name: organization.name,
                timezone: organization.timezone,
                role: role_name(membership.role),
            });
        }
    }
    Ok(views)
}

async fn membership_of(
    auth: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Membership, ApiError> {
    auth.orgs
        .get_membership(org_id, user_id)
        .await
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, format!("no member {user_id}")))
}

fn invitation_view(invitation: &Invitation, now: DateTime<Utc>) -> InvitationView {
    InvitationView {
        invitation_id: invitation.invitation_id,
        email: invitation.email.clone(),
        role: role_name(invitation.role),
        state: invitation_state(invitation, now).as_str().to_string(),
        invited_by: invitation.invited_by,
        created_at: invitation.created_at,
        expires_at: invitation.expires_at,
    }
}

async fn invitation_for_token(auth: &HekatekeyState, token: &str) -> Result<Invitation, ApiError> {
    auth.invitations
        .get_invitation_by_token_hash(&hash_invitation_token(token))
        .await
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "no such invitation".to_string()))
}

/// The signed-in user, if any — for routes that also serve anonymous
/// callers.
pub struct MaybeUser(pub Option<CurrentUser>);

impl<S: Send + Sync> FromRequestParts<S> for MaybeUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match parts.extensions.get::<Principal>() {
            Some(Principal::User { .. }) => Ok(MaybeUser(Some(
                CurrentUser::from_request_parts(parts, state).await?,
            ))),
            _ => Ok(MaybeUser(None)),
        }
    }
}

// ── auth ─────────────────────────────────────────────────────────────────

/// Whether new accounts can be created without an invitation.
#[utoipa::path(
    get,
    path = "/auth/options",
    security(()),
    tag = "auth",
    responses((status = 200, description = "Sign-in options", body = AuthOptions))
)]
pub async fn auth_options(
    State(state): State<HekatekeyState>,
) -> Result<Json<AuthOptions>, ApiError> {
    Ok(Json(AuthOptions {
        signup_open: signup_allowed(&state).await?,
    }))
}

async fn signup_allowed(auth: &HekatekeyState) -> Result<bool, ApiError> {
    Ok(match signup_policy(auth).await? {
        SignupPolicy::Open => true,
        SignupPolicy::InviteOnly => false,
        SignupPolicy::FirstAccountOnly => !any_account_exists(auth).await?,
    })
}

async fn signup_policy(auth: &HekatekeyState) -> Result<SignupPolicy, ApiError> {
    Ok(auth.global_settings().await?.auth.signup)
}

fn signup_closed() -> ApiError {
    forbidden("sign-up is closed; ask an organization admin for an invitation")
}

async fn any_account_exists(auth: &HekatekeyState) -> Result<bool, ApiError> {
    auth.provisioner
        .any_account_exists()
        .await
        .map_err(|e| internal_error("checking for accounts", e))
}

/// Create an account and its organization, and sign in.
#[utoipa::path(
    post,
    path = "/auth/signup",
    security(()),
    tag = "auth",
    request_body = SignupRequest,
    responses(
        (status = 201, description = "Signed up and signed in", body = MeResponse),
        (status = 400, description = "Invalid input or email already registered", body = ErrorResponse),
        (status = 403, description = "Sign-up is closed on this deployment", body = ErrorResponse),
        (status = 429, description = "Too many requests from this address", body = ErrorResponse),
        (status = 503, description = "The rate limiter is unavailable; nothing was done", body = ErrorResponse),
    )
)]
pub async fn signup(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
    Json(body): Json<SignupRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    require_same_origin(&headers)?;
    if let Some(refused) = login_hardening::enforce_rate_limit(auth, "signup", &client).await {
        return Ok(refused);
    }
    if !signup_allowed(auth).await? {
        return Err(signup_closed());
    }
    let email = normalize_email(&body.email)?;
    validate_password_for_policy(auth, &body.password, false).await?;
    let organization_name = validate_name(&body.organization_name, "organization name")?;
    let display_name = optional_display_name(body.display_name.as_deref())?;
    let password_hash = hash_secret(body.password, false).await?;

    let account = NewAccount {
        email: &email,
        display_name: display_name.as_deref(),
        password_hash: &password_hash,
    };
    // Asked again now: hashing the password took its time.
    let created = match signup_policy(auth).await? {
        SignupPolicy::Open => auth
            .provisioner
            .create_account_with_organization(account, &organization_name, None)
            .await
            .map(Some),
        SignupPolicy::FirstAccountOnly => {
            auth.provisioner
                .create_first_account_with_organization(account, &organization_name)
                .await
        }
        SignupPolicy::InviteOnly => Ok(None),
    };
    let (user, organization, _) = created
        .map_err(|e| platform("signing up", e))?
        .ok_or_else(signup_closed)?;
    login_hardening::record(
        auth,
        client
            .event(AuditEventType::OrganizationCreated)
            .org(organization.org_id)
            .actor_user(user.user_id)
            .metadata(serde_json::json!({ "name": organization_name })),
    )
    .await;
    let (user_id, org_id) = (user.user_id, organization.org_id);
    let signed_in = first_sign_in(auth, user_id, org_id).await?;
    let session = start_session(auth, user_id, org_id, &client, &signed_in).await?;
    crate::ssf::events::session_established(
        auth,
        user.user_id,
        organization.org_id,
        session.session_id,
        None,
    )
    .await;
    let me = me_response(auth, user.user_id, organization.org_id).await?;
    Ok(with_session(session, StatusCode::CREATED, me))
}

/// Sign in with email and password.
///
/// Only an email signs in here: a user name names a member of one
/// organization, and this endpoint is of none.
///
/// For an account with MFA the answer is 202 with a challenge instead of a
/// session; `POST /auth/mfa/verify` completes the sign-in. After
/// repeated failures the account is locked for a while, and a locked
/// account answers exactly like a wrong password (see
/// `auth::login_hardening`). Requests are also limited per client address.
#[utoipa::path(
    post,
    path = "/auth/login",
    security(()),
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Signed in", body = MeResponse),
        (status = 202, description = "Password accepted; a second factor is required", body = super::mfa_routes::MfaChallengeResponse),
        (status = 401, description = "Wrong email or password (also a locked account)", body = ErrorResponse),
        (status = 403, description = "The account belongs to no organization; with the code `sign_in_again` the sign-in was ended while it was made", body = ErrorResponse),
        (status = 429, description = "Too many requests from this address; see Retry-After", body = ErrorResponse),
        (status = 503, description = "The rate limiter is unavailable; nothing was checked", body = ErrorResponse),
    )
)]
#[tracing::instrument(skip_all, name = "auth.login")]
pub async fn login(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    require_same_origin(&headers)?;
    if let Some(refused) = login_hardening::enforce_rate_limit(auth, "login", &client).await {
        auth.metrics.record_auth_failure("rate_limited");
        return Ok(refused);
    }
    let known = super::sign_in_name::resolve(auth, None, &body.email).await?;
    let began_at = evidence::begin(auth).await?;
    let before = match &known {
        Some(user) => Some(Evidence::of(auth, user.user_id).await?),
        None => None,
    };
    let (name, wanted) = (&body.email, body.organization_id);
    let checked =
        login_hardening::check_password(auth, name, known, wanted, &body.password, &client);
    let Some(user) = checked.await? else {
        auth.metrics.record_auth_failure("login_failed");
        return Err(login_hardening::wrong_credentials());
    };
    // admin: a platform operator disabled this account. Checked only after
    // the password verified, so the answer tells a guesser nothing.
    super::admin_routes::refuse_disabled_account(auth, user.user_id).await?;

    let organizations = active_organizations(auth, user.user_id).await?;
    let chosen = body
        .organization_id
        .and_then(|wanted| {
            organizations
                .iter()
                .find(|organization| organization.organization_id == wanted)
        })
        .or_else(|| organizations.first())
        .map(|organization| organization.organization_id)
        .ok_or_else(|| forbidden("this account does not belong to any organization"))?;
    if login_hardening::is_locked_at(auth, user.user_id, chosen, &client).await? {
        auth.metrics.record_auth_failure("login_failed");
        return Err(login_hardening::wrong_credentials());
    }
    let methods =
        crate::keycloak::admin::authentication_flows::browser_login_methods(auth, chosen).await?;
    if !methods.password_enabled {
        auth.metrics.record_auth_failure("login_failed");
        return Err(login_hardening::wrong_credentials());
    }
    // The password may have been replaced while it was being checked.
    let settled = evidence::settle(auth, &client, user.user_id, chosen, before, began_at);
    let Some((before, held)) = settled.await? else {
        return Err(login_hardening::wrong_credentials());
    };
    if super::new_password::expired(auth, chosen, user.user_id).await? {
        return Err(forbidden("your password has expired; reset it to sign in"));
    }
    let challenge = super::mfa_routes::begin_mfa_challenge(
        auth,
        user.user_id,
        chosen,
        &client,
        &before,
        FirstFactor::Password,
    );
    if let Some(challenge) = challenge.await? {
        return Ok(challenge);
    }
    let signed_in = SignedIn::by_password(None, held);
    let session = start_session(auth, user.user_id, chosen, &client, &signed_in).await?;
    login_hardening::record_sign_in(auth, user.user_id, chosen, &client, "password").await;
    crate::ssf::events::session_established(auth, user.user_id, chosen, session.session_id, None)
        .await;
    let me = me_response(auth, user.user_id, chosen).await?;
    Ok(with_session(session, StatusCode::OK, me))
}

/// Sign out: end this session and clear its cookie. Succeeds without one.
#[utoipa::path(
    post,
    path = "/auth/logout",
    security(()),
    tag = "auth",
    responses((status = 204, description = "Signed out"))
)]
pub async fn logout(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
) -> Response {
    let auth = &state;
    let mut session_org = None;
    if let Some(session_id) = cookie_session_id(&headers) {
        let session = match auth.sessions.get_session(session_id).await {
            Ok(session) => Some(session),
            Err(hekatekey_core::Error::NotFound { .. }) => None,
            Err(e) => {
                tracing::error!(error = %e, "loading the session during logout");
                return platform("loading the session", e).into_response();
            }
        };
        session_org = session.as_ref().map(|s| s.org_id);
        match auth.sessions.revoke_session(session_id).await {
            Ok(()) => {
                if let Some(session) = session {
                    login_hardening::record(
                        auth,
                        client
                            .event(AuditEventType::Logout)
                            .org(session.org_id)
                            .actor_user(session.user_id),
                    )
                    .await;
                    crate::ssf::events::session_row_revoked(
                        auth,
                        &session,
                        InitiatingEntity::User,
                        "Signed out",
                    )
                    .await;
                }
            }
            Err(hekatekey_core::Error::NotFound { .. }) => {
                tracing::debug!("logout of an unknown session");
            }
            Err(e) => {
                tracing::error!(error = %e, "revoking the session during logout");
                return platform("revoking the session", e).into_response();
            }
        }
    }
    let config = match auth.global_settings().await {
        Ok(settings) => settings.auth.clone(),
        Err(rejection) => return rejection.into_response(),
    };
    let mut response = StatusCode::NO_CONTENT.into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, clear_session_cookie(&config));
    // OpenID Connect Session Management: the OP iframe sees the change.
    response.headers_mut().append(
        header::SET_COOKIE,
        crate::logout::session::clear_browser_state_cookie(&config),
    );
    for cookie in
        crate::keycloak::login_status::clear_session_cookies(auth, &config, session_org).await
    {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

/// The signed-in user and their organizations.
#[utoipa::path(
    get,
    path = "/auth/me",
    tag = "auth",
    responses(
        (status = 200, description = "The current user", body = MeResponse),
        (status = 401, description = "Not signed in", body = ErrorResponse),
    )
)]
pub async fn me(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<MeResponse>, ApiError> {
    let mut me = me_response(&state, user.user_id, user.org_id).await?;
    // Other organizations are not exposed to federated or impersonated sessions.
    if super::federated::is_restricted_session(&state, user.session_id).await? {
        me.organizations
            .retain(|organization| organization.organization_id == user.org_id);
    }
    Ok(Json(me))
}

fn locked_there() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too many failed sign-in attempts; try again in a few minutes",
    )
}

/// Act in another of the user's organizations: ends this session and starts
/// one in that organization.
#[utoipa::path(
    post,
    path = "/auth/switch-organization",
    tag = "auth",
    request_body = SwitchOrganizationRequest,
    responses(
        (status = 200, description = "Switched", body = MeResponse),
        (status = 403, description = "Not a member of that organization; with the code `sign_in_again` the session is too old or its sign-ins were ended: accepted after signing in again", body = ErrorResponse),
        (status = 429, description = "The account is locked in that organization after too many failed sign-ins", body = ErrorResponse),
    )
)]
pub async fn switch_organization(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(body): Json<SwitchOrganizationRequest>,
) -> Result<Response, ApiError> {
    super::federated::require_direct_sign_in(&state, &user).await?;
    let auth = &state;
    let signed_in = SignedIn::by_session(auth, user.session_id).await?;
    let member = auth
        .orgs
        .get_membership(body.organization_id, user.user_id)
        .await
        .is_ok_and(|membership| membership.status == MemberStatus::Active);
    if !member {
        return Err(forbidden("you are not a member of that organization"));
    }
    let org_id = body.organization_id;
    super::admin_routes::refuse_disabled_account(auth, user.user_id).await?;
    if super::admin_routes::access_blocked(auth, Some(user.user_id), org_id).await? {
        return Err(forbidden("organization access is suspended"));
    }
    // Each organization counts failed sign-ins of its own members.
    if login_hardening::is_locked_at(auth, user.user_id, org_id, &client).await? {
        return Err(locked_there());
    }
    if signed_in.used_password() && super::new_password::expired(auth, org_id, user.user_id).await?
    {
        return Err(forbidden("your password has expired; reset it to sign in"));
    }
    let session = start_session(auth, user.user_id, org_id, &client, &signed_in).await?;
    let next = crate::saml::logout::Replacement {
        user_id: user.user_id,
        org_id: body.organization_id,
        session_id: Some(session.session_id),
    };
    let ended = (user.session_id, user.user_id, user.org_id);
    crate::saml::logout::replaced(auth, ended, next).await;
    if let Err(e) = auth.sessions.revoke_session(user.session_id).await {
        tracing::warn!(error = %e, "could not revoke the previous session");
    } else {
        crate::ssf::events::session_revoked(
            auth,
            user.user_id,
            user.org_id,
            user.session_id,
            InitiatingEntity::User,
            "Switched to another organization",
        )
        .await;
    }
    let me = me_response(auth, user.user_id, body.organization_id).await?;
    Ok(with_session(session, StatusCode::OK, me))
}

/// Change the signed-in user's password. The current password is checked
/// the way sign-in checks it (and failures count toward the same throttle),
/// and every other session of the user is ended, so a stolen session does
/// not outlive the change. The session making the request stays signed in.
#[utoipa::path(
    post,
    path = "/auth/password",
    tag = "auth",
    request_body = ChangePasswordRequest,
    responses(
        (status = 204, description = "Changed; the user's other sessions are signed out"),
        (status = 400, description = "The new password is invalid or the same as the current one", body = ErrorResponse),
        (status = 401, description = "Not signed in, or wrong current password", body = ErrorResponse),
        (status = 403, description = "Called with an API key, or cross-site, or signed in through an identity provider that does not keep the password", body = ErrorResponse),
        (status = 429, description = "Too many failed attempts, or requests from this address; try again later", body = ErrorResponse),
        (status = 502, description = "The user's directory did not confirm the password: it may hold, and every session is signed out", body = ErrorResponse),
        (status = 503, description = "The rate limiter or the user's directory cannot be reached; nothing was changed", body = ErrorResponse),
    )
)]
pub async fn change_password(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Json(body): Json<ChangePasswordRequest>,
) -> Result<Response, ApiError> {
    // Same-origin is already enforced: `CurrentUser` only exists for a
    // cookie session, and `authenticate` refuses cross-site writes carrying
    // one before this handler runs.
    let auth = &state;
    super::federated::require_own_password(auth, &user).await?;
    let account = auth
        .orgs
        .get_user(user.user_id)
        .await
        .map_err(|e| platform("loading the user", e))?;
    if let Some(refused) = login_hardening::enforce_rate_limit(auth, "password", &client).await {
        return Ok(refused);
    }
    let before = Evidence::of(auth, user.user_id).await?;
    // The account lockout, not a separate counter: a wrong current password
    // here is a password guess like any other.
    let _turn = crate::ldap::password::turn(auth, user.user_id).await?;
    if login_hardening::is_account_locked(auth, user.user_id, Some(user.org_id)).await? {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed sign-in attempts; try again in a few minutes".to_string(),
        ));
    }
    if !crate::ldap::password::verify(auth, account, &body.current_password).await? {
        login_hardening::record_credential_failure(
            auth,
            user.user_id,
            Some(user.org_id),
            FailedFactor::Password,
            &client,
        )
        .await;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "wrong current password".to_string(),
        ));
    }
    login_hardening::clear_failures(auth, user.user_id, Some(user.org_id), Cleared::Password).await;

    let account = Holder::Account(user.user_id);
    new_password::check(auth, account, &body.new_password).await?;
    if body.new_password == body.current_password {
        return Err(bad_request(
            "the new password must be different from the current one",
        ));
    }
    crate::ldap::password::set(auth, user.user_id, body.new_password, before).await?;

    // The password has changed; a failure from here on is a 500 rather than
    // a silent success, because other sessions might still be alive.
    // A federated (directory) session only revokes sessions and refresh
    // families in its own organization so it never disrupts other orgs.
    let federated = super::federated::is_restricted_session(auth, user.session_id).await?;
    if federated {
        auth.tokens
            .refresh
            .revoke_families_in_org(
                user.org_id,
                Some(user.user_id),
                FamilyRevocationReason::Revoked,
            )
            .await
            .map_err(|e| internal_error("revoking refresh tokens after a password change", e))?;
    } else {
        auth.tokens
            .refresh
            .revoke_families_for_user(user.user_id, Some(user.session_id))
            .await
            .map_err(|e| internal_error("revoking refresh tokens after a password change", e))?;
    }
    let sessions = auth
        .sessions
        .list_active_sessions_for_user(user.user_id)
        .await
        .map_err(|e| internal_error("listing sessions after a password change", e))?;
    let mut revoked = 0usize;
    for session in sessions.iter().filter(|session| {
        session.session_id != user.session_id && (!federated || session.org_id == user.org_id)
    }) {
        match auth.sessions.revoke_session(session.session_id).await {
            Ok(()) => {
                revoked += 1;
                crate::ssf::events::session_row_revoked(
                    auth,
                    session,
                    InitiatingEntity::User,
                    "Signed out because the password changed",
                )
                .await;
            }
            // Gone since it was listed: nothing left to revoke.
            Err(e) if e.status_code() == 404 => {}
            Err(e) => {
                return Err(internal_error(
                    "revoking sessions after a password change",
                    e,
                ))
            }
        }
    }
    let done = RequiredAction::UpdatePassword;
    required_actions::completed_or_log(auth, &client, user.org_id, user.user_id, done).await;
    tracing::info!(
        user_id = %user.user_id,
        revoked_sessions = revoked,
        "password changed"
    );
    login_hardening::record(
        auth,
        client
            .event(AuditEventType::PasswordChanged)
            .org(user.org_id)
            .actor_user(user.user_id)
            .metadata(serde_json::json!({ "signedOutElsewhere": revoked })),
    )
    .await;
    crate::ssf::events::credential_changed(
        auth,
        user.user_id,
        CredentialType::Password,
        CredentialChangeType::Update,
        InitiatingEntity::User,
        "The password was changed",
    )
    .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ── organizations ────────────────────────────────────────────────────────

/// Create an organization owned by the signed-in user, and switch to it.
#[utoipa::path(
    post,
    path = "/organizations",
    tag = "organizations",
    request_body = CreateOrganizationRequest,
    responses(
        (status = 201, description = "Created and switched to", body = MeResponse),
        (status = 400, description = "Invalid name", body = ErrorResponse),
        (status = 403, description = "The session is for one organization only; with the code `sign_in_again` the session is too old or its sign-ins were ended: accepted after signing in again", body = ErrorResponse),
        (status = 429, description = "The account is locked after failed sign-in attempts", body = ErrorResponse),
    )
)]
pub async fn create_organization(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(body): Json<CreateOrganizationRequest>,
) -> Result<Response, ApiError> {
    super::federated::require_direct_sign_in(&state, &user).await?;
    let auth = &state;
    let signed_in = SignedIn::by_session(auth, user.session_id).await?;
    let name = validate_name(&body.name, "organization name")?;
    let lifetimes = &auth.global_settings().await?.tokens.sessions;
    signed_in
        .require_usable(auth, user.user_id, None, lifetimes)
        .await?;
    if login_hardening::is_locked_on_joining(auth, user.user_id, None, &client).await? {
        return Err(locked_there());
    }
    let organization = auth
        .orgs
        .create_organization(&name)
        .await
        .map_err(|e| platform("creating an organization", e))?;
    if let Err(e) = auth
        .orgs
        .add_member(
            organization.org_id,
            user.user_id,
            Role::Owner,
            MemberStatus::Active,
        )
        .await
    {
        // Never leave an organization nobody owns.
        let _ = auth.orgs.delete_organization(organization.org_id).await;
        return Err(platform("adding the organization owner", e));
    }
    let org_id = organization.org_id;
    let started = try_start_session(auth, user.user_id, org_id, &client, &signed_in);
    let session = match started.await {
        Ok(Some(session)) => session,
        // The sign-in ended just now: made again after another one, there
        // would be two.
        refused => {
            if let Err(e) = auth.orgs.delete_organization(org_id).await {
                tracing::warn!(%org_id, error = %e, "could not undo a new organization");
            }
            return Err(refused.err().unwrap_or_else(evidence::ended));
        }
    };
    let next = crate::saml::logout::Replacement {
        user_id: user.user_id,
        org_id: organization.org_id,
        session_id: Some(session.session_id),
    };
    let ended = (user.session_id, user.user_id, user.org_id);
    crate::saml::logout::replaced(auth, ended, next).await;
    if let Err(e) = auth.sessions.revoke_session(user.session_id).await {
        tracing::warn!(error = %e, "could not revoke the previous session");
    } else {
        crate::ssf::events::session_revoked(
            auth,
            user.user_id,
            user.org_id,
            user.session_id,
            InitiatingEntity::User,
            "Switched to a new organization",
        )
        .await;
    }
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::OrganizationCreated,
        Some(organization.org_id),
        None,
        serde_json::json!({ "name": name }),
    )
    .await;
    let me = me_response(auth, user.user_id, organization.org_id).await?;
    Ok(with_session(session, StatusCode::CREATED, me))
}

/// Rename the current organization or change its time zone.
#[utoipa::path(
    patch,
    path = "/organizations/current",
    tag = "organizations",
    request_body = UpdateOrganizationRequest,
    responses(
        (status = 200, description = "Saved", body = MeResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn update_current_organization(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(body): Json<UpdateOrganizationRequest>,
) -> Result<Json<MeResponse>, ApiError> {
    let auth = &state;
    require_manager(&user)?;
    if let Some(name) = body.name.as_deref() {
        let name = validate_name(name, "organization name")?;
        auth.orgs
            .rename_organization(user.org_id, &name)
            .await
            .map_err(|e| platform("renaming the organization", e))?;
    }
    if let Some(timezone) = body.timezone.as_deref() {
        auth.orgs
            .update_organization_timezone(user.org_id, timezone.trim())
            .await
            .map_err(|e| platform("changing the time zone", e))?;
    }
    let changes: Vec<&str> = [
        body.name.as_ref().map(|_| "name"),
        body.timezone.as_ref().map(|_| "timezone"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !changes.is_empty() {
        record_action(
            auth,
            &client,
            &user,
            AuditEventType::OrganizationUpdated,
            Some(user.org_id),
            None,
            serde_json::json!({ "changes": changes }),
        )
        .await;
    }
    Ok(Json(me_response(auth, user.user_id, user.org_id).await?))
}

// ── members ──────────────────────────────────────────────────────────────

/// The current organization's members.
#[utoipa::path(
    get,
    path = "/organizations/current/members",
    tag = "organizations",
    responses((status = 200, description = "Members, oldest first", body = [MemberView]))
)]
pub async fn list_members(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<MemberView>>, ApiError> {
    let auth = &state;
    let memberships = auth
        .orgs
        .list_members(user.org_id)
        .await
        .map_err(|e| platform("listing members", e))?;
    let mut members = Vec::with_capacity(memberships.len());
    for membership in memberships {
        let Ok(profile) = auth.orgs.get_user(membership.user_id).await else {
            continue;
        };
        members.push(MemberView {
            user_id: membership.user_id,
            email: profile.email,
            user_name: super::sign_in_name::user_name(auth, user.org_id, membership.user_id)
                .await?,
            display_name: profile.display_name,
            role: role_name(membership.role),
            status: membership.status.as_str().to_string(),
            joined_at: membership.joined_at,
        });
    }
    Ok(Json(members))
}

/// Change a member's role.
#[utoipa::path(
    patch,
    path = "/organizations/current/members/{user_id}",
    tag = "organizations",
    params(("user_id" = Uuid, Path, description = "The member's user id")),
    request_body = ChangeRoleRequest,
    responses(
        (status = 204, description = "Changed"),
        (status = 400, description = "Would leave the organization without an owner", body = ErrorResponse),
        (status = 403, description = "Not allowed to change this member", body = ErrorResponse),
    )
)]
pub async fn change_member_role(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(user_id): Path<Uuid>,
    Json(body): Json<ChangeRoleRequest>,
) -> Result<StatusCode, ApiError> {
    let auth = &state;
    require_manager(&user)?;
    let new_role = parse_role(&body.role)?;
    let target = membership_of(auth, user.org_id, user_id).await?;
    if (target.role == Role::Owner || new_role == Role::Owner) && user.role != Role::Owner {
        return Err(forbidden("only an owner can grant or change ownership"));
    }
    if target.role == Role::Owner || new_role == Role::Owner {
        super::federated::require_direct_sign_in(auth, &user).await?;
    }
    auth.orgs
        .change_member_role(user.org_id, user_id, new_role)
        .await
        .map_err(|e| platform("changing a role", e))?;
    if new_role != target.role {
        record_action(
            auth,
            &client,
            &user,
            AuditEventType::MemberRoleChanged,
            Some(user.org_id),
            Some(user_id),
            serde_json::json!({ "from": target.role.as_str(), "to": new_role.as_str() }),
        )
        .await;
        crate::ssf::events::role_changed(
            auth,
            user_id,
            user.org_id,
            new_role,
            InitiatingEntity::Admin,
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Remove a member from the current organization.
#[utoipa::path(
    delete,
    path = "/organizations/current/members/{user_id}",
    tag = "organizations",
    params(("user_id" = Uuid, Path, description = "The member's user id")),
    responses(
        (status = 204, description = "Removed"),
        (status = 400, description = "The last owner cannot be removed", body = ErrorResponse),
        (status = 403, description = "Not allowed to remove this member", body = ErrorResponse),
    )
)]
pub async fn remove_member(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let auth = &state;
    require_manager(&user)?;
    if user_id == user.user_id {
        return Err(bad_request("to leave the organization yourself, use leave"));
    }
    let target = membership_of(auth, user.org_id, user_id).await?;
    if target.role == Role::Owner && user.role != Role::Owner {
        return Err(forbidden("only an owner can remove an owner"));
    }
    if target.role == Role::Owner {
        super::federated::require_direct_sign_in(auth, &user).await?;
    }
    let leaving = crate::ssf::events::LeavingMember::read(auth, user_id, user.org_id).await;
    auth.orgs
        .remove_member(user.org_id, user_id)
        .await
        .map_err(|e| platform("removing a member", e))?;
    super::admin_routes::sign_out_in_org(
        auth,
        user.org_id,
        user_id,
        FamilyRevocationReason::MembershipEnded,
    )
    .await
    .map_err(|e| internal_error("signing a member out", e))?;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::MemberRemoved,
        Some(user.org_id),
        Some(user_id),
        serde_json::json!({}),
    )
    .await;
    leaving
        .removed(
            auth,
            InitiatingEntity::Admin,
            "Removed from the organization",
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

fn cannot_leave(e: Error) -> ApiError {
    match rules::OrgRuleViolation::of(&e) {
        Some(rules::OrgRuleViolation::LastActiveOwner) => {
            bad_request(rules::OrgRuleViolation::LastActiveOwnerCannotLeave.to_string())
        }
        _ => platform("leaving the organization", e),
    }
}

/// Leave the current organization. Continues in another organization of
/// the user's when there is one (200 with the new session); otherwise signs
/// out (204).
#[utoipa::path(
    post,
    path = "/organizations/current/leave",
    tag = "organizations",
    responses(
        (status = 200, description = "Left, now in another organization", body = MeResponse),
        (status = 204, description = "Left and signed out"),
        (status = 400, description = "The last owner cannot leave", body = ErrorResponse),
    )
)]
pub async fn leave_organization(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
) -> Result<Response, ApiError> {
    if super::federated::is_impersonated_session(&state, user.session_id).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "an impersonated session cannot leave an organization",
        ));
    }
    if user.role == Role::Owner {
        super::federated::require_direct_sign_in(&state, &user).await?;
    }
    let federated = super::federated::is_restricted_session(&state, user.session_id).await?;
    let auth = &state;
    let signed_in = SignedIn::by_session(auth, user.session_id).await?;
    let leaving = crate::ssf::events::LeavingMember::read(auth, user.user_id, user.org_id).await;
    auth.orgs
        .remove_member(user.org_id, user.user_id)
        .await
        .map_err(cannot_leave)?;
    super::admin_routes::sign_out_in_org(
        auth,
        user.org_id,
        user.user_id,
        FamilyRevocationReason::MembershipEnded,
    )
    .await
    .map_err(|e| internal_error("signing out of the organization", e))?;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::MemberRemoved,
        Some(user.org_id),
        Some(user.user_id),
        serde_json::json!({}),
    )
    .await;
    leaving
        .removed(auth, InitiatingEntity::User, "Left the organization")
        .await;
    // A federated session ends with the membership it was for.
    let remaining = if federated {
        Vec::new()
    } else {
        active_organizations(auth, user.user_id).await?
    };
    // Signed out when nothing is left, or all that is left wants something of
    // them first.
    let mut next = None;
    for organization in &remaining {
        let org_id = organization.organization_id;
        let settings = auth.org_settings(org_id).await?;
        let lifetimes = &settings.tokens.sessions;
        let usable = signed_in.require_usable(auth, user.user_id, Some(org_id), lifetimes);
        match usable.await {
            Ok(()) => {}
            Err(refused) if refused.status() == StatusCode::FORBIDDEN => continue,
            Err(failed) => return Err(failed),
        }
        if login_hardening::is_locked_at(auth, user.user_id, org_id, &client).await? {
            continue;
        }
        let asked =
            required_actions::outstanding(auth, org_id, user.user_id, &signed_in.amr).await?;
        if !asked.is_empty() {
            continue;
        }
        let session = try_start_session(auth, user.user_id, org_id, &client, &signed_in).await?;
        if let Some(session) = session {
            next = Some((org_id, session));
            break;
        }
    }
    let Some((org_id, session)) = next else {
        let mut response = StatusCode::NO_CONTENT.into_response();
        response.headers_mut().append(
            header::SET_COOKIE,
            clear_session_cookie(&auth.global_settings().await?.auth),
        );
        return Ok(response);
    };
    let me = me_response(auth, user.user_id, org_id).await?;
    Ok(with_session(session, StatusCode::OK, me))
}

/// Make another active member the owner; the current owner becomes an admin.
#[utoipa::path(
    post,
    path = "/organizations/current/transfer-ownership",
    tag = "organizations",
    request_body = TransferOwnershipRequest,
    responses(
        (status = 204, description = "Transferred"),
        (status = 400, description = "The target is not another active member who can act", body = ErrorResponse),
        (status = 403, description = "Only an owner can transfer ownership", body = ErrorResponse),
    )
)]
pub async fn transfer_ownership(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(body): Json<TransferOwnershipRequest>,
) -> Result<StatusCode, ApiError> {
    let auth = &state;
    // First, so that no promotion in between spares the direct sign-in.
    if user.role != Role::Owner {
        let refused = rules::OrgRuleViolation::OnlyOwnerCanTransferOwnership;
        return Err(ApiError::new(StatusCode::FORBIDDEN, refused.to_string()));
    }
    super::federated::require_direct_sign_in(auth, &user).await?;
    if body.user_id == user.user_id {
        return Err(bad_request("you already own this organization"));
    }
    let target = membership_of(auth, user.org_id, body.user_id).await?;
    auth.orgs
        .transfer_ownership(user.org_id, user.user_id, body.user_id)
        .await
        .map_err(|e| platform("transferring ownership", e))?;
    if target.role != Role::Owner {
        record_action(
            auth,
            &client,
            &user,
            AuditEventType::MemberRoleChanged,
            Some(user.org_id),
            Some(body.user_id),
            serde_json::json!({ "from": target.role.as_str(), "to": Role::Owner.as_str() }),
        )
        .await;
        crate::ssf::events::role_changed(
            auth,
            body.user_id,
            user.org_id,
            Role::Owner,
            InitiatingEntity::User,
        )
        .await;
    }
    crate::ssf::events::role_changed(
        auth,
        user.user_id,
        user.org_id,
        Role::Admin,
        InitiatingEntity::User,
    )
    .await;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::MemberRoleChanged,
        Some(user.org_id),
        Some(user.user_id),
        serde_json::json!({ "from": user.role.as_str(), "to": Role::Admin.as_str() }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ── invitations ──────────────────────────────────────────────────────────

/// The current organization's open invitations (pending or expired).
#[utoipa::path(
    get,
    path = "/organizations/current/invitations",
    tag = "organizations",
    responses(
        (status = 200, description = "Open invitations", body = [InvitationView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn list_invitations(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<InvitationView>>, ApiError> {
    let auth = &state;
    require_manager(&user)?;
    let invitations = auth
        .invitations
        .list_open_invitations(user.org_id)
        .await
        .map_err(|e| platform("listing invitations", e))?;
    let now = Utc::now();
    Ok(Json(
        invitations
            .iter()
            .map(|invitation| invitation_view(invitation, now))
            .collect(),
    ))
}

/// Invite someone by email. The response carries the redemption token, for
/// whoever invites to hand over when this server sends no email.
#[utoipa::path(
    post,
    path = "/organizations/current/invitations",
    tag = "organizations",
    request_body = CreateInvitationRequest,
    responses(
        (status = 201, description = "Invited", body = CreatedInvitation),
        (status = 400, description = "Invalid email or role, or already a member", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn create_invitation(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(body): Json<CreateInvitationRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    require_manager(&user)?;
    let email = normalize_email(&body.email)?;
    let role = parse_role(&body.role)?;
    validate_invitation_role(role).map_err(|e| platform("inviting", e))?;
    if let Ok(existing) = auth.orgs.get_user_by_email(&email).await {
        if auth
            .orgs
            .get_membership(user.org_id, existing.user_id)
            .await
            .is_ok()
        {
            return Err(bad_request(
                "this person is already a member of the organization",
            ));
        }
    }
    let token = generate_invitation_token();
    let invitation = auth
        .invitations
        .create_invitation(
            user.org_id,
            &email,
            role,
            user.user_id,
            &hash_invitation_token(&token),
            Duration::days(DEFAULT_INVITATION_TTL_DAYS),
        )
        .await
        .map_err(|e| platform("inviting", e))?;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::InvitationCreated,
        Some(user.org_id),
        None,
        serde_json::json!({ "invitationId": invitation.invitation_id, "role": role.as_str() }),
    )
    .await;
    // Emails the link when the publicUrl setting is set; the token is still
    // returned below either way.
    let settings = auth.org_settings(user.org_id).await?;
    super::mail::send_invitation_email(auth, &settings, &email, user.org_id, &token);
    let created = CreatedInvitation {
        invitation: invitation_view(&invitation, Utc::now()),
        token,
    };
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// Revoke an open invitation of the current organization.
#[utoipa::path(
    delete,
    path = "/organizations/current/invitations/{invitation_id}",
    tag = "organizations",
    params(("invitation_id" = Uuid, Path, description = "The invitation id")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "No open invitation with this id", body = ErrorResponse),
    )
)]
pub async fn revoke_invitation(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(invitation_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let auth = &state;
    require_manager(&user)?;
    auth.invitations
        .revoke_invitation(user.org_id, invitation_id)
        .await
        .map_err(|e| platform("revoking an invitation", e))?;
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::InvitationRevoked,
        Some(user.org_id),
        None,
        serde_json::json!({ "invitationId": invitation_id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// What an invitation link is for, before accepting it.
#[utoipa::path(
    get,
    path = "/invitations/{token}",
    security(()),
    tag = "organizations",
    params(("token" = String, Path, description = "The invitation token")),
    responses(
        (status = 200, description = "The invitation", body = InvitationPreview),
        (status = 404, description = "No such invitation", body = ErrorResponse),
    )
)]
pub async fn preview_invitation(
    State(state): State<HekatekeyState>,
    Path(token): Path<String>,
) -> Result<Json<InvitationPreview>, ApiError> {
    let auth = &state;
    let invitation = invitation_for_token(auth, &token).await?;
    let organization = auth
        .orgs
        .get_organization(invitation.org_id)
        .await
        .map_err(|e| platform("loading the organization", e))?;
    let account_exists = auth.orgs.get_user_by_email(&invitation.email).await.is_ok();
    Ok(Json(InvitationPreview {
        organization_name: organization.name,
        email: invitation.email.clone(),
        role: role_name(invitation.role),
        state: invitation_state(&invitation, Utc::now())
            .as_str()
            .to_string(),
        account_exists,
    }))
}

/// Record that `user_id` joined by `invitation`.
async fn joined(
    auth: &HekatekeyState,
    client: &ClientContext,
    invitation: &Invitation,
    user_id: Uuid,
) {
    login_hardening::record(
        auth,
        client
            .event(AuditEventType::InvitationAccepted)
            .org(invitation.org_id)
            .actor_user(user_id)
            .target_user(user_id)
            .metadata(serde_json::json!({
                "invitationId": invitation.invitation_id,
                "role": invitation.role.as_str(),
            })),
    )
    .await;
}

/// The invitation stays open: a client signs its user in and accepts it again.
const INVITED_SIGN_IN_AGAIN: &str = "your sign-in is too old to accept \
     this invitation, which is still valid: sign in again and it can be accepted";

/// Accept an invitation and sign in to its organization: as the signed-in
/// user (whose email must match), with the existing account's password, or
/// by creating the account with a new password. An existing account with MFA
/// joins and is answered 202 with a challenge, as `POST /auth/login` does.
/// Accepting does not verify the email: whoever invites also gets the token,
/// so it says nothing about who reads that address.
#[utoipa::path(
    post,
    path = "/invitations/{token}/accept",
    security(()),
    tag = "organizations",
    params(("token" = String, Path, description = "The invitation token")),
    request_body = AcceptInvitationRequest,
    responses(
        (status = 200, description = "Joined and signed in", body = MeResponse),
        (status = 202, description = "Joined; a second factor is required to sign in", body = super::mfa_routes::MfaChallengeResponse),
        (status = 400, description = "Invalid, expired or already used invitation", body = ErrorResponse),
        (status = 401, description = "Wrong password for the existing account", body = ErrorResponse),
        (status = 403, description = "Signed in as a different email, or the existing account is disabled; with the code `joined_action_required`, joined, and the organization asks for something before the first sign-in to it; with the code `sign_in_again` the sign-in has ended: the invitation is still valid, and is accepted after another one", body = ErrorResponse),
    )
)]
pub async fn accept_invitation(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    MaybeUser(signed_in): MaybeUser,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Option<Json<AcceptInvitationRequest>>,
) -> Result<Response, ApiError> {
    let auth = &state;
    require_same_origin(&headers)?;
    if let Some(current) = &signed_in {
        super::federated::require_direct_sign_in(&state, current).await?;
    }
    let body = body.map(|Json(body)| body).unwrap_or_default();
    let invitation = invitation_for_token(auth, &token).await?;
    if invitation_state(&invitation, Utc::now()) != InvitationState::Pending {
        return Err(bad_request("this invitation is no longer valid"));
    }
    let existing = match auth.orgs.get_user_by_email(&invitation.email).await {
        Ok(user) => Some(user),
        Err(hekatekey_core::Error::NotFound { .. }) => None,
        Err(e) => return Err(platform("looking up the invited account", e)),
    };

    let lifetimes = &auth.org_settings(invitation.org_id).await?.tokens.sessions;
    let (user_id, signed_in_by) = match (signed_in, existing) {
        (Some(current), _) => {
            let by_session = SignedIn::by_session(auth, current.session_id).await?;
            let profile = auth
                .orgs
                .get_user(current.user_id)
                .await
                .map_err(|e| platform("loading the user", e))?;
            let invited = |email: &String| email.eq_ignore_ascii_case(&invitation.email);
            if !profile.email.as_ref().is_some_and(invited) {
                return Err(forbidden(format!(
                    "this invitation is for {}; sign in with that account",
                    invitation.email
                )));
            }
            let usable = by_session.require_usable(
                auth,
                current.user_id,
                Some(invitation.org_id),
                lifetimes,
            );
            usable.await.map_err(|e| match e.code {
                Some(_) => ApiError::sign_in_again(INVITED_SIGN_IN_AGAIN),
                None => e,
            })?;
            super::admin_routes::refuse_disabled_account(auth, current.user_id).await?;
            if super::admin_routes::access_blocked(auth, Some(current.user_id), invitation.org_id)
                .await?
            {
                return Err(forbidden("organization access is suspended"));
            }
            let joining = Some(invitation.org_id);
            if login_hardening::is_locked_on_joining(auth, current.user_id, joining, &client)
                .await?
            {
                return Err(locked_there());
            }
            if by_session.used_password()
                && super::new_password::expired(auth, invitation.org_id, current.user_id).await?
            {
                return Err(forbidden("your password has expired; reset it to sign in"));
            }
            auth.provisioner
                .join_organization_from_invitation(current.user_id, &invitation)
                .await
                .map_err(|e| platform("accepting the invitation", e))?;
            joined(auth, &client, &invitation, current.user_id).await;
            (current.user_id, by_session)
        }
        (None, Some(account)) => {
            let password = body
                .password
                .as_deref()
                .ok_or_else(|| bad_request("enter your password"))?;
            // The same per-address limit and per-account lockout as
            // signing in (a locked account answers like a wrong password).
            if let Some(refused) = login_hardening::enforce_rate_limit(auth, "login", &client).await
            {
                return Ok(refused);
            }
            let (name, org_id) = (&invitation.email, Some(invitation.org_id));
            let before = Evidence::of(auth, account.user_id).await?;
            let known = Some(account);
            let checked =
                login_hardening::check_password(auth, name, known, org_id, password, &client);
            let wrong = || ApiError::new(StatusCode::UNAUTHORIZED, "wrong password".to_string());
            let account_id = checked.await?.ok_or_else(wrong)?.user_id;
            // Nor does having left there end a lock.
            if login_hardening::is_locked_on_joining(auth, account_id, org_id, &client).await? {
                return Err(wrong());
            }
            // It may have been replaced while it was being checked.
            let Some(held) = before.check(auth, account_id, org_id).await? else {
                evidence::record_ended(auth, &client, account_id, org_id).await;
                return Err(wrong());
            };
            super::admin_routes::refuse_disabled_account(auth, account_id).await?;
            if super::new_password::expired(auth, invitation.org_id, account_id).await? {
                return Err(forbidden("your password has expired; reset it to sign in"));
            }
            auth.provisioner
                .join_organization_from_invitation(account_id, &invitation)
                .await
                .map_err(|e| platform("accepting the invitation", e))?;
            joined(auth, &client, &invitation, account_id).await;
            let challenge = super::mfa_routes::begin_mfa_challenge(
                auth,
                account_id,
                invitation.org_id,
                &client,
                &before,
                FirstFactor::Password,
            );
            if let Some(challenge) = challenge.await? {
                return Ok(challenge);
            }
            login_hardening::clear_failures(auth, account_id, org_id, Cleared::Password).await;
            (account_id, SignedIn::by_password(None, held))
        }
        (None, None) => {
            let password = body
                .password
                .ok_or_else(|| bad_request("choose a password"))?;
            let member = Holder::Member {
                org_id: invitation.org_id,
                user_name: None,
                email: Some(&invitation.email),
            };
            new_password::check(auth, member, &password).await?;
            let display_name = optional_display_name(body.display_name.as_deref())?;
            let password_hash = hash_secret(password, false).await?;
            let (user, _) = auth
                .provisioner
                .create_account_from_invitation(
                    NewAccount {
                        email: &invitation.email,
                        display_name: display_name.as_deref(),
                        password_hash: &password_hash,
                    },
                    &invitation,
                )
                .await
                .map_err(|e| platform("accepting the invitation", e))?;
            joined(auth, &client, &invitation, user.user_id).await;
            let signed_in = first_sign_in(auth, user.user_id, invitation.org_id).await?;
            (user.user_id, signed_in)
        }
    };

    let org_id = invitation.org_id;
    // They joined; a session waits for what the organization asks first, and
    // the one they have stays.
    let asked = required_actions::outstanding(auth, org_id, user_id, &signed_in_by.amr).await?;
    if !asked.is_empty() {
        let mut refused = forbidden(format!(
            "you joined the organization. Before you sign in to it, it asks you to complete {}: \
             sign in through one of its applications",
            required_actions::aliases(&asked)
        ));
        refused.code = Some(crate::JOINED_ACTION_REQUIRED);
        return Err(refused);
    }
    // Asked again now that they are a member: a sign-in that ended meanwhile
    // starts no session, and they sign in again to the organization joined.
    let session = start_session(auth, user_id, org_id, &client, &signed_in_by).await?;
    if let Some(current) = signed_in {
        let next = crate::saml::logout::Replacement {
            user_id,
            org_id: invitation.org_id,
            session_id: Some(session.session_id),
        };
        let ended = (current.session_id, current.user_id, current.org_id);
        crate::saml::logout::replaced(auth, ended, next).await;
        if let Err(e) = auth.sessions.revoke_session(current.session_id).await {
            tracing::warn!(error = %e, "could not revoke the previous session");
        } else {
            crate::ssf::events::session_revoked(
                auth,
                current.user_id,
                current.org_id,
                current.session_id,
                InitiatingEntity::User,
                "Switched to the organization of an accepted invitation",
            )
            .await;
        }
    }
    crate::ssf::events::session_established(
        auth,
        user_id,
        invitation.org_id,
        session.session_id,
        None,
    )
    .await;
    let me = me_response(auth, user_id, invitation.org_id).await?;
    Ok(with_session(session, StatusCode::OK, me))
}

// ── API keys ─────────────────────────────────────────────────────────────

/// The current organization's API keys, revoked ones included.
#[utoipa::path(
    get,
    path = "/organizations/current/api-keys",
    tag = "organizations",
    responses(
        (status = 200, description = "API keys, oldest first", body = [ApiKeyView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn list_api_keys(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<ApiKeyView>>, ApiError> {
    let auth = &state;
    require_manager(&user)?;
    let clients = auth
        .clients
        .list_clients(user.org_id)
        .await
        .map_err(|e| platform("listing API keys", e))?;
    Ok(Json(
        clients
            .into_iter()
            .map(|client| ApiKeyView {
                key_id: client.client_id,
                name: client.name,
                created_at: client.created_at,
                revoked_at: client.revoked_at,
                scopes: client.scopes,
            })
            .collect(),
    ))
}

/// Create an API key for the current organization. The key is returned
/// only in this response.
#[utoipa::path(
    post,
    path = "/organizations/current/api-keys",
    tag = "organizations",
    request_body = CreateApiKeyRequest,
    responses(
        (status = 201, description = "Created", body = CreatedApiKey),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn create_api_key(
    State(state): State<HekatekeyState>,
    context: ClientContext,
    user: CurrentUser,
    Json(body): Json<CreateApiKeyRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    require_manager(&user)?;
    let name = validate_name(&body.name, "key name")?;
    let catalog = auth.global_settings().await?.scope_catalog.clone();
    let scopes = parse_requested_scopes(&catalog, body.scopes.as_deref())?;
    let secret = generate_invitation_token();
    let secret_hash = hash_secret(secret.clone(), true).await?;
    let client = auth
        .clients
        .create_client(user.org_id, &name, &secret_hash, scopes)
        .await
        .map_err(|e| platform("creating an API key", e))?;
    record_action(
        auth,
        &context,
        &user,
        AuditEventType::ApiKeyCreated,
        Some(user.org_id),
        None,
        serde_json::json!({
            "credentialId": client.client_id,
            "name": client.name,
            "scopes": client.scopes,
        }),
    )
    .await;
    let created = CreatedApiKey {
        key: format_api_key(client.org_id, client.client_id, &secret),
        api_key: ApiKeyView {
            key_id: client.client_id,
            name: client.name,
            created_at: client.created_at,
            revoked_at: client.revoked_at,
            scopes: client.scopes,
        },
    };
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// Revoke an API key of the current organization; it stops working at once.
#[utoipa::path(
    delete,
    path = "/organizations/current/api-keys/{key_id}",
    tag = "organizations",
    params(("key_id" = Uuid, Path, description = "The API key id")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "No API key with this id", body = ErrorResponse),
    )
)]
pub async fn revoke_api_key(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(key_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let auth = &state;
    require_manager(&user)?;
    auth.clients
        .revoke_client(user.org_id, key_id)
        .await
        .map_err(|e| platform("revoking an API key", e))?;
    auth.oauth
        .verified_secrets
        .remove(&format!("{}_{key_id}", super::API_KEY_PREFIX));
    record_action(
        auth,
        &client,
        &user,
        AuditEventType::ApiKeyRevoked,
        Some(user.org_id),
        None,
        serde_json::json!({ "credentialId": key_id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaving_is_refused_with_the_rule_that_refused_it() {
        use rules::OrgRuleViolation::*;
        for (violation, told) in [
            (LastActiveOwner, LastActiveOwnerCannotLeave),
            (TargetNotActiveMember, TargetNotActiveMember),
        ] {
            let refused = cannot_leave(violation.into());
            assert_eq!(refused.message(), told.to_string());
        }
    }

    #[test]
    fn emails_are_trimmed_lowercased_and_checked() {
        assert_eq!(
            normalize_email("  Ada@Example.COM ").unwrap(),
            "ada@example.com"
        );
        for bad in [
            "",
            "ada",
            "ada@localhost",
            "a da@example.com",
            "@example.com",
            "ada@.example",
            "ada@example.",
        ] {
            assert!(normalize_email(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn roles_parse_strictly() {
        assert_eq!(parse_role("Viewer").unwrap(), Role::Viewer);
        assert_eq!(parse_role(" owner ").unwrap(), Role::Owner);
        assert!(parse_role("super_admin").is_err());
        assert!(parse_role("boss").is_err());
    }

    #[test]
    fn passwords_and_names_have_bounds() {
        assert!(validate_password("short").is_err());
        assert!(validate_password("password").is_err());
        assert!(validate_password("12345678").is_err());
        assert!(validate_password("long enough").is_ok());
        assert!(validate_name("   ", "organization name").is_err());
        assert_eq!(
            validate_name(" Acme ", "organization name").unwrap(),
            "Acme"
        );
        assert!(validate_name(&"x".repeat(MAX_NAME_LEN + 1), "name").is_err());
        assert_eq!(optional_display_name(Some("  ")).unwrap(), None);
    }

    #[tokio::test]
    async fn hibp_k_anonymity_client_sends_only_5_char_prefix_and_padding_header() {
        use axum::routing::get;
        use std::sync::{Arc, Mutex};

        type CapturedHibpRequest = Arc<Mutex<Option<(String, Option<String>)>>>;
        let captured: CapturedHibpRequest = Arc::new(Mutex::new(None));
        let captured_clone = captured.clone();
        let (_, breached_suffix) = hibp_k_anonymity_prefix_and_suffix("cobalt-zebra-breached-99");
        let suffix_for_handler = breached_suffix.clone();

        let app = axum::Router::new().route(
            "/range/{prefix}",
            get(move |Path(prefix): Path<String>, headers: HeaderMap| {
                let captured_clone = captured_clone.clone();
                let suffix_for_handler = suffix_for_handler.clone();
                async move {
                    let padding = headers
                        .get("Add-Padding")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    *captured_clone.lock().unwrap() = Some((prefix, padding));
                    format!(
                        "00000000000000000000000000000000000:0\r\n\
                             {suffix_for_handler}:42\r\n"
                    )
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base = format!("http://{addr}/range");
        let err =
            check_hibp_pwned_password(&Outbound::default(), &base, "cobalt-zebra-breached-99")
                .await
                .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        let (sent_prefix, sent_padding) = captured.lock().unwrap().clone().unwrap();
        let (expected_prefix, _) = hibp_k_anonymity_prefix_and_suffix("cobalt-zebra-breached-99");
        assert_eq!(sent_prefix, expected_prefix);
        assert_eq!(sent_prefix.len(), 5);
        assert_eq!(sent_padding.as_deref(), Some("true"));

        // An unbreached password passes even when the range returns padded :0 lines.
        assert!(check_hibp_pwned_password(
            &Outbound::default(),
            &base,
            "unique-unbreached-passphrase-xyz-77"
        )
        .await
        .is_ok());
        server.abort();
    }
}
