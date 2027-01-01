//! Self-service password reset: `POST /auth/password/forgot` emails a
//! single-use link, `POST /auth/password/reset` redeems it for a new
//! password (see `hekatekey-identity`'s `password_reset` module for the token
//! lifecycle).
//!
//! **No account enumeration.** `forgot` answers `202` with the same body
//! for any well-formed name, and it answers before looking anything up:
//! the lookup, the per-account request cap, token creation and the email
//! all happen on a detached task. So neither the body nor the response time
//! says whether the name has an account, whether that has an email, whether
//! a link was sent, or whether the account hit its cap.
//!
//! **By email, or by user name in an organization.** With `organizationId`,
//! what is typed is read as that organization's sign-in page reads it (see
//! `super::sign_in_name`). The link only ever goes to the account's own
//! email; an account without one gets none, and an administrator sets its
//! password.
//!
//! **No mail-bombing.** At most
//! [`DEFAULT_MAX_PASSWORD_RESETS_PER_WINDOW`] resets per account per
//! [`PASSWORD_RESET_WINDOW_MINUTES`], counted in the database (so the cap
//! holds across instances and restarts); requests past it are dropped
//! silently — still `202`.
//!
//! **Only accounts with a password.** Who asks for their own link needs a
//! first-party password credential, so it can never add a password login to
//! an account a host provisions from an external identity provider. The link
//! an administrator sends may give a first password, to an account that has
//! no other way in ([`awaits_first_password`]).
//!
//! **Where an organization lets them.** With `resetPasswordAllowed` off in
//! any of its organizations, an account gets no link of its own asking; the
//! answer does not say so.
//!
//! **Two pages.** The link asked for with `forgot` opens the application's
//! page at `publicUrl`; one asked for on a hosted page, or sent by an
//! administrator, opens the hosted one (`ui::reset_password`).
//!
//! **After a reset** every session of the user is revoked, the sign-in
//! throttle for their email is cleared, and the caller's session cookie (if
//! any) is cleared.

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::mailer::{public_link, EmailMessage};
use hekatekey_identity::org_store::User;
use hekatekey_identity::password_reset::{
    generate_admin_password_reset_token, generate_password_reset_token, hash_password_reset_token,
    hosted_password_reset_path, is_admin_password_reset_token, is_well_formed_password_reset_token,
    may_request_password_reset, password_reset_path, password_reset_state,
    password_reset_token_matches, PasswordReset, PasswordResetState,
    DEFAULT_MAX_PASSWORD_RESETS_PER_WINDOW, DEFAULT_PASSWORD_RESET_TTL_MINUTES,
    PASSWORD_RESET_WINDOW_MINUTES,
};
use hekatekey_identity::rate_limit::RateLimitPolicy;
use hekatekey_identity::scim::precis::user_name_key;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::evidence::Evidence;
use super::login_hardening::{count_request, enforce_rate_limit, record, ClientContext};
use super::new_password::{self, Holder};
use super::routes::normalize_email;
use super::{clear_session_cookie, is_same_origin, HekatekeyState};
use crate::keycloak::mail::{mailer_of_account, sender_about};
use crate::ldap::password::{keeper, link_of, read_only, set, Keeper};
use crate::ui::i18n::Locale;
use crate::ui::letters::Letters;
use crate::ui::render::locale_for;
use crate::{internal_error, ApiError, ErrorResponse};

/// What every well-formed forgot-password request is told.
pub const FORGOT_PASSWORD_MESSAGE: &str =
    "If the account exists and has an email, a link to reset its password has been sent to it.";

/// Every way a reset token can be unusable gets this one answer.
const INVALID_RESET_LINK: &str = "this password reset link is invalid or has expired";

/// How many passwords one link may be tried with.
const RESET_TRIES: u32 = 10;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForgotPasswordRequest {
    /// The account's email or, with `organizationId`, the member's user
    /// name there.
    pub email: String,
    /// The organization `email` may be a user name of.
    #[serde(default)]
    pub organization_id: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForgotPasswordResponse {
    pub message: String,
}

/// Deliberately not `Debug`: it carries a live token and a plaintext
/// password.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResetPasswordRequest {
    /// The token from the emailed link.
    pub token: String,
    /// The new password (8 to 256 characters).
    pub new_password: String,
}

pub(crate) fn forbidden_cross_site() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "cross-site request refused".to_string(),
    )
}

fn invalid_link() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, INVALID_RESET_LINK.to_string())
}

/// Ask for a password reset link by email. Always answers `202` with the
/// same body for a well-formed name, whether or not it has an account.
#[utoipa::path(
    post,
    path = "/auth/password/forgot",
    security(()),
    tag = "auth",
    request_body = ForgotPasswordRequest,
    responses(
        (status = 202, description = "Accepted; if the account exists, a link is on its way", body = ForgotPasswordResponse),
        (status = 400, description = "Not a valid email address or user name", body = ErrorResponse),
        (status = 403, description = "Cross-site request", body = ErrorResponse),
        (status = 429, description = "Too many requests from this address", body = ErrorResponse),
        (status = 503, description = "The rate limiter is unavailable; nothing was done", body = ErrorResponse),
    )
)]
pub async fn forgot_password(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
    Json(body): Json<ForgotPasswordRequest>,
) -> Result<Response, ApiError> {
    if !is_same_origin(&headers) {
        return Err(forbidden_cross_site());
    }
    // Each request can send an email: limited per address like sign-in,
    // failing closed.
    if let Some(refused) = enforce_rate_limit(&state, "password_forgot", &client).await {
        return Ok(refused);
    }
    if let Some(org_id) = body.organization_id {
        if !self_service_reset_allowed(&state, org_id).await? {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "password reset is not allowed for this organization".to_string(),
            ));
        }
    }
    let name = match body.organization_id {
        None => normalize_email(&body.email)?,
        Some(_) => user_name_key(&body.email)
            .filter(|name| name.len() <= 320)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "enter your user name or email".to_string(),
                )
            })?,
    };
    let locale = locale_for(&headers, &[], None);
    send_if_known(
        &state,
        &client,
        body.organization_id,
        name,
        ResetPage::Application,
        locale,
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(ForgotPasswordResponse {
            message: FORGOT_PASSWORD_MESSAGE.to_string(),
        }),
    )
        .into_response())
}

/// Mail the account `name` signs in to, in `org_id` or anywhere, its reset
/// link, if there is one and it may have it. Detached: whoever asked must not
/// wait on, or be told, anything of it.
pub(crate) fn send_if_known(
    auth: &HekatekeyState,
    client: &ClientContext,
    org_id: Option<Uuid>,
    name: String,
    page: ResetPage,
    locale: Locale,
) {
    let (auth, client) = (auth.clone(), client.clone());
    tokio::spawn(async move {
        // A failure is already logged (without the address) where it
        // happened.
        let found = super::sign_in_name::resolve(&auth, org_id, &name).await;
        let Ok(Some(user)) = found else { return };
        match send_own(&auth, org_id, &user, &page, locale).await {
            Ok(ResetMail::Sent) => {
                let asked = client.event(AuditEventType::PasswordResetRequested);
                let asked = match org_id {
                    Some(org_id) if is_member(&auth, org_id, user.user_id).await => {
                        asked.org(org_id)
                    }
                    _ => asked,
                };
                record(&auth, asked.target_user(user.user_id)).await
            }
            Ok(_) => {}
            Err(_) => tracing::warn!(user_id = %user.user_id, "password reset request failed"),
        }
    });
}

async fn is_member(auth: &HekatekeyState, org_id: Uuid, user_id: Uuid) -> bool {
    auth.orgs.get_membership(org_id, user_id).await.is_ok()
}

/// The link `user` asked for, in `org_id` or anywhere.
async fn send_own(
    auth: &HekatekeyState,
    org_id: Option<Uuid>,
    user: &User,
    page: &ResetPage,
    locale: Locale,
) -> Result<ResetMail, ApiError> {
    if !may_reset(auth, org_id, user.user_id).await? {
        return Ok(ResetMail::Pointless);
    }
    let ttl = link_ttl(auth, org_id, user.user_id).await?;
    let sender = sender_about(auth, user.user_id)
        .await
        .map_err(|e| internal_error("password reset: whose the account is", e))?;
    let letters = Letters::of(auth, sender, locale).await;
    let message =
        |mailed: &MailedLink| letters.password_reset(mailed.to, mailed.link, mailed.minutes);
    issue_password_reset(auth, user, ttl, None, page, &message).await
}

/// Whether `org_id` permits self-service password reset: both
/// `resetPasswordAllowed` and the bound `resetCredentialsFlow`
/// (`reset-credentials-choose-user`, `reset-credential-email`, `reset-password`
/// active in order) must allow it.
pub(crate) async fn self_service_reset_allowed(
    auth: &HekatekeyState,
    org_id: Uuid,
) -> Result<bool, ApiError> {
    if !auth.org_settings(org_id).await?.reset_password_allowed {
        return Ok(false);
    }
    let flow =
        crate::keycloak::admin::authentication_flows::reset_credentials_flow(auth, org_id).await?;
    Ok(flow.self_service_allowed())
}

/// Whether `user_id` may get a link by asking: `org_id`, where they ask, and
/// every organization of the account let them.
async fn may_reset(
    auth: &HekatekeyState,
    org_id: Option<Uuid>,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let theirs = auth.orgs.list_organizations_for_user(user_id).await;
    let theirs = theirs.map_err(|e| internal_error("listing a user's organizations", e))?;
    for org_id in theirs.into_iter().map(|org| org.org_id).chain(org_id) {
        if !self_service_reset_allowed(auth, org_id).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn org_reset_link_ttl(auth: &HekatekeyState, org_id: Uuid) -> Result<Duration, ApiError> {
    let flow =
        crate::keycloak::admin::authentication_flows::reset_credentials_flow(auth, org_id).await?;
    if let Some(secs) = flow.email_link_ttl_seconds {
        return Ok(Duration::seconds(secs));
    }
    user_reset_ttl(auth, org_id).await
}

/// How long a reset link `user_id` asks for is good: `org_id`'s own, or the
/// shortest among the account's organizations when none is named.
/// `actionTokenGeneratedByUserLifespan.reset-credentials`, when it is an
/// integer from 60 to 86400, replaces that organization's user lifespan.
async fn link_ttl(
    auth: &HekatekeyState,
    org_id: Option<Uuid>,
    user_id: Uuid,
) -> Result<Duration, ApiError> {
    if let Some(org_id) = org_id {
        return org_reset_link_ttl(auth, org_id).await;
    }
    let mut shortest: Option<Duration> = None;
    for organization in super::routes::active_organizations(auth, user_id).await? {
        let ttl = org_reset_link_ttl(auth, organization.organization_id).await?;
        shortest = Some(shortest.map_or(ttl, |shortest| shortest.min(ttl)));
    }
    match shortest {
        Some(ttl) => Ok(ttl),
        None => Ok(auth.global_settings().await?.user_link_ttl),
    }
}

/// The reset link `org_id` gives a user who asks: the per-action override,
/// or the user lifespan when that attribute is absent, blank, or not an
/// integer in range.
async fn user_reset_ttl(auth: &HekatekeyState, org_id: Uuid) -> Result<Duration, ApiError> {
    let settings = auth.org_settings(org_id).await?;
    let document = auth
        .keycloak()
        .realm_document(org_id)
        .await
        .map_err(|e| internal_error("password reset: reading the realm", e))?;
    let attributes = document
        .get("attributes")
        .and_then(serde_json::Value::as_object);
    let lasting = hekatekey_identity::keycloak_realm::reset_credentials_lifespan(attributes)
        .ok()
        .flatten();
    Ok(match lasting {
        Some(seconds) => Duration::seconds(seconds),
        None => settings.user_link_ttl,
    })
}

/// What became of a request for a reset link. Whoever asked for their own
/// must not be able to tell these apart.
pub(crate) enum ResetMail {
    Sent,
    /// The account had as many as it may within the hour.
    TooMany,
    /// The account or the deployment has no use for one.
    Pointless,
}

/// Where a link for `user` is mailed.
pub(crate) async fn address_of(
    auth: &HekatekeyState,
    user: &User,
) -> Result<Option<String>, ApiError> {
    if user.email.is_some() {
        return Ok(user.email.clone());
    }
    // Only fall back to the directory email when the directory itself is
    // writable; an UNSYNCED directory's SCIM document is locally editable.
    if matches!(keeper(auth, user.user_id).await?, Keeper::Directory(..)) {
        return super::sign_in_name::directory_email(&auth.storage, None, user.user_id)
            .await
            .map_err(|e| internal_error("password reset: reading the email", e));
    }
    Ok(None)
}

/// Whether a link would still be mailed to where this one was.
async fn is_theirs(auth: &HekatekeyState, reset: &PasswordReset) -> Result<bool, ApiError> {
    let user = auth.orgs.get_user(reset.user_id).await;
    let user = user.map_err(|e| internal_error("password reset: reading the account", e))?;
    let address = address_of(auth, &user).await?;
    Ok(address.is_some_and(|address| address.to_lowercase() == reset.email.to_lowercase()))
}

/// The page a reset link opens.
pub(crate) enum ResetPage {
    /// The application's, at `publicUrl`.
    Application,
    /// This server's, under `issuer`, which goes on with the sign-in the link
    /// was asked for in if the browser still has it.
    Hosted {
        issuer: String,
        interaction: Option<Uuid>,
    },
}

/// What the message with a link says.
pub(crate) struct MailedLink<'a> {
    pub to: &'a str,
    pub link: &'a str,
    /// How long it is good for.
    pub minutes: i64,
    /// Whether the account has no password yet.
    pub first: bool,
}

/// Whether the administrators of `org_id` may let `user_id` choose a first
/// password: an account of theirs alone, not an operator's, with no other way
/// in. Asked when the link is sent and again when it is redeemed.
async fn awaits_first_password(
    auth: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let failed = |e| internal_error("reading how an account signs in", e);
    let storage = &auth.storage;
    let organizations = auth.orgs.list_organizations_for_user(user_id).await;
    let organizations = organizations.map_err(failed)?;
    if organizations.len() != 1 || organizations[0].org_id != org_id {
        return Ok(false);
    }
    let operator = storage.admin.is_platform_admin(user_id).await;
    if operator.map_err(failed)? || link_of(auth, user_id).await.map_err(failed)?.is_some() {
        return Ok(false);
    }
    if super::required_actions::has_credentials(auth, user_id)
        .await
        .map_err(failed)?
    {
        return Ok(false);
    }
    for links in [&storage.broker_identities, &storage.saml_identities] {
        let links = links.list_for_account(org_id, user_id).await;
        if !links.map_err(failed)?.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether the account is still one the link is for: one with a password to
/// replace, here or in its directory, or one that waits for its first.
async fn is_awaited(auth: &HekatekeyState, reset: &PasswordReset) -> Result<bool, ApiError> {
    if let Some(org_id) = reset.first_password_of {
        return awaits_first_password(auth, org_id, reset.user_id).await;
    }
    if reset.password_set_at.is_some() {
        return Ok(true);
    }
    let link = link_of(auth, reset.user_id).await;
    let link = link.map_err(|e| internal_error("password reset: directory lookup", e))?;
    Ok(link.is_some())
}

/// Everything `forgot` does after answering. `sent_by`: the organization
/// whose administrator sends the link, if it is not the user who asked.
pub(crate) async fn issue_password_reset(
    auth: &HekatekeyState,
    user: &User,
    lasting: Duration,
    sent_by: Option<Uuid>,
    page: &ResetPage,
    message: &(dyn Fn(&MailedLink) -> EmailMessage + Sync),
) -> Result<ResetMail, ApiError> {
    let email = address_of(auth, user).await?;
    let Some(email) = email.as_deref() else {
        tracing::info!(user_id = %user.user_id, "no password reset: the account has no email");
        return Ok(ResetMail::Pointless);
    };
    let settings = auth.global_settings().await?;
    let base_url = match page {
        ResetPage::Hosted { issuer, .. } => issuer.as_str(),
        ResetPage::Application => match settings.auth.public_url.as_deref() {
            Some(base_url) => base_url,
            None => {
                tracing::warn!(
                    "the publicUrl setting is empty: password reset links cannot be sent"
                );
                return Ok(ResetMail::Pointless);
            }
        },
    };
    let from_directory = link_of(auth, user.user_id)
        .await
        .map_err(|e| internal_error("password reset: directory lookup", e))?
        .is_some();
    let mut first_password_of = None;
    if from_directory {
        if matches!(keeper(auth, user.user_id).await?, Keeper::ReadOnly) {
            return Ok(ResetMail::Pointless);
        }
    } else {
        match auth.credentials.get_password_hash(user.user_id).await {
            Ok(_) => {}
            // Only an administrator's link creates one.
            Err(e) if e.is_not_found() => match sent_by {
                Some(org_id) if awaits_first_password(auth, org_id, user.user_id).await? => {
                    first_password_of = Some(org_id)
                }
                _ => return Ok(ResetMail::Pointless),
            },
            Err(e) => return Err(internal_error("password reset: credential lookup", e)),
        }
    }
    let since = Utc::now() - Duration::minutes(PASSWORD_RESET_WINDOW_MINUTES);
    let recent = auth
        .password_resets
        .count_password_resets_since(user.user_id, since)
        .await
        .map_err(|e| internal_error("password reset: counting requests", e))?;
    if !may_request_password_reset(recent, DEFAULT_MAX_PASSWORD_RESETS_PER_WINDOW) {
        tracing::info!(user_id = %user.user_id, "password reset request over the cap, dropped");
        return Ok(ResetMail::TooMany);
    }
    // Before the token, which counts and replaces the one before: a mail
    // server that cannot be used costs neither.
    let mailer = mailer_of_account(auth, user.user_id, &settings)
        .await
        .map_err(|e| internal_error("password reset: choosing the mail server", e))?;

    let token = if sent_by.is_some() {
        generate_admin_password_reset_token()
    } else {
        generate_password_reset_token()
    };
    auth.password_resets
        .create_password_reset(
            user.user_id,
            email,
            &hash_password_reset_token(&token),
            lasting,
            first_password_of,
        )
        .await
        .map_err(|e| internal_error("password reset: creating the token", e))?;

    let path = match page {
        ResetPage::Application => password_reset_path(&token),
        ResetPage::Hosted { interaction, .. } => hosted_password_reset_path(&token, *interaction),
    };
    let link = public_link(base_url, &path);
    let message = message(&MailedLink {
        to: email,
        link: &link,
        minutes: lasting.num_minutes(),
        first: first_password_of.is_some(),
    });
    mailer
        .send(&message)
        .await
        .map_err(|e| internal_error("password reset: sending the email", e))?;
    tracing::info!(user_id = %user.user_id, "password reset requested");
    Ok(ResetMail::Sent)
}

/// Set a new password with the token from a reset link. Signs the account
/// out everywhere.
#[utoipa::path(
    post,
    path = "/auth/password/reset",
    security(()),
    tag = "auth",
    request_body = ResetPasswordRequest,
    responses(
        (status = 204, description = "Password changed; every session of the account is signed out"),
        (status = 400, description = "Invalid, expired or already used link, or an invalid new password", body = ErrorResponse),
        (status = 403, description = "Cross-site request", body = ErrorResponse),
        (status = 429, description = "Too many requests from this address, or tries with this link; see Retry-After", body = ErrorResponse),
        (status = 502, description = "The user's directory did not confirm the password: it may hold, and every session is signed out", body = ErrorResponse),
        (status = 503, description = "The rate limiter or the user's directory cannot be reached; nothing was changed", body = ErrorResponse),
    )
)]
pub async fn reset_password(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
    Json(body): Json<ResetPasswordRequest>,
) -> Result<Response, ApiError> {
    if !is_same_origin(&headers) {
        return Err(forbidden_cross_site());
    }
    match redeem(&state, &client, &body.token, body.new_password).await {
        Ok(_) => {}
        Err(NotReset::Link) => return Err(invalid_link()),
        Err(NotReset::Limited(refused)) => return Ok(refused),
        Err(NotReset::Password(e) | NotReset::Directory(e) | NotReset::Failed(e)) => return Err(e),
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        clear_session_cookie(&state.global_settings().await?.auth),
    );
    Ok(response)
}

/// Why a reset link did not set a password.
pub(crate) enum NotReset {
    /// It is not a link, or not a good one any more.
    Link,
    /// Too many tries; the answer that says so.
    Limited(Response),
    /// The password does not meet the rules, as the error says.
    Password(ApiError),
    /// The user's directory did not take it.
    Directory(ApiError),
    Failed(ApiError),
}

impl From<ApiError> for NotReset {
    fn from(e: ApiError) -> Self {
        NotReset::Failed(e)
    }
}

/// The reset `token` is of, if it can still be redeemed, and what the account
/// was then. Spends nothing.
pub(crate) async fn open_reset(
    auth: &HekatekeyState,
    token: &str,
) -> Result<Option<(PasswordReset, Evidence)>, ApiError> {
    let token = token.trim();
    if !is_well_formed_password_reset_token(token) {
        return Ok(None);
    }
    let reset = match auth
        .password_resets
        .get_password_reset_by_token_hash(&hash_password_reset_token(token))
        .await
    {
        Ok(reset) => reset,
        Err(e) if e.status_code() == 404 => return Ok(None),
        Err(e) => return Err(internal_error("password reset: token lookup", e)),
    };
    let evidence = Evidence::of_reset(&reset);
    if !password_reset_token_matches(token, &reset.token_hash)
        || password_reset_state(&reset, Utc::now()) != PasswordResetState::Pending
        || !evidence.holds(auth, reset.user_id, None).await?
        // Whatever ended before it was created.
        || super::admin_routes::user_disabled(auth, reset.user_id).await?
        || !is_theirs(auth, &reset).await?
        || !is_awaited(auth, &reset).await?
        || !reset_password_step_enabled(auth, &reset, token).await?
    {
        return Ok(None);
    }
    Ok(Some((reset, evidence)))
}

/// Whether `reset-password` remains enabled (and no unsupported `REQUIRED`
/// authenticator blocks the flow) in the bound `resetCredentialsFlow` of every
/// organization `reset.user_id` belongs to. Administrator-initiated
/// `execute-actions-email` `UPDATE_PASSWORD` tokens (cryptographically bound
/// by the hashed admin prefix) and first-password links bypass the
/// self-service `resetCredentialsFlow` gate.
async fn reset_password_step_enabled(
    auth: &HekatekeyState,
    reset: &PasswordReset,
    token: &str,
) -> Result<bool, ApiError> {
    if reset.first_password_of.is_some() || is_admin_password_reset_token(token) {
        return Ok(true);
    }
    let theirs = auth
        .orgs
        .list_organizations_for_user(reset.user_id)
        .await
        .map_err(|e| internal_error("listing a user's organizations", e))?;
    for org in theirs {
        let flow =
            crate::keycloak::admin::authentication_flows::reset_credentials_flow(auth, org.org_id)
                .await?;
        if !flow.reset_password_enabled || flow.has_unsupported_required {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Set the account's password to `new_password` with the `token` of a link,
/// and sign it out everywhere.
pub(crate) async fn redeem(
    auth: &HekatekeyState,
    client: &ClientContext,
    token: &str,
    new_password: String,
) -> Result<PasswordReset, NotReset> {
    if let Some(refused) = enforce_rate_limit(auth, "password_reset", client).await {
        return Err(NotReset::Limited(refused));
    }
    let Some((reset, evidence)) = open_reset(auth, token).await? else {
        return Err(NotReset::Link);
    };
    // One link is good for a few tries at a password the rules accept.
    let tries = RateLimitPolicy {
        max_requests: RESET_TRIES,
        window: Duration::minutes(DEFAULT_PASSWORD_RESET_TTL_MINUTES),
    };
    let link = reset.reset_id.to_string();
    let counted = count_request(auth, "password_reset_link", &link, client, tries).await;
    if let Err(refused) = counted {
        return Err(NotReset::Limited(refused.into_response()));
    }
    let checked = new_password::check(auth, Holder::Account(reset.user_id), &new_password).await;
    checked.map_err(|e| match e.status() {
        StatusCode::BAD_REQUEST => NotReset::Password(e),
        _ => NotReset::Failed(e),
    })?;

    // Refused before the token is spent.
    if matches!(keeper(auth, reset.user_id).await?, Keeper::ReadOnly) {
        return Err(NotReset::Directory(read_only()));
    }

    // The single conditional update that makes the token single-use: of two
    // concurrent redemptions, only one gets past here.
    let marked = auth
        .password_resets
        .mark_password_reset_used(reset.reset_id)
        .await
        .map_err(|e| internal_error("password reset: spending the token", e))?;
    if !marked {
        return Err(NotReset::Link);
    }

    if let Err(not_set) = set(auth, reset.user_id, new_password, evidence).await {
        if not_set.unchanged {
            // A directory with rules of its own: the link is for another try.
            let resets = &auth.password_resets;
            if let Err(e) = resets.unmark_password_reset_used(reset.reset_id).await {
                tracing::warn!(error = %e, "a password reset link that changed nothing is spent");
            }
        }
        let refused = ApiError::from(not_set);
        // Another password came first: the link was for the one before it.
        return Err(match refused.code {
            Some(crate::SIGN_IN_AGAIN) => NotReset::Link,
            _ => NotReset::Directory(refused),
        });
    }
    // The password has changed; failing to end the old sessions is a 500,
    // not a silent success, because a stolen session might still be alive.
    auth.tokens
        .refresh
        .revoke_families_for_user(reset.user_id, None)
        .await
        .map_err(|e| internal_error("password reset: revoking refresh tokens", e))?;
    let revoked = auth
        .sessions
        .revoke_all_sessions_for_user(reset.user_id)
        .await
        .map_err(|e| internal_error("password reset: revoking sessions", e))?;
    // A successful reset proves control of the address and ends any
    // lockout the forgotten password caused.
    super::login_hardening::clear_after_reset(auth, reset.user_id).await;
    super::required_actions::password_reset(auth, client, reset.user_id).await;
    if let Err(e) = auth
        .provider
        .oidc
        .verify_email(reset.user_id, &reset.email)
        .await
    {
        tracing::warn!(error = %e, "could not mark the email verified");
    }
    crate::ssf::events::credential_changed(
        auth,
        reset.user_id,
        hekatekey_identity::security_event::CredentialType::Password,
        hekatekey_identity::security_event::CredentialChangeType::Update,
        hekatekey_identity::security_event::InitiatingEntity::User,
        "The password was reset",
    )
    .await;
    if revoked > 0 {
        crate::ssf::events::sessions_revoked(
            auth,
            reset.user_id,
            crate::ssf::events::Audience::AllOrganizations,
            hekatekey_identity::security_event::InitiatingEntity::User,
            "Signed out everywhere because the password was reset",
        )
        .await;
    }
    // The link identified the account, not a session: no organization.
    record(
        auth,
        client
            .event(AuditEventType::PasswordChanged)
            .actor_user(reset.user_id)
            .target_user(reset.user_id)
            .metadata(serde_json::json!({
                "method": "reset_link",
                "signedOutElsewhere": revoked,
            })),
    )
    .await;
    tracing::info!(
        user_id = %reset.user_id,
        revoked_sessions = revoked,
        "password reset completed"
    );
    Ok(reset)
}
