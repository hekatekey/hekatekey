//! Keycloak's application-initiated actions: `kc_action` on a realm's
//! authorization request (`KC:server-spi-private/src/main/java/org/keycloak/models/Constants.java:119`)
//! runs one required action once the user is signed in, and the client
//! learns the outcome from `kc_action` and `kc_action_status` on the
//! redirect (`OIDCLoginProtocol.java:277-284`).
//!
//! As Keycloak:
//!
//! - the action runs after sign-in and before consent
//!   (`AuthenticationManager.nextRequiredAction`), on its own page
//!   (`/login/action`);
//! - a session older than the action's `maxAuthAge` (300 s,
//!   `Constants.KC_ACTION_MAX_AGE`) signs in again first
//!   (`OIDCLoginProtocol.isReAuthRequiredForKcAction`);
//! - `cancel-aia` on the form ends the action `cancelled`
//!   (`LoginActionsService.java:1292-1310`); completing it, `success`; an
//!   alias the server does not know, `error` without a page
//!   (`AuthenticationManager.java:1522-1528`). The code is issued in all
//!   three cases;
//! - declining the terms and conditions fails the request with
//!   `access_denied` (`TermsAndConditions.processAction` →
//!   `interruptionResponse`), and deleting the account ends on an
//!   "account deleted" page with no redirect (`DeleteAccount.processAction`).
//!
//! An action the organization demands ([`crate::auth::required_actions`])
//! has the same page, before there is a session and with no way to cancel;
//! one it has disabled ends `error`.
//!
//! `CONFIGURE_TOTP` sets up the one authenticator a Hekatekey account has:
//! with one already set up it ends `error`, or is done if it was demanded.
//! `VERIFY_EMAIL` is done at once for a verified address; otherwise the page
//! asks for a code sent to it, where Keycloak sends a link. `UPDATE_EMAIL`
//! sends a signed single-use confirmation to the new address and completes
//! only when that link is consumed.

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::mfa::SecondFactorCode;
use hekatekey_identity::org_store::User;
use hekatekey_identity::required_actions::RequiredAction;
use hekatekey_identity::role::Role;
use hekatekey_identity::security_event::{CredentialChangeType, CredentialType, InitiatingEntity};
use hekatekey_identity::webauthn::{
    build_registration_options, generate_challenge, normalize_label, verify_registration,
    NewWebAuthnCredential, RegistrationResponse, WebAuthnChallengeKind,
};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::auth::evidence::Evidence;
use crate::auth::federated::{
    is_impersonated, is_impersonated_session, is_restricted, is_restricted_session,
};
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::mfa_routes::{self, confirm_enrollment, Confirmed};
use crate::auth::new_password::{self, Holder};
use crate::auth::required_actions;
use crate::auth::HekatekeyState;
use crate::keycloak::account;
use crate::ldap::password::{self, Keeper};
use crate::oauth::authorize::{self, AuthorizationRequest, Flow, InteractionQuery, Step, Why};
use crate::oauth::interaction::{self, Interaction};
use crate::oauth::pages;
use crate::ui::email_code::{self, Unverified};
use crate::ui::i18n::Locale;
use crate::ui::templates::Page;
use crate::ApiError;

/// Keycloak's `Constants.KC_ACTION_MAX_AGE`, in seconds.
pub const KC_ACTION_MAX_AGE: i64 = 300;

/// The page's path.
const PATH: &str = "/login/action";

/// The user attribute the accepted terms are recorded in
/// (`TermsAndConditions.USER_ATTRIBUTE`).
const TERMS_ATTRIBUTE: &str = "terms_and_conditions";

/// The known action `request` initiates, if any.
pub(crate) fn requested(request: &AuthorizationRequest) -> Option<RequiredAction> {
    request.kc_action.as_deref().and_then(RequiredAction::parse)
}

fn older_than(auth_time: DateTime<Utc>, max_age: i64, now: DateTime<Utc>) -> bool {
    auth_time + Duration::seconds(max_age) < now
}

/// Whether a sign-in at `auth_time` is too old to run `action` now: Keycloak's
/// `maxAuthAge`, which for a password change the password rules of `org_id`
/// may set.
pub(crate) async fn needs_login(
    state: &HekatekeyState,
    action: RequiredAction,
    org_id: Uuid,
    auth_time: DateTime<Utc>,
) -> Result<bool, ApiError> {
    let mut max_age = KC_ACTION_MAX_AGE;
    if action == RequiredAction::UpdatePassword {
        let settings = state.org_settings(org_id).await?;
        max_age = settings.password_rules.max_auth_age().unwrap_or(max_age);
    }
    Ok(older_than(auth_time, max_age, Utc::now()))
}

/// The action's step, while the request initiates a known one that has no
/// outcome yet. Only in the browser: the headless API resumes in the
/// browser, which runs it then.
pub(crate) fn pending(
    flow: &Flow,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Option<Uuid>,
) -> Option<Step> {
    let action = requested(&flow.request)?;
    // Without an interaction, a live session signed its user in: the page
    // starts one.
    let interaction = flow.interaction.as_ref();
    if flow
        .browser
        .as_ref()
        .is_some_and(|session| is_impersonated(&session.amr))
        || interaction.is_some_and(|i| {
            i.state
                .authenticated
                .as_ref()
                .is_some_and(|a| is_impersonated(&a.amr))
        })
    {
        return None;
    }
    if interaction.is_some_and(|i| i.state.kc_action_status.is_some())
        || !flow.in_browser
        || session_id.is_none()
        || flow.request.prompt.none
    {
        return None;
    }
    Some(Step::RequiredAction {
        action,
        why: Why::Initiated,
        user_id,
        org_id,
    })
}

/// Whether `action` is the one credential change open to a user signed in
/// with a directory's password: that password, which opens no other
/// organization.
pub(crate) async fn directory_password(
    state: &HekatekeyState,
    action: RequiredAction,
    directory_user: Option<Uuid>,
) -> Result<bool, ApiError> {
    match directory_user.filter(|_| action == RequiredAction::UpdatePassword) {
        Some(user_id) => Ok(matches!(
            password::keeper(state, user_id).await?,
            Keeper::Directory(..)
        )),
        None => Ok(false),
    }
}

/// Answer the requested action with `error` instead of showing its page.
async fn refuse(state: &HekatekeyState, flow: &mut Flow) -> Result<(), ApiError> {
    if let Some(interaction) = flow.interaction.as_mut() {
        if interaction.state.kc_action_status.is_none() {
            interaction.state.kc_action_status = Some("error".to_string());
            interaction::save(state, interaction).await?;
        }
    }
    Ok(())
}

/// [`refuse`] a credential change: the sign-in is an identity provider's
/// word, which holds in one organization, and the account's credentials open
/// all of them. Except the password of `directory_user`, signed in with it.
pub(crate) async fn refuse_credential_change(
    state: &HekatekeyState,
    flow: &mut Flow,
    directory_user: Option<Uuid>,
) -> Result<(), ApiError> {
    match requested(&flow.request).filter(|action| action.changes_credentials()) {
        Some(action) if !directory_password(state, action, directory_user).await? => {
            refuse(state, flow).await
        }
        _ => Ok(()),
    }
}

/// [`refuse`] an action `org_id` has disabled.
pub(crate) async fn refuse_disabled(
    state: &HekatekeyState,
    flow: &mut Flow,
    org_id: Uuid,
) -> Result<(), ApiError> {
    let Some(action) = requested(&flow.request) else {
        return Ok(());
    };
    let actions = required_actions::realm_actions(state, org_id)
        .await
        .map_err(|e| crate::internal_error("reading required actions", e))?;
    match actions.get(action).enabled {
        true => Ok(()),
        false => refuse(state, flow).await,
    }
}

/// `kc_action` and `kc_action_status` for the client's redirect.
pub(crate) fn response_params(flow: &Flow) -> Vec<(&'static str, String)> {
    let Some(alias) = flow.request.kc_action.as_deref() else {
        return Vec::new();
    };
    let Some(action) = RequiredAction::parse(alias) else {
        return vec![("kc_action_status", "error".to_string())];
    };
    match flow
        .interaction
        .as_ref()
        .and_then(|i| i.state.kc_action_status.clone())
    {
        Some(status) => vec![
            ("kc_action", action.alias().to_string()),
            ("kc_action_status", status),
        ],
        None => Vec::new(),
    }
}

// ── the page ─────────────────────────────────────────────────────────────

/// The action an interaction is at.
struct At {
    interaction: Interaction,
    action: RequiredAction,
    why: Why,
    user_id: Uuid,
    org_id: Uuid,
    /// The session of the user this authorization runs in, if any yet.
    session_id: Option<Uuid>,
}

impl At {
    /// Whether the client asked for the action, rather than this server.
    fn initiated(&self) -> bool {
        requested(&self.interaction.state.request) == Some(self.action)
    }

    /// The session the user came with, if they did not sign in for this.
    fn reused_session(&self) -> Option<Uuid> {
        let signed_in = self.interaction.state.authenticated.is_some();
        self.session_id.filter(|_| !signed_in)
    }

    async fn is_restricted(&self, state: &HekatekeyState) -> Result<bool, ApiError> {
        match self.session_id {
            Some(sid) => is_restricted_session(state, sid).await,
            None => Ok(self
                .interaction
                .state
                .authenticated
                .as_ref()
                .is_none_or(|a| a.federated_org.is_some() || is_restricted(&a.amr))),
        }
    }

    fn is_demanded(&self) -> bool {
        self.why == Why::Demanded
    }

    /// Whether there is no sign-in without it.
    fn is_enforced(&self) -> bool {
        self.why != Why::Initiated
    }
}

/// The action the interaction is at, or the response for wherever it is
/// instead.
async fn at_action(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    interaction: Interaction,
) -> Result<(At, Vec<axum::http::HeaderValue>), Response> {
    let (mut flow, step) = pages::current_step(state, headers, client_ctx, interaction).await?;
    let Step::RequiredAction {
        action,
        why,
        user_id,
        org_id,
    } = step
    else {
        return Err(pages::elsewhere(flow, step));
    };
    let cookies = std::mem::take(&mut flow.cookies);
    let interaction = flow.interaction.take().expect("an interaction flow");
    let browser = flow
        .browser
        .filter(|session| session.user_id == user_id && interaction.state.authenticated.is_none());
    let session_id = interaction
        .state
        .session_id
        .or(browser.map(|session| session.session_id));
    let at = At {
        interaction,
        action,
        why,
        user_id,
        org_id,
        session_id,
    };
    Ok((at, cookies))
}

/// Keycloak `ClientSessionCode.isActionActive(USER)`: the required action
/// ends `accessCodeLifespanUserAction` seconds after the sign-in started.
/// The login interaction can still be open. One that would last longer than
/// that interaction ends with it, because the interaction is already gone.
async fn user_action_open(
    state: &HekatekeyState,
    headers: &HeaderMap,
    at: &At,
) -> Result<(), Response> {
    let settings = match state.org_settings(at.org_id).await {
        Ok(settings) => settings,
        Err(error) => return Err(error.into_response()),
    };
    let until = at.interaction.created_at + settings.oauth.user_action_ttl;
    if Utc::now() < until {
        return Ok(());
    }
    let locale = at
        .interaction
        .state
        .locale
        .as_deref()
        .and_then(Locale::from_tag)
        .unwrap_or_else(|| crate::ui::render::locale_for(headers, &[], None));
    Err(crate::ui::render::error_page(
        state,
        headers,
        Some(at.org_id),
        locale,
        "invalid_request",
        "error.interaction_expired",
    )
    .await)
}

/// The page is shown: who came with a session may take their time at it.
async fn opened(state: &HekatekeyState, at: &mut At) -> Result<(), ApiError> {
    let opened = at.reused_session().map(|session| (at.action, session));
    if opened.is_none() || at.interaction.state.action_opened == opened {
        return Ok(());
    }
    at.interaction.state.action_opened = opened;
    interaction::save(state, &at.interaction).await
}

/// The user did the action.
async fn done(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    at: At,
) -> Response {
    let (org_id, user_id) = (at.org_id, at.user_id);
    let completed =
        required_actions::completed(state, client_ctx, org_id, user_id, at.action).await;
    if let Err(e) = completed {
        return e.into_response();
    }
    finish(state, headers, client_ctx, at, "success").await
}

/// Record the outcome and continue the authorization.
async fn finish(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    at: At,
    status: &str,
) -> Response {
    // The client is told about the action it asked for, not about one the
    // organization, the user's directory or the password's age did.
    let asked = at.initiated();
    let mut interaction = at.interaction;
    let changed = at.action == RequiredAction::UpdatePassword
        && std::mem::take(&mut interaction.state.must_change_password);
    if asked {
        interaction.state.kc_action_status = Some(status.to_string());
    }
    if asked || changed {
        if let Err(e) = interaction::save(state, &interaction).await {
            return e.into_response();
        }
    }
    authorize::run_interaction(state, headers, client_ctx, interaction).await
}

async fn render(state: &HekatekeyState, headers: &HeaderMap, at: At, extra: Value) -> Response {
    let mut context = json!({ "action": {
        "alias": at.action.alias(),
        "initiated": !at.is_enforced(),
        "demanded": at.is_demanded(),
    } });
    if let (Some(base), Value::Object(extra)) = (context.as_object_mut(), extra) {
        base.extend(extra);
    }
    pages::render_step_page(
        state,
        headers,
        at.interaction,
        Page::RequiredAction,
        PATH,
        move |_| context,
        StatusCode::OK,
    )
    .await
}

/// Whether the interaction or backing session at `at` came from admin impersonation.
async fn is_at_impersonated(state: &HekatekeyState, at: &At) -> Result<bool, ApiError> {
    if at
        .interaction
        .state
        .authenticated
        .as_ref()
        .is_some_and(|a| is_impersonated(&a.amr))
    {
        return Ok(true);
    }
    match at.session_id {
        Some(sid) => is_impersonated_session(state, sid).await,
        None => Ok(false),
    }
}

/// The required action's page.
#[utoipa::path(get, path = "/login/action", security(()), tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn action_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    let interaction = match pages::load_or_expired(&state, &headers, &query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let (mut at, cookies) = match at_action(&state, &headers, &client_ctx, interaction).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    match is_at_impersonated(&state, &at).await {
        Ok(true) => {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "an impersonated session cannot perform account actions",
            )
            .into_response();
        }
        Err(e) => return e.into_response(),
        Ok(false) => {}
    }
    if let Err(response) = user_action_open(&state, &headers, &at).await {
        return interaction::with_cookies(response, cookies);
    }
    if let Err(e) = opened(&state, &mut at).await {
        return e.into_response();
    }
    let response = match at.action {
        RequiredAction::VerifyEmail => email_page(&state, &headers, &client_ctx, at).await,
        RequiredAction::ConfigureTotp => totp_page(&state, &headers, &client_ctx, at).await,
        RequiredAction::WebAuthnRegister => webauthn_page(&state, &headers, &client_ctx, at).await,
        RequiredAction::UpdateProfile => {
            match (
                account::member(&state, at.org_id, at.user_id).await,
                state.org_settings(at.org_id).await,
            ) {
                (Ok(record), Ok(settings)) => {
                    let mut profile = account::profile_fields(&record);
                    profile["editUsernameAllowed"] = json!(
                        settings.edit_username_allowed && !settings.registration_email_as_username
                    );
                    render(&state, &headers, at, json!({ "profile": profile })).await
                }
                (Err(e), _) | (_, Err(e)) => e.into_response(),
            }
        }
        _ => render(&state, &headers, at, json!({})).await,
    };
    interaction::with_cookies(response, cookies)
}

/// `VERIFY_EMAIL`: a code to the account's address, unless the address is
/// verified already.
async fn email_page(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    mut at: At,
) -> Response {
    let address = match email_code::unverified_address(state, at.org_id, at.user_id).await {
        Ok(Unverified::Address { address, .. }) => address,
        Ok(Unverified::Nothing) => return done(state, headers, client_ctx, at).await,
        // Asked for by the client: nobody demands it of who has none.
        Ok(Unverified::NoAddress) => return finish(state, headers, client_ctx, at, "error").await,
        Err(e) => return e.into_response(),
    };
    if !email_code::is_waiting(&at.interaction, &address) {
        let sent = email_code::send(state, client_ctx, &mut at.interaction, at.user_id, &address);
        match sent.await {
            Ok(None) => {}
            Ok(Some(problem)) => at.interaction.state.flash = Some(problem.to_string()),
            Err(e) => return e.into_response(),
        }
    }
    let verify = json!({ "verify": { "address": address } });
    render(state, headers, at, verify).await
}

/// The form of [`email_page`]: another code, or the one that was sent.
async fn verify_email(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    at: &mut At,
    code: &str,
    again: bool,
) -> Result<Done, ApiError> {
    let (org_id, user_id) = (at.org_id, at.user_id);
    let unverified = email_code::unverified_address(state, org_id, user_id).await?;
    let (address, of_account) = match unverified {
        Unverified::Address {
            address,
            of_account,
        } => (address, of_account),
        Unverified::Nothing => return Ok(Done::Success),
        Unverified::NoAddress => return Ok(Done::Again("action.error.email_code")),
    };
    let interaction = &mut at.interaction;
    if again {
        let sent = email_code::send(state, client_ctx, interaction, user_id, &address).await?;
        return Ok(Done::Again(sent.unwrap_or("action.email_sent_again")));
    }
    if let Some(problem) = email_code::check(state, client_ctx, interaction, &address, code).await {
        return Ok(Done::Again(problem));
    }
    if !email_code::verified(state, org_id, user_id, &address, of_account).await? {
        // Changed meanwhile: the page sends a code to the new one.
        return Ok(Done::Again("action.error.email_code"));
    }
    Ok(Done::Success)
}

/// `CONFIGURE_TOTP`: a new secret to add to the authenticator app.
async fn totp_page(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    at: At,
) -> Response {
    let another = match state.hardening.mfa.is_totp_enabled(at.user_id).await {
        Ok(true) if at.is_demanded() => return done(state, headers, client_ctx, at).await,
        Ok(enabled) => enabled,
        Err(e) => return crate::internal_error("reading MFA status", e).into_response(),
    };
    if another {
        // Beside a device there is, one is only added by who proved a second
        // factor: a password alone would give itself one.
        match proved_second_factor(state, &at).await {
            Ok(true) => {}
            Ok(false) => return finish(state, headers, client_ctx, at, "error").await,
            Err(e) => return e.into_response(),
        }
    }
    // Never overwrite a pending enrollment for a sign-in that has ended.
    match evidence_of(state, &at.interaction, at.user_id, at.org_id, at.session_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return authorize::run_interaction(state, headers, client_ctx, at.interaction).await
        }
        Err(e) => return e.into_response(),
    }
    let account = (at.user_id, at.org_id);
    let started = match mfa_routes::start_enrollment(state, account, another).await {
        Ok(Some(started)) => started,
        // As many as there may be, or one was added meanwhile.
        Ok(None) => return finish(state, headers, client_ctx, at, "error").await,
        Err(e) => return e.into_response(),
    };
    // The secret is for the sign-in that began it: none is shown to one that
    // has ended by now.
    match evidence_of(state, &at.interaction, at.user_id, at.org_id, at.session_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return authorize::run_interaction(state, headers, client_ctx, at.interaction).await
        }
        Err(e) => return e.into_response(),
    }
    let qr = super::qr::encode_svg(&started.otpauth_url);
    let totp = json!({
        "totp": {
            "secret": started.enrollment.secret_base32,
            "url": started.otpauth_url,
            "qr": qr,
            "another": another,
            "parameters": started.parameters(),
        }
    });
    render(state, headers, at, totp).await
}

/// Whether the sign-in this runs in proved a second factor.
async fn proved_second_factor(state: &HekatekeyState, at: &At) -> Result<bool, ApiError> {
    if let Some(done) = &at.interaction.state.authenticated {
        return Ok(mfa_routes::may_add_another(&done.amr));
    }
    let Some(session_id) = at.session_id else {
        return Ok(false);
    };
    let session = state.provider.oidc.session_authentication(session_id).await;
    let session =
        session.map_err(|e| crate::internal_error("reading the session's authentication", e))?;
    Ok(session.is_some_and(|session| mfa_routes::may_add_another(&session.amr)))
}

/// The account, and what an authenticator calls it.
async fn account_label(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(User, String), ApiError> {
    let user = state
        .orgs
        .get_user(user_id)
        .await
        .map_err(|e| crate::internal_error("loading the user", e))?;
    let label = crate::auth::sign_in_name::label(state, org_id, &user).await?;
    Ok((user, label))
}

/// `webauthn-register`: issue a WebAuthn registration challenge for the page.
async fn webauthn_page(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    at: At,
) -> Response {
    let (user_id, org_id) = (at.user_id, at.org_id);
    let (rp, cfg) = match crate::auth::webauthn_routes::resolve_relying_party(state).await {
        Ok(resolved) => resolved,
        // Nobody can do it here, and it is not to be skipped.
        Err(e) if at.is_demanded() => return e.into_response(),
        Err(_) => return finish(state, headers, client_ctx, at, "error").await,
    };
    let (user, label) = match account_label(state, org_id, user_id).await {
        Ok(found) => found,
        Err(e) => return e.into_response(),
    };
    let existing = match state
        .storage
        .webauthn
        .list_credentials_for_account(user_id)
        .await
    {
        Ok(list) => list,
        Err(e) => return crate::internal_error("listing passkeys", e).into_response(),
    };
    match evidence_of(state, &at.interaction, user_id, org_id, at.session_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return authorize::run_interaction(state, headers, client_ctx, at.interaction).await
        }
        Err(e) => return e.into_response(),
    }
    let challenge = match state
        .storage
        .webauthn
        .create_challenge(
            &generate_challenge(),
            WebAuthnChallengeKind::Registration,
            Some(user_id),
            Some(org_id),
            cfg.require_user_verification,
            cfg.challenge_ttl,
        )
        .await
    {
        Ok(ch) => ch,
        Err(e) => {
            return crate::internal_error("starting WebAuthn registration", e).into_response()
        }
    };
    let options = build_registration_options(
        &rp,
        user_id,
        &label,
        user.display_name.as_deref(),
        &challenge.challenge,
        &existing,
        cfg.require_user_verification,
        false,
        cfg.challenge_ttl,
    );
    let options_json = serde_json::to_string(&options).unwrap_or_else(|_| "{}".to_string());
    render(
        state,
        headers,
        at,
        json!({
            "webauthn": {
                "challengeId": challenge.id,
                "challenge": challenge.challenge,
                "optionsJson": options_json,
            }
        }),
    )
    .await
}

/// Submit the required action's form.
#[utoipa::path(post, path = "/login/action", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, execution (the alias of the action), its fields, or cancel-aia"),
    responses((status = 303, description = "To the client, or back to the form with an error"),
              (status = 200, description = "The account was deleted", content_type = "text/html", body = String)))]
pub async fn action_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = pages::form(&body);
    let interaction = match pages::posted_interaction(&state, &headers, &params).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let (mut at, cookies) = match at_action(&state, &headers, &client_ctx, interaction).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    match is_at_impersonated(&state, &at).await {
        Ok(true) => {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "an impersonated session cannot perform account actions",
            )
            .into_response();
        }
        Err(e) => return e.into_response(),
        Ok(false) => {}
    }
    if let Err(response) = user_action_open(&state, &headers, &at).await {
        return interaction::with_cookies(response, cookies);
    }
    let (action, user_id, org_id) = (at.action, at.user_id, at.org_id);
    // A form of another action, sent twice or from an earlier page, says
    // nothing about this one.
    let of = params.get("execution").ok().flatten();
    if of != Some(action.alias()) {
        let next = pages::to_step(&state, &at.interaction, PATH).await;
        return interaction::with_cookies(next, cookies);
    }
    let field = |name: &str| {
        params
            .get(name)
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_string()
    };
    let present = |name: &str| params.get(name).ok().flatten().is_some();
    let cancelled = action != RequiredAction::TermsAndConditions && present("cancel-aia");
    let response = if cancelled && !at.is_enforced() {
        finish(&state, &headers, &client_ctx, at, "cancelled").await
    } else {
        let outcome = match action {
            // No sign-in without it.
            _ if cancelled => Ok(Done::Declined),
            RequiredAction::UpdatePassword => {
                update_password(
                    &state,
                    &client_ctx,
                    &mut at.interaction,
                    user_id,
                    org_id,
                    at.session_id,
                    &field("password-new"),
                    &field("password-confirm"),
                    present("logout-sessions"),
                )
                .await
            }
            RequiredAction::UpdateProfile => {
                let mut body = Map::new();
                for name in ["email", "firstName", "lastName"] {
                    body.insert(name.into(), Value::String(field(name)));
                }
                if present("username") {
                    body.insert("username".into(), Value::String(field("username")));
                }
                let restricted = match at.is_restricted(&state).await {
                    Ok(restricted) => restricted,
                    Err(e) => return e.into_response(),
                };
                let acting_as = if restricted {
                    Role::Member
                } else {
                    Role::Owner
                };
                let updated = account::update_profile(
                    &state,
                    org_id,
                    user_id,
                    at.reused_session(),
                    acting_as,
                    client_ctx.clone(),
                    &body,
                );
                match updated.await {
                    Ok(Ok(())) => Ok(Done::Success),
                    Ok(Err(errors)) if errors.iter().any(|e| e.field == "email") => {
                        Ok(Done::Again("action.error.email"))
                    }
                    Ok(Err(errors)) if errors.iter().any(|e| e.field == "username") => {
                        Ok(Done::Again("action.error.username"))
                    }
                    Err(e) if e.code == Some(crate::SIGN_IN_AGAIN) => Ok(Done::Ended),
                    Err(e) if e.status == StatusCode::CONFLICT => {
                        Ok(Done::Again("action.error.username_taken"))
                    }
                    Ok(Err(_)) | Err(_) => Ok(Done::Again("action.error.profile")),
                }
            }
            RequiredAction::ConfigureTotp => {
                configure_totp(
                    &state,
                    &client_ctx,
                    &mut at.interaction,
                    (user_id, org_id),
                    at.session_id,
                    (&field("totp"), &field("userLabel")),
                )
                .await
            }
            RequiredAction::WebAuthnRegister => {
                register_webauthn(
                    &state,
                    &client_ctx,
                    &at.interaction,
                    user_id,
                    org_id,
                    at.session_id,
                    &field("challenge-id"),
                    &field("credential-id"),
                    &field("client-data-json"),
                    &field("attestation-object"),
                    &field("transports"),
                    &field("label"),
                )
                .await
            }
            RequiredAction::TermsAndConditions if present("cancel") => {
                terms(&state, org_id, user_id, false).await
            }
            RequiredAction::TermsAndConditions if present("accept") => {
                terms(&state, org_id, user_id, true).await
            }
            RequiredAction::TermsAndConditions => Ok(Done::Again("action.error.choose")),
            RequiredAction::DeleteAccount if !present("confirm") => {
                Ok(Done::Again("action.error.choose"))
            }
            RequiredAction::DeleteAccount => {
                delete_account(
                    &state,
                    &client_ctx,
                    &at.interaction,
                    user_id,
                    org_id,
                    at.session_id,
                )
                .await
            }
            RequiredAction::UpdateEmail => {
                let restricted = match at.is_restricted(&state).await {
                    Ok(restricted) => restricted,
                    Err(e) => return e.into_response(),
                };
                if restricted {
                    Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        "you signed in through your organization's identity provider; sign in \
                         directly to update your email",
                    ))
                } else {
                    match crate::ui::update_email::request(
                        &state,
                        org_id,
                        user_id,
                        false,
                        &field("email"),
                    )
                    .await
                    {
                        Ok(crate::ui::update_email::RequestOutcome::Sent) => {
                            if let Err(e) = end_sign_in(&state, &mut at.interaction).await {
                                return e.into_response();
                            }
                            Ok(Done::Ended)
                        }
                        Ok(crate::ui::update_email::RequestOutcome::Unchanged) => Ok(Done::Success),
                        Ok(crate::ui::update_email::RequestOutcome::Invalid) => {
                            Ok(Done::Again("action.error.email"))
                        }
                        Err(e) => Err(e),
                    }
                }
            }
            RequiredAction::VerifyEmail => {
                let (code, again) = (field("code"), present("resend"));
                verify_email(&state, &client_ctx, &mut at, &code, again).await
            }
        };
        match outcome {
            Ok(Done::Success) => done(&state, &headers, &client_ctx, at).await,
            Ok(Done::Again(key)) => {
                // CONFIGURE_TOTP: the page shows a new secret.
                pages::back_to(&state, &mut at.interaction, PATH, key).await
            }
            Ok(Done::AgainMessage(flash)) => {
                pages::back_to(&state, &mut at.interaction, PATH, &flash).await
            }
            Ok(Done::Declined) => {
                at.interaction.state.denied = true;
                if let Err(e) = interaction::save(&state, &at.interaction).await {
                    return e.into_response();
                }
                authorize::run_interaction(&state, &headers, &client_ctx, at.interaction).await
            }
            Ok(Done::Ended) => {
                authorize::run_interaction(&state, &headers, &client_ctx, at.interaction).await
            }
            Ok(Done::Deleted) => {
                let gone = json!({ "action": { "alias": action.alias(), "deleted": true } });
                render(&state, &headers, at, gone).await
            }
            Err(e) => e.into_response(),
        }
    };
    interaction::with_cookies(response, cookies)
}

/// How a submitted action ended.
enum Done {
    Success,
    /// Back to the form, with this message.
    Again(&'static str),
    /// Back to the form, with an encoded structured flash message.
    AgainMessage(String),
    /// The terms were declined: `access_denied`.
    Declined,
    /// The sign-in has ended: the user signs in again.
    Ended,
    /// The account is gone: the "account deleted" page.
    Deleted,
}

/// Turn on the authenticator app whose secret the page showed.
async fn configure_totp(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    (user_id, org_id): (Uuid, Uuid),
    session_id: Option<Uuid>,
    (typed, label): (&str, &str),
) -> Result<Done, ApiError> {
    let SecondFactorCode::Totp(code) = &SecondFactorCode::classify(typed) else {
        return Ok(Done::Again("action.error.totp"));
    };
    let Some(evidence) = evidence_of(state, interaction, user_id, org_id, session_id).await? else {
        return Ok(Done::Ended);
    };
    let account = (user_id, org_id);
    match Box::pin(confirm_enrollment(
        state,
        client_ctx,
        account,
        (code, label),
        evidence.proof(),
    ))
    .await?
    {
        Confirmed::First => mfa_routes::enrolled(state, client_ctx, account, Some(0)).await,
        Confirmed::Another => mfa_routes::enrolled(state, client_ctx, account, None).await,
        Confirmed::LabelMissing | Confirmed::LabelTaken => {
            return Ok(Done::Again("action.error.totp_label"))
        }
        Confirmed::Wrong => return Ok(Done::Again("action.error.totp")),
        Confirmed::NotStarted => {
            if evidence_of(state, interaction, user_id, org_id, session_id)
                .await?
                .is_none()
            {
                return Ok(Done::Ended);
            }
            return Ok(Done::Again("action.error.totp"));
        }
        Confirmed::SignInEnded => return Ok(Done::Ended),
        Confirmed::TooManyTries => return Ok(Done::Again("login.error.rate_limited")),
    }
    second_factor_added(state, client_ctx, interaction, user_id, org_id, session_id).await
}

/// What this interaction proves, or without a sign-in of its own the session
/// it runs in; `None` if that has ended.
async fn evidence_of(
    state: &HekatekeyState,
    interaction: &Interaction,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Option<Uuid>,
) -> Result<Option<Evidence>, crate::ApiError> {
    let done = interaction.state.authenticated.as_ref();
    match (done.and_then(|done| done.evidence), session_id) {
        (Some(evidence), _) => {
            let holds = evidence.holds(state, user_id, Some(org_id)).await?;
            Ok(holds.then_some(evidence))
        }
        (None, Some(session_id)) => {
            Evidence::by_session(state, user_id, session_id, Some(org_id)).await
        }
        (None, None) => Ok(None),
    }
}

/// Go on with `renewed`, if the sign-in does.
async fn renew(
    state: &HekatekeyState,
    interaction: &mut Interaction,
    renewed: Evidence,
) -> Result<(), crate::ApiError> {
    if let Some(done) = interaction.state.authenticated.as_mut() {
        done.evidence = Some(renewed);
        interaction::save(state, interaction).await?;
    }
    Ok(())
}

/// End the sign-in this interaction was finishing, so the next step asks the
/// user to sign in again.
async fn end_sign_in(
    state: &HekatekeyState,
    interaction: &mut Interaction,
) -> Result<(), crate::ApiError> {
    if let Some(session_id) = interaction.state.session_id {
        match state.sessions.revoke_session(session_id).await {
            Err(e) if !e.is_not_found() => {
                return Err(crate::internal_error("ending a session", e));
            }
            _ => {}
        }
    }
    interaction.state.forget_sign_in();
    interaction.state.signs_in_again = true;
    interaction::save(state, interaction).await
}

/// The other sign-ins in progress did not prove the factor there is now.
async fn second_factor_added(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Option<Uuid>,
) -> Result<Done, crate::ApiError> {
    let renewed = match evidence_of(state, interaction, user_id, org_id, session_id).await? {
        Some(evidence) => evidence.end_others(state, user_id).await?,
        None => None,
    };
    let Some(renewed) = renewed else {
        required_actions::completed(
            state,
            client_ctx,
            org_id,
            user_id,
            RequiredAction::ConfigureTotp,
        )
        .await?;
        end_sign_in(state, interaction).await?;
        return Ok(Done::Ended);
    };
    if let Some(done) = interaction.state.authenticated.as_mut() {
        done.evidence = Some(renewed);
        if !done.amr.iter().any(|method| method == "otp") {
            done.amr.push("otp".to_string());
        }
        if !done.amr.iter().any(|method| method == "mfa") {
            done.amr.push("mfa".to_string());
        }
    } else {
        interaction.state.authenticated = Some(crate::oauth::interaction::Authenticated {
            user_id,
            auth_time: Utc::now(),
            amr: hekatekey_identity::oidc::amr_for(Some("totp")),
            federated_org: None,
            evidence: Some(renewed),
            primary_otp_channel: None,
            execution_times: std::collections::BTreeMap::new(),
        });
    }
    interaction::save(state, interaction).await?;
    Ok(Done::Success)
}

/// `UpdatePassword.processAction`: the two fields must match, the password
/// pass the policy; "sign out from other devices" (checked by default)
/// ends every session of the user but `session_id`, this one.
#[allow(clippy::too_many_arguments)]
async fn update_password(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Option<Uuid>,
    new: &str,
    confirm: &str,
    logout_sessions: bool,
) -> Result<Done, ApiError> {
    if new != confirm {
        return Ok(Done::Again("action.error.password_mismatch"));
    }
    if login_hardening::enforce_rate_limit(state, "password", client_ctx)
        .await
        .is_some()
    {
        return Ok(Done::Again("login.error.rate_limited"));
    }
    match new_password::check_violations(state, Holder::Account(user_id), new).await? {
        Ok(()) => {}
        Err(violations) => {
            return Ok(Done::AgainMessage(super::password_errors::encode_flash(
                &violations,
            )));
        }
    }
    let Some(evidence) = evidence_of(state, interaction, user_id, org_id, session_id).await? else {
        return Ok(Done::Ended);
    };
    let renewed = match password::set(state, user_id, new.to_string(), evidence).await {
        Ok(renewed) => renewed,
        Err(e)
            if e.error.status() == StatusCode::FORBIDDEN
                && !evidence.holds(state, user_id, Some(org_id)).await? =>
        {
            return Ok(Done::Ended)
        }
        // The directory's own policy.
        Err(e) if e.error.status() == StatusCode::BAD_REQUEST => {
            return Ok(Done::Again("action.error.password_refused"))
        }
        Err(e) => return Err(e.into()),
    };
    // Changed, whether or not the sign-in goes on.
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::PasswordChanged)
            .org(org_id)
            .actor_user(user_id)
            .target_user(user_id)
            .metadata(json!({ "method": "kc_action" })),
    )
    .await;
    crate::ssf::events::credential_changed(
        state,
        user_id,
        hekatekey_identity::security_event::CredentialType::Password,
        hekatekey_identity::security_event::CredentialChangeType::Update,
        InitiatingEntity::User,
        "The password was updated (kc_action UPDATE_PASSWORD)",
    )
    .await;
    if logout_sessions {
        state
            .tokens
            .refresh
            .revoke_families_for_user(user_id, session_id)
            .await
            .map_err(|e| crate::internal_error("revoking refresh tokens", e))?;
        let sessions = state
            .sessions
            .list_active_sessions_for_user(user_id)
            .await
            .map_err(|e| crate::internal_error("listing sessions", e))?;
        let others = sessions.iter().filter(|s| Some(s.session_id) != session_id);
        for session in others {
            if state
                .sessions
                .revoke_session(session.session_id)
                .await
                .is_ok()
            {
                crate::ssf::events::session_revoked(
                    state,
                    user_id,
                    session.org_id,
                    session.session_id,
                    InitiatingEntity::User,
                    "Signed out after a password update",
                )
                .await;
            }
        }
    }
    let Some(renewed) = renewed else {
        required_actions::completed(
            state,
            client_ctx,
            org_id,
            user_id,
            RequiredAction::UpdatePassword,
        )
        .await?;
        end_sign_in(state, interaction).await?;
        return Ok(Done::Ended);
    };
    renew(state, interaction, renewed).await?;
    Ok(Done::Success)
}

/// `webauthn-register`: verify and store a submitted passkey attestation.
#[allow(clippy::too_many_arguments)]
async fn register_webauthn(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &Interaction,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Option<Uuid>,
    challenge_id: &str,
    credential_id: &str,
    client_data_json: &str,
    attestation_object: &str,
    transports_csv: &str,
    raw_label: &str,
) -> Result<Done, ApiError> {
    if evidence_of(state, interaction, user_id, org_id, session_id)
        .await?
        .is_none()
    {
        return Ok(Done::Ended);
    }
    let Ok((rp, _cfg)) = crate::auth::webauthn_routes::resolve_relying_party(state).await else {
        return Ok(Done::Again("action.error.webauthn"));
    };
    let Ok(parsed_id) = Uuid::parse_str(challenge_id.trim()) else {
        return Ok(Done::Again("action.error.webauthn"));
    };
    let Some(challenge) = state
        .storage
        .webauthn
        .consume_challenge(parsed_id, WebAuthnChallengeKind::Registration, Utc::now())
        .await
        .map_err(|e| crate::internal_error("consuming WebAuthn challenge", e))?
    else {
        return Ok(Done::Again("action.error.webauthn"));
    };
    if challenge.account_id != Some(user_id) {
        return Ok(Done::Again("action.error.webauthn"));
    }
    let transports: Vec<String> = transports_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let id = Some(credential_id.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let Ok(verified) = verify_registration(
        &rp,
        &challenge.challenge,
        challenge.require_user_verification,
        &RegistrationResponse {
            id,
            client_data_json: client_data_json.trim().to_string(),
            attestation_object: attestation_object.trim().to_string(),
            transports,
        },
    ) else {
        return Ok(Done::Again("action.error.webauthn"));
    };
    if evidence_of(state, interaction, user_id, org_id, session_id)
        .await?
        .is_none()
    {
        return Ok(Done::Ended);
    }
    let label = normalize_label(Some(raw_label)).unwrap_or_else(|_| "Passkey".to_string());
    let stored = match state
        .storage
        .webauthn
        .create_credential(NewWebAuthnCredential {
            account_id: user_id,
            credential_id: verified.credential_id,
            public_key_cose: verified.public_key_cose,
            algorithm: verified.algorithm,
            sign_count: verified.sign_count,
            transports: verified.transports.clone(),
            label,
            passwordless: true,
            backup_eligible: verified.backup_eligible,
            backup_state: verified.backup_state,
        })
        .await
    {
        Ok(cred) => cred,
        Err(e) if e.status_code() == 400 => return Ok(Done::Again("action.error.webauthn")),
        Err(e) => return Err(crate::internal_error("storing passkey", e)),
    };
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::PasskeyRegistered)
            .org(org_id)
            .actor_user(user_id)
            .metadata(json!({
                "credentialId": stored.id,
                "algorithm": stored.algorithm.as_str(),
                "source": "kc_action",
            })),
    )
    .await;
    let cred_type = if stored.transports.iter().any(|t| t == "internal") {
        CredentialType::Fido2Platform
    } else {
        CredentialType::Fido2Roaming
    };
    crate::ssf::events::credential_changed(
        state,
        user_id,
        cred_type,
        CredentialChangeType::Create,
        InitiatingEntity::User,
        "A WebAuthn passkey was registered (kc_action webauthn-register)",
    )
    .await;
    Ok(Done::Success)
}

/// `TermsAndConditions.processAction`: accepting records the time (epoch
/// seconds) in the `terms_and_conditions` attribute; declining removes it.
async fn terms(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    accepted: bool,
) -> Result<Done, ApiError> {
    let current = state
        .keycloak()
        .user_attributes(org_id, &[user_id])
        .await
        .map_err(|e| crate::internal_error("reading user attributes", e))?
        .remove(&user_id);
    let mut attributes = match current {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    attributes.remove(&TERMS_ATTRIBUTE.to_uppercase());
    if accepted {
        attributes.insert(
            TERMS_ATTRIBUTE.into(),
            json!([Utc::now().timestamp().to_string()]),
        );
    } else {
        attributes.remove(TERMS_ATTRIBUTE);
    }
    state
        .keycloak()
        .set_user_attributes(org_id, user_id, &Value::Object(attributes))
        .await
        .map_err(|e| crate::internal_error("writing user attributes", e))?;
    Ok(if accepted {
        Done::Success
    } else {
        Done::Declined
    })
}

/// `DeleteAccount.processAction`: the user leaves the realm (their
/// sessions and tokens there end), and the interaction is over.
async fn delete_account(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &Interaction,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Option<Uuid>,
) -> Result<Done, ApiError> {
    if evidence_of(state, interaction, user_id, org_id, session_id)
        .await?
        .is_none()
    {
        return Ok(Done::Ended);
    }
    let ctx =
        account::self_service(state, org_id, user_id, Role::Admin, client_ctx.clone()).await?;
    // `DeleteAccount.processAction`: a failure shows the confirmation page
    // again with the error (an owner, for one, must hand over first).
    if let Err(e) = crate::scim::service::delete_user(&ctx, &user_id.to_string(), None).await {
        tracing::info!(error = %e, "the account could not be deleted");
        return Ok(Done::Again("action.error.delete"));
    }
    let _ = state
        .provider
        .oidc
        .complete_interaction(interaction.id, Utc::now())
        .await;
    Ok(Done::Deleted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_older_than_five_minutes_signs_in_again() {
        let now = Utc::now();
        let signed_in = |ago| now - Duration::seconds(ago);
        assert!(!older_than(signed_in(299), KC_ACTION_MAX_AGE, now));
        assert!(older_than(signed_in(301), KC_ACTION_MAX_AGE, now));
    }
}
