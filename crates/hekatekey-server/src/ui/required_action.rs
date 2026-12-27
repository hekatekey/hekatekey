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
//! Hekatekey has no per-realm required-action configuration: every action
//! below is enabled, and none is enforced (a user always may cancel).
//! `CONFIGURE_TOTP` sets up the one authenticator a Hekatekey account has:
//! with one already set up it ends `error`. `VERIFY_EMAIL` succeeds at
//! once for a verified address and ends `error` otherwise (Hekatekey sends
//! no verification email yet).

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::mfa::{otpauth_url_for, SecondFactorCode};
use hekatekey_identity::org_store::User;
use hekatekey_identity::role::Role;
use hekatekey_identity::security_event::{CredentialChangeType, CredentialType, InitiatingEntity};
use hekatekey_identity::webauthn::{
    build_registration_options, generate_challenge, normalize_label, verify_registration,
    NewWebAuthnCredential, RegistrationResponse, WebAuthnChallengeKind,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::auth::evidence::Evidence;
use crate::auth::federated::is_federated_session;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::new_password::{self, Holder};
use crate::auth::HekatekeyState;
use crate::keycloak::account;
use crate::ldap::password::{self, Keeper};
use crate::oauth::authorize::{self, AuthorizationRequest, Flow, InteractionQuery, Step};
use crate::oauth::interaction::{self, Interaction};
use crate::oauth::pages;
use crate::ui::templates::Page;
use crate::ApiError;

/// Keycloak's `Constants.KC_ACTION_MAX_AGE`, in seconds.
pub const KC_ACTION_MAX_AGE: i64 = 300;

/// The page's path.
const PATH: &str = "/login/action";

/// The user attribute the accepted terms are recorded in
/// (`TermsAndConditions.USER_ATTRIBUTE`).
const TERMS_ATTRIBUTE: &str = "terms_and_conditions";

/// A required action a client may initiate, by its Keycloak alias.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequiredAction {
    UpdatePassword,
    UpdateProfile,
    VerifyEmail,
    ConfigureTotp,
    WebAuthnRegister,
    TermsAndConditions,
    DeleteAccount,
}

impl RequiredAction {
    pub const ALL: [RequiredAction; 7] = [
        RequiredAction::UpdatePassword,
        RequiredAction::UpdateProfile,
        RequiredAction::VerifyEmail,
        RequiredAction::ConfigureTotp,
        RequiredAction::WebAuthnRegister,
        RequiredAction::TermsAndConditions,
        RequiredAction::DeleteAccount,
    ];

    /// Keycloak's alias (`UserModel.RequiredAction`, `DeleteAccount.PROVIDER_ID`).
    pub fn alias(self) -> &'static str {
        match self {
            RequiredAction::UpdatePassword => "UPDATE_PASSWORD",
            RequiredAction::UpdateProfile => "UPDATE_PROFILE",
            RequiredAction::VerifyEmail => "VERIFY_EMAIL",
            RequiredAction::ConfigureTotp => "CONFIGURE_TOTP",
            RequiredAction::WebAuthnRegister => "webauthn-register",
            RequiredAction::TermsAndConditions => "TERMS_AND_CONDITIONS",
            RequiredAction::DeleteAccount => "delete_account",
        }
    }

    /// The action an alias names (exactly, as Keycloak looks it up).
    pub fn parse(alias: &str) -> Option<RequiredAction> {
        Self::ALL.into_iter().find(|action| action.alias() == alias)
    }

    /// The known action `request` initiates, if any.
    pub fn requested(request: &AuthorizationRequest) -> Option<RequiredAction> {
        request.kc_action.as_deref().and_then(Self::parse)
    }

    /// Whether the action sets how the account signs in, which a federated
    /// session may not do (see [`crate::auth::federated`]).
    fn changes_credentials(self) -> bool {
        matches!(
            self,
            RequiredAction::UpdatePassword
                | RequiredAction::ConfigureTotp
                | RequiredAction::WebAuthnRegister
        )
    }

    /// Whether a sign-in at `auth_time` is too old to run the action now.
    pub fn needs_recent_login(self, auth_time: DateTime<Utc>, now: DateTime<Utc>) -> bool {
        self.older_than(auth_time, KC_ACTION_MAX_AGE, now)
    }

    fn older_than(self, auth_time: DateTime<Utc>, max_age: i64, now: DateTime<Utc>) -> bool {
        auth_time + Duration::seconds(max_age) < now
    }

    /// [`Self::needs_recent_login`], with the `maxAuthAge` of the password
    /// rules of `org_id` for a password change.
    pub(crate) async fn needs_login(
        self,
        state: &HekatekeyState,
        org_id: Uuid,
        auth_time: DateTime<Utc>,
    ) -> Result<bool, ApiError> {
        let now = Utc::now();
        if self == RequiredAction::UpdatePassword {
            let settings = state.org_settings(org_id).await?;
            if let Some(max_age) = settings.password_rules.max_auth_age() {
                return Ok(self.older_than(auth_time, max_age, now));
            }
        }
        Ok(self.needs_recent_login(auth_time, now))
    }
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
    let action = RequiredAction::requested(&flow.request)?;
    // Without an interaction, a live session signed its user in: the page
    // starts one.
    let interaction = flow.interaction.as_ref();
    if interaction.is_some_and(|i| i.state.kc_action_status.is_some())
        || !flow.in_browser
        || session_id.is_none()
        || flow.request.prompt.none
    {
        return None;
    }
    Some(Step::RequiredAction {
        action,
        user_id,
        org_id,
    })
}

/// The step for a password the organization's rules say has expired: its
/// change, which nobody asked for and nobody can put off
/// (`UpdatePassword.evaluateTriggers`).
pub(crate) fn password_expired(
    flow: &Flow,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Option<Uuid>,
) -> Step {
    if !flow.in_browser || session_id.is_none() {
        return Step::Resume;
    }
    Step::RequiredAction {
        action: RequiredAction::UpdatePassword,
        user_id,
        org_id,
    }
}

/// Whether the client asked for `action`, rather than this server.
fn initiated(interaction: &Interaction, action: RequiredAction) -> bool {
    RequiredAction::requested(&interaction.state.request) == Some(action)
}

/// Answer a requested credential change with `error` instead of showing its
/// page: the sign-in is an identity provider's word, which holds in one
/// organization, and the account's credentials open all of them. Except the
/// password of `directory_user`, signed in with it: that one opens no other.
pub(crate) async fn refuse_credential_change(
    state: &HekatekeyState,
    flow: &mut Flow,
    directory_user: Option<Uuid>,
) -> Result<(), crate::ApiError> {
    if !RequiredAction::requested(&flow.request).is_some_and(RequiredAction::changes_credentials) {
        return Ok(());
    }
    if let (Some(RequiredAction::UpdatePassword), Some(user_id)) =
        (RequiredAction::requested(&flow.request), directory_user)
    {
        if matches!(
            password::keeper(state, user_id).await?,
            Keeper::Directory(..)
        ) {
            return Ok(());
        }
    }
    if let Some(interaction) = flow.interaction.as_mut() {
        if interaction.state.kc_action_status.is_none() {
            interaction.state.kc_action_status = Some("error".to_string());
            interaction::save(state, interaction).await?;
        }
    }
    Ok(())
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
    user_id: Uuid,
    org_id: Uuid,
    /// The session of the user this authorization runs in, if any yet.
    session_id: Option<Uuid>,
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
        user_id,
        org_id,
    } = step
    else {
        return Err(pages::elsewhere(flow, step));
    };
    let cookies = std::mem::take(&mut flow.cookies);
    let interaction = flow.interaction.take().expect("an interaction flow");
    let browser = flow.browser.filter(|session| session.user_id == user_id);
    let session_id = interaction
        .state
        .session_id
        .or(browser.map(|session| session.session_id));
    let at = At {
        interaction,
        action,
        user_id,
        org_id,
        session_id,
    };
    Ok((at, cookies))
}

/// Record the outcome and continue the authorization.
async fn finish(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    mut interaction: Interaction,
    action: RequiredAction,
    status: &str,
) -> Response {
    // The client is told about the action it asked for, not about one the
    // user's directory or the password's age did.
    let demanded = std::mem::take(&mut interaction.state.must_change_password);
    let asked = initiated(&interaction, action);
    if asked {
        interaction.state.kc_action_status = Some(status.to_string());
    }
    if asked || demanded {
        if let Err(e) = interaction::save(state, &interaction).await {
            return e.into_response();
        }
    }
    authorize::run_interaction(state, headers, client_ctx, interaction).await
}

async fn render(
    state: &HekatekeyState,
    headers: &HeaderMap,
    interaction: Interaction,
    action: RequiredAction,
    extra: Value,
) -> Response {
    let initiated = initiated(&interaction, action);
    pages::render_step_page(
        state,
        headers,
        interaction,
        Page::RequiredAction,
        PATH,
        move |_| {
            let mut context =
                json!({ "action": { "alias": action.alias(), "initiated": initiated } });
            if let (Some(base), Value::Object(extra)) = (context.as_object_mut(), extra) {
                base.extend(extra);
            }
            context
        },
        StatusCode::OK,
    )
    .await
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
    let (at, cookies) = match at_action(&state, &headers, &client_ctx, interaction).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let At {
        mut interaction,
        action,
        user_id,
        org_id,
        session_id,
    } = at;
    let opened = session_id.filter(|_| interaction.state.authenticated.is_none());
    if let Some(opened) = opened.map(|session_id| (action, session_id)) {
        if interaction.state.action_opened != Some(opened) {
            interaction.state.action_opened = Some(opened);
            if let Err(e) = interaction::save(&state, &interaction).await {
                return e.into_response();
            }
        }
    }
    let response = match action {
        RequiredAction::VerifyEmail => {
            let verified = email_verified(&state, user_id).await.unwrap_or(false);
            let status = if verified { "success" } else { "error" };
            finish(&state, &headers, &client_ctx, interaction, action, status).await
        }
        RequiredAction::ConfigureTotp => {
            let at = At {
                interaction,
                action,
                user_id,
                org_id,
                session_id,
            };
            totp_page(&state, &headers, &client_ctx, at).await
        }
        RequiredAction::WebAuthnRegister => {
            webauthn_page(&state, &headers, &client_ctx, interaction, user_id, org_id).await
        }
        RequiredAction::UpdateProfile => match account::member(&state, org_id, user_id).await {
            Ok(record) => {
                let profile = account::profile_fields(&record);
                render(
                    &state,
                    &headers,
                    interaction,
                    action,
                    json!({ "profile": profile }),
                )
                .await
            }
            Err(e) => e.into_response(),
        },
        _ => render(&state, &headers, interaction, action, json!({})).await,
    };
    interaction::with_cookies(response, cookies)
}

async fn email_verified(
    state: &HekatekeyState,
    user_id: Uuid,
) -> Result<bool, hekatekey_core::Error> {
    let profile = state.storage.oidc.user_profile(user_id).await?;
    Ok(profile.and_then(|p| p.email_verified).unwrap_or(false))
}

/// `CONFIGURE_TOTP`: a new secret to add to the authenticator app.
async fn totp_page(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    at: At,
) -> Response {
    let At {
        interaction,
        user_id,
        org_id,
        session_id,
        ..
    } = at;
    match state.hardening.mfa.is_totp_enabled(user_id).await {
        Ok(true) => {
            let action = RequiredAction::ConfigureTotp;
            return finish(state, headers, client_ctx, interaction, action, "error").await;
        }
        Ok(false) => {}
        Err(e) => return crate::internal_error("reading MFA status", e).into_response(),
    }
    let enrollment = match state.hardening.mfa.enroll_totp(org_id, user_id).await {
        Ok(enrollment) => enrollment,
        Err(e) => return crate::internal_error("starting MFA enrollment", e).into_response(),
    };
    // The secret is for the sign-in that began it: none is shown to one that
    // has ended by now.
    match evidence_of(state, &interaction, user_id, session_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return authorize::run_interaction(state, headers, client_ctx, interaction).await
        }
        Err(e) => return e.into_response(),
    }
    let label = match account_label(state, org_id, user_id).await {
        Ok((_, label)) => label,
        Err(e) => return e.into_response(),
    };
    let issuer = match state.global_settings().await {
        Ok(settings) => settings.hardening.totp_issuer.clone(),
        Err(e) => return e.into_response(),
    };
    let url = otpauth_url_for(&enrollment.secret_base32, &issuer, &label).unwrap_or_default();
    render(
        state,
        headers,
        interaction,
        RequiredAction::ConfigureTotp,
        json!({ "totp": { "secret": enrollment.secret_base32, "url": url } }),
    )
    .await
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
    interaction: Interaction,
    user_id: Uuid,
    org_id: Uuid,
) -> Response {
    let (rp, cfg) = match crate::auth::webauthn_routes::resolve_relying_party(state).await {
        Ok(resolved) => resolved,
        Err(_) => {
            let action = RequiredAction::WebAuthnRegister;
            return finish(state, headers, client_ctx, interaction, action, "error").await;
        }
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
        interaction,
        RequiredAction::WebAuthnRegister,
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
                 description = "interaction, csrf, the action's fields, or cancel-aia"),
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
    let (at, cookies) = match at_action(&state, &headers, &client_ctx, interaction).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let At {
        mut interaction,
        action,
        user_id,
        org_id,
        session_id,
    } = at;
    let field = |name: &str| {
        params
            .get(name)
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_string()
    };
    let present = |name: &str| params.get(name).ok().flatten().is_some();
    let demanded = interaction.state.must_change_password;
    let cancelled = action != RequiredAction::TermsAndConditions && present("cancel-aia");
    let response = if cancelled && !demanded {
        finish(
            &state,
            &headers,
            &client_ctx,
            interaction,
            action,
            "cancelled",
        )
        .await
    } else {
        let outcome = match action {
            // No sign-in without it.
            _ if cancelled => Ok(Done::Declined),
            RequiredAction::UpdatePassword => {
                update_password(
                    &state,
                    &client_ctx,
                    &mut interaction,
                    session_id,
                    user_id,
                    org_id,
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
                let acting_as = match session_id {
                    Some(sid) => match is_federated_session(&state, sid).await {
                        Ok(true) => Role::Member,
                        Ok(false) => Role::Owner,
                        Err(e) => return e.into_response(),
                    },
                    None => Role::Member,
                };
                let updated = account::update_profile(
                    &state,
                    org_id,
                    user_id,
                    session_id.filter(|_| interaction.state.authenticated.is_none()),
                    acting_as,
                    client_ctx.clone(),
                    &body,
                );
                match updated.await {
                    Ok(Ok(())) => Ok(Done::Success),
                    Ok(Err(errors)) if errors.iter().any(|e| e.field == "email") => {
                        Ok(Done::Again("action.error.email"))
                    }
                    Ok(Err(_)) | Err(_) => Ok(Done::Again("action.error.profile")),
                }
            }
            RequiredAction::ConfigureTotp => match &SecondFactorCode::classify(&field("totp")) {
                SecondFactorCode::Totp(code) => match state
                    .hardening
                    .mfa
                    .confirm_totp_enrollment(user_id, code)
                    .await
                {
                    Ok(()) => {
                        second_factor_added(&state, &mut interaction, user_id, session_id).await
                    }
                    Err(e) if matches!(e.status_code(), 403 | 404) => {
                        Ok(Done::Again("action.error.totp"))
                    }
                    Err(e) => Err(crate::internal_error("confirming MFA enrollment", e)),
                },
                SecondFactorCode::Backup(_) => Ok(Done::Again("action.error.totp")),
            },
            RequiredAction::WebAuthnRegister => {
                register_webauthn(
                    &state,
                    &client_ctx,
                    user_id,
                    org_id,
                    &field("challenge-id"),
                    &field("credential-id"),
                    &field("client-data-json"),
                    &field("attestation-object"),
                    &field("transports"),
                    &field("label"),
                )
                .await
            }
            RequiredAction::TermsAndConditions => {
                terms(&state, org_id, user_id, !present("cancel")).await
            }
            RequiredAction::DeleteAccount => {
                delete_account(&state, &client_ctx, &interaction, user_id, org_id).await
            }
            // Resolved on the page, never posted.
            RequiredAction::VerifyEmail => Ok(Done::Again("error.invalid_request")),
        };
        match outcome {
            Ok(Done::Success) => {
                finish(
                    &state,
                    &headers,
                    &client_ctx,
                    interaction,
                    action,
                    "success",
                )
                .await
            }
            Ok(Done::Again(key)) => {
                // CONFIGURE_TOTP: the page shows a new secret.
                pages::back_to(&state, &mut interaction, PATH, key).await
            }
            Ok(Done::Declined) => {
                interaction.state.denied = true;
                if let Err(e) = interaction::save(&state, &interaction).await {
                    return e.into_response();
                }
                authorize::run_interaction(&state, &headers, &client_ctx, interaction).await
            }
            Ok(Done::Ended) => {
                authorize::run_interaction(&state, &headers, &client_ctx, interaction).await
            }
            Ok(Done::Deleted) => {
                render(
                    &state,
                    &headers,
                    interaction,
                    action,
                    json!({ "action": { "alias": action.alias(), "deleted": true } }),
                )
                .await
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
    /// The terms were declined: `access_denied`.
    Declined,
    /// The sign-in has ended: the user signs in again.
    Ended,
    /// The account is gone: the "account deleted" page.
    Deleted,
}

/// What this interaction proves, or without a sign-in of its own the session
/// it runs in; `None` if that has ended.
async fn evidence_of(
    state: &HekatekeyState,
    interaction: &Interaction,
    user_id: Uuid,
    session_id: Option<Uuid>,
) -> Result<Option<Evidence>, crate::ApiError> {
    let done = interaction.state.authenticated.as_ref();
    match (done.and_then(|done| done.evidence), session_id) {
        (Some(evidence), _) => {
            let holds = evidence.holds(state, user_id, None).await?;
            Ok(holds.then_some(evidence))
        }
        (None, Some(session_id)) => Evidence::by_session(state, user_id, session_id).await,
        (None, None) => Ok(None),
    }
}

/// Go on with `renewed`, if the sign-in does.
async fn renew(
    state: &HekatekeyState,
    interaction: &mut Interaction,
    renewed: Option<Evidence>,
) -> Result<(), crate::ApiError> {
    if let (Some(done), Some(renewed)) = (interaction.state.authenticated.as_mut(), renewed) {
        done.evidence = Some(renewed);
        interaction::save(state, interaction).await?;
    }
    Ok(())
}

/// The other sign-ins in progress did not prove the factor there is now.
async fn second_factor_added(
    state: &HekatekeyState,
    interaction: &mut Interaction,
    user_id: Uuid,
    session_id: Option<Uuid>,
) -> Result<Done, crate::ApiError> {
    let Some(evidence) = evidence_of(state, interaction, user_id, session_id).await? else {
        return Ok(Done::Ended);
    };
    let renewed = evidence.end_others(state, user_id).await?;
    renew(state, interaction, renewed).await?;
    Ok(Done::Success)
}

/// `UpdatePassword.processAction`: the two fields must match, the password
/// pass the policy; "sign out from other devices" (checked by default)
/// ends every other session of the user.
#[allow(clippy::too_many_arguments)]
async fn update_password(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    session_id: Option<Uuid>,
    user_id: Uuid,
    org_id: Uuid,
    new: &str,
    confirm: &str,
    logout_sessions: bool,
) -> Result<Done, crate::ApiError> {
    if new != confirm {
        return Ok(Done::Again("action.error.password_mismatch"));
    }
    if login_hardening::enforce_rate_limit(state, "password", client_ctx)
        .await
        .is_some()
    {
        return Ok(Done::Again("login.error.rate_limited"));
    }
    match new_password::check(state, Holder::Account(user_id), new).await {
        Ok(()) => {}
        Err(e) if e.status() == StatusCode::BAD_REQUEST => {
            return Ok(Done::Again("action.error.password_weak"));
        }
        Err(e) => return Err(e),
    }
    let Some(evidence) = evidence_of(state, interaction, user_id, session_id).await? else {
        return Ok(Done::Ended);
    };
    let renewed = match password::set(state, user_id, new.to_string(), evidence).await {
        Ok(renewed) => renewed,
        Err(e)
            if e.error.status() == StatusCode::FORBIDDEN
                && !evidence.holds(state, user_id, None).await? =>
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
    renew(state, interaction, renewed).await?;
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
                    org_id,
                    session.session_id,
                    InitiatingEntity::User,
                    "Signed out after a password update",
                )
                .await;
            }
        }
    }
    Ok(Done::Success)
}

/// `webauthn-register`: verify and store a submitted passkey attestation.
#[allow(clippy::too_many_arguments)]
async fn register_webauthn(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    user_id: Uuid,
    org_id: Uuid,
    challenge_id: &str,
    credential_id: &str,
    client_data_json: &str,
    attestation_object: &str,
    transports_csv: &str,
    raw_label: &str,
) -> Result<Done, crate::ApiError> {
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
) -> Result<Done, crate::ApiError> {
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
) -> Result<Done, crate::ApiError> {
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
    fn aliases_are_keycloaks_and_exact() {
        for action in RequiredAction::ALL {
            assert_eq!(RequiredAction::parse(action.alias()), Some(action));
        }
        assert_eq!(RequiredAction::parse("update_password"), None);
        assert_eq!(RequiredAction::parse("DELETE_ACCOUNT"), None);
        assert_eq!(
            RequiredAction::parse("delete_account"),
            Some(RequiredAction::DeleteAccount)
        );
    }

    #[test]
    fn a_session_older_than_five_minutes_signs_in_again() {
        let now = Utc::now();
        let action = RequiredAction::UpdatePassword;
        assert!(!action.needs_recent_login(now - Duration::seconds(299), now));
        assert!(action.needs_recent_login(now - Duration::seconds(301), now));
    }
}
