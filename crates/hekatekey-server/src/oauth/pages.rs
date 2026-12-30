//! The hosted pages of an interaction: sign-in (`/login`), second factor
//! (`/login/mfa`), organization picker (`/login/organization`) and consent
//! (`/consent`). Each `GET` renders the page for the interaction named in
//! the query (bound to this browser); each `POST` checks the interaction's
//! CSRF token, does its step and redirects (303) to whatever comes next —
//! another page, or the client.
//!
//! The operations themselves ([`login`], [`second_factor`],
//! [`pick_organization`], [`decide_consent`]) are shared with the headless
//! JSON API, so both surfaces enforce the same rules: the per-address rate
//! limit, the account lockout (a locked account answers like a wrong
//! password), disabled accounts, the single-use MFA challenge, and the
//! audit trail.

use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::mfa::SecondFactorCode;
use hekatekey_identity::mfa_challenge::{generate_challenge_token, hash_challenge_token};
use hekatekey_identity::oauth_client::OAuthClient;
use hekatekey_identity::oidc::amr_for;
use hekatekey_identity::org_store::User;
use serde_json::{json, Value};
use uuid::Uuid;

use super::authorize::{self, InteractionQuery, OrganizationChoice, Step};
use super::interaction::{self, Authenticated, Interaction, PendingSecondFactor};
use super::params::Params;
use crate::auth::federated::vouched_by_directory;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::sign_in_name;
use crate::auth::HekatekeyState;
use crate::ldap::sign_in::{self, Checked, Verified};
use crate::ui::i18n::{self, Locale};
use crate::ui::render::{self, render_page};
use crate::ui::templates::Page;
use crate::ApiError;

// ── shared operations ────────────────────────────────────────────────────

/// Keycloak's `UpdateUserLocaleAction.evaluateTriggers`: once the user is
/// known, the language they chose on the page is stored as their `locale`
/// attribute. The page keeps that choice on the interaction. The same value
/// is left as it is. A tag this realm did not accept is not stored.
pub(crate) async fn remember_chosen_locale(
    state: &HekatekeyState,
    interaction: &Interaction,
    user_id: Uuid,
) -> Result<(), ApiError> {
    let Some(tag) = interaction.state.locale.as_deref() else {
        return Ok(());
    };
    let Some(picked) = render::selected_kc_locale(Some(tag)) else {
        return Ok(());
    };
    let Some(realm) = crate::keycloak::current() else {
        return Ok(());
    };
    let tag = picked.tag();
    let stored = state
        .keycloak()
        .user_attributes(realm.org_id, &[user_id])
        .await
        .map_err(|e| crate::internal_error("reading user attributes", e))?;
    let existing = stored.get(&user_id).and_then(Value::as_object);
    let already = existing
        .and_then(|map| map.get("locale"))
        .and_then(Value::as_array)
        .and_then(|values| values.first())
        .and_then(Value::as_str);
    if already == Some(tag) {
        return Ok(());
    }
    let mut attributes = existing.cloned().unwrap_or_default();
    attributes.insert("locale".to_string(), json!([tag]));
    state
        .keycloak()
        .set_user_attributes(realm.org_id, user_id, &Value::Object(attributes))
        .await
        .map_err(|e| crate::internal_error("storing the user locale", e))?;
    Ok(())
}

/// Keycloak's `UpdateUserLocaleAction` once the user is known. An accepted
/// `locale` attribute is copied onto [`render::LOCALE_COOKIE`]. With none, a
/// cookie this request already carried is cleared. The anonymous page does
/// not read the attribute; the next sign-in reads the cookie.
pub(crate) async fn locale_cookie_for_user(
    state: &HekatekeyState,
    headers: &HeaderMap,
    user_id: Uuid,
) -> Result<Option<HeaderValue>, ApiError> {
    let Some(realm) = crate::keycloak::current() else {
        return Ok(None);
    };
    let secure = state.global_settings().await?.auth.secure_cookies;
    let stored = state
        .keycloak()
        .user_attributes(realm.org_id, &[user_id])
        .await
        .map_err(|e| crate::internal_error("reading user attributes", e))?;
    let tag = stored
        .get(&user_id)
        .and_then(Value::as_object)
        .and_then(|map| map.get("locale"))
        .and_then(Value::as_array)
        .and_then(|values| values.first())
        .and_then(Value::as_str);
    if let Some(picked) = render::selected_kc_locale(tag) {
        return Ok(render::locale_cookie(secure, picked.tag()));
    }
    if crate::auth::cookie_value(headers, render::LOCALE_COOKIE).is_some() {
        return Ok(render::clear_locale_cookie(secure));
    }
    Ok(None)
}

/// What a step did.
pub(crate) enum Outcome {
    /// Done; move on.
    Advanced,
    /// Refused; show the page again with this message (a string key).
    Refused(&'static str),
    /// Over the per-address limit.
    RateLimited,
}

/// Password step. Rate-limited per address; lockout and disabled accounts
/// answer like a wrong password (the lockout's rule, see
/// `auth::login_hardening`), and so does a user name where only an email
/// signs in (see `auth::sign_in_name`).
pub(crate) async fn login(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    name: &str,
    password: &str,
    remember_me: bool,
) -> Result<Outcome, ApiError> {
    if login_hardening::enforce_rate_limit(state, "login", client_ctx)
        .await
        .is_some()
    {
        return Ok(Outcome::RateLimited);
    }
    let name = name.trim().to_lowercase();
    interaction.state.login_name = Some(name.clone()).filter(|name| name.len() <= 320);
    interaction.state.remember_me = remember_me;
    let client = authorize::client_of(state, &interaction.state.request).await?;
    let org = sign_in_name::organization_of(state, &client).await?;
    let known = sign_in_name::resolve(state, org, &name).await?;
    let checked = sign_in::check(state, org, &name, known, password, client_ctx).await?;
    let Verified {
        user,
        federated_org,
        must_change,
        evidence,
    } = match checked {
        Checked::Verified(verified) => *verified,
        Checked::Wrong => {
            interaction::save(state, interaction).await?;
            return Ok(Outcome::Refused("login.error.credentials"));
        }
        Checked::Unavailable => {
            interaction::save(state, interaction).await?;
            return Ok(Outcome::Refused("login.error.unavailable"));
        }
    };
    if crate::auth::admin_routes::user_disabled(state, user.user_id).await? {
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("login.error.account"));
    }
    // A new sign-in in this interaction starts over what depended on who
    // was signed in.
    interaction.state.forget_sign_in();
    interaction.state.must_change_password = must_change;
    let mfa = state
        .hardening
        .mfa
        .is_totp_enabled(user.user_id)
        .await
        .map_err(|e| crate::internal_error("reading MFA status", e))?;
    if mfa {
        let policy = super::resources::client_policy(state, &client).await?;
        let client_org = client.org_id.filter(|_| !policy.all_organizations);
        let mut orgs = authorize::eligible_organizations(state, user.user_id, client_org).await?;
        if let Some(only) = federated_org {
            orgs.retain(|org| org.id == only);
        }
        let Some(first) = orgs.first() else {
            interaction::save(state, interaction).await?;
            return Ok(Outcome::Refused("login.error.account"));
        };
        let token = generate_challenge_token();
        let hash = hash_challenge_token(&token);
        state
            .hardening
            .challenges
            .create_challenge(
                user.user_id,
                first.id,
                &hash,
                state
                    .org_settings(first.id)
                    .await?
                    .hardening
                    .mfa_challenge_ttl,
                evidence.began_at(),
                evidence.password().0,
            )
            .await
            .map_err(|e| crate::internal_error("starting an MFA challenge", e))?;
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::MfaChallengeIssued)
                .org(first.id)
                .target_user(user.user_id),
        )
        .await;
        interaction.state.pending_second_factor = Some(PendingSecondFactor {
            user_id: user.user_id,
            challenge_hash: hash,
            federated_org,
            evidence: Some(evidence),
            completed_at: Some(Utc::now()),
        });
    } else {
        interaction.state.authenticated = Some(Authenticated {
            user_id: user.user_id,
            auth_time: Utc::now(),
            amr: signed_in_by(amr_for(None), federated_org),
            federated_org,
            evidence: Some(evidence),
            execution_times: BTreeMap::new(),
        });
    }
    interaction::save(state, interaction).await?;
    Ok(Outcome::Advanced)
}

fn signed_in_by(amr: Vec<String>, directory: Option<Uuid>) -> Vec<String> {
    match directory {
        Some(_) => vouched_by_directory(amr),
        None => amr,
    }
}

/// Second-factor step: a TOTP code (replay-protected) or a backup code,
/// against the pending single-use challenge.
pub(crate) async fn second_factor(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    code: &str,
) -> Result<Outcome, ApiError> {
    if login_hardening::enforce_rate_limit(state, "mfa", client_ctx)
        .await
        .is_some()
    {
        return Ok(Outcome::RateLimited);
    }
    let Some(pending) = interaction.state.pending_second_factor.clone() else {
        return Ok(Outcome::Refused("mfa.error.expired"));
    };
    let challenges = &state.hardening.challenges;
    let expire = |interaction: &mut Interaction| {
        interaction.state.pending_second_factor = None;
    };
    let holds = match pending.evidence {
        Some(evidence) => evidence.holds(state, pending.user_id, None).await?,
        None => false,
    };
    let challenge = challenges
        .find_open_challenge(&pending.challenge_hash, Utc::now())
        .await
        .map_err(|e| crate::internal_error("reading an MFA challenge", e))?;
    if !holds {
        crate::auth::evidence::record_ended(state, client_ctx, pending.user_id, None).await;
    }
    let Some(challenge) = challenge.filter(|_| holds) else {
        expire(interaction);
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("mfa.error.expired"));
    };
    let _turn = login_hardening::turn(state, pending.user_id).await;
    let at = Some(challenge.org_id);
    if login_hardening::is_account_locked(state, pending.user_id, at).await? {
        let _ = challenges
            .consume_challenge(challenge.challenge_id, Utc::now())
            .await;
        expire(interaction);
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("login.error.rate_limited"));
    }
    let Some(method) =
        crate::auth::mfa_routes::check_second_factor(state, pending.user_id, code).await?
    else {
        let _ = challenges
            .record_failed_attempt(challenge.challenge_id)
            .await;
        login_hardening::record_credential_failure(
            state,
            pending.user_id,
            Some(challenge.org_id),
            hekatekey_identity::lockout::FailedFactor::Second,
            client_ctx,
        )
        .await;
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::MfaFailed)
                .org(challenge.org_id)
                .target_user(pending.user_id)
                .metadata(json!({ "method": SecondFactorCode::classify(code).method() })),
        )
        .await;
        return Ok(Outcome::Refused("mfa.error.code"));
    };
    if !challenges
        .consume_challenge(challenge.challenge_id, Utc::now())
        .await
        .map_err(|e| crate::internal_error("completing an MFA challenge", e))?
    {
        expire(interaction);
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("mfa.error.expired"));
    }
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::MfaVerified)
            .org(challenge.org_id)
            .actor_user(pending.user_id)
            .metadata(json!({ "method": method })),
    )
    .await;
    interaction.state.pending_second_factor = None;
    let auth_time = Utc::now();
    let mut execution_times = BTreeMap::new();
    if method == "totp" {
        if let Some(completed_at) = pending.completed_at {
            execution_times.insert(
                hekatekey_identity::keycloak_import::AMR_PASSWORD_FORM.to_string(),
                completed_at.timestamp(),
            );
        }
        execution_times.insert(
            hekatekey_identity::keycloak_import::AMR_OTP_FORM.to_string(),
            auth_time.timestamp(),
        );
    }
    interaction.state.authenticated = Some(Authenticated {
        user_id: pending.user_id,
        auth_time,
        amr: signed_in_by(amr_for(Some(method)), pending.federated_org),
        federated_org: pending.federated_org,
        evidence: pending.evidence,
        execution_times,
    });
    interaction::save(state, interaction).await?;
    Ok(Outcome::Advanced)
}

/// Organization step: remember the choice (the flow re-checks it is one of
/// the user's).
pub(crate) async fn pick_organization(
    state: &HekatekeyState,
    interaction: &mut Interaction,
    organization_id: &str,
) -> Result<Outcome, ApiError> {
    let Ok(org) = Uuid::parse_str(organization_id) else {
        return Ok(Outcome::Refused("organization.error.not_member"));
    };
    // Consent is given for one organization, with the scopes of the role there.
    if interaction.state.organization_id != Some(org) {
        interaction.state.consented = false;
        interaction.state.offered_scopes = None;
    }
    interaction.state.organization_id = Some(org);
    // The request's own organization hint has been answered by a choice.
    interaction.state.request.organization = None;
    interaction.state.request.prompt.select_account = false;
    interaction::save(state, interaction).await?;
    Ok(Outcome::Advanced)
}

/// Consent step. Approving stores the grant (unioned with earlier ones);
/// declining ends the authorization with `access_denied`.
/// What the consent screen asks: `(user, organization, scopes)`.
pub(crate) type ConsentQuestion = (Uuid, Uuid, Vec<String>);

/// The consent question of `step`, if it is the consent step.
pub(crate) fn consent_question(step: &Step) -> Option<ConsentQuestion> {
    match step {
        Step::Consent {
            user_id,
            org_id,
            scopes,
        } => Some((*user_id, *org_id, scopes.clone())),
        _ => None,
    }
}

/// Remember what a consent screen is about to show, for approving it to
/// approve no more than that.
pub(crate) async fn offer_scopes(
    state: &HekatekeyState,
    interaction: &mut Interaction,
    scopes: &[String],
) -> Result<(), ApiError> {
    if interaction.state.offered_scopes.as_deref() == Some(scopes) {
        return Ok(());
    }
    interaction.state.offered_scopes = Some(scopes.to_vec());
    interaction::save(state, interaction).await
}

pub(crate) async fn decide_consent(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    question: &ConsentQuestion,
    approve: bool,
) -> Result<Outcome, ApiError> {
    let (user_id, org_id, scopes) = question;
    if approve {
        let mut scopes = scopes.clone();
        if let Some(offered) = &interaction.state.offered_scopes {
            scopes.retain(|scope| offered.contains(scope));
        }
        // The token of this sign-in still carries the always-consent value.
        // The stored grant does not, so the next sign-in asks again.
        let stored =
            crate::keycloak::claims::scopes_to_store(&interaction.state.request.client_id, &scopes)
                .await
                .map_err(|e| crate::internal_error("always-consent scopes", e))?;
        state
            .provider
            .authorization
            .grant_consent(
                *user_id,
                &interaction.state.request.client_id,
                *org_id,
                &stored,
            )
            .await
            .map_err(|e| crate::internal_error("storing consent", e))?;
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::ConsentGranted)
                .org(*org_id)
                .actor_user(*user_id)
                .metadata(json!({
                    "clientId": interaction.state.request.client_id,
                    "scope": scopes.join(" "),
                })),
        )
        .await;
        interaction.state.consented = true;
        interaction.state.offered_scopes = Some(scopes);
    } else {
        interaction.state.denied = true;
    }
    interaction::save(state, interaction).await?;
    Ok(Outcome::Advanced)
}

// ── rendering ────────────────────────────────────────────────────────────

/// The organization whose theme an interaction's pages wear.
pub(crate) async fn theme_org(
    state: &HekatekeyState,
    interaction: &Interaction,
    client: Option<&OAuthClient>,
) -> Option<Uuid> {
    if let Some(org) = interaction.state.organization_id {
        return Some(org);
    }
    if let Some(org) = client.and_then(|c| c.org_id) {
        return Some(org);
    }
    let requested = interaction
        .state
        .request
        .organization
        .as_ref()
        .and_then(|o| o.org_id);
    if requested.is_some() {
        return requested;
    }
    let _ = state;
    None
}

pub(crate) fn locale_of(headers: &HeaderMap, interaction: &Interaction) -> Locale {
    render::locale_for(
        headers,
        &interaction.state.request.ui_locales,
        interaction.state.locale.as_deref(),
    )
}

/// The host a client should be recognised by on the consent screen: the
/// client id's host when it is a URL, else its registered `client_uri`'s.
fn client_domain(client: &OAuthClient) -> Option<String> {
    let host = |raw: &str| {
        url::Url::parse(raw)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
    };
    if client.client_id.starts_with("https://") || client.client_id.starts_with("http://") {
        return host(&client.client_id);
    }
    client.metadata.client_uri.as_deref().and_then(host)
}

/// The client as the pages show it, in `locale` where it registered
/// localized names and links (RFC 7591 §2.2).
pub(crate) fn client_context(client: &OAuthClient, locale: Locale) -> Value {
    let field = |name: &str| {
        client
            .metadata
            .localized_value(name, Some(locale.tag()))
            .map(str::to_string)
    };
    json!({
        "id": client.client_id,
        "name": client.display_name(Some(locale.tag())),
        "domain": client_domain(client),
        "logo_url": page_logo(field("logo_uri")),
        "uri": field("client_uri"),
        "policy_uri": field("policy_uri"),
        "tos_uri": field("tos_uri"),
    })
}

/// A logo the hosted page may put in `img src`. The page policy is
/// `img-src 'self' data:`. An external URL is left unset: the browser would
/// block it, the avatar would disappear, and the request would tell the
/// client the person's address before they consent.
fn page_logo(uri: Option<String>) -> Option<String> {
    let uri = uri?;
    let uri = uri.trim();
    let path = uri.starts_with('/') && !uri.starts_with("//");
    let image = [
        "data:image/png;",
        "data:image/jpeg;",
        "data:image/gif;",
        "data:image/webp;",
    ]
    .iter()
    .any(|prefix| uri.starts_with(prefix));
    (path || image).then(|| uri.to_string())
}

async fn page_context(
    state: &HekatekeyState,
    interaction: &Interaction,
    client: &OAuthClient,
    locale: Locale,
    path: &str,
) -> Value {
    let base = render::base_path(state).await;
    let id = interaction.id;
    let languages = render::language_links(locale, |option| {
        format!("{base}{path}?interaction={id}&lang={}", option.tag())
    });
    json!({
        "interaction": id.to_string(),
        "csrf": interaction.state.csrf,
        "client": client_context(client, locale),
        "urls": {
            "action": format!("{base}{path}"),
            "languages": languages,
            "restart": format!("{base}/login?interaction={id}"),
        },
    })
}

fn flash_text(
    locale: Locale,
    key: Option<&str>,
    theme_texts: &[&std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<String, String>,
    >],
) -> Option<String> {
    let key = key?;
    i18n::strings(locale, theme_texts).get(key).cloned()
}

/// The interaction a page is about. A request that allows no page
/// (`prompt=none`, a passive SAML request) has none.
async fn load_for_page(
    state: &HekatekeyState,
    id: Uuid,
    headers: &HeaderMap,
) -> Result<Option<Interaction>, ApiError> {
    let found = interaction::load(state, id, headers).await?;
    Ok(found.filter(|interaction| !interaction.state.request.prompt.none))
}

pub(crate) async fn load_or_expired(
    state: &HekatekeyState,
    headers: &HeaderMap,
    query: &InteractionQuery,
) -> Result<Interaction, Response> {
    let locale = render::locale_for(headers, &[], query.lang.as_deref());
    match load_for_page(state, query.interaction, headers).await {
        Ok(Some(mut interaction)) => {
            if let Some(lang) = query.lang.as_deref().and_then(Locale::from_tag) {
                interaction.state.locale = Some(lang.tag().to_string());
                if let Err(e) = interaction::save(state, &interaction).await {
                    return Err(e.into_response());
                }
            }
            Ok(interaction)
        }
        Ok(None) => Err(render::error_page(
            state,
            headers,
            None,
            locale,
            "invalid_request",
            "error.interaction_expired",
        )
        .await),
        Err(e) => Err(e.into_response()),
    }
}

/// Take the flash message (shown once).
async fn take_flash(state: &HekatekeyState, interaction: &mut Interaction) -> Option<String> {
    let flash = interaction.state.flash.take();
    if flash.is_some() {
        let _ = interaction::save(state, interaction).await;
    }
    flash
}

pub(crate) async fn render_step_page(
    state: &HekatekeyState,
    headers: &HeaderMap,
    mut interaction: Interaction,
    page: Page,
    path: &str,
    extra: impl FnOnce(&Interaction) -> Value,
    status: StatusCode,
) -> Response {
    let client = match authorize::client_of(state, &interaction.state.request).await {
        Ok(client) => client,
        Err(e) => return e.into_response(),
    };
    let locale = locale_of(headers, &interaction);
    let org = theme_org(state, &interaction, Some(&client)).await;
    let flash = take_flash(state, &mut interaction).await;
    let global = render::theme_for(state, None).await;
    let own = render::theme_for(state, org).await;
    let message = flash_text(locale, flash.as_deref(), &[&global.text, &own.text]);
    let mut context = page_context(state, &interaction, &client, locale, path).await;
    let more = extra(&interaction);
    if let (Some(base), Value::Object(more)) = (context.as_object_mut(), more) {
        base.extend(more);
    }
    if let Some(form) = context.get_mut("form").and_then(Value::as_object_mut) {
        form.insert("error".into(), json!(message));
    } else if let Some(base) = context.as_object_mut() {
        base.insert("form".into(), json!({ "error": message }));
    }
    render_page(state, org, locale, page, context, status).await
}

// ── handlers ─────────────────────────────────────────────────────────────

/// The sign-in page.
#[utoipa::path(get, path = "/login", security(()), tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id"),
           ("lang" = Option<String>, Query, description = "`en` or `pt-BR`")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn login_page(
    State(state): State<HekatekeyState>,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    let interaction = match load_or_expired(&state, &headers, &query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let client = authorize::client_of(&state, &interaction.state.request)
        .await
        .ok();
    let sign_in_org = match &client {
        Some(client) => match sign_in_name::organization_of(&state, client).await {
            Ok(org) => org,
            Err(e) => return e.into_response(),
        },
        None => None,
    };
    let asked_for = match sign_in_name::asked_for(&state, sign_in_org).await {
        Ok(asked_for) => asked_for,
        Err(e) => return e.into_response(),
    };
    // The user an `id_token_hint` names, to pre-fill the form.
    let hinted = match &interaction.state.request.id_token_hint_sub {
        Some(sub) => sign_in_name_of(&state, sign_in_org, Uuid::parse_str(sub).ok()).await,
        None => None,
    };
    // A user name does not sign in where only an email does.
    let login_hint = interaction
        .state
        .request
        .login_hint
        .clone()
        .filter(|hint| asked_for != "email" || hint.contains('@'));
    // Re-authentication (prompt=login, max_age): suggest the account the
    // browser is signed in to.
    let signed_in = match interaction::browser_session(&state, &headers).await {
        Ok(Some(session)) => sign_in_name_of(&state, sign_in_org, Some(session.user_id)).await,
        _ => None,
    };
    // Offered where the session is known to be one organization's.
    let remember_me = match sign_in_org {
        Some(org) => match state.org_settings(org).await {
            Ok(settings) => settings.tokens.sessions.remember_me == Some(true),
            Err(e) => return e.into_response(),
        },
        None => false,
    };
    let org = theme_org(&state, &interaction, client.as_ref()).await;
    let base = render::base_path(&state).await;
    let reset_password_url = match sign_in_org {
        Some(org_id) => match state.org_settings(org_id).await {
            Ok(settings) if settings.reset_password_allowed => Some(format!(
                "{base}/login/reset-password?interaction={}",
                interaction.id
            )),
            Ok(_) => None,
            Err(e) => return e.into_response(),
        },
        None => Some(format!(
            "{base}/login/reset-password?interaction={}",
            interaction.id
        )),
    };
    let identity_providers: Vec<Value> = match org {
        Some(org_id) => match crate::broker::offered(&state, org_id).await {
            Ok(offered) => offered
                .into_iter()
                .filter(|p| !p.hidden)
                .map(|p| {
                    json!({
                        "alias": p.alias,
                        "display_name": p.display_name,
                        "preset": p.preset,
                        "href": crate::broker::sign_in_url(&base, org_id, &p.alias, interaction.id),
                    })
                })
                .collect(),
            // The form still signs in.
            Err(_) => Vec::new(),
        },
        None => Vec::new(),
    };
    render_step_page(
        &state,
        &headers,
        interaction,
        Page::Login,
        "/login",
        |interaction| {
            json!({
                "form": {
                    "email": interaction.state.login_name.clone()
                        .or(hinted)
                        .or(login_hint)
                        .or(signed_in),
                },
                "sign_in_with": asked_for,
                "remember_me": remember_me,
                "remembered": interaction.state.remember_me,
                "identity_providers": identity_providers,
                "reset_password_url": reset_password_url,
            })
        },
        StatusCode::OK,
    )
    .await
}

/// What `user_id` types in the sign-in form.
async fn sign_in_name_of(
    state: &HekatekeyState,
    org: Option<Uuid>,
    user_id: Option<Uuid>,
) -> Option<String> {
    let user = state.orgs.get_user(user_id?).await.ok()?;
    sign_in_name::of_user(state, org, &user).await.ok()?
}

/// A signed-in user as the pages of `org` show them. `account` is their
/// email, or the user name of an account without one.
pub(crate) async fn user_context(
    state: &HekatekeyState,
    org: Uuid,
    user: &User,
) -> Result<Value, ApiError> {
    Ok(json!({
        "email": user.email,
        "account": sign_in_name::label(state, org, user).await?,
        "name": user.display_name,
    }))
}

pub(crate) fn form(body: &Bytes) -> Params {
    Params::parse(body)
}

/// Load the interaction a form names, and check its CSRF token.
pub(crate) async fn posted_interaction(
    state: &HekatekeyState,
    headers: &HeaderMap,
    params: &Params,
) -> Result<Interaction, Response> {
    let locale = render::locale_for(headers, &[], None);
    let id = params
        .get("interaction")
        .ok()
        .flatten()
        .and_then(|raw| Uuid::parse_str(raw).ok());
    let Some(id) = id else {
        return Err(render::error_page(
            state,
            headers,
            None,
            locale,
            "invalid_request",
            "error.interaction_expired",
        )
        .await);
    };
    let interaction = match load_for_page(state, id, headers).await {
        Ok(Some(interaction)) => interaction,
        Ok(None) => {
            return Err(render::error_page(
                state,
                headers,
                None,
                locale,
                "invalid_request",
                "error.interaction_expired",
            )
            .await)
        }
        Err(e) => return Err(e.into_response()),
    };
    let csrf = params.get("csrf").ok().flatten().unwrap_or_default();
    if !interaction.csrf_matches(csrf) {
        return Err(render::error_page(
            state,
            headers,
            None,
            locale,
            "invalid_request",
            "error.invalid_request",
        )
        .await);
    }
    Ok(interaction)
}

pub(crate) async fn back_to(
    state: &HekatekeyState,
    interaction: &mut Interaction,
    path: &str,
    flash: &'static str,
) -> Response {
    interaction.state.flash = Some(flash.to_string());
    if let Err(e) = interaction::save(state, interaction).await {
        return e.into_response();
    }
    to_step(state, interaction, path).await
}

/// To the page at `path` of `interaction`.
pub(crate) async fn to_step(
    state: &HekatekeyState,
    interaction: &Interaction,
    path: &str,
) -> Response {
    let base = render::base_path(state).await;
    super::see_other(&format!("{base}{path}?interaction={}", interaction.id))
}

/// Submit the sign-in form.
#[utoipa::path(post, path = "/login", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, email (or the user name, in an organization's sign-in), password"),
    responses((status = 303, description = "To the next step, or back to the form with an error")))]
pub async fn login_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = form(&body);
    let mut interaction = match posted_interaction(&state, &headers, &params).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let email = params
        .get("email")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_string();
    let password = params
        .get("password")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_string();
    let remember_me = params.get("rememberMe").ok().flatten().is_some();
    let signed_in = login(
        &state,
        &client_ctx,
        &mut interaction,
        &email,
        &password,
        remember_me,
    );
    match signed_in.await {
        Ok(Outcome::Advanced) => {
            authorize::run_interaction(&state, &headers, &client_ctx, interaction).await
        }
        Ok(Outcome::Refused(key)) => back_to(&state, &mut interaction, "/login", key).await,
        Ok(Outcome::RateLimited) => {
            back_to(
                &state,
                &mut interaction,
                "/login",
                "login.error.rate_limited",
            )
            .await
        }
        Err(e) => e.into_response(),
    }
}

/// The second-factor page.
#[utoipa::path(get, path = "/login/mfa", security(()), tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn mfa_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    let interaction = match load_or_expired(&state, &headers, &query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    if interaction.state.pending_second_factor.is_none() {
        return authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
    }
    render_step_page(
        &state,
        &headers,
        interaction,
        Page::Mfa,
        "/login/mfa",
        |_| json!({}),
        StatusCode::OK,
    )
    .await
}

/// Submit a second-factor code.
#[utoipa::path(post, path = "/login/mfa", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, code"),
    responses((status = 303, description = "To the next step, or back with an error")))]
pub async fn mfa_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = form(&body);
    let mut interaction = match posted_interaction(&state, &headers, &params).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let code = params
        .get("code")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_string();
    match second_factor(&state, &client_ctx, &mut interaction, &code).await {
        Ok(Outcome::Advanced) => {
            authorize::run_interaction(&state, &headers, &client_ctx, interaction).await
        }
        Ok(Outcome::Refused("mfa.error.expired")) => {
            back_to(&state, &mut interaction, "/login", "mfa.error.expired").await
        }
        Ok(Outcome::Refused(key)) => back_to(&state, &mut interaction, "/login/mfa", key).await,
        Ok(Outcome::RateLimited) => {
            back_to(
                &state,
                &mut interaction,
                "/login/mfa",
                "login.error.rate_limited",
            )
            .await
        }
        Err(e) => e.into_response(),
    }
}

/// Run the flow to learn the current step without an answer being sent.
pub(crate) async fn current_step(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    interaction: Interaction,
) -> Result<(authorize::Flow, Step), Response> {
    let locale = locale_of(headers, &interaction);
    let mut flow = match authorize::flow_for(state, headers, interaction, true).await {
        Ok(flow) => flow,
        Err(rejection) => {
            return Err(authorize::rejection_response(
                state, headers, client_ctx, rejection, locale,
            )
            .await)
        }
    };
    match authorize::advance(state, headers, client_ctx, &mut flow).await {
        Ok(step) => Ok((flow, step)),
        Err(rejection) => {
            if let Some(interaction) = &flow.interaction {
                let _ = state
                    .provider
                    .oidc
                    .complete_interaction(interaction.id, Utc::now())
                    .await;
            }
            let response =
                authorize::rejection_response(state, headers, client_ctx, rejection, locale).await;
            Err(interaction::with_cookies(
                response,
                std::mem::take(&mut flow.cookies),
            ))
        }
    }
}

/// Answer a step other than the one a page shows: its page, or the client.
pub(crate) fn elsewhere(mut flow: authorize::Flow, step: Step) -> Response {
    let cookies = std::mem::take(&mut flow.cookies);
    let response = match step {
        Step::Done(response) => response,
        other => {
            let id = flow.interaction.as_ref().map(|i| i.id).unwrap_or_default();
            match authorize::step_url(&flow.config, &flow.policy, &other, id) {
                Some(location) => super::see_other(&location),
                None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
    };
    interaction::with_cookies(response, cookies)
}

/// The organization picker.
#[utoipa::path(get, path = "/login/organization", security(()), tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn organization_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    let interaction = match load_or_expired(&state, &headers, &query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let (mut flow, step) = match current_step(&state, &headers, &client_ctx, interaction).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let Step::Organization {
        choices,
        not_member,
    } = step
    else {
        return elsewhere(flow, step);
    };
    let interaction = flow.interaction.take().expect("an interaction flow");
    let cookies = std::mem::take(&mut flow.cookies);
    let mut interaction = interaction;
    if not_member && interaction.state.flash.is_none() {
        interaction.state.flash = Some("organization.error.not_member".to_string());
    }
    let response = render_step_page(
        &state,
        &headers,
        interaction,
        Page::Organization,
        "/login/organization",
        |_| json!({ "organizations": choices_json(&choices) }),
        StatusCode::OK,
    )
    .await;
    interaction::with_cookies(response, cookies)
}

fn choices_json(choices: &[OrganizationChoice]) -> Value {
    json!(choices)
}

/// Pick an organization.
#[utoipa::path(post, path = "/login/organization", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, organization_id"),
    responses((status = 303, description = "To the next step")))]
pub async fn organization_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = form(&body);
    let mut interaction = match posted_interaction(&state, &headers, &params).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let chosen = params
        .get("organization_id")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_string();
    match pick_organization(&state, &mut interaction, &chosen).await {
        Ok(Outcome::Advanced) => {
            authorize::run_interaction(&state, &headers, &client_ctx, interaction).await
        }
        Ok(_) => {
            back_to(
                &state,
                &mut interaction,
                "/login/organization",
                "organization.error.not_member",
            )
            .await
        }
        Err(e) => e.into_response(),
    }
}

/// The consent page.
#[utoipa::path(get, path = "/consent", security(()), tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn consent_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    let interaction = match load_or_expired(&state, &headers, &query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let (mut flow, step) = match current_step(&state, &headers, &client_ctx, interaction).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let Step::Consent {
        user_id,
        org_id,
        scopes,
    } = step
    else {
        return elsewhere(flow, step);
    };
    let cookies = std::mem::take(&mut flow.cookies);
    let mut interaction = flow.interaction.take().expect("an interaction flow");
    if let Err(e) = offer_scopes(&state, &mut interaction, &scopes).await {
        return e.into_response();
    }
    let user = match state.orgs.get_user(user_id).await {
        Ok(user) => user_context(&state, org_id, &user).await.ok(),
        Err(_) => None,
    };
    let organization = state.orgs.get_organization(org_id).await.ok();
    let locale = locale_of(&headers, &interaction);
    let global = render::theme_for(&state, None).await;
    let own = render::theme_for(&state, Some(org_id)).await;
    let strings = i18n::strings(locale, &[&global.text, &own.text]);
    let descriptions = match authorize::scope_descriptions(&flow.client, &scopes, &strings).await {
        Ok(descriptions) => descriptions,
        Err(e) => return e.into_response(),
    };
    // RFC 9396 §3.1: the details are asked together with the scopes; RFC
    // 8628 §5.4: a device's code is shown for the user to compare.
    let details = match &interaction.state.request.authorization_details {
        Some(Value::Array(entries)) => match super::rar::registry_for(&state, Some(org_id)).await {
            Ok(registry) => Some(super::rar::describe(&registry, entries)),
            Err(e) => return e.into_response(),
        },
        _ => None,
    };
    let device = interaction.state.request.device.as_ref().map(|device| {
        json!({ "user_code": hekatekey_identity::device::format_user_code(&device.user_code) })
    });
    interaction.state.organization_id.get_or_insert(org_id);
    let response = render_step_page(
        &state,
        &headers,
        interaction,
        Page::Consent,
        "/consent",
        |_| {
            json!({
                "user": user,
                "organization": { "name": organization.as_ref().map(|o| o.name.clone()) },
                "scopes": descriptions,
                "authorization_details": details,
                "device": device,
            })
        },
        StatusCode::OK,
    )
    .await;
    interaction::with_cookies(response, cookies)
}

/// Approve or decline.
#[utoipa::path(post, path = "/consent", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, decision=approve|deny"),
    responses((status = 303, description = "To the client")))]
pub async fn consent_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = form(&body);
    let interaction = match posted_interaction(&state, &headers, &params).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let approve = params.get("decision").ok().flatten() == Some("approve");
    let (mut flow, step) = match current_step(&state, &headers, &client_ctx, interaction).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let Some(question) = consent_question(&step) else {
        return elsewhere(flow, step);
    };
    drop(step);
    let cookies = std::mem::take(&mut flow.cookies);
    let mut interaction = flow.interaction.take().expect("an interaction flow");
    if let Err(e) = decide_consent(&state, &client_ctx, &mut interaction, &question, approve).await
    {
        return e.into_response();
    }
    let response = authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
    interaction::with_cookies(response, cookies)
}
