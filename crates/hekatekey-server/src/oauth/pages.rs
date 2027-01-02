//! The hosted pages of an interaction: sign-in (`/login`), second factor
//! (`/login/mfa`), organization picker (`/login/organization`) and consent
//! (`/consent`). Each `GET` renders the page for the interaction named in
//! the query (bound to this browser); each `POST` checks the interaction's
//! CSRF token, does its step and redirects (303) to whatever comes next —
//! another page, or the client.
//!
//! The operations themselves ([`login`], [`super::otp::verify_second_factor`],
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
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::mfa_challenge::{
    generate_challenge_token, hash_challenge_token, FirstFactor, MfaChallenge,
};
use hekatekey_identity::oauth_client::OAuthClient;
use hekatekey_identity::oidc::{amr_for, amr_for_passkey};
use hekatekey_identity::org_store::User;
use hekatekey_identity::otp::OtpChoice;
use hekatekey_identity::otp_channel::OtpPurpose;
use hekatekey_identity::webauthn::{
    build_authentication_options, generate_challenge, is_handle_of, verify_authentication,
    AuthenticationResponse, WebAuthnChallengeKind, WebAuthnError,
};
use serde_json::{json, Value};
use uuid::Uuid;

use super::authorize::{self, InteractionQuery, OrganizationChoice, Step};
use super::interaction::{
    self, Authenticated, Interaction, PendingSecondFactor, PendingX509Confirm, X509AuditMeta,
};
use super::params::Params;
use crate::auth::evidence::Evidence;
use crate::auth::federated::vouched_by_directory;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::mfa_routes;
use crate::auth::sign_in_name;
use crate::auth::HekatekeyState;
use crate::ldap::sign_in::{self, Checked, Verified};
use crate::mtls::PresentedCertificate;
use crate::scim::auth::{Actor, Caller};
use crate::scim::render::Base;
use crate::scim::service;
use crate::ui::i18n::{self, Locale};
use crate::ui::render::{self, render_page};
use crate::ui::templates::Page;
use crate::ApiError;

// ── shared operations ────────────────────────────────────────────────────

/// Keycloak's `UpdateUserLocaleAction.evaluateTriggers`: once the user is
/// known, the language they chose on the page is stored as their `locale`
/// attribute. The page keeps that choice on the interaction. The same value
/// is left as it is. A tag this realm did not accept is not stored.
pub(crate) async fn remember_chosen_locale_tag(
    state: &HekatekeyState,
    tag: Option<&str>,
    user_id: Uuid,
) -> Result<(), ApiError> {
    let Some(tag) = tag else {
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
    if let Some(org_id) = org {
        let methods =
            crate::keycloak::admin::authentication_flows::browser_login_methods(state, org_id)
                .await?;
        if !methods.password_enabled {
            interaction::save(state, interaction).await?;
            return Ok(Outcome::Refused("login.error.credentials"));
        }
    }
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
    let totp = state
        .hardening
        .mfa
        .is_totp_enabled(user.user_id)
        .await
        .map_err(|e| crate::internal_error("reading MFA status", e))?;
    let passkeys = state
        .storage
        .webauthn
        .list_credentials_for_account(user.user_id)
        .await
        .map_err(|e| crate::internal_error("reading WebAuthn credentials", e))?;
    if totp || !passkeys.is_empty() {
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
                evidence.first_step(match federated_org {
                    Some(_) => FirstFactor::Directory,
                    None => FirstFactor::Password,
                }),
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
            primary_amr: None,
            primary_otp_channel: None,
            completed_at: Some(Utc::now()),
        });
    } else {
        interaction.state.authenticated = Some(Authenticated {
            user_id: user.user_id,
            auth_time: Utc::now(),
            amr: signed_in_by(amr_for(None), federated_org),
            federated_org,
            evidence: Some(evidence),
            primary_otp_channel: None,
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
    if let Some(decoded) = crate::ui::password_errors::decode_flash(locale, key) {
        return Some(decoded);
    }
    if let Some(found) = i18n::strings(locale, theme_texts).get(key).cloned() {
        return Some(found);
    }
    let pt = matches!(locale, Locale::Pt | Locale::PtBr);
    match key {
        "broker.confirm_link.email_sent" => Some(if pt {
            "Um link de verificação foi enviado para o seu e-mail. Abra-o para concluir a vinculação da sua conta."
        } else {
            "A verification link has been sent to your email address. Open it to finish linking your account."
        }
        .to_string()),
        "broker.error.confirm_override_required" => Some(if pt {
            "Confirme que deseja substituir o vínculo existente do provedor de identidade antes de continuar."
        } else {
            "Confirm that you want to replace the existing identity provider link before continuing."
        }
        .to_string()),
        "broker.error.email_not_verified" => Some(if pt {
            "A confirmação por e-mail exige um endereço de e-mail verificado na conta existente."
        } else {
            "Email link confirmation requires a verified email address on the existing account."
        }
        .to_string()),
        "broker.error.verify_link_token" => Some(if pt {
            "Esta confirmação de vinculação de conta é inválida, expirou ou já foi usada."
        } else {
            "This account link confirmation is invalid, expired, or has already been used."
        }
        .to_string()),
        "x509.error.no_certificate" => Some(if pt {
            "Nenhum certificado de cliente X.509 verificado foi apresentado."
        } else {
            "No verified X.509 client certificate was presented."
        }
        .to_string()),
        "x509.error.invalid_certificate" => Some(if pt {
            "O certificado de cliente X.509 apresentado é inválido, expirou ou não é confiável."
        } else {
            "The presented X.509 client certificate is invalid, expired, or untrusted."
        }
        .to_string()),
        "x509.error.user_not_found" => Some(if pt {
            "Nenhuma conta ativa correspondente ao certificado X.509 foi encontrada neste realm."
        } else {
            "No active account matching the X.509 client certificate was found in this realm."
        }
        .to_string()),
        "x509.error.certificate_changed" => Some(if pt {
            "O certificado de cliente X.509 mudou ou foi removido durante a confirmação. Tente novamente."
        } else {
            "The X.509 client certificate changed or was removed during confirmation. Please try again."
        }
        .to_string()),
        _ => None,
    }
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
    if let (Some(base), Value::Object(mut more)) = (context.as_object_mut(), more) {
        if let Some(Value::Object(extra_urls)) = more.remove("urls") {
            if let Some(base_urls) = base.get_mut("urls").and_then(Value::as_object_mut) {
                base_urls.extend(extra_urls);
            } else {
                base.insert("urls".into(), Value::Object(extra_urls));
            }
        }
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

/// Query parameters accepted by `GET /login`.
#[derive(serde::Deserialize)]
pub struct LoginPageQuery {
    pub interaction: Uuid,
    #[serde(default)]
    pub lang: Option<String>,
    /// When set in identifier-first flows, clears the stored identifier and
    /// returns to the username step.
    #[serde(default)]
    pub restart_user: Option<String>,
    /// When set in an alternative X.509 flow (e.g. user clicked "Try another
    /// way" on the certificate confirmation page), skips automatic X.509
    /// sign-in for this page load.
    #[serde(default)]
    pub skip_x509: Option<String>,
}

/// Complete an authenticated X.509 client certificate sign-in within `interaction`,
/// respecting enrolled second factors (TOTP / passkeys) and recording the audit event.
async fn complete_x509_sign_in(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    client: &OAuthClient,
    org_id: Uuid,
    verified: crate::mtls::x509_user::VerifiedX509User,
) -> Result<Outcome, ApiError> {
    interaction.state.forget_sign_in();
    interaction.state.x509_audit = Some(X509AuditMeta {
        cert_thumbprint: verified.cert_thumbprint.clone(),
        subject_dn: verified.subject_dn.clone(),
        issuer_dn: verified.issuer_dn.clone(),
        serial_hex: verified.serial_hex.clone(),
    });
    let user_id = verified.user.user_id;
    let totp = state
        .hardening
        .mfa
        .is_totp_enabled(user_id)
        .await
        .map_err(|e| crate::internal_error("reading MFA status", e))?;
    let passkeys = state
        .storage
        .webauthn
        .list_credentials_for_account(user_id)
        .await
        .map_err(|e| crate::internal_error("reading WebAuthn credentials", e))?;
    if totp || !passkeys.is_empty() {
        let token = generate_challenge_token();
        let hash = hash_challenge_token(&token);
        state
            .hardening
            .challenges
            .create_challenge(
                user_id,
                org_id,
                &hash,
                state
                    .org_settings(org_id)
                    .await?
                    .hardening
                    .mfa_challenge_ttl,
                verified.evidence.first_step(FirstFactor::Certificate),
            )
            .await
            .map_err(|e| crate::internal_error("starting an MFA challenge", e))?;
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::MfaChallengeIssued)
                .org(org_id)
                .target_user(user_id),
        )
        .await;
        interaction.state.pending_second_factor = Some(PendingSecondFactor {
            user_id,
            challenge_hash: hash,
            federated_org: None,
            evidence: Some(verified.evidence),
            primary_amr: Some("x509".to_string()),
            primary_otp_channel: None,
            completed_at: Some(Utc::now()),
        });
    } else {
        interaction.state.authenticated = Some(Authenticated {
            user_id,
            auth_time: Utc::now(),
            amr: crate::mtls::x509_user::amr_for_x509(None),
            federated_org: None,
            evidence: Some(verified.evidence),
            primary_otp_channel: None,
            execution_times: BTreeMap::new(),
        });
    }
    let _ = client;
    interaction::save(state, interaction).await?;
    Ok(Outcome::Advanced)
}

fn x509_page_strings(locale: Locale, pending: &PendingX509Confirm, allow_cancel: bool) -> Value {
    let pt = matches!(locale, Locale::Pt | Locale::PtBr);
    json!({
        "title": if pt { "Autenticação por Certificado X.509" } else { "X.509 Certificate Sign-In" },
        "heading": if pt { "Confirmar entrada com certificado" } else { "Confirm certificate sign-in" },
        "subtitle": if pt {
            "Revise os detalhes do seu certificado digital antes de continuar."
        } else {
            "Review your client certificate details before continuing."
        },
        "user_label": if pt { "Conta" } else { "Account" },
        "user_identity": pending.display_identity,
        "subject_label": if pt { "Titular (Subject DN)" } else { "Subject" },
        "subject_dn": pending.subject_dn,
        "issuer_label": if pt { "Emissor (Issuer DN)" } else { "Issuer" },
        "issuer_dn": pending.issuer_dn,
        "thumbprint_label": if pt { "Impressão digital SHA-256" } else { "SHA-256 Thumbprint" },
        "thumbprint": pending.cert_thumbprint,
        "continue_label": if pt { "Continuar" } else { "Continue" },
        "cancel_label": if pt { "Tentar outra forma" } else { "Try another way" },
        "allow_cancel": allow_cancel,
    })
}

/// The sign-in page.
#[utoipa::path(get, path = "/login", security(()), tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id"),
           ("lang" = Option<String>, Query, description = "`en` or `pt-BR`")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn login_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    PresentedCertificate(cert): PresentedCertificate,
    headers: HeaderMap,
    Query(query): Query<LoginPageQuery>,
) -> Response {
    let interaction_query = InteractionQuery {
        interaction: query.interaction,
        lang: query.lang,
    };
    let mut interaction = match load_or_expired(&state, &headers, &interaction_query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let mut changed = false;
    if interaction.state.request.prompt.create {
        interaction.state.request.prompt.create = false;
        changed = true;
    }
    let restart_user = query
        .restart_user
        .as_deref()
        .is_some_and(|v| matches!(v, "1" | "true" | "on"));
    let skip_x509 = query
        .skip_x509
        .as_deref()
        .is_some_and(|v| matches!(v, "1" | "true" | "on"));
    if restart_user && interaction.state.login_name.take().is_some() {
        changed = true;
    }
    if changed {
        if let Err(e) = interaction::save(&state, &interaction).await {
            return e.into_response();
        }
    }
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
    let x509_flow = match sign_in_org {
        Some(org_id) => {
            match crate::keycloak::admin::authentication_flows::x509_browser_config(&state, org_id)
                .await
            {
                Ok(flow) => flow,
                Err(e) => return e.into_response(),
            }
        }
        None => None,
    };
    let base = render::base_path(&state).await;
    if let (Some(org_id), Some(client_ref), Some(x509)) =
        (sign_in_org, client.as_ref(), x509_flow.as_ref())
    {
        let should_attempt = x509.required || (!skip_x509 && cert.is_some());
        if should_attempt {
            match crate::mtls::x509_user::verify_user_certificate(
                &state,
                &client_ctx,
                org_id,
                cert.as_deref(),
                &x509.config,
                None,
                Some(&client_ref.client_id),
            )
            .await
            {
                Ok(Ok(verified)) => {
                    if x509.config.confirmation_page_disallowed {
                        match complete_x509_sign_in(
                            &state,
                            &client_ctx,
                            &mut interaction,
                            client_ref,
                            org_id,
                            verified,
                        )
                        .await
                        {
                            Ok(Outcome::Advanced) => {
                                return authorize::run_interaction(
                                    &state,
                                    &headers,
                                    &client_ctx,
                                    interaction,
                                )
                                .await;
                            }
                            Ok(_) => {}
                            Err(e) => return e.into_response(),
                        }
                    } else {
                        let display_identity = verified
                            .user
                            .email
                            .clone()
                            .unwrap_or_else(|| verified.extracted_identity.clone());
                        interaction.state.pending_x509 = Some(PendingX509Confirm {
                            user_id: verified.user.user_id,
                            org_id,
                            cert_thumbprint: verified.cert_thumbprint,
                            subject_dn: verified.subject_dn,
                            issuer_dn: verified.issuer_dn,
                            serial_hex: verified.serial_hex,
                            extracted_identity: verified.extracted_identity,
                            display_identity,
                            auth_time: Utc::now(),
                        });
                        if let Err(e) = interaction::save(&state, &interaction).await {
                            return e.into_response();
                        }
                        return super::see_other(&format!(
                            "{base}/login/x509?interaction={}",
                            interaction.id
                        ));
                    }
                }
                Ok(Err(failure)) => {
                    if x509.required && interaction.state.flash.is_none() {
                        interaction.state.flash = Some(failure.i18n_key().to_string());
                    }
                }
                Err(e) => return e.into_response(),
            }
        }
    }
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
    let reset_password_url = match sign_in_org {
        Some(org_id) => {
            match crate::auth::password_reset_routes::self_service_reset_allowed(&state, org_id)
                .await
            {
                Ok(true) => Some(format!(
                    "{base}/login/reset-password?interaction={}",
                    interaction.id
                )),
                Ok(false) => None,
                Err(e) => return e.into_response(),
            }
        }
        None => Some(format!(
            "{base}/login/reset-password?interaction={}",
            interaction.id
        )),
    };
    let registration_url = match sign_in_org {
        Some(org_id) => match state.org_settings(org_id).await {
            Ok(settings) if settings.registration_allowed => Some(format!(
                "{base}/login/register?interaction={}",
                interaction.id
            )),
            Ok(_) => None,
            Err(e) => return e.into_response(),
        },
        None => None,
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
                        "icon": crate::ui::provider_icons::icon_json(p.preset, &p.alias),
                        "href": crate::broker::sign_in_url(&base, org_id, &p.alias, interaction.id),
                    })
                })
                .collect(),
            // The form still signs in.
            Err(_) => Vec::new(),
        },
        None => Vec::new(),
    };
    let login_methods = match sign_in_org {
        Some(org_id) => {
            match crate::keycloak::admin::authentication_flows::browser_login_methods(
                &state, org_id,
            )
            .await
            {
                Ok(methods) => methods,
                Err(e) => return e.into_response(),
            }
        }
        None => crate::keycloak::admin::authentication_flows::BrowserLoginMethods::default(),
    };
    let webauthn = if login_methods.passkey_passwordless
        != crate::keycloak::admin::authentication_flows::PasskeyPasswordlessMode::Disabled
    {
        match login_webauthn_context(&state, sign_in_org).await {
            Ok(context) => context,
            Err(e) => return e.into_response(),
        }
    } else {
        None
    };
    let org_discovery = match sign_in_org.or(org) {
        Some(org_id) => {
            crate::keycloak::admin::organizations::has_domain_routing(&state, org_id).await
        }
        None => false,
    };
    let otp_login_url = (login_methods.password_enabled
        && !state.otp_sender.enabled_channels().is_empty())
    .then(|| format!("{base}/oauth/login/otp?interaction={}", interaction.id));
    let x509_login_url = x509_flow
        .as_ref()
        .map(|_| format!("{base}/login/x509?interaction={}", interaction.id));
    let x509_login_label = if matches!(locale_of(&headers, &interaction), Locale::Pt | Locale::PtBr)
    {
        "Entrar com certificado digital (X.509)"
    } else {
        "Sign in with a certificate (X.509)"
    };
    let change_user_url = format!("{base}/login?interaction={}&restart_user=1", interaction.id);
    render_step_page(
        &state,
        &headers,
        interaction,
        Page::Login,
        "/login",
        |interaction| {
            let prefilled_email = if restart_user {
                None
            } else {
                interaction
                    .state
                    .login_name
                    .clone()
                    .or(hinted)
                    .or(login_hint)
                    .or(signed_in)
            };
            let login_step = if !login_methods.password_enabled {
                "none"
            } else if login_methods.identifier_first {
                if prefilled_email.as_deref().is_some_and(|s| !s.is_empty()) {
                    "password"
                } else {
                    "username"
                }
            } else {
                "combined"
            };
            json!({
                "form": {
                    "email": prefilled_email,
                },
                "sign_in_with": asked_for,
                "password_enabled": login_methods.password_enabled,
                "login_step": login_step,
                "change_user_url": change_user_url,
                "webauthn": webauthn,
                "remember_me": remember_me,
                "remembered": interaction.state.remember_me,
                "identity_providers": identity_providers,
                "org_discovery": org_discovery,
                "otp_login_url": otp_login_url,
                "x509_login_url": x509_login_url,
                "x509_login_label": x509_login_label,
                "reset_password_url": reset_password_url,
                "registration_url": registration_url,
            })
        },
        StatusCode::OK,
    )
    .await
}

/// Hosted X.509 client certificate confirmation page (`GET /login/x509`,
/// corresponding to Keycloak's `login-x509-info.ftl`).
pub async fn x509_login_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    PresentedCertificate(cert): PresentedCertificate,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    let mut interaction = match load_or_expired(&state, &headers, &query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let client = match authorize::client_of(&state, &interaction.state.request).await {
        Ok(client) => client,
        Err(e) => return e.into_response(),
    };
    let sign_in_org = match sign_in_name::organization_of(&state, &client).await {
        Ok(org) => org,
        Err(e) => return e.into_response(),
    };
    let Some(org_id) = sign_in_org else {
        return back_to(
            &state,
            &mut interaction,
            "/login",
            "x509.error.no_certificate",
        )
        .await;
    };
    let x509 =
        match crate::keycloak::admin::authentication_flows::x509_browser_config(&state, org_id)
            .await
        {
            Ok(Some(flow)) => flow,
            Ok(None) => {
                let base = render::base_path(&state).await;
                return super::see_other(&format!("{base}/login?interaction={}", interaction.id));
            }
            Err(e) => return e.into_response(),
        };

    let existing_valid = interaction
        .state
        .pending_x509
        .as_ref()
        .is_some_and(|pending| {
            pending.org_id == org_id
                && cert.as_deref().is_some_and(|c| {
                    hekatekey_identity::mtls::thumbprints_match(
                        c.thumbprint(),
                        &pending.cert_thumbprint,
                    )
                })
        });

    if !existing_valid {
        interaction.state.pending_x509 = None;
        match crate::mtls::x509_user::verify_user_certificate(
            &state,
            &client_ctx,
            org_id,
            cert.as_deref(),
            &x509.config,
            None,
            Some(&client.client_id),
        )
        .await
        {
            Ok(Ok(verified)) => {
                if x509.config.confirmation_page_disallowed {
                    match complete_x509_sign_in(
                        &state,
                        &client_ctx,
                        &mut interaction,
                        &client,
                        org_id,
                        verified,
                    )
                    .await
                    {
                        Ok(Outcome::Advanced) => {
                            return authorize::run_interaction(
                                &state,
                                &headers,
                                &client_ctx,
                                interaction,
                            )
                            .await;
                        }
                        Ok(_) => {
                            return back_to(
                                &state,
                                &mut interaction,
                                "/login",
                                "x509.error.user_not_found",
                            )
                            .await;
                        }
                        Err(e) => return e.into_response(),
                    }
                }
                let display_identity = verified
                    .user
                    .email
                    .clone()
                    .unwrap_or_else(|| verified.extracted_identity.clone());
                interaction.state.pending_x509 = Some(PendingX509Confirm {
                    user_id: verified.user.user_id,
                    org_id,
                    cert_thumbprint: verified.cert_thumbprint,
                    subject_dn: verified.subject_dn,
                    issuer_dn: verified.issuer_dn,
                    serial_hex: verified.serial_hex,
                    extracted_identity: verified.extracted_identity,
                    display_identity,
                    auth_time: Utc::now(),
                });
                if let Err(e) = interaction::save(&state, &interaction).await {
                    return e.into_response();
                }
            }
            Ok(Err(failure)) => {
                interaction.state.flash = Some(failure.i18n_key().to_string());
                if let Err(e) = interaction::save(&state, &interaction).await {
                    return e.into_response();
                }
                let base = render::base_path(&state).await;
                let suffix = if x509.required { "" } else { "&skip_x509=1" };
                return super::see_other(&format!(
                    "{base}/login?interaction={}{suffix}",
                    interaction.id
                ));
            }
            Err(e) => return e.into_response(),
        }
    }

    let locale = locale_of(&headers, &interaction);
    let allow_cancel = !x509.required;
    let Some(pending) = interaction.state.pending_x509.clone() else {
        return back_to(
            &state,
            &mut interaction,
            "/login",
            "x509.error.no_certificate",
        )
        .await;
    };
    let x509_ctx = x509_page_strings(locale, &pending, allow_cancel);
    render_step_page(
        &state,
        &headers,
        interaction,
        Page::LoginX509Info,
        "/login/x509",
        move |_| {
            json!({
                "form": {},
                "x509": x509_ctx,
            })
        },
        StatusCode::OK,
    )
    .await
}

/// Confirm or cancel X.509 client certificate sign-in (`POST /login/x509`).
///
/// Re-verifies the presented certificate against the pending thumbprint and
/// realm policy on POST to prevent TOCTOU certificate-swap attacks.
pub async fn x509_login_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    PresentedCertificate(cert): PresentedCertificate,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = form(&body);
    let mut interaction = match posted_interaction(&state, &headers, &params).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let client = match authorize::client_of(&state, &interaction.state.request).await {
        Ok(client) => client,
        Err(e) => return e.into_response(),
    };
    let sign_in_org = match sign_in_name::organization_of(&state, &client).await {
        Ok(org) => org,
        Err(e) => return e.into_response(),
    };
    let Some(org_id) = sign_in_org else {
        return back_to(
            &state,
            &mut interaction,
            "/login",
            "x509.error.no_certificate",
        )
        .await;
    };
    let x509 =
        match crate::keycloak::admin::authentication_flows::x509_browser_config(&state, org_id)
            .await
        {
            Ok(Some(flow)) => flow,
            Ok(None) => {
                let base = render::base_path(&state).await;
                return super::see_other(&format!("{base}/login?interaction={}", interaction.id));
            }
            Err(e) => return e.into_response(),
        };
    let action = params.get("action").ok().flatten().unwrap_or("continue");
    if action == "cancel" && !x509.required {
        interaction.state.pending_x509 = None;
        if let Err(e) = interaction::save(&state, &interaction).await {
            return e.into_response();
        }
        let base = render::base_path(&state).await;
        return super::see_other(&format!(
            "{base}/login?interaction={}&skip_x509=1",
            interaction.id
        ));
    }

    if login_hardening::enforce_rate_limit(&state, "login", &client_ctx)
        .await
        .is_some()
    {
        return back_to(
            &state,
            &mut interaction,
            "/login/x509",
            "login.error.rate_limited",
        )
        .await;
    }

    let Some(pending) = interaction.state.pending_x509.clone() else {
        return back_to(
            &state,
            &mut interaction,
            "/login",
            "x509.error.no_certificate",
        )
        .await;
    };
    if pending.org_id != org_id
        || !cert.as_deref().is_some_and(|c| {
            hekatekey_identity::mtls::thumbprints_match(c.thumbprint(), &pending.cert_thumbprint)
        })
    {
        interaction.state.pending_x509 = None;
        interaction.state.flash = Some("x509.error.certificate_changed".to_string());
        if let Err(e) = interaction::save(&state, &interaction).await {
            return e.into_response();
        }
        let base = render::base_path(&state).await;
        let suffix = if x509.required { "" } else { "&skip_x509=1" };
        return super::see_other(&format!(
            "{base}/login?interaction={}{suffix}",
            interaction.id
        ));
    }

    // Re-verify live certificate validity, chain, policy, and user status on POST.
    let verified = match crate::mtls::x509_user::verify_user_certificate(
        &state,
        &client_ctx,
        org_id,
        cert.as_deref(),
        &x509.config,
        None,
        Some(&client.client_id),
    )
    .await
    {
        Ok(Ok(verified)) if verified.user.user_id == pending.user_id => verified,
        Ok(Ok(_)) => {
            interaction.state.pending_x509 = None;
            interaction.state.flash = Some("x509.error.certificate_changed".to_string());
            if let Err(e) = interaction::save(&state, &interaction).await {
                return e.into_response();
            }
            let base = render::base_path(&state).await;
            let suffix = if x509.required { "" } else { "&skip_x509=1" };
            return super::see_other(&format!(
                "{base}/login?interaction={}{suffix}",
                interaction.id
            ));
        }
        Ok(Err(failure)) => {
            interaction.state.pending_x509 = None;
            interaction.state.flash = Some(failure.i18n_key().to_string());
            if let Err(e) = interaction::save(&state, &interaction).await {
                return e.into_response();
            }
            let base = render::base_path(&state).await;
            let suffix = if x509.required { "" } else { "&skip_x509=1" };
            return super::see_other(&format!(
                "{base}/login?interaction={}{suffix}",
                interaction.id
            ));
        }
        Err(e) => return e.into_response(),
    };

    match complete_x509_sign_in(
        &state,
        &client_ctx,
        &mut interaction,
        &client,
        org_id,
        verified,
    )
    .await
    {
        Ok(Outcome::Advanced) => {
            authorize::run_interaction(&state, &headers, &client_ctx, interaction).await
        }
        Ok(Outcome::Refused(key)) => back_to(&state, &mut interaction, "/login", key).await,
        Ok(Outcome::RateLimited) => {
            back_to(
                &state,
                &mut interaction,
                "/login/x509",
                "login.error.rate_limited",
            )
            .await
        }
        Err(e) => e.into_response(),
    }
}

/// Hosted passwordless one-time code sign-in page (`GET /oauth/login/otp`).
#[utoipa::path(get, path = "/oauth/login/otp", security(()), tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id")),
    responses((status = 200, description = "The OTP login page", content_type = "text/html", body = String)))]
pub async fn otp_login_page(
    State(state): State<HekatekeyState>,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    let mut interaction = match load_or_expired(&state, &headers, &query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let enabled_channels = state.otp_sender.enabled_channels();
    if enabled_channels.is_empty() {
        return back_to(&state, &mut interaction, "/login", "otp.error.channel").await;
    }
    let realm_org = match authorize::client_of(&state, &interaction.state.request).await {
        Ok(client) => match super::resources::client_policy(&state, &client).await {
            Ok(policy) => crate::keycloak::current()
                .map(|r| r.org_id)
                .or_else(|| client.org_id.filter(|_| !policy.all_organizations)),
            Err(e) => return e.into_response(),
        },
        Err(e) => return e.into_response(),
    };
    match super::otp::otp_login_allowed(&state, realm_org).await {
        Ok(true) => {}
        Ok(false) => {
            return back_to(&state, &mut interaction, "/login", "otp.error.channel").await;
        }
        Err(e) => return e.into_response(),
    }
    let locale = locale_of(&headers, &interaction);
    let strings = i18n::strings(locale, &[]);
    let channel_label = |ch| {
        strings
            .get(super::otp::channel_label_key(ch))
            .cloned()
            .unwrap_or_else(|| ch.as_str().to_string())
    };
    let channels: Vec<Value> = enabled_channels
        .iter()
        .map(|&ch| {
            json!({
                "channel": ch.as_str(),
                "label": channel_label(ch),
            })
        })
        .collect();
    let base = render::base_path(&state).await;
    let verify_action = format!("{base}/oauth/login/otp/verify");
    let selected_channel = enabled_channels
        .first()
        .map(|c| c.as_str())
        .unwrap_or("email");
    render_step_page(
        &state,
        &headers,
        interaction,
        Page::OtpLogin,
        "/oauth/login/otp",
        move |interaction| {
            let otp_pending = interaction
                .state
                .otp_challenge
                .as_ref()
                .filter(|c| c.purpose == OtpPurpose::Login && c.is_active(Utc::now()))
                .map(|c| {
                    let label = strings
                        .get(super::otp::channel_label_key(c.channel))
                        .cloned()
                        .unwrap_or_else(|| c.channel.as_str().to_string());
                    json!({
                        "channel": c.channel.as_str(),
                        "label": label,
                        "recipient": super::otp::redacted_recipient(c.channel, &c.recipient),
                    })
                });
            json!({
                "form": {
                    "identifier": interaction.state.login_name,
                },
                "otp_channels": channels,
                "selected_channel": selected_channel,
                "otp_pending": otp_pending,
                "urls": {
                    "verify_action": verify_action,
                },
            })
        },
        StatusCode::OK,
    )
    .await
}

/// Request a passwordless one-time code from the hosted page (`POST /oauth/login/otp`).
#[utoipa::path(post, path = "/oauth/login/otp", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, channel, identifier"),
    responses((status = 303, description = "To the OTP code verification view, or back with an error")))]
pub async fn otp_login_send(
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
    let raw_channel = params.get("channel").ok().flatten().unwrap_or_default();
    let identifier = params.get("identifier").ok().flatten().unwrap_or_default();
    let channel = match super::otp::parse_channel(raw_channel) {
        Ok(c) => c,
        Err(_) => {
            return back_to(
                &state,
                &mut interaction,
                "/oauth/login/otp",
                "otp.error.channel",
            )
            .await;
        }
    };
    let locale = locale_of(&headers, &interaction);
    match super::otp::send_login_otp(
        &state,
        &client_ctx,
        &mut interaction,
        channel,
        identifier,
        locale,
    )
    .await
    {
        Ok(super::otp::OtpSendOutcome::Sent { .. }) => {
            let base = render::base_path(&state).await;
            super::see_other(&format!(
                "{base}/oauth/login/otp?interaction={}",
                interaction.id
            ))
        }
        Ok(super::otp::OtpSendOutcome::BadRequest(key)) => {
            back_to(&state, &mut interaction, "/oauth/login/otp", key).await
        }
        Ok(super::otp::OtpSendOutcome::RateLimited) => {
            back_to(
                &state,
                &mut interaction,
                "/oauth/login/otp",
                "login.error.rate_limited",
            )
            .await
        }
        Err(e) => e.into_response(),
    }
}

/// Verify a passwordless one-time code from the hosted page (`POST /oauth/login/otp/verify`).
#[utoipa::path(post, path = "/oauth/login/otp/verify", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, code"),
    responses((status = 303, description = "To the next OIDC step, or back with an error")))]
pub async fn otp_login_verify(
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
    match super::otp::verify_login_otp(&state, &client_ctx, &mut interaction, &code).await {
        Ok(Outcome::Advanced) => {
            authorize::run_interaction(&state, &headers, &client_ctx, interaction).await
        }
        Ok(Outcome::Refused(key)) => {
            back_to(&state, &mut interaction, "/oauth/login/otp", key).await
        }
        Ok(Outcome::RateLimited) => {
            back_to(
                &state,
                &mut interaction,
                "/oauth/login/otp",
                "login.error.rate_limited",
            )
            .await
        }
        Err(e) => e.into_response(),
    }
}

async fn login_webauthn_context(
    state: &HekatekeyState,
    org_id: Option<Uuid>,
) -> Result<Option<Value>, ApiError> {
    let Ok((rp, cfg)) = crate::auth::webauthn_routes::resolve_relying_party(state).await else {
        return Ok(None);
    };
    // Discoverable passwordless sign-in always requests user verification so a
    // single passkey gesture earns LoA 2 (`amr: ["hwk", "user", "mfa"]`).
    let require_uv = true;
    let challenge = state
        .storage
        .webauthn
        .create_challenge(
            &generate_challenge(),
            WebAuthnChallengeKind::Authentication,
            None,
            org_id,
            require_uv,
            cfg.challenge_ttl,
        )
        .await
        .map_err(|e| crate::internal_error("starting WebAuthn passwordless login", e))?;
    let options = build_authentication_options(
        &rp,
        &challenge.challenge,
        &[],
        require_uv,
        cfg.challenge_ttl,
    );
    let options = serde_json::to_string(&options)
        .map_err(|e| crate::internal_error("serializing WebAuthn login options", e))?;
    Ok(Some(json!({
        "challengeId": challenge.id,
        "optionsJson": options,
    })))
}

async fn login_passkey(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    params: &Params,
    remember_me: bool,
) -> Result<Outcome, ApiError> {
    if login_hardening::enforce_rate_limit(state, "passkey_login", client_ctx)
        .await
        .is_some()
    {
        return Ok(Outcome::RateLimited);
    }
    let client = authorize::client_of(state, &interaction.state.request).await?;
    let org = sign_in_name::organization_of(state, &client).await?;
    let allowed = match org {
        Some(org_id) => {
            crate::keycloak::admin::authentication_flows::browser_login_methods(state, org_id)
                .await?
                .passkey_passwordless
                != crate::keycloak::admin::authentication_flows::PasskeyPasswordlessMode::Disabled
        }
        None => false,
    };
    if !allowed {
        return Ok(Outcome::Refused("login.error.credentials"));
    }
    let (rp, _cfg) = crate::auth::webauthn_routes::resolve_relying_party(state).await?;
    let field = |name: &str| params.get(name).ok().flatten().unwrap_or_default();
    let challenge_id = Uuid::parse_str(field("challenge-id")).ok();
    let client_data = field("client-data-json");
    let ceremony = crate::auth::webauthn_routes::consume_ceremony_challenge(
        state,
        challenge_id,
        client_data,
        WebAuthnChallengeKind::Authentication,
    )
    .await?;
    let Some(ceremony) =
        ceremony.filter(|challenge| challenge.account_id.is_none() && challenge.org_id == org)
    else {
        return Ok(Outcome::Refused("login.error.credentials"));
    };
    let raw_id = field("credential-id").trim();
    let Ok(decoded_id) = URL_SAFE_NO_PAD.decode(raw_id) else {
        return Ok(Outcome::Refused("login.error.credentials"));
    };
    let began_at = crate::auth::evidence::begin(state).await?;
    let Some(credential) = state
        .storage
        .webauthn
        .get_credential_by_credential_id(&decoded_id)
        .await
        .map_err(|e| crate::internal_error("looking up a passkey", e))?
    else {
        return Ok(Outcome::Refused("login.error.credentials"));
    };
    if !credential.passwordless {
        return Ok(Outcome::Refused("login.error.credentials"));
    }
    let user_handle = Some(field("user-handle").trim().to_string()).filter(|raw| !raw.is_empty());
    if let Some(handle_b64) = user_handle.as_deref() {
        let Ok(handle_bytes) = URL_SAFE_NO_PAD.decode(handle_b64) else {
            return Ok(Outcome::Refused("login.error.credentials"));
        };
        if !is_handle_of(&handle_bytes, credential.account_id) {
            return Ok(Outcome::Refused("login.error.credentials"));
        }
    }
    let user_id = credential.account_id;
    let _turn = login_hardening::turn(state, user_id).await;
    if login_hardening::is_account_locked(state, user_id, org).await? {
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::LoginFailed)
                .target_user(user_id)
                .metadata(json!({ "reason": "locked", "method": "passkey" })),
        )
        .await;
        return Ok(Outcome::Refused("login.error.credentials"));
    }
    let verified = match verify_authentication(
        &rp,
        &ceremony.challenge,
        ceremony.require_user_verification,
        &credential,
        &AuthenticationResponse {
            id: raw_id.to_string(),
            client_data_json: client_data.to_string(),
            authenticator_data: field("authenticator-data").to_string(),
            signature: field("signature").to_string(),
            user_handle,
        },
    ) {
        Ok(verified) => verified,
        Err(WebAuthnError::SignCountRollback { stored, received }) => {
            login_hardening::record(
                state,
                client_ctx
                    .event(AuditEventType::PasskeyCloneDetected)
                    .target_user(user_id)
                    .metadata(json!({
                        "credentialId": credential.id,
                        "storedSignCount": stored,
                        "receivedSignCount": received,
                    })),
            )
            .await;
            login_hardening::record_credential_failure(
                state,
                user_id,
                org,
                hekatekey_identity::lockout::FailedFactor::Password,
                client_ctx,
            )
            .await;
            login_hardening::record(
                state,
                client_ctx
                    .event(AuditEventType::LoginFailed)
                    .target_user(user_id)
                    .metadata(json!({ "reason": "sign_count_rollback", "method": "passkey" })),
            )
            .await;
            return Ok(Outcome::Refused("login.error.credentials"));
        }
        Err(err) => {
            if matches!(err, WebAuthnError::InvalidSignature) {
                login_hardening::record_credential_failure(
                    state,
                    user_id,
                    org,
                    hekatekey_identity::lockout::FailedFactor::Password,
                    client_ctx,
                )
                .await;
            }
            login_hardening::record(
                state,
                client_ctx
                    .event(AuditEventType::LoginFailed)
                    .target_user(user_id)
                    .metadata(json!({ "reason": "invalid_passkey", "method": "passkey" })),
            )
            .await;
            return Ok(Outcome::Refused("login.error.credentials"));
        }
    };
    if crate::auth::admin_routes::user_disabled(state, user_id).await? {
        return Ok(Outcome::Refused("login.error.account"));
    }
    let policy = super::resources::client_policy(state, &client).await?;
    let client_org = client.org_id.filter(|_| !policy.all_organizations);
    let orgs = authorize::eligible_organizations(state, user_id, org.or(client_org)).await?;
    let Some(first) = orgs.first() else {
        return Ok(Outcome::Refused("login.error.account"));
    };
    if login_hardening::is_locked_at(state, user_id, first.id, client_ctx).await? {
        return Ok(Outcome::Refused("login.error.credentials"));
    }
    let Some(evidence) = Evidence::since(state, user_id, began_at).await? else {
        return Ok(Outcome::Refused("login.error.credentials"));
    };
    let now = Utc::now();
    let updated = state
        .storage
        .webauthn
        .update_credential_usage(
            credential.id,
            verified.new_sign_count,
            verified.backup_eligible,
            verified.backup_state,
            now,
        )
        .await
        .map_err(|e| crate::internal_error("updating passkey usage", e))?;
    if !updated {
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::PasskeyCloneDetected)
                .target_user(user_id)
                .metadata(json!({
                    "credentialId": credential.id,
                    "storedSignCount": credential.sign_count,
                    "receivedSignCount": verified.new_sign_count,
                })),
        )
        .await;
        return Ok(Outcome::Refused("login.error.credentials"));
    }
    interaction.state.forget_sign_in();
    interaction.state.remember_me = remember_me;
    if !verified.user_verified
        && state
            .hardening
            .mfa
            .is_totp_enabled(user_id)
            .await
            .map_err(|e| crate::internal_error("reading MFA status", e))?
    {
        let token = generate_challenge_token();
        let hash = hash_challenge_token(&token);
        state
            .hardening
            .challenges
            .create_challenge(
                user_id,
                first.id,
                &hash,
                state
                    .org_settings(first.id)
                    .await?
                    .hardening
                    .mfa_challenge_ttl,
                evidence.first_step(FirstFactor::Passkey),
            )
            .await
            .map_err(|e| crate::internal_error("starting an MFA challenge", e))?;
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::MfaChallengeIssued)
                .org(first.id)
                .target_user(user_id),
        )
        .await;
        interaction.state.pending_second_factor = Some(PendingSecondFactor {
            user_id,
            challenge_hash: hash,
            federated_org: None,
            evidence: Some(evidence),
            primary_amr: None,
            primary_otp_channel: None,
            completed_at: Some(now),
        });
    } else {
        interaction.state.authenticated = Some(Authenticated {
            user_id,
            auth_time: now,
            amr: amr_for_passkey(verified.user_verified),
            federated_org: None,
            evidence: Some(evidence),
            primary_otp_channel: None,
            execution_times: BTreeMap::new(),
        });
    }
    interaction::save(state, interaction).await?;
    Ok(Outcome::Advanced)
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
        let client = authorize::client_of(state, &interaction.state.request)
            .await
            .ok();
        let org = theme_org(state, &interaction, client.as_ref()).await;
        let back_url = client
            .as_ref()
            .and_then(|c| c.metadata.client_uri.as_deref());
        return Err(render::error_page_with_back(
            state,
            headers,
            org,
            locale,
            "invalid_request",
            "error.invalid_request",
            back_url,
        )
        .await);
    }
    Ok(interaction)
}

pub(crate) async fn back_to(
    state: &HekatekeyState,
    interaction: &mut Interaction,
    path: &str,
    flash: &str,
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
    let remember_me = params
        .get("rememberMe")
        .ok()
        .flatten()
        .is_some_and(|value| !value.is_empty() && value != "false" && value != "off");
    let outcome = if params.get("method").ok().flatten() == Some("webauthn") {
        login_passkey(&state, &client_ctx, &mut interaction, &params, remember_me).await
    } else {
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
        let wants_discover = params.get("discover").ok().flatten().is_some();
        let is_username_step = params.get("step").ok().flatten() == Some("username");
        if is_username_step || wants_discover || (password.is_empty() && !email.trim().is_empty()) {
            if login_hardening::enforce_rate_limit(&state, "login", &client_ctx)
                .await
                .is_some()
            {
                return back_to(
                    &state,
                    &mut interaction,
                    "/login",
                    "login.error.rate_limited",
                )
                .await;
            }
            let trimmed = email.trim();
            if is_username_step && trimmed.is_empty() {
                return back_to(
                    &state,
                    &mut interaction,
                    "/login",
                    "login.error.credentials",
                )
                .await;
            }
            let org = match authorize::client_of(&state, &interaction.state.request).await {
                Ok(client) => sign_in_name::organization_of(&state, &client)
                    .await
                    .ok()
                    .flatten()
                    .or(client.org_id),
                Err(_) => None,
            };
            if let Some(org_id) = org {
                if let Ok(Some(alias)) = crate::keycloak::admin::organizations::discover_provider(
                    &state, org_id, trimmed,
                )
                .await
                {
                    let base = render::base_path(&state).await;
                    let url = crate::broker::sign_in_url(&base, org_id, &alias, interaction.id);
                    let target = super::append_query(&url, &[("login_hint", trimmed)]);
                    return super::see_other(&target);
                }
            }
            if is_username_step {
                interaction.state.login_name =
                    Some(trimmed.to_lowercase()).filter(|n| n.len() <= 320);
                if let Err(e) = interaction::save(&state, &interaction).await {
                    return e.into_response();
                }
                return to_step(&state, &interaction, "/login").await;
            }
            if wants_discover {
                interaction.state.login_name =
                    Some(trimmed.to_lowercase()).filter(|n| n.len() <= 320);
                return back_to(
                    &state,
                    &mut interaction,
                    "/login",
                    "login.error.credentials",
                )
                .await;
            }
        }
        login(
            &state,
            &client_ctx,
            &mut interaction,
            &email,
            &password,
            remember_me,
        )
        .await
    };
    match outcome {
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

async fn registration_org(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client: &OAuthClient,
) -> Result<Option<Uuid>, ApiError> {
    if let Some(org_id) = crate::keycloak::current().map(|realm| realm.org_id) {
        return Ok(Some(org_id));
    }
    if let Some(org_id) = authorize::host_org(state, headers).await? {
        return Ok(Some(org_id));
    }
    Ok(client.org_id)
}

/// The self-registration page of an authorization started with `prompt=create`.
#[utoipa::path(get, path = "/login/register", security(()), tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn register_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    let mut interaction = match load_or_expired(&state, &headers, &query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    if !interaction.state.request.prompt.create {
        let client = match authorize::client_of(&state, &interaction.state.request).await {
            Ok(client) => client,
            Err(e) => return e.into_response(),
        };
        let org_id = match registration_org(&state, &headers, &client).await {
            Ok(org_id) => org_id,
            Err(e) => return e.into_response(),
        };
        let allowed = match org_id {
            Some(org_id) => match state.org_settings(org_id).await {
                Ok(settings) => settings.registration_allowed,
                Err(e) => return e.into_response(),
            },
            None => false,
        };
        if !allowed {
            let locale = locale_of(&headers, &interaction);
            return authorize::rejection_response(
                &state,
                &headers,
                &client_ctx,
                authorize::Rejection::Page {
                    code: "invalid_request",
                    description_key: "error.registration_not_allowed",
                },
                locale,
            )
            .await;
        }
    }
    let mut candidate = interaction.clone();
    candidate.state.request.prompt.create = true;
    let (mut flow, step) = match current_step(&state, &headers, &client_ctx, candidate).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    if !matches!(&step, Step::Registration) {
        return elsewhere(flow, step);
    }
    if !interaction.state.request.prompt.create {
        interaction.state.request.prompt.create = true;
        if let Err(e) = interaction::save(&state, &interaction).await {
            return e.into_response();
        }
    }
    let interaction = flow.interaction.take().expect("an interaction flow");
    let org_id = match registration_org(&state, &headers, &flow.client).await {
        Ok(org_id) => org_id,
        Err(e) => return e.into_response(),
    };
    let settings = match org_id {
        Some(org_id) => state.org_settings(org_id).await.ok(),
        None => None,
    };
    let email_as_username = settings.is_some_and(|s| s.registration_email_as_username);
    let password_required = match org_id {
        Some(org_id) => {
            match crate::keycloak::admin::authentication_flows::registration_password_required(
                &state, org_id,
            )
            .await
            {
                Ok(required) => required,
                Err(e) => return e.into_response(),
            }
        }
        None => true,
    };
    render_step_page(
        &state,
        &headers,
        interaction,
        Page::Register,
        "/login/register",
        |interaction| {
            json!({
                "email_as_username": email_as_username,
                "password_required": password_required,
                "form": {
                    "username": interaction.state.login_name.clone(),
                },
            })
        },
        StatusCode::OK,
    )
    .await
}

/// Create an account through the realm's self-registration flow.
#[utoipa::path(post, path = "/login/register", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, email, password, and optionally username and names"),
    responses((status = 303, description = "To the next authorization step, or back to the form")))]
pub async fn register_submit(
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
    let (mut flow, step) =
        match current_step(&state, &headers, &client_ctx, interaction.clone()).await {
            Ok(found) => found,
            Err(response) => return response,
        };
    if !matches!(&step, Step::Registration) {
        return elsewhere(flow, step);
    }
    let cookies = std::mem::take(&mut flow.cookies);
    if login_hardening::enforce_rate_limit(&state, "registration", &client_ctx)
        .await
        .is_some()
    {
        let response = back_to(
            &state,
            &mut interaction,
            "/login/register",
            "login.error.rate_limited",
        )
        .await;
        return interaction::with_cookies(response, cookies);
    }
    let field = |name: &str| {
        params
            .get(name)
            .ok()
            .flatten()
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let password = params
        .get("password")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_string();
    let confirmation = params
        .get("password-confirm")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_string();
    let email = field("email").to_lowercase();
    let mut username = field("username").to_lowercase();
    interaction.state.login_name = Some(username.clone());
    let org_id = match registration_org(&state, &headers, &flow.client).await {
        Ok(Some(org_id)) => org_id,
        Ok(None) => return StatusCode::FORBIDDEN.into_response(),
        Err(e) => return e.into_response(),
    };
    let settings = match state.org_settings(org_id).await {
        Ok(settings) => settings,
        Err(e) => return e.into_response(),
    };
    if !settings.registration_allowed {
        return StatusCode::FORBIDDEN.into_response();
    }
    let password_required =
        match crate::keycloak::admin::authentication_flows::registration_password_required(
            &state, org_id,
        )
        .await
        {
            Ok(required) => required,
            Err(e) => return e.into_response(),
        };
    if settings.registration_email_as_username {
        username = email.clone();
    }
    if password_required {
        if password != confirmation {
            let response = back_to(
                &state,
                &mut interaction,
                "/login/register",
                "action.error.password_mismatch",
            )
            .await;
            return interaction::with_cookies(response, cookies);
        }
        // Check password policy before checking account existence so specific
        // policy reasons never reveal whether an email is already registered.
        let holder = crate::auth::new_password::Holder::Member {
            org_id,
            user_name: (!username.is_empty()).then_some(username.as_str()),
            email: (!email.is_empty()).then_some(email.as_str()),
        };
        match crate::auth::new_password::check_violations(&state, holder, &password).await {
            Ok(Ok(())) => {}
            Ok(Err(violations)) => {
                let flash = crate::ui::password_errors::encode_flash(&violations);
                let response = back_to(&state, &mut interaction, "/login/register", &flash).await;
                return interaction::with_cookies(response, cookies);
            }
            Err(e) => return e.into_response(),
        }
    } else if hekatekey_identity::org_store::usable_email(&email).is_none() {
        let response = back_to(
            &state,
            &mut interaction,
            "/login/register",
            "register.error",
        )
        .await;
        return interaction::with_cookies(response, cookies);
    }
    let mut scim = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": username,
        "emails": [{ "value": email, "primary": true, "type": "work" }],
        "name": {
            "givenName": field("firstName"),
            "familyName": field("lastName"),
        },
    });
    if password_required {
        scim["password"] = json!(password);
    }
    match state.orgs.get_user_by_email(&email).await {
        Ok(_) => {
            let response = back_to(
                &state,
                &mut interaction,
                "/login/register",
                "register.error",
            )
            .await;
            return interaction::with_cookies(response, cookies);
        }
        Err(e) if e.is_not_found() => {}
        Err(e) => return crate::internal_error("checking registration email", e).into_response(),
    }
    let caller = Caller {
        org_id,
        domain: hekatekey_identity::scim::token::DEFAULT_PROVISIONING_DOMAIN.to_string(),
        read_only: false,
        actor: Actor::Token(Uuid::nil()),
        acting_as: hekatekey_identity::role::Role::Admin,
    };
    let ctx = service::Ctx {
        state: state.clone(),
        caller,
        base: Base::new(settings.issuer.as_deref(), org_id),
        settings,
        client: client_ctx.clone(),
        user_name_is_email: false,
    };
    let initial_actions: &[hekatekey_identity::required_actions::RequiredAction] =
        if password_required {
            &[]
        } else {
            &[
                hekatekey_identity::required_actions::RequiredAction::VerifyEmail,
                hekatekey_identity::required_actions::RequiredAction::UpdatePassword,
            ]
        };
    let created = match service::create_user_who_must_be_new(&ctx, &scim, initial_actions).await {
        Ok(created) => created,
        Err(e) if e.status >= 500 => {
            return ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "registration failed".to_string(),
            )
            .into_response()
        }
        Err(_) => {
            let response = back_to(
                &state,
                &mut interaction,
                "/login/register",
                "register.error",
            )
            .await;
            return interaction::with_cookies(response, cookies);
        }
    };
    let Some(user_id) = created
        .resource
        .get("id")
        .and_then(Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok())
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if let Err(e) =
        crate::keycloak::admin::groups::enroll_in_default_groups(&state, org_id, user_id).await
    {
        tracing::error!(%org_id, %user_id, error = %e, "enrolling registered user in default groups");
    }
    let evidence = match Evidence::of(&state, user_id).await {
        Ok(evidence) => evidence,
        Err(e) => return e.into_response(),
    };
    interaction.state.forget_sign_in();
    interaction.state.organization_id = Some(org_id);
    interaction.state.authenticated = Some(Authenticated {
        user_id,
        auth_time: Utc::now(),
        amr: amr_for(None),
        federated_org: None,
        evidence: Some(evidence),
        primary_otp_channel: None,
        execution_times: BTreeMap::new(),
    });
    if let Err(e) = interaction::save(&state, &interaction).await {
        return e.into_response();
    }
    let response = authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
    interaction::with_cookies(response, cookies)
}

async fn webauthn_context(
    state: &HekatekeyState,
    interaction: &Interaction,
) -> Result<Option<Value>, ApiError> {
    let Some(pending) = &interaction.state.pending_second_factor else {
        return Ok(None);
    };
    let credentials = state
        .storage
        .webauthn
        .list_credentials_for_account(pending.user_id)
        .await
        .map_err(|e| crate::internal_error("listing WebAuthn credentials", e))?;
    if credentials.is_empty() {
        return Ok(None);
    }
    let mfa = state
        .hardening
        .challenges
        .find_open_challenge(&pending.challenge_hash, Utc::now())
        .await
        .map_err(|e| crate::internal_error("reading an MFA challenge", e))?;
    let Some(mfa) = mfa else {
        return Ok(None);
    };
    if login_hardening::is_account_locked(state, pending.user_id, Some(mfa.org_id)).await? {
        return Ok(None);
    }
    let (rp, cfg) = crate::auth::webauthn_routes::resolve_relying_party(state).await?;
    let challenge = state
        .storage
        .webauthn
        .create_challenge(
            &generate_challenge(),
            WebAuthnChallengeKind::Authentication,
            Some(pending.user_id),
            Some(mfa.org_id),
            cfg.require_user_verification,
            cfg.challenge_ttl,
        )
        .await
        .map_err(|e| crate::internal_error("starting WebAuthn authentication", e))?;
    let options = build_authentication_options(
        &rp,
        &challenge.challenge,
        &credentials,
        cfg.require_user_verification,
        cfg.challenge_ttl,
    );
    let options = serde_json::to_string(&options)
        .map_err(|e| crate::internal_error("serializing WebAuthn options", e))?;
    Ok(Some(json!({
        "challengeId": challenge.id,
        "optionsJson": options,
    })))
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
    let Some(pending) = interaction.state.pending_second_factor.clone() else {
        return authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
    };
    let webauthn = match webauthn_context(&state, &interaction).await {
        Ok(context) => context,
        Err(e) => return e.into_response(),
    };
    let user_id = pending.user_id;
    let devices = match state.hardening.mfa.otp_devices(user_id).await {
        Ok(devices) => devices,
        Err(e) => return crate::internal_error("reading MFA status", e).into_response(),
    };
    let totp = !devices.is_empty();
    let has_passkeys = webauthn.is_some();
    let code = match mfa_routes::accepts_code(&state, user_id, has_passkeys).await {
        Ok(accepted) => accepted,
        Err(e) => return e.into_response(),
    };
    let locale = locale_of(&headers, &interaction);
    let strings = i18n::strings(locale, &[]);
    let mfa_org = state
        .hardening
        .challenges
        .find_open_challenge(&pending.challenge_hash, Utc::now())
        .await
        .ok()
        .flatten()
        .map(|c| c.org_id)
        .or(interaction.state.organization_id);
    let otp_mfa_channels: Vec<Value> = match super::otp::eligible_mfa_otp_channels(
        &state,
        mfa_org,
        user_id,
        pending.primary_amr.as_deref(),
        pending.primary_otp_channel,
    )
    .await
    {
        Ok(list) => list
            .into_iter()
            .map(|(ch, recipient)| {
                let label = strings
                    .get(super::otp::channel_label_key(ch))
                    .cloned()
                    .unwrap_or_else(|| ch.as_str().to_string());
                json!({
                    "channel": ch.as_str(),
                    "label": label,
                    "recipient": super::otp::redacted_recipient(ch, &recipient),
                })
            })
            .collect(),
        Err(e) => return e.into_response(),
    };
    let base = render::base_path(&state).await;
    let otp_mfa_send_url = format!("{base}/oauth/mfa/otp/send");
    render_step_page(
        &state,
        &headers,
        interaction,
        Page::Mfa,
        "/login/mfa",
        move |interaction| {
            let otp_mfa_pending = interaction
                .state
                .otp_challenge
                .as_ref()
                .filter(|c| c.purpose == OtpPurpose::SecondFactor && c.is_active(Utc::now()))
                .map(|c| {
                    let label = strings
                        .get(super::otp::channel_label_key(c.channel))
                        .cloned()
                        .unwrap_or_else(|| c.channel.as_str().to_string());
                    json!({
                        "channel": c.channel.as_str(),
                        "label": label,
                        "recipient": super::otp::redacted_recipient(c.channel, &c.recipient),
                    })
                });
            json!({
                "webauthn": webauthn,
                "totp": totp,
                // To choose from, with more than one (`login-otp.ftl`).
                "otp_devices": if devices.len() > 1 {
                    devices
                        .iter()
                        .map(|one| json!({ "id": one.id, "label": one.label }))
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                },
                "code": code,
                "otp_mfa_channels": otp_mfa_channels,
                "otp_mfa_pending": otp_mfa_pending,
                "urls": {
                    "otp_mfa_send": otp_mfa_send_url,
                },
            })
        },
        StatusCode::OK,
    )
    .await
}

/// Request a second-factor OTP code from the hosted MFA page (`POST /oauth/mfa/otp/send`).
#[utoipa::path(post, path = "/oauth/mfa/otp/send", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, channel"),
    responses((status = 303, description = "Back to /login/mfa with OTP pending or error")))]
pub async fn mfa_otp_send(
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
    let raw_channel = params.get("channel").ok().flatten().unwrap_or_default();
    let channel = match super::otp::parse_channel(raw_channel) {
        Ok(c) => c,
        Err(_) => {
            return back_to(&state, &mut interaction, "/login/mfa", "otp.error.channel").await;
        }
    };
    let locale = locale_of(&headers, &interaction);
    match super::otp::send_mfa_otp(&state, &client_ctx, &mut interaction, channel, locale).await {
        Ok(super::otp::OtpSendOutcome::Sent { .. }) => {
            let base = render::base_path(&state).await;
            super::see_other(&format!("{base}/login/mfa?interaction={}", interaction.id))
        }
        Ok(super::otp::OtpSendOutcome::BadRequest("mfa.error.expired")) => {
            back_to(&state, &mut interaction, "/login", "mfa.error.expired").await
        }
        Ok(super::otp::OtpSendOutcome::BadRequest(key)) => {
            back_to(&state, &mut interaction, "/login/mfa", key).await
        }
        Ok(super::otp::OtpSendOutcome::RateLimited) => {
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

async fn refuse_webauthn(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    pending: &PendingSecondFactor,
    challenge: &MfaChallenge,
) -> Outcome {
    if let Err(e) = state
        .hardening
        .challenges
        .record_failed_attempt(challenge.challenge_id)
        .await
    {
        tracing::warn!(error = %e, "could not count a failed WebAuthn assertion");
    }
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
            .metadata(json!({ "method": "webauthn" })),
    )
    .await;
    Outcome::Refused("mfa.error.code")
}

async fn webauthn_second_factor(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    params: &Params,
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
    let _turn = login_hardening::turn(state, pending.user_id).await;
    let mfa = state
        .hardening
        .challenges
        .find_open_challenge(&pending.challenge_hash, Utc::now())
        .await
        .map_err(|e| crate::internal_error("reading an MFA challenge", e))?;
    let holds = match pending.evidence {
        Some(evidence) => evidence.holds(state, pending.user_id, None).await?,
        None => false,
    };
    if !holds {
        crate::auth::evidence::record_ended(state, client_ctx, pending.user_id, None).await;
    }
    let Some(mfa) = mfa.filter(|_| holds) else {
        interaction.state.pending_second_factor = None;
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("mfa.error.expired"));
    };
    if login_hardening::is_account_locked(state, pending.user_id, Some(mfa.org_id)).await? {
        let _ = state
            .hardening
            .challenges
            .consume_challenge(mfa.challenge_id, Utc::now())
            .await;
        interaction.state.pending_second_factor = None;
        interaction::save(state, interaction).await?;
        return Ok(Outcome::RateLimited);
    }
    let field = |name: &str| params.get(name).ok().flatten().unwrap_or_default();
    let challenge_id = Uuid::parse_str(field("challenge-id")).ok();
    let client_data = field("client-data-json");
    let ceremony = crate::auth::webauthn_routes::consume_ceremony_challenge(
        state,
        challenge_id,
        client_data,
        WebAuthnChallengeKind::Authentication,
    )
    .await?;
    let Some(ceremony) = ceremony.filter(|challenge| {
        challenge.account_id == Some(pending.user_id) && challenge.org_id == Some(mfa.org_id)
    }) else {
        return Ok(refuse_webauthn(state, client_ctx, &pending, &mfa).await);
    };
    let raw_id = field("credential-id");
    let credential = match URL_SAFE_NO_PAD.decode(raw_id) {
        Ok(raw) => state
            .storage
            .webauthn
            .get_credential_by_credential_id(&raw)
            .await
            .map_err(|e| crate::internal_error("reading a WebAuthn credential", e))?,
        Err(_) => None,
    };
    let Some(credential) = credential.filter(|credential| credential.account_id == pending.user_id)
    else {
        return Ok(refuse_webauthn(state, client_ctx, &pending, &mfa).await);
    };
    let (rp, _) = crate::auth::webauthn_routes::resolve_relying_party(state).await?;
    let verified = verify_authentication(
        &rp,
        &ceremony.challenge,
        ceremony.require_user_verification,
        &credential,
        &AuthenticationResponse {
            id: raw_id.to_string(),
            client_data_json: client_data.to_string(),
            authenticator_data: field("authenticator-data").to_string(),
            signature: field("signature").to_string(),
            user_handle: Some(field("user-handle").to_string()).filter(|raw| !raw.is_empty()),
        },
    );
    let verified = match verified {
        Ok(verified) => verified,
        Err(_) => return Ok(refuse_webauthn(state, client_ctx, &pending, &mfa).await),
    };
    let updated = state
        .storage
        .webauthn
        .update_credential_usage(
            credential.id,
            verified.new_sign_count,
            verified.backup_eligible,
            verified.backup_state,
            Utc::now(),
        )
        .await
        .map_err(|e| crate::internal_error("updating WebAuthn usage", e))?;
    if !updated {
        return Ok(refuse_webauthn(state, client_ctx, &pending, &mfa).await);
    }
    if !state
        .hardening
        .challenges
        .consume_challenge(mfa.challenge_id, Utc::now())
        .await
        .map_err(|e| crate::internal_error("completing an MFA challenge", e))?
    {
        return Ok(Outcome::Refused("mfa.error.expired"));
    }
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::MfaVerified)
            .org(mfa.org_id)
            .actor_user(pending.user_id)
            .metadata(json!({ "method": "webauthn" })),
    )
    .await;
    let base_amr = match pending.primary_amr.as_deref() {
        Some("otp") => hekatekey_identity::oidc::amr_for_otp_with_second_factor("webauthn"),
        Some("x509") => crate::mtls::x509_user::amr_for_x509(Some("webauthn")),
        _ => amr_for(Some("webauthn")),
    };
    interaction.state.pending_second_factor = None;
    interaction.state.authenticated = Some(Authenticated {
        user_id: pending.user_id,
        auth_time: Utc::now(),
        amr: signed_in_by(base_amr, pending.federated_org),
        federated_org: pending.federated_org,
        evidence: pending.evidence,
        primary_otp_channel: None,
        execution_times: BTreeMap::new(),
    });
    interaction::save(state, interaction).await?;
    Ok(Outcome::Advanced)
}

/// Submit a second-factor code.
#[utoipa::path(post, path = "/login/mfa", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, code, selectedCredentialId?"),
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
    let outcome = if params.get("method").ok().flatten() == Some("webauthn") {
        webauthn_second_factor(&state, &client_ctx, &mut interaction, &params).await
    } else {
        let code = params
            .get("code")
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_string();
        let channel = match params
            .get("channel")
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
        {
            Some(raw) => match super::otp::parse_channel(raw) {
                Ok(c) => Some(c),
                Err(_) => {
                    return back_to(&state, &mut interaction, "/login/mfa", "otp.error.channel")
                        .await;
                }
            },
            None => None,
        };
        // Which authenticator app: none named is the first, one that is not
        // the user's is none of theirs.
        let device = match params.get("selectedCredentialId").ok().flatten() {
            None | Some("") => OtpChoice::First,
            Some(id) => OtpChoice::Device(Uuid::parse_str(id).unwrap_or_default()),
        };
        super::otp::verify_second_factor(
            &state,
            &client_ctx,
            &mut interaction,
            &code,
            device,
            channel,
        )
        .await
    };
    match outcome {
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
