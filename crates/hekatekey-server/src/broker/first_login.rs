//! First Broker Login steps (`idp-review-profile` and `idp-confirm-link`):
//!
//! - `GET/POST /login/broker-review`: lets a first-time federated user review
//!   and complete their `username`, `email`, `firstName`, and `lastName` before
//!   their local account is created and the OAuth authorization code is issued.
//! - `GET/POST /login/broker-confirm-link`: when an upstream identity matches
//!   an existing realm member by email and silent auto-linking is not permitted
//!   (unverified email or `trustEmail`/`linkByVerifiedEmail` disabled),
//!   requires the user to authenticate with their existing password (and second
//!   factor if enrolled) before linking the federated identity.

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    AccountResolutionPolicy, FederatedIdentityLink, IdentityProvider, ProviderVersion,
    UpdateProfileMode, VerifiedUpstreamIdentity,
};
use hekatekey_identity::lockout::FailedFactor;
use hekatekey_identity::mailer::public_link;
use hekatekey_identity::mfa::SecondFactorCode;
use hekatekey_identity::org_store::usable_email;
use hekatekey_identity::role::Role;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStoreError, UserWrite};
use hekatekey_identity::scim::token::DEFAULT_PROVISIONING_DOMAIN;
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_identity::webauthn::{
    build_authentication_options, generate_challenge, verify_authentication,
    AuthenticationResponse, WebAuthnChallengeKind,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::account::{self, Protocol, Voucher};
use crate::auth::evidence::{self, Evidence};
use crate::auth::federated::AMR_FEDERATED;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::routes::SignedIn;
use crate::auth::sign_in_name;
use crate::keycloak::admin::organizations;
use crate::keycloak::mail;
use crate::ldap::sign_in::{self, Checked};
use crate::oauth::authorize::{self, InteractionQuery};
use crate::oauth::interaction::{self, Interaction, PendingBrokerKind, PendingBrokerLogin};
use crate::oauth::pages;
use crate::ui::email_code::{self, Unverified};
use crate::ui::letters::{language_of, Letters};
use crate::ui::render;
use crate::ui::templates::Page;
use crate::{internal_error, ApiError, HekatekeyState};

pub(crate) const REVIEW_PATH: &str = "/login/broker-review";
pub(crate) const CONFIRM_LINK_PATH: &str = "/login/broker-confirm-link";
pub(crate) const VERIFY_LINK_PATH: &str = "/login/broker-verify-link";

const VERIFY_LINK_TYPE: &str = "idp-verify-link+jwt";
const VERIFY_LINK_TTL_MINUTES: i64 = 15;
const VERIFY_LINK_SENDS_PER_HOUR: u32 = 5;

fn is_truthy(raw: Option<&str>) -> bool {
    raw.map(str::trim).is_some_and(|v| {
        v == "1"
            || v.eq_ignore_ascii_case("true")
            || v.eq_ignore_ascii_case("on")
            || v.eq_ignore_ascii_case("yes")
    })
}

async fn existing_provider_link(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    provider_id: Uuid,
    new_subject: &str,
) -> Result<Option<FederatedIdentityLink>, ApiError> {
    let links = state
        .storage
        .broker_identities
        .list_for_account(org_id, user_id)
        .await
        .map_err(|e| internal_error("listing federated identity links", e))?;
    Ok(links
        .into_iter()
        .find(|l| l.provider_id == provider_id && l.external_subject != new_subject))
}

/// Return the existing user's canonical email if it matches `expected_email`
/// (case-insensitively) AND is already verified in `org_id`. Fail-closed: an
/// unverified or mismatched email cannot confirm linking by email token.
async fn verified_matching_email(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    expected_email: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let Some(expected) = expected_email.and_then(usable_email) else {
        return Ok(None);
    };
    let user = match state.orgs.get_user(user_id).await {
        Ok(user) => user,
        Err(e) if e.is_not_found() => return Ok(None),
        Err(e) => {
            return Err(internal_error(
                "loading user for email link verification",
                e,
            ))
        }
    };
    let Some(current) = user.email.as_deref().and_then(usable_email) else {
        return Ok(None);
    };
    if !current.eq_ignore_ascii_case(&expected) {
        return Ok(None);
    }
    match email_code::unverified_address(state, org_id, user_id).await? {
        Unverified::Nothing => Ok(Some(current.to_ascii_lowercase())),
        Unverified::Address { .. } | Unverified::NoAddress => Ok(None),
    }
}

fn verify_link_issuer(
    org_id: Uuid,
    settings: &crate::settings::EffectiveSettings,
) -> Result<String, ApiError> {
    let base = settings.issuer.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "email link verification requires an issuer",
        )
    })?;
    Ok(match crate::keycloak::current() {
        Some(realm) if realm.org_id == org_id => realm.issuer_under(base),
        _ => base.to_string(),
    })
}

fn signing_algorithm_for(settings: &crate::settings::EffectiveSettings) -> SigningAlgorithm {
    let alg = settings.tokens.signing_algorithm;
    if settings.tokens.pqc_only && !alg.is_post_quantum() {
        SigningAlgorithm::MlDsa65
    } else {
        alg
    }
}

fn claim_str(claims: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = claims
            .get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val.to_string());
        }
    }
    None
}

async fn has_password_factor(state: &HekatekeyState, org_id: Uuid, user_id: Uuid) -> bool {
    if state.credentials.get_password_hash(user_id).await.is_ok() {
        return true;
    }
    crate::ldap::password::link_of(state, user_id)
        .await
        .ok()
        .flatten()
        .is_some_and(|link| link.org_id == org_id)
}

fn pending_token_label(org_id: Uuid, provider_id: Uuid, interaction_id: Uuid) -> String {
    format!("broker-pending-token:{org_id}:{provider_id}:{interaction_id}")
}

fn seal_pending_tokens(
    state: &HekatekeyState,
    org_id: Uuid,
    provider: &IdentityProvider,
    interaction_id: Uuid,
    tokens: &Map<String, Value>,
) -> Result<Option<crate::oauth::interaction::SealedTokenEnvelope>, ApiError> {
    if !provider.settings.store_tokens {
        return Ok(None);
    }
    if state.is_sealed() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this server is sealed; unseal it to use the identity provider's tokens",
        ));
    }
    let label = pending_token_label(org_id, provider.id, interaction_id);
    let raw = serde_json::to_vec(tokens)
        .map_err(|e| internal_error("serializing pending upstream token", e))?;
    let sealed = state
        .tokens
        .seal_secret(&label, &raw)
        .map_err(|e| internal_error("sealing pending upstream token", e))?;
    Ok(Some(sealed.into()))
}

fn open_pending_tokens(
    state: &HekatekeyState,
    org_id: Uuid,
    provider_id: Uuid,
    interaction_id: Uuid,
    sealed: &crate::oauth::interaction::SealedTokenEnvelope,
) -> Result<Map<String, Value>, ApiError> {
    if state.is_sealed() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this server is sealed; unseal it to use the identity provider's tokens",
        ));
    }
    let label = pending_token_label(org_id, provider_id, interaction_id);
    let sealed_key = sealed.to_sealed_key();
    let raw = state
        .tokens
        .open_secret(&label, &sealed_key)
        .map_err(|e| internal_error("opening pending upstream token", e))?;
    serde_json::from_slice(&raw).map_err(|e| internal_error("parsing pending upstream token", e))
}

/// Inputs passed from the broker callback to [`maybe_pause`].
pub(crate) struct PauseContext<'a> {
    pub org_id: Uuid,
    pub provider: &'a IdentityProvider,
    pub verified: &'a VerifiedUpstreamIdentity,
    pub tokens: &'a Map<String, Value>,
    pub auth_time: DateTime<Utc>,
}

/// Inspect a verified upstream identity during an interactive OAuth broker
/// callback and, when first-broker-login user input is needed
/// (`idp-confirm-link` or `idp-review-profile`), persist `pending_broker` on
/// `interaction` and return the path to redirect the browser to.
///
/// Returns `Ok(None)` when the caller should proceed directly to
/// [`account::resolve`] (returning user, permitted silent auto-link, review
/// off/not needed, or refusal cases such as non-member / operator accounts).
pub(crate) async fn maybe_pause(
    state: &HekatekeyState,
    ctx: &ClientContext,
    pause: PauseContext<'_>,
    interaction: &mut Interaction,
) -> Result<Option<&'static str>, ApiError> {
    let PauseContext {
        org_id,
        provider,
        verified,
        tokens,
        auth_time,
    } = pause;
    let voucher = Voucher {
        org_id,
        provider: provider.version(),
        alias: &provider.alias,
        issuer: &provider.issuer_url,
        protocol: Protocol::Oidc,
        policy: AccountResolutionPolicy {
            jit_provisioning: provider.jit_provisioning,
            link_by_verified_email: provider.link_by_verified_email,
            without_email: provider.provider_preset.may_lack_email(),
        },
    };

    // Returning federated user: never pause.
    if voucher.link_of(state, ctx, verified).await?.is_some() {
        return Ok(None);
    }

    let same_email = match verified.email.as_deref() {
        Some(email) => account::account_with_email(state, org_id, email).await?,
        None => None,
    };

    // Existing account matched by email.
    if let Some(existing) = same_email {
        let has_existing_provider_link = existing_provider_link(
            state,
            org_id,
            existing.user_id,
            provider.id,
            &verified.subject,
        )
        .await?
        .is_some();

        // Silent auto-link is permitted only when email is verified, enabled,
        // and the account is not already linked to a different subject on this
        // provider (`idp-confirm-override-link`).
        if verified.email_verified && provider.link_by_verified_email && !has_existing_provider_link
        {
            return Ok(None);
        }
        // Hard security invariants: never offer confirm-link for non-members,
        // platform operators, blocked/locked accounts, or accounts excluded by
        // organization `requiresUserMembership`.
        if !existing.is_member_of_org || existing.is_platform_operator {
            return Ok(None);
        }
        if account::may_sign_in(state, ctx, org_id, existing.user_id)
            .await
            .is_err()
        {
            return Ok(None);
        }
        if organizations::enforce_broker_membership_for_user(
            state,
            org_id,
            &provider.alias,
            existing.user_id,
            verified.email.as_deref(),
        )
        .await
        .is_err()
        {
            return Ok(None);
        }
        let has_password = has_password_factor(state, org_id, existing.user_id).await;
        let can_verify_by_email =
            verified_matching_email(state, org_id, existing.user_id, verified.email.as_deref())
                .await?
                .is_some();
        if !has_password && !can_verify_by_email {
            return Ok(None);
        }

        let sealed_tokens = seal_pending_tokens(state, org_id, provider, interaction.id, tokens)?;
        interaction.state.pending_broker = Some(PendingBrokerLogin {
            kind: PendingBrokerKind::ConfirmLink,
            org_id,
            provider_id: provider.id,
            provider_version: provider.updated_at,
            provider_alias: provider.alias.clone(),
            provider_name: provider.display_name.clone(),
            issuer: provider.issuer_url.clone(),
            protocol: Protocol::Oidc,
            subject: verified.subject.clone(),
            email: verified.email.clone(),
            email_verified: verified.email_verified,
            username: verified.username.clone(),
            first_name: None,
            last_name: None,
            display_name: verified.display_name.clone(),
            auth_time,
            existing_user_id: Some(existing.user_id),
            raw_claims: verified.raw_claims.clone(),
            sealed_tokens,
        });
        interaction::save(state, interaction).await?;
        return Ok(Some(CONFIRM_LINK_PATH));
    }

    // New user (JIT provisioning): check `update_profile_on_first_login`.
    if !provider.jit_provisioning {
        return Ok(None);
    }
    let first_name = claim_str(&verified.raw_claims, &["given_name", "first_name"]);
    let last_name = claim_str(&verified.raw_claims, &["family_name", "last_name"]);
    let should_review = match provider.settings.update_profile_on_first_login {
        UpdateProfileMode::Off => false,
        UpdateProfileMode::On => true,
        UpdateProfileMode::Missing => {
            verified
                .email
                .as_deref()
                .is_none_or(|e| usable_email(e).is_none())
                || first_name.is_none()
                || last_name.is_none()
        }
    };
    if !should_review {
        return Ok(None);
    }

    let sealed_tokens = seal_pending_tokens(state, org_id, provider, interaction.id, tokens)?;
    interaction.state.pending_broker = Some(PendingBrokerLogin {
        kind: PendingBrokerKind::ReviewProfile,
        org_id,
        provider_id: provider.id,
        provider_version: provider.updated_at,
        provider_alias: provider.alias.clone(),
        provider_name: provider.display_name.clone(),
        issuer: provider.issuer_url.clone(),
        protocol: Protocol::Oidc,
        subject: verified.subject.clone(),
        email: verified.email.clone(),
        email_verified: verified.email_verified,
        username: verified.username.clone().or_else(|| verified.email.clone()),
        first_name,
        last_name,
        display_name: verified.display_name.clone(),
        auth_time,
        existing_user_id: None,
        raw_claims: verified.raw_claims.clone(),
        sealed_tokens,
    });
    interaction::save(state, interaction).await?;
    Ok(Some(REVIEW_PATH))
}

/// Load the provider referenced by `pending` and verify it is still enabled
/// and unchanged since the broker callback ran.
async fn verify_provider(
    state: &HekatekeyState,
    pending: &PendingBrokerLogin,
) -> Result<IdentityProvider, ApiError> {
    let provider = state
        .storage
        .identity_providers
        .get_by_id(pending.provider_id)
        .await
        .map_err(|e| internal_error("loading identity provider", e))?
        .filter(|p| p.enabled && p.org_id == pending.org_id)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "the identity provider is no longer available; start sign-in again",
            )
        })?;
    if provider.version()
        != (ProviderVersion {
            id: pending.provider_id,
            updated_at: pending.provider_version,
        })
    {
        return Err(account::provider_changed().error);
    }
    Ok(provider)
}

struct FinishedBroker<'a> {
    provider: &'a IdentityProvider,
    pending: &'a PendingBrokerLogin,
    user_id: Uuid,
    began_at: DateTime<Utc>,
    resolution: &'static str,
}

/// Finish a first-broker-login step once the local user is created or linked:
/// establish the federated session, clear `pending_broker`, audit, and resume
/// the OAuth interaction.
async fn finish_broker_interaction(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    headers: &HeaderMap,
    mut interaction: Interaction,
    done: FinishedBroker<'_>,
) -> Result<Response, ApiError> {
    let FinishedBroker {
        provider,
        pending,
        user_id,
        began_at,
        resolution,
    } = done;
    let by_provider = Evidence::since(state, user_id, began_at)
        .await?
        .map(|ev| ev.by_provider(pending.org_id, provider.id, pending.protocol));
    let held = match by_provider {
        Some(ev) => ev.check(state, user_id, Some(pending.org_id)).await?,
        None => None,
    };
    let (Some(evidence), Some(held)) = (by_provider, held) else {
        return Err(evidence::ended());
    };
    let mut signed_in = SignedIn {
        auth_time: Utc::now(),
        amr: vec![AMR_FEDERATED.to_string()],
        remember_me: interaction.state.remember_me,
        proof: held,
    };
    let session = account::start_session(
        state,
        client_ctx,
        pending.org_id,
        user_id,
        &signed_in,
        Some(&interaction),
    )
    .await?;
    signed_in.auth_time = pending.auth_time;
    let session_id = session.as_ref().map(|s| s.session_id);
    if let Some(session_id) = session_id {
        state
            .provider
            .oidc
            .set_session_authentication(session_id, signed_in.auth_time, &signed_in.amr)
            .await
            .map_err(|e| internal_error("recording the session's authentication", e))?;
    }
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::BrokerLoginSucceeded)
            .org(pending.org_id)
            .actor_user(user_id)
            .metadata(json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "issuer": provider.issuer_url,
                "resolution": resolution,
            })),
    )
    .await;
    if let Some(session_id) = session_id {
        crate::ssf::events::session_established(state, user_id, pending.org_id, session_id, None)
            .await;
    }
    let cookies: Vec<_> = session.map(|s| s.cookie).into_iter().collect();
    interaction.state.pending_broker = None;
    account::authenticate(
        state,
        &mut interaction,
        pending.org_id,
        user_id,
        session_id,
        signed_in,
        evidence,
    )
    .await?;
    let response = authorize::run_interaction(state, headers, client_ctx, interaction).await;
    Ok(interaction::with_cookies(response, cookies))
}

/// First broker login: render the Review Profile form (`idp-review-profile`).
#[utoipa::path(
    get,
    path = "/login/broker-review",
    security(()),
    tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id")),
    responses((status = 200, description = "The profile review form", content_type = "text/html", body = String))
)]
pub async fn review_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    let interaction = match pages::load_or_expired(&state, &headers, &query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let Some(pending) = interaction
        .state
        .pending_broker
        .clone()
        .filter(|p| p.kind == PendingBrokerKind::ReviewProfile)
    else {
        return authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
    };
    let email_as_username = state
        .org_settings(pending.org_id)
        .await
        .map(|s| s.registration_email_as_username)
        .unwrap_or(false);
    pages::render_step_page(
        &state,
        &headers,
        interaction,
        Page::BrokerReview,
        REVIEW_PATH,
        |_| {
            json!({
                "broker": {
                    "provider_name": pending.provider_name,
                    "email_as_username": email_as_username,
                    "username": pending.username,
                    "email": pending.email,
                    "first_name": pending.first_name,
                    "last_name": pending.last_name,
                }
            })
        },
        StatusCode::OK,
    )
    .await
}

/// First broker login: submit reviewed profile fields and complete sign-in.
#[utoipa::path(
    post,
    path = "/login/broker-review",
    security(()),
    tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, email, firstName, lastName, username"),
    responses((status = 303, description = "To the next step, or back to the form with an error"))
)]
pub async fn review_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = pages::form(&body);
    let mut interaction = match pages::posted_interaction(&state, &headers, &params).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    if login_hardening::enforce_rate_limit(&state, "login", &client_ctx)
        .await
        .is_some()
    {
        return pages::back_to(
            &state,
            &mut interaction,
            REVIEW_PATH,
            "login.error.rate_limited",
        )
        .await;
    }
    let Some(mut pending) = interaction
        .state
        .pending_broker
        .clone()
        .filter(|p| p.kind == PendingBrokerKind::ReviewProfile)
    else {
        return authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
    };
    if !account::can_continue(&interaction, pending.org_id) {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "the authorization interaction cannot continue with this organization",
        )
        .into_response();
    }
    let provider = match verify_provider(&state, &pending).await {
        Ok(provider) => provider,
        Err(e) => return e.into_response(),
    };
    let settings = match state.org_settings(pending.org_id).await {
        Ok(settings) => settings,
        Err(e) => return e.into_response(),
    };

    let field = |name: &str| {
        params
            .get(name)
            .ok()
            .flatten()
            .map(str::trim)
            .unwrap_or("")
            .to_string()
    };
    let email = field("email").to_ascii_lowercase();
    let first_name = field("firstName");
    let last_name = field("lastName");
    let username = if settings.registration_email_as_username {
        email.clone()
    } else {
        field("username").to_lowercase()
    };

    // Preserve user input on validation retry.
    pending.email = (!email.is_empty()).then(|| email.clone());
    pending.first_name = (!first_name.is_empty()).then(|| first_name.clone());
    pending.last_name = (!last_name.is_empty()).then(|| last_name.clone());
    pending.username = (!username.is_empty()).then(|| username.clone());
    interaction.state.pending_broker = Some(pending.clone());

    let valid_text =
        |s: &str, max: usize| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control);
    let Some(user_name_key) = user_name_key(&username).filter(|_| valid_text(&username, 320))
    else {
        return pages::back_to(
            &state,
            &mut interaction,
            REVIEW_PATH,
            "broker.error.invalid_profile",
        )
        .await;
    };
    if usable_email(&email).is_none()
        || !valid_text(&first_name, 255)
        || !valid_text(&last_name, 255)
    {
        return pages::back_to(
            &state,
            &mut interaction,
            REVIEW_PATH,
            "broker.error.invalid_profile",
        )
        .await;
    }

    // Refuse collisions with any existing account email or service account
    // username so review-profile can never silently link or take over an account.
    match state.orgs.get_user_by_email(&email).await {
        Ok(_) => {
            return pages::back_to(
                &state,
                &mut interaction,
                REVIEW_PATH,
                "broker.error.email_taken",
            )
            .await;
        }
        Err(e) if e.is_not_found() => {}
        Err(e) => return internal_error("checking email availability", e).into_response(),
    }
    match sign_in_name::taken_by_a_member(&state, pending.org_id, &email).await {
        Ok(true) => {
            return pages::back_to(
                &state,
                &mut interaction,
                REVIEW_PATH,
                "broker.error.email_taken",
            )
            .await;
        }
        Ok(false) => {}
        Err(e) => return e.into_response(),
    }
    match account::is_service_account_name(&state, pending.org_id, &username).await {
        Ok(true) => {
            return pages::back_to(
                &state,
                &mut interaction,
                REVIEW_PATH,
                "broker.error.username_taken",
            )
            .await;
        }
        Ok(false) => {}
        Err(e) => return e.into_response(),
    }

    let began_at = match evidence::begin(&state).await {
        Ok(at) => at,
        Err(e) => return e.into_response(),
    };
    let display_name = format!("{first_name} {last_name}");
    let mut document = Map::new();
    document.insert(
        "name".into(),
        json!({ "givenName": first_name, "familyName": last_name }),
    );
    document.insert(
        "emails".into(),
        json!([{ "value": email, "primary": true, "type": "work" }]),
    );
    document.insert("displayName".into(), json!(display_name));

    let write = UserWrite {
        user_name: username,
        user_name_key,
        document,
        domain: DEFAULT_PROVISIONING_DOMAIN.into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(Some(email.clone())),
        account_display_name: Some(display_name),
        allow_existing_account: false,
        acting_as: Role::Admin,
        required_actions: Vec::new(),
    };
    let created = match state.storage.scim.create_user(pending.org_id, &write).await {
        Ok(created) => created,
        Err(ScimStoreError::Conflict(_)) => {
            return pages::back_to(
                &state,
                &mut interaction,
                REVIEW_PATH,
                "broker.error.email_taken",
            )
            .await;
        }
        Err(ScimStoreError::Uniqueness(_)) => {
            return pages::back_to(
                &state,
                &mut interaction,
                REVIEW_PATH,
                "broker.error.username_taken",
            )
            .await;
        }
        Err(e) => return internal_error("provisioning reviewed broker user", e).into_response(),
    };

    let voucher = Voucher {
        org_id: pending.org_id,
        provider: provider.version(),
        alias: &provider.alias,
        issuer: &provider.issuer_url,
        protocol: pending.protocol,
        policy: AccountResolutionPolicy {
            jit_provisioning: provider.jit_provisioning,
            link_by_verified_email: provider.link_by_verified_email,
            without_email: provider.provider_preset.may_lack_email(),
        },
    };
    let link = match voucher
        .link(&state, created.user_id, &pending.subject, Some(&email))
        .await
    {
        Ok(Some(link)) if link.account_id == created.user_id => link,
        Ok(_) => {
            let _ = account::undo_provisioned(&state, &client_ctx, pending.org_id, created.user_id)
                .await;
            return account::provider_changed().error.into_response();
        }
        Err(e) => {
            let _ = account::undo_provisioned(&state, &client_ctx, pending.org_id, created.user_id)
                .await;
            return e.into_response();
        }
    };
    voucher
        .record(
            &state,
            &client_ctx,
            AuditEventType::BrokerUserProvisioned,
            link.account_id,
            json!({ "reviewedProfile": true }),
        )
        .await;
    if let Err(e) = super::mappers::apply_oidc(
        &state,
        &client_ctx,
        super::mappers::Context {
            org_id: pending.org_id,
            provider_id: provider.id,
            alias: &provider.alias,
            sync_mode: provider.settings.sync_mode,
            user_id: link.account_id,
            first_login: true,
        },
        &VerifiedUpstreamIdentity {
            subject: pending.subject.clone(),
            former_subject: None,
            email: Some(email.clone()),
            email_verified: pending.email_verified,
            display_name: pending.display_name.clone(),
            username: pending.username.clone(),
            raw_claims: pending.raw_claims.clone(),
        },
    )
    .await
    {
        return e.into_response();
    }
    if provider.settings.store_tokens {
        if let Some(sealed) = pending.sealed_tokens.as_ref() {
            let tokens = match open_pending_tokens(
                &state,
                pending.org_id,
                provider.id,
                interaction.id,
                sealed,
            ) {
                Ok(tokens) => tokens,
                Err(e) => {
                    let _ = account::undo_provisioned(
                        &state,
                        &client_ctx,
                        pending.org_id,
                        link.account_id,
                    )
                    .await;
                    return e.into_response();
                }
            };
            let kept =
                super::token::keep(&state, &provider, link.account_id, link.id, tokens).await;
            if provider.settings.grant_read_token {
                let given = match kept {
                    Ok(true) => {
                        super::flow::allow_reading_tokens(&state, pending.org_id, link.account_id)
                            .await
                    }
                    Ok(false) => Err(account::provider_changed().error),
                    Err(e) => Err(e),
                };
                if let Err(error) = given {
                    let _ = account::undo_provisioned(
                        &state,
                        &client_ctx,
                        pending.org_id,
                        link.account_id,
                    )
                    .await;
                    return error.into_response();
                }
            } else if let Err(error) = kept {
                let _ =
                    account::undo_provisioned(&state, &client_ctx, pending.org_id, link.account_id)
                        .await;
                return error.into_response();
            }
        }
    }

    match finish_broker_interaction(
        &state,
        &client_ctx,
        &headers,
        interaction,
        FinishedBroker {
            provider: &provider,
            pending: &pending,
            user_id: link.account_id,
            began_at,
            resolution: "jit_provisioned_reviewed",
        },
    )
    .await
    {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

/// First broker login: render the Confirm Account Link form (`idp-confirm-link`).
#[utoipa::path(
    get,
    path = "/login/broker-confirm-link",
    security(()),
    tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id")),
    responses((status = 200, description = "The confirm account link form", content_type = "text/html", body = String))
)]
pub async fn confirm_link_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    let interaction = match pages::load_or_expired(&state, &headers, &query).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    let Some(pending) = interaction
        .state
        .pending_broker
        .clone()
        .filter(|p| p.kind == PendingBrokerKind::ConfirmLink)
    else {
        return authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
    };
    let Some(existing_user_id) = pending.existing_user_id else {
        return authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
    };
    let requires_totp = state
        .hardening
        .mfa
        .is_totp_enabled(existing_user_id)
        .await
        .unwrap_or(false);
    let passkeys = match state
        .storage
        .webauthn
        .list_credentials_for_account(existing_user_id)
        .await
    {
        Ok(creds) => creds,
        Err(e) => return internal_error("listing WebAuthn credentials", e).into_response(),
    };
    let webauthn = if !passkeys.is_empty() {
        let locked =
            login_hardening::is_account_locked(&state, existing_user_id, Some(pending.org_id))
                .await
                .unwrap_or(true);
        if locked {
            None
        } else {
            let (rp, cfg) = match crate::auth::webauthn_routes::resolve_relying_party(&state).await
            {
                Ok(pair) => pair,
                Err(e) => return e.into_response(),
            };
            let challenge = match state
                .storage
                .webauthn
                .create_challenge(
                    &generate_challenge(),
                    WebAuthnChallengeKind::Authentication,
                    Some(existing_user_id),
                    Some(pending.org_id),
                    cfg.require_user_verification,
                    cfg.challenge_ttl,
                )
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    return internal_error("starting WebAuthn authentication", e).into_response()
                }
            };
            let options = build_authentication_options(
                &rp,
                &challenge.challenge,
                &passkeys,
                cfg.require_user_verification,
                cfg.challenge_ttl,
            );
            let options = match serde_json::to_string(&options) {
                Ok(s) => s,
                Err(e) => return internal_error("serializing WebAuthn options", e).into_response(),
            };
            Some(json!({
                "challengeId": challenge.id,
                "optionsJson": options,
            }))
        }
    } else {
        None
    };
    let has_password = has_password_factor(&state, pending.org_id, existing_user_id).await;
    let override_link = match existing_provider_link(
        &state,
        pending.org_id,
        existing_user_id,
        pending.provider_id,
        &pending.subject,
    )
    .await
    {
        Ok(existing) => existing.is_some(),
        Err(e) => return e.into_response(),
    };
    let has_issuer = state
        .org_settings(pending.org_id)
        .await
        .ok()
        .and_then(|s| s.issuer.clone())
        .is_some();
    let email_verification_available = has_issuer
        && verified_matching_email(
            &state,
            pending.org_id,
            existing_user_id,
            pending.email.as_deref(),
        )
        .await
        .ok()
        .flatten()
        .is_some();
    pages::render_step_page(
        &state,
        &headers,
        interaction,
        Page::BrokerConfirmLink,
        CONFIRM_LINK_PATH,
        |_| {
            json!({
                "broker": {
                    "provider_name": pending.provider_name,
                    "email": pending.email,
                    "has_password": has_password,
                    "override_link": override_link,
                    "email_verification_available": email_verification_available,
                    "requires_totp": requires_totp,
                    "webauthn": webauthn,
                }
            })
        },
        StatusCode::OK,
    )
    .await
}

/// First broker login: verify existing account password (and MFA if enrolled)
/// before linking the federated identity and completing sign-in.
#[utoipa::path(
    post,
    path = "/login/broker-confirm-link",
    security(()),
    tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, password, optional code (MFA)"),
    responses((status = 303, description = "To the next step, or back to the form with an error"))
)]
pub async fn confirm_link_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = pages::form(&body);
    let mut interaction = match pages::posted_interaction(&state, &headers, &params).await {
        Ok(interaction) => interaction,
        Err(response) => return response,
    };
    if login_hardening::enforce_rate_limit(&state, "login", &client_ctx)
        .await
        .is_some()
    {
        return pages::back_to(
            &state,
            &mut interaction,
            CONFIRM_LINK_PATH,
            "login.error.rate_limited",
        )
        .await;
    }
    let Some(pending) = interaction
        .state
        .pending_broker
        .clone()
        .filter(|p| p.kind == PendingBrokerKind::ConfirmLink)
    else {
        return authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
    };
    let Some(existing_user_id) = pending.existing_user_id else {
        return authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
    };
    if !account::can_continue(&interaction, pending.org_id) {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "the authorization interaction cannot continue with this organization",
        )
        .into_response();
    }
    let provider = match verify_provider(&state, &pending).await {
        Ok(provider) => provider,
        Err(e) => return e.into_response(),
    };

    // Re-check all security boundaries before verifying credentials:
    // active org member, never platform operator, never disabled/suspended/locked.
    let is_operator = match state
        .storage
        .admin
        .is_platform_admin(existing_user_id)
        .await
    {
        Ok(flag) => flag,
        Err(e) => return internal_error("checking platform operator", e).into_response(),
    };
    if is_operator
        || account::may_sign_in(&state, &client_ctx, pending.org_id, existing_user_id)
            .await
            .is_err()
    {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "this account cannot be linked through this identity provider",
        )
        .into_response();
    }
    if let Err(e) = organizations::enforce_broker_membership_for_user(
        &state,
        pending.org_id,
        &provider.alias,
        existing_user_id,
        pending.email.as_deref(),
    )
    .await
    {
        return e.into_response();
    }
    let override_link = match existing_provider_link(
        &state,
        pending.org_id,
        existing_user_id,
        provider.id,
        &pending.subject,
    )
    .await
    {
        Ok(existing) => existing.is_some(),
        Err(e) => return e.into_response(),
    };
    let confirm_override = is_truthy(params.get("confirm_override").ok().flatten());
    if override_link && !confirm_override {
        return pages::back_to(
            &state,
            &mut interaction,
            CONFIRM_LINK_PATH,
            "broker.error.confirm_override_required",
        )
        .await;
    }

    // Email link verification path (`idp-email-verification` / `IdpVerifyAccountLink`).
    if params.get("method").ok().flatten() == Some("email") {
        let user_key = existing_user_id.to_string();
        if login_hardening::count_request(
            &state,
            "broker_link_email",
            &user_key,
            &client_ctx,
            email_code::an_hour(VERIFY_LINK_SENDS_PER_HOUR),
        )
        .await
        .is_err()
        {
            return pages::back_to(
                &state,
                &mut interaction,
                CONFIRM_LINK_PATH,
                "login.error.rate_limited",
            )
            .await;
        }
        let verified_email = match verified_matching_email(
            &state,
            pending.org_id,
            existing_user_id,
            pending.email.as_deref(),
        )
        .await
        {
            Ok(Some(email)) => email,
            Ok(None) => {
                return pages::back_to(
                    &state,
                    &mut interaction,
                    CONFIRM_LINK_PATH,
                    "broker.error.email_not_verified",
                )
                .await;
            }
            Err(e) => return e.into_response(),
        };
        let settings = match state.org_settings(pending.org_id).await {
            Ok(settings) => settings,
            Err(e) => return e.into_response(),
        };
        let issuer = match verify_link_issuer(pending.org_id, &settings) {
            Ok(issuer) => issuer,
            Err(e) => return e.into_response(),
        };
        let now = Utc::now();
        let expires = now + Duration::minutes(VERIFY_LINK_TTL_MINUTES);
        let jti = Uuid::new_v4().to_string();
        let claims = json!({
            "iss": issuer,
            "sub": existing_user_id,
            "org": pending.org_id,
            "provider_id": provider.id,
            "provider_alias": provider.alias,
            "provider_version": provider.updated_at.to_rfc3339(),
            "external_subject": pending.subject,
            "email": verified_email,
            "override": override_link,
            "interaction": interaction.id,
            "jti": jti,
            "iat": now.timestamp(),
            "exp": expires.timestamp(),
            "typ": VERIFY_LINK_TYPE,
        });
        let token = match state
            .tokens
            .sign(
                signing_algorithm_for(&settings),
                Some(VERIFY_LINK_TYPE),
                &claims,
            )
            .await
        {
            Ok(token) => token,
            Err(e) => {
                return internal_error("signing an identity provider link token", e).into_response()
            }
        };
        let link = public_link(&issuer, &format!("{VERIFY_LINK_PATH}?token={token}"));
        let locale = language_of(&state, &settings, Some(existing_user_id)).await;
        let letters = Letters::of(&state, Some(pending.org_id), locale).await;
        let message = letters.identity_provider_link(
            &verified_email,
            &provider.display_name,
            &link,
            VERIFY_LINK_TTL_MINUTES,
        );
        let mailer = match mail::mailer_of(&state, pending.org_id, &settings).await {
            Ok(mailer) => mailer,
            Err(e) => return internal_error("loading the realm mailer", e).into_response(),
        };
        if let Err(e) = mailer.send(&message).await {
            return internal_error("sending an identity provider link email", e).into_response();
        }
        return pages::back_to(
            &state,
            &mut interaction,
            CONFIRM_LINK_PATH,
            "broker.confirm_link.email_sent",
        )
        .await;
    }

    let existing_user = match state.orgs.get_user(existing_user_id).await {
        Ok(user) => user,
        Err(e) => return internal_error("loading existing user", e).into_response(),
    };

    let password = params
        .get("password")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_string();
    let login_name = existing_user
        .email
        .as_deref()
        .or(pending.email.as_deref())
        .unwrap_or("");
    let checked = match sign_in::check(
        &state,
        Some(pending.org_id),
        login_name,
        Some(existing_user.clone()),
        &password,
        &client_ctx,
    )
    .await
    {
        Ok(checked) => checked,
        Err(e) => return e.into_response(),
    };
    match checked {
        Checked::Verified(verified_pwd) => {
            if verified_pwd.user.user_id != existing_user_id {
                return pages::back_to(
                    &state,
                    &mut interaction,
                    CONFIRM_LINK_PATH,
                    "broker.error.confirm_link_credentials",
                )
                .await;
            }
        }
        Checked::Wrong => {
            return pages::back_to(
                &state,
                &mut interaction,
                CONFIRM_LINK_PATH,
                "broker.error.confirm_link_credentials",
            )
            .await;
        }
        Checked::Unavailable => {
            return pages::back_to(
                &state,
                &mut interaction,
                CONFIRM_LINK_PATH,
                "login.error.unavailable",
            )
            .await;
        }
    }

    // If the existing account has ANY second factor enrolled (TOTP or WebAuthn
    // passkeys), require a valid second-factor proof before creating the
    // federated identity link. Fail closed when WebAuthn is enrolled and no
    // valid assertion (or TOTP, if also enrolled) is presented.
    let totp_enabled = match state.hardening.mfa.is_totp_enabled(existing_user_id).await {
        Ok(enabled) => enabled,
        Err(e) => return internal_error("checking MFA status", e).into_response(),
    };
    let passkeys = match state
        .storage
        .webauthn
        .list_credentials_for_account(existing_user_id)
        .await
    {
        Ok(creds) => creds,
        Err(e) => return internal_error("listing WebAuthn credentials", e).into_response(),
    };
    let has_webauthn = !passkeys.is_empty();
    if totp_enabled || has_webauthn {
        if login_hardening::enforce_rate_limit(&state, "mfa", &client_ctx)
            .await
            .is_some()
        {
            return pages::back_to(
                &state,
                &mut interaction,
                CONFIRM_LINK_PATH,
                "login.error.rate_limited",
            )
            .await;
        }
        let field = |name: &str| params.get(name).ok().flatten().unwrap_or_default();
        let has_webauthn_submission = !field("credential-id").is_empty()
            || !field("client-data-json").is_empty()
            || !field("authenticator-data").is_empty()
            || !field("signature").is_empty();
        if has_webauthn && has_webauthn_submission {
            let webauthn_ok = async {
                let challenge_id = Uuid::parse_str(field("challenge-id")).ok();
                let client_data = field("client-data-json");
                let ceremony = crate::auth::webauthn_routes::consume_ceremony_challenge(
                    &state,
                    challenge_id,
                    client_data,
                    WebAuthnChallengeKind::Authentication,
                )
                .await?;
                let Some(ceremony) = ceremony.filter(|c| {
                    c.account_id == Some(existing_user_id) && c.org_id == Some(pending.org_id)
                }) else {
                    return Ok::<bool, ApiError>(false);
                };
                let raw_id = field("credential-id");
                let credential = match URL_SAFE_NO_PAD.decode(raw_id) {
                    Ok(raw) => state
                        .storage
                        .webauthn
                        .get_credential_by_credential_id(&raw)
                        .await
                        .map_err(|e| internal_error("reading a WebAuthn credential", e))?,
                    Err(_) => None,
                };
                let Some(credential) = credential.filter(|c| c.account_id == existing_user_id)
                else {
                    return Ok(false);
                };
                let (rp, _) = crate::auth::webauthn_routes::resolve_relying_party(&state).await?;
                let Ok(verified) = verify_authentication(
                    &rp,
                    &ceremony.challenge,
                    ceremony.require_user_verification,
                    &credential,
                    &AuthenticationResponse {
                        id: raw_id.to_string(),
                        client_data_json: client_data.to_string(),
                        authenticator_data: field("authenticator-data").to_string(),
                        signature: field("signature").to_string(),
                        user_handle: Some(field("user-handle").to_string())
                            .filter(|raw| !raw.is_empty()),
                    },
                ) else {
                    return Ok(false);
                };
                state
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
                    .map_err(|e| internal_error("updating WebAuthn usage", e))
            }
            .await;
            let webauthn_ok = match webauthn_ok {
                Ok(ok) => ok,
                Err(e) => return e.into_response(),
            };
            if !webauthn_ok {
                login_hardening::record_credential_failure(
                    &state,
                    existing_user_id,
                    Some(pending.org_id),
                    FailedFactor::Second,
                    &client_ctx,
                )
                .await;
                login_hardening::record(
                    &state,
                    client_ctx
                        .event(AuditEventType::MfaFailed)
                        .org(pending.org_id)
                        .target_user(existing_user_id)
                        .metadata(json!({ "method": "webauthn", "via": "confirm_link" })),
                )
                .await;
                return pages::back_to(
                    &state,
                    &mut interaction,
                    CONFIRM_LINK_PATH,
                    "mfa.error.webauthn",
                )
                .await;
            }
            login_hardening::record(
                &state,
                client_ctx
                    .event(AuditEventType::MfaVerified)
                    .org(pending.org_id)
                    .actor_user(existing_user_id)
                    .metadata(json!({ "method": "webauthn", "via": "confirm_link" })),
            )
            .await;
        } else if totp_enabled {
            let code = field("code").trim();
            let verified_mfa =
                match crate::auth::mfa_routes::check_second_factor(&state, existing_user_id, code)
                    .await
                {
                    Ok(method) => method,
                    Err(e) => return e.into_response(),
                };
            let Some(method) = verified_mfa else {
                login_hardening::record_credential_failure(
                    &state,
                    existing_user_id,
                    Some(pending.org_id),
                    FailedFactor::Second,
                    &client_ctx,
                )
                .await;
                login_hardening::record(
                    &state,
                    client_ctx
                        .event(AuditEventType::MfaFailed)
                        .org(pending.org_id)
                        .target_user(existing_user_id)
                        .metadata(json!({ "method": SecondFactorCode::classify(code).method() })),
                )
                .await;
                return pages::back_to(
                    &state,
                    &mut interaction,
                    CONFIRM_LINK_PATH,
                    "mfa.error.code",
                )
                .await;
            };
            login_hardening::record(
                &state,
                client_ctx
                    .event(AuditEventType::MfaVerified)
                    .org(pending.org_id)
                    .actor_user(existing_user_id)
                    .metadata(json!({ "method": method, "via": "confirm_link" })),
            )
            .await;
        } else {
            // Passkey/WebAuthn is enrolled without TOTP and no WebAuthn
            // assertion was submitted: fail closed.
            login_hardening::record_credential_failure(
                &state,
                existing_user_id,
                Some(pending.org_id),
                FailedFactor::Second,
                &client_ctx,
            )
            .await;
            login_hardening::record(
                &state,
                client_ctx
                    .event(AuditEventType::MfaFailed)
                    .org(pending.org_id)
                    .target_user(existing_user_id)
                    .metadata(json!({ "method": "webauthn", "via": "confirm_link" })),
            )
            .await;
            return pages::back_to(
                &state,
                &mut interaction,
                CONFIRM_LINK_PATH,
                "mfa.error.webauthn",
            )
            .await;
        }
    }

    let began_at = match evidence::begin(&state).await {
        Ok(at) => at,
        Err(e) => return e.into_response(),
    };
    let voucher = Voucher {
        org_id: pending.org_id,
        provider: provider.version(),
        alias: &provider.alias,
        issuer: &provider.issuer_url,
        protocol: pending.protocol,
        policy: AccountResolutionPolicy {
            jit_provisioning: provider.jit_provisioning,
            link_by_verified_email: provider.link_by_verified_email,
            without_email: provider.provider_preset.may_lack_email(),
        },
    };
    if override_link {
        if let Err(e) = state
            .storage
            .broker_identities
            .unlink(pending.org_id, existing_user_id, provider.id)
            .await
        {
            return internal_error("replacing existing federated identity link", e).into_response();
        }
    }
    let link = match voucher
        .link(
            &state,
            existing_user_id,
            &pending.subject,
            pending.email.as_deref(),
        )
        .await
    {
        Ok(Some(link)) if link.account_id == existing_user_id => link,
        Ok(_) => return account::provider_changed().error.into_response(),
        Err(e) => return e.into_response(),
    };
    voucher
        .record(
            &state,
            &client_ctx,
            AuditEventType::BrokerIdentityLinked,
            existing_user_id,
            json!({ "via": "confirm_link", "override": override_link }),
        )
        .await;
    if let Err(e) = super::mappers::apply_oidc(
        &state,
        &client_ctx,
        super::mappers::Context {
            org_id: pending.org_id,
            provider_id: provider.id,
            alias: &provider.alias,
            sync_mode: provider.settings.sync_mode,
            user_id: existing_user_id,
            first_login: true,
        },
        &VerifiedUpstreamIdentity {
            subject: pending.subject.clone(),
            former_subject: None,
            email: pending.email.clone(),
            email_verified: pending.email_verified,
            display_name: pending.display_name.clone(),
            username: pending.username.clone(),
            raw_claims: pending.raw_claims.clone(),
        },
    )
    .await
    {
        return e.into_response();
    }
    if provider.settings.store_tokens {
        if let Some(sealed) = pending.sealed_tokens.as_ref() {
            let tokens = match open_pending_tokens(
                &state,
                pending.org_id,
                provider.id,
                interaction.id,
                sealed,
            ) {
                Ok(tokens) => tokens,
                Err(e) => return e.into_response(),
            };
            if let Err(e) =
                super::token::keep(&state, &provider, existing_user_id, link.id, tokens).await
            {
                return e.into_response();
            }
        }
    }

    match finish_broker_interaction(
        &state,
        &client_ctx,
        &headers,
        interaction,
        FinishedBroker {
            provider: &provider,
            pending: &pending,
            user_id: link.account_id,
            began_at,
            resolution: "confirmed_link",
        },
    )
    .await
    {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

// ── IdpVerifyAccountLink (`idp-email-verification`) ──────────────────────

#[derive(Deserialize)]
pub struct VerifyLinkQuery {
    pub token: String,
}

struct VerifyLinkClaims {
    user_id: Uuid,
    provider_id: Uuid,
    provider_alias: String,
    provider_version: DateTime<Utc>,
    external_subject: String,
    email: String,
    override_link: bool,
    interaction_id: Option<Uuid>,
    jti: String,
    expires: DateTime<Utc>,
}

struct ValidatedVerifyLink {
    claims: VerifyLinkClaims,
    provider: IdentityProvider,
    has_existing_link: bool,
}

async fn verify_link_realm(
    state: &HekatekeyState,
    headers: &HeaderMap,
) -> Result<Option<Uuid>, ApiError> {
    if let Some(org_id) = crate::keycloak::current().map(|realm| realm.org_id) {
        return Ok(Some(org_id));
    }
    authorize::host_org(state, headers).await
}

async fn invalid_verify_link(
    state: &HekatekeyState,
    headers: &HeaderMap,
    org_id: Uuid,
) -> Response {
    let locale = render::locale_for(headers, &[], None);
    render::error_page(
        state,
        headers,
        Some(org_id),
        locale,
        "invalid_request",
        "error.invalid_request",
    )
    .await
}

async fn parse_verify_link_claims(
    state: &HekatekeyState,
    token: &str,
    issuer: &str,
    org_id: Uuid,
    pqc_only: bool,
) -> Result<Option<VerifyLinkClaims>, ApiError> {
    if !hekatekey_identity::token::looks_like_jwt(token) {
        return Ok(None);
    }
    let jwks = state
        .tokens
        .jwks()
        .await
        .map_err(|e| internal_error("reading token signing keys", e))?;
    let Ok(verified) = hekatekey_identity::token::verify_jws_with_pqc(token, &jwks, pqc_only)
    else {
        return Ok(None);
    };
    if !verified
        .typ
        .as_deref()
        .is_some_and(|typ| hekatekey_identity::token::typ_matches(typ, VERIFY_LINK_TYPE))
    {
        return Ok(None);
    }
    let Ok(claims) = serde_json::from_slice::<Map<String, Value>>(&verified.payload) else {
        return Ok(None);
    };
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let exp = claims.get("exp").and_then(Value::as_i64);
    let iat = claims.get("iat").and_then(Value::as_i64);
    let now_ts = Utc::now().timestamp();
    let org_str = org_id.to_string();
    let valid_window = match (iat, exp) {
        (Some(iat), Some(exp)) => {
            exp > now_ts && exp >= iat && (exp - iat) <= (VERIFY_LINK_TTL_MINUTES * 60 + 60)
        }
        _ => false,
    };
    if text("typ") != Some(VERIFY_LINK_TYPE)
        || text("iss") != Some(issuer)
        || text("org") != Some(org_str.as_str())
        || !valid_window
    {
        return Ok(None);
    }
    let user_id = text("sub").and_then(|raw| Uuid::parse_str(raw).ok());
    let provider_id = text("provider_id").and_then(|raw| Uuid::parse_str(raw).ok());
    let provider_alias = text("provider_alias")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let provider_version = text("provider_version")
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let external_subject = text("external_subject")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let email = text("email")
        .and_then(usable_email)
        .map(|s| s.to_ascii_lowercase());
    let override_link = claims
        .get("override")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let interaction_id = text("interaction").and_then(|raw| Uuid::parse_str(raw).ok());
    let jti = text("jti").filter(|s| !s.is_empty()).map(str::to_string);
    let expires = exp.and_then(|seconds| DateTime::from_timestamp(seconds, 0));

    Ok(
        match (
            user_id,
            provider_id,
            provider_alias,
            provider_version,
            external_subject,
            email,
            jti,
            expires,
        ) {
            (
                Some(user_id),
                Some(provider_id),
                Some(provider_alias),
                Some(provider_version),
                Some(external_subject),
                Some(email),
                Some(jti),
                Some(expires),
            ) => Some(VerifyLinkClaims {
                user_id,
                provider_id,
                provider_alias,
                provider_version,
                external_subject,
                email,
                override_link,
                interaction_id,
                jti,
                expires,
            }),
            _ => None,
        },
    )
}

async fn load_valid_verify_link(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    org_id: Uuid,
    token: &str,
) -> Result<Option<ValidatedVerifyLink>, ApiError> {
    let settings = state.org_settings(org_id).await?;
    let issuer = match verify_link_issuer(org_id, &settings) {
        Ok(issuer) => issuer,
        Err(_) => return Ok(None),
    };
    let Some(claims) =
        parse_verify_link_claims(state, token, &issuer, org_id, settings.tokens.pqc_only).await?
    else {
        return Ok(None);
    };
    let Some(provider) = state
        .storage
        .identity_providers
        .get_by_id(claims.provider_id)
        .await
        .map_err(|e| internal_error("loading identity provider", e))?
        .filter(|p| {
            p.enabled
                && p.org_id == org_id
                && p.alias == claims.provider_alias
                && p.updated_at == claims.provider_version
        })
    else {
        return Ok(None);
    };
    let is_operator = state
        .storage
        .admin
        .is_platform_admin(claims.user_id)
        .await
        .map_err(|e| internal_error("checking platform operator", e))?;
    if is_operator {
        return Ok(None);
    }
    if account::may_sign_in(state, client_ctx, org_id, claims.user_id)
        .await
        .is_err()
    {
        return Ok(None);
    }
    if organizations::enforce_broker_membership_for_user(
        state,
        org_id,
        &provider.alias,
        claims.user_id,
        Some(&claims.email),
    )
    .await
    .is_err()
    {
        return Ok(None);
    }
    if verified_matching_email(state, org_id, claims.user_id, Some(&claims.email))
        .await?
        .is_none()
    {
        return Ok(None);
    }
    // Refuse if the external subject is already linked to a different account.
    if let Some(existing_sub) = state
        .storage
        .broker_identities
        .find_by_subject(provider.id, &claims.external_subject)
        .await
        .map_err(|e| internal_error("checking existing federated subject", e))?
    {
        if existing_sub.account_id != claims.user_id {
            return Ok(None);
        }
    }
    let has_existing_link = existing_provider_link(
        state,
        org_id,
        claims.user_id,
        provider.id,
        &claims.external_subject,
    )
    .await?
    .is_some();
    // Fail-closed: an override cannot proceed unless the token itself
    // explicitly authorized overriding an existing link.
    if has_existing_link && !claims.override_link {
        return Ok(None);
    }
    Ok(Some(ValidatedVerifyLink {
        claims,
        provider,
        has_existing_link,
    }))
}

/// First broker login: display the email account-link confirmation page
/// (`idp-email-verification` / `IdpVerifyAccountLink`).
#[utoipa::path(
    get,
    path = "/login/broker-verify-link",
    security(()),
    tag = "oauth",
    params(("token" = String, Query, description = "The signed single-use account-link verification token")),
    responses(
        (status = 200, description = "Confirmation page", content_type = "text/html", body = String),
        (status = 400, description = "Invalid, expired, or ineligible token", content_type = "text/html", body = String)
    )
)]
pub async fn verify_link_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Query(query): Query<VerifyLinkQuery>,
) -> Response {
    let org_id = match verify_link_realm(&state, &headers).await {
        Ok(Some(org_id)) => org_id,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return e.into_response(),
    };
    match load_valid_verify_link(&state, &client_ctx, org_id, &query.token).await {
        Ok(Some(validated)) => {
            let locale = render::locale_for(&headers, &[], None);
            let action = format!("{}{VERIFY_LINK_PATH}", render::base_path(&state).await);
            render::render_page(
                &state,
                Some(org_id),
                locale,
                Page::BrokerVerifyLink,
                json!({
                    "broker_verify": {
                        "token": query.token,
                        "provider_name": validated.provider.display_name,
                        "email": validated.claims.email,
                        "override_link": validated.has_existing_link || validated.claims.override_link,
                        "completed": false,
                    },
                    "urls": { "action": action },
                }),
                StatusCode::OK,
            )
            .await
        }
        Ok(None) => invalid_verify_link(&state, &headers, org_id).await,
        Err(e) => e.into_response(),
    }
}

/// First broker login: atomically consume an `IdpVerifyAccountLink` action
/// token, link the external identity (replacing any prior link when confirmed),
/// and establish the federated session.
#[utoipa::path(
    post,
    path = "/login/broker-verify-link",
    security(()),
    tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "token, optional confirm_override"),
    responses(
        (status = 303, description = "Resumes the active OAuth interaction with the linked federated session"),
        (status = 200, description = "Account linked and federated session established", content_type = "text/html", body = String),
        (status = 400, description = "Invalid, expired, replayed, or unconfirmed override token", content_type = "text/html", body = String)
    )
)]
pub async fn verify_link_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let org_id = match verify_link_realm(&state, &headers).await {
        Ok(Some(org_id)) => org_id,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return e.into_response(),
    };
    if let Err(e) = crate::auth::routes::require_same_origin(&headers) {
        return e.into_response();
    }
    if login_hardening::enforce_rate_limit(&state, "login", &client_ctx)
        .await
        .is_some()
    {
        return ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too many requests").into_response();
    }
    let params = pages::form(&body);
    let Some(token) = params
        .get("token")
        .ok()
        .flatten()
        .filter(|t| !t.is_empty())
        .map(str::to_string)
    else {
        return invalid_verify_link(&state, &headers, org_id).await;
    };
    let confirm_override = is_truthy(params.get("confirm_override").ok().flatten());
    let validated = match load_valid_verify_link(&state, &client_ctx, org_id, &token).await {
        Ok(Some(validated)) => validated,
        Ok(None) => return invalid_verify_link(&state, &headers, org_id).await,
        Err(e) => return e.into_response(),
    };
    let needs_override = validated.has_existing_link || validated.claims.override_link;
    if needs_override && !confirm_override {
        return invalid_verify_link(&state, &headers, org_id).await;
    }

    // Consume the token's `jti` atomically before performing any state mutation.
    let namespace = format!("idp-verify-link:{org_id}");
    let first = match state
        .storage
        .jwt_replay
        .record(&namespace, &validated.claims.jti, validated.claims.expires)
        .await
    {
        Ok(first) => first,
        Err(e) => return internal_error("consuming an account-link token", e).into_response(),
    };
    if !first {
        return invalid_verify_link(&state, &headers, org_id).await;
    }

    let began_at = match evidence::begin(&state).await {
        Ok(at) => at,
        Err(e) => return e.into_response(),
    };
    let provider = validated.provider;
    let claims = validated.claims;
    if validated.has_existing_link {
        if let Err(e) = state
            .storage
            .broker_identities
            .unlink(org_id, claims.user_id, provider.id)
            .await
        {
            return internal_error("replacing existing federated identity link", e).into_response();
        }
    }
    let voucher = Voucher {
        org_id,
        provider: provider.version(),
        alias: &provider.alias,
        issuer: &provider.issuer_url,
        protocol: Protocol::Oidc,
        policy: AccountResolutionPolicy {
            jit_provisioning: provider.jit_provisioning,
            link_by_verified_email: provider.link_by_verified_email,
            without_email: provider.provider_preset.may_lack_email(),
        },
    };
    let link = match voucher
        .link(
            &state,
            claims.user_id,
            &claims.external_subject,
            Some(&claims.email),
        )
        .await
    {
        Ok(Some(link)) if link.account_id == claims.user_id => link,
        Ok(_) => return account::provider_changed().error.into_response(),
        Err(e) => return e.into_response(),
    };
    voucher
        .record(
            &state,
            &client_ctx,
            AuditEventType::BrokerIdentityLinked,
            claims.user_id,
            json!({
                "via": "email_verification",
                "override": validated.has_existing_link,
            }),
        )
        .await;

    // If the user confirmed from the same browser holding the active OAuth
    // interaction, apply mappers/stored tokens and resume the OAuth flow.
    if let Some(interaction_id) = claims.interaction_id {
        if let Ok(Some(interaction)) = interaction::load(&state, interaction_id, &headers).await {
            if let Some(pending) = interaction.state.pending_broker.clone().filter(|p| {
                p.kind == PendingBrokerKind::ConfirmLink
                    && p.org_id == org_id
                    && p.provider_id == provider.id
                    && p.existing_user_id == Some(claims.user_id)
                    && p.subject == claims.external_subject
            }) {
                if account::can_continue(&interaction, org_id) {
                    if let Err(e) = super::mappers::apply_oidc(
                        &state,
                        &client_ctx,
                        super::mappers::Context {
                            org_id,
                            provider_id: provider.id,
                            alias: &provider.alias,
                            sync_mode: provider.settings.sync_mode,
                            user_id: claims.user_id,
                            first_login: true,
                        },
                        &VerifiedUpstreamIdentity {
                            subject: pending.subject.clone(),
                            former_subject: None,
                            email: pending.email.clone(),
                            email_verified: true,
                            display_name: pending.display_name.clone(),
                            username: pending.username.clone(),
                            raw_claims: pending.raw_claims.clone(),
                        },
                    )
                    .await
                    {
                        return e.into_response();
                    }
                    if provider.settings.store_tokens {
                        if let Some(sealed) = pending.sealed_tokens.as_ref() {
                            match open_pending_tokens(
                                &state,
                                org_id,
                                provider.id,
                                interaction.id,
                                sealed,
                            ) {
                                Ok(tokens) => {
                                    if let Err(e) = super::token::keep(
                                        &state,
                                        &provider,
                                        claims.user_id,
                                        link.id,
                                        tokens,
                                    )
                                    .await
                                    {
                                        return e.into_response();
                                    }
                                }
                                Err(e) => return e.into_response(),
                            }
                        }
                    }
                    return match finish_broker_interaction(
                        &state,
                        &client_ctx,
                        &headers,
                        interaction,
                        FinishedBroker {
                            provider: &provider,
                            pending: &pending,
                            user_id: claims.user_id,
                            began_at,
                            resolution: "confirmed_link_email",
                        },
                    )
                    .await
                    {
                        Ok(resp) => resp,
                        Err(e) => e.into_response(),
                    };
                }
            }
        }
    }

    // Standalone confirmation (no active matching browser interaction):
    // establish a federated session directly when eligible and render success.
    let mut cookies = Vec::new();
    if let Ok(Some(ev)) = Evidence::since(&state, claims.user_id, began_at).await {
        let by_provider = ev.by_provider(org_id, provider.id, Protocol::Oidc);
        if let Ok(Some(held)) = by_provider
            .check(&state, claims.user_id, Some(org_id))
            .await
        {
            let signed_in = SignedIn {
                auth_time: Utc::now(),
                amr: vec![AMR_FEDERATED.to_string()],
                remember_me: false,
                proof: held,
            };
            if let Ok(Some(session)) = account::start_session(
                &state,
                &client_ctx,
                org_id,
                claims.user_id,
                &signed_in,
                None,
            )
            .await
            {
                let _ = state
                    .provider
                    .oidc
                    .set_session_authentication(
                        session.session_id,
                        signed_in.auth_time,
                        &signed_in.amr,
                    )
                    .await;
                login_hardening::record(
                    &state,
                    client_ctx
                        .event(AuditEventType::BrokerLoginSucceeded)
                        .org(org_id)
                        .actor_user(claims.user_id)
                        .metadata(json!({
                            "providerId": provider.id,
                            "alias": provider.alias,
                            "issuer": provider.issuer_url,
                            "resolution": "confirmed_link_email_standalone",
                        })),
                )
                .await;
                crate::ssf::events::session_established(
                    &state,
                    claims.user_id,
                    org_id,
                    session.session_id,
                    None,
                )
                .await;
                cookies.push(session.cookie);
            }
        }
    }

    let locale = render::locale_for(&headers, &[], None);
    let response = render::render_page(
        &state,
        Some(org_id),
        locale,
        Page::BrokerVerifyLink,
        json!({
            "broker_verify": {
                "token": "",
                "provider_name": provider.display_name,
                "email": claims.email,
                "override_link": validated.has_existing_link,
                "completed": true,
            },
            "urls": { "action": "" },
        }),
        StatusCode::OK,
    )
    .await;
    interaction::with_cookies(response, cookies)
}
