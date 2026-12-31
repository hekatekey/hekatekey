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
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    AccountResolutionPolicy, IdentityProvider, ProviderVersion, UpdateProfileMode,
    VerifiedUpstreamIdentity,
};
use hekatekey_identity::lockout::FailedFactor;
use hekatekey_identity::mfa::SecondFactorCode;
use hekatekey_identity::org_store::usable_email;
use hekatekey_identity::role::Role;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStoreError, UserWrite};
use hekatekey_identity::scim::token::DEFAULT_PROVISIONING_DOMAIN;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::account::{self, Protocol, Voucher};
use crate::auth::evidence::{self, Evidence};
use crate::auth::federated::AMR_FEDERATED;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::routes::SignedIn;
use crate::auth::sign_in_name;
use crate::ldap::sign_in::{self, Checked};
use crate::oauth::authorize::{self, InteractionQuery};
use crate::oauth::interaction::{self, Interaction, PendingBrokerKind, PendingBrokerLogin};
use crate::oauth::pages;
use crate::ui::templates::Page;
use crate::{internal_error, ApiError, HekatekeyState};

pub(crate) const REVIEW_PATH: &str = "/login/broker-review";
pub(crate) const CONFIRM_LINK_PATH: &str = "/login/broker-confirm-link";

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
    org_id: Uuid,
    provider: &IdentityProvider,
    verified: &VerifiedUpstreamIdentity,
    auth_time: DateTime<Utc>,
    interaction: &mut Interaction,
) -> Result<Option<&'static str>, ApiError> {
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
        // Silent auto-link is permitted when email is verified and enabled.
        if verified.email_verified && provider.link_by_verified_email {
            return Ok(None);
        }
        // Hard security invariants: never offer confirm-link for non-members,
        // platform operators, blocked/locked accounts, or passwordless accounts.
        if !existing.is_member_of_org || existing.is_platform_operator {
            return Ok(None);
        }
        if account::may_sign_in(state, ctx, org_id, existing.user_id)
            .await
            .is_err()
        {
            return Ok(None);
        }
        if !has_password_factor(state, org_id, existing.user_id).await {
            return Ok(None);
        }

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
    let requires_mfa = state
        .hardening
        .mfa
        .is_totp_enabled(existing_user_id)
        .await
        .unwrap_or(false);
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
                    "requires_mfa": requires_mfa,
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
        Checked::Verified(_) => {}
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

    // If the existing account has TOTP MFA enrolled, require a valid second
    // factor before creating the federated identity link.
    let totp_enabled = match state.hardening.mfa.is_totp_enabled(existing_user_id).await {
        Ok(enabled) => enabled,
        Err(e) => return internal_error("checking MFA status", e).into_response(),
    };
    if totp_enabled {
        let code = params
            .get("code")
            .ok()
            .flatten()
            .map(str::trim)
            .unwrap_or("");
        let verified_mfa = match crate::auth::mfa_routes::check_second_factor(
            &state,
            existing_user_id,
            code,
        )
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
            json!({ "via": "confirm_link" }),
        )
        .await;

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
