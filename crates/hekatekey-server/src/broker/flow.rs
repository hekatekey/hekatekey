//! Upstream OIDC Identity Brokering login and callback HTTP handlers:
//!
//! - `GET /auth/broker/{org}/{alias}/login` (and Keycloak alias
//!   `GET /realms/{realm}/broker/{alias}/login`)
//! - `GET /auth/broker/{org}/{alias}/callback` (and Keycloak alias
//!   `GET /realms/{realm}/broker/{alias}/endpoint`)
//!
//! Every outbound request (`token_endpoint`, `jwks_uri`, `userinfo_endpoint`)
//! and the upstream `authorization_endpoint` redirect pass through the
//! SSRF-guarded [`crate::clients::fetch::Fetcher`].

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    broker_secret_label, build_authorization_url, hash_broker_state, parse_email_verified,
    resolve_broker_identity, validate_return_to, verify_broker_state, verify_upstream_id_token,
    AccountResolution, AccountResolutionPolicy, BrokerError, ExistingUserMatch,
    GeneratedBrokerAuth, IdentityProvider, NewBrokerAuthState, ProviderPreset,
    VerifiedUpstreamIdentity, DEFAULT_BROKER_STATE_TTL_SECONDS,
};
use hekatekey_identity::role::{MemberStatus, Role};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{resolve_org_id, BROKER_FETCH_LIMITS};
use crate::auth::federated::{self, FederatedFlow, AMR_FEDERATED};
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::required_actions;
use crate::auth::sign_in_name;
use crate::oauth::authorize;
use crate::oauth::interaction::{self, Authenticated};
use crate::{internal_error, ApiError, ErrorResponse, HekatekeyState};

#[derive(Deserialize)]
pub struct BrokerLoginQuery {
    /// Pending OAuth `/oauth/authorize` interaction id to resume on callback.
    #[serde(default)]
    pub interaction: Option<Uuid>,
    /// Safe relative path to redirect to after standalone broker sign-in.
    #[serde(default)]
    pub return_to: Option<String>,
    /// Optional login hint forwarded to the upstream IdP.
    #[serde(default)]
    pub login_hint: Option<String>,
}

#[derive(Deserialize)]
pub struct BrokerCallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
}

/// Build the callback URL for this provider under the deployment's configured
/// issuer or public URL.
async fn callback_url(
    state: &HekatekeyState,
    org_segment: &str,
    alias: &str,
) -> Result<String, ApiError> {
    let settings = state.global_settings().await?;
    let base = settings
        .issuer
        .clone()
        .or_else(|| settings.auth.public_url.clone())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "issuer or publicUrl must be configured for identity brokering",
            )
        })?;
    let base = base.trim_end_matches('/');
    if let Some(realm) = crate::keycloak::current() {
        Ok(format!(
            "{base}/realms/{}/broker/{alias}/endpoint",
            realm.name
        ))
    } else {
        Ok(format!("{base}/auth/broker/{org_segment}/{alias}/callback"))
    }
}

/// The open interaction `id` that a sign-in through `org_id`'s provider can
/// continue: not one that allows no page (`prompt=none`, a passive SAML
/// request), nor a SAML sign-in to another organization.
async fn interaction_for(
    state: &HekatekeyState,
    id: Uuid,
    headers: &HeaderMap,
    org_id: Uuid,
) -> Result<Option<interaction::Interaction>, ApiError> {
    let found = interaction::load(state, id, headers).await?;
    Ok(found.filter(|interaction| {
        let request = &interaction.state.request;
        !request.prompt.none && request.saml.as_ref().is_none_or(|s| s.org_id == org_id)
    }))
}

/// Start an upstream OIDC brokered sign-in: creates single-use CSRF `state`,
/// OIDC `nonce`, and PKCE `S256` challenge, checks the upstream
/// `authorization_endpoint` against SSRF rules, and redirects the browser.
#[utoipa::path(
    get,
    path = "/auth/broker/{org}/{alias}/login",
    security(()),
    tag = "broker",
    params(
        ("org" = String, Path, description = "Organization UUID or slug"),
        ("alias" = String, Path, description = "Identity provider alias"),
        ("interaction" = Option<Uuid>, Query, description = "Pending OAuth interaction id"),
        ("return_to" = Option<String>, Query, description = "Safe relative return path"),
        ("login_hint" = Option<String>, Query, description = "Optional upstream login hint"),
    ),
    responses(
        (status = 303, description = "Redirect to upstream authorization_endpoint"),
        (status = 400, description = "Invalid request or blocked upstream URL", body = ErrorResponse),
        (status = 404, description = "Unknown organization or disabled/unknown provider", body = ErrorResponse),
    )
)]
pub async fn broker_login(
    State(state): State<HekatekeyState>,
    headers: HeaderMap,
    Path((org_segment, alias)): Path<(String, String)>,
    Query(query): Query<BrokerLoginQuery>,
) -> Result<Response, ApiError> {
    let org_id = resolve_org_id(&state, &org_segment)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such organization"))?;
    let provider = state
        .storage
        .identity_providers
        .get_by_alias(org_id, &alias)
        .await
        .map_err(|e| internal_error("loading identity provider", e))?
        .filter(|p| p.enabled)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "no enabled identity provider with that alias",
            )
        })?;

    // SSRF-check the upstream authorization endpoint before redirecting.
    state
        .oauth
        .fetcher
        .check_url(&provider.authorization_endpoint)
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("upstream authorization endpoint refused: {e}"),
            )
        })?;

    // If linked to an OAuth interaction, ensure it is open and bound to this browser.
    let interaction_id = match query.interaction {
        Some(id) => {
            if interaction_for(&state, id, &headers, org_id)
                .await?
                .is_none()
            {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "the authorization interaction is invalid or expired",
                ));
            }
            Some(id)
        }
        None => None,
    };

    let return_to = query.return_to.as_deref().and_then(validate_return_to);

    let redirect_uri = callback_url(&state, &org_segment, &provider.alias).await?;
    let now = Utc::now();
    let generated =
        GeneratedBrokerAuth::generate(now, Duration::seconds(DEFAULT_BROKER_STATE_TTL_SECONDS));

    state
        .storage
        .broker_states
        .create(NewBrokerAuthState {
            state_hash: generated.state_hash.clone(),
            org_id,
            provider_id: provider.id,
            provider_alias: provider.alias.clone(),
            nonce: generated.nonce.clone(),
            code_verifier: generated.code_verifier.clone(),
            redirect_uri: redirect_uri.clone(),
            interaction_id,
            return_to,
            expires_at: generated.expires_at,
        })
        .await
        .map_err(|e| internal_error("storing broker state", e))?;

    let authorize_url = build_authorization_url(
        &provider,
        &redirect_uri,
        &generated,
        query.login_hint.as_deref(),
    )
    .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;

    let secure = state.global_settings().await?.auth.secure_cookies;
    Ok(interaction::with_cookies(
        crate::oauth::see_other(&authorize_url),
        vec![federated::binding_cookie(
            FederatedFlow::Oidc,
            &generated.state,
            Duration::seconds(DEFAULT_BROKER_STATE_TTL_SECONDS),
            secure,
        )],
    ))
}

/// Complete an upstream OIDC brokered sign-in: atomically consumes the
/// single-use CSRF `state`, exchanges the authorization code with PKCE
/// `code_verifier` and decrypted `client_secret`, verifies the upstream ID
/// token against SSRF-fetched JWKS (`iss`, `aud`, `exp`, `nonce`), resolves/
/// links/JIT-provisions the user, establishes a standard `HttpOnly SameSite=Lax`
/// session cookie, logs an audit event, and redirects cleanly.
#[utoipa::path(
    get,
    path = "/auth/broker/{org}/{alias}/callback",
    security(()),
    tag = "broker",
    params(
        ("org" = String, Path, description = "Organization UUID or slug"),
        ("alias" = String, Path, description = "Identity provider alias"),
        ("code" = Option<String>, Query, description = "Authorization code from upstream IdP"),
        ("state" = Option<String>, Query, description = "Single-use CSRF state"),
        ("error" = Option<String>, Query, description = "Optional error returned by upstream IdP"),
        ("error_description" = Option<String>, Query, description = "Optional error description"),
    ),
    responses(
        (status = 303, description = "Signed in and redirected to target or OAuth interaction"),
        (status = 400, description = "Invalid/replayed state, token exchange or ID token error", body = ErrorResponse),
        (status = 403, description = "Account linking or JIT provisioning refused", body = ErrorResponse),
        (status = 404, description = "Unknown organization or disabled/unknown provider", body = ErrorResponse),
    )
)]
pub async fn broker_callback(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Path((org_segment, alias)): Path<(String, String)>,
    Query(query): Query<BrokerCallbackQuery>,
) -> Result<Response, ApiError> {
    let org_id = resolve_org_id(&state, &org_segment)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such organization"))?;
    let provider = state
        .storage
        .identity_providers
        .get_by_alias(org_id, &alias)
        .await
        .map_err(|e| internal_error("loading identity provider", e))?
        .filter(|p| p.enabled)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "no enabled identity provider with that alias",
            )
        })?;

    if let Some(upstream_err) = query.error.as_deref().filter(|s| !s.is_empty()) {
        record_failure(&state, &client_ctx, org_id, &provider, "upstream_error").await;
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!(
                "upstream provider returned error: {upstream_err}{}",
                query
                    .error_description
                    .as_deref()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default()
            ),
        ));
    }

    let code = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "missing authorization code"))?;
    let raw_state = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "missing state parameter"))?;

    let secure = state.global_settings().await?.auth.secure_cookies;
    if !federated::started_here(&headers, FederatedFlow::Oidc, raw_state, secure) {
        record_failure(&state, &client_ctx, org_id, &provider, "other_browser").await;
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "this sign-in was not started in this browser; start it again",
        ));
    }

    // 1. Atomically consume single-use state (rejects unknown, expired, and replays).
    let now = Utc::now();
    let state_hash = hash_broker_state(raw_state);
    let Some(broker_state) = state
        .storage
        .broker_states
        .consume(&state_hash, now)
        .await
        .map_err(|e| internal_error("consuming broker state", e))?
    else {
        record_failure(
            &state,
            &client_ctx,
            org_id,
            &provider,
            "invalid_or_replayed_state",
        )
        .await;
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            BrokerError::InvalidState.to_string(),
        ));
    };

    if let Err(e) = verify_broker_state(&broker_state, org_id, provider.id, now) {
        record_failure(&state, &client_ctx, org_id, &provider, "state_mismatch").await;
        return Err(ApiError::new(StatusCode::BAD_REQUEST, e.to_string()));
    }

    // 2. Decrypt upstream client_secret (if configured).
    let client_secret: Option<Zeroizing<String>> = match &provider.encrypted_client_secret {
        Some(sealed) => {
            if state.is_sealed() {
                return Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "this server is sealed; unseal it before completing broker sign-in",
                ));
            }
            let label = broker_secret_label(org_id, provider.id);
            let plain = state
                .tokens
                .open_secret(&label, sealed)
                .map_err(|e| internal_error("opening upstream client secret", e))?;
            let text = String::from_utf8(plain.to_vec())
                .map_err(|e| internal_error("decoding upstream client secret", e))?;
            Some(Zeroizing::new(text))
        }
        None => None,
    };

    // 3. Exchange authorization code at upstream token_endpoint (SSRF-checked!).
    let mut form = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), code.to_string()),
        (
            "redirect_uri".to_string(),
            broker_state.redirect_uri.clone(),
        ),
        ("client_id".to_string(), provider.client_id.clone()),
        (
            "code_verifier".to_string(),
            broker_state.code_verifier.clone(),
        ),
    ];
    if let Some(secret) = &client_secret {
        form.push(("client_secret".to_string(), secret.to_string()));
    }

    let token_response = state
        .oauth
        .fetcher
        .post_form(&provider.token_endpoint, &form, None, BROKER_FETCH_LIMITS)
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("upstream token exchange failed: {e}"),
            )
        })?;
    if token_response.status != 200 {
        record_failure(
            &state,
            &client_ctx,
            org_id,
            &provider,
            "token_exchange_failed",
        )
        .await;
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            format!(
                "upstream token endpoint answered HTTP {}",
                token_response.status
            ),
        ));
    }
    let token_json: Value = serde_json::from_slice(&token_response.body).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "upstream token endpoint did not return valid JSON",
        )
    })?;
    let id_token = token_json
        .get("id_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let access_token = token_json
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    // 4. Verify upstream identity (OIDC ID token via JWKS, or GitHub OAuth2 UserInfo).
    let verified = match verify_upstream_identity(
        &state,
        &provider,
        id_token,
        access_token,
        &broker_state.nonce,
        Utc::now(),
    )
    .await
    {
        Ok(id) => id,
        Err(err) => {
            record_failure(
                &state,
                &client_ctx,
                org_id,
                &provider,
                "identity_verification_failed",
            )
            .await;
            return Err(err);
        }
    };

    // 5. Resolve, link, or JIT-provision the local account.
    let existing_link = state
        .storage
        .broker_identities
        .find_by_subject(provider.id, &verified.subject)
        .await
        .map_err(|e| internal_error("looking up federated identity link", e))?;

    let existing_user_by_email = if existing_link.is_none() {
        if let Some(email) = verified.email.as_deref() {
            match state.orgs.get_user_by_email(email).await {
                Ok(user) => {
                    let is_member_of_org = state
                        .orgs
                        .get_membership(org_id, user.user_id)
                        .await
                        .is_ok_and(|m| m.status == MemberStatus::Active);
                    Some(ExistingUserMatch {
                        user_id: user.user_id,
                        is_member_of_org,
                    })
                }
                Err(e) if e.is_not_found() => None,
                Err(e) => return Err(internal_error("looking up user by email", e)),
            }
        } else {
            None
        }
    } else {
        None
    };

    let resolution = match resolve_broker_identity(
        existing_link.map(|l| l.account_id),
        existing_user_by_email,
        &verified,
        AccountResolutionPolicy {
            jit_provisioning: provider.jit_provisioning,
            link_by_verified_email: provider.link_by_verified_email,
        },
    ) {
        Ok(res) => res,
        Err(e) => {
            record_failure(
                &state,
                &client_ctx,
                org_id,
                &provider,
                "account_resolution_refused",
            )
            .await;
            let status = match e {
                BrokerError::MissingEmail => StatusCode::BAD_REQUEST,
                _ => StatusCode::FORBIDDEN,
            };
            return Err(ApiError::new(status, e.to_string()));
        }
    };

    let (user_id, resolution_label) = match resolution {
        AccountResolution::ExistingLinked { user_id } => (user_id, "existing_link"),
        AccountResolution::LinkExistingUser { user_id } => {
            crate::auth::admin_routes::refuse_disabled_account(&state, user_id).await?;
            state
                .storage
                .broker_identities
                .link(
                    user_id,
                    org_id,
                    provider.id,
                    &verified.subject,
                    verified.email.as_deref(),
                )
                .await
                .map_err(|e| internal_error("linking federated identity", e))?;
            login_hardening::record(
                &state,
                client_ctx
                    .event(AuditEventType::BrokerIdentityLinked)
                    .org(org_id)
                    .actor_user(user_id)
                    .target_user(user_id)
                    .metadata(json!({
                        "providerId": provider.id,
                        "alias": provider.alias,
                        "issuer": provider.issuer_url,
                    })),
            )
            .await;
            (user_id, "linked_by_verified_email")
        }
        AccountResolution::ProvisionNewUser {
            email,
            display_name,
        } => {
            // The account's email stays unverified: only this organization's
            // identity provider vouches for it, and every client would see it.

            if sign_in_name::taken_by_a_member(&state, org_id, &email).await? {
                record_failure(
                    &state,
                    &client_ctx,
                    org_id,
                    &provider,
                    "email_is_a_user_name",
                )
                .await;
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "this email is another member's user name in this organization",
                ));
            }
            let new_user_id = Uuid::now_v7();
            state
                .orgs
                .upsert_user(new_user_id, Some(&email), display_name.as_deref())
                .await
                .map_err(|e| internal_error("JIT-provisioning user", e))?;
            state
                .orgs
                .add_member(org_id, new_user_id, Role::Member, MemberStatus::Active)
                .await
                .map_err(|e| internal_error("adding provisioned user to organization", e))?;
            state
                .storage
                .broker_identities
                .link(
                    new_user_id,
                    org_id,
                    provider.id,
                    &verified.subject,
                    Some(&email),
                )
                .await
                .map_err(|e| internal_error("linking provisioned federated identity", e))?;
            login_hardening::record(
                &state,
                client_ctx
                    .event(AuditEventType::BrokerUserProvisioned)
                    .org(org_id)
                    .actor_user(new_user_id)
                    .target_user(new_user_id)
                    .metadata(json!({
                        "providerId": provider.id,
                        "alias": provider.alias,
                        "issuer": provider.issuer_url,
                    })),
            )
            .await;
            (new_user_id, "jit_provisioned")
        }
    };

    // 6. Verify account and organization standing before starting a session.
    let active_member = state
        .orgs
        .get_membership(org_id, user_id)
        .await
        .is_ok_and(|m| m.status == MemberStatus::Active);
    if !active_member
        || crate::auth::admin_routes::access_blocked(&state, Some(user_id), org_id).await?
    {
        record_failure(&state, &client_ctx, org_id, &provider, "account_blocked").await;
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this account or organization is suspended or disabled",
        ));
    }

    // The authorization request this sign-in was for must still be this
    // browser's before a session starts.
    let interaction = match broker_state.interaction_id {
        Some(id) => Some(
            interaction_for(&state, id, &headers, org_id)
                .await?
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "the sign-in request has expired: start again from the application",
                    )
                })?,
        ),
        None => None,
    };

    let auth_time = Utc::now();
    let amr = vec![AMR_FEDERATED.to_string()];
    // What the organization asks first has its pages in the authorization
    // request, which starts the session after them. Without a request there is
    // nowhere to ask, and no session.
    let asked = required_actions::outstanding(&state, org_id, user_id).await?;
    let waits = interaction.is_some() && !asked.is_empty();
    let session = if waits {
        None
    } else {
        let started = crate::auth::routes::start_oidc_session(
            &state,
            user_id,
            org_id,
            &client_ctx,
            auth_time,
            &amr,
            interaction.as_ref().is_some_and(|i| i.state.remember_me),
        );
        match started.await {
            Ok(session) => Some(session),
            Err(e) => {
                record_failure(&state, &client_ctx, org_id, &provider, "session_refused").await;
                return Err(e);
            }
        }
    };

    login_hardening::record(
        &state,
        client_ctx
            .event(AuditEventType::BrokerLoginSucceeded)
            .org(org_id)
            .actor_user(user_id)
            .metadata(json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "issuer": provider.issuer_url,
                "resolution": resolution_label,
            })),
    )
    .await;
    let session_id = session.as_ref().map(|session| session.session_id);
    if let Some(session_id) = session_id {
        crate::ssf::events::session_established(&state, user_id, org_id, session_id, None).await;
    }
    let mut cookies: Vec<_> = session.map(|session| session.cookie).into_iter().collect();
    cookies.push(federated::clear_binding_cookie(
        FederatedFlow::Oidc,
        raw_state,
        secure,
    ));

    // 7. Resume the OAuth interaction that started this broker login, or
    //    redirect to `return_to` (or `/`), carrying the session cookie.
    if let Some(mut interaction) = interaction {
        interaction.state.authenticated = Some(Authenticated {
            user_id,
            auth_time,
            amr,
            federated_org: Some(org_id),
        });
        interaction.state.organization_id = Some(org_id);
        interaction.state.session_id = session_id;
        interaction.state.pending_second_factor = None;
        interaction::save(&state, &interaction).await?;
        let response = authorize::run_interaction(&state, &headers, &client_ctx, interaction).await;
        return Ok(interaction::with_cookies(response, cookies));
    }

    let target = broker_state.return_to.as_deref().unwrap_or("/");
    let response = crate::oauth::see_other(target);
    Ok(interaction::with_cookies(response, cookies))
}

async fn verify_upstream_identity(
    state: &HekatekeyState,
    provider: &IdentityProvider,
    id_token: Option<&str>,
    access_token: Option<&str>,
    expected_nonce: &str,
    now: chrono::DateTime<Utc>,
) -> Result<VerifiedUpstreamIdentity, ApiError> {
    if let Some(jwks_uri) = provider.jwks_uri.as_deref() {
        let raw_id_token = id_token.ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "upstream token response is missing id_token",
            )
        })?;
        let timeout = state.global_settings().await?.clients.jwks_fetch_timeout;
        let jwks = state
            .oauth
            .remote_keys
            .get(state.oauth.fetcher.as_ref(), jwks_uri, false, timeout)
            .await
            .map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    format!("fetching upstream JWKS failed: {e}"),
                )
            })?;
        let first = verify_upstream_id_token(
            raw_id_token,
            &jwks,
            &provider.issuer_url,
            &provider.client_id,
            expected_nonce,
            now,
        );
        let mut verified = match first {
            Ok(id) => id,
            Err(BrokerError::InvalidIdToken(_)) => {
                // Retry once with a forced (throttled) JWKS refresh in case the
                // upstream IdP rotated its signing key.
                let fresh_jwks = state
                    .oauth
                    .remote_keys
                    .get(state.oauth.fetcher.as_ref(), jwks_uri, true, timeout)
                    .await
                    .map_err(|e| {
                        ApiError::new(
                            StatusCode::BAD_GATEWAY,
                            format!("refetching upstream JWKS failed: {e}"),
                        )
                    })?;
                verify_upstream_id_token(
                    raw_id_token,
                    &fresh_jwks,
                    &provider.issuer_url,
                    &provider.client_id,
                    expected_nonce,
                    now,
                )
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?
            }
            Err(e) => return Err(ApiError::new(StatusCode::BAD_REQUEST, e.to_string())),
        };

        // Enrich missing email/display_name from userinfo if configured.
        if verified.email.is_none() || verified.display_name.is_none() {
            if let (Some(userinfo_url), Some(token)) =
                (provider.userinfo_endpoint.as_deref(), access_token)
            {
                if let Ok(info) = fetch_userinfo(state, userinfo_url, token).await {
                    // OIDC Core §5.3.4: userinfo sub MUST match ID token sub.
                    let sub_matches = info
                        .get("sub")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s == verified.subject);
                    if sub_matches {
                        if verified.email.is_none() {
                            if let Some(email) = info
                                .get("email")
                                .and_then(Value::as_str)
                                .map(|s| s.trim().to_ascii_lowercase())
                                .filter(|s| !s.is_empty())
                            {
                                verified.email = Some(email);
                                verified.email_verified =
                                    parse_email_verified(info.get("email_verified"));
                            }
                        }
                        if verified.display_name.is_none() {
                            verified.display_name = info
                                .get("name")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                        }
                    }
                }
            }
        }
        return Ok(verified);
    }

    // OAuth 2.0 + UserInfo path (e.g. GitHub OAuth Apps without OIDC ID token).
    if provider.provider_preset == ProviderPreset::Github {
        let token = access_token.ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "upstream token response is missing access_token",
            )
        })?;
        let userinfo_url = provider
            .userinfo_endpoint
            .as_deref()
            .unwrap_or("https://api.github.com/user");
        let user = fetch_userinfo(state, userinfo_url, token).await?;
        let subject = user
            .get("id")
            .and_then(|v| {
                v.as_i64()
                    .map(|n| n.to_string())
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
                    .or_else(|| v.as_str().map(str::to_string))
            })
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "GitHub userinfo response is missing `id`",
                )
            })?;
        let display_name = user
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| user.get("login").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut email = user
            .get("email")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let mut email_verified = false;
        // Fetch `/emails` on the same base host when possible to determine verification.
        let emails_url = format!("{}/emails", userinfo_url.trim_end_matches('/'));
        if let Ok(resp) = state
            .oauth
            .fetcher
            .get_with_bearer(&emails_url, token, BROKER_FETCH_LIMITS)
            .await
        {
            if resp.status == 200 {
                if let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&resp.body) {
                    let chosen = items
                        .iter()
                        .find(|e| {
                            e.get("primary").and_then(Value::as_bool) == Some(true)
                                && e.get("verified").and_then(Value::as_bool) == Some(true)
                        })
                        .or_else(|| {
                            items
                                .iter()
                                .find(|e| e.get("verified").and_then(Value::as_bool) == Some(true))
                        });
                    if let Some(entry) = chosen {
                        if let Some(addr) = entry
                            .get("email")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                        {
                            email = Some(addr);
                            email_verified = true;
                        }
                    }
                }
            }
        }
        return Ok(VerifiedUpstreamIdentity {
            subject,
            email,
            email_verified,
            display_name,
            raw_claims: user,
        });
    }

    Err(ApiError::new(
        StatusCode::BAD_REQUEST,
        "identity provider is missing jwks_uri",
    ))
}

async fn fetch_userinfo(
    state: &HekatekeyState,
    url: &str,
    access_token: &str,
) -> Result<Map<String, Value>, ApiError> {
    let resp = state
        .oauth
        .fetcher
        .get_with_bearer(url, access_token, BROKER_FETCH_LIMITS)
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("fetching upstream userinfo failed: {e}"),
            )
        })?;
    if resp.status != 200 {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            format!("upstream userinfo endpoint answered HTTP {}", resp.status),
        ));
    }
    match serde_json::from_slice::<Value>(&resp.body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "upstream userinfo response is not a JSON object",
        )),
    }
}

async fn record_failure(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    org_id: Uuid,
    provider: &IdentityProvider,
    reason: &str,
) {
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::BrokerLoginFailed)
            .org(org_id)
            .metadata(json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "issuer": provider.issuer_url,
                "reason": reason,
            })),
    )
    .await;
}
