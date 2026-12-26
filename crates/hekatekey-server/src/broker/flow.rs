//! Upstream OIDC Identity Brokering login and callback HTTP handlers:
//!
//! - `GET /auth/broker/{org}/{alias}/login` (and Keycloak alias
//!   `GET /realms/{realm}/broker/{alias}/login`)
//! - `GET /auth/broker/{org}/{alias}/callback` (and Keycloak alias
//!   `GET /realms/{realm}/broker/{alias}/endpoint`)
//!
//! A SAML provider's alias at the login URL starts a SAML sign-in.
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
    validate_return_to, verify_broker_state, verify_upstream_id_token, AccountResolutionPolicy,
    BrokerError, GeneratedBrokerAuth, IdentityProvider, NewBrokerAuthState, ProviderPreset,
    VerifiedUpstreamIdentity, DEFAULT_BROKER_STATE_TTL_SECONDS,
};
use hekatekey_identity::saml::models::SamlIdentityProvider;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::account::{self, Protocol, Voucher};
use super::{freshness, resolve_org_id, BROKER_FETCH_LIMITS};
use crate::auth::federated::{self, FederatedFlow, AMR_FEDERATED};
use crate::auth::login_hardening::{self, ClientContext};
use crate::oauth::authorize;
use crate::oauth::interaction;
use crate::saml::sp_routes;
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

/// The open interaction `id` of this browser, if a sign-in through
/// `org_id`'s provider can continue it.
async fn interaction_for(
    state: &HekatekeyState,
    id: Uuid,
    headers: &HeaderMap,
    org_id: Uuid,
) -> Result<Option<interaction::Interaction>, ApiError> {
    let found = interaction::load(state, id, headers).await?;
    Ok(found.filter(|interaction| account::can_continue(interaction, org_id)))
}

/// Start an upstream OIDC brokered sign-in: creates single-use CSRF `state`,
/// OIDC `nonce`, and PKCE `S256` challenge, checks the upstream
/// `authorization_endpoint` against SSRF rules, and redirects the browser. The
/// alias of a SAML provider starts a SAML sign-in.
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
        (status = 303, description = "Redirect to the upstream identity provider"),
        (status = 400, description = "Invalid request or blocked upstream URL", body = ErrorResponse),
        (status = 404, description = "Unknown organization or disabled/unknown provider", body = ErrorResponse),
    )
)]
pub async fn broker_login(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Path((org_segment, alias)): Path<(String, String)>,
    Query(query): Query<BrokerLoginQuery>,
) -> Result<Response, ApiError> {
    let org_id = resolve_org_id(&state, &org_segment)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such organization"))?;
    // If linked to an OAuth interaction, ensure it is open and bound to this browser.
    let interaction = match query.interaction {
        Some(id) => Some(
            interaction_for(&state, id, &headers, org_id)
                .await?
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "the authorization interaction is invalid or expired",
                    )
                })?,
        ),
        None => None,
    };

    let return_to = query.return_to.as_deref().and_then(validate_return_to);

    let provider = state
        .storage
        .identity_providers
        .get_by_alias(org_id, &alias)
        .await
        .map_err(|e| internal_error("loading identity provider", e))?
        .filter(|p| p.enabled);
    let saml = super::saml_provider(&state, org_id, &alias).await?;
    let provider = match (provider, saml) {
        (Some(provider), None) => provider,
        (None, Some(provider)) => {
            return sign_in_with_saml(&state, &client_ctx, provider, interaction, return_to).await
        }
        (None, None) => {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "no enabled identity provider with that alias",
            ))
        }
        // From before an alias was one provider's.
        (Some(_), Some(_)) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "two identity providers have that alias: an administrator must disable or \
                 delete one",
            ))
        }
    };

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
            interaction_id: interaction.as_ref().map(|i| i.id),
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
    let authorize_url = freshness::ask(authorize_url, &provider, interaction.as_ref(), now)?;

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

/// Start the sign-in with a SAML provider: both protocols share this URL.
async fn sign_in_with_saml(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    provider: SamlIdentityProvider,
    interaction: Option<interaction::Interaction>,
    return_to: Option<String>,
) -> Result<Response, ApiError> {
    let target = match &interaction {
        // Back under the realm the sign-in started in.
        Some(interaction) => Some(format!(
            "{}/oauth/authorize/resume?interaction={}",
            crate::ui::render::base_path(state).await,
            interaction.id
        )),
        None => return_to,
    };
    let start = sp_routes::Start {
        target,
        interaction_id: interaction.as_ref().map(|i| i.id),
        authenticated_since: interaction
            .as_ref()
            .and_then(|i| account::authenticated_since(i, Utc::now())),
        relay_state: None,
        post: false,
    };
    sp_routes::start(state, client_ctx, provider, start).await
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

    // 5. Resolve, link, or JIT-provision the local account, and check its standing.
    let resolved = match account::resolve(
        &state,
        &client_ctx,
        &Voucher {
            org_id,
            provider_id: provider.id,
            alias: &provider.alias,
            issuer: &provider.issuer_url,
            protocol: Protocol::Oidc,
            policy: AccountResolutionPolicy {
                jit_provisioning: provider.jit_provisioning,
                link_by_verified_email: provider.link_by_verified_email,
            },
        },
        &verified,
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(refusal) => {
            record_failure(&state, &client_ctx, org_id, &provider, &refusal.reason).await;
            return Err(refusal.error);
        }
    };
    let user_id = resolved.user_id;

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

    let now = Utc::now();
    let started = broker_state.expires_at - Duration::seconds(DEFAULT_BROKER_STATE_TTL_SECONDS);
    let since = interaction
        .as_ref()
        .and_then(|i| account::authenticated_since(i, started));
    let auth_time = match freshness::auth_time(&verified.raw_claims, since, now) {
        Ok(auth_time) => auth_time,
        Err(refused) => {
            record_failure(&state, &client_ctx, org_id, &provider, "earlier_sign_in").await;
            return Err(refused);
        }
    };
    let amr = vec![AMR_FEDERATED.to_string()];
    let session = crate::auth::routes::start_oidc_session(
        &state,
        user_id,
        org_id,
        &client_ctx,
        now,
        &amr,
        interaction.as_ref().is_some_and(|i| i.state.remember_me),
    )
    .await?;
    // The session lasts from now on, but the user may have signed in to the
    // provider long before.
    state
        .provider
        .oidc
        .set_session_authentication(session.session_id, auth_time, &amr)
        .await
        .map_err(|e| internal_error("recording the session's authentication", e))?;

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
                "resolution": resolved.how,
            })),
    )
    .await;
    crate::ssf::events::session_established(&state, user_id, org_id, session.session_id, None)
        .await;

    let cookies = vec![
        session.cookie,
        federated::clear_binding_cookie(FederatedFlow::Oidc, raw_state, secure),
    ];

    // 7. Resume the OAuth interaction that started this broker login, or
    //    redirect to `return_to` (or `/`), carrying the session cookie.
    if let Some(mut interaction) = interaction {
        account::authenticate(
            &state,
            &mut interaction,
            org_id,
            user_id,
            session.session_id,
            auth_time,
            amr,
        )
        .await?;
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
