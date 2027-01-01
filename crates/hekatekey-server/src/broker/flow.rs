//! Upstream OIDC Identity Brokering login and callback HTTP handlers:
//!
//! - `GET /auth/broker/{org}/{alias}/login` (and Keycloak alias
//!   `GET /realms/{realm}/broker/{alias}/login`)
//! - `GET /auth/broker/{org}/{alias}/callback` (and Keycloak alias
//!   `GET /realms/{realm}/broker/{alias}/endpoint`), or `POST` from a
//!   provider that answers with a form (Apple)
//!
//! A SAML provider's alias at the login URL starts a SAML sign-in.
//!
//! Every outbound request (`token_endpoint`, `jwks_uri`, `userinfo_endpoint`)
//! and the upstream `authorization_endpoint` redirect pass through the
//! SSRF-guarded [`crate::clients::fetch::Fetcher`].

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    build_authorization_url, email_is_verified, hash_broker_state, identity_from_profile,
    profile_request, validate_return_to, verify_broker_state, verify_upstream_id_token,
    AccountResolutionPolicy, BrokerError, GeneratedBrokerAuth, IdTokenRules, IdentityProvider,
    NewBrokerAuthState, VerifiedUpstreamIdentity, DEFAULT_BROKER_STATE_TTL_SECONDS,
};
use hekatekey_identity::keycloak_storage::RoleHolder;
use hekatekey_identity::protocol_mapper;
use hekatekey_identity::saml::models::SamlIdentityProvider;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::account::{self, Protocol, Voucher};
use super::{client, freshness, resolve_org_id, token};
use crate::auth::evidence::{self, Evidence};
use crate::auth::federated::{self, FederatedFlow, AMR_FEDERATED};
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::routes::SignedIn;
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

/// What the provider sent the browser back with.
#[derive(Deserialize)]
pub struct BrokerCallback {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
    /// Apple: `{"name": {"firstName", "lastName"}}`, the first time only.
    #[serde(default)]
    pub user: Option<String>,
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
            crate::keycloak::realm_path_segment(&realm.name)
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
            binding_of(&provider),
            &generated.state,
            Duration::seconds(DEFAULT_BROKER_STATE_TTL_SECONDS),
            secure,
        )],
    ))
}

fn binding_of(provider: &IdentityProvider) -> FederatedFlow {
    if provider.answers_by_post() {
        FederatedFlow::OidcPost
    } else {
        FederatedFlow::Oidc
    }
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
        Some(interaction) => Some(resume_url(state, interaction.id).await),
        None => return_to,
    };
    let start = sp_routes::Start {
        target,
        interaction_id: interaction.as_ref().map(|i| i.id),
        authenticated_since: interaction
            .as_ref()
            .and_then(|i| account::authenticated_since(&i.state.request, Utc::now())),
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
    Query(answer): Query<BrokerCallback>,
) -> Result<Response, ApiError> {
    complete(
        &state,
        &client_ctx,
        &headers,
        &org_segment,
        &alias,
        answer,
        false,
    )
    .await
}

/// [`broker_callback`] for a provider whose answer is a form that its page
/// posts (`response_mode=form_post`: Apple). The browser goes on by a
/// redirect, which carries the cookies a cross-site `POST` does not.
#[utoipa::path(
    post,
    path = "/auth/broker/{org}/{alias}/callback",
    security(()),
    tag = "broker",
    params(
        ("org" = String, Path, description = "Organization UUID or slug"),
        ("alias" = String, Path, description = "Identity provider alias"),
    ),
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "code, state, error, user"),
    responses(
        (status = 303, description = "Signed in and redirected to target or OAuth interaction"),
        (status = 400, description = "Invalid/replayed state, token exchange or ID token error", body = ErrorResponse),
        (status = 403, description = "Account linking or JIT provisioning refused", body = ErrorResponse),
        (status = 404, description = "Unknown organization or disabled/unknown provider", body = ErrorResponse),
        (status = 405, description = "The provider answers with a redirect", body = ErrorResponse),
    )
)]
pub async fn broker_callback_form(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Path((org_segment, alias)): Path<(String, String)>,
    Form(answer): Form<BrokerCallback>,
) -> Result<Response, ApiError> {
    complete(
        &state,
        &client_ctx,
        &headers,
        &org_segment,
        &alias,
        answer,
        true,
    )
    .await
}

fn given(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

async fn complete(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    headers: &HeaderMap,
    org_segment: &str,
    alias: &str,
    answer: BrokerCallback,
    posted: bool,
) -> Result<Response, ApiError> {
    let org_id = resolve_org_id(state, org_segment)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such organization"))?;
    let provider = state
        .storage
        .identity_providers
        .get_by_alias(org_id, alias)
        .await
        .map_err(|e| internal_error("loading identity provider", e))?
        .filter(|p| p.enabled)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "no enabled identity provider with that alias",
            )
        })?;
    if posted && !provider.answers_by_post() {
        return Err(ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "this identity provider does not answer with a form",
        ));
    }
    let failed = |reason: &'static str| record_failure(state, client_ctx, &provider, reason);
    let refused = |error: String| ApiError::new(StatusCode::BAD_REQUEST, error);

    let upstream_error = given(answer.error.as_deref()).map(|error| {
        let description = given(answer.error_description.as_deref());
        let description = description.map(|d| format!(" ({d})")).unwrap_or_default();
        let message = format!("upstream provider returned error: {error}{description}");
        (error, message)
    });
    let raw_state = match (given(answer.state.as_deref()), &upstream_error) {
        (Some(raw_state), _) => raw_state,
        (None, Some((_, message))) => {
            failed("upstream_error").await;
            return Err(refused(message.clone()));
        }
        (None, None) => return Err(refused("missing state parameter".into())),
    };
    let code = given(answer.code.as_deref());
    if code.is_none() && upstream_error.is_none() {
        return Err(refused("missing authorization code".into()));
    }

    let secure = state.global_settings().await?.auth.secure_cookies;
    let binding = binding_of(&provider);
    if !federated::started_here(headers, binding, raw_state, secure) {
        failed("other_browser").await;
        return Err(refused(
            "this sign-in was not started in this browser; start it again".into(),
        ));
    }

    // 1. Atomically consume single-use state (rejects unknown, expired, and replays).
    let now = Utc::now();
    let Some(broker_state) = state
        .storage
        .broker_states
        .consume(&hash_broker_state(raw_state), now)
        .await
        .map_err(|e| internal_error("consuming broker state", e))?
    else {
        failed("invalid_or_replayed_state").await;
        return Err(refused(BrokerError::InvalidState.to_string()));
    };
    if let Err(e) = verify_broker_state(&broker_state, org_id, provider.id, now) {
        failed("state_mismatch").await;
        return Err(refused(e.to_string()));
    }

    // The provider refused, or the user did: they may sign in otherwise.
    if let Some((error, message)) = upstream_error {
        failed("upstream_error").await;
        let id = broker_state.interaction_id;
        let Some(mut interaction) = waiting(state, id, headers, org_id, posted).await? else {
            return Err(refused(message));
        };
        let flash = match error {
            "access_denied" | "user_cancelled_authorize" | "user_cancelled_login" => {
                "login.error.provider_cancelled"
            }
            _ => "login.error.provider",
        };
        let page = crate::oauth::pages::back_to(state, &mut interaction, "/login", flash).await;
        let done = federated::clear_binding_cookie(binding, raw_state, secure);
        return Ok(interaction::with_cookies(page, vec![done]));
    }

    // 2. Exchange the authorization code at the upstream token_endpoint (SSRF-checked!).
    let mut grant = vec![
        ("grant_type", "authorization_code"),
        ("code", code.unwrap_or_default()),
        ("redirect_uri", broker_state.redirect_uri.as_str()),
    ];
    if provider.provider_preset.uses_pkce() {
        grant.push(("code_verifier", broker_state.code_verifier.as_str()));
    }
    let tokens = match client::request_token(state, &provider, &grant).await {
        Ok(tokens) => tokens,
        Err(error) => {
            failed("token_exchange_failed").await;
            return Err(error);
        }
    };

    // 3. Know the user, by the ID token or by asking the provider.
    let mut verified =
        match verify_upstream_identity(state, &provider, &tokens, &broker_state.nonce).await {
            Ok(identity) => identity,
            Err(error) => {
                failed("identity_verification_failed").await;
                return Err(error);
            }
        };
    if let Some(filter) = &provider.settings.claim_filter {
        if let Err(e) = filter.check(&verified.raw_claims) {
            failed("restricted").await;
            return Err(claims_error(e));
        }
    }
    // Only a name to show: nobody signed the form.
    if posted && verified.display_name.is_none() {
        verified.display_name = answer.user.as_deref().and_then(name_in_form);
    }

    // 4. The authorization request this sign-in was for must still be this
    // browser's, and the sign-in as recent as it asked. A sign-in that is
    // refused here leaves nothing behind.
    let mut interaction =
        waiting(state, broker_state.interaction_id, headers, org_id, posted).await?;
    if broker_state.interaction_id.is_some() && interaction.is_none() {
        return Err(refused(
            "the sign-in request has expired: start again from the application".into(),
        ));
    }

    let now = Utc::now();
    let started = broker_state.expires_at - Duration::seconds(DEFAULT_BROKER_STATE_TTL_SECONDS);
    let since = freshness::since(interaction.as_ref(), started, now);
    let auth_time = match freshness::auth_time(
        provider.provider_preset.sign_in_age(),
        &verified.raw_claims,
        since,
        now,
    ) {
        Ok(auth_time) => auth_time,
        Err(error) => {
            failed("sign_in_not_recent").await;
            return Err(error);
        }
    };

    // 4a. Enforce organization `requiresUserMembership` unconditionally after
    // upstream IdP authentication and before any first-login pause, account
    // linking, or JIT provisioning (both interactive and direct flows).
    if let Err(error) =
        crate::keycloak::admin::organizations::enforce_broker_membership_pre_resolve(
            state,
            org_id,
            provider.id,
            &provider.alias,
            &verified.subject,
            verified.email.as_deref(),
        )
        .await
    {
        failed("organization_membership_required").await;
        return Err(error);
    }

    // 4b. First broker login steps (`idp-confirm-link` / `idp-review-profile`)
    // when this sign-in belongs to an interactive OAuth authorization flow.
    if let Some(ref mut interactive) = interaction {
        if let Some(step_path) = super::first_login::maybe_pause(
            state,
            client_ctx,
            super::first_login::PauseContext {
                org_id,
                provider: &provider,
                verified: &verified,
                tokens: &tokens,
                auth_time,
            },
            interactive,
        )
        .await?
        {
            let target = if posted {
                resume_url(state, interactive.id).await
            } else {
                let base = crate::ui::render::base_path(state).await;
                format!("{base}{step_path}?interaction={}", interactive.id)
            };
            let clear = federated::clear_binding_cookie(binding, raw_state, secure);
            return Ok(interaction::with_cookies(
                crate::oauth::see_other(&target),
                vec![clear],
            ));
        }
    }

    // 5. Resolve, link, or JIT-provision the local account, and check its
    // standing. Nothing about it is looked at before `began_at`.
    let began_at = evidence::begin(state).await?;
    let resolved = match account::resolve(
        state,
        client_ctx,
        &Voucher {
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
        },
        &verified,
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(refusal) => {
            record_failure(state, client_ctx, &provider, &refusal.reason).await;
            return Err(refusal.error);
        }
    };
    let user_id = resolved.user_id;
    let first_login = resolved.how != "existing_link";
    super::mappers::apply_oidc(
        state,
        client_ctx,
        super::mappers::Context {
            org_id,
            provider_id: provider.id,
            alias: &provider.alias,
            sync_mode: provider.settings.sync_mode,
            user_id,
            first_login,
        },
        &verified,
    )
    .await?;
    // Before anything else that may end the sign-in: the account is new, and
    // gets the role, only once.
    if provider.settings.store_tokens {
        let kept = token::keep(state, &provider, user_id, resolved.link_id, tokens).await;
        if resolved.provisioned && provider.settings.grant_read_token {
            let given = match kept {
                Ok(true) => allow_reading_tokens(state, org_id, user_id).await,
                Ok(false) => Err(account::provider_changed().error),
                Err(e) => Err(e),
            };
            if let Err(error) = given {
                // The next sign-in is the first one again.
                failed("tokens_not_kept").await;
                account::undo_provisioned(state, client_ctx, org_id, user_id).await?;
                return Err(error);
            }
        } else {
            kept?;
        }
    }

    let by_provider = Evidence::since(state, user_id, began_at)
        .await?
        .map(|evidence| evidence.by_provider(org_id, provider.id, Protocol::Oidc));
    let held = match by_provider {
        Some(evidence) => evidence.check(state, user_id, Some(org_id)).await?,
        None => None,
    };
    let (Some(evidence), Some(held)) = (by_provider, held) else {
        failed("sign_in_ended").await;
        return Err(evidence::ended());
    };
    let mut signed_in = SignedIn {
        auth_time: now,
        amr: vec![AMR_FEDERATED.to_string()],
        remember_me: interaction.as_ref().is_some_and(|i| i.state.remember_me),
        proof: held,
    };
    let started = account::start_session(
        state,
        client_ctx,
        org_id,
        user_id,
        &signed_in,
        interaction.as_ref(),
    );
    let session = match started.await {
        Ok(session) => session,
        Err(e) => {
            failed("session_refused").await;
            return Err(e);
        }
    };
    // The session lasts from now on, but the user may have signed in to the
    // provider long before.
    signed_in.auth_time = auth_time;
    let session_id = session.as_ref().map(|session| session.session_id);
    if let Some(session_id) = session_id {
        state
            .provider
            .oidc
            .set_session_authentication(session_id, signed_in.auth_time, &signed_in.amr)
            .await
            .map_err(|e| internal_error("recording the session's authentication", e))?;
        let mut notes = BTreeMap::new();
        notes.insert(
            protocol_mapper::IDENTITY_PROVIDER.to_string(),
            provider.alias.clone(),
        );
        if let Some(username) = verified
            .username
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            notes.insert(
                protocol_mapper::IDENTITY_PROVIDER_IDENTITY.to_string(),
                username.to_string(),
            );
        }
        state
            .sessions
            .set_session_notes(session_id, &notes)
            .await
            .map_err(|e| internal_error("recording the session's notes", e))?;
    }

    login_hardening::record(
        state,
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
    if let Some(session_id) = session_id {
        crate::ssf::events::session_established(state, user_id, org_id, session_id, None).await;
    }
    let mut cookies: Vec<_> = session.map(|session| session.cookie).into_iter().collect();
    cookies.push(federated::clear_binding_cookie(binding, raw_state, secure));

    // 6. Resume the OAuth interaction that started this broker login, or
    //    redirect to `return_to` (or `/`), carrying the session cookie.
    if let Some(mut interaction) = interaction {
        account::authenticate(
            state,
            &mut interaction,
            org_id,
            user_id,
            session_id,
            signed_in,
            evidence,
        )
        .await?;
        let response = if posted {
            crate::oauth::see_other(&resume_url(state, interaction.id).await)
        } else {
            authorize::run_interaction(state, headers, client_ctx, interaction).await
        };
        return Ok(interaction::with_cookies(response, cookies));
    }

    let target = broker_state.return_to.as_deref().unwrap_or("/");
    let response = crate::oauth::see_other(target);
    Ok(interaction::with_cookies(response, cookies))
}

/// The open interaction `id` a sign-in was for. The browser's cookie does
/// not come with a form another site posts, but the browser is the one that
/// started the sign-in, and that request was checked against it.
async fn waiting(
    state: &HekatekeyState,
    id: Option<Uuid>,
    headers: &HeaderMap,
    org_id: Uuid,
    posted: bool,
) -> Result<Option<interaction::Interaction>, ApiError> {
    let Some(id) = id else { return Ok(None) };
    if !posted {
        return interaction_for(state, id, headers, org_id).await;
    }
    let found = interaction::load_bound(state, id, None).await?;
    Ok(found.filter(|interaction| account::can_continue(interaction, org_id)))
}

/// Where a browser goes on with `interaction`, under the realm being served.
async fn resume_url(state: &HekatekeyState, interaction: Uuid) -> String {
    let base = crate::ui::render::base_path(state).await;
    format!("{base}/oauth/authorize/resume?interaction={interaction}")
}

fn name_in_form(user: &str) -> Option<String> {
    let user: Value = serde_json::from_str(user).ok()?;
    let part = |key: &str| given(user.get("name")?.get(key)?.as_str());
    let names: Vec<&str> = [part("firstName"), part("lastName")]
        .into_iter()
        .flatten()
        .collect();
    let name: String = names.join(" ").chars().take(200).collect();
    (!name.is_empty() && !name.chars().any(char::is_control)).then_some(name)
}

/// Keycloak's `addReadTokenRoleOnCreate`.
pub(super) async fn allow_reading_tokens(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), ApiError> {
    let failed = |e| internal_error("granting the read-token role", e);
    let Some(keycloak) = &state.storage.keycloak else {
        return Ok(());
    };
    let role = keycloak.seed_broker(org_id).await.map_err(failed)?;
    let holder = RoleHolder::User(user_id);
    let mapped = keycloak.set_role_mapping(org_id, holder, role, true);
    mapped.await.map_err(failed)
}

fn claims_error(error: BrokerError) -> ApiError {
    let status = match error {
        BrokerError::Restricted => StatusCode::FORBIDDEN,
        BrokerError::InvalidProfile(_) => StatusCode::BAD_GATEWAY,
        _ => StatusCode::BAD_REQUEST,
    };
    ApiError::new(status, error.to_string())
}

async fn verify_upstream_identity(
    state: &HekatekeyState,
    provider: &IdentityProvider,
    tokens: &Map<String, Value>,
    expected_nonce: &str,
) -> Result<VerifiedUpstreamIdentity, ApiError> {
    let token = |name: &str| given(tokens.get(name).and_then(Value::as_str));
    let missing = |name: &str| {
        let message = format!("upstream token response is missing {name}");
        ApiError::new(StatusCode::BAD_REQUEST, message)
    };
    let preset = provider.provider_preset;
    let userinfo = provider.userinfo_endpoint.as_deref();
    if !preset.signs_id_tokens() {
        let access_token = token("access_token").ok_or_else(|| missing("access_token"))?;
        let url = userinfo.ok_or_else(|| {
            let message = "identity provider is missing userinfo_endpoint";
            ApiError::new(StatusCode::BAD_REQUEST, message)
        })?;
        let ask =
            profile_request(preset, &provider.settings, url, access_token).map_err(claims_error)?;
        let bearer = ask.bearer.then_some(access_token);
        let profile = client::read_json(state, &ask.url, bearer).await?;
        let Value::Object(profile) = profile else {
            return Err(client::bad_gateway(
                "upstream userinfo response is not a JSON object",
            ));
        };
        // Without the list no email is verified.
        let emails = match &ask.emails_url {
            Some(url) => client::read_json(state, url, bearer).await.ok(),
            None => None,
        };
        let mut identity =
            identity_from_profile(preset, &provider.settings, profile, emails.as_ref())
                .map_err(claims_error)?;
        identity.email_verified &= provider.confirms_emails();
        return Ok(identity);
    }

    let jwks_uri = provider.jwks_uri.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "identity provider is missing jwks_uri",
        )
    })?;
    let raw_id_token = token("id_token").ok_or_else(|| missing("id_token"))?;
    let timeout = state.global_settings().await?.clients.jwks_fetch_timeout;
    let keys = |fresh| {
        let fetcher = state.oauth.fetcher.as_ref();
        let keys = state
            .oauth
            .remote_keys
            .get(fetcher, jwks_uri, fresh, timeout);
        async move {
            keys.await
                .map_err(|e| client::bad_gateway(format!("fetching upstream JWKS failed: {e}")))
        }
    };
    let rules = IdTokenRules {
        preset,
        settings: &provider.settings,
        issuer: &provider.issuer_url,
        client_id: &provider.client_id,
        nonce: expected_nonce,
        now: Utc::now(),
    };
    let mut verified = match verify_upstream_id_token(raw_id_token, &*keys(false).await?, &rules) {
        // Retry once with a forced (throttled) JWKS refresh in case the
        // upstream IdP rotated its signing key.
        Err(BrokerError::InvalidIdToken(_)) => {
            verify_upstream_id_token(raw_id_token, &*keys(true).await?, &rules)
        }
        other => other,
    }
    .map_err(claims_error)?;

    // Enrich missing email/display_name from userinfo if configured.
    if verified.email.is_none() || verified.display_name.is_none() {
        if let (Some(url), Some(access_token)) = (userinfo, token("access_token")) {
            let info = client::read_json(state, url, Some(access_token)).await.ok();
            let info = info.as_ref().and_then(Value::as_object);
            // OIDC Core §5.3.4: userinfo sub MUST match ID token sub.
            let same = |info: &&Map<String, Value>| {
                let sub = verified.raw_claims.get("sub");
                sub.is_some_and(Value::is_string) && info.get("sub") == sub
            };
            if let Some(info) = info.filter(same) {
                let text = |name: &str| given(info.get(name).and_then(Value::as_str));
                if verified.email.is_none() {
                    verified.email = text("email").map(str::to_ascii_lowercase);
                    verified.email_verified =
                        verified.email.is_some() && email_is_verified(preset, info);
                }
                if verified.display_name.is_none() {
                    verified.display_name = text("name").map(str::to_string);
                }
                if !verified.raw_claims.contains_key("picture") {
                    if let Some(picture) = text("picture") {
                        verified
                            .raw_claims
                            .insert("picture".into(), Value::String(picture.to_string()));
                    }
                }
            }
        }
    }
    Ok(verified)
}

async fn record_failure(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    provider: &IdentityProvider,
    reason: &str,
) {
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::BrokerLoginFailed)
            .org(provider.org_id)
            .metadata(json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "issuer": provider.issuer_url,
                "reason": reason,
            })),
    )
    .await;
}
