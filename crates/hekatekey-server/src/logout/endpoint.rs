//! The end-session endpoint (OpenID Connect RP-Initiated Logout 1.0):
//! `GET|POST /oauth/logout`, the confirmation it asks for, and what follows.
//!
//! # The request
//!
//! Parameters (query for `GET`, form body for `POST`, §2): `id_token_hint`,
//! `logout_hint`, `client_id`, `post_logout_redirect_uri`, `state`,
//! `ui_locales`. Validation never refuses to let the user sign out; it
//! decides whether the browser may be sent back to the RP afterwards, and
//! whether the request is refused outright, as Keycloak's `LogoutEndpoint`:
//!
//! - `id_token_hint` must be an ID token this issuer signed (signature
//!   against the published keys, `iss`); an expired one is fine (§2). Its
//!   `aud` (or `azp`) names the client. A hint that does not verify is a
//!   400, and the browser stays signed in (`LogoutEndpoint.java`).
//! - `client_id`, with a hint, must be one of the hint's audiences (§2).
//!   A different client is a 400. A disabled client is a 400.
//! - `post_logout_redirect_uri` is honoured only when the client is known
//!   (from the hint or `client_id`) and the URI exactly matches one it
//!   registered (§2, §3). A redirect with no client, or one that is not
//!   registered, is a 400. A repeated parameter is a 400.
//! - An unknown `client_id` with no hint still asks: confirming signs this
//!   browser out and does not redirect.
//! - `state` is echoed on the redirect, and only there.
//!
//! # The confirmation
//!
//! A browser with a session is asked whether to sign out (§2: "the OP
//! SHOULD ask the End-User whether to log out of the OP"), unless the
//! request came through a Keycloak realm's endpoint (as in Keycloak,
//! `LogoutEndpoint.java:172`) or the operator enabled
//! `logout.skipConfirmationWithIdTokenHint`, and it carries a valid `id_token_hint` whose `sid` and `sub` are this
//! browser's session and user (and a matching `logout_hint`, if any). The
//! pending request is stored, bound to the browser (the `hekatekey_browser`
//! cookie), with its own CSRF token, and single-use. A browser without a
//! session ends the live session that valid hint names only on a realm
//! logout, or on the native logout when skip confirmation is on: the token
//! was issued once that session had started, the session belongs to this
//! realm (or to the client, unless it is shared), and a `logout_hint`, if
//! any, is that same user. Otherwise it continues and the session stays. A
//! hint that names nothing goes straight on.
//!
//! A `POST` from an RP is cross-site, so it carries no `SameSite=Lax`
//! cookie: the request is stored unbound and the browser is sent to
//! `GET /oauth/logout?request=<id>`, a top-level navigation that does
//! carry them, where it is bound and shown.
//!
//! # Signing out
//!
//! Confirming ends the browser's session: the session row is revoked, its
//! refresh tokens stop working (those with `offline_access` too, when
//! `logout.revokeOfflineTokens` says so), the session cookie is cleared, a
//! `logout` audit event and a CAEP `session-revoked` event are recorded,
//! and the back-channel worker is woken to notify every RP of the session
//! that registered a `backchannel_logout_uri`. RPs with a
//! `frontchannel_logout_uri` are signed out by the next page, which loads
//! each in an iframe (with `iss` and `sid`, unless that client set
//! front-channel session required to false). When the client that started
//! the logout has confirmation on, and no SAML provider is still waiting,
//! that page shows a continue link and does not navigate on its own.
//! Otherwise it continues to the post-logout redirect URI, or to the next
//! SAML provider, when either exists.

use axum::body::Bytes;
use axum::extract::{Form, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use hekatekey_identity::admin::{find_by_ref, session_ref};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization::constant_time_eq;
use hekatekey_identity::logout::{frontchannel_logout_url, origin_of};
use hekatekey_identity::oauth_client::OAuthClient;
use hekatekey_identity::oidc::verify_id_token_hint_with_pqc;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::security_event::InitiatingEntity;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::sign_in_name;
use crate::auth::token_routes::{token_config, TokenConfig};
use crate::auth::{clear_session_cookie, cookie_value, HekatekeyState};
use crate::oauth::interaction::{self, random_token, sha256_hex, BrowserSession, BROWSER_COOKIE};
use crate::oauth::params::Params;
use crate::saml::logout::{self as saml_logout, Stop};
use crate::ui::i18n::Locale;
use crate::ui::render;
use crate::ui::templates::Page;

/// A validated end-session request, as stored while the user decides.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LogoutRequest {
    /// The CSRF token of the confirmation form.
    #[serde(default)]
    pub csrf: String,
    /// The RP, when identified (by a valid `id_token_hint` or `client_id`).
    #[serde(default)]
    pub client_id: Option<String>,
    /// The verified post-logout redirect URI (never set when `problem`
    /// is).
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub ui_locales: Vec<String>,
    /// The page locale a `kc_locale` link selected. Set only when it was
    /// exactly a supported locale and internationalization was on.
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub logout_hint: Option<String>,
    /// `sid`, `sub` and `iat` of a verified `id_token_hint`.
    #[serde(default)]
    pub hint_sid: Option<String>,
    #[serde(default)]
    pub hint_sub: Option<String>,
    #[serde(default)]
    pub hint_iat: Option<i64>,
    /// What was wrong with the request (a UI string key), shown to the
    /// user; the RP is then never redirected to.
    #[serde(default)]
    pub problem: Option<String>,
    /// Issuer under which this request was validated, preventing a stored
    /// cross-site POST request from being picked up under another realm.
    #[serde(default)]
    pub issuer: Option<String>,
}

impl LogoutRequest {
    fn fail(&mut self, key: &str) {
        if self.problem.is_none() {
            self.problem = Some(key.to_string());
        }
        self.redirect_uri = None;
    }

    /// Where the browser goes after signing out, with `state` (§2, §3).
    pub(crate) fn redirect_target(&self) -> Option<String> {
        let uri = self.redirect_uri.as_deref()?;
        let mut params = Vec::new();
        if let Some(state) = &self.state {
            params.push(("state", state.as_str()));
        }
        Some(crate::oauth::append_query(uri, &params))
    }
}

/// Validate the end-session parameters (see the module doc comment).
pub(crate) async fn parse_request(
    state: &HekatekeyState,
    headers: &HeaderMap,
    config: &TokenConfig,
    params: &Params,
) -> Result<LogoutRequest, Response> {
    const MAX_UI_LOCALES_BYTES: usize = 256;
    const MAX_UI_LOCALES_COUNT: usize = 16;

    let mut request = LogoutRequest {
        csrf: random_token(),
        issuer: Some(config.issuer.clone()),
        ..LogoutRequest::default()
    };
    if params.first_repeated(&[]).is_some() {
        request.fail("logout.problem.invalid_request");
    }
    let get = |name: &str| {
        params
            .get(name)
            .ok()
            .flatten()
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    request.ui_locales = get("ui_locales")
        .filter(|v| v.len() <= MAX_UI_LOCALES_BYTES)
        .unwrap_or_default()
        .split(' ')
        .filter(|v| !v.is_empty())
        .take(MAX_UI_LOCALES_COUNT)
        .map(str::to_string)
        .collect();
    request.locale = render::selected_kc_locale(get("kc_locale").as_deref())
        .map(|locale| locale.tag().to_string());
    request.state = get("state").filter(|v| v.len() <= 2048);
    request.logout_hint = get("logout_hint").filter(|v| v.len() <= 320);

    // id_token_hint: signed by this issuer (expired is fine).
    let mut hint_audience: Option<hekatekey_identity::token::Audience> = None;
    let mut hint_azp: Option<String> = None;
    if let Some(hint) = get("id_token_hint") {
        let jwks = state
            .tokens
            .jwks()
            .await
            .map_err(|e| crate::internal_error("loading the key set", e).into_response())?;
        match verify_id_token_hint_with_pqc(&hint, &jwks, &config.issuer, config.settings.pqc_only)
        {
            Ok(claims) => {
                request.hint_sub = Some(claims.sub);
                request.hint_sid = claims.sid;
                request.hint_iat = Some(claims.iat);
                hint_audience = Some(claims.aud);
                hint_azp = claims.azp;
            }
            Err(_) => request.fail("logout.problem.invalid_hint"),
        }
    }

    // The client: client_id, which must agree with the hint; or the hint's.
    let client_param = get("client_id");
    let client_id = match (&client_param, &hint_audience) {
        (Some(id), Some(audience)) => {
            let name = crate::keycloak::client_ids::published(id)
                .await
                .map_err(|e| crate::internal_error("client lookup", e).into_response())?;
            if audience.contains(&name) {
                Some(id.clone())
            } else {
                request.fail("logout.problem.client_mismatch");
                None
            }
        }
        (Some(id), None) => Some(id.clone()),
        (None, Some(hekatekey_identity::token::Audience::One(aud))) => Some(aud.clone()),
        (None, Some(hekatekey_identity::token::Audience::Many(auds))) => {
            hint_azp.filter(|azp| auds.contains(azp))
        }
        (None, None) => None,
    };
    let scoped_org = match crate::keycloak::current() {
        Some(realm) => Some(realm.org_id),
        None => crate::oauth::authorize::host_org(state, headers)
            .await
            .map_err(IntoResponse::into_response)?,
    };
    let client = match client_id {
        None => None,
        Some(id) => match crate::clients::lookup_client(state, &id, scoped_org).await {
            Ok(client) => {
                let wrong_org = match (scoped_org, client.org_id) {
                    (Some(expected), Some(owner)) if owner != expected => !state
                        .provider
                        .oidc
                        .client_policy(&client.client_id)
                        .await
                        .is_ok_and(|policy| policy.all_organizations),
                    _ => false,
                };
                if wrong_org {
                    request.fail("logout.problem.unknown_client");
                    None
                } else {
                    Some(client)
                }
            }
            Err(crate::clients::ClientLookupError::Disabled) => {
                request.fail("logout.problem.client_disabled");
                None
            }
            Err(_) => {
                request.fail("logout.problem.unknown_client");
                None
            }
        },
    };
    request.client_id = client.as_ref().map(|c| c.client_id.clone());

    // post_logout_redirect_uri: exactly one the identified client registered.
    if let Some(uri) = get("post_logout_redirect_uri") {
        match &client {
            _ if request.problem.is_some() => {}
            None => request.fail("logout.problem.unverified_redirect"),
            Some(client) if client.post_logout_redirect_uri_matches(&uri) => {
                request.redirect_uri = Some(uri);
            }
            Some(_) => request.fail("logout.problem.unregistered_redirect"),
        }
    }
    Ok(request)
}

fn not_configured() -> Response {
    crate::ApiError::new(
        StatusCode::NOT_FOUND,
        "OpenID Connect is not configured on this deployment: set the `issuer` or `publicUrl` setting",
    )
    .into_response()
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// The end-session endpoint, `GET` (RP-Initiated Logout §2).
#[utoipa::path(get, path = "/oauth/logout", security(()), tag = "oauth",
    params(("id_token_hint" = Option<String>, Query, description = "An ID token this server issued (expired is fine)"),
           ("logout_hint" = Option<String>, Query, description = "The account to sign out (email)"),
           ("client_id" = Option<String>, Query, description = "The RP"),
           ("post_logout_redirect_uri" = Option<String>, Query, description = "A registered post-logout redirect URI"),
           ("state" = Option<String>, Query, description = "Returned unchanged on the redirect"),
           ("ui_locales" = Option<String>, Query, description = "Preferred languages"),
           ("request" = Option<String>, Query, description = "A request stored by a POST to this endpoint")),
    responses((status = 200, description = "The confirmation page, or the signed-out page"),
              (status = 303, description = "To the post-logout redirect URI (no session to end)")))]
pub async fn logout_get(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    if let Some(refused) =
        login_hardening::enforce_oauth_rate_limit(&state, "oauth-logout", &client_ctx).await
    {
        return refused;
    }
    let params = Params::parse(query.unwrap_or_default().as_bytes());
    let Some(config) = (match token_config(&state, None).await {
        Ok(config) => config,
        Err(e) => return e.into_response(),
    }) else {
        return not_configured();
    };
    // A request a POST stored, picked up by the browser it redirected.
    if let (Ok(Some(id)), 1) = (params.get("request"), params.pairs().len()) {
        let locale = render::locale_for(&headers, &[], None);
        let Ok(id) = Uuid::parse_str(id) else {
            return expired_page(&state, &headers, locale).await;
        };
        let row = match state.logout.store.open_request(id, Utc::now()).await {
            Ok(Some(row)) if row.browser_hash.is_none() => row,
            Ok(_) => return expired_page(&state, &headers, locale).await,
            Err(e) => return crate::internal_error("loading a logout request", e).into_response(),
        };
        let request: LogoutRequest = serde_json::from_value(row.state).unwrap_or_default();
        if request
            .issuer
            .as_deref()
            .is_some_and(|issuer| issuer != config.issuer)
        {
            return expired_page(&state, &headers, locale).await;
        }
        let chosen = request.locale.clone();
        let response = present(&state, &headers, &client_ctx, &config, request, Some(id)).await;
        return render::with_chosen_locale_cookie(&state, response, chosen.as_deref()).await;
    }
    let request = match parse_request(&state, &headers, &config, &params).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    let chosen = request.locale.clone();
    let response = present(&state, &headers, &client_ctx, &config, request, None).await;
    render::with_chosen_locale_cookie(&state, response, chosen.as_deref()).await
}

/// The end-session endpoint, `POST` with a form body (§2). The request is
/// stored and the browser redirected to `GET /oauth/logout?request=…`
/// (see the module doc comment).
#[utoipa::path(post, path = "/oauth/logout", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded"),
    responses((status = 303, description = "To the confirmation page")))]
pub async fn logout_post(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(refused) =
        login_hardening::enforce_oauth_rate_limit(&state, "oauth-logout", &client_ctx).await
    {
        return refused;
    }
    let Some(config) = (match token_config(&state, None).await {
        Ok(config) => config,
        Err(e) => return e.into_response(),
    }) else {
        return not_configured();
    };
    if !is_form(&headers) {
        return crate::ApiError::new(
            StatusCode::BAD_REQUEST,
            "logout POST requests must use application/x-www-form-urlencoded",
        )
        .into_response();
    }
    let params = Params::parse(&body);
    let request = match parse_request(&state, &headers, &config, &params).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    if request.problem.is_some() {
        return present(&state, &headers, &client_ctx, &config, request, None).await;
    }
    let settings = match state.global_settings().await {
        Ok(settings) => settings,
        Err(e) => return e.into_response(),
    };
    let hint_is_enough = settings.logout.skip_confirmation_with_id_token_hint
        || crate::keycloak::current().is_some();
    if hint_is_enough {
        match interaction::browser_session_to_end(&state, &headers).await {
            Ok(Some(session)) if hint_names_session(&state, &request, &session).await => {
                return present(&state, &headers, &client_ctx, &config, request, None).await;
            }
            Ok(_) => {}
            Err(e) => return e.into_response(),
        }
    }
    let id = Uuid::new_v4();
    let document = serde_json::to_value(&request).unwrap_or(Value::Null);
    if let Err(e) = state
        .logout
        .store
        .create_request(
            id,
            None,
            &document,
            Utc::now() + settings.logout.request_ttl,
        )
        .await
    {
        return crate::internal_error("storing a logout request", e).into_response();
    }
    crate::oauth::see_other(&format!(
        "{}?request={id}",
        config.endpoint_url("/oauth/logout")
    ))
}

/// Whether a verified hint names `session` and its user (and a
/// `logout_hint`, if any, the user's email).
async fn hint_names_session(
    state: &HekatekeyState,
    request: &LogoutRequest,
    session: &BrowserSession,
) -> bool {
    if request.problem.is_some() {
        return false;
    }
    let sid_matches =
        request.hint_sid.as_deref() == Some(session_ref(session.session_id).to_string().as_str());
    if !sid_matches {
        return false;
    }
    let sub_matches = match (&request.hint_sub, &request.client_id) {
        (Some(sub), Some(client_id)) => {
            match (
                crate::clients::lookup_client(state, client_id, None).await,
                state.oauth.subject_resolver().await,
            ) {
                (Ok(client), Ok(subjects)) => {
                    if subjects.subject_for(&client, session.user_id) == *sub {
                        true
                    } else {
                        match crate::keycloak::current() {
                            Some(realm) => crate::keycloak::claims::pairwise_hint_matches(
                                &realm,
                                &client.client_id,
                                session.user_id,
                                sub,
                            )
                            .await
                            .unwrap_or(false),
                            None => false,
                        }
                    }
                }
                _ => false,
            }
        }
        _ => false,
    };
    if !sub_matches {
        return false;
    }
    logout_hint_matches(state, request, session.org_id, session.user_id).await
}

/// `logout_hint`, when present, names this session's user.
async fn logout_hint_matches(
    state: &HekatekeyState,
    request: &LogoutRequest,
    org_id: Uuid,
    user_id: Uuid,
) -> bool {
    match &request.logout_hint {
        None => true,
        Some(hint) => sign_in_name::member_id(state, org_id, hint)
            .await
            .is_ok_and(|member| member == Some(user_id)),
    }
}

/// The session is in the realm this logout is for, or, on the native
/// logout, in the client's organization unless the client is shared.
async fn session_is_in_this_logout(
    state: &HekatekeyState,
    request: &LogoutRequest,
    org_id: Uuid,
) -> bool {
    if let Some(realm) = crate::keycloak::current() {
        return org_id == realm.org_id;
    }
    let Some(client_id) = request.client_id.as_deref() else {
        return false;
    };
    let Ok(client) = crate::clients::lookup_client(state, client_id, None).await else {
        return false;
    };
    let shared = state
        .provider
        .oidc
        .client_policy(&client.client_id)
        .await
        .is_ok_and(|policy| policy.all_organizations);
    shared || client.org_id == Some(org_id)
}

/// Keycloak answers 400, and does not sign the browser out, for these.
fn logout_is_refused(request: &LogoutRequest) -> bool {
    matches!(
        request.problem.as_deref(),
        Some(
            "logout.problem.invalid_request"
                | "logout.problem.invalid_hint"
                | "logout.problem.client_mismatch"
                | "logout.problem.unverified_redirect"
                | "logout.problem.unregistered_redirect"
                | "logout.problem.client_disabled"
        )
    )
}

async fn refused_logout(
    state: &HekatekeyState,
    headers: &HeaderMap,
    locale: Locale,
    key: Option<&str>,
) -> Response {
    render::error_page(
        state,
        headers,
        None,
        locale,
        "invalid_request",
        key.unwrap_or("logout.problem.invalid_request"),
    )
    .await
}

/// The session a verified hint names, when this browser has none of its own.
enum NamedSession {
    Absent,
    /// The token was issued before that session started.
    Stale,
    Open(BrowserSession),
}

async fn session_named_by_hint(
    state: &HekatekeyState,
    request: &LogoutRequest,
) -> Result<NamedSession, crate::ApiError> {
    if request.problem.is_some() {
        return Ok(NamedSession::Absent);
    }
    let (Some(sub), Some(sid)) = (request.hint_sub.as_deref(), request.hint_sid.as_deref()) else {
        return Ok(NamedSession::Absent);
    };
    let Ok(sid) = Uuid::parse_str(sid) else {
        return Ok(NamedSession::Absent);
    };
    let Some(user_id) = user_named_by_hint(state, request, sub).await? else {
        return Ok(NamedSession::Absent);
    };
    let sessions = state
        .sessions
        .list_active_sessions_for_user(user_id)
        .await
        .map_err(|e| crate::internal_error("listing sessions", e))?;
    let Some(session) = find_by_ref(&sessions, sid) else {
        return Ok(NamedSession::Absent);
    };
    if !logout_hint_matches(state, request, session.org_id, session.user_id).await {
        return Ok(NamedSession::Absent);
    }
    if !session_is_in_this_logout(state, request, session.org_id).await {
        return Ok(NamedSession::Absent);
    }
    // Keycloak `checkTokenIssuedAt`: one second of slack, then 400.
    if request
        .hint_iat
        .is_some_and(|iat| iat.saturating_add(1) < session.created_at.timestamp())
    {
        return Ok(NamedSession::Stale);
    }
    let session_id = session.session_id;
    Ok(
        match interaction::session_to_end(state, session_id).await? {
            Some(session) => NamedSession::Open(session),
            None => NamedSession::Absent,
        },
    )
}

/// The user `sub` names for this client. A public `sub` is the user id. A
/// pairwise `sub` is compared with each member of the client's organization.
async fn user_named_by_hint(
    state: &HekatekeyState,
    request: &LogoutRequest,
    sub: &str,
) -> Result<Option<Uuid>, crate::ApiError> {
    let Some(client_id) = request.client_id.as_deref() else {
        return Ok(None);
    };
    let client = match crate::clients::lookup_client(state, client_id, None).await {
        Ok(client) => client,
        Err(_) => return Ok(None),
    };
    let subjects = state
        .oauth
        .subject_resolver()
        .await
        .map_err(|e| crate::internal_error("subject identifiers", e))?;
    if let Ok(user_id) = Uuid::parse_str(sub) {
        if subjects.subject_for(&client, user_id) == sub {
            return Ok(Some(user_id));
        }
    }
    let Some(org_id) = client.org_id else {
        return Ok(None);
    };
    let members = state
        .orgs
        .list_members(org_id)
        .await
        .map_err(|e| crate::internal_error("listing members", e))?;
    for member in members {
        if subjects.subject_for(&client, member.user_id) == sub {
            return Ok(Some(member.user_id));
        }
        if let Some(realm) = crate::keycloak::current() {
            let matches = crate::keycloak::claims::pairwise_hint_matches(
                &realm,
                &client.client_id,
                member.user_id,
                sub,
            )
            .await
            .unwrap_or(false);
            if matches {
                return Ok(Some(member.user_id));
            }
        }
    }
    Ok(None)
}

/// Show a validated request: straight on without a session (or when the
/// policy lets a matching hint skip the question), else the confirmation.
async fn present(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    config: &TokenConfig,
    request: LogoutRequest,
    stored: Option<Uuid>,
) -> Response {
    let locale = render::locale_for(headers, &request.ui_locales, request.locale.as_deref());
    let settings = match state.global_settings().await {
        Ok(settings) => settings,
        Err(e) => return e.into_response(),
    };
    if let Some(id) = stored {
        // The POSTed request is single-use: refuse concurrent replays.
        match state.logout.store.complete_request(id, Utc::now()).await {
            Ok(true) => {}
            Ok(false) => return expired_page(state, headers, locale).await,
            Err(e) => {
                return crate::internal_error("completing a logout request", e).into_response();
            }
        }
    }
    let browser = match interaction::browser_session_to_end(state, headers).await {
        Ok(browser) => browser,
        Err(e) => return e.into_response(),
    };
    let mut request = request;
    let client = scoped_client_of(state, &mut request, browser.as_ref().map(|s| s.org_id)).await;
    if logout_is_refused(&request) {
        return refused_logout(state, headers, locale, request.problem.as_deref()).await;
    }
    // The same gate as a browser that already has a cookie: a realm logout,
    // or the native logout when the operator turned confirmation off.
    let hint_is_enough = settings.logout.skip_confirmation_with_id_token_hint
        || crate::keycloak::current().is_some();
    let Some(session) = browser else {
        if !hint_is_enough {
            return finish(state, config, &request, client.as_ref(), None, locale).await;
        }
        match session_named_by_hint(state, &request).await {
            Err(error) => return error.into_response(),
            Ok(NamedSession::Stale) => {
                return refused_logout(
                    state,
                    headers,
                    locale,
                    Some("logout.problem.session_not_active"),
                )
                .await;
            }
            Ok(NamedSession::Open(session)) => {
                let ended = match end_session(
                    state,
                    client_ctx,
                    &session,
                    request.client_id.as_deref(),
                    settings.logout.revoke_offline_tokens,
                )
                .await
                {
                    Ok(ended) => ended,
                    Err(error) => return error.into_response(),
                };
                return finish(
                    state,
                    config,
                    &request,
                    client.as_ref(),
                    Some(ended),
                    locale,
                )
                .await;
            }
            Ok(NamedSession::Absent) => {
                return finish(state, config, &request, client.as_ref(), None, locale).await;
            }
        }
    };
    if hint_is_enough && hint_names_session(state, &request, &session).await {
        let ended = end_session(
            state,
            client_ctx,
            &session,
            request.client_id.as_deref(),
            settings.logout.revoke_offline_tokens,
        )
        .await;
        let ended = match ended {
            Ok(ended) => ended,
            Err(e) => return e.into_response(),
        };
        return finish(
            state,
            config,
            &request,
            client.as_ref(),
            Some(ended),
            locale,
        )
        .await;
    }
    // Ask. Store the request, bound to this browser.
    let (secret, binding_cookie) =
        interaction::browser_binding(headers, settings.auth.secure_cookies);
    let id = Uuid::new_v4();
    let document = serde_json::to_value(&request).unwrap_or(Value::Null);
    if let Err(e) = state
        .logout
        .store
        .create_request(
            id,
            Some(&sha256_hex(&secret)),
            &document,
            Utc::now() + settings.logout.request_ttl,
        )
        .await
    {
        return crate::internal_error("storing a logout request", e).into_response();
    }
    let org = Some(session.org_id);
    let user = match state.orgs.get_user(session.user_id).await {
        Ok(user) => crate::oauth::pages::user_context(state, session.org_id, &user)
            .await
            .ok(),
        Err(_) => None,
    };
    let base = render::base_path(state).await;
    let problem = problem_text(state, org, locale, request.problem.as_deref()).await;
    let response = render::render_page(
        state,
        org,
        locale,
        Page::Logout,
        json!({
            "interaction": id.to_string(),
            "csrf": request.csrf,
            "client": client.as_ref().map(|c| crate::oauth::pages::client_context(c, locale)),
            "user": user,
            "problem": problem,
            "urls": { "action": format!("{base}/oauth/logout/confirm") },
        }),
        StatusCode::OK,
    )
    .await;
    interaction::with_cookies(response, binding_cookie.into_iter().collect())
}

async fn scoped_client_of(
    state: &HekatekeyState,
    request: &mut LogoutRequest,
    org_id: Option<Uuid>,
) -> Option<OAuthClient> {
    let id = request.client_id.as_deref()?;
    let client = crate::clients::lookup_client(state, id, org_id)
        .await
        .ok()?;
    if let (Some(expected_org), Some(owner_org)) = (org_id, client.org_id) {
        if owner_org != expected_org {
            let shared = state
                .provider
                .oidc
                .client_policy(&client.client_id)
                .await
                .is_ok_and(|policy| policy.all_organizations);
            if !shared {
                request.fail("logout.problem.client_mismatch");
                return None;
            }
        }
    }
    Some(client)
}

async fn problem_text(
    state: &HekatekeyState,
    org: Option<Uuid>,
    locale: Locale,
    key: Option<&str>,
) -> Option<String> {
    let key = key?;
    let strings = crate::ui::i18n::strings(
        locale,
        &[
            &render::theme_for(state, None).await.text,
            &render::theme_for(state, org).await.text,
        ],
    );
    strings.get(key).cloned()
}

async fn expired_page(state: &HekatekeyState, headers: &HeaderMap, locale: Locale) -> Response {
    render::error_page(
        state,
        headers,
        None,
        locale,
        "invalid_request",
        "logout.expired",
    )
    .await
}

/// The confirmation form's fields.
#[derive(Deserialize)]
pub struct ConfirmForm {
    pub interaction: Uuid,
    pub csrf: String,
    /// `confirm` or `cancel`.
    #[serde(default)]
    pub decision: Option<String>,
}

/// The confirmation form's answer.
#[utoipa::path(post, path = "/oauth/logout/confirm", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded"),
    responses((status = 200, description = "Signed out (or the front-channel page), or still signed in"),
              (status = 303, description = "To the post-logout redirect URI"),
              (status = 400, description = "Expired or not this browser's request")))]
pub async fn logout_confirm(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Form(form): Form<ConfirmForm>,
) -> Response {
    let fallback_locale = render::locale_for(&headers, &[], None);
    let Some(config) = (match token_config(&state, None).await {
        Ok(config) => config,
        Err(e) => return e.into_response(),
    }) else {
        return not_configured();
    };
    let row = match state
        .logout
        .store
        .open_request(form.interaction, Utc::now())
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return expired_page(&state, &headers, fallback_locale).await,
        Err(e) => return crate::internal_error("loading a logout request", e).into_response(),
    };
    let presented = cookie_value(&headers, BROWSER_COOKIE).map(sha256_hex);
    let bound = match (&row.browser_hash, &presented) {
        (Some(expected), Some(presented)) => {
            constant_time_eq(expected.as_bytes(), presented.as_bytes())
        }
        _ => false,
    };
    let request: LogoutRequest = serde_json::from_value(row.state).unwrap_or_default();
    if !bound || !constant_time_eq(request.csrf.as_bytes(), form.csrf.as_bytes()) {
        return expired_page(&state, &headers, fallback_locale).await;
    }
    match state
        .logout
        .store
        .complete_request(form.interaction, Utc::now())
        .await
    {
        Ok(true) => {}
        Ok(false) => return expired_page(&state, &headers, fallback_locale).await,
        Err(e) => return crate::internal_error("completing a logout request", e).into_response(),
    }
    let locale = render::locale_for(&headers, &request.ui_locales, request.locale.as_deref());
    let browser = match interaction::browser_session_to_end(&state, &headers).await {
        Ok(browser) => browser,
        Err(e) => return e.into_response(),
    };
    let mut request = request;
    let client = scoped_client_of(&state, &mut request, browser.as_ref().map(|s| s.org_id)).await;
    if form.decision.as_deref() == Some("cancel") {
        let org = browser.as_ref().map(|s| s.org_id);
        return render::render_page(
            &state,
            org,
            locale,
            Page::LoggedOut,
            json!({
                "cancelled": true,
                "problem": null,
                "client": client.as_ref().map(|c| crate::oauth::pages::client_context(c, locale)),
            }),
            StatusCode::OK,
        )
        .await;
    }
    let settings = match state.global_settings().await {
        Ok(settings) => settings,
        Err(e) => return e.into_response(),
    };
    let ended = match &browser {
        Some(session) => match end_session(
            &state,
            &client_ctx,
            session,
            request.client_id.as_deref(),
            settings.logout.revoke_offline_tokens,
        )
        .await
        {
            Ok(ended) => Some(ended),
            Err(e) => return e.into_response(),
        },
        None => None,
    };
    finish(&state, &config, &request, client.as_ref(), ended, locale).await
}

/// A session this endpoint ended.
pub(crate) struct EndedSession {
    pub session_id: Uuid,
    pub org_id: Uuid,
    /// The RPs that signed in through it.
    pub clients: Vec<String>,
    /// The SAML Service Providers the browser is to be taken to.
    pub saml: Vec<Stop>,
}

/// End `session` (see the module doc comment). Fails when it stays open;
/// failures after that are logged, never returned: the user is signed out.
pub(crate) async fn end_session(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    session: &BrowserSession,
    initiating_client: Option<&str>,
    revoke_offline: bool,
) -> Result<EndedSession, crate::ApiError> {
    let clients = state
        .logout
        .store
        .clients_of_session(session.session_id)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "listing the session's clients");
            Vec::new()
        });
    // Before the session ends, and the worker sees that it did.
    let saml = saml_logout::stops_of(state, session.session_id, session.org_id)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "listing the session's SAML Service Providers");
            Vec::new()
        });
    match state.sessions.revoke_session(session.session_id).await {
        Err(e) if !e.is_not_found() => {
            return Err(crate::internal_error("ending a session", e));
        }
        _ => {}
    }
    // Back-Channel Logout §2.7: the session's refresh tokens die with it
    // (they are bound to it; this makes it explicit), offline ones only by
    // policy.
    if let Err(e) = state
        .tokens
        .refresh_store()
        .revoke_families_for_session(session.session_id, FamilyRevocationReason::SessionEnded)
        .await
    {
        tracing::error!(error = %e, "revoking the session's refresh tokens");
    }
    if revoke_offline {
        if let Err(e) = state
            .logout
            .store
            .revoke_offline_families(session.session_id)
            .await
        {
            tracing::error!(error = %e, "revoking the session's offline refresh tokens");
        }
    }
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::Logout)
            .org(session.org_id)
            .actor_user(session.user_id)
            .metadata(json!({
                "via": "end_session_endpoint",
                "clientId": initiating_client,
                "sid": session_ref(session.session_id).to_string(),
            })),
    )
    .await;
    crate::ssf::events::session_revoked(
        state,
        session.user_id,
        session.org_id,
        session.session_id,
        InitiatingEntity::User,
        "Signed out at the end-session endpoint",
    )
    .await;
    super::wake(state);
    Ok(EndedSession {
        session_id: session.session_id,
        org_id: session.org_id,
        clients,
        saml,
    })
}

/// `Set-Cookie`s that end the session in the browser.
pub(crate) fn cleared_cookies(auth: &crate::auth::AuthConfig) -> Vec<HeaderValue> {
    vec![
        clear_session_cookie(auth),
        super::session::clear_browser_state_cookie(auth),
        crate::keycloak::login_status::clear_session_cookie(auth),
    ]
}

/// `Set-Cookie`s that end the session in the browser, including the realm-scoped
/// `KEYCLOAK_SESSION` path for `org_id` when known.
pub(crate) async fn cleared_cookies_for_org(
    state: &HekatekeyState,
    auth: &crate::auth::AuthConfig,
    org_id: Option<Uuid>,
) -> Vec<HeaderValue> {
    let mut cookies = vec![
        clear_session_cookie(auth),
        super::session::clear_browser_state_cookie(auth),
    ];
    cookies.extend(crate::keycloak::login_status::clear_session_cookies(state, auth, org_id).await);
    cookies
}

/// The front-channel logout URLs of the RPs of `ended`.
pub(crate) async fn frontchannel_urls(
    state: &HekatekeyState,
    config: &TokenConfig,
    ended: &EndedSession,
) -> Vec<String> {
    let sid = session_ref(ended.session_id).to_string();
    let mut urls = Vec::new();
    for client_id in &ended.clients {
        let Ok(rp) = crate::clients::lookup_client_even_disabled(state, client_id).await else {
            continue;
        };
        if let Some(uri) = &rp.metadata.frontchannel_logout_uri {
            // Keycloak adds iss and sid together, and only when the client
            // requires the session. False omits both (§2: both or neither).
            // Absent or true keeps them.
            let url = if rp.metadata.frontchannel_logout_session_required == Some(false) {
                uri.clone()
            } else {
                frontchannel_logout_url(uri, &config.issuer, &sid)
            };
            urls.push(url);
        }
    }
    urls
}

/// What the browser gets once every SAML Service Provider was told.
pub(crate) async fn signed_out(
    state: &HekatekeyState,
    request: &LogoutRequest,
    org_id: Uuid,
) -> Result<Response, crate::ApiError> {
    let mut request = request.clone();
    let client = scoped_client_of(state, &mut request, Some(org_id)).await;
    let locale = render::locale_for(
        &HeaderMap::new(),
        &request.ui_locales,
        request.locale.as_deref(),
    );
    Ok(last_page(state, &request, client.as_ref(), Some(org_id), locale).await)
}

/// After signing out (or with nothing to sign out of): the front-channel
/// page when RPs of the ended session registered a front-channel logout
/// URI, then its SAML Service Providers, else the redirect to the RP, else
/// the signed-out page.
async fn finish(
    state: &HekatekeyState,
    config: &TokenConfig,
    request: &LogoutRequest,
    client: Option<&OAuthClient>,
    ended: Option<EndedSession>,
    locale: Locale,
) -> Response {
    let Some(mut ended) = ended else {
        return last_page(
            state,
            request,
            client,
            client.and_then(|c| c.org_id),
            locale,
        )
        .await;
    };
    let auth = state
        .global_settings()
        .await
        .map(|s| s.auth.clone())
        .unwrap_or_default();
    let org = Some(ended.org_id);
    let frames = frontchannel_urls(state, config, &ended).await;
    let stops = std::mem::take(&mut ended.saml);
    let response = if !frames.is_empty() {
        let next = if stops.is_empty() {
            Ok(request.redirect_target())
        } else {
            saml_logout::later(state, ended.org_id, stops, request.clone())
                .await
                .map(Some)
        };
        match next {
            Ok(next) => {
                let origins: Vec<String> = frames.iter().filter_map(|f| origin_of(f)).collect();
                let problem = problem_text(state, org, locale, request.problem.as_deref()).await;
                let frontchannel = json!({ "frames": frames, "continue": next });
                render::render_frontchannel_page(
                    state,
                    org,
                    locale,
                    json!({
                        "cancelled": false,
                        "problem": problem,
                        "client": client.map(|c| crate::oauth::pages::client_context(c, locale)),
                        "frontchannel": frontchannel,
                    }),
                    &origins,
                )
                .await
            }
            Err(e) => e.into_response(),
        }
    } else if !stops.is_empty() {
        saml_logout::start(state, ended.org_id, stops, request.clone())
            .await
            .unwrap_or_else(IntoResponse::into_response)
    } else {
        last_page(state, request, client, org, locale).await
    };
    interaction::with_cookies(
        response,
        cleared_cookies_for_org(state, &auth, Some(ended.org_id)).await,
    )
}

/// The redirect to the RP, else the signed-out page.
async fn last_page(
    state: &HekatekeyState,
    request: &LogoutRequest,
    client: Option<&OAuthClient>,
    org: Option<Uuid>,
    locale: Locale,
) -> Response {
    // Keycloak shows the signed-out page, with the post-logout URI as a
    // continue link, when the client asks for confirmation. The session is
    // already ended. The page does not navigate on its own.
    let confirm =
        client.is_some_and(|client| client.metadata.logout_confirmation_enabled == Some(true));
    let target = request.redirect_target();
    if let Some(target) = target.as_deref().filter(|_| !confirm) {
        return crate::oauth::see_other(target);
    }
    let problem = problem_text(state, org, locale, request.problem.as_deref()).await;
    render::render_page(
        state,
        org,
        locale,
        Page::LoggedOut,
        json!({
            "cancelled": false,
            "problem": problem,
            "continue": target.filter(|_| confirm),
            "client": client.map(|c| crate::oauth::pages::client_context(c, locale)),
        }),
        StatusCode::OK,
    )
    .await
}
