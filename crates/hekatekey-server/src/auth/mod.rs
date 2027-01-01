//! Who is calling, and for which organization.
//!
//! [`authenticate`] resolves at most one [`Principal`] from a request's
//! headers, and [`middleware`] stores it in the request's extensions for
//! the extractors ([`Principal`], [`CurrentUser`]) to read:
//!
//! - **A signed-in user**, from the `hekatekey_session` cookie: an opaque
//!   session id (the session registry in `hekatekey-identity`, not a JWT)
//!   that must be active, whose user must still be an *active member* of
//!   the session's organization. The membership is read on every request,
//!   so removing someone from an organization takes effect immediately, not
//!   when their session expires.
//! - **An API key**, from `Authorization: Bearer wsk_<org>_<client>_<secret>`:
//!   an organization's service-account client whose secret is verified
//!   against its Argon2id hash. Meant for CLIs, integrations and other
//!   callers without a browser.
//! - **An access token**, from `Authorization: Bearer <JWT>`: a short-lived
//!   token minted by [`token_routes`] (from a session or for an API key's
//!   client), verified against this deployment's own signing keys and then
//!   checked for revocation — see that module's doc comment.
//!
//! Handlers never read credentials themselves. A principal carries its
//! organization ([`Principal::org_id`]), its role when it is a user, and its
//! scopes ([`Principal::scopes`]). Hekatekey attaches no meaning to scopes:
//! an API key holds what it was minted with (from the deployment's scope
//! catalog), a signed-in user holds what the `roleScopes` setting maps
//! their role to, and applications decide what each scope allows.
//!
//! **Cross-site requests.** A cookie is sent by the browser on any request
//! to this origin, including ones a hostile page triggers. A cookie-authenticated
//! request that changes state (anything but GET/HEAD/OPTIONS) is therefore
//! refused unless it is same-origin: its `Origin` (when present) must match
//! its `Host`, and `Sec-Fetch-Site` (when present) must be `same-origin` or
//! `none`. The cookie is also `HttpOnly` and `SameSite=Lax`. Bearer API keys
//! are never sent implicitly, so they skip this check.

pub mod admin_routes;
pub mod agent_routes;
pub mod argon2_pool;
pub mod audit_routes;
pub mod client_ip;
pub mod dpop;
pub(crate) mod evidence;
pub(crate) mod federated;
pub mod login_hardening;
pub mod mail;
pub mod mfa_routes;
pub(crate) mod new_password;
pub mod password_reset_routes;
pub(crate) mod required_actions;
pub mod routes;
pub mod settings_routes;
pub(crate) mod sign_in_name;
pub mod token_exchange;
pub mod token_routes;
pub mod webauthn_routes;

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::client::{hash_client_secret, ScopeSet};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::{
    is_session_active, needs_touch, Session, SessionLife, SessionRule, SessionToken,
};
use hekatekey_identity::token::AccessTokenClaims;
use uuid::Uuid;

pub use crate::state::HekatekeyState;
use crate::ApiError;

/// The session cookie's name.
pub const SESSION_COOKIE: &str = "hekatekey_session";

/// Every API key starts with this, so a leaked one is recognisable (and
/// greppable by secret scanners).
pub const API_KEY_PREFIX: &str = "wsk";

/// A session is touched (its `last_seen_at` bumped) at most this often.
const TOUCH_INTERVAL_MINUTES: i64 = 5;

/// Who may create an account without an invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupPolicy {
    /// Anyone can sign up and gets a new organization.
    Open,
    /// Only while no account exists; everyone after joins by invitation.
    FirstAccountOnly,
    /// Nobody: accounts come from invitations only.
    InviteOnly,
}

impl SignupPolicy {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "open" => Some(SignupPolicy::Open),
            "first-account-only" | "first_account_only" => Some(SignupPolicy::FirstAccountOnly),
            "invite-only" | "invite_only" => Some(SignupPolicy::InviteOnly),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            SignupPolicy::Open => "open",
            SignupPolicy::FirstAccountOnly => "first-account-only",
            SignupPolicy::InviteOnly => "invite-only",
        }
    }
}

/// Session and account settings, from the settings documents (see
/// [`crate::settings`]).
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Adds `Secure` to the session cookie; turn it on whenever the server
    /// is reached over HTTPS.
    pub secure_cookies: bool,
    /// Who may sign up without an invitation (default invite-only: an
    /// identity server must not let strangers create accounts unless its
    /// operator decided so).
    pub signup: SignupPolicy,
    /// The absolute URL of the web application (`https://app.example.com`).
    /// Links in emails (password reset, invitations) are built from it —
    /// never from a request header. `None`: no such email is sent.
    pub public_url: Option<String>,
    /// Which built-in mailer sends email — see [`mail::MailerKind`].
    pub mailer: mail::MailerKind,
}

impl Default for AuthConfig {
    fn default() -> Self {
        AuthConfig {
            secure_cookies: false,
            signup: SignupPolicy::InviteOnly,
            public_url: None,
            mailer: mail::MailerKind::default(),
        }
    }
}

/// The authenticated caller of one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    User {
        user_id: Uuid,
        org_id: Uuid,
        role: Role,
        session_id: Uuid,
        /// What the `roleScopes` setting maps `role` to, as of this request.
        scopes: ScopeSet,
    },
    ApiKey {
        client_id: Uuid,
        org_id: Uuid,
        /// What this key was minted with.
        scopes: ScopeSet,
    },
    /// An agent acting on its own account (an agent's access token; see
    /// `hekatekey_identity::agent`). An agent acting FOR a user presents a
    /// delegated user token and is a [`Principal::User`].
    Agent {
        agent_id: Uuid,
        org_id: Uuid,
        /// The member accountable for the agent.
        sponsor_user_id: Uuid,
        /// The token's scopes within the agent's ceiling.
        scopes: ScopeSet,
    },
}

impl Principal {
    /// The organization every organization-scoped operation of this request
    /// acts within. There is no header or parameter a caller could set to
    /// name another one.
    pub fn org_id(&self) -> Uuid {
        match self {
            Principal::User { org_id, .. }
            | Principal::ApiKey { org_id, .. }
            | Principal::Agent { org_id, .. } => *org_id,
        }
    }

    /// The signed-in user's role in [`Self::org_id`]; `None` for an API
    /// key.
    pub fn role(&self) -> Option<Role> {
        match self {
            Principal::User { role, .. } => Some(*role),
            Principal::ApiKey { .. } | Principal::Agent { .. } => None,
        }
    }

    /// The scopes this caller holds.
    pub fn scopes(&self) -> &ScopeSet {
        match self {
            Principal::User { scopes, .. }
            | Principal::ApiKey { scopes, .. }
            | Principal::Agent { scopes, .. } => scopes,
        }
    }

    /// Whether this caller holds `scope`.
    pub fn allows(&self, scope: &str) -> bool {
        self.scopes().allows(scope)
    }

    /// A 403 with an RFC 6750 `insufficient_scope` challenge unless this
    /// caller holds `scope`.
    pub fn require_scope(&self, scope: &str) -> Result<(), ApiError> {
        if self.allows(scope) {
            Ok(())
        } else {
            Err(ApiError::insufficient_scope(scope))
        }
    }

    /// Who this caller is, for an audit line.
    ///
    /// `user:<id>` or `key:<id>` — the id, never a name, an email or a secret.
    /// An audit trail has to identify the actor well enough to be followed back
    /// afterwards, and no better than that: a log line is the one place a
    /// credential name and a person's email should not end up adjacent.
    pub fn audit_id(&self) -> String {
        match self {
            Principal::User { user_id, .. } => format!("user:{user_id}"),
            Principal::ApiKey { client_id, .. } => format!("key:{client_id}"),
            Principal::Agent { agent_id, .. } => format!("agent:{agent_id}"),
        }
    }
}

/// A 401 with the standard error envelope and a `Bearer` challenge.
pub(crate) fn unauthorized() -> ApiError {
    ApiError::unauthorized()
}

/// The [`Principal`] a request's headers authenticate, if any.
///
/// `Ok(None)` is "no credential presented" (or a session cookie that is no
/// longer good, which reads the same as none). An API key or access token
/// that does not verify is an error (401): the caller asked to be someone
/// and is not. A cookie-authenticated cross-site write is refused (403).
pub async fn authenticate(
    state: &HekatekeyState,
    parts: &Parts,
) -> Result<Option<Principal>, ApiError> {
    Ok(resolve(state, parts).await?.map(|found| found.principal))
}

/// [`authenticate`], with what else the credential says.
pub(crate) async fn resolve(
    state: &HekatekeyState,
    parts: &Parts,
) -> Result<Option<Resolved>, ApiError> {
    let certificate =
        crate::mtls::presented_certificate(state, &parts.extensions, &parts.headers).await?;
    resolve_principal(
        state,
        &parts.method,
        parts.uri.path(),
        &parts.headers,
        peer(&parts.extensions),
        &certificate,
    )
    .await
}

/// The address the request's connection came from, when it is known.
fn peer(extensions: &axum::http::Extensions) -> Option<SocketAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| *peer)
}

/// `axum::middleware::from_fn_with_state` function running [`authenticate`]
/// and storing the principal in the request's extensions, with the
/// request's TLS client certificate (`crate::mtls::PresentedCertificate`).
/// A request with no credentials passes through without one — routes that
/// need one reject it through their extractor.
pub async fn middleware(
    State(state): State<HekatekeyState>,
    mut request: Request,
    next: Next,
) -> Response {
    // The OAuth protocol pages and UserInfo authenticate their callers
    // themselves (see `crate::oauth::authenticates_itself`).
    if crate::oauth::authenticates_itself(request.uri().path()) {
        return next.run(request).await;
    }
    let path = request.uri().path().to_string();
    let certificate =
        match crate::mtls::presented_certificate(&state, request.extensions(), request.headers())
            .await
        {
            Ok(certificate) => certificate,
            Err(rejection) => return rejection.into_response(),
        };
    request.extensions_mut().insert(certificate.clone());
    let mut verified_client = None;
    match resolve_principal(
        &state,
        request.method(),
        &path,
        request.headers(),
        peer(request.extensions()),
        &certificate,
    )
    .await
    {
        Ok(Some(resolved)) => {
            request.extensions_mut().insert(resolved.principal);
            if let Some(delegated) = resolved.delegated {
                request.extensions_mut().insert(delegated);
            }
            if let Some(claims) = resolved.claims {
                verified_client = Some(crate::cors::VerifiedClient {
                    realm: resolved.realm,
                    client_id: claims.client_id.clone(),
                });
                request
                    .extensions_mut()
                    .insert(VerifiedToken(Arc::new(claims)));
            }
        }
        Ok(None) => {}
        Err(rejection) => {
            let kind = if rejection.status() == StatusCode::UNAUTHORIZED {
                "invalid_token"
            } else {
                "unauthorized"
            };
            state.metrics.record_auth_failure(kind);
            return rejection.into_response();
        }
    }
    let mut response = next.run(request).await;
    if let Some(client) = verified_client {
        response.extensions_mut().insert(client);
    }
    response
}

/// Set on a request authenticated by a user's access token that was issued
/// to an OAuth client (the authorization-code or JWT-bearer grant) rather
/// than to the user's own session, or exchanged for less than the session may
/// do: the client's id. Application routes
/// accept such a principal (its scopes are what the token and the role both
/// allow); [`CurrentUser`] — this server's own account and administration
/// routes — does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedToken(pub String);

/// Set on a request authenticated by an access token (a JWT): its claims,
/// verified and checked for revocation like the [`Principal`] it yields.
/// What a route needs beyond the principal — the client the token was
/// issued to, the agent and the actor chain it acts through (`act`), its
/// `jti` — for authorization or an audit line. As an extractor it refuses
/// (401) a request authenticated any other way: a session cookie or an
/// API key presented directly.
#[derive(Debug, Clone)]
pub struct VerifiedToken(pub Arc<AccessTokenClaims>);

impl<S: Send + Sync> FromRequestParts<S> for VerifiedToken {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<VerifiedToken>()
            .cloned()
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "an access token is required: present it as a Bearer token",
                )
            })
    }
}

/// What [`resolve_principal`] found.
pub(crate) struct Resolved {
    pub(crate) principal: Principal,
    delegated: Option<DelegatedToken>,
    /// The verified claims, when the credential was an access token.
    claims: Option<AccessTokenClaims>,
    /// The Keycloak realm that issued it.
    realm: Option<crate::keycloak::Realm>,
}

impl Resolved {
    /// Whether an agent acts through the credential, for itself or in the
    /// name of a person, or was given it to act.
    pub(crate) fn is_agents(&self) -> bool {
        matches!(self.principal, Principal::Agent { .. })
            || self.claims.as_ref().is_some_and(|claims| {
                claims.act.is_some() || claims.agent_id.is_some() || claims.may_act.is_some()
            })
    }

    /// Whether the credential is a user token delegated to an OAuth client.
    pub(crate) fn is_delegated(&self) -> bool {
        self.delegated.is_some()
    }

    fn from_token(
        resolved: token_routes::ResolvedToken,
        realm: Option<crate::keycloak::Realm>,
    ) -> Self {
        let delegated = token_routes::delegated_client(&resolved);
        Resolved {
            principal: resolved.principal,
            delegated: delegated.map(DelegatedToken),
            claims: Some(resolved.claims),
            realm,
        }
    }

    fn plain(principal: Principal) -> Self {
        Resolved {
            principal,
            delegated: None,
            claims: None,
            realm: None,
        }
    }
}

async fn resolve_principal(
    auth: &HekatekeyState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    certificate: &crate::mtls::PresentedCertificate,
) -> Result<Option<Resolved>, ApiError> {
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "multiple Authorization headers are not allowed",
        ));
    }
    let realm = match dpop_token(headers).or_else(|| bearer_token(headers)) {
        Some(token) => crate::keycloak::oidc::issuing_realm(auth, path, token).await?,
        None => None,
    };
    if let Some(token) = dpop_token(headers) {
        if !hekatekey_identity::token::looks_like_jwt(token) {
            return Err(ApiError::dpop_challenge(
                "invalid_token",
                "the credential is invalid, expired or revoked",
            ));
        }
        let proof = Some((method.as_str(), path, headers));
        return match realm.clone() {
            Some(realm) => {
                token_routes::client_from_realm_token(auth, realm, token, proof, certificate).await
            }
            None => {
                token_routes::principal_from_presented_token(auth, token, proof, certificate).await
            }
        }
        .map(|resolved| Some(Resolved::from_token(resolved, realm)));
    }
    if let Some(token) = bearer_token(headers) {
        // Registration access tokens (RFC 7592), initial access tokens
        // (RFC 7591), and Keycloak UMA 2.0 Bearer `uma-ticket` requests to the
        // realm token endpoint are checked by their own routes; they
        // authenticate no principal here (realm tokens without an audience
        // mapper omit `aud`).
        if token.starts_with("wsr_")
            || token.starts_with("wsi_")
            || (path == "/oauth/token" && crate::keycloak::current().is_some())
        {
            return Ok(None);
        }
        if hekatekey_identity::token::looks_like_jwt(token) {
            return match realm.clone() {
                Some(realm) => {
                    token_routes::client_from_realm_token(auth, realm, token, None, certificate)
                        .await
                }
                None => {
                    token_routes::principal_from_presented_token(auth, token, None, certificate)
                        .await
                }
            }
            .map(|resolved| Some(Resolved::from_token(resolved, realm)));
        }
        let Some((org_id, client_id, secret)) = parse_api_key(token) else {
            return Err(ApiError::invalid_token());
        };
        let client = match peer {
            Some(peer) => Some(login_hardening::ClientContext::at(auth, peer, headers).await?),
            None => None,
        };
        let Some(scopes) = verify_api_key(auth, org_id, client_id, secret, client.as_ref()).await?
        else {
            return Err(ApiError::invalid_token());
        };
        // admin: a suspended organization's API keys stop working too.
        if admin_routes::access_blocked(auth, None, org_id).await? {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "this organization is suspended".to_string(),
            ));
        }
        return Ok(Some(Resolved::plain(Principal::ApiKey {
            client_id,
            org_id,
            scopes,
        })));
    }

    let Some(session_id) = cookie_session_id(headers) else {
        return Ok(None);
    };
    let Ok(session) = auth.sessions.get_session(session_id).await else {
        return Ok(None);
    };
    let now = Utc::now();
    let settings = auth.org_settings(session.org_id).await?;
    let rule = settings.tokens.sessions.rule();
    if !is_session_active(&session, &rule, now) {
        return Ok(None);
    }
    let Ok(membership) = auth
        .orgs
        .get_membership(session.org_id, session.user_id)
        .await
    else {
        return Ok(None);
    };
    if membership.status != MemberStatus::Active {
        return Ok(None);
    }
    // admin: account disabled, membership suspended or organization
    // suspended, or the session too old (see admin_routes::session_blocked).
    if admin_routes::session_blocked(auth, &session).await? {
        return Ok(None);
    }
    if !is_safe_method(method) && !is_same_origin(headers) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "cross-site request refused".to_string(),
        ));
    }
    session_used(auth, session_id, &session.life(), &rule, now).await;
    let role = if membership.role.can_manage()
        && federated::is_impersonated_session(auth, session_id).await?
    {
        Role::Member
    } else {
        membership.role
    };
    let scopes = settings.scopes_for_role(role);
    Ok(Some(Resolved::plain(Principal::User {
        user_id: session.user_id,
        org_id: session.org_id,
        role,
        session_id,
        scopes,
    })))
}

/// Store that a live session was used, when it is due ([`needs_touch`]):
/// its idle limit, now its organization's, starts over.
pub(crate) async fn session_used(
    auth: &HekatekeyState,
    session_id: Uuid,
    session: &SessionLife,
    rule: &SessionRule,
    now: DateTime<Utc>,
) {
    let idle = session.limits(rule).and_then(|limits| limits.idle);
    if needs_touch(
        session,
        now,
        Duration::minutes(TOUCH_INTERVAL_MINUTES),
        idle,
    ) {
        if let Err(e) = auth.sessions.touch_session(session_id, idle).await {
            tracing::warn!(error = %e, "could not touch session");
        }
    }
}

/// Those of the open `sessions` that their organizations' limits, which may
/// have changed since, still allow.
pub(crate) async fn active_sessions(
    auth: &HekatekeyState,
    sessions: Vec<Session>,
) -> Result<Vec<Session>, ApiError> {
    let now = Utc::now();
    let mut active = Vec::with_capacity(sessions.len());
    for session in sessions {
        let settings = auth.org_settings(session.org_id).await?;
        if is_session_active(&session, &settings.tokens.sessions.rule(), now) {
            active.push(session);
        }
    }
    Ok(active)
}

/// A hash to verify against when the key names no active client, so an
/// unknown or revoked key costs the same Argon2 work as a wrong secret.
static UNKNOWN_KEY_HASH: LazyLock<String> =
    LazyLock::new(|| hash_client_secret("hekatekey unknown api key").unwrap_or_default());

/// Whether `secret` is the current secret of the active client `client_id`
/// of `org_id`, and on success what the key is allowed to do. The stored
/// hash is Argon2id — memory-hard and deliberately slow, tens of
/// milliseconds and ~19 MiB per check — and this runs on every API-key
/// request, so the verification happens on the blocking pool: on the async
/// executor it would stall every other request sharing that worker thread.
///
/// `None` is every failure — unknown client, revoked client, wrong secret —
/// deliberately indistinguishable, per [`ClientStore::verify_client_secret`].
/// The scope lookup happens only after a secret verifies, so it adds no query
/// to the rejection path and nothing to time.
///
/// A key that verified a short while ago is not hashed again (see
/// `crate::clients::secret_cache`). Any other counts against the address in
/// `from` first (`oauthRateLimit`), since anyone may present one, to any
/// route; `None` when the caller counted the request itself, or nobody knows
/// the address.
async fn verify_api_key(
    auth: &HekatekeyState,
    org_id: Uuid,
    client_id: Uuid,
    secret: &str,
    from: Option<&login_hardening::ClientContext>,
) -> Result<Option<ScopeSet>, ApiError> {
    let stored = match auth.clients.get_client_secret_hash(org_id, client_id).await {
        Ok(hash) => Some(hash),
        Err(e) if e.status_code() == 404 => None,
        Err(e) => return Err(crate::internal_error("api key verification", e)),
    };
    let cache = &auth.oauth.verified_secrets;
    let name = format!("{API_KEY_PREFIX}_{client_id}");
    let known = stored
        .as_deref()
        .is_some_and(|hash| cache.contains(&name, hash, secret));
    if !known {
        if let Some(client) = from {
            let settings = auth.global_settings().await?;
            let policy = if settings.oauth_rate_limit.max_requests
                < settings.hardening.rate_limit.max_requests
            {
                settings.oauth_rate_limit
            } else {
                settings.hardening.rate_limit
            };
            let bucket = login_hardening::rate_limit_bucket(client.ip);
            login_hardening::count_request(auth, "api-key", &bucket, client, policy)
                .await
                .map_err(|over| {
                    let message = match over.status {
                        StatusCode::SERVICE_UNAVAILABLE => "temporarily unavailable; try again",
                        _ => over.message,
                    };
                    ApiError::new(over.status, message).with_headers(over.headers)
                })?;
        }
        let verified = argon2_pool::verify_client_secret_or_dummy(
            stored.clone(),
            secret.to_string(),
            &UNKNOWN_KEY_HASH,
        )
        .await
        .map_err(|e| {
            if argon2_pool::is_overloaded(&e) {
                let mut headers = HeaderMap::new();
                headers.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily unavailable; try again",
                )
                .with_headers(headers)
            } else {
                crate::internal_error("api key verification", e)
            }
        })?;
        let Some(hash) = stored.filter(|_| verified) else {
            return Ok(None);
        };
        cache.insert(&name, &hash, secret);
    }
    match auth.clients.get_client(org_id, client_id).await {
        Ok(client) => Ok(Some(client.scopes)),
        // The secret verified a moment ago, so a miss here means the key was
        // revoked in between. Treat it as a failed authentication rather than
        // as an error: the caller is no longer authorized either way.
        Err(e) if e.status_code() == 404 => Ok(None),
        Err(e) => Err(crate::internal_error("api key scope lookup", e)),
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Principal {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Principal>()
            .cloned()
            .ok_or_else(unauthorized)
    }
}

/// A signed-in user (not an API key) — what account and organization
/// management routes require.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurrentUser {
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub role: Role,
    pub session_id: Uuid,
}

impl<S: Send + Sync> FromRequestParts<S> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if parts.extensions.get::<DelegatedToken>().is_some() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "this operation requires the user's own session, not a token issued to an application \
                 or for part of what they may do"
                    .to_string(),
            ));
        }
        match parts.extensions.get::<Principal>() {
            Some(Principal::User {
                user_id,
                org_id,
                role,
                session_id,
                ..
            }) => Ok(CurrentUser {
                user_id: *user_id,
                org_id: *org_id,
                role: *role,
                session_id: *session_id,
            }),
            Some(Principal::ApiKey { .. }) => Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "this operation requires a signed-in user, not an API key".to_string(),
            )),
            Some(Principal::Agent { .. }) => Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "this operation requires a signed-in user, not an agent".to_string(),
            )),
            None => Err(unauthorized()),
        }
    }
}

fn is_safe_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Whether a request looks same-origin by the headers browsers set on
/// their own (a non-browser client that sets neither passes).
pub(crate) fn is_same_origin(headers: &HeaderMap) -> bool {
    // Fetch metadata is set by the browser itself and cannot be forged by a
    // page, so when present it decides alone. That also keeps the check
    // right behind a development proxy that rewrites `Host` (the page's
    // `Origin` then names the proxy, not this server).
    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
    {
        return matches!(site, "same-origin" | "none");
    }
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return true;
    };
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    origin
        .split_once("://")
        .map(|(_, authority)| authority.trim_end_matches('/'))
        .is_some_and(|authority| authority.eq_ignore_ascii_case(host))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    scheme_token(headers, "bearer")
}

/// The token of an `Authorization: DPoP <token>` header (RFC 9449 §7.1).
fn dpop_token(headers: &HeaderMap) -> Option<&str> {
    scheme_token(headers, "dpop")
}

fn scheme_token<'a>(headers: &'a HeaderMap, wanted: &str) -> Option<&'a str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case(wanted)
        .then(|| token.trim())
        .filter(|token| !token.is_empty())
}

/// The value of cookie `name` in the request's `Cookie` headers.
pub(crate) fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
}

/// The id of the session whose token the session cookie carries.
pub(crate) fn cookie_session_id(headers: &HeaderMap) -> Option<Uuid> {
    cookie_value(headers, SESSION_COOKIE)
        .and_then(SessionToken::parse)
        .map(|token| token.session_id())
}

/// The `Max-Age` of a cookie kept for `lasting`; none for one that goes with
/// the browser window.
pub(crate) fn max_age(lasting: Option<Duration>) -> String {
    lasting.map_or_else(String::new, |lasting| {
        format!("; Max-Age={}", lasting.num_seconds().max(0))
    })
}

/// `Set-Cookie` establishing the session, kept for `lasting` (see
/// `SessionLifetimes::cookie`).
pub(crate) fn session_cookie(
    config: &AuthConfig,
    token: &SessionToken,
    lasting: Option<Duration>,
) -> HeaderValue {
    let max_age = max_age(lasting);
    let secure = if config.secure_cookies {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={}; Path=/; HttpOnly; SameSite=Lax{max_age}{secure}",
        token.encode().as_str()
    ))
    .expect("cookie is ASCII")
}

/// `Set-Cookie` removing the session.
pub(crate) fn clear_session_cookie(config: &AuthConfig) -> HeaderValue {
    let secure = if config.secure_cookies {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"
    ))
    .expect("cookie is ASCII")
}

/// The full API key string for a client and its plaintext secret.
pub(crate) fn format_api_key(org_id: Uuid, client_id: Uuid, secret: &str) -> String {
    format!(
        "{API_KEY_PREFIX}_{}_{}_{secret}",
        org_id.simple(),
        client_id.simple()
    )
}

/// `(org_id, client_id, secret)` from an API key, or `None` when it is not
/// one.
pub(crate) fn parse_api_key(raw: &str) -> Option<(Uuid, Uuid, &str)> {
    let rest = raw.strip_prefix(API_KEY_PREFIX)?.strip_prefix('_')?;
    let mut parts = rest.splitn(3, '_');
    let org_id = Uuid::parse_str(parts.next()?).ok()?;
    let client_id = Uuid::parse_str(parts.next()?).ok()?;
    let secret = parts.next().filter(|secret| !secret.is_empty())?;
    Some((org_id, client_id, secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn api_keys_round_trip_and_reject_anything_else() {
        let org = Uuid::new_v4();
        let client = Uuid::new_v4();
        let key = format_api_key(org, client, "abc123");
        assert!(key.starts_with("wsk_"));
        assert_eq!(parse_api_key(&key), Some((org, client, "abc123")));
        assert_eq!(parse_api_key("wsk_nope"), None);
        assert_eq!(
            parse_api_key(&format!("wsk_{}_{}_", org.simple(), client.simple())),
            None
        );
        assert_eq!(parse_api_key(&key.replacen("wsk", "other", 1)), None);
    }

    #[test]
    fn cookies_and_bearer_tokens_are_read_from_their_headers() {
        let map = headers(&[
            ("cookie", "theme=dark; hekatekey_session=abc"),
            ("authorization", "Bearer  wsk_x "),
        ]);
        assert_eq!(cookie_value(&map, SESSION_COOKIE), Some("abc"));
        assert_eq!(cookie_value(&map, "missing"), None);
        assert_eq!(bearer_token(&map), Some("wsk_x"));
        assert_eq!(
            bearer_token(&headers(&[("authorization", "Basic x")])),
            None
        );
    }

    #[test]
    fn same_origin_uses_origin_and_fetch_metadata() {
        assert!(is_same_origin(&headers(&[])));
        assert!(is_same_origin(&headers(&[
            ("host", "localhost:8080"),
            ("origin", "http://localhost:8080"),
        ])));
        assert!(!is_same_origin(&headers(&[
            ("host", "localhost:8080"),
            ("origin", "https://evil.example"),
        ])));
        assert!(!is_same_origin(&headers(&[(
            "sec-fetch-site",
            "cross-site"
        )])));
        assert!(is_same_origin(&headers(&[(
            "sec-fetch-site",
            "same-origin"
        )])));
        // Behind a proxy that rewrites Host, fetch metadata still decides.
        assert!(is_same_origin(&headers(&[
            ("sec-fetch-site", "same-origin"),
            ("host", "localhost:8080"),
            ("origin", "http://localhost:3200"),
        ])));
        assert!(!is_same_origin(&headers(&[
            ("sec-fetch-site", "cross-site"),
            ("host", "localhost:8080"),
            ("origin", "http://localhost:8080"),
        ])));
    }

    fn api_key(scopes: ScopeSet) -> Principal {
        Principal::ApiKey {
            client_id: Uuid::nil(),
            org_id: Uuid::nil(),
            scopes,
        }
    }

    #[test]
    fn a_principal_exposes_its_organization_role_and_scopes() {
        let org = Uuid::now_v7();
        let viewer = Principal::User {
            user_id: Uuid::nil(),
            org_id: org,
            role: Role::Viewer,
            session_id: Uuid::nil(),
            scopes: ScopeSet::parse(&["reports:read"]).unwrap(),
        };
        assert_eq!(viewer.org_id(), org);
        assert_eq!(viewer.role(), Some(Role::Viewer));
        assert!(viewer.allows("reports:read"));
        assert!(!viewer.allows("reports:write"));
        assert!(viewer.require_scope("reports:read").is_ok());
        let refused = viewer.require_scope("reports:write").unwrap_err();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            refused.challenge().as_deref(),
            Some(r#"Bearer realm="hekatekey", error="insufficient_scope", scope="reports:write""#)
        );

        let key = api_key(ScopeSet::parse(&["a", "b"]).unwrap());
        assert_eq!(key.role(), None);
        assert_eq!(key.scopes().len(), 2);
    }

    /// The audit id names the actor and nothing else.
    ///
    /// Tested rather than trusted because it goes into a log line: an audit trail
    /// has to identify the actor well enough to follow back, and a log is the one
    /// place a credential name and a person's email must not end up adjacent.
    #[test]
    fn an_audit_id_carries_an_id_and_no_identity() {
        let user = Principal::User {
            user_id: Uuid::from_u128(0xabc),
            org_id: Uuid::nil(),
            role: Role::Admin,
            session_id: Uuid::from_u128(0xdef),
            scopes: ScopeSet::empty(),
        };
        let line = user.audit_id();
        assert!(line.starts_with("user:"));
        assert!(line.contains(&Uuid::from_u128(0xabc).to_string()));
        // Not the session: a session id is a live credential, and an audit line
        // outlives the session it describes.
        assert!(!line.contains(&Uuid::from_u128(0xdef).to_string()));

        let key = api_key(ScopeSet::empty());
        assert!(key.audit_id().starts_with("key:"));
        // The two kinds are distinguishable, so a reader knows whether a person
        // or an automation did it.
        assert_ne!(
            user.audit_id().split(':').next(),
            key.audit_id().split(':').next()
        );
    }

    // req: oauth-2.1-7.1.1.2-b, oauth-2.1-7.1.3.4-a, oauth-2.1-7.1.3.4-b
    #[test]
    fn session_cookies_are_http_only_and_optionally_secure() {
        let mut config = AuthConfig::default();
        let cookie = session_cookie(&config, &SessionToken::generate(), None);
        let text = cookie.to_str().unwrap();
        assert!(text.contains("HttpOnly") && text.contains("SameSite=Lax"));
        assert!(!text.contains("Secure"));
        config.secure_cookies = true;
        assert!(clear_session_cookie(&config)
            .to_str()
            .unwrap()
            .contains("Max-Age=0; Secure"));
    }

    #[test]
    fn signup_policy_parses_its_names() {
        assert_eq!(
            SignupPolicy::parse("Invite-Only"),
            Some(SignupPolicy::InviteOnly)
        );
        assert_eq!(
            SignupPolicy::parse("first-account-only"),
            Some(SignupPolicy::FirstAccountOnly)
        );
        assert_eq!(SignupPolicy::parse("sometimes"), None);
    }
}
