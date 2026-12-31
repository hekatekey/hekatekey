//! Dynamic client registration (RFC 7591, OpenID Connect Dynamic Client
//! Registration 1.0) and management (RFC 7592).
//!
//! # `POST /oauth/register`
//!
//! A JSON body of client metadata. Which organization the client joins —
//! and whether registration is allowed at all — comes from the settings
//! (`clients.registration`, and each organization's `registrationPolicy`):
//!
//! - with `Authorization: Bearer wsi_...` (an initial access token an
//!   owner or admin minted, `POST /admin/organizations/{id}/initial-access-tokens`):
//!   that token's organization, unless its policy is `disabled`;
//! - without one: the `openRegistrationOrganization`, only when its policy
//!   is `open`. Otherwise 401 with a `Bearer` challenge (RFC 6750).
//!
//! Requests are rate limited per client address
//! (`clients.registration.rateLimit`). A `software_statement` from a
//! trusted issuer (`softwareStatementIssuers`) takes precedence over the
//! JSON members; one from anyone else is `unapproved_software_statement`.
//! Metadata is validated (`hekatekey_identity::oauth_client::validate_metadata`),
//! a `sector_identifier_uri` is fetched (SSRF-safe) and must list every
//! redirect URI. The 201 response echoes every registered value,
//! defaults included, plus `client_id`, `client_id_issued_at`, the
//! `client_secret` and `client_secret_expires_at` (0: never) when a secret
//! is issued, `registration_access_token` and `registration_client_uri`.
//!
//! # `GET|PUT|DELETE /oauth/register/{client_id}`
//!
//! Authenticated with the registration access token (`Bearer wsr_...`,
//! RFC 6750). An unknown token is 401 `invalid_token` (never 404: OpenID
//! Connect Registration §4.4); a token of another client is 403.
//!
//! - GET returns the current information, including the current client
//!   secret (dynamically registered clients keep their secret sealed at
//!   rest for exactly this, so the server must be unsealed) and the
//!   registration access token used. Nothing changes on a read.
//! - PUT replaces the metadata (omitted fields are deleted and take their
//!   defaults); the body must repeat `client_id`, may repeat the current
//!   `client_secret` (and nothing else secret), and must not contain
//!   `registration_access_token`, `registration_client_uri`,
//!   `client_secret_expires_at` or `client_id_issued_at`.
//! - DELETE removes the client, its secret and its registration access
//!   token (204); its client-credentials tokens stop working at once.
//! - Other methods are 405.
//!
//! Every registration response is `Cache-Control: no-store` and carries
//! `Access-Control-Allow-Origin: *` (the endpoint takes bearer tokens,
//! never cookies, so any origin may call it); `OPTIONS` answers CORS
//! preflights.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization_services::NEEDS_CONFIDENTIAL;
use hekatekey_identity::oauth_client::{
    check_sector_identifier, generate_client_id, generate_client_secret,
    generate_registration_access_token, sector_identifier_uris, validate_metadata, ClientMetadata,
    ClientSource, NewOAuthClient, OAuthClient, RegistrationError, TokenEndpointAuthMethod,
};
use hekatekey_identity::rate_limit::check_rate_limit;
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_identity::software_statement::{apply_statement, verify_statement_with_pqc};
use serde::Serialize;
use serde_json::{Map, Value};
use utoipa::ToSchema;
use uuid::Uuid;

use super::authenticator::secret_label;
use super::fetch::{get_json, FetchLimits, Fetcher};
use super::self_registration_policy;
use super::settings::RegistrationPolicy;
use crate::auth::login_hardening::{rate_limit_bucket, record, ClientContext};
use crate::auth::token_routes::token_config;
use crate::settings::EffectiveSettings;
use crate::state::HekatekeyState;

/// An RFC 7591 §3.2.2 error.
#[derive(Serialize, ToSchema)]
pub struct RegistrationErrorBody {
    /// `invalid_redirect_uri`, `invalid_client_metadata`,
    /// `invalid_software_statement`, `unapproved_software_statement`, or
    /// an RFC 6750 code (`invalid_token`).
    pub error: String,
    pub error_description: String,
}

/// A client information response (RFC 7591 §3.2.1, RFC 7592 §3): every
/// registered metadata value, plus these.
#[derive(Serialize, ToSchema)]
pub struct ClientInformation {
    pub client_id: String,
    /// Seconds since the epoch.
    pub client_id_issued_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Present when a secret was issued; 0 when it never expires.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_access_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_client_uri: Option<String>,
    /// The registered metadata, as top-level members.
    #[serde(flatten)]
    #[schema(value_type = Object)]
    pub metadata: Map<String, Value>,
}

/// Build a client information response.
pub(crate) fn client_information(
    client: &OAuthClient,
    secret: Option<&str>,
    registration_access_token: Option<&str>,
    issuer: &str,
) -> ClientInformation {
    ClientInformation {
        client_id: client.client_id.clone(),
        client_id_issued_at: client.created_at.timestamp(),
        client_secret: secret.map(str::to_string),
        client_secret_expires_at: client
            .has_secret
            .then(|| client.secret_expires_at.map_or(0, |at| at.timestamp())),
        registration_access_token: registration_access_token.map(str::to_string),
        registration_client_uri: registration_access_token.map(|_| {
            let path = format!("/oauth/register/{}", client.client_id);
            format!("{issuer}{}", crate::keycloak::public_path(&path))
        }),
        metadata: client.metadata.to_public_json(),
    }
}

// ── responses ────────────────────────────────────────────────────────────

/// An error response, boxed (a `Response` is too large to return by value
/// in every `Result`).
pub struct Reply(Box<Response>);

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        *self.0
    }
}

impl From<Response> for Reply {
    fn from(response: Response) -> Self {
        Reply(Box::new(response))
    }
}

impl From<crate::ApiError> for Reply {
    fn from(e: crate::ApiError) -> Self {
        Reply(Box::new(e.into_response()))
    }
}

fn with_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response
}

fn error(status: StatusCode, code: &str, description: impl Into<String>) -> Reply {
    Reply::from(with_headers(
        (
            status,
            Json(RegistrationErrorBody {
                error: code.to_string(),
                error_description: description.into(),
            }),
        )
            .into_response(),
    ))
}

pub(crate) fn registration_error(e: RegistrationError) -> Reply {
    error(StatusCode::BAD_REQUEST, e.code.as_str(), e.description)
}

fn metadata_error(description: impl Into<String>) -> Reply {
    registration_error(RegistrationError::metadata(description))
}

/// 401 with an RFC 6750 challenge: `invalid_token` when a token was
/// presented, a bare challenge when none was.
fn bearer_error(presented: bool, description: &str) -> Reply {
    let mut response = error(
        StatusCode::UNAUTHORIZED,
        if presented {
            "invalid_token"
        } else {
            "invalid_request"
        },
        description,
    );
    let challenge = if presented {
        format!(
            "Bearer realm=\"{}\", error=\"invalid_token\", error_description=\"{description}\"",
            crate::REALM
        )
    } else {
        format!("Bearer realm=\"{}\"", crate::REALM)
    };
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        response
            .0
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    response
}

fn server_error(context: &str, e: impl std::fmt::Display) -> Reply {
    tracing::error!(error = %e, "{context}");
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        format!("internal error: {context}"),
    )
}

fn sealed() -> Reply {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "this server is sealed; client secrets cannot be issued or read until it is unsealed",
    )
}

fn bearer(headers: &HeaderMap) -> Result<Option<&str>, Reply> {
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "multiple Authorization headers are not allowed",
        ));
    }
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Ok(None);
    };
    let Some((scheme, token)) = value.split_once(' ') else {
        return Ok(None);
    };
    Ok(scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|t| !t.is_empty()))
}

fn json_body(headers: &HeaderMap, body: &Bytes) -> Result<Map<String, Value>, Reply> {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("application/json"))
        });
    if !json {
        return Err(metadata_error("the body must be application/json"));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(metadata_error("the body must be a JSON object")),
    }
}

// ── shared steps ─────────────────────────────────────────────────────────

/// Validate a metadata body under `settings` and `policy`: software statement,
/// metadata rules, sector identifier.
pub(crate) async fn prepare_metadata(
    state: &HekatekeyState,
    settings: &EffectiveSettings,
    policy: &hekatekey_identity::oauth_client::RegistrationPolicy,
    body: &Map<String, Value>,
) -> Result<ClientMetadata, Reply> {
    let merged = match body.get("software_statement") {
        Some(Value::String(raw)) => {
            let leeway = settings.tokens.clock_leeway.num_seconds();
            let claims = verify_statement_with_pqc(
                raw,
                &settings.clients.software_statement_issuers,
                Utc::now(),
                leeway,
                settings.tokens.pqc_only,
            )
            .map_err(registration_error)?;
            apply_statement(body, raw, &claims)
        }
        Some(_) => {
            return Err(registration_error(RegistrationError::software_statement(
                "software_statement must be a JWT string",
            )))
        }
        None if settings.clients.require_software_statement => {
            return Err(registration_error(
                RegistrationError::unapproved_software_statement(
                    "a software statement from a trusted issuer is required",
                ),
            ))
        }
        None => body.clone(),
    };
    let metadata = ClientMetadata::from_json(&Value::Object(merged)).map_err(registration_error)?;
    let metadata = validate_metadata(metadata, policy).map_err(registration_error)?;
    check_outbound_urls(state.oauth.fetcher.as_ref(), &metadata).map_err(registration_error)?;
    let timeout = settings.clients.metadata_document_timeout;
    confirm_sector(state.oauth.fetcher.as_ref(), &metadata, timeout)
        .await
        .map_err(registration_error)?;
    Ok(metadata)
}

/// Reject client-supplied server-fetched URLs targeting special-use, private,
/// loopback, or cloud-metadata destinations at registration / update time.
fn check_outbound_urls(
    fetcher: &dyn Fetcher,
    metadata: &ClientMetadata,
) -> Result<(), RegistrationError> {
    let fields: [(&str, Option<&str>); 4] = [
        ("jwks_uri", metadata.jwks_uri.as_deref()),
        (
            "sector_identifier_uri",
            metadata.sector_identifier_uri.as_deref(),
        ),
        (
            "backchannel_client_notification_endpoint",
            metadata.backchannel_client_notification_endpoint.as_deref(),
        ),
        (
            "backchannel_logout_uri",
            metadata.backchannel_logout_uri.as_deref(),
        ),
    ];
    for (field, uri) in fields {
        if let Some(uri) = uri {
            fetcher
                .check_registration_url(uri)
                .map_err(|e| RegistrationError::metadata(format!("{field}: {e}")))?;
        }
    }
    if let Some(request_uris) = &metadata.request_uris {
        for uri in request_uris {
            fetcher
                .check_registration_url(uri)
                .map_err(|e| RegistrationError::metadata(format!("request_uris: {e}")))?;
        }
    }
    Ok(())
}

/// Refuse to make a client with authorization services one that is public or
/// has no service account, before anything of it is changed. The storage
/// refuses it too: see [`update_failed`].
pub(crate) async fn check_resource_server(
    state: &HekatekeyState,
    client_id: &str,
    metadata: &ClientMetadata,
) -> Result<(), Reply> {
    let Some(store) = state.storage.authorization_services.as_deref() else {
        return Ok(());
    };
    if metadata.can_be_resource_server() {
        return Ok(());
    }
    match store.settings(client_id).await {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(metadata_error(NEEDS_CONFIDENTIAL)),
        Err(e) => Err(server_error("reading a resource server", e)),
    }
}

/// Why the storage did not keep new metadata.
pub(crate) fn update_failed(e: hekatekey_core::Error) -> Reply {
    match e {
        hekatekey_core::Error::Validation { .. } => metadata_error(NEEDS_CONFIDENTIAL),
        e => server_error("updating a client", e),
    }
}

/// Fetch the client's `sector_identifier_uri`, if it has one: it must list
/// every redirect URI (OpenID Connect Registration §5). Clients of a sector
/// see the same `sub`, so the sector says who they are.
pub(super) async fn confirm_sector(
    fetcher: &dyn Fetcher,
    metadata: &ClientMetadata,
    timeout: std::time::Duration,
) -> Result<(), RegistrationError> {
    let Some(uri) = &metadata.sector_identifier_uri else {
        return Ok(());
    };
    let limits = FetchLimits {
        max_bytes: 64 * 1024,
        timeout,
    };
    let (document, _) = get_json(fetcher, uri, limits)
        .await
        .map_err(|e| RegistrationError::metadata(format!("sector_identifier_uri: {e}")))?;
    check_sector_identifier(&sector_identifier_uris(metadata), &document)
}

/// A freshly issued client secret.
pub(crate) struct NewSecret {
    pub plaintext: String,
    pub hash: String,
    pub sealed: Option<SealedPrivateKey>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Issue a secret for `client_id`; `keep_sealed`: also seal it (needed for
/// `client_secret_jwt`, and for dynamic clients whose secret RFC 7592
/// reads return).
pub(crate) async fn issue_secret(
    state: &HekatekeyState,
    client_id: &str,
    keep_sealed: bool,
    ttl: Option<Duration>,
) -> Result<NewSecret, Reply> {
    issue_given_secret(state, client_id, keep_sealed, ttl, generate_client_secret()).await
}

/// [`issue_secret`] with a secret the administrator chose (the Keycloak
/// Admin API lets a client's `secret` be set).
pub(crate) async fn issue_given_secret(
    state: &HekatekeyState,
    client_id: &str,
    keep_sealed: bool,
    ttl: Option<Duration>,
    plaintext: String,
) -> Result<NewSecret, Reply> {
    let sealed = if keep_sealed {
        if state.is_sealed() {
            return Err(sealed());
        }
        Some(
            state
                .tokens
                .seal_secret(&secret_label(client_id), plaintext.as_bytes())
                .map_err(|e| server_error("sealing a client secret", e))?,
        )
    } else {
        None
    };
    let hash = crate::auth::argon2_pool::hash_client_secret(plaintext.clone())
        .await
        .map_err(|e| server_error("hashing a client secret", e))?;
    Ok(NewSecret {
        plaintext,
        hash,
        sealed,
        expires_at: ttl.map(|ttl| Utc::now() + ttl),
    })
}

/// The current plaintext secret of a client that keeps it sealed.
pub(crate) async fn current_secret(
    state: &HekatekeyState,
    client: &OAuthClient,
) -> Result<Option<String>, Reply> {
    if !client.has_secret {
        return Ok(None);
    }
    let Some(sealed_secret) = state
        .oauth
        .store
        .sealed_secret(&client.client_id)
        .await
        .map_err(|e| server_error("reading a client secret", e))?
    else {
        return Ok(None);
    };
    if state.is_sealed() {
        return Err(sealed());
    }
    let bytes = state
        .tokens
        .open_secret(&secret_label(&client.client_id), &sealed_secret)
        .map_err(|e| server_error("opening a client secret", e))?;
    Ok(String::from_utf8(bytes.to_vec()).ok())
}

fn needs_sealed_copy(source: &ClientSource, metadata: &ClientMetadata) -> bool {
    *source == ClientSource::Dynamic
        || metadata.auth_method() == TokenEndpointAuthMethod::ClientSecretJwt
}

/// Apply a change of authentication method to a client's secret: issue
/// one when it now needs one, drop it when it no longer does. Returns the
/// new plaintext, if one was issued.
pub(crate) async fn reconcile_secret(
    state: &HekatekeyState,
    client: &OAuthClient,
    metadata: &ClientMetadata,
    ttl: Option<Duration>,
) -> Result<Option<String>, Reply> {
    let wants = metadata.auth_method().uses_secret();
    if wants && !client.has_secret {
        let secret = issue_secret(
            state,
            &client.client_id,
            needs_sealed_copy(&client.source, metadata),
            ttl,
        )
        .await?;
        state
            .oauth
            .store
            .set_secret(
                &client.client_id,
                Some((&secret.hash, secret.sealed.as_ref())),
                secret.expires_at,
            )
            .await
            .map_err(|e| server_error("storing a client secret", e))?;
        state.oauth.verified_secrets.remove(&client.client_id);
        return Ok(Some(secret.plaintext));
    }
    if !wants && client.has_secret {
        state
            .oauth
            .store
            .set_secret(&client.client_id, None, None)
            .await
            .map_err(|e| server_error("removing a client secret", e))?;
        state.oauth.verified_secrets.remove(&client.client_id);
    }
    if wants
        && metadata.auth_method() == TokenEndpointAuthMethod::ClientSecretJwt
        && state
            .oauth
            .store
            .sealed_secret(&client.client_id)
            .await
            .map_err(|e| server_error("reading a client secret", e))?
            .is_none()
    {
        // An HMAC needs the secret itself, which a hash-only secret cannot
        // give back: issue a new, sealed one.
        let secret = issue_secret(state, &client.client_id, true, ttl).await?;
        state
            .oauth
            .store
            .set_secret(
                &client.client_id,
                Some((&secret.hash, secret.sealed.as_ref())),
                secret.expires_at,
            )
            .await
            .map_err(|e| server_error("storing a client secret", e))?;
        state.oauth.verified_secrets.remove(&client.client_id);
        return Ok(Some(secret.plaintext));
    }
    Ok(None)
}

pub(crate) async fn audit(
    state: &HekatekeyState,
    event: AuditEventType,
    org_id: Option<Uuid>,
    actor: Option<Uuid>,
    context: &ClientContext,
    client_id: &str,
    source: &str,
) {
    let mut entry = context
        .event(event)
        .maybe_org(org_id)
        .metadata(serde_json::json!({ "clientId": client_id, "source": source }));
    if let Some(actor) = actor {
        entry = entry.actor_user(actor);
    }
    record(state, entry).await;
}

/// At most once an hour per process, delete dynamic registrations unused
/// for `clients.registration.abandonedAfterDays`.
fn maybe_purge_abandoned(state: &HekatekeyState, settings: &EffectiveSettings) {
    let Some(after) = settings.clients.abandoned_after else {
        return;
    };
    {
        let mut last = state.oauth.last_purge.lock().expect("purge lock");
        if last.is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(3600)) {
            return;
        }
        *last = Some(std::time::Instant::now());
    }
    let store = state.oauth.store.clone();
    let replay = state.oauth.replay.clone();
    tokio::spawn(async move {
        match store.purge_abandoned(Utc::now() - after).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(
                deleted = n,
                "deleted abandoned dynamic client registrations"
            ),
            Err(e) => tracing::warn!(error = %e, "purging abandoned client registrations"),
        }
        if let Err(e) = replay.purge_expired(Utc::now()).await {
            tracing::warn!(error = %e, "purging the JWT replay cache");
        }
    });
}

// ── POST /oauth/register ─────────────────────────────────────────────────

async fn enforce_registration_rate_limit(
    state: &HekatekeyState,
    settings: &EffectiveSettings,
    context: &ClientContext,
) -> Result<(), Reply> {
    let key = format!("register:{}", rate_limit_bucket(context.ip));
    match check_rate_limit(
        state.hardening.rate_limits.as_ref(),
        &key,
        &settings.clients.registration_rate_limit,
        Utc::now(),
    )
    .await
    {
        Ok(decision) if decision.allowed => Ok(()),
        Ok(decision) => {
            let mut response = error(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                "too many registrations from this address; try again later",
            );
            response.0.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from(decision.retry_after_secs),
            );
            Err(response)
        }
        Err(e) => {
            tracing::error!(error = %e, "rate limiter unavailable; refusing a registration");
            Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "registration is temporarily unavailable",
            ))
        }
    }
}

/// Grant types that cannot be self-registered without an initial access token
/// or added later through RFC 7592 self-service updates.
const OPEN_REGISTRATION_FORBIDDEN_GRANTS: [&str; 4] = [
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:openid:params:grant-type:ciba",
    "urn:ietf:params:oauth:grant-type:token-exchange",
];

fn check_open_registration_grants(
    metadata: &ClientMetadata,
    existing: Option<&ClientMetadata>,
) -> Result<(), Reply> {
    for grant in OPEN_REGISTRATION_FORBIDDEN_GRANTS {
        let requested = metadata.grant_types().iter().any(|g| g == grant);
        let already_allowed =
            existing.is_some_and(|prev| prev.grant_types().iter().any(|g| g == grant));
        if requested && !already_allowed {
            return Err(metadata_error(format!(
                "the `{grant}` grant cannot be added through self-service registration; \
                 an initial access token at registration or an administrator is required"
            )));
        }
    }
    Ok(())
}

/// Under a realm's route only the realm's own organization registers clients
/// and has them configured.
fn in_this_realm(org_id: Option<Uuid>) -> bool {
    crate::keycloak::current().is_none_or(|realm| org_id == Some(realm.org_id))
}

/// The organization a registration goes into and whether an initial access
/// token authenticated the request (see the module doc comment).
async fn registration_org(
    state: &HekatekeyState,
    headers: &HeaderMap,
    global: &EffectiveSettings,
) -> Result<(Uuid, bool), Reply> {
    let (org_id, with_token) = match bearer(headers)? {
        Some(token) => {
            let org = if token.starts_with("wsi_") {
                state
                    .oauth
                    .initial_tokens
                    .consume(&super::token_hash(token))
                    .await
                    .map_err(|e| server_error("checking an initial access token", e))?
            } else {
                None
            };
            let org = org.filter(|org| in_this_realm(Some(*org))).ok_or_else(|| {
                bearer_error(
                    true,
                    "the initial access token is invalid, expired or used up",
                )
            })?;
            (org, true)
        }
        None => {
            let org = global
                .clients
                .open_registration_organization
                .filter(|org| in_this_realm(Some(*org)))
                .ok_or_else(|| bearer_error(false, "an initial access token is required"))?;
            (org, false)
        }
    };
    let settings = state.org_settings(org_id).await.map_err(Reply::from)?;
    match settings.clients.registration_policy {
        RegistrationPolicy::Disabled => {
            return Err(error(
                StatusCode::FORBIDDEN,
                "access_denied",
                "client registration is disabled",
            ))
        }
        RegistrationPolicy::InitialAccessToken if !with_token => {
            return Err(bearer_error(false, "an initial access token is required"))
        }
        _ => {}
    }
    if crate::auth::admin_routes::access_blocked(state, None, org_id)
        .await
        .map_err(Reply::from)?
    {
        return Err(error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "this organization is suspended",
        ));
    }
    Ok((org_id, with_token))
}

/// Register a client (RFC 7591 §3.1, OpenID Connect Registration §3.1).
#[utoipa::path(
    post,
    path = "/oauth/register",
    security((), ("bearer" = [])),
    tag = "clients",
    request_body(content = Object, content_type = "application/json",
        description = "Client metadata (RFC 7591 §2, OpenID Connect Registration §2)"),
    responses(
        (status = 201, description = "Registered", body = ClientInformation),
        (status = 400, description = "invalid_redirect_uri, invalid_client_metadata, invalid_software_statement or unapproved_software_statement", body = RegistrationErrorBody),
        (status = 401, description = "An initial access token is required, or it is invalid", body = RegistrationErrorBody),
        (status = 403, description = "Registration is disabled for the organization", body = RegistrationErrorBody),
        (status = 404, description = "Tokens are not configured", body = crate::ErrorResponse),
        (status = 429, description = "Too many registrations from this address", body = RegistrationErrorBody),
        (status = 503, description = "Sealed: a client secret cannot be issued", body = RegistrationErrorBody),
    )
)]
pub async fn register_client(
    State(state): State<HekatekeyState>,
    context: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match register(&state, &context, &headers, &body).await {
        Ok(response) => response,
        Err(e) => e.into_response(),
    }
}

async fn register(
    state: &HekatekeyState,
    context: &ClientContext,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Response, Reply> {
    let config = token_config(state, None)
        .await
        .map_err(Reply::from)?
        .ok_or_else(|| {
            Reply::from(crate::ApiError::new(
                StatusCode::NOT_FOUND,
                "tokens are not configured",
            ))
        })?;
    let global = state.global_settings().await.map_err(Reply::from)?;
    enforce_registration_rate_limit(state, &global, context).await?;
    let body = json_body(headers, body)?;
    if let Some(field) = ADMIN_ONLY_METADATA.iter().find(|f| body.contains_key(**f)) {
        return Err(metadata_error(format!(
            "{field} is managed by an administrator and must not be set by self-service registration"
        )));
    }
    let (org_id, with_token) = registration_org(state, headers, &global).await?;
    let settings = state.org_settings(org_id).await.map_err(Reply::from)?;
    let policy = self_registration_policy(&settings, None);
    let metadata = prepare_metadata(state, &settings, &policy, &body).await?;
    if !with_token {
        check_open_registration_grants(&metadata, None)?;
    }
    let client_id = generate_client_id();
    let secret = if metadata.auth_method().uses_secret() {
        Some(issue_secret(state, &client_id, true, settings.clients.secret_ttl).await?)
    } else {
        None
    };
    let registration_token = generate_registration_access_token();
    let client = state
        .oauth
        .store
        .create(NewOAuthClient {
            client_id: client_id.clone(),
            org_id,
            metadata,
            source: ClientSource::Dynamic,
            secret_hash: secret.as_ref().map(|s| s.hash.clone()),
            sealed_secret: secret.as_ref().and_then(|s| s.sealed.clone()),
            secret_expires_at: secret.as_ref().and_then(|s| s.expires_at),
            registration_token_hash: Some(super::token_hash(&registration_token)),
            created_by: None,
        })
        .await
        .map_err(|e| server_error("registering a client", e))?;
    audit(
        state,
        AuditEventType::ClientCreated,
        Some(org_id),
        None,
        context,
        &client.client_id,
        "dynamic",
    )
    .await;
    maybe_purge_abandoned(state, &settings);
    let information = client_information(
        &client,
        secret.as_ref().map(|s| s.plaintext.as_str()),
        Some(&registration_token),
        &config.issuer,
    );
    Ok(with_headers(
        (StatusCode::CREATED, Json(information)).into_response(),
    ))
}

// ── the client configuration endpoint ────────────────────────────────────

/// The client the registration access token was issued to, checked
/// against the addressed `client_id`.
async fn configured_client(
    state: &HekatekeyState,
    context: &ClientContext,
    headers: &HeaderMap,
    client_id: &str,
) -> Result<(OAuthClient, String), Reply> {
    if crate::auth::login_hardening::enforce_oauth_rate_limit(state, "client-config", context)
        .await
        .is_some()
    {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            "too many client configuration requests; try again later",
        ));
    }
    let Some(token) = bearer(headers)? else {
        return Err(bearer_error(
            false,
            "the registration access token is required",
        ));
    };
    let client = state
        .oauth
        .store
        .find_by_registration_token(&super::token_hash(token))
        .await
        .map_err(|e| server_error("checking a registration access token", e))?
        .filter(|client| in_this_realm(client.org_id))
        .ok_or_else(|| bearer_error(true, "the registration access token is invalid"))?;
    if client.client_id != client_id {
        return Err(error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "the registration access token was issued for another client",
        ));
    }
    if !client.enabled {
        return Err(error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "this client is disabled",
        ));
    }
    if let Some(org_id) = client.org_id {
        if crate::auth::admin_routes::access_blocked(state, None, org_id)
            .await
            .map_err(Reply::from)?
        {
            return Err(error(
                StatusCode::FORBIDDEN,
                "access_denied",
                "this organization is suspended",
            ));
        }
    }
    Ok((client, token.to_string()))
}

async fn issuer(state: &HekatekeyState) -> Result<String, Reply> {
    Ok(token_config(state, None)
        .await
        .map_err(Reply::from)?
        .ok_or_else(|| {
            Reply::from(crate::ApiError::new(
                StatusCode::NOT_FOUND,
                "tokens are not configured",
            ))
        })?
        .issuer)
}

/// Read a client's registration (RFC 7592 §2.1).
#[utoipa::path(
    get,
    path = "/oauth/register/{client_id}",
    security(("bearer" = [])),
    tag = "clients",
    params(("client_id" = String, Path, description = "The client")),
    responses(
        (status = 200, description = "The client information", body = ClientInformation),
        (status = 401, description = "The registration access token is missing or invalid", body = RegistrationErrorBody),
        (status = 403, description = "The token was issued for another client", body = RegistrationErrorBody),
        (status = 503, description = "Sealed: the client secret cannot be read", body = RegistrationErrorBody),
    )
)]
pub async fn read_client(
    State(state): State<HekatekeyState>,
    context: ClientContext,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    let result = async {
        let issuer = issuer(&state).await?;
        let (client, token) = configured_client(&state, &context, &headers, &client_id).await?;
        let secret = current_secret(&state, &client).await?;
        Ok::<_, Reply>(with_headers(
            Json(client_information(
                &client,
                secret.as_deref(),
                Some(&token),
                &issuer,
            ))
            .into_response(),
        ))
    }
    .await;
    match result {
        Ok(response) => response,
        Err(e) => e.into_response(),
    }
}

/// Members a client may not send in an update (RFC 7592 §2.2).
const SERVER_ASSIGNED: [&str; 4] = [
    "registration_access_token",
    "registration_client_uri",
    "client_secret_expires_at",
    "client_id_issued_at",
];

/// Admin-managed or internal metadata members that self-service DCR / RFC 7592
/// clients may not supply or overwrite.
const ADMIN_ONLY_METADATA: [&str; 6] = [
    "secret_expiration_time",
    "secret_rotated_hash",
    "secret_rotated_creation_time",
    "secret_rotated_expiration_time",
    "jwt_authorization_grant_idp",
    "jwt_authorization_grant_audience",
];

/// Replace a client's metadata (RFC 7592 §2.2).
#[utoipa::path(
    put,
    path = "/oauth/register/{client_id}",
    security(("bearer" = [])),
    tag = "clients",
    params(("client_id" = String, Path, description = "The client")),
    request_body(content = Object, content_type = "application/json",
        description = "The complete metadata, with client_id (and optionally the current client_secret)"),
    responses(
        (status = 200, description = "Updated", body = ClientInformation),
        (status = 400, description = "invalid_redirect_uri or invalid_client_metadata", body = RegistrationErrorBody),
        (status = 401, description = "The registration access token is missing or invalid", body = RegistrationErrorBody),
        (status = 403, description = "The token was issued for another client", body = RegistrationErrorBody),
    )
)]
pub async fn update_client(
    State(state): State<HekatekeyState>,
    context: ClientContext,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    body: Bytes,
) -> Response {
    match update(&state, &context, &headers, &client_id, &body).await {
        Ok(response) => response,
        Err(e) => e.into_response(),
    }
}

async fn update(
    state: &HekatekeyState,
    context: &ClientContext,
    headers: &HeaderMap,
    client_id: &str,
    body: &Bytes,
) -> Result<Response, Reply> {
    let issuer = issuer(state).await?;
    let (client, token) = configured_client(state, context, headers, client_id).await?;
    let body = json_body(headers, body)?;
    if let Some(field) = SERVER_ASSIGNED.iter().find(|f| body.contains_key(**f)) {
        return Err(metadata_error(format!(
            "{field} is assigned by the server and must not be sent"
        )));
    }
    if let Some(field) = ADMIN_ONLY_METADATA.iter().find(|f| body.contains_key(**f)) {
        return Err(metadata_error(format!(
            "{field} is managed by an administrator and must not be sent"
        )));
    }
    match body.get("client_id").and_then(Value::as_str) {
        Some(id) if id == client.client_id => {}
        Some(_) => {
            return Err(metadata_error(
                "client_id does not match the client being updated",
            ))
        }
        None => return Err(metadata_error("client_id is required")),
    }
    if let Some(presented) = body.get("client_secret") {
        let presented = presented
            .as_str()
            .ok_or_else(|| metadata_error("client_secret must be a string"))?
            .to_string();
        let stored = state
            .oauth
            .store
            .secret_hash(&client.client_id)
            .await
            .map_err(|e| server_error("reading a client secret", e))?;
        let matches = match stored {
            Some(hash) => crate::auth::argon2_pool::verify_client_secret_hash(presented, hash)
                .await
                .map_err(|e| server_error("verifying a client secret", e))?,
            None => false,
        };
        if !matches {
            return Err(metadata_error(
                "client_secret does not match the current secret (it cannot be chosen by the client)",
            ));
        }
    }
    let org_id = client
        .org_id
        .ok_or_else(|| server_error("updating a client", "client without organization"))?;
    let settings = state.org_settings(org_id).await.map_err(Reply::from)?;
    let policy = self_registration_policy(&settings, Some(&client.metadata));
    let mut metadata = prepare_metadata(state, &settings, &policy, &body).await?;
    metadata.secret_expiration_time = client.metadata.secret_expiration_time;
    metadata.secret_rotated_hash = client.metadata.secret_rotated_hash.clone();
    metadata.secret_rotated_creation_time = client.metadata.secret_rotated_creation_time;
    metadata.secret_rotated_expiration_time = client.metadata.secret_rotated_expiration_time;
    metadata.jwt_authorization_grant_idp = client.metadata.jwt_authorization_grant_idp.clone();
    metadata.jwt_authorization_grant_audience =
        client.metadata.jwt_authorization_grant_audience.clone();
    check_open_registration_grants(&metadata, Some(&client.metadata))?;
    check_resource_server(state, &client.client_id, &metadata).await?;
    let new_secret =
        reconcile_secret(state, &client, &metadata, settings.clients.secret_ttl).await?;
    let updated = state
        .oauth
        .store
        .update_metadata(&client.client_id, &metadata)
        .await
        .map_err(update_failed)?;
    audit(
        state,
        AuditEventType::ClientUpdated,
        Some(org_id),
        None,
        context,
        &updated.client_id,
        "dynamic",
    )
    .await;
    let secret = match new_secret {
        Some(secret) => Some(secret),
        None => current_secret(state, &updated).await?,
    };
    Ok(with_headers(
        Json(client_information(
            &updated,
            secret.as_deref(),
            Some(&token),
            &issuer,
        ))
        .into_response(),
    ))
}

/// Delete a client (RFC 7592 §2.3).
#[utoipa::path(
    delete,
    path = "/oauth/register/{client_id}",
    security(("bearer" = [])),
    tag = "clients",
    params(("client_id" = String, Path, description = "The client")),
    responses(
        (status = 204, description = "Deleted: the client id, secret and registration access token no longer work"),
        (status = 401, description = "The registration access token is missing or invalid", body = RegistrationErrorBody),
        (status = 403, description = "The token was issued for another client", body = RegistrationErrorBody),
    )
)]
pub async fn delete_client(
    State(state): State<HekatekeyState>,
    context: ClientContext,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    let result = async {
        let (client, _) = configured_client(&state, &context, &headers, &client_id).await?;
        state
            .oauth
            .store
            .delete(&client.client_id)
            .await
            .map_err(|e| server_error("deleting a client", e))?;
        state.oauth.verified_secrets.remove(&client.client_id);
        crate::oauth::resources::forget_client(&state, &client.client_id).await;
        audit(
            &state,
            AuditEventType::ClientDeleted,
            client.org_id,
            None,
            &context,
            &client.client_id,
            "dynamic",
        )
        .await;
        Ok::<_, Reply>(with_headers(StatusCode::NO_CONTENT.into_response()))
    }
    .await;
    match result {
        Ok(response) => response,
        Err(e) => e.into_response(),
    }
}

/// CORS preflight for the registration and client configuration
/// endpoints.
pub async fn registration_preflight() -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("POST, GET, PUT, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, content-type"),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata_with_grants(grants: &[&str]) -> ClientMetadata {
        ClientMetadata {
            grant_types: Some(grants.iter().map(|s| s.to_string()).collect()),
            ..ClientMetadata::default()
        }
    }

    #[test]
    fn open_registration_blocks_privileged_grants_and_put_escalation() {
        for grant in OPEN_REGISTRATION_FORBIDDEN_GRANTS {
            let requested = metadata_with_grants(&["authorization_code", grant]);
            assert!(
                check_open_registration_grants(&requested, None).is_err(),
                "{grant} must be refused in open registration"
            );
            let existing_basic = metadata_with_grants(&["authorization_code"]);
            assert!(
                check_open_registration_grants(&requested, Some(&existing_basic)).is_err(),
                "{grant} must be refused when escalated via RFC 7592 PUT"
            );
            assert!(
                check_open_registration_grants(&requested, Some(&requested)).is_ok(),
                "{grant} must stay allowed when already granted by IAT or admin"
            );
        }
        let standard = metadata_with_grants(&["authorization_code", "refresh_token"]);
        assert!(check_open_registration_grants(&standard, None).is_ok());
    }
}
