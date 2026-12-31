use super::*;

// ── OAuth wire types ─────────────────────────────────────────────────────

/// An RFC 6749 §5.2 error. Every OAuth endpoint answers errors in this
/// shape, never in the crate's usual `{"error": "..."}` envelope, because
/// OAuth client libraries parse `error` as one of these codes.
#[derive(Serialize, ToSchema)]
pub struct OAuthErrorBody {
    /// `invalid_request`, `invalid_client`, `invalid_grant`,
    /// `unauthorized_client`, `unsupported_grant_type`, `invalid_scope`,
    /// `invalid_target`, `invalid_dpop_proof`, `use_dpop_nonce` or
    /// `server_error`.
    pub error: String,
    pub error_description: String,
}

#[derive(Debug)]
pub struct OAuthError {
    pub(crate) status: StatusCode,
    pub(crate) error: &'static str,
    pub(crate) description: String,
    /// Whether to answer a 401 with a `Basic` challenge (RFC 6749 §5.2:
    /// when the client tried HTTP Basic).
    basic_challenge: bool,
    /// `DPoP-Nonce` to send with the error (RFC 9449 §8).
    dpop_nonce: Option<String>,
    /// Additional response headers (such as `Retry-After` / `X-RateLimit-*`).
    extra_headers: Option<Box<HeaderMap>>,
}

impl OAuthError {
    pub(crate) fn new(
        status: StatusCode,
        error: &'static str,
        description: impl Into<String>,
    ) -> Self {
        OAuthError {
            status,
            error,
            description: description.into(),
            basic_challenge: false,
            dpop_nonce: None,
            extra_headers: None,
        }
    }

    pub(crate) fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.extra_headers = Some(Box::new(headers));
        self
    }

    /// The error code, e.g. `invalid_request`.
    pub fn code(&self) -> &'static str {
        self.error
    }

    pub(crate) fn with_dpop_nonce(mut self, nonce: Option<String>) -> Self {
        if nonce.is_some() {
            self.dpop_nonce = nonce;
        }
        self
    }

    pub(crate) fn invalid_request(description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", description)
    }

    /// RFC 8707 §2 / RFC 8693 §2.2.2: no token for this resource or audience.
    pub(crate) fn invalid_target(description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_target", description)
    }

    pub(crate) fn unauthorized_client(description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "unauthorized_client", description)
    }

    /// A proof is required and none was sent.
    pub(crate) fn dpop_required(description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_dpop_proof", description)
    }

    pub(crate) fn invalid_client(basic: bool) -> Self {
        OAuthError {
            basic_challenge: basic,
            ..Self::new(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client authentication failed",
            )
        }
    }

    pub(crate) fn invalid_grant(description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_grant", description)
    }

    /// The organization refuses tokens from as long ago as this one.
    pub(crate) fn stale_refresh_token() -> Self {
        Self::invalid_grant("the refresh token is older than its organization accepts")
    }

    pub(crate) fn invalid_scope(description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_scope", description)
    }

    pub(crate) fn server(context: &str, e: impl std::fmt::Display) -> Self {
        tracing::error!(error = %e, "{context}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            format!("internal error: {context}"),
        )
    }
}

pub(crate) fn no_store(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(OAuthErrorBody {
                error: self.error.to_string(),
                // RFC 6749 §5.2: printable ASCII without `"` and `\`,
                // whatever a nested error message contains.
                error_description: crate::oauth::authorize::sanitize_description(&self.description),
            }),
        )
            .into_response();
        no_store(&mut response);
        if self.status == StatusCode::UNAUTHORIZED && self.basic_challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"hekatekey\""),
            );
        }
        set_dpop_nonce(&mut response, self.dpop_nonce);
        if let Some(headers) = self.extra_headers {
            response.headers_mut().extend(*headers);
        }
        response
    }
}

/// Add `DPoP-Nonce: nonce` (exactly one) to `response`.
pub(crate) fn set_dpop_nonce(response: &mut Response, nonce: Option<String>) {
    if let Some(value) = nonce.and_then(|n| HeaderValue::from_str(&n).ok()) {
        response.headers_mut().insert(DPOP_NONCE_HEADER, value);
    }
}

/// What a form-encoded token route answers an error with: the crate's usual
/// envelope when tokens are not configured at all (a 404 like any other
/// absent route), an RFC 6749 §5.2 body otherwise.
#[derive(Debug)]
pub enum TokenRouteError {
    Api(ApiError),
    OAuth(OAuthError),
}

impl From<ApiError> for TokenRouteError {
    fn from(e: ApiError) -> Self {
        TokenRouteError::Api(e)
    }
}

impl From<OAuthError> for TokenRouteError {
    fn from(e: OAuthError) -> Self {
        TokenRouteError::OAuth(e)
    }
}

impl IntoResponse for TokenRouteError {
    fn into_response(self) -> Response {
        match self {
            TokenRouteError::Api(e) => e.into_response(),
            TokenRouteError::OAuth(e) => e.into_response(),
        }
    }
}

pub(super) fn form_error(e: FormRejection) -> OAuthError {
    OAuthError::invalid_request(format!(
        "the body must be application/x-www-form-urlencoded with each parameter at most once: {e}"
    ))
}

/// `POST /oauth/token` parameters (RFC 6749 §4.4.2, §6; RFC 8693 §2.1;
/// RFC 8707; RFC 7523 §2.2).
#[derive(Deserialize, ToSchema, Default)]
pub struct TokenRequest {
    /// `refresh_token`, `client_credentials` or
    /// `urn:ietf:params:oauth:grant-type:token-exchange`.
    pub grant_type: Option<String>,
    /// For `grant_type=refresh_token`.
    pub refresh_token: Option<String>,
    /// Space-separated. For `client_credentials`: a subset of the client's
    /// scopes (default: all of them). For `refresh_token`: omit, or repeat
    /// the granted scope exactly.
    pub scope: Option<String>,
    /// `client_secret_post` authentication; prefer HTTP Basic.
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    /// For `grant_type=authorization_code`.
    pub code: Option<String>,
    /// For `grant_type=authorization_code`: the `redirect_uri` of the
    /// authorization request, when it carried one.
    pub redirect_uri: Option<String>,
    /// For `grant_type=authorization_code`: the PKCE verifier.
    pub code_verifier: Option<String>,
    /// `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` with
    /// `client_assertion`: `private_key_jwt` / `client_secret_jwt`
    /// authentication (RFC 7523 §2.2).
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    /// For `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`: the
    /// JWT authorization grant (RFC 7523 §2.1).
    pub assertion: Option<String>,
    /// Token exchange (RFC 8693 §2.1).
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub requested_token_type: Option<String>,
    /// Extension for token exchange by a token's own holder: mint a
    /// short-lived token only good for token exchange, whose `may_act`
    /// names this agent id (draft-oauth-ai-agents-on-behalf-of-user's
    /// `requested_actor`).
    pub requested_actor: Option<String>,
    /// For `grant_type=urn:ietf:params:oauth:grant-type:device_code`
    /// (RFC 8628 §3.4).
    pub device_code: Option<String>,
    /// For `grant_type=urn:openid:params:grant-type:ciba` (CIBA Core
    /// §10.1).
    pub auth_req_id: Option<String>,
    /// For `grant_type=password`, at a realm's token endpoint: the user's
    /// name or email, and their password.
    pub username: Option<String>,
    pub password: Option<String>,
    /// The one-time code of a user who has a second factor.
    pub totp: Option<String>,
    /// The same; read first.
    pub otp: Option<String>,
    /// RFC 9396 §6.2: a JSON array narrowing the granted authorization
    /// details (authorization code, device code, CIBA and refresh token
    /// grants, and token exchange).
    pub authorization_details: Option<String>,
    /// RFC 8707 resource indicators (repeatable). Filled from the form, not
    /// by name-based decoding.
    #[serde(skip_deserializing)]
    pub resource: Vec<String>,
    /// RFC 8693 audiences (repeatable).
    #[serde(skip_deserializing)]
    pub audience: Vec<String>,
    /// UMA 2.0 permission ticket.
    pub ticket: Option<String>,
    /// UMA 2.0: `decision`, `permissions` or `jwt`.
    pub response_mode: Option<String>,
    /// UMA 2.0 pushed claims or verified ID token (`claim_token_format` required).
    pub claim_token: Option<String>,
    /// UMA 2.0 claim token format (`urn:ietf:params:oauth:token-type:jwt` or
    /// `https://openid.net/specs/openid-connect-core-1_0.html#IDToken`).
    pub claim_token_format: Option<String>,
    /// UMA 2.0: `true` submits a permission request on denied `ownerManagedAccess` resources.
    pub submit_request: Option<String>,
    /// UMA 2.0 Persisted Claims Token returned by an earlier grant with `claim_token`.
    pub pct: Option<String>,
    /// UMA 2.0 existing Requesting Party Token to upgrade with newly granted permissions.
    pub rpt: Option<String>,
    /// UMA 2.0: `id` (default) or `uri` for resolving `permission` resource identifiers.
    pub permission_resource_format: Option<String>,
    /// UMA 2.0: `true` enables wildcard/template URI matching when `permission_resource_format=uri`.
    pub permission_resource_matching_uri: Option<String>,
    /// UMA 2.0: `true` (default) or `false` to control `rsname` inclusion in permissions.
    pub response_include_resource_name: Option<String>,
    /// UMA 2.0: maximum number of permissions returned in `permissions` or RPT responses.
    pub response_permissions_limit: Option<String>,
    /// UMA 2.0 permissions (repeatable). Filled from the form.
    #[serde(skip_deserializing)]
    pub permission: Vec<String>,
    /// The request's TLS client certificate (RFC 8705), filled by the
    /// endpoint from the connection, never from the form.
    #[serde(skip)]
    pub client_certificate: Option<Arc<ClientCertificate>>,
}

/// A successful token response (RFC 6749 §5.1).
#[derive(Serialize, ToSchema)]
pub struct TokenResponse {
    pub access_token: String,
    /// `DPoP` for a DPoP-bound token, else `Bearer` (`N_A` for a token
    /// exchange result that is not an access token).
    pub token_type: String,
    /// Seconds until `access_token` expires.
    pub expires_in: i64,
    /// Present for a user grant; single-use (every refresh returns a new
    /// one and invalidates this).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub scope: String,
    /// Token exchange only (RFC 8693 §2.2.1): what `access_token` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
    /// OpenID Connect: for an authorization that asked for `openid`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

/// `DPoP` for a DPoP-bound token, `Bearer` otherwise (RFC 9449 §5).
pub(crate) fn token_type_of(claims: &AccessTokenClaims) -> String {
    // A certificate-bound token is a Bearer token (RFC 8705 §3).
    if claims.bound_jkt().is_some() {
        "DPoP".to_string()
    } else {
        "Bearer".to_string()
    }
}

pub(crate) fn token_response(body: TokenResponse) -> Response {
    let mut response = (StatusCode::OK, Json(body)).into_response();
    no_store(&mut response);
    response
}

/// `POST /oauth/introspect` and `POST /oauth/revoke` parameters.
#[derive(Deserialize, ToSchema)]
pub struct TokenOperationRequest {
    pub token: Option<String>,
    /// `access_token` or `refresh_token`. A hint only: the token's own
    /// shape decides.
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    /// JWT client authentication (RFC 7523 §2.2), for OAuth clients.
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
}

/// RFC 7662 §2.2. When `active` is false nothing else is present.
#[derive(Serialize, ToSchema, Default)]
pub struct IntrospectionResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub aud: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// The organization the token acts within.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<Uuid>,
    /// `user`, `client` or `agent`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// RFC 9449 §6.2: `{"jkt": ...}` for a DPoP-bound token; RFC 8705
    /// §3.2: `{"x5t#S256": ...}` for a certificate-bound one.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub cnf: Option<serde_json::Value>,
    /// RFC 8693 §4.1: the delegation chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub act: Option<serde_json::Value>,
    /// The agent the token speaks for or through.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    /// RFC 9470 §6.2: when the user last authenticated, for a token of an
    /// authorization-code grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    /// RFC 9470 §6.2: the authentication context class of that sign-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// RFC 9396 §9.2: the authorization details the token was granted for.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Vec<Object>>)]
    pub authorization_details: Option<serde_json::Value>,
    /// Keycloak `client.introspection.response.allow.jwt.claim.enabled`:
    /// the presented access token, when `Accept` is exactly `application/jwt`.
    /// Absent for every other request. This is not an RFC 9701 response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwt: Option<String>,
}

pub use crate::oauth::discovery::DiscoveryDocument;

/// One public key of the JWKS (RFC 7517).
#[derive(Serialize, ToSchema)]
pub struct JwkView {
    pub kty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    /// RSA modulus.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    /// RSA exponent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    /// Post-quantum Algorithm Key Pair (`kty: "AKP"`) public key bytes, base64url.
    #[serde(rename = "pub", skip_serializing_if = "Option::is_none")]
    pub akp_pub: Option<String>,
    pub kid: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub use_: String,
}

#[derive(Serialize, ToSchema)]
pub struct JwksDocument {
    pub keys: Vec<JwkView>,
}

/// A signing key as an administrator sees it — never private material.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SigningKeyView {
    pub kid: String,
    pub alg: String,
    /// `next`, `active`, `retiring` or `retired`.
    pub state: String,
    pub created_at: DateTime<Utc>,
    /// When a `next` key may start to sign.
    pub activate_after: Option<DateTime<Utc>>,
    pub activated_at: Option<DateTime<Utc>>,
    pub retire_after: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
}

pub(super) fn signing_key_view(key: SigningKey) -> SigningKeyView {
    SigningKeyView {
        kid: key.kid,
        alg: key.alg.as_str().to_string(),
        state: key.state.as_str().to_string(),
        created_at: key.created_at,
        activate_after: key.activate_after,
        activated_at: key.activated_at,
        retire_after: key.retire_after,
        retired_at: key.retired_at,
    }
}

// ── client authentication ────────────────────────────────────────────────

pub(crate) struct PresentedClient {
    pub(crate) client_id: String,
    pub(crate) secret: String,
    pub(crate) via_basic: bool,
}

pub(crate) struct AuthenticatedClient {
    pub(crate) client_id: Uuid,
    pub(crate) org_id: Uuid,
    pub(crate) scopes: ScopeSet,
}

/// `application/x-www-form-urlencoded` decoding, which RFC 6749 §2.3.1
/// applies to both halves of HTTP Basic client credentials.
pub(crate) fn form_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = raw.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            other => out.push(other),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

pub(crate) fn basic_credentials(
    headers: &HeaderMap,
) -> Result<Option<PresentedClient>, OAuthError> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let Some((scheme, encoded)) = value.to_str().ok().and_then(|v| v.split_once(' ')) else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Ok(None);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or_else(|| OAuthError::invalid_client(true))?;
    let (id, secret) = decoded
        .split_once(':')
        .ok_or_else(|| OAuthError::invalid_client(true))?;
    Ok(Some(PresentedClient {
        client_id: form_decode(id).ok_or_else(|| OAuthError::invalid_client(true))?,
        secret: form_decode(secret).ok_or_else(|| OAuthError::invalid_client(true))?,
        via_basic: true,
    }))
}

/// The client credentials a request presents, by exactly one method.
pub(super) fn presented_client(
    headers: &HeaderMap,
    client_id: Option<&str>,
    client_secret: Option<&str>,
) -> Result<Option<PresentedClient>, OAuthError> {
    let basic = basic_credentials(headers)?;
    let posted = match (client_id, client_secret) {
        (Some(id), Some(secret)) => Some(PresentedClient {
            client_id: id.to_string(),
            secret: secret.to_string(),
            via_basic: false,
        }),
        (None, None) => None,
        _ => {
            return Err(OAuthError::invalid_request(
                "client_id and client_secret go together",
            ))
        }
    };
    match (basic, posted) {
        (Some(_), Some(_)) => Err(OAuthError::invalid_request(
            "use exactly one client authentication method",
        )),
        (basic, posted) => Ok(basic.or(posted)),
    }
}

/// Verify a presented client. `client_id` is the API key's client id;
/// `client_secret` is its secret — either the secret part alone or the whole
/// `wsk_...` key. Every failure costs the same Argon2 work (see
/// [`verify_api_key`]).
pub(super) async fn authenticate_client(
    auth: &HekatekeyState,
    presented: &PresentedClient,
    client_ctx: &ClientContext,
) -> Result<AuthenticatedClient, OAuthError> {
    let reject = || OAuthError::invalid_client(presented.via_basic);
    let client_id = Uuid::parse_str(presented.client_id.trim()).unwrap_or(Uuid::nil());
    let org_id = auth
        .tokens
        .refresh
        .client_org(client_id)
        .await
        .map_err(|e| OAuthError::server("client lookup", e))?
        .unwrap_or(Uuid::nil());
    let secret = if presented.secret.starts_with(API_KEY_PREFIX) {
        match parse_api_key(&presented.secret) {
            Some((key_org, key_client, secret)) if key_org == org_id && key_client == client_id => {
                secret
            }
            _ => "",
        }
    } else {
        presented.secret.as_str()
    };
    let scopes = verify_api_key(auth, org_id, client_id, secret, Some(client_ctx))
        .await
        .map_err(|mut err| match err.status() {
            StatusCode::TOO_MANY_REQUESTS => {
                let mut oauth_err = OAuthError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_requests",
                    err.message().to_string(),
                );
                if let Some(headers) = err.take_headers() {
                    oauth_err = oauth_err.with_headers(headers);
                }
                oauth_err
            }
            StatusCode::SERVICE_UNAVAILABLE => {
                let mut oauth_err = OAuthError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    err.message().to_string(),
                );
                if let Some(headers) = err.take_headers() {
                    oauth_err = oauth_err.with_headers(headers);
                }
                oauth_err
            }
            _ => OAuthError::server("client verification", "api key verification failed"),
        })?;
    match scopes {
        Some(scopes) if !client_id.is_nil() && !secret.is_empty() => Ok(AuthenticatedClient {
            client_id,
            org_id,
            scopes,
        }),
        _ => Err(reject()),
    }
}
