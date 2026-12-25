//! Phase 2 — SAML 2.0 Identity Provider (IdP) HTTP endpoints:
//! - `GET /saml/{org}/idp/metadata` (+ Keycloak alias `/realms/{realm}/protocol/saml/descriptor`)
//! - `GET /saml/{org}/idp/sso` & `POST /saml/{org}/idp/sso` (+ Keycloak alias `/realms/{realm}/protocol/saml`)
//! - `GET /saml/{org}/idp/slo` & `POST /saml/{org}/idp/slo` (Single Logout)

use axum::body::to_bytes;
use axum::extract::{Path, Query, RawQuery, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Form;
use chrono::{Duration, Utc};
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::role::MemberStatus;
use hekatekey_identity::saml::idp::{
    build_signed_logout_response, build_signed_saml_response, parse_authn_request_post,
    parse_authn_request_redirect, parse_logout_request_post, parse_logout_request_redirect,
    post_binding_csp, render_post_binding_html, verify_request_signature, ReceivedRequest,
    SamlResponseBuildParams,
};
use hekatekey_identity::saml::metadata::generate_idp_metadata;
use hekatekey_identity::saml::models::{
    ParsedAuthnRequest, ParsedLogoutRequest, SamlServiceProvider,
};
use hekatekey_identity::saml::sp::DEFAULT_SAML_CLOCK_SKEW_SECONDS;
use hekatekey_identity::saml::xmldsig::extract_public_key_from_pem;
use hekatekey_identity::saml::{AUTHN_CONTEXT_PASSWORD_PROTECTED, AUTHN_CONTEXT_UNSPECIFIED};
use hekatekey_identity::session::is_session_active;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::sp_routes::random_nonce;
use super::{audit_saml, effective_base_url, resolve_org};
use crate::auth::admin_routes::access_blocked;
use crate::auth::login_hardening::ClientContext;
use crate::auth::{clear_session_cookie, cookie_value, SESSION_COOKIE};
use crate::keycloak::Realm;
use crate::oauth::no_store;
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError, ErrorResponse};

const ASSERTION_TTL_MINUTES: i64 = 5;
const MAX_SAML_FORM_BYTES: usize = 512 * 1024;

#[derive(Deserialize)]
pub struct IdpSsoQuery {
    #[serde(rename = "SAMLRequest")]
    pub saml_request: String,
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

#[derive(Deserialize)]
pub struct IdpSsoForm {
    #[serde(rename = "SAMLRequest")]
    pub saml_request: String,
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

/// Publish SAML 2.0 Identity Provider metadata XML for an organization.
#[utoipa::path(
    get,
    path = "/saml/{org}/idp/metadata",
    security(()),
    tag = "saml",
    params(("org" = String, Path, description = "Organization UUID or slug")),
    responses(
        (status = 200, description = "SAML 2.0 IdP Metadata XML", content_type = "application/samlmetadata+xml"),
        (status = 404, description = "Organization not found", body = ErrorResponse),
        (status = 503, description = "Server is sealed", body = ErrorResponse),
    )
)]
pub async fn idp_metadata(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
) -> Result<Response, ApiError> {
    let (org_id, org_ref) = resolve_org(&state, &org).await?;
    let base = effective_base_url(&state, org_id).await?;
    let entity_id = format!("{base}/saml/{org_ref}/idp");
    let sso_url = format!("{base}/saml/{org_ref}/idp/sso");
    let slo_url = format!("{base}/saml/{org_ref}/idp/slo");
    serve_idp_metadata(&state, &entity_id, &sso_url, Some(&slo_url)).await
}

/// SAML 2.0 IdP Single Sign-On endpoint (HTTP-Redirect binding).
#[utoipa::path(
    get,
    path = "/saml/{org}/idp/sso",
    security(()),
    tag = "saml",
    params(
        ("org" = String, Path, description = "Organization UUID or slug"),
        ("SAMLRequest" = String, Query, description = "DEFLATE + base64 encoded AuthnRequest"),
        ("RelayState" = Option<String>, Query, description = "Opaque SP RelayState"),
    ),
    responses(
        (status = 200, description = "Auto-submit HTTP-POST form containing signed SAMLResponse", content_type = "text/html"),
        (status = 400, description = "Invalid AuthnRequest or unregistered SP", body = ErrorResponse),
        (status = 401, description = "Not signed in, or the request asks for a new sign-in", body = ErrorResponse),
        (status = 503, description = "Server is sealed", body = ErrorResponse),
    )
)]
pub async fn idp_sso_get(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    headers: HeaderMap,
    ctx: ClientContext,
    Query(query): Query<IdpSsoQuery>,
    RawQuery(raw_query): RawQuery,
) -> Result<Response, ApiError> {
    let (org_id, org_ref) = resolve_org(&state, &org).await?;
    let base = effective_base_url(&state, org_id).await?;
    let idp_entity_id = format!("{base}/saml/{org_ref}/idp");
    let authn_req = parse_authn_request_redirect(&query.saml_request)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    serve_idp_sso(
        &state,
        org_id,
        &idp_entity_id,
        &headers,
        &authn_req,
        Received {
            request: ReceivedRequest::Redirect {
                query: raw_query.as_deref().unwrap_or_default(),
            },
            endpoint: &format!("{idp_entity_id}/sso"),
            relay_state: query.relay_state.as_deref(),
        },
        &ctx,
    )
    .await
}

/// SAML 2.0 IdP Single Sign-On endpoint (HTTP-POST binding).
#[utoipa::path(
    post,
    path = "/saml/{org}/idp/sso",
    security(()),
    tag = "saml",
    params(("org" = String, Path, description = "Organization UUID or slug")),
    responses(
        (status = 200, description = "Auto-submit HTTP-POST form containing signed SAMLResponse", content_type = "text/html"),
        (status = 400, description = "Invalid AuthnRequest or unregistered SP", body = ErrorResponse),
        (status = 401, description = "Not signed in, or the request asks for a new sign-in", body = ErrorResponse),
        (status = 503, description = "Server is sealed", body = ErrorResponse),
    )
)]
pub async fn idp_sso_post(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    headers: HeaderMap,
    ctx: ClientContext,
    Form(form): Form<IdpSsoForm>,
) -> Result<Response, ApiError> {
    let (org_id, org_ref) = resolve_org(&state, &org).await?;
    let base = effective_base_url(&state, org_id).await?;
    let idp_entity_id = format!("{base}/saml/{org_ref}/idp");
    let authn_req = parse_authn_request_post(&form.saml_request)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    serve_idp_sso(
        &state,
        org_id,
        &idp_entity_id,
        &headers,
        &authn_req,
        Received {
            request: ReceivedRequest::Post {
                saml_request: &form.saml_request,
            },
            endpoint: &format!("{idp_entity_id}/sso"),
            relay_state: form.relay_state.as_deref(),
        },
        &ctx,
    )
    .await
}

/// SAML 2.0 IdP Single Logout endpoint (HTTP-Redirect binding).
#[utoipa::path(
    get,
    path = "/saml/{org}/idp/slo",
    security(()),
    tag = "saml",
    params(
        ("org" = String, Path, description = "Organization UUID or slug"),
        ("SAMLRequest" = String, Query, description = "DEFLATE + base64 encoded LogoutRequest"),
        ("RelayState" = Option<String>, Query, description = "Opaque SP RelayState"),
    ),
    responses(
        (status = 200, description = "Auto-submit HTTP-POST form containing signed LogoutResponse", content_type = "text/html"),
        (status = 400, description = "Invalid LogoutRequest or unregistered SP", body = ErrorResponse),
    )
)]
pub async fn idp_slo_get(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    headers: HeaderMap,
    Query(query): Query<IdpSsoQuery>,
    RawQuery(raw_query): RawQuery,
) -> Result<Response, ApiError> {
    let (org_id, org_ref) = resolve_org(&state, &org).await?;
    let base = effective_base_url(&state, org_id).await?;
    let idp_entity_id = format!("{base}/saml/{org_ref}/idp");
    let logout_req = parse_logout_request_redirect(&query.saml_request)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    serve_idp_slo(
        &state,
        org_id,
        &idp_entity_id,
        &headers,
        &logout_req,
        Received {
            request: ReceivedRequest::Redirect {
                query: raw_query.as_deref().unwrap_or_default(),
            },
            endpoint: &format!("{idp_entity_id}/slo"),
            relay_state: query.relay_state.as_deref(),
        },
    )
    .await
}

/// SAML 2.0 IdP Single Logout endpoint (HTTP-POST binding).
#[utoipa::path(
    post,
    path = "/saml/{org}/idp/slo",
    security(()),
    tag = "saml",
    params(("org" = String, Path, description = "Organization UUID or slug")),
    responses(
        (status = 200, description = "Auto-submit HTTP-POST form containing signed LogoutResponse", content_type = "text/html"),
        (status = 400, description = "Invalid LogoutRequest or unregistered SP", body = ErrorResponse),
    )
)]
pub async fn idp_slo_post(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    headers: HeaderMap,
    Form(form): Form<IdpSsoForm>,
) -> Result<Response, ApiError> {
    let (org_id, org_ref) = resolve_org(&state, &org).await?;
    let base = effective_base_url(&state, org_id).await?;
    let idp_entity_id = format!("{base}/saml/{org_ref}/idp");
    let logout_req = parse_logout_request_post(&form.saml_request)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    serve_idp_slo(
        &state,
        org_id,
        &idp_entity_id,
        &headers,
        &logout_req,
        Received {
            request: ReceivedRequest::Post {
                saml_request: &form.saml_request,
            },
            endpoint: &format!("{idp_entity_id}/slo"),
            relay_state: form.relay_state.as_deref(),
        },
    )
    .await
}

// ── Keycloak-compatible realm aliases ────────────────────────────────────

/// Serve `GET /realms/{realm}/protocol/saml/descriptor`.
pub(crate) async fn serve_realm_idp_metadata(
    state: &HekatekeyState,
    _realm: &Realm,
    realm_issuer: &str,
) -> Response {
    let sso_url = format!("{realm_issuer}/protocol/saml");
    match serve_idp_metadata(state, realm_issuer, &sso_url, None).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

/// Serve `GET|POST /realms/{realm}/protocol/saml`.
pub(crate) async fn serve_realm_idp_sso(
    state: &HekatekeyState,
    realm: &Realm,
    realm_issuer: &str,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let ctx = ClientContext {
        ip: None,
        user_agent: parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    };
    let (saml_req_raw, relay_state, is_post) = match parts.method {
        Method::GET => {
            let query = parts.uri.query().unwrap_or("");
            let mut saml_req = None;
            let mut relay = None;
            for (k, v) in form_urlencoded::parse(query.as_bytes()) {
                if k == "SAMLRequest" {
                    saml_req = Some(v.into_owned());
                } else if k == "RelayState" {
                    relay = Some(v.into_owned());
                }
            }
            let Some(req) = saml_req else {
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "missing SAMLRequest query parameter",
                )
                .into_response();
            };
            (req, relay, false)
        }
        Method::POST => {
            let Ok(bytes) = to_bytes(body, MAX_SAML_FORM_BYTES).await else {
                return ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "SAMLRequest form body too large",
                )
                .into_response();
            };
            let mut saml_req = None;
            let mut relay = None;
            for (k, v) in form_urlencoded::parse(&bytes) {
                if k == "SAMLRequest" {
                    saml_req = Some(v.into_owned());
                } else if k == "RelayState" {
                    relay = Some(v.into_owned());
                }
            }
            let Some(req) = saml_req else {
                return ApiError::new(StatusCode::BAD_REQUEST, "missing SAMLRequest form field")
                    .into_response();
            };
            (req, relay, true)
        }
        _ => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
    };

    let parsed = if is_post {
        parse_authn_request_post(&saml_req_raw)
    } else {
        parse_authn_request_redirect(&saml_req_raw)
    };
    let authn_req = match parsed {
        Ok(r) => r,
        Err(e) => return ApiError::new(StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    match serve_idp_sso(
        state,
        realm.org_id,
        realm_issuer,
        &parts.headers,
        &authn_req,
        Received {
            request: if is_post {
                ReceivedRequest::Post {
                    saml_request: &saml_req_raw,
                }
            } else {
                ReceivedRequest::Redirect {
                    query: parts.uri.query().unwrap_or_default(),
                }
            },
            endpoint: &format!("{realm_issuer}/protocol/saml"),
            relay_state: relay_state.as_deref(),
        },
        &ctx,
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

// ── Shared IdP implementation ────────────────────────────────────────────

async fn serve_idp_metadata(
    state: &HekatekeyState,
    entity_id: &str,
    sso_url: &str,
    slo_url: Option<&str>,
) -> Result<Response, ApiError> {
    let signer = state.saml.signer_for(state, entity_id).await?;
    let xml = generate_idp_metadata(entity_id, sso_url, slo_url, signer.cert_pem())
        .map_err(|e| internal_error("generating IdP metadata", e))?;
    let mut response = (StatusCode::OK, xml).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
    );
    Ok(response)
}

/// How a request reached the identity provider.
struct Received<'a> {
    request: ReceivedRequest<'a>,
    /// The published URL of the endpoint it was sent to.
    endpoint: &'a str,
    relay_state: Option<&'a str>,
}

impl Received<'_> {
    /// Check the request against what the Service Provider registered. With a
    /// certificate, every request must be signed and say where it was sent.
    fn verify(&self, sp: &SamlServiceProvider, destination: Option<&str>) -> Result<(), ApiError> {
        let refused = |message: String| ApiError::new(StatusCode::BAD_REQUEST, message);
        if destination.is_some_and(|destination| destination != self.endpoint) {
            return Err(refused("the request's Destination is another URL".into()));
        }
        let Some(cert) = sp.sp_x509_cert_pem.as_deref() else {
            return Ok(());
        };
        let key = extract_public_key_from_pem(cert)
            .map_err(|e| internal_error("reading the SAML Service Provider's certificate", e))?;
        verify_request_signature(self.request, &key).map_err(|e| refused(e.to_string()))?;
        if destination.is_none() {
            return Err(refused("a signed request must have a Destination".into()));
        }
        Ok(())
    }
}

async fn serve_idp_sso(
    state: &HekatekeyState,
    org_id: Uuid,
    idp_entity_id: &str,
    headers: &HeaderMap,
    authn_req: &ParsedAuthnRequest,
    received: Received<'_>,
    ctx: &ClientContext,
) -> Result<Response, ApiError> {
    // 1. Validate registered, enabled SP client matching AuthnRequest Issuer.
    let sp = state
        .saml
        .store
        .get_service_provider_by_entity_id(org_id, &authn_req.issuer)
        .await
        .map_err(|e| internal_error("loading SAML SP client", e))?
        .filter(|c| c.enabled)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "unregistered or disabled SAML Service Provider",
            )
        })?;

    received.verify(&sp, authn_req.destination.as_deref())?;

    // If the AuthnRequest names an AssertionConsumerServiceURL, it MUST match the registered acs_url.
    if let Some(req_acs) = authn_req.acs_url.as_deref() {
        if req_acs != sp.acs_url {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "AuthnRequest AssertionConsumerServiceURL does not match registered ACS URL",
            ));
        }
    }

    // 2. Authenticate active browser session belonging to `org_id`.
    let now = Utc::now();
    let (user_id, session_id) = authenticate_org_session(state, org_id, headers, now).await?;
    let authentication = state
        .provider
        .oidc
        .session_authentication(session_id)
        .await
        .map_err(|e| internal_error("reading the session's authentication", e))?
        .ok_or_else(ApiError::unauthorized)?;
    // ForceAuthn: a sign-in from before the request does not count.
    if authn_req.force_authn {
        let requested = authn_req.issue_instant.ok_or_else(|| {
            ApiError::new(StatusCode::BAD_REQUEST, "ForceAuthn needs an IssueInstant")
        })?;
        if authentication.auth_time + Duration::seconds(DEFAULT_SAML_CLOCK_SKEW_SECONDS) < requested
        {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "the application asks you to sign in again",
            ));
        }
    }
    let authn_context = if authentication.amr.iter().any(|method| method == "pwd") {
        AUTHN_CONTEXT_PASSWORD_PROTECTED
    } else {
        AUTHN_CONTEXT_UNSPECIFIED
    };

    // 3. Load user, profile, and direct org groups.
    let user = state
        .orgs
        .get_user(user_id)
        .await
        .map_err(|e| internal_error("loading user for SAML assertion", e))?;
    let profile = state
        .provider
        .oidc
        .user_profile(user_id)
        .await
        .ok()
        .flatten();
    let groups: Vec<String> = state
        .storage
        .groups
        .list_groups_for_user(org_id, user_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|g| g.name)
        .collect();

    // 4. Sign SAML 2.0 Response / Assertion using HekateKey's sealed RS256 signing key.
    let signer = state.saml.signer_for(state, idp_entity_id).await?;
    let name_id_format = authn_req
        .name_id_policy_format
        .as_deref()
        .unwrap_or(&sp.name_id_format);
    let name_id = if name_id_format.contains("persistent") {
        user_id.to_string()
    } else {
        user.email.clone()
    };
    let session_index = session_index(session_id);
    let given_name = profile.as_ref().and_then(|p| p.given_name.as_deref());
    let surname = profile.as_ref().and_then(|p| p.family_name.as_deref());
    let display_name = profile
        .as_ref()
        .and_then(|p| p.name.as_deref())
        .or(user.display_name.as_deref());

    let built = build_signed_saml_response(
        &SamlResponseBuildParams {
            idp_entity_id,
            sp_entity_id: &sp.entity_id,
            acs_url: &sp.acs_url,
            in_response_to: Some(&authn_req.id),
            name_id: &name_id,
            name_id_format,
            session_index: &session_index,
            email: Some(&user.email),
            given_name,
            surname,
            display_name,
            groups: &groups,
            sign_response: sp.sign_response,
            sign_assertion: sp.sign_assertion,
            now,
            authn_instant: authentication.auth_time,
            authn_context,
            assertion_ttl: Duration::minutes(ASSERTION_TTL_MINUTES),
        },
        &signer,
    )
    .map_err(|e| internal_error("signing SAML Response", e))?;

    audit_saml(
        state,
        AuditEventType::SamlAssertionIssued,
        org_id,
        Some(user_id),
        Some(user_id),
        ctx,
        json!({
            "clientId": sp.id,
            "spEntityId": sp.entity_id,
            "assertionId": built.assertion_id,
            "inResponseTo": authn_req.id,
        }),
    )
    .await;

    // 5. Render auto-submit HTTP-POST form with Zero-JS fallback button and strict CSP.
    let nonce = random_nonce();
    let html = render_post_binding_html(
        &sp.acs_url,
        "SAMLResponse",
        &built.base64,
        received.relay_state,
        &nonce,
    );
    let csp = post_binding_csp(&sp.acs_url, &nonce);

    let mut response = (StatusCode::OK, html).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, v);
    }
    response
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    no_store(&mut response);
    Ok(response)
}

/// The `SessionIndex` a Service Provider sees: a one-way reference, since the
/// session id itself is what the session cookie holds.
fn session_index(session_id: Uuid) -> String {
    format!("_{}", session_ref(session_id).simple())
}

async fn serve_idp_slo(
    state: &HekatekeyState,
    org_id: Uuid,
    idp_entity_id: &str,
    headers: &HeaderMap,
    logout_req: &ParsedLogoutRequest,
    received: Received<'_>,
) -> Result<Response, ApiError> {
    let sp = state
        .saml
        .store
        .get_service_provider_by_entity_id(org_id, &logout_req.issuer)
        .await
        .map_err(|e| internal_error("loading SAML SP client for SLO", e))?
        .filter(|c| c.enabled)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "unregistered or disabled SAML Service Provider",
            )
        })?;
    received.verify(&sp, logout_req.destination.as_deref())?;
    let slo_url = sp.slo_url.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "SAML Service Provider has no configured sloUrl",
        )
    })?;

    // End the browser's session when its SessionIndex is the one named, which
    // only a Service Provider that signed the user in knows. Any other session
    // stays.
    let mut ended = false;
    if let Some(session_id) =
        cookie_value(headers, SESSION_COOKIE).and_then(|raw| Uuid::parse_str(raw).ok())
    {
        if let Ok(session) = state.sessions.get_session(session_id).await {
            if session.org_id == org_id
                && logout_req.session_index == Some(session_index(session_id))
            {
                state
                    .sessions
                    .revoke_session(session_id)
                    .await
                    .map_err(|e| internal_error("ending the session", e))?;
                ended = true;
            }
        }
    }

    let signer = state.saml.signer_for(state, idp_entity_id).await?;
    let built =
        build_signed_logout_response(idp_entity_id, slo_url, &logout_req.id, Utc::now(), &signer)
            .map_err(|e| internal_error("signing SAML LogoutResponse", e))?;

    let settings = state.org_settings(org_id).await?;
    let nonce = random_nonce();
    let html = render_post_binding_html(
        slo_url,
        "SAMLResponse",
        &built.base64,
        received.relay_state,
        &nonce,
    );
    let csp = post_binding_csp(slo_url, &nonce);

    let mut response = (StatusCode::OK, html).into_response();
    if ended {
        response
            .headers_mut()
            .append(header::SET_COOKIE, clear_session_cookie(&settings.auth));
    }
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, v);
    }
    response
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    no_store(&mut response);
    Ok(response)
}

async fn authenticate_org_session(
    state: &HekatekeyState,
    org_id: Uuid,
    headers: &HeaderMap,
    now: chrono::DateTime<Utc>,
) -> Result<(Uuid, Uuid), ApiError> {
    let session_id = cookie_value(headers, SESSION_COOKIE)
        .and_then(|raw| Uuid::parse_str(raw).ok())
        .ok_or_else(ApiError::unauthorized)?;
    let session = state
        .sessions
        .get_session(session_id)
        .await
        .map_err(|_| ApiError::unauthorized())?;
    if !is_session_active(&session, now) || session.org_id != org_id {
        return Err(ApiError::unauthorized());
    }
    let membership = state
        .orgs
        .get_membership(org_id, session.user_id)
        .await
        .map_err(|_| ApiError::unauthorized())?;
    if membership.status != MemberStatus::Active
        || access_blocked(state, Some(session.user_id), org_id).await?
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "account or organization access is suspended",
        ));
    }
    Ok((session.user_id, session.session_id))
}
