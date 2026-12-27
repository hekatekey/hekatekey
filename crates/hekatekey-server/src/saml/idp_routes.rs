//! Phase 2 — SAML 2.0 Identity Provider (IdP) HTTP endpoints:
//! - `GET /saml/{org}/idp/metadata`, `GET|POST /saml/{org}/idp/sso` and
//!   `GET|POST /saml/{org}/idp/slo`
//! - Keycloak's: `GET /realms/{realm}/protocol/saml/descriptor`,
//!   `GET|POST /realms/{realm}/protocol/saml` for every message, and
//!   `GET /realms/{realm}/protocol/saml/clients/{url-name}` for a sign-in no
//!   Service Provider asked for

use axum::body::to_bytes;
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use hekatekey_identity::saml::authn_context::AuthnContext;
use hekatekey_identity::saml::idp::{
    parse_authn_request_xml, verify_message_signature, ReceivedRequest,
};
use hekatekey_identity::saml::logout::{check_issue_instant, is_logout_request};
use hekatekey_identity::saml::metadata::generate_idp_metadata;
use hekatekey_identity::saml::models::SamlServiceProvider;
use hekatekey_identity::saml::name_id::answer_format;
use hekatekey_identity::saml::xmldsig::extract_public_key_from_pem;
use hekatekey_identity::saml::{SamlError, BINDING_HTTP_POST, MAX_RELAY_STATE_BYTES};
use uuid::Uuid;

use super::sign_in::{self, Arrival, Refusal, SamlSignIn};
use super::{effective_base_url, logout, resolve_org};
use crate::auth::login_hardening::{enforce_oauth_rate_limit, ClientContext};
use crate::keycloak::Realm;
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError, ErrorResponse};

const MAX_SAML_FORM_BYTES: usize = 512 * 1024;

pub(super) fn refused(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, message)
}

pub(super) fn invalid(error: SamlError) -> ApiError {
    refused(error.to_string())
}

/// The identity provider of an organization, under one of its names.
pub(super) struct IdentityProvider {
    pub org_id: Uuid,
    pub entity_id: String,
    pub sso_url: String,
    pub slo_url: String,
}

impl IdentityProvider {
    async fn native(state: &HekatekeyState, org: &str) -> Result<Self, ApiError> {
        let (org_id, org_ref) = resolve_org(state, org).await?;
        let base = effective_base_url(state, org_id).await?;
        let entity_id = format!("{base}/saml/{org_ref}/idp");
        Ok(IdentityProvider {
            org_id,
            sso_url: format!("{entity_id}/sso"),
            slo_url: format!("{entity_id}/slo"),
            entity_id,
        })
    }

    fn realm(realm: &Realm, issuer: &str) -> Self {
        let endpoint = format!("{issuer}/protocol/saml");
        IdentityProvider {
            org_id: realm.org_id,
            entity_id: issuer.to_string(),
            sso_url: endpoint.clone(),
            slo_url: endpoint,
        }
    }
}

/// A message as it reached an endpoint.
pub(super) struct Message {
    /// `SAMLRequest` or `SAMLResponse`.
    parameter: &'static str,
    encoded: String,
    /// The raw query, which a redirect's signature covers; `None` for a form.
    query: Option<String>,
    pub relay_state: Option<String>,
    idp_hint: Option<String>,
}

/// `kc_idp_hint` in the URL a sign-in starts at: the identity provider to go
/// to instead of the sign-in page.
fn idp_hint(uri: &axum::http::Uri) -> Option<String> {
    form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .find(|(name, _)| name == "kc_idp_hint")
        .and_then(|(_, value)| crate::broker::parse_hint(&value))
}

enum ReadMessage {
    Ready(Message, HeaderMap, ClientContext),
    RateLimited(Response),
}

impl Message {
    /// Read the one message of `request`, and who sent it, after enforcing the
    /// OAuth/SAML endpoint rate limit.
    async fn read(
        state: &HekatekeyState,
        rate_limit_scope: &'static str,
        request: Request,
    ) -> Result<ReadMessage, ApiError> {
        let (mut parts, body) = request.into_parts();
        let ctx = ClientContext::from_request_parts(&mut parts, state)
            .await
            .map_err(|_| refused("the request has no usable client address"))?;
        if let Some(refused) = enforce_oauth_rate_limit(state, rate_limit_scope, &ctx).await {
            return Ok(ReadMessage::RateLimited(refused));
        }
        let (query, form) = match parts.method {
            Method::GET => (
                Some(parts.uri.query().unwrap_or_default().to_string()),
                None,
            ),
            Method::POST => {
                let bytes = to_bytes(body, MAX_SAML_FORM_BYTES).await.map_err(|_| {
                    ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "the SAML message is too large",
                    )
                })?;
                (None, Some(bytes))
            }
            _ => {
                return Err(ApiError::new(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "SAML messages come by GET or POST",
                ))
            }
        };
        let pairs = form.as_deref().or(query.as_deref().map(str::as_bytes));
        let (mut message, mut relay_state) = (None, None);
        for (name, value) in form_urlencoded::parse(pairs.unwrap_or_default()) {
            let repeated = match name.as_ref() {
                "SAMLRequest" => message
                    .replace(("SAMLRequest", value.into_owned()))
                    .is_some(),
                "SAMLResponse" => message
                    .replace(("SAMLResponse", value.into_owned()))
                    .is_some(),
                "RelayState" => relay_state.replace(value.into_owned()).is_some(),
                _ => false,
            };
            if repeated {
                return Err(refused("one SAML message at a time"));
            }
        }
        let (parameter, encoded) =
            message.ok_or_else(|| refused("missing SAMLRequest or SAMLResponse"))?;
        check_relay_state(relay_state.as_deref())?;
        let message = Message {
            parameter,
            encoded,
            query,
            relay_state,
            idp_hint: idp_hint(&parts.uri),
        };
        Ok(ReadMessage::Ready(message, parts.headers, ctx))
    }

    fn received(&self) -> ReceivedRequest<'_> {
        match &self.query {
            Some(query) => ReceivedRequest::Redirect { query },
            None => ReceivedRequest::Post {
                saml_request: &self.encoded,
            },
        }
    }

    pub fn is_response(&self) -> bool {
        self.parameter == "SAMLResponse"
    }

    pub fn is_redirect(&self) -> bool {
        self.query.is_some()
    }

    pub fn xml(&self) -> Result<String, ApiError> {
        self.received().xml(&self.encoded).map_err(invalid)
    }

    /// Check the message against what the Service Provider registered: when
    /// its messages must be signed, this one is, by its certificate, and says
    /// it was sent to `endpoint`.
    pub fn verify(
        &self,
        sp: &SamlServiceProvider,
        endpoint: &str,
        destination: Option<&str>,
    ) -> Result<(), ApiError> {
        if destination.is_some_and(|destination| destination != endpoint) {
            return Err(refused("the message's Destination is another URL"));
        }
        if !sp.requires_signature() {
            return Ok(());
        }
        let certificate = sp.sp_x509_cert_pem.as_deref().ok_or_else(|| {
            refused("the Service Provider must sign its messages and has no certificate")
        })?;
        let key = extract_public_key_from_pem(certificate)
            .map_err(|e| internal_error("reading the SAML Service Provider's certificate", e))?;
        verify_message_signature(self.received(), self.parameter, &key).map_err(invalid)?;
        if destination.is_none() {
            return Err(refused("a signed message must have a Destination"));
        }
        Ok(())
    }
}

/// `RelayState` is the Service Provider's, returned as it came: bounded, and
/// never where the browser is sent.
fn check_relay_state(relay_state: Option<&str>) -> Result<(), ApiError> {
    if relay_state.is_some_and(|state| state.len() > MAX_RELAY_STATE_BYTES) {
        return Err(refused(format!(
            "RelayState is longer than {MAX_RELAY_STATE_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Publish SAML 2.0 Identity Provider metadata XML for an organization. It has
/// a signing `KeyDescriptor` for every SAML signing key that is not retired,
/// the one that signs first.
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
    let idp = IdentityProvider::native(&state, &org).await?;
    serve_idp_metadata(&state, &idp, false).await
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
        (status = 200, description = "Auto-submit HTTP-POST form containing signed SAMLResponse: an assertion, or why there is none", content_type = "text/html"),
        (status = 303, description = "To the sign-in pages, which end in the same form"),
        (status = 400, description = "Invalid AuthnRequest or unregistered SP", body = ErrorResponse),
        (status = 503, description = "Server is sealed", body = ErrorResponse),
    )
)]
pub async fn idp_sso_get(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    let (message, headers, ctx) = match Message::read(&state, "saml-idp-sso", request).await? {
        ReadMessage::Ready(message, headers, ctx) => (message, headers, ctx),
        ReadMessage::RateLimited(response) => return Ok(response),
    };
    let idp = IdentityProvider::native(&state, &org).await?;
    single_sign_on(&state, &idp, &message, &headers, &ctx).await
}

/// SAML 2.0 IdP Single Sign-On endpoint (HTTP-POST binding).
#[utoipa::path(
    post,
    path = "/saml/{org}/idp/sso",
    security(()),
    tag = "saml",
    params(("org" = String, Path, description = "Organization UUID or slug")),
    responses(
        (status = 200, description = "Auto-submit HTTP-POST form containing signed SAMLResponse: an assertion, or why there is none", content_type = "text/html"),
        (status = 303, description = "To the sign-in pages, which end in the same form"),
        (status = 400, description = "Invalid AuthnRequest or unregistered SP", body = ErrorResponse),
        (status = 503, description = "Server is sealed", body = ErrorResponse),
    )
)]
pub async fn idp_sso_post(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    let (message, headers, ctx) = match Message::read(&state, "saml-idp-sso", request).await? {
        ReadMessage::Ready(message, headers, ctx) => (message, headers, ctx),
        ReadMessage::RateLimited(response) => return Ok(response),
    };
    let idp = IdentityProvider::native(&state, &org).await?;
    single_sign_on(&state, &idp, &message, &headers, &ctx).await
}

/// SAML 2.0 IdP Single Logout endpoint (HTTP-Redirect binding).
#[utoipa::path(
    get,
    path = "/saml/{org}/idp/slo",
    security(()),
    tag = "saml",
    params(
        ("org" = String, Path, description = "Organization UUID or slug"),
        ("SAMLRequest" = Option<String>, Query, description = "DEFLATE + base64 encoded LogoutRequest"),
        ("SAMLResponse" = Option<String>, Query, description = "DEFLATE + base64 encoded LogoutResponse, answering this server's LogoutRequest"),
        ("RelayState" = Option<String>, Query, description = "Opaque SP RelayState"),
    ),
    responses(
        (status = 200, description = "Auto-submit HTTP-POST form: a LogoutRequest to the session's next Service Provider, or the LogoutResponse", content_type = "text/html"),
        (status = 303, description = "The same by the HTTP-Redirect binding"),
        (status = 400, description = "Invalid message, unregistered SP, or one without a logout URL", body = ErrorResponse),
    )
)]
pub async fn idp_slo_get(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    let (message, headers, ctx) = match Message::read(&state, "saml-idp-slo", request).await? {
        ReadMessage::Ready(message, headers, ctx) => (message, headers, ctx),
        ReadMessage::RateLimited(response) => return Ok(response),
    };
    let idp = IdentityProvider::native(&state, &org).await?;
    single_logout(&state, &idp, &message, &headers, &ctx).await
}

/// SAML 2.0 IdP Single Logout endpoint (HTTP-POST binding).
#[utoipa::path(
    post,
    path = "/saml/{org}/idp/slo",
    security(()),
    tag = "saml",
    params(("org" = String, Path, description = "Organization UUID or slug")),
    responses(
        (status = 200, description = "Auto-submit HTTP-POST form: a LogoutRequest to the session's next Service Provider, or the LogoutResponse", content_type = "text/html"),
        (status = 303, description = "The same by the HTTP-Redirect binding"),
        (status = 400, description = "Invalid message, unregistered SP, or one without a logout URL", body = ErrorResponse),
    )
)]
pub async fn idp_slo_post(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    let (message, headers, ctx) = match Message::read(&state, "saml-idp-slo", request).await? {
        ReadMessage::Ready(message, headers, ctx) => (message, headers, ctx),
        ReadMessage::RateLimited(response) => return Ok(response),
    };
    let idp = IdentityProvider::native(&state, &org).await?;
    single_logout(&state, &idp, &message, &headers, &ctx).await
}

// ── Keycloak's realm endpoints ───────────────────────────────────────────

/// Serve `GET /realms/{realm}/protocol/saml/descriptor`.
pub(crate) async fn serve_realm_idp_metadata(
    state: &HekatekeyState,
    realm: &Realm,
    realm_issuer: &str,
) -> Response {
    // Keycloak's descriptor asks for signed requests, and so do clients made
    // through its Admin API.
    let idp = IdentityProvider::realm(realm, realm_issuer);
    serve_idp_metadata(state, &idp, true)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

/// Serve `GET|POST /realms/{realm}/protocol/saml`, which takes every message.
pub(crate) async fn serve_realm_idp(
    state: &HekatekeyState,
    realm: &Realm,
    realm_issuer: &str,
    request: Request,
) -> Response {
    let idp = IdentityProvider::realm(realm, realm_issuer);
    let answer = async {
        let (message, headers, ctx) = match Message::read(state, "saml-realm-idp", request).await? {
            ReadMessage::Ready(message, headers, ctx) => (message, headers, ctx),
            ReadMessage::RateLimited(response) => return Ok(response),
        };
        if message.is_response() || is_logout_request(&message.xml()?).map_err(invalid)? {
            single_logout(state, &idp, &message, &headers, &ctx).await
        } else {
            single_sign_on(state, &idp, &message, &headers, &ctx).await
        }
    };
    answer.await.unwrap_or_else(IntoResponse::into_response)
}

/// Serve `GET /realms/{realm}/protocol/saml/clients/{url-name}`.
pub(crate) async fn serve_realm_idp_initiated(
    state: &HekatekeyState,
    realm: &Realm,
    realm_issuer: &str,
    url_name: &str,
    request: Request,
) -> Response {
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let idp = IdentityProvider::realm(realm, realm_issuer);
    let (mut parts, _) = request.into_parts();
    let answer = async {
        let ctx = ClientContext::from_request_parts(&mut parts, state)
            .await
            .map_err(|_| refused("the request has no usable client address"))?;
        if let Some(refused) = enforce_oauth_rate_limit(state, "saml-idp-initiated", &ctx).await {
            return Ok(refused);
        }
        let given = form_urlencoded::parse(parts.uri.query().unwrap_or_default().as_bytes())
            .find(|(name, value)| name == "RelayState" && !value.is_empty())
            .map(|(_, value)| value.into_owned());
        check_relay_state(given.as_deref())?;
        let sp = state
            .saml
            .store
            .get_service_provider_by_url_name(realm.org_id, url_name)
            .await
            .map_err(|e| internal_error("loading SAML SP client", e))?
            .filter(|sp| sp.enabled)
            .ok_or_else(unregistered)?;
        let sign_in = SamlSignIn {
            org_id: idp.org_id,
            idp_entity_id: idp.entity_id,
            sp_id: sp.id,
            sp_entity_id: sp.entity_id,
            acs_url: sp.acs_url,
            sp_x509_cert_pem: sp.sp_x509_cert_pem,
            request_id: None,
            name_id_format: sp.name_id_format,
            relay_state: given.or(sp.settings.idp_initiated_relay_state),
            force_authn: false,
            is_passive: false,
            authn_context: AuthnContext::default(),
        };
        let hint = idp_hint(&parts.uri);
        sign_in::begin(
            state,
            &parts.headers,
            &ctx,
            sign_in,
            Arrival::Redirect,
            hint,
        )
        .await
    };
    answer.await.unwrap_or_else(IntoResponse::into_response)
}

// ── Shared IdP implementation ────────────────────────────────────────────

fn unregistered() -> ApiError {
    refused("unregistered or disabled SAML Service Provider")
}

/// The enabled Service Provider that calls itself `entity_id`.
pub(super) async fn issuer(
    state: &HekatekeyState,
    org_id: Uuid,
    entity_id: &str,
) -> Result<SamlServiceProvider, ApiError> {
    state
        .saml
        .store
        .get_service_provider_by_entity_id(org_id, entity_id)
        .await
        .map_err(|e| internal_error("loading SAML SP client", e))?
        .filter(|sp| sp.enabled)
        .ok_or_else(unregistered)
}

async fn serve_idp_metadata(
    state: &HekatekeyState,
    idp: &IdentityProvider,
    want_requests_signed: bool,
) -> Result<Response, ApiError> {
    let certificates = state.saml.published_certificates(state, idp.org_id).await?;
    let certificates: Vec<&str> = certificates.iter().map(String::as_str).collect();
    let xml = generate_idp_metadata(
        &idp.entity_id,
        &idp.sso_url,
        Some(&idp.slo_url),
        want_requests_signed,
        &certificates,
    )
    .map_err(|e| internal_error("generating IdP metadata", e))?;
    let mut response = (StatusCode::OK, xml).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
    );
    Ok(response)
}

/// Answer an `AuthnRequest`: with an assertion, once the user signed in on
/// the hosted pages when that takes one.
async fn single_sign_on(
    state: &HekatekeyState,
    idp: &IdentityProvider,
    message: &Message,
    headers: &HeaderMap,
    ctx: &ClientContext,
) -> Result<Response, ApiError> {
    if message.is_response() {
        return Err(refused("this endpoint takes an AuthnRequest"));
    }
    let request = parse_authn_request_xml(&message.xml()?).map_err(invalid)?;
    let sp = issuer(state, idp.org_id, &request.issuer).await?;
    message.verify(&sp, &idp.sso_url, request.destination.as_deref())?;
    check_issue_instant(request.issue_instant, Utc::now()).map_err(invalid)?;
    if request
        .protocol_binding
        .as_deref()
        .is_some_and(|binding| binding != BINDING_HTTP_POST)
    {
        return Err(refused("responses only go by the HTTP-POST binding"));
    }
    let acs_url = match request.acs_url {
        Some(url) if !sp.accepts_acs(&url) => {
            return Err(refused(
                "AuthnRequest AssertionConsumerServiceURL does not match a registered ACS URL",
            ))
        }
        Some(url) => url,
        None => sp.acs_url.clone(),
    };
    let name_id_format =
        answer_format(&sp, request.name_id_policy_format.as_deref()).map_err(invalid)?;
    let chosen = match &request.authn_context {
        Some(requested) => requested.choose(),
        None => Some(AuthnContext::default()),
    };
    let arrival = if message.is_redirect() {
        Arrival::Redirect
    } else {
        Arrival::Post
    };
    let sign_in = SamlSignIn {
        org_id: idp.org_id,
        idp_entity_id: idp.entity_id.clone(),
        sp_id: sp.id,
        sp_entity_id: sp.entity_id,
        acs_url,
        sp_x509_cert_pem: sp.sp_x509_cert_pem,
        request_id: Some(request.id),
        name_id_format,
        relay_state: message.relay_state.clone(),
        force_authn: request.force_authn,
        is_passive: request.is_passive,
        authn_context: chosen.clone().unwrap_or_default(),
    };
    if chosen.is_none() {
        return sign_in::refuse(state, ctx, &sign_in, Refusal::NoAuthnContext).await;
    }
    let hint = message.idp_hint.clone();
    sign_in::begin(state, headers, ctx, sign_in, arrival, hint).await
}

/// Take a `LogoutRequest`, or the answer to one of this server's.
async fn single_logout(
    state: &HekatekeyState,
    idp: &IdentityProvider,
    message: &Message,
    headers: &HeaderMap,
    ctx: &ClientContext,
) -> Result<Response, ApiError> {
    if message.is_response() {
        logout::answered(state, idp, message).await
    } else {
        logout::requested(state, idp, message, headers, ctx).await
    }
}
