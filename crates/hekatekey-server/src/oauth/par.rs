//! `POST /oauth/par`: pushed authorization requests (RFC 9126).
//!
//! A client pushes the parameters of an authorization request straight to
//! this endpoint, authenticated as at the token endpoint, and gets back a
//! `request_uri` to send the browser to the authorization endpoint with —
//! nothing else of the request travels through the browser.
//!
//! 1. The body is `application/x-www-form-urlencoded`; a parameter may
//!    appear at most once (`resource` excepted), and credentials in the
//!    query string are refused (RFC 6749 §2.3.1).
//! 2. `request_uri` is refused: a pushed request cannot point at another
//!    one (RFC 9126 §2.1).
//! 3. The client authenticates with whatever it registered
//!    (`crate::clients::authenticator`; a JWT assertion may name the
//!    issuer, the token endpoint or this endpoint as `aud`, RFC 9126 §2).
//!    A public client presents its `client_id` only.
//! 4. A `DPoP` proof for `POST {issuer}/oauth/par` is checked like one at
//!    the token endpoint and binds the eventual code to its key as if
//!    `dpop_jkt` had been sent; a `dpop_jkt` that names another key is
//!    refused (RFC 9449 §10.1).
//! 5. With `request`, the parameters are the signed request object's only
//!    (RFC 9126 §3, RFC 9101); its `client_id` must be the authenticated
//!    client's. Without one, the form's parameters minus the client
//!    authentication ones. A client (or server) that requires signed
//!    request objects must send one (`invalid_request`, RFC 9126 §2.3).
//! 6. The request is validated exactly as the authorization endpoint would
//!    ([`super::authorize::parse_request`]): client, redirect URI, response
//!    type and mode, scopes, PKCE, `resource`, `organization`, …
//! 7. `201 Created` with `request_uri` and `expires_in`; every error is
//!    RFC 6749 §5.2 JSON (`400`, `401` for the client, `429` when rate
//!    limited, `413` for an oversized body, `405` for anything but POST).
//!
//! The authorization endpoint later resolves the `request_uri`: bound to
//! the client that pushed it, expiring, single use (see
//! `hekatekey_identity::par`).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use hekatekey_identity::par::{generate_request_uri, hash_request_uri, PushedRequest};
use serde::Serialize;
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use super::authorize::{parse_request, Origin, Rejection};
use super::params::Params;
use crate::auth::dpop::{proof_error, ProofSite};
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::token_routes::{set_dpop_nonce, token_config, OAuthError, OAuthErrorBody};
use crate::auth::HekatekeyState;
use crate::clients::authenticator::{authenticate, AuthEndpoint, PresentedCredentials};
use crate::clients::jwt_bearer::client_auth_error;
use crate::mtls::PresentedCertificate;
use crate::ErrorResponse;

/// The endpoint's path.
pub const PAR_PATH: &str = "/oauth/par";

/// Parameters that authenticate the client rather than describe the
/// authorization request: never stored with it.
const CLIENT_AUTH_PARAMETERS: [&str; 3] =
    ["client_secret", "client_assertion", "client_assertion_type"];

/// `201 Created` body (RFC 9126 §2.2).
#[derive(Serialize, ToSchema)]
pub struct PushedAuthorizationResponse {
    /// `urn:ietf:params:oauth:request_uri:<reference>`: send it to the
    /// authorization endpoint with `client_id`.
    pub request_uri: String,
    /// Seconds the `request_uri` stays usable.
    pub expires_in: i64,
}

/// An authorization-request rejection as the endpoint's JSON error.
fn rejection_error(rejection: Rejection) -> OAuthError {
    match rejection {
        Rejection::Page {
            code,
            description_key,
        } => OAuthError::new(
            StatusCode::BAD_REQUEST,
            code,
            crate::ui::i18n::english(description_key).unwrap_or("invalid request"),
        ),
        Rejection::Client(error) => OAuthError::new(
            StatusCode::BAD_REQUEST,
            error.error,
            super::authorize::sanitize_description(&error.description),
        ),
        // A pushed request never approves a device; kept total.
        Rejection::Device { error, .. } => OAuthError::new(
            StatusCode::BAD_REQUEST,
            error,
            "the device authorization was not approved",
        ),
        // Nor does one come from a SAML Service Provider.
        Rejection::Saml { .. } => OAuthError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "not an authorization request",
        ),
        Rejection::Server(e) => OAuthError::server("validating a pushed request", e.message()),
    }
}

/// The pushed authorization request endpoint (RFC 9126). See the module
/// doc comment.
#[utoipa::path(
    post,
    path = "/oauth/par",
    security(()),
    tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
        description = "The authorization request's parameters (or `request`, a signed request object) and the client's authentication"),
    responses(
        (status = 201, description = "Stored; send the browser to the authorization endpoint with `client_id` and this `request_uri`", body = PushedAuthorizationResponse),
        (status = 400, description = "invalid_request, invalid_request_object, invalid_scope, invalid_target, invalid_dpop_proof, use_dpop_nonce, unauthorized_client, unsupported_response_type …", body = OAuthErrorBody),
        (status = 401, description = "invalid_client", body = OAuthErrorBody),
        (status = 404, description = "OAuth is not configured", body = ErrorResponse),
        (status = 429, description = "Too many requests from this address", body = ErrorResponse),
    )
)]
pub async fn pushed_authorization_request(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    certificate: PresentedCertificate,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    if let Some(refused) =
        login_hardening::enforce_oauth_rate_limit(&state, "oauth-par", &client_ctx).await
    {
        return refused;
    }
    let config = match token_config(&state, None).await {
        Ok(Some(config)) => config,
        Ok(None) => return crate::ApiError::new(
            StatusCode::NOT_FOUND,
            "OAuth is not configured on this deployment: set the `issuer` or `publicUrl` setting",
        )
        .into_response(),
        Err(e) => return e.into_response(),
    };
    let nonce = state.dpop.fresh_nonce(&config);
    let result = push(
        &state,
        &client_ctx,
        &config,
        &headers,
        &uri,
        &body,
        certificate,
    )
    .await;
    let mut response = match result {
        Ok(created) => {
            let mut response = (StatusCode::CREATED, Json(created)).into_response();
            super::no_store(&mut response);
            response
        }
        Err(e) => e.into_response(),
    };
    set_dpop_nonce(&mut response, nonce);
    response
}

async fn push(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    config: &crate::auth::token_routes::TokenConfig,
    headers: &HeaderMap,
    uri: &Uri,
    body: &[u8],
    certificate: PresentedCertificate,
) -> Result<PushedAuthorizationResponse, OAuthError> {
    // 1. The form.
    if let Some(query) = uri.query() {
        let query = Params::parse(query.as_bytes());
        if CLIENT_AUTH_PARAMETERS
            .iter()
            .any(|name| !query.all(name).is_empty())
        {
            return Err(OAuthError::invalid_request(
                "credentials must be sent in the request body, never in the URL",
            ));
        }
    }
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !is_form {
        return Err(OAuthError::invalid_request(
            "the body must be application/x-www-form-urlencoded",
        ));
    }
    let form = Params::parse(body);
    if let Some(name) = form.first_repeated(&["resource"]) {
        return Err(OAuthError::invalid_request(format!(
            "`{name}` appears more than once"
        )));
    }
    let get = |name: &str| form.get(name).ok().flatten();

    // 2. No request_uri (RFC 9126 §2.1).
    if form.all("request_uri").iter().any(|v| !v.is_empty()) {
        return Err(OAuthError::invalid_request(
            "request_uri must not be sent to the pushed authorization request endpoint",
        ));
    }

    // 3. The client.
    let credentials = PresentedCredentials::from_request(
        headers,
        get("client_id"),
        get("client_secret"),
        get("client_assertion_type"),
        get("client_assertion"),
    )
    .map_err(client_auth_error)?
    .with_certificate(certificate.0.clone())
    .with_client_context(client_ctx.clone());
    if credentials.is_empty() {
        return Err(OAuthError::invalid_client(false));
    }
    let authenticated = authenticate(state, &credentials, AuthEndpoint::PushedAuthorization)
        .await
        .map_err(client_auth_error)?;
    let client = authenticated.client.clone();
    let profile = authenticated.profile;

    // 4. DPoP (RFC 9449 §10.1).
    let proof = state
        .dpop
        .verify(
            config,
            headers,
            "POST",
            PAR_PATH,
            None,
            ProofSite::TokenEndpoint,
        )
        .await
        .map_err(|e| proof_error(&e, state.dpop.fresh_nonce(config)))?;
    if profile.is_fapi()
        && proof
            .as_ref()
            .is_some_and(|proof| !crate::fapi::is_fapi_algorithm_name(proof.alg.as_str()))
    {
        return Err(OAuthError::dpop_required(
            "under the FAPI 2.0 profile DPoP proofs are signed with PS256, ES256 or EdDSA",
        ));
    }

    // 5. The request's parameters.
    let (mut parameters, signed): (Vec<(String, String)>, bool) =
        match get("request") {
            Some(object) => {
                let verified = crate::clients::request_object::verify_authorization_request_under(
                    state,
                    &client,
                    Some(&client.client_id),
                    Some(object),
                    None,
                    profile,
                    false,
                )
                .await
                .map_err(|e| OAuthError::new(StatusCode::BAD_REQUEST, e.code(), e.description()))?
                .ok_or_else(|| OAuthError::invalid_request("the request object is missing"))?;
                let pairs = verified
                    .parameters
                    .keys()
                    .filter_map(|name| verified.get(name).map(|value| (name.clone(), value)))
                    .filter(|(name, _)| name != "request" && name != "request_uri")
                    .collect();
                (pairs, true)
            }
            // FAPI 2.0 Message Signing §5.3.1: a signed request object only.
            None if profile.signs_messages() => return Err(OAuthError::invalid_request(
                "under FAPI 2.0 Message Signing the pushed request must be a signed request object",
            )),
            None => (
                form.pairs()
                    .iter()
                    .filter(|(name, value)| {
                        !value.is_empty() && !CLIENT_AUTH_PARAMETERS.contains(&name.as_str())
                    })
                    .cloned()
                    .collect(),
                false,
            ),
        };
    if let Some((_, named)) = parameters.iter().find(|(name, _)| name == "client_id") {
        if *named != client.client_id {
            return Err(OAuthError::invalid_request(
                "client_id does not name the authenticated client",
            ));
        }
    } else {
        parameters.push(("client_id".to_string(), client.client_id.clone()));
    }
    if let Some(proof) = &proof {
        match parameters.iter().find(|(name, _)| name == "dpop_jkt") {
            Some((_, jkt)) if *jkt != proof.jkt => {
                return Err(OAuthError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_dpop_proof",
                    "dpop_jkt does not match the key of the DPoP proof",
                ))
            }
            Some(_) => {}
            None => parameters.push(("dpop_jkt".to_string(), proof.jkt.clone())),
        }
    }

    // FAPI 2.0 §5.3.2.2-6: redirect_uri is required.
    if profile.is_fapi()
        && !parameters
            .iter()
            .any(|(name, v)| name == "redirect_uri" && !v.is_empty())
    {
        return Err(OAuthError::invalid_request(
            "under the FAPI 2.0 profile the pushed request must carry redirect_uri",
        ));
    }

    // 6. Validate as the authorization endpoint will.
    parse_request(
        state,
        config,
        Params::from_pairs(parameters.clone()),
        headers,
        Origin::Pushed {
            client: Box::new(client.clone()),
            signed,
            profile,
        },
    )
    .await
    .map_err(rejection_error)?;

    // 7. Store and answer. On a realm, parRequestUriLifespan from 1 to 599
    // seconds is this request's lifetime. A blank, a non-integer, or a
    // value outside that range leaves the deployment's. A native push has
    // no realm, so it keeps the deployment's. Never 600 seconds or more.
    let deployment = state
        .global_settings()
        .await
        .map_err(|e| OAuthError::server("loading settings", e.message()))?
        .oauth
        .pushed_request_ttl;
    let ttl = match realm_par_lifespan(state, client.org_id).await? {
        Some(seconds) => chrono::Duration::seconds(seconds),
        None => deployment,
    };
    let request_uri = generate_request_uri();
    let now = Utc::now();
    state
        .provider
        .pushed
        .create_pushed_request(&PushedRequest {
            request_uri_hash: hash_request_uri(&request_uri),
            client_id: client.client_id.clone(),
            parameters,
            signed,
            created_at: now,
            expires_at: now + ttl,
            consumed_at: None,
        })
        .await
        .map_err(|e| OAuthError::server("storing a pushed request", e))?;
    maybe_purge(state);
    Ok(PushedAuthorizationResponse {
        request_uri,
        expires_in: ttl.num_seconds(),
    })
}

/// Seconds a realm named for a pushed request, when this request came in
/// under that realm and `parRequestUriLifespan` is a whole integer from 1
/// to 599. A native `/oauth/par` has none. A blank, a non-integer, or a
/// value outside that range is none, and the deployment's lifetime stays.
/// A lifetime of 600 seconds or more is not honored.
async fn realm_par_lifespan(
    state: &HekatekeyState,
    org_id: Option<Uuid>,
) -> Result<Option<i64>, OAuthError> {
    let Some(org_id) = org_id else {
        return Ok(None);
    };
    let Some(realm) = crate::keycloak::current() else {
        return Ok(None);
    };
    if realm.org_id != org_id {
        return Ok(None);
    }
    let document = state
        .keycloak()
        .realm_document(org_id)
        .await
        .map_err(|e| OAuthError::server("the realm's PAR lifespan", e))?;
    Ok(bounded_lifespan(
        document
            .get("attributes")
            .and_then(|value| value.get("parRequestUriLifespan")),
    ))
}

/// A realm attribute as text: a trimmed string, or a JSON number.
/// Blank is none.
fn attribute_text(value: Option<&Value>) -> Option<String> {
    let text = match value? {
        Value::String(text) => text.trim().to_string(),
        Value::Number(number) => number.to_string(),
        _ => return None,
    };
    (!text.is_empty()).then_some(text)
}

/// `parRequestUriLifespan` as a whole integer from 1 to 599. Anything else
/// is none. FAPI 2.0 requires `expires_in` under 600 seconds.
fn bounded_lifespan(value: Option<&Value>) -> Option<i64> {
    attribute_text(value)?
        .parse::<i64>()
        .ok()
        .filter(|seconds| {
            (1..=hekatekey_identity::par::MAX_REQUEST_URI_TTL_SECONDS).contains(seconds)
        })
}

/// Delete long-expired pushed requests now and then (they are useless a
/// moment after they expire; kept an hour for the error they explain).
fn maybe_purge(state: &HekatekeyState) {
    use rand_core::RngCore;
    if !rand_core::OsRng.next_u32().is_multiple_of(200) {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let before = Utc::now() - chrono::Duration::hours(1);
        if let Err(e) = state.provider.pushed.purge_pushed_requests(before).await {
            tracing::warn!(error = %e, "purging expired pushed requests");
        }
    });
}
