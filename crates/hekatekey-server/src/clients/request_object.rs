//! JWT-Secured Authorization Requests (RFC 9101) for the authorization
//! endpoint: [`verify_authorization_request`] takes an authorization
//! request's `client_id`, `request` and `request_uri` and returns the
//! request object's parameters — the ONLY parameters the endpoint may then
//! use (§5, §6.3) — or `None` for a plain request.
//!
//! - `request` and `request_uri` together, or either without `client_id`,
//!   is `invalid_request`; one the server does not accept is
//!   `request_not_supported` / `request_uri_not_supported`; a plain request
//!   when the server or the client requires signed request objects is
//!   `invalid_request` (§10.5).
//! - `request_uri`: an `https` URL registered in the client's
//!   `request_uris` (exact, fragment ignored) — this server never fetches
//!   an unregistered one, which also closes the open-fetch hole RFC 9101
//!   §10.4 describes — fetched with GET through the SSRF-safe [`Fetcher`]
//!   (special-use addresses refused, no redirects, size and time bounded,
//!   certificate checked against the host name). Any failure is
//!   `invalid_request_uri`. A `urn:` value (an AS-issued pushed
//!   authorization request reference) is not handled here: the pushed
//!   authorization endpoint's storage resolves those before calling.
//! - The object must be signed (never `none`, never JWE) by the client:
//!   with its registered keys (`jwks`/`jwks_uri`, refetched once for
//!   rotation), or for an HMAC algorithm its client secret; in its
//!   registered `request_object_signing_alg` when it has one. Failure is
//!   `invalid_request_object`.
//! - Under a Keycloak realm the object may name the client by its `clientId`
//!   ([`crate::keycloak::client_ids`]); the parameters returned carry the
//!   Hekatekey id.
//! - Replay: a `jti` already seen for the client is refused
//!   (`clients.requestObjects.rejectReplayedJti`). An `exp` is remembered
//!   until it passes, and is bounded by
//!   `clients.assertions.maxLifetimeSeconds`. Without `exp` the `jti` is
//!   remembered for that same lifetime. Keycloak requires `exp` only under
//!   `secure-request-object`; the FAPI profiles are that check.

use axum::http::StatusCode;
use chrono::Utc;
use hekatekey_identity::client_assertion::single_jwt;
use hekatekey_identity::jose::{JwsAlgorithm, TimeRules, VerificationKeys};
use hekatekey_identity::oauth_client::{is_https_url, OAuthClient};
use hekatekey_identity::request_object::{
    split_request_with, verify_request_object, JarError, JarSupport, RequestObjectRequired,
    RequestObjectRules, RequestObjectSource, RequestParameters,
};

use super::authenticator::secret_label;
use super::fetch::FetchLimits;
use crate::auth::token_routes::token_config;
use crate::state::HekatekeyState;

fn server(e: impl std::fmt::Display) -> JarError {
    tracing::error!(error = %e, "verifying a request object");
    JarError::InvalidRequestObject("the request object could not be verified".into())
}

/// Fetch a `request_uri` for `client` (see the module doc comment).
async fn fetch_request_uri(
    state: &HekatekeyState,
    client: &OAuthClient,
    uri: &str,
    limits: FetchLimits,
) -> Result<String, JarError> {
    if uri.starts_with("urn:") {
        return Err(JarError::InvalidRequestUri(
            "unknown or expired request_uri".into(),
        ));
    }
    let base = uri.split('#').next().unwrap_or_default();
    if !is_https_url(base) {
        return Err(JarError::InvalidRequestUri(
            "request_uri must be an https URL".into(),
        ));
    }
    if !client.request_uri_allowed(uri) {
        return Err(JarError::InvalidRequestUri(
            "request_uri is not registered for this client".into(),
        ));
    }
    let response = state
        .oauth
        .fetcher
        .get(base, limits)
        .await
        .map_err(|e| JarError::InvalidRequestUri(e.to_string()))?;
    if response.status != 200 {
        return Err(JarError::InvalidRequestUri(format!(
            "fetching request_uri returned {}",
            response.status
        )));
    }
    String::from_utf8(response.body)
        .map(|body| body.trim().to_string())
        .map_err(|_| JarError::InvalidRequestUri("request_uri did not return a JWT".into()))
}

/// Verify the request object of an authorization request by `client` (see
/// the module doc comment). `Ok(None)`: a plain request.
pub async fn verify_authorization_request(
    state: &HekatekeyState,
    client: &OAuthClient,
    client_id: Option<&str>,
    request: Option<&str>,
    request_uri: Option<&str>,
) -> Result<Option<RequestParameters>, JarError> {
    verify_authorization_request_under(
        state,
        client,
        client_id,
        request,
        request_uri,
        crate::fapi::FapiProfile::None,
        true,
    )
    .await
}

/// [`verify_authorization_request`] for a client held to `profile`.
///
/// Under a FAPI profile (`crate::fapi`) the object must be signed with
/// PS256, ES256 or EdDSA, name this server in `aud`, and carry `nbf` (at
/// most 60 minutes old) and `exp` (at most 60 minutes after `nbf`) —
/// FAPI 2.0 Message Signing §5.3.1 — within the FAPI clock leeway.
pub async fn verify_authorization_request_under(
    state: &HekatekeyState,
    client: &OAuthClient,
    client_id: Option<&str>,
    request: Option<&str>,
    request_uri: Option<&str>,
    profile: crate::fapi::FapiProfile,
    enforce_required_parameter: bool,
) -> Result<Option<RequestParameters>, JarError> {
    let settings = match client.org_id {
        Some(org) => state.org_settings(org).await,
        None => state.global_settings().await,
    }
    .map_err(|e| server(e.message().to_string()))?;
    let clients = &settings.clients;
    let support = JarSupport {
        by_value: clients.request_by_value,
        by_reference: clients.request_by_reference,
        require_signed_request_object: clients.require_signed_request_object,
    };
    // Keycloak applies `request only` / `request_uri only` on the
    // authorization endpoint. PAR does not: a pushed request carries
    // `request`, and `request_uri` is not a PAR parameter.
    let required = if enforce_required_parameter {
        RequestObjectRequired::exclusive(client.metadata.request_object_required.as_deref())
    } else {
        RequestObjectRequired::Either
    };
    let source = split_request_with(
        request,
        request_uri,
        client_id,
        support,
        client.metadata.require_signed_request_object == Some(true),
        required,
    )?;
    if client_id.is_some_and(|id| id != client.client_id) {
        return Err(JarError::InvalidRequest(
            "client_id does not name this client".into(),
        ));
    }
    let raw = match source {
        RequestObjectSource::None => return Ok(None),
        RequestObjectSource::ByValue(raw) => raw,
        RequestObjectSource::ByReference(uri) => {
            fetch_request_uri(
                state,
                client,
                &uri,
                FetchLimits {
                    max_bytes: clients.request_object_max_bytes,
                    timeout: clients.request_object_timeout,
                },
            )
            .await?
        }
    };
    let config = token_config(state, client.org_id)
        .await
        .map_err(|e| {
            if e.status() == StatusCode::BAD_REQUEST {
                JarError::InvalidRequest(e.message().to_string())
            } else {
                server(e.message().to_string())
            }
        })?
        .ok_or_else(|| server("tokens are not configured"))?;
    let now = Utc::now();
    let fapi = profile.is_fapi();
    let mut allowed_algs = match client.request_object_alg() {
        Some(alg) => vec![alg],
        None => JwsAlgorithm::ALL.to_vec(),
    };
    if fapi {
        allowed_algs.retain(|alg| crate::fapi::is_fapi_algorithm(*alg));
    }
    if config.settings.pqc_only {
        allowed_algs.retain(|alg| alg.is_post_quantum());
    }
    let leeway = config.clock_leeway().num_seconds();
    // `client_id` and `iss` must both be this one id of the client.
    let claimed = single_jwt(raw.trim())
        .ok()
        .and_then(|jws| jws.unverified_claims().ok())
        .and_then(|claims| claims.get("client_id")?.as_str().map(str::to_string));
    let name = crate::keycloak::client_ids::named_in(&client.client_id, claimed.as_deref())
        .await
        .map_err(server)?;
    let rules = RequestObjectRules {
        issuer: config.issuer.clone(),
        client_id: name,
        allowed_algs,
        time: TimeRules {
            now,
            leeway_seconds: if fapi {
                crate::fapi::fapi_leeway_seconds(leeway)
            } else {
                leeway
            },
            require_exp: fapi,
            max_lifetime_seconds: Some(clients.assertion_max_lifetime.num_seconds()),
        },
        require_aud: clients.request_object_require_audience || fapi,
        nbf_window_seconds: fapi.then_some(crate::fapi::FAPI_REQUEST_OBJECT_MAX_SECONDS),
    };
    let symmetric = single_jwt(raw.trim())
        .ok()
        .and_then(|jws| jws.algorithm())
        .is_some_and(JwsAlgorithm::is_symmetric);
    let mut parameters = if symmetric {
        let sealed = state
            .oauth
            .store
            .sealed_secret(&client.client_id)
            .await
            .map_err(server)?
            .ok_or_else(|| {
                JarError::InvalidRequestObject(
                    "this client has no secret to verify an HMAC with".into(),
                )
            })?;
        if client.secret_expired(now) {
            return Err(JarError::InvalidRequestObject(
                "the client secret has expired".into(),
            ));
        }
        let secret = state
            .tokens
            .open_secret(&secret_label(&client.client_id), &sealed)
            .map_err(server)?;
        verify_request_object(&raw, VerificationKeys::Secret(&secret), &rules)?
    } else {
        let mut result = Err(JarError::InvalidRequestObject(
            "the client has no registered keys".into(),
        ));
        for force in [false, true] {
            let keys = state
                .oauth
                .client_keys(client, force, &settings)
                .await
                .map_err(|e| JarError::InvalidRequestObject(format!("the client's keys: {e}")))?;
            let Some(keys) = keys else { break };
            result = verify_request_object(&raw, VerificationKeys::Public(&keys), &rules);
            let retry = result.as_ref().err().is_some_and(JarError::is_key_mismatch)
                && client.inline_jwks().is_none();
            if !retry {
                break;
            }
        }
        result?
    };
    // Verified: from here on the request names the client by Hekatekey's id.
    parameters
        .parameters
        .insert("client_id".into(), client.client_id.clone().into());
    if clients.reject_replayed_request_objects {
        if let Some(jti) = &parameters.jti {
            // A request object with `jti` must include `exp` so replay tracking
            // has a bounded lifetime and cannot expire while the JWT stays valid.
            let exp = parameters.exp.ok_or_else(|| {
                JarError::InvalidRequestObject("a request object with jti must include exp".into())
            })?;
            let until = rules.time.accepted_until(exp);
            let first_use = state
                .oauth
                .replay
                .record(&format!("request:{}", client.client_id), jti, until)
                .await
                .map_err(server)?;
            if !first_use {
                return Err(JarError::InvalidRequestObject(
                    "this request object was already used".into(),
                ));
            }
        }
    }
    Ok(Some(parameters))
}
