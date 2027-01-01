//! The UserInfo endpoint (OpenID Connect Core §5.3), `GET` and `POST`.
//!
//! The access token comes as a bearer token (RFC 6750): in the
//! `Authorization` header, or — `POST` only — as the `access_token` form
//! parameter; never both, and never in the query string (OAuth 2.1 §5.1).
//! A DPoP-bound token comes under the `DPoP` scheme with a proof for this
//! request (RFC 9449 §7), and only so.
//! It must be a token of an OpenID Connect grant (`openid` in its scope,
//! issued to an OAuth client), and still
//! live: not revoked, its session (or offline grant) alive, the user still
//! an active member. Failures answer RFC 6750 §3: `401` with
//! `WWW-Authenticate: Bearer error="invalid_token"` for a bad token, `403`
//! with `error="insufficient_scope"` for a token without `openid`, `400`
//! `invalid_request` for a malformed request.
//!
//! The response carries `sub` (the same value as the ID token's) and the
//! claims of the granted `profile`/`email`/`address`/`phone`/`organizations`
//! scopes plus
//! any the `claims` request parameter asked for in `userinfo`, as JSON —
//! or, for a client registered with `userinfo_signed_response_alg`, as a
//! JWT (`application/jwt`) carrying `iss` and `aud`.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::oidc::{claims_for, wants_organizations, ClaimsRequest, ORGANIZATIONS};
use hekatekey_identity::protocol_mapper::{is_session_note, SignIn};
use hekatekey_identity::token::{TokenSubjectKind, FIRST_PARTY_CLIENT_ID};
use serde_json::{json, Map, Value};

use super::params::Params;
use crate::auth::token_routes::{token_config, ResolvedToken, TokenConfig};
use crate::auth::HekatekeyState;
use crate::keycloak::claims::extend_userinfo;
use crate::REALM;

/// An RFC 6750 §3 error response.
fn bearer_error(
    status: StatusCode,
    error: &str,
    description: &str,
    scope: Option<&str>,
) -> Response {
    let mut challenge =
        format!("Bearer realm=\"{REALM}\", error=\"{error}\", error_description=\"{description}\"");
    if let Some(scope) = scope {
        challenge.push_str(&format!(", scope=\"{scope}\""));
    }
    let mut response = (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    super::no_store(&mut response);
    response
}

fn no_credentials() -> Response {
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(
            json!({ "error": "invalid_token", "error_description": "an access token is required" }),
        ),
    )
        .into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_str(&format!("Bearer realm=\"{REALM}\"")).expect("ascii"),
    );
    super::no_store(&mut response);
    response
}

fn invalid_token() -> Response {
    bearer_error(
        StatusCode::UNAUTHORIZED,
        "invalid_token",
        "the access token is invalid, expired or revoked",
        None,
    )
}

/// How the token was presented.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Bearer,
    Dpop,
}

fn header_token(headers: &HeaderMap) -> Result<Option<(Scheme, String)>, Response> {
    let values: Vec<_> = headers.get_all(header::AUTHORIZATION).iter().collect();
    if values.len() > 1 {
        return Err(bearer_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "one Authorization header",
            None,
        ));
    }
    let Some(value) = values.first().and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let Some((scheme, token)) = value.split_once(' ') else {
        return Ok(None);
    };
    let scheme = if scheme.eq_ignore_ascii_case("bearer") {
        Scheme::Bearer
    } else if scheme.eq_ignore_ascii_case("dpop") {
        Scheme::Dpop
    } else {
        return Ok(None);
    };
    let token = token.trim();
    if token.is_empty() {
        return Err(bearer_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "empty bearer token",
            None,
        ));
    }
    Ok(Some((scheme, token.to_string())))
}

/// UserInfo, `GET`: the token in the `Authorization` header.
#[utoipa::path(get, path = "/oauth/userinfo", tag = "oauth",
    responses((status = 200, description = "The user's claims (JSON, or a JWT for clients registered for signed responses)"),
              (status = 401, description = "invalid_token (with a WWW-Authenticate challenge)"),
              (status = 403, description = "insufficient_scope: the token has no openid scope")))]
pub async fn userinfo_get(
    State(state): State<HekatekeyState>,
    certificate: crate::mtls::PresentedCertificate,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> Response {
    let response = match header_token(&headers) {
        Ok(Some((scheme, token))) => {
            respond(
                &state,
                &token,
                scheme,
                "GET",
                uri.path(),
                &headers,
                &certificate,
            )
            .await
        }
        Ok(None) => no_credentials(),
        Err(response) => response,
    };
    with_interaction_id(&headers, response)
}

/// FAPI 1 Part 1 §6.2.1 (a resource's duty, and UserInfo is one): answer
/// with the request's `x-fapi-interaction-id`, or a fresh UUID when it sent
/// none, so a client can correlate its calls.
fn with_interaction_id(headers: &HeaderMap, mut response: Response) -> Response {
    const NAME: &str = "x-fapi-interaction-id";
    let value = headers
        .get(NAME)
        .filter(|v| v.to_str().is_ok_and(|v| !v.is_empty() && v.len() <= 128))
        .cloned()
        .or_else(|| HeaderValue::from_str(&uuid::Uuid::new_v4().to_string()).ok());
    if let Some(value) = value {
        response.headers_mut().insert(NAME, value);
    }
    response
}

/// UserInfo, `POST`: the token in the `Authorization` header or as the
/// form-encoded `access_token` parameter (not both).
#[utoipa::path(post, path = "/oauth/userinfo", tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "access_token (when not in the Authorization header)"),
    responses((status = 200, description = "The user's claims"),
              (status = 400, description = "invalid_request: the token was sent twice"),
              (status = 401, description = "invalid_token"),
              (status = 403, description = "insufficient_scope")))]
pub async fn userinfo_post(
    State(state): State<HekatekeyState>,
    certificate: crate::mtls::PresentedCertificate,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let response = userinfo_form(&state, &certificate, &uri, &headers, &body).await;
    with_interaction_id(&headers, response)
}

async fn userinfo_form(
    state: &HekatekeyState,
    certificate: &crate::mtls::PresentedCertificate,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    let in_header = match header_token(headers) {
        Ok(token) => token,
        Err(response) => return response,
    };
    let form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    let in_body = if form {
        match Params::parse(body).get("access_token") {
            Ok(token) => token.map(str::to_string),
            Err(_) => {
                return bearer_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "access_token must appear once",
                    None,
                )
            }
        }
    } else {
        None
    };
    match (in_header, in_body) {
        (Some(_), Some(_)) => bearer_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "send the access token by one method only",
            None,
        ),
        (Some((scheme, token)), None) => {
            respond(
                state,
                &token,
                scheme,
                "POST",
                uri.path(),
                headers,
                certificate,
            )
            .await
        }
        (None, Some(token)) => {
            respond(
                state,
                &token,
                Scheme::Bearer,
                "POST",
                uri.path(),
                headers,
                certificate,
            )
            .await
        }
        (None, None) => no_credentials(),
    }
}

async fn respond(
    state: &HekatekeyState,
    token: &str,
    scheme: Scheme,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    certificate: &crate::mtls::PresentedCertificate,
) -> Response {
    let config = match token_config(state, None).await {
        Ok(Some(config)) => config,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return e.into_response(),
    };
    // Every check this server's own API makes: signature,
    // revocation, the family and session, the member's standing, and the
    // DPoP binding (a bound token only under `DPoP` with a proof by its
    // key; an unbound one only under `Bearer`).
    let dpop = (scheme == Scheme::Dpop).then_some((method, path, headers));
    let resolved = match crate::auth::token_routes::principal_at_userinfo(
        state,
        &config,
        token,
        dpop,
        certificate,
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(e) if e.status() == StatusCode::INTERNAL_SERVER_ERROR => return e.into_response(),
        Err(e) if scheme == Scheme::Dpop => return e.into_response(),
        Err(_) => return invalid_token(),
    };
    let mut response = answer(state, &config, &resolved).await;
    response
        .extensions_mut()
        .insert(crate::cors::VerifiedClient {
            realm: None,
            client_id: resolved.claims.client_id,
        });
    response
}

/// What a verified access token gets.
async fn answer(
    state: &HekatekeyState,
    config: &TokenConfig,
    resolved: &ResolvedToken,
) -> Response {
    let claims = &resolved.claims;
    // A client's own token (`client_credentials` with `openid`) is about
    // its service account.
    let service_account = claims.kind == TokenSubjectKind::Client
        && hekatekey_identity::oauth_client::looks_like_client_id(&claims.client_id);
    if !service_account
        && (claims.kind != TokenSubjectKind::User || claims.client_id == FIRST_PARTY_CLIENT_ID)
    {
        return bearer_error(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "this token was not issued by an OpenID Connect authorization",
            Some("openid"),
        );
    }
    let scopes: Vec<String> = claims
        .scope
        .split(' ')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if !scopes.iter().any(|scope| scope == "openid") {
        return bearer_error(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "the token lacks the openid scope",
            Some("openid"),
        );
    }
    let user_id = if claims.kind == TokenSubjectKind::User {
        resolved.family.as_ref().map(|family| family.user_id)
    } else {
        claims.subject_uuid()
    };
    let Some(user_id) = user_id else {
        return invalid_token();
    };
    let client = match crate::clients::lookup_client(state, &claims.client_id, None).await {
        Ok(client) => client,
        Err(crate::clients::ClientLookupError::Server(e)) => {
            return crate::internal_error("client lookup", e).into_response()
        }
        Err(_) => return invalid_token(),
    };
    // The issuing client's option, read now. The stamp was written when the
    // token was issued, so turning the flag off later still refuses it.
    match state
        .storage()
        .jwt_replay
        .contains(hekatekey_identity::storage::LIGHTWEIGHT_ACCESS, &claims.jti)
        .await
    {
        Ok(true)
            if !client
                .metadata
                .allow_userinfo_with_lightweight_access_token
                .unwrap_or(false) =>
        {
            return bearer_error(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "Lightweight access token not allowed for userinfo endpoint",
                None,
            );
        }
        Ok(_) => {}
        Err(e) => return crate::internal_error("lightweight access token", e).into_response(),
    }
    let mut body: Map<String, Value> = Map::new();
    let realm = crate::keycloak::current();
    if service_account {
        body.insert("sub".into(), json!(claims.sub));
        if let Some(realm) = &realm {
            let sign_in = SignIn::default();
            if let Err(e) = extend_userinfo(realm, claims, Some(user_id), sign_in, &mut body).await
            {
                return crate::internal_error("UserInfo claims", e).into_response();
            }
        }
        return render(state, config, &client, claims.org_id, body).await;
    }
    let subjects = match state.oauth.subject_resolver().await {
        Ok(subjects) => subjects,
        Err(e) => return crate::internal_error("subject identifiers", e).into_response(),
    };
    // The claims request of the authorization, from the token's family
    // (read when the token was checked).
    let context = resolved
        .family
        .as_ref()
        .and_then(|family| family.context.as_ref());
    let requested = context
        .and_then(|context| context.claims.as_ref())
        .and_then(|value| ClaimsRequest::from_value(value).ok())
        .unwrap_or_default();
    let profile = match super::profile::member_profile(state, claims.org_id, user_id).await {
        Ok(Some(profile)) => profile,
        Ok(None) => return invalid_token(),
        Err(e) => return e.into_response(),
    };
    body.insert("sub".into(), json!(subjects.subject_for(&client, user_id)));
    let userinfo = (!requested.userinfo.is_empty()).then_some(&requested.userinfo);
    // A native client releases every named claim. A realm adds a standard
    // claim from this parameter only through `oidc-claims-param-token-mapper`,
    // and only when `essential` is boolean true. Scope mappers still run.
    match &realm {
        None => body.extend(claims_for(&profile, &scopes, userinfo)),
        Some(realm) => {
            let sign_in = SignIn {
                auth_time: claims.auth_time,
                acr: claims.acr.clone(),
                amr: claims.amr.clone(),
                session_id: context.and_then(|context| context.sid.clone()),
                nonce: context.and_then(|context| context.nonce.clone()),
                claims_request: context.and_then(|context| context.claims.clone()),
                notes: {
                    let mut notes = context
                        .map(|context| context.notes.clone())
                        .unwrap_or_default();
                    for (name, value) in &claims.extra {
                        if is_session_note(name) {
                            if let Some(text) = value.as_str() {
                                notes
                                    .entry(name.clone())
                                    .or_insert_with(|| text.to_string());
                            }
                        }
                    }
                    notes
                },
            };
            if let Err(e) = extend_userinfo(realm, claims, Some(user_id), sign_in, &mut body).await
            {
                return crate::internal_error("UserInfo claims", e).into_response();
            }
        }
    }
    if wants_organizations(&scopes, userinfo) {
        match super::authorize::organizations_claim(state, &client, user_id).await {
            Ok(organizations) => {
                body.insert(ORGANIZATIONS.into(), organizations);
            }
            Err(e) => return e.into_response(),
        }
    }
    render(state, config, &client, claims.org_id, body).await
}

/// `body` as JSON, or as a JWT for a client registered for signed
/// responses.
async fn render(
    state: &HekatekeyState,
    config: &TokenConfig,
    client: &hekatekey_identity::oauth_client::OAuthClient,
    org_id: uuid::Uuid,
    mut body: Map<String, Value>,
) -> Response {
    let registered = client
        .metadata
        .userinfo_signed_response_alg
        .as_deref()
        .and_then(hekatekey_identity::signing_key::SigningAlgorithm::parse);
    let mut signed = if registered.is_some() {
        let profile = match crate::fapi::profile_for_org(state, client, Some(org_id)).await {
            Ok(profile) => profile,
            Err(e) => return e.into_response(),
        };
        if profile.is_fapi() {
            Some(crate::fapi::fapi_signing_algorithm(registered))
        } else {
            registered
        }
    } else {
        None
    };
    if config.settings.pqc_only && signed.is_some_and(|alg| !alg.is_post_quantum()) {
        signed = Some(config.settings.response_signing_algorithm);
    }
    let mut response = match signed {
        Some(alg) => {
            let audience = match crate::keycloak::client_ids::published(&client.client_id).await {
                Ok(audience) => audience,
                Err(e) => return crate::internal_error("client lookup", e).into_response(),
            };
            body.insert("iss".into(), json!(config.issuer));
            body.insert("aud".into(), json!(audience));
            match state.tokens.sign(alg, None, &Value::Object(body)).await {
                Ok(jwt) => {
                    let mut response = jwt.into_response();
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/jwt"),
                    );
                    response
                }
                Err(e) => return crate::internal_error("signing UserInfo", e).into_response(),
            }
        }
        None => Json(Value::Object(body)).into_response(),
    };
    super::no_store(&mut response);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: rfc6749-5.2-h, oauth-2.1-5.3.1-c, oauth-2.1-5.3.1-d, oauth-2.1-5.3.1-k, oauth-2.1-5.3.1-i, oauth-2.1-5.3.1-j
    #[test]
    fn errors_carry_a_bearer_challenge_with_one_error_attribute() {
        let response = bearer_error(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "needs openid",
            Some("openid"),
        );
        let challenge = response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .to_string();
        assert!(challenge.starts_with("Bearer realm=\"hekatekey\""));
        assert_eq!(challenge.matches("error=").count(), 1);
        assert!(challenge.contains("scope=\"openid\""));
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
}
