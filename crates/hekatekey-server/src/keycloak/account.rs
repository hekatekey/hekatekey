//! Keycloak's Account REST API under `/realms/{realm}/account`
//! (`KC:services/src/main/java/org/keycloak/services/resources/account/AccountRestService.java`):
//! the signed-in user's own profile, credentials, sessions, applications
//! and linked accounts, for an application that drives the account through
//! Keycloak's API.
//!
//! As Keycloak (`AccountLoader.getAccountService`), the REST API answers a
//! request that accepts or sends JSON, authenticated by a direct user bearer
//! or DPoP access token of the realm (`401` without one; service accounts
//! and agents are refused; delegated or handoff tokens are refused with
//! `403`). Following Keycloak (`AccountLoader` / `AccountRestService`), the
//! token must carry the `account` audience (or this server's own audience) and the required `account` client
//! role (`view-profile` or `manage-account` to read the profile;
//! `manage-account` to update the profile or inspect credentials and
//! sessions; `manage-account` or `view-applications` to list applications).
//! A browser request (no JSON) gets `404`:
//! Hekatekey has no account console under the realm. A first path segment
//! shaped like a version (`v` and a digit, then `[0-9A-Za-z_-]*`,
//! `AccountLoader.getVersionedAccountRestService`) is an API version.
//! Keycloak 26.8.4 publishes only `v1alpha1` (`AccountRestApiVersion`);
//! that segment is this same API. Any other version is `404`
//! `API version not found`, after the bearer check.
//!
//! | Keycloak                                  | Here                                            |
//! |-------------------------------------------|-------------------------------------------------|
//! | `GET /` and `GET /v1alpha1`               | the UserRepresentation, with `userProfileMetadata` |
//! | `POST /`                                  | update `firstName`, `lastName`, `email`; `204`  |
//! | `GET /credentials`                        | the `password` and `otp` containers             |
//! | `GET /sessions`, `GET /sessions/devices`  | the user's sessions in the realm                |
//! | `DELETE /sessions[?current=true]`         | sign out the other (or all) sessions; `204`     |
//! | `DELETE /sessions/{id}`                   | sign out one session; `204`                     |
//! | `GET /applications`                       | consents, plus a client on an active session    |
//! | `DELETE /applications/{clientId}/sessions` | end that client's active sessions; unknown is 204 |
//! | `GET /groups`                             | the user's direct groups, brief by default       |
//! | `GET /supportedLocales`                   | the realm's stored `supportedLocales`            |
//! | `GET /linked-accounts`                    | enabled OIDC and SAML providers (linked or not) |
//! | `DELETE /linked-accounts/{alias}`         | unlink a provider when another factor remains; `204` |
//!
//! Account deletion is not an endpoint, as in Keycloak: it is the
//! `delete_account` application-initiated action
//! (`crate::ui::required_action`).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use axum::body::{to_bytes, Body};
use axum::extract::{FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{FederatedIdentityLink, IdentityProvider, ProviderPreset};
use hekatekey_identity::group::Group;
use hekatekey_identity::org_store::usable_email;
use hekatekey_identity::otp::OtpDevice;
use hekatekey_identity::role::Role;
use hekatekey_identity::saml::SamlIdentityProvider;
use hekatekey_identity::scim::store::ScimUserRecord;
use hekatekey_identity::scim::token::DEFAULT_PROVISIONING_DOMAIN;
use hekatekey_identity::scim::ScimType;
use hekatekey_identity::session::Session;
use hekatekey_identity::token::{looks_like_jwt, AccessTokenClaims};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::Realm;
use crate::auth::evidence::{self, Evidence};
use crate::auth::federated::{is_impersonated_session, is_restricted_session};
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::{mfa_routes, Principal};
use crate::cors::VerifiedClient;
use crate::scim::auth::{Actor, Caller};
use crate::scim::render::Base;
use crate::scim::service::{self, Ctx};
use crate::{ApiError, HekatekeyState};

/// Largest JSON body read here.
const MAX_BODY: usize = 64 * 1024;

/// The signed-in user an Account API request acts for.
struct AccountUser {
    user_id: Uuid,
    session_id: Uuid,
    roles: Vec<String>,
    /// Whom the token was issued to.
    client_id: String,
}

impl AccountUser {
    fn has_any_role(&self, required: &[&str]) -> bool {
        required
            .iter()
            .any(|role| self.roles.iter().any(|held| held == role))
    }
}

/// Serve `/realms/{realm}/account{tail}`.
pub(crate) async fn handle(
    state: &HekatekeyState,
    realm: &Realm,
    tail: &str,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let has_auth = parts.headers.contains_key(header::AUTHORIZATION);
    let path = tail.trim_end_matches('/');
    let versioned = tail
        .trim_start_matches('/')
        .split_once('/')
        .map_or(tail.trim_start_matches('/'), |(seg, _)| seg);
    if !has_auth
        && !is_account_api_version(versioned)
        && (path == "/content.json" || !wants_json(&parts.headers))
    {
        return super::account_console::handle(state, realm, tail, parts, body).await;
    }
    if !is_account_api_version(versioned) && !wants_json(&parts.headers) {
        return error(StatusCode::NOT_FOUND, "no account console under the realm");
    }
    let user = match authenticate(state, realm, tail, &parts).await {
        Ok(user) => user,
        Err(response) => return response,
    };
    let tail = match without_account_version(tail) {
        Ok(tail) => tail,
        Err(response) => return to_client(response, &user.client_id),
    };
    let response = answer(state, realm, tail.as_ref(), &user, parts, body).await;
    to_client(response, &user.client_id)
}

/// `AccountLoader.getVersionedAccountRestService`: strip `v1alpha1`, or
/// refuse any other version-shaped first segment. A segment that is not a
/// version stays on the unversioned router.
fn without_account_version(tail: &str) -> Result<Cow<'_, str>, Response> {
    let rest = tail.trim_start_matches('/');
    if rest.is_empty() {
        return Ok(Cow::Borrowed(tail));
    }
    let (segment, after) = rest.split_once('/').unwrap_or((rest, ""));
    if !is_account_api_version(segment) {
        return Ok(Cow::Borrowed(tail));
    }
    if segment != "v1alpha1" {
        return Err(error(StatusCode::NOT_FOUND, "API version not found"));
    }
    if after.is_empty() {
        Ok(Cow::Borrowed(""))
    } else {
        Ok(Cow::Owned(format!("/{after}")))
    }
}

/// Keycloak's path `{version : v\\d[0-9a-zA-Z_\\-]*}`: `v`, one ASCII digit,
/// then ASCII letters, digits, `_` or `-`.
fn is_account_api_version(segment: &str) -> bool {
    let mut chars = segment.chars();
    chars.next() == Some('v')
        && chars.next().is_some_and(|digit| digit.is_ascii_digit())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// `response`, readable by the pages of the client a verified token is for.
pub(super) fn to_client(mut response: Response, client_id: &str) -> Response {
    response.extensions_mut().insert(VerifiedClient {
        realm: None,
        client_id: client_id.to_string(),
    });
    response
}

async fn answer(
    state: &HekatekeyState,
    realm: &Realm,
    tail: &str,
    user: &AccountUser,
    mut parts: Parts,
    body: Body,
) -> Response {
    let client = match ClientContext::from_request_parts(&mut parts, state).await {
        Ok(client) => client,
        Err(e) => return e.into_response(),
    };
    let query = parts.uri.query().unwrap_or_default().to_string();
    let path = tail.trim_end_matches('/');
    // `AccountRestService.supportedLocales` (`AccountRestService.java:236`):
    // the stored set, with no account role, including while
    // internationalization is off and including a tag no page is written in.
    if parts.method == Method::GET && path == "/supportedLocales" {
        return Json(realm.languages.supported.clone()).into_response();
    }
    let required_roles: &[&str] = match (&parts.method, path) {
        (&Method::GET, "") | (&Method::GET, "/linked-accounts") => {
            &["manage-account", "view-profile"]
        }
        (&Method::POST, "")
        | (&Method::GET, "/credentials")
        | (&Method::GET, "/sessions")
        | (&Method::GET, "/sessions/devices")
        | (&Method::DELETE, "/sessions") => &["manage-account"],
        // `AccountRestService.applications`: `MANAGE_ACCOUNT` or
        // `VIEW_APPLICATIONS`. `view-applications` is not issued; a token
        // that carries it may read this list.
        (&Method::GET, "/applications") => &["manage-account", "view-applications"],
        // `AccountRestService.revokeApplicationSessions`: `MANAGE_ACCOUNT`.
        // The path exists before the client is looked up: an unknown client
        // is 204, not 404.
        (&Method::DELETE, path) if application_sessions_client(path).is_some() => {
            &["manage-account"]
        }
        (&Method::DELETE, rest) if rest.starts_with("/sessions/") => &["manage-account"],
        (&Method::DELETE, rest) if rest.starts_with("/credentials/") => &["manage-account"],
        (&Method::PUT, rest) if credential_label(rest).is_some() => &["manage-account"],
        (&Method::DELETE, rest)
            if rest
                .strip_prefix("/linked-accounts/")
                .is_some_and(|alias| !alias.is_empty() && !alias.contains('/')) =>
        {
            &["manage-account"]
        }
        // `AccountRestService.groupMemberships`: `MANAGE_ACCOUNT` or
        // `VIEW_GROUPS`. `view-groups` is not issued; a token that carries
        // it may read this list.
        (&Method::GET, "/groups") => &["manage-account", "view-groups"],
        _ => return error(StatusCode::NOT_FOUND, "no such account resource"),
    };
    if !user.has_any_role(required_roles) {
        return error(StatusCode::FORBIDDEN, "Insufficient account role");
    }
    if !matches!(parts.method, Method::GET | Method::HEAD) {
        match is_impersonated_session(state, user.session_id).await {
            Ok(true) => {
                return error(
                    StatusCode::FORBIDDEN,
                    "an impersonated session cannot modify the account",
                );
            }
            Err(e) => return e.into_response(),
            Ok(false) => {}
        }
    }
    let result = match (&parts.method, path) {
        (&Method::GET, "") => account(state, realm, user, &query).await,
        (&Method::POST, "") => {
            let Ok(bytes) = to_bytes(body, MAX_BODY).await else {
                return error(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
            };
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(Value::Object(body)) => {
                    let restricted = match is_restricted_session(state, user.session_id).await {
                        Ok(restricted) => restricted,
                        Err(e) => return e.into_response(),
                    };
                    let acting_as = if restricted {
                        Role::Member
                    } else {
                        Role::Owner
                    };
                    let session = Some(user.session_id);
                    let updated = update_profile(
                        state,
                        realm.org_id,
                        user.user_id,
                        session,
                        acting_as,
                        client,
                        &body,
                    );
                    match updated.await {
                        Ok(Ok(())) => Ok(StatusCode::NO_CONTENT.into_response()),
                        Ok(Err(errors)) => Ok(
                            (StatusCode::BAD_REQUEST, Json(errors_body(errors))).into_response()
                        ),
                        Err(e) => Err(e),
                    }
                }
                _ => return error(StatusCode::BAD_REQUEST, "a UserRepresentation is expected"),
            }
        }
        (&Method::GET, "/credentials") => credentials(state, user).await,
        (&Method::DELETE, rest) if rest.starts_with("/credentials/") => {
            let id = rest.trim_start_matches("/credentials/");
            remove_credential(state, realm, user, &client, id).await
        }
        (&Method::PUT, rest) if credential_label(rest).is_some() => {
            let id = credential_label(rest).expect("checked in the guard");
            let Ok(bytes) = to_bytes(body, MAX_BODY).await else {
                return error(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
            };
            name_credential(state, realm, user, client, id, &bytes).await
        }
        (&Method::GET, "/sessions") => sessions(state, realm, user).await,
        (&Method::GET, "/sessions/devices") => devices(state, realm, user).await,
        (&Method::DELETE, "/sessions") => {
            let all = form_urlencoded::parse(query.as_bytes())
                .any(|(name, value)| name == "current" && value == "true");
            sign_out_sessions(state, realm, user, None, all).await
        }
        (&Method::DELETE, rest) if rest.starts_with("/sessions/") => {
            let id = rest.trim_start_matches("/sessions/");
            sign_out_sessions(state, realm, user, Some(id), false).await
        }
        (&Method::GET, "/applications") => applications(state, realm, user).await,
        (&Method::DELETE, path) if application_sessions_client(path).is_some() => {
            let client_id = application_sessions_client(path).expect("the role arm matched");
            revoke_application_sessions(state, realm, user, client_id).await
        }
        (&Method::GET, "/groups") => account_groups(state, realm, user, &query).await,
        (&Method::GET, "/linked-accounts") => linked_accounts(state, realm, user, &query).await,
        (&Method::DELETE, rest)
            if rest
                .strip_prefix("/linked-accounts/")
                .is_some_and(|alias| !alias.is_empty() && !alias.contains('/')) =>
        {
            let alias = rest
                .strip_prefix("/linked-accounts/")
                .expect("prefix checked in match guard");
            remove_linked_account(state, realm, user, client, alias).await
        }
        _ => return error(StatusCode::NOT_FOUND, "no such account resource"),
    };
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    // Keycloak's `@NoCache`.
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

/// `AccountLoader.getAccountService`: the REST service answers JSON.
fn wants_json(headers: &HeaderMap) -> bool {
    let has_json = |name| {
        headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.contains("application/json"))
    };
    has_json(header::ACCEPT) || has_json(header::CONTENT_TYPE)
}

pub(super) fn error(status: StatusCode, description: &str) -> Response {
    let mut response = (status, Json(json!({ "error": description }))).into_response();
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"hekatekey\""),
        );
    }
    response
}

/// The roles of client `client` the token carries.
pub(super) fn client_roles(claims: &AccessTokenClaims, client: &str) -> Vec<String> {
    claims
        .extra
        .get("resource_access")
        .and_then(|access| access.get(client))
        .and_then(|client| client.get("roles"))
        .and_then(Value::as_array)
        .map(|roles| {
            roles
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// `AccountLoader.getAccountRestService`: a direct bearer/DPoP user access
/// token of the realm carrying the `account` audience (never a session
/// cookie, never a service account, never a delegated or agent token).
async fn authenticate(
    state: &HekatekeyState,
    realm: &Realm,
    tail: &str,
    parts: &Parts,
) -> Result<AccountUser, Response> {
    let signed_in = signed_in(state, realm, &format!("/account{tail}"), parts).await?;
    if !signed_in.claims.aud.contains("account") {
        let refusal = error(
            StatusCode::FORBIDDEN,
            "Token is not authorized for the account service",
        );
        return Err(to_client(refusal, &signed_in.claims.client_id));
    }
    Ok(AccountUser {
        user_id: signed_in.user_id,
        session_id: signed_in.session_id,
        roles: client_roles(&signed_in.claims, "account"),
        client_id: signed_in.claims.client_id,
    })
}

/// Whose access token of the realm a request brings.
pub(super) struct SignedIn {
    pub user_id: Uuid,
    session_id: Uuid,
    pub claims: AccessTokenClaims,
}

/// The user a request at `path` of the realm acts for, by an access token of
/// theirs and of nobody acting for them.
pub(super) async fn signed_in(
    state: &HekatekeyState,
    realm: &Realm,
    path: &str,
    parts: &Parts,
) -> Result<SignedIn, Response> {
    let Some((scheme, token)) = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .map(|(scheme, token)| (scheme, token.trim()))
        .filter(|(scheme, token)| {
            (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("dpop"))
                && !token.is_empty()
        })
    else {
        return Err(error(StatusCode::UNAUTHORIZED, "Bearer token required"));
    };
    if !looks_like_jwt(token) {
        return match crate::auth::authenticate(state, parts).await {
            Ok(Some(Principal::ApiKey { .. })) | Ok(Some(Principal::Agent { .. })) => Err(error(
                StatusCode::UNAUTHORIZED,
                "Service accounts are not allowed to access this service",
            )),
            Ok(_) => Err(error(StatusCode::UNAUTHORIZED, "Bearer token required")),
            Err(e) => Err(e.into_response()),
        };
    }
    let certificate = crate::mtls::presented_certificate(state, &parts.extensions, &parts.headers)
        .await
        .map_err(IntoResponse::into_response)?;
    let dpop = scheme.eq_ignore_ascii_case("dpop").then_some((
        parts.method.as_str(),
        path,
        &parts.headers,
    ));
    let resolved =
        crate::auth::token_routes::principal_of_any_audience(state, token, dpop, &certificate)
            .await
            .map_err(IntoResponse::into_response)?;
    let (user_id, session_id) = match resolved.principal {
        Principal::User {
            user_id,
            org_id,
            session_id,
            ..
        } if org_id == realm.org_id => (user_id, session_id),
        Principal::ApiKey { .. } | Principal::Agent { .. } => {
            return Err(error(
                StatusCode::UNAUTHORIZED,
                "Service accounts are not allowed to access this service",
            ))
        }
        _ => return Err(error(StatusCode::UNAUTHORIZED, "Bearer token required")),
    };
    if resolved.claims.act.is_some()
        || resolved.claims.agent_id.is_some()
        || resolved.claims.may_act.is_some()
        || resolved.is_partial
    {
        let refusal = error(
            StatusCode::FORBIDDEN,
            "Delegated or agent tokens are not allowed to access this service",
        );
        return Err(to_client(refusal, &resolved.claims.client_id));
    }
    // Keycloak's account client, or a token still addressed to this server.
    let for_account = resolved.claims.aud.contains("account")
        || resolved.claims.aud.contains(&realm.default_audience);
    if !for_account {
        return Err(error(StatusCode::UNAUTHORIZED, "Bearer token required"));
    }
    Ok(SignedIn {
        user_id,
        session_id,
        claims: resolved.claims,
    })
}

fn millis(at: DateTime<Utc>) -> i64 {
    at.timestamp_millis()
}

fn seconds(at: DateTime<Utc>) -> i64 {
    at.timestamp()
}

// ── the profile ──────────────────────────────────────────────────────────

/// The member's SCIM record in the realm.
pub(crate) async fn member(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<ScimUserRecord, ApiError> {
    state
        .storage
        .scim
        .get_user(org_id, DEFAULT_PROVISIONING_DOMAIN, user_id)
        .await
        .map_err(|e| crate::internal_error("reading the member", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "the user is not in this realm"))
}

fn document_text<'a>(record: &'a ScimUserRecord, path: &[&str]) -> Option<&'a str> {
    let mut value = record.provisioned.as_ref()?.document.get(path[0])?;
    for key in &path[1..] {
        value = value.get(*key)?;
    }
    value.as_str()
}

/// The member's email in the realm.
pub(crate) fn email(record: &ScimUserRecord) -> Option<String> {
    super::admin::users::email(record)
}

/// The editable profile: `username`, `email`, `firstName`, `lastName` (what
/// the `UPDATE_PROFILE` page shows).
pub(crate) fn profile_fields(record: &ScimUserRecord) -> Value {
    json!({
        "username": record.user_name(),
        "email": email(record),
        "firstName": document_text(record, &["name", "givenName"]),
        "lastName": document_text(record, &["name", "familyName"]),
    })
}

/// Keycloak's default user profile (`keycloak-default-user-profile.json`):
/// the four attributes. The user name is writable only when `editUsernameAllowed`
/// is enabled and `registrationEmailAsUsername` is off
/// (`AccountRestServiceTest.testEditUsernameAllowed`).
fn profile_metadata(edit_username: bool, email_as_username: bool) -> Value {
    let attribute = |name: &str, required: bool, read_only: bool| {
        json!({
            "name": name,
            "displayName": format!("${{{name}}}"),
            "required": required,
            "readOnly": read_only,
            "multivalued": false,
            "validators": {},
        })
    };
    json!({
        "attributes": [
            attribute("username", !email_as_username, email_as_username || !edit_username),
            attribute("email", true, false),
            attribute("firstName", true, false),
            attribute("lastName", true, false),
        ],
        "groups": [],
    })
}

async fn account(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
    query: &str,
) -> Result<Response, ApiError> {
    let record = member(state, realm.org_id, user.user_id).await?;
    let verified = state
        .keycloak()
        .emails_verified(&[user.user_id])
        .await
        .map_err(|e| crate::internal_error("reading the user", e))?
        .remove(&user.user_id);
    let proved = match &state.storage.required_actions {
        Some(store) => store
            .verified_emails(realm.org_id, &[user.user_id])
            .await
            .map_err(|e| crate::internal_error("reading the verified email", e))?
            .remove(&user.user_id),
        None => None,
    };
    let attributes = state
        .keycloak()
        .user_attributes(realm.org_id, &[user.user_id])
        .await
        .map_err(|e| crate::internal_error("reading user attributes", e))?
        .remove(&user.user_id);
    let fields = profile_fields(&record);
    let mut body = json!({
        "id": record.user_id,
        "username": record.user_name(),
        "email": fields["email"],
        "emailVerified": super::admin::users::email_verified(
            &record,
            verified,
            proved.as_deref(),
        ),
        "attributes": attributes.filter(Value::is_object).unwrap_or_else(|| json!({})),
    });
    for name in ["firstName", "lastName"] {
        if let Some(value) = fields.get(name).filter(|v| v.is_string()) {
            body[name] = value.clone();
        }
    }
    // `?userProfileMetadata=false` leaves the metadata out
    // (`AccountRestService.java:146-148`).
    let without_metadata = form_urlencoded::parse(query.as_bytes())
        .any(|(name, value)| name == "userProfileMetadata" && value == "false");
    if !without_metadata {
        let settings = state.org_settings(realm.org_id).await?;
        body["userProfileMetadata"] = profile_metadata(
            settings.edit_username_allowed,
            settings.registration_email_as_username,
        );
    }
    Ok(Json(body).into_response())
}

/// One user-profile validation error (Keycloak's `ErrorRepresentation`).
pub(crate) struct FieldError {
    pub field: &'static str,
    pub message: &'static str,
}

/// `ErrorResponse.errors(…, shrinkSingleError = false)`: the list, and the
/// single error's fields at the top level.
fn errors_body(errors: Vec<FieldError>) -> Value {
    let list: Vec<Value> = errors
        .iter()
        .map(|e| json!({ "field": e.field, "errorMessage": e.message, "params": [e.field] }))
        .collect();
    let mut body = json!({ "errors": list });
    if let [only] = errors.as_slice() {
        body["field"] = json!(only.field);
        body["errorMessage"] = json!(only.message);
        body["params"] = json!([only.field]);
    }
    body
}

/// A SCIM context acting as the user on their own record; `acting_as` decides
/// whether the caller may change the account's own fields.
pub(crate) async fn self_service(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    acting_as: Role,
    client: ClientContext,
) -> Result<Ctx, ApiError> {
    let settings = state.org_settings(org_id).await?;
    Ok(Ctx {
        state: state.clone(),
        base: Base::new(settings.issuer.as_deref(), org_id),
        caller: Caller {
            org_id,
            domain: DEFAULT_PROVISIONING_DOMAIN.to_string(),
            read_only: false,
            actor: Actor::User(user_id),
            acting_as,
        },
        settings,
        client,
        user_name_is_email: false,
    })
}

/// A SCIM failure as an API error.
pub(crate) fn scim_error(e: hekatekey_identity::scim::ScimError) -> ApiError {
    let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    ApiError::new(status, e.detail)
}

/// Whether a directory of `org_id` keeps `user_id`.
async fn is_directorys(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let link = crate::ldap::password::link_of(state, user_id).await;
    let link = link.map_err(|e| crate::internal_error("reading a directory's user", e))?;
    Ok(link.is_some_and(|link| link.org_id == org_id))
}

/// Update `email`, `firstName`, `lastName` and, when `editUsernameAllowed`,
/// `username` from a UserRepresentation, as Keycloak's default user profile
/// validates them (the three names required, the email well-formed). With
/// `registrationEmailAsUsername` the user name follows the email. A different
/// user name while editing is off is `readOnlyUsernameMessage`
/// (`UsernameMutationValidator`), unless that name is the new email. Other
/// attributes are unmanaged and ignored. `Ok(Err(…))` is a validation
/// failure. The account's email is not changed from a `session_id` whose
/// sign-in something ended.
pub(crate) async fn update_profile(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    session_id: Option<Uuid>,
    acting_as: Role,
    client: ClientContext,
    body: &Map<String, Value>,
) -> Result<Result<(), Vec<FieldError>>, ApiError> {
    let field = |name: &str| {
        body.get(name)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let (email, first, last) = (field("email"), field("firstName"), field("lastName"));
    let mut errors = Vec::new();
    match &email {
        None => errors.push(FieldError {
            field: "email",
            message: "error-user-attribute-required",
        }),
        Some(e) if usable_email(e).is_none() => errors.push(FieldError {
            field: "email",
            message: "error-invalid-email",
        }),
        Some(_) => {}
    }
    if first.is_none() {
        errors.push(FieldError {
            field: "firstName",
            message: "error-user-attribute-required",
        });
    }
    if last.is_none() {
        errors.push(FieldError {
            field: "lastName",
            message: "error-user-attribute-required",
        });
    }
    let (Some(email), Some(first), Some(last)) = (email, first, last) else {
        return Ok(Err(errors));
    };
    if !errors.is_empty() {
        return Ok(Err(errors));
    }
    let record = member(state, org_id, user_id).await?;
    let replace =
        |path: &str, value: Value| json!({ "op": "replace", "path": path, "value": value });
    let mut operations = Vec::new();
    let settings = state.org_settings(org_id).await?;
    let current_username = record.user_name();
    let requested_username = match body.get("username") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(Err(vec![FieldError {
                    field: "username",
                    message: "error-user-attribute-required",
                }]));
            }
            Some(trimmed.to_string())
        }
        Some(_) => {
            return Ok(Err(vec![FieldError {
                field: "username",
                message: "error-invalid-username",
            }]));
        }
    };
    let email = email.to_ascii_lowercase();
    let same_email = self::email(&record).is_some_and(|own| own.eq_ignore_ascii_case(&email));
    let changes_email = !same_email
        || record
            .email
            .as_deref()
            .is_none_or(|current| !current.eq_ignore_ascii_case(&email));
    let follows_email = settings.registration_email_as_username
        && requested_username
            .as_deref()
            .is_some_and(|next| next.eq_ignore_ascii_case(&email));
    let changes_username = requested_username
        .as_deref()
        .is_some_and(|wanted| !wanted.eq_ignore_ascii_case(&current_username))
        && !follows_email;
    let is_dir = is_directorys(state, org_id, user_id).await?;
    if changes_username
        && (!settings.edit_username_allowed
            || settings.registration_email_as_username
            || !acting_as.can_manage()
            || is_dir)
    {
        return Ok(Err(vec![FieldError {
            field: "username",
            message: "error-user-attribute-read-only",
        }]));
    }
    let validated_username = if changes_username {
        let raw = requested_username
            .as_deref()
            .expect("changes_username implies Some");
        if raw.len() > 320
            || raw.chars().any(char::is_control)
            || hekatekey_identity::scim::precis::user_name_key(raw).is_none()
        {
            return Ok(Err(vec![FieldError {
                field: "username",
                message: "error-invalid-username",
            }]));
        }
        let lowered = raw.to_lowercase();
        let taken_by_sa = state
            .keycloak()
            .service_accounts(org_id)
            .await
            .map_err(|e| crate::internal_error("checking service account usernames", e))?
            .iter()
            .any(|sa| sa.username.eq_ignore_ascii_case(&lowered));
        if taken_by_sa {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "User exists with same username",
            ));
        }
        Some(lowered)
    } else {
        None
    };
    // With `registrationEmailAsUsername` the user name follows the email
    // (`DefaultAttributes.java:446`). Otherwise it changes only when
    // `editUsernameAllowed`. A directory names its own members.
    let renames = settings.registration_email_as_username && !same_email && !is_dir;
    // Confirmed as it is: a directory that keeps it takes no change, not even
    // of the letter case. A user-name-only change is still a change.
    let same = document_text(&record, &["name", "givenName"]) == Some(first.as_str())
        && document_text(&record, &["name", "familyName"]) == Some(last.as_str())
        && same_email
        && !changes_username;
    if same {
        return Ok(Ok(()));
    }
    if !acting_as.can_manage() && !same_email {
        return Ok(Err(vec![FieldError {
            field: "email",
            message: "error-user-attribute-read-only",
        }]));
    }
    if changes_email || changes_username {
        // Links to reset the password go to the account's email.
        if let Some(session_id) = session_id {
            let evidence = Evidence::by_session(state, user_id, session_id, Some(org_id)).await?;
            evidence.ok_or_else(evidence::ended)?;
        }
    }
    if let Some(new_username) = validated_username {
        operations.push(replace("userName", Value::String(new_username)));
    } else if renames {
        operations.push(replace("userName", Value::String(email.clone())));
    } else if record.provisioned.is_none() {
        operations.push(replace("userName", Value::String(current_username)));
    }
    operations.push(replace("name.givenName", Value::String(first)));
    operations.push(replace("name.familyName", Value::String(last)));
    if acting_as.can_manage() {
        operations.push(replace(
            "emails",
            json!([{ "value": &email, "primary": true, "type": "work" }]),
        ));
    }
    let ctx = self_service(state, org_id, user_id, acting_as, client).await?;
    let patch = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": operations,
    });
    let id = user_id.to_string();
    if !renames {
        service::patch_user(&ctx, &id, &patch, None)
            .await
            .map_err(scim_error)?;
        return Ok(Ok(()));
    }
    match service::patch_user_and_email(&ctx, &id, &patch, Some(&email)).await {
        Ok(_) => Ok(Ok(())),
        // `ImmutableAttributeValidator.java`'s message.
        Err(e) if e.scim_type == Some(ScimType::Mutability) => Ok(Err(vec![FieldError {
            field: "email",
            message: "error-user-attribute-read-only",
        }])),
        Err(e) => Err(scim_error(e)),
    }
}

// ── groups ───────────────────────────────────────────────────────────────

/// `AccountRestService.groupMemberships` (`AccountRestService.java:561`).
/// Direct membership only. `briefRepresentation` defaults to true; JAX-RS
/// `Boolean.valueOf` is true only for the word `true`, any case. The brief
/// body is id, name, path and parentId (`ObjectMapperResolver` omits nulls,
/// so a missing description or parent is absent). The full body also has
/// realm roles, client roles and attributes. Role mappings are not stored
/// on the group row, so those two fields are empty.
async fn account_groups(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
    query: &str,
) -> Result<Response, ApiError> {
    let brief = brief_groups(query);
    let mine = state
        .storage
        .groups
        .list_groups_for_user(realm.org_id, user.user_id)
        .await
        .map_err(|e| crate::internal_error("listing the user's groups", e))?;
    let all = state
        .storage
        .groups
        .list_groups_for_org(realm.org_id)
        .await
        .map_err(|e| crate::internal_error("listing groups", e))?;
    let attributes = if brief {
        HashMap::new()
    } else {
        state
            .keycloak()
            .group_attributes(realm.org_id)
            .await
            .map_err(|e| crate::internal_error("reading group attributes", e))?
    };
    let mut listed: Vec<Value> = mine
        .iter()
        .map(|group| account_group(group, &all, brief, &attributes))
        .collect();
    listed.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));
    Ok(Json(listed).into_response())
}

/// Absent, or the word `true` in any case, keeps the brief representation.
fn brief_groups(query: &str) -> bool {
    form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "briefRepresentation")
        .is_none_or(|(_, value)| value.eq_ignore_ascii_case("true"))
}

fn account_group(
    group: &Group,
    all: &[Group],
    brief: bool,
    attributes: &HashMap<Uuid, Value>,
) -> Value {
    let mut value = json!({
        "id": group.group_id,
        "name": group.name,
        "path": group_path(all, group),
    });
    if let Some(parent) = group.parent_group_id {
        value["parentId"] = json!(parent);
    }
    if !brief {
        value["realmRoles"] = json!([]);
        value["clientRoles"] = json!({});
        value["attributes"] = attributes
            .get(&group.group_id)
            .filter(|stored| stored.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
    }
    value
}

/// `/parent/child`, walking `parent_group_id`. A cycle stops at 64 steps,
/// the same guard the admin group list uses.
fn group_path(groups: &[Group], group: &Group) -> String {
    let mut names = vec![group.name.clone()];
    let mut parent = group.parent_group_id;
    let mut guard = 0;
    while let Some(id) = parent {
        guard += 1;
        if guard > 64 {
            break;
        }
        let Some(found) = groups.iter().find(|candidate| candidate.group_id == id) else {
            break;
        };
        names.push(found.name.clone());
        parent = found.parent_group_id;
    }
    names.reverse();
    format!("/{}", names.join("/"))
}

// ── credentials ──────────────────────────────────────────────────────────

/// `AccountCredentialResource.credentialTypes`: the password and OTP
/// containers, with Keycloak's metadata
/// (`PasswordCredentialProvider.java:333-347`, `OTPCredentialProvider.java:134-143`).
async fn credentials(state: &HekatekeyState, user: &AccountUser) -> Result<Response, ApiError> {
    let has_password = state
        .credentials
        .get_password_hash(user.user_id)
        .await
        .is_ok();
    let devices = otp_devices(state, user.user_id).await?;
    let created = match state.orgs.get_user(user.user_id).await {
        Ok(found) => Some(found.created_at),
        Err(e) if e.status_code() == 404 => None,
        Err(e) => return Err(crate::internal_error("reading the user", e)),
    };
    let metadata = |kind: &str| {
        json!({
            "credential": {
                "id": Uuid::new_v5(&user.user_id, kind.as_bytes()),
                "type": kind,
                "createdDate": created.map(millis),
            }
        })
    };
    let mut password = json!({
        "type": "password",
        "category": "basic-authentication",
        "displayName": "password-display-name",
        "helptext": "password-help-text",
        "iconCssClass": "kcAuthenticatorPasswordClass",
        "removeable": false,
        "userCredentialMetadatas": if has_password { vec![metadata("password")] } else { vec![] },
    });
    password[if has_password {
        "updateAction"
    } else {
        "createAction"
    }] = json!("UPDATE_PASSWORD");
    let otp = json!({
        "type": "otp",
        "category": "two-factor",
        "displayName": "otp-display-name",
        "helptext": "otp-help-text",
        "iconCssClass": "kcAuthenticatorOTPClass",
        "createAction": "CONFIGURE_TOTP",
        "removeable": true,
        "userCredentialMetadatas": devices
            .iter()
            .map(|device| {
                let own = device.parameters;
                let mut shown = json!({
                    "id": device.id,
                    "type": "otp",
                    "createdDate": millis(device.created_at),
                    "credentialData": json!({
                        "subType": own.kind,
                        "digits": own.digits,
                        "period": own.period,
                        "algorithm": own.algorithm
                    })
                    .to_string(),
                });
                if !device.label.is_empty() {
                    shown["userLabel"] = json!(device.label);
                }
                json!({ "credential": shown })
            })
            .collect::<Vec<_>>(),
    });
    let passkeys = state
        .storage
        .webauthn
        .list_credentials_for_account(user.user_id)
        .await
        .map_err(|e| crate::internal_error("listing passkeys", e))?;
    let webauthn_metadatas: Vec<Value> = passkeys
        .iter()
        .map(|cred| {
            json!({
                "credential": {
                    "id": cred.id,
                    "type": "webauthn",
                    "userLabel": cred.label,
                    "createdDate": millis(cred.created_at),
                }
            })
        })
        .collect();
    let webauthn = json!({
        "type": "webauthn",
        "category": "two-factor",
        "displayName": "webauthn-display-name",
        "helptext": "webauthn-help-text",
        "iconCssClass": "kcAuthenticatorWebAuthnClass",
        "createAction": "webauthn-register",
        "removeable": true,
        "userCredentialMetadatas": webauthn_metadatas,
    });
    Ok(Json(json!([password, otp, webauthn])).into_response())
}

async fn otp_devices(state: &HekatekeyState, user_id: Uuid) -> Result<Vec<OtpDevice>, ApiError> {
    let devices = state.hardening.mfa.otp_devices(user_id).await;
    devices.map_err(|e| crate::internal_error("listing authenticator apps", e))
}

/// The id in `/credentials/{id}/label`.
fn credential_label(path: &str) -> Option<&str> {
    let id = path.strip_prefix("/credentials/")?.strip_suffix("/label")?;
    (!id.contains('/')).then_some(id)
}

/// How long ago, in seconds, who removes a device over this API signed in.
const RECENT_SIGN_IN_SECONDS: i64 = 300;

/// `DELETE /credentials/{id}` (`AccountCredentialResource.removeCredential`):
/// one of the user's authenticator apps. Keycloak asks for a token of the
/// level the credential gives; this also for a sign-in with a second factor a
/// short while ago, since an old token alone does not change how its account
/// signs in.
async fn remove_credential(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
    client: &ClientContext,
    id: &str,
) -> Result<Response, ApiError> {
    if is_restricted_session(state, user.session_id).await? {
        return Ok(error(
            StatusCode::FORBIDDEN,
            "an identity provider does not decide the account's second factor",
        ));
    }
    let signed_in = state
        .provider
        .oidc
        .session_authentication(user.session_id)
        .await
        .map_err(|e| crate::internal_error("reading the session's authentication", e))?;
    let proof = Evidence::by_session(state, user.user_id, user.session_id, Some(realm.org_id));
    let proved = proof.await?.is_some()
        && signed_in.is_some_and(|signed_in| {
            Utc::now() - signed_in.auth_time <= Duration::seconds(RECENT_SIGN_IN_SECONDS)
                && mfa_routes::may_add_another(&signed_in.amr)
        });
    if !proved {
        return Ok(error(
            StatusCode::FORBIDDEN,
            "sign in again with a second factor to remove this credential",
        ));
    }
    let devices = otp_devices(state, user.user_id).await?;
    let wanted = Uuid::parse_str(id).ok();
    let Some(device) = devices.iter().find(|device| Some(device.id) == wanted) else {
        return Ok(error(StatusCode::NOT_FOUND, "Credential not found"));
    };
    if devices.len() == 1 && mfa_routes::must_keep_app(state, user.user_id, realm.org_id).await? {
        return Ok(error(
            StatusCode::BAD_REQUEST,
            "the organization requires two-factor authentication",
        ));
    }
    mfa_routes::remove_device(state, client, realm.org_id, user.user_id, device).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `PUT /credentials/{id}/label` (`AccountCredentialResource.setLabel`): a name
/// for one of the user's authenticator apps, as a JSON string.
async fn name_credential(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
    client: ClientContext,
    id: &str,
    body: &[u8],
) -> Result<Response, ApiError> {
    if is_restricted_session(state, user.session_id).await? {
        return Ok(error(
            StatusCode::FORBIDDEN,
            "an identity provider does not decide the account's second factor",
        ));
    }
    let Ok(label) = serde_json::from_slice::<String>(body) else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalidRequestMessage"));
    };
    let device = Uuid::parse_str(id).unwrap_or_default();
    let mfa = &state.hardening.mfa;
    match mfa.rename_otp_device(user.user_id, device, &label).await {
        Ok(true) => {}
        Ok(false) => return Ok(error(StatusCode::NOT_FOUND, "Credential not found")),
        Err(e) if e.status_code() == 409 => {
            let taken = "Device already exists with the same name";
            return Ok(error(StatusCode::CONFLICT, taken));
        }
        Err(e) if e.status_code() == 400 => {
            return Ok(error(StatusCode::BAD_REQUEST, &e.to_string()))
        }
        Err(e) => return Err(crate::internal_error("renaming an authenticator app", e)),
    }
    login_hardening::record(
        state,
        client
            .event(AuditEventType::CredentialUpdated)
            .org(realm.org_id)
            .actor_user(user.user_id)
            .metadata(json!({ "kind": "otp", "credentialId": device, "changed": "userLabel" })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ── sessions ─────────────────────────────────────────────────────────────

pub(super) async fn realm_sessions_for(
    state: &HekatekeyState,
    realm: &Realm,
    user_id: Uuid,
) -> Result<Vec<Session>, ApiError> {
    let mut sessions = state
        .sessions
        .list_active_sessions_for_user(user_id)
        .await
        .map_err(|e| crate::internal_error("listing sessions", e))?;
    sessions.retain(|session| session.org_id == realm.org_id);
    crate::auth::active_sessions(state, sessions).await
}

async fn realm_sessions(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
) -> Result<Vec<Session>, ApiError> {
    realm_sessions_for(state, realm, user.user_id).await
}

/// The browser and system a `User-Agent` names, as the account console
/// shows them (`DeviceActivityManager`'s `ua-parser` fields, coarsely).
pub(super) fn device_of(user_agent: Option<&str>) -> (String, String, bool) {
    let ua = user_agent.unwrap_or_default();
    let browser = ["Edg", "Firefox", "Chrome", "Safari"]
        .iter()
        .find(|name| ua.contains(*name))
        .map(|name| if *name == "Edg" { "Edge" } else { name })
        .unwrap_or("Other");
    let os = [
        ("Android", "Android"),
        ("iPhone", "iOS"),
        ("iPad", "iOS"),
        ("Windows", "Windows"),
        ("Mac OS X", "Mac OS X"),
        ("Linux", "Linux"),
    ]
    .iter()
    .find(|(needle, _)| ua.contains(needle))
    .map(|(_, os)| *os)
    .unwrap_or("Other");
    let mobile = ua.contains("Mobile") || os == "Android" || os == "iOS";
    (browser.to_string(), os.to_string(), mobile)
}

/// `SessionRepresentation` (times in seconds, as Keycloak's).
fn session_json(session: &Session, current: Uuid, clients: &[Value]) -> Value {
    let (browser, os, _) = device_of(session.user_agent.as_deref());
    json!({
        "id": session_ref(session.session_id),
        "ipAddress": session.ip_address,
        "started": seconds(session.created_at),
        "lastAccess": seconds(session.last_seen_at),
        "expires": seconds(session.expires_at),
        "browser": browser,
        "os": os,
        "current": session.session_id == current,
        "clients": clients,
    })
}

/// The clients that signed in through `session`, as
/// `SessionResource.createSessionRepresentation` lists them: `clientId`
/// and `clientName` only. A client that no longer exists is left out.
async fn session_clients(
    state: &HekatekeyState,
    realm: &Realm,
    names: &std::collections::HashMap<String, String>,
    session_id: Uuid,
) -> Result<Vec<Value>, ApiError> {
    let ids = state
        .logout
        .store
        .clients_of_session(session_id)
        .await
        .map_err(|e| crate::internal_error("listing the session's clients", e))?;
    let mut clients = Vec::with_capacity(ids.len());
    for id in ids {
        let found = match crate::clients::lookup_client_even_disabled(state, &id).await {
            Ok(client) => client,
            Err(crate::clients::ClientLookupError::Unknown) => continue,
            Err(e) => return Err(crate::internal_error("reading a session client", e)),
        };
        if found.org_id.is_some_and(|org| org != realm.org_id) {
            continue;
        }
        let public_id = names.get(&id).map(String::as_str).unwrap_or(&id);
        clients.push(json!({
            "clientId": public_id,
            "clientName": found.display_name(None),
        }));
    }
    Ok(clients)
}

async fn sessions(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
) -> Result<Response, ApiError> {
    let list = realm_sessions(state, realm, user).await?;
    let names = state
        .keycloak()
        .keycloak_client_ids(realm.org_id)
        .await
        .map_err(|e| crate::internal_error("listing realm client ids", e))?;
    let mut body = Vec::with_capacity(list.len());
    for session in &list {
        let clients = session_clients(state, realm, &names, session.session_id).await?;
        body.push(session_json(session, user.session_id, &clients));
    }
    Ok(Json(Value::Array(body)).into_response())
}

/// `SessionResource.devices`: the sessions grouped by browser and system.
async fn devices(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
) -> Result<Response, ApiError> {
    let list = realm_sessions(state, realm, user).await?;
    let names = state
        .keycloak()
        .keycloak_client_ids(realm.org_id)
        .await
        .map_err(|e| crate::internal_error("listing realm client ids", e))?;
    let mut devices: Vec<(String, String, bool, Vec<&Session>)> = Vec::new();
    for session in &list {
        let (browser, os, mobile) = device_of(session.user_agent.as_deref());
        match devices
            .iter_mut()
            .find(|(b, o, _, _)| *b == browser && *o == os)
        {
            Some(device) => device.3.push(session),
            None => devices.push((browser, os, mobile, vec![session])),
        }
    }
    let mut body = Vec::with_capacity(devices.len());
    for (browser, os, mobile, sessions) in devices {
        let latest = sessions
            .iter()
            .max_by_key(|s| s.last_seen_at)
            .expect("a device has a session");
        let mut nested = Vec::with_capacity(sessions.len());
        for session in &sessions {
            let clients = session_clients(state, realm, &names, session.session_id).await?;
            nested.push(session_json(session, user.session_id, &clients));
        }
        body.push(json!({
            "id": session_ref(latest.session_id),
            "ipAddress": latest.ip_address,
            "os": os,
            "browser": browser,
            "lastAccess": seconds(latest.last_seen_at),
            "current": sessions.iter().any(|s| s.session_id == user.session_id),
            "mobile": mobile,
            "sessions": nested,
        }));
    }
    Ok(Json(Value::Array(body)).into_response())
}

/// `SessionResource.logout` (`current=true`: every session, this one
/// included) and `SessionResource.logout(id)`; `204` either way.
async fn sign_out_sessions(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
    only: Option<&str>,
    including_current: bool,
) -> Result<Response, ApiError> {
    if only.is_none() {
        let sessions = &state.sessions;
        let ended = sessions.end_sign_ins(user.user_id, Some(realm.org_id));
        ended
            .await
            .map_err(|e| crate::internal_error("ending sign-ins in progress", e))?;
    }
    // Listed only now: a sign-in finished before that is among them.
    let list = realm_sessions(state, realm, user).await?;
    for session in list {
        let selected = match only {
            Some(id) => session_ref(session.session_id).to_string() == id,
            None => including_current || session.session_id != user.session_id,
        };
        if !selected {
            continue;
        }
        state
            .sessions
            .revoke_session(session.session_id)
            .await
            .map_err(|e| crate::internal_error("revoking a session", e))?;
        crate::ssf::events::session_revoked(
            state,
            user.user_id,
            realm.org_id,
            session.session_id,
            hekatekey_identity::security_event::InitiatingEntity::User,
            "Signed out from the account API",
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ── applications ─────────────────────────────────────────────────────────

/// `AccountRestService.applications` (`AccountRestService.java:571`):
/// consents in the realm, plus a client recorded on an active session
/// even when it has no consent (`inUse`). Offline sessions and
/// `alwaysDisplayInConsole` stay out.
async fn applications(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
) -> Result<Response, ApiError> {
    let consents = state
        .provider
        .authorization
        .list_consents(user.user_id)
        .await
        .map_err(|e| crate::internal_error("listing consents", e))?;
    let names = state
        .keycloak()
        .keycloak_client_ids(realm.org_id)
        .await
        .map_err(|e| crate::internal_error("reading client ids", e))?;
    let mut in_use = HashSet::new();
    for session in realm_sessions(state, realm, user).await? {
        let ids = state
            .logout
            .store
            .clients_of_session(session.session_id)
            .await
            .map_err(|e| crate::internal_error("listing the session's clients", e))?;
        in_use.extend(ids);
    }
    let mut seen = HashSet::new();
    let mut body = Vec::new();
    for consent in consents.iter().filter(|c| c.org_id == realm.org_id) {
        seen.insert(consent.client_id.clone());
        let client = crate::clients::lookup_client_even_disabled(state, &consent.client_id)
            .await
            .ok();
        body.push(json!({
            "clientId": names.get(&consent.client_id).unwrap_or(&consent.client_id),
            "clientName": client.as_ref().map(|c| c.display_name(None)),
            "userConsentRequired": true,
            "inUse": in_use.contains(&consent.client_id),
            "offlineAccess": consent.scopes.iter().any(|s| s == "offline_access"),
            "effectiveUrl": client.as_ref().and_then(|c| c.metadata.client_uri.clone()),
            "consent": {
                "grantedScopes": consent.scopes.iter().map(|s| json!({ "name": s })).collect::<Vec<_>>(),
                "createdDate": millis(consent.granted_at),
                "lastUpdatedDate": millis(consent.updated_at),
            },
        }));
    }
    let mut extras = Vec::new();
    for id in in_use {
        if id.is_empty() || seen.contains(&id) {
            continue;
        }
        let client = match crate::clients::lookup_client_even_disabled(state, &id).await {
            Ok(client) => client,
            Err(_) => continue,
        };
        if client.org_id.is_some_and(|org| org != realm.org_id) {
            continue;
        }
        let client_id = names.get(&id).cloned().unwrap_or(id);
        extras.push((client_id, client));
    }
    extras.sort_by(|left, right| left.0.cmp(&right.0));
    for (client_id, client) in extras {
        body.push(json!({
            "clientId": client_id,
            "clientName": client.display_name(None),
            "userConsentRequired": false,
            "inUse": true,
            "offlineAccess": false,
            "effectiveUrl": client.metadata.client_uri,
        }));
    }
    Ok(Json(Value::Array(body)).into_response())
}

/// The `{clientId}` of `DELETE /applications/{clientId}/sessions`.
/// `Some("")` is still this route: Keycloak answers 204 for a client id
/// it does not have.
fn application_sessions_client(path: &str) -> Option<&str> {
    let segment = path
        .strip_prefix("/applications/")?
        .strip_suffix("/sessions")?;
    (!segment.contains('/')).then_some(segment)
}

/// `AccountRestService.revokeApplicationSessions`
/// (`AccountRestService.java:408`): 204 when the realm has no such client.
/// An active session that signed in through the client is ended entirely,
/// so its token stops working. Offline sessions stay.
fn percent_decode_segment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn revoke_application_sessions(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
    client_id: &str,
) -> Result<Response, ApiError> {
    let decoded = percent_decode_segment(client_id);
    let storage = match state
        .keycloak()
        .hekatekey_client_id(realm.org_id, &decoded)
        .await
        .map_err(|e| crate::internal_error("reading the client id", e))?
        .filter(|id| !id.is_empty())
    {
        Some(id) => id,
        None => match crate::clients::lookup_client_even_disabled(state, &decoded).await {
            Ok(client) if client.org_id.is_none() || client.org_id == Some(realm.org_id) => {
                client.client_id
            }
            Ok(_) | Err(crate::clients::ClientLookupError::Unknown) => {
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            Err(e) => return Err(crate::internal_error("reading the client", e)),
        },
    };
    let sessions = realm_sessions(state, realm, user).await?;
    for session in sessions {
        let ids = state
            .logout
            .store
            .clients_of_session(session.session_id)
            .await
            .map_err(|e| crate::internal_error("listing the session's clients", e))?;
        if !ids.iter().any(|id| id == &storage) {
            continue;
        }
        state
            .sessions
            .revoke_session(session.session_id)
            .await
            .map_err(|e| crate::internal_error("revoking a session", e))?;
        crate::ssf::events::session_revoked(
            state,
            user.user_id,
            realm.org_id,
            session.session_id,
            hekatekey_identity::security_event::InitiatingEntity::User,
            "Signed out an application from the account API",
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ── linked accounts ──────────────────────────────────────────────────────

/// Largest `search` parameter accepted on `GET /linked-accounts`.
const MAX_LINKED_SEARCH_LEN: usize = 256;
/// Largest page size returned by `GET /linked-accounts`.
const MAX_LINKED_PAGE_SIZE: usize = 1000;

pub(super) struct AccountProvider {
    pub(super) id: Uuid,
    pub(super) alias: String,
    pub(super) display_name: String,
    pub(super) social: bool,
    pub(super) enabled: bool,
}

impl AccountProvider {
    fn from_oidc(provider: &IdentityProvider) -> Self {
        let display_name = if provider.display_name.trim().is_empty() {
            provider.provider_preset.display_name().to_string()
        } else {
            provider.display_name.clone()
        };
        let social = !matches!(
            provider.provider_preset,
            ProviderPreset::GenericOidc | ProviderPreset::GenericOauth2
        );
        Self {
            id: provider.id,
            alias: provider.alias.clone(),
            display_name,
            social,
            enabled: provider.enabled,
        }
    }

    fn from_saml(provider: &SamlIdentityProvider) -> Self {
        let display_name = if provider.display_name.trim().is_empty() {
            provider.alias.clone()
        } else {
            provider.display_name.clone()
        };
        Self {
            id: provider.id,
            alias: provider.alias.clone(),
            display_name,
            social: false,
            enabled: provider.enabled,
        }
    }
}

pub(super) async fn all_realm_providers(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<Vec<AccountProvider>, ApiError> {
    let oidc = state
        .storage
        .identity_providers
        .list(org_id)
        .await
        .map_err(|e| crate::internal_error("listing identity providers", e))?;
    let saml = state
        .saml
        .store
        .list_providers(org_id)
        .await
        .map_err(|e| crate::internal_error("listing SAML identity providers", e))?;
    let mut out: Vec<AccountProvider> = oidc.iter().map(AccountProvider::from_oidc).collect();
    out.extend(saml.iter().map(AccountProvider::from_saml));
    Ok(out)
}

pub(super) async fn user_federated_links(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Vec<FederatedIdentityLink>, ApiError> {
    let mut links = state
        .storage
        .broker_identities
        .list_for_account(org_id, user_id)
        .await
        .map_err(|e| crate::internal_error("listing federated identities", e))?;
    let saml = state
        .storage
        .saml_identities
        .list_for_account(org_id, user_id)
        .await
        .map_err(|e| crate::internal_error("listing SAML federated identities", e))?;
    links.extend(saml);
    Ok(links)
}

/// Keycloak `LinkedAccountsResource.matchesLinkedProvider`: exact when wrapped
/// in `"..."`, case-insensitive infix when wrapped in `*...*`, otherwise
/// case-insensitive prefix (stripping a trailing `*`).
fn matches_linked_search(provider: &AccountProvider, raw: Option<&str>) -> bool {
    let Some(search) = raw.filter(|s| !s.trim().is_empty()) else {
        return true;
    };
    if search.len() > 1 && search.starts_with('"') && search.ends_with('"') {
        let exact = &search[1..search.len() - 1];
        return provider.alias == exact || provider.display_name == exact;
    }
    let alias_lower = provider.alias.to_lowercase();
    let display_lower = provider.display_name.to_lowercase();
    if search.len() > 1 && search.starts_with('*') && search.ends_with('*') {
        let needle = search[1..search.len() - 1].to_lowercase();
        return alias_lower.contains(&needle) || display_lower.contains(&needle);
    }
    let prefix = search.strip_suffix('*').unwrap_or(search).to_lowercase();
    alias_lower.starts_with(&prefix) || display_lower.starts_with(&prefix)
}

fn linked_account_json(provider: &AccountProvider, link: Option<&FederatedIdentityLink>) -> Value {
    let mut rep = json!({
        "connected": link.is_some(),
        "social": provider.social,
        "providerAlias": provider.alias,
        "providerName": provider.alias,
        "displayName": provider.display_name,
    });
    if let Some(link) = link {
        let username = link
            .external_email
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&link.external_subject);
        rep["linkedUsername"] = Value::String(username.to_string());
    }
    rep
}

#[derive(Default)]
struct LinkedAccountsQuery {
    linked: Option<bool>,
    search: Option<String>,
    first: Option<usize>,
    max: Option<usize>,
}

fn parse_linked_query(query: &str) -> Result<LinkedAccountsQuery, Response> {
    let mut out = LinkedAccountsQuery::default();
    for (k, v) in form_urlencoded::parse(query.as_bytes()) {
        match k.as_ref() {
            "linked" if !v.is_empty() => match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => out.linked = Some(true),
                "false" | "0" => out.linked = Some(false),
                _ => return Err(error(StatusCode::BAD_REQUEST, "invalid linked parameter")),
            },
            "search" => {
                if v.len() > MAX_LINKED_SEARCH_LEN {
                    return Err(error(StatusCode::BAD_REQUEST, "search parameter too long"));
                }
                out.search = Some(v.into_owned());
            }
            "first" if !v.is_empty() => {
                let parsed: i64 = v
                    .parse()
                    .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid first parameter"))?;
                out.first = Some(parsed.max(0) as usize);
            }
            "max" if !v.is_empty() => {
                let parsed: i64 = v
                    .parse()
                    .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid max parameter"))?;
                out.max = Some(parsed.max(0).min(MAX_LINKED_PAGE_SIZE as i64) as usize);
            }
            _ => {}
        }
    }
    Ok(out)
}

fn decode_path_segment(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `GET /realms/{realm}/account/linked-accounts`
/// (`LinkedAccountsResource.linkedAccounts`).
async fn linked_accounts(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
    query: &str,
) -> Result<Response, ApiError> {
    let q = match parse_linked_query(query) {
        Ok(q) => q,
        Err(resp) => return Ok(resp),
    };
    let providers = all_realm_providers(state, realm.org_id).await?;
    let links = user_federated_links(state, realm.org_id, user.user_id).await?;
    let link_by_provider: HashMap<Uuid, &FederatedIdentityLink> =
        links.iter().map(|l| (l.provider_id, l)).collect();

    let mut rows: Vec<(String, Value)> = providers
        .iter()
        .filter(|p| p.enabled && matches_linked_search(p, q.search.as_deref()))
        .filter_map(|p| {
            let link = link_by_provider.get(&p.id).copied();
            match q.linked {
                None => Some((p.alias.to_lowercase(), linked_account_json(p, link))),
                Some(true) => {
                    link.map(|l| (p.alias.to_lowercase(), linked_account_json(p, Some(l))))
                }
                Some(false) if link.is_none() => {
                    Some((p.alias.to_lowercase(), linked_account_json(p, None)))
                }
                Some(false) => None,
            }
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));

    let first = q.first.unwrap_or(0);
    let max = q.max.unwrap_or(if q.linked.is_some() {
        100
    } else {
        MAX_LINKED_PAGE_SIZE
    });
    let items: Vec<Value> = rows
        .into_iter()
        .skip(first)
        .take(max)
        .map(|(_, v)| v)
        .collect();
    Ok(Json(Value::Array(items)).into_response())
}

/// Outcome of attempting to unlink a federated identity provider.
pub(super) enum UnlinkResult {
    Removed,
    Refused(&'static str),
}

pub(super) async fn unlink_provider(
    state: &HekatekeyState,
    realm: &Realm,
    user_id: Uuid,
    client: ClientContext,
    raw_alias: &str,
) -> Result<UnlinkResult, ApiError> {
    let Some(alias) = decode_path_segment(raw_alias)
        .filter(|a| !a.trim().is_empty() && !a.contains('/') && !a.chars().any(char::is_control))
    else {
        return Ok(UnlinkResult::Refused("missingIdentityProviderMessage"));
    };

    let record = member(state, realm.org_id, user_id).await?;
    if record.status != hekatekey_identity::role::MemberStatus::Active {
        return Ok(UnlinkResult::Refused("accountDisabledMessage"));
    }

    let (provider_id, canonical_alias, protocol, is_saml) = if let Some(oidc) = state
        .storage
        .identity_providers
        .get_by_alias(realm.org_id, &alias)
        .await
        .map_err(|e| crate::internal_error("reading an identity provider", e))?
    {
        (oidc.id, oidc.alias, "oidc", false)
    } else if let Some(saml) = state
        .saml
        .store
        .get_provider_by_alias(realm.org_id, &alias)
        .await
        .map_err(|e| crate::internal_error("reading a SAML identity provider", e))?
    {
        (saml.id, saml.alias, "saml", true)
    } else {
        return Ok(UnlinkResult::Refused("identityProviderNotFoundMessage"));
    };

    let links = user_federated_links(state, realm.org_id, user_id).await?;
    if !links.iter().any(|l| l.provider_id == provider_id) {
        return Ok(UnlinkResult::Refused("federatedIdentityNotActiveMessage"));
    }

    // Refuse removing the last viable sign-in method so the user cannot lock
    // themselves out of the realm.
    let enabled_provider_ids: HashSet<Uuid> = all_realm_providers(state, realm.org_id)
        .await?
        .into_iter()
        .filter(|p| p.enabled)
        .map(|p| p.id)
        .collect();
    let has_other_enabled_link = links
        .iter()
        .any(|l| l.provider_id != provider_id && enabled_provider_ids.contains(&l.provider_id));
    let has_password = if !has_other_enabled_link {
        state
            .keycloak()
            .credential_dates(user_id)
            .await
            .map_err(|e| crate::internal_error("checking user credentials", e))?
            .password
            .is_some()
    } else {
        false
    };
    let has_passkey = if !(has_other_enabled_link || has_password) {
        !state
            .storage
            .webauthn
            .list_credentials_for_account(user_id)
            .await
            .map_err(|e| crate::internal_error("checking user passkeys", e))?
            .is_empty()
    } else {
        false
    };
    let has_directory = if !(has_other_enabled_link || has_password || has_passkey) {
        match &state.storage.directories {
            Some(store) => match store
                .link_of(realm.org_id, user_id)
                .await
                .map_err(|e| crate::internal_error("checking user directory link", e))?
            {
                Some(link) if !link.suspended && link.gone_since.is_none() => store
                    .components(realm.org_id)
                    .await
                    .map_err(|e| crate::internal_error("checking directory status", e))?
                    .iter()
                    .any(|c| {
                        c.component.id == link.component_id
                            && c.component.is_directory()
                            && (c.component.get("enabled").is_none() || c.component.flag("enabled"))
                    }),
                _ => false,
            },
            None => false,
        }
    } else {
        false
    };
    if !(has_other_enabled_link || has_password || has_passkey || has_directory) {
        return Ok(UnlinkResult::Refused(
            "federatedIdentityRemovingLastProviderMessage",
        ));
    }

    let store = if is_saml {
        state.storage.saml_identities.as_ref()
    } else {
        state.storage.broker_identities.as_ref()
    };
    let removed = store
        .unlink(realm.org_id, user_id, provider_id)
        .await
        .map_err(|e| crate::internal_error("removing a federated identity", e))?;
    if !removed {
        return Ok(UnlinkResult::Refused("federatedIdentityNotActiveMessage"));
    }

    login_hardening::record(
        state,
        client
            .event(AuditEventType::ScimUserUpdated)
            .org(realm.org_id)
            .actor_user(user_id)
            .target_user(user_id)
            .metadata(json!({
                "federatedIdentity": "removed",
                "selfService": true,
                "providerId": provider_id,
                "alias": canonical_alias,
                "protocol": protocol,
            })),
    )
    .await;

    Ok(UnlinkResult::Removed)
}

/// `DELETE /realms/{realm}/account/linked-accounts/{providerAlias}`
/// (`LinkedAccountsResource.removeLinkedAccount`): unlinks the provider when
/// another viable sign-in method remains (password, passkey, directory link, or
/// another enabled linked provider), and cascades removal of stored broker
/// tokens.
async fn remove_linked_account(
    state: &HekatekeyState,
    realm: &Realm,
    user: &AccountUser,
    client: ClientContext,
    raw_alias: &str,
) -> Result<Response, ApiError> {
    match unlink_provider(state, realm, user.user_id, client, raw_alias).await? {
        UnlinkResult::Removed => Ok(StatusCode::NO_CONTENT.into_response()),
        UnlinkResult::Refused(msg) => Ok(error(StatusCode::BAD_REQUEST, msg)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_requests_reach_the_rest_service() {
        let mut headers = HeaderMap::new();
        assert!(!wants_json(&headers));
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert!(wants_json(&headers));
    }

    #[test]
    fn a_single_validation_error_is_also_at_the_top_level() {
        let body = errors_body(vec![FieldError {
            field: "email",
            message: "error-invalid-email",
        }]);
        assert_eq!(body["field"], "email");
        assert_eq!(body["errors"][0]["errorMessage"], "error-invalid-email");
    }

    #[test]
    fn devices_are_named_from_the_user_agent() {
        let (browser, os, mobile) = device_of(Some(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
        ));
        assert_eq!(
            (browser.as_str(), os.as_str(), mobile),
            ("Safari", "Mac OS X", false)
        );
    }

    #[test]
    fn account_roles_check_matches_required_roles() {
        let viewer = AccountUser {
            user_id: Uuid::nil(),
            session_id: Uuid::nil(),
            roles: vec!["view-profile".to_string()],
            client_id: String::new(),
        };
        assert!(viewer.has_any_role(&["manage-account", "view-profile"]));
        assert!(!viewer.has_any_role(&["manage-account"]));

        let empty = AccountUser {
            user_id: Uuid::nil(),
            session_id: Uuid::nil(),
            roles: Vec::new(),
            client_id: String::new(),
        };
        assert!(!empty.has_any_role(&["manage-account", "view-profile"]));
    }

    #[test]
    fn linked_search_and_query_parsing_follow_keycloak_rules() {
        let provider = AccountProvider {
            id: Uuid::nil(),
            alias: "corp-okta".into(),
            display_name: "Corporate Okta".into(),
            social: false,
            enabled: true,
        };
        assert!(matches_linked_search(&provider, None));
        assert!(matches_linked_search(&provider, Some("corp")));
        assert!(matches_linked_search(&provider, Some("corp*")));
        assert!(!matches_linked_search(&provider, Some("okta")));
        assert!(matches_linked_search(&provider, Some("*okta*")));
        assert!(matches_linked_search(&provider, Some("\"corp-okta\"")));
        assert!(!matches_linked_search(&provider, Some("\"CORP-OKTA\"")));
        assert!(!matches_linked_search(&provider, Some("\"")));

        let parsed = parse_linked_query("linked=true&search=corp&first=2&max=50").unwrap();
        assert_eq!(parsed.linked, Some(true));
        assert_eq!(parsed.search.as_deref(), Some("corp"));
        assert_eq!(parsed.first, Some(2));
        assert_eq!(parsed.max, Some(50));
        assert!(parse_linked_query("linked=maybe").is_err());
        assert!(parse_linked_query("max=notanumber").is_err());
        assert_eq!(
            decode_path_segment("corp%2Dokta").as_deref(),
            Some("corp-okta")
        );
        assert_eq!(decode_path_segment("bad%2"), None);
    }
}
