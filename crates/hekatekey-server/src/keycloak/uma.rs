//! UMA 2.0 on a realm: the discovery document, the Protection API and the
//! `urn:ietf:params:oauth:grant-type:uma-ticket` grant.
//!
//! A permission ticket is a short-lived JWT signed by this deployment
//! (`typ: uma-ticket`). Its `jti` and exact expiry are recorded in the
//! replay store and accepted once. The grant evaluates the resource
//! server's policies with the same [`Evaluator`] the Admin API uses.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use axum::body::to_bytes;
use axum::extract::{FromRequestParts, Request};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::authorization_services::evaluate::{
    local_time, Budget, Caller, Evaluator, Questions,
};
use hekatekey_identity::authorization_services::representation::{
    resource_json, Directory, Draft, Names, Refusal,
};
use hekatekey_identity::authorization_services::{
    uri, Applied, AuthorizationServicesStore, Owner, Resource, ResourceQuery, Settings, Target,
};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::keycloak_storage::{KeycloakRole, KeycloakStore, RoleHolder};
use hekatekey_identity::oauth_client::client_subject_uuid;
use hekatekey_identity::role::Role;
use hekatekey_identity::token::{
    typ_matches, AccessTokenClaims, AccessTokenGrant, Audience, TokenSubjectKind,
};
use hekatekey_resource::dpop::VerifiedProof;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::admin::authorization_directory;
use super::{client_ids, Realm};
use crate::auth::login_hardening::{enforce_oauth_rate_limit, ClientContext};
use crate::auth::token_routes::{
    issued_at, member_in_good_standing, org_config, principal_of_any_audience, token_type_of,
    ClaimExtras, OAuthError, TokenRequest,
};
use crate::clients::authenticator::AuthenticatedClient;
use crate::mtls::PresentedCertificate;
use crate::HekatekeyState;

/// `urn:ietf:params:oauth:grant-type:uma-ticket`.
pub const GRANT: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";

const PROTECTION_ROLE: &str = "uma_protection";
const TICKET_TYP: &str = "uma-ticket";
const PCT_TYP: &str = "uma-pct";
/// How long a permission ticket stays acceptable, in seconds.
const TICKET_TTL: i64 = 300;
/// How long a persisted claims token (`pct`) stays valid, in seconds.
const PCT_TTL: i64 = 3600;
/// How long a submitted permission request marker is retained, in seconds.
const REQUEST_SUBMITTED_TTL: i64 = 3600;
const CLAIM_TOKEN_FORMAT_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const CLAIM_TOKEN_FORMAT_ID_TOKEN: &str =
    "https://openid.net/specs/openid-connect-core-1_0.html#IDToken";
const MAX_CLAIM_TOKEN_BYTES: usize = 16 * 1024;
const MAX_PUSHED_CLAIMS: usize = 64;
const MAX_CLAIM_NAME_LEN: usize = 128;
const MAX_CLAIM_VALUES: usize = 32;
const MAX_CLAIM_VALUE_LEN: usize = 1024;
const MAX_PUSHED_TOTAL_BYTES: usize = 16 * 1024;
const MAX_PERMISSIONS_LIMIT: usize = 1000;
const MAX_BODY: usize = 1024 * 1024;
/// Resources read in one write, so a name already taken is not missed.
const READ_CAP: i64 = 10_000;
const WRITE_ATTEMPTS: u32 = 8;
const DEFAULT_PAGE: i64 = 100;

/// Identity and token claims that pushed `claim_token` values may never set
/// or overwrite.
const RESERVED_CLAIMS: &[&str] = &[
    "sub",
    "iss",
    "aud",
    "azp",
    "exp",
    "iat",
    "nbf",
    "jti",
    "org_id",
    "role",
    "realm_access",
    "resource_access",
    "groups",
    "scope",
    "authorization",
    "act",
    "may_act",
    "agent_id",
    "cnf",
    "acr",
    "amr",
    "auth_time",
    "sid",
    "typ",
    "client_id",
];

/// Answer `tail` under `realm`: UMA discovery or the Protection API.
pub(crate) async fn serve(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    tail: &str,
    request: Request,
) -> Response {
    let path = tail.trim_end_matches('/');
    if path == "/.well-known/uma2-configuration" {
        return discovery(state, realm, issuer, request.method()).await;
    }
    if let Some(rest) = path.strip_prefix("/authz/protection") {
        return protection(state, realm, issuer, rest, request).await;
    }
    missing()
}

/// Give `client_id` (a Hekatekey client id) the `uma_protection` role and
/// map it to the client's service account when that account exists.
/// Neither missing is an error: enabling authorization creates the role
/// before the first client-credentials token, and the first token maps it.
pub(crate) async fn grant_protection(
    state: &HekatekeyState,
    org_id: Uuid,
    client_id: &str,
) -> Result<(), Error> {
    let Some(store) = state.storage.keycloak.as_deref() else {
        return Ok(());
    };
    let role_id = protection_role(store, org_id, client_id).await?;
    let Some(account) = store.client_service_account(client_id).await? else {
        return Ok(());
    };
    store
        .set_role_mapping(
            org_id,
            RoleHolder::ServiceAccount(account.user_id),
            role_id,
            true,
        )
        .await
}

/// The `uma-ticket` grant when authenticated by a confidential resource server
/// client. The authenticated client is the resource server named by `audience`.
/// A ticket, when present, is the request; `permission` is the request
/// otherwise. `subject_token` names who is asking and is not itself a
/// requesting party token.
pub(crate) async fn ticket_grant(
    state: &HekatekeyState,
    client: &AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    let realm = super::current().ok_or_else(|| {
        OAuthError::invalid_request("the uma-ticket grant is only available on a realm")
    })?;
    if client.client.org_id != Some(realm.org_id) {
        return Err(OAuthError::unauthorized_client(
            "this client belongs to another realm",
        ));
    }
    let options = parse_uma_options(request)?;
    if request.audience.len() != 1 {
        return Err(OAuthError::invalid_request(
            "audience must name the resource server once",
        ));
    }
    let published = client_ids::published(&client.client.client_id)
        .await
        .map_err(|e| OAuthError::server("reading the client id", e))?;
    let asked = &request.audience[0];
    if asked != &published && asked != &client.client.client_id {
        return Err(OAuthError::unauthorized_client(
            "audience must be this resource server",
        ));
    }
    let caller = UmaCaller {
        rs_client_id: client.client.client_id.clone(),
        rs_published: published.clone(),
        caller_client_id: client.client.client_id.clone(),
        caller_published: published,
        cnf_x5t: client.certificate_binding_with(proof.is_some()),
        bearer_subject: None,
    };
    ticket_grant_inner(state, &realm, &caller, request, &options, proof).await
}

/// The `uma-ticket` grant when authenticated by `Authorization: Bearer <token>`
/// without client credentials (Keycloak `AuthzClient.authorization(token)`).
pub(crate) async fn bearer_ticket_grant(
    state: &HekatekeyState,
    bearer_token: &str,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    let realm = super::current().ok_or_else(|| {
        OAuthError::invalid_request("the uma-ticket grant is only available on a realm")
    })?;
    if request
        .subject_token
        .as_deref()
        .is_some_and(|s| !s.is_empty())
    {
        return Err(OAuthError::invalid_request(
            "subject_token cannot be combined with Authorization: Bearer",
        ));
    }
    let options = parse_uma_options(request)?;
    let (subject, caller_client_id, caller_published, bearer_claims) =
        verify_bearer_subject(state, &realm, bearer_token).await?;
    let (rs_client_id, rs_published) =
        resolve_bearer_resource_server(state, &realm, request).await?;
    if !token_audience_allowed(state, &realm, &bearer_claims, &rs_client_id, &rs_published).await? {
        return Err(OAuthError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "bearer token audience does not allow this resource server",
        ));
    }
    let caller = UmaCaller {
        rs_client_id,
        rs_published,
        caller_client_id,
        caller_published,
        cnf_x5t: None,
        bearer_subject: Some(subject),
    };
    ticket_grant_inner(state, &realm, &caller, request, &options, proof).await
}

struct UmaCaller {
    rs_client_id: String,
    rs_published: String,
    caller_client_id: String,
    caller_published: String,
    cnf_x5t: Option<String>,
    bearer_subject: Option<Subject>,
}

async fn token_audience_allowed(
    state: &HekatekeyState,
    realm: &Realm,
    claims: &AccessTokenClaims,
    rs_client_id: &str,
    rs_published: &str,
) -> Result<bool, OAuthError> {
    let config = org_config(state, realm.org_id).await?;
    let azp = claims.extra.get("azp").and_then(Value::as_str);
    if claims.aud.is_general(&config.audience(), azp) {
        return Ok(true);
    }
    // When a token carries a narrowed audience (e.g. an RFC 8707 `resource`
    // parameter), the issuing client (`azp`) may still appear in `aud`. That
    // self-reference must not count as targeting the issuing client's own
    // resource-server or Protection API endpoints.
    let rs_is_azp = claims.client_id == rs_client_id
        || claims.client_id == rs_published
        || azp == Some(rs_client_id)
        || azp == Some(rs_published);
    if rs_is_azp {
        return Ok(false);
    }
    Ok(claims.aud.contains(rs_client_id) || claims.aud.contains(rs_published))
}

async fn verify_bearer_subject(
    state: &HekatekeyState,
    realm: &Realm,
    bearer_token: &str,
) -> Result<(Subject, String, String, AccessTokenClaims), OAuthError> {
    let invalid = |msg: &str| OAuthError::new(StatusCode::UNAUTHORIZED, "invalid_token", msg);
    let resolved =
        principal_of_any_audience(state, bearer_token, None, &PresentedCertificate::default())
            .await
            .map_err(|_| invalid("bearer access token is not valid"))?;
    if resolved.claims.org_id != realm.org_id {
        return Err(invalid("bearer access token belongs to another realm"));
    }
    if resolved.claims.act.is_some()
        || resolved.claims.agent_id.is_some()
        || resolved.claims.may_act.is_some()
        || resolved.claims.downscoped
        || resolved.is_partial
        || resolved.claims.extra.contains_key("authorization")
    {
        return Err(invalid(
            "bearer token must be a full user or client access token, not a delegated, \
             downscoped, or requesting party token",
        ));
    }
    let caller_client_id = resolved.claims.client_id.clone();
    if hekatekey_identity::oauth_client::looks_like_client_id(&caller_client_id) {
        let Some(client) = state
            .oauth
            .store
            .get(&caller_client_id)
            .await
            .map_err(|e| OAuthError::server("reading bearer token client", e))?
        else {
            return Err(invalid("bearer token client does not exist"));
        };
        if client.org_id != Some(realm.org_id) || !client.enabled {
            return Err(invalid("bearer token client is disabled or outside realm"));
        }
    }
    let caller_published = client_ids::published(&caller_client_id)
        .await
        .map_err(|e| OAuthError::server("reading caller client id", e))?;
    let id = resolved
        .claims
        .subject_uuid()
        .ok_or_else(|| invalid("bearer token has no subject"))?;
    let token_claims = match serde_json::to_value(&resolved.claims) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    };
    let token_scopes = Some(crate::keycloak::claims::applied_scopes(&resolved.claims));
    let subject = match resolved.claims.kind {
        TokenSubjectKind::User => {
            let role = member_in_good_standing(state, realm.org_id, id)
                .await
                .map_err(|e| OAuthError::server("reading the member", e.message()))?
                .ok_or_else(|| invalid("bearer token user is not active"))?;
            Subject {
                id,
                kind: TokenSubjectKind::User,
                role: Some(role),
                account: false,
                token_claims,
                token_scopes,
                token_client: Some(caller_client_id.clone()),
            }
        }
        TokenSubjectKind::Client => Subject {
            id,
            kind: TokenSubjectKind::Client,
            role: None,
            account: true,
            token_claims,
            token_scopes,
            token_client: Some(caller_client_id.clone()),
        },
        TokenSubjectKind::Agent => {
            return Err(invalid("bearer token must be a user or a client"));
        }
    };
    Ok((subject, caller_client_id, caller_published, resolved.claims))
}

async fn resolve_bearer_resource_server(
    state: &HekatekeyState,
    realm: &Realm,
    request: &TokenRequest,
) -> Result<(String, String), OAuthError> {
    if request.audience.len() > 1 {
        return Err(OAuthError::invalid_request(
            "audience must name at most one resource server",
        ));
    }
    let target_name = if let Some(ticket) = request.ticket.as_deref().filter(|s| !s.is_empty()) {
        let ticket_rs = peek_ticket_resource_server(state, realm, ticket).await?;
        if let Some(asked) = request.audience.first() {
            let resolved_asked = resolve_realm_client_id(asked).await?;
            let resolved_ticket = resolve_realm_client_id(&ticket_rs).await?;
            if asked != &ticket_rs && resolved_asked != resolved_ticket {
                return Err(OAuthError::invalid_grant(
                    "audience does not match the permission ticket resource server",
                ));
            }
        }
        ticket_rs
    } else if let Some(asked) = request.audience.first() {
        asked.clone()
    } else {
        return Err(OAuthError::invalid_request(
            "audience or ticket is required",
        ));
    };
    let rs_client_id = resolve_realm_client_id(&target_name)
        .await?
        .ok_or_else(|| {
            OAuthError::unauthorized_client("the requested audience is not a resource server")
        })?;
    let Some(rs_client) = state
        .oauth
        .store
        .get(&rs_client_id)
        .await
        .map_err(|e| OAuthError::server("reading resource server client", e))?
    else {
        return Err(OAuthError::unauthorized_client(
            "the requested audience is not a resource server",
        ));
    };
    if rs_client.org_id != Some(realm.org_id) || !rs_client.enabled {
        return Err(OAuthError::unauthorized_client(
            "the requested audience belongs to another realm or is disabled",
        ));
    }
    let rs_published = client_ids::published(&rs_client.client_id)
        .await
        .map_err(|e| OAuthError::server("reading resource server client id", e))?;
    Ok((rs_client.client_id, rs_published))
}

async fn resolve_realm_client_id(raw: &str) -> Result<Option<String>, OAuthError> {
    if let Some(resolved) = client_ids::resolve(raw)
        .await
        .map_err(|e| OAuthError::server("resolving client id", e))?
    {
        return Ok(Some(resolved));
    }
    if hekatekey_identity::oauth_client::looks_like_client_id(raw) {
        return Ok(Some(raw.to_string()));
    }
    Ok(None)
}

async fn peek_ticket_resource_server(
    state: &HekatekeyState,
    realm: &Realm,
    ticket: &str,
) -> Result<String, OAuthError> {
    let config = org_config(state, realm.org_id).await?;
    let jwks = state
        .tokens
        .jwks()
        .await
        .map_err(|e| OAuthError::server("reading the signing keys", e))?;
    let verified = hekatekey_identity::token::verify_jws_with_pqc(
        ticket,
        jwks.as_ref(),
        config.settings.pqc_only,
    )
    .map_err(|_| OAuthError::invalid_grant("the permission ticket is not a valid signature"))?;
    if !verified
        .typ
        .as_deref()
        .is_some_and(|typ| typ_matches(typ, TICKET_TYP))
    {
        return Err(OAuthError::invalid_grant(
            "the permission ticket has the wrong typ",
        ));
    }
    let payload: TicketPayload = serde_json::from_slice(&verified.payload)
        .map_err(|_| OAuthError::invalid_grant("the permission ticket is not readable"))?;
    if payload.iss != config.issuer || payload.org_id != realm.org_id {
        return Err(OAuthError::invalid_grant(
            "the permission ticket belongs to another realm",
        ));
    }
    payload
        .azp
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthError::invalid_grant("the permission ticket has no resource server"))
}

async fn ticket_grant_inner(
    state: &HekatekeyState,
    realm: &Realm,
    caller: &UmaCaller,
    request: &TokenRequest,
    options: &UmaOptions,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    let store = authz_store(state).map_err(oauth_of_http)?;
    let Some(settings) = store
        .settings(&caller.rs_client_id)
        .await
        .map_err(|e| OAuthError::server("reading the resource server", e))?
    else {
        return Err(OAuthError::unauthorized_client(
            "this client is not a resource server",
        ));
    };
    let subject = match &caller.bearer_subject {
        Some(subject) => subject.clone(),
        None => {
            subject_of(
                state,
                realm,
                &caller.rs_client_id,
                &caller.rs_published,
                request.subject_token.as_deref(),
            )
            .await?
        }
    };
    let resolved_claims = resolve_claims(state, realm, caller, &subject, request, options).await?;
    let prior_rpt = match request.rpt.as_deref().filter(|s| !s.is_empty()) {
        Some(raw_rpt) => {
            Some(accept_rpt(state, realm, store, caller, &subject, &settings, raw_rpt).await?)
        }
        None => None,
    };
    let (asked_perms, resolve_format, matching_uri) =
        if let Some(ticket) = request.ticket.as_deref() {
            (
                accept_ticket(
                    state,
                    realm,
                    &caller.rs_published,
                    &caller.rs_client_id,
                    ticket,
                )
                .await?,
                ResourceFormat::Id,
                false,
            )
        } else if !request.permission.is_empty() {
            (
                request
                    .permission
                    .iter()
                    .map(|raw| parse_permission(raw))
                    .collect(),
                options.resource_format,
                options.matching_uri,
            )
        } else {
            return Err(OAuthError::invalid_request(
                "permission or ticket is required",
            ));
        };
    if asked_perms.is_empty() {
        return Err(OAuthError::invalid_request(
            "at least one permission is required",
        ));
    }
    let (settings, resolved, typed) = resolve_permissions_with_format(
        store,
        &caller.rs_client_id,
        &settings,
        &asked_perms,
        resolve_format,
        matching_uri,
    )
    .await?;
    let directory = authorization_directory(state, &administered(realm))
        .await
        .map_err(|e| OAuthError::server("reading the realm", e.message()))?;
    let prior_rpt = match prior_rpt {
        Some(entries) => Some(
            reevaluate_prior_rpt(
                state,
                realm,
                store,
                caller,
                &settings,
                &directory,
                &subject,
                &resolved_claims,
                entries,
            )
            .await?,
        ),
        None => None,
    };
    let decisions = evaluate(
        state,
        realm,
        &GrantView {
            client_id: &caller.caller_client_id,
            published: &caller.caller_published,
            settings: &settings,
            directory: &directory,
            subject: &subject,
            claims: &resolved_claims,
        },
        &resolved,
        &typed,
    )
    .await?;
    let granted: Vec<&Judged> = decisions.iter().filter(|d| d.permitted).collect();
    let all = granted.len() == decisions.len() && !decisions.is_empty();
    let all_fully_permitted = !decisions.is_empty() && decisions.iter().all(|d| d.fully_permitted);
    let denied_error = async |decisions: &[Judged]| -> Result<OAuthError, OAuthError> {
        if options.submit_request
            && decisions
                .iter()
                .any(|d| !d.fully_permitted && d.owner_managed_access)
        {
            record_permission_requests(
                state,
                realm.org_id,
                &caller.rs_client_id,
                subject.id,
                decisions,
            )
            .await?;
            Ok(request_submitted())
        } else {
            Ok(not_authorized())
        }
    };
    match options.mode {
        Mode::Decision => {
            if !all_fully_permitted {
                return Err(denied_error(&decisions).await?);
            }
            Ok(json_response(StatusCode::OK, json!({ "result": true })))
        }
        Mode::Permissions => {
            if granted.is_empty() {
                return Err(denied_error(&decisions).await?);
            }
            let merged = merge_permissions(
                prior_rpt.unwrap_or_default(),
                &granted,
                &resolved_claims.pushed,
                options.permissions_limit,
            )?;
            let body = merged
                .iter()
                .map(|p| permission_entry_json(p, options.include_resource_name))
                .collect::<Vec<_>>();
            Ok(json_response(StatusCode::OK, Value::Array(body)))
        }
        Mode::Token => {
            if !all {
                return Err(denied_error(&decisions).await?);
            }
            let upgraded = prior_rpt.is_some();
            let merged = merge_permissions(
                prior_rpt.unwrap_or_default(),
                &granted,
                &resolved_claims.pushed,
                options.permissions_limit,
            )?;
            let permissions = merged
                .iter()
                .map(|p| permission_entry_json(p, options.include_resource_name))
                .collect::<Vec<_>>();
            let pct = if resolved_claims.issue_pct {
                Some(mint_pct(state, realm, caller, &subject, &resolved_claims.pushed).await?)
            } else {
                None
            };
            mint_rpt(
                state,
                realm,
                caller,
                proof,
                &subject,
                permissions,
                pct,
                upgraded,
            )
            .await
        }
    }
}

async fn discovery(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    method: &Method,
) -> Response {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let methods = match state.org_settings(realm.org_id).await {
        Ok(settings) => auth_methods(&settings.tokens.mtls),
        Err(e) => return e.into_response(),
    };
    json_response(
        StatusCode::OK,
        json!({
            "issuer": issuer,
            "token_endpoint": format!("{issuer}/protocol/openid-connect/token"),
            "jwks_uri": format!("{issuer}/protocol/openid-connect/certs"),
            "resource_registration_endpoint": format!("{issuer}/authz/protection/resource_set"),
            "permission_endpoint": format!("{issuer}/authz/protection/permission"),
            "policy_endpoint": format!("{issuer}/authz/protection/uma-policy"),
            "grant_types_supported": [GRANT],
            "response_modes_supported": ["decision", "permissions", "jwt"],
            "token_endpoint_auth_methods_supported": methods,
        }),
    )
}

fn auth_methods(mtls: &crate::mtls::MtlsConfig) -> Vec<&'static str> {
    let mut methods = vec![
        "client_secret_basic",
        "client_secret_post",
        "client_secret_jwt",
        "private_key_jwt",
    ];
    if mtls.enabled {
        methods.push("tls_client_auth");
        methods.push("self_signed_tls_client_auth");
    }
    methods.push("none");
    methods
}

async fn protection(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    rest: &str,
    request: Request,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let ctx = match ClientContext::from_request_parts(&mut parts, state).await {
        Ok(ctx) => ctx,
        Err(error) => return error.into_response(),
    };
    if let Some(refused) = enforce_oauth_rate_limit(state, "uma-protection", &ctx).await {
        return refused;
    }
    let request = Request::from_parts(parts, body);
    let outcome = protection_inner(state, realm, issuer, rest, request).await;
    outcome.unwrap_or_else(IntoResponse::into_response)
}

async fn protection_inner(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    rest: &str,
    request: Request,
) -> Result<Response, HttpError> {
    let pat = pat(state, realm, request.headers()).await?;
    let (method, uri, body) = parts(request).await?;
    let query = uri.query().unwrap_or("");
    if rest.is_empty() || rest == "/" {
        return Err(HttpError::missing());
    }
    if rest == "/permission" {
        if method != Method::POST {
            return Err(HttpError::method());
        }
        return issue_ticket(state, realm, issuer, &pat, body).await;
    }
    let item = rest
        .strip_prefix("/resource_set/")
        .filter(|id| !id.is_empty() && !id.contains('/'));
    if rest == "/resource_set" {
        return resource_collection(state, realm, issuer, &pat, &method, query, body).await;
    }
    if let Some(id) = item {
        return resource_item(state, realm, &pat, &method, id, query, body).await;
    }
    Err(HttpError::missing())
}

async fn resource_collection(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    pat: &Pat,
    method: &Method,
    query: &str,
    body: Option<Value>,
) -> Result<Response, HttpError> {
    match *method {
        Method::GET | Method::HEAD => list_resources(state, realm, pat, query).await,
        Method::POST => {
            let body = object_body(body)?;
            create_resource(state, realm, issuer, pat, body).await
        }
        _ => Err(HttpError::method()),
    }
}

async fn resource_item(
    state: &HekatekeyState,
    realm: &Realm,
    pat: &Pat,
    method: &Method,
    id: &str,
    query: &str,
    body: Option<Value>,
) -> Result<Response, HttpError> {
    let id = Uuid::parse_str(id).map_err(|_| HttpError::not_found("resource not found"))?;
    match *method {
        Method::GET | Method::HEAD => read_resource(state, realm, pat, id, query).await,
        Method::PUT => {
            require_remote(pat)?;
            let body = object_body(body)?;
            update_resource(state, realm, pat, id, body).await
        }
        Method::DELETE => {
            require_remote(pat)?;
            delete_resource(state, realm, pat, id).await
        }
        _ => Err(HttpError::method()),
    }
}

async fn list_resources(
    state: &HekatekeyState,
    realm: &Realm,
    pat: &Pat,
    query: &str,
) -> Result<Response, HttpError> {
    let filter = list_filter(query)?;
    let (settings, resources) = read_matching(state, realm, pat, &filter).await?;
    let directory = directory_of(state, realm).await?;
    let names = Names::new(&settings, &directory);
    let body = if filter.deep {
        Value::Array(
            resources
                .iter()
                .map(|resource| resource_json(resource, &names, true))
                .collect(),
        )
    } else {
        Value::Array(
            resources
                .iter()
                .map(|resource| Value::String(resource.id.to_string()))
                .collect(),
        )
    };
    Ok(json_response(StatusCode::OK, body))
}

async fn read_resource(
    state: &HekatekeyState,
    realm: &Realm,
    pat: &Pat,
    id: Uuid,
    query: &str,
) -> Result<Response, HttpError> {
    let filter = list_filter(query)?;
    let deep = if deep_was_asked(query) {
        filter.deep
    } else {
        true
    };
    let (settings, resource) = one_resource(state, pat, id).await?;
    let directory = directory_of(state, realm).await?;
    let names = Names::new(&settings, &directory);
    Ok(json_response(
        StatusCode::OK,
        resource_json(&resource, &names, deep),
    ))
}

async fn create_resource(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    pat: &Pat,
    mut body: Map<String, Value>,
) -> Result<Response, HttpError> {
    require_remote(pat)?;
    normalize_owner(&mut body, &pat.client_id, &pat.published);
    let made = write_resources(state, realm, pat, |draft| draft.create_resource(&body)).await?;
    let directory = directory_of(state, realm).await?;
    let names = Names::new(&made.settings, &directory);
    let resource = made
        .resource
        .ok_or_else(|| HttpError::internal("the new resource was not stored"))?;
    Ok(created(
        issuer,
        resource.id,
        resource_json(&resource, &names, true),
    ))
}

async fn update_resource(
    state: &HekatekeyState,
    realm: &Realm,
    pat: &Pat,
    id: Uuid,
    mut body: Map<String, Value>,
) -> Result<Response, HttpError> {
    normalize_owner(&mut body, &pat.client_id, &pat.published);
    write_resources(state, realm, pat, |draft| {
        if !draft.resources.iter().any(|resource| resource.id == id) {
            return Err(Refusal {
                conflict: false,
                error: None,
                message: "resource not found".into(),
            });
        }
        draft.update_resource(&body, id)
    })
    .await?;
    Ok(empty(StatusCode::NO_CONTENT))
}

async fn delete_resource(
    state: &HekatekeyState,
    realm: &Realm,
    pat: &Pat,
    id: Uuid,
) -> Result<Response, HttpError> {
    write_resources(state, realm, pat, |draft| {
        if !draft.resources.iter().any(|resource| resource.id == id) {
            return Err(Refusal {
                conflict: false,
                error: None,
                message: "resource not found".into(),
            });
        }
        draft.delete_resource(id);
        Ok(id)
    })
    .await?;
    Ok(empty(StatusCode::NO_CONTENT))
}

struct Written {
    settings: Settings,
    resource: Option<Resource>,
}

async fn write_resources(
    state: &HekatekeyState,
    realm: &Realm,
    pat: &Pat,
    change: impl Fn(&mut Draft<'_>) -> Result<Uuid, Refusal>,
) -> Result<Written, HttpError> {
    let store = authz_store(state)?;
    let directory = authorization_directory(state, &administered(realm))
        .await
        .map_err(HttpError::of_kc)?;
    for _ in 0..WRITE_ATTEMPTS {
        let query = ResourceQuery {
            max: Some(READ_CAP),
            ..ResourceQuery::default()
        };
        let Some((settings, found)) = store
            .read(&pat.client_id, &[query])
            .await
            .map_err(|e| HttpError::internal(e.to_string()))?
        else {
            return Err(HttpError::forbidden("this client is not a resource server"));
        };
        let resources = found.into_iter().next().unwrap_or_default();
        if resources.len() as i64 >= READ_CAP {
            return Err(HttpError::bad(
                "too many resources to change them safely in one request",
            ));
        }
        let revision = settings.revision;
        let mut draft = Draft::new(settings, resources, &directory);
        let id = match change(&mut draft) {
            Ok(id) => id,
            Err(refusal) => return Err(HttpError::of_refusal(refusal)),
        };
        match store
            .apply(&pat.client_id, revision, &draft.changes)
            .await
            .map_err(|e| HttpError::internal(e.to_string()))?
        {
            Applied::Done => {
                let resource = draft
                    .resources
                    .into_iter()
                    .find(|resource| resource.id == id);
                return Ok(Written {
                    settings: draft.settings,
                    resource,
                });
            }
            Applied::Stale => continue,
            Applied::Conflict | Applied::InUse => {
                return Err(HttpError::conflict(
                    "the resource was changed at the same time",
                ));
            }
            Applied::Missing => return Err(HttpError::not_found("resource not found")),
        }
    }
    Err(HttpError::conflict(
        "the resource server was changed at the same time: try again",
    ))
}

async fn issue_ticket(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    pat: &Pat,
    body: Option<Value>,
) -> Result<Response, HttpError> {
    let body = body.ok_or_else(|| HttpError::bad("a JSON body is required"))?;
    let items = match body {
        Value::Array(items) => items,
        Value::Object(_) => vec![body],
        _ => {
            return Err(HttpError::bad(
                "a permission request is an object or an array of objects",
            ))
        }
    };
    if items.is_empty() {
        return Err(HttpError::bad("at least one permission is required"));
    }
    let mut asked = Vec::with_capacity(items.len());
    for item in items {
        let Some(item) = item.as_object() else {
            return Err(HttpError::bad("each permission must be an object"));
        };
        let resource = item
            .get("resource_id")
            .and_then(Value::as_str)
            .ok_or_else(|| HttpError::bad("resource_id is required"))?;
        let scopes = string_list(item.get("resource_scopes"))?;
        asked.push(AskedPerm {
            resource: resource.to_string(),
            scopes,
        });
    }
    let store = authz_store(state)?;
    let Some(settings) = store
        .settings(&pat.client_id)
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?
    else {
        return Err(HttpError::forbidden("this client is not a resource server"));
    };
    let (settings, resolved, _) = resolve_permissions(store, &pat.client_id, &settings, &asked)
        .await
        .map_err(HttpError::of_oauth)?;
    let permissions: Vec<Value> = resolved
        .iter()
        .map(|item| {
            json!({
                "resource_id": item.resource.id,
                "resource_scopes": scope_names(&settings, &item.scopes),
            })
        })
        .collect();
    let now = Utc::now().timestamp();
    let exp = now + TICKET_TTL;
    let jti = Uuid::now_v7().to_string();
    let claims = json!({
        "iss": issuer,
        "aud": pat.published,
        "azp": pat.published,
        "exp": exp,
        "iat": now,
        "jti": jti,
        "org_id": realm.org_id,
        "permissions": permissions,
    });
    let alg = state
        .org_settings(realm.org_id)
        .await
        .map_err(|_| HttpError::internal("the realm has no token settings"))?
        .tokens
        .signing_algorithm;
    let ticket = state
        .tokens
        .sign(alg, Some(TICKET_TYP), &claims)
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?;
    remember_ticket(state, realm.org_id, &jti, exp).await?;
    Ok(created_body(json!({ "ticket": ticket })))
}

fn string_list(value: Option<&Value>) -> Result<Vec<String>, HttpError> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| HttpError::bad("resource_scopes must be strings"))
            })
            .collect(),
        Some(_) => Err(HttpError::bad("resource_scopes must be an array")),
    }
}

async fn remember_ticket(
    state: &HekatekeyState,
    org_id: Uuid,
    jti: &str,
    exp: i64,
) -> Result<(), HttpError> {
    let expires_at = chrono::DateTime::from_timestamp(exp, 0)
        .ok_or_else(|| HttpError::internal("the ticket expiry is not a time"))?;
    let first = state
        .storage
        .jwt_replay
        .record(
            &format!("uma-ticket:{org_id}"),
            &format!("{jti}:{exp}"),
            expires_at,
        )
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?;
    if first {
        Ok(())
    } else {
        Err(HttpError::internal(
            "the permission ticket id was already recorded",
        ))
    }
}

async fn accept_ticket(
    state: &HekatekeyState,
    realm: &Realm,
    published: &str,
    client_id: &str,
    ticket: &str,
) -> Result<Vec<AskedPerm>, OAuthError> {
    let config = org_config(state, realm.org_id).await?;
    let jwks = state
        .tokens
        .jwks()
        .await
        .map_err(|e| OAuthError::server("reading the signing keys", e))?;
    let verified = hekatekey_identity::token::verify_jws_with_pqc(
        ticket,
        jwks.as_ref(),
        config.settings.pqc_only,
    )
    .map_err(|_| OAuthError::invalid_grant("the permission ticket is not a valid signature"))?;
    if !verified
        .typ
        .as_deref()
        .is_some_and(|typ| typ_matches(typ, TICKET_TYP))
    {
        return Err(OAuthError::invalid_grant(
            "the permission ticket has the wrong typ",
        ));
    }
    let payload: TicketPayload = serde_json::from_slice(&verified.payload)
        .map_err(|_| OAuthError::invalid_grant("the permission ticket is not readable"))?;
    let issuer = config.issuer;
    if payload.iss != issuer || payload.org_id != realm.org_id {
        return Err(OAuthError::invalid_grant(
            "the permission ticket belongs to another realm",
        ));
    }
    let aud_ok = payload.aud.contains(published) || payload.aud.contains(client_id);
    let azp_ok =
        payload.azp.as_deref() == Some(published) || payload.azp.as_deref() == Some(client_id);
    if !aud_ok || !azp_ok {
        return Err(OAuthError::invalid_grant(
            "the permission ticket was issued for another resource server",
        ));
    }
    if payload.exp.saturating_sub(payload.iat) != TICKET_TTL {
        return Err(OAuthError::invalid_grant(
            "the permission ticket was not issued for 300 seconds",
        ));
    }
    let now = Utc::now().timestamp();
    if payload.exp <= now {
        return Err(OAuthError::invalid_grant(
            "the permission ticket has expired",
        ));
    }
    let expires_at = chrono::DateTime::from_timestamp(payload.exp, 0)
        .ok_or_else(|| OAuthError::invalid_grant("the permission ticket has expired"))?;
    // `true` means this exact id and expiry were not recorded at issue.
    let fresh = state
        .storage
        .jwt_replay
        .record(
            &format!("uma-ticket:{}", realm.org_id),
            &format!("{}:{}", payload.jti, payload.exp),
            expires_at,
        )
        .await
        .map_err(|e| OAuthError::server("recording the permission ticket", e))?;
    let used = format!("uma-ticket-used:{}", realm.org_id);
    if fresh {
        state
            .storage
            .jwt_replay
            .record(&used, &payload.jti, expires_at)
            .await
            .map_err(|e| OAuthError::server("recording the permission ticket", e))?;
        return Err(OAuthError::invalid_grant(
            "the permission ticket was already used or was not issued here",
        ));
    }
    let first = state
        .storage
        .jwt_replay
        .record(&used, &payload.jti, expires_at)
        .await
        .map_err(|e| OAuthError::server("accepting the permission ticket", e))?;
    if !first {
        return Err(OAuthError::invalid_grant(
            "the permission ticket was already used or was not issued here",
        ));
    }
    if payload.permissions.is_empty() {
        return Err(OAuthError::invalid_grant(
            "the permission ticket names no resource",
        ));
    }
    Ok(payload
        .permissions
        .into_iter()
        .map(|permission| AskedPerm {
            resource: permission.resource_id,
            scopes: permission.resource_scopes,
        })
        .collect())
}

#[derive(Deserialize)]
struct TicketPayload {
    iss: String,
    aud: Audience,
    azp: Option<String>,
    exp: i64,
    iat: i64,
    jti: String,
    org_id: Uuid,
    permissions: Vec<TicketPermission>,
}

#[derive(Deserialize)]
struct TicketPermission {
    resource_id: String,
    #[serde(default)]
    resource_scopes: Vec<String>,
}

struct AskedPerm {
    resource: String,
    scopes: Vec<String>,
}

struct ResolvedPerm {
    resource: Resource,
    /// Empty: every scope of the resource.
    scopes: BTreeSet<Uuid>,
}

fn parse_permission(raw: &str) -> AskedPerm {
    let (resource, scopes) = raw.split_once('#').unwrap_or((raw, ""));
    AskedPerm {
        resource: resource.to_string(),
        scopes: scopes
            .split(',')
            .filter(|scope| !scope.is_empty())
            .map(str::to_string)
            .collect(),
    }
}

async fn resolve_permissions(
    store: &dyn AuthorizationServicesStore,
    client_id: &str,
    settings: &Settings,
    asked: &[AskedPerm],
) -> Result<(Settings, Vec<ResolvedPerm>, Vec<Resource>), OAuthError> {
    resolve_permissions_with_format(store, client_id, settings, asked, ResourceFormat::Id, false)
        .await
}

async fn resolve_permissions_with_format(
    store: &dyn AuthorizationServicesStore,
    client_id: &str,
    settings: &Settings,
    asked: &[AskedPerm],
    format: ResourceFormat,
    matching_uri: bool,
) -> Result<(Settings, Vec<ResolvedPerm>, Vec<Resource>), OAuthError> {
    let (_settings, resolved, concrete_ids) = match format {
        ResourceFormat::Id => resolve_by_id_or_name(store, client_id, settings, asked).await?,
        ResourceFormat::Uri => {
            resolve_by_uri(store, client_id, settings, asked, matching_uri).await?
        }
    };
    let kinds: Vec<String> = resolved
        .iter()
        .filter(|item| item.resource.owner != Owner::Server)
        .filter_map(|item| item.resource.kind.clone())
        .collect();
    let mut queries = vec![ResourceQuery {
        ids: Some(concrete_ids),
        max: Some(asked.len() as i64),
        ..ResourceQuery::default()
    }];
    if !kinds.is_empty() {
        queries.push(ResourceQuery {
            owner: Some(Owner::Server),
            kinds: Some(kinds),
            max: Some(READ_CAP),
            ..ResourceQuery::default()
        });
    }
    let Some((settings, mut found)) = store
        .read(client_id, &queries)
        .await
        .map_err(|e| OAuthError::server("reading resources", e))?
    else {
        return Err(OAuthError::unauthorized_client(
            "this client is not a resource server",
        ));
    };
    let fresh = found.remove(0);
    let typed = found.into_iter().next().unwrap_or_default();
    if typed.len() as i64 >= READ_CAP {
        return Err(OAuthError::invalid_request(
            "too many resources of this type to evaluate",
        ));
    }
    let fresh: HashMap<Uuid, Resource> = fresh.into_iter().map(|r| (r.id, r)).collect();
    let mut checked = Vec::with_capacity(resolved.len());
    for item in resolved {
        let Some(resource) = fresh.get(&item.resource.id).cloned() else {
            return Err(invalid_resource());
        };
        let scopes = if item.scopes.is_empty() {
            BTreeSet::new()
        } else {
            scope_ids_owned(&settings, &resource, &item.scopes)?
        };
        checked.push(ResolvedPerm { resource, scopes });
    }
    Ok((settings, checked, typed))
}

async fn resolve_by_id_or_name(
    store: &dyn AuthorizationServicesStore,
    client_id: &str,
    settings: &Settings,
    asked: &[AskedPerm],
) -> Result<(Settings, Vec<ResolvedPerm>, Vec<Uuid>), OAuthError> {
    let mut ids = Vec::new();
    let mut names = Vec::new();
    for item in asked {
        match Uuid::parse_str(&item.resource) {
            Ok(id) => ids.push(id),
            Err(_) => names.push(item.resource.clone()),
        }
    }
    let mut queries = Vec::new();
    if !ids.is_empty() {
        queries.push(ResourceQuery {
            ids: Some(ids.clone()),
            max: Some(ids.len() as i64),
            ..ResourceQuery::default()
        });
    }
    for name in &names {
        queries.push(ResourceQuery {
            name: Some(name.clone()),
            owner: Some(Owner::Server),
            max: Some(2),
            ..ResourceQuery::default()
        });
    }
    let (settings, found) = if queries.is_empty() {
        (settings.clone(), Vec::new())
    } else {
        let Some((settings, found)) = store
            .read(client_id, &queries)
            .await
            .map_err(|e| OAuthError::server("reading resources", e))?
        else {
            return Err(OAuthError::unauthorized_client(
                "this client is not a resource server",
            ));
        };
        (settings, found)
    };
    let mut by_id: HashMap<Uuid, Resource> = HashMap::new();
    let mut by_name: HashMap<String, Resource> = HashMap::new();
    let mut lists = found.into_iter();
    if !ids.is_empty() {
        for resource in lists.next().unwrap_or_default() {
            by_id.insert(resource.id, resource);
        }
    }
    for name in &names {
        let found = lists.next().unwrap_or_default();
        if let Some(resource) = found.into_iter().next() {
            by_name.insert(name.clone(), resource);
        }
    }
    let missing_names: Vec<&str> = names
        .iter()
        .filter(|name| !by_name.contains_key(name.as_str()))
        .map(String::as_str)
        .collect();
    if !missing_names.is_empty() {
        let queries: Vec<ResourceQuery> = missing_names
            .iter()
            .map(|name| ResourceQuery {
                name: Some((*name).to_string()),
                max: Some(5),
                ..ResourceQuery::default()
            })
            .collect();
        if let Some((_, found)) = store
            .read(client_id, &queries)
            .await
            .map_err(|e| OAuthError::server("reading resources", e))?
        {
            for (name, list) in missing_names.iter().zip(found) {
                if let Some(resource) = list.into_iter().next() {
                    by_name.insert((*name).to_string(), resource);
                }
            }
        }
    }
    let mut resolved = Vec::with_capacity(asked.len());
    let mut concrete_ids = Vec::with_capacity(asked.len());
    for item in asked {
        let resource = match Uuid::parse_str(&item.resource) {
            Ok(id) => by_id.get(&id).cloned(),
            Err(_) => by_name.get(&item.resource).cloned(),
        };
        let Some(resource) = resource else {
            return Err(invalid_resource());
        };
        let scopes = scope_ids(&settings, &resource, &item.scopes)?;
        concrete_ids.push(resource.id);
        resolved.push(ResolvedPerm { resource, scopes });
    }
    Ok((settings, resolved, concrete_ids))
}

async fn resolve_by_uri(
    store: &dyn AuthorizationServicesStore,
    client_id: &str,
    _settings: &Settings,
    asked: &[AskedPerm],
    matching_uri: bool,
) -> Result<(Settings, Vec<ResolvedPerm>, Vec<Uuid>), OAuthError> {
    let query = ResourceQuery {
        with_uris: true,
        max: Some(READ_CAP),
        ..ResourceQuery::default()
    };
    let Some((settings, found)) = store
        .read(client_id, &[query])
        .await
        .map_err(|e| OAuthError::server("reading resources by URI", e))?
    else {
        return Err(OAuthError::unauthorized_client(
            "this client is not a resource server",
        ));
    };
    let candidates = found.into_iter().next().unwrap_or_default();
    if candidates.len() as i64 >= READ_CAP {
        return Err(OAuthError::invalid_request(
            "too many URI resources to match safely",
        ));
    }
    let mut resolved = Vec::with_capacity(asked.len());
    let mut concrete_ids = Vec::with_capacity(asked.len());
    for item in asked {
        if item.resource.is_empty() {
            return Err(invalid_resource());
        }
        let Some(normalized) = uri::normalize(&item.resource) else {
            return Err(invalid_resource());
        };
        // Exact normalized URI match first (preferring server-owned resources).
        let exact = candidates
            .iter()
            .filter(|r| {
                r.uris
                    .iter()
                    .any(|u| uri::normalize(u).as_deref() == Some(normalized.as_str()))
            })
            .min_by_key(|r| if r.owner == Owner::Server { 0 } else { 1 })
            .cloned();
        let matched = match exact {
            Some(resource) => Some(resource),
            None if matching_uri => {
                let patterns = candidates
                    .iter()
                    .flat_map(|r| r.uris.iter().map(String::as_str));
                uri::best_match(patterns, &item.resource).and_then(|best| {
                    candidates
                        .iter()
                        .filter(|r| r.uris.iter().any(|u| u == best))
                        .min_by_key(|r| if r.owner == Owner::Server { 0 } else { 1 })
                        .cloned()
                })
            }
            None => None,
        };
        let Some(resource) = matched else {
            return Err(invalid_resource());
        };
        let scopes = scope_ids(&settings, &resource, &item.scopes)?;
        concrete_ids.push(resource.id);
        resolved.push(ResolvedPerm { resource, scopes });
    }
    Ok((settings, resolved, concrete_ids))
}

fn scope_ids(
    settings: &Settings,
    resource: &Resource,
    names: &[String],
) -> Result<BTreeSet<Uuid>, OAuthError> {
    if names.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut ids = BTreeSet::new();
    for name in names {
        let Some(scope) = settings.scopes.iter().find(|scope| scope.name == *name) else {
            return Err(OAuthError::invalid_scope(format!(
                "scope `{name}` is not defined"
            )));
        };
        if !resource.scopes.contains(&scope.id) {
            return Err(OAuthError::invalid_scope(format!(
                "resource `{}` has no scope `{name}`",
                resource.name
            )));
        }
        ids.insert(scope.id);
    }
    Ok(ids)
}

fn scope_ids_owned(
    settings: &Settings,
    resource: &Resource,
    ids: &BTreeSet<Uuid>,
) -> Result<BTreeSet<Uuid>, OAuthError> {
    for id in ids {
        if !resource.scopes.contains(id) {
            let name = settings
                .scope(*id)
                .map(|scope| scope.name.as_str())
                .unwrap_or("unknown");
            return Err(OAuthError::invalid_scope(format!(
                "resource `{}` has no scope `{name}`",
                resource.name
            )));
        }
    }
    Ok(ids.clone())
}

fn scope_names(settings: &Settings, ids: &BTreeSet<Uuid>) -> Vec<String> {
    if ids.is_empty() {
        return Vec::new();
    }
    ids.iter()
        .filter_map(|id| settings.scope(*id).map(|scope| scope.name.clone()))
        .collect()
}

#[derive(Clone)]
struct Subject {
    id: Uuid,
    kind: TokenSubjectKind,
    role: Option<Role>,
    account: bool,
    /// Serialized claims of the presented `subject_token` or `Bearer` token,
    /// when one was provided.
    token_claims: Option<Map<String, Value>>,
    /// Applied client-scope names carried by the presented token.
    token_scopes: Option<Vec<String>>,
    /// Internal Hekatekey client id of the presented token, when available.
    token_client: Option<String>,
}

async fn subject_of(
    state: &HekatekeyState,
    realm: &Realm,
    client_id: &str,
    rs_published: &str,
    subject_token: Option<&str>,
) -> Result<Subject, OAuthError> {
    let Some(token) = subject_token else {
        let account = state
            .keycloak()
            .client_service_account(client_id)
            .await
            .map_err(|e| OAuthError::server("reading the service account", e))?;
        let id = account
            .as_ref()
            .map(|account| account.user_id)
            .unwrap_or_else(|| client_subject_uuid(client_id));
        return Ok(Subject {
            id,
            kind: TokenSubjectKind::Client,
            role: None,
            account: account.is_some(),
            token_claims: None,
            token_scopes: None,
            token_client: None,
        });
    };
    let resolved = principal_of_any_audience(state, token, None, &PresentedCertificate::default())
        .await
        .map_err(|_| OAuthError::invalid_grant("subject_token is not valid"))?;
    if resolved.claims.org_id != realm.org_id {
        return Err(OAuthError::invalid_grant(
            "subject_token belongs to another realm",
        ));
    }
    if resolved.claims.act.is_some()
        || resolved.claims.agent_id.is_some()
        || resolved.claims.may_act.is_some()
        || resolved.claims.downscoped
        || resolved.is_partial
        || resolved.claims.extra.contains_key("authorization")
    {
        return Err(OAuthError::invalid_grant(
            "subject_token must be a full user or client access token, not a delegated, \
             downscoped, or requesting party token",
        ));
    }
    if !token_audience_allowed(state, realm, &resolved.claims, client_id, rs_published).await? {
        return Err(OAuthError::invalid_grant(
            "subject_token audience does not allow this resource server",
        ));
    }
    let id = resolved
        .claims
        .subject_uuid()
        .ok_or_else(|| OAuthError::invalid_grant("subject_token has no subject"))?;
    let token_claims = match serde_json::to_value(&resolved.claims) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    };
    let token_scopes = Some(crate::keycloak::claims::applied_scopes(&resolved.claims));
    let token_client = Some(resolved.claims.client_id.clone());
    match resolved.claims.kind {
        TokenSubjectKind::User => {
            let role = member_in_good_standing(state, realm.org_id, id)
                .await
                .map_err(|e| OAuthError::server("reading the member", e.message()))?
                .ok_or_else(|| OAuthError::invalid_grant("subject_token's user is not active"))?;
            Ok(Subject {
                id,
                kind: TokenSubjectKind::User,
                role: Some(role),
                account: false,
                token_claims,
                token_scopes,
                token_client,
            })
        }
        TokenSubjectKind::Client => Ok(Subject {
            id,
            kind: TokenSubjectKind::Client,
            role: None,
            account: true,
            token_claims,
            token_scopes,
            token_client,
        }),
        TokenSubjectKind::Agent => Err(OAuthError::invalid_grant(
            "subject_token must be a user or a client",
        )),
    }
}

struct Judged {
    id: Uuid,
    name: String,
    scopes: Vec<String>,
    permitted: bool,
    /// `true` only when the resource was permitted AND every explicitly
    /// requested scope on that resource was granted.
    fully_permitted: bool,
    owner_managed_access: bool,
}

struct GrantView<'a> {
    client_id: &'a str,
    published: &'a str,
    settings: &'a Settings,
    directory: &'a Directory,
    subject: &'a Subject,
    claims: &'a ResolvedClaims,
}

async fn evaluate(
    state: &HekatekeyState,
    realm: &Realm,
    grant: &GrantView<'_>,
    resolved: &[ResolvedPerm],
    typed: &[Resource],
) -> Result<Vec<Judged>, OAuthError> {
    let org = state
        .orgs
        .get_organization(realm.org_id)
        .await
        .map_err(|e| OAuthError::server("reading the organization", e))?;
    let effective_client = grant
        .subject
        .token_client
        .as_deref()
        .unwrap_or(grant.client_id);
    let mut caller = Caller {
        subject: Some(grant.subject.id),
        client: Some(effective_client.to_string()),
        now: local_time(Utc::now(), &org.timezone),
        ..Caller::default()
    };
    if let Some(token_claims) = &grant.subject.token_claims {
        caller.claims.clone_from(token_claims);
    }
    caller
        .claims
        .entry("sub".to_string())
        .or_insert_with(|| json!(grant.subject.id));
    caller
        .claims
        .entry("azp".to_string())
        .or_insert_with(|| json!(grant.published));
    if let Some(scope_names) = &grant.subject.token_scopes {
        let scope_ids: HashMap<&str, Uuid> = grant
            .directory
            .client_scopes
            .iter()
            .map(|(id, name)| (name.as_str(), *id))
            .collect();
        for name in scope_names {
            if let Some(&id) = scope_ids.get(name.as_str()) {
                caller.client_scopes.insert(id);
            }
        }
    }
    // Verified claims (e.g. from a signature-verified ID token) populate
    // caller.claims without overwriting reserved identity claims.
    for (key, value) in &grant.claims.verified {
        if !caller.claims.contains_key(key) {
            caller.claims.insert(key.clone(), value.clone());
        }
    }
    // Pushed claims (from claim_token or pct) are strictly scoped to
    // caller.attributes (context attributes) and can never set `kc.*` keys.
    for (key, values) in &grant.claims.pushed {
        caller.attributes.insert(key.clone(), values.clone());
    }
    if grant.subject.account {
        let groups = state
            .keycloak()
            .service_account_groups(grant.subject.id)
            .await
            .map_err(|e| OAuthError::server("reading groups", e))?;
        caller.groups = groups.into_iter().collect();
    } else if grant.subject.kind == TokenSubjectKind::User {
        let groups = state
            .storage
            .groups
            .list_groups_for_user(realm.org_id, grant.subject.id)
            .await
            .map_err(|e| OAuthError::server("reading groups", e))?;
        caller.groups = groups.into_iter().map(|group| group.group_id).collect();
    }
    let held = state
        .keycloak()
        .effective_roles(realm.org_id, grant.subject.id)
        .await
        .map_err(|e| OAuthError::server("reading roles", e))?;
    caller.stored_roles = held.into_iter().map(Target::Role).collect();
    if let Some(role) = grant.subject.role {
        caller.stored_roles.insert(Target::MembershipRole(role));
    }
    // When a subject or bearer token was presented, role policies (unless
    // `fetchRoles: true`) evaluate ONLY the roles present in that token,
    // intersected with currently held roles so role revocations still take
    // effect immediately without allowing restricted tokens to escalate via DB
    // roles.
    if grant.subject.token_claims.is_some() {
        let token_roles = grant.directory.roles_in(&caller.claims);
        caller.roles = token_roles
            .intersection(&caller.stored_roles)
            .cloned()
            .collect();
    } else {
        caller.roles.clone_from(&caller.stored_roles);
    }
    let mut questions = Questions::default();
    let mut seen: HashMap<Uuid, usize> = HashMap::new();
    for item in resolved {
        if seen.contains_key(&item.resource.id) {
            continue;
        }
        seen.insert(item.resource.id, questions.resources.len());
        questions.resources.push(item.resource.clone());
    }
    for resource in typed {
        if seen.contains_key(&resource.id) {
            continue;
        }
        questions.resources.push(resource.clone());
    }
    let all = questions.scopes.len();
    questions.scopes.push(BTreeSet::new());
    let mut requested_scopes = Vec::with_capacity(resolved.len());
    for item in resolved {
        let Some(place) = seen.get(&item.resource.id).copied() else {
            continue;
        };
        let scopes_at = if item.scopes.is_empty() {
            all
        } else {
            questions.scopes.push(item.scopes.clone());
            questions.scopes.len() - 1
        };
        questions
            .ask(Some(place), scopes_at)
            .map_err(|e| OAuthError::invalid_request(e.to_string()))?;
        requested_scopes.push(&item.scopes);
    }
    let budget = Budget::default();
    let evaluator = Evaluator::new(grant.settings, &grant.directory.groups, &caller, &budget);
    let decisions = evaluator
        .decide(&questions)
        .map_err(|e| OAuthError::invalid_request(e.to_string()))?;
    let mut judged = Vec::with_capacity(decisions.len());
    for (decision, asked_scopes) in decisions.into_iter().zip(requested_scopes) {
        let Some(place) = decision.resource else {
            continue;
        };
        let Some(resource) = questions.resources.get(place) else {
            continue;
        };
        let fully_permitted = decision.permitted
            && asked_scopes
                .iter()
                .all(|scope_id| decision.scopes.contains(scope_id));
        let scopes = decision
            .scopes
            .iter()
            .filter_map(|id| grant.settings.scope(*id).map(|scope| scope.name.clone()))
            .collect();
        judged.push(Judged {
            id: resource.id,
            name: resource.name.clone(),
            scopes,
            permitted: decision.permitted,
            fully_permitted,
            owner_managed_access: resource.owner_managed_access,
        });
    }
    Ok(judged)
}

#[derive(Clone, Debug)]
struct PermissionEntry {
    id: Uuid,
    name: String,
    scopes: BTreeSet<String>,
    claims: BTreeMap<String, Vec<String>>,
}

fn permission_entry_json(entry: &PermissionEntry, include_resource_name: bool) -> Value {
    let mut obj = Map::new();
    obj.insert("rsid".into(), json!(entry.id));
    if include_resource_name {
        obj.insert("rsname".into(), json!(entry.name));
    }
    let scopes: Vec<&String> = entry.scopes.iter().collect();
    obj.insert("scopes".into(), json!(scopes));
    if !entry.claims.is_empty() {
        obj.insert("claims".into(), json!(entry.claims));
    }
    Value::Object(obj)
}

fn merge_permissions(
    prior: Vec<PermissionEntry>,
    granted: &[&Judged],
    pushed_claims: &BTreeMap<String, Vec<String>>,
    limit: Option<usize>,
) -> Result<Vec<PermissionEntry>, OAuthError> {
    let mut merged: Vec<PermissionEntry> = Vec::with_capacity(prior.len() + granted.len());
    let mut index: HashMap<Uuid, usize> = HashMap::new();
    for entry in prior {
        if let Some(&pos) = index.get(&entry.id) {
            merged[pos].scopes.extend(entry.scopes);
            merge_claim_maps(&mut merged[pos].claims, &entry.claims)?;
        } else {
            index.insert(entry.id, merged.len());
            merged.push(entry);
        }
    }
    for judged in granted {
        if let Some(&pos) = index.get(&judged.id) {
            merged[pos].name.clone_from(&judged.name);
            merged[pos].scopes.extend(judged.scopes.iter().cloned());
            merge_claim_maps(&mut merged[pos].claims, pushed_claims)?;
        } else {
            index.insert(judged.id, merged.len());
            merged.push(PermissionEntry {
                id: judged.id,
                name: judged.name.clone(),
                scopes: judged.scopes.iter().cloned().collect(),
                claims: pushed_claims.clone(),
            });
        }
    }
    if merged.len() > MAX_PERMISSIONS_LIMIT {
        merged.truncate(MAX_PERMISSIONS_LIMIT);
    }
    if let Some(cap) = limit {
        merged.truncate(cap);
    }
    Ok(merged)
}

fn merge_claim_maps(
    target: &mut BTreeMap<String, Vec<String>>,
    extra: &BTreeMap<String, Vec<String>>,
) -> Result<(), OAuthError> {
    for (key, values) in extra {
        let entry = target.entry(key.clone()).or_default();
        for val in values {
            if !entry.contains(val) && entry.len() < MAX_CLAIM_VALUES {
                entry.push(val.clone());
            }
        }
    }
    validate_pushed_claims_map(target)
}

#[allow(clippy::too_many_arguments)]
async fn mint_rpt(
    state: &HekatekeyState,
    realm: &Realm,
    caller: &UmaCaller,
    proof: Option<&VerifiedProof>,
    subject: &Subject,
    permissions: Vec<Value>,
    pct: Option<String>,
    upgraded: bool,
) -> Result<Response, OAuthError> {
    let config = org_config(state, realm.org_id).await?;
    let (access_token, claims) = state
        .tokens
        .mint_with(
            config.access_token_alg(),
            AccessTokenGrant {
                issuer: config.issuer.clone(),
                audience: caller.rs_published.clone(),
                kind: subject.kind,
                subject: subject.id,
                org_id: realm.org_id,
                scopes: ScopeSet::empty(),
                client_id: caller.caller_client_id.clone(),
                role: subject.role,
                family_id: None,
                ttl: config.access_token_ttl(),
                more_audiences: Vec::new(),
                auth_time: None,
                acr: None,
                amr: None,
            },
            ClaimExtras {
                cnf_jkt: proof.map(|proof| proof.jkt.clone()),
                cnf_x5t: caller.cnf_x5t.clone(),
                audience: Some(Audience::One(caller.rs_published.clone())),
                authorization: Some(json!({ "permissions": permissions })),
                ..ClaimExtras::default()
            },
        )
        .await
        .map_err(|e| OAuthError::server("minting a requesting party token", e))?;
    let mut body = Map::new();
    body.insert("access_token".into(), json!(access_token));
    body.insert("token_type".into(), json!(token_type_of(&claims)));
    body.insert("expires_in".into(), json!(claims.exp - claims.iat));
    body.insert("scope".into(), json!(claims.scope));
    if let Some(pct) = pct {
        body.insert("pct".into(), json!(pct));
    }
    if upgraded {
        body.insert("upgraded".into(), Value::Bool(true));
    }
    Ok(json_response(StatusCode::OK, Value::Object(body)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Decision,
    Permissions,
    Token,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResourceFormat {
    Id,
    Uri,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClaimTokenFormat {
    Jwt,
    IdToken,
}

struct UmaOptions {
    mode: Mode,
    include_resource_name: bool,
    permissions_limit: Option<usize>,
    resource_format: ResourceFormat,
    matching_uri: bool,
    submit_request: bool,
    claim_token_format: Option<ClaimTokenFormat>,
}

fn parse_uma_options(request: &TokenRequest) -> Result<UmaOptions, OAuthError> {
    let mode = response_mode(request.response_mode.as_deref())?;
    let include_resource_name = parse_bool_param(
        "response_include_resource_name",
        request.response_include_resource_name.as_deref(),
    )?
    .unwrap_or(true);
    let permissions_limit = match request
        .response_permissions_limit
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => {
            let parsed = raw.parse::<usize>().map_err(|_| {
                OAuthError::invalid_request("response_permissions_limit must be a positive integer")
            })?;
            if parsed == 0 || parsed > MAX_PERMISSIONS_LIMIT {
                return Err(OAuthError::invalid_request(format!(
                    "response_permissions_limit must be between 1 and {MAX_PERMISSIONS_LIMIT}"
                )));
            }
            Some(parsed)
        }
    };
    let resource_format = match request
        .permission_resource_format
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        None | Some("id") => ResourceFormat::Id,
        Some("uri") => ResourceFormat::Uri,
        Some(_) => {
            return Err(OAuthError::invalid_request(
                "permission_resource_format must be `id` or `uri`",
            ))
        }
    };
    let matching_uri = parse_bool_param(
        "permission_resource_matching_uri",
        request.permission_resource_matching_uri.as_deref(),
    )?
    .unwrap_or(false);
    if matching_uri && resource_format != ResourceFormat::Uri {
        return Err(OAuthError::invalid_request(
            "permission_resource_matching_uri requires permission_resource_format=uri",
        ));
    }
    let submit_request =
        parse_bool_param("submit_request", request.submit_request.as_deref())?.unwrap_or(false);
    let has_claim_token = request
        .claim_token
        .as_deref()
        .is_some_and(|s| !s.is_empty());
    let format_raw = request
        .claim_token_format
        .as_deref()
        .filter(|s| !s.is_empty());
    let claim_token_format = match (has_claim_token, format_raw) {
        (false, None) => None,
        (true, None) => {
            return Err(OAuthError::invalid_request(
                "claim_token_format is required when claim_token is provided",
            ))
        }
        (false, Some(_)) => {
            return Err(OAuthError::invalid_request(
                "claim_token is required when claim_token_format is provided",
            ))
        }
        (true, Some(CLAIM_TOKEN_FORMAT_JWT)) => Some(ClaimTokenFormat::Jwt),
        (true, Some(CLAIM_TOKEN_FORMAT_ID_TOKEN)) => Some(ClaimTokenFormat::IdToken),
        (true, Some(_)) => {
            return Err(OAuthError::invalid_request(
                "unsupported claim_token_format",
            ))
        }
    };
    if let Some(raw) = request.claim_token.as_deref() {
        if raw.len() > MAX_CLAIM_TOKEN_BYTES {
            return Err(OAuthError::invalid_request(format!(
                "claim_token exceeds maximum size of {MAX_CLAIM_TOKEN_BYTES} bytes"
            )));
        }
    }
    Ok(UmaOptions {
        mode,
        include_resource_name,
        permissions_limit,
        resource_format,
        matching_uri,
        submit_request,
        claim_token_format,
    })
}

fn parse_bool_param(name: &str, raw: Option<&str>) -> Result<Option<bool>, OAuthError> {
    match raw.filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) if v.eq_ignore_ascii_case("true") => Ok(Some(true)),
        Some(v) if v.eq_ignore_ascii_case("false") => Ok(Some(false)),
        Some(_) => Err(OAuthError::invalid_request(format!(
            "{name} must be `true` or `false`"
        ))),
    }
}

#[derive(Default)]
struct ResolvedClaims {
    pushed: BTreeMap<String, Vec<String>>,
    verified: Map<String, Value>,
    issue_pct: bool,
}

#[derive(Serialize, Deserialize)]
struct PctPayload {
    iss: String,
    aud: String,
    azp: String,
    sub: Uuid,
    org_id: Uuid,
    iat: i64,
    exp: i64,
    jti: String,
    claims: BTreeMap<String, Vec<String>>,
}

async fn resolve_claims(
    state: &HekatekeyState,
    realm: &Realm,
    caller: &UmaCaller,
    subject: &Subject,
    request: &TokenRequest,
    options: &UmaOptions,
) -> Result<ResolvedClaims, OAuthError> {
    let mut out = ResolvedClaims::default();
    if let Some(raw_pct) = request.pct.as_deref().filter(|s| !s.is_empty()) {
        let restored = accept_pct(state, realm, caller, subject, raw_pct).await?;
        out.pushed = restored;
    }
    if let (Some(raw), Some(format)) = (
        request.claim_token.as_deref().filter(|s| !s.is_empty()),
        options.claim_token_format,
    ) {
        match format {
            ClaimTokenFormat::Jwt => {
                if raw.contains('.') {
                    let (pushed, verified) =
                        verify_signed_claim_token(state, realm, subject, raw).await?;
                    for (k, v) in verified {
                        out.verified.insert(k, v);
                    }
                    for (k, v) in pushed {
                        out.pushed.insert(k, v);
                    }
                } else {
                    let pushed = parse_pushed_claims_token(raw)?;
                    for (k, v) in pushed {
                        out.pushed.insert(k, v);
                    }
                }
            }
            ClaimTokenFormat::IdToken => {
                let (pushed, verified) =
                    verify_signed_claim_token(state, realm, subject, raw).await?;
                for (k, v) in verified {
                    out.verified.insert(k, v);
                }
                for (k, v) in pushed {
                    out.pushed.insert(k, v);
                }
            }
        }
        validate_pushed_claims_map(&out.pushed)?;
        out.issue_pct = true;
    }
    Ok(out)
}

fn decode_claim_token_bytes(raw: &str) -> Result<Vec<u8>, OAuthError> {
    if raw.len() > MAX_CLAIM_TOKEN_BYTES {
        return Err(OAuthError::invalid_request(format!(
            "claim_token exceeds maximum size of {MAX_CLAIM_TOKEN_BYTES} bytes"
        )));
    }
    URL_SAFE_NO_PAD
        .decode(raw)
        .or_else(|_| URL_SAFE.decode(raw))
        .or_else(|_| STANDARD.decode(raw))
        .or_else(|_| STANDARD_NO_PAD.decode(raw))
        .map_err(|_| OAuthError::invalid_request("claim_token is not valid base64"))
}

fn is_disallowed_pushed_claim(name: &str) -> bool {
    name.is_empty()
        || name.len() > MAX_CLAIM_NAME_LEN
        || name.starts_with("kc.")
        || RESERVED_CLAIMS.contains(&name)
}

fn parse_pushed_claims_token(raw: &str) -> Result<BTreeMap<String, Vec<String>>, OAuthError> {
    let bytes = decode_claim_token_bytes(raw)?;
    if bytes.len() > MAX_CLAIM_TOKEN_BYTES {
        return Err(OAuthError::invalid_request(
            "decoded claim_token is too large",
        ));
    }
    let parsed: Value = serde_json::from_slice(&bytes)
        .map_err(|_| OAuthError::invalid_request("claim_token is not a valid JSON object"))?;
    let Some(obj) = parsed.as_object() else {
        return Err(OAuthError::invalid_request(
            "claim_token must decode to a JSON object",
        ));
    };
    if obj.len() > MAX_PUSHED_CLAIMS {
        return Err(OAuthError::invalid_request(format!(
            "claim_token exceeds maximum of {MAX_PUSHED_CLAIMS} claims"
        )));
    }
    let mut claims = BTreeMap::new();
    for (key, value) in obj {
        if is_disallowed_pushed_claim(key) {
            return Err(OAuthError::invalid_request(format!(
                "claim `{key}` is reserved or invalid in claim_token"
            )));
        }
        let values = normalize_claim_values(key, value)?;
        claims.insert(key.clone(), values);
    }
    validate_pushed_claims_map(&claims)?;
    Ok(claims)
}

fn normalize_claim_values(key: &str, value: &Value) -> Result<Vec<String>, OAuthError> {
    let scalar = |v: &Value| -> Result<String, OAuthError> {
        match v {
            Value::String(s) => Ok(s.clone()),
            Value::Bool(b) => Ok(b.to_string()),
            Value::Number(n) => Ok(n.to_string()),
            _ => Err(OAuthError::invalid_request(format!(
                "claim `{key}` values must be strings, numbers, or booleans"
            ))),
        }
    };
    match value {
        Value::Array(items) => {
            if items.len() > MAX_CLAIM_VALUES {
                return Err(OAuthError::invalid_request(format!(
                    "claim `{key}` exceeds maximum of {MAX_CLAIM_VALUES} values"
                )));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(scalar(item)?);
            }
            Ok(out)
        }
        other => Ok(vec![scalar(other)?]),
    }
}

fn validate_pushed_claims_map(claims: &BTreeMap<String, Vec<String>>) -> Result<(), OAuthError> {
    if claims.len() > MAX_PUSHED_CLAIMS {
        return Err(OAuthError::invalid_request(format!(
            "pushed claims exceed maximum of {MAX_PUSHED_CLAIMS} keys"
        )));
    }
    let mut total_bytes: usize = 0;
    for (key, values) in claims {
        if is_disallowed_pushed_claim(key) {
            return Err(OAuthError::invalid_request(format!(
                "claim `{key}` is reserved or invalid"
            )));
        }
        if values.len() > MAX_CLAIM_VALUES {
            return Err(OAuthError::invalid_request(format!(
                "claim `{key}` exceeds maximum of {MAX_CLAIM_VALUES} values"
            )));
        }
        total_bytes = total_bytes.saturating_add(key.len());
        for value in values {
            if value.len() > MAX_CLAIM_VALUE_LEN {
                return Err(OAuthError::invalid_request(format!(
                    "claim `{key}` value exceeds maximum length of {MAX_CLAIM_VALUE_LEN} bytes"
                )));
            }
            total_bytes = total_bytes.saturating_add(value.len());
            if total_bytes > MAX_PUSHED_TOTAL_BYTES {
                return Err(OAuthError::invalid_request(format!(
                    "pushed claims exceed maximum total size of {MAX_PUSHED_TOTAL_BYTES} bytes"
                )));
            }
        }
        if total_bytes > MAX_PUSHED_TOTAL_BYTES {
            return Err(OAuthError::invalid_request(format!(
                "pushed claims exceed maximum total size of {MAX_PUSHED_TOTAL_BYTES} bytes"
            )));
        }
    }
    Ok(())
}

async fn verify_signed_claim_token(
    state: &HekatekeyState,
    realm: &Realm,
    subject: &Subject,
    raw: &str,
) -> Result<(BTreeMap<String, Vec<String>>, Map<String, Value>), OAuthError> {
    let config = org_config(state, realm.org_id).await?;
    let jwks = state
        .tokens
        .jwks()
        .await
        .map_err(|e| OAuthError::server("reading the signing keys", e))?;
    let verified = hekatekey_identity::token::verify_jws_with_pqc(
        raw,
        jwks.as_ref(),
        config.settings.pqc_only,
    )
    .map_err(|_| OAuthError::invalid_grant("claim_token signature is not valid"))?;
    if verified
        .typ
        .as_deref()
        .is_some_and(|t| typ_matches(t, TICKET_TYP) || typ_matches(t, PCT_TYP))
    {
        return Err(OAuthError::invalid_grant(
            "claim_token cannot be a ticket or pct",
        ));
    }
    let payload: Value = serde_json::from_slice(&verified.payload)
        .map_err(|_| OAuthError::invalid_grant("claim_token payload is not JSON"))?;
    let Some(obj) = payload.as_object() else {
        return Err(OAuthError::invalid_grant(
            "claim_token payload must be a JSON object",
        ));
    };
    let iss = obj.get("iss").and_then(Value::as_str);
    if iss != Some(config.issuer.as_str()) {
        return Err(OAuthError::invalid_grant(
            "claim_token issuer does not match this realm",
        ));
    }
    let now = Utc::now().timestamp();
    let leeway = config.clock_leeway().num_seconds();
    let Some(exp) = obj.get("exp").and_then(Value::as_i64) else {
        return Err(OAuthError::invalid_grant("claim_token has no exp claim"));
    };
    if exp <= now - leeway {
        return Err(OAuthError::invalid_grant("claim_token has expired"));
    }
    if let Some(nbf) = obj.get("nbf").and_then(Value::as_i64) {
        if nbf > now + leeway {
            return Err(OAuthError::invalid_grant("claim_token is not yet valid"));
        }
    }
    let sub = obj.get("sub").and_then(Value::as_str);
    if sub != Some(subject.id.to_string().as_str()) {
        return Err(OAuthError::invalid_grant(
            "claim_token subject does not match the requesting party",
        ));
    }
    let mut pushed = BTreeMap::new();
    let mut verified_map = Map::new();
    for (key, value) in obj {
        if is_disallowed_pushed_claim(key) {
            continue;
        }
        if pushed.len() >= MAX_PUSHED_CLAIMS {
            break;
        }
        if let Ok(values) = normalize_claim_values(key, value) {
            if values.iter().all(|v| v.len() <= MAX_CLAIM_VALUE_LEN) {
                pushed.insert(key.clone(), values);
                verified_map.insert(key.clone(), value.clone());
            }
        }
    }
    validate_pushed_claims_map(&pushed)?;
    Ok((pushed, verified_map))
}

async fn mint_pct(
    state: &HekatekeyState,
    realm: &Realm,
    caller: &UmaCaller,
    subject: &Subject,
    claims: &BTreeMap<String, Vec<String>>,
) -> Result<String, OAuthError> {
    let config = org_config(state, realm.org_id).await?;
    let now = Utc::now().timestamp();
    let payload = PctPayload {
        iss: config.issuer.clone(),
        aud: caller.rs_published.clone(),
        azp: caller.caller_client_id.clone(),
        sub: subject.id,
        org_id: realm.org_id,
        iat: now,
        exp: now + PCT_TTL,
        jti: Uuid::now_v7().to_string(),
        claims: claims.clone(),
    };
    state
        .tokens
        .sign(config.access_token_alg(), Some(PCT_TYP), &payload)
        .await
        .map_err(|e| OAuthError::server("signing persisted claims token", e))
}

async fn accept_pct(
    state: &HekatekeyState,
    realm: &Realm,
    caller: &UmaCaller,
    subject: &Subject,
    raw: &str,
) -> Result<BTreeMap<String, Vec<String>>, OAuthError> {
    let config = org_config(state, realm.org_id).await?;
    let jwks = state
        .tokens
        .jwks()
        .await
        .map_err(|e| OAuthError::server("reading the signing keys", e))?;
    let verified = hekatekey_identity::token::verify_jws_with_pqc(
        raw,
        jwks.as_ref(),
        config.settings.pqc_only,
    )
    .map_err(|_| OAuthError::invalid_grant("pct signature is not valid"))?;
    if !verified
        .typ
        .as_deref()
        .is_some_and(|typ| typ_matches(typ, PCT_TYP))
    {
        return Err(OAuthError::invalid_grant("pct has the wrong typ"));
    }
    let payload: PctPayload = serde_json::from_slice(&verified.payload)
        .map_err(|_| OAuthError::invalid_grant("pct payload is not readable"))?;
    if payload.iss != config.issuer || payload.org_id != realm.org_id {
        return Err(OAuthError::invalid_grant("pct belongs to another realm"));
    }
    if payload.aud != caller.rs_published || payload.azp != caller.caller_client_id {
        return Err(OAuthError::invalid_grant(
            "pct was issued for another client",
        ));
    }
    if payload.sub != subject.id {
        return Err(OAuthError::invalid_grant("pct belongs to another subject"));
    }
    let now = Utc::now().timestamp();
    if payload.exp <= now
        || payload.iat > now + 60
        || payload.exp.saturating_sub(payload.iat) > PCT_TTL
    {
        return Err(OAuthError::invalid_grant("pct has expired"));
    }
    validate_pushed_claims_map(&payload.claims)?;
    Ok(payload.claims)
}

#[allow(clippy::too_many_arguments)]
async fn accept_rpt(
    state: &HekatekeyState,
    realm: &Realm,
    store: &dyn AuthorizationServicesStore,
    caller: &UmaCaller,
    subject: &Subject,
    settings: &Settings,
    raw_rpt: &str,
) -> Result<Vec<PermissionEntry>, OAuthError> {
    let config = org_config(state, realm.org_id).await?;
    let claims = state
        .tokens
        .verify_any_audience(&config, raw_rpt)
        .await
        .map_err(|_| OAuthError::invalid_grant("rpt is not valid"))?;
    let jti = Uuid::parse_str(&claims.jti)
        .map_err(|_| OAuthError::invalid_grant("rpt has an invalid jti"))?;
    if state
        .tokens
        .refresh
        .is_denied(jti)
        .await
        .map_err(|e| OAuthError::server("checking rpt revocation", e))?
    {
        return Err(OAuthError::invalid_grant("rpt has been revoked"));
    }
    let user_for_access = (subject.kind == TokenSubjectKind::User).then_some(subject.id);
    let access = state
        .storage
        .admin
        .access_state(user_for_access, realm.org_id)
        .await
        .map_err(|e| OAuthError::server("checking rpt access state", e))?;
    if access.is_blocked() || access.is_stale(issued_at(claims.iat)) {
        return Err(OAuthError::invalid_grant("rpt is no longer valid"));
    }
    if claims.org_id != realm.org_id || claims.iss != config.issuer {
        return Err(OAuthError::invalid_grant("rpt belongs to another realm"));
    }
    let aud_ok =
        claims.aud.contains(&caller.rs_published) || claims.aud.contains(&caller.rs_client_id);
    let client_ok =
        claims.client_id == caller.caller_client_id || claims.client_id == caller.caller_published;
    if !aud_ok || !client_ok {
        return Err(OAuthError::invalid_grant(
            "rpt was issued for another resource server",
        ));
    }
    if claims.subject_uuid() != Some(subject.id) || claims.kind != subject.kind {
        return Err(OAuthError::invalid_grant("rpt belongs to another subject"));
    }
    if claims.act.is_some() || claims.agent_id.is_some() || claims.may_act.is_some() {
        return Err(OAuthError::invalid_grant("rpt cannot be a delegated token"));
    }
    let Some(perms) = claims
        .extra
        .get("authorization")
        .and_then(|a| a.get("permissions"))
        .and_then(Value::as_array)
    else {
        return Err(OAuthError::invalid_grant(
            "rpt does not contain authorization permissions",
        ));
    };
    if perms.len() > MAX_PERMISSIONS_LIMIT {
        return Err(OAuthError::invalid_grant(
            "rpt exceeds maximum permission count",
        ));
    }
    let mut parsed = Vec::with_capacity(perms.len());
    let mut ids = Vec::with_capacity(perms.len());
    for item in perms {
        let Some(obj) = item.as_object() else {
            return Err(OAuthError::invalid_grant("malformed permission in rpt"));
        };
        let Some(rsid_raw) = obj.get("rsid").and_then(Value::as_str) else {
            return Err(OAuthError::invalid_grant("permission in rpt missing rsid"));
        };
        let rsid = Uuid::parse_str(rsid_raw)
            .map_err(|_| OAuthError::invalid_grant("invalid rsid in rpt"))?;
        let mut scopes = BTreeSet::new();
        if let Some(arr) = obj.get("scopes").and_then(Value::as_array) {
            for s in arr {
                let Some(name) = s.as_str() else {
                    return Err(OAuthError::invalid_grant("invalid scope entry in rpt"));
                };
                scopes.insert(name.to_string());
            }
        }
        let mut perm_claims = BTreeMap::new();
        if let Some(claim_obj) = obj.get("claims").and_then(Value::as_object) {
            for (k, v) in claim_obj {
                if is_disallowed_pushed_claim(k) {
                    return Err(OAuthError::invalid_grant("invalid claim key in rpt"));
                }
                let vals = normalize_claim_values(k, v)
                    .map_err(|_| OAuthError::invalid_grant("invalid claim value in rpt"))?;
                perm_claims.insert(k.clone(), vals);
            }
            validate_pushed_claims_map(&perm_claims)
                .map_err(|_| OAuthError::invalid_grant("invalid claims in rpt"))?;
        }
        ids.push(rsid);
        parsed.push((rsid, scopes, perm_claims));
    }
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    // Re-read carried-over resources so deleted resources and removed scopes are dropped.
    let Some((fresh_settings, found)) = store
        .read(
            &caller.rs_client_id,
            &[ResourceQuery {
                ids: Some(ids),
                max: Some(MAX_PERMISSIONS_LIMIT as i64),
                ..ResourceQuery::default()
            }],
        )
        .await
        .map_err(|e| OAuthError::server("reading resources for rpt upgrade", e))?
    else {
        return Err(OAuthError::unauthorized_client(
            "this client is not a resource server",
        ));
    };
    let _ = settings;
    let live: HashMap<Uuid, Resource> = found
        .into_iter()
        .next()
        .unwrap_or_default()
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    let mut entries = Vec::with_capacity(parsed.len());
    for (rsid, scopes, perm_claims) in parsed {
        let Some(resource) = live.get(&rsid) else {
            continue;
        };
        let had_scopes = !scopes.is_empty();
        let valid_scopes: BTreeSet<String> = scopes
            .into_iter()
            .filter(|name| {
                fresh_settings
                    .scopes
                    .iter()
                    .find(|s| s.name == *name)
                    .is_some_and(|s| resource.scopes.contains(&s.id))
            })
            .collect();
        if had_scopes && valid_scopes.is_empty() {
            // Drop the entry rather than widening a revoked scoped permission
            // into an unscoped resource-wide grant.
            continue;
        }
        entries.push(PermissionEntry {
            id: resource.id,
            name: resource.name.clone(),
            scopes: valid_scopes,
            claims: perm_claims,
        });
    }
    Ok(entries)
}

#[allow(clippy::too_many_arguments)]
async fn reevaluate_prior_rpt(
    state: &HekatekeyState,
    realm: &Realm,
    store: &dyn AuthorizationServicesStore,
    caller: &UmaCaller,
    settings: &Settings,
    directory: &Directory,
    subject: &Subject,
    resolved_claims: &ResolvedClaims,
    entries: Vec<PermissionEntry>,
) -> Result<Vec<PermissionEntry>, OAuthError> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let prior_asked: Vec<AskedPerm> = entries
        .iter()
        .map(|entry| AskedPerm {
            resource: entry.id.to_string(),
            scopes: entry.scopes.iter().cloned().collect(),
        })
        .collect();
    let (prior_settings, prior_resolved, prior_typed) = resolve_permissions_with_format(
        store,
        &caller.rs_client_id,
        settings,
        &prior_asked,
        ResourceFormat::Id,
        false,
    )
    .await?;
    let prior_decisions = evaluate(
        state,
        realm,
        &GrantView {
            client_id: &caller.caller_client_id,
            published: &caller.caller_published,
            settings: &prior_settings,
            directory,
            subject,
            claims: resolved_claims,
        },
        &prior_resolved,
        &prior_typed,
    )
    .await?;
    let prior_by_id: HashMap<Uuid, PermissionEntry> =
        entries.into_iter().map(|entry| (entry.id, entry)).collect();
    let mut surviving = Vec::new();
    for decision in prior_decisions {
        if !decision.permitted {
            continue;
        }
        let Some(prior) = prior_by_id.get(&decision.id) else {
            continue;
        };
        let mut scopes: BTreeSet<String> = decision.scopes.into_iter().collect();
        if !prior.scopes.is_empty() {
            scopes.retain(|s| prior.scopes.contains(s));
            if scopes.is_empty() {
                // Every originally granted scope was denied: drop the entry.
                continue;
            }
        }
        surviving.push(PermissionEntry {
            id: decision.id,
            name: decision.name,
            scopes,
            claims: prior.claims.clone(),
        });
    }
    Ok(surviving)
}

async fn record_permission_requests(
    state: &HekatekeyState,
    org_id: Uuid,
    client_id: &str,
    subject_id: Uuid,
    decisions: &[Judged],
) -> Result<(), OAuthError> {
    let now = Utc::now().timestamp();
    let expires_at = chrono::DateTime::from_timestamp(now + REQUEST_SUBMITTED_TTL, 0)
        .ok_or_else(|| OAuthError::invalid_request("invalid request expiry"))?;
    let scope = format!("uma-request:{org_id}:{client_id}");
    for decision in decisions
        .iter()
        .filter(|d| !d.fully_permitted && d.owner_managed_access)
    {
        let key = format!("{}:{subject_id}", decision.id);
        let _ = state
            .storage
            .jwt_replay
            .record(&scope, &key, expires_at)
            .await
            .map_err(|e| OAuthError::server("recording permission request", e))?;
    }
    Ok(())
}

fn response_mode(raw: Option<&str>) -> Result<Mode, OAuthError> {
    match raw.unwrap_or("") {
        "" | "jwt" | "token" => Ok(Mode::Token),
        "decision" => Ok(Mode::Decision),
        "permissions" => Ok(Mode::Permissions),
        _ => Err(OAuthError::invalid_request(
            "response_mode must be decision, permissions or jwt",
        )),
    }
}

fn not_authorized() -> OAuthError {
    OAuthError::new(StatusCode::FORBIDDEN, "access_denied", "not_authorized")
}

fn request_submitted() -> OAuthError {
    OAuthError::new(
        StatusCode::FORBIDDEN,
        "request_submitted",
        "a permission request has been submitted for the requested resource",
    )
}

fn invalid_resource() -> OAuthError {
    OAuthError::new(
        StatusCode::BAD_REQUEST,
        "invalid_resource",
        "the resource does not exist",
    )
}

struct Pat {
    client_id: String,
    published: String,
    remote: bool,
}

async fn pat(state: &HekatekeyState, realm: &Realm, headers: &HeaderMap) -> Result<Pat, HttpError> {
    let Some(token) = bearer(headers)? else {
        return Err(HttpError::unauthorized(
            "a protection API token is required",
        ));
    };
    let resolved = principal_of_any_audience(state, token, None, &PresentedCertificate::default())
        .await
        .map_err(|_| HttpError::unauthorized("the protection API token is not valid"))?;
    if resolved.claims.org_id != realm.org_id
        || resolved.claims.kind != TokenSubjectKind::Client
        || resolved.claims.downscoped
        || resolved.claims.act.is_some()
        || resolved.claims.agent_id.is_some()
        || resolved.claims.may_act.is_some()
        || resolved.is_partial
        || resolved.claims.extra.contains_key("authorization")
    {
        return Err(HttpError::forbidden(
            "the protection API token is not a client token of this realm",
        ));
    }
    let client_id = resolved.claims.client_id.clone();
    let published = client_ids::published(&client_id)
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?;
    let aud_ok = token_audience_allowed(state, realm, &resolved.claims, &client_id, &published)
        .await
        .map_err(|_| HttpError::internal("loading token configuration"))?;
    if !aud_ok {
        return Err(HttpError::unauthorized(
            "the protection API token audience does not allow this resource server",
        ));
    }
    let store = authz_store(state)?;
    let Some(settings) = store
        .settings(&client_id)
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?
    else {
        return Err(HttpError::forbidden("this client is not a resource server"));
    };
    let account = state
        .keycloak()
        .client_service_account(&client_id)
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?;
    let Some(account) = account else {
        return Err(HttpError::forbidden("this client has no service account"));
    };
    if resolved.claims.subject_uuid() != Some(account.user_id) {
        return Err(HttpError::forbidden(
            "the protection API token is not the resource server's service account",
        ));
    }
    let roles = state
        .keycloak()
        .roles(realm.org_id, Some(&client_id))
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?;
    let Some(role) = roles.into_iter().find(|role| role.name == PROTECTION_ROLE) else {
        return Err(HttpError::forbidden("uma_protection is required"));
    };
    let held = state
        .keycloak()
        .effective_roles(realm.org_id, account.user_id)
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?;
    if !held.contains(&role.role_id) {
        return Err(HttpError::forbidden("uma_protection is required"));
    }
    Ok(Pat {
        client_id,
        published,
        remote: settings.server.allow_remote_resource_management,
    })
}

fn require_remote(pat: &Pat) -> Result<(), HttpError> {
    if pat.remote {
        Ok(())
    } else {
        Err(HttpError::forbidden(
            "remote resource management is disabled",
        ))
    }
}

fn bearer(headers: &HeaderMap) -> Result<Option<&str>, HttpError> {
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
        return Err(HttpError::bad(
            "multiple Authorization headers are not allowed",
        ));
    }
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    Ok(value.to_str().ok().and_then(|value| {
        value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|token| !token.is_empty())
    }))
}

struct ListFilter {
    name: Option<String>,
    exact: bool,
    uri: Option<String>,
    matching_uri: Option<String>,
    owner: Option<String>,
    kind: Option<String>,
    scope: Option<String>,
    id: Option<Uuid>,
    deep: bool,
    first: i64,
    max: i64,
}

fn list_filter(query: &str) -> Result<ListFilter, HttpError> {
    let mut params: HashMap<String, String> = HashMap::new();
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        params.insert(name.into_owned(), value.into_owned());
    }
    let number = |name: &str, default: i64| -> Result<i64, HttpError> {
        match params.get(name) {
            None => Ok(default),
            Some(value) => value
                .parse()
                .map_err(|_| HttpError::bad(format!("`{name}` must be an integer"))),
        }
    };
    let raw_first = number("first", 0)?;
    let raw_max = number("max", DEFAULT_PAGE)?;
    if raw_first < -1 || raw_max < -1 {
        return Err(HttpError::bad("first and max must be -1 or more"));
    }
    // Keycloak's `keycloak-authz-client` sends `first=-1&max=-1` as an
    // unpaged sentinel on `ProtectedResource.find(...)`.
    let first = if raw_first == -1 { 0 } else { raw_first };
    let max = if raw_max == -1 {
        MAX_PERMISSIONS_LIMIT as i64
    } else {
        raw_max
    };
    let non_empty = |name: &str| params.get(name).filter(|value| !value.is_empty()).cloned();
    let id = match non_empty("_id") {
        None => None,
        Some(value) => {
            Some(Uuid::parse_str(&value).map_err(|_| HttpError::bad("`_id` must be a uuid"))?)
        }
    };
    let flag = |name: &str| {
        params
            .get(name)
            .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    };
    // In Keycloak's `keycloak-authz-client` and `PolicyEnforcer`, `matchingUri`
    // is a boolean flag (`true` / `false`) modifying the `uri` parameter. Also
    // accept a direct URI string in `matchingUri` for clients that pass it there.
    let raw_uri = non_empty("uri");
    let (uri, matching_uri) = match non_empty("matchingUri") {
        None => (raw_uri, None),
        Some(v) if v.eq_ignore_ascii_case("false") => (raw_uri, None),
        Some(v) if v.eq_ignore_ascii_case("true") => (None, raw_uri),
        Some(direct_uri) => (None, Some(direct_uri)),
    };
    Ok(ListFilter {
        name: non_empty("name"),
        exact: flag("exactName"),
        uri,
        matching_uri,
        owner: non_empty("owner"),
        kind: non_empty("type"),
        scope: non_empty("scope"),
        id,
        deep: flag("deep"),
        first,
        max: max.min(READ_CAP),
    })
}

async fn read_matching(
    state: &HekatekeyState,
    realm: &Realm,
    pat: &Pat,
    filter: &ListFilter,
) -> Result<(Settings, Vec<Resource>), HttpError> {
    let store = authz_store(state)?;
    let Some(settings) = store
        .settings(&pat.client_id)
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?
    else {
        return Err(HttpError::forbidden("this client is not a resource server"));
    };
    let owner = match &filter.owner {
        None => None,
        Some(owner) => Some(owner_of(owner, &pat.client_id, &pat.published)?),
    };
    let any_scope = match &filter.scope {
        None => None,
        Some(name) => {
            let Some(scope) = settings.scopes.iter().find(|scope| scope.name == *name) else {
                return Ok((settings, Vec::new()));
            };
            Some(vec![scope.id])
        }
    };
    let matching = filter.matching_uri.is_some();
    let query = ResourceQuery {
        ids: filter.id.map(|id| vec![id]),
        name: filter.exact.then(|| filter.name.clone()).flatten(),
        name_like: (!filter.exact).then(|| filter.name.clone()).flatten(),
        kinds: filter.kind.clone().map(|kind| vec![kind]),
        uri: if matching { None } else { filter.uri.clone() },
        with_uris: matching,
        owner,
        any_scope,
        first: if matching { 0 } else { filter.first },
        max: Some(if matching { READ_CAP } else { filter.max }),
        ..ResourceQuery::default()
    };
    let Some((settings, found)) = store
        .read(&pat.client_id, &[query])
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?
    else {
        return Err(HttpError::forbidden("this client is not a resource server"));
    };
    let mut resources = found.into_iter().next().unwrap_or_default();
    if let Some(wanted) = &filter.matching_uri {
        let wanted_norm = uri::normalize(wanted);
        let exact: Vec<Resource> = resources
            .iter()
            .filter(|resource| {
                resource.uris.iter().any(|u| {
                    u.eq_ignore_ascii_case(wanted)
                        || (wanted_norm.is_some() && uri::normalize(u) == wanted_norm)
                })
            })
            .cloned()
            .collect();
        resources = if !exact.is_empty() {
            exact
        } else {
            let patterns = resources
                .iter()
                .flat_map(|r| r.uris.iter().map(String::as_str));
            match uri::best_match(patterns, wanted).map(str::to_string) {
                Some(best) => resources
                    .into_iter()
                    .filter(|r| r.uris.iter().any(|u| u == &best))
                    .collect(),
                None => Vec::new(),
            }
        };
        let start = filter.first.max(0) as usize;
        resources = resources
            .into_iter()
            .skip(start)
            .take(filter.max as usize)
            .collect();
    }
    let _ = realm;
    Ok((settings, resources))
}

async fn one_resource(
    state: &HekatekeyState,
    pat: &Pat,
    id: Uuid,
) -> Result<(Settings, Resource), HttpError> {
    let store = authz_store(state)?;
    let query = ResourceQuery {
        ids: Some(vec![id]),
        max: Some(1),
        ..ResourceQuery::default()
    };
    let Some((settings, found)) = store
        .read(&pat.client_id, &[query])
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?
    else {
        return Err(HttpError::forbidden("this client is not a resource server"));
    };
    let resource = found
        .into_iter()
        .next()
        .unwrap_or_default()
        .into_iter()
        .next()
        .ok_or_else(|| HttpError::not_found("resource not found"))?;
    Ok((settings, resource))
}

fn owner_of(raw: &str, client_id: &str, published: &str) -> Result<Owner, HttpError> {
    let server = client_uuid(client_id).to_string();
    if raw == client_id || raw == published || raw == server {
        return Ok(Owner::Server);
    }
    Uuid::parse_str(raw)
        .map(Owner::User)
        .map_err(|_| HttpError::bad("owner must be the resource server or a user id"))
}

fn normalize_owner(body: &mut Map<String, Value>, client_id: &str, published: &str) {
    let Some(Value::String(owner)) = body.get("owner").cloned() else {
        return;
    };
    let server = client_uuid(client_id).to_string();
    if owner == client_id || owner == published || owner == server {
        body.remove("owner");
    }
}

fn administered(realm: &Realm) -> super::admin::Realm {
    super::admin::Realm {
        org_id: realm.org_id,
        name: realm.name.clone(),
    }
}

async fn directory_of(state: &HekatekeyState, realm: &Realm) -> Result<Directory, HttpError> {
    authorization_directory(state, &administered(realm))
        .await
        .map_err(HttpError::of_kc)
}

fn deep_was_asked(query: &str) -> bool {
    form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == "deep")
}

async fn protection_role(
    store: &dyn KeycloakStore,
    org_id: Uuid,
    client_id: &str,
) -> Result<Uuid, Error> {
    let roles = store.roles(org_id, Some(client_id)).await?;
    if let Some(role) = roles.iter().find(|role| role.name == PROTECTION_ROLE) {
        return Ok(role.role_id);
    }
    let role = KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: Some(client_id.to_string()),
        name: PROTECTION_ROLE.to_string(),
        description: Some("Protection API access for this resource server".into()),
        attributes: json!({}),
    };
    let id = role.role_id;
    if store.create_role(org_id, &role).await? {
        return Ok(id);
    }
    let roles = store.roles(org_id, Some(client_id)).await?;
    roles
        .into_iter()
        .find(|role| role.name == PROTECTION_ROLE)
        .map(|role| role.role_id)
        .ok_or_else(|| Error::Internal("uma_protection could not be created".into()))
}

fn authz_store(state: &HekatekeyState) -> Result<&dyn AuthorizationServicesStore, HttpError> {
    state
        .storage
        .authorization_services
        .as_deref()
        .ok_or_else(|| HttpError::not_implemented("this storage has no Authorization Services"))
}

async fn parts(request: Request) -> Result<(Method, axum::http::Uri, Option<Value>), HttpError> {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, MAX_BODY)
        .await
        .map_err(|_| HttpError::bad("the body is larger than 1 MiB"))?;
    let json = if bytes.is_empty() {
        None
    } else {
        Some(serde_json::from_slice(&bytes).map_err(|_| HttpError::bad("the body is not JSON"))?)
    };
    Ok((parts.method, parts.uri, json))
}

fn object_body(body: Option<Value>) -> Result<Map<String, Value>, HttpError> {
    match body {
        Some(Value::Object(map)) => Ok(map),
        _ => Err(HttpError::bad("the body must be a JSON object")),
    }
}

struct HttpError {
    status: StatusCode,
    error: &'static str,
    description: String,
    authenticate: bool,
}

impl HttpError {
    fn new(status: StatusCode, error: &'static str, description: impl Into<String>) -> Self {
        Self {
            status,
            error,
            description: description.into(),
            authenticate: false,
        }
    }

    fn bad(description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", description)
    }

    fn unauthorized(description: impl Into<String>) -> Self {
        Self {
            authenticate: true,
            ..Self::new(StatusCode::UNAUTHORIZED, "unauthorized", description)
        }
    }

    fn forbidden(description: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "access_denied", description)
    }

    fn not_found(description: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", description)
    }

    fn conflict(description: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", description)
    }

    fn method() -> Self {
        Self::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "invalid_request",
            "method not allowed",
        )
    }

    fn missing() -> Self {
        Self::not_found("no such endpoint")
    }

    fn not_implemented(description: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_IMPLEMENTED, "not_implemented", description)
    }

    fn internal(description: impl Into<String>) -> Self {
        let description = description.into();
        tracing::error!(error = %description, "uma");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "internal error",
        )
    }

    fn of_refusal(refusal: Refusal) -> Self {
        if refusal.message == "resource not found" {
            return Self::not_found(refusal.message);
        }
        if refusal.conflict {
            Self::conflict(refusal.message)
        } else {
            Self::bad(refusal.message)
        }
    }

    fn of_kc(error: crate::keycloak::admin::KcError) -> Self {
        Self::new(
            error.status(),
            "invalid_request",
            error.message().to_string(),
        )
    }

    fn of_oauth(error: OAuthError) -> Self {
        let status = error.status;
        let code = error.code();
        Self::new(status, code, error.description)
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({
                "error": self.error,
                "error_description": self.description,
            })),
        )
            .into_response();
        if self.authenticate {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("UMA"));
        }
        crate::oauth::no_store(&mut response);
        response
    }
}

fn oauth_of_http(error: HttpError) -> OAuthError {
    OAuthError::new(error.status, error.error, error.description)
}

fn json_response(status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    crate::oauth::no_store(&mut response);
    response
}

fn empty(status: StatusCode) -> Response {
    let mut response = status.into_response();
    crate::oauth::no_store(&mut response);
    response
}

fn created(issuer: &str, id: Uuid, body: Value) -> Response {
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    let location = format!("{issuer}/authz/protection/resource_set/{id}");
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    crate::oauth::no_store(&mut response);
    response
}

fn created_body(body: Value) -> Response {
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    crate::oauth::no_store(&mut response);
    response
}

fn missing() -> Response {
    json_response(
        StatusCode::NOT_FOUND,
        json!({ "error": "not_found", "error_description": "no such endpoint" }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pushed_claims_decode_normalize_and_reject_reserved_and_oversized() {
        let valid = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "department": ["engineering", "security"],
                "tier": "gold",
                "level": 3,
                "active": true
            }))
            .unwrap(),
        );
        let parsed = parse_pushed_claims_token(&valid).expect("valid pushed claims");
        assert_eq!(parsed["department"], vec!["engineering", "security"]);
        assert_eq!(parsed["tier"], vec!["gold"]);
        assert_eq!(parsed["level"], vec!["3"]);
        assert_eq!(parsed["active"], vec!["true"]);

        // Reserved context (`kc.*`) and JWT identity claims must be rejected.
        for bad_key in [
            "kc.time.date_time",
            "kc.client.id",
            "sub",
            "iss",
            "role",
            "groups",
            "authorization",
        ] {
            let encoded = URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&json!({ bad_key: ["forged"] })).unwrap());
            assert!(
                parse_pushed_claims_token(&encoded).is_err(),
                "{bad_key} must be rejected"
            );
        }

        // Oversized value rejected.
        let huge = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({ "note": "a".repeat(MAX_CLAIM_VALUE_LEN + 1) })).unwrap(),
        );
        assert!(parse_pushed_claims_token(&huge).is_err());

        // Non-object JSON rejected.
        let arr = URL_SAFE_NO_PAD.encode(b"[\"a\"]");
        assert!(parse_pushed_claims_token(&arr).is_err());
    }

    #[test]
    fn merge_permissions_unions_scopes_claims_and_honors_limit_and_rsname() {
        let r1 = Uuid::now_v7();
        let r2 = Uuid::now_v7();
        let prior = vec![PermissionEntry {
            id: r1,
            name: "Orders".into(),
            scopes: BTreeSet::from(["read".into()]),
            claims: BTreeMap::from([("region".into(), vec!["br".into()])]),
        }];
        let d1 = Judged {
            id: r1,
            name: "Orders".into(),
            scopes: vec!["write".into()],
            permitted: true,
            fully_permitted: true,
            owner_managed_access: false,
        };
        let d2 = Judged {
            id: r2,
            name: "Invoices".into(),
            scopes: vec!["read".into()],
            permitted: true,
            fully_permitted: true,
            owner_managed_access: false,
        };
        let pushed = BTreeMap::from([("tier".into(), vec!["vip".into()])]);
        let merged = merge_permissions(prior, &[&d1, &d2], &pushed, None).unwrap();
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[0].scopes,
            BTreeSet::from(["read".to_string(), "write".to_string()])
        );
        assert_eq!(merged[0].claims["region"], vec!["br"]);
        assert_eq!(merged[0].claims["tier"], vec!["vip"]);

        let with_name = permission_entry_json(&merged[0], true);
        assert_eq!(with_name["rsname"], json!("Orders"));
        assert_eq!(with_name["claims"]["tier"], json!(["vip"]));

        let without_name = permission_entry_json(&merged[0], false);
        assert!(without_name.get("rsname").is_none());

        let limited = merge_permissions(Vec::new(), &[&d1, &d2], &pushed, Some(1)).unwrap();
        assert_eq!(limited.len(), 1);
    }
}
