//! UMA 2.0 on a realm: the discovery document, the Protection API and the
//! `urn:ietf:params:oauth:grant-type:uma-ticket` grant.
//!
//! A permission ticket is a short-lived JWT signed by this deployment
//! (`typ: uma-ticket`). Its `jti` and exact expiry are recorded in the
//! replay store and accepted once. The grant evaluates the resource
//! server's policies with the same [`Evaluator`] the Admin API uses.

use std::collections::{BTreeSet, HashMap};

use axum::body::to_bytes;
use axum::extract::{FromRequestParts, Request};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::authorization_services::evaluate::{
    local_time, Budget, Caller, Evaluator, Questions,
};
use hekatekey_identity::authorization_services::representation::{
    resource_json, Directory, Draft, Names, Refusal,
};
use hekatekey_identity::authorization_services::{
    Applied, AuthorizationServicesStore, Owner, Resource, ResourceQuery, Settings, Target,
};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::keycloak_storage::{KeycloakRole, KeycloakStore, RoleHolder};
use hekatekey_identity::oauth_client::client_subject_uuid;
use hekatekey_identity::role::Role;
use hekatekey_identity::token::{typ_matches, AccessTokenGrant, Audience, TokenSubjectKind};
use hekatekey_resource::dpop::VerifiedProof;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::admin::authorization_directory;
use super::{client_ids, Realm};
use crate::auth::login_hardening::{enforce_oauth_rate_limit, ClientContext};
use crate::auth::token_routes::{
    member_in_good_standing, org_config, principal_from_presented_token, token_response,
    token_type_of, ClaimExtras, OAuthError, TokenRequest, TokenResponse,
};
use crate::clients::authenticator::AuthenticatedClient;
use crate::mtls::PresentedCertificate;
use crate::HekatekeyState;

/// `urn:ietf:params:oauth:grant-type:uma-ticket`.
pub const GRANT: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";

const PROTECTION_ROLE: &str = "uma_protection";
const TICKET_TYP: &str = "uma-ticket";
/// How long a permission ticket stays acceptable, in seconds.
const TICKET_TTL: i64 = 300;
const MAX_BODY: usize = 1024 * 1024;
/// Resources read in one write, so a name already taken is not missed.
const READ_CAP: i64 = 10_000;
const WRITE_ATTEMPTS: u32 = 8;
const DEFAULT_PAGE: i64 = 100;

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

/// The `uma-ticket` grant. The authenticated client is the resource server
/// named by `audience`. A ticket, when present, is the request; `permission`
/// is the request otherwise. `subject_token` names who is asking and is not
/// itself a requesting party token.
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
    reject_unsupported(request)?;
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
    let store = authz_store(state).map_err(oauth_of_http)?;
    let Some(settings) = store
        .settings(&client.client.client_id)
        .await
        .map_err(|e| OAuthError::server("reading the resource server", e))?
    else {
        return Err(OAuthError::unauthorized_client(
            "this client is not a resource server",
        ));
    };
    let mode = response_mode(request.response_mode.as_deref())?;
    let asked_perms = if let Some(ticket) = request.ticket.as_deref() {
        accept_ticket(state, &realm, &published, &client.client.client_id, ticket).await?
    } else if !request.permission.is_empty() {
        request
            .permission
            .iter()
            .map(|raw| parse_permission(raw))
            .collect()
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
    let (settings, resolved, typed) =
        resolve_permissions(store, &client.client.client_id, &settings, &asked_perms).await?;
    let subject = subject_of(state, &realm, client, request.subject_token.as_deref()).await?;
    let directory = authorization_directory(state, &administered(&realm))
        .await
        .map_err(|e| OAuthError::server("reading the realm", e.message()))?;
    let decisions = evaluate(
        state,
        &realm,
        &GrantView {
            client_id: &client.client.client_id,
            published: &published,
            settings: &settings,
            directory: &directory,
            subject: &subject,
        },
        &resolved,
        &typed,
    )
    .await?;
    let granted: Vec<&Judged> = decisions.iter().filter(|d| d.permitted).collect();
    let all = granted.len() == decisions.len() && !decisions.is_empty();
    match mode {
        Mode::Decision => {
            if !all {
                return Err(not_authorized());
            }
            Ok(json_response(StatusCode::OK, json!({ "result": true })))
        }
        Mode::Permissions => {
            if granted.is_empty() {
                return Err(not_authorized());
            }
            let body = granted
                .iter()
                .map(|d| permission_json(d))
                .collect::<Vec<_>>();
            Ok(json_response(StatusCode::OK, Value::Array(body)))
        }
        Mode::Token => {
            if !all {
                return Err(not_authorized());
            }
            let permissions = decisions.iter().map(permission_json).collect::<Vec<_>>();
            mint_rpt(
                state,
                &realm,
                client,
                proof,
                &published,
                &subject,
                permissions,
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

struct Subject {
    id: Uuid,
    kind: TokenSubjectKind,
    role: Option<Role>,
    account: bool,
}

async fn subject_of(
    state: &HekatekeyState,
    realm: &Realm,
    client: &AuthenticatedClient,
    subject_token: Option<&str>,
) -> Result<Subject, OAuthError> {
    let Some(token) = subject_token else {
        let account = state
            .keycloak()
            .client_service_account(&client.client.client_id)
            .await
            .map_err(|e| OAuthError::server("reading the service account", e))?;
        let id = account
            .as_ref()
            .map(|account| account.user_id)
            .unwrap_or_else(|| client_subject_uuid(&client.client.client_id));
        return Ok(Subject {
            id,
            kind: TokenSubjectKind::Client,
            role: None,
            account: account.is_some(),
        });
    };
    let resolved =
        principal_from_presented_token(state, token, None, &PresentedCertificate::default())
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
        || resolved.claims.extra.contains_key("authorization")
    {
        return Err(OAuthError::invalid_grant(
            "subject_token must be a user or a client, not a delegation or a requesting party token",
        ));
    }
    let id = resolved
        .claims
        .subject_uuid()
        .ok_or_else(|| OAuthError::invalid_grant("subject_token has no subject"))?;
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
            })
        }
        TokenSubjectKind::Client => Ok(Subject {
            id,
            kind: TokenSubjectKind::Client,
            role: None,
            account: true,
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
}

struct GrantView<'a> {
    client_id: &'a str,
    published: &'a str,
    settings: &'a Settings,
    directory: &'a Directory,
    subject: &'a Subject,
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
    let mut caller = Caller {
        subject: Some(grant.subject.id),
        client: Some(grant.client_id.to_string()),
        now: local_time(Utc::now(), &org.timezone),
        ..Caller::default()
    };
    caller.claims.insert("sub".into(), json!(grant.subject.id));
    caller.claims.insert("azp".into(), json!(grant.published));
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
    caller.roles.clone_from(&caller.stored_roles);
    if let Some(role) = grant.subject.role {
        caller.roles.insert(Target::MembershipRole(role));
        caller.stored_roles.insert(Target::MembershipRole(role));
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
    }
    let budget = Budget::default();
    let evaluator = Evaluator::new(grant.settings, &grant.directory.groups, &caller, &budget);
    let decisions = evaluator
        .decide(&questions)
        .map_err(|e| OAuthError::invalid_request(e.to_string()))?;
    let mut judged = Vec::with_capacity(decisions.len());
    for decision in decisions {
        let Some(place) = decision.resource else {
            continue;
        };
        let Some(resource) = questions.resources.get(place) else {
            continue;
        };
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
        });
    }
    Ok(judged)
}

fn permission_json(judged: &Judged) -> Value {
    json!({
        "rsid": judged.id,
        "rsname": judged.name,
        "scopes": judged.scopes,
    })
}

async fn mint_rpt(
    state: &HekatekeyState,
    realm: &Realm,
    client: &AuthenticatedClient,
    proof: Option<&VerifiedProof>,
    published: &str,
    subject: &Subject,
    permissions: Vec<Value>,
) -> Result<Response, OAuthError> {
    let config = org_config(state, realm.org_id).await?;
    let (access_token, claims) = state
        .tokens
        .mint_with(
            config.access_token_alg(),
            AccessTokenGrant {
                issuer: config.issuer.clone(),
                audience: published.to_string(),
                kind: subject.kind,
                subject: subject.id,
                org_id: realm.org_id,
                scopes: ScopeSet::empty(),
                client_id: client.client.client_id.clone(),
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
                cnf_x5t: client.certificate_binding_with(proof.is_some()),
                audience: Some(Audience::One(published.to_string())),
                authorization: Some(json!({ "permissions": permissions })),
                ..ClaimExtras::default()
            },
        )
        .await
        .map_err(|e| OAuthError::server("minting a requesting party token", e))?;
    Ok(token_response(TokenResponse {
        access_token,
        token_type: token_type_of(&claims),
        expires_in: claims.exp - claims.iat,
        refresh_token: None,
        scope: claims.scope,
        issued_token_type: None,
        id_token: None,
    }))
}

#[derive(Clone, Copy)]
enum Mode {
    Decision,
    Permissions,
    Token,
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

fn reject_unsupported(request: &TokenRequest) -> Result<(), OAuthError> {
    let filled = |value: &Option<String>| value.as_deref().is_some_and(|text| !text.is_empty());
    if filled(&request.claim_token)
        || filled(&request.claim_token_format)
        || filled(&request.pct)
        || filled(&request.rpt)
        || filled(&request.permission_resource_format)
        || filled(&request.permission_resource_matching_uri)
        || request.submit_request.as_deref() == Some("true")
    {
        return Err(OAuthError::invalid_request(
            "claim_token, submit_request, pct, rpt and permission resource matching are not supported",
        ));
    }
    Ok(())
}

fn not_authorized() -> OAuthError {
    OAuthError::new(StatusCode::FORBIDDEN, "access_denied", "not_authorized")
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
    let resolved =
        principal_from_presented_token(state, token, None, &PresentedCertificate::default())
            .await
            .map_err(|_| HttpError::unauthorized("the protection API token is not valid"))?;
    if resolved.claims.org_id != realm.org_id || resolved.claims.kind != TokenSubjectKind::Client {
        return Err(HttpError::forbidden(
            "the protection API token is not a client token of this realm",
        ));
    }
    let client_id = resolved.claims.client_id.clone();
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
    let published = client_ids::published(&client_id)
        .await
        .map_err(|e| HttpError::internal(e.to_string()))?;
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
    let first = number("first", 0)?;
    let max = number("max", DEFAULT_PAGE)?;
    if first < 0 || max < 0 {
        return Err(HttpError::bad("first and max must be zero or more"));
    }
    let id = match params.get("_id") {
        None => None,
        Some(value) => {
            Some(Uuid::parse_str(value).map_err(|_| HttpError::bad("`_id` must be a uuid"))?)
        }
    };
    let flag = |name: &str| {
        params
            .get(name)
            .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    };
    Ok(ListFilter {
        name: params.get("name").cloned(),
        exact: flag("exactName"),
        uri: params.get("uri").cloned(),
        matching_uri: params.get("matchingUri").cloned(),
        owner: params.get("owner").cloned(),
        kind: params.get("type").cloned(),
        scope: params.get("scope").cloned(),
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
        uri: filter.matching_uri.clone().or_else(|| filter.uri.clone()),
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
        resources.retain(|resource| {
            resource
                .uris
                .iter()
                .any(|uri| uri.eq_ignore_ascii_case(wanted))
        });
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
