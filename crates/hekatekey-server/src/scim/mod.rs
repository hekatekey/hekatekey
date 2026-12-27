//! SCIM 2.0 service provider (RFC 7643, RFC 7644), one per organization,
//! at `/scim/v2/{organization id}`.
//!
//! | Route | |
//! |---|---|
//! | `GET /ServiceProviderConfig`, `/ResourceTypes[/{name}]`, `/Schemas[/{id}]` | Discovery; no authentication needed. |
//! | `GET /Users`, `POST /Users`, `POST /Users/.search` | List/query, create, query by POST. |
//! | `GET PUT PATCH DELETE /Users/{id}` | One member. |
//! | the same under `/Groups` | The organization's groups. |
//! | `GET /`, `POST /.search` | Query across Users and Groups. |
//! | `POST /Bulk` | Bulk operations. |
//! | `/Me` | 501: the provisioning caller is not a user. |
//!
//! Requests carry a bearer credential of the organization (see [`auth`]);
//! bodies and responses are `application/scim+json`; errors are RFC 7644
//! §3.12 messages; every resource has a weak ETag (`meta.version`) honoured
//! by `If-Match` (412) and `If-None-Match` (304). Another SCIM version in
//! the path (`/scim/v1/...`) is refused with `invalidVers`.
//!
//! The model — what a User is, groups versus roles, what DELETE removes —
//! is in `hekatekey_identity::scim::store`'s doc comment and `docs/scim.md`.
//!
//! SCIM tokens are managed at `/admin/organizations/{id}/scim-tokens`
//! ([`tokens`]), which is part of the ordinary, OpenAPI-described API.

pub mod auth;
mod bulk;
mod discovery;
pub(crate) mod http;
mod list;
pub(crate) mod render;
pub(crate) mod service;
pub mod settings;
pub mod tokens;

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{FromRequestParts, OriginalUri, Path, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use hekatekey_identity::scim::projection::Projection;
use hekatekey_identity::scim::query::ListQuery;
use hekatekey_identity::scim::schema::ResourceKind;
use hekatekey_identity::scim::{ScimError, ScimType};
use serde_json::Value;
use uuid::Uuid;

use self::http::{
    body_too_large, if_match, if_none_match, internal, negotiate, query_map, read_json,
    tag_matches, Failure, Reply, ScimResult, MAX_BODY_BYTES,
};
use self::render::Base;
use self::service::{Ctx, Outcome};
use crate::auth::client_ip::client_ip;
use crate::auth::login_hardening::ClientContext;
use crate::HekatekeyState;

/// What every SCIM handler reads from a request besides its path and body.
pub(crate) struct ScimRequest {
    headers: HeaderMap,
    query: HashMap<String, String>,
    peer: Option<SocketAddr>,
}

impl ScimRequest {
    fn param(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn projection(&self) -> Projection {
        Projection::from_params(self.param("attributes"), self.param("excludedAttributes"))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ScimRequest {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Infallible> {
        Ok(ScimRequest {
            headers: parts.headers.clone(),
            query: query_map(parts.uri.query()),
            peer: parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(peer)| *peer),
        })
    }
}

fn organization(raw: &str) -> Result<Uuid, Failure> {
    Uuid::parse_str(raw).map_err(|_| ScimError::not_found("no such organization").into())
}

/// Authenticate and assemble the context of an operation on `org`.
async fn context(state: &HekatekeyState, request: &ScimRequest, org: &str) -> Result<Ctx, Failure> {
    let org_id = organization(org)?;
    let global = state
        .global_settings()
        .await
        .map_err(|e| internal("loading settings", e.message().to_string()))?;
    let pre_auth_client = ClientContext {
        ip: request
            .peer
            .map(|peer| client_ip(peer, &request.headers, &global.hardening.trusted_proxies)),
        user_agent: request
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.chars().take(512).collect()),
    };
    let caller = auth::authenticate(state, &request.headers, org_id, &pre_auth_client).await?;
    let settings = state
        .org_settings(org_id)
        .await
        .map_err(|e| internal("loading settings", e.message().to_string()))?;
    let ip = request
        .peer
        .map(|peer| client_ip(peer, &request.headers, &settings.hardening.trusted_proxies));
    let user_agent = pre_auth_client.user_agent;
    Ok(Ctx {
        state: state.clone(),
        base: Base::new(settings.issuer.as_deref(), org_id),
        caller,
        settings,
        client: ClientContext { ip, user_agent },
        user_name_is_email: true,
    })
}

/// The base URL for an unauthenticated discovery request.
async fn discovery_base(
    state: &HekatekeyState,
    org: &str,
) -> Result<(Base, settings::ScimSettings), Failure> {
    let org_id = organization(org)?;
    let settings = state
        .org_settings(org_id)
        .await
        .map_err(|e| internal("loading settings", e.message().to_string()))?;
    Ok((
        Base::new(settings.issuer.as_deref(), org_id),
        settings.scim.clone(),
    ))
}

fn resource_reply(kind: ResourceKind, outcome: Outcome, projection: &Projection) -> Reply {
    let outcome = outcome.project(kind, projection);
    Reply::resource(
        outcome.status,
        outcome.resource,
        outcome.etag,
        outcome.location,
    )
}

async fn body_json(request: &ScimRequest, body: Body) -> Result<Value, Failure> {
    Ok(read_json(&request.headers, body, MAX_BODY_BYTES, body_too_large).await?)
}

// ── discovery ────────────────────────────────────────────────────────────

async fn service_provider_config(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
) -> ScimResult {
    let (base, settings) = discovery_base(&state, &org).await?;
    Ok(Reply::json(discovery::service_provider_config(
        &base, &settings,
    )))
}

async fn resource_types(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
) -> ScimResult {
    discovery::refuse_filter(&request.query)?;
    let (base, _) = discovery_base(&state, &org).await?;
    Ok(Reply::json(discovery::resource_types(&base)))
}

async fn resource_type(
    State(state): State<HekatekeyState>,
    Path((org, name)): Path<(String, String)>,
) -> ScimResult {
    let (base, _) = discovery_base(&state, &org).await?;
    Ok(Reply::json(discovery::resource_type(&base, &name)?))
}

async fn schemas(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
) -> ScimResult {
    discovery::refuse_filter(&request.query)?;
    let (base, _) = discovery_base(&state, &org).await?;
    Ok(Reply::json(discovery::schemas(&base)))
}

async fn schema(
    State(state): State<HekatekeyState>,
    Path((org, id)): Path<(String, String)>,
) -> ScimResult {
    let (base, _) = discovery_base(&state, &org).await?;
    Ok(Reply::json(discovery::schema(&base, &id)?))
}

// ── queries ──────────────────────────────────────────────────────────────

fn kinds_of(kind: Option<ResourceKind>) -> Vec<ResourceKind> {
    match kind {
        Some(kind) => vec![kind],
        None => ResourceKind::ALL.to_vec(),
    }
}

async fn query_get(
    state: &HekatekeyState,
    org: &str,
    request: &ScimRequest,
    kind: Option<ResourceKind>,
) -> ScimResult {
    let ctx = context(state, request, org).await?;
    let query = ListQuery::from_params(&request.query)?;
    Ok(Reply::json(
        list::run(&ctx, &kinds_of(kind), query, true).await?,
    ))
}

async fn query_post(
    state: &HekatekeyState,
    org: &str,
    request: &ScimRequest,
    body: Body,
    kind: Option<ResourceKind>,
) -> ScimResult {
    let ctx = context(state, request, org).await?;
    let body = body_json(request, body).await?;
    let query = ListQuery::from_search_request(&body)?;
    Ok(Reply::json(
        list::run(&ctx, &kinds_of(kind), query, false).await?,
    ))
}

async fn root_query(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
) -> ScimResult {
    query_get(&state, &org, &request, None).await
}

async fn root_search(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
    body: Body,
) -> ScimResult {
    query_post(&state, &org, &request, body, None).await
}

// ── Users ────────────────────────────────────────────────────────────────

async fn list_users(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
) -> ScimResult {
    query_get(&state, &org, &request, Some(ResourceKind::User)).await
}

async fn search_users(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
    body: Body,
) -> ScimResult {
    query_post(&state, &org, &request, body, Some(ResourceKind::User)).await
}

async fn create_user(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
    body: Body,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    let body = body_json(&request, body).await?;
    let outcome = service::create_user(&ctx, &body).await?;
    Ok(resource_reply(
        ResourceKind::User,
        outcome,
        &request.projection(),
    ))
}

/// A GET of one resource, honouring `If-None-Match`.
fn conditional_get(kind: ResourceKind, request: &ScimRequest, outcome: Outcome) -> Reply {
    if let Some(wanted) = if_none_match(&request.headers) {
        if tag_matches(&wanted, &outcome.etag) {
            return Reply::not_modified(outcome.etag);
        }
    }
    resource_reply(kind, outcome, &request.projection())
}

async fn get_user(
    State(state): State<HekatekeyState>,
    Path((org, id)): Path<(String, String)>,
    request: ScimRequest,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    let outcome = service::get_user(&ctx, &id).await?;
    Ok(conditional_get(ResourceKind::User, &request, outcome))
}

async fn replace_user(
    State(state): State<HekatekeyState>,
    Path((org, id)): Path<(String, String)>,
    request: ScimRequest,
    body: Body,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    let body = body_json(&request, body).await?;
    let outcome =
        service::replace_user(&ctx, &id, &body, if_match(&request.headers).as_deref()).await?;
    Ok(resource_reply(
        ResourceKind::User,
        outcome,
        &request.projection(),
    ))
}

async fn patch_user(
    State(state): State<HekatekeyState>,
    Path((org, id)): Path<(String, String)>,
    request: ScimRequest,
    body: Body,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    let body = body_json(&request, body).await?;
    let outcome =
        service::patch_user(&ctx, &id, &body, if_match(&request.headers).as_deref()).await?;
    Ok(resource_reply(
        ResourceKind::User,
        outcome,
        &request.projection(),
    ))
}

async fn delete_user(
    State(state): State<HekatekeyState>,
    Path((org, id)): Path<(String, String)>,
    request: ScimRequest,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    service::delete_user(&ctx, &id, if_match(&request.headers).as_deref()).await?;
    Ok(Reply::no_content())
}

// ── Groups ───────────────────────────────────────────────────────────────

async fn list_groups(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
) -> ScimResult {
    query_get(&state, &org, &request, Some(ResourceKind::Group)).await
}

async fn search_groups(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
    body: Body,
) -> ScimResult {
    query_post(&state, &org, &request, body, Some(ResourceKind::Group)).await
}

async fn create_group(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
    body: Body,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    let body = body_json(&request, body).await?;
    let outcome = service::create_group(&ctx, &body).await?;
    Ok(resource_reply(
        ResourceKind::Group,
        outcome,
        &request.projection(),
    ))
}

async fn get_group(
    State(state): State<HekatekeyState>,
    Path((org, id)): Path<(String, String)>,
    request: ScimRequest,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    let outcome = service::get_group(&ctx, &id).await?;
    Ok(conditional_get(ResourceKind::Group, &request, outcome))
}

async fn replace_group(
    State(state): State<HekatekeyState>,
    Path((org, id)): Path<(String, String)>,
    request: ScimRequest,
    body: Body,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    let body = body_json(&request, body).await?;
    let outcome =
        service::replace_group(&ctx, &id, &body, if_match(&request.headers).as_deref()).await?;
    Ok(resource_reply(
        ResourceKind::Group,
        outcome,
        &request.projection(),
    ))
}

async fn patch_group(
    State(state): State<HekatekeyState>,
    Path((org, id)): Path<(String, String)>,
    request: ScimRequest,
    body: Body,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    let body = body_json(&request, body).await?;
    let outcome =
        service::patch_group(&ctx, &id, &body, if_match(&request.headers).as_deref()).await?;
    Ok(resource_reply(
        ResourceKind::Group,
        outcome,
        &request.projection(),
    ))
}

async fn delete_group(
    State(state): State<HekatekeyState>,
    Path((org, id)): Path<(String, String)>,
    request: ScimRequest,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    service::delete_group(&ctx, &id, if_match(&request.headers).as_deref()).await?;
    Ok(Reply::no_content())
}

// ── Bulk, /Me, fallbacks ─────────────────────────────────────────────────

async fn bulk(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    request: ScimRequest,
    body: Body,
) -> ScimResult {
    let ctx = context(&state, &request, &org).await?;
    bulk::handle(&ctx, &request.headers, body).await
}

async fn me() -> Failure {
    ScimError::not_implemented(
        "/Me is not supported: provisioning credentials do not act as a User",
    )
    .into()
}

/// Anything else under `/scim`: another SCIM version is `invalidVers`,
/// the rest is not found.
async fn fallback(OriginalUri(uri): OriginalUri) -> Failure {
    let version = uri
        .path()
        .trim_start_matches("/scim/")
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string();
    let is_version = version.len() > 1
        && version.starts_with(['v', 'V'])
        && version[1..].chars().all(|c| c.is_ascii_digit() || c == '.');
    if is_version && !version.eq_ignore_ascii_case("v2") {
        return ScimError::bad_request(
            ScimType::InvalidVers,
            format!("SCIM version {version} is not supported; this server speaks /scim/v2"),
        )
        .into();
    }
    ScimError::not_found("no such SCIM endpoint").into()
}

async fn method_not_allowed() -> Response {
    let mut response = Failure::from(ScimError::new(
        405,
        None,
        "this method is not supported on this endpoint",
    ))
    .into_response();
    *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
    response
}

/// The SCIM routes (served outside the ordinary authentication
/// middleware: SCIM authenticates itself and answers in SCIM's error
/// format).
pub fn router() -> Router<HekatekeyState> {
    let v2 = Router::new()
        .route("/", get(root_query))
        .route("/.search", post(root_search))
        .route("/ServiceProviderConfig", get(service_provider_config))
        .route("/ResourceTypes", get(resource_types))
        .route("/ResourceTypes/{name}", get(resource_type))
        .route("/Schemas", get(schemas))
        .route("/Schemas/{id}", get(schema))
        .route("/Users", get(list_users).post(create_user))
        .route("/Users/.search", post(search_users))
        .route(
            "/Users/{id}",
            get(get_user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route("/Groups", get(list_groups).post(create_group))
        .route("/Groups/.search", post(search_groups))
        .route(
            "/Groups/{id}",
            get(get_group)
                .put(replace_group)
                .patch(patch_group)
                .delete(delete_group),
        )
        .route("/Bulk", post(bulk))
        .route("/Me", any(me))
        .route("/Me/{*rest}", any(me));
    let scim = Router::new()
        .nest("/v2/{org}", v2)
        .fallback(fallback)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(axum::middleware::from_fn(negotiate));
    Router::new().nest("/scim", scim)
}
