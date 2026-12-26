//! The transmitter's HTTP surface (SSF 1.0 §7 and §8, RFC 8936).
//!
//! | Route | What |
//! |---|---|
//! | `GET /.well-known/ssf-configuration` (and `/.well-known/ssf-configuration/{issuer path}`) | Transmitter metadata (§7) |
//! | `GET /ssf/jwks.json` | The SET signing keys |
//! | `POST/GET/PATCH/PUT/DELETE /ssf/streams` | Create, read (one with `?stream_id=`, or all of the receiver's), update, replace, delete (§8.1.1) |
//! | `GET/POST /ssf/status` | Read and update a stream's status (§8.1.2) |
//! | `POST /ssf/subjects/add`, `POST /ssf/subjects/remove` | Subjects (§8.1.3) |
//! | `POST /ssf/verify` | Request a verification event (§8.1.4.2) |
//! | `POST /ssf/poll/{stream_id}` | Poll delivery (RFC 8936), one endpoint per stream |
//! | `GET /admin/organizations/{org_id}/ssf/streams` | Owners and admins: the organization's streams |
//! | `POST /admin/organizations/{org_id}/ssf/streams/{stream_id}/status` | Owners and admins: pause, disable or enable a stream (announced with a stream-updated event) |
//! | `GET /admin/ssf/signing-keys`, `POST /admin/ssf/signing-keys/rotate` | Platform operators: the SET keys |
//!
//! Every route answers 404 while the transmitter is off (`ssf.enabled`).
//! The stream routes need a client credential (see the parent module): an
//! absent or bad one is 401 (by the authentication middleware), a missing
//! scope 403, and another receiver's stream is 404 — never 403, so stream
//! ids cannot be probed. People and agents are not receivers (403).

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::admin::{authorize_admin_read, effective_admin_role};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::ssf::delivery::{poll_response, PollRequest};
use hekatekey_identity::ssf::store::{
    DeliveryMethod, NewStream, StatusActor, Stream, StreamProperties,
};
use hekatekey_identity::ssf::stream::{
    apply_update, check_transmitter_supplied, events_delivered, generate_stream_id, parse_create,
    parse_object, parse_replace, parse_status_update, parse_subject_request, parse_verification,
    stream_id_of, DeliveryRequest, ReceiverProperties, StreamRequestError, StreamStatus,
};
use hekatekey_identity::ssf::{
    stream_configuration, stream_subject, stream_updated_delivery, transmitter_metadata,
    verification_delivery, Transmitter, SCOPE_MANAGE, SCOPE_READ,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{events_supported, push_authorization_label, transmitter};
use crate::auth::login_hardening::{record_action, ClientContext};
use crate::auth::{CurrentUser, Principal};
use crate::settings::EffectiveSettings;
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError, ErrorResponse};

// ── common ───────────────────────────────────────────────────────────────

fn not_found(what: &str) -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, format!("no such {what}"))
}

fn bad_request(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, e.to_string())
}

fn store_error(context: &str, e: hekatekey_core::Error) -> ApiError {
    if e.is_not_found() {
        not_found("stream")
    } else {
        internal_error(context, e)
    }
}

/// The settings and the transmitter, or 404 while it is off.
async fn enabled(
    state: &HekatekeyState,
) -> Result<(std::sync::Arc<EffectiveSettings>, Transmitter), ApiError> {
    let settings = state.global_settings().await?;
    let transmitter = transmitter(&settings)
        .ok_or_else(|| not_found("resource: the Shared Signals transmitter is not enabled"))?;
    Ok((settings, transmitter))
}

/// The receiver a request speaks for.
struct Receiver {
    org_id: Uuid,
    receiver_id: Uuid,
    /// The client id the receiver authenticates as — a stream's `aud`.
    audience: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    Read,
    Manage,
}

/// The client id in an access token the middleware already verified, sent
/// under the `Bearer` or the `DPoP` scheme (RFC 9449 §7.1), or the API
/// key's client uuid.
fn client_id_of(headers: &HeaderMap, fallback: Uuid) -> String {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| {
            scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("dpop")
        })
        .map(|(_, token)| token.trim());
    token
        .filter(|token| hekatekey_identity::token::looks_like_jwt(token))
        .and_then(|token| hekatekey_identity::jose::CompactJws::parse(token).ok())
        .and_then(|jws| jws.unverified_claims().ok())
        .and_then(|claims| claims.get("client_id")?.as_str().map(str::to_string))
        .unwrap_or_else(|| fallback.to_string())
}

fn receiver(principal: &Principal, headers: &HeaderMap, need: Need) -> Result<Receiver, ApiError> {
    // Receivers are an organization's integrations. A signed-in person is
    // not one, and neither is an agent: an agent acting for a user must
    // not be able to watch the organization's accounts.
    let (client_id, org_id) = match principal {
        Principal::ApiKey {
            client_id, org_id, ..
        } => (client_id, org_id),
        Principal::Agent { .. } => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "agents cannot manage Shared Signals streams; use a client of the organization",
            ))
        }
        _ => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "stream management needs a client credential (an API key or a client-credentials access token)",
            ))
        }
    };
    let allowed = match need {
        Need::Manage => principal.allows(SCOPE_MANAGE),
        Need::Read => principal.allows(SCOPE_READ) || principal.allows(SCOPE_MANAGE),
    };
    if !allowed {
        return Err(ApiError::insufficient_scope(match need {
            Need::Manage => SCOPE_MANAGE,
            Need::Read => SCOPE_READ,
        }));
    }
    Ok(Receiver {
        org_id: *org_id,
        receiver_id: *client_id,
        audience: client_id_of(headers, *client_id),
    })
}

/// The receiver's stream `stream_id`; 404 for anyone else's.
async fn owned_stream(
    state: &HekatekeyState,
    receiver: &Receiver,
    stream_id: &str,
) -> Result<Stream, ApiError> {
    let stream = state
        .ssf
        .store
        .get_stream(stream_id)
        .await
        .map_err(|e| internal_error("loading a stream", e))?;
    match stream {
        Some(stream)
            if stream.org_id == receiver.org_id && stream.receiver_id == receiver.receiver_id =>
        {
            Ok(stream)
        }
        _ => Err(not_found("stream")),
    }
}

fn configuration(
    transmitter: &Transmitter,
    settings: &EffectiveSettings,
    stream: &Stream,
) -> Map<String, Value> {
    stream_configuration(
        transmitter,
        stream,
        events_supported(),
        Some(settings.ssf.min_verification_interval.num_seconds().max(0) as u32),
    )
}

fn json_response(status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The stored form of a receiver's properties, the push authorization
/// sealed. Sealing needs the key: 503 while sealed.
fn stored_properties(
    state: &HekatekeyState,
    stream_id: &str,
    properties: &ReceiverProperties,
) -> Result<StreamProperties, ApiError> {
    let delivered = events_delivered(events_supported(), &properties.events_requested);
    let (method, endpoint_url, push_authorization) = match &properties.delivery {
        DeliveryRequest::Poll => (DeliveryMethod::Poll, None, None),
        DeliveryRequest::Push {
            endpoint_url,
            authorization_header,
        } => {
            let sealed = match authorization_header {
                Some(header) => Some(
                    state
                        .tokens
                        .seal_secret(&push_authorization_label(stream_id), header.as_bytes())
                        .map_err(|_| {
                            ApiError::new(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "this server is sealed; a push authorization header cannot be stored until it is unsealed",
                            )
                        })?,
                ),
                None => None,
            };
            (DeliveryMethod::Push, Some(endpoint_url.clone()), sealed)
        }
    };
    Ok(StreamProperties {
        events_requested: properties.events_requested.clone(),
        events_delivered: delivered,
        delivery_method: method,
        endpoint_url,
        push_authorization,
        description: properties.description.clone(),
    })
}

/// The stream's receiver-supplied properties as they stand (the push
/// authorization header is not needed: an update without `delivery` keeps
/// the stored, sealed one).
fn current_properties(stream: &Stream) -> ReceiverProperties {
    ReceiverProperties {
        events_requested: stream.events_requested.clone(),
        delivery: match stream.delivery_method {
            DeliveryMethod::Poll => DeliveryRequest::Poll,
            DeliveryMethod::Push => DeliveryRequest::Push {
                endpoint_url: stream.endpoint_url.clone().unwrap_or_default(),
                authorization_header: None,
            },
        },
        description: stream.description.clone(),
    }
}

// ── metadata and keys ────────────────────────────────────────────────────

async fn metadata_response(state: &HekatekeyState) -> Result<Response, ApiError> {
    let (_, transmitter) = enabled(state).await?;
    let mut response = Json(transmitter_metadata(
        &transmitter,
        &[DeliveryMethod::Push, DeliveryMethod::Poll],
    ))
    .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    Ok(response)
}

/// Transmitter configuration metadata (SSF 1.0 §7). For an issuer with a
/// path it is also at `/.well-known/ssf-configuration{path}`.
#[utoipa::path(
    get,
    path = "/.well-known/ssf-configuration",
    tag = "shared-signals",
    security(()),
    responses(
        (status = 200, description = "Transmitter metadata", body = Object, content_type = "application/json"),
        (status = 404, description = "The transmitter is not enabled", body = ErrorResponse),
    )
)]
pub async fn ssf_configuration(State(state): State<HekatekeyState>) -> Result<Response, ApiError> {
    metadata_response(&state).await
}

/// `/.well-known/ssf-configuration/{issuer path}` (SSF 1.0 §7.2.1): served
/// only for the configured issuer's own path.
pub async fn ssf_configuration_for_issuer_path(
    State(state): State<HekatekeyState>,
    Path(path): Path<String>,
) -> Result<Response, ApiError> {
    let (_, transmitter) = enabled(&state).await?;
    let issuer_path = transmitter
        .issuer
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'))
        .map(|(_, path)| path.trim_end_matches('/'))
        .unwrap_or_default();
    if issuer_path.is_empty() || issuer_path != path.trim_end_matches('/') {
        return Err(not_found("resource"));
    }
    metadata_response(&state).await
}

/// The keys SETs are signed with (RS256).
#[utoipa::path(
    get,
    path = "/ssf/jwks.json",
    tag = "shared-signals",
    security(()),
    responses(
        (status = 200, description = "JWK Set", body = Object, content_type = "application/json"),
        (status = 404, description = "The transmitter is not enabled", body = ErrorResponse),
    )
)]
pub async fn ssf_jwks(State(state): State<HekatekeyState>) -> Result<Response, ApiError> {
    enabled(&state).await?;
    let jwks = state
        .ssf
        .jwks(&state)
        .await
        .map_err(|e| internal_error("loading the SET keys", e))?;
    let mut response = Json(jwks).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    Ok(response)
}

// ── streams ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct StreamQuery {
    stream_id: Option<String>,
}

/// Create a stream (SSF 1.0 §8.1.1.1). Without `delivery`, the stream is
/// polled.
#[utoipa::path(
    post,
    path = "/ssf/streams",
    tag = "shared-signals",
    security(("bearer" = ["ssf.manage"])),
    request_body(content = Object, content_type = "application/json",
        description = "events_requested, delivery {method, endpoint_url, authorization_header}, description"),
    responses(
        (status = 201, description = "The stream configuration", body = Object),
        (status = 400, description = "Unparseable or invalid", body = ErrorResponse),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 403, description = "Not a client credential, or lacks ssf.manage", body = ErrorResponse),
        (status = 409, description = "The receiver has as many streams as allowed", body = ErrorResponse),
    )
)]
pub async fn create_stream(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let (settings, transmitter) = enabled(&state).await?;
    let receiver = receiver(&principal, &headers, Need::Manage)?;
    let body = parse_object(&body).map_err(bad_request)?;
    let properties = parse_create(&body).map_err(bad_request)?;
    let stream_id = generate_stream_id();
    let stored = stored_properties(&state, &stream_id, &properties)?;
    let created = state
        .ssf
        .store
        .create_stream(
            NewStream {
                stream_id,
                org_id: receiver.org_id,
                receiver_id: receiver.receiver_id,
                audience: receiver.audience,
                properties: stored,
            },
            settings.ssf.max_streams_per_receiver,
        )
        .await
        .map_err(|e| internal_error("creating a stream", e))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "this receiver already has as many streams as allowed",
            )
        })?;
    tracing::info!(stream_id = %created.stream_id, org_id = %created.org_id,
        method = created.delivery_method.as_str(), "ssf stream created");
    Ok(json_response(
        StatusCode::CREATED,
        Value::Object(configuration(&transmitter, &settings, &created)),
    ))
}

/// Read one stream (`?stream_id=`), or every stream of the receiver
/// (SSF 1.0 §8.1.1.2).
#[utoipa::path(
    get,
    path = "/ssf/streams",
    tag = "shared-signals",
    security(("bearer" = ["ssf.read"])),
    params(("stream_id" = Option<String>, Query, description = "The stream; absent: all of the receiver's")),
    responses(
        (status = 200, description = "The stream configuration, or a list of them", body = Object),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 403, description = "Lacks ssf.read", body = ErrorResponse),
        (status = 404, description = "No such stream for this receiver", body = ErrorResponse),
    )
)]
pub async fn read_streams(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> Result<Response, ApiError> {
    let (settings, transmitter) = enabled(&state).await?;
    let receiver = receiver(&principal, &headers, Need::Read)?;
    match query.stream_id.filter(|id| !id.is_empty()) {
        Some(stream_id) => {
            let stream = owned_stream(&state, &receiver, &stream_id).await?;
            Ok(json_response(
                StatusCode::OK,
                Value::Object(configuration(&transmitter, &settings, &stream)),
            ))
        }
        None => {
            let streams = state
                .ssf
                .store
                .list_streams(receiver.org_id, Some(receiver.receiver_id))
                .await
                .map_err(|e| internal_error("listing streams", e))?;
            Ok(json_response(
                StatusCode::OK,
                Value::Array(
                    streams
                        .iter()
                        .map(|stream| Value::Object(configuration(&transmitter, &settings, stream)))
                        .collect(),
                ),
            ))
        }
    }
}

/// Update (`PATCH`) or replace (`PUT`) a stream's receiver-supplied
/// properties.
async fn change_stream(
    state: &HekatekeyState,
    principal: &Principal,
    headers: &HeaderMap,
    body: &Bytes,
    replace: bool,
) -> Result<Response, ApiError> {
    let (settings, transmitter) = enabled(state).await?;
    let receiver = receiver(principal, headers, Need::Manage)?;
    let body = parse_object(body).map_err(bad_request)?;
    let stream_id = stream_id_of(&body).map_err(bad_request)?;
    let stream = owned_stream(state, &receiver, &stream_id).await?;
    check_transmitter_supplied(&body, &configuration(&transmitter, &settings, &stream))
        .map_err(bad_request)?;
    let properties = if replace {
        parse_replace(&body)
    } else {
        apply_update(&current_properties(&stream), &body)
    }
    .map_err(bad_request)?;
    let mut stored = stored_properties(state, &stream.stream_id, &properties)?;
    // An update that leaves `delivery` alone keeps the sealed push header.
    if !replace && !body.contains_key("delivery") {
        stored.push_authorization = stream.push_authorization.clone();
    }
    let updated = state
        .ssf
        .store
        .update_stream(&stream.stream_id, stored)
        .await
        .map_err(|e| store_error("updating a stream", e))?;
    Ok(json_response(
        StatusCode::OK,
        Value::Object(configuration(&transmitter, &settings, &updated)),
    ))
}

/// Update a stream (SSF 1.0 §8.1.1.3): the receiver-supplied properties
/// present replace their values; the others are kept.
#[utoipa::path(
    patch,
    path = "/ssf/streams",
    tag = "shared-signals",
    security(("bearer" = ["ssf.manage"])),
    request_body(content = Object, content_type = "application/json",
        description = "stream_id and the properties to change"),
    responses(
        (status = 200, description = "The whole updated configuration", body = Object),
        (status = 400, description = "Unparseable, no stream_id, or a transmitter-supplied property that does not match", body = ErrorResponse),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 403, description = "Lacks ssf.manage", body = ErrorResponse),
        (status = 404, description = "No such stream for this receiver", body = ErrorResponse),
    )
)]
pub async fn update_stream(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    change_stream(&state, &principal, &headers, &body, false).await
}

/// Replace a stream (SSF 1.0 §8.1.1.4): receiver-supplied properties
/// absent from the body are deleted.
#[utoipa::path(
    put,
    path = "/ssf/streams",
    tag = "shared-signals",
    security(("bearer" = ["ssf.manage"])),
    request_body(content = Object, content_type = "application/json",
        description = "stream_id and every receiver-supplied property"),
    responses(
        (status = 200, description = "The replaced configuration", body = Object),
        (status = 400, description = "Unparseable, no stream_id, or a transmitter-supplied property that does not match", body = ErrorResponse),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 403, description = "Lacks ssf.manage", body = ErrorResponse),
        (status = 404, description = "No such stream for this receiver", body = ErrorResponse),
    )
)]
pub async fn replace_stream(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    change_stream(&state, &principal, &headers, &body, true).await
}

/// Delete a stream (SSF 1.0 §8.1.1.5), its subjects and its queue.
#[utoipa::path(
    delete,
    path = "/ssf/streams",
    tag = "shared-signals",
    security(("bearer" = ["ssf.manage"])),
    params(("stream_id" = String, Query, description = "The stream")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 400, description = "No stream_id", body = ErrorResponse),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 403, description = "Lacks ssf.manage", body = ErrorResponse),
        (status = 404, description = "No such stream for this receiver", body = ErrorResponse),
    )
)]
pub async fn delete_stream(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> Result<StatusCode, ApiError> {
    enabled(&state).await?;
    let receiver = receiver(&principal, &headers, Need::Manage)?;
    let stream_id = query
        .stream_id
        .filter(|id| !id.is_empty())
        .ok_or_else(|| bad_request(StreamRequestError::MissingStreamId))?;
    let stream = owned_stream(&state, &receiver, &stream_id).await?;
    state
        .ssf
        .store
        .delete_stream(&stream.stream_id)
        .await
        .map_err(|e| internal_error("deleting a stream", e))?;
    tracing::info!(stream_id = %stream.stream_id, "ssf stream deleted");
    Ok(StatusCode::NO_CONTENT)
}

// ── status ───────────────────────────────────────────────────────────────

fn status_body(stream: &Stream) -> Value {
    let mut body = json!({
        "stream_id": stream.stream_id,
        "status": stream.status.as_str(),
    });
    if let Some(reason) = &stream.status_reason {
        body["reason"] = Value::from(reason.clone());
    }
    body
}

/// A stream's status (SSF 1.0 §8.1.2.1).
#[utoipa::path(
    get,
    path = "/ssf/status",
    tag = "shared-signals",
    security(("bearer" = ["ssf.read"])),
    params(("stream_id" = String, Query, description = "The stream")),
    responses(
        (status = 200, description = "{stream_id, status, reason}", body = Object),
        (status = 400, description = "No stream_id", body = ErrorResponse),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 403, description = "Lacks ssf.read", body = ErrorResponse),
        (status = 404, description = "No such stream for this receiver", body = ErrorResponse),
    )
)]
pub async fn read_status(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> Result<Response, ApiError> {
    enabled(&state).await?;
    let receiver = receiver(&principal, &headers, Need::Read)?;
    let stream_id = query
        .stream_id
        .filter(|id| !id.is_empty())
        .ok_or_else(|| bad_request(StreamRequestError::MissingStreamId))?;
    let stream = owned_stream(&state, &receiver, &stream_id).await?;
    Ok(json_response(StatusCode::OK, status_body(&stream)))
}

/// Change a stream's status at the receiver's request (SSF 1.0 §8.1.2.2):
/// `paused` holds events, `disabled` drops them, `enabled` resumes. While
/// an administrator has the stream paused or disabled, 403.
#[utoipa::path(
    post,
    path = "/ssf/status",
    tag = "shared-signals",
    security(("bearer" = ["ssf.manage"])),
    request_body(content = Object, content_type = "application/json",
        description = "{stream_id, status, reason}"),
    responses(
        (status = 200, description = "The new status", body = Object),
        (status = 400, description = "Unparseable, no stream_id or an unknown status", body = ErrorResponse),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 403, description = "Lacks ssf.manage, or an administrator stopped the stream", body = ErrorResponse),
        (status = 404, description = "No such stream for this receiver", body = ErrorResponse),
    )
)]
pub async fn update_status(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    enabled(&state).await?;
    let receiver = receiver(&principal, &headers, Need::Manage)?;
    let body = parse_object(&body).map_err(bad_request)?;
    let (stream_id, status, reason) = parse_status_update(&body).map_err(bad_request)?;
    let stream = owned_stream(&state, &receiver, &stream_id).await?;
    let updated = state
        .ssf
        .store
        .set_status(
            &stream.stream_id,
            status,
            reason,
            StatusActor::Receiver,
            None,
        )
        .await
        .map_err(|e| store_error("changing a stream's status", e))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::FORBIDDEN,
                "an administrator stopped this stream; only an administrator can resume it",
            )
        })?;
    state.ssf.wake();
    Ok(json_response(StatusCode::OK, status_body(&updated)))
}

// ── subjects ─────────────────────────────────────────────────────────────

/// Add a subject (SSF 1.0 §8.1.3.2): events about it are sent (also after
/// an earlier removal).
#[utoipa::path(
    post,
    path = "/ssf/subjects/add",
    tag = "shared-signals",
    security(("bearer" = ["ssf.manage"])),
    request_body(content = Object, content_type = "application/json",
        description = "{stream_id, subject, verified}"),
    responses(
        (status = 200, description = "Added"),
        (status = 400, description = "Unparseable, or not a valid subject identifier", body = ErrorResponse),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 403, description = "Lacks ssf.manage", body = ErrorResponse),
        (status = 404, description = "No such stream for this receiver", body = ErrorResponse),
        (status = 409, description = "The stream names as many subjects as allowed", body = ErrorResponse),
    )
)]
pub async fn add_subject(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    change_subject(&state, &principal, &headers, &body, true).await?;
    Ok(StatusCode::OK)
}

/// Remove a subject (SSF 1.0 §8.1.3.3): events about it are no longer
/// sent. The stream's own subject cannot be removed.
#[utoipa::path(
    post,
    path = "/ssf/subjects/remove",
    tag = "shared-signals",
    security(("bearer" = ["ssf.manage"])),
    request_body(content = Object, content_type = "application/json",
        description = "{stream_id, subject}"),
    responses(
        (status = 204, description = "Removed"),
        (status = 400, description = "Unparseable, not a valid subject identifier, or the stream itself", body = ErrorResponse),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 403, description = "Lacks ssf.manage", body = ErrorResponse),
        (status = 404, description = "No such stream for this receiver", body = ErrorResponse),
        (status = 409, description = "The stream names as many subjects as allowed", body = ErrorResponse),
    )
)]
pub async fn remove_subject(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    change_subject(&state, &principal, &headers, &body, false).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn change_subject(
    state: &HekatekeyState,
    principal: &Principal,
    headers: &HeaderMap,
    body: &Bytes,
    included: bool,
) -> Result<(), ApiError> {
    let (settings, _) = enabled(state).await?;
    let receiver = receiver(principal, headers, Need::Manage)?;
    let body = parse_object(body).map_err(bad_request)?;
    let (stream_id, subject, _verified) = parse_subject_request(&body).map_err(bad_request)?;
    let stream = owned_stream(state, &receiver, &stream_id).await?;
    if !included && subject.as_value() == stream_subject(&stream.stream_id) {
        return Err(bad_request(
            "the stream's own subject (verification events) cannot be removed",
        ));
    }
    let stored = state
        .ssf
        .store
        .set_subject(
            &stream.stream_id,
            &subject,
            included,
            settings.ssf.max_subjects_per_stream,
        )
        .await
        .map_err(|e| store_error("changing a stream's subjects", e))?;
    if !stored {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "this stream already names as many subjects as allowed",
        ));
    }
    Ok(())
}

// ── verification ─────────────────────────────────────────────────────────

/// Request a verification event (SSF 1.0 §8.1.4.2); its `state` is echoed.
/// Faster than `min_verification_interval`: 429 with `Retry-After`.
#[utoipa::path(
    post,
    path = "/ssf/verify",
    tag = "shared-signals",
    security(("bearer" = ["ssf.manage"])),
    request_body(content = Object, content_type = "application/json",
        description = "{stream_id, state}"),
    responses(
        (status = 204, description = "A verification event is on its way"),
        (status = 400, description = "Unparseable or no stream_id", body = ErrorResponse),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 404, description = "No such stream for this receiver", body = ErrorResponse),
        (status = 429, description = "Sooner than min_verification_interval", body = ErrorResponse),
    )
)]
pub async fn verify(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let (settings, transmitter) = enabled(&state).await?;
    let receiver = receiver(&principal, &headers, Need::Manage)?;
    let body = parse_object(&body).map_err(bad_request)?;
    let (stream_id, request_state) = parse_verification(&body).map_err(bad_request)?;
    let stream = owned_stream(&state, &receiver, &stream_id).await?;
    // A disabled stream neither sends nor holds anything, verification
    // included; the request itself still succeeds.
    let delivery = stream
        .status
        .accepts_events()
        .then(|| verification_delivery(&transmitter, &stream, request_state.as_deref()));
    let interval = settings.ssf.min_verification_interval;
    let recorded = state
        .ssf
        .store
        .record_verification(&stream.stream_id, Utc::now(), interval, delivery)
        .await
        .map_err(|e| internal_error("requesting verification", e))?;
    if !recorded {
        let mut response = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "verification was requested less than min_verification_interval ago",
        )
        .into_response();
        if let Ok(value) = HeaderValue::from_str(&interval.num_seconds().max(1).to_string()) {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return Ok(response);
    }
    state.ssf.wake();
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ── poll ─────────────────────────────────────────────────────────────────

/// Poll a stream's SETs (RFC 8936): acknowledge (`ack`), report refused
/// SETs (`setErrs`), and receive up to `maxEvents` more. With
/// `returnImmediately: false` an empty poll waits up to
/// `ssf.poll.maxWaitSeconds` for a SET.
#[utoipa::path(
    post,
    path = "/ssf/poll/{stream_id}",
    tag = "shared-signals",
    security(("bearer" = ["ssf.read"])),
    params(("stream_id" = String, Path, description = "The stream")),
    request_body(content = Object, content_type = "application/json",
        description = "{maxEvents, returnImmediately, ack, setErrs}"),
    responses(
        (status = 200, description = "{sets: {jti: SET}, moreAvailable}", body = Object),
        (status = 400, description = "Unparseable", body = Object),
        (status = 401, description = "No or bad credential", body = ErrorResponse),
        (status = 404, description = "No such poll stream for this receiver", body = ErrorResponse),
    )
)]
pub async fn poll(
    State(state): State<HekatekeyState>,
    principal: Principal,
    headers: HeaderMap,
    Path(stream_id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let (settings, _) = enabled(&state).await?;
    let receiver = receiver(&principal, &headers, Need::Read)?;
    let stream = owned_stream(&state, &receiver, &stream_id).await?;
    if stream.delivery_method != DeliveryMethod::Poll {
        return Err(not_found("poll stream"));
    }
    let request = match PollRequest::parse(&body) {
        Ok(request) => request,
        Err(e) => {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                json!({ "err": "invalid_request", "description": e.to_string() }),
            ))
        }
    };
    let max = request.effective_max(settings.ssf.poll_max_events);
    let errors: Vec<(String, String)> = request
        .set_errs
        .iter()
        .map(|(jti, error)| {
            let text = match &error.description {
                Some(description) => format!("receiver: {}: {description}", error.err),
                None => format!("receiver: {}", error.err),
            };
            (jti.clone(), text)
        })
        .collect();
    if !errors.is_empty() {
        tracing::warn!(stream_id = %stream.stream_id, refused = errors.len(),
            "receiver refused SETs");
    }
    let deadline = tokio::time::Instant::now() + settings.ssf.poll_max_wait;
    let mut ack = request.ack.clone();
    let mut errors = errors;
    // Sign what the worker has not signed yet, so a fresh event is returned
    // by this poll rather than the next. From here on the worker signs.
    if let Err(e) = super::worker::sign_pending(&state).await {
        tracing::warn!(error = %e, "signing queued SETs for a poll");
    }
    loop {
        // Listening before the queue is read: a SET signed in between is
        // not missed.
        let signed = state.ssf.signed.notified();
        tokio::pin!(signed);
        signed.as_mut().enable();
        let (deliveries, more) = state
            .ssf
            .store
            .poll(&stream.stream_id, &ack, &errors, max)
            .await
            .map_err(|e| internal_error("polling", e))?;
        ack.clear();
        errors.clear();
        let wait = deliveries.is_empty()
            && max > 0
            && !request.return_immediately
            && tokio::time::Instant::now() < deadline;
        if !wait {
            let sets: Vec<(String, String)> = deliveries
                .into_iter()
                .filter_map(|delivery| Some((delivery.jti, delivery.set_jwt?)))
                .collect();
            return Ok(json_response(StatusCode::OK, poll_response(&sets, more)));
        }
        // Another instance's SETs wake nobody here: look at every tick.
        let next_look = (tokio::time::Instant::now() + super::worker::TICK).min(deadline);
        tokio::select! {
            () = signed => {}
            () = tokio::time::sleep_until(next_look) => {}
        }
    }
}

// ── administrators ───────────────────────────────────────────────────────

/// A stream as an organization's administrators see it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdminStreamView {
    pub stream_id: String,
    /// The client that created it.
    pub receiver_id: Uuid,
    pub audience: String,
    /// `push` or `poll`.
    pub delivery_method: String,
    pub endpoint_url: Option<String>,
    pub events_delivered: Vec<String>,
    pub description: Option<String>,
    pub status: String,
    pub status_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_verification_at: Option<DateTime<Utc>>,
}

fn admin_view(stream: &Stream) -> AdminStreamView {
    AdminStreamView {
        stream_id: stream.stream_id.clone(),
        receiver_id: stream.receiver_id,
        audience: stream.audience.clone(),
        delivery_method: stream.delivery_method.as_str().to_string(),
        endpoint_url: stream.endpoint_url.clone(),
        events_delivered: stream.events_delivered.clone(),
        description: stream.description.clone(),
        status: stream.status.as_str().to_string(),
        status_reason: stream.status_reason.clone(),
        created_at: stream.created_at,
        last_verification_at: stream.last_verification_at,
    }
}

async fn require_org_admin(
    state: &HekatekeyState,
    user: &CurrentUser,
    org_id: Uuid,
) -> Result<(), ApiError> {
    let operator =
        crate::auth::federated::is_operator(state, user.user_id, user.session_id).await?;
    authorize_admin_read(effective_admin_role(
        operator,
        user.org_id,
        user.role,
        org_id,
    ))
    .map_err(|denied| {
        let e: hekatekey_core::Error = denied.into();
        match e.status_code() {
            404 => not_found("organization"),
            _ => ApiError::new(StatusCode::FORBIDDEN, e.to_string()),
        }
    })?;
    Ok(())
}

/// The organization's Shared Signals streams. Owners and admins, and
/// platform operators.
#[utoipa::path(
    get,
    path = "/admin/organizations/{org_id}/ssf/streams",
    tag = "shared-signals",
    params(("org_id" = Uuid, Path, description = "The organization")),
    responses(
        (status = 200, description = "Streams, oldest first", body = [AdminStreamView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization, or the transmitter is off", body = ErrorResponse),
    )
)]
pub async fn admin_list_streams(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Vec<AdminStreamView>>, ApiError> {
    enabled(&state).await?;
    require_org_admin(&state, &user, org_id).await?;
    let streams = state
        .ssf
        .store
        .list_streams(org_id, None)
        .await
        .map_err(|e| internal_error("listing streams", e))?;
    Ok(Json(streams.iter().map(admin_view).collect()))
}

#[derive(Deserialize, ToSchema)]
pub struct AdminStatusRequest {
    /// `enabled`, `paused` or `disabled`.
    pub status: String,
    pub reason: Option<String>,
}

/// Change a stream's status on the transmitter's side (SSF 1.0 §8.1.5):
/// the receiver is told with a stream-updated event, sent even when the
/// new status stops the stream. A stream stopped here is resumed only here.
#[utoipa::path(
    post,
    path = "/admin/organizations/{org_id}/ssf/streams/{stream_id}/status",
    tag = "shared-signals",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("stream_id" = String, Path, description = "The stream"),
    ),
    request_body = AdminStatusRequest,
    responses(
        (status = 200, description = "The stream", body = AdminStreamView),
        (status = 400, description = "Unknown status", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization or stream", body = ErrorResponse),
    )
)]
pub async fn admin_set_stream_status(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((org_id, stream_id)): Path<(Uuid, String)>,
    Json(request): Json<AdminStatusRequest>,
) -> Result<Json<AdminStreamView>, ApiError> {
    let (_, transmitter) = enabled(&state).await?;
    require_org_admin(&state, &user, org_id).await?;
    let status = StreamStatus::parse(&request.status)
        .ok_or_else(|| bad_request("status must be enabled, paused or disabled"))?;
    let stream = state
        .ssf
        .store
        .get_stream(&stream_id)
        .await
        .map_err(|e| internal_error("loading a stream", e))?
        .filter(|stream| stream.org_id == org_id)
        .ok_or_else(|| not_found("stream"))?;
    let reason = request
        .reason
        .map(|reason| reason.chars().take(512).collect::<String>());
    let announce = (stream.status != status)
        .then(|| stream_updated_delivery(&transmitter, &stream, status, reason.as_deref()));
    let updated = state
        .ssf
        .store
        .set_status(
            &stream.stream_id,
            status,
            reason,
            StatusActor::Administrator,
            announce,
        )
        .await
        .map_err(|e| store_error("changing a stream's status", e))?
        .ok_or_else(|| not_found("stream"))?;
    tracing::warn!(stream_id = %updated.stream_id, %org_id, actor = %user.user_id,
        status = status.as_str(), "ssf stream status changed by an administrator");
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::SharedSignalsStreamUpdated,
        Some(org_id),
        None,
        serde_json::json!({ "streamId": updated.stream_id, "status": status.as_str() }),
    )
    .await;
    state.ssf.wake();
    Ok(Json(admin_view(&updated)))
}

/// A SET signing key as operators see it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SetKeyView {
    pub kid: String,
    /// `active`, `retiring` or `retired`.
    pub state: String,
    pub created_at: DateTime<Utc>,
    pub retire_after: Option<DateTime<Utc>>,
}

async fn require_operator(state: &HekatekeyState, user: &CurrentUser) -> Result<(), ApiError> {
    let operator =
        crate::auth::federated::is_operator(state, user.user_id, user.session_id).await?;
    if operator {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only platform operators manage SET signing keys",
        ))
    }
}

fn key_view(key: hekatekey_identity::ssf::keys::SetSigningKey) -> SetKeyView {
    SetKeyView {
        kid: key.kid,
        state: key.state.as_str().to_string(),
        created_at: key.created_at,
        retire_after: key.retire_after,
    }
}

/// The SET signing keys. Platform operators only.
#[utoipa::path(
    get,
    path = "/admin/ssf/signing-keys",
    tag = "shared-signals",
    responses(
        (status = 200, description = "Every key, newest first", body = [SetKeyView]),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
    )
)]
pub async fn list_set_keys(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<SetKeyView>>, ApiError> {
    require_operator(&state, &user).await?;
    let keys = state
        .ssf
        .store
        .list_set_keys()
        .await
        .map_err(|e| internal_error("listing SET keys", e))?;
    Ok(Json(keys.into_iter().map(key_view).collect()))
}

/// Rotate the SET signing key: a new key signs from now on; the old one
/// stays published for seven days. Platform operators only.
#[utoipa::path(
    post,
    path = "/admin/ssf/signing-keys/rotate",
    tag = "shared-signals",
    responses(
        (status = 200, description = "The new active key", body = SetKeyView),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
        (status = 503, description = "Sealed", body = ErrorResponse),
    )
)]
pub async fn rotate_set_key(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
) -> Result<Json<SetKeyView>, ApiError> {
    require_operator(&state, &user).await?;
    if state.is_sealed() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this server is sealed; unseal it before rotating keys",
        ));
    }
    let key = state
        .ssf
        .rotate_signing_key(&state)
        .await
        .map_err(|e| internal_error("rotating the SET key", e))?;
    tracing::warn!(kid = %key.kid, actor = %user.user_id, "SET signing key rotated");
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::SigningKeysRotated,
        None,
        None,
        serde_json::json!({ "use": "shared_signals", "kids": [key.kid] }),
    )
    .await;
    Ok(Json(key_view(key)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    #[test]
    fn a_stream_is_for_the_client_of_the_access_token_under_either_scheme() {
        let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let token = format!(
            "{}.{}.c2ln",
            part(json!({ "alg": "ML-DSA-65", "typ": "at+jwt" })),
            part(json!({ "client_id": "wsc_receiver" })),
        );
        let fallback = Uuid::from_u128(7);
        let named = |authorization: String| {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, authorization.parse().unwrap());
            client_id_of(&headers, fallback)
        };
        for scheme in ["Bearer", "bearer", "DPoP", "dpop"] {
            assert_eq!(named(format!("{scheme} {token}")), "wsc_receiver");
        }
        assert_eq!(named("Bearer an-api-key".into()), fallback.to_string());
        assert_eq!(named(format!("Basic {token}")), fallback.to_string());
    }
}
