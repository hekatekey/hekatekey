//! The current organization's security audit trail, for its owners and
//! admins.
//!
//! Scoped to events recorded IN this organization (see
//! `hekatekey_identity::audit` on tenancy): a sign-in to it, an MFA change
//! made while acting in it, a lockout during a sign-in to it. Events with no
//! organization — a failed sign-in for an email with no account, say — are
//! the deployment operator's, read from the database, and never appear
//! here; nor does anything a member did while acting in another
//! organization.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::{AuditCursor, AuditEvent, AuditEventType, AuditQuery, AuditStore};
use hekatekey_identity::rules;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{CurrentUser, HekatekeyState};
use crate::{internal_error, ApiError, ErrorResponse};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventsQuery {
    user_id: Option<Uuid>,
    event_type: Option<String>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    limit: Option<u32>,
    cursor: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventView {
    pub event_id: Uuid,
    /// e.g. `login_succeeded`, `login_failed`, `locked_out`, `mfa_enrolled`.
    #[schema(value_type = String)]
    pub event_type: AuditEventType,
    pub actor_user_id: Option<Uuid>,
    pub actor_client_id: Option<Uuid>,
    /// The account the event is about, when it is not (only) the actor's.
    pub target_user_id: Option<Uuid>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    #[schema(value_type = Object)]
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

impl From<AuditEvent> for AuditEventView {
    fn from(event: AuditEvent) -> Self {
        AuditEventView {
            event_id: event.event_id,
            event_type: event.event_type,
            actor_user_id: event.actor_user_id,
            actor_client_id: event.actor_client_id,
            target_user_id: event.target_user_id,
            ip: event.ip,
            user_agent: event.user_agent,
            metadata: event.metadata,
            created_at: event.created_at,
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventsPage {
    /// Newest first.
    pub events: Vec<AuditEventView>,
    /// Pass as `cursor` for the next page; absent on the last one.
    pub next_cursor: Option<String>,
}

fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, message.into())
}

/// The current organization's audit events, newest first.
#[utoipa::path(
    get,
    path = "/organizations/current/audit-events",
    tag = "organizations",
    params(
        ("userId" = Option<Uuid>, Query, description = "Only events this user did or that are about them"),
        ("eventType" = Option<String>, Query, description = "Only this kind, e.g. login_failed"),
        ("since" = Option<String>, Query, description = "RFC 3339, inclusive"),
        ("until" = Option<String>, Query, description = "RFC 3339, exclusive"),
        ("limit" = Option<u32>, Query, description = "Max rows to return (default 50, clamped to 1..=200)"),
        ("cursor" = Option<String>, Query, description = "A nextCursor from a previous call — omit for the first page"),
    ),
    responses(
        (status = 200, description = "A page of audit events", body = AuditEventsPage),
        (status = 400, description = "Unknown event type or malformed cursor", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin, or called with an API key", body = ErrorResponse),
    )
)]
pub async fn list_audit_events(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Query(q): Query<AuditEventsQuery>,
) -> Result<Json<AuditEventsPage>, ApiError> {
    if !rules::can_manage_org(user.role) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only owners and admins can read the audit log".to_string(),
        ));
    }
    let event_type = match q
        .event_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => Some(
            AuditEventType::parse(raw)
                .ok_or_else(|| bad_request(format!("unknown event type {raw:?}")))?,
        ),
    };
    let cursor = match q.cursor.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => Some(AuditCursor::decode(raw).ok_or_else(|| bad_request("malformed cursor"))?),
    };
    let page = state
        .hardening
        .audit
        .list(&AuditQuery {
            // Always the caller's organization — never a parameter.
            org_id: Some(user.org_id),
            user_id: q.user_id,
            event_type,
            since: q.since,
            until: q.until,
            limit: q.limit,
            cursor,
        })
        .await
        .map_err(|e| internal_error("listing audit events", e))?;
    Ok(Json(AuditEventsPage {
        events: page.events.into_iter().map(Into::into).collect(),
        next_cursor: page.next_cursor.map(|cursor| cursor.encode()),
    }))
}
