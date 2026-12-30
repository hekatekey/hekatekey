//! OpenID Connect Client-Initiated Backchannel Authentication (CIBA Core
//! 1.0): a client asks for a user's approval through the back channel; the
//! user decides on a page of this server (or in a first-party app through
//! the inbox API); the client polls, is pinged, or is pushed the tokens.
//!
//! This is the human-in-the-loop primitive for agents: an agent asks its
//! sponsor (or a member it may act for) to approve something specific —
//! `authorization_details` (RFC 9396) such as "pay R$500 to supplier Y" —
//! and gets a narrowly scoped, DPoP-bound token naming it in `act`. See
//! `docs/human-approval.md`.
//!
//! # `POST /oauth/bc-authorize` ([`backchannel_authentication`])
//!
//! - The client authenticates exactly as at the token endpoint (§7.1; a
//!   client assertion may also name this endpoint as its audience). It must
//!   have registered the CIBA grant with a `backchannel_token_delivery_mode`
//!   (or `push`). On a realm, a blank mode uses
//!   `cibaBackchannelTokenDeliveryMode` (`poll` or `ping`; an unset
//!   attribute is `poll`). An agent's client may use `poll` without
//!   registering anything, for users its `mayActFor` covers.
//! - A client that registered `backchannel_authentication_request_signing_alg`
//!   must send its parameters in a signed `request` object (§7.1.1): signed
//!   by one of its keys with that (asymmetric) algorithm, `aud` this
//!   issuer, `iss` the client, `exp`, `iat`, `nbf` and a fresh `jti`, and no
//!   authentication parameter outside it. Any client may send one.
//! - `scope` must include `openid`; exactly one of `login_hint` (the user's
//!   email or id), `id_token_hint` (an ID token this server issued to the
//!   client — expired ones are accepted, §14) and `login_hint_token` (not
//!   supported: `unknown_user_id`); the user must be an active member of
//!   the client's organization (`unknown_user_id` otherwise). On a realm,
//!   `cibaAuthRequestedUserHint` selects that one hint; an unset attribute
//!   still accepts any one of the three.
//!   `binding_message` (at most 100 plain characters),
//!   `requested_expiry` (number or string; capped by `ciba.maxExpirySeconds`,
//!   and on a realm also by `cibaExpiresIn` when that is 1 to 3600 seconds;
//!   a shorter request is kept),
//!   `acr_values`, `resource`, `authorization_details` and `claims` are
//!   honored; a present `user_code` is `invalid_request`
//!   (`User code not supported`). User codes are not issued or checked.
//! - Answers `auth_req_id` (256 bits), `expires_in` and, for poll and ping,
//!   `interval` (the realm's `cibaInterval` when it is 1 to 60 seconds,
//!   otherwise the deployment's). Errors are JSON (§13): 400, 401
//!   `invalid_client`, 403 `access_denied` (an agent that may not act for
//!   the user).
//!
//! # The user's side
//!
//! Each request has an approval id, distinct from `auth_req_id`. The user
//! learns of it from the notifiers ([`Notifiers`]: an email with a link to
//! `/approve/{id}` by default, plus any the host plugs in with
//! `HekatekeyState::with_approval_notifier`) and from the inbox
//! (`GET /auth/approvals`). The approval page requires being signed in as
//! the user the request names — signing in through the hosted pages when
//! not, with a second factor when `acr_values` asks for one — and shows
//! the client (and agent), the binding message, the scopes and the
//! authorization details, with `button#approve` and `button#deny`. The
//! inbox decides with `POST /auth/approvals/{id}`, from the user's own
//! session (never a token issued to an application — an agent cannot
//! approve its own request).
//!
//! Approving starts a session for the grant (announced as CAEP
//! `session-established`), records `authorization_granted` in the audit
//! log with the client, agent and details, and then:
//!
//! - **poll**: the next token request gets the tokens;
//! - **ping**: the client's notification endpoint gets `POST {"auth_req_id"}`
//!   with `Authorization: Bearer <client_notification_token>` (§10.2), and
//!   then polls;
//! - **push**: the tokens themselves are posted there (§10.3), the ID token
//!   carrying `at_hash`, `urn:openid:params:jwt:claim:auth_req_id` and, with
//!   a refresh token, `urn:openid:params:jwt:claim:rt_hash`.
//!
//! Declining: poll clients get `access_denied`; ping clients are pinged;
//! push clients are posted `{"error": "access_denied", "auth_req_id"}`
//! (§12).
//!
//! Callbacks go only to the `https` endpoint the client registered,
//! never following redirects, never to a special-use address, accepting 200
//! and 204 alike and ignoring the body ([`SafeNotificationSender`]).

use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{Duration, Utc};
use hekatekey_identity::agent::Agent;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::backchannel::{
    approval_email, generate_auth_req_id, hash_auth_req_id, is_valid_binding_message,
    is_valid_client_notification_token, parse_requested_expiry, single_hint, ApprovalNotice,
    ApprovalNotifier, BackchannelParameters, BackchannelPoll, BackchannelRequest,
    BackchannelStatus, DeliveryMode, NewBackchannelRequest, UserHint, GRANT_CIBA,
};
use hekatekey_identity::client_assertion::single_jwt;
use hekatekey_identity::device::{ApprovedGrant, PollDecision};
use hekatekey_identity::jose::{
    audiences, check_times, numeric_claim, string_claim, JwsAlgorithm, TimeRules, VerificationKeys,
};
use hekatekey_identity::oauth_client::OAuthClient;
use hekatekey_identity::oidc::{
    acr_for, acr_level, verify_id_token_hint, ClaimsRequest, ACR_TWO_FACTOR,
};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_resource::dpop::VerifiedProof;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use utoipa::ToSchema;
use uuid::Uuid;

use super::authorize::{
    self, AuthorizationRequest, Flow, Prompt, RequestedOrganization, ResponseMode,
};
use super::device::{invalid_details, polling_error, requested_resources, requested_scopes};
use super::interaction::{self, BrowserSession};
use super::params::Params;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::routes::SignedIn;
use crate::auth::token_routes::{
    live_agent, member_in_good_standing, token_config, within_live_agent, within_role, OAuthError,
    TokenRequest,
};
use crate::auth::{CurrentUser, HekatekeyState};
use crate::clients::authenticator::{
    self, AuthEndpoint, AuthenticatedClient, PresentedCredentials,
};
use crate::mtls::PresentedCertificate;
use crate::outbound::{Outbound, OutboundError};
use crate::ui::i18n::{self, Locale};
use crate::ui::render::{self, render_page};
use crate::ui::templates::Page;
use crate::{ApiError, ErrorResponse};

/// Parameters of an authentication request that, with a signed request
/// object, may only appear inside it (§7.1.1).
const AUTHENTICATION_PARAMETERS: [&str; 13] = [
    "scope",
    "client_notification_token",
    "acr_values",
    "login_hint_token",
    "id_token_hint",
    "login_hint",
    "binding_message",
    "user_code",
    "requested_expiry",
    "authorization_details",
    "resource",
    "claims",
    "request_context",
];

/// Longest a signed authentication request may be valid, and oldest its
/// `nbf` may be, in seconds.
const MAX_REQUEST_OBJECT_LIFETIME: i64 = 3600;

/// Claims of a signed authentication request that describe the JWT itself.
const REQUEST_JWT_CLAIMS: [&str; 6] = ["iss", "aud", "exp", "iat", "nbf", "jti"];

// ── notifiers ────────────────────────────────────────────────────────────

/// Why a CIBA client notification could not be sent before receiving an HTTP
/// status code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotificationSendError {
    /// Invalid URL, non-HTTPS scheme, or disallowed destination address.
    Permanent(String),
    /// Network, connection, TLS, or timeout error that may succeed on retry.
    Transient(String),
}

impl std::fmt::Display for NotificationSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotificationSendError::Permanent(msg) | NotificationSendError::Transient(msg) => {
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for NotificationSendError {}

/// Delivers ping and push callbacks to clients (CIBA §10.2, §10.3).
#[async_trait]
pub trait ClientNotificationSender: Send + Sync {
    /// POST `body` as JSON to `endpoint` with `Authorization: Bearer
    /// <bearer>`. `Ok(status)` when the client answered at all.
    async fn send(
        &self,
        endpoint: &str,
        bearer: &str,
        body: &Value,
        timeout: StdDuration,
    ) -> Result<u16, NotificationSendError>;
}

/// The production sender: through [`Outbound`] (`https` only, the
/// certificate checked, no redirects (§10.2), no special-use destination
/// the operator did not allow), bounded in time.
pub struct SafeNotificationSender {
    outbound: Arc<Outbound>,
}

impl SafeNotificationSender {
    pub fn new(outbound: Arc<Outbound>) -> Self {
        SafeNotificationSender { outbound }
    }
}

#[async_trait]
impl ClientNotificationSender for SafeNotificationSender {
    async fn send(
        &self,
        endpoint: &str,
        bearer: &str,
        body: &Value,
        timeout: StdDuration,
    ) -> Result<u16, NotificationSendError> {
        let exchange = self
            .outbound
            .send(reqwest::Method::POST, endpoint, |request| {
                request
                    .header(header::CONTENT_TYPE, "application/json")
                    .bearer_auth(bearer)
                    .body(body.to_string())
            });
        match tokio::time::timeout(timeout, exchange).await {
            Err(_) => Err(NotificationSendError::Transient("timed out".into())),
            Ok(Err(e @ (OutboundError::NotHttps | OutboundError::ForbiddenAddress))) => {
                Err(NotificationSendError::Permanent(e.to_string()))
            }
            Ok(Err(e)) => Err(NotificationSendError::Transient(e.to_string())),
            // §10.2: 200 and 204 alike; the body is ignored.
            Ok(Ok(response)) => Ok(response.status().as_u16()),
        }
    }
}

/// How users are told about requests, and how clients are called back.
/// Hosts replace the defaults through `HekatekeyState`.
#[derive(Default)]
pub struct Notifiers {
    approval: RwLock<Vec<Arc<dyn ApprovalNotifier>>>,
    client: RwLock<Option<Arc<dyn ClientNotificationSender>>>,
    /// Wakes the background ping/push delivery worker immediately after a
    /// decision is stored.
    pub(super) wake: tokio::sync::Notify,
}

impl Notifiers {
    pub(crate) fn add_approval_notifier(&self, notifier: Arc<dyn ApprovalNotifier>) {
        self.approval.write().expect("notifier lock").push(notifier);
    }

    pub(crate) fn set_client_sender(&self, sender: Arc<dyn ClientNotificationSender>) {
        *self.client.write().expect("notifier lock") = Some(sender);
    }

    fn approval_notifiers(&self) -> Vec<Arc<dyn ApprovalNotifier>> {
        self.approval.read().expect("notifier lock").clone()
    }

    /// The host's sender, else the default one over `outbound`.
    fn client_sender(&self, outbound: &Arc<Outbound>) -> Arc<dyn ClientNotificationSender> {
        match self.client.read().expect("notifier lock").clone() {
            Some(sender) => sender,
            None => Arc::new(SafeNotificationSender::new(outbound.clone())),
        }
    }
}

// ── sealing what the callbacks need ──────────────────────────────────────

/// What a ping or push callback needs, sealed at rest: the client's
/// bearer token and the `auth_req_id` (only its hash is stored in clear).
#[derive(Serialize, Deserialize)]
struct CallbackSecrets {
    token: String,
    auth_req_id: String,
}

fn seal_label(approval_id: Uuid) -> String {
    format!("ciba-callback:{approval_id}")
}

fn seal_callback(
    state: &HekatekeyState,
    approval_id: Uuid,
    secrets: &CallbackSecrets,
) -> Result<Value, OAuthError> {
    let plain = serde_json::to_vec(secrets).map_err(|e| OAuthError::server("sealing", e))?;
    let sealed = state
        .tokens
        .seal_secret(&seal_label(approval_id), &plain)
        .map_err(|e| OAuthError::server("sealing the notification token", e))?;
    Ok(json!({
        "kekId": sealed.kek_id,
        "wrappedDek": STANDARD.encode(&sealed.wrapped_dek),
        "dekNonce": STANDARD.encode(&sealed.dek_nonce),
        "ciphertext": STANDARD.encode(&sealed.ciphertext),
        "nonce": STANDARD.encode(&sealed.nonce),
    }))
}

fn open_callback(state: &HekatekeyState, request: &BackchannelRequest) -> Option<CallbackSecrets> {
    let value = request.notification_token_sealed.as_ref()?;
    let bytes = |name: &str| STANDARD.decode(value.get(name)?.as_str()?).ok();
    let sealed = SealedPrivateKey {
        kek_id: value.get("kekId")?.as_str()?.to_string(),
        wrapped_dek: bytes("wrappedDek")?,
        dek_nonce: bytes("dekNonce")?,
        ciphertext: bytes("ciphertext")?,
        nonce: bytes("nonce")?,
    };
    let plain = state
        .tokens
        .open_secret(&seal_label(request.approval_id), &sealed)
        .ok()?;
    serde_json::from_slice(&plain).ok()
}

mod auth;
#[allow(unused_imports)]
pub use auth::*;
mod delivery;
#[allow(unused_imports)]
pub use delivery::*;
mod approval;
#[allow(unused_imports)]
pub use approval::*;
#[cfg(test)]
mod tests;
