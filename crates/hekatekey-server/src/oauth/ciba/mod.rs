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
//!   (or `push`); an agent's client may use `poll` without registering
//!   anything, for users its `mayActFor` covers.
//! - A client that registered `backchannel_authentication_request_signing_alg`
//!   must send its parameters in a signed `request` object (§7.1.1): signed
//!   by one of its keys with that (asymmetric) algorithm, `aud` this
//!   issuer, `iss` the client, `exp`, `iat`, `nbf` and a fresh `jti`, and no
//!   authentication parameter outside it. Any client may send one.
//! - `scope` must include `openid`; exactly one of `login_hint` (the user's
//!   email or id), `id_token_hint` (an ID token this server issued to the
//!   client — expired ones are accepted, §14) and `login_hint_token` (not
//!   supported: `unknown_user_id`); the user must be an active member of
//!   the client's organization (`unknown_user_id` otherwise).
//!   `binding_message` (at most 100 plain characters),
//!   `requested_expiry` (number or string; capped by `ciba.maxExpirySeconds`),
//!   `acr_values`, `resource`, `authorization_details` and `claims` are
//!   honored; `user_code` is not supported and ignored.
//! - Answers `auth_req_id` (256 bits), `expires_in` and, for poll and ping,
//!   `interval`. Errors are JSON (§13): 400, 401 `invalid_client`, 403
//!   `access_denied` (an agent that may not act for the user).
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
    audiences, check_times, string_claim, JwsAlgorithm, TimeRules, VerificationKeys,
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
use crate::auth::token_routes::{member_in_good_standing, token_config, OAuthError, TokenRequest};
use crate::auth::{CurrentUser, HekatekeyState};
use crate::clients::authenticator::{
    self, AuthEndpoint, AuthenticatedClient, PresentedCredentials,
};
use crate::mtls::PresentedCertificate;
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

/// The production sender: `https` only, the certificate checked (against
/// the Web PKI and the `ciba.notification.trustedCertificates`), no
/// redirects (§10.2), no proxy, no special-use destination except the
/// hosts in `ciba.notification.allowedPrivateHosts` (the same guards as
/// the fetcher of client-supplied URLs and the Shared Signals push),
/// bounded in time.
pub struct SafeNotificationSender {
    client: reqwest::Client,
    allowed_private: Arc<std::collections::HashSet<String>>,
    allow_loopback: bool,
}

/// Resolves notification endpoint hosts, refusing special-use addresses
/// except for the allowed hosts.
#[derive(Clone)]
struct NotificationResolver {
    allowed_private: Arc<std::collections::HashSet<String>>,
    allow_loopback: bool,
}

#[derive(Debug)]
struct ForbiddenDestination;

impl std::fmt::Display for ForbiddenDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("forbidden destination")
    }
}

impl std::error::Error for ForbiddenDestination {}

fn forbidden(ip: std::net::IpAddr, allow_loopback: bool) -> bool {
    !(allow_loopback && ip.to_canonical().is_loopback())
        && hekatekey_identity::ssrf::is_special_use(ip)
}

impl reqwest::dns::Resolve for NotificationResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_ascii_lowercase();
        let allowed = self.allowed_private.contains(&host);
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err("no addresses".into());
            }
            if !allowed && addrs.iter().any(|a| forbidden(a.ip(), allow_loopback)) {
                return Err(
                    Box::new(ForbiddenDestination) as Box<dyn std::error::Error + Send + Sync>
                );
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

impl SafeNotificationSender {
    pub fn new() -> Self {
        Self::build(&[], &[], None, false).expect("a default HTTP client always builds")
    }

    /// A sender allowing `allowed_private_hosts` to resolve to special-use
    /// addresses and trusting `trusted_certificates` (PEM) too.
    pub fn configured(
        allowed_private_hosts: &[String],
        trusted_certificates: &[String],
    ) -> Result<Self, String> {
        Self::build(allowed_private_hosts, trusted_certificates, None, false)
            .map_err(|e| e.to_string())
    }

    /// For tests only: trust `root_certificate_der` and allow loopback.
    #[doc(hidden)]
    pub fn for_tests(root_certificate_der: &[u8]) -> Self {
        Self::build(&[], &[], Some(root_certificate_der), true).expect("test client builds")
    }

    fn build(
        allowed_private_hosts: &[String],
        trusted_certificates: &[String],
        root: Option<&[u8]>,
        allow_loopback: bool,
    ) -> Result<Self, reqwest::Error> {
        let allowed_private: Arc<std::collections::HashSet<String>> = Arc::new(
            allowed_private_hosts
                .iter()
                .map(|host| host.to_ascii_lowercase())
                .collect(),
        );
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(NotificationResolver {
                allowed_private: allowed_private.clone(),
                allow_loopback,
            }))
            .connect_timeout(StdDuration::from_secs(5))
            .user_agent(concat!("hekatekey/", env!("CARGO_PKG_VERSION")));
        for pem in trusted_certificates {
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes())?);
        }
        if let Some(der) = root {
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(reqwest::Certificate::from_der(der)?);
        }
        Ok(SafeNotificationSender {
            client: builder.build()?,
            allowed_private,
            allow_loopback,
        })
    }
}

impl Default for SafeNotificationSender {
    fn default() -> Self {
        Self::new()
    }
}

fn is_forbidden_destination(err: &dyn std::error::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = err.source();
    while let Some(source) = current {
        if source.is::<ForbiddenDestination>() {
            return true;
        }
        current = source.source();
    }
    false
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
        let url = url::Url::parse(endpoint)
            .map_err(|_| NotificationSendError::Permanent("the endpoint does not parse".into()))?;
        if url.scheme() != "https" {
            return Err(NotificationSendError::Permanent(
                "the endpoint is not https".into(),
            ));
        }
        let literal = match url.host() {
            Some(url::Host::Ipv4(ip)) => Some(std::net::IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => Some(std::net::IpAddr::V6(ip)),
            _ => None,
        };
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        if let Some(ip) = literal {
            if forbidden(ip, self.allow_loopback) && !self.allowed_private.contains(&host) {
                return Err(NotificationSendError::Permanent(
                    "the endpoint is a special-use address".into(),
                ));
            }
        }
        let request = crate::telemetry::inject_trace_headers(
            self.client
                .post(url)
                .header(header::CONTENT_TYPE, "application/json")
                .bearer_auth(bearer)
                .body(body.to_string()),
        );
        let exchange = request.send();
        match tokio::time::timeout(timeout, exchange).await {
            Err(_) => Err(NotificationSendError::Transient("timed out".into())),
            Ok(Err(e)) if is_forbidden_destination(&e) => Err(NotificationSendError::Permanent(
                "the endpoint resolves to a forbidden destination".into(),
            )),
            Ok(Err(e)) => Err(NotificationSendError::Transient(if e.is_connect() {
                "could not connect".to_string()
            } else {
                "the request failed".to_string()
            })),
            // §10.2: 200 and 204 alike; the body is ignored.
            Ok(Ok(response)) => Ok(response.status().as_u16()),
        }
    }
}

/// The default sender and the (allowed hosts, trusted certificates) it
/// was built for.
type ConfiguredSender = (Vec<String>, Vec<String>, Arc<SafeNotificationSender>);

/// How users are told about requests, and how clients are called back.
/// Hosts replace the defaults through `HekatekeyState`.
#[derive(Default)]
pub struct Notifiers {
    approval: RwLock<Vec<Arc<dyn ApprovalNotifier>>>,
    client: RwLock<Option<Arc<dyn ClientNotificationSender>>>,
    /// The default sender, rebuilt when its settings change.
    configured: std::sync::Mutex<Option<ConfiguredSender>>,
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

    fn client_sender(
        &self,
        grants: &super::grant_settings::GrantSettings,
    ) -> Arc<dyn ClientNotificationSender> {
        if let Some(sender) = self.client.read().expect("notifier lock").clone() {
            return sender;
        }
        let hosts = &grants.ciba_notification_private_hosts;
        let certificates = &grants.ciba_notification_trusted_certificates;
        let mut cached = self.configured.lock().expect("notifier lock");
        if let Some((h, c, sender)) = cached.as_ref() {
            if h == hosts && c == certificates {
                return sender.clone();
            }
        }
        let sender = match SafeNotificationSender::configured(hosts, certificates) {
            Ok(sender) => Arc::new(sender),
            Err(e) => {
                tracing::error!(error = %e, "the CIBA notification settings do not build a client; using the defaults");
                Arc::new(SafeNotificationSender::new())
            }
        };
        *cached = Some((hosts.clone(), certificates.clone(), sender.clone()));
        sender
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
