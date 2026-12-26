//! OpenID Connect Client-Initiated Backchannel Authentication (CIBA Core
//! 1.0): a client — an application, or an AI agent — asks for a user's
//! approval without a browser of its own; the user approves or declines on
//! another device, and the client polls for the result (poll mode), is
//! told to poll (ping mode) or is sent the tokens (push mode).
//!
//! This module holds the pure parts: identifiers, the rules on request
//! parameters, the state of one request, the storage trait
//! ([`BackchannelStore`]) and how a user is told about a request
//! ([`ApprovalNotifier`]).
//!
//! # Identifiers
//!
//! - `auth_req_id` (§7.3): 256 random bits, base64url — only `A-Z a-z 0-9
//!   - _`, well over the 128 bits required. Only its SHA-256 is stored.
//! - The **approval id**: a separate random identifier naming the request
//!   on the user's side (the `/approve/{id}` page and the inbox). It never
//!   reaches the client, and the client's `auth_req_id` never reaches the
//!   user, so neither side can act as the other.

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::device::{ApprovedGrant, PollDecision};
use crate::mailer::EmailMessage;

/// `grant_type` of the CIBA token request (§10.1).
pub const GRANT_CIBA: &str = "urn:openid:params:grant-type:ciba";
/// The ID Token claim carrying `auth_req_id` in push mode (§10.3.1).
pub const AUTH_REQ_ID_CLAIM: &str = "urn:openid:params:jwt:claim:auth_req_id";
/// The ID Token claim carrying the refresh token hash in push mode.
pub const RT_HASH_CLAIM: &str = "urn:openid:params:jwt:claim:rt_hash";

/// Longest `binding_message` accepted.
pub const MAX_BINDING_MESSAGE_CHARS: usize = 100;
/// Longest `client_notification_token` accepted (§7.1).
pub const MAX_NOTIFICATION_TOKEN_CHARS: usize = 1024;

/// How the client learns the result (§5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    Poll,
    Ping,
    Push,
}

impl DeliveryMode {
    pub const ALL: [DeliveryMode; 3] = [DeliveryMode::Poll, DeliveryMode::Ping, DeliveryMode::Push];

    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryMode::Poll => "poll",
            DeliveryMode::Ping => "ping",
            DeliveryMode::Push => "push",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "poll" => Some(DeliveryMode::Poll),
            "ping" => Some(DeliveryMode::Ping),
            "push" => Some(DeliveryMode::Push),
            _ => None,
        }
    }

    /// Whether the client is called back (and so needs an endpoint and a
    /// `client_notification_token`).
    pub fn notifies(self) -> bool {
        self != DeliveryMode::Poll
    }
}

/// A fresh `auth_req_id`.
pub fn generate_auth_req_id() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 of an `auth_req_id`, hex.
pub fn hash_auth_req_id(id: &str) -> String {
    Sha256::digest(id.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// §7.1: a `client_notification_token` is at most 1024 characters of the
/// RFC 6750 `b64token` syntax.
pub fn is_valid_client_notification_token(token: &str) -> bool {
    let body = token.trim_end_matches('=');
    !body.is_empty()
        && token.len() <= MAX_NOTIFICATION_TOKEN_CHARS
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

/// Whether a `binding_message` can be shown on both devices: 1 to
/// [`MAX_BINDING_MESSAGE_CHARS`] characters, none of them control
/// characters (§7.1: short, plain text).
pub fn is_valid_binding_message(message: &str) -> bool {
    let count = message.chars().count();
    (1..=MAX_BINDING_MESSAGE_CHARS).contains(&count)
        && !message.chars().any(|c| c.is_control())
        && !message.trim().is_empty()
}

/// §7.1.1: `requested_expiry` as a positive integer of seconds, whether it
/// came as a JSON number or a string.
pub fn parse_requested_expiry(value: &Value) -> Option<i64> {
    let parsed = match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }?;
    (parsed > 0).then_some(parsed)
}

/// Which hint identified the user (§7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UserHint {
    LoginHint(String),
    IdTokenHint(String),
    LoginHintToken(String),
}

/// §7.1, §7.2: exactly one of the three hints.
pub fn single_hint(
    login_hint: Option<&str>,
    id_token_hint: Option<&str>,
    login_hint_token: Option<&str>,
) -> Result<UserHint, &'static str> {
    let present = [login_hint, id_token_hint, login_hint_token]
        .iter()
        .filter(|hint| hint.is_some())
        .count();
    match present {
        0 => Err("one of login_hint, id_token_hint and login_hint_token is required"),
        1 => Ok(if let Some(hint) = login_hint {
            UserHint::LoginHint(hint.to_string())
        } else if let Some(hint) = id_token_hint {
            UserHint::IdTokenHint(hint.to_string())
        } else {
            UserHint::LoginHintToken(login_hint_token.unwrap_or_default().to_string())
        }),
        _ => Err("send only one of login_hint, id_token_hint and login_hint_token"),
    }
}

/// Where a backchannel request stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackchannelStatus {
    Pending,
    Approved,
    Denied,
    /// Tokens issued (polled, or pushed).
    Consumed,
}

impl BackchannelStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BackchannelStatus::Pending => "pending",
            BackchannelStatus::Approved => "approved",
            BackchannelStatus::Denied => "denied",
            BackchannelStatus::Consumed => "consumed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(BackchannelStatus::Pending),
            "approved" => Some(BackchannelStatus::Approved),
            "denied" => Some(BackchannelStatus::Denied),
            "consumed" => Some(BackchannelStatus::Consumed),
            _ => None,
        }
    }
}

/// What the client asked for, validated (§7.1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackchannelParameters {
    /// Scope tokens, sorted and unique (`openid` among them).
    pub scopes: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub acr_values: Vec<String>,
    #[serde(default)]
    pub binding_message: Option<String>,
    /// RFC 9396, validated.
    #[serde(default)]
    pub authorization_details: Option<Value>,
    /// The OpenID Connect `claims` request.
    #[serde(default)]
    pub claims: Option<Value>,
}

/// One backchannel authentication request as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackchannelRequest {
    pub auth_req_id_hash: String,
    pub approval_id: Uuid,
    pub client_id: String,
    pub org_id: Uuid,
    /// The user the hint named.
    pub user_id: Uuid,
    /// The agent asking, when the client is an agent's.
    pub agent_id: Option<Uuid>,
    pub delivery_mode: DeliveryMode,
    /// The client's notification endpoint (ping, push), as registered when
    /// the request was made.
    pub notification_endpoint: Option<String>,
    /// The `client_notification_token` (ping, push), sealed at rest.
    pub notification_token_sealed: Option<Value>,
    pub parameters: BackchannelParameters,
    pub status: BackchannelStatus,
    pub grant: Option<ApprovedGrant>,
    /// CSRF token of the approval page.
    pub csrf: String,
    pub interval_seconds: i64,
    pub last_polled_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

impl BackchannelRequest {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }

    /// Whether the user can still decide.
    pub fn is_open(&self, now: DateTime<Utc>) -> bool {
        self.status == BackchannelStatus::Pending && !self.is_expired(now)
    }
}

/// A new request.
#[derive(Clone, Debug)]
pub struct NewBackchannelRequest {
    pub auth_req_id_hash: String,
    pub approval_id: Uuid,
    pub client_id: String,
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub agent_id: Option<Uuid>,
    pub delivery_mode: DeliveryMode,
    pub notification_endpoint: Option<String>,
    pub notification_token_sealed: Option<Value>,
    pub parameters: BackchannelParameters,
    pub csrf: String,
    pub interval_seconds: i64,
    pub expires_at: DateTime<Utc>,
}

/// What recording a poll found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackchannelPoll {
    Unknown,
    Found {
        request: Box<BackchannelRequest>,
        decision: PollDecision,
    },
}

/// One pending ping or push callback claimed by a delivery worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackchannelDelivery {
    pub request: BackchannelRequest,
    /// Number of previous failed delivery attempts.
    pub attempts: u32,
}

/// Backchannel request storage.
#[async_trait]
pub trait BackchannelStore: Send + Sync {
    async fn create(&self, new: NewBackchannelRequest) -> Result<(), Error>;

    /// By `auth_req_id` hash.
    async fn get(&self, auth_req_id_hash: &str) -> Result<Option<BackchannelRequest>, Error>;

    /// By approval id (the user's side).
    async fn get_by_approval(&self, approval_id: Uuid)
        -> Result<Option<BackchannelRequest>, Error>;

    /// The open requests awaiting `user_id`, newest first.
    async fn pending_for_user(
        &self,
        user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Vec<BackchannelRequest>, Error>;

    /// Record a poll at `now` with its timing decision.
    async fn poll(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<BackchannelPoll, Error>;

    /// Pending (and unexpired) → approved. `false` when no longer open.
    async fn approve(
        &self,
        approval_id: Uuid,
        grant: &ApprovedGrant,
        now: DateTime<Utc>,
    ) -> Result<bool, Error>;

    /// Pending (and unexpired) → denied. `false` when no longer open.
    async fn deny(&self, approval_id: Uuid, now: DateTime<Utc>) -> Result<bool, Error>;

    /// Approved → consumed, once.
    async fn consume(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovedGrant>, Error>;

    /// Atomically claim up to `limit` due ping/push deliveries and lease them
    /// until `now + lease`. When `only_approval` is `Some(id)`, claims only
    /// that request.
    async fn claim_pending_deliveries(
        &self,
        limit: u32,
        now: DateTime<Utc>,
        lease: Duration,
        only_approval: Option<Uuid>,
    ) -> Result<Vec<BackchannelDelivery>, Error>;

    /// Mark a claimed delivery finished. When `consume` is `true` and the
    /// request is still `approved`, atomically transitions it to `consumed`
    /// at `now`.
    async fn complete_delivery(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
        consume: bool,
    ) -> Result<(), Error>;

    /// Record a transient delivery failure, releasing the lease and
    /// scheduling the next attempt at `next_attempt_at`.
    async fn retry_delivery(
        &self,
        auth_req_id_hash: &str,
        attempts: u32,
        next_attempt_at: DateTime<Utc>,
        error: &str,
    ) -> Result<(), Error>;

    /// Record a permanent delivery failure or exhausted retries, releasing
    /// the lease and removing the request from the pending delivery queue.
    async fn fail_delivery(
        &self,
        auth_req_id_hash: &str,
        attempts: u32,
        error: &str,
    ) -> Result<(), Error>;
}

// ── telling the user ─────────────────────────────────────────────────────

/// A request waiting for a user, as the notifiers describe it.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalNotice {
    pub approval_id: Uuid,
    pub user_id: Uuid,
    /// `None`: the account has no email, so no email can be sent.
    pub email: Option<String>,
    pub org_id: Uuid,
    /// The client's display name.
    pub client_name: String,
    /// The agent's name, when an agent asks.
    pub agent_name: Option<String>,
    pub binding_message: Option<String>,
    /// One line per authorization details entry, already rendered.
    pub summary: Vec<String>,
    /// The approval page, absolute.
    pub approve_url: String,
    pub expires_at: DateTime<Utc>,
}

/// How a user learns that a request awaits them — an email with a link, a
/// push to a first-party app, a chat message. The JSON inbox
/// (`GET /auth/approvals`) is always there; notifiers are in addition.
///
/// Called on a detached task after the request is stored: a slow or
/// failing notifier never delays or changes the client's response. An
/// implementation must not log the link at a level production keeps (it
/// names the request; the page still requires the user to sign in).
#[async_trait]
pub trait ApprovalNotifier: Send + Sync {
    async fn notify(&self, notice: &ApprovalNotice) -> Result<(), Error>;
}

/// The email a user gets for a request, if their account has an address.
pub fn approval_email(notice: &ApprovalNotice) -> Option<EmailMessage> {
    let to = notice.email.clone()?;
    let requester = match &notice.agent_name {
        Some(agent) if *agent == notice.client_name => format!("{agent} (an agent)"),
        Some(agent) => format!("{agent} (an agent using {})", notice.client_name),
        None => notice.client_name.clone(),
    };
    let mut lines = vec![format!("{requester} is asking for your approval.")];
    if let Some(message) = &notice.binding_message {
        lines.push(format!(
            "It shows this code, which must match what you see on the request: {message}"
        ));
    }
    if !notice.summary.is_empty() {
        lines.push("It asks to:".to_string());
        lines.extend(notice.summary.iter().map(|line| format!("  - {line}")));
    }
    lines.push(format!(
        "Review it and approve or decline here (sign-in required):\n{}",
        notice.approve_url
    ));
    lines.push(format!(
        "The request expires at {} UTC. If you did not expect it, decline it.",
        notice.expires_at.format("%Y-%m-%d %H:%M")
    ));
    let text_body = lines.join("\n\n");
    let escape = crate::mailer::html_escape;
    let mut html = format!("<p>{} is asking for your approval.</p>", escape(&requester));
    if let Some(message) = &notice.binding_message {
        html.push_str(&format!(
            "<p>It shows this code, which must match what you see on the request: <strong>{}</strong></p>",
            escape(message)
        ));
    }
    if !notice.summary.is_empty() {
        html.push_str("<ul>");
        for line in &notice.summary {
            html.push_str(&format!("<li>{}</li>", escape(line)));
        }
        html.push_str("</ul>");
    }
    html.push_str(&format!(
        "<p><a href=\"{}\">Review and approve or decline</a> (sign-in required)</p>",
        escape(&notice.approve_url)
    ));
    Some(EmailMessage {
        to,
        subject: format!("Approval requested by {}", notice.client_name),
        text_body,
        html_body: Some(html),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // req: oidc-ciba-7.3-b, oidc-ciba-7.3-c
    #[test]
    fn auth_req_ids_are_long_random_and_url_safe() {
        let id = generate_auth_req_id();
        assert!(URL_SAFE_NO_PAD.decode(&id).unwrap().len() * 8 >= 128);
        assert!(id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'));
        assert_ne!(id, generate_auth_req_id());
        assert_eq!(hash_auth_req_id(&id).len(), 64);
    }

    // req: oidc-ciba-7.1-e
    #[test]
    fn notification_tokens_are_bounded_b64tokens() {
        assert!(is_valid_client_notification_token("abc-DEF._~+/123=="));
        assert!(!is_valid_client_notification_token(""));
        assert!(!is_valid_client_notification_token("=="));
        assert!(!is_valid_client_notification_token("has space"));
        assert!(!is_valid_client_notification_token("quote\"s"));
        assert!(!is_valid_client_notification_token("a=b"));
        assert!(is_valid_client_notification_token(&"a".repeat(1024)));
        assert!(!is_valid_client_notification_token(&"a".repeat(1025)));
    }

    // req: oidc-ciba-7.1.1-a
    #[test]
    fn requested_expiry_is_a_number_or_a_string() {
        assert_eq!(parse_requested_expiry(&json!(120)), Some(120));
        assert_eq!(parse_requested_expiry(&json!("120")), Some(120));
        assert_eq!(parse_requested_expiry(&json!(0)), None);
        assert_eq!(parse_requested_expiry(&json!("-5")), None);
        assert_eq!(parse_requested_expiry(&json!("soon")), None);
        assert_eq!(parse_requested_expiry(&json!(1.5)), None);
    }

    // req: oidc-ciba-7.1-g, oidc-ciba-7.2-c
    #[test]
    fn exactly_one_hint() {
        assert_eq!(
            single_hint(Some("ada@example.com"), None, None),
            Ok(UserHint::LoginHint("ada@example.com".into()))
        );
        assert!(matches!(
            single_hint(None, Some("jwt"), None),
            Ok(UserHint::IdTokenHint(_))
        ));
        assert!(single_hint(None, None, None).is_err());
        assert!(single_hint(Some("a"), Some("b"), None).is_err());
        assert!(single_hint(Some("a"), None, Some("c")).is_err());
    }

    #[test]
    fn binding_messages_are_short_plain_text() {
        assert!(is_valid_binding_message("W4SCT"));
        assert!(is_valid_binding_message("Pagar R$ 500 à Fornecedora Y"));
        assert!(!is_valid_binding_message(""));
        assert!(!is_valid_binding_message("   "));
        assert!(!is_valid_binding_message("line\nbreak"));
        assert!(!is_valid_binding_message(&"x".repeat(101)));
        for mode in DeliveryMode::ALL {
            assert_eq!(DeliveryMode::parse(mode.as_str()), Some(mode));
        }
        assert!(!DeliveryMode::Poll.notifies());
        assert!(DeliveryMode::Ping.notifies());
    }

    #[test]
    fn the_approval_email_escapes_what_the_client_chose() {
        let notice = ApprovalNotice {
            approval_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            email: Some("ada@example.com".into()),
            org_id: Uuid::new_v4(),
            client_name: "<b>Evil</b>".into(),
            agent_name: Some("Payments bot".into()),
            binding_message: Some("W4SCT".into()),
            summary: vec!["Pay BRL 500.00 to <Supplier Y>".into()],
            approve_url: "https://id.example.com/approve/x".into(),
            expires_at: Utc::now(),
        };
        let email = approval_email(&notice).unwrap();
        let html = email.html_body.unwrap();
        assert!(!html.contains("<b>Evil</b>"));
        assert!(html.contains("&lt;Supplier Y&gt;"));
        assert!(email.text_body.contains("W4SCT"));
        assert!(email.text_body.contains("https://id.example.com/approve/x"));
    }
}
