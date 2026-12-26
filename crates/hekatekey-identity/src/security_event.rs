//! Security events: THE seam every feature emits into when something
//! happens to an account, a session, a credential or an agent that another
//! party (a relying application, a SaaS tenant's security tooling, an
//! agent platform, a host's own hook) should hear about — sign-in and
//! session administration, MFA, SCIM provisioning, the agent kill switch
//! and token revocation all publish through it, and there is no other.
//!
//! A feature builds a [`SecurityEvent`] — WHAT happened
//! ([`SecurityEventKind`]), to WHOM ([`EventSubject`]), which
//! organizations' receivers may learn about it ([`SecurityEvent::org_ids`])
//! and optionally who started it and why — and hands it to a
//! [`SecurityEventSink`]. That is the whole API an emitter needs:
//!
//! ```ignore
//! sink.emit(
//!     SecurityEvent::new(SecurityEventKind::SessionRevoked, subject, vec![org_id])
//!         .initiated_by(InitiatingEntity::Admin)
//!         .reason_admin("en", "Signed out by an administrator"),
//! ).await?;
//! ```
//!
//! The reference sink (`hekatekey-postgres`'s `PgSecurityEventSink`) writes
//! the event to a durable outbox; the Shared Signals transmitter
//! (`hekatekey-server`'s `ssf` module) fans every outbox row out to the
//! streams of the organizations named in `org_ids` whose receivers asked
//! for that event type, as Security Event Tokens (RFC 8417, see
//! [`crate::ssf`]). An emitter never deals with streams, receivers, subject
//! identifier formats or signing.
//!
//! # Event types
//!
//! [`SecurityEventKind`] covers the OpenID CAEP 1.0 and RISC 1.0 event
//! types this server can produce, each carrying exactly the fields its
//! specification requires. A new kind of event is one variant plus its arm
//! in [`SecurityEventKind::event_type`] and [`SecurityEventKind::payload`].
//!
//! # What an event must never carry
//!
//! Same rule as the audit log (`crate::audit`): no password, code, token,
//! API key or session id. A session is named by its public
//! [`crate::admin::session_ref`], never by the session id (which is the
//! bearer credential in the cookie). Events leave this server: they are
//! read by other organizations' software.
//!
//! # Tenancy
//!
//! [`SecurityEvent::org_ids`] is an allow list, not a hint. A receiver
//! only ever gets events whose `org_ids` include the organization its
//! credential belongs to. An account-wide event (a password change, a
//! disabled account) names every organization the account is a member of;
//! a membership-level event (suspended in one organization) names exactly
//! that one.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

// ── event type identifiers ───────────────────────────────────────────────

/// CAEP 1.0 §3.1.
pub const CAEP_SESSION_REVOKED: &str =
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
/// CAEP 1.0 §3.2.
pub const CAEP_TOKEN_CLAIMS_CHANGE: &str =
    "https://schemas.openid.net/secevent/caep/event-type/token-claims-change";
/// CAEP 1.0 §3.3.
pub const CAEP_CREDENTIAL_CHANGE: &str =
    "https://schemas.openid.net/secevent/caep/event-type/credential-change";
/// CAEP 1.0 §3.4.
pub const CAEP_ASSURANCE_LEVEL_CHANGE: &str =
    "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change";
/// CAEP 1.0 §3.5 — not produced: this server keeps no device inventory.
pub const CAEP_DEVICE_COMPLIANCE_CHANGE: &str =
    "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change";
/// CAEP 1.0 §3.6.
pub const CAEP_SESSION_ESTABLISHED: &str =
    "https://schemas.openid.net/secevent/caep/event-type/session-established";
/// CAEP 1.0 §3.7 — not produced: one per request would be a firehose.
pub const CAEP_SESSION_PRESENTED: &str =
    "https://schemas.openid.net/secevent/caep/event-type/session-presented";
/// CAEP 1.0 §3.8 — not produced: this server computes no risk score.
pub const CAEP_RISK_LEVEL_CHANGE: &str =
    "https://schemas.openid.net/secevent/caep/event-type/risk-level-change";

/// RISC 1.0 §2.2.
pub const RISC_ACCOUNT_DISABLED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
/// RISC 1.0 §2.3.
pub const RISC_ACCOUNT_ENABLED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/account-enabled";
/// RISC 1.0 §2.4.
pub const RISC_ACCOUNT_PURGED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/account-purged";
/// RISC 1.0 §2.5.
pub const RISC_CREDENTIAL_COMPROMISE: &str =
    "https://schemas.openid.net/secevent/risc/event-type/credential-compromise";
/// RISC 1.0 §2.6.
pub const RISC_IDENTIFIER_CHANGED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/identifier-changed";

/// Every event type a [`SecurityEventKind`] can produce, in a stable
/// order. What this deployment actually advertises is
/// [`EMITTED_EVENT_TYPES`].
pub const ALL_EVENT_TYPES: [&str; 10] = [
    CAEP_SESSION_REVOKED,
    CAEP_TOKEN_CLAIMS_CHANGE,
    CAEP_CREDENTIAL_CHANGE,
    CAEP_ASSURANCE_LEVEL_CHANGE,
    CAEP_SESSION_ESTABLISHED,
    RISC_ACCOUNT_DISABLED,
    RISC_ACCOUNT_ENABLED,
    RISC_ACCOUNT_PURGED,
    RISC_CREDENTIAL_COMPROMISE,
    RISC_IDENTIFIER_CHANGED,
];

/// The event types some built-in trigger of this server produces — what a
/// transmitter advertises as `events_supported`. An event type becomes
/// supported when a feature starts emitting it: add it here in the same
/// change. `credential-compromise` exists in [`SecurityEventKind`] for
/// hosts and future features, but nothing built in detects it yet.
pub const EMITTED_EVENT_TYPES: [&str; 9] = [
    CAEP_SESSION_REVOKED,
    CAEP_TOKEN_CLAIMS_CHANGE,
    CAEP_CREDENTIAL_CHANGE,
    CAEP_ASSURANCE_LEVEL_CHANGE,
    CAEP_SESSION_ESTABLISHED,
    RISC_ACCOUNT_DISABLED,
    RISC_ACCOUNT_ENABLED,
    RISC_ACCOUNT_PURGED,
    RISC_IDENTIFIER_CHANGED,
];

// ── event fields ─────────────────────────────────────────────────────────

/// CAEP 1.0 §2 `initiating_entity`: who or what caused the event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InitiatingEntity {
    /// An administrator (an owner or admin of the organization, or a
    /// platform operator).
    Admin,
    /// The subject themselves.
    User,
    /// A policy evaluated by this server (reuse detection, lockout).
    Policy,
    /// The system, for any other reason.
    System,
}

impl InitiatingEntity {
    pub fn as_str(self) -> &'static str {
        match self {
            InitiatingEntity::Admin => "admin",
            InitiatingEntity::User => "user",
            InitiatingEntity::Policy => "policy",
            InitiatingEntity::System => "system",
        }
    }
}

/// CAEP 1.0 §3.3.1 `credential_type` values this server has credentials
/// of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialType {
    #[serde(rename = "password")]
    Password,
    /// An authenticator app (TOTP).
    #[serde(rename = "app")]
    App,
    #[serde(rename = "fido2-platform")]
    Fido2Platform,
    #[serde(rename = "fido2-roaming")]
    Fido2Roaming,
    #[serde(rename = "x509")]
    X509,
}

impl CredentialType {
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialType::Password => "password",
            CredentialType::App => "app",
            CredentialType::Fido2Platform => "fido2-platform",
            CredentialType::Fido2Roaming => "fido2-roaming",
            CredentialType::X509 => "x509",
        }
    }
}

/// CAEP 1.0 §3.3.1 `change_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialChangeType {
    Create,
    Revoke,
    Update,
    Delete,
}

impl CredentialChangeType {
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialChangeType::Create => "create",
            CredentialChangeType::Revoke => "revoke",
            CredentialChangeType::Update => "update",
            CredentialChangeType::Delete => "delete",
        }
    }
}

/// CAEP 1.0 §3.4.1 `change_direction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeDirection {
    Increase,
    Decrease,
}

/// RISC 1.0 §2.2 `reason` of `account-disabled`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountDisabledReason {
    Hijacking,
    BulkAccount,
}

/// What happened. Each variant carries exactly the event-specific fields
/// of its specification; the fields every CAEP event may carry
/// (`event_timestamp`, `initiating_entity`, `reason_admin`, `reason_user`)
/// live on [`SecurityEvent`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SecurityEventKind {
    /// CAEP session-revoked: one session (when the subject names it) or
    /// every session of the subject in the organization ended.
    SessionRevoked,
    /// CAEP session-established. `amr` uses the RFC 8176 values an ID
    /// token would carry.
    SessionEstablished {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        amr: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        acr: Option<String>,
    },
    /// CAEP token-claims-change: claims tokens for the subject carry
    /// changed; `claims` holds the new values.
    TokenClaimsChange { claims: Map<String, Value> },
    /// CAEP credential-change.
    CredentialChange {
        credential_type: CredentialType,
        change_type: CredentialChangeType,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        friendly_name: Option<String>,
    },
    /// CAEP assurance-level-change.
    AssuranceLevelChange {
        namespace: String,
        current_level: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_level: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        change_direction: Option<ChangeDirection>,
    },
    /// RISC account-disabled.
    AccountDisabled {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<AccountDisabledReason>,
    },
    /// RISC account-enabled.
    AccountEnabled,
    /// RISC account-purged.
    AccountPurged,
    /// RISC credential-compromise.
    CredentialCompromise { credential_type: CredentialType },
    /// RISC identifier-changed. `new_value` is the new identifier (for an
    /// email subject, the new address); the subject is the old one.
    IdentifierChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_value: Option<String>,
    },
}

impl SecurityEventKind {
    /// The event type URI (the member name in a SET's `events` claim).
    pub fn event_type(&self) -> &'static str {
        match self {
            SecurityEventKind::SessionRevoked => CAEP_SESSION_REVOKED,
            SecurityEventKind::SessionEstablished { .. } => CAEP_SESSION_ESTABLISHED,
            SecurityEventKind::TokenClaimsChange { .. } => CAEP_TOKEN_CLAIMS_CHANGE,
            SecurityEventKind::CredentialChange { .. } => CAEP_CREDENTIAL_CHANGE,
            SecurityEventKind::AssuranceLevelChange { .. } => CAEP_ASSURANCE_LEVEL_CHANGE,
            SecurityEventKind::AccountDisabled { .. } => RISC_ACCOUNT_DISABLED,
            SecurityEventKind::AccountEnabled => RISC_ACCOUNT_ENABLED,
            SecurityEventKind::AccountPurged => RISC_ACCOUNT_PURGED,
            SecurityEventKind::CredentialCompromise { .. } => RISC_CREDENTIAL_COMPROMISE,
            SecurityEventKind::IdentifierChanged { .. } => RISC_IDENTIFIER_CHANGED,
        }
    }

    /// Whether this is a CAEP event (which carries the CAEP §2 common
    /// fields) rather than a RISC one.
    pub fn is_caep(&self) -> bool {
        self.event_type().contains("/caep/")
    }

    /// The event-specific members of the event payload.
    pub fn payload(&self) -> Map<String, Value> {
        let mut out = Map::new();
        match self {
            SecurityEventKind::SessionRevoked
            | SecurityEventKind::AccountEnabled
            | SecurityEventKind::AccountPurged => {}
            SecurityEventKind::SessionEstablished { amr, acr } => {
                if !amr.is_empty() {
                    out.insert("amr".into(), Value::from(amr.clone()));
                }
                if let Some(acr) = acr {
                    out.insert("acr".into(), Value::from(acr.clone()));
                }
            }
            SecurityEventKind::TokenClaimsChange { claims } => {
                out.insert("claims".into(), Value::Object(claims.clone()));
            }
            SecurityEventKind::CredentialChange {
                credential_type,
                change_type,
                friendly_name,
            } => {
                out.insert("credential_type".into(), credential_type.as_str().into());
                out.insert("change_type".into(), change_type.as_str().into());
                if let Some(name) = friendly_name {
                    out.insert("friendly_name".into(), name.clone().into());
                }
            }
            SecurityEventKind::AssuranceLevelChange {
                namespace,
                current_level,
                previous_level,
                change_direction,
            } => {
                out.insert("namespace".into(), namespace.clone().into());
                out.insert("current_level".into(), current_level.clone().into());
                if let Some(previous) = previous_level {
                    out.insert("previous_level".into(), previous.clone().into());
                }
                if let Some(direction) = change_direction {
                    out.insert(
                        "change_direction".into(),
                        match direction {
                            ChangeDirection::Increase => "increase",
                            ChangeDirection::Decrease => "decrease",
                        }
                        .into(),
                    );
                }
            }
            SecurityEventKind::AccountDisabled { reason } => {
                if let Some(reason) = reason {
                    out.insert(
                        "reason".into(),
                        match reason {
                            AccountDisabledReason::Hijacking => "hijacking",
                            AccountDisabledReason::BulkAccount => "bulk-account",
                        }
                        .into(),
                    );
                }
            }
            SecurityEventKind::CredentialCompromise { credential_type } => {
                out.insert("credential_type".into(), credential_type.as_str().into());
            }
            SecurityEventKind::IdentifierChanged { new_value } => {
                if let Some(value) = new_value {
                    out.insert("new-value".into(), value.clone().into());
                }
            }
        }
        out
    }

    /// An assurance-level change in the NIST SP 800-63 AAL namespace from
    /// `previous` to `current` (1 to 3), with its direction.
    pub fn nist_aal_change(previous: u8, current: u8) -> Self {
        SecurityEventKind::AssuranceLevelChange {
            namespace: "NIST-AAL".to_string(),
            current_level: format!("nist-aal{current}"),
            previous_level: Some(format!("nist-aal{previous}")),
            change_direction: Some(if current >= previous {
                ChangeDirection::Increase
            } else {
                ChangeDirection::Decrease
            }),
        }
    }
}

/// The account an event is about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventUser {
    pub user_id: Uuid,
    /// The account's email at the time of the event (an email-format
    /// subject identifier needs it, and it may change later).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

/// Who an event is about: an account, optionally one of its sessions, and
/// optionally the organization (tenant) it happened in — or an agent (see
/// `crate::agent`) instead of an account. An organization-wide event (a
/// suspended organization) has neither.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSubject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<EventUser>,
    /// An agent, by its id — the `sub` of its tokens. Set instead of
    /// `user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<Uuid>,
    /// The session's public reference ([`crate::admin::session_ref`]) —
    /// never the session id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_ref: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<Uuid>,
}

impl EventSubject {
    /// An account, and its email if it has one.
    pub fn user(user_id: Uuid, email: Option<&str>) -> Self {
        EventSubject {
            user: Some(EventUser {
                user_id,
                email: email.map(str::to_string),
            }),
            agent: None,
            session_ref: None,
            org_id: None,
        }
    }

    /// An agent.
    pub fn agent(agent_id: Uuid) -> Self {
        EventSubject {
            user: None,
            agent: Some(agent_id),
            session_ref: None,
            org_id: None,
        }
    }

    /// An organization as a whole.
    pub fn organization(org_id: Uuid) -> Self {
        EventSubject {
            user: None,
            agent: None,
            session_ref: None,
            org_id: Some(org_id),
        }
    }

    /// The same subject, narrowed to one session (by its public ref).
    pub fn with_session_ref(mut self, session_ref: Uuid) -> Self {
        self.session_ref = Some(session_ref);
        self
    }

    /// The same subject, within `org_id`.
    pub fn in_org(mut self, org_id: Uuid) -> Self {
        self.org_id = Some(org_id);
        self
    }
}

/// One logical event. See the module doc comment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Unique per logical event; every SET about it carries it as `txn`.
    pub event_id: Uuid,
    #[serde(flatten)]
    pub kind: SecurityEventKind,
    pub subject: EventSubject,
    /// The organizations whose receivers may learn about this event — an
    /// allow list, see the module doc comment. Empty: nobody.
    pub org_ids: Vec<Uuid>,
    /// When it happened (CAEP `event_timestamp`).
    pub occurred_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiating_entity: Option<InitiatingEntity>,
    /// Message for administrators, by BCP 47 language tag.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reason_admin: BTreeMap<String, String>,
    /// Message for the end user, by BCP 47 language tag.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reason_user: BTreeMap<String, String>,
}

impl SecurityEvent {
    /// `kind` about `subject`, visible to `org_ids`, happening now.
    pub fn new(kind: SecurityEventKind, subject: EventSubject, org_ids: Vec<Uuid>) -> Self {
        let mut org_ids = org_ids;
        org_ids.sort();
        org_ids.dedup();
        SecurityEvent {
            event_id: Uuid::new_v4(),
            kind,
            subject,
            org_ids,
            occurred_at: Utc::now(),
            initiating_entity: None,
            reason_admin: BTreeMap::new(),
            reason_user: BTreeMap::new(),
        }
    }

    pub fn initiated_by(mut self, entity: InitiatingEntity) -> Self {
        self.initiating_entity = Some(entity);
        self
    }

    /// Add an administrator-facing reason in `language` (a BCP 47 tag).
    pub fn reason_admin(mut self, language: &str, text: impl Into<String>) -> Self {
        self.reason_admin.insert(language.to_string(), text.into());
        self
    }

    /// Add a user-facing reason in `language` (a BCP 47 tag).
    pub fn reason_user(mut self, language: &str, text: impl Into<String>) -> Self {
        self.reason_user.insert(language.to_string(), text.into());
        self
    }

    pub fn occurred_at(mut self, at: DateTime<Utc>) -> Self {
        self.occurred_at = at;
        self
    }

    /// The event type URI.
    pub fn event_type(&self) -> &'static str {
        self.kind.event_type()
    }

    /// The whole event payload of a SET: the event-specific members plus,
    /// for a CAEP event, the CAEP §2 common members.
    pub fn set_payload(&self) -> Map<String, Value> {
        let mut out = self.kind.payload();
        if self.kind.is_caep() {
            out.insert(
                "event_timestamp".into(),
                Value::from(self.occurred_at.timestamp()),
            );
            if let Some(entity) = self.initiating_entity {
                out.insert("initiating_entity".into(), entity.as_str().into());
            }
            for (name, reasons) in [
                ("reason_admin", &self.reason_admin),
                ("reason_user", &self.reason_user),
            ] {
                if !reasons.is_empty() {
                    out.insert(
                        name.into(),
                        Value::Object(
                            reasons
                                .iter()
                                .map(|(lang, text)| (lang.clone(), Value::from(text.clone())))
                                .collect(),
                        ),
                    );
                }
            }
        }
        out
    }
}

/// Where features emit events. See the module doc comment.
///
/// An implementation must be durable once `emit` returns `Ok` (the
/// reference one writes to Postgres) and must never block for long: it runs
/// on the request path of whatever feature emitted.
#[async_trait]
pub trait SecurityEventSink: Send + Sync {
    async fn emit(&self, event: SecurityEvent) -> Result<(), Error>;
}

/// Drops every event. For hosts that transmit nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSecurityEventSink;

#[async_trait]
impl SecurityEventSink for NoopSecurityEventSink {
    async fn emit(&self, _event: SecurityEvent) -> Result<(), Error> {
        Ok(())
    }
}

/// Keeps every event in memory, in order. For tests and for embedding
/// hosts that forward events themselves.
#[derive(Debug, Default)]
pub struct MemorySecurityEventSink {
    events: Mutex<Vec<SecurityEvent>>,
}

impl MemorySecurityEventSink {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every event emitted so far.
    pub fn events(&self) -> Vec<SecurityEvent> {
        self.events.lock().expect("event sink lock").clone()
    }

    /// Take (and forget) every event emitted so far.
    pub fn drain(&self) -> Vec<SecurityEvent> {
        std::mem::take(&mut *self.events.lock().expect("event sink lock"))
    }
}

#[async_trait]
impl SecurityEventSink for MemorySecurityEventSink {
    async fn emit(&self, event: SecurityEvent) -> Result<(), Error> {
        self.events.lock().expect("event sink lock").push(event);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn subject() -> EventSubject {
        EventSubject::user(Uuid::nil(), Some("ada@example.com"))
    }

    // req: caep-2-b, caep-2-c, caep-2-d
    #[test]
    fn caep_events_carry_the_common_fields_in_their_spec_shape() {
        let event = SecurityEvent::new(SecurityEventKind::SessionRevoked, subject(), vec![])
            .initiated_by(InitiatingEntity::Admin)
            .reason_admin("en", "Signed out by an administrator")
            .reason_user("en", "You were signed out")
            .reason_user("pt-BR", "Você foi desconectado");
        let payload = Value::Object(event.set_payload());
        assert_eq!(payload["initiating_entity"], "admin");
        assert_eq!(
            payload["reason_admin"],
            json!({ "en": "Signed out by an administrator" })
        );
        assert_eq!(payload["reason_user"]["pt-BR"], "Você foi desconectado");
        assert!(payload["event_timestamp"].is_i64());
        for entity in [
            InitiatingEntity::Admin,
            InitiatingEntity::User,
            InitiatingEntity::Policy,
            InitiatingEntity::System,
        ] {
            assert!(["admin", "user", "policy", "system"].contains(&entity.as_str()));
            assert_eq!(serde_json::to_value(entity).unwrap(), entity.as_str());
        }
        // No reason: the member is absent, never an empty object.
        let bare = SecurityEvent::new(SecurityEventKind::SessionRevoked, subject(), vec![]);
        let payload = bare.set_payload();
        assert!(!payload.contains_key("reason_admin"));
        assert!(!payload.contains_key("reason_user"));
        assert!(!payload.contains_key("initiating_entity"));
    }

    // req: caep-2-a, caep-3.1.1-a, caep-3.3.1-d, caep-3.2.1-b, caep-3.4.1-f
    #[test]
    fn event_timestamp_is_the_time_of_the_change_in_seconds() {
        let at = DateTime::from_timestamp(1_790_000_000, 0).unwrap();
        for kind in [
            SecurityEventKind::SessionRevoked,
            SecurityEventKind::CredentialChange {
                credential_type: CredentialType::Password,
                change_type: CredentialChangeType::Update,
                friendly_name: None,
            },
            SecurityEventKind::TokenClaimsChange {
                claims: Map::from_iter([("role".to_string(), json!("admin"))]),
            },
            SecurityEventKind::nist_aal_change(1, 2),
        ] {
            let event = SecurityEvent::new(kind, subject(), vec![]).occurred_at(at);
            assert_eq!(event.set_payload()["event_timestamp"], json!(1_790_000_000));
        }
    }

    // req: caep-3.3.1-a, caep-3.3.1-b, caep-3.3.1-c
    #[test]
    fn credential_change_carries_type_and_change() {
        let kind = SecurityEventKind::CredentialChange {
            credential_type: CredentialType::App,
            change_type: CredentialChangeType::Create,
            friendly_name: Some("Authenticator app".into()),
        };
        let payload = kind.payload();
        assert_eq!(payload["credential_type"], "app");
        assert_eq!(payload["change_type"], "create");
        assert_eq!(payload["friendly_name"], "Authenticator app");
        let listed = [
            "password",
            "pin",
            "x509",
            "fido2-platform",
            "fido2-roaming",
            "fido-u2f",
            "verifiable-credential",
            "phone-voice",
            "phone-sms",
            "app",
        ];
        for credential in [
            CredentialType::Password,
            CredentialType::App,
            CredentialType::Fido2Platform,
            CredentialType::Fido2Roaming,
            CredentialType::X509,
        ] {
            assert!(listed.contains(&credential.as_str()));
        }
        for change in [
            CredentialChangeType::Create,
            CredentialChangeType::Revoke,
            CredentialChangeType::Update,
            CredentialChangeType::Delete,
        ] {
            assert!(["create", "revoke", "update", "delete"].contains(&change.as_str()));
        }
    }

    // req: caep-3.2.1-a
    #[test]
    fn token_claims_change_carries_the_new_claims() {
        let kind = SecurityEventKind::TokenClaimsChange {
            claims: Map::from_iter([("role".to_string(), json!("viewer"))]),
        };
        assert_eq!(kind.payload()["claims"], json!({ "role": "viewer" }));
    }

    // req: caep-3.4.1-a, caep-3.4.1-b, caep-3.4.1-c, caep-3.4.1-d, caep-3.4.1-e
    #[test]
    fn assurance_level_change_names_namespace_levels_and_direction() {
        let up = SecurityEventKind::nist_aal_change(1, 2).payload();
        assert_eq!(up["namespace"], "NIST-AAL");
        assert_eq!(up["current_level"], "nist-aal2");
        assert_eq!(up["previous_level"], "nist-aal1");
        assert_eq!(up["change_direction"], "increase");
        let down = SecurityEventKind::nist_aal_change(2, 1).payload();
        assert_eq!(down["change_direction"], "decrease");
        let listed = [
            "RFC8176",
            "RFC6711",
            "ISO-IEC-29115",
            "NIST-IAL",
            "NIST-AAL",
            "NIST-FAL",
        ];
        assert!(listed.contains(&up["namespace"].as_str().unwrap()));
    }

    // req: caep-3.6.1-a, caep-3.6.1-b
    #[test]
    fn session_established_uses_id_token_amr_semantics() {
        let kind = SecurityEventKind::SessionEstablished {
            amr: vec!["pwd".into(), "otp".into()],
            acr: None,
        };
        let payload = kind.payload();
        assert_eq!(payload["amr"], json!(["pwd", "otp"]));
        assert!(!payload.contains_key("acr"));
        // RFC 8176 values only.
        for value in payload["amr"].as_array().unwrap() {
            assert!(["pwd", "otp", "mfa", "hwk", "swk", "user", "pin"]
                .contains(&value.as_str().unwrap()));
        }
    }

    #[test]
    fn risc_events_carry_their_fields_and_no_caep_common_members() {
        let event = SecurityEvent::new(
            SecurityEventKind::AccountDisabled {
                reason: Some(AccountDisabledReason::Hijacking),
            },
            subject(),
            vec![],
        )
        .initiated_by(InitiatingEntity::Admin);
        let payload = event.set_payload();
        assert_eq!(payload["reason"], "hijacking");
        assert!(!payload.contains_key("initiating_entity"));
        assert!(!payload.contains_key("event_timestamp"));
        assert!(SecurityEventKind::AccountPurged.payload().is_empty());
        assert_eq!(
            SecurityEventKind::CredentialCompromise {
                credential_type: CredentialType::Password
            }
            .payload()["credential_type"],
            "password"
        );
    }

    #[test]
    fn every_kind_round_trips_through_its_stored_form() {
        let kinds = vec![
            SecurityEventKind::SessionRevoked,
            SecurityEventKind::SessionEstablished {
                amr: vec!["pwd".into()],
                acr: None,
            },
            SecurityEventKind::TokenClaimsChange { claims: Map::new() },
            SecurityEventKind::CredentialChange {
                credential_type: CredentialType::Password,
                change_type: CredentialChangeType::Update,
                friendly_name: None,
            },
            SecurityEventKind::nist_aal_change(2, 1),
            SecurityEventKind::AccountDisabled { reason: None },
            SecurityEventKind::AccountEnabled,
            SecurityEventKind::AccountPurged,
            SecurityEventKind::CredentialCompromise {
                credential_type: CredentialType::App,
            },
            SecurityEventKind::IdentifierChanged {
                new_value: Some("new@example.com".into()),
            },
        ];
        let mut types = Vec::new();
        for kind in kinds {
            let event = SecurityEvent::new(kind, subject(), vec![Uuid::nil(), Uuid::nil()])
                .reason_admin("en", "x");
            assert_eq!(event.org_ids.len(), 1, "org ids are deduplicated");
            let stored = serde_json::to_value(&event).unwrap();
            let back: SecurityEvent = serde_json::from_value(stored).unwrap();
            assert_eq!(back, event);
            types.push(event.event_type());
        }
        types.sort();
        let mut all = ALL_EVENT_TYPES.to_vec();
        all.sort();
        assert_eq!(types, all);
        for emitted in EMITTED_EVENT_TYPES {
            assert!(ALL_EVENT_TYPES.contains(&emitted));
        }
    }

    // req: rfc8417-1.1-a, rfc8417-2.2-j
    #[test]
    fn event_type_uris_are_stable_and_already_percent_encoded() {
        for uri in ALL_EVENT_TYPES {
            let parsed = url::Url::parse(uri).unwrap();
            // A URL the parser would re-encode is not in RFC 3986 form.
            assert_eq!(parsed.as_str(), uri);
            assert_eq!(parsed.scheme(), "https");
            assert_eq!(parsed.host_str(), Some("schemas.openid.net"));
        }
    }

    #[tokio::test]
    async fn the_memory_sink_keeps_events_in_order() {
        let sink = MemorySecurityEventSink::new();
        sink.emit(SecurityEvent::new(
            SecurityEventKind::AccountEnabled,
            subject(),
            vec![],
        ))
        .await
        .unwrap();
        sink.emit(SecurityEvent::new(
            SecurityEventKind::AccountPurged,
            subject(),
            vec![],
        ))
        .await
        .unwrap();
        let drained = sink.drain();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[1].event_type(), RISC_ACCOUNT_PURGED);
        assert!(sink.events().is_empty());
        NoopSecurityEventSink
            .emit(SecurityEvent::new(
                SecurityEventKind::AccountPurged,
                subject(),
                vec![],
            ))
            .await
            .unwrap();
    }
}
