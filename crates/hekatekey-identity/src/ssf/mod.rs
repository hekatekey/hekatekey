//! OpenID Shared Signals Framework 1.0 — the transmitter side, as pure
//! types and rules. The HTTP routes, the delivery worker and the push
//! client live in `hekatekey-server`'s `ssf` module; storage is
//! [`store::SsfStore`].
//!
//! - [`subject`] — subject identifiers (RFC 9493 and SSF §3), how an
//!   event's subject is rendered as a SET's `sub_id`, and which events a
//!   stream's added and removed subjects select.
//! - [`set`] — building, signing and verifying Security Event Tokens
//!   (RFC 8417) the way SSF §4 profiles them.
//! - [`stream`] — stream configuration and status, and every Stream
//!   Management API request body.
//! - [`delivery`] — push (RFC 8935) outcomes and retry timing, poll
//!   (RFC 8936) bodies.
//! - [`keys`] — the RS256 keys SETs are signed with.
//! - [`store`] — the storage trait, the delivery queue's semantics.
//!
//! This module also holds the few functions that tie them together:
//! [`plan_delivery`] (does this event go on this stream, and as which
//! SET?), [`verification_delivery`], [`stream_updated_delivery`],
//! [`stream_configuration`] and [`transmitter_metadata`].

pub mod delivery;
pub mod keys;
pub mod set;
pub mod store;
pub mod stream;
pub mod subject;

use serde_json::{json, Map, Value};

use crate::security_event::SecurityEvent;
use set::{new_jti, SetClaims};
use store::{DeliveryMethod, NewDelivery, Stream};
use stream::StreamStatus;
use subject::{
    render_sub_id, DefaultSubjects, EventAliases, StreamSubject, SubjectFormat, SubjectRules,
};

/// Push delivery (RFC 8935), SSF 1.0 §6.1.1.
pub const DELIVERY_PUSH: &str = "urn:ietf:rfc:8935";
/// Poll delivery (RFC 8936), SSF 1.0 §6.1.2.
pub const DELIVERY_POLL: &str = "urn:ietf:rfc:8936";

/// SSF 1.0 §8.1.4.1.
pub const SSF_VERIFICATION: &str =
    "https://schemas.openid.net/secevent/ssf/event-type/verification";
/// SSF 1.0 §8.1.5.
pub const SSF_STREAM_UPDATED: &str =
    "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";

/// The `spec_version` of SSF 1.0 final (§7.1).
pub const SPEC_VERSION: &str = "1_0";

/// The OAuth scope that reads stream configuration and status and polls
/// (CAEP interoperability profile §2.7.3).
pub const SCOPE_READ: &str = "ssf.read";
/// The OAuth scope that creates, changes and deletes streams, manages
/// subjects and requests verification.
pub const SCOPE_MANAGE: &str = "ssf.manage";

/// The transmitter's paths, relative to the issuer.
pub const PATH_JWKS: &str = "/ssf/jwks.json";
pub const PATH_STREAMS: &str = "/ssf/streams";
pub const PATH_STATUS: &str = "/ssf/status";
pub const PATH_ADD_SUBJECT: &str = "/ssf/subjects/add";
pub const PATH_REMOVE_SUBJECT: &str = "/ssf/subjects/remove";
pub const PATH_VERIFY: &str = "/ssf/verify";
/// Followed by `/{stream_id}`: one poll endpoint per stream (§6.1.2).
pub const PATH_POLL: &str = "/ssf/poll";

/// Deployment-wide transmitter choices every SET depends on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transmitter {
    /// `iss` of every SET and the metadata's `issuer`.
    pub issuer: String,
    pub subject_format: SubjectFormat,
    pub default_subjects: DefaultSubjects,
}

impl Transmitter {
    pub fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.issuer)
    }

    /// A poll stream's endpoint.
    pub fn poll_endpoint(&self, stream_id: &str) -> String {
        format!("{}{PATH_POLL}/{stream_id}", self.issuer)
    }
}

/// The delivery that carries `event` on `stream`, or `None` when the
/// stream does not want it: another organization, a type it does not
/// deliver, a disabled stream, an event from before the stream existed, or
/// subjects that do not select it. One SET
/// per stream (never several receivers in one `aud`, SSF §4.1.8), with the
/// event's id as `txn`.
pub fn plan_delivery(
    transmitter: &Transmitter,
    event: &SecurityEvent,
    stream: &Stream,
    subjects: &[StreamSubject],
) -> Option<NewDelivery> {
    let event_type = event.event_type();
    if !event.org_ids.contains(&stream.org_id)
        || !stream.status.accepts_events()
        || !stream.events_delivered.iter().any(|t| t == event_type)
        // A stream carries what happens after it exists (with a second of
        // tolerance for the clocks of the instance that emitted the event
        // and the database that stamped the stream).
        || event.occurred_at < stream.created_at - chrono::Duration::seconds(1)
    {
        return None;
    }
    let rules = SubjectRules {
        default: transmitter.default_subjects,
        subjects,
    };
    if !rules.selects(&EventAliases::of(&event.subject, &transmitter.issuer)) {
        return None;
    }
    let claims = SetClaims::new(
        &transmitter.issuer,
        &stream.audience,
        render_sub_id(
            &event.subject,
            transmitter.subject_format,
            &transmitter.issuer,
        ),
        event_type,
        event.set_payload(),
    )
    .with_txn(event.event_id.to_string());
    Some(NewDelivery {
        jti: claims.jti.clone(),
        stream_id: stream.stream_id.clone(),
        event_id: Some(event.event_id),
        event_type: event_type.to_string(),
        control: false,
        claims: claims.to_value(),
    })
}

/// The stream itself as a subject: `{"format": "opaque", "id": stream_id}`
/// (§8.1.4.1, §8.1.5).
pub fn stream_subject(stream_id: &str) -> Value {
    subject::SubjectIdentifier::opaque(stream_id).as_value()
}

/// A verification event (§8.1.4.1): echoing `state` when the receiver sent
/// one, and without `state` when the transmitter sends one on its own.
pub fn verification_delivery(
    transmitter: &Transmitter,
    stream: &Stream,
    state: Option<&str>,
) -> NewDelivery {
    let mut event = Map::new();
    if let Some(state) = state {
        event.insert("state".into(), state.into());
    }
    own_event(transmitter, stream, SSF_VERIFICATION, event, false)
}

/// A stream-updated event (§8.1.5) announcing `status` — a control
/// delivery, so it goes out even when the new status stops the stream.
pub fn stream_updated_delivery(
    transmitter: &Transmitter,
    stream: &Stream,
    status: StreamStatus,
    reason: Option<&str>,
) -> NewDelivery {
    let mut event = Map::new();
    event.insert("status".into(), status.as_str().into());
    if let Some(reason) = reason {
        event.insert("reason".into(), reason.into());
    }
    own_event(transmitter, stream, SSF_STREAM_UPDATED, event, true)
}

fn own_event(
    transmitter: &Transmitter,
    stream: &Stream,
    event_type: &str,
    event: Map<String, Value>,
    control: bool,
) -> NewDelivery {
    let claims = SetClaims::new(
        &transmitter.issuer,
        &stream.audience,
        stream_subject(&stream.stream_id),
        event_type,
        event,
    )
    .with_txn(new_jti());
    NewDelivery {
        jti: claims.jti.clone(),
        stream_id: stream.stream_id.clone(),
        event_id: None,
        event_type: event_type.to_string(),
        control,
        claims: claims.to_value(),
    }
}

/// The stream configuration a receiver sees (§8.1.1). The push
/// `authorization_header` is never returned: it is the receiver's secret,
/// written once.
pub fn stream_configuration(
    transmitter: &Transmitter,
    stream: &Stream,
    events_supported: &[&str],
    min_verification_interval: Option<u32>,
) -> Map<String, Value> {
    let mut delivery = Map::new();
    delivery.insert("method".into(), stream.delivery_method.uri().into());
    match stream.delivery_method {
        DeliveryMethod::Push => {
            if let Some(url) = &stream.endpoint_url {
                delivery.insert("endpoint_url".into(), url.clone().into());
            }
        }
        DeliveryMethod::Poll => {
            delivery.insert(
                "endpoint_url".into(),
                transmitter.poll_endpoint(&stream.stream_id).into(),
            );
        }
    }
    let mut config = Map::new();
    config.insert("stream_id".into(), stream.stream_id.clone().into());
    config.insert("iss".into(), transmitter.issuer.clone().into());
    config.insert("aud".into(), stream.audience.clone().into());
    config.insert("events_supported".into(), json!(events_supported));
    config.insert("events_requested".into(), json!(stream.events_requested));
    config.insert("events_delivered".into(), json!(stream.events_delivered));
    config.insert("delivery".into(), Value::Object(delivery));
    if let Some(interval) = min_verification_interval {
        config.insert("min_verification_interval".into(), interval.into());
    }
    if let Some(description) = &stream.description {
        config.insert("description".into(), description.clone().into());
    }
    config
}

/// The transmitter configuration metadata (§7.1). Empty arrays are left
/// out (§7.2.3).
pub fn transmitter_metadata(
    transmitter: &Transmitter,
    delivery_methods: &[DeliveryMethod],
) -> Value {
    let mut doc = Map::new();
    doc.insert("spec_version".into(), SPEC_VERSION.into());
    doc.insert("issuer".into(), transmitter.issuer.clone().into());
    doc.insert("jwks_uri".into(), transmitter.endpoint(PATH_JWKS).into());
    if !delivery_methods.is_empty() {
        doc.insert(
            "delivery_methods_supported".into(),
            json!(delivery_methods
                .iter()
                .map(|method| method.uri())
                .collect::<Vec<_>>()),
        );
    }
    for (name, path) in [
        ("configuration_endpoint", PATH_STREAMS),
        ("status_endpoint", PATH_STATUS),
        ("add_subject_endpoint", PATH_ADD_SUBJECT),
        ("remove_subject_endpoint", PATH_REMOVE_SUBJECT),
        ("verification_endpoint", PATH_VERIFY),
    ] {
        doc.insert(name.into(), transmitter.endpoint(path).into());
    }
    doc.insert(
        "authorization_schemes".into(),
        json!([{ "spec_urn": "urn:ietf:rfc:6749" }]),
    );
    doc.insert(
        "default_subjects".into(),
        transmitter.default_subjects.as_str().into(),
    );
    Value::Object(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_event::{
        EventSubject, SecurityEventKind, CAEP_CREDENTIAL_CHANGE, CAEP_SESSION_REVOKED,
    };
    use chrono::Utc;
    use subject::SubjectIdentifier;
    use uuid::Uuid;

    const ISS: &str = "https://id.example.com";

    fn transmitter() -> Transmitter {
        Transmitter {
            issuer: ISS.into(),
            subject_format: SubjectFormat::IssSub,
            default_subjects: DefaultSubjects::All,
        }
    }

    fn stream(org: Uuid, delivered: &[&str], status: StreamStatus) -> Stream {
        Stream {
            stream_id: "s1".into(),
            org_id: org,
            receiver_id: Uuid::nil(),
            audience: "receiver-1".into(),
            events_requested: delivered.iter().map(|s| s.to_string()).collect(),
            events_delivered: delivered.iter().map(|s| s.to_string()).collect(),
            delivery_method: DeliveryMethod::Poll,
            endpoint_url: None,
            push_authorization: None,
            description: None,
            status,
            status_reason: None,
            stopped_by_administrator: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_verification_at: None,
        }
    }

    fn revoked(org: Uuid) -> SecurityEvent {
        SecurityEvent::new(
            SecurityEventKind::SessionRevoked,
            EventSubject::user(Uuid::from_u128(1), Some("ada@example.com")).in_org(org),
            vec![org],
        )
    }

    // req: ssf-8.1.1-i, ssf-4.1.6-a, ssf-4.1.8-b, ssf-4.1.8-c, ssf-4.1.9-b, caep-4-a
    #[test]
    fn an_event_goes_to_matching_streams_of_its_organization_only() {
        let org = Uuid::from_u128(10);
        let event = revoked(org);
        let on = stream(org, &[CAEP_SESSION_REVOKED], StreamStatus::Enabled);
        let delivery = plan_delivery(&transmitter(), &event, &on, &[]).unwrap();
        assert_eq!(delivery.event_type, CAEP_SESSION_REVOKED);
        assert_eq!(delivery.claims["iss"], ISS);
        assert_eq!(delivery.claims["aud"], "receiver-1", "one receiver per SET");
        assert_eq!(delivery.claims["txn"], event.event_id.to_string());
        assert_eq!(delivery.claims["jti"], delivery.jti);
        assert_eq!(delivery.claims["sub_id"]["format"], "iss_sub");
        // Another delivery of the same event: same txn, new jti.
        let again = plan_delivery(&transmitter(), &event, &on, &[]).unwrap();
        assert_eq!(again.claims["txn"], delivery.claims["txn"]);
        assert_ne!(again.jti, delivery.jti);

        let elsewhere = stream(
            Uuid::from_u128(11),
            &[CAEP_SESSION_REVOKED],
            StreamStatus::Enabled,
        );
        assert!(plan_delivery(&transmitter(), &event, &elsewhere, &[]).is_none());
        let other_type = stream(org, &[CAEP_CREDENTIAL_CHANGE], StreamStatus::Enabled);
        assert!(plan_delivery(&transmitter(), &event, &other_type, &[]).is_none());
        let disabled = stream(org, &[CAEP_SESSION_REVOKED], StreamStatus::Disabled);
        assert!(plan_delivery(&transmitter(), &event, &disabled, &[]).is_none());
        // Events from before the stream existed are not sent.
        let old = revoked(org).occurred_at(Utc::now() - chrono::Duration::minutes(5));
        assert!(plan_delivery(&transmitter(), &old, &on, &[]).is_none());
        // Paused streams hold events.
        let paused = stream(org, &[CAEP_SESSION_REVOKED], StreamStatus::Paused);
        assert!(plan_delivery(&transmitter(), &event, &paused, &[]).is_some());
        // A removed subject is not sent.
        let removed = [StreamSubject {
            subject: SubjectIdentifier::email("ada@example.com"),
            included: false,
        }];
        assert!(plan_delivery(&transmitter(), &event, &on, &removed).is_none());
    }

    // req: ssf-8.1.4.1-a, ssf-8.1.4.2-b, ssf-8.1.4.2-c, ssf-8.1.4-a
    #[test]
    fn verification_events_name_the_stream_and_echo_state_only_when_asked() {
        let s = stream(Uuid::nil(), &[], StreamStatus::Enabled);
        let solicited = verification_delivery(&transmitter(), &s, Some("abc"));
        assert_eq!(
            solicited.claims["sub_id"],
            json!({"format": "opaque", "id": "s1"})
        );
        assert_eq!(
            solicited.claims["events"][SSF_VERIFICATION],
            json!({"state": "abc"})
        );
        assert!(!solicited.control);
        let unsolicited = verification_delivery(&transmitter(), &s, None);
        assert_eq!(unsolicited.claims["events"][SSF_VERIFICATION], json!({}));
    }

    // req: ssf-8.1.5-d, ssf-8.1.5-e, ssf-8.1.5-a
    #[test]
    fn stream_updated_events_carry_the_new_status() {
        let s = stream(Uuid::nil(), &[], StreamStatus::Enabled);
        let update = stream_updated_delivery(
            &transmitter(),
            &s,
            StreamStatus::Paused,
            Some("maintenance"),
        );
        assert!(update.control);
        assert_eq!(
            update.claims["events"][SSF_STREAM_UPDATED],
            json!({"status": "paused", "reason": "maintenance"})
        );
        assert_eq!(
            update.claims["sub_id"],
            json!({"format": "opaque", "id": "s1"})
        );
    }

    // req: ssf-7.1-a, ssf-7.1-b, ssf-7.1-c, ssf-7.1-d, ssf-7.1-f, ssf-7.1-g
    // req: ssf-7.1.1-b, ssf-7.2.3-b, ssf-7.2.4-b, ssf-7.1-e
    #[test]
    fn the_metadata_advertises_https_endpoints_under_the_issuer() {
        let doc = transmitter_metadata(
            &transmitter(),
            &[DeliveryMethod::Push, DeliveryMethod::Poll],
        );
        assert_eq!(doc["spec_version"], "1_0");
        assert_eq!(doc["issuer"], ISS);
        assert_eq!(doc["jwks_uri"], format!("{ISS}/ssf/jwks.json"));
        assert_eq!(
            doc["delivery_methods_supported"],
            json!([DELIVERY_PUSH, DELIVERY_POLL])
        );
        for endpoint in [
            "jwks_uri",
            "configuration_endpoint",
            "status_endpoint",
            "add_subject_endpoint",
            "remove_subject_endpoint",
            "verification_endpoint",
        ] {
            assert!(doc[endpoint].as_str().unwrap().starts_with("https://"));
        }
        for scheme in doc["authorization_schemes"].as_array().unwrap() {
            assert!(scheme["spec_urn"].as_str().unwrap().starts_with("urn:"));
        }
        let none = transmitter_metadata(&transmitter(), &[]);
        assert!(none.get("delivery_methods_supported").is_none());
        for value in none.as_object().unwrap().values() {
            assert!(!value.as_array().is_some_and(Vec::is_empty));
        }
        // SETs use the same issuer.
        let org = Uuid::from_u128(10);
        let delivery = plan_delivery(
            &transmitter(),
            &revoked(org),
            &stream(org, &[CAEP_SESSION_REVOKED], StreamStatus::Enabled),
            &[],
        )
        .unwrap();
        assert_eq!(delivery.claims["iss"], doc["issuer"]);
    }

    // req: ssf-8.1.1-c, ssf-8.1.1-j, ssf-6.1.2-a, ssf-8.1.1.1-e
    #[test]
    fn a_stream_configuration_carries_the_transmitter_supplied_members() {
        let mut s = stream(Uuid::nil(), &[CAEP_SESSION_REVOKED], StreamStatus::Enabled);
        let config = stream_configuration(&transmitter(), &s, &[CAEP_SESSION_REVOKED], Some(10));
        assert_eq!(config["iss"], ISS);
        assert_eq!(config["aud"], "receiver-1");
        assert_eq!(config["delivery"]["method"], DELIVERY_POLL);
        assert_eq!(
            config["delivery"]["endpoint_url"],
            format!("{ISS}/ssf/poll/s1")
        );
        assert_eq!(config["min_verification_interval"], 10);
        s.stream_id = "s2".into();
        let other = stream_configuration(&transmitter(), &s, &[], None);
        assert_ne!(
            other["delivery"]["endpoint_url"],
            config["delivery"]["endpoint_url"]
        );
        s.delivery_method = DeliveryMethod::Push;
        s.endpoint_url = Some("https://receiver.example.com/e".into());
        let pushed = stream_configuration(&transmitter(), &s, &[], None);
        assert_eq!(pushed["delivery"]["method"], DELIVERY_PUSH);
        assert!(pushed["delivery"].get("authorization_header").is_none());
    }
}
