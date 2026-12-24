//! Streams (SSF 1.0 §8.1): their configuration, status, and the pure
//! rules for every Stream Management API request body — create (§8.1.1.1),
//! update (§8.1.1.3), replace (§8.1.1.4), status (§8.1.2), subjects
//! (§8.1.3) and verification (§8.1.4.2). The HTTP layer parses with these
//! and stores through [`super::store::SsfStore`].
//!
//! # Receiver-supplied and transmitter-supplied properties
//!
//! A receiver chooses `events_requested`, `delivery` (for push: the
//! `endpoint_url` and an optional `authorization_header`) and
//! `description`. Everything else — `stream_id`, `iss`, `aud`,
//! `events_supported`, `events_delivered`, `min_verification_interval`,
//! and a poll stream's `endpoint_url` — is the transmitter's. In an update
//! or a replace a transmitter-supplied property may be repeated but must
//! then equal what the transmitter holds (§8.1.1.3, §8.1.1.4); in a
//! create it is ignored.

use serde_json::{Map, Value};

use super::subject::{SubjectError, SubjectIdentifier};
use super::{DELIVERY_POLL, DELIVERY_PUSH};

/// Longest `description` kept; longer ones are truncated (§8.1.1: the
/// transmitter MAY truncate).
pub const MAX_DESCRIPTION_CHARS: usize = 256;
/// Longest push `endpoint_url` accepted.
pub const MAX_ENDPOINT_URL_BYTES: usize = 2048;
/// Longest push `authorization_header` accepted.
pub const MAX_AUTHORIZATION_HEADER_BYTES: usize = 4096;
/// Most `events_requested` entries accepted, and the longest entry.
pub const MAX_EVENTS_REQUESTED: usize = 100;
pub const MAX_EVENT_TYPE_BYTES: usize = 512;
/// Longest verification `state` accepted.
pub const MAX_STATE_BYTES: usize = 1024;
/// Longest status `reason` kept.
pub const MAX_REASON_CHARS: usize = 512;

/// A stream's status (§8.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamStatus {
    /// Events are transmitted.
    Enabled,
    /// Events are held and transmitted when the stream is enabled again.
    Paused,
    /// Events are neither transmitted nor held.
    Disabled,
}

impl StreamStatus {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "enabled" => Some(StreamStatus::Enabled),
            "paused" => Some(StreamStatus::Paused),
            "disabled" => Some(StreamStatus::Disabled),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            StreamStatus::Enabled => "enabled",
            StreamStatus::Paused => "paused",
            StreamStatus::Disabled => "disabled",
        }
    }

    /// Whether new events are recorded for the stream (enabled or paused;
    /// a disabled stream holds nothing, §8.1.2.1).
    pub fn accepts_events(self) -> bool {
        self != StreamStatus::Disabled
    }
}

/// How a stream's SETs reach the receiver, as the receiver asked.
#[derive(Clone, PartialEq, Eq)]
pub enum DeliveryRequest {
    /// RFC 8935: the transmitter POSTs each SET to `endpoint_url`, with
    /// `authorization_header` as the `Authorization` header when given.
    Push {
        endpoint_url: String,
        authorization_header: Option<String>,
    },
    /// RFC 8936: the receiver polls the transmitter's endpoint.
    Poll,
}

impl std::fmt::Debug for DeliveryRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeliveryRequest::Push {
                endpoint_url,
                authorization_header,
            } => f
                .debug_struct("Push")
                .field("endpoint_url", endpoint_url)
                .field(
                    "authorization_header",
                    &authorization_header.as_ref().map(|_| "[REDACTED]"),
                )
                .finish(),
            DeliveryRequest::Poll => f.write_str("Poll"),
        }
    }
}

impl DeliveryRequest {
    pub fn method(&self) -> &'static str {
        match self {
            DeliveryRequest::Push { .. } => DELIVERY_PUSH,
            DeliveryRequest::Poll => DELIVERY_POLL,
        }
    }
}

/// The receiver-supplied properties of a stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiverProperties {
    pub events_requested: Vec<String>,
    pub delivery: DeliveryRequest,
    pub description: Option<String>,
}

/// Why a request body was refused (every variant answers 400).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StreamRequestError {
    #[error("the request body is not a JSON object")]
    NotJson,
    #[error("`{field}`: {message}")]
    Invalid {
        field: &'static str,
        message: String,
    },
    #[error("unsupported delivery method `{0}`")]
    UnsupportedDelivery(String),
    #[error("`stream_id` is required")]
    MissingStreamId,
    #[error("`{0}` is set by the transmitter and does not match its value")]
    TransmitterSupplied(String),
    #[error(transparent)]
    Subject(#[from] SubjectError),
}

fn invalid(field: &'static str, message: impl Into<String>) -> StreamRequestError {
    StreamRequestError::Invalid {
        field,
        message: message.into(),
    }
}

/// The body as a JSON object.
pub fn parse_object(body: &[u8]) -> Result<Map<String, Value>, StreamRequestError> {
    match serde_json::from_slice(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(StreamRequestError::NotJson),
    }
}

fn events_requested(value: Option<&Value>) -> Result<Vec<String>, StreamRequestError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Value::Array(items) = value else {
        return Err(invalid("events_requested", "must be an array of URIs"));
    };
    if items.len() > MAX_EVENTS_REQUESTED {
        return Err(invalid(
            "events_requested",
            format!("at most {MAX_EVENTS_REQUESTED} entries"),
        ));
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let Some(uri) = item.as_str().filter(|uri| !uri.is_empty()) else {
            return Err(invalid("events_requested", "must be an array of URIs"));
        };
        if uri.len() > MAX_EVENT_TYPE_BYTES {
            return Err(invalid("events_requested", "an entry is too long"));
        }
        // Unknown event types are kept (they are what the receiver asked
        // for) and simply never delivered (§8.1.1: ignored, not refused).
        if !out.iter().any(|seen| seen == uri) {
            out.push(uri.to_string());
        }
    }
    Ok(out)
}

fn description(value: Option<&Value>) -> Result<Option<String>, StreamRequestError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.chars().take(MAX_DESCRIPTION_CHARS).collect())),
        Some(_) => Err(invalid("description", "must be a string")),
    }
}

/// Whether `url` may be a push endpoint: absolute `https`, no userinfo, no
/// fragment. Where it resolves to is checked when delivering.
pub fn validate_push_endpoint(url: &str) -> Result<(), StreamRequestError> {
    if url.len() > MAX_ENDPOINT_URL_BYTES {
        return Err(invalid("delivery.endpoint_url", "is too long"));
    }
    let parsed = url::Url::parse(url)
        .map_err(|_| invalid("delivery.endpoint_url", "must be an absolute URL"))?;
    if parsed.scheme() != "https" {
        return Err(invalid("delivery.endpoint_url", "must use https"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid(
            "delivery.endpoint_url",
            "must not carry credentials",
        ));
    }
    if parsed.fragment().is_some() || parsed.host_str().is_none_or(str::is_empty) {
        return Err(invalid(
            "delivery.endpoint_url",
            "must have a host and no fragment",
        ));
    }
    Ok(())
}

fn authorization_header(value: Option<&Value>) -> Result<Option<String>, StreamRequestError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(header)) => {
            let printable = header.bytes().all(|b| (0x20..=0x7e).contains(&b));
            if header.is_empty() || !printable || header.len() > MAX_AUTHORIZATION_HEADER_BYTES {
                return Err(invalid(
                    "delivery.authorization_header",
                    "must be a non-empty header value of printable ASCII",
                ));
            }
            Ok(Some(header.clone()))
        }
        Some(_) => Err(invalid("delivery.authorization_header", "must be a string")),
    }
}

/// The receiver's `delivery` object; absent is poll (§8.1.1.1).
fn delivery(value: Option<&Value>) -> Result<DeliveryRequest, StreamRequestError> {
    let Some(value) = value else {
        return Ok(DeliveryRequest::Poll);
    };
    let Value::Object(delivery) = value else {
        return Err(invalid("delivery", "must be an object"));
    };
    let method = delivery
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("delivery.method", "is required"))?;
    match method {
        DELIVERY_PUSH => {
            let endpoint_url = delivery
                .get("endpoint_url")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("delivery.endpoint_url", "is required for push"))?;
            validate_push_endpoint(endpoint_url)?;
            Ok(DeliveryRequest::Push {
                endpoint_url: endpoint_url.to_string(),
                authorization_header: authorization_header(delivery.get("authorization_header"))?,
            })
        }
        DELIVERY_POLL => Ok(DeliveryRequest::Poll),
        other => Err(StreamRequestError::UnsupportedDelivery(other.to_string())),
    }
}

/// A create request's receiver-supplied properties (§8.1.1.1).
/// Transmitter-supplied properties in it are ignored.
pub fn parse_create(body: &Map<String, Value>) -> Result<ReceiverProperties, StreamRequestError> {
    Ok(ReceiverProperties {
        events_requested: events_requested(body.get("events_requested"))?,
        delivery: delivery(body.get("delivery"))?,
        description: description(body.get("description"))?,
    })
}

/// The `stream_id` of an update, replace, status, subject or verification
/// request.
pub fn stream_id_of(body: &Map<String, Value>) -> Result<String, StreamRequestError> {
    body.get("stream_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .ok_or(StreamRequestError::MissingStreamId)
}

/// Apply an update (PATCH, §8.1.1.3) to `current`: every receiver-supplied
/// property present replaces its value, every absent one is kept.
pub fn apply_update(
    current: &ReceiverProperties,
    body: &Map<String, Value>,
) -> Result<ReceiverProperties, StreamRequestError> {
    Ok(ReceiverProperties {
        events_requested: match body.get("events_requested") {
            Some(value) => events_requested(Some(value))?,
            None => current.events_requested.clone(),
        },
        delivery: match body.get("delivery") {
            Some(value) => delivery(Some(value))?,
            None => current.delivery.clone(),
        },
        description: if body.contains_key("description") {
            description(body.get("description"))?
        } else {
            current.description.clone()
        },
    })
}

/// A replace (PUT, §8.1.1.4): the receiver-supplied properties are exactly
/// the body's — an absent one is deleted (no events requested, poll
/// delivery, no description).
pub fn parse_replace(body: &Map<String, Value>) -> Result<ReceiverProperties, StreamRequestError> {
    parse_create(body)
}

/// Check the transmitter-supplied properties an update or replace repeats
/// against `expected` (the stream's configuration as the transmitter holds
/// it, before the change). Absent ones are ignored; present ones must be
/// equal — `aud` and `events_*` compared as sets.
pub fn check_transmitter_supplied(
    body: &Map<String, Value>,
    expected: &Map<String, Value>,
) -> Result<(), StreamRequestError> {
    let as_set = |value: &Value| -> Option<std::collections::BTreeSet<String>> {
        match value {
            Value::String(one) => Some([one.clone()].into()),
            Value::Array(items) => items
                .iter()
                .map(|item| item.as_str().map(str::to_string))
                .collect(),
            _ => None,
        }
    };
    for field in [
        "iss",
        "aud",
        "events_supported",
        "events_delivered",
        "min_verification_interval",
        "inactivity_timeout",
    ] {
        let Some(given) = body.get(field) else {
            continue;
        };
        let matches = match (field, expected.get(field)) {
            (_, None) => false,
            ("aud" | "events_supported" | "events_delivered", Some(held)) => {
                as_set(given).is_some() && as_set(given) == as_set(held)
            }
            (_, Some(held)) => given == held,
        };
        if !matches {
            return Err(StreamRequestError::TransmitterSupplied(field.to_string()));
        }
    }
    // A poll stream's endpoint_url is the transmitter's too.
    if let (Some(Value::Object(given)), Some(Value::Object(held))) =
        (body.get("delivery"), expected.get("delivery"))
    {
        let poll = given.get("method").and_then(Value::as_str) == Some(DELIVERY_POLL);
        if let (true, Some(url)) = (poll, given.get("endpoint_url")) {
            if held.get("method").and_then(Value::as_str) != Some(DELIVERY_POLL)
                || held.get("endpoint_url") != Some(url)
            {
                return Err(StreamRequestError::TransmitterSupplied(
                    "delivery.endpoint_url".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// `events_delivered`: what the stream will carry — the supported event
/// types the receiver requested, in the transmitter's order (§8.1.1: a
/// subset of the intersection).
pub fn events_delivered(supported: &[&str], requested: &[String]) -> Vec<String> {
    supported
        .iter()
        .filter(|event_type| requested.iter().any(|wanted| wanted == *event_type))
        .map(|event_type| event_type.to_string())
        .collect()
}

/// A status update (§8.1.2.2): the new status and an optional reason.
pub fn parse_status_update(
    body: &Map<String, Value>,
) -> Result<(String, StreamStatus, Option<String>), StreamRequestError> {
    let stream_id = stream_id_of(body)?;
    let status = body
        .get("status")
        .and_then(Value::as_str)
        .and_then(StreamStatus::parse)
        .ok_or_else(|| invalid("status", "must be enabled, paused or disabled"))?;
    let reason = match body.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(reason)) => Some(reason.chars().take(MAX_REASON_CHARS).collect()),
        Some(_) => return Err(invalid("reason", "must be a string")),
    };
    Ok((stream_id, status, reason))
}

/// An add-subject or remove-subject request (§8.1.3.2, §8.1.3.3): the
/// subject, and for an add the optional `verified` flag.
pub fn parse_subject_request(
    body: &Map<String, Value>,
) -> Result<(String, SubjectIdentifier, Option<bool>), StreamRequestError> {
    let stream_id = stream_id_of(body)?;
    let subject = body
        .get("subject")
        .cloned()
        .ok_or_else(|| invalid("subject", "is required"))?;
    let subject = SubjectIdentifier::parse(subject)?;
    let verified = match body.get("verified") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(*flag),
        Some(_) => return Err(invalid("verified", "must be a boolean")),
    };
    Ok((stream_id, subject, verified))
}

/// A verification request (§8.1.4.2): the stream and the optional `state`
/// to echo.
pub fn parse_verification(
    body: &Map<String, Value>,
) -> Result<(String, Option<String>), StreamRequestError> {
    let stream_id = stream_id_of(body)?;
    let state = match body.get("state") {
        None | Some(Value::Null) => None,
        Some(Value::String(state)) if state.len() <= MAX_STATE_BYTES => Some(state.clone()),
        Some(_) => {
            return Err(invalid(
                "state",
                format!("must be a string of at most {MAX_STATE_BYTES} bytes"),
            ))
        }
    };
    Ok((stream_id, state))
}

/// A new stream id: 32 lowercase hex characters from 128 random bits —
/// only RFC 3986 unreserved characters, never reused (§8.1.1).
pub fn generate_stream_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    const PUSH_URL: &str = "https://receiver.example.com/events";

    // req: ssf-8.1.1.1-d, ssf-8.1.1.1-f, ssf-8.1.1-g, ssf-8.1.1-m
    #[test]
    fn create_requests_default_to_poll_and_refuse_unknown_methods() {
        let polled = parse_create(&object(json!({}))).unwrap();
        assert_eq!(polled.delivery, DeliveryRequest::Poll);
        assert!(polled.events_requested.is_empty());
        let pushed = parse_create(&object(json!({
            "events_requested": ["urn:example:unknown", "urn:example:unknown"],
            "delivery": { "method": DELIVERY_PUSH, "endpoint_url": PUSH_URL,
                          "authorization_header": "Bearer abc" },
            "description": "x".repeat(1000),
            // transmitter-supplied, ignored on create
            "stream_id": "mine", "iss": "https://evil.example"
        })))
        .unwrap();
        assert_eq!(pushed.events_requested, vec!["urn:example:unknown"]);
        assert_eq!(
            pushed.delivery,
            DeliveryRequest::Push {
                endpoint_url: PUSH_URL.into(),
                authorization_header: Some("Bearer abc".into()),
            }
        );
        assert_eq!(
            pushed.description.unwrap().chars().count(),
            MAX_DESCRIPTION_CHARS
        );
        assert_eq!(
            parse_create(&object(
                json!({"delivery": {"method": "urn:example:carrier-pigeon"}})
            )),
            Err(StreamRequestError::UnsupportedDelivery(
                "urn:example:carrier-pigeon".into()
            ))
        );
        // The authorization header never shows up in debug output.
        assert!(!format!("{:?}", pushed.delivery).contains("abc"));
    }

    #[test]
    fn push_endpoints_must_be_plain_https_urls() {
        for bad in [
            "http://receiver.example.com/events",
            "https://user:pw@receiver.example.com/",
            "https://receiver.example.com/#frag",
            "/relative",
        ] {
            assert!(validate_push_endpoint(bad).is_err(), "{bad}");
        }
        assert!(validate_push_endpoint(PUSH_URL).is_ok());
        assert!(parse_create(&object(json!({"delivery": {"method": DELIVERY_PUSH}}))).is_err());
        assert!(
            parse_create(&object(json!({"delivery": {"method": DELIVERY_PUSH,
            "endpoint_url": PUSH_URL, "authorization_header": "a\r\nb"}})))
            .is_err()
        );
        assert!(parse_object(b";{ broken").is_err());
        assert!(parse_object(b"[]").is_err());
    }

    // req: ssf-8.1.1.3-a, ssf-8.1.1.3-b, ssf-8.1.1.3-c, ssf-8.1.1.3-e
    #[test]
    fn an_update_changes_only_what_it_names() {
        let current = ReceiverProperties {
            events_requested: vec!["a".into()],
            delivery: DeliveryRequest::Push {
                endpoint_url: PUSH_URL.into(),
                authorization_header: None,
            },
            description: Some("old".into()),
        };
        assert_eq!(
            stream_id_of(&object(json!({"description": "x"}))),
            Err(StreamRequestError::MissingStreamId)
        );
        let updated = apply_update(
            &current,
            &object(json!({"stream_id": "s", "description": "new"})),
        )
        .unwrap();
        assert_eq!(updated.description.as_deref(), Some("new"));
        assert_eq!(updated.events_requested, current.events_requested);
        assert_eq!(updated.delivery, current.delivery);
        let updated = apply_update(
            &current,
            &object(json!({"stream_id": "s", "events_requested": ["b"],
                           "delivery": {"method": DELIVERY_POLL}})),
        )
        .unwrap();
        assert_eq!(updated.events_requested, vec!["b"]);
        assert_eq!(updated.delivery, DeliveryRequest::Poll);
        assert_eq!(updated.description.as_deref(), Some("old"));
    }

    // req: ssf-8.1.1.4-a, ssf-8.1.1.4-b, ssf-8.1.1.4-d
    #[test]
    fn a_replace_deletes_what_it_omits() {
        let replaced = parse_replace(&object(json!({"stream_id": "s"}))).unwrap();
        assert!(replaced.events_requested.is_empty());
        assert_eq!(replaced.delivery, DeliveryRequest::Poll);
        assert_eq!(replaced.description, None);
    }

    // req: ssf-8.1.1.3-d, ssf-8.1.1.4-c, ssf-8.1.1-d
    #[test]
    fn repeated_transmitter_supplied_properties_must_match() {
        let held = object(json!({
            "iss": "https://id.example.com",
            "aud": "r1",
            "events_supported": ["a", "b"],
            "events_delivered": ["a"],
            "min_verification_interval": 10,
            "delivery": {"method": DELIVERY_POLL, "endpoint_url": "https://id.example.com/ssf/poll/s"}
        }));
        for ok in [
            json!({}),
            json!({"aud": ["r1"], "events_delivered": ["a"], "iss": "https://id.example.com"}),
            json!({"events_supported": ["b", "a"]}),
            json!({"delivery": {"method": DELIVERY_POLL,
                "endpoint_url": "https://id.example.com/ssf/poll/s"}}),
        ] {
            assert!(
                check_transmitter_supplied(&object(ok.clone()), &held).is_ok(),
                "{ok}"
            );
        }
        for bad in [
            json!({"aud": "someone-else"}),
            json!({"events_delivered": ["a", "b"]}),
            json!({"iss": "https://evil.example"}),
            json!({"min_verification_interval": 0}),
            json!({"inactivity_timeout": 5}),
            json!({"delivery": {"method": DELIVERY_POLL, "endpoint_url": "https://evil.example/p"}}),
        ] {
            assert!(
                check_transmitter_supplied(&object(bad.clone()), &held).is_err(),
                "{bad}"
            );
        }
    }

    // req: ssf-8.1.1-h
    #[test]
    fn events_delivered_is_what_is_both_supported_and_requested() {
        let supported = ["a", "b", "c"];
        assert_eq!(
            events_delivered(&supported, &["c".into(), "x".into(), "a".into()]),
            vec!["a", "c"]
        );
        assert!(events_delivered(&supported, &[]).is_empty());
    }

    // req: ssf-8.1.1-a, ssf-8.1.1-b
    #[test]
    fn stream_ids_are_unique_and_unreserved() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let id = generate_stream_id();
            assert!(id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c)));
            assert!(seen.insert(id));
        }
    }

    #[test]
    fn status_subject_and_verification_bodies_are_checked() {
        let (id, status, reason) = parse_status_update(&object(
            json!({"stream_id": "s", "status": "paused", "reason": "maintenance"}),
        ))
        .unwrap();
        assert_eq!(
            (id.as_str(), status, reason.as_deref()),
            ("s", StreamStatus::Paused, Some("maintenance"))
        );
        assert!(parse_status_update(&object(json!({"stream_id": "s", "status": "on"}))).is_err());
        for status in [
            StreamStatus::Enabled,
            StreamStatus::Paused,
            StreamStatus::Disabled,
        ] {
            assert_eq!(StreamStatus::parse(status.as_str()), Some(status));
        }
        let (_, subject, verified) = parse_subject_request(&object(json!({
            "stream_id": "s", "subject": {"format": "email", "email": "a@example.com"},
            "verified": true
        })))
        .unwrap();
        assert_eq!(subject.format(), "email");
        assert_eq!(verified, Some(true));
        assert!(parse_subject_request(&object(json!({"stream_id": "s",
            "subject": {"format": "nope"}})))
        .is_err());
        assert_eq!(
            parse_verification(&object(json!({"stream_id": "s", "state": "abc"}))).unwrap(),
            ("s".into(), Some("abc".into()))
        );
        assert!(parse_verification(&object(json!({"stream_id": "s", "state": 1}))).is_err());
        assert!(parse_verification(&object(json!({"state": "x"}))).is_err());
    }
}
