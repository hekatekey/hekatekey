//! Delivery of SETs: push (RFC 8935) response handling and retry timing,
//! and poll (RFC 8936) request and response bodies. Pure — the HTTP client
//! and the poll route live in the server.

use std::collections::BTreeMap;

use chrono::Duration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Poll: most SETs returned by one poll whatever `maxEvents` asks.
pub const DEFAULT_MAX_POLL_EVENTS: u32 = 100;

/// Push: first retry delay, doubling per attempt up to [`MAX_RETRY_DELAY`].
pub const BASE_RETRY_DELAY: Duration = Duration::seconds(2);
pub const MAX_RETRY_DELAY: Duration = Duration::minutes(10);

/// Error codes RFC 8935 §2.4 / RFC 8936 §2.4.4 define for a rejected SET.
pub const SET_ERROR_CODES: [&str; 6] = [
    "invalid_request",
    "invalid_key",
    "invalid_issuer",
    "invalid_audience",
    "authentication_failed",
    "access_denied",
];

/// What to do after one push attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushOutcome {
    /// Accepted (RFC 8935 §2.2: 202).
    Delivered,
    /// Try again later: a server error, a timeout, too many requests.
    /// `retry_after` is the receiver's `Retry-After`, when it sent one.
    Retry {
        reason: String,
        retry_after: Option<Duration>,
    },
    /// The receiver refused this SET for good (RFC 8935 §2.3: a 400 with
    /// an error code) or answered in a way retrying cannot change.
    Rejected { reason: String },
}

/// RFC 8935 §2.3 error body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetErrorBody {
    pub err: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl SetErrorBody {
    /// What to keep of the receiver's error, each part cut to
    /// [`MAX_ERROR_CHARS`] and without control characters.
    pub fn summary(&self) -> String {
        match &self.description {
            Some(description) => format!("{}: {}", truncate(&self.err), truncate(description)),
            None => truncate(&self.err),
        }
    }
}

/// Classify a push response: `status`, the body, and the `Retry-After`
/// header (seconds) if any.
pub fn classify_push_response(status: u16, body: &[u8], retry_after: Option<&str>) -> PushOutcome {
    let retry_after = retry_after
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .filter(|seconds| *seconds >= 0)
        .map(|seconds| Duration::seconds(seconds.min(MAX_RETRY_DELAY.num_seconds())));
    match status {
        200..=299 => PushOutcome::Delivered,
        400 => {
            let reason = match serde_json::from_slice::<SetErrorBody>(body) {
                Ok(error) => error.summary(),
                Err(_) => "400 without an RFC 8935 error body".to_string(),
            };
            PushOutcome::Rejected { reason }
        }
        408 | 425 | 429 | 500..=599 => PushOutcome::Retry {
            reason: format!("HTTP {status}"),
            retry_after,
        },
        // Redirects are not followed (a receiver's endpoint is registered,
        // not discovered), and other client errors mean the configuration
        // is wrong. Both are retried until the attempts run out, so a
        // receiver that fixes its side in time loses nothing.
        _ => PushOutcome::Retry {
            reason: format!("HTTP {status}"),
            retry_after,
        },
    }
}

/// Most characters kept of each part of a receiver's error.
const MAX_ERROR_CHARS: usize = 200;

fn truncate(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_ERROR_CHARS)
        .collect()
}

/// How long to wait before attempt `attempt + 1` after `attempt` failed
/// (1-based): exponential from [`BASE_RETRY_DELAY`], capped at
/// [`MAX_RETRY_DELAY`], never shorter than the receiver's `Retry-After`,
/// and spread by `jitter` (0.0 to 1.0, e.g. random) by up to a quarter so
/// many streams failing together do not retry in lockstep.
pub fn retry_delay(attempt: u32, retry_after: Option<Duration>, jitter: f64) -> Duration {
    let exponent = attempt.saturating_sub(1).min(20);
    let base = BASE_RETRY_DELAY
        .checked_mul(1 << exponent)
        .unwrap_or(MAX_RETRY_DELAY)
        .min(MAX_RETRY_DELAY);
    let spread = Duration::milliseconds(
        (base.num_milliseconds() as f64 * 0.25 * jitter.clamp(0.0, 1.0)) as i64,
    );
    (base + spread).max(retry_after.unwrap_or(Duration::zero()))
}

/// Most SETs one poll returns, and so the most one has to report on.
pub const MAX_POLL_EVENTS: usize = 1000;

/// An RFC 8936 §2.2 poll request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PollRequest {
    /// `None`: the transmitter's default.
    pub max_events: Option<u32>,
    pub return_immediately: bool,
    pub ack: Vec<String>,
    /// SETs the receiver refused, with RFC 8935 error bodies.
    pub set_errs: BTreeMap<String, SetErrorBody>,
}

/// Why a poll request body was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid poll request: {0}")]
pub struct PollRequestError(pub String);

impl PollRequest {
    /// Parse a poll body. An empty body is a plain poll.
    pub fn parse(body: &[u8]) -> Result<Self, PollRequestError> {
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(PollRequest::default());
        }
        let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else {
            return Err(PollRequestError("the body is not a JSON object".into()));
        };
        let max_events = match map.get("maxEvents") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| {
                        PollRequestError("maxEvents must be a non-negative integer".into())
                    })?,
            ),
        };
        let return_immediately = match map.get("returnImmediately") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => {
                return Err(PollRequestError(
                    "returnImmediately must be a boolean".into(),
                ))
            }
        };
        let ack = match map.get("ack") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| PollRequestError("ack must be an array of jti strings".into()))?,
            Some(_) => return Err(PollRequestError("ack must be an array".into())),
        };
        let set_errs = match map.get("setErrs") {
            None | Some(Value::Null) => BTreeMap::new(),
            Some(Value::Object(errors)) => errors
                .iter()
                .map(|(jti, error)| {
                    serde_json::from_value::<SetErrorBody>(error.clone())
                        .map(|error| (jti.clone(), error))
                        .map_err(|_| PollRequestError("setErrs values need an `err` string".into()))
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(PollRequestError("setErrs must be an object".into())),
        };
        if ack.len() + set_errs.len() > MAX_POLL_EVENTS {
            return Err(PollRequestError(format!(
                "at most {MAX_POLL_EVENTS} SETs in ack and setErrs together"
            )));
        }
        Ok(PollRequest {
            max_events,
            return_immediately,
            ack,
            set_errs,
        })
    }

    /// How many SETs to return, given the transmitter's cap.
    pub fn effective_max(&self, cap: u32) -> u32 {
        self.max_events.unwrap_or(cap).min(cap)
    }
}

/// An RFC 8936 §2.5 poll response: `sets` keyed by `jti`.
pub fn poll_response(sets: &[(String, String)], more_available: bool) -> Value {
    let mut map = Map::new();
    for (jti, set) in sets {
        map.insert(jti.clone(), Value::from(set.clone()));
    }
    let mut body = Map::new();
    body.insert("sets".into(), Value::Object(map));
    if more_available {
        body.insert("moreAvailable".into(), Value::Bool(true));
    }
    Value::Object(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn push_responses_are_classified() {
        assert_eq!(
            classify_push_response(202, b"", None),
            PushOutcome::Delivered
        );
        assert_eq!(
            classify_push_response(
                400,
                br#"{"err":"invalid_key","description":"unknown kid"}"#,
                None
            ),
            PushOutcome::Rejected {
                reason: "invalid_key: unknown kid".into()
            }
        );
        assert!(matches!(
            classify_push_response(400, b"nope", None),
            PushOutcome::Rejected { .. }
        ));
        assert_eq!(
            classify_push_response(503, b"", Some("30")),
            PushOutcome::Retry {
                reason: "HTTP 503".into(),
                retry_after: Some(Duration::seconds(30))
            }
        );
        assert!(matches!(
            classify_push_response(401, b"", None),
            PushOutcome::Retry { .. }
        ));
    }

    #[test]
    fn retries_back_off_exponentially_with_a_cap() {
        assert_eq!(retry_delay(1, None, 0.0), Duration::seconds(2));
        assert_eq!(retry_delay(2, None, 0.0), Duration::seconds(4));
        assert_eq!(retry_delay(4, None, 0.0), Duration::seconds(16));
        assert_eq!(retry_delay(30, None, 0.0), MAX_RETRY_DELAY);
        assert_eq!(retry_delay(1, None, 1.0), Duration::milliseconds(2500));
        assert_eq!(
            retry_delay(1, Some(Duration::seconds(60)), 0.0),
            Duration::seconds(60)
        );
    }

    #[test]
    fn poll_requests_parse_every_rfc_8936_member() {
        assert_eq!(PollRequest::parse(b"").unwrap(), PollRequest::default());
        let request = PollRequest::parse(
            json!({
                "maxEvents": 10,
                "returnImmediately": true,
                "ack": ["a", "b"],
                "setErrs": {"c": {"err": "invalid_key", "description": "no"}}
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(request.max_events, Some(10));
        assert!(request.return_immediately);
        assert_eq!(request.ack, vec!["a", "b"]);
        assert_eq!(request.set_errs["c"].err, "invalid_key");
        assert_eq!(request.effective_max(5), 5);
        assert_eq!(PollRequest::default().effective_max(100), 100);
        for bad in [
            json!([]),
            json!({"maxEvents": -1}),
            json!({"ack": "a"}),
            json!({"setErrs": {"a": {"description": "no err"}}}),
            json!({"returnImmediately": "yes"}),
        ] {
            assert!(
                PollRequest::parse(bad.to_string().as_bytes()).is_err(),
                "{bad}"
            );
        }
        assert_eq!(
            poll_response(&[("j1".into(), "a.b.c".into())], true),
            json!({"sets": {"j1": "a.b.c"}, "moreAvailable": true})
        );
        assert_eq!(poll_response(&[], false), json!({"sets": {}}));
        assert_eq!(SET_ERROR_CODES.len(), 6);
    }

    #[test]
    fn a_poll_reports_on_no_more_sets_than_one_poll_returns() {
        let request = |acked: usize, refused: usize| {
            let ack: Vec<String> = (0..acked).map(|i| format!("a{i}")).collect();
            let errors: serde_json::Map<String, Value> = (0..refused)
                .map(|i| (format!("e{i}"), json!({ "err": "invalid_key" })))
                .collect();
            PollRequest::parse(
                json!({ "ack": ack, "setErrs": errors })
                    .to_string()
                    .as_bytes(),
            )
        };
        assert!(request(MAX_POLL_EVENTS, 0).is_ok());
        assert!(request(1, MAX_POLL_EVENTS - 1).is_ok());
        for (acked, refused) in [
            (MAX_POLL_EVENTS + 1, 0),
            (0, MAX_POLL_EVENTS + 1),
            (1, MAX_POLL_EVENTS),
        ] {
            assert!(request(acked, refused).is_err(), "{acked} {refused}");
        }
    }

    #[test]
    fn a_receivers_error_is_kept_short_and_printable() {
        let error = SetErrorBody {
            err: "e".repeat(5000),
            description: Some(format!("a\u{0}b\n{}", "d".repeat(5000))),
        };
        let summary = error.summary();
        assert_eq!(summary.chars().count(), 2 * MAX_ERROR_CHARS + 2);
        assert!(!summary.contains(char::is_control));
        let body = serde_json::to_vec(&error).unwrap();
        assert_eq!(
            classify_push_response(400, &body, None),
            PushOutcome::Rejected { reason: summary }
        );
    }
}
