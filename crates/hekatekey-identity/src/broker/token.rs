//! The answer of an upstream token endpoint: reading it, and keeping it for
//! an application to use the provider's API in the user's name.

use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Map, Value};

use super::BrokerError;

/// When the kept access token ends, in seconds since 1970: the member
/// Keycloak adds to what it keeps.
const EXPIRATION: &str = "accessTokenExpiration";

/// The members of a token response, which OAuth 2.0 sends as JSON and some
/// providers as a form.
pub fn parse_token_response(
    body: &[u8],
    content_type: Option<&str>,
) -> Result<Map<String, Value>, BrokerError> {
    let refused = || BrokerError::InvalidProfile("its token endpoint's answer is unknown".into());
    if let Ok(Value::Object(object)) = serde_json::from_slice(body) {
        return Ok(object);
    }
    let kind = content_type.unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let form = ["application/x-www-form-urlencoded", "text/plain"];
    if !form.iter().any(|known| kind.eq_ignore_ascii_case(known)) {
        return Err(refused());
    }
    let answer: Map<String, Value> = url::form_urlencoded::parse(body)
        .map(|(name, value)| (name.into_owned(), Value::String(value.into_owned())))
        .collect();
    if answer.contains_key("access_token") {
        Ok(answer)
    } else {
        Err(refused())
    }
}

fn seconds(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// `response`, received at `now`, as it is kept.
pub fn token_to_keep(mut response: Map<String, Value>, now: DateTime<Utc>) -> Map<String, Value> {
    // The provider does not decide this member.
    response.remove(EXPIRATION);
    let lifetime = seconds(response.get("expires_in")).filter(|s| *s > 0);
    // One too long to add never ends.
    let end = lifetime
        .and_then(Duration::try_seconds)
        .and_then(|lifetime| now.checked_add_signed(lifetime));
    if let Some(end) = end {
        response.insert(EXPIRATION.into(), json!(end.timestamp()));
    }
    response
}

/// The refresh token to use, if the access token in `kept` ends within
/// `margin` of `now`.
pub fn refresh_due(
    kept: &Map<String, Value>,
    now: DateTime<Utc>,
    margin: Duration,
) -> Option<&str> {
    let end = kept.get(EXPIRATION).and_then(Value::as_i64)?;
    let refresh = kept.get("refresh_token").and_then(Value::as_str)?;
    (end <= (now + margin).timestamp() && !refresh.is_empty()).then_some(refresh)
}

/// What to keep after a refresh answered `response`: a refresh token or an ID
/// token it does not repeat stays.
pub fn refreshed_token(
    kept: &Map<String, Value>,
    response: Map<String, Value>,
    now: DateTime<Utc>,
) -> Map<String, Value> {
    let mut next = token_to_keep(response, now);
    for name in ["refresh_token", "id_token"] {
        if let Some(value) = kept.get(name) {
            next.entry(name).or_insert_with(|| value.clone());
        }
    }
    next
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn an_answer_is_json_or_a_form() {
        let form = Some("application/x-www-form-urlencoded; charset=utf-8");
        let read = |body: &str, kind| parse_token_response(body.as_bytes(), kind);
        assert_eq!(
            read("access_token=a%20b&expires=5", form).unwrap(),
            object(json!({"access_token": "a b", "expires": "5"}))
        );
        assert!(read(r#"{"access_token":"a"}"#, form).is_ok());
        assert!(read(r#"{"access_token":"a"}"#, None).is_ok());
        for (body, kind) in [
            ("access_token=a", Some("text/html")),
            ("access_token=a", None),
            ("error=denied", form),
            ("[]", None),
        ] {
            assert!(read(body, kind).is_err(), "{body}");
        }
    }

    #[test]
    fn a_kept_token_is_refreshed_when_it_ends() {
        let now = Utc::now();
        let answer = json!({
            "access_token": "one", "refresh_token": "r", "id_token": "i",
            "expires_in": "60", "accessTokenExpiration": 1,
        });
        let kept = token_to_keep(object(answer), now);
        assert_eq!(kept[EXPIRATION], now.timestamp() + 60);
        let margin = Duration::seconds(5);
        assert_eq!(refresh_due(&kept, now, margin), None);
        let later = now + Duration::seconds(55);
        assert_eq!(refresh_due(&kept, later, margin), Some("r"));

        let next = refreshed_token(&kept, object(json!({"access_token": "two"})), later);
        assert_eq!(
            next,
            object(json!({"access_token": "two", "refresh_token": "r", "id_token": "i"}))
        );
        // No end is known: it is given as it is.
        assert_eq!(refresh_due(&next, later + Duration::days(9), margin), None);
        let forever = object(json!({"access_token": "a", "expires_in": i64::MAX}));
        assert!(!token_to_keep(forever, now).contains_key(EXPIRATION));
    }
}
