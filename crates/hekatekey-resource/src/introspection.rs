//! Token introspection (RFC 7662) from the resource's side: asking the
//! authorization server whether a token is active, with a cache.
//!
//! Introspection is what a resource uses when revocation must take effect
//! before a token's `exp`, or for tokens it cannot verify itself. Answers
//! are cached by the SHA-256 of the token (never the token itself) for at
//! most [`IntrospectionClient::with_cache_seconds`] — and an active answer
//! never past the token's own `exp` (RFC 7662 §4). An inactive answer is
//! cached too (a token never becomes active again), which keeps a flood of
//! garbage tokens from becoming a flood of introspection calls.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::Value;

use crate::jose::sha256_b64;
use crate::token::AccessToken;

/// Why introspection could not answer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntrospectionError {
    #[error("the introspection endpoint could not be reached")]
    Unreachable,
    #[error("the introspection endpoint refused this resource's credentials")]
    Unauthorized,
    #[error("the introspection response is not valid")]
    Invalid,
}

#[derive(Clone)]
struct Entry {
    token: Option<AccessToken>,
    until: i64,
}

/// A client of one introspection endpoint.
pub struct IntrospectionClient {
    endpoint: String,
    client_id: String,
    client_secret: String,
    http: reqwest::Client,
    cache_seconds: i64,
    capacity: usize,
    cache: Mutex<HashMap<String, Entry>>,
}

impl std::fmt::Debug for IntrospectionClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntrospectionClient")
            .field("endpoint", &self.endpoint)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// `application/x-www-form-urlencoded` encoding, as RFC 6749 §2.3.1 applies
/// to both halves of HTTP Basic client credentials.
fn form_encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => {
                (b as char).to_string()
            }
            b' ' => "+".to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

impl IntrospectionClient {
    /// A client of `endpoint` authenticating with HTTP Basic.
    pub fn new(
        endpoint: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        http: reqwest::Client,
    ) -> Self {
        IntrospectionClient {
            endpoint: endpoint.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            http,
            cache_seconds: 30,
            capacity: 10_000,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Cache answers for at most this long (0 disables the cache).
    pub fn with_cache_seconds(mut self, seconds: i64) -> Self {
        self.cache_seconds = seconds.max(0);
        self
    }

    /// The claims of `token` when it is active, `None` when not.
    pub async fn introspect(
        &self,
        token: &str,
        now: i64,
    ) -> Result<Option<AccessToken>, IntrospectionError> {
        let key = sha256_b64(token.as_bytes());
        if let Some(entry) = self.cache.lock().expect("introspection cache").get(&key) {
            if entry.until > now {
                return Ok(entry.token.clone());
            }
        }
        let response = self
            .http
            .post(&self.endpoint)
            .basic_auth(
                form_encode(&self.client_id),
                Some(form_encode(&self.client_secret)),
            )
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&[("token", token), ("token_type_hint", "access_token")])
            .send()
            .await
            .map_err(|_| IntrospectionError::Unreachable)?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED
            || response.status() == reqwest::StatusCode::FORBIDDEN
        {
            return Err(IntrospectionError::Unauthorized);
        }
        if !response.status().is_success() {
            return Err(IntrospectionError::Unreachable);
        }
        let body: Value = response
            .json()
            .await
            .map_err(|_| IntrospectionError::Invalid)?;
        let (token, until) = interpret(body, now, self.cache_seconds)?;
        if self.cache_seconds > 0 {
            let mut cache = self.cache.lock().expect("introspection cache");
            if cache.len() >= self.capacity {
                cache.retain(|_, entry| entry.until > now);
            }
            if cache.len() < self.capacity {
                cache.insert(
                    key,
                    Entry {
                        token: token.clone(),
                        until,
                    },
                );
            }
        }
        Ok(token)
    }
}

/// An introspection response as an [`AccessToken`] (when active), and how
/// long it may be cached: never past `exp` (RFC 7662 §4).
pub fn interpret(
    body: Value,
    now: i64,
    cache_seconds: i64,
) -> Result<(Option<AccessToken>, i64), IntrospectionError> {
    let Value::Object(claims) = body else {
        return Err(IntrospectionError::Invalid);
    };
    let active = claims
        .get("active")
        .and_then(Value::as_bool)
        .ok_or(IntrospectionError::Invalid)?;
    if !active {
        return Ok((None, now + cache_seconds));
    }
    let token = AccessToken::from_claims(claims).map_err(|_| IntrospectionError::Invalid)?;
    if token.exp <= now {
        return Ok((None, now + cache_seconds));
    }
    let until = (now + cache_seconds).min(token.exp);
    Ok((Some(token), until))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // req: rfc7662-4-m
    #[test]
    fn an_active_answer_is_never_cached_past_the_token_exp() {
        let now = 1_000;
        let (token, until) = interpret(
            json!({ "active": true, "iss": "i", "sub": "s", "exp": now + 10, "scope": "a b" }),
            now,
            60,
        )
        .unwrap();
        assert!(token.unwrap().has_scope("b"));
        assert_eq!(until, now + 10, "capped at exp, not now + 60");
        let (_, until) = interpret(
            json!({ "active": true, "iss": "i", "sub": "s", "exp": now + 600 }),
            now,
            60,
        )
        .unwrap();
        assert_eq!(until, now + 60);
    }

    #[test]
    fn inactive_expired_and_malformed_answers() {
        let (token, _) = interpret(json!({ "active": false }), 0, 30).unwrap();
        assert!(token.is_none());
        let (token, _) = interpret(
            json!({ "active": true, "iss": "i", "sub": "s", "exp": 5 }),
            10,
            30,
        )
        .unwrap();
        assert!(token.is_none(), "expired by our clock");
        assert!(interpret(json!({ "scope": "a" }), 0, 30).is_err());
        assert!(interpret(json!([]), 0, 30).is_err());
    }

    #[test]
    fn basic_credentials_are_form_encoded() {
        assert_eq!(form_encode("a b:c/é"), "a+b%3Ac%2F%C3%A9");
    }
}
