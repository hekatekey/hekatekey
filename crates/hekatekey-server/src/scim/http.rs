//! Request and response plumbing shared by every SCIM route: SCIM error
//! bodies (RFC 7644 §3.12) as responses, reading JSON bodies (UTF-8, size
//! limited), the `application/scim+json` media type (§8.1), entity tags
//! (§3.14), and the query string.

use std::collections::HashMap;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hekatekey_identity::scim::{ScimError, SCIM_MEDIA_TYPE};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::REALM;

/// Largest body of any SCIM request but `/Bulk` (whose limit is the
/// `scim.bulk.maxPayloadBytes` setting).
pub(crate) const MAX_BODY_BYTES: usize = 1024 * 1024;

/// A failed SCIM request: the error, and for a 401 the challenge.
#[derive(Debug)]
pub(crate) struct Failure {
    pub error: ScimError,
    pub challenge: Option<String>,
}

impl From<ScimError> for Failure {
    fn from(error: ScimError) -> Self {
        Failure {
            error,
            challenge: None,
        }
    }
}

impl Failure {
    /// 401 without a credential: which scheme to use.
    pub fn unauthenticated() -> Self {
        Failure {
            error: ScimError::unauthorized("authentication required: send a bearer token"),
            challenge: Some(format!("Bearer realm=\"{REALM}\"")),
        }
    }

    /// 401 for a credential that is not (or no longer) valid here.
    pub fn invalid_token() -> Self {
        Failure {
            error: ScimError::unauthorized("the bearer token is invalid, expired or revoked"),
            challenge: Some(format!(
                "Bearer realm=\"{REALM}\", error=\"invalid_token\", \
                 error_description=\"the bearer token is invalid, expired or revoked\""
            )),
        }
    }

    /// 403 for a credential without the `scim` scope.
    pub fn insufficient_scope(scope: &str) -> Self {
        Failure {
            error: ScimError::forbidden(format!("this credential lacks the `{scope}` scope")),
            challenge: Some(format!(
                "Bearer realm=\"{REALM}\", error=\"insufficient_scope\", scope=\"{scope}\""
            )),
        }
    }
}

fn scim_json(status: StatusCode, body: &Value) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(SCIM_MEDIA_TYPE),
    );
    response
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = scim_json(status, &self.error.to_json());
        let challenge = self.challenge.or_else(|| {
            (status == StatusCode::UNAUTHORIZED).then(|| format!("Bearer realm=\"{REALM}\""))
        });
        if let Some(value) = challenge.and_then(|c| HeaderValue::from_str(&c).ok()) {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, value);
        }
        response
    }
}

/// A logged 500 that tells the client nothing about the cause.
pub(crate) fn internal(context: &str, e: impl std::fmt::Display) -> ScimError {
    tracing::error!(error = %e, "scim: {context}");
    ScimError::internal()
}

/// A successful SCIM response.
#[derive(Debug)]
pub(crate) struct Reply {
    pub status: StatusCode,
    pub body: Option<Value>,
    pub etag: Option<String>,
    /// `Location` (201 only).
    pub location: Option<String>,
    /// `Content-Location`, equal to the resource's `meta.location`.
    pub content_location: Option<String>,
}

impl Reply {
    pub fn json(body: Value) -> Self {
        Reply {
            status: StatusCode::OK,
            body: Some(body),
            etag: None,
            location: None,
            content_location: None,
        }
    }

    /// A single resource: its ETag and `Content-Location` come with it.
    pub fn resource(status: StatusCode, body: Value, etag: String, location: String) -> Self {
        Reply {
            status,
            body: Some(body),
            etag: Some(etag),
            location: (status == StatusCode::CREATED).then(|| location.clone()),
            content_location: Some(location),
        }
    }

    pub fn no_content() -> Self {
        Reply {
            status: StatusCode::NO_CONTENT,
            body: None,
            etag: None,
            location: None,
            content_location: None,
        }
    }

    /// 304 for a conditional GET whose entity tag still matches.
    pub fn not_modified(etag: String) -> Self {
        Reply {
            status: StatusCode::NOT_MODIFIED,
            body: None,
            etag: Some(etag),
            location: None,
            content_location: None,
        }
    }
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        let mut response = match &self.body {
            Some(body) => scim_json(self.status, body),
            None => self.status.into_response(),
        };
        let headers = response.headers_mut();
        for (name, value) in [
            (header::ETAG, self.etag),
            (header::LOCATION, self.location),
            (header::CONTENT_LOCATION, self.content_location),
        ] {
            if let Some(value) = value.and_then(|v| HeaderValue::from_str(&v).ok()) {
                headers.insert(name, value);
            }
        }
        response
    }
}

pub(crate) type ScimResult = Result<Reply, Failure>;

/// Read a JSON body of at most `limit` bytes. Anything but UTF-8 JSON is
/// 400 `invalidSyntax`; a `charset` other than UTF-8 is refused.
pub(crate) async fn read_json(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    too_large: impl FnOnce() -> ScimError,
) -> Result<Value, ScimError> {
    if let Some(content_type) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    {
        let charset = content_type
            .split(';')
            .skip(1)
            .filter_map(|param| param.split_once('='))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case("charset"))
            .map(|(_, value)| value.trim().trim_matches('"').to_ascii_lowercase());
        if charset.is_some_and(|c| c != "utf-8" && c != "utf8") {
            return Err(ScimError::new(
                415,
                None,
                "SCIM bodies are UTF-8 JSON (application/scim+json)",
            ));
        }
    }
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|length| length > limit) {
        return Err(too_large());
    }
    let bytes = axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| too_large())?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| ScimError::invalid_syntax("the body is not UTF-8"))?;
    serde_json::from_str(text).map_err(|e| ScimError::invalid_syntax(format!("invalid JSON: {e}")))
}

/// The default `too_large` for ordinary requests.
pub(crate) fn body_too_large() -> ScimError {
    ScimError::payload_too_large(format!("the request body exceeds {MAX_BODY_BYTES} bytes"))
}

/// The query string as a map (percent-decoded; a repeated name keeps its
/// last value).
pub(crate) fn query_map(raw: Option<&str>) -> HashMap<String, String> {
    url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// The weak entity tag of a representation (RFC 7643 §3.1 `meta.version`):
/// a digest of its JSON, so any change anywhere changes it.
pub(crate) fn entity_tag(representation: &Value) -> String {
    let digest = Sha256::digest(representation.to_string().as_bytes());
    let hex: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
    format!("W/\"{hex}\"")
}

fn opaque(tag: &str) -> &str {
    tag.trim().trim_start_matches("W/").trim_matches('"')
}

/// Whether an `If-Match`/`If-None-Match` value names `etag` (or is `*`).
/// Comparison is weak (RFC 9110 §8.8.3.2): SCIM versions are weak tags.
pub(crate) fn tag_matches(header_value: &str, etag: &str) -> bool {
    header_value
        .split(',')
        .map(str::trim)
        .any(|tag| tag == "*" || opaque(tag) == opaque(etag))
}

pub(crate) fn if_match(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

pub(crate) fn if_none_match(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Middleware: answer `application/json` instead of
/// `application/scim+json` to a client that accepts only the former
/// (RFC 7644 §3.8 — both are supported).
pub(crate) async fn negotiate(request: Request, next: Next) -> Response {
    let accept = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);
    let mut response = next.run(request).await;
    let wants_plain_json = accept.is_some_and(|accept| {
        !accept.contains("application/scim+json")
            && !accept.contains("*/*")
            && !accept.contains("application/*")
            && accept.contains("application/json")
    });
    if wants_plain_json {
        let is_scim = response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes() == SCIM_MEDIA_TYPE.as_bytes());
        if is_scim {
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // req: rfc7643-3.1-o
    #[test]
    fn entity_tags_are_weak_and_change_with_the_representation() {
        let a = entity_tag(&json!({ "id": "1", "userName": "a" }));
        let b = entity_tag(&json!({ "id": "1", "userName": "b" }));
        assert!(a.starts_with("W/\"") && a.ends_with('"'));
        assert_ne!(a, b);
        assert!(tag_matches(&a, &a));
        assert!(tag_matches(&a.replace("W/", ""), &a), "weak comparison");
        assert!(tag_matches(&format!("\"x\", {a}"), &a));
        assert!(tag_matches("*", &a));
        assert!(!tag_matches(&b, &a));
    }

    #[test]
    fn query_strings_decode() {
        let map = query_map(Some("filter=userName%20eq%20%22a%2Bb%22&count=5"));
        assert_eq!(map["filter"], "userName eq \"a+b\"");
        assert_eq!(map["count"], "5");
        assert!(query_map(None).is_empty());
    }
}
