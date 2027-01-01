//! SCIM protocol errors (RFC 7644 §3.12): an HTTP status, an optional
//! `scimType` and a human-readable `detail`, rendered as the
//! `urn:ietf:params:scim:api:messages:2.0:Error` message.

use serde_json::{json, Value};

use super::ERROR_SCHEMA;

/// The `scimType` values of RFC 7644 §3.12, Table 9.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScimType {
    /// The filter syntax was invalid, or the operator is not allowed on
    /// the attribute's type.
    InvalidFilter,
    /// The filter yields more results than the server is willing to
    /// process.
    TooMany,
    /// One or more attribute values are already in use or reserved.
    Uniqueness,
    /// The attempted modification is not compatible with the target
    /// attribute's mutability or current state.
    Mutability,
    /// The request body structure was invalid or did not conform to the
    /// request schema.
    InvalidSyntax,
    /// The `path` attribute was invalid or malformed.
    InvalidPath,
    /// The path did not yield an attribute or attribute value that could be
    /// operated on.
    NoTarget,
    /// A required value was missing, or the value is not compatible with
    /// the attribute's type.
    InvalidValue,
    /// The requested SCIM protocol version is not supported.
    InvalidVers,
    /// The request cannot be completed because of sensitive information in
    /// the request URI.
    Sensitive,
}

impl ScimType {
    pub fn as_str(self) -> &'static str {
        match self {
            ScimType::InvalidFilter => "invalidFilter",
            ScimType::TooMany => "tooMany",
            ScimType::Uniqueness => "uniqueness",
            ScimType::Mutability => "mutability",
            ScimType::InvalidSyntax => "invalidSyntax",
            ScimType::InvalidPath => "invalidPath",
            ScimType::NoTarget => "noTarget",
            ScimType::InvalidValue => "invalidValue",
            ScimType::InvalidVers => "invalidVers",
            ScimType::Sensitive => "sensitive",
        }
    }
}

/// Optional Keycloak message key and parameters preserved for Keycloak Admin
/// API adapters without altering RFC 7644 JSON or inflating [`ScimError`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeycloakErrorMeta {
    pub key: &'static str,
    pub params: Vec<String>,
}

/// A SCIM error response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScimError {
    pub status: u16,
    pub scim_type: Option<ScimType>,
    pub detail: String,
    pub keycloak: Option<Box<KeycloakErrorMeta>>,
}

impl std::fmt::Display for ScimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.scim_type {
            Some(kind) => write!(f, "{} {}: {}", self.status, kind.as_str(), self.detail),
            None => write!(f, "{}: {}", self.status, self.detail),
        }
    }
}

impl std::error::Error for ScimError {}

impl ScimError {
    pub fn new(status: u16, scim_type: Option<ScimType>, detail: impl Into<String>) -> Self {
        ScimError {
            status,
            scim_type,
            detail: detail.into(),
            keycloak: None,
        }
    }

    /// Attach a Keycloak error message key and positional parameters for Admin
    /// API callers while keeping [`Self::to_json`] strictly RFC 7644 compliant.
    pub fn with_keycloak_error(mut self, key: Option<&'static str>, params: Vec<String>) -> Self {
        self.keycloak = key.map(|key| Box::new(KeycloakErrorMeta { key, params }));
        self
    }

    /// 400 with a `scimType`.
    pub fn bad_request(scim_type: ScimType, detail: impl Into<String>) -> Self {
        ScimError::new(400, Some(scim_type), detail)
    }

    pub fn invalid_filter(detail: impl Into<String>) -> Self {
        ScimError::bad_request(ScimType::InvalidFilter, detail)
    }

    pub fn invalid_path(detail: impl Into<String>) -> Self {
        ScimError::bad_request(ScimType::InvalidPath, detail)
    }

    pub fn invalid_value(detail: impl Into<String>) -> Self {
        ScimError::bad_request(ScimType::InvalidValue, detail)
    }

    pub fn invalid_syntax(detail: impl Into<String>) -> Self {
        ScimError::bad_request(ScimType::InvalidSyntax, detail)
    }

    pub fn mutability(detail: impl Into<String>) -> Self {
        ScimError::bad_request(ScimType::Mutability, detail)
    }

    pub fn no_target(detail: impl Into<String>) -> Self {
        ScimError::bad_request(ScimType::NoTarget, detail)
    }

    /// 409 `uniqueness` (RFC 7644 §3.3: a create or update that would
    /// duplicate a unique value).
    pub fn uniqueness(detail: impl Into<String>) -> Self {
        ScimError::new(409, Some(ScimType::Uniqueness), detail)
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        ScimError::new(404, None, detail)
    }

    pub fn unauthorized(detail: impl Into<String>) -> Self {
        ScimError::new(401, None, detail)
    }

    pub fn forbidden(detail: impl Into<String>) -> Self {
        ScimError::new(403, None, detail)
    }

    pub fn conflict(detail: impl Into<String>) -> Self {
        ScimError::new(409, None, detail)
    }

    pub fn precondition_failed() -> Self {
        ScimError::new(
            412,
            None,
            "the resource has changed on the server (its version no longer matches If-Match)",
        )
    }

    pub fn payload_too_large(detail: impl Into<String>) -> Self {
        ScimError::new(413, None, detail)
    }

    pub fn internal() -> Self {
        ScimError::new(500, None, "internal server error")
    }

    pub fn not_implemented(detail: impl Into<String>) -> Self {
        ScimError::new(501, None, detail)
    }

    /// The RFC 7644 §3.12 error message. `status` is a JSON string, as the
    /// RFC's schema requires.
    pub fn to_json(&self) -> Value {
        let mut body = json!({
            "schemas": [ERROR_SCHEMA],
            "status": self.status.to_string(),
            "detail": self.detail,
        });
        if let Some(kind) = self.scim_type {
            body["scimType"] = Value::String(kind.as_str().to_string());
        }
        body
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: rfc7644-3.12-b
    #[test]
    fn an_error_body_carries_the_schema_and_the_status_as_a_string() {
        let body = ScimError::invalid_filter("bad").to_json();
        assert_eq!(body["schemas"], json!([ERROR_SCHEMA]));
        assert_eq!(body["status"], json!("400"));
        assert_eq!(body["scimType"], json!("invalidFilter"));
        assert_eq!(body["detail"], json!("bad"));
        let body = ScimError::not_found("nope").to_json();
        assert!(body.get("scimType").is_none());
        assert_eq!(body["status"], json!("404"));
    }
}
