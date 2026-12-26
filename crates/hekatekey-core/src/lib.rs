//! The error type every Hekatekey crate returns.
//!
//! Five variants, each with a fixed HTTP-shaped status (see
//! [`Error::status_code`]). Storage traits in `hekatekey-identity` return it
//! directly; the HTTP layer in `hekatekey-server` maps it onto a response.
//! Add a variant when a real caller needs one, not preemptively.

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

/// What went wrong, shaped by who can do something about it.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// The caller is not allowed to do this (403).
    #[error("Forbidden: {0}")]
    Forbidden(String),

    /// The input is wrong (400). `field` may be empty when the problem is
    /// not about one field.
    #[error("Validation error on field '{field}': {message}")]
    Validation { field: String, message: String },

    /// No such thing (404). Also what a caller gets for something that
    /// exists in another organization: the two must be indistinguishable.
    #[error("{entity} not found: {id}")]
    NotFound { entity: &'static str, id: String },

    /// What is there already, or was changed meanwhile, stands in the way
    /// (409).
    #[error("Conflict: {0}")]
    Conflict(String),

    /// A bug or an invariant that did not hold (500).
    #[error("Internal server error: {0}")]
    Internal(String),

    /// The database failed (500). The message is for logs, never for a
    /// response body.
    #[error("Database error: {0}")]
    Database(String),
}

impl Error {
    /// The HTTP status this error maps onto.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Forbidden(_) => 403,
            Self::Validation { .. } => 400,
            Self::NotFound { .. } => 404,
            Self::Conflict(_) => 409,
            Self::Internal(_) | Self::Database(_) => 500,
        }
    }

    /// A stable machine-readable code.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Forbidden(_) => "FORBIDDEN",
            Self::Validation { .. } => "VALIDATION_ERROR",
            Self::NotFound { .. } => "RESOURCE_NOT_FOUND",
            Self::Conflict(_) => "CONFLICT",
            Self::Internal(_) => "INTERNAL_SERVER_ERROR",
            Self::Database(_) => "DATABASE_ERROR",
        }
    }

    /// Whether this is a [`Error::NotFound`].
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound { .. })
    }

    /// A [`Error::Validation`] not tied to one field.
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::Validation {
            field: String::new(),
            message: message.into(),
        }
    }

    /// A [`Error::Validation`] about `field`.
    pub fn invalid(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Validation {
            field: field.into(),
            message: message.into(),
        }
    }

    pub fn not_found(resource: &'static str, id: impl Into<String>) -> Self {
        Self::NotFound {
            entity: resource,
            id: id.into(),
        }
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden(message.into())
    }
}

/// Convenience alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes_follow_the_variant() {
        assert_eq!(Error::bad_request("x").status_code(), 400);
        assert_eq!(Error::invalid("email", "x").status_code(), 400);
        assert_eq!(Error::not_found("User", "1").status_code(), 404);
        assert_eq!(Error::forbidden("x").status_code(), 403);
        assert_eq!(Error::Internal("x".into()).status_code(), 500);
        assert_eq!(Error::Database("x".into()).status_code(), 500);
    }

    #[test]
    fn not_found_names_the_entity_and_id() {
        let e = Error::not_found("Organization", "42");
        assert!(e.is_not_found());
        assert_eq!(e.to_string(), "Organization not found: 42");
        assert_eq!(e.error_code(), "RESOURCE_NOT_FOUND");
    }
}
