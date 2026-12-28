//! Keycloak's representations of what a realm holds, and what each means
//! here: the rules the Admin API and an import share, so that both write what
//! the Admin API reads. Zero I/O.

pub mod client;
pub mod group;
pub mod identity_provider;
pub mod mapper;
pub mod profile;
pub mod role;
pub mod scope;
pub mod scope_mapping;
mod typed;
pub mod user;

pub use typed::{switch, type_fields, Kind};

use serde_json::{Map, Value};

/// Why a representation cannot be written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It is wrong.
    Invalid(String),
    /// It asks for what this server does not do.
    Unsupported(String),
    /// It repeats what may be there once.
    Conflict(String),
}

impl Refusal {
    fn invalid(message: impl Into<String>) -> Self {
        Refusal::Invalid(message.into())
    }

    fn unsupported(message: impl Into<String>) -> Self {
        Refusal::Unsupported(message.into())
    }

    pub fn message(&self) -> &str {
        match self {
            Refusal::Invalid(message)
            | Refusal::Unsupported(message)
            | Refusal::Conflict(message) => message,
        }
    }
}

/// The member `name` of `body`, when it is true or false
/// ([`type_fields`] makes it so).
pub fn flag(body: &Map<String, Value>, name: &str) -> Option<bool> {
    body.get(name).and_then(Value::as_bool)
}

/// The member `name` of `body`, when it is a string.
pub fn string<'a>(body: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    body.get(name).and_then(Value::as_str)
}
