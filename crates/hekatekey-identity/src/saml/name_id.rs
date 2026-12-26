//! Which `NameID` a user has at a Service Provider, as Keycloak answers it:
//! the user name for `unspecified`, the email, a new value at each sign-in
//! for `transient`, and one per user and client for `persistent`.

use uuid::Uuid;

use super::models::SamlServiceProvider;
use super::{
    SamlError, NAMEID_FORMAT_EMAIL, NAMEID_FORMAT_PERSISTENT, NAMEID_FORMAT_TRANSIENT,
    NAMEID_FORMAT_UNSPECIFIED,
};

pub const FORMATS: [&str; 4] = [
    NAMEID_FORMAT_UNSPECIFIED,
    NAMEID_FORMAT_EMAIL,
    NAMEID_FORMAT_TRANSIENT,
    NAMEID_FORMAT_PERSISTENT,
];

/// The user attributes persistent identifiers are kept in, as in Keycloak:
/// followed by `.` and the client's entity id, or `*` for every client.
pub const PERSISTENT_ATTRIBUTE: &str = "saml.persistent.name.id.for";

/// The format of the answer: the one asked for, unless the client imposes
/// its own.
pub fn answer_format(sp: &SamlServiceProvider, asked: Option<&str>) -> Result<String, SamlError> {
    match asked {
        Some(asked) if !sp.settings.force_name_id_format => {
            if FORMATS.contains(&asked) {
                Ok(asked.to_string())
            } else {
                Err(SamlError::InvalidRequest(format!(
                    "unsupported NameID format {asked:?}"
                )))
            }
        }
        _ => Ok(sp.name_id_format.clone()),
    }
}

/// The attribute of the identifier `entity_id` knows a user by.
pub fn persistent_attribute(entity_id: &str) -> String {
    format!("{PERSISTENT_ATTRIBUTE}.{entity_id}")
}

/// A value nobody can trace to the user (`G-` for "generated", as Keycloak
/// writes it).
pub fn generated() -> String {
    format!("G-{}", Uuid::new_v4())
}
