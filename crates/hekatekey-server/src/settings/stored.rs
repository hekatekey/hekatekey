//! Reading settings back from the database.
//!
//! What an administrator submits is parsed strictly (`parse_global`): a
//! field nobody knows is a typo. What is already stored may have been
//! written by another version of the server, so there an unknown field is
//! ignored, and the operator told once. A field this version does know must
//! still hold a valid value.

use hekatekey_identity::custom_domain::CUSTOM_DOMAIN;
use std::collections::HashSet;
use std::sync::Mutex;

use serde::de::DeserializeOwned;
use serde_json::Value;
use serde_path_to_error::{Path, Segment};
use uuid::Uuid;

/// Global fields that moved to `hekatekey.toml`, and the key they moved to.
const MOVED: [(&str, &str); 6] = [
    ("ssf.push.trustedCertificates", "outbound.trusted_ca_paths"),
    (
        "ssf.push.allowedPrivateHosts",
        "outbound.allowed_private_hosts",
    ),
    (
        "logout.backchannel.trustedCertificates",
        "outbound.trusted_ca_paths",
    ),
    (
        "logout.backchannel.allowedPrivateHosts",
        "outbound.allowed_private_hosts",
    ),
    (
        "ciba.notification.trustedCertificates",
        "outbound.trusted_ca_paths",
    ),
    (
        "ciba.notification.allowedPrivateHosts",
        "outbound.allowed_private_hosts",
    ),
];

/// A stored document, and the paths of the fields in it that were ignored.
pub(crate) fn load_stored<T: DeserializeOwned>(
    document: &Value,
) -> Result<(T, Vec<String>), serde_json::Error> {
    let mut document = document.clone();
    let mut ignored = Vec::new();
    loop {
        // The types refuse unknown fields one at a time: drop the field
        // refused and try again.
        let error = match serde_path_to_error::deserialize(&document) {
            Ok(parsed) => return Ok((parsed, ignored)),
            Err(error) => error,
        };
        let unknown = error.inner().to_string().starts_with("unknown field ");
        if !unknown || !remove(&mut document, error.path()) {
            return Err(error.into_inner());
        }
        ignored.push(error.path().to_string());
    }
}

/// Remove the object member at `path`; whether there was one.
fn remove(document: &mut Value, path: &Path) -> bool {
    let segments: Vec<&Segment> = path.iter().collect();
    let Some((Segment::Map { key: field }, parents)) = segments.split_last() else {
        return false;
    };
    let mut target = document;
    for segment in parents {
        let next = match segment {
            Segment::Map { key } => target.get_mut(key),
            Segment::Seq { index } => target.get_mut(index),
            _ => None,
        };
        match next {
            Some(next) => target = next,
            None => return false,
        }
    }
    target
        .as_object_mut()
        .is_some_and(|object| object.remove(field).is_some())
}

/// A stored field that has no effect.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct IgnoredField {
    /// `None`: the global settings.
    pub organization: Option<Uuid>,
    pub path: String,
}

impl IgnoredField {
    /// The configuration file key that does what the field did.
    fn moved_to(&self) -> Option<&'static str> {
        MOVED
            .iter()
            .find(|(path, _)| self.organization.is_none() && *path == self.path)
            .map(|(_, key)| *key)
    }

    fn warn(&self) {
        let scope = match self.organization {
            Some(org_id) => format!("organization {org_id}"),
            None => "global".to_string(),
        };
        match self.moved_to() {
            Some(key) => tracing::warn!(
                %scope,
                field = %self.path,
                replaced_by = key,
                "a stored setting is ignored: it is now a key of the configuration file"
            ),
            None if self.path == CUSTOM_DOMAIN => tracing::warn!(
                %scope,
                field = %self.path,
                "a stored setting is ignored: other organizations have the same domain, and it \
                 has to be removed from all but one"
            ),
            None => tracing::warn!(
                %scope,
                field = %self.path,
                "a stored setting is ignored: this version does not know it"
            ),
        }
    }
}

/// The ignored fields already warned about, so that a refresh every few
/// seconds does not repeat them.
#[derive(Default)]
pub(crate) struct IgnoredFields(Mutex<HashSet<IgnoredField>>);

impl IgnoredFields {
    pub(crate) fn warn_about(&self, current: &[IgnoredField]) {
        for field in self.fresh(current) {
            field.warn();
        }
    }

    /// Those of `current` that the previous reading did not have.
    fn fresh<'a>(&self, current: &'a [IgnoredField]) -> Vec<&'a IgnoredField> {
        let mut known = self.0.lock().expect("ignored settings lock");
        let fresh = current.iter().filter(|f| !known.contains(f)).collect();
        *known = current.iter().cloned().collect();
        fresh
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::settings::{parse_global, GlobalSettings, OrganizationSettings};

    #[test]
    fn unknown_fields_are_dropped_wherever_they_are() {
        let document = json!({
            "sessionTtlHours": 5,
            "fromTheFuture": {"a": 1},
            "ssf": {"enabled": true, "push": {"timeoutMs": 700, "allowedPrivateHosts": ["x"]}},
        });
        let (parsed, mut ignored) = load_stored::<GlobalSettings>(&document).unwrap();
        ignored.sort();
        assert_eq!(ignored, ["fromTheFuture", "ssf.push.allowedPrivateHosts",]);
        assert_eq!(parsed.session_ttl_hours, 5);
        assert!(parsed.ssf.enabled);
        assert_eq!(parsed.ssf.push.timeout_ms, 700);
        // As submitted, the same document is refused.
        assert!(parse_global(&document).is_err());

        // Inside a list too.
        let (parsed, ignored) = load_stored::<OrganizationSettings>(&json!({
            "accessTokenTtlSeconds": 120,
            "jwtBearerIssuers": [
                {"issuer": "https://a.example", "jwksUri": "https://a.example/jwks", "new": 1}
            ],
        }))
        .unwrap();
        assert_eq!(parsed.access_token_ttl_seconds, Some(120));
        assert_eq!(parsed.jwt_bearer_issuers.map(|list| list.len()), Some(1));
        assert_eq!(ignored, ["jwtBearerIssuers[0].new"]);
    }

    #[test]
    fn a_known_field_with_an_invalid_value_stays_an_error() {
        for document in [
            json!({"signup": 3}),
            json!({"unknown": 1, "sessionTtlHours": "unknown field `x`"}),
            json!({"ssf": {"push": {"timeoutMs": [], "unknown": 1}}}),
            json!("signup"),
        ] {
            assert!(
                load_stored::<GlobalSettings>(&document).is_err(),
                "{document}"
            );
        }
    }

    #[test]
    fn every_moved_field_is_unknown_now_and_names_its_replacement() {
        for (path, key) in MOVED {
            let mut document = json!([]);
            for part in path.rsplit('.') {
                document = json!({ part: document });
            }
            let (_, ignored) = load_stored::<GlobalSettings>(&document).unwrap();
            assert_eq!(ignored, [path]);
            let field = |organization| IgnoredField {
                organization,
                path: path.to_string(),
            };
            assert_eq!(field(None).moved_to(), Some(key));
            assert_eq!(field(Some(Uuid::nil())).moved_to(), None);
        }
    }

    #[test]
    fn a_field_is_reported_once_while_it_stays() {
        let field = |path: &str| IgnoredField {
            organization: None,
            path: path.to_string(),
        };
        let (a, b) = (field("a"), field("b"));
        let ignored = IgnoredFields::default();
        assert_eq!(ignored.fresh(std::slice::from_ref(&a)), [&a]);
        assert!(ignored.fresh(std::slice::from_ref(&a)).is_empty());
        assert_eq!(ignored.fresh(&[a.clone(), b.clone()]), [&b]);
        assert!(ignored.fresh(&[]).is_empty());
        // Written again after it was gone.
        assert_eq!(ignored.fresh(std::slice::from_ref(&a)), [&a]);
    }
}
