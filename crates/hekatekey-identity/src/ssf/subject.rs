//! Subject identifiers (RFC 9493, plus the formats SSF 1.0 §3 adds) and
//! the rules for which events a stream's subjects select.
//!
//! [`SubjectIdentifier`] is a validated JSON object: a known `format` and
//! exactly the members that format defines (RFC 9493 §3: no member a
//! format does not describe). [`render_sub_id`] turns an event's
//! [`EventSubject`] into the `sub_id` of a SET in the deployment's
//! [`SubjectFormat`]; [`EventAliases`] is every identifier an event's
//! subject is known by, which [`SubjectRules`] matches a stream's added
//! and removed subjects against (SSF 1.0 §8.1.3.1).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::security_event::EventSubject;

/// Formats this module accepts. The RFC 9493 registry plus SSF 1.0 §3.5's
/// `jwt_id`, `saml_assertion_id` and `ip-addresses`, and `complex`.
pub const KNOWN_FORMATS: [&str; 12] = [
    "account",
    "email",
    "iss_sub",
    "opaque",
    "phone_number",
    "did",
    "uri",
    "aliases",
    "jwt_id",
    "saml_assertion_id",
    "ip-addresses",
    "complex",
];

/// Complex subject members SSF 1.0 §3.3 defines.
pub const COMPLEX_MEMBERS: [&str; 7] = [
    "user",
    "device",
    "session",
    "application",
    "tenant",
    "org_unit",
    "group",
];

/// Maximum identifiers inside an `aliases` subject identifier.
pub const MAX_ALIASES_IDENTIFIERS: usize = 16;

/// Maximum addresses inside an `ip-addresses` subject identifier.
pub const MAX_IP_ADDRESSES: usize = 32;

/// Maximum byte length of a canonical serialized subject identifier key.
/// Keeps B-tree index entries well under PostgreSQL's page limit and caps
/// document/index size across storage backends.
pub const MAX_SUBJECT_KEY_BYTES: usize = 1024;

/// Why a subject identifier was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubjectError {
    #[error("a subject identifier must be a JSON object")]
    NotAnObject,
    #[error("a subject identifier needs a string `format`")]
    MissingFormat,
    #[error("unknown subject identifier format `{0}`")]
    UnknownFormat(String),
    #[error("format `{format}` requires the string member `{member}`")]
    MissingMember {
        format: String,
        member: &'static str,
    },
    #[error("format `{format}` does not define the member `{member}`")]
    UnexpectedMember { format: String, member: String },
    #[error("`{0}` is not valid for its format")]
    InvalidValue(&'static str),
    #[error("a complex subject needs at least one member")]
    EmptyComplex,
    #[error("subject identifier exceeds maximum size of {0} bytes")]
    TooLarge(usize),
}

/// The members `format` requires (all strings, except where noted), and
/// the ones it allows.
fn members_of(format: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    Some(match format {
        "account" => (&["uri"], &[]),
        "email" => (&["email"], &[]),
        "iss_sub" => (&["iss", "sub"], &[]),
        "opaque" => (&["id"], &[]),
        "phone_number" => (&["phone_number"], &[]),
        "did" => (&["url"], &[]),
        "uri" => (&["uri"], &[]),
        "jwt_id" => (&["iss", "jti"], &[]),
        "saml_assertion_id" => (&["issuer", "assertion_id"], &[]),
        // `aliases`, `ip-addresses` and `complex` are checked by hand.
        "aliases" | "ip-addresses" | "complex" => (&[], &[]),
        _ => return None,
    })
}

/// A validated subject identifier. Compares by value; [`Self::key`] is a
/// canonical string form for storage and deduplication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Value", into = "Value")]
pub struct SubjectIdentifier(Map<String, Value>);

impl TryFrom<Value> for SubjectIdentifier {
    type Error = SubjectError;

    fn try_from(value: Value) -> Result<Self, SubjectError> {
        SubjectIdentifier::parse(value)
    }
}

impl From<SubjectIdentifier> for Value {
    fn from(subject: SubjectIdentifier) -> Value {
        Value::Object(subject.0)
    }
}

fn required_string<'a>(
    map: &'a Map<String, Value>,
    format: &str,
    member: &'static str,
) -> Result<&'a str, SubjectError> {
    map.get(member)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| SubjectError::MissingMember {
            format: format.to_string(),
            member,
        })
}

impl SubjectIdentifier {
    /// Validate `value` (see the module doc comment).
    pub fn parse(value: Value) -> Result<Self, SubjectError> {
        let Value::Object(map) = value else {
            return Err(SubjectError::NotAnObject);
        };
        Self::check(&map, true)?;
        let parsed = SubjectIdentifier(map);
        if parsed.key().len() > MAX_SUBJECT_KEY_BYTES {
            return Err(SubjectError::TooLarge(MAX_SUBJECT_KEY_BYTES));
        }
        Ok(parsed)
    }

    fn check(map: &Map<String, Value>, allow_complex: bool) -> Result<(), SubjectError> {
        let format = map
            .get("format")
            .and_then(Value::as_str)
            .ok_or(SubjectError::MissingFormat)?
            .to_string();
        let unexpected = |member: &str| SubjectError::UnexpectedMember {
            format: format.clone(),
            member: member.to_string(),
        };
        match format.as_str() {
            "complex" if allow_complex => {
                let mut any = false;
                for (member, value) in map {
                    if member == "format" {
                        continue;
                    }
                    if !COMPLEX_MEMBERS.contains(&member.as_str()) {
                        return Err(unexpected(member));
                    }
                    let Value::Object(inner) = value else {
                        return Err(SubjectError::NotAnObject);
                    };
                    Self::check(inner, false)?;
                    any = true;
                }
                if !any {
                    return Err(SubjectError::EmptyComplex);
                }
            }
            "complex" => return Err(SubjectError::UnknownFormat(format)),
            "aliases" => {
                for member in map.keys() {
                    if member != "format" && member != "identifiers" {
                        return Err(unexpected(member));
                    }
                }
                let identifiers = map
                    .get("identifiers")
                    .and_then(Value::as_array)
                    .filter(|items| !items.is_empty())
                    .ok_or(SubjectError::MissingMember {
                        format: format.clone(),
                        member: "identifiers",
                    })?;
                if identifiers.len() > MAX_ALIASES_IDENTIFIERS {
                    return Err(SubjectError::InvalidValue("identifiers"));
                }
                for item in identifiers {
                    let Value::Object(inner) = item else {
                        return Err(SubjectError::NotAnObject);
                    };
                    if inner.get("format").and_then(Value::as_str) == Some("aliases") {
                        return Err(SubjectError::InvalidValue("identifiers"));
                    }
                    Self::check(inner, false)?;
                }
            }
            "ip-addresses" => {
                for member in map.keys() {
                    if member != "format" && member != "ip-addresses" {
                        return Err(unexpected(member));
                    }
                }
                let addresses = map
                    .get("ip-addresses")
                    .and_then(Value::as_array)
                    .filter(|items| !items.is_empty())
                    .ok_or(SubjectError::MissingMember {
                        format: format.clone(),
                        member: "ip-addresses",
                    })?;
                if addresses.len() > MAX_IP_ADDRESSES {
                    return Err(SubjectError::InvalidValue("ip-addresses"));
                }
                for address in addresses {
                    let valid = address
                        .as_str()
                        .is_some_and(|raw| raw.parse::<std::net::IpAddr>().is_ok());
                    if !valid {
                        return Err(SubjectError::InvalidValue("ip-addresses"));
                    }
                }
            }
            other => {
                let (required, optional) =
                    members_of(other).ok_or_else(|| SubjectError::UnknownFormat(format.clone()))?;
                for member in required {
                    required_string(map, &format, member)?;
                }
                for member in map.keys() {
                    if member != "format"
                        && !required.contains(&member.as_str())
                        && !optional.contains(&member.as_str())
                    {
                        return Err(unexpected(member));
                    }
                }
                if other == "email" && !required_string(map, &format, "email")?.contains('@') {
                    return Err(SubjectError::InvalidValue("email"));
                }
            }
        }
        Ok(())
    }

    /// `{"format": "email", "email": ...}`.
    pub fn email(email: &str) -> Self {
        Self::build([("format", "email"), ("email", email)])
    }

    /// `{"format": "iss_sub", "iss": ..., "sub": ...}`.
    pub fn iss_sub(iss: &str, sub: &str) -> Self {
        Self::build([("format", "iss_sub"), ("iss", iss), ("sub", sub)])
    }

    /// `{"format": "opaque", "id": ...}`.
    pub fn opaque(id: &str) -> Self {
        Self::build([("format", "opaque"), ("id", id)])
    }

    /// A complex subject of `members` (`user`, `session`, `tenant`, ...).
    pub fn complex(members: impl IntoIterator<Item = (&'static str, SubjectIdentifier)>) -> Self {
        let mut map = Map::new();
        map.insert("format".into(), "complex".into());
        for (name, member) in members {
            map.insert(name.into(), Value::Object(member.0));
        }
        SubjectIdentifier(map)
    }

    fn build<const N: usize>(pairs: [(&str, &str); N]) -> Self {
        SubjectIdentifier(
            pairs
                .into_iter()
                .map(|(key, value)| (key.to_string(), Value::from(value)))
                .collect(),
        )
    }

    pub fn format(&self) -> &str {
        self.0
            .get("format")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    pub fn is_complex(&self) -> bool {
        self.format() == "complex"
    }

    /// A complex subject's member `name`.
    pub fn member(&self, name: &str) -> Option<SubjectIdentifier> {
        match self.0.get(name) {
            Some(Value::Object(inner)) if self.is_complex() => {
                Some(SubjectIdentifier(inner.clone()))
            }
            _ => None,
        }
    }

    pub fn as_value(&self) -> Value {
        Value::Object(self.0.clone())
    }

    /// The canonical form: keys sorted, emails lower-cased — two
    /// identifiers naming the same subject have the same key.
    pub fn key(&self) -> String {
        canonical(&Value::Object(self.0.clone())).to_string()
    }

    /// Every canonical lookup key that can match this subject identifier in an
    /// indexed lookup against [`EventAliases::candidate_keys`]:
    ///
    /// - simple identifiers produce `[self.key()]`;
    /// - `aliases` identifiers produce each inner identifier's `key()`;
    /// - `complex` identifiers produce `"{member}:{key}"` for every present
    ///   member (expanding inner `aliases` members).
    pub fn match_keys(&self) -> Vec<String> {
        let mut keys = Vec::new();
        if self.format() == "aliases" {
            for alias in self.aliases() {
                keys.push(alias.key());
            }
        } else if self.is_complex() {
            for name in COMPLEX_MEMBERS {
                let Some(member) = self.member(name) else {
                    continue;
                };
                if member.format() == "aliases" {
                    for alias in member.aliases() {
                        keys.push(format!("{name}:{}", alias.key()));
                    }
                } else {
                    keys.push(format!("{name}:{}", member.key()));
                }
            }
        } else {
            keys.push(self.key());
        }
        keys.sort();
        keys.dedup();
        keys
    }

    /// Whether two simple identifiers name the same subject (emails
    /// compared case-insensitively). An `aliases` identifier equals any of
    /// its identifiers.
    fn same_simple(&self, other: &SubjectIdentifier) -> bool {
        if self.format() == "aliases" {
            return self.aliases().iter().any(|alias| alias.same_simple(other));
        }
        if other.format() == "aliases" {
            return other.same_simple(self);
        }
        self.key() == other.key()
    }

    fn aliases(&self) -> Vec<SubjectIdentifier> {
        self.0
            .get("identifiers")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_object().cloned().map(SubjectIdentifier))
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let email = map.get("format").and_then(Value::as_str) == Some("email");
            Value::Object(
                map.iter()
                    .map(|(key, value)| {
                        let value = match (email && key == "email", value) {
                            (true, Value::String(raw)) => Value::String(raw.to_lowercase()),
                            _ => canonical(value),
                        };
                        (key.clone(), value)
                    })
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

// ── rendering an event's subject ─────────────────────────────────────────

/// How a deployment names accounts in SETs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubjectFormat {
    /// `{"format": "iss_sub", "iss": <issuer>, "sub": <user id>}` — the
    /// `sub` an ID token or access token of this issuer carries. The CAEP
    /// interoperability profile's choice, and the default.
    #[serde(rename = "iss_sub")]
    IssSub,
    /// `{"format": "email", "email": <address>}`.
    #[serde(rename = "email")]
    Email,
    /// A complex subject: `user` (iss_sub), plus `session` (the session's
    /// public reference, opaque) and `tenant` (the organization id,
    /// opaque) when the event has them.
    #[serde(rename = "complex")]
    Complex,
}

impl SubjectFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "iss_sub" => Some(SubjectFormat::IssSub),
            "email" => Some(SubjectFormat::Email),
            "complex" => Some(SubjectFormat::Complex),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SubjectFormat::IssSub => "iss_sub",
            SubjectFormat::Email => "email",
            SubjectFormat::Complex => "complex",
        }
    }
}

/// The `sub_id` of a SET about `subject`. An event without an account (an
/// organization-wide one) is always a complex subject naming the tenant,
/// whatever `format` says: no simple format can name an organization.
pub fn render_sub_id(subject: &EventSubject, format: SubjectFormat, issuer: &str) -> Value {
    let tenant = subject
        .org_id
        .map(|org| SubjectIdentifier::opaque(&org.to_string()));
    let session = subject
        .session_ref
        .map(|reference| SubjectIdentifier::opaque(&reference.to_string()));
    if let (None, Some(agent)) = (&subject.user, subject.agent) {
        // An agent has no email: it is named by the `sub` of its tokens,
        // as the `application` of a complex subject.
        let agent = SubjectIdentifier::iss_sub(issuer, &agent.to_string());
        return match format {
            SubjectFormat::IssSub | SubjectFormat::Email => agent.as_value(),
            SubjectFormat::Complex => {
                let mut members = vec![("application", agent)];
                if let Some(tenant) = tenant {
                    members.push(("tenant", tenant));
                }
                SubjectIdentifier::complex(members).as_value()
            }
        };
    }
    let Some(user) = &subject.user else {
        let mut members = Vec::new();
        if let Some(tenant) = tenant {
            members.push(("tenant", tenant));
        }
        if let Some(session) = session {
            members.push(("session", session));
        }
        return SubjectIdentifier::complex(members).as_value();
    };
    let iss_sub = SubjectIdentifier::iss_sub(issuer, &user.user_id.to_string());
    match format {
        SubjectFormat::IssSub => iss_sub.as_value(),
        // An account without an email is named as an agent is.
        SubjectFormat::Email => match &user.email {
            Some(email) => SubjectIdentifier::email(email).as_value(),
            None => iss_sub.as_value(),
        },
        SubjectFormat::Complex => {
            let mut members = vec![("user", iss_sub)];
            if let Some(session) = session {
                members.push(("session", session));
            }
            if let Some(tenant) = tenant {
                members.push(("tenant", tenant));
            }
            SubjectIdentifier::complex(members).as_value()
        }
    }
}

/// Every identifier an event's subject is known by, per complex-subject
/// member: a receiver may have added the account by email, by iss_sub or
/// by its bare id, whatever format this deployment emits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventAliases {
    pub user: Vec<SubjectIdentifier>,
    /// An agent's (the `application` member of a complex subject).
    pub application: Vec<SubjectIdentifier>,
    pub session: Vec<SubjectIdentifier>,
    pub tenant: Vec<SubjectIdentifier>,
}

impl EventAliases {
    pub fn of(subject: &EventSubject, issuer: &str) -> Self {
        let mut aliases = EventAliases::default();
        if let Some(user) = &subject.user {
            let id = user.user_id.to_string();
            aliases.user = vec![
                SubjectIdentifier::iss_sub(issuer, &id),
                SubjectIdentifier::opaque(&id),
            ];
            let email = user.email.as_deref().map(SubjectIdentifier::email);
            aliases.user.extend(email);
        }
        if let Some(agent) = subject.agent {
            let id = agent.to_string();
            aliases.application = vec![
                SubjectIdentifier::iss_sub(issuer, &id),
                SubjectIdentifier::opaque(&id),
            ];
        }
        if let Some(reference) = subject.session_ref {
            aliases.session = vec![SubjectIdentifier::opaque(&reference.to_string())];
        }
        if let Some(org) = subject.org_id {
            aliases.tenant = vec![SubjectIdentifier::opaque(&org.to_string())];
        }
        aliases
    }

    fn member(&self, name: &str) -> Option<&[SubjectIdentifier]> {
        let list = match name {
            "user" => &self.user,
            "application" => &self.application,
            "session" => &self.session,
            "tenant" => &self.tenant,
            _ => return None,
        };
        (!list.is_empty()).then_some(list.as_slice())
    }

    /// Every canonical lookup key that may match a stream's stored subjects
    /// ([`SubjectIdentifier::match_keys`]). Any subject for which
    /// [`Self::matches`] returns `true` shares at least one key with this list.
    pub fn candidate_keys(&self) -> Vec<String> {
        let mut keys = Vec::new();
        let primary = [&self.user, &self.application, &self.tenant]
            .into_iter()
            .find(|aliases| !aliases.is_empty())
            .map(Vec::as_slice)
            .unwrap_or_default();
        for alias in primary {
            keys.push(alias.key());
        }
        for (name, list) in [
            ("user", &self.user),
            ("application", &self.application),
            ("session", &self.session),
            ("tenant", &self.tenant),
        ] {
            for alias in list {
                keys.push(format!("{name}:{}", alias.key()));
            }
        }
        keys.sort();
        keys.dedup();
        keys
    }

    /// Whether `wanted` (a subject a receiver added or removed) selects this
    /// event: a simple identifier equal to any alias of the account (or
    /// the agent, or for an organization-wide event the tenant); a complex one whose
    /// every member is either absent on one side or identical — with at
    /// least one member in common, so an unrelated complex subject never
    /// matches everything (SSF 1.0 §8.1.3.1).
    pub fn matches(&self, wanted: &SubjectIdentifier) -> bool {
        if !wanted.is_complex() {
            let primary = [&self.user, &self.application, &self.tenant]
                .into_iter()
                .find(|aliases| !aliases.is_empty())
                .map(Vec::as_slice)
                .unwrap_or_default();
            return primary.iter().any(|alias| alias.same_simple(wanted));
        }
        let mut common = 0;
        for name in COMPLEX_MEMBERS {
            let (Some(member), Some(aliases)) = (wanted.member(name), self.member(name)) else {
                continue;
            };
            if !aliases.iter().any(|alias| alias.same_simple(&member)) {
                return false;
            }
            common += 1;
        }
        common > 0
    }
}

/// `ALL` or `NONE` (SSF 1.0 §7.1 `default_subjects`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DefaultSubjects {
    #[serde(rename = "ALL")]
    All,
    #[serde(rename = "NONE")]
    None,
}

impl DefaultSubjects {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ALL" => Some(DefaultSubjects::All),
            "NONE" => Some(DefaultSubjects::None),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DefaultSubjects::All => "ALL",
            DefaultSubjects::None => "NONE",
        }
    }
}

/// A subject a receiver added (`included`) or removed (not `included`)
/// from a stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSubject {
    pub subject: SubjectIdentifier,
    pub included: bool,
}

/// Which events a stream's subjects select.
#[derive(Clone, Copy, Debug)]
pub struct SubjectRules<'a> {
    pub default: DefaultSubjects,
    pub subjects: &'a [StreamSubject],
}

impl SubjectRules<'_> {
    /// A removed subject always wins; otherwise an added subject selects;
    /// otherwise the deployment's default decides.
    pub fn selects(&self, event: &EventAliases) -> bool {
        let matching = |included: bool| {
            self.subjects
                .iter()
                .filter(|rule| rule.included == included)
                .any(|rule| event.matches(&rule.subject))
        };
        if matching(false) {
            return false;
        }
        matching(true) || self.default == DefaultSubjects::All
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_event::EventSubject;
    use serde_json::json;
    use uuid::Uuid;

    const ISS: &str = "https://id.example.com";

    fn parse(value: Value) -> Result<SubjectIdentifier, SubjectError> {
        SubjectIdentifier::parse(value)
    }

    // req: ssf-3.4-a, ssf-3.5.1-a, ssf-3.5.2-a, ssf-3.5.3-a, ssf-3.5.3-b
    #[test]
    fn only_registered_formats_with_their_members_are_accepted() {
        for ok in [
            json!({"format": "email", "email": "a@example.com"}),
            json!({"format": "iss_sub", "iss": ISS, "sub": "1"}),
            json!({"format": "opaque", "id": "x"}),
            json!({"format": "phone_number", "phone_number": "+12065550100"}),
            json!({"format": "account", "uri": "acct:a@example.com"}),
            json!({"format": "did", "url": "did:example:1"}),
            json!({"format": "uri", "uri": "https://example.com/u/1"}),
            json!({"format": "jwt_id", "iss": ISS, "jti": "j"}),
            json!({"format": "saml_assertion_id", "issuer": ISS, "assertion_id": "a"}),
            json!({"format": "ip-addresses", "ip-addresses": ["10.0.0.1", "2001:db8::1"]}),
            json!({"format": "aliases", "identifiers": [
                {"format": "email", "email": "a@example.com"},
                {"format": "opaque", "id": "1"}
            ]}),
            json!({"format": "complex",
                   "user": {"format": "email", "email": "a@example.com"},
                   "tenant": {"format": "opaque", "id": "t"}}),
        ] {
            let parsed = parse(ok.clone()).unwrap_or_else(|e| panic!("{ok}: {e}"));
            assert!(KNOWN_FORMATS.contains(&parsed.format()));
        }
        for (bad, why) in [
            (json!("a@example.com"), "not an object"),
            (json!({"email": "a@example.com"}), "no format"),
            (json!({"format": "handle", "handle": "x"}), "unknown format"),
            (
                json!({"format": "jwt_id", "iss": ISS}),
                "jwt_id without jti",
            ),
            (
                json!({"format": "saml_assertion_id", "issuer": ISS}),
                "no assertion_id",
            ),
            (json!({"format": "ip-addresses"}), "no ip-addresses"),
            (
                json!({"format": "ip-addresses", "ip-addresses": ["nope"]}),
                "not an address",
            ),
            (
                json!({"format": "ip-addresses", "ip-addresses": "10.0.0.1"}),
                "not an array",
            ),
            (
                json!({"format": "email", "email": "a@example.com", "extra": 1}),
                "undefined member",
            ),
            (json!({"format": "email", "email": "nope"}), "not an email"),
            (json!({"format": "complex"}), "empty complex"),
            (
                json!({"format": "complex", "planet": {"format": "opaque", "id": "x"}}),
                "unknown complex member",
            ),
            (
                json!({"format": "complex", "user": {"format": "complex",
                    "user": {"format": "opaque", "id": "x"}}}),
                "nested complex",
            ),
        ] {
            assert!(parse(bad.clone()).is_err(), "{why}: {bad}");
        }
    }

    // req: ssf-3.3-a
    #[test]
    fn complex_subjects_carry_each_member_once() {
        let user = EventSubject::user(Uuid::nil(), Some("Ada@Example.com"))
            .with_session_ref(Uuid::from_u128(7))
            .in_org(Uuid::from_u128(9));
        let rendered = render_sub_id(&user, SubjectFormat::Complex, ISS);
        let parsed = parse(rendered.clone()).unwrap();
        assert!(parsed.is_complex());
        assert_eq!(rendered["user"]["format"], "iss_sub");
        assert_eq!(rendered["session"]["id"], Uuid::from_u128(7).to_string());
        assert_eq!(rendered["tenant"]["id"], Uuid::from_u128(9).to_string());
        // A JSON object cannot hold a member name twice.
        assert_eq!(rendered.as_object().unwrap().len(), 4);
    }

    // req: ssf-3.1-a, ssf-10.1-c
    #[test]
    fn every_event_names_its_subject_the_same_way_for_a_receiver() {
        let subject = EventSubject::user(Uuid::from_u128(1), Some("ada@example.com"));
        let first = render_sub_id(&subject, SubjectFormat::IssSub, ISS);
        let again = render_sub_id(
            &subject.clone().with_session_ref(Uuid::from_u128(2)),
            SubjectFormat::IssSub,
            ISS,
        );
        assert_eq!(
            first,
            json!({"format": "iss_sub", "iss": ISS,
            "sub": Uuid::from_u128(1).to_string()})
        );
        assert_eq!(first, again, "the same account gets the same identifier");
        assert_eq!(
            render_sub_id(&subject, SubjectFormat::Email, ISS),
            json!({"format": "email", "email": "ada@example.com"})
        );
        // An organization-wide event names the tenant.
        let org = render_sub_id(
            &EventSubject::organization(Uuid::from_u128(3)),
            SubjectFormat::IssSub,
            ISS,
        );
        assert_eq!(org["format"], "complex");
        assert_eq!(org["tenant"]["id"], Uuid::from_u128(3).to_string());
    }

    #[test]
    fn agents_are_named_by_the_sub_of_their_tokens() {
        let agent = Uuid::from_u128(42);
        let subject = EventSubject::agent(agent).in_org(Uuid::from_u128(9));
        let expected = json!({"format": "iss_sub", "iss": ISS, "sub": agent.to_string()});
        assert_eq!(
            render_sub_id(&subject, SubjectFormat::IssSub, ISS),
            expected
        );
        assert_eq!(render_sub_id(&subject, SubjectFormat::Email, ISS), expected);
        let complex = render_sub_id(&subject, SubjectFormat::Complex, ISS);
        assert_eq!(complex["application"], expected);
        assert_eq!(complex["tenant"]["id"], Uuid::from_u128(9).to_string());
        let aliases = EventAliases::of(&subject, ISS);
        assert!(aliases.matches(&SubjectIdentifier::opaque(&agent.to_string())));
        assert!(aliases.matches(&SubjectIdentifier::complex([(
            "application",
            SubjectIdentifier::iss_sub(ISS, &agent.to_string())
        )])));
        assert!(!aliases.matches(&SubjectIdentifier::email("ada@example.com")));
    }

    #[test]
    fn an_account_without_an_email_is_named_by_its_id_in_the_email_format() {
        let user = Uuid::from_u128(1);
        let subject = EventSubject::user(user, None);
        assert_eq!(
            render_sub_id(&subject, SubjectFormat::Email, ISS),
            json!({"format": "iss_sub", "iss": ISS, "sub": user.to_string()})
        );
        let aliases = EventAliases::of(&subject, ISS);
        assert!(aliases.matches(&SubjectIdentifier::opaque(&user.to_string())));
        assert!(!aliases.matches(&SubjectIdentifier::email("")));
    }

    // req: ssf-8.1.3.1-a, ssf-8.1.3.1-b
    #[test]
    fn added_and_removed_subjects_select_events() {
        let user = Uuid::from_u128(1);
        let event = EventAliases::of(
            &EventSubject::user(user, Some("ada@example.com")).in_org(Uuid::from_u128(5)),
            ISS,
        );
        // Simple subjects match any alias, emails case-insensitively.
        assert!(event.matches(&SubjectIdentifier::email("ADA@example.com")));
        assert!(event.matches(&SubjectIdentifier::iss_sub(ISS, &user.to_string())));
        assert!(!event.matches(&SubjectIdentifier::iss_sub(
            "https://other",
            &user.to_string()
        )));
        assert!(!event.matches(&SubjectIdentifier::email("bob@example.com")));
        // Complex: members absent on one side are ignored, present ones
        // must be identical.
        let same_tenant = SubjectIdentifier::complex([
            ("user", SubjectIdentifier::email("ada@example.com")),
            (
                "tenant",
                SubjectIdentifier::opaque(&Uuid::from_u128(5).to_string()),
            ),
        ]);
        assert!(event.matches(&same_tenant));
        let only_device =
            SubjectIdentifier::complex([("device", SubjectIdentifier::opaque("laptop"))]);
        assert!(!event.matches(&only_device), "nothing in common");
        let other_tenant = SubjectIdentifier::complex([
            ("user", SubjectIdentifier::email("ada@example.com")),
            ("tenant", SubjectIdentifier::opaque("elsewhere")),
        ]);
        assert!(!event.matches(&other_tenant));
        // Aliases match through any of their identifiers.
        let aliases = parse(json!({"format": "aliases", "identifiers": [
            {"format": "opaque", "id": "unrelated"},
            {"format": "email", "email": "ada@example.com"}
        ]}))
        .unwrap();
        assert!(event.matches(&aliases));

        let added = [StreamSubject {
            subject: SubjectIdentifier::email("ada@example.com"),
            included: true,
        }];
        let removed = [StreamSubject {
            subject: SubjectIdentifier::email("ada@example.com"),
            included: false,
        }];
        let none = SubjectRules {
            default: DefaultSubjects::None,
            subjects: &[],
        };
        assert!(!none.selects(&event));
        assert!(SubjectRules {
            default: DefaultSubjects::None,
            subjects: &added
        }
        .selects(&event));
        assert!(SubjectRules {
            default: DefaultSubjects::All,
            subjects: &[]
        }
        .selects(&event));
        assert!(!SubjectRules {
            default: DefaultSubjects::All,
            subjects: &removed
        }
        .selects(&event));
    }

    // req: ssf-7.1-j
    #[test]
    fn default_subjects_is_all_or_none() {
        assert_eq!(DefaultSubjects::parse("ALL"), Some(DefaultSubjects::All));
        assert_eq!(DefaultSubjects::parse("NONE"), Some(DefaultSubjects::None));
        assert_eq!(DefaultSubjects::parse("all"), None);
        for value in [DefaultSubjects::All, DefaultSubjects::None] {
            assert!(["ALL", "NONE"].contains(&value.as_str()));
            assert_eq!(serde_json::to_value(value).unwrap(), value.as_str());
        }
    }

    #[test]
    fn keys_are_canonical() {
        let a = parse(json!({"email": "Ada@Example.com", "format": "email"})).unwrap();
        let b = SubjectIdentifier::email("ada@example.com");
        assert_eq!(a.key(), b.key());
        let round: SubjectIdentifier = serde_json::from_value(b.as_value()).unwrap();
        assert_eq!(round, b);
        assert!(serde_json::from_value::<SubjectIdentifier>(json!({"format": "x"})).is_err());
    }

    #[test]
    fn candidate_keys_intersect_match_keys_for_every_matching_subject() {
        let user_id = Uuid::from_u128(1);
        let org_id = Uuid::from_u128(5);
        let session_id = Uuid::from_u128(9);
        let event = EventAliases::of(
            &EventSubject::user(user_id, Some("Ada@Example.com"))
                .with_session_ref(session_id)
                .in_org(org_id),
            ISS,
        );
        let candidates = event.candidate_keys();
        let intersects =
            |sub: &SubjectIdentifier| sub.match_keys().iter().any(|key| candidates.contains(key));

        let matching = [
            SubjectIdentifier::email("ADA@EXAMPLE.COM"),
            SubjectIdentifier::iss_sub(ISS, &user_id.to_string()),
            SubjectIdentifier::opaque(&user_id.to_string()),
            parse(json!({
                "format": "aliases",
                "identifiers": [
                    {"format": "opaque", "id": "other"},
                    {"format": "email", "email": "ada@example.com"}
                ]
            }))
            .unwrap(),
            SubjectIdentifier::complex([
                ("user", SubjectIdentifier::email("ADA@example.com")),
                ("tenant", SubjectIdentifier::opaque(&org_id.to_string())),
            ]),
            SubjectIdentifier::complex([(
                "session",
                SubjectIdentifier::opaque(&session_id.to_string()),
            )]),
            SubjectIdentifier::complex([(
                "user",
                parse(json!({
                    "format": "aliases",
                    "identifiers": [{"format": "email", "email": "ada@example.com"}]
                }))
                .unwrap(),
            )]),
        ];
        for subject in &matching {
            assert!(event.matches(subject), "{subject:?}");
            assert!(intersects(subject), "missing candidate key for {subject:?}");
        }

        let unrelated = [
            SubjectIdentifier::email("bob@example.com"),
            SubjectIdentifier::iss_sub("https://other.example", &user_id.to_string()),
            SubjectIdentifier::complex([("device", SubjectIdentifier::opaque("laptop"))]),
        ];
        for subject in &unrelated {
            assert!(!event.matches(subject), "{subject:?}");
            assert!(!intersects(subject), "unexpected overlap for {subject:?}");
        }

        // Agent and organization-wide events also produce matching candidate keys.
        let agent_id = Uuid::from_u128(42);
        let agent_event = EventAliases::of(&EventSubject::agent(agent_id).in_org(org_id), ISS);
        let agent_candidates = agent_event.candidate_keys();
        let agent_complex = SubjectIdentifier::complex([(
            "application",
            SubjectIdentifier::iss_sub(ISS, &agent_id.to_string()),
        )]);
        assert!(agent_complex
            .match_keys()
            .iter()
            .any(|k| agent_candidates.contains(k)));

        let org_event = EventAliases::of(&EventSubject::organization(org_id), ISS);
        let org_candidates = org_event.candidate_keys();
        assert!(SubjectIdentifier::opaque(&org_id.to_string())
            .match_keys()
            .iter()
            .any(|k| org_candidates.contains(k)));
    }

    #[test]
    fn oversized_subjects_and_alias_lists_are_rejected() {
        let too_many_aliases: Vec<Value> = (0..=MAX_ALIASES_IDENTIFIERS)
            .map(|i| json!({"format": "opaque", "id": format!("id-{i}")}))
            .collect();
        assert_eq!(
            parse(json!({"format": "aliases", "identifiers": too_many_aliases})),
            Err(SubjectError::InvalidValue("identifiers"))
        );

        let too_many_ips: Vec<Value> = (0..=MAX_IP_ADDRESSES)
            .map(|i| json!(format!("192.0.2.{}", i % 250)))
            .collect();
        assert_eq!(
            parse(json!({"format": "ip-addresses", "ip-addresses": too_many_ips})),
            Err(SubjectError::InvalidValue("ip-addresses"))
        );

        let oversized_opaque = "x".repeat(MAX_SUBJECT_KEY_BYTES);
        assert_eq!(
            parse(json!({"format": "opaque", "id": oversized_opaque})),
            Err(SubjectError::TooLarge(MAX_SUBJECT_KEY_BYTES))
        );
    }
}
