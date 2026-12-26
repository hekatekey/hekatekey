//! The mail server of an organization, in Keycloak's terms (its realm's
//! `smtpServer`). Zero I/O.

use std::time::Duration;

use serde_json::{Map, Value};

/// What a secret reads as; written back, it stays what it was.
pub const MASKED: &str = "**********";

/// The one that authenticates; never read back.
pub const PASSWORD: &str = "password";

/// How long a send may take, from connecting to the server's last answer,
/// unless told otherwise.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// How the connection is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpSecurity {
    /// `ssl`: from the first byte.
    Tls,
    /// `starttls`: required, never optional.
    StartTls,
    None,
}

/// A mailbox: a name to show, and the address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sender {
    pub name: Option<String>,
    pub address: String,
}

/// A realm's `smtpServer`, but for the password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtpServer {
    pub host: String,
    pub port: u16,
    pub security: SmtpSecurity,
    pub from: Sender,
    pub reply_to: Option<Sender>,
    /// The return path; `Some(None)` is the empty one (`<>`).
    pub envelope_from: Option<Option<String>>,
    /// The user to authenticate as; `None` when `auth` is off.
    pub user: Option<String>,
    /// For the whole send.
    pub timeout: Duration,
}

/// Members that are acted on; the values of the others that ask for what
/// happens anyway.
const KNOWN: [&str; 13] = [
    "host",
    "port",
    "ssl",
    "starttls",
    "auth",
    "user",
    PASSWORD,
    "from",
    "fromDisplayName",
    "replyTo",
    "replyToDisplayName",
    "envelopeFrom",
    "timeout",
];
const INERT: [(&str, &[&str]); 4] = [
    ("authType", &["", "basic"]),
    ("allowutf8", &["", "true", "false"]),
    ("debug", &["", "false"]),
    ("id", &[""]),
];

/// The members of `fields` that change nothing.
pub fn without_effect(fields: &Map<String, Value>) -> Vec<&str> {
    let idle = |name: &str, value: &Value| {
        let text = text(value).unwrap_or_default();
        let inert = INERT.iter().find(|(inert, _)| *inert == name);
        inert.is_some_and(|(_, values)| values.contains(&text.as_str()))
    };
    fields
        .iter()
        .filter(|(name, value)| !KNOWN.contains(&name.as_str()) && !idle(name, value))
        .map(|(name, _)| name.as_str())
        .collect()
}

/// `fields` as they are kept: text, without the empty members, the secret
/// of a token that is not used, and a login that `auth` turns off. The
/// password is still in clear.
pub fn kept(fields: &Map<String, Value>) -> Map<String, Value> {
    let signs_in = fields.get("auth").and_then(text).as_deref() == Some("true");
    let dropped = |name: &str| match name {
        "authTokenClientSecret" => true,
        "user" | PASSWORD => !signs_in,
        _ => false,
    };
    fields
        .iter()
        .filter(|(name, _)| !dropped(name))
        .filter_map(|(name, value)| match (name.as_str(), value) {
            // To the letter: a space can be part of it.
            (PASSWORD, Value::String(password)) => Some((name, password.clone())),
            _ => Some((name, text(value)?)),
        })
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| (name.clone(), Value::String(value)))
        .collect()
}

/// Whether a password goes to the same place, as the same user and as
/// protected, with `a` as with `b` (both as [`kept`] has them). Where it
/// does not, the password must be given again, or whoever may name a server
/// could have it sent to one of their own.
pub fn same_login(a: &Map<String, Value>, b: &Map<String, Value>) -> bool {
    let told = |fields: &Map<String, Value>| {
        let server = SmtpServer::parse(fields).ok().flatten()?;
        Some((server.host, server.port, server.security, server.user))
    };
    told(a).is_some_and(|a| told(b) == Some(a))
}

/// A member as Keycloak keeps it: text, whatever JSON it came as.
fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.trim().to_string()),
        Value::Bool(_) | Value::Number(_) => Some(value.to_string()),
        _ => None,
    }
}

fn wrong<T>(name: &str, why: &str) -> Result<T, String> {
    Err(format!("smtpServer.{name}: {why}"))
}

impl SmtpServer {
    /// Read `fields`; `None` when they name no server.
    pub fn parse(fields: &Map<String, Value>) -> Result<Option<SmtpServer>, String> {
        let get = |name: &str| fields.get(name).and_then(text).filter(|v| !v.is_empty());
        let is = |name: &str| get(name).is_some_and(|value| value == "true");
        if fields
            .values()
            .any(|value| value.is_object() || value.is_array())
        {
            return Err("smtpServer: its members are text".to_string());
        }
        let Some(host) = get("host") else {
            // Keycloak's form without a server has its switches off.
            let nothing = |value: String| value.is_empty() || value == "false";
            return match fields.values().filter_map(text).all(nothing) {
                true => Ok(None),
                false => wrong("host", "required"),
            };
        };
        if host.contains(|c: char| c.is_whitespace() || c == '/' || c == '@') {
            return wrong("host", "a host name or address");
        }
        let security = match (is("ssl"), is("starttls")) {
            (true, _) => SmtpSecurity::Tls,
            (false, true) => SmtpSecurity::StartTls,
            (false, false) => SmtpSecurity::None,
        };
        let port = match get("port") {
            // Jakarta Mail's.
            None if security == SmtpSecurity::Tls => 465,
            None => 25,
            Some(port) => match port.parse::<u16>() {
                Ok(port) if port > 0 => port,
                _ => return wrong("port", "from 1 to 65535"),
            },
        };
        let sender = |address: &str, name: &str| match get(address) {
            None => Ok(None),
            Some(value) if !is_address(&value) => wrong(address, "an email address"),
            Some(address) => Ok(Some(Sender {
                name: get(name),
                address,
            })),
        };
        let Some(from) = sender("from", "fromDisplayName")? else {
            return wrong("from", "required");
        };
        let envelope_from = match get("envelopeFrom") {
            None => None,
            Some(empty) if empty == "<>" => Some(None),
            Some(address) if is_address(&address) => Some(Some(address)),
            Some(_) => return wrong("envelopeFrom", "an email address"),
        };
        let auth_type = get("authType").unwrap_or_else(|| "basic".to_string());
        let user = match (is("auth"), get("user")) {
            (false, _) => None,
            (true, _) if auth_type != "basic" => {
                return wrong("authType", "only `basic` is supported");
            }
            (true, None) => return wrong("user", "required with `auth`"),
            (true, user) => user,
        };
        let timeout = match get("timeout") {
            None => DEFAULT_TIMEOUT.as_millis() as u64,
            Some(timeout) => match timeout.parse::<u64>() {
                Ok(ms) if (1..=60_000).contains(&ms) => ms,
                _ => return wrong("timeout", "from 1 to 60000 milliseconds"),
            },
        };
        Ok(Some(SmtpServer {
            host,
            port,
            security,
            reply_to: sender("replyTo", "replyToDisplayName")?,
            from,
            envelope_from,
            user,
            timeout: Duration::from_millis(timeout),
        }))
    }
}

/// Enough to go in a header; the mail server has the last word.
fn is_address(value: &str) -> bool {
    let plain =
        !value.contains(|c: char| c.is_whitespace() || c.is_control() || "<>,;\"".contains(c));
    let parts = value.rsplit_once('@');
    plain && parts.is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(fields: Value) -> Result<Option<SmtpServer>, String> {
        SmtpServer::parse(fields.as_object().unwrap())
    }

    #[test]
    fn a_realms_server_is_read_as_keycloak_reads_it() {
        let server = parse(json!({
            "host": "mail.test", "port": "2525", "ssl": "false", "starttls": "true",
            "auth": true, "user": "acme", "password": MASKED, "from": "id@acme.test",
            "fromDisplayName": "Acme, Inc.", "replyTo": "help@acme.test", "replyToDisplayName": "",
            "envelopeFrom": "<>", "timeout": 3000
        }));
        let server = server.unwrap().unwrap();
        assert_eq!(
            (server.port, server.security),
            (2525, SmtpSecurity::StartTls)
        );
        assert_eq!(server.from.name.as_deref(), Some("Acme, Inc."));
        assert_eq!(server.reply_to.unwrap().name, None);
        assert_eq!(server.envelope_from, Some(None));
        assert_eq!(server.user.as_deref(), Some("acme"));
        assert_eq!(server.timeout, Duration::from_secs(3));

        let least = json!({ "host": "mail.test", "from": "id@acme.test", "ssl": "true" });
        let least = parse(least).unwrap().unwrap();
        assert_eq!((least.port, least.user), (465, None));
        assert_eq!(least.timeout, DEFAULT_TIMEOUT);
        assert_eq!(parse(json!({})), Ok(None));
        let form = json!({ "host": "", "from": null, "ssl": "false", "auth": false });
        assert_eq!(parse(form), Ok(None));
    }

    #[test]
    fn what_cannot_send_is_refused() {
        for (fields, member) in [
            (json!({ "from": "id@acme.test" }), "host"),
            (json!({ "host": "mail.test" }), "from"),
            (json!({ "host": "a b", "from": "id@acme.test" }), "host"),
            (
                json!({ "host": "m", "from": "Acme <id@acme.test>" }),
                "from",
            ),
            (
                json!({ "host": "m", "from": "a@b.test\r\nBcc: c@d.test" }),
                "from",
            ),
            (
                json!({ "host": "m", "from": "a@b.test", "port": "0" }),
                "port",
            ),
            (
                json!({ "host": "m", "from": "a@b.test", "auth": "true" }),
                "user",
            ),
            (
                json!({ "host": "m", "from": "a@b.test", "auth": "true", "user": "u",
                    "authType": "token" }),
                "authType",
            ),
        ] {
            let refused = parse(fields.clone()).unwrap_err();
            assert!(
                refused.starts_with(&format!("smtpServer.{member}:")),
                "{fields}: {refused}"
            );
        }
    }

    #[test]
    fn a_password_is_tied_to_where_it_goes() {
        let of = |changed: Value| {
            let mut fields = json!({
                "host": "m", "from": "a@b.test", "auth": true, "user": "u", "starttls": true,
                "authTokenClientSecret": "s", "replyTo": ""
            });
            let fields = fields.as_object_mut().unwrap();
            fields.extend(changed.as_object().unwrap().clone());
            kept(fields)
        };
        let before = of(json!({}));
        assert_eq!(before.get("auth"), Some(&json!("true")));
        assert!(!before.contains_key("authTokenClientSecret") && !before.contains_key("replyTo"));
        assert!(same_login(
            &before,
            &of(json!({ "from": "c@d.test", "port": 25 }))
        ));
        for changed in [
            json!({ "host": "n" }),
            json!({ "port": 26 }),
            json!({ "user": "v" }),
            json!({ "starttls": false }),
        ] {
            assert!(!same_login(&before, &of(changed.clone())), "{changed}");
        }
    }

    #[test]
    fn a_login_is_kept_to_the_letter_and_only_while_it_is_used() {
        let of = |auth: &str| {
            let fields = json!({
                "host": " m ", "auth": auth, "user": "u", "password": " pass word "
            });
            Value::Object(kept(fields.as_object().unwrap()))
        };
        assert_eq!(
            of("true"),
            json!({ "host": "m", "auth": "true", "user": "u", "password": " pass word " })
        );
        assert_eq!(of("false"), json!({ "host": "m", "auth": "false" }));
    }

    #[test]
    fn members_that_change_nothing_are_named() {
        let fields = json!({
            "host": "m", "authType": "basic", "debug": "false", "connectionTimeout": "5",
            "authTokenUrl": "https://id.test", "allowutf8": "true"
        });
        let mut inert = without_effect(fields.as_object().unwrap());
        inert.sort_unstable();
        assert_eq!(inert, ["authTokenUrl", "connectionTimeout"]);
    }
}
