//! The security headers of an organization's pages, in Keycloak's terms
//! (its realm's `browserSecurityHeaders`). Zero I/O.
//!
//! A page always has the deployment's own content security policy, which
//! says what the page itself may load and run. An organization's policy is
//! sent next to it, so it can only forbid more, except for who may put the
//! page in a frame: that is the organization's to say.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The organization's headers, under Keycloak's names. `None`: the
/// deployment's. Empty: the header is not sent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct BrowserHeaders {
    pub x_frame_options: Option<String>,
    pub content_security_policy: Option<String>,
    pub content_security_policy_report_only: Option<String>,
    pub x_content_type_options: Option<String>,
    pub x_robots_tag: Option<String>,
    pub strict_transport_security: Option<String>,
    pub referrer_policy: Option<String>,
}

type Field = fn(&mut BrowserHeaders) -> &mut Option<String>;

/// Keycloak's name, the header, the deployment's value, the setting.
const HEADERS: [(&str, &str, &str, Field); 7] = [
    ("xFrameOptions", "x-frame-options", "DENY", |own| {
        &mut own.x_frame_options
    }),
    (
        "contentSecurityPolicy",
        "content-security-policy",
        "frame-ancestors 'none'",
        |own| &mut own.content_security_policy,
    ),
    (
        "contentSecurityPolicyReportOnly",
        "content-security-policy-report-only",
        "",
        |own| &mut own.content_security_policy_report_only,
    ),
    (
        "xContentTypeOptions",
        "x-content-type-options",
        "nosniff",
        |own| &mut own.x_content_type_options,
    ),
    ("xRobotsTag", "x-robots-tag", "", |own| {
        &mut own.x_robots_tag
    }),
    (
        "strictTransportSecurity",
        "strict-transport-security",
        "",
        |own| &mut own.strict_transport_security,
    ),
    ("referrerPolicy", "referrer-policy", "no-referrer", |own| {
        &mut own.referrer_policy
    }),
];

/// Those of every answer; the others are for pages.
const EVERYWHERE: [&str; 4] = [
    "x-content-type-options",
    "x-robots-tag",
    "strict-transport-security",
    "referrer-policy",
];

const POLICY: &str = "content-security-policy";
const LONGEST: usize = 4096;

impl BrowserHeaders {
    /// Each header with the value in force.
    fn values(&self) -> impl Iterator<Item = (&'static str, &'static str, String)> + '_ {
        HEADERS.iter().map(|(field, name, deployment, own)| {
            let own = own(&mut self.clone()).clone();
            (*field, *name, own.unwrap_or_else(|| deployment.to_string()))
        })
    }

    /// What cannot be sent, by Keycloak's name.
    pub fn problems(&self) -> Vec<(&'static str, String)> {
        let mut problems = Vec::new();
        for (field, _, value) in self.values() {
            if value.len() > LONGEST
                || value
                    .chars()
                    .any(|c| c != '\t' && !(' '..='~').contains(&c))
            {
                problems.push((field, format!("up to {LONGEST} printable ASCII characters")));
            }
        }
        let framing = self.x_frame_options.as_deref().unwrap_or_default().trim();
        let known = ["", "DENY", "SAMEORIGIN"]
            .iter()
            .any(|known| framing.eq_ignore_ascii_case(known));
        if !known {
            let message = "must be `DENY`, `SAMEORIGIN` or empty; for other origins, use the \
                           policy's `frame-ancestors`";
            problems.push(("xFrameOptions", message.to_string()));
        }
        problems
    }

    /// The realm's `browserSecurityHeaders`: what is in force.
    pub fn fields(&self) -> Map<String, Value> {
        self.values()
            .map(|(field, _, value)| (field.to_string(), Value::String(value)))
            .collect()
    }

    /// The headers `fields` asks for, all of them, as in Keycloak: one left
    /// out or equal to the deployment's follows the deployment.
    pub fn from_fields(fields: &Map<String, Value>) -> Result<BrowserHeaders, String> {
        let mut own = BrowserHeaders::default();
        for (field, _, deployment, setting) in HEADERS {
            let value = match fields.get(field) {
                None | Some(Value::Null) => continue,
                Some(Value::String(value)) => value.trim(),
                Some(_) => return Err(format!("{field}: a string")),
            };
            if value != deployment {
                *setting(&mut own) = Some(value.to_string());
            }
        }
        Ok(own)
    }

    /// The members of `fields` no browser header has.
    pub fn unknown(fields: &Map<String, Value>) -> Vec<&str> {
        fields
            .keys()
            .map(String::as_str)
            .filter(|name| !HEADERS.iter().any(|(field, ..)| field == name))
            .collect()
    }

    /// The headers of an answer that is not a page, as far as the
    /// organization says.
    pub fn everywhere(&self) -> Vec<(&'static str, String)> {
        let mut own = self.clone();
        HEADERS
            .iter()
            .filter(|(_, name, ..)| EVERYWHERE.contains(name))
            .filter_map(|(_, name, _, setting)| Some((*name, setting(&mut own).take()?)))
            .filter(|(_, value)| !value.is_empty())
            .collect()
    }

    /// The headers of a page: `policy` is what it may load and run, `frames`
    /// the origins it shows in frames.
    pub fn page(&self, policy: &str, frames: &[String]) -> Vec<(&'static str, String)> {
        let own = self.content_security_policy.as_deref();
        let ancestors = match own {
            None => Some("frame-ancestors 'none'"),
            Some(own) => directives(own).find(|directive| named(directive, "frame-ancestors")),
        };
        let mut first = policy.to_string();
        if !frames.is_empty() {
            first.push_str(&format!("; frame-src {}", frames.join(" ")));
        }
        if let Some(ancestors) = ancestors {
            first.push_str("; ");
            first.push_str(ancestors);
        }
        let mut headers = vec![(POLICY, first)];
        if let Some(own) = own {
            let rest: Vec<String> = directives(own)
                .filter(|directive| !named(directive, "frame-ancestors"))
                .map(|directive| match named(directive, "frame-src") {
                    // As Keycloak's `allowFrameSrc`: the page's own frames.
                    true if !frames.is_empty() => with_origins(directive, frames),
                    _ => directive.to_string(),
                })
                .collect();
            if !rest.is_empty() {
                headers.push((POLICY, rest.join("; ")));
            }
        }
        headers.extend(
            self.values()
                .filter(|(_, name, value)| *name != POLICY && !value.is_empty())
                .map(|(_, name, value)| (name, value)),
        );
        headers
    }
}

fn directives(policy: &str) -> impl Iterator<Item = &str> {
    let directives = policy.split(';').map(str::trim);
    directives.filter(|directive| !directive.is_empty())
}

fn named(directive: &str, name: &str) -> bool {
    let first = directive.split_ascii_whitespace().next();
    first.is_some_and(|first| first.eq_ignore_ascii_case(name))
}

/// `directive` with `origins` allowed too; `'none'` allows nothing else.
fn with_origins(directive: &str, origins: &[String]) -> String {
    let mut words: Vec<&str> = directive
        .split_ascii_whitespace()
        .filter(|word| !word.eq_ignore_ascii_case("'none'"))
        .collect();
    words.extend(origins.iter().map(String::as_str));
    words.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn of(fields: Value) -> BrowserHeaders {
        BrowserHeaders::from_fields(fields.as_object().unwrap()).unwrap()
    }

    #[test]
    fn what_is_in_force_written_back_changes_nothing() {
        let own = BrowserHeaders::default();
        assert_eq!(BrowserHeaders::from_fields(&own.fields()), Ok(own));
        let own = of(json!({ "xFrameOptions": "SAMEORIGIN", "referrerPolicy": "" }));
        assert_eq!(own.x_frame_options.as_deref(), Some("SAMEORIGIN"));
        assert_eq!(BrowserHeaders::from_fields(&own.fields()), Ok(own));
    }

    #[test]
    fn a_page_keeps_its_policy_and_takes_who_may_frame_it() {
        let page = BrowserHeaders::default().page("default-src 'self'", &[]);
        assert_eq!(page[0].1, "default-src 'self'; frame-ancestors 'none'");
        assert!(page.contains(&("x-frame-options", "DENY".to_string())));
        assert!(!page.iter().any(|(name, _)| *name == "x-robots-tag"));

        let own = of(json!({
            "contentSecurityPolicy":
                "frame-src 'self'; Frame-Ancestors 'self' https://app.test; object-src 'none';",
            "xFrameOptions": "", "xRobotsTag": "none"
        }));
        let page = own.page("default-src 'self'", &["https://rp.test".to_string()]);
        assert_eq!(
            page[0].1,
            "default-src 'self'; frame-src https://rp.test; \
             Frame-Ancestors 'self' https://app.test"
        );
        assert_eq!(
            page[1].1,
            "frame-src 'self' https://rp.test; object-src 'none'"
        );
        assert!(!page.iter().any(|(name, _)| *name == "x-frame-options"));
        assert_eq!(own.everywhere(), [("x-robots-tag", "none".to_string())]);
    }

    #[test]
    fn a_value_that_cannot_be_sent_is_a_problem() {
        for (field, value) in [
            ("xRobotsTag", "none\nset-cookie: a=b"),
            ("referrerPolicy", "não"),
            ("xFrameOptions", "ALLOW-FROM https://app.test"),
        ] {
            let problems = of(json!({ field: value })).problems();
            assert_eq!(problems.len(), 1, "{field}");
            assert_eq!(problems[0].0, field);
        }
        assert!(
            BrowserHeaders::from_fields(json!({ "xRobotsTag": 1 }).as_object().unwrap()).is_err()
        );
        let old = json!({ "xXSSProtection": "1", "xRobotsTag": "none" });
        assert_eq!(
            BrowserHeaders::unknown(old.as_object().unwrap()),
            ["xXSSProtection"]
        );
    }
}
