//! The `ssf` settings document: the Shared Signals transmitter. See
//! `docs/configuration.md` ("Shared Signals") and `docs/shared-signals.md`.

use std::time::Duration as StdDuration;

use chrono::Duration;
use hekatekey_identity::ssf::subject::{DefaultSubjects, SubjectFormat};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::settings::SettingsErrors;

/// Push delivery (RFC 8935).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct SsfPushSettingsDocument {
    /// Timeout of one delivery attempt, response included (100 to 60000
    /// ms).
    pub timeout_ms: i64,
    /// Attempts per SET before it is given up on (1 to 100).
    pub max_attempts: i64,
    /// Extra certificate authorities (PEM) receivers' endpoints may chain
    /// to, besides the public Web PKI — for receivers behind a private CA.
    pub trusted_certificates: Vec<String>,
    /// Host names (exact, lower case) whose endpoints may resolve to
    /// private, loopback or other special-use addresses. Empty: none may —
    /// a receiver cannot point this server at its own network.
    pub allowed_private_hosts: Vec<String>,
}

impl Default for SsfPushSettingsDocument {
    fn default() -> Self {
        SsfPushSettingsDocument {
            timeout_ms: 10_000,
            max_attempts: 10,
            trusted_certificates: Vec::new(),
            allowed_private_hosts: Vec::new(),
        }
    }
}

/// Poll delivery (RFC 8936).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct SsfPollSettingsDocument {
    /// Most SETs one poll returns, whatever `maxEvents` asks (1 to 1000).
    pub max_events: i64,
    /// How long a poll with `returnImmediately: false` waits for a SET
    /// (0 to 60 seconds).
    pub max_wait_seconds: i64,
}

impl Default for SsfPollSettingsDocument {
    fn default() -> Self {
        SsfPollSettingsDocument {
            max_events: 100,
            max_wait_seconds: 20,
        }
    }
}

/// The Shared Signals transmitter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct SsfSettingsDocument {
    /// Serve `/.well-known/ssf-configuration` and the stream management
    /// API, and deliver security events. Needs an `https` issuer.
    pub enabled: bool,
    /// `ALL`: a stream carries events about every account of the
    /// receiver's organization unless the receiver removed the subject;
    /// `NONE`: only about subjects the receiver added.
    pub default_subjects: String,
    /// How SETs name accounts: `iss_sub` (issuer and user id), `email`, or
    /// `complex` (user, session and tenant).
    pub subject_format: String,
    /// Least time between two verification requests on one stream (0 to
    /// 3600 seconds); faster ones get 429.
    pub min_verification_interval_seconds: i64,
    /// Streams one receiver credential may create (1 to 100); beyond, 409.
    pub max_streams_per_receiver: i64,
    pub push: SsfPushSettingsDocument,
    pub poll: SsfPollSettingsDocument,
}

impl Default for SsfSettingsDocument {
    fn default() -> Self {
        SsfSettingsDocument {
            enabled: false,
            default_subjects: DefaultSubjects::All.as_str().to_string(),
            subject_format: SubjectFormat::IssSub.as_str().to_string(),
            min_verification_interval_seconds: 10,
            max_streams_per_receiver: 5,
            push: SsfPushSettingsDocument::default(),
            poll: SsfPollSettingsDocument::default(),
        }
    }
}

/// A host name as `allowedPrivateHosts` takes it.
fn valid_host(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 253
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
}

impl SsfSettingsDocument {
    /// Every rule; `issuer` is the effective issuer (`issuer` or
    /// `publicUrl`).
    pub(crate) fn validate(&self, issuer: Option<&str>, errors: &mut SettingsErrors) {
        if self.enabled && !issuer.is_some_and(|issuer| issuer.starts_with("https://")) {
            errors.push(
                "ssf.enabled",
                "the Shared Signals transmitter needs an https issuer (SSF 1.0 §7.1)",
            );
        }
        if DefaultSubjects::parse(&self.default_subjects).is_none() {
            errors.push("ssf.defaultSubjects", "must be `ALL` or `NONE`");
        }
        if SubjectFormat::parse(&self.subject_format).is_none() {
            errors.push(
                "ssf.subjectFormat",
                "must be `iss_sub`, `email` or `complex`",
            );
        }
        errors.range(
            "ssf.minVerificationIntervalSeconds",
            self.min_verification_interval_seconds,
            0,
            3600,
        );
        errors.range(
            "ssf.maxStreamsPerReceiver",
            self.max_streams_per_receiver,
            1,
            100,
        );
        errors.range("ssf.push.timeoutMs", self.push.timeout_ms, 100, 60_000);
        errors.range("ssf.push.maxAttempts", self.push.max_attempts, 1, 100);
        for (index, pem) in self.push.trusted_certificates.iter().enumerate() {
            if reqwest::Certificate::from_pem(pem.as_bytes()).is_err()
                || !pem.contains("-----BEGIN CERTIFICATE-----")
            {
                errors.push(
                    &format!("ssf.push.trustedCertificates[{index}]"),
                    "is not a PEM certificate",
                );
            }
        }
        for (index, host) in self.push.allowed_private_hosts.iter().enumerate() {
            if !valid_host(host) {
                errors.push(
                    &format!("ssf.push.allowedPrivateHosts[{index}]"),
                    "must be a lower-case host name",
                );
            }
        }
        errors.range("ssf.poll.maxEvents", self.poll.max_events, 1, 1000);
        errors.range("ssf.poll.maxWaitSeconds", self.poll.max_wait_seconds, 0, 60);
    }

    /// The typed form. Call only on a validated document.
    pub(crate) fn to_effective(&self) -> SsfSettings {
        SsfSettings {
            enabled: self.enabled,
            default_subjects: DefaultSubjects::parse(&self.default_subjects)
                .unwrap_or(DefaultSubjects::All),
            subject_format: SubjectFormat::parse(&self.subject_format)
                .unwrap_or(SubjectFormat::IssSub),
            min_verification_interval: Duration::seconds(
                self.min_verification_interval_seconds.clamp(0, 3600),
            ),
            max_streams_per_receiver: self.max_streams_per_receiver.clamp(1, 100) as u32,
            push_timeout: StdDuration::from_millis(self.push.timeout_ms.clamp(100, 60_000) as u64),
            push_max_attempts: self.push.max_attempts.clamp(1, 100) as u32,
            push_trusted_certificates: self.push.trusted_certificates.clone(),
            push_allowed_private_hosts: self.push.allowed_private_hosts.clone(),
            poll_max_events: self.poll.max_events.clamp(1, 1000) as u32,
            poll_max_wait: StdDuration::from_secs(self.poll.max_wait_seconds.clamp(0, 60) as u64),
        }
    }
}

/// The transmitter settings as the rest of the crate uses them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfSettings {
    pub enabled: bool,
    pub default_subjects: DefaultSubjects,
    pub subject_format: SubjectFormat,
    pub min_verification_interval: Duration,
    pub max_streams_per_receiver: u32,
    pub push_timeout: StdDuration,
    pub push_max_attempts: u32,
    pub push_trusted_certificates: Vec<String>,
    pub push_allowed_private_hosts: Vec<String>,
    pub poll_max_events: u32,
    pub poll_max_wait: StdDuration,
}

impl Default for SsfSettings {
    fn default() -> Self {
        SsfSettingsDocument::default().to_effective()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn errors_of(document: &SsfSettingsDocument, issuer: Option<&str>) -> Vec<String> {
        let mut errors = SettingsErrors::default();
        document.validate(issuer, &mut errors);
        errors.0.into_iter().map(|v| v.field).collect()
    }

    // req: ssf-7.1-b
    #[test]
    fn enabling_needs_an_https_issuer() {
        let enabled = SsfSettingsDocument {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            errors_of(&enabled, Some("http://id.example.com")),
            vec!["ssf.enabled"]
        );
        assert_eq!(errors_of(&enabled, None), vec!["ssf.enabled"]);
        assert!(errors_of(&enabled, Some("https://id.example.com")).is_empty());
        assert!(errors_of(&SsfSettingsDocument::default(), None).is_empty());
    }

    #[test]
    fn every_field_is_checked() {
        let bad = SsfSettingsDocument {
            enabled: false,
            default_subjects: "all".into(),
            subject_format: "phone".into(),
            min_verification_interval_seconds: -1,
            max_streams_per_receiver: 0,
            push: SsfPushSettingsDocument {
                timeout_ms: 5,
                max_attempts: 0,
                trusted_certificates: vec!["nope".into()],
                allowed_private_hosts: vec!["Bad Host".into()],
            },
            poll: SsfPollSettingsDocument {
                max_events: 0,
                max_wait_seconds: 61,
            },
        };
        assert_eq!(errors_of(&bad, None).len(), 10);
        let effective = SsfSettingsDocument::default().to_effective();
        assert_eq!(effective.default_subjects, DefaultSubjects::All);
        assert_eq!(effective.subject_format, SubjectFormat::IssSub);
        assert_eq!(effective.max_streams_per_receiver, 5);
        assert_eq!(effective.push_max_attempts, 10);
    }
}
