//! The `logout` settings document: RP-Initiated, Front-Channel and
//! Back-Channel Logout. See `docs/configuration.md` ("Logout").

use std::time::Duration as StdDuration;

use chrono::Duration;
use hekatekey_identity::logout::DEFAULT_LOGOUT_TOKEN_TTL_SECONDS;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::settings::SettingsErrors;

/// Back-channel logout delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct BackchannelSettingsDocument {
    /// Timeout of one logout request, response included (100 to 60000 ms).
    pub timeout_ms: i64,
    /// Attempts per logout before it is given up on (1 to 50). Only
    /// recoverable failures (no answer, 5xx, 429) are retried.
    pub max_attempts: i64,
    /// Lifetime of a Logout Token (30 to 600 seconds).
    pub token_ttl_seconds: i64,
    /// Extra certificate authorities (PEM) RPs' logout endpoints may chain
    /// to, besides the public Web PKI.
    pub trusted_certificates: Vec<String>,
    /// Host names (exact, lower case) whose logout endpoints may resolve
    /// to private, loopback or other special-use addresses. Empty: none may.
    pub allowed_private_hosts: Vec<String>,
}

impl Default for BackchannelSettingsDocument {
    fn default() -> Self {
        BackchannelSettingsDocument {
            timeout_ms: 5_000,
            max_attempts: 5,
            token_ttl_seconds: DEFAULT_LOGOUT_TOKEN_TTL_SECONDS,
            trusted_certificates: Vec::new(),
            allowed_private_hosts: Vec::new(),
        }
    }
}

/// OpenID Connect logout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct LogoutSettingsDocument {
    /// Sign out without asking when the request carries a valid
    /// `id_token_hint` naming the browser's current session and user.
    /// Otherwise (and by default) the user always confirms.
    pub skip_confirmation_with_id_token_hint: bool,
    /// Also revoke the session's `offline_access` refresh tokens (which
    /// otherwise outlive the session, as Back-Channel Logout §2.7 advises).
    pub revoke_offline_tokens: bool,
    /// How long an end-session request waits for the user's answer (60 to
    /// 3600 seconds).
    pub request_ttl_seconds: i64,
    pub backchannel: BackchannelSettingsDocument,
}

impl Default for LogoutSettingsDocument {
    fn default() -> Self {
        LogoutSettingsDocument {
            skip_confirmation_with_id_token_hint: false,
            revoke_offline_tokens: false,
            request_ttl_seconds: 600,
            backchannel: BackchannelSettingsDocument::default(),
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

impl LogoutSettingsDocument {
    pub(crate) fn validate(&self, errors: &mut SettingsErrors) {
        errors.range(
            "logout.requestTtlSeconds",
            self.request_ttl_seconds,
            60,
            3600,
        );
        let backchannel = &self.backchannel;
        errors.range(
            "logout.backchannel.timeoutMs",
            backchannel.timeout_ms,
            100,
            60_000,
        );
        errors.range(
            "logout.backchannel.maxAttempts",
            backchannel.max_attempts,
            1,
            50,
        );
        errors.range(
            "logout.backchannel.tokenTtlSeconds",
            backchannel.token_ttl_seconds,
            30,
            600,
        );
        for (index, pem) in backchannel.trusted_certificates.iter().enumerate() {
            if reqwest::Certificate::from_pem(pem.as_bytes()).is_err()
                || !pem.contains("-----BEGIN CERTIFICATE-----")
            {
                errors.push(
                    &format!("logout.backchannel.trustedCertificates[{index}]"),
                    "is not a PEM certificate",
                );
            }
        }
        for (index, host) in backchannel.allowed_private_hosts.iter().enumerate() {
            if !valid_host(host) {
                errors.push(
                    &format!("logout.backchannel.allowedPrivateHosts[{index}]"),
                    "must be a lower-case host name",
                );
            }
        }
    }

    /// The typed form. Call only on a validated document.
    pub(crate) fn to_effective(&self) -> LogoutSettings {
        let backchannel = &self.backchannel;
        LogoutSettings {
            skip_confirmation_with_id_token_hint: self.skip_confirmation_with_id_token_hint,
            revoke_offline_tokens: self.revoke_offline_tokens,
            request_ttl: Duration::seconds(self.request_ttl_seconds.clamp(60, 3600)),
            backchannel_timeout: StdDuration::from_millis(
                backchannel.timeout_ms.clamp(100, 60_000) as u64,
            ),
            backchannel_max_attempts: backchannel.max_attempts.clamp(1, 50) as u32,
            logout_token_ttl: Duration::seconds(backchannel.token_ttl_seconds.clamp(30, 600)),
            backchannel_trusted_certificates: backchannel.trusted_certificates.clone(),
            backchannel_allowed_private_hosts: backchannel.allowed_private_hosts.clone(),
        }
    }
}

/// The logout settings as the rest of the crate uses them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutSettings {
    pub skip_confirmation_with_id_token_hint: bool,
    pub revoke_offline_tokens: bool,
    pub request_ttl: Duration,
    pub backchannel_timeout: StdDuration,
    pub backchannel_max_attempts: u32,
    pub logout_token_ttl: Duration,
    pub backchannel_trusted_certificates: Vec<String>,
    pub backchannel_allowed_private_hosts: Vec<String>,
}

impl Default for LogoutSettings {
    fn default() -> Self {
        LogoutSettingsDocument::default().to_effective()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_and_lists_are_validated() {
        let mut errors = SettingsErrors::default();
        LogoutSettingsDocument::default().validate(&mut errors);
        assert!(errors.0.is_empty());
        let document = LogoutSettingsDocument {
            request_ttl_seconds: 5,
            backchannel: BackchannelSettingsDocument {
                timeout_ms: 1,
                max_attempts: 0,
                token_ttl_seconds: 3600,
                trusted_certificates: vec!["nope".into()],
                allowed_private_hosts: vec!["Bad Host".into()],
            },
            ..LogoutSettingsDocument::default()
        };
        let mut errors = SettingsErrors::default();
        document.validate(&mut errors);
        let mut fields: Vec<String> = errors.0.into_iter().map(|v| v.field).collect();
        fields.sort();
        assert_eq!(
            fields,
            [
                "logout.backchannel.allowedPrivateHosts[0]",
                "logout.backchannel.maxAttempts",
                "logout.backchannel.timeoutMs",
                "logout.backchannel.tokenTtlSeconds",
                "logout.backchannel.trustedCertificates[0]",
                "logout.requestTtlSeconds",
            ]
        );
    }

    // req: oidc-backchannel-logout-4-a
    #[test]
    fn logout_tokens_are_short_lived_by_default() {
        let settings = LogoutSettings::default();
        assert!(settings.logout_token_ttl <= Duration::minutes(2));
        assert!(!settings.skip_confirmation_with_id_token_hint);
        assert!(!settings.revoke_offline_tokens);
    }
}
