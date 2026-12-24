//! The settings of the decoupled grants and of rich authorization
//! requests: `deviceAuthorization` (RFC 8628), `ciba` (CIBA Core 1.0) and
//! `authorizationDetails` (RFC 9396) in the global document, and
//! `authorizationDetailsTypes` in an organization's. See
//! `docs/configuration.md`.

use chrono::Duration;
use hekatekey_identity::authorization_details::{DetailsType, Registry};
use hekatekey_identity::rate_limit::RateLimitPolicy;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::settings::SettingsErrors;

/// Most types one registry (global or an organization's) may hold.
pub const MAX_DETAILS_TYPES: usize = 100;

/// Attempts at entering a user code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct UserCodeRateLimitDocument {
    /// Codes one client address may submit per window (1 to 1000).
    pub max_requests: i64,
    /// The window (1 to 86400 seconds).
    pub window_seconds: i64,
}

impl Default for UserCodeRateLimitDocument {
    fn default() -> Self {
        UserCodeRateLimitDocument {
            max_requests: 10,
            window_seconds: 300,
        }
    }
}

/// The Device Authorization Grant (RFC 8628).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct DeviceSettingsDocument {
    /// Offer the grant: `/oauth/device_authorization`, the `/device` page
    /// and the grant type in metadata and registration.
    pub enabled: bool,
    /// Lifetime of a device code and its user code (60 to 3600 seconds).
    pub code_ttl_seconds: i64,
    /// Seconds a device waits between polls (1 to 60).
    pub interval_seconds: i64,
    /// Brute-force protection on the `/device` page.
    pub user_code_rate_limit: UserCodeRateLimitDocument,
}

impl Default for DeviceSettingsDocument {
    fn default() -> Self {
        DeviceSettingsDocument {
            enabled: true,
            code_ttl_seconds: 600,
            interval_seconds: 5,
            user_code_rate_limit: UserCodeRateLimitDocument::default(),
        }
    }
}

/// Ping and push callbacks to clients (CIBA Core §10.2, §10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct CibaNotificationDocument {
    /// Timeout of one callback (100 to 30000 ms).
    pub timeout_ms: i64,
    /// Host names (exact, lower case) whose notification endpoints may
    /// resolve to private, loopback or other special-use addresses. Empty:
    /// none may — a client cannot point this server at its own network.
    pub allowed_private_hosts: Vec<String>,
    /// Extra certificate authorities (PEM) endpoints may chain to, besides
    /// the public Web PKI.
    pub trusted_certificates: Vec<String>,
}

impl Default for CibaNotificationDocument {
    fn default() -> Self {
        CibaNotificationDocument {
            timeout_ms: 5000,
            allowed_private_hosts: Vec::new(),
            trusted_certificates: Vec::new(),
        }
    }
}

/// Client-Initiated Backchannel Authentication (CIBA Core 1.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct CibaSettingsDocument {
    /// Offer CIBA: `/oauth/bc-authorize`, approval pages, the inbox, the
    /// grant type in metadata and registration. Off by default — it lets
    /// clients make the server contact users.
    pub enabled: bool,
    /// Lifetime of a request that names no `requested_expiry` (30 to 3600
    /// seconds).
    pub default_expiry_seconds: i64,
    /// The longest `requested_expiry` honored (at least the default, at
    /// most 86400 seconds); longer requests are shortened to it.
    pub max_expiry_seconds: i64,
    /// Seconds a poll or ping client waits between polls (1 to 60).
    pub interval_seconds: i64,
    /// Email the user a link to the approval page (through the mailer).
    /// The inbox API and any notifier the host plugs in work either way.
    pub notify_by_email: bool,
    /// Ping and push callbacks.
    pub notification: CibaNotificationDocument,
}

impl Default for CibaSettingsDocument {
    fn default() -> Self {
        CibaSettingsDocument {
            enabled: false,
            default_expiry_seconds: 300,
            max_expiry_seconds: 1800,
            interval_seconds: 5,
            notify_by_email: true,
            notification: CibaNotificationDocument::default(),
        }
    }
}

/// Rich authorization requests (RFC 9396).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct AuthorizationDetailsSettingsDocument {
    /// The `authorization_details` types every organization accepts, each
    /// with a JSON Schema (see docs/configuration.md for the supported
    /// keywords) and how the hosted pages show it.
    #[schema(value_type = Vec<Object>)]
    pub types: Vec<DetailsType>,
}

/// The runtime form.
#[derive(Debug, Clone)]
pub struct GrantSettings {
    pub device_enabled: bool,
    pub device_code_ttl: Duration,
    pub device_interval: i64,
    pub user_code_rate_limit: RateLimitPolicy,
    pub ciba_enabled: bool,
    pub ciba_default_expiry: i64,
    pub ciba_max_expiry: i64,
    pub ciba_interval: i64,
    pub ciba_notify_by_email: bool,
    pub ciba_notification_timeout: std::time::Duration,
    pub ciba_notification_private_hosts: Vec<String>,
    pub ciba_notification_trusted_certificates: Vec<String>,
    /// The authorization details types in force (for an organization: its
    /// own over the global ones).
    pub details: Registry,
}

impl Default for GrantSettings {
    fn default() -> Self {
        to_effective(
            &DeviceSettingsDocument::default(),
            &CibaSettingsDocument::default(),
            &AuthorizationDetailsSettingsDocument::default(),
        )
    }
}

/// The runtime form of the three documents.
pub fn to_effective(
    device: &DeviceSettingsDocument,
    ciba: &CibaSettingsDocument,
    details: &AuthorizationDetailsSettingsDocument,
) -> GrantSettings {
    GrantSettings {
        device_enabled: device.enabled,
        device_code_ttl: Duration::seconds(device.code_ttl_seconds),
        device_interval: device.interval_seconds,
        user_code_rate_limit: RateLimitPolicy {
            max_requests: u32::try_from(device.user_code_rate_limit.max_requests).unwrap_or(10),
            window: Duration::seconds(device.user_code_rate_limit.window_seconds),
        },
        ciba_enabled: ciba.enabled,
        ciba_default_expiry: ciba.default_expiry_seconds,
        ciba_max_expiry: ciba.max_expiry_seconds,
        ciba_interval: ciba.interval_seconds,
        ciba_notify_by_email: ciba.notify_by_email,
        ciba_notification_timeout: std::time::Duration::from_millis(
            ciba.notification.timeout_ms.max(0) as u64,
        ),
        ciba_notification_private_hosts: ciba.notification.allowed_private_hosts.clone(),
        ciba_notification_trusted_certificates: ciba.notification.trusted_certificates.clone(),
        details: Registry::new(details.types.clone()),
    }
}

/// Add the device, CIBA and RAR metadata to `document` (RFC 8628 §4, CIBA
/// Core §4, RFC 9396 §10), for what is enabled.
pub(crate) fn advertise(
    document: &mut super::discovery::DiscoveryDocument,
    config: &crate::auth::token_routes::TokenConfig,
    grants: &GrantSettings,
) {
    use hekatekey_identity::jose::JwsAlgorithm;
    use serde_json::Value;
    if grants.device_enabled {
        document
            .grant_types_supported
            .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
        document.extra.insert(
            "device_authorization_endpoint".into(),
            Value::String(config.endpoint_url("/oauth/device_authorization")),
        );
    }
    if grants.ciba_enabled {
        document
            .grant_types_supported
            .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());
        document.extra.insert(
            "backchannel_authentication_endpoint".into(),
            Value::String(config.endpoint_url("/oauth/bc-authorize")),
        );
        document.extra.insert(
            "backchannel_token_delivery_modes_supported".into(),
            serde_json::json!(["poll", "ping", "push"]),
        );
        document.extra.insert(
            "backchannel_authentication_request_signing_alg_values_supported".into(),
            Value::from(
                JwsAlgorithm::ASYMMETRIC
                    .iter()
                    .map(|alg| alg.as_str().to_string())
                    .collect::<Vec<_>>(),
            ),
        );
        document.extra.insert(
            "backchannel_user_code_parameter_supported".into(),
            Value::Bool(false),
        );
    }
    if !grants.details.is_empty() {
        document.extra.insert(
            "authorization_details_types_supported".into(),
            Value::from(
                grants
                    .details
                    .types()
                    .iter()
                    .map(|t| t.type_name.clone())
                    .collect::<Vec<_>>(),
            ),
        );
    }
    if let Some(base) = &config.settings.mtls.base_url {
        document.mtls_endpoint_aliases = Some(super::discovery::mtls_endpoint_aliases(
            document,
            &config.issuer,
            base,
        ));
    }
}

/// Every problem with a list of types registered at `field`.
pub(crate) fn validate_types(errors: &mut SettingsErrors, field: &str, types: &[DetailsType]) {
    if types.len() > MAX_DETAILS_TYPES {
        errors.push(field, format!("at most {MAX_DETAILS_TYPES} types"));
    }
    for (index, kind) in types.iter().enumerate() {
        let at = format!("{field}[{index}]");
        for problem in kind.problems() {
            errors.push(&at, problem);
        }
        if types[..index]
            .iter()
            .any(|earlier| earlier.type_name == kind.type_name)
        {
            errors.push(
                &at,
                format!("the type {:?} is listed twice", kind.type_name),
            );
        }
        if let Some(title) = &kind.display.title {
            if let Err(e) = super::rar::compile_title(title) {
                errors.push(&format!("{at}.display.title"), e);
            }
        }
    }
}

impl DeviceSettingsDocument {
    pub(crate) fn validate(&self, errors: &mut SettingsErrors) {
        errors.range(
            "deviceAuthorization.codeTtlSeconds",
            self.code_ttl_seconds,
            60,
            3600,
        );
        errors.range(
            "deviceAuthorization.intervalSeconds",
            self.interval_seconds,
            1,
            60,
        );
        errors.range(
            "deviceAuthorization.userCodeRateLimit.maxRequests",
            self.user_code_rate_limit.max_requests,
            1,
            1000,
        );
        errors.range(
            "deviceAuthorization.userCodeRateLimit.windowSeconds",
            self.user_code_rate_limit.window_seconds,
            1,
            86400,
        );
    }
}

impl CibaSettingsDocument {
    pub(crate) fn validate(&self, errors: &mut SettingsErrors) {
        errors.range(
            "ciba.defaultExpirySeconds",
            self.default_expiry_seconds,
            30,
            3600,
        );
        errors.range(
            "ciba.maxExpirySeconds",
            self.max_expiry_seconds,
            self.default_expiry_seconds.clamp(30, 3600),
            86400,
        );
        errors.range("ciba.intervalSeconds", self.interval_seconds, 1, 60);
        errors.range(
            "ciba.notification.timeoutMs",
            self.notification.timeout_ms,
            100,
            30000,
        );
        for (index, pem) in self.notification.trusted_certificates.iter().enumerate() {
            if reqwest::Certificate::from_pem(pem.as_bytes()).is_err()
                || !pem.contains("-----BEGIN CERTIFICATE-----")
            {
                errors.push(
                    &format!("ciba.notification.trustedCertificates[{index}]"),
                    "is not a PEM certificate",
                );
            }
        }
        for (index, host) in self.notification.allowed_private_hosts.iter().enumerate() {
            let valid = !host.is_empty()
                && host.len() <= 253
                && host
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.');
            if !valid {
                errors.push(
                    &format!("ciba.notification.allowedPrivateHosts[{index}]"),
                    "must be a lower-case host name",
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_are_valid_and_types_are_checked() {
        let mut errors = SettingsErrors::default();
        DeviceSettingsDocument::default().validate(&mut errors);
        CibaSettingsDocument::default().validate(&mut errors);
        validate_types(
            &mut errors,
            "authorizationDetails.types",
            &[hekatekey_identity::authorization_details::example_payment_type()],
        );
        assert!(errors.0.is_empty(), "{:?}", errors.0);

        let bad: Vec<DetailsType> = serde_json::from_value(json!([
            {"type": "urn:a", "schema": {"type": "object", "pattern": "x"}},
            {"type": "urn:a", "schema": {"type": "object"}},
            {"type": "urn:b", "schema": {"type": "object"},
             "display": {"title": "{% for %}"}},
        ]))
        .unwrap();
        let mut errors = SettingsErrors::default();
        validate_types(&mut errors, "authorizationDetails.types", &bad);
        let fields: Vec<&str> = errors.0.iter().map(|v| v.field.as_str()).collect();
        assert!(fields.contains(&"authorizationDetails.types[0]"));
        assert!(fields.contains(&"authorizationDetails.types[1]"));
        assert!(fields.contains(&"authorizationDetails.types[2].display.title"));

        let mut errors = SettingsErrors::default();
        CibaSettingsDocument {
            max_expiry_seconds: 10,
            ..CibaSettingsDocument::default()
        }
        .validate(&mut errors);
        assert!(!errors.0.is_empty());
    }
}
