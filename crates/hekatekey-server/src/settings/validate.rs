//! Validation and strict JSON parsing for settings documents.

use hekatekey_core::Error;
use hekatekey_identity::client::{is_valid_scope_name, ScopeSet};
use hekatekey_identity::password_policy::{
    MAX_ALLOWED_MAX_LENGTH, MAX_ALLOWED_MIN_LENGTH, MIN_ALLOWED_MAX_LENGTH, MIN_ALLOWED_MIN_LENGTH,
};
use hekatekey_identity::password_rules::PasswordRules;
use hekatekey_identity::role::Role;
use hekatekey_identity::signing_key::SigningAlgorithm;
use serde::Serialize;
use url::{Host, Url};
use utoipa::ToSchema;

use super::types::{GlobalSettings, OrganizationSettings};
use crate::auth::client_ip::Cidr;
use crate::auth::mail::{parse_public_url, MailerKind};
use crate::auth::SignupPolicy;
use crate::clients::settings::validate_org_overrides;
use crate::ui::theme::ThemeSettings;

/// Roles a `roleScopes` entry may name.
const MAPPABLE_ROLES: [Role; 4] = [Role::Owner, Role::Admin, Role::Member, Role::Viewer];

/// One problem with a settings document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SettingsViolation {
    /// The JSON path of the offending field, e.g. `lockout.maxFailures`.
    pub field: String,
    pub message: String,
}

/// Every problem found, not just the first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SettingsErrors(pub Vec<SettingsViolation>);

impl SettingsErrors {
    pub(crate) fn push(&mut self, field: &str, message: impl Into<String>) {
        self.0.push(SettingsViolation {
            field: field.to_string(),
            message: message.into(),
        });
    }

    pub(crate) fn range(&mut self, field: &str, value: i64, min: i64, max: i64) {
        if !(min..=max).contains(&value) {
            self.push(field, format!("must be between {min} and {max}"));
        }
    }

    fn into_result(self) -> Result<(), SettingsErrors> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(self)
        }
    }
}

impl std::fmt::Display for SettingsErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts: Vec<String> = self
            .0
            .iter()
            .map(|violation| format!("{}: {}", violation.field, violation.message))
            .collect();
        write!(f, "invalid settings: {}", parts.join("; "))
    }
}

impl From<SettingsErrors> for Error {
    fn from(e: SettingsErrors) -> Self {
        let field = e.0.first().map(|v| v.field.clone()).unwrap_or_default();
        Error::invalid(field, e.to_string())
    }
}

pub(super) fn parse_role_name(raw: &str) -> Option<Role> {
    MAPPABLE_ROLES.into_iter().find(|role| role.as_str() == raw)
}

/// A DNS host name: lower-case labels of letters, digits and hyphens.
pub fn is_valid_host_name(raw: &str) -> bool {
    raw.len() <= 253
        && raw.contains('.')
        && raw.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

fn push_theme_violations(errors: &mut SettingsErrors, prefix: &str, theme: &ThemeSettings) {
    for (field, message) in theme.violations() {
        errors.push(&format!("{prefix}.{field}"), message);
    }
}

/// Whether `url` (normalized) may be the token issuer: `https`, or `http`
/// on a loopback host.
pub(crate) fn is_secure_issuer(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let Ok(url) = Url::parse(url) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let loopback = match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => return false,
    };
    url.scheme() == "https" || (url.scheme() == "http" && loopback)
}

pub(super) fn valid_audience(raw: &str) -> bool {
    !raw.trim().is_empty() && raw.len() <= 512 && !raw.chars().any(char::is_whitespace)
}

impl GlobalSettings {
    /// Every rule a stored document must satisfy.
    pub fn validate(&self) -> Result<(), SettingsErrors> {
        let mut errors = SettingsErrors::default();
        self.validate_core(&mut errors);
        self.validate_login_hardening(&mut errors);
        self.validate_oauth_and_mfa(&mut errors);
        self.validate_tokens(&mut errors);
        self.validate_dpop_and_exchange(&mut errors);
        self.validate_scopes(&mut errors);
        self.validate_subsystems(&mut errors);
        self.validate_password_policy(&mut errors);
        self.validate_webauthn(&mut errors);
        errors.into_result()
    }

    fn validate_core(&self, errors: &mut SettingsErrors) {
        if let Some(url) = &self.public_url {
            if parse_public_url(url).is_none() {
                errors.push("publicUrl", "must be an absolute http(s) URL");
            }
        }
        if let Some(url) = &self.issuer {
            if parse_public_url(url).is_none() {
                errors.push("issuer", "must be an absolute http(s) URL");
            }
        }
        // Every endpoint URL in the metadata document is built from the
        // issuer (or, without one, the public URL): none may be plain HTTP
        // (RFC 7009 §2, RFC 8414 §2, RFC 9700 §2.6), except on a loopback
        // host for development.
        let effective_issuer = self.issuer.as_ref().or(self.public_url.as_ref());
        if let Some(url) = effective_issuer.and_then(|url| parse_public_url(url)) {
            let field = if self.issuer.is_some() {
                "issuer"
            } else {
                "publicUrl"
            };
            if url.contains(['?', '#']) {
                errors.push(
                    field,
                    "the token issuer has no query or fragment (RFC 8414 §2)",
                );
            } else if !is_secure_issuer(&url) {
                errors.push(
                    field,
                    "the token issuer must be an https URL (http only on a loopback host, for development)",
                );
            }
        }
        if SignupPolicy::parse(&self.signup).is_none() {
            errors.push(
                "signup",
                "must be `open`, `first-account-only` or `invite-only`",
            );
        }
        if MailerKind::parse(&self.mailer).is_none() {
            errors.push("mailer", "must be `log` or `none`");
        }
        errors.range("sessionTtlHours", self.session_ttl_hours, 1, 8760);
        if let Some(seconds) = self.session_idle_timeout_seconds {
            errors.range("sessionIdleTimeoutSeconds", seconds, 60, 365 * 86_400);
        }
    }

    fn validate_login_hardening(&self, errors: &mut SettingsErrors) {
        errors.range(
            "lockout.maxFailures",
            i64::from(self.lockout.max_failures),
            1,
            100,
        );
        errors.range(
            "lockout.windowSeconds",
            self.lockout.window_seconds,
            60,
            86_400,
        );
        errors.range("lockout.lockSeconds", self.lockout.lock_seconds, 60, 86_400);
        errors.range(
            "rateLimit.maxRequests",
            i64::from(self.rate_limit.max_requests),
            1,
            100_000,
        );
        errors.range(
            "rateLimit.windowSeconds",
            self.rate_limit.window_seconds,
            1,
            86_400,
        );
    }

    fn validate_oauth_and_mfa(&self, errors: &mut SettingsErrors) {
        errors.range(
            "oauth.authorizationCodeTtlSeconds",
            self.oauth.authorization_code_ttl_seconds,
            10,
            600,
        );
        errors.range(
            "oauth.interactionTtlSeconds",
            self.oauth.interaction_ttl_seconds,
            60,
            3600,
        );
        errors.range(
            "oauth.idTokenTtlSeconds",
            self.oauth.id_token_ttl_seconds,
            60,
            86_400,
        );
        errors.range(
            "oauth.pushedRequestTtlSeconds",
            self.oauth.pushed_request_ttl_seconds,
            10,
            hekatekey_identity::par::MAX_REQUEST_URI_TTL_SECONDS,
        );
        push_theme_violations(errors, "theme", &self.theme);
        for (index, entry) in self.trusted_proxies.iter().enumerate() {
            if Cidr::parse(entry).is_none() {
                errors.push(
                    &format!("trustedProxies[{index}]"),
                    format!("`{entry}` is not a network (address or address/prefix)"),
                );
            }
        }
        errors.range(
            "mfa.challengeTtlSeconds",
            self.mfa.challenge_ttl_seconds,
            30,
            1800,
        );
        let issuer = self.mfa.totp_issuer.trim();
        if issuer.is_empty() || issuer.chars().count() > 64 || issuer.contains(':') {
            errors.push("mfa.totpIssuer", "must be 1 to 64 characters without `:`");
        }
    }

    fn validate_tokens(&self, errors: &mut SettingsErrors) {
        let tokens = &self.tokens;
        if let Some(audience) = &tokens.audience {
            if !valid_audience(audience) {
                errors.push(
                    "tokens.audience",
                    "must be a non-empty string without spaces",
                );
            }
        }
        errors.range(
            "tokens.accessTokenTtlSeconds",
            tokens.access_token_ttl_seconds,
            60,
            3600,
        );
        errors.range(
            "tokens.refreshIdleTimeoutSeconds",
            tokens.refresh_idle_timeout_seconds,
            300,
            365 * 86_400,
        );
        errors.range(
            "tokens.refreshAbsoluteLifetimeSeconds",
            tokens.refresh_absolute_lifetime_seconds,
            300,
            365 * 86_400,
        );
        if tokens.refresh_absolute_lifetime_seconds < tokens.refresh_idle_timeout_seconds {
            errors.push(
                "tokens.refreshAbsoluteLifetimeSeconds",
                "must be at least refreshIdleTimeoutSeconds",
            );
        }
        for (field, value) in [
            ("tokens.signingAlgorithm", &tokens.signing_algorithm),
            (
                "tokens.responseSigningAlgorithm",
                &tokens.response_signing_algorithm,
            ),
        ] {
            match SigningAlgorithm::parse(value) {
                None => errors.push(
                    field,
                    "must be `ML-DSA-65`, `ML-DSA-87`, `ES256`, `RS256` or `PS256`",
                ),
                Some(alg) if tokens.pqc_only && !alg.is_post_quantum() => errors.push(
                    field,
                    "when `tokens.pqcOnly` is enabled, must be a post-quantum algorithm (`ML-DSA-65` or `ML-DSA-87`)",
                ),
                Some(_) => {}
            }
        }
        if tokens.pqc_only && self.fapi_profile.is_fapi() {
            errors.push(
                "tokens.pqcOnly",
                "cannot be enabled together with a FAPI 2.0 profile (FAPI 2.0 mandates PS256, ES256 or EdDSA)",
            );
        }
        errors.range(
            "tokens.keyRetireGraceSeconds",
            tokens.key_retire_grace_seconds,
            0,
            86_400,
        );
        errors.range(
            "tokens.clockLeewaySeconds",
            tokens.clock_leeway_seconds,
            0,
            300,
        );
    }

    fn validate_dpop_and_exchange(&self, errors: &mut SettingsErrors) {
        if self.dpop.signing_alg_values.is_empty() {
            errors.push("dpop.signingAlgValues", "at least one algorithm");
        }
        for (index, alg) in self.dpop.signing_alg_values.iter().enumerate() {
            if !hekatekey_resource::JwsAlgorithm::parse(alg).is_some_and(|alg| !alg.is_symmetric())
            {
                errors.push(
                    &format!("dpop.signingAlgValues[{index}]"),
                    "must be an asymmetric JWS algorithm: RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA, ML-DSA-65 or ML-DSA-87",
                );
            }
        }
        if self.tokens.pqc_only
            && !self.dpop.signing_alg_values.is_empty()
            && !self.dpop.signing_alg_values.iter().any(|alg| {
                hekatekey_resource::JwsAlgorithm::parse(alg)
                    .is_some_and(hekatekey_resource::JwsAlgorithm::is_post_quantum)
            })
        {
            errors.push(
                "dpop.signingAlgValues",
                "when `tokens.pqcOnly` is enabled, must include at least one post-quantum algorithm (`ML-DSA-65` or `ML-DSA-87`)",
            );
        }
        errors.range(
            "dpop.nonceRotationSeconds",
            self.dpop.nonce_rotation_seconds,
            10,
            3600,
        );
        errors.range(
            "dpop.proofMaxAgeSeconds",
            self.dpop.proof_max_age_seconds,
            5,
            300,
        );
        errors.range(
            "tokenExchange.maxDelegationDepth",
            i64::from(self.token_exchange.max_delegation_depth),
            1,
            10,
        );
        errors.range(
            "oauthRateLimit.maxRequests",
            i64::from(self.oauth_rate_limit.max_requests),
            1,
            1_000_000,
        );
        errors.range(
            "oauthRateLimit.windowSeconds",
            self.oauth_rate_limit.window_seconds,
            1,
            86_400,
        );
        errors.range(
            "passwordGrantRateLimit.maxRequests",
            i64::from(self.password_grant_rate_limit.max_requests),
            1,
            1_000_000,
        );
        errors.range(
            "passwordGrantRateLimit.windowSeconds",
            self.password_grant_rate_limit.window_seconds,
            1,
            86_400,
        );
    }

    fn validate_scopes(&self, errors: &mut SettingsErrors) {
        let mut catalog = ScopeSet::empty();
        for (index, name) in self.scope_catalog.iter().enumerate() {
            match hekatekey_identity::client::Scope::parse(name) {
                Ok(scope) => catalog.insert(scope),
                Err(e) => errors.push(&format!("scopeCatalog[{index}]"), e.to_string()),
            }
        }
        if self.scope_catalog.len() > 1000 {
            errors.push("scopeCatalog", "at most 1000 scopes");
        }
        for (role, scopes) in &self.role_scopes {
            if parse_role_name(role).is_none() {
                errors.push(
                    &format!("roleScopes.{role}"),
                    "must be one of owner, admin, member, viewer",
                );
            }
            for scope in scopes {
                if !is_valid_scope_name(scope) {
                    errors.push(
                        &format!("roleScopes.{role}"),
                        format!("`{scope}` is not a valid scope name"),
                    );
                } else if !catalog.allows(scope) {
                    errors.push(
                        &format!("roleScopes.{role}"),
                        format!("`{scope}` is not in scopeCatalog"),
                    );
                }
            }
        }
    }

    fn validate_subsystems(&self, errors: &mut SettingsErrors) {
        self.clients.validate(errors);
        self.scim.validate(errors);
        let effective_issuer = self
            .issuer
            .as_deref()
            .or(self.public_url.as_deref())
            .and_then(parse_public_url);
        self.ssf.validate(effective_issuer.as_deref(), errors);
        if let Some(url) = &self.mtls_base_url {
            match parse_public_url(url) {
                Some(url) if url.contains(['?', '#']) => {
                    errors.push("mtlsBaseUrl", "has no query or fragment")
                }
                Some(url) if !is_secure_issuer(&url) => errors.push(
                    "mtlsBaseUrl",
                    "must be an https URL (http only on a loopback host, for development)",
                ),
                Some(_) => {}
                None => errors.push("mtlsBaseUrl", "must be an absolute http(s) URL"),
            }
        }
        self.mtls.validate(self.mtls_base_url.as_deref(), errors);
        self.device_authorization.validate(errors);
        self.ciba.validate(errors);
        crate::oauth::grant_settings::validate_types(
            errors,
            "authorizationDetails.types",
            &self.authorization_details.types,
        );
        self.logout.validate(errors);
    }

    fn validate_password_policy(&self, errors: &mut SettingsErrors) {
        errors.range(
            "passwordPolicy.minLength",
            self.password_policy.min_length as i64,
            MIN_ALLOWED_MIN_LENGTH as i64,
            MAX_ALLOWED_MIN_LENGTH as i64,
        );
        errors.range(
            "passwordPolicy.maxLength",
            self.password_policy.max_length as i64,
            MIN_ALLOWED_MAX_LENGTH as i64,
            MAX_ALLOWED_MAX_LENGTH as i64,
        );
        if self.password_policy.min_length > self.password_policy.max_length {
            errors.push("passwordPolicy.minLength", "must be at most maxLength");
        }
        if let Some(standalone) = self.password_policy.min_length_without_mfa {
            errors.range(
                "passwordPolicy.minLengthWithoutMfa",
                standalone as i64,
                MIN_ALLOWED_MIN_LENGTH as i64,
                MAX_ALLOWED_MIN_LENGTH as i64,
            );
            if standalone > self.password_policy.max_length {
                errors.push(
                    "passwordPolicy.minLengthWithoutMfa",
                    "must be at most maxLength",
                );
            }
        }
    }

    fn validate_webauthn(&self, errors: &mut SettingsErrors) {
        errors.range(
            "webauthn.challengeTtlSeconds",
            self.webauthn.challenge_ttl_seconds,
            30,
            600,
        );
        let rp_name = self.webauthn.rp_name.trim();
        if rp_name.is_empty()
            || rp_name.chars().count() > hekatekey_identity::webauthn::MAX_PASSKEY_LABEL_LEN
        {
            errors.push("webauthn.rpName", "must be 1 to 120 characters");
        }
        if let Some(rp_id) = self.webauthn.rp_id.as_deref() {
            let trimmed = rp_id.trim();
            let valid_rp = !trimmed.is_empty()
                && !trimmed.chars().any(char::is_whitespace)
                && !trimmed.contains(['/', ':', '?', '#'])
                && (trimmed.eq_ignore_ascii_case("localhost")
                    || trimmed == "127.0.0.1"
                    || is_valid_host_name(&trimmed.to_ascii_lowercase()));
            if !valid_rp {
                errors.push(
                    "webauthn.rpId",
                    "must be a valid domain name (or localhost)",
                );
            }
        }
        for (index, origin) in self.webauthn.allowed_origins.iter().enumerate() {
            match Url::parse(origin) {
                Ok(parsed)
                    if is_secure_issuer(origin)
                        && parsed.path() == "/"
                        && parsed.query().is_none()
                        && parsed.fragment().is_none()
                        && !origin.ends_with('/') => {}
                _ => errors.push(
                    &format!("webauthn.allowedOrigins[{index}]"),
                    "must be an https origin (`scheme://host[:port]`, no path or trailing slash; http allowed on loopback)",
                ),
            }
        }
    }
}

impl OrganizationSettings {
    pub fn validate(&self) -> Result<(), SettingsErrors> {
        self.validate_against(None)
    }

    /// Validate organization settings, allowing an unchanged legacy
    /// `passwordPolicy` string persisted by an earlier release to pass via
    /// [`PasswordRules::parse_stored`] so administrators can update unrelated
    /// realm fields without hitting a 400. Any new or modified `passwordPolicy`
    /// is still strictly validated with [`PasswordRules::parse`].
    pub fn validate_against(
        &self,
        previous: Option<&OrganizationSettings>,
    ) -> Result<(), SettingsErrors> {
        let mut errors = SettingsErrors::default();
        for (field, message) in self.sessions.iter().flat_map(|own| own.problems()) {
            errors.push(&format!("sessions.{field}"), message);
        }
        for (field, message) in self.brute_force.iter().flat_map(|own| own.problems()) {
            errors.push(&format!("bruteForce.{field}"), message);
        }
        for (field, message) in self.otp_policy.iter().flat_map(|own| own.problems()) {
            errors.push(&format!("otpPolicy.{field}"), message);
        }
        for (field, message) in self.security_headers.iter().flat_map(|own| own.problems()) {
            errors.push(&format!("securityHeaders.{field}"), message);
        }
        for (field, message) in self.languages.iter().flat_map(|own| own.problems()) {
            errors.push(&format!("languages.{field}"), message);
        }
        if let Some(policy) = self.password_policy.as_deref() {
            let unchanged = previous
                .and_then(|p| p.password_policy.as_deref())
                .is_some_and(|prev| prev.trim() == policy.trim());
            let parsed = if unchanged {
                PasswordRules::parse_stored(policy)
            } else {
                PasswordRules::parse(policy)
            };
            if let Err(problem) = parsed {
                errors.push("passwordPolicy", problem);
            }
        }
        let code = self.authorization_code_ttl_seconds;
        for (field, value, min, max) in [
            ("authorizationCodeTtlSeconds", code, 10, 600),
            (
                "interactionTtlSeconds",
                self.interaction_ttl_seconds,
                60,
                3600,
            ),
            (
                "userActionTtlSeconds",
                self.user_action_ttl_seconds,
                60,
                3600,
            ),
            (
                "deviceCodeTtlSeconds",
                self.device_code_ttl_seconds,
                60,
                3600,
            ),
            ("deviceIntervalSeconds", self.device_interval_seconds, 1, 60),
            ("userLinkTtlSeconds", self.user_link_ttl_seconds, 60, 86_400),
            (
                "adminLinkTtlSeconds",
                self.admin_link_ttl_seconds,
                60,
                86_400,
            ),
        ] {
            if let Some(value) = value {
                errors.range(field, value, min, max);
            }
        }
        if let Some(seconds) = self.mfa_challenge_ttl_seconds {
            errors.range("mfaChallengeTtlSeconds", seconds, 30, 1800);
        }
        if let Some(seconds) = self.access_token_ttl_seconds {
            errors.range("accessTokenTtlSeconds", seconds, 60, 3600);
        }
        for (field, value) in [
            ("signingAlgorithm", &self.signing_algorithm),
            ("responseSigningAlgorithm", &self.response_signing_algorithm),
        ] {
            if let Some(alg) = value {
                if SigningAlgorithm::parse(alg).is_none() {
                    errors.push(
                        field,
                        "must be `ML-DSA-65`, `ML-DSA-87`, `ES256`, `RS256` or `PS256`",
                    );
                }
            }
        }
        if let Some(theme) = &self.theme {
            push_theme_violations(&mut errors, "theme", theme);
        }
        if let Some(domain) = &self.custom_domain {
            if !is_valid_host_name(domain) {
                errors.push(
                    "customDomain",
                    "must be a lower-case host name such as login.example.com",
                );
            }
        }
        validate_org_overrides(
            &mut errors,
            self.registration_policy.as_deref(),
            self.metadata_document_allowed_domains.as_deref(),
            self.metadata_document_denied_domains.as_deref(),
            self.jwt_bearer_issuers.as_deref(),
        );
        if let Some(types) = &self.authorization_details_types {
            crate::oauth::grant_settings::validate_types(
                &mut errors,
                "authorizationDetailsTypes",
                types,
            );
        }
        errors.into_result()
    }

    /// Additional rules that depend on the deployment's global settings
    /// (for example `tokens.pqcOnly`).
    pub fn validate_against_global(
        &self,
        global: &super::EffectiveSettings,
    ) -> Result<(), SettingsErrors> {
        let mut errors = SettingsErrors::default();
        if global.tokens.pqc_only {
            for (field, value) in [
                ("signingAlgorithm", &self.signing_algorithm),
                ("responseSigningAlgorithm", &self.response_signing_algorithm),
            ] {
                if let Some(alg) = value
                    .as_deref()
                    .and_then(SigningAlgorithm::parse)
                    .filter(|alg| !alg.is_post_quantum())
                {
                    errors.push(
                        field,
                        format!(
                            "`{}` is not allowed while deployment `tokens.pqcOnly` is enabled \
                             (must be `ML-DSA-65` or `ML-DSA-87`)",
                            alg.as_str()
                        ),
                    );
                }
            }
            if self.fapi_profile.is_some_and(|profile| profile.is_fapi()) {
                errors.push(
                    "fapiProfile",
                    "cannot be enabled while deployment `tokens.pqcOnly` is enabled",
                );
            }
        }
        errors.into_result()
    }
}

/// Parse and validate a global document as submitted (strict: unknown
/// fields refused). URLs are stored normalized (trimmed, no trailing
/// slash), so the `issuer` a client reads back from the metadata document
/// is exactly the configured one.
pub fn parse_global(document: &serde_json::Value) -> Result<GlobalSettings, Error> {
    let mut parsed: GlobalSettings = serde_json::from_value(document.clone())
        .map_err(|e| Error::invalid("settings", e.to_string()))?;
    parsed.validate()?;
    parsed.public_url = parsed.public_url.as_deref().and_then(parse_public_url);
    parsed.issuer = parsed.issuer.as_deref().and_then(parse_public_url);
    parsed.mtls_base_url = parsed.mtls_base_url.as_deref().and_then(parse_public_url);
    Ok(parsed)
}

/// Parse and validate an organization document as submitted.
pub fn parse_organization(document: &serde_json::Value) -> Result<OrganizationSettings, Error> {
    let parsed: OrganizationSettings = serde_json::from_value(document.clone())
        .map_err(|e| Error::invalid("settings", e.to_string()))?;
    parsed.validate()?;
    Ok(parsed)
}
