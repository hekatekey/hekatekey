//! What an administrator decides about a provider beyond its endpoints.
//!
//! A setting that would keep somebody out is enforced, or refused when it is
//! saved ([`ProviderSettings::validate`]): never kept and ignored.

use std::collections::BTreeMap;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::client_auth::{check_apple_key, ClientAuthMethod};
use super::preset::ProviderPreset;
use super::{validate_https_url, BrokerError};
use crate::idp_mapper::SyncMode;
use crate::jose::JwsAlgorithm;

const MAX_SETTING_LEN: usize = 512;
const MAX_TOKEN_READERS: usize = 100;
const MAX_EXTRA_CONFIG_ENTRIES: usize = 64;

/// Explicit allowlist of non-restrictive, non-credential Keycloak `config`
/// keys preserved in [`ProviderSettings::extra_config`] for Admin API /
/// Terraform round-trip parity.
pub const EXTRA_CONFIG_ALLOWLIST: &[&str] = &[
    "guiOrder",
    "loginHint",
    "hideOnLoginPage",
    "prompt",
    "uiLocales",
    "forwardParameters",
    "caseSensitiveOriginalUsername",
    "acceptsPromptNoneForwardFromClient",
    "sendIdTokenOnLogout",
    "sendClientIdOnLogout",
    "backchannelSupported",
    "passMaxAge",
    "disableUserInfo",
    "displayName",
    "iconClasses",
];

/// Whether an unknown `config` key name looks like a credential, token, or
/// secret that must be refused and never persisted in plaintext metadata.
pub fn is_credential_config_key(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "secret",
        "password",
        "passwd",
        "private",
        "token",
        "credential",
        "apikey",
        "api_key",
        "access_key",
        "auth_key",
        "bearer",
        "cookie",
        "jwt",
        "pem",
        "key",
    ]
    .iter()
    .any(|word| lower.contains(word))
}

/// The settings of a provider. All of them have a default, which is what a
/// provider from before they existed has.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProviderSettings {
    /// How this server authenticates at the token endpoint; the preset's way
    /// when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_auth: Option<ClientAuthMethod>,
    /// What the client secret signs the assertion with (`HS256`, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_assertion_alg: Option<String>,
    /// The assertion's `aud`; the token endpoint when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_assertion_audience: Option<String>,
    /// Apple: the team and the key whose `.p8` file is the client secret.
    /// Without them the client secret is the JWT that Apple asks for, made
    /// elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Microsoft: a directory's id or domain, `common`, `organizations` or
    /// `consumers`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Google: only accounts of these Workspace domains (comma-separated), or
    /// of any (`*`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosted_domain: Option<String>,
    /// Google: ask for a refresh token.
    #[serde(skip_serializing_if = "is_false")]
    pub offline_access: bool,
    /// Generic OAuth 2.0: where the description of the user has each value.
    #[serde(skip_serializing_if = "ClaimNames::is_empty")]
    pub claims: ClaimNames,
    /// Only users with this claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_filter: Option<ClaimFilter>,
    /// GitHub, GitLab and OpenShift: the address of an installation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// GitHub: the address of an installation's API.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_url: Option<String>,
    /// GitHub and GitLab: the installation confirms its users' emails, so
    /// that its word on one counts ([`super::IdentityProvider::confirms_emails`]).
    #[serde(skip_serializing_if = "is_false")]
    pub confirms_emails: bool,
    /// PayPal and Gov.br: sandbox / staging environment.
    #[serde(skip_serializing_if = "is_false")]
    pub sandbox: bool,
    /// Stack Overflow: the application's request key, which is no secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_key: Option<String>,
    /// Facebook: more fields to ask of the profile, comma-separated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_fields: Option<String>,
    /// Keep the tokens the provider issues, for applications to read.
    #[serde(skip_serializing_if = "is_false")]
    pub store_tokens: bool,
    /// The applications that may read them, by `clientId`. None unless named.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub token_readers: Vec<String>,
    /// Those applications get the refresh token too.
    #[serde(skip_serializing_if = "is_false")]
    pub share_refresh_token: bool,
    /// Give the users created through this provider the role that reads them.
    #[serde(skip_serializing_if = "is_false")]
    pub grant_read_token: bool,
    /// Sign-in goes straight to this provider.
    #[serde(skip_serializing_if = "is_false")]
    pub default_provider: bool,
    /// Not shown on the sign-in page; `kc_idp_hint` still names it.
    #[serde(skip_serializing_if = "is_false")]
    pub hide_on_login: bool,
    /// First-broker-login profile review mode (`off`, `missing`, `on`).
    #[serde(skip_serializing_if = "UpdateProfileMode::is_off")]
    pub update_profile_on_first_login: UpdateProfileMode,
    /// Synchronization mode for profile updates and IdP mappers (`IMPORT`, `FORCE`, `LEGACY`).
    #[serde(default, skip_serializing_if = "is_default_sync_mode")]
    pub sync_mode: SyncMode,
    /// Non-restrictive Keycloak `config` metadata preserved for Admin API
    /// round-tripping (such as `guiOrder` or `loginHint`). Never holds
    /// restrictive keys or credentials.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_config: BTreeMap<String, String>,
}

fn is_default_sync_mode(mode: &SyncMode) -> bool {
    *mode == SyncMode::Import
}

/// Whether first-time brokered sign-in pauses for the user to review/complete
/// their profile (`idp-review-profile`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateProfileMode {
    /// Do not prompt for profile review on first broker login.
    #[default]
    Off,
    /// Prompt only when email, first name, or last name is missing.
    Missing,
    /// Always prompt on first broker login before completing sign-in.
    On,
}

impl UpdateProfileMode {
    pub fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Missing => "missing",
            Self::On => "on",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "false" => Some(Self::Off),
            "missing" => Some(Self::Missing),
            "on" | "true" => Some(Self::On),
            _ => None,
        }
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

/// Claim names or paths (`profile.email`; see [`claim`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ClaimNames {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

impl ClaimNames {
    pub fn is_empty(&self) -> bool {
        *self == ClaimNames::default()
    }
}

/// A claim a user must have, and a regular expression that the whole of it
/// (or of one of its values) must match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimFilter {
    pub name: String,
    pub value: String,
}

impl ClaimFilter {
    fn pattern(&self) -> Result<Regex, BrokerError> {
        Regex::new(&format!("^(?:{})$", self.value)).map_err(|_| BrokerError::InvalidConfig {
            field: "claim_filter",
            reason: "is not a regular expression this server supports".into(),
        })
    }

    /// Refuse `claims` that the filter does not let through.
    pub fn check(&self, claims: &Map<String, Value>) -> Result<(), BrokerError> {
        let pattern = self.pattern()?;
        let matches = |value: &Value| match value {
            Value::String(text) => pattern.is_match(text),
            Value::Bool(_) | Value::Number(_) => pattern.is_match(&value.to_string()),
            _ => false,
        };
        let allowed = match claims.get(&self.name) {
            Some(Value::Array(values)) => values.iter().any(matches),
            Some(value) => matches(value),
            None => false,
        };
        allowed.then_some(()).ok_or(BrokerError::Restricted)
    }
}

/// The value at `path` in `claims`: the member of that name, else one step
/// per `.` (`JsonUtils.getJsonValue` in Keycloak, whose `\.` is a dot of a
/// name).
pub fn claim<'v>(claims: &'v Map<String, Value>, path: &str) -> Option<&'v Value> {
    if let Some(value) = claims.get(path) {
        return Some(value);
    }
    let mut steps = vec![String::new()];
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'.') => {
                chars.next();
                steps.last_mut()?.push('.');
            }
            '.' => steps.push(String::new()),
            other => steps.last_mut()?.push(other),
        }
    }
    let mut found = claims.get(steps.first()?)?;
    for step in &steps[1..] {
        found = found.get(step)?;
    }
    Some(found)
}

fn refuse(field: &'static str, reason: impl Into<String>) -> BrokerError {
    BrokerError::InvalidConfig {
        field,
        reason: reason.into(),
    }
}

impl ProviderSettings {
    /// Trim every text, dropping the empty ones.
    pub fn normalized(mut self) -> Self {
        let texts = [
            &mut self.client_assertion_alg,
            &mut self.client_assertion_audience,
            &mut self.team_id,
            &mut self.key_id,
            &mut self.tenant_id,
            &mut self.hosted_domain,
            &mut self.base_url,
            &mut self.api_url,
            &mut self.request_key,
            &mut self.profile_fields,
            &mut self.claims.subject,
            &mut self.claims.username,
            &mut self.claims.name,
            &mut self.claims.given_name,
            &mut self.claims.family_name,
            &mut self.claims.email,
        ];
        for text in texts {
            *text = text
                .take()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty());
        }
        let mut readers: Vec<String> = Vec::new();
        for reader in std::mem::take(&mut self.token_readers) {
            let reader = reader.trim();
            if !reader.is_empty() && !readers.iter().any(|known| known == reader) {
                readers.push(reader.to_string());
            }
        }
        self.token_readers = readers;
        let mut extra = BTreeMap::new();
        for (key, value) in std::mem::take(&mut self.extra_config) {
            let key = key.trim();
            let value = value.trim();
            if !key.is_empty() && !value.is_empty() {
                extra.insert(key.to_string(), value.to_string());
            }
        }
        self.extra_config = extra;
        self
    }

    /// Whether the settings suit `preset`: nothing that it would ignore.
    pub fn validate(&self, preset: ProviderPreset) -> Result<(), BrokerError> {
        use ProviderPreset as P;
        let only: [(&'static str, bool, bool); 12] = [
            (
                "tenant_id",
                self.tenant_id.is_some(),
                preset == P::Microsoft,
            ),
            (
                "hosted_domain",
                self.hosted_domain.is_some(),
                preset == P::Google,
            ),
            ("offline_access", self.offline_access, preset == P::Google),
            ("team_id", self.team_id.is_some(), preset == P::Apple),
            ("key_id", self.key_id.is_some(), preset == P::Apple),
            (
                "base_url",
                self.base_url.is_some(),
                matches!(preset, P::Github | P::Gitlab | P::Openshift),
            ),
            ("api_url", self.api_url.is_some(), preset == P::Github),
            (
                "confirms_emails",
                self.confirms_emails,
                matches!(preset, P::Github | P::Gitlab),
            ),
            (
                "sandbox",
                self.sandbox,
                matches!(preset, P::Paypal | P::Govbr),
            ),
            (
                "request_key",
                self.request_key.is_some(),
                preset == P::StackOverflow,
            ),
            (
                "profile_fields",
                self.profile_fields.is_some(),
                preset == P::Facebook,
            ),
            (
                "claims",
                !self.claims.is_empty(),
                preset == P::GenericOauth2,
            ),
        ];
        for (field, given, understood) in only {
            if given && !understood {
                let name = preset.display_name();
                return Err(refuse(field, format!("means nothing to a {name} provider")));
            }
        }
        let claims = &self.claims;
        for (field, text) in [
            ("team_id", &self.team_id),
            ("key_id", &self.key_id),
            ("tenant_id", &self.tenant_id),
            ("hosted_domain", &self.hosted_domain),
            ("base_url", &self.base_url),
            ("api_url", &self.api_url),
            ("request_key", &self.request_key),
            ("profile_fields", &self.profile_fields),
            ("claims", &claims.subject),
            ("claims", &claims.username),
            ("claims", &claims.name),
            ("claims", &claims.given_name),
            ("claims", &claims.family_name),
            ("claims", &claims.email),
        ] {
            if text.as_ref().is_some_and(|t| t.len() > MAX_SETTING_LEN) {
                return Err(refuse(field, "is too long"));
            }
        }
        if preset == P::StackOverflow && self.request_key.is_none() {
            return Err(refuse("request_key", "is required for Stack Overflow"));
        }
        for (field, url) in [("base_url", &self.base_url), ("api_url", &self.api_url)] {
            if let Some(url) = url {
                if validate_https_url(field, url)?.query().is_some() {
                    return Err(refuse(field, "must not include a query"));
                }
            }
        }
        if self.tenant_id.as_deref().is_some_and(|t| !is_tenant(t)) {
            return Err(refuse(
                "tenant_id",
                "must be a directory's id or domain, common, organizations or consumers",
            ));
        }
        if let Some(domains) = &self.hosted_domain {
            let fine = |d: &str| d == "*" || (d.contains('.') && is_hostname(d));
            if !domains.split(',').all(|d| fine(d.trim())) {
                return Err(refuse("hosted_domain", "must be domains, or *"));
            }
        }
        if let Some(filter) = &self.claim_filter {
            if filter.name.trim().is_empty() || filter.value.is_empty() {
                return Err(refuse("claim_filter", "needs a claim and a value"));
            }
            if filter.name.len() > MAX_SETTING_LEN || filter.value.len() > MAX_SETTING_LEN {
                return Err(refuse("claim_filter", "is too long"));
            }
            filter.pattern()?;
        }
        if self.team_id.is_some() != self.key_id.is_some() {
            return Err(refuse("team_id", "goes together with key_id"));
        }
        if self.team_id.is_some() && self.client_auth(preset) != ClientAuthMethod::ClientSecretPost
        {
            return Err(refuse("client_auth", "Apple takes only client_secret_post"));
        }
        if let Some(audience) = &self.client_assertion_audience {
            if audience.len() > MAX_SETTING_LEN || audience.chars().any(char::is_control) {
                return Err(refuse(
                    "client_assertion_audience",
                    "is too long or has control characters",
                ));
            }
        }
        if self.token_readers.len() > MAX_TOKEN_READERS
            || self.token_readers.iter().any(|r| r.len() > MAX_SETTING_LEN)
        {
            return Err(refuse("token_readers", "are too many or too long"));
        }
        if self.grant_read_token && !self.store_tokens {
            return Err(refuse("grant_read_token", "needs store_tokens"));
        }
        if self.extra_config.len() > MAX_EXTRA_CONFIG_ENTRIES {
            return Err(refuse("extra_config", "has too many entries"));
        }
        for (key, value) in &self.extra_config {
            if !EXTRA_CONFIG_ALLOWLIST.contains(&key.as_str()) {
                return Err(refuse(
                    "extra_config",
                    "contains a setting that is not allowed in provider metadata",
                ));
            }
            if value.len() > MAX_SETTING_LEN || value.chars().any(char::is_control) {
                return Err(refuse(
                    "extra_config",
                    "contains an invalid or overlong entry",
                ));
            }
        }
        self.assertion_algorithm(preset).map(|_| ())
    }

    pub fn client_auth(&self, preset: ProviderPreset) -> ClientAuthMethod {
        self.client_auth.unwrap_or(preset.default_client_auth())
    }

    /// What the client secret signs an assertion with, if the method sends
    /// one.
    pub fn assertion_algorithm(
        &self,
        preset: ProviderPreset,
    ) -> Result<Option<JwsAlgorithm>, BrokerError> {
        let alg = self.client_assertion_alg.as_deref();
        if self.client_auth(preset) != ClientAuthMethod::ClientSecretJwt {
            for (field, given) in [
                ("client_assertion_alg", alg.is_some()),
                (
                    "client_assertion_audience",
                    self.client_assertion_audience.is_some(),
                ),
            ] {
                if given {
                    return Err(refuse(field, "is for client_secret_jwt"));
                }
            }
            return Ok(None);
        }
        let known = [
            JwsAlgorithm::Hs256,
            JwsAlgorithm::Hs384,
            JwsAlgorithm::Hs512,
        ];
        let alg = alg.unwrap_or("HS256");
        let found = known.into_iter().find(|a| a.as_str() == alg);
        found
            .map(Some)
            .ok_or_else(|| refuse("client_assertion_alg", "must be HS256, HS384 or HS512"))
    }

    /// Whether the client secret is a key that signs, not a word to send.
    pub fn secret_is_apple_key(&self) -> bool {
        self.team_id.is_some()
    }

    /// Whether `secret` is of the kind the settings say.
    pub fn check_secret(&self, secret: &str) -> Result<(), BrokerError> {
        if self.secret_is_apple_key() {
            check_apple_key(secret)?;
        }
        Ok(())
    }

    /// Whether `update` decides otherwise who signs in as whom, asks more of
    /// the provider, or gives the tokens it issues to more.
    pub(super) fn widened_by(&self, update: &Self) -> bool {
        let fields = |settings: &Self| {
            let fields = settings.profile_fields.as_deref().unwrap_or_default();
            let fields = fields.split(',').map(|f| f.trim().to_string());
            fields.filter(|f| !f.is_empty()).collect::<Vec<_>>()
        };
        let on = |before: bool, after: bool| after && !before;
        let asked = fields(self);
        self.trust() != update.trust()
            || on(self.offline_access, update.offline_access)
            || on(self.store_tokens, update.store_tokens)
            || on(self.share_refresh_token, update.share_refresh_token)
            || on(self.grant_read_token, update.grant_read_token)
            || fields(update).iter().any(|f| !asked.contains(f))
            || update
                .token_readers
                .iter()
                .any(|r| !self.token_readers.contains(r))
    }

    /// These settings without those that say nothing about who signs in as
    /// whom.
    fn trust(&self) -> ProviderSettings {
        ProviderSettings {
            offline_access: false,
            profile_fields: None,
            store_tokens: false,
            token_readers: Vec::new(),
            share_refresh_token: false,
            grant_read_token: false,
            default_provider: false,
            hide_on_login: false,
            extra_config: BTreeMap::new(),
            ..self.clone()
        }
    }

    /// Whether `other` would send the client secret elsewhere or otherwise.
    pub fn secret_goes_the_same_way(&self, other: &Self, preset: ProviderPreset) -> bool {
        self.client_auth(preset) == other.client_auth(preset)
            && self.secret_is_apple_key() == other.secret_is_apple_key()
    }

    /// Whether the endpoints follow from the same settings in both.
    pub fn same_place(&self, other: &Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.base_url == other.base_url
            && self.api_url == other.api_url
            && self.sandbox == other.sandbox
    }
}

fn is_hostname(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 253
        && raw.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn is_tenant(raw: &str) -> bool {
    matches!(raw, "common" | "organizations" | "consumers")
        || Uuid::try_parse(raw).is_ok_and(|id| id.hyphenated().to_string() == raw)
        || (raw.contains('.') && is_hostname(raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn settings(value: Value) -> ProviderSettings {
        serde_json::from_value(value).unwrap()
    }

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn defaults_store_nothing_and_read_back() {
        let none = ProviderSettings::default();
        assert_eq!(serde_json::to_value(&none).unwrap(), json!({}));
        assert_eq!(settings(json!({})), none);
        for preset in ProviderPreset::ALL {
            let ok = none.validate(preset).is_ok();
            assert_eq!(ok, preset != ProviderPreset::StackOverflow, "{preset}");
        }
    }

    #[test]
    fn a_setting_the_provider_would_ignore_is_refused() {
        for (preset, given) in [
            (
                ProviderPreset::Github,
                json!({"hostedDomain": "example.com"}),
            ),
            (ProviderPreset::GenericOidc, json!({"tenantId": "common"})),
            (
                ProviderPreset::GenericOidc,
                json!({"claims": {"email": "mail"}}),
            ),
            (ProviderPreset::Google, json!({"baseUrl": "https://a.test"})),
            (ProviderPreset::Microsoft, json!({"tenantId": "../common"})),
            (ProviderPreset::Microsoft, json!({"tenantId": "a/b.c"})),
            (
                ProviderPreset::Google,
                json!({"hostedDomain": "example.com, "}),
            ),
            (ProviderPreset::Gitlab, json!({"baseUrl": "http://a.test"})),
            (ProviderPreset::Apple, json!({"teamId": "T"})),
            (
                ProviderPreset::GenericOidc,
                json!({"claimFilter": {"name": "a", "value": "("}}),
            ),
            (ProviderPreset::GenericOidc, json!({"grantReadToken": true})),
            (
                ProviderPreset::GenericOidc,
                json!({"clientAssertionAlg": "HS256"}),
            ),
            (
                ProviderPreset::GenericOidc,
                json!({"clientAuth": "client_secret_basic", "clientAssertionAudience": "a"}),
            ),
            (ProviderPreset::Google, json!({"confirmsEmails": true})),
            (
                ProviderPreset::GenericOidc,
                json!({"tokenReaders": vec!["a".repeat(600)]}),
            ),
            (
                ProviderPreset::GenericOidc,
                json!({"clientAuth": "client_secret_jwt", "clientAssertionAlg": "none"}),
            ),
            (
                ProviderPreset::GenericOidc,
                json!({"clientAuth": "client_secret_jwt", "clientAssertionAudience": "a\nb"}),
            ),
            (
                ProviderPreset::GenericOidc,
                json!({"clientAuth": "client_secret_jwt",
                       "clientAssertionAudience": "a".repeat(600)}),
            ),
        ] {
            let refused = settings(given.clone()).normalized().validate(preset);
            assert!(refused.is_err(), "{preset} {given}");
        }
        for (preset, given) in [
            (
                ProviderPreset::Google,
                json!({"hostedDomain": "a.com, b.com"}),
            ),
            (ProviderPreset::Google, json!({"hostedDomain": "*"})),
            (
                ProviderPreset::Microsoft,
                json!({"tenantId": "contoso.onmicrosoft.com"}),
            ),
            (
                ProviderPreset::Microsoft,
                json!({"tenantId": "9188040d-6c67-4c5b-b112-36a304b66dad"}),
            ),
        ] {
            assert_eq!(settings(given).validate(preset), Ok(()));
        }
    }

    #[test]
    fn every_text_has_a_longest() {
        use ProviderPreset as P;
        let claims = |name: &str, value: &str| json!({ "claims": { name: value } });
        type Given = fn(&str) -> Value;
        let texts: [(P, Given); 6] = [
            (P::Apple, |t| json!({"teamId": t, "keyId": "k"})),
            (P::Apple, |t| json!({"teamId": "t", "keyId": t})),
            (P::StackOverflow, |t| json!({ "requestKey": t })),
            (P::Facebook, |t| json!({ "profileFields": t })),
            (
                P::Google,
                |t| json!({"hostedDomain": format!("{t}, a.com")}),
            ),
            (
                P::Github,
                |t| json!({"baseUrl": format!("https://a.com/{t}")}),
            ),
        ];
        let long = "a".repeat(MAX_SETTING_LEN + 1);
        for (preset, given) in texts {
            let refused = settings(given(&long)).validate(preset);
            let Err(BrokerError::InvalidConfig { reason, .. }) = refused else {
                panic!("{preset}: {refused:?}");
            };
            assert_eq!(reason, "is too long", "{preset}");
        }
        for name in [
            "subject",
            "username",
            "name",
            "givenName",
            "familyName",
            "email",
        ] {
            let validate = |value: &str| settings(claims(name, value)).validate(P::GenericOauth2);
            assert!(validate(&long).is_err(), "{name}");
            assert_eq!(validate(&long[1..]), Ok(()), "{name}");
        }
    }

    #[test]
    fn asking_more_or_giving_more_widens_and_less_does_not() {
        let little = settings(json!({}));
        for (more, widens) in [
            (json!({"offlineAccess": true}), true),
            (json!({"storeTokens": true}), true),
            (json!({"shareRefreshToken": true}), true),
            (json!({"grantReadToken": true}), true),
            (json!({"tokenReaders": ["web"]}), true),
            (json!({"profileFields": "birthday"}), true),
            (json!({"hideOnLogin": true}), false),
            (json!({"defaultProvider": true}), false),
        ] {
            let more = settings(more);
            assert_eq!(little.widened_by(&more), widens, "{more:?}");
            assert!(!more.widened_by(&little), "{more:?}");
        }
        // Whoever is kept out is a matter of trust both ways.
        let filtered = settings(json!({"claimFilter": {"name": "a", "value": "b"}}));
        assert!(little.widened_by(&filtered) && filtered.widened_by(&little));
    }

    #[test]
    fn a_filter_matches_the_whole_of_a_value() {
        let filter = ClaimFilter {
            name: "groups".into(),
            value: "staff|admins?".into(),
        };
        for (claims, allowed) in [
            (json!({"groups": "staff"}), true),
            (json!({"groups": ["x", "admin"]}), true),
            (json!({"groups": ["staffing"]}), false),
            (json!({"groups": "x\nstaff"}), false),
            (json!({"groups": []}), false),
            (json!({"other": "staff"}), false),
        ] {
            assert_eq!(
                filter.check(&object(claims.clone())).is_ok(),
                allowed,
                "{claims}"
            );
        }
        let flag = ClaimFilter {
            name: "active".into(),
            value: "true".into(),
        };
        assert!(flag.check(&object(json!({"active": true}))).is_ok());
    }

    #[test]
    fn a_claim_is_found_by_name_or_by_path() {
        let claims = object(json!({
            "a.b": 1, "a": {"b": 2, "c.d": 3, "e": {"f": 4}}, "https://x.test/mail": 5
        }));
        for (path, value) in [
            ("a.b", Some(1)),
            ("a.c\\.d", Some(3)),
            ("a.e.f", Some(4)),
            ("https://x.test/mail", Some(5)),
            ("a.x", None),
            ("", None),
        ] {
            let found = claim(&claims, path).and_then(Value::as_i64);
            assert_eq!(found, value, "{path}");
        }
    }

    #[test]
    fn readers_are_named_once() {
        let given = settings(json!({"tokenReaders": [" app", "app", "", "other "]}));
        assert_eq!(given.normalized().token_readers, ["app", "other"]);
    }

    #[test]
    fn what_changes_trust() {
        let before = ProviderSettings::default();
        let stored = settings(json!({"storeTokens": true, "defaultProvider": true}));
        assert_eq!(before.trust(), stored.trust());
        let widened = settings(json!({"claims": {"subject": "email"}}));
        assert_ne!(before.trust(), widened.trust());
    }

    #[test]
    fn extra_config_enforces_allowlist_and_rejects_restrictive_or_credential_keys() {
        let ok = settings(json!({
            "extraConfig": {
                "guiOrder": "1",
                "loginHint": "true",
                "disableUserInfo": "false",
                "iconClasses": "fa fa-instagram"
            }
        }));
        assert_eq!(ok.validate(ProviderPreset::GenericOidc), Ok(()));
        assert!(!ProviderSettings::default().widened_by(&ok));

        for bad in [
            json!({"extraConfig": {"hostedDomains": "corp.test"}}),
            json!({"extraConfig": {"tenantRule": "t1"}}),
            json!({"extraConfig": {"customFilter": "x"}}),
            json!({"extraConfig": {"restrictLogin": "true"}}),
            json!({"extraConfig": {"extraSecret": "s"}}),
            json!({"extraConfig": {"apiPassword": "p"}}),
            json!({"extraConfig": {"passwd": "p"}}),
            json!({"extraConfig": {"apiKey": "k"}}),
            json!({"extraConfig": {"authToken": "t"}}),
            json!({"extraConfig": {"accessToken": "t"}}),
            json!({"extraConfig": {"credential": "c"}}),
            json!({"extraConfig": {"privateKeyPem": "k"}}),
            json!({"extraConfig": {"bearerHeader": "b"}}),
            json!({"extraConfig": {"sessionCookie": "c"}}),
            json!({"extraConfig": {"arbitraryUnknown": "v"}}),
            json!({"extraConfig": {"guiOrder": "bad\nval"}}),
        ] {
            assert!(
                settings(bad.clone())
                    .validate(ProviderPreset::GenericOidc)
                    .is_err(),
                "{bad}"
            );
        }

        let long_val = "a".repeat(MAX_SETTING_LEN + 1);
        assert!(settings(json!({"extraConfig": {"guiOrder": long_val}}))
            .validate(ProviderPreset::GenericOidc)
            .is_err());
    }
}
