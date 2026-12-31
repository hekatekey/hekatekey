//! Identity providers. What is read of them is for the mapping of their own
//! route; here is what that mapping has no place for.

use super::*;
use crate::idp_mapper;
use crate::keycloak_representation::identity_provider::{self, MASKED_SECRET};

const KNOWN: [&str; 9] = [
    "alias",
    "displayName",
    "providerId",
    "enabled",
    "trustEmail",
    "linkOnly",
    "firstBrokerLoginFlowAlias",
    "config",
    // Computed by Keycloak.
    "types",
];

/// A provider gets an id of its own.
const DROPPED: [&str; 1] = ["internalId"];

const UPDATE_PROFILE: &str = "updateProfileFirstLoginMode";

/// Only OpenID Connect and OAuth 2.0 providers have these here.
const NOT_OF_SAML: [&str; 4] = [
    "storeToken",
    "addReadTokenRoleOnCreate",
    "authenticateByDefault",
    "hideOnLogin",
];

/// Every realm's own flow for who comes for the first time.
const FIRST_LOGIN: &str = "first broker login";

/// `config` of a SAML provider.
const SAML: [&str; 11] = [
    "idpEntityId",
    "singleSignOnServiceUrl",
    "signingCertificate",
    "nameIDPolicyFormat",
    "wantAssertionsSigned",
    "validateSignature",
    "principalType",
    "principalAttribute",
    "metadataDescriptorUrl",
    "useMetadataDescriptorUrl",
    "syncMode",
];

/// Keycloak's settings without effect here that let nobody in who would not
/// be there. Any other setting is refused.
const REPORTED: [&str; 35] = [
    "acceptsPromptNoneForwardFromClient",
    "addExtensionsElementWithKeyInfo",
    "allowCreate",
    "allowedClockSkew",
    "attributeConsumingServiceIndex",
    "attributeConsumingServiceName",
    "backchannelSupported",
    "caseSensitiveOriginalUsername",
    "disableUserInfo",
    "enabledFromMetadata",
    "entityId",
    "guiOrder",
    "hideOnLoginPage",
    "isAccessTokenJWT",
    "loginHint",
    "logoutUrl",
    "metadataDescriptorUrl",
    "pkceEnabled",
    "pkceMethod",
    "postBindingAuthnRequest",
    "postBindingLogout",
    "postBindingResponse",
    "prompt",
    "requiresShortStateParameter",
    "sendClientIdOnLogout",
    "sendIdTokenOnLogout",
    "showInAccountConsole",
    "signatureAlgorithm",
    "signSpMetadata",
    "singleLogoutServiceUrl",
    "tokenIntrospectionUrl",
    "uiLocales",
    "useJwksUrl",
    "validateSignature",
    "xmlSigKeyInfoKeyNameTransformer",
];

/// What the mapping of an identity provider has no place for: what cannot be
/// lost, and what is only reported.
#[derive(Default)]
pub struct Unmapped {
    pub unsupported: Vec<String>,
    pub left_out: Vec<String>,
}

pub fn unmapped(body: &Map<String, Value>) -> Unmapped {
    let mut found = Unmapped::default();
    for (field, why) in not_supported::asked(Of::Provider, body) {
        found.unsupported.push(format!("{field} ({why})"));
    }
    if string(body, "firstBrokerLoginFlowAlias").is_some_and(|flow| flow != FIRST_LOGIN) {
        let message = "a flow of its own for the first sign-in";
        found.unsupported.push(message.into());
    }
    let config = body.get("config").and_then(Value::as_object);
    let saml = string(body, "providerId") == Some(saml_client::PROTOCOL);
    for (field, value) in body {
        let name = field.as_str();
        let listed = not_supported::is_listed(Of::Provider, name);
        let read = listed || KNOWN.contains(&name) || DROPPED.contains(&name);
        if (name == UPDATE_PROFILE || saml && !read) && not_supported::holds(value) {
            found.left_out.push(field.clone());
        }
    }
    let unread = if saml {
        if flag(body, "trustEmail") == Some(true) {
            found.left_out.push("trustEmail".into());
        }
        unread_of_saml(config)
    } else {
        // Its route says what is wrong with one that cannot be read.
        let read = identity_provider::read(body, None);
        read.map(|(_, unread)| unread).unwrap_or_default()
    };
    for field in unread {
        // The other members are for `known_fields`.
        let Some(name) = field.strip_prefix("config.") else {
            continue;
        };
        let reported = REPORTED.contains(&name);
        let into = if reported {
            &mut found.left_out
        } else {
            &mut found.unsupported
        };
        into.push(field);
    }
    let secret = config.and_then(|config| string(config, "clientSecret"));
    if secret == Some(MASKED_SECRET) {
        let message = "clientSecret (masked: set it again)";
        found.left_out.push(message.into());
    } else if string(body, "providerId") == Some("twitter") {
        let message = "clientSecret (X takes OAuth 2.0 credentials here, not a consumer key)";
        found.left_out.push(message.into());
    }
    found
}

/// The settings that ask a SAML provider for something it does not do here.
fn unread_of_saml(config: Option<&Map<String, Value>>) -> Vec<String> {
    let config = config.into_iter().flatten();
    let unread = config.filter(|(name, value)| match name.as_str() {
        // Signatures are always checked here.
        "validateSignature" => !not_supported::holds(value),
        name => !SAML.contains(&name) && not_supported::holds(value),
    });
    unread.map(|(name, _)| format!("config.{name}")).collect()
}

impl Reader<'_> {
    pub(super) fn identity_providers(&mut self) {
        let mut seen = BTreeSet::new();
        for body in self.list(self.body, "identityProviders") {
            let alias = string(body, "alias").map(str::trim).unwrap_or_default();
            if alias.is_empty() {
                let message = "`alias` is required";
                self.refused.invalid("identityProviders", message);
                continue;
            }
            let subject = format!("identityProviders {alias}");
            if !seen.insert(alias.to_lowercase()) {
                self.refused.conflict(&subject, "named twice");
                continue;
            }
            let class = "IdentityProviderRepresentation";
            let mut known = KNOWN.to_vec();
            known.extend(NOT_OF_SAML);
            known.push(UPDATE_PROFILE);
            self.known_fields(Of::Provider, class, &subject, body, &known, &DROPPED);
            let config = body.get("config").filter(|value| !value.is_null());
            if config.is_some_and(|config| !config.is_object()) {
                self.refused.invalid(&subject, "config: an object");
            }
            let found = unmapped(body);
            for message in found.unsupported {
                self.refused.unsupported(&subject, &message);
            }
            for message in found.left_out {
                self.left_out(format!("{subject}: {message}"));
            }
            let lower = alias.to_lowercase();
            self.providers.insert(lower.clone());
            self.provider_aliases.insert(lower, alias.to_string());
            self.contents.identity_providers.push(NewProvider {
                alias: alias.to_string(),
                representation: body.clone(),
            });
        }
    }

    pub(super) fn identity_provider_mappers(&mut self) {
        const MAPPER_KNOWN: [&str; 5] = [
            "id",
            "name",
            "identityProviderAlias",
            "identityProviderMapper",
            "config",
        ];
        let mut seen = BTreeSet::new();
        for body in self.list(self.body, "identityProviderMappers") {
            let name = string(body, "name").map(str::trim).unwrap_or_default();
            let alias = string(body, "identityProviderAlias")
                .map(str::trim)
                .unwrap_or_default();
            let kind = string(body, "identityProviderMapper")
                .map(str::trim)
                .unwrap_or_default();
            let subject = if name.is_empty() {
                "identityProviderMappers".to_string()
            } else {
                format!("identityProviderMappers {name}")
            };
            if name.is_empty() || name.len() > idp_mapper::MAX_NAME_LEN {
                self.refused.invalid(
                    &subject,
                    &format!("name must be 1 to {} characters", idp_mapper::MAX_NAME_LEN),
                );
                continue;
            }
            if alias.is_empty() {
                self.refused
                    .invalid(&subject, "identityProviderAlias is required");
                continue;
            }
            let alias_lower = alias.to_lowercase();
            if !self.providers.contains(&alias_lower) {
                self.refused
                    .invalid(&subject, "identityProviderAlias names no provider");
                continue;
            }
            if kind.is_empty() || !idp_mapper::is_known_kind(kind) {
                self.refused
                    .invalid(&subject, "unknown identityProviderMapper type");
                continue;
            }
            for field in body.keys() {
                if !MAPPER_KNOWN.contains(&field.as_str()) {
                    self.refused.invalid(
                        &subject,
                        &format!(
                            "Unrecognized field (class IdentityProviderMapperRepresentation): {field}"
                        ),
                    );
                }
            }
            let config = match idp_mapper::validate_config(body.get("config")) {
                Ok(config) => config,
                Err(message) => {
                    self.refused.invalid(&subject, &message);
                    continue;
                }
            };
            if !seen.insert((alias_lower.clone(), name.to_string())) {
                self.refused.conflict(&subject, "named twice for provider");
                continue;
            }
            if self.contents.identity_provider_mappers.len() >= idp_mapper::MAX_MAPPERS {
                self.refused.invalid(
                    "identityProviderMappers",
                    "too many identity provider mappers",
                );
                break;
            }
            let canonical_alias = self
                .provider_aliases
                .get(&alias_lower)
                .cloned()
                .unwrap_or_else(|| alias.to_string());
            let id = string(body, "id")
                .map(str::trim)
                .filter(|id| !id.is_empty() && id.len() <= idp_mapper::MAX_NAME_LEN)
                .map(str::to_string)
                .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
            self.contents.identity_provider_mappers.push(json!({
                "id": id,
                "name": name,
                "identityProviderAlias": canonical_alias,
                "identityProviderMapper": kind,
                "config": config,
            }));
        }
    }
}
