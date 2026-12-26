//! Identity providers. What is read of them is for the mapping of their own
//! route; here is what that mapping has no place for.

use super::*;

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

const DROPPED: [&str; 6] = [
    "internalId",
    "storeToken",
    "addReadTokenRoleOnCreate",
    "authenticateByDefault",
    "hideOnLogin",
    "updateProfileFirstLoginMode",
];

/// Every realm's own flow for who comes for the first time.
const FIRST_LOGIN: &str = "first broker login";

/// `config` of an OpenID Connect or social provider.
const OIDC: [&str; 13] = [
    "clientId",
    "clientSecret",
    "authorizationUrl",
    "tokenUrl",
    "userInfoUrl",
    "jwksUrl",
    "useJwksUrl",
    "issuer",
    "defaultScope",
    "validateSignature",
    "discover",
    "jitProvisioning",
    "linkByVerifiedEmail",
];

const SAML: [&str; 8] = [
    "idpEntityId",
    "singleSignOnServiceUrl",
    "signingCertificate",
    "nameIDPolicyFormat",
    "wantAssertionsSigned",
    "validateSignature",
    "metadataDescriptorUrl",
    "useMetadataDescriptorUrl",
];

/// Keycloak's settings without effect here that let nobody in who would not
/// be there. Any other setting is refused.
const REPORTED: [&str; 34] = [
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
    "syncMode",
    "tokenIntrospectionUrl",
    "uiLocales",
    "xmlSigKeyInfoKeyNameTransformer",
];

/// Settings with one value that asks for what happens anyway.
const SAME: [(&str, &str); 2] = [
    ("clientAuthMethod", "client_secret_post"),
    ("principalType", "SUBJECT"),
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
    let saml = string(body, "providerId") == Some(saml_client::PROTOCOL);
    if saml && flag(body, "trustEmail") == Some(true) {
        found.left_out.push("trustEmail".into());
    }
    let mapped: &[&str] = if saml { &SAML } else { &OIDC };
    let config = body.get("config").and_then(Value::as_object);
    for (field, value) in config.into_iter().flatten() {
        let name = field.as_str();
        let on = not_supported::holds(value);
        let same = SAME
            .iter()
            .any(|(same, what)| *same == name && value == what);
        if name == "validateSignature" && !on {
            // Signatures are always checked here.
            found.left_out.push("config.validateSignature".into());
        } else if same || mapped.contains(&name) || !on {
            continue;
        } else if REPORTED.contains(&name) {
            found.left_out.push(format!("config.{name}"));
        } else {
            found.unsupported.push(format!("config.{name}"));
        }
    }
    let secret = config.and_then(|config| string(config, "clientSecret"));
    if secret == Some(MASKED_SECRET) {
        let message = "clientSecret (masked: set it again)";
        found.left_out.push(message.into());
    }
    found
}

/// What an export has in place of a secret.
const MASKED_SECRET: &str = "**********";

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
            self.known_fields(Of::Provider, class, &subject, body, &KNOWN, &DROPPED);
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
            self.contents.identity_providers.push(NewProvider {
                alias: alias.to_string(),
                representation: body.clone(),
            });
        }
    }
}
