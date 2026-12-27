//! The true or false and the numbers of a representation, as Keycloak
//! (Jackson) reads them: `"true"` is `true` and `"30"` is `30`. Anything else
//! in their place is refused, not taken for the default.

use serde_json::{Map, Value};

use super::Refusal;

/// Whose fields they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Realm,
    Client,
    User,
    Credential,
    Role,
    Group,
    Provider,
}

impl Kind {
    /// The fields of Keycloak 26.8.4 that are true or false.
    fn switches(self) -> &'static [&'static str] {
        match self {
            Kind::Realm => &[
                "revokeRefreshToken",
                "offlineSessionMaxLifespanEnabled",
                "enabled",
                "passwordCredentialGrantAllowed",
                "registrationAllowed",
                "registrationEmailAsUsername",
                "rememberMe",
                "verifyEmail",
                "loginWithEmailAllowed",
                "duplicateEmailsAllowed",
                "resetPasswordAllowed",
                "editUsernameAllowed",
                "userCacheEnabled",
                "realmCacheEnabled",
                "bruteForceProtected",
                "permanentLockout",
                "otpPolicyCodeReusable",
                "webAuthnPolicyAvoidSameAuthenticatorRegister",
                "webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister",
                "webAuthnPolicyPasswordlessPasskeysEnabled",
                "eventsEnabled",
                "adminEventsEnabled",
                "adminEventsDetailsEnabled",
                "internationalizationEnabled",
                "userManagedAccessAllowed",
                "organizationsEnabled",
                "verifiableCredentialsEnabled",
                "adminPermissionsEnabled",
                "social",
                "updateProfileOnInitialSocialLogin",
                "scimApiEnabled",
            ],
            Kind::Client => &[
                "surrogateAuthRequired",
                "enabled",
                "alwaysDisplayInConsole",
                "bearerOnly",
                "consentRequired",
                "standardFlowEnabled",
                "implicitFlowEnabled",
                "directAccessGrantsEnabled",
                "serviceAccountsEnabled",
                "authorizationServicesEnabled",
                "directGrantsOnly",
                "publicClient",
                "frontchannelLogout",
                "fullScopeAllowed",
                "useTemplateConfig",
                "useTemplateScope",
                "useTemplateMappers",
            ],
            Kind::User => &["enabled", "emailVerified", "totp"],
            Kind::Credential => &["temporary"],
            Kind::Role => &["scopeParamRequired", "composite", "clientRole"],
            Kind::Group => &[],
            Kind::Provider => &[
                "enabled",
                "trustEmail",
                "storeToken",
                "addReadTokenRoleOnCreate",
                "authenticateByDefault",
                "linkOnly",
                "hideOnLogin",
            ],
        }
    }

    /// Those that are whole numbers.
    fn numbers(self) -> &'static [&'static str] {
        match self {
            Kind::Realm => &[
                "notBefore",
                "refreshTokenMaxReuse",
                "accessTokenLifespan",
                "accessTokenLifespanForImplicitFlow",
                "ssoSessionIdleTimeout",
                "ssoSessionMaxLifespan",
                "ssoSessionIdleTimeoutRememberMe",
                "ssoSessionMaxLifespanRememberMe",
                "offlineSessionIdleTimeout",
                "offlineSessionMaxLifespan",
                "clientSessionIdleTimeout",
                "clientSessionMaxLifespan",
                "clientOfflineSessionIdleTimeout",
                "clientOfflineSessionMaxLifespan",
                "accessCodeLifespan",
                "accessCodeLifespanUserAction",
                "accessCodeLifespanLogin",
                "actionTokenGeneratedByAdminLifespan",
                "actionTokenGeneratedByUserLifespan",
                "oauth2DeviceCodeLifespan",
                "oauth2DevicePollingInterval",
                "maxTemporaryLockouts",
                "maxFailureWaitSeconds",
                "minimumQuickLoginWaitSeconds",
                "waitIncrementSeconds",
                "quickLoginCheckMilliSeconds",
                "maxDeltaTimeSeconds",
                "failureFactor",
                "maxSecondaryAuthFailures",
                "otpPolicyInitialCounter",
                "otpPolicyDigits",
                "otpPolicyLookAheadWindow",
                "otpPolicyPeriod",
                "webAuthnPolicyCreateTimeout",
                "webAuthnPolicyPasswordlessCreateTimeout",
                "eventsExpiration",
            ],
            Kind::Client => &["notBefore", "nodeReRegistrationTimeout"],
            Kind::User => &["createdTimestamp", "notBefore"],
            Kind::Credential => &[
                "createdDate",
                "priority",
                "hashIterations",
                "counter",
                "digits",
                "period",
            ],
            Kind::Group => &["subGroupCount"],
            Kind::Role | Kind::Provider => &[],
        }
    }
}

/// `value` as true or false, `None` when it is neither.
pub fn switch(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(on) => Some(*on),
        Value::String(text) => match text.trim() {
            "true" | "True" | "TRUE" => Some(true),
            "false" | "False" | "FALSE" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn number(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// Make the switches and numbers of `body` what they are.
pub fn type_fields(kind: Kind, body: &mut Map<String, Value>) -> Result<(), Refusal> {
    let mut wrong = Vec::new();
    let mut each = |names: &[&str], typed: fn(&Value) -> Option<Value>, what: &str| {
        for name in names {
            let given = body.get_mut(*name).filter(|value| !value.is_null());
            if let Some(value) = given {
                match typed(value) {
                    Some(typed) => *value = typed,
                    None => wrong.push(format!("{name}: {what}")),
                }
            }
        }
    };
    let switched = |value: &Value| switch(value).map(Value::Bool);
    each(kind.switches(), switched, "true or false");
    let counted = |value: &Value| number(value).map(Value::from);
    each(kind.numbers(), counted, "a whole number");
    if kind == Kind::User {
        let credentials = body.get_mut("credentials").and_then(Value::as_array_mut);
        for credential in credentials.into_iter().flatten() {
            if let Some(credential) = credential.as_object_mut() {
                if let Err(refusal) = type_fields(Kind::Credential, credential) {
                    wrong.push(format!("credentials.{}", refusal.message()));
                }
            }
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(Refusal::invalid(wrong.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn typed(kind: Kind, body: Value) -> Result<Value, Refusal> {
        let mut body = body.as_object().cloned().unwrap();
        type_fields(kind, &mut body).map(|()| Value::Object(body))
    }

    #[test]
    fn a_text_that_says_it_is_taken_and_nothing_else_is() {
        let body = json!({ "enabled": "false", "notBefore": " 12 ", "consentRequired": "TRUE",
            "publicClient": null, "name": "true" });
        let read = json!({ "enabled": false, "notBefore": 12, "consentRequired": true,
            "publicClient": null, "name": "true" });
        assert_eq!(typed(Kind::Client, body), Ok(read));
        for (kind, body, named) in [
            (Kind::Client, json!({ "enabled": "no-way" }), "enabled"),
            (Kind::Client, json!({ "enabled": 0 }), "enabled"),
            (Kind::User, json!({ "enabled": [] }), "enabled"),
            (Kind::Realm, json!({ "verifyEmail": "" }), "verifyEmail"),
            (
                Kind::Realm,
                json!({ "failureFactor": 1.5 }),
                "failureFactor",
            ),
            (
                Kind::Realm,
                json!({ "failureFactor": true }),
                "failureFactor",
            ),
            (
                Kind::User,
                json!({ "credentials": [{ "temporary": "no-way" }] }),
                "credentials.temporary",
            ),
        ] {
            let refusal = typed(kind, body).unwrap_err();
            assert!(refusal.message().starts_with(named), "{refusal:?}");
            assert!(!refusal.message().contains("no-way"), "{refusal:?}");
        }
    }
}
