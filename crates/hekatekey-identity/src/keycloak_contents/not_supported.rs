//! What a realm can hold and this server does not create: the one list.
//!
//! A feature that lands takes its entry out of here. Everything else a
//! realm holds is created, or [reported](super::Contents::left_out).

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

use super::stock::Stock;
use super::Refused;

/// Where a field is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Of {
    Realm,
    RealmAttributes,
    Client,
    ClientAttributes,
    Scope,
    Role,
    Roles,
    Group,
    User,
    Credential,
    Provider,
}

/// Whether a value asks for something.
type Asks = fn(&Value) -> bool;

/// Something other than nothing: not `null`, `false`, zero, nor empty all
/// the way down.
pub(super) fn holds(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(on) => *on,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty() && text != "false",
        Value::Array(items) => !items.is_empty(),
        Value::Object(members) => members.values().any(holds),
    }
}

/// A JSON document in a string, as `client-policies.policies` has it.
fn document(value: &Value) -> bool {
    let text = value.as_str().unwrap_or_default();
    serde_json::from_str(text).map_or(!text.is_empty(), |inner: Value| holds(&inner))
}

const LEGACY: &str = "a form older releases of Keycloak wrote: export the realm again";

const FLOW: &str = "an authentication flow other than Keycloak's own";
const OTP: &str = "one-time codes other than TOTP, SHA-1, 6 digits, 30 s, one step of delay";

/// The field, whether it asks for something, and why it is refused.
const NOT_SUPPORTED: &[(Of, &str, Asks, &str)] = &[
    // Identity providers.
    (
        Of::Realm,
        "identityProviderMappers",
        holds,
        "mappers of an identity provider",
    ),
    (
        Of::User,
        "federatedIdentities",
        holds,
        "links to identity providers",
    ),
    (
        Of::Provider,
        "postBrokerLoginFlowAlias",
        holds,
        "a flow after its sign-in",
    ),
    (
        Of::Provider,
        "organizationLinks",
        holds,
        "Keycloak organizations",
    ),
    // Required actions.
    (
        Of::User,
        "requiredActions",
        holds,
        "required actions of a user",
    ),
    (
        Of::Credential,
        "temporary",
        holds,
        "a password to change at the first sign-in",
    ),
    // Authorization Services.
    (
        Of::Client,
        "authorizationServicesEnabled",
        holds,
        "Authorization Services",
    ),
    (
        Of::Client,
        "authorizationSettings",
        holds,
        "Authorization Services",
    ),
    // What a realm asks of whoever signs in. Dropped, it would let more in.
    (
        Of::Realm,
        "sslRequired",
        |mode| {
            mode.as_str()
                .is_some_and(|mode| mode.eq_ignore_ascii_case("all"))
        },
        "HTTPS asked of private addresses too",
    ),
    (Of::Realm, "browserFlow", |flow| flow != "browser", FLOW),
    (
        Of::Realm,
        "registrationFlow",
        |flow| flow != "registration",
        FLOW,
    ),
    (
        Of::Realm,
        "directGrantFlow",
        |flow| flow != "direct grant",
        FLOW,
    ),
    (
        Of::Realm,
        "resetCredentialsFlow",
        |flow| flow != "reset credentials",
        FLOW,
    ),
    (
        Of::Realm,
        "clientAuthenticationFlow",
        |flow| flow != "clients",
        FLOW,
    ),
    (
        Of::Realm,
        "dockerAuthenticationFlow",
        |flow| flow != "docker auth",
        FLOW,
    ),
    (
        Of::Realm,
        "firstBrokerLoginFlow",
        |flow| flow != "first broker login",
        FLOW,
    ),
    (
        Of::Realm,
        "requiredCredentials",
        |kinds| holds(kinds) && *kinds != json!(["password"]),
        "credentials other than a password",
    ),
    (
        Of::Realm,
        "otpPolicyType",
        |kind| holds(kind) && kind != "totp",
        OTP,
    ),
    (
        Of::Realm,
        "otpPolicyAlgorithm",
        |name| holds(name) && name != "HmacSHA1",
        OTP,
    ),
    (
        Of::Realm,
        "otpPolicyDigits",
        |digits| digits.as_i64().is_some_and(|digits| digits > 6),
        OTP,
    ),
    (
        Of::Realm,
        "otpPolicyPeriod",
        |seconds| seconds.as_i64().is_some_and(|s| (1..30).contains(&s)),
        OTP,
    ),
    (
        Of::Realm,
        "otpPolicyLookAheadWindow",
        |steps| *steps == json!(0),
        OTP,
    ),
    // For a passkey instead of a password, "required" is Keycloak's own.
    (
        Of::Realm,
        "webAuthnPolicyUserVerificationRequirement",
        |asked| asked == "required",
        "a second factor that verifies the user",
    ),
    (
        Of::Realm,
        "webAuthnPolicyAuthenticatorAttachment",
        |kind| holds(kind) && kind != "not specified",
        "passkeys of one kind of device",
    ),
    (
        Of::Realm,
        "webAuthnPolicyAcceptableAaguids",
        holds,
        "passkeys of some authenticators only",
    ),
    (
        Of::Realm,
        "webAuthnPolicyPasswordlessAuthenticatorAttachment",
        |kind| holds(kind) && kind != "not specified",
        "passkeys of one kind of device",
    ),
    (
        Of::Realm,
        "webAuthnPolicyPasswordlessAcceptableAaguids",
        holds,
        "passkeys of some authenticators only",
    ),
    // Authentication flows and policies.
    (
        Of::Client,
        "authenticationFlowBindingOverrides",
        holds,
        "authentication flows of a client",
    ),
    (Of::Realm, "clientPolicies", holds, "client policies"),
    (Of::Realm, "clientProfiles", holds, "client policies"),
    (
        Of::RealmAttributes,
        "client-policies.policies",
        document,
        "client policies",
    ),
    (
        Of::RealmAttributes,
        "client-policies.profiles",
        document,
        "client policies",
    ),
    // Collections.
    (Of::Realm, "defaultGroups", holds, "groups every user joins"),
    (Of::Realm, "organizations", holds, "Keycloak organizations"),
    (Of::Realm, "federatedUsers", holds, "federated storage"),
    (
        Of::Realm,
        "adminPermissionsClient",
        holds,
        "fine-grained admin permissions",
    ),
    (Of::User, "clientConsents", holds, "consents given before"),
    (
        Of::User,
        "federationLink",
        holds,
        "users of a directory: `hekatekey import-keycloak` takes them",
    ),
    (
        Of::User,
        "verifiableCredentials",
        holds,
        "verifiable credentials",
    ),
    (
        Of::User,
        "issuedVerifiableCredentials",
        holds,
        "verifiable credentials",
    ),
    // Forms of releases before the one this server follows.
    (Of::Realm, "defaultRoles", holds, LEGACY),
    (Of::Realm, "protocolMappers", holds, LEGACY),
    (Of::Realm, "applications", holds, LEGACY),
    (Of::Realm, "applicationScopeMappings", holds, LEGACY),
    (Of::Realm, "oauthClients", holds, LEGACY),
    (Of::Realm, "clientTemplates", holds, LEGACY),
    (Of::Realm, "userFederationProviders", holds, LEGACY),
    (Of::Realm, "userFederationMappers", holds, LEGACY),
    (Of::Client, "defaultRoles", holds, LEGACY),
    (Of::Client, "directGrantsOnly", holds, LEGACY),
    (Of::Client, "clientTemplate", holds, LEGACY),
    (Of::Roles, "application", holds, LEGACY),
    (Of::Role, "scopeParamRequired", holds, LEGACY),
    (Of::Role, "realm", holds, LEGACY),
    (Of::Role, "client", holds, LEGACY),
    (Of::Role, "application", holds, LEGACY),
    (Of::User, "applicationRoles", holds, LEGACY),
    (Of::User, "socialLinks", holds, LEGACY),
    (Of::Credential, "hashedSaltedValue", holds, LEGACY),
];

/// The entries `body` asks for: each field, and why it is not supported.
pub(super) fn asked(
    of: Of,
    body: &Map<String, Value>,
) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
    let entries = NOT_SUPPORTED.iter().filter(move |entry| entry.0 == of);
    let asked = entries.filter(|entry| {
        let given = body.get(entry.1).filter(|given| !given.is_null());
        given.is_some_and(entry.2)
    });
    asked.map(|(_, field, _, why)| (*field, *why))
}

/// Refuse the entries `body` asks for.
pub(super) fn check(of: Of, subject: &str, body: &Map<String, Value>, refused: &mut Refused) {
    for (field, why) in asked(of, body) {
        refused.unsupported(subject, &format!("{field} ({why})"));
    }
}

/// What `check` refuses already, whatever the fields a representation has.
pub(super) fn is_listed(of: Of, field: &str) -> bool {
    let mut entries = NOT_SUPPORTED.iter();
    entries.any(|(place, name, ..)| *place == of && *name == field)
}

/// Collections taken only as every realm has them, and the member their
/// items are named by.
const STOCK_ONLY: &[(&str, &str)] = &[
    ("authenticationFlows", "alias"),
    ("authenticatorConfig", "alias"),
    ("requiredActions", "alias"),
    ("defaultRole", "name"),
];

/// Kinds of components, in the same way.
const STOCK_ONLY_COMPONENTS: &[&str] = &[
    crate::saml::keycloak_key::KEY_PROVIDER,
    "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy",
];

/// New authenticator-config aliases whose keys are only the AMR reference
/// pair. A stock alias stays out, so rewriting one is still refused.
fn amr_config_aliases(body: &Map<String, Value>, stock: &Stock) -> BTreeSet<String> {
    let Some(items) = body.get("authenticatorConfig").and_then(Value::as_array) else {
        return BTreeSet::new();
    };
    let mut allowed = BTreeSet::new();
    for item in items {
        let Some(alias) = item.get("alias").and_then(Value::as_str) else {
            continue;
        };
        if stock.has_authenticator_config(alias) {
            continue;
        }
        let Some(config) = item.get("config").and_then(Value::as_object) else {
            continue;
        };
        let only_reference = config.keys().all(|key| {
            key == crate::keycloak_import::AMR_REFERENCE_VALUE
                || key == crate::keycloak_import::AMR_REFERENCE_MAX_AGE
        });
        if only_reference {
            allowed.insert(alias.to_string());
        }
    }
    allowed
}

/// Refuse what `body` has of those collections besides `stock`; returns the
/// ones it has as they are.
///
/// A new authenticator config whose keys are only
/// `default.reference.value` and `default.reference.maxAge`, and a stock
/// flow that differs only by a link to such a config, are the stock flow.
pub(super) fn check_stock(
    body: &Map<String, Value>,
    stock: &Stock,
    refused: &mut Refused,
) -> Vec<String> {
    let mut same = Vec::new();
    let allowed = amr_config_aliases(body, stock);
    for (field, name) in STOCK_ONLY {
        let Some(given) = body.get(*field).filter(|given| holds(given)) else {
            continue;
        };
        let mut changed = stock.changed(field, name, given);
        if *field == "authenticatorConfig" {
            changed.retain(|alias| !allowed.contains(alias));
        } else if *field == "authenticationFlows" {
            let items = given.as_array().map(Vec::as_slice).unwrap_or_default();
            changed.retain(|alias| {
                let flow = items
                    .iter()
                    .find(|item| item.get("alias").and_then(Value::as_str) == Some(alias.as_str()));
                !flow.is_some_and(|flow| stock.flow_is_stock_plus_amr(flow, &allowed))
            });
        }
        for item in &changed {
            refused.unsupported(field, &format!("{item} is not Keycloak's own"));
        }
        if changed.is_empty() {
            same.push(field.to_string());
        }
    }
    same
}

/// As [`check_stock`], for the components of one kind; `false` for a kind
/// that is not among these.
pub(super) fn check_components(
    kind: &str,
    given: &Value,
    stock: &Stock,
    refused: &mut Refused,
) -> bool {
    if !STOCK_ONLY_COMPONENTS.contains(&kind) {
        return false;
    }
    for item in stock.changed_components(kind, given) {
        refused.unsupported("components", &format!("{item} is not Keycloak's own"));
    }
    true
}
