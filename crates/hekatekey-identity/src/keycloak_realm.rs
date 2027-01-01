//! Keycloak's `RealmRepresentation` and `ClientRepresentation`: what each
//! field means here, and which ones mean nothing. Zero I/O.
//!
//! A field this server does not act on is reported to whoever sends it
//! ([`realm_without_effect`], [`client_without_effect`]), unless it asks for
//! what the server does anyway; one Keycloak does not have is refused.

use chrono::Duration;
use serde_json::{json, Map, Value};

use crate::browser_headers::BrowserHeaders;
use crate::password_rules::PasswordRules;
use crate::session_lifetimes::{
    ClientLifetimes, LifetimeOverrides, SessionLifetimes, MAX_LIFETIME_SECONDS,
};
use crate::{languages, smtp_server};

/// Fields of a realm that are acted on, or managed at their own endpoints.
const REALM_KNOWN: &[&str] = &[
    "id",
    "realm",
    "displayName",
    "enabled",
    "notBefore",
    "defaultSignatureAlgorithm",
    "accessTokenLifespan",
    "ssoSessionIdleTimeout",
    "ssoSessionMaxLifespan",
    "ssoSessionIdleTimeoutRememberMe",
    "ssoSessionMaxLifespanRememberMe",
    "offlineSessionIdleTimeout",
    "offlineSessionMaxLifespanEnabled",
    "offlineSessionMaxLifespan",
    "clientSessionIdleTimeout",
    "clientSessionMaxLifespan",
    "clientOfflineSessionIdleTimeout",
    "clientOfflineSessionMaxLifespan",
    "accessCodeLifespan",
    "accessCodeLifespanLogin",
    "accessCodeLifespanUserAction",
    "actionTokenGeneratedByAdminLifespan",
    "actionTokenGeneratedByUserLifespan",
    "oauth2DeviceCodeLifespan",
    "oauth2DevicePollingInterval",
    "rememberMe",
    "verifyEmail",
    "loginWithEmailAllowed",
    "registrationEmailAsUsername",
    "registrationAllowed",
    "resetPasswordAllowed",
    "editUsernameAllowed",
    "duplicateEmailsAllowed",
    "bruteForceProtected",
    "permanentLockout",
    "maxTemporaryLockouts",
    "bruteForceStrategy",
    "maxFailureWaitSeconds",
    "minimumQuickLoginWaitSeconds",
    "waitIncrementSeconds",
    "quickLoginCheckMilliSeconds",
    "maxDeltaTimeSeconds",
    "failureFactor",
    "maxSecondaryAuthFailures",
    // What has no effect in these is found in `realm_without_effect`.
    "passwordPolicy",
    "resetCredentialsFlow",
    "smtpServer",
    "browserSecurityHeaders",
    "internationalizationEnabled",
    "supportedLocales",
    "defaultLocale",
    // Kept, and searched for in the attributes below.
    "attributes",
    // Read-only in Keycloak: it computes them.
    "publicKey",
    "certificate",
    "otpSupportedApplications",
    "keycloakVersion",
    // Refused, see `realm_refused`.
    "privateKey",
    "codeSecret",
];

/// What a realm contains, managed at endpoints of its own.
pub const REALM_COLLECTIONS: &[&str] = &[
    "users",
    "federatedUsers",
    "clients",
    "roles",
    "groups",
    "defaultRole",
    "defaultRoles",
    "defaultGroups",
    "clientScopes",
    "defaultDefaultClientScopes",
    "defaultOptionalClientScopes",
    "scopeMappings",
    "clientScopeMappings",
    "protocolMappers",
    "components",
    "identityProviders",
    "identityProviderMappers",
    "authenticationFlows",
    "authenticatorConfig",
    "requiredActions",
    "organizations",
    "applications",
    "applicationScopeMappings",
    "oauthClients",
    "clientTemplates",
    "userFederationProviders",
    "userFederationMappers",
    "adminPermissionsClient",
];

/// Fields without effect, each with the values (as JSON) that ask for what
/// happens anyway.
type Inert = &'static [(&'static str, &'static [&'static str])];

const FALSE: &[&str] = &["false"];
const TRUE: &[&str] = &["true"];
const ZERO: &[&str] = &["0"];
const EMPTY: &[&str] = &["\"\"", "[]", "{}"];
const NOT_SPECIFIED: &[&str] = &["\"\"", "\"not specified\""];
const ALGORITHMS: &[&str] = &["[]", r#"["ES256"]"#, r#"["ES256","RS256"]"#];

const REALM_INERT: Inert = &[
    ("displayNameHtml", EMPTY),
    ("revokeRefreshToken", TRUE),
    ("refreshTokenMaxReuse", ZERO),
    // There is no implicit flow.
    ("accessTokenLifespanForImplicitFlow", &[]),
    ("sslRequired", &["\"external\""]),
    ("passwordCredentialGrantAllowed", FALSE),
    ("userCacheEnabled", &["true", "false"]),
    ("realmCacheEnabled", &["true", "false"]),
    ("requiredCredentials", &["[]", r#"["password"]"#]),
    ("otpPolicyType", &["\"totp\""]),
    ("otpPolicyAlgorithm", &["\"HmacSHA1\""]),
    ("otpPolicyInitialCounter", ZERO),
    ("otpPolicyDigits", &["6"]),
    ("otpPolicyLookAheadWindow", &["1"]),
    ("otpPolicyPeriod", &["30"]),
    ("otpPolicyCodeReusable", FALSE),
    ("localizationTexts", EMPTY),
    ("webAuthnPolicyRpEntityName", &["\"\"", "\"keycloak\""]),
    ("webAuthnPolicySignatureAlgorithms", ALGORITHMS),
    ("webAuthnPolicyRpId", EMPTY),
    (
        "webAuthnPolicyAttestationConveyancePreference",
        NOT_SPECIFIED,
    ),
    ("webAuthnPolicyAuthenticatorAttachment", NOT_SPECIFIED),
    ("webAuthnPolicyRequireResidentKey", NOT_SPECIFIED),
    ("webAuthnPolicyResidentKey", NOT_SPECIFIED),
    ("webAuthnPolicyUserVerificationRequirement", NOT_SPECIFIED),
    ("webAuthnPolicyCreateTimeout", ZERO),
    ("webAuthnPolicyAvoidSameAuthenticatorRegister", FALSE),
    ("webAuthnPolicyAcceptableAaguids", EMPTY),
    ("webAuthnPolicyExtraOrigins", EMPTY),
    (
        "webAuthnPolicyPasswordlessRpEntityName",
        &["\"\"", "\"keycloak\""],
    ),
    ("webAuthnPolicyPasswordlessSignatureAlgorithms", ALGORITHMS),
    ("webAuthnPolicyPasswordlessRpId", EMPTY),
    (
        "webAuthnPolicyPasswordlessAttestationConveyancePreference",
        NOT_SPECIFIED,
    ),
    (
        "webAuthnPolicyPasswordlessAuthenticatorAttachment",
        NOT_SPECIFIED,
    ),
    (
        "webAuthnPolicyPasswordlessRequireResidentKey",
        NOT_SPECIFIED,
    ),
    ("webAuthnPolicyPasswordlessResidentKey", NOT_SPECIFIED),
    (
        "webAuthnPolicyPasswordlessUserVerificationRequirement",
        NOT_SPECIFIED,
    ),
    ("webAuthnPolicyPasswordlessCreateTimeout", ZERO),
    (
        "webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister",
        FALSE,
    ),
    ("webAuthnPolicyPasswordlessAcceptableAaguids", EMPTY),
    ("webAuthnPolicyPasswordlessExtraOrigins", EMPTY),
    ("webAuthnPolicyPasswordlessPasskeysEnabled", &[]),
    ("webAuthnPolicyPasswordlessMediation", EMPTY),
    ("clientProfiles", &["{}", r#"{"profiles":[]}"#]),
    ("clientPolicies", &["{}", r#"{"policies":[]}"#]),
    ("loginTheme", EMPTY),
    ("accountTheme", EMPTY),
    ("adminTheme", EMPTY),
    ("emailTheme", EMPTY),
    // Every event is recorded and kept, whatever these say.
    ("eventsEnabled", &["true", "false"]),
    ("eventsExpiration", ZERO),
    ("eventsListeners", &["[]", r#"["jboss-logging"]"#]),
    ("enabledEventTypes", EMPTY),
    ("adminEventsEnabled", &["true", "false"]),
    ("adminEventsDetailsEnabled", FALSE),
    ("browserFlow", &["\"browser\""]),
    ("registrationFlow", &["\"registration\""]),
    ("directGrantFlow", &["\"direct grant\""]),
    ("clientAuthenticationFlow", &["\"clients\""]),
    ("dockerAuthenticationFlow", &["\"docker auth\""]),
    ("firstBrokerLoginFlow", &["\"first broker login\""]),
    ("userManagedAccessAllowed", FALSE),
    ("organizationsEnabled", FALSE),
    ("verifiableCredentialsEnabled", FALSE),
    ("adminPermissionsEnabled", FALSE),
    ("scimApiEnabled", &[]),
    ("social", FALSE),
    ("updateProfileOnInitialSocialLogin", FALSE),
    ("socialProviders", EMPTY),
];

/// Realm attributes Keycloak acts on. Any other is the caller's own note.
const REALM_ATTRIBUTES: Inert = &[
    // poll and ping are the mode when the client names none. push and any
    // other value are not a Keycloak CIBA policy mode.
    (
        "cibaBackchannelTokenDeliveryMode",
        &["\"poll\"", "\"ping\""],
    ),
    ("realmReusableOtpCode", &["\"false\""]),
    ("acr.uri.map", &["\"\"", "\"{}\""]),
    (
        "client-policies.profiles",
        &["\"\"", r#""{\"profiles\":[]}""#],
    ),
    (
        "client-policies.policies",
        &["\"\"", r#""{\"policies\":[]}""#],
    ),
    ("adminEventsExpiration", &["\"\"", "\"0\""]),
    ("firstBrokerLoginFlowId", &[]),
    ("userProfileEnabled", &["\"true\""]),
    ("saml.signature.algorithm", EMPTY),
];

const CLIENT_KNOWN: &[&str] = &[
    "id",
    "clientId",
    "name",
    "description",
    "enabled",
    "notBefore",
    "clientAuthenticatorType",
    "secret",
    "redirectUris",
    "webOrigins",
    "bearerOnly",
    "consentRequired",
    "fullScopeAllowed",
    "standardFlowEnabled",
    "implicitFlowEnabled",
    "directAccessGrantsEnabled",
    "serviceAccountsEnabled",
    "authorizationServicesEnabled",
    "publicClient",
    "frontchannelLogout",
    "protocol",
    "attributes",
    // Links the admin console shows.
    "rootUrl",
    "baseUrl",
    "adminUrl",
    "type",
    // What the caller may do, computed.
    "access",
    "origin",
    // Managed at endpoints of their own.
    "protocolMappers",
    "defaultClientScopes",
    "optionalClientScopes",
    "registrationAccessToken",
];

const CLIENT_INERT: Inert = &[
    ("surrogateAuthRequired", FALSE),
    ("alwaysDisplayInConsole", FALSE),
    ("defaultRoles", EMPTY),
    ("authorizationSettings", EMPTY),
    ("directGrantsOnly", FALSE),
    ("authenticationFlowBindingOverrides", EMPTY),
    ("nodeReRegistrationTimeout", &["-1", "0"]),
    ("registeredNodes", EMPTY),
    ("clientTemplate", EMPTY),
    ("useTemplateConfig", FALSE),
    ("useTemplateScope", FALSE),
    ("useTemplateMappers", FALSE),
];

const OFF: &[&str] = &["\"\"", "\"false\""];
const ON: &[&str] = &["\"\"", "\"true\""];

/// Client attributes Keycloak acts on and this server does not. Any other
/// that is not acted on is the caller's own note.
const CLIENT_ATTRIBUTES: Inert = &[
    ("access.token.header.type.rfc9068", ON),
    ("acr.uri.map", &["\"\"", "\"{}\""]),
    ("allow.oidc.params.in.redirect.uris", OFF),
    ("allow.token.introspection.without.audience.check", OFF),
    ("authentication-flow-level-of-authentication", EMPTY),
    ("client_credentials.use_refresh_token", OFF),
    ("external.token.enabled", OFF),
    ("external.token.idp", EMPTY),
    ("id.token.as.detached.signature", OFF),
    ("login_theme", EMPTY),
    (
        "standard.token.exchange.allowTokenExpirationAfterSubjectTokenExpiration",
        OFF,
    ),
    ("token.response.type.bearer.lower-case", OFF),
];

fn unknown(body: &Map<String, Value>, known: &[&[&str]], inert: Inert) -> Vec<String> {
    body.keys()
        .filter(|key| {
            let key = key.as_str();
            !known.iter().any(|names| names.contains(&key))
                && !inert.iter().any(|(name, _)| *name == key)
        })
        .cloned()
        .collect()
}

/// The fields of `body` a `RealmRepresentation` does not have.
pub fn realm_unknown(body: &Map<String, Value>) -> Vec<String> {
    unknown(body, &[REALM_KNOWN, REALM_COLLECTIONS], REALM_INERT)
}

/// The fields of `body` a `ClientRepresentation` does not have.
pub fn client_unknown(body: &Map<String, Value>) -> Vec<String> {
    unknown(body, &[CLIENT_KNOWN], CLIENT_INERT)
}

/// Why `body` cannot be a realm here, whatever else it says.
pub fn realm_refused(body: &Map<String, Value>) -> Option<String> {
    ["privateKey", "codeSecret"]
        .into_iter()
        .find(|name| body.get(*name).is_some_and(|value| !value.is_null()))
        .map(|name| {
            format!("{name}: signing keys are generated here and sealed, never taken in clear")
        })
}

fn inert(body: &Map<String, Value>, table: Inert, prefix: &str, out: &mut Vec<String>) {
    for (name, in_force) in table {
        let Some(value) = body.get(*name).filter(|value| !value.is_null()) else {
            continue;
        };
        let asked_for = |json: &&str| {
            serde_json::from_str::<Value>(json).is_ok_and(|in_force| in_force == *value)
        };
        if !in_force.iter().any(asked_for) {
            out.push(format!("{prefix}{name}"));
        }
    }
}

fn without_effect(body: &Map<String, Value>, fields: Inert, attributes: Inert) -> Vec<String> {
    let mut out = Vec::new();
    inert(body, fields, "", &mut out);
    if let Some(Value::Object(given)) = body.get("attributes") {
        inert(given, attributes, "attributes.", &mut out);
    }
    out
}

/// The fields and attributes of a realm that ask for something this server
/// does not do.
pub fn realm_without_effect(body: &Map<String, Value>) -> Vec<String> {
    let mut out = without_effect(body, REALM_INERT, REALM_ATTRIBUTES);
    let policy = body.get("passwordPolicy").and_then(Value::as_str);
    if let Some(Ok(rules)) = policy.map(PasswordRules::parse) {
        out.extend(rules.inert().iter().map(|r| format!("passwordPolicy.{r}")));
    }
    out.extend(languages::without_effect(body));
    let members = |field: &str, idle: fn(&Map<String, Value>) -> Vec<&str>| {
        let given = body.get(field).and_then(Value::as_object);
        let idle = given.map(idle).unwrap_or_default();
        idle.iter()
            .map(|name| format!("{field}.{name}"))
            .collect::<Vec<_>>()
    };
    out.extend(members("browserSecurityHeaders", BrowserHeaders::unknown));
    out.extend(members("smtpServer", smtp_server::without_effect));
    let given = body.get("attributes").and_then(Value::as_object);
    for name in given.into_iter().flat_map(Map::keys) {
        // A field written as an attribute, a security header, or a
        // per-action lifespan other than the reset link the user asks for.
        let field = REALM_KNOWN.contains(&name.as_str())
            || REALM_INERT.iter().any(|(field, _)| field == name)
            || name.starts_with("_browser_header.")
            || (name.starts_with(USER_ACTION_LIFESPAN_PREFIX)
                && name != RESET_CREDENTIALS_LIFESPAN);
        if field {
            out.push(format!("attributes.{name}"));
        }
    }
    out
}

/// The fields and attributes of a client that ask for something this server
/// does not do.
pub fn client_without_effect(body: &Map<String, Value>) -> Vec<String> {
    without_effect(body, CLIENT_INERT, CLIENT_ATTRIBUTES)
}

const VERIFICATION_URI: &str =
    "attributes.shortVerificationUri: an https URL, or http on a loopback host, with no userinfo or fragment";

/// The realm attribute `shortVerificationUri` when it may be shown to a
/// device. Absent, null, or blank is none. Any other value that is not
/// https, or http on a loopback host, is refused.
pub fn short_verification_uri(
    attributes: Option<&Map<String, Value>>,
) -> Result<Option<String>, &'static str> {
    let Some(value) = attributes.and_then(|given| given.get("shortVerificationUri")) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let Some(text) = value.as_str() else {
        return Err(VERIFICATION_URI);
    };
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if !accepted_verification_uri(text) {
        return Err(VERIFICATION_URI);
    }
    Ok(Some(text.to_string()))
}

/// `raw` may replace the device verification URI: https, or http on a
/// loopback host, with a host and neither userinfo nor a fragment.
fn accepted_verification_uri(raw: &str) -> bool {
    if raw.contains('#') {
        return false;
    }
    let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let loopback = match url.host() {
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => return false,
    };
    url.scheme() == "https" || (url.scheme() == "http" && loopback)
}

const FRONTEND_URL: &str = "attributes.frontendUrl: an https URL, or http on a loopback host, with a host and no userinfo, query, or fragment";

/// The realm attribute `frontendUrl` when it may be the issuer base.
/// Absent, null, or blank is none. Any other value that is not https, or
/// http on a loopback host, with a host and no userinfo, query, or
/// fragment, is refused. A query is refused: the issuer is an origin plus
/// a path, not a page with parameters.
pub fn frontend_url(
    attributes: Option<&Map<String, Value>>,
) -> Result<Option<String>, &'static str> {
    let Some(value) = attributes.and_then(|given| given.get("frontendUrl")) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let Some(text) = value.as_str() else {
        return Err(FRONTEND_URL);
    };
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if !accepted_frontend_url(text) {
        return Err(FRONTEND_URL);
    }
    Ok(Some(text.to_string()))
}

/// `raw` may replace the issuer base: https, or http on a loopback host,
/// with a host and no userinfo, query, or fragment.
fn accepted_frontend_url(raw: &str) -> bool {
    if raw.contains('?') || !accepted_verification_uri(raw) {
        return false;
    }
    matches!(url::Url::parse(raw), Ok(url) if url.query().is_none())
}

const USER_ACTION_LIFESPAN_PREFIX: &str = "actionTokenGeneratedByUserLifespan.";

/// Realm attribute for the password-reset link the user asks for.
const RESET_CREDENTIALS_LIFESPAN: &str = "actionTokenGeneratedByUserLifespan.reset-credentials";

const RESET_CREDENTIALS_LIFESPAN_RULE: &str =
    "attributes.actionTokenGeneratedByUserLifespan.reset-credentials: an integer from 60 to 86400";

/// How many seconds `actionTokenGeneratedByUserLifespan.reset-credentials`
/// says the reset link the user asks for lasts. Absent, null, or blank is
/// none, so the user lifespan applies. A non-string, or a value outside
/// 60 to 86400, is refused.
pub fn reset_credentials_lifespan(
    attributes: Option<&Map<String, Value>>,
) -> Result<Option<i64>, &'static str> {
    let Some(value) = attributes.and_then(|given| given.get(RESET_CREDENTIALS_LIFESPAN)) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let Some(text) = value.as_str() else {
        return Err(RESET_CREDENTIALS_LIFESPAN_RULE);
    };
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let Ok(seconds) = text.parse::<i64>() else {
        return Err(RESET_CREDENTIALS_LIFESPAN_RULE);
    };
    if !(60..=86_400).contains(&seconds) {
        return Err(RESET_CREDENTIALS_LIFESPAN_RULE);
    }
    Ok(Some(seconds))
}

// ── lifetimes ────────────────────────────────────────────────────────────

type Member = fn(&mut LifetimeOverrides) -> &mut Option<i64>;

/// The lifetimes, in seconds, by field.
const LIFETIMES: [(&str, Member); 10] = [
    ("ssoSessionIdleTimeout", |own| &mut own.idle_seconds),
    ("ssoSessionMaxLifespan", |own| &mut own.max_seconds),
    ("ssoSessionIdleTimeoutRememberMe", |own| {
        &mut own.remember_me_idle_seconds
    }),
    ("ssoSessionMaxLifespanRememberMe", |own| {
        &mut own.remember_me_max_seconds
    }),
    ("clientSessionIdleTimeout", |own| {
        &mut own.client_idle_seconds
    }),
    ("clientSessionMaxLifespan", |own| {
        &mut own.client_max_seconds
    }),
    ("offlineSessionIdleTimeout", |own| {
        &mut own.offline_idle_seconds
    }),
    ("offlineSessionMaxLifespan", |own| {
        &mut own.offline_max_seconds
    }),
    ("clientOfflineSessionIdleTimeout", |own| {
        &mut own.client_offline_idle_seconds
    }),
    ("clientOfflineSessionMaxLifespan", |own| {
        &mut own.client_offline_max_seconds
    }),
];

const REMEMBER_ME: &str = "rememberMe";
const OFFLINE_MAX_ENABLED: &str = "offlineSessionMaxLifespanEnabled";

/// Fields where none is "as long as the session's", written `0`.
const FOLLOWS_SESSION: [&str; 2] = ["clientSessionIdleTimeout", "clientSessionMaxLifespan"];

/// Whether the realm field `name` is in [`lifetimes_of`].
pub fn is_lifetime(name: &str) -> bool {
    name == REMEMBER_ME
        || name == OFFLINE_MAX_ENABLED
        || LIFETIMES.iter().any(|(field, _)| *field == name)
}

/// The realm's lifetimes as Keycloak would say them.
pub fn lifetimes_of(own: &LifetimeOverrides, deployment: &SessionLifetimes) -> Map<String, Value> {
    let effective = own.apply(deployment);
    let session_idle = effective.idle.unwrap_or(effective.max);
    let seconds = |duration: Duration| json!(duration.num_seconds());
    // 0 when a client session just follows the session, remembered or not.
    let longest = effective.session(effective.remembers(true));
    let client = |own: Option<i64>, inherited: Option<Duration>, session: Duration| match own {
        Some(own) => json!(own),
        None => json!(inherited
            .filter(|inherited| *inherited < session)
            .map_or(0, |inherited| inherited.num_seconds())),
    };
    let (client_idle, client_max) = if effective.remembers(true) {
        (
            effective.remembered_client_idle,
            effective.remembered_client_max,
        )
    } else {
        (effective.client_idle, effective.client_max)
    };
    let or_unset = |own: Option<i64>| json!(own.unwrap_or(0));
    let mut fields = Map::new();
    let mut set = |name: &str, value: Value| fields.insert(name.to_string(), value);
    set("ssoSessionIdleTimeout", seconds(session_idle));
    set("ssoSessionMaxLifespan", seconds(effective.max));
    set(REMEMBER_ME, json!(effective.remember_me == Some(true)));
    set(
        "ssoSessionIdleTimeoutRememberMe",
        or_unset(own.remember_me_idle_seconds),
    );
    set(
        "ssoSessionMaxLifespanRememberMe",
        or_unset(own.remember_me_max_seconds),
    );
    set(
        "clientSessionIdleTimeout",
        client(
            own.client_idle_seconds,
            client_idle,
            longest.idle.unwrap_or(longest.max),
        ),
    );
    set(
        "clientSessionMaxLifespan",
        client(own.client_max_seconds, client_max, longest.max),
    );
    set("offlineSessionIdleTimeout", seconds(effective.offline_idle));
    set(OFFLINE_MAX_ENABLED, json!(effective.offline_max.is_some()));
    set(
        "offlineSessionMaxLifespan",
        json!(own
            .offline_max_seconds
            .or(deployment.offline_max.map(|max| max.num_seconds()))
            .unwrap_or(0)),
    );
    set(
        "clientOfflineSessionIdleTimeout",
        or_unset(own.client_offline_idle_seconds),
    );
    set(
        "clientOfflineSessionMaxLifespan",
        or_unset(own.client_offline_max_seconds),
    );
    fields
}

/// Set the lifetime `name` of `own` as Keycloak would read `value`: zero or
/// less is none, and its default (here the deployment's) applies.
pub fn set_lifetime(own: &mut LifetimeOverrides, name: &str, value: &Value) -> Result<(), String> {
    match name {
        REMEMBER_ME | OFFLINE_MAX_ENABLED => {
            let on = value
                .as_bool()
                .ok_or_else(|| format!("{name}: true or false"))?;
            if name == REMEMBER_ME {
                own.remember_me = Some(on);
            } else {
                own.offline_max_enabled = Some(on);
            }
        }
        _ => {
            let seconds = value
                .as_i64()
                .ok_or_else(|| format!("{name}: a number of seconds"))?;
            if seconds > MAX_LIFETIME_SECONDS {
                return Err(format!("{name}: up to {MAX_LIFETIME_SECONDS} seconds"));
            }
            let follows = FOLLOWS_SESSION.contains(&name).then_some(0);
            if let Some((_, member)) = LIFETIMES.iter().find(|(field, _)| *field == name) {
                *member(own) = Some(seconds).filter(|seconds| *seconds > 0).or(follows);
            }
        }
    }
    Ok(())
}

/// `own` with the lifetimes `body` changes. A field that repeats what is in
/// force ([`lifetimes_of`]) changes nothing, so a realm read and written
/// back keeps following the deployment.
pub fn set_lifetimes(
    body: &Map<String, Value>,
    own: &LifetimeOverrides,
    deployment: &SessionLifetimes,
) -> Result<LifetimeOverrides, String> {
    let mut wanted = own.clone();
    // Twice: a field set can change what another one, already passed over,
    // is in force as.
    for _ in 0..2 {
        for name in LIFETIMES
            .iter()
            .map(|(name, _)| *name)
            .chain([REMEMBER_ME, OFFLINE_MAX_ENABLED])
        {
            let given = body.get(name).filter(|value| !value.is_null());
            if let Some(value) = given {
                if lifetimes_of(&wanted, deployment).get(name) != Some(value) {
                    set_lifetime(&mut wanted, name, value)?;
                }
            }
        }
    }
    Ok(wanted)
}

// ── a client's lifetimes ─────────────────────────────────────────────────

type ClientMember = fn(&mut ClientLifetimes) -> &mut Option<i64>;

const CLIENT_LIFETIMES: [(&str, ClientMember); 5] = [
    ("access.token.lifespan", |own| &mut own.access_token_seconds),
    ("client.session.idle.timeout", |own| {
        &mut own.session_idle_seconds
    }),
    ("client.session.max.lifespan", |own| {
        &mut own.session_max_seconds
    }),
    ("client.offline.session.idle.timeout", |own| {
        &mut own.offline_session_idle_seconds
    }),
    ("client.offline.session.max.lifespan", |own| {
        &mut own.offline_session_max_seconds
    }),
];

/// Whether the client attribute `name` is one of its lifetimes.
pub fn is_client_lifetime(name: &str) -> bool {
    CLIENT_LIFETIMES.iter().any(|(own, _)| *own == name)
}

/// The attributes that say `lifetimes`.
pub fn client_lifetime_attributes(lifetimes: &ClientLifetimes) -> Map<String, Value> {
    let mut own = lifetimes.clone();
    CLIENT_LIFETIMES
        .iter()
        .filter_map(|(name, member)| {
            let seconds = (*member(&mut own))?;
            Some((name.to_string(), Value::String(seconds.to_string())))
        })
        .collect()
}

/// The lifetimes `attributes` (all of the client's) ask for, and what is
/// wrong with the others. As in Keycloak a session lifetime of zero or less
/// is none, and an access token's of -1 is the session's.
pub fn client_lifetimes(attributes: &Map<String, Value>) -> (ClientLifetimes, Vec<String>) {
    let mut own = ClientLifetimes::default();
    let mut problems = Vec::new();
    for (name, member) in CLIENT_LIFETIMES {
        let raw = match attributes.get(name) {
            None | Some(Value::Null) => continue,
            Some(Value::String(raw)) => raw.trim().to_string(),
            Some(other) => other.to_string(),
        };
        if raw.is_empty() {
            continue;
        }
        match raw.parse::<i64>() {
            Err(_) => problems.push(format!("attributes.{name}: a number of seconds")),
            Ok(seconds) if seconds > 0 || name == "access.token.lifespan" => {
                *member(&mut own) = Some(seconds);
            }
            Ok(_) => {}
        }
    }
    (own, problems)
}

/// Structural and size validation for `RealmRepresentation.localizationTexts`
/// shared across realm import paths.
pub fn validate_localization_texts_structure(value: &Value) -> Result<(), String> {
    const MAX_LOCALE_LEN: usize = 35;
    const MAX_KEY_LEN: usize = 256;
    const MAX_VALUE_LEN: usize = 8192;
    const MAX_LOCALES_PER_REALM: usize = 64;
    const MAX_KEYS_PER_LOCALE: usize = 2000;
    const MAX_REALM_LOCALIZATION_BYTES: usize = 512 * 1024;
    const RESERVED_KEYS: [&str; 3] = ["__proto__", "constructor", "prototype"];

    if value.is_null() {
        return Ok(());
    }
    let Some(locales) = value.as_object() else {
        return Err(
            "localizationTexts must be a JSON object mapping locales to key-value maps".to_string(),
        );
    };
    if locales.len() > MAX_LOCALES_PER_REALM {
        return Err(format!(
            "a realm may hold at most {MAX_LOCALES_PER_REALM} localization locales"
        ));
    }
    let mut total = 0usize;
    for (locale, entries_val) in locales {
        if locale != locale.trim()
            || locale.is_empty()
            || locale.len() > MAX_LOCALE_LEN
            || RESERVED_KEYS.contains(&locale.as_str())
            || !locale
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !locale
                .split(['-', '_'])
                .all(|sub| !sub.is_empty() && sub.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            return Err(format!("localizationTexts.{locale}: invalid locale tag"));
        }
        let Some(entries) = entries_val.as_object() else {
            return Err(format!("localizationTexts.{locale} must be a JSON object"));
        };
        if entries.len() > MAX_KEYS_PER_LOCALE {
            return Err(format!(
                "a locale may hold at most {MAX_KEYS_PER_LOCALE} localization keys"
            ));
        }
        total = total.saturating_add(locale.len());
        for (k, v) in entries {
            if k.is_empty()
                || k.len() > MAX_KEY_LEN
                || RESERVED_KEYS.contains(&k.as_str())
                || k.chars().any(char::is_control)
            {
                return Err(format!("localizationTexts.{locale}: invalid key"));
            }
            let Some(text) = v.as_str() else {
                return Err(format!("localizationTexts.{locale}.{k} must be a string"));
            };
            if text.len() > MAX_VALUE_LEN || text.contains('\0') {
                return Err(format!(
                    "localizationTexts.{locale}.{k}: invalid localization value"
                ));
            }
            total = total.saturating_add(k.len()).saturating_add(text.len());
            if total > MAX_REALM_LOCALIZATION_BYTES {
                return Err(format!(
                    "realm localization texts exceed the {MAX_REALM_LOCALIZATION_BYTES}-byte limit"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh::RefreshPolicy;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    fn deployment() -> SessionLifetimes {
        SessionLifetimes::new(
            Duration::hours(168),
            None,
            RefreshPolicy {
                idle_timeout: Duration::days(14),
                absolute_lifetime: Duration::days(30),
            },
        )
    }

    #[test]
    fn a_short_verification_uri_is_https_or_loopback_http() {
        let given = |uri: &str| object(json!({ "shortVerificationUri": uri }));
        assert_eq!(
            short_verification_uri(Some(&given("https://verify.example.test/device"))).unwrap(),
            Some("https://verify.example.test/device".to_string())
        );
        assert_eq!(
            short_verification_uri(Some(&given(
                "https://verify.example.test/device?from=realm"
            )))
            .unwrap(),
            Some("https://verify.example.test/device?from=realm".to_string())
        );
        assert_eq!(
            short_verification_uri(Some(&given("http://127.0.0.1:9/device"))).unwrap(),
            Some("http://127.0.0.1:9/device".to_string())
        );
        assert_eq!(short_verification_uri(Some(&given("  "))).unwrap(), None);
        for raw in [
            "javascript:alert(1)",
            "http://verify.example.test/device",
            "https://user:pass@verify.example.test/device",
            "https://verify.example.test/device#code",
        ] {
            assert!(short_verification_uri(Some(&given(raw))).is_err());
        }
    }

    #[test]
    fn a_frontend_url_is_https_or_loopback_http_without_a_query() {
        let given = |url: &str| object(json!({ "frontendUrl": url }));
        assert_eq!(
            frontend_url(Some(&given("https://login.example.test"))).unwrap(),
            Some("https://login.example.test".to_string())
        );
        assert_eq!(
            frontend_url(Some(&given("https://login.example.test/auth"))).unwrap(),
            Some("https://login.example.test/auth".to_string())
        );
        assert_eq!(
            frontend_url(Some(&given("http://127.0.0.1:9"))).unwrap(),
            Some("http://127.0.0.1:9".to_string())
        );
        assert_eq!(
            frontend_url(Some(&given("http://localhost"))).unwrap(),
            Some("http://localhost".to_string())
        );
        assert_eq!(frontend_url(Some(&given("  "))).unwrap(), None);
        for raw in [
            "javascript:alert(1)",
            "http://login.example.test",
            "https://user:pass@login.example.test",
            "https://login.example.test#fragment",
            "https://login.example.test?from=realm",
        ] {
            assert!(frontend_url(Some(&given(raw))).is_err(), "{raw}");
        }
    }

    #[test]
    fn a_field_is_applied_reported_or_refused() {
        let body = object(json!({
            "realm": "acme", "verifyEmail": true, "loginTheme": null, "browserFlow": "browser",
            "attributes": { "note": "ours" }
        }));
        assert!(realm_unknown(&body).is_empty());
        assert!(realm_without_effect(&body).is_empty());
        let body = object(json!({
            "registrationAllowed": true, "loginTheme": "acme", "browserFlow": "mine", "wrong": 1,
            "attributes": {
                "note": "ours", "frontendUrl": "https://a.test", "ssoSessionMaxLifespan": "60",
                "_browser_header.xFrameOptions": "DENY"
            }
        }));
        assert_eq!(realm_unknown(&body), ["wrong"]);
        let mut reported = realm_without_effect(&body);
        reported.sort();
        assert_eq!(
            reported,
            [
                "attributes._browser_header.xFrameOptions",
                "attributes.ssoSessionMaxLifespan",
                "browserFlow",
                "loginTheme",
            ]
        );
        let override_lifespan = object(json!({
            "attributes": {
                "note": "ours",
                "actionTokenGeneratedByUserLifespan.reset-credentials": "120",
                "actionTokenGeneratedByUserLifespan.verify-email": "90",
            }
        }));
        assert_eq!(
            realm_without_effect(&override_lifespan),
            ["attributes.actionTokenGeneratedByUserLifespan.verify-email"]
        );
        let mut given = Map::new();
        given.insert(RESET_CREDENTIALS_LIFESPAN.to_string(), json!("120"));
        assert_eq!(reset_credentials_lifespan(Some(&given)).unwrap(), Some(120));
        given.insert(RESET_CREDENTIALS_LIFESPAN.to_string(), json!("  "));
        assert_eq!(reset_credentials_lifespan(Some(&given)).unwrap(), None);
        given.insert(RESET_CREDENTIALS_LIFESPAN.to_string(), json!(""));
        assert_eq!(reset_credentials_lifespan(Some(&given)).unwrap(), None);
        given.insert(RESET_CREDENTIALS_LIFESPAN.to_string(), json!("30"));
        assert!(reset_credentials_lifespan(Some(&given)).is_err());
        given.insert(RESET_CREDENTIALS_LIFESPAN.to_string(), json!(120));
        assert!(reset_credentials_lifespan(Some(&given)).is_err());
        assert!(realm_refused(&object(json!({ "privateKey": "x" }))).is_some());
        assert!(realm_refused(&object(json!({ "privateKey": null }))).is_none());
    }

    #[test]
    fn a_client_attribute_is_a_note_or_reported() {
        let body = object(json!({
            "clientId": "app", "fullScopeAllowed": false, "wrong": 1,
            "attributes": {
                "acme.owner": "ops", "login_theme": "acme", "logout.confirmation.enabled": "false"
            }
        }));
        assert_eq!(client_unknown(&body), ["wrong"]);
        assert_eq!(client_without_effect(&body), ["attributes.login_theme"]);
        let timed = object(json!({ "clientId": "app", "notBefore": 1_700_000_000 }));
        assert!(client_unknown(&timed).is_empty());
        assert!(client_without_effect(&timed).is_empty());
        let honored = object(json!({
            "clientId": "app",
            "attributes": {
                "logout.confirmation.enabled": "true",
                "backchannel.logout.revoke.offline.tokens": "true",
                "client.introspection.response.allow.jwt.claim.enabled": "true",
                "client.secret.expiration.time": "1",
            }
        }));
        assert!(client_without_effect(&honored).is_empty());
        let acting = object(json!({
            "clientId": "app",
            "attributes": {
                "exclude.session.state.from.auth.response": "true",
                "exclude.issuer.from.auth.response": "TRUE",
                "id.token.as.detached.signature": "true"
            }
        }));
        assert_eq!(
            client_without_effect(&acting),
            ["attributes.id.token.as.detached.signature"]
        );
    }

    #[test]
    fn a_realm_read_and_written_back_changes_nothing() {
        let deployment = deployment();
        for own in [
            LifetimeOverrides::default(),
            LifetimeOverrides {
                idle_seconds: Some(1800),
                client_max_seconds: Some(0),
                offline_max_enabled: Some(false),
                remember_me: Some(true),
                ..LifetimeOverrides::default()
            },
        ] {
            let shown = lifetimes_of(&own, &deployment);
            assert_eq!(set_lifetimes(&shown, &own, &deployment), Ok(own));
        }
    }

    #[test]
    fn what_is_written_is_what_is_read_back() {
        let deployment = deployment();
        let body = object(json!({
            "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 36000, "rememberMe": true,
            "ssoSessionIdleTimeoutRememberMe": 86400, "ssoSessionMaxLifespanRememberMe": 0,
            "clientSessionIdleTimeout": 0, "clientSessionMaxLifespan": 600,
            "offlineSessionIdleTimeout": 2592000, "offlineSessionMaxLifespanEnabled": false,
            "offlineSessionMaxLifespan": 5184000, "clientOfflineSessionIdleTimeout": 0,
            "clientOfflineSessionMaxLifespan": 0
        }));
        let own = set_lifetimes(&body, &LifetimeOverrides::default(), &deployment).unwrap();
        assert_eq!(lifetimes_of(&own, &deployment), body);
        // Setting back to nothing.
        let body = object(json!({ "clientSessionMaxLifespan": 0 }));
        let own = set_lifetimes(&body, &own, &deployment).unwrap();
        let shown = lifetimes_of(&own, &deployment);
        assert_eq!(shown["clientSessionMaxLifespan"], 0);
    }

    #[test]
    fn lifetimes_out_of_range_are_refused_by_their_name() {
        let deployment = deployment();
        let own = LifetimeOverrides::default();
        for (name, value) in [
            ("offlineSessionMaxLifespan", json!(1_000_000_000)),
            ("ssoSessionMaxLifespan", json!("60")),
            ("rememberMe", json!("yes")),
        ] {
            let body = object(json!({ name: value }));
            let refused = set_lifetimes(&body, &own, &deployment).unwrap_err();
            assert!(refused.starts_with(name), "{refused}");
        }
    }

    #[test]
    fn zero_or_less_is_none_as_in_keycloak() {
        let deployment = deployment();
        let own = LifetimeOverrides {
            idle_seconds: Some(60),
            client_max_seconds: Some(60),
            offline_idle_seconds: Some(60),
            ..LifetimeOverrides::default()
        };
        for none in [0, -1] {
            let body = object(json!({
                "ssoSessionIdleTimeout": none, "clientSessionMaxLifespan": none,
                "offlineSessionIdleTimeout": none
            }));
            let set = set_lifetimes(&body, &own, &deployment).unwrap();
            assert_eq!(set.idle_seconds, None);
            assert_eq!(set.client_max_seconds, Some(0));
            assert_eq!(set.offline_idle_seconds, None);
        }
    }

    #[test]
    fn a_client_session_follows_a_remembered_one() {
        let deployment = SessionLifetimes::new(
            Duration::hours(1),
            None,
            RefreshPolicy {
                idle_timeout: Duration::hours(2),
                absolute_lifetime: Duration::hours(2),
            },
        );
        let mut own = LifetimeOverrides::default();
        for (name, value) in [
            ("rememberMe", json!(true)),
            ("ssoSessionMaxLifespanRememberMe", json!(86_400)),
        ] {
            set_lifetime(&mut own, name, &value).unwrap();
        }
        let shown = lifetimes_of(&own, &deployment);
        assert_eq!(shown["clientSessionMaxLifespan"], 0);
        // Neither the realm nor the deployment set an idle, so the session
        // idle is Keycloak's 30 minutes and the client session follows it.
        assert_eq!(shown["ssoSessionIdleTimeout"], 1800);
        assert_eq!(shown["clientSessionIdleTimeout"], 0);
        let body = object(json!({ "ssoSessionIdleTimeoutRememberMe": 10_000 }));
        let own = set_lifetimes(&body, &own, &deployment).unwrap();
        let body = object(json!({ "clientSessionIdleTimeout": 60 }));
        let own = set_lifetimes(&body, &own, &deployment).unwrap();
        let policy = own
            .apply(&deployment)
            .refresh(false, true, &ClientLifetimes::default());
        assert_eq!(policy.idle_timeout, Duration::seconds(60));
        // Zero follows the remembered session, which is the longer idle.
        let body = object(json!({ "clientSessionIdleTimeout": 0 }));
        let own = set_lifetimes(&body, &own, &deployment).unwrap();
        assert_eq!(own.client_idle_seconds, Some(0));
        let policy = own
            .apply(&deployment)
            .refresh(false, true, &ClientLifetimes::default());
        assert_eq!(policy.idle_timeout, Duration::seconds(10_000));
    }

    #[test]
    fn a_clients_lifetimes_are_its_attributes() {
        let attributes = object(json!({
            "access.token.lifespan": "120", "client.session.idle.timeout": "-1",
            "client.session.max.lifespan": " ", "client.offline.session.max.lifespan": "600"
        }));
        let (own, problems) = client_lifetimes(&attributes);
        assert!(problems.is_empty());
        assert_eq!(own.access_token_seconds, Some(120));
        assert_eq!(own.session_idle_seconds, None);
        assert_eq!(own.offline_session_max_seconds, Some(600));
        let shown = client_lifetime_attributes(&own);
        assert_eq!(
            shown,
            object(json!({
                "access.token.lifespan": "120", "client.offline.session.max.lifespan": "600"
            }))
        );
        assert!(shown.keys().all(|name| is_client_lifetime(name)));
        // One that is wrong does not take the others with it.
        let wrong = object(json!({
            "access.token.lifespan": "soon", "client.session.idle.timeout": "60"
        }));
        let (own, problems) = client_lifetimes(&wrong);
        assert_eq!((own.session_idle_seconds, problems.len()), (Some(60), 1));
    }
}
