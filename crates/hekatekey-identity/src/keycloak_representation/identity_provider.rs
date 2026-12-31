//! An IdentityProviderRepresentation and the provider it means. Keycloak's
//! `config` is all text; what of it has no effect here is named, and what
//! would keep somebody out is refused.

use serde_json::{json, Map, Value};

use super::Refusal;
use crate::broker::{
    is_credential_config_key, split_scopes, ClaimFilter, ClientAuthMethod, IdentityProvider,
    ProviderInput, ProviderPreset, ProviderSettings, UpdateProfileMode, EXTRA_CONFIG_ALLOWLIST,
};
use crate::idp_mapper::SyncMode;

/// What Keycloak shows in place of a stored secret.
pub const MASKED_SECRET: &str = "**********";

/// The settings that are a text in Keycloak's `config`, by its names.
fn config_texts(settings: &mut ProviderSettings) -> [(&'static str, &mut Option<String>); 16] {
    let claims = &mut settings.claims;
    [
        (
            "clientAssertionSigningAlg",
            &mut settings.client_assertion_alg,
        ),
        (
            "clientAssertionAudience",
            &mut settings.client_assertion_audience,
        ),
        ("teamId", &mut settings.team_id),
        ("keyId", &mut settings.key_id),
        ("tenantId", &mut settings.tenant_id),
        ("hostedDomain", &mut settings.hosted_domain),
        ("userIDClaim", &mut claims.subject),
        ("userNameClaim", &mut claims.username),
        ("fullNameClaim", &mut claims.name),
        ("givenNameClaim", &mut claims.given_name),
        ("familyNameClaim", &mut claims.family_name),
        ("emailClaim", &mut claims.email),
        ("baseUrl", &mut settings.base_url),
        ("apiUrl", &mut settings.api_url),
        ("key", &mut settings.request_key),
        ("fetchedFields", &mut settings.profile_fields),
    ]
}

/// The settings that are on or off in Keycloak's `config`.
fn config_switches(settings: &mut ProviderSettings) -> [(&'static str, &mut bool); 4] {
    [
        ("confirmsEmails", &mut settings.confirms_emails),
        ("shareRefreshToken", &mut settings.share_refresh_token),
        ("offlineAccess", &mut settings.offline_access),
        ("sandbox", &mut settings.sandbox),
    ]
}

/// The settings outside `config`.
fn switches(settings: &mut ProviderSettings) -> [(&'static str, &mut bool); 4] {
    [
        ("storeToken", &mut settings.store_tokens),
        ("addReadTokenRoleOnCreate", &mut settings.grant_read_token),
        ("authenticateByDefault", &mut settings.default_provider),
        ("hideOnLogin", &mut settings.hide_on_login),
    ]
}

/// What Keycloak would do and this server does not: refused, not ignored.
const UNSUPPORTED: [&str; 3] = ["userIp", "jwtX509HeadersEnabled", "doNotStoreUsers"];

/// The other members of `config` this server reads.
const CONFIG_KNOWN: [&str; 19] = [
    "issuer",
    "authorizationUrl",
    "tokenUrl",
    "jwksUrl",
    "userInfoUrl",
    "clientId",
    "clientSecret",
    "clientAuthMethod",
    "defaultScope",
    "discover",
    "jitProvisioning",
    "linkByVerifiedEmail",
    "filteredByClaim",
    "claimFilterName",
    "claimFilterValue",
    "updateProfileOnFirstLogin",
    "update.profile.on.first.login",
    "syncMode",
    TOKEN_READERS,
];

/// The applications that may read the tokens kept, in one text.
const TOKEN_READERS: &str = "tokenReaders";
const SEPARATOR: &str = "##";

/// What this server does whatever `config` says, and the value that says it.
/// A provider that is sent no PKCE has none of it.
const CONFIG_IN_FORCE: [(&str, &str); 4] = [
    ("useJwksUrl", "true"),
    ("validateSignature", "true"),
    ("pkceEnabled", "true"),
    ("pkceMethod", "S256"),
];

/// The members of an instance this server reads or repeats.
const KNOWN: [&str; 15] = [
    "alias",
    "displayName",
    "internalId",
    "providerId",
    "enabled",
    "trustEmail",
    "linkOnly",
    "config",
    "storeToken",
    "addReadTokenRoleOnCreate",
    "authenticateByDefault",
    "hideOnLogin",
    "updateProfileFirstLoginMode",
    "firstBrokerLoginFlowAlias",
    "postBrokerLoginFlowAlias",
];

const FIRST_LOGIN_FLOW: &str = "first broker login";

/// Whether the name of an unknown setting says that it keeps somebody out:
/// `hostedDomains`, or the domain of an organization.
fn restricts(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let words = ["domain", "tenant", "filter", "restrict"];
    words.iter().any(|word| name.contains(word))
}

/// `null`, a switch that is off and what is empty ask for nothing.
fn asks(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::String(text) => !matches!(text.trim(), "" | "false"),
        Value::Array(list) => !list.is_empty(),
        Value::Object(map) => !map.is_empty(),
        _ => true,
    }
}

/// `body`'s `config`, as Keycloak reads it: all of it text.
fn read_config(body: &Map<String, Value>) -> Result<Map<String, Value>, Refusal> {
    let mut config = match body.get("config") {
        None | Some(Value::Null) => return Ok(Map::new()),
        Some(Value::Object(config)) => config.clone(),
        Some(_) => return Err(Refusal::invalid("`config` must be an object")),
    };
    config.retain(|_, value| !value.is_null());
    for (key, value) in config.iter_mut() {
        match value {
            Value::Bool(_) | Value::Number(_) => *value = json!(value.to_string()),
            Value::String(_) => {}
            _ => return Err(Refusal::invalid(format!("`config.{key}` must be a text"))),
        }
    }
    Ok(config)
}

/// The members of `body` that ask for something this server does not do.
/// Those that would keep somebody out, or add a step to the sign-in, are
/// refused.
fn unread(
    preset: ProviderPreset,
    body: &Map<String, Value>,
    config: &Map<String, Value>,
) -> Result<Vec<String>, Refusal> {
    if body.get("postBrokerLoginFlowAlias").is_some_and(asks) {
        return Err(Refusal::invalid(
            "`postBrokerLoginFlowAlias` is not supported",
        ));
    }
    let mut settings = ProviderSettings::default();
    let mut known: Vec<&str> = CONFIG_KNOWN.to_vec();
    known.extend(config_texts(&mut settings).map(|(name, _)| name));
    known.extend(config_switches(&mut settings).map(|(name, _)| name));
    let mut unread = Vec::new();
    for (name, value) in body {
        let default = name == "firstBrokerLoginFlowAlias"
            && value.as_str().is_none_or(|v| v == FIRST_LOGIN_FLOW);
        let known = KNOWN.contains(&name.as_str()) && name != "firstBrokerLoginFlowAlias";
        if !known && !default && asks(value) {
            unread.push(name.clone());
        }
    }
    for (name, value) in config {
        if known.contains(&name.as_str()) {
            continue;
        }
        let in_force = CONFIG_IN_FORCE.iter().find(|(known, _)| known == name);
        let in_force = in_force.filter(|_| preset.uses_pkce() || !name.starts_with("pkce"));
        let ignored = match in_force {
            Some((_, says)) => value.as_str().is_some_and(|v| !v.is_empty() && v != *says),
            None => asks(value),
        };
        if ignored && restricts(name) {
            return Err(Refusal::invalid(format!(
                "`config.{name}` is not a setting this server knows"
            )));
        }
        let non_empty_value = value.as_str().is_some_and(|text| !text.trim().is_empty());
        if non_empty_value
            && !EXTRA_CONFIG_ALLOWLIST.contains(&name.as_str())
            && is_credential_config_key(name)
        {
            return Err(Refusal::invalid(format!(
                "`config.{name}` is not a supported credential setting"
            )));
        }
        if ignored {
            unread.push(format!("config.{name}"));
        }
    }
    Ok(unread)
}

/// The settings in `body`, over what `settings` has already.
fn read_settings(
    body: &Map<String, Value>,
    config: &Map<String, Value>,
    mut settings: ProviderSettings,
) -> Result<ProviderSettings, Refusal> {
    let text = |key: &str| config.get(key).and_then(Value::as_str);
    for key in UNSUPPORTED {
        if switch(config, key)? == Some(true) || switch(body, key)? == Some(true) {
            return Err(Refusal::invalid(format!("`{key}` is not supported")));
        }
    }
    for (key, value) in config_texts(&mut settings) {
        if let Some(given) = text(key) {
            *value = Some(given.to_string());
        }
    }
    for (key, value) in config_switches(&mut settings) {
        *value = switch(config, key)?.unwrap_or(*value);
    }
    for (key, value) in switches(&mut settings) {
        *value = switch(body, key)?.unwrap_or(*value);
    }
    if let Some(readers) = text(TOKEN_READERS) {
        settings.token_readers = readers.split(SEPARATOR).map(str::to_string).collect();
    }
    if let Some(raw_sync) = text("syncMode").filter(|s| !s.trim().is_empty()) {
        settings.sync_mode = SyncMode::parse(raw_sync).ok_or_else(|| {
            Refusal::invalid("`config.syncMode` must be IMPORT, FORCE, or LEGACY")
        })?;
    }
    if let Some(method) = text("clientAuthMethod").filter(|m| !m.is_empty()) {
        let known = ClientAuthMethod::parse(method).ok_or_else(|| {
            Refusal::invalid(match method {
                "private_key_jwt" => "clientAuthMethod private_key_jwt is not supported: a realm \
                                      has no signing key of its own for it"
                    .to_string(),
                _ => format!("unsupported clientAuthMethod {method:?}"),
            })
        })?;
        settings.client_auth = Some(known);
        // What was kept for the method of before goes with it.
        if known != ClientAuthMethod::ClientSecretJwt {
            if text("clientAssertionSigningAlg").is_none() {
                settings.client_assertion_alg = None;
            }
            if text("clientAssertionAudience").is_none() {
                settings.client_assertion_audience = None;
            }
        }
    }
    if let Some(raw_mode) = text("update.profile.on.first.login")
        .or_else(|| text("updateProfileOnFirstLogin"))
        .or_else(|| {
            body.get("updateProfileFirstLoginMode")
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        settings.update_profile_on_first_login =
            UpdateProfileMode::parse(raw_mode).ok_or_else(|| {
                Refusal::invalid(format!(
                    "`updateProfileFirstLoginMode` must be one of: on, missing, off (got {raw_mode:?})"
                ))
            })?;
    }
    let part = |key: &str, kept: fn(&ClaimFilter) -> &String| {
        let kept = settings.claim_filter.as_ref().map(kept).cloned();
        text(key).map(str::to_string).or(kept)
    };
    let name = part("claimFilterName", |filter| &filter.name);
    let value = part("claimFilterValue", |filter| &filter.value);
    let filtered = switch(config, "filteredByClaim")?.unwrap_or(settings.claim_filter.is_some());
    settings.claim_filter = filtered.then(|| ClaimFilter {
        name: name.unwrap_or_default(),
        value: value.unwrap_or_default(),
    });

    if body.get("config").is_some_and(Value::is_object) {
        let mut known_keys: Vec<&str> = CONFIG_KNOWN.to_vec();
        known_keys.extend(UNSUPPORTED);
        known_keys.extend(CONFIG_IN_FORCE.iter().map(|(k, _)| *k));
        let mut scratch = ProviderSettings::default();
        known_keys.extend(config_texts(&mut scratch).map(|(k, _)| k));
        known_keys.extend(config_switches(&mut scratch).map(|(k, _)| k));

        let mut extra = std::collections::BTreeMap::new();
        for (key, value) in config {
            if known_keys.contains(&key.as_str()) || !EXTRA_CONFIG_ALLOWLIST.contains(&key.as_str())
            {
                continue;
            }
            if let Some(text) = value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                extra.insert(key.clone(), text.to_string());
            }
        }
        settings.extra_config = extra;
    }
    Ok(settings)
}

/// `p` as Keycloak shows it, its secret masked.
pub fn representation(p: &IdentityProvider) -> Value {
    let mut config = Map::new();
    for (key, value) in &p.settings.extra_config {
        config.insert(key.clone(), json!(value));
    }
    let mut set = |key: &str, value: &str| {
        config.insert(key.into(), json!(value));
    };
    let on_off = |on: bool| if on { "true" } else { "false" };
    set("issuer", &p.issuer_url);
    set("authorizationUrl", &p.authorization_endpoint);
    set("tokenUrl", &p.token_endpoint);
    if let Some(jwks) = &p.jwks_uri {
        set("jwksUrl", jwks);
        set("useJwksUrl", "true");
    }
    if let Some(userinfo) = &p.userinfo_endpoint {
        set("userInfoUrl", userinfo);
    }
    set("clientId", &p.client_id);
    if p.encrypted_client_secret.is_some() {
        set("clientSecret", MASKED_SECRET);
    }
    set("defaultScope", &p.scopes.join(" "));
    set("jitProvisioning", on_off(p.jit_provisioning));
    set("linkByVerifiedEmail", on_off(p.link_by_verified_email));

    let mut settings = p.settings.clone();
    set("syncMode", settings.sync_mode.as_str());
    set(
        "clientAuthMethod",
        settings.client_auth(p.provider_preset).as_str(),
    );
    for (key, value) in config_texts(&mut settings) {
        if let Some(value) = value {
            set(key, value);
        }
    }
    for (key, value) in config_switches(&mut settings) {
        if *value {
            set(key, on_off(true));
        }
    }
    if !settings.token_readers.is_empty() {
        set(TOKEN_READERS, &settings.token_readers.join(SEPARATOR));
    }
    if let Some(filter) = &settings.claim_filter {
        set("filteredByClaim", on_off(true));
        set("claimFilterName", &filter.name);
        set("claimFilterValue", &filter.value);
    }
    if !settings.update_profile_on_first_login.is_off() {
        set(
            "update.profile.on.first.login",
            settings.update_profile_on_first_login.as_str(),
        );
    }

    let mut representation = json!({
        "alias": p.alias,
        "displayName": p.display_name,
        "internalId": p.id.to_string(),
        "providerId": p.provider_preset.keycloak_id(),
        "enabled": p.enabled,
        "trustEmail": p.link_by_verified_email,
        "linkOnly": !p.jit_provisioning,
        "firstBrokerLoginFlowAlias": FIRST_LOGIN_FLOW,
        "config": Value::Object(config),
    });
    if !settings.update_profile_on_first_login.is_off() {
        representation["updateProfileFirstLoginMode"] =
            json!(settings.update_profile_on_first_login.as_str());
    }
    for (key, value) in switches(&mut settings) {
        representation[key] = json!(*value);
    }
    representation
}

fn cfg_str(config: &Map<String, Value>, key: &str) -> Option<String> {
    config
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// A switch of `values`, if it is there. One that is neither on nor off is
/// refused, not taken for the default.
fn switch(values: &Map<String, Value>, key: &str) -> Result<Option<bool>, Refusal> {
    let text = match values.get(key) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Bool(on)) => return Ok(Some(*on)),
        Some(Value::String(text)) => text.trim().to_ascii_lowercase(),
        Some(other) => other.to_string(),
    };
    match text.as_str() {
        "" => Ok(None),
        "true" | "1" => Ok(Some(true)),
        "false" | "0" => Ok(Some(false)),
        _ => Err(Refusal::invalid(format!("`{key}` must be true or false"))),
    }
}

/// What `body` makes of `existing`, whose alias stays, or of a new provider;
/// and the members of `body` that have no effect here.
pub fn read(
    body: &Map<String, Value>,
    existing: Option<&IdentityProvider>,
) -> Result<(ProviderInput, Vec<String>), Refusal> {
    let config = read_config(body)?;
    let alias = existing
        .map(|p| p.alias.clone())
        .or_else(|| {
            body.get("alias")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .ok_or_else(|| Refusal::invalid("`alias` is required"))?;

    let provider_id_raw = body
        .get("providerId")
        .and_then(Value::as_str)
        .or_else(|| existing.map(|p| p.provider_preset.keycloak_id()))
        .unwrap_or("oidc");
    let preset = ProviderPreset::parse(provider_id_raw)
        .ok_or_else(|| Refusal::invalid(format!("unsupported providerId {provider_id_raw:?}")))?;
    let unread = unread(preset, body, &config)?;

    let display_name = body
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| existing.map(|p| p.display_name.clone()));

    let client_id = cfg_str(&config, "clientId")
        .or_else(|| existing.map(|p| p.client_id.clone()))
        .ok_or_else(|| Refusal::invalid("`config.clientId` is required"))?;

    let client_secret = match config.get("clientSecret").and_then(Value::as_str) {
        None => None,
        Some(MASKED_SECRET) => None, // Keep existing sealed secret unchanged.
        Some(other) => Some(other.to_string()),
    };

    let scopes = cfg_str(&config, "defaultScope")
        .map(|s| split_scopes(preset, [s.as_str()]))
        .or_else(|| existing.map(|p| p.scopes.clone()));

    let enabled = switch(body, "enabled")?
        .or_else(|| existing.map(|p| p.enabled))
        .unwrap_or(true);

    let link_only = switch(body, "linkOnly")?;
    let jit_provisioning = switch(&config, "jitProvisioning")?
        .or_else(|| link_only.map(|lo| !lo))
        .or_else(|| existing.map(|p| p.jit_provisioning))
        .unwrap_or(true);

    let trust_email = switch(body, "trustEmail")?;
    let link_by_verified_email = switch(&config, "linkByVerifiedEmail")?
        .or(trust_email)
        .or_else(|| existing.map(|p| p.link_by_verified_email))
        .unwrap_or(false);

    let discover = switch(&config, "discover")?.unwrap_or(false);
    let settings = existing.map(|p| p.settings.clone()).unwrap_or_default();
    let settings = read_settings(body, &config, settings)?;

    let input = ProviderInput {
        alias,
        display_name,
        preset,
        issuer_url: cfg_str(&config, "issuer").or_else(|| existing.map(|p| p.issuer_url.clone())),
        authorization_endpoint: cfg_str(&config, "authorizationUrl")
            .or_else(|| existing.map(|p| p.authorization_endpoint.clone())),
        token_endpoint: cfg_str(&config, "tokenUrl")
            .or_else(|| existing.map(|p| p.token_endpoint.clone())),
        jwks_uri: cfg_str(&config, "jwksUrl").or_else(|| existing.and_then(|p| p.jwks_uri.clone())),
        userinfo_endpoint: cfg_str(&config, "userInfoUrl")
            .or_else(|| existing.and_then(|p| p.userinfo_endpoint.clone())),
        client_id,
        client_secret,
        scopes,
        enabled,
        jit_provisioning,
        link_by_verified_email,
        settings,
        discover,
    };
    Ok((input, unread))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(top: Value, config: Value) -> Map<String, Value> {
        let mut body = json!({"alias": "up", "config": {"clientId": "app"}});
        for (name, value) in top.as_object().unwrap() {
            body[name] = value.clone();
        }
        for (name, value) in config.as_object().unwrap() {
            body["config"][name] = value.clone();
        }
        body.as_object().unwrap().clone()
    }

    #[test]
    fn a_restriction_is_refused_and_the_rest_is_named() {
        for (top, config) in [
            (json!({}), json!({"hostedDomains": "a.test"})),
            (json!({}), json!({"kc.org.domain": "a.test"})),
            (json!({}), json!({"filteredByClaim": "yes"})),
            (json!({}), json!({"clientAuthMethod": "private_key_jwt"})),
            (json!({"postBrokerLoginFlowAlias": "otp"}), json!({})),
            (json!({"linkOnly": "maybe"}), json!({})),
            (json!({}), json!({"syncMode": "BOGUS"})),
        ] {
            let refused = read(&body(top.clone(), config.clone()), None);
            assert!(refused.is_err(), "{top} {config}");
        }
        let top = json!({"postBrokerLoginFlowAlias": "", "types": [], "organizationId": "o"});
        let config = json!({"syncMode": "FORCE", "useJwksUrl": true, "hostedDomains": ""});
        let (input, unread) = read(&body(top, config), None).unwrap();
        assert_eq!(input.client_id, "app");
        assert_eq!(input.settings.sync_mode, SyncMode::Force);
        assert_eq!(unread, ["organizationId"]);

        let config = json!({"pkceEnabled": "true", "pkceMethod": "S256"});
        for (provider, named) in [
            ("oidc", &[][..]),
            ("facebook", &["config.pkceEnabled", "config.pkceMethod"][..]),
        ] {
            let top = json!({ "providerId": provider });
            let (_, unread) = read(&body(top, config.clone()), None).unwrap();
            assert_eq!(unread, named, "{provider}");
        }
        let top = json!({"providerId": "facebook"});
        let (_, unread) = read(&body(top, json!({"pkceEnabled": "false"})), None).unwrap();
        assert!(unread.is_empty());

        // Non-restrictive allowlisted config keys are preserved in extra_config
        // for round-tripping while still listed in unread (X-Hekatekey-Without-Effect).
        let (input, unread) = read(
            &body(
                json!({}),
                json!({
                    "guiOrder": "2",
                    "loginHint": "true",
                    "disableUserInfo": "false",
                    "useJwksUrl": "true"
                }),
            ),
            None,
        )
        .unwrap();
        assert_eq!(
            input
                .settings
                .extra_config
                .get("guiOrder")
                .map(String::as_str),
            Some("2")
        );
        assert_eq!(
            input
                .settings
                .extra_config
                .get("loginHint")
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            input
                .settings
                .extra_config
                .get("disableUserInfo")
                .map(String::as_str),
            Some("false")
        );
        assert!(!input.settings.extra_config.contains_key("useJwksUrl"));
        assert!(unread.contains(&"config.guiOrder".to_string()));
        assert!(unread.contains(&"config.loginHint".to_string()));

        // Credential-like unknown keys are refused hard and never persisted.
        for bad_key in [
            "apiKey",
            "api_key",
            "authToken",
            "accessToken",
            "credential",
            "passwd",
            "customSecret",
            "privateKey",
            "bearerHeader",
            "sessionCookie",
            "signingPem",
        ] {
            let refused = read(
                &body(json!({}), json!({ bad_key: "sensitive-value" })),
                None,
            );
            assert!(refused.is_err(), "{bad_key} must be refused");
        }
    }
}
