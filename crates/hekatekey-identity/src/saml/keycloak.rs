//! A Service Provider as Keycloak's SAML client: which attribute
//! (`SamlConfigAttributes.java`) means what here. The Admin API and the
//! realm import read a representation with the same rules, so a setting this
//! server does not apply is refused by the one and reported by the other,
//! never kept as if it worked.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::models::{
    validate_entity_id, validate_http_url, validate_x509_cert_pem, AssertionAttributes,
    SamlClientSettings, SamlProtocolMapper, SamlServiceProvider, SignedMessages,
    UpdateSamlServiceProvider,
};
use super::xmldsig::{cert_pem_to_base64_body, der_to_pem};
use super::{
    ALG_EXC_C14N, MAX_RELAY_STATE_BYTES, NAMEID_FORMAT_EMAIL, NAMEID_FORMAT_PERSISTENT,
    NAMEID_FORMAT_TRANSIENT, NAMEID_FORMAT_UNSPECIFIED,
};

pub const PROTOCOL: &str = "saml";
/// The client scope whose mapper writes the `Role` attribute.
pub const ROLE_LIST_SCOPE: &str = "role_list";

const SERVER_SIGNATURE: &str = "saml.server.signature";
const ASSERTION_SIGNATURE: &str = "saml.assertion.signature";
const CLIENT_SIGNATURE: &str = "saml.client.signature";
pub const SIGNING_CERTIFICATE: &str = "saml.signing.certificate";
const FORCE_POST: &str = "saml.force.post.binding";
const AUTHN_STATEMENT: &str = "saml.authnstatement";
const ONE_TIME_USE: &str = "saml.onetimeuse.condition";
const ASSERTION_LIFESPAN: &str = "saml.assertion.lifespan";
const NAME_ID_FORMAT: &str = "saml_name_id_format";
const FORCE_NAME_ID_FORMAT: &str = "saml_force_name_id_format";
const ACS_POST: &str = "saml_assertion_consumer_url_post";
const SLO_POST: &str = "saml_single_logout_service_url_post";
const SLO_REDIRECT: &str = "saml_single_logout_service_url_redirect";
const SLO_SOAP: &str = "saml_single_logout_service_url_soap";
const URL_NAME: &str = "saml_idp_initiated_sso_url_name";
const RELAY_STATE: &str = "saml_idp_initiated_sso_relay_state";
/// Keycloak derives it from the client id; it only serves artifact binding.
const ARTIFACT_IDENTIFIER: &str = "saml.artifact.binding.identifier";

/// Settings with one possible value here.
const FIXED: &[(&str, &str)] = &[
    ("saml.signature.algorithm", "RSA_SHA256"),
    ("saml_signature_canonicalization_method", ALG_EXC_C14N),
    (
        "saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer",
        "NONE",
    ),
];

const NAME_ID_FORMATS: &[(&str, &str)] = &[
    ("username", NAMEID_FORMAT_UNSPECIFIED),
    ("email", NAMEID_FORMAT_EMAIL),
    ("transient", NAMEID_FORMAT_TRANSIENT),
    ("persistent", NAMEID_FORMAT_PERSISTENT),
];

/// Longest an assertion may be usable, in seconds.
const MAX_ASSERTION_LIFESPAN: u32 = 24 * 60 * 60;

/// What a representation asks for.
#[derive(Clone, Debug)]
pub struct Wanted {
    pub client: UpdateSamlServiceProvider,
    /// What it asks for and this server does not do. [`Self::client`] is
    /// without it.
    pub unsupported: Vec<String>,
}

/// Whether a representation is of a SAML client.
pub fn is_saml(representation: &Map<String, Value>) -> bool {
    representation.get("protocol").and_then(Value::as_str) == Some(PROTOCOL)
}

/// A client nobody has configured, with Keycloak's defaults.
fn blank(entity_id: String) -> UpdateSamlServiceProvider {
    UpdateSamlServiceProvider {
        entity_id,
        acs_url: String::new(),
        slo_url: None,
        sp_x509_cert_pem: None,
        sign_response: true,
        sign_assertion: false,
        name_id_format: NAMEID_FORMAT_UNSPECIFIED.to_string(),
        enabled: true,
        settings: SamlClientSettings {
            signed_messages: SignedMessages::Always,
            attributes: AssertionAttributes::Roles,
            acs_is_fallback: true,
            slo_is_fallback: true,
            ..SamlClientSettings::default()
        },
    }
}

fn fields_of(sp: &SamlServiceProvider) -> UpdateSamlServiceProvider {
    UpdateSamlServiceProvider {
        entity_id: sp.entity_id.clone(),
        acs_url: sp.acs_url.clone(),
        slo_url: sp.slo_url.clone(),
        sp_x509_cert_pem: sp.sp_x509_cert_pem.clone(),
        sign_response: sp.sign_response,
        sign_assertion: sp.sign_assertion,
        name_id_format: sp.name_id_format.clone(),
        enabled: sp.enabled,
        settings: sp.settings.clone(),
    }
}

/// `raw` as the bare base64 or PEM certificate Keycloak takes, in PEM.
pub fn certificate(raw: &str) -> Result<String, String> {
    use base64::Engine as _;
    let raw = raw.trim();
    let pem = if raw.starts_with("-----BEGIN") {
        raw.to_string()
    } else {
        let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(compact)
            .map_err(|_| "the certificate is not base64 or PEM".to_string())?;
        der_to_pem(&der)
    };
    validate_x509_cert_pem(&pem).map_err(|e| e.to_string())
}

/// Validate `rootUrl` as an `http` or `https` base URL. It is not an endpoint
/// itself; every relative URI resolved against it is validated by [`absolute`].
fn validate_root_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed =
        url::Url::parse(trimmed).map_err(|_| "rootUrl must be a valid absolute URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host().is_none() {
        return Err("rootUrl must be an http or https URL with a host".into());
    }
    let has_at_in_authority = trimmed
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
        .is_some_and(|authority| authority.contains('@'));
    if !parsed.username().is_empty() || parsed.password().is_some() || has_at_in_authority {
        return Err("rootUrl must not contain userinfo".into());
    }
    if parsed.fragment().is_some() {
        return Err("rootUrl must not contain a fragment".into());
    }
    Ok(trimmed.to_string())
}

/// A URL that may be relative to the client's `rootUrl`.
fn absolute(field: &str, root: Option<&str>, raw: &str) -> Result<String, String> {
    let url = match (raw.starts_with('/'), root) {
        (true, Some(root)) => format!("{}{raw}", root.trim_end_matches('/')),
        (true, None) => {
            return Err(format!(
                "{field}: {raw:?} is relative and rootUrl is not set"
            ))
        }
        (false, _) => raw.to_string(),
    };
    validate_http_url(field, &url).map_err(|e| e.to_string())
}

/// The text of a representation member: absent, removed (`null` or empty) or
/// given.
fn text(body: &Map<String, Value>, name: &str) -> Option<Option<String>> {
    body.get(name).map(|value| {
        value
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

/// Whether an attribute's value is `true`, as a string or not.
fn is_on(value: &Value) -> bool {
    value.as_bool().unwrap_or(false) || value.as_str().is_some_and(|s| s.trim() == "true")
}

/// The client a representation asks for, over `current` on an update, which
/// changes only what is given. `Err`: it is invalid.
pub fn apply(
    body: &Map<String, Value>,
    current: Option<&SamlServiceProvider>,
) -> Result<Wanted, String> {
    let entity_id = match text(body, "clientId").flatten() {
        Some(id) => validate_entity_id(&id).map_err(|e| e.to_string())?,
        None => current
            .map(|sp| sp.entity_id.clone())
            .ok_or("clientId is required")?,
    };
    let mut unsupported = Vec::new();
    let signatures = body
        .get("attributes")
        .and_then(|attributes| attributes.get(CLIENT_SIGNATURE))
        .map(is_on);
    let mut client = match current {
        Some(sp) => UpdateSamlServiceProvider {
            entity_id,
            ..fields_of(sp)
        },
        None => blank(entity_id),
    };
    apply_members(body, &mut client, &mut unsupported)?;
    apply_attributes(body, &mut client, &mut unsupported)?;
    apply_mappings(body, &mut client, &mut unsupported)?;
    settle_urls(&mut client)?;
    // A value that changes nothing is a representation sent back: what the
    // client was set to stays.
    if let Some(on) = signatures {
        let settings = &mut client.settings;
        let certificate = client.sp_x509_cert_pem.is_some();
        if settings.signed_messages.required(certificate) != on {
            settings.signed_messages = if on {
                SignedMessages::Always
            } else {
                SignedMessages::Never
            };
        }
    }
    if !client.sign_response && !client.sign_assertion {
        unsupported.push(format!(
            "{SERVER_SIGNATURE} and {ASSERTION_SIGNATURE} are both false: a response is always \
             signed"
        ));
        client.sign_assertion = true;
    }
    Ok(Wanted {
        client,
        unsupported,
    })
}

fn apply_members(
    body: &Map<String, Value>,
    client: &mut UpdateSamlServiceProvider,
    unsupported: &mut Vec<String>,
) -> Result<(), String> {
    let flag = |name: &str| body.get(name).and_then(Value::as_bool);
    let settings = &mut client.settings;
    for (name, field) in [
        ("name", &mut settings.name),
        ("description", &mut settings.description),
        ("rootUrl", &mut settings.root_url),
        ("baseUrl", &mut settings.base_url),
        ("adminUrl", &mut settings.admin_url),
    ] {
        if let Some(value) = text(body, name) {
            *field = value;
        }
    }
    if let Some(root) = &settings.root_url {
        validate_root_url(root)?;
    }
    if let Some(uris) = body.get("redirectUris") {
        settings.redirect_uris = uris
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|uri| !uri.is_empty())
            .map(str::to_string)
            .collect();
    }
    for uri in &settings.redirect_uris {
        if uri.contains('*') {
            return Err(format!(
                "redirectUris: {uri:?} is a wildcard: register each assertion consumer URL"
            ));
        }
        absolute("redirectUris", settings.root_url.as_deref(), uri)?;
    }
    if let Some(enabled) = flag("enabled") {
        client.enabled = enabled;
    }
    if let Some(front) = flag("frontchannelLogout") {
        settings.frontchannel_logout = front;
    }
    for (name, unless, why) in [
        (
            "consentRequired",
            false,
            "an administrator registered the client, so nobody is asked",
        ),
        (
            "alwaysDisplayInConsole",
            false,
            "there is no application list",
        ),
        ("bearerOnly", false, "a SAML client signs users in"),
        ("standardFlowEnabled", true, "disable the client instead"),
        ("fullScopeAllowed", true, "every role the user has is sent"),
        ("serviceAccountsEnabled", false, "SAML has none"),
        (
            "authorizationServicesEnabled",
            false,
            "they decide for OpenID Connect clients",
        ),
    ] {
        if flag(name).is_some_and(|value| value != unless) {
            unsupported.push(format!("{name} is not {unless}: {why}"));
        }
    }
    if body
        .get("authenticationFlowBindingOverrides")
        .and_then(Value::as_object)
        .is_some_and(|flows| {
            flows
                .values()
                .any(|v| v.as_str().is_some_and(|v| !v.is_empty()))
        })
    {
        unsupported.push("authenticationFlowBindingOverrides: there is one sign-in flow".into());
    }
    Ok(())
}

fn apply_attributes(
    body: &Map<String, Value>,
    client: &mut UpdateSamlServiceProvider,
    unsupported: &mut Vec<String>,
) -> Result<(), String> {
    for (name, value) in body
        .get("attributes")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        // Strings, with an empty one standing for none.
        let value = match value {
            Value::Null => None,
            Value::String(s) => Some(s.trim().to_string()),
            other => Some(other.to_string()),
        }
        .filter(|s| !s.is_empty());
        let on = value.as_deref() == Some("true");
        let settings = &mut client.settings;
        let url = |raw: &Option<String>| -> Result<Option<String>, String> {
            raw.as_deref()
                .map(|raw| validate_http_url(name, raw).map_err(|e| e.to_string()))
                .transpose()
        };
        match name.as_str() {
            SERVER_SIGNATURE => client.sign_response = on,
            ASSERTION_SIGNATURE => client.sign_assertion = on,
            // Settled once the certificate is known.
            CLIENT_SIGNATURE => {}
            SIGNING_CERTIFICATE => {
                client.sp_x509_cert_pem = value
                    .as_deref()
                    .map(|raw| certificate(raw).map_err(|e| format!("{name}: {e}")))
                    .transpose()?
            }
            FORCE_POST => settings.force_post_binding = on,
            AUTHN_STATEMENT => settings.authn_statement = on,
            ONE_TIME_USE => settings.one_time_use = on,
            ASSERTION_LIFESPAN => {
                settings.assertion_lifespan = value
                    .map(|raw| {
                        raw.parse::<u32>()
                            .ok()
                            .filter(|s| (1..=MAX_ASSERTION_LIFESPAN).contains(s))
                            .ok_or(format!(
                                "{name}: between 1 and {MAX_ASSERTION_LIFESPAN} seconds"
                            ))
                    })
                    .transpose()?
            }
            NAME_ID_FORMAT => {
                let wanted = value.as_deref().unwrap_or("username");
                client.name_id_format = NAME_ID_FORMATS
                    .iter()
                    .find(|(keycloak, _)| *keycloak == wanted)
                    .map(|(_, urn)| urn.to_string())
                    .ok_or(format!("{name}: unknown format {wanted:?}"))?;
            }
            FORCE_NAME_ID_FORMAT => settings.force_name_id_format = on,
            ACS_POST => {
                settings.acs_is_fallback = value.is_none();
                client.acs_url = url(&value)?.unwrap_or_default();
            }
            SLO_POST => {
                settings.slo_is_fallback = value.is_none();
                client.slo_url = url(&value)?;
            }
            SLO_REDIRECT => settings.slo_redirect_url = url(&value)?,
            SLO_SOAP => settings.slo_soap_url = url(&value)?,
            URL_NAME => {
                if value.as_deref().is_some_and(|name| !valid_url_name(name)) {
                    return Err(format!(
                        "{name}: 1 to 255 letters, digits and - . _ ~ (a path segment)"
                    ));
                }
                settings.idp_initiated_url_name = value;
            }
            RELAY_STATE => {
                if value
                    .as_deref()
                    .is_some_and(|state| state.len() > MAX_RELAY_STATE_BYTES)
                {
                    return Err(format!("{name}: at most {MAX_RELAY_STATE_BYTES} bytes"));
                }
                settings.idp_initiated_relay_state = value;
            }
            ARTIFACT_IDENTIFIER => {}
            // Off, or empty, is what this server does with what it lacks.
            other => match value.as_deref() {
                None | Some("false") => {}
                Some(value) => match FIXED.iter().find(|(name, _)| *name == other) {
                    Some((_, only)) if *only == value => {}
                    Some((_, only)) => {
                        unsupported.push(format!("{other} is not {value:?} but {only:?}"))
                    }
                    None => unsupported.push(format!("{other} has no effect")),
                },
            },
        }
    }
    Ok(())
}

/// Keycloak SAML protocol mapper provider ids supported on SAML clients.
pub const SUPPORTED_SAML_MAPPERS: &[&str] = &[
    "saml-user-property-mapper",
    "saml-user-attribute-mapper",
    "saml-user-session-note-mapper",
    "saml-group-membership-mapper",
    "saml-hardcode-attribute-mapper",
    "saml-hardcoded-attribute-mapper",
    "saml-role-list-mapper",
    "saml-role-name-mapper",
    "saml-hardcode-role-mapper",
    "saml-hardcoded-role-mapper",
];

/// Maximum number of SAML protocol mappers allowed on one client.
pub const MAX_SAML_MAPPERS: usize = 64;
const MAX_MAPPER_NAME_LEN: usize = 255;
const MAX_MAPPER_CONFIG_ENTRIES: usize = 64;
const MAX_MAPPER_CONFIG_KEY_LEN: usize = 255;
const MAX_MAPPER_CONFIG_VAL_LEN: usize = 4096;

/// Parse and validate a SAML protocol mapper `config` object, enforcing entry
/// count and key/value length bounds symmetrically across inline client writes
/// and `/protocol-mappers/*` CRUD endpoints.
fn parse_mapper_config(
    name: &str,
    raw: Option<&Value>,
) -> Result<BTreeMap<String, String>, String> {
    let mut config = BTreeMap::new();
    let Some(cfg) = raw.and_then(Value::as_object) else {
        return Ok(config);
    };
    if cfg.len() > MAX_MAPPER_CONFIG_ENTRIES {
        return Err(format!(
            "protocol mapper {name:?}: at most {MAX_MAPPER_CONFIG_ENTRIES} config entries"
        ));
    }
    for (k, v) in cfg {
        if k.is_empty() || k.len() > MAX_MAPPER_CONFIG_KEY_LEN {
            return Err(format!(
                "protocol mapper {name:?}: invalid config key length"
            ));
        }
        let text = match v {
            Value::Null => continue,
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        if text.len() > MAX_MAPPER_CONFIG_VAL_LEN {
            return Err(format!(
                "protocol mapper {name:?}: config value exceeds maximum length"
            ));
        }
        config.insert(k.clone(), text);
    }
    Ok(config)
}

/// Parse and validate a single Keycloak SAML `ProtocolMapperRepresentation`.
pub fn parse_mapper(
    mapper: &Value,
    existing_id: Option<Uuid>,
) -> Result<SamlProtocolMapper, String> {
    let Some(obj) = mapper.as_object() else {
        return Err("protocolMappers: each mapper must be an object".to_string());
    };
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if name.is_empty() || name.len() > MAX_MAPPER_NAME_LEN {
        return Err("protocolMappers: mapper name is required".to_string());
    }
    let protocol = obj.get("protocol").and_then(Value::as_str);
    if protocol.is_some_and(|p| p != PROTOCOL) {
        return Err(format!(
            "protocol mapper {name:?}: protocol must be {PROTOCOL:?}"
        ));
    }
    let Some(kind) = obj
        .get("protocolMapper")
        .and_then(Value::as_str)
        .filter(|k| SUPPORTED_SAML_MAPPERS.contains(k))
    else {
        return Err(format!("protocol mapper {name:?} is not supported"));
    };
    let config = parse_mapper_config(name, obj.get("config"))?;
    let id = existing_id
        .or_else(|| {
            obj.get("id")
                .and_then(Value::as_str)
                .and_then(|raw| Uuid::parse_str(raw).ok())
        })
        .unwrap_or_else(Uuid::now_v7);
    Ok(SamlProtocolMapper {
        id,
        name: name.to_string(),
        protocol_mapper: kind.to_string(),
        config,
    })
}

/// Convert a [`SamlProtocolMapper`] into the shared [`crate::protocol_mapper::ProtocolMapper`]
/// representation used by client-scope storage across all backends.
pub fn to_protocol_mapper(m: SamlProtocolMapper) -> crate::protocol_mapper::ProtocolMapper {
    crate::protocol_mapper::ProtocolMapper {
        id: m.id,
        name: m.name,
        protocol: PROTOCOL.to_string(),
        protocol_mapper: m.protocol_mapper,
        config: m.config,
    }
}

/// Convert a stored [`crate::protocol_mapper::ProtocolMapper`] back into a
/// [`SamlProtocolMapper`] when its protocol is `"saml"` and its provider type
/// is supported.
pub fn from_protocol_mapper(
    m: &crate::protocol_mapper::ProtocolMapper,
) -> Option<SamlProtocolMapper> {
    if m.protocol != PROTOCOL || !SUPPORTED_SAML_MAPPERS.contains(&m.protocol_mapper.as_str()) {
        return None;
    }
    Some(SamlProtocolMapper {
        id: m.id,
        name: m.name.clone(),
        protocol_mapper: m.protocol_mapper.clone(),
        config: m.config.clone(),
    })
}

/// Parse and validate a list of SAML `ProtocolMapperRepresentation` objects,
/// enforcing [`MAX_SAML_MAPPERS`] and unique names/ids.
pub fn parse_mappers(body: &Value) -> Result<Vec<SamlProtocolMapper>, String> {
    let Some(items) = body.as_array() else {
        return Err("protocolMappers must be a list".to_string());
    };
    if items.len() > MAX_SAML_MAPPERS {
        return Err(format!(
            "protocolMappers: at most {MAX_SAML_MAPPERS} mappers"
        ));
    }
    let mut parsed = Vec::with_capacity(items.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    for item in items {
        let mapper = parse_mapper(item, None)?;
        if !seen_names.insert(mapper.name.clone()) {
            return Err(format!(
                "protocolMappers: duplicate mapper name {:?}",
                mapper.name
            ));
        }
        if !seen_ids.insert(mapper.id) {
            return Err(format!(
                "protocolMappers: duplicate mapper id {}",
                mapper.id
            ));
        }
        parsed.push(mapper);
    }
    Ok(parsed)
}

/// Serialize one SAML protocol mapper in Keycloak's `ProtocolMapperRepresentation` shape.
pub fn mapper_representation(m: &SamlProtocolMapper) -> Value {
    json!({
        "id": m.id,
        "name": m.name,
        "protocol": PROTOCOL,
        "protocolMapper": m.protocol_mapper,
        "consentRequired": false,
        "config": m.config,
    })
}

/// What the assertion says besides the `NameID`: Keycloak's default mapper,
/// configured SAML protocol mappers, or nothing.
fn apply_mappings(
    body: &Map<String, Value>,
    client: &mut UpdateSamlServiceProvider,
    unsupported: &mut Vec<String>,
) -> Result<(), String> {
    if let Some(scopes) = body.get("defaultClientScopes").and_then(Value::as_array) {
        let scopes: Vec<&str> = scopes
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if client.settings.attributes != AssertionAttributes::Profile {
            client.settings.attributes = if scopes.contains(&ROLE_LIST_SCOPE) {
                AssertionAttributes::Roles
            } else {
                AssertionAttributes::None
            };
        }
        let mut custom_defaults = Vec::new();
        for scope in scopes {
            if scope == ROLE_LIST_SCOPE {
                continue;
            }
            if scope.len() > 255 || scope.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
                return Err(format!("defaultClientScopes: invalid scope name {scope:?}"));
            }
            if !custom_defaults.iter().any(|existing| existing == scope) {
                custom_defaults.push(scope.to_string());
            }
        }
        client.settings.default_client_scopes = custom_defaults;
    }
    if let Some(scopes) = body.get("optionalClientScopes").and_then(Value::as_array) {
        let mut custom_optionals = Vec::new();
        for scope in scopes
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if scope.len() > 255 || scope.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
                return Err(format!(
                    "optionalClientScopes: invalid scope name {scope:?}"
                ));
            }
            if !custom_optionals.iter().any(|existing| existing == scope) {
                custom_optionals.push(scope.to_string());
            }
        }
        client.settings.optional_client_scopes = custom_optionals;
    }
    let Some(mappers) = body.get("protocolMappers") else {
        return Ok(());
    };
    if mappers.is_null() {
        return Ok(());
    }
    let Some(items) = mappers.as_array() else {
        return Err("protocolMappers must be a list".to_string());
    };
    if items.len() > MAX_SAML_MAPPERS {
        return Err(format!(
            "protocolMappers: at most {MAX_SAML_MAPPERS} mappers per client"
        ));
    }
    let mut parsed = Vec::with_capacity(items.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    for mapper in items {
        let Some(obj) = mapper.as_object() else {
            return Err("protocolMappers: each mapper must be an object".to_string());
        };
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if name.is_empty() || name.len() > MAX_MAPPER_NAME_LEN {
            return Err("protocolMappers: mapper name is required".to_string());
        }
        let protocol = obj.get("protocol").and_then(Value::as_str);
        if protocol.is_some_and(|p| p != PROTOCOL) {
            unsupported.push(format!(
                "protocol mapper {name:?}: protocol must be {PROTOCOL:?}"
            ));
            continue;
        }
        let Some(kind) = obj
            .get("protocolMapper")
            .and_then(Value::as_str)
            .filter(|k| SUPPORTED_SAML_MAPPERS.contains(k))
        else {
            unsupported.push(format!("protocol mapper {name:?} is not applied"));
            continue;
        };
        if !seen_names.insert(name.to_string()) {
            return Err(format!("protocolMappers: duplicate mapper name {name:?}"));
        }
        let config = parse_mapper_config(name, obj.get("config"))?;
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .and_then(|raw| Uuid::parse_str(raw).ok())
            .or_else(|| {
                client
                    .settings
                    .protocol_mappers
                    .iter()
                    .find(|m| m.name == name)
                    .map(|m| m.id)
            })
            .unwrap_or_else(Uuid::now_v7);
        if !seen_ids.insert(id) {
            return Err(format!("protocolMappers: duplicate mapper id {id}"));
        }
        parsed.push(SamlProtocolMapper {
            id,
            name: name.to_string(),
            protocol_mapper: kind.to_string(),
            config,
        });
    }
    client.settings.protocol_mappers = parsed;
    Ok(())
}

/// Keycloak's fallbacks: `adminUrl` for both services, and the first
/// redirect URI for assertions.
fn settle_urls(client: &mut UpdateSamlServiceProvider) -> Result<(), String> {
    let settings = &client.settings;
    let root = settings.root_url.as_deref();
    let admin = settings
        .admin_url
        .as_deref()
        .map(|url| absolute("adminUrl", root, url))
        .transpose()?;
    let first = settings
        .redirect_uris
        .first()
        .map(|uri| absolute("redirectUris", root, uri))
        .transpose()?;
    if settings.acs_is_fallback {
        client.acs_url = admin.clone().or(first).ok_or(format!(
            "no assertion consumer URL: set {ACS_POST}, adminUrl or an exact redirect URI"
        ))?;
    }
    if settings.slo_is_fallback {
        client.slo_url = admin;
    }
    Ok(())
}

fn valid_url_name(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        && ![".", ".."].contains(&name)
}

/// The client as Keycloak shows it, without its `id`.
pub fn representation(sp: &SamlServiceProvider) -> Map<String, Value> {
    let settings = &sp.settings;
    let mut attributes = Map::new();
    let mut set = |name: &str, value: Option<String>| {
        if let Some(value) = value {
            attributes.insert(name.to_string(), Value::String(value));
        }
    };
    for (name, on) in [
        (SERVER_SIGNATURE, sp.sign_response),
        (ASSERTION_SIGNATURE, sp.sign_assertion),
        (CLIENT_SIGNATURE, sp.requires_signature()),
        (FORCE_POST, settings.force_post_binding),
        (AUTHN_STATEMENT, settings.authn_statement),
        (ONE_TIME_USE, settings.one_time_use),
        (FORCE_NAME_ID_FORMAT, settings.force_name_id_format),
    ] {
        set(name, Some(on.to_string()));
    }
    for (name, only) in FIXED {
        set(name, Some(only.to_string()));
    }
    set(
        SIGNING_CERTIFICATE,
        sp.sp_x509_cert_pem
            .as_deref()
            .and_then(|pem| cert_pem_to_base64_body(pem).ok()),
    );
    set(
        ASSERTION_LIFESPAN,
        settings.assertion_lifespan.map(|s| s.to_string()),
    );
    set(
        NAME_ID_FORMAT,
        NAME_ID_FORMATS
            .iter()
            .find(|(_, urn)| *urn == sp.name_id_format)
            .map(|(keycloak, _)| keycloak.to_string()),
    );
    set(
        ACS_POST,
        (!settings.acs_is_fallback).then(|| sp.acs_url.clone()),
    );
    set(
        SLO_POST,
        sp.slo_url.clone().filter(|_| !settings.slo_is_fallback),
    );
    set(SLO_REDIRECT, settings.slo_redirect_url.clone());
    set(SLO_SOAP, settings.slo_soap_url.clone());
    set(URL_NAME, settings.idp_initiated_url_name.clone());
    set(RELAY_STATE, settings.idp_initiated_relay_state.clone());

    let mut scopes: Vec<String> = match settings.attributes {
        AssertionAttributes::Roles => vec![ROLE_LIST_SCOPE.to_string()],
        AssertionAttributes::Profile | AssertionAttributes::None => Vec::new(),
    };
    for scope in &settings.default_client_scopes {
        if !scopes.contains(scope) {
            scopes.push(scope.clone());
        }
    }
    let mut value = json!({
        "clientId": sp.entity_id,
        "enabled": sp.enabled,
        "protocol": PROTOCOL,
        "publicClient": false,
        "bearerOnly": false,
        "redirectUris": settings.redirect_uris,
        "webOrigins": [],
        "standardFlowEnabled": true,
        "implicitFlowEnabled": false,
        "directAccessGrantsEnabled": false,
        "serviceAccountsEnabled": false,
        "consentRequired": false,
        "frontchannelLogout": settings.frontchannel_logout,
        "fullScopeAllowed": true,
        "alwaysDisplayInConsole": false,
        "surrogateAuthRequired": false,
        "nodeReRegistrationTimeout": -1,
        "notBefore": 0,
        "attributes": attributes,
        "defaultClientScopes": scopes,
        "optionalClientScopes": settings.optional_client_scopes,
        "access": { "view": true, "configure": true, "manage": true }
    });
    for (name, text) in [
        ("name", &settings.name),
        ("description", &settings.description),
        ("rootUrl", &settings.root_url),
        ("baseUrl", &settings.base_url),
        ("adminUrl", &settings.admin_url),
    ] {
        if let Some(text) = text {
            value[name] = Value::String(text.clone());
        }
    }
    if !settings.protocol_mappers.is_empty() {
        value["protocolMappers"] = Value::Array(
            settings
                .protocol_mappers
                .iter()
                .map(mapper_representation)
                .collect(),
        );
    }
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saml::keys::generate_saml_signing_key;
    use chrono::Utc;
    use uuid::Uuid;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn create(value: Value) -> Result<Wanted, String> {
        apply(&object(value), None)
    }

    fn stored(client: UpdateSamlServiceProvider) -> SamlServiceProvider {
        SamlServiceProvider {
            id: Uuid::nil(),
            org_id: Uuid::nil(),
            entity_id: client.entity_id,
            acs_url: client.acs_url,
            slo_url: client.slo_url,
            sp_x509_cert_pem: client.sp_x509_cert_pem,
            sign_response: client.sign_response,
            sign_assertion: client.sign_assertion,
            name_id_format: client.name_id_format,
            enabled: client.enabled,
            settings: client.settings,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn a_minimal_client_has_keycloaks_defaults() {
        let wanted = create(json!({
            "clientId": "https://sp.test/metadata",
            "protocol": "saml",
            "adminUrl": "https://sp.test/saml",
        }))
        .unwrap();
        assert!(wanted.unsupported.is_empty());
        let sp = stored(wanted.client);
        assert_eq!(sp.acs_url, "https://sp.test/saml");
        assert_eq!(sp.slo_url.as_deref(), Some("https://sp.test/saml"));
        assert!(sp.sign_response && !sp.sign_assertion);
        assert_eq!(sp.name_id_format, NAMEID_FORMAT_UNSPECIFIED);
        // Signatures are required even before there is a certificate.
        assert!(sp.requires_signature() && sp.sp_x509_cert_pem.is_none());
        let shown = representation(&sp);
        assert_eq!(shown["attributes"][CLIENT_SIGNATURE], "true");
        assert_eq!(shown["attributes"][NAME_ID_FORMAT], "username");
        assert_eq!(shown["attributes"].get(ACS_POST), None);
    }

    #[test]
    fn sending_a_client_back_keeps_what_must_be_signed() {
        let key = generate_saml_signing_key(Utc::now()).unwrap();
        let mut native = stored(blank("sp".into()));
        native.settings = SamlClientSettings::default();
        native.acs_url = "https://sp.test/acs".into();
        let shown = representation(&native);
        assert_eq!(shown["attributes"][CLIENT_SIGNATURE], "false");
        let mut back = stored(apply(&shown, Some(&native)).unwrap().client);
        assert!(!back.requires_signature());
        back.sp_x509_cert_pem = Some(key.certificate_pem.clone());
        assert!(back.requires_signature(), "a certificate still asks for it");

        // Said, it is what was said, whatever else changes with it.
        let set = |body: Value| stored(apply(&object(body), Some(&back)).unwrap().client);
        let off = set(json!({ "attributes": { CLIENT_SIGNATURE: "false" } }));
        assert!(!off.requires_signature());
        let bare = json!({ "attributes": { CLIENT_SIGNATURE: "true", SIGNING_CERTIFICATE: "" } });
        assert!(set(bare).requires_signature());
    }

    #[test]
    fn what_is_shown_can_be_sent_back() {
        let key = generate_saml_signing_key(Utc::now()).unwrap();
        let wanted = create(json!({
            "clientId": "sp", "protocol": "saml", "name": "SP", "description": "d",
            "rootUrl": "https://sp.test", "baseUrl": "/home",
            "redirectUris": ["/acs", "https://sp.test/acs2"],
            "frontchannelLogout": false,
            "attributes": {
                "saml.server.signature": "false", "saml.assertion.signature": "true",
                "saml.client.signature": "true",
                "saml.signing.certificate": cert_pem_to_base64_body(&key.certificate_pem).unwrap(),
                "saml.force.post.binding": "false", "saml.authnstatement": "false",
                "saml.onetimeuse.condition": "true", "saml.assertion.lifespan": "120",
                "saml_name_id_format": "persistent", "saml_force_name_id_format": "true",
                "saml_assertion_consumer_url_post": "https://sp.test/acs",
                "saml_single_logout_service_url_post": "https://sp.test/slo",
                "saml_single_logout_service_url_redirect": "https://sp.test/slo-r",
                "saml_single_logout_service_url_soap": "https://sp.test/slo-s",
                "saml_idp_initiated_sso_url_name": "sp",
                "saml_idp_initiated_sso_relay_state": "home",
                "saml.encrypt": "false", "saml.artifact.binding": "false",
                "saml.signature.algorithm": "RSA_SHA256",
            }
        }))
        .unwrap();
        assert_eq!(wanted.unsupported, Vec::<String>::new());
        let sp = stored(wanted.client);
        assert!(sp.accepts_acs("https://sp.test/acs") && sp.accepts_acs("https://sp.test/acs2"));
        assert!(!sp.accepts_acs("https://sp.test/acs3") && !sp.accepts_acs("/acs"));

        let again = apply(&representation(&sp), Some(&sp)).unwrap();
        assert!(again.unsupported.is_empty(), "{:?}", again.unsupported);
        assert_eq!(again.client, fields_of(&sp));
        // An update changes only what it gives.
        let renamed = apply(&object(json!({"name": "Other"})), Some(&sp)).unwrap();
        assert_eq!(renamed.client.settings.name.as_deref(), Some("Other"));
        assert_eq!(renamed.client.acs_url, sp.acs_url);
        // Without the attribute, the fallback applies again.
        let cleared = object(json!({
            "adminUrl": "https://sp.test/all",
            "attributes": {"saml_assertion_consumer_url_post": ""}
        }));
        let cleared = apply(&cleared, Some(&sp)).unwrap().client;
        assert_eq!(cleared.acs_url, "https://sp.test/all");
        assert_eq!(cleared.slo_url.as_deref(), Some("https://sp.test/slo"));
    }

    #[test]
    fn what_has_no_effect_is_named() {
        for (name, value) in [
            ("saml.encrypt", "true"),
            ("saml.artifact.binding", "true"),
            ("saml.allow.ecp.flow", "true"),
            ("saml.signature.algorithm", "RSA_SHA1"),
            (
                "saml_signature_canonicalization_method",
                "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
            ),
            ("saml_assertion_consumer_url_redirect", "https://sp.test/r"),
            ("saml.signing.private.key", "MII"),
            ("something.else", "x"),
        ] {
            let wanted = create(json!({
                "clientId": "sp", "adminUrl": "https://sp.test/", "attributes": {name: value}
            }))
            .unwrap();
            assert_eq!(wanted.unsupported.len(), 1, "{name}");
            assert!(wanted.unsupported[0].contains(name), "{name}");
        }
        let unsigned = create(json!({
            "clientId": "sp", "adminUrl": "https://sp.test/",
            "attributes": {"saml.server.signature": "false"}
        }))
        .unwrap();
        assert_eq!(unsigned.unsupported.len(), 1);
        assert!(unsigned.client.sign_assertion);
    }

    #[test]
    fn an_invalid_client_is_an_error() {
        for body in [
            json!({"adminUrl": "https://sp.test/"}),
            json!({"clientId": "sp"}),
            json!({"clientId": "sp", "redirectUris": ["https://sp.test/*"]}),
            json!({"clientId": "sp", "redirectUris": ["/acs"]}),
            json!({"clientId": "sp", "adminUrl": "javascript:alert(1)"}),
            json!({"clientId": "sp", "adminUrl": "https://sp.test/",
                   "attributes": {"saml_name_id_format": "other"}}),
            json!({"clientId": "sp", "adminUrl": "https://sp.test/",
                   "attributes": {"saml_idp_initiated_sso_url_name": "a/b"}}),
            json!({"clientId": "sp", "adminUrl": "https://sp.test/",
                   "attributes": {"saml.signing.certificate": "MII"}}),
            json!({"clientId": "sp", "adminUrl": "https://sp.test/",
                   "attributes": {"saml.assertion.lifespan": "0"}}),
        ] {
            assert!(create(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn http_root_url_is_allowed_when_endpoints_are_https() {
        let wanted = create(json!({
            "clientId": "sp",
            "protocol": "saml",
            "rootUrl": "http://legacy.sp.test",
            "attributes": {
                "saml_assertion_consumer_url_post": "https://sp.test/acs",
            },
        }))
        .expect("http rootUrl with https ACS should be accepted");
        assert_eq!(wanted.client.acs_url, "https://sp.test/acs");
        assert_eq!(
            wanted.client.settings.root_url.as_deref(),
            Some("http://legacy.sp.test")
        );

        // Relative endpoints resolved against a non-loopback http rootUrl are still rejected.
        let err = create(json!({
            "clientId": "sp",
            "protocol": "saml",
            "rootUrl": "http://legacy.sp.test",
            "redirectUris": ["/acs"],
        }))
        .unwrap_err();
        assert!(err.contains("redirectUris"), "unexpected error: {err}");
    }
}
