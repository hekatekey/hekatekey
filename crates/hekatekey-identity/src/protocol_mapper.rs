//! Keycloak's OpenID Connect protocol mappers: what a client's tokens say
//! about the user beyond the protocol's own claims.
//!
//! A mapper is a type ([`ProtocolMapper::protocol_mapper`]) and a flat
//! configuration. It hangs on a client scope or on a client; a token gets
//! the mappers of the client and of the scopes that apply to it.
//! [`validate`] says whether a mapper can be stored, [`evaluate`] turns
//! mappers, a user and a sign-in into claims and audiences. Everything here
//! is a pure function of its arguments.
//!
//! The behaviour is that of
//! `KC:services/src/main/java/org/keycloak/protocol/oidc/mappers`, with one
//! limit: a mapper never writes a claim this server itself relies on
//! ([`is_reserved_claim`]). [`validate`] refuses such a mapper and
//! [`evaluate`] skips one that got stored some other way.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::keycloak_storage::RoleClaims;
use crate::oidc::UserProfile;

pub const OPENID_CONNECT: &str = "openid-connect";

const CLAIM_NAME: &str = "claim.name";
const JSON_TYPE: &str = "jsonType.label";
const MULTIVALUED: &str = "multivalued";
const AGGREGATE: &str = "aggregate.attrs";
const IN_ACCESS: &str = "access.token.claim";
const IN_LIGHTWEIGHT: &str = "lightweight.claim";
const IN_ID: &str = "id.token.claim";
const IN_USERINFO: &str = "userinfo.token.claim";
const IN_INTROSPECTION: &str = "introspection.token.claim";
const IN_TOKEN_RESPONSE: &str = "access.tokenResponse.claim";
const USER_ATTRIBUTE: &str = "user.attribute";
const SESSION_NOTE: &str = "user.session.note";
const CLAIM_VALUE: &str = "claim.value";
const FULL_PATH: &str = "full.path";
const ROLE: &str = "role";
const NEW_ROLE_NAME: &str = "new.role.name";
const CLIENT_AUDIENCE: &str = "included.client.audience";
const CUSTOM_AUDIENCE: &str = "included.custom.audience";
const ROLE_CLIENT_ID: &str = "usermodel.clientRoleMapping.clientId";
const CLIENT_ROLE_PREFIX: &str = "usermodel.clientRoleMapping.rolePrefix";
const REALM_ROLE_PREFIX: &str = "usermodel.realmRoleMapping.rolePrefix";
/// `OrganizationMembershipMapper.PROVIDER_ID`.
pub const ORGANIZATION_MEMBERSHIP: &str = "oidc-organization-membership-mapper";

const ORGANIZATION_ID: &str = "addOrganizationId";
const ORGANIZATION_ATTRIBUTES: &str = "addOrganizationAttributes";
const ORGANIZATION_DOMAIN: &str = "addOrganizationDomain";
const SECTOR_IDENTIFIER_URI: &str = "sectorIdentifierUri";
const PAIRWISE_SALT: &str = "pairwiseSubAlgorithmSalt";

const CLIENT_ID_PLACEHOLDER: &str = "${client_id}";

/// A protocol mapper (Keycloak's ProtocolMapperRepresentation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolMapper {
    pub id: Uuid,
    pub name: String,
    pub protocol: String,
    /// The mapper type, e.g. `oidc-usermodel-attribute-mapper`.
    pub protocol_mapper: String,
    #[serde(default)]
    pub config: BTreeMap<String, String>,
}

/// The mapper types [`evaluate`] implements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    UserAttribute,
    UserProperty,
    FullName,
    Address,
    HardcodedClaim,
    HardcodedRole,
    RoleName,
    SessionNote,
    Groups,
    Audience,
    AudienceResolve,
    AllowedOrigins,
    Acr,
    Amr,
    ClientRoles,
    RealmRoles,
    Sub,
    SessionState,
    Nonce,
    Organization,
    ClaimsParameter,
    ClaimsParameterValue,
    /// `oidc-sha256-pairwise-sub-mapper`: replaces `sub`.
    PairwiseSub,
    /// `oidc-admin-api-audience-mapper`: adds the realm Admin API URL to `aud`.
    AdminApiAudience,
    /// `oidc-parameterized-scope-mapper`: the scope parameter, as a claim.
    ParameterizedValue,
    /// `oidc-parameterized-scope-audience-mapper`: the parameter, added to `aud`.
    ParameterizedAudience,
    /// `oidc-parameterized-scope-client-sub-mapper`: service-account id of the
    /// client the parameter names.
    ParameterizedClientSub,
    /// `oidc-parameterized-scope-user-property-mapper`: a property of the user
    /// a username parameter names, and only then.
    ParameterizedUserProperty,
}

/// `ParameterizedScopeMapper.PROVIDER_ID`.
pub const PARAMETERIZED_SCOPE: &str = "oidc-parameterized-scope-mapper";
/// `ParameterizedScopeAudienceMapper.PROVIDER_ID`.
pub const PARAMETERIZED_AUDIENCE: &str = "oidc-parameterized-scope-audience-mapper";
/// `ParameterizedScopeClientSubMapper.PROVIDER_ID`.
pub const PARAMETERIZED_CLIENT_SUB: &str = "oidc-parameterized-scope-client-sub-mapper";
/// `ParameterizedScopeUserPropertyMapper.PROVIDER_ID`.
pub const PARAMETERIZED_USER_PROPERTY: &str = "oidc-parameterized-scope-user-property-mapper";

const KINDS: &[(&str, Kind)] = &[
    ("oidc-usermodel-attribute-mapper", Kind::UserAttribute),
    ("oidc-usermodel-property-mapper", Kind::UserProperty),
    ("oidc-full-name-mapper", Kind::FullName),
    ("oidc-address-mapper", Kind::Address),
    ("oidc-hardcoded-claim-mapper", Kind::HardcodedClaim),
    ("oidc-hardcoded-role-mapper", Kind::HardcodedRole),
    ("oidc-role-name-mapper", Kind::RoleName),
    ("oidc-usersessionmodel-note-mapper", Kind::SessionNote),
    ("oidc-group-membership-mapper", Kind::Groups),
    ("oidc-audience-mapper", Kind::Audience),
    ("oidc-audience-resolve-mapper", Kind::AudienceResolve),
    ("oidc-allowed-origins-mapper", Kind::AllowedOrigins),
    ("oidc-acr-mapper", Kind::Acr),
    ("oidc-amr-mapper", Kind::Amr),
    ("oidc-usermodel-client-role-mapper", Kind::ClientRoles),
    ("oidc-usermodel-realm-role-mapper", Kind::RealmRoles),
    ("oidc-sub-mapper", Kind::Sub),
    ("oidc-session-state-mapper", Kind::SessionState),
    ("oidc-nonce-backwards-compatible-mapper", Kind::Nonce),
    (ORGANIZATION_MEMBERSHIP, Kind::Organization),
    ("oidc-claims-param-token-mapper", Kind::ClaimsParameter),
    (
        "oidc-claims-param-value-idtoken-mapper",
        Kind::ClaimsParameterValue,
    ),
    ("oidc-sha256-pairwise-sub-mapper", Kind::PairwiseSub),
    ("oidc-admin-api-audience-mapper", Kind::AdminApiAudience),
    (PARAMETERIZED_SCOPE, Kind::ParameterizedValue),
    (PARAMETERIZED_AUDIENCE, Kind::ParameterizedAudience),
    (PARAMETERIZED_CLIENT_SUB, Kind::ParameterizedClientSub),
    (PARAMETERIZED_USER_PROPERTY, Kind::ParameterizedUserProperty),
];

/// The mapper types that can be stored.
pub fn supported_types() -> impl Iterator<Item = &'static str> {
    KINDS.iter().map(|(name, _)| *name)
}

impl Kind {
    fn of(protocol_mapper: &str) -> Option<Self> {
        KINDS
            .iter()
            .find(|(name, _)| *name == protocol_mapper)
            .map(|(_, kind)| *kind)
    }

    /// `ProtocolMapperUtils.java`: lower runs first.
    fn priority(self) -> i32 {
        match self {
            Kind::Sub => -10,
            Kind::RoleName => 10,
            Kind::HardcodedRole => 20,
            Kind::AudienceResolve => 30,
            Kind::RealmRoles | Kind::ClientRoles => 40,
            _ => 0,
        }
    }

    /// Whether the claim is the one `claim.name` names.
    fn names_its_claim(self) -> bool {
        matches!(
            self,
            Kind::UserAttribute
                | Kind::UserProperty
                | Kind::HardcodedClaim
                | Kind::SessionNote
                | Kind::Groups
                | Kind::ClientRoles
                | Kind::RealmRoles
                | Kind::ClaimsParameterValue
                | Kind::ParameterizedValue
                | Kind::ParameterizedClientSub
                | Kind::ParameterizedUserProperty
        )
    }
}

/// Whether `mappers` include the organization membership mapper. A client
/// scope that does is Keycloak's `organization` scope: a request may name
/// it as `name`, `name:*` or `name:<alias>`.
pub fn maps_organization_membership(mappers: &[ProtocolMapper]) -> bool {
    mappers
        .iter()
        .any(|mapper| mapper.protocol_mapper == ORGANIZATION_MEMBERSHIP)
}

/// How a request named one organization scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrganizationScopeForm {
    /// `organization`: the user's only organization, or the one they picked.
    Any,
    /// `organization:*`: every organization the user belongs to.
    All,
    /// `organization:<alias>`, one or more.
    Specific(Vec<String>),
}

/// Why those forms cannot be granted together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrganizationScopeRefusal {
    /// `organization`, `organization:*` and `organization:<alias>` were mixed.
    Mixed,
}

/// The organization scope `scope_name` as `requested` names it.
///
/// `name` is [`OrganizationScopeForm::Any`], `name:*` is
/// [`OrganizationScopeForm::All`], and each `name:<alias>` adds an alias.
/// The same form may repeat. Two forms are [`OrganizationScopeRefusal::Mixed`].
/// A token that is not this scope is ignored. `None` when the request does
/// not name it.
pub fn classify_organization_scope(
    requested: &[String],
    scope_name: &str,
) -> Result<Option<OrganizationScopeForm>, OrganizationScopeRefusal> {
    let prefix = format!("{scope_name}:");
    let mut form: Option<OrganizationScopeForm> = None;
    for token in requested {
        let value = if token == scope_name {
            ""
        } else if let Some(value) = token.strip_prefix(&prefix) {
            if value.is_empty() {
                continue;
            }
            value
        } else {
            continue;
        };
        let next = if value.is_empty() {
            OrganizationScopeForm::Any
        } else if value == "*" {
            OrganizationScopeForm::All
        } else {
            OrganizationScopeForm::Specific(vec![value.to_string()])
        };
        form = Some(match (form, next) {
            (None, next) => next,
            (
                Some(OrganizationScopeForm::Specific(mut aliases)),
                OrganizationScopeForm::Specific(more),
            ) => {
                for alias in more {
                    if !aliases.contains(&alias) {
                        aliases.push(alias);
                    }
                }
                OrganizationScopeForm::Specific(aliases)
            }
            (Some(current), next) if current == next => current,
            _ => return Err(OrganizationScopeRefusal::Mixed),
        });
    }
    Ok(form)
}

/// The claim naming the client scopes a realm's token was issued with that
/// its `scope` leaves out, so that UserInfo, introspection and an exchange
/// answer for that token and not for its sign-in.
pub const APPLIED_SCOPES: &str = "client_scopes";

/// The claim of a realm's token exchanged from another: its roles are bound
/// by those of the one it came from, which are the ones it says.
pub const EXCHANGED: &str = "exchanged";

/// How many mappers one client scope or one client may have.
pub const MAX_MAPPERS: usize = 64;
/// How deep a claim path may go, and the JSON value at its end.
const MAX_CLAIM_DEPTH: usize = 16;
/// The longest `claim.name`.
const MAX_CLAIM_NAME: usize = 256;
/// The longest claim path once a `clientId` is put in it.
const MAX_CLAIM_PATH: usize = 1024;
/// The longest name, and the longest value of a configuration entry (a
/// hardcoded claim's above all).
const MAX_VALUE: usize = 1024;
const MAX_CONFIG_ENTRIES: usize = 64;

/// Claims this server reads back or that make up the protocol. `aud` has the
/// audience mappers; `acr`, `amr` and `auth_time` say how the user signed in
/// and have theirs.
const RESERVED_CLAIMS: &[&str] = &[
    "jti",
    "typ",
    "iat",
    "exp",
    "nbf",
    "iss",
    "sub",
    "azp",
    "scope",
    "nonce",
    "session_state",
    "sid",
    "cnf",
    "act",
    "may_act",
    "client_id",
    "org_id",
    "role",
    "kind",
    "agent_id",
    "grant_id",
    "authorization_details",
    "downscoped",
    "at_hash",
    "c_hash",
    "s_hash",
    "aud",
    "acr",
    "amr",
    "auth_time",
    // Of security event tokens and logout tokens.
    "events",
    "sub_id",
    // The client scopes a realm's token was issued with.
    APPLIED_SCOPES,
    EXCHANGED,
    // Members of an introspection response.
    "active",
    "token_type",
];

/// Fields of the token endpoint JSON a mapper must not replace
/// (`OIDCAttributeMapperHelper` response property setters).
const RESPONSE_FIELDS: &[&str] = &[
    "access_token",
    "token_type",
    "session_state",
    "expires_in",
    "id_token",
    "refresh_token",
    "refresh_expires_in",
    "not-before-policy",
    "scope",
];

/// Whether no mapper may write `claim` (the first segment of a claim path).
pub fn is_reserved_claim(claim: &str) -> bool {
    RESERVED_CLAIMS.contains(&claim)
}

/// The path a `claim.name` stands for: split at dots, `\.` being a dot
/// within a name (`JsonUtils.splitClaimPath`).
pub fn claim_path(name: &str) -> Vec<String> {
    let mut path = vec![String::new()];
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let (Some(escaped), Some(last)) = (chars.next(), path.last_mut()) {
                    last.push(escaped);
                }
            }
            '.' => path.push(String::new()),
            c => {
                if let Some(last) = path.last_mut() {
                    last.push(c);
                }
            }
        }
    }
    path
}

/// Whether `mapper` may write to `path`. `realm_access` and
/// `resource_access` carry roles, so only role mappers may: a value the user
/// can edit must not become a role.
fn may_write(kind: Kind, mapper: &ProtocolMapper, path: &[String]) -> Result<(), String> {
    let first = path.first().map(String::as_str).unwrap_or_default();
    if path.len() > MAX_CLAIM_DEPTH {
        return Err(format!(
            "claim.name has more than {MAX_CLAIM_DEPTH} segments"
        ));
    }
    if path.iter().map(String::len).sum::<usize>() > MAX_CLAIM_PATH {
        return Err(format!("claim.name is longer than {MAX_CLAIM_PATH} bytes"));
    }
    if path.iter().any(String::is_empty) {
        return Err("claim.name has an empty segment".into());
    }
    if matches!(first, "realm_access" | "resource_access") {
        return match kind {
            Kind::RealmRoles | Kind::ClientRoles => Ok(()),
            _ => Err(format!("claim.name: only role mappers may write `{first}`")),
        };
    }
    // Two built-in mappers write a server claim, from the server's own note
    // of it: `auth_time` in the `basic` scope and `client_id` in
    // `service_account`.
    if kind == Kind::SessionNote
        && path.len() == 1
        && matches!(
            (first, mapper.config(SESSION_NOTE)),
            ("auth_time", Some(NOTE_AUTH_TIME)) | ("client_id", Some("client_id"))
        )
    {
        return Ok(());
    }
    if first == "aud" {
        return Err("claim.name: use an audience mapper to add to `aud`".into());
    }
    if is_reserved_claim(first) {
        return Err(format!(
            "claim.name: `{first}` is set by the server and cannot be mapped"
        ));
    }
    Ok(())
}

const NOTE_AUTH_TIME: &str = "AUTH_TIME";

/// `Details.IDENTITY_PROVIDER`: the provider's alias.
pub const IDENTITY_PROVIDER: &str = "identity_provider";
/// `Details.IDENTITY_PROVIDER_USERNAME`: the upstream username.
pub const IDENTITY_PROVIDER_IDENTITY: &str = "identity_provider_identity";
/// `ImpersonationSessionNote.IMPERSONATOR_CLIENT`: the impersonating client's id.
pub const IMPERSONATOR_CLIENT: &str = "IMPERSONATOR_CLIENT";

/// The session notes there is something to read from
/// (`AuthenticationManager.AUTH_TIME`, `ServiceAccountConstants`,
/// `IdentityBrokerService`, `ImpersonationSessionNote.IMPERSONATOR_CLIENT`).
/// `IMPERSONATOR_ID` and `IMPERSONATOR_USERNAME` stay out: impersonation here
/// is an API key, which has no user. `FEDERATED_ACCESS_TOKEN` stays out.
const NOTES: &[&str] = &[
    NOTE_AUTH_TIME,
    "clientId",
    "client_id",
    "clientHost",
    "clientAddress",
    IDENTITY_PROVIDER,
    IDENTITY_PROVIDER_IDENTITY,
    IMPERSONATOR_CLIENT,
];

/// Prefix of the client-session note that holds one extra authorization
/// parameter (`LOGIN_SESSION_NOTE_ADDITIONAL_REQ_PARAMS_PREFIX`).
pub const CLIENT_REQUEST_PARAM_PREFIX: &str = "client_request_param_";

/// Whether a session-note mapper may read `name`, and whether a token extra
/// of that name is one of those notes. `client_request_param_<name>` is an
/// extra authorization parameter. The prefix alone is not a note.
pub fn is_session_note(name: &str) -> bool {
    NOTES.contains(&name) || is_client_request_param(name)
}

/// An extra authorization parameter stored as a client-session note.
pub fn is_client_request_param(name: &str) -> bool {
    name.strip_prefix(CLIENT_REQUEST_PARAM_PREFIX)
        .is_some_and(|rest| !rest.is_empty())
}

/// UserModel's properties a property mapper can read.
const PROPERTIES: &[&str] = &[
    "id",
    "username",
    "email",
    "emailVerified",
    "firstName",
    "lastName",
    "enabled",
    "createdTimestamp",
];

const JSON_TYPES: &[&str] = &["String", "long", "int", "boolean", "JSON"];

/// Whether the parts of `mapper` are of a size a token can carry.
fn within_limits(mapper: &ProtocolMapper) -> Result<(), String> {
    if mapper.name.len() > MAX_VALUE {
        return Err(format!("the name is longer than {MAX_VALUE} bytes"));
    }
    if mapper.config.len() > MAX_CONFIG_ENTRIES {
        return Err(format!("config has more than {MAX_CONFIG_ENTRIES} entries"));
    }
    if mapper
        .config
        .get(CLAIM_NAME)
        .is_some_and(|name| name.len() > MAX_CLAIM_NAME)
    {
        return Err(format!(
            "{CLAIM_NAME} is longer than {MAX_CLAIM_NAME} bytes"
        ));
    }
    match mapper
        .config
        .iter()
        .find(|(key, value)| key.len() > MAX_VALUE || value.len() > MAX_VALUE)
    {
        Some((key, _)) => {
            let key: String = key.chars().take(64).collect();
            Err(format!("{key} is longer than {MAX_VALUE} bytes"))
        }
        None => Ok(()),
    }
}

/// Whether one client scope or client may have `count` mappers.
pub fn check_count(count: usize) -> Result<(), String> {
    if count > MAX_MAPPERS {
        return Err(too_many());
    }
    Ok(())
}

/// What the administrator who gives more is told.
pub fn too_many() -> String {
    format!("a client scope or client has at most {MAX_MAPPERS} protocol mappers")
}

/// Check a mapper before it is stored. The error says what is wrong, for
/// the administrator.
pub fn validate(mapper: &ProtocolMapper) -> Result<(), String> {
    if mapper.name.trim().is_empty() {
        return Err("a protocol mapper needs a name".into());
    }
    within_limits(mapper)?;
    if mapper.protocol != OPENID_CONNECT {
        return Err(format!(
            "protocol {:?} is not supported: only {OPENID_CONNECT} mappers have an effect",
            mapper.protocol
        ));
    }
    let Some(kind) = Kind::of(&mapper.protocol_mapper) else {
        return Err(unsupported(&mapper.protocol_mapper));
    };
    if let Some(json_type) = mapper.config(JSON_TYPE) {
        if !JSON_TYPES.contains(&json_type) {
            return Err(format!(
                "{JSON_TYPE}: {json_type:?} is not one of {}",
                JSON_TYPES.join(", ")
            ));
        }
    }
    if kind.names_its_claim() {
        let name = mapper
            .claim_name()
            .ok_or_else(|| format!("{CLAIM_NAME} is required"))?;
        may_write(kind, mapper, &claim_path(name))?;
    }
    let required = |key: &str| {
        mapper
            .config(key)
            .map(str::to_string)
            .ok_or_else(|| format!("{key} is required"))
    };
    match kind {
        Kind::UserAttribute => {
            required(USER_ATTRIBUTE)?;
        }
        Kind::UserProperty => {
            let property = property_name(&required(USER_ATTRIBUTE)?);
            if !PROPERTIES.contains(&property.as_str()) {
                return Err(format!(
                    "{USER_ATTRIBUTE}: {property:?} is not a user property ({})",
                    PROPERTIES.join(", ")
                ));
            }
        }
        // A profile attribute or a built-in property. The scope type decides
        // later whether any user's value is copied.
        Kind::ParameterizedUserProperty => {
            required(USER_ATTRIBUTE)?;
        }
        Kind::HardcodedClaim => {
            let value = mapper
                .config
                .get(CLAIM_VALUE)
                .ok_or_else(|| format!("{CLAIM_VALUE} is required"))?;
            let json_type = mapper.config(JSON_TYPE);
            // Keycloak stores the string. A long or int that is a number only
            // after trimming is still stored; issuance leaves it off.
            let parses = convert(json_type, value).is_some()
                || (matches!(json_type, Some("long" | "int"))
                    && convert(json_type, value.trim()).is_some());
            if !parses {
                return Err(format!(
                    "{CLAIM_VALUE}: not a {}",
                    json_type.unwrap_or("String")
                ));
            }
        }
        Kind::HardcodedRole => {
            required(ROLE)?;
        }
        Kind::RoleName => {
            required(ROLE)?;
            required(NEW_ROLE_NAME)?;
        }
        Kind::SessionNote => {
            let note = required(SESSION_NOTE)?;
            if !is_session_note(&note) {
                return Err(format!(
                    "{SESSION_NOTE}: there is no session note {note:?} ({}, or {CLIENT_REQUEST_PARAM_PREFIX}<name>)",
                    NOTES.join(", ")
                ));
            }
        }
        Kind::Audience => {
            if mapper.config(CLIENT_AUDIENCE).is_none() && mapper.config(CUSTOM_AUDIENCE).is_none()
            {
                return Err(format!(
                    "{CLIENT_AUDIENCE} or {CUSTOM_AUDIENCE} is required"
                ));
            }
        }
        // `sub` is in every token here, and the introspection response: a
        // mapper that says otherwise would not be honoured.
        Kind::Sub
            if !mapper.included(kind, Target::Access, false)
                || !mapper.included(kind, Target::Introspection, false) =>
        {
            return Err(format!(
                "every access token and introspection response carries `sub`: \
                 {IN_ACCESS} and {IN_INTROSPECTION} cannot be false"
            ));
        }
        Kind::Organization => {
            for key in [ORGANIZATION_ATTRIBUTES, ORGANIZATION_DOMAIN] {
                if mapper.flag(key) {
                    return Err(format!("{key} is not supported"));
                }
            }
            if let Some(name) = mapper.config(CLAIM_NAME) {
                may_write(kind, mapper, &claim_path(name))?;
            }
        }
        Kind::PairwiseSub => {
            if mapper.config(PAIRWISE_SALT).is_none() {
                return Err(format!("{PAIRWISE_SALT} is required"));
            }
            if let Some(uri) = mapper.config(SECTOR_IDENTIFIER_URI) {
                if uri_host(uri).is_none() {
                    return Err(format!(
                        "{SECTOR_IDENTIFIER_URI} must be an absolute URI with a host"
                    ));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Host of an absolute URI, lowercase and without the port. `None` when
/// `raw` has no scheme or no host (`URI.getHost`).
fn uri_host(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw).ok()?;
    if url.scheme().is_empty() {
        return None;
    }
    url.host_str().map(str::to_ascii_lowercase)
}

/// Host of a redirect. A relative one is `rootUrl` plus the path, with a
/// leading slash left as it is.
fn redirect_host(raw: &str, root: Option<&str>) -> Option<String> {
    if let Some(host) = uri_host(raw) {
        return Some(host);
    }
    let root = root?;
    let relative = raw.trim();
    if relative.is_empty() {
        return None;
    }
    let joined = if relative.starts_with('/') {
        format!("{root}{relative}")
    } else {
        format!("{root}/{relative}")
    };
    uri_host(&joined)
}

/// The sector Keycloak's pairwise mapper uses: the host of
/// `sectorIdentifierUri` when that is set, else the single host shared by
/// the client's redirects. Several hosts, or none, resolve to nothing.
fn sector_host(mapper: &ProtocolMapper, client: &TokenClient) -> Option<String> {
    if let Some(uri) = mapper.config(SECTOR_IDENTIFIER_URI) {
        return uri_host(uri);
    }
    let mut hosts = Vec::<String>::new();
    for uri in &client.redirect_uris {
        let Some(host) = redirect_host(uri, client.root_url.as_deref()) else {
            continue;
        };
        if !hosts.iter().any(|known| known == &host) {
            hosts.push(host);
        }
    }
    (hosts.len() == 1).then(|| hosts.remove(0))
}

fn pairwise_of(mapper: &ProtocolMapper, client: &TokenClient, local_sub: &str) -> Option<String> {
    if Kind::of(&mapper.protocol_mapper) != Some(Kind::PairwiseSub) || local_sub.is_empty() {
        return None;
    }
    let salt = mapper.config(PAIRWISE_SALT)?;
    let sector = sector_host(mapper, client)?;
    Some(crate::subject::keycloak_pairwise_sub(
        &sector, local_sub, salt,
    ))
}

/// The `sub` the pairwise mappers among `mappers` write for `local_sub`.
/// The last mapper that resolves a sector wins. `None` when none does, and
/// the token keeps the `sub` it already has.
pub fn pairwise_subject(
    mappers: &[ProtocolMapper],
    client: &TokenClient,
    local_sub: &str,
) -> Option<String> {
    let mut subject = None;
    for mapper in mappers {
        if mapper.protocol != OPENID_CONNECT {
            continue;
        }
        if let Some(sub) = pairwise_of(mapper, client, local_sub) {
            subject = Some(sub);
        }
    }
    subject
}

/// Whether `presented` is the `sub` one of these pairwise mappers writes for
/// `local_sub`. Each mapper is tried on its own, so a token issued when only
/// some of them applied still names this user.
pub fn accepts_pairwise_sub(
    mappers: &[ProtocolMapper],
    client: &TokenClient,
    local_sub: &str,
    presented: &str,
) -> bool {
    if presented.is_empty() {
        return false;
    }
    mappers.iter().any(|mapper| {
        mapper.protocol == OPENID_CONNECT
            && pairwise_of(mapper, client, local_sub).as_deref() == Some(presented)
    })
}

fn unsupported(protocol_mapper: &str) -> String {
    if protocol_mapper.contains("script") {
        return format!(
            "protocolMapper {protocol_mapper:?}: script mappers are not supported; no code \
             supplied by an administrator runs on this server"
        );
    }
    format!("protocolMapper {protocol_mapper:?} is not supported")
}

/// `getUserModelValue` looks the property up by its getter, so the case of
/// the first letter does not matter.
fn property_name(raw: &str) -> String {
    let mut chars = raw.trim().chars();
    chars
        .next()
        .map(|first| first.to_lowercase().chain(chars).collect())
        .unwrap_or_default()
}

/// What claims are being made for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Access,
    Id,
    UserInfo,
    Introspection,
    /// The token endpoint JSON, outside the access token
    /// (`OIDCAccessTokenResponseMapper`). Only a hardcoded claim and a
    /// session note implement it. The switch is exactly `"true"` and
    /// defaults to off.
    TokenResponse,
}

impl ProtocolMapper {
    /// A checked mapper from its ProtocolMapperRepresentation, with a new
    /// id. `Err` says why it is refused.
    pub fn parse(representation: &Value) -> Result<Self, String> {
        let body = representation
            .as_object()
            .ok_or("a protocol mapper must be an object")?;
        let text = |name: &str| body.get(name).and_then(Value::as_str);
        let mut mapper = Self {
            id: Uuid::now_v7(),
            name: text("name").unwrap_or_default().to_string(),
            protocol: text("protocol").unwrap_or(OPENID_CONNECT).to_string(),
            protocol_mapper: text("protocolMapper").unwrap_or_default().to_string(),
            config: body
                .get("config")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .filter_map(|(key, value)| match value {
                    Value::Null => None,
                    Value::String(s) => Some((key.clone(), s.clone())),
                    // Clients send booleans and numbers for these strings.
                    other => Some((key.clone(), other.to_string())),
                })
                .collect(),
        };
        // Keycloak's `validateAdditionalConfig` stores a generated salt when
        // the administrator left it blank, so a later export keeps the same
        // pairwise subjects.
        if Kind::of(&mapper.protocol_mapper) == Some(Kind::PairwiseSub)
            && mapper
                .config
                .get(PAIRWISE_SALT)
                .is_none_or(|salt| salt.trim().is_empty())
        {
            mapper
                .config
                .insert(PAIRWISE_SALT.to_string(), Uuid::new_v4().to_string());
        }
        validate(&mapper).map_err(|e| format!("Invalid protocol mapper configuration: {e}"))?;
        Ok(mapper)
    }

    fn config(&self, key: &str) -> Option<&str> {
        self.config
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.trim().is_empty())
    }

    /// `claim.name` as stored. Keycloak reads it raw: a name of spaces is
    /// still that name, and an empty string is absent. `config` drops a
    /// trim-empty string, so this read does not use it.
    fn claim_name(&self) -> Option<&str> {
        self.config
            .get(CLAIM_NAME)
            .map(String::as_str)
            .filter(|name| !name.is_empty())
    }

    fn flag(&self, key: &str) -> bool {
        self.config
            .get(key)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    }

    /// The mapper with the flags older Keycloak versions did not write
    /// filled in, as Keycloak's Admin API shows it (`getEffectiveModel`).
    pub fn effective(&self) -> Self {
        let mut mapper = self.clone();
        let Some(kind) = Kind::of(&self.protocol_mapper) else {
            return mapper;
        };
        if matches!(kind, Kind::AllowedOrigins | Kind::AudienceResolve) {
            for (key, target) in [
                (IN_ACCESS, Target::Access),
                (IN_INTROSPECTION, Target::Introspection),
            ] {
                mapper
                    .config
                    .insert(key.into(), self.included(kind, target, false).to_string());
            }
            return mapper;
        }
        for (key, from) in [(IN_USERINFO, IN_ID), (IN_INTROSPECTION, IN_ACCESS)] {
            if let (None, Some(value)) = (self.config.get(key), self.config.get(from)) {
                mapper.config.insert(key.into(), value.clone());
            }
        }
        mapper
    }

    /// Whether the mapper's configuration puts its claim in `target`
    /// (`OIDCAttributeMapperHelper.includeIn…`).
    ///
    /// When `lightweight` is true, the access token uses `lightweight.claim`
    /// instead of `access.token.claim`. That switch is exactly `"true"` and
    /// defaults to off, including for audience-resolve and allowed-origins.
    fn included(&self, kind: Kind, target: Target, lightweight: bool) -> bool {
        // The pairwise mapper has no access/id/userinfo switches. It always
        // sets `sub` on the four tokens Keycloak's class implements.
        if kind == Kind::PairwiseSub {
            return true;
        }
        let is = |key: &str| self.config.get(key).map(|v| v == "true");
        // Two mappers predate their switches and default to on. Their
        // introspection switch does not follow the access-token one: a
        // missing key stays on even when access is `"false"`.
        let default = matches!(kind, Kind::AllowedOrigins | Kind::AudienceResolve);
        match target {
            Target::Access if lightweight => is(IN_LIGHTWEIGHT).unwrap_or(false),
            Target::Access => is(IN_ACCESS).unwrap_or(default),
            Target::Id => is(IN_ID).unwrap_or(false),
            Target::UserInfo => is(IN_USERINFO).or_else(|| is(IN_ID)).unwrap_or(false),
            Target::Introspection if default => is(IN_INTROSPECTION).unwrap_or(true),
            Target::Introspection => is(IN_INTROSPECTION)
                .or_else(|| is(IN_ACCESS))
                .unwrap_or(false),
            // `"true".equals`: absent, `TRUE` and `false` all stay off.
            Target::TokenResponse => is(IN_TOKEN_RESPONSE).unwrap_or(false),
        }
    }
}

/// Which targets a type writes to at all (the token mapper interfaces each
/// Keycloak class implements).
fn applies(kind: Kind, target: Target) -> bool {
    // `HardcodedClaim` and `UserSessionNoteMapper` implement
    // `OIDCAccessTokenResponseMapper`. The other types do not, so the
    // switch on them is stored and ignored.
    if target == Target::TokenResponse {
        return matches!(kind, Kind::HardcodedClaim | Kind::SessionNote);
    }
    match kind {
        Kind::Audience
        | Kind::ParameterizedValue
        | Kind::ParameterizedAudience
        | Kind::ParameterizedClientSub
        | Kind::ParameterizedUserProperty => target != Target::UserInfo,
        Kind::AudienceResolve
        | Kind::AdminApiAudience
        | Kind::AllowedOrigins
        | Kind::Nonce
        | Kind::Sub => {
            matches!(target, Target::Access | Target::Introspection)
        }
        // `AcrProtocolMapper` has no UserInfo. `SessionStateMapper` does.
        Kind::Acr => target != Target::UserInfo,
        Kind::SessionState => true,
        Kind::Amr => matches!(target, Target::Access | Target::Id),
        Kind::ClaimsParameterValue => target == Target::Id,
        // `ClaimsParameterTokenMapper` implements the ID token and UserInfo.
        Kind::ClaimsParameter => matches!(target, Target::Id | Target::UserInfo),
        _ => true,
    }
}

/// A group the user is a direct member of.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct GroupMembership {
    pub name: String,
    /// `/parent/child`.
    pub path: String,
    /// The attributes of the group, then of each parent up to the top.
    #[serde(default)]
    pub attributes: Vec<Map<String, Value>>,
}

/// The user (or service account) a token is about, as stored now.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Subject {
    pub id: String,
    pub username: Option<String>,
    /// Name, email and the standard claims of the account.
    pub profile: UserProfile,
    pub created_at: Option<i64>,
    /// Keycloak's attributes: name to list of values.
    pub attributes: Map<String, Value>,
    pub groups: Vec<GroupMembership>,
    /// The alias and id of the organization the user belongs to.
    pub organization: Option<(String, Uuid)>,
}

/// The sign-in a token comes from.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SignIn {
    pub auth_time: Option<i64>,
    pub acr: Option<String>,
    pub amr: Option<Vec<String>>,
    pub session_id: Option<String>,
    pub nonce: Option<String>,
    /// The `claims` request parameter.
    pub claims_request: Option<Value>,
    /// A service account's `client_id`, `clientHost` and `clientAddress`.
    pub notes: BTreeMap<String, String>,
}

/// One parameterized client scope as this token was asked for it.
///
/// A mapper finds the grant whose `mapper_ids` contain its id: Keycloak
/// resolves the parameterized client scope that holds the mapper, then the
/// parameter values of that scope.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParameterizedGrant {
    pub mapper_ids: Vec<Uuid>,
    /// `parameterized.scope.type`.
    pub scope_type: String,
    /// `TokenManager.isRepeatableScope`. Boolean is never repeatable.
    pub repeatable: bool,
    /// `parameterized.scope.allow.user.data`. Off unless an administrator set it.
    pub allow_user_data: bool,
    /// Non-blank parameter values, in request order.
    pub values: Vec<String>,
    /// Target users for `values`, and only where copying that user is allowed.
    /// `None` entries are skipped.
    pub users: Vec<Option<Subject>>,
}

/// The client a token is for.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TokenClient {
    /// Keycloak's `clientId`.
    pub client_id: String,
    pub allowed_origins: Vec<String>,
    /// Every `clientId` an audience mapper of this evaluation names and the
    /// realm has.
    pub known_audiences: Vec<String>,
    /// Redirect URIs. A pairwise mapper with no sector URI uses their host
    /// when they all share one.
    pub redirect_uris: Vec<String>,
    /// `rootUrl`, joined in front of a relative redirect before its host is read.
    pub root_url: Option<String>,
    /// `{frontend}/admin/realms/{realm}`, for the admin-api audience mapper.
    pub admin_api_audience: Option<String>,
    /// Parameterized scopes this evaluation can see. Empty means those
    /// mappers write nothing.
    pub parameterized: Vec<ParameterizedGrant>,
    /// Keycloak `clientId` to the service-account user id, for the client-sub
    /// mapper. A missing client, or one without a service account, is absent.
    pub service_account_subs: BTreeMap<String, String>,
}

/// Keycloak `AdminApiAudienceMapper.getAdminApiAudience`: the frontend base
/// of `issuer` (`{frontend}/realms/{realm}`) plus `/admin/realms/{realm}`,
/// with no trailing slash.
pub fn admin_api_audience(issuer: &str, realm: &str) -> String {
    let issuer = issuer.trim().trim_end_matches('/');
    let suffix = format!("/realms/{realm}");
    let frontend = issuer.strip_suffix(&suffix).unwrap_or(issuer);
    format!("{}/admin/realms/{realm}", frontend.trim_end_matches('/'))
}

/// What a set of mappers says.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mapped {
    pub claims: Map<String, Value>,
    /// To add to `aud`, in order, without repeats.
    pub audiences: Vec<String>,
    /// Keycloak's pairwise `sub`, when a pairwise mapper resolved a sector.
    /// The last such mapper wins. Absent means the token keeps its own `sub`.
    pub subject: Option<String>,
}

/// The `clientId`s the audience mappers among `mappers` name.
pub fn client_audiences(mappers: &[ProtocolMapper]) -> Vec<String> {
    mappers
        .iter()
        .filter(|m| Kind::of(&m.protocol_mapper) == Some(Kind::Audience))
        .filter_map(|m| m.config(CLIENT_AUDIENCE))
        .map(str::to_string)
        .collect()
}

/// The roles a token is made with.
#[derive(Clone, Copy, Debug)]
pub struct TokenRoles<'a> {
    /// Those its subject has and its client may see.
    pub held: &'a RoleClaims,
    /// For a token exchanged from another, those of that one: whatever its
    /// mappers do, it has no other.
    pub only: Option<&'a RoleClaims>,
}

impl<'a> From<&'a RoleClaims> for TokenRoles<'a> {
    fn from(held: &'a RoleClaims) -> Self {
        Self { held, only: None }
    }
}

/// Run `mappers` for `target` with `roles`; hardcoded and renamed roles
/// change them for this token only. What is
/// written takes at most `budget` bytes: a claim that does not fit is left
/// out, and so is what a mapper past the limits of [`validate`] says.
pub fn evaluate(
    mappers: &[ProtocolMapper],
    target: Target,
    client: &TokenClient,
    subject: &Subject,
    sign_in: &SignIn,
    roles: TokenRoles<'_>,
    budget: usize,
) -> Mapped {
    evaluate_mode(
        mappers, target, client, subject, sign_in, roles, budget, false,
    )
}

/// [`evaluate`] for a client with lightweight access tokens on.
///
/// `lightweight` changes only the access token: `lightweight.claim` replaces
/// `access.token.claim`. The ID token, UserInfo and introspection keep
/// their own switches.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_mode(
    mappers: &[ProtocolMapper],
    target: Target,
    client: &TokenClient,
    subject: &Subject,
    sign_in: &SignIn,
    roles: TokenRoles<'_>,
    budget: usize,
    lightweight: bool,
) -> Mapped {
    let mut ordered: Vec<(Kind, &ProtocolMapper)> = mappers
        .iter()
        .filter(|m| m.protocol == OPENID_CONNECT)
        .filter(|m| match within_limits(m) {
            Ok(()) => true,
            Err(why) => {
                skipped(m, &why);
                false
            }
        })
        .filter_map(|m| Some((Kind::of(&m.protocol_mapper)?, m)))
        .collect();
    ordered.sort_by_key(|(kind, _)| kind.priority());
    let mut run = Run {
        client,
        subject,
        sign_in,
        roles: roles.held.clone(),
        out: Mapped::default(),
        budget,
        target,
    };
    // Always: the role mappers after them decide what is written.
    for (kind, mapper) in &ordered {
        match kind {
            Kind::HardcodedRole => run.hardcoded_role(mapper),
            Kind::RoleName => run.rename_role(mapper),
            _ => {}
        }
    }
    if let Some(only) = roles.only {
        run.roles = run.roles.common_with(only);
    }
    for (kind, mapper) in ordered {
        if applies(kind, target) && mapper.included(kind, target, lightweight) {
            run.apply(kind, mapper);
        }
    }
    run.out
}

fn skipped(mapper: &ProtocolMapper, why: &str) {
    tracing::warn!(mapper = %mapper.id, why, "a protocol mapper was skipped");
}

/// The length of `value` as JSON.
fn json_len(value: &Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        Err(_) => usize::MAX,
    }
}

/// Whether `value` nests at most `levels` lists and objects.
fn shallow(value: &Value, levels: usize) -> bool {
    match value {
        Value::Array(items) => levels > 0 && items.iter().all(|v| shallow(v, levels - 1)),
        Value::Object(members) => levels > 0 && members.values().all(|v| shallow(v, levels - 1)),
        _ => true,
    }
}

struct Run<'a> {
    client: &'a TokenClient,
    subject: &'a Subject,
    sign_in: &'a SignIn,
    roles: RoleClaims,
    out: Mapped,
    /// The bytes still free for claims and audiences.
    budget: usize,
    target: Target,
}

impl Run<'_> {
    /// Take the room of `value` at a path of `names`; `false` when there is
    /// not enough left.
    fn fits(&mut self, mapper: &ProtocolMapper, names: &[String], value: &Value) -> bool {
        // Quotes, colon, braces and comma of each name.
        let path: usize = names.iter().map(|n| json_len(&json!(n)) + 4).sum();
        match self
            .budget
            .checked_sub(path.saturating_add(json_len(value)))
        {
            Some(left) => {
                self.budget = left;
                true
            }
            None => {
                skipped(mapper, "its claim does not fit in the token");
                false
            }
        }
    }

    /// Write a claim of a fixed name.
    fn set(&mut self, mapper: &ProtocolMapper, name: &str, value: Value) {
        if self.fits(mapper, &[name.to_string()], &value) {
            self.out.claims.insert(name.into(), value);
        }
    }

    fn apply(&mut self, kind: Kind, mapper: &ProtocolMapper) {
        let subject = self.subject;
        match kind {
            Kind::UserAttribute => {
                let name = mapper.config(USER_ATTRIBUTE).unwrap_or_default();
                let aggregate = mapper.flag(AGGREGATE);
                // `getAttributeStream` is `Stream.of(null)` when the account
                // column is empty. `mapAttributeValue` drops that null unless
                // `multivalued` is the exact word true. With aggregate on,
                // `resolveAttribute` keeps that null and adds the group
                // values. `write` would drop the null, so this path writes
                // the list itself. A stored attribute of the same name is
                // not read.
                if mapper.config.get(MULTIVALUED).is_some_and(|v| v == "true")
                    && matches!(name, "username" | "email" | "firstName" | "lastName")
                    && subject
                        .property(name)
                        .filter(|value| !value.is_empty())
                        .is_none()
                {
                    let mut items = vec![Value::Null];
                    if aggregate {
                        let json_type = mapper.config(JSON_TYPE);
                        items.extend(
                            subject
                                .attribute(name, true)
                                .into_iter()
                                .map(|value| convert(json_type, &value).unwrap_or(Value::Null)),
                        );
                    }
                    self.put(kind, mapper, None, Value::Array(items), true);
                    return;
                }
                let values = subject.attribute(name, aggregate);
                self.write(kind, mapper, values);
            }
            Kind::UserProperty => {
                let name = property_name(mapper.config(USER_ATTRIBUTE).unwrap_or_default());
                let value = subject.property(&name);
                self.write(kind, mapper, value.into_iter().collect());
            }
            Kind::FullName => {
                let name = self.full_name();
                if !name.is_empty() {
                    self.set(mapper, "name", name.into());
                }
            }
            Kind::Address => self.address(mapper),
            Kind::HardcodedClaim => {
                let value = mapper.config.get(CLAIM_VALUE).cloned();
                self.write(kind, mapper, value.into_iter().collect());
            }
            Kind::SessionNote => {
                let note = mapper.config(SESSION_NOTE).unwrap_or_default();
                let value = match note {
                    NOTE_AUTH_TIME => self.sign_in.auth_time.map(|at| at.to_string()),
                    note => self.sign_in.notes.get(note).cloned(),
                };
                self.write(kind, mapper, value.into_iter().collect());
            }
            Kind::Groups => {
                // Keycloak `useFullPath` is `"true".equals`. A missing key is
                // the group name. `create` does not store the admin default.
                let full = mapper.config(FULL_PATH) == Some("true");
                let groups: Vec<Value> = subject
                    .groups
                    .iter()
                    .map(|g| Value::from(if full { g.path.clone() } else { g.name.clone() }))
                    .collect();
                if !groups.is_empty() {
                    // `GroupMembershipMapper` forces `multivalued` to true
                    // and passes the list through `mapClaim`.
                    self.put(kind, mapper, None, Value::Array(groups), true);
                }
            }
            Kind::Audience => {
                // Keycloak `setClaim` treats a present `included.client.audience`,
                // including "", as the client id. A missing or disabled client
                // adds nothing and does not fall back to the custom audience.
                // `config` drops a trim-empty string, so the stored map is read.
                let audience = match mapper.config.get(CLIENT_AUDIENCE) {
                    Some(client) => self
                        .client
                        .known_audiences
                        .iter()
                        .any(|known| known == client)
                        .then_some(client.as_str()),
                    None => mapper.config(CUSTOM_AUDIENCE),
                };
                if let Some(audience) = audience {
                    self.audience(mapper, audience.to_string());
                }
            }
            Kind::AudienceResolve => {
                let clients: Vec<String> = self
                    .roles
                    .clients
                    .iter()
                    .filter(|(client, roles)| {
                        **client != self.client.client_id && !roles.is_empty()
                    })
                    .map(|(client, _)| client.clone())
                    .collect();
                for client in clients {
                    self.audience(mapper, client);
                }
            }
            Kind::AdminApiAudience => {
                if let Some(audience) = self.client.admin_api_audience.clone() {
                    self.audience(mapper, audience);
                }
            }
            Kind::AllowedOrigins => {
                if !self.client.allowed_origins.is_empty() {
                    self.set(
                        mapper,
                        "allowed-origins",
                        json!(self.client.allowed_origins),
                    );
                }
            }
            Kind::Acr => {
                self.sign_in_claim(mapper, "acr", self.sign_in.acr.as_ref().map(|v| json!(v)))
            }
            Kind::Amr => {
                self.sign_in_claim(mapper, "amr", self.sign_in.amr.as_ref().map(|v| json!(v)))
            }
            Kind::SessionState => self.sign_in_claim(
                mapper,
                "session_state",
                self.sign_in.session_id.as_ref().map(|v| json!(v)),
            ),
            Kind::Nonce => self.sign_in_claim(
                mapper,
                "nonce",
                self.sign_in.nonce.as_ref().map(|v| json!(v)),
            ),
            Kind::RealmRoles => {
                let roles = self.roles.realm.clone();
                // `setClaim` prefixes when the prefix is not null and not
                // `isEmpty`. A prefix of spaces is still that prefix.
                // `config` drops a trim-empty string, so the stored map is read.
                let prefix = mapper
                    .config
                    .get(REALM_ROLE_PREFIX)
                    .map(String::as_str)
                    .filter(|prefix| !prefix.is_empty())
                    .unwrap_or("");
                self.write_roles(kind, mapper, None, &roles, prefix);
            }
            Kind::ClientRoles => self.client_roles(mapper),
            Kind::Organization => self.organization(mapper),
            Kind::ClaimsParameterValue => self.requested_value(mapper),
            Kind::ClaimsParameter => self.requested_standard(mapper),
            Kind::PairwiseSub => {
                if !subject.id.is_empty() {
                    if let Some(sub) = pairwise_of(mapper, self.client, &subject.id) {
                        self.out.subject = Some(sub);
                    }
                }
            }
            Kind::ParameterizedValue
            | Kind::ParameterizedAudience
            | Kind::ParameterizedClientSub
            | Kind::ParameterizedUserProperty => self.parameterized(kind, mapper),
            Kind::HardcodedRole | Kind::RoleName | Kind::Sub => {}
        }
    }

    /// The parameterized scope this mapper hangs on, when the token asked for it.
    fn grant(&self, mapper: &ProtocolMapper) -> Option<&ParameterizedGrant> {
        self.client
            .parameterized
            .iter()
            .find(|grant| grant.mapper_ids.contains(&mapper.id))
    }

    /// Keycloak's parameterized-scope mappers. `multivalued` comes from
    /// `TokenManager.isRepeatableScope`, not from the stored config.
    /// The user-property mapper copies nothing unless the scope type is
    /// username and `parameterized.scope.allow.user.data` is on: Keycloak
    /// 26.8.4 returns unless the type is username, then skips the value
    /// unless `canAccessTargetUser`. This server has no FGAP `canView`, so
    /// the attribute is the only way in.
    fn parameterized(&mut self, kind: Kind, mapper: &ProtocolMapper) {
        let Some(grant) = self.grant(mapper) else {
            return;
        };
        let values = grant.values.clone();
        let repeatable = grant.repeatable;
        let scope_type = grant.scope_type.clone();
        let allow_user_data = grant.allow_user_data;
        let users = grant.users.clone();
        match kind {
            Kind::ParameterizedAudience => {
                for value in values {
                    self.audience(mapper, value);
                }
            }
            Kind::ParameterizedClientSub => {
                let ids: Vec<String> = values
                    .iter()
                    .filter_map(|client_id| {
                        self.client.service_account_subs.get(client_id).cloned()
                    })
                    .collect();
                self.write_at(kind, mapper, None, ids, repeatable);
            }
            Kind::ParameterizedUserProperty => {
                if scope_type != "username" || !allow_user_data {
                    return;
                }
                let name = mapper.config(USER_ATTRIBUTE).unwrap_or("");
                if name.is_empty() {
                    return;
                }
                let mut resolved = Vec::new();
                for user in users.iter().flatten() {
                    let found = user.attribute(name, false);
                    if !found.is_empty() {
                        resolved.extend(found);
                        continue;
                    }
                    if let Some(property) = user.property(&property_name(name)) {
                        resolved.push(property);
                    }
                }
                self.write_at(kind, mapper, None, resolved, repeatable);
            }
            Kind::ParameterizedValue => self.write_at(kind, mapper, None, values, repeatable),
            _ => {}
        }
    }

    /// A claim of a sign-in, from the server's own record of it.
    fn sign_in_claim(&mut self, mapper: &ProtocolMapper, name: &str, value: Option<Value>) {
        if let Some(value) = value {
            self.set(mapper, name, value);
        }
    }

    fn audience(&mut self, mapper: &ProtocolMapper, audience: String) {
        if !self.out.audiences.contains(&audience) && self.fits(mapper, &[], &json!(audience)) {
            self.out.audiences.push(audience);
        }
    }

    /// Convert `values` as the mapper says and write them to its claim
    /// (`mapAttributeValue`, `mapClaim`).
    fn write(&mut self, kind: Kind, mapper: &ProtocolMapper, values: Vec<String>) {
        // Keycloak passes a user attribute as a collection. `isMultivalued`
        // is `"true".equals`, so `TRUE` is one value: the first attribute.
        // With the exact word, `mapAttributeValue` keeps a value that does
        // not convert as null in that list.
        if kind == Kind::UserAttribute {
            if mapper.config.get(MULTIVALUED).is_some_and(|v| v == "true") {
                let json_type = mapper.config(JSON_TYPE);
                let all: Vec<Value> = values
                    .iter()
                    .map(|v| convert(json_type, v).unwrap_or(Value::Null))
                    .collect();
                if !all.is_empty() {
                    self.put(kind, mapper, None, Value::Array(all), true);
                }
            } else {
                self.write_at(kind, mapper, None, values, false);
            }
            return;
        }
        // A property, a note, or a hardcoded claim is one string.
        // `mapAttributeValue` does not wrap it. `mapClaim` stores that
        // string on the first write even when `multivalued` is the exact
        // word true. A later multivalued write, including a list, joins a set.
        let multivalued = mapper.config.get(MULTIVALUED).is_some_and(|v| v == "true");
        self.write_scalar(kind, mapper, values, multivalued);
    }

    /// One string claim. A failed conversion is omitted. Exact `multivalued`
    /// asks `mapClaim` to join a later value; the first write stays a scalar.
    fn write_scalar(
        &mut self,
        kind: Kind,
        mapper: &ProtocolMapper,
        values: Vec<String>,
        multivalued: bool,
    ) {
        let json_type = mapper.config(JSON_TYPE);
        let Some(value) = values.first().and_then(|raw| convert(json_type, raw)) else {
            return;
        };
        self.put(kind, mapper, None, value, multivalued);
    }

    fn write_at(
        &mut self,
        kind: Kind,
        mapper: &ProtocolMapper,
        client: Option<&str>,
        values: Vec<String>,
        multivalued: bool,
    ) {
        let json_type = mapper.config(JSON_TYPE);
        let value = if multivalued {
            let all: Vec<Value> = values
                .iter()
                .filter_map(|v| convert(json_type, v))
                .collect();
            (!all.is_empty()).then_some(Value::Array(all))
        } else {
            values.first().and_then(|v| convert(json_type, v))
        };
        if let Some(value) = value {
            self.put(kind, mapper, client, value, multivalued);
        }
    }

    fn put(
        &mut self,
        kind: Kind,
        mapper: &ProtocolMapper,
        client: Option<&str>,
        value: Value,
        multivalued: bool,
    ) {
        let Some(name) = mapper.claim_name() else {
            return;
        };
        let name = match client {
            Some(client) => name.replace(CLIENT_ID_PLACEHOLDER, &escape(client)),
            None => name.to_string(),
        };
        let path = claim_path(&name);
        self.put_at(kind, mapper, &path, value, multivalued, true);
    }

    fn put_at(
        &mut self,
        kind: Kind,
        mapper: &ProtocolMapper,
        path: &[String],
        value: Value,
        multivalued: bool,
        promote_scalar: bool,
    ) {
        if self.target == Target::TokenResponse {
            let first = path.first().map(String::as_str).unwrap_or("");
            // A known response field, or a path under one, is ignored.
            if RESPONSE_FIELDS.contains(&first) {
                return;
            }
        }
        if let Err(why) = may_write(kind, mapper, path) {
            skipped(mapper, &why);
        } else if self.fits(mapper, path, &value) {
            // A role list uses `addAll`, which writes a role again. An access
            // token and introspection receive an `AccessToken`, so
            // `realm_access.roles` and `resource_access.{client}.roles` go
            // through `Access.addRole`, which is a set.
            let repeat = !promote_scalar
                && !(matches!(self.target, Target::Access | Target::Introspection)
                    && access_role_claim(path));
            insert_at(
                &mut self.out.claims,
                path,
                value,
                multivalued,
                promote_scalar,
                repeat,
            );
        }
    }

    fn address(&mut self, mapper: &ProtocolMapper) {
        let mut address = Map::new();
        for (part, member) in [
            ("street", "street_address"),
            ("locality", "locality"),
            ("region", "region"),
            ("postal_code", "postal_code"),
            ("country", "country"),
            ("formatted", "formatted"),
        ] {
            // A present name, including "", is the attribute. Only a
            // missing key falls back to the claim name. `config` drops a
            // trim-empty string, so the stored map is read.
            let attribute = mapper
                .config
                .get(&format!("user.attribute.{part}"))
                .map(String::as_str)
                .unwrap_or(part);
            // `AddressMapper` calls `user.getFirstAttribute`, not
            // `resolveAttribute`. A group attribute stays out. The user's
            // own stored value, or the account field of that name, is the
            // first one written.
            let value = self.subject.own_attribute(attribute).into_iter().next();
            if let Some(value) = value {
                address.insert(member.into(), value.into());
            }
        }
        if !address.is_empty() {
            self.set(mapper, "address", address.into());
        }
    }

    /// Roles as `realm_access.roles`, `resource_access.{client}.roles` or any
    /// other claim. A list joins a list already there. A value that is not a
    /// list is replaced (`AbstractUserRoleMappingMapper.mapClaim`).
    fn write_roles(
        &mut self,
        kind: Kind,
        mapper: &ProtocolMapper,
        client: Option<&str>,
        roles: &[String],
        prefix: &str,
    ) {
        let roles: Vec<String> = roles.iter().map(|r| format!("{prefix}{r}")).collect();
        // `isMultivalued` is `"true".equals`. `TRUE` writes one role.
        let multivalued = mapper.config.get(MULTIVALUED).is_some_and(|v| v == "true");
        if !multivalued {
            self.write_at(kind, mapper, client, roles, false);
            return;
        }
        let json_type = mapper.config(JSON_TYPE);
        let all: Vec<Value> = roles
            .iter()
            .filter_map(|value| convert(json_type, value))
            .collect();
        if all.is_empty() {
            return;
        }
        let Some(name) = mapper.claim_name() else {
            return;
        };
        let name = match client {
            Some(client) => name.replace(CLIENT_ID_PLACEHOLDER, &escape(client)),
            None => name.to_string(),
        };
        // `addAll` runs only when the claim is already a collection. Do not
        // keep a string in that list.
        self.put_at(
            kind,
            mapper,
            &claim_path(&name),
            Value::Array(all),
            true,
            false,
        );
    }

    fn client_roles(&mut self, mapper: &ProtocolMapper) {
        // `setClaim` prefixes when the prefix is not null and not
        // `isEmpty`. A prefix of spaces is still that prefix.
        // `config` drops a trim-empty string, so the stored map is read.
        // With no client id, a trim-empty prefix is not substituted. A
        // space has no `${client_id}` in it, so the later replace leaves it.
        let prefix = mapper
            .config
            .get(CLIENT_ROLE_PREFIX)
            .map(String::as_str)
            .filter(|prefix| !prefix.is_empty())
            .unwrap_or("");
        // A client id is set when it is not null and not `isEmpty`.
        // A client id of spaces is still that id. `config` drops a
        // trim-empty string, so the stored map is read. No such client
        // means the claim stays off. An empty string is still every client.
        match mapper
            .config
            .get(ROLE_CLIENT_ID)
            .map(String::as_str)
            .filter(|client| !client.is_empty())
        {
            Some(client) => {
                if let Some(roles) = self.roles.clients.get(client).cloned() {
                    self.write_roles(Kind::ClientRoles, mapper, Some(client), &roles, prefix);
                }
            }
            None => {
                for (client, roles) in self.roles.clients.clone() {
                    let prefix = prefix.replace(CLIENT_ID_PLACEHOLDER, &client);
                    self.write_roles(Kind::ClientRoles, mapper, Some(&client), &roles, &prefix);
                }
            }
        }
    }

    fn hardcoded_role(&mut self, mapper: &ProtocolMapper) {
        let Some(role) = mapper.config(ROLE) else {
            return;
        };
        self.add_role(parse_role(role));
    }

    fn add_role(&mut self, (client, role): (Option<&str>, &str)) {
        let held = match client {
            Some(client) => self.roles.clients.entry(client.to_string()).or_default(),
            None => &mut self.roles.realm,
        };
        if !held.iter().any(|r| r == role) {
            held.push(role.to_string());
        }
    }

    fn rename_role(&mut self, mapper: &ProtocolMapper) {
        let (Some(from), Some(to)) = (mapper.config(ROLE), mapper.config(NEW_ROLE_NAME)) else {
            return;
        };
        let (client, role) = parse_role(from);
        let held = match client {
            Some(client) => self.roles.clients.get_mut(client),
            None => Some(&mut self.roles.realm),
        };
        let Some(position) = held.as_ref().and_then(|h| h.iter().position(|r| r == role)) else {
            return;
        };
        if let Some(held) = held {
            held.remove(position);
        }
        self.add_role(parse_role(to));
    }

    fn organization(&mut self, mapper: &ProtocolMapper) {
        let Some((alias, id)) = &self.subject.organization else {
            return;
        };
        let multivalued = mapper.config(MULTIVALUED).is_none_or(|v| v == "true");
        let with_id = multivalued && mapper.flag(ORGANIZATION_ID);
        let value = if !multivalued {
            json!(alias)
        } else if with_id || mapper.config(JSON_TYPE) == Some("JSON") {
            let mut members = Map::new();
            if with_id {
                members.insert("id".into(), json!(id));
            }
            json!({ alias: members })
        } else {
            json!([alias])
        };
        let path = claim_path(mapper.config(CLAIM_NAME).unwrap_or("organization"));
        // The organization value is already the whole claim. Joining applies
        // only when both sides are lists, which is what this mapper wrote before.
        self.put_at(Kind::Organization, mapper, &path, value, false, true);
    }

    /// `firstName` and `lastName` joined. Empty when both are empty.
    /// `FullNameMapper.setClaim` omits `name` in that case. The account
    /// display name is not the claim.
    fn full_name(&self) -> String {
        let parts: Vec<&str> = [
            &self.subject.profile.given_name,
            &self.subject.profile.family_name,
        ]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .filter(|part| !part.is_empty())
        .collect();
        parts.join(" ")
    }

    /// Standard claims named in the `claims` parameter whose `essential` is
    /// boolean true (`ClaimsParameterTokenMapper.putClaims`). A missing
    /// `essential`, a false one, or any other JSON type stays out. Only
    /// `name`, `given_name`, `family_name`, `preferred_username` and `email`
    /// are copied; the other supported names are already on the token.
    fn requested_standard(&mut self, mapper: &ProtocolMapper) {
        let section = match self.target {
            Target::Id => "id_token",
            Target::UserInfo => "userinfo",
            Target::Access | Target::Introspection | Target::TokenResponse => return,
        };
        let Some(claims) = self
            .sign_in
            .claims_request
            .as_ref()
            .and_then(|request| request.get(section))
            .and_then(Value::as_object)
        else {
            return;
        };
        for name in [
            "name",
            "given_name",
            "family_name",
            "preferred_username",
            "email",
        ] {
            if claims.get(name).and_then(|entry| entry.get("essential")) != Some(&Value::Bool(true))
            {
                continue;
            }
            let value = match name {
                "name" => self.full_name(),
                "given_name" => self.subject.profile.given_name.clone().unwrap_or_default(),
                "family_name" => self.subject.profile.family_name.clone().unwrap_or_default(),
                "preferred_username" => self.subject.username.clone().unwrap_or_default(),
                "email" => self.subject.profile.email.clone().unwrap_or_default(),
                _ => String::new(),
            };
            if !value.is_empty() {
                self.set(mapper, name, Value::String(value));
            }
        }
    }

    /// An essential claim the client asked for with a value
    /// (`ClaimsParameterWithValueIdTokenMapper.java`).
    fn requested_value(&mut self, mapper: &ProtocolMapper) {
        let name = mapper.config(CLAIM_NAME).unwrap_or_default();
        let requested = self
            .sign_in
            .claims_request
            .as_ref()
            .and_then(|request| request.get("id_token"))
            .and_then(|claims| claims.get(name));
        let Some(requested) = requested else { return };
        if requested.get("essential") != Some(&Value::Bool(true)) {
            return;
        }
        if let Some(value) = requested.get("value").and_then(Value::as_str) {
            self.put(
                Kind::ClaimsParameterValue,
                mapper,
                None,
                json!(value),
                false,
            );
        }
    }
}

/// `client.role`, split at the last dot (`KeycloakModelUtils.parseRole`).
fn parse_role(raw: &str) -> (Option<&str>, &str) {
    match raw.rsplit_once('.') {
        Some((client, role)) => (Some(client), role),
        None => (None, raw),
    }
}

/// `name` as one segment of a claim path.
fn escape(name: &str) -> String {
    name.replace('\\', "\\\\").replace('.', "\\.")
}

fn convert(json_type: Option<&str>, raw: &str) -> Option<Value> {
    match json_type {
        Some("boolean") => Some(Value::Bool(raw.eq_ignore_ascii_case("true"))),
        // Keycloak `Long.valueOf` / `Integer.valueOf` do not trim.
        Some("long") => java_integer::<i64>(raw).map(Value::from),
        Some("int") => java_integer::<i32>(raw).map(Value::from),
        Some("JSON") => serde_json::from_str(raw)
            .ok()
            .filter(|value| shallow(value, MAX_CLAIM_DEPTH)),
        _ => Some(raw.into()),
    }
}

/// A surrounding space is not part of a Java integer literal.
fn java_integer<T: std::str::FromStr>(raw: &str) -> Option<T> {
    if raw != raw.trim() {
        None
    } else {
        raw.parse().ok()
    }
}

/// `checkAccessToken` writes these paths with `Access.addRole` (a set).
fn access_role_claim(path: &[String]) -> bool {
    match path {
        [realm, roles] if realm == "realm_access" && roles == "roles" => true,
        [resource, _, roles] if resource == "resource_access" && roles == "roles" => true,
        _ => false,
    }
}

/// Write `value` at `path`, making the objects on the way. A path through
/// something that is not an object writes nothing. `multivalued` is
/// `JsonUtils.mapClaim`: a value that is not a list is kept and the new
/// value is added to that set. A single-valued write replaces. Two lists
/// still join when the write is not multivalued, so an organization claim
/// keeps the list it already built. `promote_scalar` is false for a role
/// list: `AbstractUserRoleMappingMapper.mapClaim` replaces a value that is
/// not already a collection. `repeat` is that role list's `addAll`: a role
/// already in the list is written again, except on an access-token or
/// introspection role set.
fn insert_at(
    claims: &mut Map<String, Value>,
    path: &[String],
    value: Value,
    multivalued: bool,
    promote_scalar: bool,
    repeat: bool,
) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    let mut object = claims;
    for segment in parents {
        let next = object
            .entry(segment.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        match next {
            Value::Object(next) => object = next,
            _ => return,
        }
    }
    if multivalued {
        if let Some(existing) = object.get(last).cloned() {
            if !promote_scalar && !matches!(existing, Value::Array(_)) {
                object.insert(last.clone(), value);
                return;
            }
            let mut items = match existing {
                Value::Array(items) => items,
                other => vec![other],
            };
            let incoming = match value {
                Value::Array(more) => more,
                one => vec![one],
            };
            for item in incoming {
                if repeat || !items.contains(&item) {
                    items.push(item);
                }
            }
            object.insert(last.clone(), Value::Array(items));
            return;
        }
    }
    match (object.get_mut(last), value) {
        (Some(Value::Array(present)), Value::Array(more)) => {
            for item in more {
                if !present.contains(&item) {
                    present.push(item);
                }
            }
        }
        (_, value) => {
            object.insert(last.clone(), value);
        }
    }
}

/// The values of a Keycloak attribute map entry.
fn attribute_values(attributes: &Map<String, Value>, name: &str) -> Vec<String> {
    match attributes.get(name) {
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Null => None,
                other => Some(other.to_string()),
            })
            .collect(),
        Some(Value::String(value)) => vec![value.clone()],
        _ => Vec::new(),
    }
}

impl Subject {
    /// A UserModel property.
    fn property(&self, name: &str) -> Option<String> {
        match name {
            "id" => Some(self.id.clone()),
            "username" => self.username.clone(),
            "email" => self.profile.email.clone(),
            "emailVerified" => self.profile.email_verified.map(|v| v.to_string()),
            "firstName" => self.profile.given_name.clone(),
            "lastName" => self.profile.family_name.clone(),
            // A disabled user gets no token.
            "enabled" => Some("true".into()),
            "createdTimestamp" => self.created_at.map(|at| at.to_string()),
            _ => None,
        }
    }

    /// The account's own value for the attribute names Keycloak's built-in
    /// mappers read, when no attribute by that name is stored.
    fn standard_attribute(&self, name: &str) -> Option<String> {
        let profile = &self.profile;
        let address = profile.address.clone().unwrap_or_default();
        match name {
            "username" | "email" | "firstName" | "lastName" => self.property(name),
            "middleName" => profile.middle_name.clone(),
            "nickname" => profile.nickname.clone(),
            "profile" => profile.profile.clone(),
            "picture" => profile.picture.clone(),
            "website" => profile.website.clone(),
            "gender" => profile.gender.clone(),
            "birthdate" => profile.birthdate.clone(),
            "zoneinfo" => profile.zoneinfo.clone(),
            "locale" => profile.locale.clone(),
            "phoneNumber" => profile.phone_number.clone(),
            "phoneNumberVerified" => profile.phone_number_verified.map(|v| v.to_string()),
            "street" => address.street_address,
            "locality" => address.locality,
            "region" => address.region,
            "postal_code" => address.postal_code,
            "country" => address.country,
            "formatted" => address.formatted,
            _ => None,
        }
        .filter(|value| !value.is_empty())
    }

    /// The user's own values of an attribute.
    fn own_attribute(&self, name: &str) -> Vec<String> {
        // `UserAdapter.getAttributeStream` returns `Stream.of(column)` for
        // these names, one element even when the column is null. A stored
        // attribute of the same name is not read.
        if matches!(name, "username" | "email" | "firstName" | "lastName") {
            return self
                .property(name)
                .filter(|value| !value.is_empty())
                .into_iter()
                .collect();
        }
        // Whether a number is verified is about the number beside it: both
        // come from the same place.
        let stored = if name == "phoneNumberVerified" {
            self.attributes.contains_key("phoneNumber") || self.profile.phone_number.is_none()
        } else {
            self.attributes.contains_key(name)
        };
        if stored {
            attribute_values(&self.attributes, name)
        } else {
            self.standard_attribute(name).into_iter().collect()
        }
    }

    /// `KeycloakModelUtils.resolveAttribute`: the user's values, else the
    /// first group's that has any (its parents' when it has none itself);
    /// with `aggregate`, all of them together.
    fn attribute(&self, name: &str, aggregate: bool) -> Vec<String> {
        // That column stream is never empty, so an empty account field still
        // keeps a group attribute out unless aggregate is on.
        if !aggregate && matches!(name, "username" | "email" | "firstName" | "lastName") {
            return self.own_attribute(name);
        }
        let mut values = self.own_attribute(name);
        if !values.is_empty() && !aggregate {
            return values;
        }
        for group in &self.groups {
            for attributes in &group.attributes {
                let found = attribute_values(attributes, name);
                if !aggregate && !found.is_empty() {
                    return found;
                }
                values.extend(found);
            }
        }
        let mut unique: Vec<String> = Vec::new();
        for value in values {
            if !unique.contains(&value) {
                unique.push(value);
            }
        }
        unique
    }
}

/// The mappers Keycloak gives a built-in client scope
/// (`OIDCLoginProtocolFactory.java`, `initBuiltIns` and
/// `createDefaultClientScopesImpl`).
pub fn builtin_mappers(scope: &str) -> Vec<ProtocolMapper> {
    const EVERYWHERE: &[&str] = &[IN_ACCESS, IN_ID, IN_USERINFO, IN_INTROSPECTION];
    const TOKENS: &[&str] = &[IN_ACCESS, IN_ID, IN_INTROSPECTION];
    const ACCESS: &[&str] = &[IN_ACCESS, IN_INTROSPECTION];
    let mapper = |name: &str, kind: &str, targets: &[&str], config: &[(&str, &str)]| {
        let mut all: BTreeMap<String, String> = targets
            .iter()
            .map(|key| (key.to_string(), "true".to_string()))
            .collect();
        all.extend(config.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        ProtocolMapper {
            id: Uuid::now_v7(),
            name: name.into(),
            protocol: OPENID_CONNECT.into(),
            protocol_mapper: kind.into(),
            config: all,
        }
    };
    let user = |kind: &str, name: &str, from: &str, claim: &str, json_type: &str| {
        mapper(
            name,
            kind,
            EVERYWHERE,
            &[
                (USER_ATTRIBUTE, from),
                (CLAIM_NAME, claim),
                (JSON_TYPE, json_type),
            ],
        )
    };
    let attribute = |name: &str, from: &str, claim: &str, json_type: &str| {
        user(
            "oidc-usermodel-attribute-mapper",
            name,
            from,
            claim,
            json_type,
        )
    };
    let property = |name: &str, from: &str, claim: &str, json_type: &str| {
        user(
            "oidc-usermodel-property-mapper",
            name,
            from,
            claim,
            json_type,
        )
    };
    let note = |name: &str, note: &str, claim: &str, json_type: &str, targets: &[&str]| {
        mapper(
            name,
            "oidc-usersessionmodel-note-mapper",
            targets,
            &[
                (SESSION_NOTE, note),
                (CLAIM_NAME, claim),
                (JSON_TYPE, json_type),
            ],
        )
    };
    match scope {
        "profile" => vec![
            mapper("full name", "oidc-full-name-mapper", EVERYWHERE, &[]),
            attribute("family name", "lastName", "family_name", "String"),
            attribute("given name", "firstName", "given_name", "String"),
            attribute("middle name", "middleName", "middle_name", "String"),
            attribute("nickname", "nickname", "nickname", "String"),
            attribute("username", "username", "preferred_username", "String"),
            attribute("profile", "profile", "profile", "String"),
            attribute("picture", "picture", "picture", "String"),
            attribute("website", "website", "website", "String"),
            attribute("gender", "gender", "gender", "String"),
            attribute("birthdate", "birthdate", "birthdate", "String"),
            attribute("zoneinfo", "zoneinfo", "zoneinfo", "String"),
            attribute("locale", "locale", "locale", "String"),
            attribute("updated at", "updatedAt", "updated_at", "long"),
        ],
        "email" => vec![
            attribute("email", "email", "email", "String"),
            property(
                "email verified",
                "emailVerified",
                "email_verified",
                "boolean",
            ),
        ],
        "address" => vec![mapper(
            "address",
            "oidc-address-mapper",
            EVERYWHERE,
            &[
                ("user.attribute.street", "street"),
                ("user.attribute.locality", "locality"),
                ("user.attribute.region", "region"),
                ("user.attribute.postal_code", "postal_code"),
                ("user.attribute.country", "country"),
                ("user.attribute.formatted", "formatted"),
            ],
        )],
        "phone" => vec![
            attribute("phone number", "phoneNumber", "phone_number", "String"),
            attribute(
                "phone number verified",
                "phoneNumberVerified",
                "phone_number_verified",
                "boolean",
            ),
        ],
        "roles" => vec![
            mapper(
                "realm roles",
                "oidc-usermodel-realm-role-mapper",
                ACCESS,
                &[
                    (USER_ATTRIBUTE, "foo"),
                    (CLAIM_NAME, "realm_access.roles"),
                    (JSON_TYPE, "String"),
                    (MULTIVALUED, "true"),
                ],
            ),
            mapper(
                "client roles",
                "oidc-usermodel-client-role-mapper",
                ACCESS,
                &[
                    (USER_ATTRIBUTE, "foo"),
                    (CLAIM_NAME, "resource_access.${client_id}.roles"),
                    (JSON_TYPE, "String"),
                    (MULTIVALUED, "true"),
                ],
            ),
            mapper(
                "audience resolve",
                "oidc-audience-resolve-mapper",
                ACCESS,
                &[],
            ),
        ],
        "web-origins" => vec![mapper(
            "allowed web origins",
            "oidc-allowed-origins-mapper",
            ACCESS,
            &[],
        )],
        "microprofile-jwt" => vec![
            attribute("upn", "username", "upn", "String"),
            mapper(
                "groups",
                "oidc-usermodel-realm-role-mapper",
                TOKENS,
                &[
                    (USER_ATTRIBUTE, "foo"),
                    (CLAIM_NAME, "groups"),
                    (JSON_TYPE, "String"),
                    (MULTIVALUED, "true"),
                ],
            ),
        ],
        "acr" => vec![mapper("acr loa level", "oidc-acr-mapper", TOKENS, &[])],
        "basic" => vec![
            note("auth_time", NOTE_AUTH_TIME, "auth_time", "long", TOKENS),
            mapper("sub", "oidc-sub-mapper", ACCESS, &[]),
        ],
        "service_account" => vec![
            note("Client ID", "client_id", "client_id", "String", TOKENS),
            note("Client Host", "clientHost", "clientHost", "String", TOKENS),
            note(
                "Client IP Address",
                "clientAddress",
                "clientAddress",
                "String",
                TOKENS,
            ),
        ],
        "organization" => vec![mapper(
            "organization",
            "oidc-organization-membership-mapper",
            TOKENS,
            &[
                (CLAIM_NAME, "organization"),
                (JSON_TYPE, "String"),
                (MULTIVALUED, "true"),
            ],
        )],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapper(kind: &str, config: &[(&str, &str)]) -> ProtocolMapper {
        ProtocolMapper {
            id: Uuid::now_v7(),
            name: "m".into(),
            protocol: OPENID_CONNECT.into(),
            protocol_mapper: kind.into(),
            config: config
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn access(kind: &str, config: &[(&str, &str)]) -> ProtocolMapper {
        let mut mapper = mapper(kind, config);
        mapper.config.insert(IN_ACCESS.into(), "true".into());
        mapper
    }

    fn attribute(claim: &str, json_type: &str, more: &[(&str, &str)]) -> ProtocolMapper {
        let mut config = vec![
            (USER_ATTRIBUTE, "a"),
            (CLAIM_NAME, claim),
            (JSON_TYPE, json_type),
        ];
        config.extend(more);
        access("oidc-usermodel-attribute-mapper", &config)
    }

    fn user(attributes: Value) -> Subject {
        Subject {
            id: "u1".into(),
            username: Some("ada".into()),
            attributes: attributes.as_object().cloned().unwrap_or_default(),
            ..Subject::default()
        }
    }

    fn run(mappers: &[ProtocolMapper], target: Target, subject: &Subject) -> Value {
        Value::Object(
            evaluate(
                mappers,
                target,
                &TokenClient::default(),
                subject,
                &SignIn::default(),
                (&RoleClaims::default()).into(),
                usize::MAX,
            )
            .claims,
        )
    }

    fn with_roles(mappers: &[ProtocolMapper], target: Target) -> Mapped {
        let roles = RoleClaims {
            realm: vec!["reader".into()],
            clients: BTreeMap::from([
                ("web".to_string(), vec!["admin".to_string()]),
                ("api.v1".to_string(), vec!["write".to_string()]),
            ]),
        };
        let client = TokenClient {
            client_id: "web".into(),
            known_audiences: vec!["api.v1".into()],
            ..TokenClient::default()
        };
        evaluate(
            mappers,
            target,
            &client,
            &Subject::default(),
            &SignIn::default(),
            (&roles).into(),
            usize::MAX,
        )
    }

    #[test]
    fn what_marks_a_token_as_partial_is_reserved() {
        for claim in ["downscoped", APPLIED_SCOPES, EXCHANGED] {
            assert!(is_reserved_claim(claim), "{claim}");
        }
    }

    #[test]
    fn a_mapper_past_the_limits_is_refused_and_skipped_when_stored() {
        let hardcoded = |claim: &str, value: &str, json_type: &str| {
            access(
                "oidc-hardcoded-claim-mapper",
                &[
                    (CLAIM_NAME, claim),
                    (CLAIM_VALUE, value),
                    (JSON_TYPE, json_type),
                ],
            )
        };
        let deep = |levels: usize| "[".repeat(levels) + &"]".repeat(levels);
        let path = |segments: usize| vec!["a"; segments].join(".");
        let long = "v".repeat(MAX_VALUE + 1);
        for (mapper, allowed) in [
            (hardcoded(&path(16), "v", "String"), true),
            (hardcoded(&path(17), "v", "String"), false),
            (hardcoded(&path(100_000), "v", "String"), false),
            (hardcoded(&"c".repeat(256), "v", "String"), true),
            (hardcoded(&"c".repeat(257), "v", "String"), false),
            (hardcoded("c", &long[1..], "String"), true),
            (hardcoded("c", &long, "String"), false),
            (hardcoded("c", &deep(16), "JSON"), true),
            (hardcoded("c", &deep(17), "JSON"), false),
            (hardcoded("c", &deep(400), "JSON"), false),
        ] {
            let name = mapper.config(CLAIM_NAME).unwrap().len();
            assert_eq!(validate(&mapper).is_ok(), allowed, "{name}");
            let claims = run(&[mapper], Target::Access, &Subject::default());
            assert_eq!(claims != json!({}), allowed, "{name}");
        }
        // A user's own value is held to the same depth.
        let of_user = attribute("c", "JSON", &[]);
        let subject = user(json!({ "a": [deep(17)] }));
        assert_eq!(run(&[of_user], Target::Access, &subject), json!({}));
        assert!(check_count(MAX_MAPPERS).is_ok());
        assert!(check_count(MAX_MAPPERS + 1).is_err());
    }

    #[test]
    fn claims_take_no_more_than_their_budget() {
        let subject = user(json!({ "a": ["x".repeat(500)] }));
        let mappers: Vec<ProtocolMapper> = (0..10)
            .map(|i| attribute(&format!("c{i}"), "String", &[]))
            .collect();
        let mapped = evaluate(
            &mappers,
            Target::Access,
            &TokenClient::default(),
            &subject,
            &SignIn::default(),
            (&RoleClaims::default()).into(),
            1200,
        );
        assert_eq!(mapped.claims.len(), 2);
        assert!(json_len(&Value::Object(mapped.claims)) <= 1200);
    }

    #[test]
    fn claim_paths_split_at_unescaped_dots() {
        assert_eq!(claim_path("a.b.c"), ["a", "b", "c"]);
        assert_eq!(claim_path(r"a\.b.c"), ["a.b", "c"]);
        assert_eq!(claim_path(r"a\\b"), [r"a\b"]);
    }

    #[test]
    fn attributes_convert_to_each_json_type() {
        let cases = [
            ("String", "7", json!("7")),
            ("long", "9000000000", json!(9_000_000_000_i64)),
            ("int", "7", json!(7)),
            ("boolean", "TRUE", json!(true)),
            ("boolean", "yes", json!(false)),
            ("JSON", r#"{"x":[1]}"#, json!({"x": [1]})),
        ];
        for (json_type, raw, expected) in cases {
            let claims = run(
                &[attribute("org.dept", json_type, &[])],
                Target::Access,
                &user(json!({"a": [raw, "ignored"]})),
            );
            assert_eq!(claims, json!({"org": {"dept": expected}}), "{json_type}");
        }
        // A single-valued claim leaves out what does not convert.
        // `Long.valueOf` and `Integer.valueOf` reject a surrounding space.
        for (json_type, raw) in [
            ("long", "x"),
            ("int", "9000000000"),
            ("JSON", "{"),
            ("int", " 7"),
            ("int", "7 "),
            ("long", " 9"),
            ("long", "9 "),
        ] {
            let claims = run(
                &[attribute("c", json_type, &[])],
                Target::Access,
                &user(json!({"a": [raw]})),
            );
            assert_eq!(claims, json!({}), "{json_type} {raw:?}");
        }
    }

    #[test]
    fn multivalued_attributes_are_lists_and_join_at_one_claim() {
        let all = attribute("c", "int", &[(MULTIVALUED, "true")]);
        // A value `Integer.valueOf` rejects stays in the list as null.
        let subject = user(json!({"a": ["8", " 7"]}));
        assert_eq!(
            run(std::slice::from_ref(&all), Target::Access, &subject),
            json!({"c": [8, null]})
        );
        let subject = user(json!({"a": [" 7"]}));
        assert_eq!(
            run(std::slice::from_ref(&all), Target::Access, &subject),
            json!({"c": [null]})
        );
        let subject = user(json!({"a": ["1", "2"]}));
        assert_eq!(
            run(&[all.clone(), all], Target::Access, &subject),
            json!({"c": [1, 2]})
        );
        // `"true".equals`: `TRUE` is not multivalued, so only the first value.
        let upper = attribute("c", "int", &[(MULTIVALUED, "TRUE")]);
        let subject = user(json!({"a": ["8", "9"]}));
        assert_eq!(
            run(std::slice::from_ref(&upper), Target::Access, &subject),
            json!({"c": 8})
        );
    }

    #[test]
    fn a_path_through_a_value_writes_nothing() {
        let subject = user(json!({"a": ["x"]}));
        assert_eq!(
            run(
                &[
                    attribute("c", "String", &[]),
                    attribute("c.d", "String", &[])
                ],
                Target::Access,
                &subject
            ),
            json!({"c": "x"})
        );
    }

    #[test]
    fn each_token_has_its_switch_with_keycloaks_defaults() {
        let subject = user(json!({"a": ["x"]}));
        let claims = |config: &[(&str, &str)], target| {
            let mut all = vec![(USER_ATTRIBUTE, "a"), (CLAIM_NAME, "c")];
            all.extend(config);
            run(
                &[mapper("oidc-usermodel-attribute-mapper", &all)],
                target,
                &subject,
            ) != json!({})
        };
        let targets = [
            Target::Access,
            Target::Id,
            Target::UserInfo,
            Target::Introspection,
        ];
        let on = |config: &[(&str, &str)]| targets.map(|t| claims(config, t));
        assert_eq!(on(&[]), [false, false, false, false]);
        // UserInfo follows the ID token, introspection the access token.
        assert_eq!(on(&[(IN_ID, "true")]), [false, true, true, false]);
        assert_eq!(on(&[(IN_ACCESS, "true")]), [true, false, false, true]);
        assert_eq!(
            on(&[(IN_ID, "true"), (IN_USERINFO, "false")]),
            [false, true, false, false]
        );
        assert_eq!(
            on(&[(IN_ACCESS, "false"), (IN_INTROSPECTION, "true")]),
            [false, false, false, true]
        );
    }

    #[test]
    fn group_attributes_fill_in_and_aggregate() {
        let mut subject = user(json!({}));
        let level = |v: &str| json!({"a": [v]}).as_object().cloned().unwrap_or_default();
        subject.groups = vec![GroupMembership {
            name: "child".into(),
            path: "/parent/child".into(),
            attributes: vec![level("child"), level("parent")],
        }];
        let plain = attribute("c", "String", &[(MULTIVALUED, "true")]);
        let all = attribute("c", "String", &[(MULTIVALUED, "true"), (AGGREGATE, "true")]);
        assert_eq!(
            run(std::slice::from_ref(&plain), Target::Access, &subject),
            json!({"c": ["child"]})
        );
        subject.attributes = level("own");
        assert_eq!(
            run(&[plain], Target::Access, &subject),
            json!({"c": ["own"]})
        );
        assert_eq!(
            run(&[all], Target::Access, &subject),
            json!({"c": ["own", "child", "parent"]})
        );
        let groups = |full: &str| {
            access(
                "oidc-group-membership-mapper",
                &[(CLAIM_NAME, "groups"), (FULL_PATH, full)],
            )
        };
        assert_eq!(
            run(&[groups("true")], Target::Access, &subject),
            json!({"groups": ["/parent/child"]})
        );
        assert_eq!(
            run(&[groups("false")], Target::Access, &subject),
            json!({"groups": ["child"]})
        );
        let omitted = access("oidc-group-membership-mapper", &[(CLAIM_NAME, "groups")]);
        assert_eq!(
            run(&[omitted], Target::Access, &subject),
            json!({"groups": ["child"]})
        );
        for stored in ["", "TRUE"] {
            assert_eq!(
                run(&[groups(stored)], Target::Access, &subject),
                json!({"groups": ["child"]}),
                "{stored:?}"
            );
        }
    }

    #[test]
    fn role_mappers_run_after_hardcoded_and_renamed_roles() {
        let mut mappers = builtin_mappers("roles");
        mappers.push(mapper("oidc-hardcoded-role-mapper", &[(ROLE, "extra")]));
        mappers.push(mapper("oidc-hardcoded-role-mapper", &[(ROLE, "crm.agent")]));
        mappers.push(mapper(
            "oidc-role-name-mapper",
            &[(ROLE, "reader"), (NEW_ROLE_NAME, "web.viewer")],
        ));
        let mapped = with_roles(&mappers, Target::Access);
        assert_eq!(
            Value::Object(mapped.claims),
            json!({
                "realm_access": {"roles": ["extra"]},
                "resource_access": {
                    "api.v1": {"roles": ["write"]},
                    "crm": {"roles": ["agent"]},
                    "web": {"roles": ["admin", "viewer"]},
                }
            })
        );
        // The client itself is not one of its audiences.
        assert_eq!(mapped.audiences, ["api.v1", "crm"]);
        // Roles are not in the ID token unless a mapper puts them there.
        assert!(with_roles(&mappers, Target::Id).claims.is_empty());
    }

    #[test]
    fn role_mappers_prefix_and_pick_a_client() {
        let roles = access(
            "oidc-usermodel-client-role-mapper",
            &[
                (CLAIM_NAME, "roles"),
                (MULTIVALUED, "true"),
                (CLIENT_ROLE_PREFIX, "${client_id}:"),
            ],
        );
        assert_eq!(
            Value::Object(with_roles(&[roles], Target::Access).claims),
            json!({"roles": ["api.v1:write", "web:admin"]})
        );
        let one = access(
            "oidc-usermodel-client-role-mapper",
            &[
                (CLAIM_NAME, "roles"),
                (MULTIVALUED, "true"),
                (ROLE_CLIENT_ID, "web"),
            ],
        );
        assert_eq!(
            Value::Object(with_roles(&[one], Target::Access).claims),
            json!({"roles": ["admin"]})
        );
    }

    #[test]
    fn audiences_are_known_clients_or_custom() {
        let audience = |key: &str, value: &str| access("oidc-audience-mapper", &[(key, value)]);
        let mapped = with_roles(
            &[
                audience(CLIENT_AUDIENCE, "api.v1"),
                audience(CLIENT_AUDIENCE, "gone"),
                audience(CUSTOM_AUDIENCE, "https://x.example"),
            ],
            Target::Access,
        );
        assert_eq!(mapped.audiences, ["api.v1", "https://x.example"]);
    }

    #[test]
    fn an_empty_client_audience_does_not_fall_back() {
        let empty = access(
            "oidc-audience-mapper",
            &[
                (CLIENT_AUDIENCE, ""),
                (CUSTOM_AUDIENCE, "https://custom.example.test"),
            ],
        );
        let blank = access(
            "oidc-audience-mapper",
            &[
                (CLIENT_AUDIENCE, "   "),
                (CUSTOM_AUDIENCE, "https://custom.example.test"),
            ],
        );
        assert!(with_roles(&[empty], Target::Access).audiences.is_empty());
        assert!(with_roles(&[blank], Target::Access).audiences.is_empty());
    }

    #[test]
    fn an_admin_api_audience_is_the_realm_admin_url() {
        let issuer = "https://id.example.test/realms/acme";
        let url = "https://id.example.test/admin/realms/acme";
        assert_eq!(admin_api_audience(issuer, "acme"), url);
        assert_eq!(admin_api_audience(&format!("{issuer}/"), "acme"), url);
        let on = access(
            "oidc-admin-api-audience-mapper",
            &[
                (IN_INTROSPECTION, "true"),
                ("id.token.claim", "true"),
                ("lightweight.claim", "true"),
            ],
        );
        assert_eq!(validate(&on), Ok(()));
        let client = TokenClient {
            admin_api_audience: Some(url.into()),
            ..TokenClient::default()
        };
        let run_at = |mappers: &[ProtocolMapper], target: Target| {
            evaluate(
                mappers,
                target,
                &client,
                &Subject::default(),
                &SignIn::default(),
                (&RoleClaims::default()).into(),
                usize::MAX,
            )
        };
        assert_eq!(
            run_at(std::slice::from_ref(&on), Target::Access).audiences,
            [url]
        );
        assert_eq!(
            run_at(std::slice::from_ref(&on), Target::Introspection).audiences,
            [url]
        );
        assert!(run_at(std::slice::from_ref(&on), Target::Id)
            .audiences
            .is_empty());
        assert!(run_at(&[on], Target::UserInfo).audiences.is_empty());
        let intro_only = mapper(
            "oidc-admin-api-audience-mapper",
            &[(IN_ACCESS, "false"), (IN_INTROSPECTION, "true")],
        );
        assert!(run_at(std::slice::from_ref(&intro_only), Target::Access)
            .audiences
            .is_empty());
        assert_eq!(
            run_at(&[intro_only], Target::Introspection).audiences,
            [url]
        );
        assert!(run_at(
            &[mapper("oidc-admin-api-audience-mapper", &[])],
            Target::Access
        )
        .audiences
        .is_empty());
    }

    #[test]
    fn no_mapper_writes_a_claim_the_server_relies_on() {
        for claim in RESERVED_CLAIMS {
            let mapper = attribute(claim, "String", &[]);
            assert!(validate(&mapper).is_err(), "{claim} was accepted");
            // Nor one below it, nor when it got stored anyway.
            let below = attribute(&format!("{claim}.x"), "String", &[]);
            assert!(validate(&below).is_err(), "{claim}.x was accepted");
            let subject = user(json!({"a": ["forged"]}));
            assert_eq!(run(&[mapper, below], Target::Access, &subject), json!({}));
        }
        for claim in ["realm_access.roles", "resource_access.web.roles", r"iss"] {
            let mapper = attribute(claim, "String", &[(MULTIVALUED, "true")]);
            assert!(validate(&mapper).is_err(), "{claim} was accepted");
        }
        // Escaping does not get around it.
        assert!(validate(&attribute(r"\iss", "String", &[])).is_err());
        // Another client's name cannot redirect a role mapper elsewhere.
        assert_eq!(claim_path(&escape("a.b")), ["a.b"]);
    }

    #[test]
    fn mappers_without_an_effect_here_are_refused() {
        let refused = [
            mapper("oidc-script-based-protocol-mapper", &[]),
            mapper("oidc-sha256-pairwise-sub-mapper", &[]),
            mapper("saml-role-list-mapper", &[]),
            mapper("made-up", &[]),
            mapper("oidc-usermodel-attribute-mapper", &[(CLAIM_NAME, "c")]),
            mapper("oidc-usermodel-attribute-mapper", &[(USER_ATTRIBUTE, "a")]),
            mapper(
                "oidc-usermodel-property-mapper",
                &[(CLAIM_NAME, "c"), (USER_ATTRIBUTE, "shoeSize")],
            ),
            mapper(
                "oidc-usersessionmodel-note-mapper",
                &[(CLAIM_NAME, "c"), (SESSION_NOTE, "FEDERATED_ACCESS_TOKEN")],
            ),
            mapper("oidc-audience-mapper", &[]),
            mapper("oidc-sub-mapper", &[(IN_ACCESS, "false")]),
            attribute("c", "decimal", &[]),
            attribute("a..b", "String", &[]),
            ProtocolMapper {
                protocol: "saml".into(),
                ..attribute("c", "String", &[])
            },
        ];
        for mapper in refused {
            assert!(validate(&mapper).is_err(), "accepted {mapper:?}");
        }
        for note in [
            IDENTITY_PROVIDER,
            IDENTITY_PROVIDER_IDENTITY,
            IMPERSONATOR_CLIENT,
        ] {
            let accepted = mapper(
                "oidc-usersessionmodel-note-mapper",
                &[(CLAIM_NAME, "c"), (SESSION_NOTE, note)],
            );
            assert!(validate(&accepted).is_ok(), "{note}");
            assert!(is_session_note(note));
        }
        assert!(!is_session_note("FEDERATED_ACCESS_TOKEN"));
        assert!(!is_session_note("IMPERSONATOR_ID"));
        assert!(!is_session_note("IMPERSONATOR_USERNAME"));
        let extra = mapper(
            "oidc-usersessionmodel-note-mapper",
            &[
                (CLAIM_NAME, "c"),
                (SESSION_NOTE, "client_request_param_custom"),
            ],
        );
        assert!(validate(&extra).is_ok());
        assert!(is_session_note("client_request_param_custom"));
        assert!(is_client_request_param("client_request_param_custom"));
        assert!(!is_session_note("client_request_param_"));
        assert!(!is_client_request_param("client_request_param_"));
        assert!(!is_session_note("client_request_param"));
    }

    #[test]
    fn the_token_response_switch_is_exactly_true() {
        let subject = user(json!({"a": ["forged"]}));
        let on = mapper(
            "oidc-hardcoded-claim-mapper",
            &[
                (CLAIM_NAME, "department"),
                (CLAIM_VALUE, "eng"),
                (JSON_TYPE, "String"),
                (IN_ACCESS, "false"),
                (IN_TOKEN_RESPONSE, "true"),
            ],
        );
        assert!(validate(&on).is_ok());
        assert_eq!(
            run(std::slice::from_ref(&on), Target::TokenResponse, &subject)["department"],
            "eng"
        );
        assert!(run(&[on], Target::Access, &subject)
            .as_object()
            .unwrap()
            .get("department")
            .is_none());
        for stored in ["false", "TRUE", "yes"] {
            let off = mapper(
                "oidc-hardcoded-claim-mapper",
                &[
                    (CLAIM_NAME, "department"),
                    (CLAIM_VALUE, "eng"),
                    (JSON_TYPE, "String"),
                    (IN_TOKEN_RESPONSE, stored),
                ],
            );
            assert!(
                run(&[off], Target::TokenResponse, &subject)
                    .as_object()
                    .unwrap()
                    .is_empty(),
                "{stored}"
            );
        }
        let absent = mapper(
            "oidc-hardcoded-claim-mapper",
            &[
                (CLAIM_NAME, "department"),
                (CLAIM_VALUE, "eng"),
                (JSON_TYPE, "String"),
            ],
        );
        assert!(run(&[absent], Target::TokenResponse, &subject)
            .as_object()
            .unwrap()
            .is_empty());
        let flagged = attribute("c", "String", &[(IN_TOKEN_RESPONSE, "true")]);
        assert!(validate(&flagged).is_ok());
        assert!(run(
            std::slice::from_ref(&flagged),
            Target::TokenResponse,
            &subject
        )
        .as_object()
        .unwrap()
        .get("c")
        .is_none());
        assert_eq!(run(&[flagged], Target::Access, &subject)["c"], "forged");
        let reserved = mapper(
            "oidc-hardcoded-claim-mapper",
            &[
                (CLAIM_NAME, "access_token"),
                (CLAIM_VALUE, "nope"),
                (JSON_TYPE, "String"),
                (IN_TOKEN_RESPONSE, "true"),
            ],
        );
        assert!(validate(&reserved).is_ok());
        assert!(run(&[reserved], Target::TokenResponse, &subject)
            .as_object()
            .unwrap()
            .is_empty());
        let note = mapper(
            "oidc-usersessionmodel-note-mapper",
            &[
                (CLAIM_NAME, "from"),
                (SESSION_NOTE, "client_id"),
                (IN_ACCESS, "false"),
                (IN_TOKEN_RESPONSE, "true"),
            ],
        );
        let sign_in = SignIn {
            notes: BTreeMap::from([("client_id".into(), "web".into())]),
            ..SignIn::default()
        };
        let response = evaluate(
            std::slice::from_ref(&note),
            Target::TokenResponse,
            &TokenClient::default(),
            &subject,
            &sign_in,
            (&RoleClaims::default()).into(),
            usize::MAX,
        );
        assert_eq!(response.claims.get("from"), Some(&json!("web")));
        let access = evaluate(
            &[note],
            Target::Access,
            &TokenClient::default(),
            &subject,
            &sign_in,
            (&RoleClaims::default()).into(),
            usize::MAX,
        );
        assert!(access.claims.get("from").is_none());
    }

    #[test]
    fn a_pairwise_mapper_keeps_its_salt_and_sets_sub() {
        let body = |config: Value| {
            json!({
                "name": "pairwise",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-sha256-pairwise-sub-mapper",
                "config": config
            })
        };
        let kept = ProtocolMapper::parse(&body(json!({
            "pairwiseSubAlgorithmSalt": "salt-0123456789abcdef",
            "sectorIdentifierUri": "https://app.example.test/sector.json"
        })))
        .unwrap();
        assert_eq!(kept.config(PAIRWISE_SALT), Some("salt-0123456789abcdef"));
        let generated = ProtocolMapper::parse(&body(json!({
            "sectorIdentifierUri": "https://App.Example.Test/sector.json"
        })))
        .unwrap();
        let salt = generated.config(PAIRWISE_SALT).unwrap();
        assert!(Uuid::parse_str(salt).is_ok(), "{salt}");
        assert!(ProtocolMapper::parse(&body(json!({
            "pairwiseSubAlgorithmSalt": "salt",
            "sectorIdentifierUri": "not a uri"
        })))
        .is_err());

        let local = "6f1c3b0e-2d4a-4c8e-9b7f-1a2b3c4d5e6f";
        let subject = Subject {
            id: local.into(),
            ..Subject::default()
        };
        let client = TokenClient {
            redirect_uris: vec!["https://web.example.test/cb".into()],
            ..TokenClient::default()
        };
        let expected = "f4aa5950-c926-304b-b32e-1c57201ae990";
        for target in [
            Target::Access,
            Target::Id,
            Target::UserInfo,
            Target::Introspection,
        ] {
            let mapped = evaluate(
                std::slice::from_ref(&kept),
                target,
                &client,
                &subject,
                &SignIn::default(),
                (&RoleClaims::default()).into(),
                usize::MAX,
            );
            assert_eq!(mapped.subject.as_deref(), Some(expected), "{target:?}");
            assert!(mapped.claims.get("sub").is_none());
        }
        assert_eq!(
            pairwise_subject(std::slice::from_ref(&kept), &client, local).as_deref(),
            Some(expected)
        );
        assert!(accepts_pairwise_sub(
            std::slice::from_ref(&kept),
            &client,
            local,
            expected
        ));
        assert!(!accepts_pairwise_sub(
            std::slice::from_ref(&kept),
            &client,
            local,
            local
        ));

        let redirects = ProtocolMapper::parse(&body(json!({
            "pairwiseSubAlgorithmSalt": "salt-0123456789abcdef"
        })))
        .unwrap();
        let one_host = TokenClient {
            redirect_uris: vec![
                "https://app.example.test/cb".into(),
                "https://APP.example.test/other".into(),
            ],
            ..TokenClient::default()
        };
        assert_eq!(
            pairwise_subject(std::slice::from_ref(&redirects), &one_host, local).as_deref(),
            Some(expected)
        );
        let relative = TokenClient {
            redirect_uris: vec!["/cb".into()],
            root_url: Some("https://app.example.test".into()),
            ..TokenClient::default()
        };
        assert_eq!(
            pairwise_subject(std::slice::from_ref(&redirects), &relative, local).as_deref(),
            Some(expected)
        );
        let split = TokenClient {
            redirect_uris: vec![
                "https://app.example.test/cb".into(),
                "https://other.example.test/cb".into(),
            ],
            ..TokenClient::default()
        };
        assert_eq!(pairwise_subject(&[redirects], &split, local), None);
        assert_eq!(pairwise_subject(&[kept], &client, ""), None);
    }

    #[test]
    fn built_in_mappers_are_valid_and_carry_the_standard_claims() {
        for scope in [
            "profile",
            "email",
            "address",
            "phone",
            "roles",
            "web-origins",
            "microprofile-jwt",
            "acr",
            "basic",
            "service_account",
            "organization",
        ] {
            let mappers = builtin_mappers(scope);
            assert!(!mappers.is_empty(), "{scope}");
            for mapper in mappers {
                assert_eq!(validate(&mapper), Ok(()), "{scope}: {mapper:?}");
            }
        }
        assert!(builtin_mappers("offline_access").is_empty());
        let mut subject = user(json!({"nickname": ["countess"]}));
        subject.profile = UserProfile {
            given_name: Some("Ada".into()),
            family_name: Some("Lovelace".into()),
            email: Some("ada@example.test".into()),
            email_verified: Some(true),
            nickname: Some("not this one".into()),
            ..UserProfile::default()
        };
        let mut mappers = builtin_mappers("profile");
        mappers.extend(builtin_mappers("email"));
        assert_eq!(
            run(&mappers, Target::Id, &subject),
            json!({
                "name": "Ada Lovelace",
                "given_name": "Ada",
                "family_name": "Lovelace",
                "nickname": "countess",
                "preferred_username": "ada",
                "email": "ada@example.test",
                "email_verified": true,
            })
        );
    }

    #[test]
    fn a_display_name_is_not_the_full_name_claim() {
        let mut subject = user(json!({}));
        subject.profile.name = Some("Shown Name".into());
        let claims = run(&builtin_mappers("profile"), Target::Id, &subject);
        assert!(claims.get("name").is_none(), "{claims}");

        subject.profile.given_name = Some("Ada".into());
        subject.profile.family_name = Some("Lovelace".into());
        let claims = run(&builtin_mappers("profile"), Target::Access, &subject);
        assert_eq!(claims["name"], "Ada Lovelace");
    }

    #[test]
    fn a_phone_number_and_its_verification_come_from_one_place() {
        let mut subject = user(json!({"phoneNumberVerified": ["true"]}));
        subject.profile.phone_number = Some("+5511999990000".into());
        subject.profile.phone_number_verified = Some(false);
        assert_eq!(
            run(&builtin_mappers("phone"), Target::Id, &subject),
            json!({"phone_number": "+5511999990000", "phone_number_verified": false})
        );
    }

    #[test]
    fn sign_in_claims_come_from_the_server() {
        let mut mappers = builtin_mappers("acr");
        mappers.extend(builtin_mappers("basic"));
        mappers.push(access("oidc-amr-mapper", &[]));
        mappers.push(access("oidc-session-state-mapper", &[]));
        mappers.push(access("oidc-nonce-backwards-compatible-mapper", &[]));
        let sign_in = SignIn {
            auth_time: Some(1_700_000_000),
            acr: Some("1".into()),
            amr: Some(vec!["pwd".into()]),
            session_id: Some("s".into()),
            nonce: Some("n".into()),
            ..SignIn::default()
        };
        let mapped = evaluate(
            &mappers,
            Target::Access,
            &TokenClient::default(),
            &Subject::default(),
            &sign_in,
            (&RoleClaims::default()).into(),
            usize::MAX,
        );
        assert_eq!(
            Value::Object(mapped.claims),
            json!({"auth_time": 1_700_000_000, "acr": "1", "amr": ["pwd"],
                   "session_state": "s", "nonce": "n"})
        );
    }

    #[test]
    fn session_state_reaches_userinfo_with_the_same_switch_as_keycloak() {
        let sign_in = SignIn {
            session_id: Some("s".into()),
            nonce: Some("n".into()),
            ..SignIn::default()
        };
        let held = RoleClaims::default();
        let roles = TokenRoles::from(&held);
        let userinfo = |mapper: ProtocolMapper| {
            evaluate(
                &[mapper],
                Target::UserInfo,
                &TokenClient::default(),
                &Subject::default(),
                &sign_in,
                roles,
                usize::MAX,
            )
        };
        let on = userinfo(mapper(
            "oidc-session-state-mapper",
            &[(IN_ACCESS, "true"), (IN_ID, "true"), (IN_USERINFO, "true")],
        ));
        assert_eq!(on.claims.get("session_state"), Some(&json!("s")));
        let followed = userinfo(mapper("oidc-session-state-mapper", &[(IN_ID, "true")]));
        assert_eq!(followed.claims.get("session_state"), Some(&json!("s")));
        let off = userinfo(mapper(
            "oidc-session-state-mapper",
            &[(IN_ID, "true"), (IN_USERINFO, "false")],
        ));
        assert!(off.claims.get("session_state").is_none());
        let nonce = userinfo(mapper(
            "oidc-nonce-backwards-compatible-mapper",
            &[(IN_USERINFO, "true")],
        ));
        assert!(nonce.claims.get("nonce").is_none());
    }

    #[test]
    fn older_exports_get_the_switches_keycloak_shows() {
        let effective = mapper(
            "oidc-usermodel-attribute-mapper",
            &[(IN_ID, "true"), (IN_ACCESS, "false")],
        )
        .effective();
        assert_eq!(effective.config[IN_USERINFO], "true");
        assert_eq!(effective.config[IN_INTROSPECTION], "false");
        let origins = mapper("oidc-allowed-origins-mapper", &[]).effective();
        assert_eq!(origins.config[IN_ACCESS], "true");
        assert_eq!(origins.config[IN_INTROSPECTION], "true");
    }

    #[test]
    fn older_mappers_keep_introspection_when_only_the_access_switch_is_false() {
        let mut held = RoleClaims::default();
        held.clients.insert("api".into(), vec!["call".into()]);
        let roles = TokenRoles::from(&held);
        let client = TokenClient {
            client_id: "web".into(),
            allowed_origins: vec!["https://app.example.test".into()],
            ..TokenClient::default()
        };
        let seen = |kind: &str, config: &[(&str, &str)], target: Target| {
            evaluate(
                &[mapper(kind, config)],
                target,
                &client,
                &Subject::default(),
                &SignIn::default(),
                roles,
                usize::MAX,
            )
        };
        let absent = [(IN_ACCESS, "false")];
        let off = [(IN_ACCESS, "false"), (IN_INTROSPECTION, "false")];
        let resolve = "oidc-audience-resolve-mapper";
        assert_eq!(
            seen(resolve, &absent, Target::Introspection).audiences,
            ["api"]
        );
        assert!(seen(resolve, &absent, Target::Access).audiences.is_empty());
        assert!(seen(resolve, &off, Target::Introspection)
            .audiences
            .is_empty());
        let origins = "oidc-allowed-origins-mapper";
        assert_eq!(
            seen(origins, &absent, Target::Introspection).claims["allowed-origins"],
            json!(["https://app.example.test"])
        );
        assert!(seen(origins, &absent, Target::Access)
            .claims
            .get("allowed-origins")
            .is_none());
        assert!(seen(origins, &off, Target::Introspection)
            .claims
            .get("allowed-origins")
            .is_none());
        let shown = mapper(resolve, &absent).effective();
        assert_eq!(shown.config[IN_ACCESS], "false");
        assert_eq!(shown.config[IN_INTROSPECTION], "true");
        assert_eq!(
            mapper(origins, &absent).effective().config[IN_INTROSPECTION],
            "true"
        );
    }

    #[test]
    fn organization_scope_forms_do_not_mix() {
        let asked = [
            "openid".into(),
            "organization:acme".into(),
            "organization:other".into(),
        ];
        let form = classify_organization_scope(&asked, "organization").unwrap();
        assert_eq!(
            form,
            Some(OrganizationScopeForm::Specific(vec![
                "acme".into(),
                "other".into()
            ]))
        );
        assert_eq!(
            classify_organization_scope(&["organization:*".into()], "organization").unwrap(),
            Some(OrganizationScopeForm::All)
        );
        assert_eq!(
            classify_organization_scope(&["organization".into()], "organization").unwrap(),
            Some(OrganizationScopeForm::Any)
        );
        assert_eq!(
            classify_organization_scope(
                &["organization".into(), "organization:*".into()],
                "organization"
            ),
            Err(OrganizationScopeRefusal::Mixed)
        );
        assert_eq!(
            classify_organization_scope(&["reports:read".into()], "organization").unwrap(),
            None
        );
        assert_eq!(
            classify_organization_scope(&["organization:".into()], "organization").unwrap(),
            None
        );
    }

    fn on(kind: &str, config: &[(&str, &str)]) -> ProtocolMapper {
        let mut mapper = mapper(kind, config);
        for (key, value) in [
            (IN_ACCESS, "true"),
            (IN_ID, "true"),
            (IN_INTROSPECTION, "true"),
        ] {
            mapper.config.entry(key.into()).or_insert(value.into());
        }
        mapper
    }

    #[test]
    fn parameterized_scope_mappers_write_the_grant() {
        let label = on(
            PARAMETERIZED_SCOPE,
            &[(CLAIM_NAME, "label"), (JSON_TYPE, "String")],
        );
        let mut quiet = on(
            PARAMETERIZED_SCOPE,
            &[(CLAIM_NAME, "quiet"), (JSON_TYPE, "String")],
        );
        quiet.config.insert(IN_ID.into(), "false".into());
        quiet.config.insert(IN_INTROSPECTION.into(), "false".into());
        let stolen = on(
            PARAMETERIZED_USER_PROPERTY,
            &[
                (CLAIM_NAME, "stolen"),
                (USER_ATTRIBUTE, "department"),
                (JSON_TYPE, "String"),
            ],
        );
        let flag = on(
            PARAMETERIZED_SCOPE,
            &[(CLAIM_NAME, "flag"), (JSON_TYPE, "boolean")],
        );
        let heard = on(PARAMETERIZED_AUDIENCE, &[]);
        let actor = on(
            PARAMETERIZED_CLIENT_SUB,
            &[(CLAIM_NAME, "actor"), (JSON_TYPE, "String")],
        );
        let hidden = on(
            PARAMETERIZED_USER_PROPERTY,
            &[
                (CLAIM_NAME, "hidden"),
                (USER_ATTRIBUTE, "department"),
                (JSON_TYPE, "String"),
            ],
        );
        let seen = on(
            PARAMETERIZED_USER_PROPERTY,
            &[
                (CLAIM_NAME, "seen"),
                (USER_ATTRIBUTE, "department"),
                (JSON_TYPE, "String"),
            ],
        );
        for mapper in [
            &label, &quiet, &stolen, &flag, &heard, &actor, &hidden, &seen,
        ] {
            assert_eq!(validate(mapper), Ok(()));
        }
        assert!(validate(&on(PARAMETERIZED_USER_PROPERTY, &[(CLAIM_NAME, "seen")])).is_err());

        let bob = Subject {
            attributes: json!({ "department": ["press"] })
                .as_object()
                .cloned()
                .unwrap_or_default(),
            ..Subject::default()
        };
        let client = TokenClient {
            parameterized: vec![
                ParameterizedGrant {
                    mapper_ids: vec![label.id, quiet.id, stolen.id],
                    scope_type: "string".into(),
                    repeatable: true,
                    allow_user_data: true,
                    values: vec!["west".into(), "east".into()],
                    users: vec![Some(bob.clone())],
                },
                ParameterizedGrant {
                    mapper_ids: vec![flag.id],
                    scope_type: "boolean".into(),
                    repeatable: false,
                    values: vec!["TRUE".into(), "false".into()],
                    ..ParameterizedGrant::default()
                },
                ParameterizedGrant {
                    mapper_ids: vec![heard.id],
                    scope_type: "string".into(),
                    values: vec!["https://api.example.test".into()],
                    ..ParameterizedGrant::default()
                },
                ParameterizedGrant {
                    mapper_ids: vec![actor.id],
                    scope_type: "string".into(),
                    values: vec!["robot".into(), "missing".into()],
                    ..ParameterizedGrant::default()
                },
                ParameterizedGrant {
                    mapper_ids: vec![hidden.id],
                    scope_type: "username".into(),
                    values: vec!["bob".into()],
                    users: vec![Some(bob.clone())],
                    ..ParameterizedGrant::default()
                },
                ParameterizedGrant {
                    mapper_ids: vec![seen.id],
                    scope_type: "username".into(),
                    repeatable: false,
                    allow_user_data: true,
                    values: vec!["bob".into()],
                    users: vec![Some(bob)],
                },
            ],
            service_account_subs: BTreeMap::from([("robot".into(), "sa-robot".into())]),
            ..TokenClient::default()
        };
        let mappers = [label, quiet, stolen, flag, heard, actor, hidden, seen];
        let run = |target: Target| {
            evaluate(
                &mappers,
                target,
                &client,
                &Subject::default(),
                &SignIn::default(),
                (&RoleClaims::default()).into(),
                usize::MAX,
            )
        };
        let access = run(Target::Access);
        assert_eq!(access.claims["label"], json!(["west", "east"]));
        assert_eq!(access.claims["quiet"], json!(["west", "east"]));
        assert_eq!(access.claims["flag"], json!(true));
        assert!(access.claims.get("stolen").is_none());
        assert_eq!(access.audiences, ["https://api.example.test"]);
        assert_eq!(access.claims["actor"], json!("sa-robot"));
        assert!(access.claims.get("hidden").is_none());
        assert_eq!(access.claims["seen"], json!("press"));

        let id = run(Target::Id);
        assert_eq!(id.claims["label"], json!(["west", "east"]));
        assert!(id.claims.get("quiet").is_none());
        assert_eq!(id.claims["seen"], json!("press"));
        assert_eq!(id.audiences, ["https://api.example.test"]);

        let introspection = run(Target::Introspection);
        assert_eq!(introspection.claims["label"], json!(["west", "east"]));
        assert!(introspection.claims.get("quiet").is_none());
        assert_eq!(introspection.claims["actor"], json!("sa-robot"));

        let userinfo = run(Target::UserInfo);
        assert!(userinfo.claims.is_empty());
        assert!(userinfo.audiences.is_empty());
    }
}
