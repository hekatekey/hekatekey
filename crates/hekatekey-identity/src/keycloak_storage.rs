//! Storage of the Keycloak-compatible surface: realms, client ids, roles and
//! their composites, client scopes, attributes.
//!
//! A backend may leave this port out ([`crate::storage::Storage::keycloak`]
//! is optional); the server then mounts no Keycloak route.

use std::collections::{BTreeMap, HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde::Deserialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::protocol_mapper::{ProtocolMapper, Subject};
use crate::refresh::RefreshPolicy;
use crate::role::Role;
use crate::session::SessionRule;
use crate::session_lifetimes::ClientLifetimes;
use crate::signing_key::SealedPrivateKey;

/// Realm document field holding the ordered list of default group UUID strings
/// that newly created users are automatically enrolled into.
pub const DEFAULT_GROUPS_DOC_FIELD: &str = "_hkDefaultGroups";

/// Realm document field holding Keycloak sub-organizations inside a realm.
pub const ORGANIZATIONS_DOC_FIELD: &str = "_hkOrganizations";

/// Maximum number of default groups per realm.
pub const MAX_DEFAULT_GROUPS: usize = 64;

/// Which sessions of an organization to list or count, as of `now`.
#[derive(Clone, Copy, Debug)]
pub struct SessionQuery<'a> {
    pub org_id: Uuid,
    /// Only this user's.
    pub user_id: Option<Uuid>,
    /// Only the one with this [`crate::admin::session_ref`].
    pub reference: Option<Uuid>,
    /// Only those this client signed in with.
    pub client_id: Option<&'a str>,
    pub now: DateTime<Utc>,
}

/// Part of a list of sessions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionPage {
    pub first: u32,
    /// `None`: all the rest.
    pub max: Option<u32>,
}

/// What is in force now for the offline access of one client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRefreshPolicy {
    pub client_id: String,
    pub policy: RefreshPolicy,
}

/// A session as Keycloak lists it: a user's sign-in, or the offline access
/// given in one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeycloakSession {
    /// A bearer credential: show [`crate::admin::session_ref`] instead.
    pub session_id: Uuid,
    pub user_id: Uuid,
    /// The user's name in the organization.
    pub username: String,
    pub ip_address: Option<String>,
    pub started_at: DateTime<Utc>,
    /// Of offline access, by the client asked for when one was.
    pub last_access_at: DateTime<Utc>,
    pub remember_me: bool,
    /// The ids of the clients signed in to, in order.
    pub clients: Vec<String>,
}

/// The custom Keycloak roles a member holds, directly, through a group or
/// one of its parent groups, and through composites, expanded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleClaims {
    /// Realm role names, sorted.
    pub realm: Vec<String>,
    /// Keycloak `clientId` (the Hekatekey id for a client without one) to
    /// role names, sorted.
    pub clients: BTreeMap<String, Vec<String>>,
}

/// A client scope: its id, name and the rest of its representation.
#[derive(Clone, Debug, PartialEq)]
pub struct ClientScopeRow {
    pub scope_id: Uuid,
    pub name: String,
    pub representation: Value,
}

impl ClientScopeRow {
    /// `ClientScopeModel.getProtocol`.
    pub fn protocol(&self) -> Option<&str> {
        self.representation.get("protocol").and_then(Value::as_str)
    }

    /// One string attribute (`ClientScopeModel.getAttribute`).
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.representation
            .get("attributes")
            .and_then(Value::as_object)
            .and_then(|attributes| attributes.get(name))
            .and_then(Value::as_str)
    }
}

/// `ClientScopeModel.isIncludeInOpenIDProviderMetadata`: on unless the
/// attribute is present and is not `true` (Java `Boolean.parseBoolean`,
/// which accepts only that word, in either case).
pub fn include_in_provider_metadata(value: Option<&str>) -> bool {
    value.is_none_or(|value| value.eq_ignore_ascii_case("true"))
}

/// `OrderedModel.OrderedModelComparator.parseOrder`: a missing or
/// non-numeric `gui.order` sorts as 10000. A number that does not fit in
/// `i32` is non-numeric, as Java `Integer.parseInt` rejects it.
pub fn gui_order_of(value: Option<&str>) -> i32 {
    value.and_then(|value| value.parse().ok()).unwrap_or(10_000)
}

/// `scopes_supported` for a realm (`OIDCWellKnownProvider`): the OpenID
/// Connect client scopes whose metadata flag is on, in `scopes`' order,
/// with `openid` first when it is not already one of them. `extras` are
/// names this server advertises that are not client scopes (the deployment
/// catalog, `organizations`). A client scope with the flag off stays out,
/// even when `extras` names it.
pub fn discovery_scopes(scopes: &[ClientScopeRow], extras: &[String]) -> Vec<String> {
    use crate::protocol_mapper::OPENID_CONNECT;

    let mut names: Vec<String> = scopes
        .iter()
        .filter(|scope| scope.protocol() == Some(OPENID_CONNECT))
        .filter(|scope| {
            include_in_provider_metadata(scope.attribute("include.in.openid.provider.metadata"))
        })
        .map(|scope| scope.name.clone())
        .collect();
    if !names.iter().any(|name| name == "openid") {
        names.insert(0, "openid".to_string());
    }
    let known: HashSet<&str> = scopes.iter().map(|scope| scope.name.as_str()).collect();
    for extra in extras {
        if extra != "openid" && !known.contains(extra.as_str()) && !names.iter().any(|n| n == extra)
        {
            names.push(extra.clone());
        }
    }
    names
}

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use serde_json::json;

    fn row(name: &str, protocol: &str, metadata: Option<&str>) -> ClientScopeRow {
        let mut attributes = Map::new();
        if let Some(metadata) = metadata {
            attributes.insert(
                "include.in.openid.provider.metadata".into(),
                Value::String(metadata.into()),
            );
        }
        ClientScopeRow {
            scope_id: Uuid::nil(),
            name: name.into(),
            representation: json!({ "protocol": protocol, "attributes": attributes }),
        }
    }

    #[test]
    fn metadata_keeps_openid_first_and_drops_a_scope_switched_off() {
        let scopes = vec![
            row("zeta", "openid-connect", Some("false")),
            row("alpha", "openid-connect", None),
            row("later", "openid-connect", Some("TRUE")),
            row("saml-only", "saml", None),
            row("blank", "openid-connect", Some("")),
        ];
        let extras = [
            "openid".into(),
            "organizations".into(),
            "zeta".into(),
            "reports:read".into(),
        ];
        assert_eq!(
            discovery_scopes(&scopes, &extras),
            ["openid", "alpha", "later", "organizations", "reports:read"]
        );
        assert_eq!(gui_order_of(None), 10_000);
        assert_eq!(gui_order_of(Some("20")), 20);
        assert_eq!(gui_order_of(Some("nope")), 10_000);
        assert_eq!(gui_order_of(Some(" 1")), 10_000);
        assert_eq!(gui_order_of(Some("2147483648")), 10_000);
        assert!(!include_in_provider_metadata(Some("false")));
        assert!(include_in_provider_metadata(None));
        assert!(include_in_provider_metadata(Some("TRUE")));
    }
}

#[cfg(test)]
mod organization_scope_tests {
    use std::collections::BTreeMap;

    use serde_json::Map;
    use uuid::Uuid;

    use super::{TokenConfiguration, TokenScope};
    use crate::protocol_mapper::{ProtocolMapper, ORGANIZATION_MEMBERSHIP};

    fn membership() -> ProtocolMapper {
        ProtocolMapper {
            id: Uuid::nil(),
            name: "organization".into(),
            protocol: "openid-connect".into(),
            protocol_mapper: ORGANIZATION_MEMBERSHIP.into(),
            config: BTreeMap::new(),
        }
    }

    fn scope(name: &str, optional: bool, mappers: Vec<ProtocolMapper>) -> TokenScope {
        TokenScope {
            scope_id: Uuid::nil(),
            name: name.into(),
            optional,
            attributes: Map::new(),
            mappers,
            roles: Vec::new(),
            api: false,
        }
    }

    fn configuration(scopes: Vec<TokenScope>) -> TokenConfiguration {
        TokenConfiguration {
            scopes,
            ..TokenConfiguration::default()
        }
    }

    #[test]
    fn a_parameter_selects_the_optional_organization_scope() {
        let configuration = configuration(vec![scope("organization", true, vec![membership()])]);
        let requested = vec!["openid".into(), "organization:acme".into()];
        let asked: Vec<&str> = configuration
            .asked(&requested)
            .map(|scope| scope.name.as_str())
            .collect();
        assert_eq!(asked, ["organization"]);
        let applied: Vec<&TokenScope> = configuration.asked(&requested).collect();
        assert_eq!(
            configuration.scope_claim(&requested, &applied),
            "openid organization:acme"
        );

        let all = vec!["organization:*".into()];
        let applied: Vec<&TokenScope> = configuration.asked(&all).collect();
        assert_eq!(configuration.scope_claim(&all, &applied), "organization:*");

        let bare = vec!["organization".into()];
        let applied: Vec<&TokenScope> = configuration.asked(&bare).collect();
        assert_eq!(configuration.scope_claim(&bare, &applied), "organization");

        let reports = vec!["reports:read".into()];
        let applied: Vec<&TokenScope> = configuration.asked(&reports).collect();
        assert!(
            applied.is_empty(),
            "reports:read is not an organization scope"
        );
        assert_eq!(
            configuration.scope_claim(&reports, &applied),
            "reports:read"
        );
    }

    #[test]
    fn a_parameter_selects_an_optional_parameterized_scope() {
        let mut contract = scope("contract", true, Vec::new());
        contract
            .attributes
            .insert("is.parameterized.scope".into(), serde_json::json!("true"));
        contract.attributes.insert(
            "parameterized.scope.type".into(),
            serde_json::json!("integer"),
        );
        let configuration = configuration(vec![contract]);
        let requested = vec!["openid".into(), "contract:42".into(), "contract:7".into()];
        let asked: Vec<&str> = configuration
            .asked(&requested)
            .map(|scope| scope.name.as_str())
            .collect();
        assert_eq!(asked, ["contract"]);
        let applied: Vec<&TokenScope> = configuration.asked(&requested).collect();
        assert_eq!(
            configuration.scope_claim(&requested, &applied),
            "contract:42 contract:7 openid"
        );
        let flipped = vec!["openid".into(), "contract:7".into(), "contract:42".into()];
        let applied: Vec<&TokenScope> = configuration.asked(&flipped).collect();
        assert_eq!(
            configuration.scope_claim(&flipped, &applied),
            "contract:7 contract:42 openid"
        );
        let bare = vec!["contract".into()];
        assert!(configuration.asked(&bare).next().is_none());
        assert_eq!(
            configuration.with_defaults(&flipped),
            [
                "contract:7".to_string(),
                "contract:42".to_string(),
                "openid".into()
            ]
        );
    }

    fn string_scope(id: u128, name: &str) -> TokenScope {
        let mut scope = scope(name, true, Vec::new());
        scope.scope_id = Uuid::from_u128(id);
        scope
            .attributes
            .insert("is.parameterized.scope".into(), serde_json::json!("true"));
        scope.attributes.insert(
            "parameterized.scope.type".into(),
            serde_json::json!("string"),
        );
        scope
    }

    #[test]
    fn a_shorter_prefix_does_not_own_the_longer_one() {
        let short = string_scope(1, "read");
        let mut long = string_scope(2, "read:account");
        long.attributes
            .insert("include.in.token.scope".into(), serde_json::json!("false"));
        let configuration = configuration(vec![short, long]);
        let requested = vec![
            "openid".into(),
            "read:other".into(),
            "read:account:victim".into(),
        ];
        let applied: Vec<&TokenScope> = configuration.asked(&requested).collect();
        let claim = configuration.scope_claim(&requested, &applied);
        assert!(claim.split(' ').any(|name| name == "read:other"), "{claim}");
        assert!(
            !claim.split(' ').any(|name| name == "read:account:victim"),
            "{claim}"
        );
        let scopes = configuration.scopes.clone();
        let read = scopes.iter().find(|scope| scope.name == "read").unwrap();
        let account = scopes
            .iter()
            .find(|scope| scope.name == "read:account")
            .unwrap();
        assert!(!configuration.binds(read, "read:account:victim"));
        assert!(configuration.binds(account, "read:account:victim"));
        assert!(configuration.binds(read, "read:other"));
    }

    #[test]
    fn a_shorter_scope_does_not_bind_a_value_the_longer_one_rejects() {
        let short = string_scope(3, "count");
        let mut long = scope("count:max", true, Vec::new());
        long.scope_id = Uuid::from_u128(4);
        long.attributes
            .insert("is.parameterized.scope".into(), serde_json::json!("true"));
        long.attributes.insert(
            "parameterized.scope.type".into(),
            serde_json::json!("integer"),
        );
        let configuration = configuration(vec![short, long]);
        let scopes = configuration.scopes.clone();
        assert!(scopes
            .iter()
            .all(|scope| !configuration.binds(scope, "count:max:nope")));
    }
}

/// A built-in client scope a realm starts with, and whether it is one of
/// the realm's default (`Some(false)`) or optional (`Some(true)`) scopes.
pub struct BuiltinScope {
    pub name: &'static str,
    pub representation: Value,
    pub optional: Option<bool>,
    pub mappers: Vec<ProtocolMapper>,
}

/// What protocol mappers, and role scope mappings, hang on.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MapperContainer {
    /// A client scope, by its id.
    Scope(Uuid),
    /// A client, by its Hekatekey id.
    Client(String),
}

/// How a write of a protocol mapper ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapperWrite {
    Written,
    /// The container has another mapper of that name.
    NameTaken,
    /// The container would have more than [`MAX_MAPPERS`].
    TooMany,
    Missing,
}

/// The roles a client or a client scope lets into tokens, mapped directly.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScopeMappings {
    /// Stored roles, by their ids.
    pub roles: Vec<Uuid>,
    /// Membership roles, which are not stored.
    pub membership: Vec<Role>,
}

/// A role by its name, and its client's `clientId` for a client role.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct RoleName {
    pub name: String,
    #[serde(default)]
    pub client: Option<String>,
}

impl RoleClaims {
    /// Whether `role` is one of these.
    pub fn holds(&self, role: &RoleName) -> bool {
        let names = match &role.client {
            None => Some(&self.realm),
            Some(client) => self.clients.get(client),
        };
        names.is_some_and(|names| names.contains(&role.name))
    }

    /// Those that are also among `others`.
    pub fn common_with(mut self, others: &RoleClaims) -> Self {
        self.realm.retain(|name| others.realm.contains(name));
        self.clients.retain(|client, names| {
            let same = others.clients.get(client);
            names.retain(|name| same.is_some_and(|same| same.contains(name)));
            !names.is_empty()
        });
        self
    }

    /// Those that are among `allowed`.
    pub fn within(mut self, allowed: &[RoleName]) -> Self {
        let kept = |client: Option<&str>, name: &str| {
            let found = |role: &RoleName| role.client.as_deref() == client && role.name == name;
            allowed.iter().any(found)
        };
        self.realm.retain(|name| kept(None, name));
        for (client, names) in &mut self.clients {
            names.retain(|name| kept(Some(client), name));
        }
        self.clients.retain(|_, names| !names.is_empty());
        self
    }
}

/// A client scope a client has, with its mappers.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct TokenScope {
    pub scope_id: Uuid,
    pub name: String,
    /// Applies only when the request asks for it by name.
    pub optional: bool,
    /// ClientScopeRepresentation.attributes.
    #[serde(default)]
    pub attributes: Map<String, Value>,
    #[serde(default)]
    pub mappers: Vec<ProtocolMapper>,
    /// The roles mapped to it, with those they contain. A scope with any is
    /// only for the users who hold one of them.
    #[serde(default)]
    pub roles: Vec<RoleName>,
    /// Its name is also an API scope's of the deployment's catalog, which
    /// only a client registered for it may have: the client scope brings
    /// its mappers, never the name.
    #[serde(default)]
    pub api: bool,
}

impl TokenScope {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).and_then(Value::as_str)
    }

    /// Whether someone who holds `held` may have it: a scope for some roles
    /// is only for who holds one of them
    /// (`DefaultClientSessionContext.isClientScopePermittedForUser`).
    pub fn is_for(&self, held: &RoleClaims) -> bool {
        self.roles.is_empty() || self.roles.iter().any(|role| held.holds(role))
    }

    /// Whether the scope's name goes in the token's `scope`
    /// (`ClientScopeModel.isIncludeInTokenScope`: on unless switched off).
    pub fn in_token_scope(&self) -> bool {
        self.attribute("include.in.token.scope")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }

    /// Whether the user is asked for it on the consent page
    /// (`isDisplayOnConsentScreen`: on unless switched off).
    pub fn on_consent_screen(&self) -> bool {
        self.attribute("display.on.consent.screen")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }

    /// The text the consent page shows for it, when it has one of its own.
    pub fn consent_text(&self) -> Option<&str> {
        self.attribute("consent.screen.text")
            .filter(|text| !text.trim().is_empty())
    }

    /// Whether this client scope is parameterized / dynamic
    /// (`is.dynamic.scope` or `is.parameterized.scope` set to `"true"`).
    pub fn is_dynamic(&self) -> bool {
        self.is_parameterized()
    }

    /// Whether `requested` matches this scope: exact name for static scopes,
    /// or `<name>:<param>` matching the parameterized/dynamic scope rules.
    pub fn matches_requested(&self, requested: &str) -> bool {
        self.selects(requested)
    }

    /// Where it sits on the consent page (`gui.order`).
    pub fn gui_order(&self) -> i32 {
        gui_order_of(self.attribute("gui.order"))
    }

    /// Whether its mappers include Keycloak's organization membership mapper.
    /// A request may then name it as `name`, `name:*` or `name:<alias>`.
    pub fn supports_organizations(&self) -> bool {
        crate::protocol_mapper::maps_organization_membership(&self.mappers)
    }

    /// The value of `name:<value>` when this scope supports organizations
    /// and `value` is not empty. `*` is every organization the user belongs to.
    pub fn organization_parameter<'a>(&self, token: &'a str) -> Option<&'a str> {
        if !self.supports_organizations() || self.is_parameterized() {
            return None;
        }
        let value = token.strip_prefix(&self.name)?.strip_prefix(':')?;
        (!value.is_empty()).then_some(value)
    }

    /// `ClientScopeModel.isParameterizedScope`.
    pub fn is_parameterized(&self) -> bool {
        crate::parameterized_scope::flag(&self.attributes)
    }

    /// `name:value` replaces this scope's bare name in the token.
    /// An API scope that merely contains `:` is not one of these.
    pub fn replaces_its_name(&self, token: &str) -> bool {
        if self.api {
            return false;
        }
        if self.is_parameterized() {
            return crate::parameterized_scope::accepts(&self.attributes, &self.name, token)
                == Some(true);
        }
        self.organization_parameter(token).is_some()
    }

    /// Whether a request token selects this scope. A parameterized scope is
    /// selected only by `name:value`, never by the bare name.
    pub fn selects(&self, token: &str) -> bool {
        if self.is_parameterized() {
            return self.replaces_its_name(token);
        }
        token == self.name || self.organization_parameter(token).is_some()
    }
}

/// What a client's tokens are made from, read in one statement.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TokenConfiguration {
    /// The realm has its built-in scopes and their mappers.
    pub seeded: bool,
    /// The realm has its default role.
    pub default_roles: bool,
    /// Keycloak's `clientId` (the Hekatekey id for a client without one).
    pub client_id: String,
    /// The client's scopes; the realm's defaults for a client that has not
    /// got its own yet.
    pub scopes: Vec<TokenScope>,
    /// The client's own mappers.
    pub mappers: Vec<ProtocolMapper>,
    /// The client does not have the full scope (`fullScopeAllowed: false`):
    /// its tokens carry only the roles in its scope.
    pub restricted: bool,
    /// Of a restricted client, its own roles and those mapped to it, with
    /// those they contain.
    pub roles: Vec<RoleName>,
    pub redirect_uris: Vec<String>,
    pub web_origins: Vec<String>,
    /// Whether the user is asked for consent.
    pub asks_consent: bool,
    /// The `clientId`s the mappers name as audiences that exist.
    pub known_audiences: Vec<String>,
    /// Keycloak `client.use.lightweight.access.token.enabled`.
    pub use_lightweight_access_token: bool,
    /// Keycloak `allow.userinfo.with.lightweight.access.token`.
    pub allow_userinfo_with_lightweight_access_token: bool,
}

/// Whether `token` selects `scope` among `scopes`. A parameterized scope
/// binds only when its name is the longest parameterized prefix of `token`
/// and its type accepts the value.
fn binds_among(scopes: &[TokenScope], scope: &TokenScope, token: &str) -> bool {
    if scope.is_parameterized() {
        return longest_parameterized(scopes, token)
            .is_some_and(|best| best.scope_id == scope.scope_id)
            && scope.selects(token);
    }
    scope.selects(token)
}

/// The parameterized scope with the longest name of `name:value` in `token`.
fn longest_parameterized<'a>(scopes: &'a [TokenScope], token: &str) -> Option<&'a TokenScope> {
    scopes
        .iter()
        .filter(|scope| {
            !scope.api
                && scope.is_parameterized()
                && crate::parameterized_scope::parameter(&scope.name, token).is_some()
        })
        .max_by_key(|scope| scope.name.len())
}

impl TokenConfiguration {
    /// Whether `token` selects `scope`. A parameterized scope binds only
    /// when its name is the longest parameterized prefix of `token`.
    pub fn binds(&self, scope: &TokenScope, token: &str) -> bool {
        binds_among(&self.scopes, scope, token)
    }

    /// The scopes a request has: the default ones, and the optional (or
    /// dynamic parameterized) ones `requested` names
    /// (`TokenManager.getRequestedClientScopes`). Overlapping parameterized
    /// names bind only the longest prefix.
    pub fn asked<'a>(&'a self, requested: &'a [String]) -> impl Iterator<Item = &'a TokenScope> {
        let scopes = &self.scopes;
        scopes.iter().filter(move |scope| {
            if scope.is_parameterized() {
                requested
                    .iter()
                    .any(|token| binds_among(scopes, scope, token))
            } else {
                !scope.optional
                    || requested
                        .iter()
                        .any(|token| binds_among(scopes, scope, token))
            }
        })
    }

    /// Those of [`Self::asked`] a token of someone who holds `held` has. A
    /// default scope the user is asked about counts only when they granted
    /// it: `granted` is what they did, `None` for a token no user is asked
    /// about.
    pub fn applied<'a>(
        &'a self,
        requested: &'a [String],
        granted: Option<&'a [String]>,
        held: &'a RoleClaims,
    ) -> impl Iterator<Item = &'a TokenScope> {
        self.asked(requested).filter(move |scope| {
            if !scope.is_for(held) {
                return false;
            }
            if scope.is_dynamic() {
                return granted.is_none_or(|granted| {
                    !self.asks_consent
                        || !scope.on_consent_screen()
                        || requested
                            .iter()
                            .filter(|r| scope.matches_requested(r))
                            .all(|r| granted.contains(r))
                });
            }
            if scope.optional {
                return true;
            }
            granted.is_none_or(|granted| {
                !self.asks_consent || !scope.on_consent_screen() || granted.contains(&scope.name)
            })
        })
    }

    /// The scopes of these names, default or not.
    pub fn named<'a>(&'a self, names: &'a [String]) -> impl Iterator<Item = &'a TokenScope> {
        self.scopes
            .iter()
            .filter(|s| names.iter().any(|n| s.matches_requested(n)))
    }

    /// `name:value` this scope owns. A parameterized scope owns a request
    /// only when its name is the longest parameterized prefix. An
    /// organization scope still owns `name:value`.
    fn owns_value(&self, scope: &TokenScope, token: &str) -> bool {
        if scope.is_parameterized() {
            self.binds(scope, token)
        } else {
            scope.replaces_its_name(token)
        }
    }

    /// `requested` with the default scopes that belong in the token's
    /// `scope` or on the consent page, sorted.
    pub fn with_defaults(&self, requested: &[String]) -> Vec<String> {
        let mut all: Vec<String> = requested.to_vec();
        all.extend(
            self.scopes
                .iter()
                .filter(|s| {
                    !s.optional
                        && !s.api
                        && !s.is_dynamic()
                        && (s.in_token_scope() || s.on_consent_screen())
                })
                .map(|s| s.name.clone()),
        );
        all.sort();
        all.dedup();
        self.restore_parameter_order(&mut all, requested);
        all
    }

    /// Put each scope's `name:value` tokens back into the order `requested`
    /// asked for them. The list stays sorted; only those values move, and
    /// only among the places the sort gave that scope.
    fn restore_parameter_order(&self, names: &mut [String], requested: &[String]) {
        for scope in self.scopes.iter().filter(|scope| {
            !scope.api && (scope.is_parameterized() || scope.supports_organizations())
        }) {
            let mut wanted = Vec::new();
            for token in requested {
                if self.owns_value(scope, token) && !wanted.iter().any(|have| have == token) {
                    wanted.push(token.clone());
                }
            }
            let positions: Vec<usize> = names
                .iter()
                .enumerate()
                .filter(|(_, token)| self.owns_value(scope, token))
                .map(|(index, _)| index)
                .collect();
            if positions.len() != wanted.len() {
                continue;
            }
            for (index, token) in positions.into_iter().zip(wanted) {
                names[index] = token;
            }
        }
    }

    /// The token's `scope`: what was requested, less the client scopes kept
    /// out of it, and the applied scopes that belong in it.
    pub fn scope_claim(&self, requested: &[String], applied: &[&TokenScope]) -> String {
        // `name:value` replaces the bare name. A parameterized scope owns
        // only the longest prefix, so a shorter name does not copy that
        // request into the claim. An organization scope still owns
        // `name:value`. An API scope that happens to contain `:` is left
        // as it was asked.
        let parameter = |scope: &TokenScope, token: &str| self.owns_value(scope, token);
        let mut names: Vec<&str> = requested
            .iter()
            .map(String::as_str)
            .filter(|name| {
                !self
                    .scopes
                    .iter()
                    .any(|scope| !scope.api && (scope.name == *name || parameter(scope, name)))
            })
            .collect();
        for scope in applied
            .iter()
            .copied()
            .filter(|scope| scope.in_token_scope() && !scope.api)
        {
            let forms: Vec<&str> = requested
                .iter()
                .map(String::as_str)
                .filter(|token| parameter(scope, token))
                .collect();
            if forms.is_empty() {
                names.push(scope.name.as_str());
            } else {
                names.extend(forms);
            }
        }
        let requested_order = names.clone();
        names.sort_unstable();
        names.dedup();
        // Two values of one scope stay in the order they were asked, in the
        // slots the sort gave that scope. Introspection reads this string
        // back and has no other copy of the request.
        for scope in applied
            .iter()
            .copied()
            .filter(|scope| scope.is_parameterized() || scope.supports_organizations())
        {
            let mut wanted = Vec::new();
            for token in &requested_order {
                if self.owns_value(scope, token) && !wanted.contains(token) {
                    wanted.push(*token);
                }
            }
            let positions: Vec<usize> = names
                .iter()
                .enumerate()
                .filter(|(_, token)| self.owns_value(scope, token))
                .map(|(index, _)| index)
                .collect();
            if positions.len() != wanted.len() {
                continue;
            }
            for (index, token) in positions.into_iter().zip(wanted) {
                names[index] = token;
            }
        }
        names.join(" ")
    }

    /// The roles of `held` a token may carry (`TokenManager.getAccess`):
    /// all of them, or, for a restricted client, those in its scope and in
    /// the scope of the client scopes that apply.
    pub fn roles_in_scope(&self, applied: &[&TokenScope], held: RoleClaims) -> RoleClaims {
        if !self.restricted {
            return held;
        }
        let mut allowed = self.roles.clone();
        for scope in applied {
            allowed.extend(scope.roles.iter().cloned());
        }
        held.within(&allowed)
    }
}

/// A stored realm or client role (membership roles are not stored).
#[derive(Clone, Debug, PartialEq)]
pub struct KeycloakRole {
    pub role_id: Uuid,
    /// The client the role belongs to; `None` for a realm role.
    pub client_id: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub attributes: Value,
}

/// Who holds a role: a member, a client's service account or a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleHolder {
    User(Uuid),
    ServiceAccount(Uuid),
    Group(Uuid),
}

/// The user a client acts as with `client_credentials` (Keycloak
/// `ClientManager.enableServiceAccount`). It is not an account: it has no
/// row among the users or members, so there is nothing to sign in with, to
/// invite, to email or to count.
#[derive(Clone, Debug, PartialEq)]
pub struct ServiceAccount {
    /// The `sub` of the client's tokens.
    pub user_id: Uuid,
    /// The Hekatekey id of its client.
    pub client_id: String,
    pub username: String,
    pub enabled: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    /// Attribute names to lists of values.
    pub attributes: Value,
    pub created_at: DateTime<Utc>,
}

/// The username of the service account of the client whose Keycloak
/// `clientId` is `client` (`ServiceAccountConstants.java`; usernames are
/// lowercase).
pub fn service_account_username(client: &str) -> String {
    format!("service-account-{}", client.to_lowercase())
}

/// An organization as a realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeycloakRealm {
    pub org_id: Uuid,
    pub name: String,
    pub slug: Option<String>,
    pub suspended: bool,
    /// See `AccessState::tokens_not_before`.
    pub tokens_not_before: Option<DateTime<Utc>>,
}

/// What a user's credential representations are built from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CredentialDates {
    /// The password's hash and when it was last set.
    pub password: Option<(String, DateTime<Utc>)>,
    /// When the authenticator app was confirmed.
    pub totp_confirmed_at: Option<DateTime<Utc>>,
}

/// The mail server of a realm.
#[derive(Clone, Debug)]
pub struct RealmMailServer {
    /// `smtpServer` as [`crate::smtp_server::kept`] has it, the password
    /// masked.
    pub fields: serde_json::Map<String, Value>,
    pub password: Option<SealedPrivateKey>,
}

/// Pure, retry-safe transformation of a realm document.
pub type RealmDocumentMutator<'a> =
    &'a (dyn for<'v> Fn(&'v mut Value) -> Result<(), Error> + Send + Sync);

/// The storage behind the Keycloak-compatible routes.
#[async_trait]
pub trait KeycloakStore: Send + Sync {
    /// The Hekatekey client id of the client whose Keycloak `clientId` is
    /// `keycloak_client_id` in organization (realm) `org_id`.
    async fn hekatekey_client_id(
        &self,
        org_id: Uuid,
        keycloak_client_id: &str,
    ) -> Result<Option<String>, Error>;

    /// Hekatekey client id to Keycloak `clientId`, for every client of the
    /// organization that has one.
    async fn keycloak_client_ids(&self, org_id: Uuid) -> Result<HashMap<String, String>, Error>;

    /// Record (or move) the Keycloak `clientId` of Hekatekey client `client_id`.
    /// `Ok(false)`: another client of the organization, a SAML one included,
    /// already has it. A client of another organization is not found.
    async fn set_keycloak_client_id(
        &self,
        org_id: Uuid,
        keycloak_client_id: &str,
        client_id: &str,
    ) -> Result<bool, Error>;

    /// The roles `user_id`, a member or a service account, holds in
    /// organization `org_id` ([`RoleClaims`]).
    async fn role_claims(&self, org_id: Uuid, user_id: Uuid) -> Result<RoleClaims, Error>;

    /// The ids of the roles [`Self::role_claims`] names.
    async fn effective_roles(&self, org_id: Uuid, user_id: Uuid) -> Result<HashSet<Uuid>, Error>;

    /// The Keycloak `clientId` Hekatekey client `client_id` has in organization
    /// (realm) `org_id`, if any (imported or created through the Admin REST
    /// API).
    async fn keycloak_client_id(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Option<String>, Error>;

    /// The full paths (`/parent/child`, as Keycloak's group membership mapper
    /// writes them with `full.path`) of the groups `user_id` is a direct member
    /// of in organization `org_id`, sorted.
    async fn group_paths(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>, Error>;

    /// What a client's `allowed-origins` comes from: its registered redirect
    /// URIs and its policy's `webOrigins`.
    async fn client_origin_sources(
        &self,
        client_id: &str,
    ) -> Result<(Vec<String>, Vec<String>), Error>;

    /// The stored fields of a realm's representation (`{}` when none).
    async fn realm_document(&self, org_id: Uuid) -> Result<Value, Error>;

    /// Replace the stored fields of a realm's representation.
    async fn set_realm_document(&self, org_id: Uuid, document: &Value) -> Result<(), Error>;

    /// Atomically read-modify-write the realm document under a storage
    /// transaction or row lock. The closure may be retried on transient
    /// transaction conflicts and must therefore be pure and deterministic.
    async fn update_realm_document(
        &self,
        org_id: Uuid,
        mutate: RealmDocumentMutator<'_>,
    ) -> Result<(), Error>;

    /// The realm's mail server.
    async fn realm_mail_server(&self, org_id: Uuid) -> Result<Option<RealmMailServer>, Error>;

    /// Replace, or with `None` forget, the realm's mail server: where it is
    /// and its password in one write, so that no password is ever read with
    /// another server than its own.
    async fn set_realm_mail_server(
        &self,
        org_id: Uuid,
        server: Option<&RealmMailServer>,
    ) -> Result<(), Error>;

    /// Give the realm its built-in client scopes and their mappers, the first
    /// time only. A realm that got its scopes before they had mappers gets
    /// the mappers, once.
    async fn seed_client_scopes(
        &self,
        org_id: Uuid,
        builtins: &[BuiltinScope],
    ) -> Result<(), Error>;

    /// The realm's client scopes, by name.
    async fn client_scopes(&self, org_id: Uuid) -> Result<Vec<ClientScopeRow>, Error>;

    /// Create a client scope with its mappers; `false` when the realm has one
    /// by that name.
    async fn create_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
        mappers: &[ProtocolMapper],
    ) -> Result<bool, Error>;

    /// Replace a client scope's name and representation; `false` when the new
    /// name is another scope's.
    async fn update_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
    ) -> Result<bool, Error>;

    /// Whether any client of the realm has the scope.
    async fn client_scope_in_use(&self, scope_id: Uuid) -> Result<bool, Error>;

    /// Delete a client scope (and its place among the realm's defaults).
    async fn delete_client_scope(&self, org_id: Uuid, scope_id: Uuid) -> Result<(), Error>;

    /// The realm's default and optional scopes: `(scope_id, optional)`.
    async fn realm_default_scopes(&self, org_id: Uuid) -> Result<Vec<(Uuid, bool)>, Error>;

    /// Make the scope one of the realm's default or optional scopes.
    async fn set_realm_default_scope(
        &self,
        org_id: Uuid,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error>;

    /// Take the scope off the realm's default (or optional) scopes.
    async fn remove_realm_default_scope(
        &self,
        org_id: Uuid,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error>;

    /// A client's default and optional scopes: `(scope_id, optional)`. A client
    /// seen here for the first time gets the realm's, as Keycloak gives a new
    /// client.
    async fn client_scope_links(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Vec<(Uuid, bool)>, Error>;

    /// Give the client the scope, one of its organization's, as a default or
    /// optional one. Any other is not found.
    async fn set_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error>;

    /// Make `links` (`(scope_id, optional)`) the client's only scopes.
    async fn set_client_scope_links(
        &self,
        client_id: &str,
        links: &[(Uuid, bool)],
    ) -> Result<(), Error>;

    /// Take the scope off the client's default (or optional) scopes.
    async fn remove_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error>;

    /// Every protocol mapper of the realm's scopes and clients, by name.
    async fn all_protocol_mappers(
        &self,
        org_id: Uuid,
    ) -> Result<HashMap<MapperContainer, Vec<ProtocolMapper>>, Error>;

    /// The mappers of one scope or client, by name.
    async fn protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<Vec<ProtocolMapper>, Error>;

    /// Add mappers: all of them or none. Of additions at the same time to one
    /// container, those past [`MAX_MAPPERS`] are refused.
    async fn add_protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappers: &[ProtocolMapper],
    ) -> Result<MapperWrite, Error>;

    /// Replace the mapper with `mapper`'s id.
    async fn update_protocol_mapper(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mapper: &ProtocolMapper,
    ) -> Result<MapperWrite, Error>;

    /// Delete a mapper; `false` when the container has none by that id.
    async fn delete_protocol_mapper(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mapper_id: Uuid,
    ) -> Result<bool, Error>;

    /// Make `mappers` the container's only ones. One of the same protocol and
    /// name keeps its id.
    async fn replace_protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappers: &[ProtocolMapper],
    ) -> Result<(), Error>;

    /// The roles mapped directly to a client scope's, or a client's, scope.
    async fn scope_mappings(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<ScopeMappings, Error>;

    /// Add (`add`) or remove role scope mappings. Repeating either changes
    /// nothing.
    async fn change_scope_mappings(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappings: &ScopeMappings,
        add: bool,
    ) -> Result<(), Error>;

    /// What the tokens of client `client_id` are made from in realm `org_id`.
    async fn token_configuration(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<TokenConfiguration, Error>;

    /// The member `user_id` as the mappers see them, and the roles they hold
    /// ([`RoleClaims`]).
    async fn token_subject(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<(Subject, RoleClaims)>, Error>;

    /// The realm's user profile configuration, if one was written.
    async fn user_profile_config(&self, org_id: Uuid) -> Result<Option<Value>, Error>;

    /// Replace the realm's user profile configuration.
    async fn set_user_profile_config(&self, org_id: Uuid, config: &Value) -> Result<(), Error>;

    /// The realm's roles (`client_id: None`) or a client's, by name.
    async fn roles(
        &self,
        org_id: Uuid,
        client_id: Option<&str>,
    ) -> Result<Vec<KeycloakRole>, Error>;

    /// Every stored role of the realm and its clients.
    async fn all_roles(&self, org_id: Uuid) -> Result<Vec<KeycloakRole>, Error>;

    /// Create a role; `false` when its container has one by that name. A
    /// client, OAuth or SAML, that is not the organization's is not found.
    async fn create_role(&self, org_id: Uuid, role: &KeycloakRole) -> Result<bool, Error>;

    /// Replace a role's name, description and attributes; `false` when the
    /// name is another role's.
    async fn update_role(&self, org_id: Uuid, role: &KeycloakRole) -> Result<bool, Error>;

    /// Delete a role, with its composites and mappings.
    async fn delete_role(&self, org_id: Uuid, role_id: Uuid) -> Result<(), Error>;

    /// The roles among `role_ids` that contain others.
    async fn roles_with_composites(&self, role_ids: &[Uuid]) -> Result<HashSet<Uuid>, Error>;

    /// The roles `parent` contains directly, by name.
    async fn composite_children(&self, parent: Uuid) -> Result<Vec<KeycloakRole>, Error>;

    /// Every `(parent, child)` of the realm's composites.
    async fn composite_edges(&self, org_id: Uuid) -> Result<Vec<(Uuid, Uuid)>, Error>;

    /// Put `child` in `parent`, both of one organization (not found
    /// otherwise). The caller has ruled out cycles.
    async fn add_composite(&self, parent: Uuid, child: Uuid) -> Result<(), Error>;

    /// Take `child` out of `parent`.
    async fn remove_composite(&self, parent: Uuid, child: Uuid) -> Result<(), Error>;

    /// The roles mapped to `holder` directly, by name.
    async fn held_roles(
        &self,
        org_id: Uuid,
        holder: RoleHolder,
    ) -> Result<Vec<KeycloakRole>, Error>;

    /// Map (`mapped`) a role to `holder`, or remove the mapping. Repeating
    /// either changes nothing. Role and holder are of the organization: one
    /// that is not is not found, and has no mapping to remove.
    async fn set_role_mapping(
        &self,
        org_id: Uuid,
        holder: RoleHolder,
        role_id: Uuid,
        mapped: bool,
    ) -> Result<(), Error>;

    /// The members and service accounts a role is mapped to directly.
    async fn role_members(&self, org_id: Uuid, role_id: Uuid) -> Result<Vec<Uuid>, Error>;

    /// The organization `org_id` as a realm.
    async fn realm(&self, org_id: Uuid) -> Result<Option<KeycloakRealm>, Error>;

    /// Every organization as a realm, oldest first.
    async fn realms(&self) -> Result<Vec<KeycloakRealm>, Error>;

    /// The accounts the organization created (see SCIM's `owns_account`).
    async fn owned_accounts(&self, org_id: Uuid) -> Result<Vec<Uuid>, Error>;

    /// Delete those of `user_ids` that belong to no organization and are not
    /// platform operators.
    async fn delete_orphaned_accounts(&self, user_ids: &[Uuid]) -> Result<(), Error>;

    /// Whether each of `user_ids` has a verified email; unknown ids are absent.
    async fn emails_verified(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, bool>, Error>;

    /// The free-form attributes of those of `user_ids` that have any stored.
    async fn user_attributes(
        &self,
        org_id: Uuid,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Value>, Error>;

    /// Replace a user's free-form attributes. The persistent `NameID`s
    /// (`saml.persistent.name.id.for.*`) that `attributes` does not name stay:
    /// Service Providers know the user by them.
    async fn set_user_attributes(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        attributes: &Value,
    ) -> Result<(), Error>;

    /// Each user's `notBefore`, in epoch seconds. Ids with no clock are
    /// absent; callers treat that as 0. The clock is not an attribute:
    /// replacing attributes leaves it.
    async fn user_not_before(
        &self,
        org_id: Uuid,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, i64>, Error>;

    /// Store one user's `notBefore`. `0` clears it. Anything outside
    /// `0..=i32::MAX` is refused. The user must belong to the organization.
    async fn set_user_not_before(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        not_before: i64,
    ) -> Result<(), Error>;

    /// What the user signs in with, and since when.
    async fn credential_dates(&self, user_id: Uuid) -> Result<CredentialDates, Error>;

    /// Rename a group; SCIM readers see a new version of it.
    async fn rename_group(&self, org_id: Uuid, group_id: Uuid, name: &str) -> Result<(), Error>;

    /// Move `group_id` under `parent_group_id` (`None` for top-level) within
    /// `org_id`. Rejects missing groups, foreign-organization parents, and
    /// moves that would create a cycle.
    async fn move_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        parent_group_id: Option<Uuid>,
    ) -> Result<(), Error>;

    /// The attributes of the organization's groups that have any stored.
    async fn group_attributes(&self, org_id: Uuid) -> Result<HashMap<Uuid, Value>, Error>;

    /// Replace the attributes of a group of the organization; nothing
    /// happens to another's.
    async fn set_group_attributes(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        attributes: &Value,
    ) -> Result<(), Error>;

    /// The descriptions of the organization's groups that have one stored.
    async fn group_descriptions(&self, org_id: Uuid) -> Result<HashMap<Uuid, String>, Error>;

    /// Set or clear (`None`) the description of a group of the organization;
    /// nothing happens to another's.
    async fn set_group_description(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        description: Option<&str>,
    ) -> Result<(), Error>;

    /// The parts of a client's representation its metadata has no field for.
    async fn client_extras(&self, client_id: &str) -> Result<Option<Value>, Error>;

    /// Replace a client's extras.
    async fn set_client_extras(&self, client_id: &str, extras: &Value) -> Result<(), Error>;

    /// Give the realm its `realm-management` client and roles
    /// ([`crate::keycloak_admin_roles`]). Repeating it changes nothing.
    async fn seed_realm_management(&self, org_id: Uuid) -> Result<(), Error>;

    /// Give the realm its `broker` client, unless it has one of that name,
    /// and that client the `read-token` role. Returns the role's id.
    async fn seed_broker(&self, org_id: Uuid) -> Result<Uuid, Error>;

    /// Give the realm its default role and the roles it contains
    /// ([`crate::keycloak_default_roles`]), the first time only: what an
    /// administrator changed of them since stays so. Every member and service
    /// account holds the default role until [`Self::set_role_mapping`] takes
    /// it from them. A realm with its client scopes gets `offline_access` in
    /// the scope of the one of that name.
    async fn seed_default_roles(&self, org_id: Uuid) -> Result<(), Error>;

    /// The realm's service accounts, by username.
    async fn service_accounts(&self, org_id: Uuid) -> Result<Vec<ServiceAccount>, Error>;

    /// The service account whose id is `user_id`.
    async fn service_account(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<ServiceAccount>, Error>;

    /// The service account of Hekatekey client `client_id`.
    async fn client_service_account(
        &self,
        client_id: &str,
    ) -> Result<Option<ServiceAccount>, Error>;

    /// Give a client its service account; one it already has stays as it
    /// is. `false` when another service account has the username. It goes
    /// with the client, and when the client loses the `client_credentials`
    /// grant. A client of another organization is not found.
    async fn create_service_account(
        &self,
        org_id: Uuid,
        account: &ServiceAccount,
    ) -> Result<bool, Error>;

    /// Replace a service account's `enabled`, names and attributes.
    async fn update_service_account(&self, account: &ServiceAccount) -> Result<(), Error>;

    /// Delete a service account, with its role mappings and groups.
    async fn delete_service_account(&self, org_id: Uuid, user_id: Uuid) -> Result<(), Error>;

    /// The groups a service account is a direct member of.
    async fn service_account_groups(&self, user_id: Uuid) -> Result<Vec<Uuid>, Error>;

    /// Put (`member`) a service account in a group, or take it out.
    async fn set_service_account_group(
        &self,
        user_id: Uuid,
        group_id: Uuid,
        member: bool,
    ) -> Result<(), Error>;

    /// The sessions `rule` still allows
    /// ([`crate::session::SessionLife::is_active`]), newest first.
    async fn online_sessions(
        &self,
        query: &SessionQuery<'_>,
        rule: &SessionRule,
        page: SessionPage,
    ) -> Result<Vec<KeycloakSession>, Error>;

    /// How many of [`Self::online_sessions`] each client has; a client
    /// without any is absent.
    async fn online_session_counts(
        &self,
        query: &SessionQuery<'_>,
        rule: &SessionRule,
    ) -> Result<HashMap<String, u64>, Error>;

    /// The clients with offline access `query` may ask for, by id, and the
    /// lifetimes each has of its own: what the policies the two methods below
    /// take come from.
    async fn offline_clients(
        &self,
        query: &SessionQuery<'_>,
    ) -> Result<Vec<(String, ClientLifetimes)>, Error>;

    /// The sessions some client of `policies` has usable offline access from
    /// ([`crate::refresh::is_refresh_token_active`]), newest first, whether
    /// or not the session itself still runs.
    async fn offline_sessions(
        &self,
        query: &SessionQuery<'_>,
        policies: &[ClientRefreshPolicy],
        page: SessionPage,
    ) -> Result<Vec<KeycloakSession>, Error>;

    /// How many of [`Self::offline_sessions`] each client has; a client
    /// without any is absent.
    async fn offline_session_counts(
        &self,
        query: &SessionQuery<'_>,
        policies: &[ClientRefreshPolicy],
    ) -> Result<HashMap<String, u64>, Error>;

    /// Revoke every live offline refresh-token family of `user_id` for
    /// `client_id` in organization `org_id`. Returns how many families were
    /// revoked.
    async fn revoke_client_offline_families(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        client_id: &str,
    ) -> Result<u64, Error>;
}
