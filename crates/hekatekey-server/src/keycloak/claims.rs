//! Keycloak's claim shapes, added to the tokens a realm route issues.
//!
//! What a token says comes from protocol mappers
//! ([`hekatekey_identity::protocol_mapper`]): the client's own and those of
//! the client scopes that apply to it. Every realm starts with Keycloak's
//! built-in scopes and their mappers, so by default:
//!
//! | Claim | Scope | Value |
//! |-------|-------|-------|
//! | `preferred_username` | `profile` | the Keycloak username an import brought, else the user's email (Keycloak's default with "email as username"); `service-account-{clientId}` (lowercase) for a client's own token |
//! | `upn` | `microprofile-jwt` | the same username, only when that optional scope was requested |
//! | `groups` | `microprofile-jwt` | the realm roles, the same names as `realm_access.roles`, only when that optional scope was requested |
//! | `name`, `given_name`, …, `email`, `email_verified` | `profile`, `email` | the account's |
//! | `allowed-origins` | `web-origins` | the resolved web origins: redirect origins only when `webOrigins` contains `+`, then the explicit origins; absent when that list is empty |
//! | `realm_access.roles` | `roles` | the member's Hekatekey role in the organization (`owner`, `admin`, `member`, `viewer`, `super_admin`), then the other realm roles they hold by name (directly, through a group or a parent group, and through composites), then Keycloak's default composite `default-roles-{realm}` with its members `offline_access` and `uma_authorization` |
//! | `resource_access.{clientId}.roles` | `roles` | the client roles they hold the same way, by Keycloak `clientId`; and `account`: `manage-account`, `manage-account-links`, `view-profile` — what every Keycloak user holds on the built-in `account` client; a member manages their own account here too (not in the tokens of a client without the full scope) |
//! | `auth_time`, `acr` | `basic`, `acr` | the sign-in's |
//! | `clientHost`, `clientAddress` | `service_account` | in a client's own token: the address it asked from. A user's sign-in records the same notes, plus `client_id`, for a session-note mapper; they stay out of the token unless that mapper asks |
//!
//! A client without the full scope (`fullScopeAllowed: false`) gets only the
//! roles in its scope: its own, those mapped to it and those mapped to the
//! client scopes that apply. A client scope with roles mapped applies only
//! to who holds one of them.
//!
//! The server writes the rest itself, and no mapper may:
//!
//! | Claim | Token | Value |
//! |-------|-------|-------|
//! | `typ` | access / ID / refresh | `Bearer` / `ID` / `Refresh` (`Offline` for an `offline_access` refresh token: [`refresh_token_typ`]) |
//! | `azp` | access | the client the token was issued to, by Keycloak `clientId` (the Hekatekey id for a client without one) |
//! | `client_id` | access | the same as `azp`, except for a `clientId` in the form of one of Hekatekey's own ids ([`super::client_ids`]) |
//! | `aud` | ID, signed UserInfo, logout token, JARM response | the client, by Keycloak `clientId`; in an ID token, what audience mappers add too |
//! | `aud` | access | what the audience mappers add, omitted when they add nothing. A token asked for one resource, handed on, delegated or downscoped keeps that audience (and the client, unless the exchange asked for other audiences) |
//! | `scope` | access | the requested scopes and the client's default ones, without those whose `include.in.token.scope` is off |
//! | `client_scopes` | access | the client scopes the token was issued with that `scope` leaves out ([`APPLIED_SCOPES`]); absent when none |
//! | `exchanged` | access | `true` in a token exchanged from another ([`EXCHANGED`]): it never has a role that one did not say |
//! | `jti` | ID | a fresh id |
//! | `sid` | access, ID, refresh | the browser session, the same value on every token of one sign-in. The refresh family of a realm access token is `grant_id` |
//!
//! Hekatekey's own claims (`org_id`, `role`, `kind`) stay too.
//! Nothing here authorizes a request to Hekatekey: the Admin API reads the
//! stored roles, so a role a mapper adds is for the token's readers only.

use std::collections::BTreeMap;
use std::sync::Arc;

use hekatekey_core::Error;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::keycloak_storage::{
    service_account_username, RoleClaims, TokenConfiguration, TokenScope,
};
use hekatekey_identity::oidc::{IdTokenClaims, OPENID_SCOPES, ORGANIZATIONS};
use hekatekey_identity::parameterized_scope;
use hekatekey_identity::protocol_mapper::{
    accepts_pairwise_sub, classify_organization_scope, evaluate_mode, is_client_request_param,
    is_session_note, Mapped, OrganizationScopeForm, OrganizationScopeRefusal, ParameterizedGrant,
    ProtocolMapper, SignIn, Subject, Target, TokenClient, TokenRoles, APPLIED_SCOPES, EXCHANGED,
    PARAMETERIZED_AUDIENCE, PARAMETERIZED_CLIENT_SUB, PARAMETERIZED_SCOPE,
    PARAMETERIZED_USER_PROPERTY,
};
use hekatekey_identity::role::Role;
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_identity::token::{
    claim_budget, AccessTokenClaims, Audience, TokenSubjectKind, FIRST_PARTY_CLIENT_ID,
};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::Realm;
use crate::auth::sign_in_name::fill_email;

/// What every Keycloak user holds on the built-in `account` client.
const ACCOUNT_ROLES: [&str; 3] = ["manage-account", "manage-account-links", "view-profile"];

/// The realm roles of a member with Hekatekey role `role` (none for a
/// client's own token) who also holds `held`.
fn realm_roles(role: Option<&str>, held: &[String]) -> Vec<String> {
    let mut held = held.to_vec();
    let is_default = |name: &String| {
        name.starts_with("default-roles-")
            || hekatekey_identity::keycloak_default_roles::CONTAINED.contains(&name.as_str())
    };
    held.sort_by(|a, b| is_default(a).cmp(&is_default(b)).then_with(|| a.cmp(b)));
    let mut roles: Vec<String> = role.into_iter().map(str::to_string).collect();
    for name in held {
        if !roles.contains(&name) {
            roles.push(name);
        }
    }
    roles
}

/// The client roles held, with the `account` client's when the token may
/// manage the user's own account, and without them when it may not.
fn client_roles(
    held: &BTreeMap<String, Vec<String>>,
    include_account: bool,
) -> BTreeMap<String, Vec<String>> {
    let mut roles = held.clone();
    let held_on_account = roles.remove("account").unwrap_or_default();
    if include_account {
        let mut account: Vec<String> = ACCOUNT_ROLES.iter().map(|r| r.to_string()).collect();
        account.extend(
            held_on_account
                .into_iter()
                .filter(|name| !ACCOUNT_ROLES.contains(&name.as_str())),
        );
        roles.insert("account".into(), account);
    }
    roles
}

/// The user name of `user_id` in the realm, else their email.
pub(crate) async fn username(realm: &Realm, user_id: Uuid) -> Result<Option<String>, Error> {
    if let Some(name) = realm.storage.scim.user_name(realm.org_id, user_id).await? {
        return Ok(Some(name));
    }
    let profile = realm.storage.oidc.user_profile(user_id).await?;
    Ok(profile.and_then(|profile| profile.email))
}

/// What a token of a realm is made from: its client's scopes and mappers,
/// and its subject as they are now. Read once for the tokens of one grant.
#[derive(Debug)]
pub(crate) struct Source {
    configuration: TokenConfiguration,
    subject: Subject,
    held: RoleClaims,
    /// `{frontend}/admin/realms/{realm}` for the admin-api audience mapper.
    admin_api_audience: String,
}

/// The scopes, mappers and audiences of client `client_id` in `realm`.
pub(crate) async fn configuration(
    realm: &Realm,
    client_id: &str,
) -> Result<TokenConfiguration, Error> {
    Ok(seeded_configuration(realm, client_id).await?.0)
}

/// [`configuration`], and whether the realm got its built-in scopes and
/// roles only now.
async fn seeded_configuration(
    realm: &Realm,
    client_id: &str,
) -> Result<(TokenConfiguration, bool), Error> {
    let store = realm.keycloak();
    let mut found = store.token_configuration(realm.org_id, client_id).await?;
    let seeds = !(found.seeded && found.default_roles);
    if seeds {
        super::admin::roles::seed_defaults(store, realm.org_id).await?;
        found = store.token_configuration(realm.org_id, client_id).await?;
    }
    for scope in &mut found.scopes {
        scope.api = realm.api_scopes.allows(&scope.name);
    }
    // Nobody consents to signing in to Hekatekey itself.
    found.asks_consent &= client_id != FIRST_PARTY_CLIENT_ID;
    Ok((found, seeds))
}

/// The scopes of a request by client `client_id` in the current realm:
/// what it asked for, all of them its own, and its default scopes. `Err`
/// names one that is not the client's (Keycloak
/// `TokenManager.isValidScope`). `None` outside a realm. `api` says whether
/// the client is registered for an API scope.
pub(crate) async fn requested_scopes(
    client_id: &str,
    asked: &[String],
    api: impl Fn(&str) -> bool,
) -> Result<Option<Result<Vec<String>, String>>, Error> {
    let Some(realm) = super::current() else {
        return Ok(None);
    };
    let configuration = configuration(&realm, client_id).await?;
    let known = |name: &str| {
        name == "openid"
            || name == ORGANIZATIONS
            || api(name)
            || configuration
                .scopes
                .iter()
                .any(|scope| !scope.api && configuration.binds(scope, name))
    };
    let unknown = asked.iter().find(|name| !known(name));
    Ok(Some(match unknown {
        Some(name) => Err(name.clone()),
        None => match refused_organization_scope(&configuration, asked, &realm.name)
            .or_else(|| refused_parameterized_scope(&configuration, asked))
            .or_else(|| refused_always_consent(&configuration, asked))
        {
            Some(name) => Err(name),
            None => Ok(configuration.with_defaults(asked)),
        },
    }))
}

/// A parameterized `name:value` the type rejects, or a second value of a
/// scope that is not repeatable. Username existence is checked once the
/// user has signed in.
fn refused_parameterized_scope(
    configuration: &TokenConfiguration,
    asked: &[String],
) -> Option<String> {
    let scopes = configuration
        .scopes
        .iter()
        .map(|scope| (scope.name.as_str(), &scope.attributes, scope.api));
    parameterized_scope::refused(scopes, asked).map(str::to_string)
}

/// A parameterized scope with `always.display.consent` requested by a client
/// that does not ask for consent. Keycloak `TokenManager.isValidScope`
/// rejects it before login. `prompt=consent` does not waive the check.
fn refused_always_consent(configuration: &TokenConfiguration, asked: &[String]) -> Option<String> {
    if configuration.asks_consent {
        return None;
    }
    asked
        .iter()
        .find(|token| always_consent_token(configuration, token))
        .cloned()
}

fn always_consent_token(configuration: &TokenConfiguration, token: &str) -> bool {
    configuration.scopes.iter().any(|scope| {
        !scope.api
            && configuration.binds(scope, token)
            && parameterized_scope::always_consent(&scope.attributes)
    })
}

/// Scopes to keep on a stored consent grant. An always-consent value is
/// asked every time and is not stored (`LoginActionsService.checkGranted`).
/// Outside a realm the list is unchanged.
pub(crate) async fn scopes_to_store(
    client_id: &str,
    scopes: &[String],
) -> Result<Vec<String>, Error> {
    let Some(realm) = super::current() else {
        return Ok(scopes.to_vec());
    };
    let configuration = configuration(&realm, client_id).await?;
    Ok(scopes
        .iter()
        .filter(|token| !always_consent_token(&configuration, token))
        .cloned()
        .collect())
}

/// Whether any requested scope carries `always.display.consent` so a prior
/// stored consent grant must not skip the consent screen.
pub(crate) async fn has_always_consent_scope(
    client_id: &str,
    scopes: &[String],
) -> Result<bool, Error> {
    let Some(realm) = super::current() else {
        return Ok(false);
    };
    let configuration = configuration(&realm, client_id).await?;
    Ok(scopes
        .iter()
        .any(|token| always_consent_token(&configuration, token)))
}

/// A username parameter that does not name another enabled member.
/// Keycloak resolves the user when the session exists (`UsernameScopeType`).
pub(crate) async fn refused_username_scope(
    realm: &Realm,
    client_id: &str,
    asked: &[String],
    user_id: Uuid,
    login_with_email: bool,
) -> Result<Option<String>, Error> {
    let configuration = configuration(realm, client_id).await?;
    for scope in configuration
        .scopes
        .iter()
        .filter(|scope| !scope.api && parameterized_scope::is_username(&scope.attributes))
    {
        for token in asked {
            if configuration.binds(scope, token) {
                let value = token
                    .strip_prefix(&scope.name)
                    .and_then(|rest| rest.strip_prefix(':'))
                    .map(str::trim)
                    .unwrap_or("");
                let found = resolve_username(realm, value, login_with_email).await?;
                let enabled = match found {
                    Some(id) => member_enabled(realm, id).await?,
                    None => false,
                };
                if !enabled || found == Some(user_id) {
                    return Ok(Some(token.clone()));
                }
            }
        }
    }
    Ok(None)
}

async fn resolve_username(
    realm: &Realm,
    parameter: &str,
    login_with_email: bool,
) -> Result<Option<Uuid>, Error> {
    use hekatekey_identity::scim::precis::user_name_key;
    let Some(key) = user_name_key(parameter) else {
        return Ok(None);
    };
    if let Some(id) = realm
        .storage
        .scim
        .member_named(realm.org_id, &key, false)
        .await?
    {
        return Ok(Some(id));
    }
    if login_with_email && parameter.contains('@') {
        return realm
            .storage
            .scim
            .member_named(realm.org_id, &key, true)
            .await;
    }
    Ok(None)
}

async fn member_enabled(realm: &Realm, user_id: Uuid) -> Result<bool, Error> {
    let (membership, access) = realm
        .storage
        .admin
        .member_standing(realm.org_id, user_id)
        .await?;
    Ok(membership.is_some()
        && access.user_disabled_at.is_none()
        && access.membership_suspended_at.is_none())
}

/// An organization scope the request named in a way Keycloak refuses.
///
/// `name`, `name:*` and `name:<alias>` are not mixed. A realm is one
/// organization, so `<alias>` has to be that realm's name: every member
/// belongs to it, and to no other.
fn refused_organization_scope(
    configuration: &TokenConfiguration,
    asked: &[String],
    realm_name: &str,
) -> Option<String> {
    let scopes = configuration
        .scopes
        .iter()
        .filter(|scope| !scope.api && scope.supports_organizations());
    for scope in scopes {
        match classify_organization_scope(asked, &scope.name) {
            Err(OrganizationScopeRefusal::Mixed) => return Some(scope.name.clone()),
            Ok(Some(OrganizationScopeForm::Specific(aliases))) => {
                if let Some(alias) = aliases.iter().find(|alias| alias.as_str() != realm_name) {
                    return Some(format!("{}:{alias}", scope.name));
                }
            }
            Ok(_) => {}
        }
    }
    None
}

/// Who is asked about scopes, and what they granted.
#[derive(Clone, Copy)]
pub(crate) struct Scopes<'a> {
    /// The scopes the token was requested with.
    pub requested: &'a [String],
    /// What the user granted; `None` for a client's own token.
    pub granted: Option<&'a [String]>,
    /// The client scopes of a token issued before, by name: they apply and
    /// no others, whatever the client has got since.
    pub issued: Option<&'a [String]>,
}

impl<'a> Scopes<'a> {
    /// Those of a token issued before.
    fn issued(names: &'a [String]) -> Self {
        Scopes {
            requested: names,
            granted: None,
            issued: Some(names),
        }
    }
}

/// The roles a token is made with, as in [`TokenRoles`] but before its
/// client's scope bounds them.
struct Held {
    roles: RoleClaims,
    only: Option<RoleClaims>,
}

impl From<RoleClaims> for Held {
    fn from(roles: RoleClaims) -> Self {
        Self { roles, only: None }
    }
}

impl Source {
    pub(crate) async fn load(
        realm: &Realm,
        client_id: &str,
        subject_id: Option<Uuid>,
    ) -> Result<Self, Error> {
        let store = realm.keycloak();
        let subject = || async {
            match subject_id {
                Some(id) => store.token_subject(realm.org_id, id).await,
                None => Ok(None),
            }
        };
        let ((configuration, seeded), mut found) =
            tokio::try_join!(seeded_configuration(realm, client_id), subject())?;
        if seeded {
            found = subject().await?;
        }
        // The subject of an agent's or an API key's token is no user.
        let (mut subject, held) = found.unwrap_or_else(|| {
            let subject = Subject {
                username: Some(service_account_username(&configuration.client_id)),
                ..Subject::default()
            };
            (subject, RoleClaims::default())
        });
        if let Some(id) = subject_id {
            fill_email(&realm.storage, realm.org_id, id, &mut subject.profile).await?;
        }
        Ok(Self {
            configuration,
            subject,
            held,
            admin_api_audience: realm.admin_api_audience(),
        })
    }

    /// The client scopes that apply.
    fn applied<'a>(&'a self, scopes: Scopes<'a>, held: &'a RoleClaims) -> Vec<&'a TokenScope> {
        match scopes.issued {
            Some(issued) => {
                // A stored token names a parameterized scope as `name:value`,
                // not by the scope's bare name.
                let mut found: Vec<&TokenScope> = self.configuration.named(issued).collect();
                for scope in &self.configuration.scopes {
                    if !scope.is_parameterized()
                        || found.iter().any(|have| have.scope_id == scope.scope_id)
                    {
                        continue;
                    }
                    if issued
                        .iter()
                        .any(|token| self.configuration.binds(scope, token))
                    {
                        found.push(scope);
                    }
                }
                found
            }
            None => self
                .configuration
                .applied(scopes.requested, scopes.granted, held)
                .collect(),
        }
    }

    /// Every role the subject holds.
    fn held(&self, role: Option<Role>, allows_account: bool) -> RoleClaims {
        RoleClaims {
            realm: realm_roles(role.map(|r| r.as_str()), &self.held.realm),
            clients: client_roles(&self.held.clients, allows_account),
        }
    }

    /// The roles of the live token `token` now: of one exchanged from another,
    /// no more than it says.
    fn held_by(&self, token: &AccessTokenClaims, allows_account: bool) -> Held {
        let exchanged = token.extra.contains_key(EXCHANGED);
        Held {
            roles: self.held(token.role, allows_account),
            only: exchanged.then(|| said_roles(&token.extra)),
        }
    }

    /// Set the `preferred_username` among `claims`, if there is one, to what
    /// the mappers say or to the name the user signs in with here, never the
    /// one their profile offers: applications tell users apart by it.
    fn name_member(&self, claims: &mut Map<String, Value>, mapped: &Map<String, Value>) {
        const NAME: &str = "preferred_username";
        if claims.remove(NAME).is_some() {
            let own = || self.subject.username.clone().map(Value::String);
            if let Some(name) = mapped.get(NAME).cloned().or_else(own) {
                claims.insert(NAME.into(), name);
            }
        }
    }

    pub(crate) fn configuration(&self) -> &TokenConfiguration {
        &self.configuration
    }

    /// The account id the mappers were loaded for.
    pub(crate) fn local_user_id(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.subject.id).ok()
    }

    /// Run the mappers of the client and of the scopes that apply, for
    /// `target` and at most so many bytes of claims.
    async fn mapped(
        &self,
        realm: &Realm,
        (target, budget): (Target, usize),
        scopes: Scopes<'_>,
        sign_in: &SignIn,
        held: &Held,
    ) -> Result<Mapped, Error> {
        let configuration = &self.configuration;
        let applied = self.applied(scopes, &held.roles);
        let mappers: Vec<ProtocolMapper> = applied
            .iter()
            .flat_map(|scope| &scope.mappers)
            .chain(&configuration.mappers)
            .cloned()
            .collect();
        let mut client = TokenClient {
            client_id: configuration.client_id.clone(),
            allowed_origins: allowed_origins(configuration),
            known_audiences: configuration.known_audiences.clone(),
            redirect_uris: configuration.redirect_uris.clone(),
            admin_api_audience: Some(self.admin_api_audience.clone()),
            ..TokenClient::default()
        };
        bind_parameterized(
            realm,
            configuration,
            &applied,
            scopes.requested,
            &mut client,
        )
        .await?;
        let roles = configuration.roles_in_scope(&applied, held.roles.clone());
        let roles = TokenRoles {
            held: &roles,
            only: held.only.as_ref(),
        };
        let lightweight = target == Target::Access && configuration.use_lightweight_access_token;
        Ok(evaluate_mode(
            &mappers,
            target,
            &client,
            &self.subject,
            sign_in,
            roles,
            budget,
            lightweight,
        ))
    }
}

/// Attach the parameterized scopes `applied` was asked for, and the users
/// and service accounts their mappers may read.
async fn bind_parameterized(
    realm: &Realm,
    configuration: &TokenConfiguration,
    applied: &[&TokenScope],
    requested: &[String],
    client: &mut TokenClient,
) -> Result<(), Error> {
    let mut grants = Vec::new();
    let mut subs = Vec::new();
    let mut user_grants: Vec<(usize, Vec<String>)> = Vec::new();
    for scope in applied {
        if !scope.is_parameterized() {
            continue;
        }
        let mappers: Vec<&ProtocolMapper> = scope
            .mappers
            .iter()
            .filter(|mapper| {
                matches!(
                    mapper.protocol_mapper.as_str(),
                    PARAMETERIZED_SCOPE
                        | PARAMETERIZED_AUDIENCE
                        | PARAMETERIZED_CLIENT_SUB
                        | PARAMETERIZED_USER_PROPERTY
                )
            })
            .collect();
        if mappers.is_empty() {
            continue;
        }
        let values: Vec<String> = requested
            .iter()
            .filter(|token| configuration.binds(scope, token))
            .filter_map(|token| {
                parameterized_scope::parameter(&scope.name, token).map(str::to_string)
            })
            .collect();
        if mappers
            .iter()
            .any(|mapper| mapper.protocol_mapper == PARAMETERIZED_CLIENT_SUB)
        {
            subs.extend(values.iter().cloned());
        }
        let index = grants.len();
        if mappers
            .iter()
            .any(|mapper| mapper.protocol_mapper == PARAMETERIZED_USER_PROPERTY)
            && parameterized_scope::is_username(&scope.attributes)
            && parameterized_scope::allow_user_data(&scope.attributes)
        {
            user_grants.push((index, values.clone()));
        }
        let scope_type = scope
            .attributes
            .get(parameterized_scope::SCOPE_TYPE)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        grants.push(ParameterizedGrant {
            mapper_ids: mappers.iter().map(|mapper| mapper.id).collect(),
            scope_type,
            repeatable: parameterized_scope::repeatable(&scope.attributes),
            allow_user_data: parameterized_scope::allow_user_data(&scope.attributes),
            values,
            users: Vec::new(),
        });
    }
    for (index, values) in user_grants {
        let mut users = Vec::with_capacity(values.len());
        for value in values {
            users.push(target_user(realm, &value).await?);
        }
        grants[index].users = users;
    }
    if !subs.is_empty() {
        client.service_account_subs = service_account_subs(realm, &subs).await?;
    }
    client.parameterized = grants;
    Ok(())
}

/// The user a username parameter names, when one exists.
///
/// Login with email is the realm default. Authorize already refused a
/// parameter this realm does not resolve, including when login with email
/// is off.
async fn target_user(realm: &Realm, parameter: &str) -> Result<Option<Subject>, Error> {
    let Some(id) = resolve_username(realm, parameter, realm.login_with_email_allowed).await? else {
        return Ok(None);
    };
    if !member_enabled(realm, id).await? {
        return Ok(None);
    }
    Ok(realm
        .keycloak()
        .token_subject(realm.org_id, id)
        .await?
        .map(|(subject, _)| subject))
}

/// Service-account user ids for the Keycloak `clientId`s in `clients`.
async fn service_account_subs(
    realm: &Realm,
    clients: &[String],
) -> Result<BTreeMap<String, String>, Error> {
    let known = realm.keycloak().keycloak_client_ids(realm.org_id).await?;
    let mut subs = BTreeMap::new();
    for client_id in clients {
        if subs.contains_key(client_id) {
            continue;
        }
        let internal = known
            .iter()
            .find(|(_, published)| *published == client_id)
            .map(|(id, _)| id.as_str())
            .unwrap_or(client_id.as_str());
        if let Some(account) = realm.keycloak().client_service_account(internal).await? {
            subs.insert(client_id.clone(), account.user_id.to_string());
        }
    }
    Ok(subs)
}

/// Replace `sign_in.amr` when the realm stored at least one authenticator
/// reference. An empty stored list leaves the session's own methods.
fn apply_amr_references(realm: &Realm, sign_in: &mut SignIn) {
    let internal = sign_in.amr.as_deref().unwrap_or(&[]);
    let clocks = hekatekey_identity::keycloak_import::amr_execution_clocks(
        sign_in
            .notes
            .get(hekatekey_identity::keycloak_import::AMR_COMPLETED_NOTE)
            .map(String::as_str),
    );
    let Some(issued) = hekatekey_identity::keycloak_import::amr_from_references_at(
        internal,
        sign_in.auth_time,
        &clocks,
        &realm.amr_references,
        chrono::Utc::now().timestamp(),
    ) else {
        return;
    };
    sign_in.amr = Some(issued);
}

/// Add Keycloak's claims to an access token about to be signed: what its
/// mappers say, from `source` or read here.
pub(crate) async fn enrich_access_token(
    realm: &Realm,
    claims: &mut AccessTokenClaims,
    alg: SigningAlgorithm,
    context: RealmContext,
) -> Result<(), Error> {
    let source = match context.source {
        Some(source) => source,
        None => Arc::new(Source::load(realm, &claims.client_id, claims.subject_uuid()).await?),
    };
    let client = source.configuration.client_id.clone();
    let requested = context.requested.unwrap_or_else(|| names(&claims.scope));
    let granted = context.granted.unwrap_or_else(|| requested.clone());
    let scopes = Scopes {
        requested: &requested,
        granted: (claims.kind == TokenSubjectKind::User).then_some(&granted),
        issued: None,
    };
    let is_delegated = claims.act.is_some() || claims.agent_id.is_some();
    let is_handoff = claims.may_act.is_some();
    let for_the_realm = claims.aud.is_only(&realm.default_audience);
    let allows_account = claims.kind == TokenSubjectKind::User
        && !is_delegated
        && !is_handoff
        && !claims.downscoped
        && for_the_realm
        // The one scope a client always asks for itself: `profile` may be
        // a default one, and a narrow token stays narrow.
        && requested.iter().any(|s| s == "openid")
        // Nothing maps the roles of the built-in `account` client to a
        // restricted client's scope.
        && !source.configuration.restricted;
    let mut sign_in = SignIn {
        auth_time: claims.auth_time.take(),
        acr: claims.acr.take(),
        amr: claims.amr.take(),
        ..context.sign_in
    };
    apply_amr_references(realm, &mut sign_in);
    let held = source.held(claims.role, allows_account);
    if context.roles.is_some() {
        claims.extra.insert(EXCHANGED.into(), json!(true));
    }
    // The one it is exchanged from may have been of a client with other
    // roles, or of a time the user had more. Preserve dynamic `<name>:<param>`
    // scope strings instead of collapsing to the bare scope name.
    let issued = context.issued.map(|names| -> Vec<String> {
        names
            .into_iter()
            .filter(|name| {
                source
                    .configuration
                    .scopes
                    .iter()
                    .any(|scope| scope.matches_requested(name) && scope.is_for(&held))
            })
            .collect()
    });
    let scopes = Scopes {
        issued: issued.as_deref(),
        ..scopes
    };
    let applied = source.applied(scopes, &held);
    claims.scope = source.configuration.scope_claim(scopes.requested, &applied);
    // The organization role is one of the roles its client's scope bounds.
    // One exchanged from another has the role that one had already.
    if source.configuration.restricted {
        let roles = source.configuration.roles_in_scope(&applied, held.clone());
        let in_scope = |role: &Role| roles.realm.iter().any(|name| name == role.as_str());
        claims.role = claims.role.filter(in_scope);
    }
    // A normal realm token takes its `aud` only from audience mappers
    // (`TokenManager.initToken` sets `azp` and leaves `aud` unset). The
    // client id and `account` get there when a mapper names them, including
    // the built-in audience-resolve mapper. A token asked for a resource,
    // handed on, delegated or downscoped keeps the audience it was given.
    let mapper_only = for_the_realm && !is_delegated && !is_handoff && !claims.downscoped;
    let mut audiences: Vec<String> = match &claims.aud {
        Audience::One(one) => vec![one.clone()],
        Audience::Many(many) => many.clone(),
    };
    // An exchange that asked for audiences other than the realm keeps only
    // those. One that carries the realm audience still names its client, so
    // the holder can introspect it. Keycloak's standard token exchange keeps
    // only the requested client ids and does not add the holder back.
    let asked_away = claims.downscoped && !claims.aud.contains(&realm.default_audience);
    if !is_handoff && !asked_away && !audiences.iter().any(|a| a == &client) {
        audiences.push(client.clone());
    }
    if allows_account && !audiences.iter().any(|a| a == "account") {
        audiences.push("account".to_string());
    }
    // Keycloak `TokenManager.initToken`: `azp` is the client's `clientId`.
    claims.extra.insert("typ".into(), json!("Bearer"));
    claims.extra.insert("azp".into(), json!(client));
    let said = names(&claims.scope);
    let unsaid_scopes: Vec<&TokenScope> = applied
        .iter()
        .copied()
        .filter(|scope| !said.iter().any(|name| scope.matches_requested(name)))
        .collect();
    let unsaid = scope_names_for(scopes.issued.unwrap_or(scopes.requested), &unsaid_scopes);
    if !unsaid.is_empty() {
        claims.extra.insert(APPLIED_SCOPES.into(), json!(unsaid));
    }
    claims.aud = Audience::Many(audiences.clone());
    let mapped = source
        .mapped(
            realm,
            (Target::Access, claim_budget(alg, claims)?),
            scopes,
            &sign_in,
            &Held {
                roles: held,
                only: context.roles,
            },
        )
        .await?;
    // A token asked for one resource, or handed to another party, is for
    // that alone. A normal realm token is only what the mappers named,
    // including `account` and a custom audience equal to this server's.
    if mapper_only {
        let mut named = Vec::new();
        for audience in mapped.audiences {
            if !named.contains(&audience) {
                named.push(audience);
            }
        }
        claims.aud = match named.len() {
            0 => Audience::Many(Vec::new()),
            1 => Audience::One(named.remove(0)),
            _ => Audience::Many(named),
        };
    } else {
        if for_the_realm && !is_delegated && !is_handoff {
            add_audiences(realm, &mut audiences, mapped.audiences);
        }
        claims.aud = if asked_away && audiences.len() == 1 {
            Audience::One(audiences.remove(0))
        } else {
            Audience::Many(audiences)
        };
    }
    let kept_audiences: Vec<String> = match &claims.aud {
        Audience::One(one) => vec![one.clone()],
        Audience::Many(many) => many.clone(),
    };
    let subject = (claims.kind == TokenSubjectKind::User)
        .then(|| mapped.subject.clone())
        .flatten();
    let mut mapped = mapped.claims;
    // Those with a field of their own, from the sign-in and not from what
    // the mapper made of it.
    claims.auth_time = mapped.remove("auth_time").and(sign_in.auth_time);
    claims.acr = mapped.remove("acr").and(sign_in.acr);
    claims.amr = mapped.remove("amr").and(sign_in.amr);
    // Hekatekey's own, always there.
    mapped.remove("client_id");
    for (name, value) in mapped {
        claims.extra.entry(name).or_insert(value);
    }
    // The pairwise mapper replaces `sub` on a user's access token. A
    // client's own token keeps the service-account id: nothing here has a
    // refresh family to find that account from a rewritten `sub`.
    if let Some(sub) = subject {
        claims.sub = sub;
    }
    // Client roles of a client the exchange did not ask for leave with it
    // (`TokenManager.restrictRequestedAudience`).
    if asked_away {
        if let Some(Value::Object(access)) = claims.extra.get_mut("resource_access") {
            access.retain(|name, _| kept_audiences.iter().any(|kept| kept == name));
        }
    }
    // Keycloak's `sid` is the user session (`TokenManager` copies
    // `userSession.getId()` onto the access token and the ID token). The
    // refresh family moves to `grant_id`, which revocation and token
    // exchange already read.
    if let (Some(session), Some(family)) = (
        sign_in
            .session_id
            .as_deref()
            .and_then(|sid| Uuid::parse_str(sid).ok()),
        claims.sid,
    ) {
        if family != session {
            claims
                .extra
                .insert("grant_id".into(), json!(family.to_string()));
            claims.sid = Some(session);
        }
    }
    // The mark is a replay-store row, not a prefix of `jti` and not a claim.
    // A token issued while the flag was off stays ordinary if the flag is
    // turned on later. Refresh mints a new `jti` and stamps that one.
    if source.configuration.use_lightweight_access_token {
        let Some(until) = chrono::DateTime::from_timestamp(claims.exp, 0) else {
            return Err(Error::Internal("access token exp is not a time".into()));
        };
        realm
            .storage
            .jwt_replay
            .record(
                hekatekey_identity::storage::LIGHTWEIGHT_ACCESS,
                &claims.jti,
                until,
            )
            .await?;
    }
    Ok(())
}

/// Add to `audiences` what audience mappers say: never the audiences this
/// server accepts at its own endpoints, which are no mapper's to give.
fn add_audiences(realm: &Realm, audiences: &mut Vec<String>, mapped: Vec<String>) {
    for audience in mapped {
        if audience != realm.default_audience
            && audience != "account"
            && !audiences.contains(&audience)
        {
            audiences.push(audience);
        }
    }
}

/// What a realm's token needs to know beyond its claims.
#[derive(Clone, Debug, Default)]
pub(crate) struct RealmContext {
    /// Read already for this grant; else it is read when the token is made.
    pub source: Option<Arc<Source>>,
    /// The scopes requested, by their Keycloak names; else the token's.
    pub requested: Option<Vec<String>>,
    /// The scopes the user granted; else those requested.
    pub granted: Option<Vec<String>>,
    /// For a token exchanged from another: the client scopes of that one.
    pub issued: Option<Vec<String>>,
    /// For a token exchanged from another: the roles of that one.
    pub roles: Option<RoleClaims>,
    /// The sign-in, but for what the claims say of it themselves.
    pub sign_in: SignIn,
}

/// Whether `presented` is the pairwise `sub` a mapper of `client_id` writes
/// for `user_id`. Used when an ID token hint carries that `sub`.
pub(crate) async fn pairwise_hint_matches(
    realm: &Realm,
    client_id: &str,
    user_id: Uuid,
    presented: &str,
) -> Result<bool, Error> {
    let configuration = realm
        .keycloak()
        .token_configuration(realm.org_id, client_id)
        .await?;
    let mut mappers: Vec<ProtocolMapper> = configuration
        .scopes
        .iter()
        .flat_map(|scope| scope.mappers.clone())
        .collect();
    mappers.extend(configuration.mappers);
    let client = TokenClient {
        client_id: configuration.client_id,
        redirect_uris: configuration.redirect_uris,
        ..TokenClient::default()
    };
    Ok(accepts_pairwise_sub(
        &mappers,
        &client,
        &user_id.to_string(),
        presented,
    ))
}

/// The client scopes `token` was issued with: those its `scope` names and
/// those it leaves out.
pub(crate) fn applied_scopes(token: &AccessTokenClaims) -> Vec<String> {
    let mut all = names(&token.scope);
    all.extend(unsaid_scopes(token));
    all
}

/// The roles an access token with `claims` says it has (`realm_access` and
/// `resource_access`).
fn said_roles(claims: &Map<String, Value>) -> RoleClaims {
    let roles = |access: Option<&Value>| -> Vec<String> {
        let listed = access.and_then(|access| access.get("roles")?.as_array());
        let names = listed.into_iter().flatten().filter_map(Value::as_str);
        names.map(str::to_string).collect()
    };
    let clients = claims.get("resource_access").and_then(Value::as_object);
    RoleClaims {
        realm: roles(claims.get("realm_access")),
        clients: clients
            .into_iter()
            .flatten()
            .map(|(client, access)| (client.clone(), roles(Some(access))))
            .collect(),
    }
}

/// Those of `scopes` that are still OpenID Connect ones, of the API whose
/// catalog is `api`, or the client's in a realm.
pub(crate) fn known_scopes(
    source: Option<&Source>,
    api: &ScopeSet,
    scopes: &[String],
) -> Vec<String> {
    let of_client = |name: &str| {
        source.is_some_and(|source| {
            source
                .configuration
                .scopes
                .iter()
                .any(|scope| source.configuration.binds(scope, name))
        })
    };
    let known = |name: &str| OPENID_SCOPES.contains(&name) || api.allows(name) || of_client(name);
    scopes.iter().filter(|name| known(name)).cloned().collect()
}

/// The `scope` a token of the grant of `granted` to `client_id` would have
/// now, made with `scopes`: in a realm, with the client scopes that are for
/// the member `user_id` with `role`.
pub(crate) async fn grant_scope(
    client_id: &str,
    api: &ScopeSet,
    scopes: &[String],
    granted: Option<&Vec<String>>,
    (user_id, role): (Uuid, Role),
) -> Result<String, Error> {
    let source = match super::current() {
        Some(realm) => {
            let source = Source::load(&realm, client_id, Some(user_id)).await?;
            Some((realm, source))
        }
        None => None,
    };
    let known = known_scopes(source.as_ref().map(|(_, source)| source), api, scopes);
    let Some((_, source)) = &source else {
        return Ok(known.join(" "));
    };
    let held = source.held(Some(role), false);
    let granted = granted.map_or(scopes, Vec::as_slice);
    let configuration = &source.configuration;
    let applied: Vec<&TokenScope> = configuration
        .applied(&known, Some(granted), &held)
        .collect();
    Ok(configuration.scope_claim(&known, &applied))
}

/// Whether a sign-in to `client_id` of the member `user_id` with `role` may
/// have offline access: not when the client's `offline_access` scope is for
/// roles they do not hold.
pub(crate) async fn permits_offline_access(
    client_id: &str,
    user_id: Uuid,
    role: Role,
) -> Result<bool, Error> {
    let Some(realm) = super::current() else {
        return Ok(true);
    };
    let source = Source::load(&realm, client_id, Some(user_id)).await?;
    let held = source.held(Some(role), false);
    let mut scopes = source.configuration.scopes.iter();
    Ok(scopes.all(|scope| scope.name != "offline_access" || scope.is_for(&held)))
}

/// The client scopes and the roles a token has, for one exchanged from it:
/// the exchange never gives more.
#[derive(Clone, Debug, Default)]
pub(crate) struct ClientScopes {
    /// Those its `scope` names.
    pub said: Vec<String>,
    /// Those it leaves out.
    pub unsaid: Vec<String>,
    /// Its roles; `None` outside a realm.
    pub roles: Option<RoleClaims>,
    /// Its organization role, when it says one.
    pub role: Option<Role>,
}

impl ClientScopes {
    /// The client scopes of the access token `token`.
    pub(crate) async fn of_token(token: &AccessTokenClaims) -> Result<Self, Error> {
        let Some(realm) = super::current() else {
            return Ok(Self {
                role: token.role,
                ..Self::default()
            });
        };
        let configuration = configuration(&realm, &token.client_id).await?;
        let token_names = names(&token.scope);
        let said: Vec<String> = token_names
            .into_iter()
            .filter(|name| {
                configuration
                    .scopes
                    .iter()
                    .any(|scope| !scope.api && scope.matches_requested(name))
            })
            .collect();
        Ok(Self {
            said,
            unsaid: unsaid_scopes(token),
            roles: Some(said_roles(&token.extra)),
            role: token.role,
        })
    }

    /// Those of the access tokens of a sign-in to `client_id` that granted
    /// `scopes`, of the member `user_id` with `role`.
    pub(crate) async fn of_grant(
        client_id: &str,
        scopes: &[String],
        user_id: Uuid,
        role: Role,
    ) -> Result<Self, Error> {
        let Some(realm) = super::current() else {
            return Ok(Self {
                role: Some(role),
                ..Self::default()
            });
        };
        let source = Source::load(&realm, client_id, Some(user_id)).await?;
        let configuration = &source.configuration;
        let allows_account = scopes.iter().any(|s| s == "openid") && !configuration.restricted;
        let held = source.held(Some(role), allows_account);
        let applied: Vec<&TokenScope> =
            configuration.applied(scopes, Some(scopes), &held).collect();
        let roles = configuration.roles_in_scope(&applied, held.clone());
        let in_scope = |role: &Role| roles.realm.iter().any(|name| name == role.as_str());
        let role = Some(role).filter(in_scope);
        let asked = Scopes {
            requested: scopes,
            granted: Some(scopes),
            issued: None,
        };
        let target = (Target::Access, usize::MAX);
        let mapped = source
            .mapped(
                &realm,
                target,
                asked,
                &SignIn::default(),
                &held.clone().into(),
            )
            .await?;
        let (said, unsaid): (Vec<&TokenScope>, Vec<&TokenScope>) = applied
            .into_iter()
            .partition(|scope| scope.in_token_scope() && !scope.api);
        let said_names = scope_names_for(scopes, &said);
        let unsaid_names = scope_names_for(scopes, &unsaid);
        Ok(Self {
            said: said_names,
            unsaid: unsaid_names,
            roles: Some(said_roles(&mapped.claims)),
            role,
        })
    }
}

/// Resolve applied [`TokenScope`]s to the concrete scope strings carried in
/// `scope` or `APPLIED_SCOPES`, preserving matched `<name>:<param>` strings
/// for dynamic scopes instead of collapsing to the bare scope name.
fn scope_names_for(requested: &[String], scopes: &[&TokenScope]) -> Vec<String> {
    let mut out = Vec::new();
    for scope in scopes {
        if scope.is_dynamic() {
            for req in requested {
                if scope.matches_requested(req) && !out.contains(req) {
                    out.push(req.clone());
                }
            }
        } else if !out.contains(&scope.name) {
            out.push(scope.name.clone());
        }
    }
    out
}

/// The client scopes `token` was issued with that its `scope` leaves out.
fn unsaid_scopes(token: &AccessTokenClaims) -> Vec<String> {
    token
        .extra
        .get(APPLIED_SCOPES)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|name| name.as_str().map(str::to_string))
        .collect()
}

/// The names in a `scope`.
fn names(scope: &str) -> Vec<String> {
    scope
        .split(' ')
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

/// The `typ` of a Keycloak refresh token: `Offline` when it outlives its
/// session, else `Refresh` (Keycloak `TokenUtil.TOKEN_TYPE_OFFLINE` /
/// `TOKEN_TYPE_REFRESH`).
pub fn refresh_token_typ(offline: bool) -> &'static str {
    if offline {
        OFFLINE_TYP
    } else {
        REFRESH_TYP
    }
}

pub(crate) const REFRESH_TYP: &str = "Refresh";
pub(crate) const OFFLINE_TYP: &str = "Offline";

/// `allowed-origins`: Keycloak `WebOriginsUtils.resolveValidWebOrigins`.
/// Redirect origins are included only when `webOrigins` contains `+`.
fn allowed_origins(configuration: &TokenConfiguration) -> Vec<String> {
    hekatekey_identity::web_origin::resolve_web_origins(
        &configuration.redirect_uris,
        &configuration.web_origins,
    )
}

/// The notes Keycloak keeps of who asked, and from where
/// (`ServiceAccountConstants`). A user's sign-in and a client's own sign-in
/// share them.
pub(crate) fn session_notes(client_id: &str, address: Option<String>) -> BTreeMap<String, String> {
    let mut notes = BTreeMap::from([
        ("client_id".to_string(), client_id.to_string()),
        ("clientId".to_string(), client_id.to_string()),
    ]);
    if let Some(address) = address {
        notes.insert("clientHost".into(), address.clone());
        notes.insert("clientAddress".into(), address);
    }
    notes
}

/// The notes of a client's own sign-in.
pub(crate) fn service_account_notes(
    source: &Source,
    address: Option<String>,
) -> BTreeMap<String, String> {
    session_notes(&source.configuration.client_id, address)
}

/// Add Keycloak's claims to an ID token about to be signed. `asked` are the
/// claims the `claims` parameter asked for in it, which stay whatever the
/// mappers say.
pub(crate) async fn enrich_id_token(
    realm: &Realm,
    (source, scopes): (&Source, Scopes<'_>),
    role: Option<Role>,
    mut sign_in: SignIn,
    asked: &(dyn Fn(&str) -> bool + Sync),
    claims: &mut IdTokenClaims,
    alg: SigningAlgorithm,
) -> Result<(), Error> {
    sign_in.auth_time = claims.auth_time;
    sign_in.acr = claims.acr.clone();
    sign_in.amr = claims.amr.clone();
    apply_amr_references(realm, &mut sign_in);
    let budget = claim_budget(alg, claims)?;
    let held = source.held(role, false).into();
    let mapped = source
        .mapped(realm, (Target::Id, budget), scopes, &sign_in, &held)
        .await?;
    if let Some(sub) = mapped.subject.clone() {
        claims.sub = sub;
    }
    let kept = |name: &str| mapped.claims.contains_key(name) || asked(name);
    if !kept("auth_time") {
        claims.auth_time = None;
    }
    if !kept("acr") {
        claims.acr = None;
    }
    if !kept("amr") {
        claims.amr = None;
    } else {
        claims.amr = sign_in.amr.clone();
    }
    if !mapped.audiences.is_empty() {
        let mut audiences: Vec<String> = match &claims.aud {
            Audience::One(one) => vec![one.clone()],
            Audience::Many(many) => many.clone(),
        };
        add_audiences(realm, &mut audiences, mapped.audiences);
        claims.aud = Audience::Many(audiences);
    }
    claims.extra.insert("typ".into(), json!("ID"));
    claims
        .extra
        .entry("jti")
        .or_insert_with(|| json!(Uuid::new_v4().to_string()));
    source.name_member(&mut claims.extra, &mapped.claims);
    for (name, value) in mapped.claims {
        // The rest of these have fields of their own.
        if matches!(name.as_str(), "auth_time" | "acr" | "amr" | "nonce") {
            continue;
        }
        claims.extra.entry(name).or_insert(value);
    }
    Ok(())
}

/// Add to `body` the claims a realm's UserInfo answers with for the token
/// `claims`, of the scopes it was issued with. What `body` has already stays,
/// but for the user's name.
pub(crate) async fn extend_userinfo(
    realm: &Realm,
    claims: &AccessTokenClaims,
    user_id: Option<Uuid>,
    sign_in: SignIn,
    body: &mut Map<String, Value>,
) -> Result<(), Error> {
    let source = Source::load(
        realm,
        &claims.client_id,
        user_id.or_else(|| claims.subject_uuid()),
    )
    .await?;
    let issued = applied_scopes(claims);
    let scopes = Scopes::issued(&issued);
    let held = source.held_by(claims, false);
    let mapped = source
        .mapped(
            realm,
            (Target::UserInfo, usize::MAX),
            scopes,
            &sign_in,
            &held,
        )
        .await?;
    source.name_member(body, &mapped.claims);
    let subject = (claims.kind == TokenSubjectKind::User)
        .then(|| mapped.subject.clone())
        .flatten();
    for (name, value) in mapped.claims {
        body.entry(name).or_insert(value);
    }
    if let Some(sub) = subject {
        body.insert("sub".into(), json!(sub));
    }
    Ok(())
}

/// Extra authorization parameters of the grant that issued `token`, as
/// `client_request_param_<name>`. Other grant notes stay out.
async fn issued_request_notes(
    realm: &Realm,
    token: &AccessTokenClaims,
) -> Result<BTreeMap<String, String>, Error> {
    let family_id = if token.extra.contains_key("grant_id") {
        token
            .extra
            .get("grant_id")
            .and_then(Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok())
    } else {
        token.sid
    };
    let Some(family_id) = family_id else {
        return Ok(BTreeMap::new());
    };
    let Some(status) = realm
        .storage
        .refresh_tokens
        .family_status(family_id)
        .await?
    else {
        return Ok(BTreeMap::new());
    };
    if status.family.org_id != realm.org_id {
        return Ok(BTreeMap::new());
    }
    let Some(context) = status.family.context.as_ref() else {
        return Ok(BTreeMap::new());
    };
    Ok(context
        .notes
        .iter()
        .filter(|(name, _)| is_client_request_param(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect())
}

/// `auth_time`, `acr` and `amr` of the grant that issued `token`.
///
/// A realm access token names that grant in `grant_id` (`sid` is the
/// session). Any other token still uses `sid` as the family. Missing or
/// another realm's family yields an empty sign-in, and the caller keeps
/// what the access token itself still carries.
async fn issued_sign_in(realm: &Realm, token: &AccessTokenClaims) -> Result<SignIn, Error> {
    let family_id = if token.extra.contains_key("grant_id") {
        token
            .extra
            .get("grant_id")
            .and_then(Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok())
    } else {
        token.sid
    };
    let Some(family_id) = family_id else {
        return Ok(SignIn::default());
    };
    let Some(status) = realm
        .storage
        .refresh_tokens
        .family_status(family_id)
        .await?
    else {
        return Ok(SignIn::default());
    };
    if status.family.org_id != realm.org_id {
        return Ok(SignIn::default());
    }
    let Some(context) = status.family.context.as_ref() else {
        return Ok(SignIn::default());
    };
    Ok(SignIn {
        auth_time: context.auth_time.map(|at| at.timestamp()),
        acr: context.acr.clone(),
        amr: (!context.amr.is_empty()).then(|| context.amr.clone()),
        notes: context.notes.clone(),
        ..SignIn::default()
    })
}

/// Claims the token endpoint JSON carries beside the tokens
/// (`TokenManager.transformAccessTokenResponse`). A hardcoded claim and a
/// session note with `access.tokenResponse.claim` exactly `true`. Other
/// mappers ignore that switch. The access token names the client by its
/// Keycloak `clientId`; the mappers are stored under Hekatekey's id.
/// Failure to read them does not fail the tokens: the caller logs it.
pub(crate) async fn token_response_claims(
    realm: &Realm,
    token: &AccessTokenClaims,
) -> Result<Map<String, Value>, Error> {
    // [`client_ids::from_claim`] is what verification does before
    // introspection, so a client mapper is found the same way.
    let Some(client_id) = super::client_ids::from_claim(&token.client_id).await? else {
        return Ok(Map::new());
    };
    let source = Source::load(realm, &client_id, token.subject_uuid()).await?;
    let issued = applied_scopes(token);
    let scopes = Scopes::issued(&issued);
    let mut notes = token
        .extra
        .iter()
        .filter_map(|(name, value)| {
            let text = value.as_str()?.to_string();
            is_session_note(name).then_some((name.clone(), text))
        })
        .collect::<BTreeMap<_, _>>();
    notes.insert(
        "client_id".to_string(),
        source.configuration.client_id.clone(),
    );
    for (name, value) in issued_request_notes(realm, token).await? {
        notes.entry(name).or_insert(value);
    }
    let recorded = issued_sign_in(realm, token).await?;
    for (name, value) in recorded.notes {
        notes.entry(name).or_insert(value);
    }
    let sign_in = SignIn {
        auth_time: token.auth_time.or(recorded.auth_time),
        acr: token.acr.clone().or(recorded.acr),
        amr: token.amr.clone().or(recorded.amr),
        session_id: token
            .extra
            .get("session_state")
            .and_then(Value::as_str)
            .map(str::to_string),
        nonce: token
            .extra
            .get("nonce")
            .and_then(Value::as_str)
            .map(str::to_string),
        notes,
        ..SignIn::default()
    };
    let allows_account =
        token.aud.contains("account") && names(&token.scope).iter().any(|s| s == "openid");
    let held = source.held_by(token, allows_account);
    let mapped = source
        .mapped(
            realm,
            (Target::TokenResponse, usize::MAX),
            scopes,
            &sign_in,
            &held,
        )
        .await?;
    Ok(mapped.claims)
}

/// The claims a realm's introspection adds for the live access token
/// `token`, of the scopes it was issued with, and its subject's username.
pub(crate) async fn introspection_claims(
    realm: &Realm,
    token: &AccessTokenClaims,
    user_id: Option<Uuid>,
) -> Result<(Map<String, Value>, Vec<String>), Error> {
    let source = Source::load(
        realm,
        &token.client_id,
        user_id.or_else(|| token.subject_uuid()),
    )
    .await?;
    let issued = applied_scopes(token);
    let scopes = Scopes::issued(&issued);
    // The notes of a client's own sign-in are in its token alone.
    let mut notes = token
        .extra
        .iter()
        .filter_map(|(name, value)| {
            let text = value.as_str()?.to_string();
            is_session_note(name).then_some((name.clone(), text))
        })
        .collect::<BTreeMap<_, _>>();
    notes.insert(
        "client_id".to_string(),
        source.configuration.client_id.clone(),
    );
    // The extra authorization parameters are client-session notes. They are
    // not claims of the access token, so introspection reads them from the
    // grant. A value already on the token wins.
    for (name, value) in issued_request_notes(realm, token).await? {
        notes.entry(name).or_insert(value);
    }
    // The access token drops acr, amr and auth_time when their mappers leave
    // them out. Introspection still reads the sign-in (`AcrProtocolMapper`
    // uses the user session, not the access token's copy).
    let recorded = issued_sign_in(realm, token).await?;
    let sign_in = SignIn {
        auth_time: token.auth_time.or(recorded.auth_time),
        acr: token.acr.clone().or(recorded.acr),
        amr: token.amr.clone().or(recorded.amr),
        session_id: token
            .extra
            .get("session_state")
            .and_then(Value::as_str)
            .map(str::to_string),
        nonce: token
            .extra
            .get("nonce")
            .and_then(Value::as_str)
            .map(str::to_string),
        notes,
        ..SignIn::default()
    };
    // As when it was issued: an exchanged token keeps the audience and not
    // the roles.
    let allows_account =
        token.aud.contains("account") && names(&token.scope).iter().any(|s| s == "openid");
    let held = source.held_by(token, allows_account);
    let target = (Target::Introspection, usize::MAX);
    let mapped = source
        .mapped(realm, target, scopes, &sign_in, &held)
        .await?;
    let audiences = mapped.audiences;
    let mut claims = mapped.claims;
    claims.remove("client_id");
    if let Some(username) = &source.subject.username {
        claims.insert("username".into(), json!(username));
    }
    for name in ["typ", "azp"] {
        if let Some(value) = token.extra.get(name) {
            claims.insert(name.into(), value.clone());
        }
    }
    Ok((claims, audiences))
}

/// Add audience-mapper values to an introspection `aud` that already echoes
/// the access token. A mapper whose access switch is off still reaches the
/// introspection response when its introspection switch is on.
pub(crate) fn merge_mapped_audiences(
    realm: &Realm,
    body: &mut Map<String, Value>,
    mapped: Vec<String>,
) {
    let mut audiences = match body.get("aud") {
        Some(Value::String(one)) => vec![one.clone()],
        Some(Value::Array(many)) => many
            .iter()
            .filter_map(|value| value.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    let before = audiences.len();
    add_audiences(realm, &mut audiences, mapped);
    if audiences.len() == before {
        return;
    }
    let value = if audiences.len() == 1 {
        json!(audiences.remove(0))
    } else {
        json!(audiences)
    };
    body.insert("aud".into(), value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realm_roles_are_the_member_role_then_those_held() {
        let held = ["member", "reader"].map(str::to_string);
        assert_eq!(realm_roles(Some("owner"), &[]), ["owner"]);
        assert!(realm_roles(None, &[]).is_empty());
        assert_eq!(realm_roles(Some("member"), &held), ["member", "reader"]);
        let held = [
            "uma_authorization",
            "default-roles-acme",
            "reader",
            "offline_access",
            "editor",
        ]
        .map(str::to_string);
        assert_eq!(
            realm_roles(Some("owner"), &held),
            [
                "owner",
                "editor",
                "reader",
                "default-roles-acme",
                "offline_access",
                "uma_authorization"
            ]
        );
    }

    #[test]
    fn offline_access_refresh_tokens_are_typ_offline() {
        assert_eq!(refresh_token_typ(true), "Offline");
        assert_eq!(refresh_token_typ(false), "Refresh");
    }

    #[test]
    fn the_account_clients_roles_are_there_only_when_allowed() {
        let held = BTreeMap::from([
            ("acme-web".to_string(), vec!["web-admin".to_string()]),
            (
                "account".to_string(),
                vec!["manage-account".to_string(), "delete-account".to_string()],
            ),
        ]);
        let with = client_roles(&held, true);
        assert_eq!(with["acme-web"], ["web-admin"]);
        assert_eq!(
            with["account"],
            [
                "manage-account",
                "manage-account-links",
                "view-profile",
                "delete-account"
            ]
        );
        let without = client_roles(&held, false);
        assert_eq!(without["acme-web"], ["web-admin"]);
        assert!(!without.contains_key("account"));
    }

    #[test]
    fn unsaid_dynamic_scope_preserves_parameterized_name_in_applied_scopes() {
        let mut attrs = Map::new();
        attrs.insert("is.dynamic.scope".into(), json!("true"));
        attrs.insert("dynamic.scope.regexp".into(), json!("^files:[a-z0-9-]+$"));
        attrs.insert("include.in.token.scope".into(), json!("false"));
        let files_scope = TokenScope {
            scope_id: Uuid::now_v7(),
            name: "files".to_string(),
            optional: true,
            attributes: attrs,
            mappers: Vec::new(),
            roles: Vec::new(),
            api: false,
        };
        let cfg = TokenConfiguration {
            scopes: vec![files_scope],
            ..TokenConfiguration::default()
        };
        let requested = vec!["openid".to_string(), "files:abc".to_string()];
        let roles = RoleClaims::default();
        let applied: Vec<&TokenScope> = cfg.applied(&requested, Some(&requested), &roles).collect();
        let scope_claim = cfg.scope_claim(&requested, &applied);
        assert_eq!(scope_claim, "openid");

        let said = names(&scope_claim);
        let unsaid_scopes: Vec<&TokenScope> = applied
            .iter()
            .copied()
            .filter(|scope| !said.iter().any(|name| scope.matches_requested(name)))
            .collect();
        let unsaid = scope_names_for(&requested, &unsaid_scopes);
        assert_eq!(unsaid, vec!["files:abc".to_string()]);
        assert!(!unsaid.iter().any(|s| s == "files"));
    }

    #[test]
    fn targets_only_default_audience_distinguishes_default_and_resource_tokens() {
        let default_aud = "https://api.acme.test";
        assert!(Audience::One(default_aud.into()).is_only(default_aud));
        assert!(!Audience::One("https://reports.acme.test".into()).is_only(default_aud));
        assert!(
            !Audience::Many(vec!["https://reports.acme.test".into(), default_aud.into(),])
                .is_only(default_aud)
        );
    }
}
