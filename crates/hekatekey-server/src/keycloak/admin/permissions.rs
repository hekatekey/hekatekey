//! What a caller who holds only some `realm-management` roles may do
//! ([`hekatekey_identity::keycloak_admin_roles`]).
//!
//! Owners, admins and [`super::ADMIN_SCOPE`] keys administer the whole
//! realm. Anyone else of the organization, a service account above all, has
//! the roles they were granted, read from storage on every request, so one
//! taken away stops working at once. [`need`] lists what each route asks
//! for, as Keycloak's `fgap` evaluators do; a route missing from it is for
//! full administrators.
//!
//! Such a caller never gives, or reaches through what they manage, more
//! than they hold: [`Admin::check_grants`] on roles and groups (Keycloak
//! `RolePermissions.checkAdminRoles`), and, where Keycloak has no check,
//! [`Admin::check_user`] and [`Admin::check_client`] on the accounts and
//! clients that hold more, whose password or secret would be a way to it.

use std::collections::HashSet;

use axum::http::Method;
use hekatekey_identity::admin::acts_on;
use hekatekey_identity::keycloak_admin_roles::AdminRole::{self, *};
use hekatekey_identity::keycloak_admin_roles::{built_in_client_ids, AdminRoles};
use hekatekey_identity::keycloak_import::BUILT_IN_CLIENTS;
use hekatekey_identity::keycloak_storage::RoleHolder;
use hekatekey_identity::oauth_client::OAuthClient;
use hekatekey_identity::protocol_mapper::ProtocolMapper;
use hekatekey_identity::role::Role;
use uuid::Uuid;

use super::scope_mappings::client_scope;
use super::{db, Admin, KcError, KcResult, Realm, ADMIN_SCOPE};
use crate::{HekatekeyState, Principal};

/// The prefix of the realm routes.
const REALM: &str = "/admin/realms/{realm}";

/// What a caller holds.
#[derive(Clone, Debug)]
pub(crate) enum Access {
    /// The whole realm.
    Full,
    /// These roles, and nothing without one.
    Limited(AdminRoles),
}

/// What a route asks of a limited caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Need {
    /// Full administrators only.
    Full,
    /// Any `realm-management` role; the handler narrows what it shows.
    AnyRole,
    /// One role of each list.
    Each(&'static [&'static [AdminRole]]),
}

const READ_REALM: &[AdminRole] = &[ViewRealm, ManageRealm];
const READ_USERS: &[AdminRole] = &[ViewUsers, ManageUsers];
const SEARCH_USERS: &[AdminRole] = &[QueryUsers, ViewUsers, ManageUsers];
const SEARCH_GROUPS: &[AdminRole] = &[QueryGroups, ViewUsers, ManageUsers];
const READ_CLIENTS: &[AdminRole] = &[ViewClients, ManageClients];
const READ_ORGANIZATIONS: &[AdminRole] = &[ViewOrganizations, ManageOrganizations];
const SEARCH_ORGANIZATIONS: &[AdminRole] =
    &[QueryOrganizations, ViewOrganizations, ManageOrganizations];

const READ_AUTHORIZATION: &[AdminRole] = &[ViewAuthorization, ManageAuthorization];
const MANAGE_AUTHORIZATION: &[AdminRole] = &[ManageAuthorization, ManageClients];

/// The need of `method` on the matched route `path`; `None` when nobody
/// decided one.
pub(super) fn need(method: &Method, path: &str) -> Option<Need> {
    let path = path.strip_suffix('/').unwrap_or(path);
    let read = method == Method::GET || method == Method::HEAD;
    if path == "/admin/serverinfo" || path == "/admin/{realm}/console/whoami" {
        return Some(Need::AnyRole);
    }
    if path == "/admin/realms" {
        return Some(if read { Need::AnyRole } else { Need::Full });
    }
    let route = path.strip_prefix(REALM)?;
    let either = |reads, writes| Need::Each(if read { reads } else { writes });
    Some(match route {
        "" if read => Need::AnyRole,
        // Deleting the realm is not the realm's to grant.
        "" if method == Method::DELETE => Need::Full,
        "" => Need::Each(&[&[ManageRealm]]),
        "/keys" | "/credential-registrators" => Need::Each(&[READ_REALM]),
        "/push-revocation" | "/clear-realm-cache" | "/clear-user-cache" | "/clear-keys-cache"
        | "/clear-crl-cache" => Need::Each(&[&[ManageRealm]]),
        "/localization" | "/localization/{locale}" | "/localization/{locale}/{key}" => {
            either(&[READ_REALM], &[&[ManageRealm]])
        }
        "/clients-initial-access" | "/clients-initial-access/{id}" => {
            either(&[READ_CLIENTS], &[&[ManageClients]])
        }
        // The handlers ask for the whole realm (`Admin::check_everything`).
        "/partialImport" | "/partial-export" => Need::Each(&[&[ManageRealm]]),
        "/client-session-stats" => Need::Each(&[READ_REALM]),
        "/sessions/{session}" | "/logout-all" => Need::Each(&[&[ManageUsers]]),
        "/attack-detection/brute-force/users" | "/attack-detection/brute-force/users/{id}" => {
            either(&[READ_USERS], &[&[ManageUsers]])
        }
        "/events" | "/admin-events" | "/events/config" => {
            either(&[&[ViewEvents, ManageEvents]], &[&[ManageEvents]])
        }
        // client scopes
        "/client-scopes" => either(
            &[&[ViewClients, ManageClients, QueryClients]],
            &[&[ManageClients]],
        ),
        "/client-scopes/{id}" => either(&[READ_CLIENTS], &[&[ManageClients]]),
        "/default-default-client-scopes"
        | "/default-default-client-scopes/{id}"
        | "/default-optional-client-scopes"
        | "/default-optional-client-scopes/{id}" => either(&[READ_CLIENTS], &[&[ManageRealm]]),
        "/default-groups" | "/default-groups/{groupId}" => either(&[READ_REALM], &[&[ManageRealm]]),
        // Changing what tokens say takes the realm's administration too
        // (`ProtocolMappersResource.requireManageProtocolMappers`;
        // `Admin::check_token_settings`).
        "/clients/{id}/default-client-scopes"
        | "/clients/{id}/default-client-scopes/{scope}"
        | "/clients/{id}/optional-client-scopes"
        | "/clients/{id}/optional-client-scopes/{scope}" => {
            either(&[READ_CLIENTS], &[&[ManageClients], &[ManageRealm]])
        }
        // `ClientResource.getAvailableClientScopes` calls `requireManage`.
        "/clients/{id}/available-client-scopes" => Need::Each(&[&[ManageClients]]),
        _ if route.starts_with("/clients/{id}/scope-mappings")
            || route.starts_with("/client-scopes/{id}/scope-mappings") =>
        {
            either(&[READ_CLIENTS], &[&[ManageClients], &[ManageRealm]])
        }
        // An example token is about a user, whom the handler asks about.
        _ if route.starts_with("/clients/{id}/evaluate-scopes/") => Need::Each(&[READ_CLIENTS]),
        _ if route.starts_with("/clients/{id}/protocol-mappers/")
            || route.starts_with("/client-scopes/{id}/protocol-mappers/") =>
        {
            either(&[READ_CLIENTS], &[&[ManageClients], &[ManageRealm]])
        }
        // authentication flows, executions and authenticator configs
        "/authentication/flows"
        | "/authentication/flows/{id}"
        | "/authentication/flows/{alias}/copy"
        | "/authentication/flows/{alias}/executions"
        | "/authentication/flows/{alias}/executions/flow"
        | "/authentication/flows/{alias}/executions/execution"
        | "/authentication/executions"
        | "/authentication/executions/{id}"
        | "/authentication/executions/{id}/raise-priority"
        | "/authentication/executions/{id}/lower-priority"
        | "/authentication/executions/{id}/config"
        | "/authentication/config/{id}" => either(&[READ_REALM], &[&[ManageRealm]]),
        // users
        "/authentication/required-actions"
        | "/authentication/required-actions/{alias}"
        | "/authentication/required-actions/{alias}/raise-priority"
        | "/authentication/required-actions/{alias}/lower-priority"
        | "/users/profile"
        | "/users/profile/metadata" => either(
            &[&[ViewRealm, ManageRealm, QueryUsers, ViewUsers, ManageUsers]],
            &[&[ManageRealm]],
        ),
        "/users" => either(&[SEARCH_USERS], &[&[ManageUsers]]),
        "/users/count" => Need::Each(&[SEARCH_USERS]),
        // groups
        "/groups" => either(&[SEARCH_GROUPS], &[&[ManageUsers]]),
        "/groups/count" => Need::Each(&[SEARCH_GROUPS]),
        // roles
        "/roles" => either(
            &[&[ViewRealm, ManageRealm, ManageIdentityProviders]],
            &[&[ManageRealm]],
        ),
        "/roles/{name}/users" => Need::Each(&[READ_REALM, SEARCH_USERS]),
        "/roles/{name}/groups" => Need::Each(&[READ_REALM, SEARCH_GROUPS]),
        "/roles/{name}" | "/roles/{name}/composites" => either(&[READ_REALM], &[&[ManageRealm]]),
        // The role's container decides (`Admin::check_role`).
        "/roles-by-id/{id}" | "/roles-by-id/{id}/composites" => either(
            &[&[ViewRealm, ManageRealm, ViewClients, ManageClients]],
            &[&[ManageRealm, ManageClients]],
        ),
        // clients
        "/clients" => either(
            &[&[ViewClients, ManageClients, QueryClients]],
            &[&[CreateClient, ManageClients]],
        ),
        "/clients/{id}/session-count"
        | "/clients/{id}/user-sessions"
        | "/clients/{id}/offline-session-count"
        | "/clients/{id}/offline-sessions" => Need::Each(&[READ_CLIENTS]),
        // `ClientResource.regenerateRegistrationAccessToken` calls `requireManage`.
        "/clients/{id}/client-secret"
        | "/clients/{id}/client-secret/rotated"
        | "/clients/{id}/registration-access-token" => Need::Each(&[&[ManageClients]]),
        "/clients/{id}/roles/{name}/users" => Need::Each(&[READ_CLIENTS, SEARCH_USERS]),
        // These answer with a private key.
        "/clients/{id}/certificates/{attr}/generate"
        | "/clients/{id}/certificates/{attr}/generate-and-download"
        | "/clients/{id}/certificates/{attr}/download" => Need::Full,
        "/clients/{id}"
        | "/clients/{id}/installation/providers/{provider_id}"
        | "/clients/{id}/certificates/{attr}"
        | "/clients/{id}/certificates/{attr}/upload-certificate"
        | "/clients/{id}/service-account-user"
        | "/clients/{id}/roles"
        | "/clients/{id}/roles/{name}"
        | "/clients/{id}/roles/{name}/composites" => either(&[READ_CLIENTS], &[&[ManageClients]]),
        // authorization services. An export is of the whole of it, for the
        // one who manages it; asking what would be granted changes nothing.
        "/clients/{id}/authz/resource-server/settings"
        | "/clients/{id}/authz/resource-server/import" => Need::Each(&[MANAGE_AUTHORIZATION]),
        "/clients/{id}/authz/resource-server/policy/evaluate"
        | "/clients/{id}/authz/resource-server/permission/evaluate" => {
            Need::Each(&[READ_AUTHORIZATION])
        }
        _ if route.starts_with("/clients/{id}/authz/resource-server") => {
            either(&[READ_AUTHORIZATION], &[MANAGE_AUTHORIZATION])
        }
        // identity providers
        "/identity-provider/instances"
        | "/identity-provider/instances/{alias}"
        | "/identity-provider/instances/{alias}/export"
        | "/identity-provider/instances/{alias}/mappers"
        | "/identity-provider/instances/{alias}/mappers/{id}"
        | "/identity-provider/instances/{alias}/mapper-types"
        | "/identity-provider/providers/{provider_id}" => either(
            &[&[ViewIdentityProviders, ManageIdentityProviders]],
            &[&[ManageIdentityProviders]],
        ),
        // Organizations live on the realm; `query-organizations` opens list and
        // count (seeing none without `view-organizations`/`manage-organizations`),
        // `view-organizations` opens read endpoints, and `manage-organizations`
        // opens mutations (with anti-escalation checks on members).
        "/organizations" => either(&[SEARCH_ORGANIZATIONS], &[&[ManageOrganizations]]),
        "/organizations/count" => Need::Each(&[SEARCH_ORGANIZATIONS]),
        "/organizations/members/{id}/organizations" => Need::Each(&[READ_ORGANIZATIONS]),
        "/organizations/{id}"
        | "/organizations/{id}/members"
        | "/organizations/{id}/members/count"
        | "/organizations/{id}/members/{member}"
        | "/organizations/{id}/identity-providers"
        | "/organizations/{id}/identity-providers/{alias}" => {
            either(&[READ_ORGANIZATIONS], &[&[ManageOrganizations]])
        }
        // User impersonation requires the explicit `impersonation` role (or
        // `realm-admin` / full administration); `manage-users` alone is refused.
        "/users/{id}/impersonation" => Need::Each(&[&[Impersonation]]),
        // LDAP directories; the handlers ask for a full administrator
        // where one is added or changed.
        "/components" | "/components/{id}" => either(&[READ_REALM], &[&[ManageRealm]]),
        "/testLDAPConnection" | "/testSMTPConnection" => Need::Each(&[&[ManageRealm]]),
        "/user-storage/{id}/name" | "/user-storage/{id}/status" => {
            either(&[READ_USERS], &[&[ManageUsers]])
        }
        "/user-storage/{id}/sync"
        | "/user-storage/{id}/remove-imported-users"
        | "/user-storage/{id}/unlink-users"
        | "/user-storage/{id}/confirm-removals"
        | "/user-storage/{id}/members/{user}/release-name"
        | "/user-storage/{id}/mappers/{mapper}/sync" => Need::Each(&[&[ManageUsers]]),
        // Everything of one user or group.
        _ if ["/users/{id}", "/groups/{id}", "/group-by-path/"]
            .iter()
            .any(|p| route.starts_with(p)) =>
        {
            either(&[READ_USERS], &[&[ManageUsers]])
        }
        _ => return None,
    })
}

impl Need {
    fn met_by(self, roles: &AdminRoles) -> bool {
        match self {
            Need::Full => false,
            Need::AnyRole => !roles.is_empty(),
            Need::Each(lists) => lists.iter().all(|any| roles.holds_any(any)),
        }
    }
}

/// The admin roles `user_id` (a member or a service account) holds.
pub(super) async fn admin_roles(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> KcResult<AdminRoles> {
    let held = state
        .keycloak()
        .effective_roles(org_id, user_id)
        .await
        .map_err(db("reading admin roles"))?;
    Ok(AdminRoles::among(org_id, &held))
}

fn exceeds() -> KcError {
    KcError::new(
        axum::http::StatusCode::FORBIDDEN,
        "this would reach administration rights you do not hold",
    )
}

impl Admin {
    /// What `principal` holds in its own organization. A user's token issued
    /// to an application (`delegated`) carries none of their admin roles:
    /// signing in to an application is not handing it the realm, whatever
    /// roles are mapped to the application's scope. A service account's roles
    /// are bound by its client's scope.
    pub(super) async fn access_of(
        state: &HekatekeyState,
        principal: &Principal,
        operator: bool,
        delegated: bool,
    ) -> KcResult<Access> {
        let org_id = principal.org_id();
        if let Principal::User { session_id, .. } = principal {
            if crate::auth::federated::is_impersonated_session(state, *session_id).await? {
                return Ok(Access::Limited(AdminRoles::default()));
            }
        }
        let subject = match principal {
            _ if operator => return Ok(Access::Full),
            Principal::User { role, .. } if role.can_manage() && !delegated => {
                return Ok(Access::Full)
            }
            Principal::ApiKey { .. } if principal.allows(ADMIN_SCOPE) => return Ok(Access::Full),
            Principal::User { user_id, .. } if !delegated => *user_id,
            Principal::ApiKey { client_id, .. } => *client_id,
            _ => return Ok(Access::Limited(AdminRoles::default())),
        };
        let mut held = state.keycloak().effective_roles(org_id, subject).await?;
        if let Some(account) = state.keycloak().service_account(org_id, subject).await? {
            if let Some(scope) = client_scope(state, org_id, &account.client_id).await? {
                held.retain(|role| scope.contains(role));
            }
        }
        Ok(Access::Limited(AdminRoles::among(org_id, &held)))
    }

    /// Whether the caller holds only `realm-management` roles, not full organization administration.
    pub(super) fn is_limited(&self) -> bool {
        matches!(self.access, Access::Limited(_))
    }

    /// Whether the caller meets `need` in their own organization.
    pub(super) fn meets(&self, need: Need) -> bool {
        match &self.access {
            Access::Full => true,
            Access::Limited(roles) => need.met_by(roles),
        }
    }

    /// Whether the caller holds one of `roles`, or everything.
    pub(super) fn holds(&self, roles: &[AdminRole]) -> bool {
        match &self.access {
            Access::Full => true,
            Access::Limited(held) => held.holds_any(roles),
        }
    }

    pub(super) fn sees_realm(&self) -> bool {
        self.holds(READ_REALM)
    }

    pub(super) fn sees_users(&self) -> bool {
        self.holds(READ_USERS)
    }

    pub(super) fn sees_clients(&self) -> bool {
        self.holds(READ_CLIENTS)
    }

    pub(super) fn sees_organizations(&self) -> bool {
        self.holds(READ_ORGANIZATIONS)
    }

    /// Whether the caller may read, or change, a role of the realm
    /// (`client` false) or of a client.
    pub(super) fn check_role(&self, client: bool, change: bool) -> KcResult<()> {
        let allowed = match (client, change) {
            (false, false) => self.sees_realm(),
            (false, true) => self.holds(&[ManageRealm]),
            (true, false) => self.sees_clients(),
            (true, true) => self.holds(&[ManageClients]),
        };
        allowed.then_some(()).ok_or_else(KcError::forbidden)
    }

    /// Refuse to give or take `roles`, already expanded through their
    /// composites, when an admin role among them is not the caller's.
    pub(super) fn check_grants(&self, realm: &Realm, roles: &HashSet<Uuid>) -> KcResult<()> {
        match &self.access {
            Access::Full => Ok(()),
            Access::Limited(held) if held.covers(&AdminRoles::among(realm.org_id, roles)) => Ok(()),
            Access::Limited(_) => Err(exceeds()),
        }
    }

    /// Refuse to change what tokens say to a caller who does not administer
    /// the realm: every reader of a token believes it. That is protocol
    /// mappers, the client scopes of a client and whether it has the full
    /// scope; every route that writes one asks here. Keycloak's allowlist of
    /// mappers for such callers
    /// (`ALLOWED_PROTOCOL_MAPPER_TYPES_FOR_CLIENT_ADMINISTRATORS`) is empty
    /// unless set, and is not kept here.
    pub(super) fn check_token_settings(&self, changed: bool) -> KcResult<()> {
        if changed && !self.holds(&[ManageRealm]) {
            return Err(KcError::forbidden());
        }
        Ok(())
    }

    /// [`Self::check_token_settings`] for protocol mappers `from` that
    /// become `to`.
    pub(super) fn check_mappers(
        &self,
        from: &[ProtocolMapper],
        to: &[ProtocolMapper],
    ) -> KcResult<()> {
        let within = |mappers: &[ProtocolMapper], others: &[ProtocolMapper]| {
            mappers.iter().all(|m| {
                let m = m.effective();
                others
                    .iter()
                    .map(ProtocolMapper::effective)
                    .any(|other| ProtocolMapper { id: m.id, ..other } == m)
            })
        };
        self.check_token_settings(!(within(from, to) && within(to, from)))
    }

    /// Refuse what only a full administrator may do.
    pub(super) fn check_everything(&self) -> KcResult<()> {
        match &self.access {
            Access::Full => Ok(()),
            Access::Limited(held) if held.covers_all() => Ok(()),
            Access::Limited(_) => Err(exceeds()),
        }
    }

    /// Refuse what changes who vouches for the realm's owners and admins to
    /// everyone else, whatever admin roles they hold: signing in through it,
    /// they would be them.
    pub(super) fn check_vouching(&self) -> KcResult<()> {
        match &self.access {
            Access::Full => Ok(()),
            Access::Limited(_) => Err(exceeds()),
        }
    }

    /// Refuse membership roles that manage the organization to a caller who
    /// does not hold all of it.
    pub(super) fn check_membership_roles(&self, roles: &[Role]) -> KcResult<()> {
        match &self.access {
            Access::Limited(_) if roles.iter().any(|r| r.can_manage()) => Err(exceeds()),
            _ => Ok(()),
        }
    }

    /// Refuse to change a user who holds more than the caller: an owner or
    /// admin, a platform operator, or someone with other admin roles. A full
    /// administrator changes everyone but an owner, whom only an owner or an
    /// operator does.
    pub(super) async fn check_user(
        &self,
        state: &HekatekeyState,
        realm: &Realm,
        holder: RoleHolder,
    ) -> KcResult<()> {
        let role = match holder {
            RoleHolder::User(id) => Some(state.orgs.get_membership(realm.org_id, id).await?.role),
            RoleHolder::ServiceAccount(_) | RoleHolder::Group(_) => None,
        };
        if role.is_some_and(|role| !acts_on(self.acting_as, role)) {
            return Err(exceeds());
        }
        if let RoleHolder::User(id) = holder {
            if !self.operator && state.storage.admin.is_platform_admin(id).await? {
                return Err(exceeds());
            }
        }
        // Check the owning client BEFORE the `Access::Full` early return so
        // non-operator realm admins cannot disable, delete, or modify the
        // service account of an `all_organizations: true` client.
        if let RoleHolder::ServiceAccount(id) = holder {
            if let Some(account) = state
                .keycloak()
                .service_account(realm.org_id, id)
                .await
                .map_err(db("reading a service account"))?
            {
                match state
                    .oauth
                    .store
                    .get_in_org(realm.org_id, &account.client_id)
                    .await
                {
                    Ok(client) => self.check_client(state, realm, &client).await?,
                    Err(e) if e.is_not_found() => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let Access::Limited(held) = &self.access else {
            return Ok(());
        };
        let user_id = match holder {
            RoleHolder::User(id) => {
                if role.is_some_and(|role| role.can_manage()) {
                    return Err(exceeds());
                }
                id
            }
            RoleHolder::ServiceAccount(id) => id,
            RoleHolder::Group(_) => return Ok(()),
        };
        if held.covers(&admin_roles(state, realm.org_id, user_id).await?) {
            Ok(())
        } else {
            Err(exceeds())
        }
    }

    /// Refuse to change a client, or see its secret, when what it can do
    /// exceeds the caller: it is open to all organizations (unless the caller
    /// is a platform operator), its service account holds more, a scope it
    /// registered administers the organization, or it is an agent's.
    pub(super) async fn check_client(
        &self,
        state: &HekatekeyState,
        realm: &Realm,
        client: &OAuthClient,
    ) -> KcResult<()> {
        if !self.operator {
            let policy = state
                .provider
                .oidc
                .client_policy(&client.client_id)
                .await
                .map_err(db("reading a client's policy"))?;
            if policy.all_organizations {
                return Err(KcError::forbidden());
            }
        }
        let Access::Limited(held) = &self.access else {
            return Ok(());
        };
        let scopes = client.metadata.scope.as_deref().unwrap_or_default();
        if scopes
            .split(' ')
            .any(crate::clients::is_administrative_scope)
            || state
                .agents
                .find_by_client(&client.client_id)
                .await?
                .is_some()
        {
            return Err(exceeds());
        }
        let account = state
            .keycloak()
            .client_service_account(&client.client_id)
            .await
            .map_err(db("reading a service account"))?;
        match account {
            Some(account)
                if !held.covers(&admin_roles(state, realm.org_id, account.user_id).await?) =>
            {
                Err(exceeds())
            }
            _ => Ok(()),
        }
    }
}

/// The stock clients and their roles are the same in every realm and not
/// anyone's to change. A client an administrator named `broker` before there
/// was that is not it.
pub(super) fn check_not_built_in(realm: &Realm, client_id: Option<&str>) -> KcResult<()> {
    let ids = built_in_client_ids(realm.org_id);
    let found = BUILT_IN_CLIENTS
        .into_iter()
        .zip(ids.iter())
        .find(|(_, id)| Some(id.as_str()) == client_id);
    match found {
        Some((name, _)) => Err(KcError::bad_request(format!(
            "{name} and its roles are built in and cannot be changed"
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles(names: &[AdminRole]) -> AdminRoles {
        let org = Uuid::nil();
        let ids: Vec<Uuid> = names.iter().map(|r| r.id(org)).collect();
        AdminRoles::among(org, &ids)
    }

    fn allows(method: Method, path: &str, held: &[AdminRole]) -> bool {
        need(&method, &format!("{REALM}{path}"))
            .unwrap()
            .met_by(&roles(held))
    }

    /// Every path given to `Routes` in `super::router`, as axum matches it.
    fn routes() -> Vec<String> {
        let source = include_str!("mod.rs");
        let router = &source[source.find("pub fn router()").unwrap()
            ..source
                .find("/// Routes registered with and without")
                .unwrap()];
        router
            .split("format!(\"{r}")
            .skip(1)
            .map(|rest| {
                let path = &rest[..rest.find('"').unwrap()];
                format!("{REALM}{}", path.replace("{{", "{").replace("}}", "}"))
            })
            .collect()
    }

    #[test]
    fn every_route_says_what_it_needs() {
        let routes = routes();
        assert!(routes.len() > 60, "{}", routes.len());
        for path in routes {
            for method in [Method::GET, Method::POST, Method::PUT, Method::DELETE] {
                assert!(need(&method, &path).is_some(), "{method} {path}");
                assert_eq!(
                    need(&method, &path),
                    need(&method, &format!("{path}/")),
                    "{method} {path}/"
                );
            }
        }
        assert_eq!(need(&Method::GET, "/admin/realms/{realm}/new-thing"), None);
    }

    #[test]
    fn no_route_but_the_brief_ones_is_open_without_a_role() {
        for path in routes() {
            for method in [Method::GET, Method::POST, Method::PUT, Method::DELETE] {
                assert!(
                    !need(&method, &path).unwrap().met_by(&AdminRoles::default()),
                    "{method} {path}"
                );
            }
        }
        assert!(!allows(Method::DELETE, "", &AdminRole::ALL));
    }

    #[test]
    fn reading_does_not_write_and_one_area_is_not_another() {
        assert!(allows(
            Method::GET,
            "/credential-registrators",
            &[ViewRealm]
        ));
        assert!(allows(
            Method::GET,
            "/credential-registrators",
            &[ManageRealm]
        ));
        assert!(!allows(
            Method::GET,
            "/credential-registrators",
            &[ViewUsers]
        ));
        assert!(allows(Method::GET, "/users/{id}", &[ViewUsers]));
        assert!(!allows(Method::PUT, "/users/{id}", &[ViewUsers]));
        assert!(allows(
            Method::POST,
            "/users/{id}/role-mappings/realm",
            &[ManageUsers]
        ));
        assert!(!allows(
            Method::POST,
            "/users/{id}/role-mappings/realm",
            &[ManageRealm, ManageClients]
        ));
        assert!(!allows(Method::GET, "/users/{id}", &[QueryUsers]));
        assert!(allows(Method::GET, "/users", &[QueryUsers]));
        assert!(!allows(
            Method::GET,
            "/clients/{id}/client-secret",
            &[ViewClients]
        ));
        assert!(!allows(
            Method::GET,
            "/clients/{id}/client-secret/rotated",
            &[ViewClients]
        ));
        assert!(allows(
            Method::GET,
            "/clients/{id}/client-secret/rotated",
            &[ManageClients]
        ));
        assert!(allows(
            Method::DELETE,
            "/clients/{id}/client-secret/rotated",
            &[ManageClients]
        ));
        assert!(!allows(
            Method::POST,
            "/clients/{id}/registration-access-token",
            &[ViewClients]
        ));
        assert!(allows(
            Method::POST,
            "/clients/{id}/registration-access-token",
            &[ManageClients]
        ));
        assert!(!allows(Method::GET, "/roles/{name}/users", &[ViewRealm]));
        assert!(allows(
            Method::GET,
            "/roles/{name}/users",
            &[ViewRealm, ViewUsers]
        ));
        assert!(!allows(Method::GET, "/roles/{name}/groups", &[ViewRealm]));
        assert!(!allows(Method::GET, "/roles/{name}/groups", &[QueryGroups]));
        assert!(allows(
            Method::GET,
            "/roles/{name}/groups",
            &[ViewRealm, QueryGroups]
        ));
        assert!(allows(
            Method::GET,
            "/roles/{name}/groups",
            &[ManageRealm, ViewUsers]
        ));
        assert!(!allows(Method::PUT, "/users/profile", &[ManageUsers]));
        assert!(allows(Method::GET, "/authentication/flows", &[ViewRealm]));
        assert!(!allows(Method::GET, "/authentication/flows", &[ViewUsers]));
        assert!(!allows(Method::POST, "/authentication/flows", &[ViewRealm]));
        assert!(allows(
            Method::PUT,
            "/authentication/flows/{alias}/executions",
            &[ManageRealm]
        ));
        assert!(allows(
            Method::POST,
            "/authentication/flows/{alias}/copy",
            &[ManageRealm]
        ));
        assert!(!allows(
            Method::POST,
            "/authentication/flows/{alias}/copy",
            &[ViewRealm]
        ));
        assert!(allows(
            Method::GET,
            "/authentication/executions/{id}",
            &[ViewRealm]
        ));
        assert!(!allows(
            Method::DELETE,
            "/authentication/executions/{id}",
            &[ViewRealm]
        ));
        assert!(allows(
            Method::POST,
            "/authentication/executions/{id}/raise-priority",
            &[ManageRealm]
        ));
        assert!(allows(
            Method::GET,
            "/authentication/config/{id}",
            &[ViewRealm]
        ));
        assert!(allows(
            Method::PUT,
            "/authentication/config/{id}",
            &[ManageRealm]
        ));
        assert!(!allows(
            Method::DELETE,
            "/authentication/config/{id}",
            &[ViewRealm]
        ));
        assert!(!allows(Method::DELETE, "/events", &[ViewEvents]));
        // create-client opens POST /clients only, not reads, updates, deletes, or secrets.
        assert!(allows(Method::POST, "/clients", &[CreateClient]));
        assert!(!allows(Method::GET, "/clients", &[CreateClient]));
        assert!(!allows(Method::GET, "/clients/{id}", &[CreateClient]));
        assert!(!allows(Method::PUT, "/clients/{id}", &[CreateClient]));
        assert!(!allows(Method::DELETE, "/clients/{id}", &[CreateClient]));
        assert!(!allows(
            Method::GET,
            "/clients/{id}/client-secret",
            &[CreateClient]
        ));
        // query-groups opens GET /groups and /groups/count only.
        assert!(allows(Method::GET, "/groups", &[QueryGroups]));
        assert!(allows(Method::GET, "/groups/count", &[QueryGroups]));
        assert!(!allows(Method::GET, "/groups/{id}", &[QueryGroups]));
        assert!(!allows(Method::POST, "/groups", &[QueryGroups]));
        assert!(!allows(Method::PUT, "/groups/{id}", &[QueryGroups]));
        assert!(!allows(Method::DELETE, "/groups/{id}", &[QueryGroups]));
        // organizations roles: query < view < manage.
        assert!(allows(Method::GET, "/organizations", &[QueryOrganizations]));
        assert!(allows(
            Method::GET,
            "/organizations/count",
            &[QueryOrganizations]
        ));
        assert!(!allows(
            Method::GET,
            "/organizations/{id}",
            &[QueryOrganizations]
        ));
        assert!(!allows(
            Method::POST,
            "/organizations",
            &[QueryOrganizations]
        ));
        assert!(allows(
            Method::GET,
            "/organizations/{id}",
            &[ViewOrganizations]
        ));
        assert!(allows(
            Method::GET,
            "/organizations/{id}/members",
            &[ViewOrganizations]
        ));
        assert!(allows(
            Method::GET,
            "/organizations/members/{id}/organizations",
            &[ViewOrganizations]
        ));
        assert!(!allows(
            Method::POST,
            "/organizations",
            &[ViewOrganizations]
        ));
        assert!(!allows(
            Method::PUT,
            "/organizations/{id}",
            &[ViewOrganizations]
        ));
        assert!(!allows(
            Method::DELETE,
            "/organizations/{id}",
            &[ViewOrganizations]
        ));
        assert!(allows(
            Method::POST,
            "/organizations",
            &[ManageOrganizations]
        ));
        assert!(allows(
            Method::POST,
            "/organizations/{id}/members",
            &[ManageOrganizations]
        ));
        assert!(allows(
            Method::DELETE,
            "/organizations/{id}/identity-providers/{alias}",
            &[ManageOrganizations]
        ));
        // impersonation is distinct from manage-users.
        assert!(allows(
            Method::POST,
            "/users/{id}/impersonation",
            &[Impersonation]
        ));
        assert!(!allows(
            Method::POST,
            "/users/{id}/impersonation",
            &[ManageUsers]
        ));
        assert!(!allows(
            Method::POST,
            "/users/{id}/impersonation",
            &[ViewUsers]
        ));
    }
}
