//! Storage of the Keycloak-compatible surface: realms, client ids, roles and
//! their composites, client scopes, attributes.
//!
//! A backend may leave this port out ([`crate::storage::Storage::keycloak`]
//! is optional); the server then mounts no Keycloak route.

use std::collections::{BTreeMap, HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde_json::Value;
use uuid::Uuid;

use crate::refresh::RefreshPolicy;
use crate::session::SessionRule;
use crate::session_lifetimes::ClientLifetimes;
use crate::signing_key::SealedPrivateKey;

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

/// A built-in client scope a realm starts with, and whether it is one of
/// the realm's default (`Some(false)`) or optional (`Some(true)`) scopes.
pub struct BuiltinScope {
    pub name: &'static str,
    pub representation: Value,
    pub optional: Option<bool>,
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

    /// Give the realm its built-in client scopes, the first time only.
    async fn seed_client_scopes(
        &self,
        org_id: Uuid,
        builtins: &[BuiltinScope],
    ) -> Result<(), Error>;

    /// The realm's client scopes, by name.
    async fn client_scopes(&self, org_id: Uuid) -> Result<Vec<ClientScopeRow>, Error>;

    /// Create a client scope; `false` when the realm has one by that name.
    async fn create_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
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

    /// Take the scope off the client's default (or optional) scopes.
    async fn remove_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error>;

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

    /// What the user signs in with, and since when.
    async fn credential_dates(&self, user_id: Uuid) -> Result<CredentialDates, Error>;

    /// Rename a group; SCIM readers see a new version of it.
    async fn rename_group(&self, org_id: Uuid, group_id: Uuid, name: &str) -> Result<(), Error>;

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
