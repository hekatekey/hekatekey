//! Service accounts: the user behind a client's `client_credentials`
//! (Keycloak `ClientManager.enableServiceAccount`,
//! `ServiceAccountConstants`), under `/users` and
//! `/clients/{id}/service-account-user`.
//!
//! A client has one while it has the `client_credentials` grant: made when
//! the grant is switched on or first needed, gone with the grant or the
//! client. It holds roles, groups and attributes, and can be disabled,
//! which stops its client's tokens. It is no account (see
//! `hekatekey_identity::keycloak_storage::ServiceAccount`), so what a
//! person signs in with, or is written to at, is refused here.

use chrono::Utc;
use hekatekey_identity::keycloak_admin_roles::{BROKER, REALM_MANAGEMENT};
use hekatekey_identity::keycloak_representation::user;
use hekatekey_identity::keycloak_storage::{service_account_username, RoleHolder, ServiceAccount};
use hekatekey_identity::oauth_client::{
    client_subject_uuid, ClientMetadata, OAuthClient, GRANT_CLIENT_CREDENTIALS,
};
use hekatekey_identity::scim::store::ScimUserRecord;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::ClientIds;
use super::users::{all_records, record};
use super::{db, millis, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

/// A user of the realm: a member of the organization, or a client.
pub(super) enum Account {
    Member(Box<ScimUserRecord>),
    Service(ServiceAccount),
}

impl Account {
    pub(super) fn holder(&self) -> RoleHolder {
        match self {
            Account::Member(record) => RoleHolder::User(record.user_id),
            Account::Service(account) => RoleHolder::ServiceAccount(account.user_id),
        }
    }

    pub(super) fn user_id(&self) -> Uuid {
        match self {
            Account::Member(record) => record.user_id,
            Account::Service(account) => account.user_id,
        }
    }

    /// The member, for what a service account has no part in.
    pub(super) fn member(self) -> KcResult<ScimUserRecord> {
        match self {
            Account::Member(record) => Ok(*record),
            Account::Service(_) => Err(KcError::bad_request(
                "a service account does not sign in: it has no password, email or credentials",
            )),
        }
    }
}

/// The user whose id is `raw`.
pub(super) async fn account(state: &HekatekeyState, org_id: Uuid, raw: &str) -> KcResult<Account> {
    if let Ok(id) = Uuid::parse_str(raw) {
        let found = state
            .keycloak()
            .service_account(org_id, id)
            .await
            .map_err(db("reading a service account"))?;
        if let Some(account) = found {
            return Ok(Account::Service(account));
        }
    }
    Ok(Account::Member(Box::new(record(state, org_id, raw).await?)))
}

/// The user whose id is `raw`, to change: refused when they hold more than
/// the caller ([`Admin::check_user`]).
pub(super) async fn account_to_change(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    raw: &str,
) -> KcResult<Account> {
    let account = account(state, realm.org_id, raw).await?;
    admin.check_user(state, realm, account.holder()).await?;
    Ok(account)
}

/// Its UserRepresentation.
pub(super) fn representation(account: &ServiceAccount, ids: &ClientIds) -> Value {
    let mut user = json!({
        "id": account.user_id,
        "username": account.username,
        "enabled": account.enabled,
        "emailVerified": false,
        "serviceAccountClientId": ids.of(&account.client_id),
        "createdTimestamp": millis(account.created_at),
        "totp": false,
        "disableableCredentialTypes": [],
        "requiredActions": [],
        "notBefore": 0,
        "access": {
            "manageGroupMembership": true,
            "view": true,
            "mapRoles": true,
            "impersonate": false,
            "manage": true
        }
    });
    if let Some(first) = &account.first_name {
        user["firstName"] = json!(first);
    }
    if let Some(last) = &account.last_name {
        user["lastName"] = json!(last);
    }
    if account
        .attributes
        .as_object()
        .is_some_and(|a| !a.is_empty())
    {
        user["attributes"] = account.attributes.clone();
    }
    user
}

pub(super) async fn representations(state: &HekatekeyState, realm: &Realm) -> KcResult<Vec<Value>> {
    let ids = ClientIds::load(state, realm).await?;
    Ok(all(state, realm)
        .await?
        .iter()
        .map(|account| representation(account, &ids))
        .collect())
}

pub(super) async fn all(state: &HekatekeyState, realm: &Realm) -> KcResult<Vec<ServiceAccount>> {
    state
        .keycloak()
        .service_accounts(realm.org_id)
        .await
        .map_err(db("listing service accounts"))
}

/// Refuse a username a service account has: usernames are unique in a
/// realm.
pub(super) async fn check_username(
    state: &HekatekeyState,
    realm: &Realm,
    wanted: &str,
) -> KcResult<()> {
    if all(state, realm)
        .await?
        .iter()
        .any(|a| a.username == wanted)
    {
        return Err(KcError::conflict("User exists with same username or email"));
    }
    Ok(())
}

/// `PUT /users/{id}` of a service account. A tool sends back the whole
/// representation it read, so what it leaves unchanged is accepted.
pub(super) async fn update(
    state: &HekatekeyState,
    mut account: ServiceAccount,
    body: &Map<String, Value>,
) -> KcResult<()> {
    let text = |name: &str| body.get(name).and_then(Value::as_str).map(str::trim);
    let given = |name: &str| {
        body.get(name).is_some_and(|v| match v {
            Value::Null => false,
            Value::Bool(on) => *on,
            Value::String(s) => !s.trim().is_empty(),
            Value::Array(items) => !items.is_empty(),
            _ => true,
        })
    };
    if text("username").is_some_and(|u| !u.is_empty() && u.to_lowercase() != account.username) {
        return Err(KcError::bad_request(
            "a service account's username follows its client's clientId",
        ));
    }
    for name in ["email", "emailVerified", "credentials", "requiredActions"] {
        if given(name) {
            return Err(KcError::bad_request(format!(
                "{name}: a service account does not sign in and has no email"
            )));
        }
    }
    if let Some(enabled) = body.get("enabled").and_then(Value::as_bool) {
        account.enabled = enabled;
    }
    let name = |value: &str| Some(value.to_string()).filter(|v| !v.is_empty());
    if let Some(first) = text("firstName") {
        account.first_name = name(first);
    }
    if let Some(last) = text("lastName") {
        account.last_name = name(last);
    }
    if let Some(attributes) = body.get("attributes").filter(|v| !v.is_null()) {
        let normalized = user::attributes(attributes)?;
        if let Some(map) = normalized.as_object() {
            for key in map.keys() {
                if user::persistent_name_id_target(key).is_some() {
                    return Err(KcError::bad_request(format!(
                        "attribute '{key}' is reserved for user SAML persistent NameIDs"
                    )));
                }
            }
        }
        account.attributes = normalized;
    }
    state
        .keycloak()
        .update_service_account(&account)
        .await
        .map_err(db("updating a service account"))
}

pub(super) fn is_enabled(metadata: &ClientMetadata) -> bool {
    metadata
        .grant_types()
        .iter()
        .any(|g| g == GRANT_CLIENT_CREDENTIALS)
}

/// Refuse a new client the name of a built-in one. A client that has it
/// already, from before it was built in, stays its administrator's.
pub(super) fn check_name(keycloak_id: &str) -> KcResult<()> {
    if keycloak_id == REALM_MANAGEMENT || keycloak_id == BROKER {
        return Err(KcError::conflict(format!(
            "Client {keycloak_id} already exists"
        )));
    }
    Ok(())
}

/// Before a client `keycloak_id` is written: its service account's username
/// is free. Pass `current_client_id = Some(&client.client_id)` on update so
/// a case-only rename does not collide with this client's own service account.
pub(super) async fn check(
    state: &HekatekeyState,
    realm: &Realm,
    keycloak_id: &str,
    current_client_id: Option<&str>,
    metadata: &ClientMetadata,
) -> KcResult<()> {
    if !is_enabled(metadata) {
        return Ok(());
    }
    let wanted = service_account_username(keycloak_id);
    let taken = all_records(state, realm.org_id)
        .await?
        .iter()
        .any(|r| r.user_name().eq_ignore_ascii_case(&wanted));
    // `clientId`s are case-sensitive and usernames are not; match by internal
    // client_id so a case-only rename never collides with its own account.
    let another = all(state, realm)
        .await?
        .iter()
        .any(|a| a.username == wanted && current_client_id != Some(a.client_id.as_str()));
    if taken || another {
        return Err(KcError::conflict(format!(
            "User {wanted} already exists: the client's service account needs the username"
        )));
    }
    Ok(())
}

/// `client`'s service account, made now if it has none yet (and synced to
/// `service-account-<clientId>` after a client rename). `None` for a client
/// without the grant, and for an agent's: it acts as the agent.
pub(crate) async fn ensure(
    state: &HekatekeyState,
    client: &OAuthClient,
) -> Result<Option<ServiceAccount>, hekatekey_core::Error> {
    let (Some(store), Some(org_id)) = (state.storage.keycloak.as_deref(), client.org_id) else {
        return Ok(None);
    };
    if !is_enabled(&client.metadata) {
        return Ok(None);
    }
    let name = store
        .keycloak_client_id(org_id, &client.client_id)
        .await?
        .unwrap_or_else(|| client.client_id.clone());
    let wanted_username = service_account_username(&name);
    if let Some(mut account) = store.client_service_account(&client.client_id).await? {
        if account.username != wanted_username {
            account.username = wanted_username;
            store.update_service_account(&account).await?;
        }
        return Ok(Some(account));
    }
    if state
        .agents
        .find_by_client(&client.client_id)
        .await?
        .is_some()
    {
        return Ok(None);
    }
    let account = ServiceAccount {
        user_id: client_subject_uuid(&client.client_id),
        client_id: client.client_id.clone(),
        username: wanted_username,
        enabled: true,
        first_name: None,
        last_name: None,
        attributes: json!({}),
        created_at: Utc::now(),
    };
    if !store.create_service_account(org_id, &account).await? {
        return Err(hekatekey_core::Error::bad_request(format!(
            "user {} already exists",
            account.username
        )));
    }
    if let Some(authz) = state.storage.authorization_services.as_deref() {
        if authz.settings(&client.client_id).await?.is_some() {
            crate::keycloak::uma::grant_protection(state, org_id, &client.client_id).await?;
        }
    }
    // Another request may have made it first.
    store.client_service_account(&client.client_id).await
}
