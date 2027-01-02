//! The `hekatekey-identity` storage traits.

use chrono::{DateTime, SubsecRound, Utc};
use hekatekey_core::Error;
use serde::{de::DeserializeOwned, Serialize};
use uuid::Uuid;

use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{Expr, Tx};

/// A store: a table, and the trait implementations next to it.
macro_rules! store {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name {
            table: $crate::Table,
        }
        impl $name {
            pub fn new(table: $crate::Table) -> Self {
                Self { table }
            }
        }
    };
}

mod admin;
pub(crate) mod agent;
mod audit;
pub(crate) mod authorization;
mod authorization_services;
mod broker;
pub(crate) mod client;
mod credential;
mod diagnostics;
pub(crate) mod directory;
mod federation;
mod grant;
pub(crate) mod group;
mod install;
pub(crate) mod invitation;
mod keycloak;
mod keycloak_import;
mod lockout;
mod logout;
pub(crate) mod mfa;
mod mfa_challenge;
pub(crate) mod oauth_client;
pub(crate) mod oidc;
pub(crate) mod org;
mod owners;
mod par;
pub(crate) mod password_reset;
mod provision;
mod rate_limit;
pub(crate) mod refresh;
pub(crate) mod registration;
mod replay;
pub(crate) mod required_actions;
mod saml;
mod scim;
pub(crate) mod session;
mod settings;
mod signing_key;
mod ssf;
mod token_binding;
mod ui;
mod webauthn;

pub use admin::DynamoAdminStore;
pub use agent::DynamoAgentStore;
pub use audit::DynamoAuditStore;
pub use authorization::DynamoAuthorizationStore;
pub use authorization_services::DynamoAuthorizationServicesStore;
pub use broker::{
    DynamoBrokerIdentityStore, DynamoBrokerStateStore, DynamoBrokerTokenStore,
    DynamoIdentityProviderStore,
};
pub use client::DynamoClientStore;
pub use credential::DynamoCredentialStore;
pub use diagnostics::{DynamoDiagnostics, DynamoPruner};
pub use directory::DynamoDirectoryStore;
pub use federation::{DynamoFederatedIdentityStore, DynamoSubjectSaltStore};
pub use grant::{DynamoBackchannelStore, DynamoDeviceAuthorizationStore};
pub use group::DynamoGroupStore;
pub use install::DynamoInstaller;
pub use invitation::DynamoInvitationStore;
pub use keycloak::DynamoKeycloakStore;
pub use keycloak_import::DynamoKeycloakImporter;
pub use lockout::DynamoLockoutStore;
pub use logout::DynamoLogoutStore;
pub use mfa::DynamoMfaStore;
pub use mfa_challenge::DynamoMfaChallengeStore;
pub use oauth_client::DynamoOAuthClientStore;
pub use oidc::DynamoOidcStore;
pub use org::DynamoOrganizationStore;
pub use par::DynamoPushedRequestStore;
pub use password_reset::DynamoPasswordResetStore;
pub use provision::DynamoProvisioner;
pub use rate_limit::DynamoRateLimitStore;
pub use refresh::DynamoRefreshTokenStore;
pub use registration::DynamoInitialAccessTokenStore;
pub use replay::DynamoJwtReplayStore;
pub use required_actions::DynamoRequiredActionStore;
pub use saml::DynamoSamlStore;
pub use scim::DynamoScimStore;
pub use session::DynamoSessionStore;
pub use settings::{DynamoSealStore, DynamoSettingsStore};
pub use signing_key::DynamoSigningKeyStore;
pub use ssf::{DynamoSecurityEventSink, DynamoSsfStore};
pub use token_binding::DynamoTokenBindingStore;
pub use ui::DynamoUiStore;
pub use webauthn::DynamoWebAuthnStore;

/// How many times a read-decide-write is tried when others keep changing
/// the item in between. Each round at least one of them succeeds.
pub(crate) const MAX_RACES: u32 = 100;

pub(crate) fn lost_race(what: &str) -> Error {
    Error::Database(format!("{what}: changed by others {MAX_RACES} times"))
}

/// Now, at the resolution that is stored: what a method returns must equal
/// what a later read returns.
pub(crate) fn now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

/// A time as a sort key.
pub(crate) fn time_key(at: DateTime<Utc>) -> String {
    format!("{:020}", at.timestamp_micros().max(0))
}

pub(crate) fn org_pk(org_id: Uuid) -> String {
    format!("ORG#{org_id}")
}
pub(crate) fn user_pk(user_id: Uuid) -> String {
    format!("USER#{user_id}")
}
pub(crate) fn org_key(org_id: Uuid) -> Key {
    Key::meta(org_pk(org_id))
}
pub(crate) fn user_key(user_id: Uuid) -> Key {
    Key::meta(user_pk(user_id))
}
pub(crate) fn member_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("MEMBER#{user_id}"))
}
/// A membership's reverse, among the user's items.
pub(crate) fn user_org_key(user_id: Uuid, org_id: Uuid) -> Key {
    Key::new(user_pk(user_id), format!("ORG#{org_id}"))
}
/// What a user does in an organization: last sign-in, last seen, and the
/// epoch of their sessions there. Apart from the membership, because a
/// session needs none, and because removing and adding a member again must
/// not reset the epoch and so revive a revoked session.
pub(crate) fn activity_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("ACTIVITY#{user_id}"))
}

/// `item`, unless it is a tombstone.
pub(crate) fn live(item: Option<Item>) -> Result<Option<Item>, Error> {
    match item {
        Some(item) if item.opt_time("deleted_at")?.is_none() => Ok(Some(item)),
        _ => Ok(None),
    }
}

/// `N` items by key, in one round trip.
pub(crate) async fn get_array<const N: usize>(
    table: &Table,
    keys: [Key; N],
) -> Result<[Option<Item>; N], Error> {
    let found = table.get_many(&keys).await?;
    Ok(found.try_into().expect("one answer per key"))
}

/// An organization's items under `prefix`; none when it does not exist or
/// is being deleted.
pub(crate) async fn query_org(
    table: &Table,
    org_id: Uuid,
    prefix: &str,
) -> Result<Vec<Item>, Error> {
    let pk = org_pk(org_id);
    let (org, items) = tokio::try_join!(table.get(org_key(org_id)), table.query(&pk, prefix))?;
    Ok(match live(org)? {
        Some(_) => items,
        None => Vec::new(),
    })
}

/// Whether `org_id` exists and is not being deleted.
pub(crate) async fn org_is_live(table: &Table, org_id: Uuid) -> Result<bool, Error> {
    Ok(live(table.get(org_key(org_id)).await?)?.is_some())
}

/// `item`, unless the organization it names is gone: the item is then on its
/// way out.
pub(crate) async fn in_live_org(table: &Table, item: Option<Item>) -> Result<Option<Item>, Error> {
    let Some(item) = item else { return Ok(None) };
    match item.opt_uuid("org_id")? {
        Some(org_id) if !org_is_live(table, org_id).await? => Ok(None),
        _ => Ok(Some(item)),
    }
}

/// An error when the organization or the user does not exist. For items that
/// expire, and whose readers look at the organization again.
pub(crate) async fn require_account(
    table: &Table,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), Error> {
    let [org, user] = get_array(table, [org_key(org_id), user_key(user_id)]).await?;
    if live(org)?.is_none() || user.is_none() {
        return Err(Error::Database(
            "the organization or user does not exist".to_string(),
        ));
    }
    Ok(())
}

/// Update one item if `condition` holds; whether it did.
///
/// For changes that happen once, such as consuming a code. A plain update
/// whose response is lost is sent again by the SDK, finds its own change, and
/// reports that somebody else was first. A transaction is recognized by its
/// token and answers as the first time.
pub(crate) async fn change_once(
    table: &Table,
    key: Key,
    update: Expr,
    condition: Expr,
) -> Result<bool, Error> {
    let mut tx = Tx::new();
    tx.update(table, key, update, Some(condition));
    changed(table.commit(tx).await)
}

/// [`change_once`], putting a whole item.
pub(crate) async fn put_once(table: &Table, item: Item, condition: Expr) -> Result<bool, Error> {
    let mut tx = Tx::new();
    tx.put(table, item, Some(condition));
    changed(table.commit(tx).await)
}

fn changed(outcome: Result<(), crate::TxError>) -> Result<bool, Error> {
    match outcome {
        Ok(()) => Ok(true),
        Err(e) if e.failed_at(0) => Ok(false),
        Err(e) => Err(e.unexpected("change once")),
    }
}

pub(crate) fn to_json<T: Serialize>(value: &T) -> Result<serde_json::Value, Error> {
    serde_json::to_value(value).map_err(|e| Error::Internal(format!("encoding JSON: {e}")))
}

/// A typed document. The error does not show the value.
pub(crate) fn from_json<T: DeserializeOwned>(item: &Item, name: &str) -> Result<T, Error> {
    serde_json::from_value(item.json(name)?).map_err(|_| malformed(name))
}
pub(crate) fn opt_from_json<T: DeserializeOwned>(
    item: &Item,
    name: &str,
) -> Result<Option<T>, Error> {
    match item.opt_json(name)? {
        Some(value) => serde_json::from_value(value)
            .map(Some)
            .map_err(|_| malformed(name)),
        None => Ok(None),
    }
}
fn malformed(name: &str) -> Error {
    Error::Database(format!("stored {name} is malformed"))
}
