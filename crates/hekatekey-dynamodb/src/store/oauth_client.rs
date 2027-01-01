//! OAuth clients. The client is one item; its secret is another, so that no
//! read of the client can return it. The client says whether it has one.

use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::authorization_services::NEEDS_CONFIDENTIAL;
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClient, OAuthClientStore,
    GRANT_CLIENT_CREDENTIALS,
};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_identity::storage::OAuthClientStorage;
use uuid::Uuid;

use super::agent::agent_key;
use super::authorization_services;
use super::keycloak::{delete_client_service_account, snapshot_client_service_account};
use super::oidc::origin_key;
use super::signing_key::{sealed_from, with_sealed};
use super::{
    from_json, get_array, in_live_org, lost_race, now, opt_from_json, org_key, org_pk, query_org,
    time_key, to_json, MAX_RACES,
};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::schema::Index;
use crate::table::{Range, Table};
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};
use crate::unique::Unique;
use crate::TxError;

store! {
    /// OAuth clients.
    DynamoOAuthClientStore
}

/// Dynamically registered clients in the `scan` index, by last known use.
const DYNAMIC: &str = "OAUTHCLIENT#DYNAMIC";

fn client_pk(client_id: &str) -> String {
    format!("CLIENT#{}", hashed(&[client_id]))
}
pub(crate) fn client_key(client_id: &str) -> Key {
    Key::meta(client_pk(client_id))
}
/// The OIDC client policy (`web_origins`, `first_party`, lifetimes).
pub(crate) fn policy_key(client_id: &str) -> Key {
    Key::new(client_pk(client_id), "POLICY")
}
pub(crate) fn secret_key(client_id: &str) -> Key {
    Key::new(client_pk(client_id), "SECRET")
}
/// The agent that is this client: at most one.
pub(crate) fn agent_pointer_key(client_id: &str) -> Key {
    Key::new(client_pk(client_id), "AGENT")
}
fn org_client_key(org_id: Uuid, client_id: &str) -> Key {
    Key::new(org_pk(org_id), client_pk(client_id))
}
fn registration_key(token_hash: &str) -> Key {
    Key::meta(format!("REGISTRATION#{token_hash}"))
}

fn client_from(item: &Item) -> Result<OAuthClient, Error> {
    Ok(OAuthClient {
        client_id: item.str("client_id")?.to_string(),
        org_id: Some(item.uuid("org_id")?),
        metadata: from_json(item, "metadata")?,
        source: match item.str("client_source")? {
            "dynamic" => ClientSource::Dynamic,
            "metadata_document" => ClientSource::MetadataDocument,
            _ => ClientSource::Admin,
        },
        // Written only once it changes.
        enabled: !item.flag("disabled")?,
        created_at: item.time("created_at")?,
        updated_at: item.time("updated_at")?,
        has_secret: item.flag("has_secret")?,
        secret_expires_at: item.opt_time("secret_expires_at")?,
        last_used_at: item.opt_time("last_used_at")?,
    })
}

fn last_use(item: &Item) -> Result<DateTime<Utc>, Error> {
    match item.opt_time("last_used_at")? {
        Some(at) => Ok(at),
        None => item.time("created_at"),
    }
}

fn secret_item(client_id: &str, hash: &str, sealed: Option<&SealedPrivateKey>) -> Item {
    let item = Item::new(secret_key(client_id), "oauth_client_secret").with("secret_hash", hash);
    match sealed {
        Some(sealed) => with_sealed(item, sealed),
        None => item,
    }
}

fn registration_item(client_id: &str, token_hash: &str) -> Item {
    Item::new(registration_key(token_hash), "registration_token").with("client_id", client_id)
}

fn no_client(client_id: &str) -> Error {
    Error::not_found("OAuth client", client_id)
}

/// `attribute` still has the value that was read.
fn unchanged(
    attribute: &str,
    placeholder: &str,
    value: Option<impl crate::item::IntoAttribute>,
) -> Expr {
    match value {
        Some(value) => Expr::new(format!(
            "attribute_exists(pk) AND {attribute} = {placeholder}"
        ))
        .value(placeholder, value),
        None => Expr::new(format!(
            "attribute_exists(pk) AND attribute_not_exists({attribute})"
        )),
    }
}

/// Snapshot every DynamoDB item that [`delete_client`] removes so a rolled-back
/// partial import can restore the client, its secret, policy, CORS origin
/// pointers, Keycloak alias sentinel, registration token, agent, service
/// account, and Authorization Services records verbatim.
pub(crate) async fn snapshot_client(table: &Table, client_id: &str) -> Result<Vec<Item>, Error> {
    let keys = [
        client_key(client_id),
        agent_pointer_key(client_id),
        policy_key(client_id),
        secret_key(client_id),
    ];
    let [client, agent, policy, secret] = get_array(table, keys).await?;
    let Some(client) = client else {
        return Ok(Vec::new());
    };
    let org_id = client.uuid("org_id")?;
    let mut items = Vec::new();
    let mut extra_keys = vec![org_client_key(org_id, client_id)];
    if let Some(token) = client.opt_str("registration_token_hash")? {
        extra_keys.push(registration_key(token));
    }
    if let Some(kc_id) = client
        .opt_str("keycloak_client_id")?
        .filter(|name| *name != client_id)
    {
        let org_str = org_id.to_string();
        let kc_val = [org_str.as_str(), kc_id];
        extra_keys.push(
            Unique {
                kind: "KC_CLIENT_NAME",
                value: &kc_val,
            }
            .key(),
        );
    }
    if let Some(policy_item) = &policy {
        for origin in opt_from_json::<Vec<String>>(policy_item, "web_origins")?
            .unwrap_or_default()
            .into_iter()
            .map(|o| o.to_lowercase())
            .collect::<BTreeSet<_>>()
        {
            extra_keys.push(origin_key(&origin, client_id));
        }
    }
    if let Some(pointer) = &agent {
        extra_keys.push(agent_key(
            pointer.uuid("org_id")?,
            pointer.uuid("agent_id")?,
        ));
    }
    items.push(client);
    if let Some(item) = agent {
        items.push(item);
    }
    if let Some(item) = policy {
        items.push(item);
    }
    if let Some(item) = secret {
        items.push(item);
    }
    items.extend(table.get_many(&extra_keys).await?.into_iter().flatten());
    items.extend(snapshot_client_service_account(table, org_id, client_id).await?);
    items.extend(authorization_services::snapshot_with_client(table, client_id).await?);
    Ok(items)
}

/// Delete a client, its credentials, its policy & CORS origin pointers, its
/// Keycloak clientId alias, and its agent; with `unused_since`, only if it
/// was last used before. `false` when there is none to delete.
pub(crate) async fn delete_client(
    table: &Table,
    client_id: &str,
    unused_since: Option<DateTime<Utc>>,
) -> Result<bool, Error> {
    for attempt in 0..MAX_RACES {
        let keys = [
            client_key(client_id),
            agent_pointer_key(client_id),
            policy_key(client_id),
        ];
        let [client, agent, policy] = get_array(table, keys).await?;
        let Some(client) = client else {
            return Ok(false);
        };
        if let Some(since) = unused_since {
            if last_use(&client)? >= since {
                return Ok(false);
            }
        }
        let origin_keys: Vec<Key> = match &policy {
            Some(item) => opt_from_json::<Vec<String>>(item, "web_origins")?
                .unwrap_or_default()
                .into_iter()
                .map(|o| o.to_lowercase())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(|o| origin_key(&o, client_id))
                .collect(),
            None => Vec::new(),
        };
        let mut tx = Tx::new();
        authorization_services::delete_with_client(table, client_id, &mut tx).await?;
        // Whatever else is deleted here was read before; if it changed since,
        // one of these conditions fails.
        let token = client.opt_str("registration_token_hash")?;
        let kc_name = client.opt_str("keycloak_client_id")?;
        let mut same = unchanged("registration_token_hash", ":read_token", token)
            .and_expr(unchanged("keycloak_client_id", ":read_kc_name", kc_name));
        if unused_since.is_some() {
            same = match client.opt_time("last_used_at")? {
                Some(at) => same.and("last_used_at = :used").value(":used", at),
                None => same.and("attribute_not_exists(last_used_at)"),
            };
        }
        tx.delete(table, client_key(client_id), Some(same));
        let org_id = client.uuid("org_id")?;
        delete_client_service_account(table, &mut tx, org_id, client_id).await?;
        tx.delete(table, org_client_key(org_id, client_id), None);
        tx.delete(table, secret_key(client_id), None);
        tx.delete(table, policy_key(client_id), None);
        if let Some(token) = token {
            tx.delete(table, registration_key(token), None);
        }
        if let Some(kc_id) = kc_name.filter(|name| *name != client_id) {
            let org_str = org_id.to_string();
            let kc_val = [org_str.as_str(), kc_id];
            Unique {
                kind: "KC_CLIENT_NAME",
                value: &kc_val,
            }
            .release(table, &mut tx, client_id);
        }
        match &agent {
            Some(pointer) => {
                let agent = agent_key(pointer.uuid("org_id")?, pointer.uuid("agent_id")?);
                tx.delete(table, agent, None);
                tx.delete(table, agent_pointer_key(client_id), Some(Expr::exists()));
            }
            None => {
                tx.check(table, agent_pointer_key(client_id), Expr::absent());
            }
        }
        if tx.len() > MAX_ACTIONS {
            return Err(Error::Database(format!(
                "delete OAuth client transaction exceeds {MAX_ACTIONS} actions"
            )));
        }
        let in_tx = origin_keys.len().min(MAX_ACTIONS.saturating_sub(tx.len()));
        for key in &origin_keys[..in_tx] {
            tx.delete(table, key.clone(), None);
        }
        if in_tx < origin_keys.len() {
            // Delete overflow origin pointers before committing the main
            // transaction so a crash leaves client and policy intact and any
            // retry cleans up every remaining origin.
            table.delete_many(&origin_keys[in_tx..]).await?;
        }
        match table.commit(tx).await {
            Ok(()) => return Ok(true),
            Err(TxError::Condition(_)) => backoff(attempt).await,
            Err(e) => return Err(e.unexpected("delete OAuth client")),
        }
    }
    Err(lost_race("OAuth client"))
}

impl DynamoOAuthClientStore {
    async fn find(&self, client_id: &str) -> Result<Option<Item>, Error> {
        in_live_org(&self.table, self.table.get(client_key(client_id)).await?).await
    }

    /// The secret's item, while there is a client.
    async fn secret(&self, client_id: &str) -> Result<Option<Item>, Error> {
        let keys = [client_key(client_id), secret_key(client_id)];
        let [client, secret] = get_array(&self.table, keys).await?;
        Ok(in_live_org(&self.table, client).await?.and(secret))
    }
}

impl DynamoOAuthClientStore {
    fn build_create_tx(
        &self,
        client: &NewOAuthClient,
        enabled: bool,
    ) -> Result<(OAuthClient, Tx, usize, usize), Error> {
        let id = client.client_id.as_str();
        let at = now();
        let mut item = Item::new(client_key(id), "oauth_client")
            .with("client_id", id)
            .with("org_id", client.org_id)
            .with("metadata", &to_json(&client.metadata)?)
            .with(
                "client_source",
                match client.source {
                    ClientSource::Admin => "admin",
                    ClientSource::Dynamic => "dynamic",
                    ClientSource::MetadataDocument => "metadata_document",
                },
            )
            .with("created_at", at)
            .with("updated_at", at)
            .with_opt("created_by", client.created_by)
            .with("has_secret", client.secret_hash.is_some())
            .with_opt(
                "registration_token_hash",
                client.registration_token_hash.as_deref(),
            );
        if !enabled {
            item = item.with("disabled", true);
        }
        if client.secret_hash.is_some() {
            item = item.with_opt("secret_expires_at", client.secret_expires_at);
        }
        if matches!(client.source, ClientSource::Dynamic) {
            let (pk, sk) = Index::Scan.attributes();
            item = item.with(pk, DYNAMIC).with(sk, time_key(at));
        }
        let created = client_from(&item)?;
        let mut tx = Tx::new();
        let org_check = tx.check(&self.table, org_key(client.org_id), Expr::live());
        let client_put = tx.put(&self.table, item, Some(Expr::absent()));
        let pointer =
            Item::new(org_client_key(client.org_id, id), "org_oauth_client").with("client_id", id);
        tx.put(&self.table, pointer, None);
        if let Some(hash) = &client.secret_hash {
            let secret = secret_item(id, hash, client.sealed_secret.as_ref());
            tx.put(&self.table, secret, None);
        }
        if let Some(token) = &client.registration_token_hash {
            let token = registration_item(id, token);
            tx.put(&self.table, token, Some(Expr::absent()));
        }
        Ok((created, tx, org_check, client_put))
    }

    /// Create `client` with its initial `enabled` state atomically in one
    /// transaction so disabled clients are never persisted as active.
    pub(crate) async fn create_with_enabled(
        &self,
        client: NewOAuthClient,
        enabled: bool,
    ) -> Result<OAuthClient, Error> {
        let (created, tx, _, _) = self.build_create_tx(&client, enabled)?;
        self.table.commit(tx).await.map_err(|e| {
            e.unexpected("the organization does not exist, or the client id or token is taken")
        })?;
        Ok(created)
    }

    /// Create `client` if its `client_id` does not exist yet.
    ///
    /// Returns `Ok(true)` when created, `Ok(false)` when another concurrent
    /// writer already created the same `client_id` (condition failure on the
    /// client `PutItem` only), and `Err` for missing organizations or storage
    /// failures.
    pub(crate) async fn create_if_absent(&self, client: NewOAuthClient) -> Result<bool, Error> {
        let (_, tx, org_check, client_put) = self.build_create_tx(&client, true)?;
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(e) if e.failed_at(client_put) && !e.failed_at(org_check) => Ok(false),
            Err(e) if e.failed_at(org_check) => {
                Err(Error::not_found("Organization", client.org_id.to_string()))
            }
            Err(e) => Err(e.unexpected("create oauth client")),
        }
    }
}

#[async_trait]
impl OAuthClientStore for DynamoOAuthClientStore {
    async fn create(&self, client: NewOAuthClient) -> Result<OAuthClient, Error> {
        self.create_with_enabled(client, true).await
    }

    async fn get(&self, client_id: &str) -> Result<Option<OAuthClient>, Error> {
        let item = self.find(client_id).await?;
        item.as_ref().map(client_from).transpose()
    }

    async fn get_in_org(&self, org_id: Uuid, client_id: &str) -> Result<OAuthClient, Error> {
        match self.get(client_id).await? {
            Some(client) if client.org_id == Some(org_id) => Ok(client),
            _ => Err(no_client(client_id)),
        }
    }

    async fn list(&self, org_id: Uuid) -> Result<Vec<OAuthClient>, Error> {
        let keys = query_org(&self.table, org_id, "CLIENT#")
            .await?
            .iter()
            .map(|p| Ok(client_key(p.str("client_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut clients = items
            .iter()
            .flatten()
            .map(client_from)
            .collect::<Result<Vec<_>, _>>()?;
        clients.sort_by(|a, b| (a.created_at, &a.client_id).cmp(&(b.created_at, &b.client_id)));
        Ok(clients)
    }

    async fn update_metadata(
        &self,
        client_id: &str,
        metadata: &ClientMetadata,
    ) -> Result<OAuthClient, Error> {
        let Some(current) = self.find(client_id).await? else {
            return Err(no_client(client_id));
        };
        let incompatible = !metadata.can_be_resource_server();
        if incompatible
            && self
                .table
                .get(authorization_services::settings_key(client_id))
                .await?
                .is_some()
        {
            return Err(Error::bad_request(NEEDS_CONFIDENTIAL));
        }
        let update = Expr::new("SET #metadata = :metadata, updated_at = :now, v = v + :one")
            .name("#metadata", "metadata")
            .value(":metadata", &to_json(metadata)?)
            .value(":now", now())
            .value(":one", 1);
        let mut tx = Tx::new();
        tx.update(
            &self.table,
            client_key(client_id),
            update,
            Some(Expr::at_revision(current.revision()?)),
        );
        if !metadata
            .grant_types()
            .iter()
            .any(|grant| grant == GRANT_CLIENT_CREDENTIALS)
        {
            delete_client_service_account(&self.table, &mut tx, current.uuid("org_id")?, client_id)
                .await?;
        }
        if incompatible {
            tx.check(
                &self.table,
                authorization_services::settings_key(client_id),
                Expr::absent(),
            );
        }
        self.table.commit(tx).await.map_err(|e| {
            if incompatible {
                Error::bad_request(NEEDS_CONFIDENTIAL)
            } else {
                e.unexpected("the client does not exist")
            }
        })?;
        let updated = self
            .find(client_id)
            .await?
            .ok_or_else(|| no_client(client_id))?;
        client_from(&updated)
    }

    async fn set_enabled(&self, client_id: &str, enabled: bool) -> Result<(), Error> {
        let update = Expr::new("SET disabled = :disabled, updated_at = :now")
            .value(":disabled", !enabled)
            .value(":now", now());
        self.table
            .update(client_key(client_id), update, Some(Expr::exists()))
            .await?
            .ok_or_else(|| no_client(client_id))?;
        Ok(())
    }

    async fn set_secret(
        &self,
        client_id: &str,
        secret: Option<(&str, Option<&SealedPrivateKey>)>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(), Error> {
        let mut tx = Tx::new();
        let expiry = expires_at.filter(|_| secret.is_some());
        let update = match expiry {
            Some(at) => {
                Expr::new("SET has_secret = :has, secret_expires_at = :expiry").value(":expiry", at)
            }
            None => Expr::new("SET has_secret = :has REMOVE secret_expires_at"),
        }
        .value(":has", secret.is_some());
        let client = tx.update(
            &self.table,
            client_key(client_id),
            update,
            Some(Expr::exists()),
        );
        match secret {
            Some((hash, sealed)) => {
                tx.put(&self.table, secret_item(client_id, hash, sealed), None);
            }
            None => {
                tx.delete(&self.table, secret_key(client_id), None);
            }
        }
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            // Removing the secret of a client that is gone.
            Err(e) if e.failed_at(client) && secret.is_none() => Ok(()),
            Err(e) => Err(e.unexpected("the client does not exist")),
        }
    }

    async fn secret_hash(&self, client_id: &str) -> Result<Option<String>, Error> {
        let secret = self.secret(client_id).await?;
        secret
            .map(|s| Ok(s.str("secret_hash")?.to_string()))
            .transpose()
    }

    async fn sealed_secret(&self, client_id: &str) -> Result<Option<SealedPrivateKey>, Error> {
        match self.secret(client_id).await? {
            Some(s) if s.opt_str("sealed_kek_id")?.is_some() => sealed_from(&s).map(Some),
            _ => Ok(None),
        }
    }

    async fn set_registration_token(&self, client_id: &str, token_hash: &str) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let client = self.find(client_id).await?;
            let client =
                client.ok_or_else(|| Error::Database("the client does not exist".to_string()))?;
            let old = client.opt_str("registration_token_hash")?;
            if old == Some(token_hash) {
                return Ok(());
            }
            let mut tx = Tx::new();
            let update = Expr::new("SET registration_token_hash = :new").value(":new", token_hash);
            let same = unchanged("registration_token_hash", ":read", old);
            let current = tx.update(&self.table, client_key(client_id), update, Some(same));
            let new = registration_item(client_id, token_hash);
            tx.put(&self.table, new, Some(Expr::absent()));
            if let Some(old) = old {
                tx.delete(&self.table, registration_key(old), None);
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(current) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("the registration token is taken")),
            }
        }
        Err(lost_race("registration token"))
    }

    async fn find_by_registration_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<OAuthClient>, Error> {
        match self.table.get(registration_key(token_hash)).await? {
            Some(pointer) => self.get(pointer.str("client_id")?).await,
            None => Ok(None),
        }
    }

    async fn delete(&self, client_id: &str) -> Result<bool, Error> {
        if self.find(client_id).await?.is_none() {
            return Ok(false);
        }
        delete_client(&self.table, client_id, None).await
    }

    async fn touch(&self, client_id: &str) -> Result<(), Error> {
        // At most once a minute per client: this runs on every token
        // request.
        let at = now();
        let used = Expr::new("SET last_used_at = :now").value(":now", at);
        let stale = Expr::new(
            "attribute_exists(pk) AND \
             (attribute_not_exists(last_used_at) OR last_used_at < :stale)",
        )
        .value(":stale", at - Duration::minutes(1));
        self.table
            .update(client_key(client_id), used, Some(stale))
            .await?;
        Ok(())
    }

    /// The index knows when each client was registered, or was last looked at
    /// here. One used since is given its later date, so it is not looked at
    /// again before that is old too.
    async fn purge_abandoned(&self, unused_since: DateTime<Utc>) -> Result<u64, Error> {
        let to = time_key(unused_since);
        let range = Range {
            index: Some(Index::Scan),
            partition: DYNAMIC,
            from: "0",
            to: &to,
            newest_first: false,
            page: 100,
        };
        let mut deleted = 0;
        let mut start = None;
        loop {
            let (found, next) = self.table.range(&range, start).await?;
            let keys = found.iter().map(Item::key).collect::<Result<Vec<_>, _>>()?;
            for item in self.table.get_many(&keys).await?.iter().flatten() {
                let client_id = item.str("client_id")?;
                if delete_client(&self.table, client_id, Some(unused_since)).await? {
                    deleted += 1;
                    continue;
                }
                let (_, sk) = Index::Scan.attributes();
                let seen = Expr::new(format!("SET {sk} = :used"))
                    .value(":used", time_key(last_use(item)?));
                self.table
                    .update(client_key(client_id), seen, Some(Expr::exists()))
                    .await?;
            }
            if next.is_none() {
                return Ok(deleted);
            }
            start = next;
        }
    }
}

#[async_trait]
impl OAuthClientStorage for DynamoOAuthClientStore {
    async fn get_with_secret_hash(
        &self,
        client_id: &str,
    ) -> Result<Option<(OAuthClient, Option<String>)>, Error> {
        let keys = [client_key(client_id), secret_key(client_id)];
        let [client, secret] = get_array(&self.table, keys).await?;
        let Some(client) = in_live_org(&self.table, client).await? else {
            return Ok(None);
        };
        let hash = secret
            .map(|s| s.str("secret_hash").map(str::to_string))
            .transpose()?;
        Ok(Some((client_from(&client)?, hash)))
    }
}
