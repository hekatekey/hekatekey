use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::{stream, StreamExt, TryStreamExt};
use hekatekey_core::Error;
use hekatekey_identity::storage::{ClientTokenSettings, TokenBindingStore};
use uuid::Uuid;

use super::client::api_key;
use super::{in_live_account, in_live_org};
use super::refresh::{deny, family_key};
use super::replay::remember;
use crate::item::Item;
use crate::key::Key;
use crate::tx::Expr;

/// Tokens denied at the same time by one walk.
const CONCURRENCY: usize = 16;

store! {
    /// Sender constraints, replay and token lineage.
    DynamoTokenBindingStore
}

/// What a token was exchanged into.
fn lineage_pk(parent: Uuid) -> String {
    format!("LINEAGE#{parent}")
}

impl DynamoTokenBindingStore {
    async fn binding(&self, family_id: Uuid, name: &str) -> Result<Option<String>, Error> {
        let family = self.table.get(family_key(family_id)).await?;
        match in_live_account(&self.table, family).await? {
            Some(family) => Ok(family.opt_str(name)?.map(str::to_string)),
            None => Ok(None),
        }
    }

    /// Bind a family that is not bound: a binding is never replaced.
    async fn bind(
        &self,
        family_id: Uuid,
        name: &str,
        value: &str,
    ) -> Result<Option<String>, Error> {
        let bound = Expr::new(format!("SET {name} = :value")).value(":value", value);
        let unbound = Expr::new(format!(
            "attribute_exists(pk) AND attribute_not_exists({name})"
        ));
        self.table
            .update(family_key(family_id), bound, Some(unbound))
            .await?;
        self.binding(family_id, name).await
    }
}

#[async_trait]
impl TokenBindingStore for DynamoTokenBindingStore {
    async fn insert_seen(&self, key: &str, expires_at: DateTime<Utc>) -> Result<bool, Error> {
        remember(&self.table, &["seen", key], expires_at).await
    }

    /// DynamoDB deletes them.
    async fn purge_expired(&self, _now: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }

    async fn client_token_settings(
        &self,
        client_id: Uuid,
    ) -> Result<Option<ClientTokenSettings>, Error> {
        let client = self.table.get(api_key(client_id)).await?;
        let Some(client) = in_live_org(&self.table, client).await? else {
            return Ok(None);
        };
        Ok(Some(ClientTokenSettings {
            dpop_bound_access_tokens: client.flag("dpop_bound")?,
            resource_uri: client.opt_str("resource_uri")?.map(str::to_string),
        }))
    }

    async fn set_client_token_settings(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        settings: &ClientTokenSettings,
    ) -> Result<(), Error> {
        let update = match &settings.resource_uri {
            Some(uri) => {
                Expr::new("SET dpop_bound = :dpop, resource_uri = :uri").value(":uri", uri.as_str())
            }
            None => Expr::new("SET dpop_bound = :dpop REMOVE resource_uri"),
        }
        .value(":dpop", settings.dpop_bound_access_tokens);
        let owned = Expr::new("attribute_exists(pk) AND org_id = :org").value(":org", org_id);
        self.table
            .update(api_key(client_id), update, Some(owned))
            .await?
            .map(|_| ())
            .ok_or_else(|| Error::NotFound {
                entity: "api key",
                id: client_id.to_string(),
            })
    }

    async fn family_jkt(&self, family_id: Uuid) -> Result<Option<String>, Error> {
        self.binding(family_id, "dpop_jkt").await
    }

    async fn bind_family(&self, family_id: Uuid, jkt: &str) -> Result<Option<String>, Error> {
        self.bind(family_id, "dpop_jkt", jkt).await
    }

    async fn family_x5t(&self, family_id: Uuid) -> Result<Option<String>, Error> {
        self.binding(family_id, "tls_x5t_s256").await
    }

    async fn bind_family_certificate(
        &self,
        family_id: Uuid,
        x5t: &str,
    ) -> Result<Option<String>, Error> {
        self.bind(family_id, "tls_x5t_s256", x5t).await
    }

    async fn record_lineage(
        &self,
        jti: Uuid,
        org_id: Uuid,
        parent_jti: Option<Uuid>,
        family_id: Option<Uuid>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        // Without a parent token nothing leads to this one but its family,
        // which is read whenever the token is used.
        let Some(parent) = parent_jti else {
            return Ok(());
        };
        let item = Item::new(Key::new(lineage_pk(parent), jti.to_string()), "lineage")
            .with("jti", jti)
            .with("org_id", org_id)
            .with_opt("family_id", family_id)
            .with("expires_at", expires_at)
            .with_ttl(expires_at + Duration::hours(1));
        self.table.put(item, None).await?;
        Ok(())
    }

    /// Each token is denied before its own descendants are read, so
    /// an interrupted walk leaves nothing it had reached usable.
    async fn revoke_descendants(&self, jti: Uuid) -> Result<u64, Error> {
        let table = &self.table;
        let mut newly = 0;
        let mut parents = vec![jti];
        while !parents.is_empty() {
            let children: Vec<Item> = stream::iter(parents)
                .map(|parent| async move { table.query(&lineage_pk(parent), "").await })
                .buffer_unordered(CONCURRENCY)
                .try_concat()
                .await?;
            let mut denied = stream::iter(children)
                .map(|child| async move {
                    let jti = child.uuid("jti")?;
                    let (org_id, expires_at) = (child.uuid("org_id")?, child.time("expires_at")?);
                    let new = deny(table, jti, org_id, expires_at).await?;
                    Ok::<_, Error>((jti, new))
                })
                .buffer_unordered(CONCURRENCY);
            parents = Vec::new();
            while let Some((jti, new)) = denied.try_next().await? {
                newly += u64::from(new);
                parents.push(jti);
            }
        }
        Ok(newly)
    }
}
