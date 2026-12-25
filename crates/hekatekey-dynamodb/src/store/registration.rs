use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::storage::{InitialAccessToken, InitialAccessTokenStore};
use uuid::Uuid;

use super::{change_once, get_array, live, now, org_key, org_pk, query_org};
use crate::item::Item;
use crate::key::Key;
use crate::tx::{Expr, Tx};

store! {
    /// Initial access tokens (RFC 7591).
    DynamoInitialAccessTokenStore
}

fn token_key(org_id: Uuid, token_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("IAT#{token_id}"))
}
pub(crate) fn token_hash_key(token_hash: &str) -> Key {
    Key::meta(format!("IATTOKEN#{token_hash}"))
}

fn token_from(item: &Item) -> Result<InitialAccessToken, Error> {
    let count = |n: i64| i32::try_from(n).unwrap_or(i32::MAX);
    Ok(InitialAccessToken {
        token_id: item.uuid("token_id")?,
        org_id: item.uuid("org_id")?,
        created_by: item.opt_uuid("created_by")?,
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
        max_uses: item.opt_int("max_uses")?.map(count),
        uses: count(item.int("use_count")?),
        revoked_at: item.opt_time("revoked_at")?,
    })
}

#[async_trait]
impl InitialAccessTokenStore for DynamoInitialAccessTokenStore {
    async fn create(
        &self,
        org_id: Uuid,
        token_hash: &str,
        expires_at: DateTime<Utc>,
        max_uses: Option<i32>,
        created_by: Option<Uuid>,
    ) -> Result<InitialAccessToken, Error> {
        let token_id = Uuid::now_v7();
        let item = Item::new(token_key(org_id, token_id), "initial_access_token")
            .with("token_id", token_id)
            .with("token_hash", token_hash)
            .with("org_id", org_id)
            .with_opt("created_by", created_by)
            .with("created_at", now())
            .with("expires_at", expires_at)
            .with_opt("max_uses", max_uses.map(i64::from))
            .with("use_count", 0);
        let token = token_from(&item)?;
        let pointer = Item::new(token_hash_key(token_hash), "initial_access_token_hash")
            .with("org_id", org_id)
            .with("token_id", token_id);
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(org_id), Expr::live());
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, pointer, Some(Expr::absent()));
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the organization does not exist, or the token is taken"))?;
        Ok(token)
    }

    async fn consume(&self, token_hash: &str) -> Result<Option<Uuid>, Error> {
        let Some(pointer) = self.table.get(token_hash_key(token_hash)).await? else {
            return Ok(None);
        };
        let org_id = pointer.uuid("org_id")?;
        let key = token_key(org_id, pointer.uuid("token_id")?);
        let [token, org] = get_array(&self.table, [key.clone(), org_key(org_id)]).await?;
        if token.is_none() || live(org)?.is_none() {
            return Ok(None);
        }
        let used = Expr::new("SET use_count = use_count + :one").value(":one", 1);
        let usable = Expr::new(
            "attribute_exists(pk) AND attribute_not_exists(revoked_at) AND expires_at > :now \
             AND (attribute_not_exists(max_uses) OR use_count < max_uses)",
        )
        .value(":now", now());
        let used = change_once(&self.table, key, used, usable).await?;
        Ok(used.then_some(org_id))
    }

    async fn list(&self, org_id: Uuid) -> Result<Vec<InitialAccessToken>, Error> {
        let items = query_org(&self.table, org_id, "IAT#").await?;
        let mut tokens = items
            .iter()
            .map(token_from)
            .collect::<Result<Vec<_>, _>>()?;
        tokens.sort_by_key(|t| std::cmp::Reverse((t.created_at, t.token_id)));
        Ok(tokens)
    }

    async fn revoke(&self, org_id: Uuid, token_id: Uuid) -> Result<bool, Error> {
        let revoked =
            Expr::new("SET revoked_at = if_not_exists(revoked_at, :now)").value(":now", now());
        let key = token_key(org_id, token_id);
        let updated = self.table.update(key, revoked, Some(Expr::exists()));
        Ok(updated.await?.is_some())
    }
}
