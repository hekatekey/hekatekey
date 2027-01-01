use async_trait::async_trait;
use chrono::{DateTime, Duration, SubsecRound, Utc};
use hekatekey_core::Error;
use hekatekey_identity::authorization::{
    union_scopes, AuthorizationCode, AuthorizationCodeStore, CodeRedemption, ConsentGrant,
    ConsentStore, IssuedFromCode, ResourceServer, ResourceStore,
};
use uuid::Uuid;

use super::{
    change_once, from_json, get_array, in_live_org, live, lost_race, now, org_key, org_pk,
    put_once, query_org, require_account, to_json, user_key, user_pk, MAX_RACES,
};
use crate::item::{Item, REVISION};
use crate::key::{hashed, Key};
use crate::tx::{backoff, Expr, Tx};
use crate::TxError;

store! {
    /// Authorization codes, consent and resource servers.
    DynamoAuthorizationStore
}

fn code_key(code_hash: &str) -> Key {
    Key::meta(format!("CODE#{code_hash}"))
}

fn code_from(item: &Item) -> Result<AuthorizationCode, Error> {
    let mut code: AuthorizationCode = from_json(item, "grant_data")?;
    // The attributes are authoritative for lifetime and use.
    code.expires_at = item.time("expires_at")?;
    code.consumed_at = item.opt_time("consumed_at")?;
    Ok(code)
}

#[async_trait]
impl AuthorizationCodeStore for DynamoAuthorizationStore {
    async fn create_code(&self, code: &AuthorizationCode) -> Result<(), Error> {
        require_account(&self.table, code.org_id, code.user_id).await?;
        let item = Item::new(code_key(&code.code_hash), "authorization_code")
            .with("org_id", code.org_id)
            .with("grant_data", &to_json(code)?)
            .with("expires_at", code.expires_at)
            .with_ttl(code.expires_at + Duration::days(1));
        if !put_once(&self.table, item, Expr::absent()).await? {
            return Err(Error::Database("the code is taken".to_string()));
        }
        Ok(())
    }

    async fn redeem_code(
        &self,
        code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<CodeRedemption, Error> {
        loop {
            let item = self.table.get(code_key(code_hash)).await?;
            let Some(item) = in_live_org(&self.table, item).await? else {
                return Ok(CodeRedemption::Unknown);
            };
            let mut code = code_from(&item)?;
            if code.consumed_at.is_some() {
                // Written before `issued` is read, as record_issued writes
                // before it reads this: one of the two sees the other.
                let replayed = Expr::new("SET replayed_at = if_not_exists(replayed_at, :now)")
                    .value(":now", now);
                self.table
                    .update(code_key(code_hash), replayed, Some(Expr::exists()))
                    .await?;
                let Some(item) = self.table.get(code_key(code_hash)).await? else {
                    return Ok(CodeRedemption::Unknown);
                };
                return Ok(CodeRedemption::AlreadyUsed {
                    code,
                    issued: IssuedFromCode {
                        family_id: item.opt_uuid("family_id")?,
                        access_token_jti: item.opt_uuid("access_token_jti")?,
                        access_token_expires_at: item.opt_time("access_token_expires_at")?,
                    },
                });
            }
            let consumed = Expr::new("SET consumed_at = :now").value(":now", now);
            let unused = Expr::new("attribute_exists(pk) AND attribute_not_exists(consumed_at)");
            if change_once(&self.table, code_key(code_hash), consumed, unused).await? {
                code.consumed_at = Some(now.trunc_subsecs(6));
                return Ok(CodeRedemption::Redeemed(code));
            }
            // Someone else was first: the next round reads it as used.
        }
    }

    async fn record_issued(&self, code_hash: &str, issued: &IssuedFromCode) -> Result<bool, Error> {
        let mut set = Vec::new();
        let mut remove = Vec::new();
        let mut present = |name: &'static str, value: bool| match value {
            true => set.push(format!("{name} = :{name}")),
            false => remove.push(name),
        };
        present("family_id", issued.family_id.is_some());
        present("access_token_jti", issued.access_token_jti.is_some());
        present(
            "access_token_expires_at",
            issued.access_token_expires_at.is_some(),
        );
        let mut text = String::new();
        if !set.is_empty() {
            text = format!("SET {} ", set.join(", "));
        }
        if !remove.is_empty() {
            text += &format!("REMOVE {}", remove.join(", "));
        }
        let mut update = Expr::new(text);
        if let Some(id) = issued.family_id {
            update = update.value(":family_id", id);
        }
        if let Some(jti) = issued.access_token_jti {
            update = update.value(":access_token_jti", jti);
        }
        if let Some(at) = issued.access_token_expires_at {
            update = update.value(":access_token_expires_at", at);
        }
        self.table
            .update(code_key(code_hash), update, Some(Expr::exists()))
            .await?;
        let item = self.table.get(code_key(code_hash)).await?;
        Ok(match item {
            Some(item) => item.opt_time("replayed_at")?.is_some(),
            None => false,
        })
    }

    /// DynamoDB deletes them.
    async fn purge_codes(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}

pub(crate) fn consent_key(user_id: Uuid, org_id: Uuid, client_hash: &str) -> Key {
    Key::new(user_pk(user_id), format!("CONSENT#{org_id}#{client_hash}"))
}
/// The reverse, for deleting an organization.
pub(crate) fn org_consent_key(org_id: Uuid, user_id: Uuid, client_hash: &str) -> Key {
    Key::new(org_pk(org_id), format!("CONSENT#{user_id}#{client_hash}"))
}

fn consent_from(item: &Item) -> Result<ConsentGrant, Error> {
    Ok(ConsentGrant {
        user_id: item.uuid("user_id")?,
        client_id: item.str("client_id")?.to_string(),
        org_id: item.uuid("org_id")?,
        scopes: item.strings("scopes")?,
        granted_at: item.time("granted_at")?,
        updated_at: item.time("updated_at")?,
    })
}

impl DynamoAuthorizationStore {
    /// Snapshot a user's existing consent item for rollback during realm import.
    pub(crate) async fn snapshot_consent(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Option<Item>, Error> {
        let key = consent_key(user_id, org_id, &hashed(&[client_id]));
        self.table.get(key).await
    }
}

#[async_trait]
impl ConsentStore for DynamoAuthorizationStore {
    async fn get_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
    ) -> Result<Option<ConsentGrant>, Error> {
        let key = consent_key(user_id, org_id, &hashed(&[client_id]));
        let [consent, org] = get_array(&self.table, [key, org_key(org_id)]).await?;
        match (consent, live(org)?) {
            (Some(consent), Some(_)) => consent_from(&consent).map(Some),
            _ => Ok(None),
        }
    }

    async fn grant_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
        scopes: &[String],
    ) -> Result<ConsentGrant, Error> {
        let client = hashed(&[client_id]);
        for attempt in 0..MAX_RACES {
            let key = consent_key(user_id, org_id, &client);
            let current = self.table.get(key.clone()).await?;
            let at = now();
            let (previous, granted_at, revision, unchanged) = match &current {
                Some(item) => {
                    let grant = consent_from(item)?;
                    let revision = item.revision()?;
                    let unchanged = Expr::at_revision(revision);
                    (grant.scopes, grant.granted_at, revision + 1, unchanged)
                }
                None => (Vec::new(), at, 1, Expr::absent()),
            };
            let item = Item::new(key, "consent")
                .with(REVISION, revision)
                .with("user_id", user_id)
                .with("client_id", client_id)
                .with("org_id", org_id)
                .with("scopes", &union_scopes(&previous, scopes)[..])
                .with("granted_at", granted_at)
                .with("updated_at", at);
            let grant = consent_from(&item)?;
            let mut tx = Tx::new();
            let put = tx.put(&self.table, item, Some(unchanged));
            tx.check(&self.table, org_key(org_id), Expr::live());
            tx.check(&self.table, user_key(user_id), Expr::exists());
            let pointer = Item::new(org_consent_key(org_id, user_id, &client), "org_consent")
                .with("user_id", user_id)
                .with("client_hash", client.as_str());
            tx.put(&self.table, pointer, None);
            match self.table.commit(tx).await {
                Ok(()) => return Ok(grant),
                Err(e) if e.failed_at(put) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("the organization or user does not exist")),
            }
        }
        Err(lost_race("consent"))
    }

    async fn revoke_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
    ) -> Result<(), Error> {
        let client = hashed(&[client_id]);
        let mut tx = Tx::new();
        tx.delete(&self.table, consent_key(user_id, org_id, &client), None);
        tx.delete(&self.table, org_consent_key(org_id, user_id, &client), None);
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("revoke consent"))
    }

    async fn list_consents(&self, user_id: Uuid) -> Result<Vec<ConsentGrant>, Error> {
        let items = self.table.query(&user_pk(user_id), "CONSENT#").await?;
        let mut grants = items
            .iter()
            .map(consent_from)
            .collect::<Result<Vec<_>, _>>()?;
        let orgs: Vec<Key> = grants.iter().map(|g| org_key(g.org_id)).collect();
        let mut live_orgs = Vec::with_capacity(orgs.len());
        for org in self.table.get_many(&orgs).await? {
            live_orgs.push(live(org)?.is_some());
        }
        let mut live_orgs = live_orgs.into_iter();
        grants.retain(|_| live_orgs.next().unwrap_or(false));
        grants.sort_by_key(|g| g.granted_at);
        Ok(grants)
    }
}

pub(crate) fn resource_key(resource_hash: &str, org_id: Option<Uuid>) -> Key {
    let scope = match org_id {
        Some(org_id) => format!("ORG#{org_id}"),
        None => "GLOBAL".to_string(),
    };
    Key::new(format!("RESOURCE#{resource_hash}"), scope)
}
/// Where an organization's resources, or the global ones, are listed.
fn resource_list(org_id: Option<Uuid>) -> String {
    org_id.map_or_else(|| "RESOURCES".to_string(), org_pk)
}

fn resource_from(item: &Item) -> Result<ResourceServer, Error> {
    Ok(ResourceServer {
        resource: item.str("resource")?.to_string(),
        org_id: item.opt_uuid("org_id")?,
        name: item.str("name")?.to_string(),
        created_at: item.time("created_at")?,
    })
}

#[async_trait]
impl ResourceStore for DynamoAuthorizationStore {
    async fn find_resource(
        &self,
        resource: &str,
        org_id: Option<Uuid>,
    ) -> Result<Option<ResourceServer>, Error> {
        let hash = hashed(&[resource]);
        let global = resource_key(&hash, None);
        let found = match org_id {
            // The organization's own registration wins over a global one.
            Some(org_id) => {
                let keys = [resource_key(&hash, Some(org_id)), org_key(org_id), global];
                let [own, org, global] = get_array(&self.table, keys).await?;
                live(org)?.and(own).or(global)
            }
            None => self.table.get(global).await?,
        };
        found.as_ref().map(resource_from).transpose()
    }

    async fn create_resource(&self, resource: &ResourceServer) -> Result<ResourceServer, Error> {
        let hash = hashed(&[&resource.resource]);
        let item = Item::new(resource_key(&hash, resource.org_id), "resource")
            .with("resource", resource.resource.as_str())
            .with_opt("org_id", resource.org_id)
            .with("name", resource.name.as_str())
            .with("created_at", resource.created_at);
        let created = resource_from(&item)?;
        let pointer = Key::new(resource_list(resource.org_id), format!("RESOURCE#{hash}"));
        let pointer = Item::new(pointer, "resource_pointer").with("resource_hash", hash);
        let mut tx = Tx::new();
        let put = tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, pointer, None);
        if let Some(org_id) = resource.org_id {
            tx.check(&self.table, org_key(org_id), Expr::live());
        }
        match self.table.commit(tx).await {
            Ok(()) => Ok(created),
            Err(e) if e.failed_at(put) => Err(Error::invalid(
                "resource",
                "this resource is already registered",
            )),
            Err(e) => Err(e.unexpected("the organization does not exist")),
        }
    }

    async fn list_resources(&self, org_id: Option<Uuid>) -> Result<Vec<ResourceServer>, Error> {
        let pointers = match org_id {
            Some(org_id) => query_org(&self.table, org_id, "RESOURCE#").await?,
            None => self.table.query(&resource_list(None), "RESOURCE#").await?,
        };
        let keys = pointers
            .iter()
            .map(|p| Ok(resource_key(p.str("resource_hash")?, org_id)))
            .collect::<Result<Vec<_>, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut resources = items
            .iter()
            .flatten()
            .map(resource_from)
            .collect::<Result<Vec<_>, _>>()?;
        resources.sort_by(|a, b| (a.created_at, &a.resource).cmp(&(b.created_at, &b.resource)));
        Ok(resources)
    }

    async fn delete_resource(&self, resource: &str, org_id: Option<Uuid>) -> Result<(), Error> {
        let hash = hashed(&[resource]);
        let mut tx = Tx::new();
        let key = resource_key(&hash, org_id);
        let deleted = tx.delete(&self.table, key, Some(Expr::exists()));
        let pointer = Key::new(resource_list(org_id), format!("RESOURCE#{hash}"));
        tx.delete(&self.table, pointer, None);
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(TxError::Condition(at)) if at.contains(&deleted) => {
                Err(Error::not_found("resource", resource.to_string()))
            }
            Err(e) => Err(e.unexpected("delete resource")),
        }
    }
}
