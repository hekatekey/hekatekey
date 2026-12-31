//! Upstream OIDC Identity Brokering storage on DynamoDB:
//! - [`DynamoIdentityProviderStore`] (`IdentityProviderStore`)
//! - [`DynamoBrokerStateStore`] (`BrokerStateStore`)
//! - [`DynamoBrokerIdentityStore`] (`broker::FederatedIdentityStore`, parameterized
//!   for OIDC vs SAML namespaces so they never collide)
//! - [`DynamoBrokerTokenStore`] (`BrokerTokenStore`)

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::broker::{
    BrokerAuthState, BrokerStateStore, BrokerTokenStore, FederatedIdentityLink,
    FederatedIdentityStore as BrokerFederatedIdentityStore, IdentityProvider,
    IdentityProviderStore, NewBrokerAuthState, NewIdentityProvider, ProviderPreset,
    ProviderSettings, ProviderVersion, RenamedLink, StoredBrokerToken, UpdateIdentityProvider,
    UpdatedIdentityProvider,
};
use uuid::Uuid;

use super::signing_key::{sealed_from, with_sealed};
use super::{
    from_json, live, lost_race, now, org_key, org_pk, put_once, query_org, to_json, MAX_RACES,
};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx};
use crate::unique::Unique;

store! {
    /// Upstream OIDC identity providers.
    DynamoIdentityProviderStore
}

store! {
    /// Single-use upstream broker authorization states.
    DynamoBrokerStateStore
}

store! {
    /// Stored upstream broker tokens.
    DynamoBrokerTokenStore
}

/// Federated identity links for either OIDC broker providers (`"oidc"`) or SAML
/// providers (`"saml"`).
#[derive(Clone, Debug)]
pub struct DynamoBrokerIdentityStore {
    table: Table,
    namespace: &'static str,
}

impl DynamoBrokerIdentityStore {
    pub fn oidc(table: Table) -> Self {
        Self {
            table,
            namespace: "oidc",
        }
    }

    pub fn saml(table: Table) -> Self {
        Self {
            table,
            namespace: "saml",
        }
    }
}

pub(crate) fn provider_alias_sentinel<'a>(parts: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "IDP_ALIAS",
        value: parts,
    }
}

fn idp_key(id: Uuid) -> Key {
    Key::meta(format!("IDP#{id}"))
}

fn org_idp_key(org_id: Uuid, id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("IDP#{id}"))
}

fn broker_state_key(state_hash: &str) -> Key {
    Key::meta(format!("BSTATE#{state_hash}"))
}

fn link_key(namespace: &str, id: Uuid) -> Key {
    Key::meta(format!("BLINK#{namespace}#{id}"))
}

fn provider_subject_key(namespace: &str, provider_id: Uuid, subject: &str) -> Key {
    Key::new(
        format!("BLINKP#{namespace}#{provider_id}"),
        format!("SUB#{}", hashed(&[subject])),
    )
}

fn account_link_key(namespace: &str, org_id: Uuid, account_id: Uuid, link_id: Uuid) -> Key {
    Key::new(
        org_pk(org_id),
        format!("BLINKA#{namespace}#{account_id}#{link_id}"),
    )
}

fn token_key(link_id: Uuid) -> Key {
    Key::meta(format!("BTOKEN#{link_id}"))
}

fn idp_from(item: &Item) -> Result<IdentityProvider, Error> {
    let preset = ProviderPreset::parse(item.str("preset")?)
        .ok_or_else(|| Error::Database("unknown broker provider preset".to_string()))?;
    let settings: ProviderSettings = from_json(item, "settings")?;
    let encrypted_client_secret = if item.flag("has_secret")? {
        Some(sealed_from(item)?)
    } else {
        None
    };
    Ok(IdentityProvider {
        id: item.uuid("provider_id")?,
        org_id: item.uuid("org_id")?,
        alias: item.str("alias")?.to_string(),
        display_name: item.str("display_name")?.to_string(),
        provider_preset: preset,
        issuer_url: item.str("issuer_url")?.to_string(),
        authorization_endpoint: item.str("authorization_endpoint")?.to_string(),
        token_endpoint: item.str("token_endpoint")?.to_string(),
        jwks_uri: item.opt_str("jwks_uri")?.map(str::to_string),
        userinfo_endpoint: item.opt_str("userinfo_endpoint")?.map(str::to_string),
        client_id: item.str("client_id")?.to_string(),
        encrypted_client_secret,
        scopes: item.strings("scopes")?,
        enabled: item.flag("enabled")?,
        jit_provisioning: item.flag("jit_provisioning")?,
        link_by_verified_email: item.flag("link_by_verified_email")?,
        settings,
        created_at: item.time("created_at")?,
        updated_at: item.time("updated_at")?,
    })
}

fn state_from(item: &Item) -> Result<BrokerAuthState, Error> {
    Ok(BrokerAuthState {
        state_hash: item.str("state_hash")?.to_string(),
        org_id: item.uuid("org_id")?,
        provider_id: item.uuid("provider_id")?,
        provider_alias: item.str("provider_alias")?.to_string(),
        nonce: item.str("nonce")?.to_string(),
        code_verifier: item.str("code_verifier")?.to_string(),
        redirect_uri: item.str("redirect_uri")?.to_string(),
        interaction_id: item.opt_uuid("interaction_id")?,
        return_to: item.opt_str("return_to")?.map(str::to_string),
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
        consumed_at: item.opt_time("consumed_at")?,
    })
}

fn link_from(item: &Item) -> Result<FederatedIdentityLink, Error> {
    Ok(FederatedIdentityLink {
        id: item.uuid("link_id")?,
        account_id: item.uuid("account_id")?,
        org_id: item.uuid("org_id")?,
        provider_id: item.uuid("provider_id")?,
        external_subject: item.str("external_subject")?.to_string(),
        external_email: item.opt_str("external_email")?.map(str::to_string),
        linked_at: item.time("linked_at")?,
    })
}

async fn drop_provider_links(
    table: &Table,
    namespace: &str,
    provider_id: Uuid,
) -> Result<u64, Error> {
    let subs = table
        .query(&format!("BLINKP#{namespace}#{provider_id}"), "SUB#")
        .await?;
    let mut keys = Vec::new();
    let mut count = 0_u64;
    for sub in subs {
        let link_id = sub.uuid("link_id")?;
        let org_id = sub.uuid("org_id")?;
        let account_id = sub.uuid("account_id")?;
        keys.push(sub.key()?);
        keys.push(link_key(namespace, link_id));
        keys.push(account_link_key(namespace, org_id, account_id, link_id));
        keys.push(token_key(link_id));
        count += 1;
    }
    if !keys.is_empty() {
        table.delete_many(&keys).await?;
    }
    Ok(count)
}

async fn drop_provider_tokens(
    table: &Table,
    namespace: &str,
    provider_id: Uuid,
) -> Result<(), Error> {
    let subs = table
        .query(&format!("BLINKP#{namespace}#{provider_id}"), "SUB#")
        .await?;
    let keys: Vec<Key> = subs
        .iter()
        .map(|s| Ok(token_key(s.uuid("link_id")?)))
        .collect::<Result<_, Error>>()?;
    if !keys.is_empty() {
        table.delete_many(&keys).await?;
    }
    Ok(())
}

#[async_trait]
impl IdentityProviderStore for DynamoIdentityProviderStore {
    async fn create(&self, provider: NewIdentityProvider) -> Result<IdentityProvider, Error> {
        let ts = now();
        let org_str = provider.org_id.to_string();
        let alias_lower = provider.alias.to_ascii_lowercase();
        let mut item = Item::new(idp_key(provider.id), "identity_provider")
            .with("provider_id", provider.id)
            .with("org_id", provider.org_id)
            .with("alias", provider.alias.as_str())
            .with("display_name", provider.display_name.as_str())
            .with("preset", provider.provider_preset.as_str())
            .with("issuer_url", provider.issuer_url.as_str())
            .with(
                "authorization_endpoint",
                provider.authorization_endpoint.as_str(),
            )
            .with("token_endpoint", provider.token_endpoint.as_str())
            .with_opt("jwks_uri", provider.jwks_uri.as_deref())
            .with_opt("userinfo_endpoint", provider.userinfo_endpoint.as_deref())
            .with("client_id", provider.client_id.as_str())
            .with("has_secret", provider.encrypted_client_secret.is_some())
            .with("scopes", provider.scopes.as_slice())
            .with("enabled", provider.enabled)
            .with("jit_provisioning", provider.jit_provisioning)
            .with("link_by_verified_email", provider.link_by_verified_email)
            .with("settings", &to_json(&provider.settings)?)
            .with("created_at", ts)
            .with("updated_at", ts);
        if let Some(secret) = &provider.encrypted_client_secret {
            item = with_sealed(item, secret);
        }
        let created = idp_from(&item)?;
        let ptr = Item::new(org_idp_key(provider.org_id, provider.id), "org_idp")
            .with("provider_id", provider.id)
            .with("alias", provider.alias.as_str());

        let mut tx = Tx::new();
        let org_check = tx.check(&self.table, org_key(provider.org_id), Expr::live());
        let alias_claim = provider_alias_sentinel(&[&org_str, &alias_lower]).claim(
            &self.table,
            &mut tx,
            &provider.id.to_string(),
        );
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, ptr, None);
        match self.table.commit(tx).await {
            Ok(()) => Ok(created),
            Err(e) if e.failed_at(alias_claim) => Err(Error::invalid(
                "alias",
                "an identity provider with this alias already exists in this organization",
            )),
            Err(e) if e.failed_at(org_check) => Err(Error::not_found(
                "Organization",
                provider.org_id.to_string(),
            )),
            Err(e) => Err(e.unexpected("create identity provider")),
        }
    }

    async fn get_by_id(&self, id: Uuid) -> Result<Option<IdentityProvider>, Error> {
        let Some(item) = self.table.get(idp_key(id)).await? else {
            return Ok(None);
        };
        if live(self.table.get(org_key(item.uuid("org_id")?)).await?)?.is_none() {
            return Ok(None);
        }
        idp_from(&item).map(Some)
    }

    async fn get_by_alias(
        &self,
        org_id: Uuid,
        alias: &str,
    ) -> Result<Option<IdentityProvider>, Error> {
        let org_str = org_id.to_string();
        let alias_lower = alias.to_ascii_lowercase();
        let Some(owner) = provider_alias_sentinel(&[&org_str, &alias_lower])
            .owner(&self.table)
            .await?
        else {
            return Ok(None);
        };
        let Ok(id) = Uuid::parse_str(&owner) else {
            return Ok(None);
        };
        let found = self.get_by_id(id).await?;
        Ok(found.filter(|p| p.org_id == org_id))
    }

    async fn list(&self, org_id: Uuid) -> Result<Vec<IdentityProvider>, Error> {
        let ptrs = query_org(&self.table, org_id, "IDP#").await?;
        let keys: Vec<Key> = ptrs
            .iter()
            .map(|p| Ok(idp_key(p.uuid("provider_id")?)))
            .collect::<Result<_, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut providers = items
            .into_iter()
            .flatten()
            .map(|item| idp_from(&item))
            .collect::<Result<Vec<_>, _>>()?;
        providers.sort_by(|a, b| a.alias.cmp(&b.alias));
        Ok(providers)
    }

    async fn list_enabled(&self, org_id: Uuid) -> Result<Vec<IdentityProvider>, Error> {
        Ok(self
            .list(org_id)
            .await?
            .into_iter()
            .filter(|p| p.enabled)
            .collect())
    }

    async fn update(
        &self,
        org_id: Uuid,
        alias: &str,
        update: UpdateIdentityProvider,
    ) -> Result<UpdatedIdentityProvider, Error> {
        let Some(existing) = self.get_by_alias(org_id, alias).await? else {
            return Err(Error::not_found("IdentityProvider", alias));
        };
        let keeps_subjects = existing.keeps_subjects(&update);
        let keeps_tokens = existing.keeps_tokens(&update);
        let ts = now();
        let mut item = Item::new(idp_key(existing.id), "identity_provider")
            .with("provider_id", existing.id)
            .with("org_id", existing.org_id)
            .with("alias", existing.alias.as_str())
            .with("display_name", update.display_name.as_str())
            .with("preset", update.provider_preset.as_str())
            .with("issuer_url", update.issuer_url.as_str())
            .with(
                "authorization_endpoint",
                update.authorization_endpoint.as_str(),
            )
            .with("token_endpoint", update.token_endpoint.as_str())
            .with_opt("jwks_uri", update.jwks_uri.as_deref())
            .with_opt("userinfo_endpoint", update.userinfo_endpoint.as_deref())
            .with("client_id", update.client_id.as_str())
            .with("has_secret", update.encrypted_client_secret.is_some())
            .with("scopes", update.scopes.as_slice())
            .with("enabled", update.enabled)
            .with("jit_provisioning", update.jit_provisioning)
            .with("link_by_verified_email", update.link_by_verified_email)
            .with("settings", &to_json(&update.settings)?)
            .with("created_at", existing.created_at)
            .with("updated_at", ts);
        if let Some(secret) = &update.encrypted_client_secret {
            item = with_sealed(item, secret);
        }
        let updated = idp_from(&item)?;
        self.table.put(item, Some(Expr::exists())).await?;
        let links_dropped = if !keeps_subjects {
            drop_provider_links(&self.table, "oidc", existing.id).await?
        } else {
            if !keeps_tokens {
                drop_provider_tokens(&self.table, "oidc", existing.id).await?;
            }
            0
        };
        Ok(UpdatedIdentityProvider {
            provider: updated,
            links_dropped,
        })
    }

    async fn delete(&self, org_id: Uuid, alias: &str) -> Result<bool, Error> {
        let Some(existing) = self.get_by_alias(org_id, alias).await? else {
            return Ok(false);
        };
        let org_str = org_id.to_string();
        let alias_lower = existing.alias.to_ascii_lowercase();
        let mut tx = Tx::new();
        tx.delete(&self.table, idp_key(existing.id), Some(Expr::exists()));
        tx.delete(&self.table, org_idp_key(org_id, existing.id), None);
        provider_alias_sentinel(&[&org_str, &alias_lower]).release(
            &self.table,
            &mut tx,
            &existing.id.to_string(),
        );
        match self.table.commit(tx).await {
            Ok(()) => {
                drop_provider_links(&self.table, "oidc", existing.id).await?;
                Ok(true)
            }
            Err(crate::TxError::Condition(_)) => Ok(false),
            Err(e) => Err(e.unexpected("delete identity provider")),
        }
    }
}

#[async_trait]
impl BrokerStateStore for DynamoBrokerStateStore {
    async fn create(&self, state: NewBrokerAuthState) -> Result<BrokerAuthState, Error> {
        let ts = now();
        let item = Item::new(broker_state_key(&state.state_hash), "broker_auth_state")
            .with("state_hash", state.state_hash.as_str())
            .with("org_id", state.org_id)
            .with("provider_id", state.provider_id)
            .with("provider_alias", state.provider_alias.as_str())
            .with("nonce", state.nonce.as_str())
            .with("code_verifier", state.code_verifier.as_str())
            .with("redirect_uri", state.redirect_uri.as_str())
            .with_opt("interaction_id", state.interaction_id)
            .with_opt("return_to", state.return_to.as_deref())
            .with("created_at", ts)
            .with("expires_at", state.expires_at)
            .with_ttl(state.expires_at + Duration::days(1));
        let built = state_from(&item)?;
        if !put_once(&self.table, item, Expr::absent()).await? {
            return Err(Error::Database("broker state already exists".to_string()));
        }
        Ok(built)
    }

    async fn consume(
        &self,
        state_hash: &str,
        now_ts: DateTime<Utc>,
    ) -> Result<Option<BrokerAuthState>, Error> {
        let update = Expr::new("SET consumed_at = :now, v = v + :one")
            .value(":now", now_ts)
            .value(":one", 1);
        let cond = Expr::exists()
            .and("attribute_not_exists(consumed_at)")
            .and("expires_at > :now")
            .value(":now", now_ts);
        let updated = self
            .table
            .update(broker_state_key(state_hash), update, Some(cond))
            .await?;
        updated.as_ref().map(state_from).transpose()
    }

    async fn purge_expired(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}

impl DynamoBrokerIdentityStore {
    fn provider_key(&self, provider_id: Uuid) -> Key {
        if self.namespace == "saml" {
            Key::meta(format!("SAMLIDP#{provider_id}"))
        } else {
            idp_key(provider_id)
        }
    }

    async fn provider_matches(&self, version: ProviderVersion) -> Result<bool, Error> {
        let Some(item) = self.table.get(self.provider_key(version.id)).await? else {
            return Ok(false);
        };
        Ok(item.time("updated_at")? == version.updated_at)
    }
}

#[async_trait]
impl BrokerFederatedIdentityStore for DynamoBrokerIdentityStore {
    async fn find_by_subject(
        &self,
        provider_id: Uuid,
        external_subject: &str,
    ) -> Result<Option<FederatedIdentityLink>, Error> {
        let Some(ptr) = self
            .table
            .get(provider_subject_key(
                self.namespace,
                provider_id,
                external_subject,
            ))
            .await?
        else {
            return Ok(None);
        };
        let link_id = ptr.uuid("link_id")?;
        let Some(item) = self.table.get(link_key(self.namespace, link_id)).await? else {
            return Ok(None);
        };
        link_from(&item).map(Some)
    }

    async fn list_for_account(
        &self,
        org_id: Uuid,
        account_id: Uuid,
    ) -> Result<Vec<FederatedIdentityLink>, Error> {
        let prefix = format!("BLINKA#{}#{account_id}#", self.namespace);
        let ptrs = query_org(&self.table, org_id, &prefix).await?;
        let keys: Vec<Key> = ptrs
            .iter()
            .map(|p| Ok(link_key(self.namespace, p.uuid("link_id")?)))
            .collect::<Result<_, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut links = items
            .into_iter()
            .flatten()
            .map(|item| link_from(&item))
            .collect::<Result<Vec<_>, _>>()?;
        links.sort_by_key(|a| (a.linked_at, a.id));
        Ok(links)
    }

    async fn link(
        &self,
        account_id: Uuid,
        org_id: Uuid,
        provider: ProviderVersion,
        external_subject: &str,
        external_email: Option<&str>,
    ) -> Result<Option<FederatedIdentityLink>, Error> {
        if !self.provider_matches(provider).await? {
            return Ok(None);
        }
        if let Some(existing) = self.find_by_subject(provider.id, external_subject).await? {
            return Ok(Some(existing));
        }
        let link_id = Uuid::now_v7();
        let ts = now();
        let item = Item::new(link_key(self.namespace, link_id), "broker_link")
            .with("link_id", link_id)
            .with("account_id", account_id)
            .with("org_id", org_id)
            .with("provider_id", provider.id)
            .with("external_subject", external_subject)
            .with_opt("external_email", external_email)
            .with("linked_at", ts);
        let sub_ptr = Item::new(
            provider_subject_key(self.namespace, provider.id, external_subject),
            "broker_link_subject",
        )
        .with("link_id", link_id)
        .with("org_id", org_id)
        .with("account_id", account_id);
        let acct_ptr = Item::new(
            account_link_key(self.namespace, org_id, account_id, link_id),
            "broker_link_account",
        )
        .with("link_id", link_id)
        .with("provider_id", provider.id);

        let built = link_from(&item)?;
        let mut tx = Tx::new();
        let p_check = tx.check(
            &self.table,
            self.provider_key(provider.id),
            Expr::exists()
                .and("updated_at = :upd")
                .value(":upd", provider.updated_at),
        );
        let sub_put = tx.put(&self.table, sub_ptr, Some(Expr::absent()));
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, acct_ptr, None);

        match self.table.commit(tx).await {
            Ok(()) => Ok(Some(built)),
            Err(e) if e.failed_at(p_check) => Ok(None),
            Err(e) if e.failed_at(sub_put) => {
                self.find_by_subject(provider.id, external_subject).await
            }
            Err(e) => Err(e.unexpected("link federated identity")),
        }
    }

    async fn rename_subject(
        &self,
        provider: ProviderVersion,
        from: &str,
        to: &str,
    ) -> Result<Option<RenamedLink>, Error> {
        if !self.provider_matches(provider).await? {
            return Ok(None);
        }
        let Some(old_link) = self.find_by_subject(provider.id, from).await? else {
            return Ok(None);
        };
        let to_exists = self.find_by_subject(provider.id, to).await?.is_some();
        let mut tx = Tx::new();
        let p_check = tx.check(
            &self.table,
            self.provider_key(provider.id),
            Expr::exists()
                .and("updated_at = :upd")
                .value(":upd", provider.updated_at),
        );
        tx.delete(
            &self.table,
            provider_subject_key(self.namespace, provider.id, from),
            Some(Expr::exists()),
        );
        if to_exists {
            tx.delete(&self.table, link_key(self.namespace, old_link.id), None);
            tx.delete(
                &self.table,
                account_link_key(
                    self.namespace,
                    old_link.org_id,
                    old_link.account_id,
                    old_link.id,
                ),
                None,
            );
        } else {
            let new_sub = Item::new(
                provider_subject_key(self.namespace, provider.id, to),
                "broker_link_subject",
            )
            .with("link_id", old_link.id)
            .with("org_id", old_link.org_id)
            .with("account_id", old_link.account_id);
            tx.put(&self.table, new_sub, Some(Expr::absent()));
            tx.update(
                &self.table,
                link_key(self.namespace, old_link.id),
                Expr::new("SET external_subject = :to").value(":to", to),
                Some(Expr::exists()),
            );
        }
        match self.table.commit(tx).await {
            Ok(()) => Ok(Some(RenamedLink {
                account_id: old_link.account_id,
                removed: to_exists,
            })),
            Err(e) if e.failed_at(p_check) => Ok(None),
            Err(crate::TxError::Condition(_)) => Ok(None),
            Err(e) => Err(e.unexpected("rename federated subject")),
        }
    }

    async fn unlink(
        &self,
        org_id: Uuid,
        account_id: Uuid,
        provider_id: Uuid,
    ) -> Result<bool, Error> {
        let links = self.list_for_account(org_id, account_id).await?;
        let mut keys = Vec::new();
        for link in links {
            if link.provider_id == provider_id {
                keys.push(link_key(self.namespace, link.id));
                keys.push(provider_subject_key(
                    self.namespace,
                    provider_id,
                    &link.external_subject,
                ));
                keys.push(account_link_key(
                    self.namespace,
                    org_id,
                    account_id,
                    link.id,
                ));
                keys.push(token_key(link.id));
            }
        }
        if keys.is_empty() {
            return Ok(false);
        }
        self.table.delete_many(&keys).await?;
        Ok(true)
    }
}

fn token_from(item: &Item) -> Result<StoredBrokerToken, Error> {
    Ok(StoredBrokerToken {
        link_id: item.uuid("link_id")?,
        revision: item.uuid("revision")?,
        refresh_failed_until: item.opt_time("refresh_failed_until")?,
        sealed: sealed_from(item)?,
    })
}

#[async_trait]
impl BrokerTokenStore for DynamoBrokerTokenStore {
    async fn put(
        &self,
        provider: ProviderVersion,
        link_id: Uuid,
        sealed: &hekatekey_identity::signing_key::SealedPrivateKey,
    ) -> Result<bool, Error> {
        let Some(idp_item) = self.table.get(idp_key(provider.id)).await? else {
            return Ok(false);
        };
        let idp = idp_from(&idp_item)?;
        if idp.updated_at != provider.updated_at || !idp.settings.store_tokens {
            return Ok(false);
        }
        if self.table.get(link_key("oidc", link_id)).await?.is_none() {
            return Ok(false);
        }
        let item = with_sealed(
            Item::new(token_key(link_id), "broker_token")
                .with("link_id", link_id)
                .with("revision", Uuid::now_v7())
                .with("updated_at", now()),
            sealed,
        );
        self.table.put(item, None).await?;
        Ok(true)
    }

    async fn get(
        &self,
        org_id: Uuid,
        account_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<StoredBrokerToken>, Error> {
        let links = DynamoBrokerIdentityStore::oidc(self.table.clone())
            .list_for_account(org_id, account_id)
            .await?;
        for link in links.into_iter().rev() {
            if link.provider_id == provider_id {
                if let Some(item) = self.table.get(token_key(link.id)).await? {
                    return token_from(&item).map(Some);
                }
            }
        }
        Ok(None)
    }

    async fn replace(
        &self,
        link_id: Uuid,
        revision: Uuid,
        sealed: &hekatekey_identity::signing_key::SealedPrivateKey,
    ) -> Result<bool, Error> {
        let item = with_sealed(
            Item::new(token_key(link_id), "broker_token")
                .with("link_id", link_id)
                .with("revision", Uuid::now_v7())
                .with("updated_at", now()),
            sealed,
        );
        let cond = Expr::exists()
            .and("revision = :rev")
            .value(":rev", revision);
        self.table.put(item, Some(cond)).await
    }

    async fn claim_refresh(
        &self,
        link_id: Uuid,
        revision: Uuid,
        now_ts: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let Some(item) = self.table.get(token_key(link_id)).await? else {
                return Ok(false);
            };
            if item.uuid("revision")? != revision {
                return Ok(false);
            }
            if item
                .opt_time("refresh_claimed_until")?
                .is_some_and(|t| t > now_ts)
            {
                return Ok(false);
            }
            if item
                .opt_time("refresh_failed_until")?
                .is_some_and(|t| t > now_ts)
            {
                return Ok(false);
            }
            let update = Expr::new("SET refresh_claimed_until = :until, v = v + :one")
                .value(":until", until)
                .value(":one", 1);
            let cond = Expr::at_revision(item.revision()?)
                .and("revision = :rev")
                .value(":rev", revision);
            if self
                .table
                .update(token_key(link_id), update, Some(cond))
                .await?
                .is_some()
            {
                return Ok(true);
            }
            backoff(attempt).await;
        }
        Err(lost_race("claim_refresh"))
    }

    async fn fail_refresh(
        &self,
        link_id: Uuid,
        revision: Uuid,
        until: DateTime<Utc>,
    ) -> Result<(), Error> {
        let update = Expr::new(
            "SET refresh_failed_until = :until, v = v + :one REMOVE refresh_claimed_until",
        )
        .value(":until", until)
        .value(":one", 1);
        let cond = Expr::exists()
            .and("revision = :rev")
            .value(":rev", revision);
        self.table
            .update(token_key(link_id), update, Some(cond))
            .await?;
        Ok(())
    }
}
