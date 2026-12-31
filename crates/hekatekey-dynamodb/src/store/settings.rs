//! Deployment and per-organization settings (`SettingsStore`), and the
//! deployment's sealed root key (`SealStore`).

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::custom_domain::{host_name, taken, CUSTOM_DOMAIN};
use hekatekey_identity::seal::SealedRootKey;
use hekatekey_identity::storage::{SealStore, SettingsRow, SettingsScope, SettingsStore};
use serde_json::Value;
use uuid::Uuid;

use super::{live, lost_race, now, org_key, MAX_RACES};
use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx};
use crate::unique::Unique;

store! {
    /// Deployment and per-organization settings documents.
    DynamoSettingsStore
}

store! {
    /// The deployment's sealed root key.
    DynamoSealStore
}

pub(crate) const DEPLOYMENT_PK: &str = "DEPLOYMENT";

pub(crate) fn settings_key(scope: SettingsScope) -> Key {
    Key::new(DEPLOYMENT_PK, format!("SETTINGS#{}", scope.id()))
}

pub(crate) fn seal_key() -> Key {
    Key::new(DEPLOYMENT_PK, "SEAL")
}

fn domain_sentinel<'a>(domain: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "CUSTOM_DOMAIN",
        value: domain,
    }
}

fn domain_of(scope: SettingsScope, document: &Value) -> Option<String> {
    scope.org_id()?;
    let domain = host_name(document.get(CUSTOM_DOMAIN)?.as_str()?);
    (!domain.is_empty()).then_some(domain)
}

fn settings_from(item: &Item) -> Result<SettingsRow, Error> {
    let scope = match item.opt_uuid("org_id")? {
        None => SettingsScope::Global,
        Some(org_id) => SettingsScope::Organization(org_id),
    };
    Ok(SettingsRow {
        scope,
        document: item.json("document")?,
        version: item.int("version")?,
        updated_at: item.time("updated_at")?,
        updated_by: item.opt_uuid("updated_by")?,
    })
}

pub(crate) fn settings_item(
    scope: SettingsScope,
    document: &Value,
    version: i64,
    updated_by: Option<Uuid>,
) -> Item {
    Item::new(settings_key(scope), "settings")
        .with("scope_id", scope.id())
        .with_opt("org_id", scope.org_id())
        .with("document", document)
        .with("version", version)
        .with("updated_at", now())
        .with_opt("updated_by", updated_by)
}

pub(crate) fn seal_item(sealed: &SealedRootKey) -> Item {
    Item::new(seal_key(), "seal")
        .with("provider", sealed.provider.as_str())
        .with("params", &sealed.params)
        .with("salt", sealed.salt.as_slice())
        .with("nonce", sealed.nonce.as_slice())
        .with("wrapped_key", sealed.wrapped_key.as_slice())
        .with("verifier", sealed.verifier.as_slice())
        .with("created_at", now())
}

fn seal_from(item: &Item) -> Result<SealedRootKey, Error> {
    Ok(SealedRootKey {
        provider: item.str("provider")?.to_string(),
        params: item.json("params")?,
        salt: item.bytes("salt")?.to_vec(),
        nonce: item.bytes("nonce")?.to_vec(),
        wrapped_key: item.bytes("wrapped_key")?.to_vec(),
        verifier: item.bytes("verifier")?.to_vec(),
    })
}

async fn write_settings(
    table: &Table,
    scope: SettingsScope,
    document: &Value,
    expected_version: Option<Option<i64>>,
    updated_by: Option<Uuid>,
) -> Result<Option<SettingsRow>, Error> {
    let scope_id = scope.id();
    for attempt in 0..MAX_RACES {
        if let Some(org_id) = scope.org_id() {
            if live(table.get(org_key(org_id)).await?)?.is_none() {
                return Err(Error::not_found("Organization", org_id.to_string()));
            }
        }
        let current = table.get(settings_key(scope)).await?;
        let current_row = current.as_ref().map(settings_from).transpose()?;
        if let Some(wanted) = expected_version {
            if current_row.as_ref().map(|r| r.version) != wanted {
                return Ok(None);
            }
        }
        let next_version = current_row.as_ref().map_or(1, |r| r.version + 1);
        let old_domain = current_row
            .as_ref()
            .and_then(|r| domain_of(scope, &r.document));
        let new_domain = domain_of(scope, document);

        let mut tx = Tx::new();
        let org_check = scope
            .org_id()
            .map(|org_id| tx.check(table, org_key(org_id), Expr::live()));
        let mut domain_claim = None;
        if old_domain != new_domain {
            if let Some(old) = &old_domain {
                domain_sentinel(&[old]).release(table, &mut tx, &scope_id);
            }
            if let Some(new) = &new_domain {
                domain_claim = Some(domain_sentinel(&[new]).claim(table, &mut tx, &scope_id));
            }
        }
        let item = settings_item(scope, document, next_version, updated_by);
        let row = settings_from(&item)?;
        let cond = match &current_row {
            Some(existing) => Expr::new("version = :v").value(":v", existing.version),
            None => Expr::absent(),
        };
        let put = tx.put(table, item, Some(cond));

        match table.commit(tx).await {
            Ok(()) => return Ok(Some(row)),
            Err(e) if domain_claim.is_some_and(|idx| e.failed_at(idx)) => return Err(taken()),
            Err(e) if org_check.is_some_and(|idx| e.failed_at(idx)) => {
                let id = scope.org_id().map(|u| u.to_string()).unwrap_or_default();
                return Err(Error::not_found("Organization", id));
            }
            Err(e) if e.failed_at(put) => {
                if expected_version.is_some() {
                    return Ok(None);
                }
                backoff(attempt).await;
            }
            Err(e) => return Err(e.unexpected("write settings")),
        }
    }
    Err(lost_race("settings"))
}

#[async_trait]
impl SettingsStore for DynamoSettingsStore {
    async fn get(&self, scope: SettingsScope) -> Result<Option<SettingsRow>, Error> {
        let found = self.table.get(settings_key(scope)).await?;
        found.as_ref().map(settings_from).transpose()
    }

    async fn list(&self) -> Result<Vec<SettingsRow>, Error> {
        let items = self.table.query(DEPLOYMENT_PK, "SETTINGS#").await?;
        let mut rows = items
            .iter()
            .map(settings_from)
            .collect::<Result<Vec<_>, _>>()?;
        rows.sort_by_cached_key(|r| r.scope.id());
        Ok(rows)
    }

    async fn put(
        &self,
        scope: SettingsScope,
        document: &Value,
        updated_by: Option<Uuid>,
    ) -> Result<SettingsRow, Error> {
        write_settings(&self.table, scope, document, None, updated_by)
            .await?
            .ok_or_else(|| Error::Database("settings write returned empty".to_string()))
    }

    async fn replace(
        &self,
        scope: SettingsScope,
        document: &Value,
        version: Option<i64>,
        updated_by: Option<Uuid>,
    ) -> Result<Option<SettingsRow>, Error> {
        write_settings(&self.table, scope, document, Some(version), updated_by).await
    }

    async fn delete_organization(&self, org_id: Uuid) -> Result<bool, Error> {
        let scope = SettingsScope::Organization(org_id);
        let scope_id = scope.id();
        for attempt in 0..MAX_RACES {
            let Some(current) = self.table.get(settings_key(scope)).await? else {
                return Ok(false);
            };
            let row = settings_from(&current)?;
            let mut tx = Tx::new();
            if let Some(domain) = domain_of(scope, &row.document) {
                domain_sentinel(&[&domain]).release(&self.table, &mut tx, &scope_id);
            }
            let cond = Expr::new("version = :v").value(":v", row.version);
            let del = tx.delete(&self.table, settings_key(scope), Some(cond));
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(del) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("delete organization settings")),
            }
        }
        Err(lost_race("delete organization settings"))
    }
}

#[async_trait]
impl SealStore for DynamoSealStore {
    async fn get(&self) -> Result<Option<SealedRootKey>, Error> {
        let found = self.table.get(seal_key()).await?;
        found.as_ref().map(seal_from).transpose()
    }
}
