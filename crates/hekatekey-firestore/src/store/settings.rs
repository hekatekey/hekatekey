//! Settings documents. This store knows nothing about what is in them, but for
//! `customDomain`, which one organization has.

use async_trait::async_trait;
use bson::{doc, Document};
use hekatekey_core::Error;
use hekatekey_identity::custom_domain::{host_name, taken, CUSTOM_DOMAIN};
use hekatekey_identity::storage::{SettingsRow, SettingsScope, SettingsStore};
use serde_json::Value;
use uuid::Uuid;

use super::{require_org, SETTINGS};
use crate::db::{micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::Unique;
use crate::value::{json, now, uuid, Fields};
use crate::work::Pending;

#[derive(Clone, Debug)]
pub struct FirestoreSettingsStore {
    db: Db,
}

impl FirestoreSettingsStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

fn settings_from(document: &Document) -> Result<SettingsRow, Error> {
    Ok(SettingsRow {
        scope: match document.opt_uuid("org_id")? {
            None => SettingsScope::Global,
            Some(org_id) => SettingsScope::Organization(org_id),
        },
        document: document.json("document")?,
        version: document.int("version")?,
        updated_at: document.at("updated_at")?,
        updated_by: document.opt_uuid("updated_by")?,
    })
}

fn domain_value<'a>(domain: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "custom_domain",
        value: domain,
    }
}

/// The custom domain that `document` gives the organization of `scope`.
fn domain_of(scope: SettingsScope, document: &Value) -> Option<String> {
    scope.org_id()?;
    let domain = host_name(document.get(CUSTOM_DOMAIN)?.as_str()?);
    (!domain.is_empty()).then_some(domain)
}

async fn find(tx: &mut Tx, scope: SettingsScope) -> Result<Option<SettingsRow>, TxError> {
    let found = tx.find(SETTINGS, doc! { "_id": scope.id() }).await?;
    Ok(found.as_ref().map(settings_from).transpose()?)
}

/// Write `document` over `current`, which this transaction read.
async fn write(
    tx: &mut Tx,
    scope: SettingsScope,
    document: &Value,
    current: Option<&SettingsRow>,
    updated_by: Option<Uuid>,
) -> Result<SettingsRow, TxError> {
    if let Some(org_id) = scope.org_id() {
        require_org(tx, org_id).await?;
    }
    let id = scope.id();
    let old = current.and_then(|current| domain_of(scope, &current.document));
    let new = domain_of(scope, document);
    if old != new {
        if let Some(old) = old {
            domain_value(&[&old]).release(tx, &id).await?;
        }
        if let Some(new) = new {
            domain_value(&[&new]).claim(tx, &id, taken).await?;
        }
    }
    let stored = doc! {
        "_id": &id,
        "org_id": scope.org_id().map(uuid),
        "document": json(document)?,
        "version": current.map_or(1, |current| current.version + 1),
        "updated_at": micros(now()),
        "updated_by": updated_by.map(uuid),
    };
    let row = settings_from(&stored)?;
    tx.put(SETTINGS, &id, stored).await?;
    Ok(row)
}

/// [`SettingsStore::put`], in a transaction.
pub(super) async fn put(
    tx: &mut Tx,
    scope: SettingsScope,
    document: &Value,
    updated_by: Option<Uuid>,
) -> Result<SettingsRow, TxError> {
    let current = find(tx, scope).await?;
    write(tx, scope, document, current.as_ref(), updated_by).await
}

async fn delete(tx: &mut Tx, org_id: Uuid) -> Result<bool, TxError> {
    let scope = SettingsScope::Organization(org_id);
    let Some(current) = find(tx, scope).await? else {
        return Ok(false);
    };
    let id = scope.id();
    if let Some(domain) = domain_of(scope, &current.document) {
        domain_value(&[&domain]).release(tx, &id).await?;
    }
    tx.delete(SETTINGS, doc! { "_id": id }).await?;
    Ok(true)
}

/// Delete the settings of a deleted organization, for the job `work`.
pub(crate) async fn delete_settings(db: &Db, org_id: Uuid, work: &Pending) -> Result<(), Error> {
    transaction!(db, |tx| {
        work.require(tx).await?;
        delete(tx, org_id).await
    })?;
    Ok(())
}

#[async_trait]
impl SettingsStore for FirestoreSettingsStore {
    #[tracing::instrument(skip(self))]
    async fn get(&self, scope: SettingsScope) -> Result<Option<SettingsRow>, Error> {
        let found = self.db.read(SETTINGS, doc! { "_id": scope.id() }).await?;
        found.as_ref().map(settings_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn list(&self) -> Result<Vec<SettingsRow>, Error> {
        let found = self.db.list(SETTINGS, doc! {}).await?;
        let rows: Result<Vec<_>, _> = found.iter().map(settings_from).collect();
        let mut rows = rows?;
        rows.sort_by_cached_key(|row| row.scope.id());
        Ok(rows)
    }

    #[tracing::instrument(skip(self, document))]
    async fn put(
        &self,
        scope: SettingsScope,
        document: &Value,
        updated_by: Option<Uuid>,
    ) -> Result<SettingsRow, Error> {
        transaction!(&self.db, |tx| {
            put(tx, scope, document, updated_by).await
        })
    }

    #[tracing::instrument(skip(self, document))]
    async fn replace(
        &self,
        scope: SettingsScope,
        document: &Value,
        version: Option<i64>,
        updated_by: Option<Uuid>,
    ) -> Result<Option<SettingsRow>, Error> {
        transaction!(&self.db, |tx| {
            let current = find(tx, scope).await?;
            if current.as_ref().map(|current| current.version) != version {
                return Ok(None);
            }
            let written = write(tx, scope, document, current.as_ref(), updated_by).await?;
            Ok(Some(written))
        })
    }

    #[tracing::instrument(skip(self))]
    async fn delete_organization(&self, org_id: Uuid) -> Result<bool, Error> {
        transaction!(&self.db, |tx| { delete(tx, org_id).await })
    }
}
