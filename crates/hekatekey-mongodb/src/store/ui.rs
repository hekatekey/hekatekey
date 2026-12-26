//! Customization of the hosted pages. The server validates it before.
//!
//! A version never changes. A document for each stylesheet and each template
//! says which version is active and which is the last, so that at most one is
//! active and every number is given once.

use std::collections::HashMap;

use async_trait::async_trait;
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::storage::{UiAsset, UiStore, UiVersion};
use mongodb::bson::{doc, Document};
use uuid::Uuid;

use super::{UI_ASSETS, UI_CUSTOMIZATIONS, UI_VERSIONS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::unique::hashed;
use crate::value::{bytes as binary, now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct MongoUiStore {
    db: Db,
}

/// A stylesheet, or the template of `page`, in one scope.
#[derive(Clone, Copy, Debug)]
struct Customized<'a> {
    scope: &'a str,
    page: Option<&'a str>,
}

impl Customized<'_> {
    fn id(&self) -> String {
        match self.page {
            None => format!("stylesheet:{}", hashed(&[self.scope])),
            Some(page) => format!("template:{}", hashed(&[self.scope, page])),
        }
    }
}

fn version_id(customized: &str, version: i32) -> String {
    format!("{customized}:{version}")
}

fn opt_number(document: &Document, name: &str) -> Result<Option<i32>, Error> {
    document.opt(name, |value| value.as_i32())
}

fn number(document: &Document, name: &str) -> Result<i32, Error> {
    opt_number(document, name)?
        .ok_or_else(|| Error::Database(format!("a stored page has no valid {name:?}")))
}

fn version_from(document: &Document, active: Option<i32>) -> Result<UiVersion, Error> {
    let version = number(document, "version")?;
    Ok(UiVersion {
        version,
        source: document.text("source")?,
        active: active == Some(version),
        created_at: document.at("created_at")?,
        created_by: document.opt_uuid("created_by")?,
    })
}

fn asset_from(document: &Document) -> Result<UiAsset, Error> {
    Ok(UiAsset {
        asset_id: document.uuid("_id")?,
        scope: document.text("scope")?,
        kind: document.text("kind")?,
        content_type: document.text("content_type")?,
        sha256: document.text("sha256")?,
        size: document.int("size")?,
        created_at: document.at("created_at")?,
    })
}

impl MongoUiStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    async fn put(
        &self,
        customized: Customized<'_>,
        source: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error> {
        let id = customized.id();
        transaction!(&self.db, |tx| {
            let found = tx.find(UI_CUSTOMIZATIONS, doc! { "_id": &id }).await?;
            let last = match &found {
                Some(found) => number(found, "last")?,
                None => 0,
            };
            let version = last + 1;
            let current = doc! {
                "_id": &id,
                "scope": customized.scope,
                "page": customized.page,
                "active": version,
                "last": version,
            };
            tx.put(UI_CUSTOMIZATIONS, &id, current).await?;
            let document = doc! {
                "_id": version_id(&id, version),
                "customization": &id,
                "scope": customized.scope,
                "version": version,
                "source": source,
                "created_at": micros(now()),
                "created_by": created_by.map(uuid),
            };
            let created = version_from(&document, Some(version))?;
            tx.insert_missing(UI_VERSIONS, document).await?;
            Ok(created)
        })
    }

    async fn activate(
        &self,
        customized: Customized<'_>,
        version: Option<i32>,
    ) -> Result<(), Error> {
        let id = customized.id();
        transaction!(&self.db, |tx| {
            if let Some(version) = version {
                let wanted = doc! { "_id": version_id(&id, version) };
                if tx.find(UI_VERSIONS, wanted).await?.is_none() {
                    return Err(Error::not_found("version", version.to_string()).into());
                }
            }
            let active = doc! { "$set": { "active": version } };
            tx.update(UI_CUSTOMIZATIONS, id.as_str(), active).await?;
            Ok(())
        })
    }

    async fn versions(&self, customized: Customized<'_>) -> Result<Vec<UiVersion>, Error> {
        let id = customized.id();
        let current = self.db.read(UI_CUSTOMIZATIONS, doc! { "_id": &id }).await?;
        let Some(current) = current else {
            return Ok(Vec::new());
        };
        let active = opt_number(&current, "active")?;
        // One written since would be listed, and not as the active one.
        let last = number(&current, "last")?;
        let found = self.db.list(UI_VERSIONS, doc! { "customization": &id });
        let versions: Result<Vec<_>, _> = found
            .await?
            .iter()
            .map(|document| version_from(document, active))
            .collect();
        let mut versions = versions?;
        versions.retain(|version| version.version <= last);
        versions.sort_by_key(|version| std::cmp::Reverse(version.version));
        Ok(versions)
    }

    /// What is active in `scope`: the page, none for the stylesheet, and the
    /// version. The stylesheet first, then by page.
    async fn active(&self, scope: &str) -> Result<Vec<(Option<String>, i32)>, Error> {
        let customized = self.db.list(UI_CUSTOMIZATIONS, doc! { "scope": scope });
        let mut active = Vec::new();
        for document in customized.await? {
            if let Some(version) = opt_number(&document, "active")? {
                active.push((document.opt_text("page")?, version));
            }
        }
        active.sort();
        Ok(active)
    }
}

#[async_trait]
impl UiStore for MongoUiStore {
    #[tracing::instrument(skip(self, bytes))]
    async fn create_asset(
        &self,
        scope: &str,
        kind: &str,
        content_type: &str,
        sha256: &str,
        bytes: &[u8],
        created_by: Option<Uuid>,
    ) -> Result<UiAsset, Error> {
        let document = doc! {
            "_id": uuid(Uuid::now_v7()),
            "scope": scope,
            "kind": kind,
            "content_type": content_type,
            "sha256": sha256,
            "size": bytes.len() as i64,
            "bytes": binary(bytes),
            "created_at": micros(now()),
            "created_by": created_by.map(uuid),
        };
        let asset = asset_from(&document)?;
        let assets = self.db.collection::<Document>(UI_ASSETS);
        assets.insert_one(document).await.map_err(db_error)?;
        Ok(asset)
    }

    #[tracing::instrument(skip(self))]
    async fn asset(&self, asset_id: Uuid) -> Result<Option<(UiAsset, Vec<u8>)>, Error> {
        let found = self.db.read(UI_ASSETS, doc! { "_id": uuid(asset_id) });
        let Some(found) = found.await? else {
            return Ok(None);
        };
        Ok(Some((asset_from(&found)?, found.bytes("bytes")?)))
    }

    #[tracing::instrument(skip(self))]
    async fn list_assets(&self, scope: &str) -> Result<Vec<UiAsset>, Error> {
        let assets = self.db.collection::<Document>(UI_ASSETS);
        let found = assets
            .find(doc! { "scope": scope })
            .projection(doc! { "bytes": 0 });
        let found: Vec<Document> = found
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let assets: Result<Vec<_>, _> = found.iter().map(asset_from).collect();
        let mut assets = assets?;
        assets.sort_by_key(|asset| (asset.created_at, asset.asset_id));
        Ok(assets)
    }

    #[tracing::instrument(skip(self))]
    async fn delete_asset(&self, scope: &str, asset_id: Uuid) -> Result<(), Error> {
        let own = doc! { "_id": uuid(asset_id), "scope": scope };
        let assets = self.db.collection::<Document>(UI_ASSETS);
        let deleted = assets.delete_one(own).await.map_err(db_error)?;
        if deleted.deleted_count == 0 {
            return Err(Error::not_found("asset", asset_id.to_string()));
        }
        Ok(())
    }

    #[tracing::instrument(skip(self, css))]
    async fn put_stylesheet(
        &self,
        scope: &str,
        css: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error> {
        let stylesheet = Customized { scope, page: None };
        self.put(stylesheet, css, created_by).await
    }

    #[tracing::instrument(skip(self))]
    async fn active_stylesheet(&self, scope: &str) -> Result<Option<UiVersion>, Error> {
        let id = Customized { scope, page: None }.id();
        let current = self.db.read(UI_CUSTOMIZATIONS, doc! { "_id": &id }).await?;
        let Some(current) = current else {
            return Ok(None);
        };
        let Some(active) = opt_number(&current, "active")? else {
            return Ok(None);
        };
        let version = doc! { "_id": version_id(&id, active) };
        let version = self.db.read(UI_VERSIONS, version).await?;
        let version = version.as_ref();
        version
            .map(|version| version_from(version, Some(active)))
            .transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn stylesheet_versions(&self, scope: &str) -> Result<Vec<UiVersion>, Error> {
        self.versions(Customized { scope, page: None }).await
    }

    #[tracing::instrument(skip(self))]
    async fn activate_stylesheet(&self, scope: &str, version: Option<i32>) -> Result<(), Error> {
        self.activate(Customized { scope, page: None }, version)
            .await
    }

    #[tracing::instrument(skip(self, source))]
    async fn put_template(
        &self,
        scope: &str,
        page: &str,
        source: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error> {
        let page = Some(page);
        self.put(Customized { scope, page }, source, created_by)
            .await
    }

    #[tracing::instrument(skip(self))]
    async fn active_templates(&self, scope: &str) -> Result<Vec<(String, i32, String)>, Error> {
        let mut templates = Vec::new();
        let mut ids = Vec::new();
        for (page, version) in self.active(scope).await? {
            if let Some(page) = page {
                let page_of = Customized {
                    scope,
                    page: Some(&page),
                };
                let id = version_id(&page_of.id(), version);
                ids.push(id.clone());
                templates.push((id, page, version));
            }
        }
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let found = self.db.list(UI_VERSIONS, doc! { "_id": { "$in": ids } });
        let mut sources = HashMap::new();
        for version in found.await? {
            sources.insert(version.text("_id")?, version.text("source")?);
        }
        Ok(templates
            .into_iter()
            .filter_map(|(id, page, version)| Some((page, version, sources.remove(&id)?)))
            .collect())
    }

    #[tracing::instrument(skip(self))]
    async fn template_versions(&self, scope: &str, page: &str) -> Result<Vec<UiVersion>, Error> {
        let page = Some(page);
        self.versions(Customized { scope, page }).await
    }

    #[tracing::instrument(skip(self))]
    async fn activate_template(
        &self,
        scope: &str,
        page: &str,
        version: Option<i32>,
    ) -> Result<(), Error> {
        let page = Some(page);
        self.activate(Customized { scope, page }, version).await
    }

    #[tracing::instrument(skip(self))]
    async fn customization_fingerprint(&self, scope: &str) -> Result<String, Error> {
        let (mut templates, mut stylesheet) = (Vec::new(), String::new());
        for (page, version) in self.active(scope).await? {
            match page {
                Some(page) => templates.push(format!("{page}:{version}")),
                None => stylesheet = version.to_string(),
            }
        }
        Ok(format!("{}|{stylesheet}", templates.join(",")))
    }
}
