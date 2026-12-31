//! Hosted-UI customization (`UiStore`): chunked binary assets, versioned
//! stylesheets, and versioned templates per scope (`global` or `org:<uuid>`).

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::storage::{UiAsset, UiStore, UiVersion};
use uuid::Uuid;

use super::now;
use crate::item::Item;
use crate::key::Key;
use crate::tx::{Expr, Tx};

store! {
    /// Hosted-UI customization storage.
    DynamoUiStore
}

/// 256 KiB chunk size (well below DynamoDB's 400 KB item limit).
const CHUNK_BYTES: usize = 256 * 1024;

fn ui_pk(scope: &str) -> String {
    format!("UI#{scope}")
}

fn asset_meta_key(scope: &str, asset_id: Uuid) -> Key {
    Key::new(ui_pk(scope), format!("ASSET#{asset_id}"))
}

fn asset_pointer_key(asset_id: Uuid) -> Key {
    Key::meta(format!("ASSET#{asset_id}"))
}

fn asset_chunk_key(asset_id: Uuid, index: usize) -> Key {
    Key::new(format!("ASSET#{asset_id}"), format!("CHUNK#{index:06}"))
}

fn css_key(scope: &str, version: i32) -> Key {
    Key::new(ui_pk(scope), format!("CSS#{version:010}"))
}

fn tpl_key(scope: &str, page: &str, version: i32) -> Key {
    Key::new(ui_pk(scope), format!("TPL#{page}#{version:010}"))
}

fn asset_from(item: &Item) -> Result<UiAsset, Error> {
    Ok(UiAsset {
        asset_id: item.uuid("asset_id")?,
        scope: item.str("scope")?.to_string(),
        kind: item.str("kind")?.to_string(),
        content_type: item.str("content_type")?.to_string(),
        sha256: item.str("sha256")?.to_string(),
        size: item.int("size")?,
        created_at: item.time("created_at")?,
    })
}

fn version_from(item: &Item) -> Result<UiVersion, Error> {
    Ok(UiVersion {
        version: item.int("version")? as i32,
        source: item.str("source")?.to_string(),
        active: item.flag("active")?,
        created_at: item.time("created_at")?,
        created_by: item.opt_uuid("created_by")?,
    })
}

#[async_trait]
impl UiStore for DynamoUiStore {
    async fn create_asset(
        &self,
        scope: &str,
        kind: &str,
        content_type: &str,
        sha256: &str,
        bytes: &[u8],
        created_by: Option<Uuid>,
    ) -> Result<UiAsset, Error> {
        let asset_id = Uuid::now_v7();
        let created_at = now();
        let chunks: Vec<&[u8]> = if bytes.is_empty() {
            vec![&[]]
        } else {
            bytes.chunks(CHUNK_BYTES).collect()
        };
        for (idx, chunk) in chunks.iter().enumerate() {
            let item = Item::new(asset_chunk_key(asset_id, idx), "ui_asset_chunk")
                .with("chunk_index", idx as i64)
                .with("data", *chunk);
            self.table.put(item, None).await?;
        }
        let meta = Item::new(asset_meta_key(scope, asset_id), "ui_asset")
            .with("asset_id", asset_id)
            .with("scope", scope)
            .with("kind", kind)
            .with("content_type", content_type)
            .with("sha256", sha256)
            .with("size", bytes.len() as i64)
            .with("chunk_count", chunks.len() as i64)
            .with("created_at", created_at)
            .with_opt("created_by", created_by);
        let ptr = Item::new(asset_pointer_key(asset_id), "ui_asset_pointer")
            .with("asset_id", asset_id)
            .with("scope", scope);
        let asset = asset_from(&meta)?;
        let mut tx = Tx::new();
        tx.put(&self.table, meta, Some(Expr::absent()));
        tx.put(&self.table, ptr, Some(Expr::absent()));
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("create ui asset"))?;
        Ok(asset)
    }

    async fn asset(&self, asset_id: Uuid) -> Result<Option<(UiAsset, Vec<u8>)>, Error> {
        let Some(ptr) = self.table.get(asset_pointer_key(asset_id)).await? else {
            return Ok(None);
        };
        let scope = ptr.str("scope")?;
        let Some(meta) = self.table.get(asset_meta_key(scope, asset_id)).await? else {
            return Ok(None);
        };
        let asset = asset_from(&meta)?;
        let chunks = self
            .table
            .query(&format!("ASSET#{asset_id}"), "CHUNK#")
            .await?;
        let mut data = Vec::with_capacity(asset.size.max(0) as usize);
        for chunk in chunks {
            data.extend_from_slice(chunk.bytes("data")?);
        }
        Ok(Some((asset, data)))
    }

    async fn list_assets(&self, scope: &str) -> Result<Vec<UiAsset>, Error> {
        let items = self.table.query(&ui_pk(scope), "ASSET#").await?;
        let mut assets = items
            .iter()
            .map(asset_from)
            .collect::<Result<Vec<_>, _>>()?;
        assets.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.asset_id)));
        Ok(assets)
    }

    async fn delete_asset(&self, scope: &str, asset_id: Uuid) -> Result<(), Error> {
        let Some(meta) = self.table.get(asset_meta_key(scope, asset_id)).await? else {
            return Ok(());
        };
        let chunk_count = meta.opt_int("chunk_count")?.unwrap_or(0) as usize;
        let mut keys = Vec::with_capacity(chunk_count + 2);
        keys.push(asset_meta_key(scope, asset_id));
        keys.push(asset_pointer_key(asset_id));
        for idx in 0..chunk_count {
            keys.push(asset_chunk_key(asset_id, idx));
        }
        self.table.delete_many(&keys).await
    }

    async fn put_stylesheet(
        &self,
        scope: &str,
        css: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error> {
        let existing = self.table.query(&ui_pk(scope), "CSS#").await?;
        let next_ver = existing
            .iter()
            .filter_map(|item| item.opt_int("version").ok().flatten())
            .max()
            .unwrap_or(0) as i32
            + 1;
        for item in &existing {
            if item.flag("active")? {
                let ver = item.int("version")? as i32;
                let update = Expr::new("SET active = :no").value(":no", false);
                self.table
                    .update(css_key(scope, ver), update, Some(Expr::exists()))
                    .await?;
            }
        }
        let item = Item::new(css_key(scope, next_ver), "ui_stylesheet")
            .with("version", next_ver as i64)
            .with("source", css)
            .with("active", true)
            .with("created_at", now())
            .with_opt("created_by", created_by);
        let ver = version_from(&item)?;
        self.table.put(item, None).await?;
        Ok(ver)
    }

    async fn active_stylesheet(&self, scope: &str) -> Result<Option<UiVersion>, Error> {
        let existing = self.table.query(&ui_pk(scope), "CSS#").await?;
        for item in existing.into_iter().rev() {
            if item.flag("active")? {
                return version_from(&item).map(Some);
            }
        }
        Ok(None)
    }

    async fn stylesheet_versions(&self, scope: &str) -> Result<Vec<UiVersion>, Error> {
        let existing = self.table.query(&ui_pk(scope), "CSS#").await?;
        let mut versions = existing
            .iter()
            .map(version_from)
            .collect::<Result<Vec<_>, _>>()?;
        versions.sort_by_key(|a| std::cmp::Reverse(a.version));
        Ok(versions)
    }

    async fn activate_stylesheet(&self, scope: &str, version: Option<i32>) -> Result<(), Error> {
        let existing = self.table.query(&ui_pk(scope), "CSS#").await?;
        if let Some(wanted) = version {
            if !existing
                .iter()
                .any(|item| item.opt_int("version").ok().flatten() == Some(wanted as i64))
            {
                return Err(Error::not_found("stylesheet version", wanted.to_string()));
            }
        }
        for item in &existing {
            let ver = item.int("version")? as i32;
            let should_be_active = version == Some(ver);
            if item.flag("active")? != should_be_active {
                let update = Expr::new("SET active = :val").value(":val", should_be_active);
                self.table
                    .update(css_key(scope, ver), update, Some(Expr::exists()))
                    .await?;
            }
        }
        Ok(())
    }

    async fn put_template(
        &self,
        scope: &str,
        page: &str,
        source: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error> {
        let prefix = format!("TPL#{page}#");
        let existing = self.table.query(&ui_pk(scope), &prefix).await?;
        let next_ver = existing
            .iter()
            .filter_map(|item| item.opt_int("version").ok().flatten())
            .max()
            .unwrap_or(0) as i32
            + 1;
        for item in &existing {
            if item.flag("active")? {
                let ver = item.int("version")? as i32;
                let update = Expr::new("SET active = :no").value(":no", false);
                self.table
                    .update(tpl_key(scope, page, ver), update, Some(Expr::exists()))
                    .await?;
            }
        }
        let item = Item::new(tpl_key(scope, page, next_ver), "ui_template")
            .with("page", page)
            .with("version", next_ver as i64)
            .with("source", source)
            .with("active", true)
            .with("created_at", now())
            .with_opt("created_by", created_by);
        let ver = version_from(&item)?;
        self.table.put(item, None).await?;
        Ok(ver)
    }

    async fn active_templates(&self, scope: &str) -> Result<Vec<(String, i32, String)>, Error> {
        let items = self.table.query(&ui_pk(scope), "TPL#").await?;
        let mut active = Vec::new();
        for item in items {
            if item.flag("active")? {
                active.push((
                    item.str("page")?.to_string(),
                    item.int("version")? as i32,
                    item.str("source")?.to_string(),
                ));
            }
        }
        active.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(active)
    }

    async fn template_versions(&self, scope: &str, page: &str) -> Result<Vec<UiVersion>, Error> {
        let prefix = format!("TPL#{page}#");
        let existing = self.table.query(&ui_pk(scope), &prefix).await?;
        let mut versions = existing
            .iter()
            .map(version_from)
            .collect::<Result<Vec<_>, _>>()?;
        versions.sort_by_key(|a| std::cmp::Reverse(a.version));
        Ok(versions)
    }

    async fn activate_template(
        &self,
        scope: &str,
        page: &str,
        version: Option<i32>,
    ) -> Result<(), Error> {
        let prefix = format!("TPL#{page}#");
        let existing = self.table.query(&ui_pk(scope), &prefix).await?;
        if let Some(wanted) = version {
            if !existing
                .iter()
                .any(|item| item.opt_int("version").ok().flatten() == Some(wanted as i64))
            {
                return Err(Error::not_found("template version", wanted.to_string()));
            }
        }
        for item in &existing {
            let ver = item.int("version")? as i32;
            let should_be_active = version == Some(ver);
            if item.flag("active")? != should_be_active {
                let update = Expr::new("SET active = :val").value(":val", should_be_active);
                self.table
                    .update(tpl_key(scope, page, ver), update, Some(Expr::exists()))
                    .await?;
            }
        }
        Ok(())
    }

    async fn customization_fingerprint(&self, scope: &str) -> Result<String, Error> {
        let css = self
            .active_stylesheet(scope)
            .await?
            .map(|v| v.version)
            .unwrap_or(0);
        let templates = self.active_templates(scope).await?;
        let mut parts = vec![format!("css:{css}")];
        for (page, ver, _) in templates {
            parts.push(format!("{page}:{ver}"));
        }
        Ok(parts.join(","))
    }
}
