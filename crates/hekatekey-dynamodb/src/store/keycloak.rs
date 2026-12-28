//! Keycloak realm documents, realm SMTP credentials and user-profile config.
//!
//! Each concern has its own item so replacing one cannot erase another. Realm
//! document mutations use optimistic revisions; SMTP fields and their sealed
//! password always change in the same write.

use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::{RealmDocumentMutator, RealmMailServer};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::signing_key::{sealed_from, with_sealed};
use super::{
    from_json, get_array, in_live_org, live, lost_race, org_key, org_pk, to_json, MAX_RACES,
};
use crate::item::{Item, REVISION};
use crate::key::Key;
use crate::tx::{backoff, Expr, Tx};

store! {
    /// Keycloak-compatible storage.
    DynamoKeycloakStore
}

fn realm_key(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "KC#REALM")
}

fn mail_key(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "KC#MAIL")
}

fn profile_key(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "KC#PROFILE")
}

impl DynamoKeycloakStore {
    pub async fn realm_document(&self, org_id: Uuid) -> Result<Value, Error> {
        let item = in_live_org(&self.table, self.table.get(realm_key(org_id)).await?).await?;
        match item {
            Some(item) => item.json("document"),
            None => Ok(Value::Object(Map::new())),
        }
    }

    pub async fn set_realm_document(&self, org_id: Uuid, document: &Value) -> Result<(), Error> {
        let item = Item::new(realm_key(org_id), "keycloak_realm")
            .with("org_id", org_id)
            .with("document", document);
        let mut tx = Tx::new();
        tx.put(&self.table, item, None);
        tx.check(&self.table, org_key(org_id), Expr::live());
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the organization does not exist"))
    }

    pub async fn update_realm_document(
        &self,
        org_id: Uuid,
        mutate: RealmDocumentMutator<'_>,
    ) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let [org, current] =
                get_array(&self.table, [org_key(org_id), realm_key(org_id)]).await?;
            if live(org)?.is_none() {
                return Err(Error::not_found("Organization", org_id.to_string()));
            }
            let (mut document, revision, unchanged) = match current {
                Some(item) => {
                    let revision = item.revision()?;
                    (
                        item.json("document")?,
                        revision + 1,
                        Expr::at_revision(revision),
                    )
                }
                None => (Value::Object(Map::new()), 1, Expr::absent()),
            };
            mutate(&mut document)?;
            let item = Item::new(realm_key(org_id), "keycloak_realm")
                .with(REVISION, revision)
                .with("org_id", org_id)
                .with("document", &document);
            let mut tx = Tx::new();
            let put = tx.put(&self.table, item, Some(unchanged));
            tx.check(&self.table, org_key(org_id), Expr::live());
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(put) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("the organization does not exist")),
            }
        }
        Err(lost_race("Keycloak realm document"))
    }

    pub async fn realm_mail_server(&self, org_id: Uuid) -> Result<Option<RealmMailServer>, Error> {
        let item = in_live_org(&self.table, self.table.get(mail_key(org_id)).await?).await?;
        let Some(item) = item else { return Ok(None) };
        let password = item
            .opt_str("sealed_kek_id")?
            .map(|_| sealed_from(&item))
            .transpose()?;
        Ok(Some(RealmMailServer {
            fields: from_json(&item, "fields")?,
            password,
        }))
    }

    pub async fn set_realm_mail_server(
        &self,
        org_id: Uuid,
        server: Option<&RealmMailServer>,
    ) -> Result<(), Error> {
        let mut tx = Tx::new();
        match server {
            Some(server) => {
                let item = Item::new(mail_key(org_id), "keycloak_mail_server")
                    .with("org_id", org_id)
                    .with("fields", &to_json(&server.fields)?);
                let item = match &server.password {
                    Some(password) => with_sealed(item, password),
                    None => item,
                };
                tx.put(&self.table, item, None);
            }
            None => {
                tx.delete(&self.table, mail_key(org_id), None);
            }
        }
        tx.check(&self.table, org_key(org_id), Expr::live());
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the organization does not exist"))
    }

    pub async fn user_profile_config(&self, org_id: Uuid) -> Result<Option<Value>, Error> {
        let item = in_live_org(&self.table, self.table.get(profile_key(org_id)).await?).await?;
        item.map(|item| item.json("config")).transpose()
    }

    pub async fn set_user_profile_config(&self, org_id: Uuid, config: &Value) -> Result<(), Error> {
        let item = Item::new(profile_key(org_id), "keycloak_user_profile")
            .with("org_id", org_id)
            .with("config", config);
        let mut tx = Tx::new();
        tx.put(&self.table, item, None);
        tx.check(&self.table, org_key(org_id), Expr::live());
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the organization does not exist"))
    }
}
