//! Uniqueness: a value is taken while a document named after it exists. That
//! document is written in the same transaction as its owner.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bson::{doc, Bson, Document};
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::db::Db;
use crate::store::{
    CLIENT_SCOPES, DIRECTORY_USERS, IDENTITY_PROVIDERS, KEYCLOAK_ROLES, OAUTH_CLIENTS,
    ORGANIZATIONS, SAML_IDENTITY_PROVIDERS, SAML_SERVICE_PROVIDERS, SCIM_USERS, SERVICE_ACCOUNTS,
    SETTINGS, USERS,
};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::value::{date, uuid, Fields};
use crate::work::Pending;

pub(crate) const UNIQUE: &str = "unique";

/// Tag stamped on `unique` sentinels newly inserted during a multi-batch
/// `Job::Import` build so interrupted imports can sweep any orphaned claims
/// without scanning unrelated tenants.
pub(crate) const IMPORT_ORG_ID: &str = "import_org_id";

/// How many orphan `unique` sentinels are checked and reaped per transaction.
const SWEEP_BATCH: usize = 30;

/// SHA-256 of `parts`, each preceded by its length, so that no two lists of
/// parts have the same hash.
pub fn hashed(parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    URL_SAFE_NO_PAD.encode(hash.finalize())
}

/// A value that at most one owner may have. `value` is compared as given: the
/// caller normalizes it (lowercases an email, for example).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unique<'a> {
    /// What kind of value, for example `email`.
    pub kind: &'a str,
    /// The value, with its scope first when unique only within one.
    pub value: &'a [&'a str],
}

impl Unique<'_> {
    pub(crate) fn id(&self) -> String {
        format!("{}:{}", self.kind, hashed(self.value))
    }

    /// Take the value for `owner`; the answer is `taken` when it has one.
    pub async fn claim(
        &self,
        tx: &mut Tx,
        owner: &str,
        taken: impl FnOnce() -> Error,
    ) -> Result<(), TxError> {
        let document = doc! { "_id": self.id(), "owner": owner };
        tx.insert_new(UNIQUE, document, taken).await
    }

    /// Take the value for `owner`. Returns `false` when it already has one;
    /// the caller must then abort the transaction without issuing further
    /// operations on it.
    pub(crate) async fn try_claim(&self, tx: &mut Tx, owner: &str) -> Result<bool, TxError> {
        let document = doc! { "_id": self.id(), "owner": owner };
        tx.insert(UNIQUE, document).await
    }

    /// As [`Self::claim`], for an owner that is deleted by its `ttl`: so is the
    /// claim. Nothing releases it before.
    pub(crate) async fn claim_until(
        &self,
        tx: &mut Tx,
        owner: &str,
        ttl: DateTime<Utc>,
        taken: impl FnOnce() -> Error,
    ) -> Result<(), TxError> {
        let document = doc! { "_id": self.id(), "owner": owner, "ttl": date(ttl) };
        tx.insert_new(UNIQUE, document, taken).await
    }

    /// Give up the value that `owner` has.
    pub async fn release(&self, tx: &mut Tx, owner: &str) -> Result<(), TxError> {
        let own = doc! { "_id": self.id(), "owner": owner };
        if tx.delete(UNIQUE, own).await? == 1 {
            Ok(())
        } else {
            Err(TxError::Answer(Error::Internal(format!(
                "releasing a unique {} its owner does not have",
                self.kind
            ))))
        }
    }

    /// Who has the value, as Firestore has it. It may have changed since, so
    /// nothing is allowed on this alone: see [`Self::find`].
    pub async fn owner(&self, db: &Db) -> Result<Option<String>, Error> {
        let found = db.read(UNIQUE, doc! { "_id": self.id() }).await?;
        found.as_ref().map(|value| value.text("owner")).transpose()
    }

    /// Who has the value, inside a transaction.
    pub(crate) async fn owner_in(&self, tx: &mut Tx) -> Result<Option<String>, TxError> {
        let found = tx.find(UNIQUE, doc! { "_id": self.id() }).await?;
        Ok(found
            .as_ref()
            .map(|value| value.text("owner"))
            .transpose()?)
    }

    /// The document in `collection` that has the value, if `has_it` says that
    /// it still does. The only way to find something by a unique value: the
    /// second read, by `_id`, sees every revocation, and the first one can at
    /// worst miss a value.
    pub(crate) async fn find(
        &self,
        db: &Db,
        collection: &str,
        has_it: impl FnOnce(&Document) -> Result<bool, Error>,
    ) -> Result<Option<Document>, Error> {
        let Some(owner) = self.owner(db).await? else {
            return Ok(None);
        };
        let id = Uuid::parse_str(&owner)
            .map_err(|_| Error::Database(format!("the owner of a unique {}", self.kind)))?;
        read_owner(db, collection, uuid(id), has_it).await
    }

    /// As [`Self::find`], when the `_id` of the owner is a string.
    pub(crate) async fn find_named(
        &self,
        db: &Db,
        collection: &str,
        has_it: impl FnOnce(&Document) -> Result<bool, Error>,
    ) -> Result<Option<Document>, Error> {
        match self.owner(db).await? {
            Some(owner) => read_owner(db, collection, owner.into(), has_it).await,
            None => Ok(None),
        }
    }
}

async fn read_owner(
    db: &Db,
    collection: &str,
    id: Bson,
    has_it: impl FnOnce(&Document) -> Result<bool, Error>,
) -> Result<Option<Document>, Error> {
    let found: Option<Document> = db.authorizing_read(collection, id).await?;
    match found {
        Some(document) if has_it(&document)? => Ok(Some(document)),
        _ => Ok(None),
    }
}

/// Extract the `Unique::kind` prefix from a `unique` sentinel `_id` (`"<kind>:<hash>"`).
pub(crate) fn unique_kind(id: &str) -> &str {
    id.split_once(':').map_or(id, |(kind, _)| kind)
}

/// Whether `unique` sentinel `id` is eligible for orphan sweeping during
/// `Job::Import` cleanup (`org_slug` is always released last by `org::release_slug`).
pub(crate) fn is_sweepable_import_kind(id: &str) -> bool {
    unique_kind(id) != "org_slug"
}

async fn sentinel_owner_exists(
    tx: &mut Tx,
    org_id: Uuid,
    kind: &str,
    owner: &str,
) -> Result<bool, TxError> {
    let owner_uuid = Uuid::parse_str(owner).ok();
    let found = match kind {
        "email" | "verified_phone" => match owner_uuid {
            Some(id) => tx.find(USERS, doc! { "_id": uuid(id) }).await?.is_some(),
            None => false,
        },
        "user_name" => {
            let member_id = format!("{org_id}:{owner}");
            tx.find(SCIM_USERS, doc! { "_id": member_id })
                .await?
                .is_some()
        }
        "client_name" | "registration_token" => {
            let oauth = tx
                .find(OAUTH_CLIENTS, doc! { "_id": owner })
                .await?
                .is_some();
            if oauth {
                true
            } else if let Some(id) = owner_uuid {
                tx.find(SAML_SERVICE_PROVIDERS, doc! { "_id": uuid(id) })
                    .await?
                    .is_some()
            } else {
                false
            }
        }
        "saml_url_name" => match owner_uuid {
            Some(id) => tx
                .find(SAML_SERVICE_PROVIDERS, doc! { "_id": uuid(id) })
                .await?
                .is_some(),
            None => false,
        },
        "provider_alias" | "default_provider" => match owner_uuid {
            Some(id) => {
                tx.find(IDENTITY_PROVIDERS, doc! { "_id": uuid(id) })
                    .await?
                    .is_some()
                    || tx
                        .find(SAML_IDENTITY_PROVIDERS, doc! { "_id": uuid(id) })
                        .await?
                        .is_some()
            }
            None => false,
        },
        "client_scope" => match owner_uuid {
            Some(id) => tx
                .find(CLIENT_SCOPES, doc! { "_id": uuid(id) })
                .await?
                .is_some(),
            None => false,
        },
        "keycloak_role" => match owner_uuid {
            Some(id) => tx
                .find(KEYCLOAK_ROLES, doc! { "_id": uuid(id) })
                .await?
                .is_some(),
            None => false,
        },
        "service_account_client" | "service_account_username" => match owner_uuid {
            Some(id) => tx
                .find(SERVICE_ACCOUNTS, doc! { "_id": uuid(id) })
                .await?
                .is_some(),
            None => false,
        },
        "directory_entry" => tx
            .find(DIRECTORY_USERS, doc! { "_id": owner })
            .await?
            .is_some(),
        "custom_domain" => tx.find(SETTINGS, doc! { "_id": owner }).await?.is_some(),
        _ => tx
            .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
            .await?
            .is_some(),
    };
    Ok(found)
}

/// Sweep any orphaned `unique` sentinels tagged with `import_org_id == org_id`
/// whose owner document does not exist after an interrupted `Job::Import`.
pub(crate) async fn sweep_import_orphans(
    db: &Db,
    org_id: Uuid,
    work: &Pending,
) -> Result<u64, Error> {
    let candidates = db
        .list(UNIQUE, doc! { IMPORT_ORG_ID: uuid(org_id) })
        .await?;
    let ids: Vec<String> = candidates
        .into_iter()
        .filter_map(|doc| doc.get_str("_id").ok().map(str::to_string))
        .filter(|id| is_sweepable_import_kind(id))
        .collect();
    let mut swept = 0_u64;
    for chunk in ids.chunks(SWEEP_BATCH) {
        let deleted: u64 = transaction!(db, |tx| {
            work.require(tx).await?;
            let mut count = 0_u64;
            for sentinel_id in chunk {
                let Some(doc) = tx.find(UNIQUE, doc! { "_id": sentinel_id }).await? else {
                    continue;
                };
                if doc.opt_uuid(IMPORT_ORG_ID)? != Some(org_id) {
                    continue;
                }
                let kind = unique_kind(sentinel_id);
                let owner = doc.text("owner")?;
                if !sentinel_owner_exists(tx, org_id, kind, &owner).await? {
                    count += tx.delete(UNIQUE, doc! { "_id": sentinel_id }).await?;
                }
            }
            Ok(count)
        })?;
        swept += deleted;
    }
    Ok(swept)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_do_not_run_into_each_other() {
        assert_ne!(hashed(&["ab", "c"]), hashed(&["a", "bc"]));
        assert_ne!(hashed(&["ab"]), hashed(&["ab", ""]));
        assert_eq!(hashed(&["ab", "c"]), hashed(&["ab", "c"]));
    }

    #[test]
    fn import_orphan_sweep_identifies_kinds_and_preserves_org_slug() {
        assert_eq!(unique_kind("email:abc123"), "email");
        assert_eq!(unique_kind("user_name:xyz"), "user_name");
        assert_eq!(unique_kind("org_slug:acme"), "org_slug");

        assert!(is_sweepable_import_kind("email:abc123"));
        assert!(is_sweepable_import_kind("user_name:xyz"));
        assert!(is_sweepable_import_kind("client_name:app"));
        assert!(is_sweepable_import_kind("keycloak_role:admin"));
        assert!(is_sweepable_import_kind("client_scope:openid"));
        assert!(is_sweepable_import_kind("provider_alias:google"));
        assert!(is_sweepable_import_kind("service_account_client:sa"));
        assert!(!is_sweepable_import_kind("org_slug:acme"));
    }
}
