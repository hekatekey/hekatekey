//! Password resets. The hash of the token, which never changes, is the `_id`.

use async_trait::async_trait;
use bson::{doc, Document};
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::first_after;
use hekatekey_identity::password_reset::{PasswordReset, PasswordResetStore};
use uuid::Uuid;

use super::org::{no_user, normalized};
use super::{CREDENTIALS, PASSWORD_RESETS, USERS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::value::{date, now, uuid, Fields};

/// How long an expired reset still counts against the limit of requests.
const COUNTED: Duration = Duration::days(1);

#[derive(Clone, Debug)]
pub struct FirestorePasswordResetStore {
    db: Db,
}

fn reset_from(document: &Document) -> Result<PasswordReset, Error> {
    Ok(PasswordReset {
        reset_id: document.uuid("reset_id")?,
        user_id: document.uuid("user_id")?,
        email: document.text("email")?,
        token_hash: document.text("_id")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
        used_at: document.opt_at("used_at")?,
        superseded_at: document.opt_at("superseded_at")?,
        password_set_at: document.opt_at("password_set_at")?,
        first_password_of: document.opt_uuid("first_password_of")?,
    })
}

/// End the newest reset of an account whose email changes, in the transaction
/// that changes it. A used one too: it may be given back.
pub(crate) async fn end_newest(tx: &mut Tx, user_id: Uuid) -> Result<(), TxError> {
    let newest = doc! { "user_id": uuid(user_id), "newest": true, "superseded_at": null };
    let superseded = doc! { "$set": { "superseded_at": micros(now()) } };
    tx.update_all(PASSWORD_RESETS, newest, superseded).await?;
    Ok(())
}

/// End every open password reset of `user_id` sent to an address other than
/// their current account email (or `stated` when the account has no email).
/// A used one too: it may be given back.
pub(crate) async fn end_links_to_other_addresses(
    tx: &mut Tx,
    user_id: Uuid,
    stated: Option<&str>,
) -> Result<(), TxError> {
    let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
        return Ok(());
    };
    let effective = user
        .opt_text("email")?
        .or_else(|| stated.map(str::to_string))
        .map(|email| normalized(&email));
    let open = tx
        .list(
            PASSWORD_RESETS,
            doc! { "user_id": uuid(user_id), "superseded_at": null },
        )
        .await?;
    let superseded = doc! { "$set": { "superseded_at": micros(now()) } };
    for reset in open {
        let sent_to = normalized(&reset.text("email")?);
        if effective.as_deref() != Some(sent_to.as_str()) {
            let id = reset.text("_id")?;
            tx.update(PASSWORD_RESETS, id, superseded.clone()).await?;
        }
    }
    Ok(())
}

impl FirestorePasswordResetStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl PasswordResetStore for FirestorePasswordResetStore {
    #[tracing::instrument(skip(self, email, token_hash, ttl), fields(%user_id))]
    async fn create_password_reset(
        &self,
        user_id: Uuid,
        email: &str,
        token_hash: &str,
        ttl: Duration,
        first_password_of: Option<Uuid>,
    ) -> Result<PasswordReset, Error> {
        let reset_id = Uuid::now_v7();
        let older = doc! { "user_id": uuid(user_id), "newest": true };
        let pending = doc! {
            "user_id": uuid(user_id),
            "newest": true,
            "used_at": null,
            "superseded_at": null,
        };
        transaction!(&self.db, |tx| {
            // One at a time for each account, so only one is the newest.
            if !tx.touch(USERS, uuid(user_id)).await? {
                return Err(no_user(user_id).into());
            }
            let user = tx.find(USERS, doc! { "_id": uuid(user_id) }).await?;
            let user = user.ok_or_else(|| no_user(user_id))?;
            let theirs = user.opt_text("email")?;
            if theirs.is_some_and(|theirs| normalized(&theirs) != normalized(email)) {
                return Err(no_user(user_id).into());
            }
            let password = tx.find(CREDENTIALS, doc! { "_id": uuid(user_id) }).await?;
            let set_at = password.map(|password| password.opt_at("set_at"));
            let set_at = set_at.transpose()?.flatten();
            let created_at = first_after(now(), user.opt_at("sign_ins_since")?.max(set_at));
            let expires_at = created_at + ttl;
            let deleted_at = expires_at.max(created_at) + COUNTED;
            let document = doc! {
                "_id": token_hash,
                "reset_id": uuid(reset_id),
                "user_id": uuid(user_id),
                "email": email,
                "created_at": micros(created_at),
                "expires_at": micros(expires_at),
                "used_at": null,
                "superseded_at": null,
                "password_set_at": set_at.map(micros),
                "first_password_of": first_password_of.map(uuid),
                "newest": true,
                "ttl": date(deleted_at),
            };
            let reset = reset_from(&document)?;
            let superseded = doc! { "$set": { "superseded_at": micros(created_at) } };
            tx.update_all(PASSWORD_RESETS, pending.clone(), superseded)
                .await?;
            let replaced = doc! { "$set": { "newest": false } };
            tx.update_all(PASSWORD_RESETS, older.clone(), replaced)
                .await?;
            let taken = || Error::Database("the reset token is taken".into());
            tx.insert_new(PASSWORD_RESETS, document, taken).await?;
            Ok(reset)
        })
    }

    #[tracing::instrument(skip_all)]
    async fn get_password_reset_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<PasswordReset, Error> {
        let found: Option<Document> = self
            .db
            .authorizing_read(PASSWORD_RESETS, token_hash)
            .await?;
        let none = || Error::not_found("PasswordReset", "token".to_string());
        let reset = reset_from(&found.ok_or_else(none)?)?;
        // Resets go after their account, so both have to be there.
        let user: Option<Document> = self.db.authorizing_read(USERS, uuid(reset.user_id)).await?;
        user.map(|_| reset).ok_or_else(none)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn count_password_resets_since(
        &self,
        user_id: Uuid,
        since: DateTime<Utc>,
    ) -> Result<u32, Error> {
        let recent = doc! { "user_id": uuid(user_id), "created_at": { "$gte": micros(since) } };
        let resets = self.db.collection::<Document>(PASSWORD_RESETS);
        let counted = resets.count_documents(recent).await.map_err(db_error)?;
        Ok(u32::try_from(counted).unwrap_or(u32::MAX))
    }

    #[tracing::instrument(skip(self), fields(%reset_id))]
    async fn mark_password_reset_used(&self, reset_id: Uuid) -> Result<bool, Error> {
        let at = micros(now());
        let pending = doc! {
            "reset_id": uuid(reset_id),
            "used_at": null,
            "superseded_at": null,
            "expires_at": { "$gt": at },
        };
        transaction!(&self.db, |tx| {
            let Some(found) = tx.find(PASSWORD_RESETS, pending.clone()).await? else {
                return Ok(false);
            };
            if tx
                .find(USERS, doc! { "_id": uuid(found.uuid("user_id")?) })
                .await?
                .is_none()
            {
                return Ok(false);
            }
            tx.update(
                PASSWORD_RESETS,
                found.text("_id")?,
                doc! { "$set": { "used_at": at } },
            )
            .await
        })
    }

    #[tracing::instrument(skip(self), fields(%reset_id))]
    async fn unmark_password_reset_used(&self, reset_id: Uuid) -> Result<bool, Error> {
        let used = doc! {
            "reset_id": uuid(reset_id),
            "used_at": { "$ne": null },
            "superseded_at": null,
            "newest": true,
        };
        transaction!(&self.db, |tx| {
            let Some(found) = tx.find(PASSWORD_RESETS, used.clone()).await? else {
                return Ok(false);
            };
            // Conflicts with creating a newer reset and with account deletion.
            if !tx.touch(USERS, uuid(found.uuid("user_id")?)).await? {
                return Ok(false);
            }
            tx.update(
                PASSWORD_RESETS,
                found.text("_id")?,
                doc! { "$set": { "used_at": null } },
            )
            .await
        })
    }
}
