//! Second factors: one document per account, with the unused backup codes. It
//! is not the account's own, so no profile query can return a seed.

use async_trait::async_trait;
use bson::{doc, Bson, Document};
use chrono::Utc;
use futures_util::future::try_join;
use hekatekey_core::Error;
use hekatekey_identity::keycloak_second_factors::mfa_to_store;
use hekatekey_identity::mfa::{
    check_totp_code, generate_backup_code_plaintext, generate_totp_enrollment, hash_backup_code,
    verify_backup_code_hash, MfaStore, TotpEnrollment,
};
use hekatekey_identity::session::Proof;
use hekatekey_identity::totp_seed::{TotpSeedKeeper, SEALED_PREFIX};
use uuid::Uuid;

use super::org::{end_sign_ins, member_id, no_org, no_user};
use super::session::standing;
use super::{CREDENTIALS, MEMBERSHIPS, MFA, ORGANIZATIONS, SESSION_ACTIVITY, USERS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::value::{now, uuid, Fields};
use futures_util::TryStreamExt;

#[derive(Debug)]
pub struct FirestoreMfaStore {
    db: Db,
    seeds: TotpSeedKeeper,
}

fn no_mfa(user_id: Uuid) -> Error {
    Error::not_found("Mfa", user_id.to_string())
}

fn invalid(message: &str) -> Error {
    Error::Validation {
        field: "mfa".to_string(),
        message: message.to_string(),
    }
}

/// When the account's sign-ins in progress were ended last, as it is stored.
async fn since(tx: &mut Tx, user_id: Uuid) -> Result<Bson, TxError> {
    let user = tx.find(USERS, doc! { "_id": uuid(user_id) }).await?;
    let since = user.and_then(|user| user.get("sign_ins_since").cloned());
    Ok(since.unwrap_or(Bson::Null))
}

fn is_confirmed(enrollment: &Document) -> Result<bool, Error> {
    Ok(enrollment.opt_at("confirmed_at")?.is_some())
}

fn counter(counter: u64) -> Result<i64, Error> {
    i64::try_from(counter).map_err(|_| Error::Internal("a TOTP counter out of range".into()))
}

/// The hashes of the unused backup codes. At most 255.
fn codes(enrollment: &Document) -> Result<Vec<String>, Error> {
    let codes = enrollment.opt("backup_codes", |codes| {
        let codes = codes.as_array()?.iter();
        codes
            .map(|code| code.as_str().map(str::to_string))
            .collect()
    })?;
    Ok(codes.unwrap_or_default())
}

/// Whether `user_id` has an enrollment, confirmed or not.
pub(super) async fn is_enrolled(tx: &mut Tx, user_id: Uuid) -> Result<bool, TxError> {
    Ok(tx.find(MFA, doc! { "_id": uuid(user_id) }).await?.is_some())
}

/// Store the second factor `user_id` had on another server, whose secret is
/// `stored` as this one keeps it. Returns whether they had none here.
pub(super) async fn insert_imported(
    tx: &mut Tx,
    (org_id, user_id): (Uuid, Uuid),
    (stored, confirmed): (&str, bool),
    backup_code_hashes: &[String],
) -> Result<bool, TxError> {
    if is_enrolled(tx, user_id).await? {
        return Ok(false);
    }
    let own = doc! {
        "_id": uuid(user_id),
        "org_id": uuid(org_id),
        "secret_base32": stored,
        "confirmed_at": confirmed.then(|| micros(now())),
        "last_accepted_counter": confirmed.then_some(-1_i64),
        "backup_codes": backup_code_hashes,
    };
    tx.insert_missing(MFA, own).await?;
    Ok(true)
}

/// Run `work`, which hashes with Argon2id and is slow on purpose, off the async
/// threads.
async fn slow<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, Error> {
    let done = tokio::task::spawn_blocking(work).await;
    done.map_err(|e| Error::Internal(e.to_string()))
}

impl FirestoreMfaStore {
    pub fn new(db: Db) -> Self {
        Self {
            db,
            seeds: TotpSeedKeeper::default(),
        }
    }

    /// The account's enrollment. It belongs to the account and survives
    /// deletion of the organization it was enrolled in.
    async fn current(&self, user_id: Uuid) -> Result<Option<Document>, Error> {
        let (found, user) = try_join(
            self.db.authorizing_read(MFA, uuid(user_id)),
            self.db.authorizing_read::<Document>(USERS, uuid(user_id)),
        )
        .await?;
        Ok(found.filter(|_| user.is_some()))
    }

    /// The enrollment, if there is one and it is `confirmed` (or not).
    async fn enrollment(&self, user_id: Uuid, confirmed: bool) -> Result<Option<Document>, Error> {
        match self.current(user_id).await? {
            Some(found) if is_confirmed(&found)? == confirmed => Ok(Some(found)),
            _ => Ok(None),
        }
    }

    /// Confirm the enrollment that a sign-in began which has not ended since.
    /// `tx` has written to the account.
    async fn confirm(&self, tx: &mut Tx, user_id: Uuid, code: &str) -> Result<(), TxError> {
        let pending = tx.find(MFA, doc! { "_id": uuid(user_id) }).await?;
        let Some(pending) = pending else {
            return Err(no_mfa(user_id).into());
        };
        let begun_since = pending.get("sign_ins_since").cloned();
        if is_confirmed(&pending)?
            || begun_since.unwrap_or(Bson::Null) != since(tx, user_id).await?
        {
            return Err(no_mfa(user_id).into());
        }
        let seed = self.seeds.open(user_id, &pending.text("secret_base32")?)?;
        let accepted = check_totp_code(&seed, code, Utc::now())?
            .ok_or_else(|| Error::Forbidden("invalid TOTP code".to_string()))?;
        let confirmed = doc! {
            "$set": {
                "confirmed_at": micros(now()),
                "last_accepted_counter": counter(accepted)?,
            },
        };
        tx.update(MFA, uuid(user_id), confirmed).await?;
        Ok(())
    }

    /// Returns whether there was an enrollment with `filter`.
    async fn update(&self, filter: Document, update: Document) -> Result<bool, Error> {
        let updated = self
            .db
            .collection::<Document>(MFA)
            .update_one(filter, update)
            .await;
        Ok(updated.map_err(db_error)?.matched_count == 1)
    }
}

#[async_trait]
impl MfaStore for FirestoreMfaStore {
    fn install_seed_key(&self, key: &[u8; 32]) {
        self.seeds.install_key(key);
    }

    /// Seal any unsealed TOTP seeds left by an offline Keycloak import.
    async fn seal_stored_seeds(&self) -> Result<u64, Error> {
        let mut cursor = self
            .db
            .collection::<Document>(MFA)
            .find(doc! {})
            .projection(doc! { "_id": 1, "secret_base32": 1 })
            .await
            .map_err(db_error)?;
        let mut unsealed: Vec<Uuid> = Vec::new();
        while let Some(doc) = cursor.try_next().await.map_err(db_error)? {
            let secret = doc.text("secret_base32")?;
            if !secret.starts_with(SEALED_PREFIX) {
                unsealed.push(doc.uuid("_id")?);
            }
        }
        let mut sealed_count = 0_u64;
        for chunk in unsealed.chunks(30) {
            let mut updated = 0_u64;
            transaction!(&self.db, |tx| {
                updated = 0;
                for &user_id in chunk {
                    let Some(doc) = tx.find(MFA, doc! { "_id": uuid(user_id) }).await? else {
                        continue;
                    };
                    let secret = doc.text("secret_base32")?;
                    if secret.starts_with(SEALED_PREFIX) {
                        continue;
                    }
                    let sealed = self.seeds.seal(user_id, &secret)?;
                    tx.update(
                        MFA,
                        uuid(user_id),
                        doc! { "$set": { "secret_base32": sealed } },
                    )
                    .await?;
                    updated += 1;
                }
                Ok(())
            })?;
            sealed_count += updated;
        }
        Ok(sealed_count)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn enroll_totp(&self, org_id: Uuid, user_id: Uuid) -> Result<TotpEnrollment, Error> {
        let enrollment = generate_totp_enrollment(&user_id.to_string())?;
        let mut pending = doc! {
            "_id": uuid(user_id),
            "org_id": uuid(org_id),
            "secret_base32": self.seeds.seal(user_id, &enrollment.secret_base32)?,
            "confirmed_at": null,
            "last_accepted_counter": null,
            "backup_codes": [],
        };
        transaction!(&self.db, |tx| {
            // One made while either is being deleted goes with the second pass
            // of that deletion.
            let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) });
            if org.await?.is_none() {
                return Err(no_org(org_id).into());
            }
            if !tx.touch(USERS, uuid(user_id)).await? {
                return Err(no_user(user_id).into());
            }
            pending.insert("sign_ins_since", since(tx, user_id).await?);
            if let Some(found) = tx.find(MFA, doc! { "_id": uuid(user_id) }).await? {
                if is_confirmed(&found)? {
                    return Err(invalid(
                        "TOTP is already enabled for this user — disable it before re-enrolling",
                    )
                    .into());
                }
                // Those of a passkey, from an import: they stay.
                pending.insert("backup_codes", codes(&found)?);
                tx.delete(MFA, doc! { "_id": uuid(user_id) }).await?;
            }
            tx.insert_missing(MFA, pending.clone()).await
        })?;
        Ok(enrollment)
    }

    #[tracing::instrument(skip(self, code), fields(%user_id))]
    async fn confirm_totp_enrollment(&self, user_id: Uuid, code: &str) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            // An event that ends sign-ins is before this or after it.
            if !tx.touch(USERS, uuid(user_id)).await? {
                return Err(no_mfa(user_id).into());
            }
            self.confirm(tx, user_id, code).await
        })
    }

    #[tracing::instrument(skip(self, code, proof), fields(%org_id, %user_id))]
    async fn confirm_totp_enrollment_with_proof(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        code: &str,
        proof: Proof,
    ) -> Result<bool, Error> {
        let member = member_id(org_id, user_id);
        transaction!(&self.db, |tx| {
            // Each event that ends the proof writes to one of these, so it is
            // before this or after it.
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await?
                || !tx.touch(USERS, uuid(user_id)).await?
                || !tx.touch(MEMBERSHIPS, member.as_str()).await?
            {
                return Ok(false);
            }
            let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
            let user = tx.find(USERS, doc! { "_id": uuid(user_id) }).await?;
            let membership = tx.find(MEMBERSHIPS, doc! { "_id": &member }).await?;
            let activity = tx.find(SESSION_ACTIVITY, doc! { "_id": &member }).await?;
            let password = tx.find(CREDENTIALS, doc! { "_id": uuid(user_id) }).await?;
            let (_, access) = standing(
                membership.as_ref(),
                user.as_ref(),
                org.as_ref(),
                activity.as_ref(),
            )?;
            let set_at = password.map(|found| found.opt_at("set_at")).transpose()?;
            if access.is_blocked() || !proof.holds(&access, set_at.flatten()) {
                return Ok(false);
            }
            self.confirm(tx, user_id, code).await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self, code), fields(%user_id))]
    async fn verify_totp_code(&self, user_id: Uuid, code: &str) -> Result<bool, Error> {
        let Some(active) = self.enrollment(user_id, true).await? else {
            return Ok(false);
        };
        let secret = active.text("secret_base32")?;
        let seed = self.seeds.open(user_id, &secret)?;
        let Some(accepted) = check_totp_code(&seed, code, Utc::now())? else {
            return Ok(false);
        };
        let accepted = counter(accepted)?;
        // `$lt` never matches a null, which an enrollment nothing was yet
        // verified with may have.
        let last = match active.opt("last_accepted_counter", Bson::as_i64)? {
            Some(_) => doc! { "$lt": accepted }.into(),
            None => Bson::Null,
        };
        let newer = doc! {
            "_id": uuid(user_id),
            "confirmed_at": { "$ne": null },
            "secret_base32": secret,
            "last_accepted_counter": last,
        };
        let accept = doc! { "$set": { "last_accepted_counter": accepted } };
        self.update(newer, accept).await
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn disable_totp(&self, user_id: Uuid) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            tx.delete(MFA, doc! { "_id": uuid(user_id) }).await?;
            end_sign_ins(tx, user_id).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn is_totp_enabled(&self, user_id: Uuid) -> Result<bool, Error> {
        Ok(self.enrollment(user_id, true).await?.is_some())
    }

    #[tracing::instrument(skip(self), fields(%user_id, count))]
    async fn generate_backup_codes(&self, user_id: Uuid, count: u8) -> Result<Vec<String>, Error> {
        let inactive = || invalid("backup codes require an active TOTP enrollment");
        let active = self.enrollment(user_id, true).await?;
        let secret = active.ok_or_else(inactive)?.text("secret_base32")?;
        let codes: Vec<String> = (0..count)
            .map(|_| generate_backup_code_plaintext())
            .collect();
        let plain = codes.clone();
        let hashed = move || {
            let hashes = plain.iter().map(|code| hash_backup_code(code));
            hashes.map(|hash| hash.map(Bson::from)).collect()
        };
        let hashes: Result<Vec<_>, Error> = slow(hashed).await?;
        let hashes = hashes?;
        // The enrollment they were asked for, not a later one.
        let same = doc! {
            "_id": uuid(user_id), "confirmed_at": { "$ne": null }, "secret_base32": secret,
        };
        let replaced = doc! { "$set": { "backup_codes": hashes } };
        transaction!(&self.db, |tx| {
            let replaced = tx.update_all(MFA, same.clone(), replaced.clone());
            if replaced.await? == 0 {
                return Err(inactive().into());
            }
            end_sign_ins(tx, user_id).await?;
            Ok(())
        })?;
        Ok(codes)
    }

    #[tracing::instrument(skip(self, code), fields(%user_id))]
    async fn consume_backup_code(&self, user_id: Uuid, code: &str) -> Result<bool, Error> {
        let Some(found) = self.current(user_id).await? else {
            return Ok(false);
        };
        let (hashes, code) = (codes(&found)?, code.to_string());
        let matching = move || {
            let mut hashes = hashes.into_iter();
            hashes.find(|hash| verify_backup_code_hash(&code, hash))
        };
        let Some(hash) = slow(matching).await? else {
            return Ok(false);
        };
        // Each hash has its own salt: only one use of this code finds it.
        let unused = doc! { "_id": uuid(user_id), "backup_codes": &hash };
        self.update(unused, doc! { "$pull": { "backup_codes": &hash } })
            .await
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn count_unused_backup_codes(&self, user_id: Uuid) -> Result<u32, Error> {
        let unused = self.current(user_id).await?;
        let unused = unused.as_ref().map(codes).transpose()?.unwrap_or_default();
        Ok(u32::try_from(unused.len()).unwrap_or(u32::MAX))
    }

    #[tracing::instrument(skip(self, totp_secret_base32, backup_code_hashes), fields(%org_id, %user_id))]
    async fn import_second_factor(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        totp_secret_base32: Option<&str>,
        backup_code_hashes: &[String],
    ) -> Result<bool, Error> {
        let own = mfa_to_store(totp_secret_base32, !backup_code_hashes.is_empty())?;
        let Some(own) = own else {
            return Ok(false);
        };
        let sealed = self.seeds.seal(user_id, &own.secret_base32)?;
        let secret = (sealed.as_str(), own.confirmed);
        transaction!(&self.db, |tx| {
            // One made while either is being deleted goes with the second pass
            // of that deletion.
            let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) });
            if org.await?.is_none() {
                return Err(no_org(org_id).into());
            }
            if !tx.touch(USERS, uuid(user_id)).await? {
                return Err(no_user(user_id).into());
            }
            insert_imported(tx, (org_id, user_id), secret, backup_code_hashes).await
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn delete_backup_codes(&self, user_id: Uuid) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            let found = tx.find(MFA, doc! { "_id": uuid(user_id) }).await?;
            let unused = found.as_ref().map(codes).transpose()?.unwrap_or_default();
            if unused.is_empty() {
                return Ok(false);
            }
            let none = doc! { "$set": { "backup_codes": [] } };
            tx.update(MFA, uuid(user_id), none).await?;
            end_sign_ins(tx, user_id).await?;
            Ok(true)
        })
    }
}
