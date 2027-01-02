//! Second factors: one document per account, with its [`OtpAccount`] in `otp`
//! and the unused backup codes. It is not the account's own, so no profile
//! query can return a seed.

use std::collections::HashSet;

use async_trait::async_trait;
use bson::{doc, Bson, Document};
use chrono::{DateTime, Utc};
use futures_util::future::try_join;
use hekatekey_core::Error;
use hekatekey_identity::mfa::{
    generate_backup_code_plaintext, hash_backup_code, verify_backup_code_hash, MfaStore,
};
use hekatekey_identity::otp::{
    ImportedOtp, NewOtp, OtpAccount, OtpCheck, OtpDevice, OtpEnrollment,
};
use hekatekey_identity::session::Proof;
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use uuid::Uuid;

use super::org::{end_sign_ins, member_id, no_org, no_user};
use super::session::standing;
use super::{CREDENTIALS, MEMBERSHIPS, MFA, ORGANIZATIONS, SESSION_ACTIVITY, USERS};
use crate::db::{db_error, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::value::{uuid, uuids, Fields, IN};
use futures_util::TryStreamExt;

/// How often to look again after another change was first.
const MAX_RACES: usize = 10;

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

/// When the account's sign-ins in progress were ended last.
async fn since(tx: &mut Tx, user_id: Uuid) -> Result<Option<DateTime<Utc>>, TxError> {
    let user = tx.find(USERS, doc! { "_id": uuid(user_id) }).await?;
    Ok(user
        .map(|user| user.opt_at("sign_ins_since"))
        .transpose()?
        .flatten())
}

fn devices(found: &Document) -> Result<OtpAccount, Error> {
    OtpAccount::from_json(&found.text("otp")?)
}

/// What the account has, as `tx` sees it.
async fn load(tx: &mut Tx, user_id: Uuid) -> Result<Option<OtpAccount>, TxError> {
    let found = tx.find(MFA, doc! { "_id": uuid(user_id) }).await?;
    Ok(found.as_ref().map(devices).transpose()?)
}

/// Write what [`load`] read.
async fn save(tx: &mut Tx, user_id: Uuid, own: &OtpAccount) -> Result<(), TxError> {
    let own = doc! { "$set": { "otp": own.to_json()? } };
    tx.update(MFA, uuid(user_id), own).await?;
    Ok(())
}

/// Put each account's devices in `otp`, where there was one secret a
/// document. An enrollment that waited for its first code starts again.
pub(crate) async fn keep_devices(db: &Db) -> Result<(), Error> {
    let before = doc! { "secret_base32": { "$exists": true } };
    let mut cursor = db
        .collection::<Document>(MFA)
        .find(before)
        .await
        .map_err(db_error)?;
    while let Some(found) = cursor.try_next().await.map_err(db_error)? {
        let own = match found.opt_at("confirmed_at")? {
            Some(at) => {
                let last = found.opt("last_accepted_counter", Bson::as_i64)?;
                let next = last.map_or(0, |last| u64::try_from(last + 1).unwrap_or(0));
                OtpAccount::of_one(&found.text("secret_base32")?, next, at)
            }
            None => OtpAccount::default(),
        };
        let user_id = uuid(found.uuid("_id")?);
        let moved = doc! {
            "$set": { "otp": own.to_json()? },
            "$unset": {
                "secret_base32": "", "confirmed_at": "", "last_accepted_counter": "",
                "sign_ins_since": "",
            },
        };
        // Once: another instance's devices have ids of their own.
        let unmoved = doc! { "_id": user_id, "secret_base32": { "$exists": true } };
        let all = db.collection::<Document>(MFA);
        all.update_one(unmoved, moved).await.map_err(db_error)?;
    }
    Ok(())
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

/// Store the second factors `user_id` had on another server: `devices`, as
/// this one keeps them, and the hashes of backup codes. Returns whether they
/// had none here.
pub(super) async fn insert_imported(
    tx: &mut Tx,
    (org_id, user_id): (Uuid, Uuid),
    devices: &OtpAccount,
    backup_code_hashes: &[String],
) -> Result<bool, TxError> {
    if is_enrolled(tx, user_id).await? {
        return Ok(false);
    }
    let own = doc! {
        "_id": uuid(user_id),
        "org_id": uuid(org_id),
        "otp": devices.to_json()?,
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

    /// The account's devices.
    async fn devices(&self, user_id: Uuid) -> Result<OtpAccount, Error> {
        let found = self.current(user_id).await?;
        found
            .as_ref()
            .map_or_else(|| Ok(OtpAccount::default()), devices)
    }

    /// Change the account's devices and save them if `change` says so, unless
    /// another change was first: then look again.
    async fn change<T>(
        &self,
        user_id: Uuid,
        change: impl Fn(&mut OtpAccount) -> Result<Option<T>, Error> + Send + Sync,
    ) -> Result<Option<T>, Error> {
        for _ in 0..MAX_RACES {
            let Some(found) = self.current(user_id).await? else {
                return Ok(None);
            };
            let mut own = devices(&found)?;
            let Some(done) = change(&mut own)? else {
                return Ok(None);
            };
            let same = doc! { "_id": uuid(user_id), "otp": found.text("otp")? };
            let changed = doc! { "$set": { "otp": own.to_json()? } };
            if self.update(same, changed).await? {
                return Ok(Some(done));
            }
        }
        Err(Error::Conflict(
            "the second factor is being changed by someone else".to_string(),
        ))
    }

    /// Confirm the enrollment that a sign-in began which has not ended since.
    /// `tx` has written to the account.
    async fn confirm(
        &self,
        tx: &mut Tx,
        user_id: Uuid,
        (code, label): (&str, &str),
    ) -> Result<Uuid, TxError> {
        let Some(mut own) = load(tx, user_id).await? else {
            return Err(no_mfa(user_id).into());
        };
        let since = since(tx, user_id).await?;
        let open = |stored: &str| self.seeds.open(user_id, stored);
        let device = own.confirm(code, label, since, Utc::now(), &open)?;
        save(tx, user_id, &own).await?;
        Ok(device)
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
            .await
            .map_err(db_error)?;
        let mut unsealed: Vec<Uuid> = Vec::new();
        while let Some(doc) = cursor.try_next().await.map_err(db_error)? {
            let user_id = doc.uuid("_id")?;
            let seal = |secret: &str| self.seeds.seal(user_id, secret);
            if devices(&doc)?.seal(TotpSeedKeeper::is_sealed, &seal)? {
                unsealed.push(user_id);
            }
        }
        let mut sealed_count = 0_u64;
        for chunk in unsealed.chunks(30) {
            let mut updated = 0_u64;
            transaction!(&self.db, |tx| {
                updated = 0;
                for &user_id in chunk {
                    let Some(mut own) = load(tx, user_id).await? else {
                        continue;
                    };
                    let seal = |secret: &str| self.seeds.seal(user_id, secret);
                    if !own.seal(TotpSeedKeeper::is_sealed, &seal)? {
                        continue;
                    }
                    save(tx, user_id, &own).await?;
                    updated += 1;
                }
                Ok(())
            })?;
            sealed_count += updated;
        }
        Ok(sealed_count)
    }

    #[tracing::instrument(skip(self, new), fields(%org_id, %user_id))]
    async fn enroll_totp(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        new: NewOtp,
    ) -> Result<OtpEnrollment, Error> {
        let enrollment = OtpEnrollment::generate(new.parameters);
        let sealed = self.seeds.seal(user_id, &enrollment.secret_base32)?;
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
            let since = since(tx, user_id).await?;
            let found = load(tx, user_id).await?;
            let there = found.is_some();
            let mut own = found.unwrap_or_default();
            own.enroll(new, sealed.clone(), since, Utc::now())?;
            if there {
                let org = doc! { "$set": { "org_id": uuid(org_id) } };
                tx.update(MFA, uuid(user_id), org).await?;
                return save(tx, user_id, &own).await;
            }
            let own = doc! {
                "_id": uuid(user_id),
                "org_id": uuid(org_id),
                "otp": own.to_json()?,
                "backup_codes": [],
            };
            tx.insert_missing(MFA, own).await
        })?;
        Ok(enrollment)
    }

    #[tracing::instrument(skip_all, fields(%user_id))]
    async fn confirm_totp_enrollment(
        &self,
        user_id: Uuid,
        code: &str,
        label: &str,
    ) -> Result<Uuid, Error> {
        transaction!(&self.db, |tx| {
            // An event that ends sign-ins is before this or after it.
            if !tx.touch(USERS, uuid(user_id)).await? {
                return Err(no_mfa(user_id).into());
            }
            self.confirm(tx, user_id, (code, label)).await
        })
    }

    #[tracing::instrument(skip_all, fields(%org_id, %user_id))]
    async fn confirm_totp_enrollment_with_proof(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        first: (&str, &str),
        proof: Proof,
    ) -> Result<Option<Uuid>, Error> {
        let member = member_id(org_id, user_id);
        transaction!(&self.db, |tx| {
            // Each event that ends the proof writes to one of these, so it is
            // before this or after it.
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await?
                || !tx.touch(USERS, uuid(user_id)).await?
                || !tx.touch(MEMBERSHIPS, member.as_str()).await?
            {
                return Ok(None);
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
                return Ok(None);
            }
            self.confirm(tx, user_id, first).await.map(Some)
        })
    }

    #[tracing::instrument(skip_all, fields(%user_id))]
    async fn verify_totp_code(
        &self,
        user_id: Uuid,
        code: &str,
        check: &OtpCheck,
    ) -> Result<bool, Error> {
        let open = |stored: &str| self.seeds.open(user_id, stored);
        let verified = self.change(user_id, |own| own.verify(code, check, Utc::now(), &open));
        Ok(verified.await?.is_some())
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
        Ok(self.devices(user_id).await?.is_enabled())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn otp_devices(&self, user_id: Uuid) -> Result<Vec<OtpDevice>, Error> {
        Ok(self.devices(user_id).await?.devices())
    }

    #[tracing::instrument(skip_all)]
    async fn with_otp_device(&self, user_ids: &[Uuid]) -> Result<HashSet<Uuid>, Error> {
        let mut with = HashSet::new();
        for chunk in user_ids.chunks(IN) {
            let of = doc! { "_id": { "$in": uuids(chunk.iter().copied()) } };
            let only = doc! { "_id": 1, "otp": 1 };
            for found in self.db.list_projected(MFA, of, only).await? {
                if devices(&found)?.is_enabled() {
                    with.insert(found.uuid("_id")?);
                }
            }
        }
        Ok(with)
    }

    #[tracing::instrument(skip(self), fields(%user_id, %device))]
    async fn remove_otp_device(&self, user_id: Uuid, device: Uuid) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            let Some(mut own) = load(tx, user_id).await? else {
                return Ok(false);
            };
            if !own.remove(device) {
                return Ok(false);
            }
            if own.is_enabled() {
                save(tx, user_id, &own).await?;
            } else {
                tx.delete(MFA, doc! { "_id": uuid(user_id) }).await?;
            }
            end_sign_ins(tx, user_id).await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self, label), fields(%user_id, %device))]
    async fn rename_otp_device(
        &self,
        user_id: Uuid,
        device: Uuid,
        label: &str,
    ) -> Result<bool, Error> {
        let rename = |own: &mut OtpAccount| Ok(own.rename(device, label)?.then_some(()));
        Ok(self.change(user_id, rename).await?.is_some())
    }

    #[tracing::instrument(skip(self), fields(%user_id, %device))]
    async fn move_otp_device(
        &self,
        user_id: Uuid,
        device: Uuid,
        after: Option<Uuid>,
    ) -> Result<bool, Error> {
        let reorder = |own: &mut OtpAccount| Ok(own.reorder(device, after).then_some(()));
        Ok(self.change(user_id, reorder).await?.is_some())
    }

    #[tracing::instrument(skip(self), fields(%user_id, count))]
    async fn generate_backup_codes(&self, user_id: Uuid, count: u8) -> Result<Vec<String>, Error> {
        let inactive = || invalid("backup codes require an authenticator app");
        let asked_for = self.devices(user_id).await?;
        if !asked_for.is_enabled() {
            return Err(inactive());
        }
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
        let replaced = doc! { "$set": { "backup_codes": hashes } };
        transaction!(&self.db, |tx| {
            // Of the devices they were asked for with, not of later ones.
            let current = load(tx, user_id).await?;
            if !current.is_some_and(|current| current.has_all_of(&asked_for)) {
                return Err(inactive().into());
            }
            tx.update(MFA, uuid(user_id), replaced.clone()).await?;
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

    #[tracing::instrument(skip_all, fields(%org_id, %user_id))]
    async fn import_second_factor(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        devices: &[ImportedOtp],
        backup_code_hashes: &[String],
    ) -> Result<bool, Error> {
        if devices.is_empty() && backup_code_hashes.is_empty() {
            return Ok(false);
        }
        let seal = |secret: &str| self.seeds.seal(user_id, secret);
        let own = OtpAccount::of_import(devices, Utc::now(), &seal)?;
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
            insert_imported(tx, (org_id, user_id), &own, backup_code_hashes).await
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
