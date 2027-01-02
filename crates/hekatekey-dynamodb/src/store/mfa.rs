use std::collections::HashSet;

use async_trait::async_trait;
use chrono::Utc;
use futures_util::future::try_join_all;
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

use super::admin::standing;
use super::credential::{credential_key, set_at};
use super::session::{end_sign_ins, same_mark};
use super::{
    activity_key, get_array, lost_race, member_key, org_key, user_key, user_pk, MAX_RACES,
};
use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx, TxError};

/// How many accounts are read at once.
const READS: usize = 10;

/// Authenticator apps, each account's in the `otp` of one item ([`OtpAccount`]),
/// and backup codes.
#[derive(Debug)]
pub struct DynamoMfaStore {
    table: Table,
    seeds: TotpSeedKeeper,
}

pub(super) fn mfa_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "MFA")
}
/// The unused backup codes, in one item apart from the secret: removing
/// the last device deletes both in one transaction. At most 255 hashes of about 100
/// bytes.
pub(super) fn codes_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "MFACODES")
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

fn devices(item: &Item) -> Result<OtpAccount, Error> {
    OtpAccount::from_json(item.str("otp")?)
}

/// While the devices are those `item` has: whoever changed them meanwhile was
/// first.
fn unchanged(item: &Item) -> Result<Expr, Error> {
    Ok(Expr::new("otp = :same").value(":same", item.str("otp")?))
}

fn set(own: &OtpAccount) -> Result<Expr, Error> {
    Ok(Expr::new("SET otp = :otp").value(":otp", own.to_json()?.as_str()))
}

/// Store the second factors `user_id` had on another server: `devices`, as
/// this one keeps them, and the hashes of backup codes. Returns whether they
/// had none here.
pub(super) async fn insert_imported(
    table: &Table,
    (org_id, user_id): (Uuid, Uuid),
    devices: &OtpAccount,
    backup_code_hashes: &[String],
) -> Result<bool, Error> {
    let own = Item::new(mfa_key(user_id), "mfa")
        .with("org_id", org_id)
        .with("otp", devices.to_json()?.as_str());
    let mut tx = Tx::new();
    tx.check(table, user_key(user_id), Expr::exists());
    tx.check(table, org_key(org_id), Expr::live());
    let put = tx.put(table, own, Some(Expr::absent()));
    if !backup_code_hashes.is_empty() {
        let codes = Item::new(codes_key(user_id), "mfa_codes");
        tx.put(table, codes.with("code_hashes", backup_code_hashes), None);
    }
    match table.commit(tx).await {
        Ok(()) => Ok(true),
        Err(e) if e.failed_at(put) => Ok(false),
        Err(e) => Err(e.unexpected("the user or organization does not exist")),
    }
}

impl DynamoMfaStore {
    pub fn new(table: Table) -> Self {
        Self {
            table,
            seeds: TotpSeedKeeper::default(),
        }
    }

    /// The user's devices, while the account exists.
    async fn current(&self, user_id: Uuid) -> Result<Option<Item>, Error> {
        let Some(item) = self.item(user_id).await? else {
            return Ok(None);
        };
        let user = self.table.get(user_key(user_id)).await?;
        Ok(user.map(|_| item))
    }

    /// The item with the user's devices. One from before there were several
    /// has one secret: it is moved the first time it is read, since no index
    /// lists them. An enrollment that waited for its first code starts again.
    async fn item(&self, user_id: Uuid) -> Result<Option<Item>, Error> {
        let Some(item) = self.table.get(mfa_key(user_id)).await? else {
            return Ok(None);
        };
        let Some(secret) = item.opt_str("secret_base32")? else {
            return Ok(Some(item));
        };
        let own = match item.opt_time("confirmed_at")? {
            Some(at) => {
                let last = item.opt_int("last_accepted_counter")?;
                let next = last.map_or(0, |last| u64::try_from(last + 1).unwrap_or(0));
                OtpAccount::of_one(secret, next, at)
            }
            None => OtpAccount::default(),
        };
        let moved = Expr::new(
            "SET otp = :otp REMOVE secret_base32, confirmed_at, last_accepted_counter, \
             sign_ins_since",
        )
        .value(":otp", own.to_json()?.as_str());
        let unmoved = Expr::new("secret_base32 = :secret").value(":secret", secret);
        let moved = self.table.update(mfa_key(user_id), moved, Some(unmoved));
        match moved.await? {
            Some(item) => Ok(Some(item)),
            // Another request moved it.
            None => self.table.get(mfa_key(user_id)).await,
        }
    }

    async fn devices(&self, user_id: Uuid) -> Result<OtpAccount, Error> {
        let item = self.current(user_id).await?;
        item.as_ref()
            .map_or_else(|| Ok(OtpAccount::default()), devices)
    }

    /// Change the user's devices and save them if `change` says so, unless
    /// another change was first: then look again.
    async fn change<T>(
        &self,
        user_id: Uuid,
        change: impl Fn(&mut OtpAccount) -> Result<Option<T>, Error> + Send + Sync,
    ) -> Result<Option<T>, Error> {
        for attempt in 0..MAX_RACES {
            let Some(item) = self.current(user_id).await? else {
                return Ok(None);
            };
            let mut own = devices(&item)?;
            let Some(done) = change(&mut own)? else {
                return Ok(None);
            };
            let same = Some(unchanged(&item)?);
            if self
                .table
                .update(mfa_key(user_id), set(&own)?, same)
                .await?
                .is_some()
            {
                return Ok(Some(done));
            }
            backoff(attempt).await;
        }
        Err(lost_race("second factor"))
    }

    /// The enrollment `item` confirmed by its first code, for the sign-ins of
    /// `user` that have not ended since it began.
    fn confirmed(
        &self,
        user_id: Uuid,
        user: &Item,
        item: &Item,
        (code, label): (&str, &str),
    ) -> Result<(Uuid, OtpAccount), Error> {
        let mut own = devices(item)?;
        let since = user.opt_time("sign_ins_since")?;
        let open = |stored: &str| self.seeds.open(user_id, stored);
        let device = own.confirm(code, label, since, Utc::now(), &open)?;
        Ok((device, own))
    }

    /// The unused backup codes: they exist only with an enrollment.
    async fn codes(&self, user_id: Uuid) -> Result<Option<Item>, Error> {
        match self.current(user_id).await? {
            Some(_) => self.table.get(codes_key(user_id)).await,
            None => Ok(None),
        }
    }
}

#[async_trait]
impl MfaStore for DynamoMfaStore {
    fn install_seed_key(&self, key: &[u8; 32]) {
        self.seeds.install_key(key);
    }

    /// Nothing to do: this store has only ever written sealed seeds.
    async fn seal_stored_seeds(&self) -> Result<u64, Error> {
        Ok(0)
    }

    async fn enroll_totp(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        new: NewOtp,
    ) -> Result<OtpEnrollment, Error> {
        let enrollment = OtpEnrollment::generate(new.parameters);
        let sealed = self.seeds.seal(user_id, &enrollment.secret_base32)?;
        for attempt in 0..MAX_RACES {
            let user = self.table.get(user_key(user_id)).await?;
            let since = user.map(|user| user.opt_time("sign_ins_since"));
            let found = self.item(user_id).await?;
            let mut own = found
                .as_ref()
                .map_or_else(|| Ok(OtpAccount::default()), devices)?;
            own.enroll(
                new,
                sealed.clone(),
                since.transpose()?.flatten(),
                Utc::now(),
            )?;
            let mut tx = Tx::new();
            tx.check(&self.table, user_key(user_id), Expr::exists());
            tx.check(&self.table, org_key(org_id), Expr::live());
            let key = mfa_key(user_id);
            let put = match &found {
                Some(item) => {
                    let begun = Expr::new("SET otp = :otp, org_id = :org")
                        .value(":otp", own.to_json()?.as_str())
                        .value(":org", org_id);
                    tx.update(&self.table, key, begun, Some(unchanged(item)?))
                }
                None => {
                    let item = Item::new(key, "mfa")
                        .with("org_id", org_id)
                        .with("otp", own.to_json()?.as_str());
                    tx.put(&self.table, item, Some(Expr::absent()))
                }
            };
            match self.table.commit(tx).await {
                Ok(()) => return Ok(enrollment),
                // Another change was first.
                Err(e) if e.failed_at(put) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("the user or organization does not exist")),
            }
        }
        Err(lost_race("second factor"))
    }

    async fn confirm_totp_enrollment(
        &self,
        user_id: Uuid,
        code: &str,
        label: &str,
    ) -> Result<Uuid, Error> {
        for attempt in 0..MAX_RACES {
            let user = self.table.get(user_key(user_id)).await?;
            let item = self.item(user_id).await?;
            let (Some(user), Some(item)) = (user, item) else {
                return Err(no_mfa(user_id));
            };
            let (device, own) = self.confirmed(user_id, &user, &item, (code, label))?;
            let same = same_mark(Some(&user))?.and("attribute_exists(pk)");
            let mut tx = Tx::new();
            tx.check(&self.table, user_key(user_id), same);
            let key = mfa_key(user_id);
            tx.update(&self.table, key, set(&own)?, Some(unchanged(&item)?));
            match self.table.commit(tx).await {
                Ok(()) => return Ok(device),
                // Another event was first.
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("confirm an authenticator app")),
            }
        }
        Err(lost_race("second factor"))
    }

    async fn confirm_totp_enrollment_with_proof(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        first: (&str, &str),
        proof: Proof,
    ) -> Result<Option<Uuid>, Error> {
        for attempt in 0..MAX_RACES {
            let keys = [
                member_key(org_id, user_id),
                user_key(user_id),
                org_key(org_id),
                activity_key(org_id, user_id),
                credential_key(user_id),
            ];
            let [member, user, org, activity, password] = get_array(&self.table, keys).await?;
            let (membership, access) =
                standing([member.clone(), user.clone(), org.clone(), activity.clone()])?;
            let (Some(_), Some(account)) = (membership, &user) else {
                return Ok(None);
            };
            let password_set_at = password.as_ref().map(set_at).transpose()?;
            if access.is_blocked() || !proof.holds(&access, password_set_at) {
                return Ok(None);
            }
            let item = self.item(user_id).await?;
            let item = item.ok_or_else(|| no_mfa(user_id))?;
            let (device, own) = self.confirmed(user_id, account, &item, first)?;
            let same_password = match &password {
                Some(item) => Expr::new("set_at = :set_at").value(":set_at", set_at(item)?),
                None => Expr::absent(),
            };
            let mut tx = Tx::new();
            for (key, item) in [
                (member_key(org_id, user_id), &member),
                (user_key(user_id), &user),
                (org_key(org_id), &org),
            ] {
                let same = same_mark(item.as_ref())?.and(&Expr::live().text);
                tx.check(&self.table, key, same);
            }
            if let Some(activity) = &activity {
                tx.check(
                    &self.table,
                    activity_key(org_id, user_id),
                    same_mark(Some(activity))?,
                );
            }
            tx.check(&self.table, credential_key(user_id), same_password);
            let key = mfa_key(user_id);
            tx.update(&self.table, key, set(&own)?, Some(unchanged(&item)?));
            match self.table.commit(tx).await {
                Ok(()) => return Ok(Some(device)),
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("confirm an authenticator app with proof")),
            }
        }
        Err(lost_race("second factor"))
    }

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

    async fn disable_totp(&self, user_id: Uuid) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let mut tx = Tx::new();
            tx.delete(&self.table, mfa_key(user_id), None);
            tx.delete(&self.table, codes_key(user_id), None);
            let key = user_key(user_id);
            let ended = end_sign_ins(&self.table, &mut tx, key).await?;
            if ended.is_none() {
                // Nobody has a factor without an account.
                return Ok(());
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                // Another event was first.
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("disable TOTP")),
            }
        }
        Err(lost_race("second factor"))
    }

    async fn is_totp_enabled(&self, user_id: Uuid) -> Result<bool, Error> {
        Ok(self.devices(user_id).await?.is_enabled())
    }

    async fn otp_devices(&self, user_id: Uuid) -> Result<Vec<OtpDevice>, Error> {
        Ok(self.devices(user_id).await?.devices())
    }

    async fn with_otp_device(&self, user_ids: &[Uuid]) -> Result<HashSet<Uuid>, Error> {
        let mut each = Vec::new();
        for some in user_ids.chunks(READS) {
            let some = some.iter().map(|user| self.is_totp_enabled(*user));
            each.extend(try_join_all(some).await?);
        }
        let with = user_ids.iter().zip(each).filter(|(_, enabled)| *enabled);
        Ok(with.map(|(user, _)| *user).collect())
    }

    async fn remove_otp_device(&self, user_id: Uuid, device: Uuid) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let Some(item) = self.current(user_id).await? else {
                return Ok(false);
            };
            let mut own = devices(&item)?;
            if !own.remove(device) {
                return Ok(false);
            }
            let (key, same) = (mfa_key(user_id), Some(unchanged(&item)?));
            let mut tx = Tx::new();
            if own.is_enabled() {
                tx.update(&self.table, key, set(&own)?, same);
            } else {
                tx.delete(&self.table, key, same);
                tx.delete(&self.table, codes_key(user_id), None);
            }
            end_sign_ins(&self.table, &mut tx, user_key(user_id)).await?;
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                // Another event was first.
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("remove an authenticator app")),
            }
        }
        Err(lost_race("second factor"))
    }

    async fn rename_otp_device(
        &self,
        user_id: Uuid,
        device: Uuid,
        label: &str,
    ) -> Result<bool, Error> {
        let rename = |own: &mut OtpAccount| Ok(own.rename(device, label)?.then_some(()));
        Ok(self.change(user_id, rename).await?.is_some())
    }

    async fn move_otp_device(
        &self,
        user_id: Uuid,
        device: Uuid,
        after: Option<Uuid>,
    ) -> Result<bool, Error> {
        let reorder = |own: &mut OtpAccount| Ok(own.reorder(device, after).then_some(()));
        Ok(self.change(user_id, reorder).await?.is_some())
    }

    async fn generate_backup_codes(&self, user_id: Uuid, count: u8) -> Result<Vec<String>, Error> {
        let inactive = || invalid("backup codes require an authenticator app");
        // Asked first only to not hash for nothing; the transaction decides.
        let asked_for = self.devices(user_id).await?;
        if !asked_for.is_enabled() {
            return Err(inactive());
        }
        let codes: Vec<String> = (0..count)
            .map(|_| generate_backup_code_plaintext())
            .collect();
        // Argon2id is slow on purpose: off the async threads.
        let to_hash = codes.clone();
        let hashes = tokio::task::spawn_blocking(move || {
            to_hash
                .iter()
                .map(|code| hash_backup_code(code))
                .collect::<Result<Vec<_>, _>>()
        })
        .await
        .map_err(|e| Error::Internal(e.to_string()))??;
        for attempt in 0..MAX_RACES {
            // Of the devices they were asked for with, not of later ones.
            let Some(current) = self.current(user_id).await? else {
                return Err(inactive());
            };
            if !devices(&current)?.has_all_of(&asked_for) {
                return Err(inactive());
            }
            let mut tx = Tx::new();
            tx.check(&self.table, mfa_key(user_id), unchanged(&current)?);
            let item = Item::new(codes_key(user_id), "mfa_codes").with("code_hashes", &hashes[..]);
            tx.put(&self.table, item, None);
            end_sign_ins(&self.table, &mut tx, user_key(user_id)).await?;
            match self.table.commit(tx).await {
                Ok(()) => return Ok(codes),
                // Another event was first.
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("generate backup codes")),
            }
        }
        Err(lost_race("backup codes"))
    }

    async fn consume_backup_code(&self, user_id: Uuid, code: &str) -> Result<bool, Error> {
        loop {
            let Some(item) = self.codes(user_id).await? else {
                return Ok(false);
            };
            let hashes = item.strings("code_hashes")?;
            let (code, stored) = (code.to_string(), hashes.clone());
            let matching = tokio::task::spawn_blocking(move || {
                stored
                    .iter()
                    .position(|hash| verify_backup_code_hash(&code, hash))
            })
            .await
            .map_err(|e| Error::Internal(e.to_string()))?;
            let Some(index) = matching else {
                return Ok(false);
            };
            // Another code used meanwhile moves this one: look again. Every
            // round one code is gone, so this ends.
            let used = Expr::new(format!("REMOVE code_hashes[{index}]"));
            let unmoved = Expr::new(format!("code_hashes[{index}] = :hash"))
                .value(":hash", hashes[index].as_str());
            let removed = self.table.update(codes_key(user_id), used, Some(unmoved));
            if removed.await?.is_some() {
                return Ok(true);
            }
        }
    }

    async fn count_unused_backup_codes(&self, user_id: Uuid) -> Result<u32, Error> {
        Ok(match self.codes(user_id).await? {
            Some(item) => item.strings("code_hashes")?.len() as u32,
            None => 0,
        })
    }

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
        insert_imported(&self.table, (org_id, user_id), &own, backup_code_hashes).await
    }

    async fn delete_backup_codes(&self, user_id: Uuid) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            if self.count_unused_backup_codes(user_id).await? == 0 {
                return Ok(false);
            }
            let mut tx = Tx::new();
            let there = Expr::new("attribute_exists(pk)");
            tx.delete(&self.table, codes_key(user_id), Some(there));
            end_sign_ins(&self.table, &mut tx, user_key(user_id)).await?;
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                // Another event was first.
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("delete backup codes")),
            }
        }
        Err(lost_race("backup codes"))
    }
}
