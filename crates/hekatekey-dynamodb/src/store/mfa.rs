use async_trait::async_trait;
use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::keycloak_second_factors::mfa_to_store;
use hekatekey_identity::mfa::{
    check_totp_code, generate_backup_code_plaintext, generate_totp_enrollment, hash_backup_code,
    verify_backup_code_hash, MfaStore, TotpEnrollment,
};
use hekatekey_identity::session::Proof;
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use uuid::Uuid;

use super::admin::standing;
use super::credential::{credential_key, set_at};
use super::session::{end_sign_ins, same_mark};
use super::{
    activity_key, get_array, lost_race, member_key, now, org_key, user_key, user_pk, MAX_RACES,
};
use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx, TxError};

/// TOTP enrollments and backup codes.
#[derive(Debug)]
pub struct DynamoMfaStore {
    table: Table,
    seeds: TotpSeedKeeper,
}

pub(super) fn mfa_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "MFA")
}
/// The unused backup codes, in one item apart from the secret: disabling
/// TOTP deletes both in one transaction. At most 255 hashes of about 100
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

/// Store the second factor `user_id` had on another server, whose secret is
/// `sealed`. Returns whether they had none here.
pub(super) async fn insert_imported(
    table: &Table,
    (org_id, user_id): (Uuid, Uuid),
    (sealed, confirmed): (String, bool),
    backup_code_hashes: &[String],
) -> Result<bool, Error> {
    let own = Item::new(mfa_key(user_id), "mfa")
        .with("org_id", org_id)
        .with_opt("confirmed_at", confirmed.then(now))
        .with("secret_base32", sealed);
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

    /// The user's enrollment, while the account exists.
    async fn current(&self, user_id: Uuid) -> Result<Option<Item>, Error> {
        let Some(item) = self.table.get(mfa_key(user_id)).await? else {
            return Ok(None);
        };
        let user = self.table.get(user_key(user_id)).await?;
        Ok(user.map(|_| item))
    }

    /// The enrollment, if there is one and it is `confirmed` (or not).
    async fn enrollment(&self, user_id: Uuid, confirmed: bool) -> Result<Option<Item>, Error> {
        Ok(match self.current(user_id).await? {
            Some(item) if item.opt_time("confirmed_at")?.is_some() == confirmed => Some(item),
            _ => None,
        })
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

    async fn enroll_totp(&self, org_id: Uuid, user_id: Uuid) -> Result<TotpEnrollment, Error> {
        let enrollment = generate_totp_enrollment(&user_id.to_string())?;
        let user = self.table.get(user_key(user_id)).await?;
        let since = user.map(|user| user.opt_time("sign_ins_since"));
        let item = Item::new(mfa_key(user_id), "mfa")
            .with("org_id", org_id)
            .with_opt("sign_ins_since", since.transpose()?.flatten())
            .with(
                "secret_base32",
                self.seeds.seal(user_id, &enrollment.secret_base32)?,
            );
        let mut tx = Tx::new();
        tx.check(&self.table, user_key(user_id), Expr::exists());
        tx.check(&self.table, org_key(org_id), Expr::live());
        // Also true when there is no item.
        let pending = Expr::new("attribute_not_exists(confirmed_at)");
        let put = tx.put(&self.table, item, Some(pending));
        match self.table.commit(tx).await {
            Ok(()) => Ok(enrollment),
            Err(e) if e.failed_at(put) => Err(invalid(
                "TOTP is already enabled for this user — disable it before re-enrolling",
            )),
            Err(e) => Err(e.unexpected("the user or organization does not exist")),
        }
    }

    async fn confirm_totp_enrollment(&self, user_id: Uuid, code: &str) -> Result<(), Error> {
        let pending = self.enrollment(user_id, false).await?;
        let pending = pending.ok_or_else(|| no_mfa(user_id))?;
        let secret = pending.str("secret_base32")?;
        let seed = self.seeds.open(user_id, secret)?;
        let counter = check_totp_code(&seed, code, Utc::now())?
            .ok_or_else(|| Error::Forbidden("invalid TOTP code".to_string()))?;
        let confirm = Expr::new("SET confirmed_at = :now, last_accepted_counter = :counter")
            .value(":now", now())
            .value(":counter", counter as i64);
        // The same secret: enrolling again meanwhile replaced it.
        let unchanged = Expr::new("attribute_not_exists(confirmed_at) AND secret_base32 = :secret")
            .value(":secret", secret);
        // Begun by a sign-in that has not ended since.
        let same = same_mark(Some(&pending))?.and("attribute_exists(pk)");
        let mut tx = Tx::new();
        tx.check(&self.table, user_key(user_id), same);
        tx.update(&self.table, mfa_key(user_id), confirm, Some(unchanged));
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(TxError::Condition(_)) => Err(no_mfa(user_id)),
            Err(e) => Err(e.unexpected("confirm TOTP")),
        }
    }

    async fn confirm_totp_enrollment_with_proof(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        code: &str,
        proof: Proof,
    ) -> Result<bool, Error> {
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
            if membership.is_none() || user.is_none() {
                return Ok(false);
            }
            let password_set_at = password.as_ref().map(set_at).transpose()?;
            if access.is_blocked() || !proof.holds(&access, password_set_at) {
                return Ok(false);
            }
            let pending = self.enrollment(user_id, false).await?;
            let pending = pending.ok_or_else(|| no_mfa(user_id))?;
            // Begun by a sign-in that has not ended since.
            let since = user.as_ref().map(|user| user.opt_time("sign_ins_since"));
            if pending.opt_time("sign_ins_since")? != since.transpose()?.flatten() {
                return Err(no_mfa(user_id));
            }
            let secret = pending.str("secret_base32")?;
            let seed = self.seeds.open(user_id, secret)?;
            let counter = check_totp_code(&seed, code, Utc::now())?
                .ok_or_else(|| Error::Forbidden("invalid TOTP code".to_string()))?;
            let confirm = Expr::new("SET confirmed_at = :now, last_accepted_counter = :counter")
                .value(":now", now())
                .value(":counter", counter as i64);
            let unchanged =
                Expr::new("attribute_not_exists(confirmed_at) AND secret_base32 = :secret")
                    .value(":secret", secret);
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
            tx.update(&self.table, mfa_key(user_id), confirm, Some(unchanged));
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("confirm TOTP with proof")),
            }
        }
        Err(lost_race("second factor"))
    }

    async fn verify_totp_code(&self, user_id: Uuid, code: &str) -> Result<bool, Error> {
        let Some(active) = self.enrollment(user_id, true).await? else {
            return Ok(false);
        };
        let secret = active.str("secret_base32")?;
        let seed = self.seeds.open(user_id, secret)?;
        let Some(counter) = check_totp_code(&seed, code, Utc::now())? else {
            return Ok(false);
        };
        let accept =
            Expr::new("SET last_accepted_counter = :counter").value(":counter", counter as i64);
        let newer = Expr::new(
            "attribute_exists(confirmed_at) AND secret_base32 = :secret AND \
             (attribute_not_exists(last_accepted_counter) OR last_accepted_counter < :counter)",
        )
        .value(":secret", secret);
        let accepted = self.table.update(mfa_key(user_id), accept, Some(newer));
        Ok(accepted.await?.is_some())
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
        Ok(self.enrollment(user_id, true).await?.is_some())
    }

    async fn generate_backup_codes(&self, user_id: Uuid, count: u8) -> Result<Vec<String>, Error> {
        let inactive = || invalid("backup codes require an active TOTP enrollment");
        // Asked first only to not hash for nothing; the transaction decides.
        let asked_for = self.enrollment(user_id, true).await?;
        let asked_for = asked_for.ok_or_else(inactive)?;
        let secret = asked_for.str("secret_base32")?;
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
            let mut tx = Tx::new();
            // The enrollment they were asked for, not a later one.
            let active = Expr::new("attribute_exists(confirmed_at) AND secret_base32 = :secret")
                .value(":secret", secret);
            let active = tx.check(&self.table, mfa_key(user_id), active);
            let item = Item::new(codes_key(user_id), "mfa_codes").with("code_hashes", &hashes[..]);
            tx.put(&self.table, item, None);
            end_sign_ins(&self.table, &mut tx, user_key(user_id)).await?;
            match self.table.commit(tx).await {
                Ok(()) => return Ok(codes),
                Err(e) if e.failed_at(active) => return Err(inactive()),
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
        totp_secret_base32: Option<&str>,
        backup_code_hashes: &[String],
    ) -> Result<bool, Error> {
        let own = mfa_to_store(totp_secret_base32, !backup_code_hashes.is_empty())?;
        let Some(own) = own else {
            return Ok(false);
        };
        let secret = (self.seeds.seal(user_id, &own.secret_base32)?, own.confirmed);
        insert_imported(&self.table, (org_id, user_id), secret, backup_code_hashes).await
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
