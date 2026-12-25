//! Token signing keys.
//!
//! `KEY#<kid>` is a key's public half and state. The private half, sealed, is
//! only in `ACTIVE#<alg>`, together with a copy of the key: so an algorithm
//! cannot have two active keys, the active one is one read, and replacing it
//! destroys the previous private half. Every change moves the revision of one
//! item, which serializes rotations of all instances.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::signing_key::{
    expired_retiring, plan_rotation, NewSigningKey, SealedPrivateKey, SigningAlgorithm, SigningKey,
    SigningKeyState, SigningKeyStore,
};

use super::{from_json, lost_race, now, to_json, MAX_RACES};
use crate::item::Item;
use crate::key::{Key, META};
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};

store! {
    /// Token signing keys.
    DynamoSigningKeyStore
}

const PARTITION: &str = "KEYS";

fn lock_key() -> Key {
    Key::new(PARTITION, META)
}
fn signing_key(kid: &str) -> Key {
    Key::new(PARTITION, format!("KEY#{kid}"))
}
fn active_key(alg: SigningAlgorithm) -> Key {
    Key::new(PARTITION, format!("ACTIVE#{}", alg.as_str()))
}

fn key_from(item: &Item) -> Result<SigningKey, Error> {
    let (alg, state) = (item.str("alg")?, item.str("key_state")?);
    Ok(SigningKey {
        kid: item.str("kid")?.to_string(),
        alg: SigningAlgorithm::parse(alg)
            .ok_or_else(|| Error::Internal(format!("signing key with unsupported alg {alg:?}")))?,
        state: SigningKeyState::parse(state)
            .ok_or_else(|| Error::Internal(format!("signing key with unknown state {state:?}")))?,
        public_jwk: from_json(item, "public_jwk")?,
        created_at: item.time("created_at")?,
        activated_at: item.opt_time("activated_at")?,
        retire_after: item.opt_time("retire_after")?,
        retired_at: item.opt_time("retired_at")?,
    })
}

/// A seal, under attribute names starting with `sealed_`.
pub(crate) fn with_sealed(item: Item, sealed: &SealedPrivateKey) -> Item {
    item.with("sealed_kek_id", sealed.kek_id.as_str())
        .with("sealed_wrapped_dek", &sealed.wrapped_dek[..])
        .with("sealed_dek_nonce", &sealed.dek_nonce[..])
        .with("sealed_ciphertext", &sealed.ciphertext[..])
        .with("sealed_nonce", &sealed.nonce[..])
}
pub(crate) fn sealed_from(item: &Item) -> Result<SealedPrivateKey, Error> {
    Ok(SealedPrivateKey {
        kek_id: item.str("sealed_kek_id")?.to_string(),
        wrapped_dek: item.bytes("sealed_wrapped_dek")?.to_vec(),
        dek_nonce: item.bytes("sealed_dek_nonce")?.to_vec(),
        ciphertext: item.bytes("sealed_ciphertext")?.to_vec(),
        nonce: item.bytes("sealed_nonce")?.to_vec(),
    })
}

impl DynamoSigningKeyStore {
    async fn revision(&self) -> Result<Option<i64>, Error> {
        let lock = self.table.get(lock_key()).await?;
        lock.map(|item| item.revision()).transpose()
    }

    /// Every key, and the revision they are all of: a query alone could see
    /// half of a rotation.
    async fn snapshot(&self) -> Result<(Vec<SigningKey>, Option<i64>), Error> {
        for attempt in 0..MAX_RACES {
            let before = self.revision().await?;
            let items = self.table.query(PARTITION, "KEY#").await?;
            if self.revision().await? == before {
                let keys = items.iter().map(key_from).collect::<Result<_, _>>()?;
                return Ok((keys, before));
            }
            backoff(attempt).await;
        }
        Err(lost_race("signing keys"))
    }

    /// Start a change of the keys as they were at `revision`. The first
    /// action fails if they changed since.
    fn change(&self, revision: Option<i64>) -> Tx {
        let mut tx = Tx::new();
        match revision {
            Some(revision) => {
                let moved = Expr::new("SET v = v + :one").value(":one", 1);
                let unchanged = Expr::at_revision(revision);
                tx.update(&self.table, lock_key(), moved, Some(unchanged));
            }
            None => {
                let lock = Item::new(lock_key(), "signing_keys");
                tx.put(&self.table, lock, Some(Expr::absent()));
            }
        }
        tx
    }

    fn insert_active(
        &self,
        tx: &mut Tx,
        new: &NewSigningKey,
        now: DateTime<Utc>,
    ) -> Result<SigningKey, Error> {
        let fill = |item: Item| -> Result<Item, Error> {
            Ok(item
                .with("kid", new.kid.as_str())
                .with("alg", new.alg.as_str())
                .with("key_state", SigningKeyState::Active.as_str())
                .with("public_jwk", &to_json(&new.public_jwk)?)
                .with("created_at", now)
                .with("activated_at", now))
        };
        let public = fill(Item::new(signing_key(&new.kid), "signing_key"))?;
        let key = key_from(&public)?;
        tx.put(&self.table, public, Some(Expr::absent()));
        let active = fill(Item::new(active_key(new.alg), "active_signing_key"))?;
        tx.put(&self.table, with_sealed(active, &new.sealed_private), None);
        Ok(key)
    }

    fn retire(&self, tx: &mut Tx, kid: &str, now: DateTime<Utc>) {
        let retired = Expr::new("SET key_state = :state, retired_at = :now")
            .value(":state", SigningKeyState::Retired.as_str())
            .value(":now", now);
        tx.update(&self.table, signing_key(kid), retired, Some(Expr::exists()));
    }
}

#[async_trait]
impl SigningKeyStore for DynamoSigningKeyStore {
    async fn list_keys(&self) -> Result<Vec<SigningKey>, Error> {
        let (mut keys, _) = self.snapshot().await?;
        keys.sort_by_key(|key| std::cmp::Reverse(key.created_at));
        Ok(keys)
    }

    async fn active_key_material(
        &self,
        alg: SigningAlgorithm,
    ) -> Result<Option<(SigningKey, SealedPrivateKey)>, Error> {
        match self.table.get(active_key(alg)).await? {
            Some(item) => Ok(Some((key_from(&item)?, sealed_from(&item)?))),
            None => Ok(None),
        }
    }

    async fn rotate(
        &self,
        new_key: NewSigningKey,
        now: DateTime<Utc>,
        retire_delay: Duration,
    ) -> Result<SigningKey, Error> {
        for attempt in 0..MAX_RACES {
            let (mut keys, revision) = self.snapshot().await?;
            // Only the new key's algorithm rotates.
            keys.retain(|key| key.alg == new_key.alg);
            let plan = plan_rotation(&keys, now, retire_delay);
            let mut tx = self.change(revision);
            for kid in &plan.demote_to_retiring {
                let demoted = Expr::new("SET key_state = :state, retire_after = :after")
                    .value(":state", SigningKeyState::Retiring.as_str())
                    .value(":after", plan.retire_after);
                tx.update(&self.table, signing_key(kid), demoted, Some(Expr::exists()));
            }
            let key = self.insert_active(&mut tx, &new_key, now)?;
            // What does not fit is retired later: retiring keys past their
            // time are not published anyway.
            let room = MAX_ACTIONS.saturating_sub(tx.len());
            for kid in plan.mark_retired.iter().take(room) {
                self.retire(&mut tx, kid, now);
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(key),
                Err(e) if e.failed_at(0) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("the key id is taken")),
            }
        }
        Err(lost_race("signing keys"))
    }

    async fn ensure_active(&self, candidate: NewSigningKey) -> Result<SigningKey, Error> {
        for attempt in 0..MAX_RACES {
            // The revision first: a key activated after it was read moves it.
            let revision = self.revision().await?;
            if let Some(item) = self.table.get(active_key(candidate.alg)).await? {
                return key_from(&item);
            }
            let mut tx = self.change(revision);
            let key = self.insert_active(&mut tx, &candidate, now())?;
            match self.table.commit(tx).await {
                Ok(()) => return Ok(key),
                Err(e) if e.failed_at(0) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("the key id is taken")),
            }
        }
        Err(lost_race("signing keys"))
    }

    async fn retire_expired(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        let mut total = 0;
        for attempt in 0..MAX_RACES {
            let (keys, revision) = self.snapshot().await?;
            let expired = expired_retiring(&keys, now);
            if expired.is_empty() {
                return Ok(total);
            }
            let mut tx = self.change(revision);
            let batch = &expired[..expired.len().min(MAX_ACTIONS - 1)];
            for kid in batch {
                self.retire(&mut tx, kid, now);
            }
            match self.table.commit(tx).await {
                Ok(()) => total += batch.len() as u64,
                Err(e) if e.failed_at(0) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("retire signing keys")),
            }
        }
        Err(lost_race("signing keys"))
    }
}
