//! Token signing keys.
//!
//! `KEY#<kid>` is a key's public half and state. The private half, sealed, is
//! only in `ACTIVE#<alg>` or, for a key published before it signs, in
//! `NEXT#<alg>`, together with a copy of the key: so an algorithm cannot have
//! two active keys, the active one is one read, and replacing it destroys the
//! previous private half. Every change moves the revision of one
//! item, which serializes rotations of all instances.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::signing_key::{
    expired_retiring, plan_activation, plan_rotation, NewSigningKey, RotationPlan,
    SealedPrivateKey, SigningAlgorithm, SigningKey, SigningKeyState, SigningKeyStore,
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

fn next_key(alg: SigningAlgorithm) -> Key {
    Key::new(PARTITION, format!("NEXT#{}", alg.as_str()))
}

/// Everything about a key but its private half.
fn described(item: Item, key: &SigningKey) -> Result<Item, Error> {
    Ok(item
        .with("kid", key.kid.as_str())
        .with("alg", key.alg.as_str())
        .with("key_state", key.state.as_str())
        .with("public_jwk", &to_json(&key.public_jwk)?)
        .with("created_at", key.created_at)
        .with_opt("activate_after", key.activate_after)
        .with_opt("activated_at", key.activated_at))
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
        activate_after: item.opt_time("activate_after")?,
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

    /// Insert `new`: active now, or as the next key when `activate_after` is
    /// given.
    fn insert_key(
        &self,
        tx: &mut Tx,
        new: &NewSigningKey,
        now: DateTime<Utc>,
        activate_after: Option<DateTime<Utc>>,
    ) -> Result<SigningKey, Error> {
        let waits = activate_after.is_some();
        let key = SigningKey {
            kid: new.kid.clone(),
            alg: new.alg,
            state: match waits {
                true => SigningKeyState::Next,
                false => SigningKeyState::Active,
            },
            public_jwk: new.public_jwk.clone(),
            created_at: now,
            activate_after,
            activated_at: (!waits).then_some(now),
            retire_after: None,
            retired_at: None,
        };
        let public = described(Item::new(signing_key(&key.kid), "signing_key"), &key)?;
        // As it is stored: times lose precision on the way.
        let key = key_from(&public)?;
        tx.put(&self.table, public, Some(Expr::absent()));
        let holder = match waits {
            true => Item::new(next_key(key.alg), "next_signing_key"),
            false => Item::new(active_key(key.alg), "active_signing_key"),
        };
        let holder = with_sealed(described(holder, &key)?, &new.sealed_private);
        tx.put(&self.table, holder, None);
        Ok(key)
    }

    /// Demote and retire what `plan` says. What does not fit is retired
    /// later: retiring keys past their time are not published anyway. Call it
    /// last.
    fn apply(&self, tx: &mut Tx, plan: &RotationPlan, now: DateTime<Utc>) {
        for kid in &plan.demote_to_retiring {
            let demoted = Expr::new("SET key_state = :state, retire_after = :after")
                .value(":state", SigningKeyState::Retiring.as_str())
                .value(":after", plan.retire_after);
            tx.update(&self.table, signing_key(kid), demoted, Some(Expr::exists()));
        }
        let room = MAX_ACTIONS.saturating_sub(tx.len());
        for kid in plan.mark_retired.iter().take(room) {
            self.retire(tx, kid, now);
        }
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

    async fn publish_next(
        &self,
        new_key: NewSigningKey,
        now: DateTime<Utc>,
        activate_after: DateTime<Utc>,
    ) -> Result<SigningKey, Error> {
        for attempt in 0..MAX_RACES {
            let (mut keys, revision) = self.snapshot().await?;
            keys.retain(|key| key.alg == new_key.alg);
            let in_state = |state| keys.iter().find(|key| key.state == state);
            if let Some(pending) = in_state(SigningKeyState::Next) {
                return Ok(pending.clone());
            }
            let wait = in_state(SigningKeyState::Active).map(|_| activate_after);
            let mut tx = self.change(revision);
            let key = self.insert_key(&mut tx, &new_key, now, wait)?;
            match self.table.commit(tx).await {
                Ok(()) => return Ok(key),
                Err(e) if e.failed_at(0) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("the key id is taken")),
            }
        }
        Err(lost_race("signing keys"))
    }

    async fn activate_next(
        &self,
        alg: SigningAlgorithm,
        now: DateTime<Utc>,
        retire_delay: Duration,
    ) -> Result<Option<SigningKey>, Error> {
        for attempt in 0..MAX_RACES {
            let (mut keys, revision) = self.snapshot().await?;
            keys.retain(|key| key.alg == alg);
            let Some((next, plan)) = plan_activation(&keys, now, retire_delay) else {
                return Ok(None);
            };
            // Read after the revision: if another instance activated the key
            // since, the change below fails as well.
            let Some(held) = self.table.get(next_key(alg)).await? else {
                backoff(attempt).await;
                continue;
            };
            let key = SigningKey {
                state: SigningKeyState::Active,
                activated_at: Some(now),
                ..next
            };
            let mut tx = self.change(revision);
            let active = Item::new(active_key(alg), "active_signing_key");
            let active = with_sealed(described(active, &key)?, &sealed_from(&held)?);
            tx.put(&self.table, active, None);
            tx.delete(&self.table, next_key(alg), None);
            let activated = Expr::new("SET key_state = :state, activated_at = :now")
                .value(":state", key.state.as_str())
                .value(":now", now);
            let public = signing_key(&key.kid);
            tx.update(&self.table, public, activated, Some(Expr::exists()));
            self.apply(&mut tx, &plan, now);
            match self.table.commit(tx).await {
                Ok(()) => return Ok(Some(key)),
                Err(e) if e.failed_at(0) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("activate a signing key")),
            }
        }
        Err(lost_race("signing keys"))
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
            let key = self.insert_key(&mut tx, &new_key, now, None)?;
            tx.delete(&self.table, next_key(new_key.alg), None);
            self.apply(&mut tx, &plan, now);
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
            let key = self.insert_key(&mut tx, &candidate, now(), None)?;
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
