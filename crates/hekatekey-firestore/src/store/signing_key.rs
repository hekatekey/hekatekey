//! Token signing keys. A key document has the public half. The private one,
//! sealed, is a document named after what the key does, `active:<alg>` or
//! `next:<alg>`: so an algorithm cannot have two active keys, and replacing one
//! destroys the private half of the previous.
//!
//! Every change writes one lock document, so changes happen one at a time.

use async_trait::async_trait;
use bson::{doc, Document};
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::signing_key::{
    expired_retiring, plan_activation, plan_rotation, NewSigningKey, RotationPlan,
    SealedPrivateKey, SigningAlgorithm, SigningKey, SigningKeyState, SigningKeyStore,
};

use super::{SIGNING_KEYS, SIGNING_KEY_SECRETS};
use crate::db::{micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::value::{bytes, json, now, Fields};

const LOCK: &str = "signing_keys";

#[derive(Clone, Debug)]
pub struct FirestoreSigningKeyStore {
    db: Db,
}

fn key_from(document: &Document) -> Result<SigningKey, Error> {
    let (alg, state) = (document.text("alg")?, document.text("state")?);
    Ok(SigningKey {
        kid: document.text("_id")?,
        alg: SigningAlgorithm::parse(&alg)
            .ok_or_else(|| Error::Internal(format!("signing key with unsupported alg {alg:?}")))?,
        state: SigningKeyState::parse(&state)
            .ok_or_else(|| Error::Internal(format!("signing key with unknown state {state:?}")))?,
        public_jwk: document.json("public_jwk")?,
        created_at: document.at("created_at")?,
        activate_after: document.opt_at("activate_after")?,
        activated_at: document.opt_at("activated_at")?,
        retire_after: document.opt_at("retire_after")?,
        retired_at: document.opt_at("retired_at")?,
    })
}

pub(crate) fn sealed_document(sealed: &SealedPrivateKey) -> Document {
    doc! {
        "kek_id": &sealed.kek_id,
        "wrapped_dek": bytes(&sealed.wrapped_dek),
        "dek_nonce": bytes(&sealed.dek_nonce),
        "ciphertext": bytes(&sealed.ciphertext),
        "nonce": bytes(&sealed.nonce),
    }
}

pub(crate) fn sealed_from(document: &Document) -> Result<SealedPrivateKey, Error> {
    Ok(SealedPrivateKey {
        kek_id: document.text("kek_id")?,
        wrapped_dek: document.bytes("wrapped_dek")?,
        dek_nonce: document.bytes("dek_nonce")?,
        ciphertext: document.bytes("ciphertext")?,
        nonce: document.bytes("nonce")?,
    })
}

fn active(alg: SigningAlgorithm) -> String {
    format!("active:{}", alg.as_str())
}

fn next(alg: SigningAlgorithm) -> String {
    format!("next:{}", alg.as_str())
}

/// The keys of `alg`, or all of them.
async fn keys(tx: &mut Tx, alg: Option<SigningAlgorithm>) -> Result<Vec<SigningKey>, TxError> {
    let of_alg = alg.map_or_else(Document::new, |alg| doc! { "alg": alg.as_str() });
    let found = tx.list(SIGNING_KEYS, of_alg).await?;
    Ok(found.iter().map(key_from).collect::<Result<_, _>>()?)
}

fn in_state(keys: &[SigningKey], state: SigningKeyState) -> Option<&SigningKey> {
    keys.iter().find(|key| key.state == state)
}

/// Insert `new`: active now, or as the next key when `activate_after` is given.
async fn insert(
    tx: &mut Tx,
    new: &NewSigningKey,
    now: DateTime<Utc>,
    activate_after: Option<DateTime<Utc>>,
) -> Result<SigningKey, TxError> {
    let (state, holder) = match activate_after {
        Some(_) => (SigningKeyState::Next, next(new.alg)),
        None => (SigningKeyState::Active, active(new.alg)),
    };
    let activated_at = activate_after.is_none().then_some(now);
    let document = doc! {
        "_id": &new.kid,
        "alg": new.alg.as_str(),
        "state": state.as_str(),
        "public_jwk": json(&new.public_jwk)?,
        "created_at": micros(now),
        "activate_after": activate_after.map(micros),
        "activated_at": activated_at.map(micros),
        "retire_after": null,
        "retired_at": null,
    };
    let key = key_from(&document)?;
    let taken = || Error::Database("the key id is taken".into());
    tx.insert_new(SIGNING_KEYS, document, taken).await?;
    hold(tx, &holder, &new.kid, &new.sealed_private).await?;
    Ok(key)
}

/// Give `holder` the private half of `kid`, in place of the one it has.
pub(super) async fn hold(
    tx: &mut Tx,
    holder: &str,
    kid: &str,
    sealed: &SealedPrivateKey,
) -> Result<(), TxError> {
    let secret = doc! { "_id": holder, "kid": kid, "sealed": sealed_document(sealed) };
    tx.put(SIGNING_KEY_SECRETS, holder, secret).await
}

/// The key whose private half `holder` has, and that half.
pub(super) async fn held(
    tx: &mut Tx,
    holder: &str,
) -> Result<Option<(String, SealedPrivateKey)>, TxError> {
    let secret = tx.find(SIGNING_KEY_SECRETS, doc! { "_id": holder }).await?;
    let Some(secret) = secret else {
        return Ok(None);
    };
    let sealed = secret
        .opt("sealed", |sealed| sealed.as_document().cloned())?
        .ok_or_else(|| Error::Database("a signing key is incomplete".into()))?;
    Ok(Some((secret.text("kid")?, sealed_from(&sealed)?)))
}

async fn set(tx: &mut Tx, kid: &str, fields: Document) -> Result<(), TxError> {
    tx.update(SIGNING_KEYS, kid, doc! { "$set": fields })
        .await?;
    Ok(())
}

async fn retire(tx: &mut Tx, kids: &[String], now: DateTime<Utc>) -> Result<(), TxError> {
    let retired = SigningKeyState::Retired.as_str();
    for kid in kids {
        let fields = doc! { "state": retired, "retired_at": micros(now) };
        set(tx, kid, fields).await?;
    }
    Ok(())
}

async fn apply(tx: &mut Tx, plan: &RotationPlan, now: DateTime<Utc>) -> Result<(), TxError> {
    let retiring = SigningKeyState::Retiring.as_str();
    for kid in &plan.demote_to_retiring {
        let fields = doc! { "state": retiring, "retire_after": micros(plan.retire_after) };
        set(tx, kid, fields).await?;
    }
    retire(tx, &plan.mark_retired, now).await
}

impl FirestoreSigningKeyStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl SigningKeyStore for FirestoreSigningKeyStore {
    /// In a transaction, or it could see half of a rotation.
    #[tracing::instrument(skip(self))]
    async fn list_keys(&self) -> Result<Vec<SigningKey>, Error> {
        let mut keys = transaction!(&self.db, |tx| { keys(tx, None).await })?;
        keys.sort_by_key(|key| std::cmp::Reverse(key.created_at));
        Ok(keys)
    }

    #[tracing::instrument(skip(self))]
    async fn active_key_material(
        &self,
        alg: SigningAlgorithm,
    ) -> Result<Option<(SigningKey, SealedPrivateKey)>, Error> {
        transaction!(&self.db, |tx| {
            let Some((kid, sealed)) = held(tx, &active(alg)).await? else {
                return Ok(None);
            };
            match tx.find(SIGNING_KEYS, doc! { "_id": kid }).await? {
                Some(key) => Ok(Some((key_from(&key)?, sealed))),
                None => Err(Error::Database("the active signing key is incomplete".into()).into()),
            }
        })
    }

    #[tracing::instrument(skip_all, fields(kid = %new_key.kid))]
    async fn publish_next(
        &self,
        new_key: NewSigningKey,
        now: DateTime<Utc>,
        activate_after: DateTime<Utc>,
    ) -> Result<SigningKey, Error> {
        transaction!(&self.db, |tx| {
            let keys = keys(tx, Some(new_key.alg)).await?;
            if let Some(pending) = in_state(&keys, SigningKeyState::Next) {
                return Ok(pending.clone());
            }
            tx.lock(LOCK).await?;
            let wait = in_state(&keys, SigningKeyState::Active).map(|_| activate_after);
            insert(tx, &new_key, now, wait).await
        })
    }

    #[tracing::instrument(skip(self))]
    async fn activate_next(
        &self,
        alg: SigningAlgorithm,
        now: DateTime<Utc>,
        retire_delay: Duration,
    ) -> Result<Option<SigningKey>, Error> {
        transaction!(&self.db, |tx| {
            let keys = keys(tx, Some(alg)).await?;
            let Some((due, plan)) = plan_activation(&keys, now, retire_delay) else {
                return Ok(None);
            };
            tx.lock(LOCK).await?;
            let secret = held(tx, &next(alg)).await?;
            let Some((_, sealed)) = secret.filter(|(kid, _)| *kid == due.kid) else {
                let fresh = self.db.read(SIGNING_KEYS, doc! { "_id": &due.kid }).await?;
                if fresh
                    .as_ref()
                    .and_then(|doc| key_from(doc).ok())
                    .is_some_and(|current| current.state != SigningKeyState::Next)
                {
                    return Err(TxError::Raced);
                }
                return Err(Error::Database("the next signing key is incomplete".into()).into());
            };
            hold(tx, &active(alg), &due.kid, &sealed).await?;
            tx.delete(SIGNING_KEY_SECRETS, doc! { "_id": next(alg) })
                .await?;
            apply(tx, &plan, now).await?;
            let state = SigningKeyState::Active.as_str();
            let fields = doc! { "state": state, "activated_at": micros(now) };
            set(tx, &due.kid, fields).await?;
            let key = tx.find(SIGNING_KEYS, doc! { "_id": &due.kid }).await?;
            Ok(key.as_ref().map(key_from).transpose()?)
        })
    }

    #[tracing::instrument(skip_all, fields(kid = %new_key.kid))]
    async fn rotate(
        &self,
        new_key: NewSigningKey,
        now: DateTime<Utc>,
        retire_delay: Duration,
    ) -> Result<SigningKey, Error> {
        transaction!(&self.db, |tx| {
            // Only the algorithm of the new key rotates.
            let keys = keys(tx, Some(new_key.alg)).await?;
            tx.lock(LOCK).await?;
            apply(tx, &plan_rotation(&keys, now, retire_delay), now).await?;
            tx.delete(SIGNING_KEY_SECRETS, doc! { "_id": next(new_key.alg) })
                .await?;
            insert(tx, &new_key, now, None).await
        })
    }

    #[tracing::instrument(skip_all, fields(kid = %candidate.kid))]
    async fn ensure_active(&self, candidate: NewSigningKey) -> Result<SigningKey, Error> {
        let at = now();
        transaction!(&self.db, |tx| {
            let keys = keys(tx, Some(candidate.alg)).await?;
            if let Some(active) = in_state(&keys, SigningKeyState::Active) {
                return Ok(active.clone());
            }
            tx.lock(LOCK).await?;
            insert(tx, &candidate, at, None).await
        })
    }

    #[tracing::instrument(skip(self))]
    async fn retire_expired(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        transaction!(&self.db, |tx| {
            let expired = expired_retiring(&keys(tx, None).await?, now);
            if !expired.is_empty() {
                tx.lock(LOCK).await?;
                retire(tx, &expired, now).await?;
            }
            Ok(expired.len() as u64)
        })
    }
}
