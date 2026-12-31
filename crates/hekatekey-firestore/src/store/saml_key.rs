//! The keys SAML messages are signed with: those of the deployment, kept as the
//! token signing keys are, and the one an organization may have of its own.

use async_trait::async_trait;
use bson::{doc, Document};
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::saml::keys::{
    activation_step, retirement_step, KeyStep, NewSamlSigningKey, RealmSamlKey, SamlSigningKey,
};
use hekatekey_identity::saml::store::{KeyStepOutcome, SamlSigningKeyStore};
use hekatekey_identity::signing_key::{SealedPrivateKey, SigningKeyState};
use uuid::Uuid;

use super::saml::FirestoreSamlStore;
use super::signing_key::{held, hold, sealed_document, sealed_from};
use super::{in_live_org, require_org, SAML_REALM_KEYS, SAML_SIGNING_KEYS, SIGNING_KEY_SECRETS};
use crate::db::{db_error, micros};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::value::{uuid, Fields};

const LOCK: &str = "saml_signing_keys";

/// Whose private halves there are. A token signing key's have the name of an
/// algorithm there.
const ACTIVE: &str = "active:saml";
const NEXT: &str = "next:saml";

fn key_from(document: &Document) -> Result<SamlSigningKey, Error> {
    let state = document.text("state")?;
    Ok(SamlSigningKey {
        kid: document.text("_id")?,
        state: SigningKeyState::parse(&state)
            .ok_or_else(|| Error::Internal(format!("SAML signing key with state {state:?}")))?,
        certificate_pem: document.text("certificate_pem")?,
        created_at: document.at("created_at")?,
        activated_at: document.opt_at("activated_at")?,
        retired_at: document.opt_at("retired_at")?,
    })
}

async fn find(tx: &mut Tx, kid: &str) -> Result<Option<SamlSigningKey>, TxError> {
    let found = tx.find(SAML_SIGNING_KEYS, doc! { "_id": kid }).await?;
    Ok(found.as_ref().map(key_from).transpose()?)
}

/// The key that `holder` has the private half of.
async fn holding(
    tx: &mut Tx,
    holder: &str,
) -> Result<Option<(SamlSigningKey, SealedPrivateKey)>, TxError> {
    let Some((kid, sealed)) = held(tx, holder).await? else {
        return Ok(None);
    };
    match find(tx, &kid).await? {
        Some(key) => Ok(Some((key, sealed))),
        None => Err(Error::Database("a SAML signing key is incomplete".into()).into()),
    }
}

/// Insert `new` in the place of `holder`, which has none.
async fn insert(
    tx: &mut Tx,
    new: &NewSamlSigningKey,
    holder: &str,
) -> Result<SamlSigningKey, TxError> {
    let (state, activated_at) = match holder {
        ACTIVE => (SigningKeyState::Active, Some(new.created_at)),
        _ => (SigningKeyState::Next, None),
    };
    tx.lock(LOCK).await?;
    let document = doc! {
        "_id": &new.kid,
        "state": state.as_str(),
        "certificate_pem": &new.certificate_pem,
        "created_at": micros(new.created_at),
        "activated_at": activated_at.map(micros),
        "retired_at": null,
    };
    let key = key_from(&document)?;
    let taken = || Error::Database("the key id is taken".into());
    tx.insert_new(SAML_SIGNING_KEYS, document, taken).await?;
    hold(tx, holder, &new.kid, &new.sealed_private).await?;
    Ok(key)
}

/// Move `key` to `state`, at `at` in its field `since`.
async fn set(
    tx: &mut Tx,
    kid: &str,
    state: SigningKeyState,
    since: Option<(&str, DateTime<Utc>)>,
) -> Result<SamlSigningKey, TxError> {
    let mut fields = doc! { "state": state.as_str() };
    if let Some((field, at)) = since {
        fields.insert(field, micros(at));
    }
    tx.update(SAML_SIGNING_KEYS, kid, doc! { "$set": fields })
        .await?;
    let key = find(tx, kid).await?;
    Ok(key.ok_or_else(|| Error::Database("a SAML signing key is gone".into()))?)
}

pub(super) async fn set_realm_saml_key_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    key: &NewSamlSigningKey,
) -> Result<(), TxError> {
    require_org(tx, org_id).await?;
    let document = doc! {
        "_id": uuid(org_id),
        "org_id": uuid(org_id),
        "kid": &key.kid,
        "certificate_pem": &key.certificate_pem,
        "created_at": micros(key.created_at),
        "sealed": sealed_document(&key.sealed_private),
    };
    tx.put(SAML_REALM_KEYS, uuid(org_id), document).await
}

#[async_trait]
impl SamlSigningKeyStore for FirestoreSamlStore {
    /// In a transaction, or it could see half of a step.
    #[tracing::instrument(skip(self))]
    async fn list_saml_keys(&self) -> Result<Vec<SamlSigningKey>, Error> {
        let found = transaction!(&self.db, |tx| { tx.list(SAML_SIGNING_KEYS, doc! {}).await })?;
        let keys: Result<Vec<_>, _> = found.iter().map(key_from).collect();
        let mut keys = keys?;
        keys.sort_by(|a, b| (b.created_at, &a.kid).cmp(&(a.created_at, &b.kid)));
        Ok(keys)
    }

    #[tracing::instrument(skip(self))]
    async fn active_saml_key(&self) -> Result<Option<(SamlSigningKey, SealedPrivateKey)>, Error> {
        transaction!(&self.db, |tx| { holding(tx, ACTIVE).await })
    }

    #[tracing::instrument(skip_all, fields(kid = %candidate.kid))]
    async fn ensure_active_saml_key(&self, candidate: &NewSamlSigningKey) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            if held(tx, ACTIVE).await?.is_none() {
                insert(tx, candidate, ACTIVE).await?;
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip_all, fields(kid = %candidate.kid))]
    async fn prepare_saml_key(
        &self,
        candidate: &NewSamlSigningKey,
    ) -> Result<(SamlSigningKey, bool), Error> {
        transaction!(&self.db, |tx| {
            if let Some((next, _)) = holding(tx, NEXT).await? {
                return Ok((next, false));
            }
            Ok((insert(tx, candidate, NEXT).await?, true))
        })
    }

    #[tracing::instrument(skip(self))]
    async fn activate_saml_key(
        &self,
        kid: &str,
        now: DateTime<Utc>,
    ) -> Result<KeyStepOutcome, Error> {
        transaction!(&self.db, |tx| {
            let Some(key) = find(tx, kid).await? else {
                return Ok(KeyStepOutcome::Unknown);
            };
            match activation_step(key.state) {
                KeyStep::Done => return Ok(KeyStepOutcome::Unchanged(key)),
                KeyStep::Refuse => return Ok(KeyStepOutcome::Refused(key)),
                KeyStep::Take => {}
            }
            tx.lock(LOCK).await?;
            let next = held(tx, NEXT).await?.filter(|(next, _)| next == kid);
            let Some((_, sealed)) = next else {
                // Under concurrent activation without snapshot reads, another
                // writer may have promoted `kid` and deleted `NEXT` between our
                // read of `SAML_SIGNING_KEYS` and `SIGNING_KEY_SECRETS`.
                let fresh = self.db.read(SAML_SIGNING_KEYS, doc! { "_id": kid }).await?;
                if fresh
                    .as_ref()
                    .and_then(|doc| key_from(doc).ok())
                    .is_some_and(|current| current.state != SigningKeyState::Next)
                {
                    return Err(TxError::Raced);
                }
                return Err(Error::Database("the next SAML key is incomplete".into()).into());
            };
            if let Some((previous, _)) = held(tx, ACTIVE).await? {
                set(tx, &previous, SigningKeyState::Retiring, None).await?;
            }
            // In the place of the private half of the previous one.
            hold(tx, ACTIVE, kid, &sealed).await?;
            tx.delete(SIGNING_KEY_SECRETS, doc! { "_id": NEXT }).await?;
            let since = Some(("activated_at", now));
            let key = set(tx, kid, SigningKeyState::Active, since).await?;
            Ok(KeyStepOutcome::Changed(key))
        })
    }

    #[tracing::instrument(skip(self))]
    async fn retire_saml_key(
        &self,
        kid: &str,
        now: DateTime<Utc>,
    ) -> Result<KeyStepOutcome, Error> {
        transaction!(&self.db, |tx| {
            let Some(key) = find(tx, kid).await? else {
                return Ok(KeyStepOutcome::Unknown);
            };
            match retirement_step(key.state) {
                KeyStep::Done => return Ok(KeyStepOutcome::Unchanged(key)),
                KeyStep::Refuse => return Ok(KeyStepOutcome::Refused(key)),
                KeyStep::Take => {}
            }
            tx.lock(LOCK).await?;
            tx.delete(SIGNING_KEY_SECRETS, doc! { "_id": NEXT, "kid": kid })
                .await?;
            let since = Some(("retired_at", now));
            let key = set(tx, kid, SigningKeyState::Retired, since).await?;
            Ok(KeyStepOutcome::Changed(key))
        })
    }

    #[tracing::instrument(skip(self))]
    async fn realm_saml_key(
        &self,
        org_id: Uuid,
    ) -> Result<Option<(RealmSamlKey, SealedPrivateKey)>, Error> {
        let own = doc! { "_id": uuid(org_id) };
        let found = self.db.read(SAML_REALM_KEYS, own).await?;
        let Some(found) = in_live_org(&self.db, found).await? else {
            return Ok(None);
        };
        let key = RealmSamlKey {
            kid: found.text("kid")?,
            certificate_pem: found.text("certificate_pem")?,
            created_at: found.at("created_at")?,
        };
        let sealed = found.opt("sealed", |sealed| sealed.as_document().cloned())?;
        let sealed = sealed.ok_or_else(|| Error::Database("a SAML key is incomplete".into()))?;
        Ok(Some((key, sealed_from(&sealed)?)))
    }

    #[tracing::instrument(skip(self, key), fields(kid = %key.kid))]
    async fn set_realm_saml_key(&self, org_id: Uuid, key: &NewSamlSigningKey) -> Result<(), Error> {
        let document = doc! {
            "_id": uuid(org_id),
            "org_id": uuid(org_id),
            "kid": &key.kid,
            "certificate_pem": &key.certificate_pem,
            "created_at": micros(key.created_at),
            "sealed": sealed_document(&key.sealed_private),
        };
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            tx.put(SAML_REALM_KEYS, uuid(org_id), document.clone())
                .await
        })
    }

    #[tracing::instrument(skip(self))]
    async fn delete_realm_saml_key(&self, org_id: Uuid) -> Result<bool, Error> {
        let keys = self.db.collection::<Document>(SAML_REALM_KEYS);
        let deleted = keys.delete_one(doc! { "_id": uuid(org_id) }).await;
        Ok(deleted.map_err(db_error)?.deleted_count == 1)
    }
}
