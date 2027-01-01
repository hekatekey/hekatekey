//! Passkeys, and the challenges a ceremony answers once. The id an
//! authenticator gives a passkey is a unique value, and a challenge is found by
//! its hash.

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bson::{doc, Bson, Document};
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::keycloak_second_factors::{ImportedPasskey, PasskeysImported};
use hekatekey_identity::webauthn::{
    hash_challenge, CoseAlgorithm, NewWebAuthnCredential, WebAuthnChallenge, WebAuthnChallengeKind,
    WebAuthnCredential, WebAuthnStore,
};
use uuid::Uuid;

use super::org::{end_sign_ins, no_user};
use super::{
    is_live_in, live, purge, require_org, KEPT, USERS, WEBAUTHN_CHALLENGES, WEBAUTHN_CREDENTIALS,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{backoff, Tx, TxError};
use crate::unique::Unique;
use crate::value::{bytes, date, now, stored, uuid, Fields};
use crate::work::Pending;

#[derive(Clone, Debug)]
pub struct FirestoreWebAuthnStore {
    db: Db,
}

fn passkey_value<'a>(credential_id: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "passkey",
        value: credential_id,
    }
}

fn credential_from(document: &Document) -> Result<WebAuthnCredential, Error> {
    let algorithm = document.int("algorithm")?;
    Ok(WebAuthnCredential {
        id: document.uuid("_id")?,
        account_id: document.uuid("user_id")?,
        credential_id: document.bytes("credential_id")?,
        public_key_cose: document.bytes("public_key_cose")?,
        algorithm: CoseAlgorithm::from_cose_id(algorithm).ok_or_else(|| {
            Error::Internal(format!("unknown COSE algorithm {algorithm} of a passkey"))
        })?,
        sign_count: document.count("sign_count")?,
        transports: document.texts("transports")?,
        label: document.text("label")?,
        // Absent: registered here, before there was another kind.
        passwordless: document.opt("passwordless", Bson::as_bool)?.unwrap_or(true),
        backup_eligible: document.flag("backup_eligible")?,
        backup_state: document.flag("backup_state")?,
        created_at: document.at("created_at")?,
        last_used_at: document.opt_at("last_used_at")?,
    })
}

fn challenge_from(document: &Document) -> Result<WebAuthnChallenge, Error> {
    let kind = document.text("kind")?;
    Ok(WebAuthnChallenge {
        id: document.uuid("id")?,
        challenge: document.text("challenge")?,
        kind: WebAuthnChallengeKind::parse(&kind)
            .ok_or_else(|| Error::Internal(format!("unknown WebAuthn challenge kind {kind:?}")))?,
        account_id: document.opt_uuid("user_id")?,
        org_id: document.opt_uuid("org_id")?,
        require_user_verification: document.flag("require_user_verification")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
        consumed_at: document.opt_at("consumed_at")?,
    })
}

/// Delete a passkey as its document has it.
async fn delete_passkey(tx: &mut Tx, found: &Document) -> Result<(), TxError> {
    let id = found.uuid("_id")?;
    let name = URL_SAFE_NO_PAD.encode(found.bytes("credential_id")?);
    passkey_value(&[&name]).release(tx, &id.to_string()).await?;
    tx.delete(WEBAUTHN_CREDENTIALS, doc! { "_id": uuid(id) })
        .await?;
    Ok(())
}

/// Delete the passkeys of `user_id` in the transaction that deletes the
/// account.
pub(super) async fn delete_user_passkeys_in_tx(tx: &mut Tx, user_id: Uuid) -> Result<(), TxError> {
    let of_user = doc! { "user_id": uuid(user_id) };
    for passkey in tx.list(WEBAUTHN_CREDENTIALS, of_user).await? {
        delete_passkey(tx, &passkey).await?;
    }
    Ok(())
}

/// Delete the passkeys of a deleted account, for the job `work`.
pub(crate) async fn delete_passkeys(db: &Db, user_id: Uuid, work: &Pending) -> Result<(), Error> {
    const DELETED: i64 = 50;
    loop {
        let passkeys = db.collection::<Document>(WEBAUTHN_CREDENTIALS);
        let found = passkeys.find(doc! { "user_id": uuid(user_id) });
        let found = found.limit(DELETED).projection(doc! { "_id": 1 }).await;
        let found = found.map_err(db_error)?.try_collect::<Vec<_>>().await;
        let found = found.map_err(db_error)?;
        if found.is_empty() {
            return Ok(());
        }
        transaction!(db, |tx| {
            work.require(tx).await?;
            for passkey in &found {
                let own = doc! { "_id": passkey.get("_id"), "user_id": uuid(user_id) };
                if let Some(passkey) = tx.find(WEBAUTHN_CREDENTIALS, own).await? {
                    delete_passkey(tx, &passkey).await?;
                }
            }
            Ok(())
        })?;
    }
}

impl FirestoreWebAuthnStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// Use the challenge with `filter`, if it is open at `now`.
    async fn consume(
        &self,
        filter: Document,
        kind: WebAuthnChallengeKind,
        now: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, Error> {
        transaction!(&self.db, |tx| {
            let Some(found) = tx.find(WEBAUTHN_CHALLENGES, filter.clone()).await? else {
                return Ok(None);
            };
            if !is_live_in(tx, &found).await? {
                return Ok(None);
            }
            let hash = found.text("_id")?;
            let mut challenge = challenge_from(&found)?;
            let open = challenge.consumed_at.is_none() && challenge.expires_at > now;
            if challenge.kind != kind || !open {
                return Ok(None);
            }
            let consumed = doc! { "$set": { "consumed_at": micros(now) } };
            tx.update(WEBAUTHN_CHALLENGES, hash, consumed).await?;
            challenge.consumed_at = Some(stored(now));
            Ok(Some(challenge))
        })
    }
}

/// Give the passkeys of an account the revision `rev`, a new random one: they
/// change in this transaction. Conflicts with the end of the account. Returns
/// whether there is one.
async fn passkeys_changed(tx: &mut Tx, user_id: Uuid, rev: Uuid) -> Result<bool, TxError> {
    let changed = doc! { "$set": { "passkeys_rev": uuid(rev) }, "$inc": { "rev": 1_i64 } };
    tx.update(USERS, uuid(user_id), changed).await
}

/// The revision of an account's passkeys, if there is the account.
fn revision(user: Option<Document>) -> Result<Option<Option<Uuid>>, Error> {
    user.map(|user| user.opt_uuid("passkeys_rev")).transpose()
}

fn passkey_document(id: Uuid, credential: &NewWebAuthnCredential) -> Document {
    doc! {
        "_id": uuid(id),
        "user_id": uuid(credential.account_id),
        "credential_id": bytes(&credential.credential_id),
        "public_key_cose": bytes(&credential.public_key_cose),
        "algorithm": credential.algorithm.cose_id(),
        "sign_count": i64::from(credential.sign_count),
        "transports": &credential.transports,
        "label": &credential.label,
        "passwordless": credential.passwordless,
        "backup_eligible": credential.backup_eligible,
        "backup_state": credential.backup_state,
        "created_at": micros(now()),
        "last_used_at": null,
    }
}

/// Give `user_id` the passkeys they had on another server, if the import
/// `created` the account: one that was there may have removed them.
pub(super) async fn insert_imported(
    tx: &mut Tx,
    user_id: Uuid,
    created: bool,
    passkeys: &[ImportedPasskey],
) -> Result<PasskeysImported, TxError> {
    let mut done = PasskeysImported::default();
    if passkeys.is_empty() {
        return Ok(done);
    }
    if !created {
        let of_user = doc! { "user_id": uuid(user_id) };
        let mut own = Vec::new();
        for passkey in tx.list(WEBAUTHN_CREDENTIALS, of_user).await? {
            own.push(passkey.bytes("credential_id")?);
        }
        let others = passkeys.iter().filter(|p| !own.contains(&p.credential_id));
        done.left_out = others.count();
        return Ok(done);
    }
    for passkey in passkeys {
        let name = URL_SAFE_NO_PAD.encode(&passkey.credential_id);
        let name = [name.as_str()];
        let value = passkey_value(&name);
        if value.owner_in(tx).await?.is_some() {
            done.elsewhere += 1;
            continue;
        }
        let id = Uuid::now_v7();
        let taken = || Error::invalid("credential_id", "this passkey is already registered");
        value.claim(tx, &id.to_string(), taken).await?;
        let document = passkey_document(id, &passkey.for_account(user_id));
        tx.insert_missing(WEBAUTHN_CREDENTIALS, document).await?;
        done.imported += 1;
    }
    if done.imported > 0 {
        passkeys_changed(tx, user_id, Uuid::new_v4()).await?;
    }
    Ok(done)
}

#[async_trait]
impl WebAuthnStore for FirestoreWebAuthnStore {
    #[tracing::instrument(skip(self, challenge))]
    async fn create_challenge(
        &self,
        challenge: &str,
        kind: WebAuthnChallengeKind,
        account_id: Option<Uuid>,
        org_id: Option<Uuid>,
        require_user_verification: bool,
        ttl: Duration,
    ) -> Result<WebAuthnChallenge, Error> {
        let at = now();
        let expires_at = at + ttl;
        let document = doc! {
            "_id": hash_challenge(challenge),
            "id": uuid(Uuid::now_v7()),
            "challenge": challenge,
            "kind": kind.as_str(),
            "user_id": account_id.map(uuid),
            "org_id": org_id.map(uuid),
            "require_user_verification": require_user_verification,
            "created_at": micros(at),
            "expires_at": micros(expires_at),
            "consumed_at": null,
            "ttl": date(expires_at + KEPT),
        };
        let created = challenge_from(&document)?;
        let taken = || Error::Database("the challenge is taken".into());
        transaction!(&self.db, |tx| {
            if let Some(org_id) = org_id {
                require_org(tx, org_id).await?;
            }
            if let Some(user_id) = account_id {
                let user = tx.find(USERS, doc! { "_id": uuid(user_id) }).await?;
                user.ok_or_else(|| no_user(user_id))?;
            }
            tx.insert_new(WEBAUTHN_CHALLENGES, document.clone(), taken)
                .await
        })?;
        Ok(created)
    }

    #[tracing::instrument(skip(self))]
    async fn consume_challenge(
        &self,
        challenge_id: Uuid,
        kind: WebAuthnChallengeKind,
        now: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, Error> {
        let own = doc! { "id": uuid(challenge_id) };
        self.consume(own, kind, now).await
    }

    #[tracing::instrument(skip(self, challenge))]
    async fn consume_challenge_by_value(
        &self,
        challenge: &str,
        kind: WebAuthnChallengeKind,
        now: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, Error> {
        let own = doc! { "_id": hash_challenge(challenge) };
        self.consume(own, kind, now).await
    }

    #[tracing::instrument(skip(self))]
    async fn purge_expired_challenges(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        purge(&self.db, WEBAUTHN_CHALLENGES, before).await
    }

    #[tracing::instrument(skip_all, fields(account_id = %credential.account_id))]
    async fn create_credential(
        &self,
        credential: NewWebAuthnCredential,
    ) -> Result<WebAuthnCredential, Error> {
        let (id, rev, user_id) = (Uuid::now_v7(), Uuid::new_v4(), credential.account_id);
        let document = passkey_document(id, &credential);
        let created = credential_from(&document)?;
        let name = URL_SAFE_NO_PAD.encode(&credential.credential_id);
        let taken = || Error::invalid("credential_id", "this passkey is already registered");
        transaction!(&self.db, |tx| {
            if !passkeys_changed(tx, user_id, rev).await? {
                return Err(no_user(user_id).into());
            }
            passkey_value(&[&name])
                .claim(tx, &id.to_string(), taken)
                .await?;
            tx.insert_missing(WEBAUTHN_CREDENTIALS, document.clone())
                .await
        })?;
        Ok(created)
    }

    #[tracing::instrument(skip(self))]
    async fn get_credential_by_id(&self, id: Uuid) -> Result<Option<WebAuthnCredential>, Error> {
        let found = self.db.authorizing_read(WEBAUTHN_CREDENTIALS, uuid(id));
        let found = live(&self.db, found.await?).await?;
        found.as_ref().map(credential_from).transpose()
    }

    #[tracing::instrument(skip_all)]
    async fn get_credential_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<WebAuthnCredential>, Error> {
        let name = URL_SAFE_NO_PAD.encode(credential_id);
        let found = passkey_value(&[&name])
            .find(&self.db, WEBAUTHN_CREDENTIALS, |passkey| {
                Ok(passkey.bytes("credential_id")? == credential_id)
            })
            .await?;
        let found = live(&self.db, found).await?;
        found.as_ref().map(credential_from).transpose()
    }

    /// Whether an account has a passkey decides what it is asked for, so the
    /// list is current: they did not change since they were read.
    #[tracing::instrument(skip(self))]
    async fn list_credentials_for_account(
        &self,
        account_id: Uuid,
    ) -> Result<Vec<WebAuthnCredential>, Error> {
        const ATTEMPTS: u32 = 5;
        for attempt in 1..=ATTEMPTS {
            let (before, found) = transaction!(&self.db, |tx| {
                let user = tx.find(USERS, doc! { "_id": uuid(account_id) }).await?;
                let rev = revision(user)?;
                if rev.is_none() {
                    return Ok((None, Vec::new()));
                }
                let own = doc! { "user_id": uuid(account_id) };
                let found = tx.list(WEBAUTHN_CREDENTIALS, own).await?;
                Ok((rev, found))
            })?;
            let user = self.db.authorizing_read(USERS, uuid(account_id)).await?;
            if revision(user)? == before {
                if before.is_none() {
                    return Ok(Vec::new());
                }
                let passkeys: Result<Vec<_>, _> = found.iter().map(credential_from).collect();
                let mut passkeys = passkeys?;
                passkeys.sort_by_key(|passkey| (passkey.created_at, passkey.id));
                return Ok(passkeys);
            }
            backoff(attempt).await;
        }
        Err(Error::Database(
            "the passkeys changed at every attempt to read them".into(),
        ))
    }

    #[tracing::instrument(skip(self))]
    async fn update_credential_usage(
        &self,
        id: Uuid,
        new_sign_count: u32,
        backup_eligible: bool,
        backup_state: bool,
        used_at: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let used = doc! {
            "$set": {
                "sign_count": i64::from(new_sign_count),
                "backup_eligible": backup_eligible,
                "backup_state": backup_state,
                "last_used_at": micros(used_at),
            },
            // Always modifies the document so a 0 -> 0 update with identical
            // fields still conflicts with a concurrent counter advance or
            // deletion.
            "$inc": { "rev": 1_i64 },
        };
        transaction!(&self.db, |tx| {
            let own = doc! { "_id": uuid(id) };
            let Some(found) = tx.find(WEBAUTHN_CREDENTIALS, own).await? else {
                return Ok(false);
            };
            let user = doc! { "_id": found.get("user_id") };
            if tx.find(USERS, user).await?.is_none() {
                return Ok(false);
            }
            // One that does not count always says 0.
            let known = found.count("sign_count")?;
            if new_sign_count <= known && (known, new_sign_count) != (0, 0) {
                return Ok(false);
            }
            tx.update(WEBAUTHN_CREDENTIALS, uuid(id), used.clone())
                .await
        })
    }

    #[tracing::instrument(skip(self))]
    async fn delete_credential(&self, account_id: Uuid, id: Uuid) -> Result<bool, Error> {
        let own = doc! { "_id": uuid(id), "user_id": uuid(account_id) };
        let rev = Uuid::new_v4();
        transaction!(&self.db, |tx| {
            let Some(found) = tx.find(WEBAUTHN_CREDENTIALS, own.clone()).await? else {
                return Ok(false);
            };
            if !passkeys_changed(tx, account_id, rev).await? {
                return Ok(false);
            }
            delete_passkey(tx, &found).await?;
            end_sign_ins(tx, account_id).await?;
            Ok(true)
        })
    }
}
