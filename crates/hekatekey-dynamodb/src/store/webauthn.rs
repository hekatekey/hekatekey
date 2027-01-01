//! WebAuthn Level 2 / Passkeys storage (`WebAuthnStore`) on DynamoDB.

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::webauthn::{
    hash_challenge, CoseAlgorithm, NewWebAuthnCredential, WebAuthnChallenge, WebAuthnChallengeKind,
    WebAuthnCredential, WebAuthnStore,
};
use uuid::Uuid;

use super::session::end_sign_ins;
use super::{lost_race, now, user_key, user_pk, MAX_RACES};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::tx::{backoff, Expr, Tx};
use crate::unique::Unique;

store! {
    /// WebAuthn credentials and single-use ceremony challenges.
    DynamoWebAuthnStore
}

fn challenge_key(id: Uuid) -> Key {
    Key::meta(format!("WACHALLENGE#{id}"))
}

fn challenge_hash_key(hash: &str) -> Key {
    Key::meta(format!("WACHASH#{hash}"))
}

fn credential_key(id: Uuid) -> Key {
    Key::meta(format!("WACRED#{id}"))
}

fn user_credential_key(account_id: Uuid, id: Uuid) -> Key {
    Key::new(user_pk(account_id), format!("WACRED#{id}"))
}

fn credential_id_sentinel<'a>(encoded: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "WEBAUTHN_CRED",
        value: encoded,
    }
}

fn challenge_from(item: &Item) -> Result<WebAuthnChallenge, Error> {
    let kind = WebAuthnChallengeKind::parse(item.str("kind")?)
        .ok_or_else(|| Error::Database("unknown webauthn challenge kind".to_string()))?;
    Ok(WebAuthnChallenge {
        id: item.uuid("challenge_id")?,
        challenge: item.str("challenge")?.to_string(),
        kind,
        account_id: item.opt_uuid("account_id")?,
        org_id: item.opt_uuid("org_id")?,
        require_user_verification: item.flag("require_uv")?,
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
        consumed_at: item.opt_time("consumed_at")?,
    })
}

fn credential_from(item: &Item) -> Result<WebAuthnCredential, Error> {
    let alg = CoseAlgorithm::from_cose_id(item.int("cose_alg")?)
        .ok_or_else(|| Error::Database("unknown webauthn COSE algorithm".to_string()))?;
    Ok(WebAuthnCredential {
        id: item.uuid("cred_uuid")?,
        account_id: item.uuid("account_id")?,
        credential_id: item.bytes("credential_id")?.to_vec(),
        public_key_cose: item.bytes("public_key_cose")?.to_vec(),
        algorithm: alg,
        sign_count: item.int("sign_count")? as u32,
        transports: item.strings("transports")?,
        label: item.str("label")?.to_string(),
        // Absent: registered here, before there was another kind.
        passwordless: item.opt_bool("passwordless")?.unwrap_or(true),
        backup_eligible: item.flag("backup_eligible")?,
        backup_state: item.flag("backup_state")?,
        created_at: item.time("created_at")?,
        last_used_at: item.opt_time("last_used_at")?,
    })
}

#[async_trait]
impl WebAuthnStore for DynamoWebAuthnStore {
    async fn create_challenge(
        &self,
        challenge: &str,
        kind: WebAuthnChallengeKind,
        account_id: Option<Uuid>,
        org_id: Option<Uuid>,
        require_user_verification: bool,
        ttl: Duration,
    ) -> Result<WebAuthnChallenge, Error> {
        let id = Uuid::now_v7();
        let created_at = now();
        let expires_at = created_at + ttl;
        let hash = hash_challenge(challenge);
        let item = Item::new(challenge_key(id), "webauthn_challenge")
            .with("challenge_id", id)
            .with("challenge", challenge)
            .with("challenge_hash", hash.as_str())
            .with("kind", kind.as_str())
            .with_opt("account_id", account_id)
            .with_opt("org_id", org_id)
            .with("require_uv", require_user_verification)
            .with("created_at", created_at)
            .with("expires_at", expires_at)
            .with_ttl(expires_at + Duration::days(1));
        let ptr = Item::new(challenge_hash_key(&hash), "webauthn_challenge_hash")
            .with("challenge_id", id)
            .with_ttl(expires_at + Duration::days(1));
        let built = challenge_from(&item)?;
        let mut tx = Tx::new();
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, ptr, Some(Expr::absent()));
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("create webauthn challenge"))?;
        Ok(built)
    }

    async fn consume_challenge(
        &self,
        challenge_id: Uuid,
        kind: WebAuthnChallengeKind,
        now_ts: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, Error> {
        let update = Expr::new("SET consumed_at = :now, v = v + :one")
            .value(":now", now_ts)
            .value(":one", 1);
        let cond = Expr::exists()
            .and("attribute_not_exists(consumed_at)")
            .and("#kind = :kind")
            .and("expires_at > :now")
            .name("#kind", "kind")
            .value(":kind", kind.as_str())
            .value(":now", now_ts);
        let updated = self
            .table
            .update(challenge_key(challenge_id), update, Some(cond))
            .await?;
        updated.as_ref().map(challenge_from).transpose()
    }

    async fn consume_challenge_by_value(
        &self,
        challenge: &str,
        kind: WebAuthnChallengeKind,
        now_ts: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, Error> {
        let hash = hash_challenge(challenge);
        let Some(ptr) = self.table.get(challenge_hash_key(&hash)).await? else {
            return Ok(None);
        };
        let challenge_id = ptr.uuid("challenge_id")?;
        self.consume_challenge(challenge_id, kind, now_ts).await
    }

    async fn purge_expired_challenges(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }

    async fn create_credential(
        &self,
        credential: NewWebAuthnCredential,
    ) -> Result<WebAuthnCredential, Error> {
        let id = Uuid::now_v7();
        let created_at = now();
        let encoded_id = URL_SAFE_NO_PAD.encode(&credential.credential_id);
        let cred_hash = hashed(&[&encoded_id]);
        let item = Item::new(credential_key(id), "webauthn_credential")
            .with("cred_uuid", id)
            .with("account_id", credential.account_id)
            .with("credential_id", credential.credential_id.as_slice())
            .with("cred_id_b64", encoded_id.as_str())
            .with("cred_hash", cred_hash.as_str())
            .with("public_key_cose", credential.public_key_cose.as_slice())
            .with("cose_alg", credential.algorithm.cose_id())
            .with("sign_count", i64::from(credential.sign_count))
            .with("transports", credential.transports.as_slice())
            .with("label", credential.label.as_str())
            .with("passwordless", credential.passwordless)
            .with("backup_eligible", credential.backup_eligible)
            .with("backup_state", credential.backup_state)
            .with("created_at", created_at);
        let ptr = Item::new(
            user_credential_key(credential.account_id, id),
            "user_webauthn_credential",
        )
        .with("cred_uuid", id);
        let built = credential_from(&item)?;
        let mut tx = Tx::new();
        let user_check = tx.check(&self.table, user_key(credential.account_id), Expr::exists());
        let claim =
            credential_id_sentinel(&[&encoded_id]).claim(&self.table, &mut tx, &id.to_string());
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, ptr, None);
        match self.table.commit(tx).await {
            Ok(()) => Ok(built),
            Err(e) if e.failed_at(claim) => Err(Error::invalid(
                "credential_id",
                "this passkey credential is already registered",
            )),
            Err(e) if e.failed_at(user_check) => {
                Err(Error::not_found("User", credential.account_id.to_string()))
            }
            Err(e) => Err(e.unexpected("create webauthn credential")),
        }
    }

    async fn get_credential_by_id(&self, id: Uuid) -> Result<Option<WebAuthnCredential>, Error> {
        let found = self.table.get(credential_key(id)).await?;
        found.as_ref().map(credential_from).transpose()
    }

    async fn get_credential_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<WebAuthnCredential>, Error> {
        let encoded = URL_SAFE_NO_PAD.encode(credential_id);
        let Some(owner) = credential_id_sentinel(&[&encoded])
            .owner(&self.table)
            .await?
        else {
            return Ok(None);
        };
        let id = Uuid::parse_str(&owner)
            .map_err(|_| Error::Database("webauthn sentinel owner is not a uuid".to_string()))?;
        self.get_credential_by_id(id).await
    }

    async fn list_credentials_for_account(
        &self,
        account_id: Uuid,
    ) -> Result<Vec<WebAuthnCredential>, Error> {
        let ptrs = self.table.query(&user_pk(account_id), "WACRED#").await?;
        let keys: Vec<Key> = ptrs
            .iter()
            .map(|p| Ok(credential_key(p.uuid("cred_uuid")?)))
            .collect::<Result<_, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut creds = items
            .into_iter()
            .flatten()
            .map(|item| credential_from(&item))
            .collect::<Result<Vec<_>, _>>()?;
        creds.sort_by_key(|a| (a.created_at, a.id));
        Ok(creds)
    }

    async fn update_credential_usage(
        &self,
        id: Uuid,
        new_sign_count: u32,
        backup_eligible: bool,
        backup_state: bool,
        used_at: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let update = Expr::new(
            "SET sign_count = :sc, backup_eligible = :be, backup_state = :bs, \
             last_used_at = :used, v = v + :one",
        )
        .value(":sc", i64::from(new_sign_count))
        .value(":be", backup_eligible)
        .value(":bs", backup_state)
        .value(":used", used_at)
        .value(":one", 1);
        let cond = if new_sign_count == 0 {
            Expr::exists()
                .and("sign_count = :zero")
                .value(":zero", 0_i64)
        } else {
            Expr::exists()
                .and("sign_count < :new_sc")
                .value(":new_sc", i64::from(new_sign_count))
        };
        Ok(self
            .table
            .update(credential_key(id), update, Some(cond))
            .await?
            .is_some())
    }

    async fn delete_credential(&self, account_id: Uuid, id: Uuid) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let Some(item) = self.table.get(credential_key(id)).await? else {
                return Ok(false);
            };
            if item.uuid("account_id")? != account_id {
                return Ok(false);
            }
            let encoded = item.str("cred_id_b64")?.to_string();
            let mut tx = Tx::new();
            let del = tx.delete(
                &self.table,
                credential_key(id),
                Some(Expr::at_revision(item.revision()?)),
            );
            tx.delete(&self.table, user_credential_key(account_id, id), None);
            credential_id_sentinel(&[&encoded]).release(&self.table, &mut tx, &id.to_string());
            let _ = end_sign_ins(&self.table, &mut tx, user_key(account_id)).await?;
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(del) => backoff(attempt).await,
                Err(crate::TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("delete webauthn credential")),
            }
        }
        Err(lost_race("delete_credential"))
    }
}
