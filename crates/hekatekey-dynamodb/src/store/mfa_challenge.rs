use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::mfa_challenge::{
    is_challenge_open, FirstFactor, FirstStep, MfaChallenge, MfaChallengeStore,
    MAX_MFA_CHALLENGE_ATTEMPTS,
};
use hekatekey_identity::storage::MfaChallengeStorage;
use uuid::Uuid;

use super::now;
use crate::item::Item;
use crate::key::Key;
use crate::tx::{Expr, Tx};

store! {
    /// Sign-ins waiting for a second factor.
    DynamoMfaChallengeStore
}

fn challenge_key(challenge_id: Uuid) -> Key {
    Key::meta(format!("MFACH#{challenge_id}"))
}
fn token_key(token_hash: &str) -> Key {
    Key::meta(format!("MFATOKEN#{token_hash}"))
}

fn challenge_from(item: &Item) -> Result<MfaChallenge, Error> {
    Ok(MfaChallenge {
        challenge_id: item.uuid("challenge_id")?,
        user_id: item.uuid("user_id")?,
        org_id: item.uuid("org_id")?,
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
        failed_attempts: u32::try_from(item.int("failed_attempts")?).unwrap_or(0),
        consumed_at: item.opt_time("consumed_at")?,
        first_factor: FirstFactor::parse(item.str("first_factor")?)?,
        began_at: item.time("began_at")?,
        password_set_at: item.opt_time("password_set_at")?,
    })
}

#[async_trait]
impl MfaChallengeStore for DynamoMfaChallengeStore {
    async fn create_challenge(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        token_hash: &str,
        ttl: Duration,
        first: FirstStep,
    ) -> Result<MfaChallenge, Error> {
        let challenge_id = Uuid::now_v7();
        let created_at = now();
        let expires_at = created_at + ttl;
        let garbage_at = expires_at + Duration::days(1);
        let item = Item::new(challenge_key(challenge_id), "mfa_challenge")
            .with("challenge_id", challenge_id)
            .with("user_id", user_id)
            .with("org_id", org_id)
            .with("created_at", created_at)
            .with("expires_at", expires_at)
            .with("failed_attempts", 0)
            .with("first_factor", first.factor.as_str())
            .with("began_at", first.began_at)
            .with_opt("password_set_at", first.password_set_at)
            .with_ttl(garbage_at);
        let challenge = challenge_from(&item)?;
        let pointer = Item::new(token_key(token_hash), "mfa_token")
            .with("challenge_id", challenge_id)
            .with_ttl(garbage_at);
        let mut tx = Tx::new();
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, pointer, Some(Expr::absent()));
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("create MFA challenge"))?;
        Ok(challenge)
    }

    async fn find_open_challenge(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<MfaChallenge>, Error> {
        let Some(pointer) = self.table.get(token_key(token_hash)).await? else {
            return Ok(None);
        };
        let key = challenge_key(pointer.uuid("challenge_id")?);
        let Some(item) = self.table.get(key).await? else {
            return Ok(None);
        };
        let challenge = challenge_from(&item)?;
        Ok(is_challenge_open(&challenge, now).then_some(challenge))
    }

    async fn consume_challenge(
        &self,
        challenge_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let consumed = Expr::new("SET consumed_at = :now").value(":now", now);
        let open = Expr::new(
            "attribute_not_exists(consumed_at) AND expires_at > :now AND failed_attempts < :max",
        )
        .value(":max", i64::from(MAX_MFA_CHALLENGE_ATTEMPTS));
        let updated = self
            .table
            .update(challenge_key(challenge_id), consumed, Some(open));
        Ok(updated.await?.is_some())
    }

    /// Reaching the limit already closes the challenge, so marking it
    /// consumed can be a second write.
    async fn record_failed_attempt(&self, challenge_id: Uuid) -> Result<u32, Error> {
        let key = challenge_key(challenge_id);
        let failed = Expr::new("SET failed_attempts = failed_attempts + :one").value(":one", 1);
        let updated = self
            .table
            .update(key.clone(), failed, Some(Expr::exists()))
            .await?
            .ok_or_else(|| Error::not_found("MfaChallenge", challenge_id.to_string()))?;
        let count = u32::try_from(updated.int("failed_attempts")?).unwrap_or(u32::MAX);
        if count >= MAX_MFA_CHALLENGE_ATTEMPTS {
            let burned = Expr::new("SET consumed_at = if_not_exists(consumed_at, :now)")
                .value(":now", now());
            self.table.update(key, burned, Some(Expr::exists())).await?;
        }
        Ok(count)
    }
}

#[async_trait]
impl MfaChallengeStorage for DynamoMfaChallengeStore {
    /// DynamoDB deletes them.
    async fn purge_expired(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}
