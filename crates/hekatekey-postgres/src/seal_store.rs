//! The one stored [`SealedRootKey`] (`hekatekey_seal`). Written once, by
//! initialization; read at every unseal.

use hekatekey_core::Error;
use hekatekey_identity::seal::SealedRootKey;
use sqlx::{PgPool, Postgres, Row, Transaction};

pub struct PgSealStore {
    pool: PgPool,
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

impl PgSealStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The sealed root key, or `None` before initialization.
    pub async fn get(&self) -> Result<Option<SealedRootKey>, Error> {
        let row = sqlx::query(
            "SELECT provider, params, salt, nonce, wrapped_key, verifier \
             FROM hekatekey_seal WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(|row| {
            Ok(SealedRootKey {
                provider: row.try_get("provider").map_err(db_err)?,
                params: row.try_get("params").map_err(db_err)?,
                salt: row.try_get("salt").map_err(db_err)?,
                nonce: row.try_get("nonce").map_err(db_err)?,
                wrapped_key: row.try_get("wrapped_key").map_err(db_err)?,
                verifier: row.try_get("verifier").map_err(db_err)?,
            })
        })
        .transpose()
    }
}

/// Store the seal inside a caller's transaction. Fails if one exists.
pub(crate) async fn insert_in(
    tx: &mut Transaction<'_, Postgres>,
    sealed: &SealedRootKey,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO hekatekey_seal (id, provider, params, salt, nonce, wrapped_key, verifier) \
         VALUES (1, $1, $2, $3, $4, $5, $6)",
    )
    .bind(&sealed.provider)
    .bind(&sealed.params)
    .bind(&sealed.salt)
    .bind(&sealed.nonce)
    .bind(&sealed.wrapped_key)
    .bind(&sealed.verifier)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}
