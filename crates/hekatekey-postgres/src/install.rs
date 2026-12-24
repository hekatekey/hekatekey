//! One-time initialization of a Hekatekey database — what `hekatekey init`
//! runs after migrating.
//!
//! In ONE transaction: the first platform operator (a user with a password,
//! granted operator rights), the first organization (owned by that user),
//! the global settings document, the sealed root key, what the seed file
//! provisions besides ([`Provisioning`]: more organizations, accounts and
//! memberships, resources, OAuth clients and their policies), and the
//! installation marker. Either all of it exists afterwards or none of it does, so a
//! crash half-way leaves a database `init` can simply be run against again.
//!
//! Initialization only ever runs against an empty database. A database that
//! already has the marker is reported as [`InitOutcome::AlreadyInitialized`]
//! and left untouched; one that has users but no marker is refused, because
//! "which of these existing accounts is the operator" is not a question
//! this function can answer.

use hekatekey_core::Error;
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use uuid::Uuid;

use hekatekey_identity::authorization::ResourceServer;
use hekatekey_identity::oauth_client::NewOAuthClient;
use hekatekey_identity::role::Role;
use hekatekey_identity::seal::SealedRootKey;

use crate::oidc_store::StoredClientPolicy;
use crate::provision::{
    create_account_with_organization_in, insert_active_membership, insert_user, NewAccount,
};
use crate::schema::SCHEMA_VERSION;
use crate::settings_store::{put_in, SettingsScope};

/// Serializes concurrent `init` runs (`WSINIT` in ASCII).
const INIT_LOCK_KEY: i64 = 0x5753_494E_4954;

/// Everything initialization writes.
pub struct Installation<'a> {
    /// The first operator's account (password already hashed).
    pub operator: NewAccount<'a>,
    pub organization_name: &'a str,
    /// A fixed id for the first organization; a fresh one otherwise.
    pub organization_id: Option<Uuid>,
    /// The global settings document, already validated by the caller.
    pub settings: serde_json::Value,
    /// The root key, already wrapped by a key provider.
    pub seal: SealedRootKey,
    /// Everything else the seed provisions, already validated.
    pub provisioning: Provisioning<'a>,
}

/// What a seed file provisions besides the operator and the first
/// organization. Validated by the caller; written here in the same
/// transaction.
#[derive(Default)]
pub struct Provisioning<'a> {
    /// More organizations, created empty (members come from `memberships`).
    pub organizations: Vec<(Uuid, &'a str)>,
    /// More accounts (passwords already hashed).
    pub accounts: Vec<NewAccount<'a>>,
    /// `(organization, email, role)`: the email is the operator's or one of
    /// `accounts`, already normalized. The operator already owns the first
    /// organization.
    pub memberships: Vec<(Uuid, &'a str, Role)>,
    pub resources: Vec<ResourceServer>,
    pub clients: Vec<(NewOAuthClient, StoredClientPolicy)>,
}

/// What [`initialize`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitOutcome {
    Initialized {
        operator_id: Uuid,
        org_id: Uuid,
    },
    /// The database was initialized before; nothing was written.
    AlreadyInitialized,
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// Whether the database has been initialized. `false` (not an error) when
/// the schema has not even been migrated yet.
pub async fn is_initialized(pool: &PgPool) -> Result<bool, Error> {
    let row = sqlx::query("SELECT to_regclass('hekatekey_installation') IS NOT NULL AS migrated")
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
    if !row.try_get::<bool, _>("migrated").map_err(db_err)? {
        return Ok(false);
    }
    let row = sqlx::query("SELECT EXISTS (SELECT 1 FROM hekatekey_installation) AS done")
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
    row.try_get::<bool, _>("done").map_err(db_err)
}

/// Initialize an empty, migrated database. See the module doc comment.
pub async fn initialize(pool: &PgPool, install: Installation<'_>) -> Result<InitOutcome, Error> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(INIT_LOCK_KEY)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM hekatekey_installation) AS done, \
                EXISTS (SELECT 1 FROM hekatekey_users) AS has_users",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    if row.try_get::<bool, _>("done").map_err(db_err)? {
        return Ok(InitOutcome::AlreadyInitialized);
    }
    if row.try_get::<bool, _>("has_users").map_err(db_err)? {
        return Err(Error::bad_request(
            "this database already has accounts but was never initialized; \
             initialize an empty database",
        ));
    }

    let (user, organization, _) = create_account_with_organization_in(
        &mut tx,
        &install.operator,
        install.organization_name,
        install.organization_id,
    )
    .await?;
    sqlx::query("INSERT INTO hekatekey_platform_admins (user_id) VALUES ($1)")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    provision_in(
        &mut tx,
        &install.provisioning,
        &install.operator,
        user.user_id,
    )
    .await?;
    put_in(&mut tx, SettingsScope::Global, &install.settings, None).await?;
    crate::seal_store::insert_in(&mut tx, &install.seal).await?;
    sqlx::query("INSERT INTO hekatekey_installation (id, schema_version) VALUES (1, $1)")
        .bind(SCHEMA_VERSION)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(InitOutcome::Initialized {
        operator_id: user.user_id,
        org_id: organization.org_id,
    })
}

async fn provision_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provisioning: &Provisioning<'_>,
    operator: &NewAccount<'_>,
    operator_id: Uuid,
) -> Result<(), Error> {
    for (org_id, name) in &provisioning.organizations {
        sqlx::query(
            "INSERT INTO hekatekey_organizations (org_id, name, timezone) VALUES ($1, $2, 'UTC')",
        )
        .bind(org_id)
        .bind(name)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            if matches!(&e, sqlx::Error::Database(d) if d.code().as_deref() == Some("23505")) {
                Error::bad_request(format!("organization id {org_id} is used twice"))
            } else {
                db_err(e)
            }
        })?;
    }
    let mut users: HashMap<&str, Uuid> = HashMap::new();
    users.insert(operator.email, operator_id);
    for account in &provisioning.accounts {
        let user = insert_user(tx, account).await?;
        users.insert(account.email, user.user_id);
    }
    for (org_id, email, role) in &provisioning.memberships {
        let user_id = users.get(email).ok_or_else(|| {
            Error::bad_request(format!(
                "{email} is neither the operator nor a seeded account"
            ))
        })?;
        insert_active_membership(tx, *org_id, *user_id, *role).await?;
    }
    for resource in &provisioning.resources {
        crate::authorization_store::insert_resource(&mut **tx, resource).await?;
    }
    for (client, policy) in &provisioning.clients {
        crate::oauth_client_store::insert_in(tx, client).await?;
        crate::oidc_store::put_client_policy(&mut **tx, &client.client_id, policy, None).await?;
    }
    Ok(())
}
