//! Service accounts: the user a client acts as with `client_credentials`,
//! and the `realm-management` client whose roles let one administer the
//! realm.
//!
//! Service accounts have their own tables rather than rows among the
//! accounts and members: what signs in, resets a password, invites, emails,
//! provisions (SCIM) or counts members reads those, and never finds one.
//! They share the roles and groups, which [`crate::keycloak_store`] expands
//! for both.

use std::collections::BTreeMap;

use hekatekey_core::Error;
use hekatekey_identity::keycloak_admin_roles::{
    broker_client_id, realm_management_client_id, AdminRole, BROKER, READ_TOKEN, REALM_MANAGEMENT,
};
use hekatekey_identity::keycloak_storage::ServiceAccount;
use hekatekey_identity::oauth_client::ClientMetadata;
use serde_json::json;
use sqlx::types::Json;
use sqlx::{PgConnection, PgExecutor, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::keycloak_store::{lock_client_names, own_client};

/// The schema (idempotent; run by [`crate::schema::migrate`]).
pub const MIGRATIONS: &str = r#"
-- The user a client acts as with client_credentials; gone with the client.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_service_accounts (
    user_id     UUID        PRIMARY KEY,
    org_id      UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    client_id   TEXT        NOT NULL UNIQUE REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    username    TEXT        NOT NULL,
    enabled     BOOLEAN     NOT NULL DEFAULT TRUE,
    first_name  TEXT,
    last_name   TEXT,
    attributes  JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, username)
);

-- Roles a service account holds directly.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_service_account_roles (
    user_id  UUID NOT NULL REFERENCES hekatekey_keycloak_service_accounts (user_id) ON DELETE CASCADE,
    role_id  UUID NOT NULL REFERENCES hekatekey_keycloak_roles (role_id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

CREATE INDEX IF NOT EXISTS hekatekey_keycloak_service_account_roles_role_idx
    ON hekatekey_keycloak_service_account_roles (role_id);

-- Groups a service account is a direct member of.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_service_account_groups (
    user_id   UUID NOT NULL REFERENCES hekatekey_keycloak_service_accounts (user_id) ON DELETE CASCADE,
    group_id  UUID NOT NULL REFERENCES hekatekey_groups (group_id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);

CREATE INDEX IF NOT EXISTS hekatekey_keycloak_service_account_groups_group_idx
    ON hekatekey_keycloak_service_account_groups (group_id);
"#;

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

const COLUMNS: &str =
    "user_id, client_id, username, enabled, first_name, last_name, attributes, created_at";

fn from_row(row: &sqlx::postgres::PgRow) -> Result<ServiceAccount, Error> {
    Ok(ServiceAccount {
        user_id: row.try_get("user_id").map_err(db_err)?,
        client_id: row.try_get("client_id").map_err(db_err)?,
        username: row.try_get("username").map_err(db_err)?,
        enabled: row.try_get("enabled").map_err(db_err)?,
        first_name: row.try_get("first_name").map_err(db_err)?,
        last_name: row.try_get("last_name").map_err(db_err)?,
        attributes: row.try_get("attributes").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
    })
}

pub(crate) async fn list<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
) -> Result<Vec<ServiceAccount>, Error> {
    sqlx::query(&format!(
        "SELECT {COLUMNS} FROM hekatekey_keycloak_service_accounts WHERE org_id = $1 ORDER BY username"
    ))
    .bind(org_id)
    .fetch_all(executor)
    .await
    .map_err(db_err)?
    .iter()
    .map(from_row)
    .collect()
}

pub(crate) async fn get<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<ServiceAccount>, Error> {
    sqlx::query(&format!(
        "SELECT {COLUMNS} FROM hekatekey_keycloak_service_accounts WHERE org_id = $1 AND user_id = $2"
    ))
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .map_err(db_err)?
    .as_ref()
    .map(from_row)
    .transpose()
}

pub(crate) async fn of_client<'e>(
    executor: impl PgExecutor<'e>,
    client_id: &str,
) -> Result<Option<ServiceAccount>, Error> {
    sqlx::query(&format!(
        "SELECT {COLUMNS} FROM hekatekey_keycloak_service_accounts WHERE client_id = $1"
    ))
    .bind(client_id)
    .fetch_optional(executor)
    .await
    .map_err(db_err)?
    .as_ref()
    .map(from_row)
    .transpose()
}

/// `false`: another service account of the realm has the username. A client
/// of another organization is not found.
pub(crate) async fn create<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
    account: &ServiceAccount,
) -> Result<bool, Error> {
    let result = sqlx::query_scalar(
        "WITH client AS ( \
             SELECT org_id, client_id FROM hekatekey_oauth_clients \
             WHERE org_id = $2 AND client_id = $3 \
         ), added AS ( \
             INSERT INTO hekatekey_keycloak_service_accounts \
                 (user_id, org_id, client_id, username, enabled, first_name, last_name, attributes, created_at) \
             SELECT $1::uuid, org_id, client_id, $4::text, $5::boolean, $6::text, $7::text, \
                    $8::jsonb, $9::timestamptz \
             FROM client ON CONFLICT (client_id) DO NOTHING \
         ) SELECT EXISTS (SELECT 1 FROM client)",
    )
    .bind(account.user_id)
    .bind(org_id)
    .bind(&account.client_id)
    .bind(&account.username)
    .bind(account.enabled)
    .bind(&account.first_name)
    .bind(&account.last_name)
    .bind(&account.attributes)
    .bind(account.created_at)
    .fetch_one(executor)
    .await;
    match result {
        Ok(true) => Ok(true),
        Ok(false) => Err(Error::not_found("Client", &account.client_id)),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Ok(false),
        Err(e) => Err(db_err(e)),
    }
}

pub(crate) async fn update<'e>(
    executor: impl PgExecutor<'e>,
    account: &ServiceAccount,
) -> Result<(), Error> {
    let result = sqlx::query(
        "UPDATE hekatekey_keycloak_service_accounts \
         SET username = $2, enabled = $3, first_name = $4, last_name = $5, attributes = $6 \
         WHERE user_id = $1",
    )
    .bind(account.user_id)
    .bind(&account.username)
    .bind(account.enabled)
    .bind(&account.first_name)
    .bind(&account.last_name)
    .bind(&account.attributes)
    .execute(executor)
    .await;
    match result {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(Error::Conflict(format!(
            "User {} already exists",
            account.username
        ))),
        Err(e) => Err(db_err(e)),
    }
}

pub(crate) async fn delete<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), Error> {
    sqlx::query(
        "DELETE FROM hekatekey_keycloak_service_accounts WHERE org_id = $1 AND user_id = $2",
    )
    .bind(org_id)
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(db_err)?;
    Ok(())
}

pub(crate) async fn groups<'e>(
    executor: impl PgExecutor<'e>,
    user_id: Uuid,
) -> Result<Vec<Uuid>, Error> {
    sqlx::query_scalar(
        "SELECT group_id FROM hekatekey_keycloak_service_account_groups WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_all(executor)
    .await
    .map_err(db_err)
}

pub(crate) async fn set_group<'e>(
    executor: impl PgExecutor<'e>,
    user_id: Uuid,
    group_id: Uuid,
    member: bool,
) -> Result<(), Error> {
    // Joining takes a group of the account's own organization.
    let found: bool = sqlx::query_scalar(if member {
        "WITH pair AS ( \
             SELECT a.user_id, g.group_id FROM hekatekey_keycloak_service_accounts a \
             JOIN hekatekey_groups g ON g.org_id = a.org_id \
             WHERE a.user_id = $1 AND g.group_id = $2 \
         ), added AS ( \
             INSERT INTO hekatekey_keycloak_service_account_groups (user_id, group_id) \
             SELECT user_id, group_id FROM pair ON CONFLICT DO NOTHING \
         ) SELECT EXISTS (SELECT 1 FROM pair)"
    } else {
        "WITH removed AS ( \
             DELETE FROM hekatekey_keycloak_service_account_groups \
             WHERE user_id = $1 AND group_id = $2 \
         ) SELECT TRUE"
    })
    .bind(user_id)
    .bind(group_id)
    .fetch_one(executor)
    .await
    .map_err(db_err)?;
    match found {
        true => Ok(()),
        false => Err(Error::not_found("Group", group_id.to_string())),
    }
}

/// A client that only holds roles, unless the realm has it: no grant and no
/// secret, as Keycloak's bearer-only ones.
async fn insert_roles_client(
    connection: &mut PgConnection,
    org_id: Uuid,
    client_id: &str,
    name: &str,
) -> Result<(), Error> {
    let metadata = ClientMetadata::from_json(&json!({
        "client_name": format!("${{client_{name}}}"),
        "grant_types": [],
        "response_types": [],
        "token_endpoint_auth_method": "client_secret_basic"
    }))
    .map_err(|e| Error::Internal(format!("the {name} client: {}", e.description)))?;
    sqlx::query(
        "INSERT INTO hekatekey_oauth_clients (client_id, org_id, source, metadata) \
         VALUES ($1, $2, 'admin', $3) ON CONFLICT DO NOTHING",
    )
    .bind(client_id)
    .bind(org_id)
    .bind(Json(&metadata))
    .execute(&mut *connection)
    .await
    .map_err(db_err)?;
    // The id was there already, as another organization's.
    own_client(&mut *connection, org_id, client_id).await?;
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_clients (org_id, keycloak_client_id, client_id) \
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(name)
    .bind(client_id)
    .execute(&mut *connection)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// The realm's `broker` client and its `read-token` role, made where missing.
/// A client an administrator already called so is the one.
pub(crate) async fn seed_broker(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
) -> Result<Uuid, Error> {
    lock_client_names(tx, org_id).await?;
    let connection: &mut PgConnection = tx;
    let named = "SELECT client_id FROM hekatekey_keycloak_clients \
                 WHERE org_id = $1 AND keycloak_client_id = $2";
    let known: Option<String> = sqlx::query_scalar(named)
        .bind(org_id)
        .bind(BROKER)
        .fetch_optional(&mut *connection)
        .await
        .map_err(db_err)?;
    let client_id = match known {
        Some(client_id) => client_id,
        None => {
            let client_id = broker_client_id(org_id);
            insert_roles_client(connection, org_id, &client_id, BROKER).await?;
            client_id
        }
    };
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_roles (role_id, org_id, client_id, name, description) \
         VALUES (gen_random_uuid(), $1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(&client_id)
    .bind(READ_TOKEN)
    .bind(format!("${{role_{READ_TOKEN}}}"))
    .execute(&mut *connection)
    .await
    .map_err(db_err)?;
    sqlx::query_scalar(
        "SELECT role_id FROM hekatekey_keycloak_roles \
         WHERE org_id = $1 AND client_id = $2 AND name = $3",
    )
    .bind(org_id)
    .bind(&client_id)
    .bind(READ_TOKEN)
    .fetch_one(&mut *connection)
    .await
    .map_err(db_err)
}

/// Give the realm its `realm-management` client, the roles and their
/// composites, whatever part of them is missing.
/// Returns the roles' ids by name.
pub(crate) async fn seed_realm_management(
    connection: &mut PgConnection,
    org_id: Uuid,
) -> Result<BTreeMap<&'static str, Uuid>, Error> {
    let client_id = realm_management_client_id(org_id);
    insert_roles_client(connection, org_id, &client_id, REALM_MANAGEMENT).await?;
    seed_admin_roles(connection, org_id).await.map_err(db_err)
}

/// Give each realm that has `realm-management` the admin roles it lacks:
/// those added since it was made.
pub(crate) async fn complete_admin_roles(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    let clients = "SELECT org_id, client_id FROM hekatekey_oauth_clients WHERE org_id IS NOT NULL";
    for row in sqlx::query(clients).fetch_all(&mut *connection).await? {
        let (org_id, client_id): (Uuid, String) = (row.try_get(0)?, row.try_get(1)?);
        if client_id == realm_management_client_id(org_id) {
            seed_admin_roles(connection, org_id).await?;
        }
    }
    Ok(())
}

async fn seed_admin_roles(
    connection: &mut PgConnection,
    org_id: Uuid,
) -> Result<BTreeMap<&'static str, Uuid>, sqlx::Error> {
    let client_id = realm_management_client_id(org_id);
    let mut ids = BTreeMap::new();
    let (mut role_ids, mut names, mut descriptions) = (Vec::new(), Vec::new(), Vec::new());
    let (mut parents, mut children) = (Vec::new(), Vec::new());
    for role in AdminRole::ALL {
        let id = role.id(org_id);
        ids.insert(role.name(), id);
        role_ids.push(id);
        names.push(role.name());
        descriptions.push(format!("${{role_{}}}", role.name()));
        for child in role.composites() {
            parents.push(id);
            children.push(child.id(org_id));
        }
    }
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_roles (role_id, org_id, client_id, name, description) \
         SELECT r.id, $1, $2, r.name, r.description \
         FROM unnest($3::uuid[], $4::text[], $5::text[]) AS r (id, name, description) \
         ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(&client_id)
    .bind(&role_ids)
    .bind(&names)
    .bind(&descriptions)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_role_composites (parent_id, child_id) \
         SELECT * FROM unnest($1::uuid[], $2::uuid[]) ON CONFLICT DO NOTHING",
    )
    .bind(&parents)
    .bind(&children)
    .execute(&mut *connection)
    .await?;
    Ok(ids)
}
