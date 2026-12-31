//! The Keycloak data model: every `hekatekey_keycloak_*` table, owned here
//! and nowhere else. Both the realm-export importer
//! ([`crate::keycloak_import`]) and the Keycloak-compatible Admin REST API
//! and realm routes (`hekatekey_server::keycloak`) read and write these.
//!
//! - **Clients.** Every Keycloak-facing client is a Hekatekey OAuth client
//!   with a `wsc_` id; its Keycloak `clientId` is kept here, unique per
//!   organization (the realm). The realm routes accept the Keycloak
//!   `clientId` wherever a `client_id` goes.
//! - **Roles.** Hekatekey's own membership roles (owner, admin, member,
//!   viewer) are realm roles by themselves; these tables add the realm
//!   roles and client roles an administrator defines or an import brings,
//!   their composites, and who holds them (a member directly, or through a
//!   group). [`role_claims`] expands them for `realm_access` /
//!   `resource_access`.
//! - **Service accounts** live in [`crate::keycloak_service_account_store`]
//!   and hold these roles and groups as members do.
//! - **Attributes.** Keycloak's free-form `attributes` of users and groups.
//! - **User notBefore.** A member's token clock, stored beside their
//!   attributes so replacing those does not clear it.
//! - **Client extras.** The parts of a Keycloak client representation
//!   client metadata has no field for.
//!
//! Every row is scoped to one organization and goes with it, with its
//! client, with the group or with the membership it hangs on.

use std::collections::{HashMap, HashSet};

use hekatekey_core::Error;
use hekatekey_identity::keycloak_default_roles::default_role_id;
pub use hekatekey_identity::keycloak_storage::RoleClaims;
use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::keycloak_default_role_store::held_default_role;

/// The schema (idempotent; run by [`crate::schema::migrate`]).
pub const MIGRATIONS: &str = r#"
-- A Hekatekey client's Keycloak clientId, per organization (the realm).
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_clients (
    org_id              UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    keycloak_client_id  TEXT        NOT NULL,
    client_id           TEXT        NOT NULL REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, keycloak_client_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_keycloak_clients_client_id_idx
    ON hekatekey_keycloak_clients (client_id);

-- A realm role (client_id NULL) or client role.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_roles (
    role_id      UUID        PRIMARY KEY,
    org_id       UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    client_id    TEXT        REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    name         TEXT        NOT NULL,
    description  TEXT,
    attributes   JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_keycloak_roles_name_idx
    ON hekatekey_keycloak_roles (org_id, coalesce(client_id, ''), name);

-- Composite roles: holding parent_id grants child_id too.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_role_composites (
    parent_id  UUID NOT NULL REFERENCES hekatekey_keycloak_roles (role_id) ON DELETE CASCADE,
    child_id   UUID NOT NULL REFERENCES hekatekey_keycloak_roles (role_id) ON DELETE CASCADE,
    PRIMARY KEY (parent_id, child_id)
);

-- Roles held by a member directly; gone with the membership.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_user_roles (
    org_id   UUID NOT NULL,
    user_id  UUID NOT NULL,
    role_id  UUID NOT NULL REFERENCES hekatekey_keycloak_roles (role_id) ON DELETE CASCADE,
    PRIMARY KEY (org_id, user_id, role_id),
    FOREIGN KEY (org_id, user_id) REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE
);

-- Roles every member of a group (or of one of its subgroups) holds.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_group_roles (
    group_id  UUID NOT NULL REFERENCES hekatekey_groups (group_id) ON DELETE CASCADE,
    role_id   UUID NOT NULL REFERENCES hekatekey_keycloak_roles (role_id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, role_id)
);

-- A member's Keycloak `attributes` (name to list of values).
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_user_attributes (
    org_id      UUID  NOT NULL,
    user_id     UUID  NOT NULL,
    attributes  JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (org_id, user_id),
    FOREIGN KEY (org_id, user_id) REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE
);

-- A member's Keycloak `notBefore`, in epoch seconds. Absent means 0.
-- Not an attribute: replacing attributes must not clear it.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_user_not_before (
    org_id      UUID    NOT NULL,
    user_id     UUID    NOT NULL,
    not_before  INTEGER NOT NULL,
    PRIMARY KEY (org_id, user_id),
    FOREIGN KEY (org_id, user_id) REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE
);

-- A group's Keycloak `attributes` (name to list of values) and optional description.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_group_attributes (
    group_id    UUID  PRIMARY KEY REFERENCES hekatekey_groups (group_id) ON DELETE CASCADE,
    attributes  JSONB NOT NULL DEFAULT '{}'::jsonb,
    description TEXT
);

ALTER TABLE hekatekey_keycloak_group_attributes
    ADD COLUMN IF NOT EXISTS description TEXT;

-- What a Keycloak ClientRepresentation carries that client metadata has
-- no field for (webOrigins, rootUrl, description, attributes, ...).
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_client_extras (
    client_id  TEXT  PRIMARY KEY REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    extras     JSONB NOT NULL DEFAULT '{}'::jsonb
);

-- An account an import wrote, found again by username on a re-run.
-- imported_hash_sha256 fingerprints the password hash the import wrote, so
-- a re-run never overwrites a password changed since. owned: the import
-- created the account (false: an account with that email existed and only
-- joined the organization).
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_users (
    org_id                UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    user_id               UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    keycloak_id           TEXT,
    username              TEXT        NOT NULL,
    first_name            TEXT,
    last_name             TEXT,
    owned                 BOOLEAN     NOT NULL,
    imported_hash_sha256  TEXT,
    imported_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_keycloak_users_username_idx
    ON hekatekey_keycloak_users (org_id, username);
"#;

fn db_err(e: sqlx::Error) -> Error {
    Error::Internal(format!("keycloak store: {e}"))
}

/// The Hekatekey client id of the client whose Keycloak `clientId` is
/// `keycloak_client_id` in organization (realm) `org_id`.
pub async fn hekatekey_client_id<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
    keycloak_client_id: &str,
) -> Result<Option<String>, Error> {
    sqlx::query_scalar(
        "SELECT client_id FROM hekatekey_keycloak_clients WHERE org_id = $1 AND keycloak_client_id = $2",
    )
    .bind(org_id)
    .bind(keycloak_client_id)
    .fetch_optional(executor)
    .await
    .map_err(db_err)
}

/// Hekatekey client id to Keycloak `clientId`, for every client of the
/// organization that has one.
pub async fn keycloak_client_ids<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
) -> Result<HashMap<String, String>, Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT client_id, keycloak_client_id FROM hekatekey_keycloak_clients WHERE org_id = $1",
    )
    .bind(org_id)
    .fetch_all(executor)
    .await
    .map_err(db_err)?;
    Ok(rows.into_iter().collect())
}

/// Record (or move) the Keycloak `clientId` of Hekatekey client `client_id`.
/// `Ok(false)`: another client of the organization, a SAML one included,
/// already has it. A client of another organization is not found.
pub async fn set_keycloak_client_id(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    keycloak_client_id: &str,
    client_id: &str,
) -> Result<bool, Error> {
    lock_client_names(tx, org_id).await?;
    own_client(&mut **tx, org_id, client_id).await?;
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS ( \
            SELECT 1 FROM hekatekey_saml_service_providers \
             WHERE org_id = $1 AND entity_id = $2 \
         ) OR EXISTS ( \
            SELECT 1 FROM hekatekey_keycloak_clients \
             WHERE org_id = $1 AND keycloak_client_id = $2 AND client_id <> $3 \
         ) OR EXISTS ( \
            SELECT 1 FROM hekatekey_oauth_clients c \
             WHERE c.org_id = $1 AND c.client_id = $2 AND c.client_id <> $3 \
               AND NOT EXISTS ( \
                   SELECT 1 FROM hekatekey_keycloak_clients k WHERE k.client_id = c.client_id \
               ) \
         )",
    )
    .bind(org_id)
    .bind(keycloak_client_id)
    .bind(client_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if taken {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_clients (org_id, keycloak_client_id, client_id) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (client_id) DO UPDATE SET keycloak_client_id = EXCLUDED.keycloak_client_id",
    )
    .bind(org_id)
    .bind(keycloak_client_id)
    .bind(client_id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(true)
}

/// Not found unless `client_id` is an OAuth client of the organization.
pub(crate) async fn own_client<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
    client_id: &str,
) -> Result<(), Error> {
    let own: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM hekatekey_oauth_clients WHERE org_id = $1 AND client_id = $2)",
    )
    .bind(org_id)
    .bind(client_id)
    .fetch_one(executor)
    .await
    .map_err(db_err)?;
    match own {
        true => Ok(()),
        false => Err(Error::not_found("Client", client_id)),
    }
}

/// Serialize the writes that name an organization's clients: an OAuth client
/// and a SAML one cannot share a name, which spans two tables, so no index
/// can hold it.
pub(crate) async fn lock_client_names(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
) -> Result<(), Error> {
    lock_names(tx, "client", org_id).await
}

/// Serialize the writes that name what `kind` says of an organization, where
/// the names span tables.
pub(crate) async fn lock_names(
    tx: &mut Transaction<'_, Postgres>,
    kind: &str,
    org_id: Uuid,
) -> Result<(), Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("hekatekey-{kind}-names:{org_id}"))
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// `held`: the roles member or service account `$2` holds in organization
/// `$1`, directly, through their groups and those groups' parents, and
/// through composites. `$3` is the realm's default role.
const HELD: &str = concat!(
    "WITH RECURSIVE own_groups AS ( \
         SELECT group_id FROM hekatekey_group_members WHERE org_id = $1 AND user_id = $2 \
         UNION \
         SELECT sg.group_id FROM hekatekey_keycloak_service_account_groups sg \
         JOIN hekatekey_groups g USING (group_id) WHERE g.org_id = $1 AND sg.user_id = $2 \
     ), groups AS ( \
         SELECT group_id FROM own_groups \
         UNION \
         SELECT g.parent_group_id FROM hekatekey_groups g JOIN groups ON g.group_id = groups.group_id \
         WHERE g.parent_group_id IS NOT NULL \
     ), direct AS ( \
         SELECT role_id FROM hekatekey_keycloak_user_roles WHERE org_id = $1 AND user_id = $2 \
         UNION \
         SELECT role_id FROM hekatekey_keycloak_service_account_roles WHERE user_id = $2 \
         UNION \
         SELECT gr.role_id FROM hekatekey_keycloak_group_roles gr JOIN groups USING (group_id) \
         UNION ",
    held_default_role!(),
    " ), held AS ( \
         SELECT role_id FROM direct \
         UNION \
         SELECT c.child_id FROM hekatekey_keycloak_role_composites c JOIN held ON held.role_id = c.parent_id \
     )"
);

/// The ids of the roles `user_id` holds in organization `org_id`.
pub async fn effective_roles(
    pool: &PgPool,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<HashSet<Uuid>, Error> {
    let ids: Vec<Uuid> = sqlx::query_scalar(&format!(
        "{HELD} SELECT role_id FROM held JOIN hekatekey_keycloak_roles r USING (role_id) \
         WHERE r.org_id = $1"
    ))
    .bind(org_id)
    .bind(user_id)
    .bind(default_role_id(org_id))
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    Ok(ids.into_iter().collect())
}

/// The roles `user_id` holds in organization `org_id` ([`RoleClaims`]).
pub async fn role_claims(pool: &PgPool, org_id: Uuid, user_id: Uuid) -> Result<RoleClaims, Error> {
    // `RoleResolveUtil.addToToken` drops a role whose OAuth client is missing
    // or disabled. A realm role and a SAML role have no `client_id`.
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(&format!(
        "{HELD} SELECT DISTINCT r.name, coalesce(kc.keycloak_client_id, sp.entity_id, r.client_id) \
         FROM held JOIN hekatekey_keycloak_roles r USING (role_id) \
         LEFT JOIN hekatekey_keycloak_clients kc ON kc.client_id = r.client_id \
         LEFT JOIN hekatekey_saml_service_providers sp ON sp.id = r.saml_client_id \
         LEFT JOIN hekatekey_oauth_clients oc ON oc.client_id = r.client_id \
         WHERE r.org_id = $1 AND (r.client_id IS NULL OR oc.enabled OR (r.client_id LIKE 'saml:%' AND coalesce(sp.enabled, true))) ORDER BY 1",
    ))
    .bind(org_id)
    .bind(user_id)
    .bind(default_role_id(org_id))
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let mut claims = RoleClaims::default();
    for (name, client) in rows {
        match client {
            None => claims.realm.push(name),
            Some(client) => claims.clients.entry(client).or_default().push(name),
        }
    }
    Ok(claims)
}

/// The Keycloak `clientId` Hekatekey client `client_id` has in organization
/// (realm) `org_id`, if any (imported or created through the Admin REST API).
pub async fn keycloak_client_id<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
    client_id: &str,
) -> Result<Option<String>, Error> {
    sqlx::query_scalar(
        "SELECT keycloak_client_id FROM hekatekey_keycloak_clients \
         WHERE org_id = $1 AND client_id = $2",
    )
    .bind(org_id)
    .bind(client_id)
    .fetch_optional(executor)
    .await
    .map_err(db_err)
}

/// The full paths (`/parent/child`, as Keycloak's group membership mapper
/// writes them with `full.path`) of the groups `user_id` is a direct member
/// of in organization `org_id`, sorted.
pub async fn group_paths(pool: &PgPool, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>, Error> {
    sqlx::query_scalar(
        "WITH RECURSIVE paths AS ( \
             SELECT group_id, parent_group_id, '/' || name AS path FROM hekatekey_groups \
             WHERE org_id = $1 AND parent_group_id IS NULL \
             UNION ALL \
             SELECT g.group_id, g.parent_group_id, paths.path || '/' || g.name \
             FROM hekatekey_groups g JOIN paths ON g.parent_group_id = paths.group_id \
         ) \
         SELECT paths.path FROM paths WHERE group_id IN ( \
             SELECT group_id FROM hekatekey_group_members WHERE org_id = $1 AND user_id = $2 \
             UNION \
             SELECT group_id FROM hekatekey_keycloak_service_account_groups WHERE user_id = $2 \
         ) ORDER BY 1",
    )
    .bind(org_id)
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(db_err)
}

/// What a client's `allowed-origins` comes from: its registered redirect
/// URIs and its policy's `webOrigins`.
pub async fn client_origin_sources(
    pool: &PgPool,
    client_id: &str,
) -> Result<(Vec<String>, Vec<String>), Error> {
    let row: Option<(Option<serde_json::Value>, Option<Vec<String>>)> = sqlx::query_as(
        "SELECT c.metadata -> 'redirect_uris', p.web_origins FROM hekatekey_oauth_clients c \
         LEFT JOIN hekatekey_oauth_client_policies p USING (client_id) WHERE c.client_id = $1",
    )
    .bind(client_id)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    let Some((redirects, web_origins)) = row else {
        return Ok((Vec::new(), Vec::new()));
    };
    let redirects = redirects
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    Ok((redirects, web_origins.unwrap_or_default()))
}
