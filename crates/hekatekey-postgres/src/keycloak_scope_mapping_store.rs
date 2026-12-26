//! Role scope mappings: the roles a client, or a client scope, lets into
//! tokens (Keycloak's `/scope-mappings`).

use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::{MapperContainer, ScopeMappings};
use hekatekey_identity::role::normalize_role;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::keycloak_mapper_store::{columns, IN_CONTAINER};

/// The schema (idempotent; run by [`crate::schema::migrate`]).
pub const MIGRATIONS: &str = r#"
-- A role a client scope or a client lets into tokens. A membership role
-- (owner, admin, member, viewer) has no row of its own to point at.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_scope_mappings (
    org_id           UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    scope_id         UUID        REFERENCES hekatekey_keycloak_client_scopes (scope_id) ON DELETE CASCADE,
    client_id        TEXT        REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    role_id          UUID        REFERENCES hekatekey_keycloak_roles (role_id) ON DELETE CASCADE,
    membership_role  TEXT        CHECK (membership_role IN ('owner', 'admin', 'member', 'viewer')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT hekatekey_keycloak_scope_mappings_container
        CHECK ((scope_id IS NULL) <> (client_id IS NULL)),
    CONSTRAINT hekatekey_keycloak_scope_mappings_role
        CHECK ((role_id IS NULL) <> (membership_role IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_keycloak_scope_mappings_idx
    ON hekatekey_keycloak_scope_mappings
       ((coalesce(scope_id::text, client_id)), (coalesce(role_id::text, membership_role)));

CREATE INDEX IF NOT EXISTS hekatekey_keycloak_scope_mappings_scope_idx
    ON hekatekey_keycloak_scope_mappings (scope_id) WHERE scope_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS hekatekey_keycloak_scope_mappings_client_idx
    ON hekatekey_keycloak_scope_mappings (client_id) WHERE client_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS hekatekey_keycloak_scope_mappings_role_idx
    ON hekatekey_keycloak_scope_mappings (role_id) WHERE role_id IS NOT NULL;
"#;

fn db_err(e: sqlx::Error) -> Error {
    Error::Internal(format!("keycloak scope mappings: {e}"))
}

pub async fn of(
    pool: &PgPool,
    org_id: Uuid,
    container: &MapperContainer,
) -> Result<ScopeMappings, Error> {
    let (scope_id, client_id) = columns(container);
    let rows: Vec<(Option<Uuid>, Option<String>)> = sqlx::query_as(&format!(
        "SELECT role_id, membership_role FROM hekatekey_keycloak_scope_mappings \
         WHERE {IN_CONTAINER}"
    ))
    .bind(org_id)
    .bind(scope_id)
    .bind(client_id)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let mut mappings = ScopeMappings::default();
    for (role_id, membership) in rows {
        mappings.roles.extend(role_id);
        mappings
            .membership
            .extend(membership.as_deref().map(normalize_role));
    }
    Ok(mappings)
}

pub async fn change(
    pool: &PgPool,
    org_id: Uuid,
    container: &MapperContainer,
    mappings: &ScopeMappings,
    add: bool,
) -> Result<(), Error> {
    let mut connection = pool.acquire().await.map_err(db_err)?;
    if add {
        return add_in(&mut connection, org_id, container, mappings).await;
    }
    let (scope_id, client_id) = columns(container);
    sqlx::query(&format!(
        "DELETE FROM hekatekey_keycloak_scope_mappings \
         WHERE {IN_CONTAINER} AND (role_id = ANY($4) OR membership_role = ANY($5))"
    ))
    .bind(org_id)
    .bind(scope_id)
    .bind(client_id)
    .bind(&mappings.roles)
    .bind(names(mappings))
    .execute(&mut *connection)
    .await
    .map_err(db_err)?;
    Ok(())
}

fn names(mappings: &ScopeMappings) -> Vec<String> {
    let names = mappings.membership.iter();
    names.map(|role| role.as_str().to_string()).collect()
}

async fn add_in(
    connection: &mut PgConnection,
    org_id: Uuid,
    container: &MapperContainer,
    mappings: &ScopeMappings,
) -> Result<(), Error> {
    let (scope_id, client_id) = columns(container);
    // `r`: only roles of the organization.
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_scope_mappings \
             (org_id, scope_id, client_id, role_id, membership_role) \
         SELECT $1, $2, $3, r.role_id, NULL FROM hekatekey_keycloak_roles r \
         WHERE r.org_id = $1 AND r.role_id = ANY($4) \
         UNION ALL \
         SELECT $1, $2, $3, NULL, name FROM unnest($5::text[]) name \
         ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(scope_id)
    .bind(client_id)
    .bind(&mappings.roles)
    .bind(names(mappings))
    .execute(connection)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Make `mappings` the container's only ones, within the caller's
/// transaction.
pub(crate) async fn replace_in(
    connection: &mut PgConnection,
    org_id: Uuid,
    container: &MapperContainer,
    mappings: &ScopeMappings,
) -> Result<(), Error> {
    let (scope_id, client_id) = columns(container);
    sqlx::query(&format!(
        "DELETE FROM hekatekey_keycloak_scope_mappings WHERE {IN_CONTAINER}"
    ))
    .bind(org_id)
    .bind(scope_id)
    .bind(client_id)
    .execute(&mut *connection)
    .await
    .map_err(db_err)?;
    add_in(connection, org_id, container, mappings).await
}
