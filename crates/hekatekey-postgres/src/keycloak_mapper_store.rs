//! Protocol mappers of client scopes and clients, and the two statements a
//! realm's token takes: what the client's tokens are made from
//! ([`token_configuration`]) and who they are about ([`token_subject`]).

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::keycloak_default_roles::default_role_id;
use hekatekey_identity::keycloak_storage::{
    MapperContainer, MapperWrite, RoleClaims, TokenConfiguration,
};
use hekatekey_identity::oauth_client::looks_like_client_id;
use hekatekey_identity::oidc::UserProfile;
use hekatekey_identity::protocol_mapper::{check_count, ProtocolMapper, Subject};
use serde::Deserialize;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::keycloak_default_role_store::held_default_role;
use crate::oidc_store::StoredProfile;

/// The schema (idempotent; run by [`crate::schema::migrate`]).
pub const MIGRATIONS: &str = r#"
-- A protocol mapper of a client scope or of a client: what it adds to the
-- tokens is config, by type (protocol_mapper).
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_protocol_mappers (
    mapper_id        UUID        PRIMARY KEY,
    org_id           UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    scope_id         UUID        REFERENCES hekatekey_keycloak_client_scopes (scope_id) ON DELETE CASCADE,
    client_id        TEXT        REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    name             TEXT        NOT NULL,
    protocol         TEXT        NOT NULL,
    protocol_mapper  TEXT        NOT NULL,
    config           JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT hekatekey_keycloak_protocol_mappers_container
        CHECK ((scope_id IS NULL) <> (client_id IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_keycloak_protocol_mappers_scope_idx
    ON hekatekey_keycloak_protocol_mappers (scope_id, protocol, name) WHERE scope_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_keycloak_protocol_mappers_client_idx
    ON hekatekey_keycloak_protocol_mappers (client_id, protocol, name) WHERE client_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS hekatekey_keycloak_protocol_mappers_org_idx
    ON hekatekey_keycloak_protocol_mappers (org_id);

-- The realm's built-in scopes have their mappers (false: a realm seeded
-- before scopes had any).
ALTER TABLE hekatekey_keycloak_client_scopes_seeded
    ADD COLUMN IF NOT EXISTS mappers BOOLEAN NOT NULL DEFAULT FALSE;
"#;

fn db_err(e: sqlx::Error) -> Error {
    Error::Internal(format!("keycloak protocol mappers: {e}"))
}

const COLUMNS: &str = "mapper_id, name, protocol, protocol_mapper, config";

fn mapper(row: &PgRow) -> Result<ProtocolMapper, Error> {
    let config: Json<_> = row.try_get("config").map_err(db_err)?;
    Ok(ProtocolMapper {
        id: row.try_get("mapper_id").map_err(db_err)?,
        name: row.try_get("name").map_err(db_err)?,
        protocol: row.try_get("protocol").map_err(db_err)?,
        protocol_mapper: row.try_get("protocol_mapper").map_err(db_err)?,
        config: config.0,
    })
}

/// The container as the two columns it is stored in.
pub(crate) fn columns(container: &MapperContainer) -> (Option<Uuid>, Option<&str>) {
    match container {
        MapperContainer::Scope(scope_id) => (Some(*scope_id), None),
        MapperContainer::Client(client_id) => (None, Some(client_id)),
    }
}

/// `org_id = $1` and the container's columns as `$2` and `$3`.
pub(crate) const IN_CONTAINER: &str = "org_id = $1 AND scope_id IS NOT DISTINCT FROM $2 \
                            AND client_id IS NOT DISTINCT FROM $3";

pub async fn all(
    pool: &PgPool,
    org_id: Uuid,
) -> Result<HashMap<MapperContainer, Vec<ProtocolMapper>>, Error> {
    let rows = sqlx::query(&format!(
        "SELECT scope_id, client_id, {COLUMNS} FROM hekatekey_keycloak_protocol_mappers \
         WHERE org_id = $1 ORDER BY name"
    ))
    .bind(org_id)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let mut all: HashMap<MapperContainer, Vec<ProtocolMapper>> = HashMap::new();
    for row in &rows {
        let scope_id: Option<Uuid> = row.try_get("scope_id").map_err(db_err)?;
        let client_id: Option<String> = row.try_get("client_id").map_err(db_err)?;
        let container = match (scope_id, client_id) {
            (Some(scope_id), _) => MapperContainer::Scope(scope_id),
            (None, client_id) => MapperContainer::Client(client_id.unwrap_or_default()),
        };
        all.entry(container).or_default().push(mapper(row)?);
    }
    Ok(all)
}

pub async fn of(
    pool: &PgPool,
    org_id: Uuid,
    container: &MapperContainer,
) -> Result<Vec<ProtocolMapper>, Error> {
    let (scope_id, client_id) = columns(container);
    sqlx::query(&format!(
        "SELECT {COLUMNS} FROM hekatekey_keycloak_protocol_mappers \
         WHERE {IN_CONTAINER} ORDER BY name"
    ))
    .bind(org_id)
    .bind(scope_id)
    .bind(client_id)
    .fetch_all(pool)
    .await
    .map_err(db_err)?
    .iter()
    .map(mapper)
    .collect()
}

/// Insert `mappers`, leaving out those whose name is taken; how many went in.
pub(crate) async fn insert(
    connection: &mut PgConnection,
    org_id: Uuid,
    container: &MapperContainer,
    mappers: &[ProtocolMapper],
) -> Result<u64, Error> {
    if mappers.is_empty() {
        return Ok(0);
    }
    let (scope_id, client_id) = columns(container);
    let result = sqlx::query(
        "INSERT INTO hekatekey_keycloak_protocol_mappers \
             (mapper_id, org_id, scope_id, client_id, name, protocol, protocol_mapper, config) \
         SELECT (m ->> 'id')::uuid, $1, $2, $3, m ->> 'name', m ->> 'protocol', \
                m ->> 'protocolMapper', m -> 'config' \
         FROM jsonb_array_elements($4::jsonb) m \
         ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(scope_id)
    .bind(client_id)
    .bind(Json(mappers))
    .execute(connection)
    .await
    .map_err(db_err)?;
    Ok(result.rows_affected())
}

/// Let the additions to and replacements of a container's mappers take turns,
/// so that each counts the others'.
async fn lock(connection: &mut PgConnection, container: &MapperContainer) -> Result<(), Error> {
    let (scope_id, client_id) = columns(container);
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended( \
             'hekatekey_keycloak_protocol_mappers:' || coalesce($1::text, $2), 0))",
    )
    .bind(scope_id)
    .bind(client_id)
    .execute(connection)
    .await
    .map_err(db_err)?;
    Ok(())
}

pub async fn add(
    pool: &PgPool,
    org_id: Uuid,
    container: &MapperContainer,
    mappers: &[ProtocolMapper],
) -> Result<MapperWrite, Error> {
    let (scope_id, client_id) = columns(container);
    let mut tx = pool.begin().await.map_err(db_err)?;
    lock(&mut tx, container).await?;
    let (present,): (i64,) = sqlx::query_as(&format!(
        "SELECT count(*) FROM hekatekey_keycloak_protocol_mappers WHERE {IN_CONTAINER}"
    ))
    .bind(org_id)
    .bind(scope_id)
    .bind(client_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    if check_count(present as usize + mappers.len()).is_err() {
        return Ok(MapperWrite::TooMany);
    }
    let added = insert(&mut tx, org_id, container, mappers).await?;
    if added != mappers.len() as u64 {
        return Ok(MapperWrite::NameTaken);
    }
    tx.commit().await.map_err(db_err)?;
    Ok(MapperWrite::Written)
}

pub async fn update(
    pool: &PgPool,
    org_id: Uuid,
    container: &MapperContainer,
    mapper: &ProtocolMapper,
) -> Result<MapperWrite, Error> {
    let (scope_id, client_id) = columns(container);
    let result = sqlx::query(&format!(
        "UPDATE hekatekey_keycloak_protocol_mappers \
         SET name = $5, protocol = $6, protocol_mapper = $7, config = $8 \
         WHERE {IN_CONTAINER} AND mapper_id = $4"
    ))
    .bind(org_id)
    .bind(scope_id)
    .bind(client_id)
    .bind(mapper.id)
    .bind(&mapper.name)
    .bind(&mapper.protocol)
    .bind(&mapper.protocol_mapper)
    .bind(Json(&mapper.config))
    .execute(pool)
    .await;
    match result {
        Ok(result) if result.rows_affected() == 1 => Ok(MapperWrite::Written),
        Ok(_) => Ok(MapperWrite::Missing),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Ok(MapperWrite::NameTaken),
        Err(e) => Err(db_err(e)),
    }
}

pub async fn delete(
    pool: &PgPool,
    org_id: Uuid,
    container: &MapperContainer,
    mapper_id: Uuid,
) -> Result<bool, Error> {
    let (scope_id, client_id) = columns(container);
    let result = sqlx::query(&format!(
        "DELETE FROM hekatekey_keycloak_protocol_mappers WHERE {IN_CONTAINER} AND mapper_id = $4"
    ))
    .bind(org_id)
    .bind(scope_id)
    .bind(client_id)
    .bind(mapper_id)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(result.rows_affected() == 1)
}

pub async fn replace(
    pool: &PgPool,
    org_id: Uuid,
    container: &MapperContainer,
    mappers: &[ProtocolMapper],
) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    lock(&mut tx, container).await?;
    replace_in(&mut tx, org_id, container, mappers).await?;
    tx.commit().await.map_err(db_err)
}

/// [`replace`] within the caller's transaction.
pub(crate) async fn replace_in(
    connection: &mut PgConnection,
    org_id: Uuid,
    container: &MapperContainer,
    mappers: &[ProtocolMapper],
) -> Result<(), Error> {
    let (scope_id, client_id) = columns(container);
    let present = sqlx::query(&format!(
        "DELETE FROM hekatekey_keycloak_protocol_mappers WHERE {IN_CONTAINER} RETURNING {COLUMNS}"
    ))
    .bind(org_id)
    .bind(scope_id)
    .bind(client_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(db_err)?
    .iter()
    .map(mapper)
    .collect::<Result<Vec<_>, _>>()?;
    let kept: Vec<ProtocolMapper> = mappers
        .iter()
        .map(|mapper| {
            let same = present
                .iter()
                .find(|p| p.protocol == mapper.protocol && p.name == mapper.name);
            ProtocolMapper {
                id: same.map_or(mapper.id, |p| p.id),
                ..mapper.clone()
            }
        })
        .collect();
    insert(connection, org_id, container, &kept).await?;
    Ok(())
}

/// A mapper as [`ProtocolMapper`] deserializes it.
const MAPPER_JSON: &str = "jsonb_build_object('id', m.mapper_id, 'name', m.name, \
     'protocol', m.protocol, 'protocolMapper', m.protocol_mapper, 'config', m.config)";

pub async fn token_configuration(
    pool: &PgPool,
    org_id: Uuid,
    client_id: &str,
) -> Result<TokenConfiguration, Error> {
    // A client gets the realm's scopes the first time they are written
    // (`keycloak_admin_store::client_scope_links`); until then, and for a
    // client of another organization, the realm's defaults are its scopes.
    let row = sqlx::query(&format!(
        "WITH RECURSIVE own AS ( \
             SELECT c.client_id FROM hekatekey_oauth_clients c \
             JOIN hekatekey_keycloak_client_scopes_initialized USING (client_id) \
             WHERE c.client_id = $2 AND c.org_id = $1 \
         ), links AS ( \
             SELECT l.scope_id, l.optional FROM hekatekey_keycloak_client_scope_links l \
             JOIN own USING (client_id) \
             JOIN hekatekey_keycloak_client_scopes cs ON cs.scope_id = l.scope_id \
             WHERE coalesce(cs.representation ->> 'protocol', 'openid-connect') = 'openid-connect' \
             UNION \
             SELECT d.scope_id, d.optional FROM hekatekey_keycloak_realm_default_scopes d \
             JOIN hekatekey_keycloak_client_scopes cs ON cs.scope_id = d.scope_id \
             WHERE d.org_id = $1 AND NOT EXISTS (SELECT 1 FROM own) \
               AND coalesce(cs.representation ->> 'protocol', 'openid-connect') = 'openid-connect' \
             UNION \
             SELECT s.scope_id, FALSE FROM hekatekey_keycloak_client_scopes s \
             JOIN hekatekey_oauth_clients c ON c.client_id = $2 \
             WHERE s.org_id = $1 AND s.name = 'service_account' \
               AND c.metadata -> 'grant_types' ? 'client_credentials' \
               AND NOT EXISTS (SELECT 1 FROM own) \
         ), mappers AS ( \
             SELECT m.* FROM hekatekey_keycloak_protocol_mappers m \
             WHERE m.org_id = $1 \
               AND (m.client_id = $2 OR m.scope_id IN (SELECT scope_id FROM links)) \
         ), scope AS ( \
             SELECT EXISTS (SELECT 1 FROM hekatekey_keycloak_client_extras e \
                            WHERE e.client_id = $2 \
                              AND lower(e.extras ->> 'fullScopeAllowed') = 'false') AS restricted \
         ), mapped AS ( \
             SELECT m.scope_id, m.role_id, m.membership_role \
             FROM hekatekey_keycloak_scope_mappings m CROSS JOIN scope \
             WHERE m.org_id = $1 AND (m.scope_id IN (SELECT scope_id FROM links) \
                                      OR (m.client_id = $2 AND scope.restricted)) \
         ), reached AS ( \
             SELECT scope_id, role_id FROM mapped WHERE role_id IS NOT NULL \
             UNION \
             SELECT NULL::uuid, r.role_id FROM hekatekey_keycloak_roles r CROSS JOIN scope \
             WHERE r.org_id = $1 AND r.client_id = $2 AND scope.restricted \
             UNION \
             SELECT reached.scope_id, c.child_id FROM hekatekey_keycloak_role_composites c \
             JOIN reached ON reached.role_id = c.parent_id \
         ), lets AS ( \
             SELECT reached.scope_id, jsonb_build_object( \
                 'name', r.name, \
                 'client', coalesce(k.keycloak_client_id, sp.entity_id, r.client_id)) AS role \
             FROM reached JOIN hekatekey_keycloak_roles r USING (role_id) \
             LEFT JOIN hekatekey_keycloak_clients k ON k.client_id = r.client_id \
             LEFT JOIN hekatekey_saml_service_providers sp ON sp.id = r.saml_client_id \
             UNION ALL \
             SELECT scope_id, jsonb_build_object('name', membership_role) \
             FROM mapped WHERE membership_role IS NOT NULL \
         ) \
         SELECT \
             coalesce((SELECT mappers FROM hekatekey_keycloak_client_scopes_seeded \
                       WHERE org_id = $1), FALSE) AS seeded, \
             EXISTS (SELECT 1 FROM hekatekey_keycloak_roles \
                     WHERE org_id = $1 AND role_id = $3) AS default_roles, \
             (SELECT keycloak_client_id FROM hekatekey_keycloak_clients \
              WHERE client_id = $2 AND org_id = $1) AS keycloak_client_id, \
             (SELECT metadata -> 'redirect_uris' FROM hekatekey_oauth_clients \
              WHERE client_id = $2) AS redirect_uris, \
             p.web_origins, p.first_party, \
             (SELECT coalesce(jsonb_agg(jsonb_build_object( \
                  'scope_id', s.scope_id, 'name', s.name, 'optional', links.optional, \
                  'attributes', coalesce(s.representation -> 'attributes', '{{}}'::jsonb), \
                  'mappers', (SELECT coalesce(jsonb_agg({MAPPER_JSON} ORDER BY m.name), '[]'::jsonb) \
                              FROM mappers m WHERE m.scope_id = s.scope_id), \
                  'roles', (SELECT coalesce(jsonb_agg(l.role), '[]'::jsonb) \
                            FROM lets l WHERE l.scope_id = s.scope_id)) ORDER BY s.name), \
                  '[]'::jsonb) \
              FROM links JOIN hekatekey_keycloak_client_scopes s USING (scope_id)) AS scopes, \
             (SELECT coalesce(jsonb_agg({MAPPER_JSON} ORDER BY m.name), '[]'::jsonb) \
              FROM mappers m WHERE m.client_id = $2) AS mappers, \
             (SELECT restricted FROM scope) AS restricted, \
             (SELECT coalesce(jsonb_agg(l.role), '[]'::jsonb) \
              FROM lets l WHERE l.scope_id IS NULL) AS roles, \
             ARRAY(SELECT coalesce(k.keycloak_client_id, c.client_id) \
                   FROM hekatekey_oauth_clients c \
                   LEFT JOIN hekatekey_keycloak_clients k USING (client_id) \
                   WHERE c.org_id = $1 AND c.enabled AND coalesce(k.keycloak_client_id, c.client_id) IN \
                       (SELECT m.config ->> 'included.client.audience' FROM mappers m)) \
                 AS known_audiences, \
             coalesce((SELECT (c.metadata -> 'use_lightweight_access_token') = 'true'::jsonb \
                       FROM hekatekey_oauth_clients c WHERE c.client_id = $2), FALSE) \
                 AS use_lightweight_access_token, \
             coalesce((SELECT (c.metadata -> 'allow_userinfo_with_lightweight_access_token') = 'true'::jsonb \
                       FROM hekatekey_oauth_clients c WHERE c.client_id = $2), FALSE) \
                 AS allow_userinfo_with_lightweight_access_token \
         FROM (SELECT 1) one \
         LEFT JOIN hekatekey_oauth_client_policies p ON p.client_id = $2"
    ))
    .bind(org_id)
    .bind(client_id)
    .bind(default_role_id(org_id))
    .fetch_one(pool)
    .await
    .map_err(db_err)?;
    let keycloak_id: Option<String> = row.try_get("keycloak_client_id").map_err(db_err)?;
    let redirect_uris: Option<Json<Vec<String>>> = row.try_get("redirect_uris").map_err(db_err)?;
    let web_origins: Option<Vec<String>> = row.try_get("web_origins").map_err(db_err)?;
    let first_party: Option<bool> = row.try_get("first_party").map_err(db_err)?;
    let scopes: Json<_> = row.try_get("scopes").map_err(db_err)?;
    let mappers: Json<_> = row.try_get("mappers").map_err(db_err)?;
    let roles: Json<_> = row.try_get("roles").map_err(db_err)?;
    Ok(TokenConfiguration {
        seeded: row.try_get("seeded").map_err(db_err)?,
        default_roles: row.try_get("default_roles").map_err(db_err)?,
        client_id: keycloak_id
            .filter(|id| !looks_like_client_id(id))
            .unwrap_or_else(|| client_id.to_string()),
        scopes: scopes.0,
        mappers: mappers.0,
        restricted: row.try_get("restricted").map_err(db_err)?,
        roles: roles.0,
        redirect_uris: redirect_uris.map(|uris| uris.0).unwrap_or_default(),
        web_origins: web_origins.unwrap_or_default(),
        asks_consent: !first_party.unwrap_or(false),
        known_audiences: row.try_get("known_audiences").map_err(db_err)?,
        use_lightweight_access_token: row
            .try_get("use_lightweight_access_token")
            .map_err(db_err)?,
        allow_userinfo_with_lightweight_access_token: row
            .try_get("allow_userinfo_with_lightweight_access_token")
            .map_err(db_err)?,
    })
}

#[derive(Deserialize)]
struct HeldRole {
    name: String,
    client: Option<String>,
}

pub async fn token_subject(
    pool: &PgPool,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<(Subject, RoleClaims)>, Error> {
    // `chain`: each group the user is a direct member of, then its parents.
    let row = sqlx::query(concat!(
        "WITH RECURSIVE own_groups AS ( \
             SELECT group_id FROM hekatekey_group_members WHERE org_id = $1 AND user_id = $2 \
             UNION \
             SELECT group_id FROM hekatekey_keycloak_service_account_groups WHERE user_id = $2 \
         ), chain AS ( \
             SELECT g.group_id AS member_of, g.group_id, g.parent_group_id, g.name, 0 AS depth \
             FROM own_groups JOIN hekatekey_groups g USING (group_id) WHERE g.org_id = $1 \
             UNION ALL \
             SELECT chain.member_of, g.group_id, g.parent_group_id, g.name, chain.depth + 1 \
             FROM hekatekey_groups g JOIN chain ON g.group_id = chain.parent_group_id \
             WHERE chain.depth < 64 \
         ), member_groups AS ( \
             SELECT member_of, \
                    '/' || string_agg(chain.name, '/' ORDER BY depth DESC) AS path, \
                    (array_agg(chain.name ORDER BY depth))[1] AS name, \
                    jsonb_agg(coalesce(a.attributes, '{}'::jsonb) ORDER BY depth) AS attributes \
             FROM chain LEFT JOIN hekatekey_keycloak_group_attributes a USING (group_id) \
             GROUP BY member_of \
         ), held AS ( \
             SELECT role_id FROM hekatekey_keycloak_user_roles WHERE org_id = $1 AND user_id = $2 \
             UNION \
             SELECT role_id FROM hekatekey_keycloak_service_account_roles WHERE user_id = $2 \
             UNION \
             SELECT gr.role_id FROM hekatekey_keycloak_group_roles gr JOIN chain USING (group_id) \
             UNION ",
        held_default_role!(),
        "    UNION \
             SELECT c.child_id FROM hekatekey_keycloak_role_composites c \
             JOIN held ON held.role_id = c.parent_id \
         ) \
         SELECT u.email, u.display_name, u.email_verified, u.profile, u.updated_at, \
                coalesce(u.created_at, sa.created_at) AS created_at, \
                coalesce(sa.username, s.user_name, u.email) AS username, \
                coalesce(s.document #>> '{name,givenName}', u.profile ->> 'given_name', \
                         sa.first_name) AS first_name, \
                coalesce(s.document #>> '{name,familyName}', u.profile ->> 'family_name', \
                         sa.last_name) AS last_name, \
                coalesce(a.attributes, sa.attributes, '{}'::jsonb) AS attributes, \
                coalesce(o.slug, o.org_id::text) AS organization, \
                (SELECT coalesce(jsonb_agg(jsonb_build_object( \
                     'name', name, 'path', path, 'attributes', attributes) ORDER BY path), \
                     '[]'::jsonb) FROM member_groups) AS groups, \
                (SELECT coalesce(jsonb_agg(DISTINCT jsonb_build_object( \
                     'name', r.name, \
                     'client', coalesce(kc.keycloak_client_id, sp.entity_id, r.client_id))), \
                     '[]'::jsonb) \
                 FROM held JOIN hekatekey_keycloak_roles r USING (role_id) \
                 LEFT JOIN hekatekey_keycloak_clients kc ON kc.client_id = r.client_id \
                 LEFT JOIN hekatekey_saml_service_providers sp ON sp.id = r.saml_client_id \
                 LEFT JOIN hekatekey_oauth_clients oc ON oc.client_id = r.client_id \
                 WHERE r.org_id = $1 AND (r.client_id IS NULL OR oc.enabled OR (r.client_id LIKE 'saml:%' AND coalesce(sp.enabled, true)))) AS roles \
         FROM hekatekey_organizations o \
         LEFT JOIN hekatekey_keycloak_service_accounts sa ON sa.org_id = $1 AND sa.user_id = $2 \
         LEFT JOIN hekatekey_users u ON u.user_id = $2 AND sa.user_id IS NULL \
         LEFT JOIN hekatekey_scim_users s ON s.org_id = $1 AND s.user_id = u.user_id \
         LEFT JOIN hekatekey_keycloak_user_attributes a ON a.org_id = $1 AND a.user_id = u.user_id \
         WHERE o.org_id = $1 AND (u.user_id IS NOT NULL OR sa.user_id IS NOT NULL)"
    ))
    .bind(org_id)
    .bind(user_id)
    .bind(default_role_id(org_id))
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    // A service account has no email and no profile.
    let stored: Option<Json<StoredProfile>> = row.try_get("profile").map_err(db_err)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(db_err)?;
    let mut profile = match stored {
        Some(Json(stored)) => stored.into_profile(
            row.try_get("display_name").map_err(db_err)?,
            row.try_get("email").map_err(db_err)?,
            row.try_get("email_verified").map_err(db_err)?,
            row.try_get("updated_at").map_err(db_err)?,
        ),
        None => UserProfile::default(),
    };
    profile.given_name = row.try_get("first_name").map_err(db_err)?;
    profile.family_name = row.try_get("last_name").map_err(db_err)?;
    let attributes: Json<_> = row.try_get("attributes").map_err(db_err)?;
    let groups: Json<_> = row.try_get("groups").map_err(db_err)?;
    let organization: String = row.try_get("organization").map_err(db_err)?;
    let Json(held): Json<Vec<HeldRole>> = row.try_get("roles").map_err(db_err)?;
    let mut roles = RoleClaims::default();
    for role in held {
        match role.client {
            None => roles.realm.push(role.name),
            Some(client) => roles.clients.entry(client).or_default().push(role.name),
        }
    }
    roles.realm.sort();
    for names in roles.clients.values_mut() {
        names.sort();
    }
    let subject = Subject {
        id: user_id.to_string(),
        username: row.try_get("username").map_err(db_err)?,
        profile,
        created_at: Some(created_at.timestamp_millis()),
        attributes: attributes.0,
        groups: groups.0,
        organization: Some((organization, org_id)),
    };
    Ok(Some((subject, roles)))
}
