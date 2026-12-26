//! [`PgKeycloakStore`]: the Keycloak storage port over `keycloak_store` and
//! `keycloak_admin_store`, plus the statements of the Admin REST API.

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::{
    BuiltinScope, ClientScopeRow, CredentialDates, KeycloakRealm, KeycloakRole, KeycloakStore,
    MapperContainer, MapperWrite, RealmMailServer, RoleClaims, RoleHolder, ScopeMappings,
    ServiceAccount, TokenConfiguration,
};
use hekatekey_identity::protocol_mapper::{ProtocolMapper, Subject};
use hekatekey_identity::saml::name_id::persistent_attribute;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    keycloak_admin_store, keycloak_mapper_store, keycloak_scope_mapping_store,
    keycloak_service_account_store, keycloak_store,
};

/// The Keycloak-compatible surface's storage.
#[derive(Clone)]
pub struct PgKeycloakStore {
    pool: PgPool,
}

impl PgKeycloakStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

type RoleTuple = (Uuid, Option<String>, String, Option<String>, Value);

fn roles(tuples: Vec<RoleTuple>) -> Vec<KeycloakRole> {
    tuples
        .into_iter()
        .map(
            |(role_id, client_id, name, description, attributes)| KeycloakRole {
                role_id,
                client_id,
                name,
                description,
                attributes,
            },
        )
        .collect()
}

type RealmTuple = (
    Uuid,
    String,
    Option<String>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
);

fn realm((org_id, name, slug, suspended_at, tokens_not_before): RealmTuple) -> KeycloakRealm {
    KeycloakRealm {
        org_id,
        name,
        slug,
        suspended: suspended_at.is_some(),
        tokens_not_before,
    }
}

/// Whether a write of a role succeeded; `false` when its name is taken.
fn written(result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> Result<bool, Error> {
    match result {
        Ok(_) => Ok(true),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Ok(false),
        Err(e) => Err(db_err(e)),
    }
}

const COLUMNS: &str = "r.role_id, r.client_id, r.name, r.description, r.attributes";

#[async_trait]
impl KeycloakStore for PgKeycloakStore {
    async fn hekatekey_client_id(
        &self,
        org_id: Uuid,
        keycloak_client_id: &str,
    ) -> Result<Option<String>, Error> {
        keycloak_store::hekatekey_client_id(&self.pool, org_id, keycloak_client_id).await
    }

    async fn keycloak_client_ids(&self, org_id: Uuid) -> Result<HashMap<String, String>, Error> {
        keycloak_store::keycloak_client_ids(&self.pool, org_id).await
    }

    async fn set_keycloak_client_id(
        &self,
        org_id: Uuid,
        keycloak_client_id: &str,
        client_id: &str,
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let set =
            keycloak_store::set_keycloak_client_id(&mut tx, org_id, keycloak_client_id, client_id)
                .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(set)
    }

    async fn role_claims(&self, org_id: Uuid, user_id: Uuid) -> Result<RoleClaims, Error> {
        keycloak_store::role_claims(&self.pool, org_id, user_id).await
    }

    async fn effective_roles(&self, org_id: Uuid, user_id: Uuid) -> Result<HashSet<Uuid>, Error> {
        keycloak_store::effective_roles(&self.pool, org_id, user_id).await
    }

    async fn keycloak_client_id(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Option<String>, Error> {
        keycloak_store::keycloak_client_id(&self.pool, org_id, client_id).await
    }

    async fn group_paths(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>, Error> {
        keycloak_store::group_paths(&self.pool, org_id, user_id).await
    }

    async fn client_origin_sources(
        &self,
        client_id: &str,
    ) -> Result<(Vec<String>, Vec<String>), Error> {
        keycloak_store::client_origin_sources(&self.pool, client_id).await
    }

    async fn realm_document(&self, org_id: Uuid) -> Result<Value, Error> {
        keycloak_admin_store::realm_document(&self.pool, org_id).await
    }

    async fn set_realm_document(&self, org_id: Uuid, document: &Value) -> Result<(), Error> {
        keycloak_admin_store::set_realm_document(&self.pool, org_id, document).await
    }

    async fn realm_mail_server(&self, org_id: Uuid) -> Result<Option<RealmMailServer>, Error> {
        keycloak_admin_store::realm_mail_server(&self.pool, org_id).await
    }

    async fn set_realm_mail_server(
        &self,
        org_id: Uuid,
        server: Option<&RealmMailServer>,
    ) -> Result<(), Error> {
        keycloak_admin_store::set_realm_mail_server(&self.pool, org_id, server).await
    }

    async fn seed_client_scopes(
        &self,
        org_id: Uuid,
        builtins: &[BuiltinScope],
    ) -> Result<(), Error> {
        keycloak_admin_store::seed_client_scopes(&self.pool, org_id, builtins).await
    }

    async fn client_scopes(&self, org_id: Uuid) -> Result<Vec<ClientScopeRow>, Error> {
        keycloak_admin_store::client_scopes(&self.pool, org_id).await
    }

    async fn create_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
        mappers: &[ProtocolMapper],
    ) -> Result<bool, Error> {
        keycloak_admin_store::create_client_scope(&self.pool, org_id, scope, mappers).await
    }

    async fn update_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
    ) -> Result<bool, Error> {
        keycloak_admin_store::update_client_scope(&self.pool, org_id, scope).await
    }

    async fn client_scope_in_use(&self, scope_id: Uuid) -> Result<bool, Error> {
        keycloak_admin_store::client_scope_in_use(&self.pool, scope_id).await
    }

    async fn delete_client_scope(&self, org_id: Uuid, scope_id: Uuid) -> Result<(), Error> {
        keycloak_admin_store::delete_client_scope(&self.pool, org_id, scope_id).await
    }

    async fn realm_default_scopes(&self, org_id: Uuid) -> Result<Vec<(Uuid, bool)>, Error> {
        keycloak_admin_store::realm_default_scopes(&self.pool, org_id).await
    }

    async fn set_realm_default_scope(
        &self,
        org_id: Uuid,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        keycloak_admin_store::set_realm_default_scope(&self.pool, org_id, scope_id, optional).await
    }

    async fn remove_realm_default_scope(
        &self,
        org_id: Uuid,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        keycloak_admin_store::remove_realm_default_scope(&self.pool, org_id, scope_id, optional)
            .await
    }

    async fn client_scope_links(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Vec<(Uuid, bool)>, Error> {
        keycloak_admin_store::client_scope_links(&self.pool, org_id, client_id).await
    }

    async fn set_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        keycloak_admin_store::set_client_scope_link(&self.pool, client_id, scope_id, optional).await
    }

    async fn set_client_scope_links(
        &self,
        client_id: &str,
        links: &[(Uuid, bool)],
    ) -> Result<(), Error> {
        keycloak_admin_store::set_client_scope_links(&self.pool, client_id, links).await
    }

    async fn remove_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        keycloak_admin_store::remove_client_scope_link(&self.pool, client_id, scope_id, optional)
            .await
    }

    async fn all_protocol_mappers(
        &self,
        org_id: Uuid,
    ) -> Result<HashMap<MapperContainer, Vec<ProtocolMapper>>, Error> {
        keycloak_mapper_store::all(&self.pool, org_id).await
    }

    async fn protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<Vec<ProtocolMapper>, Error> {
        keycloak_mapper_store::of(&self.pool, org_id, container).await
    }

    async fn add_protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappers: &[ProtocolMapper],
    ) -> Result<MapperWrite, Error> {
        keycloak_mapper_store::add(&self.pool, org_id, container, mappers).await
    }

    async fn update_protocol_mapper(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mapper: &ProtocolMapper,
    ) -> Result<MapperWrite, Error> {
        keycloak_mapper_store::update(&self.pool, org_id, container, mapper).await
    }

    async fn delete_protocol_mapper(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mapper_id: Uuid,
    ) -> Result<bool, Error> {
        keycloak_mapper_store::delete(&self.pool, org_id, container, mapper_id).await
    }

    async fn replace_protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappers: &[ProtocolMapper],
    ) -> Result<(), Error> {
        keycloak_mapper_store::replace(&self.pool, org_id, container, mappers).await
    }

    async fn scope_mappings(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<ScopeMappings, Error> {
        keycloak_scope_mapping_store::of(&self.pool, org_id, container).await
    }

    async fn change_scope_mappings(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappings: &ScopeMappings,
        add: bool,
    ) -> Result<(), Error> {
        keycloak_scope_mapping_store::change(&self.pool, org_id, container, mappings, add).await
    }

    async fn token_configuration(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<TokenConfiguration, Error> {
        keycloak_mapper_store::token_configuration(&self.pool, org_id, client_id).await
    }

    async fn token_subject(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<(Subject, RoleClaims)>, Error> {
        keycloak_mapper_store::token_subject(&self.pool, org_id, user_id).await
    }

    async fn user_profile_config(&self, org_id: Uuid) -> Result<Option<Value>, Error> {
        keycloak_admin_store::user_profile(&self.pool, org_id).await
    }

    async fn set_user_profile_config(&self, org_id: Uuid, config: &Value) -> Result<(), Error> {
        keycloak_admin_store::set_user_profile(&self.pool, org_id, config).await
    }

    async fn roles(
        &self,
        org_id: Uuid,
        client_id: Option<&str>,
    ) -> Result<Vec<KeycloakRole>, Error> {
        sqlx::query_as::<_, RoleTuple>(&format!(
            "SELECT {COLUMNS} FROM hekatekey_keycloak_roles r \
             WHERE r.org_id = $1 AND r.client_id IS NOT DISTINCT FROM $2 ORDER BY r.name"
        ))
        .bind(org_id)
        .bind(client_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
        .map(roles)
    }

    async fn all_roles(&self, org_id: Uuid) -> Result<Vec<KeycloakRole>, Error> {
        sqlx::query_as::<_, RoleTuple>(&format!(
            "SELECT {COLUMNS} FROM hekatekey_keycloak_roles r WHERE r.org_id = $1"
        ))
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
        .map(roles)
    }

    async fn create_role(&self, org_id: Uuid, role: &KeycloakRole) -> Result<bool, Error> {
        let result = sqlx::query(
            "INSERT INTO hekatekey_keycloak_roles (role_id, org_id, client_id, name, description, attributes) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(role.role_id)
        .bind(org_id)
        .bind(&role.client_id)
        .bind(&role.name)
        .bind(&role.description)
        .bind(&role.attributes)
        .execute(&self.pool)
        .await;
        written(result)
    }

    async fn update_role(&self, org_id: Uuid, role: &KeycloakRole) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_keycloak_roles SET name = $3, description = $4, attributes = $5 \
             WHERE org_id = $1 AND role_id = $2",
        )
        .bind(org_id)
        .bind(role.role_id)
        .bind(&role.name)
        .bind(&role.description)
        .bind(&role.attributes)
        .execute(&self.pool)
        .await;
        written(result)
    }

    async fn delete_role(&self, org_id: Uuid, role_id: Uuid) -> Result<(), Error> {
        sqlx::query("DELETE FROM hekatekey_keycloak_roles WHERE org_id = $1 AND role_id = $2")
            .bind(org_id)
            .bind(role_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn roles_with_composites(&self, role_ids: &[Uuid]) -> Result<HashSet<Uuid>, Error> {
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT DISTINCT parent_id FROM hekatekey_keycloak_role_composites WHERE parent_id = ANY($1)",
        )
        .bind(role_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(|(id,)| id).collect())
    }

    async fn composite_children(&self, parent: Uuid) -> Result<Vec<KeycloakRole>, Error> {
        sqlx::query_as::<_, RoleTuple>(&format!(
            "SELECT {COLUMNS} FROM hekatekey_keycloak_roles r JOIN hekatekey_keycloak_role_composites c \
             ON c.child_id = r.role_id WHERE c.parent_id = $1 ORDER BY r.name"
        ))
        .bind(parent)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
        .map(roles)
    }

    async fn composite_edges(&self, org_id: Uuid) -> Result<Vec<(Uuid, Uuid)>, Error> {
        sqlx::query_as(
            "SELECT c.parent_id, c.child_id FROM hekatekey_keycloak_role_composites c \
             JOIN hekatekey_keycloak_roles r ON r.role_id = c.parent_id WHERE r.org_id = $1",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
    }

    async fn add_composite(&self, parent: Uuid, child: Uuid) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_role_composites (parent_id, child_id) VALUES ($1, $2) \
             ON CONFLICT DO NOTHING",
        )
        .bind(parent)
        .bind(child)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn remove_composite(&self, parent: Uuid, child: Uuid) -> Result<(), Error> {
        sqlx::query(
            "DELETE FROM hekatekey_keycloak_role_composites WHERE parent_id = $1 AND child_id = $2",
        )
        .bind(parent)
        .bind(child)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn held_roles(
        &self,
        org_id: Uuid,
        holder: RoleHolder,
    ) -> Result<Vec<KeycloakRole>, Error> {
        let (table, column, id) = match holder {
            RoleHolder::User(id) => ("hekatekey_keycloak_user_roles", "user_id", id),
            RoleHolder::ServiceAccount(id) => {
                ("hekatekey_keycloak_service_account_roles", "user_id", id)
            }
            RoleHolder::Group(id) => ("hekatekey_keycloak_group_roles", "group_id", id),
        };
        sqlx::query_as::<_, RoleTuple>(&format!(
            "SELECT {COLUMNS} FROM hekatekey_keycloak_roles r JOIN {table} m ON m.role_id = r.role_id \
             WHERE m.{column} = $1 AND r.org_id = $2 ORDER BY r.name"
        ))
        .bind(id)
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
        .map(roles)
    }

    async fn set_role_mapping(
        &self,
        org_id: Uuid,
        holder: RoleHolder,
        role_id: Uuid,
        mapped: bool,
    ) -> Result<(), Error> {
        let (query, id) = match (holder, mapped) {
            (RoleHolder::User(id), true) => (
                "INSERT INTO hekatekey_keycloak_user_roles (org_id, user_id, role_id) \
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                id,
            ),
            (RoleHolder::User(id), false) => (
                "DELETE FROM hekatekey_keycloak_user_roles \
                 WHERE org_id = $1 AND user_id = $2 AND role_id = $3",
                id,
            ),
            (RoleHolder::ServiceAccount(id), true) => (
                "INSERT INTO hekatekey_keycloak_service_account_roles (user_id, role_id) \
                 SELECT $2, $3 WHERE $1::uuid IS NOT NULL ON CONFLICT DO NOTHING",
                id,
            ),
            (RoleHolder::ServiceAccount(id), false) => (
                "DELETE FROM hekatekey_keycloak_service_account_roles \
                 WHERE $1::uuid IS NOT NULL AND user_id = $2 AND role_id = $3",
                id,
            ),
            (RoleHolder::Group(id), true) => (
                "INSERT INTO hekatekey_keycloak_group_roles (group_id, role_id) \
                 SELECT $2, $3 WHERE $1::uuid IS NOT NULL ON CONFLICT DO NOTHING",
                id,
            ),
            (RoleHolder::Group(id), false) => (
                "DELETE FROM hekatekey_keycloak_group_roles \
                 WHERE $1::uuid IS NOT NULL AND group_id = $2 AND role_id = $3",
                id,
            ),
        };
        sqlx::query(query)
            .bind(org_id)
            .bind(id)
            .bind(role_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn role_members(&self, org_id: Uuid, role_id: Uuid) -> Result<Vec<Uuid>, Error> {
        sqlx::query_scalar(
            "SELECT user_id FROM hekatekey_keycloak_user_roles WHERE org_id = $1 AND role_id = $2 \
             UNION \
             SELECT user_id FROM hekatekey_keycloak_service_account_roles WHERE role_id = $2",
        )
        .bind(org_id)
        .bind(role_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
    }

    async fn realm(&self, org_id: Uuid) -> Result<Option<KeycloakRealm>, Error> {
        let found: Option<RealmTuple> = sqlx::query_as(
            "SELECT org_id, name, slug, suspended_at, tokens_not_before \
             FROM hekatekey_organizations WHERE org_id = $1",
        )
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(found.map(realm))
    }

    async fn realms(&self) -> Result<Vec<KeycloakRealm>, Error> {
        let rows: Vec<RealmTuple> = sqlx::query_as(
            "SELECT org_id, name, slug, suspended_at, tokens_not_before \
             FROM hekatekey_organizations ORDER BY created_at",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(realm).collect())
    }

    async fn owned_accounts(&self, org_id: Uuid) -> Result<Vec<Uuid>, Error> {
        sqlx::query_scalar(
            "SELECT user_id FROM hekatekey_scim_users WHERE org_id = $1 AND owns_account",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
    }

    async fn owns_account(&self, org_id: Uuid, user_id: Uuid) -> Result<bool, Error> {
        let owns: Option<bool> = sqlx::query_scalar(
            "SELECT owns_account FROM hekatekey_scim_users WHERE org_id = $1 AND user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(owns.unwrap_or(false))
    }

    async fn delete_orphaned_accounts(&self, user_ids: &[Uuid]) -> Result<(), Error> {
        sqlx::query(
            "DELETE FROM hekatekey_users u WHERE u.user_id = ANY($1) \
             AND NOT EXISTS (SELECT 1 FROM hekatekey_memberships m WHERE m.user_id = u.user_id) \
             AND NOT EXISTS (SELECT 1 FROM hekatekey_platform_admins p WHERE p.user_id = u.user_id)",
        )
        .bind(user_ids)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn emails_verified(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, bool>, Error> {
        let rows: Vec<(Uuid, bool)> = sqlx::query_as(
            "SELECT user_id, email_verified FROM hekatekey_users WHERE user_id = ANY($1)",
        )
        .bind(user_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().collect())
    }

    async fn user_attributes(
        &self,
        org_id: Uuid,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Value>, Error> {
        let rows: Vec<(Uuid, Value)> = sqlx::query_as(
            "SELECT user_id, attributes FROM hekatekey_keycloak_user_attributes \
             WHERE org_id = $1 AND user_id = ANY($2)",
        )
        .bind(org_id)
        .bind(user_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().collect())
    }

    async fn set_user_attributes(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        attributes: &Value,
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_user_attributes AS a (org_id, user_id, attributes) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (org_id, user_id) DO UPDATE SET attributes = EXCLUDED.attributes || ( \
                SELECT coalesce(jsonb_object_agg(key, value), '{}'::jsonb) \
                FROM jsonb_each(a.attributes) \
                WHERE starts_with(key, $4) AND NOT EXCLUDED.attributes ? key)",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(attributes)
        .bind(persistent_attribute(""))
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn credential_dates(&self, user_id: Uuid) -> Result<CredentialDates, Error> {
        let password: Option<(String, DateTime<Utc>)> = sqlx::query_as(
            "SELECT password_hash, updated_at FROM hekatekey_credentials WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let totp: Option<(Option<DateTime<Utc>>,)> =
            sqlx::query_as("SELECT confirmed_at FROM hekatekey_mfa WHERE user_id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(CredentialDates {
            password,
            totp_confirmed_at: totp.and_then(|(at,)| at),
        })
    }

    async fn rename_group(&self, org_id: Uuid, group_id: Uuid, name: &str) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("UPDATE hekatekey_groups SET name = $3 WHERE org_id = $1 AND group_id = $2")
            .bind(org_id)
            .bind(group_id)
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "UPDATE hekatekey_scim_groups SET revision = revision + 1, updated_at = now() \
             WHERE group_id = $1",
        )
        .bind(group_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)
    }

    async fn client_extras(&self, client_id: &str) -> Result<Option<Value>, Error> {
        sqlx::query_scalar(
            "SELECT extras FROM hekatekey_keycloak_client_extras WHERE client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)
    }

    async fn set_client_extras(&self, client_id: &str, extras: &Value) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_client_extras (client_id, extras) VALUES ($1, $2) \
             ON CONFLICT (client_id) DO UPDATE SET extras = EXCLUDED.extras",
        )
        .bind(client_id)
        .bind(extras)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn seed_realm_management(&self, org_id: Uuid) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        keycloak_service_account_store::seed_realm_management(&mut tx, org_id).await?;
        tx.commit().await.map_err(db_err)
    }

    async fn service_accounts(&self, org_id: Uuid) -> Result<Vec<ServiceAccount>, Error> {
        keycloak_service_account_store::list(&self.pool, org_id).await
    }

    async fn service_account(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<ServiceAccount>, Error> {
        keycloak_service_account_store::get(&self.pool, org_id, user_id).await
    }

    async fn client_service_account(
        &self,
        client_id: &str,
    ) -> Result<Option<ServiceAccount>, Error> {
        keycloak_service_account_store::of_client(&self.pool, client_id).await
    }

    async fn create_service_account(
        &self,
        org_id: Uuid,
        account: &ServiceAccount,
    ) -> Result<bool, Error> {
        keycloak_service_account_store::create(&self.pool, org_id, account).await
    }

    async fn update_service_account(&self, account: &ServiceAccount) -> Result<(), Error> {
        keycloak_service_account_store::update(&self.pool, account).await
    }

    async fn delete_service_account(&self, org_id: Uuid, user_id: Uuid) -> Result<(), Error> {
        keycloak_service_account_store::delete(&self.pool, org_id, user_id).await
    }

    async fn service_account_groups(&self, user_id: Uuid) -> Result<Vec<Uuid>, Error> {
        keycloak_service_account_store::groups(&self.pool, user_id).await
    }

    async fn set_service_account_group(
        &self,
        user_id: Uuid,
        group_id: Uuid,
        member: bool,
    ) -> Result<(), Error> {
        keycloak_service_account_store::set_group(&self.pool, user_id, group_id, member).await
    }
}
