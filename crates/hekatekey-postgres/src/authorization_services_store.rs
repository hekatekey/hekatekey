//! Resource servers and what they keep
//! ([`hekatekey_identity::authorization_services`]).
//!
//! A policy names roles, groups, client scopes and clients by foreign keys
//! that become `NULL`: the row says that something was named and is gone.
//! The ids of clients and of their service accounts are derived from names,
//! so a plain id would mean whatever is created next under that name.

use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::authorization_services::uma::{NewTicket, ShareQuery, Ticket, TicketQuery};
use hekatekey_identity::authorization_services::{
    Applied, AuthorizationServicesStore, Change, Enforcement, Logic, Owner, Policy, PolicyKind,
    Reference, Resource, ResourceQuery, ResourceServer, Scope, Settings, Strategy, Target,
    NEEDS_CONFIDENTIAL,
};
use hekatekey_identity::oauth_client::ClientMetadata;
use hekatekey_identity::role::normalize_role;
use sqlx::postgres::{PgQueryResult, PgRow};
use sqlx::types::Json;
use sqlx::{Acquire, PgConnection, PgPool, Postgres, QueryBuilder, Row, Transaction};
use uuid::Uuid;

use crate::oauth_client_store::write_metadata;

/// The schema (idempotent; run by [`crate::schema::migrate`]).
pub const MIGRATIONS: &str = r#"
-- What tells one state of a resource server from every other, also from
-- those before it was one again.
CREATE SEQUENCE IF NOT EXISTS hekatekey_authz_revisions;

-- A client that is a resource server.
CREATE TABLE IF NOT EXISTS hekatekey_authz_servers (
    client_id          TEXT    PRIMARY KEY REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    org_id             UUID    NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    remote_management  BOOLEAN NOT NULL,
    enforcement        TEXT    NOT NULL,
    strategy           TEXT    NOT NULL,
    revision           BIGINT  NOT NULL DEFAULT nextval('hekatekey_authz_revisions')
);

CREATE TABLE IF NOT EXISTS hekatekey_authz_scopes (
    scope_id      UUID  PRIMARY KEY,
    client_id     TEXT  NOT NULL REFERENCES hekatekey_authz_servers (client_id) ON DELETE CASCADE,
    name          TEXT  NOT NULL,
    display_name  TEXT,
    icon_uri      TEXT,
    UNIQUE (client_id, name)
);

-- Without an owner, a resource is the resource server's. One of a member
-- goes with the membership, one of a service account with the account.
CREATE TABLE IF NOT EXISTS hekatekey_authz_resources (
    resource_id           UUID    PRIMARY KEY,
    client_id             TEXT    NOT NULL REFERENCES hekatekey_authz_servers (client_id) ON DELETE CASCADE,
    org_id                UUID    NOT NULL,
    name                  TEXT    NOT NULL,
    display_name          TEXT,
    kind                  TEXT,
    uris                  TEXT[]  NOT NULL,
    icon_uri              TEXT,
    owner_user            UUID,
    owner_account         UUID    REFERENCES hekatekey_keycloak_service_accounts (user_id) ON DELETE CASCADE,
    owner_managed_access  BOOLEAN NOT NULL,
    attributes            JSONB   NOT NULL,
    FOREIGN KEY (org_id, owner_user) REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE,
    CHECK (owner_user IS NULL OR owner_account IS NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_authz_resources_name_idx
    ON hekatekey_authz_resources
       (client_id, coalesce(owner_user, owner_account, '00000000-0000-0000-0000-000000000000'::uuid), name);

CREATE INDEX IF NOT EXISTS hekatekey_authz_resources_kind_idx
    ON hekatekey_authz_resources (client_id, kind);

CREATE INDEX IF NOT EXISTS hekatekey_authz_resources_owner_user_idx
    ON hekatekey_authz_resources (org_id, owner_user);

CREATE INDEX IF NOT EXISTS hekatekey_authz_resources_owner_account_idx
    ON hekatekey_authz_resources (owner_account);

CREATE TABLE IF NOT EXISTS hekatekey_authz_resource_scopes (
    resource_id  UUID NOT NULL REFERENCES hekatekey_authz_resources (resource_id) ON DELETE CASCADE,
    scope_id     UUID NOT NULL REFERENCES hekatekey_authz_scopes (scope_id) ON DELETE CASCADE,
    PRIMARY KEY (resource_id, scope_id)
);

CREATE INDEX IF NOT EXISTS hekatekey_authz_resource_scopes_scope_idx
    ON hekatekey_authz_resource_scopes (scope_id);

-- Policies and permissions.
CREATE TABLE IF NOT EXISTS hekatekey_authz_policies (
    policy_id      UUID  PRIMARY KEY,
    client_id      TEXT  NOT NULL REFERENCES hekatekey_authz_servers (client_id) ON DELETE CASCADE,
    name           TEXT  NOT NULL,
    description    TEXT,
    kind           TEXT  NOT NULL,
    logic          TEXT  NOT NULL,
    strategy       TEXT  NOT NULL,
    resource_type  TEXT,
    settings       JSONB NOT NULL,
    UNIQUE (client_id, name)
);

CREATE TABLE IF NOT EXISTS hekatekey_authz_policy_scopes (
    policy_id  UUID NOT NULL REFERENCES hekatekey_authz_policies (policy_id) ON DELETE CASCADE,
    scope_id   UUID NOT NULL REFERENCES hekatekey_authz_scopes (scope_id) ON DELETE CASCADE,
    PRIMARY KEY (policy_id, scope_id)
);

CREATE INDEX IF NOT EXISTS hekatekey_authz_policy_scopes_scope_idx
    ON hekatekey_authz_policy_scopes (scope_id);

-- A resource can go with its owner. The row stays, or a permission about
-- one resource would become one about any.
CREATE TABLE IF NOT EXISTS hekatekey_authz_policy_resources (
    policy_id    UUID NOT NULL REFERENCES hekatekey_authz_policies (policy_id) ON DELETE CASCADE,
    resource_id  UUID REFERENCES hekatekey_authz_resources (resource_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS hekatekey_authz_policy_resources_policy_idx
    ON hekatekey_authz_policy_resources (policy_id);

CREATE INDEX IF NOT EXISTS hekatekey_authz_policy_resources_resource_idx
    ON hekatekey_authz_policy_resources (resource_id);

-- The policies a permission or an aggregated policy applies. One that is
-- applied stays: without its denial, what applies it could grant more. Looked
-- at last, as a whole resource server goes with all of them.
CREATE TABLE IF NOT EXISTS hekatekey_authz_policy_policies (
    policy_id   UUID NOT NULL REFERENCES hekatekey_authz_policies (policy_id) ON DELETE CASCADE,
    applied_id  UUID NOT NULL REFERENCES hekatekey_authz_policies (policy_id) DEFERRABLE INITIALLY DEFERRED,
    PRIMARY KEY (policy_id, applied_id)
);

CREATE INDEX IF NOT EXISTS hekatekey_authz_policy_policies_applied_idx
    ON hekatekey_authz_policy_policies (applied_id);

-- What a policy names: one column of a row, or none once it is gone.
-- `named` is its id in representations, `org_id` that of a member only.
CREATE TABLE IF NOT EXISTS hekatekey_authz_policy_references (
    policy_id        UUID    NOT NULL REFERENCES hekatekey_authz_policies (policy_id) ON DELETE CASCADE,
    position         INTEGER NOT NULL,
    flag             BOOLEAN NOT NULL,
    named            TEXT    NOT NULL,
    org_id           UUID,
    membership_role  TEXT,
    role_id          UUID    REFERENCES hekatekey_keycloak_roles (role_id) ON DELETE SET NULL,
    group_id         UUID    REFERENCES hekatekey_groups (group_id) ON DELETE SET NULL,
    client_scope_id  UUID    REFERENCES hekatekey_keycloak_client_scopes (scope_id) ON DELETE SET NULL,
    client_id        TEXT    REFERENCES hekatekey_oauth_clients (client_id) ON DELETE SET NULL,
    account_id       UUID    REFERENCES hekatekey_keycloak_service_accounts (user_id) ON DELETE SET NULL,
    user_id          UUID,
    PRIMARY KEY (policy_id, position),
    FOREIGN KEY (org_id, user_id) REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS hekatekey_authz_policy_references_role_idx
    ON hekatekey_authz_policy_references (role_id);

CREATE INDEX IF NOT EXISTS hekatekey_authz_policy_references_group_idx
    ON hekatekey_authz_policy_references (group_id);

CREATE INDEX IF NOT EXISTS hekatekey_authz_policy_references_client_scope_idx
    ON hekatekey_authz_policy_references (client_scope_id);

CREATE INDEX IF NOT EXISTS hekatekey_authz_policy_references_client_idx
    ON hekatekey_authz_policy_references (client_id);

CREATE INDEX IF NOT EXISTS hekatekey_authz_policy_references_account_idx
    ON hekatekey_authz_policy_references (account_id);

CREATE INDEX IF NOT EXISTS hekatekey_authz_policy_references_user_idx
    ON hekatekey_authz_policy_references (org_id, user_id);
"#;

/// What is asked of the owners of resources (idempotent; run by
/// [`crate::schema::migrate`]).
pub const TICKET_MIGRATIONS: &str = r#"
-- One scope of a resource, or the whole of one without scopes, that a member
-- or a service account asked its owner for.
CREATE TABLE IF NOT EXISTS hekatekey_authz_permission_tickets (
    ticket_id          UUID        PRIMARY KEY,
    client_id          TEXT        NOT NULL REFERENCES hekatekey_authz_servers (client_id) ON DELETE CASCADE,
    org_id             UUID        NOT NULL,
    resource_id        UUID        NOT NULL REFERENCES hekatekey_authz_resources (resource_id) ON DELETE CASCADE,
    scope_id           UUID        REFERENCES hekatekey_authz_scopes (scope_id) ON DELETE CASCADE,
    requester_user     UUID,
    requester_account  UUID        REFERENCES hekatekey_keycloak_service_accounts (user_id) ON DELETE CASCADE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    granted_at         TIMESTAMPTZ,
    FOREIGN KEY (org_id, requester_user) REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE,
    CHECK ((requester_user IS NULL) <> (requester_account IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_authz_permission_tickets_once_idx
    ON hekatekey_authz_permission_tickets
       (resource_id, coalesce(requester_user, requester_account),
        coalesce(scope_id, '00000000-0000-0000-0000-000000000000'::uuid));

CREATE INDEX IF NOT EXISTS hekatekey_authz_permission_tickets_client_idx
    ON hekatekey_authz_permission_tickets (client_id);

CREATE INDEX IF NOT EXISTS hekatekey_authz_permission_tickets_scope_idx
    ON hekatekey_authz_permission_tickets (scope_id);

CREATE INDEX IF NOT EXISTS hekatekey_authz_permission_tickets_user_idx
    ON hekatekey_authz_permission_tickets (org_id, requester_user);

CREATE INDEX IF NOT EXISTS hekatekey_authz_permission_tickets_account_idx
    ON hekatekey_authz_permission_tickets (requester_account);
"#;

/// Holds for a policy `p` that named resources, all of them gone, and no
/// type it still is about.
const ORPHANED: &str = "p.resource_type IS NULL \
     AND EXISTS (SELECT 1 FROM hekatekey_authz_policy_resources l WHERE l.policy_id = p.policy_id) \
     AND NOT EXISTS (SELECT 1 FROM hekatekey_authz_policy_resources l \
                     WHERE l.policy_id = p.policy_id AND l.resource_id IS NOT NULL)";

/// [`AuthorizationServicesStore`] on PostgreSQL.
#[derive(Clone, Debug)]
pub struct PgAuthorizationServicesStore {
    pool: PgPool,
}

impl PgAuthorizationServicesStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// A transaction whose reads are all of the same moment.
    async fn snapshot(&self) -> Result<Transaction<'static, Postgres>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        Ok(tx)
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn unreadable(what: &str, value: &str) -> Error {
    Error::Database(format!("{what} {value:?} is not known"))
}

#[async_trait]
impl AuthorizationServicesStore for PgAuthorizationServicesStore {
    async fn enable(&self, org_id: Uuid, server: &ResourceServer) -> Result<bool, Error> {
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        enable(&mut conn, org_id, server).await
    }

    async fn disable(
        &self,
        client_id: &str,
        metadata: Option<&ClientMetadata>,
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock_client(&mut tx, client_id).await.map_err(db_err)?;
        let result = sqlx::query("DELETE FROM hekatekey_authz_servers WHERE client_id = $1")
            .bind(client_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if let Some(metadata) = metadata {
            write_metadata(&mut tx, client_id, metadata).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }

    async fn settings(&self, client_id: &str) -> Result<Option<Settings>, Error> {
        // One snapshot: a permission read without a policy it just got
        // would be another permission.
        settings(&mut *self.snapshot().await?, client_id).await
    }

    async fn read(
        &self,
        client_id: &str,
        queries: &[ResourceQuery],
    ) -> Result<Option<(Settings, Vec<Vec<Resource>>)>, Error> {
        let mut tx = self.snapshot().await?;
        let Some(settings) = settings(&mut tx, client_id).await? else {
            return Ok(None);
        };
        let mut found = Vec::with_capacity(queries.len());
        for query in queries {
            found.push(resources(&mut tx, client_id, query).await?);
        }
        Ok(Some((settings, found)))
    }

    async fn resources(
        &self,
        client_id: &str,
        query: &ResourceQuery,
    ) -> Result<(i64, Vec<Resource>), Error> {
        let mut tx = self.snapshot().await?;
        let revision: Option<i64> =
            sqlx::query_scalar("SELECT revision FROM hekatekey_authz_servers WHERE client_id = $1")
                .bind(client_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        match revision {
            None => Ok((0, Vec::new())),
            Some(revision) => Ok((revision, resources(&mut tx, client_id, query).await?)),
        }
    }

    async fn apply(
        &self,
        client_id: &str,
        revision: i64,
        changes: &[Change],
    ) -> Result<Applied, Error> {
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        for _ in 1..ATTEMPTS {
            match changed(&mut conn, client_id, revision, changes, true).await {
                Err(e) if gave_way(&e) => {}
                done => return done.map_err(db_err),
            }
        }
        apply(&mut conn, client_id, revision, changes).await
    }

    async fn shares(&self, client_id: &str, query: &ShareQuery) -> Result<Vec<Policy>, Error> {
        let mut tx = self.snapshot().await?;
        let mut sql: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT p.* FROM hekatekey_authz_policies p WHERE p.kind = 'uma' AND p.client_id = ",
        );
        sql.push_bind(client_id);
        if let Some(id) = query.id {
            sql.push(" AND p.policy_id = ").push_bind(id);
        }
        // It is about one resource, and gone with it.
        sql.push(
            " AND EXISTS (SELECT 1 FROM hekatekey_authz_policy_resources l \
             JOIN hekatekey_authz_resources r USING (resource_id) WHERE l.policy_id = p.policy_id",
        );
        if let Some(resources) = &query.resources {
            sql.push(" AND l.resource_id = ANY(")
                .push_bind(resources)
                .push(")");
        }
        match query.owner {
            None => {}
            Some(Owner::Server) => {
                sql.push(" AND r.owner_user IS NULL AND r.owner_account IS NULL");
            }
            Some(Owner::User(user)) => {
                sql.push(" AND coalesce(r.owner_user, r.owner_account) = ")
                    .push_bind(user);
            }
        }
        sql.push(") ORDER BY p.name, p.policy_id LIMIT ")
            .push_bind(query.max);
        let rows = sql.build().fetch_all(&mut *tx).await.map_err(db_err)?;
        policies(&mut tx, &rows).await
    }

    async fn tickets(&self, client_id: &str, query: &TicketQuery) -> Result<Vec<Ticket>, Error> {
        let mut sql: QueryBuilder<Postgres> = QueryBuilder::new("SELECT * FROM (SELECT ");
        if let Some(requester) = query.apart {
            // All of the requester's, being one for each already.
            sql.push(
                "DISTINCT ON (t.resource_id, t.scope_id, \
                 coalesce(t.requester_user, t.requester_account) = ",
            )
            .push_bind(requester)
            .push(") ");
        }
        sql.push(
            "t.created_at, t.ticket_id, t.resource_id, t.scope_id, \
                 t.granted_at IS NOT NULL AS granted, \
                 coalesce(t.requester_user, t.requester_account) AS requester, \
                 coalesce(r.owner_user, r.owner_account) AS owner \
             FROM hekatekey_authz_permission_tickets t \
             JOIN hekatekey_authz_resources r USING (resource_id) WHERE t.client_id = ",
        );
        sql.push_bind(client_id);
        if let Some(id) = query.id {
            sql.push(" AND t.ticket_id = ").push_bind(id);
        }
        if let Some(resources) = &query.resources {
            sql.push(" AND t.resource_id = ANY(")
                .push_bind(resources)
                .push(")");
        }
        if let Some(scope) = query.scope {
            sql.push(" AND t.scope_id = ").push_bind(scope);
        }
        match query.owner {
            None => {}
            Some(Owner::Server) => {
                sql.push(" AND r.owner_user IS NULL AND r.owner_account IS NULL");
            }
            Some(Owner::User(user)) => {
                sql.push(" AND coalesce(r.owner_user, r.owner_account) = ")
                    .push_bind(user);
            }
        }
        if let Some(requester) = query.requester {
            sql.push(" AND coalesce(t.requester_user, t.requester_account) = ")
                .push_bind(requester);
        }
        if let Some(granted) = query.granted {
            sql.push(" AND (t.granted_at IS NOT NULL) = ")
                .push_bind(granted);
        }
        sql.push(") found ORDER BY created_at, ticket_id LIMIT ")
            .push_bind(query.max);
        let rows = sql.build().fetch_all(&self.pool).await.map_err(db_err)?;
        rows.iter()
            .map(|row| {
                let owner: Option<Uuid> = row.try_get("owner")?;
                Ok(Ticket {
                    id: row.try_get("ticket_id")?,
                    resource: row.try_get("resource_id")?,
                    scope: row.try_get("scope_id")?,
                    owner: owner.map_or(Owner::Server, Owner::User),
                    requester: row.try_get("requester")?,
                    granted: row.try_get("granted")?,
                })
            })
            .collect::<Result<_, sqlx::Error>>()
            .map_err(db_err)
    }

    async fn add_tickets(
        &self,
        client_id: &str,
        tickets: &[NewTicket],
    ) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let mut added = Vec::new();
        for ticket in tickets {
            // Everything is looked up in the resource server and its
            // organization: what is not found there makes no row.
            let id: Option<Uuid> = sqlx::query_scalar(
                "INSERT INTO hekatekey_authz_permission_tickets \
                     (ticket_id, client_id, org_id, resource_id, scope_id, requester_user, \
                      requester_account, granted_at) \
                 SELECT $1, r.client_id, r.org_id, r.resource_id, $4, m.user_id, a.user_id, \
                        CASE WHEN $6 THEN clock_timestamp() END \
                 FROM hekatekey_authz_resources r \
                 LEFT JOIN hekatekey_keycloak_service_accounts a \
                     ON a.org_id = r.org_id AND a.user_id = $5 \
                 LEFT JOIN hekatekey_memberships m \
                     ON m.org_id = r.org_id AND m.user_id = $5 AND a.user_id IS NULL \
                 WHERE r.client_id = $2 AND r.resource_id = $3 \
                   AND coalesce(m.user_id, a.user_id) IS NOT NULL \
                   AND ($4::uuid IS NULL OR EXISTS \
                        (SELECT 1 FROM hekatekey_authz_scopes s \
                         WHERE s.client_id = $2 AND s.scope_id = $4)) \
                 ON CONFLICT DO NOTHING RETURNING ticket_id",
            )
            .bind(Uuid::new_v4())
            .bind(client_id)
            .bind(ticket.resource)
            .bind(ticket.scope)
            .bind(ticket.requester)
            .bind(ticket.granted)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
            added.extend(id);
        }
        tx.commit().await.map_err(db_err)?;
        Ok(added)
    }

    async fn grant_ticket(&self, client_id: &str, id: Uuid, granted: bool) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_authz_permission_tickets \
             SET granted_at = CASE WHEN $3 THEN coalesce(granted_at, clock_timestamp()) END \
             WHERE client_id = $1 AND ticket_id = $2",
        )
        .bind(client_id)
        .bind(id)
        .bind(granted)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_ticket(&self, client_id: &str, id: Uuid) -> Result<bool, Error> {
        let result = sqlx::query(
            "DELETE FROM hekatekey_authz_permission_tickets WHERE client_id = $1 AND ticket_id = $2",
        )
        .bind(client_id)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }
}

/// How often a change is tried while something that it names is being
/// deleted. A deletion takes the thing and then what names it, a change the
/// other way round, so the two could wait for each other. The change is what
/// can be made again: it waits less than a deadlock takes to be noticed.
const ATTEMPTS: usize = 8;

fn gave_way(e: &sqlx::Error) -> bool {
    let code = e.as_database_error().and_then(|e| e.code());
    // lock_not_available, deadlock_detected
    matches!(code.as_deref(), Some("55P03" | "40P01"))
}

/// Take the client's row before anything of its resource server, as its
/// deletion does.
async fn lock_client(conn: &mut PgConnection, client_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1 FROM hekatekey_oauth_clients WHERE client_id = $1 FOR NO KEY UPDATE")
        .bind(client_id)
        .execute(conn)
        .await?;
    Ok(())
}

pub(crate) async fn enable(
    conn: &mut PgConnection,
    org_id: Uuid,
    server: &ResourceServer,
) -> Result<bool, Error> {
    let mut tx = conn.begin().await.map_err(db_err)?;
    // Whoever changes the metadata waits here, or is waited for.
    let metadata: Option<Json<ClientMetadata>> = sqlx::query_scalar(
        "SELECT metadata FROM hekatekey_oauth_clients WHERE client_id = $1 AND org_id = $2 \
         FOR NO KEY UPDATE",
    )
    .bind(&server.client_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    if metadata.is_some_and(|metadata| !metadata.can_be_resource_server()) {
        return Err(Error::bad_request(NEEDS_CONFIDENTIAL));
    }
    let result = sqlx::query(
        "INSERT INTO hekatekey_authz_servers (client_id, org_id, remote_management, enforcement, strategy) \
         SELECT client_id, org_id, $3, $4, $5 FROM hekatekey_oauth_clients \
         WHERE client_id = $1 AND org_id = $2 ON CONFLICT (client_id) DO NOTHING",
    )
    .bind(&server.client_id)
    .bind(org_id)
    .bind(server.allow_remote_resource_management)
    .bind(server.enforcement.as_str())
    .bind(server.strategy.as_str())
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(result.rows_affected() > 0)
}

/// Whether `metadata` allows what the client is. The caller holds the lock
/// on the client's row that [`enable`] takes.
pub(crate) async fn allows(
    conn: &mut PgConnection,
    client_id: &str,
    metadata: &ClientMetadata,
) -> Result<bool, Error> {
    if metadata.can_be_resource_server() {
        return Ok(true);
    }
    sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM hekatekey_authz_servers WHERE client_id = $1)",
    )
    .bind(client_id)
    .fetch_one(conn)
    .await
    .map_err(db_err)
}

fn strategy(row: &PgRow) -> Result<Strategy, Error> {
    let text: String = row.try_get("strategy").map_err(db_err)?;
    Strategy::parse(&text).ok_or_else(|| unreadable("decision strategy", &text))
}

pub(crate) async fn settings(
    conn: &mut PgConnection,
    client_id: &str,
) -> Result<Option<Settings>, Error> {
    let Some(row) = sqlx::query(
        "SELECT revision, remote_management, enforcement, strategy FROM hekatekey_authz_servers WHERE client_id = $1",
    )
    .bind(client_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    else {
        return Ok(None);
    };
    let revision = row.try_get("revision").map_err(db_err)?;
    let enforcement: String = row.try_get("enforcement").map_err(db_err)?;
    let server = ResourceServer {
        client_id: client_id.to_string(),
        allow_remote_resource_management: row.try_get("remote_management").map_err(db_err)?,
        enforcement: Enforcement::parse(&enforcement)
            .ok_or_else(|| unreadable("enforcement mode", &enforcement))?,
        strategy: strategy(&row)?,
    };
    type ScopeTuple = (Uuid, String, Option<String>, Option<String>);
    let scopes: Vec<ScopeTuple> = sqlx::query_as(
        "SELECT scope_id, name, display_name, icon_uri FROM hekatekey_authz_scopes \
         WHERE client_id = $1 ORDER BY name",
    )
    .bind(client_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let scopes = scopes
        .into_iter()
        .map(|(id, name, display_name, icon_uri)| Scope {
            id,
            name,
            display_name,
            icon_uri,
        })
        .collect();

    // What owners share is read apart, for the resources somebody asks for.
    let rows = sqlx::query(&format!(
        "SELECT p.* FROM hekatekey_authz_policies p \
         WHERE p.client_id = $1 AND p.kind <> 'uma' AND NOT ({ORPHANED}) ORDER BY p.name"
    ))
    .bind(client_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let policies = policies(conn, &rows).await?;
    Ok(Some(Settings {
        revision,
        server,
        scopes,
        policies,
    }))
}

/// The policies of `rows`, with what they link to.
async fn policies(conn: &mut PgConnection, rows: &[PgRow]) -> Result<Vec<Policy>, Error> {
    let mut policies = Vec::with_capacity(rows.len());
    for row in rows {
        let kind: String = row.try_get("kind").map_err(db_err)?;
        let logic: String = row.try_get("logic").map_err(db_err)?;
        let settings: Json<BTreeMap<String, String>> = row.try_get("settings").map_err(db_err)?;
        policies.push(Policy {
            id: row.try_get("policy_id").map_err(db_err)?,
            name: row.try_get("name").map_err(db_err)?,
            description: row.try_get("description").map_err(db_err)?,
            kind: PolicyKind::parse(&kind).ok_or_else(|| unreadable("policy type", &kind))?,
            logic: Logic::parse(&logic).ok_or_else(|| unreadable("logic", &logic))?,
            strategy: strategy(row)?,
            resource_type: row.try_get("resource_type").map_err(db_err)?,
            references: Vec::new(),
            settings: settings.0,
            resources: Vec::new(),
            scopes: Vec::new(),
            policies: Vec::new(),
        });
    }
    let ids: Vec<Uuid> = policies.iter().map(|policy| policy.id).collect();
    let mut links = Vec::new();
    for sql in [
        "SELECT l.policy_id, l.resource_id FROM hekatekey_authz_policy_resources l \
         JOIN hekatekey_authz_resources r USING (resource_id) \
         WHERE l.policy_id = ANY($1) ORDER BY r.name, r.resource_id",
        "SELECT l.policy_id, l.scope_id FROM hekatekey_authz_policy_scopes l \
         JOIN hekatekey_authz_scopes s USING (scope_id) WHERE l.policy_id = ANY($1) ORDER BY s.name",
        "SELECT l.policy_id, l.applied_id FROM hekatekey_authz_policy_policies l \
         JOIN hekatekey_authz_policies p ON p.policy_id = l.applied_id \
         WHERE l.policy_id = ANY($1) ORDER BY p.name",
    ] {
        links.push(linked(conn, sql, &ids).await?);
    }
    let mut references: HashMap<Uuid, Vec<Reference>> = HashMap::new();
    for row in sqlx::query(
        "SELECT * FROM hekatekey_authz_policy_references WHERE policy_id = ANY($1) ORDER BY position",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?
    {
        let policy: Uuid = row.try_get("policy_id").map_err(db_err)?;
        references.entry(policy).or_default().push(Reference {
            target: target(&row)?,
            id: row.try_get("named").map_err(db_err)?,
            flag: row.try_get("flag").map_err(db_err)?,
        });
    }
    for policy in &mut policies {
        policy.resources = links[0].remove(&policy.id).unwrap_or_default();
        policy.scopes = links[1].remove(&policy.id).unwrap_or_default();
        policy.policies = links[2].remove(&policy.id).unwrap_or_default();
        policy.references = references.remove(&policy.id).unwrap_or_default();
    }
    Ok(policies)
}

async fn linked(
    conn: &mut PgConnection,
    sql: &str,
    ids: &[Uuid],
) -> Result<HashMap<Uuid, Vec<Uuid>>, Error> {
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(sql)
        .bind(ids)
        .fetch_all(conn)
        .await
        .map_err(db_err)?;
    let mut out: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for (from, to) in rows {
        out.entry(from).or_default().push(to);
    }
    Ok(out)
}

fn target(row: &PgRow) -> Result<Option<Target>, Error> {
    let id = |column: &str| row.try_get::<Option<Uuid>, _>(column).map_err(db_err);
    let text = |column: &str| row.try_get::<Option<String>, _>(column).map_err(db_err);
    if let Some(role) = text("membership_role")? {
        return Ok(Some(Target::MembershipRole(normalize_role(&role))));
    }
    Ok((id("role_id")?.map(Target::Role))
        .or(id("group_id")?.map(Target::Group))
        .or(id("client_scope_id")?.map(Target::ClientScope))
        .or(text("client_id")?.map(Target::Client))
        .or(id("account_id")?.map(Target::User))
        .or(id("user_id")?.map(Target::User)))
}

/// `text` as a `LIKE` pattern for a part of a value, `*` being anything.
fn like(text: &str) -> String {
    let mut pattern = String::from("%");
    for c in text.to_lowercase().chars() {
        match c {
            '*' => pattern.push('%'),
            '%' | '_' | '\\' => pattern.extend(['\\', c]),
            c => pattern.push(c),
        }
    }
    pattern.push('%');
    pattern
}

pub(crate) async fn resources(
    conn: &mut PgConnection,
    client_id: &str,
    query: &ResourceQuery,
) -> Result<Vec<Resource>, Error> {
    let mut sql: QueryBuilder<Postgres> = QueryBuilder::new(if query.brief {
        "SELECT r.resource_id, r.name, NULL::text AS display_name, r.kind, '{}'::text[] AS uris, \
         NULL::text AS icon_uri, r.owner_user, r.owner_account, r.owner_managed_access, \
         '{}'::jsonb AS attributes FROM hekatekey_authz_resources r WHERE r.client_id = "
    } else {
        "SELECT r.* FROM hekatekey_authz_resources r WHERE r.client_id = "
    });
    sql.push_bind(client_id);
    if let Some(ids) = &query.ids {
        sql.push(" AND r.resource_id = ANY(")
            .push_bind(ids)
            .push(")");
    }
    if let Some(mentioned) = &query.mentioned {
        sql.push(" AND (r.resource_id::text = ANY(")
            .push_bind(mentioned)
            .push(") OR (")
            .push(match (&query.owner, &query.ids) {
                (None, None) => "r.owner_user IS NULL AND r.owner_account IS NULL AND ",
                _ => "",
            })
            .push("r.name = ANY(")
            .push_bind(mentioned)
            .push(")))");
    }
    for (column, value) in [("name", &query.name_like), ("kind", &query.kind_like)] {
        if let Some(value) = value {
            sql.push(format!(" AND lower(r.{column}) LIKE "))
                .push_bind(like(value));
        }
    }
    if let Some(name) = &query.name {
        sql.push(" AND lower(r.name) = lower(")
            .push_bind(name)
            .push(")");
    }
    if let Some(kinds) = &query.kinds {
        sql.push(" AND r.kind = ANY(").push_bind(kinds).push(")");
    }
    if let Some(uri) = &query.uri {
        sql.push(" AND EXISTS (SELECT 1 FROM unnest(r.uris) uri WHERE lower(uri) = lower(")
            .push_bind(uri)
            .push("))");
    }
    match query.owner {
        None => {}
        Some(Owner::Server) => {
            sql.push(" AND r.owner_user IS NULL AND r.owner_account IS NULL");
        }
        Some(Owner::User(user)) => {
            sql.push(" AND (r.owner_user = ")
                .push_bind(user)
                .push(" OR r.owner_account = ")
                .push_bind(user)
                .push(")");
        }
    }
    if let Some(scopes) = &query.any_scope {
        sql.push(
            " AND EXISTS (SELECT 1 FROM hekatekey_authz_resource_scopes l \
             WHERE l.resource_id = r.resource_id AND l.scope_id = ANY(",
        )
        .push_bind(scopes)
        .push("))");
    }
    if query.with_uris {
        sql.push(" AND cardinality(r.uris) > 0");
    }
    sql.push(" ORDER BY r.name, r.resource_id OFFSET ")
        .push_bind(query.first.max(0))
        .push(" LIMIT ")
        .push_bind(query.max.filter(|max| *max >= 0));
    let rows = sql.build().fetch_all(&mut *conn).await.map_err(db_err)?;

    let mut found = Vec::with_capacity(rows.len());
    for row in &rows {
        let attributes: Json<BTreeMap<String, Vec<String>>> =
            row.try_get("attributes").map_err(db_err)?;
        let user: Option<Uuid> = row.try_get("owner_user").map_err(db_err)?;
        let account: Option<Uuid> = row.try_get("owner_account").map_err(db_err)?;
        found.push(Resource {
            id: row.try_get("resource_id").map_err(db_err)?,
            name: row.try_get("name").map_err(db_err)?,
            display_name: row.try_get("display_name").map_err(db_err)?,
            kind: row.try_get("kind").map_err(db_err)?,
            uris: row.try_get("uris").map_err(db_err)?,
            icon_uri: row.try_get("icon_uri").map_err(db_err)?,
            owner: user.or(account).map_or(Owner::Server, Owner::User),
            owner_managed_access: row.try_get("owner_managed_access").map_err(db_err)?,
            attributes: attributes.0,
            scopes: Vec::new(),
        });
    }
    let ids: Vec<Uuid> = found.iter().map(|resource| resource.id).collect();
    let mut scopes = linked(
        conn,
        "SELECT l.resource_id, l.scope_id FROM hekatekey_authz_resource_scopes l \
         JOIN hekatekey_authz_scopes s USING (scope_id) WHERE l.resource_id = ANY($1) ORDER BY s.name",
        &ids,
    )
    .await?;
    for resource in &mut found {
        resource.scopes = scopes.remove(&resource.id).unwrap_or_default();
    }
    Ok(found)
}

/// Apply `changes` in a transaction, or in a savepoint of the one `conn` is
/// in.
pub(crate) async fn apply(
    conn: &mut PgConnection,
    client_id: &str,
    revision: i64,
    changes: &[Change],
) -> Result<Applied, Error> {
    (changed(conn, client_id, revision, changes, false).await).map_err(db_err)
}

async fn changed(
    conn: &mut PgConnection,
    client_id: &str,
    revision: i64,
    changes: &[Change],
    gives_way: bool,
) -> Result<Applied, sqlx::Error> {
    let mut tx = conn.begin().await?;
    lock_client(&mut tx, client_id).await?;
    // One writer at a time, so that what a change refers to stays.
    let server: Option<(Uuid, i64)> = sqlx::query_as(
        "SELECT org_id, revision FROM hekatekey_authz_servers WHERE client_id = $1 FOR UPDATE",
    )
    .bind(client_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((org_id, current)) = server else {
        return Ok(Applied::Missing);
    };
    if current != revision {
        return Ok(Applied::Stale);
    }
    if gives_way {
        // Only from here on: before, it waits for its turn.
        sqlx::query("SET LOCAL lock_timeout = '400ms'")
            .execute(&mut *tx)
            .await?;
    }
    forget_orphans(&mut tx, client_id).await?;
    for change in changes {
        match write(&mut tx, org_id, client_id, change).await {
            Ok(Applied::Done) => {}
            Ok(other) => return Ok(other),
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                return Ok(Applied::Conflict)
            }
            Err(sqlx::Error::Database(e)) if e.is_foreign_key_violation() => {
                return Ok(Applied::Missing)
            }
            Err(e) => return Err(e),
        }
    }
    forget_orphans(&mut tx, client_id).await?;
    sqlx::query("UPDATE hekatekey_authz_servers SET revision = nextval('hekatekey_authz_revisions') WHERE client_id = $1")
        .bind(client_id)
        .execute(&mut *tx)
        .await?;
    // Only one constraint waits until here: that of the policies applied.
    match sqlx::query("SET CONSTRAINTS ALL IMMEDIATE")
        .execute(&mut *tx)
        .await
    {
        Err(sqlx::Error::Database(e)) if e.is_foreign_key_violation() => return Ok(Applied::InUse),
        done => done?,
    };
    tx.commit().await?;
    Ok(Applied::Done)
}

async fn forget_orphans(conn: &mut PgConnection, client_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query(&format!(
        "DELETE FROM hekatekey_authz_policies p WHERE p.client_id = $1 AND {ORPHANED}"
    ))
    .bind(client_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// `Missing` when there was nothing to write over.
fn written(result: &PgQueryResult) -> Applied {
    if result.rows_affected() == 0 {
        Applied::Missing
    } else {
        Applied::Done
    }
}

async fn write(
    conn: &mut PgConnection,
    org_id: Uuid,
    client_id: &str,
    change: &Change,
) -> Result<Applied, sqlx::Error> {
    match change {
        Change::Server(server) => {
            sqlx::query(
                "UPDATE hekatekey_authz_servers \
                 SET remote_management = $2, enforcement = $3, strategy = $4 WHERE client_id = $1",
            )
            .bind(client_id)
            .bind(server.allow_remote_resource_management)
            .bind(server.enforcement.as_str())
            .bind(server.strategy.as_str())
            .execute(conn)
            .await?;
        }
        Change::AddScope(scope) | Change::SetScope(scope) => {
            let new = matches!(change, Change::AddScope(_));
            let result = sqlx::query(if new {
                "INSERT INTO hekatekey_authz_scopes \
                     (scope_id, client_id, name, display_name, icon_uri) \
                 VALUES ($1, $2, $3, $4, $5)"
            } else {
                "UPDATE hekatekey_authz_scopes \
                 SET name = $3, display_name = $4, icon_uri = $5 \
                 WHERE scope_id = $1 AND client_id = $2"
            })
            .bind(scope.id)
            .bind(client_id)
            .bind(&scope.name)
            .bind(&scope.display_name)
            .bind(&scope.icon_uri)
            .execute(conn)
            .await?;
            return Ok(written(&result));
        }
        Change::AddResource(resource) => {
            return write_resource(conn, org_id, client_id, resource, true).await
        }
        Change::SetResource(resource) => {
            return write_resource(conn, org_id, client_id, resource, false).await
        }
        Change::AddPolicy(policy) => {
            return write_policy(conn, org_id, client_id, policy, true).await
        }
        Change::SetPolicy(policy) => {
            return write_policy(conn, org_id, client_id, policy, false).await
        }
        Change::DeleteScope(id) => {
            delete(conn, "hekatekey_authz_scopes", "scope_id", client_id, *id).await?;
        }
        Change::DeleteResource(id) => {
            delete(
                conn,
                "hekatekey_authz_resources",
                "resource_id",
                client_id,
                *id,
            )
            .await?;
        }
        Change::DeletePolicy(id) => {
            delete(
                conn,
                "hekatekey_authz_policies",
                "policy_id",
                client_id,
                *id,
            )
            .await?;
        }
    }
    Ok(Applied::Done)
}

async fn delete(
    conn: &mut PgConnection,
    table: &str,
    column: &str,
    client_id: &str,
    id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(&format!(
        "DELETE FROM {table} WHERE client_id = $1 AND {column} = $2"
    ))
    .bind(client_id)
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether `id`, a member's or a service account's, is an account's.
async fn is_account(conn: &mut PgConnection, org_id: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM hekatekey_keycloak_service_accounts WHERE org_id = $1 AND user_id = $2)",
    )
    .bind(org_id)
    .bind(id)
    .fetch_one(conn)
    .await
}

/// Put `ids` in place of what `owner` links to in `table`, all of them being
/// of the resource server `client_id`.
async fn link(
    conn: &mut PgConnection,
    (table, own, other): (&str, &str, &str),
    (from, key): (&str, &str),
    client_id: &str,
    owner: Uuid,
    new: bool,
    ids: &[Uuid],
) -> Result<bool, sqlx::Error> {
    if !new {
        sqlx::query(&format!("DELETE FROM {table} WHERE {own} = $1"))
            .bind(owner)
            .execute(&mut *conn)
            .await?;
    }
    if ids.is_empty() {
        return Ok(true);
    }
    let result = sqlx::query(&format!(
        "INSERT INTO {table} ({own}, {other}) \
         SELECT $1, {key} FROM {from} WHERE client_id = $2 AND {key} = ANY($3)"
    ))
    .bind(owner)
    .bind(client_id)
    .bind(ids)
    .execute(&mut *conn)
    .await?;
    Ok(result.rows_affected() == ids.len() as u64)
}

async fn write_resource(
    conn: &mut PgConnection,
    org_id: Uuid,
    client_id: &str,
    resource: &Resource,
    new: bool,
) -> Result<Applied, sqlx::Error> {
    let (user, account) = match resource.owner {
        Owner::Server => (None, None),
        Owner::User(id) if is_account(conn, org_id, id).await? => (None, Some(id)),
        Owner::User(id) => (Some(id), None),
    };
    let result = sqlx::query(if new {
        "INSERT INTO hekatekey_authz_resources \
             (resource_id, client_id, org_id, name, display_name, kind, uris, icon_uri, \
              owner_user, owner_account, owner_managed_access, attributes) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"
    } else {
        "UPDATE hekatekey_authz_resources SET name = $4, display_name = $5, kind = $6, \
             uris = $7, icon_uri = $8, owner_user = $9, owner_account = $10, \
             owner_managed_access = $11, attributes = $12 \
         WHERE resource_id = $1 AND client_id = $2 AND org_id = $3"
    })
    .bind(resource.id)
    .bind(client_id)
    .bind(org_id)
    .bind(&resource.name)
    .bind(&resource.display_name)
    .bind(&resource.kind)
    .bind(&resource.uris)
    .bind(&resource.icon_uri)
    .bind(user)
    .bind(account)
    .bind(resource.owner_managed_access)
    .bind(Json(&resource.attributes))
    .execute(&mut *conn)
    .await?;
    if written(&result) == Applied::Missing {
        return Ok(Applied::Missing);
    }
    let linked = link(
        conn,
        ("hekatekey_authz_resource_scopes", "resource_id", "scope_id"),
        ("hekatekey_authz_scopes", "scope_id"),
        client_id,
        resource.id,
        new,
        &resource.scopes,
    )
    .await?;
    Ok(if linked {
        Applied::Done
    } else {
        Applied::Missing
    })
}

async fn write_policy(
    conn: &mut PgConnection,
    org_id: Uuid,
    client_id: &str,
    policy: &Policy,
    new: bool,
) -> Result<Applied, sqlx::Error> {
    let result = sqlx::query(if new {
        "INSERT INTO hekatekey_authz_policies \
             (policy_id, client_id, name, description, kind, logic, strategy, resource_type, settings) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"
    } else {
        "UPDATE hekatekey_authz_policies SET name = $3, description = $4, kind = $5, logic = $6, \
             strategy = $7, resource_type = $8, settings = $9 \
         WHERE policy_id = $1 AND client_id = $2"
    })
    .bind(policy.id)
    .bind(client_id)
    .bind(&policy.name)
    .bind(&policy.description)
    .bind(policy.kind.as_str())
    .bind(policy.logic.as_str())
    .bind(policy.strategy.as_str())
    .bind(&policy.resource_type)
    .bind(Json(&policy.settings))
    .execute(&mut *conn)
    .await?;
    if written(&result) == Applied::Missing {
        return Ok(Applied::Missing);
    }
    for (table, from, ids) in [
        (
            (
                "hekatekey_authz_policy_resources",
                "policy_id",
                "resource_id",
            ),
            ("hekatekey_authz_resources", "resource_id"),
            &policy.resources,
        ),
        (
            ("hekatekey_authz_policy_scopes", "policy_id", "scope_id"),
            ("hekatekey_authz_scopes", "scope_id"),
            &policy.scopes,
        ),
        (
            ("hekatekey_authz_policy_policies", "policy_id", "applied_id"),
            ("hekatekey_authz_policies", "policy_id"),
            &policy.policies,
        ),
    ] {
        if !link(conn, table, from, client_id, policy.id, new, ids).await? {
            return Ok(Applied::Missing);
        }
    }
    if !new {
        sqlx::query("DELETE FROM hekatekey_authz_policy_references WHERE policy_id = $1")
            .bind(policy.id)
            .execute(&mut *conn)
            .await?;
    }
    for (position, reference) in policy.references.iter().enumerate() {
        if !put_reference(conn, org_id, policy.id, position as i32, reference).await? {
            return Ok(Applied::Missing);
        }
    }
    Ok(Applied::Done)
}

/// `false`: what it names is not of the organization.
async fn put_reference(
    conn: &mut PgConnection,
    org_id: Uuid,
    policy_id: Uuid,
    position: i32,
    reference: &Reference,
) -> Result<bool, sqlx::Error> {
    // The column, and where in the organization its value must be found.
    let (column, found) = match &reference.target {
        None => ("membership_role", "SELECT NULL::text"),
        Some(Target::MembershipRole(_)) => ("membership_role", "SELECT $5::text"),
        Some(Target::Role(_)) => (
            "role_id",
            "SELECT role_id FROM hekatekey_keycloak_roles WHERE org_id = $4 AND role_id::text = $5",
        ),
        Some(Target::Group(_)) => (
            "group_id",
            "SELECT group_id FROM hekatekey_groups WHERE org_id = $4 AND group_id::text = $5",
        ),
        Some(Target::ClientScope(_)) => (
            "client_scope_id",
            "SELECT scope_id FROM hekatekey_keycloak_client_scopes \
             WHERE org_id = $4 AND scope_id::text = $5",
        ),
        Some(Target::Client(_)) => (
            "client_id",
            "SELECT client_id FROM hekatekey_oauth_clients WHERE org_id = $4 AND client_id = $5",
        ),
        Some(Target::User(id)) if is_account(conn, org_id, *id).await? => (
            "account_id",
            "SELECT user_id FROM hekatekey_keycloak_service_accounts \
             WHERE org_id = $4 AND user_id::text = $5",
        ),
        Some(Target::User(_)) => (
            "user_id",
            "SELECT user_id FROM hekatekey_memberships WHERE org_id = $4 AND user_id::text = $5",
        ),
    };
    let value = match &reference.target {
        None => String::new(),
        Some(Target::MembershipRole(role)) => role.as_str().to_string(),
        Some(Target::Client(id)) => id.clone(),
        Some(Target::Role(id) | Target::User(id) | Target::Group(id) | Target::ClientScope(id)) => {
            id.to_string()
        }
    };
    let result = sqlx::query(&format!(
        "INSERT INTO hekatekey_authz_policy_references \
             (policy_id, position, flag, named, org_id, {column}) \
         SELECT $1, $2, $3, $6, CASE WHEN $7 THEN $4::uuid END, found.value \
         FROM ({found}) AS found (value) WHERE $5::text IS NOT NULL"
    ))
    .bind(policy_id)
    .bind(position)
    .bind(reference.flag)
    .bind(org_id)
    .bind(value)
    .bind(&reference.id)
    .bind(column == "user_id")
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}
