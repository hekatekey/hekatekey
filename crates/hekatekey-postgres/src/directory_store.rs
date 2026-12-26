//! LDAP directories, their mappers, the members imported from them and the
//! lease of the instance that synchronizes one.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::ldap::component::{Component, STORAGE_PROVIDER};
use hekatekey_identity::ldap::import::PlannedDirectory;
use hekatekey_identity::ldap::store::{
    DirectoryStore, ImportError, Link, StoredComponent, SyncKind, SyncState,
};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{ScimStoreError, UserWrite};
use hekatekey_identity::signing_key::SealedPrivateKey;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, PgExecutor, PgPool, Row};
use uuid::Uuid;

use crate::member_names;
use crate::scim_store::{insert_membership, insert_scim_user};

/// The schema (idempotent; run by [`crate::schema::migrate`]).
pub const MIGRATIONS: &str = r#"
-- A directory, or a mapper of one. Ids are chosen by the realm (an import
-- keeps them), so they are only unique in it.
CREATE TABLE IF NOT EXISTS hekatekey_components (
    org_id         UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    component_id   TEXT        NOT NULL,
    parent_id      TEXT,
    name           TEXT        NOT NULL,
    provider_id    TEXT        NOT NULL,
    provider_type  TEXT        NOT NULL,
    sub_type       TEXT,
    config         JSONB       NOT NULL,
    -- The bind password, sealed.
    secret_kek_id       TEXT,
    secret_wrapped_dek  BYTEA,
    secret_dek_nonce    BYTEA,
    secret_ciphertext   BYTEA,
    secret_nonce        BYTEA,
    revision       UUID        NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, component_id),
    FOREIGN KEY (org_id, parent_id) REFERENCES hekatekey_components (org_id, component_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS hekatekey_components_parent_idx
    ON hekatekey_components (org_id, parent_id);

-- When each directory was synchronized, and who is doing it now.
CREATE TABLE IF NOT EXISTS hekatekey_directory_sync (
    org_id        UUID        NOT NULL,
    component_id  TEXT        NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    full_at       TIMESTAMPTZ,
    changed_at    TIMESTAMPTZ,
    check_at      TIMESTAMPTZ,
    failed_at     TIMESTAMPTZ,
    holder        UUID,
    leased_until  TIMESTAMPTZ,
    PRIMARY KEY (org_id, component_id),
    FOREIGN KEY (org_id, component_id) REFERENCES hekatekey_components (org_id, component_id) ON DELETE CASCADE
);

-- A member who comes from a directory, by the entry's stable identifier.
-- Gone with the membership or the directory.
CREATE TABLE IF NOT EXISTS hekatekey_directory_users (
    org_id        UUID        NOT NULL,
    component_id  TEXT        NOT NULL,
    external_id   TEXT        NOT NULL,
    user_id       UUID        NOT NULL UNIQUE,
    dn            TEXT        NOT NULL,
    suspended     BOOLEAN     NOT NULL DEFAULT FALSE,
    groups        UUID[]      NOT NULL DEFAULT '{}',
    roles         UUID[]      NOT NULL DEFAULT '{}',
    checked_at    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (org_id, component_id, external_id),
    FOREIGN KEY (org_id, component_id) REFERENCES hekatekey_components (org_id, component_id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, user_id) REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS hekatekey_directory_users_checked_idx
    ON hekatekey_directory_users (org_id, component_id, checked_at);
"#;

const COMPONENT_COLUMNS: &str = "c.org_id, c.component_id, c.parent_id, c.name, c.provider_id, \
    c.provider_type, c.sub_type, c.config, c.secret_kek_id, c.secret_wrapped_dek, \
    c.secret_dek_nonce, c.secret_ciphertext, c.secret_nonce, c.revision";

const LINK_COLUMNS: &str =
    "org_id, component_id, external_id, user_id, dn, suspended, groups, roles, checked_at";

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn component_from_row(row: &PgRow) -> Result<StoredComponent, sqlx::Error> {
    let secret = match row.try_get::<Option<String>, _>("secret_kek_id")? {
        Some(kek_id) => Some(SealedPrivateKey {
            kek_id,
            wrapped_dek: row.try_get("secret_wrapped_dek")?,
            dek_nonce: row.try_get("secret_dek_nonce")?,
            ciphertext: row.try_get("secret_ciphertext")?,
            nonce: row.try_get("secret_nonce")?,
        }),
        None => None,
    };
    let Json(config) = row.try_get("config")?;
    Ok(StoredComponent {
        component: Component {
            id: row.try_get("component_id")?,
            name: row.try_get("name")?,
            provider_id: row.try_get("provider_id")?,
            provider_type: row.try_get("provider_type")?,
            parent_id: row.try_get("parent_id")?,
            sub_type: row.try_get("sub_type")?,
            config,
        },
        secret,
        revision: row.try_get("revision")?,
    })
}

fn link_from_row(row: &PgRow) -> Result<Link, sqlx::Error> {
    Ok(Link {
        org_id: row.try_get("org_id")?,
        component_id: row.try_get("component_id")?,
        external_id: row.try_get("external_id")?,
        user_id: row.try_get("user_id")?,
        dn: row.try_get("dn")?,
        suspended: row.try_get("suspended")?,
        groups: row.try_get("groups")?,
        roles: row.try_get("roles")?,
        checked_at: row.try_get("checked_at")?,
    })
}

fn all<T>(rows: &[PgRow], read: fn(&PgRow) -> Result<T, sqlx::Error>) -> Result<Vec<T>, Error> {
    rows.iter()
        .map(read)
        .collect::<Result<_, _>>()
        .map_err(db_err)
}

/// Never synchronized.
async fn insert_sync<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
    component_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO hekatekey_directory_sync (org_id, component_id) VALUES ($1, $2)")
        .bind(org_id)
        .bind(component_id)
        .execute(executor)
        .await
        .map(|_| ())
}

/// Create an imported directory with its mappers. `false`, and nothing
/// changed: it is there already.
pub(crate) async fn import_directory(
    conn: &mut PgConnection,
    org_id: Uuid,
    directory: &PlannedDirectory,
) -> Result<bool, sqlx::Error> {
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM hekatekey_components WHERE org_id = $1 AND component_id = $2)",
    )
    .bind(org_id)
    .bind(&directory.component.id)
    .fetch_one(&mut *conn)
    .await?;
    if known {
        return Ok(false);
    }
    for component in std::iter::once(&directory.component).chain(&directory.mappers) {
        let stored = StoredComponent {
            component: component.clone(),
            secret: None,
            revision: Uuid::new_v4(),
        };
        if !insert(&mut *conn, org_id, &stored).await? {
            return Err(sqlx::Error::Protocol(format!(
                "a component with the id {} exists",
                component.id
            )));
        }
    }
    insert_sync(&mut *conn, org_id, &directory.component.id).await?;
    Ok(true)
}

pub(crate) async fn insert_link<'e>(
    executor: impl PgExecutor<'e>,
    link: &Link,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(&format!(
        "INSERT INTO hekatekey_directory_users ({LINK_COLUMNS}) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING"
    ))
    .bind(link.org_id)
    .bind(&link.component_id)
    .bind(&link.external_id)
    .bind(link.user_id)
    .bind(&link.dn)
    .bind(link.suspended)
    .bind(&link.groups)
    .bind(&link.roles)
    .bind(link.checked_at)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// `false`: the id is taken, or the parent is not there.
async fn insert<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
    stored: &StoredComponent,
) -> Result<bool, sqlx::Error> {
    let (component, secret) = (&stored.component, stored.secret.as_ref());
    let result = sqlx::query(
        "INSERT INTO hekatekey_components \
             (org_id, component_id, parent_id, name, provider_id, provider_type, sub_type, config, \
              secret_kek_id, secret_wrapped_dek, secret_dek_nonce, secret_ciphertext, \
              secret_nonce, revision) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(org_id)
    .bind(&component.id)
    .bind(&component.parent_id)
    .bind(&component.name)
    .bind(&component.provider_id)
    .bind(&component.provider_type)
    .bind(&component.sub_type)
    .bind(Json(&component.config))
    .bind(secret.map(|s| &s.kek_id))
    .bind(secret.map(|s| &s.wrapped_dek))
    .bind(secret.map(|s| &s.dek_nonce))
    .bind(secret.map(|s| &s.ciphertext))
    .bind(secret.map(|s| &s.nonce))
    .bind(stored.revision)
    .execute(executor)
    .await;
    match result {
        Ok(_) => Ok(true),
        Err(sqlx::Error::Database(e))
            if e.is_unique_violation() || e.is_foreign_key_violation() =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

#[derive(Clone, Debug)]
pub struct PgDirectoryStore {
    pool: PgPool,
}

impl PgDirectoryStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl DirectoryStore for PgDirectoryStore {
    async fn components(&self, org_id: Uuid) -> Result<Vec<StoredComponent>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {COMPONENT_COLUMNS} FROM hekatekey_components c WHERE c.org_id = $1 \
             ORDER BY c.name, c.component_id"
        ))
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        all(&rows, component_from_row)
    }

    async fn create_components(
        &self,
        org_id: Uuid,
        components: &[StoredComponent],
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        for stored in components {
            if !insert(&mut *tx, org_id, stored).await.map_err(db_err)? {
                return Ok(false);
            }
            if stored.component.provider_type == STORAGE_PROVIDER {
                insert_sync(&mut *tx, org_id, &stored.component.id)
                    .await
                    .map_err(db_err)?;
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn update_component(
        &self,
        org_id: Uuid,
        expected: Uuid,
        stored: &StoredComponent,
    ) -> Result<bool, Error> {
        let (component, secret) = (&stored.component, stored.secret.as_ref());
        let result = sqlx::query(
            "UPDATE hekatekey_components SET name = $4, sub_type = $5, config = $6, \
                 secret_kek_id = $7, secret_wrapped_dek = $8, secret_dek_nonce = $9, \
                 secret_ciphertext = $10, secret_nonce = $11, revision = $12 \
             WHERE org_id = $1 AND component_id = $2 AND revision = $3",
        )
        .bind(org_id)
        .bind(&component.id)
        .bind(expected)
        .bind(&component.name)
        .bind(&component.sub_type)
        .bind(Json(&component.config))
        .bind(secret.map(|s| &s.kek_id))
        .bind(secret.map(|s| &s.wrapped_dek))
        .bind(secret.map(|s| &s.dek_nonce))
        .bind(secret.map(|s| &s.ciphertext))
        .bind(secret.map(|s| &s.nonce))
        .bind(stored.revision)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn delete_component(&self, org_id: Uuid, component_id: &str) -> Result<bool, Error> {
        let result =
            sqlx::query("DELETE FROM hekatekey_components WHERE org_id = $1 AND component_id = $2")
                .bind(org_id)
                .bind(component_id)
                .execute(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn import_user(&self, link: &Link, user: &UserWrite) -> Result<Uuid, ImportError> {
        let error = |e: sqlx::Error| ImportError::Storage(db_err(e));
        let scim = |e: ScimStoreError| match e {
            ScimStoreError::Uniqueness(_) => ImportError::NameTaken,
            ScimStoreError::Storage(e) => ImportError::Storage(e),
            other => ImportError::Storage(Error::Internal(other.to_string())),
        };
        let mut tx = self.pool.begin().await.map_err(error)?;
        member_names::lock_org(&mut tx, link.org_id).await?;
        let linked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM hekatekey_directory_users \
             WHERE org_id = $1 AND component_id = $2 AND external_id = $3)",
        )
        .bind(link.org_id)
        .bind(&link.component_id)
        .bind(&link.external_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(error)?;
        if linked {
            return Err(ImportError::AlreadyLinked);
        }
        if member_names::taken(&mut tx, link.org_id, &user.user_name_key, None).await? {
            return Err(ImportError::NameTaken);
        }
        let mut email = user.account_email.address();
        if let Some(key) = email.and_then(user_name_key) {
            // The account that has it, or the member who goes by it, stays
            // whose it is.
            if member_names::taken(&mut tx, link.org_id, &key, None).await? {
                email = None;
            }
        }
        // Another organization may be creating an account with the email.
        let mut inserted = None;
        for email in [email, None] {
            inserted = sqlx::query_scalar(
                "INSERT INTO hekatekey_users (user_id, email, display_name) VALUES ($1, $2, $3) \
                 ON CONFLICT DO NOTHING RETURNING user_id",
            )
            .bind(link.user_id)
            .bind(email)
            .bind(user.account_display_name.as_deref())
            .fetch_optional(&mut *tx)
            .await
            .map_err(error)?;
            if inserted.is_some() {
                break;
            }
        }
        let user_id: Uuid = inserted
            .ok_or_else(|| ImportError::Storage(Error::Internal("the user id is taken".into())))?;
        insert_membership(&mut tx, link.org_id, user_id, user)
            .await
            .map_err(scim)?;
        insert_scim_user(&mut tx, link.org_id, user_id, user, true)
            .await
            .map_err(scim)?;
        if !insert_link(&mut *tx, link).await.map_err(error)? {
            return Err(ImportError::AlreadyLinked);
        }
        tx.commit().await.map_err(error)?;
        Ok(user_id)
    }

    async fn link_of(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<Link>, Error> {
        sqlx::query(&format!(
            "SELECT {LINK_COLUMNS} FROM hekatekey_directory_users WHERE org_id = $1 AND user_id = $2"
        ))
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .as_ref()
        .map(link_from_row)
        .transpose()
        .map_err(db_err)
    }

    async fn organization_of(&self, user_id: Uuid) -> Result<Option<Uuid>, Error> {
        sqlx::query_scalar("SELECT org_id FROM hekatekey_directory_users WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)
    }

    async fn links(
        &self,
        org_id: Uuid,
        component_id: &str,
        external_ids: &[String],
    ) -> Result<Vec<Link>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {LINK_COLUMNS} FROM hekatekey_directory_users \
             WHERE org_id = $1 AND component_id = $2 AND external_id = ANY($3)"
        ))
        .bind(org_id)
        .bind(component_id)
        .bind(external_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        all(&rows, link_from_row)
    }

    async fn unchecked(
        &self,
        org_id: Uuid,
        component_id: &str,
        before: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<Link>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {LINK_COLUMNS} FROM hekatekey_directory_users \
             WHERE org_id = $1 AND component_id = $2 AND checked_at < $3 \
             ORDER BY checked_at, external_id LIMIT $4"
        ))
        .bind(org_id)
        .bind(component_id)
        .bind(before)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        all(&rows, link_from_row)
    }

    async fn count_links(&self, org_id: Uuid, component_id: &str) -> Result<u64, Error> {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM hekatekey_directory_users WHERE org_id = $1 AND component_id = $2",
        )
        .bind(org_id)
        .bind(component_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(count.unsigned_abs())
    }

    async fn update_link(&self, link: &Link) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_directory_users \
             SET dn = $4, suspended = $5, groups = $6, roles = $7, checked_at = $8 \
             WHERE org_id = $1 AND component_id = $2 AND external_id = $3",
        )
        .bind(link.org_id)
        .bind(&link.component_id)
        .bind(&link.external_id)
        .bind(&link.dn)
        .bind(link.suspended)
        .bind(&link.groups)
        .bind(&link.roles)
        .bind(link.checked_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn unlink_all(&self, org_id: Uuid, component_id: &str) -> Result<u64, Error> {
        let result = sqlx::query(
            "DELETE FROM hekatekey_directory_users WHERE org_id = $1 AND component_id = $2",
        )
        .bind(org_id)
        .bind(component_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected())
    }

    async fn directories(&self) -> Result<Vec<(Uuid, StoredComponent)>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {COMPONENT_COLUMNS} FROM hekatekey_components c \
             JOIN hekatekey_organizations o ON o.org_id = c.org_id AND o.suspended_at IS NULL \
             WHERE c.provider_type = $1 ORDER BY c.org_id, c.component_id"
        ))
        .bind(STORAGE_PROVIDER)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        all(&rows, |row| {
            Ok((row.try_get("org_id")?, component_from_row(row)?))
        })
    }

    async fn sync_state(
        &self,
        org_id: Uuid,
        component_id: &str,
    ) -> Result<Option<SyncState>, Error> {
        let read = |row: PgRow| {
            Ok(SyncState {
                now: row.try_get("now")?,
                created_at: row.try_get("created_at")?,
                full: row.try_get("full_at")?,
                changed: row.try_get("changed_at")?,
                check: row.try_get("check_at")?,
                failed_at: row.try_get("failed_at")?,
            })
        };
        sqlx::query(
            "SELECT now() AS now, created_at, full_at, changed_at, check_at, failed_at \
             FROM hekatekey_directory_sync WHERE org_id = $1 AND component_id = $2",
        )
        .bind(org_id)
        .bind(component_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .map(read)
        .transpose()
        .map_err(db_err)
    }

    async fn claim_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_directory_sync \
             SET holder = $3, leased_until = now() + make_interval(secs => $4) \
             WHERE org_id = $1 AND component_id = $2 \
               AND (leased_until IS NULL OR leased_until <= now())",
        )
        .bind(org_id)
        .bind(component_id)
        .bind(holder)
        .bind(lease.num_milliseconds() as f64 / 1000.0)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn renew_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_directory_sync \
             SET leased_until = now() + make_interval(secs => $4) \
             WHERE org_id = $1 AND component_id = $2 AND holder = $3 AND leased_until > now()",
        )
        .bind(org_id)
        .bind(component_id)
        .bind(holder)
        .bind(lease.num_milliseconds() as f64 / 1000.0)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn release_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        holder: Uuid,
        outcome: Option<Result<(SyncKind, DateTime<Utc>), ()>>,
    ) -> Result<(), Error> {
        let of = |kind| match outcome {
            Some(Ok((done, started))) if done == kind => Some(started),
            _ => None,
        };
        sqlx::query(
            "UPDATE hekatekey_directory_sync SET holder = NULL, leased_until = NULL, \
                 full_at = COALESCE($4, full_at), changed_at = COALESCE($5, changed_at), \
                 check_at = COALESCE($6, check_at), \
                 failed_at = CASE WHEN $7 THEN now() WHEN $8 THEN NULL ELSE failed_at END \
             WHERE org_id = $1 AND component_id = $2 AND holder = $3",
        )
        .bind(org_id)
        .bind(component_id)
        .bind(holder)
        .bind(of(SyncKind::Full))
        .bind(of(SyncKind::Changed))
        .bind(of(SyncKind::Check))
        .bind(outcome.is_some_and(|outcome| outcome.is_err()))
        .bind(outcome.is_some_and(|outcome| outcome.is_ok()))
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }
}
