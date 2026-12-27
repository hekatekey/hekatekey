//! LDAP directories, their mappers, the members imported from them and the
//! lease of the instance that synchronizes one.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::group::Group;
use hekatekey_identity::ldap::component::{Component, STORAGE_PROVIDER};
use hekatekey_identity::ldap::import::PlannedDirectory;
use hekatekey_identity::ldap::store::{
    DirectoryStore, ImportError, Link, Seen, StoredComponent, SyncKind, SyncOutcome, SyncState,
    Work,
};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{ScimStoreError, UserWrite};
use hekatekey_identity::signing_key::SealedPrivateKey;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, PgExecutor, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::member_names;
use crate::scim_store::{insert_membership, insert_scim_user};
use crate::session_store::NEXT_EVENT;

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
    full_at            TIMESTAMPTZ,
    full_failed_at     TIMESTAMPTZ,
    changed_at         TIMESTAMPTZ,
    changed_failed_at  TIMESTAMPTZ,
    refresh_at         TIMESTAMPTZ,
    refresh_failed_at  TIMESTAMPTZ,
    check_at           TIMESTAMPTZ,
    check_failed_at    TIMESTAMPTZ,
    -- Members the last check found gone and did not suspend, being too many,
    -- and when an administrator last said they are.
    held_removals      INTEGER,
    confirmed_at       TIMESTAMPTZ,
    -- Members are looked up while users are read: two leases.
    check_holder       UUID,
    check_until        TIMESTAMPTZ,
    read_holder        UUID,
    read_until         TIMESTAMPTZ,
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
    -- Why the membership is suspended: by the directory, by an
    -- administrator, or both.
    suspended       BOOLEAN   NOT NULL DEFAULT FALSE,
    suspended_here  BOOLEAN   NOT NULL DEFAULT FALSE,
    sign_out_due    BOOLEAN   NOT NULL DEFAULT FALSE,
    gone_since    TIMESTAMPTZ,
    groups        UUID[]      NOT NULL DEFAULT '{}',
    roles         UUID[]      NOT NULL DEFAULT '{}',
    checked_at    TIMESTAMPTZ NOT NULL,
    refreshed_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (org_id, component_id, external_id),
    FOREIGN KEY (org_id, component_id) REFERENCES hekatekey_components (org_id, component_id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, user_id) REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS hekatekey_directory_users_checked_idx
    ON hekatekey_directory_users (org_id, component_id, checked_at, external_id);

CREATE INDEX IF NOT EXISTS hekatekey_directory_users_refreshed_idx
    ON hekatekey_directory_users (org_id, component_id, refreshed_at, external_id);

-- Members of a directory have no account email: they sign in here with the
-- one the organization has for them.
CREATE INDEX IF NOT EXISTS hekatekey_scim_users_email_idx
    ON hekatekey_scim_users (org_id, lower(document #>> '{emails,0,value}'));

-- The groups a mapper created, the only ones it may delete.
CREATE TABLE IF NOT EXISTS hekatekey_directory_groups (
    org_id        UUID  NOT NULL,
    component_id  TEXT  NOT NULL,
    group_id      UUID  NOT NULL PRIMARY KEY REFERENCES hekatekey_groups (group_id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, component_id) REFERENCES hekatekey_components (org_id, component_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS hekatekey_directory_groups_component_idx
    ON hekatekey_directory_groups (org_id, component_id);
"#;

const COMPONENT_COLUMNS: &str = "c.org_id, c.component_id, c.parent_id, c.name, c.provider_id, \
    c.provider_type, c.sub_type, c.config, c.secret_kek_id, c.secret_wrapped_dek, \
    c.secret_dek_nonce, c.secret_ciphertext, c.secret_nonce, c.revision";

const LINK_COLUMNS: &str =
    "org_id, component_id, external_id, user_id, dn, suspended, gone_since, groups, roles, \
     checked_at, refreshed_at, sign_out_due";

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
        gone_since: row.try_get("gone_since")?,
        groups: row.try_get("groups")?,
        roles: row.try_get("roles")?,
        checked_at: row.try_get("checked_at")?,
        refreshed_at: row.try_get("refreshed_at")?,
        sign_out_due: row.try_get("sign_out_due")?,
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
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT DO NOTHING"
    ))
    .bind(link.org_id)
    .bind(&link.component_id)
    .bind(&link.external_id)
    .bind(link.user_id)
    .bind(&link.dn)
    .bind(link.suspended)
    .bind(link.gone_since)
    .bind(&link.groups)
    .bind(&link.roles)
    .bind(link.checked_at)
    .bind(link.refreshed_at)
    .bind(link.sign_out_due)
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

    async fn update_components(
        &self,
        org_id: Uuid,
        changes: &[(Uuid, StoredComponent)],
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        for (expected, stored) in changes {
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
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(true)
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

    async fn unseen(
        &self,
        org_id: Uuid,
        component_id: &str,
        seen: Seen,
        before: DateTime<Utc>,
        after: Option<&Link>,
        limit: u32,
    ) -> Result<Vec<Link>, Error> {
        let at = seen_column(seen);
        let after_at = after.map(|link| match seen {
            Seen::Checked => link.checked_at,
            Seen::Refreshed => link.refreshed_at,
        });
        let rows = sqlx::query(&format!(
            "SELECT {LINK_COLUMNS} FROM hekatekey_directory_users \
             WHERE org_id = $1 AND component_id = $2 AND {at} < $3 \
               AND ($4::timestamptz IS NULL OR ({at}, external_id) > ($4, $5)) \
             ORDER BY {at}, external_id LIMIT $6"
        ))
        .bind(org_id)
        .bind(component_id)
        .bind(before)
        .bind(after_at)
        .bind(after.map(|link| &link.external_id))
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

    async fn count_gone(
        &self,
        org_id: Uuid,
        component_id: &str,
        since: DateTime<Utc>,
    ) -> Result<u64, Error> {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM hekatekey_directory_users \
             WHERE org_id = $1 AND component_id = $2 AND gone_since >= $3",
        )
        .bind(org_id)
        .bind(component_id)
        .bind(since)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(count.unsigned_abs())
    }

    async fn update_link(&self, link: &Link) -> Result<Option<Link>, Error> {
        let now = sqlx::query(&format!(
            "UPDATE hekatekey_directory_users \
             SET dn = $4, groups = $5, roles = $6, checked_at = GREATEST(checked_at, $7), \
                 refreshed_at = GREATEST(refreshed_at, $8) \
             WHERE org_id = $1 AND component_id = $2 AND external_id = $3 \
             RETURNING {LINK_COLUMNS}"
        ))
        .bind(link.org_id)
        .bind(&link.component_id)
        .bind(&link.external_id)
        .bind(&link.dn)
        .bind(&link.groups)
        .bind(&link.roles)
        .bind(link.checked_at)
        .bind(link.refreshed_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        now.as_ref().map(link_from_row).transpose().map_err(db_err)
    }

    async fn mark_seen(
        &self,
        org_id: Uuid,
        component_id: &str,
        seen: Seen,
        external_ids: &[String],
        at: DateTime<Utc>,
    ) -> Result<(), Error> {
        let column = seen_column(seen);
        sqlx::query(&format!(
            "UPDATE hekatekey_directory_users SET {column} = GREATEST({column}, $4) \
             WHERE org_id = $1 AND component_id = $2 AND external_id = ANY($3)"
        ))
        .bind(org_id)
        .bind(component_id)
        .bind(external_ids)
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn suspend_linked(
        &self,
        link: &Link,
        gone: bool,
        read_at: DateTime<Utc>,
    ) -> Result<Option<bool>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let change = |now| {
            Some(hekatekey_identity::rules::MemberStanding {
                suspended: true,
                ..now
            })
        };
        match crate::owners::check_change(&mut tx, link.org_id, link.user_id, change).await {
            Ok(()) => {}
            Err(e) if e.status_code() == 400 => {
                tracing::warn!(
                    org_id = %link.org_id,
                    user_id = %link.user_id,
                    "skipping directory suspension for the organization's last active owner"
                );
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
        let Some((standing, known)) = lock_link(&mut tx, link, read_at).await? else {
            return Ok(None);
        };
        // Suspended before the directory said so: by someone here.
        sqlx::query(
            "UPDATE hekatekey_directory_users \
             SET suspended = TRUE, suspended_here = suspended_here OR $3, \
                 gone_since = CASE WHEN $4 THEN COALESCE(gone_since, now()) END, \
                 sign_out_due = sign_out_due OR $5, checked_at = $6 \
             WHERE org_id = $1 AND user_id = $2",
        )
        .bind(link.org_id)
        .bind(link.user_id)
        .bind(!standing && !known.suspended)
        .bind(gone)
        .bind(standing)
        .bind(read_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if standing {
            suspend_membership(&mut tx, link, true).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(Some(standing))
    }

    async fn signed_out(&self, link: &Link) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_directory_users SET sign_out_due = FALSE \
             WHERE org_id = $1 AND user_id = $2",
        )
        .bind(link.org_id)
        .bind(link.user_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn restore_linked(&self, link: &Link, read_at: DateTime<Utc>) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some((standing, known)) = lock_link(&mut tx, link, read_at).await? else {
            return Ok(false);
        };
        if !known.suspended {
            return Ok(false);
        }
        let kept: bool = sqlx::query_scalar(
            "UPDATE hekatekey_directory_users SET suspended = FALSE, gone_since = NULL, \
                 sign_out_due = FALSE, checked_at = $3 \
             WHERE org_id = $1 AND user_id = $2 RETURNING suspended_here",
        )
        .bind(link.org_id)
        .bind(link.user_id)
        .bind(read_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let restored = !standing && !kept;
        if restored {
            suspend_membership(&mut tx, link, false).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(restored)
    }

    async fn group_under(
        &self,
        org_id: Uuid,
        mapper_id: &str,
        parent: Option<Uuid>,
        name: &str,
    ) -> Result<(Group, bool), Error> {
        const COLUMNS: &str = "group_id, org_id, name, parent_group_id, created_at";
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Not a unique index: two groups of one name may exist already.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('hekatekey-groups:' || $1::text, 0))",
        )
        .bind(org_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let known = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_groups \
             WHERE org_id = $1 AND name = $2 AND parent_group_id IS NOT DISTINCT FROM $3 \
             ORDER BY created_at, group_id LIMIT 1"
        ))
        .bind(org_id)
        .bind(name)
        .bind(parent)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Some(row) = known {
            return Ok((group_from_row(&row)?, false));
        }
        // The parent has to be the same organization's.
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_groups (group_id, org_id, name, parent_group_id) \
             SELECT $1, $2, $3, $4 WHERE $4::uuid IS NULL OR EXISTS \
                 (SELECT 1 FROM hekatekey_groups WHERE group_id = $4 AND org_id = $2) \
             RETURNING {COLUMNS}"
        ))
        .bind(Uuid::now_v7())
        .bind(org_id)
        .bind(name)
        .bind(parent)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Group", parent.unwrap_or_default().to_string()))?;
        let group = group_from_row(&row)?;
        sqlx::query(
            "INSERT INTO hekatekey_directory_groups (org_id, component_id, group_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(org_id)
        .bind(mapper_id)
        .bind(group.group_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok((group, true))
    }

    async fn groups_created(&self, org_id: Uuid, mapper_id: &str) -> Result<Vec<Uuid>, Error> {
        sqlx::query_scalar(
            "SELECT group_id FROM hekatekey_directory_groups \
             WHERE org_id = $1 AND component_id = $2 ORDER BY group_id",
        )
        .bind(org_id)
        .bind(mapper_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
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
                refresh: row.try_get("refresh_at")?,
                refresh_failed: row.try_get("refresh_failed_at")?,
                check: row.try_get("check_at")?,
                full_failed: row.try_get("full_failed_at")?,
                changed_failed: row.try_get("changed_failed_at")?,
                check_failed: row.try_get("check_failed_at")?,
                held: row
                    .try_get::<Option<i32>, _>("held_removals")?
                    .map(i32::unsigned_abs),
                confirmed_at: row.try_get("confirmed_at")?,
            })
        };
        sqlx::query(
            "SELECT now() AS now, created_at, full_at, full_failed_at, changed_at, \
                 changed_failed_at, refresh_at, refresh_failed_at, check_at, check_failed_at, held_removals, confirmed_at \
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
        work: Work,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error> {
        let of = lease_columns(work);
        let result = sqlx::query(&format!(
            "UPDATE hekatekey_directory_sync \
             SET {of}_holder = $3, {of}_until = now() + make_interval(secs => $4) \
             WHERE org_id = $1 AND component_id = $2 \
               AND ({of}_until IS NULL OR {of}_until <= now())",
        ))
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
        work: Work,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error> {
        let of = lease_columns(work);
        let result = sqlx::query(&format!(
            "UPDATE hekatekey_directory_sync \
             SET {of}_until = now() + make_interval(secs => $4) \
             WHERE org_id = $1 AND component_id = $2 AND {of}_holder = $3 AND {of}_until > now()",
        ))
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
        work: Work,
        holder: Uuid,
        outcome: SyncOutcome,
    ) -> Result<(), Error> {
        let of = lease_columns(work);
        let (kind, started) = match outcome {
            SyncOutcome::Nothing => (None, None),
            SyncOutcome::Done { kind, started, .. } => (Some(kind), Some(started)),
            SyncOutcome::Failed { kind, .. } => (Some(kind), None),
        };
        let recorded = kind.map(|kind| {
            let kind = match kind {
                SyncKind::Full => "full",
                SyncKind::Changed => "changed",
                SyncKind::Refresh => "refresh",
                SyncKind::Check => "check",
            };
            format!(
                ", {kind}_at = COALESCE($4, {kind}_at), \
                 {kind}_failed_at = CASE WHEN $4 IS NULL THEN now() END"
            )
        });
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let released = sqlx::query(&format!(
            "UPDATE hekatekey_directory_sync SET {of}_holder = NULL, {of}_until = NULL{} \
             WHERE org_id = $1 AND component_id = $2 AND {of}_holder = $3 \
             RETURNING $4::timestamptz",
            recorded.unwrap_or_default()
        ))
        .bind(org_id)
        .bind(component_id)
        .bind(holder)
        .bind(started)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if released.is_some() && kind == Some(SyncKind::Check) {
            let (held, confirmed) = match outcome {
                SyncOutcome::Failed { held, .. } => (held, false),
                SyncOutcome::Done { confirmed, .. } => (None, confirmed),
                SyncOutcome::Nothing => (None, false),
            };
            sqlx::query(
                "UPDATE hekatekey_directory_sync SET held_removals = $3, \
                     confirmed_at = CASE WHEN $4 THEN now() ELSE confirmed_at END \
                 WHERE org_id = $1 AND component_id = $2",
            )
            .bind(org_id)
            .bind(component_id)
            .bind(held.map(|held| i32::try_from(held).unwrap_or(i32::MAX)))
            .bind(confirmed)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }
}

fn seen_column(seen: Seen) -> &'static str {
    match seen {
        Seen::Checked => "checked_at",
        Seen::Refreshed => "refreshed_at",
    }
}

/// What the lease columns of `work` begin with.
fn lease_columns(work: Work) -> &'static str {
    match work {
        Work::Check => "check",
        Work::Read => "read",
    }
}

fn group_from_row(row: &PgRow) -> Result<Group, Error> {
    let read = || {
        Ok(Group {
            group_id: row.try_get("group_id")?,
            org_id: row.try_get("org_id")?,
            name: row.try_get("name")?,
            parent_group_id: row.try_get("parent_group_id")?,
            created_at: row.try_get("created_at")?,
        })
    };
    read().map_err(db_err)
}

/// Lock a member and their link: whether they are let in, and the link as
/// it is now. `None` when either is gone, or the directory was asked about
/// them after `read_at`.
async fn lock_link(
    tx: &mut Transaction<'_, Postgres>,
    link: &Link,
    read_at: DateTime<Utc>,
) -> Result<Option<(bool, Link)>, Error> {
    // In the order an administrator's suspension takes them.
    let standing: Option<bool> = sqlx::query_scalar(
        "SELECT suspended_at IS NULL FROM hekatekey_memberships \
         WHERE org_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(link.org_id)
    .bind(link.user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let known = sqlx::query(&format!(
        "SELECT {LINK_COLUMNS} FROM hekatekey_directory_users \
         WHERE org_id = $1 AND user_id = $2 FOR UPDATE"
    ))
    .bind(link.org_id)
    .bind(link.user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let known = known.as_ref().map(link_from_row).transpose();
    let known = known.map_err(db_err)?;
    Ok(standing.zip(known.filter(|known| known.checked_at <= read_at)))
}

async fn suspend_membership(
    tx: &mut Transaction<'_, Postgres>,
    link: &Link,
    suspended: bool,
) -> Result<(), Error> {
    sqlx::query(&format!(
        "UPDATE hekatekey_memberships SET suspended_at = CASE WHEN $3 THEN now() END, \
         sign_ins_since = CASE WHEN $3 THEN {NEXT_EVENT} ELSE sign_ins_since END \
         WHERE org_id = $1 AND user_id = $2"
    ))
    .bind(link.org_id)
    .bind(link.user_id)
    .bind(suspended)
    .execute(&mut **tx)
    .await
    .map(|_| ())
    .map_err(db_err)
}

/// Remember that an administrator suspended a directory's member, or let
/// them in again, whatever their directory says. The membership's row is the
/// caller's to write first.
pub(crate) async fn suspended_here(
    conn: &mut PgConnection,
    org_id: Uuid,
    user_id: Uuid,
    suspended: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE hekatekey_directory_users SET suspended_here = $3 \
         WHERE org_id = $1 AND user_id = $2",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(suspended)
    .execute(conn)
    .await
    .map(|_| ())
}
