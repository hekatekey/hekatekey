//! User names of an organization's members.
//!
//! A member's user name is `hekatekey_scim_users.user_name`: the one place
//! SCIM, the Keycloak Admin REST API, the Keycloak import, tokens and
//! sign-in read it from. A member without a row there goes by the account
//! email. Names are unique per organization by their key
//! ([`user_name_key`]), and a name may not be the email of another member:
//! at sign-in the email would win and shut the name's owner out.
//!
//! **Lock order** of every write to an organization's members: the
//! organization ([`lock_org`]), the account ([`lock_account`]), the
//! membership's row, the directory link's row. A write takes those it needs
//! and skips the others.

use hekatekey_core::Error;
use hekatekey_identity::org_store::one_organization_only;
use hekatekey_identity::scim::precis::user_name_key;
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

/// 0018: accounts may have no email, and the user names of imported Keycloak
/// users move to `hekatekey_scim_users`.
///
/// The `CREATE TABLE` only matters when this bundle runs again: the table is
/// gone by then. [`move_imported_names`] runs after it and does the moving.
pub const MIGRATIONS: &str = r#"
ALTER TABLE hekatekey_users ALTER COLUMN email DROP NOT NULL;

UPDATE hekatekey_users SET email = NULL, email_verified = false WHERE btrim(email) = '';

ALTER TABLE hekatekey_users DROP CONSTRAINT IF EXISTS hekatekey_users_email_not_blank;

ALTER TABLE hekatekey_users ADD CONSTRAINT hekatekey_users_email_not_blank
    CHECK (email IS NULL OR btrim(email) <> '');

-- SHA-256 of the password hash the last Keycloak import wrote: a re-import
-- replaces the password only while it is still that one.
ALTER TABLE hekatekey_scim_users ADD COLUMN IF NOT EXISTS imported_hash_sha256 TEXT;

-- When an import last wrote the user. NULL: not an imported user.
ALTER TABLE hekatekey_scim_users ADD COLUMN IF NOT EXISTS imported_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS hekatekey_keycloak_users (
    org_id                UUID    NOT NULL,
    user_id               UUID    NOT NULL,
    username              TEXT    NOT NULL,
    first_name            TEXT,
    last_name             TEXT,
    owned                 BOOLEAN NOT NULL,
    imported_hash_sha256  TEXT,
    imported_at           TIMESTAMPTZ NOT NULL
);
"#;

/// The version [`move_imported_names`] belongs to.
pub(crate) const VERSION: &str = "0018_user_names";

/// The rest of 0018, in Rust because names compare by [`user_name_key`].
/// Returns what an operator should look at: members left without their old
/// name, and names that are another account's email (which wins at sign-in).
/// Accounts are named by id, not by address.
pub(crate) async fn move_imported_names(
    conn: &mut PgConnection,
) -> Result<Vec<String>, sqlx::Error> {
    let mut notes = Vec::new();
    let names: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT k.org_id, k.user_id, k.username FROM hekatekey_keycloak_users k \
         JOIN hekatekey_memberships m ON m.org_id = k.org_id AND m.user_id = k.user_id \
         LEFT JOIN hekatekey_scim_users s ON s.org_id = k.org_id AND s.user_id = k.user_id \
         WHERE s.user_id IS NULL ORDER BY k.org_id, k.imported_at, k.user_id",
    )
    .fetch_all(&mut *conn)
    .await?;
    // A member SCIM or the Admin API already named keeps that name. A name
    // another member has is not copied: the member goes by the account email.
    for (org_id, user_id, name) in names {
        let copied = match user_name_key(&name) {
            None => 0,
            Some(key) => sqlx::query(
                "INSERT INTO hekatekey_scim_users \
                     (org_id, user_id, user_name, user_name_key, document, owns_account) \
                 SELECT k.org_id, k.user_id, k.username, $3, \
                        jsonb_strip_nulls(jsonb_build_object( \
                            'displayName', u.display_name, \
                            'name', CASE WHEN k.first_name IS NOT NULL OR k.last_name IS NOT NULL \
                                THEN jsonb_build_object( \
                                    'givenName', k.first_name, 'familyName', k.last_name) END, \
                            'emails', CASE WHEN u.email IS NOT NULL THEN jsonb_build_array( \
                                jsonb_build_object( \
                                    'value', u.email, 'type', 'work', 'primary', true)) END \
                        )), \
                        k.owned \
                 FROM hekatekey_keycloak_users k JOIN hekatekey_users u ON u.user_id = k.user_id \
                 WHERE k.org_id = $1 AND k.user_id = $2 \
                 ON CONFLICT DO NOTHING",
            )
            .bind(org_id)
            .bind(user_id)
            .bind(key)
            .execute(&mut *conn)
            .await?
            .rows_affected(),
        };
        if copied == 0 {
            notes.push(format!(
                "organization {org_id}: the imported user name of member {user_id} is blank or \
                 another member's, so it was not kept"
            ));
        }
    }
    sqlx::query(
        "UPDATE hekatekey_scim_users s \
         SET imported_hash_sha256 = k.imported_hash_sha256, \
             owns_account = s.owns_account OR k.owned, \
             imported_at = CASE WHEN s.owns_account AND NOT k.owned THEN NULL \
                 ELSE k.imported_at END \
         FROM hekatekey_keycloak_users k \
         WHERE k.org_id = s.org_id AND k.user_id = s.user_id",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query("DROP TABLE hekatekey_keycloak_users")
        .execute(&mut *conn)
        .await?;
    // Names SCIM stored before names and emails were checked together count.
    let shadowed: Vec<(Uuid, Uuid, Uuid)> = sqlx::query_as(
        "SELECT s.org_id, s.user_id, u.user_id FROM hekatekey_scim_users s \
         JOIN hekatekey_users u ON lower(u.email) = s.user_name_key AND u.user_id <> s.user_id \
         ORDER BY s.org_id, s.user_id",
    )
    .fetch_all(&mut *conn)
    .await?;
    for (org_id, user_id, other) in shadowed {
        notes.push(format!(
            "organization {org_id}: the user name of member {user_id} is the email of account \
             {other}; give the member another name"
        ));
    }
    Ok(notes)
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// Serialize the writes that name an organization's members (uniqueness
/// spans two tables, so no index alone can hold it), and those that could
/// leave it without an owner (see [`crate::owners`]).
pub(crate) async fn lock_org(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
) -> Result<(), Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('hekatekey-scim:' || $1::text, 0))")
        .bind(org_id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Whether `key` is the user name of a member of the organization other than
/// `except`, or the email of any other account of the deployment: an address
/// is only ever its owner's name.
pub(crate) async fn taken(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    key: &str,
    except: Option<Uuid>,
) -> Result<bool, Error> {
    sqlx::query_scalar(
        "SELECT EXISTS ( \
             SELECT 1 FROM hekatekey_scim_users \
             WHERE org_id = $1 AND user_name_key = $2 AND ($3::uuid IS NULL OR user_id <> $3) \
         ) OR EXISTS ( \
             SELECT 1 FROM hekatekey_users \
             WHERE lower(email) = $2 AND ($3::uuid IS NULL OR user_id <> $3) \
         )",
    )
    .bind(org_id)
    .bind(key)
    .bind(except)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

/// Lock the account's row and read its email; `None` when there is no such
/// account. Whoever adds or removes a membership, or changes the email of an
/// account by what memberships it has, takes it first: so an account cannot
/// lose its email while it joins a second organization. Who signs in does not
/// wait for it: an import holds it until its end.
pub(crate) async fn lock_account(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<Option<Option<String>>, Error> {
    sqlx::query_scalar("SELECT email FROM hekatekey_users WHERE user_id = $1 FOR NO KEY UPDATE")
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)
}

/// Whether the account belongs to any organization besides `org_id`.
pub(crate) async fn member_elsewhere(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM hekatekey_memberships WHERE user_id = $1 AND org_id <> $2)",
    )
    .bind(user_id)
    .bind(org_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

/// Whether the account is more than `org_id`'s: a member of another
/// organization, or a platform operator.
pub(crate) async fn relied_on_elsewhere(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, Error> {
    if member_elsewhere(tx, org_id, user_id).await? {
        return Ok(true);
    }
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM hekatekey_platform_admins WHERE user_id = $1)")
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)
}

/// What must hold before the account joins `org_id`: without an email it is
/// its first organization, and with one no member there goes by it. Takes
/// the organization's lock and locks the account's row.
pub(crate) async fn check_join(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), Error> {
    lock_org(tx, org_id).await?;
    let email = lock_account(tx, user_id).await?;
    match email {
        // The foreign key refuses it.
        None => Ok(()),
        Some(None) if member_elsewhere(tx, org_id, user_id).await? => Err(one_organization_only()),
        Some(None) => Ok(()),
        Some(Some(email)) => match user_name_key(&email) {
            Some(key) if taken(tx, org_id, &key, Some(user_id)).await? => Err(Error::bad_request(
                "another member of this organization has this account's email as user name",
            )),
            _ => Ok(()),
        },
    }
}

/// Delete those of `user_ids` left without an email and an organization:
/// nobody could sign in to them, and nothing could link to them again.
pub(crate) async fn delete_unreachable(
    tx: &mut Transaction<'_, Postgres>,
    user_ids: &[Uuid],
) -> Result<(), Error> {
    sqlx::query(
        "DELETE FROM hekatekey_users u WHERE u.user_id = ANY($1) AND u.email IS NULL \
         AND NOT EXISTS (SELECT 1 FROM hekatekey_memberships m WHERE m.user_id = u.user_id)",
    )
    .bind(user_ids)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Connection;

    /// The old names get the key sign-in looks them up by, and what an
    /// operator must look at is told.
    #[tokio::test]
    async fn moved_names_are_keyed_as_typed_ones_and_collisions_are_reported() {
        let Ok(url) = std::env::var("HEKATEKEY_TEST_DATABASE_URL") else {
            return;
        };
        let mut conn = PgConnection::connect(&url).await.unwrap();
        let schema = format!("hekatekey_names_{}", Uuid::new_v4().simple());
        let setup = format!("CREATE SCHEMA {schema}; SET search_path TO {schema}");
        sqlx::raw_sql(&setup).execute(&mut conn).await.unwrap();
        for migration in crate::schema::ALL_MIGRATIONS {
            sqlx::raw_sql(migration.sql)
                .execute(&mut conn)
                .await
                .unwrap();
        }
        let org = Uuid::now_v7();
        sqlx::query("INSERT INTO hekatekey_organizations (org_id, name) VALUES ($1, 'Acme')")
            .bind(org)
            .execute(&mut conn)
            .await
            .unwrap();
        // Decomposed and full-width letters; the same name again; another
        // member's email; a name that is only spaces.
        let names = ["Zoe\u{308}", "\u{ff41}da", "ada", "zoe@acme.test", "\u{a0}"];
        let mut ids = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let id = Uuid::now_v7();
            let email = ["zoe@acme.test".to_string(), format!("u{index}@acme.test")];
            sqlx::query("INSERT INTO hekatekey_users (user_id, email) VALUES ($1, $2)")
                .bind(id)
                .bind(&email[usize::from(index > 0)])
                .execute(&mut conn)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO hekatekey_memberships (org_id, user_id, role, status) \
                 VALUES ($1, $2, 'member', 'active')",
            )
            .bind(org)
            .bind(id)
            .execute(&mut conn)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO hekatekey_keycloak_users \
                     (org_id, user_id, username, owned, imported_at) \
                 VALUES ($1, $2, $3, true, now() + $4 * interval '1 second')",
            )
            .bind(org)
            .bind(id)
            .bind(name)
            .bind(index as f64)
            .execute(&mut conn)
            .await
            .unwrap();
            ids.push(id);
        }

        let notes = move_imported_names(&mut conn).await.unwrap();
        let keys: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT user_id, user_name_key FROM hekatekey_scim_users")
                .fetch_all(&mut conn)
                .await
                .unwrap();
        let key = |id: Uuid| keys.iter().find(|k| k.0 == id).map(|k| k.1.as_str());
        assert_eq!(key(ids[0]), Some("zo\u{eb}"));
        assert_eq!(key(ids[1]), Some("ada"));
        assert_eq!(key(ids[2]), None, "the name was the first one's");
        assert_eq!(key(ids[3]), Some("zoe@acme.test"));
        assert_eq!(key(ids[4]), None);
        assert_eq!(notes.len(), 3, "{notes:?}");
        for (note, member) in notes.iter().zip([ids[2], ids[4], ids[3]]) {
            assert!(note.contains(&format!("member {member}")), "{note}");
            assert!(!note.contains('@'), "{note}");
        }
        assert!(notes[2].contains(&ids[0].to_string()));

        let drop = format!("DROP SCHEMA {schema} CASCADE");
        sqlx::raw_sql(&drop).execute(&mut conn).await.unwrap();
    }
}
