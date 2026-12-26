//! User names of an organization's members.
//!
//! A member's user name is `hekatekey_scim_users.user_name`: the one place
//! SCIM, the Keycloak Admin REST API, the Keycloak import, tokens and
//! sign-in read it from. A member without a row there goes by the account
//! email. Names are unique per organization by their key
//! ([`user_name_key`]), and a name may not be the email of another member:
//! at sign-in the email would win and shut the name's owner out.

use hekatekey_core::Error;
use hekatekey_identity::org_store::one_organization_only;
use hekatekey_identity::scim::precis::user_name_key;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// 0015: accounts may have no email, and the user names of imported Keycloak
/// users move to `hekatekey_scim_users`.
///
/// The first `CREATE TABLE` only matters when this bundle runs again: the
/// table it reads from is gone by then.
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

-- A member SCIM or the Admin API already named keeps that name. A name
-- another member has is not copied: the member goes by the account email.
INSERT INTO hekatekey_scim_users
    (org_id, user_id, user_name, user_name_key, document, owns_account)
SELECT k.org_id, k.user_id, k.username, lower(btrim(k.username)),
       jsonb_strip_nulls(jsonb_build_object(
           'displayName', u.display_name,
           'name', CASE WHEN k.first_name IS NOT NULL OR k.last_name IS NOT NULL THEN
               jsonb_build_object('givenName', k.first_name, 'familyName', k.last_name) END,
           'emails', CASE WHEN u.email IS NOT NULL THEN jsonb_build_array(
               jsonb_build_object('value', u.email, 'type', 'work', 'primary', true)) END
       )),
       k.owned
FROM hekatekey_keycloak_users k
JOIN hekatekey_memberships m ON m.org_id = k.org_id AND m.user_id = k.user_id
JOIN hekatekey_users u ON u.user_id = k.user_id
WHERE btrim(k.username) <> ''
ON CONFLICT DO NOTHING;

UPDATE hekatekey_scim_users s
SET imported_hash_sha256 = k.imported_hash_sha256,
    owns_account = s.owns_account OR k.owned,
    imported_at = CASE WHEN s.owns_account AND NOT k.owned THEN NULL ELSE k.imported_at END
FROM hekatekey_keycloak_users k
WHERE k.org_id = s.org_id AND k.user_id = s.user_id;

DROP TABLE hekatekey_keycloak_users
"#;

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// Serialize the writes that name an organization's members (uniqueness
/// spans two tables, so no index alone can hold it).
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

/// Whether `key` is the user name or the account email of some member of the
/// organization other than `except`.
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
             SELECT 1 FROM hekatekey_users u \
             JOIN hekatekey_memberships m ON m.user_id = u.user_id \
             WHERE m.org_id = $1 AND lower(u.email) = $2 \
               AND ($3::uuid IS NULL OR u.user_id <> $3) \
         )",
    )
    .bind(org_id)
    .bind(key)
    .bind(except)
    .fetch_one(&mut **tx)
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

/// What must hold before the account joins `org_id`: without an email it is
/// its first organization, and with one no member there goes by it. Takes
/// the organization's lock and locks the account's row.
pub(crate) async fn check_join(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), Error> {
    lock_org(tx, org_id).await?;
    let email: Option<Option<String>> =
        sqlx::query_scalar("SELECT email FROM hekatekey_users WHERE user_id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?;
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
