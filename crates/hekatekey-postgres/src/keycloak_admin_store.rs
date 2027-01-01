//! The parts of the Keycloak Admin REST API that have no Hekatekey model
//! of their own, kept as Keycloak's representations:
//!
//! - **Realm documents.** The fields of a RealmRepresentation Hekatekey does
//!   not map onto an organization or its settings, written by
//!   `PUT /admin/realms/{realm}` and read back unchanged, so Terraform and
//!   the admin client see what they wrote (events config included).
//! - **Client scopes.** A realm's client scopes, its default and optional
//!   ones, and the default and optional ones of each client.
//! - **User profiles.** A realm's declarative user profile configuration.
//!
//! Every row is scoped to one organization (or one client) and goes with
//! it.

use hekatekey_core::Error;
use hekatekey_identity::browser_headers::BrowserHeaders;
pub use hekatekey_identity::keycloak_storage::{BuiltinScope, ClientScopeRow};
use hekatekey_identity::keycloak_storage::{
    MapperContainer, RealmDocumentMutator, RealmMailServer,
};
use hekatekey_identity::languages::{self, Languages};
use hekatekey_identity::protocol_mapper::ProtocolMapper;
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_identity::smtp_server::SmtpServer;
use serde_json::{json, Map, Value};
use sqlx::postgres::{PgQueryResult, PgRow};
use sqlx::types::Json;
use sqlx::{PgConnection, PgExecutor, PgPool, Row};
use uuid::Uuid;

use crate::keycloak_mapper_store;

/// The schema (idempotent; run by [`crate::schema::migrate`]).
pub const MIGRATIONS: &str = r#"
-- The unmapped fields of a realm's RealmRepresentation.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_realms (
    org_id          UUID        PRIMARY KEY REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    representation  JSONB       NOT NULL DEFAULT '{}'::jsonb,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A realm's client scopes (ClientScopeRepresentation without id and name).
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_client_scopes (
    scope_id        UUID        PRIMARY KEY,
    org_id          UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    name            TEXT        NOT NULL,
    representation  JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_keycloak_client_scopes_name_idx
    ON hekatekey_keycloak_client_scopes (org_id, name);

-- The realm got Keycloak's built-in client scopes once (deleting one
-- later does not bring it back).
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_client_scopes_seeded (
    org_id  UUID PRIMARY KEY REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE
);

-- The realm's default (optional = false) and optional client scopes, the
-- ones a new client gets.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_realm_default_scopes (
    org_id    UUID    NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    scope_id  UUID    NOT NULL REFERENCES hekatekey_keycloak_client_scopes (scope_id) ON DELETE CASCADE,
    optional  BOOLEAN NOT NULL,
    PRIMARY KEY (org_id, scope_id)
);

-- A client's default and optional client scopes.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_client_scope_links (
    client_id  TEXT    NOT NULL REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    scope_id   UUID    NOT NULL REFERENCES hekatekey_keycloak_client_scopes (scope_id) ON DELETE CASCADE,
    optional   BOOLEAN NOT NULL,
    PRIMARY KEY (client_id, scope_id)
);

-- The client got the realm's default scopes once.
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_client_scopes_initialized (
    client_id  TEXT PRIMARY KEY REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE
);

-- A realm's user profile configuration (UPConfig).
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_user_profiles (
    org_id      UUID        PRIMARY KEY REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    config      JSONB       NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
"#;

/// A realm's mail server, with its password sealed. What realms had kept
/// without effect until then is settled by [`settle_realm_documents`].
pub(crate) const MAIL_MIGRATIONS: &str = r#"
CREATE TABLE IF NOT EXISTS hekatekey_keycloak_realm_mail_servers (
    org_id       UUID   PRIMARY KEY REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    fields       JSONB  NOT NULL,
    kek_id       TEXT,
    wrapped_dek  BYTEA,
    dek_nonce    BYTEA,
    ciphertext   BYTEA,
    nonce        BYTEA
)
"#;

/// The version [`settle_realm_documents`] belongs to.
pub(crate) const MAIL_VERSION: &str = "0023_realm_mail";

const HEADERS: &str = "browserSecurityHeaders";

/// The rest of [`MAIL_VERSION`]: a realm's `smtpServer`, security headers and
/// languages were kept and did nothing. The mail server and the headers are
/// forgotten, because whoever administers a realm could write them, and only
/// a platform operator may; the languages become settings of the
/// organization, unless it has them already. Returns what an operator should
/// look at.
pub(crate) async fn settle_realm_documents(
    conn: &mut PgConnection,
) -> Result<Vec<String>, sqlx::Error> {
    let mut notes = Vec::new();
    let mut fields = vec!["smtpServer".to_string(), HEADERS.to_string()];
    fields.extend(languages::FIELDS.map(str::to_string));
    let realms: Vec<(Uuid, Value, Option<Value>)> = sqlx::query_as(
        "SELECT r.org_id, r.representation, s.document FROM hekatekey_keycloak_realms r \
         LEFT JOIN hekatekey_settings s ON s.org_id = r.org_id \
         WHERE r.representation ?| $1 ORDER BY r.org_id",
    )
    .bind(&fields)
    .fetch_all(&mut *conn)
    .await?;
    for (org_id, realm, settings) in realms {
        let mut note = |text: String| notes.push(format!("organization {org_id}: {text}"));
        let Some(realm) = realm.as_object() else {
            continue;
        };
        let mail = realm.get("smtpServer").and_then(Value::as_object);
        if mail.is_some_and(|mail| !matches!(SmtpServer::parse(mail), Ok(None))) {
            note(
                "the smtpServer of its realm was never used and is forgotten; a platform operator \
                 can write it again. If it had a password, change it at the mail server: it was \
                 kept in clear, and backups still have it"
                    .to_string(),
            );
        }
        if let Some(headers) = headers_of(realm) {
            note(format!(
                "the {HEADERS} of its realm never took effect and is forgotten; a platform \
                 operator can write it again: {headers}"
            ));
        }
        let own = settings.as_ref().and_then(|own| own.get("languages"));
        let has_languages = own.is_some_and(|own| !own.is_null());
        let mut new = Map::new();
        match languages_of(realm) {
            Ok(None) => {}
            Ok(Some(_)) if has_languages => note(
                "the supportedLocales of its realm was never used and is forgotten, because its \
                 settings have languages"
                    .to_string(),
            ),
            Ok(Some(mut value)) => {
                if let Some(own) = value.as_object_mut() {
                    own.retain(|_, value| !value.is_null());
                }
                note(format!(
                    "the supportedLocales of its realm did nothing until now and takes effect, \
                     as languages in its settings: {value}"
                ));
                new.insert("languages".to_string(), value);
            }
            Err(problem) => note(format!(
                "the supportedLocales of its realm was never used and is forgotten, because it \
                 is not valid: {problem}"
            )),
        }
        if !new.is_empty() {
            sqlx::query(
                "INSERT INTO hekatekey_settings (id, org_id, document) \
                 VALUES ('org:' || $1::text, $1, $2) \
                 ON CONFLICT (id) DO UPDATE SET version = hekatekey_settings.version + 1, \
                     document = hekatekey_settings.document || EXCLUDED.document, \
                     updated_at = now()",
            )
            .bind(org_id)
            .bind(Value::Object(new))
            .execute(&mut *conn)
            .await?;
        }
        let forget = "UPDATE hekatekey_keycloak_realms SET representation = representation - $2 \
                      WHERE org_id = $1";
        let forget = sqlx::query(forget).bind(org_id).bind(&fields);
        forget.execute(&mut *conn).await?;
    }
    Ok(notes)
}

/// The security headers `realm` asks for, as they were written; `None` when
/// they are the deployment's.
fn headers_of(realm: &Map<String, Value>) -> Option<&Value> {
    let given = realm.get(HEADERS).filter(|given| !given.is_null())?;
    let own = given
        .as_object()
        .map(|given| BrowserHeaders::default().with(given));
    (own != Some(Ok(BrowserHeaders::default()))).then_some(given)
}

/// The languages `realm` asks for, as a setting; `None` when they are the
/// deployment's. A realm read and written back had
/// `internationalizationEnabled: false` without anyone asking for it: alone,
/// it says nothing.
fn languages_of(realm: &Map<String, Value>) -> Result<Option<Value>, String> {
    let empty = |value: &Value| match value {
        Value::Null => true,
        Value::Array(tags) => tags.is_empty(),
        Value::String(tag) => tag.trim().is_empty(),
        _ => false,
    };
    let given = languages::FIELDS.map(|field| realm.get(field).filter(|value| !empty(value)));
    if let [None | Some(Value::Bool(false)), None, None] = given {
        return Ok(None);
    }
    let told = |problem: String| format!("{problem}, in {}", json!(given));
    let own = Languages::default().with(realm).map_err(told)?;
    if let Some((field, message)) = own.problems().first() {
        return Err(told(format!("{field}: {message}")));
    }
    Ok((own != Languages::default()).then(|| json!(own)))
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Internal(format!("keycloak admin store: {e}"))
}

// ── realm documents ──────────────────────────────────────────────────────

/// The stored fields of a realm's representation (`{}` when none).
pub async fn realm_document(pool: &PgPool, org_id: Uuid) -> Result<Value, Error> {
    let row: Option<(Value,)> =
        sqlx::query_as("SELECT representation FROM hekatekey_keycloak_realms WHERE org_id = $1")
            .bind(org_id)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?;
    Ok(row
        .map(|(v,)| v)
        .unwrap_or_else(|| Value::Object(Default::default())))
}

/// Replace the stored fields of a realm's representation.
pub async fn set_realm_document(
    executor: impl PgExecutor<'_>,
    org_id: Uuid,
    document: &Value,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_realms (org_id, representation) VALUES ($1, $2) \
         ON CONFLICT (org_id) DO UPDATE SET representation = EXCLUDED.representation, updated_at = now()",
    )
    .bind(org_id)
    .bind(document)
    .execute(executor)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Atomically read-modify-write the realm document under a row lock.
pub async fn update_realm_document(
    pool: &PgPool,
    org_id: Uuid,
    mutate: RealmDocumentMutator<'_>,
) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_realms (org_id, representation) VALUES ($1, '{}'::jsonb) \
         ON CONFLICT (org_id) DO NOTHING",
    )
    .bind(org_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let (mut doc,): (Value,) = sqlx::query_as(
        "SELECT representation FROM hekatekey_keycloak_realms WHERE org_id = $1 FOR UPDATE",
    )
    .bind(org_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    mutate(&mut doc)?;
    sqlx::query(
        "UPDATE hekatekey_keycloak_realms SET representation = $2, updated_at = now() \
         WHERE org_id = $1",
    )
    .bind(org_id)
    .bind(&doc)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(())
}

/// The realm's mail server.
pub async fn realm_mail_server(
    pool: &PgPool,
    org_id: Uuid,
) -> Result<Option<RealmMailServer>, Error> {
    let row = sqlx::query(
        "SELECT fields, kek_id, wrapped_dek, dek_nonce, ciphertext, nonce \
         FROM hekatekey_keycloak_realm_mail_servers WHERE org_id = $1",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    let read = |row: PgRow| -> Result<RealmMailServer, sqlx::Error> {
        let Json(fields) = row.try_get("fields")?;
        let password = match row.try_get("kek_id")? {
            None => None,
            Some(kek_id) => Some(SealedPrivateKey {
                kek_id,
                wrapped_dek: row.try_get("wrapped_dek")?,
                dek_nonce: row.try_get("dek_nonce")?,
                ciphertext: row.try_get("ciphertext")?,
                nonce: row.try_get("nonce")?,
            }),
        };
        Ok(RealmMailServer { fields, password })
    };
    row.map(read).transpose().map_err(db_err)
}

/// Replace, or forget, the realm's mail server.
pub async fn set_realm_mail_server(
    executor: impl PgExecutor<'_>,
    org_id: Uuid,
    server: Option<&RealmMailServer>,
) -> Result<(), Error> {
    let done = match server {
        None => {
            let forget = "DELETE FROM hekatekey_keycloak_realm_mail_servers WHERE org_id = $1";
            sqlx::query(forget).bind(org_id).execute(executor).await
        }
        Some(server) => {
            let password = server.password.as_ref();
            sqlx::query(
                "INSERT INTO hekatekey_keycloak_realm_mail_servers \
                     (org_id, fields, kek_id, wrapped_dek, dek_nonce, ciphertext, nonce) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (org_id) DO UPDATE SET fields = EXCLUDED.fields, \
                     kek_id = EXCLUDED.kek_id, wrapped_dek = EXCLUDED.wrapped_dek, \
                     dek_nonce = EXCLUDED.dek_nonce, ciphertext = EXCLUDED.ciphertext, \
                     nonce = EXCLUDED.nonce",
            )
            .bind(org_id)
            .bind(Json(&server.fields))
            .bind(password.map(|sealed| &sealed.kek_id))
            .bind(password.map(|sealed| &sealed.wrapped_dek))
            .bind(password.map(|sealed| &sealed.dek_nonce))
            .bind(password.map(|sealed| &sealed.ciphertext))
            .bind(password.map(|sealed| &sealed.nonce))
            .execute(executor)
            .await
        }
    };
    done.map(|_| ()).map_err(db_err)
}

// ── client scopes ────────────────────────────────────────────────────────

/// Give the realm its built-in client scopes and their mappers, the first
/// time only. A realm that got its scopes before they had mappers gets the
/// mappers, once.
pub async fn seed_client_scopes(
    pool: &PgPool,
    org_id: Uuid,
    builtins: &[BuiltinScope],
) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    seed_client_scopes_in(&mut tx, org_id, builtins).await?;
    tx.commit().await.map_err(db_err)
}

/// [`seed_client_scopes`] within the caller's transaction.
pub(crate) async fn seed_client_scopes_in(
    connection: &mut PgConnection,
    org_id: Uuid,
    builtins: &[BuiltinScope],
) -> Result<(), Error> {
    // One of two at once waits here for the other's commit, then has
    // nothing to do. `xmax` is 0 in a row this statement inserted.
    let first: Option<(bool,)> = sqlx::query_as(
        "INSERT INTO hekatekey_keycloak_client_scopes_seeded AS seeded (org_id, mappers) \
         VALUES ($1, TRUE) \
         ON CONFLICT (org_id) DO UPDATE SET mappers = TRUE WHERE NOT seeded.mappers \
         RETURNING xmax = 0",
    )
    .bind(org_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(db_err)?;
    let Some((first,)) = first else {
        return Ok(());
    };
    for scope in builtins {
        let scope_id: Option<(Uuid,)> = if first {
            sqlx::query_as(
                "INSERT INTO hekatekey_keycloak_client_scopes (scope_id, org_id, name, representation) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING scope_id",
            )
            .bind(Uuid::now_v7())
            .bind(org_id)
            .bind(scope.name)
            .bind(&scope.representation)
            .fetch_optional(&mut *connection)
            .await
            .map_err(db_err)?
        } else {
            sqlx::query_as(
                "SELECT scope_id FROM hekatekey_keycloak_client_scopes \
                 WHERE org_id = $1 AND name = $2",
            )
            .bind(org_id)
            .bind(scope.name)
            .fetch_optional(&mut *connection)
            .await
            .map_err(db_err)?
        };
        let Some((scope_id,)) = scope_id else {
            continue;
        };
        keycloak_mapper_store::insert(
            connection,
            org_id,
            &MapperContainer::Scope(scope_id),
            &scope.mappers,
        )
        .await?;
        // The clients that got their scopes before this one had mappers have
        // a service account and not its scope.
        if !first && scope.name == "service_account" {
            sqlx::query(
                "INSERT INTO hekatekey_keycloak_client_scope_links (client_id, scope_id, optional) \
                 SELECT c.client_id, $2, FALSE FROM hekatekey_oauth_clients c \
                 JOIN hekatekey_keycloak_client_scopes_initialized USING (client_id) \
                 WHERE c.org_id = $1 AND c.metadata -> 'grant_types' ? 'client_credentials' \
                 ON CONFLICT DO NOTHING",
            )
            .bind(org_id)
            .bind(scope_id)
            .execute(&mut *connection)
            .await
            .map_err(db_err)?;
        }
        if let (true, Some(optional)) = (first, scope.optional) {
            sqlx::query(
                "INSERT INTO hekatekey_keycloak_realm_default_scopes (org_id, scope_id, optional) \
                 VALUES ($1, $2, $3)",
            )
            .bind(org_id)
            .bind(scope_id)
            .bind(optional)
            .execute(&mut *connection)
            .await
            .map_err(db_err)?;
        }
    }
    Ok(())
}

/// The realm's client scopes, by name.
pub async fn client_scopes(pool: &PgPool, org_id: Uuid) -> Result<Vec<ClientScopeRow>, Error> {
    let rows: Vec<(Uuid, String, Value)> = sqlx::query_as(
        "SELECT scope_id, name, representation FROM hekatekey_keycloak_client_scopes \
         WHERE org_id = $1 ORDER BY name",
    )
    .bind(org_id)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    Ok(rows
        .into_iter()
        .map(|(scope_id, name, representation)| ClientScopeRow {
            scope_id,
            name,
            representation,
        })
        .collect())
}

/// Create a client scope with its mappers; `false` when the realm has one by
/// that name.
pub async fn create_client_scope(
    pool: &PgPool,
    org_id: Uuid,
    scope: &ClientScopeRow,
    mappers: &[ProtocolMapper],
) -> Result<bool, Error> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    let result = sqlx::query(
        "INSERT INTO hekatekey_keycloak_client_scopes (scope_id, org_id, name, representation) \
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(scope.scope_id)
    .bind(org_id)
    .bind(&scope.name)
    .bind(&scope.representation)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Ok(false);
    }
    keycloak_mapper_store::insert(
        &mut tx,
        org_id,
        &MapperContainer::Scope(scope.scope_id),
        mappers,
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(true)
}

/// Replace a client scope's name and representation; `false` when the new
/// name is another scope's.
pub async fn update_client_scope(
    pool: &PgPool,
    org_id: Uuid,
    scope: &ClientScopeRow,
) -> Result<bool, Error> {
    let taken: Option<(Uuid,)> = sqlx::query_as(
        "SELECT scope_id FROM hekatekey_keycloak_client_scopes \
         WHERE org_id = $1 AND name = $2 AND scope_id <> $3",
    )
    .bind(org_id)
    .bind(&scope.name)
    .bind(scope.scope_id)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    if taken.is_some() {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE hekatekey_keycloak_client_scopes SET name = $3, representation = $4 \
         WHERE org_id = $1 AND scope_id = $2",
    )
    .bind(org_id)
    .bind(scope.scope_id)
    .bind(&scope.name)
    .bind(&scope.representation)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(true)
}

/// Whether any client of the realm has the scope.
pub async fn client_scope_in_use(pool: &PgPool, scope_id: Uuid) -> Result<bool, Error> {
    let row: (bool,) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM hekatekey_keycloak_client_scope_links WHERE scope_id = $1)",
    )
    .bind(scope_id)
    .fetch_one(pool)
    .await
    .map_err(db_err)?;
    Ok(row.0)
}

/// Delete a client scope (and its place among the realm's defaults).
pub async fn delete_client_scope(pool: &PgPool, org_id: Uuid, scope_id: Uuid) -> Result<(), Error> {
    sqlx::query("DELETE FROM hekatekey_keycloak_client_scopes WHERE org_id = $1 AND scope_id = $2")
        .bind(org_id)
        .bind(scope_id)
        .execute(pool)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// The realm's default and optional scopes: `(scope_id, optional)`.
pub async fn realm_default_scopes(pool: &PgPool, org_id: Uuid) -> Result<Vec<(Uuid, bool)>, Error> {
    sqlx::query_as(
        "SELECT scope_id, optional FROM hekatekey_keycloak_realm_default_scopes WHERE org_id = $1",
    )
    .bind(org_id)
    .fetch_all(pool)
    .await
    .map_err(db_err)
}

/// Whether the scope was there to be linked with: one of another
/// organization is not.
fn found(linked: PgQueryResult, scope_id: Uuid) -> Result<(), Error> {
    match linked.rows_affected() {
        0 => Err(Error::not_found("ClientScope", scope_id.to_string())),
        _ => Ok(()),
    }
}

/// Make the scope one of the realm's default or optional scopes.
pub async fn set_realm_default_scope(
    pool: &PgPool,
    org_id: Uuid,
    scope_id: Uuid,
    optional: bool,
) -> Result<(), Error> {
    let set = sqlx::query(
        "INSERT INTO hekatekey_keycloak_realm_default_scopes (org_id, scope_id, optional) \
         SELECT org_id, scope_id, $3 FROM hekatekey_keycloak_client_scopes \
         WHERE org_id = $1 AND scope_id = $2 \
         ON CONFLICT (org_id, scope_id) DO UPDATE SET optional = EXCLUDED.optional",
    )
    .bind(org_id)
    .bind(scope_id)
    .bind(optional)
    .execute(pool)
    .await
    .map_err(db_err)?;
    found(set, scope_id)
}

/// Take the scope off the realm's default (or optional) scopes.
pub async fn remove_realm_default_scope(
    pool: &PgPool,
    org_id: Uuid,
    scope_id: Uuid,
    optional: bool,
) -> Result<(), Error> {
    sqlx::query(
        "DELETE FROM hekatekey_keycloak_realm_default_scopes \
         WHERE org_id = $1 AND scope_id = $2 AND optional = $3",
    )
    .bind(org_id)
    .bind(scope_id)
    .bind(optional)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// A client's default and optional scopes: `(scope_id, optional)`. A client
/// seen here for the first time gets the realm's, as Keycloak gives a new
/// client, and `service_account` when it has a service account
/// (`ClientManager.enableServiceAccount`).
pub async fn client_scope_links(
    pool: &PgPool,
    org_id: Uuid,
    client_id: &str,
) -> Result<Vec<(Uuid, bool)>, Error> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    let first = sqlx::query(
        "INSERT INTO hekatekey_keycloak_client_scopes_initialized (client_id) \
         SELECT client_id FROM hekatekey_oauth_clients WHERE org_id = $1 AND client_id = $2 \
         ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(client_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?
    .rows_affected()
        == 1;
    if first {
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_client_scope_links (client_id, scope_id, optional) \
             SELECT $2, d.scope_id, d.optional FROM hekatekey_keycloak_realm_default_scopes d \
             JOIN hekatekey_keycloak_client_scopes s ON s.scope_id = d.scope_id \
             WHERE d.org_id = $1 \
               AND coalesce(s.representation ->> 'protocol', 'openid-connect') = 'openid-connect' \
             UNION \
             SELECT $2, s.scope_id, FALSE FROM hekatekey_keycloak_client_scopes s \
             JOIN hekatekey_oauth_clients c ON c.client_id = $2 \
             WHERE s.org_id = $1 AND s.name = 'service_account' \
               AND c.metadata -> 'grant_types' ? 'client_credentials' \
             ON CONFLICT DO NOTHING",
        )
        .bind(org_id)
        .bind(client_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    let links = sqlx::query_as(
        "SELECT l.scope_id, l.optional FROM hekatekey_keycloak_client_scope_links l \
         JOIN hekatekey_oauth_clients c ON c.client_id = l.client_id \
         WHERE c.org_id = $1 AND l.client_id = $2",
    )
    .bind(org_id)
    .bind(client_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(links)
}

/// Give the client the scope, one of its organization's, as a default or
/// optional one.
pub async fn set_client_scope_link(
    pool: &PgPool,
    client_id: &str,
    scope_id: Uuid,
    optional: bool,
) -> Result<(), Error> {
    let set = sqlx::query(
        "INSERT INTO hekatekey_keycloak_client_scope_links (client_id, scope_id, optional) \
         SELECT c.client_id, s.scope_id, $3 FROM hekatekey_oauth_clients c \
         JOIN hekatekey_keycloak_client_scopes s ON s.org_id = c.org_id \
         WHERE c.client_id = $1 AND s.scope_id = $2 \
         ON CONFLICT (client_id, scope_id) DO UPDATE SET optional = EXCLUDED.optional",
    )
    .bind(client_id)
    .bind(scope_id)
    .bind(optional)
    .execute(pool)
    .await
    .map_err(db_err)?;
    if set.rows_affected() == 0 {
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM hekatekey_oauth_clients WHERE client_id = $1)",
        )
        .bind(client_id)
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
        if !known {
            return Err(Error::not_found("Client", client_id));
        }
    }
    found(set, scope_id)
}

/// Make `links` (`(scope_id, optional)`) the client's only scopes.
pub async fn set_client_scope_links(
    pool: &PgPool,
    client_id: &str,
    links: &[(Uuid, bool)],
) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    set_client_scope_links_in(&mut tx, client_id, links).await?;
    tx.commit().await.map_err(db_err)
}

/// [`set_client_scope_links`] within the caller's transaction.
pub(crate) async fn set_client_scope_links_in(
    connection: &mut PgConnection,
    client_id: &str,
    links: &[(Uuid, bool)],
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_client_scopes_initialized (client_id) VALUES ($1) \
         ON CONFLICT DO NOTHING",
    )
    .bind(client_id)
    .execute(&mut *connection)
    .await
    .map_err(db_err)?;
    sqlx::query("DELETE FROM hekatekey_keycloak_client_scope_links WHERE client_id = $1")
        .bind(client_id)
        .execute(&mut *connection)
        .await
        .map_err(db_err)?;
    let (scopes, optional): (Vec<Uuid>, Vec<bool>) = links.iter().copied().unzip();
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_client_scope_links (client_id, scope_id, optional) \
         SELECT c.client_id, s.scope_id, l.optional \
         FROM unnest($2::uuid[], $3::boolean[]) AS l (scope_id, optional) \
         JOIN hekatekey_oauth_clients c ON c.client_id = $1 \
         JOIN hekatekey_keycloak_client_scopes s ON s.scope_id = l.scope_id AND s.org_id = c.org_id",
    )
    .bind(client_id)
    .bind(scopes)
    .bind(optional)
    .execute(&mut *connection)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Take the scope off the client's default (or optional) scopes.
pub async fn remove_client_scope_link(
    pool: &PgPool,
    client_id: &str,
    scope_id: Uuid,
    optional: bool,
) -> Result<(), Error> {
    sqlx::query(
        "DELETE FROM hekatekey_keycloak_client_scope_links \
         WHERE client_id = $1 AND scope_id = $2 AND optional = $3",
    )
    .bind(client_id)
    .bind(scope_id)
    .bind(optional)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(())
}

// ── user profiles ────────────────────────────────────────────────────────

/// The realm's user profile configuration, if one was written.
pub async fn user_profile(pool: &PgPool, org_id: Uuid) -> Result<Option<Value>, Error> {
    let row: Option<(Value,)> =
        sqlx::query_as("SELECT config FROM hekatekey_keycloak_user_profiles WHERE org_id = $1")
            .bind(org_id)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?;
    Ok(row.map(|(v,)| v))
}

/// Replace the realm's user profile configuration.
pub async fn set_user_profile(
    executor: impl PgExecutor<'_>,
    org_id: Uuid,
    config: &Value,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_user_profiles (org_id, config) VALUES ($1, $2) \
         ON CONFLICT (org_id) DO UPDATE SET config = EXCLUDED.config, updated_at = now()",
    )
    .bind(org_id)
    .bind(config)
    .execute(executor)
    .await
    .map_err(db_err)?;
    Ok(())
}
