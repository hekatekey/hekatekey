//! PostgreSQL for the tests: a scratch database each, on a server where the
//! current user may `CREATE DATABASE`.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::session::Session;
use hekatekey_identity::storage::Storage;
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, PgPool};
use uuid::Uuid;

use super::database::{is_postgres, test_file, url, Record, Stored, TestBackend, TestDb};

pub(super) struct Postgres {
    admin: PgConnectOptions,
    name: String,
    pool: PgPool,
}

/// An empty database, not migrated.
pub(super) async fn create(url: &str, label: &str) -> Postgres {
    let options = PgConnectOptions::from_str(url).expect("a valid postgres:// URL");
    let admin = options.clone().database("postgres");
    let name = format!("hekatekey_test_{label}_{}", Uuid::new_v4().simple());
    let mut connection = admin
        .connect()
        .await
        .expect("connect to the admin database to create a scratch db");
    sqlx::query(&format!("CREATE DATABASE \"{name}\""))
        .execute(&mut connection)
        .await
        .expect("create scratch database");
    let pool = hekatekey_postgres::PgPoolOptions::new()
        .max_connections(20)
        .connect_lazy_with(options.database(&name));
    Postgres { admin, name, pool }
}

#[async_trait]
impl TestBackend for Postgres {
    fn storage(&self) -> Storage {
        self.pool.storage()
    }

    async fn remove(&self) {
        self.pool.close().await;
        let Ok(mut connection) = self.admin.connect().await else {
            return;
        };
        let drop = format!("DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)", self.name);
        let _ = sqlx::query(&drop).execute(&mut connection).await;
    }

    async fn age(&self, record: Record, by: Duration) {
        for (table, times) in times_of(record) {
            let set: Vec<String> = times.iter().map(|t| format!("{t} = {t} - $1")).collect();
            sqlx::query(&format!("UPDATE {table} SET {}", set.join(", ")))
                .bind(by)
                .execute(&self.pool)
                .await
                .unwrap();
        }
    }

    async fn set_session_times(&self, session: &Session) {
        let set = "UPDATE hekatekey_sessions SET created_at = $2, last_seen_at = $3, \
                   expires_at = $4, idle_expires_at = $5, proved_at = $6 WHERE session_id = $1";
        let set = sqlx::query(set)
            .bind(session.session_id)
            .bind(session.created_at)
            .bind(session.last_seen_at)
            .bind(session.expires_at)
            .bind(session.idle_expires_at)
            .bind(session.proved_at)
            .execute(&self.pool)
            .await
            .unwrap();
        assert_eq!(set.rows_affected(), 1);
    }

    async fn lifetimes(&self, record: Record) -> Vec<Duration> {
        let (table, end) = match record {
            Record::AuthorizationCodes => ("hekatekey_authorization_codes", "expires_at"),
            Record::Interactions => ("hekatekey_interactions", "expires_at"),
            Record::PasswordResets => ("hekatekey_password_resets", "expires_at"),
            Record::PushedRequests => ("hekatekey_pushed_requests", "expires_at"),
            Record::RefreshTokens => ("hekatekey_refresh_families", "absolute_expires_at"),
            Record::ScimTokens => ("hekatekey_scim_tokens", "expires_at"),
            Record::LogoutDeliveries | Record::Passwords | Record::SamlLogoutDeliveries => {
                panic!("{record:?} have no end")
            }
        };
        let times = format!("SELECT created_at, {end} FROM {table} ORDER BY created_at DESC");
        let times: Vec<(DateTime<Utc>, DateTime<Utc>)> =
            sqlx::query_as(&times).fetch_all(&self.pool).await.unwrap();
        times.into_iter().map(|(from, to)| to - from).collect()
    }

    async fn saml_logout_errors(&self) -> Vec<String> {
        let errors = "SELECT last_error FROM hekatekey_saml_session_participants \
                      WHERE last_error IS NOT NULL ORDER BY created_at DESC";
        sqlx::query_scalar(errors)
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }

    async fn saml_keys_with_private_half(&self) -> Vec<String> {
        let kids = "SELECT kid FROM hekatekey_saml_signing_keys \
                    WHERE coalesce(private_ciphertext, wrapped_dek) IS NOT NULL";
        sqlx::query_scalar(kids)
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }

    async fn holds_text(&self, text: &str) -> bool {
        // A row as text shows bytes in hexadecimal.
        self.any_row(
            "position($1 in t::text) > 0 \
             OR position(encode(convert_to($1, 'UTF8'), 'hex') in t::text) > 0",
            text,
        )
        .await
    }

    async fn store_plain_totp_seed(&self, user_id: Uuid, seed: &str) -> bool {
        let set = sqlx::query(
            "UPDATE hekatekey_mfa \
             SET otp = jsonb_set(otp, '{devices,0,secret}', to_jsonb($2::text)) \
             WHERE user_id = $1",
        )
        .bind(user_id)
        .bind(seed)
        .execute(&self.pool)
        .await
        .unwrap();
        assert_eq!(set.rows_affected(), 1);
        true
    }

    async fn is_untouched(&self) -> bool {
        !self.any_row("$1 = ''", "").await
    }

    async fn realm_records(&self) -> String {
        let tables = [
            "consents",
            "credentials",
            "group_members",
            "groups",
            "identity_providers",
            "keycloak_client_scopes",
            "keycloak_group_roles",
            "keycloak_protocol_mappers",
            "keycloak_realms",
            "keycloak_roles",
            "keycloak_scope_mappings",
            "keycloak_user_roles",
            "memberships",
            "mfa",
            "oauth_client_policies",
            "oauth_clients",
            "organizations",
            "refresh_families",
            "saml_identity_providers",
            "saml_service_providers",
            "scim_users",
            "settings",
            "users",
        ];
        let mut records = String::new();
        for table in tables {
            let digest = format!(
                "SELECT md5(coalesce(string_agg(t::text, ',' ORDER BY t::text), '')) \
                 FROM hekatekey_{table} t"
            );
            let digest: String = sqlx::query_scalar(&digest)
                .fetch_one(&self.pool)
                .await
                .unwrap();
            records.push_str(&format!("{table} {digest}\n"));
        }
        records
    }

    fn pool(&self) -> Option<PgPool> {
        Some(self.pool.clone())
    }
}

impl Postgres {
    /// Whether a row `t` of any table is as `condition` says of `$1`. The
    /// list of applied migrations is part of the schema.
    async fn any_row(&self, condition: &str, value: &str) -> bool {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT tablename::text FROM pg_tables WHERE schemaname = current_schema() \
             AND tablename <> 'hekatekey_schema_migrations'",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap();
        for table in tables {
            let found = format!("SELECT EXISTS (SELECT 1 FROM \"{table}\" t WHERE {condition})");
            let found = sqlx::query_scalar(&found).bind(value);
            if found.fetch_one(&self.pool).await.unwrap() {
                return true;
            }
        }
        false
    }
}

/// The tables of `record`, and the times in them.
fn times_of(record: Record) -> &'static [(&'static str, &'static [&'static str])] {
    match record {
        Record::AuthorizationCodes => &[(
            "hekatekey_authorization_codes",
            &["created_at", "expires_at", "consumed_at"],
        )],
        Record::Interactions => &[(
            "hekatekey_interactions",
            &["created_at", "expires_at", "completed_at"],
        )],
        Record::LogoutDeliveries => &[(
            "hekatekey_backchannel_logouts",
            &[
                "created_at",
                "next_attempt_at",
                "lease_until",
                "finished_at",
            ],
        )],
        Record::Passwords => &[("hekatekey_credentials", &["updated_at"])],
        Record::PasswordResets => &[(
            "hekatekey_password_resets",
            &["created_at", "expires_at", "used_at", "superseded_at"],
        )],
        Record::PushedRequests => &[(
            "hekatekey_pushed_requests",
            &["created_at", "expires_at", "consumed_at"],
        )],
        Record::RefreshTokens => &[
            (
                "hekatekey_refresh_tokens",
                &["created_at", "renewed_at", "idle_expires_at", "used_at"],
            ),
            (
                "hekatekey_refresh_families",
                &["created_at", "absolute_expires_at", "revoked_at"],
            ),
        ],
        Record::SamlLogoutDeliveries => &[(
            "hekatekey_saml_session_participants",
            &[
                "created_at",
                "next_attempt_at",
                "lease_until",
                "finished_at",
            ],
        )],
        Record::ScimTokens => &[(
            "hekatekey_scim_tokens",
            &["created_at", "expires_at", "last_used_at", "revoked_at"],
        )],
    }
}

/// A pool whose first use fails.
pub(super) fn unreachable() -> PgPool {
    PgPool::connect_lazy("postgres://this-test-still-uses-sql.invalid/")
        .expect("a pool that connects when used")
}

impl Stored for PgPool {
    fn storage(&self) -> Storage {
        hekatekey_postgres::storage(self.clone())
    }
}

/// A migrated database and its pool, for the tests that still use SQL.
pub async fn isolated_pool(label: &str) -> Option<(PgPool, TestDb)> {
    let url = url(label)?;
    let file = test_file();
    assert!(
        is_postgres(&url),
        "{file} uses SQL, and is not in `STILL_SQL` of `testing/database.rs`"
    );
    let created = create(&url, label).await;
    let migrated = hekatekey_postgres::schema::migrate(&created.pool).await;
    migrated.expect("migrate the scratch database");
    Some((created.pool.clone(), TestDb::new(created)))
}
