//! A database of its own for each test, on the backend that the scheme of
//! `HEKATEKEY_TEST_DATABASE_URL` names. The tests know it by its [`Storage`]
//! alone; `docs/testing.md` says how a backend is added.

use std::io::Write as _;

use async_trait::async_trait;
use chrono::Duration;
use hekatekey_identity::audit::{AuditEvent, AuditEventType, AuditQuery, MAX_AUDIT_PAGE_SIZE};
use hekatekey_identity::session::Session;
use hekatekey_identity::storage::Storage;
use uuid::Uuid;

use super::{mongodb, postgres};

const URL: &str = "HEKATEKEY_TEST_DATABASE_URL";

/// The test files that still use SQL. On another backend these alone may be
/// skipped, in CI too: a green run has covered every other file.
const STILL_SQL: &[&str] = &[
    "admin_e2e",
    "agents_e2e",
    "auth_e2e",
    "browser_e2e",
    "ciba_e2e",
    "client_auth_e2e",
    "device_e2e",
    "identity_providers_e2e",
    "introspection_jwt_e2e",
    "keycloak_account_e2e",
    "keycloak_admin_breadth_e2e",
    "keycloak_admin_e2e",
    "keycloak_authorization_services_e2e",
    "keycloak_authorization_work_e2e",
    "keycloak_claims_e2e",
    "keycloak_client_jwt_max_exp_e2e",
    "keycloak_clients_e2e",
    "keycloak_consents_and_idp_e2e",
    "keycloak_mappers_e2e",
    "keycloak_oidc_e2e",
    "keycloak_service_accounts_e2e",
    "ldap_e2e",
    "mtls_e2e",
    "oidc_e2e",
    "password_grant_e2e",
    "realm_policies_e2e",
    "required_actions_e2e",
    "revocation_e2e",
    "saml_providers_e2e",
    "saml_routes_e2e",
    "ssf_e2e",
    "token_e2e",
    "token_exchange_e2e",
    "ui_e2e",
    "unfinished_sign_in_e2e",
    "webauthn_e2e",
];

/// What a test can make older ([`TestDb::age`]) or ask how long it lasts
/// ([`TestDb::lifetimes`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record {
    AuthorizationCodes,
    /// Sign-ins under way.
    Interactions,
    /// Back-channel logout requests to send.
    LogoutDeliveries,
    PasswordResets,
    /// When they were set.
    Passwords,
    PushedRequests,
    /// Refresh tokens, and the family that limits them.
    RefreshTokens,
    /// Logout requests to send to SAML Service Providers.
    SamlLogoutDeliveries,
    ScimTokens,
}

/// What a backend does for the tests: only what no port of [`Storage`] can.
#[async_trait]
pub(super) trait TestBackend: Send + Sync {
    fn storage(&self) -> Storage;

    /// Close its connections and remove the database.
    async fn remove(&self);

    /// See [`TestDb::age`]. A record the backend does not have is a panic.
    async fn age(&self, record: Record, by: Duration);

    /// See [`TestDb::set_session_times`].
    async fn set_session_times(&self, session: &Session);

    /// See [`TestDb::lifetimes`]. A record without an end is a panic.
    async fn lifetimes(&self, record: Record) -> Vec<Duration>;

    /// See [`TestDb::saml_logout_errors`].
    async fn saml_logout_errors(&self) -> Vec<String>;

    /// See [`TestDb::saml_keys_with_private_half`].
    async fn saml_keys_with_private_half(&self) -> Vec<String>;

    /// See [`TestDb::holds_text`].
    async fn holds_text(&self, text: &str) -> bool;

    /// See [`TestDb::store_plain_totp_seed`].
    async fn store_plain_totp_seed(&self, user_id: Uuid, seed: &str) -> bool;

    /// See [`TestDb::is_untouched`].
    async fn is_untouched(&self) -> bool;

    /// See [`TestDb::realm_records`].
    async fn realm_records(&self) -> String;

    /// For the files of [`STILL_SQL`].
    fn pool(&self) -> Option<sqlx::PgPool> {
        None
    }
}

/// The database of one test.
pub struct TestDb {
    backend: Box<dyn TestBackend>,
}

impl TestDb {
    pub(super) fn new(backend: impl TestBackend + 'static) -> Self {
        let backend = Box::new(backend);
        Self { backend }
    }

    pub async fn cleanup(self) {
        self.backend.remove().await;
    }

    /// Make every stored `record` older: each of its times moves back by
    /// `by`, its end included. These are the times the server decides by, not
    /// a date the database deletes by on its own: nothing goes away.
    pub async fn age(&self, record: Record, by: Duration) {
        self.backend.age(record, by).await;
    }

    /// Give the stored session the times of `session`: when it was created,
    /// was last seen, ends and was proved.
    pub async fn set_session_times(&self, session: &Session) {
        self.backend.set_session_times(session).await;
    }

    /// From creation to end, of every stored `record`; the newest first.
    pub async fn lifetimes(&self, record: Record) -> Vec<Duration> {
        self.backend.lifetimes(record).await
    }

    /// Why Service Providers could not be told of a logout.
    pub async fn saml_logout_errors(&self) -> Vec<String> {
        self.backend.saml_logout_errors().await
    }

    /// The ids of the SAML signing keys whose private half is stored.
    pub async fn saml_keys_with_private_half(&self) -> Vec<String> {
        self.backend.saml_keys_with_private_half().await
    }

    /// Whether any stored value has `text` in it, as text or as bytes.
    pub async fn holds_text(&self, text: &str) -> bool {
        self.backend.holds_text(text).await
    }

    /// Store the TOTP seed of `user_id` as versions before the root key did,
    /// unencrypted. `false`, said on standard error, where the backend never
    /// had that format.
    pub async fn store_plain_totp_seed(&self, user_id: Uuid, seed: &str) -> bool {
        let stored = self.backend.store_plain_totp_seed(user_id, seed).await;
        if !stored {
            skipping(&test_file(), "no seed was ever stored unencrypted here");
        }
        stored
    }

    /// Whether the database has no record at all. The schema, its version
    /// and its indexes do not count.
    pub async fn is_untouched(&self) -> bool {
        self.backend.is_untouched().await
    }

    /// A digest of each kind of record that realms are made of, to tell that
    /// nothing changed.
    pub async fn realm_records(&self) -> String {
        self.backend.realm_records().await
    }

    /// The audit log, the newest event first; of `kind` alone unless `None`.
    pub async fn audited(&self, kind: Option<AuditEventType>) -> Vec<AuditEvent> {
        let mut query = AuditQuery {
            event_type: kind,
            limit: Some(MAX_AUDIT_PAGE_SIZE),
            ..Default::default()
        };
        let mut events = Vec::new();
        loop {
            let page = self.storage().audit.list(&query).await.unwrap();
            events.extend(page.events);
            query.cursor = page.next_cursor;
            if query.cursor.is_none() {
                return events;
            }
        }
    }

    /// For the files of [`STILL_SQL`]. On another backend, its first use is
    /// an error.
    pub fn pool(&self) -> sqlx::PgPool {
        self.backend.pool().unwrap_or_else(postgres::unreachable)
    }
}

/// What a server under test keeps its data in.
pub trait Stored {
    fn storage(&self) -> Storage;
}

impl Stored for TestDb {
    fn storage(&self) -> Storage {
        self.backend.storage()
    }
}

impl Stored for Storage {
    fn storage(&self) -> Storage {
        self.clone()
    }
}

/// An empty database, not migrated. `None`, said on standard error, where
/// the tests have no database.
pub async fn empty_database(label: &str) -> Option<TestDb> {
    Some(open(&url(label)?, label).await)
}

/// [`empty_database`], migrated.
pub async fn database(label: &str) -> Option<TestDb> {
    let db = empty_database(label).await?;
    let migrated = db.storage().installer.migrate().await;
    migrated.expect("migrate the test database");
    Some(db)
}

async fn open(url: &str, label: &str) -> TestDb {
    match scheme(url).as_str() {
        "postgres" | "postgresql" => TestDb::new(postgres::create(url, label).await),
        "mongodb" | "mongodb+srv" | "firestore" => TestDb::new(mongodb::create(url, label).await),
        // The URL may carry a password: name the scheme only.
        scheme => panic!("{URL}: these tests have no backend for `{scheme}://`"),
    }
}

pub(super) fn is_postgres(url: &str) -> bool {
    matches!(scheme(url).as_str(), "postgres" | "postgresql")
}

/// In lower case: RFC 3986 §3.1 compares schemes without regard to case.
fn scheme(url: &str) -> String {
    let scheme = url.split_once("://").map_or("", |(scheme, _)| scheme);
    scheme.to_ascii_lowercase()
}

/// The test file this process runs: Cargo names it `<file>-<hash>`.
pub(super) fn test_file() -> String {
    let path = std::env::current_exe().expect("the path of this test");
    let name = path.file_stem().unwrap_or_default().to_string_lossy();
    name.rsplit_once('-')
        .map_or(&*name, |(file, _)| file)
        .to_string()
}

/// Where to create the database of the test `label`.
pub(super) fn url(label: &str) -> Option<String> {
    let given = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
    let found = required(given(URL), given("CI").is_some());
    if found.is_none() {
        skipping(label, &format!("{URL} is not set"));
    }
    let url = found?;
    let file = test_file();
    if !is_postgres(&url) && STILL_SQL.contains(&file.as_str()) {
        skipping(label, &format!("{file} still uses SQL"));
        return None;
    }
    Some(url)
}

/// In CI a run without its database would be green and have tested nothing.
fn required(url: Option<String>, ci: bool) -> Option<String> {
    assert!(url.is_some() || !ci, "{URL} is not set, and CI is");
    url
}

/// Say that a test does not run. The test harness hides what a passing test
/// prints with `eprintln!`, but not this.
pub(super) fn skipping(label: &str, why: &str) {
    let _ = writeln!(std::io::stderr(), "skipping {label}: {why}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_database_a_test_is_skipped_but_not_in_ci() {
        let url = || Some("postgres://localhost/test".to_string());
        assert_eq!(required(url(), true), url());
        assert_eq!(required(url(), false), url());
        assert_eq!(required(None, false), None);
        assert!(std::panic::catch_unwind(|| required(None, true)).is_err());
    }

    #[test]
    fn the_files_said_to_use_sql_do() {
        for file in STILL_SQL {
            let path = format!("{}/tests/{file}.rs", env!("CARGO_MANIFEST_DIR"));
            let source = std::fs::read_to_string(&path).expect(&path);
            assert!(
                source.contains("sqlx")
                    || source.contains("isolated_pool")
                    || source.contains(".sql("),
                "{file}"
            );
        }
    }

    #[test]
    fn a_scheme_has_no_case() {
        assert!(is_postgres("PostgreSQL://localhost/test"));
        assert!(!is_postgres("MongoDB://localhost/postgres://"));
    }

    #[test]
    fn a_test_knows_its_file() {
        assert_eq!(test_file(), "hekatekey_server");
    }

    #[tokio::test]
    #[should_panic(expected = "no backend for `mysql://`")]
    async fn an_unknown_backend_is_an_error_and_not_a_skip() {
        open("mysql://root:secret@localhost/test", "unknown").await;
    }
}
