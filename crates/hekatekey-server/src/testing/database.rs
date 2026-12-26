//! A database of its own for each test, on the backend that the scheme of
//! `HEKATEKEY_TEST_DATABASE_URL` names. The tests know it by its [`Storage`]
//! alone; `docs/testing.md` says how a backend is added.

use std::io::Write as _;

use async_trait::async_trait;
use hekatekey_identity::storage::Storage;

use super::postgres;

const URL: &str = "HEKATEKEY_TEST_DATABASE_URL";

/// What a backend does for the tests.
#[async_trait]
pub(super) trait TestBackend: Send + Sync {
    fn storage(&self) -> Storage;

    /// Close its connections and remove the database.
    async fn remove(&self);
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

/// A fresh, migrated database. `None`, said on standard error, where the
/// tests have no database.
pub async fn database(label: &str) -> Option<TestDb> {
    let db = open(&url(label)?, label).await;
    let migrated = db.storage().installer.migrate().await;
    migrated.expect("migrate the test database");
    Some(db)
}

async fn open(url: &str, label: &str) -> TestDb {
    match scheme(url) {
        "postgres" | "postgresql" => TestDb::new(postgres::create(url, label).await),
        // The URL may carry a password: name the scheme only.
        scheme => panic!("{URL}: these tests have no backend for `{scheme}://`"),
    }
}

pub(super) fn scheme(url: &str) -> &str {
    url.split_once("://").map_or("", |(scheme, _)| scheme)
}

/// Where to create the database of the test `label`.
pub(super) fn url(label: &str) -> Option<String> {
    let given = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
    let found = required(given(URL), given("CI").is_some());
    if found.is_none() {
        skipping(label, &format!("{URL} is not set"));
    }
    found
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

    #[tokio::test]
    #[should_panic(expected = "no backend for `mysql://`")]
    async fn an_unknown_backend_is_an_error_and_not_a_skip() {
        open("mysql://root:secret@localhost/test", "unknown").await;
    }
}
