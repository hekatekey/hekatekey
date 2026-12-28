//! Connecting. The guarantees of this crate depend on how the driver reads and
//! writes, so a URL that asks for something else is refused, and so is a
//! server without transactions.

use std::path::{Path, PathBuf};
use std::time::Duration;

use hekatekey_core::Error;
use mongodb::bson::{doc, Document};
pub use mongodb::options::ClientOptions;
use mongodb::options::{
    Acknowledgment, ReadConcern, ReadPreference, SelectionCriteria, Tls, WriteConcern,
};
use mongodb::Client;

use crate::db::{db_error, Db};

/// How long a write waits for a majority. Without a limit it would wait for as
/// long as the majority is gone.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long an operation waits for a primary, unless the URL says otherwise:
/// longer than an election normally takes.
const SELECTION_TIMEOUT: Duration = Duration::from_secs(15);

fn refused(message: impl Into<String>) -> Error {
    Error::bad_request(message)
}

/// The driver's options for `url`, with this crate's own settings. Connects to
/// nothing, except that `mongodb+srv://` is looked up in DNS. On a Firestore
/// endpoint (a `*.firestore.goog` host, a `firestore://` URL, or
/// `firestoreCompatibility=true`), enforces `loadBalanced=true` and `tls=true`
/// and authenticates with Google IAM over `MONGODB-OIDC` unless the URL gives
/// credentials of its own.
pub async fn options(url: &str, max_connections: u32) -> Result<ClientOptions, Error> {
    let (driver_url, firestore) = crate::firestore::prepare(url)?;
    // The driver's message may repeat parts of the URL, and with it the
    // password.
    let mut options = ClientOptions::parse(&driver_url).await.map_err(|_| {
        refused(
            "the database URL is not a valid mongodb:// URL, or its mongodb+srv:// name \
             could not be looked up",
        )
    })?;

    if options.default_database.is_none() {
        return Err(refused(
            "the database URL must name a database: mongodb://host/name",
        ));
    }
    let conflict = |option: &str, only: &str| {
        Err(refused(format!(
            "the database URL sets {option}: remove it, Hekatekey always uses {only}"
        )))
    };
    if options.retry_writes == Some(true) {
        return conflict("retryWrites", "retryWrites=false");
    }
    if let Some(concern) = &options.write_concern {
        if !matches!(concern.w, None | Some(Acknowledgment::Majority)) {
            return conflict("w", "w=majority");
        }
        if concern.journal == Some(false) {
            return conflict("journal", "the journal");
        }
    }
    if options.read_concern.is_some() && options.read_concern != Some(ReadConcern::majority()) {
        return conflict("readConcernLevel", "its own read concerns");
    }
    if !matches!(
        options.selection_criteria,
        None | Some(SelectionCriteria::ReadPreference(ReadPreference::Primary))
    ) {
        return conflict("readPreference", "the primary");
    }

    if let Some(fs) = firestore {
        crate::firestore::apply_client_options(&mut options, fs)?;
    }
    options.retry_writes = Some(false);
    options.read_concern = Some(ReadConcern::majority());
    options.selection_criteria = Some(ReadPreference::Primary.into());
    // Load-balanced endpoints (such as Firestore Enterprise with MongoDB
    // compatibility) provide managed replicated durability under w=majority
    // and do not document MongoDB's local journal flag (j=true).
    let journal = (options.load_balanced != Some(true)).then_some(true);
    options.write_concern = Some(
        WriteConcern::builder()
            .w(Acknowledgment::Majority)
            .w_timeout(WRITE_TIMEOUT)
            .journal(journal)
            .build(),
    );
    options.max_pool_size = Some(max_connections);
    options
        .server_selection_timeout
        .get_or_insert(SELECTION_TIMEOUT);
    options.app_name.get_or_insert_with(|| "hekatekey".into());
    Ok(options)
}

/// If TLS is enabled on `options`, returns `Some(existing_ca_file_path)`.
/// Returns `None` when TLS is not enabled.
pub fn tls_ca_file(options: &ClientOptions) -> Option<Option<&Path>> {
    match &options.tls {
        Some(Tls::Enabled(tls)) => Some(tls.ca_file_path.as_deref()),
        _ => None,
    }
}

/// Override the TLS CA bundle file on `options` when TLS is enabled.
pub fn set_tls_ca_file(options: &mut ClientOptions, ca_file_path: PathBuf) {
    if let Some(Tls::Enabled(tls)) = &mut options.tls {
        tls.ca_file_path = Some(ca_file_path);
    }
}

/// Connect with what [`options`] returned. Writes nothing.
pub async fn open(options: ClientOptions) -> Result<Db, Error> {
    let balanced = options.load_balanced == Some(true);
    let firestore = options.hosts.iter().any(|address| {
        let address = address.to_string();
        let host = address
            .rsplit_once(':')
            .map_or(address.as_str(), |(host, _)| host);
        host == "firestore.goog" || host.ends_with(".firestore.goog")
    });
    let client = Client::with_options(options).map_err(db_error)?;
    let database = client
        .default_database()
        .ok_or_else(|| refused("the database URL must name a database"))?;
    let hello = client
        .database("admin")
        .run_command(doc! { "hello": 1 })
        .await
        .map_err(db_error)?;
    if !balanced && !has_transactions(&hello) {
        return Err(refused(
            "the MongoDB server is standalone, which has no transactions: use a replica set \
             (one member is enough for development) or a sharded cluster",
        ));
    }
    Ok(Db::new(client, database, balanced, firestore))
}

/// Whether the server that answered `hello` belongs to a replica set or a
/// sharded cluster.
fn has_transactions(hello: &Document) -> bool {
    hello.contains_key("setName") || matches!(hello.get_str("msg"), Ok("isdbgrid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn error(url: &str) -> String {
        options(url, 1).await.unwrap_err().to_string()
    }

    #[tokio::test]
    async fn the_url_cannot_weaken_the_guarantees() {
        for option in [
            "retryWrites=true",
            "w=1",
            "w=0",
            "w=majority&journal=false",
            "readConcernLevel=local",
            "readPreference=secondaryPreferred",
            "readPreference=primaryPreferred",
        ] {
            let message = error(&format!("mongodb://u:hunter2@localhost/db?{option}")).await;
            assert!(message.contains("remove it"), "{option}: {message}");
            assert!(!message.contains("hunter2"), "{message}");
        }
    }

    #[tokio::test]
    async fn what_is_not_said_is_set() {
        for query in ["", "?retryWrites=false&w=majority&readPreference=primary"] {
            let options = options(&format!("mongodb://localhost/db{query}"), 7)
                .await
                .unwrap();
            assert_eq!(options.retry_writes, Some(false));
            assert_eq!(options.read_concern, Some(ReadConcern::majority()));
            assert_eq!(options.max_pool_size, Some(7));
            let concern = options.write_concern.unwrap();
            assert_eq!(concern.w, Some(Acknowledgment::Majority));
            assert_eq!(concern.w_timeout, Some(WRITE_TIMEOUT));
            assert_eq!(concern.journal, Some(true));
        }
    }

    #[tokio::test]
    async fn a_bad_url_is_refused_without_showing_it() {
        assert!(error("mongodb://localhost")
            .await
            .contains("name a database"));
        for url in [
            "mongodb://u:hunter2@/db",
            "mongodb://u:hun@ter2@localhost/db",
        ] {
            let message = error(url).await;
            assert!(message.contains("not a valid"), "{message}");
            assert!(!message.contains("ter2"), "{message}");
        }
    }

    #[test]
    fn a_standalone_server_has_no_transactions() {
        assert!(!has_transactions(&doc! { "isWritablePrimary": true }));
        assert!(has_transactions(&doc! { "setName": "rs0" }));
        assert!(has_transactions(&doc! { "msg": "isdbgrid" }));
    }

    #[tokio::test]
    async fn load_balanced_connections_omit_journal() {
        let options = options("mongodb://localhost/db?loadBalanced=true", 7)
            .await
            .unwrap();
        assert_eq!(options.load_balanced, Some(true));
        let concern = options.write_concern.unwrap();
        assert_eq!(concern.w, Some(Acknowledgment::Majority));
        assert_eq!(concern.w_timeout, Some(WRITE_TIMEOUT));
        assert_eq!(concern.journal, None);
    }

    #[tokio::test]
    async fn firestore_urls_enable_load_balanced_tls_and_oidc() {
        use mongodb::options::Tls;

        for url in [
            "mongodb://uid.us-central1.firestore.goog:443/fs-db?firestoreAuth=metadata",
            "firestore://uid.us-central1.firestore.goog:443/fs-db?firestoreAuth=metadata",
            "mongodb://uid.us-central1.firestore.goog:443/fs-db?firestoreCompatibility=true&firestoreAuth=metadata",
            "mongodb://localhost:443/fs-db?firestoreCompatibility=true&authMechanism=MONGODB-OIDC&firestoreAuth=metadata",
        ] {
            let options = options(url, 9).await.unwrap();
            assert_eq!(options.load_balanced, Some(true), "{url}");
            assert!(matches!(options.tls, Some(Tls::Enabled(_))), "{url}");
            assert_eq!(options.retry_writes, Some(false));
            assert_eq!(options.default_database.as_deref(), Some("fs-db"));
            let credential = options.credential.unwrap();
            assert_eq!(
                credential.mechanism,
                Some(mongodb::options::AuthMechanism::MongoDbOidc)
            );
            assert_eq!(credential.source.as_deref(), Some("$external"));
            assert!(credential.username.is_none());
            assert!(credential.password.is_none());
        }

        let fs_opts = options(
            "firestore://uid.us-central1.firestore.goog:443/fs-db?firestoreAuth=metadata",
            4,
        )
        .await
        .unwrap();
        let concern = fs_opts.write_concern.unwrap();
        assert_eq!(concern.journal, None);
        assert_eq!(concern.w, Some(Acknowledgment::Majority));
        assert_eq!(
            fs_opts.server_selection_timeout,
            Some(std::time::Duration::from_secs(30))
        );

        let custom = options(
            "firestore://uid.us-central1.firestore.goog:443/fs-db?serverSelectionTimeoutMS=45000&firestoreAuth=metadata",
            4,
        )
        .await
        .unwrap();
        assert_eq!(
            custom.server_selection_timeout,
            Some(std::time::Duration::from_millis(45000))
        );
    }

    #[tokio::test]
    async fn firestore_rejects_weakened_options_without_leaking_secrets() {
        for query in [
            "retryWrites=true",
            "loadBalanced=false",
            "tls=false",
            "ssl=false",
            "directConnection=true",
            "w=1",
            "journal=false",
            "readPreference=secondary",
        ] {
            let url =
                format!("mongodb://user:hunter2@uid.us-central1.firestore.goog:443/fs-db?{query}");
            let err = options(&url, 4).await.unwrap_err().to_string();
            assert!(!err.contains("hunter2"), "{query}: {err}");
        }
    }

    #[tokio::test]
    async fn firestore_url_errors_never_repeat_userinfo_or_custom_values() {
        let err = options(
            "mongodb://user:hunter2@uid.us-central1.firestore.goog:443/fs-db?firestoreAuth=bogus-secret",
            1,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(!err.contains("bogus-secret"), "{err}");

        let err = options("firestore://uid.us-central1.firestore.goog:443/", 1)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("database ID"), "{err}");
    }
}
