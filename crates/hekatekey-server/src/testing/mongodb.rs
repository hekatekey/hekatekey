//! MongoDB (and Firestore MongoDB-compatibility) for the server's HTTP
//! end-to-end tests: an isolated scratch database per test.

use std::cmp::Reverse;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_identity::otp::OtpAccount;
use hekatekey_identity::session::Session;
use hekatekey_identity::storage::Storage;
use hekatekey_mongodb::bson::spec::BinarySubtype;
use hekatekey_mongodb::bson::{doc, Binary, Bson, Document};
use hekatekey_mongodb::{connect, Db};
use mongodb::options::{ClientOptions, WriteConcern};
use mongodb::Client;
use sha2::{Digest as _, Sha256};
use tokio::sync::OnceCell;
use uuid::Uuid;

use super::database::{Record, TestBackend};

pub(super) struct Mongo {
    db: Db,
    firestore: bool,
    _firestore_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

fn firestore_lock() -> std::sync::Arc<tokio::sync::Mutex<()>> {
    static LOCK: std::sync::OnceLock<std::sync::Arc<tokio::sync::Mutex<()>>> =
        std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Remove every document except the schema version marker, keeping collections
/// and their indexes (Firestore index builds take about a minute each).
pub async fn wipe_firestore_collections(db: &Db) {
    let mut names: Vec<String> = db
        .database()
        .list_collection_names()
        .await
        .expect("list Firestore collections");
    for extra in hekatekey_mongodb::schema::all_collections() {
        if !names.iter().any(|n| n == extra) {
            names.push(extra.to_string());
        }
    }
    let mut pending = names.into_iter().filter(|name| name != "schema");
    let mut jobs = tokio::task::JoinSet::new();
    loop {
        for name in pending.by_ref().take(16) {
            let db = db.clone();
            jobs.spawn(async move {
                db.collection::<Document>(&name)
                    .delete_many(doc! {})
                    .await
                    .expect("delete Firestore collection documents");
            });
        }
        let Some(joined) = jobs.join_next().await else {
            break;
        };
        joined.expect("collection wipe task");
    }
}

/// An empty scratch database, not migrated.
pub(super) async fn create(url: &str, label: &str) -> Mongo {
    static INITIATED: OnceCell<()> = OnceCell::const_new();
    INITIATED.get_or_init(|| maybe_initiate(url)).await;

    if hekatekey_mongodb::firestore::is_firestore_url(url) {
        let guard = firestore_lock().lock_owned().await;
        let options = connect::options(url, 20)
            .await
            .expect("valid Firestore URL");
        let db = connect::open(options)
            .await
            .expect("connect to Firestore database");
        wipe_firestore_collections(&db).await;
        return Mongo {
            db,
            firestore: true,
            _firestore_guard: Some(guard),
        };
    }

    let name = scratch_db_name(label);
    let scratch_url = with_database(url, &name);
    let options = connect::options(&scratch_url, 20)
        .await
        .expect("valid mongodb:// test URL");
    let db = connect::open(options)
        .await
        .expect("connect to MongoDB test database");
    Mongo {
        db,
        firestore: false,
        _firestore_guard: None,
    }
}

/// Build a valid MongoDB database name (<= 63 bytes).
fn scratch_db_name(label: &str) -> String {
    let clean: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(14)
        .collect();
    if clean.is_empty() {
        format!("hekatekey_test_{}", Uuid::new_v4().simple())
    } else {
        format!("hekatekey_test_{clean}_{}", Uuid::new_v4().simple())
    }
}

/// Replace (or insert) the database path in `url` with `db_name`.
fn with_database(url: &str, db_name: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (url, None),
    };
    let (scheme, rest) = base
        .split_once("://")
        .expect("mongodb URL must contain ://");
    let authority = rest.split_once('/').map_or(rest, |(a, _)| a);
    match query {
        Some(q) if !q.is_empty() => format!("{scheme}://{authority}/{db_name}?{q}"),
        _ => format!("{scheme}://{authority}/{db_name}"),
    }
}

/// Initiate a local single-node replica set if started with `--replSet` and
/// not yet initiated. Errors (already initiated, Atlas, Firestore) are ignored.
async fn maybe_initiate(url: &str) {
    if url.to_ascii_lowercase().starts_with("mongodb+srv://")
        || url.to_ascii_lowercase().contains("loadbalanced=true")
        || hekatekey_mongodb::firestore::is_firestore_url(url)
    {
        return;
    }
    let Ok(mut options) = ClientOptions::parse(url).await else {
        return;
    };
    let Some(host) = options.hosts.first().map(ToString::to_string) else {
        return;
    };
    options.direct_connection = Some(true);
    options.repl_set_name = None;
    let Ok(client) = Client::with_options(options) else {
        return;
    };
    let config = doc! { "_id": "rs0", "members": [{ "_id": 0, "host": host }] };
    let _ = client
        .database("admin")
        .run_command(doc! { "replSetInitiate": config })
        .await;
}

fn uuid_bson(id: Uuid) -> Bson {
    Bson::Binary(Binary {
        subtype: BinarySubtype::Uuid,
        bytes: id.as_bytes().to_vec(),
    })
}

fn micros(at: DateTime<Utc>) -> i64 {
    at.timestamp_micros()
}

fn bson_holds_bytes(value: &Bson, needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    match value {
        Bson::String(s) => s.as_bytes().windows(needle.len()).any(|w| w == needle),
        Bson::Binary(b) => b.bytes.windows(needle.len()).any(|w| w == needle),
        Bson::Document(d) => d.iter().any(|(k, v)| {
            k.as_bytes().windows(needle.len()).any(|w| w == needle) || bson_holds_bytes(v, needle)
        }),
        Bson::Array(arr) => arr.iter().any(|item| bson_holds_bytes(item, needle)),
        _ => false,
    }
}

fn is_schema_metadata(collection: &str, doc: &Document) -> bool {
    match collection {
        "schema" => doc.get_str("_id").ok() == Some("schema"),
        "leases" => doc.get_str("_id").ok() == Some("migrate"),
        _ => false,
    }
}

#[async_trait]
impl TestBackend for Mongo {
    fn storage(&self) -> Storage {
        hekatekey_mongodb::storage(self.db.clone())
    }

    async fn remove(&self) {
        if self.firestore {
            wipe_firestore_collections(&self.db).await;
            return;
        }
        let _ = self
            .db
            .database()
            .drop()
            .write_concern(WriteConcern::majority())
            .await;
    }

    async fn age(&self, record: Record, by: Duration) {
        let delta = by
            .num_microseconds()
            .expect("age duration fits in microseconds");
        for (collection, filter, fields) in times_of(record) {
            let coll = self.db.collection::<Document>(collection);
            let docs: Vec<Document> = coll
                .find(filter)
                .await
                .unwrap()
                .try_collect()
                .await
                .unwrap();
            for doc in docs {
                let id = doc.get("_id").cloned().unwrap();
                let mut set = Document::new();
                for &field in fields {
                    if let Some(Bson::Int64(val)) = doc.get(field) {
                        set.insert(field, val.saturating_sub(delta));
                    }
                }
                if !set.is_empty() {
                    coll.update_one(doc! { "_id": id }, doc! { "$set": set })
                        .await
                        .unwrap();
                }
            }
        }
    }

    async fn set_session_times(&self, session: &Session) {
        let idle = match session.idle_expires_at {
            Some(at) => Bson::Int64(micros(at)),
            None => Bson::Null,
        };
        let updated = self
            .db
            .collection::<Document>("sessions")
            .update_one(
                doc! { "_id": uuid_bson(session.session_id) },
                doc! {
                    "$set": {
                        "created_at": micros(session.created_at),
                        "last_seen_at": micros(session.last_seen_at),
                        "expires_at": micros(session.expires_at),
                        "idle_expires_at": idle,
                        "proved_at": micros(session.proved_at),
                    }
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.matched_count, 1);
    }

    async fn lifetimes(&self, record: Record) -> Vec<Duration> {
        let (collection, filter, end_field) = match record {
            Record::AuthorizationCodes => ("authorization_codes", doc! {}, "expires_at"),
            Record::Interactions => ("ephemeral", doc! { "kind": "interaction" }, "expires_at"),
            Record::PasswordResets => ("password_resets", doc! {}, "expires_at"),
            Record::PushedRequests => ("pushed_requests", doc! {}, "expires_at"),
            Record::RefreshTokens => ("refresh_families", doc! {}, "absolute_expires_at"),
            Record::ScimTokens => ("scim_tokens", doc! {}, "expires_at"),
            Record::LogoutDeliveries | Record::Passwords | Record::SamlLogoutDeliveries => {
                panic!("{record:?} have no end")
            }
        };
        let docs: Vec<Document> = self
            .db
            .collection::<Document>(collection)
            .find(filter)
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        let mut pairs: Vec<(i64, i64)> = docs
            .into_iter()
            .map(|doc| {
                let created = doc.get_i64("created_at").unwrap();
                let end = doc.get_i64(end_field).unwrap();
                (created, end)
            })
            .collect();
        pairs.sort_by_key(|a| Reverse(a.0));
        pairs
            .into_iter()
            .map(|(from, to)| Duration::microseconds(to - from))
            .collect()
    }

    async fn saml_logout_errors(&self) -> Vec<String> {
        let docs: Vec<Document> = self
            .db
            .collection::<Document>("logout_participants")
            .find(doc! { "protocol": "saml" })
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        let mut errors: Vec<(i64, String)> = docs
            .into_iter()
            .filter_map(|doc| {
                let err = doc.get_str("last_error").ok()?.to_string();
                let created = doc.get_i64("created_at").unwrap_or(0);
                Some((created, err))
            })
            .collect();
        errors.sort_by_key(|a| Reverse(a.0));
        errors.into_iter().map(|(_, err)| err).collect()
    }

    async fn saml_keys_with_private_half(&self) -> Vec<String> {
        let docs: Vec<Document> = self
            .db
            .collection::<Document>("signing_key_secrets")
            .find(doc! { "_id": { "$in": ["active:saml", "next:saml"] } })
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        docs.into_iter()
            .filter_map(|doc| {
                if doc.get_document("sealed").is_ok() {
                    doc.get_str("kid").ok().map(str::to_string)
                } else {
                    None
                }
            })
            .collect()
    }

    async fn holds_text(&self, text: &str) -> bool {
        let needle = text.as_bytes();
        let collections = self
            .db
            .database()
            .list_collection_names()
            .await
            .unwrap_or_default();
        for collection in collections {
            let docs: Vec<Document> = self
                .db
                .collection::<Document>(&collection)
                .find(doc! {})
                .await
                .unwrap()
                .try_collect()
                .await
                .unwrap();
            for doc in docs {
                if is_schema_metadata(&collection, &doc) {
                    continue;
                }
                if bson_holds_bytes(&Bson::Document(doc), needle) {
                    return true;
                }
            }
        }
        false
    }

    async fn store_plain_totp_seed(&self, user_id: Uuid, seed: &str) -> bool {
        let plain = OtpAccount::of_one(seed, 0, chrono::Utc::now());
        let updated = self
            .db
            .collection::<Document>("mfa")
            .update_one(
                doc! { "_id": uuid_bson(user_id) },
                doc! { "$set": { "otp": plain.to_json().unwrap() } },
            )
            .await
            .unwrap();
        assert_eq!(updated.matched_count, 1);
        true
    }

    async fn is_untouched(&self) -> bool {
        let collections = self
            .db
            .database()
            .list_collection_names()
            .await
            .unwrap_or_default();
        for collection in collections {
            let docs: Vec<Document> = self
                .db
                .collection::<Document>(&collection)
                .find(doc! {})
                .await
                .unwrap()
                .try_collect()
                .await
                .unwrap();
            for doc in docs {
                if !is_schema_metadata(&collection, &doc) {
                    return false;
                }
            }
        }
        true
    }

    async fn realm_records(&self) -> String {
        let collections = [
            "client_scopes",
            "consents",
            "credentials",
            "group_members",
            "groups",
            "identity_providers",
            "keycloak_role_mappings",
            "keycloak_roles",
            "memberships",
            "mfa",
            "oauth_client_policies",
            "oauth_clients",
            "organizations",
            "protocol_mappers",
            "realm_settings",
            "refresh_families",
            "saml_identity_providers",
            "saml_service_providers",
            "scim_users",
            "scope_mappings",
            "settings",
            "users",
        ];
        let mut records = String::new();
        for collection in collections {
            let documents = self.db.collection::<Document>(collection);
            let found = documents.find(doc! {}).await.unwrap();
            let found: Vec<Document> = found.try_collect().await.unwrap();
            // These marks say that someone wrote, not what.
            let text = |mut document: Document| {
                document.remove("rev");
                document.remove("authz_rev");
                document.to_string()
            };
            let mut found: Vec<String> = found.into_iter().map(text).collect();
            found.sort_unstable();
            let digest = Sha256::digest(found.join(","));
            records.push_str(&format!("{collection} {digest:x}\n"));
        }
        records
    }
}

fn times_of(record: Record) -> Vec<(&'static str, Document, &'static [&'static str])> {
    match record {
        Record::AuthorizationCodes => vec![(
            "authorization_codes",
            doc! {},
            &["created_at", "expires_at", "consumed_at"],
        )],
        Record::Interactions => vec![(
            "ephemeral",
            doc! { "kind": "interaction" },
            &["created_at", "expires_at", "completed_at"],
        )],
        Record::LogoutDeliveries => vec![(
            "backchannel_logouts",
            doc! {},
            &["created_at", "next_attempt_at", "finished_at"],
        )],
        Record::Passwords => vec![("credentials", doc! {}, &["set_at"])],
        Record::PasswordResets => vec![(
            "password_resets",
            doc! {},
            &["created_at", "expires_at", "used_at", "superseded_at"],
        )],
        Record::PushedRequests => vec![(
            "pushed_requests",
            doc! {},
            &["created_at", "expires_at", "consumed_at"],
        )],
        Record::RefreshTokens => vec![
            (
                "refresh_tokens",
                doc! {},
                &["created_at", "renewed_at", "idle_expires_at", "used_at"],
            ),
            (
                "refresh_families",
                doc! {},
                &["created_at", "absolute_expires_at", "revoked_at"],
            ),
        ],
        Record::SamlLogoutDeliveries => vec![(
            "logout_participants",
            doc! { "protocol": "saml" },
            &[
                "created_at",
                "next_attempt_at",
                "leased_until",
                "finished_at",
            ],
        )],
        Record::ScimTokens => vec![(
            "scim_tokens",
            doc! {},
            &["created_at", "expires_at", "last_used_at", "revoked_at"],
        )],
    }
}
