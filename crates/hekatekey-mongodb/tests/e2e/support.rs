//! A database of its own for each test, on the replica set that
//! `HEKATEKEY_TEST_MONGODB_URL` names, for example
//! `mongodb://127.0.0.1:27017/?replicaSet=rs0`. A server started with
//! `--replSet` and never initiated becomes a set of one member. It needs
//! `--setParameter enableTestCommands=1`.

use std::sync::{Arc, Mutex};

use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::{connect, schema, Db};
use mongodb::event::command::{CommandEvent, CommandStartedEvent};
use mongodb::event::EventHandler;
use mongodb::options::{ClientOptions, WriteConcern};
use mongodb::Client;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard, OnceCell};

/// The commands a [`TestDb`] sent.
pub type Sent = Arc<Mutex<Vec<CommandStartedEvent>>>;

pub struct TestDb {
    pub db: Db,
    pub sent: Sent,
    url: String,
    app: String,
}

pub async fn test_db() -> Option<TestDb> {
    static INITIATED: OnceCell<()> = OnceCell::const_new();

    let url = std::env::var("HEKATEKEY_TEST_MONGODB_URL").ok()?;
    INITIATED.get_or_init(|| initiate(&url)).await;
    let name = format!("hekatekey_test_{}", uuid::Uuid::new_v4().simple());
    let (server, query) = url.split_once("/?").unwrap_or((&url, ""));
    let url = format!("{server}/{name}?{query}&appName={name}");
    let (db, sent) = open(&url).await;
    let app = name;
    Some(TestDb { db, sent, url, app })
}

/// [`test_db`] with its collections and indexes.
pub async fn migrated() -> Option<TestDb> {
    let test = test_db().await?;
    schema::migrate(&test.db).await.expect("migrate");
    Some(test)
}

async fn open(url: &str) -> (Db, Sent) {
    let mut options = connect::options(url, 20).await.expect("options");
    let sent = Sent::default();
    let log = sent.clone();
    options.command_event_handler = Some(EventHandler::callback(move |event| {
        if let CommandEvent::Started(started) = event {
            log.lock().unwrap().push(started);
        }
    }));
    (connect::open(options).await.expect("connect"), sent)
}

/// Another test binary may be doing the same: any error is left for the first
/// real operation to report.
async fn initiate(url: &str) {
    let mut options = ClientOptions::parse(url).await.expect("test URL");
    let host = options.hosts[0].to_string();
    options.direct_connection = Some(true);
    options.repl_set_name = None;
    let config = doc! { "_id": "rs0", "members": [{ "_id": 0, "host": host }] };
    let client = Client::with_options(options).expect("client");
    let _ = client
        .database("admin")
        .run_command(doc! { "replSetInitiate": config })
        .await;
}

impl TestDb {
    /// A second instance, with connections of its own.
    pub async fn other_instance(&self) -> Db {
        open(&self.url).await.0
    }

    /// An instance that [`Self::fail`] can tell from the others by `app`, and
    /// what it sent.
    pub async fn instance_named(&self, app: &str) -> (Db, Sent) {
        let own = format!("appName={}", self.app);
        open(&self.url.replace(&own, &format!("appName={app}"))).await
    }

    /// Fail this database's commands as `failCommand` does, `times` times,
    /// until [`Fault::clear`].
    pub async fn fail(&self, times: i32, data: Document) -> Fault {
        self.fault(doc! { "times": times }, data).await
    }

    /// As [`Self::fail`], every time but the first `skipped`.
    pub async fn fail_after(&self, skipped: i32, data: Document) -> Fault {
        self.fault(doc! { "skip": skipped }, data).await
    }

    async fn fault(&self, mode: Document, mut data: Document) -> Fault {
        // The server has one such fail point, so one test at a time uses it
        // (both within a process and across processes under cargo-nextest).
        static FAIL_POINT: AsyncMutex<()> = AsyncMutex::const_new(());
        let turn = FAIL_POINT.lock().await;
        let file_lock = tokio::task::spawn_blocking(|| {
            let path = std::env::temp_dir().join("hekatekey-mongodb-failpoint.lock");
            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&path)
                .expect("open failpoint lock file");
            file.lock().expect("lock failpoint file");
            file
        })
        .await
        .expect("acquire failpoint file lock");
        if !data.contains_key("appName") {
            data.insert("appName", &self.app);
        }
        let fault = Fault {
            db: self.db.clone(),
            _turn: turn,
            _file_lock: file_lock,
        };
        fault
            .configure(doc! {
                "configureFailPoint": "failCommand",
                "mode": mode,
                "data": data,
            })
            .await;
        fault
    }

    pub async fn drop(self) {
        // Without the time limit of the backend: this only cleans up.
        let dropped = self.db.database().drop();
        let dropped = dropped.write_concern(WriteConcern::majority()).await;
        dropped.expect("drop database");
    }
}

#[must_use]
pub struct Fault {
    db: Db,
    _turn: MutexGuard<'static, ()>,
    _file_lock: std::fs::File,
}

impl Fault {
    async fn configure(&self, command: Document) {
        let admin = self.db.client().database("admin");
        admin.run_command(command).await.expect("fail point");
    }

    pub async fn clear(self) {
        self.configure(doc! { "configureFailPoint": "failCommand", "mode": "off" })
            .await;
    }
}
