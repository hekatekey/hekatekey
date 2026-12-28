use hekatekey_firestore::{connect, schema, Db};

pub struct TestDb {
    pub db: Db,
}

pub async fn test_db() -> Option<TestDb> {
    if std::env::var("HEKATE_FIRESTORE_LIVE").ok().as_deref() != Some("1") {
        return None;
    }
    let url = std::env::var("HEKATEKEY_TEST_FIRESTORE_URL").ok()?;
    let options = connect::options(&url, 32).await.expect("Firestore URL");
    let namespace = format!("hekatekey_test_{}_", uuid::Uuid::new_v4().simple());
    eprintln!("test namespace: {namespace}");
    let db = connect::open(options)
        .await
        .expect("connect to native Firestore")
        .with_namespace(namespace);
    Some(TestDb { db })
}

pub async fn migrated() -> Option<TestDb> {
    let test = test_db().await?;
    schema::migrate(&test.db).await.expect("migrate");
    Some(test)
}

impl TestDb {
    pub async fn drop(self) {
        self.db
            .database()
            .drop()
            .await
            .expect("drop test collections");
    }
}
