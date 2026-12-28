use chrono::Utc;
use hekatekey_firestore::bson::{doc, Document};
use hekatekey_firestore::lease::Lease;

use crate::support::test_db;

#[tokio::test]
async fn a_lease_is_acquired_renewed_and_released() {
    let Some(test) = test_db().await else { return };
    let now = Utc::now();
    let lease = Lease::acquire(&test.db, "smoke", std::time::Duration::from_secs(300), now)
        .await
        .expect("acquire lease")
        .expect("first holder");
    let stored: Option<Document> = test
        .db
        .read("leases", doc! { "_id": "smoke" })
        .await
        .unwrap();
    assert!(
        stored
            .as_ref()
            .is_some_and(|document| document.contains_key("holder")),
        "{stored:?}"
    );
    assert!(lease.renew(now).await.expect("renew lease"));
    lease.release().await.expect("release lease");
    test.drop().await;
}
