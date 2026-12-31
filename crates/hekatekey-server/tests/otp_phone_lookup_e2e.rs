//! End-to-end verification of `OidcStore::user_by_verified_phone` and
//! verified-phone uniqueness (`409 Conflict`) in `PUT /admin/users/{id}/profile`.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::storage::OidcStore;
use hekatekey_postgres::PgOidcStore;
use hekatekey_server::testing;
use hekatekey_server::testing::oidc::signup;
use hekatekey_server::testing::scim::send;
use serde_json::json;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread")]
async fn verified_phone_lookup_and_uniqueness_invariant() {
    let Some(db) = testing::database("otp_verified_phone").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = testing::spawn(&db, json!({})).await;
    let oidc = PgOidcStore::new(db.pool());

    // First signed-up user on a fresh deployment is a platform operator.
    let operator = signup(&app, "operator@example.test", "Alpha").await;
    let operator_id = Uuid::parse_str(&operator.user_id).unwrap();
    hekatekey_postgres::PgAdminStore::new(db.pool())
        .grant_platform_admin(operator_id)
        .await
        .unwrap();
    let alice = signup(&app, "alice@example.test", "Beta").await;
    let bob = signup(&app, "bob@example.test", "Gamma").await;
    let alice_id = Uuid::parse_str(&alice.user_id).unwrap();
    let bob_id = Uuid::parse_str(&bob.user_id).unwrap();

    let phone = "+5511999991234";

    // 1. Unverified phone number is NOT returned by `user_by_verified_phone`.
    let set_unverified = send(
        alice
            .api
            .put(app.url("/auth/profile"))
            .json(&json!({ "phoneNumber": phone })),
    )
    .await;
    assert_eq!(set_unverified.status, 200, "{}", set_unverified.text);
    assert_eq!(
        OidcStore::user_by_verified_phone(&oidc, phone)
            .await
            .unwrap(),
        None
    );

    // 2. Platform operator marks Alice's phone verified -> lookup finds Alice.
    let verify_alice = send(
        operator
            .api
            .put(app.url(&format!("/admin/users/{}/profile", alice.user_id)))
            .json(&json!({
                "phoneNumber": phone,
                "phoneNumberVerified": true
            })),
    )
    .await;
    assert_eq!(verify_alice.status, 200, "{}", verify_alice.text);
    assert_eq!(
        OidcStore::user_by_verified_phone(&oidc, phone)
            .await
            .unwrap(),
        Some(alice_id)
    );

    // 3. Updating Alice's own profile while keeping the same verified phone succeeds.
    let update_alice = send(
        operator
            .api
            .put(app.url(&format!("/admin/users/{}/profile", alice.user_id)))
            .json(&json!({
                "givenName": "Alice",
                "phoneNumber": phone,
                "phoneNumberVerified": true
            })),
    )
    .await;
    assert_eq!(update_alice.status, 200, "{}", update_alice.text);

    // 4. Attempting to mark the SAME phone verified on Bob fails with 409 Conflict.
    let duplicate_bob = send(
        operator
            .api
            .put(app.url(&format!("/admin/users/{}/profile", bob.user_id)))
            .json(&json!({
                "phoneNumber": phone,
                "phoneNumberVerified": true
            })),
    )
    .await;
    assert_eq!(duplicate_bob.status, 409, "{}", duplicate_bob.text);
    assert_eq!(
        OidcStore::user_by_verified_phone(&oidc, phone)
            .await
            .unwrap(),
        Some(alice_id)
    );

    // 5. Unverifying Alice's phone clears the lookup and allows Bob to claim it.
    let unverify_alice = send(
        operator
            .api
            .put(app.url(&format!("/admin/users/{}/profile", alice.user_id)))
            .json(&json!({
                "phoneNumber": phone,
                "phoneNumberVerified": false
            })),
    )
    .await;
    assert_eq!(unverify_alice.status, 200, "{}", unverify_alice.text);
    assert_eq!(
        OidcStore::user_by_verified_phone(&oidc, phone)
            .await
            .unwrap(),
        None
    );

    let verify_bob = send(
        operator
            .api
            .put(app.url(&format!("/admin/users/{}/profile", bob.user_id)))
            .json(&json!({
                "phoneNumber": phone,
                "phoneNumberVerified": true
            })),
    )
    .await;
    assert_eq!(verify_bob.status, 200, "{}", verify_bob.text);
    assert_eq!(
        OidcStore::user_by_verified_phone(&oidc, phone)
            .await
            .unwrap(),
        Some(bob_id)
    );

    db.cleanup().await;
}
