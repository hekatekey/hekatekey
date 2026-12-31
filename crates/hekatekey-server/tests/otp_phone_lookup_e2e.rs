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

    // 6. Verified phones with `;ext=` suffixes are rejected (canonical E.164 only).
    let ext_rejected = send(
        operator
            .api
            .put(app.url(&format!("/admin/users/{}/profile", alice.user_id)))
            .json(&json!({
                "phoneNumber": "+5511999991234;ext=42",
                "phoneNumberVerified": true
            })),
    )
    .await;
    assert_eq!(ext_rejected.status, 400, "{}", ext_rejected.text);

    // 7. Direct storage-level unique constraint also rejects concurrent duplicate
    //    verified phone writes with Error::Conflict.
    let mut dup_profile = OidcStore::user_profile(&oidc, alice_id)
        .await
        .unwrap()
        .unwrap();
    dup_profile.phone_number = Some(phone.to_string());
    dup_profile.phone_number_verified = Some(true);
    let direct_conflict = OidcStore::set_user_profile(&oidc, alice_id, &dup_profile).await;
    assert!(
        matches!(direct_conflict, Err(hekatekey_core::Error::Conflict(_))),
        "expected Conflict from unique index, got {direct_conflict:?}"
    );

    // 8. Deleting a realm user whose account owns a verified phone frees the
    //    phone immediately so another account can claim it.
    let slug_resp = send(
        operator
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "alpha" })),
    )
    .await;
    assert_eq!(slug_resp.status, 200, "{}", slug_resp.text);
    let tok_resp = send(operator.api.post(app.url("/auth/token"))).await;
    assert_eq!(tok_resp.status, 200, "{}", tok_resp.text);
    let kc_api =
        hekatekey_server::testing::scim::bearer(tok_resp.body["access_token"].as_str().unwrap());
    let created_kc = send(
        kc_api
            .post(app.url("/admin/realms/alpha/users"))
            .json(&json!({
                "username": "charlie",
                "email": "charlie@example.test",
                "enabled": true
            })),
    )
    .await;
    assert_eq!(created_kc.status, 201, "{}", created_kc.text);
    let charlie_id_str = created_kc
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let charlie_id = Uuid::parse_str(&charlie_id_str).unwrap();

    let recycled_phone = "+15559876543";
    let verify_charlie = send(
        operator
            .api
            .put(app.url(&format!("/admin/users/{charlie_id}/profile")))
            .json(&json!({
                "phoneNumber": recycled_phone,
                "phoneNumberVerified": true
            })),
    )
    .await;
    assert_eq!(verify_charlie.status, 200, "{}", verify_charlie.text);
    assert_eq!(
        OidcStore::user_by_verified_phone(&oidc, recycled_phone)
            .await
            .unwrap(),
        Some(charlie_id)
    );

    let del_charlie =
        send(kc_api.delete(app.url(&format!("/admin/realms/alpha/users/{charlie_id}")))).await;
    assert_eq!(del_charlie.status, 204, "{}", del_charlie.text);
    assert_eq!(
        OidcStore::user_by_verified_phone(&oidc, recycled_phone)
            .await
            .unwrap(),
        None
    );

    let reclaim_alice = send(
        operator
            .api
            .put(app.url(&format!("/admin/users/{}/profile", alice.user_id)))
            .json(&json!({
                "phoneNumber": recycled_phone,
                "phoneNumberVerified": true
            })),
    )
    .await;
    assert_eq!(reclaim_alice.status, 200, "{}", reclaim_alice.text);
    assert_eq!(
        OidcStore::user_by_verified_phone(&oidc, recycled_phone)
            .await
            .unwrap(),
        Some(alice_id)
    );

    db.cleanup().await;
}
