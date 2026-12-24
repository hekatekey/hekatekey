//! Request sequences as the two most common identity providers send them,
//! end to end: Microsoft Entra ID (PATCH-heavy, path-less values with
//! dotted and URN keys, booleans as strings, `roles[primary eq "True"]`,
//! manager as a bare id) and Okta (PUT-heavy, `active` toggles, filter by
//! `userName eq`, paging with `startIndex`/`count`).
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use serde_json::json;
use testing::scim::*;

macro_rules! scim_setup {
    ($label:expr) => {
        match setup($label).await {
            Some(pair) => pair,
            None => {
                eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

#[tokio::test(flavor = "multi_thread")]
async fn an_entra_id_provisioning_cycle() {
    let (scim, db) = scim_setup!("scim_entra");
    // 1. Entra looks the user up before creating it.
    let lookup = scim
        .get(&format!(
            "/Users?filter={}",
            enc("userName eq \"Pat.Doe@contoso.example\"")
        ))
        .await;
    assert_eq!(lookup.status, 200);
    assert_eq!(lookup.body["totalResults"], 0);
    // 2. Create, in Entra's shape.
    let created = scim
        .post(
            "/Users",
            json!({
                "schemas": [USER_SCHEMA, ENTERPRISE],
                "externalId": "8a1b9f7e-entra-object-id",
                "userName": "Pat.Doe@contoso.example",
                "active": true,
                "displayName": "Pat Doe",
                "emails": [{ "primary": true, "type": "work", "value": "Pat.Doe@contoso.example" }],
                "meta": { "resourceType": "User" },
                "name": { "formatted": "Pat Doe", "familyName": "Doe", "givenName": "Pat" },
                "roles": [],
                ENTERPRISE: { "department": "Sales" }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let id = created.body["id"].as_str().unwrap().to_string();
    let path = format!("/Users/{id}");
    // 3. It is found by userName, case-insensitively, and by externalId.
    let found = scim
        .get(&format!(
            "/Users?filter={}",
            enc("userName eq \"pat.doe@contoso.example\"")
        ))
        .await;
    assert_eq!(Scim::ids(&found.body), std::slice::from_ref(&id));
    // 4. Attribute updates: path-less replace with dotted and URN keys,
    //    and a manager given as a bare id.
    let manager = scim.user("boss").await;
    let resp = scim
        .patch(
            &path,
            json!([
                {
                    "op": "Replace",
                    "value": {
                        "displayName": "Pat Q. Doe",
                        "name.givenName": "Patricia",
                        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department": "Marketing",
                        "active": "True"
                    }
                },
                { "op": "Add", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager", "value": manager["id"] },
                { "op": "Replace", "path": "emails[type eq \"work\"].value", "value": "patricia.doe@contoso.example" },
                { "op": "Add", "path": "phoneNumbers[type eq \"mobile\"].value", "value": "+1 555 0199" },
                { "op": "Add", "path": "roles", "value": [{ "primary": "True", "value": "viewer" }] }
            ]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    let user = &resp.body;
    assert_eq!(user["displayName"], "Pat Q. Doe");
    assert_eq!(user["name"]["givenName"], "Patricia");
    assert_eq!(user["name"]["familyName"], "Doe");
    assert_eq!(user[ENTERPRISE]["department"], "Marketing");
    assert_eq!(user[ENTERPRISE]["manager"]["value"], manager["id"]);
    assert_eq!(user["emails"][0]["value"], "patricia.doe@contoso.example");
    assert_eq!(
        user["phoneNumbers"],
        json!([{ "type": "mobile", "value": "+1 555 0199" }])
    );
    assert_eq!(user["roles"][0]["value"], "viewer");
    assert_eq!(user["active"], true);
    // The account follows (this organization created it, nobody else has it).
    let email: String =
        sqlx::query_scalar("SELECT email FROM hekatekey_users WHERE user_id = $1::uuid")
            .bind(&id)
            .fetch_one(scim.app.state.pool())
            .await
            .unwrap();
    assert_eq!(email, "patricia.doe@contoso.example");
    // 5. Remove the manager.
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "Remove", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager" }]),
        )
        .await;
    assert!(
        resp.body[ENTERPRISE].get("manager").is_none(),
        "{}",
        resp.text
    );
    // 6. Soft-delete (disable), then hard-delete.
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "Replace", "path": "active", "value": "False" }]),
        )
        .await;
    assert_eq!(resp.body["active"], false, "{}", resp.text);
    assert_eq!(scim.delete(&path).await.status, 204);
    scim.get(&path).await.assert_error(404, None);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_okta_provisioning_cycle() {
    let (scim, db) = scim_setup!("scim_okta");
    // Okta checks for an existing user, paging.
    let lookup = scim
        .get(&format!(
            "/Users?filter={}&startIndex=1&count=100",
            enc("userName eq \"sam@okta.example\"")
        ))
        .await;
    assert_eq!(lookup.body["totalResults"], 0);
    let created = scim
        .post(
            "/Users",
            json!({
                "schemas": [USER_SCHEMA],
                "userName": "sam@okta.example",
                "name": { "givenName": "Sam", "familyName": "Lee" },
                "emails": [{ "primary": true, "value": "sam@okta.example", "type": "work" }],
                "displayName": "Sam Lee",
                "locale": "en-US",
                "externalId": "00u1abcd",
                "groups": [],
                "password": "an initial okta password",
                "active": true
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let id = created.body["id"].as_str().unwrap().to_string();
    let path = format!("/Users/{id}");
    // Okta updates with a full PUT (profile push)...
    let resp = scim
        .put(
            &path,
            json!({
                "schemas": [USER_SCHEMA],
                "id": id,
                "userName": "sam@okta.example",
                "name": { "givenName": "Samuel", "familyName": "Lee" },
                "emails": [{ "primary": true, "value": "sam@okta.example", "type": "work" }],
                "displayName": "Samuel Lee",
                "locale": "en-US",
                "externalId": "00u1abcd",
                "groups": [],
                "active": true
            }),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["name"]["givenName"], "Samuel");
    // ...deactivates with a path-less replace...
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "replace", "value": { "active": false } }]),
        )
        .await;
    assert_eq!(resp.body["active"], false, "{}", resp.text);
    // ...and reactivates with a PUT carrying active: true.
    let mut body = resp.body.clone();
    body["active"] = json!(true);
    let resp = scim.put(&path, body).await;
    assert_eq!(resp.body["active"], true, "{}", resp.text);
    // Password sync.
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "replace", "value": { "password": "a synced okta password" } }]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    let login = send(
        browser()
            .post(scim.app.url("/auth/login"))
            .json(&json!({ "email": "sam@okta.example", "password": "a synced okta password" })),
    )
    .await;
    assert_eq!(login.status, 200, "{}", login.text);
    // Okta may push the same password with every profile update: that is
    // not a change, and does not sign the user out.
    let sam = browser();
    let signed_in = send(
        sam.post(scim.app.url("/auth/login"))
            .json(&json!({ "email": "sam@okta.example", "password": "a synced okta password" })),
    )
    .await;
    assert_eq!(signed_in.status, 200);
    let mut body = scim.get(&path).await.body;
    body["password"] = json!("a synced okta password");
    body["title"] = json!("Staff");
    let resp = scim.put(&path, body).await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(send(sam.get(scim.app.url("/auth/me"))).await.status, 200);
    db.cleanup().await;
}
