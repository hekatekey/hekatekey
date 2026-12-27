//! SCIM Users over HTTP: create, read, replace, patch, delete; identifiers
//! and `meta`; `userName` uniqueness; passwords; deactivation ending
//! sessions and tokens; deletion semantics; linking existing accounts;
//! owner protection; entity tags; per-domain `externalId`.
//!
//! A real server on a real port and a scratch database per test; skipped
//! when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use chrono::DateTime;
use hekatekey_core::Error;
use hekatekey_identity::role::Role;
use hekatekey_server::testing::Stored as _;
use reqwest::header::{CONTENT_TYPE, IF_MATCH, IF_NONE_MATCH};
use serde_json::{json, Value};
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

fn is_datetime(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| s.contains('T') && DateTime::parse_from_rfc3339(s).is_ok())
}

// req: rfc7643-2.1-a, rfc7643-3-a, rfc7643-3-b, rfc7643-3-d, rfc7643-3.3-a, rfc7643-3.1-a, rfc7643-3.1-b, rfc7643-3.1-d
// req: rfc7643-3.1-g, rfc7643-3.1-h, rfc7643-3.1-k, rfc7643-3.1-l, rfc7643-3.1-m, rfc7643-3.1-n
// req: rfc7643-2.3.5-a, rfc7643-2.3.5-b, rfc7643-2.3.7-a, rfc7643-2.3.7-c, rfc7643-2.3.7-d
// req: rfc7644-3.3-c, rfc7644-3.3-d, rfc7644-3.3-e, rfc7644-3.3.1-a, rfc7644-3.4.1-a, rfc7644-8.1-a, rfc7644-3.14-b
// req: rfc7644-3.3-a, rfc7643-7-i
#[tokio::test(flavor = "multi_thread")]
async fn a_user_is_created_with_server_assigned_id_and_meta_and_read_back() {
    let (scim, db) = scim_setup!("scim_create");
    let resp = scim
        .post(
            "/Users",
            json!({
                "schemas": [USER_SCHEMA],
                "id": "bulkId-client-chosen",
                "userName": "bjensen",
                "externalId": "bjensen-ext",
                "name": { "givenName": "Barbara", "familyName": "Jensen" },
                "emails": [{ "value": "bjensen@example.com", "type": "work", "primary": true }],
                "meta": { "created": "2000-01-01T00:00:00Z", "resourceType": "Group" },
                "groups": [{ "value": "not-a-group" }]
            }),
        )
        .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    assert_eq!(resp.header("content-type").as_deref(), Some(SCIM_JSON));
    let user = &resp.body;
    let id = user["id"].as_str().unwrap();
    assert!(!id.is_empty());
    assert_ne!(id, "bulkId-client-chosen");
    assert!(!id.contains("bulkId"));
    assert_eq!(user["schemas"], json!([USER_SCHEMA]));
    assert_eq!(user["userName"], "bjensen");
    assert_eq!(user["externalId"], "bjensen-ext");
    assert_eq!(user["active"], true);
    assert!(user.get("groups").is_none(), "groups is read-only: {user}");
    let meta = &user["meta"];
    assert_eq!(meta["resourceType"], "User");
    assert!(is_datetime(&meta["created"]) && is_datetime(&meta["lastModified"]));
    assert_ne!(meta["created"], "2000-01-01T00:00:00Z");
    assert_eq!(meta["created"], meta["lastModified"]);
    let location = meta["location"].as_str().unwrap();
    assert_eq!(location, scim.location(&format!("/Users/{id}")));
    assert_eq!(resp.header("location").as_deref(), Some(location));
    assert_eq!(resp.header("content-location").as_deref(), Some(location));
    assert_eq!(resp.header("etag").as_deref(), meta["version"].as_str());

    // meta.location is addressable: a GET there answers the resource.
    let got = send(scim.http.get(location)).await;
    assert_eq!(got.status, 200, "{}", got.text);
    assert_eq!(got.body["id"], id);
    assert_eq!(got.header("content-location").as_deref(), Some(location));
    assert_eq!(got.body, resp.body);

    db.cleanup().await;
}

// req: rfc7643-4.1.1-b, rfc7643-4.1.1-c, rfc7643-7-n, rfc7644-3.3-f, rfc7644-5-a, rfc7644-7.8-a
#[tokio::test(flavor = "multi_thread")]
async fn user_names_are_unique_per_organization_case_insensitively() {
    let (scim, db) = scim_setup!("scim_unique");
    scim.user("bjensen").await;
    for taken in ["BJensen", "ＢＪＥＮＳＥＮ", " bjensen "] {
        let resp = scim
            .post(
                "/Users",
                json!({
                    "schemas": [USER_SCHEMA],
                    "userName": taken,
                    "emails": [{ "value": "other@example.com" }]
                }),
            )
            .await;
        resp.assert_error(409, Some("uniqueness"));
    }
    // The owner's account email is their userName until provisioned.
    let resp = scim
        .post(
            "/Users",
            json!({ "schemas": [USER_SCHEMA], "userName": "OWNER@example.com", "emails": [{ "value": "x@example.com" }] }),
        )
        .await;
    resp.assert_error(409, Some("uniqueness"));
    // Renaming onto a taken name is refused too.
    let other = scim.user("other").await;
    let resp = scim
        .patch(
            &format!("/Users/{}", other["id"].as_str().unwrap()),
            json!([{ "op": "replace", "path": "userName", "value": "BJENSEN" }]),
        )
        .await;
    resp.assert_error(409, Some("uniqueness"));
    // Another organization has its own namespace.
    let (other_owner, me) = signup(&scim.app, "boss@other.example", "Other").await;
    let other_org = me["organization"]["organizationId"].as_str().unwrap();
    let token = mint(&scim.app, &other_owner, other_org, json!({ "name": "idp" })).await;
    let resp = send(
        bearer(token["token"].as_str().unwrap())
            .post(scim.app.url(&format!("/scim/v2/{other_org}/Users")))
            .json(&json!({ "schemas": [USER_SCHEMA], "userName": "bjensen", "emails": [{ "value": "bj@other.example" }] })),
    )
    .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    db.cleanup().await;
}

// req: rfc7644-3.2-b, rfc7644-3.5.1-a, rfc7644-3.5-a, rfc7644-3.5.1-b, rfc7644-3.5.1-e, rfc7644-3.5.1-f
// req: rfc7643-3.1-f, rfc7643-7-g, rfc7644-3.1-c
#[tokio::test(flavor = "multi_thread")]
async fn put_replaces_a_user_and_never_creates_one() {
    let (scim, db) = scim_setup!("scim_put");
    let missing = uuid::Uuid::now_v7();
    let resp = scim
        .put(
            &format!("/Users/{missing}"),
            json!({ "schemas": [USER_SCHEMA], "userName": "ghost", "emails": [{ "value": "g@example.com" }] }),
        )
        .await;
    resp.assert_error(404, None);
    let list = scim.get("/Users?filter=userName%20eq%20%22ghost%22").await;
    assert_eq!(list.body["totalResults"], 0);

    let user = scim
        .create_user(json!({
            "userName": "bjensen",
            "title": "Tour Guide",
            "nickName": "Babs",
            "emails": [{ "value": "bjensen@example.com", "type": "work" }]
        }))
        .await;
    let id = user["id"].as_str().unwrap();
    let resp = scim
        .put(
            &format!("/Users/{id}"),
            json!({
                "schemas": [USER_SCHEMA],
                "id": "ignored",
                "userName": "BJensen",
                "externalId": "MixedCase-Ext",
                "title": "Senior Guide",
                "emails": [{ "value": "bjensen@example.com", "type": "work" }],
                "meta": { "resourceType": "Nope" },
                "groups": [{ "value": "x" }]
            }),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    let replaced = &resp.body;
    assert_eq!(replaced["id"], id, "the id never changes");
    assert_eq!(replaced["userName"], "BJensen", "case is preserved");
    assert_eq!(replaced["externalId"], "MixedCase-Ext");
    assert_eq!(replaced["title"], "Senior Guide");
    assert!(
        replaced.get("nickName").is_none(),
        "omitted attributes are cleared"
    );
    assert_eq!(replaced["meta"]["resourceType"], "User");
    assert!(replaced.get("groups").is_none());
    assert_eq!(replaced["active"], true, "omitted active is not asserted");
    let again = scim.get(&format!("/Users/{id}")).await;
    assert_eq!(again.body, resp.body);

    // A PUT without the required userName is refused, and changes nothing.
    let resp = scim
        .put(
            &format!("/Users/{id}"),
            json!({ "schemas": [USER_SCHEMA], "title": "x" }),
        )
        .await;
    resp.assert_error(400, Some("invalidValue"));
    assert_eq!(scim.get(&format!("/Users/{id}")).await.body, again.body);
    db.cleanup().await;
}

// req: rfc7644-3.5-b, rfc7644-3.5.2-a, rfc7644-3.5.2-n, rfc7644-3.5.2-o, rfc7644-3.5.2.1-c, rfc7644-3.5.2-k, rfc7644-3.5.2-l, rfc7644-3.5.2-m
#[tokio::test(flavor = "multi_thread")]
async fn patch_returns_the_resource_is_atomic_and_no_op_adds_change_nothing() {
    let (scim, db) = scim_setup!("scim_patch");
    let user = scim.user("bjensen").await;
    let id = user["id"].as_str().unwrap();
    let path = format!("/Users/{id}");
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "add", "path": "title", "value": "Guide" }]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["title"], "Guide");
    assert_eq!(
        resp.body["userName"], "bjensen",
        "the full resource comes back"
    );
    let after_add = resp.body.clone();

    // Adding what is already there changes nothing, not even lastModified.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "add", "path": "emails", "value": [{ "value": "bjensen@example.com", "type": "work" }] }]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(
        resp.body["meta"]["lastModified"],
        after_add["meta"]["lastModified"]
    );
    assert_eq!(resp.body["meta"]["version"], after_add["meta"]["version"]);

    // With `attributes`, 200 and only what was asked.
    let resp = send(
        scim.http
            .patch(scim.url(&format!("{path}?attributes=title")))
            .header(CONTENT_TYPE, SCIM_JSON)
            .body(json!({ "schemas": [PATCH_OP], "Operations": [{ "op": "replace", "path": "title", "value": "Lead" }] }).to_string()),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["title"], "Lead");
    assert!(resp.body.get("userName").is_none());
    assert_eq!(resp.body["id"], id);

    // One failing operation: nothing of the request is applied.
    let before = scim.get(&path).await.body;
    let resp = scim
        .patch(
            &path,
            json!([
                { "op": "replace", "path": "title", "value": "Changed" },
                { "op": "replace", "path": "nickName", "value": "Babs" },
                { "op": "remove", "path": "userName" }
            ]),
        )
        .await;
    resp.assert_error(400, Some("mutability"));
    assert_eq!(scim.get(&path).await.body, before);
    db.cleanup().await;
}

// req: rfc7644-3.6-a, rfc7644-3.6-b, rfc7644-3.6-c, rfc7644-3.6-d
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_user_is_gone_and_its_user_name_is_free_again() {
    let (scim, db) = scim_setup!("scim_delete");
    let user = scim.user("bjensen").await;
    let id = user["id"].as_str().unwrap().to_string();
    let path = format!("/Users/{id}");
    let resp = scim.delete(&path).await;
    assert_eq!(resp.status, 204, "{}", resp.text);
    assert!(resp.text.is_empty());
    scim.get(&path).await.assert_error(404, None);
    scim.put(
        &path,
        json!({ "schemas": [USER_SCHEMA], "userName": "bjensen", "emails": [{ "value": "b@example.com" }] }),
    )
    .await
    .assert_error(404, None);
    scim.patch(
        &path,
        json!([{ "op": "add", "path": "title", "value": "x" }]),
    )
    .await
    .assert_error(404, None);
    scim.delete(&path).await.assert_error(404, None);
    let list = scim.get("/Users").await;
    assert!(!Scim::ids(&list.body).contains(&id));
    // The same userName (and email) can be provisioned again.
    let again = scim.user("bjensen").await;
    assert_ne!(again["id"], id.as_str());
    db.cleanup().await;
}

/// Sign `email` in (into whatever organization it lands in) and return the
/// signed-in client.
async fn login(scim: &Scim, email: &str, password: &str) -> (u16, reqwest::Client, Value) {
    let client = browser();
    let resp = send(
        client
            .post(scim.app.url("/auth/login"))
            .json(&json!({ "email": email, "password": password })),
    )
    .await;
    (resp.status, client, resp.body)
}

// req: rfc7643-4.1.1-e, rfc7643-4.1.1-j, rfc7643-7-k
#[tokio::test(flavor = "multi_thread")]
async fn a_password_is_write_only_hashed_and_follows_the_policy() {
    let (scim, db) = scim_setup!("scim_password");
    let resp = scim
        .post(
            "/Users",
            json!({
                "schemas": [USER_SCHEMA],
                "userName": "carol@example.com",
                "password": "short"
            }),
        )
        .await;
    resp.assert_error(400, Some("invalidValue"));
    let resp = scim
        .post(
            "/Users",
            json!({
                "schemas": [USER_SCHEMA],
                "userName": "carol@example.com",
                "password": "Carol's long passphrase"
            }),
        )
        .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    assert!(!resp.text.contains("passphrase"));
    assert!(resp.body.get("password").is_none());
    let id = resp.body["id"].as_str().unwrap().to_string();
    for path in [
        format!("/Users/{id}"),
        format!("/Users/{id}?attributes=password"),
        "/Users?attributes=password,userName".to_string(),
    ] {
        let got = scim.get(&path).await;
        assert!(!got.text.contains("password"), "{path}: {}", got.text);
    }
    // The password works for signing in: it was hashed and stored.
    let (status, _, me) = login(&scim, "carol@example.com", "Carol's long passphrase").await;
    assert_eq!(status, 200, "{me}");
    // Nothing in the database holds the cleartext.
    assert!(!db.holds_text("long passphrase").await);
    // A password change through SCIM signs the user out everywhere.
    let (_, carol, _) = login(&scim, "carol@example.com", "Carol's long passphrase").await;
    assert_eq!(send(carol.get(scim.app.url("/auth/me"))).await.status, 200);
    let resp = scim
        .patch(
            &format!("/Users/{id}"),
            json!([{ "op": "replace", "path": "password", "value": "a brand new passphrase" }]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert!(resp.body.get("password").is_none());
    assert_eq!(send(carol.get(scim.app.url("/auth/me"))).await.status, 401);
    let (status, _, _) = login(&scim, "carol@example.com", "a brand new passphrase").await;
    assert_eq!(status, 200);
    db.cleanup().await;
}

/// The id of the organization `client` is signed in to.
async fn current_org(scim: &Scim, client: &reqwest::Client) -> String {
    let me = send(client.get(scim.app.url("/auth/me"))).await;
    me.body["organization"]["organizationId"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn deactivating_a_user_blocks_sign_in_and_ends_sessions_and_tokens() {
    let (scim, db) = scim_setup!("scim_deactivate");
    let resp = scim
        .post(
            "/Users",
            json!({ "schemas": [USER_SCHEMA], "userName": "dave@example.com", "password": PASSWORD }),
        )
        .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    let id = resp.body["id"].as_str().unwrap().to_string();
    let (status, dave, _) = login(&scim, "dave@example.com", PASSWORD).await;
    assert_eq!(status, 200);
    assert_eq!(current_org(&scim, &dave).await, scim.org);
    let tokens = send(dave.post(scim.app.url("/auth/token"))).await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    let access = tokens.body["access_token"].as_str().unwrap().to_string();
    let refresh = tokens.body["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(
        send(bearer(&access).get(scim.app.url("/whoami")))
            .await
            .status,
        200
    );

    // Entra ID shape: a path-less replace with a boolean as a string.
    let resp = scim
        .patch(
            &format!("/Users/{id}"),
            json!([{ "op": "Replace", "value": { "active": "False" } }]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["active"], false);

    assert_eq!(send(dave.get(scim.app.url("/auth/me"))).await.status, 401);
    assert_eq!(
        send(bearer(&access).get(scim.app.url("/whoami")))
            .await
            .status,
        401
    );
    let refreshed = send(
        reqwest::Client::new()
            .post(scim.app.url("/oauth/token"))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.as_str()),
            ]),
    )
    .await;
    assert_eq!(refreshed.status, 400, "{}", refreshed.text);
    let (status, _, body) = login(&scim, "dave@example.com", PASSWORD).await;
    assert_ne!(status, 200, "a deactivated member cannot sign in: {body}");

    // The audit log names the change.
    let audit = send(
        scim.owner.get(
            scim.app
                .url("/organizations/current/audit-events?eventType=scim_user_updated"),
        ),
    )
    .await;
    assert_eq!(audit.status, 200, "{}", audit.text);
    let events = audit.body["events"].as_array().cloned().unwrap_or_default();
    assert!(
        events.iter().any(|e| e["targetUserId"] == id.as_str()
            && e["metadata"]["changes"]
                .as_array()
                .is_some_and(|c| c.contains(&json!("active")))),
        "{}",
        audit.text
    );

    // Reactivation lets them back in.
    let resp = scim
        .patch(
            &format!("/Users/{id}"),
            json!([{ "op": "replace", "path": "active", "value": true }]),
        )
        .await;
    assert_eq!(resp.body["active"], true, "{}", resp.text);
    let (status, _, _) = login(&scim, "dave@example.com", PASSWORD).await;
    assert_eq!(status, 200);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn existing_accounts_are_linked_not_taken_over() {
    let (scim, db) = scim_setup!("scim_link");
    // Erin has her own account and organization.
    let (erin, erin_me) = signup(&scim.app, "erin@example.com", "Erin's").await;
    let erin_id = erin_me["user"]["userId"].as_str().unwrap().to_string();

    // Acme's IdP cannot silently pull an existing account from another
    // organization without her consent.
    let refused = scim
        .post(
            "/Users",
            json!({
                "schemas": [USER_SCHEMA],
                "userName": "erin.acme",
                "displayName": "Erin at Acme",
                "emails": [{ "value": "ERIN@example.com", "type": "work" }]
            }),
        )
        .await;
    refused.assert_error(409, None);

    // Once Acme invites Erin and she explicitly accepts, SCIM links her
    // membership without taking over her account.
    let invite = send(
        scim.owner
            .post(scim.app.url("/organizations/current/invitations"))
            .json(&json!({ "email": "erin@example.com", "role": "member" })),
    )
    .await;
    assert_eq!(invite.status, 201, "{}", invite.text);
    let invite_token = invite.body["token"].as_str().unwrap();
    let accepted = send(
        erin.post(scim.app.url(&format!("/invitations/{invite_token}/accept")))
            .json(&json!({})),
    )
    .await;
    assert_eq!(accepted.status, 200, "{}", accepted.text);

    let resp = scim
        .post(
            "/Users",
            json!({
                "schemas": [USER_SCHEMA],
                "userName": "erin.acme",
                "displayName": "Erin at Acme",
                "emails": [{ "value": "ERIN@example.com", "type": "work" }]
            }),
        )
        .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    assert_eq!(resp.body["id"], erin_id.as_str());
    // Her password is out of Acme's reach.
    let resp = scim
        .patch(
            &format!("/Users/{erin_id}"),
            json!([{ "op": "replace", "path": "password", "value": "acme chose this one" }]),
        )
        .await;
    resp.assert_error(400, Some("mutability"));
    // So are her account email and display name: Acme's view changes, the
    // account does not.
    let resp = scim
        .patch(
            &format!("/Users/{erin_id}"),
            json!([{ "op": "replace", "path": "emails", "value": [{ "value": "attacker@evil.example", "primary": true }] }]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    let me = send(erin.get(scim.app.url("/auth/me"))).await;
    assert_eq!(me.body["user"]["email"], "erin@example.com");
    assert_ne!(me.body["user"]["displayName"], "Erin at Acme");
    let (status, _, _) = login(&scim, "attacker@evil.example", PASSWORD).await;
    assert_ne!(status, 200);

    // Deleting her from Acme keeps her account and her own organization.
    assert_eq!(scim.delete(&format!("/Users/{erin_id}")).await.status, 204);
    let (status, _, me) = login(&scim, "erin@example.com", PASSWORD).await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(me["organization"]["name"], "Erin's");

    // An account Acme created and that belongs nowhere else is deleted
    // with it.
    let frank = scim
        .create_user(json!({ "userName": "frank@example.com", "password": PASSWORD }))
        .await;
    let frank_id = frank["id"].as_str().unwrap();
    assert_eq!(scim.delete(&format!("/Users/{frank_id}")).await.status, 204);
    let gone = db.storage().orgs.get_user(frank_id.parse().unwrap()).await;
    assert!(matches!(gone, Err(Error::NotFound { .. })), "{gone:?}");
    db.cleanup().await;
}

// req: rfc7644-2-f
#[tokio::test(flavor = "multi_thread")]
async fn owners_are_out_of_scims_reach_but_roles_below_owner_are_managed() {
    let (scim, db) = scim_setup!("scim_owner");
    let owner = format!("/Users/{}", scim.owner_id);
    let resp = scim.get(&owner).await;
    assert_eq!(
        resp.body["roles"],
        json!([{ "value": "owner", "primary": true }])
    );
    for ops in [
        json!([{ "op": "replace", "path": "active", "value": false }]),
        json!([{ "op": "replace", "path": "roles", "value": [{ "value": "member" }] }]),
    ] {
        scim.patch(&owner, ops).await.assert_error(403, None);
    }
    scim.delete(&owner).await.assert_error(403, None);
    // Other attributes of an owner are managed as anyone's.
    let resp = scim
        .patch(
            &owner,
            json!([{ "op": "add", "path": "title", "value": "Founder" }]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);

    let user = scim.user("gina").await;
    assert_eq!(user["roles"][0]["value"], "member");
    let path = format!("/Users/{}", user["id"].as_str().unwrap());
    scim.patch(
        &path,
        json!([{ "op": "replace", "path": "roles", "value": [{ "value": "owner" }] }]),
    )
    .await
    .assert_error(403, None);
    // Entra ID shape: the app role through a filtered path.
    let resp = scim
        .patch(
            &path,
            json!([{ "op": "replace", "path": "roles[primary eq \"True\"].value", "value": "admin" }]),
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["roles"][0]["value"], "admin");
    let resp = scim
        .patch(&path, json!([{ "op": "remove", "path": "roles" }]))
        .await;
    assert_eq!(resp.body["roles"][0]["value"], "member", "{}", resp.text);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owners_email_and_password_are_not_a_tokens_to_change() {
    let (scim, db) = scim_setup!("scim_owner_account");
    let hana = scim
        .create_user(json!({ "userName": "hana@example.com", "password": PASSWORD }))
        .await;
    let id = hana["id"].as_str().unwrap();
    let (org, user) = (scim.org.parse().unwrap(), id.parse().unwrap());
    let orgs = &db.storage().orgs;
    orgs.change_member_role(org, user, Role::Owner)
        .await
        .unwrap();
    let (status, browser, _) = login(&scim, "hana@example.com", PASSWORD).await;
    assert_eq!(status, 200);

    let path = format!("/Users/{id}");
    for password in ["another horse battery staple", PASSWORD] {
        let password = json!([{ "op": "replace", "path": "password", "value": password }]);
        scim.patch(&path, password).await.assert_error(403, None);
    }
    let emails = json!([{ "value": "other@example.com", "primary": true }]);
    let emails = json!([{ "op": "replace", "path": "emails", "value": emails }]);
    scim.patch(&path, emails).await.assert_error(403, None);

    let me = send(browser.get(scim.app.url("/auth/me"))).await;
    assert_eq!(me.status, 200, "{}", me.text);
    assert_eq!(me.body["user"]["email"], "hana@example.com");
    db.cleanup().await;
}

// req: rfc7644-3.14-a, rfc7644-3.14-b, rfc7644-3.14-c, rfc7643-3.1-o
#[tokio::test(flavor = "multi_thread")]
async fn entity_tags_make_reads_and_writes_conditional() {
    let (scim, db) = scim_setup!("scim_etag");
    let config = scim.get("/ServiceProviderConfig").await;
    assert_eq!(config.body["etag"]["supported"], true);
    let user = scim.user("hank").await;
    let path = format!("/Users/{}", user["id"].as_str().unwrap());
    let etag = user["meta"]["version"].as_str().unwrap().to_string();
    assert!(etag.starts_with("W/\""), "{etag}");

    let resp = send(scim.http.get(scim.url(&path)).header(IF_NONE_MATCH, &etag)).await;
    assert_eq!(resp.status, 304);
    assert!(resp.text.is_empty());
    assert_eq!(resp.header("etag").as_deref(), Some(etag.as_str()));
    let resp = send(
        scim.http
            .get(scim.url(&path))
            .header(IF_NONE_MATCH, "W/\"other\""),
    )
    .await;
    assert_eq!(resp.status, 200);

    // A write with the current version succeeds and changes the version.
    let resp = send(
        scim.http
            .patch(scim.url(&path))
            .header(IF_MATCH, &etag)
            .header(CONTENT_TYPE, SCIM_JSON)
            .body(json!({ "schemas": [PATCH_OP], "Operations": [{ "op": "add", "path": "title", "value": "x" }] }).to_string()),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    let new_etag = resp.header("etag").unwrap();
    assert_ne!(new_etag, etag);
    // With the stale one: 412, for every kind of write.
    let stale_patch = send(
        scim.http
            .patch(scim.url(&path))
            .header(IF_MATCH, &etag)
            .header(CONTENT_TYPE, SCIM_JSON)
            .body(json!({ "schemas": [PATCH_OP], "Operations": [{ "op": "add", "path": "title", "value": "y" }] }).to_string()),
    )
    .await;
    stale_patch.assert_error(412, None);
    let stale_put = send(
        scim.http
            .put(scim.url(&path))
            .header(IF_MATCH, &etag)
            .header(CONTENT_TYPE, SCIM_JSON)
            .body(json!({ "schemas": [USER_SCHEMA], "userName": "hank" }).to_string()),
    )
    .await;
    stale_put.assert_error(412, None);
    let stale_delete = send(scim.http.delete(scim.url(&path)).header(IF_MATCH, &etag)).await;
    stale_delete.assert_error(412, None);
    let resp = send(
        scim.http
            .delete(scim.url(&path))
            .header(IF_MATCH, &new_etag),
    )
    .await;
    assert_eq!(resp.status, 204, "{}", resp.text);
    db.cleanup().await;
}

// req: rfc7643-3.1-i, rfc7643-3.1-j
#[tokio::test(flavor = "multi_thread")]
async fn external_ids_belong_to_the_provisioning_domain_that_set_them() {
    let (scim, db) = scim_setup!("scim_external");
    let okta = mint(
        &scim.app,
        &scim.owner,
        &scim.org,
        json!({ "name": "okta", "provisioningDomain": "okta" }),
    )
    .await;
    let okta = bearer(okta["token"].as_str().unwrap());

    let user = scim.create_user(json!({ "userName": "ivy", "externalId": "entra-1", "emails": [{ "value": "ivy@example.com" }] })).await;
    let id = user["id"].as_str().unwrap();
    assert_eq!(user["externalId"], "entra-1");
    // The other domain sees no externalId, and sets its own.
    let seen = send(okta.get(scim.url(&format!("/Users/{id}")))).await;
    assert!(seen.body.get("externalId").is_none(), "{}", seen.text);
    let resp = send(
        okta.patch(scim.url(&format!("/Users/{id}")))
            .header(CONTENT_TYPE, SCIM_JSON)
            .body(json!({ "schemas": [PATCH_OP], "Operations": [{ "op": "add", "path": "externalId", "value": "00u-okta" }] }).to_string()),
    )
    .await;
    assert_eq!(resp.body["externalId"], "00u-okta", "{}", resp.text);
    assert_eq!(
        scim.get(&format!("/Users/{id}")).await.body["externalId"],
        "entra-1"
    );
    // Filtering by externalId is per domain too.
    let list = scim
        .get(&format!(
            "/Users?filter={}",
            enc("externalId eq \"entra-1\"")
        ))
        .await;
    assert_eq!(Scim::ids(&list.body), [id]);
    let list = send(okta.get(scim.url(&format!(
        "/Users?filter={}",
        enc("externalId eq \"entra-1\"")
    ))))
    .await;
    assert_eq!(list.body["totalResults"], 0);
    // A resource without one: the server never makes one up.
    let other = scim.user("jack").await;
    assert!(other.get("externalId").is_none());
    db.cleanup().await;
}

// req: rfc7643-4.1.2-e, rfc7643-4.1.2-f, rfc7643-3.3-b, rfc7643-2.3.7-b
#[tokio::test(flavor = "multi_thread")]
async fn groups_are_read_only_on_users_and_extensions_live_under_their_urn() {
    let (scim, db) = scim_setup!("scim_user_groups");
    let manager = scim.user("kim").await;
    let manager_id = manager["id"].as_str().unwrap();
    let user = scim
        .create_user(json!({
            "schemas": [USER_SCHEMA, ENTERPRISE],
            "userName": "lee",
            "emails": [{ "value": "lee@example.com" }],
            ENTERPRISE: { "department": "Tours", "manager": { "value": manager_id } }
        }))
        .await;
    assert_eq!(user["schemas"], json!([USER_SCHEMA, ENTERPRISE]));
    assert_eq!(user[ENTERPRISE]["department"], "Tours");
    assert_eq!(
        user[ENTERPRISE]["manager"]["$ref"],
        scim.location(&format!("/Users/{manager_id}")).as_str()
    );
    assert!(user.get("department").is_none());
    // A PUT that leaves out the derived $ref changes nothing.
    let mut same = user.clone();
    same[ENTERPRISE]["manager"] = json!({ "value": manager_id });
    let resp = scim
        .put(&format!("/Users/{}", user["id"].as_str().unwrap()), same)
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["meta"]["version"], user["meta"]["version"]);
    let id = user["id"].as_str().unwrap();
    let group = scim.group("Guides", &[id]).await;
    let group_id = group["id"].as_str().unwrap();
    let got = scim.get(&format!("/Users/{id}")).await.body;
    assert_eq!(got["groups"][0]["value"], group_id);
    assert_eq!(got["groups"][0]["display"], "Guides");
    let group_ref = got["groups"][0]["$ref"].as_str().unwrap();
    assert!(group_ref.starts_with(&scim.location("/Groups/")));
    assert_eq!(send(scim.http.get(group_ref)).await.status, 200);
    // Membership changes only through the Group.
    scim.patch(
        &format!("/Users/{id}"),
        json!([{ "op": "add", "path": "groups", "value": [{ "value": group_id }] }]),
    )
    .await
    .assert_error(400, Some("mutability"));
    db.cleanup().await;
}

// req: rfc7644-3.4.2.2-g
#[tokio::test(flavor = "multi_thread")]
async fn members_not_yet_provisioned_are_users_with_their_account_email_as_user_name() {
    let (scim, db) = scim_setup!("scim_unprovisioned");
    let owner = scim.get(&format!("/Users/{}", scim.owner_id)).await;
    assert_eq!(owner.status, 200, "{}", owner.text);
    assert_eq!(owner.body["userName"], "owner@example.com");
    assert_eq!(owner.body["emails"][0]["value"], "owner@example.com");
    assert_eq!(owner.body["active"], true);
    // Entra ID matches by userName before creating: the owner is found.
    let list = scim
        .get(&format!(
            "/Users?filter={}",
            enc("userName eq \"Owner@Example.com\"")
        ))
        .await;
    assert_eq!(Scim::ids(&list.body), std::slice::from_ref(&scim.owner_id));
    // `active` was never set by a client; it filters as the value shown.
    let list = scim
        .get(&format!("/Users?filter={}", enc("active eq true")))
        .await;
    assert!(Scim::ids(&list.body).contains(&scim.owner_id));
    // A SCIM token cannot change an owner's userName when linking them, but
    // can link them while keeping their existing login name.
    let refused = scim
        .post(
            "/Users",
            json!({ "schemas": [USER_SCHEMA], "userName": "the.owner", "emails": [{ "value": "owner@example.com" }] }),
        )
        .await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    let resp = scim
        .post(
            "/Users",
            json!({ "schemas": [USER_SCHEMA], "userName": "owner@example.com", "emails": [{ "value": "owner@example.com" }] }),
        )
        .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
    assert_eq!(resp.body["id"], scim.owner_id.as_str());
    assert_eq!(resp.body["userName"], "owner@example.com");
    assert_eq!(resp.body["roles"][0]["value"], "owner");
    db.cleanup().await;
}
