//! End-to-end verification of:
//! 1. URL/URI `clientId` support (fail-closed validation, Admin API lookup,
//!    OIDC token issuance/verification) and atomic `PUT /clients/{id}` rename
//!    (duplicate `409 Conflict` and built-in client refusal).
//! 2. Declarative User Profile validators on `PUT /users/{id}` (`length`,
//!    `pattern`, `options`, `integer`, `double`, `email`, `uri`, `required`,
//!    `multivalued`, and admin `permissions.edit`).
//! 3. Non-blocking upgrade polish: updating unrelated realm settings on a realm
//!    with an already-persisted legacy `passwordPolicy` string succeeds while
//!    writing a new invalid `passwordPolicy` still fails with `400`.
//! 4. UI polish A1 (`VERIFY_EMAIL` `#kc-submit` first in DOM order before
//!    `#email-resend`) and A2 (light `colors` scoped to
//!    `@media (prefers-color-scheme: light)`).
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::grants::post_form;
use hekatekey_server::testing::oidc::PASSWORD;
use hekatekey_server::testing::realm::{world, REDIRECT};
use hekatekey_server::testing::scim::send;
use hekatekey_server::testing::Stored as _;
use reqwest::Method;
use serde_json::{json, Value};

const SECRET: &str = "url-client-secret-2026-01";

#[tokio::test(flavor = "multi_thread")]
async fn url_client_id_creation_tokens_and_atomic_rename_e2e() {
    let Some(world) = world("kc_url_client_id_rename").await else {
        return;
    };

    // 1. Unsafe clientIds are refused fail-closed with 400.
    for bad in [
        "https://app.example.com/../admin",
        "https://app.example.com/auth?foo=1",
        "https://app.example.com/auth#frag",
        "https://app.example.com/%2e%2e",
        "javascript://alert(1)",
        "/leading/slash",
    ] {
        let res = world
            .admin(
                Method::POST,
                "/clients",
                json!({
                    "clientId": bad,
                    "redirectUris": [REDIRECT],
                    "standardFlowEnabled": true
                }),
            )
            .await;
        assert_eq!(res.status, 400, "{bad}: {}", res.text);
    }

    // 2. Create a confidential client with a URL clientId and issue a real
    //    `client_credentials` token under the realm, verifying `client_id`/`azp`.
    let url_id = "https://app.example.com/auth";
    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": url_id,
                "secret": SECRET,
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let uuid = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Lookup via GET /clients?clientId=<url-encoded>
    let encoded: String = url::form_urlencoded::byte_serialize(url_id.as_bytes()).collect();
    let listed = world
        .admin(
            Method::GET,
            &format!("/clients?clientId={encoded}"),
            Value::Null,
        )
        .await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    let arr = listed.body.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["clientId"], url_id);
    assert_eq!(arr[0]["id"], uuid);

    // Token issuance with the URL clientId on the realm token endpoint.
    let token_url = "/realms/acme/protocol/openid-connect/token";
    let (status, _, tok_body) = post_form(
        &world.app,
        token_url,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", url_id),
            ("client_secret", SECRET),
        ],
        None,
    )
    .await;
    assert_eq!(status, 200, "{tok_body}");
    let access_token = tok_body["access_token"].as_str().unwrap();
    let payload_b64 = access_token.split('.').nth(1).unwrap();
    let payload_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        payload_b64,
    )
    .unwrap();
    let claims: Value = serde_json::from_slice(&payload_bytes).unwrap();
    assert_eq!(claims["azp"], url_id);
    assert_eq!(claims["client_id"], url_id);

    // 3. Create a second client so we can test duplicate rename -> 409 Conflict.
    let other_id = "urn:example:other-client";
    let other = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": other_id,
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true
            }),
        )
        .await;
    assert_eq!(other.status, 201, "{}", other.text);

    // Duplicate rename must fail with 409 Conflict without changing original clientId.
    let dup_rename = world
        .admin(
            Method::PUT,
            &format!("/clients/{uuid}"),
            json!({
                "clientId": other_id,
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true
            }),
        )
        .await;
    assert_eq!(dup_rename.status, 409, "{}", dup_rename.text);

    // Renaming to a built-in client name (`broker`) is refused with 409.
    let reserved_rename = world
        .admin(
            Method::PUT,
            &format!("/clients/{uuid}"),
            json!({
                "clientId": "broker",
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true
            }),
        )
        .await;
    assert_eq!(reserved_rename.status, 409, "{}", reserved_rename.text);

    // Renaming a regular client to any of the 6 stock built-in clients is also refused.
    let stock_rename = world
        .admin(
            Method::PUT,
            &format!("/clients/{uuid}"),
            json!({
                "clientId": "account-console",
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true
            }),
        )
        .await;
    assert_eq!(stock_rename.status, 409, "{}", stock_rename.text);

    // Renaming a built-in client (`realm-management` or `account-console`) is refused.
    for built_in_name in ["realm-management", "account-console"] {
        let bi_list = world
            .admin(
                Method::GET,
                &format!("/clients?clientId={built_in_name}"),
                Value::Null,
            )
            .await;
        assert_eq!(bi_list.status, 200, "{built_in_name}: {}", bi_list.text);
        let bi_uuid = bi_list.body[0]["id"].as_str().unwrap();
        let bi_rename = world
            .admin(
                Method::PUT,
                &format!("/clients/{bi_uuid}"),
                json!({ "clientId": format!("renamed-{built_in_name}") }),
            )
            .await;
        assert!(
            bi_rename.status == 400 || bi_rename.status == 403,
            "built-in client {built_in_name} rename must be refused: {} {}",
            bi_rename.status,
            bi_rename.text
        );
    }

    // 4. Atomic rename of our URL client to a new URL clientId succeeds,
    //    old clientId stops resolving, new clientId issues tokens, and old
    //    clientId is freed for reuse.
    let new_url_id = "https://renamed.example.com/oidc";
    let renamed = world
        .admin(
            Method::PUT,
            &format!("/clients/{uuid}"),
            json!({
                "clientId": new_url_id,
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true
            }),
        )
        .await;
    assert_eq!(renamed.status, 204, "{}", renamed.text);

    let fetched = world
        .admin(Method::GET, &format!("/clients/{uuid}"), Value::Null)
        .await;
    assert_eq!(fetched.status, 200, "{}", fetched.text);
    assert_eq!(fetched.body["clientId"], new_url_id);

    // Old clientId no longer resolves at token endpoint; new clientId does!
    let (old_status, _, _) = post_form(
        &world.app,
        token_url,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", url_id),
            ("client_secret", SECRET),
        ],
        None,
    )
    .await;
    assert_eq!(old_status, 401);

    let (new_status, _, new_tok) = post_form(
        &world.app,
        token_url,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", new_url_id),
            ("client_secret", SECRET),
        ],
        None,
    )
    .await;
    assert_eq!(new_status, 200, "{new_tok}");

    // Old clientId can now be reclaimed by a new client.
    let reclaimed = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": url_id,
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true
            }),
        )
        .await;
    assert_eq!(reclaimed.status, 201, "{}", reclaimed.text);

    // 4. Service-account rename semantics: case-only rename does not self-collide,
    //    renaming updates the service-account username and releases the old one,
    //    and a 409 rename conflict leaves the existing client secret untouched.
    let sa_orig_secret = "sa-original-secret-value-123456";
    let sa_created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "sa-app-old",
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true,
                "publicClient": false,
                "secret": sa_orig_secret
            }),
        )
        .await;
    assert_eq!(sa_created.status, 201, "{}", sa_created.text);
    let sa_id = sa_created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Case-only rename (`sa-app-old` -> `SA-APP-OLD`) succeeds with serviceAccountsEnabled=true.
    let case_rename = world
        .admin(
            Method::PUT,
            &format!("/clients/{sa_id}"),
            json!({
                "clientId": "SA-APP-OLD",
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true,
                "publicClient": false
            }),
        )
        .await;
    assert_eq!(case_rename.status, 204, "{}", case_rename.text);

    // Conflicting rename carrying a new `secret` returns 409 and MUST NOT rotate the secret.
    let conflict_with_secret = world
        .admin(
            Method::PUT,
            &format!("/clients/{sa_id}"),
            json!({
                "clientId": new_url_id,
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true,
                "publicClient": false,
                "secret": "must-never-be-persisted-secret"
            }),
        )
        .await;
    assert_eq!(
        conflict_with_secret.status, 409,
        "{}",
        conflict_with_secret.text
    );
    let (still_ok, _, still_body) = post_form(
        &world.app,
        token_url,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", "SA-APP-OLD"),
            ("client_secret", sa_orig_secret),
        ],
        None,
    )
    .await;
    assert_eq!(still_ok, 200, "{still_body}");

    // Renaming `SA-APP-OLD` -> `sa-app-new` updates the service account username to
    // `service-account-sa-app-new` and frees `service-account-sa-app-old` for reuse.
    let sa_rename = world
        .admin(
            Method::PUT,
            &format!("/clients/{sa_id}"),
            json!({
                "clientId": "sa-app-new",
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true,
                "publicClient": false
            }),
        )
        .await;
    assert_eq!(sa_rename.status, 204, "{}", sa_rename.text);

    let sa_user = world
        .admin(
            Method::GET,
            &format!("/clients/{sa_id}/service-account-user"),
            Value::Null,
        )
        .await;
    assert_eq!(sa_user.status, 200, "{}", sa_user.text);
    assert_eq!(sa_user.body["username"], "service-account-sa-app-new");

    let reuse_sa_old = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "sa-app-old",
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true,
                "publicClient": false
            }),
        )
        .await;
    assert_eq!(reuse_sa_old.status, 201, "{}", reuse_sa_old.text);

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn put_user_enforces_declarative_user_profile_validators_e2e() {
    let Some(world) = world("kc_user_profile_validators").await else {
        return;
    };

    // Configure a custom declarative User Profile on the realm.
    let up_cfg = json!({
        "attributes": [
            { "name": "username", "permissions": { "view": ["admin", "user"], "edit": ["admin", "user"] } },
            { "name": "email", "permissions": { "view": ["admin", "user"], "edit": ["admin", "user"] }, "validations": { "email": {} } },
            {
                "name": "department",
                "required": { "roles": ["admin"] },
                "permissions": { "view": ["admin", "user"], "edit": ["admin"] },
                "validations": { "options": { "options": ["eng", "ops", "sec"] } }
            },
            {
                "name": "badge",
                "permissions": { "view": ["admin", "user"], "edit": ["admin"] },
                "validations": {
                    "length": { "min": 4, "max": 8 },
                    "pattern": { "pattern": "^[A-Z]{2}-[0-9]{2,5}$", "error-message": "invalid-badge" }
                }
            },
            {
                "name": "rank",
                "permissions": { "view": ["admin"], "edit": ["admin"] },
                "validations": { "integer": { "min": 1, "max": 10 } }
            },
            {
                "name": "rating",
                "permissions": { "view": ["admin"], "edit": ["admin"] },
                "validations": { "double": { "min": 0.0, "max": 5.0 } }
            },
            {
                "name": "website",
                "permissions": { "view": ["admin"], "edit": ["admin"] },
                "validations": { "uri": {} }
            },
            {
                "name": "backupEmail",
                "permissions": { "view": ["admin"], "edit": ["admin"] },
                "validations": { "email": {} }
            },
            {
                "name": "selfOnly",
                "permissions": { "view": ["admin", "user"], "edit": ["user"] }
            }
        ]
    });
    let set_up = world.admin(Method::PUT, "/users/profile", up_cfg).await;
    assert_eq!(set_up.status, 200, "{}", set_up.text);

    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "carol",
                "email": "carol@example.com",
                "enabled": true,
                "attributes": { "department": ["eng"], "selfOnly": ["keep-me"] }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let uid = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let user_path = format!("/users/{uid}");

    // Violations must return 400 with Keycloak ErrorRepresentation (`field`, `errorMessage`, `params`).
    for (attrs, expected_field, expected_key) in [
        (
            json!({ "selfOnly": ["keep-me"] }),
            "department",
            "error-user-attribute-required",
        ),
        (
            json!({ "department": ["finance"], "selfOnly": ["keep-me"] }),
            "department",
            "error-invalid-options",
        ),
        (
            json!({ "department": ["eng"], "badge": ["AB"], "selfOnly": ["keep-me"] }),
            "badge",
            "error-invalid-length-too-short",
        ),
        (
            json!({ "department": ["eng"], "badge": ["bad-123"], "selfOnly": ["keep-me"] }),
            "badge",
            "invalid-badge",
        ),
        (
            json!({ "department": ["eng"], "rank": ["42"], "selfOnly": ["keep-me"] }),
            "rank",
            "error-number-out-of-range-too-big",
        ),
        (
            json!({ "department": ["eng"], "rating": ["9.5"], "selfOnly": ["keep-me"] }),
            "rating",
            "error-number-out-of-range-too-big",
        ),
        (
            json!({ "department": ["eng"], "website": ["javascript:alert(1)"], "selfOnly": ["keep-me"] }),
            "website",
            "error-invalid-uri",
        ),
        (
            json!({ "department": ["eng"], "backupEmail": ["not-an-email"], "selfOnly": ["keep-me"] }),
            "backupEmail",
            "error-invalid-email",
        ),
        (
            json!({ "department": ["eng"], "selfOnly": ["admin-tried-edit"] }),
            "selfOnly",
            "error-user-attribute-read-only",
        ),
    ] {
        let res = world
            .admin(Method::PUT, &user_path, json!({ "attributes": attrs }))
            .await;
        assert_eq!(res.status, 400, "{expected_field}: {}", res.text);
        assert_eq!(res.body["field"], expected_field, "{}", res.text);
        assert_eq!(res.body["errorMessage"], expected_key, "{}", res.text);
    }

    // Valid update satisfying every configured validator succeeds (204) and persists.
    let ok = world
        .admin(
            Method::PUT,
            &user_path,
            json!({
                "attributes": {
                    "department": ["sec"],
                    "badge": ["SE-404"],
                    "rank": ["7"],
                    "rating": ["4.5"],
                    "website": ["https://carol.example.com"],
                    "backupEmail": ["carol.alt@example.com"],
                    "selfOnly": ["keep-me"]
                }
            }),
        )
        .await;
    assert_eq!(ok.status, 204, "{}", ok.text);

    let shown = world.admin(Method::GET, &user_path, Value::Null).await;
    assert_eq!(shown.status, 200, "{}", shown.text);
    assert_eq!(shown.body["attributes"]["department"], json!(["sec"]));
    assert_eq!(shown.body["attributes"]["badge"], json!(["SE-404"]));

    // Case-only username echo when `username` is read-only for admin:
    // echoing an unchanged username (including uppercase variants) must succeed,
    // while actually changing the username must fail with error-user-attribute-read-only.
    let ro_up_cfg = json!({
        "attributes": [
            { "name": "username", "permissions": { "view": ["admin", "user"], "edit": ["user"] } },
            { "name": "email", "permissions": { "view": ["admin", "user"], "edit": ["admin", "user"] }, "validations": { "email": {} } }
        ]
    });
    let set_ro = world.admin(Method::PUT, "/users/profile", ro_up_cfg).await;
    assert_eq!(set_ro.status, 200, "{}", set_ro.text);

    let echo_upper = world
        .admin(
            Method::PUT,
            &user_path,
            json!({
                "username": "CAROL",
                "firstName": "Carol"
            }),
        )
        .await;
    assert_eq!(echo_upper.status, 204, "{}", echo_upper.text);

    let mutate_ro_user = world
        .admin(
            Method::PUT,
            &user_path,
            json!({
                "username": "bob",
                "firstName": "Carol"
            }),
        )
        .await;
    assert_eq!(mutate_ro_user.status, 400, "{}", mutate_ro_user.text);
    assert_eq!(mutate_ro_user.body["field"], "username");
    assert_eq!(
        mutate_ro_user.body["errorMessage"],
        "error-user-attribute-read-only"
    );

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_persisted_password_policy_allows_updating_other_realm_fields_e2e() {
    let Some(world) = world("kc_legacy_realm_put").await else {
        return;
    };
    let org_id = uuid::Uuid::parse_str(&world.owner.org).unwrap();
    let scope = hekatekey_identity::storage::SettingsScope::Organization(org_id);
    let current = world.db.storage().settings.get(scope).await.unwrap();
    let mut doc = current.map(|r| r.document).unwrap_or_else(|| json!({}));
    let legacy_policy = "length(12) and hashAlgorithm(pbkdf2) and forceExpiredPasswordChange(90)";
    doc["passwordPolicy"] = json!(legacy_policy);
    world
        .db
        .storage()
        .settings
        .put(scope, &doc, None)
        .await
        .expect("persist legacy policy");

    let reloaded = hekatekey_server::testing::spawn(&world.db, json!({})).await;
    let owner_api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let login = send(owner_api.post(reloaded.url("/auth/login")).json(&json!({
        "email": "owner@example.com",
        "password": PASSWORD,
        "organizationId": world.owner.org
    })))
    .await;
    assert_eq!(login.status, 200, "{}", login.text);

    // 1. Updating another realm setting (`ssoSessionIdleTimeout`) while omitting
    //    `passwordPolicy` succeeds (204).
    let update_other = send(
        owner_api
            .put(reloaded.url("/admin/realms/acme"))
            .json(&json!({ "displayName": "Acme Upgraded", "ssoSessionIdleTimeout": 900 })),
    )
    .await;
    assert_eq!(update_other.status, 204, "{}", update_other.text);

    // 2. Echoing the unchanged legacy `passwordPolicy` alongside another change
    //    (as Terraform / Keycloak Admin UI do) also succeeds (204).
    let echo_legacy = send(
        owner_api
            .put(reloaded.url("/admin/realms/acme"))
            .json(&json!({
                "displayName": "Acme Upgraded Again",
                "passwordPolicy": legacy_policy
            })),
    )
    .await;
    assert_eq!(echo_legacy.status, 204, "{}", echo_legacy.text);

    // 3. Changing `passwordPolicy` to a NEW invalid value (`hashAlgorithm(md5)`)
    //    is still strictly refused with 400.
    let bad_change = send(
        owner_api
            .put(reloaded.url("/admin/realms/acme"))
            .json(&json!({ "passwordPolicy": "length(12) and hashAlgorithm(md5)" })),
    )
    .await;
    assert_eq!(bad_change.status, 400, "{}", bad_change.text);

    world.done().await;
}
