//! The Keycloak Admin REST API beyond users, groups, roles and clients:
//! the realm representation round trip, client scopes, realm sessions,
//! attack detection, keys, events, credentials and the user profile.
//! Each assertion is Keycloak's behavior (the file and line of
//! `services/.../resources/admin` it follows are cited).
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hekatekey_server::testing::scim::{browser, send, signup, Resp, PASSWORD};
use hekatekey_server::testing::{isolated_pool, spawn, App, TestDb};
use serde_json::{json, Value};

const TOKEN: &str = "/realms/master/protocol/openid-connect/token";

macro_rules! setup {
    ($label:expr) => {
        match isolated_pool($label).await {
            Some((pool, db)) => (
                spawn(
                    &pool,
                    json!({ "keycloakAdmin": { "passwordGrant": true } }),
                )
                .await,
                db,
            ),
            None => {
                eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn bearer(token: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

/// A platform operator signed in as admin-cli.
async fn operator(app: &App) -> reqwest::Client {
    let (_, me) = signup(app, "ops@example.com", "Platform").await;
    app.state
        .storage()
        .admin
        .grant_platform_admin(me["user"]["userId"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    let token = send(reqwest::Client::new().post(app.url(TOKEN)).form(&[
        ("grant_type", "password"),
        ("client_id", "admin-cli"),
        ("username", "ops@example.com"),
        ("password", PASSWORD),
    ]))
    .await;
    assert_eq!(token.status, 200, "{}", token.text);
    bearer(token.body["access_token"].as_str().unwrap())
}

async fn get(app: &App, api: &reqwest::Client, path: &str) -> Resp {
    send(api.get(app.url(path))).await
}

async fn post(app: &App, api: &reqwest::Client, path: &str, body: Value) -> Resp {
    send(api.post(app.url(path)).json(&body)).await
}

async fn put(app: &App, api: &reqwest::Client, path: &str, body: Value) -> Resp {
    send(api.put(app.url(path)).json(&body)).await
}

async fn put_empty(app: &App, api: &reqwest::Client, path: &str) -> Resp {
    send(api.put(app.url(path))).await
}

async fn delete(app: &App, api: &reqwest::Client, path: &str) -> Resp {
    send(api.delete(app.url(path))).await
}

fn id_from_location(resp: &Resp) -> String {
    let location = resp.header("location").expect("a Location header");
    location.rsplit('/').next().unwrap().to_string()
}

fn names(list: &Value) -> Vec<String> {
    let mut names: Vec<String> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

/// The realm name of the organization called `display`.
async fn realm_of(app: &App, api: &reqwest::Client, display: &str) -> String {
    let realms = get(app, api, "/admin/realms").await;
    realms
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["displayName"] == display)
        .unwrap()["realm"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn login(app: &App, email: &str, password: &str) -> Resp {
    send(
        browser()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": email, "password": password })),
    )
    .await
}

async fn finish(db: TestDb) {
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_representation_round_trips() {
    let (app, db) = setup!("kc4_realm_doc");
    let api = operator(&app).await;
    let created = post(
        &app,
        &api,
        "/admin/realms",
        json!({
            "realm": "acme",
            "displayName": "Acme",
            "registrationAllowed": true,
            "loginTheme": "acme",
            "smtpServer": { "host": "smtp.acme.test", "from": "no-reply@acme.test" },
            "attributes": { "frontendUrl": "https://login.acme.test" },
            "accessTokenLifespan": 120,
            "ssoSessionMaxLifespan": 7200,
            // Collections go through their own endpoints and are not kept
            // (`RealmAdminResource.updateRealm`).
            "users": [{ "username": "ignored" }],
        }),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let realm = get(&app, &api, "/admin/realms/acme").await;
    assert_eq!(realm.status, 200, "{}", realm.text);
    assert_eq!(realm.body["registrationAllowed"], true);
    assert_eq!(realm.body["loginTheme"], "acme");
    assert_eq!(realm.body["smtpServer"]["host"], "smtp.acme.test");
    assert_eq!(
        realm.body["attributes"]["frontendUrl"],
        "https://login.acme.test"
    );
    assert_eq!(realm.body["accessTokenLifespan"], 120);
    assert_eq!(realm.body["ssoSessionMaxLifespan"], 7200);
    assert!(realm.body.get("users").is_none());

    // A partial update leaves the other fields as they were.
    let updated = put(
        &app,
        &api,
        "/admin/realms/acme",
        json!({ "emailTheme": "acme-mail", "registrationAllowed": false }),
    )
    .await;
    assert_eq!(updated.status, 204, "{}", updated.text);
    let realm = get(&app, &api, "/admin/realms/acme").await;
    assert_eq!(realm.body["emailTheme"], "acme-mail");
    assert_eq!(realm.body["registrationAllowed"], false);
    assert_eq!(realm.body["loginTheme"], "acme");

    // Sending the whole representation back (Terraform's update) is a
    // no-op.
    let mut same = realm.body.clone();
    same["displayName"] = json!("Acme Inc");
    assert_eq!(
        put(&app, &api, "/admin/realms/acme", same).await.status,
        204
    );
    let realm = get(&app, &api, "/admin/realms/acme").await;
    assert_eq!(realm.body["displayName"], "Acme Inc");

    // A lifetime out of range is refused.
    let idle = put(
        &app,
        &api,
        "/admin/realms/acme",
        json!({ "ssoSessionIdleTimeout": 1_000_000_000 }),
    )
    .await;
    assert_eq!(idle.status, 400, "{}", idle.text);
    let short = put(
        &app,
        &api,
        "/admin/realms/acme",
        json!({ "accessTokenLifespan": 30 }),
    )
    .await;
    assert_eq!(short.status, 400, "{}", short.text);

    // Events config (`RealmAdminResource.java:836-880`).
    let config = get(&app, &api, "/admin/realms/acme/events/config").await;
    assert_eq!(config.status, 200, "{}", config.text);
    assert_eq!(config.body["eventsEnabled"], false);
    assert_eq!(config.body["eventsListeners"], json!(["jboss-logging"]));
    let written = put(
        &app,
        &api,
        "/admin/realms/acme/events/config",
        json!({
            "eventsEnabled": true,
            "eventsExpiration": 3600,
            "enabledEventTypes": ["LOGIN", "LOGIN_ERROR"],
            "adminEventsEnabled": true,
            "adminEventsDetailsEnabled": true
        }),
    )
    .await;
    assert_eq!(written.status, 204, "{}", written.text);
    let config = get(&app, &api, "/admin/realms/acme/events/config").await;
    assert_eq!(config.body["eventsEnabled"], true);
    assert_eq!(config.body["eventsExpiration"], 3600);
    assert_eq!(
        config.body["enabledEventTypes"],
        json!(["LOGIN", "LOGIN_ERROR"])
    );
    let realm = get(&app, &api, "/admin/realms/acme").await;
    assert_eq!(realm.body["eventsEnabled"], true);
    assert_eq!(realm.body["adminEventsEnabled"], true);
    finish(db).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_scopes_and_their_defaults() {
    let (app, db) = setup!("kc4_scopes");
    let api = operator(&app).await;
    assert_eq!(
        post(&app, &api, "/admin/realms", json!({ "realm": "acme" }))
            .await
            .status,
        201
    );
    let base = "/admin/realms/acme";

    // A new realm's built-in scopes and defaults
    // (`OIDCLoginProtocolFactory.createDefaultClientScopesImpl`).
    let scopes = get(&app, &api, &format!("{base}/client-scopes")).await;
    assert_eq!(scopes.status, 200, "{}", scopes.text);
    let all = names(&scopes.body);
    for name in [
        "profile",
        "email",
        "address",
        "phone",
        "offline_access",
        "roles",
        "web-origins",
        "acr",
        "basic",
    ] {
        assert!(all.contains(&name.to_string()), "{name} in {all:?}");
    }
    let profile = scopes
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "profile")
        .unwrap()
        .clone();
    assert_eq!(profile["protocol"], "openid-connect");
    assert_eq!(profile["attributes"]["include.in.token.scope"], "true");
    assert_eq!(
        profile["attributes"]["consent.screen.text"],
        "${profileScopeConsentText}"
    );
    let defaults = get(&app, &api, &format!("{base}/default-default-client-scopes")).await;
    assert_eq!(
        names(&defaults.body),
        ["acr", "basic", "email", "profile", "roles", "web-origins"]
    );
    let optionals = get(
        &app,
        &api,
        &format!("{base}/default-optional-client-scopes"),
    )
    .await;
    assert_eq!(
        names(&optionals.body),
        [
            "address",
            "microprofile-jwt",
            "offline_access",
            "organization",
            "phone"
        ]
    );

    // CRUD (`ClientScopesResource.java:130-161`).
    let created = post(
        &app,
        &api,
        &format!("{base}/client-scopes"),
        json!({
            "name": "reports",
            "description": "Reports",
            "protocol": "openid-connect",
            "attributes": { "include.in.token.scope": "true", "display.on.consent.screen": "false" }
        }),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let reports = id_from_location(&created);
    let duplicate = post(
        &app,
        &api,
        &format!("{base}/client-scopes"),
        json!({ "name": "reports", "protocol": "openid-connect" }),
    )
    .await;
    assert_eq!(duplicate.status, 409);
    assert_eq!(
        duplicate.body["errorMessage"],
        "Client Scope reports already exists"
    );
    let bad = post(
        &app,
        &api,
        &format!("{base}/client-scopes"),
        json!({ "name": "two words" }),
    )
    .await;
    assert_eq!(bad.status, 400);
    assert_eq!(
        bad.body["errorMessage"],
        "Unexpected name \"two words\" for ClientScope"
    );
    let read = get(&app, &api, &format!("{base}/client-scopes/{reports}")).await;
    assert_eq!(read.body["name"], "reports");
    assert_eq!(read.body["description"], "Reports");
    assert_eq!(
        read.body["attributes"]["display.on.consent.screen"],
        "false"
    );
    let renamed = put(
        &app,
        &api,
        &format!("{base}/client-scopes/{reports}"),
        json!({ "name": "reports", "description": "All reports", "protocol": "openid-connect" }),
    )
    .await;
    assert_eq!(renamed.status, 204, "{}", renamed.text);
    assert_eq!(
        get(&app, &api, &format!("{base}/client-scopes/{reports}"))
            .await
            .body["description"],
        "All reports"
    );

    // A client gets the realm's defaults as they were when it was made.
    let client = post(
        &app,
        &api,
        &format!("{base}/clients"),
        json!({ "clientId": "web", "publicClient": true, "redirectUris": ["https://app.acme.test/cb"] }),
    )
    .await;
    assert_eq!(client.status, 201, "{}", client.text);
    let client = id_from_location(&client);
    assert_eq!(
        put_empty(
            &app,
            &api,
            &format!("{base}/default-optional-client-scopes/{reports}")
        )
        .await
        .status,
        204
    );
    assert!(names(
        &get(
            &app,
            &api,
            &format!("{base}/default-optional-client-scopes")
        )
        .await
        .body
    )
    .contains(&"reports".to_string()));
    let client_defaults = get(
        &app,
        &api,
        &format!("{base}/clients/{client}/default-client-scopes"),
    )
    .await;
    assert_eq!(client_defaults.status, 200, "{}", client_defaults.text);
    assert_eq!(
        names(&client_defaults.body),
        ["acr", "basic", "email", "profile", "roles", "web-origins"]
    );
    let client_optionals = get(
        &app,
        &api,
        &format!("{base}/clients/{client}/optional-client-scopes"),
    )
    .await;
    assert!(!names(&client_optionals.body).contains(&"reports".to_string()));

    // The client's own scopes (`ClientResource.java:440-530`).
    assert_eq!(
        put_empty(
            &app,
            &api,
            &format!("{base}/clients/{client}/optional-client-scopes/{reports}")
        )
        .await
        .status,
        204
    );
    let client_optionals = get(
        &app,
        &api,
        &format!("{base}/clients/{client}/optional-client-scopes"),
    )
    .await;
    let entry = client_optionals
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "reports")
        .unwrap()
        .clone();
    assert_eq!(entry["description"], "All reports");
    assert_eq!(entry["attributes"]["is.parameterized.scope"], "false");
    assert_eq!(
        put_empty(
            &app,
            &api,
            &format!(
                "{base}/clients/{client}/default-client-scopes/{}",
                uuid::Uuid::nil()
            )
        )
        .await
        .status,
        404
    );

    // A scope a client has cannot be deleted.
    let in_use = delete(&app, &api, &format!("{base}/client-scopes/{reports}")).await;
    assert_eq!(in_use.status, 400, "{}", in_use.text);
    assert_eq!(
        delete(
            &app,
            &api,
            &format!("{base}/clients/{client}/optional-client-scopes/{reports}")
        )
        .await
        .status,
        204
    );
    assert_eq!(
        delete(&app, &api, &format!("{base}/client-scopes/{reports}"))
            .await
            .status,
        204
    );
    assert!(!names(
        &get(
            &app,
            &api,
            &format!("{base}/default-optional-client-scopes")
        )
        .await
        .body
    )
    .contains(&"reports".to_string()));
    assert_eq!(
        get(&app, &api, &format!("{base}/client-scopes/{reports}"))
            .await
            .status,
        404
    );
    finish(db).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn realm_sessions_and_brute_force_detection() {
    let (app, db) = setup!("kc4_sessions");
    let api = operator(&app).await;
    let (_, owner) = signup(&app, "owner@example.com", "Acme").await;
    let owner_id = owner["user"]["userId"].as_str().unwrap().to_string();
    let realm = realm_of(&app, &api, "Acme").await;
    let base = format!("/admin/realms/{realm}");

    // Brute force (`AttackDetectionResource.java:83-126`).
    let fresh = get(
        &app,
        &api,
        &format!("{base}/attack-detection/brute-force/users/{owner_id}"),
    )
    .await;
    assert_eq!(fresh.status, 200, "{}", fresh.text);
    assert_eq!(
        fresh.body,
        json!({
            "disabled": false,
            "numFailures": 0,
            "numSecondaryAuthFailures": 0,
            "numTemporaryLockouts": 0,
            "lastFailure": 0,
            "lastIPFailure": "n/a",
            "failedLoginNotBefore": 0
        })
    );
    for _ in 0..2 {
        assert_eq!(
            login(&app, "owner@example.com", "wrong password here")
                .await
                .status,
            401
        );
    }
    let failed = get(
        &app,
        &api,
        &format!("{base}/attack-detection/brute-force/users/{owner_id}"),
    )
    .await;
    assert_eq!(failed.body["numFailures"], 2, "{}", failed.text);
    assert_eq!(failed.body["disabled"], false);
    assert!(failed.body["lastFailure"].as_i64().unwrap() > 0);
    assert_ne!(failed.body["lastIPFailure"], "n/a");
    assert_eq!(
        delete(
            &app,
            &api,
            &format!("{base}/attack-detection/brute-force/users/{owner_id}")
        )
        .await
        .status,
        204
    );
    assert_eq!(
        get(
            &app,
            &api,
            &format!("{base}/attack-detection/brute-force/users/{owner_id}")
        )
        .await
        .body["numFailures"],
        0
    );
    assert_eq!(
        delete(
            &app,
            &api,
            &format!("{base}/attack-detection/brute-force/users")
        )
        .await
        .status,
        204
    );

    // One session ended (`RealmAdminResource.java:745-767`).
    assert_eq!(login(&app, "owner@example.com", PASSWORD).await.status, 200);
    let sessions = get(&app, &api, &format!("{base}/users/{owner_id}/sessions")).await;
    let listed = sessions.body.as_array().unwrap();
    assert!(!listed.is_empty(), "{}", sessions.text);
    let session = listed[0]["id"].as_str().unwrap().to_string();
    assert_eq!(
        delete(&app, &api, &format!("{base}/sessions/{session}"))
            .await
            .status,
        204
    );
    let missing = delete(&app, &api, &format!("{base}/sessions/{session}")).await;
    assert_eq!(missing.status, 404);
    assert_eq!(missing.body["errorMessage"], "Sesssion not found");

    // Every session ended (`RealmAdminResource.java:721-737`).
    assert_eq!(login(&app, "owner@example.com", PASSWORD).await.status, 200);
    assert_eq!(login(&app, "owner@example.com", PASSWORD).await.status, 200);
    let all = post(&app, &api, &format!("{base}/logout-all"), json!({})).await;
    assert_eq!(all.status, 200, "{}", all.text);
    assert_eq!(
        all.body,
        json!({ "successRequests": [], "failedRequests": [] })
    );
    assert_eq!(
        get(&app, &api, &format!("{base}/users/{owner_id}/sessions"))
            .await
            .body,
        json!([])
    );
    assert!(
        get(&app, &api, &base).await.body["notBefore"]
            .as_i64()
            .unwrap()
            > 0
    );
    let pushed = post(&app, &api, &format!("{base}/push-revocation"), json!({})).await;
    assert_eq!(pushed.status, 200, "{}", pushed.text);
    finish(db).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_events_credentials_and_the_user_profile() {
    let (app, db) = setup!("kc4_keys_events");
    let api = operator(&app).await;
    signup(&app, "owner@example.com", "Acme").await;
    let realm = realm_of(&app, &api, "Acme").await;
    let base = format!("/admin/realms/{realm}");

    // Keys (`KeysMetadataRepresentation`).
    let keys = get(&app, &api, &format!("{base}/keys")).await;
    assert_eq!(keys.status, 200, "{}", keys.text);
    let active = keys.body["active"].as_object().unwrap();
    assert!(!active.is_empty(), "{}", keys.text);
    let listed = keys.body["keys"].as_array().unwrap();
    for (alg, kid) in active {
        let key = listed.iter().find(|k| &k["kid"] == kid).unwrap();
        assert_eq!(&key["algorithm"], alg);
        assert_eq!(key["status"], "ACTIVE");
        assert_eq!(key["use"], "SIG");
        let public_key = STANDARD.decode(key["publicKey"].as_str().unwrap());
        assert_eq!(public_key.unwrap()[0], 0x30, "a DER sequence");
    }

    // Events from the audit log.
    assert_eq!(
        login(&app, "owner@example.com", "wrong password here")
            .await
            .status,
        401
    );
    assert_eq!(login(&app, "owner@example.com", PASSWORD).await.status, 200);
    let events = get(&app, &api, &format!("{base}/events")).await;
    assert_eq!(events.status, 200, "{}", events.text);
    let types: Vec<&str> = events
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"LOGIN"), "{types:?}");
    let only_login = get(&app, &api, &format!("{base}/events?type=LOGIN&max=1")).await;
    let only_login = only_login.body.as_array().unwrap();
    assert_eq!(only_login.len(), 1);
    assert_eq!(only_login[0]["type"], "LOGIN");
    assert_eq!(
        only_login[0]["realmId"],
        json!(realm_id(&app, &api, &base).await)
    );
    assert!(only_login[0]["time"].as_i64().unwrap() > 0);
    let future = get(&app, &api, &format!("{base}/events?dateFrom=2999-01-01")).await;
    assert_eq!(future.body, json!([]));
    let bad_date = get(&app, &api, &format!("{base}/events?dateFrom=yesterday")).await;
    assert_eq!(bad_date.status, 400);
    let clear = delete(&app, &api, &format!("{base}/events")).await;
    assert_eq!(clear.status, 501, "the audit log is append-only");

    // Admin events: a user created through this API.
    let bob = post(
        &app,
        &api,
        &format!("{base}/users"),
        json!({
            "username": "bob", "email": "bob@example.test", "enabled": true,
            "credentials": [{ "type": "password", "value": "bob horse battery staple", "temporary": false }]
        }),
    )
    .await;
    assert_eq!(bob.status, 201, "{}", bob.text);
    let bob = id_from_location(&bob);
    let admin_events = get(
        &app,
        &api,
        &format!("{base}/admin-events?operationTypes=CREATE&resourceTypes=USER"),
    )
    .await;
    assert_eq!(admin_events.status, 200, "{}", admin_events.text);
    let created = admin_events
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["resourcePath"] == format!("users/{bob}"))
        .unwrap_or_else(|| panic!("{}", admin_events.text))
        .clone();
    assert_eq!(created["operationType"], "CREATE");
    assert_eq!(created["resourceType"], "USER");
    assert!(created["authDetails"]["userId"].is_string());

    // Credentials (`UserResource.java:960-1040`): metadata, never secrets.
    let credentials = get(&app, &api, &format!("{base}/users/{bob}/credentials")).await;
    assert_eq!(credentials.status, 200, "{}", credentials.text);
    let listed = credentials.body.as_array().unwrap();
    assert_eq!(listed.len(), 1, "{}", credentials.text);
    assert_eq!(listed[0]["type"], "password");
    assert!(listed[0].get("secretData").is_none());
    let data: Value = serde_json::from_str(listed[0]["credentialData"].as_str().unwrap()).unwrap();
    assert_eq!(data["algorithm"], "argon2");
    let password = listed[0]["id"].as_str().unwrap().to_string();
    let missing = delete(
        &app,
        &api,
        &format!("{base}/users/{bob}/credentials/{}", uuid::Uuid::nil()),
    )
    .await;
    assert_eq!(missing.status, 404);
    assert_eq!(missing.body["errorMessage"], "Credential not found");
    assert_eq!(
        delete(
            &app,
            &api,
            &format!("{base}/users/{bob}/credentials/{password}")
        )
        .await
        .status,
        204
    );
    assert_eq!(
        get(&app, &api, &format!("{base}/users/{bob}/credentials"))
            .await
            .body,
        json!([])
    );

    // User profile (`UserProfileResource.java`).
    let profile = get(&app, &api, &format!("{base}/users/profile")).await;
    assert_eq!(profile.status, 200, "{}", profile.text);
    assert_eq!(
        names(&profile.body["attributes"]),
        ["email", "firstName", "lastName", "username"]
    );
    assert_eq!(profile.body["groups"][0]["name"], "user-metadata");
    let mut config = profile.body.clone();
    config["attributes"].as_array_mut().unwrap().push(json!({
        "name": "department",
        "displayName": "Department",
        "permissions": { "view": ["admin", "user"], "edit": ["admin"] },
        "required": { "roles": ["admin"] }
    }));
    let saved = put(&app, &api, &format!("{base}/users/profile"), config.clone()).await;
    assert_eq!(saved.status, 200, "{}", saved.text);
    assert_eq!(saved.body, config);
    assert_eq!(
        get(&app, &api, &format!("{base}/users/profile")).await.body,
        config
    );
    let metadata = get(&app, &api, &format!("{base}/users/profile/metadata")).await;
    let department = metadata.body["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "department")
        .unwrap()
        .clone();
    assert_eq!(department["required"], true);
    assert_eq!(department["readOnly"], false);
    let mut no_email = config.clone();
    no_email["attributes"]
        .as_array_mut()
        .unwrap()
        .retain(|a| a["name"] != "email");
    let refused = put(&app, &api, &format!("{base}/users/profile"), no_email).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    finish(db).await;
}

async fn realm_id(app: &App, api: &reqwest::Client, base: &str) -> Value {
    get(app, api, base).await.body["id"].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn brute_force_endpoints_isolate_shared_accounts_across_realms() {
    let (app, db) = setup!("kc4_attack_isolation");
    let ops = operator(&app).await;

    let (_, _alice_me) = signup(&app, "alice@example.com", "Acme").await;
    let (bob_browser, bob_me) = signup(&app, "bob@example.com", "Globex").await;
    let acme = realm_of(&app, &ops, "Acme").await;
    let globex = realm_of(&app, &ops, "Globex").await;
    let globex_org_id: uuid::Uuid = bob_me["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // Create a shared user in Acme and also make them a member of Globex,
    // plus a user exclusive to Globex.
    let shared_created = post(
        &app,
        &ops,
        &format!("/admin/realms/{acme}/users"),
        json!({
            "username": "shared@example.com",
            "email": "shared@example.com",
            "enabled": true,
            "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
        }),
    )
    .await;
    assert_eq!(shared_created.status, 201, "{}", shared_created.text);
    let shared_id = id_from_location(&shared_created);
    let shared_uuid: uuid::Uuid = shared_id.parse().unwrap();
    app.state
        .storage()
        .orgs
        .add_member(
            globex_org_id,
            shared_uuid,
            hekatekey_identity::role::Role::Member,
            hekatekey_identity::role::MemberStatus::Active,
        )
        .await
        .unwrap();

    let solo_created = post(
        &app,
        &ops,
        &format!("/admin/realms/{globex}/users"),
        json!({
            "username": "solo@example.com",
            "email": "solo@example.com",
            "enabled": true,
            "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
        }),
    )
    .await;
    assert_eq!(solo_created.status, 201, "{}", solo_created.text);
    let solo_id = id_from_location(&solo_created);

    for _ in 0..2 {
        assert_eq!(
            login(&app, "shared@example.com", "wrong password here")
                .await
                .status,
            401
        );
        assert_eq!(
            login(&app, "solo@example.com", "wrong password here")
                .await
                .status,
            401
        );
    }

    // Bob is the owner of Globex (realm admin, NOT a platform operator).
    let bob_token = send(bob_browser.post(app.url("/auth/token"))).await;
    assert_eq!(bob_token.status, 200, "{}", bob_token.text);
    let bob_api = bearer(bob_token.body["access_token"].as_str().unwrap());
    let base = format!("/admin/realms/{globex}/attack-detection/brute-force/users");

    // For a Globex-only user, Globex's admin sees failure count and IP.
    let solo_status = get(&app, &bob_api, &format!("{base}/{solo_id}")).await;
    assert_eq!(solo_status.status, 200, "{}", solo_status.text);
    assert_eq!(solo_status.body["numFailures"], 2);
    assert_ne!(solo_status.body["lastIPFailure"], "n/a");

    // Of a user shared with Acme, Globex's admin does not see the
    // deployment's count, and clears only Globex's own.
    let shared_status = get(&app, &bob_api, &format!("{base}/{shared_id}")).await;
    assert_eq!(shared_status.status, 200, "{}", shared_status.text);
    assert_eq!(shared_status.body["numFailures"], 0);
    assert_eq!(shared_status.body["lastIPFailure"], "n/a");

    let clear_shared = delete(&app, &bob_api, &format!("{base}/{shared_id}")).await;
    assert_eq!(clear_shared.status, 204, "{}", clear_shared.text);
    assert_eq!(
        get(&app, &ops, &format!("{base}/{shared_id}")).await.body["numFailures"],
        2
    );

    // Clearing all in Globex clears the Globex-only member while skipping
    // the shared account.
    assert_eq!(delete(&app, &bob_api, &base).await.status, 204);
    assert_eq!(
        get(&app, &bob_api, &format!("{base}/{solo_id}")).await.body["numFailures"],
        0
    );
    assert_eq!(
        get(&app, &ops, &format!("{base}/{shared_id}")).await.body["numFailures"],
        2
    );

    // A platform operator may clear the shared account's lockout.
    assert_eq!(
        delete(&app, &ops, &format!("{base}/{shared_id}"))
            .await
            .status,
        204
    );
    assert_eq!(
        get(&app, &ops, &format!("{base}/{shared_id}")).await.body["numFailures"],
        0
    );

    finish(db).await;
}
