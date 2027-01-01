//! Keycloak's claims in tokens of an imported realm, over real HTTP: an
//! application migrated from Keycloak keeps its `sub`, `preferred_username`,
//! `azp` and `aud`, and gets `allowed-origins` and its mapper's `groups` as
//! Keycloak 26 issues them (`TokenManager.initToken`,
//! `AllowedWebOriginsProtocolMapper`, `GroupMembershipMapper`,
//! `AudienceResolveProtocolMapper`). Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_identity::keycloak_import::{
    hekatekey_client_id, parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::oauth_client::RegistrationPolicy;
use hekatekey_postgres::keycloak_import::import;
use hekatekey_server::testing::oidc::{self, Authorize, Browser};
use hekatekey_server::testing::{isolated_pool, spawn};
use serde_json::{json, Value};

const REDIRECT: &str = "https://app.acme.example.test/callback";
const SPA: &str = "https://spa.acme.example.test";
const SECRET: &str = "acme-web-secret-0123456789abcdef01234567";
const KEYCLOAK_ID: &str = "6f1c3b0e-2d4a-4c8e-9b7f-1a2b3c4d5e6f";
const ROBOT_ID: &str = "0b7d5a52-6f0e-4a53-8d0a-3f0c2f6f7a11";
const EMAIL: &str = "ada@acme.example.test";

fn export() -> Value {
    json!({
        "realm": "acme",
        "enabled": true,
        "clients": [{
            "clientId": "acme-web",
            "enabled": true,
            "publicClient": false,
            "clientAuthenticatorType": "client-secret",
            "secret": SECRET,
            "redirectUris": [REDIRECT],
            "webOrigins": ["+", SPA],
            "standardFlowEnabled": true,
            "serviceAccountsEnabled": true,
            "protocolMappers": [{
                "name": "groups", "protocol": "openid-connect",
                "protocolMapper": "oidc-group-membership-mapper",
                "config": { "claim.name": "groups", "full.path": "true",
                            "access.token.claim": "true" }
            }]
        }],
        "roles": {
            "realm": [{ "name": "auditor" }],
            "client": { "acme-web": [{ "name": "run" }] }
        },
        "groups": [{ "name": "staff", "path": "/staff",
                     "subGroups": [{ "name": "editors", "path": "/staff/editors" }] }],
        "users": [{
            "id": KEYCLOAK_ID,
            "username": "ada.lovelace",
            "email": EMAIL,
            "emailVerified": true,
            "enabled": true,
            "firstName": "Ada",
            "lastName": "Lovelace",
            "groups": ["/staff/editors"],
            "clientRoles": { "realm-management": ["view-users"] }
        }, {
            "id": ROBOT_ID,
            "username": "service-account-acme-web",
            "enabled": true,
            "serviceAccountClientId": "acme-web",
            "attributes": { "team": ["ops"] },
            "realmRoles": ["auditor"],
            "clientRoles": { "acme-web": ["run"], "realm-management": ["view-users"] },
            "groups": ["/staff"]
        }]
    })
}

#[tokio::test]
async fn an_imported_realm_issues_keycloaks_claims() {
    let Some((pool, db)) = isolated_pool("kc_claims").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let parsed = parse_realm_export(export().to_string().as_bytes()).expect("the export parses");
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut || {
        "generated-secret".to_string()
    });
    assert!(!plan.is_blocked(), "{:?}", plan.findings);
    import(
        &pool,
        &plan,
        &RegistrationPolicy::default(),
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .expect("import");
    // A password for the test to sign in with (the export carries none).
    let hash = hekatekey_identity::credential::hash_password(oidc::PASSWORD).unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_credentials (user_id, password_hash) \
         SELECT user_id, $2 FROM hekatekey_users WHERE email = $1",
    )
    .bind(EMAIL)
    .bind(&hash)
    .execute(&pool)
    .await
    .unwrap();
    let app = spawn(&pool, json!({})).await;

    let base = app.url("/realms/acme");
    let token_url = format!("{base}/protocol/openid-connect/token");
    let browser = Browser::new(&app);
    let request = Authorize::new("acme-web", REDIRECT).set("scope", "openid profile email");
    let url = request
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let next = browser.login(&login, EMAIL, oidc::PASSWORD).await;
    let landing = match next.param("code") {
        Some(_) => next,
        None => browser.approve(&next.page()).await,
    };
    let code = landing.param("code").expect("a code");
    let response = reqwest::Client::new()
        .post(&token_url)
        .basic_auth("acme-web", Some(SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let tokens: Value = response.json().await.unwrap();
    let at = oidc::verify_with_jwks(&app, tokens["access_token"].as_str().unwrap()).await;

    assert_eq!(at["sub"], KEYCLOAK_ID, "the Keycloak user id stays the sub");
    assert_eq!(
        at["preferred_username"], "ada.lovelace",
        "the Keycloak username"
    );
    assert_eq!(at["azp"], "acme-web", "azp is the Keycloak clientId");
    let aud = match &at["aud"] {
        Value::String(one) => vec![one.as_str()],
        Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
        Value::Null => Vec::new(),
        other => panic!("aud: {other}"),
    };
    assert!(
        aud.contains(&"account") && aud.contains(&"realm-management"),
        "{aud:?}"
    );
    assert!(!aud.contains(&"acme-web"), "{aud:?}");
    assert!(!aud.iter().any(|name| name.contains("/realms/")), "{aud:?}");
    assert_eq!(
        at["allowed-origins"],
        json!(["https://app.acme.example.test", SPA]),
        "the redirect URIs' origins (`+`) and the webOrigins"
    );
    assert_eq!(at["groups"], json!(["/staff/editors"]));
    let id = oidc::verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(id["sub"], KEYCLOAK_ID);
    assert_eq!(id["preferred_username"], "ada.lovelace");

    // Her admin role is hers, not the application's: a token issued to a
    // client on her behalf does not administer.
    assert_eq!(
        at["resource_access"]["realm-management"]["roles"],
        json!(["query-groups", "query-users", "view-users"])
    );
    let users = app.url("/admin/realms/acme/users");
    let refused = reqwest::Client::new()
        .get(&users)
        .bearer_auth(tokens["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 401);
    // Nor one from Hekatekey's own endpoints, which the API does take.
    let client_id = hekatekey_client_id("acme", "acme-web");
    let request = Authorize::new(&client_id, REDIRECT).set("scope", "openid");
    let landing = browser.open(&request.url(&app.base)).await;
    let landing = match landing.param("code") {
        Some(_) => landing,
        None => browser.approve(&landing.page()).await,
    };
    let response = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .basic_auth(&client_id, Some(SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", landing.param("code").expect("a code").as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let own: Value = response.json().await.unwrap();
    let refused = reqwest::Client::new()
        .get(&users)
        .bearer_auth(own["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 403);

    // The client's own token.
    let response = reqwest::Client::new()
        .post(&token_url)
        .basic_auth("acme-web", Some(SECRET))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let tokens: Value = response.json().await.unwrap();
    let at = oidc::verify_with_jwks(&app, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(at["azp"], "acme-web");
    assert_eq!(at["preferred_username"], "service-account-acme-web");
    assert_eq!(at["sub"], ROBOT_ID, "the service account keeps its id too");
    let roles = at["realm_access"]["roles"].as_array().unwrap();
    assert!(roles.contains(&json!("auditor")), "{roles:?}");
    assert_eq!(
        at["resource_access"],
        json!({ "acme-web": { "roles": ["run"] },
                "realm-management": { "roles": ["query-groups", "query-users", "view-users"] } })
    );
    assert_eq!(at["groups"], json!(["/staff"]));
    let raw = tokens["access_token"].as_str().unwrap();
    let get = |path: String| async move {
        let answer = reqwest::Client::new()
            .get(path)
            .bearer_auth(raw)
            .send()
            .await
            .unwrap();
        (
            answer.status().as_u16(),
            answer.json::<Value>().await.unwrap(),
        )
    };
    let (status, listed) = get(users.clone()).await;
    assert_eq!(status, 200);
    let listed: Vec<&Value> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|u| &u["email"])
        .collect();
    assert_eq!(listed, [&json!(EMAIL)]);
    let (status, robot) = get(format!("{users}/{ROBOT_ID}")).await;
    assert_eq!(status, 200);
    assert_eq!(robot["username"], "service-account-acme-web");
    assert_eq!(robot["attributes"], json!({ "team": ["ops"] }));
    let (status, _) = get(app.url("/admin/realms/acme/clients")).await;
    assert_eq!(status, 403);
    db.cleanup().await;
}
