//! A client may name `fragment` and `fragment.jwt` in `response_modes`.
//! The authorization endpoint already serves both
//! (`OIDCResponseMode.java`). Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oidc::*;
use testing::{database, spawn};

const REDIRECT: &str = "https://app.example.test/callback";

// req: keycloak-response-mode-fragment
#[tokio::test(flavor = "multi_thread")]
async fn a_client_may_name_fragment_in_response_modes() {
    let Some(db) = database("kc_rm_fragment").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let mut metadata = web_client(REDIRECT);
    metadata["response_modes"] = json!(["fragment", "fragment.jwt"]);
    let response = user
        .api
        .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
        .json(&metadata)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    assert_eq!(status, 201);
    let created: Value = response.json().await.unwrap();
    let modes = created["metadata"]["response_modes"]
        .as_array()
        .expect("response_modes");
    assert!(
        modes.iter().any(|mode| mode == "fragment"),
        "fragment was not stored"
    );
    assert!(
        modes.iter().any(|mode| mode == "fragment.jwt"),
        "fragment.jwt was not stored"
    );

    let client_id = created["clientId"].as_str().expect("clientId");
    let browser = Browser::new(&app);
    let request = Authorize::new(client_id, REDIRECT).set("response_mode", "fragment");
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    match &landing {
        Landing::Client { url, .. } => {
            let fragment = url.split_once('#').map(|(_, rest)| rest).unwrap_or("");
            let names: Vec<String> = form_urlencoded::parse(fragment.as_bytes())
                .map(|(name, _)| name.into_owned())
                .collect();
            assert!(
                names.iter().any(|name| name == "code"),
                "fragment parameters: {names:?}"
            );
        }
        Landing::Page(_) => panic!("the fragment response did not reach the client"),
    }
    db.cleanup().await;
}
