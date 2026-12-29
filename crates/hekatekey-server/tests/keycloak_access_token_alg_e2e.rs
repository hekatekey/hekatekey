//! Admin signing algorithms of one client. `access.token.signed.response.alg`,
//! `id.token.signed.response.alg`, `user.info.response.signature.alg` and
//! `authorization.signed.response.alg` set to ML-DSA-65 or ML-DSA-87 are the
//! algorithms of that client's access token, ID token, signed UserInfo and
//! authorization response. A blank leaves the deployment's algorithm. RS256,
//! ES256, PS256, HS256 and `none` are refused. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::Method;
use serde_json::{json, Value};
use testing::oidc::{decode_jwt, Authorize, Browser, PASSWORD};
use testing::realm::{world, World, REDIRECT};

const PQC: &str = " ML-DSA-87 ";

// req: oidc-access-token-signed-response-alg
#[tokio::test(flavor = "multi_thread")]
async fn a_clients_access_token_uses_its_admin_signing_algorithm() {
    let Some(world) = world("kc_access_token_alg").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let set = world.set_client(signing(PQC)).await;
    assert_eq!(set.status, 204, "admin update");

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().expect("an access token");
    assert_eq!(header_alg(access), "ML-DSA-87", "access token alg");
    let id_token = tokens["id_token"].as_str().expect("an ID token");
    assert_eq!(header_alg(id_token), "ML-DSA-87", "ID token alg");
    assert_eq!(
        userinfo_alg(&world, access).await,
        "ML-DSA-87",
        "userinfo alg"
    );
    assert_eq!(header_alg(&jarm(&world).await), "ML-DSA-87", "JARM alg");
    assert_eq!(
        set.header("hekatekey-without-effect"),
        None,
        "the signing attributes take effect"
    );

    let got = world
        .admin(
            Method::GET,
            &format!("/clients/{}", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(got.status, 200, "client read");
    for name in [
        "access.token.signed.response.alg",
        "id.token.signed.response.alg",
        "user.info.response.signature.alg",
        "authorization.signed.response.alg",
    ] {
        assert_eq!(
            got.body["attributes"][name], "ML-DSA-87",
            "{name} reads back"
        );
    }

    let blank = world
        .set_client(json!({
            "attributes": {
                "access.token.signed.response.alg": "  ",
                "id.token.signed.response.alg": "ML-DSA-87",
                "user.info.response.signature.alg": "ML-DSA-87",
                "authorization.signed.response.alg": "ML-DSA-87",
            }
        }))
        .await;
    assert_eq!(blank.status, 204, "a blank algorithm is absent");
    assert_eq!(
        blank.header("hekatekey-without-effect"),
        None,
        "a blank algorithm is read"
    );
    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().expect("an access token");
    assert_eq!(
        header_alg(access),
        "ML-DSA-65",
        "a blank access-token algorithm leaves the deployment's"
    );
    assert_eq!(
        header_alg(tokens["id_token"].as_str().expect("an ID token")),
        "ML-DSA-87",
        "the ID token algorithm stays"
    );

    for alg in [" RS256 ", "ES256", "PS256", "none", "HS256"] {
        let refused = world
            .set_client(json!({
                "attributes": { "access.token.signed.response.alg": alg }
            }))
            .await;
        assert_eq!(refused.status, 400, "{alg} was accepted");
    }

    world.done().await;
}

fn signing(alg: &str) -> Value {
    json!({
        "attributes": {
            "access.token.signed.response.alg": alg,
            "id.token.signed.response.alg": alg,
            "user.info.response.signature.alg": alg,
            "authorization.signed.response.alg": alg,
        }
    })
}

fn header_alg(token: &str) -> String {
    assert!(
        token.split('.').count() == 3,
        "signed response is not a compact JWT"
    );
    decode_jwt(token).0["alg"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

async fn userinfo_alg(world: &World, access: &str) -> String {
    let response = reqwest::Client::new()
        .get(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/userinfo"),
        )
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200, "userinfo");
    let body = response.text().await.unwrap();
    header_alg(&body)
}

async fn jarm(world: &World) -> String {
    let browser = Browser::new(&world.app);
    let request = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .set("response_mode", "query.jwt");
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let next = browser.login(&login, "owner@example.com", PASSWORD).await;
    let landing = match next.param("response") {
        Some(_) => next,
        None => browser.approve(&next.page()).await,
    };
    landing.param("response").expect("a JARM response")
}
