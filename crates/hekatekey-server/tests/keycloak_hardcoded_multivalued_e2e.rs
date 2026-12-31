//! Keycloak passes a hardcoded claim as one string. `mapClaim` stores that
//! string on the first write even when `multivalued` is the exact word
//! `true`. A later mapper on the same claim joins a set. Wrapping the first
//! write in a JSON array is the gap.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, REDIRECT};
use reqwest::Method;
use serde_json::json;

// req: oidc-hardcoded-multivalued
#[tokio::test(flavor = "multi_thread")]
async fn a_hardcoded_multivalued_claim_stays_a_string() {
    let Some(world) = world("kc_hc_mv").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    for (name, claim, value) in [
        ("desk", "desk", "yes"),
        ("shift-am", "shift", "am"),
        ("shift-pm", "shift", "pm"),
    ] {
        let created = world
            .admin(
                Method::POST,
                &format!("/clients/{}/protocol-mappers/models", world.client),
                json!({
                    "name": name,
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-hardcoded-claim-mapper",
                    "config": {
                        "claim.name": claim,
                        "claim.value": value,
                        "jsonType.label": "String",
                        "multivalued": "true",
                        "access.token.claim": "true"
                    }
                }),
            )
            .await;
        assert_eq!(created.status, 201, "creating {name}: {}", created.text);
    }

    let browser = Browser::new(&world.app);
    let request = Authorize::new("web", REDIRECT).set("scope", "openid");
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let landing = browser.open(&url).await;
    let landing = if let Landing::Page(page) = landing {
        assert!(page.has("input[name=password]"), "the sign-in page");
        browser.login(&page, "owner@example.com", PASSWORD).await
    } else {
        landing
    };
    let code = landing.param("code").unwrap_or_default();
    assert!(!code.is_empty(), "authorization returned a code");
    let verifier = request.verifier.unwrap_or_default();
    let tokens = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
        ])
        .await;
    assert_eq!(tokens.status, 200, "token status: {}", tokens.text);
    let access = tokens.body["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    assert_eq!(
        claims["desk"],
        json!("yes"),
        "the first write of a multivalued hardcoded claim is one string: {}",
        claims["desk"]
    );
    let mut shift: Vec<String> = claims["shift"]
        .as_array()
        .unwrap_or(&Vec::new())
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    shift.sort();
    assert_eq!(
        shift,
        vec!["am".to_string(), "pm".to_string()],
        "a later mapper joins the set: {}",
        claims["shift"]
    );

    world.done().await;
}
