//! The realm device verification ends on `GET /realms/{realm}/device/status`.
//! An approval has no error query. A denial is `error=access_denied`. A
//! denial of a code that is no longer pending is `error=expired_token`.
//! Any other error is the generic failure. `Accept-Language: pt-BR` uses
//! the Portuguese page when the realm offers that locale.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{Browser, Page, PASSWORD};
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::scim::send;
use serde_json::json;

// req: oidc-device-status
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_device_decision_ends_on_the_status_page() {
    let Some(world) = world("device_status").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let mut browser = Browser::new(&world.app);
    let fresh = browser.get("/auth/me").await;
    assert_eq!(
        fresh.status,
        401,
        "a new browser is signed out: {} {}",
        fresh.status,
        snippet(&fresh.body)
    );

    let success = browser.get("/realms/acme/device/status").await;
    assert_eq!(
        success.status,
        200,
        "device status: {} {}",
        success.status,
        snippet(&success.body)
    );
    let status_cookies = cookie_names(&success);
    assert!(
        status_cookies
            .iter()
            .all(|cookie| !cookie.starts_with("hekatekey_session=")),
        "the status page sets no session: {status_cookies:?}"
    );
    assert_eq!(success.attr("html", "lang").as_deref(), Some("en"));
    assert_eq!(
        success.text("#result").as_deref(),
        Some("Device Login Successful")
    );
    assert_eq!(
        success.attr("#result", "data-outcome").as_deref(),
        Some("approved")
    );
    assert!(success
        .body
        .contains("You may close this browser window and go back to your device."));
    assert!(success.body.contains("Device Login"));

    let denied = browser
        .get("/realms/acme/device/status?error=access_denied")
        .await;
    assert_eq!(denied.status, 200, "{}", snippet(&denied.body));
    assert_eq!(
        denied.text("#result").as_deref(),
        Some("Device Login Failed")
    );
    assert_eq!(
        denied.attr("#result", "data-outcome").as_deref(),
        Some("denied")
    );
    assert!(denied
        .body
        .contains("Consent denied for connecting the device."));

    let expired = browser
        .get("/realms/acme/device/status?error=expired_token")
        .await;
    assert_eq!(expired.status, 200, "{}", snippet(&expired.body));
    assert_eq!(
        expired.text("#result").as_deref(),
        Some("Device Login Failed")
    );
    assert_eq!(
        expired.attr("#result", "data-outcome").as_deref(),
        Some("expired")
    );
    assert!(expired
        .body
        .contains("The code has expired. Please go back to your device and try connecting again."));

    let failed = browser
        .get("/realms/acme/device/status?error=server_error")
        .await;
    assert_eq!(failed.status, 200, "{}", snippet(&failed.body));
    assert_eq!(
        failed.text("#result").as_deref(),
        Some("Device Login Failed")
    );
    assert_eq!(
        failed.attr("#result", "data-outcome").as_deref(),
        Some("failed")
    );
    assert!(failed.body.contains(
        "You may close this browser window and go back to your device and try connecting again."
    ));

    world
        .set(json!({
            "internationalizationEnabled": true,
            "supportedLocales": ["en", "pt-BR"]
        }))
        .await;
    browser.accept_language = Some("pt-BR".to_string());
    let portuguese = browser.get("/realms/acme/device/status").await;
    assert_eq!(portuguese.status, 200, "{}", snippet(&portuguese.body));
    assert_eq!(portuguese.attr("html", "lang").as_deref(), Some("pt-BR"));
    assert_eq!(
        portuguese.text("#result").as_deref(),
        Some("Login por dispositivo bem-sucedido")
    );
    assert!(portuguese
        .body
        .contains("Você pode fechar esta janela do navegador e voltar ao seu dispositivo."));
    let portuguese_denied = browser
        .get("/realms/acme/device/status?error=access_denied")
        .await;
    assert_eq!(
        portuguese_denied.text("#result").as_deref(),
        Some("Falha no login por dispositivo")
    );
    assert!(portuguese_denied
        .body
        .contains("Consentimento negado para conectar o dispositivo."));
    let portuguese_expired = browser
        .get("/realms/acme/device/status?error=expired_token")
        .await;
    assert!(portuguese_expired.body.contains(
        "O código expirou. Por favor, volte ao seu dispositivo e tente conectar novamente."
    ));
    let portuguese_failed = browser.get("/realms/acme/device/status?error=nope").await;
    assert_eq!(
        portuguese_failed.attr("#result", "data-outcome").as_deref(),
        Some("failed")
    );
    assert!(portuguese_failed.body.contains(
        "Você pode fechar esta janela do navegador, voltar ao seu dispositivo e tentar conectar novamente."
    ));

    browser.accept_language = None;
    let after_status = browser.get("/auth/me").await;
    assert_eq!(
        after_status.status, 401,
        "status pages leave the browser signed out: {}",
        after_status.status
    );
    let enabled = world
        .set_client(json!({
            "attributes": { "oauth2.device.authorization.grant.enabled": "true" }
        }))
        .await;
    assert_eq!(
        enabled.status, 204,
        "enable the device grant: {}",
        enabled.text
    );

    let approved = decide(&world, "approve").await;
    assert!(
        approved.url.contains("/realms/acme/device/status"),
        "approve lands on the status page: {}",
        approved.url
    );
    assert!(
        !approved.url.contains("error="),
        "an approval has no error: {}",
        approved.url
    );
    assert_eq!(
        approved.attr("#result", "data-outcome").as_deref(),
        Some("approved")
    );
    assert_eq!(
        approved.text("#result").as_deref(),
        Some("Device Login Successful")
    );

    let declined = decide(&world, "deny").await;
    assert!(
        declined.url.contains("/realms/acme/device/status"),
        "deny lands on the status page: {}",
        declined.url
    );
    assert!(
        declined.url.contains("error=access_denied"),
        "a denial names access_denied: {}",
        declined.url
    );
    assert_eq!(
        declined.attr("#result", "data-outcome").as_deref(),
        Some("denied")
    );
    assert!(declined
        .body
        .contains("Consent denied for connecting the device."));

    let gone = decide_after_removal(&world).await;
    assert!(
        gone.url.contains("error=expired_token"),
        "a code that is already gone is expired_token: {}",
        gone.url
    );
    assert_eq!(
        gone.attr("#result", "data-outcome").as_deref(),
        Some("expired")
    );
    assert!(gone
        .body
        .contains("The code has expired. Please go back to your device and try connecting again."));

    world.done().await;
}

async fn decide(world: &World, decision: &str) -> Page {
    let (browser, consent, _) = consent_and_code(world).await;
    let done = match decision {
        "approve" => browser.approve(&consent).await,
        "deny" => {
            browser
                .submit(&consent, &[], Some(("decision", "deny")))
                .await
        }
        _ => panic!("unknown decision {decision}"),
    };
    done.page()
}

/// The consent page of a fresh device code, after the code is no longer pending.
async fn decide_after_removal(world: &World) -> Page {
    let (browser, consent, user_code) = consent_and_code(world).await;
    let now = chrono::Utc::now();
    let pending = world
        .app
        .state
        .storage()
        .device
        .find_pending_by_user_code(&user_code.replace('-', ""), now)
        .await
        .unwrap()
        .expect("the pending code exists before denial");
    let removed = world
        .app
        .state
        .storage()
        .device
        .deny(&pending.device_code_hash, now)
        .await
        .unwrap();
    assert!(removed, "the pending code was removed before the denial");
    browser
        .submit(&consent, &[], Some(("decision", "deny")))
        .await
        .page()
}

/// A signed-out browser on the consent page of a new device code.
///
/// The browser that only read the status page is not reused: a person at the
/// device signs in on their own.
async fn consent_and_code(world: &World) -> (Browser, Page, String) {
    let started = send(
        reqwest::Client::new()
            .post(
                world
                    .app
                    .url("/realms/acme/protocol/openid-connect/auth/device"),
            )
            .basic_auth("web", Some("web-secret"))
            .form(&[("scope", "openid")]),
    )
    .await;
    assert_eq!(
        started.status, 200,
        "device authorization: {}",
        started.text
    );
    let user_code = started.body["user_code"].as_str().unwrap().to_string();
    let verification = started.body["verification_uri"].as_str().unwrap();
    let browser = Browser::new(&world.app);
    let signed_out = browser.get("/auth/me").await;
    assert_eq!(
        signed_out.status,
        401,
        "the person at the device is signed out: {}",
        snippet(&signed_out.body)
    );
    let page = browser.open(verification).await.page();
    assert!(
        page.has("input[name=user_code]"),
        "not the device page: {} {}",
        page.status,
        snippet(&page.body)
    );
    let login = browser
        .submit(&page, &[("user_code", &user_code)], None)
        .await
        .page();
    assert!(
        login.has("input[name=email]"),
        "not a login page: {} {}",
        login.url,
        snippet(&login.body)
    );
    let consent = browser
        .login(&login, "owner@example.com", PASSWORD)
        .await
        .page();
    assert!(
        consent.has("button#consent-approve"),
        "not a consent page: {} {}",
        consent.url,
        snippet(&consent.body)
    );
    (browser, consent, user_code)
}

fn snippet(body: &str) -> &str {
    &body[..body.len().min(400)]
}

fn cookie_names(page: &Page) -> Vec<String> {
    page.headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap_or(value).to_string())
        .collect()
}
