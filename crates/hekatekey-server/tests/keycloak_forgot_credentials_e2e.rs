//! `GET/HEAD /realms/{realm}/protocol/openid-connect/forgot-credentials`
//! (`OIDCLoginProtocolService.java:168`). Reset off is 400 before the query
//! is read. Reset on redirects to the native password reset page. Any other
//! method is 405.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::Browser;
use hekatekey_server::testing::realm::world;
use serde_json::json;

const PATH: &str = "/realms/acme/protocol/openid-connect/forgot-credentials";
const RESET: &str = "/realms/acme/login/reset-password";
const REFUSED: &str = "A forgotten password cannot be reset here";

#[tokio::test(flavor = "multi_thread")]
async fn forgot_credentials_redirects_to_the_reset_page_when_reset_is_allowed() {
    let Some(world) = world("kc_forgot_cred").await else {
        return;
    };
    let browser = Browser::new(&world.app);

    let page = browser.get(PATH).await;
    assert_eq!(page.status, 302, "{}", page.body);
    let location = page.location().unwrap_or_default();
    assert!(location.ends_with(RESET), "{location}");

    let form = browser.open(&location).await.page();
    assert_eq!(form.status, 200, "{}", form.body);
    assert!(form.has("#reset-submit"), "{}", form.body);
    assert!(form.has("#name"), "{}", form.body);
    assert!(!form.has("#reset-not-allowed"), "{}", form.body);

    let posted = browser.post_form(PATH, &[]).await;
    assert_eq!(posted.status, 405, "{}", posted.body);

    world.set(json!({ "resetPasswordAllowed": false })).await;
    let blocked = browser.get(PATH).await;
    assert_eq!(blocked.status, 400, "{}", blocked.body);
    assert!(blocked.body.contains(REFUSED), "{}", blocked.body);
    assert!(!blocked.has("#reset-submit"), "{}", blocked.body);

    let still = browser.get(&format!("{PATH}?client_id=web")).await;
    assert_eq!(still.status, 400, "{}", still.body);
    assert!(still.body.contains(REFUSED), "{}", still.body);
    assert!(!still.has("#reset-submit"), "{}", still.body);

    world.done().await;
}
