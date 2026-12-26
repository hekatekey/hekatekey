//! A sign-in that stopped at a page is finished only while what it proved
//! still holds. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use chrono::{Duration, Utc};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::password_reset::{
    generate_password_reset_token, hash_password_reset_token,
};
use hekatekey_server::testing;
use reqwest::Method;
use serde_json::{json, Value};
use testing::oidc::*;
use testing::realm::{world, World, REDIRECT};
use testing::scim::{send, Resp};

const NEW: &str = "copper lantern quiet harbor";
const EMAIL: &str = "ann@example.com";

/// A member of the realm, whose clients ask for consent.
struct Ann {
    world: World,
    api: reqwest::Client,
    id: String,
}

async fn ann(label: &str) -> Option<Ann> {
    let world = world(label).await?;
    let user = json!({
        "username": "ann", "email": EMAIL, "enabled": true,
        "credentials": [{ "type": "password", "value": PASSWORD }]
    });
    let created = world.admin(Method::POST, "/users", user).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let id = created.header("location").unwrap();
    let id = id.rsplit('/').next().unwrap().to_string();
    let api = signed_in(&world).await;
    let asks = world.set_client(json!({ "consentRequired": true })).await;
    assert_eq!(asks.status, 204, "{}", asks.text);
    Some(Ann { world, api, id })
}

/// The account's session in another browser.
async fn signed_in(world: &World) -> reqwest::Client {
    let http = reqwest::Client::builder().cookie_store(true);
    let http = http.build().unwrap();
    let login = json!({ "email": EMAIL, "password": PASSWORD });
    let login = http.post(world.app.url("/auth/login")).json(&login);
    assert_eq!(send(login).await.status, 200);
    http
}

impl Ann {
    async fn post(&self, path: &str, body: Value) -> Resp {
        send(self.api.post(self.world.app.url(path)).json(&body)).await
    }

    async fn admin(&self, method: Method, path: &str, body: Value) {
        let path = format!("/users/{}{path}", self.id);
        let done = self.world.admin(method, &path, body).await;
        assert!(done.status < 300, "{path}: {}", done.text);
    }

    /// Signed in with `password`, at the consent page.
    async fn at_consent(&self, password: &str) -> (Browser, Page) {
        let browser = Browser::new(&self.world.app);
        let (login, _) = self.world.authorize(&browser, "openid").await;
        let page = browser.login(&login.page(), EMAIL, password).await.page();
        assert!(page.has("button#consent-approve"), "{}", page.body);
        (browser, page)
    }

    /// The account got another password; back to the first one.
    async fn first_password_again(&self) {
        let user = self.id.parse().unwrap();
        let hash = hekatekey_identity::credential::hash_password(PASSWORD).unwrap();
        let credentials = &self.world.app.state.storage().credentials;
        credentials.set_password_hash(user, &hash, 0).await.unwrap();
    }

    /// A password reset link; its token.
    async fn link(&self) -> String {
        let token = generate_password_reset_token();
        let hash = hash_password_reset_token(&token);
        let resets = &self.world.app.state.storage().password_resets;
        let user = self.id.parse().unwrap();
        let made = resets.create_password_reset(user, EMAIL, &hash, Duration::hours(1));
        made.await.unwrap();
        token
    }

    async fn reset(&self, token: &str, password: &str) -> u16 {
        let url = self.world.app.url("/auth/password/reset");
        let body = json!({ "token": token, "newPassword": password });
        let reset = reqwest::Client::new().post(url).json(&body);
        send(reset).await.status
    }

    /// Set up an authenticator; its secret.
    async fn enroll(&self) -> String {
        let body = json!({ "password": PASSWORD });
        let enrolled = self.post("/auth/mfa/enroll", body).await;
        let secret = enrolled.body["secret"].as_str().unwrap().to_string();
        let code = generate_current_totp_code(&secret, Utc::now()).unwrap();
        let done = self
            .post("/auth/mfa/confirm", json!({ "code": code }))
            .await;
        assert_eq!(done.status, 200, "{}", done.text);
        secret
    }
}

fn next_code(secret: &str) -> String {
    generate_current_totp_code(secret, Utc::now() + Duration::seconds(30)).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_waiting_at_a_page_ends_with_what_it_proved() {
    let Some(ann) = ann("unfinished_events").await else {
        return;
    };
    let events = [
        "reset by an administrator",
        "reset by link",
        "changed by the user",
        "signed out by an administrator",
        "suspended and let in again",
        "disabled and enabled again",
        "every session of the realm ended",
        "signed out elsewhere by the user",
    ];
    for event in events {
        let (browser, consent) = ann.at_consent(PASSWORD).await;
        let world = &ann.world;
        match event {
            "reset by an administrator" => {
                let body = json!({ "type": "password", "value": NEW, "temporary": false });
                ann.admin(Method::PUT, "/reset-password", body).await;
            }
            "reset by link" => assert_eq!(ann.reset(&ann.link().await, NEW).await, 204),
            "changed by the user" | "signed out elsewhere by the user" => {
                let other = signed_in(world).await;
                let post = async |path: &str, body: Value| {
                    send(other.post(world.app.url(path)).json(&body))
                        .await
                        .status
                };
                let done = match event {
                    "changed by the user" => {
                        let body = json!({ "currentPassword": PASSWORD, "newPassword": NEW });
                        post("/auth/password", body).await
                    }
                    _ => post("/auth/sessions/revoke-others", json!({})).await,
                };
                assert!(done < 300, "{event}: {done}");
            }
            "signed out by an administrator" => {
                ann.admin(Method::POST, "/logout", json!({})).await;
            }
            "suspended and let in again" => {
                for enabled in [false, true] {
                    ann.admin(Method::PUT, "", json!({ "enabled": enabled }))
                        .await;
                }
            }
            "disabled and enabled again" => {
                for state in ["disable", "enable"] {
                    let url = world.app.url(&format!("/admin/users/{}/{state}", ann.id));
                    let done = send(world.owner.api.post(url)).await;
                    assert!(done.status < 300, "{}", done.text);
                }
            }
            _ => {
                let done = world.admin(Method::POST, "/logout-all", json!({})).await;
                assert!(done.status < 300, "{}", done.text);
            }
        }
        let answer = browser.approve(&consent).await;
        assert!(answer.param("code").is_none(), "{event}: a code");
        let page = answer.page();
        assert!(page.has("input[name=password]"), "{event}: {}", page.body);
        ann.first_password_again().await;
        // It goes on with a new sign-in.
        let again = browser.login(&page, EMAIL, PASSWORD).await.page();
        assert!(again.has("button#consent-approve"), "{event}");
    }

    // Nothing happened: nothing is asked again.
    let (browser, consent) = ann.at_consent(PASSWORD).await;
    assert!(browser.approve(&consent).await.param("code").is_some());
    ann.world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sign_in_that_changes_the_password_goes_on() {
    let Some(ann) = ann("unfinished_own_change").await else {
        return;
    };
    let policy = json!({ "passwordPolicy": "forceExpiredPasswordChange(30)" });
    ann.world.set(policy).await;
    let old = format!(
        "UPDATE hekatekey_credentials SET updated_at = now() - interval '31 days' \
         WHERE user_id = '{}'",
        ann.id
    );
    for (everywhere, from, to) in [(true, PASSWORD, NEW), (false, NEW, PASSWORD)] {
        ann.world.sql(&old).await;
        let browser = Browser::new(&ann.world.app);
        let (login, _) = ann.world.authorize(&browser, "openid").await;
        let page = browser.login(&login.page(), EMAIL, from).await.page();
        assert!(page.has("#password-expired"), "{}", page.body);
        let mut fields = vec![("password-new", to), ("password-confirm", to)];
        if everywhere {
            fields.push(("logout-sessions", "on"));
        }
        // Consent is asked the first time only.
        let mut answer = browser.submit(&page, &fields, None).await;
        if let Landing::Page(page) = &answer {
            assert!(page.has("button#consent-approve"), "{}", page.body);
            answer = browser.approve(page).await;
        }
        assert!(answer.param("code").is_some());
    }
    ann.world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_waiting_for_its_second_factor_ends_too() {
    let Some(ann) = ann("unfinished_second_factor").await else {
        return;
    };
    let secret = ann.enroll().await;
    let browser = Browser::new(&ann.world.app);
    let (login, _) = ann.world.authorize(&browser, "openid").await;
    let page = browser.login(&login.page(), EMAIL, PASSWORD).await.page();
    assert!(page.has("input[name=code]"), "{}", page.body);
    let body = json!({ "email": EMAIL, "password": PASSWORD });
    let started = ann.post("/auth/login", body).await;
    assert_eq!(started.status, 202, "{}", started.text);

    let reset = json!({ "type": "password", "value": NEW, "temporary": false });
    ann.admin(Method::PUT, "/reset-password", reset).await;
    let code = next_code(&secret);
    let verify = json!({ "challengeToken": started.body["challengeToken"], "code": code });
    let verified = ann.post("/auth/mfa/verify", verify).await;
    assert_eq!(verified.status, 401, "{}", verified.text);
    let answer = browser.submit(&page, &[("code", &code)], None).await.page();
    assert!(answer.has("input[name=password]"), "{}", answer.body);

    // The right password and the same code: neither spent it.
    let answer = browser.login(&answer, EMAIL, NEW).await.page();
    let answer = browser
        .submit(&answer, &[("code", &code)], None)
        .await
        .page();
    assert!(answer.has("button#consent-approve"), "{}", answer.body);

    ann.world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_link_is_for_the_password_it_was_asked_for() {
    let Some(ann) = ann("unfinished_reset_link").await else {
        return;
    };
    let link = ann.link().await;
    let body = json!({ "currentPassword": PASSWORD, "newPassword": NEW });
    let changed = ann.post("/auth/password", body).await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    let other = "velvet orchard distant tide";
    assert_eq!(ann.reset(&link, other).await, 400);
    assert_eq!(ann.reset(&ann.link().await, other).await, 204);
    ann.world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_older_than_the_realm_accepts_is_not_finished() {
    let Some(ann) = ann("unfinished_not_before").await else {
        return;
    };
    let (browser, consent) = ann.at_consent(PASSWORD).await;
    // The session is of now, the sign-in behind it of before.
    ann.world
        .sql(
            "UPDATE hekatekey_interactions SET state = jsonb_set(state, \
             '{authenticated,evidence,began_at}', '\"2026-01-01T00:00:00Z\"')",
        )
        .await;
    ann.world
        .sql("UPDATE hekatekey_organizations SET tokens_not_before = '2026-01-02'")
        .await;
    let answer = browser.approve(&consent).await;
    assert!(answer.param("code").is_none());
    ann.world.done().await;
}

/// What one organization does to a shared account stays there.
#[tokio::test(flavor = "multi_thread")]
async fn another_organization_does_not_end_it() {
    let Some(ann) = ann("unfinished_shared").await else {
        return;
    };
    let made = ann
        .post("/organizations", json!({ "name": "Globex" }))
        .await;
    assert_eq!(made.status, 201, "{}", made.text);
    let globex: uuid::Uuid =
        sqlx::query_scalar("SELECT org_id FROM hekatekey_organizations WHERE name = 'Globex'")
            .fetch_one(&ann.world.pool)
            .await
            .unwrap();
    let (browser, consent) = ann.at_consent(PASSWORD).await;
    let admin = &ann.world.app.state.storage().admin;
    let user = ann.id.parse().unwrap();
    admin
        .revoke_sessions_for_user_in_org(globex, user)
        .await
        .unwrap();
    admin.revoke_all_sessions_for_org(globex).await.unwrap();
    assert!(browser.approve(&consent).await.param("code").is_some());
    ann.world.done().await;
}

/// At the choice of an organization, where no session exists yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_factor_removed_ends_the_sign_in_that_used_it() {
    let Some(ann) = ann("unfinished_factor_removed").await else {
        return;
    };
    let app = &ann.world.app;
    let made = ann
        .post("/organizations", json!({ "name": "Globex" }))
        .await;
    assert_eq!(made.status, 201, "{}", made.text);
    let (client, _) = register(app, &ann.world.owner, web_client(REDIRECT)).await;
    let everywhere = json!({ "allOrganizations": true });
    set_policy(app, &ann.world.owner, &client, everywhere).await;
    let secret = ann.enroll().await;

    let browser = Browser::new(app);
    let request = Authorize::new(&client, REDIRECT);
    let login = browser.open(&request.url(&app.base)).await.page();
    let page = browser.login(&login, EMAIL, PASSWORD).await.page();
    let code = next_code(&secret);
    let choice = browser.submit(&page, &[("code", &code)], None).await.page();
    let org = choice.attr("#organization-first", "value").unwrap();

    let body = json!({ "password": PASSWORD });
    let removed = ann.post("/auth/mfa/disable", body).await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    let choose = Some(("organization_id", org.as_str()));
    let answer = browser.submit(&choice, &[], choose).await.page();
    assert!(answer.has("input[name=password]"), "{}", answer.body);
    let choice = browser.login(&answer, EMAIL, PASSWORD).await.page();
    let answer = browser.submit(&choice, &[], choose).await.page();
    assert!(answer.has("button#consent-approve"), "{}", answer.body);
    ann.world.done().await;
}
