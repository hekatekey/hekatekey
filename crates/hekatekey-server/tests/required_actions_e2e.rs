//! Keycloak's required actions over HTTP: what a realm demands of a member
//! comes before any session, code or token, whichever way they come in.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::sync::Arc;

use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_server::testing::grants::{CapturingMailer, DEVICE_GRANT};
use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::{world, world_mailing, world_with, World, REDIRECT};
use hekatekey_server::testing::scim::{send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

const BOB: &str = "bob@example.com";
const ACTIONS: &str = "/authentication/required-actions";
const NEW: &str = "a brand new password";

/// Create a member of `acme`; the account's id.
async fn member(world: &World, name: &str, more: Value) -> String {
    let mut user = json!({
        "username": name, "email": name, "firstName": "Bob", "lastName": "Smith",
        "credentials": [{ "type": "password", "value": PASSWORD }]
    });
    for (key, value) in more.as_object().unwrap() {
        user[key] = value.clone();
    }
    let created = world.admin(Method::POST, "/users", user).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let location = created.header("location").unwrap();
    location.rsplit('/').next().unwrap().to_string()
}

async fn put(world: &World, path: &str, body: Value) -> Resp {
    world.admin(Method::PUT, path, body).await
}

async fn demand(world: &World, user: &str, actions: &[&str]) {
    let body = json!({ "requiredActions": actions });
    let done = put(world, &format!("/users/{user}"), body).await;
    assert_eq!(done.status, 204, "{}", done.text);
}

async fn demanded(world: &World, user: &str) -> Value {
    let path = format!("/users/{user}");
    let user = world.admin(Method::GET, &path, Value::Null).await;
    user.body["requiredActions"].clone()
}

async fn enable(world: &World, action: &str, is_default: bool) {
    let body = json!({ "enabled": true, "defaultAction": is_default });
    let done = put(world, &format!("{ACTIONS}/{action}"), body).await;
    assert_eq!(done.status, 204, "{}", done.text);
}

fn at(page: &Page) -> Option<String> {
    page.attr("#kc-action", "data-action")
}

async fn sign_in(world: &World, browser: &Browser, password: &str) -> (Landing, Authorize) {
    let (login, request) = world.authorize(browser, "openid").await;
    (browser.login(&login.page(), BOB, password).await, request)
}

const PROFILE: [(&str, &str); 3] = [
    ("email", BOB),
    ("firstName", "Robert"),
    ("lastName", "Smith"),
];

fn new_password(new: &str) -> [(&str, &str); 2] {
    [("password-new", new), ("password-confirm", new)]
}

async fn is_signed_in(world: &World, browser: &Browser) -> bool {
    let me = browser.get(&world.app.url("/auth/me")).await;
    me.status == 200
}

async fn audited(world: &World, event: &str) -> i64 {
    let count = format!("SELECT count(*) FROM hekatekey_audit_events WHERE event_type = '{event}'");
    world.number(&count).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_says_which_actions_it_uses_and_in_what_order() {
    let Some(world) = world("ra_realm").await else {
        return;
    };
    let list = async || {
        let answer = world.admin(Method::GET, ACTIONS, Value::Null).await;
        assert_eq!(answer.status, 200, "{}", answer.text);
        let actions = answer.body.as_array().unwrap().clone();
        let aliases: Vec<String> = actions
            .iter()
            .map(|a| a["alias"].as_str().unwrap().to_string())
            .collect();
        (actions, aliases)
    };
    let (actions, before) = list().await;
    assert_eq!(before.len(), 8, "{before:?}");
    let terms = actions
        .iter()
        .find(|a| a["alias"] == "TERMS_AND_CONDITIONS");
    let terms = terms.unwrap();
    assert_eq!(terms["providerId"], "TERMS_AND_CONDITIONS");
    assert_eq!(terms["enabled"], false);
    assert_eq!(terms["defaultAction"], false);
    let post = async |path: &str| {
        let path = format!("{ACTIONS}/{path}");
        world.admin(Method::POST, &path, Value::Null).await.status
    };
    assert_eq!(post(&format!("{}/raise-priority", before[2])).await, 204);
    assert_eq!(post(&format!("{}/raise-priority", before[0])).await, 204);
    assert_eq!(post(&format!("{}/lower-priority", before[4])).await, 204);
    let mut moved = before.clone();
    moved.swap(1, 2);
    moved.swap(4, 5);
    assert_eq!(list().await.1, moved);

    // What was read is accepted back; what would have no effect is not.
    let one = format!("{ACTIONS}/VERIFY_EMAIL");
    let read = world.admin(Method::GET, &one, Value::Null).await.body;
    assert_eq!(put(&world, &one, read.clone()).await.status, 204);
    let mut disabled = read.clone();
    disabled["enabled"] = json!(false);
    assert_eq!(put(&world, &one, disabled.clone()).await.status, 204);
    let now = world.admin(Method::GET, &one, Value::Null).await.body;
    assert_eq!(now, disabled);
    for refused in [
        json!({ "alias": "other" }),
        json!({ "config": { "max_auth_age": "1" } }),
        json!({ "enabled": "yes" }),
    ] {
        let answer = put(&world, &one, refused).await;
        assert_eq!(answer.status, 400, "{}", answer.text);
    }
    let delete = format!("{ACTIONS}/delete_account");
    let by_default = put(&world, &delete, json!({ "defaultAction": true })).await;
    assert_eq!(by_default.status, 400);
    assert_eq!(post("nothing/raise-priority").await, 404);
    let absent = format!("{ACTIONS}/nothing");
    assert_eq!(put(&world, &absent, json!({})).await.status, 404);

    // Nothing that is unknown, disabled or the user's own to start.
    let bob = member(&world, BOB, json!({})).await;
    let path = format!("/users/{bob}");
    for refused in ["NOTHING", "VERIFY_EMAIL", "delete_account"] {
        let body = json!({ "requiredActions": [refused], "firstName": "Changed" });
        assert_eq!(put(&world, &path, body).await.status, 400, "{refused}");
        let created = json!({ "username": "eve", "requiredActions": [refused] });
        let created = world.admin(Method::POST, "/users", created).await;
        assert_eq!(created.status, 400, "{refused}");
        let mail = format!("{path}/execute-actions-email");
        let mailed = put(&world, &mail, json!([refused])).await;
        assert_eq!(mailed.status, 400, "{refused}");
    }
    let user = world.admin(Method::GET, &path, Value::Null).await.body;
    assert_eq!(user["requiredActions"], json!([]));
    assert_eq!(user["firstName"], "Bob");

    // Demanded before it was disabled: kept, shown, and not asked.
    demand(&world, &bob, &["UPDATE_PROFILE"]).await;
    let profile = format!("{ACTIONS}/UPDATE_PROFILE");
    let off = put(&world, &profile, json!({ "enabled": false })).await;
    assert_eq!(off.status, 204);
    let user = world.admin(Method::GET, &path, Value::Null).await.body;
    assert_eq!(user["requiredActions"], json!(["UPDATE_PROFILE"]));
    assert_eq!(put(&world, &path, user).await.status, 204);
    let (landing, _) = sign_in(&world, &Browser::new(&world.app), PASSWORD).await;
    assert!(landing.param("code").is_some());
    enable(&world, "UPDATE_PROFILE", false).await;
    let (landing, _) = sign_in(&world, &Browser::new(&world.app), PASSWORD).await;
    assert_eq!(at(&landing.page()).as_deref(), Some("UPDATE_PROFILE"));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_goes_around_a_demanded_action() {
    let Some(world) = world("ra_around").await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    let on = json!({ "directAccessGrantsEnabled": true });
    assert_eq!(world.set_client(on).await.status, 204);
    let other = json!({ "clientId": "other", "secret": "s", "redirectUris": [REDIRECT] });
    let other = world.admin(Method::POST, "/clients", other).await;
    assert_eq!(other.status, 201, "{}", other.text);

    // Signed in, with tokens, before the action is demanded.
    let before = Browser::new(&world.app);
    let (landing, request) = sign_in(&world, &before, PASSWORD).await;
    let tokens = world.redeem(&landing, &request).await;
    demand(&world, &bob, &["UPDATE_PROFILE", "UPDATE_PASSWORD"]).await;
    let count = "SELECT count(*) FROM hekatekey_sessions WHERE revoked_at IS NULL";
    let sessions = world.number(count).await;

    // As in Keycloak, tokens already issued go on.
    let refreshed = world.refresh(&tokens).await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);
    // The session gives nothing more: no code to any application, no token.
    for client in ["web", "other"] {
        let ask = |prompt: Option<&str>| {
            let mut ask = Authorize::new(client, REDIRECT).set("scope", "openid");
            if let Some(prompt) = prompt {
                ask = ask.set("prompt", prompt);
            }
            let url = ask.url(&world.app.url("/realms/acme"));
            url.replace("/oauth/authorize?", "/protocol/openid-connect/auth?")
        };
        let page = before.open(&ask(None)).await.page();
        assert_eq!(at(&page).as_deref(), Some("UPDATE_PROFILE"), "{client}");
        assert!(!page.has("#cancel-aia"));
        let silent = before.open(&ask(Some("none"))).await;
        assert_eq!(
            silent.param("error").as_deref(),
            Some("interaction_required"),
            "{client}"
        );
    }
    let token = before.post_form(&world.app.url("/auth/token"), &[]).await;
    assert_eq!(token.status, 403, "{}", token.body);
    assert!(token.body.contains("account_action_required"));

    // Neither do a new sign-in without a page, nor the password grant.
    let api = reqwest::Client::new();
    let login = json!({ "email": BOB, "password": PASSWORD });
    let login = send(api.post(world.app.url("/auth/login")).json(&login)).await;
    assert_eq!(login.status, 403, "{}", login.text);
    assert_eq!(login.header("set-cookie"), None);
    for scope in ["openid", "openid offline_access"] {
        let grant = [
            ("grant_type", "password"),
            ("username", BOB),
            ("password", PASSWORD),
            ("scope", scope),
        ];
        let grant = world.token(&grant).await;
        assert_eq!(grant.status, 400, "{}", grant.text);
        assert_eq!(
            grant.body["error_description"],
            "Account is not fully set up"
        );
    }
    // Nor going away from the page, nor declining.
    let browser = Browser::new(&world.app);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    let page = landing.page();
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PROFILE"));
    assert!(!is_signed_in(&world, &browser).await);
    let (again, _) = world.authorize(&browser, "openid").await;
    assert!(again.page().has("input[name=password]"));
    let declined = browser.submit(&page, &[], Some(("cancel-aia", "true")));
    assert_eq!(declined.await.param("code"), None);
    assert_eq!(world.number(count).await, sessions);

    // Done in order, and then there is a session and a code.
    let (landing, request) = sign_in(&world, &browser, PASSWORD).await;
    let next = browser.submit(&landing.page(), &PROFILE, None).await.page();
    assert_eq!(at(&next).as_deref(), Some("UPDATE_PASSWORD"));
    assert!(next.has("#password-demanded") && !next.has("#password-expired"));
    assert_eq!(demanded(&world, &bob).await, json!(["UPDATE_PASSWORD"]));
    let landing = browser.submit(&next, &new_password(NEW), None).await;
    assert_eq!(landing.param("kc_action_status"), None);
    world.redeem(&landing, &request).await;
    assert!(is_signed_in(&world, &browser).await);
    assert_eq!(demanded(&world, &bob).await, json!([]));
    assert_eq!(audited(&world, "required_action_completed").await, 2);
    assert_eq!(audited(&world, "required_actions_demanded").await, 1);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_application_cannot_put_off_the_action_the_realm_demands() {
    let Some(world) = world("ra_kc_action").await else {
        return;
    };
    let bob = member(
        &world,
        BOB,
        json!({ "requiredActions": ["UPDATE_PROFILE"] }),
    )
    .await;
    let ask = async |browser: &Browser, action: &str| {
        let request = Authorize::new("web", REDIRECT).set("scope", "openid");
        let request = request.set("kc_action", action);
        let url = request.url(&world.app.url("/realms/acme"));
        let url = url.replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        let login = browser.open(&url).await.page();
        browser.login(&login, BOB, PASSWORD).await.page()
    };
    // The same one: asked once, and the client hears of it.
    let browser = Browser::new(&world.app);
    let page = ask(&browser, "UPDATE_PROFILE").await;
    assert!(!page.has("#cancel-aia"), "{}", page.body);
    let landing = browser.submit(&page, &PROFILE, None).await;
    assert_eq!(
        landing.param("kc_action_status").as_deref(),
        Some("success")
    );
    // Another: the demanded one first, without a word to the client.
    demand(&world, &bob, &["UPDATE_PROFILE"]).await;
    let browser = Browser::new(&world.app);
    let page = ask(&browser, "UPDATE_PASSWORD").await;
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PROFILE"));
    let page = browser.submit(&page, &PROFILE, None).await.page();
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PASSWORD"));
    let cancel = Some(("cancel-aia", "true"));
    let landing = browser.submit(&page, &[], cancel).await;
    assert_eq!(
        landing.param("kc_action_status").as_deref(),
        Some("cancelled")
    );
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_temporary_password_is_changed_at_the_next_sign_in() {
    let Some(world) = world("ra_temporary").await else {
        return;
    };
    let temporary = json!([{ "type": "password", "value": PASSWORD, "temporary": true }]);
    let more = json!({ "credentials": temporary });
    let bob = member(&world, BOB, more).await;
    let only = json!(["UPDATE_PASSWORD"]);
    assert_eq!(demanded(&world, &bob).await, only);
    let browser = Browser::new(&world.app);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    let page = landing.page();
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PASSWORD"));
    let landing = browser.submit(&page, &new_password(NEW), None).await;
    assert!(landing.param("code").is_some());

    let path = format!("/users/{bob}/reset-password");
    let set = async |temporary: bool, value: &str| {
        let body = json!({ "type": "password", "value": value, "temporary": temporary });
        put(&world, &path, body).await.status
    };
    assert_eq!(set(true, "temporary password").await, 204);
    assert_eq!(demanded(&world, &bob).await, only);
    assert_eq!(set(false, "a lasting password").await, 204);
    assert_eq!(demanded(&world, &bob).await, json!([]));
    // A password that was not set demands nothing.
    assert_eq!(set(true, "x").await, 400);
    assert_eq!(demanded(&world, &bob).await, json!([]));
    let body = json!({ "credentials": temporary, "requiredActions": [] });
    let done = put(&world, &format!("/users/{bob}"), body).await;
    assert_eq!(done.status, 204, "{}", done.text);
    assert_eq!(demanded(&world, &bob).await, only);
    // Where the action is disabled, a password cannot be temporary.
    let off = json!({ "enabled": false });
    let off = put(&world, &format!("{ACTIONS}/UPDATE_PASSWORD"), off).await;
    assert_eq!(off.status, 204);
    assert_eq!(set(true, "temporary password").await, 400);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn each_realm_of_a_shared_account_has_its_own_actions() {
    let Some(world) = world("ra_shared").await else {
        return;
    };
    // The owner of another organization, invited to `acme`.
    let bob = signup(&world.app, BOB, "Globex").await;
    let invite = json!({ "email": BOB, "role": "member" });
    let invited = world
        .owner
        .api
        .post(world.app.url("/organizations/current/invitations"))
        .json(&invite);
    let invited = send(invited).await;
    assert_eq!(invited.status, 201, "{}", invited.text);
    enable(&world, "TERMS_AND_CONDITIONS", true).await;
    // Whoever invites has the link too: accepting verifies no address.
    enable(&world, "VERIFY_EMAIL", true).await;
    let token = invited.body["token"].as_str().unwrap();
    let accept = world.app.url(&format!("/invitations/{token}/accept"));
    // They join, and stay where they are until they did what is asked.
    let joined = send(bob.api.post(accept).json(&json!({}))).await;
    assert_eq!(joined.status, 403, "{}", joined.text);
    assert!(
        joined.body["code"] == "joined_action_required",
        "{}",
        joined.text
    );
    assert_eq!(
        demanded(&world, &bob.user_id).await,
        json!(["TERMS_AND_CONDITIONS", "VERIFY_EMAIL"])
    );
    let me = send(bob.api.get(world.app.url("/auth/me"))).await;
    assert_eq!(me.body["organization"]["name"], "Globex");

    let globex = &bob.org;
    world
        .sql(&format!(
            "INSERT INTO hekatekey_member_required_actions (org_id, user_id, action) \
             VALUES ('{globex}', '{}', 'UPDATE_PASSWORD')",
            bob.user_id
        ))
        .await;
    demand(&world, &bob.user_id, &["UPDATE_PASSWORD"]).await;

    let switch = json!({ "organizationId": world.owner.org });
    let switch = bob
        .api
        .post(world.app.url("/auth/switch-organization"))
        .json(&switch);
    let switched = send(switch).await;
    assert_eq!(switched.status, 403, "{}", switched.text);

    let browser = Browser::new(&world.app);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    let page = landing.page();
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PASSWORD"));
    let landing = browser.submit(&page, &new_password(NEW), None).await;
    assert!(landing.param("code").is_some());
    // Done here, still asked there.
    assert_eq!(demanded(&world, &bob.user_id).await, json!([]));
    let left = "SELECT count(*) FROM hekatekey_member_required_actions";
    assert_eq!(world.number(left).await, 1);
    // `acme`'s administrator lifts nothing there either.
    demand(&world, &bob.user_id, &[]).await;
    assert_eq!(world.number(left).await, 1);
    let into_globex = json!({ "email": BOB, "password": NEW, "organizationId": globex });
    let api = reqwest::Client::new();
    let refused = send(api.post(world.app.url("/auth/login")).json(&into_globex)).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    world.done().await;
}

/// The last message with `text` in it.
fn mailed(mailer: &Arc<CapturingMailer>, text: &str) -> String {
    let sent = mailer.sent.lock().unwrap();
    let mut bodies = sent.iter().rev().map(|m| m.text_body.clone());
    bodies.find(|body| body.contains(text)).expect(text)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_link_counts_where_the_account_is_in_one_realm() {
    let mailer = CapturingMailer::new();
    let settings = json!({ "publicUrl": "https://id.example.test" });
    let Some(world) = world_mailing("ra_reset", settings, Some(mailer.clone())).await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    let reset = async |new: &str| {
        let path = format!("/users/{bob}/execute-actions-email");
        let sent = put(&world, &path, json!(["UPDATE_PASSWORD"])).await;
        assert_eq!(sent.status, 204, "{}", sent.text);
        let body = mailed(&mailer, "token=");
        let token = body.split("token=").nth(1).unwrap();
        let token = token.split_whitespace().next().unwrap();
        let body = json!({ "token": token, "newPassword": new });
        let api = reqwest::Client::new();
        let done = send(api.post(world.app.url("/auth/password/reset")).json(&body)).await;
        assert!(done.status < 300, "{} {}", done.status, done.text);
    };
    // The link is the action: nothing is demanded besides.
    reset("the first password").await;
    demand(&world, &bob, &["UPDATE_PASSWORD"]).await;
    reset("the second password").await;
    assert_eq!(demanded(&world, &bob).await, json!([]));
    // One realm cannot answer for another.
    demand(&world, &bob, &["UPDATE_PASSWORD"]).await;
    let elsewhere = signup(&world.app, "eve@example.com", "Globex").await;
    world
        .sql(&format!(
            "INSERT INTO hekatekey_memberships (org_id, user_id, role, status) \
             VALUES ('{}', '{bob}', 'member', 'active')",
            elsewhere.org
        ))
        .await;
    reset("the third password").await;
    assert_eq!(demanded(&world, &bob).await, json!(["UPDATE_PASSWORD"]));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_email_is_verified_with_the_code_sent_to_it() {
    let mailer = CapturingMailer::new();
    let Some(world) = world_mailing("ra_email", json!({}), Some(mailer.clone())).await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    let path = format!("/users/{bob}/send-verify-email");
    let sent = put(&world, &path, Value::Null).await;
    assert_eq!(sent.status, 204, "{}", sent.text);
    assert_eq!(demanded(&world, &bob).await, json!(["VERIFY_EMAIL"]));
    let code = || {
        let body = mailed(&mailer, "code");
        let is_code =
            |word: &&str| word.len() == 8 && *word == word.to_uppercase() && !word.contains(':');
        let code = body.split_whitespace().find(is_code);
        code.expect(&body).to_string()
    };
    let browser = Browser::new(&world.app);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    let page = landing.page();
    assert_eq!(at(&page).as_deref(), Some("VERIFY_EMAIL"));
    assert_eq!(page.text("#email-address").as_deref(), Some(BOB));
    let first = code();
    let wrong = browser.submit(&page, &[("code", "WRONG234")], None);
    let page = wrong.await.page();
    assert!(page.has("#action-error"));
    assert_eq!(code(), first, "showing the page again sends nothing");
    // A new code takes the place of the first.
    let page = browser.submit(&page, &[], Some(("resend", "on"))).await;
    let page = page.page();
    let second = code();
    assert_ne!(second, first);
    let page = browser.submit(&page, &[("code", &first)], None).await;
    let page = page.page();
    assert!(page.has("#action-error"));
    // Another sign-in's code is not this one's.
    let other = Browser::new(&world.app);
    sign_in(&world, &other, PASSWORD).await.0.page();
    let theirs = code();
    let stolen = browser.submit(&page, &[("code", &theirs)], None).await;
    let page = stolen.page();
    assert!(page.has("#action-error"));
    let typed = format!(" {} ", second.to_lowercase());
    let landing = browser.submit(&page, &[("code", &typed)], None).await;
    assert!(landing.param("code").is_some());
    let path = format!("/users/{bob}");
    let user = world.admin(Method::GET, &path, Value::Null).await.body;
    assert_eq!(user["emailVerified"], true);
    assert_eq!(user["requiredActions"], json!([]));
    // Verified already, there is nothing to ask.
    demand(&world, &bob, &["VERIFY_EMAIL"]).await;
    let (landing, _) = sign_in(&world, &Browser::new(&world.app), PASSWORD).await;
    assert!(landing.param("code").is_some());
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn codes_and_tries_at_them_are_counted() {
    let mailer = CapturingMailer::new();
    let Some(world) = world_mailing("ra_code_limits", json!({}), Some(mailer.clone())).await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    demand(&world, &bob, &["VERIFY_EMAIL"]).await;
    let browser = Browser::new(&world.app);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    let mut page = landing.page();
    for _ in 0..6 {
        let resent = browser.submit(&page, &[], Some(("resend", "on")));
        page = resent.await.page();
    }
    let codes: Vec<String> = {
        let sent = mailer.sent.lock().unwrap();
        sent.iter().map(|m| m.text_body.clone()).collect()
    };
    assert_eq!(codes.len(), 5);
    for _ in 0..10 {
        let wrong = browser.submit(&page, &[("code", "WRONG234")], None);
        page = wrong.await.page();
    }
    let is_code = |word: &&str| word.len() == 8 && *word == word.to_uppercase();
    let right = codes[4].split_whitespace().find(is_code).unwrap();
    let late = browser.submit(&page, &[("code", right)], None).await;
    assert!(late.page().has("#action-error"));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_without_an_email_gives_one_before_it_is_verified() {
    let mailer = CapturingMailer::new();
    let Some(world) = world_mailing("ra_no_email", json!({}), Some(mailer.clone())).await else {
        return;
    };
    let none = json!({ "email": null, "username": "bob" });
    let bob = member(&world, "bob", none).await;
    let user = format!("/users/{bob}");
    let alone = put(
        &world,
        &user,
        json!({ "requiredActions": ["VERIFY_EMAIL"] }),
    )
    .await;
    assert_eq!(alone.status, 400, "{}", alone.text);
    let mut new = json!({ "username": "eve", "requiredActions": ["VERIFY_EMAIL"] });
    let refused = world.admin(Method::POST, "/users", new.clone()).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    new["requiredActions"] = json!(["VERIFY_EMAIL", "UPDATE_PROFILE"]);
    let created = world.admin(Method::POST, "/users", new).await;
    assert_eq!(created.status, 201, "{}", created.text);
    // What the request itself changes counts.
    let ada = member(&world, "ada", json!({ "email": null })).await;
    let ada = format!("/users/{ada}");
    for (email, status) in [("ada@example.com", 204), ("", 400)] {
        let lifted = put(&world, &ada, json!({ "requiredActions": [] })).await;
        assert_eq!(lifted.status, 204, "{}", lifted.text);
        let both = json!({ "email": email, "requiredActions": ["VERIFY_EMAIL"] });
        let done = put(&world, &ada, both).await;
        assert_eq!(done.status, status, "{email}: {}", done.text);
    }

    let login = async |browser: &Browser| {
        let (login, _) = world.authorize(browser, "openid").await;
        browser.login(&login.page(), "bob", PASSWORD).await
    };
    // The realm asks it of everyone: not of who has none, and says so.
    world
        .sql(format!(
            "INSERT INTO hekatekey_member_required_actions (org_id, user_id, action) \
             VALUES ('{}', '{bob}', 'VERIFY_EMAIL')",
            world.owner.org
        ))
        .await;
    let browser = Browser::new(&world.app);
    assert!(login(&browser).await.param("code").is_some());
    assert_eq!(audited(&world, "required_actions_not_asked").await, 1);

    // With the profile, that comes first, whatever the order.
    let first = format!("{ACTIONS}/VERIFY_EMAIL");
    let priority = put(&world, &first, json!({ "priority": 1 })).await;
    assert_eq!(priority.status, 204, "{}", priority.text);
    demand(&world, &bob, &["VERIFY_EMAIL", "UPDATE_PROFILE"]).await;
    let browser = Browser::new(&world.app);
    let page = login(&browser).await.page();
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PROFILE"));
    let page = browser.submit(&page, &PROFILE, None).await.page();
    assert_eq!(at(&page).as_deref(), Some("VERIFY_EMAIL"));
    assert_eq!(page.text("#email-address").as_deref(), Some(BOB));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_address_that_was_proved_is_verified() {
    let mailer = CapturingMailer::new();
    let Some(world) = world_mailing("ra_address", json!({}), Some(mailer.clone())).await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    // The account has another address than the one it has in the realm.
    let account = |verified: bool| {
        format!(
            "UPDATE hekatekey_users SET email = 'robert@example.com', \
             email_verified = {verified} WHERE user_id = '{bob}'"
        )
    };
    let marked = "SELECT count(*) FROM hekatekey_users WHERE email = 'robert@example.com' \
                  AND email_verified";
    for verified in [true, false] {
        world.sql(account(verified)).await;
        // The realm keeps that its own address was proved, until it is not.
        let forgotten = json!({ "emailVerified": false });
        let forgotten = put(&world, &format!("/users/{bob}"), forgotten).await;
        assert_eq!(forgotten.status, 204, "{}", forgotten.text);
        demand(&world, &bob, &["VERIFY_EMAIL"]).await;
        let browser = Browser::new(&world.app);
        let (login, _) = world.authorize(&browser, "openid").await;
        let login = login.page();
        let page = browser.login(&login, "robert@example.com", PASSWORD).await;
        let page = page.page();
        assert_eq!(page.text("#email-address").as_deref(), Some(BOB));
        let body = mailed(&mailer, "code");
        let is_code =
            |word: &&str| word.len() == 8 && *word == word.to_uppercase() && !word.contains(':');
        let code = body.split_whitespace().find(is_code).unwrap();
        let landing = browser.submit(&page, &[("code", code)], None).await;
        assert!(landing.param("code").is_some());
        assert_eq!(demanded(&world, &bob).await, json!([]));
        assert_eq!(world.number(marked).await, i64::from(verified));
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_is_for_the_address_it_was_sent_to() {
    let mailer = CapturingMailer::new();
    let Some(world) = world_mailing("ra_moved", json!({}), Some(mailer.clone())).await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    demand(&world, &bob, &["VERIFY_EMAIL"]).await;
    let browser = Browser::new(&world.app);
    let page = sign_in(&world, &browser, PASSWORD).await.0.page();
    let body = mailed(&mailer, "code");
    let is_code =
        |word: &&str| word.len() == 8 && *word == word.to_uppercase() && !word.contains(':');
    let code = body.split_whitespace().find(is_code).unwrap();

    let user = format!("/users/{bob}");
    let moved = put(&world, &user, json!({ "email": "bob@new.example" })).await;
    assert_eq!(moved.status, 204, "{}", moved.text);
    let page = browser.submit(&page, &[("code", code)], None).await.page();
    assert_eq!(
        page.text("#email-address").as_deref(),
        Some("bob@new.example")
    );
    let now = world.admin(Method::GET, &user, Value::Null).await.body;
    assert_eq!(now["emailVerified"], false);
    assert_eq!(now["requiredActions"], json!(["VERIFY_EMAIL"]));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_of_the_realms_actions_do_not_undo_each_other() {
    let Some(world) = world("ra_writers").await else {
        return;
    };
    let name = async |action: &str, name: &str| {
        put(
            &world,
            &format!("{ACTIONS}/{action}"),
            json!({ "name": name }),
        )
        .await
    };
    let (one, other) = tokio::join!(name("UPDATE_PROFILE", "One"), name("VERIFY_EMAIL", "Two"));
    assert_eq!((one.status, other.status), (204, 204));
    for (action, name) in [("UPDATE_PROFILE", "One"), ("VERIFY_EMAIL", "Two")] {
        let path = format!("{ACTIONS}/{action}");
        let now = world.admin(Method::GET, &path, Value::Null).await;
        assert_eq!(now.body["name"], name);
    }
    // Another change comes before each try of this one.
    for change in [
        "ALTER TABLE hekatekey_realm_required_actions RENAME TO kept",
        "CREATE VIEW hekatekey_realm_required_actions AS SELECT org_id, action, name, enabled, \
         default_action, (random() * 1000000000)::int AS priority FROM kept",
    ] {
        world.sql(change).await;
    }
    let late = name("UPDATE_PROFILE", "Three").await;
    assert_eq!(late.status, 409, "{}", late.text);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_is_not_made_without_what_is_demanded() {
    let Some(world) = world("ra_create").await else {
        return;
    };
    world
        .sql(
            "ALTER TABLE hekatekey_member_required_actions \
             ADD CHECK (action <> 'UPDATE_PROFILE')",
        )
        .await;
    let accounts = "SELECT count(*) FROM hekatekey_users";
    let before = world.number(accounts).await;
    let new = json!({
        "username": "bob", "email": BOB, "requiredActions": ["UPDATE_PROFILE"]
    });
    let failed = world.admin(Method::POST, "/users", new).await;
    assert_eq!(failed.status, 500, "{}", failed.text);
    assert_eq!(world.number(accounts).await, before);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_form_answers_only_the_action_it_was_shown_for() {
    let Some(world) = world("ra_forms").await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    enable(&world, "TERMS_AND_CONDITIONS", false).await;
    enable(&world, "delete_account", false).await;
    demand(&world, &bob, &["TERMS_AND_CONDITIONS", "UPDATE_PROFILE"]).await;
    // The profile first.
    let last = format!("{ACTIONS}/TERMS_AND_CONDITIONS");
    let last = put(&world, &last, json!({ "priority": 1000 })).await;
    assert_eq!(last.status, 204, "{}", last.text);
    let browser = Browser::new(&world.app);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    let profile = landing.page();
    assert_eq!(at(&profile).as_deref(), Some("UPDATE_PROFILE"));
    browser.submit(&profile, &PROFILE, None).await.page();
    // Sent twice, it does not accept terms nobody saw.
    let terms = browser.submit(&profile, &PROFILE, None).await.page();
    assert_eq!(at(&terms).as_deref(), Some("TERMS_AND_CONDITIONS"));
    assert_eq!(
        demanded(&world, &bob).await,
        json!(["TERMS_AND_CONDITIONS"])
    );
    // Neither does its own form without an answer.
    let terms = browser.submit(&terms, &[], None).await.page();
    assert!(terms.has("#action-error"), "{}", terms.body);
    let accepted = browser.submit(&terms, &[], Some(("accept", "on"))).await;
    assert!(accepted.param("code").is_some());

    // Nor delete an account.
    demand(&world, &bob, &["UPDATE_PROFILE"]).await;
    let request = Authorize::new("web", REDIRECT).set("scope", "openid");
    let request = request.set("kc_action", "delete_account");
    let url = request.url(&world.app.url("/realms/acme"));
    let url = url.replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let browser = Browser::new(&world.app);
    let login = browser.open(&url).await.page();
    let profile = browser.login(&login, BOB, PASSWORD).await.page();
    browser.submit(&profile, &PROFILE, None).await.page();
    let delete = browser.submit(&profile, &PROFILE, None).await.page();
    assert_eq!(at(&delete).as_deref(), Some("delete_account"));
    let unsaid = browser.submit(&delete, &[], None).await.page();
    assert!(unsaid.has("#action-error"), "{}", unsaid.body);
    let user = world
        .admin(Method::GET, &format!("/users/{bob}"), Value::Null)
        .await;
    assert_eq!(user.status, 200, "{}", user.text);
    let confirm = Some(("confirm", "on"));
    let gone = browser.submit(&unsaid, &[], confirm).await.page();
    assert!(gone.has("#account-deleted"), "{}", gone.body);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_answers_to_operators_only() {
    let settings = json!({ "keycloakAdmin": { "passwordGrant": true } });
    let Some(world) = world_with("ra_operator", settings).await else {
        return;
    };
    let ops = signup(&world.app, "ops@example.com", "Platform").await;
    let admins = world.app.state.storage().admin.clone();
    let id = ops.user_id.parse().unwrap();
    admins.grant_platform_admin(id).await.unwrap();
    let tenant = signup(&world.app, "eve@example.com", "Globex").await;
    // A member of Globex too, for longer than of their own organization.
    world
        .sql(format!(
            "INSERT INTO hekatekey_memberships (org_id, user_id, role, status, joined_at) \
             VALUES ('{}', '{}', 'member', 'active', now() - interval '1 day')",
            tenant.org, ops.user_id
        ))
        .await;
    let token = send(tenant.api.post(world.app.url("/auth/token"))).await;
    let token = token.body["access_token"].as_str().unwrap().to_string();
    let users = format!("/admin/realms/{}/users", tenant.org);
    let as_tenant = async |method: Method, path: &str, body: Value| {
        let url = world.app.url(&format!("{users}/{path}"));
        let request = reqwest::Client::new().request(method, url);
        send(request.bearer_auth(&token).json(&body)).await
    };
    let actions = json!({ "requiredActions": ["UPDATE_PROFILE"] });
    let refused = as_tenant(Method::PUT, &ops.user_id, actions.clone()).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    let mailed = format!("{}/execute-actions-email", ops.user_id);
    let refused = as_tenant(Method::PUT, &mailed, json!(["UPDATE_PROFILE"])).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    let new = json!({
        "username": "ops", "email": "ops@example.com",
        "requiredActions": ["UPDATE_PROFILE"]
    });
    let refused = as_tenant(Method::POST, "", new).await;
    assert_eq!(refused.status, 409, "{}", refused.text);
    let own = as_tenant(Method::PUT, &tenant.user_id, actions).await;
    assert_eq!(own.status, 204, "{}", own.text);

    // What one organization asks of them all the same does not keep them
    // out of the deployment.
    let demand = |org: &str| {
        format!(
            "INSERT INTO hekatekey_member_required_actions (org_id, user_id, action) \
             VALUES ('{org}', '{}', 'UPDATE_PROFILE')",
            ops.user_id
        )
    };
    let grant = async || {
        let form = [
            ("grant_type", "password"),
            ("client_id", "admin-cli"),
            ("username", "ops@example.com"),
            ("password", PASSWORD),
        ];
        let url = "/realms/master/protocol/openid-connect/token";
        send(reqwest::Client::new().post(world.app.url(url)).form(&form)).await
    };
    world.sql(demand(&tenant.org)).await;
    let granted = grant().await;
    assert_eq!(granted.status, 200, "{}", granted.text);
    // Nor a new password that every member has to choose; one that somebody
    // demanded of them does.
    for (by_default, status) in [(true, 200), (false, 400)] {
        world
            .sql(format!(
                "INSERT INTO hekatekey_member_required_actions \
                     (org_id, user_id, action, by_default) \
                 VALUES ('{}', '{}', 'UPDATE_PASSWORD', {by_default}) \
                 ON CONFLICT (org_id, user_id, action) \
                 DO UPDATE SET by_default = EXCLUDED.by_default",
                tenant.org, ops.user_id
            ))
            .await;
        let answer = grant().await;
        assert_eq!(answer.status, status, "{by_default}: {}", answer.text);
    }
    world
        .sql("DELETE FROM hekatekey_member_required_actions WHERE action = 'UPDATE_PASSWORD'")
        .await;
    world.sql(demand(&ops.org)).await;
    let refused = grant().await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_password_ends_the_sessions_whatever_becomes_of_the_demand() {
    let mailer = CapturingMailer::new();
    let settings = json!({ "publicUrl": "https://id.example.test" });
    let Some(world) = world_mailing("ra_revoke", settings, Some(mailer.clone())).await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    let live = format!(
        "SELECT count(*) FROM hekatekey_sessions WHERE revoked_at IS NULL AND user_id = '{bob}'"
    );
    let break_it = |from: &str, to: &str| {
        format!("ALTER TABLE hekatekey_member_{from} RENAME TO hekatekey_member_{to}")
    };
    let path = format!("/users/{bob}/execute-actions-email");
    let sent = put(&world, &path, json!(["UPDATE_PASSWORD"])).await;
    assert_eq!(sent.status, 204, "{}", sent.text);
    let body = mailed(&mailer, "token=");
    let token = body.split("token=").nth(1).unwrap();
    let token = token.split_whitespace().next().unwrap();
    sign_in(&world, &Browser::new(&world.app), PASSWORD).await;
    assert_eq!(world.number(&live).await, 1);
    world.sql(break_it("required_actions", "away")).await;
    let body = json!({ "token": token, "newPassword": NEW });
    let api = reqwest::Client::new();
    let done = send(api.post(world.app.url("/auth/password/reset")).json(&body)).await;
    assert!(done.status < 300, "{} {}", done.status, done.text);
    assert_eq!(world.number(&live).await, 0);

    // The same for one who changes their own.
    world.sql(break_it("away", "required_actions")).await;
    sign_in(&world, &Browser::new(&world.app), NEW).await;
    let api = reqwest::Client::builder().cookie_store(true).build();
    let api = api.unwrap();
    let login = json!({ "email": BOB, "password": NEW });
    let login = send(api.post(world.app.url("/auth/login")).json(&login)).await;
    assert_eq!(login.status, 200, "{}", login.text);
    assert_eq!(world.number(&live).await, 2);
    world.sql(break_it("required_actions", "away")).await;
    let body = json!({ "currentPassword": NEW, "newPassword": "the third password" });
    let change = api.post(world.app.url("/auth/password")).json(&body);
    let changed = send(change).await;
    assert!(changed.status < 300, "{} {}", changed.status, changed.text);
    assert_eq!(world.number(&live).await, 1);
    world.done().await;
}

/// The token of the last link sent.
fn mailed_token(mailer: &Arc<CapturingMailer>) -> String {
    let body = mailed(mailer, "token=");
    let token = body.split("token=").nth(1).unwrap();
    token.split_whitespace().next().unwrap().to_string()
}

async fn redeem(world: &World, token: &str) -> Resp {
    let body = json!({ "token": token, "newPassword": NEW });
    let api = reqwest::Client::new();
    send(api.post(world.app.url("/auth/password/reset")).json(&body)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_made_without_a_password_chooses_it_by_link() {
    let mailer = CapturingMailer::new();
    let settings = json!({ "publicUrl": "https://id.example.test" });
    let Some(world) = world_mailing("ra_first", settings, Some(mailer.clone())).await else {
        return;
    };
    let new = json!({ "credentials": [], "requiredActions": ["UPDATE_PASSWORD"] });
    let bob = member(&world, BOB, new).await;
    let ask = async |user: &str| {
        let path = format!("/users/{user}/execute-actions-email");
        put(&world, &path, json!(["UPDATE_PASSWORD"])).await
    };
    let sent = ask(&bob).await;
    assert_eq!(sent.status, 204, "{}", sent.text);
    assert!(mailed(&mailer, "token=").contains("has an account for you"));
    let older = mailed_token(&mailer);
    let sent = ask(&bob).await;
    assert_eq!(sent.status, 204, "{}", sent.text);
    let token = mailed_token(&mailer);
    assert_eq!(redeem(&world, &older).await.status, 400);
    let done = redeem(&world, &token).await;
    assert_eq!(done.status, 204, "{}", done.text);
    assert_eq!(redeem(&world, &token).await.status, 400);
    let (landing, _) = sign_in(&world, &Browser::new(&world.app), NEW).await;
    assert!(landing.param("code").is_some());
    let path = format!("/users/{bob}");
    let user = world.admin(Method::GET, &path, Value::Null).await.body;
    assert_eq!(user["emailVerified"], true);
    assert_eq!(user["requiredActions"], json!([]));

    // Another way in, another organization or more rights: none is sent, and
    // one sent before is over.
    let elsewhere = signup(&world.app, "eve@example.com", "Globex").await.org;
    let acme = &world.owner.org;
    world
        .sql(
            "ALTER TABLE hekatekey_saml_federated_identities \
             DROP CONSTRAINT hekatekey_saml_federated_identities_provider_id_fkey",
        )
        .await;
    world
        .sql(
            "ALTER TABLE hekatekey_broker_federated_identities \
             DROP CONSTRAINT hekatekey_broker_federated_identities_provider_id_fkey",
        )
        .await;
    let link = |table: &str| {
        format!(
            "INSERT INTO hekatekey_{table}_federated_identities \
                 (id, account_id, org_id, provider_id, external_subject) \
             VALUES (gen_random_uuid(), '$user', '{acme}', gen_random_uuid(), 'x')"
        )
    };
    let changes = [
        (
            "passkey",
            "INSERT INTO hekatekey_webauthn_credentials \
                 (id, account_id, credential_id, public_key_cose, algorithm) \
             VALUES (gen_random_uuid(), '$user', '\\x01', '\\x01', -7)"
                .to_string(),
        ),
        ("oidc", link("broker")),
        ("saml", link("saml")),
        (
            "member",
            format!(
                "INSERT INTO hekatekey_memberships (org_id, user_id, role, status) \
                 VALUES ('{elsewhere}', '$user', 'member', 'active')"
            ),
        ),
        (
            "operator",
            "INSERT INTO hekatekey_platform_admins (user_id) VALUES ('$user')".to_string(),
        ),
    ];
    for (name, change) in changes {
        let email = format!("{name}@example.com");
        let user = member(&world, &email, json!({ "credentials": [] })).await;
        let sent = ask(&user).await;
        assert_eq!(sent.status, 204, "{name}: {}", sent.text);
        let token = mailed_token(&mailer);
        world.sql(change.replace("$user", &user)).await;
        let late = redeem(&world, &token).await;
        assert_eq!(late.status, 400, "{name}: {}", late.text);
        let refused = ask(&user).await;
        assert!(
            [400, 403].contains(&refused.status),
            "{name}: {}",
            refused.text
        );
    }
    let has_one = "SELECT count(*) FROM hekatekey_credentials c JOIN hekatekey_users u \
                   USING (user_id) WHERE u.email IN ('passkey@example.com', \
                   'oidc@example.com', 'saml@example.com', 'member@example.com', \
                   'operator@example.com')";
    assert_eq!(world.number(has_one).await, 0);

    // Nor is there anything left of it once somebody set a password.
    let ann = member(&world, "ann@example.com", json!({ "credentials": [] })).await;
    assert_eq!(ask(&ann).await.status, 204);
    let token = mailed_token(&mailer);
    let set = json!({ "type": "password", "value": PASSWORD, "temporary": false });
    let set = put(&world, &format!("/users/{ann}/reset-password"), set).await;
    assert_eq!(set.status, 204, "{}", set.text);
    assert_eq!(redeem(&world, &token).await.status, 400);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn actions_are_asked_by_one_email_or_not_at_all() {
    let mailer = CapturingMailer::new();
    let settings = json!({ "publicUrl": "https://id.example.test" });
    let Some(world) = world_mailing("ra_mail", settings, Some(mailer.clone())).await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    let path = format!("/users/{bob}/execute-actions-email");
    let ask = async || put(&world, &path, json!(["UPDATE_PASSWORD", "UPDATE_PROFILE"])).await;
    for sent in 1..=3 {
        let asked = ask().await;
        assert_eq!(asked.status, 204, "{}", asked.text);
        assert_eq!(mailer.sent.lock().unwrap().len(), sent);
    }
    let body = mailed(&mailer, "token=");
    assert!(body.contains("Update Profile"), "{body}");
    assert_eq!(demanded(&world, &bob).await, json!(["UPDATE_PROFILE"]));
    demand(&world, &bob, &[]).await;
    // One link too many: nothing else is asked either.
    let refused = ask().await;
    assert_eq!(refused.status, 429, "{}", refused.text);
    assert_eq!(demanded(&world, &bob).await, json!([]));
    assert_eq!(mailer.sent.lock().unwrap().len(), 3);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn who_leaves_goes_on_where_nothing_is_asked() {
    let Some(world) = world("ra_leave").await else {
        return;
    };
    let bob = signup(&world.app, BOB, "Home").await;
    let (mut org, mut orgs) = (String::new(), Vec::new());
    for name in ["Asks", "Open", "Left"] {
        let owner = format!("{}@example.com", name.to_lowercase());
        org = signup(&world.app, &owner, name).await.org;
        world
            .sql(format!(
                "INSERT INTO hekatekey_memberships (org_id, user_id, role, status) \
                 VALUES ('{org}', '{}', 'member', 'active')",
                bob.user_id
            ))
            .await;
        orgs.push(org.clone());
    }
    let switch = json!({ "organizationId": org });
    let switch = bob
        .api
        .post(world.app.url("/auth/switch-organization"))
        .json(&switch);
    assert_eq!(send(switch).await.status, 200);
    world
        .sql(format!(
            "INSERT INTO hekatekey_member_required_actions (org_id, user_id, action) \
             SELECT org_id, user_id, 'UPDATE_PROFILE' FROM hekatekey_memberships \
             WHERE user_id = '{}' AND org_id <> '{}'",
            bob.user_id, orgs[1]
        ))
        .await;
    let left = bob.api.post(world.app.url("/organizations/current/leave"));
    let left = send(left).await;
    assert_eq!(left.status, 200, "{}", left.text);
    assert_eq!(left.body["organization"]["name"], "Open");
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn new_members_do_the_default_actions() {
    let Some(world) = world("ra_defaults").await else {
        return;
    };
    let old = member(&world, "old@example.com", json!({})).await;
    enable(&world, "TERMS_AND_CONDITIONS", true).await;
    enable(&world, "CONFIGURE_TOTP", true).await;
    let bob = member(
        &world,
        BOB,
        json!({ "requiredActions": ["UPDATE_PROFILE"] }),
    )
    .await;
    let asked = demanded(&world, &bob).await;
    assert_eq!(asked.as_array().unwrap().len(), 3, "{asked}");
    assert_eq!(demanded(&world, &old).await, json!([]));

    let browser = Browser::new(&world.app);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    let page = landing.page();
    assert_eq!(at(&page).as_deref(), Some("TERMS_AND_CONDITIONS"));
    let declined = browser.submit(&page, &[], Some(("cancel", "on"))).await;
    assert_eq!(declined.param("code"), None);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    let mut page = landing.page();
    let mut landing = None;
    let mut order = Vec::new();
    let mut seed = String::new();
    while landing.is_none() {
        let action = at(&page).expect(&page.body);
        let next = match action.as_str() {
            "TERMS_AND_CONDITIONS" => browser.submit(&page, &[], Some(("accept", "on"))).await,
            "UPDATE_PROFILE" => browser.submit(&page, &PROFILE, None).await,
            _ => {
                let secret = page.text("#totp-secret").unwrap();
                let secret: String = secret.split_whitespace().collect();
                let code = hekatekey_identity::mfa::generate_current_totp_code(
                    &secret,
                    chrono::Utc::now(),
                );
                let code = code.unwrap();
                seed = secret;
                browser.submit(&page, &[("totp", &code)], None).await
            }
        };
        order.push(action);
        match next {
            Landing::Page(next) => page = next,
            next => landing = Some(next),
        }
    }
    assert_eq!(
        order,
        ["TERMS_AND_CONDITIONS", "UPDATE_PROFILE", "CONFIGURE_TOTP"]
    );
    assert!(landing.unwrap().param("code").is_some());
    // With an authenticator already, the demand is met.
    demand(&world, &bob, &["CONFIGURE_TOTP"]).await;
    // The new authenticator ended the sign-in before it: one more is asked.
    let (login, _) = world.authorize(&browser, "openid").await;
    let mfa = browser.login(&login.page(), BOB, PASSWORD).await.page();
    let next = chrono::Utc::now() + chrono::Duration::seconds(30);
    let next = hekatekey_identity::mfa::generate_current_totp_code(&seed, next).unwrap();
    let landing = browser.submit(&mfa, &[("code", &next)], None).await;
    assert!(landing.param("code").is_some(), "{landing:?}");
    assert_eq!(demanded(&world, &bob).await, json!([]));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_is_not_approved_before_the_action_is_done() {
    let Some(world) = world("ra_device").await else {
        return;
    };
    let bob = member(
        &world,
        BOB,
        json!({ "requiredActions": ["UPDATE_PROFILE"] }),
    )
    .await;
    let device = json!({
        "client_name": "TV", "token_endpoint_auth_method": "none",
        "grant_types": [DEVICE_GRANT], "response_types": [], "scope": "openid"
    });
    let (client, _) = register(&world.app, &world.owner, device).await;
    let api = reqwest::Client::new();
    let ask = api.post(world.app.url("/oauth/device_authorization"));
    let asked = send(ask.form(&[("client_id", client.as_str()), ("scope", "openid")])).await;
    assert_eq!(asked.status, 200, "{}", asked.text);
    let poll = async || {
        let form = [
            ("grant_type", DEVICE_GRANT),
            ("device_code", asked.body["device_code"].as_str().unwrap()),
            ("client_id", client.as_str()),
        ];
        send(api.post(world.app.url("/oauth/token")).form(&form)).await
    };
    let browser = Browser::new(&world.app);
    let page = browser.open(&world.app.url("/device")).await.page();
    let code = asked.body["user_code"].as_str().unwrap();
    let code = [("user_code", code)];
    let login = browser.submit(&page, &code, None).await.page();
    let page = browser.login(&login, BOB, PASSWORD).await.page();
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PROFILE"));
    assert_eq!(poll().await.body["error"], "authorization_pending");
    let consent = browser.submit(&page, &PROFILE, None).await.page();
    // Demanded again while the consent page is open.
    demand(&world, &bob, &["UPDATE_PROFILE"]).await;
    let page = browser.approve(&consent).await.page();
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PROFILE"));
    let mut page = browser.submit(&page, &PROFILE, None).await.page();
    if page.has("button#consent-approve") {
        page = browser.approve(&page).await.page();
    }
    assert!(at(&page).is_none(), "{}", page.body);
    // And once more before the device comes for its tokens.
    demand(&world, &bob, &["UPDATE_PROFILE"]).await;
    let refused = poll().await;
    assert_eq!(refused.body["error"], "invalid_grant", "{}", refused.text);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_application_with_its_own_sign_in_page_does_not_skip_the_action() {
    let Some(world) = world("ra_headless").await else {
        return;
    };
    let demanded = json!({ "requiredActions": ["UPDATE_PROFILE"] });
    member(&world, BOB, demanded).await;
    let client = json!({ "client_name": "App", "redirect_uris": [REDIRECT] });
    let (client, _) = register(&world.app, &world.owner, client).await;
    let own_page = json!({
        "firstParty": true, "headlessLoginUri": "https://app.example.test/login",
        "headlessOrigins": ["https://app.example.test"]
    });
    set_policy(&world.app, &world.owner, &client, own_page).await;
    let browser = Browser::new(&world.app);
    let request = Authorize::new(&client, REDIRECT);
    let landing = browser.open(&request.url(&world.app.base)).await;
    let id = landing.param("interaction").unwrap();
    let api = reqwest::Client::new();
    let state = world.app.url(&format!("/interaction/{id}"));
    let state = send(api.get(state)).await;
    let login = world.app.url(&format!("/interaction/{id}/login"));
    let body = json!({ "csrf": state.body["csrf"], "email": BOB, "password": PASSWORD });
    let answer = send(api.post(login).json(&body)).await;
    assert_eq!(answer.body["step"], "complete", "{}", answer.text);
    let resume = answer.body["redirectTo"].as_str().unwrap();
    let page = browser.open(resume).await.page();
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PROFILE"));
    assert!(!is_signed_in(&world, &browser).await);
    let landing = browser.submit(&page, &PROFILE, None).await;
    assert!(landing.param("code").is_some());
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_code_of_an_authenticator_is_limited_and_recorded() {
    let Some(world) = world("ra_totp").await else {
        return;
    };
    let asked = json!({ "requiredActions": ["CONFIGURE_TOTP"] });
    for (name, wrong) in [("eve@example.com", 10), (BOB, 1)] {
        member(&world, name, asked.clone()).await;
        let browser = Browser::new(&world.app);
        let (login, _) = world.authorize(&browser, "openid").await;
        let mut page = browser.login(&login.page(), name, PASSWORD).await.page();
        for _ in 0..wrong {
            let typed = browser.submit(&page, &[("totp", "000000")], None);
            page = typed.await.page();
            assert!(page.has("#action-error"), "{}", page.body);
        }
        let secret = page.text("#totp-secret").expect("a new secret");
        let code = generate_current_totp_code(secret.trim(), chrono::Utc::now()).unwrap();
        let landing = browser.submit(&page, &[("totp", &code)], None).await;
        if wrong == 10 {
            // The right one is too late.
            assert!(landing.page().has("#action-error"));
        } else {
            assert!(landing.param("code").is_some());
        }
        let enrolled = i64::from(wrong != 10);
        assert_eq!(audited(&world, "mfa_enrolled").await, enrolled, "{name}");
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn creating_a_user_by_existing_email_checks_membership_and_role() {
    let Some(world) = world("ra_create_checks").await else {
        return;
    };
    let ops = signup(&world.app, "ops@example.com", "Platform").await;
    let admins = world.app.state.storage().admin.clone();
    admins
        .grant_platform_admin(ops.user_id.parse().unwrap())
        .await
        .unwrap();

    // Non-member platform operator email returns 409, not 403.
    let tenant = signup(&world.app, "eve@example.com", "Globex").await;
    let token = send(tenant.api.post(world.app.url("/auth/token"))).await;
    let tenant_token = token.body["access_token"].as_str().unwrap().to_string();
    let tenant_users = world
        .app
        .url(&format!("/admin/realms/{}/users", tenant.org));
    let non_member = json!({
        "username": "ops",
        "email": "ops@example.com",
        "requiredActions": ["UPDATE_PROFILE"]
    });
    let conflict = send(
        reqwest::Client::new()
            .post(&tenant_users)
            .bearer_auth(&tenant_token)
            .json(&non_member),
    )
    .await;
    assert_eq!(conflict.status, 409, "{}", conflict.text);

    // A limited manage-users admin cannot link an existing owner via POST /users,
    // even when no required actions are requested.
    let limited_id = member(&world, "helper@example.com", json!({})).await;
    let management = world
        .admin(
            Method::GET,
            "/clients?clientId=realm-management",
            Value::Null,
        )
        .await;
    let management_id = management.body[0]["id"].as_str().unwrap();
    let manage_users = world
        .admin(
            Method::GET,
            &format!("/clients/{management_id}/roles/manage-users"),
            Value::Null,
        )
        .await
        .body;
    let grant = world
        .admin(
            Method::POST,
            &format!("/users/{limited_id}/role-mappings/clients/{management_id}"),
            json!([manage_users]),
        )
        .await;
    assert_eq!(grant.status, 204, "{}", grant.text);
    let helper_api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let logged = send(helper_api.post(world.app.url("/auth/login")).json(&json!({
        "email": "helper@example.com",
        "password": PASSWORD,
        "organizationId": world.owner.org,
    })))
    .await;
    assert_eq!(logged.status, 200, "{}", logged.text);
    let helper_token = send(helper_api.post(world.app.url("/auth/token")))
        .await
        .body["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let owner_link = json!({
        "username": "owner-link",
        "email": world.owner.email,
        "enabled": false
    });
    let refused = send(
        reqwest::Client::new()
            .post(
                world
                    .app
                    .url(&format!("/admin/realms/{}/users", world.owner.org)),
            )
            .bearer_auth(&helper_token)
            .json(&owner_link),
    )
    .await;
    assert_eq!(refused.status, 409, "{}", refused.text);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ended_session_cannot_run_demanded_non_credential_actions_or_stale_cross_org_actions() {
    let Some(world) = world("ra_ended_session").await else {
        return;
    };
    enable(&world, "TERMS_AND_CONDITIONS", false).await;
    let bob = member(&world, BOB, json!({})).await;
    let bob_id: uuid::Uuid = bob.parse().unwrap();
    let storage = world.app.state.storage();

    // Sign in once to hold an active browser session.
    let browser = Browser::new(&world.app);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    assert!(landing.param("code").is_some());

    // End the account's sign-ins and demand non-credential actions:
    // the ended session must re-authenticate rather than executing them.
    storage.sessions.end_sign_ins(bob_id, None).await.unwrap();
    for action_name in ["VERIFY_EMAIL", "TERMS_AND_CONDITIONS", "UPDATE_PROFILE"] {
        demand(&world, &bob, &[action_name]).await;
        let (landing, _) = world.authorize(&browser, "openid").await;
        let page = landing.page();
        assert!(
            page.has("input[name=password]"),
            "{action_name} should require fresh login: {}",
            page.body
        );
    }
    demand(&world, &bob, &[]).await;

    // Cross-org kc_action=UPDATE_PASSWORD with stricter target maxAuthAge must
    // require login BEFORE revoking the origin session.
    let second = signup(&world.app, "owner2@example.com", "Globex").await;
    let slug = second
        .api
        .put(world.app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "globex" }));
    assert_eq!(send(slug).await.status, 200);
    let second_org: uuid::Uuid = second.org.parse().unwrap();
    world
        .sql(format!(
            "INSERT INTO hekatekey_memberships (org_id, user_id, role, status) \
             VALUES ('{second_org}', '{bob_id}', 'member', 'active')"
        ))
        .await;
    let operator_token = send(world.owner.api.post(world.app.url("/auth/token")))
        .await
        .body["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let set_realm_policy = send(
        reqwest::Client::new()
            .put(world.app.url("/admin/realms/globex"))
            .bearer_auth(&operator_token)
            .json(&json!({ "passwordPolicy": "maxAuthAge(60)" })),
    )
    .await;
    assert_eq!(set_realm_policy.status, 204, "{}", set_realm_policy.text);
    let (second_client, _) = register(
        &world.app,
        &second,
        json!({ "client_name": "GlobexApp", "redirect_uris": [REDIRECT] }),
    )
    .await;
    set_policy(
        &world.app,
        &world.owner,
        &second_client,
        json!({ "firstParty": true }),
    )
    .await;

    let browser = Browser::new(&world.app);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    assert!(landing.param("code").is_some());
    // Age the origin session to 120s: valid under Acme's default 300s, too old for Globex's 60s.
    world
        .sql(format!(
            "UPDATE hekatekey_sessions SET auth_time = now() - interval '120 seconds' \
             WHERE user_id = '{bob_id}' AND revoked_at IS NULL"
        ))
        .await;
    let req = Authorize::new(&second_client, REDIRECT)
        .set("scope", "openid")
        .set("kc_action", "UPDATE_PASSWORD");
    let url = req
        .url(&world.app.url("/realms/globex"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let landing = browser.open(&url).await;
    let page = landing.page();
    assert!(
        page.has("input[name=password]"),
        "cross-org kc_action should require fresh login under target maxAuthAge: {}",
        page.body
    );
    // Origin session must still be active (not revoked before re-authentication).
    assert!(is_signed_in(&world, &browser).await);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fresh_login_password_update_logs_out_previous_browser_session() {
    let Some(world) = world("ra_logout_old").await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    let bob_id: uuid::Uuid = bob.parse().unwrap();

    // Establish an old browser session S_OLD.
    let browser = Browser::new(&world.app);
    let (landing, _) = sign_in(&world, &browser, PASSWORD).await;
    assert!(landing.param("code").is_some());
    let live = format!(
        "SELECT count(*) FROM hekatekey_sessions WHERE revoked_at IS NULL AND user_id = '{bob_id}'"
    );
    assert_eq!(world.number(&live).await, 1);

    // Age S_OLD past maxAuthAge and demand UPDATE_PASSWORD so the user must
    // do a fresh login while still holding S_OLD's cookie.
    world
        .sql(format!(
            "UPDATE hekatekey_sessions SET auth_time = now() - interval '600 seconds' \
             WHERE user_id = '{bob_id}' AND revoked_at IS NULL"
        ))
        .await;
    demand(&world, &bob, &["UPDATE_PASSWORD"]).await;

    let (login, _) = world.authorize(&browser, "openid").await;
    let page = browser.login(&login.page(), BOB, PASSWORD).await.page();
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PASSWORD"));

    let mut form = new_password(NEW).to_vec();
    form.push(("logout-sessions", "on"));
    let landing = browser.submit(&page, &form, None).await;
    assert!(landing.param("code").is_some(), "{landing:?}");

    // Only the newly created session should remain active; S_OLD must be revoked.
    assert_eq!(world.number(&live).await, 1);
    let old_still_live = format!(
        "SELECT count(*) FROM hekatekey_sessions \
         WHERE revoked_at IS NULL AND user_id = '{bob_id}' \
           AND auth_time < now() - interval '300 seconds'"
    );
    assert_eq!(world.number(&old_still_live).await, 0);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn action_emails_without_password_reset_are_rate_limited() {
    let mailer = CapturingMailer::new();
    let Some(world) = world_mailing("ra_mail_limit", json!({}), Some(mailer.clone())).await else {
        return;
    };
    let bob = member(&world, BOB, json!({})).await;
    let verify_path = format!("/users/{bob}/send-verify-email");
    for sent in 1..=3 {
        let answer = put(&world, &verify_path, Value::Null).await;
        assert_eq!(answer.status, 204, "{}", answer.text);
        assert_eq!(mailer.sent.lock().unwrap().len(), sent);
    }
    demand(&world, &bob, &[]).await;
    let action_path = format!("/users/{bob}/execute-actions-email");
    let limited = put(&world, &action_path, json!(["UPDATE_PROFILE"])).await;
    assert_eq!(limited.status, 429, "{}", limited.text);
    assert_eq!(mailer.sent.lock().unwrap().len(), 3);
    assert_eq!(demanded(&world, &bob).await, json!([]));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn totp_enrollment_requires_live_sign_in_proof() {
    let Some(world) = world("ra_totp_proof").await else {
        return;
    };
    let bob = member(
        &world,
        BOB,
        json!({ "requiredActions": ["CONFIGURE_TOTP"] }),
    )
    .await;
    let bob_id: uuid::Uuid = bob.parse().unwrap();
    let org_id: uuid::Uuid = world.owner.org.parse().unwrap();
    let storage = world.app.state.storage();

    // Open the TOTP enrollment page during a fresh sign-in.
    let browser = Browser::new(&world.app);
    let (login, _) = world.authorize(&browser, "openid").await;
    let page = browser.login(&login.page(), BOB, PASSWORD).await.page();
    assert_eq!(at(&page).as_deref(), Some("CONFIGURE_TOTP"));
    let secret = page.text("#totp-secret").expect("secret shown");
    let code = generate_current_totp_code(secret.trim(), chrono::Utc::now()).unwrap();

    // End the sign-in in this organization (notBefore) before confirming:
    // confirming must redirect back to login without enabling TOTP.
    let not_before = chrono::Utc::now().timestamp() + 1;
    world.set(json!({ "notBefore": not_before })).await;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let next = browser.submit(&page, &[("totp", &code)], None).await.page();
    assert!(
        next.has("input[name=password]"),
        "ended sign-in must not confirm TOTP: {}",
        next.body
    );
    assert!(!storage.mfa.is_totp_enabled(bob_id).await.unwrap());

    // Direct store check: confirm_totp_enrollment_with_proof rejects a stale Proof atomically.
    let stale_proof = hekatekey_identity::session::Proof {
        began_at: chrono::Utc::now() - chrono::Duration::hours(1),
        password: None,
        own_event: None,
    };
    let enrolled = storage
        .mfa
        .enroll_totp(org_id, bob_id, Default::default())
        .await
        .unwrap();
    let fresh_code =
        generate_current_totp_code(&enrolled.secret_base32, chrono::Utc::now()).unwrap();
    let confirmed = storage
        .mfa
        .confirm_totp_enrollment_with_proof(org_id, bob_id, (&fresh_code, ""), stale_proof)
        .await
        .unwrap();
    assert!(confirmed.is_none());
    assert!(!storage.mfa.is_totp_enabled(bob_id).await.unwrap());
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn org_base_template_override_is_not_applied_to_required_actions() {
    let Some(world) = world("ra_no_base_override").await else {
        return;
    };
    let custom_base = include_str!("../templates/base.html").replace(
        "{% block content %}{% endblock %}",
        "<p id=\"org-base-marker\">Custom Base</p>{% block content %}{% endblock %}",
    );
    let scope = format!("/admin/ui/{}/templates/base.html", world.owner.org);
    let stored = world
        .owner
        .api
        .put(world.app.url(&scope))
        .body(custom_base)
        .send()
        .await
        .unwrap();
    assert_eq!(
        stored.status().as_u16(),
        200,
        "{}",
        stored.text().await.unwrap()
    );

    member(
        &world,
        BOB,
        json!({ "requiredActions": ["CONFIGURE_TOTP"] }),
    )
    .await;
    let browser = Browser::new(&world.app);
    let (login, _) = world.authorize(&browser, "openid").await;
    let login_page = login.page();
    assert!(
        login_page.has("#org-base-marker"),
        "overridable login page should use the organization's base.html override"
    );

    let action_page = browser.login(&login_page, BOB, PASSWORD).await.page();
    assert_eq!(at(&action_page).as_deref(), Some("CONFIGURE_TOTP"));
    assert!(
        !action_page.has("#org-base-marker"),
        "non-overridable required action page must render with built-in templates only: {}",
        action_page.body
    );
    world.done().await;
}
