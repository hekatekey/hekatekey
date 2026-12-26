//! A realm's password policy and brute force settings, over HTTP.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::oauth::add_member;
use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::scim::send;
use reqwest::Method;
use serde_json::{json, Value};

const POLICY: &str = "length(16) and digits(1) and upperCase(1) and specialChars(1) and \
                      notUsername and regexPattern(^[^~]*$)";
const GOOD: &str = "Saffron-meadow-1994";

/// A user of the realm; their id.
async fn create_user(world: &World, name: &str, password: &str) -> String {
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": name, "email": format!("{name}@example.com"), "enabled": true,
                "credentials": [{ "type": "password", "value": password }]
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let location = created.header("location").unwrap();
    location.rsplit('/').next().unwrap().to_string()
}

async fn change_password(user: &reqwest::Client, world: &World, old: &str, new: &str) -> u16 {
    let body = json!({ "currentPassword": old, "newPassword": new });
    let request = user.post(world.app.url("/auth/password")).json(&body);
    send(request).await.status
}

async fn sign_in(world: &World, email: &str, password: &str) -> u16 {
    let request = reqwest::Client::new();
    let body = json!({ "email": email, "password": password });
    let url = world.app.url("/auth/login");
    send(request.post(url).json(&body)).await.status
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realms_password_policy_binds_every_new_password() {
    let Some(world) = world("rp_password_policy").await else {
        return;
    };
    let set = world
        .set(json!({ "passwordPolicy": format!("{POLICY} and hashIterations(1000)") }))
        .await;
    assert_eq!(
        set.header("hekatekey-without-effect").as_deref(),
        Some("passwordPolicy.hashIterations")
    );
    world.set(json!({ "passwordPolicy": POLICY })).await;
    assert_eq!(world.realm().await["passwordPolicy"], POLICY);

    // Created or reset by an administrator.
    let refused = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "ann", "email": "ann@example.com", "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    let ann = create_user(&world, "ann", GOOD).await;
    let reset = format!("/users/{ann}/reset-password");
    for (password, status) in [
        ("Saffron-1994", 400),
        ("saffron-meadow-1994", 400),
        ("Saffron-meadow-lane", 400),
        ("SaffronMeadow1994", 400),
        ("Saffron-meadow~1994", 400),
        ("Saffron-meadow-1995", 204),
    ] {
        let body = json!({ "type": "password", "value": password });
        let answer = world.admin(Method::PUT, &reset, body).await;
        assert_eq!(answer.status, status, "{password}: {}", answer.text);
    }

    // Changed by the person, and chosen by an invited one.
    let owner = &world.owner.api;
    let weak = "copper lantern quiet harbor";
    assert_eq!(change_password(owner, &world, PASSWORD, weak).await, 400);
    assert_eq!(change_password(owner, &world, PASSWORD, GOOD).await, 204);
    let invited = owner
        .post(world.app.url("/organizations/current/invitations"))
        .json(&json!({ "email": "bob@example.com", "role": "member" }));
    let token = send(invited).await.body["token"].clone();
    let accept = format!("/invitations/{}/accept", token.as_str().unwrap());
    for (password, status) in [(weak, 400), (GOOD, 200)] {
        let body = json!({ "password": password, "displayName": "Bob" });
        let request = reqwest::Client::new().post(world.app.url(&accept));
        assert_eq!(send(request.json(&body)).await.status, status, "{password}");
    }

    // Written wrong, a policy is refused and the one before stays.
    for wrong in ["length(x)", "unknown(1)", "regexPattern((?=a)b)"] {
        let body = json!({ "passwordPolicy": wrong });
        let answer = world.admin(Method::PUT, "", body).await;
        assert_eq!(answer.status, 400, "{wrong}");
    }
    assert_eq!(world.realm().await["passwordPolicy"], POLICY);
    world.set(json!({ "passwordPolicy": "" })).await;
    assert_eq!(change_password(owner, &world, GOOD, weak).await, 204);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn earlier_passwords_are_refused_and_old_ones_replaced_at_sign_in() {
    let Some(world) = world("rp_password_age").await else {
        return;
    };
    let policy = "passwordHistory(3) and forceExpiredPasswordChange(30)";
    world.set(json!({ "passwordPolicy": policy })).await;
    let owner = &world.owner.api;
    let (second, third, fourth) = (
        "copper lantern quiet harbor",
        "velvet orchard distant tide",
        "marble kettle slow winter",
    );
    for (old, new, status) in [
        (PASSWORD, PASSWORD, 400),
        (PASSWORD, second, 204),
        (second, PASSWORD, 400),
        (second, third, 204),
        (third, PASSWORD, 400),
        (third, fourth, 204),
        (fourth, second, 400),
        (fourth, PASSWORD, 204),
    ] {
        let answer = change_password(owner, &world, old, new).await;
        assert_eq!(answer, status, "{old} to {new}");
    }

    // Signed in before the password expired, or signing in after.
    let browser = Browser::new(&world.app);
    world.sign_in(&browser, "openid").await;
    world
        .sql(&format!(
            "UPDATE hekatekey_credentials SET updated_at = now() - interval '31 days' \
             WHERE user_id = '{}'",
            world.owner.user_id
        ))
        .await;
    let quiet = Authorize::new("web", hekatekey_server::testing::realm::REDIRECT)
        .set("scope", "openid")
        .set("prompt", "none");
    let quiet = quiet
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let answer = browser.open(&quiet).await;
    assert_eq!(
        answer.param("error").as_deref(),
        Some("interaction_required")
    );
    let (known, _) = world.authorize(&browser, "openid").await;
    assert!(known.page().has("#password-expired"));

    let browser = Browser::new(&world.app);
    let (login, request) = world.authorize(&browser, "openid").await;
    let expired = browser
        .login(&login.page(), "owner@example.com", PASSWORD)
        .await
        .page();
    assert!(expired.has("#password-expired"));
    let fields = |new| [("password-new", new), ("password-confirm", new)];
    let same = browser.submit(&expired, &fields(PASSWORD), None).await;
    let same = same.page();
    assert!(same.has("#action-error"));
    let done = browser.submit(&same, &fields(second), None).await;
    world.redeem(&done, &request).await;
    // Once is enough.
    let (landing, _) = world.authorize(&browser, "openid").await;
    assert!(landing.param("code").is_some());
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realms_brute_force_settings_are_its_accounts_lockout() {
    let Some(world) = world("rp_brute_force").await else {
        return;
    };
    let settings = json!({
        "bruteForceProtected": true, "failureFactor": 2, "waitIncrementSeconds": 600,
        "maxFailureWaitSeconds": 1200, "maxDeltaTimeSeconds": 3600,
        "quickLoginCheckMilliSeconds": 0, "minimumQuickLoginWaitSeconds": 0,
        "permanentLockout": false, "maxTemporaryLockouts": 0, "bruteForceStrategy": "MULTIPLE"
    });
    world.set(settings.clone()).await;
    let realm = world.realm().await;
    for (field, value) in settings.as_object().unwrap() {
        assert_eq!(&realm[field], value, "{field}");
    }

    let ann = create_user(&world, "ann", PASSWORD).await;
    let email = "ann@example.com";
    let path = format!("/attack-detection/brute-force/users/{ann}");
    let status = || async { world.admin(Method::GET, &path, Value::Null).await.body };
    let clear = || async {
        let cleared = world.admin(Method::DELETE, &path, Value::Null).await;
        assert_eq!(cleared.status, 204, "{}", cleared.text);
    };
    assert_eq!(sign_in(&world, email, "wrong").await, 401);
    assert_eq!(status().await["disabled"], false);
    assert_eq!(sign_in(&world, email, PASSWORD).await, 200);
    for _ in 0..2 {
        assert_eq!(sign_in(&world, email, "wrong").await, 401);
    }
    let now = chrono::Utc::now().timestamp();
    let locked = status().await;
    assert_eq!(locked["disabled"], true);
    assert_eq!(locked["numTemporaryLockouts"], 1);
    let until = locked["failedLoginNotBefore"].as_i64().unwrap();
    assert!((now + 540..=now + 600).contains(&until), "{until}");
    assert_ne!(sign_in(&world, email, PASSWORD).await, 200);
    clear().await;
    assert_eq!(sign_in(&world, email, PASSWORD).await, 200);

    // For good, until an administrator ends it.
    world.set(json!({ "permanentLockout": true })).await;
    for _ in 0..2 {
        assert_eq!(sign_in(&world, email, "wrong").await, 401);
    }
    assert_eq!(status().await["failedLoginNotBefore"], i64::MAX);
    assert_ne!(sign_in(&world, email, PASSWORD).await, 200);
    clear().await;
    assert_eq!(sign_in(&world, email, PASSWORD).await, 200);

    // An account of two realms is not one realm's to lock.
    let (cat, me) = add_member(&world.app, &world.owner.api, "cat@example.com", "member").await;
    let second = cat
        .post(world.app.url("/organizations"))
        .json(&json!({ "name": "Globex" }));
    let second = send(second).await;
    assert_eq!(second.status, 201, "{} {me}", second.text);
    for _ in 0..3 {
        assert_eq!(sign_in(&world, "cat@example.com", "wrong").await, 401);
    }
    assert_eq!(sign_in(&world, "cat@example.com", PASSWORD).await, 200);

    // Off.
    world.set(json!({ "bruteForceProtected": false })).await;
    for _ in 0..6 {
        assert_eq!(sign_in(&world, email, "wrong").await, 401);
    }
    assert_eq!(sign_in(&world, email, PASSWORD).await, 200);
    assert_eq!(status().await["numFailures"], 0);

    let refused = world.admin(Method::PUT, "", json!({ "failureFactor": 0 }));
    assert_eq!(refused.await.status, 400);
    world.done().await;
}
