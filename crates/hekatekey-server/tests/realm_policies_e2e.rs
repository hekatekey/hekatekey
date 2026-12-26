//! A realm's password policy and brute force settings, over HTTP.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_identity::password_reset::{
    generate_password_reset_token, hash_password_reset_token,
};
use hekatekey_identity::saml::NAMEID_FORMAT_UNSPECIFIED;
use hekatekey_server::testing::grants::{post_form, DEVICE_GRANT};
use hekatekey_server::testing::oauth::{add_member, user_id};
use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::{world, world_with, World};
use hekatekey_server::testing::saml::{posted, Sp};
use hekatekey_server::testing::scim::{bearer, send};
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
    sign_in_at(world, Value::Null, email, password).await
}

async fn sign_in_at(world: &World, org: Value, email: &str, password: &str) -> u16 {
    let request = reqwest::Client::new();
    let body = json!({ "email": email, "password": password, "organizationId": org });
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
    let aged = |days: u32| {
        world.sql(format!(
            "UPDATE hekatekey_credentials SET updated_at = now() - interval '{days} days' \
             WHERE user_id = '{}'",
            world.owner.user_id
        ))
    };
    aged(31).await;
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

    // Only just after the password was used: `maxAuthAge`, 300 s if not said.
    let signed_in = |seconds: i64, amr: &'static str| {
        world.sql(format!(
            "UPDATE hekatekey_sessions SET auth_time = now() - interval '{seconds} seconds', \
             amr = '{{{amr}}}'"
        ))
    };
    let expires = "forceExpiredPasswordChange(30) and passwordHistory(3)";
    let within = async |rule: &str| {
        let policy = format!("{expires}{rule}");
        // The administrator's own password is that one, and an expired one
        // opens no new token.
        aged(0).await;
        world.set(json!({ "passwordPolicy": policy })).await;
        aged(31).await;
        let (landing, _) = world.authorize(&browser, "openid").await;
        landing
    };
    signed_in(400, "pwd").await;
    let answer = browser.open(&quiet).await;
    assert_eq!(answer.param("error").as_deref(), Some("login_required"));
    assert!(within("").await.page().has("input[name=password]"));
    let longer = within(" and maxAuthAge(1000)").await;
    assert!(longer.page().has("#password-expired"));
    signed_in(100, "pwd").await;
    let shorter = within(" and maxAuthAge(60)").await;
    assert!(shorter.page().has("input[name=password]"));
    // Who signed in without a password keeps going.
    signed_in(400, "hwk").await;
    assert!(within("").await.param("code").is_some());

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
async fn an_expired_password_starts_no_session() {
    let Some(world) = world("rp_expired_everywhere").await else {
        return;
    };
    let email = "owner@example.com";
    let policy = "forceExpiredPasswordChange(30)";
    world.set(json!({ "passwordPolicy": policy })).await;
    let sp = Sp::new("sp");
    let created = world.admin(Method::POST, "/clients", sp.client(json!({})));
    let created = created.await;
    assert_eq!(created.status, 201, "{}", created.text);
    let device = json!({
        "client_name": "TV", "token_endpoint_auth_method": "none", "scope": "openid",
        "grant_types": [DEVICE_GRANT], "response_types": []
    });
    let device = register(&world.app, &world.owner, device).await.0;
    let form = [("client_id", device.as_str()), ("scope", "openid")];
    let (status, _, started) =
        post_form(&world.app, "/oauth/device_authorization", &form, None).await;
    assert_eq!(status, 200, "{started}");

    // Signed in before it expired.
    let before = Browser::new(&world.app);
    let tokens = world.sign_in(&before, "openid offline_access").await;
    let age =
        || world.sql("UPDATE hekatekey_credentials SET updated_at = now() - interval '31 days'");
    age().await;
    let sessions = "SELECT count(*) FROM hekatekey_sessions WHERE revoked_at IS NULL";
    let open = world.number(sessions).await;

    // No page, no session.
    assert_eq!(sign_in(&world, email, PASSWORD).await, 403);
    // The page comes first: an application, a SAML service provider, a device.
    let (_, xml) = sp.authn(&world.app, chrono::Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let verification = started["verification_uri_complete"].as_str().unwrap();
    let web = world.authorize(&Browser::new(&world.app), "openid").await.0;
    assert!(web.page().has("input[name=password]"));
    let mut waiting = Vec::new();
    for start in [
        sp.redirect(&world.app, &xml, None),
        verification.to_string(),
    ] {
        let browser = Browser::new(&world.app);
        let mut page = browser.open(&start).await.page();
        if !page.has("input[name=password]") {
            let code = [("user_code", started["user_code"].as_str().unwrap())];
            page = browser.submit(&page, &code, None).await.page();
        }
        let page = browser.login(&page, email, PASSWORD).await.page();
        assert!(page.has("#password-expired"), "{}", page.body);
        assert!(!page.has("#cancel-aia"));
        assert_eq!(browser.get("/auth/me").await.status, 401);
        waiting.push((browser, page));
    }
    // Nobody can put it off: to decline ends the sign-in.
    let (browser, page) = waiting.remove(0);
    let declined = browser.submit(&page, &[], Some(("cancel-aia", "true")));
    let answer = posted(&declined.await.page(), "SAMLResponse");
    assert!(answer.contains("status:RequestDenied"), "{answer}");
    assert!(!answer.contains("Assertion"), "{answer}");
    assert_eq!(browser.get("/auth/me").await.status, 401);
    assert_eq!(world.number(sessions).await, open);

    // What was open goes on, as in Keycloak, until an application asks again.
    assert_eq!(before.get("/auth/me").await.status, 200);
    let refreshed = world.refresh(&tokens).await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);
    let asked = world.authorize(&before, "openid").await.0.page();
    assert!(asked.has("#password-expired"));

    let (browser, page) = waiting.remove(0);
    let new = "copper lantern quiet harbor";
    let fields = [("password-new", new), ("password-confirm", new)];
    let consent = browser.submit(&page, &fields, None).await.page();
    assert!(consent.has("button#consent-approve"), "{}", consent.body);
    assert_eq!(browser.get("/auth/me").await.status, 200);
    assert_eq!(sign_in(&world, email, new).await, 200);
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

    // Off, its numbers are kept.
    world
        .set(json!({ "bruteForceProtected": false, "failureFactor": 3 }))
        .await;
    let realm = world.realm().await;
    assert_eq!(realm["bruteForceProtected"], false);
    assert_eq!(realm["failureFactor"], 3);
    assert_eq!(realm["waitIncrementSeconds"], 600);
    for _ in 0..6 {
        assert_eq!(sign_in(&world, email, "wrong").await, 401);
    }
    assert_eq!(sign_in(&world, email, PASSWORD).await, 200);
    assert_eq!(status().await["numFailures"], 0);

    let refused = world.admin(Method::PUT, "", json!({ "failureFactor": 0 }));
    assert_eq!(refused.await.status, 400);
    world.done().await;
}

/// A second organization, `globex`, of a new member of the realm's.
async fn member_of_two(world: &World) -> (String, Value) {
    let (cat, me) = add_member(&world.app, &world.owner.api, "cat@example.com", "member").await;
    let second = cat
        .post(world.app.url("/organizations"))
        .json(&json!({ "name": "Globex" }));
    let second = send(second).await;
    assert_eq!(second.status, 201, "{}", second.text);
    let slug = cat
        .put(world.app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "globex" }));
    let slug = send(slug).await;
    assert_eq!(slug.status, 200, "{}", slug.text);
    let id = "SELECT org_id::text FROM hekatekey_organizations WHERE slug = 'globex'";
    let org: String = sqlx::query_scalar(id).fetch_one(&world.pool).await.unwrap();
    (user_id(&me), json!(org))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_counts_and_locks_only_at_itself() {
    let lockout =
        json!({ "lockout": { "maxFailures": 4, "windowSeconds": 600, "lockSeconds": 600 } });
    let Some(world) = world_with("rp_counts_apart", lockout).await else {
        return;
    };
    world
        .set(json!({
            "bruteForceProtected": true, "failureFactor": 2, "waitIncrementSeconds": 600,
            "quickLoginCheckMilliSeconds": 0
        }))
        .await;
    let (cat, globex) = member_of_two(&world).await;
    let acme = json!(world.owner.org);
    let email = "cat@example.com";
    let path = format!("/attack-detection/brute-force/users/{cat}");

    for _ in 0..2 {
        assert_eq!(sign_in_at(&world, acme.clone(), email, "wrong").await, 401);
    }
    let status = world.admin(Method::GET, &path, Value::Null).await.body;
    assert_eq!(status["disabled"], true, "{status}");
    assert_eq!(sign_in_at(&world, acme.clone(), email, PASSWORD).await, 401);
    // Its page too, and there is no way around by another organization.
    let browser = Browser::new(&world.app);
    let (login, _) = world.authorize(&browser, "openid").await;
    let refused = browser.login(&login.page(), email, PASSWORD).await.page();
    assert!(refused.has("input[name=password]"));
    assert_eq!(
        sign_in_at(&world, globex.clone(), email, PASSWORD).await,
        200
    );

    // The deployment's count is over all of them.
    let cleared = world.admin(Method::DELETE, &path, Value::Null).await;
    assert_eq!(cleared.status, 204);
    assert_eq!(sign_in_at(&world, acme.clone(), email, PASSWORD).await, 200);
    for org in [&acme, &globex, &globex, &globex] {
        assert_eq!(sign_in_at(&world, org.clone(), email, "wrong").await, 401);
    }
    assert_eq!(sign_in_at(&world, globex, email, PASSWORD).await, 401);
    assert_eq!(sign_in_at(&world, acme, email, PASSWORD).await, 401);
    let status = world.admin(Method::GET, &path, Value::Null).await.body;
    assert_eq!(status["numFailures"], 1, "the realm's own: {status}");
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_at_the_same_time_are_counted_one_by_one() {
    let Some(world) = world("rp_parallel").await else {
        return;
    };
    world
        .set(json!({
            "bruteForceProtected": true, "failureFactor": 3, "waitIncrementSeconds": 600,
            "quickLoginCheckMilliSeconds": 0
        }))
        .await;
    create_user(&world, "ann", PASSWORD).await;
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let body = json!({ "email": "ann@example.com", "password": "wrong" });
        let request = reqwest::Client::new().post(world.app.url("/auth/login"));
        requests.spawn(send(request.json(&body)));
    }
    requests.join_all().await;
    let checked = "SELECT count(*) FROM hekatekey_audit_events WHERE event_type = 'login_failed' \
                   AND metadata ->> 'reason' = 'invalid_password'";
    assert_eq!(world.number(checked).await, 3);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_link_follows_the_policy_and_ends_only_what_a_password_locked() {
    let Some(world) = world("rp_reset_link").await else {
        return;
    };
    let ann = create_user(&world, "ann", PASSWORD).await;
    let email = "ann@example.com";
    world
        .set(json!({
            "passwordPolicy": POLICY, "bruteForceProtected": true, "failureFactor": 2,
            "waitIncrementSeconds": 600, "quickLoginCheckMilliSeconds": 0
        }))
        .await;
    let link = async || {
        let token = generate_password_reset_token();
        let hash = hash_password_reset_token(&token);
        let resets = &world.app.state.storage().password_resets;
        let hour = chrono::Duration::hours(1);
        let made = resets.create_password_reset(ann.parse().unwrap(), email, &hash, hour, None);
        made.await.unwrap();
        token
    };
    let reset = async |token: &str, password: &str| {
        let body = json!({ "token": token, "newPassword": password });
        let url = world.app.url("/auth/password/reset");
        send(reqwest::Client::new().post(url).json(&body)).await
    };
    let lock = async || {
        for _ in 0..2 {
            assert_eq!(sign_in(&world, email, "wrong").await, 401);
        }
    };
    lock().await;
    world
        .sql("UPDATE hekatekey_login_lockouts SET second_factor_failures = 4")
        .await;
    let token = link().await;
    let weak = reset(&token, "copper lantern quiet harbor").await;
    assert_eq!(weak.status, 400, "{}", weak.text);
    assert_eq!(reset(&token, GOOD).await.status, 204);
    assert_eq!(reset(&token, GOOD).await.status, 400, "once");
    assert_eq!(sign_in(&world, email, GOOD).await, 200);
    let second = "SELECT second_factor_failures::bigint FROM hekatekey_login_lockouts";
    assert_eq!(world.number(second).await, 4);

    // What an administrator has to end is still there.
    world.set(json!({ "permanentLockout": true })).await;
    lock().await;
    assert_eq!(
        reset(&link().await, "Saffron-meadow-1995").await.status,
        204
    );
    assert_eq!(sign_in(&world, email, "Saffron-meadow-1995").await, 401);

    // One link is good for a few tries.
    let token = link().await;
    for _ in 0..10 {
        assert_eq!(reset(&token, "weak").await.status, 400);
    }
    let spent = reset(&token, GOOD).await;
    assert_eq!(spent.status, 429, "{}", spent.text);
    assert!(spent.header("retry-after").is_some());
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_no_password_meets_with_anothers_is_told() {
    let Some(world) = world("rp_contradiction").await else {
        return;
    };
    member_of_two(&world).await;
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    let api = bearer(token.body["access_token"].as_str().unwrap());
    let globex = json!({ "passwordPolicy": "maxLength(16)" });
    let globex = api.put(world.app.url("/admin/realms/globex")).json(&globex);
    let globex = send(globex).await;
    assert_eq!(globex.status, 204, "{}", globex.text);
    assert_eq!(globex.header("hekatekey-without-effect"), None);
    let set = world.set(json!({ "passwordPolicy": "length(20)" })).await;
    assert_eq!(
        set.header("hekatekey-without-effect").as_deref(),
        Some("passwordPolicy (no password also meets that of realm globex)")
    );
    let set = world.set(json!({ "passwordPolicy": "length(500)" })).await;
    let told = set.header("hekatekey-without-effect").unwrap();
    assert!(told.contains("the deployment's policy"), "{told}");
    let set = world.set(json!({ "passwordPolicy": "length(14)" })).await;
    assert_eq!(set.header("hekatekey-without-effect"), None);

    // One kept before policies were in force is not shown as if it were.
    world.set(json!({ "passwordPolicy": "" })).await;
    world
        .sql(
            "INSERT INTO hekatekey_keycloak_realms (org_id, representation) \
             SELECT org_id, '{\"passwordPolicy\": \"length(40)\"}' FROM hekatekey_organizations \
             ON CONFLICT (org_id) DO UPDATE SET representation = excluded.representation",
        )
        .await;
    assert_eq!(world.realm().await.get("passwordPolicy"), None);
    world.done().await;
}

/// An organization that did not provision an account does not learn whether
/// a password is the account's.
#[tokio::test(flavor = "multi_thread")]
async fn the_password_of_a_shared_account_is_not_an_administrators() {
    let Some(world) = world("rp_shared_password").await else {
        return;
    };
    world
        .set(json!({ "passwordPolicy": "passwordHistory(3)" }))
        .await;
    let (cat, _) = member_of_two(&world).await;
    let mut answers = Vec::new();
    for password in [PASSWORD, "velvet orchard distant tide", "x"] {
        let body = json!({ "type": "password", "value": password });
        let path = format!("/users/{cat}/reset-password");
        let answer = world.admin(Method::PUT, &path, body).await;
        answers.push((answer.status, answer.text));
    }
    assert_eq!(answers[0].0, 400, "{}", answers[0].1);
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0], answers[2]);
    let kept = "SELECT count(*) FROM hekatekey_previous_passwords";
    assert_eq!(world.number(kept).await, 0);
    world.done().await;
}
