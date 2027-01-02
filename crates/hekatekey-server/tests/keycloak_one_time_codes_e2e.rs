//! One-time codes as in Keycloak: the realm's OTP policy, and several
//! authenticator apps per user, over the sign-in, the Admin API, the Account
//! REST API and an import. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::otp::{OtpAlgorithm, OtpKind, OtpParameters};
use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

const PHONE: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const TABLET: &str = "KRSXG5DSMFZGCZDFKRSXG5DSMFZGCZDF";

/// An authenticator app, as Keycloak exports it.
fn otp(label: &str, secret: &str, data: Value) -> Value {
    let mut own = json!({
        "subType": "totp", "digits": 6, "counter": 0, "period": 30,
        "algorithm": "HmacSHA1", "secretEncoding": "BASE32",
    });
    for (name, value) in data.as_object().unwrap() {
        own[name] = value.clone();
    }
    json!({
        "type": "otp", "userLabel": label,
        "secretData": json!({ "value": secret }).to_string(),
        "credentialData": own.to_string(),
    })
}

fn email(name: &str) -> String {
    format!("{name}@example.com")
}

/// A user of the realm with [`PASSWORD`] and these authenticator apps; their
/// id.
async fn create(world: &World, name: &str, devices: &[Value]) -> String {
    let mut credentials = vec![json!({ "type": "password", "value": PASSWORD })];
    credentials.extend_from_slice(devices);
    let user = json!({
        "username": name, "email": email(name), "emailVerified": true, "enabled": true,
        "firstName": name, "lastName": "Example", "credentials": credentials,
    });
    let created = world.admin(Method::POST, "/users", user).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let location = created.header("location").unwrap();
    location.rsplit('/').next().unwrap().to_string()
}

fn phone_and_tablet() -> [Value; 2] {
    [
        otp("Phone", PHONE, json!({})),
        otp("Tablet", TABLET, json!({})),
    ]
}

/// The authenticator apps the Admin API lists, in order: id and label.
async fn listed(world: &World, user: &str) -> Vec<(String, String)> {
    let path = format!("/users/{user}/credentials");
    let all = world.admin(Method::GET, &path, Value::Null).await.body;
    let all = all.as_array().unwrap().iter();
    all.filter(|credential| credential["type"] == "otp")
        .map(|credential| {
            let text = |name: &str| credential[name].as_str().unwrap_or_default().to_string();
            (text("id"), text("userLabel"))
        })
        .collect()
}

fn labels(listed: &[(String, String)]) -> Vec<&str> {
    listed.iter().map(|(_, label)| label.as_str()).collect()
}

fn http() -> reqwest::Client {
    let client = reqwest::Client::builder().cookie_store(true);
    client.build().unwrap()
}

async fn post(world: &World, http: &reqwest::Client, path: &str, body: Value) -> Resp {
    send(http.post(world.app.url(path)).json(&body)).await
}

/// Sign in with the password and `code`, of any of the devices.
async fn sign_in(world: &World, name: &str, code: &str) -> u16 {
    sign_in_with(world, &http(), name, code).await
}

async fn sign_in_with(world: &World, http: &reqwest::Client, name: &str, code: &str) -> u16 {
    let who = json!({ "email": email(name), "password": PASSWORD });
    let asked = post(world, http, "/auth/login", who).await;
    assert_eq!(asked.status, 202, "{}", asked.text);
    let body = json!({ "challengeToken": asked.body["challengeToken"], "code": code });
    post(world, http, "/auth/mfa/verify", body).await.status
}

fn totp_at(secret: &str, at: DateTime<Utc>) -> String {
    OtpParameters::default().code_now(secret, at).unwrap()
}

/// What a code is, by how many periods from now.
fn totp(secret: &str, steps: i64) -> String {
    totp_at(secret, Utc::now() + Duration::seconds(30 * steps))
}

/// The code of a period ago is accepted for a while yet.
async fn early_in_a_period() {
    while Utc::now().timestamp() % 30 > 20 {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realms_policy_is_kept_and_wrong_ones_are_refused() {
    let Some(world) = world("otp_policy_kept").await else {
        return;
    };
    let policy = json!({
        "otpPolicyType": "hotp", "otpPolicyAlgorithm": "HmacSHA256", "otpPolicyDigits": 8,
        "otpPolicyPeriod": 60, "otpPolicyInitialCounter": 5, "otpPolicyLookAheadWindow": 3,
        "otpPolicyCodeReusable": true,
    });
    let holds = async || {
        let realm = world.realm().await;
        for (name, value) in policy.as_object().unwrap() {
            assert_eq!(&realm[name], value, "{name}");
        }
    };
    let set = world.set(policy.clone()).await;
    assert_eq!(set.status, 204, "{}", set.text);
    assert_eq!(set.header("hekatekey-without-effect"), None);
    holds().await;
    for (name, wrong) in [
        ("otpPolicyType", json!("sms")),
        ("otpPolicyAlgorithm", json!("HmacMD5")),
        ("otpPolicyDigits", json!(4)),
        ("otpPolicyPeriod", json!(0)),
        ("otpPolicyLookAheadWindow", json!(1000)),
        ("otpPolicyInitialCounter", json!(-1)),
    ] {
        let refused = world.admin(Method::PUT, "", json!({ name: wrong })).await;
        assert_eq!(refused.status, 400, "{name}: {}", refused.text);
    }
    holds().await;
    world.done().await;
}

/// A device keeps what it was enrolled with, and each counter counts once and
/// only within the window.
#[tokio::test(flavor = "multi_thread")]
async fn a_counter_based_app_follows_the_policy_it_was_enrolled_with() {
    let Some(world) = world("otp_hotp").await else {
        return;
    };
    world
        .set(json!({
            "otpPolicyType": "hotp", "otpPolicyAlgorithm": "HmacSHA256", "otpPolicyDigits": 8,
            "otpPolicyInitialCounter": 5, "otpPolicyLookAheadWindow": 3,
        }))
        .await;
    create(&world, "ann", &[]).await;
    let ann = http();
    let who = json!({ "email": email("ann"), "password": PASSWORD });
    assert_eq!(post(&world, &ann, "/auth/login", who).await.status, 200);
    let started = post(
        &world,
        &ann,
        "/auth/mfa/enroll",
        json!({ "password": PASSWORD }),
    );
    let started = started.await.body;
    let url = started["otpauthUrl"].as_str().unwrap();
    assert!(url.starts_with("otpauth://hotp/"), "{url}");
    for part in ["algorithm=SHA256", "digits=8", "counter=5"] {
        assert!(url.contains(part), "{url}");
    }
    let secret = started["secret"].as_str().unwrap();
    let parameters = OtpParameters {
        kind: OtpKind::Hotp,
        algorithm: OtpAlgorithm::Sha256,
        digits: 8,
        ..OtpParameters::default()
    };
    let code = |counter| parameters.code_at(secret, counter).unwrap();
    let confirm = |code: String| post(&world, &ann, "/auth/mfa/confirm", json!({ "code": code }));
    assert_ne!(confirm(code(4)).await.status, 200);
    let confirmed = confirm(code(5)).await;
    assert_eq!(confirmed.status, 200, "{}", confirmed.text);

    // Another policy is for who enrolls from now on.
    let now = json!({ "otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA1",
                      "otpPolicyDigits": 6 });
    assert_eq!(world.set(now).await.status, 204);
    for (counter, status) in [(5, 401), (6, 200), (6, 401), (11, 401), (9, 200), (8, 401)] {
        let signed_in = sign_in(&world, "ann", &code(counter)).await;
        assert_eq!(signed_in, status, "{counter}");
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_counts_again_only_where_the_realm_says_so() {
    let Some(world) = world("otp_reusable").await else {
        return;
    };
    create(&world, "ann", &[otp("Phone", PHONE, json!({}))]).await;
    let code = totp(PHONE, 1);
    assert_eq!(sign_in(&world, "ann", &code).await, 200);
    assert_eq!(sign_in(&world, "ann", &code).await, 401);
    world.set(json!({ "otpPolicyCodeReusable": true })).await;
    assert_eq!(sign_in(&world, "ann", &code).await, 200);
    world.set(json!({ "otpPolicyCodeReusable": false })).await;
    assert_eq!(sign_in(&world, "ann", &code).await, 401);
    world.done().await;
}

/// Beside the password, another device takes a code of one there is.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_alone_adds_no_second_app() {
    let Some(world) = world("otp_add_another").await else {
        return;
    };
    let ann = create(&world, "ann", &[otp("Phone", PHONE, json!({}))]).await;
    let api = http();
    early_in_a_period().await;
    let signed_in = sign_in_with(&world, &api, "ann", &totp(PHONE, -1)).await;
    assert_eq!(signed_in, 200);
    let enroll = |body: Value| post(&world, &api, "/auth/mfa/enroll", body);
    let refused = enroll(json!({ "password": PASSWORD })).await;
    assert!(
        (400..500).contains(&refused.status),
        "{} {}",
        refused.status,
        refused.text
    );
    let wrong = enroll(json!({ "password": PASSWORD, "code": "000000" })).await;
    assert!((400..500).contains(&wrong.status), "{}", wrong.text);
    let started = enroll(json!({ "password": PASSWORD, "code": totp(PHONE, 0) })).await;
    assert_eq!(started.status, 200, "{}", started.text);
    let secret = started.body["secret"].as_str().unwrap();

    let first = totp(secret, 0);
    let confirm = |label: Option<&str>| {
        let mut body = json!({ "code": first });
        if let Some(label) = label {
            body["label"] = json!(label);
        }
        post(&world, &api, "/auth/mfa/confirm", body)
    };
    assert_eq!(confirm(None).await.status, 400);
    assert_eq!(confirm(Some("Phone")).await.status, 409);
    let confirmed = confirm(Some("Tablet")).await;
    assert_eq!(confirmed.status, 200, "{}", confirmed.text);
    let listed = listed(&world, &ann).await;
    assert_eq!(labels(&listed), ["Phone", "Tablet"]);

    assert_eq!(sign_in(&world, "ann", &totp(PHONE, 1)).await, 200);
    assert_eq!(sign_in(&world, "ann", &totp(secret, 1)).await, 200);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_names_orders_and_removes_each_app() {
    let Some(world) = world("otp_admin").await else {
        return;
    };
    let ann = create(&world, "ann", &phone_and_tablet()).await;
    let bob = create(&world, "bob", &[otp("Phone", PHONE, json!({}))]).await;
    let of_ann = listed(&world, &ann).await;
    let (phone, tablet) = (of_ann[0].0.as_str(), of_ann[1].0.as_str());
    let of_bob = listed(&world, &bob).await[0].0.clone();

    let token = world.owner.api.post(world.app.url("/auth/token"));
    let token = send(token).await.body["access_token"].clone();
    let api = bearer(token.as_str().unwrap());
    let label = async |user: &str, credential: &str, label: &str| {
        let path = format!("/admin/realms/acme/users/{user}/credentials/{credential}/userLabel");
        let request = api.put(world.app.url(&path));
        let request = request.header("content-type", "text/plain");
        send(request.body(label.to_string())).await.status
    };
    assert_eq!(label(&ann, tablet, "Old tablet").await, 204);
    assert_eq!(label(&ann, tablet, "Phone").await, 409);
    assert_eq!(label(&ann, tablet, "  ").await, 400);
    // Of another user than the one in the path.
    assert_eq!(label(&ann, &of_bob, "Mine").await, 404);
    assert_eq!(labels(&listed(&world, &bob).await), ["Phone"]);

    let change = async |method: Method, path: String| {
        let path = format!("/users/{ann}/credentials/{path}");
        world.admin(method, &path, Value::Null).await.status
    };
    let moved = change(Method::POST, format!("{tablet}/moveToFirst")).await;
    assert_eq!(moved, 204);
    let now = listed(&world, &ann).await;
    assert_eq!(labels(&now), ["Old tablet", "Phone"]);
    let moved = change(Method::POST, format!("{tablet}/moveAfter/{phone}")).await;
    assert_eq!(moved, 204);
    assert_eq!(listed(&world, &ann).await[0].0, phone);
    let missing = change(Method::POST, format!("{of_bob}/moveToFirst")).await;
    assert_eq!(missing, 404);

    assert_eq!(change(Method::DELETE, of_bob.clone()).await, 404);
    assert_eq!(change(Method::DELETE, phone.to_string()).await, 204);
    assert_eq!(change(Method::DELETE, phone.to_string()).await, 404);
    assert_eq!(labels(&listed(&world, &ann).await), ["Old tablet"]);
    assert_eq!(sign_in(&world, "ann", &totp(PHONE, 0)).await, 401);
    assert_eq!(sign_in(&world, "ann", &totp(TABLET, 0)).await, 200);
    let has_totp = async || {
        let path = format!("/users/{ann}");
        let user = world.admin(Method::GET, &path, Value::Null).await;
        user.body["totp"].clone()
    };
    assert_eq!(has_totp().await, true);
    assert_eq!(change(Method::DELETE, tablet.to_string()).await, 204);
    assert_eq!(has_totp().await, false);

    // Nor of a user of another realm.
    let other = signup(&world.app, "eve@example.com", "Umbra").await;
    let slug = other.api.put(world.app.url("/organizations/current/slug"));
    assert_eq!(
        send(slug.json(&json!({ "slug": "umbra" }))).await.status,
        200
    );
    let token = send(other.api.post(world.app.url("/auth/token"))).await;
    let eve = bearer(token.body["access_token"].as_str().unwrap());
    for realm in ["umbra", "acme"] {
        let path = format!("/admin/realms/{realm}/users/{bob}/credentials/{of_bob}");
        let refused = send(eve.delete(world.app.url(&path))).await;
        assert!(matches!(refused.status, 403 | 404), "{}", refused.text);
    }
    assert_eq!(labels(&listed(&world, &bob).await), ["Phone"]);
    world.done().await;
}

/// The page offers the devices, and a code counts for the chosen one only.
#[tokio::test(flavor = "multi_thread")]
async fn the_sign_in_page_asks_which_app() {
    let Some(world) = world("otp_page").await else {
        return;
    };
    let ann = create(&world, "ann", &phone_and_tablet()).await;
    let tablet = listed(&world, &ann).await[1].0.clone();
    let browser = Browser::new(&world.app);
    let (login, _) = world.authorize(&browser, "openid").await;
    let asked = browser.login(&login.page(), &email("ann"), PASSWORD).await;
    let page = asked.page();
    assert!(page.has("#otp-devices"), "{}", page.body);
    assert!(page.body.contains("Tablet"), "{}", page.body);
    let code = totp(TABLET, 0);
    // The first one, when none is named.
    let wrong = browser.submit(&page, &[("code", &code)], None).await.page();
    assert!(wrong.has("#mfa-error"), "{}", wrong.body);
    let chosen = [("code", code.as_str()), ("selectedCredentialId", &tablet)];
    let mut landing = browser.submit(&wrong, &chosen, None).await;
    if let Landing::Page(page) = &landing {
        assert!(page.has("button#consent-approve"), "{}", page.body);
        landing = browser.approve(page).await;
    }
    assert!(landing.param("code").is_some());

    // One device needs no choice.
    create(&world, "bob", &[otp("Phone", PHONE, json!({}))]).await;
    let browser = Browser::new(&world.app);
    let (login, _) = world.authorize(&browser, "openid").await;
    let asked = browser.login(&login.page(), &email("bob"), PASSWORD).await;
    assert!(!asked.page().has("#otp-devices"));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_account_api_removes_an_app_after_a_second_factor_only() {
    let Some(world) = world("otp_account").await else {
        return;
    };
    let ann = create(&world, "ann", &phone_and_tablet()).await;
    let bob = create(&world, "bob", &[otp("Phone", PHONE, json!({}))]).await;
    let bobs = listed(&world, &bob).await[0].0.clone();
    let tablet = listed(&world, &ann).await[1].0.clone();

    let browser = Browser::new(&world.app);
    let (login, request) = world.authorize(&browser, "openid").await;
    let asked = browser.login(&login.page(), &email("ann"), PASSWORD).await;
    let page = asked.page();
    let code = totp(PHONE, 0);
    let mut landing = browser.submit(&page, &[("code", &code)], None).await;
    if let Landing::Page(page) = &landing {
        landing = browser.approve(page).await;
    }
    let tokens = world.redeem(&landing, &request).await;
    let api = bearer(tokens["access_token"].as_str().unwrap());
    let at = |path: &str| {
        world
            .app
            .url(&format!("/realms/acme/account/credentials{path}"))
    };
    let shown = async || {
        let all = send(api.get(at("")).header("accept", "application/json"));
        let all = all.await.body;
        let all = all.as_array().unwrap().iter();
        let otp = all.clone().find(|kind| kind["type"] == "otp").unwrap();
        otp["userCredentialMetadatas"].as_array().unwrap().clone()
    };
    assert_eq!(shown().await.len(), 2);
    let label = async |id: &str, label: &str| {
        let request = api.put(at(&format!("/{id}/label"))).json(&json!(label));
        send(request).await.status
    };
    assert_eq!(label(&tablet, "Phone").await, 409);
    assert_eq!(label(&bobs, "Mine").await, 404);
    assert_eq!(label(&tablet, "Old tablet").await, 204);

    let remove = async |id: &str| {
        let request = api.delete(at(&format!("/{id}")));
        send(request.header("accept", "application/json"))
            .await
            .status
    };
    assert_eq!(remove(&bobs).await, 404);
    let of_session = "UPDATE hekatekey_sessions SET";
    let ago = async |ago: &str| {
        let then = format!("{of_session} auth_time = now() - interval '{ago}'");
        world.sql(then).await;
    };
    ago("6 minutes").await;
    assert_eq!(remove(&tablet).await, 403);
    ago("1 second").await;
    let proved = format!("{of_session} amr = ");
    world.sql(format!("{proved}ARRAY['pwd']")).await;
    assert_eq!(remove(&tablet).await, 403);
    world.sql(format!("{proved}ARRAY['pwd','otp','mfa']")).await;
    assert_eq!(remove(&tablet).await, 204);
    assert_eq!(shown().await.len(), 1);
    assert_eq!(labels(&listed(&world, &ann).await), ["Phone"]);
    world.done().await;
}

/// Each imported app keeps its parameters and its counter.
#[tokio::test(flavor = "multi_thread")]
async fn imported_apps_go_on_as_they_were() {
    let Some(world) = world("otp_import").await else {
        return;
    };
    let of_steps = json!({ "subType": "hotp", "digits": 8, "counter": 41,
                           "algorithm": "HmacSHA512" });
    let devices = [
        otp("Token", PHONE, of_steps),
        otp("Tablet", TABLET, json!({ "period": 60 })),
    ];
    let ann = create(&world, "ann", &devices).await;
    let path = format!("/users/{ann}/credentials");
    let all = world.admin(Method::GET, &path, Value::Null).await;
    assert!(!all.text.contains(PHONE) && !all.text.contains("secretData"));
    let mut all = all.body.as_array().unwrap().iter();
    let token = all.find(|of| of["userLabel"] == "Token").unwrap();
    let data: Value = serde_json::from_str(token["credentialData"].as_str().unwrap()).unwrap();
    assert_eq!(
        (&data["subType"], &data["digits"], &data["algorithm"]),
        (&json!("hotp"), &json!(8), &json!("HmacSHA512"))
    );
    let steps = OtpParameters {
        kind: OtpKind::Hotp,
        algorithm: OtpAlgorithm::Sha512,
        digits: 8,
        ..OtpParameters::default()
    };
    let code = |counter| steps.code_at(PHONE, counter).unwrap();
    assert_eq!(sign_in(&world, "ann", &code(40)).await, 401);
    assert_eq!(sign_in(&world, "ann", &code(41)).await, 200);
    assert_eq!(sign_in(&world, "ann", &code(41)).await, 401);
    let minute = OtpParameters {
        period: 60,
        ..OtpParameters::default()
    };
    let code = minute.code_now(TABLET, Utc::now()).unwrap();
    assert_eq!(sign_in(&world, "ann", &code).await, 200);

    // What no app makes creates nobody.
    for odd in [
        json!({ "algorithm": "HmacMD5" }),
        json!({ "digits": 7 }),
        json!({ "period": 0 }),
    ] {
        let wrong = [otp("A", PHONE, odd)];
        let user = json!({ "username": "eve", "email": email("eve"), "credentials": wrong });
        let refused = world.admin(Method::POST, "/users", user).await;
        assert_eq!(refused.status, 400, "{}", refused.text);
    }
    world.done().await;
}
