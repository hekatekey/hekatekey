//! A realm's mail server, security headers, languages and name, over HTTP.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::sync::Arc;

use hekatekey_server::testing::grants::CapturingMailer;
use hekatekey_server::testing::oauth::add_member;
use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::{world, world_on, World};
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::smtp::SmtpRelay;
use hekatekey_server::testing::tls::outbound;
use hekatekey_server::testing::{isolated_pool, spawn_with_routes};
use reqwest::Method;
use serde_json::{json, Value};

const MASK: &str = "**********";

/// Have the realm send `user` a password reset email.
async fn mail(world: &World, user: &str) -> Resp {
    let path = format!("/users/{user}/execute-actions-email");
    let actions = json!(["UPDATE_PASSWORD"]);
    world.admin(Method::PUT, &path, actions).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realms_mail_goes_through_its_own_server() {
    let Some((pool, db)) = isolated_pool("rpm_mail").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let relay = SmtpRelay::start().await;
    let deployment = Arc::new(CapturingMailer::default());
    let (mailer, trusted) = (deployment.clone(), outbound(&relay.ca_der, &["localhost"]));
    let app = spawn_with_routes(
        &pool,
        json!({ "publicUrl": "https://id.example.test" }),
        |state| state.with_outbound(trusted).with_mailer(mailer),
        Default::default(),
    )
    .await;
    let world = world_on(app, pool, db).await;
    let owner = world.owner.user_id.clone();

    // Without a server of its own, the deployment's.
    let sent = mail(&world, &owner).await;
    assert_eq!(sent.status, 204, "{}", sent.text);
    assert_eq!(deployment.sent.lock().unwrap().len(), 1);

    let smtp = json!({
        "host": "localhost", "port": relay.port.to_string(), "ssl": "true", "auth": true,
        "user": "acme", "password": "relay-hunter2", "from": "id@acme.test",
        "fromDisplayName": "Acme Login", "replyTo": "help@acme.test",
        "envelopeFrom": "bounces@acme.test", "connectionTimeout": "5"
    });
    let set = world.set(json!({ "smtpServer": smtp })).await;
    assert_eq!(
        set.header("hekatekey-without-effect").as_deref(),
        Some("smtpServer.connectionTimeout")
    );
    let read = world.realm().await["smtpServer"].clone();
    assert_eq!(read["password"], MASK);
    assert_eq!(
        (&read["auth"], &read["user"]),
        (&json!("true"), &json!("acme"))
    );
    let in_clear = world
        .number(
            "SELECT (SELECT count(*) FROM hekatekey_keycloak_realms \
                     WHERE representation::text LIKE '%relay-hunter2%') \
                  + (SELECT count(*) FROM hekatekey_keycloak_realm_mail_passwords \
                     WHERE position('relay-hunter2'::bytea in ciphertext) > 0) \
                  + (SELECT count(*) FROM hekatekey_audit_events \
                     WHERE metadata::text LIKE '%relay-hunter2%')",
        )
        .await;
    assert_eq!(in_clear, 0);

    let sent = mail(&world, &owner).await;
    assert_eq!(sent.status, 204, "{}", sent.text);
    let received = relay.messages();
    assert_eq!(received.len(), 1, "{received:?}");
    // "\0acme\0relay-hunter2"
    for part in [
        "AUTH PLAIN AGFjbWUAcmVsYXktaHVudGVyMg==",
        "MAIL FROM:<bounces@acme.test>",
        "RCPT TO:<owner@example.com>",
        "From: \"Acme Login\" <id@acme.test>",
        "Reply-To: help@acme.test",
    ] {
        assert!(received[0].contains(part), "{part}: {}", received[0]);
    }

    // What is read can be written back, and changed, without the password;
    // but the password does not follow to another server.
    let mut changed = read.clone();
    changed["from"] = json!("login@acme.test");
    world.set(json!({ "smtpServer": changed })).await;
    assert_eq!(mail(&world, &owner).await.status, 204);
    assert!(relay.messages()[1].contains("From: \"Acme Login\" <login@acme.test>"));
    for (member, value) in [
        ("host", "relay.example.test"),
        ("ssl", "false"),
        ("password", ""),
        ("from", "nobody"),
        ("authType", "token"),
    ] {
        let mut wrong = changed.clone();
        wrong[member] = json!(value);
        let refused = world.admin(Method::PUT, "", json!({ "smtpServer": wrong }));
        let refused = refused.await;
        assert_eq!(refused.status, 400, "{member}: {}", refused.text);
    }
    assert_eq!(world.realm().await["smtpServer"], changed);

    // An account other organizations share gets its links from none of them.
    let (bob, me) = add_member(&world.app, &world.owner.api, "bob@example.com", "member").await;
    let other = signup(&world.app, "eve@example.com", "Other").await;
    let invited = other
        .api
        .post(world.app.url("/organizations/current/invitations"))
        .json(&json!({ "email": "bob@example.com", "role": "member" }));
    let token = send(invited).await.body["token"].clone();
    let accept = format!("/invitations/{}/accept", token.as_str().unwrap());
    let joined = send(bob.post(world.app.url(&accept)).json(&json!({}))).await;
    assert_eq!(joined.status, 200, "{}", joined.text);
    let before = deployment.sent.lock().unwrap().len();
    let bob = me["user"]["userId"].as_str().or(me["userId"].as_str());
    let bob = bob.expect("a user id").to_string();
    assert_eq!(mail(&world, &bob).await.status, 204);
    let to_bob = |text: &String| text.contains("Subject: Reset") && text.contains("bob@");
    assert!(!relay.messages().iter().any(to_bob));
    assert!(deployment.sent.lock().unwrap().len() > before);

    world.sql("DELETE FROM hekatekey_password_resets").await;
    // An address this process may not reach is an error, not a reason to
    // send as the deployment.
    let mut private = changed.clone();
    private["host"] = json!("127.0.0.1");
    private["password"] = json!("relay-hunter2");
    world.set(json!({ "smtpServer": private })).await;
    let (own, theirs) = (
        relay.messages().len(),
        deployment.sent.lock().unwrap().len(),
    );
    let refused = mail(&world, &owner).await;
    assert_eq!(refused.status, 500, "{}", refused.text);
    assert_eq!(relay.messages().len(), own);
    assert_eq!(deployment.sent.lock().unwrap().len(), theirs);

    // Taken away, with its password.
    world.set(json!({ "smtpServer": {} })).await;
    assert!(world.realm().await.get("smtpServer").is_none());
    let left = world
        .number("SELECT count(*) FROM hekatekey_keycloak_realm_mail_passwords")
        .await;
    assert_eq!(left, 0);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_operator_changes_what_a_realm_sends_and_shows() {
    let Some(world) = world("rpm_operator").await else {
        return;
    };
    world
        .set(json!({
            "smtpServer": { "host": "mail.acme.test", "from": "id@acme.test" }
        }))
        .await;
    let read = world.realm().await;
    world.sql("DELETE FROM hekatekey_platform_admins").await;
    for (body, status) in [
        // Repeating what there is changes nothing.
        (json!({ "smtpServer": read["smtpServer"] }), 204),
        (
            json!({ "browserSecurityHeaders": read["browserSecurityHeaders"] }),
            204,
        ),
        (json!({ "supportedLocales": ["pt-BR", "en"] }), 204),
        (json!({ "smtpServer": {} }), 403),
        (
            json!({ "smtpServer": { "host": "m", "from": "a@b.test" } }),
            403,
        ),
        (
            json!({ "browserSecurityHeaders": { "xFrameOptions": "SAMEORIGIN" } }),
            403,
        ),
        (json!({ "defaultLocale": "pt-BR" }), 403),
    ] {
        let answer = world.admin(Method::PUT, "", body.clone()).await;
        assert_eq!(answer.status, status, "{body}: {}", answer.text);
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realms_security_headers_are_on_its_pages() {
    let Some(world) = world("rpm_headers").await else {
        return;
    };
    let login = || async {
        let (landing, _) = world.authorize(&Browser::new(&world.app), "openid").await;
        landing.page()
    };
    let policies = |page: &Page| -> Vec<String> {
        let all = page.headers.get_all("content-security-policy");
        all.iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    };
    let page = login().await;
    assert_eq!(page.headers["x-frame-options"], "DENY");
    assert_eq!(policies(&page).len(), 1);
    assert!(policies(&page)[0].ends_with("frame-ancestors 'none'"));
    assert!(page.headers.get("strict-transport-security").is_none());

    // Keycloak's own, but for one no browser reads any more.
    let set = world
        .set(json!({ "browserSecurityHeaders": {
            "contentSecurityPolicy":
                "frame-src 'self'; frame-ancestors 'self' https://app.acme.test; object-src 'none';",
            "contentSecurityPolicyReportOnly": "default-src 'none'",
            "xFrameOptions": "", "xContentTypeOptions": "nosniff", "xRobotsTag": "none",
            "xXSSProtection": "1; mode=block",
            "strictTransportSecurity": "max-age=31536000; includeSubDomains",
            "referrerPolicy": "same-origin"
        }}))
        .await;
    assert_eq!(
        set.header("hekatekey-without-effect").as_deref(),
        Some("browserSecurityHeaders.xXSSProtection")
    );
    let page = login().await;
    let sent = policies(&page);
    assert_eq!(sent.len(), 2);
    assert!(sent[0].starts_with("default-src 'self'; script-src 'none'"));
    assert!(sent[0].ends_with("frame-ancestors 'self' https://app.acme.test"));
    assert_eq!(sent[1], "frame-src 'self'; object-src 'none'");
    assert!(page.headers.get("x-frame-options").is_none());
    for (name, value) in [
        ("content-security-policy-report-only", "default-src 'none'"),
        ("x-content-type-options", "nosniff"),
        ("x-robots-tag", "none"),
        (
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        ),
        ("referrer-policy", "same-origin"),
    ] {
        assert_eq!(page.headers.get_all(name).iter().count(), 1, "{name}");
        assert_eq!(page.headers[name], value, "{name}");
    }
    let refused = world.token(&[("grant_type", "client_credentials")]).await;
    let hsts = refused.header("strict-transport-security");
    assert_eq!(hsts.as_deref(), Some("max-age=31536000; includeSubDomains"));
    assert_eq!(refused.header("content-security-policy"), None);

    // Whatever is not the realm's keeps the deployment's.
    let elsewhere = Browser::new(&world.app).get("/device").await;
    assert_eq!(elsewhere.headers["x-frame-options"], "DENY");
    assert!(elsewhere.headers.get("strict-transport-security").is_none());
    let within = Browser::new(&world.app).get("/realms/acme/device").await;
    assert!(within.headers.get("x-frame-options").is_none());

    for (name, value) in [
        ("xRobotsTag", json!("none\r\nset-cookie: a=b")),
        ("xFrameOptions", json!("ALLOW-FROM https://app.acme.test")),
        ("referrerPolicy", json!(1)),
    ] {
        let body = json!({ "browserSecurityHeaders": { name: value } });
        assert_eq!(
            world.admin(Method::PUT, "", body).await.status,
            400,
            "{name}"
        );
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realms_pages_are_in_its_languages() {
    let Some(world) = world("rpm_languages").await else {
        return;
    };
    let shown = |accept: &'static str, more: &'static str| {
        let mut browser = Browser::new(&world.app);
        browser.accept_language = Some(accept.to_string());
        let world = &world;
        async move {
            let page = world.authorize(&browser, "openid").await.0.page();
            let page = match more {
                "" => page,
                more => browser.get(&format!("{}{more}", page.url)).await,
            };
            let links = ["lang=en", "lang=pt"]
                .iter()
                .any(|link| page.body.contains(link));
            (page.attr("html", "lang").unwrap(), links)
        }
    };
    let offered = || async {
        let url = "/realms/acme/.well-known/openid-configuration";
        let metadata = send(reqwest::Client::new().get(world.app.url(url))).await;
        metadata.body["ui_locales_supported"].clone()
    };
    assert_eq!(shown("pt", "").await, ("pt-BR".to_string(), true));
    assert_eq!(shown("de", "").await, ("en".to_string(), true));
    assert_eq!(offered().await, json!(["en", "pt-BR"]));

    let set = world
        .set(json!({
            "internationalizationEnabled": true, "supportedLocales": ["de", "en", "pt-BR"],
            "defaultLocale": "pt-BR"
        }))
        .await;
    assert_eq!(
        set.header("hekatekey-without-effect").as_deref(),
        Some("supportedLocales.de")
    );
    assert_eq!(shown("de", "").await, ("pt-BR".to_string(), true));
    assert_eq!(shown("en", "").await, ("en".to_string(), true));

    world.set(json!({ "supportedLocales": ["pt-BR"] })).await;
    assert_eq!(shown("en", "").await, ("pt-BR".to_string(), false));
    assert_eq!(shown("en", "&lang=en").await, ("pt-BR".to_string(), false));
    assert_eq!(offered().await, json!(["pt-BR"]));

    world
        .set(json!({ "internationalizationEnabled": false }))
        .await;
    assert_eq!(shown("pt", "").await, ("en".to_string(), false));
    let realm = world.realm().await;
    assert_eq!(realm["internationalizationEnabled"], false);
    assert_eq!(realm["supportedLocales"], json!(["pt-BR"]));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_is_named_as_in_keycloak() {
    let Some(world) = world("rpm_names").await else {
        return;
    };
    let named = world.set(json!({ "realm": "Acme_Corp.v2" })).await;
    assert_eq!(named.status, 204);
    let get = |path: &str| {
        let request = reqwest::Client::new().get(world.app.url(path));
        async move { send(request).await }
    };
    let metadata = get("/realms/Acme_Corp.v2/.well-known/openid-configuration").await;
    assert_eq!(metadata.status, 200, "{}", metadata.text);
    let issuer = world.app.url("/realms/Acme_Corp.v2");
    assert_eq!(metadata.body["issuer"], issuer.as_str());

    // One realm has one issuer: another case names no realm.
    for other in ["acme_corp.v2", "ACME_CORP.V2", "acme"] {
        let missing = get(&format!("/realms/{other}/.well-known/openid-configuration")).await;
        assert_eq!(missing.status, 404, "{other}");
    }
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    let api = hekatekey_server::testing::scim::bearer(token.body["access_token"].as_str().unwrap());
    let admin = |method: Method, path: &str, body: Value| {
        let request = api.request(method, world.app.url(path)).json(&body);
        async move { send(request).await }
    };
    let found = admin(Method::GET, "/admin/realms/Acme_Corp.v2", json!({})).await;
    assert_eq!(found.body["realm"], "Acme_Corp.v2", "{}", found.text);
    let missing = admin(Method::GET, "/admin/realms/acme_corp.v2", json!({})).await;
    assert_eq!(missing.status, 404);
    // Nor can two realms differ in case only.
    for (name, status) in [
        ("acme_corp.V2", 409),
        ("Master", 409),
        ("acme/corp", 400),
        (".acme", 400),
        ("_x", 201),
    ] {
        let created = admin(Method::POST, "/admin/realms", json!({ "realm": name })).await;
        assert_eq!(created.status, status, "{name}: {}", created.text);
    }
    let slug = |slug: &str| {
        let url = world.app.url("/organizations/current/slug");
        let request = world.owner.api.put(url).json(&json!({ "slug": slug }));
        async move { send(request).await }
    };
    assert_eq!(slug("Acme").await.body["slug"], "Acme");
    assert_eq!(slug("master").await.status, 400);
    world.done().await;
}
