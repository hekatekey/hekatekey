//! Customizing the hosted pages over the management API: themes, custom
//! stylesheets, template overrides with contract validation, versions and
//! reset, assets, and an organization's custom domain. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oidc::*;
use testing::{isolated_pool, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";
const PNG: &[u8] =
    b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89";

#[tokio::test(flavor = "multi_thread")]
async fn an_organization_customizes_its_pages_within_the_contract() {
    let Some((pool, db)) = isolated_pool("ui_custom").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let owner = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, _) = register(&app, &owner, web_client(REDIRECT)).await;
    let scope = format!("/admin/ui/{}", owner.org);
    let http = &owner.api;

    // An asset, sniffed by content.
    let uploaded: Value = http
        .post(app.url(&format!("{scope}/assets?kind=logo")))
        .header("content-type", "text/plain")
        .body(PNG.to_vec())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uploaded["contentType"], "image/png");
    let asset_id = uploaded["assetId"].as_str().unwrap().to_string();
    let served = reqwest::get(app.url(&format!("/ui/assets/{asset_id}")))
        .await
        .unwrap();
    assert_eq!(served.headers()["content-type"], "image/png");
    assert_eq!(served.headers()["x-content-type-options"], "nosniff");
    let refused = http
        .post(app.url(&format!("{scope}/assets?kind=logo")))
        .body("<html><script>alert(1)</script></html>")
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 400);

    // A theme: colors, logo, layout, text overrides.
    let theme = http
        .put(app.url(&format!("{scope}/theme")))
        .json(&json!({
            "displayName": "Acme Cloud",
            "logoAssetId": asset_id,
            "colors": { "primary": "#e11d48" },
            "darkColors": { "primary": "#fb7185" },
            "borderRadius": 6,
            "layout": "split",
            "socialProof": "Trusted by rocket makers.",
            "text": { "en": { "login.submit": "Launch" } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        theme.status().as_u16(),
        200,
        "{}",
        theme.text().await.unwrap()
    );
    let bad_theme = http
        .put(app.url(&format!("{scope}/theme")))
        .json(&json!({ "colors": { "primary": "red" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_theme.status().as_u16(), 400);

    // A stylesheet: accepted when it only restyles, refused when it reaches out.
    let css = format!(".ws-card {{ box-shadow: none; background: url(/ui/assets/{asset_id}) }}");
    let ok = http
        .put(app.url(&format!("{scope}/css")))
        .body(css.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status().as_u16(), 200);
    for bad in [
        "@import url(https://evil.example/x.css);",
        "a{background:url(https://evil.example/p.png)}",
        "input[value^=a]{color:red}",
    ] {
        let refused = http
            .put(app.url(&format!("{scope}/css")))
            .body(bad)
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status().as_u16(), 400, "{bad}");
    }

    // The sign-in page wears all of it.
    let browser = Browser::new(&app);
    let login = browser
        .open(&Authorize::new(&client_id, REDIRECT).url(&app.base))
        .await
        .page();
    assert!(login.body.contains("Acme Cloud"));
    assert_eq!(login.text("#login-submit").as_deref(), Some("Launch"));
    assert!(login.has("body.ws-layout-split"));
    assert_eq!(
        login.attr("img.ws-logo", "src"),
        Some(format!("/ui/assets/{asset_id}"))
    );
    let sheet = login
        .html()
        .select(&scraper::Selector::parse("link[rel=stylesheet]").unwrap())
        .filter_map(|l| l.value().attr("href").map(str::to_string))
        .find(|href| href.contains("theme.css"))
        .unwrap();
    let theme_css = reqwest::get(app.url(&sheet))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(theme_css.contains("--ws-primary:#e11d48;"));
    assert!(theme_css.contains("prefers-color-scheme: dark"));
    assert!(
        theme_css.contains("box-shadow: none"),
        "the custom stylesheet is appended"
    );

    // A template override that keeps the contract is used; one that breaks
    // it is refused with the reasons.
    let good = r#"{% extends "base.html" %}{% block content %}
        <h1>Welcome to {{ theme.name }}</h1>
        <form method="post" action="{{ urls.action }}">
          <input type="hidden" name="interaction" value="{{ interaction }}">
          <input type="hidden" name="csrf" value="{{ csrf }}">
          <input name="email" type="email" value="{{ form.email or '' }}"><input name="password" type="password">
          <button id="login-submit">{{ t["login.submit"] }}</button>
        </form>{% endblock %}"#;
    let stored = http
        .put(app.url(&format!("{scope}/templates/login.html")))
        .body(good)
        .send()
        .await
        .unwrap();
    assert_eq!(
        stored.status().as_u16(),
        200,
        "{}",
        stored.text().await.unwrap()
    );
    let broken = good.replace("login-submit", "go");
    let refused = http
        .put(app.url(&format!("{scope}/templates/login.html")))
        .body(broken)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 400);
    let problems: Value = refused.json().await.unwrap();
    assert!(problems["problems"]
        .to_string()
        .contains("button#login-submit"));
    let scripted = good.replace("</form>", "</form><script>steal()</script>");
    let refused = http
        .put(app.url(&format!("{scope}/templates/login.html")))
        .body(scripted)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 400);
    let login = browser
        .open(&Authorize::new(&client_id, REDIRECT).url(&app.base))
        .await
        .page();
    assert!(login.body.contains("Welcome to Acme Cloud"));
    // The override still signs people in.
    let consent = browser.login(&login, &owner.email, PASSWORD).await.page();
    assert!(consent.has("button#consent-approve"));

    // Versions: a second version, back to the first, then reset.
    let v2 = good.replace("Welcome to", "Hello from");
    http.put(app.url(&format!("{scope}/templates/login.html")))
        .body(v2)
        .send()
        .await
        .unwrap();
    let versions: Value = http
        .get(app.url(&format!("{scope}/templates/login.html/versions")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(versions.as_array().unwrap().len(), 2);
    let restore = http
        .post(app.url(&format!("{scope}/templates/login.html/versions/1/restore")))
        .send()
        .await
        .unwrap();
    assert_eq!(restore.status().as_u16(), 204);
    let browser = Browser::new(&app);
    let login = browser
        .open(&Authorize::new(&client_id, REDIRECT).url(&app.base))
        .await
        .page();
    assert!(login.body.contains("Welcome to Acme Cloud"));
    let reset = http
        .delete(app.url(&format!("{scope}/templates/login.html")))
        .send()
        .await
        .unwrap();
    assert_eq!(reset.status().as_u16(), 204);
    let login = browser
        .open(&Authorize::new(&client_id, REDIRECT).url(&app.base))
        .await
        .page();
    assert!(
        !login.body.contains("Welcome to"),
        "the built-in template again"
    );
    // One that keeps the contract with the fixture and not with this client
    // is stored, and the built-in page is shown in its place.
    let depends = good.replace("<form", r#"{% if client.name == "Fixture App" %}<form"#);
    let depends = depends.replace("</form>", "</form>{% endif %}");
    let stored = http
        .put(app.url(&format!("{scope}/templates/login.html")))
        .body(depends)
        .send()
        .await
        .unwrap();
    assert_eq!(stored.status().as_u16(), 200);
    let other = Browser::new(&app);
    let login = other
        .open(&Authorize::new(&client_id, REDIRECT).url(&app.base))
        .await
        .page();
    assert!(!login.body.contains("Welcome to"));
    let consent = other.login(&login, &owner.email, PASSWORD).await.page();
    assert!(consent.has("button#consent-approve"));

    let preview = http
        .get(app.url(&format!("{scope}/preview/consent")))
        .send()
        .await
        .unwrap();
    assert_eq!(preview.status().as_u16(), 200);

    // Another organization's owner cannot touch this scope.
    let stranger = signup(&app, "eve@example.com", "Evil").await;
    let forbidden = stranger
        .api
        .put(app.url(&format!("{scope}/css")))
        .body("a{}")
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status().as_u16(), 403);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_domain_selects_its_organization() {
    let Some((pool, db)) = isolated_pool("ui_domain").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let owner = signup(&app, "ada@example.com", "Acme").await;
    make_operator(&app, &owner).await;
    let (client_id, _) = register(&app, &owner, web_client(REDIRECT)).await;
    let settings = owner
        .api
        .put(app.url(&format!("/admin/organizations/{}/settings", owner.org)))
        .json(
            &json!({ "customDomain": "login.acme.test", "theme": { "displayName": "Acme Login" } }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        settings.status().as_u16(),
        200,
        "{}",
        settings.text().await.unwrap()
    );
    let other = signup(&app, "bob@example.com", "Bobs").await;
    let taken = owner
        .api
        .put(app.url(&format!("/admin/organizations/{}/settings", other.org)))
        .json(&json!({ "customDomain": "login.acme.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(taken.status().as_u16(), 400, "one organization per domain");
    let taken: serde_json::Value = taken.json().await.unwrap();
    assert!(
        taken
            .to_string()
            .contains("another organization already uses this domain"),
        "{taken}"
    );
    let browser = Browser::new(&app);
    let url = Authorize::new(&client_id, REDIRECT).url(&app.base);
    let page = browser
        .http
        .get(&url)
        .header("host", "login.acme.test")
        .send()
        .await
        .unwrap();
    let location = page.headers()["location"].to_str().unwrap().to_string();
    let login = browser.get(&location).await;
    assert!(
        login.body.contains("Acme Login"),
        "the domain's organization theme"
    );
    let (elsewhere, _) = register(&app, &other, web_client(REDIRECT)).await;
    assert!(is_somebodys(&app, &elsewhere, "login.acme.test").await);
    assert!(is_somebodys(&app, &elsewhere, "Login.acme.test.:443").await);
    assert!(!is_somebodys(&app, &elsewhere, "login.other.test").await);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_theme_leaves_the_settings_written_at_the_same_time() {
    use hekatekey_identity::storage::SettingsScope;
    let Some((pool, db)) = isolated_pool("ui_theme_race").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let owner = signup(&app, "ada@example.com", "Acme").await;
    let scope = SettingsScope::Organization(owner.org.parse().unwrap());
    let store = hekatekey_postgres::storage(pool.clone()).settings;
    for round in 0..20 {
        let domain = format!("login{round}.acme.test");
        let other_writer = async {
            loop {
                let row = store.get(scope).await.unwrap();
                let version = row.as_ref().map(|row| row.version);
                let mut document = row.map_or_else(|| json!({}), |row| row.document);
                document["customDomain"] = json!(domain);
                let written = store.replace(scope, &document, version, None).await;
                if written.unwrap().is_some() {
                    break;
                }
            }
        };
        let theme = owner
            .api
            .put(app.url(&format!("/admin/ui/{}/theme", owner.org)))
            .json(&json!({ "displayName": format!("Acme {round}") }))
            .send();
        let (answer, ()) = tokio::join!(theme, other_writer);
        assert_eq!(answer.unwrap().status().as_u16(), 200);
        let kept = store.get(scope).await.unwrap().unwrap().document;
        assert_eq!(kept["theme"]["displayName"], format!("Acme {round}"));
        assert_eq!(kept["customDomain"], domain, "round {round}");
    }
    db.cleanup().await;
}

/// Organizations that shared a domain before the storage refused it: it is
/// nobody's until one is left, and their other settings can still change.
#[tokio::test(flavor = "multi_thread")]
async fn a_domain_two_organizations_had_is_nobodys_until_one_is_left() {
    let Some((pool, db)) = isolated_pool("ui_shared_domain").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let owner = signup(&app, "ada@example.com", "Acme").await;
    make_operator(&app, &owner).await;
    let other = signup(&app, "bob@example.com", "Bobs").await;
    let third = signup(&app, "eve@example.com", "Cleo").await;
    let (client_id, _) = register(&app, &third, web_client(REDIRECT)).await;
    let taken = async || is_somebodys(&app, &client_id, "Login.acme.test:443").await;
    let set = async |org: &str, settings: Value| {
        let url = app.url(&format!("/admin/organizations/{org}/settings"));
        let answer = owner.api.put(url).json(&settings).send().await.unwrap();
        answer.status().as_u16()
    };
    let named =
        |name: &str| json!({ "customDomain": "login.acme.test", "theme": { "displayName": name } });
    for (org, name) in [(&owner.org, "Acme Login"), (&other.org, "Bobs Login")] {
        let mut settings = named(name);
        settings["customDomain"] = Value::Null;
        assert_eq!(set(org, settings).await, 200);
    }
    sqlx::query(
        "UPDATE hekatekey_settings SET custom_domain_shared = true, \
             document = document || '{\"customDomain\": \"login.acme.test\"}' \
         WHERE org_id IS NOT NULL",
    )
    .execute(&pool)
    .await
    .unwrap();
    app.state.reload_settings().await.unwrap();
    assert!(!taken().await);

    // Another setting, by either API.
    assert_eq!(set(&other.org, named("Bobs Sign-in")).await, 200);
    let token: Value = owner
        .api
        .post(app.url("/auth/token"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let realm = reqwest::Client::new()
        .put(app.url(&format!("/admin/realms/{}", owner.org)))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({ "accessCodeLifespan": 120 }))
        .send()
        .await
        .unwrap();
    assert_eq!(realm.status().as_u16(), 204);
    assert!(!taken().await);

    assert_eq!(set(&other.org, json!({})).await, 200);
    assert!(taken().await);
    assert_eq!(set(&other.org, named("Bobs Login")).await, 400);
    db.cleanup().await;
}

/// Whether `host` is an organization's domain other than the client's, which
/// the client cannot serve.
async fn is_somebodys(app: &App, client_id: &str, host: &str) -> bool {
    let browser = Browser::new(app);
    let url = Authorize::new(client_id, REDIRECT).url(&app.base);
    let request = browser.http.get(&url).header("host", host);
    let answer = request.send().await.unwrap();
    let location = answer.headers()["location"].to_str().unwrap();
    let refused = location.starts_with(REDIRECT);
    assert_eq!(refused, location.contains("error=invalid_request"));
    refused
}
