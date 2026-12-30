//! `backchannel.logout.session.required` false omits `sid` from the Logout
//! Token. `frontchannel.logout.session.required` absent, or the word `true`
//! in any letter case, keeps `iss` and `sid` on the front-channel iframe URL
//! (`FrontChannelLogoutHandler.createFrontChannelLogoutUrl`). Any other
//! present value, including `false` and `yes`, omits both. A realm file
//! follows the same rule through `plan_import`. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use std::sync::Arc;

use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::signing_key::KeyEncryptionKey;
use hekatekey_server::clients::administrator_policy;
use hekatekey_server::settings::SettingsCache;
use hekatekey_server::testing::oidc::{
    signup, verify_with_jwks, Authorize, Browser, Page, PASSWORD,
};
use hekatekey_server::testing::realm::{world, world_reaching, World, REDIRECT};
use hekatekey_server::testing::scim::send;
use hekatekey_server::testing::tls::{Route, TestHttps};
use hekatekey_server::testing::{database, spawn_with, App, Stored, TestDb};
use hekatekey_server::HekatekeyState;

use serde_json::{json, Value};

const FC_CLIENT: &str = "fc-file";
const FC_SECRET: &str = "fc-secret-0123456789abcdef0123456789abcdef";
const WORD_CLIENT: &str = "word-file";
const WORD_SECRET: &str = "word-secret-0123456789abcdef0123456789ab";

const BACKCHANNEL_LOGOUT: &str = "http://schemas.openid.net/event/backchannel-logout";

fn error_of(body: &Value) -> String {
    body["error"]
        .as_str()
        .or_else(|| body["errorMessage"].as_str())
        .unwrap_or("no error")
        .to_string()
}

fn logout_url(app: &App, params: &[(&str, &str)]) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    format!(
        "{}/realms/acme/protocol/openid-connect/logout?{query}",
        app.base
    )
}

async fn sign_in(world: &World, browser: &Browser) -> Value {
    let (opened, request) = world.authorize(browser, "openid").await;
    assert!(
        opened.param("error").is_none(),
        "{}",
        opened.param("error").unwrap_or_default()
    );
    let after = browser
        .login(&opened.page(), "owner@example.com", PASSWORD)
        .await;
    let landing = if after.param("code").is_some() {
        after
    } else {
        let approved = browser.approve(&after.page()).await;
        assert!(
            approved.param("error").is_none(),
            "{}",
            approved.param("error").unwrap_or_default()
        );
        approved
    };
    let code = landing.param("code").expect("a code");
    let answer = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ])
        .await;
    assert_eq!(answer.status, 200, "{}", error_of(&answer.body));
    assert!(answer.body["id_token"].is_string());
    answer.body
}

async fn logout_claims(app: &App, body: &[u8]) -> Value {
    let token = form_urlencoded::parse(body)
        .find(|(name, _)| name == "logout_token")
        .map(|(_, value)| value.into_owned())
        .expect("a logout_token parameter");
    verify_with_jwks(app, &token).await
}

// req: oidc-backchannel-logout-session-required
#[tokio::test(flavor = "multi_thread")]
async fn session_required_false_omits_sid_from_the_logout_token() {
    let rp = TestHttps::start().await;
    rp.set("/logout", Route::text("", "text/plain"));
    let Some(world) = world_reaching("kc_logout_sid", json!({}), Some(&rp)).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let pointed = world
        .set_client(json!({
            "attributes": { "backchannel.logout.url": rp.url("/logout") }
        }))
        .await;
    assert_eq!(pointed.status, 204, "{}", error_of(&pointed.body));

    let kept = delivered(&world, &rp).await;
    assert_eq!(kept["events"][BACKCHANNEL_LOGOUT], json!({}));
    assert!(kept["sub"].is_string());
    assert!(
        kept["sid"].is_string(),
        "an unset session required omits sid"
    );

    let off = world
        .set_client(json!({
            "attributes": { "backchannel.logout.session.required": "false" }
        }))
        .await;
    assert_eq!(off.status, 204, "{}", error_of(&off.body));
    let warned = off.header("hekatekey-without-effect").unwrap_or_default();
    assert!(
        !warned.contains("backchannel.logout.session.required"),
        "{warned}"
    );
    let omitted = delivered(&world, &rp).await;
    assert_eq!(omitted["events"][BACKCHANNEL_LOGOUT], json!({}));
    assert!(omitted["sub"].is_string());
    assert!(
        omitted.get("sid").is_none(),
        "session required false still puts sid on the logout token"
    );

    let on = world
        .set_client(json!({
            "attributes": { "backchannel.logout.session.required": "true" }
        }))
        .await;
    assert_eq!(on.status, 204, "{}", error_of(&on.body));
    let restored = delivered(&world, &rp).await;
    assert!(restored["sub"].is_string());
    assert!(
        restored["sid"].is_string(),
        "session required true omits sid"
    );
    world.done().await;
}

fn query_names(src: &str) -> Vec<String> {
    let Some(query) = src.split_once('?').map(|(_, query)| query) else {
        return Vec::new();
    };
    let query = query.split('#').next().unwrap_or(query);
    form_urlencoded::parse(query.as_bytes())
        .map(|(name, _)| name.into_owned())
        .collect()
}

fn has_name(names: &[String], name: &str) -> bool {
    names.iter().any(|found| found == name)
}

/// Parameter names on the one front-channel iframe. The values stay out of
/// the assertion, so a failure does not print `sid`.
fn frame_query_names(page: &Page) -> Vec<String> {
    assert_eq!(page.status, 200, "the front-channel logout page");
    let frames: Vec<String> = page
        .html()
        .select(&scraper::Selector::parse("iframe").unwrap())
        .filter_map(|frame| frame.value().attr("src").map(str::to_string))
        .collect();
    assert_eq!(frames.len(), 1, "one front-channel iframe");
    query_names(&frames[0])
}

async fn front_channel_page(world: &World) -> Page {
    let browser = Browser::new(&world.app);
    let tokens = sign_in(world, &browser).await;
    let id_token = tokens["id_token"].as_str().expect("an id token");
    browser
        .get(&logout_url(
            &world.app,
            &[("id_token_hint", id_token), ("client_id", "web")],
        ))
        .await
}

// req: oidc-frontchannel-logout-session-required
#[tokio::test(flavor = "multi_thread")]
async fn session_required_false_omits_sid_from_the_front_channel_url() {
    let Some(world) = world("kc_fc_logout_sid").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let pointed = world
        .set_client(json!({
            "frontchannelLogout": true,
            "attributes": {
                "frontchannel.logout.url": "https://app.example.test/fc?tenant=1"
            }
        }))
        .await;
    assert_eq!(pointed.status, 204, "{}", error_of(&pointed.body));
    let warned = pointed
        .header("hekatekey-without-effect")
        .unwrap_or_default();
    assert!(!warned.contains("frontchannel.logout.url"), "{warned}");

    let kept = frame_query_names(&front_channel_page(&world).await);
    assert!(has_name(&kept, "tenant"), "the registered query is gone");
    assert!(
        has_name(&kept, "iss"),
        "an unset session required omits iss"
    );
    assert!(
        has_name(&kept, "sid"),
        "an unset session required omits sid"
    );

    let off = world
        .set_client(json!({
            "attributes": { "frontchannel.logout.session.required": "false" }
        }))
        .await;
    assert_eq!(off.status, 204, "{}", error_of(&off.body));
    let warned = off.header("hekatekey-without-effect").unwrap_or_default();
    assert!(
        !warned.contains("frontchannel.logout.session.required"),
        "{warned}"
    );
    let omitted = frame_query_names(&front_channel_page(&world).await);
    assert!(has_name(&omitted, "tenant"), "the registered query is gone");
    assert!(
        !has_name(&omitted, "sid"),
        "session required false still puts sid on the front-channel url"
    );
    assert!(
        !has_name(&omitted, "iss"),
        "session required false still puts iss on the front-channel url"
    );

    let on = world
        .set_client(json!({
            "attributes": { "frontchannel.logout.session.required": "true" }
        }))
        .await;
    assert_eq!(on.status, 204, "{}", error_of(&on.body));
    let restored = frame_query_names(&front_channel_page(&world).await);
    assert!(
        has_name(&restored, "tenant") && has_name(&restored, "iss") && has_name(&restored, "sid"),
        "session required true omits iss or sid"
    );
    world.done().await;
}

// req: oidc-frontchannel-logout-session-required-case
#[tokio::test(flavor = "multi_thread")]
async fn false_in_any_case_omits_sid_from_the_front_channel_url() {
    let Some(world) = world("kc_fc_case").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let pointed = world
        .set_client(json!({
            "frontchannelLogout": true,
            "attributes": {
                "frontchannel.logout.url": "https://app.example.test/fc?tenant=1"
            }
        }))
        .await;
    assert_eq!(pointed.status, 204, "{}", error_of(&pointed.body));

    // Keycloak `isFrontChannelLogoutSessionRequired`: absent stays on, and
    // every other value is `Boolean.parseBoolean` (only the word true).
    let off = world
        .set_client(json!({
            "attributes": { "frontchannel.logout.session.required": "FALSE" }
        }))
        .await;
    assert_eq!(off.status, 204, "{}", error_of(&off.body));
    let omitted = frame_query_names(&front_channel_page(&world).await);
    assert!(has_name(&omitted, "tenant"), "the registered query is gone");
    assert!(
        !has_name(&omitted, "sid"),
        "session required FALSE still puts sid on the front-channel url"
    );
    assert!(
        !has_name(&omitted, "iss"),
        "session required FALSE still puts iss on the front-channel url"
    );

    let yes = world
        .set_client(json!({
            "attributes": { "frontchannel.logout.session.required": "yes" }
        }))
        .await;
    assert_eq!(yes.status, 204, "{}", error_of(&yes.body));
    let still = frame_query_names(&front_channel_page(&world).await);
    assert!(has_name(&still, "tenant"), "the registered query is gone");
    assert!(
        !has_name(&still, "sid") && !has_name(&still, "iss"),
        "session required yes still puts iss or sid on the front-channel url"
    );

    let on = world
        .set_client(json!({
            "attributes": { "frontchannel.logout.session.required": "TRUE" }
        }))
        .await;
    assert_eq!(on.status, 204, "{}", error_of(&on.body));
    let restored = frame_query_names(&front_channel_page(&world).await);
    assert!(
        has_name(&restored, "tenant") && has_name(&restored, "iss") && has_name(&restored, "sid"),
        "session required TRUE omits iss or sid"
    );
    world.done().await;
}

struct FileRealm {
    db: TestDb,
    app: App,
    kek: Arc<KeyEncryptionKey>,
}

async fn file_realm(label: &str) -> Option<FileRealm> {
    let Some(db) = database(label).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return None;
    };
    let root = RootKey::generate();
    let kek = Arc::new(root.key_encryption_key());
    let app = spawn_with(&db, json!({}), None, Some(root)).await;
    let owner = signup(&app, "owner@example.com", "Acme").await;
    let slug = send(
        owner
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "acme" })),
    )
    .await;
    assert_eq!(slug.status, 200, "slug");
    Some(FileRealm { db, app, kek })
}

/// [`file_realm`] that can deliver a Logout Token to `rp`.
async fn file_realm_reaching(label: &str, rp: &TestHttps) -> Option<FileRealm> {
    let Some(db) = database(label).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return None;
    };
    let root = RootKey::generate();
    let kek = Arc::new(root.key_encryption_key());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("local addr"));
    hekatekey_server::testing::store_settings(
        &db,
        &hekatekey_server::testing::merged_settings(&base, &json!({})),
    )
    .await;
    let state = HekatekeyState::with_storage(db.storage()).with_outbound(rp.outbound());
    state.install_root_key(&root);
    let app = hekatekey_server::testing::serve(state, listener, base);
    let owner = signup(&app, "owner@example.com", "Acme").await;
    let slug = send(
        owner
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "acme" })),
    )
    .await;
    assert_eq!(slug.status, 200, "slug");
    Some(FileRealm { db, app, kek })
}

fn word_attributes(pairs: &[(&str, &str)]) -> serde_json::Map<String, Value> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_string(), json!(value)))
        .collect()
}

/// Realm-file import of `word-file`. Re-import replaces the client metadata.
async fn import_logout_file(realm: &FileRealm, attributes: serde_json::Map<String, Value>) {
    let export = json!({
        "realm": "acme",
        "clients": [{
            "clientId": WORD_CLIENT,
            "enabled": true,
            "publicClient": false,
            "protocol": "openid-connect",
            "secret": WORD_SECRET,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": true,
            "implicitFlowEnabled": false,
            "directAccessGrantsEnabled": false,
            "serviceAccountsEnabled": false,
            "consentRequired": false,
            "frontchannelLogout": false,
            "redirectUris": [REDIRECT],
            "attributes": attributes,
        }],
    });
    let parsed = parse_realm_export(export.to_string().as_bytes()).expect("realm file");
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut || {
        "generated".to_string()
    });
    assert!(
        plan.clients
            .iter()
            .any(|client| client.keycloak_client_id == WORD_CLIENT),
        "the realm file keeps the client"
    );
    let snapshot = SettingsCache::with_storage(&realm.db.storage())
        .snapshot()
        .await
        .expect("settings");
    let policy = administrator_policy(&snapshot.global());
    let run = ImportRun {
        kek: Some(Arc::clone(&realm.kek)),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let importer = realm
        .db
        .storage()
        .keycloak_importer
        .clone()
        .expect("importer");
    let summary = importer.import(&plan, &policy, &run).await.expect("import");
    assert!(
        summary.clients_created + summary.clients_updated >= 1,
        "the client was not imported"
    );
}

async fn imported_tokens(realm: &FileRealm) -> (Browser, Value) {
    let browser = Browser::new(&realm.app);
    let request = Authorize::new(WORD_CLIENT, REDIRECT);
    let url = request
        .url(&realm.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let opened = browser.open(&url).await;
    assert!(
        opened.param("error").is_none(),
        "{}",
        opened.param("error").unwrap_or_default()
    );
    let after = browser
        .login(&opened.page(), "owner@example.com", PASSWORD)
        .await;
    let landing = if after.param("code").is_some() {
        after
    } else {
        let approved = browser.approve(&after.page()).await;
        assert!(
            approved.param("error").is_none(),
            "{}",
            approved.param("error").unwrap_or_default()
        );
        approved
    };
    let code = landing.param("code").expect("a code");
    let answer = send(
        reqwest::Client::new()
            .post(realm.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(WORD_CLIENT, Some(WORD_SECRET))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", request.verifier.as_deref().unwrap()),
            ]),
    )
    .await;
    assert_eq!(answer.status, 200, "{}", error_of(&answer.body));
    (browser, answer.body)
}

async fn imported_logout(realm: &FileRealm, state: &str) -> Page {
    let (browser, tokens) = imported_tokens(realm).await;
    let id_token = tokens["id_token"].as_str().expect("an id token");
    browser
        .get(&logout_url(
            &realm.app,
            &[
                ("id_token_hint", id_token),
                ("client_id", WORD_CLIENT),
                ("post_logout_redirect_uri", REDIRECT),
                ("state", state),
            ],
        ))
        .await
}

async fn imported_logout_claims(realm: &FileRealm, rp: &TestHttps) -> Value {
    let before = rp.requests("/logout").len();
    let (browser, tokens) = imported_tokens(realm).await;
    let id_token = tokens["id_token"].as_str().expect("an id token");
    let page = browser
        .get(&logout_url(
            &realm.app,
            &[("id_token_hint", id_token), ("client_id", WORD_CLIENT)],
        ))
        .await;
    assert_eq!(page.status, 200, "the browser session ended");
    let report = realm.app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(report.delivered, 1, "the logout token was delivered");
    let requests = rp.requests("/logout");
    assert_eq!(requests.len(), before + 1, "one new logout request");
    logout_claims(&realm.app, &requests[before].1).await
}

/// The realm-file path (`plan_import` and the storage importer), not partial
/// import. `session` is the raw attribute; absent leaves it out.
async fn import_frontchannel_file(realm: &FileRealm, session: Option<&str>) {
    let mut attributes = serde_json::Map::new();
    attributes.insert(
        "frontchannel.logout.url".into(),
        json!("https://app.example.test/fc?tenant=1"),
    );
    if let Some(session) = session {
        attributes.insert(
            "frontchannel.logout.session.required".into(),
            json!(session),
        );
    }
    let export = json!({
        "realm": "acme",
        "clients": [{
            "clientId": FC_CLIENT,
            "enabled": true,
            "publicClient": false,
            "protocol": "openid-connect",
            "secret": FC_SECRET,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": true,
            "implicitFlowEnabled": false,
            "directAccessGrantsEnabled": false,
            "serviceAccountsEnabled": false,
            "consentRequired": false,
            "frontchannelLogout": true,
            "redirectUris": [REDIRECT],
            "attributes": attributes,
        }],
    });
    let parsed = parse_realm_export(export.to_string().as_bytes()).expect("realm file");
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut || {
        "generated".to_string()
    });
    assert!(
        plan.clients
            .iter()
            .any(|client| client.keycloak_client_id == FC_CLIENT),
        "the realm file keeps the client"
    );
    let snapshot = SettingsCache::with_storage(&realm.db.storage())
        .snapshot()
        .await
        .expect("settings");
    let policy = administrator_policy(&snapshot.global());
    let run = ImportRun {
        kek: Some(Arc::clone(&realm.kek)),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let importer = realm
        .db
        .storage()
        .keycloak_importer
        .clone()
        .expect("importer");
    let summary = importer.import(&plan, &policy, &run).await.expect("import");
    assert!(
        summary.clients_created + summary.clients_updated >= 1,
        "the client was not imported"
    );
}

async fn imported_front_channel_page(realm: &FileRealm) -> Page {
    let browser = Browser::new(&realm.app);
    let request = Authorize::new(FC_CLIENT, REDIRECT);
    let url = request
        .url(&realm.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let opened = browser.open(&url).await;
    assert!(
        opened.param("error").is_none(),
        "{}",
        opened.param("error").unwrap_or_default()
    );
    let after = browser
        .login(&opened.page(), "owner@example.com", PASSWORD)
        .await;
    let landing = if after.param("code").is_some() {
        after
    } else {
        let approved = browser.approve(&after.page()).await;
        assert!(
            approved.param("error").is_none(),
            "{}",
            approved.param("error").unwrap_or_default()
        );
        approved
    };
    let code = landing.param("code").expect("a code");
    let answer = send(
        reqwest::Client::new()
            .post(realm.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(FC_CLIENT, Some(FC_SECRET))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", request.verifier.as_deref().unwrap()),
            ]),
    )
    .await;
    assert_eq!(answer.status, 200, "{}", error_of(&answer.body));
    let id_token = answer.body["id_token"].as_str().expect("an id token");
    browser
        .get(&logout_url(
            &realm.app,
            &[("id_token_hint", id_token), ("client_id", FC_CLIENT)],
        ))
        .await
}

// req: oidc-frontchannel-logout-session-import
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_false_omits_sid_from_the_front_channel_url() {
    let Some(realm) = file_realm("kc_fc_file").await else {
        return;
    };
    // `plan_import` stores the session as required whenever the URL is set.
    // Keycloak omits iss and sid for any value other than the word true.
    import_frontchannel_file(&realm, Some("false")).await;
    let omitted = frame_query_names(&imported_front_channel_page(&realm).await);
    assert!(has_name(&omitted, "tenant"), "the imported query is gone");
    assert!(
        !has_name(&omitted, "sid"),
        "an imported false still puts sid on the front-channel url"
    );
    assert!(
        !has_name(&omitted, "iss"),
        "an imported false still puts iss on the front-channel url"
    );

    import_frontchannel_file(&realm, Some("FALSE")).await;
    let upper = frame_query_names(&imported_front_channel_page(&realm).await);
    assert!(has_name(&upper, "tenant"), "the imported query is gone");
    assert!(
        !has_name(&upper, "sid") && !has_name(&upper, "iss"),
        "an imported FALSE still puts iss or sid on the front-channel url"
    );

    import_frontchannel_file(&realm, Some("yes")).await;
    let yes = frame_query_names(&imported_front_channel_page(&realm).await);
    assert!(has_name(&yes, "tenant"), "the imported query is gone");
    assert!(
        !has_name(&yes, "sid") && !has_name(&yes, "iss"),
        "an imported yes still puts iss or sid on the front-channel url"
    );

    import_frontchannel_file(&realm, Some("TRUE")).await;
    let on = frame_query_names(&imported_front_channel_page(&realm).await);
    assert!(
        has_name(&on, "tenant") && has_name(&on, "iss") && has_name(&on, "sid"),
        "an imported TRUE omits iss or sid"
    );

    import_frontchannel_file(&realm, None).await;
    let kept = frame_query_names(&imported_front_channel_page(&realm).await);
    assert!(
        has_name(&kept, "tenant") && has_name(&kept, "iss") && has_name(&kept, "sid"),
        "an imported client with no session attribute omits iss or sid"
    );
    realm.db.cleanup().await;
}

async fn delivered(world: &World, rp: &TestHttps) -> Value {
    let before = rp.requests("/logout").len();
    let browser = Browser::new(&world.app);
    let tokens = sign_in(world, &browser).await;
    let id_token = tokens["id_token"].as_str().expect("an id token");
    let page = browser
        .get(&logout_url(
            &world.app,
            &[("id_token_hint", id_token), ("client_id", "web")],
        ))
        .await;
    assert_eq!(page.status, 200, "the browser session ended");
    let report = world.app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(report.delivered, 1, "the logout token was delivered");
    let requests = rp.requests("/logout");
    assert_eq!(requests.len(), before + 1, "one new logout request");
    logout_claims(&world.app, &requests[before].1).await
}

// req: keycloak-logout-confirmation-import
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_true_in_any_case_asks_for_logout_confirmation() {
    let Some(realm) = file_realm("kc_imp_confirm").await else {
        return;
    };
    // Keycloak `isLogoutConfirmationEnabled` is `Boolean.parseBoolean`.
    // Only the word true, any case, keeps the person on the signed-out page.
    import_logout_file(
        &realm,
        word_attributes(&[
            ("post.logout.redirect.uris", REDIRECT),
            ("logout.confirmation.enabled", "TRUE"),
        ]),
    )
    .await;
    let page = imported_logout(&realm, "stay").await;
    assert_eq!(page.status, 200, "an imported TRUE still redirects");
    assert!(
        page.location().is_none(),
        "an imported TRUE still redirects"
    );
    let href = page
        .attr("#logout-continue", "href")
        .expect("a continue link");
    assert!(
        href.starts_with(REDIRECT) && href.contains("state=stay"),
        "the continue link drops the post-logout uri or state"
    );

    import_logout_file(
        &realm,
        word_attributes(&[
            ("post.logout.redirect.uris", REDIRECT),
            ("logout.confirmation.enabled", "true"),
        ]),
    )
    .await;
    let lower = imported_logout(&realm, "lower").await;
    assert_eq!(lower.status, 200, "an imported true redirects");

    for word in ["FALSE", "yes", " true "] {
        import_logout_file(
            &realm,
            word_attributes(&[
                ("post.logout.redirect.uris", REDIRECT),
                ("logout.confirmation.enabled", word),
            ]),
        )
        .await;
        let gone = imported_logout(&realm, "go").await;
        assert_eq!(gone.status, 303, "an imported {word} stays on the page");
        let location = gone.location().expect("a post-logout redirect");
        assert!(
            location.starts_with(REDIRECT) && location.contains("state=go"),
            "an imported {word} drops the post-logout uri or state"
        );
    }
    realm.db.cleanup().await;
}

// req: keycloak-backchannel-logout-session-import
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_false_in_any_case_omits_sid_from_the_logout_token() {
    let rp = TestHttps::start().await;
    rp.set("/logout", Route::text("", "text/plain"));
    let Some(realm) = file_realm_reaching("kc_imp_bcsid", &rp).await else {
        return;
    };
    let url = rp.url("/logout");
    // Keycloak `isBackchannelLogoutSessionRequired` is `Boolean.parseBoolean`.
    // Absent is off. Only the word true, any case, keeps sid.
    import_logout_file(
        &realm,
        word_attributes(&[
            ("backchannel.logout.url", &url),
            ("backchannel.logout.session.required", "FALSE"),
        ]),
    )
    .await;
    let omitted = imported_logout_claims(&realm, &rp).await;
    assert!(omitted["sub"].is_string());
    assert!(
        omitted.get("sid").is_none(),
        "an imported FALSE still puts sid on the logout token"
    );

    import_logout_file(
        &realm,
        word_attributes(&[
            ("backchannel.logout.url", &url),
            ("backchannel.logout.session.required", "yes"),
        ]),
    )
    .await;
    let yes = imported_logout_claims(&realm, &rp).await;
    assert!(
        yes.get("sid").is_none(),
        "an imported yes still puts sid on the logout token"
    );

    import_logout_file(&realm, word_attributes(&[("backchannel.logout.url", &url)])).await;
    let absent = imported_logout_claims(&realm, &rp).await;
    assert!(
        absent.get("sid").is_none(),
        "an imported client with no session attribute still puts sid on the logout token"
    );

    import_logout_file(
        &realm,
        word_attributes(&[
            ("backchannel.logout.url", &url),
            ("backchannel.logout.session.required", "TRUE"),
        ]),
    )
    .await;
    let kept = imported_logout_claims(&realm, &rp).await;
    assert!(
        kept["sid"].is_string(),
        "an imported TRUE omits sid from the logout token"
    );
    realm.db.cleanup().await;
}

// req: keycloak-backchannel-logout-revoke-offline-import
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_true_in_any_case_adds_the_revoke_offline_event() {
    let rp = TestHttps::start().await;
    rp.set("/logout", Route::text("", "text/plain"));
    let Some(realm) = file_realm_reaching("kc_imp_revoke", &rp).await else {
        return;
    };
    let url = rp.url("/logout");
    // Keycloak `getBackchannelLogoutRevokeOfflineTokens` is `Boolean.parseBoolean`.
    import_logout_file(
        &realm,
        word_attributes(&[
            ("backchannel.logout.url", &url),
            ("backchannel.logout.revoke.offline.tokens", "TRUE"),
        ]),
    )
    .await;
    let on = imported_logout_claims(&realm, &rp).await;
    assert_eq!(on["events"][BACKCHANNEL_LOGOUT], json!({}));
    assert_eq!(
        on["events"]["revoke_offline_access"],
        json!(true),
        "an imported TRUE omits revoke_offline_access"
    );

    import_logout_file(
        &realm,
        word_attributes(&[
            ("backchannel.logout.url", &url),
            ("backchannel.logout.revoke.offline.tokens", "yes"),
        ]),
    )
    .await;
    let yes = imported_logout_claims(&realm, &rp).await;
    assert!(
        yes["events"].get("revoke_offline_access").is_none(),
        "an imported yes adds revoke_offline_access"
    );

    import_logout_file(
        &realm,
        word_attributes(&[
            ("backchannel.logout.url", &url),
            ("backchannel.logout.revoke.offline.tokens", " true "),
        ]),
    )
    .await;
    let padded = imported_logout_claims(&realm, &rp).await;
    assert!(
        padded["events"].get("revoke_offline_access").is_none(),
        "an imported padded word adds revoke_offline_access"
    );
    realm.db.cleanup().await;
}
