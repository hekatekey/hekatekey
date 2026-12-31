//! A client of a Keycloak realm knows itself by its Keycloak `clientId`
//! only. Everything it sends under `/realms/{realm}` names it that way
//! (forms, HTTP Basic, client assertions, request objects), and so does
//! everything it gets (ID token, access token, authorization response JWT,
//! signed UserInfo, introspection). A `clientId` means one client per realm:
//! it never reaches another realm's client, and names none outside a realm.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::grants::{settings, CIBA_GRANT, DEVICE_GRANT};
use testing::oauth::{call, now, DpopKey, JWT_BEARER};
use testing::oidc::*;
use testing::{database, spawn, App};
use uuid::Uuid;

const REDIRECT: &str = "https://app.example.test/callback";
const CLIENT: &str = "acme-web";

/// `aud` is absent, one string, or an array.
fn audience_names(aud: &Value) -> Vec<&str> {
    match aud {
        Value::Null => Vec::new(),
        Value::String(one) => vec![one.as_str()],
        Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
        other => panic!("aud: {other}"),
    }
}

/// An organization whose slug is `realm`, and its owner.
async fn realm(app: &App, email: &str, realm: &str) -> User {
    let user = signup(app, email, realm).await;
    let response = user
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": realm }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    user
}

/// A client of `user`'s organization with `metadata`, known in the realm as
/// `keycloak_id`: its Hekatekey id and secret.
async fn client(
    app: &App,
    user: &User,
    keycloak_id: &str,
    metadata: Value,
) -> (String, Option<String>) {
    let (id, secret) = register(app, user, metadata).await;
    let storage = app.state.storage();
    let keycloak = storage.keycloak.as_deref().unwrap();
    let org = Uuid::parse_str(&user.org).unwrap();
    assert!(keycloak
        .set_keycloak_client_id(org, keycloak_id, &id)
        .await
        .unwrap());
    (id, secret)
}

fn merged(mut base: Value, extra: Value) -> Value {
    for (name, value) in extra.as_object().unwrap() {
        base[name] = value.clone();
    }
    base
}

fn oidc(app: &App, realm: &str) -> String {
    app.url(&format!("/realms/{realm}/protocol/openid-connect"))
}

async fn post(url: &str, basic: Option<(&str, &str)>, form: &[(&str, &str)]) -> (u16, Value) {
    let mut request = reqwest::Client::new().post(url).form(form);
    if let Some((id, secret)) = basic {
        request = request.basic_auth(id, Some(secret));
    }
    let (status, _, body) = call(request).await;
    (status, body)
}

fn sign(key: &DpopKey, claims: &Value) -> String {
    key.sign(&json!({ "alg": "ES256", "typ": "JWT" }), claims)
}

/// The request object of `request`, from `client_id` for `issuer`.
fn request_object(key: &DpopKey, request: &Authorize, client_id: &str, issuer: &str) -> String {
    let mut claims = json!({ "iss": client_id, "aud": issuer, "exp": now() + 60 });
    for (name, value) in &request.params {
        claims[name] = json!(value);
    }
    claims["client_id"] = json!(client_id);
    sign(key, &claims)
}

/// Sign in and approve where asked, until the browser is back at the client.
async fn through_the_pages(browser: &Browser, user: &User, mut landing: Landing) -> Landing {
    if let Landing::Page(page) = &landing {
        if page.has("input[name=email]") {
            landing = browser.login(page, &user.email, PASSWORD).await;
        }
    }
    if let Landing::Page(page) = &landing {
        if page.has("button#consent-approve") {
            landing = browser.approve(page).await;
        }
    }
    landing
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_signs_everything_uses_its_client_id_throughout() {
    let Some(db) = database("kc_ids_signed").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = realm(&app, "ada@example.com", "acme").await;
    let key = DpopKey::generate();
    let (internal, _) = client(
        &app,
        &user,
        CLIENT,
        merged(
            web_client(REDIRECT),
            json!({
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": key.jwks(),
                "require_signed_request_object": true,
                "authorization_signed_response_alg": "ML-DSA-65",
                "userinfo_signed_response_alg": "ML-DSA-65",
                "post_logout_redirect_uris": ["https://app.example.test/bye"],
            }),
        ),
    )
    .await;
    let base = app.url("/realms/acme");
    let oidc = oidc(&app, "acme");

    // The pushed request: a client assertion alone names the client, and
    // the object names it in `client_id` and `iss`.
    let request = Authorize::new(CLIENT, REDIRECT)
        .set("scope", "openid profile email offline_access")
        .set("prompt", "consent")
        .set("response_mode", "jwt");
    let object = request_object(&key, &request, CLIENT, &base);
    let push = |assertion: String, object: String| {
        let url = format!("{oidc}/ext/par/request");
        async move {
            post(
                &url,
                None,
                &[
                    ("client_assertion_type", JWT_BEARER),
                    ("client_assertion", &assertion),
                    ("request", &object),
                ],
            )
            .await
        }
    };
    let (status, pushed) = push(key.assertion(CLIENT, &base), object).await;
    assert_eq!(status, 201, "{pushed}");

    // Two ids of the same client in one object, or another client's id.
    for (client_id, iss) in [
        (CLIENT, internal.as_str()),
        ("other", "other"),
        (CLIENT, "x"),
    ] {
        let mut claims = json!({ "iss": iss, "aud": base, "exp": now() + 60 });
        for (name, value) in &request.params {
            claims[name] = json!(value);
        }
        claims["client_id"] = json!(client_id);
        let (status, body) = push(key.assertion(CLIENT, &base), sign(&key, &claims)).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_request_object")),
            "{client_id} {iss}: {body}"
        );
    }
    // The signature is still what authenticates the client.
    let forged = DpopKey::generate().assertion(CLIENT, &base);
    let (status, body) = push(forged, request_object(&key, &request, CLIENT, &base)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );

    let browser = Browser::new(&app);
    let front = |request_uri: &str| {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", CLIENT)
            .append_pair("request_uri", request_uri)
            .finish();
        format!("{oidc}/auth?{query}")
    };
    let landing = browser
        .open(&front(pushed["request_uri"].as_str().unwrap()))
        .await;
    let landing = through_the_pages(&browser, &user, landing).await;
    let answer = landing.param("response").expect("a JWT response");
    let answer = verify_with_jwks(&app, &answer).await;
    assert_eq!(answer["iss"], base);
    assert_eq!(answer["aud"], CLIENT, "JARM §2.1: the client's id");
    let code = answer["code"].as_str().expect("a code");

    // The code, authenticated by assertion; the endpoint URL as audience.
    let (status, tokens) = post(
        &format!("{oidc}/token"),
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
            ("client_assertion_type", JWT_BEARER),
            (
                "client_assertion",
                &key.assertion(CLIENT, &format!("{oidc}/token")),
            ),
        ],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let id_token = tokens["id_token"].as_str().unwrap();
    let id = verify_with_jwks(&app, id_token).await;
    assert_eq!(id["aud"], CLIENT);
    assert_eq!(id["azp"], CLIENT);
    let access = tokens["access_token"].as_str().unwrap();
    let at = verify_with_jwks(&app, access).await;
    assert_eq!(at["azp"], CLIENT);
    assert_eq!(at["client_id"], CLIENT);
    let aud = audience_names(&at["aud"]);
    assert!(
        !aud.iter()
            .any(|name| *name == base.as_str() || *name == CLIENT),
        "aud is the audiences the mappers add: {aud:?}"
    );
    assert!(aud.contains(&"account"), "{aud:?}");
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let rt = verify_with_jwks(&app, refresh).await;
    assert_eq!(rt["typ"], "Offline", "offline_access was granted");
    assert_eq!(rt["azp"], CLIENT);
    for token in [id_token, access] {
        let (_, claims) = decode_jwt(token);
        assert!(!claims.to_string().contains(&internal), "{claims}");
    }

    // Signed UserInfo.
    let response = reqwest::Client::new()
        .get(format!("{oidc}/userinfo"))
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let userinfo = verify_with_jwks(&app, &response.text().await.unwrap()).await;
    assert_eq!(userinfo["aud"], CLIENT);
    assert_eq!(userinfo["iss"], base);
    assert_eq!(userinfo["sub"], id["sub"]);

    // Introspection of both tokens.
    let introspect = |token: &str, accept: &'static str| {
        let request = reqwest::Client::new()
            .post(format!("{oidc}/token/introspect"))
            .header("accept", accept)
            .form(&[
                ("token", token),
                ("client_assertion_type", JWT_BEARER),
                ("client_assertion", &key.assertion(CLIENT, &base)),
            ]);
        async move { request.send().await.unwrap().text().await.unwrap() }
    };
    let info: Value = serde_json::from_str(&introspect(access, "*/*").await).unwrap();
    assert_eq!(info["active"], true, "{info}");
    assert_eq!(info["client_id"], CLIENT);
    assert_eq!(info["azp"], CLIENT);
    assert_eq!(info["username"], "ada@example.com");
    assert_eq!(info["token_type"], "Bearer");
    assert_eq!(info["typ"], "Bearer");
    let info: Value = serde_json::from_str(&introspect(refresh, "*/*").await).unwrap();
    assert_eq!(info["active"], true, "{info}");
    assert_eq!(info["client_id"], CLIENT);
    assert_eq!(info["azp"], CLIENT);
    assert_eq!(info["username"], "ada@example.com");
    assert_eq!(info["token_type"], "Offline");
    assert_eq!(info["typ"], "Offline");
    assert!(info.get("rt").is_none(), "the opaque token stays inside");
    let signed = introspect(access, "application/token-introspection+jwt").await;
    let signed = verify_with_jwks(&app, &signed).await;
    assert_eq!(signed["aud"], CLIENT);
    assert_eq!(signed["token_introspection"]["client_id"], CLIENT);
    // Nothing but `active` about a token that is not live.
    let info: Value = serde_json::from_str(&introspect("e30.e30.e30", "*/*").await).unwrap();
    assert_eq!(info, json!({ "active": false }));

    // The ID token as a hint: at the authorization endpoint ...
    let request = Authorize::new(CLIENT, REDIRECT)
        .set("prompt", "none")
        .set("id_token_hint", id_token);
    let object = request_object(&key, &request, CLIENT, &base);
    let by_value = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", CLIENT)
        .append_pair("request", &object)
        .finish();
    let landing = browser.open(&format!("{oidc}/auth?{by_value}")).await;
    assert!(landing.param("code").is_some(), "{landing:?}");
    // ... and at the end-session endpoint, alone (about someone else, which
    // is asked) or, below, with `client_id`.
    let logout = format!(
        "{oidc}/logout?id_token_hint={id_token}&post_logout_redirect_uri=https%3A%2F%2Fapp.example.test%2Fbye"
    );
    let page = browser
        .open(&format!("{logout}&logout_hint=bob%40example.com"))
        .await
        .page();
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.has("button[value=confirm]"), "{}", page.body);
    assert!(!page.body.contains("not registered"), "{}", page.body);

    // Revoked by the client it was issued to.
    let (status, _) = post(
        &format!("{oidc}/revoke"),
        None,
        &[
            ("token", access),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", &key.assertion(CLIENT, &base)),
        ],
    )
    .await;
    assert_eq!(status, 200);
    let info: Value = serde_json::from_str(&introspect(access, "*/*").await).unwrap();
    assert_eq!(info, json!({ "active": false }));
    let landing = browser.open(&format!("{logout}&client_id={CLIENT}")).await;
    assert_eq!(landing.client().0, "https://app.example.test/bye");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forms_name_the_client_by_its_client_id() {
    let Some(db) = database("kc_ids_forms").await else {
        return;
    };
    let app = spawn(&db, settings(true)).await;
    let user = realm(&app, "ada@example.com", "acme").await;
    let oidc = oidc(&app, "acme");
    let (_, secret) = client(&app, &user, CLIENT, web_client(REDIRECT)).await;
    let secret = secret.unwrap();

    // POST /auth.
    let browser = Browser::new(&app);
    let request = Authorize::new(CLIENT, REDIRECT);
    let page = browser
        .post_form(&format!("{oidc}/auth"), &request.params)
        .await;
    let landing = browser.follow(page).await;
    let landing = through_the_pages(&browser, &user, landing).await;
    let code = landing.param("code").expect("a code");
    let (status, tokens) = post(
        &format!("{oidc}/token"),
        None,
        &[
            ("client_id", CLIENT),
            ("client_secret", &secret),
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(
        decode_jwt(tokens["refresh_token"].as_str().unwrap()).1["typ"],
        "Refresh"
    );

    // PAR, by Basic and by form.
    let request = Authorize::new(CLIENT, REDIRECT);
    let mut form: Vec<(&str, &str)> = request
        .params
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let url = format!("{oidc}/ext/par/request");
    let (status, body) = post(&url, Some((CLIENT, &secret)), &form).await;
    assert_eq!(status, 201, "{body}");
    form.push(("client_secret", &secret));
    let (status, body) = post(&url, None, &form).await;
    assert_eq!(status, 201, "{body}");

    // A body that is not a form is refused, not read as one.
    let response = reqwest::Client::new()
        .post(&url)
        .basic_auth(CLIENT, Some(&secret))
        .header("content-type", "text/plain")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(&form)
                .finish(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 400);

    // The device grant, for a public client.
    client(
        &app,
        &user,
        "acme-tv",
        json!({
            "client_name": "TV",
            "token_endpoint_auth_method": "none",
            "grant_types": [DEVICE_GRANT],
            "response_types": [],
            "scope": "openid profile",
        }),
    )
    .await;
    let (status, device) = post(
        &format!("{oidc}/auth/device"),
        None,
        &[("client_id", "acme-tv"), ("scope", "openid")],
    )
    .await;
    assert_eq!(status, 200, "{device}");
    let browser = Browser::new(&app);
    let page = browser
        .open(device["verification_uri_complete"].as_str().unwrap())
        .await
        .page();
    let login = browser
        .submit(
            &page,
            &[("user_code", device["user_code"].as_str().unwrap())],
            None,
        )
        .await
        .page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    browser.approve(&consent).await;
    let (status, tokens) = post(
        &format!("{oidc}/token"),
        None,
        &[
            ("grant_type", DEVICE_GRANT),
            ("device_code", device["device_code"].as_str().unwrap()),
            ("client_id", "acme-tv"),
        ],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let id_token = tokens["id_token"].as_str().unwrap();
    assert_eq!(decode_jwt(id_token).1["aud"], "acme-tv");
    assert_eq!(decode_jwt(id_token).1["azp"], "acme-tv");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backchannel_request_names_the_client_by_its_client_id() {
    let Some(db) = database("kc_ids_ciba").await else {
        return;
    };
    let app = spawn(&db, settings(true)).await;
    let user = realm(&app, "ada@example.com", "acme").await;
    let base = app.url("/realms/acme");
    let oidc = oidc(&app, "acme");
    let url = format!("{oidc}/ext/ciba/auth");
    let ciba = |extra: Value| {
        merged(
            json!({
                "client_name": "Terminal",
                "grant_types": [CIBA_GRANT],
                "response_types": [],
                "backchannel_token_delivery_mode": "poll",
                "scope": "openid",
            }),
            extra,
        )
    };
    let (_, secret) = client(&app, &user, "acme-pos", ciba(json!({}))).await;
    let secret = secret.unwrap();
    let request = [("scope", "openid"), ("login_hint", "ada@example.com")];
    let (status, started) = post(&url, Some(("acme-pos", &secret)), &request).await;
    assert_eq!(status, 200, "{started}");
    let (_, _, approvals) = call(user.api.get(app.url("/auth/approvals"))).await;
    let approval = approvals[0]["id"].as_str().unwrap();
    let (status, _, _) = call(
        user.api
            .post(app.url(&format!("/auth/approvals/{approval}")))
            .json(&json!({ "decision": "approve" })),
    )
    .await;
    assert_eq!(status, 200);
    let (status, tokens) = post(
        &format!("{oidc}/token"),
        Some(("acme-pos", &secret)),
        &[
            ("grant_type", CIBA_GRANT),
            ("auth_req_id", started["auth_req_id"].as_str().unwrap()),
        ],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let id_token = tokens["id_token"].as_str().unwrap();
    assert_eq!(decode_jwt(id_token).1["aud"], "acme-pos");
    // Its own ID token is a hint; another client's is not.
    let hint = [("scope", "openid"), ("id_token_hint", id_token)];
    let (status, body) = post(&url, Some(("acme-pos", &secret)), &hint).await;
    assert_eq!(status, 200, "{body}");
    let (_, other) = client(&app, &user, "acme-other", ciba(json!({}))).await;
    let (status, body) = post(&url, Some(("acme-other", &other.unwrap())), &hint).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );

    // Signed: the assertion's audience is the endpoint as published.
    let key = DpopKey::generate();
    client(
        &app,
        &user,
        "acme-bank",
        ciba(json!({
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": key.jwks(),
            "backchannel_authentication_request_signing_alg": "ES256",
        })),
    )
    .await;
    let signed = |iss: &str| {
        sign(
            &key,
            &json!({
                "iss": iss, "aud": base, "iat": now(), "nbf": now(), "exp": now() + 300,
                "jti": Uuid::new_v4().to_string(),
                "scope": "openid", "login_hint": "ada@example.com",
            }),
        )
    };
    for (iss, expected) in [("acme-bank", 200), ("acme-pos", 400)] {
        let (status, body) = post(
            &url,
            None,
            &[
                ("client_assertion_type", JWT_BEARER),
                ("client_assertion", &key.assertion("acme-bank", &url)),
                ("request", &signed(iss)),
            ],
        )
        .await;
        assert_eq!(status, expected, "{iss}: {body}");
    }
    db.cleanup().await;
}

/// A client the operator lets sign in to every organization keeps its
/// Hekatekey id in another realm, where its `clientId` is someone else's.
#[tokio::test(flavor = "multi_thread")]
async fn a_shared_client_does_not_take_a_client_id_of_another_realm() {
    let Some(db) = database("kc_ids_shared").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let ada = realm(&app, "ada@example.com", "acme").await;
    let bob = realm(&app, "bob@example.com", "globex").await;
    let (shared, secret) = client(&app, &ada, CLIENT, web_client(REDIRECT)).await;
    client(&app, &bob, CLIENT, web_client(REDIRECT)).await;
    make_operator(&app, &ada).await;
    set_policy(&app, &ada, &shared, json!({ "allOrganizations": true })).await;

    let base = app.url("/realms/globex");
    let oidc = oidc(&app, "globex");
    let browser = Browser::new(&app);
    let request = Authorize::new(&shared, REDIRECT);
    let url = request
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let landing = browser.open(&url).await;
    let landing = through_the_pages(&browser, &bob, landing).await;
    let code = landing.param("code").expect("a code");
    let (status, tokens) = post(
        &format!("{oidc}/token"),
        Some((&shared, secret.as_deref().unwrap())),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let id = decode_jwt(tokens["id_token"].as_str().unwrap()).1;
    assert_eq!(id["iss"], base);
    assert_eq!(id["aud"], shared.as_str());
    let at = decode_jwt(tokens["access_token"].as_str().unwrap()).1;
    assert_eq!(at["azp"], shared.as_str());
    assert_eq!(at["client_id"], shared.as_str());
    assert!(!audience_names(&at["aud"]).contains(&CLIENT));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_id_names_the_client_of_its_own_realm_only() {
    let Some(db) = database("kc_ids_realms").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let ada = realm(&app, "ada@example.com", "acme").await;
    let bob = realm(&app, "bob@example.com", "globex").await;
    let service = json!({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "scope": "reports:read",
    });
    let (acme_id, acme_secret) = client(&app, &ada, "service", service.clone()).await;
    let (globex_id, globex_secret) = client(&app, &bob, "service", service.clone()).await;
    let (acme_secret, globex_secret) = (acme_secret.unwrap(), globex_secret.unwrap());
    assert_ne!(acme_id, globex_id);
    let acme = format!("{}/token", oidc(&app, "acme"));
    let globex = format!("{}/token", oidc(&app, "globex"));
    let grant = [("grant_type", "client_credentials")];
    let refused = |answer: (u16, Value), why: &str| {
        assert_eq!(
            (answer.0, answer.1["error"].as_str()),
            (401, Some("invalid_client")),
            "{why}: {}",
            answer.1
        );
    };

    // The same clientId in two realms: each its own secret.
    let (status, tokens) = post(&acme, Some(("service", &acme_secret)), &grant).await;
    assert_eq!(status, 200, "{tokens}");
    let at = verify_with_jwks(&app, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(at["org_id"], ada.org.as_str());
    assert_eq!(at["client_id"], "service");
    let (status, _) = post(&globex, Some(("service", &globex_secret)), &grant).await;
    assert_eq!(status, 200);
    refused(
        post(&globex, Some(("service", &acme_secret)), &grant).await,
        "the other realm's secret",
    );
    // The token of one is no token of the other, whose client has the same
    // clientId.
    let (_, info) = post(
        &format!("{globex}/introspect"),
        Some(("service", &globex_secret)),
        &[("token", tokens["access_token"].as_str().unwrap())],
    )
    .await;
    assert_eq!(info, json!({ "active": false }));

    // Assertions, with the same key registered in both realms.
    let key = DpopKey::generate();
    let signing = merged(
        service,
        json!({ "token_endpoint_auth_method": "private_key_jwt", "jwks": key.jwks() }),
    );
    let (acme_signer, _) = client(&app, &ada, "signer", signing.clone()).await;
    client(&app, &bob, "signer", signing).await;
    let asserted = |url: String, assertion: String| async move {
        post(
            &url,
            None,
            &[
                ("grant_type", "client_credentials"),
                ("client_assertion_type", JWT_BEARER),
                ("client_assertion", &assertion),
            ],
        )
        .await
    };
    let issuer = |realm: &str| app.url(&format!("/realms/{realm}"));
    for name in ["signer", acme_signer.as_str()] {
        let assertion = key.assertion(name, &issuer("acme"));
        assert_eq!(asserted(acme.clone(), assertion).await.0, 200, "{name}");
    }
    for audience in [issuer("acme"), acme.clone(), app.base.clone()] {
        refused(
            asserted(globex.clone(), key.assertion("signer", &audience)).await,
            &audience,
        );
    }
    // The other realm's client by its Hekatekey id.
    refused(
        asserted(
            globex.clone(),
            key.assertion(&acme_signer, &issuer("globex")),
        )
        .await,
        "another realm's client",
    );

    // Outside a realm a clientId says nothing about the realm, even when a
    // single one has it: the realm's endpoints are the ones to call.
    client(
        &app,
        &ada,
        "only-acme",
        json!({
            "grant_types": ["client_credentials"], "response_types": [],
            "token_endpoint_auth_method": "private_key_jwt", "jwks": key.jwks(),
        }),
    )
    .await;
    let plain = app.url("/oauth/token");
    refused(
        post(&plain, Some(("service", &acme_secret)), &grant).await,
        "plain Basic",
    );
    refused(
        asserted(plain.clone(), key.assertion("only-acme", &app.base)).await,
        "plain assertion",
    );
    let (status, _) = post(&plain, Some((&acme_id, &acme_secret)), &grant).await;
    assert_eq!(status, 200, "Hekatekey's own id works there");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_authenticates_its_own_clients_and_shared_ones() {
    let Some(db) = database("kc_ids_auth").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let ada = realm(&app, "ada@example.com", "acme").await;
    realm(&app, "bob@example.com", "globex").await;
    let (id, secret) = client(&app, &ada, CLIENT, web_client(REDIRECT)).await;
    let secret = secret.unwrap();
    let revoke = format!("{}/revoke", oidc(&app, "globex"));
    let form = [("token", "anything")];
    // As unknown there as a client that does not exist, whatever the secret.
    let (status, unknown) = post(
        &revoke,
        Some(("wsc_AAAAAAAAAAAAAAAAAAAAAA", &secret)),
        &form,
    )
    .await;
    assert_eq!(status, 401, "{unknown}");
    for presented in [secret.as_str(), "not the secret"] {
        let answer = post(&revoke, Some((&id, presented)), &form).await;
        assert_eq!(answer, (401, unknown.clone()));
    }
    make_operator(&app, &ada).await;
    set_policy(&app, &ada, &id, json!({ "allOrganizations": true })).await;
    let (status, body) = post(&revoke, Some((&id, &secret)), &form).await;
    assert_eq!(status, 200, "{body}");
    db.cleanup().await;
}
