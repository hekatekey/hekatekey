//! The Keycloak-compatible realm routes over real HTTP: an application
//! configured for Keycloak (`{host}/realms/{realm}`) signs in, refreshes,
//! introspects, reads UserInfo and logs out the way Keycloak's clients do,
//! and a token of one realm is refused under another.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oidc::*;
use testing::{isolated_pool, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";

/// An owner of an organization with slug `realm`, and a confidential client.
async fn realm(app: &App, email: &str, realm: &str) -> (User, String, String) {
    let user = signup(app, email, realm).await;
    let response = user
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": realm }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let (client_id, secret) = register(app, &user, web_client(REDIRECT)).await;
    (user, client_id, secret.unwrap())
}

fn realm_url(app: &App, realm: &str) -> String {
    app.url(&format!("/realms/{realm}"))
}

/// `aud` is absent, one string, or an array.
fn audience_names(aud: &Value) -> Vec<&str> {
    match aud {
        Value::Null => Vec::new(),
        Value::String(one) => vec![one.as_str()],
        Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
        other => panic!("aud: {other}"),
    }
}

async fn post(url: &str, client: (&str, &str), form: &[(&str, &str)]) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(url)
        .basic_auth(client.0, Some(client.1))
        .form(form)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

/// Sign in through the hosted pages under `realm`; the token response.
async fn sign_in(app: &App, realm: &str, user: &User, client_id: &str, secret: &str) -> Value {
    let scope = "openid profile email";
    sign_in_for(app, realm, user, client_id, secret, scope).await
}

async fn sign_in_for(
    app: &App,
    realm: &str,
    user: &User,
    client_id: &str,
    secret: &str,
    scope: &str,
) -> Value {
    let base = realm_url(app, realm);
    let browser = Browser::new(app);
    let request = Authorize::new(client_id, REDIRECT)
        .set("scope", scope)
        .set("prompt", "consent");
    let url = request
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    assert!(
        login.url.starts_with(&format!("{base}/login?interaction=")),
        "the hosted pages stay under the realm: {}",
        login.url
    );
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    assert_eq!(
        landing.param("iss"),
        Some(base.clone()),
        "RFC 9207 iss is the realm"
    );
    let code = landing.param("code").expect("a code");
    let (status, tokens) = post(
        &format!("{base}/protocol/openid-connect/token"),
        (client_id, secret),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    tokens
}

// req: keycloak-oidc-discovery, keycloak-oidc-code-flow, keycloak-claims
#[tokio::test(flavor = "multi_thread")]
async fn a_keycloak_client_signs_in_refreshes_introspects_and_logs_out() {
    let Some((pool, _db)) = isolated_pool("kc_oidc_flow").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    let base = realm_url(&app, "acme");
    let oidc = format!("{base}/protocol/openid-connect");

    // Discovery: the realm is the issuer, every endpoint under it.
    let discovery: Value = reqwest::get(format!("{base}/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(discovery["issuer"], base);
    for (field, path) in [
        ("authorization_endpoint", "auth"),
        ("token_endpoint", "token"),
        ("userinfo_endpoint", "userinfo"),
        ("jwks_uri", "certs"),
        ("end_session_endpoint", "logout"),
        ("revocation_endpoint", "revoke"),
        ("introspection_endpoint", "token/introspect"),
    ] {
        assert_eq!(discovery[field], format!("{oidc}/{path}"), "{field}");
    }
    let metadata: Value = reqwest::get(format!("{base}/.well-known/oauth-authorization-server"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["token_endpoint"], format!("{oidc}/token"));

    // The realm's public information.
    let info: Value = reqwest::get(&base).await.unwrap().json().await.unwrap();
    assert_eq!(info["realm"], "acme");
    assert_eq!(info["token-service"], oidc);
    assert!(info["public_key"]
        .as_str()
        .is_some_and(|k| k.starts_with("MII")));

    let tokens = sign_in(&app, "acme", &user, &client_id, &secret).await;
    assert_eq!(tokens["token_type"], "Bearer");
    assert!(tokens["refresh_expires_in"].as_i64().unwrap() > 0);
    assert_eq!(tokens["not-before-policy"], 0);
    let access = tokens["access_token"].as_str().unwrap();
    let at = verify_with_jwks(&app, access).await;
    assert_eq!(at["iss"], base);
    assert_eq!(at["typ"], "Bearer");
    assert_eq!(at["azp"], client_id.as_str());
    assert_eq!(at["client_id"], client_id.as_str());
    let aud = audience_names(&at["aud"]);
    assert!(
        !aud.iter()
            .any(|name| *name == base.as_str() || *name == client_id),
        "aud is the audiences the mappers add: {aud:?}"
    );
    assert!(
        aud.contains(&"account"),
        "the roles scope resolves the account client: {aud:?}"
    );
    assert_eq!(at["preferred_username"], "ada@example.com");
    assert_eq!(at["email"], "ada@example.com");
    assert_eq!(
        at["realm_access"]["roles"],
        json!([
            "owner",
            "default-roles-acme",
            "offline_access",
            "uma_authorization"
        ])
    );
    assert!(at["resource_access"]["account"]["roles"]
        .as_array()
        .unwrap()
        .contains(&json!("view-profile")));
    assert!(at["sid"].is_string());

    let id = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(id["iss"], base);
    assert_eq!(id["typ"], "ID");
    assert!(id["jti"].is_string());
    assert_eq!(
        id["email"], "ada@example.com",
        "the email scope's claims, as Keycloak"
    );
    assert_eq!(id["azp"], client_id.as_str());
    assert_eq!(id["preferred_username"], "ada@example.com");
    assert_eq!(tokens["session_state"], id["sid"]);

    let refresh = tokens["refresh_token"].as_str().unwrap();
    let rt = verify_with_jwks(&app, refresh).await;
    assert_eq!(rt["typ"], "Refresh");
    assert_eq!(rt["iss"], base);
    assert_eq!(rt["sid"], at["sid"]);

    // UserInfo.
    let userinfo: Value = reqwest::Client::new()
        .get(format!("{oidc}/userinfo"))
        .bearer_auth(access)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(userinfo["sub"], user.user_id.as_str());
    assert_eq!(userinfo["preferred_username"], "ada@example.com");

    // Introspection answers with the token's claims, as Keycloak does.
    let (status, active) = post(
        &format!("{oidc}/token/introspect"),
        (&client_id, &secret),
        &[("token", access)],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(active["active"], true);
    assert_eq!(active["username"], "ada@example.com");
    assert_eq!(active["realm_access"], at["realm_access"]);
    let (_, refresh_info) = post(
        &format!("{oidc}/token/introspect"),
        (&client_id, &secret),
        &[("token", refresh), ("token_type_hint", "refresh_token")],
    )
    .await;
    assert_eq!(refresh_info["active"], true, "{refresh_info}");

    // Refresh with the wrapped refresh token.
    let (status, refreshed) = post(
        &format!("{oidc}/token"),
        (&client_id, &secret),
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert_eq!(status, 200, "{refreshed}");
    let at2 = verify_with_jwks(&app, refreshed["access_token"].as_str().unwrap()).await;
    assert_eq!(at2["iss"], base);
    assert_eq!(at2["realm_access"], at["realm_access"]);
    let refresh2 = refreshed["refresh_token"].as_str().unwrap().to_string();

    // RP-initiated logout with id_token_hint under the realm.
    let page = Browser::new(&app)
        .get(&format!(
            "{oidc}/logout?id_token_hint={}",
            refreshed["id_token"]
                .as_str()
                .unwrap_or(tokens["id_token"].as_str().unwrap())
        ))
        .await;
    assert!(page.status < 500, "{} {}", page.status, page.body);

    // Back-channel logout (python-keycloak's `logout(refresh_token)`): 204,
    // and the session is over.
    let response = reqwest::Client::new()
        .post(format!("{oidc}/logout"))
        .basic_auth(&client_id, Some(&secret))
        .form(&[("refresh_token", refresh2.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 204);
    let (status, after) = post(
        &format!("{oidc}/token"),
        (&client_id, &secret),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh2),
        ],
    )
    .await;
    assert_eq!(status, 400, "{after}");
    assert_eq!(after["error"], "invalid_grant");
}

/// An offline refresh token says so in `typ`, as Keycloak's do
/// (`TokenUtil.TOKEN_TYPE_OFFLINE`), and works like the others.
#[tokio::test(flavor = "multi_thread")]
async fn an_offline_refresh_token_has_keycloaks_type() {
    let Some((pool, _db)) = isolated_pool("kc_oidc_offline").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    let client = (client_id.as_str(), secret.as_str());
    let oidc = format!("{}/protocol/openid-connect", realm_url(&app, "acme"));
    for (scope, typ) in [("openid offline_access", "Offline"), ("openid", "Refresh")] {
        let tokens = sign_in_for(&app, "acme", &user, &client_id, &secret, scope).await;
        let mut refresh = tokens["refresh_token"].as_str().unwrap().to_string();
        for _ in 0..2 {
            assert_eq!(verify_with_jwks(&app, &refresh).await["typ"], typ);
            let (_, info) = post(
                &format!("{oidc}/token/introspect"),
                client,
                &[("token", &refresh)],
            )
            .await;
            assert_eq!(info["active"], true, "{typ}: {info}");
            let (status, refreshed) = post(
                &format!("{oidc}/token"),
                client,
                &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
            )
            .await;
            assert_eq!(status, 200, "{typ}: {refreshed}");
            refresh = refreshed["refresh_token"].as_str().unwrap().to_string();
        }
        let (status, _) = post(&format!("{oidc}/revoke"), client, &[("token", &refresh)]).await;
        assert_eq!(status, 200, "{typ}");
        let (status, _) = post(
            &format!("{oidc}/token"),
            client,
            &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
        )
        .await;
        assert_eq!(status, 400, "{typ}: revoked");
    }
}

// req: keycloak-realm-isolation
#[tokio::test(flavor = "multi_thread")]
async fn a_token_of_one_realm_is_refused_under_another() {
    let Some((pool, _db)) = isolated_pool("kc_oidc_realms").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (ada, ada_client, ada_secret) = realm(&app, "ada@example.com", "acme").await;
    let (_bob, bob_client, bob_secret) = realm(&app, "bob@example.com", "globex").await;
    let tokens = sign_in(&app, "acme", &ada, &ada_client, &ada_secret).await;
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let id_token = tokens["id_token"].as_str().unwrap();
    let acme = format!("{}/protocol/openid-connect", realm_url(&app, "acme"));
    let globex = format!("{}/protocol/openid-connect", realm_url(&app, "globex"));

    // UserInfo under the other realm and at the plain route: refused.
    for url in [format!("{globex}/userinfo"), app.url("/oauth/userinfo")] {
        let status = reqwest::Client::new()
            .get(&url)
            .bearer_auth(access)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16();
        assert_eq!(status, 401, "{url}");
    }
    // Introspection by the other realm's client: inactive.
    let (_, info) = post(
        &format!("{globex}/token/introspect"),
        (&bob_client, &bob_secret),
        &[("token", access)],
    )
    .await;
    assert_eq!(info["active"], false, "{info}");
    // An opaque first-party refresh token of acme is neither active nor
    // revocable under globex, even by an API key belonging to acme.
    let pair: Value = ada
        .api
        .post(app.url("/auth/token"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let opaque_refresh = pair["refresh_token"].as_str().unwrap();
    let key_resp: Value = ada
        .api
        .post(app.url("/organizations/current/api-keys"))
        .json(&json!({ "name": "acme-key", "scopes": ["reports:read"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let acme_key_id = key_resp["apiKey"]["keyId"].as_str().unwrap();
    let acme_key_secret = key_resp["key"]
        .as_str()
        .unwrap()
        .rsplit_once('_')
        .unwrap()
        .1;
    let (_, info) = post(
        &format!("{globex}/token/introspect"),
        (acme_key_id, acme_key_secret),
        &[("token", opaque_refresh)],
    )
    .await;
    assert_eq!(info["active"], false, "{info}");
    let (status, _) = post(
        &format!("{globex}/revoke"),
        (acme_key_id, acme_key_secret),
        &[("token", opaque_refresh)],
    )
    .await;
    assert_eq!(status, 200);
    let (_, still_active) = post(
        &app.url("/oauth/introspect"),
        (acme_key_id, acme_key_secret),
        &[("token", opaque_refresh)],
    )
    .await;
    assert_eq!(still_active["active"], true, "{still_active}");
    // The realm's own client under the other realm: refused.
    let (status, _) = post(
        &format!("{globex}/token"),
        (&ada_client, &ada_secret),
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert!((400..500).contains(&status), "{status}");
    // The other realm's client with this realm's refresh token: refused.
    let (status, _) = post(
        &format!("{globex}/token"),
        (&bob_client, &bob_secret),
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert!((400..500).contains(&status), "{status}");
    // A logout under the other realm does not accept this realm's ID token.
    let page = Browser::new(&app)
        .get(&format!("{globex}/logout?id_token_hint={id_token}"))
        .await;
    assert!(
        (400..500).contains(&page.status) || !page.body.contains("ada@example.com"),
        "{} {}",
        page.status,
        page.body
    );
    // Its own realm still accepts everything.
    let status = reqwest::Client::new()
        .get(format!("{acme}/userinfo"))
        .bearer_auth(access)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(status, 200);
    // An unknown realm is Keycloak's 404.
    let response = reqwest::get(app.url("/realms/initech/.well-known/openid-configuration"))
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 404);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "Realm does not exist");
    // Plain Hekatekey routes are not reachable under a realm.
    let status = reqwest::get(app.url("/realms/acme/auth/me"))
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realms_introspection_shows_the_scopes_the_role_holds_now() {
    let Some((pool, db)) = isolated_pool("kc_introspect_role").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "acme").await;
    let slug = user.api.put(app.url("/organizations/current/slug"));
    let slug = slug.json(&json!({ "slug": "acme" })).send().await.unwrap();
    assert_eq!(slug.status().as_u16(), 200);
    let mut metadata = web_client(REDIRECT);
    let scope = "openid reports:read reports:write";
    metadata["scope"] = json!(scope);
    let (client_id, secret) = register(&app, &user, metadata).await;
    let secret = secret.unwrap();
    let tokens = sign_in_for(&app, "acme", &user, &client_id, &secret, scope).await;
    let url = realm_url(&app, "acme") + "/protocol/openid-connect/token/introspect";
    // With the client scopes every client has by default.
    for (role, scope) in [
        ("owner", "email openid profile reports:read reports:write"),
        ("viewer", "email openid profile reports:read"),
    ] {
        sqlx::query("UPDATE hekatekey_memberships SET role = $1")
            .bind(role)
            .execute(&pool)
            .await
            .unwrap();
        for kind in ["access_token", "refresh_token"] {
            let form = [("token", tokens[kind].as_str().unwrap())];
            let (status, info) = post(&url, (&client_id, &secret), &form).await;
            assert_eq!(status, 200, "{info}");
            assert_eq!(info["scope"], scope, "{role} {kind}: {info}");
        }
    }
    db.cleanup().await;
}

/// `response_type=none` signs in and redirects with state and iss only.
/// Implicit and hybrid types stay refused.
#[tokio::test(flavor = "multi_thread")]
async fn response_type_none_redirects_without_a_token() {
    let Some((pool, _db)) = isolated_pool("kc_oidc_none").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, _secret) = realm(&app, "ada@example.com", "acme").await;
    let base = realm_url(&app, "acme");
    let discovery: Value = reqwest::get(format!("{base}/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        discovery["response_types_supported"],
        json!(["code", "none"])
    );
    for banned in [
        "token",
        "id_token",
        "id_token token",
        "code id_token",
        "code token",
        "code id_token token",
    ] {
        assert!(
            !discovery["response_types_supported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|kind| kind == banned),
            "{banned} is advertised"
        );
    }

    let browser = Browser::new(&app);
    let auth = |request: Authorize| {
        request
            .url(&base)
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?")
    };
    for kind in [
        "token",
        "id_token",
        "code id_token",
        "code token",
        "code id_token token",
    ] {
        let landing = browser
            .open(&auth(
                Authorize::new(&client_id, REDIRECT).set("response_type", kind),
            ))
            .await;
        assert!(
            landing.param("code").is_none() && landing.param("access_token").is_none(),
            "{kind}"
        );
        assert_eq!(
            landing.param("error").as_deref(),
            Some("unsupported_response_type"),
            "{kind}"
        );
        assert_eq!(landing.param("state").as_deref(), Some("st-123"));
        assert_eq!(landing.param("iss").as_deref(), Some(base.as_str()));
    }

    let request = Authorize::new(&client_id, REDIRECT)
        .set("response_type", "none")
        .set("scope", "openid")
        .set("prompt", "consent")
        .set("state", "none-state");
    let login = browser.open(&auth(request)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    let (url, _) = landing.clone().client();
    assert!(url.starts_with(REDIRECT), "{url}");
    assert_eq!(landing.param("state").as_deref(), Some("none-state"));
    assert_eq!(landing.param("iss").as_deref(), Some(base.as_str()));
    assert!(landing.param("code").is_none(), "{url}");
    assert!(landing.param("access_token").is_none(), "{url}");
    assert!(landing.param("id_token").is_none(), "{url}");
    assert!(landing.param("token").is_none(), "{url}");
    assert!(landing.param("error").is_none(), "{url}");
}
