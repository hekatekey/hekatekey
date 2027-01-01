//! The settings of a client written through the Keycloak Admin REST API
//! take effect: consent, PKCE, CORS, grants and attributes, and a client
//! reads back as it was written.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_identity::mtls::certificate_thumbprint;
use hekatekey_server::testing::oauth::DpopKey;
use hekatekey_server::testing::oidc::{
    decode_jwt, make_operator, register, set_policy, signup, web_client, Authorize, Browser,
    Landing, User, PASSWORD,
};
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::{isolated_pool, spawn, App, TestDb};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use serde_json::{json, Value};

const REDIRECT: &str = "https://app.example.test/cb";
const SPA: &str = "https://spa.example.test";
const SECRET: &str = "acme-secret-0123456789abcdef0123456789ab";
const CLIENTS: &str = "/admin/realms/acme/clients";

struct Realm {
    app: App,
    db: TestDb,
    owner: User,
    token: String,
}

impl Realm {
    async fn new(label: &str) -> Option<Self> {
        Self::with(label, json!({ "deviceAuthorization": { "enabled": true } })).await
    }

    async fn with(label: &str, settings: Value) -> Option<Self> {
        let Some((pool, db)) = isolated_pool(label).await else {
            eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
            return None;
        };
        let app = spawn(&pool, settings).await;
        let owner = signup(&app, "owner@example.com", "Acme").await;
        let slug = send(
            owner
                .api
                .put(app.url("/organizations/current/slug"))
                .json(&json!({ "slug": "acme" })),
        )
        .await;
        assert_eq!(slug.status, 200, "{}", slug.text);
        let token = send(owner.api.post(app.url("/auth/token"))).await;
        Some(Realm {
            token: token.body["access_token"].as_str().unwrap().to_string(),
            app,
            db,
            owner,
        })
    }

    async fn call(&self, method: &str, path: &str, body: Value) -> Resp {
        send(
            reqwest::Client::new()
                .request(method.parse().unwrap(), self.app.url(path))
                .bearer_auth(&self.token)
                .json(&body),
        )
        .await
    }

    /// Creates a client; its path.
    async fn client(&self, body: Value) -> String {
        let created = self.call("POST", CLIENTS, body).await;
        assert_eq!(created.status, 201, "{}", created.text);
        let location = created.header("location").unwrap();
        format!("{CLIENTS}/{}", location.rsplit('/').next().unwrap())
    }

    async fn get(&self, path: &str) -> Value {
        let found = self.call("GET", path, json!({})).await;
        assert_eq!(found.status, 200, "{}", found.text);
        found.body
    }

    async fn put(&self, path: &str, body: Value) {
        let updated = self.call("PUT", path, body).await;
        assert_eq!(updated.status, 204, "{}", updated.text);
    }

    /// Where the owner lands after signing in at `clientId`.
    async fn sign_in(&self, client_id: &str, pkce: bool) -> (Landing, Authorize) {
        let mut request = Authorize::new(client_id, REDIRECT).set("scope", "openid email");
        if !pkce {
            request = request
                .remove("code_challenge")
                .remove("code_challenge_method");
        }
        let url = request
            .url(&self.app.url("/realms/acme"))
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        let browser = Browser::new(&self.app);
        let landing = match browser.open(&url).await {
            Landing::Page(page) if page.has("input#password") => {
                browser.login(&page, &self.owner.email, PASSWORD).await
            }
            other => other,
        };
        (landing, request)
    }

    async fn allowed_origin(&self, client_id: &str, origin: &str) -> Option<String> {
        let response = reqwest::Client::new()
            .post(self.app.url("/realms/acme/protocol/openid-connect/token"))
            .header("origin", origin)
            .form(&[
                ("grant_type", "authorization_code"),
                ("client_id", client_id),
                ("code", "none"),
            ])
            .send()
            .await
            .unwrap();
        response
            .headers()
            .get("access-control-allow-origin")
            .map(|v| v.to_str().unwrap().to_string())
    }
}

fn is_consent(landing: &Landing) -> bool {
    matches!(landing, Landing::Page(page) if page.has("button#consent-approve"))
}

#[tokio::test(flavor = "multi_thread")]
async fn consent_pkce_and_web_origins_are_enforced_as_written() {
    let Some(realm) = Realm::new("kc_client_policy").await else {
        return;
    };
    let web = realm
        .client(json!({ "clientId": "web", "redirectUris": [REDIRECT], "secret": SECRET }))
        .await;

    // Keycloak's defaults: no consent page, no PKCE from a confidential client.
    let shown = realm.get(&web).await;
    assert_eq!(shown["consentRequired"], false);
    let (landing, _) = realm.sign_in("web", false).await;
    assert!(landing.param("code").is_some(), "{landing:?}");

    realm
        .put(
            &web,
            json!({ "consentRequired": true, "attributes": { "pkce.code.challenge.method": "S256" } }),
        )
        .await;
    let shown = realm.get(&web).await;
    assert_eq!(shown["consentRequired"], true);
    assert_eq!(shown["attributes"]["pkce.code.challenge.method"], "S256");
    let (landing, _) = realm.sign_in("web", false).await;
    assert!(landing.param("code").is_none(), "{landing:?}");
    let (landing, _) = realm.sign_in("web", true).await;
    assert!(is_consent(&landing), "{landing:?}");

    // A public client always needs PKCE, and calls from its web origins.
    let spa = realm
        .client(json!({
            "clientId": "spa", "publicClient": true, "redirectUris": [REDIRECT],
            "webOrigins": ["+", SPA]
        }))
        .await;
    let (landing, _) = realm.sign_in("spa", false).await;
    assert!(landing.param("code").is_none(), "{landing:?}");
    let shown = realm.get(&spa).await;
    assert_eq!(shown["webOrigins"], json!(["+", SPA]));
    assert_eq!(realm.allowed_origin("spa", SPA).await.as_deref(), Some(SPA));
    realm.put(&spa, json!({ "webOrigins": ["+"] })).await;
    assert_eq!(realm.allowed_origin("spa", SPA).await, None);
    let own = "https://app.example.test";
    assert_eq!(realm.allowed_origin("spa", own).await.as_deref(), Some(own));
    realm.db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn attributes_and_grants_take_effect_and_read_back() {
    let Some(realm) = Realm::new("kc_client_attributes").await else {
        return;
    };
    let attributes = json!({
        "backchannel.logout.url": "https://app.example.test/bc",
        "backchannel.logout.session.required": "true",
        "require.pushed.authorization.requests": "true",
        "oauth2.device.authorization.grant.enabled": "true",
        "standard.token.exchange.enabled": "true",
        "post.logout.redirect.uris": "+##https://app.example.test/bye",
        "acme.owner": "team-a",
    });
    let path = realm
        .client(json!({
            "clientId": "web", "redirectUris": [REDIRECT], "secret": SECRET,
            "serviceAccountsEnabled": true, "attributes": attributes
        }))
        .await;
    let shown = realm.get(&path).await;
    for (name, value) in attributes.as_object().unwrap() {
        assert_eq!(&shown["attributes"][name], value, "{name}");
    }

    // Pushed requests are demanded.
    let (landing, _) = realm.sign_in("web", true).await;
    assert!(landing.param("code").is_none(), "{landing:?}");

    // A partial update keeps the rest, and what was read can be written back.
    realm.put(&path, json!({ "name": "Web" })).await;
    let mut before = realm.get(&path).await;
    assert_eq!(before["attributes"], shown["attributes"]);
    assert_eq!(before["serviceAccountsEnabled"], true);
    realm.put(&path, before.clone()).await;
    assert_eq!(realm.get(&path).await, before);

    // `+` follows the redirect URIs; an empty attribute clears the setting.
    realm
        .put(
            &path,
            json!({
                "redirectUris": [REDIRECT, "https://app.example.test/cb2"],
                "attributes": {
                    "require.pushed.authorization.requests": "false",
                    "backchannel.logout.url": "",
                    "acme.owner": null
                }
            }),
        )
        .await;
    before = realm.get(&path).await;
    assert_eq!(
        before["attributes"]["post.logout.redirect.uris"],
        "+##https://app.example.test/bye"
    );
    assert_eq!(before["attributes"].get("acme.owner"), None);
    let (landing, _) = realm.sign_in("web", true).await;
    assert!(landing.param("code").is_some(), "{landing:?}");

    // The device grant was granted, and is taken away.
    let device = async || {
        send(
            reqwest::Client::new()
                .post(
                    realm
                        .app
                        .url("/realms/acme/protocol/openid-connect/auth/device"),
                )
                .basic_auth("web", Some(SECRET))
                .form(&[("scope", "openid")]),
        )
        .await
    };
    let started = device().await;
    assert_eq!(started.status, 200, "{}", started.text);
    realm
        .put(
            &path,
            json!({ "attributes": { "oauth2.device.authorization.grant.enabled": "false" } }),
        )
        .await;
    assert_eq!(device().await.status, 400);

    // Machine tokens still work: the update kept the grant.
    let machine = send(
        reqwest::Client::new()
            .post(realm.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth("web", Some(SECRET))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(machine.status, 200, "{}", machine.text);
    let (_, claims) = decode_jwt(machine.body["access_token"].as_str().unwrap());
    assert_eq!(claims["azp"], "web");
    realm.db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_can_authenticate_with_its_keys() {
    let Some(realm) = Realm::new("kc_client_jwt").await else {
        return;
    };
    let path = realm
        .client(json!({
            "clientId": "signed", "redirectUris": [REDIRECT],
            "clientAuthenticatorType": "client-jwt",
            "attributes": { "jwks.url": "https://app.example.test/jwks", "use.jwks.url": "true" }
        }))
        .await;
    let shown = realm.get(&path).await;
    assert_eq!(shown["clientAuthenticatorType"], "client-jwt");
    assert_eq!(
        shown["attributes"]["jwks.url"],
        "https://app.example.test/jwks"
    );
    realm.db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_setting_that_cannot_be_honoured_is_refused() {
    let Some(realm) = Realm::new("kc_client_refused").await else {
        return;
    };
    for setting in [
        json!({ "webOrigins": ["*"] }),
        json!({ "webOrigins": ["http://intranet.example.test"] }),
        json!({ "attributes": { "pkce.code.challenge.method": "plain" } }),
        json!({ "attributes": { "id.token.encrypted.response.alg": "RSA-OAEP" } }),
        json!({ "attributes": { "oidc.ciba.grant.enabled": "true" } }),
        json!({ "attributes": { "client_credentials.use_refresh_token": "true" } }),
    ] {
        let mut body = json!({ "clientId": "web", "redirectUris": [REDIRECT] });
        body.as_object_mut()
            .unwrap()
            .extend(setting.as_object().unwrap().clone());
        let refused = realm.call("POST", CLIENTS, body).await;
        assert_eq!(refused.status, 400, "{setting}: {}", refused.text);
    }

    // A client open to every organization keeps the platform's policy.
    let path = realm
        .client(json!({
            "clientId": "shared", "redirectUris": [REDIRECT], "consentRequired": true
        }))
        .await;
    let operator = signup(&realm.app, "ops@example.com", "Platform").await;
    make_operator(&realm.app, &operator).await;
    let internal = hekatekey_identity::keycloak_import::hekatekey_client_id("acme", "shared");
    set_policy(
        &realm.app,
        &operator,
        &internal,
        json!({ "allOrganizations": true, "requirePkce": false }),
    )
    .await;
    let denied = realm
        .call("PUT", &path, json!({ "consentRequired": false }))
        .await;
    assert_eq!(denied.status, 403, "{}", denied.text);

    // Nor may an admin of one realm rename it: the operator may.
    let rename = json!({ "name": "Shared" });
    let denied = realm.call("PUT", &path, rename.clone()).await;
    assert_eq!(denied.status, 403, "{}", denied.text);
    let token = send(operator.api.post(realm.app.url("/auth/token"))).await;
    let renamed = send(
        reqwest::Client::new()
            .put(realm.app.url(&path))
            .bearer_auth(token.body["access_token"].as_str().unwrap())
            .json(&rename),
    )
    .await;
    assert_eq!(renamed.status, 204, "{}", renamed.text);
    realm.db.cleanup().await;
}

/// The `id` of the client the Admin API lists as `client_id`.
async fn path_of(realm: &Realm, client_id: &str) -> String {
    let list = realm.get(CLIENTS).await;
    let found = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clientId"] == client_id)
        .unwrap_or_else(|| panic!("{client_id} in {list}"));
    format!("{CLIENTS}/{}", found["id"].as_str().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_made_elsewhere_survives_a_round_trip_and_a_change_of_method() {
    let Some(realm) = Realm::new("kc_client_native").await else {
        return;
    };
    let mut metadata = web_client(REDIRECT);
    metadata["frontchannel_logout_uri"] = json!("https://app.example.test/fc");
    let (native, _) = register(&realm.app, &realm.owner, metadata).await;
    let path = path_of(&realm, &native).await;
    let shown = realm.get(&path).await;
    realm.put(&path, shown.clone()).await;
    assert_eq!(realm.get(&path).await, shown);

    // Only a hash of its secret is kept: signed JWTs need one that is read.
    let secret = format!("{path}/client-secret");
    assert_eq!(realm.get(&secret).await.get("value"), None);
    realm
        .put(
            &path,
            json!({ "clientAuthenticatorType": "client-secret-jwt" }),
        )
        .await;
    assert!(realm.get(&secret).await["value"].is_string());

    let refused = realm
        .call(
            "PUT",
            &path,
            json!({ "clientAuthenticatorType": "client-scret" }),
        )
        .await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    realm.db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn public_and_confidential_change_only_when_asked() {
    let Some(realm) = Realm::new("kc_client_public").await else {
        return;
    };
    let path = realm
        .client(json!({ "clientId": "spa", "publicClient": true, "redirectUris": [REDIRECT] }))
        .await;
    realm
        .put(&path, json!({ "clientAuthenticatorType": "client-secret" }))
        .await;
    assert_eq!(realm.get(&path).await["publicClient"], true);

    // Confidential from now on, and PKCE stays until it is taken away.
    realm.put(&path, json!({ "publicClient": false })).await;
    let shown = realm.get(&path).await;
    assert_eq!(shown["publicClient"], false);
    assert_eq!(shown["attributes"]["pkce.code.challenge.method"], "S256");
    let (landing, _) = realm.sign_in("spa", false).await;
    assert!(landing.param("code").is_none(), "{landing:?}");
    realm
        .put(
            &path,
            json!({ "attributes": { "pkce.code.challenge.method": "" } }),
        )
        .await;
    let (landing, _) = realm.sign_in("spa", false).await;
    assert!(landing.param("code").is_some(), "{landing:?}");

    realm.put(&path, json!({ "publicClient": true })).await;
    let (landing, _) = realm.sign_in("spa", false).await;
    assert!(landing.param("code").is_none(), "{landing:?}");
    realm.db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_platform_keeps_what_it_decided_for_a_client() {
    let Some(realm) = Realm::new("kc_client_platform").await else {
        return;
    };
    let operator = signup(&realm.app, "ops@example.com", "Platform").await;
    make_operator(&realm.app, &operator).await;
    let mut metadata = web_client(REDIRECT);
    metadata["token_endpoint_auth_method"] = json!("private_key_jwt");
    metadata["jwks_uri"] = json!("https://app.example.test/jwks");
    metadata["id_token_signed_response_alg"] = json!("PS256");
    let (strict, _) = register(&realm.app, &realm.owner, metadata).await;
    set_policy(
        &realm.app,
        &operator,
        &strict,
        json!({ "fapiProfile": "fapi2-security" }),
    )
    .await;
    let path = path_of(&realm, &strict).await;
    for (change, status) in [
        (json!({ "consentRequired": false }), 403),
        (json!({ "publicClient": true }), 400),
        (json!({ "clientAuthenticatorType": "client-secret" }), 400),
        (json!({ "name": "Strict" }), 204),
    ] {
        let answer = realm.call("PUT", &path, change.clone()).await;
        assert_eq!(answer.status, status, "{change}: {}", answer.text);
    }

    // A client that renders its own sign-in is a first-party one.
    let (own, _) = register(&realm.app, &realm.owner, web_client(REDIRECT)).await;
    set_policy(
        &realm.app,
        &operator,
        &own,
        json!({ "firstParty": true, "headlessLoginUri": "https://app.example.test/login" }),
    )
    .await;
    let path = path_of(&realm, &own).await;
    let refused = realm
        .call("PUT", &path, json!({ "consentRequired": true }))
        .await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    realm.db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_of_a_fapi_realm_asks_for_consent() {
    let settings = json!({ "fapiProfile": "fapi2-security" });
    let Some(realm) = Realm::with("kc_client_fapi", settings).await else {
        return;
    };
    let body = json!({
        "clientId": "bank", "redirectUris": [REDIRECT],
        "clientAuthenticatorType": "client-jwt",
        "attributes": { "jwks.url": "https://app.example.test/jwks" }
    });
    let mut silent = body.clone();
    silent["consentRequired"] = json!(false);
    let refused = realm.call("POST", CLIENTS, silent).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    let path = realm.client(body).await;
    assert_eq!(realm.get(&path).await["consentRequired"], true);
    realm.db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_client_can_do_nothing_until_it_is_enabled_again() {
    let Some(realm) = Realm::new("kc_client_disabled").await else {
        return;
    };
    let body = |name: &str| {
        json!({
            "clientId": name, "redirectUris": [REDIRECT], "secret": SECRET,
            "serviceAccountsEnabled": true
        })
    };
    let path = realm.client(body("web")).await;
    realm.client(body("api")).await;
    // `api` has to be in `aud`: another client cannot introspect otherwise.
    let mapped = realm
        .call(
            "POST",
            &format!("{path}/protocol-mappers/models"),
            json!({
                "name": "api",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {
                    "included.client.audience": "api",
                    "access.token.claim": "true"
                }
            }),
        )
        .await;
    assert_eq!(mapped.status, 201, "{}", mapped.text);
    let endpoint = |name: &str| {
        realm
            .app
            .url(&format!("/realms/acme/protocol/openid-connect/{name}"))
    };
    let form = async |name: &str, client: &str, fields: &[(&str, &str)]| {
        send(
            reqwest::Client::new()
                .post(endpoint(name))
                .basic_auth(client, Some(SECRET))
                .form(fields),
        )
        .await
    };
    let (landing, request) = realm.sign_in("web", true).await;
    let code = landing.param("code").expect("a code");
    let tokens = form(
        "token",
        "web",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ],
    )
    .await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    let access = tokens.body["access_token"].as_str().unwrap().to_string();
    let refresh = tokens.body["refresh_token"].as_str().unwrap().to_string();
    let userinfo = async || {
        send(
            reqwest::Client::new()
                .get(endpoint("userinfo"))
                .bearer_auth(&access),
        )
        .await
        .status
    };
    let active = async || {
        let found = form("token/introspect", "api", &[("token", &access)]).await;
        assert_eq!(found.status, 200, "{}", found.text);
        found.body["active"].clone()
    };
    assert_eq!((userinfo().await, active().await), (200, json!(true)));

    realm.put(&path, json!({ "enabled": false })).await;
    assert_eq!(realm.get(&path).await["enabled"], false);
    assert_eq!((userinfo().await, active().await), (401, json!(false)));
    for fields in [
        vec![("grant_type", "client_credentials")],
        vec![("grant_type", "refresh_token"), ("refresh_token", &refresh)],
    ] {
        let refused = form("token", "web", &fields).await;
        assert_eq!(refused.status, 401, "{}", refused.text);
        assert_eq!(refused.body["error"], "invalid_client");
    }
    let (landing, _) = realm.sign_in("web", true).await;
    let page = landing.page();
    assert_eq!(page.status, 400, "an error page, not the client");

    // Other settings leave it disabled; enabled, it goes on where it was.
    realm.put(&path, json!({ "name": "Web" })).await;
    assert_eq!(realm.get(&path).await["enabled"], false);
    realm.put(&path, json!({ "enabled": true })).await;
    assert_eq!((userinfo().await, active().await), (200, json!(true)));
    let again = form(
        "token",
        "web",
        &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
    )
    .await;
    assert_eq!(again.status, 200, "{}", again.text);

    let made = realm
        .client(json!({ "clientId": "off", "redirectUris": [REDIRECT], "enabled": false }))
        .await;
    assert_eq!(realm.get(&made).await["enabled"], false);
    realm.db.cleanup().await;
}

/// A client certificate the token endpoint can see through the trusted proxy.
struct IssuedCert {
    header: String,
    thumbprint: String,
}

fn issued_cert(ca_name: &str) -> (String, IssuedCert) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, ca_name);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, "bound");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
    let header = cert
        .pem()
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect();
    (
        ca.pem(),
        IssuedCert {
            header,
            thumbprint: certificate_thumbprint(cert.der()),
        },
    )
}

/// `POST` the realm token endpoint for `client`.
async fn realm_token(
    app: &App,
    client: &str,
    form: &[(&str, &str)],
    dpop: Option<&str>,
    certificate: Option<&str>,
) -> Resp {
    let mut request = reqwest::Client::new()
        .post(app.url("/realms/acme/protocol/openid-connect/token"))
        .basic_auth(client, Some(SECRET))
        .form(form);
    if let Some(proof) = dpop {
        request = request.header("DPoP", proof);
    }
    if let Some(certificate) = certificate {
        request = request.header("X-Client-Cert", certificate);
    }
    send(request).await
}

/// The code from a confidential client's sign-in, with no PKCE.
async fn code_for(realm: &Realm, client_id: &str) -> String {
    let (landing, _) = realm.sign_in(client_id, false).await;
    landing.param("code").expect("a code")
}

// req: oidc-dpop-true-case
#[tokio::test(flavor = "multi_thread")]
async fn true_in_any_case_requires_a_dpop_proof() {
    let Some(realm) = Realm::new("kc_dpop_true").await else {
        return;
    };
    let code_form = [
        ("grant_type", "authorization_code"),
        ("code", ""),
        ("redirect_uri", REDIRECT),
    ];

    let _ = realm
        .client(json!({
            "clientId": "dpop", "redirectUris": [REDIRECT], "secret": SECRET,
            "attributes": { "dpop.bound.access.tokens": "TRUE" }
        }))
        .await;
    let code = code_for(&realm, "dpop").await;
    let mut form = code_form;
    form[1].1 = code.as_str();
    let bare = realm_token(&realm.app, "dpop", &form, None, None).await;
    assert_eq!(
        bare.status, 400,
        "TRUE requires a DPoP proof the way Boolean.parseBoolean does: {}",
        bare.text
    );
    assert_eq!(bare.body["error"], "invalid_dpop_proof");

    let _ = realm
        .client(json!({
            "clientId": "plain", "redirectUris": [REDIRECT], "secret": SECRET,
            "attributes": { "dpop.bound.access.tokens": "yes" }
        }))
        .await;
    let code = code_for(&realm, "plain").await;
    form[1].1 = code.as_str();
    let open = realm_token(&realm.app, "plain", &form, None, None).await;
    assert_eq!(open.status, 200, "yes does not require DPoP: {}", open.text);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_set_to_require_bound_tokens_refuses_a_plain_bearer_token() {
    let (ca_pem, certificate) = issued_cert("Acme Client CA");
    let Some(realm) = Realm::with(
        "kc_client_bound",
        json!({
            "trustedProxies": ["127.0.0.1"],
            "mtls": {
                "enabled": true,
                "clientCertificateHeader": "X-Client-Cert",
                "trustedCaCertificates": [ca_pem]
            }
        }),
    )
    .await
    else {
        return;
    };
    let token_url = realm.app.url("/realms/acme/protocol/openid-connect/token");

    let dpop = realm
        .client(json!({
            "clientId": "dpop", "redirectUris": [REDIRECT], "secret": SECRET,
            "attributes": { "dpop.bound.access.tokens": "true" }
        }))
        .await;
    assert_eq!(
        realm.get(&dpop).await["attributes"]["dpop.bound.access.tokens"],
        "true"
    );
    let code = code_for(&realm, "dpop").await;
    let code_form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
    ];
    let bare = realm_token(&realm.app, "dpop", &code_form, None, None).await;
    assert_eq!(bare.status, 400, "{}", bare.text);
    assert_eq!(bare.body["error"], "invalid_dpop_proof");
    let key = DpopKey::generate();
    let proof = key.proof("POST", &token_url, None, None);
    let bound = realm_token(&realm.app, "dpop", &code_form, Some(&proof), None).await;
    assert_eq!(bound.status, 200, "{}", bound.text);
    assert_eq!(bound.body["token_type"], "DPoP");
    let (_, claims) = decode_jwt(bound.body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["jkt"], key.thumbprint());
    let refresh = bound.body["refresh_token"].as_str().unwrap().to_string();
    let refresh_form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh.as_str()),
    ];
    let again = realm_token(&realm.app, "dpop", &refresh_form, None, None).await;
    assert_eq!(again.status, 400, "{}", again.text);
    assert_eq!(again.body["error"], "invalid_dpop_proof");
    let refreshed = realm_token(
        &realm.app,
        "dpop",
        &refresh_form,
        Some(&key.proof("POST", &token_url, None, None)),
        None,
    )
    .await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);
    assert_eq!(refreshed.body["token_type"], "DPoP");

    let mtls = realm
        .client(json!({
            "clientId": "mtls", "redirectUris": [REDIRECT], "secret": SECRET,
            "attributes": { "tls.client.certificate.bound.access.tokens": "true" }
        }))
        .await;
    assert_eq!(
        realm.get(&mtls).await["attributes"]["tls.client.certificate.bound.access.tokens"],
        "true"
    );
    let code = code_for(&realm, "mtls").await;
    let code_form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
    ];
    let bare = realm_token(&realm.app, "mtls", &code_form, None, None).await;
    assert_eq!(bare.status, 400, "{}", bare.text);
    assert_eq!(bare.body["error"], "invalid_request");
    assert!(
        bare.text
            .contains("tls_client_certificate_bound_access_tokens"),
        "{}",
        bare.text
    );
    let bound = realm_token(
        &realm.app,
        "mtls",
        &code_form,
        None,
        Some(&certificate.header),
    )
    .await;
    assert_eq!(bound.status, 200, "{}", bound.text);
    assert_eq!(bound.body["token_type"], "Bearer");
    let (_, claims) = decode_jwt(bound.body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["x5t#S256"], certificate.thumbprint);

    realm.db.cleanup().await;
}

/// A redirect URI that already carries an OIDC response parameter is refused
/// on create and on update, and at authorization if one was stored. The
/// deprecated attribute `allow.oidc.params.in.redirect.uris` does not turn
/// that off. A query parameter that is not one of those names still works.
#[tokio::test(flavor = "multi_thread")]
async fn oidc_response_parameters_in_a_redirect_uri_stay_refused() {
    let Some(realm) = Realm::new("kc_redirect_params").await else {
        return;
    };
    for uri in [
        "https://app.example.test/cb?state=1",
        "https://app.example.test/cb?STATE=1",
        "https://app.example.test/cb?%73tate=1",
        "https://app.example.test/cb?code=1",
        "https://app.example.test/cb?session_state=s",
        "https://app.example.test/cb?iss=https://idp.example.test",
    ] {
        let refused = realm
            .call(
                "POST",
                CLIENTS,
                json!({
                    "clientId": "polluted",
                    "redirectUris": [uri],
                    "secret": SECRET,
                    "attributes": { "allow.oidc.params.in.redirect.uris": "true" }
                }),
            )
            .await;
        assert_eq!(refused.status, 400, "{uri}: {}", refused.text);
        assert!(
            refused.text.contains("OIDC response parameter"),
            "{uri}: {}",
            refused.text
        );
    }

    let logout = realm
        .call(
            "POST",
            CLIENTS,
            json!({
                "clientId": "bye",
                "redirectUris": [REDIRECT],
                "secret": SECRET,
                "attributes": {
                    "allow.oidc.params.in.redirect.uris": "true",
                    "post.logout.redirect.uris": "https://app.example.test/bye?error=1"
                }
            }),
        )
        .await;
    assert_eq!(logout.status, 400, "{}", logout.text);
    assert!(
        logout.text.contains("OIDC response parameter"),
        "{}",
        logout.text
    );

    let kept = "https://app.example.test/cb?from=desk";
    let path = realm
        .client(json!({
            "clientId": "kept",
            "redirectUris": [kept],
            "secret": SECRET,
            "attributes": {
                "allow.oidc.params.in.redirect.uris": "true",
                "post.logout.redirect.uris": "https://app.example.test/bye?from=desk"
            }
        }))
        .await;
    assert_eq!(realm.get(&path).await["redirectUris"], json!([kept]));
    let updated = realm
        .call(
            "PUT",
            &path,
            json!({ "redirectUris": ["https://app.example.test/cb?id_token=x"] }),
        )
        .await;
    assert_eq!(updated.status, 400, "{}", updated.text);
    assert_eq!(realm.get(&path).await["redirectUris"], json!([kept]));

    let mut request = Authorize::new("kept", kept).set("scope", "openid email");
    request = request
        .remove("code_challenge")
        .remove("code_challenge_method");
    let url = request
        .url(&realm.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let browser = Browser::new(&realm.app);
    let opened = browser.open(&url).await;
    let landing = match opened {
        Landing::Page(page) if page.has("input#password") => {
            browser.login(&page, &realm.owner.email, PASSWORD).await
        }
        other => other,
    };
    let (redirected, params) = landing.client();
    assert!(redirected.contains("from=desk"), "{redirected}");
    assert_eq!(
        params.iter().filter(|(name, _)| name == "code").count(),
        1,
        "{params:?}"
    );
    assert_eq!(
        params.iter().filter(|(name, _)| name == "state").count(),
        1,
        "{params:?}"
    );
    realm.db.cleanup().await;
}

/// `exclude.session.state.from.auth.response` and
/// `exclude.issuer.from.auth.response` drop those parameters when the value
/// is `true` in any letter case. Any other value leaves them. An error
/// redirect never carries `session_state`, and drops `iss` under the same
/// issuer attribute. `id.token.as.detached.signature` does not put an ID
/// token on the redirect.
#[tokio::test(flavor = "multi_thread")]
async fn auth_response_omits_session_state_and_issuer_when_asked() {
    let Some(realm) = Realm::new("kc_auth_response_excludes").await else {
        return;
    };

    async fn answer(realm: &Realm, client_id: &str, prompt_none: bool) -> Landing {
        let mut request = Authorize::new(client_id, REDIRECT).set("scope", "openid");
        request = request
            .remove("code_challenge")
            .remove("code_challenge_method");
        if prompt_none {
            request = request.set("prompt", "none");
        }
        let url = request
            .url(&realm.app.url("/realms/acme"))
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        let browser = Browser::new(&realm.app);
        if prompt_none {
            return browser.open(&url).await;
        }
        match browser.open(&url).await {
            Landing::Page(page) if page.has("input#password") => {
                browser.login(&page, &realm.owner.email, PASSWORD).await
            }
            other => other,
        }
    }

    let plain = realm
        .client(json!({
            "clientId": "plain",
            "redirectUris": [REDIRECT],
            "secret": SECRET
        }))
        .await;
    assert!(realm.get(&plain).await["attributes"]
        .get("exclude.session.state.from.auth.response")
        .is_none());
    let ok = answer(&realm, "plain", false).await;
    assert!(ok.param("code").is_some(), "{ok:?}");
    assert!(ok.param("session_state").is_some(), "{ok:?}");
    let iss = ok.param("iss").expect("iss");
    assert!(iss.contains("/realms/acme"), "{iss}");
    let quiet = answer(&realm, "plain", true).await;
    assert_eq!(
        quiet.param("error").as_deref(),
        Some("login_required"),
        "{quiet:?}"
    );
    assert!(quiet.param("session_state").is_none(), "{quiet:?}");
    assert!(quiet.param("iss").is_some(), "{quiet:?}");

    let created = realm
        .call(
            "POST",
            CLIENTS,
            json!({
                "clientId": "no-state",
                "redirectUris": [REDIRECT],
                "secret": SECRET,
                "attributes": { "exclude.session.state.from.auth.response": "true" }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let warning = created
        .header("hekatekey-without-effect")
        .unwrap_or_default();
    assert!(!warning.contains("exclude.session.state"), "{warning}");
    let path = format!(
        "{CLIENTS}/{}",
        created
            .header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
    );
    assert_eq!(
        realm.get(&path).await["attributes"]["exclude.session.state.from.auth.response"],
        "true"
    );
    let dropped = answer(&realm, "no-state", false).await;
    assert!(dropped.param("code").is_some(), "{dropped:?}");
    assert!(dropped.param("session_state").is_none(), "{dropped:?}");
    assert!(dropped.param("iss").is_some(), "{dropped:?}");

    realm
        .client(json!({
            "clientId": "no-iss",
            "redirectUris": [REDIRECT],
            "secret": SECRET,
            "attributes": { "exclude.issuer.from.auth.response": "true" }
        }))
        .await;
    let no_iss = answer(&realm, "no-iss", false).await;
    assert!(no_iss.param("code").is_some(), "{no_iss:?}");
    assert!(no_iss.param("session_state").is_some(), "{no_iss:?}");
    assert!(no_iss.param("iss").is_none(), "{no_iss:?}");
    let no_iss_error = answer(&realm, "no-iss", true).await;
    assert_eq!(
        no_iss_error.param("error").as_deref(),
        Some("login_required"),
        "{no_iss_error:?}"
    );
    assert!(no_iss_error.param("iss").is_none(), "{no_iss_error:?}");
    assert!(
        no_iss_error.param("session_state").is_none(),
        "{no_iss_error:?}"
    );

    realm
        .client(json!({
            "clientId": "shouted",
            "redirectUris": [REDIRECT],
            "secret": SECRET,
            "attributes": {
                "exclude.session.state.from.auth.response": "TRUE",
                "exclude.issuer.from.auth.response": "True"
            }
        }))
        .await;
    let both = answer(&realm, "shouted", false).await;
    assert!(both.param("code").is_some(), "{both:?}");
    assert!(both.param("session_state").is_none(), "{both:?}");
    assert!(both.param("iss").is_none(), "{both:?}");

    realm
        .client(json!({
            "clientId": "kept-params",
            "redirectUris": [REDIRECT],
            "secret": SECRET,
            "attributes": {
                "exclude.session.state.from.auth.response": "false",
                "exclude.issuer.from.auth.response": "false"
            }
        }))
        .await;
    let kept = answer(&realm, "kept-params", false).await;
    assert!(kept.param("code").is_some(), "{kept:?}");
    assert!(kept.param("session_state").is_some(), "{kept:?}");
    assert!(kept.param("iss").is_some(), "{kept:?}");

    let detached = realm
        .call(
            "POST",
            CLIENTS,
            json!({
                "clientId": "detached",
                "redirectUris": [REDIRECT],
                "secret": SECRET,
                "attributes": { "id.token.as.detached.signature": "true" }
            }),
        )
        .await;
    assert_eq!(detached.status, 201, "{}", detached.text);
    let warning = detached
        .header("hekatekey-without-effect")
        .unwrap_or_default();
    assert!(
        warning.contains("id.token.as.detached.signature"),
        "{warning}"
    );
    let front = answer(&realm, "detached", false).await;
    assert!(front.param("id_token").is_none(), "{front:?}");
    assert!(front.param("code").is_some(), "{front:?}");
    assert!(front.param("session_state").is_some(), "{front:?}");
    assert!(front.param("iss").is_some(), "{front:?}");

    realm.db.cleanup().await;
}
