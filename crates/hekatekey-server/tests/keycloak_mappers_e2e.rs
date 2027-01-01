//! Client scopes and protocol mappers over HTTP: what the Admin API takes
//! and refuses (`ProtocolMappersResource.java`), and what they do to the
//! access token, the ID token, UserInfo and introspection of a user who
//! signs in to the realm.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::oauth_client::RegistrationPolicy;
use hekatekey_identity::token::MAX_TOKEN_BYTES;
use hekatekey_postgres::keycloak_import::import;
use hekatekey_server::testing::oauth::{
    create_agent, DpopKey, ACCESS_TOKEN_TYPE, JWT_BEARER, TOKEN_EXCHANGE,
};
use hekatekey_server::testing::oidc::{verify_with_jwks, Authorize, Browser, Landing};
use hekatekey_server::testing::scim::{bearer, send, signup, Resp, PASSWORD};
use hekatekey_server::testing::{isolated_pool, spawn, App};
use reqwest::Client;
use serde_json::{json, Value};
use sqlx::PgPool;

const SECRET: &str = "web-secret-0123456789abcdef0123456789abcd";
const REDIRECT: &str = "https://web.example.test/cb";
const EMAIL: &str = "ada@example.test";
const MCP: &str = "https://mcp.example.test/mcp";
const DOCS: &str = "https://docs.example.test/api";

macro_rules! setup {
    ($label:expr) => {
        match isolated_pool($label).await {
            Some((pool, db)) => (spawn(&pool, settings()).await, db, pool),
            None => {
                eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn settings() -> Value {
    json!({
        "keycloakAdmin": { "passwordGrant": true },
        "scopeCatalog": ["reports:read", "reports:write", "realm-admin"]
    })
}

/// The Admin API of realm `acme` as one caller.
struct Api<'a> {
    app: &'a App,
    http: Client,
}

impl Api<'_> {
    fn url(&self, path: &str) -> String {
        self.app.url(&format!("/admin/realms/acme{path}"))
    }
    async fn get(&self, path: &str) -> Value {
        let found = send(self.http.get(self.url(path))).await;
        assert_eq!(found.status, 200, "{path}: {}", found.text);
        found.body
    }
    async fn try_get(&self, path: &str) -> Resp {
        send(self.http.get(self.url(path))).await
    }
    async fn post(&self, path: &str, body: Value) -> Resp {
        send(self.http.post(self.url(path)).json(&body)).await
    }
    async fn put(&self, path: &str, body: Value) -> Resp {
        send(self.http.put(self.url(path)).json(&body)).await
    }
    async fn delete(&self, path: &str) -> Resp {
        send(self.http.delete(self.url(path))).await
    }
    /// Create at `path` and return the new id.
    async fn create(&self, path: &str, body: Value) -> String {
        let made = self.post(path, body).await;
        assert_eq!(made.status, 201, "{path}: {}", made.text);
        id_of(&made)
    }
    async fn scope_id(&self, name: &str) -> String {
        let scopes = self.get("/client-scopes").await;
        let found = scopes.as_array().unwrap().iter();
        let scope = found.clone().find(|s| s["name"] == name);
        scope.expect(name)["id"].as_str().unwrap().to_string()
    }
    /// The confidential client `clientId` signs in to, with `more` settings.
    async fn web(&self, client: &str, more: Value) -> String {
        let mut body = json!({
            "clientId": client, "secret": SECRET, "publicClient": false,
            "standardFlowEnabled": true, "redirectUris": [REDIRECT],
        });
        let more = more.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(more);
        self.create("/clients", body).await
    }
}

fn id_of(made: &Resp) -> String {
    let location = made.header("location").expect("a Location header");
    location.rsplit('/').next().unwrap().to_string()
}

fn mapper(name: &str, kind: &str, config: Value) -> Value {
    json!({ "name": name, "protocol": "openid-connect", "protocolMapper": kind, "config": config })
}

/// A sign-in claim mapper (`session_state`, `nonce`) with its output switches.
fn sign_in_claim(name: &str, kind: &str, access: bool, id_token: bool) -> Value {
    let on = |yes: bool| if yes { "true" } else { "false" };
    mapper(
        name,
        kind,
        json!({
            "access.token.claim": on(access),
            "id.token.claim": on(id_token),
            "introspection.token.claim": on(access),
            "userinfo.token.claim": "false"
        }),
    )
}

/// A user attribute mapper writing to every token.
fn attribute(name: &str, attribute: &str, claim: &str, json_type: &str) -> Value {
    mapper(
        name,
        "oidc-usermodel-attribute-mapper",
        json!({
            "user.attribute": attribute, "claim.name": claim, "jsonType.label": json_type,
            "access.token.claim": "true", "id.token.claim": "true",
            "userinfo.token.claim": "true", "introspection.token.claim": "true"
        }),
    )
}

/// The realm `acme`, as a platform operator.
async fn acme(app: &App) -> Api<'_> {
    let (_, me) = signup(app, "ops@example.com", "Platform").await;
    app.state
        .storage()
        .admin
        .grant_platform_admin(me["user"]["userId"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    let token = send(
        Client::new()
            .post(app.url("/realms/master/protocol/openid-connect/token"))
            .form(&[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "ops@example.com"),
                ("password", PASSWORD),
            ]),
    )
    .await;
    assert_eq!(token.status, 200, "{}", token.text);
    let http = bearer(token.body["access_token"].as_str().unwrap());
    let made = send(
        http.post(app.url("/admin/realms"))
            .json(&json!({ "realm": "acme" })),
    )
    .await;
    assert_eq!(made.status, 201, "{}", made.text);
    Api { app, http }
}

/// The user Ada, with `attributes`; her id.
async fn ada(api: &Api<'_>, attributes: Value) -> String {
    api.create(
        "/users",
        json!({
            "username": "ada", "email": EMAIL, "emailVerified": true, "enabled": true,
            "firstName": "Ada", "lastName": "Lovelace", "attributes": attributes,
            "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
        }),
    )
    .await
}

/// Everything one sign-in shows a client.
struct Seen {
    raw: Value,
    access: Value,
    id: Value,
    userinfo: Value,
    introspection: Value,
}

async fn token_request(app: &App, client: &str, form: &[(&str, &str)]) -> Resp {
    send(
        Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(client, Some(SECRET))
            .form(form),
    )
    .await
}

async fn introspect(app: &App, client: &str, token: &str) -> Value {
    let answer = send(
        Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token/introspect"))
            .basic_auth(client, Some(SECRET))
            .form(&[("token", token)]),
    )
    .await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    answer.body
}

async fn userinfo(app: &App, token: &str) -> Value {
    let answer =
        send(bearer(token).get(app.url("/realms/acme/protocol/openid-connect/userinfo"))).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    answer.body
}

async fn see(app: &App, client: &str, raw: Value) -> Seen {
    let token = raw["access_token"].as_str().unwrap();
    Seen {
        access: verify_with_jwks(app, token).await,
        id: verify_with_jwks(app, raw["id_token"].as_str().unwrap()).await,
        userinfo: userinfo(app, token).await,
        introspection: introspect(app, client, token).await,
        raw,
    }
}

/// Where an authorization request by a new browser lands, signed in.
async fn authorize(app: &App, client: &str, scope: &str) -> (Browser, Landing, Authorize) {
    let request = Authorize::new(client, REDIRECT).set("scope", scope);
    let url = request
        .url(&app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let browser = Browser::new(app);
    let landing = browser.open(&url).await;
    if landing.param("error").is_some() {
        return (browser, landing, request);
    }
    let landing = browser.login(&landing.page(), EMAIL, PASSWORD).await;
    (browser, landing, request)
}

async fn redeem(app: &App, client: &str, landing: &Landing, request: &Authorize) -> Value {
    let code = landing.param("code").expect("a code");
    let answer = token_request(
        app,
        client,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ],
    )
    .await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    answer.body
}

/// Ada signs in to `client` with `scope`.
async fn sign_in(app: &App, client: &str, scope: &str) -> Seen {
    let (_, landing, request) = authorize(app, client, scope).await;
    let raw = redeem(app, client, &landing, &request).await;
    see(app, client, raw).await
}

fn strings(list: &Value) -> Vec<&str> {
    let list = list.as_array().unwrap_or_else(|| panic!("a list: {list}"));
    list.iter().map(|v| v.as_str().unwrap()).collect()
}

/// `aud` is absent, one string, or an array of several.
fn audience_of(aud: &Value) -> Vec<&str> {
    match aud {
        Value::Null => Vec::new(),
        Value::String(one) => vec![one.as_str()],
        Value::Array(many) => many.iter().map(|v| v.as_str().unwrap()).collect(),
        other => panic!("aud: {other}"),
    }
}

fn scope_names(claims: &Value) -> Vec<&str> {
    claims["scope"].as_str().unwrap().split(' ').collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn protocol_mappers_are_managed_as_in_keycloak() {
    let (app, db, _) = setup!("kc_mappers_api");
    let api = acme(&app).await;
    let client = api.web("web", json!({})).await;
    let scope = api
        .create(
            "/client-scopes",
            json!({ "name": "billing", "protocol": "openid-connect" }),
        )
        .await;
    for base in [
        format!("/clients/{client}/protocol-mappers"),
        format!("/client-scopes/{scope}/protocol-mappers"),
    ] {
        let models = format!("{base}/models");
        assert_eq!(api.get(&models).await, json!([]), "{base}");
        let dept = attribute("dept", "dept", "dept", "String");
        let made = api.post(&models, dept.clone()).await;
        assert_eq!(made.status, 201, "{}", made.text);
        let id = id_of(&made);
        assert_eq!(
            made.header("location").unwrap(),
            api.url(&format!("{models}/{id}")),
        );
        let one = format!("{models}/{id}");
        let mut expected = dept.clone();
        expected["id"] = json!(id);
        assert_eq!(api.get(&one).await, expected);

        let again = api.post(&models, dept.clone()).await;
        assert_eq!(again.status, 409, "{}", again.text);
        assert_eq!(
            again.body["errorMessage"],
            "Protocol mapper exists with same name"
        );

        // Several at once: all or none.
        let level = attribute("level", "level", "level", "int");
        let some = api
            .post(
                &format!("{base}/add-models"),
                json!([level.clone(), dept.clone()]),
            )
            .await;
        assert_eq!(some.status, 409, "{}", some.text);
        assert_eq!(api.get(&models).await.as_array().unwrap().len(), 1);
        let both = api
            .post(&format!("{base}/add-models"), json!([level]))
            .await;
        assert_eq!(both.status, 204, "{}", both.text);
        let listed = api.get(&format!("{base}/protocol/openid-connect")).await;
        assert_eq!(listed.as_array().unwrap().len(), 2);
        assert_eq!(api.get(&format!("{base}/protocol/saml")).await, json!([]));

        let mut changed = expected.clone();
        changed["config"]["claim.name"] = json!("department");
        assert_eq!(api.put(&one, changed.clone()).await.status, 204);
        assert_eq!(api.get(&one).await, changed);
        let mut taken = changed.clone();
        taken["name"] = json!("level");
        assert_eq!(api.put(&one, taken).await.status, 409);
        let mut other = changed.clone();
        other["id"] = json!("6f1c3b0e-2d4a-4c8e-9b7f-1a2b3c4d5e6f");
        let other = api.put(&one, other).await;
        assert_eq!(other.status, 400, "{}", other.text);

        assert_eq!(api.delete(&one).await.status, 204);
        assert_eq!(api.delete(&one).await.status, 404);
        let gone = api.try_get(&one).await;
        assert_eq!(gone.status, 404);
        assert_eq!(gone.body["error"], "Model not found", "{}", gone.text);
        assert_eq!(api.put(&one, changed).await.status, 404);

        // Nothing is stored that would have no effect, or that writes what
        // the server says itself.
        let hardcoded = |claim: &str| {
            mapper(
                "m",
                "oidc-hardcoded-claim-mapper",
                json!({ "claim.name": claim, "claim.value": "x", "jsonType.label": "String",
                        "access.token.claim": "true" }),
            )
        };
        let mut refused: Vec<Value> = [
            "sub",
            "iss",
            "aud",
            "exp",
            "scope",
            "azp",
            "sid",
            "client_id",
            "org_id",
            "role",
            "cnf",
            "act.sub",
            "acr",
            "amr",
            "events",
            "sub_id.sub",
            "client_scopes",
            "realm_access.roles",
            "resource_access.web.roles",
        ]
        .into_iter()
        .map(hardcoded)
        .collect();
        refused.extend([
            mapper(
                "m",
                "oidc-script-based-protocol-mapper",
                json!({ "script": "1" }),
            ),
            mapper("m", "no-such-mapper", json!({})),
            mapper(
                "m",
                "oidc-usermodel-attribute-mapper",
                json!({ "claim.name": "a" }),
            ),
            json!({ "protocol": "openid-connect", "protocolMapper": "oidc-acr-mapper" }),
            hardcoded(&["a"; 17].join(".")),
            hardcoded(&"c".repeat(257)),
        ]);
        for body in refused {
            let answer = api.post(&models, body.clone()).await;
            assert_eq!(answer.status, 400, "{body}: {}", answer.text);
        }
        assert_eq!(api.get(&models).await.as_array().unwrap().len(), 1);
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mappers_decide_what_each_token_says() {
    let (app, db, _) = setup!("kc_mappers_claims");
    let api = acme(&app).await;
    let user = ada(
        &api,
        json!({
            "dept": ["R&D"], "level": ["7"], "badge": ["9007199254740993"], "active": ["true"],
            "address": ["{\"city\":\"Recife\"}"], "team": ["core", "infra"]
        }),
    )
    .await;
    let staff = api.create("/groups", json!({ "name": "staff" })).await;
    let editors = api
        .create(
            &format!("/groups/{staff}/children"),
            json!({ "name": "editors" }),
        )
        .await;
    let joined = api
        .put(&format!("/users/{user}/groups/{editors}"), json!({}))
        .await;
    assert_eq!(joined.status, 204, "{}", joined.text);
    api.web("api", json!({})).await;

    let mut multi = attribute("team", "team", "team", "String");
    multi["config"]["multivalued"] = json!("true");
    let only = |name: &str, target: &str| {
        mapper(
            name,
            "oidc-hardcoded-claim-mapper",
            json!({ "claim.name": name, "claim.value": "yes", "jsonType.label": "String",
                    "access.token.claim": (target == "access").to_string(),
                    "id.token.claim": (target == "id").to_string(),
                    "userinfo.token.claim": (target == "userinfo").to_string(),
                    "introspection.token.claim": (target == "introspection").to_string() }),
        )
    };
    let everywhere = json!({ "access.token.claim": "true", "id.token.claim": "true",
                             "userinfo.token.claim": "true", "introspection.token.claim": "true" });
    let with = |more: Value| {
        let mut config = everywhere.clone();
        config
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        config
    };
    let client = api
        .web(
            "web",
            json!({ "protocolMappers": [
                attribute("dept", "dept", "company.dept", "String"),
                attribute("level", "level", "company.level", "int"),
                attribute("badge", "badge", "company.badge", "long"),
                attribute("active", "active", "company.active", "boolean"),
                attribute("address", "address", "company\\.address", "JSON"),
                multi,
                only("only_access", "access"),
                only("only_id", "id"),
                only("only_userinfo", "userinfo"),
                only("only_introspection", "introspection"),
                mapper("groups", "oidc-group-membership-mapper",
                       with(json!({ "claim.name": "groups", "full.path": "true" }))),
                mapper("group names", "oidc-group-membership-mapper",
                       with(json!({ "claim.name": "group_names", "full.path": "false" }))),
                mapper("api", "oidc-audience-mapper",
                       json!({ "included.client.audience": "api", "access.token.claim": "true" })),
                mapper("custom", "oidc-audience-mapper",
                       json!({ "included.custom.audience": "https://billing.example.test",
                               "access.token.claim": "true" })),
                mapper("account", "oidc-audience-mapper",
                       json!({ "included.custom.audience": "account", "id.token.claim": "false",
                               "access.token.claim": "true" })),
                mapper("role", "oidc-hardcoded-role-mapper", json!({ "role": "beta-tester" })),
                mapper("rename", "oidc-role-name-mapper",
                       json!({ "role": "uma_authorization", "new.role.name": "uma" })),
            ] }),
        )
        .await;
    let shown = api.get(&format!("/clients/{client}")).await;
    assert_eq!(shown["protocolMappers"].as_array().unwrap().len(), 17);

    let seen = sign_in(&app, "web", "openid").await;
    for (what, claims) in [
        ("access", &seen.access),
        ("id", &seen.id),
        ("userinfo", &seen.userinfo),
        ("introspection", &seen.introspection),
    ] {
        assert_eq!(
            claims["company"],
            json!({ "dept": "R&D", "level": 7, "badge": 9007199254740993i64, "active": true }),
            "{what}"
        );
        assert_eq!(
            claims["company.address"],
            json!({ "city": "Recife" }),
            "{what}"
        );
        assert_eq!(claims["team"], json!(["core", "infra"]), "{what}");
        assert_eq!(claims["groups"], json!(["/staff/editors"]), "{what}");
        assert_eq!(claims["group_names"], json!(["editors"]), "{what}");
        for target in ["access", "id", "userinfo", "introspection"] {
            assert_eq!(
                claims.get(format!("only_{target}")).is_some(),
                target == what,
                "only_{target} in {what}"
            );
        }
    }
    let audiences = audience_of(&seen.access["aud"]);
    assert!(audiences.contains(&"api"), "{audiences:?}");
    assert!(
        audiences.contains(&"https://billing.example.test"),
        "{audiences:?}"
    );
    let roles = strings(&seen.access["realm_access"]["roles"]);
    assert!(roles.contains(&"beta-tester"), "{roles:?}");
    assert!(
        roles.contains(&"uma") && !roles.contains(&"uma_authorization"),
        "{roles:?}"
    );

    // The server's own claims are its own.
    assert_eq!(seen.access["sub"], json!(user));
    assert_eq!(seen.access["azp"], "web");

    // A client's own token carries the audiences its mappers name.
    let mut own = shown.clone();
    own["serviceAccountsEnabled"] = json!(true);
    assert_eq!(
        api.put(&format!("/clients/{client}"), own).await.status,
        204
    );
    let own = token_request(&app, "web", &[("grant_type", "client_credentials")]).await;
    assert_eq!(own.status, 200, "{}", own.text);
    let own = verify_with_jwks(&app, own.body["access_token"].as_str().unwrap()).await;
    let audiences = audience_of(&own["aud"]);
    assert!(
        audiences.contains(&"api")
            && audiences.contains(&"https://billing.example.test")
            && audiences.contains(&"account"),
        "{audiences:?}"
    );
    assert_eq!(own["only_access"], "yes");
    // With the account came the scope that says who asked.
    assert_eq!(own["clientAddress"], "127.0.0.1");

    // A refresh reads the mappers as they are now.
    let listed = api
        .get(&format!("/clients/{client}/protocol-mappers/models"))
        .await;
    let dept = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "dept")
        .unwrap();
    let gone = format!(
        "/clients/{client}/protocol-mappers/models/{}",
        dept["id"].as_str().unwrap()
    );
    assert_eq!(api.delete(&gone).await.status, 204);
    let refresh = seen.raw["refresh_token"].as_str().unwrap();
    let again = token_request(
        &app,
        "web",
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert_eq!(again.status, 200, "{}", again.text);
    let again = see(&app, "web", again.body).await;
    for claims in [
        &again.access,
        &again.id,
        &again.userinfo,
        &again.introspection,
    ] {
        assert!(claims["company"].get("dept").is_none(), "{claims}");
        assert_eq!(claims["company"]["level"], 7);
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_scopes_decide_the_scope_and_its_claims() {
    let (app, db, _) = setup!("kc_mappers_scopes");
    let api = acme(&app).await;
    ada(&api, json!({ "plan": ["gold"], "region": ["north"] })).await;
    let scope = |name: &str, include: bool, attribute_name: &str| {
        json!({
            "name": name, "protocol": "openid-connect",
            "attributes": { "include.in.token.scope": include.to_string(),
                            "display.on.consent.screen": "false" },
            "protocolMappers": [attribute(name, attribute_name, attribute_name, "String")]
        })
    };
    // A name Hekatekey's own API scopes could not have.
    api.create("/client-scopes", scope("Billing/v1", true, "plan"))
        .await;
    api.create("/client-scopes", scope("silent", false, "region"))
        .await;
    let client = api
        .web(
            "web",
            json!({ "defaultClientScopes": ["basic", "acr", "profile", "email", "roles", "silent"],
                    "optionalClientScopes": ["Billing/v1", "offline_access"] }),
        )
        .await;
    let path = format!("/clients/{client}");
    let shown = api.get(&path).await;
    assert_eq!(
        strings(&shown["defaultClientScopes"]),
        ["acr", "basic", "email", "profile", "roles", "silent"]
    );
    assert_eq!(
        strings(&shown["optionalClientScopes"]),
        ["Billing/v1", "offline_access"]
    );

    // The default scopes always, the optional one only when asked for.
    let seen = sign_in(&app, "web", "openid").await;
    assert_eq!(scope_names(&seen.access), ["email", "openid", "profile"]);
    assert_eq!(seen.raw["scope"], seen.access["scope"]);
    for claims in [&seen.access, &seen.id, &seen.userinfo, &seen.introspection] {
        assert_eq!(claims["preferred_username"], "ada", "{claims}");
        assert_eq!(claims["email"], EMAIL);
        assert_eq!(claims["email_verified"], true);
        assert_eq!(claims["name"], "Ada Lovelace");
        assert_eq!(claims["region"], "north");
        assert!(claims.get("plan").is_none(), "{claims}");
    }
    assert!(seen.access["auth_time"].is_i64());
    assert!(
        seen.access.get("allowed-origins").is_none(),
        "web-origins is not the client's"
    );
    let seen = sign_in(&app, "web", "openid Billing/v1").await;
    assert_eq!(
        scope_names(&seen.access),
        ["Billing/v1", "email", "openid", "profile"]
    );
    for claims in [&seen.access, &seen.id, &seen.userinfo, &seen.introspection] {
        assert_eq!(claims["plan"], "gold", "{claims}");
    }
    // It lasts as long as the grant.
    let refresh = seen.raw["refresh_token"].as_str().unwrap();
    let again = token_request(
        &app,
        "web",
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert_eq!(again.status, 200, "{}", again.text);
    let again = see(&app, "web", again.body).await;
    assert_eq!(again.access["plan"], "gold");

    // One that is not the client's is an error, a standard one as well.
    for unknown in ["openid nonsense", "openid address"] {
        let (_, landing, _) = authorize(&app, "web", unknown).await;
        assert_eq!(
            landing.param("error").as_deref(),
            Some("invalid_scope"),
            "{unknown}"
        );
    }

    // Taking a scope off the client takes its claims.
    for name in ["profile", "roles", "silent", "basic"] {
        let id = api.scope_id(name).await;
        let taken = api
            .delete(&format!("{path}/default-client-scopes/{id}"))
            .await;
        assert_eq!(taken.status, 204, "{}", taken.text);
    }
    let seen = sign_in(&app, "web", "openid").await;
    assert_eq!(scope_names(&seen.access), ["email", "openid"]);
    for claims in [&seen.access, &seen.id, &seen.userinfo, &seen.introspection] {
        for gone in [
            "preferred_username",
            "name",
            "given_name",
            "family_name",
            "realm_access",
            "resource_access",
            "region",
            "auth_time",
        ] {
            assert!(claims.get(gone).is_none(), "{gone} in {claims}");
        }
        assert_eq!(claims["email"], EMAIL);
    }

    // And a mapper off the scope takes its claim, for every client.
    let email = api.scope_id("email").await;
    let models = format!("/client-scopes/{email}/protocol-mappers/models");
    let listed = api.get(&models).await;
    let verified = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "email verified")
        .unwrap();
    let gone = format!("{models}/{}", verified["id"].as_str().unwrap());
    assert_eq!(api.delete(&gone).await.status, 204);
    let seen = sign_in(&app, "web", "openid").await;
    for claims in [&seen.access, &seen.id, &seen.userinfo, &seen.introspection] {
        assert!(claims.get("email_verified").is_none(), "{claims}");
        assert_eq!(claims["email"], EMAIL);
    }

    // Names the server answers for, unknown protocols, and invalid parameterized
    // scope configurations are refused.
    for body in [
        json!({ "name": "openid" }),
        json!({ "name": "organizations" }),
        json!({ "name": "x", "protocol": "wsfed" }),
        json!({ "name": "x", "protocol": "saml", "attributes": { "is.parameterized.scope": "true" } }),
        json!({ "name": "x", "attributes": { "is.dynamic.scope": "true", "dynamic.scope.regexp": "[invalid" } }),
    ] {
        let answer = api.post("/client-scopes", body.clone()).await;
        assert_eq!(answer.status, 400, "{body}: {}", answer.text);
    }
    let unknown = api
        .put(&path, json!({ "defaultClientScopes": ["nope"] }))
        .await;
    assert_eq!(unknown.status, 400, "{}", unknown.text);
    db.cleanup().await;
}

/// A client scope is not a way to an API scope: its name reaches a token's
/// `scope` only for a client registered for it.
/// The scopes a member's role does not hold leave the tokens; a client scope
/// is no scope of a role.
#[tokio::test(flavor = "multi_thread")]
async fn a_refreshed_token_keeps_the_client_scopes_whatever_the_role() {
    let (app, db, pool) = setup!("kc_scopes_refreshed");
    let api = acme(&app).await;
    let user = ada(&api, json!({ "plan": ["gold"] })).await;
    let plan = json!({ "name": "tenant", "protocol": "openid-connect",
        "attributes": { "include.in.token.scope": "true" },
        "protocolMappers": [attribute("plan", "plan", "plan", "String")] });
    let plan = api.create("/client-scopes", plan).await;
    let client = api.web("web", json!({})).await;
    let link = format!("/clients/{client}/default-client-scopes/{plan}");
    assert_eq!(api.put(&link, Value::Null).await.status, 204);

    let mut seen = sign_in(&app, "web", "openid").await;
    for role in ["member", "viewer"] {
        sqlx::query("UPDATE hekatekey_memberships SET role = $1 WHERE user_id = $2::uuid")
            .bind(role)
            .bind(&user)
            .execute(&pool)
            .await
            .unwrap();
        let refresh = seen.raw["refresh_token"].as_str().unwrap();
        let form = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
        let refreshed = token_request(&app, "web", &form).await;
        assert_eq!(refreshed.status, 200, "{}", refreshed.text);
        seen = see(&app, "web", refreshed.body).await;
        let refresh = seen.raw["refresh_token"].as_str().unwrap();
        let refresh = introspect(&app, "web", refresh).await;
        for claims in [&seen.access, &seen.introspection, &refresh] {
            let names = scope_names(claims);
            assert!(names.contains(&"tenant"), "{role}: {claims}");
        }
        assert_eq!(seen.access["plan"], "gold", "{role}");
        let roles = strings(&seen.access["realm_access"]["roles"]);
        assert!(roles.contains(&role), "{roles:?}");
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_scope_named_like_an_api_scope_grants_nothing() {
    let (app, db, _) = setup!("kc_mappers_api_scope");
    let api = acme(&app).await;
    ada(&api, json!({ "plan": ["gold"] })).await;
    api.create(
        "/client-scopes",
        json!({ "name": "reports:read", "protocol": "openid-connect",
                "protocolMappers": [attribute("plan", "plan", "plan", "String")] }),
    )
    .await;
    api.web(
        "web",
        json!({ "defaultClientScopes": ["reports:read", "profile"], "optionalClientScopes": [] }),
    )
    .await;
    let seen = sign_in(&app, "web", "openid").await;
    assert_eq!(scope_names(&seen.access), ["openid", "profile"]);
    assert_eq!(seen.access["plan"], "gold", "its mappers still run");
    let (_, landing, _) = authorize(&app, "web", "openid reports:read").await;
    assert_eq!(landing.param("error").as_deref(), Some("invalid_scope"));
    db.cleanup().await;
}

/// The roles a mapper writes are for the token's readers: the Admin API
/// goes by the stored ones. And only who administers the realm writes
/// mappers.
#[tokio::test(flavor = "multi_thread")]
async fn a_mapped_role_does_not_administer() {
    let (app, db, _) = setup!("kc_mappers_roles");
    let api = acme(&app).await;
    let robot = api
        .web(
            "robot",
            json!({ "serviceAccountsEnabled": true, "protocolMappers": [
                mapper("admin", "oidc-hardcoded-role-mapper",
                       json!({ "role": "realm-management.realm-admin" }))
            ] }),
        )
        .await;
    let token = || async {
        let answer = token_request(&app, "robot", &[("grant_type", "client_credentials")]).await;
        assert_eq!(answer.status, 200, "{}", answer.text);
        answer.body["access_token"].as_str().unwrap().to_string()
    };
    let raw = token().await;
    let claims = verify_with_jwks(&app, &raw).await;
    assert_eq!(
        claims["resource_access"]["realm-management"]["roles"],
        json!(["realm-admin"])
    );
    let limited = Api {
        app: &app,
        http: bearer(&raw),
    };
    assert_eq!(limited.try_get("/users").await.status, 403);

    // With `manage-clients` alone: clients, but not mappers.
    let management = api.get("/clients?clientId=realm-management").await[0]["id"].clone();
    let management = management.as_str().unwrap().to_string();
    let account = api
        .get(&format!("/clients/{robot}/service-account-user"))
        .await;
    let grant = |role: &'static str| {
        let path = format!(
            "/users/{}/role-mappings/clients/{management}",
            account["id"].as_str().unwrap()
        );
        let role = format!("/clients/{management}/roles/{role}");
        let api = &api;
        async move {
            let role = api.get(&role).await;
            assert_eq!(api.post(&path, json!([role])).await.status, 204);
        }
    };
    grant("manage-clients").await;
    let hardcoded = mapper(
        "h",
        "oidc-hardcoded-claim-mapper",
        json!({ "claim.name": "h", "claim.value": "h", "jsonType.label": "String",
                "access.token.claim": "true" }),
    );
    let plain = limited.web("plain", json!({})).await;
    let scope = limited
        .create("/client-scopes", json!({ "name": "s" }))
        .await;
    let models = [
        format!("/clients/{plain}/protocol-mappers/models"),
        format!("/client-scopes/{scope}/protocol-mappers/models"),
    ];
    for models in &models {
        assert_eq!(limited.get(models).await, json!([]));
        assert_eq!(limited.post(models, hardcoded.clone()).await.status, 403);
    }
    for (path, body) in [
        (
            "/clients",
            json!({ "clientId": "x", "protocolMappers": [hardcoded.clone()] }),
        ),
        (
            "/client-scopes",
            json!({ "name": "x", "protocolMappers": [hardcoded.clone()] }),
        ),
    ] {
        let answer = limited.post(path, body).await;
        assert_eq!(answer.status, 403, "{path}: {}", answer.text);
    }
    let with = json!({ "protocolMappers": [hardcoded.clone()] });
    let path = format!("/clients/{plain}");
    assert_eq!(limited.put(&path, with.clone()).await.status, 403);
    // One it sends back as it was is no change.
    assert_eq!(api.put(&path, with).await.status, 204);
    let as_is = limited.get(&path).await;
    assert_eq!(limited.put(&path, as_is).await.status, 204);
    let without = limited.put(&path, json!({ "protocolMappers": [] })).await;
    assert_eq!(without.status, 403);
    // Nor the other things that decide what tokens say, on any path.
    api.create("/roles", json!({ "name": "offline" })).await;
    let offline = api.get("/roles/offline").await;
    let phone = api.scope_id("phone").await;
    let email = api.scope_id("email").await;
    let scope_path = format!("/client-scopes/{scope}");
    let stored = json!({ "name": "s", "protocolMappers": [attribute("a", "a", "a", "String")] });
    assert_eq!(api.put(&scope_path, stored.clone()).await.status, 204);
    let before = (api.get(&path).await, api.get(&scope_path).await);
    let mapped = before.1["protocolMappers"][0]["id"].as_str().unwrap();
    let hardcoded_here = || json!([hardcoded.clone()]);
    let refused = [
        (
            "PUT",
            scope_path.clone(),
            json!({ "name": "s", "protocolMappers": hardcoded_here() }),
        ),
        (
            "PUT",
            scope_path.clone(),
            json!({ "name": "s", "protocolMappers": [] }),
        ),
        ("PUT", scope_path.clone(), json!({ "name": "renamed" })),
        (
            "PUT",
            scope_path.clone(),
            json!({ "name": "s", "attributes": { "include.in.token.scope": "false" } }),
        ),
        ("DELETE", scope_path.clone(), json!(null)),
        (
            "PUT",
            format!("/client-scopes/{email}"),
            json!({ "name": "mail" }),
        ),
        (
            "POST",
            format!("{scope_path}/protocol-mappers/add-models"),
            hardcoded_here(),
        ),
        (
            "PUT",
            format!("{scope_path}/protocol-mappers/models/{mapped}"),
            hardcoded.clone(),
        ),
        (
            "DELETE",
            format!("{scope_path}/protocol-mappers/models/{mapped}"),
            json!(null),
        ),
        (
            "POST",
            format!("{path}/protocol-mappers/add-models"),
            hardcoded_here(),
        ),
        (
            "PUT",
            format!("{path}/default-client-scopes/{scope}"),
            json!({}),
        ),
        (
            "DELETE",
            format!("{path}/default-client-scopes/{email}"),
            json!(null),
        ),
        (
            "PUT",
            format!("{path}/optional-client-scopes/{scope}"),
            json!({}),
        ),
        (
            "DELETE",
            format!("{path}/optional-client-scopes/{phone}"),
            json!(null),
        ),
        (
            "PUT",
            format!("/default-default-client-scopes/{scope}"),
            json!({}),
        ),
        (
            "DELETE",
            format!("/default-default-client-scopes/{email}"),
            json!(null),
        ),
        (
            "PUT",
            format!("/default-optional-client-scopes/{scope}"),
            json!({}),
        ),
        (
            "DELETE",
            format!("/default-optional-client-scopes/{phone}"),
            json!(null),
        ),
        ("PUT", path.clone(), json!({ "defaultClientScopes": ["s"] })),
        ("PUT", path.clone(), json!({ "optionalClientScopes": [] })),
        ("PUT", path.clone(), json!({ "fullScopeAllowed": false })),
        (
            "POST",
            format!("{path}/scope-mappings/realm"),
            json!([offline.clone()]),
        ),
        (
            "DELETE",
            format!("{path}/scope-mappings/realm"),
            json!(null),
        ),
        (
            "POST",
            format!("{path}/scope-mappings/clients/{management}"),
            json!([{ "name": "manage-clients" }]),
        ),
        (
            "DELETE",
            format!("{path}/scope-mappings/clients/{management}"),
            json!(null),
        ),
        (
            "POST",
            format!("{scope_path}/scope-mappings/realm"),
            json!([offline.clone()]),
        ),
        (
            "DELETE",
            format!("{scope_path}/scope-mappings/realm"),
            json!(null),
        ),
        (
            "POST",
            "/clients".into(),
            json!({ "clientId": "y", "defaultClientScopes": ["s"] }),
        ),
        (
            "POST",
            "/clients".into(),
            json!({ "clientId": "y", "fullScopeAllowed": false }),
        ),
    ];
    for (method, path, body) in refused {
        let answer = match method {
            "POST" => limited.post(&path, body.clone()).await,
            "PUT" => limited.put(&path, body.clone()).await,
            _ => limited.delete(&path).await,
        };
        assert_eq!(
            answer.status, 403,
            "{method} {path} {body}: {}",
            answer.text
        );
    }
    assert_eq!(before, (api.get(&path).await, api.get(&scope_path).await));
    let same = limited.put(&scope_path, before.1.clone()).await;
    assert_eq!(same.status, 204, "{}", same.text);
    // A scope nothing hangs on yet is a client manager's to change.
    let empty = json!({ "name": "empty" });
    let empty = limited.create("/client-scopes", empty).await;
    let empty = format!("/client-scopes/{empty}");
    let renamed = limited.put(&empty, json!({ "name": "bare" })).await;
    assert_eq!(renamed.status, 204, "{}", renamed.text);
    assert_eq!(limited.delete(&empty).await.status, 204);

    grant("manage-realm").await;
    assert_eq!(limited.post(&models[1], hardcoded).await.status, 201);
    // The scopes of a client that can do more than the caller, or that is
    // built in, are not theirs to change.
    let strong = api
        .web("strong", json!({ "serviceAccountsEnabled": true }))
        .await;
    let account = api
        .get(&format!("/clients/{strong}/service-account-user"))
        .await;
    let viewer = api
        .get(&format!("/clients/{management}/roles/view-events"))
        .await;
    let to_strong = format!(
        "/users/{}/role-mappings/clients/{management}",
        account["id"].as_str().unwrap()
    );
    assert_eq!(
        api.post(&to_strong, json!([viewer.clone()])).await.status,
        204
    );
    for (client, status) in [(&strong, 403), (&management, 400), (&plain, 204)] {
        let link = format!("/clients/{client}/optional-client-scopes/{scope}");
        let linked = limited.put(&link, json!({})).await;
        assert_eq!(linked.status, status, "{}", linked.text);
        let gone = limited.delete(&link).await;
        assert_eq!(gone.status, status, "{}", gone.text);
    }
    // Nor is a scope for admin roles the caller does not hold.
    let events = api
        .create("/client-scopes", json!({ "name": "events" }))
        .await;
    let events = format!("/client-scopes/{events}");
    let of_events = format!("{events}/scope-mappings/clients/{management}");
    assert_eq!(api.post(&of_events, json!([viewer])).await.status, 204);
    let renamed = limited.put(&events, json!({ "name": "other" })).await;
    assert_eq!(renamed.status, 403, "{}", renamed.text);
    assert_eq!(limited.delete(&events).await.status, 403);
    // Of the admin roles, only its own go in a client's scope.
    let admin_scope = format!("{path}/scope-mappings/clients/{management}");
    let mut found = Vec::new();
    for role in ["realm-admin", "view-users", "manage-clients"] {
        let answer = limited.post(&admin_scope, json!([{ "name": role }])).await;
        found.push(answer.status);
    }
    assert_eq!(found, [403, 403, 204]);

    // An example token is about a user: it takes seeing them.
    let user = ada(&api, json!({})).await;
    let example =
        format!("/clients/{plain}/evaluate-scopes/generate-example-access-token?userId={user}");
    assert_eq!(limited.try_get(&example).await.status, 403);
    grant("view-users").await;
    assert_eq!(limited.try_get(&example).await.status, 200);

    // Without the full scope it administers with the roles in its scope.
    let robot = format!("/clients/{robot}");
    let narrowed = api.put(&robot, json!({ "fullScopeAllowed": false })).await;
    assert_eq!(narrowed.status, 204, "{}", narrowed.text);
    assert_eq!(limited.try_get(&path).await.status, 403);
    let mapped = api
        .post(
            &format!("{robot}/scope-mappings/clients/{management}"),
            json!([{ "name": "manage-clients" }]),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);
    assert_eq!(limited.try_get(&path).await.status, 200);
    assert_eq!(limited.try_get("/users").await.status, 403);
    db.cleanup().await;
}

/// A token of a user, issued to an application, administers nothing,
/// whatever admin roles the user holds and its client's scope has.
#[tokio::test(flavor = "multi_thread")]
async fn an_applications_token_administers_nothing_whatever_its_scope() {
    let (app, db, pool) = setup!("kc_mappers_admin_scope");
    let api = acme(&app).await;
    let user = ada(&api, json!({})).await;
    api.web("full", json!({})).await;
    api.web("bare", json!({ "fullScopeAllowed": false })).await;
    let some = api.web("some", json!({ "fullScopeAllowed": false })).await;
    let management = api.get("/clients?clientId=realm-management").await[0]["id"].clone();
    let management = management.as_str().unwrap().to_string();
    let to_scope = format!("/clients/{some}/scope-mappings/clients/{management}");
    let mapped = api
        .post(
            &to_scope,
            json!([{ "name": "view-clients" }, { "name": "view-users" }]),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);
    // At the deployment's own endpoints a client has the id it is stored
    // under; a realm's token of a user stays inside the realm.
    let answers = |client: &'static str| {
        let (app, pool) = (&app, &pool);
        async move {
            let in_realm = sign_in(app, client, "openid").await;
            let stays = in_realm.raw["access_token"].as_str().unwrap();
            let in_realm_only = Api {
                app,
                http: bearer(stays),
            };
            assert_eq!(in_realm_only.try_get("/clients").await.status, 401);

            let (id,): (String,) = sqlx::query_as(
                "SELECT client_id FROM hekatekey_keycloak_clients WHERE keycloak_client_id = $1",
            )
            .bind(client)
            .fetch_one(pool)
            .await
            .unwrap();
            let request = Authorize::new(&id, REDIRECT).set("scope", "openid");
            let browser = Browser::new(app);
            let page = browser.open(&request.url(&app.url(""))).await;
            let landing = browser.login(&page.page(), EMAIL, PASSWORD).await;
            let answer = send(
                Client::new()
                    .post(app.url("/oauth/token"))
                    .basic_auth(&id, Some(SECRET))
                    .form(&[
                        ("grant_type", "authorization_code"),
                        ("code", landing.param("code").expect("a code").as_str()),
                        ("redirect_uri", REDIRECT),
                        ("code_verifier", request.verifier.as_deref().unwrap()),
                    ]),
            )
            .await;
            assert_eq!(answer.status, 200, "{}", answer.text);
            let as_user = Api {
                app,
                http: bearer(answer.body["access_token"].as_str().unwrap()),
            };
            let mut found = Vec::new();
            for path in ["/clients", "/users", "/roles"] {
                found.push(as_user.try_get(path).await.status);
            }
            let made = as_user.post("/roles", json!({ "name": "made" })).await;
            found.push(made.status);
            // The organization role follows the client's scope too.
            (found, in_realm.access.get("role").cloned())
        }
    };
    let none = vec![403, 403, 403, 403];

    assert_eq!(answers("full").await, (none.clone(), Some(json!("member"))));
    assert_eq!(answers("bare").await, (none.clone(), None));
    assert_eq!(answers("some").await, (none.clone(), None));

    // A member holds what they were given.
    let role = format!("/clients/{management}/roles/view-clients");
    let role = api.get(&role).await;
    let to_user = format!("/users/{user}/role-mappings/clients/{management}");
    assert_eq!(api.post(&to_user, json!([role])).await.status, 204);
    assert_eq!(answers("full").await.0, none);
    assert_eq!(answers("bare").await.0, none);
    assert_eq!(answers("some").await.0, none);

    for role in ["admin", "owner"] {
        sqlx::query("UPDATE hekatekey_memberships SET role = $1 WHERE user_id = $2")
            .bind(role)
            .bind(user.parse::<uuid::Uuid>().unwrap())
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(answers("full").await, (none.clone(), Some(json!(role))));
        assert_eq!(answers("bare").await, (none.clone(), None), "{role}");
        assert_eq!(answers("some").await, (none.clone(), None), "{role}");
    }

    // Stored as text it restricts as well, here and in the tokens.
    sqlx::query(
        "UPDATE hekatekey_keycloak_client_extras \
         SET extras = jsonb_set(extras, '{fullScopeAllowed}', '\"false\"') \
         WHERE extras -> 'fullScopeAllowed' = 'false'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        api.get(&format!("/clients/{some}")).await["fullScopeAllowed"],
        false
    );
    assert_eq!(answers("some").await, (none.clone(), None));
    assert_eq!(answers("bare").await, (none, None));
    db.cleanup().await;
}

/// UserInfo, introspection and an exchanged token answer for the token they
/// are given, not for the sign-in it came from.
#[tokio::test(flavor = "multi_thread")]
async fn a_narrower_token_shows_only_what_it_carries() {
    let (app, db, _) = setup!("kc_mappers_narrow");
    let api = acme(&app).await;
    let user = ada(&api, json!({})).await;
    let other = api.web("api", json!({})).await;
    let hidden = |name: &str, claim: &str| {
        json!({
            "name": name, "attributes": { "include.in.token.scope": "false" },
            "protocolMappers": [mapper(name, "oidc-hardcoded-claim-mapper",
                json!({ "claim.name": claim, "claim.value": "yes", "jsonType.label": "String",
                        "access.token.claim": "true", "introspection.token.claim": "true",
                        "userinfo.token.claim": "true" }))]
        })
    };
    api.create("/client-scopes", hidden("vault", "vault")).await;
    let web = api
        .web(
            "web",
            json!({ "defaultClientScopes": ["basic", "roles", "email"],
                    "optionalClientScopes": ["vault", "phone"],
                    "attributes": { "standard.token.exchange.enabled": "true" } }),
        )
        .await;
    api.create("/roles", json!({ "name": "auditor" })).await;
    let auditor = api.get("/roles/auditor").await;
    let to_user = format!("/users/{user}/role-mappings/realm");
    assert_eq!(api.post(&to_user, json!([auditor])).await.status, 204);
    let call = format!("/clients/{other}/roles");
    api.create(&call, json!({ "name": "call" })).await;
    let call = api.get(&format!("{call}/call")).await;
    let to_user = format!("/users/{user}/role-mappings/clients/{other}");
    assert_eq!(api.post(&to_user, json!([call])).await.status, 204);

    let whole = sign_in(&app, "web", "openid vault").await;
    assert_eq!(whole.access["vault"], "yes");
    assert_eq!(whole.introspection["vault"], "yes");
    assert_eq!(whole.userinfo["vault"], "yes");
    assert_eq!(
        whole.access["client_scopes"],
        json!(["basic", "roles", "vault"])
    );

    // A default scope the client gets later is not the token's.
    let late = api.create("/client-scopes", hidden("late", "late")).await;
    let link = format!("/clients/{web}/default-client-scopes/{late}");
    assert_eq!(api.put(&link, json!({})).await.status, 204);
    let raw_token = whole.raw["access_token"].as_str().unwrap();
    assert!(introspect(&app, "web", raw_token)
        .await
        .get("late")
        .is_none());
    assert!(userinfo(&app, raw_token).await.get("late").is_none());

    let exchange = |token: String, scope: Option<&'static str>| {
        let app = &app;
        async move {
            let mut form = vec![
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                ),
                ("subject_token", token.as_str()),
                (
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:access_token",
                ),
            ];
            form.extend(scope.map(|scope| ("scope", scope)));
            let answer = token_request(app, "web", &form).await;
            assert_eq!(answer.status, 200, "{}", answer.text);
            answer.body["access_token"].as_str().unwrap().to_string()
        }
    };
    for (scope, has_email) in [(None, true), (Some("email"), true)] {
        let raw = exchange(raw_token.to_string(), scope).await;
        let claims = verify_with_jwks(&app, &raw).await;
        let answer = introspect(&app, "web", &raw).await;
        for seen in [&claims, &answer] {
            let realm = strings(&seen["realm_access"]["roles"]);
            assert!(realm.contains(&"auditor"), "{seen}");
            assert_eq!(
                seen["resource_access"]["api"]["roles"],
                json!(["call"]),
                "{seen}"
            );
            assert_eq!(seen["vault"], "yes", "{seen}");
            assert_eq!(seen.get("email").is_some(), has_email, "{seen}");
            assert!(seen.get("late").is_none(), "{seen}");
        }
        assert_eq!(claims["realm_access"], answer["realm_access"]);
        assert_eq!(claims["resource_access"], answer["resource_access"]);
    }

    // A refresh for less: `vault` is not asked for again.
    let refreshed = token_request(
        &app,
        "web",
        &[
            ("grant_type", "refresh_token"),
            (
                "refresh_token",
                whole.raw["refresh_token"].as_str().unwrap(),
            ),
            ("scope", "openid"),
        ],
    )
    .await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);
    let narrow = see(&app, "web", refreshed.body).await;
    for claims in [&narrow.access, &narrow.introspection, &narrow.userinfo] {
        assert!(claims.get("vault").is_none(), "{claims}");
    }
    let raw = exchange(
        narrow.raw["access_token"].as_str().unwrap().to_string(),
        None,
    )
    .await;
    assert!(introspect(&app, "web", &raw).await.get("vault").is_none());

    // Keycloak's standard token exchange takes `audience` as a client id and
    // only keeps one the token already carries. `api` is there because the
    // user holds a role of that client. `peer` is a real client and is not
    // an audience of this token, so the exchange does not add it. A client
    // that only appears in `aud` still cannot exchange.
    api.web(
        "peer",
        json!({ "attributes": { "standard.token.exchange.enabled": "true" } }),
    )
    .await;
    let held = token_request(
        &app,
        "web",
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", raw_token),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("audience", "api"),
        ],
    )
    .await;
    assert_eq!(held.status, 200, "{}", held.text);
    let held_token = held.body["access_token"].as_str().unwrap();
    let held_claims = verify_with_jwks(&app, held_token).await;
    assert_eq!(held_claims["aud"], "api", "{held_claims}");
    assert_eq!(held_claims["azp"], "web", "{held_claims}");
    assert_eq!(
        held_claims["resource_access"]["api"]["roles"],
        json!(["call"]),
        "{held_claims}"
    );
    let stolen = token_request(
        &app,
        "peer",
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", raw_token),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
        ],
    )
    .await;
    assert_eq!(stolen.status, 400, "{}", stolen.text);
    assert_eq!(stolen.body["error"], "invalid_request");
    let unavailable = token_request(
        &app,
        "web",
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", raw_token),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("audience", "peer"),
        ],
    )
    .await;
    assert_eq!(unavailable.status, 400, "{}", unavailable.text);
    assert_eq!(unavailable.body["error"], "invalid_request");
    assert_eq!(
        unavailable.body["error_description"],
        "Requested audience not available: peer"
    );
    let unknown = token_request(
        &app,
        "web",
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", raw_token),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("audience", "no-such-client"),
        ],
    )
    .await;
    assert_eq!(unknown.status, 400, "{}", unknown.text);
    assert_eq!(unknown.body["error"], "invalid_client");
    assert_eq!(unknown.body["error_description"], "Audience not found");
    db.cleanup().await;
}

/// However much a client's mappers say, its tokens stay ones this server
/// accepts.
#[tokio::test(flavor = "multi_thread")]
async fn mappers_never_make_a_token_the_server_refuses() {
    let (app, db, _) = setup!("kc_mappers_size");
    let api = acme(&app).await;
    ada(&api, json!({})).await;
    let many: Vec<Value> = (0..64)
        .map(|i| {
            mapper(
                &format!("m{i}"),
                "oidc-hardcoded-claim-mapper",
                json!({ "claim.name": format!("c{i}"), "claim.value": "v".repeat(1000),
                        "jsonType.label": "String", "access.token.claim": "true",
                        "id.token.claim": "true" }),
            )
        })
        .collect();
    let client = api.web("web", json!({ "protocolMappers": many })).await;
    let seen = sign_in(&app, "web", "openid").await;
    for (kind, claims) in [("access_token", &seen.access), ("id_token", &seen.id)] {
        assert!(seen.raw[kind].as_str().unwrap().len() <= MAX_TOKEN_BYTES);
        let mapped = (0..64).filter(|i| claims.get(format!("c{i}")).is_some());
        assert!((1..64).contains(&mapped.count()), "{kind}");
    }
    assert_eq!(seen.userinfo["sub"], seen.access["sub"]);
    assert_eq!(seen.introspection["active"], true);
    let models = format!("/clients/{client}/protocol-mappers/models");
    let more = api.post(&models, attribute("x", "x", "x", "String")).await;
    assert_eq!(more.status, 400, "{}", more.text);
    db.cleanup().await;
}

/// A realm that got its client scopes before they had mappers.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_realm_gets_its_mappers_and_service_account_scope() {
    let (app, db, pool) = setup!("kc_mappers_upgrade");
    let api = acme(&app).await;
    let robot = api
        .web("robot", json!({ "serviceAccountsEnabled": true }))
        .await;
    let web = api.web("web", json!({})).await;
    for statement in [
        "DELETE FROM hekatekey_keycloak_protocol_mappers",
        "DELETE FROM hekatekey_keycloak_client_scope_links l \
         USING hekatekey_keycloak_client_scopes s \
         WHERE s.scope_id = l.scope_id AND s.name = 'service_account'",
        "UPDATE hekatekey_keycloak_client_scopes_seeded SET mappers = FALSE",
    ] {
        sqlx::query(statement).execute(&pool).await.unwrap();
    }
    let has = |client: &Value| strings(&client["defaultClientScopes"]).contains(&"service_account");
    let answer = token_request(&app, "robot", &[("grant_type", "client_credentials")]).await;
    let token = answer.body["access_token"].as_str().unwrap();
    let claims = verify_with_jwks(&app, token).await;
    assert_eq!(claims["clientHost"], "127.0.0.1");
    assert!(has(&api.get(&format!("/clients/{robot}")).await));
    assert!(!has(&api.get(&format!("/clients/{web}")).await));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_clients_mappers_and_scopes_are_updated_as_terraform_sends_them() {
    let (app, db, _) = setup!("kc_mappers_update");
    let api = acme(&app).await;
    // The provider's `keycloak_openid_user_attribute_protocol_mapper`:
    // absent switches as empty strings, no id.
    let client = api.web("web", json!({})).await;
    let models = format!("/clients/{client}/protocol-mappers/models");
    let mut sent = attribute("dept", "dept", "dept", "String");
    sent["config"]["multivalued"] = json!("false");
    sent["config"]["aggregate.attrs"] = json!("false");
    let id = api.create(&models, sent.clone()).await;
    let read = api.get(&format!("{models}/{id}")).await;
    assert_eq!(read["config"], sent["config"]);

    // A representation without the lists leaves them; one with a list
    // makes it the client's, and a mapper of the same name keeps its id.
    let path = format!("/clients/{client}");
    let before = api.get(&path).await;
    assert_eq!(api.put(&path, json!({ "name": "Web" })).await.status, 204);
    let after = api.get(&path).await;
    assert_eq!(after["name"], "Web");
    for kept in [
        "protocolMappers",
        "defaultClientScopes",
        "optionalClientScopes",
    ] {
        assert_eq!(after[kept], before[kept], "{kept}");
    }
    let mut moved = attribute("dept", "dept", "department", "String");
    moved["config"]["userinfo.token.claim"] = json!("false");
    let changed = json!({
        "protocolMappers": [moved, attribute("level", "level", "level", "int")],
        "defaultClientScopes": ["profile"], "optionalClientScopes": ["email"]
    });
    let answer = api.put(&path, changed).await;
    assert_eq!(answer.status, 204, "{}", answer.text);
    let after = api.get(&path).await;
    let mappers = after["protocolMappers"].as_array().unwrap();
    assert_eq!(mappers.len(), 2);
    assert_eq!(mappers[0]["id"], json!(id));
    assert_eq!(mappers[0]["config"]["claim.name"], "department");
    assert_eq!(after["defaultClientScopes"], json!(["profile"]));
    assert_eq!(after["optionalClientScopes"], json!(["email"]));
    assert_eq!(
        api.put(&path, json!({ "protocolMappers": [] }))
            .await
            .status,
        204
    );
    assert_eq!(api.get(&models).await, json!([]));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_consent_page_shows_the_scopes_own_texts() {
    let (app, db, _) = setup!("kc_mappers_consent");
    let api = acme(&app).await;
    ada(&api, json!({ "plan": ["gold"], "region": ["north"] })).await;
    let scope = |name: &str, shown: bool, claim: &str| {
        json!({
            "name": name, "protocol": "openid-connect",
            "attributes": { "include.in.token.scope": "true",
                            "display.on.consent.screen": shown.to_string(),
                            "consent.screen.text": format!("The {name} of your account") },
            "protocolMappers": [attribute(name, claim, claim, "String")]
        })
    };
    api.create("/client-scopes", scope("billing", true, "plan"))
        .await;
    api.create("/client-scopes", scope("hidden", false, "region"))
        .await;
    let client = api
        .web(
            "web",
            json!({ "consentRequired": true,
                    "defaultClientScopes": ["profile", "hidden"], "optionalClientScopes": ["billing"] }),
        )
        .await;
    let (browser, landing, request) = authorize(&app, "web", "openid billing").await;
    let page = landing.page();
    assert!(
        page.body.contains("The billing of your account"),
        "{}",
        page.body
    );
    assert!(
        !page.body.contains("The hidden of your account"),
        "{}",
        page.body
    );
    let landing = browser.approve(&page).await;
    let raw = redeem(&app, "web", &landing, &request).await;
    let seen = see(&app, "web", raw).await;
    assert_eq!(seen.access["plan"], "gold");
    assert_eq!(seen.access["region"], "north");

    // A scope the client gets afterwards is not what the user agreed to.
    let later = api
        .create("/client-scopes", scope("later", true, "plan"))
        .await;
    let billing = api.scope_id("billing").await;
    let path = format!("/clients/{client}");
    for (change, id) in [("default", &later), ("optional", &billing)] {
        let link = format!("{path}/{change}-client-scopes/{id}");
        let answer = if change == "default" {
            api.put(&link, json!({})).await
        } else {
            api.delete(&link).await
        };
        assert_eq!(answer.status, 204, "{link}: {}", answer.text);
    }
    let refresh = seen.raw["refresh_token"].as_str().unwrap();
    let again = token_request(
        &app,
        "web",
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert_eq!(again.status, 200, "{}", again.text);
    let again = see(&app, "web", again.body).await;
    for claims in [
        &again.access,
        &again.id,
        &again.userinfo,
        &again.introspection,
    ] {
        assert!(claims.get("plan").is_none(), "{claims}");
        assert_eq!(claims["region"], "north");
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_export_brings_its_scopes_and_mappers() {
    let (app, db, pool) = setup!("kc_mappers_import");
    let export = json!({
        "realm": "acme",
        "enabled": true,
        "clientScopes": [
            { "id": "b1", "name": "profile", "protocol": "openid-connect",
              "attributes": { "include.in.token.scope": "true" },
              "protocolMappers": [attribute("username", "username", "preferred_username", "String")] },
            { "id": "b2", "name": "tenant", "protocol": "openid-connect",
              "attributes": { "include.in.token.scope": "false" },
              "protocolMappers": [
                  attribute("tenant", "tenant", "tenant.name", "String"),
                  mapper("script", "oidc-script-based-protocol-mapper", json!({})),
                  attribute("forged", "tenant", "sub", "String") ] },
            { "id": "b3", "name": "role_list", "protocol": "saml" }
        ],
        "defaultDefaultClientScopes": ["profile", "tenant"],
        "defaultOptionalClientScopes": [],
        "clients": [{
            "clientId": "web", "enabled": true, "publicClient": false,
            "clientAuthenticatorType": "client-secret", "secret": SECRET,
            "redirectUris": [REDIRECT], "standardFlowEnabled": true,
            "defaultClientScopes": ["profile", "tenant", "missing"], "optionalClientScopes": [],
            "protocolMappers": [attribute("dept", "dept", "dept", "String")]
        }],
        "users": [{
            "username": "ada", "email": EMAIL, "emailVerified": true, "enabled": true,
            "attributes": { "tenant": ["north"], "dept": ["R&D"] }
        }]
    });
    let parsed = parse_realm_export(export.to_string().as_bytes()).unwrap();
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut String::new);
    let reported = |subject: &str, text: &str| {
        plan.findings
            .iter()
            .any(|f| f.subject == subject && f.message.contains(text))
    };
    assert!(
        reported("client-scope:tenant", "\"script\" not imported"),
        "{:?}",
        plan.findings
    );
    assert!(
        reported("client-scope:tenant", "\"forged\" not imported"),
        "{:?}",
        plan.findings
    );
    // Twice, as a re-run does.
    for _ in 0..2 {
        let summary = import(
            &pool,
            &plan,
            &RegistrationPolicy::default(),
            &ImportRun::new(TotpSeeds::AsTheyCame),
        )
        .await
        .unwrap();
        assert_eq!(summary.client_scopes, 3);
        assert!(
            summary
                .findings
                .iter()
                .any(|f| f.message.contains("\"missing\"")),
            "{:?}",
            summary.findings
        );
    }
    let hash = hekatekey_identity::credential::hash_password(PASSWORD).unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_credentials (user_id, password_hash) \
         SELECT user_id, $2 FROM hekatekey_users WHERE email = $1",
    )
    .bind(EMAIL)
    .bind(&hash)
    .execute(&pool)
    .await
    .unwrap();

    let seen = sign_in(&app, "web", "openid").await;
    for claims in [&seen.access, &seen.id, &seen.userinfo, &seen.introspection] {
        assert_eq!(claims["preferred_username"], "ada", "{claims}");
        assert_eq!(claims["tenant"], json!({ "name": "north" }));
        assert_eq!(claims["dept"], "R&D");
        assert!(claims.get("email").is_none(), "{claims}");
        assert!(
            claims.get("name").is_none(),
            "only the export's mappers: {claims}"
        );
    }
    assert_eq!(scope_names(&seen.access), ["openid", "profile"]);
    // Older than Keycloak 25: the claims that had no scope then stay.
    assert!(seen.access["auth_time"].is_i64());
    db.cleanup().await;
}

fn role_names(list: &Value) -> Vec<&str> {
    let list = list.as_array().unwrap_or_else(|| panic!("a list: {list}"));
    list.iter().map(|v| v["name"].as_str().unwrap()).collect()
}

fn sorted(list: &Value) -> Vec<&str> {
    let mut all = strings(list);
    all.sort_unstable();
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn scope_mappings_are_managed_as_in_keycloak() {
    let (app, db, _) = setup!("kc_scope_mappings_api");
    let api = acme(&app).await;
    let client = api.web("web", json!({ "fullScopeAllowed": false })).await;
    let other = api.web("api", json!({})).await;
    let scope = api
        .create("/client-scopes", json!({ "name": "billing" }))
        .await;
    for name in ["reader", "writer"] {
        api.create(
            "/roles",
            json!({ "name": name, "attributes": { "a": ["b"] } }),
        )
        .await;
        let role = json!({ "name": format!("api-{name}") });
        api.create(&format!("/clients/{other}/roles"), role).await;
    }
    let reader = api.get("/roles/reader").await;
    let writer = api.get("/roles/writer").await;
    let contained = api.post("/roles/writer/composites", json!([reader])).await;
    assert_eq!(contained.status, 204, "{}", contained.text);

    for base in [
        format!("/clients/{client}/scope-mappings"),
        format!("/client-scopes/{scope}/scope-mappings"),
    ] {
        assert_eq!(api.get(&base).await, json!({}), "{base}");
        let realm = format!("{base}/realm");
        assert_eq!(api.get(&realm).await, json!([]));
        assert_eq!(
            role_names(&api.get(&format!("{realm}/available")).await),
            [
                "owner",
                "admin",
                "member",
                "viewer",
                "default-roles-acme",
                "offline_access",
                "reader",
                "uma_authorization",
                "writer"
            ]
        );
        let mapped = api.post(&realm, json!([{ "id": writer["id"] }])).await;
        assert_eq!(mapped.status, 204, "{}", mapped.text);
        // Twice is once.
        assert_eq!(api.post(&realm, json!([writer])).await.status, 204);
        let listed = api.get(&realm).await;
        assert_eq!(role_names(&listed), ["writer"]);
        assert!(listed[0].get("attributes").is_none(), "brief: {listed}");
        assert_eq!(listed[0]["composite"], true);
        assert!(!role_names(&api.get(&format!("{realm}/available")).await).contains(&"writer"));
        let composite = api.get(&format!("{realm}/composite")).await;
        assert_eq!(role_names(&composite), ["reader", "writer"]);
        assert!(composite[0].get("attributes").is_none());
        let full = format!("{realm}/composite?briefRepresentation=false");
        assert_eq!(api.get(&full).await[0]["attributes"], json!({ "a": ["b"] }));

        let of_client = format!("{base}/clients/{other}");
        let mapped = api
            .post(&of_client, json!([{ "name": "api-reader" }]))
            .await;
        assert_eq!(mapped.status, 204, "{}", mapped.text);
        assert_eq!(role_names(&api.get(&of_client).await), ["api-reader"]);
        assert_eq!(
            role_names(&api.get(&format!("{of_client}/available")).await),
            ["api-writer"]
        );
        assert_eq!(
            role_names(&api.get(&format!("{of_client}/composite")).await),
            ["api-reader"]
        );

        let all = api.get(&base).await;
        assert_eq!(role_names(&all["realmMappings"]), ["writer"]);
        assert_eq!(all["clientMappings"]["api"]["id"], json!(other));
        assert_eq!(all["clientMappings"]["api"]["client"], "api");
        assert_eq!(
            role_names(&all["clientMappings"]["api"]["mappings"]),
            ["api-reader"]
        );

        let missing = "6f1c3b0e-2d4a-4c8e-9b7f-1a2b3c4d5e6f";
        let refused = api.post(&realm, json!([{ "id": missing }])).await;
        assert_eq!(refused.status, 404);
        assert_eq!(refused.body["error"], "Role not found", "{}", refused.text);
        let refused = api.post(&of_client, json!([{ "name": "nope" }])).await;
        assert_eq!(refused.status, 404);
        let refused = api.try_get(&format!("{base}/clients/{missing}")).await;
        assert_eq!(refused.status, 404);
        assert_eq!(refused.body["error"], "Could not find client");

        // One, then the rest without a body.
        let gone = send(api.http.delete(api.url(&realm)).json(&json!([writer]))).await;
        assert_eq!(gone.status, 204, "{}", gone.text);
        assert_eq!(api.get(&realm).await, json!([]));
        assert_eq!(api.delete(&of_client).await.status, 204);
        assert_eq!(api.get(&base).await, json!({}));
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_the_full_scope_gets_only_the_roles_in_it() {
    let (app, db, _) = setup!("kc_scope_mappings_tokens");
    let api = acme(&app).await;
    let user = ada(&api, json!({ "plan": ["gold"] })).await;
    let other = api.web("api", json!({})).await;
    let client = api.web("web", json!({ "fullScopeAllowed": false })).await;
    let path = format!("/clients/{client}");
    for name in ["auditor", "reader", "writer", "secret"] {
        api.create("/roles", json!({ "name": name })).await;
    }
    for (owner, name) in [(&other, "call"), (&other, "admin-api"), (&client, "use")] {
        api.create(&format!("/clients/{owner}/roles"), json!({ "name": name }))
            .await;
    }
    let role = |path: String| {
        let api = &api;
        async move { api.get(&path).await }
    };
    let held = |to: String, roles: Value| {
        let api = &api;
        async move {
            let answer = api.post(&to, roles).await;
            assert_eq!(answer.status, 204, "{to}: {}", answer.text);
        }
    };
    let reader = role("/roles/reader".into()).await;
    held("/roles/writer/composites".into(), json!([reader])).await;
    let mut all = Vec::new();
    for name in ["auditor", "writer", "secret"] {
        all.push(role(format!("/roles/{name}")).await);
    }
    let mappings = format!("/users/{user}/role-mappings");
    held(format!("{mappings}/realm"), json!(all)).await;
    let call = role(format!("/clients/{other}/roles/call")).await;
    let admin_api = role(format!("/clients/{other}/roles/admin-api")).await;
    held(
        format!("{mappings}/clients/{other}"),
        json!([call, admin_api]),
    )
    .await;
    let own = role(format!("/clients/{client}/roles/use")).await;
    held(format!("{mappings}/clients/{client}"), json!([own])).await;

    // Its own roles, always; nothing else yet.
    let seen = sign_in(&app, "web", "openid").await;
    for claims in [&seen.access, &seen.introspection] {
        assert!(claims.get("realm_access").is_none(), "{claims}");
        assert_eq!(
            claims["resource_access"],
            json!({ "web": { "roles": ["use"] } })
        );
    }
    assert!(!audience_of(&seen.access["aud"]).contains(&"account"));

    // A mapping of the client, with what it contains; one the user does
    // not hold adds nothing.
    held(
        format!("{path}/scope-mappings/realm"),
        json!([role("/roles/writer".into()).await]),
    )
    .await;
    held(
        format!("{path}/scope-mappings/clients/{other}"),
        json!([{ "name": "call" }]),
    )
    .await;
    // And one of an optional scope, when it is asked for.
    let scope = api
        .create(
            "/client-scopes",
            json!({ "name": "audit", "protocolMappers":
                    [attribute("plan", "plan", "plan", "String")] }),
        )
        .await;
    held(
        format!("/client-scopes/{scope}/scope-mappings/realm"),
        json!([role("/roles/auditor".into()).await]),
    )
    .await;
    let linked = api
        .put(&format!("{path}/optional-client-scopes/{scope}"), json!({}))
        .await;
    assert_eq!(linked.status, 204, "{}", linked.text);
    let seen = sign_in(&app, "web", "openid").await;
    assert_eq!(
        sorted(&seen.access["realm_access"]["roles"]),
        ["reader", "writer"]
    );
    assert_eq!(
        seen.access["resource_access"],
        json!({ "api": { "roles": ["call"] }, "web": { "roles": ["use"] } })
    );
    // The clients whose roles are in the token are in its audience.
    assert!(audience_of(&seen.access["aud"]).contains(&"api"));
    let seen = sign_in(&app, "web", "openid audit").await;
    assert_eq!(
        sorted(&seen.access["realm_access"]["roles"]),
        ["auditor", "reader", "writer"]
    );
    assert_eq!(seen.access["plan"], "gold");
    assert!(scope_names(&seen.access).contains(&"audit"));

    // A scope for some roles is not for a user with none of them: neither
    // its name nor its claims, from the next token on.
    let auditor = role("/roles/auditor".into()).await;
    let taken = api
        .http
        .delete(api.url(&format!("{mappings}/realm")))
        .json(&json!([auditor]));
    assert_eq!(send(taken).await.status, 204);
    let refresh = seen.raw["refresh_token"].as_str().unwrap();
    let again = token_request(
        &app,
        "web",
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert_eq!(again.status, 200, "{}", again.text);
    let again = see(&app, "web", again.body).await;
    assert_eq!(
        sorted(&again.access["realm_access"]["roles"]),
        ["reader", "writer"]
    );
    assert!(!scope_names(&again.access).contains(&"audit"));
    for claims in [
        &again.access,
        &again.id,
        &again.userinfo,
        &again.introspection,
    ] {
        assert!(claims.get("plan").is_none(), "{claims}");
    }

    // The full scope again: all of them, Hekatekey's own too.
    let widened = api.put(&path, json!({ "fullScopeAllowed": true })).await;
    assert_eq!(widened.status, 204, "{}", widened.text);
    let seen = sign_in(&app, "web", "openid").await;
    assert_eq!(
        sorted(&seen.access["realm_access"]["roles"]),
        [
            "default-roles-acme",
            "member",
            "offline_access",
            "reader",
            "secret",
            "uma_authorization",
            "writer"
        ]
    );
    assert_eq!(
        sorted(&seen.access["resource_access"]["api"]["roles"]),
        ["admin-api", "call"]
    );
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_clients_scopes_are_evaluated_without_a_sign_in() {
    let (app, db, pool) = setup!("kc_evaluate_scopes");
    let api = acme(&app).await;
    let user = ada(&api, json!({ "plan": ["gold"] })).await;
    let other = api.web("api", json!({})).await;
    let client = api
        .web(
            "web",
            json!({ "fullScopeAllowed": false,
                    "defaultClientScopes": ["basic", "roles"], "optionalClientScopes": ["email"],
                    "protocolMappers": [attribute("plan", "plan", "plan", "String")] }),
        )
        .await;
    api.create("/roles", json!({ "name": "auditor" })).await;
    let call = format!("/clients/{other}/roles");
    api.create(&call, json!({ "name": "call" })).await;
    api.create(&call, json!({ "name": "other" })).await;
    let call = api.get(&format!("{call}/call")).await;
    for path in [
        format!("/users/{user}/role-mappings/clients/{other}"),
        format!("/clients/{client}/scope-mappings/clients/{other}"),
    ] {
        assert_eq!(api.post(&path, json!([call])).await.status, 204);
    }
    let base = format!("/clients/{client}/evaluate-scopes");

    let mappers = api
        .get(&format!("{base}/protocol-mappers?scope=openid"))
        .await;
    let mappers = mappers.as_array().unwrap();
    let from = |container: &str| {
        let found = mappers.iter().filter(|m| m["containerName"] == container);
        let mut names: Vec<&str> = found.map(|m| m["mapperName"].as_str().unwrap()).collect();
        names.sort_unstable();
        names
    };
    assert_eq!(
        from("roles"),
        ["audience resolve", "client roles", "realm roles"]
    );
    assert_eq!(from("basic"), ["auth_time", "sub"]);
    assert_eq!(from(""), ["plan"]);
    assert_eq!(mappers.len(), 6);
    let own = mappers.iter().find(|m| m["mapperName"] == "plan").unwrap();
    assert_eq!(own["containerType"], "client");
    assert_eq!(own["containerId"], json!(client));
    assert_eq!(own["protocolMapper"], "oidc-usermodel-attribute-mapper");
    assert_eq!(mappers[0]["containerType"], "client-scope");
    let more = api
        .get(&format!("{base}/protocol-mappers?scope=email"))
        .await;
    assert_eq!(more.as_array().unwrap().len(), 8);

    let roles = |container: &str, which: &str| {
        let path = format!("{base}/scope-mappings/{container}/{which}?scope=openid");
        let api = &api;
        async move { api.get(&path).await }
    };
    assert_eq!(role_names(&roles(&other, "granted").await), ["call"]);
    assert_eq!(role_names(&roles(&other, "not-granted").await), ["other"]);
    assert_eq!(roles("acme", "granted").await, json!([]));
    assert_eq!(
        role_names(&roles("acme", "not-granted").await),
        [
            "owner",
            "admin",
            "member",
            "viewer",
            "auditor",
            "default-roles-acme",
            "offline_access",
            "uma_authorization"
        ]
    );
    let unknown = api
        .try_get(&format!("{base}/scope-mappings/nowhere/granted"))
        .await;
    assert_eq!(unknown.status, 404);
    assert_eq!(unknown.body["error"], "Role Container not found");

    // What the examples say is what a sign-in gives.
    let example = |kind: &str, more: &str| {
        format!("{base}/generate-example-{kind}?scope=openid%20email&userId={user}{more}")
    };
    let count = "SELECT count(*) FROM hekatekey_refresh_families";
    let before: i64 = sqlx::query_scalar(count).fetch_one(&pool).await.unwrap();
    let access = api.get(&example("access-token", "")).await;
    let id = api.get(&example("id-token", "")).await;
    let info = api.get(&example("userinfo", "")).await;
    let after: i64 = sqlx::query_scalar(count).fetch_one(&pool).await.unwrap();
    assert_eq!(before, after, "nobody signed in");
    let seen = sign_in(&app, "web", "openid email").await;
    for (example, real) in [
        (&access, &seen.access),
        (&id, &seen.id),
        (&info, &seen.userinfo),
    ] {
        for name in [
            "iss",
            "sub",
            "aud",
            "azp",
            "scope",
            "plan",
            "email",
            "email_verified",
            "client_id",
            "realm_access",
            "resource_access",
            "typ",
            "org_id",
            "role",
        ] {
            assert_eq!(example.get(name), real.get(name), "{name}");
        }
    }
    assert_eq!(
        access["resource_access"],
        json!({ "api": { "roles": ["call"] } })
    );
    assert_eq!(access["email"], EMAIL);

    let narrowed = api
        .get(&example("access-token", "&audience=api%20nobody"))
        .await;
    assert_eq!(narrowed["aud"], json!(["api"]));
    for (path, message) in [
        (
            format!("{base}/generate-example-access-token"),
            "No userId provided",
        ),
        (
            format!("{base}/generate-example-userinfo?userId=6f1c3b0e-2d4a-4c8e-9b7f-1a2b3c4d5e6f"),
            "No user found",
        ),
    ] {
        let answer = api.try_get(&path).await;
        assert_eq!(answer.status, 404, "{path}");
        assert_eq!(answer.body["error"], message, "{path}");
    }
    api.web("third", json!({})).await;
    let missing = api.try_get(&example("id-token", "&audience=third")).await;
    assert_eq!(missing.status, 404);
    assert_eq!(
        missing.body["error"],
        "Requested audience not available: third"
    );
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_export_brings_its_scope_mappings() {
    let (app, db, pool) = setup!("kc_scope_mappings_import");
    let web = |id: &str, more: Value| {
        let mut client = json!({
            "clientId": id, "enabled": true, "publicClient": false,
            "clientAuthenticatorType": "client-secret", "secret": SECRET,
            "redirectUris": [REDIRECT], "standardFlowEnabled": true,
            "defaultClientScopes": ["roles", "audit"], "optionalClientScopes": []
        });
        let more = more.as_object().unwrap().clone();
        client.as_object_mut().unwrap().extend(more);
        client
    };
    let export = json!({
        "realm": "acme", "enabled": true,
        "clientScopes": [
            { "name": "roles", "protocol": "openid-connect", "protocolMappers": [
                mapper("realm roles", "oidc-usermodel-realm-role-mapper",
                       json!({ "claim.name": "realm_access.roles", "multivalued": "true",
                               "jsonType.label": "String", "access.token.claim": "true" })),
                mapper("client roles", "oidc-usermodel-client-role-mapper",
                       json!({ "claim.name": "resource_access.${client_id}.roles",
                               "multivalued": "true", "jsonType.label": "String",
                               "access.token.claim": "true" })) ] },
            { "name": "audit", "protocol": "openid-connect" },
            { "name": "offline_access", "protocol": "openid-connect" }
        ],
        "scopeMappings": [
            { "clientScope": "offline_access", "roles": ["offline_access"] },
            { "clientScope": "audit", "roles": ["auditor"] },
            { "client": "web", "roles": ["reader", "gone"] }
        ],
        "clientScopeMappings": { "api": [{ "client": "web", "roles": ["call"] }] },
        "clients": [web("web", json!({ "fullScopeAllowed": false })), web("api", json!({}))],
        "roles": {
            "realm": [{ "name": "reader" }, { "name": "auditor" }, { "name": "secret" }],
            "client": { "api": [{ "name": "call" }, { "name": "other" }] }
        },
        "users": [{
            "username": "ada", "email": EMAIL, "emailVerified": true, "enabled": true,
            "realmRoles": ["reader", "auditor", "secret"],
            "clientRoles": { "api": ["call", "other"] }
        }]
    });
    let parsed = parse_realm_export(export.to_string().as_bytes()).unwrap();
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut String::new);
    for _ in 0..2 {
        let summary = import(
            &pool,
            &plan,
            &RegistrationPolicy::default(),
            &ImportRun::new(TotpSeeds::AsTheyCame),
        )
        .await
        .unwrap();
        let about: Vec<&str> = summary
            .findings
            .iter()
            .filter(|f| f.message.contains("scope mapping"))
            .map(|f| f.message.as_str())
            .collect();
        assert_eq!(about.len(), 1, "{about:?}");
        assert!(about[0].contains("\"gone\""), "{about:?}");
    }
    let hash = hekatekey_identity::credential::hash_password(PASSWORD).unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_credentials (user_id, password_hash) \
         SELECT user_id, $2 FROM hekatekey_users WHERE email = $1",
    )
    .bind(EMAIL)
    .bind(&hash)
    .execute(&pool)
    .await
    .unwrap();
    let seen = sign_in(&app, "web", "openid").await;
    assert_eq!(
        sorted(&seen.access["realm_access"]["roles"]),
        ["auditor", "reader"]
    );
    assert_eq!(
        seen.access["resource_access"],
        json!({ "api": { "roles": ["call"] } })
    );
    let seen = sign_in(&app, "api", "openid").await;
    assert!(strings(&seen.access["realm_access"]["roles"]).contains(&"secret"));
    db.cleanup().await;
}

/// Every change to what tokens say is in the audit log, as an update of the
/// client or client scope.
#[tokio::test(flavor = "multi_thread")]
async fn changes_to_mappers_and_scope_mappings_are_audited() {
    let (app, db, pool) = setup!("kc_mappers_audit");
    let api = acme(&app).await;
    let client = api.web("web", json!({})).await;
    let scope = api.create("/client-scopes", json!({ "name": "s" })).await;
    api.create("/roles", json!({ "name": "reader" })).await;
    let reader = api.get("/roles/reader").await;
    for (path, event, key) in [
        (format!("/clients/{client}"), "client_updated", "clientId"),
        (
            format!("/client-scopes/{scope}"),
            "client_scope_updated",
            "scopeId",
        ),
    ] {
        let models = format!("{path}/protocol-mappers/models");
        let made = api
            .create(&models, attribute("a", "a", "a", "String"))
            .await;
        let one = format!("{models}/{made}");
        let mut changed = attribute("a", "b", "a", "String");
        changed["id"] = json!(made);
        assert_eq!(api.put(&one, changed).await.status, 204);
        assert_eq!(api.delete(&one).await.status, 204);
        let several = json!([attribute("c", "c", "c", "String")]);
        let add = format!("{path}/protocol-mappers/add-models");
        assert_eq!(api.post(&add, several).await.status, 204);
        let roles = format!("{path}/scope-mappings/realm");
        assert_eq!(api.post(&roles, json!([reader])).await.status, 204);
        assert_eq!(api.delete(&roles).await.status, 204);

        let audited: Vec<Value> = sqlx::query_scalar(
            "SELECT metadata FROM hekatekey_audit_events \
             WHERE event_type = $1 AND metadata ? 'changed' ORDER BY created_at, event_id",
        )
        .bind(event)
        .fetch_all(&pool)
        .await
        .unwrap();
        let changed: Vec<&str> = audited
            .iter()
            .map(|event| {
                assert!(event[key].is_string(), "{event}");
                event["changed"].as_str().unwrap()
            })
            .collect();
        let mut expected = vec!["protocolMappers"; 4];
        expected.extend(["scopeMappings"; 2]);
        assert_eq!(changed, expected, "{event}");
    }
    db.cleanup().await;
}

/// Ada signs in to `client` with `scope` and one parameter more.
async fn sign_in_with(app: &App, client: &str, scope: &str, more: (&str, &str)) -> Seen {
    let request = Authorize::new(client, REDIRECT)
        .set("scope", scope)
        .set(more.0, more.1);
    let url = request
        .url(&app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let browser = Browser::new(app);
    let page = browser.open(&url).await;
    let landing = browser.login(&page.page(), EMAIL, PASSWORD).await;
    let raw = redeem(app, client, &landing, &request).await;
    see(app, client, raw).await
}

/// `max_age` asks for `auth_time`, which is in the ID token whether or not a
/// mapper writes it; and no mapper gives an ID token an audience of this
/// server's own.
#[tokio::test(flavor = "multi_thread")]
async fn an_id_token_has_the_auth_time_asked_for_and_no_audience_of_the_server() {
    let (app, db, _) = setup!("kc_mappers_auth_time");
    let api = acme(&app).await;
    ada(&api, json!({})).await;
    let audience = |name: &str| {
        mapper(
            name,
            "oidc-audience-mapper",
            json!({ "included.custom.audience": name, "id.token.claim": "true",
                    "access.token.claim": "true" }),
        )
    };
    let bare = json!({
        "defaultClientScopes": ["profile"],
        "protocolMappers": [audience("account"), audience("ledger")]
    });
    api.web("web", bare).await;
    let plain = sign_in(&app, "web", "openid").await;
    assert!(plain.id.get("auth_time").is_none(), "{}", plain.id);
    assert_eq!(plain.id["aud"], json!(["web", "ledger"]));
    let asked = sign_in_with(&app, "web", "openid", ("max_age", "3600")).await;
    assert!(asked.id["auth_time"].is_i64(), "{}", asked.id);
    let refresh = asked.raw["refresh_token"].as_str().unwrap();
    let form = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    let again = token_request(&app, "web", &form).await;
    let again = see(&app, "web", again.body).await;
    assert_eq!(again.id["auth_time"], asked.id["auth_time"]);
    db.cleanup().await;
}

/// Offline access that is for some roles is not for who holds none of them:
/// their refresh token ends with the session.
#[tokio::test(flavor = "multi_thread")]
async fn offline_access_for_some_roles_is_theirs_alone() {
    let (app, db, pool) = setup!("kc_mappers_offline");
    let api = acme(&app).await;
    let user = ada(&api, json!({})).await;
    api.web("web", json!({ "directAccessGrantsEnabled": true }))
        .await;
    api.create("/roles", json!({ "name": "traveller" })).await;
    let role = json!([api.get("/roles/traveller").await]);
    let scope = api.scope_id("offline_access").await;
    let to_scope = format!("/client-scopes/{scope}/scope-mappings/realm");
    let built_in = api.get(&to_scope).await;
    let removed = send(api.http.delete(api.url(&to_scope)).json(&built_in)).await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    assert_eq!(api.post(&to_scope, role.clone()).await.status, 204);

    let password = [
        ("grant_type", "password"),
        ("username", EMAIL),
        ("password", PASSWORD),
        ("scope", "openid offline_access"),
    ];
    let offline = || async {
        let found: Vec<bool> = sqlx::query_scalar(
            "SELECT offline FROM hekatekey_refresh_families ORDER BY created_at DESC LIMIT 2",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        found
    };
    for holds in [false, true] {
        if holds {
            let to_user = format!("/users/{user}/role-mappings/realm");
            assert_eq!(api.post(&to_user, role.clone()).await.status, 204);
        }
        let by_code = sign_in(&app, "web", "openid offline_access").await;
        let by_password = token_request(&app, "web", &password).await;
        assert_eq!(by_password.status, 200, "{}", by_password.text);
        assert_eq!(offline().await, [holds, holds]);
        for raw in [&by_code.raw, &by_password.body] {
            let scope = raw["scope"].as_str().unwrap();
            assert_eq!(scope.contains("offline_access"), holds, "{scope}");
            // Either way it refreshes: the session is there while it matters.
            let refresh = raw["refresh_token"].as_str().unwrap();
            let form = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
            let again = token_request(&app, "web", &form).await;
            assert_eq!(again.status, 200, "{}", again.text);
        }
    }
    db.cleanup().await;
}

/// The realm `acme` with an owner of its own, and that owner, an operator too.
async fn owned_acme<'a>(app: &'a App, pool: &PgPool) -> (Client, Api<'a>) {
    let (owner, me) = signup(app, "owner@example.com", "Acme").await;
    let owner_id = me["user"]["userId"].as_str().unwrap().parse().unwrap();
    let admin = app.state.storage().admin.clone();
    admin.grant_platform_admin(owner_id).await.unwrap();
    let named = sqlx::query("UPDATE hekatekey_organizations SET slug = 'acme'");
    named.execute(pool).await.unwrap();
    let token = send(
        Client::new()
            .post(app.url("/realms/master/protocol/openid-connect/token"))
            .form(&[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "owner@example.com"),
                ("password", PASSWORD),
            ]),
    )
    .await;
    let http = bearer(token.body["access_token"].as_str().unwrap());
    (owner, Api { app, http })
}

/// An agent of the realm `acme` that may act for its members.
struct RealmAgent<'a> {
    app: &'a App,
    key: DpopKey,
    id: String,
    client: String,
    issuer: String,
    endpoint: String,
}

impl<'a> RealmAgent<'a> {
    /// One for `resources`, or for the realm itself when there are none.
    async fn create(app: &'a App, owner: &Client, resources: &[&str]) -> RealmAgent<'a> {
        let key = DpopKey::generate();
        let agent = json!({
            "mayActFor": "members", "scopes": ["reports:read"], "resources": resources,
        });
        let agent = create_agent(app, owner, &key, agent).await;
        let url = app.url("/realms/acme/.well-known/openid-configuration");
        let discovered = send(Client::new().get(url)).await.body;
        let text = |value: &Value| value.as_str().unwrap().to_string();
        RealmAgent {
            app,
            key,
            id: text(&agent["agentId"]),
            client: text(&agent["clientId"]),
            issuer: text(&discovered["issuer"]),
            endpoint: text(&discovered["token_endpoint"]),
        }
    }

    /// Exchange `subject` for a token to act with, for `audience`.
    async fn act_with(&self, subject: &str, audience: &str) -> Resp {
        let assertion = self.key.assertion(&self.client, &self.issuer);
        let form = [
            ("grant_type", TOKEN_EXCHANGE),
            ("subject_token", subject),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("audience", audience),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", assertion.as_str()),
        ];
        let url = self.app.url("/realms/acme/protocol/openid-connect/token");
        let proof = self.key.proof("POST", &self.endpoint, None, None);
        send(Client::new().post(url).header("DPoP", proof).form(&form)).await
    }

    /// Introspect `token` as this agent client.
    async fn introspect(&self, token: &str) -> Value {
        let assertion = self.key.assertion(&self.client, &self.issuer);
        let form = [
            ("token", token),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", assertion.as_str()),
        ];
        let url = self
            .app
            .url("/realms/acme/protocol/openid-connect/token/introspect");
        let answer = send(Client::new().post(url).form(&form)).await;
        assert_eq!(answer.status, 200, "{}", answer.text);
        answer.body
    }
}

/// A token exchanged from another has no role that one did not have, however
/// wide the scope of the client it is issued to.
#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_never_adds_a_role() {
    let (app, db, pool) = setup!("kc_mappers_exchange_roles");
    let (owner, api) = owned_acme(&app, &pool).await;
    let user = ada(&api, json!({})).await;
    api.create("/roles", json!({ "name": "auditor" })).await;
    let auditor = api.get("/roles/auditor").await;
    let to_user = format!("/users/{user}/role-mappings/realm");
    assert_eq!(api.post(&to_user, json!([auditor])).await.status, 204);
    api.web("wide", json!({})).await;
    let narrow = api
        .web(
            "narrow",
            json!({
                "fullScopeAllowed": false,
                "attributes": { "standard.token.exchange.enabled": "true" }
            }),
        )
        .await;
    let agent = RealmAgent::create(&app, &owner, &[]).await;
    for (client, roles) in [("wide", true), ("narrow", false)] {
        let seen = sign_in(&app, client, "openid").await;
        assert_eq!(seen.access.get("role").is_some(), roles, "{}", seen.access);
        let subject = seen.raw["access_token"].as_str().unwrap();
        let answer = agent.act_with(subject, &agent.issuer).await;
        assert_eq!(answer.status, 200, "{}", answer.text);
        let raw = answer.body["access_token"].as_str().unwrap();
        let claims = verify_with_jwks(&app, raw).await;
        let answer = agent.introspect(raw).await;
        assert_eq!(claims["exchanged"], true);
        assert_eq!(claims.get("role").is_some(), roles, "{claims}");
        for seen in [&claims, &answer] {
            let held = seen["realm_access"]["roles"].as_array();
            let has = held.is_some_and(|held| held.contains(&json!("auditor")));
            assert_eq!(has, roles, "{seen}");
            assert_eq!(held.is_some(), roles, "{seen}");
        }
    }

    // Nor does its own client, wider since then and with a hardcoded role.
    let seen = sign_in(&app, "narrow", "openid").await;
    let boss = mapper(
        "boss",
        "oidc-hardcoded-role-mapper",
        json!({ "role": "boss" }),
    );
    let widened = json!({ "fullScopeAllowed": true, "protocolMappers": [boss] });
    let widened = api.put(&format!("/clients/{narrow}"), widened).await;
    assert_eq!(widened.status, 204, "{}", widened.text);
    let form = [
        ("grant_type", TOKEN_EXCHANGE),
        ("subject_token", seen.raw["access_token"].as_str().unwrap()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
    ];
    let answer = token_request(&app, "narrow", &form).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    let raw = answer.body["access_token"].as_str().unwrap();
    let claims = verify_with_jwks(&app, raw).await;
    assert!(claims.get("realm_access").is_none(), "{claims}");
    assert!(claims.get("role").is_none(), "{claims}");
    let now = sign_in(&app, "narrow", "openid").await;
    let held = strings(&now.access["realm_access"]["roles"]);
    assert!(
        held.contains(&"boss") && held.contains(&"auditor"),
        "{held:?}"
    );
    db.cleanup().await;
}

/// A token handed to an agent, and the one the agent gets for it, are for no
/// audience and say no role that the user's token did not, whatever the
/// client's mappers and scope mappings say by then.
#[tokio::test(flavor = "multi_thread")]
async fn a_hand_off_gains_nothing_from_mappers_or_scope_mappings() {
    let Some((pool, db)) = isolated_pool("kc_mappers_hand_off").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let mut settings = settings();
    settings["tokens"] = json!({ "resources": [MCP, DOCS] });
    let app = spawn(&pool, settings).await;
    let (owner, api) = owned_acme(&app, &pool).await;
    let user = ada(&api, json!({})).await;
    api.create("/roles", json!({ "name": "auditor" })).await;
    let auditor = json!([api.get("/roles/auditor").await]);
    let to_user = format!("/users/{user}/role-mappings/realm");
    assert_eq!(api.post(&to_user, auditor.clone()).await.status, 204);
    let exchanges = json!({
        "fullScopeAllowed": false,
        "attributes": { "standard.token.exchange.enabled": "true" }
    });
    let web = api.web("web", exchanges).await;
    let agent = RealmAgent::create(&app, &owner, &[]).await;
    // It may use either resource: what stops it below is the token.
    let of_resources = RealmAgent::create(&app, &owner, &[MCP, DOCS]).await;
    let exchange = |subject: String, more: (&'static str, String)| {
        let app = &app;
        async move {
            let form = [
                ("grant_type", TOKEN_EXCHANGE),
                ("subject_token", subject.as_str()),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
                (more.0, more.1.as_str()),
            ];
            let answer = token_request(app, "web", &form).await;
            assert_eq!(answer.status, 200, "{}: {}", more.0, answer.text);
            answer.body["access_token"].as_str().unwrap().to_string()
        }
    };
    let seen = sign_in(&app, "web", "openid").await;
    assert!(seen.access.get("realm_access").is_none(), "{}", seen.access);
    let whole = seen.raw["access_token"].as_str().unwrap().to_string();
    let for_mcp = exchange(whole.clone(), ("resource", MCP.to_string())).await;

    // From now on the client's tokens say more.
    let mapped = format!("/clients/{web}/scope-mappings/realm");
    assert_eq!(api.post(&mapped, auditor).await.status, 204);
    let mappers = format!("/clients/{web}/protocol-mappers/add-models");
    let audience = |audience: &str| {
        mapper(
            audience,
            "oidc-audience-mapper",
            json!({ "included.custom.audience": audience, "access.token.claim": "true" }),
        )
    };
    let more = json!([
        audience(DOCS),
        audience(&agent.endpoint),
        mapper(
            "boss",
            "oidc-hardcoded-role-mapper",
            json!({ "role": "boss" })
        ),
    ]);
    let added = api.post(&mappers, more).await;
    assert_eq!(added.status, 204, "{}", added.text);
    let now = sign_in(&app, "web", "openid").await.access;
    let held = strings(&now["realm_access"]["roles"]);
    assert!(held.contains(&"boss") && held.contains(&"auditor"), "{now}");
    let audiences = audience_of(&now["aud"]);
    assert!(audiences.contains(&DOCS), "{now}");

    let no_role = |claims: &Value| {
        assert!(claims.get("realm_access").is_none(), "{claims}");
        assert!(claims.get("role").is_none(), "{claims}");
    };
    let realm = agent.issuer.as_str();
    for (subject, agent, audience) in [(whole, &agent, realm), (for_mcp, &of_resources, MCP)] {
        let handed = exchange(subject, ("requested_actor", agent.id.clone())).await;
        let claims = verify_with_jwks(&app, &handed).await;
        // A single audience is a string when the token was asked away from
        // the realm, and a one-element array otherwise.
        assert_eq!(
            audience_of(&claims["aud"]),
            vec![agent.endpoint.as_str()],
            "{claims}"
        );
        assert_eq!(claims["may_act"]["sub"], agent.id);
        no_role(&claims);

        let answer = agent.act_with(&handed, audience).await;
        assert_eq!(answer.status, 200, "{}", answer.text);
        let raw = answer.body["access_token"].as_str().unwrap();
        let claims = verify_with_jwks(&app, raw).await;
        assert_eq!(claims["act"]["sub"], agent.id);
        let audiences = audience_of(&claims["aud"]);
        assert!(audiences.contains(&audience), "{claims}");
        for other in [DOCS, MCP, realm, agent.endpoint.as_str()] {
            let same = other == audience;
            assert_eq!(audiences.contains(&other), same, "{other}: {claims}");
        }
        no_role(&claims);

        let answer = agent.act_with(&handed, DOCS).await;
        assert_eq!(answer.status, 400, "{}", answer.text);
        assert_eq!(answer.body["error"], "invalid_target");
    }
    db.cleanup().await;
}

/// Old adapters read `session_state` and `nonce` from the access token when
/// the realm client carries Keycloak's backwards-compatible mappers. A
/// client without them, or with the switches off, does not. A refresh keeps
/// both claims on the access token and drops `nonce` from the ID token.
#[tokio::test(flavor = "multi_thread")]
async fn old_adapters_read_session_state_and_nonce_from_the_access_token() {
    let (app, db, _) = setup!("kc_mappers_session_nonce");
    let api = acme(&app).await;
    ada(&api, json!({})).await;
    api.web("plain", json!({})).await;
    api.web(
        "legacy",
        json!({
            "protocolMappers": [
                sign_in_claim("session", "oidc-session-state-mapper", true, true),
                sign_in_claim("nonce", "oidc-nonce-backwards-compatible-mapper", true, true),
            ]
        }),
    )
    .await;
    api.web(
        "off",
        json!({
            "protocolMappers": [
                sign_in_claim("session", "oidc-session-state-mapper", false, false),
                sign_in_claim("nonce", "oidc-nonce-backwards-compatible-mapper", false, false),
            ]
        }),
    )
    .await;

    let plain = sign_in(&app, "plain", "openid").await;
    assert!(
        plain.access.get("session_state").is_none(),
        "{}",
        plain.access
    );
    assert!(plain.access.get("nonce").is_none(), "{}", plain.access);

    let seen = sign_in(&app, "legacy", "openid").await;
    let session = seen.raw["session_state"].as_str().expect("session_state");
    assert_eq!(seen.id["sid"], session);
    assert_eq!(seen.id["nonce"], "n-456");
    assert_eq!(seen.access["session_state"], session);
    assert_eq!(seen.access["nonce"], "n-456");
    assert_eq!(seen.id["session_state"], session);
    assert_eq!(seen.introspection["session_state"], session);
    assert_eq!(seen.introspection["nonce"], "n-456");
    assert!(
        seen.userinfo.get("session_state").is_none(),
        "{}",
        seen.userinfo
    );
    assert!(seen.userinfo.get("nonce").is_none(), "{}", seen.userinfo);

    let off = sign_in(&app, "off", "openid").await;
    assert!(off.access.get("session_state").is_none(), "{}", off.access);
    assert!(off.access.get("nonce").is_none(), "{}", off.access);
    assert!(off.id.get("session_state").is_none(), "{}", off.id);
    assert_eq!(off.id["nonce"], "n-456");

    let refresh = seen.raw["refresh_token"].as_str().unwrap();
    let again = token_request(
        &app,
        "legacy",
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert_eq!(again.status, 200, "{}", again.text);
    let refreshed = see(&app, "legacy", again.body).await;
    assert_eq!(refreshed.access["session_state"], session);
    assert_eq!(refreshed.access["nonce"], "n-456");
    assert_eq!(refreshed.introspection["nonce"], "n-456");
    assert!(refreshed.id.get("nonce").is_none(), "{}", refreshed.id);
    assert_eq!(refreshed.id["sid"], session);
    db.cleanup().await;
}

/// Keycloak `SessionStateMapper` implements UserInfo. With
/// `userinfo.token.claim` true, or with that key absent while the ID-token
/// switch is true, UserInfo carries `session_state` (the same id as the
/// token response). An explicit false leaves it off. `nonce` stays off
/// UserInfo: that mapper does not implement it.
#[tokio::test(flavor = "multi_thread")]
async fn session_state_mapper_writes_userinfo_when_the_switch_is_on() {
    let (app, db, _) = setup!("kc_ss_userinfo");
    let api = acme(&app).await;
    ada(&api, json!({})).await;
    let session_mapper = |userinfo: Option<bool>| {
        let mut config = json!({
            "access.token.claim": "true",
            "id.token.claim": "true",
            "introspection.token.claim": "true"
        });
        if let Some(on) = userinfo {
            config["userinfo.token.claim"] = json!(if on { "true" } else { "false" });
        }
        mapper("session", "oidc-session-state-mapper", config)
    };
    api.web(
        "shown",
        json!({ "protocolMappers": [session_mapper(Some(true))] }),
    )
    .await;
    api.web(
        "followed",
        json!({ "protocolMappers": [session_mapper(None)] }),
    )
    .await;
    api.web(
        "hidden",
        json!({ "protocolMappers": [session_mapper(Some(false))] }),
    )
    .await;

    let shown = sign_in(&app, "shown", "openid").await;
    let session = shown.raw["session_state"].as_str().expect("session_state");
    assert_eq!(shown.access["session_state"], session);
    assert_eq!(shown.id["session_state"], session);
    assert_eq!(shown.introspection["session_state"], session);
    assert_eq!(shown.userinfo["session_state"], session);
    assert!(shown.userinfo.get("nonce").is_none(), "{}", shown.userinfo);

    let followed = sign_in(&app, "followed", "openid").await;
    let followed_session = followed.raw["session_state"]
        .as_str()
        .expect("session_state");
    assert_eq!(followed.userinfo["session_state"], followed_session);

    let hidden = sign_in(&app, "hidden", "openid").await;
    assert!(
        hidden.access.get("session_state").is_some(),
        "{}",
        hidden.access
    );
    assert!(
        hidden.userinfo.get("session_state").is_none(),
        "{}",
        hidden.userinfo
    );
    db.cleanup().await;
}

fn session_note(name: &str, note: &str, claim: &str, json_type: &str) -> Value {
    mapper(
        name,
        "oidc-usersessionmodel-note-mapper",
        json!({
            "user.session.note": note, "claim.name": claim, "jsonType.label": json_type,
            "access.token.claim": "true", "id.token.claim": "true",
            "userinfo.token.claim": "true", "introspection.token.claim": "true"
        }),
    )
}

/// A user's sign-in records the notes Keycloak keeps of it (`client_id`,
/// `clientHost`, `clientAddress`, `AUTH_TIME`), and a session-note mapper
/// puts them on the access token, the ID token, UserInfo and introspection,
/// including after refresh.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_sign_in_keeps_the_session_notes_a_mapper_asks_for() {
    let (app, db, _) = setup!("kc_mappers_session_notes");
    let api = acme(&app).await;
    ada(&api, json!({})).await;
    api.web("plain", json!({})).await;
    api.web(
        "noted",
        json!({
            "protocolMappers": [
                session_note("address", "clientAddress", "clientAddress", "String"),
                session_note("host", "clientHost", "clientHost", "String"),
                session_note("caller", "client_id", "caller", "String"),
                session_note("when", "AUTH_TIME", "when", "long"),
            ]
        }),
    )
    .await;

    let plain = sign_in(&app, "plain", "openid").await;
    assert!(
        plain.access.get("clientAddress").is_none(),
        "{}",
        plain.access
    );
    assert!(plain.access.get("caller").is_none(), "{}", plain.access);

    let seen = sign_in(&app, "noted", "openid").await;
    let address = seen.access["clientAddress"]
        .as_str()
        .expect("clientAddress");
    assert!(!address.is_empty(), "{}", seen.access);
    assert_eq!(seen.access["clientHost"], address);
    assert_eq!(seen.access["caller"], "noted");
    assert_eq!(seen.access["when"], seen.access["auth_time"]);
    for claims in [&seen.id, &seen.userinfo, &seen.introspection] {
        assert_eq!(claims["clientAddress"], address, "{claims}");
        assert_eq!(claims["caller"], "noted", "{claims}");
        assert_eq!(claims["when"], seen.access["auth_time"], "{claims}");
    }

    let refresh = seen.raw["refresh_token"].as_str().unwrap();
    let again = token_request(
        &app,
        "noted",
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert_eq!(again.status, 200, "{}", again.text);
    let refreshed = see(&app, "noted", again.body).await;
    assert_eq!(refreshed.access["clientAddress"], address);
    assert_eq!(refreshed.access["caller"], "noted");
    assert_eq!(refreshed.introspection["caller"], "noted");
    db.cleanup().await;
}

fn pairwise_mapper(salt: Option<&str>, sector: Option<&str>) -> Value {
    let mut config = serde_json::Map::new();
    if let Some(salt) = salt {
        config.insert("pairwiseSubAlgorithmSalt".into(), json!(salt));
    }
    if let Some(sector) = sector {
        config.insert("sectorIdentifierUri".into(), json!(sector));
    }
    mapper(
        "pairwise",
        "oidc-sha256-pairwise-sub-mapper",
        Value::Object(config),
    )
}

/// `oidc-sha256-pairwise-sub-mapper`: the stored salt is the one imported,
/// a blank salt is generated, and access, ID, UserInfo and introspection use
/// Keycloak's salted SHA-256 pairwise `sub`. The refresh token keeps the
/// local user id. Two sectors differ. Several redirect hosts and no sector
/// URI leave `sub` as the local id.
#[tokio::test(flavor = "multi_thread")]
async fn a_sha256_pairwise_mapper_sets_the_salted_sub() {
    let (app, db, _) = setup!("kc_mappers_pairwise");
    let api = acme(&app).await;
    ada(&api, json!({})).await;
    api.web("plain", json!({})).await;
    let local = sign_in(&app, "plain", "openid").await.access["sub"]
        .as_str()
        .unwrap()
        .to_string();

    let salt = "salt-0123456789abcdef";
    let paired = api.web("paired", json!({})).await;
    let made = api
        .post(
            &format!("/clients/{paired}/protocol-mappers/models"),
            pairwise_mapper(Some(salt), Some("https://app.example.test/sector.json")),
        )
        .await;
    assert_eq!(made.status, 201, "{}", made.text);
    let stored = api
        .get(&format!(
            "/clients/{paired}/protocol-mappers/models/{}",
            id_of(&made)
        ))
        .await;
    assert_eq!(stored["config"]["pairwiseSubAlgorithmSalt"], salt);

    let expected =
        hekatekey_identity::subject::keycloak_pairwise_sub("app.example.test", &local, salt);
    assert_ne!(expected, local);
    let seen = sign_in(&app, "paired", "openid").await;
    for claims in [&seen.access, &seen.id, &seen.userinfo, &seen.introspection] {
        assert_eq!(claims["sub"], expected, "{claims}");
    }

    let refresh = seen.raw["refresh_token"].as_str().unwrap();
    let wrapped = verify_with_jwks(&app, refresh).await;
    assert_eq!(wrapped["sub"], local);
    let again = token_request(
        &app,
        "paired",
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert_eq!(again.status, 200, "{}", again.text);
    let next_refresh = again.body["refresh_token"].as_str().unwrap().to_string();
    let refreshed = see(&app, "paired", again.body).await;
    assert_eq!(refreshed.access["sub"], expected);
    assert_eq!(refreshed.id["sub"], expected);
    assert_eq!(refreshed.userinfo["sub"], expected);
    assert_eq!(refreshed.introspection["sub"], expected);
    let wrapped_again = verify_with_jwks(&app, &next_refresh).await;
    assert_eq!(wrapped_again["sub"], local);

    let other = api.web("other", json!({})).await;
    let other_made = api
        .post(
            &format!("/clients/{other}/protocol-mappers/models"),
            pairwise_mapper(Some(salt), Some("https://other.example.test/sector.json")),
        )
        .await;
    assert_eq!(other_made.status, 201, "{}", other_made.text);
    let other_expected =
        hekatekey_identity::subject::keycloak_pairwise_sub("other.example.test", &local, salt);
    let other_seen = sign_in(&app, "other", "openid").await;
    assert_eq!(other_seen.access["sub"], other_expected);
    assert_ne!(other_seen.access["sub"], expected);

    let fresh = api.web("fresh", json!({})).await;
    let generated = api
        .post(
            &format!("/clients/{fresh}/protocol-mappers/models"),
            pairwise_mapper(None, Some("https://app.example.test/sector.json")),
        )
        .await;
    assert_eq!(generated.status, 201, "{}", generated.text);
    let generated_salt = api
        .get(&format!(
            "/clients/{fresh}/protocol-mappers/models/{}",
            id_of(&generated)
        ))
        .await["config"]["pairwiseSubAlgorithmSalt"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        uuid::Uuid::parse_str(&generated_salt).is_ok(),
        "{generated_salt}"
    );
    let fresh_seen = sign_in(&app, "fresh", "openid").await;
    assert_eq!(
        fresh_seen.access["sub"],
        hekatekey_identity::subject::keycloak_pairwise_sub(
            "app.example.test",
            &local,
            &generated_salt
        )
    );

    let refused = api
        .post(
            &format!("/clients/{fresh}/protocol-mappers/models"),
            mapper(
                "bad-sector",
                "oidc-sha256-pairwise-sub-mapper",
                json!({
                    "pairwiseSubAlgorithmSalt": salt,
                    "sectorIdentifierUri": "not a uri"
                }),
            ),
        )
        .await;
    assert_eq!(refused.status, 400, "{}", refused.text);

    api.web(
        "split",
        json!({
            "redirectUris": [REDIRECT, "https://other.example.test/cb"],
            "protocolMappers": [pairwise_mapper(Some(salt), None)]
        }),
    )
    .await;
    let split = sign_in(&app, "split", "openid").await;
    assert_eq!(split.access["sub"], local);
    assert_eq!(split.id["sub"], local);
    assert_eq!(split.userinfo["sub"], local);
    db.cleanup().await;
}

/// `oidc-admin-api-audience-mapper`: the access token and its introspection
/// gain `{frontend}/admin/realms/{realm}`. The ID token does not, even when
/// `id.token.claim` is set. With the access switch off, only introspection
/// gains it. `lightweight.claim` is stored and does not change the token.
#[tokio::test(flavor = "multi_thread")]
async fn an_admin_api_audience_mapper_adds_the_realm_admin_url() {
    let (app, db, _) = setup!("kc_mappers_admin_aud");
    let api = acme(&app).await;
    ada(&api, json!({})).await;
    api.web("plain", json!({})).await;
    let admin = app.url("/admin/realms/acme");
    let has = |aud: &Value| audience_of(aud).contains(&admin.as_str());

    let plain = sign_in(&app, "plain", "openid").await;
    assert!(!has(&plain.access["aud"]), "{}", plain.access);
    assert!(!has(&plain.id["aud"]), "{}", plain.id);
    assert!(!has(&plain.introspection["aud"]), "{}", plain.introspection);

    let client = api.web("admin-aud", json!({})).await;
    let models = format!("/clients/{client}/protocol-mappers/models");
    let made = api
        .post(
            &models,
            mapper(
                "admin-api",
                "oidc-admin-api-audience-mapper",
                json!({
                    "access.token.claim": "true",
                    "introspection.token.claim": "true",
                    "id.token.claim": "true",
                    "lightweight.claim": "true"
                }),
            ),
        )
        .await;
    assert_eq!(made.status, 201, "{}", made.text);
    let stored = api.get(&format!("{models}/{}", id_of(&made))).await;
    assert_eq!(stored["protocolMapper"], "oidc-admin-api-audience-mapper");
    assert_eq!(stored["config"]["lightweight.claim"], "true");
    let seen = sign_in(&app, "admin-aud", "openid").await;
    assert!(has(&seen.access["aud"]), "{}", seen.access);
    assert!(has(&seen.introspection["aud"]), "{}", seen.introspection);
    assert!(!has(&seen.id["aud"]), "{}", seen.id);
    assert!(seen.userinfo.get("aud").is_none(), "{}", seen.userinfo);
    assert_eq!(seen.access["typ"], "Bearer");

    let off = api.web("admin-aud-off", json!({})).await;
    let off_made = api
        .post(
            &format!("/clients/{off}/protocol-mappers/models"),
            mapper(
                "admin-api",
                "oidc-admin-api-audience-mapper",
                json!({
                    "access.token.claim": "false",
                    "introspection.token.claim": "true",
                    "id.token.claim": "true"
                }),
            ),
        )
        .await;
    assert_eq!(off_made.status, 201, "{}", off_made.text);
    let hidden = sign_in(&app, "admin-aud-off", "openid").await;
    assert!(!has(&hidden.access["aud"]), "{}", hidden.access);
    assert!(
        has(&hidden.introspection["aud"]),
        "{}",
        hidden.introspection
    );
    assert!(!has(&hidden.id["aud"]), "{}", hidden.id);
    db.cleanup().await;
}

/// `gui.order` orders the consent page (a missing or non-numeric order is
/// 10000). `include.in.openid.provider.metadata` off leaves the scope out
/// of discovery; a missing flag leaves it in, and `openid` stays first.
#[tokio::test(flavor = "multi_thread")]
async fn scope_order_and_metadata_follow_the_client_scope_attributes() {
    let (app, db, _) = setup!("kc_scope_order");
    let api = acme(&app).await;
    ada(&api, json!({})).await;
    let scope = |name: &str, order: &str, metadata: Option<&str>| {
        let mut attributes = serde_json::Map::new();
        attributes.insert("include.in.token.scope".into(), json!("true"));
        attributes.insert("display.on.consent.screen".into(), json!("true"));
        attributes.insert("consent.screen.text".into(), json!(format!("Shown {name}")));
        attributes.insert("gui.order".into(), json!(order));
        if let Some(metadata) = metadata {
            attributes.insert(
                "include.in.openid.provider.metadata".into(),
                json!(metadata),
            );
        }
        json!({
            "name": name,
            "protocol": "openid-connect",
            "attributes": attributes,
        })
    };
    // Requested as later, sooner, rest. The page must show 1, then 20,
    // then the non-numeric order, whatever the request said.
    api.create("/client-scopes", scope("sooner", "1", Some("false")))
        .await;
    api.create("/client-scopes", scope("later", "20", Some("TRUE")))
        .await;
    api.create("/client-scopes", scope("rest", "nope", None))
        .await;
    api.web(
        "web",
        json!({
            "consentRequired": true,
            "defaultClientScopes": ["profile"],
            "optionalClientScopes": ["sooner", "later", "rest"]
        }),
    )
    .await;

    let discovery: Value = reqwest::get(app.url("/realms/acme/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let scopes = discovery["scopes_supported"].as_array().unwrap();
    assert_eq!(scopes[0], "openid", "{scopes:?}");
    assert!(scopes.contains(&json!("later")), "{scopes:?}");
    assert!(scopes.contains(&json!("rest")), "{scopes:?}");
    assert!(scopes.contains(&json!("roles")), "{scopes:?}");
    assert!(scopes.contains(&json!("profile")), "{scopes:?}");
    assert!(!scopes.contains(&json!("sooner")), "{scopes:?}");

    let (browser, landing, request) = authorize(&app, "web", "openid later sooner rest").await;
    let page = landing.page();
    let at = |text: &str| {
        page.body
            .find(text)
            .unwrap_or_else(|| panic!("{text} missing: {}", page.body))
    };
    assert!(at("Shown sooner") < at("Shown later"), "{}", page.body);
    assert!(at("Shown later") < at("Shown rest"), "{}", page.body);

    let landing = browser.approve(&page).await;
    let raw = redeem(&app, "web", &landing, &request).await;
    let seen = see(&app, "web", raw).await;
    assert_eq!(
        scope_names(&seen.access),
        ["later", "openid", "profile", "rest", "sooner"]
    );
    db.cleanup().await;
}

/// `acr.loa.map` on the realm, or on the client when that map is non-empty,
/// names the issued `acr`. A numeric `acr_values` is that level's name.
/// With no map the claim stays `urn:hekatekey:acr:1fa` or `2fa`.
#[tokio::test(flavor = "multi_thread")]
async fn an_acr_loa_map_names_the_issued_acr() {
    let (app, db, _) = setup!("kc_acr_loa");
    let api = acme(&app).await;
    ada(&api, json!({})).await;
    let client = api.web("web", json!({})).await;

    let plain = sign_in(&app, "web", "openid").await;
    assert_eq!(plain.id["acr"], "urn:hekatekey:acr:1fa", "{}", plain.id);
    assert_eq!(plain.access["acr"], "urn:hekatekey:acr:1fa");

    let map = r#"{"silver":1,"gold":2}"#;
    let updated = api
        .put("", json!({ "attributes": { "acr.loa.map": map } }))
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);
    let stored = api.get("").await;
    assert_eq!(stored["attributes"]["acr.loa.map"], map);

    let mapped = sign_in(&app, "web", "openid").await;
    assert_eq!(mapped.id["acr"], "silver", "{}", mapped.id);
    assert_eq!(mapped.access["acr"], "silver", "{}", mapped.access);
    assert_eq!(mapped.introspection["acr"], "silver");

    let numeric = sign_in_with(&app, "web", "openid", ("acr_values", "1")).await;
    assert_eq!(numeric.id["acr"], "1", "{}", numeric.id);
    assert_eq!(numeric.access["acr"], "1");

    let essential = sign_in_with(
        &app,
        "web",
        "openid",
        (
            "claims",
            r#"{"id_token":{"acr":{"essential":true,"values":["silver"]}}}"#,
        ),
    )
    .await;
    assert_eq!(essential.id["acr"], "silver", "{}", essential.id);

    let replaced = api
        .put(
            &format!("/clients/{client}"),
            json!({ "attributes": { "acr.loa.map": r#"{"bronze":1}"# } }),
        )
        .await;
    assert_eq!(replaced.status, 204, "{}", replaced.text);
    let client_map = sign_in(&app, "web", "openid").await;
    assert_eq!(client_map.id["acr"], "bronze", "{}", client_map.id);
    assert_eq!(client_map.access["acr"], "bronze");

    let rejected = api
        .put(
            &format!("/clients/{client}"),
            json!({ "attributes": { "acr.loa.map": "not-json" } }),
        )
        .await;
    assert_eq!(rejected.status, 400, "{}", rejected.text);
    let cleared = api
        .put(
            &format!("/clients/{client}"),
            json!({ "attributes": { "acr.loa.map": "" } }),
        )
        .await;
    assert_eq!(cleared.status, 204, "{}", cleared.text);
    let fallback = sign_in(&app, "web", "openid").await;
    assert_eq!(fallback.id["acr"], "silver", "{}", fallback.id);
    db.cleanup().await;
}

/// Leave `access.token.claim` false. `introspection` is written only when
/// `Some`; an absent key is what the two older mappers treat as on.
async fn set_output_switches(api: &Api<'_>, scope: &str, kind: &str, introspection: Option<&str>) {
    let scope_id = api.scope_id(scope).await;
    let path = format!("/client-scopes/{scope_id}/protocol-mappers/models");
    let models = api.get(&path).await;
    let found = models
        .as_array()
        .unwrap()
        .iter()
        .find(|model| model["protocolMapper"] == kind)
        .unwrap_or_else(|| panic!("{kind} on {scope}"));
    let id = found["id"].as_str().unwrap();
    let name = found["name"].as_str().unwrap();
    let mut config = json!({ "access.token.claim": "false" });
    if let Some(value) = introspection {
        config["introspection.token.claim"] = json!(value);
    }
    let updated = api
        .put(
            &format!("{path}/{id}"),
            json!({
                "name": name,
                "protocol": "openid-connect",
                "protocolMapper": kind,
                "config": config
            }),
        )
        .await;
    assert_eq!(updated.status, 204, "{kind}: {}", updated.text);
}

/// `access.tokenResponse.claim` is exactly `true`: the claim is a field of
/// the token endpoint JSON, not of the access token (`HardcodedClaim`).
#[tokio::test(flavor = "multi_thread")]
async fn hardcoded_claim_reaches_the_token_response_when_the_switch_is_on() {
    let (app, db, _) = setup!("kc_tok_resp");
    let api = acme(&app).await;
    ada(&api, json!({})).await;
    let claim = json!({
        "claim.name": "department",
        "claim.value": "eng",
        "jsonType.label": "String",
        "access.token.claim": "false",
        "id.token.claim": "false",
        "userinfo.token.claim": "false",
        "introspection.token.claim": "false",
        "access.tokenResponse.claim": "true"
    });
    let client = api
        .web(
            "web",
            json!({
                "protocolMappers": [mapper(
                    "department",
                    "oidc-hardcoded-claim-mapper",
                    claim
                )]
            }),
        )
        .await;
    let seen = sign_in(&app, "web", "openid").await;
    assert_eq!(
        seen.raw["department"], "eng",
        "the token response drops the hardcoded claim: {}",
        seen.raw
    );
    assert!(seen.access.get("department").is_none(), "{}", seen.access);
    assert!(seen.id.get("department").is_none(), "{}", seen.id);
    assert!(
        seen.userinfo.get("department").is_none(),
        "{}",
        seen.userinfo
    );
    assert!(
        seen.introspection.get("department").is_none(),
        "{}",
        seen.introspection
    );
    assert!(seen.raw["access_token"].as_str().is_some());
    assert_eq!(seen.raw["token_type"], "Bearer");

    let models = format!("/clients/{client}/protocol-mappers/models");
    let stored = api.get(&models).await;
    let found = stored
        .as_array()
        .unwrap()
        .iter()
        .find(|model| model["name"] == "department")
        .expect("department");
    let id = found["id"].as_str().unwrap();
    let mut off = found.clone();
    off["config"]["access.tokenResponse.claim"] = json!("false");
    let updated = api.put(&format!("{models}/{id}"), off).await;
    assert_eq!(updated.status, 204, "{}", updated.text);
    let again = sign_in(&app, "web", "openid").await;
    assert!(
        again.raw.get("department").is_none(),
        "an explicit false still writes it: {}",
        again.raw
    );
    db.cleanup().await;
}

/// A role whose client is disabled is left out of `resource_access` and of
/// the audience `oidc-audience-resolve-mapper` adds
/// (`RoleResolveUtil.addToToken`). A realm role stays. Turning the client
/// back on puts the client role and that audience back.
#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_clients_role_leaves_the_token() {
    let (app, db, _) = setup!("kc_dis_role");
    let api = acme(&app).await;
    let user = ada(&api, json!({})).await;
    let other = api.web("api", json!({})).await;
    api.create(
        &format!("/clients/{other}/roles"),
        json!({ "name": "call" }),
    )
    .await;
    let call = api.get(&format!("/clients/{other}/roles/call")).await;
    let mapped = api
        .post(
            &format!("/users/{user}/role-mappings/clients/{other}"),
            json!([call]),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);
    api.create("/roles", json!({ "name": "reader" })).await;
    let reader = api.get("/roles/reader").await;
    let realm = api
        .post(
            &format!("/users/{user}/role-mappings/realm"),
            json!([reader]),
        )
        .await;
    assert_eq!(realm.status, 204, "{}", realm.text);
    api.web("web", json!({})).await;

    let on = sign_in(&app, "web", "openid").await;
    assert_eq!(
        on.access["resource_access"]["api"]["roles"],
        json!(["call"]),
        "an enabled client role is in the token: {}",
        on.access
    );
    assert!(
        audience_of(&on.access["aud"]).contains(&"api"),
        "an enabled client is a resolved audience: {}",
        on.access["aud"]
    );
    assert!(
        strings(&on.access["realm_access"]["roles"]).contains(&"reader"),
        "the realm role is in the token: {}",
        on.access
    );

    let off = api
        .put(&format!("/clients/{other}"), json!({ "enabled": false }))
        .await;
    assert_eq!(off.status, 204, "{}", off.text);
    let hidden = sign_in(&app, "web", "openid").await;
    assert!(
        hidden.access["resource_access"].get("api").is_none(),
        "a disabled client role stays in the token: {}",
        hidden.access
    );
    assert!(
        !audience_of(&hidden.access["aud"]).contains(&"api"),
        "a disabled client stays a resolved audience: {}",
        hidden.access["aud"]
    );
    assert!(
        strings(&hidden.access["realm_access"]["roles"]).contains(&"reader"),
        "the realm role stays: {}",
        hidden.access
    );

    let back = api
        .put(&format!("/clients/{other}"), json!({ "enabled": true }))
        .await;
    assert_eq!(back.status, 204, "{}", back.text);
    let again = sign_in(&app, "web", "openid").await;
    assert_eq!(
        again.access["resource_access"]["api"]["roles"],
        json!(["call"]),
        "the client role returns: {}",
        again.access
    );
    assert!(
        audience_of(&again.access["aud"]).contains(&"api"),
        "the resolved audience returns: {}",
        again.access["aud"]
    );
    db.cleanup().await;
}

/// `AudienceResolveProtocolMapper` and `AllowedWebOriginsProtocolMapper`
/// include the claim in introspection when `introspection.token.claim` is
/// absent, even if `access.token.claim` is false. An explicit false leaves
/// both off. The access token stays off in either case.
#[tokio::test(flavor = "multi_thread")]
async fn audience_resolve_and_allowed_origins_stay_on_introspection_when_the_key_is_absent() {
    let (app, db, _) = setup!("kc_aud_intro");
    let api = acme(&app).await;
    let user = ada(&api, json!({})).await;
    let other = api.web("api", json!({})).await;
    api.create(
        &format!("/clients/{other}/roles"),
        json!({ "name": "call" }),
    )
    .await;
    let call = api.get(&format!("/clients/{other}/roles/call")).await;
    let mapped = api
        .post(
            &format!("/users/{user}/role-mappings/clients/{other}"),
            json!([call]),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);
    api.web("web", json!({ "webOrigins": ["https://app.example.test"] }))
        .await;

    set_output_switches(&api, "roles", "oidc-audience-resolve-mapper", None).await;
    set_output_switches(&api, "web-origins", "oidc-allowed-origins-mapper", None).await;

    let seen = sign_in(&app, "web", "openid").await;
    assert!(
        !audience_of(&seen.access["aud"]).contains(&"api"),
        "access token keeps the resolved audience: {}",
        seen.access["aud"]
    );
    assert!(
        seen.access.get("allowed-origins").is_none(),
        "access token keeps allowed-origins: {}",
        seen.access
    );
    assert!(
        audience_of(&seen.introspection["aud"]).contains(&"api"),
        "introspection drops the resolved audience when the key is absent: {}",
        seen.introspection["aud"]
    );
    assert_eq!(
        seen.introspection["allowed-origins"],
        json!(["https://app.example.test"]),
        "introspection drops allowed-origins when the key is absent: {}",
        seen.introspection
    );

    set_output_switches(&api, "roles", "oidc-audience-resolve-mapper", Some("false")).await;
    set_output_switches(
        &api,
        "web-origins",
        "oidc-allowed-origins-mapper",
        Some("false"),
    )
    .await;
    let hidden = sign_in(&app, "web", "openid").await;
    assert!(
        !audience_of(&hidden.introspection["aud"]).contains(&"api"),
        "an explicit false still writes the audience: {}",
        hidden.introspection["aud"]
    );
    assert!(
        hidden.introspection.get("allowed-origins").is_none(),
        "an explicit false still writes allowed-origins: {}",
        hidden.introspection
    );
    db.cleanup().await;
}
