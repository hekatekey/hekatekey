//! UMA 2.0 at a realm over HTTP: the uma-ticket grant, the Protection API,
//! what an owner shares, and what is refused.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hekatekey_server::testing::oauth::DpopKey;
use hekatekey_server::testing::scim::{send, signup, Resp, PASSWORD};
use hekatekey_server::testing::{isolated_pool, spawn, App};
use reqwest::{Client, Method};
use serde_json::{json, Value};

const SECRET: &str = "robot-secret-0123456789abcdef0123456789ab";
const UMA: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";
const TOKEN: &str = "/protocol/openid-connect/token";

macro_rules! setup {
    ($label:expr) => {
        match isolated_pool($label).await {
            Some((pool, db)) => (spawn(&pool, settings()).await, db),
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
        "scopeCatalog": ["reports:read", "reports:write"]
    })
}

fn claims(token: &str) -> Value {
    let part = token.split('.').nth(1).expect("a JWT");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

fn text(resp: &Resp, name: &str) -> String {
    let value = resp.body[name].as_str();
    value
        .unwrap_or_else(|| panic!("{name}: {}", resp.text))
        .to_string()
}

/// `status` and `error`, and `why` in the description.
fn refused(resp: &Resp, status: u16, error: &str, why: &str) {
    assert_eq!(resp.status, status, "{}", resp.text);
    assert_eq!(resp.body["error"], error, "{}", resp.text);
    assert!(resp.text.contains(why), "{why}: {}", resp.text);
}

/// A realm with the resource server `photos`, the client `app` people sign
/// in to, and the members alice, bob and carol.
struct World {
    app: App,
    admin: String,
    realm: String,
    /// The path of the settings of `photos`.
    server: String,
}

impl World {
    async fn new(app: App) -> Self {
        let (_, me) = signup(&app, "ops@example.com", "Platform").await;
        let me = me["user"]["userId"].as_str().unwrap().parse().unwrap();
        let platform = &app.state.storage().admin;
        platform.grant_platform_admin(me).await.unwrap();
        let form = [
            ("grant_type", "password"),
            ("client_id", "admin-cli"),
            ("username", "ops@example.com"),
            ("password", PASSWORD),
        ];
        let url = app.url(&format!("/realms/master{TOKEN}"));
        let token = send(Client::new().post(url).form(&form)).await;
        let admin = text(&token, "access_token");
        let mut world = Self {
            app,
            admin,
            realm: String::new(),
            server: String::new(),
        };
        world.realm("acme").await;
        world
    }

    /// Make a realm and go on in it.
    async fn realm(&mut self, name: &str) {
        self.realm = name.into();
        let made = send(
            Client::new()
                .post(self.app.url("/admin/realms"))
                .bearer_auth(&self.admin)
                .json(&json!({ "realm": name })),
        )
        .await;
        assert_eq!(made.status, 201, "{}", made.text);
        for user in ["alice", "bob", "carol"] {
            let body = json!({
                "username": user, "email": format!("{user}@{name}.test"), "enabled": true,
                "emailVerified": true, "firstName": user, "lastName": "Test",
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }],
            });
            self.made("/users", body).await;
        }
        self.made(
            "/clients",
            json!({ "clientId": "app", "publicClient": true, "directAccessGrantsEnabled": true,
                    "redirectUris": ["https://app.example/cb"] }),
        )
        .await;
        let id = self
            .made(
                "/clients",
                json!({ "clientId": "photos", "secret": SECRET, "directAccessGrantsEnabled": true,
                        "redirectUris": ["https://photos.example/cb"],
                        "authorizationServicesEnabled": true }),
            )
            .await;
        self.server = format!("/clients/{id}/authz/resource-server");
    }

    async fn admin(&self, method: Method, path: &str, body: Value) -> Resp {
        let url = self.app.url(&format!("/admin/realms/{}{path}", self.realm));
        let request = Client::new().request(method, url).bearer_auth(&self.admin);
        send(match body {
            Value::Null => request,
            body => request.json(&body),
        })
        .await
    }

    /// Create through the Admin API; the id.
    async fn made(&self, path: &str, body: Value) -> String {
        let made = self.admin(Method::POST, path, body).await;
        assert_eq!(made.status, 201, "{path}: {}", made.text);
        if let Some(id) = made.body.get("id").or(made.body.get("_id")) {
            return id.as_str().unwrap().to_string();
        }
        let location = made.header("location").expect("a Location");
        location.rsplit('/').next().unwrap().to_string()
    }

    /// Create below the resource server.
    async fn add(&self, path: &str, body: Value) -> String {
        self.made(&format!("{}{path}", self.server), body).await
    }

    fn token_url(&self) -> String {
        self.app.url(&format!("/realms/{}{TOKEN}", self.realm))
    }

    async fn sign_in(&self, client: &str, user: &str) -> String {
        let mut form = vec![
            ("grant_type", "password"),
            ("client_id", client),
            ("username", user),
            ("password", PASSWORD),
            ("scope", "openid"),
        ];
        if client != "app" {
            form.push(("client_secret", SECRET));
        }
        let token = send(Client::new().post(self.token_url()).form(&form)).await;
        text(&token, "access_token")
    }

    /// A client's own token.
    async fn own(&self, client: &str) -> String {
        let form = [("grant_type", "client_credentials")];
        let request = Client::new().post(self.token_url()).form(&form);
        text(
            &send(request.basic_auth(client, Some(SECRET))).await,
            "access_token",
        )
    }

    /// The grant, with an access token.
    async fn ask(&self, token: &str, more: &[(&str, &str)]) -> Resp {
        let mut form = vec![("grant_type", UMA)];
        form.extend(more);
        send(
            Client::new()
                .post(self.token_url())
                .bearer_auth(token)
                .form(&form),
        )
        .await
    }

    /// The names and scopes granted by `photos`, as `name:scope,scope`.
    async fn allowed(&self, token: &str, more: &[(&str, &str)]) -> Vec<String> {
        let mut form = vec![("audience", "photos"), ("response_mode", "permissions")];
        form.extend(more);
        let answer = self.ask(token, &form).await;
        if answer.status == 403 {
            refused(&answer, 403, "access_denied", "not_authorized");
            return Vec::new();
        }
        assert_eq!(answer.status, 200, "{}", answer.text);
        listed(&answer.body)
    }

    async fn protection(&self, token: &str, method: Method, path: &str, body: Value) -> Resp {
        let url = format!("/realms/{}/authz/protection{path}", self.realm);
        let request = Client::new()
            .request(method, self.app.url(&url))
            .bearer_auth(token);
        send(match body {
            Value::Null => request,
            body => request.json(&body),
        })
        .await
    }

    /// Register a resource; its id.
    async fn register(&self, token: &str, body: Value) -> String {
        let made = self
            .protection(token, Method::POST, "/resource_set", body)
            .await;
        assert_eq!(made.status, 201, "{}", made.text);
        text(&made, "_id")
    }

    /// Give a user the client role that opens the Protection API.
    async fn may_protect(&self, user: &str) {
        let found = self
            .admin(Method::GET, &format!("/users?username={user}"), Value::Null)
            .await;
        let user = found.body[0]["id"].as_str().unwrap().to_string();
        let client = self.server.split('/').nth(2).unwrap();
        let role = self
            .admin(
                Method::GET,
                &format!("/clients/{client}/roles/uma_protection"),
                Value::Null,
            )
            .await;
        assert_eq!(role.status, 200, "{}", role.text);
        let path = format!("/users/{user}/role-mappings/clients/{client}");
        let given = self.admin(Method::POST, &path, json!([role.body])).await;
        assert_eq!(given.status, 204, "{}", given.text);
    }

    async fn user(&self, name: &str) -> String {
        let path = format!("/users?username={name}");
        let found = self.admin(Method::GET, &path, Value::Null).await;
        found.body[0]["id"].as_str().unwrap().to_string()
    }
}

fn listed(permissions: &Value) -> Vec<String> {
    let mut found: Vec<String> = (permissions.as_array().expect("a list").iter())
        .map(|permission| {
            let mut scopes: Vec<&str> = (permission["scopes"].as_array().into_iter().flatten())
                .filter_map(Value::as_str)
                .collect();
            scopes.sort();
            let name = permission["rsname"].as_str().unwrap_or("-");
            format!("{name}:{}", scopes.join(","))
        })
        .collect();
    found.sort();
    found
}

/// `album` for alice (view and edit), `report` for whoever has `photos`,
/// `vault` for nobody.
async fn with_policies(world: &World) {
    for scope in ["view", "edit"] {
        world.add("/scope", json!({ "name": scope })).await;
    }
    for (name, uri) in [("album", "/album/{id}"), ("vault", "/vault")] {
        let body = json!({ "name": name, "uris": [uri], "type": "urn:thing",
                           "scopes": [{ "name": "view" }, { "name": "edit" }] });
        world.add("/resource", body).await;
    }
    let report = json!({ "name": "report", "type": "urn:report" });
    world.add("/resource", report).await;
    world
        .add(
            "/policy/user",
            json!({ "name": "only alice", "users": ["alice"] }),
        )
        .await;
    world
        .add(
            "/policy/regex",
            json!({ "name": "from the office", "targetClaim": "place", "pattern": "office",
                    "targetContextAttributes": true }),
        )
        .await;
    world
        .add(
            "/permission/resource",
            json!({ "name": "album", "resources": ["album"], "policies": ["only alice"] }),
        )
        .await;
    world
        .add(
            "/permission/resource",
            json!({ "name": "report", "resources": ["report"], "policies": ["from the office"] }),
        )
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_requesting_party_token_carries_what_is_permitted() {
    let (app, db) = setup!("kc_uma_grant");
    let world = World::new(app).await;
    with_policies(&world).await;
    let alice = world.sign_in("app", "alice").await;
    let bob = world.sign_in("app", "bob").await;

    let answer = world.ask(&alice, &[("audience", "photos")]).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    assert_eq!(answer.body["upgraded"], false);
    assert_eq!(answer.body["token_type"], "Bearer");
    assert!(answer.body.get("refresh_token").is_none());
    let rpt = text(&answer, "access_token");
    let (from, to) = (claims(&alice), claims(&rpt));
    assert_eq!(
        listed(&to["authorization"]["permissions"]),
        ["album:edit,view"]
    );
    assert_eq!(to["aud"], json!(["photos", "app"]));
    for same in ["sub", "azp", "sid", "iss", "scope"] {
        assert_eq!(from[same], to[same], "{same}");
    }
    assert!(to["exp"].as_i64() <= from["exp"].as_i64());
    // It is for the resource server, not for the realm's own API.
    let userinfo = Client::new()
        .get(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/userinfo"),
        )
        .bearer_auth(&rpt);
    assert_eq!(send(userinfo).await.status, 401);

    // The resource server reads it by introspection, in UMA's words.
    let introspect = |token: String| {
        let url = "/realms/acme/protocol/openid-connect/token/introspect";
        send(
            Client::new()
                .post(world.app.url(url))
                .basic_auth("photos", Some(SECRET))
                .form(&[("token", token)]),
        )
    };
    let seen = introspect(rpt.clone()).await;
    assert_eq!(seen.body["active"], true, "{}", seen.text);
    let permission = &seen.body["permissions"][0];
    assert_eq!(permission["rsname"], "album");
    assert_eq!(permission["resource_id"], permission["rsid"]);
    assert_eq!(permission["resource_scopes"], permission["scopes"]);

    // What is asked for, by name, id, type, scope or URI.
    let id = permission["rsid"].as_str().unwrap();
    let by_id = format!("{id}#view");
    for (asked, expected) in [
        (vec![("permission", "album")], vec!["album:edit,view"]),
        (vec![("permission", "album#edit")], vec!["album:edit"]),
        (vec![("permission", &by_id)], vec!["album:view"]),
        (
            vec![("permission", "album"), ("scope", "view")],
            vec!["album:view"],
        ),
        (vec![("permission", "#view")], vec!["album:view"]),
        (
            vec![("permission", "resource-type:urn:thing#edit")],
            vec!["album:edit"],
        ),
        (
            vec![("permission", "resource-type-instance:urn:thing")],
            vec![],
        ),
        (
            vec![("permission", "album#view"), ("permission", "album#edit")],
            vec!["album:edit,view"],
        ),
        (vec![("permission", "vault")], vec![]),
        (
            vec![
                ("permission", "/album/7"),
                ("permission_resource_format", "uri"),
                ("permission_resource_matching_uri", "true"),
            ],
            vec!["album:edit,view"],
        ),
    ] {
        assert_eq!(world.allowed(&alice, &asked).await, expected, "{asked:?}");
        assert!(world.allowed(&bob, &asked).await.is_empty(), "{asked:?}");
    }
    let decide = [("audience", "photos"), ("response_mode", "decision")];
    let decision = world.ask(&alice, &decide).await;
    assert_eq!(decision.body, json!({ "result": true }), "nothing beside");
    refused(
        &world.ask(&bob, &decide).await,
        403,
        "access_denied",
        "not_authorized",
    );
    // A scope there is, and that the album does not have, is no yes.
    world.add("/scope", json!({ "name": "print" })).await;
    let mut print = decide.to_vec();
    print.push(("permission", "album#print"));
    refused(
        &world.ask(&alice, &print).await,
        403,
        "access_denied",
        "not_authorized",
    );
    let some = [("permission", "album#view,print")];
    assert_eq!(world.allowed(&alice, &some).await, ["album:view"]);
    let unnamed = [
        ("audience", "photos"),
        ("response_mode", "permissions"),
        ("response_include_resource_name", "false"),
    ];
    assert_eq!(
        listed(&world.ask(&alice, &unnamed).await.body),
        ["-:edit,view"]
    );

    for (asked, error, why) in [
        (vec![], "invalid_request", "audience is required"),
        (
            vec![("audience", "nobody")],
            "invalid_request",
            "Unknown resource server id",
        ),
        (
            vec![("audience", "app")],
            "invalid_request",
            "does not support permissions",
        ),
        (
            vec![("audience", "photos"), ("permission", "nothing")],
            "invalid_resource",
            "Resource with id [nothing] does not exist.",
        ),
        (
            vec![("audience", "photos"), ("permission", "album#burn")],
            "invalid_scope",
            "is invalid",
        ),
        (
            vec![("audience", "photos"), ("permission", "#")],
            "invalid_request",
            "names nothing",
        ),
        (
            vec![("audience", "photos"), ("response_mode", "query")],
            "invalid_request",
            "Invalid response_mode",
        ),
    ] {
        refused(&world.ask(&alice, &asked).await, 400, error, why);
    }

    // A token for one resource server asks that one only.
    let notes = json!({ "clientId": "notes", "secret": SECRET, "redirectUris": ["https://notes.example/cb"],
                        "authorizationServicesEnabled": true });
    world.made("/clients", notes).await;
    assert_eq!(world.allowed(&rpt, &[]).await, ["album:edit,view"]);
    refused(
        &world.ask(&rpt, &[("audience", "notes")]).await,
        400,
        "invalid_target",
        "another resource server",
    );

    // It ends with the token it came from.
    let revoke = Client::new()
        .post(world.app.url("/realms/acme/protocol/openid-connect/revoke"))
        .form(&[("token", alice.as_str()), ("client_id", "app")]);
    assert_eq!(send(revoke).await.status, 200);
    assert_eq!(introspect(rpt).await.body, json!({ "active": false }));
    refused(
        &world.ask(&alice, &[("audience", "photos")]).await,
        400,
        "invalid_grant",
        "bearer",
    );
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_asks_for_itself_or_for_a_token_it_was_given() {
    let (app, db) = setup!("kc_uma_clients");
    let world = World::new(app).await;
    with_policies(&world).await;
    world
        .made(
            "/clients",
            json!({ "clientId": "other", "secret": SECRET, "serviceAccountsEnabled": true,
                    "redirectUris": ["https://other.example/cb"] }),
        )
        .await;
    let ask = |client: &'static str, more: Vec<(&'static str, String)>| {
        let mut form = vec![
            ("grant_type", UMA.to_string()),
            ("audience", "photos".into()),
        ];
        form.extend(more);
        let request = Client::new().post(world.token_url()).form(&form);
        send(request.basic_auth(client, Some(SECRET)))
    };
    let office = |place: Value| URL_SAFE_NO_PAD.encode(place.to_string());
    let pushed = |place: Value| {
        vec![
            ("claim_token", office(place)),
            (
                "claim_token_format",
                "urn:ietf:params:oauth:token-type:jwt".into(),
            ),
        ]
    };

    // For itself: its service account, under the policies as anybody.
    refused(
        &ask("other", vec![]).await,
        403,
        "access_denied",
        "not_authorized",
    );
    let answer = ask("other", pushed(json!({ "place": ["office"] }))).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    let rpt = claims(&text(&answer, "access_token"));
    assert_eq!(rpt["azp"], "other");
    assert_eq!(rpt["preferred_username"], "service-account-other");
    let permissions = &rpt["authorization"]["permissions"];
    assert_eq!(listed(permissions), ["report:"]);
    assert_eq!(permissions[0]["claims"]["place"], json!(["office"]));
    let elsewhere = ask("other", pushed(json!({ "place": ["home"] }))).await;
    refused(&elsewhere, 403, "access_denied", "not_authorized");
    refused(
        &ask("other", pushed(json!({ "place": "office" }))).await,
        400,
        "invalid_request",
        "Invalid claims",
    );
    let id_token = vec![("claim_token", "x.y.z".to_string())];
    refused(
        &ask("other", id_token).await,
        400,
        "invalid_request",
        "not supported",
    );

    // A public client's word about the request is nobody's.
    let bob = world.sign_in("app", "bob").await;
    let place = office(json!({ "place": ["office"] }));
    let form = [
        ("audience", "photos"),
        ("claim_token", place.as_str()),
        ("claim_token_format", "urn:ietf:params:oauth:token-type:jwt"),
    ];
    refused(
        &world.ask(&bob, &form).await,
        403,
        "invalid_grant",
        "Public clients",
    );

    // For somebody whose token it was given: to be told, not to get one.
    let alice = world.sign_in("app", "alice").await;
    let for_alice = |mode: Option<&str>| {
        let mut form = vec![("subject_token", alice.clone())];
        form.extend(mode.map(|mode| ("response_mode", mode.to_string())));
        ask("other", form)
    };
    let told = for_alice(Some("permissions")).await;
    assert_eq!(listed(&told.body), ["album:edit,view"], "{}", told.text);
    refused(
        &for_alice(None).await,
        400,
        "unauthorized_client",
        "another client",
    );
    let own = world.sign_in("photos", "alice").await;
    let answer = ask("photos", vec![("subject_token", own)]).await;
    assert_eq!(answer.status, 200, "{}", answer.text);

    // Neither without its secret, nor once it is disabled.
    let form = [("grant_type", UMA), ("audience", "photos")];
    let request = Client::new().post(world.token_url()).form(&form);
    let wrong = send(request.basic_auth("other", Some("wrong"))).await;
    assert_eq!(wrong.status, 401, "{}", wrong.text);
    let nobody = Client::new().post(world.token_url()).form(&form);
    assert_eq!(send(nobody).await.status, 401);
    let own = world.own("photos").await;
    let client = world.server.strip_suffix("/authz/resource-server").unwrap();
    let off = json!({ "enabled": false });
    assert_eq!(world.admin(Method::PUT, client, off).await.status, 204);
    let audience = [("audience", "photos")];
    refused(
        &world.ask(&alice, &audience).await,
        400,
        "invalid_request",
        "disabled",
    );
    let register = json!({ "name": "late" });
    let late = world
        .protection(&own, Method::POST, "/resource_set", register)
        .await;
    assert_eq!(late.status, 401, "{}", late.text);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_token_and_another_realms_token_are_checked() {
    let (app, db) = setup!("kc_uma_bound");
    let mut world = World::new(app).await;
    with_policies(&world).await;
    let alice = world.sign_in("app", "alice").await;

    let key = DpopKey::generate();
    let proof = || key.proof("POST", &world.token_url(), None, None);
    let form = [
        ("grant_type", "password"),
        ("client_id", "app"),
        ("username", "alice"),
        ("password", PASSWORD),
    ];
    let signed_in = send(
        Client::new()
            .post(world.token_url())
            .header("DPoP", proof())
            .form(&form),
    )
    .await;
    let bound = text(&signed_in, "access_token");
    let form = [("audience", "photos")];
    refused(
        &world.ask(&bound, &form).await,
        400,
        "invalid_dpop_proof",
        "bound",
    );
    let ask = |proof: String| {
        let form = [("grant_type", UMA), ("audience", "photos")];
        send(
            Client::new()
                .post(world.token_url())
                .bearer_auth(&bound)
                .header("DPoP", proof)
                .form(&form),
        )
    };
    let other = DpopKey::generate().proof("POST", &world.token_url(), None, None);
    refused(&ask(other).await, 400, "invalid_dpop_proof", "bound");
    let scheme = Client::new()
        .post(world.token_url())
        .header("Authorization", format!("DPoP {bound}"))
        .header("DPoP", proof())
        .form(&[("grant_type", UMA), ("audience", "photos")]);
    assert_eq!(send(scheme).await.status, 200);
    let answer = ask(proof()).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    assert_eq!(answer.body["token_type"], "DPoP");
    let rpt = claims(&text(&answer, "access_token"));
    assert_eq!(rpt["cnf"], claims(&bound)["cnf"]);

    // Outside a realm there is no such grant.
    let outside = Client::new()
        .post(world.app.url("/oauth/token"))
        .form(&[("grant_type", UMA), ("audience", "photos")]);
    refused(&send(outside).await, 400, "unsupported_grant_type", "realm");

    // The other realm has a `photos` too, and does not know this one's
    // people or resources.
    let own = world.own("photos").await;
    let album = json!({ "name": "secret", "scopes": ["view"] });
    let secret = world.register(&own, album).await;
    world.realm("other").await;
    refused(
        &world.ask(&alice, &form).await,
        400,
        "invalid_grant",
        "Invalid bearer token",
    );
    let listed = world
        .protection(&own, Method::GET, "/resource_set", Value::Null)
        .await;
    assert_eq!(listed.status, 401, "{}", listed.text);
    let theirs = world.own("photos").await;
    let path = format!("/resource_set/{secret}");
    let read = world
        .protection(&theirs, Method::GET, &path, Value::Null)
        .await;
    refused(&read, 404, "not_found", "Resource not found");
    let wanted = json!([{ "resource_id": secret }]);
    let ticket = world
        .protection(&theirs, Method::POST, "/permission", wanted)
        .await;
    refused(&ticket, 400, "invalid_resource_id", "does not exists");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_protection_api_registers_resources() {
    let (app, db) = setup!("kc_uma_resources");
    let world = World::new(app).await;
    let url = "/realms/acme/.well-known/uma2-configuration";
    let found = send(Client::new().get(world.app.url(url))).await;
    assert_eq!(found.status, 200, "{}", found.text);
    let issuer = text(&found, "issuer");
    assert!(issuer.ends_with("/realms/acme"));
    for (name, path) in [
        ("token_endpoint", "/protocol/openid-connect/token"),
        (
            "resource_registration_endpoint",
            "/authz/protection/resource_set",
        ),
        ("permission_endpoint", "/authz/protection/permission"),
        ("policy_endpoint", "/authz/protection/uma-policy"),
    ] {
        assert_eq!(found.body[name], format!("{issuer}{path}"));
    }
    let grants = found.body["grant_types_supported"].as_array().unwrap();
    assert!(grants.contains(&json!(UMA)));

    let own = world.own("photos").await;
    let resource = json!({ "name": "album", "type": "urn:thing", "uris": ["/album"],
                           "resource_scopes": ["view", "edit"], "attributes": { "k": ["v"] } });
    let made = world
        .protection(&own, Method::POST, "/resource_set", resource.clone())
        .await;
    assert_eq!(made.status, 201, "{}", made.text);
    let id = text(&made, "_id");
    assert_eq!(made.body["owner"]["name"], "photos");
    let again = world
        .protection(&own, Method::POST, "/resource_set", resource)
        .await;
    assert_eq!(again.status, 409, "{}", again.text);
    let path = format!("/resource_set/{id}");
    let read = world
        .protection(&own, Method::GET, &path, Value::Null)
        .await;
    assert_eq!(read.body["attributes"], json!({ "k": ["v"] }));
    assert_eq!(read.body["resource_scopes"].as_array().unwrap().len(), 2);
    let put = json!({ "name": "albums", "resource_scopes": ["view"], "owner": read.body["owner"] });
    let changed = world.protection(&own, Method::PUT, &path, put).await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    let read = world
        .protection(&own, Method::GET, &path, Value::Null)
        .await;
    assert_eq!(read.body["name"], "albums");

    // A member needs the role, and then has their own.
    let alice = world.sign_in("photos", "alice").await;
    let diary = json!({ "name": "diary", "scopes": ["view"], "ownerManagedAccess": true });
    let post = |token: String, body: Value| async {
        let token = token;
        world
            .protection(&token, Method::POST, "/resource_set", body)
            .await
    };
    refused(
        &post(alice, diary.clone()).await,
        403,
        "invalid_scope",
        "Requires uma_protection scope.",
    );
    world.may_protect("alice").await;
    world.may_protect("bob").await;
    let alice = world.sign_in("photos", "alice").await;
    let bob = world.sign_in("photos", "bob").await;
    for owner in [
        json!("bob"),
        json!({ "id": world.user("bob").await }),
        json!("photos"),
    ] {
        let mut for_bob = diary.clone();
        for_bob["owner"] = owner;
        refused(
            &post(alice.clone(), for_bob).await,
            400,
            "invalid_request",
            "whoever",
        );
    }
    let made = post(alice.clone(), diary).await;
    assert_eq!(made.status, 201, "{}", made.text);
    assert_eq!(made.body["owner"]["name"], "alice");
    let diary = text(&made, "_id");
    let list = async |token: String, query: &str| {
        let path = format!("/resource_set{query}");
        world
            .protection(&token, Method::GET, &path, Value::Null)
            .await
    };
    for (token, query, expected) in [
        (&own, "?deep=true", vec!["albums", "diary"]),
        (&own, "?deep=true&owner=alice", vec!["diary"]),
        (&alice, "?deep=true", vec!["diary"]),
        (&alice, "?deep=true&owner=photos", vec!["diary"]),
        (&bob, "?deep=true", vec![]),
    ] {
        let found = list(token.clone(), query).await;
        let names: Vec<&str> = (found.body.as_array().unwrap().iter())
            .map(|resource| resource["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, expected, "{query}");
    }
    assert_eq!(list(alice.clone(), "").await.body, json!([diary]));
    for path in [
        format!("/resource_set/{diary}"),
        format!("/resource_set/{id}"),
    ] {
        for (method, body) in [
            (Method::GET, Value::Null),
            (Method::PUT, json!({ "name": "mine" })),
            (Method::DELETE, Value::Null),
        ] {
            let answer = world.protection(&bob, method, &path, body).await;
            refused(&answer, 403, "forbidden", "permission to manage");
        }
    }
    let path = format!("/resource_set/{diary}");
    let gone = world
        .protection(&alice, Method::DELETE, &path, Value::Null)
        .await;
    assert_eq!(gone.status, 204, "{}", gone.text);

    // Not for a client that is no resource server, nor when the
    // administrator turned remote management off.
    let elsewhere = world.sign_in("app", "alice").await;
    let answer = post(elsewhere, json!({ "name": "x" })).await;
    refused(
        &answer,
        403,
        "invalid_clientId",
        "not registered as a resource server",
    );
    let off = json!({ "allowRemoteResourceManagement": false });
    let off = world.admin(Method::PUT, &world.server, off).await;
    assert_eq!(off.status, 204, "{}", off.text);
    refused(
        &list(own, "").await,
        400,
        "not_supported",
        "Remote management is disabled.",
    );
    db.cleanup().await;
}

/// The world with alice's `diary`, which is hers to share: its id.
async fn with_diary(world: &World) -> String {
    world.may_protect("alice").await;
    let alice = world.sign_in("photos", "alice").await;
    let diary = json!({ "name": "diary", "scopes": ["view", "edit"], "ownerManagedAccess": true });
    world.register(&alice, diary).await
}

#[tokio::test(flavor = "multi_thread")]
async fn somebody_asks_the_owner_who_answers() {
    let (app, db) = setup!("kc_uma_tickets");
    let world = World::new(app).await;
    let diary = with_diary(&world).await;
    let own = world.own("photos").await;
    let alice = world.sign_in("photos", "alice").await;
    let bob = world.sign_in("app", "bob").await;
    let ticket = async |scopes: Value| {
        let wanted = json!([{ "resource_id": diary, "resource_scopes": scopes }]);
        let made = world
            .protection(&own, Method::POST, "/permission", wanted)
            .await;
        assert_eq!(made.status, 201, "{}", made.text);
        text(&made, "ticket")
    };
    let asked = |query: &str| {
        let path = format!("/permission/ticket{query}");
        let (world, own) = (&world, &own);
        async move {
            world
                .protection(own, Method::GET, &path, Value::Null)
                .await
                .body
        }
    };

    // Told not to ask, nobody is asked.
    let first = ticket(json!(["view"])).await;
    let quiet = [("ticket", first.as_str()), ("submit_request", "false")];
    refused(
        &world.ask(&bob, &quiet).await,
        403,
        "access_denied",
        "not_authorized",
    );
    assert_eq!(asked("").await, json!([]));
    for _ in 0..2 {
        let answer = world.ask(&bob, &[("ticket", &first)]).await;
        refused(&answer, 403, "access_denied", "request_submitted");
    }
    let pending = asked("?returnNames=true").await;
    assert_eq!(pending.as_array().unwrap().len(), 1, "once: {pending}");
    let pending = &pending[0];
    for (name, expected) in [
        ("resourceName", "diary"),
        ("ownerName", "alice"),
        ("requesterName", "bob"),
        ("scopeName", "view"),
    ] {
        assert_eq!(pending[name], expected);
    }
    assert_eq!(pending["granted"], false);
    let id = pending["id"].as_str().unwrap();

    // Only its owner, or the resource server, can grant it.
    world.may_protect("bob").await;
    world.may_protect("carol").await;
    let bob_too = world.sign_in("photos", "bob").await;
    let carol = world.sign_in("photos", "carol").await;
    let grant = json!({ "id": id, "granted": true });
    let put = |token: String, body: Value| async {
        let token = token;
        world
            .protection(&token, Method::PUT, "/permission/ticket", body)
            .await
    };
    refused(
        &put(bob_too.clone(), grant.clone()).await,
        403,
        "not_authorised",
        "owner",
    );
    let seen = world
        .protection(&carol, Method::GET, "/permission/ticket", Value::Null)
        .await;
    assert_eq!(seen.body, json!([]), "none of hers");
    let path = format!("/permission/ticket/{id}");
    let removed = world
        .protection(&carol, Method::DELETE, &path, Value::Null)
        .await;
    refused(&removed, 403, "not_authorised", "requester");
    assert!(world.allowed(&bob, &[]).await.is_empty());
    let granted = put(alice.clone(), grant).await;
    assert_eq!(granted.status, 204, "{}", granted.text);

    // Granted: that scope, to bob only, asked for or not.
    assert_eq!(world.allowed(&bob, &[]).await, ["diary:view"]);
    assert_eq!(
        world.allowed(&bob, &[("permission", "diary")]).await,
        ["diary:view"]
    );
    assert!(world
        .allowed(&bob, &[("permission", "diary#edit")])
        .await
        .is_empty());
    let carols = world.sign_in("app", "carol").await;
    let by_id = [("permission", diary.as_str())];
    assert!(world.allowed(&carols, &by_id).await.is_empty());
    let answer = world.ask(&bob, &[("ticket", &first)]).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    let rpt = text(&answer, "access_token");
    assert_eq!(
        listed(&claims(&rpt)["authorization"]["permissions"]),
        ["diary:view"]
    );

    // An RPT is renewed with more, or not at all.
    let more = ticket(json!(["edit"])).await;
    let renew = [("ticket", more.as_str()), ("rpt", rpt.as_str())];
    let answer = world.ask(&bob, &renew).await;
    refused(&answer, 403, "access_denied", "request_submitted");
    assert_eq!(asked("/count?granted=false").await, json!(1));
    let waiting = asked("?granted=false").await;
    let edit = json!({ "id": waiting[0]["id"], "granted": true });
    assert_eq!(put(own.clone(), edit).await.status, 204);
    let answer = world.ask(&bob, &renew).await;
    assert_eq!(answer.body["upgraded"], true, "{}", answer.text);
    let better = text(&answer, "access_token");
    assert_eq!(
        listed(&claims(&better)["authorization"]["permissions"]),
        ["diary:edit,view"]
    );
    let theirs = [("audience", "photos"), ("rpt", rpt.as_str())];
    refused(
        &world.ask(&carols, &theirs).await,
        403,
        "invalid_rpt",
        "another",
    );

    // Taken back, it is no longer there, whatever the RPT says.
    let back = json!({ "id": id, "granted": false });
    assert_eq!(put(alice.clone(), back).await.status, 204);
    assert_eq!(world.allowed(&bob, &[]).await, ["diary:edit"]);
    let answer = world
        .ask(&bob, &[("audience", "photos"), ("rpt", &rpt)])
        .await;
    refused(&answer, 403, "access_denied", "not_authorized");

    // A ticket is the resource server's: no other token is one.
    for wrong in ["nothing", bob.as_str(), &format!("{first}x")] {
        let answer = world.ask(&bob, &[("ticket", wrong)]).await;
        refused(&answer, 403, "invalid_ticket", "Ticket verification failed");
    }
    let both = [("ticket", first.as_str()), ("permission", "diary")];
    refused(
        &world.ask(&bob, &both).await,
        400,
        "invalid_request",
        "combined",
    );
    let elsewhere = [("ticket", first.as_str()), ("audience", "app")];
    refused(
        &world.ask(&bob, &elsewhere).await,
        400,
        "invalid_request",
        "another",
    );
    let userinfo = Client::new()
        .get(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/userinfo"),
        )
        .bearer_auth(&first);
    assert_eq!(send(userinfo).await.status, 401);

    // The owner gives one that nobody asked for.
    let post = |token: String, body: Value| async {
        let token = token;
        world
            .protection(&token, Method::POST, "/permission/ticket", body)
            .await
    };
    let give = json!({ "resource": diary, "requesterName": "carol", "scopeName": "view",
                       "granted": true });
    refused(
        &post(bob_too, give.clone()).await,
        403,
        "not_authorised",
        "owner",
    );
    let given = post(alice.clone(), give.clone()).await;
    assert_eq!(given.status, 200, "{}", given.text);
    refused(
        &post(alice, give.clone()).await,
        400,
        "invalid_permission",
        "already exists",
    );
    assert_eq!(world.allowed(&carols, &by_id).await, ["diary:view"]);

    // Deleted and made again under the same name, carol is somebody else.
    let path = format!("/users/{}", world.user("carol").await);
    let gone = world.admin(Method::DELETE, &path, Value::Null).await;
    assert_eq!(gone.status, 204, "{}", gone.text);
    assert_eq!(asked("/count?requester=carol").await, json!(0));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_shares_with_a_permission_of_their_own() {
    let (app, db) = setup!("kc_uma_policies");
    let world = World::new(app).await;
    let diary = with_diary(&world).await;
    world.may_protect("bob").await;
    let own = world.own("photos").await;
    let alice = world.sign_in("photos", "alice").await;
    let bob = world.sign_in("photos", "bob").await;
    let carol = world.sign_in("app", "carol").await;
    let by_id = [("permission", diary.as_str())];
    let path = format!("/uma-policy/{diary}");
    let post = |token: String, body: Value| async {
        let token = token;
        world.protection(&token, Method::POST, &path, body).await
    };

    for (body, why) in [
        (json!({ "name": "p" }), "must name"),
        (
            json!({ "name": "p", "users": ["nobody"] }),
            "could not be found",
        ),
        (
            json!({ "name": "p", "users": ["bob"], "scopes": ["burn"] }),
            "burn",
        ),
        (
            json!({ "name": "p", "condition": "$evaluation.grant()" }),
            "JavaScript",
        ),
        (
            json!({ "name": "p", "users": ["bob"], "logic": "NEGATIVE" }),
            "NEGATIVE",
        ),
        (
            json!({ "id": diary, "name": "p", "users": ["bob"] }),
            "should not have an id",
        ),
        (
            json!({ "name": "p", "users": ["bob"], "owner": "bob" }),
            "owner",
        ),
    ] {
        let answer = post(alice.clone(), body.clone()).await;
        assert_eq!(answer.status, 400, "{body}: {}", answer.text);
        assert!(answer.text.contains(why), "{body}: {}", answer.text);
    }
    let share = json!({ "name": "to bob", "users": ["bob"], "scopes": ["view"] });
    for stranger in [&bob, &own] {
        let answer = post(stranger.clone(), share.clone()).await;
        refused(&answer, 400, "invalid_request", "Only resource owner");
    }
    let made = post(alice.clone(), share).await;
    assert_eq!(made.status, 200, "{}", made.text);
    assert_eq!(made.body["type"], "uma");
    assert_eq!(made.body["users"], json!(["bob"]));
    assert_eq!(made.body["owner"], json!(world.user("alice").await));
    let id = text(&made, "id");
    assert_eq!(world.allowed(&bob, &by_id).await, ["diary:view"]);
    assert!(world.allowed(&carol, &by_id).await.is_empty());
    // To its owner, too, a permission gives the scopes it is about.
    assert_eq!(world.allowed(&alice, &by_id).await, ["diary:view"]);

    // Read, changed and removed by its owner only.
    let of_policy = format!("/uma-policy/{id}");
    let answer = world
        .protection(&bob, Method::GET, &of_policy, Value::Null)
        .await;
    refused(&answer, 400, "invalid_request", "Only resource owner");
    let none = world
        .protection(&bob, Method::GET, "/uma-policy", Value::Null)
        .await;
    assert_eq!(none.body, json!([]));
    let mut wider = world
        .protection(&alice, Method::GET, &of_policy, Value::Null)
        .await
        .body;
    wider["users"] = json!(["bob", "carol"]);
    wider["decisionStrategy"] = json!("AFFIRMATIVE");
    let answer = world
        .protection(&alice, Method::PUT, &of_policy, wider)
        .await;
    assert_eq!(answer.status, 201, "{}", answer.text);
    for query in ["?resource=diary&name=BOB&scope=view", ""] {
        let path = format!("/uma-policy{query}");
        let found = world
            .protection(&alice, Method::GET, &path, Value::Null)
            .await;
        assert_eq!(found.body[0]["users"], json!(["bob", "carol"]), "{query}");
    }
    assert_eq!(world.allowed(&carol, &by_id).await, ["diary:view"]);

    // It is the owner's: the admin API neither shows, writes nor exports one.
    let seen = format!("{}/permission/{id}", world.server);
    let seen = world.admin(Method::GET, &seen, Value::Null).await;
    assert_eq!(seen.status, 404, "{}", seen.text);
    let settings = format!("{}/settings", world.server);
    let exported = world.admin(Method::GET, &settings, Value::Null).await;
    assert_eq!(exported.body["policies"], json!([]), "{}", exported.text);
    let forged = json!({ "name": "forged", "type": "uma", "resources": [diary] });
    let path = format!("{}/policy", world.server);
    let answer = world.admin(Method::POST, &path, forged).await;
    assert_eq!(answer.status, 400, "{}", answer.text);

    // It names the bob of now: not one made later under the name, and
    // nobody stands for one that is gone.
    let bob_id = world.user("bob").await;
    let gone = world
        .admin(Method::DELETE, &format!("/users/{bob_id}"), Value::Null)
        .await;
    assert_eq!(gone.status, 204, "{}", gone.text);
    let again = json!({
        "username": "bob", "email": "bob2@acme.test", "enabled": true, "emailVerified": true,
        "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }],
    });
    world.made("/users", again).await;
    let new_bob = world.sign_in("app", "bob").await;
    assert!(world.allowed(&new_bob, &by_id).await.is_empty());

    // Her resource, no longer hers to share: what she gave ends.
    assert_eq!(world.allowed(&carol, &by_id).await, ["diary:view"]);
    let closed =
        json!({ "name": "diary", "scopes": ["view", "edit"], "ownerManagedAccess": false });
    let of_diary = format!("/resource_set/{diary}");
    let answer = world
        .protection(&alice, Method::PUT, &of_diary, closed)
        .await;
    assert_eq!(answer.status, 204, "{}", answer.text);
    assert!(world.allowed(&carol, &by_id).await.is_empty());
    db.cleanup().await;
}
