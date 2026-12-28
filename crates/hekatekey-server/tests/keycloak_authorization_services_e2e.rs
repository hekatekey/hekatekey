//! Keycloak Authorization Services administration over HTTP: resources,
//! scopes, policies and permissions of a client, what an evaluation says and
//! who may see or change them.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::scim::{send, signup, Resp, PASSWORD};
use hekatekey_server::testing::{isolated_pool, spawn, App};
use reqwest::Client;
use serde_json::{json, Map, Value};

const SECRET: &str = "robot-secret-0123456789abcdef0123456789ab";
const MASTER_TOKEN: &str = "/realms/master/protocol/openid-connect/token";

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
        "scopeCatalog": ["reports:read", "reports:write"]
    })
}

fn bearer(token: &str) -> Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    Client::builder().default_headers(headers).build().unwrap()
}

/// Send both requests while a row of `table` is locked, and let go of it
/// once both wait: each has read what it decides on before the other writes.
async fn both_at_once(
    pool: &sqlx::PgPool,
    table: &str,
    client: &str,
    one: impl std::future::Future<Output = Resp>,
    two: impl std::future::Future<Output = Resp>,
) -> (Resp, Resp) {
    let mut held = pool.begin().await.unwrap();
    let lock = format!("SELECT 1 FROM {table} WHERE client_id = $1 FOR UPDATE");
    let locked = sqlx::query(&lock).bind(client).execute(&mut *held).await;
    assert_eq!(locked.unwrap().rows_affected(), 1);
    let release = async {
        let waiting = "SELECT count(*) FROM pg_stat_activity \
                       WHERE datname = current_database() AND wait_event_type = 'Lock'";
        for _ in 0..200 {
            let count: i64 = sqlx::query_scalar(waiting).fetch_one(pool).await.unwrap();
            if count == 2 {
                held.commit().await.unwrap();
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        held.commit().await.unwrap();
        panic!("they never waited for each other");
    };
    let answered = async {
        let both = tokio::join!(one, two);
        eprintln!(
            "{} {}, {} {}",
            both.0.status, both.0.text, both.1.status, both.1.text
        );
        both
    };
    tokio::join!(answered, release).0
}

/// The admin API as one caller, in one realm.
struct Api<'a> {
    app: &'a App,
    http: Client,
    realm: &'a str,
}

impl Api<'_> {
    fn url(&self, path: &str) -> String {
        self.app.url(&format!("/admin/realms/{}{path}", self.realm))
    }
    async fn get(&self, path: &str) -> Resp {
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
    /// A confidential client with a service account: its id and the
    /// account's representation.
    async fn robot(&self, name: &str) -> (String, Value) {
        let id = self
            .create(
                "/clients",
                json!({ "clientId": name, "secret": SECRET, "standardFlowEnabled": false,
                        "serviceAccountsEnabled": true }),
            )
            .await;
        let user = self
            .get(&format!("/clients/{id}/service-account-user"))
            .await;
        assert_eq!(user.status, 200, "{}", user.text);
        (id, user.body)
    }
    async fn client_id(&self, name: &str) -> String {
        let found = self.get(&format!("/clients?clientId={name}")).await;
        found.body[0]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: {}", found.text))
            .to_string()
    }
    async fn admin_role(&self, name: &str) -> Value {
        let id = self.client_id("realm-management").await;
        let role = self.get(&format!("/clients/{id}/roles/{name}")).await;
        assert_eq!(role.status, 200, "{name}: {}", role.text);
        role.body
    }
    /// Map `realm-management` roles to a user, returning the answer.
    async fn grant(&self, user: &str, roles: &[&str]) -> Resp {
        let client = self.client_id("realm-management").await;
        let mut body = Vec::new();
        for role in roles {
            body.push(self.admin_role(role).await);
        }
        self.post(
            &format!("/users/{user}/role-mappings/clients/{client}"),
            json!(body),
        )
        .await
    }
    /// A new client whose service account holds these roles, signed in.
    async fn signed_in(&self, name: &str, roles: &[&str]) -> (Api<'_>, String) {
        let (_, user) = self.robot(name).await;
        let id = user["id"].as_str().unwrap().to_string();
        if !roles.is_empty() {
            let granted = self.grant(&id, roles).await;
            assert_eq!(granted.status, 204, "{}", granted.text);
        }
        let token = token(self.app, self.realm, name, &[]).await;
        assert_eq!(token.status, 200, "{}", token.text);
        let http = bearer(token.body["access_token"].as_str().unwrap());
        (
            Api {
                app: self.app,
                http,
                realm: self.realm,
            },
            id,
        )
    }
}

fn id_of(made: &Resp) -> String {
    let location = made.header("location").expect("a Location header");
    location.rsplit('/').next().unwrap().to_string()
}

async fn token(app: &App, realm: &str, client: &str, more: &[(&str, &str)]) -> Resp {
    let mut form = vec![("grant_type", "client_credentials")];
    form.extend(more);
    send(
        Client::new()
            .post(app.url(&format!("/realms/{realm}/protocol/openid-connect/token")))
            .basic_auth(client, Some(SECRET))
            .form(&form),
    )
    .await
}

/// A platform operator's client, and the realms made.
async fn operator(app: &App, realms: &[&str]) -> Client {
    let (_, me) = signup(app, "ops@example.com", "Platform").await;
    app.state
        .storage()
        .admin
        .grant_platform_admin(me["user"]["userId"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    let token = send(Client::new().post(app.url(MASTER_TOKEN)).form(&[
        ("grant_type", "password"),
        ("client_id", "admin-cli"),
        ("username", "ops@example.com"),
        ("password", PASSWORD),
    ]))
    .await;
    assert_eq!(token.status, 200, "{}", token.text);
    let http = bearer(token.body["access_token"].as_str().unwrap());
    for realm in realms {
        let made = send(
            http.post(app.url("/admin/realms"))
                .json(&json!({ "realm": realm })),
        )
        .await;
        assert_eq!(made.status, 201, "{}", made.text);
    }
    http
}

fn names(list: &Value, key: &str) -> Vec<String> {
    list.as_array()
        .unwrap_or_else(|| panic!("a list: {list}"))
        .iter()
        .map(|v| v[key].as_str().unwrap().to_string())
        .collect()
}

impl Api<'_> {
    /// A client with authorization services: the path of its settings.
    async fn resource_server(&self, name: &str, settings: Value) -> String {
        let id = self
            .create(
                "/clients",
                json!({ "clientId": name, "secret": SECRET,
                        "redirectUris": ["https://app.example/cb"],
                        "authorizationServicesEnabled": true,
                        "authorizationSettings": settings }),
            )
            .await;
        format!("/clients/{id}/authz/resource-server")
    }
    /// Create below a resource server and return the representation.
    async fn add(&self, path: &str, body: Value) -> Value {
        let made = self.post(path, body).await;
        assert_eq!(made.status, 201, "{path}: {}", made.text);
        made.body
    }
    /// Refused with `status`, for a reason that has `reason` in it.
    async fn refused(&self, path: &str, body: Value, status: u16, reason: &str) {
        let answer = self.post(path, body.clone()).await;
        assert_eq!(answer.status, status, "{path} {body}: {}", answer.text);
        assert!(answer.text.contains(reason), "{body}: {}", answer.text);
    }
    async fn user(&self, name: &str) -> String {
        let email = format!("{name}@{}.test", self.realm);
        self.create(
            "/users",
            json!({ "username": name, "email": email, "enabled": true }),
        )
        .await
    }
    /// What an evaluation of these resources says: overall, and the answer.
    async fn evaluate(&self, server: &str, body: Value) -> (String, Value) {
        let answer = self.post(&format!("{server}/policy/evaluate"), body).await;
        assert_eq!(answer.status, 200, "{}", answer.text);
        let status = answer.body["status"].as_str().unwrap().to_string();
        (status, answer.body)
    }
}

async fn acme<'a>(app: &'a App) -> Api<'a> {
    let http = operator(app, &["acme", "other"]).await;
    Api {
        app,
        http,
        realm: "acme",
    }
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_becomes_a_resource_server_and_stops_being_one() {
    let (app, db, _) = setup!("kc_authz_client");
    let acme = acme(&app).await;

    // Only a confidential client with its service account can be one, and a
    // refused one leaves nothing behind.
    for (extra, reason) in [
        (json!({ "publicClient": true }), "Only confidential clients"),
        (
            json!({ "serviceAccountsEnabled": false }),
            "service account",
        ),
        (
            json!({ "authorizationSettings": { "policies": [
                { "name": "code", "type": "js", "config": { "code": "$evaluation.grant()" } }
            ] } }),
            "js",
        ),
    ] {
        let mut body = json!({ "clientId": "bad", "authorizationServicesEnabled": true,
                               "redirectUris": ["https://app.example/cb"] });
        for (name, value) in extra.as_object().unwrap() {
            body[name] = value.clone();
        }
        acme.refused("/clients", body, 400, reason).await;
        assert_eq!(acme.get("/clients?clientId=bad").await.body, json!([]));
    }

    let server = acme.resource_server("photos", json!({})).await;
    let client = server.strip_suffix("/authz/resource-server").unwrap();
    let read = acme.get(client).await.body;
    assert_eq!(read["authorizationServicesEnabled"], true);
    assert_eq!(read["serviceAccountsEnabled"], true);
    assert!(read.get("authorizationSettings").is_none());
    let settings = acme.get(&server).await.body;
    assert_eq!(settings["clientId"], read["id"]);
    assert_eq!(settings["policyEnforcementMode"], "ENFORCING");
    assert_eq!(settings["decisionStrategy"], "UNANIMOUS");

    let changed = acme
        .put(
            &server,
            json!({ "policyEnforcementMode": "PERMISSIVE", "decisionStrategy": "AFFIRMATIVE",
                    "allowRemoteResourceManagement": false }),
        )
        .await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    let settings = acme.get(&server).await.body;
    assert_eq!(settings["policyEnforcementMode"], "PERMISSIVE");
    assert_eq!(settings["decisionStrategy"], "AFFIRMATIVE");
    assert_eq!(settings["allowRemoteResourceManagement"], false);

    // An update that does not speak of it keeps it; written back as read too.
    acme.add(&format!("{server}/scope"), json!({ "name": "view" }))
        .await;
    for body in [json!({ "name": "Photos" }), read.clone()] {
        let kept = acme.put(client, body).await;
        assert_eq!(kept.status, 204, "{}", kept.text);
    }
    assert_eq!(
        names(&acme.get(&format!("{server}/scope")).await.body, "name"),
        ["view"]
    );
    // It cannot lose what it needs while it is one.
    for body in [
        json!({ "publicClient": true, "serviceAccountsEnabled": false }),
        json!({ "serviceAccountsEnabled": false }),
    ] {
        assert_eq!(acme.put(client, body).await.status, 400);
    }

    // Told to stop, everything it kept is gone, also if it comes back.
    // In the same request it can be made public.
    let off = json!({ "authorizationServicesEnabled": false, "publicClient": true,
                      "serviceAccountsEnabled": false });
    let answer = acme.put(client, off).await;
    assert_eq!(answer.status, 204, "{}", answer.text);
    assert!(acme
        .get(client)
        .await
        .body
        .get("authorizationServicesEnabled")
        .is_none());
    for path in [
        "",
        "/settings",
        "/scope",
        "/resource",
        "/policy",
        "/permission",
    ] {
        assert_eq!(
            acme.get(&format!("{server}{path}")).await.status,
            404,
            "{path}"
        );
    }
    let on = json!({ "authorizationServicesEnabled": true, "publicClient": false,
                     "serviceAccountsEnabled": true });
    assert_eq!(acme.put(client, on).await.status, 204);
    assert_eq!(acme.get(&format!("{server}/scope")).await.body, json!([]));

    // Settings with an update are not imported, and the answer says so.
    let ignored = acme
        .put(
            client,
            json!({ "authorizationSettings": { "scopes": [{ "name": "x" }] } }),
        )
        .await;
    assert_eq!(ignored.status, 204);
    let said = format!("{:?}", ignored.headers);
    assert!(said.contains("authorizationSettings"), "{said}");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn resources_and_scopes_are_kept_as_in_keycloak() {
    let (app, db, _) = setup!("kc_authz_resources");
    let acme = acme(&app).await;
    let server = acme.resource_server("photos", json!({})).await;
    let (scopes, resources) = (format!("{server}/scope"), format!("{server}/resource"));
    let owner = acme.user("alice").await;

    let view = acme
        .add(&scopes, json!({ "name": "view", "displayName": "View" }))
        .await;
    // The same name again writes over it.
    let again = acme
        .add(
            &scopes,
            json!({ "name": "view", "iconUri": "https://i.example" }),
        )
        .await;
    assert_eq!(again["id"], view["id"]);
    assert_eq!(acme.get(&scopes).await.body.as_array().unwrap().len(), 1);

    let album = acme
        .add(
            &resources,
            json!({ "name": "Album", "type": "urn:photos:album", "uris": ["/album/{id}"],
                    "scopes": [{ "name": "view" }, { "name": "delete" }],
                    "attributes": { "color": ["red", "blue"] } }),
        )
        .await;
    let id = album["_id"].as_str().unwrap();
    assert_eq!(sorted(names(&album["scopes"], "name")), ["delete", "view"]);
    assert_eq!(album["owner"]["name"], "photos");
    acme.refused(
        &resources,
        json!({ "name": "Album" }),
        409,
        "Resource with name [Album]",
    )
    .await;
    acme.refused(
        &resources,
        json!({ "name": "x", "uris": ["/a/{b"] }),
        400,
        "URI",
    )
    .await;
    acme.refused(
        &resources,
        json!({ "name": "x", "colour": "red" }),
        400,
        "colour",
    )
    .await;
    // Each owner has names of its own.
    let hers = acme
        .add(
            &resources,
            json!({ "name": "Album", "type": "urn:photos:album", "owner": { "id": owner },
                    "ownerManagedAccess": true }),
        )
        .await;
    assert_eq!(hers["owner"]["name"], "alice");

    for (query, expected) in [
        ("", vec!["Album", "Album"]),
        ("?name=lb", vec!["Album", "Album"]),
        ("?name=lb&exactName=true", vec![]),
        ("?owner=alice", vec!["Album"]),
        ("?owner=photos&deep=false", vec!["Album"]),
        ("?owner=nobody", vec![]),
        ("?scope=view", vec!["Album"]),
        ("?scope=none", vec![]),
        ("?type=album&first=1&max=5", vec!["Album"]),
        ("?uri=/album/7", vec![]),
        ("?uri=/album/7&matchingUri=true", vec!["Album"]),
        ("?uri=/other/7&matchingUri=true", vec![]),
        // The other filters still hold.
        (
            "?uri=/album/7&matchingUri=true&name=lb&scope=view",
            vec!["Album"],
        ),
        ("?uri=/album/7&matchingUri=true&name=song", vec![]),
        ("?uri=/album/7&matchingUri=true&scope=none", vec![]),
        ("?uri=/album/7&matchingUri=true&type=song", vec![]),
        ("?uri=/album/7&matchingUri=true&owner=alice", vec![]),
        ("?max=-1", vec!["Album", "Album"]),
        ("?max=2147483647", vec!["Album", "Album"]),
        ("?_id=not-an-id", vec![]),
    ] {
        let found = acme.get(&format!("{resources}{query}")).await;
        assert_eq!(
            names(&found.body, "name"),
            expected,
            "{query}: {}",
            found.text
        );
    }
    let search = format!("{resources}/search");
    assert_eq!(
        acme.get(&format!("{search}?name=Album")).await.body["_id"],
        id
    );
    assert_eq!(acme.get(&format!("{search}?name=none")).await.status, 204);
    assert_eq!(acme.get(&search).await.status, 400);

    // One of a user has the scopes of the resource server's of its type.
    let hers = format!("{resources}/{}", hers["_id"].as_str().unwrap());
    let typed = acme.get(&format!("{hers}/scopes")).await.body;
    assert_eq!(sorted(names(&typed, "name")), ["delete", "view"]);
    let album = format!("{resources}/{id}");
    let attributes = acme.get(&format!("{album}/attributes")).await.body;
    assert_eq!(attributes, json!({ "color": ["red", "blue"] }));

    // A scope in use stays; one no longer in use goes.
    let of_view = format!("{scopes}/{}", view["id"].as_str().unwrap());
    let used = acme.get(&format!("{of_view}/resources")).await.body;
    assert_eq!(names(&used, "_id"), [id]);
    let kept = acme.delete(&of_view).await;
    assert_eq!(kept.status, 400);
    assert!(kept.text.contains("can not be removed"), "{}", kept.text);
    let changed = acme
        .put(
            &album,
            json!({ "name": "Albums", "scopes": [{ "name": "delete" }] }),
        )
        .await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    assert_eq!(acme.get(&album).await.body["name"], "Albums");
    assert_eq!(acme.delete(&of_view).await.status, 204);
    assert_eq!(acme.get(&of_view).await.status, 404);
    assert_eq!(acme.delete(&album).await.status, 204);
    assert_eq!(acme.get(&album).await.status, 404);

    // Another resource server, or realm, does not reach it.
    let second = acme.resource_server("videos", json!({})).await;
    let path = hers.replace(&server, &second);
    assert_eq!(acme.get(&hers).await.status, 200);
    assert_eq!(acme.get(&path).await.status, 404);
    assert_eq!(acme.delete(&path).await.status, 404);
    let other = Api {
        app: &app,
        http: acme.http.clone(),
        realm: "other",
    };
    assert_eq!(other.get(&hers).await.status, 404);
    db.cleanup().await;
}

/// A realm with one of everything policies are about, and the settings of
/// a resource server that uses it.
async fn library(acme: &Api<'_>) -> (String, String, String) {
    let (ana, bob) = (acme.user("ana").await, acme.user("bob").await);
    acme.create("/roles", json!({ "name": "librarian" })).await;
    let role = acme.get("/roles/librarian").await.body;
    let mapped = acme
        .post(&format!("/users/{ana}/role-mappings/realm"), json!([role]))
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);
    let group = acme.create("/groups", json!({ "name": "staff" })).await;
    let night = acme
        .create(
            &format!("/groups/{group}/children"),
            json!({ "name": "night" }),
        )
        .await;
    let joined = acme
        .put(&format!("/users/{bob}/groups/{night}"), json!({}))
        .await;
    assert_eq!(joined.status, 204, "{}", joined.text);
    let server = acme
        .resource_server(
            "library",
            json!({
                "policyEnforcementMode": "ENFORCING",
                "decisionStrategy": "UNANIMOUS",
                "scopes": [{ "name": "read" }, { "name": "burn" }],
                "resources": [
                    { "name": "Book", "type": "urn:library:book", "uris": ["/book/*"],
                      "scopes": [{ "name": "read" }, { "name": "burn" }] },
                    { "name": "Cellar" }
                ],
                "policies": [
                    { "name": "librarians", "type": "role",
                      "config": { "roles": "[{\"id\":\"librarian\",\"required\":false}]" } },
                    { "name": "night staff", "type": "group",
                      "config": { "groups": "[{\"path\":\"/staff\",\"extendChildren\":true}]" } },
                    { "name": "not bob", "type": "user", "logic": "NEGATIVE",
                      "config": { "users": "[\"bob\"]" } },
                    { "name": "people", "type": "aggregate", "decisionStrategy": "AFFIRMATIVE",
                      "config": { "applyPolicies": "[\"librarians\",\"night staff\"]" } },
                    { "name": "reading", "type": "scope", "decisionStrategy": "UNANIMOUS",
                      "config": { "resources": "[\"Book\"]", "scopes": "[\"read\"]",
                                  "applyPolicies": "[\"people\"]" } },
                    { "name": "burning", "type": "scope", "decisionStrategy": "UNANIMOUS",
                      "config": { "resources": "[\"Book\"]", "scopes": "[\"burn\"]",
                                  "applyPolicies": "[\"librarians\",\"not bob\"]" } }
                ]
            }),
        )
        .await;
    (server, ana, bob)
}

fn result<'a>(answer: &'a Value, resource: &str) -> &'a Value {
    (answer["results"].as_array().unwrap().iter())
        .find(|r| {
            r["resource"]["name"]
                .as_str()
                .unwrap()
                .starts_with(resource)
        })
        .unwrap_or_else(|| panic!("{resource}: {answer}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn an_evaluation_says_what_each_one_would_be_granted() {
    let (app, db, _) = setup!("kc_authz_evaluate");
    let acme = acme(&app).await;
    let (server, ana, bob) = library(&acme).await;
    let book = |user: &str, scope: &str| json!({ "userId": user, "resources": [{ "name": "Book", "scopes": [{ "name": scope }] }] });
    for (user, scope, expected) in [
        (&ana, "read", "PERMIT"),
        (&ana, "burn", "PERMIT"),
        // In a group below the one named.
        (&bob, "read", "PERMIT"),
        (&bob, "burn", "DENY"),
    ] {
        let (status, answer) = acme.evaluate(&server, book(user, scope)).await;
        assert_eq!(status, expected, "{user} {scope}: {answer}");
    }

    // A scope that is there, and that the resource does not have; and
    // nothing at all.
    let scopes = format!("{server}/scope");
    acme.add(&scopes, json!({ "name": "lend" })).await;
    let (status, answer) = acme.evaluate(&server, book(&ana, "lend")).await;
    assert_eq!(status, "DENY", "{answer}");
    assert_eq!(result(&answer, "Book")["scopes"], json!([]));
    // Asked for twice, a resource without scopes is granted, and not for the
    // scope: both are said, and one denial is enough for all.
    let shed = json!({ "name": "Shed" });
    let shed = acme.add(&format!("{server}/resource"), shed).await;
    let open = json!({ "name": "open", "resources": [shed["_id"]],
                       "policies": ["librarians"] });
    let open = acme
        .add(&format!("{server}/permission/resource"), open)
        .await;
    let twice = json!({ "userId": ana, "resources": [
        { "name": "Shed" }, { "name": "Shed", "scopes": [{ "name": "lend" }] }
    ] });
    let (status, answer) = acme.evaluate(&server, twice).await;
    let results = answer["results"].as_array().unwrap();
    let said: Vec<&Value> = results.iter().map(|result| &result["status"]).collect();
    assert_eq!(
        (status.as_str(), said),
        ("DENY", vec![&json!("PERMIT"), &json!("DENY")])
    );
    for path in [
        format!("{server}/permission/{}", open["id"].as_str().unwrap()),
        format!("{server}/resource/{}", shed["_id"].as_str().unwrap()),
    ] {
        assert_eq!(acme.delete(&path).await.status, 204);
    }
    let none = json!({ "userId": ana, "resources": [{ "type": "none" }] });
    let (status, answer) = acme.evaluate(&server, none).await;
    assert_eq!((status.as_str(), &answer["results"]), ("DENY", &json!([])));

    // Why, permission by permission.
    let (_, answer) = acme.evaluate(&server, book(&bob, "burn")).await;
    let burning = result(&answer, "Book");
    assert_eq!(burning["deniedScopes"][0]["name"], "burn");
    let permission = &burning["policies"][0];
    assert_eq!(permission["policy"]["name"], "burning");
    assert_eq!(
        names_of_policies(permission),
        ["librarians=DENY", "not bob=DENY"]
    );

    // Everything, by nothing being named: nothing speaks of the cellar.
    let (status, answer) = acme.evaluate(&server, json!({ "userId": ana })).await;
    assert_eq!(status, "DENY");
    let book = result(&answer, "Book");
    assert_eq!(book["status"], "PERMIT");
    assert_eq!(
        sorted(names(&book["allowedScopes"], "name")),
        ["burn", "read"]
    );
    assert_eq!(result(&answer, "Cellar")["status"], "DENY");
    let granted = &answer["rpt"]["authorization"]["permissions"];
    assert_eq!(names(granted, "rsname"), ["Book"]);
    assert_eq!(answer["rpt"]["preferred_username"], "ana");

    // The other modes: what nothing speaks of is granted, or everything is.
    for (mode, cellar, burn) in [
        ("PERMISSIVE", "PERMIT", "DENY"),
        ("DISABLED", "PERMIT", "PERMIT"),
        ("ENFORCING", "DENY", "DENY"),
    ] {
        let set = json!({ "policyEnforcementMode": mode, "decisionStrategy": "UNANIMOUS" });
        assert_eq!(acme.put(&server, set).await.status, 204);
        for (resource, expected) in [
            (json!({ "name": "Cellar" }), cellar),
            (
                json!({ "name": "Book", "scopes": [{ "name": "burn" }] }),
                burn,
            ),
        ] {
            let body = json!({ "userId": bob, "resources": [resource] });
            let (status, answer) = acme.evaluate(&server, body).await;
            assert_eq!(status, expected, "{mode}: {answer}");
        }
    }

    // A role that is not held, tried out.
    let trial = json!({ "roleIds": ["librarian"],
                        "resources": [{ "name": "Book", "scopes": [{ "name": "read" }] }] });
    assert_eq!(acme.evaluate(&server, trial.clone()).await.0, "PERMIT");
    let mut nobody = trial;
    nobody["roleIds"] = json!([]);
    assert_eq!(acme.evaluate(&server, nobody).await.0, "DENY");

    let evaluate = format!("{server}/policy/evaluate");
    for (body, reason) in [
        (json!({ "userId": "nobody" }), "could not be found"),
        (json!({ "clientId": "nobody" }), "could not be found"),
        (json!({ "roleIds": ["nobody"] }), "could not be found"),
        (
            json!({ "resources": [{ "name": "Attic" }] }),
            "could not be found",
        ),
        (
            json!({ "resources": [{ "scopes": [{ "name": "eat" }] }] }),
            "could not be found",
        ),
        (
            json!({ "context": { "attributes": { "kc.client.id": "x" } } }),
            "clientId",
        ),
        (json!({ "colour": "red" }), "colour"),
    ] {
        acme.refused(&evaluate, body, 400, reason).await;
    }
    db.cleanup().await;
}

/// `name=status` of what a permission applied.
fn names_of_policies(permission: &Value) -> Vec<String> {
    let policies = permission["associatedPolicies"].as_array().unwrap();
    sorted(
        (policies.iter())
            .map(|p| {
                let name = p["policy"]["name"].as_str().unwrap();
                format!("{name}={}", p["status"].as_str().unwrap())
            })
            .collect(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn each_kind_of_policy_is_written_read_and_decides() {
    let (app, db, _) = setup!("kc_authz_policies");
    let acme = acme(&app).await;
    let (server, ana, _) = library(&acme).await;
    let (policies, permissions) = (format!("{server}/policy"), format!("{server}/permission"));
    acme.robot("robot").await;
    let robot = acme.client_id("robot").await;
    let library = acme.client_id("library").await;

    let shown = sorted(names(
        &acme.get(&format!("{policies}/providers")).await.body,
        "type",
    ));
    assert_eq!(
        shown,
        [
            "aggregate",
            "client",
            "client-scope",
            "group",
            "regex",
            "resource",
            "role",
            "scope",
            "time",
            "user"
        ]
    );
    let shown = sorted(names(
        &acme.get(&format!("{permissions}/providers")).await.body,
        "type",
    ));
    assert_eq!(shown, ["resource", "scope"]);

    // The cellar is open to who a policy lets in.
    let cellar = acme
        .add(
            &format!("{permissions}/resource"),
            json!({
            "name": "cellar", "resources": ["Cellar"], "policies": ["librarians"] }),
        )
        .await;
    assert!(cellar.get("config").is_none(), "{cellar}");
    let cellar = format!("{permissions}/resource/{}", cellar["id"].as_str().unwrap());
    let ask = json!({ "userId": ana, "clientId": library,
                      "context": { "attributes": { "kc.time.date_time": "2026-05-04 10:30:00" } },
                      "resources": [{ "name": "Cellar" }] });
    let as_robot = json!({ "userId": ana, "clientId": robot, "resources": [{ "name": "Cellar" }] });
    let cases = [
        ("client", json!({ "clients": ["robot"] }), "DENY", "PERMIT"),
        (
            "client",
            json!({ "clients": ["library"] }),
            "PERMIT",
            "DENY",
        ),
        (
            "client-scope",
            json!({ "clientScopes": [{ "id": "profile", "required": true }] }),
            "PERMIT",
            "PERMIT",
        ),
        ("user", json!({ "users": ["ana"] }), "PERMIT", "PERMIT"),
        (
            "regex",
            json!({ "targetClaim": "preferred_username", "pattern": "^a.a$" }),
            "PERMIT",
            "PERMIT",
        ),
        (
            "regex",
            json!({ "targetClaim": "preferred_username", "pattern": "^b" }),
            "DENY",
            "DENY",
        ),
        (
            "regex",
            json!({ "targetClaim": "no_such_claim", "pattern": ".*" }),
            "DENY",
            "DENY",
        ),
        (
            "time",
            json!({ "hour": "9", "hourEnd": "11" }),
            "PERMIT",
            "-",
        ),
        (
            "time",
            json!({ "notBefore": "2099-01-01 00:00:00" }),
            "DENY",
            "DENY",
        ),
        (
            "role",
            json!({ "roles": [{ "id": "librarian", "required": true }] }),
            "PERMIT",
            "PERMIT",
        ),
    ];
    for (at, (kind, mut body, expected, for_robot)) in cases.into_iter().enumerate() {
        body["name"] = json!(format!("{kind} {at}"));
        let made = acme.add(&format!("{policies}/{kind}"), body.clone()).await;
        let id = made["id"].as_str().unwrap();
        // Typed, without `config`; the plain route has it.
        let typed = acme.get(&format!("{policies}/{kind}/{id}")).await.body;
        assert!(typed.get("config").is_none(), "{typed}");
        assert_eq!(typed["type"], kind);
        let plain = acme.get(&format!("{policies}/{id}")).await.body;
        assert!(plain["config"].is_object(), "{plain}");
        let used = acme
            .put(
                &cellar,
                json!({ "name": "cellar", "resources": ["Cellar"], "policies": [id] }),
            )
            .await;
        assert_eq!(used.status, 201, "{}", used.text);
        let applied = acme.get(&format!("{cellar}/associatedPolicies")).await.body;
        assert_eq!(names(&applied, "id"), [id]);
        let dependents = acme
            .get(&format!("{policies}/{id}/dependentPolicies"))
            .await
            .body;
        assert_eq!(names(&dependents, "name"), ["cellar"]);
        for (ask, expected) in [(&ask, expected), (&as_robot, for_robot)] {
            if expected != "-" {
                let (status, answer) = acme.evaluate(&server, ask.clone()).await;
                assert_eq!(status, expected, "{kind} {body}: {answer}");
            }
        }
        // What is applied stays: a permission without its denial could grant
        // more. Without any policy it grants nobody.
        let one = format!("{policies}/{kind}/{id}");
        let kept = acme.delete(&one).await;
        assert_eq!(kept.status, 409, "{}", kept.text);
        assert!(kept.text.contains("[cellar]"), "{}", kept.text);
        assert_eq!(acme.get(&one).await.status, 200);
        let without = json!({ "name": "cellar", "resources": ["Cellar"], "policies": [] });
        assert_eq!(acme.put(&cellar, without).await.status, 201);
        assert_eq!(acme.delete(&one).await.status, 204);
        assert_eq!(
            acme.evaluate(&server, ask.clone()).await.0,
            "DENY",
            "{kind}"
        );
    }

    // What cannot be decided as written is refused, never kept.
    for (path, body, reason) in [
        (
            "policy",
            json!({ "name": "x", "type": "js", "config": { "code": "1" } }),
            "js",
        ),
        (
            "policy",
            json!({ "name": "x", "type": "script-mine.js" }),
            "script-mine.js",
        ),
        ("policy/js", json!({ "name": "x" }), "js"),
        ("policy/uma", json!({ "name": "x" }), "uma"),
        (
            "policy/role",
            json!({ "name": "x", "roles": [{ "id": "nobody" }] }),
            "nobody",
        ),
        ("policy/role", json!({ "name": "x", "roles": [] }), "role"),
        (
            "policy/user",
            json!({ "name": "x", "users": ["nobody"] }),
            "nobody",
        ),
        (
            "policy/regex",
            json!({ "name": "x", "targetClaim": "a", "pattern": "(" }),
            "pattern",
        ),
        ("policy/time", json!({ "name": "x" }), "time"),
        (
            "policy/time",
            json!({ "name": "x", "hour": "9", "colour": "red" }),
            "colour",
        ),
        (
            "permission/resource",
            json!({ "name": "x", "resources": ["Attic"] }),
            "Attic",
        ),
        (
            "permission/user",
            json!({ "name": "x", "users": ["ana"] }),
            "not a permission",
        ),
        (
            "permission/resource",
            json!({ "name": "x", "logic": "NEGATIVE", "resources": ["Cellar"] }),
            "NEGATIVE",
        ),
    ] {
        let before = acme.get(&policies).await.body;
        acme.refused(&format!("{server}/{path}"), body, 400, reason)
            .await;
        assert_eq!(acme.get(&policies).await.body, before, "{path}");
    }
    let taken = json!({ "name": "librarians", "users": ["ana"] });
    acme.refused(
        &format!("{policies}/user"),
        taken,
        409,
        "Policy with name [librarians]",
    )
    .await;

    // Lists and searches.
    for (query, expected) in [
        ("policy?permission=false&name=librarian", vec!["librarians"]),
        ("policy?type=aggregate", vec!["people"]),
        ("policy/group", vec!["night staff"]),
        ("permission", vec!["burning", "cellar", "reading"]),
        ("permission?resource=Book", vec!["burning", "reading"]),
        ("permission?scope=read", vec!["reading"]),
        ("permission?first=1&max=1", vec!["cellar"]),
        ("permission/resource", vec!["cellar"]),
    ] {
        let found = acme.get(&format!("{server}/{query}")).await;
        assert_eq!(found.status, 200, "{query}: {}", found.text);
        assert_eq!(names(&found.body, "name"), expected, "{query}");
    }
    assert_eq!(
        acme.get(&format!("{policies}?resource=Attic")).await.status,
        204
    );
    let search = format!("{policies}/search");
    assert_eq!(
        acme.get(&format!("{search}?name=people")).await.body["type"],
        "aggregate"
    );
    assert_eq!(acme.get(&format!("{search}?name=peopl")).await.status, 204);
    let all = acme
        .get(&format!("{permissions}/search?name=reading&fields=*"))
        .await
        .body;
    assert_eq!(names(&all["resourcesData"], "name"), ["Book"]);
    assert_eq!(names(&all["scopesData"], "name"), ["read"]);

    // Its last resource gone, a permission does not come to be about all.
    let id = acme
        .get(&format!("{server}/resource/search?name=Cellar"))
        .await
        .body;
    let path = format!("{server}/resource/{}", id["_id"].as_str().unwrap());
    assert_eq!(acme.delete(&path).await.status, 204);
    assert_eq!(acme.get(&cellar).await.status, 404);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_export_is_imported_into_another_realm() {
    let (app, db, _) = setup!("kc_authz_export");
    let acme = acme(&app).await;
    let (server, _, _) = library(&acme).await;
    let export = acme.get(&format!("{server}/settings")).await;
    assert_eq!(export.status, 200, "{}", export.text);

    let other = Api {
        app: &app,
        http: acme.http.clone(),
        realm: "other",
    };
    // Written for a realm that has what it names: until then, nothing.
    let empty = other.resource_server("library", json!({})).await;
    let import = format!("{empty}/import");
    let early = other.post(&import, export.body.clone()).await;
    assert_eq!(early.status, 400, "{}", early.text);
    assert_eq!(other.get(&format!("{empty}/scope")).await.body, json!([]));
    assert_eq!(
        other.get(&format!("{empty}/resource")).await.body,
        json!([])
    );

    let client = empty.strip_suffix("/authz/resource-server").unwrap();
    assert_eq!(other.delete(client).await.status, 204);
    let (same, _, bob) = library(&other).await;
    let again = other
        .post(&format!("{same}/import"), export.body.clone())
        .await;
    assert_eq!(again.status, 204, "{}", again.text);
    // Nothing doubled, and it still decides.
    assert_eq!(
        other
            .get(&format!("{same}/policy"))
            .await
            .body
            .as_array()
            .unwrap()
            .len(),
        6
    );
    let burn = json!({ "userId": bob, "resources": [
        { "name": "Book", "scopes": [{ "name": "burn" }] }] });
    assert_eq!(other.evaluate(&same, burn).await.0, "DENY");
    let names_only = |value: &Value| {
        let of = |list: &str| sorted(names(&value[list], "name"));
        (of("resources"), of("scopes"), of("policies"))
    };
    let copy = other.get(&format!("{same}/settings")).await.body;
    assert_eq!(names_only(&copy), names_only(&export.body));

    // Importing a new user-owned resource of an existing server resource's
    // type accepts a scope permission naming that type's inherited scope.
    let copy_id = uuid::Uuid::new_v4().to_string();
    let typed_import = json!({
        "resources": [
            { "_id": copy_id, "name": "Ana's Copy", "type": "urn:library:book", "owner": { "id": "ana" } }
        ],
        "policies": [
            {
                "name": "read ana copy",
                "type": "scope",
                "decisionStrategy": "UNANIMOUS",
                "config": {
                    "resources": json!([copy_id]).to_string(),
                    "scopes": "[\"read\"]",
                    "applyPolicies": "[\"librarians\"]"
                }
            }
        ]
    });
    let added = other.post(&format!("{same}/import"), typed_import).await;
    assert_eq!(added.status, 204, "{}", added.text);
    let ana_id = other.get("/users?username=ana").await.body[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let ask = json!({
        "userId": ana_id,
        "resources": [{ "_id": copy_id, "scopes": [{ "name": "read" }] }]
    });
    assert_eq!(other.evaluate(&same, ask).await.0, "PERMIT");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_authorization_roles_open_it_and_changes_are_recorded() {
    let (app, db, _) = setup!("kc_authz_roles");
    let acme = acme(&app).await;
    let (server, ana, _) = library(&acme).await;
    let (viewer, _) = acme.signed_in("viewer", &["view-authorization"]).await;
    let (manager, _) = acme.signed_in("manager", &["manage-authorization"]).await;
    let (clients, _) = acme.signed_in("clients", &["manage-clients"]).await;
    let (users, _) = acme
        .signed_in("users", &["view-users", "view-clients"])
        .await;
    let (stranger, _) = acme.signed_in("stranger", &[]).await;
    let list = format!("{server}/policy");
    let settings = format!("{server}/settings");
    let evaluate = format!("{server}/policy/evaluate");
    let new = |name: &str| json!({ "name": name });
    // (who, reads, exports, writes)
    for (who, reads, exports, writes) in [
        (&viewer, 200, 403, 403),
        (&manager, 200, 200, 201),
        (&clients, 403, 200, 201),
        (&users, 403, 403, 403),
        (&stranger, 403, 403, 403),
    ] {
        assert_eq!(who.get(&list).await.status, reads);
        assert_eq!(who.get(&settings).await.status, exports);
        assert_eq!(
            who.post(&format!("{server}/scope"), new("lend"))
                .await
                .status,
            writes
        );
        assert_eq!(who.post(&evaluate, json!({})).await.status, reads);
    }
    // Which clients there are is for those who see them.
    for client in ["elsewhere", "nobody"] {
        let about = json!({ "clientId": client });
        assert_eq!(viewer.post(&evaluate, about).await.status, 403);
    }
    // Evaluating somebody takes seeing users.
    let about = json!({ "userId": ana });
    assert_eq!(viewer.post(&evaluate, about.clone()).await.status, 403);
    let (both, _) = acme
        .signed_in("both", &["view-authorization", "view-users"])
        .await;
    assert_eq!(both.post(&evaluate, about).await.status, 200);
    let outside = Api {
        app: &app,
        http: manager.http.clone(),
        realm: "other",
    };
    assert_eq!(outside.get(&list).await.status, 404);
    // Nor through its own realm, by the id of the other realm's client.
    let other = Api {
        app: &app,
        http: acme.http.clone(),
        realm: "other",
    };
    let foreign = other.resource_server("library", json!({})).await;
    let scope = format!("{foreign}/scope");
    assert_eq!(outside.get(&scope).await.status, 404);
    assert_eq!(outside.post(&scope, new("lend")).await.status, 404);
    assert_eq!(manager.get(&scope).await.status, 404);
    assert_eq!(manager.post(&scope, new("lend")).await.status, 404);
    assert_eq!(other.get(&scope).await.body, json!([]));
    // Settings that come with a client take what its own routes take.
    let client = json!({ "clientId": "late", "secret": SECRET, "standardFlowEnabled": false,
                         "authorizationServicesEnabled": true,
                         "authorizationSettings": { "scopes": [{ "name": "x" }] } });
    for who in [&viewer, &manager, &users, &stranger] {
        assert_eq!(who.post("/clients", client.clone()).await.status, 403);
        let path = server.strip_suffix("/authz/resource-server").unwrap();
        let off = json!({ "authorizationServicesEnabled": false });
        assert_eq!(who.put(path, off).await.status, 403);
    }
    assert_eq!(clients.post("/clients", client).await.status, 201);

    let user = json!({ "name": "ana", "users": ["ana"] });
    let made = manager.add(&format!("{server}/policy/user"), user).await;
    let events = acme.get("/admin-events?max=5").await.body;
    let event = (events.as_array().unwrap().iter())
        .find(|event| event["resourceType"] == "AUTHORIZATION_POLICY")
        .unwrap_or_else(|| panic!("{events}"));
    assert_eq!(event["operationType"], "CREATE");
    let path = format!("{server}/policy/{}", made["id"].as_str().unwrap());
    assert_eq!(event["resourcePath"], path.trim_start_matches('/'));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_role_group_client_or_user_does_not_inherit_a_deleted_one() {
    let (app, db, _) = setup!("kc_authz_deleted");
    let acme = acme(&app).await;
    let server = acme
        .resource_server("vault", json!({ "resources": [{ "name": "Gold" }] }))
        .await;
    let id = acme.user("ana").await;
    let asked = |user: &str, client: &str| json!({ "userId": user, "clientId": client, "resources": [{ "name": "Gold" }] });

    acme.create("/roles", json!({ "name": "keeper" })).await;
    let group = acme.create("/groups", json!({ "name": "guards" })).await;
    acme.robot("robot").await;
    let robot = acme.client_id("robot").await;
    let join = |group: String, id: String| async move { format!("/users/{id}/groups/{group}") };
    let hold = async |id: &str| {
        let role = acme.get("/roles/keeper").await.body;
        let path = format!("/users/{id}/role-mappings/realm");
        assert_eq!(acme.post(&path, json!([role])).await.status, 204);
    };
    hold(&id).await;
    let path = join(group.clone(), id.clone()).await;
    assert_eq!(acme.put(&path, json!({})).await.status, 204);

    let mut permissions = Vec::new();
    for (kind, body) in [
        ("role", json!({ "roles": [{ "id": "keeper" }] })),
        ("group", json!({ "groups": [{ "path": "/guards" }] })),
        ("client", json!({ "clients": ["robot"] })),
        ("user", json!({ "users": ["ana"] })),
    ] {
        for logic in ["POSITIVE", "NEGATIVE"] {
            let mut body = body.clone();
            body["name"] = json!(format!("{kind} {logic}"));
            body["logic"] = json!(logic);
            let made = acme.add(&format!("{server}/policy/{kind}"), body).await;
            permissions.push((kind, logic, made["id"].clone()));
        }
    }
    let permission = acme
        .add(
            &format!("{server}/permission/resource"),
            json!({ "name": "gold", "resources": ["Gold"], "policies": ["role POSITIVE"] }),
        )
        .await;
    let permission = format!(
        "{server}/permission/resource/{}",
        permission["id"].as_str().unwrap()
    );
    let decide = async |policy: &Value, user: &str, client: &str| {
        let body = json!({ "name": "gold", "resources": ["Gold"], "policies": [policy] });
        assert_eq!(acme.put(&permission, body).await.status, 201);
        acme.evaluate(&server, asked(user, client)).await.0
    };
    for (kind, logic, policy) in &permissions {
        let expected = if *logic == "POSITIVE" {
            "PERMIT"
        } else {
            "DENY"
        };
        assert_eq!(
            decide(policy, &id, &robot).await,
            expected,
            "{kind} {logic}"
        );
    }

    // All gone, and new ones of the same names, held in the same way.
    assert_eq!(acme.delete("/roles/keeper").await.status, 204);
    assert_eq!(acme.delete(&format!("/groups/{group}")).await.status, 204);
    assert_eq!(acme.delete(&format!("/clients/{robot}")).await.status, 204);
    assert_eq!(acme.delete(&format!("/users/{id}")).await.status, 204);
    let id = acme.user("ana").await;
    acme.create("/roles", json!({ "name": "keeper" })).await;
    let group = acme.create("/groups", json!({ "name": "guards" })).await;
    acme.robot("robot").await;
    let robot = acme.client_id("robot").await;
    hold(&id).await;
    let path = join(group, id.clone()).await;
    assert_eq!(acme.put(&path, json!({})).await.status, 204);
    for (kind, logic, policy) in &permissions {
        assert_eq!(decide(policy, &id, &robot).await, "DENY", "{kind} {logic}");
    }

    // The new client has the id of the old one. Sent again, the id says what
    // was read; the clientId, what is there now.
    let policy = &permissions[4];
    assert_eq!((policy.0, policy.1), ("client", "POSITIVE"));
    let one = format!("{server}/policy/client/{}", policy.2.as_str().unwrap());
    for (client, expected) in [(robot.as_str(), "DENY"), ("robot", "PERMIT")] {
        let named = json!({ "name": "client POSITIVE", "clients": [client] });
        assert_eq!(acme.put(&one, named).await.status, 201);
        assert_eq!(decide(&policy.2, &id, &robot).await, expected, "{client}");
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_can_do_more_than_the_caller_is_not_the_callers_to_change() {
    let (app, db, _) = setup!("kc_authz_exceeds");
    let acme = acme(&app).await;
    let server = acme.resource_server("root", json!({})).await;
    let client = server.strip_suffix("/authz/resource-server").unwrap();
    let scope = acme
        .add(&format!("{server}/scope"), json!({ "name": "view" }))
        .await;
    let (manager, _) = acme.signed_in("manager", &["manage-authorization"]).await;
    let add = format!("{server}/scope");
    assert_eq!(
        manager.post(&add, json!({ "name": "own" })).await.status,
        201
    );

    // Its service account administers the realm from now on.
    let account = acme.get(&format!("{client}/service-account-user")).await;
    let account = account.body["id"].as_str().unwrap().to_string();
    let granted = acme.grant(&account, &["realm-admin"]).await;
    assert_eq!(granted.status, 204, "{}", granted.text);
    assert_eq!(manager.get(&add).await.status, 200);
    let one = format!("{add}/{}", scope["id"].as_str().unwrap());
    let named = json!({ "name": "x" });
    for path in [
        "/import",
        "/scope",
        "/resource",
        "/policy/user",
        "/permission/resource",
    ] {
        let answer = manager
            .post(&format!("{server}{path}"), named.clone())
            .await;
        assert_eq!(answer.status, 403, "{path}: {}", answer.text);
    }
    assert_eq!(manager.put(&server, json!({})).await.status, 403);
    assert_eq!(manager.put(&one, named).await.status, 403);
    assert_eq!(manager.delete(&one).await.status, 403);
    assert_eq!(acme.delete(&one).await.status, 204);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_evaluation_for_nobody_is_for_the_service_account() {
    let (app, db, _) = setup!("kc_authz_service");
    let acme = acme(&app).await;
    acme.create("/roles", json!({ "name": "keeper" })).await;
    let group = acme.create("/groups", json!({ "name": "guards" })).await;
    let server = acme
        .resource_server(
            "vault",
            json!({ "resources": [{ "name": "Gold" }, { "name": "Silver" }], "policies": [
                { "name": "keepers", "type": "role",
                  "config": { "fetchRoles": "true", "roles": "[{\"id\":\"keeper\"}]" } },
                { "name": "guards", "type": "group",
                  "config": { "groups": "[{\"path\":\"/guards\"}]" } },
                { "name": "gold", "type": "resource",
                  "config": { "resources": "[\"Gold\"]", "applyPolicies": "[\"keepers\"]" } },
                { "name": "silver", "type": "resource",
                  "config": { "resources": "[\"Silver\"]", "applyPolicies": "[\"guards\"]" } },
            ] }),
        )
        .await;
    let (_, account) = acme.robot("robot").await;
    let account = account["id"].as_str().unwrap();
    // What Keycloak takes and does nothing with is taken too.
    let asked = json!({ "clientId": acme.client_id("robot").await, "resourceType": "Users",
                        "context": { "attributes": {}, "anything": { "else": 1 } } });
    let both = async || {
        let (_, answer) = acme.evaluate(&server, asked.clone()).await;
        ["Gold", "Silver"].map(|name| result(&answer, name)["status"].clone())
    };
    assert_eq!(both().await, ["DENY", "DENY"]);
    let role = acme.get("/roles/keeper").await.body;
    let path = format!("/users/{account}/role-mappings/realm");
    assert_eq!(acme.post(&path, json!([role])).await.status, 204);
    assert_eq!(both().await, ["PERMIT", "DENY"]);
    let path = format!("/users/{account}/groups/{group}");
    assert_eq!(acme.put(&path, json!({})).await.status, 204);
    assert_eq!(both().await, ["PERMIT", "PERMIT"]);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_read_and_written_back_still_denies_who_left() {
    let (app, db, _) = setup!("kc_authz_round_trip");
    let acme = acme(&app).await;
    let server = acme
        .resource_server("vault", json!({ "resources": [{ "name": "Gold" }] }))
        .await;
    let (ana, bob) = (acme.user("ana").await, acme.user("bob").await);
    let policy = json!({ "name": "but them", "logic": "NEGATIVE", "users": ["ana", "bob"] });
    let policy = acme.add(&format!("{server}/policy/user"), policy).await;
    let one = format!("{server}/policy/user/{}", policy["id"].as_str().unwrap());
    let gold = json!({ "name": "gold", "resources": ["Gold"], "policies": ["but them"] });
    acme.add(&format!("{server}/permission/resource"), gold)
        .await;
    let carol = acme.user("carol").await;
    let decide = async |user: &str| {
        let body = json!({ "userId": user, "resources": [{ "name": "Gold" }] });
        acme.evaluate(&server, body).await.0
    };
    assert_eq!(decide(&carol).await, "PERMIT");
    assert_eq!(decide(&bob).await, "DENY");

    assert_eq!(acme.delete(&format!("/users/{ana}")).await.status, 204);
    let ana_again = acme.user("ana").await;
    assert_eq!(decide(&ana_again).await, "DENY");
    let read = acme.get(&one).await.body;
    assert_eq!(read["users"], json!([ana, bob]), "{read}");
    assert_eq!(acme.put(&one, read.clone()).await.status, 201);
    assert_eq!(acme.get(&one).await.body, read);
    let settings = acme.get(&format!("{server}/settings")).await.body;
    let import = format!("{server}/import");
    let imported = acme.post(&import, settings.clone()).await;
    assert_eq!(imported.status, 204, "{}", imported.text);
    assert_eq!(acme.get(&one).await.body["users"], json!([ana, bob]));
    assert_eq!(decide(&ana_again).await, "DENY");

    // Nowhere else is it anybody.
    let other = Api {
        app: &app,
        http: acme.http.clone(),
        realm: "other",
    };
    other.user("bob").await;
    let elsewhere = other.resource_server("vault", json!({})).await;
    let import = format!("{elsewhere}/import");
    other
        .refused(&import, settings, 400, "could not be found")
        .await;

    // Left out on purpose, it is gone.
    let only_bob = json!({ "name": "but them", "logic": "NEGATIVE", "users": [bob] });
    assert_eq!(acme.put(&one, only_bob).await.status, 201);
    assert_eq!(decide(&ana_again).await, "PERMIT");
    assert_eq!(decide(&bob).await, "DENY");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_at_the_same_time_are_all_made_or_refused() {
    let (app, db, pool) = setup!("kc_authz_concurrent");
    let acme = acme(&app).await;
    let server = acme.resource_server("vault", json!({})).await;
    let user = acme.user("ana").await;
    let users = format!("{server}/policy/user");
    let new = |i: usize| {
        let body = json!({ "name": format!("p{i}"), "users": [user] });
        acme.post(&users, body)
    };
    let made = tokio::join!(new(0), new(1), new(2), new(3), new(4), new(5));
    for made in [made.0, made.1, made.2, made.3, made.4, made.5] {
        assert_eq!(made.status, 201, "{}", made.text);
    }
    let all = acme.get(&format!("{server}/policy")).await.body;
    assert_eq!(all.as_array().unwrap().len(), 6);

    // Each of two would be fine alone; together they are a circle.
    let aggregates = format!("{server}/policy/aggregate");
    let mut paths = Vec::new();
    for name in ["a", "b"] {
        let made = acme
            .add(&aggregates, json!({ "name": name, "policies": ["p0"] }))
            .await;
        paths.push(format!("{aggregates}/{}", made["id"].as_str().unwrap()));
    }
    let over = |at: usize, name: &str, other: &str| {
        let body = json!({ "name": name, "policies": [other] });
        let path = paths[at].clone();
        let acme = &acme;
        async move { acme.put(&path, body).await }
    };
    let stored = "SELECT client_id FROM hekatekey_authz_servers";
    let stored: String = sqlx::query_scalar(stored).fetch_one(&pool).await.unwrap();
    let servers = "hekatekey_authz_servers";
    let (one, two) = (over(0, "a", "b"), over(1, "b", "a"));
    let (one, two) = both_at_once(&pool, servers, &stored, one, two).await;
    let mut answers = [one.status, two.status];
    answers.sort_unstable();
    assert_eq!(answers, [201, 400], "{} {}", one.text, two.text);

    // Who only reads is not refused for what others change.
    let one = &paths[0];
    let writer = async {
        for i in 0..40 {
            let new = json!({ "name": format!("r{i}"), "scopes": [{ "name": format!("s{i}") }] });
            acme.add(&format!("{server}/resource"), new).await;
        }
    };
    let reader = async {
        for _ in 0..40 {
            for path in [
                one.clone(),
                format!("{server}/resource"),
                format!("{server}/settings"),
            ] {
                let read = acme.get(&path).await;
                assert_eq!(read.status, 200, "{path}: {}", read.text);
            }
        }
    };
    tokio::join!(writer, reader);
    db.cleanup().await;
}

/// As in Keycloak, what is not said about the attributes leaves them as they
/// are, by whichever way a resource is written.
#[tokio::test(flavor = "multi_thread")]
async fn a_resource_written_without_its_attributes_keeps_them() {
    let (app, db, _pool) = setup!("kc_authz_attributes");
    let acme = acme(&app).await;
    let ana = acme.user("ana").await;
    let server = acme.resource_server("vault", json!({})).await;
    let resources = format!("{server}/resource");
    let kept = json!({ "color": ["red", "blue"] });
    for owner in [None, Some(json!({ "id": ana }))] {
        let mut album = json!({ "name": "Album", "attributes": kept });
        if let Some(owner) = &owner {
            album["owner"] = owner.clone();
        }
        let made = acme.add(&resources, album.clone()).await;
        let path = format!("{resources}/{}", made["_id"].as_str().unwrap());
        album.as_object_mut().unwrap().remove("attributes");
        let mut with_id = album.clone();
        with_id["_id"] = made["_id"].clone();
        // More of the same resource, in one import, keeps them too.
        let import = |album: &Value, uri: &str| {
            let mut again = album.clone();
            again["uris"] = json!([uri]);
            json!({ "resources": [album, again] })
        };
        for (way, body) in [
            ("by name", album.clone()),
            ("by id", with_id.clone()),
            ("import by name", import(&album, "/a")),
            ("import by id", import(&with_id, "/b")),
        ] {
            let done = if way.starts_with("import") {
                acme.post(&format!("{server}/import"), body).await
            } else {
                acme.put(&path, body).await
            };
            assert_eq!(done.status, 204, "{way} {owner:?}: {}", done.text);
            let read = acme.get(&path).await.body;
            assert_eq!(read["attributes"], kept, "{way} {owner:?}: {read}");
        }
        assert_eq!(acme.get(&path).await.body["uris"], json!(["/b"]));
        // A policy about it reads it in brief, and does not write it.
        let about = json!({ "name": format!("about {}", owner.is_some()),
                            "resources": [made["_id"]] });
        acme.add(&format!("{server}/permission/resource"), about)
            .await;
        assert_eq!(acme.get(&path).await.body["attributes"], kept);
        with_id["attributes"] = json!({});
        assert_eq!(acme.put(&path, with_id).await.status, 204);
        assert_eq!(acme.get(&path).await.body["attributes"], json!({}));
    }
    db.cleanup().await;
}

/// A member's token has only the scopes their role holds, and an evaluation
/// is of such a token.
#[tokio::test(flavor = "multi_thread")]
async fn an_evaluation_has_the_scopes_the_members_role_holds() {
    let (app, db, pool) = setup!("kc_authz_role_scopes");
    let acme = acme(&app).await;
    let ana = acme.user("ana").await;
    let server = acme.resource_server("vault", json!({})).await;
    let write = json!({ "name": "reports:write", "protocol": "openid-connect" });
    let write = acme.create("/client-scopes", write).await;
    let client = server.strip_suffix("/authz/resource-server").unwrap();
    let link = format!("{client}/default-client-scopes/{write}");
    assert_eq!(acme.put(&link, Value::Null).await.status, 204);
    let settings = json!({
        "resources": [{ "name": "Reports" }, { "name": "Claimed" }],
        "policies": [
            { "name": "writes", "type": "client-scope",
              "config": { "clientScopes": "[{\"id\":\"reports:write\",\"required\":true}]" } },
            { "name": "says so", "type": "regex",
              "config": { "targetClaim": "scope", "pattern": ".*reports:write.*" } },
            { "name": "reports", "type": "resource",
              "config": { "resources": "[\"Reports\"]", "applyPolicies": "[\"writes\"]" } },
            { "name": "claimed", "type": "resource",
              "config": { "resources": "[\"Claimed\"]", "applyPolicies": "[\"says so\"]" } }
        ]
    });
    let imported = acme.post(&format!("{server}/import"), settings).await;
    assert_eq!(imported.status, 204, "{}", imported.text);
    for (role, expected) in [("member", "PERMIT"), ("viewer", "DENY")] {
        sqlx::query("UPDATE hekatekey_memberships SET role = $1 WHERE user_id = $2::uuid")
            .bind(role)
            .bind(&ana)
            .execute(&pool)
            .await
            .unwrap();
        for resource in ["Reports", "Claimed"] {
            let ask = json!({ "userId": ana, "resources": [{ "name": resource }] });
            let (status, answer) = acme.evaluate(&server, ask).await;
            assert_eq!(status, expected, "{role} {resource}: {answer}");
        }
    }
    // Who gets no token has no evaluation either.
    sqlx::query("UPDATE hekatekey_memberships SET status = 'pending' WHERE user_id = $1::uuid")
        .bind(&ana)
        .execute(&pool)
        .await
        .unwrap();
    let ask = json!({ "userId": ana, "resources": [{ "name": "Reports" }] });
    let evaluate = format!("{server}/policy/evaluate");
    acme.refused(&evaluate, ask, 400, "is not active").await;
    db.cleanup().await;
}

/// The token of a client without the full scope has only the roles in its
/// scope, and so has the evaluation for it.
#[tokio::test(flavor = "multi_thread")]
async fn an_evaluation_has_only_the_roles_in_the_clients_scope() {
    let (app, db, _) = setup!("kc_authz_full_scope");
    let acme = acme(&app).await;
    let (server, ana, _) = library(&acme).await;
    let stored = json!({ "name": "stored", "type": "role", "fetchRoles": true,
                         "roles": [{ "id": "librarian" }] });
    acme.add(&format!("{server}/policy/role"), stored).await;
    let shed = json!({ "name": "Shed" });
    let shed = acme.add(&format!("{server}/resource"), shed).await;
    let open = json!({ "name": "open", "resources": [shed["_id"]], "policies": ["stored"] });
    let permission = format!("{server}/permission/resource");
    acme.add(&permission, open).await;
    let asked = |resource: Value| json!({ "userId": ana, "resources": [resource] });
    let read = asked(json!({ "name": "Book", "scopes": [{ "name": "read" }] }));
    assert_eq!(acme.evaluate(&server, read.clone()).await.0, "PERMIT");

    let client = server.strip_suffix("/authz/resource-server").unwrap();
    let mut shown = acme.get(client).await.body;
    shown["fullScopeAllowed"] = json!(false);
    let changed = acme.put(client, shown).await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    let (status, answer) = acme.evaluate(&server, read.clone()).await;
    assert_eq!(status, "DENY", "{answer}");
    // A policy that fetches the roles reads those the user holds.
    let fetched = asked(json!({ "name": "Shed" }));
    let (status, answer) = acme.evaluate(&server, fetched).await;
    assert_eq!(status, "PERMIT", "{answer}");

    let role = acme.get("/roles/librarian").await.body;
    let mappings = format!("{client}/scope-mappings/realm");
    assert_eq!(acme.post(&mappings, json!([role])).await.status, 204);
    let (status, answer) = acme.evaluate(&server, read).await;
    assert_eq!(status, "PERMIT", "{answer}");
    db.cleanup().await;
}

/// What an evaluation reads is limited, also when it asks for little of it.
#[tokio::test(flavor = "multi_thread")]
async fn an_evaluation_reads_only_so_many_scopes_of_resources() {
    let (app, db, pool) = setup!("kc_authz_links");
    let acme = acme(&app).await;
    let server = acme.resource_server("vault", json!({})).await;
    let first = json!({ "name": "0", "type": "album", "scopes": [{ "name": "0" }] });
    acme.add(&format!("{server}/resource"), first).await;
    for sql in [
        "INSERT INTO hekatekey_authz_scopes (scope_id, client_id, name) \
         SELECT gen_random_uuid(), client_id, n::text \
         FROM hekatekey_authz_servers, generate_series(1, 499) n",
        "INSERT INTO hekatekey_authz_resources \
         (resource_id, client_id, org_id, name, kind, uris, owner_managed_access, attributes) \
         SELECT gen_random_uuid(), client_id, org_id, n::text, 'album', '{}', false, '{}' \
         FROM hekatekey_authz_resources, generate_series(1, 200) n",
        "INSERT INTO hekatekey_authz_resource_scopes (resource_id, scope_id) \
         SELECT resource_id, scope_id FROM hekatekey_authz_resources, hekatekey_authz_scopes \
         ON CONFLICT DO NOTHING",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let ask = json!({ "resources": [{ "type": "album", "scopes": [{ "name": "0" }] }] });
    let evaluate = format!("{server}/policy/evaluate");
    acme.refused(&evaluate, ask.clone(), 400, "Too much to evaluate")
        .await;
    let half = "DELETE FROM hekatekey_authz_resources WHERE length(name) = 3";
    sqlx::query(half).execute(&pool).await.unwrap();
    assert_eq!(acme.evaluate(&server, ask).await.0, "DENY");
    db.cleanup().await;
}

/// Who deletes an organization takes it first and its clients then: so does
/// who turns a client into a resource server.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_becomes_a_resource_server_after_its_organization_is_held() {
    let (app, db, pool) = setup!("kc_authz_order");
    let acme = acme(&app).await;
    acme.robot("robot").await;
    let robot = acme.client_id("robot").await;
    let client = format!("/clients/{robot}");
    let on = json!({ "authorizationServicesEnabled": true });
    let mut held = pool.begin().await.unwrap();
    let organization = "SELECT 1 FROM hekatekey_organizations o WHERE EXISTS \
                        (SELECT 1 FROM hekatekey_oauth_clients c WHERE c.org_id = o.org_id) \
                        FOR UPDATE";
    sqlx::query(organization).execute(&mut *held).await.unwrap();
    let free = async {
        let waiting = "SELECT count(*) FROM pg_stat_activity \
                       WHERE datname = current_database() AND wait_event_type = 'Lock'";
        for _ in 0..400 {
            let count: i64 = sqlx::query_scalar(waiting).fetch_one(&pool).await.unwrap();
            if count > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let clients = "SELECT 1 FROM hekatekey_oauth_clients FOR UPDATE NOWAIT";
        let locked = sqlx::query(clients).execute(&mut *held).await;
        held.rollback().await.unwrap();
        locked
    };
    let (answer, locked) = tokio::join!(acme.put(&client, on), free);
    assert!(locked.is_ok(), "{locked:?}");
    assert_eq!(answer.status, 204, "{}", answer.text);
    db.cleanup().await;
}

/// What is read whole is limited in number and in length.
#[tokio::test(flavor = "multi_thread")]
async fn an_export_or_a_list_holds_only_so_much() {
    let (app, db, pool) = setup!("kc_authz_export");
    let acme = acme(&app).await;
    let server = acme.resource_server("vault", json!({})).await;
    let first = json!({ "name": "first", "scopes": [{ "name": "read" }] });
    acme.add(&format!("{server}/resource"), first).await;
    let scopes = acme.get(&format!("{server}/scope")).await.body;
    let scope = scopes[0]["id"].as_str().unwrap();
    let settings = format!("{server}/settings");
    let all = format!("{server}/resource?max=-1");
    let having = format!("{server}/scope/{scope}/resources");
    let more = "INSERT INTO hekatekey_authz_resources \
                (resource_id, client_id, org_id, name, uris, owner_managed_access, attributes) \
                SELECT gen_random_uuid(), client_id, org_id, n::text, '{}', false, $2 \
                FROM hekatekey_authz_resources, generate_series(1, $1) n WHERE name = 'first'";
    let linked = "INSERT INTO hekatekey_authz_resource_scopes (resource_id, scope_id) \
                  SELECT resource_id, scope_id \
                  FROM hekatekey_authz_resources, hekatekey_authz_scopes ON CONFLICT DO NOTHING";
    let others = "DELETE FROM hekatekey_authz_resources WHERE name <> 'first'";
    for (count, length, said) in [
        (10_000, 0, "More than 10000 resources"),
        (17, 1 << 20, "More than 16 MiB"),
        // Read, and longer once it is written.
        (15, 1 << 20, "longer than 16 MiB"),
    ] {
        // A quotation mark is two characters in JSON.
        let attributes = json!({ "a": ["\"".repeat(length)] });
        let made = sqlx::query(more).bind(count).bind(attributes);
        made.execute(&pool).await.unwrap();
        sqlx::query(linked).execute(&pool).await.unwrap();
        for path in [&settings, &all] {
            let read = acme.get(path).await;
            assert_eq!(read.status, 400, "{path} {said}");
            assert!(read.text.contains(said), "{path}: {}", read.text);
        }
        // Without what is long, it is only the number.
        let read = acme.get(&having).await;
        assert_eq!(read.status, if length == 0 { 400 } else { 200 }, "{said}");
        sqlx::query(others).execute(&pool).await.unwrap();
        for path in [&settings, &all, &having] {
            assert_eq!(acme.get(path).await.status, 200, "{path}");
        }
    }
    db.cleanup().await;
}

/// The clients every realm has are nobody's to change, so none of them is made
/// a resource server.
#[tokio::test(flavor = "multi_thread")]
async fn a_built_in_client_does_not_become_a_resource_server() {
    let (app, db, _pool) = setup!("kc_authz_built_in");
    let acme = acme(&app).await;
    for name in ["broker", "realm-management"] {
        let found = acme.get(&format!("/clients?clientId={name}")).await.body;
        let client = format!("/clients/{}", found[0]["id"].as_str().unwrap());
        let on = json!({ "authorizationServicesEnabled": true });
        let answer = acme.put(&client, on).await;
        assert_eq!(answer.status, 400, "{name}: {}", answer.text);
        assert!(answer.text.contains("built in"), "{}", answer.text);
        let server = format!("{client}/authz/resource-server");
        assert_eq!(acme.get(&server).await.status, 404, "{name}");
        let import = acme.post(&format!("{server}/import"), json!({})).await;
        assert_eq!(import.status, 404, "{name}: {}", import.text);
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_is_not_worked_out_from_too_many_resources() {
    let (app, db, pool) = setup!("kc_authz_draft");
    let acme = acme(&app).await;
    let ana = acme.user("ana").await;
    let server = acme.resource_server("vault", json!({})).await;
    let hers = json!({ "name": "Hers", "type": "album", "owner": { "id": ana } });
    let hers = acme.add(&format!("{server}/resource"), hers).await;
    let more = "INSERT INTO hekatekey_authz_resources \
                (resource_id, client_id, org_id, name, kind, uris, owner_managed_access, attributes) \
                SELECT gen_random_uuid(), client_id, org_id, n::text, 'album', '{}', false, '{}' \
                FROM hekatekey_authz_resources, generate_series(1, $1) n WHERE name = 'Hers'";
    let made = sqlx::query(more).bind(10_001).execute(&pool).await;
    assert_eq!(made.unwrap().rows_affected(), 10_001);
    let about = json!({ "name": "hers", "resources": [hers["_id"]] });
    let permission = format!("{server}/permission/resource");
    acme.refused(&permission, about.clone(), 400, "More than 10000 resources")
        .await;
    let one = "DELETE FROM hekatekey_authz_resources WHERE name = '1'";
    sqlx::query(one).execute(&pool).await.unwrap();
    acme.add(&permission, about).await;
    db.cleanup().await;
}

/// Who removes a member takes the places policies name them in, one after the
/// other; who removes the resource server takes the same in another order.
#[tokio::test(flavor = "multi_thread")]
async fn a_resource_server_goes_while_something_its_policies_name_does() {
    let (app, db, pool) = setup!("kc_authz_deletions");
    let acme = acme(&app).await;
    acme.user("ana").await;
    let policy = |i: usize| {
        json!({ "name": format!("p{i}"), "type": "user",
                "config": { "users": "[\"ana\"]" } })
    };
    for whole in [false, true] {
        let settings = json!({ "policies": (0..6).map(policy).collect::<Vec<_>>() });
        let server = acme
            .resource_server(&format!("vault-{whole}"), settings)
            .await;
        let client = server.strip_suffix("/authz/resource-server").unwrap();
        let mut held = pool.begin().await.unwrap();
        let named = "SELECT 1 FROM hekatekey_authz_policy_references r \
                     JOIN hekatekey_authz_policies p USING (policy_id) \
                     WHERE p.name = $1 FOR UPDATE OF r";
        let last = sqlx::query(named).bind("p5").execute(&mut *held).await;
        assert_eq!(last.unwrap().rows_affected(), 1);
        let removed = async {
            if whole {
                return acme.delete(client).await;
            }
            let mut body = acme.get(client).await.body;
            body["authorizationServicesEnabled"] = json!(false);
            acme.put(client, body).await
        };
        let other = async {
            let waiting = "SELECT count(*) FROM pg_stat_activity \
                           WHERE datname = current_database() AND wait_event_type = 'Lock'";
            loop {
                let count: i64 = sqlx::query_scalar(waiting).fetch_one(&pool).await.unwrap();
                if count > 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let first = sqlx::query(named).bind("p0").execute(&mut *held).await;
            assert_eq!(first.unwrap().rows_affected(), 1);
            held.commit().await.unwrap();
        };
        let (removed, ()) = tokio::join!(removed, other);
        assert_eq!(removed.status, 204, "{whole}: {}", removed.text);
        assert_eq!(acme.get(&server).await.status, 404);
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resource_server_has_only_so_many_policies_and_levels() {
    let (app, db, _) = setup!("kc_authz_limits");
    let acme = acme(&app).await;
    acme.user("ana").await;
    let server = acme.resource_server("vault", json!({})).await;
    let import = format!("{server}/import");
    let who = json!({ "name": "0", "type": "user", "config": { "users": "[\"ana\"]" } });
    let above = |name: usize, policy: usize| {
        json!({ "name": name.to_string(), "type": "aggregate",
                "config": { "applyPolicies": format!("[\"{policy}\"]") } })
    };
    let chain = |levels: usize| -> Value {
        let above = (1..levels).rev().map(|level| above(level, level - 1));
        json!({ "policies": above.chain([who.clone()]).collect::<Vec<_>>() })
    };
    acme.refused(&import, chain(33), 400, "32 levels").await;
    assert_eq!(acme.post(&import, chain(32)).await.status, 204);
    acme.refused(
        &format!("{server}/policy/aggregate"),
        json!({ "name": "top", "policies": ["31"] }),
        400,
        "32 levels",
    )
    .await;

    let wide = |count: usize| -> Value {
        let above = (1..count).map(|name| above(name, 0));
        json!({ "policies": above.chain([who.clone()]).collect::<Vec<_>>() })
    };
    let second = acme.resource_server("wide", json!({})).await;
    let import = format!("{second}/import");
    acme.refused(&import, wide(5_001), 400, "at most 5000")
        .await;
    let started = std::time::Instant::now();
    let done = acme.post(&import, wide(5_000)).await;
    assert_eq!(done.status, 204, "{}", done.text);
    let taken = started.elapsed();
    eprintln!("5000 policies imported in {taken:?}");
    assert!(taken.as_secs() < 60, "{taken:?}");

    // All of them applied to each resource asked for.
    let third = acme.resource_server("large", json!({})).await;
    let names: Vec<String> = (0..2_000).map(|name| name.to_string()).collect();
    let mut all = wide(2_000);
    let every = json!({ "name": "every", "type": "resource", "config": {
        "defaultResourceType": "album", "applyPolicies": json!(names).to_string() } });
    all["policies"].as_array_mut().unwrap().push(every);
    all["resources"] = (0..60)
        .map(|i| json!({ "name": format!("r{i}"), "type": "album" }))
        .collect();
    let done = acme.post(&format!("{third}/import"), all).await;
    assert_eq!(done.status, 204, "{}", done.text);
    let evaluate = async |count: usize| {
        let some: Vec<Value> = (0..count)
            .map(|i| json!({ "name": format!("r{i}") }))
            .collect();
        let body = json!({ "userId": "ana", "resources": some });
        let started = std::time::Instant::now();
        let answer = acme.post(&format!("{third}/policy/evaluate"), body).await;
        eprintln!(
            "{count} resources: {} bytes in {:?}",
            answer.text.len(),
            started.elapsed()
        );
        assert!(started.elapsed().as_secs() < 30);
        answer
    };
    let answer = evaluate(20).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    assert_eq!(answer.body["status"], "PERMIT");
    let results = answer.body["results"].as_array().unwrap();
    assert_eq!(results.len(), 20);
    let applied = &results[0]["policies"][0]["associatedPolicies"];
    assert_eq!(applied.as_array().unwrap().len(), 2_000);
    // Too long an answer, then too much to read at all, also as `{}`.
    for (count, said) in [
        (45, "longer than 16 MiB"),
        (50, "Too much"),
        (0, "Too much"),
    ] {
        let answer = evaluate(count).await;
        assert_eq!(answer.status, 400);
        assert!(answer.text.contains(said), "{}", answer.text);
    }
    let answer = evaluate(1_001).await;
    assert!(answer.status == 400 && answer.text.contains("at most 1000"));

    // Scopes and what is said of the request are bounded too, and scopes
    // that no resource has cost nothing.
    let named = |count: usize| -> Vec<String> { (0..count).map(|i| format!("s{i}")).collect() };
    let fourth = acme.resource_server("scopes", json!({})).await;
    let all = json!({
        "scopes": named(2_000).iter().map(|name| json!({ "name": name })).collect::<Vec<_>>(),
        "resources": (0..2_000)
            .map(|i| json!({ "name": format!("r{i}"), "type": "album" }))
            .collect::<Vec<_>>(),
    });
    let done = acme.post(&format!("{fourth}/import"), all).await;
    assert_eq!(done.status, 204, "{}", done.text);
    let path = format!("{fourth}/policy/evaluate");
    let every = json!({ "type": "album", "scopes": named(2_000) });
    let started = std::time::Instant::now();
    let answer = acme.post(&path, json!({ "resources": [every] })).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    assert_eq!(answer.body["results"].as_array().unwrap().len(), 2_000);
    assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    let one = json!({ "name": "r0", "scopes": named(2_000) });
    let attributes = |count: usize, length: usize| {
        let one = |i| (format!("a{i}"), json!("x".repeat(length)));
        json!({ "context": { "attributes": (0..count).map(one).collect::<Map<_, _>>() } })
    };
    for (body, said) in [
        (json!({ "resources": vec![one; 6] }), "at most 10000 scopes"),
        (attributes(101, 1), "at most 100 attributes"),
        (attributes(2, 40_000), "65536 bytes"),
    ] {
        let answer = acme.post(&path, body).await;
        assert_eq!(answer.status, 400);
        assert!(answer.text.contains(said), "{}", answer.text);
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resource_server_stays_confidential_by_every_way_in() {
    let (app, db, pool) = setup!("kc_authz_native");
    let ops = operator(&app, &[]).await;
    let (owner, me) = signup(&app, "owner@example.com", "Native").await;
    let org = me["organization"]["organizationId"].as_str().unwrap();
    let native = Api {
        app: &app,
        http: ops,
        realm: org,
    };

    // Registered by itself, made a resource server by an administrator.
    let token = send(
        owner
            .post(app.url(&format!("/admin/organizations/{org}/initial-access-tokens")))
            .json(&json!({})),
    )
    .await;
    assert_eq!(token.status, 201, "{}", token.text);
    let token = bearer(token.body["token"].as_str().unwrap());
    let metadata = json!({ "client_name": "Photos", "scope": "reports:read", "response_types": [],
                           "grant_types": ["client_credentials"] });
    let register = app.url("/oauth/register");
    let made = send(token.post(register).json(&metadata)).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let client = made.body["client_id"].as_str().unwrap();
    let id = native.client_id(client).await;
    let on = json!({ "authorizationServicesEnabled": "yes" });
    let answer = native.put(&format!("/clients/{id}"), on).await;
    assert_eq!(answer.status, 400, "{}", answer.text);
    let on = json!({ "authorizationServicesEnabled": true });
    let answer = native.put(&format!("/clients/{id}"), on).await;
    assert_eq!(answer.status, 204, "{}", answer.text);

    // Turned on, and made public, by two at once: one of them is refused.
    let path = format!("/clients/{id}");
    for _ in 0..3 {
        let off = json!({ "authorizationServicesEnabled": false });
        assert_eq!(native.put(&path, off).await.status, 204);
        let on = json!({ "authorizationServicesEnabled": true });
        let public = json!({ "publicClient": true, "serviceAccountsEnabled": false, "standardFlowEnabled": true,
                             "redirectUris": ["https://app.example/cb"] });
        let (one, two) = (native.put(&path, on), native.put(&path, public));
        let clients = "hekatekey_oauth_clients";
        let (one, two) = both_at_once(&pool, clients, client, one, two).await;
        let now = native.get(&path).await.body;
        let is = |name: &str| now[name].as_bool().unwrap_or_default();
        assert!(
            !(is("publicClient") && is("authorizationServicesEnabled")),
            "{} {} {now}",
            one.text,
            two.text
        );
        let back = json!({ "publicClient": false, "serviceAccountsEnabled": true });
        if is("publicClient") {
            let back = native.put(&path, back).await;
            assert_eq!(back.status, 204, "{}", back.text);
        }
    }
    let on = json!({ "authorizationServicesEnabled": true });
    assert_eq!(native.put(&path, on).await.status, 204);

    // Turned off with metadata that cannot be written: nothing is gone.
    let kept = json!({ "name": "kept" });
    let server = format!("{path}/authz/resource-server");
    assert_eq!(
        native.post(&format!("{server}/scope"), kept).await.status,
        201
    );
    for sql in [
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'refused'; END $$",
        "CREATE TRIGGER refuse BEFORE UPDATE OF metadata ON hekatekey_oauth_clients \
         FOR EACH ROW EXECUTE FUNCTION refuse()",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let off = json!({ "authorizationServicesEnabled": false });
    assert_eq!(native.put(&path, off).await.status, 500);
    let scopes = native.get(&format!("{server}/scope")).await;
    assert_eq!(scopes.body[0]["name"], "kept", "{}", scopes.text);
    sqlx::query("DROP FUNCTION refuse() CASCADE")
        .execute(&pool)
        .await
        .unwrap();

    let itself = bearer(made.body["registration_access_token"].as_str().unwrap());
    let own = app.url(&format!("/oauth/register/{client}"));
    let admin = app.url(&format!("/admin/organizations/{org}/clients/{client}"));
    let with = |change: Value| {
        let mut body = metadata.clone();
        for (name, value) in change.as_object().unwrap() {
            body[name] = value.clone();
        }
        body
    };
    let web = json!({ "redirect_uris": ["https://app.example/cb"], "response_types": ["code"],
                      "grant_types": ["authorization_code"] });
    let mut public = web.clone();
    public["token_endpoint_auth_method"] = json!("none");
    for (change, status) in [(web, 400), (public, 400), (json!({}), 200)] {
        let mut body = with(change);
        let answer = send(owner.put(&admin).json(&body)).await;
        assert_eq!(answer.status, status, "{body}: {}", answer.text);
        body["client_id"] = json!(client);
        let answer = send(itself.put(&own).json(&body)).await;
        assert_eq!(answer.status, status, "{body}: {}", answer.text);
        if status == 400 {
            assert!(
                answer.text.contains("authorization services"),
                "{}",
                answer.text
            );
        }
    }
    db.cleanup().await;
}
