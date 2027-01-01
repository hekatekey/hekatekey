//! Keycloak service accounts over HTTP: the stored user behind a client's
//! `client_credentials`, its roles, groups and attributes in the token, and
//! the `realm-management` roles that let it administer its realm, exactly
//! as far as they go.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::oidc::verify_with_jwks;
use hekatekey_server::testing::scim::{browser, send, signup, Resp, PASSWORD};
use hekatekey_server::testing::{isolated_pool, spawn, App};
use reqwest::Client;
use serde_json::{json, Value};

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
        "scopeCatalog": ["reports:read", "reports:write", "realm-admin"]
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
    async fn unmap(&self, path: &str, body: Value) -> Resp {
        send(self.http.delete(self.url(path)).json(&body)).await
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

async fn introspect(app: &App, realm: &str, client: &str, token: &str) -> Value {
    send(
        Client::new()
            .post(app.url(&format!(
                "/realms/{realm}/protocol/openid-connect/token/introspect"
            )))
            .basic_auth(client, Some(SECRET))
            .form(&[("token", token)]),
    )
    .await
    .body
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

fn listed(client: &Value, key: &str, name: &str) -> bool {
    client[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key}: {client}"))
        .iter()
        .any(|item| item.as_str() == Some(name))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_is_a_stored_user_that_lives_with_its_client() {
    let (app, db, pool) = setup!("kc_sa_lifecycle");
    let http = operator(&app, &["acme"]).await;
    let acme = Api {
        app: &app,
        http,
        realm: "acme",
    };
    let (client, robot) = acme.robot("Robot").await;
    let id = robot["id"].as_str().unwrap();
    assert_eq!(robot["username"], "service-account-robot");
    assert_eq!(robot["enabled"], true);
    let user = format!("/users/{id}");

    // By id, and where a field is asked for; never in the list, a search or
    // their counts.
    assert_eq!(acme.get(&user).await.body, robot);
    let by_name = acme
        .get("/users?username=service-account-robot&exact=true")
        .await;
    assert_eq!(names(&by_name.body, "id"), [id]);
    assert_eq!(
        acme.get("/users/count?username=service-account-robot")
            .await
            .body,
        1
    );
    for listing in ["/users", "/users?search=service-account-robot"] {
        assert_eq!(acme.get(listing).await.body, json!([]), "{listing}");
    }
    assert_eq!(acme.get("/users/count").await.body, 0);

    // Not a member: neither the organization nor SCIM knows of it.
    let org = acme.get("").await.body["id"].clone();
    let rows: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM hekatekey_users WHERE user_id = $1::uuid) \
              + (SELECT count(*) FROM hekatekey_memberships WHERE org_id = $2::uuid)",
    )
    .bind(id)
    .bind(org.as_str().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rows, 0);

    // Its names, attributes and groups.
    let changed = acme
        .put(
            &user,
            json!({ "username": "service-account-robot", "email": "", "emailVerified": false,
                    "firstName": "Nightly", "lastName": "Job", "attributes": { "team": ["ops"] } }),
        )
        .await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    let read = acme.get(&user).await.body;
    assert_eq!(read["firstName"], "Nightly");
    assert_eq!(read["attributes"], json!({ "team": ["ops"] }));
    let group = acme.create("/groups", json!({ "name": "jobs" })).await;
    assert_eq!(
        acme.put(&format!("{user}/groups/{group}"), json!({}))
            .await
            .status,
        204
    );
    assert_eq!(
        names(&acme.get(&format!("{user}/groups")).await.body, "path"),
        ["/jobs"]
    );
    assert_eq!(
        names(
            &acme.get(&format!("/groups/{group}/members")).await.body,
            "id"
        ),
        [id]
    );

    // Usernames are unique in the realm, whichever comes first.
    let taken = acme
        .post(
            "/users",
            json!({ "username": "service-account-robot", "email": "x@example.test" }),
        )
        .await;
    assert_eq!(taken.status, 409, "{}", taken.text);
    acme.create(
        "/users",
        json!({ "username": "service-account-late", "email": "late@example.test" }),
    )
    .await;
    let late = acme
        .post(
            "/clients",
            json!({ "clientId": "late", "standardFlowEnabled": false, "serviceAccountsEnabled": true }),
        )
        .await;
    assert_eq!(late.status, 409, "{}", late.text);
    assert_eq!(
        acme.get("/clients?clientId=late").await.body,
        json!([]),
        "nothing was created"
    );
    // One is not made as a user.
    let forged = acme
        .post(
            "/users",
            json!({ "username": "x@example.test", "serviceAccountClientId": "Robot" }),
        )
        .await;
    assert_eq!(forged.status, 400, "{}", forged.text);

    // Without the grant it is gone, and its roles do not come back with it.
    acme.create("/roles", json!({ "name": "operator" })).await;
    let role = acme.get("/roles/operator").await.body;
    let mapped = format!("{user}/role-mappings/realm");
    assert_eq!(acme.post(&mapped, json!([role])).await.status, 204);
    assert_eq!(
        names(&acme.get("/roles/operator/users").await.body, "id"),
        [id]
    );
    let path = format!("/clients/{client}");
    let off = acme
        .put(
            &path,
            json!({ "serviceAccountsEnabled": false, "standardFlowEnabled": true,
                    "redirectUris": ["https://robot.example.test/cb"] }),
        )
        .await;
    assert_eq!(off.status, 204, "{}", off.text);
    assert_eq!(acme.get(&user).await.status, 404);
    let none = acme.get(&format!("{path}/service-account-user")).await;
    assert_eq!(none.status, 400, "{}", none.text);
    assert_eq!(
        none.body["errorMessage"],
        "Service account not enabled for the client 'Robot'"
    );
    let on = acme
        .put(&path, json!({ "serviceAccountsEnabled": true }))
        .await;
    assert_eq!(on.status, 204, "{}", on.text);
    assert_eq!(acme.get(&user).await.status, 200);
    assert_eq!(
        names(&acme.get(&mapped).await.body, "name"),
        ["default-roles-acme"]
    );

    // Deleted with its client.
    assert_eq!(acme.delete(&path).await.status, 204);
    assert_eq!(acme.get(&user).await.status, 404);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_never_signs_in_or_gets_mail() {
    let (app, db, _) = setup!("kc_sa_no_login");
    let http = operator(&app, &["acme"]).await;
    let acme = Api {
        app: &app,
        http,
        realm: "acme",
    };
    let (_, robot) = acme.robot("robot").await;
    let user = format!("/users/{}", robot["id"].as_str().unwrap());
    for body in [
        json!({ "credentials": [{ "type": "password", "value": PASSWORD }] }),
        json!({ "email": "robot@example.test" }),
        json!({ "emailVerified": true }),
        json!({ "requiredActions": ["UPDATE_PASSWORD"] }),
        json!({ "username": "robot@example.test" }),
    ] {
        let refused = acme.put(&user, body.clone()).await;
        assert_eq!(refused.status, 400, "{body}: {}", refused.text);
    }
    let reset = acme
        .put(
            &format!("{user}/reset-password"),
            json!({ "type": "password", "value": PASSWORD }),
        )
        .await;
    assert_eq!(reset.status, 400, "{}", reset.text);
    let mail = acme
        .put(
            &format!("{user}/execute-actions-email"),
            json!(["UPDATE_PASSWORD"]),
        )
        .await;
    assert_eq!(mail.status, 400, "{}", mail.text);
    let verify = acme
        .put(&format!("{user}/send-verify-email"), json!({}))
        .await;
    assert_eq!(verify.status, 400, "{}", verify.text);
    assert_eq!(
        acme.get(&format!("{user}/credentials")).await.body,
        json!([])
    );
    assert_eq!(acme.get(&format!("{user}/sessions")).await.body, json!([]));
    assert_eq!(acme.get(&user).await.body, robot, "nothing changed");
    // A membership role would make it a member.
    let owner = acme.get("/roles/owner").await.body;
    let member = acme
        .post(&format!("{user}/role-mappings/realm"), json!([owner]))
        .await;
    assert_eq!(member.status, 400, "{}", member.text);
    let available = acme
        .get(&format!("{user}/role-mappings/realm/available"))
        .await;
    assert_eq!(available.body, json!([]));

    for password in [SECRET, PASSWORD] {
        let login = send(
            browser()
                .post(app.url("/auth/login"))
                .json(&json!({ "email": "service-account-robot", "password": password })),
        )
        .await;
        assert_ne!(login.status, 200, "{}", login.text);
        let grant = send(Client::new().post(app.url(MASTER_TOKEN)).form(&[
            ("grant_type", "password"),
            ("client_id", "admin-cli"),
            ("username", "service-account-robot"),
            ("password", password),
        ]))
        .await;
        assert_eq!(grant.status, 400, "{}", grant.text);
        assert_eq!(grant.body["error"], "invalid_grant");
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn its_roles_and_groups_are_in_the_token_and_introspection() {
    let (app, db, _) = setup!("kc_sa_token");
    let http = operator(&app, &["acme"]).await;
    let acme = Api {
        app: &app,
        http,
        realm: "acme",
    };
    let (client, robot) = acme.robot("robot").await;
    let id = robot["id"].as_str().unwrap();
    let user = format!("/users/{id}");
    for name in ["writer", "reader", "auditor"] {
        acme.create("/roles", json!({ "name": name })).await;
    }
    let role = |name: &'static str| {
        let acme = &acme;
        async move { acme.get(&format!("/roles/{name}")).await.body }
    };
    // writer contains reader; auditor comes through the group.
    acme.post("/roles/writer/composites", json!([role("reader").await]))
        .await;
    acme.post(
        &format!("{user}/role-mappings/realm"),
        json!([role("writer").await]),
    )
    .await;
    let group = acme.create("/groups", json!({ "name": "jobs" })).await;
    acme.post(
        &format!("/groups/{group}/role-mappings/realm"),
        json!([role("auditor").await]),
    )
    .await;
    acme.put(&format!("{user}/groups/{group}"), json!({})).await;
    acme.create(
        &format!("/clients/{client}/roles"),
        json!({ "name": "run" }),
    )
    .await;
    let run = acme.get(&format!("/clients/{client}/roles/run")).await.body;
    let mapped = acme
        .post(
            &format!("{user}/role-mappings/clients/{client}"),
            json!([run]),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);
    let effective = acme
        .get(&format!("{user}/role-mappings/realm/composite"))
        .await;
    let mut held = names(&effective.body, "name");
    held.sort();
    assert_eq!(
        held,
        [
            "auditor",
            "default-roles-acme",
            "offline_access",
            "reader",
            "uma_authorization",
            "writer"
        ]
    );

    // Groups come from a mapper, as in Keycloak.
    let groups = json!({
        "name": "groups", "protocol": "openid-connect",
        "protocolMapper": "oidc-group-membership-mapper",
        "config": { "claim.name": "groups", "full.path": "true", "access.token.claim": "true",
                    "introspection.token.claim": "true" }
    });
    acme.create(
        &format!("/clients/{client}/protocol-mappers/models"),
        groups,
    )
    .await;

    let answer = token(&app, "acme", "robot", &[]).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    assert!(answer.body.get("refresh_token").is_none());
    assert!(answer.body.get("id_token").is_none(), "no openid asked");
    let raw = answer.body["access_token"].as_str().unwrap();
    let at = verify_with_jwks(&app, raw).await;
    assert_eq!(at["sub"], json!(id));
    assert_eq!(at["preferred_username"], "service-account-robot");
    assert_eq!(at["azp"], "robot");
    assert_eq!(at["client_id"], "robot");
    assert_eq!(at["clientAddress"], "127.0.0.1");
    assert_eq!(at["clientHost"], "127.0.0.1");
    let mut realm_roles: Vec<&str> = at["realm_access"]["roles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    realm_roles.sort();
    assert_eq!(
        realm_roles,
        [
            "auditor",
            "default-roles-acme",
            "offline_access",
            "reader",
            "uma_authorization",
            "writer"
        ]
    );
    assert_eq!(
        at["resource_access"],
        json!({ "robot": { "roles": ["run"] } })
    );
    assert_eq!(at["groups"], json!(["/jobs"]));
    let seen = introspect(&app, "acme", "robot", raw).await;
    assert_eq!(seen["active"], true, "{seen}");
    for claim in [
        "sub",
        "realm_access",
        "resource_access",
        "groups",
        "clientHost",
        "clientAddress",
    ] {
        assert_eq!(seen[claim], at[claim], "{claim}");
    }
    assert_eq!(seen["username"], "service-account-robot");

    // openid: an ID token about the service account, and still no refresh
    // token.
    let answer = token(&app, "acme", "robot", &[("scope", "openid profile")]).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    assert_eq!(answer.body["scope"], "email openid profile");
    assert!(answer.body.get("refresh_token").is_none());
    let raw = answer.body["access_token"].as_str().unwrap();
    let id_token = verify_with_jwks(&app, answer.body["id_token"].as_str().unwrap()).await;
    assert_eq!(id_token["sub"], json!(id));
    assert_eq!(id_token["typ"], "ID");
    assert_eq!(id_token["aud"], "robot");
    assert_eq!(id_token["preferred_username"], "service-account-robot");
    assert_eq!(id_token["client_id"], "robot");
    assert!(id_token["at_hash"].is_string());
    let info =
        send(bearer(raw).get(app.url("/realms/acme/protocol/openid-connect/userinfo"))).await;
    assert_eq!(info.status, 200, "{}", info.text);
    assert_eq!(
        info.body,
        json!({ "sub": id, "preferred_username": "service-account-robot" })
    );
    let unknown = token(&app, "acme", "robot", &[("scope", "openid reports:read")]).await;
    assert_eq!(unknown.status, 400, "{}", unknown.text);
    assert_eq!(unknown.body["error"], "invalid_scope");

    // Disabled: no more tokens, and the ones it has stop.
    assert_eq!(
        acme.put(&user, json!({ "enabled": false })).await.status,
        204
    );
    let refused = token(&app, "acme", "robot", &[]).await;
    assert_eq!(refused.status, 401, "{}", refused.text);
    assert_eq!(refused.body["error"], "invalid_request");
    assert_eq!(
        refused.body["error_description"],
        "User 'service-account-robot' disabled"
    );
    acme.robot("reader").await;
    assert_eq!(
        introspect(&app, "acme", "reader", raw).await,
        json!({ "active": false })
    );
    assert_eq!(
        acme.put(&user, json!({ "enabled": true })).await.status,
        204
    );
    assert_eq!(token(&app, "acme", "robot", &[]).await.status, 200);

    // Deleted as a user, it comes back without what it held.
    assert_eq!(acme.delete(&user).await.status, 204);
    let again = token(&app, "acme", "robot", &[]).await;
    let at = verify_with_jwks(&app, again.body["access_token"].as_str().unwrap()).await;
    assert_eq!(at["sub"], json!(id));
    assert!(at.get("resource_access").is_none());
    assert!(at.get("groups").is_none());
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn realm_management_roles_open_exactly_what_they_name() {
    let (app, db, _) = setup!("kc_sa_admin");
    let http = operator(&app, &["acme", "globex"]).await;
    let acme = Api {
        app: &app,
        http: http.clone(),
        realm: "acme",
    };
    let globex = Api {
        app: &app,
        http,
        realm: "globex",
    };
    let ada = acme
        .create(
            "/users",
            json!({ "username": "ada", "email": "ada@example.test" }),
        )
        .await;
    let web = acme
        .create(
            "/clients",
            json!({ "clientId": "web", "secret": SECRET,
                    "redirectUris": ["https://web.example.test/cb"] }),
        )
        .await;

    // Nothing granted, nothing opened.
    let (nobody, _) = acme.signed_in("nobody", &[]).await;
    for path in ["", "/users", "/clients", "/roles", "/groups", "/events"] {
        assert_eq!(nobody.get(path).await.status, 403, "{path}");
    }
    assert_eq!(
        send(nobody.http.get(app.url("/admin/realms"))).await.status,
        403
    );

    let (reader, reader_id) = acme.signed_in("reader", &["view-users"]).await;
    let listed = reader.get("/users").await;
    assert_eq!(names(&listed.body, "id"), [ada.as_str()], "{}", listed.text);
    assert_eq!(reader.get(&format!("/users/{ada}")).await.status, 200);
    assert_eq!(reader.get("/groups").await.status, 200, "query-groups");
    let writes = [
        reader
            .post("/users", json!({ "username": "x@example.test" }))
            .await,
        reader
            .put(&format!("/users/{ada}"), json!({ "firstName": "A" }))
            .await,
        reader.delete(&format!("/users/{ada}")).await,
        reader.get("/clients").await,
        reader.get("/roles").await,
        reader.put("", json!({ "displayName": "Mine" })).await,
        reader.delete("").await,
    ];
    for (n, refused) in writes.iter().enumerate() {
        assert_eq!(refused.status, 403, "{n}: {}", refused.text);
    }
    // The realm, no more than its name.
    let brief = reader.get("").await;
    assert_eq!(brief.status, 200, "{}", brief.text);
    assert_eq!(brief.body["realm"], "acme");
    assert!(brief.body.get("accessTokenLifespan").is_none());
    let realms = send(reader.http.get(app.url("/admin/realms"))).await;
    assert_eq!(realms.body, json!([{ "realm": "acme" }]));

    // Another realm does not exist for it, whatever it holds; nor can the
    // other realm's roles or users be named.
    let (root, root_id) = acme.signed_in("root", &["realm-admin"]).await;
    assert_eq!(root.get("/users").await.status, 200);
    for caller in [&reader, &root] {
        let elsewhere = Api {
            app: &app,
            http: caller.http.clone(),
            realm: "globex",
        };
        for path in ["", "/users", "/clients"] {
            assert_eq!(elsewhere.get(path).await.status, 404, "{path}");
        }
        let made = send(
            caller
                .http
                .post(app.url("/admin/realms"))
                .json(&json!({ "realm": "third" })),
        )
        .await;
        assert_eq!(made.status, 403, "{}", made.text);
    }
    let foreign = globex.admin_role("realm-admin").await;
    let management = acme.client_id("realm-management").await;
    let crossed = acme
        .post(
            &format!("/users/{reader_id}/role-mappings/clients/{management}"),
            json!([foreign]),
        )
        .await;
    assert_eq!(crossed.status, 404, "{}", crossed.text);
    assert_eq!(globex.get(&format!("/users/{root_id}")).await.status, 404);
    // realm-admin is the realm, not its existence.
    assert_eq!(root.delete("").await.status, 403);

    // A token of the other realm that claims to be of this one is refused.
    let (_, _) = globex.robot("root").await;
    let theirs = token(&app, "globex", "root", &[]).await;
    let theirs = bearer(theirs.body["access_token"].as_str().unwrap());
    let refused = send(theirs.get(app.url("/admin/realms/acme/users"))).await;
    assert_eq!(refused.status, 404, "{}", refused.text);

    // Clients: seeing one is not seeing its secret.
    let (viewer, _) = acme.signed_in("client-viewer", &["view-clients"]).await;
    let seen = viewer.get(&format!("/clients/{web}")).await;
    assert_eq!(seen.body["clientId"], "web");
    assert!(seen.body.get("secret").is_none(), "{}", seen.text);
    let secret = format!("/clients/{web}/client-secret");
    assert_eq!(viewer.get(&secret).await.status, 403);
    let (manager, _) = acme.signed_in("client-manager", &["manage-clients"]).await;
    assert_eq!(manager.get(&secret).await.body["value"], SECRET);
    assert_eq!(manager.get("/users").await.status, 403);

    // Asking is not seeing.
    let (asker, _) = acme
        .signed_in("asker", &["query-users", "query-clients", "query-groups"])
        .await;
    assert_eq!(asker.get("/users").await.body, json!([]));
    assert_eq!(asker.get("/users/count").await.body, 0);
    assert_eq!(asker.get("/clients").await.body, json!([]));
    assert_eq!(asker.get("/groups").await.body, json!([]));
    assert_eq!(asker.get(&format!("/users/{ada}")).await.status, 403);

    // A role by id is its container's.
    acme.create("/roles", json!({ "name": "plain" })).await;
    let plain = acme.get("/roles/plain").await.body["id"].clone();
    let plain = format!("/roles-by-id/{}", plain.as_str().unwrap());
    assert_eq!(viewer.get(&plain).await.status, 403);
    assert_eq!(manager.delete(&plain).await.status, 403);
    assert_eq!(acme.get(&plain).await.status, 200);

    // Taken away, it stops with the token still valid.
    let role = acme.admin_role("view-users").await;
    let unmapped = acme
        .unmap(
            &format!("/users/{reader_id}/role-mappings/clients/{management}"),
            json!([role]),
        )
        .await;
    assert_eq!(unmapped.status, 204, "{}", unmapped.text);
    assert_eq!(reader.get("/users").await.status, 403);
    // As does the token of a disabled one.
    acme.put(&format!("/users/{root_id}"), json!({ "enabled": false }))
        .await;
    assert_eq!(root.get("/users").await.status, 401);

    // And with its client disabled, which also gets no new one.
    let (nightly, nightly_id) = acme.signed_in("nightly", &["view-users"]).await;
    assert_eq!(nightly.get("/users").await.status, 200);
    let path = format!("/clients/{}", acme.client_id("nightly").await);
    let off = acme.put(&path, json!({ "enabled": false })).await;
    assert_eq!(off.status, 204, "{}", off.text);
    assert_eq!(nightly.get("/users").await.status, 401);
    let refused = token(&app, "acme", "nightly", &[]).await;
    assert_eq!(refused.status, 401, "{}", refused.text);
    assert!(refused.body.get("access_token").is_none());
    assert_eq!(
        acme.get(&format!("/users/{nightly_id}")).await.status,
        200,
        "the service account waits for its client"
    );
    acme.put(&path, json!({ "enabled": true })).await;
    assert_eq!(nightly.get("/users").await.status, 200);

    // Elsewhere the realm's token is nobody's.
    let (_, _) = acme.robot("outside").await;
    let raw = token(&app, "acme", "outside", &[]).await.body["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let me = send(bearer(&raw).get(app.url("/auth/me"))).await;
    assert_eq!(me.status, 401, "{}", me.text);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limited_administrator_cannot_reach_more_than_it_holds() {
    let (app, db, pool) = setup!("kc_sa_escalation");
    let http = operator(&app, &["acme"]).await;
    let acme = Api {
        app: &app,
        http,
        realm: "acme",
    };
    let password = json!([{ "type": "password", "value": "ada horse battery staple" }]);
    let ada = acme
        .create(
            "/users",
            json!({ "username": "ada", "email": "ada@example.test", "credentials": password }),
        )
        .await;
    let boss = acme
        .create(
            "/users",
            json!({ "username": "boss", "email": "boss@example.test" }),
        )
        .await;
    let admin_role = acme.get("/roles/admin").await.body;
    acme.post(
        &format!("/users/{boss}/role-mappings/realm"),
        json!([admin_role]),
    )
    .await;
    let (root_client, root) = acme.robot("root").await;
    let root = root["id"].as_str().unwrap().to_string();
    assert_eq!(acme.grant(&root, &["realm-admin"]).await.status, 204);
    let management = acme.client_id("realm-management").await;
    let realm_admin = acme.admin_role("realm-admin").await;
    let view_users = acme.admin_role("view-users").await;
    // A role and a group that contain an admin role.
    acme.create("/roles", json!({ "name": "wrapped" })).await;
    let composed = acme
        .post("/roles/wrapped/composites", json!([realm_admin]))
        .await;
    assert_eq!(composed.status, 204, "{}", composed.text);
    let wrapped = acme.get("/roles/wrapped").await.body;
    let chiefs = acme.create("/groups", json!({ "name": "chiefs" })).await;
    acme.post(
        &format!("/groups/{chiefs}/role-mappings/clients/{management}"),
        json!([realm_admin]),
    )
    .await;
    let deputies = acme
        .create(
            &format!("/groups/{chiefs}/children"),
            json!({ "name": "deputies" }),
        )
        .await;
    let staff = acme.create("/groups", json!({ "name": "staff" })).await;

    let (limited, limited_id) = acme
        .signed_in(
            "limited",
            &[
                "manage-users",
                "view-users",
                "view-clients",
                "manage-realm",
                "view-realm",
            ],
        )
        .await;
    let own = format!("/users/{limited_id}/role-mappings/clients/{management}");
    let adas = format!("/users/{ada}/role-mappings/clients/{management}");
    let refused = vec![
        ("to itself", limited.post(&own, json!([realm_admin])).await),
        (
            "to another",
            limited.post(&adas, json!([realm_admin])).await,
        ),
        (
            "inside a composite",
            limited
                .post(
                    &format!("/users/{ada}/role-mappings/realm"),
                    json!([wrapped]),
                )
                .await,
        ),
        (
            "admin of the organization",
            limited
                .post(
                    &format!("/users/{ada}/role-mappings/realm"),
                    json!([admin_role]),
                )
                .await,
        ),
        (
            "through a group's roles",
            limited
                .post(
                    &format!("/groups/{staff}/role-mappings/clients/{management}"),
                    json!([realm_admin]),
                )
                .await,
        ),
        (
            "by joining a group",
            limited
                .put(&format!("/users/{limited_id}/groups/{chiefs}"), json!({}))
                .await,
        ),
        (
            "by joining its child",
            limited
                .put(&format!("/users/{ada}/groups/{deputies}"), json!({}))
                .await,
        ),
        (
            "with a new user in the group",
            limited
                .post(
                    "/users",
                    json!({ "username": "eve", "email": "eve@example.test",
                            "groups": ["/chiefs"] }),
                )
                .await,
        ),
        (
            "by a new composite",
            limited
                .post(
                    "/roles",
                    json!({ "name": "trojan", "composites": { "realm": ["wrapped"] } }),
                )
                .await,
        ),
        (
            "the admin's password",
            limited
                .put(
                    &format!("/users/{boss}/reset-password"),
                    json!({ "type": "password", "value": "boss horse battery staple" }),
                )
                .await,
        ),
        (
            "the admin's account",
            limited
                .put(
                    &format!("/users/{boss}"),
                    json!({ "email": "eve@example.test" }),
                )
                .await,
        ),
        (
            "removing the admin",
            limited.delete(&format!("/users/{boss}")).await,
        ),
        (
            "taking what it does not hold",
            limited
                .unmap(
                    &format!("/users/{root}/role-mappings/clients/{management}"),
                    json!([realm_admin]),
                )
                .await,
        ),
        (
            "disabling a stronger client",
            limited
                .put(&format!("/users/{root}"), json!({ "enabled": false }))
                .await,
        ),
    ];
    for (what, answer) in refused {
        assert_eq!(answer.status, 403, "{what}: {}", answer.text);
    }
    assert_eq!(acme.get("/users?username=eve").await.body, json!([]));
    assert_eq!(acme.get("/roles/trojan").await.status, 404);
    // A composite made of a role it does not hold.
    acme.create("/roles", json!({ "name": "mine" })).await;
    for role in [&realm_admin, &wrapped] {
        let composite = limited.post("/roles/mine/composites", json!([role])).await;
        assert_eq!(composite.status, 403, "{}", composite.text);
    }
    assert_eq!(
        limited.get("/users?username=nobody").await.status,
        200,
        "the token itself is fine"
    );
    // What it cannot grant is not offered.
    let offered = limited
        .get(&format!(
            "/users/{ada}/role-mappings/clients/{management}/available"
        ))
        .await;
    let mut offered = names(&offered.body, "name");
    offered.sort();
    assert_eq!(
        offered,
        [
            "manage-realm",
            "manage-users",
            "query-clients",
            "query-groups",
            "query-users",
            "view-clients",
            "view-realm",
            "view-users"
        ]
    );
    // What it holds, it can give and take.
    assert_eq!(limited.post(&adas, json!([view_users])).await.status, 204);
    assert_eq!(limited.unmap(&adas, json!([view_users])).await.status, 204);
    assert_eq!(
        limited
            .put(&format!("/users/{ada}/groups/{staff}"), json!({}))
            .await
            .status,
        204
    );

    // The clients of stronger service accounts, and the ones whose scope
    // administers the organization, keep their secret.
    let (clients, _) = acme.signed_in("clients", &["manage-clients"]).await;
    let path = format!("/clients/{root_client}");
    for (what, answer) in [
        ("read", clients.get(&format!("{path}/client-secret")).await),
        (
            "rotate",
            clients
                .post(&format!("{path}/client-secret"), json!({}))
                .await,
        ),
        (
            "set",
            clients
                .put(
                    &path,
                    json!({ "secret": "another-secret-0123456789abcdef" }),
                )
                .await,
        ),
        ("delete", clients.delete(&path).await),
    ] {
        assert_eq!(answer.status, 403, "{what}: {}", answer.text);
    }
    let shown = clients.get(&path).await;
    assert_eq!(shown.status, 200);
    assert!(shown.body.get("secret").is_none(), "{}", shown.text);
    assert_eq!(token(&app, "acme", "root", &[]).await.status, 200);

    let (scoped, _) = acme.robot("scoped").await;
    sqlx::query(
        "UPDATE hekatekey_oauth_clients c SET metadata = metadata || '{\"scope\": \"realm-admin\"}' \
         FROM hekatekey_keycloak_clients k \
         WHERE k.client_id = c.client_id AND k.keycloak_client_id = 'scoped'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let secret = clients
        .get(&format!("/clients/{scoped}/client-secret"))
        .await;
    assert_eq!(secret.status, 403, "{}", secret.text);

    // Nor does a new client come with more.
    let made = clients
        .post(
            "/clients",
            json!({ "clientId": "fresh", "secret": SECRET, "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true, "defaultClientScopes": ["realm-admin"],
                    "optionalClientScopes": ["realm-admin"] }),
        )
        .await;
    if made.status == 201 {
        let asked = token(&app, "acme", "fresh", &[("scope", "realm-admin")]).await;
        assert_eq!(asked.status, 400, "{}", asked.text);
        assert_eq!(asked.body["error"], "invalid_scope");
        let plain = token(&app, "acme", "fresh", &[]).await;
        let http = bearer(plain.body["access_token"].as_str().unwrap());
        assert_eq!(send(http.get(acme.url("/users"))).await.status, 403);
    } else {
        assert_eq!(made.status, 400, "{}", made.text);
    }

    // The built-in client and its roles are nobody's to change.
    let built_in = format!("/clients/{management}");
    for (what, answer) in [
        ("update", acme.put(&built_in, json!({ "name": "x" })).await),
        ("delete", acme.delete(&built_in).await),
        (
            "add a role",
            acme.post(&format!("{built_in}/roles"), json!({ "name": "x" }))
                .await,
        ),
        (
            "rename a role",
            acme.put(
                &format!("{built_in}/roles/view-users"),
                json!({ "name": "x" }),
            )
            .await,
        ),
        (
            "delete a role",
            acme.delete(&format!("{built_in}/roles/view-users")).await,
        ),
        (
            "compose a role",
            acme.post(
                &format!("{built_in}/roles/view-users/composites"),
                json!([realm_admin]),
            )
            .await,
        ),
    ] {
        assert_eq!(answer.status, 400, "{what}: {}", answer.text);
    }
    let again = acme
        .post("/clients", json!({ "clientId": "realm-management" }))
        .await;
    assert_eq!(again.status, 409, "{}", again.text);

    // A member who holds a role has it too, in their own session.
    let browser = browser();
    let login = send(
        browser
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.test", "password": "ada horse battery staple" })),
    )
    .await;
    assert_eq!(login.status, 200, "{}", login.text);
    let session = send(browser.post(app.url("/auth/token"))).await;
    let ada_api = Api {
        app: &app,
        http: bearer(session.body["access_token"].as_str().unwrap()),
        realm: "acme",
    };
    assert_eq!(ada_api.get("/users").await.status, 403);
    assert_eq!(acme.grant(&ada, &["view-users"]).await.status, 204);
    assert_eq!(ada_api.get("/users").await.status, 200);
    assert_eq!(ada_api.get("/clients").await.status, 403);
    db.cleanup().await;
}

/// Roles that reach administrators by a longer way: who vouches for the
/// members, the account of a platform operator, stored secrets, group names.
#[tokio::test(flavor = "multi_thread")]
async fn a_narrow_role_does_not_lead_to_the_rest() {
    let (app, db, _pool) = setup!("kc_sa_narrow");
    let http = operator(&app, &["acme"]).await;
    let acme = Api {
        app: &app,
        http,
        realm: "acme",
    };
    let provider = |alias: &str, more: Value| {
        let mut config = json!({
            "clientId": "hekatekey", "clientSecret": "upstream-secret",
            "issuer": "https://idp.example.com",
            "authorizationUrl": "https://idp.example.com/authorize",
            "tokenUrl": "https://idp.example.com/token",
            "jwksUrl": "https://idp.example.com/jwks"
        });
        for (key, value) in more.as_object().unwrap() {
            config[key] = value.clone();
        }
        json!({ "alias": alias, "providerId": "oidc", "displayName": alias, "config": config })
    };
    let instances = "/identity-provider/instances";
    let scopes = json!({ "defaultScope": "openid email profile" });
    let made = acme.post(instances, provider("corp", scopes)).await;
    assert_eq!(made.status, 201, "{}", made.text);

    // It lets nobody new in.
    let closed = |more: Value| {
        let mut closed = provider("closed", json!({}));
        closed["linkOnly"] = json!(true);
        closed["enabled"] = json!(false);
        for (key, value) in more.as_object().unwrap() {
            closed[key] = value.clone();
        }
        closed
    };
    let made = acme.post(instances, closed(json!({}))).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let shut = format!("{instances}/closed");

    let corp = format!("{instances}/corp");
    let (idp, _) = acme.signed_in("idp", &["manage-identity-providers"]).await;
    let masked = json!({ "clientSecret": "**********" });
    for (what, answer) in [
        ("add", idp.post(instances, provider("x", json!({}))).await),
        // Refused before the address is asked: it does not answer.
        (
            "add by discovery",
            idp.post(
                instances,
                json!({"alias": "x", "providerId": "oidc", "config": {
                    "clientId": "hekatekey", "issuer": "https://idp.invalid", "discover": "true",
                }}),
            )
            .await,
        ),
        (
            "ask for more",
            idp.put(
                &corp,
                provider(
                    "corp",
                    json!({ "defaultScope": "openid email profile files" }),
                ),
            )
            .await,
        ),
        (
            "keep the tokens",
            idp.put(
                &corp,
                json!({"alias": "corp", "providerId": "oidc", "storeToken": true}),
            )
            .await,
        ),
        (
            "read the tokens",
            idp.put(&corp, provider("corp", json!({ "tokenReaders": "mine" })))
                .await,
        ),
        (
            "share the refresh token",
            idp.put(
                &corp,
                provider("corp", json!({ "shareRefreshToken": "true" })),
            )
            .await,
        ),
        (
            "link by email",
            idp.put(
                &corp,
                provider("corp", json!({ "linkByVerifiedEmail": "true" })),
            )
            .await,
        ),
        (
            "let anyone in",
            idp.put(&shut, closed(json!({ "linkOnly": false }))).await,
        ),
        (
            "turn it on",
            idp.put(&shut, closed(json!({ "enabled": true }))).await,
        ),
        (
            "move the keys",
            idp.put(
                &corp,
                provider(
                    "corp",
                    json!({ "jwksUrl": "https://other.example.com/jwks" }),
                ),
            )
            .await,
        ),
    ] {
        assert_eq!(answer.status, 403, "{what}: {}", answer.text);
    }
    // Every admin role is less than an owner or admin, whom a provider that
    // finds accounts by email, or a moved one, signs in.
    let (root, _) = acme.signed_in("root", &["realm-admin"]).await;
    let links = json!({ "linkByVerifiedEmail": "true" });
    let keys = json!({ "jwksUrl": "https://other.example.com/jwks" });
    for (what, answer) in [
        (
            "add",
            root.post(instances, provider("y", links.clone())).await,
        ),
        ("link", root.put(&corp, provider("corp", links)).await),
        ("move", root.put(&corp, provider("corp", keys)).await),
    ] {
        assert_eq!(answer.status, 403, "{what}: {}", answer.text);
    }
    let made = root.post(instances, provider("y", json!({}))).await;
    assert_eq!(made.status, 201, "{}", made.text);

    let mut renamed = provider("corp", masked.clone());
    renamed["displayName"] = json!("Corporate");
    let kept = idp.put(&corp, renamed).await;
    assert_eq!(kept.status, 204, "{}", kept.text);
    assert_eq!(idp.get(&corp).await.body["displayName"], "Corporate");

    // Less is not more.
    let mut unsaid = closed(json!({}));
    unsaid.as_object_mut().unwrap().remove("linkOnly");
    assert_eq!(idp.put(&shut, unsaid).await.status, 204);
    assert_eq!(idp.get(&shut).await.body["linkOnly"], true);
    let open = closed(json!({ "linkOnly": false, "enabled": true }));
    assert_eq!(acme.put(&shut, open).await.status, 204);
    let fewer = idp.put(&shut, closed(json!({}))).await;
    assert_eq!(fewer.status, 204, "{}", fewer.text);
    let fewer = json!({ "clientSecret": "**********", "defaultScope": "openid email" });
    let fewer = idp.put(&corp, provider("corp", fewer)).await;
    assert_eq!(fewer.status, 204, "{}", fewer.text);
    let read = idp.get(&corp).await.body;
    assert_eq!(read["config"]["defaultScope"], "openid email");

    // The stored secret does not follow the token endpoint, for anyone.
    let elsewhere = json!({ "tokenUrl": "https://other.example.com/token" });
    let mut moved = provider("corp", elsewhere.clone());
    moved["config"]["clientSecret"] = json!("**********");
    let refused = acme.put(&corp, moved.clone()).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    moved["config"]
        .as_object_mut()
        .unwrap()
        .remove("clientSecret");
    assert_eq!(acme.put(&corp, moved).await.status, 400);
    let entered = acme.put(&corp, provider("corp", elsewhere)).await;
    assert_eq!(entered.status, 204, "{}", entered.text);

    // A platform operator is more than a member, whatever their role.
    let olga = acme
        .create(
            "/users",
            json!({ "username": "olga", "email": "olga@example.test" }),
        )
        .await;
    app.state
        .storage()
        .admin
        .grant_platform_admin(olga.parse().unwrap())
        .await
        .unwrap();
    let (people, _) = acme.signed_in("people", &["manage-users"]).await;
    let reset = json!({ "type": "password", "value": "olga horse battery staple" });
    let path = format!("/users/{olga}/reset-password");
    let refused = people.put(&path, reset.clone()).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    // Nor is their account the organization's.
    let refused = acme.put(&path, reset).await;
    assert_eq!(refused.status, 400, "{}", refused.text);

    // A group with admin roles keeps its name.
    let management = acme.client_id("realm-management").await;
    let realm_admin = acme.admin_role("realm-admin").await;
    let chiefs = acme.create("/groups", json!({ "name": "chiefs" })).await;
    acme.post(
        &format!("/groups/{chiefs}/role-mappings/clients/{management}"),
        json!([realm_admin]),
    )
    .await;
    let staff = acme.create("/groups", json!({ "name": "staff" })).await;
    for (group, status) in [(&chiefs, 403), (&staff, 204)] {
        let answer = people
            .put(&format!("/groups/{group}"), json!({ "name": "everyone" }))
            .await;
        assert_eq!(answer.status, status, "{}", answer.text);
    }

    // The mail server's password is written, never read back.
    let realm = |smtp: Value| json!({ "realm": "acme", "smtpServer": smtp });
    let smtp = json!({
        "host": "smtp.acme.test", "from": "id@acme.test", "auth": "true", "user": "acme",
        "password": "hunter2"
    });
    assert_eq!(acme.put("", realm(smtp.clone())).await.status, 204);
    let read = acme.get("").await.body["smtpServer"].clone();
    assert_eq!(read["password"], "**********");
    assert_eq!(read["user"], "acme");
    assert_eq!(acme.put("", realm(read)).await.status, 204);
    let org: Value = acme.get("").await.body["id"].clone();
    let org = org.as_str().unwrap().parse().unwrap();
    let store = app.state.storage().keycloak.clone().unwrap();
    let stored = store.realm_document(org).await.unwrap();
    assert_eq!(stored.get("smtpServer"), None);
    let server = store.realm_mail_server(org).await.unwrap().unwrap();
    assert_eq!(server.fields["password"], "**********");
    assert!(server.password.is_some());
    db.cleanup().await;
}

/// While the service account is on, `service_account` is a default client
/// scope even when the representation left it optional or left it out.
/// Turning the account off removes that link. An import that names the
/// lists follows the same rule (`ClientManager.updateClientServiceAccount`).
#[tokio::test(flavor = "multi_thread")]
async fn the_service_account_scope_stays_a_default_while_the_account_is_on() {
    let (app, db, _pool) = setup!("kc_sa_scope");
    let http = operator(&app, &["acme"]).await;
    let acme = Api {
        app: &app,
        http,
        realm: "acme",
    };

    let opted = acme
        .create(
            "/clients",
            json!({
                "clientId": "opted",
                "secret": SECRET,
                "standardFlowEnabled": false,
                "serviceAccountsEnabled": true,
                "optionalClientScopes": ["service_account"]
            }),
        )
        .await;
    let issued = token(&app, "acme", "opted", &[]).await;
    assert_eq!(issued.status, 200, "{}", issued.text);
    let at = verify_with_jwks(&app, issued.body["access_token"].as_str().unwrap()).await;
    assert_eq!(at["clientHost"], "127.0.0.1");
    assert_eq!(at["clientAddress"], "127.0.0.1");
    assert_eq!(at["client_id"], "opted");
    assert!(at.get("clientId").is_none());
    let shown = acme.get(&format!("/clients/{opted}")).await;
    assert_eq!(shown.status, 200, "{}", shown.text);
    assert!(listed(
        &shown.body,
        "defaultClientScopes",
        "service_account"
    ));
    assert!(!listed(
        &shown.body,
        "optionalClientScopes",
        "service_account"
    ));

    let (kept, _) = acme.robot("kept").await;
    let demoted = acme
        .put(
            &format!("/clients/{kept}"),
            json!({
                "serviceAccountsEnabled": true,
                "defaultClientScopes": ["profile"],
                "optionalClientScopes": ["service_account"]
            }),
        )
        .await;
    assert_eq!(demoted.status, 204, "{}", demoted.text);
    let issued = token(&app, "acme", "kept", &[]).await;
    assert_eq!(issued.status, 200, "{}", issued.text);
    let at = verify_with_jwks(&app, issued.body["access_token"].as_str().unwrap()).await;
    assert_eq!(at["clientHost"], "127.0.0.1");
    assert_eq!(at["clientAddress"], "127.0.0.1");
    let shown = acme.get(&format!("/clients/{kept}")).await;
    assert!(listed(
        &shown.body,
        "defaultClientScopes",
        "service_account"
    ));
    assert!(listed(&shown.body, "defaultClientScopes", "profile"));
    assert!(!listed(
        &shown.body,
        "optionalClientScopes",
        "service_account"
    ));

    let omitted = acme
        .put(
            &format!("/clients/{kept}"),
            json!({
                "serviceAccountsEnabled": true,
                "defaultClientScopes": ["profile"],
                "optionalClientScopes": []
            }),
        )
        .await;
    assert_eq!(omitted.status, 204, "{}", omitted.text);
    let issued = token(&app, "acme", "kept", &[]).await;
    assert_eq!(issued.status, 200, "{}", issued.text);
    let at = verify_with_jwks(&app, issued.body["access_token"].as_str().unwrap()).await;
    assert_eq!(at["clientHost"], "127.0.0.1");
    let shown = acme.get(&format!("/clients/{kept}")).await;
    assert!(listed(
        &shown.body,
        "defaultClientScopes",
        "service_account"
    ));
    assert!(listed(&shown.body, "defaultClientScopes", "profile"));

    let disabled = acme
        .put(
            &format!("/clients/{kept}"),
            json!({
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": false,
                "redirectUris": ["https://kept.example.test/cb"]
            }),
        )
        .await;
    assert_eq!(disabled.status, 204, "{}", disabled.text);
    let shown = acme.get(&format!("/clients/{kept}")).await;
    assert!(!listed(
        &shown.body,
        "defaultClientScopes",
        "service_account"
    ));
    assert!(!listed(
        &shown.body,
        "optionalClientScopes",
        "service_account"
    ));
    assert!(listed(&shown.body, "defaultClientScopes", "profile"));

    let imported = acme
        .post(
            "/partialImport",
            json!({
                "ifResourceExists": "SKIP",
                "clients": [{
                    "clientId": "imported",
                    "secret": SECRET,
                    "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true,
                    "optionalClientScopes": ["service_account"]
                }]
            }),
        )
        .await;
    assert_eq!(imported.status, 200, "{}", imported.text);
    let issued = token(&app, "acme", "imported", &[]).await;
    assert_eq!(issued.status, 200, "{}", issued.text);
    let at = verify_with_jwks(&app, issued.body["access_token"].as_str().unwrap()).await;
    assert_eq!(at["clientHost"], "127.0.0.1");
    assert_eq!(at["clientAddress"], "127.0.0.1");
    let imported_id = acme.client_id("imported").await;
    let shown = acme.get(&format!("/clients/{imported_id}")).await;
    assert!(listed(
        &shown.body,
        "defaultClientScopes",
        "service_account"
    ));
    assert!(!listed(
        &shown.body,
        "optionalClientScopes",
        "service_account"
    ));

    let plain = acme
        .post(
            "/partialImport",
            json!({
                "ifResourceExists": "SKIP",
                "clients": [{
                    "clientId": "plain",
                    "secret": SECRET,
                    "standardFlowEnabled": true,
                    "serviceAccountsEnabled": false,
                    "redirectUris": ["https://plain.example.test/cb"],
                    "defaultClientScopes": ["service_account", "profile"]
                }]
            }),
        )
        .await;
    assert_eq!(plain.status, 200, "{}", plain.text);
    let plain_id = acme.client_id("plain").await;
    let shown = acme.get(&format!("/clients/{plain_id}")).await;
    assert!(!listed(
        &shown.body,
        "defaultClientScopes",
        "service_account"
    ));
    assert!(!listed(
        &shown.body,
        "optionalClientScopes",
        "service_account"
    ));
    assert!(listed(&shown.body, "defaultClientScopes", "profile"));

    db.cleanup().await;
}
