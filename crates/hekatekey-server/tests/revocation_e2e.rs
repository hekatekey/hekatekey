//! What an administrator's sign-out ends, over real HTTP: every session and
//! refresh token of a member (or of everyone) in one organization, offline
//! ones included, and nothing of the account's other organizations; what a
//! realm's `notBefore` refuses; and the audit events of administration.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oauth::{add_member, call, claims_of, introspect, now};
use testing::oidc::*;
use testing::{isolated_pool, spawn, App, TestDb};

const REDIRECT: &str = "https://app.example.test/callback";
const OFFLINE: &str = "openid offline_access";

/// Two organizations, `bob` a member of both, and a platform operator.
struct World {
    app: App,
    db: TestDb,
    ops: User,
    /// The operator, on the Keycloak Admin API.
    kc: reqwest::Client,
    acme: Org,
    globex: Org,
    bob: String,
}

struct Org {
    owner: User,
    client_id: String,
    secret: String,
}

struct Grant {
    access: String,
    refresh: String,
}

fn bearer(token: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

async fn org(app: &App, email: &str, slug: &str) -> Org {
    let owner = signup(app, email, slug).await;
    let (status, _, body) = call(
        owner
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": slug })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let mut client = web_client(REDIRECT);
    client["grant_types"] = json!(["authorization_code", "refresh_token", "client_credentials"]);
    let (client_id, secret) = register(app, &owner, client).await;
    Org {
        owner,
        client_id,
        secret: secret.unwrap(),
    }
}

async fn world(label: &str) -> Option<World> {
    let Some((pool, db)) = isolated_pool(label).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return None;
    };
    let app = spawn(&pool, json!({ "keycloakAdmin": { "passwordGrant": true } })).await;
    let ops = signup(&app, "ops@example.com", "Platform").await;
    make_operator(&app, &ops).await;
    let (status, _, token) = call(
        reqwest::Client::new()
            .post(app.url("/realms/master/protocol/openid-connect/token"))
            .form(&[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "ops@example.com"),
                ("password", PASSWORD),
            ]),
    )
    .await;
    assert_eq!(status, 200, "{token}");
    let kc = bearer(token["access_token"].as_str().unwrap());
    let acme = org(&app, "ada@example.com", "acme").await;
    let globex = org(&app, "eve@example.com", "globex").await;
    let (_, me) = add_member(&app, &acme.owner.api, "bob@example.com", "member").await;
    add_member(&app, &globex.owner.api, "bob@example.com", "member").await;
    let bob = me["user"]["userId"].as_str().unwrap().to_string();
    Some(World {
        app,
        db,
        ops,
        kc,
        acme,
        globex,
        bob,
    })
}

impl World {
    /// Bob signs in to `org`'s application, in a browser of his own.
    async fn sign_in(&self, org: &Org, scope: &str) -> Grant {
        let browser = Browser::new(&self.app);
        let request = Authorize::new(&org.client_id, REDIRECT)
            .set("scope", scope)
            .set("prompt", "consent")
            .set("organization", &org.owner.org);
        let login = browser.open(&request.url(&self.app.base)).await.page();
        let consent = browser
            .login(&login, "bob@example.com", PASSWORD)
            .await
            .page();
        let code = browser.approve(&consent).await.param("code").unwrap();
        let (status, _, tokens) = exchange(
            &self.app,
            &org.client_id,
            Some(&org.secret),
            &code,
            REDIRECT,
            request.verifier.as_deref(),
            &[],
        )
        .await;
        assert_eq!(status, 200, "{tokens}");
        let grant = Grant {
            access: tokens["access_token"].as_str().unwrap().to_string(),
            refresh: tokens["refresh_token"].as_str().unwrap().to_string(),
        };
        assert_eq!(claims_of(&grant.access)["org_id"], org.owner.org.as_str());
        grant
    }

    async fn refresh(&self, org: &Org, grant: &Grant) -> (u16, Value) {
        let (status, _, body) = call(
            reqwest::Client::new()
                .post(self.app.url("/oauth/token"))
                .basic_auth(&org.client_id, Some(&org.secret))
                .form(&[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", grant.refresh.as_str()),
                ]),
        )
        .await;
        (status, body)
    }

    async fn active(&self, org: &Org, token: &str) -> bool {
        introspect(&self.app, &org.client_id, &org.secret, token).await["active"] == true
    }

    async fn userinfo(&self, grant: &Grant) -> u16 {
        call(bearer(&grant.access).get(self.app.url("/oauth/userinfo")))
            .await
            .0
    }

    async fn assert_ended(&self, label: &str, org: &Org, grant: &Grant) {
        assert!(!self.active(org, &grant.access).await, "{label}: access");
        assert!(!self.active(org, &grant.refresh).await, "{label}: refresh");
        assert_eq!(self.userinfo(grant).await, 401, "{label}");
        let (status, body) = self.refresh(org, grant).await;
        assert_eq!(status, 400, "{label}: {body}");
        assert_eq!(body["error"], "invalid_grant", "{label}");
    }

    async fn assert_live(&self, label: &str, org: &Org, grant: &mut Grant) {
        assert!(self.active(org, &grant.access).await, "{label}: access");
        assert_eq!(self.userinfo(grant).await, 200, "{label}");
        let (status, body) = self.refresh(org, grant).await;
        assert_eq!(status, 200, "{label}: {body}");
        grant.access = body["access_token"].as_str().unwrap().to_string();
        grant.refresh = body["refresh_token"].as_str().unwrap().to_string();
    }

    async fn ok(&self, label: &str, request: reqwest::RequestBuilder) -> Value {
        let (status, _, body) = call(request).await;
        assert!((200..300).contains(&status), "{label}: {status} {body}");
        body
    }

    fn native(&self, action: &str) -> String {
        let (org, bob) = (&self.acme.owner.org, &self.bob);
        self.app
            .url(&format!("/admin/organizations/{org}/users/{bob}{action}"))
    }

    fn realm(&self, path: &str) -> String {
        self.app.url(&format!("/admin/realms/acme{path}"))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_administrators_sign_out_ends_offline_access_in_that_organization_only() {
    let Some(w) = world("revocation_sign_out").await else {
        return;
    };
    let ada = &w.acme.owner.api;
    let ops = &w.ops.api;
    let user = format!("/users/{}", w.bob);
    let mut elsewhere = w.sign_in(&w.globex, OFFLINE).await;
    let org = |action: &str| {
        w.app.url(&format!(
            "/admin/organizations/{}/{action}",
            w.acme.owner.org
        ))
    };
    // An identity provider's provisioning client.
    let minted = testing::scim::mint(
        &w.app,
        ada,
        &w.acme.owner.org,
        json!({ "name": "provisioning" }),
    )
    .await;
    let scim = bearer(minted["token"].as_str().unwrap());
    let scim_user = w
        .app
        .url(&format!("/scim/v2/{}/Users/{}", w.acme.owner.org, w.bob));
    let set_active = |active: bool| {
        scim.patch(&scim_user).json(&json!({
            "schemas": [testing::scim::PATCH_OP],
            "Operations": [{ "op": "replace", "path": "active", "value": active }],
        }))
    };
    // What ends the access, and what gives the member their access back.
    type Step = Vec<reqwest::RequestBuilder>;
    let paths: Vec<(&str, Step, Step)> = vec![
        (
            "native sign-out",
            vec![ada.post(w.native("/sign-out"))],
            vec![],
        ),
        (
            "Keycloak user logout",
            vec![w.kc.post(w.realm(&format!("{user}/logout")))],
            vec![],
        ),
        (
            "suspension",
            vec![ada.post(w.native("/suspend"))],
            vec![ada.post(w.native("/reactivate"))],
        ),
        (
            "Keycloak enabled=false",
            vec![w.kc.put(w.realm(&user)).json(&json!({ "enabled": false }))],
            vec![w.kc.put(w.realm(&user)).json(&json!({ "enabled": true }))],
        ),
        (
            "SCIM active=false",
            vec![set_active(false)],
            vec![set_active(true)],
        ),
        (
            "organization suspension",
            vec![ops.post(org("suspend"))],
            vec![ops.post(org("reactivate"))],
        ),
        (
            "Keycloak realm enabled=false",
            vec![w.kc.put(w.realm("")).json(&json!({ "enabled": false }))],
            vec![w.kc.put(w.realm("")).json(&json!({ "enabled": true }))],
        ),
    ];
    for (label, end, restore) in paths {
        let mut offline = w.sign_in(&w.acme, OFFLINE).await;
        w.assert_live(label, &w.acme, &mut offline).await;
        for request in end {
            w.ok(label, request).await;
        }
        if label.contains("realm") || label.contains("organization") {
            // Its applications are refused as well, until it is back.
            assert_eq!(w.userinfo(&offline).await, 401, "{label}");
            let (status, body) = w.refresh(&w.acme, &offline).await;
            assert_eq!(status, 401, "{label}: {body}");
        } else {
            w.assert_ended(label, &w.acme, &offline).await;
        }
        for request in restore {
            w.ok(label, request).await;
        }
        w.assert_ended(&format!("{label}, undone"), &w.acme, &offline)
            .await;
        w.assert_live(label, &w.globex, &mut elsewhere).await;
    }

    // Removal, by each of its routes; and coming back by invitation. The
    // organization's suspension signed Ada out too.
    let (ada, _) = login_to_acme(&w, "ada@example.com").await;
    let current = w
        .app
        .url(&format!("/organizations/current/members/{}", w.bob));
    let removals = [
        ("removal", ada.delete(w.native(""))),
        ("removal from the current organization", ada.delete(current)),
        ("Keycloak user deletion", w.kc.delete(w.realm(&user))),
        ("SCIM deletion", scim.delete(&scim_user)),
    ];
    for (label, remove) in removals {
        let offline = w.sign_in(&w.acme, OFFLINE).await;
        w.ok(label, remove).await;
        w.assert_ended(label, &w.acme, &offline).await;
        add_member(&w.app, &ada, "bob@example.com", "member").await;
        w.assert_ended(&format!("{label}, undone"), &w.acme, &offline)
            .await;
        w.assert_live(label, &w.globex, &mut elsewhere).await;
    }

    // Leaving by oneself is the same.
    let offline = w.sign_in(&w.acme, OFFLINE).await;
    let (bob, me) = login_to_acme(&w, "bob@example.com").await;
    assert_eq!(
        me["organization"]["organizationId"],
        w.acme.owner.org.as_str()
    );
    w.ok("leave", bob.post(w.app.url("/organizations/current/leave")))
        .await;
    add_member(&w.app, &ada, "bob@example.com", "member").await;
    w.assert_ended("leaving", &w.acme, &offline).await;
    w.assert_live("leaving", &w.globex, &mut elsewhere).await;
    w.db.cleanup().await;
}

/// A browser signed in to Acme.
async fn login_to_acme(w: &World, email: &str) -> (reqwest::Client, Value) {
    let client = testing::oauth::browser();
    let me = w
        .ok(
            "login",
            client.post(w.app.url("/auth/login")).json(&json!({
                "email": email,
                "password": PASSWORD,
                "organizationId": w.acme.owner.org,
            })),
        )
        .await;
    (client, me)
}

#[tokio::test(flavor = "multi_thread")]
async fn ending_one_session_leaves_offline_access_alone() {
    let Some(w) = world("revocation_one_session").await else {
        return;
    };
    let sessions = w.realm(&format!("/users/{}/sessions", w.bob));
    let native = w
        .app
        .url(&format!("/admin/organizations/{}", w.acme.owner.org));
    for by_keycloak in [true, false] {
        // Bob's joining session is not one of these two.
        w.ok(
            "sign-out",
            w.kc.post(w.realm(&format!("/users/{}/logout", w.bob))),
        )
        .await;
        let mut offline = w.sign_in(&w.acme, OFFLINE).await;
        let online = w.sign_in(&w.acme, "openid").await;
        let listed = w.ok("sessions", w.kc.get(&sessions)).await;
        let listed: Vec<&str> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap())
            .collect();
        assert_eq!(listed.len(), 2, "{listed:?}");
        for id in &listed {
            let request = if by_keycloak {
                w.kc.delete(w.realm(&format!("/sessions/{id}")))
            } else {
                w.acme.owner.api.delete(format!("{native}/sessions/{id}"))
            };
            w.ok("end a session", request).await;
        }
        assert_eq!(w.ok("sessions", w.kc.get(&sessions)).await, json!([]));
        w.assert_ended("online", &w.acme, &online).await;
        w.assert_live("offline", &w.acme, &mut offline).await;
    }
    w.db.cleanup().await;
}

/// The Admin API as a new service account of Acme with these
/// `realm-management` roles.
async fn limited(w: &World, name: &str, roles: &[&str]) -> reqwest::Client {
    let find = |client: &str| w.kc.get(w.realm(&format!("/clients?clientId={client}")));
    let id = |found: Value| found[0]["id"].as_str().unwrap().to_string();
    let new = json!({
        "clientId": name, "secret": "a-secret-of-forty-characters-for-testing",
        "serviceAccountsEnabled": true, "standardFlowEnabled": false, "publicClient": false,
    });
    w.ok("client", w.kc.post(w.realm("/clients")).json(&new))
        .await;
    let client = id(w.ok("client", find(name)).await);
    let account = w.realm(&format!("/clients/{client}/service-account-user"));
    let account = w.ok("account", w.kc.get(account)).await;
    let management = id(w.ok("realm-management", find("realm-management")).await);
    let mut mapped = Vec::new();
    for role in roles {
        let role = w.realm(&format!("/clients/{management}/roles/{role}"));
        mapped.push(w.ok("role", w.kc.get(role)).await);
    }
    let map = w.realm(&format!(
        "/users/{}/role-mappings/clients/{management}",
        account["id"].as_str().unwrap()
    ));
    w.ok("map", w.kc.post(map).json(&mapped)).await;
    let token = w.app.url("/realms/acme/protocol/openid-connect/token");
    let token = reqwest::Client::new()
        .post(token)
        .basic_auth(name, Some("a-secret-of-forty-characters-for-testing"))
        .form(&[("grant_type", "client_credentials")]);
    let token = w.ok("token", token).await;
    bearer(token["access_token"].as_str().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_are_listed_and_counted_by_client() {
    let Some(w) = world("sessions_by_client").await else {
        return;
    };
    let get = |path: String| w.ok("get", w.kc.get(w.realm(&path)));
    let clients = get("/clients".into()).await;
    let app = clients
        .as_array()
        .unwrap()
        .iter()
        .find(|client| client["clientId"] == w.acme.client_id.as_str())
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let of_app = |path: &str| format!("/clients/{app}/{path}");
    let offline_of_bob = format!("/users/{}/offline-sessions/{app}", w.bob);
    let row = |stats: &Value| {
        let rows = stats.as_array().unwrap().iter();
        rows.filter(|row| row["id"] == app.as_str())
            .cloned()
            .collect::<Vec<_>>()
    };

    assert_eq!(
        row(&get("/client-session-stats".into()).await),
        [] as [Value; 0]
    );
    assert_eq!(get(of_app("session-count")).await, json!({ "count": 0 }));
    assert_eq!(get(of_app("user-sessions")).await, json!([]));

    let online = w.sign_in(&w.acme, "openid").await;
    let offline = w.sign_in(&w.acme, OFFLINE).await;
    // Another realm's session is no session here.
    let mut elsewhere = w.sign_in(&w.globex, OFFLINE).await;

    let stats = get("/client-session-stats".into()).await;
    let wanted = json!({
        "id": app, "clientId": w.acme.client_id, "active": "2", "offline": "1",
    });
    assert_eq!(row(&stats), [wanted]);
    assert_eq!(get(of_app("session-count")).await, json!({ "count": 2 }));
    let count = get(of_app("offline-session-count")).await;
    assert_eq!(count, json!({ "count": 1 }));

    let sessions = get(of_app("user-sessions")).await;
    assert_eq!(sessions.as_array().unwrap().len(), 2, "{sessions}");
    let signed_in = json!({ app.as_str(): w.acme.client_id });
    for session in sessions.as_array().unwrap() {
        assert_eq!(session["clients"], signed_in, "{session}");
        assert_eq!(session["username"], "bob@example.com");
        assert_eq!(session["userId"], w.bob.as_str());
    }
    let page = get(of_app("user-sessions?first=1&max=1")).await;
    assert_eq!(page, json!([sessions[1]]));
    assert_eq!(get(of_app("user-sessions?max=0")).await, json!([]));
    let everything = get(of_app("user-sessions?first=-1&max=-1")).await;
    assert_eq!(everything, sessions);
    // The member's own list has them too, with their clients.
    let mine = get(format!("/users/{}/sessions", w.bob)).await;
    for session in sessions.as_array().unwrap() {
        assert!(mine.as_array().unwrap().contains(session), "{mine}");
    }

    // Offline access outlives its session, and is ended by its own id.
    let listed = get(of_app("offline-sessions")).await;
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed[0]["clients"], signed_in);
    assert_eq!(get(offline_of_bob.clone()).await, listed);
    let id = listed[0]["id"].as_str().unwrap().to_string();
    let end = |query: &str| w.kc.delete(w.realm(&format!("/sessions/{id}{query}")));
    w.ok("end the session", end("")).await;
    assert_eq!(get(of_app("session-count")).await, json!({ "count": 1 }));
    assert_eq!(get(of_app("offline-sessions")).await[0]["id"], id.as_str());
    assert_eq!(w.userinfo(&offline).await, 200);

    // A client's own limit is the one that counts.
    let limit = |seconds: &str| {
        let attributes = json!({ "client.offline.session.max.lifespan": seconds });
        let own = w.kc.put(w.realm(&format!("/clients/{app}")));
        w.ok("limit", own.json(&json!({ "attributes": attributes })))
    };
    limit("1").await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let count = get(of_app("offline-session-count")).await;
    assert_eq!(count, json!({ "count": 0 }));
    assert_eq!(get(of_app("offline-sessions")).await, json!([]));
    limit("").await;
    let count = get(of_app("offline-session-count")).await;
    assert_eq!(count, json!({ "count": 1 }));

    // Whoever may see clients but not users has the numbers only.
    let clients_only = limited(&w, "clients-only", &["view-clients"]).await;
    let ask = |http: &reqwest::Client, path: String| call(http.get(w.realm(&path)));
    let (status, _, body) = ask(&clients_only, of_app("session-count")).await;
    assert_eq!((status, body), (200, json!({ "count": 1 })));
    for path in ["user-sessions", "offline-sessions"] {
        let (status, _, body) = ask(&clients_only, of_app(path)).await;
        assert_eq!((status, body), (200, json!([])), "{path}");
    }
    let (status, _, _) = ask(&clients_only, offline_of_bob.clone()).await;
    assert_eq!(status, 403);
    let (status, _, _) = ask(&clients_only, "/client-session-stats".into()).await;
    assert_eq!(status, 403, "it asks for view-realm");
    let users_only = limited(&w, "users-only", &["view-users"]).await;
    for path in [
        "session-count",
        "user-sessions",
        "offline-session-count",
        "offline-sessions",
    ] {
        let (status, _, _) = ask(&users_only, of_app(path)).await;
        assert_eq!(status, 403, "{path}");
    }
    let realm_only = limited(&w, "realm-only", &["view-realm"]).await;
    let (status, _, body) = ask(&realm_only, "/client-session-stats".into()).await;
    assert_eq!((status, body), (200, json!([])));

    w.ok("end offline access", end("?isOffline=true")).await;
    w.assert_ended("offline", &w.acme, &offline).await;
    assert_eq!(get(of_app("offline-sessions")).await, json!([]));
    let (status, _, _) = call(end("?isOffline=true")).await;
    assert_eq!(status, 404, "it has ended");
    assert_eq!(w.userinfo(&online).await, 200);
    w.assert_live("elsewhere", &w.globex, &mut elsewhere).await;
    let unknown = format!("/clients/{}/session-count", w.bob);
    assert_eq!(call(w.kc.get(w.realm(&unknown))).await.0, 404);
    w.db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realms_not_before_refuses_everything_issued_earlier() {
    let Some(w) = world("revocation_not_before").await else {
        return;
    };
    let machine = || async {
        let (status, _, body) = call(
            reqwest::Client::new()
                .post(w.app.url("/oauth/token"))
                .basic_auth(&w.acme.client_id, Some(&w.acme.secret))
                .form(&[
                    ("grant_type", "client_credentials"),
                    ("scope", "reports:read"),
                ]),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        body["access_token"].as_str().unwrap().to_string()
    };
    let not_before = || async { w.ok("realm", w.kc.get(w.realm(""))).await["notBefore"].clone() };
    let set = |value: Value| w.kc.put(w.realm("")).json(&json!({ "notBefore": value }));
    let info = || async {
        let info: Value = reqwest::get(w.app.url("/realms/acme"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let (status, _, token) = call(
            reqwest::Client::new()
                .post(w.app.url("/realms/acme/protocol/openid-connect/token"))
                .basic_auth(&w.acme.client_id, Some(&w.acme.secret))
                .form(&[("grant_type", "client_credentials")]),
        )
        .await;
        assert_eq!(status, 200, "{token}");
        assert_eq!(token["not-before-policy"], info["tokens-not-before"]);
        info["tokens-not-before"].clone()
    };
    assert_eq!(not_before().await, 0);
    assert_eq!(info().await, 0);
    for bad in [json!(-1), json!(i64::from(i32::MAX) + 1), json!("now")] {
        assert_eq!(call(set(bad)).await.0, 400);
    }

    let mut elsewhere = w.sign_in(&w.globex, OFFLINE).await;
    let mut offline = w.sign_in(&w.acme, OFFLINE).await;
    let mut online = w.sign_in(&w.acme, "openid").await;
    let service = machine().await;
    let (bob, _) = login_to_acme(&w, "bob@example.com").await;
    let me = w.app.url("/auth/me");
    w.ok("me", bob.get(&me)).await;

    // Everything issued so far is older than this.
    let at = now() + 1;
    w.ok("set notBefore", set(json!(at))).await;
    assert_eq!(not_before().await, at);
    assert_eq!(info().await, at);
    w.assert_ended("notBefore", &w.acme, &offline).await;
    w.assert_ended("notBefore", &w.acme, &online).await;
    assert!(!w.active(&w.acme, &service).await);
    assert_eq!(call(bob.get(&me)).await.0, 401);
    w.assert_live("another realm", &w.globex, &mut elsewhere)
        .await;

    // What is issued later is accepted, and says so.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(w.active(&w.acme, &machine().await).await);
    let mut later = w.sign_in(&w.acme, "openid").await;
    w.assert_live("issued later", &w.acme, &mut later).await;

    // Other fields leave it alone; `0` lifts it. Nothing was revoked.
    w.ok(
        "rename",
        w.kc.put(w.realm(""))
            .json(&json!({ "displayName": "Acme" })),
    )
    .await;
    assert_eq!(not_before().await, at);
    w.ok("lift notBefore", set(json!(0))).await;
    assert_eq!(not_before().await, 0);
    w.assert_live("lifted", &w.acme, &mut offline).await;
    w.assert_live("lifted", &w.acme, &mut online).await;
    assert!(w.active(&w.acme, &service).await);

    // A time to come refuses what is issued until then, but not whoever sets
    // it back from another realm.
    w.ok("notBefore ahead", set(json!(now() + 3600))).await;
    assert!(!w.active(&w.acme, &machine().await).await);
    w.ok("lift notBefore", set(json!(0))).await;
    w.assert_live("lifted", &w.acme, &mut online).await;

    // Signing everyone out sets it to now, and revokes what it can.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let before = now();
    w.ok("logout-all", w.kc.post(w.realm("/logout-all"))).await;
    let set_to = not_before().await.as_i64().unwrap();
    assert!((before..=now()).contains(&set_to), "{set_to}");
    assert_eq!(info().await, set_to);
    w.assert_ended("logout-all", &w.acme, &offline).await;
    w.assert_ended("logout-all", &w.acme, &online).await;
    assert!(!w.active(&w.acme, &service).await);
    assert_eq!(call(bob.get(&me)).await.0, 401);
    w.assert_live("another realm", &w.globex, &mut elsewhere)
        .await;
    w.ok("lift notBefore", set(json!(0))).await;
    w.assert_ended("logout-all, lifted", &w.acme, &offline)
        .await;
    w.assert_ended("logout-all, lifted", &w.acme, &online).await;
    w.db.cleanup().await;
}

impl World {
    /// The events of `kind` in `org`, newest first.
    async fn events(&self, org: &Org, kind: &str) -> Vec<Value> {
        let page = self
            .ok(
                "audit events",
                org.owner.api.get(self.app.url(&format!(
                    "/organizations/current/audit-events?limit=200&eventType={kind}"
                ))),
            )
            .await;
        page["events"].as_array().unwrap().clone()
    }

    /// The one event of `kind` in Acme, by `actor` about `target`.
    async fn one_event(&self, kind: &str, actor: &str, target: Option<&str>) -> Value {
        let events = self.events(&self.acme, kind).await;
        assert_eq!(events.len(), 1, "{kind}: {events:?}");
        let event = &events[0];
        assert_eq!(event["actorUserId"], actor, "{kind}");
        assert_eq!(event["targetUserId"], json!(target), "{kind}");
        assert!(event["ip"].is_string(), "{kind}");
        event["metadata"].clone()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn native_administration_is_audited() {
    let Some(w) = world("revocation_audit_native").await else {
        return;
    };
    let (ada, ops) = (&w.acme.owner.api, &w.ops.api);
    let (ada_id, ops_id) = (w.acme.owner.user_id.as_str(), w.ops.user_id.as_str());
    let bob = Some(w.bob.as_str());
    let org = &w.acme.owner.org;
    let url = |path: &str| w.app.url(path);
    let current = |path: &str| w.app.url(&format!("/organizations/current{path}"));
    let admin = |path: &str| w.app.url(&format!("/admin/organizations/{org}{path}"));

    // Members.
    w.ok(
        "role",
        ada.patch(current(&format!("/members/{}", w.bob)))
            .json(&json!({ "role": "viewer" })),
    )
    .await;
    assert_eq!(
        w.one_event("member_role_changed", ada_id, bob).await,
        json!({ "from": "member", "to": "viewer" })
    );
    let (browser, _) = login_to_acme(&w, "bob@example.com").await;
    w.ok(
        "own sessions",
        browser.post(url("/auth/sessions/revoke-others")),
    )
    .await;
    let own = w.one_event("session_revoked", &w.bob, bob).await;
    assert_eq!(
        own,
        json!({ "count": 2 }),
        "the sessions of the invitations"
    );
    let sessions = w
        .ok(
            "sessions",
            ada.get(admin(&format!("/sessions?userId={}", w.bob))),
        )
        .await;
    let reference = sessions[0]["sessionRef"].as_str().unwrap();
    w.ok("end", ada.delete(admin(&format!("/sessions/{reference}"))))
        .await;
    let ended = &w.events(&w.acme, "session_revoked").await[0];
    assert_eq!(ended["actorUserId"], ada_id);
    assert_eq!(ended["targetUserId"], w.bob.as_str());
    assert_eq!(ended["metadata"], json!({ "reference": reference }));
    for (action, kind) in [
        ("/sign-out", "member_signed_out"),
        ("/suspend", "member_suspended"),
        ("/reactivate", "member_reactivated"),
    ] {
        w.ok(kind, ada.post(w.native(action))).await;
        w.one_event(kind, ada_id, bob).await;
    }

    // Invitations and API keys.
    let invited = w.events(&w.acme, "invitation_created").await;
    assert_eq!(invited.len(), 1, "bob's");
    assert_eq!(invited[0]["metadata"]["role"], "member");
    let accepted = w.one_event("invitation_accepted", &w.bob, bob).await;
    assert_eq!(
        accepted["invitationId"],
        invited[0]["metadata"]["invitationId"]
    );
    let invitation = w
        .ok(
            "invite",
            ada.post(current("/invitations"))
                .json(&json!({ "email": "cy@example.com", "role": "viewer" })),
        )
        .await;
    let id = invitation["invitation"]["invitationId"].as_str().unwrap();
    w.ok("revoke", ada.delete(current(&format!("/invitations/{id}"))))
        .await;
    assert_eq!(
        w.one_event("invitation_revoked", ada_id, None).await,
        json!({ "invitationId": id })
    );
    let key = w
        .ok(
            "key",
            ada.post(current("/api-keys"))
                .json(&json!({ "name": "ci" })),
        )
        .await;
    let id = key["apiKey"]["keyId"].as_str().unwrap();
    let created = w.one_event("api_key_created", ada_id, None).await;
    assert_eq!(created["credentialId"], id);
    assert_eq!(created["name"], "ci");
    w.ok(
        "settings",
        ada.put(current(&format!("/api-keys/{id}/token-settings")))
            .json(&json!({ "dpopBoundAccessTokens": true })),
    )
    .await;
    w.one_event("api_key_updated", ada_id, None).await;
    w.ok("revoke", ada.delete(current(&format!("/api-keys/{id}"))))
        .await;
    assert_eq!(
        w.one_event("api_key_revoked", ada_id, None).await,
        json!({ "credentialId": id })
    );

    // Clients and resources.
    let minted = w
        .ok(
            "mint",
            ada.post(admin("/initial-access-tokens")).json(&json!({})),
        )
        .await;
    let created = w
        .one_event("initial_access_token_created", ada_id, None)
        .await;
    let id = created["credentialId"].as_str().unwrap().to_string();
    w.ok(
        "revoke",
        ada.delete(admin(&format!("/initial-access-tokens/{id}"))),
    )
    .await;
    w.one_event("initial_access_token_revoked", ada_id, None)
        .await;
    set_policy(
        &w.app,
        &w.ops,
        &w.acme.client_id,
        json!({ "requirePkce": true }),
    )
    .await;
    assert_eq!(
        w.one_event("client_policy_updated", ops_id, None).await,
        json!({ "clientId": w.acme.client_id })
    );
    let resource = json!({ "resource": "https://api.example.test", "name": "API" });
    w.ok("resource", ada.post(current("/resources")).json(&resource))
        .await;
    assert_eq!(
        w.one_event("resource_created", ada_id, None).await,
        json!({ "resource": "https://api.example.test" })
    );
    w.ok(
        "resource",
        ada.delete(current("/resources?resource=https://api.example.test")),
    )
    .await;
    w.one_event("resource_deleted", ada_id, None).await;

    // The organization and its settings.
    w.ok(
        "rename",
        ada.patch(current("")).json(&json!({ "name": "Acme Inc" })),
    )
    .await;
    let updated = &w.events(&w.acme, "organization_updated").await[0]["metadata"];
    assert_eq!(*updated, json!({ "changes": ["name"] }));
    w.ok(
        "settings",
        ops.put(admin("/settings"))
            .json(&json!({ "accessTokenTtlSeconds": 120 })),
    )
    .await;
    assert_eq!(
        w.one_event("settings_updated", ops_id, None).await,
        json!({})
    );
    w.ok(
        "stylesheet",
        ada.put(url(&format!("/admin/ui/{org}/css")))
            .body("main { color: teal; }"),
    )
    .await;
    assert_eq!(
        w.one_event("appearance_updated", ada_id, None).await,
        json!({ "part": "stylesheet", "action": "updated", "version": 1 })
    );
    for (action, kind) in [
        ("/suspend", "organization_suspended"),
        ("/reactivate", "organization_reactivated"),
    ] {
        w.ok(kind, ops.post(admin(action))).await;
    }
    // That signed Ada out too.
    let (ada, _) = login_to_acme(&w, "ada@example.com").await;
    let events = w
        .ok("audit events", ada.get(current("/audit-events?limit=200")))
        .await;
    let text = events.to_string();
    for kind in ["organization_suspended", "organization_reactivated"] {
        assert!(text.contains(kind), "{kind}");
    }
    // Nothing in the log is a credential.
    let token = minted["token"].as_str().unwrap();
    for secret in [
        key["key"].as_str().unwrap(),
        token,
        invitation["token"].as_str().unwrap(),
    ] {
        assert!(!text.contains(secret));
    }
    w.ok("remove", ada.delete(w.native(""))).await;
    let removed = w
        .ok(
            "events",
            ada.get(current("/audit-events?eventType=member_removed")),
        )
        .await;
    assert_eq!(removed["events"][0]["targetUserId"], w.bob.as_str());

    // The deployment's: of no organization, so on nobody's list there.
    let deployment = |kind: &'static str| {
        let audit = w.app.state.storage().audit.clone();
        async move {
            use hekatekey_identity::audit::{AuditEventType, AuditQuery};
            let query = AuditQuery {
                event_type: AuditEventType::parse(kind),
                ..Default::default()
            };
            audit.list(&query).await.unwrap().events
        }
    };
    let user = |action: &str| url(&format!("/admin/users/{}/{action}", w.bob));
    w.ok("disable", ops.post(user("disable"))).await;
    w.ok("enable", ops.post(user("enable"))).await;
    w.ok(
        "profile",
        ops.put(user("profile")).json(&json!({ "nickname": "Bo" })),
    )
    .await;
    w.ok("rotate", ops.post(url("/auth/signing-keys/rotate")))
        .await;
    let settings = w.ok("settings", ops.get(url("/admin/settings"))).await;
    w.ok(
        "settings",
        ops.put(url("/admin/settings")).json(&settings["settings"]),
    )
    .await;
    for kind in [
        "user_disabled",
        "user_enabled",
        "user_updated",
        "signing_keys_rotated",
        "settings_updated",
    ] {
        let events = deployment(kind).await;
        let event = events
            .iter()
            .find(|e| e.org_id.is_none())
            .unwrap_or_else(|| panic!("{kind}: {events:?}"));
        assert_eq!(event.actor_user_id.unwrap().to_string(), ops_id, "{kind}");
    }
    w.db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn keycloak_administration_is_audited_and_listed_as_admin_events() {
    let Some(w) = world("revocation_audit_keycloak").await else {
        return;
    };
    let kc = &w.kc;
    let bob = format!("users/{}", w.bob);
    let created = |label: &'static str, path: &str, body: Value| {
        let request = kc.post(w.realm(path)).json(&body);
        async move {
            let (status, headers, body) = call(request).await;
            assert_eq!(status, 201, "{label}: {body}");
            let location = headers["location"].to_str().unwrap().to_string();
            location.rsplit('/').next().unwrap().to_string()
        }
    };
    let mut expected: Vec<(&str, &str, String)> = Vec::new();

    // Group membership.
    let group = created("group", "/groups", json!({ "name": "staff" })).await;
    let membership = w.realm(&format!("/{bob}/groups/{group}"));
    w.ok("join", kc.put(&membership)).await;
    w.ok("leave", kc.delete(&membership)).await;
    for operation in ["CREATE", "DELETE"] {
        expected.push((
            operation,
            "GROUP_MEMBERSHIP",
            format!("{bob}/groups/{group}"),
        ));
    }

    // Roles, their composites and their mappings.
    for name in ["auditor", "reader"] {
        created("role", "/roles", json!({ "name": name })).await;
        expected.push(("CREATE", "REALM_ROLE", format!("roles/{name}")));
    }
    let reader = json!([w.ok("role", kc.get(w.realm("/roles/reader"))).await]);
    w.ok(
        "role",
        kc.put(w.realm("/roles/auditor"))
            .json(&json!({ "name": "auditor", "description": "Reads everything" })),
    )
    .await;
    expected.push(("UPDATE", "REALM_ROLE", "roles/auditor".into()));
    let composites = w.realm("/roles/auditor/composites");
    w.ok("composites", kc.post(&composites).json(&reader)).await;
    w.ok("composites", kc.delete(&composites).json(&reader))
        .await;
    for operation in ["CREATE", "DELETE"] {
        expected.push((operation, "REALM_ROLE", "roles/auditor/composites".into()));
    }
    for holder in [bob.clone(), format!("groups/{group}")] {
        let mappings = w.realm(&format!("/{holder}/role-mappings/realm"));
        w.ok("map", kc.post(&mappings).json(&reader)).await;
        w.ok("unmap", kc.delete(&mappings).json(&reader)).await;
        for operation in ["CREATE", "DELETE"] {
            expected.push((
                operation,
                "REALM_ROLE_MAPPING",
                format!("{holder}/role-mappings/realm"),
            ));
        }
    }
    let clients = w.ok("clients", kc.get(w.realm("/clients"))).await;
    let client = clients
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "Reports App")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    created(
        "client role",
        &format!("/clients/{client}/roles"),
        json!({ "name": "editor" }),
    )
    .await;
    expected.push((
        "CREATE",
        "CLIENT_ROLE",
        format!("clients/{client}/roles/editor"),
    ));
    let editor = json!([w
        .ok(
            "role",
            kc.get(w.realm(&format!("/clients/{client}/roles/editor")))
        )
        .await]);
    let mappings = format!("{bob}/role-mappings/clients/{client}");
    w.ok(
        "map",
        kc.post(w.realm(&format!("/{mappings}"))).json(&editor),
    )
    .await;
    expected.push(("CREATE", "CLIENT_ROLE_MAPPING", mappings));
    w.ok("role", kc.delete(w.realm("/roles/reader"))).await;
    expected.push(("DELETE", "REALM_ROLE", "roles/reader".into()));
    w.ok("group", kc.delete(w.realm(&format!("/groups/{group}"))))
        .await;

    // Client scopes.
    let scope = created(
        "scope",
        "/client-scopes",
        json!({ "name": "billing", "protocol": "openid-connect" }),
    )
    .await;
    let scope_path = format!("client-scopes/{scope}");
    expected.push(("CREATE", "CLIENT_SCOPE", scope_path.clone()));
    w.ok(
        "scope",
        kc.put(w.realm(&format!("/{scope_path}"))).json(
            &json!({ "name": "billing", "protocol": "openid-connect", "description": "Bills" }),
        ),
    )
    .await;
    expected.push(("UPDATE", "CLIENT_SCOPE", scope_path.clone()));
    for (kind, path) in [
        (
            "CLIENT_SCOPE",
            format!("default-optional-client-scopes/{scope}"),
        ),
        (
            "CLIENT_SCOPE_CLIENT_MAPPING",
            format!("clients/{client}/default-client-scopes/{scope}"),
        ),
    ] {
        w.ok("assign", kc.put(w.realm(&format!("/{path}")))).await;
        w.ok("unassign", kc.delete(w.realm(&format!("/{path}"))))
            .await;
        expected.push(("CREATE", kind, path.clone()));
        expected.push(("DELETE", kind, path));
    }
    w.ok("scope", kc.delete(w.realm(&format!("/{scope_path}"))))
        .await;
    expected.push(("DELETE", "CLIENT_SCOPE", scope_path));

    // The realm.
    w.ok(
        "realm",
        kc.put(w.realm("")).json(&json!({ "loginTheme": "acme" })),
    )
    .await;
    let changed = &w.events(&w.acme, "organization_updated").await[0];
    assert_eq!(changed["metadata"], json!({ "changes": ["loginTheme"] }));
    assert_eq!(changed["actorUserId"], w.ops.user_id.as_str());
    let profile = w.ok("profile", kc.get(w.realm("/users/profile"))).await;
    w.ok("profile", kc.put(w.realm("/users/profile")).json(&profile))
        .await;
    expected.push(("UPDATE", "USER_PROFILE", "users/profile".into()));

    // The user: lockout, sessions, credentials, sign-out.
    let lockout = format!("attack-detection/brute-force/{bob}");
    w.ok("lockout", kc.delete(w.realm(&format!("/{lockout}"))))
        .await;
    expected.push(("DELETE", "USER_LOGIN_FAILURE", lockout));
    let sessions = w
        .ok("sessions", kc.get(w.realm(&format!("/{bob}/sessions"))))
        .await;
    let session = format!("sessions/{}", sessions[0]["id"].as_str().unwrap());
    w.ok("session", kc.delete(w.realm(&format!("/{session}"))))
        .await;
    expected.push(("DELETE", "USER_SESSION", session));
    w.ok("logout", kc.post(w.realm(&format!("/{bob}/logout"))))
        .await;
    expected.push(("ACTION", "USER", format!("{bob}/logout")));
    w.ok("logout-all", kc.post(w.realm("/logout-all"))).await;
    expected.push(("ACTION", "REALM", "logout-all".into()));

    let listed = w
        .ok("admin events", kc.get(w.realm("/admin-events?max=1000")))
        .await;
    let listed = listed.as_array().unwrap();
    for (operation, resource, path) in expected {
        let found: Vec<_> = listed
            .iter()
            .filter(|e| {
                e["operationType"] == operation
                    && e["resourceType"] == resource
                    && e["resourcePath"] == path.as_str()
            })
            .collect();
        assert_eq!(found.len(), 1, "{operation} {resource} {path}: {listed:#?}");
        assert_eq!(found[0]["authDetails"]["userId"], w.ops.user_id.as_str());
        assert!(found[0]["authDetails"]["ipAddress"].is_string());
    }
    let realm: Vec<_> = listed
        .iter()
        .filter(|e| e["resourceType"] == "REALM" && e["operationType"] == "UPDATE")
        .collect();
    assert!(!realm.is_empty());
    assert!(realm.iter().all(|e| e.get("resourcePath").is_none()));
    w.db.cleanup().await;
}
