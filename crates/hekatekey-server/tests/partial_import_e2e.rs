//! `POST /admin/realms/{realm}/partialImport` and `/partial-export`: items
//! into a realm that is there, all of them or none, and out of it.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_identity::agent::{DelegationScope, NewAgent};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::keycloak_import::otp_from_keycloak;
use hekatekey_identity::keycloak_storage::RoleHolder;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_server::testing::oidc::{signup, Browser};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use hekatekey_server::testing::{serve, Stored as _};
use hekatekey_server::HekatekeyState;
use reqwest::Method;
use serde_json::{json, Map, Value};
use uuid::Uuid;

const PASSWORD: &str = "a long enough password";

struct Admin<'w> {
    world: &'w World,
    api: reqwest::Client,
}

impl<'w> Admin<'w> {
    /// Whoever `browser` is signed in as.
    async fn of(world: &'w World, browser: &reqwest::Client) -> Self {
        let token = send(browser.post(world.app.url("/auth/token"))).await;
        let api = bearer(token.body["access_token"].as_str().unwrap());
        Admin { world, api }
    }

    async fn send(&self, method: Method, path: &str, body: &Value) -> Resp {
        let url = self.world.app.url(&format!("/admin/realms{path}"));
        send(self.api.request(method, url).json(body)).await
    }

    async fn import(&self, body: &Value) -> Resp {
        self.send(Method::POST, "/acme/partialImport", body).await
    }

    async fn imported(&self, body: &Value) -> Value {
        let done = self.import(body).await;
        assert_eq!(done.status, 200, "{}", done.text);
        done.body
    }

    async fn read(&self, path: &str) -> Value {
        let read = self.send(Method::GET, path, &Value::Null).await;
        assert_eq!(read.status, 200, "{path}: {}", read.text);
        read.body
    }

    /// The one item of `path` whose `field` is `value`.
    async fn find(&self, path: &str, field: &str, value: &str) -> Value {
        let items = self.read(path).await;
        let mut items = items.as_array().unwrap().iter();
        let found = items.find(|item| item[field] == value);
        found
            .unwrap_or_else(|| panic!("no {value} in {path}"))
            .clone()
    }

    async fn export(&self, realm: &str) -> Value {
        let path = format!("/{realm}/partial-export?exportClients=true&exportGroupsAndRoles=true");
        let export = self.send(Method::POST, &path, &Value::Null).await;
        assert_eq!(export.status, 200, "{}", export.text);
        export.body
    }

    /// The names of the realm roles `user` holds.
    async fn roles_of(&self, user: &str) -> Vec<String> {
        let user = self.find("/acme/users", "username", user).await;
        let id = user["id"].as_str().unwrap();
        let path = format!("/acme/users/{id}/role-mappings/realm");
        let roles = self.read(&path).await;
        let roles = roles.as_array().unwrap().iter();
        roles
            .map(|role| role["name"].as_str().unwrap().to_string())
            .collect()
    }
}

/// One of each kind, `about` in what can be told apart.
fn items(about: &str) -> Value {
    json!({
        "clients": [{ "clientId": "shop", "name": about, "serviceAccountsEnabled": true,
            "redirectUris": ["https://shop.example.test/cb"], "secret": "a-secret-of-the-shop" }],
        "roles": {
            "realm": [{ "name": "baker", "description": about }],
            "client": { "shop": [{ "name": "seller", "description": about }] }
        },
        "identityProviders": [{ "alias": "hub", "providerId": "oidc", "enabled": true,
            "displayName": about, "config": { "clientId": "acme", "clientSecret": "hub-secret",
                "issuer": "https://hub.test", "authorizationUrl": "https://hub.test/auth",
                "tokenUrl": "https://hub.test/token", "jwksUrl": "https://hub.test/keys",
                "useJwksUrl": "true" } }],
        "groups": [{ "name": "staff", "path": "/staff", "attributes": { "about": [about] },
            "realmRoles": ["baker"], "subGroups": [{ "name": "night", "path": "/staff/night" }] }],
        "users": [{ "username": "ada", "email": "ada@example.test", "enabled": true,
            "firstName": about, "groups": ["/staff/night"], "realmRoles": ["baker"],
            "clientRoles": { "shop": ["seller"] },
            "credentials": [{ "type": "password", "value": PASSWORD }] }]
    })
}

fn with(policy: &str, mut items: Value) -> Value {
    items["ifResourceExists"] = json!(policy);
    items
}

/// What an answer says of its items, in a few words.
fn results(answer: &Value) -> Vec<String> {
    let results = answer["results"].as_array().unwrap().iter();
    results
        .map(|item| {
            assert!(item["id"].is_string(), "{item}");
            let [action, kind, name] =
                ["action", "resourceType", "resourceName"].map(|f| item[f].as_str().unwrap());
            format!("{action} {kind} {name}")
        })
        .collect()
}

/// `path` of everything `items` makes, and the field that tells `about`.
async fn about(admin: &Admin<'_>) -> Vec<Value> {
    let shop = admin.find("/acme/clients", "clientId", "shop").await;
    let seller = format!(
        "/acme/clients/{}/roles/seller",
        shop["id"].as_str().unwrap()
    );
    vec![
        shop["name"].clone(),
        admin.read("/acme/roles/baker").await["description"].clone(),
        admin.read(&seller).await["description"].clone(),
        admin.read("/acme/identity-provider/instances/hub").await["displayName"].clone(),
        admin.read("/acme/group-by-path/staff").await["attributes"]["about"][0].clone(),
        admin.find("/acme/users", "username", "ada").await["firstName"].clone(),
    ]
}

/// The account of a member of `acme`, and `acme`.
async fn account(world: &World, username: &str) -> (Uuid, Uuid) {
    let storage = world.db.storage();
    let realm = storage.oidc.organization_by_slug("acme").await.unwrap();
    let org_id = realm.unwrap().0;
    let found = storage
        .scim
        .member_named(org_id, username, false)
        .await
        .unwrap();
    (found.unwrap(), org_id)
}

/// The Hekatekey id of a client of `acme`.
async fn client_id(world: &World, name: &str) -> String {
    let storage = world.db.storage();
    let realm = storage.oidc.organization_by_slug("acme").await.unwrap();
    let keycloak = storage.keycloak.unwrap();
    let found = keycloak.hekatekey_client_id(realm.unwrap().0, name).await;
    found.unwrap().unwrap()
}

async fn signs_in(world: &World, email: &str, password: &str) -> Option<reqwest::Client> {
    let browser = reqwest::Client::builder().cookie_store(true).build();
    let browser = browser.unwrap();
    let who = json!({ "email": email, "password": password });
    let answer = send(browser.post(world.app.url("/auth/login")).json(&who)).await;
    (answer.status == 200).then_some(browser)
}

#[tokio::test(flavor = "multi_thread")]
async fn items_are_added_skipped_or_replaced() {
    let Some(world) = world("pi_policies").await else {
        return;
    };
    let admin = Admin::of(&world, &world.owner.api).await;
    let names = [
        "CLIENT shop",
        "REALM_ROLE baker",
        "CLIENT_ROLE shop-->seller",
        "IDP hub",
        "GROUP staff",
        "USER ada",
    ];
    let all = |action: &str| names.map(|name| format!("{action} {name}")).to_vec();

    // FAIL is Keycloak's default.
    let added = admin.imported(&items("one")).await;
    assert_eq!(results(&added), all("ADDED"));
    assert_eq!((&added["added"], &added["skipped"]), (&json!(6), &json!(0)));
    assert_eq!(about(&admin).await, vec!["one"; 6]);
    assert!(signs_in(&world, "ada@example.test", PASSWORD)
        .await
        .is_some());
    let ada = admin.find("/acme/users", "username", "ada").await;
    let id_of = |answer: &Value, kind: &str| {
        let mut results = answer["results"].as_array().unwrap().iter();
        results.find(|r| r["resourceType"] == kind).unwrap()["id"].clone()
    };
    assert_eq!(id_of(&added, "USER"), ada["id"]);

    let before = world.db.realm_records().await;
    let refused = admin.import(&with("FAIL", items("two"))).await;
    assert_eq!(refused.status, 409, "{}", refused.text);
    for named in [
        "Client id 'shop' already exists",
        "Realm role 'baker' already exists.",
        "Client role 'seller' for client 'shop' already exists.",
        "Identity Provider 'hub' already exists.",
        "Group '/staff' already exists",
        "User with user name ada already exists.",
    ] {
        let said = refused.body["errorMessage"].as_str().unwrap();
        assert!(said.contains(named), "{said}");
    }
    assert_eq!(world.db.realm_records().await, before);

    let skipped = admin.imported(&with("SKIP", items("two"))).await;
    assert_eq!(results(&skipped), all("SKIPPED"));
    assert_eq!(id_of(&skipped, "USER"), ada["id"]);
    assert_eq!(world.db.realm_records().await, before);

    // Someone else's hold on what is replaced goes with it, as in Keycloak.
    let bia = json!({ "users": [{ "username": "bia", "enabled": true, "groups": ["/staff"],
        "realmRoles": ["baker"] }] });
    admin.imported(&bia).await;
    let mut two = items("two");
    two["users"][0]["id"] = ada["id"].clone();
    let replaced = admin.imported(&with("OVERWRITE", two)).await;
    assert_eq!(results(&replaced), all("OVERWRITTEN"));
    assert_eq!(about(&admin).await, vec!["two"; 6]);
    assert_eq!(id_of(&replaced, "USER"), ada["id"]);
    assert!(admin.roles_of("ada").await.contains(&"baker".to_string()));
    assert!(!admin.roles_of("bia").await.contains(&"baker".to_string()));
    assert!(signs_in(&world, "ada@example.test", PASSWORD)
        .await
        .is_some());

    // The admin events are those of the items.
    let events = admin.read("/acme/admin-events?max=200").await;
    let events: Vec<String> = events
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            format!(
                "{} {} {}",
                e["operationType"], e["resourceType"], e["resourcePath"]
            )
            .replace('"', "")
        })
        .collect();
    let user = format!("users/{}", ada["id"].as_str().unwrap());
    for event in [
        format!("CREATE USER {user}"),
        format!("UPDATE USER {user}"),
        "UPDATE REALM_ROLE roles/baker".to_string(),
        "UPDATE IDENTITY_PROVIDER identity-provider/instances/hub".to_string(),
    ] {
        assert!(events.contains(&event), "{event}: {events:?}");
    }
    world.done().await;
}

/// What a replaced client had goes with it, though the new one has its id.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_client_starts_anew() {
    let Some(world) = world("pi_client").await else {
        return;
    };
    let admin = Admin::of(&world, &world.owner.api).await;
    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid offline_access").await;
    let tokens = world.refresh(&tokens).await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    let web_id = client_id(&world, "web").await;
    let logout = world.db.storage().logout;
    let sessions = world.sessions().await;
    let mut signed_in = Vec::new();
    for session in &sessions {
        let clients = logout.clients_of_session(session.session_id).await;
        if clients.unwrap().contains(&web_id) {
            signed_in.push(session.session_id);
        }
    }
    assert!(!signed_in.is_empty());
    let web = json!({ "clients": [{ "clientId": "web", "secret": "web-secret",
        "redirectUris": [REDIRECT] }] });
    admin.imported(&with("OVERWRITE", web)).await;
    let refreshed = world.refresh(&tokens.body).await;
    assert_eq!(refreshed.status, 400, "{}", refreshed.text);
    assert_eq!(client_id(&world, "web").await, web_id);
    for session_id in signed_in {
        let clients = logout.clients_of_session(session_id).await.unwrap();
        assert!(!clients.contains(&web_id));
    }
    let web = admin.find("/acme/clients", "clientId", "web").await;
    assert_eq!(web["attributes"]["acme.owner"], Value::Null);
    world.done().await;
}

/// The seed of a TOTP device is stored sealed, its codes sign in, and a server
/// that has not its keys yet imports nothing.
#[tokio::test(flavor = "multi_thread")]
async fn one_time_codes_go_on_working_and_their_seeds_are_sealed() {
    let Some(world) = world("pi_seeds").await else {
        return;
    };
    let admin = Admin::of(&world, &world.owner.api).await;
    let export = include_str!("../../hekatekey-postgres/tests/fixtures/keycloak/acme-realm.json");
    let export: Value = serde_json::from_str(export).unwrap();
    let mut users = export["users"].as_array().unwrap().iter();
    let dave = users.find(|user| user["username"] == "dave").unwrap();
    let held = &dave["credentials"];
    let body = with(
        "FAIL",
        json!({ "users": [{ "username": "dave", "enabled": true, "email": dave["email"],
            "credentials": held }] }),
    );

    let state = HekatekeyState::with_storage(world.db.storage());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let sealed = serve(state, listener, base);
    let before = world.db.realm_records().await;
    let path = sealed.url("/admin/realms/acme/partialImport");
    let refused = send(admin.api.post(path).json(&body)).await;
    assert_eq!(refused.status, 503, "{}", refused.text);
    assert_eq!(world.db.realm_records().await, before);

    admin.imported(&body).await;
    let mut held = held.as_array().unwrap().clone();
    held.retain(|credential| credential["type"] == "otp");
    let seed = serde_json::from_value(held.remove(0)).unwrap();
    let seed = otp_from_keycloak(&seed).unwrap().secret_base32;
    assert!(!world.db.holds_text(seed.as_str()).await);

    let browser = reqwest::Client::new();
    let post = |path: &str, body: Value| send(browser.post(world.app.url(path)).json(&body));
    let who = json!({ "email": dave["email"], "password": "Dave-Totp-Passw0rd!" });
    let asked = post("/auth/login", who).await;
    assert_eq!(asked.status, 202, "{}", asked.text);
    let code = generate_current_totp_code(&seed, chrono::Utc::now()).unwrap();
    let code = json!({ "challengeToken": asked.body["challengeToken"], "code": code });
    let done = post("/auth/mfa/verify", code).await;
    assert_eq!(done.status, 200, "{}", done.text);
    world.done().await;
}

type Refusal = (u16, &'static str, fn(&mut Value));

/// One item refused, by the rules or by the writer, and all stays as it was.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_with_one_item_refused_changes_nothing() {
    let Some(world) = world("pi_refused").await else {
        return;
    };
    let admin = Admin::of(&world, &world.owner.api).await;
    admin.imported(&items("one")).await;
    // An account of another realm, who is a member of this one too.
    let other = signup(&world.app, "carl@example.test", "Other").await;
    let storage = world.db.storage();
    let (ada, acme) = account(&world, "ada").await;
    let carl = other.user_id.parse().unwrap();
    let joined = storage
        .orgs
        .add_member(acme, carl, Role::Member, MemberStatus::Active);
    joined.await.unwrap();
    let before = world.db.realm_records().await;
    let refusals: [Refusal; 15] = [
        (400, "ifResourceExists", |body| {
            body["ifResourceExists"] = json!("REPLACE");
        }),
        (400, "identityProviderMappers", |body| {
            body["identityProviderMappers"] = json!([{ "name": "x" }]);
        }),
        (501, "roles owner: a membership role", |body| {
            body["roles"]["realm"] = json!([{ "name": "owner" }]);
        }),
        (400, "clients shop: Invalid protocol mapper", |body| {
            body["clients"][0]["protocolMappers"] = json!([{ "name": "x" }]);
        }),
        (400, "roles of nowhere", |body| {
            body["roles"]["client"]["nowhere"] = json!([{ "name": "x" }]);
        }),
        (400, "users ada: no group /nowhere", |body| {
            body["users"][0]["groups"] = json!(["/nowhere"]);
        }),
        (400, "users ada", |body| {
            body["users"][0]["credentials"][0]["value"] = json!("short");
        }),
        (
            501,
            "users service-account-shop: a service account",
            |body| {
                *body = json!({ "users": [{ "username": "service-account-shop",
                "serviceAccountClientId": "shop" }] });
            },
        ),
        (
            501,
            "users service-account-shop: a service account",
            |body| {
                body["clients"] = json!([]);
                body["users"][0]["username"] = json!("service-account-shop");
            },
        ),
        // The rest is found by the writer, with everything before it done.
        (
            409,
            "user:owner@example.com: it cannot be replaced",
            |body| {
                body["users"][0]["username"] = json!("owner@example.com");
            },
        ),
        (
            409,
            "user:carl@example.test: it cannot be replaced",
            |body| {
                body["users"][0]["email"] = json!("carl@example.test");
                body["users"][0]["username"] = json!("carl");
            },
        ),
        (409, "user:ada: it cannot be replaced: its account", |_| {}),
        (409, "user:dora", |body| {
            // Of an account outside this realm.
            body["users"] = json!([{ "username": "dora", "email": "eva@example.test" }]);
        }),
        (409, "user:ada: it cannot be replaced: a platform", |_| {}),
        (409, "client:shop: it belongs to an agent", |_| {}),
    ];
    signup(&world.app, "eva@example.test", "Eva").await;
    let before_eva = world.db.realm_records().await;
    assert_ne!(before, before_eva);
    for (status, named, change) in refusals {
        match named {
            // An operator, whom the platform relies on.
            "user:ada: it cannot be replaced: its account" => {
                storage.admin.grant_platform_admin(ada).await.unwrap();
            }
            "user:ada: it cannot be replaced: a platform" => {
                storage.admin.revoke_platform_admin(ada).await.unwrap();
                storage.admin.set_user_disabled(ada, true).await.unwrap();
            }
            "client:shop: it belongs to an agent" => {
                storage.admin.set_user_disabled(ada, false).await.unwrap();
                let owner = world.owner.user_id.parse().unwrap();
                let agent = storage.agents.create_agent(NewAgent {
                    client_id: client_id(&world, "shop").await,
                    org_id: acme,
                    sponsor_user_id: owner,
                    name: "helper".to_string(),
                    description: String::new(),
                    allowed_scopes: ScopeSet::default(),
                    allowed_resources: Vec::new(),
                    may_act_for: DelegationScope::Sponsor,
                    created_by: owner,
                    expires_at: None,
                });
                agent.await.unwrap();
            }
            _ => {}
        }
        let before = world.db.realm_records().await;
        let mut body = with("OVERWRITE", items("two"));
        change(&mut body);
        if body.get("ifResourceExists").is_none() {
            body["ifResourceExists"] = json!("OVERWRITE");
        }
        let refused = admin.import(&body).await;
        assert_eq!(refused.status, status, "{named}: {}", refused.text);
        let said = refused.body["errorMessage"].as_str().unwrap();
        assert!(said.contains(named), "{named}: {said}");
        for value in ["hub-secret", "a-secret-of-the-shop", PASSWORD, "eva@"] {
            assert!(!said.contains(value), "{said}");
        }
        assert_eq!(world.db.realm_records().await, before, "{named}");
    }
    assert_eq!(about(&admin).await, vec!["one"; 6]);
    drop(other);
    world.done().await;
}

/// Both are for who administers the whole realm, and only there; the ids of
/// a file are a platform operator's to keep.
#[tokio::test(flavor = "multi_thread")]
async fn part_of_the_realm_is_not_enough() {
    let Some(world) = world("pi_access").await else {
        return;
    };
    let operator = Admin::of(&world, &world.owner.api).await;
    let person = |name: &str, role: &str| {
        json!({ "username": name, "email": format!("{name}@example.test"), "enabled": true,
            "clientRoles": { "realm-management": [role] },
            "credentials": [{ "type": "password", "value": PASSWORD }] })
    };
    let id = uuid::Uuid::new_v4();
    let mut mia = person("mia", "manage-realm");
    mia["id"] = json!(id);
    let made = json!({ "users": [mia, person("zoe", "realm-admin")] });
    operator.imported(&made).await;
    let events = world.db.audited(None).await.into_iter();
    let mut imports = events.filter(|event| event.metadata.get("partialImport").is_some());
    let told = imports.next().unwrap().metadata;
    assert_eq!(told["adminGrants"].as_array().unwrap().len(), 2, "{told}");
    let mia = operator.find("/acme/users", "username", "mia").await;
    assert_eq!(mia["id"], json!(id));

    let of = |name: &'static str| {
        let world = &world;
        async move {
            let email = format!("{name}@example.test");
            let browser = signs_in(world, &email, PASSWORD).await.unwrap();
            Admin::of(world, &browser).await
        }
    };
    let role = |id: Option<uuid::Uuid>| {
        json!({ "roles": { "realm": [{ "name": "baker" }] },
            "users": [{ "id": id, "username": "ada" }] })
    };
    let mia = of("mia").await;
    let before = world.db.realm_records().await;
    assert_eq!(mia.import(&role(None)).await.status, 403);
    let export = "/acme/partial-export";
    let refused = mia.send(Method::POST, export, &Value::Null).await;
    assert_eq!(refused.status, 403);
    assert_eq!(world.db.realm_records().await, before);

    let zoe = of("zoe").await;
    let id = uuid::Uuid::new_v4();
    zoe.imported(&role(Some(id))).await;
    let ada = zoe.find("/acme/users", "username", "ada").await;
    assert_ne!(ada["id"], json!(id));
    // Nor in another realm.
    let other = signup(&world.app, "carl@example.test", "Other").await;
    let slug = json!({ "slug": "other" });
    let slug = other
        .api
        .put(world.app.url("/organizations/current/slug"))
        .json(&slug);
    assert_eq!(send(slug).await.status, 200);
    let refused = zoe
        .send(Method::POST, "/other/partialImport", &role(None))
        .await;
    assert!([403, 404].contains(&refused.status), "{}", refused.text);
    world.done().await;
}

/// `realm` without what a new realm gets of its own: ids and dates. The
/// secret of a provider does not come back, so there is none to mask.
fn comparable(value: &Value) -> Value {
    match value {
        Value::Object(members) => {
            let kept = members.iter().filter(|(name, _)| {
                !matches!(
                    name.as_str(),
                    "id" | "internalId"
                        | "containerId"
                        | "createdTimestamp"
                        | "clientSecret"
                        | "client.secret.creation.time"
                )
            });
            let kept: Map<String, Value> = kept
                .map(|(name, value)| (name.clone(), comparable(value)))
                .collect();
            Value::Object(kept)
        }
        Value::Array(items) => {
            let mut items: Vec<Value> = items.iter().map(comparable).collect();
            items.sort_by_key(Value::to_string);
            Value::Array(items)
        }
        Value::String(name) if name.starts_with("default-roles-") => {
            Value::String("default-roles-{realm}".to_string())
        }
        other => other.clone(),
    }
}

/// An export makes a realm whose export is the same, and has no secrets.
#[tokio::test(flavor = "multi_thread")]
async fn an_export_comes_back_the_same() {
    let Some(world) = world("pi_round_trip").await else {
        return;
    };
    let admin = Admin::of(&world, &world.owner.api).await;
    let mut all = items("one");
    all["clients"].as_array_mut().unwrap().push(json!({
        "clientId": "https://wiki.example.test/saml", "protocol": "saml",
        "redirectUris": ["https://wiki.example.test/acs"],
        "attributes": { "saml_assertion_consumer_url_post": "https://wiki.example.test/acs",
            "saml.client.signature": "false" }
    }));
    all["roles"]["realm"].as_array_mut().unwrap().push(json!({
        "name": "chief", "composites": { "realm": ["baker"], "client": { "shop": ["seller"],
            "realm-management": ["view-users"] } }
    }));
    all["users"].as_array_mut().unwrap().push(json!({
        "username": "service-account-shop", "serviceAccountClientId": "shop", "enabled": true,
        "realmRoles": ["baker"], "clientRoles": { "realm-management": ["view-users"] },
        "groups": ["/staff"]
    }));
    let badge = json!({
        "name": "badge", "protocol": "openid-connect",
        "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": { "claim.name": "badge", "claim.value": "7", "jsonType.label": "int",
                    "access.token.claim": "true" }
    });
    all["clients"][0]["protocolMappers"] = json!([badge]);
    all["clients"][0]["fullScopeAllowed"] = json!(false);
    admin.imported(&all).await;
    // The roles in the scope of the client and of a client scope.
    let id = |of: Value| of["id"].as_str().unwrap().to_string();
    let shop = id(admin.find("/acme/clients", "clientId", "shop").await);
    let phone = id(admin.find("/acme/client-scopes", "name", "phone").await);
    let baker = admin.read("/acme/roles/baker").await;
    let seller = format!("/acme/clients/{shop}/roles/seller");
    let seller = admin.read(&seller).await;
    let member = admin.read("/acme/roles/member").await;
    for (path, roles) in [
        (
            format!("clients/{shop}/scope-mappings/realm"),
            json!([baker, member]),
        ),
        (
            format!("client-scopes/{phone}/scope-mappings/clients/{shop}"),
            json!([seller]),
        ),
    ] {
        let path = format!("/acme/{path}");
        let added = admin.send(Method::POST, &path, &roles).await;
        assert_eq!(added.status, 204, "{path}: {}", added.text);
    }
    let export = admin.export("acme").await;
    assert_eq!(
        export["scopeMappings"],
        json!([
            { "clientScope": "offline_access", "roles": ["offline_access"] },
            { "client": "shop", "roles": ["baker", "member"] }
        ])
    );
    assert_eq!(
        export["clientScopeMappings"],
        json!({ "shop": [{ "clientScope": "phone", "roles": ["seller"] }] })
    );
    let mut shown = export["clients"].as_array().unwrap().iter();
    let shown = shown.find(|client| client["clientId"] == "shop").unwrap();
    assert_eq!(shown["protocolMappers"][0]["name"], "badge");
    let text = export.to_string();
    for secret in ["a-secret-of-the-shop", "web-secret", "hub-secret", "ada@"] {
        assert!(!text.contains(secret), "{secret}");
    }
    let users = export["users"].as_array().unwrap();
    assert_eq!(users.len(), 1, "service accounts only");
    assert_eq!(users[0]["groups"], json!(["/staff"]));

    let mut copy = export.clone();
    copy["realm"] = json!("copy");
    let created = admin.send(Method::POST, "", &copy).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let mut again = admin.export("copy").await;
    again["realm"] = json!("acme");
    let (export, again) = (comparable(&export), comparable(&again));
    for (field, value) in export.as_object().unwrap() {
        assert_eq!(&again[field], value, "{field}");
    }
    assert_eq!(again, export);

    // Without them, what is asked for only.
    let path = "/acme/partial-export";
    let least = admin.send(Method::POST, path, &Value::Null).await.body;
    for field in ["clients", "roles", "groups", "users"] {
        assert_eq!(least.get(field), None, "{field}");
    }
    assert!(least["clientScopes"].is_array());

    // And into the realm it is of: all of it is there.
    let skipped = admin.imported(&with("SKIP", export)).await;
    assert_eq!(
        (&skipped["added"], &skipped["overwritten"]),
        (&json!(0), &json!(0))
    );
    world.done().await;
}

/// Overwriting an existing client respects client-level permissions: a limited
/// caller cannot replace a client with administrative scopes, and a caller who
/// is not a platform operator cannot replace a client open to all organizations.
#[tokio::test(flavor = "multi_thread")]
async fn overwrite_respects_client_permissions() {
    let Some(world) = world("pi_client_perm").await else {
        return;
    };
    let operator = Admin::of(&world, &world.owner.api).await;
    let setup = json!({
        "clients": [
            { "clientId": "adm-client", "secret": "adm-secret", "redirectUris": [REDIRECT] },
            { "clientId": "ssf-client", "secret": "ssf-secret", "redirectUris": [REDIRECT] },
            { "clientId": "shared-app", "secret": "shared-secret", "redirectUris": [REDIRECT] }
        ],
        "users": [
            { "username": "zoe", "email": "zoe@example.test", "enabled": true,
              "clientRoles": { "realm-management": ["realm-admin"] },
              "credentials": [{ "type": "password", "value": PASSWORD }] },
            { "username": "orgadmin", "email": "orgadmin@example.test", "enabled": true,
              "credentials": [{ "type": "password", "value": PASSWORD }] }
        ]
    });
    operator.imported(&setup).await;
    // Give `adm-client` an administrative scope and mark `shared-app` cross-organization.
    let storage = world.db.storage();
    for (client, scope) in [("adm-client", "scim"), ("ssf-client", "ssf.manage")] {
        let id = client_id(&world, client).await;
        let found = storage.oauth_clients.get(&id).await.unwrap();
        let mut metadata = found.unwrap().metadata;
        metadata.scope = Some(format!("openid {scope}"));
        let updated = storage.oauth_clients.update_metadata(&id, &metadata);
        updated.await.unwrap();
    }
    let shared = client_id(&world, "shared-app").await;
    let mut policy = storage.oidc.client_policy(&shared).await.unwrap();
    policy.all_organizations = true;
    let updated = storage.oidc.set_client_policy(&shared, &policy, None);
    updated.await.unwrap();
    // Make `orgadmin` a realm owner who is not a platform operator.
    let (orgadmin, acme) = account(&world, "orgadmin").await;
    let owner = storage.orgs.change_member_role(acme, orgadmin, Role::Owner);
    owner.await.unwrap();

    let zoe_browser = signs_in(&world, "zoe@example.test", PASSWORD)
        .await
        .unwrap();
    let zoe = Admin::of(&world, &zoe_browser).await;
    let orgadmin_browser = signs_in(&world, "orgadmin@example.test", PASSWORD)
        .await
        .unwrap();
    let orgadmin = Admin::of(&world, &orgadmin_browser).await;

    let before = world.db.realm_records().await;
    for client in ["adm-client", "ssf-client"] {
        let overwrite = with(
            "OVERWRITE",
            json!({ "clients": [{ "clientId": client, "secret": "new-secret",
                "redirectUris": [REDIRECT] }] }),
        );
        let res = zoe.import(&overwrite).await;
        assert_eq!(res.status, 403, "{client}: {}", res.text);
        assert_eq!(world.db.realm_records().await, before);
    }

    let overwrite_shared = with(
        "OVERWRITE",
        json!({ "clients": [{ "clientId": "shared-app", "secret": "new-secret",
            "redirectUris": [REDIRECT] }] }),
    );
    let res = orgadmin.import(&overwrite_shared).await;
    assert_eq!(res.status, 403, "{}", res.text);
    let res = zoe.import(&overwrite_shared).await;
    assert_eq!(res.status, 403, "{}", res.text);
    assert_eq!(world.db.realm_records().await, before);

    world.done().await;
}

/// Built-in clients (`realm-management`, `broker`) never gain roles from
/// partial import, `broker/read-token` is not granted, and uppercase IdP
/// aliases return their id.
#[tokio::test(flavor = "multi_thread")]
async fn built_in_roles_are_guarded_and_uppercase_idp_alias_returns_id() {
    let Some(world) = world("pi_builtin_idp").await else {
        return;
    };
    let admin = Admin::of(&world, &world.owner.api).await;
    // Seed built-in clients and roles in the realm before taking the snapshot.
    let _ = admin.read("/acme/clients").await;
    let _ = admin.read("/acme/roles").await;

    let before = world.db.realm_records().await;
    let injected = json!({
        "users": [{
            "username": "eve",
            "enabled": true,
            "clientRoles": {
                "realm-management": ["injected"],
                "broker": ["read-token", "injected"]
            }
        }]
    });
    let res = admin.import(&injected).await;
    assert_eq!(res.status, 501, "{}", res.text);
    assert_eq!(world.db.realm_records().await, before);

    let read_token = json!({
        "users": [{
            "username": "eve",
            "enabled": true,
            "clientRoles": { "broker": ["read-token"] }
        }]
    });
    admin.imported(&read_token).await;
    let (eve, acme) = account(&world, "eve").await;
    let keycloak = world.db.storage().keycloak.unwrap();
    let held = keycloak.held_roles(acme, RoleHolder::User(eve)).await;
    let held = held.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].name, "default-roles-acme");

    let upper_idp = json!({
        "identityProviders": [{
            "alias": "CorpIdP",
            "providerId": "oidc",
            "enabled": true,
            "config": {
                "clientId": "acme",
                "clientSecret": "corp-secret",
                "issuer": "https://corp.test",
                "authorizationUrl": "https://corp.test/auth",
                "tokenUrl": "https://corp.test/token",
                "jwksUrl": "https://corp.test/keys",
                "useJwksUrl": "true"
            }
        }]
    });
    let added = admin.imported(&upper_idp).await;
    let item = &added["results"][0];
    assert_eq!(item["resourceType"], "IDP");
    assert_eq!(item["resourceName"], "corpidp");
    assert!(item["id"].is_string(), "{item}");

    world.done().await;
}

/// Overwriting a user (even with the same id), a role, a group, or an identity
/// provider ends sign-ins in progress for the affected accounts.
#[tokio::test(flavor = "multi_thread")]
async fn overwrite_ends_sign_ins_for_replaced_users_links_and_roles() {
    let Some(world) = world("pi_end_sign_ins").await else {
        return;
    };
    let admin = Admin::of(&world, &world.owner.api).await;
    let export = include_str!("../../hekatekey-postgres/tests/fixtures/keycloak/acme-realm.json");
    let export: Value = serde_json::from_str(export).unwrap();
    let dave_src = export["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|user| user["username"] == "dave")
        .unwrap();
    let dave_creds = &dave_src["credentials"];

    let mut setup = items("one");
    setup["users"].as_array_mut().unwrap().extend([
        json!({
            "username": "dave",
            "enabled": true,
            "email": dave_src["email"],
            "credentials": dave_creds,
        }),
        json!({
            "username": "bia",
            "enabled": true,
            "email": "bia@example.test",
            "realmRoles": ["baker"],
            "credentials": [{ "type": "password", "value": PASSWORD }],
        }),
        json!({
            "username": "carl",
            "enabled": true,
            "email": "carl@example.test",
            "credentials": [{ "type": "password", "value": PASSWORD }],
        }),
        json!({
            "username": "eva",
            "enabled": true,
            "email": "eva@example.test",
            "credentials": [{ "type": "password", "value": PASSWORD }],
        }),
    ]);
    admin.imported(&setup).await;

    let dave = admin.find("/acme/users", "username", "dave").await;
    let dave_id: uuid::Uuid = dave["id"].as_str().unwrap().parse().unwrap();
    let bia = admin.find("/acme/users", "username", "bia").await;
    let bia_id: uuid::Uuid = bia["id"].as_str().unwrap().parse().unwrap();
    let carl = admin.find("/acme/users", "username", "carl").await;
    let carl_id: uuid::Uuid = carl["id"].as_str().unwrap().parse().unwrap();
    let eva = admin.find("/acme/users", "username", "eva").await;
    let eva_id: uuid::Uuid = eva["id"].as_str().unwrap().parse().unwrap();

    // Link `carl` to the `hub` identity provider so overwriting `hub` removes the link.
    let storage = world.db.storage();
    let (_, acme) = account(&world, "carl").await;
    let hub = storage.identity_providers.get_by_alias(acme, "hub").await;
    let hub = hub.unwrap().unwrap().version();
    let link = storage
        .broker_identities
        .link(carl_id, acme, hub, "ext-carl", None);
    assert!(link.await.unwrap().is_some());

    // Start a pending MFA sign-in for `dave` before overwriting him with the same id.
    let browser = reqwest::Client::new();
    let post = |path: &str, body: Value| send(browser.post(world.app.url(path)).json(&body));
    let asked = post(
        "/auth/login",
        json!({ "email": dave_src["email"], "password": "Dave-Totp-Passw0rd!" }),
    )
    .await;
    assert_eq!(asked.status, 202, "{}", asked.text);
    let challenge = asked.body["challengeToken"].clone();

    let state = |user_id| {
        let admin = storage.admin.clone();
        async move { admin.access_state(Some(user_id), acme).await.unwrap() }
    };
    let before = state(dave_id).await.read_at;

    // Overwrite `dave` (keeping his UUID and TOTP), role `baker` (held by `bia`),
    // and IdP `hub` (linked to `carl`). Leave `eva` untouched.
    let overwrite = with(
        "OVERWRITE",
        json!({
            "roles": { "realm": [{ "name": "baker", "description": "two" }] },
            "identityProviders": [{
                "alias": "hub",
                "providerId": "oidc",
                "enabled": true,
                "displayName": "two",
                "config": {
                    "clientId": "acme",
                    "clientSecret": "hub-secret-2",
                    "issuer": "https://hub.test",
                    "authorizationUrl": "https://hub.test/auth",
                    "tokenUrl": "https://hub.test/token",
                    "jwksUrl": "https://hub.test/keys",
                    "useJwksUrl": "true"
                }
            }],
            "users": [{
                "id": dave_id,
                "username": "dave",
                "enabled": true,
                "email": dave_src["email"],
                "credentials": dave_creds,
            }]
        }),
    );
    admin.imported(&overwrite).await;

    // The MFA challenge started before `dave` was overwritten cannot finish.
    let mut held = dave_creds.as_array().unwrap().clone();
    held.retain(|credential| credential["type"] == "otp");
    let seed = serde_json::from_value(held.remove(0)).unwrap();
    let seed = otp_from_keycloak(&seed).unwrap().secret_base32;
    let code = generate_current_totp_code(&seed, chrono::Utc::now()).unwrap();
    let finish = post(
        "/auth/mfa/verify",
        json!({ "challengeToken": challenge, "code": code }),
    )
    .await;
    assert_ne!(finish.status, 200, "{}", finish.text);

    // `dave` has account-level `sign_ins_since` set even though his UUID was preserved.
    let dave_since = state(dave_id).await.account_sign_ins_since;
    assert!(dave_since.is_some_and(|t| t >= before), "{dave_since:?}");

    // `bia` (lost role `baker`) and `carl` (lost link to `hub`) have membership
    // `sign_ins_since` set, while unaffected `eva` does not.
    for (uid, expected) in [(bia_id, true), (carl_id, true), (eva_id, false)] {
        let member_since = state(uid).await.sign_ins_since;
        assert_eq!(
            member_since.is_some_and(|t| t >= before),
            expected,
            "user {uid}: {member_since:?}"
        );
    }

    world.done().await;
}
