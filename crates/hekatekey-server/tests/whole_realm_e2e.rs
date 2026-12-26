//! `POST /admin/realms` with a full representation: all of it is created, in
//! what the Admin API reads, or none of it is.
//!
//! `fixtures/keycloak/bakery-realm.json` is an export of Keycloak 26.8.4
//! (`kc.sh export`), without the material of its keys.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::saml::signer;
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

const ADA: &str = "d7279ea3-51ae-4ce2-8770-884108881523";
const BIA: &str = "19f6f7af-ec2e-48f0-9683-5db661a4f406";

/// The export, with what the tests of refusals put back.
fn bakery() -> Value {
    let export = include_str!("fixtures/keycloak/bakery-realm.json");
    let mut realm: Value = serde_json::from_str(export).unwrap();
    client(&mut realm, "shop")["fullScopeAllowed"] = json!(true);
    realm
}

fn client<'a>(realm: &'a mut Value, id: &str) -> &'a mut Value {
    let mut clients = realm["clients"].as_array_mut().unwrap().iter_mut();
    clients.find(|client| client["clientId"] == id).unwrap()
}

struct Admin<'w> {
    world: &'w World,
    api: reqwest::Client,
}

impl<'w> Admin<'w> {
    async fn of(world: &'w World) -> Self {
        let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
        let api = bearer(token.body["access_token"].as_str().unwrap());
        Admin { world, api }
    }

    async fn send(&self, method: Method, path: &str, body: &Value) -> Resp {
        let url = self.world.app.url(&format!("/admin/realms{path}"));
        send(self.api.request(method, url).json(body)).await
    }

    async fn create(&self, realm: &Value) -> Resp {
        self.send(Method::POST, "", realm).await
    }

    async fn read(&self, path: &str) -> Value {
        let read = self
            .send(Method::GET, &format!("/bakery{path}"), &Value::Null)
            .await;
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
}

fn hub() -> Value {
    json!({ "alias": "hub", "providerId": "oidc", "enabled": true, "trustEmail": true,
        "displayName": "Hub", "firstBrokerLoginFlowAlias": "first broker login",
        "config": { "clientId": "bakery", "clientSecret": "hub-secret", "syncMode": "IMPORT",
            "issuer": "https://hub.test", "authorizationUrl": "https://hub.test/auth",
            "tokenUrl": "https://hub.test/token", "jwksUrl": "https://hub.test/keys",
            "useJwksUrl": "true", "validateSignature": "true" } })
}

/// `corp` as Keycloak exports it: the certificate has no PEM armour.
fn corp() -> Value {
    let pem = signer("corp.test").cert_pem().to_string();
    let certificate: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    json!({ "alias": "corp", "providerId": "saml", "enabled": false, "linkOnly": true,
        "config": { "idpEntityId": "https://corp.test", "signingCertificate": certificate,
            "singleSignOnServiceUrl": "https://corp.test/sso", "validateSignature": "true",
            "wantAssertionsSigned": "true", "principalType": "SUBJECT",
            "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" } })
}

/// How many rows there are of everything a realm brings.
async fn rows(world: &World) -> i64 {
    let tables = [
        "organizations",
        "settings",
        "users",
        "memberships",
        "credentials",
        "oauth_clients",
        "saml_service_providers",
        "keycloak_roles",
        "keycloak_client_scopes",
        "keycloak_realms",
        "groups",
        "scim_users",
        "identity_providers",
        "saml_identity_providers",
    ];
    let counts = tables.map(|table| format!("(SELECT count(*) FROM hekatekey_{table})"));
    world
        .number(&format!("SELECT {}", counts.join(" + ")))
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_export_of_keycloak_becomes_a_realm() {
    let Some(world) = world("wr_export").await else {
        return;
    };
    let admin = Admin::of(&world).await;
    let mut export = bakery();
    // One of each kind the export has not.
    let users = export["users"].as_array_mut().unwrap();
    users.push(json!({
        "username": "Caio", "enabled": true, "email": "caio@bakery.example.test",
        "credentials": [{ "type": "password", "value": "a long enough password" }]
    }));
    export["clients"].as_array_mut().unwrap().push(json!({
        "clientId": "https://wiki.example.test/saml", "protocol": "saml",
        "redirectUris": ["https://wiki.example.test/acs"],
        "attributes": { "saml_assertion_consumer_url_post": "https://wiki.example.test/acs",
            "saml.client.signature": "false" }
    }));
    export["clientScopes"].as_array_mut().unwrap().push(json!({
        "name": "oven", "protocol": "openid-connect", "description": "The oven"
    }));
    client(&mut export, "till")["defaultClientScopes"] = json!(["oven", "roles"]);
    client(&mut export, "till")["optionalClientScopes"] = json!([]);
    let created = admin.create(&export).await;
    assert_eq!(created.status, 201, "{}", created.text);

    let realm = admin.read("").await;
    assert_eq!(realm["displayName"], "Bakery");
    assert_eq!(realm["accessTokenLifespan"], 600);
    assert_eq!(realm["passwordPolicy"], "length(8)");
    assert_eq!(realm["attributes"]["cost.center"], "42");

    // Roles, with their attributes and composites.
    let baker = admin.read("/roles/baker").await;
    assert_eq!(baker["description"], "Bakes");
    assert_eq!(baker["attributes"], json!({ "shift": ["night"] }));
    let composites = admin.read("/roles/chief/composites").await;
    let mut names: Vec<&str> = composites
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["baker", "seller"]);

    // Groups, with theirs.
    let staff = admin.read("/group-by-path/staff").await;
    assert_eq!(staff["attributes"], json!({ "floor": ["1"] }));
    assert_eq!(staff["realmRoles"], json!(["baker"]));
    let night = admin.read("/group-by-path/staff/night").await;
    assert_eq!(night["attributes"], json!({ "hours": ["22", "6"] }));
    assert_eq!(night["clientRoles"], json!({ "shop": ["seller"] }));

    // Clients, with what no other field has.
    let shop = admin.find("/clients", "clientId", "shop").await;
    assert_eq!(shop["secret"], "not-a-real-secret-shop");
    assert_eq!(shop["consentRequired"], true);
    assert_eq!(shop["attributes"]["owner.team"], "front");
    assert_eq!(shop["serviceAccountsEnabled"], true);
    let till = admin.find("/clients", "clientId", "till").await;
    assert_eq!(till["publicClient"], true);
    let scopes = format!(
        "/clients/{}/default-client-scopes",
        till["id"].as_str().unwrap()
    );
    let scopes = admin.read(&scopes).await;
    let mut scopes: Vec<_> = scopes
        .as_array()
        .unwrap()
        .iter()
        .map(|s| &s["name"])
        .collect();
    scopes.sort_by_key(|name| name.to_string());
    assert_eq!(scopes, ["oven", "roles"]);
    let wiki = "https://wiki.example.test/saml";
    let wiki = admin.find("/clients", "clientId", wiki).await;
    assert_eq!(wiki["protocol"], "saml");
    let oven = admin.find("/client-scopes", "name", "oven").await;
    assert_eq!(oven["description"], "The oven");

    // Users keep their ids.
    let ada = admin.read(&format!("/users/{ADA}")).await;
    assert_eq!(
        (&ada["username"], &ada["firstName"]),
        (&json!("ada"), &json!("Ada"))
    );
    assert_eq!(
        (&ada["enabled"], &ada["emailVerified"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(ada["attributes"], json!({ "locale": ["pt"] }));
    let groups = admin.read(&format!("/users/{ADA}/groups")).await;
    assert_eq!(groups[0]["path"], "/staff/night");
    let roles = admin
        .read(&format!("/users/{ADA}/role-mappings/realm"))
        .await;
    let roles: Vec<_> = roles
        .as_array()
        .unwrap()
        .iter()
        .map(|r| &r["name"])
        .collect();
    assert!(roles.contains(&&json!("chief")), "{roles:?}");
    assert!(!roles.contains(&&json!("owner")), "{roles:?}");
    let caio = json!({ "email": "caio@bakery.example.test", "password": "a long enough password" });
    let signed_in = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/login"))
            .json(&caio),
    )
    .await;
    assert_eq!(signed_in.status, 200, "{}", signed_in.text);

    // A disabled user is, until enabled here.
    let path = format!("/bakery/users/{BIA}");
    let bia = admin.read(&format!("/users/{BIA}")).await;
    assert_eq!(bia["enabled"], false);
    let enabled = json!({ "enabled": true });
    let enabled = admin.send(Method::PUT, &path, &enabled).await;
    assert_eq!(enabled.status, 204, "{}", enabled.text);
    let bia = admin.read(&format!("/users/{BIA}")).await;
    assert_eq!(bia["enabled"], true);

    // What was left out is in the audit log, by name.
    let told: Value = sqlx::query_scalar(
        "SELECT metadata FROM hekatekey_audit_events WHERE event_type = 'organization_created' \
         ORDER BY event_id DESC LIMIT 1",
    )
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert_eq!((&told["users"], &told["clients"]), (&json!(3), &json!(3)));
    let left_out = told["leftOut"].as_array().unwrap();
    for item in [
        "authenticationFlows",
        "clients.id",
        "users.createdTimestamp",
    ] {
        assert!(left_out.contains(&json!(item)), "{item}: {left_out:?}");
    }
    for secret in [
        "not-a-real-secret-shop",
        "a long enough password",
        "OTeN1hiI",
    ] {
        assert!(!told.to_string().contains(secret));
    }

    // It is there now.
    assert_eq!(admin.create(&bakery()).await.status, 409);
    world.done().await;
}

/// `change` to the export is refused with `status`, naming `named`, and
/// leaves nothing.
type Refusal = (u16, &'static str, fn(&mut Value));

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_with_one_item_refused_is_not_created() {
    let Some(world) = world("wr_refused").await else {
        return;
    };
    let admin = Admin::of(&world).await;
    let before = rows(&world).await;
    let refusals: [Refusal; 19] = [
        (501, "clients shop: fullScopeAllowed", |realm| {
            client(realm, "shop")["fullScopeAllowed"] = json!(false);
        }),
        (501, "identityProviderMappers", |realm| {
            realm["identityProviderMappers"] = json!([{ "name": "x" }]);
        }),
        (
            501,
            "identityProviders hub: config.filteredByClaim",
            |realm| {
                realm["identityProviders"] = json!([hub()]);
                realm["identityProviders"][0]["config"]["filteredByClaim"] = json!("true");
            },
        ),
        (400, "identityProviders corp: x509CertsPem", |realm| {
            realm["identityProviders"] = json!([hub(), { "alias": "corp", "providerId": "saml",
                "config": { "idpEntityId": "https://corp.test",
                    "singleSignOnServiceUrl": "https://corp.test/sso" } }]);
        }),
        (400, "identityProviders hub", |realm| {
            realm["identityProviders"] = json!([hub()]);
            realm["identityProviders"][0]["config"]["tokenUrl"] = json!("ftp://hidden-host.test");
        }),
        (409, "identityProviders HUB: named twice", |realm| {
            realm["identityProviders"] = json!([hub(), hub()]);
            realm["identityProviders"][1]["alias"] = json!("HUB");
        }),
        (501, "users ada: requiredActions", |realm| {
            realm["users"][0]["requiredActions"] = json!(["UPDATE_PASSWORD"]);
        }),
        (501, "clients till: authorizationSettings", |realm| {
            client(realm, "till")["authorizationSettings"] = json!({ "resources": [{}] });
        }),
        (501, "clients till: protocolMappers", |realm| {
            client(realm, "till")["protocolMappers"] = json!([{ "name": "x" }]);
        }),
        (501, "authenticationFlows: browser", |realm| {
            let flows = realm["authenticationFlows"].as_array_mut().unwrap();
            let browser = flows.iter_mut().find(|flow| flow["alias"] == "browser");
            browser.unwrap()["authenticationExecutions"][0]["requirement"] = json!("DISABLED");
        }),
        (400, "users bia: no group /nowhere", |realm| {
            realm["users"][1]["groups"] = json!(["/nowhere"]);
        }),
        (400, "clients till", |realm| {
            client(realm, "till")["webOrigins"] = json!(["https://*.a.example.test"]);
        }),
        (400, "clients till: Unrecognized field", |realm| {
            client(realm, "till")["colour"] = json!("red");
        }),
        (400, "users ada", |realm| {
            realm["users"][0]["credentials"] = json!([{ "type": "password", "value": "qwe123" }]);
        }),
        (400, "clients till", |realm| {
            client(realm, "till")["attributes"]["access.token.lifespan"] = json!("999999999");
        }),
        (400, "defaultSignatureAlgorithm", |realm| {
            realm["defaultSignatureAlgorithm"] = json!("none");
        }),
        (409, "roles owner", |realm| {
            let roles = realm["roles"]["realm"].as_array_mut().unwrap();
            roles.push(json!({ "name": "owner" }));
        }),
        (409, "users ada", |realm| {
            realm["users"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "username": "ada" }));
        }),
        // Only the writer finds this one, at the last item.
        (409, "user:zoe", |realm| {
            let users = realm["users"].as_array_mut().unwrap();
            users.push(json!({ "username": "zoe", "email": "owner@example.com" }));
        }),
    ];
    for (status, named, change) in refusals {
        let mut realm = bakery();
        change(&mut realm);
        let refused = admin.create(&realm).await;
        assert_eq!(refused.status, status, "{named}: {}", refused.text);
        let said = refused.body["errorMessage"].as_str().unwrap();
        assert!(said.contains(named), "{named}: {said}");
        for value in [
            "owner@example.com",
            "a.example.test",
            "qwe123",
            "UPDATE_PASSWORD",
            "hidden-host",
            "hub-secret",
        ] {
            assert!(!said.contains(value), "{said}");
        }
        assert_eq!(rows(&world).await, before, "{named}");
    }
    world.done().await;
}

/// An id another account has is refused: a `sub` is one person's.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_is_never_taken_by_a_new_realm() {
    let Some(world) = world("wr_ids").await else {
        return;
    };
    let admin = Admin::of(&world).await;
    let owner: uuid::Uuid =
        sqlx::query_scalar("SELECT user_id FROM hekatekey_users WHERE email = 'owner@example.com'")
            .fetch_one(&world.pool)
            .await
            .unwrap();
    let realm = json!({ "realm": "bakery", "users": [{ "id": owner, "username": "zoe" }] });
    let refused = admin.create(&realm).await;
    assert_eq!(refused.status, 409, "{}", refused.text);
    let found = admin.send(Method::GET, "/bakery", &Value::Null).await;
    assert_eq!(found.status, 404);
    world.done().await;
}

/// What a mapping grants inside the realm stays inside it: no import makes a
/// platform operator or an owner.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_realm_has_its_identity_providers() {
    let Some(world) = world("wr_providers").await else {
        return;
    };
    let admin = Admin::of(&world).await;
    let corp = corp();
    let realm = json!({ "realm": "bakery", "identityProviders": [hub(), corp] });
    let created = admin.create(&realm).await;
    assert_eq!(created.status, 201, "{}", created.text);

    let instances = "/identity-provider/instances";
    assert_eq!(admin.read(instances).await.as_array().unwrap().len(), 2);
    let read = admin.read(&format!("{instances}/hub")).await;
    assert_eq!(read["displayName"], "Hub");
    assert_eq!(read["trustEmail"], true);
    assert_eq!(read["config"]["tokenUrl"], "https://hub.test/token");
    assert_eq!(read["config"]["clientSecret"], "**********");
    let sealed = "SELECT count(*) FROM hekatekey_identity_providers p \
                  WHERE p.alias = 'hub' AND strpos(p::text, 'hub-secret') = 0";
    assert_eq!(world.number(sealed).await, 1);

    let read = admin.read(&format!("{instances}/corp")).await;
    for field in ["alias", "providerId", "enabled", "linkOnly"] {
        assert_eq!(read[field], corp[field], "{field}");
    }
    for field in [
        "idpEntityId",
        "singleSignOnServiceUrl",
        "signingCertificate",
        "wantAssertionsSigned",
        "nameIDPolicyFormat",
    ] {
        assert_eq!(read["config"][field], corp["config"][field], "{field}");
    }

    // Its own route reads the same, and gives back what it takes.
    let path = format!("/bakery{instances}");
    let one = format!("{path}/corp");
    let none = Value::Null;
    assert_eq!(admin.send(Method::PUT, &one, &corp).await.status, 501);
    assert_eq!(admin.send(Method::DELETE, &one, &none).await.status, 204);
    let mut filtered = corp.clone();
    filtered["config"]["wantAssertionsEncrypted"] = json!("true");
    assert_eq!(admin.send(Method::POST, &path, &filtered).await.status, 501);
    assert_eq!(admin.send(Method::POST, &path, &corp).await.status, 201);
    assert_eq!(admin.send(Method::POST, &path, &corp).await.status, 409);
    let mut again = admin.read(&format!("{instances}/corp")).await;
    let mut read = read;
    again["internalId"] = Value::Null;
    read["internalId"] = Value::Null;
    assert_eq!(again, read);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_realm_has_its_own_administrators_only() {
    let Some(world) = world("wr_admins").await else {
        return;
    };
    let admin = Admin::of(&world).await;
    let realm = json!({ "realm": "bakery", "users": [{
        "username": "zoe", "enabled": true, "email": "zoe@example.test",
        "clientRoles": { "realm-management": ["realm-admin"] }
    }] });
    let created = admin.create(&realm).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let zoe = admin.find("/users", "username", "zoe").await;
    let mappings = format!("/users/{}/role-mappings", zoe["id"].as_str().unwrap());
    let mappings = admin.read(&mappings).await;
    let held = &mappings["clientMappings"]["realm-management"]["mappings"][0]["name"];
    assert_eq!(held, "realm-admin");
    let more = "SELECT count(*) FROM hekatekey_memberships m \
                JOIN hekatekey_users u USING (user_id) \
                WHERE u.email = 'zoe@example.test' AND m.role <> 'member'";
    assert_eq!(world.number(more).await, 0);
    let owner = json!({ "realm": "other", "users": [{ "username": "zoe",
        "realmRoles": ["owner"] }] });
    assert_eq!(admin.create(&owner).await.status, 501);
    world.done().await;
}

/// The large body is for who may create a realm, and has a limit.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_representation_is_taken_up_to_a_limit() {
    let Some(world) = world("wr_size").await else {
        return;
    };
    let admin = Admin::of(&world).await;
    let of_size =
        |bytes: usize| json!({ "realm": "bakery", "attributes": { "x": "x".repeat(bytes) } });
    assert_eq!(admin.create(&of_size(9 * 1024 * 1024)).await.status, 413);
    let created = admin.create(&of_size(2 * 1024 * 1024)).await;
    assert_eq!(created.status, 201, "{}", created.text);
    world.done().await;
}
