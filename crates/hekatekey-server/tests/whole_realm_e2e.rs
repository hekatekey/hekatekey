//! `POST /admin/realms` with a full representation: all of it is created, in
//! what the Admin API reads, or none of it is.
//!
//! `fixtures/keycloak/bakery-realm.json` is an export of Keycloak 26.8.4
//! (`kc.sh export`), without the material of its keys.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_identity::keycloak_import::totp_secret_from_keycloak;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::saml::signer;
use hekatekey_server::testing::scim::{bearer, send, Resp};
use hekatekey_server::testing::serve;
use hekatekey_server::HekatekeyState;
use reqwest::Method;
use serde_json::{json, Value};

const ADA: &str = "d7279ea3-51ae-4ce2-8770-884108881523";
const BIA: &str = "19f6f7af-ec2e-48f0-9683-5db661a4f406";

/// The export.
fn bakery() -> Value {
    let export = include_str!("fixtures/keycloak/bakery-realm.json");
    serde_json::from_str(export).unwrap()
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
        "storeToken": true,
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
            "wantAssertionsSigned": "true", "principalType": "FRIENDLY_ATTRIBUTE",
            "principalAttribute": "employeeNumber",
            "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" } })
}

/// What the audit log says of the last realm created.
async fn told(world: &World) -> Value {
    sqlx::query_scalar(
        "SELECT metadata FROM hekatekey_audit_events WHERE event_type = 'organization_created' \
         ORDER BY event_id DESC LIMIT 1",
    )
    .fetch_one(&world.pool)
    .await
    .unwrap()
}

async fn sign_in(world: &World, path: &str, body: Value) -> Resp {
    let request = reqwest::Client::new().post(world.app.url(path));
    send(request.json(&body)).await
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
    let drawer = json!({
        "name": "drawer", "protocol": "openid-connect",
        "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": { "claim.name": "drawer", "claim.value": "7", "jsonType.label": "int",
                    "access.token.claim": "true", "introspection.token.claim": "true" }
    });
    export["clientScopes"].as_array_mut().unwrap().push(json!({
        "protocolMappers": [drawer], "name": "oven", "protocol": "openid-connect", "description": "The oven"
    }));
    client(&mut export, "till")["defaultClientScopes"] = json!(["oven", "roles"]);
    client(&mut export, "till")["optionalClientScopes"] = json!([]);
    client(&mut export, "till")["protocolMappers"] = json!([drawer]);
    export["scopeMappings"] = json!([{ "client": "shop", "roles": ["owner"] }]);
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
    assert_eq!(shop["fullScopeAllowed"], false);
    let mapped = format!(
        "/clients/{}/scope-mappings/realm",
        shop["id"].as_str().unwrap()
    );
    let mapped = admin.read(&mapped).await;
    assert_eq!(mapped[0]["name"], "owner", "{mapped}");
    let till = admin.find("/clients", "clientId", "till").await;
    assert_eq!(till["publicClient"], true);
    let oven = admin.find("/client-scopes", "name", "oven").await;
    for mappers in [&till["protocolMappers"], &oven["protocolMappers"]] {
        assert_eq!(mappers.as_array().unwrap().len(), 1, "{mappers}");
        assert_eq!(mappers[0]["config"], drawer["config"]);
    }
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
    let told = told(&world).await;
    assert_eq!((&told["users"], &told["clients"]), (&json!(3), &json!(3)));
    let left_out = told["leftOut"].as_array().unwrap();
    for item in [
        "authenticationFlows",
        "clients.id (2 times)",
        "users.createdTimestamp (3 times)",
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
    let refusals: [Refusal; 23] = [
        (400, "scopeMappings of client shop", |realm| {
            realm["scopeMappings"] = json!([{ "client": "shop", "roles": ["nobody's"] }]);
        }),
        (501, "identityProviderMappers", |realm| {
            realm["identityProviderMappers"] = json!([{ "name": "x" }]);
        }),
        (501, "identityProviders hub: config.somethingNew", |realm| {
            realm["identityProviders"] = json!([hub()]);
            realm["identityProviders"][0]["config"]["somethingNew"] = json!("true");
        }),
        (400, "identityProviders hub", |realm| {
            realm["identityProviders"] = json!([hub()]);
            realm["identityProviders"][0]["config"]["hostedDomains"] = json!("hidden.test");
        }),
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
        (400, "clients till: Invalid protocol mapper", |realm| {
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
        (501, "realm: sslRequired", |realm| {
            realm["sslRequired"] = json!("all");
        }),
        (400, "enabled: true or false", |realm| {
            realm["enabled"] = json!("hidden-host");
        }),
        (400, "more than 2000 items", |realm| {
            let user = json!({ "username": "same" });
            realm["users"] = json!(vec![user; 2001]);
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

    // Nor the id the service account of a client has, in either direction.
    let id = uuid::Uuid::new_v4();
    let shop = json!({ "clientId": "shop", "serviceAccountsEnabled": true,
        "standardFlowEnabled": false });
    let account = json!({ "id": id, "username": "service-account-shop", "enabled": true,
        "serviceAccountClientId": "shop" });
    let first = json!({ "realm": "first", "clients": [shop], "users": [account] });
    let made = admin.create(&first).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let person = json!({ "realm": "second", "users": [{ "id": id, "username": "zoe" }] });
    assert_eq!(admin.create(&person).await.status, 409);
    let mut client = first.clone();
    client["realm"] = json!("second");
    assert_eq!(admin.create(&client).await.status, 409);
    world.done().await;
}

/// The answer names what has no effect in the new realm's own settings.
#[tokio::test(flavor = "multi_thread")]
async fn what_has_no_effect_in_a_new_realm_is_named() {
    let Some(world) = world("wr_without_effect").await else {
        return;
    };
    let admin = Admin::of(&world).await;
    let realm = json!({ "realm": "bakery",
        "browserSecurityHeaders": { "xFrameOptions": "SAMEORIGIN" } });
    let created = admin.create(&realm).await;
    assert_eq!(created.status, 201, "{}", created.text);
    assert_eq!(
        created.header("hekatekey-without-effect").as_deref(),
        Some("browserSecurityHeaders.xFrameOptions")
    );
    world.done().await;
}

/// A provider is what its own route makes of the same representation.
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
    assert_eq!(read["storeToken"], true);
    assert_eq!(read["config"]["tokenUrl"], "https://hub.test/token");
    assert_eq!(read["config"]["clientSecret"], "**********");
    let sealed = "SELECT count(*) FROM hekatekey_identity_providers p \
                  WHERE p.alias = 'hub' AND strpos(p::text, 'hub-secret') = 0";
    assert_eq!(world.number(sealed).await, 1);

    let providers = &told(&world).await["identityProviders"];
    assert_eq!(*providers, json!(["hub", "corp"]));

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
        "principalType",
        "principalAttribute",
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
    // Neither on nor off is not off, here or there.
    let mut unclear = corp.clone();
    unclear["config"]["wantAssertionsSigned"] = json!("hidden");
    let whole = json!({ "realm": "other", "identityProviders": [unclear] });
    for refused in [
        admin.send(Method::POST, &path, &unclear).await,
        admin.create(&whole).await,
    ] {
        assert_eq!(refused.status, 400, "{}", refused.text);
        assert!(refused.text.contains("config.wantAssertionsSigned"));
        assert!(!refused.text.contains("hidden"), "{}", refused.text);
    }
    for (kind, format) in [("subject", "persistent"), ("SUBJECT", "transient")] {
        let mut nobody = corp.clone();
        nobody["config"]["principalType"] = json!(kind);
        let format = format!("urn:oasis:names:tc:SAML:2.0:nameid-format:{format}");
        nobody["config"]["nameIDPolicyFormat"] = json!(format);
        let refused = admin.send(Method::POST, &path, &nobody).await;
        assert_eq!(refused.status, 400, "{}", refused.text);
    }
    let mut more = corp.clone();
    more["config"]["principalType"] = json!("SUBJECT");
    let without_effect = [
        "addReadTokenRoleOnCreate",
        "authenticateByDefault",
        "hideOnLogin",
        "storeToken",
    ];
    for field in without_effect {
        more[field] = json!(true);
    }
    let made = admin.send(Method::POST, &path, &more).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let named = made.header("hekatekey-without-effect").unwrap();
    for field in without_effect {
        assert!(named.contains(field), "{named}");
    }
    assert_eq!(admin.send(Method::POST, &path, &corp).await.status, 409);
    let mut again = admin.read(&format!("{instances}/corp")).await;
    assert_eq!(again["config"]["principalType"], "SUBJECT");
    assert!(again["config"].get("principalAttribute").is_none());
    let mut read = read;
    read["config"]["principalType"] = json!("SUBJECT");
    read["config"]
        .as_object_mut()
        .unwrap()
        .remove("principalAttribute");
    again["internalId"] = Value::Null;
    read["internalId"] = Value::Null;
    assert_eq!(again, read);
    world.done().await;
}

/// What a mapping grants inside the realm stays inside it: no import makes a
/// platform operator or an owner.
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
    let grant = json!([{ "to": "user", "id": zoe["id"], "roles": ["realm-admin"] }]);
    assert_eq!(told(&world).await["adminGrants"], grant);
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
    // Over by its last bytes, so that all of it is sent before the answer.
    assert_eq!(admin.create(&of_size(8 * 1024 * 1024)).await.status, 413);
    let created = admin.create(&of_size(2 * 1024 * 1024)).await;
    assert_eq!(created.status, 201, "{}", created.text);
    world.done().await;
}

/// Hashes Keycloak made, and its one-time codes, sign their users in.
#[tokio::test(flavor = "multi_thread")]
async fn users_sign_in_with_what_they_had() {
    let Some(world) = world("wr_sign_in").await else {
        return;
    };
    let admin = Admin::of(&world).await;
    let export = include_str!("../../hekatekey-postgres/tests/fixtures/keycloak/acme-realm.json");
    let export: Value = serde_json::from_str(export).unwrap();
    let user = |name: &str| {
        let mut users = export["users"].as_array().unwrap().iter();
        let user = users.find(|user| user["username"] == name).unwrap();
        json!({ "username": name, "enabled": true, "email": user["email"],
            "credentials": user["credentials"] })
    };
    let realm = json!({ "realm": "bakery", "users": [user("alice"), user("bob"), user("dave")] });
    let created = admin.create(&realm).await;
    assert_eq!(created.status, 201, "{}", created.text);

    for (name, password) in [
        ("alice", "Alice-Argon2-Passw0rd!"),
        ("bob", "Bob-Pbkdf2-256-Passw0rd!"),
    ] {
        let email = format!("{name}@acme.example.test");
        let with = |password: &str| json!({ "email": email, "password": password });
        let wrong = sign_in(&world, "/auth/login", with("another password")).await;
        assert_eq!(wrong.status, 401, "{name}: {}", wrong.text);
        let right = sign_in(&world, "/auth/login", with(password)).await;
        assert_eq!(right.status, 200, "{name}: {}", right.text);
    }
    let dave = json!({ "email": "dave@acme.example.test", "password": "Dave-Totp-Passw0rd!" });
    let asked = sign_in(&world, "/auth/login", dave).await;
    assert_eq!(asked.status, 202, "{}", asked.text);
    let stored: String = sqlx::query_scalar("SELECT secret_base32 FROM hekatekey_mfa")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    // What is stored is sealed, and only the seed of the export is the seed.
    let mut held = user("dave")["credentials"].as_array().unwrap().clone();
    held.retain(|credential| credential["type"] == "otp");
    let seed = serde_json::from_value(held.remove(0)).unwrap();
    let seed = totp_secret_from_keycloak(&seed).unwrap();
    assert!(TotpSeedKeeper::is_sealed(&stored));
    assert!(!stored.contains(seed.as_str()));
    let code = generate_current_totp_code(&seed, chrono::Utc::now()).unwrap();
    let code = json!({ "challengeToken": asked.body["challengeToken"], "code": code });
    let done = sign_in(&world, "/auth/mfa/verify", code).await;
    assert_eq!(done.status, 200, "{}", done.text);
    world.done().await;
}

/// A server that has not its keys yet creates no realm.
#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_server_creates_no_realm() {
    let Some(world) = world("wr_sealed").await else {
        return;
    };
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    let api = bearer(token.body["access_token"].as_str().unwrap());
    let state = HekatekeyState::with_storage(hekatekey_postgres::storage(world.pool.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let sealed = serve(state, listener, base);
    assert!(sealed.state.is_sealed());
    let written = "SELECT (SELECT count(*) FROM hekatekey_organizations) \
                   + (SELECT count(*) FROM hekatekey_users)";
    let before = world.number(written).await;
    let user = json!({ "username": "alice", "enabled": true, "email": "alice@example.test" });
    let realm = json!({ "realm": "bakery", "users": [user] });
    let refused = send(api.post(sealed.url("/admin/realms")).json(&realm)).await;
    assert_eq!(refused.status, 503, "{}", refused.text);
    assert!(refused.text.contains("sealed"), "{}", refused.text);
    assert_eq!(world.number(written).await, before);
    world.done().await;
}

/// Of two that want the same name, or the same account, one is made and the
/// other is told.
#[tokio::test(flavor = "multi_thread")]
async fn of_two_realms_at_once_with_the_same_one_is_made() {
    let Some(world) = world("wr_race").await else {
        return;
    };
    let admin = Admin::of(&world).await;
    let users = |first: &str, last: &str| {
        let user = |name: &str| {
            let email = format!("{name}@example.test");
            json!({ "username": name, "enabled": true, "email": email })
        };
        json!([user(first), user(last)])
    };
    let realm = |name: &str, users: Value| json!({ "realm": name, "users": users });
    for (one, other) in [
        (realm("same", json!([])), realm("same", json!([]))),
        (
            realm("east", users("ada", "bia")),
            realm("west", users("bia", "ada")),
        ),
    ] {
        let (one, other) = tokio::join!(admin.create(&one), admin.create(&other));
        let mut statuses = [one.status, other.status];
        statuses.sort_unstable();
        assert_eq!(statuses, [201, 409], "{} {}", one.text, other.text);
    }
    world.done().await;
}

/// `"false"` is not taken for nothing by the single routes either.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_written_as_text_is_the_switch() {
    let Some(world) = world("wr_switches").await else {
        return;
    };
    let admin = Admin::of(&world).await;
    let made = admin
        .create(&json!({ "realm": "bakery", "enabled": "true" }))
        .await;
    assert_eq!(made.status, 201, "{}", made.text);
    for (path, key, field) in [
        ("/clients", "clientId", "consentRequired"),
        ("/users", "username", "enabled"),
    ] {
        let mut body = json!({ key: "true", field: "true" });
        if path == "/clients" {
            body["redirectUris"] = json!(["https://till.example/cb"]);
        }
        let made = admin
            .send(Method::POST, &format!("/bakery{path}"), &body)
            .await;
        assert_eq!(made.status, 201, "{path}: {}", made.text);
        assert_eq!(admin.find(path, key, "true").await[field], true);
        body[field] = json!("no-such-thing");
        body[key] = json!("another");
        let refused = admin
            .send(Method::POST, &format!("/bakery{path}"), &body)
            .await;
        assert_eq!(refused.status, 400, "{path}: {}", refused.text);
        assert!(refused.text.contains(field) && !refused.text.contains("no-such"));
    }
    world.done().await;
}
