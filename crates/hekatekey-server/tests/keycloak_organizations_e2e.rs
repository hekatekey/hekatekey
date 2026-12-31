//! Keycloak organizations stored on a realm document.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

#[tokio::test]
async fn organizations_inside_a_realm() {
    let Some(world) = world("kc_orgs").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    providers(&world).await;
    let ada = user(&world, "ada", "ada@example.com").await;
    let bob = user(&world, "bob", "bob@example.com").await;
    let studio = studio(&world).await;
    search(&world, &studio).await;
    members(&world, &studio, &ada, &bob).await;
    revise(&world, &studio, &ada).await;
    links(&world, &studio).await;
    kept(&world, &studio).await;
    other_realm(&world, &studio).await;
    let gone = world
        .admin(
            Method::DELETE,
            &format!("/organizations/{studio}"),
            Value::Null,
        )
        .await;
    assert_eq!(gone.status, 204, "{}", gone.text);
    let missing = world
        .admin(
            Method::GET,
            &format!("/organizations/{studio}"),
            Value::Null,
        )
        .await;
    assert_eq!(missing.status, 404, "{}", missing.text);
    world.done().await;
}

async fn providers(world: &World) {
    let google = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "google",
                "providerId": "google",
                "enabled": true,
                "config": { "clientId": "g-cid", "clientSecret": "g-sec" }
            }),
        )
        .await;
    assert_eq!(google.status, 201, "{}", google.text);
    let cert = rcgen::generate_simple_self_signed(vec!["saml.example.test".into()]).unwrap();
    let cert_b64 = cert_pem_to_base64_body(&cert.cert.pem()).unwrap();
    let saml = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "okta-saml",
                "providerId": "saml",
                "enabled": true,
                "config": {
                    "idpEntityId": "https://saml.example.test/okta",
                    "singleSignOnServiceUrl": "https://saml.example.test/okta/sso",
                    "signingCertificate": cert_b64
                }
            }),
        )
        .await;
    assert_eq!(saml.status, 201, "{}", saml.text);
}

async fn user(world: &World, name: &str, email: &str) -> String {
    created(
        &world
            .admin(
                Method::POST,
                "/users",
                json!({
                    "username": name,
                    "email": email,
                    "enabled": true,
                    "emailVerified": true
                }),
            )
            .await,
    )
}

async fn studio(world: &World) -> String {
    let made = world
        .admin(
            Method::POST,
            "/organizations",
            json!({
                "name": "Studio",
                "description": "photos",
                "redirectUrl": "https://studio.example.test",
                "attributes": { "color": "blue", "tags": ["a", "b"] },
                "domains": [{ "name": "studio.example.test" }],
                "extra": true
            }),
        )
        .await;
    let id = created(&made);
    assert!(made
        .header("location")
        .unwrap()
        .contains(&format!("/organizations/{id}")));
    let one = world
        .admin(Method::GET, &format!("/organizations/{id}"), Value::Null)
        .await;
    assert_eq!(one.status, 200, "{}", one.text);
    assert_eq!(one.body["name"], "Studio");
    assert_eq!(one.body["alias"], "Studio");
    assert_eq!(one.body["enabled"], true);
    assert_eq!(one.body["description"], "photos");
    assert_eq!(one.body["redirectUrl"], "https://studio.example.test");
    assert_eq!(one.body["attributes"]["color"], json!(["blue"]));
    assert_eq!(one.body["attributes"]["tags"], json!(["a", "b"]));
    assert_eq!(one.body["domains"][0]["name"], "studio.example.test");
    assert_eq!(one.body["domains"][0]["verified"], false);
    assert!(one.body.get("members").is_none(), "{}", one.text);
    assert!(one.body.get("extra").is_none(), "{}", one.text);
    let press = world
        .admin(
            Method::POST,
            "/organizations",
            json!({ "name": "Press", "alias": "shared", "enabled": false }),
        )
        .await;
    assert_eq!(press.status, 201, "{}", press.text);
    let taken = world
        .admin(Method::POST, "/organizations", json!({ "name": "shared" }))
        .await;
    assert_eq!(taken.status, 409, "{}", taken.text);
    let same = world
        .admin(
            Method::POST,
            "/organizations",
            json!({ "name": "Other", "alias": "Studio" }),
        )
        .await;
    assert_eq!(same.status, 409, "{}", same.text);
    id
}

async fn search(world: &World, studio: &str) {
    let counted = world
        .admin(
            Method::GET,
            "/organizations/count?first=50&max=0",
            Value::Null,
        )
        .await;
    assert_eq!(counted.status, 200, "{}", counted.text);
    assert_eq!(counted.body, json!(2));
    let empty = world
        .admin(Method::GET, "/organizations?max=0", Value::Null)
        .await;
    assert_eq!(empty.body, json!([]));
    let loose = names(
        &world
            .admin(Method::GET, "/organizations?search=stu", Value::Null)
            .await,
    );
    assert_eq!(loose, vec!["Studio".to_string()]);
    let exact = world
        .admin(
            Method::GET,
            "/organizations?search=Studio&exact=true",
            Value::Null,
        )
        .await;
    assert_eq!(names(&exact), vec!["Studio".to_string()]);
    let missed = world
        .admin(
            Method::GET,
            "/organizations?search=studio&exact=true",
            Value::Null,
        )
        .await;
    assert_eq!(missed.body, json!([]));
    let domain = names(
        &world
            .admin(
                Method::GET,
                "/organizations?search=studio.example",
                Value::Null,
            )
            .await,
    );
    assert_eq!(domain, vec!["Studio".to_string()]);
    let brief = world
        .admin(
            Method::GET,
            "/organizations?search=Studio&exact=true",
            Value::Null,
        )
        .await;
    assert!(brief.body[0].get("attributes").is_none(), "{}", brief.text);
    let full = world
        .admin(
            Method::GET,
            "/organizations?search=Studio&exact=true&briefRepresentation=false",
            Value::Null,
        )
        .await;
    assert_eq!(full.body[0]["id"], studio);
    assert_eq!(full.body[0]["attributes"]["color"], json!(["blue"]));
    let colored = names(
        &world
            .admin(Method::GET, "/organizations?q=color:blue", Value::Null)
            .await,
    );
    assert_eq!(colored, vec!["Studio".to_string()]);
    let bad = world
        .admin(Method::GET, "/organizations?q=plain", Value::Null)
        .await;
    assert_eq!(bad.status, 400, "{}", bad.text);
    let negative = world
        .admin(Method::GET, "/organizations?first=-1", Value::Null)
        .await;
    assert_eq!(negative.status, 400, "{}", negative.text);
}

async fn members(world: &World, studio: &str, ada: &str, bob: &str) {
    let path = format!("/organizations/{studio}/members");
    let added = world.admin(Method::POST, &path, json!(ada)).await;
    assert_eq!(added.status, 201, "{}", added.text);
    assert_eq!(added.body["id"], ada);
    let again = world.admin(Method::POST, &path, json!(ada)).await;
    assert_eq!(again.status, 409, "{}", again.text);
    let object = world.admin(Method::POST, &path, json!({ "id": bob })).await;
    assert_eq!(object.status, 201, "{}", object.text);
    let listed = world.admin(Method::GET, &path, Value::Null).await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    assert_eq!(listed.body.as_array().unwrap().len(), 2, "{}", listed.text);
    let count = world
        .admin(Method::GET, &format!("{path}/count"), Value::Null)
        .await;
    assert_eq!(count.body, json!(2));
    let one = world
        .admin(Method::GET, &format!("{path}/{ada}"), Value::Null)
        .await;
    assert_eq!(one.status, 200, "{}", one.text);
    assert_eq!(one.body["username"], "ada");
    let of = world
        .admin(
            Method::GET,
            &format!("/organizations/members/{ada}/organizations"),
            Value::Null,
        )
        .await;
    assert_eq!(of.status, 200, "{}", of.text);
    assert_eq!(of.body[0]["id"], studio);
    assert_eq!(of.body[0]["attributes"]["color"], json!(["blue"]));
    let stranger = "00000000-0000-0000-0000-000000000099";
    let unknown = world
        .admin(
            Method::GET,
            &format!("/organizations/members/{stranger}/organizations"),
            Value::Null,
        )
        .await;
    assert_eq!(unknown.status, 404, "{}", unknown.text);
}

async fn revise(world: &World, studio: &str, ada: &str) {
    let updated = world
        .admin(
            Method::PUT,
            &format!("/organizations/{studio}"),
            json!({
                "name": "Studio",
                "description": "films",
                "domains": [{ "name": "films.example.test", "verified": true }],
                "attributes": { "color": "red" }
            }),
        )
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);
    let one = world
        .admin(
            Method::GET,
            &format!("/organizations/{studio}"),
            Value::Null,
        )
        .await;
    assert_eq!(one.body["description"], "films");
    assert_eq!(one.body["domains"][0]["verified"], true);
    assert_eq!(one.body["attributes"]["color"], json!(["red"]));
    let still = world
        .admin(
            Method::GET,
            &format!("/organizations/{studio}/members/{ada}"),
            Value::Null,
        )
        .await;
    assert_eq!(still.status, 200, "{}", still.text);
    let removed = world
        .admin(
            Method::DELETE,
            &format!("/organizations/{studio}/members/{ada}"),
            Value::Null,
        )
        .await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    let absent = world
        .admin(
            Method::DELETE,
            &format!("/organizations/{studio}/members/{ada}"),
            Value::Null,
        )
        .await;
    assert_eq!(absent.status, 404, "{}", absent.text);
    let nobody = world
        .admin(
            Method::DELETE,
            &format!("/organizations/{studio}/members/00000000-0000-0000-0000-000000000099"),
            Value::Null,
        )
        .await;
    assert_eq!(nobody.status, 404, "{}", nobody.text);
    let groups = world
        .admin(
            Method::GET,
            &format!("/organizations/{studio}/members/{ada}/groups"),
            Value::Null,
        )
        .await;
    assert_eq!(groups.status, 404, "{}", groups.text);
}

async fn links(world: &World, studio: &str) {
    let path = format!("/organizations/{studio}/identity-providers");
    let google = world
        .admin(Method::POST, &path, json!({ "alias": "Google" }))
        .await;
    assert_eq!(google.status, 201, "{}", google.text);
    assert_eq!(google.body["alias"], "google");
    let saml = world.admin(Method::POST, &path, json!("Okta-SAML")).await;
    assert_eq!(saml.status, 201, "{}", saml.text);
    assert_eq!(saml.body["alias"], "okta-saml");
    let again = world
        .admin(Method::POST, &path, json!({ "alias": "google" }))
        .await;
    assert_eq!(again.status, 409, "{}", again.text);
    let missing = world
        .admin(Method::POST, &path, json!({ "alias": "missing" }))
        .await;
    assert_eq!(missing.status, 404, "{}", missing.text);
    let listed = world.admin(Method::GET, &path, Value::Null).await;
    assert_eq!(
        listed.body,
        json!([{ "alias": "google" }, { "alias": "okta-saml" }])
    );
    let removed = world
        .admin(Method::DELETE, &format!("{path}/google"), Value::Null)
        .await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    let left = world.admin(Method::GET, &path, Value::Null).await;
    assert_eq!(left.body, json!([{ "alias": "okta-saml" }]));
}

async fn kept(world: &World, studio: &str) {
    let realm = world.realm().await;
    assert!(realm.get("_hkOrganizations").is_none());
    assert!(realm.get("organizations").is_none());
    let exported = world
        .admin(Method::POST, "/partial-export", json!({}))
        .await;
    assert_eq!(exported.status, 200, "{}", exported.text);
    assert!(
        exported.body.get("_hkOrganizations").is_none(),
        "{}",
        exported.text
    );
    let exported_orgs = exported.body["organizations"]
        .as_array()
        .expect("partial-export includes organizations");
    assert_eq!(exported_orgs.len(), 2, "{}", exported.text);
    assert!(
        exported_orgs
            .iter()
            .any(|org| org["name"] == "Studio" && org.get("members").is_none()),
        "{}",
        exported.text
    );
    let skipped = world
        .admin(Method::PUT, "", json!({ "organizations": [] }))
        .await;
    assert_eq!(skipped.status, 204, "{}", skipped.text);
    let refused = world
        .admin(Method::PUT, "", json!({ "_hkOrganizations": [] }))
        .await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    let still = world
        .admin(
            Method::GET,
            &format!("/organizations/{studio}"),
            Value::Null,
        )
        .await;
    assert_eq!(still.status, 200, "{}", still.text);
    assert_eq!(still.body["name"], "Studio");
}

async fn other_realm(world: &World, studio: &str) {
    let owner = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(owner.status, 200, "{}", owner.text);
    let api = bearer(owner.body["access_token"].as_str().unwrap());
    let made = send(
        api.post(world.app.url("/admin/realms"))
            .json(&json!({ "realm": "north" })),
    )
    .await;
    assert_eq!(made.status, 201, "{}", made.text);
    let list = send(api.get(world.app.url("/admin/realms/north/organizations"))).await;
    assert_eq!(list.status, 200, "{}", list.text);
    assert_eq!(list.body, json!([]));
    let foreign = send(
        api.get(
            world
                .app
                .url(&format!("/admin/realms/north/organizations/{studio}")),
        ),
    )
    .await;
    assert_eq!(foreign.status, 404, "{}", foreign.text);
}

fn created(resp: &Resp) -> String {
    assert_eq!(resp.status, 201, "{}", resp.text);
    resp.header("location")
        .expect("location")
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

fn names(resp: &Resp) -> Vec<String> {
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body
        .as_array()
        .unwrap()
        .iter()
        .map(|org| org["name"].as_str().unwrap().to_string())
        .collect()
}
