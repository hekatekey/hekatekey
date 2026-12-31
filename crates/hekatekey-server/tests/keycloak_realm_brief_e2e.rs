//! `GET /admin/realms` honours `briefRepresentation`.
//!
//! Keycloak's `RealmsAdminResource.getRealms` defaults the flag to false and
//! then returns the full realm. With `briefRepresentation=true`,
//! `ModelToRepresentation.toBriefRepresentation` keeps only `id`, `realm`,
//! `displayName`, `displayNameHtml` and `enabled`. A null field is left out.
//! The master realm follows the same cut. Absent or `false` keeps the full
//! representation.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use std::collections::BTreeSet;

use hekatekey_server::testing::{
    self,
    scim::{bearer, send},
};

use serde_json::{json, Value};
use testing::realm::world;

// req: keycloak-realm-brief
#[tokio::test(flavor = "multi_thread")]
async fn realm_list_honours_brief_representation() {
    let Some(world) = world("kc_realm_brief").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    world.set(json!({ "displayNameHtml": "<b>Acme</b>" })).await;
    let one = world.realm().await;
    assert_eq!(one["displayName"], "Acme");
    assert_eq!(one["displayNameHtml"], "<b>Acme</b>");
    assert_eq!(one["realm"], "acme");

    let brief = listed(&world, "?briefRepresentation=true").await;
    let acme = find(&brief, "acme");
    assert_eq!(
        keys_of(acme),
        set(&["displayName", "displayNameHtml", "enabled", "id", "realm"])
    );
    assert_eq!(acme["id"], one["id"]);
    assert_eq!(acme["realm"], "acme");
    assert_eq!(acme["displayName"], "Acme");
    assert_eq!(acme["displayNameHtml"], "<b>Acme</b>");
    assert_eq!(acme["enabled"], true);

    let master = find(&brief, "master");
    assert_eq!(
        keys_of(master),
        set(&["displayName", "enabled", "id", "realm"])
    );
    assert_eq!(master["id"], "master");
    assert_eq!(master["realm"], "master");
    assert_eq!(master["displayName"], "Hekatekey");
    assert_eq!(master["enabled"], true);

    let full = listed(&world, "").await;
    assert!(find(&full, "acme").get("sslRequired").is_some());
    assert!(find(&full, "acme").get("notBefore").is_some());
    assert_eq!(find(&full, "acme")["displayNameHtml"], "<b>Acme</b>");
    assert!(find(&full, "master").get("sslRequired").is_some());

    let off = listed(&world, "?briefRepresentation=false").await;
    assert!(find(&off, "acme").get("sslRequired").is_some());
    assert!(find(&off, "master").get("registrationAllowed").is_some());

    world.done().await;
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_string()).collect()
}

fn keys_of(realm: &Value) -> BTreeSet<String> {
    realm
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {realm}"))
        .keys()
        .cloned()
        .collect()
}

fn find<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array()
        .unwrap_or_else(|| panic!("not a list: {list}"))
        .iter()
        .find(|realm| realm["realm"] == name)
        .unwrap_or_else(|| panic!("{name} missing from {list}"))
}

async fn listed(world: &testing::realm::World, query: &str) -> Value {
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(token.status, 200, "{}", token.text);
    let api = bearer(token.body["access_token"].as_str().unwrap());
    let response = send(api.get(world.app.url(&format!("/admin/realms{query}")))).await;
    assert_eq!(response.status, 200, "{}", response.text);
    response.body
}
