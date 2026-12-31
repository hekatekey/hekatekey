//! Admin API `GET /users/{id}/configured-user-storage-credential-types`
//! (`UserResource.java:991`).
//! A local user answers `[]`. An enabled LDAP directory answers
//! `["password"]`. `true` in any case enables it; `yes` does not. A disabled
//! directory answers `[]`. An unknown user is 404. Kerberos is not offered,
//! and the directory is not contacted.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use chrono::Utc;
use hekatekey_identity::ldap::store::Link;
use hekatekey_identity::role::Role;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, UserWrite};
use hekatekey_server::testing::realm::world;
use hekatekey_server::testing::Stored;
use reqwest::Method;
use serde_json::{json, Value};
use uuid::Uuid;

// req: keycloak-storage-credential-types
#[tokio::test(flavor = "multi_thread")]
async fn the_admin_api_lists_the_credential_types_a_directory_configures() {
    let Some(world) = world("kc_fed_cred").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let (status, body) = credential_types(&world, &world.owner.user_id).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!([]));

    let created = world
        .admin(
            Method::POST,
            "/components",
            json!({
                "name": "ldap",
                "providerId": "ldap",
                "providerType": "org.keycloak.storage.UserStorageProvider",
                "config": {
                    "connectionUrl": ["ldaps://directory.example.test"],
                    "bindDn": ["cn=reader,dc=example,dc=org"],
                    "bindCredential": ["reader-secret"],
                    "usersDn": ["ou=people,dc=example,dc=org"],
                    "editMode": ["READ_ONLY"]
                }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let directory = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    let org_id = Uuid::parse_str(&world.owner.org).unwrap();
    let user_id = Uuid::now_v7();
    let link = Link {
        org_id,
        component_id: directory.clone(),
        external_id: "ada".into(),
        user_id,
        dn: "uid=ada,ou=people,dc=example,dc=org".into(),
        suspended: false,
        gone_since: None,
        groups: Vec::new(),
        roles: Vec::new(),
        checked_at: Utc::now(),
        refreshed_at: Utc::now(),
        sign_out_due: false,
    };
    let user = UserWrite {
        user_name: "ada".into(),
        user_name_key: user_name_key("ada").unwrap(),
        document: serde_json::Map::new(),
        domain: "ldap".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(Some("ada@example.test".into())),
        account_display_name: Some("Ada".into()),
        acting_as: Role::Admin,
        required_actions: Vec::new(),
        allow_existing_account: false,
    };
    let store = world
        .db
        .storage()
        .directories
        .expect("postgres keeps directories");
    let imported = store.import_user(&link, &user).await.expect("import");
    assert_eq!(imported, user_id);

    let (status, body) = credential_types(&world, &user_id.to_string()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!(["password"]));

    set_enabled(&world, &directory, "yes").await;
    let (status, body) = credential_types(&world, &user_id.to_string()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!([]));

    set_enabled(&world, &directory, "TRUE").await;
    let (status, body) = credential_types(&world, &user_id.to_string()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!(["password"]));

    set_enabled(&world, &directory, "false").await;
    let (status, body) = credential_types(&world, &user_id.to_string()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!([]));

    let (status, body) = credential_types(&world, &Uuid::now_v7().to_string()).await;
    assert_eq!(status, 404, "{body}");

    world.done().await;
}

async fn credential_types(
    world: &hekatekey_server::testing::realm::World,
    user: &str,
) -> (u16, Value) {
    let path = format!("/users/{user}/configured-user-storage-credential-types");
    let response = world.admin(Method::GET, &path, Value::Null).await;
    (response.status, response.body)
}

async fn set_enabled(world: &hekatekey_server::testing::realm::World, id: &str, enabled: &str) {
    let path = format!("/components/{id}");
    let got = world.admin(Method::GET, &path, Value::Null).await;
    assert_eq!(got.status, 200, "{}", got.text);
    let mut body = got.body;
    body["config"]["enabled"] = json!([enabled]);
    let put = world.admin(Method::PUT, &path, body).await;
    assert_eq!(put.status, 204, "{enabled}: {}", put.text);
}
