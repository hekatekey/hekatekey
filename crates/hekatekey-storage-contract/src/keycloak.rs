//! What a Keycloak realm adds to an organization: service accounts and the
//! roles they hold.

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use hekatekey_identity::keycloak_admin_roles::{
    broker_client_id, realm_management_client_id, AdminRole, BROKER, READ_TOKEN, REALM_MANAGEMENT,
};
use hekatekey_identity::keycloak_storage::{
    KeycloakRole, KeycloakStore, RealmMailServer, RoleHolder, ServiceAccount,
};
use hekatekey_identity::oauth_client::{
    client_subject_uuid, generate_client_id, ClientMetadata, ClientSource, NewOAuthClient,
};
use hekatekey_identity::signing_key::SealedPrivateKey;
use serde_json::json;
use uuid::Uuid;

use crate::Stores;

fn keycloak(stores: &Stores) -> Arc<dyn KeycloakStore> {
    let store = stores.keycloak.clone();
    store.expect("a backend that runs these scenarios has a KeycloakStore")
}

async fn org(stores: &Stores, name: &str) -> Uuid {
    let org = stores.orgs.create_organization(name).await.unwrap();
    org.org_id
}

fn metadata(grants: &[&str]) -> ClientMetadata {
    ClientMetadata::from_json(&json!({
        "redirect_uris": ["https://app.example.com/cb"], "grant_types": grants
    }))
    .unwrap()
}

pub(crate) async fn client(stores: &Stores, org_id: Uuid) -> String {
    let new = NewOAuthClient {
        client_id: generate_client_id(),
        org_id,
        metadata: metadata(&["authorization_code", "client_credentials"]),
        source: ClientSource::Admin,
        secret_hash: Some("argon2-hash".into()),
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: None,
        created_by: None,
    };
    stores.oauth_clients.create(new).await.unwrap().client_id
}

fn account(client_id: &str, username: &str) -> ServiceAccount {
    ServiceAccount {
        user_id: client_subject_uuid(client_id),
        client_id: client_id.to_string(),
        username: username.to_string(),
        enabled: true,
        first_name: None,
        last_name: None,
        attributes: json!({}),
        created_at: DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap(),
    }
}

/// A service account is found by id and by client in its own realm, is
/// changed and deleted there, and is no member of the organization.
pub async fn a_service_account_is_stored_in_its_realm(stores: &Stores) {
    let store = keycloak(stores);
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let (robot, second) = (client(stores, acme).await, client(stores, acme).await);
    assert_eq!(store.client_service_account(&robot).await.unwrap(), None);

    let mut wanted = account(&robot, "service-account-robot");
    let id = wanted.user_id;
    assert!(store.create_service_account(acme, &wanted).await.unwrap());
    // Again: the one it has stays.
    let mut again = wanted.clone();
    again.enabled = false;
    assert!(store.create_service_account(acme, &again).await.unwrap());
    // Usernames are unique.
    let taken = account(&second, "service-account-robot");
    assert!(!store.create_service_account(acme, &taken).await.unwrap());
    assert_eq!(store.client_service_account(&second).await.unwrap(), None);
    let first = account(&second, "service-account-another");
    assert!(store.create_service_account(acme, &first).await.unwrap());

    let found = store.service_account(acme, id).await.unwrap();
    assert_eq!(found.as_ref(), Some(&wanted));
    let found = store.client_service_account(&robot).await.unwrap();
    assert_eq!(found.as_ref(), Some(&wanted));
    let listed = store.service_accounts(acme).await.unwrap();
    assert_eq!(listed, [first, wanted.clone()], "by username");
    assert_eq!(store.service_account(other, id).await.unwrap(), None);
    assert!(store.service_accounts(other).await.unwrap().is_empty());
    assert!(stores.orgs.list_members(acme).await.unwrap().is_empty());

    wanted.enabled = false;
    wanted.first_name = Some("Nightly".into());
    wanted.last_name = Some("Job".into());
    wanted.attributes = json!({ "team": ["ops"] });
    store.update_service_account(&wanted).await.unwrap();
    let found = store.service_account(acme, id).await.unwrap();
    assert_eq!(found.as_ref(), Some(&wanted));

    store.delete_service_account(other, id).await.unwrap();
    assert!(store.service_account(acme, id).await.unwrap().is_some());
    store.delete_service_account(acme, id).await.unwrap();
    assert_eq!(store.service_account(acme, id).await.unwrap(), None);
}

/// A service account ends with its client, and with the client's
/// `client_credentials` grant.
pub async fn a_service_account_goes_with_its_client_and_the_grant(stores: &Stores) {
    let store = keycloak(stores);
    let acme = org(stores, "Acme").await;
    let (kept, deleted) = (client(stores, acme).await, client(stores, acme).await);
    for (client, name) in [
        (&kept, "service-account-a"),
        (&deleted, "service-account-b"),
    ] {
        let account = account(client, name);
        assert!(store.create_service_account(acme, &account).await.unwrap());
    }
    let clients = &stores.oauth_clients;
    let same = metadata(&["client_credentials"]);
    clients.update_metadata(&kept, &same).await.unwrap();
    assert!(store.client_service_account(&kept).await.unwrap().is_some());
    let without = metadata(&["authorization_code"]);
    clients.update_metadata(&kept, &without).await.unwrap();
    assert_eq!(store.client_service_account(&kept).await.unwrap(), None);
    clients.delete(&deleted).await.unwrap();
    assert!(store.service_accounts(acme).await.unwrap().is_empty());
}

/// It holds roles directly, through composites and through its groups, and
/// what it held does not come back with a new one.
pub async fn a_service_account_holds_roles_and_groups(stores: &Stores) {
    let store = keycloak(stores);
    let acme = org(stores, "Acme").await;
    let robot = client(stores, acme).await;
    let wanted = account(&robot, "service-account-robot");
    let id = wanted.user_id;
    assert!(store.create_service_account(acme, &wanted).await.unwrap());
    let mut ids = Vec::new();
    for (name, client_id) in [
        ("writer", None),
        ("reader", None),
        ("auditor", None),
        ("run", Some(robot.clone())),
        ("unheld", None),
    ] {
        let role = KeycloakRole {
            role_id: Uuid::now_v7(),
            client_id,
            name: name.into(),
            description: None,
            attributes: json!({}),
        };
        assert!(store.create_role(acme, &role).await.unwrap());
        ids.push(role.role_id);
    }
    let [writer, reader, auditor, run, _] = ids[..] else {
        unreachable!()
    };
    store.add_composite(writer, reader).await.unwrap();
    let group = stores.groups.create_group(acme, "jobs", None).await;
    let group = group.unwrap().group_id;
    let holder = RoleHolder::ServiceAccount(id);
    for (holder, role) in [
        (holder, writer),
        (holder, run),
        (RoleHolder::Group(group), auditor),
    ] {
        let mapped = store.set_role_mapping(acme, holder, role, true);
        mapped.await.unwrap();
    }
    for member in [true, true] {
        let set = store.set_service_account_group(id, group, member);
        set.await.unwrap();
    }

    assert_eq!(store.service_account_groups(id).await.unwrap(), [group]);
    assert_eq!(store.group_paths(acme, id).await.unwrap(), ["/jobs"]);
    assert_eq!(store.role_members(acme, writer).await.unwrap(), [id]);
    let direct = store.held_roles(acme, holder).await.unwrap();
    let direct: Vec<Uuid> = direct.iter().map(|r| r.role_id).collect();
    assert_eq!(direct, [run, writer], "by name");
    let held = store.effective_roles(acme, id).await.unwrap();
    assert_eq!(held, HashSet::from([writer, reader, auditor, run]));
    let claims = store.role_claims(acme, id).await.unwrap();
    assert_eq!(claims.realm, ["auditor", "reader", "writer"]);
    assert_eq!(claims.clients.len(), 1);
    assert_eq!(claims.clients[&robot], ["run"]);

    let left = store.set_service_account_group(id, group, false);
    left.await.unwrap();
    let held = store.effective_roles(acme, id).await.unwrap();
    assert_eq!(held, HashSet::from([writer, reader, run]));

    store.delete_service_account(acme, id).await.unwrap();
    assert!(store.create_service_account(acme, &wanted).await.unwrap());
    assert!(store.effective_roles(acme, id).await.unwrap().is_empty());
}

/// Each realm has its own `realm-management` client and roles, made once.
pub async fn a_realm_gets_its_admin_roles_once(stores: &Stores) {
    let store = keycloak(stores);
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    for _ in 0..2 {
        store.seed_realm_management(acme).await.unwrap();
    }
    store.seed_realm_management(other).await.unwrap();
    let client_id = realm_management_client_id(acme);
    let named = store.hekatekey_client_id(acme, REALM_MANAGEMENT).await;
    assert_eq!(named.unwrap().as_deref(), Some(client_id.as_str()));
    let client = stores.oauth_clients.get(&client_id).await.unwrap().unwrap();
    assert_eq!(client.org_id, Some(acme));
    assert!(client.metadata.grant_types().is_empty());
    assert!(!client.has_secret);

    let ids = |org| -> HashSet<Uuid> { AdminRole::ALL.iter().map(|r| r.id(org)).collect() };
    let roles = store.roles(acme, Some(&client_id)).await.unwrap();
    let found: HashSet<Uuid> = roles.iter().map(|r| r.role_id).collect();
    assert_eq!(found, ids(acme));
    assert_eq!(roles.len(), AdminRole::ALL.len());
    assert!(found.is_disjoint(&ids(other)));

    let robot = self::client(stores, acme).await;
    let wanted = account(&robot, "service-account-robot");
    assert!(store.create_service_account(acme, &wanted).await.unwrap());
    let holder = RoleHolder::ServiceAccount(wanted.user_id);
    let granted = store.set_role_mapping(acme, holder, AdminRole::RealmAdmin.id(acme), true);
    granted.await.unwrap();
    let held = store.effective_roles(acme, wanted.user_id).await.unwrap();
    assert_eq!(held, ids(acme), "realm-admin contains the others");
}

/// Each realm has a `broker` client whose role reads stored tokens.
pub async fn a_realm_gets_its_broker_client_once(stores: &Stores) {
    let store = keycloak(stores);
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let role_id = store.seed_broker(acme).await.unwrap();
    assert_eq!(store.seed_broker(acme).await.unwrap(), role_id);
    assert_ne!(store.seed_broker(other).await.unwrap(), role_id);
    let client_id = broker_client_id(acme);
    let named = store.hekatekey_client_id(acme, BROKER).await.unwrap();
    assert_eq!(named.as_deref(), Some(client_id.as_str()));
    let client = stores.oauth_clients.get(&client_id).await.unwrap().unwrap();
    assert!(client.metadata.grant_types().is_empty() && !client.has_secret);
    let roles = store.roles(acme, Some(&client_id)).await.unwrap();
    let names: Vec<_> = roles.iter().map(|r| (r.role_id, r.name.as_str())).collect();
    assert_eq!(names, [(role_id, READ_TOKEN)]);
}

/// The mail server of a realm is the realm's own, and comes back as it was
/// written, always with the password written with it.
pub async fn a_realm_keeps_its_mail_server_and_password_together(stores: &Stores) {
    let store = keycloak(stores);
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let server = |byte: u8, sealed: bool| {
        let fields = json!({ "host": format!("mail{byte}.test"), "password": "**********" });
        RealmMailServer {
            fields: fields.as_object().unwrap().clone(),
            password: sealed.then(|| SealedPrivateKey {
                kek_id: "kek-1".to_string(),
                wrapped_dek: vec![byte; 32],
                dek_nonce: vec![byte + 1; 12],
                ciphertext: vec![byte + 2, 0, 255],
                nonce: vec![byte + 3; 12],
            }),
        }
    };
    let same = |found: &RealmMailServer, wanted: &RealmMailServer| {
        assert_eq!(found.fields, wanted.fields);
        let parts = |server: &RealmMailServer| {
            let sealed = server.password.clone()?;
            Some((
                sealed.kek_id,
                sealed.wrapped_dek,
                sealed.dek_nonce,
                sealed.ciphertext,
                sealed.nonce,
            ))
        };
        assert_eq!(parts(found), parts(wanted));
    };
    let read = |org| store.realm_mail_server(org);
    assert!(read(acme).await.unwrap().is_none());
    // The last one leaves no password of the ones before.
    for (byte, sealed) in [(1, true), (9, true), (20, false)] {
        let wanted = server(byte, sealed);
        let set = store.set_realm_mail_server(acme, Some(&wanted));
        set.await.unwrap();
        same(&read(acme).await.unwrap().unwrap(), &wanted);
    }
    let (last, one, two) = (server(20, false), server(30, true), server(40, true));
    for _ in 0..10 {
        let (a, b, seen) = tokio::join!(
            store.set_realm_mail_server(acme, Some(&one)),
            store.set_realm_mail_server(acme, Some(&two)),
            read(acme),
        );
        a.unwrap();
        b.unwrap();
        for found in [seen, read(acme).await] {
            let found = found.unwrap().unwrap();
            let whole = [&one, &two, &last]
                .into_iter()
                .find(|written| written.fields == found.fields);
            same(&found, whole.expect("one that was written"));
        }
    }
    assert!(read(other).await.unwrap().is_none());
    for _ in 0..2 {
        store.set_realm_mail_server(acme, None).await.unwrap();
        assert!(read(acme).await.unwrap().is_none());
    }
}

/// The attributes of a group are replaced whole, by its own realm only, and
/// go with it.
pub async fn a_group_keeps_its_attributes_in_its_realm(stores: &Stores) {
    let store = keycloak(stores);
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let group = stores.groups.create_group(acme, "bakers", None).await;
    let group = group.unwrap().group_id;
    let read = |org| store.group_attributes(org);
    assert!(read(acme).await.unwrap().is_empty());
    for wanted in [json!({ "floor": ["1"], "shift": ["a", "b"] }), json!({})] {
        let set = store.set_group_attributes(acme, group, &wanted);
        set.await.unwrap();
        assert_eq!(read(acme).await.unwrap()[&group], wanted);
    }
    let foreign = json!({ "floor": ["9"] });
    let set = store.set_group_attributes(other, group, &foreign);
    set.await.unwrap();
    assert_eq!(read(acme).await.unwrap()[&group], json!({}));
    assert!(read(other).await.unwrap().is_empty());
    stores.groups.delete_group(acme, group).await.unwrap();
    assert!(read(acme).await.unwrap().is_empty());
}
