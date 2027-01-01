//! What a Keycloak realm adds to an organization: service accounts and the
//! roles they hold.

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::keycloak_admin_roles::{
    broker_client_id, realm_management_client_id, AdminRole, BROKER, READ_TOKEN, REALM_MANAGEMENT,
};
use hekatekey_identity::keycloak_storage::{
    ClientScopeRow, KeycloakRole, KeycloakStore, RealmMailServer, RoleHolder, ServiceAccount,
};
use hekatekey_identity::oauth_client::{
    client_subject_uuid, generate_client_id, ClientMetadata, ClientSource, NewOAuthClient,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::signing_key::SealedPrivateKey;
use serde_json::json;
use uuid::Uuid;

use crate::Stores;

pub(crate) fn keycloak(stores: &Stores) -> Arc<dyn KeycloakStore> {
    let store = stores.keycloak.clone();
    store.expect("a backend that runs these scenarios has a KeycloakStore")
}

pub(crate) async fn org(stores: &Stores, name: &str) -> Uuid {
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
    client_with_id(stores, org_id, generate_client_id()).await
}

pub(crate) async fn client_with_id(stores: &Stores, org_id: Uuid, client_id: String) -> String {
    let new = NewOAuthClient {
        client_id,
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

pub(crate) fn account(client_id: &str, username: &str) -> ServiceAccount {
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

/// A role is mapped to, and a scope linked with, what is of the same realm;
/// anything else is not found and changes nothing.
pub async fn what_a_realm_links_is_all_its_own(stores: &Stores) {
    struct Realm {
        org: Uuid,
        role: Uuid,
        scope: Uuid,
        client: String,
        /// A member, a service account and a group.
        holders: [RoleHolder; 3],
    }
    let store = keycloak(stores);
    let mut realms = Vec::new();
    for name in ["acme", "other"] {
        let org = org(stores, name).await;
        let role = KeycloakRole {
            role_id: Uuid::now_v7(),
            client_id: None,
            name: "writer".into(),
            description: None,
            attributes: json!({}),
        };
        assert!(store.create_role(org, &role).await.unwrap());
        let scope = ClientScopeRow {
            scope_id: Uuid::now_v7(),
            name: "reports".into(),
            representation: json!({}),
        };
        assert!(store.create_client_scope(org, &scope, &[]).await.unwrap());
        let client = client(stores, org).await;
        let robot = account(&client, "service-account-robot");
        assert!(store.create_service_account(org, &robot).await.unwrap());
        let user = Uuid::now_v7();
        let email = format!("ada@{name}.example.com");
        stores
            .orgs
            .upsert_user(user, Some(&email), None)
            .await
            .unwrap();
        let joined = stores
            .orgs
            .add_member(org, user, Role::Member, MemberStatus::Active);
        joined.await.unwrap();
        let group = stores.groups.create_group(org, "jobs", None).await;
        realms.push(Realm {
            org,
            role: role.role_id,
            scope: scope.scope_id,
            client,
            holders: [
                RoleHolder::User(user),
                RoleHolder::ServiceAccount(robot.user_id),
                RoleHolder::Group(group.unwrap().group_id),
            ],
        });
    }
    let [acme, other] = &realms[..] else {
        unreachable!()
    };
    let not_found = |result: Result<(), Error>| assert!(result.unwrap_err().is_not_found());

    // A client's name, roles and service account are of its own realm.
    let named = "portal";
    not_found(
        store
            .set_keycloak_client_id(acme.org, named, &other.client)
            .await
            .map(drop),
    );
    let taken = store.hekatekey_client_id(acme.org, named).await.unwrap();
    assert_eq!(taken, None);
    for _ in 0..2 {
        let set = store.set_keycloak_client_id(other.org, named, &other.client);
        assert!(set.await.unwrap());
    }
    // Renaming a client releases the old alias and claims the new one atomically.
    let renamed = "https://portal.example.test/app";
    assert!(store
        .set_keycloak_client_id(other.org, renamed, &other.client)
        .await
        .unwrap());
    assert_eq!(
        store.hekatekey_client_id(other.org, named).await.unwrap(),
        None
    );
    assert_eq!(
        store
            .hekatekey_client_id(other.org, renamed)
            .await
            .unwrap()
            .as_deref(),
        Some(other.client.as_str())
    );
    assert_eq!(
        store
            .keycloak_client_id(other.org, &other.client)
            .await
            .unwrap()
            .as_deref(),
        Some(renamed)
    );
    // Restore original alias for subsequent assertions.
    assert!(store
        .set_keycloak_client_id(other.org, named, &other.client)
        .await
        .unwrap());
    let third = org(stores, "third").await;
    for id in [realm_management_client_id(third), broker_client_id(third)] {
        client_with_id(stores, other.org, id).await;
    }
    not_found(store.seed_realm_management(third).await);
    not_found(store.seed_broker(third).await.map(drop));
    assert!(store.all_roles(third).await.unwrap().is_empty());
    let client_role = KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: Some(other.client.clone()),
        name: "run".into(),
        description: None,
        attributes: json!({}),
    };
    not_found(store.create_role(acme.org, &client_role).await.map(drop));
    let roles = store.roles(acme.org, Some(&other.client)).await.unwrap();
    assert!(roles.is_empty());
    assert!(store.create_role(other.org, &client_role).await.unwrap());
    assert!(!store.create_role(other.org, &client_role).await.unwrap());
    let unused = self::client(stores, other.org).await;
    let robot = account(&unused, "service-account-unused");
    not_found(
        store
            .create_service_account(acme.org, &robot)
            .await
            .map(drop),
    );
    let made = store.client_service_account(&unused).await.unwrap();
    assert!(made.is_none());
    for _ in 0..2 {
        assert!(store
            .create_service_account(other.org, &robot)
            .await
            .unwrap());
    }

    for (own, foreign) in acme.holders.into_iter().zip(other.holders) {
        for (org, holder, role) in [
            (acme.org, own, other.role),
            (acme.org, foreign, acme.role),
            (acme.org, foreign, other.role),
            (other.org, own, acme.role),
        ] {
            not_found(store.set_role_mapping(org, holder, role, true).await);
        }
        for _ in 0..2 {
            let mapped = store.set_role_mapping(acme.org, own, acme.role, true);
            mapped.await.unwrap();
        }
        // Taking away what is not there changes nothing.
        for (org, holder, role) in [
            (other.org, own, acme.role),
            (other.org, foreign, other.role),
        ] {
            let unmapped = store.set_role_mapping(org, holder, role, false);
            unmapped.await.unwrap();
        }
        let held = store.held_roles(acme.org, own).await.unwrap();
        assert_eq!(held.len(), 1, "{own:?}");
        assert!(store
            .held_roles(other.org, foreign)
            .await
            .unwrap()
            .is_empty());
    }
    assert_eq!(
        store.role_members(acme.org, acme.role).await.unwrap().len(),
        2
    );
    assert!(store
        .role_members(other.org, acme.role)
        .await
        .unwrap()
        .is_empty());
    for holder in acme.holders {
        let unmapped = store.set_role_mapping(acme.org, holder, acme.role, false);
        unmapped.await.unwrap();
        assert!(store.held_roles(acme.org, holder).await.unwrap().is_empty());
    }

    not_found(store.add_composite(acme.role, other.role).await);
    assert!(store
        .composite_children(acme.role)
        .await
        .unwrap()
        .is_empty());

    let (
        [_, RoleHolder::ServiceAccount(robot), RoleHolder::Group(own)],
        [.., RoleHolder::Group(foreign)],
    ) = (acme.holders, other.holders)
    else {
        unreachable!()
    };
    not_found(store.set_service_account_group(robot, foreign, true).await);
    store
        .set_service_account_group(robot, own, true)
        .await
        .unwrap();
    assert_eq!(store.service_account_groups(robot).await.unwrap(), [own]);

    not_found(
        store
            .set_realm_default_scope(acme.org, other.scope, false)
            .await,
    );
    let set = store.set_realm_default_scope(acme.org, acme.scope, false);
    set.await.unwrap();
    let defaults = store.realm_default_scopes(acme.org).await.unwrap();
    assert_eq!(defaults, [(acme.scope, false)]);
    // Asked about in another realm, a client gets none of its scopes.
    let links = store.client_scope_links(acme.org, &other.client).await;
    assert!(links.unwrap().is_empty());
    // Asking so did not count as its first time.
    let set = store.set_realm_default_scope(other.org, other.scope, true);
    set.await.unwrap();
    let links = store.client_scope_links(other.org, &other.client).await;
    assert_eq!(links.unwrap(), [(other.scope, true)]);
    let links = store.client_scope_links(acme.org, &acme.client).await;
    assert_eq!(links.unwrap(), [(acme.scope, false)]);
    let links = store.client_scope_links(other.org, &acme.client).await;
    assert!(links.unwrap().is_empty());
    not_found(
        store
            .set_client_scope_link(&acme.client, other.scope, true)
            .await,
    );
    let nobody = store.set_client_scope_link("nobody", acme.scope, true);
    let missing = nobody.await.unwrap_err();
    assert!(matches!(
        missing,
        Error::NotFound {
            entity: "Client",
            ..
        }
    ));
    let set = store.set_client_scope_link(&acme.client, acme.scope, true);
    set.await.unwrap();
    let links = store.client_scope_links(acme.org, &acme.client).await;
    assert_eq!(links.unwrap(), [(acme.scope, true)]);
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

/// Group descriptions persist per realm, can be cleared, and are isolated by org.
pub async fn a_group_keeps_its_description_in_its_realm(stores: &Stores) {
    let store = keycloak(stores);
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let group = stores
        .groups
        .create_group(acme, "ops", None)
        .await
        .unwrap()
        .group_id;
    assert!(store.group_descriptions(acme).await.unwrap().is_empty());

    store
        .set_group_description(acme, group, Some("Operations team"))
        .await
        .unwrap();
    assert_eq!(
        store
            .group_descriptions(acme)
            .await
            .unwrap()
            .get(&group)
            .map(String::as_str),
        Some("Operations team")
    );
    // Foreign org write is ignored and never leaks.
    store
        .set_group_description(other, group, Some("Foreign"))
        .await
        .unwrap();
    assert_eq!(
        store
            .group_descriptions(acme)
            .await
            .unwrap()
            .get(&group)
            .map(String::as_str),
        Some("Operations team")
    );
    assert!(store.group_descriptions(other).await.unwrap().is_empty());

    // Clearing removes the stored description.
    store
        .set_group_description(acme, group, None)
        .await
        .unwrap();
    assert!(store.group_descriptions(acme).await.unwrap().is_empty());

    store
        .set_group_description(acme, group, Some("Restored"))
        .await
        .unwrap();
    stores.groups.delete_group(acme, group).await.unwrap();
    assert!(store.group_descriptions(acme).await.unwrap().is_empty());
}

/// Moving a group updates its parent, rejects cycles and foreign parents, and supports top-level moves.
pub async fn a_group_moves_within_its_realm_without_cycles(stores: &Stores) {
    let store = keycloak(stores);
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let root = stores
        .groups
        .create_group(acme, "root", None)
        .await
        .unwrap()
        .group_id;
    let child = stores
        .groups
        .create_group(acme, "child", Some(root))
        .await
        .unwrap()
        .group_id;
    let grand = stores
        .groups
        .create_group(acme, "grand", Some(child))
        .await
        .unwrap()
        .group_id;
    let sibling = stores
        .groups
        .create_group(acme, "sibling", None)
        .await
        .unwrap()
        .group_id;
    let foreign = stores
        .groups
        .create_group(other, "foreign", None)
        .await
        .unwrap()
        .group_id;

    // Self-move and descendant moves are rejected as cycles (400).
    let err = store.move_group(acme, root, Some(root)).await.unwrap_err();
    assert_eq!(err.status_code(), 400);
    let err = store.move_group(acme, root, Some(grand)).await.unwrap_err();
    assert_eq!(err.status_code(), 400);

    // Cross-org target or group is not found (404).
    assert!(store
        .move_group(acme, root, Some(foreign))
        .await
        .unwrap_err()
        .is_not_found());
    assert!(store
        .move_group(other, root, Some(foreign))
        .await
        .unwrap_err()
        .is_not_found());
    assert!(store
        .move_group(acme, Uuid::now_v7(), None)
        .await
        .unwrap_err()
        .is_not_found());

    // Move `child` (with its `grand` descendant) under `sibling`.
    store.move_group(acme, child, Some(sibling)).await.unwrap();
    let moved = stores.groups.get_group(acme, child).await.unwrap();
    assert_eq!(moved.parent_group_id, Some(sibling));
    // Now moving `sibling` under `grand` must also be detected as a cycle.
    let err = store
        .move_group(acme, sibling, Some(grand))
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 400);

    // Move `child` back to top level.
    store.move_group(acme, child, None).await.unwrap();
    let top = stores.groups.get_group(acme, child).await.unwrap();
    assert_eq!(top.parent_group_id, None);
}

/// `set_keycloak_client_id` enforces realm-wide uniqueness across aliases,
/// non-aliased internal OAuth `client_id`s, and renames back to a client's own
/// internal `client_id`, and `update_service_account` atomically renames the
/// service account's username.
pub async fn client_id_rename_checks_alias_and_unaliased_conflicts(stores: &Stores) {
    let store = keycloak(stores);
    let acme = org(stores, "Acme").await;

    // 1. Alias conflict & non-aliased internal client_id conflict.
    let raw_unaliased = client_with_id(stores, acme, "raw-unaliased".into()).await;
    let client_a = client_with_id(stores, acme, "reclaim-me".into()).await;
    let client_b = client(stores, acme).await;

    // Client A renames away from its internal `client_id` ("reclaim-me") to a URL alias.
    let url_a = "https://moved-a.example.test/app";
    assert!(store
        .set_keycloak_client_id(acme, url_a, &client_a)
        .await
        .unwrap());

    // Client B cannot steal Client A's active alias.
    assert!(!store
        .set_keycloak_client_id(acme, url_a, &client_b)
        .await
        .unwrap());
    assert_eq!(
        store.keycloak_client_id(acme, &client_b).await.unwrap(),
        None
    );

    // Client A cannot collide with an unaliased OAuth client's internal `client_id`.
    assert!(!store
        .set_keycloak_client_id(acme, &raw_unaliased, &client_a)
        .await
        .unwrap());
    assert_eq!(
        store
            .keycloak_client_id(acme, &client_a)
            .await
            .unwrap()
            .as_deref(),
        Some(url_a)
    );

    // 2. Client B claims the freed "reclaim-me" name; Client A MUST NOT be able
    // to rename back to its own internal `client_id` while Client B holds it.
    assert!(store
        .set_keycloak_client_id(acme, "reclaim-me", &client_b)
        .await
        .unwrap());
    assert!(!store
        .set_keycloak_client_id(acme, "reclaim-me", &client_a)
        .await
        .unwrap());
    assert_eq!(
        store
            .keycloak_client_id(acme, &client_a)
            .await
            .unwrap()
            .as_deref(),
        Some(url_a)
    );
    assert_eq!(
        store
            .hekatekey_client_id(acme, "reclaim-me")
            .await
            .unwrap()
            .as_deref(),
        Some(client_b.as_str())
    );

    // Once Client B moves away, Client A can rename back to "reclaim-me".
    assert!(store
        .set_keycloak_client_id(acme, "moved-b", &client_b)
        .await
        .unwrap());
    assert!(store
        .set_keycloak_client_id(acme, "reclaim-me", &client_a)
        .await
        .unwrap());
    assert_eq!(
        store
            .hekatekey_client_id(acme, "reclaim-me")
            .await
            .unwrap()
            .as_deref(),
        Some(client_a.as_str())
    );

    // 3. Service account username rename releases the old username and prevents duplicates.
    let mut sa_a = account(&client_a, "service-account-reclaim-me");
    let sa_b = account(&client_b, "service-account-moved-b");
    assert!(store.create_service_account(acme, &sa_a).await.unwrap());
    assert!(store.create_service_account(acme, &sa_b).await.unwrap());

    // Renaming to another service account's username fails cleanly.
    let mut clash = sa_a.clone();
    clash.username = "service-account-moved-b".into();
    assert!(store.update_service_account(&clash).await.is_err());

    // Renaming to a free username succeeds and frees the old username for reuse.
    sa_a.username = "service-account-renamed-a".into();
    store.update_service_account(&sa_a).await.unwrap();
    assert_eq!(
        store
            .client_service_account(&client_a)
            .await
            .unwrap()
            .unwrap()
            .username,
        "service-account-renamed-a"
    );
    let client_c = client(stores, acme).await;
    let sa_c = account(&client_c, "service-account-reclaim-me");
    assert!(store.create_service_account(acme, &sa_c).await.unwrap());

    // Deleting a renamed client succeeds cleanly without touching another client's name.
    assert!(stores.oauth_clients.delete(&client_b).await.unwrap());
    assert_eq!(
        store
            .hekatekey_client_id(acme, "reclaim-me")
            .await
            .unwrap()
            .as_deref(),
        Some(client_a.as_str())
    );
}
