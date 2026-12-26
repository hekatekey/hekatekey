//! Resource servers: their settings, resources and policies, and what is
//! left of a policy when something it named is gone. Run with
//! [`crate::authorization_services_contract!`].

use std::collections::BTreeMap;
use std::sync::Arc;

use hekatekey_identity::authorization_services::uma::{NewTicket, Ticket, TicketQuery};
use hekatekey_identity::authorization_services::{
    Applied, AuthorizationServicesStore, Change, Enforcement, Logic, Owner, Policy, PolicyKind,
    Reference, Resource, ResourceQuery, ResourceServer, Scope, Settings, Strategy, Target,
};
use hekatekey_identity::keycloak_storage::{ClientScopeRow, KeycloakRole};
use hekatekey_identity::oauth_client::{
    client_subject_uuid, ClientMetadata, ClientSource, NewOAuthClient,
};
use hekatekey_identity::role::{MemberStatus, Role};
use serde_json::json;
use uuid::Uuid;

use crate::keycloak::{account, client, keycloak, org};
use crate::Stores;

/// What these scenarios use, which a backend may not have yet.
#[derive(Clone)]
pub struct AuthorizationServicesStores {
    pub stores: Stores,
    pub authorization_services: Arc<dyn AuthorizationServicesStore>,
}

fn scope(name: &str) -> Scope {
    Scope {
        id: Uuid::new_v4(),
        name: name.into(),
        display_name: None,
        icon_uri: None,
    }
}

fn resource(name: &str, scopes: &[&Scope]) -> Resource {
    Resource {
        id: Uuid::new_v4(),
        name: name.into(),
        display_name: None,
        kind: None,
        uris: Vec::new(),
        icon_uri: None,
        owner: Owner::Server,
        owner_managed_access: false,
        attributes: BTreeMap::new(),
        scopes: scopes.iter().map(|scope| scope.id).collect(),
    }
}

fn policy(name: &str, kind: PolicyKind) -> Policy {
    Policy {
        id: Uuid::new_v4(),
        name: name.into(),
        description: None,
        kind,
        logic: Logic::Positive,
        strategy: Strategy::Unanimous,
        resource_type: None,
        references: Vec::new(),
        settings: BTreeMap::new(),
        resources: Vec::new(),
        scopes: Vec::new(),
        policies: Vec::new(),
    }
}

fn naming(name: &str, kind: PolicyKind, target: Target) -> Policy {
    let target = Some(target);
    Policy {
        references: vec![Reference { target, flag: true }],
        ..policy(name, kind)
    }
}

async fn member(stores: &Stores, org_id: Uuid) -> Uuid {
    let id = Uuid::now_v7();
    let email = format!("{id}@example.test");
    let orgs = &stores.orgs;
    orgs.upsert_user(id, Some(&email), None).await.unwrap();
    orgs.add_member(org_id, id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    id
}

async fn server(stores: &AuthorizationServicesStores, org_id: Uuid) -> String {
    let id = client(&stores.stores, org_id).await;
    let store = &stores.authorization_services;
    assert!(store
        .enable(org_id, &ResourceServer::new(&id))
        .await
        .unwrap());
    id
}

async fn read(stores: &AuthorizationServicesStores, client: &str) -> Settings {
    let settings = stores.authorization_services.settings(client).await;
    settings.unwrap().expect("a resource server")
}

pub async fn a_client_of_the_realm_becomes_a_resource_server_once(
    stores: &AuthorizationServicesStores,
) {
    let store = &stores.authorization_services;
    let acme = org(&stores.stores, "Acme").await;
    let other = org(&stores.stores, "Other").await;
    let api = client(&stores.stores, acme).await;
    assert_eq!(store.settings(&api).await.unwrap(), None);
    let new = ResourceServer::new(&api);
    assert!(!store.enable(other, &new).await.unwrap());
    assert!(store.enable(acme, &new).await.unwrap());
    let changed = ResourceServer {
        allow_remote_resource_management: false,
        enforcement: Enforcement::Disabled,
        strategy: Strategy::Consensus,
        ..new.clone()
    };
    assert!(!store.enable(acme, &changed).await.unwrap(), "it is one");
    let empty = |server| Settings {
        server,
        scopes: Vec::new(),
        policies: Vec::new(),
    };
    assert_eq!(read(stores, &api).await, empty(new.clone()));
    let applied = store.apply(&api, &[Change::Server(changed.clone())]).await;
    assert_eq!(applied.unwrap(), Applied::Done);
    assert_eq!(read(stores, &api).await, empty(changed));

    let view = scope("view");
    let album = resource("album", &[&view]);
    let changes = [Change::PutScope(view), Change::PutResource(album)];
    assert_eq!(store.apply(&api, &changes).await.unwrap(), Applied::Done);
    assert!(store.disable(&api).await.unwrap());
    assert!(!store.disable(&api).await.unwrap());
    assert_eq!(store.settings(&api).await.unwrap(), None);
    let applied = store.apply(&api, &changes).await.unwrap();
    assert_eq!(applied, Applied::Missing);
    // Turned on again, it starts empty.
    assert!(store.enable(acme, &new).await.unwrap());
    assert_eq!(read(stores, &api).await, empty(new));
    let left = store.resources(&api, &ResourceQuery::default()).await;
    assert!(left.unwrap().is_empty());

    stores.stores.oauth_clients.delete(&api).await.unwrap();
    assert_eq!(store.settings(&api).await.unwrap(), None);
}

pub async fn a_resource_server_reads_back_what_was_written(stores: &AuthorizationServicesStores) {
    let store = &stores.authorization_services;
    let acme = org(&stores.stores, "Acme").await;
    let api = server(stores, acme).await;
    let alice = member(&stores.stores, acme).await;
    let robot = client(&stores.stores, acme).await;
    let robot_user = account(&robot, "service-account-robot");
    keycloak(&stores.stores)
        .create_service_account(acme, &robot_user)
        .await
        .unwrap();

    let mut edit = scope("edit");
    let view = Scope {
        display_name: Some("View".into()),
        icon_uri: Some("https://x/i".into()),
        ..scope("view")
    };
    let album = Resource {
        display_name: Some("Album".into()),
        kind: Some("urn:album".into()),
        uris: vec!["/album/{id}".into(), "/Album".into()],
        icon_uri: Some("https://x/a".into()),
        owner_managed_access: true,
        attributes: BTreeMap::from([("k".to_string(), vec!["v".to_string(), "w".to_string()])]),
        ..resource("album", &[&edit, &view])
    };
    // A name is unique for an owner.
    let of_alice = Resource {
        owner: Owner::User(alice),
        ..resource("album", &[])
    };
    let of_robot = Resource {
        owner: Owner::User(robot_user.user_id),
        ..resource("100%_done", &[&view])
    };
    let mut users = naming("users", PolicyKind::User, Target::User(alice));
    users.references.push(Reference {
        target: Some(Target::User(robot_user.user_id)),
        flag: false,
    });
    let clients = Policy {
        logic: Logic::Negative,
        ..naming("clients", PolicyKind::Client, Target::Client(robot.clone()))
    };
    let owners = naming(
        "owners",
        PolicyKind::Role,
        Target::MembershipRole(Role::Owner),
    );
    let hours = Policy {
        description: Some("Office hours".into()),
        settings: BTreeMap::from([("hour".to_string(), "9".to_string())]),
        ..policy("hours", PolicyKind::Time)
    };
    let about = Policy {
        strategy: Strategy::Affirmative,
        resources: vec![album.id],
        scopes: vec![edit.id, view.id],
        policies: vec![clients.id, users.id],
        ..policy("about", PolicyKind::Scope)
    };
    let typed = Policy {
        resource_type: Some("urn:album".into()),
        policies: vec![hours.id, owners.id],
        ..policy("typed", PolicyKind::Resource)
    };
    let policies = [&about, &clients, &hours, &owners, &typed, &users].map(Clone::clone);
    let changes: Vec<Change> = [&view, &edit]
        .map(|scope| Change::PutScope(scope.clone()))
        .into_iter()
        .chain([&of_alice, &album, &of_robot].map(|r| Change::PutResource(r.clone())))
        .chain(
            [&hours, &owners, &users, &clients, &typed, &about]
                .map(|p| Change::PutPolicy(p.clone())),
        )
        .collect();
    assert_eq!(store.apply(&api, &changes).await.unwrap(), Applied::Done);
    let settings = read(stores, &api).await;
    assert_eq!(settings.scopes, [edit.clone(), view.clone()], "by name");
    assert_eq!(settings.policies, policies, "by name");

    let all = ResourceQuery::default();
    let find = |query: ResourceQuery| {
        let api = &api;
        async move {
            let found = store.resources(api, &query).await.unwrap();
            found.iter().map(|r| r.id).collect::<Vec<_>>()
        }
    };
    let found = store.resources(&api, &all).await.unwrap();
    assert_eq!(found.len(), 3);
    for wanted in [&album, &of_alice, &of_robot] {
        assert!(found.contains(wanted), "{wanted:?}");
    }
    assert_eq!(found[0], of_robot, "by name");
    let text = |text: &str| Some(text.to_string());
    for (query, expected) in [
        (
            ResourceQuery {
                ids: Some(vec![album.id]),
                ..all.clone()
            },
            vec![album.id],
        ),
        (
            ResourceQuery {
                mentioned: Some(vec!["album".into()]),
                ..all.clone()
            },
            vec![album.id],
        ),
        (
            ResourceQuery {
                mentioned: Some(vec![of_robot.id.to_string()]),
                ..all.clone()
            },
            vec![of_robot.id],
        ),
        (
            ResourceQuery {
                name: text("ALBUM"),
                owner: Some(Owner::Server),
                ..all.clone()
            },
            vec![album.id],
        ),
        (
            ResourceQuery {
                name: text("alb"),
                ..all.clone()
            },
            vec![],
        ),
        (
            ResourceQuery {
                name_like: text("0%_D"),
                ..all.clone()
            },
            vec![of_robot.id],
        ),
        (
            ResourceQuery {
                name_like: text("0*e"),
                ..all.clone()
            },
            vec![of_robot.id],
        ),
        (
            ResourceQuery {
                name_like: text("0_d"),
                ..all.clone()
            },
            vec![],
        ),
        (
            ResourceQuery {
                kind_like: text("ALBUM"),
                ..all.clone()
            },
            vec![album.id],
        ),
        (
            ResourceQuery {
                kind: text("urn:album"),
                ..all.clone()
            },
            vec![album.id],
        ),
        (
            ResourceQuery {
                kind: text("urn"),
                ..all.clone()
            },
            vec![],
        ),
        (
            ResourceQuery {
                uri: text("/album"),
                ..all.clone()
            },
            vec![album.id],
        ),
        (
            ResourceQuery {
                with_uris: true,
                ..all.clone()
            },
            vec![album.id],
        ),
        (
            ResourceQuery {
                owner: Some(Owner::User(alice)),
                ..all.clone()
            },
            vec![of_alice.id],
        ),
        (
            ResourceQuery {
                owner: Some(Owner::User(robot_user.user_id)),
                ..all.clone()
            },
            vec![of_robot.id],
        ),
        (
            ResourceQuery {
                any_scope: Some(vec![view.id]),
                ..all.clone()
            },
            vec![of_robot.id, album.id],
        ),
        (
            ResourceQuery {
                any_scope: Some(vec![]),
                ..all.clone()
            },
            vec![],
        ),
        (
            ResourceQuery {
                max: Some(1),
                ..all.clone()
            },
            vec![of_robot.id],
        ),
        (
            ResourceQuery {
                first: 3,
                ..all.clone()
            },
            vec![],
        ),
    ] {
        assert_eq!(find(query.clone()).await, expected, "{query:?}");
    }

    // Written over: what is no longer there is gone.
    edit.name = "modify".into();
    let plain = Resource {
        id: album.id,
        ..resource("record", &[&edit])
    };
    let simple = Policy {
        id: about.id,
        policies: vec![users.id],
        ..policy("simple", PolicyKind::Scope)
    };
    let changes = [
        Change::PutScope(edit.clone()),
        Change::PutResource(plain.clone()),
        Change::PutPolicy(simple.clone()),
        Change::DeletePolicy(typed.id),
        Change::DeleteResource(of_alice.id),
        Change::DeleteScope(view.id),
    ];
    assert_eq!(store.apply(&api, &changes).await.unwrap(), Applied::Done);
    let settings = read(stores, &api).await;
    assert_eq!(settings.scopes, [edit]);
    assert_eq!(settings.policies, [clients, hours, owners, simple, users]);
    let left = store.resources(&api, &all).await.unwrap();
    let of_robot = Resource {
        scopes: Vec::new(),
        ..of_robot
    };
    assert_eq!(left, [of_robot, plain]);
}

pub async fn changes_are_made_together_or_not_at_all(stores: &AuthorizationServicesStores) {
    let store = &stores.authorization_services;
    let acme = org(&stores.stores, "Acme").await;
    let elsewhere = org(&stores.stores, "Elsewhere").await;
    let (api, second) = (server(stores, acme).await, server(stores, acme).await);
    let stranger = member(&stores.stores, elsewhere).await;
    let theirs = client(&stores.stores, elsewhere).await;
    let (view, album) = (scope("view"), resource("album", &[]));
    let hours = Policy {
        settings: BTreeMap::from([("hour".to_string(), "9".to_string())]),
        ..policy("hours", PolicyKind::Time)
    };
    let first = [
        Change::PutScope(view.clone()),
        Change::PutResource(album.clone()),
        Change::PutPolicy(hours.clone()),
    ];
    assert_eq!(store.apply(&api, &first).await.unwrap(), Applied::Done);
    let before = read(stores, &api).await;

    let conflicts = [
        Change::PutScope(scope("view")),
        Change::PutResource(resource("album", &[])),
        Change::PutPolicy(policy("hours", PolicyKind::Time)),
    ];
    let link = |change: fn(&mut Policy, Uuid), id| {
        let mut policy = policy("new", PolicyKind::Scope);
        change(&mut policy, id);
        Change::PutPolicy(policy)
    };
    let nobody = Uuid::new_v4();
    let missing = [
        Change::PutResource(resource("new", &[&scope("unsaved")])),
        Change::PutResource(Resource {
            owner: Owner::User(stranger),
            ..resource("new", &[])
        }),
        link(|policy, id| policy.resources = vec![id], nobody),
        link(|policy, id| policy.scopes = vec![id], nobody),
        link(|policy, id| policy.policies = vec![id], nobody),
        Change::PutPolicy(naming("new", PolicyKind::User, Target::User(stranger))),
        Change::PutPolicy(naming("new", PolicyKind::Client, Target::Client(theirs))),
        Change::PutPolicy(naming("new", PolicyKind::Role, Target::Role(nobody))),
        Change::PutPolicy(naming("new", PolicyKind::Group, Target::Group(nobody))),
        Change::PutPolicy(naming(
            "new",
            PolicyKind::ClientScope,
            Target::ClientScope(nobody),
        )),
    ];
    let cases = (conflicts
        .into_iter()
        .map(|change| (change, Applied::Conflict)))
    .chain(missing.into_iter().map(|change| (change, Applied::Missing)));
    for (change, expected) in cases {
        let changes = [Change::PutScope(scope("extra")), change.clone()];
        let applied = store.apply(&api, &changes).await.unwrap();
        assert_eq!(applied, expected, "{change:?}");
        assert_eq!(read(stores, &api).await, before, "{change:?}");
    }

    // Another resource server neither takes, uses nor deletes them.
    for change in &first {
        let applied = store.apply(&second, std::slice::from_ref(change)).await;
        assert_eq!(applied.unwrap(), Applied::Conflict, "{change:?}");
    }
    for change in [
        Change::PutResource(resource("new", &[&view])),
        link(|policy, id| policy.resources = vec![id], album.id),
        link(|policy, id| policy.scopes = vec![id], view.id),
        link(|policy, id| policy.policies = vec![id], hours.id),
    ] {
        let applied = store.apply(&second, &[change]).await.unwrap();
        assert_eq!(applied, Applied::Missing);
    }
    let deletions = [
        Change::DeleteScope(view.id),
        Change::DeleteResource(album.id),
        Change::DeletePolicy(hours.id),
    ];
    store.apply(&second, &deletions).await.unwrap();
    assert_eq!(read(stores, &api).await, before);
    let mine = ResourceQuery {
        ids: Some(vec![album.id]),
        ..ResourceQuery::default()
    };
    assert_eq!(store.resources(&api, &mine).await.unwrap(), [album]);
    assert!(store.resources(&second, &mine).await.unwrap().is_empty());
}

pub async fn a_policy_does_not_find_a_new_thing_under_an_old_id(
    stores: &AuthorizationServicesStores,
) {
    let store = &stores.authorization_services;
    let base = &stores.stores;
    let keycloak = keycloak(base);
    let acme = org(base, "Acme").await;
    let api = server(stores, acme).await;
    let alice = member(base, acme).await;
    let robot = client(base, acme).await;
    let robot_user = account(&robot, "service-account-robot");
    keycloak
        .create_service_account(acme, &robot_user)
        .await
        .unwrap();
    let role = KeycloakRole {
        role_id: Uuid::new_v4(),
        client_id: None,
        name: "reader".into(),
        description: None,
        attributes: json!({}),
    };
    assert!(keycloak.create_role(acme, &role).await.unwrap());
    let group = base.groups.create_group(acme, "eng", None).await.unwrap();
    let client_scope = ClientScopeRow {
        scope_id: Uuid::new_v4(),
        name: "payments".into(),
        representation: json!({}),
    };
    assert!(keycloak
        .create_client_scope(acme, &client_scope)
        .await
        .unwrap());
    let client_scope = client_scope.scope_id;

    let policies = [
        naming("client", PolicyKind::Client, Target::Client(robot.clone())),
        naming("group", PolicyKind::Group, Target::Group(group.group_id)),
        naming("robot", PolicyKind::User, Target::User(robot_user.user_id)),
        naming("role", PolicyKind::Role, Target::Role(role.role_id)),
        naming(
            "scope",
            PolicyKind::ClientScope,
            Target::ClientScope(client_scope),
        ),
        naming("user", PolicyKind::User, Target::User(alice)),
    ];
    let changes = policies.clone().map(Change::PutPolicy);
    assert_eq!(store.apply(&api, &changes).await.unwrap(), Applied::Done);
    assert_eq!(read(stores, &api).await.policies, policies);

    base.oauth_clients.delete(&robot).await.unwrap();
    base.groups
        .delete_group(acme, group.group_id)
        .await
        .unwrap();
    keycloak.delete_role(acme, role.role_id).await.unwrap();
    keycloak
        .delete_client_scope(acme, client_scope)
        .await
        .unwrap();
    base.orgs.remove_member(acme, alice).await.unwrap();
    // The same ids again.
    let again = NewOAuthClient {
        client_id: robot.clone(),
        org_id: acme,
        metadata: ClientMetadata::from_json(&json!({
            "redirect_uris": [], "grant_types": ["client_credentials"]
        }))
        .unwrap(),
        source: ClientSource::Admin,
        secret_hash: Some("argon2-hash".into()),
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: None,
        created_by: None,
    };
    base.oauth_clients.create(again).await.unwrap();
    assert_eq!(robot_user.user_id, client_subject_uuid(&robot));
    keycloak
        .create_service_account(acme, &robot_user)
        .await
        .unwrap();
    assert!(keycloak.create_role(acme, &role).await.unwrap());
    base.orgs
        .add_member(acme, alice, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let left = read(stores, &api).await.policies;
    assert_eq!(left.len(), policies.len());
    for policy in left {
        let gone = policy.references.iter().all(|r| r.target.is_none());
        assert!(gone, "{policy:?}");
    }
}

pub async fn a_permission_goes_with_the_last_resource_it_was_about(
    stores: &AuthorizationServicesStores,
) {
    let store = &stores.authorization_services;
    let acme = org(&stores.stores, "Acme").await;
    let api = server(stores, acme).await;
    let alice = member(&stores.stores, acme).await;
    let own = resource("own", &[]);
    let of_alice = Resource {
        owner: Owner::User(alice),
        ..resource("hers", &[])
    };
    let about = |name: &str, resources: &[&Resource]| Policy {
        resources: resources.iter().map(|resource| resource.id).collect(),
        ..policy(name, PolicyKind::Scope)
    };
    let changes = [
        Change::PutResource(own.clone()),
        Change::PutResource(of_alice.clone()),
        Change::PutPolicy(about("any", &[])),
        Change::PutPolicy(about("both", &[&of_alice, &own])),
        Change::PutPolicy(about("hers", &[&of_alice])),
    ];
    assert_eq!(store.apply(&api, &changes).await.unwrap(), Applied::Done);
    assert_eq!(read(stores, &api).await.policies.len(), 3);

    let orgs = &stores.stores.orgs;
    orgs.remove_member(acme, alice).await.unwrap();
    let left = read(stores, &api).await.policies;
    let left: Vec<(&str, &[Uuid])> = left
        .iter()
        .map(|policy| (policy.name.as_str(), policy.resources.as_slice()))
        .collect();
    assert_eq!(left, [("any", &[][..]), ("both", &[own.id])]);
    // Its name is free.
    let again = [Change::PutPolicy(about("hers", &[&own]))];
    assert_eq!(store.apply(&api, &again).await.unwrap(), Applied::Done);
    assert_eq!(read(stores, &api).await.policies.len(), 3);
}

/// A resource server with a resource of `owner`, that has two scopes.
async fn album_of(
    stores: &AuthorizationServicesStores,
    org_id: Uuid,
    owner: Uuid,
) -> (String, Resource) {
    let api = server(stores, org_id).await;
    let (view, edit) = (scope("view"), scope("edit"));
    let album = Resource {
        owner: Owner::User(owner),
        owner_managed_access: true,
        ..resource("album", &[&edit, &view])
    };
    let changes = [
        Change::PutScope(view),
        Change::PutScope(edit),
        Change::PutResource(album.clone()),
    ];
    let applied = stores.authorization_services.apply(&api, &changes).await;
    assert_eq!(applied.unwrap(), Applied::Done);
    (api, album)
}

pub async fn a_ticket_is_made_once_and_granted_or_removed(stores: &AuthorizationServicesStores) {
    let store = &stores.authorization_services;
    let acme = org(&stores.stores, "Acme").await;
    let alice = member(&stores.stores, acme).await;
    let bob = member(&stores.stores, acme).await;
    let (api, album) = album_of(stores, acme, alice).await;
    let robot = account(&api, "service-account-api");
    keycloak(&stores.stores)
        .create_service_account(acme, &robot)
        .await
        .unwrap();
    let ask = |scope, requester, granted| NewTicket {
        resource: album.id,
        scope,
        requester,
        granted,
    };
    let (edit, view) = (Some(album.scopes[0]), Some(album.scopes[1]));
    let asked = [
        ask(edit, bob, false),
        ask(None, robot.user_id, true),
        ask(view, bob, false),
    ];
    let ids = store.add_tickets(&api, &asked).await.unwrap();
    assert_eq!(ids.len(), 3);
    let again = [ask(edit, bob, true), ask(None, robot.user_id, false)];
    let again = store.add_tickets(&api, &again).await.unwrap();
    assert!(again.is_empty(), "there is one, granted or not");

    let all = TicketQuery::default();
    let made: Vec<Ticket> = (ids.iter().zip(&asked))
        .map(|(id, new)| Ticket {
            id: *id,
            resource: album.id,
            scope: new.scope,
            owner: Owner::User(alice),
            requester: new.requester,
            granted: new.granted,
        })
        .collect();
    assert_eq!(store.tickets(&api, &all).await.unwrap(), made, "in order");
    for (query, expected) in [
        (
            TicketQuery {
                id: Some(ids[2]),
                ..all.clone()
            },
            vec![ids[2]],
        ),
        (
            TicketQuery {
                resources: Some(vec![album.id]),
                granted: Some(true),
                ..all.clone()
            },
            vec![ids[1]],
        ),
        (
            TicketQuery {
                resources: Some(vec![Uuid::new_v4()]),
                ..all.clone()
            },
            vec![],
        ),
        (
            TicketQuery {
                scope: view,
                ..all.clone()
            },
            vec![ids[2]],
        ),
        (
            TicketQuery {
                requester: Some(robot.user_id),
                ..all.clone()
            },
            vec![ids[1]],
        ),
        (
            TicketQuery {
                owner: Some(Owner::User(alice)),
                granted: Some(false),
                ..all.clone()
            },
            vec![ids[0], ids[2]],
        ),
        (
            TicketQuery {
                owner: Some(Owner::Server),
                ..all.clone()
            },
            vec![],
        ),
    ] {
        let found = store.tickets(&api, &query).await.unwrap();
        let found: Vec<Uuid> = found.iter().map(|ticket| ticket.id).collect();
        assert_eq!(found, expected, "{query:?}");
    }

    let granted = || async {
        let query = TicketQuery {
            id: Some(ids[0]),
            ..TicketQuery::default()
        };
        store.tickets(&api, &query).await.unwrap()[0].granted
    };
    for wanted in [true, true, false] {
        assert!(store.grant_ticket(&api, ids[0], wanted).await.unwrap());
        assert_eq!(granted().await, wanted);
    }
    assert!(store.delete_ticket(&api, ids[0]).await.unwrap());
    assert!(!store.delete_ticket(&api, ids[0]).await.unwrap());
    assert!(!store.grant_ticket(&api, ids[0], true).await.unwrap());
    assert_eq!(store.tickets(&api, &all).await.unwrap(), made[1..]);
}

pub async fn a_ticket_stays_in_its_resource_server_and_goes_with_what_it_names(
    stores: &AuthorizationServicesStores,
) {
    let store = &stores.authorization_services;
    let acme = org(&stores.stores, "Acme").await;
    let other = org(&stores.stores, "Other").await;
    let alice = member(&stores.stores, acme).await;
    let bob = member(&stores.stores, acme).await;
    let carol = member(&stores.stores, acme).await;
    let stranger = member(&stores.stores, other).await;
    let (api, album) = album_of(stores, acme, alice).await;
    let (second, theirs) = album_of(stores, acme, alice).await;
    let ask = |resource: &Resource, scope: Option<Uuid>, requester| NewTicket {
        resource: resource.id,
        scope,
        requester,
        granted: true,
    };
    let (edit, view) = (Some(album.scopes[0]), Some(album.scopes[1]));
    for (why, wrong) in [
        ("a resource of another", ask(&theirs, None, bob)),
        (
            "a scope of another",
            ask(&album, Some(theirs.scopes[0]), bob),
        ),
        ("of another organization", ask(&album, view, stranger)),
        ("of nobody", ask(&album, view, Uuid::new_v4())),
    ] {
        let added = store.add_tickets(&api, &[wrong]).await.unwrap();
        assert!(added.is_empty(), "{why}");
    }
    let wanted = [
        ask(&album, edit, bob),
        ask(&album, view, bob),
        ask(&album, view, carol),
    ];
    let ids = store.add_tickets(&api, &wanted).await.unwrap();
    let left = || async {
        let found = store.tickets(&api, &TicketQuery::default()).await.unwrap();
        found.iter().map(|ticket| ticket.id).collect::<Vec<_>>()
    };
    assert_eq!(left().await, ids);
    let seen = store.tickets(&second, &TicketQuery::default()).await;
    assert!(seen.unwrap().is_empty());
    assert!(!store.grant_ticket(&second, ids[0], false).await.unwrap());
    assert!(!store.delete_ticket(&second, ids[0]).await.unwrap());

    // One about a scope that is gone is not one about the whole.
    let gone = [Change::DeleteScope(album.scopes[0])];
    assert_eq!(store.apply(&api, &gone).await.unwrap(), Applied::Done);
    assert_eq!(left().await, ids[1..]);
    stores.stores.orgs.remove_member(acme, carol).await.unwrap();
    assert_eq!(left().await, ids[1..2]);
    let gone = [Change::DeleteResource(album.id)];
    assert_eq!(store.apply(&api, &gone).await.unwrap(), Applied::Done);
    assert!(left().await.is_empty());
}
