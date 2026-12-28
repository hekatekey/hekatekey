//! Resource servers: their settings, resources and policies, and what is
//! left of a policy when something it named is gone. Run with
//! [`crate::authorization_services_contract!`].

use std::collections::BTreeMap;
use std::sync::Arc;

use hekatekey_core::Error;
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
        attributes: Some(BTreeMap::new()),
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

/// Something a policy names, as `id` in its representation.
fn to(target: Target, flag: bool) -> Reference {
    Reference {
        id: format!("{target:?}"),
        target: Some(target),
        flag,
    }
}

fn naming(name: &str, kind: PolicyKind, target: Target) -> Policy {
    Policy {
        references: vec![to(target, true)],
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

/// Changes to it as it is now.
async fn apply(stores: &AuthorizationServicesStores, client: &str, changes: &[Change]) -> Applied {
    let store = &stores.authorization_services;
    let revision = store.settings(client).await.unwrap();
    let revision = revision.map_or(0, |settings| settings.revision);
    store.apply(client, revision, changes).await.unwrap()
}

async fn resources(
    stores: &AuthorizationServicesStores,
    client: &str,
    query: &ResourceQuery,
) -> Vec<Resource> {
    let found = stores.authorization_services.resources(client, query).await;
    found.unwrap().1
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
    let empty = |revision, server| Settings {
        revision,
        server,
        scopes: Vec::new(),
        policies: Vec::new(),
    };
    let first = read(stores, &api).await.revision;
    assert_eq!(read(stores, &api).await, empty(first, new.clone()));
    let applied = apply(stores, &api, &[Change::Server(changed.clone())]).await;
    assert_eq!(applied, Applied::Done);
    let second = read(stores, &api).await.revision;
    assert_ne!(second, first);
    assert_eq!(read(stores, &api).await, empty(second, changed));

    let view = scope("view");
    let album = resource("album", &[&view]);
    let changes = [Change::AddScope(view), Change::AddResource(album)];
    assert_eq!(apply(stores, &api, &changes).await, Applied::Done);
    assert!(store.disable(&api, None).await.unwrap());
    assert!(!store.disable(&api, None).await.unwrap());
    assert_eq!(store.settings(&api).await.unwrap(), None);
    let applied = apply(stores, &api, &changes).await;
    assert_eq!(applied, Applied::Missing);
    // Turned on again, it starts empty, and is not what anybody read before.
    assert!(store.enable(acme, &new).await.unwrap());
    let again = read(stores, &api).await.revision;
    assert!(again != first && again != second);
    assert_eq!(read(stores, &api).await, empty(again, new));
    let late = store.apply(&api, first, &changes).await.unwrap();
    assert_eq!(late, Applied::Stale);
    let left = resources(stores, &api, &ResourceQuery::default()).await;
    assert!(left.is_empty());

    stores.stores.oauth_clients.delete(&api).await.unwrap();
    assert_eq!(store.settings(&api).await.unwrap(), None);
}

pub async fn a_resource_server_reads_back_what_was_written(stores: &AuthorizationServicesStores) {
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
        attributes: Some(BTreeMap::from([(
            "k".to_string(),
            vec!["v".to_string(), "w".to_string()],
        )])),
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
    let robot_too = to(Target::User(robot_user.user_id), false);
    users.references.push(robot_too);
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
        .map(|scope| Change::AddScope(scope.clone()))
        .into_iter()
        .chain([&of_alice, &album, &of_robot].map(|r| Change::AddResource(r.clone())))
        .chain(
            [&hours, &owners, &users, &clients, &typed, &about]
                .map(|p| Change::AddPolicy(p.clone())),
        )
        .collect();
    assert_eq!(apply(stores, &api, &changes).await, Applied::Done);
    let settings = read(stores, &api).await;
    assert_eq!(settings.scopes, [edit.clone(), view.clone()], "by name");
    assert_eq!(settings.policies, policies, "by name");

    let all = ResourceQuery::default();
    let find = |query: ResourceQuery| {
        let api = &api;
        async move {
            let found = resources(stores, api, &query).await;
            found.iter().map(|r| r.id).collect::<Vec<_>>()
        }
    };
    let found = resources(stores, &api, &all).await;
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
                mentioned: Some(vec!["album".into(), "100%_done".into()]),
                mentioned_owners: vec![robot_user.user_id],
                ..all.clone()
            },
            vec![of_robot.id, album.id],
        ),
        (
            ResourceQuery {
                mentioned: Some(vec!["album".into(), "100%_done".into()]),
                mentioned_owners: vec![alice, robot_user.user_id],
                ..all.clone()
            },
            {
                let mut albums = [album.id, of_alice.id];
                albums.sort();
                vec![of_robot.id, albums[0], albums[1]]
            },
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
                kinds: Some(vec!["urn:album".into(), "none".into()]),
                ..all.clone()
            },
            vec![album.id],
        ),
        (
            ResourceQuery {
                kinds: Some(vec!["urn".into()]),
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
        Change::SetScope(edit.clone()),
        Change::SetResource(plain.clone()),
        Change::SetPolicy(simple.clone()),
        Change::DeletePolicy(typed.id),
        Change::DeleteResource(of_alice.id),
        Change::DeleteScope(view.id),
    ];
    assert_eq!(apply(stores, &api, &changes).await, Applied::Done);
    let settings = read(stores, &api).await;
    assert_eq!(settings.scopes, [edit]);
    assert_eq!(settings.policies, [clients, hours, owners, simple, users]);
    let left = resources(stores, &api, &all).await;
    let of_robot = Resource {
        scopes: Vec::new(),
        ..of_robot
    };
    assert_eq!(left, [of_robot, plain]);
}

pub async fn changes_are_made_together_or_not_at_all(stores: &AuthorizationServicesStores) {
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
        Change::AddScope(view.clone()),
        Change::AddResource(album.clone()),
        Change::AddPolicy(hours.clone()),
    ];
    assert_eq!(apply(stores, &api, &first).await, Applied::Done);
    let before = read(stores, &api).await;

    let conflicts = [
        Change::AddScope(scope("view")),
        Change::AddResource(resource("album", &[])),
        Change::AddPolicy(policy("hours", PolicyKind::Time)),
    ];
    let link = |change: fn(&mut Policy, Uuid), id| {
        let mut policy = policy("new", PolicyKind::Scope);
        change(&mut policy, id);
        Change::AddPolicy(policy)
    };
    let nobody = Uuid::new_v4();
    let missing = [
        Change::SetScope(scope("new")),
        Change::SetResource(resource("new", &[])),
        Change::SetPolicy(policy("new", PolicyKind::Time)),
        Change::AddResource(resource("new", &[&scope("unsaved")])),
        Change::AddResource(Resource {
            owner: Owner::User(stranger),
            ..resource("new", &[])
        }),
        link(|policy, id| policy.resources = vec![id], nobody),
        link(|policy, id| policy.scopes = vec![id], nobody),
        link(|policy, id| policy.policies = vec![id], nobody),
        Change::AddPolicy(naming("new", PolicyKind::User, Target::User(stranger))),
        Change::AddPolicy(naming("new", PolicyKind::Client, Target::Client(theirs))),
        Change::AddPolicy(naming("new", PolicyKind::Role, Target::Role(nobody))),
        Change::AddPolicy(naming("new", PolicyKind::Group, Target::Group(nobody))),
        Change::AddPolicy(naming(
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
        let changes = [Change::AddScope(scope("extra")), change.clone()];
        let applied = apply(stores, &api, &changes).await;
        assert_eq!(applied, expected, "{change:?}");
        assert_eq!(read(stores, &api).await, before, "{change:?}");
    }

    // Another resource server neither takes, uses nor deletes them.
    for change in &first {
        let applied = apply(stores, &second, std::slice::from_ref(change)).await;
        assert_eq!(applied, Applied::Conflict, "{change:?}");
    }
    for change in [
        Change::AddResource(resource("new", &[&view])),
        link(|policy, id| policy.resources = vec![id], album.id),
        link(|policy, id| policy.scopes = vec![id], view.id),
        link(|policy, id| policy.policies = vec![id], hours.id),
    ] {
        let applied = apply(stores, &second, &[change]).await;
        assert_eq!(applied, Applied::Missing);
    }
    let theirs = [
        Change::SetScope(view.clone()),
        Change::SetResource(album.clone()),
        Change::SetPolicy(hours.clone()),
    ];
    for change in theirs {
        let applied = apply(stores, &second, &[change]).await;
        assert_eq!(applied, Applied::Missing);
    }
    let deletions = [
        Change::DeleteScope(view.id),
        Change::DeleteResource(album.id),
        Change::DeletePolicy(hours.id),
    ];
    apply(stores, &second, &deletions).await;
    assert_eq!(read(stores, &api).await, before);
    let mine = ResourceQuery {
        ids: Some(vec![album.id]),
        ..ResourceQuery::default()
    };
    assert_eq!(resources(stores, &api, &mine).await, [album]);
    assert!(resources(stores, &second, &mine).await.is_empty());
}

pub async fn a_policy_does_not_find_a_new_thing_under_an_old_id(
    stores: &AuthorizationServicesStores,
) {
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
        .create_client_scope(acme, &client_scope, &[])
        .await
        .unwrap());
    let client_scope = client_scope.scope_id;

    let carol = member(base, acme).await;
    // An exclusion of two, of which one leaves and comes back.
    let mut but_two = naming("but two", PolicyKind::User, Target::User(alice));
    but_two.references.push(to(Target::User(carol), false));
    let policies = [
        but_two,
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
    let changes = policies.clone().map(Change::AddPolicy);
    assert_eq!(apply(stores, &api, &changes).await, Applied::Done);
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

    // Each keeps its place, its id and its flag, without the thing.
    let mut expected = policies.clone();
    for policy in &mut expected {
        for reference in &mut policy.references {
            if reference.target != Some(Target::User(carol)) {
                reference.target = None;
            }
        }
    }
    assert_eq!(read(stores, &api).await.policies, expected);
    // Written back, it stays gone.
    let again = expected.clone().map(Change::SetPolicy);
    assert_eq!(apply(stores, &api, &again).await, Applied::Done);
    assert_eq!(read(stores, &api).await.policies, expected);
}

/// A resource server is never public, whichever comes first.
pub async fn a_resource_server_and_a_public_client_exclude_each_other(
    stores: &AuthorizationServicesStores,
) {
    let store = &stores.authorization_services;
    let clients = &stores.stores.oauth_clients;
    let acme = org(&stores.stores, "Acme").await;
    let metadata = |method: &str, grant: &str| {
        ClientMetadata::from_json(&json!({
            "redirect_uris": ["https://app.example.com/cb"],
            "token_endpoint_auth_method": method,
            "grant_types": ["authorization_code", grant],
        }))
        .unwrap()
    };
    let public = metadata("none", "refresh_token");
    let no_account = metadata("client_secret_basic", "refresh_token");
    let fits = metadata("client_secret_post", "client_credentials");
    let refused = |done: Result<(), Error>| matches!(done, Err(Error::Validation { .. }));

    let api = server(stores, acme).await;
    for wrong in [&public, &no_account] {
        let done = clients.update_metadata(&api, wrong).await;
        assert!(refused(done.map(|_| ())));
    }
    clients.update_metadata(&api, &fits).await.unwrap();
    assert_eq!(clients.get(&api).await.unwrap().unwrap().metadata, fits);
    assert!(store.disable(&api, None).await.unwrap());
    clients.update_metadata(&api, &public).await.unwrap();
    let new = ResourceServer::new(&api);
    assert!(refused(store.enable(acme, &new).await.map(|_| ())));
    assert_eq!(store.settings(&api).await.unwrap(), None);

    // Turned off with the metadata that allows, or neither.
    let api = server(stores, acme).await;
    assert!(store.disable(&api, Some(&public)).await.unwrap());
    assert_eq!(store.settings(&api).await.unwrap(), None);
    assert_eq!(clients.get(&api).await.unwrap().unwrap().metadata, public);
    assert!(!store.disable(&api, Some(&fits)).await.unwrap());
    assert_eq!(clients.get(&api).await.unwrap().unwrap().metadata, fits);
    assert!(store.disable("nobody", Some(&fits)).await.is_err());

    // Both at once: one of them, never both.
    for _ in 0..20 {
        let api = client(&stores.stores, acme).await;
        let new = ResourceServer::new(&api);
        let (enabled, updated) = tokio::join!(
            store.enable(acme, &new),
            clients.update_metadata(&api, &public)
        );
        assert_ne!(enabled.is_ok(), updated.is_ok(), "{enabled:?} {updated:?}");
        let is_one = store.settings(&api).await.unwrap().is_some();
        let kept = clients.get(&api).await.unwrap().unwrap().metadata;
        assert_ne!(is_one, kept == public);
    }
}

pub async fn a_change_is_made_to_what_was_read(stores: &AuthorizationServicesStores) {
    let store = &stores.authorization_services;
    let acme = org(&stores.stores, "Acme").await;
    let api = server(stores, acme).await;
    let aggregate = |name: &str| policy(name, PolicyKind::Aggregate);
    let (a, b) = (aggregate("a"), aggregate("b"));
    let first = [Change::AddPolicy(a.clone()), Change::AddPolicy(b.clone())];
    assert_eq!(apply(stores, &api, &first).await, Applied::Done);
    let seen = read(stores, &api).await.revision;

    // Two that read the same: together they would make a circle.
    let over = |policy: &Policy, other: &Policy| {
        [Change::SetPolicy(Policy {
            policies: vec![other.id],
            ..policy.clone()
        })]
    };
    let (one, two) = (over(&a, &b), over(&b, &a));
    let both = tokio::join!(store.apply(&api, seen, &one), store.apply(&api, seen, &two));
    let mut both = [both.0.unwrap(), both.1.unwrap()];
    both.sort_by_key(|applied| *applied != Applied::Done);
    assert_eq!(both, [Applied::Done, Applied::Stale]);

    // What was deleted meanwhile does not come back.
    let seen = read(stores, &api).await.revision;
    let settings = read(stores, &api).await;
    let top = settings.policies.iter().find(|p| !p.policies.is_empty());
    let top = top.unwrap().clone();
    // What it applies stays as long as it does, and all of a change with it.
    let below = [
        Change::DeletePolicy(top.policies[0]),
        Change::AddPolicy(aggregate("c")),
    ];
    assert_eq!(apply(stores, &api, &below).await, Applied::InUse);
    assert_eq!(read(stores, &api).await, settings);
    let gone = [Change::DeletePolicy(top.id)];
    assert_eq!(apply(stores, &api, &gone).await, Applied::Done);
    let late = [Change::SetPolicy(top.clone())];
    let late = store.apply(&api, seen, &late).await;
    assert_eq!(late.unwrap(), Applied::Stale);
    let settings = read(stores, &api).await;
    assert_eq!(settings.policies.len(), 1);
    assert_ne!(settings.revision, seen);
    // Resources say which one they are of, and a refused change is none.
    let all = ResourceQuery::default();
    let found = store.resources(&api, &all).await.unwrap();
    assert_eq!(found.0, settings.revision);
    let refused = [Change::SetPolicy(top.clone())];
    assert_eq!(apply(stores, &api, &refused).await, Applied::Missing);
    assert_eq!(read(stores, &api).await, settings);

    // A whole resource server goes with what its policies apply.
    let again = [Change::AddPolicy(top)];
    assert_eq!(apply(stores, &api, &again).await, Applied::Done);
    assert!(store.disable(&api, None).await.unwrap());
    assert_eq!(store.settings(&api).await.unwrap(), None);
}

/// A deletion waits for a change, or the change for it: neither fails.
pub async fn a_change_and_a_deletion_of_what_it_is_about_both_end(
    stores: &AuthorizationServicesStores,
) {
    let store = &stores.authorization_services;
    let acme = org(&stores.stores, "Acme").await;
    for round in 0..20 {
        let api = server(stores, acme).await;
        let member = member(&stores.stores, acme).await;
        let who = naming("who", PolicyKind::User, Target::User(member));
        let above = Policy {
            policies: vec![who.id],
            ..policy("above", PolicyKind::Aggregate)
        };
        let named = [Change::AddPolicy(who.clone()), Change::AddPolicy(above)];
        assert_eq!(apply(stores, &api, &named).await, Applied::Done);
        let revision = read(stores, &api).await.revision;
        // What names the member first, and then the member.
        let too = Policy {
            id: Uuid::new_v4(),
            name: "too".into(),
            ..who.clone()
        };
        let changes = [Change::SetPolicy(who), Change::AddPolicy(too)];
        let changed = store.apply(&api, revision, &changes);
        let changed = if round % 2 == 0 {
            let (changed, removed) =
                tokio::join!(changed, stores.stores.orgs.remove_member(acme, member));
            removed.unwrap();
            let policies = read(stores, &api).await.policies;
            let named = policies.iter().flat_map(|policy| &policy.references);
            assert!(named.into_iter().all(|named| named.target.is_none()));
            changed
        } else {
            let (changed, deleted) =
                tokio::join!(changed, stores.stores.oauth_clients.delete(&api));
            assert!(deleted.unwrap());
            assert_eq!(store.settings(&api).await.unwrap(), None);
            changed
        };
        let changed = changed.unwrap();
        assert!(matches!(changed, Applied::Done | Applied::Missing));
    }
}

pub async fn settings_and_resources_are_read_at_one_moment(stores: &AuthorizationServicesStores) {
    let store = &stores.authorization_services;
    let acme = org(&stores.stores, "Acme").await;
    let api = server(stores, acme).await;
    let named = |name: &str| ResourceQuery {
        name: Some(name.into()),
        ..ResourceQuery::default()
    };
    // Every change adds a scope and a resource that has it.
    let writer = async {
        for i in 0..20 {
            let view = scope(&format!("s{i}"));
            let new = resource(&format!("r{i}"), &[&view]);
            let changes = [Change::AddScope(view), Change::AddResource(new)];
            assert_eq!(apply(stores, &api, &changes).await, Applied::Done);
        }
    };
    let reader = async {
        for _ in 0..40 {
            let queries = [ResourceQuery::default(), named("r0")];
            let read = store.read(&api, &queries).await.unwrap();
            let (settings, found) = read.expect("a resource server");
            assert_eq!(settings.scopes.len(), found[0].len());
            assert_eq!(found[1].len(), found[0].len().min(1));
        }
    };
    tokio::join!(writer, reader);
    let (settings, found) = store.read(&api, &[named("r7")]).await.unwrap().unwrap();
    assert_eq!(settings, read(stores, &api).await);
    assert!(found.len() == 1 && found[0][0].name == "r7");
    assert_eq!(store.read("nobody", &[named("r7")]).await.unwrap(), None);
    // Without what is only shown.
    let full = Resource {
        kind: Some("album".into()),
        uris: vec!["/a".into()],
        attributes: Some(BTreeMap::from([("a".into(), vec!["b".into()])])),
        display_name: Some("Full".into()),
        icon_uri: Some("/i".into()),
        ..resource("full", &[&settings.scopes[0]])
    };
    let added = [Change::AddResource(full.clone())];
    assert_eq!(apply(stores, &api, &added).await, Applied::Done);
    let brief = ResourceQuery {
        brief: true,
        ..named("full")
    };
    let short = Resource {
        uris: Vec::new(),
        attributes: None,
        display_name: None,
        icon_uri: None,
        ..full.clone()
    };
    assert_eq!(resources(stores, &api, &brief).await, [short]);
    // Attributes that were not read are not written over.
    let unread = Resource {
        attributes: None,
        ..full.clone()
    };
    let set = [Change::SetResource(unread.clone())];
    assert_eq!(apply(stores, &api, &set).await, Applied::Done);
    assert_eq!(resources(stores, &api, &named("full")).await, [full]);
    let none = Resource {
        id: Uuid::new_v4(),
        name: "none".into(),
        ..unread
    };
    let added = [Change::AddResource(none)];
    assert_eq!(apply(stores, &api, &added).await, Applied::Done);
    let none = resources(stores, &api, &named("none")).await.remove(0);
    assert_eq!(none.attributes, Some(BTreeMap::new()));
    let gone = [Change::DeleteResource(none.id)];
    assert_eq!(apply(stores, &api, &gone).await, Applied::Done);

    // Only so many scopes, of all the resources together. Each has one.
    let api = &api;
    let read = |max_scopes: Option<i64>| {
        let query = ResourceQuery {
            max_scopes,
            ..ResourceQuery::default()
        };
        async move {
            let found = resources(stores, api, &query).await;
            let scopes = found.iter().map(|resource| resource.scopes.len()).sum();
            (found.len(), scopes)
        }
    };
    for (most, expected) in [(None, 21), (Some(50), 21), (Some(5), 5), (Some(0), 0)] {
        assert_eq!(read(most).await, (21, expected), "{most:?}");
    }

    // Only so much of URIs and attributes: up to the first that is too much.
    let big = |name: &str| Resource {
        kind: Some("big".into()),
        uris: vec!["/caf\u{e9}".into(), "/b".into()],
        attributes: Some(BTreeMap::from([
            ("none".into(), Vec::new()),
            ("some".into(), vec!["v".into(), "\u{e9}".into()]),
        ])),
        ..resource(name, &[])
    };
    let one = big("b1").size() as i64;
    assert_eq!(one, 6 + 2 + 4 + 4 + 1 + 2 + 6 * 32);
    let more = ["b1", "b2", "b3"].map(|name| Change::AddResource(big(name)));
    assert_eq!(apply(stores, api, &more).await, Applied::Done);
    for (max_size, expected) in [
        (None, 3),
        (Some(3 * one), 3),
        (Some(2 * one), 3),
        (Some(2 * one - 1), 2),
        (Some(0), 1),
    ] {
        let query = ResourceQuery {
            kinds: Some(vec!["big".into()]),
            max_size,
            ..ResourceQuery::default()
        };
        let found = resources(stores, api, &query).await;
        let names: Vec<&str> = found.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["b1", "b2", "b3"][..expected], "{max_size:?}");
        assert_eq!(found[0].uris.len(), 2);
    }
}

pub async fn a_permission_goes_with_the_last_resource_it_was_about(
    stores: &AuthorizationServicesStores,
) {
    let acme = org(&stores.stores, "Acme").await;
    let api = server(stores, acme).await;
    let alice = member(&stores.stores, acme).await;
    let own = resource("own", &[]);
    let of_alice = Resource {
        owner: Owner::User(alice),
        ..resource("hers", &[])
    };
    let typed = Policy {
        resources: vec![of_alice.id],
        resource_type: Some("urn:album".into()),
        ..policy("typed", PolicyKind::Resource)
    };
    let about = |name: &str, resources: &[&Resource]| Policy {
        resources: resources.iter().map(|resource| resource.id).collect(),
        ..policy(name, PolicyKind::Scope)
    };
    let changes = [
        Change::AddResource(own.clone()),
        Change::AddResource(of_alice.clone()),
        Change::AddPolicy(about("any", &[])),
        Change::AddPolicy(about("both", &[&of_alice, &own])),
        Change::AddPolicy(about("hers", &[&of_alice])),
        Change::AddPolicy(typed),
    ];
    assert_eq!(apply(stores, &api, &changes).await, Applied::Done);
    assert_eq!(read(stores, &api).await.policies.len(), 4);

    let orgs = &stores.stores.orgs;
    orgs.remove_member(acme, alice).await.unwrap();
    let left = read(stores, &api).await.policies;
    let left: Vec<(&str, &[Uuid])> = left
        .iter()
        .map(|policy| (policy.name.as_str(), policy.resources.as_slice()))
        .collect();
    // One about a type too is still about it.
    let expected = [("any", &[][..]), ("both", &[own.id]), ("typed", &[])];
    assert_eq!(left, expected);
    // Its name is free.
    let again = [Change::AddPolicy(about("hers", &[&own]))];
    assert_eq!(apply(stores, &api, &again).await, Applied::Done);
    assert_eq!(read(stores, &api).await.policies.len(), 4);

    // Deleted by an administrator, the same.
    let gone = [Change::DeleteResource(own.id)];
    assert_eq!(apply(stores, &api, &gone).await, Applied::Done);
    let left = read(stores, &api).await.policies;
    let left: Vec<&str> = left.iter().map(|policy| policy.name.as_str()).collect();
    assert_eq!(left, ["any", "typed"]);
}
