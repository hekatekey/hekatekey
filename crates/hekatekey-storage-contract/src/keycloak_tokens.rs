//! What a realm's tokens are made from: client scopes, their protocol
//! mappers, and the user a token is about.

use std::sync::Arc;

use hekatekey_identity::keycloak_storage::{
    BuiltinScope, ClientScopeRow, KeycloakRole, KeycloakStore, MapperContainer, MapperWrite,
    RoleHolder, RoleName, ScopeMappings, TokenConfiguration,
};
use hekatekey_identity::oauth_client::{
    generate_client_id, ClientMetadata, ClientSource, NewOAuthClient,
};
use hekatekey_identity::protocol_mapper::{ProtocolMapper, MAX_MAPPERS};
use hekatekey_identity::role::{MemberStatus, Role};
use serde_json::json;
use uuid::Uuid;

use crate::Stores;

fn keycloak(stores: &Stores) -> Arc<dyn KeycloakStore> {
    let store = stores.keycloak.clone();
    store.expect("the backend has Keycloak storage")
}

async fn org(stores: &Stores, name: &str) -> Uuid {
    let org = stores.orgs.create_organization(name).await.unwrap();
    org.org_id
}

/// An OAuth client of `org_id`, called `name` in Keycloak.
async fn client(stores: &Stores, org_id: Uuid, name: &str) -> String {
    let metadata = json!({ "redirect_uris": ["https://app.example.com/cb"] });
    let new = NewOAuthClient {
        client_id: generate_client_id(),
        org_id,
        metadata: ClientMetadata::from_json(&metadata).unwrap(),
        source: ClientSource::Admin,
        secret_hash: None,
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: None,
        created_by: None,
    };
    let id = stores.oauth_clients.create(new).await.unwrap().client_id;
    let store = keycloak(stores);
    let named = store.set_keycloak_client_id(org_id, name, &id).await;
    assert!(named.unwrap());
    id
}

fn mapper(name: &str, claim: &str) -> ProtocolMapper {
    ProtocolMapper::parse(&json!({
        "name": name, "protocol": "openid-connect",
        "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": { "claim.name": claim, "claim.value": "x", "jsonType.label": "String",
                    "access.token.claim": "true" }
    }))
    .unwrap()
}

fn audience(name: &str, client: &str) -> ProtocolMapper {
    ProtocolMapper::parse(&json!({
        "name": name, "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
        "config": { "included.client.audience": client, "access.token.claim": "true" }
    }))
    .unwrap()
}

/// The built-in scopes of a realm with one default and one optional scope.
fn builtins() -> Vec<BuiltinScope> {
    let scope = |name, optional| BuiltinScope {
        name,
        representation: json!({ "attributes": { "include.in.token.scope": "true" } }),
        optional,
        mappers: vec![mapper(name, name)],
    };
    vec![
        scope("profile", Some(false)),
        scope("phone", Some(true)),
        scope("spare", None),
    ]
}

fn names(mappers: &[ProtocolMapper]) -> Vec<&str> {
    mappers.iter().map(|m| m.name.as_str()).collect()
}

/// Mappers belong to one scope or client, with one name each, and a
/// replacement keeps the ids of those that stay.
pub async fn protocol_mappers_are_kept_per_container(stores: &Stores) {
    let store = keycloak(stores);
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let web = MapperContainer::Client(client(stores, acme, "web").await);
    let scope_id = Uuid::now_v7();
    let row = ClientScopeRow {
        scope_id,
        name: "billing".into(),
        representation: json!({}),
    };
    let first = [mapper("b", "one")];
    assert!(store.create_client_scope(acme, &row, &first).await.unwrap());
    let scope = MapperContainer::Scope(scope_id);

    // A name taken in the container: none of them goes in.
    let more = [mapper("a", "two"), mapper("b", "three")];
    let add = |container, mappers| store.add_protocol_mappers(acme, container, mappers);
    assert_eq!(add(&scope, &more).await.unwrap(), MapperWrite::NameTaken);
    assert_eq!(store.protocol_mappers(acme, &scope).await.unwrap(), first);
    assert_eq!(add(&web, &more).await.unwrap(), MapperWrite::Written);
    assert_eq!(store.protocol_mappers(acme, &web).await.unwrap(), more);
    assert_eq!(store.protocol_mappers(other, &web).await.unwrap(), []);
    let all = store.all_protocol_mappers(acme).await.unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!((&all[&scope][..], &all[&web][..]), (&first[..], &more[..]));
    assert!(store.all_protocol_mappers(other).await.unwrap().is_empty());

    let named = |name: &str| ProtocolMapper {
        name: name.into(),
        ..more[0].clone()
    };
    let (taken, changed) = (named("b"), named("c"));
    let update = |container, mapper| store.update_protocol_mapper(acme, container, mapper);
    assert_eq!(update(&web, &taken).await.unwrap(), MapperWrite::NameTaken);
    assert_eq!(
        update(&scope, &changed).await.unwrap(),
        MapperWrite::Missing
    );
    assert_eq!(update(&web, &changed).await.unwrap(), MapperWrite::Written);
    let found = store.protocol_mappers(acme, &web).await.unwrap();
    assert_eq!(found, [more[1].clone(), changed.clone()]);

    // As many as a container takes, however many are added at once.
    let many = |prefix: &str| -> Vec<ProtocolMapper> {
        let names = 0..MAX_MAPPERS / 2;
        names
            .map(|i| mapper(&format!("{prefix}{i}"), "x"))
            .collect()
    };
    let (left, right) = (many("l"), many("r"));
    let (left, right) = tokio::join!(add(&scope, &left), add(&scope, &right));
    let mut outcomes = [left.unwrap(), right.unwrap()];
    outcomes.sort_by_key(|outcome| *outcome != MapperWrite::Written);
    assert_eq!(outcomes, [MapperWrite::Written, MapperWrite::TooMany]);

    let wanted = [mapper("c", "four"), mapper("d", "five")];
    let replaced = store.replace_protocol_mappers(acme, &web, &wanted).await;
    replaced.unwrap();
    let found = store.protocol_mappers(acme, &web).await.unwrap();
    assert_eq!(names(&found), ["c", "d"]);
    assert_eq!(found[0].id, changed.id);
    assert_eq!(found[0].config, wanted[0].config);

    let delete = |container, id| store.delete_protocol_mapper(acme, container, id);
    assert!(!delete(&scope, changed.id).await.unwrap());
    assert!(delete(&web, changed.id).await.unwrap());
    assert!(!delete(&web, changed.id).await.unwrap());
    // A scope's mappers go with it.
    store.delete_client_scope(acme, scope_id).await.unwrap();
    let all = store.all_protocol_mappers(acme).await.unwrap();
    assert_eq!(all.keys().collect::<Vec<_>>(), [&web]);
}

/// A client's tokens are made from its scopes, the realm's defaults until it
/// has its own, with the mappers of each.
pub async fn a_clients_tokens_are_made_from_its_scopes(stores: &Stores) {
    let store = keycloak(stores);
    let acme = org(stores, "Acme").await;
    let web = client(stores, acme, "web").await;
    client(stores, acme, "api").await;
    let read = || store.token_configuration(acme, &web);
    assert!(!read().await.unwrap().seeded);
    for _ in 0..2 {
        store.seed_client_scopes(acme, &builtins()).await.unwrap();
    }

    let found = read().await.unwrap();
    assert!(found.seeded);
    assert_eq!(found.client_id, "web");
    assert_eq!(found.redirect_uris, ["https://app.example.com/cb"]);
    assert!(found.asks_consent);
    let scopes: Vec<_> = found
        .scopes
        .iter()
        .map(|s| (&*s.name, s.optional))
        .collect();
    assert_eq!(scopes, [("phone", true), ("profile", false)]);
    assert_eq!(names(&found.scopes[0].mappers), ["phone"]);
    assert!(found.scopes[0].in_token_scope());
    assert!(found.mappers.is_empty());

    // Its own: only those, and an audience only of a client there is.
    let rows = store.client_scopes(acme).await.unwrap();
    let spare = rows.iter().find(|s| s.name == "spare").unwrap().scope_id;
    store.client_scope_links(acme, &web).await.unwrap();
    let linked = store.set_client_scope_links(&web, &[(spare, true)]).await;
    linked.unwrap();
    let links = store.client_scope_links(acme, &web).await.unwrap();
    assert_eq!(links, [(spare, true)]);
    let own = [audience("known", "api"), audience("unknown", "nobody")];
    let container = MapperContainer::Client(web.clone());
    let added = store.add_protocol_mappers(acme, &container, &own).await;
    assert_eq!(added.unwrap(), MapperWrite::Written);
    let found = read().await.unwrap();
    let scopes: Vec<_> = found
        .scopes
        .iter()
        .map(|s| (&*s.name, s.optional))
        .collect();
    assert_eq!(scopes, [("spare", true)]);
    assert_eq!(found.mappers, own);
    assert_eq!(found.known_audiences, ["api"]);
}

/// The subject of a token: the account, its attributes and groups, and the
/// roles it holds directly, through a group and through composites.
pub async fn a_tokens_subject_is_the_member_as_stored(stores: &Stores) {
    let store = keycloak(stores);
    let acme = org(stores, "Acme").await;
    let web = client(stores, acme, "web").await;
    let ada = stores
        .orgs
        .upsert_user(Uuid::now_v7(), Some("ada@acme.test"), None);
    let ada = ada.await.unwrap().user_id;
    let joined = stores
        .orgs
        .add_member(acme, ada, Role::Member, MemberStatus::Active);
    joined.await.unwrap();
    let unknown = store.token_subject(acme, Uuid::now_v7()).await.unwrap();
    assert!(unknown.is_none());

    let attributes = json!({ "plan": ["gold"] });
    let written = store.set_user_attributes(acme, ada, &attributes).await;
    written.unwrap();
    let parent = stores
        .groups
        .create_group(acme, "staff", None)
        .await
        .unwrap();
    let group = stores
        .groups
        .create_group(acme, "ops", Some(parent.group_id));
    let group = group.await.unwrap().group_id;
    let added = stores.groups.add_group_member(acme, group, ada).await;
    added.unwrap();
    let role = |name: &str, client_id: Option<&String>| KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: client_id.cloned(),
        name: name.into(),
        description: None,
        attributes: json!({}),
    };
    let (reader, writer, caller) = (
        role("reader", None),
        role("writer", None),
        role("call", Some(&web)),
    );
    let unheld = role("unheld", None);
    for role in [&reader, &writer, &caller, &unheld] {
        assert!(store.create_role(acme, role).await.unwrap());
    }
    let nested = store.add_composite(writer.role_id, reader.role_id).await;
    nested.unwrap();
    for (holder, id) in [
        (RoleHolder::User(ada), writer.role_id),
        (RoleHolder::Group(parent.group_id), caller.role_id),
    ] {
        let mapped = store.set_role_mapping(acme, holder, id, true).await;
        mapped.unwrap();
    }

    let (subject, held) = store.token_subject(acme, ada).await.unwrap().unwrap();
    assert_eq!(subject.id, ada.to_string());
    assert_eq!(subject.username.as_deref(), Some("ada@acme.test"));
    assert_eq!(json!(subject.attributes), attributes);
    let paths: Vec<_> = subject
        .groups
        .iter()
        .map(|g| (&*g.name, &*g.path))
        .collect();
    assert_eq!(paths, [("ops", "/staff/ops")]);
    assert_eq!(held.realm, ["reader", "writer"]);
    assert_eq!(json!(held.clients), json!({ "web": ["call"] }));
}

/// The roles mapped to a client scope's or a client's scope, and what a
/// client without the full scope may put in its tokens.
pub async fn role_scope_mappings_bound_a_clients_roles(stores: &Stores) {
    let store = keycloak(stores);
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    store.seed_client_scopes(acme, &builtins()).await.unwrap();
    let web = client(stores, acme, "web").await;
    let api = client(stores, acme, "api").await;
    let role = |name: &str, client_id: Option<&String>| KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: client_id.cloned(),
        name: name.into(),
        description: None,
        attributes: json!({}),
    };
    let (reader, writer) = (role("reader", None), role("writer", None));
    let (call, own) = (role("call", Some(&api)), role("use", Some(&web)));
    let foreign = role("foreign", None);
    for role in [&reader, &writer, &call, &own] {
        assert!(store.create_role(acme, role).await.unwrap());
    }
    assert!(store.create_role(other, &foreign).await.unwrap());
    let nested = store.add_composite(writer.role_id, reader.role_id).await;
    nested.unwrap();

    let on_client = MapperContainer::Client(web.clone());
    let scopes = store.client_scopes(acme).await.unwrap();
    let profile = scopes.iter().find(|s| s.name == "profile").unwrap();
    let on_scope = MapperContainer::Scope(profile.scope_id);
    let all = ScopeMappings {
        roles: vec![writer.role_id, foreign.role_id],
        membership: vec![Role::Admin],
    };
    let calls = ScopeMappings {
        roles: vec![call.role_id],
        membership: Vec::new(),
    };
    for _ in 0..2 {
        let added = store.change_scope_mappings(acme, &on_client, &all, true);
        added.await.unwrap();
        let added = store.change_scope_mappings(acme, &on_scope, &calls, true);
        added.await.unwrap();
    }
    let found = store.scope_mappings(acme, &on_client).await.unwrap();
    assert_eq!(found.roles, [writer.role_id], "only the realm's own roles");
    assert_eq!(found.membership, [Role::Admin]);
    let found = store.scope_mappings(acme, &on_scope).await.unwrap();
    assert_eq!(found, calls);
    let found = store.scope_mappings(other, &on_client).await.unwrap();
    assert_eq!(found, ScopeMappings::default());

    // A client scope's roles are always read; a client's bound it only
    // without the full scope.
    let named = |name: &str, client: Option<&str>| RoleName {
        name: name.into(),
        client: client.map(str::to_string),
    };
    let configuration = store.token_configuration(acme, &web).await.unwrap();
    assert!(!configuration.restricted);
    assert!(configuration.roles.is_empty());
    let scope = |name: &str| {
        let scopes = configuration.scopes.iter();
        scopes
            .clone()
            .find(|s| s.name == name)
            .unwrap()
            .roles
            .clone()
    };
    assert_eq!(scope("profile"), [named("call", Some("api"))]);
    assert!(scope("phone").is_empty());
    let extras = json!({ "fullScopeAllowed": false });
    store.set_client_extras(&web, &extras).await.unwrap();
    let configuration = store.token_configuration(acme, &web).await.unwrap();
    assert!(configuration.restricted);
    let mut names = configuration.roles;
    names.sort_by(|a, b| a.name.cmp(&b.name));
    let expected = [
        named("admin", None),
        named("reader", None),
        named("use", Some("web")),
        named("writer", None),
    ];
    assert_eq!(names, expected);

    // One stored as text restricts it too.
    for (stored, restricted) in [
        (json!("false"), true),
        (json!("False"), true),
        (json!("true"), false),
        (json!(true), false),
        (json!(null), false),
    ] {
        let extras = json!({ "fullScopeAllowed": stored });
        store.set_client_extras(&web, &extras).await.unwrap();
        let configuration = store.token_configuration(acme, &web).await.unwrap();
        assert_eq!(configuration.restricted, restricted, "{extras}");
    }

    let removed = store.change_scope_mappings(acme, &on_client, &all, false);
    removed.await.unwrap();
    let found = store.scope_mappings(acme, &on_client).await.unwrap();
    assert_eq!(found, ScopeMappings::default());
}

/// A client may serve other organizations than its own. In their realms it
/// has their default scopes, and keeps its own restriction.
pub async fn a_client_of_another_organization_has_the_realms_scopes(stores: &Stores) {
    let store = keycloak(stores);
    let acme = org(stores, "Acme").await;
    let globex = org(stores, "Globex").await;
    let shared = client(stores, acme, "web").await;
    let local = client(stores, globex, "web").await;
    store.seed_client_scopes(globex, &builtins()).await.unwrap();
    let scope_names = |configuration: &TokenConfiguration| {
        let scopes = configuration.scopes.iter();
        let mut names: Vec<_> = scopes.map(|s| (s.name.clone(), s.optional)).collect();
        names.sort();
        names
    };

    let home = store.token_configuration(globex, &local).await.unwrap();
    let away = store.token_configuration(globex, &shared).await.unwrap();
    assert!(!away.scopes.is_empty());
    assert_eq!(scope_names(&away), scope_names(&home));
    assert_eq!(away.redirect_uris, home.redirect_uris);
    assert_eq!(away.client_id, shared, "its name is of its own realm");
    assert!(!away.restricted);

    let extras = json!({ "fullScopeAllowed": false });
    store.set_client_extras(&shared, &extras).await.unwrap();
    let away = store.token_configuration(globex, &shared).await.unwrap();
    assert!(away.restricted);
    assert!(away.roles.is_empty());
}
