//! What an import leaves for the tokens of a realm: client scopes, protocol
//! mappers, the full scope and the role scope mappings.

use std::collections::BTreeMap;

use hekatekey_identity::keycloak_contents::NewScope;
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportPlan, ImportRun, ImportSummary, NewRealm,
    PartialRun, Replaced, TotpSeeds,
};
use hekatekey_identity::keycloak_storage::{MapperContainer, RoleName, TokenConfiguration};
use hekatekey_identity::oauth_client::RegistrationPolicy;
use hekatekey_identity::protocol_mapper::ProtocolMapper;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::ImportStores;

fn mapper(name: &str) -> Value {
    json!({
        "name": name, "protocol": "openid-connect",
        "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": { "claim.name": name, "claim.value": "x", "jsonType.label": "String",
                    "access.token.claim": "true" }
    })
}

fn scope(name: &str, mappers: &[&str]) -> Value {
    let mappers: Vec<Value> = mappers.iter().map(|name| mapper(name)).collect();
    json!({
        "name": name, "protocol": "openid-connect",
        "attributes": { "include.in.token.scope": "true" },
        "protocolMappers": mappers,
    })
}

fn client(name: &str, more: Value) -> Value {
    let mut client = json!({
        "clientId": name, "enabled": true, "publicClient": true,
        "protocol": "openid-connect", "redirectUris": ["https://app.example.com/cb"],
    });
    for (field, value) in more.as_object().unwrap() {
        client[field] = value.clone();
    }
    client
}

/// `web` may show `reader` and `call` of `api`; `open` has the full scope;
/// `gate` is for readers only, `lost` for the holders of a role that is not in
/// the export.
fn realm() -> Value {
    json!({
        "realm": "acme",
        "enabled": true,
        "roles": {
            "realm": [
                { "name": "reader" },
                { "name": "writer", "composite": true, "composites": { "realm": ["reader"] } },
                { "name": "auditor" }
            ],
            "client": { "api": [{ "name": "call" }] }
        },
        "clientScopes": [
            scope("profile", &["username"]),
            scope("gate", &["level", "floor"]),
            scope("lost", &[]),
            // Every client of an export that lacks these two gets them.
            scope("acr", &[]),
            scope("basic", &[]),
        ],
        "defaultDefaultClientScopes": ["profile", "absent"],
        "defaultOptionalClientScopes": ["gate"],
        "clients": [
            client("web", json!({
                "fullScopeAllowed": false,
                "protocolMappers": [mapper("dept"), mapper("site")],
                "defaultClientScopes": ["profile", "gone"],
                "optionalClientScopes": ["gate"],
            })),
            client("open", json!({
                "fullScopeAllowed": true,
                "defaultClientScopes": ["profile"], "optionalClientScopes": [],
            })),
            client("api", json!({})),
        ],
        "scopeMappings": [
            { "client": "web", "roles": ["reader"] },
            { "clientScope": "gate", "roles": ["writer"] },
            { "clientScope": "lost", "roles": ["nobody"] },
        ],
        "clientScopeMappings": { "api": [{ "client": "web", "roles": ["call"] }] },
    })
}

fn plan_of(realm: &Value) -> ImportPlan {
    let export = parse_realm_export(realm.to_string().as_bytes()).unwrap();
    let plan = plan_import(&export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    assert!(!plan.is_blocked(), "{:#?}", plan.findings);
    plan
}

fn plain() -> ImportRun {
    ImportRun::new(TotpSeeds::AsTheyCame)
}

async fn import(stores: &ImportStores, plan: &ImportPlan, run: &ImportRun) -> ImportSummary {
    let mut policy = RegistrationPolicy::default();
    policy.known_scopes.push("openid".to_string());
    policy.known_scopes.push("profile".to_string());
    // Of the deployment's catalog, and also a client scope.
    policy.known_scopes.push("gate".to_string());
    let summary = stores.importer.import(plan, &policy, run).await.unwrap();
    assert!(!summary.refused, "{:#?}", summary.findings);
    summary
}

/// What the summary says of `subject`.
fn told<'a>(summary: &'a ImportSummary, subject: &str) -> Vec<&'a str> {
    let findings = summary.findings.iter();
    let of_subject = findings.filter(|finding| finding.subject == subject);
    of_subject.map(|finding| &*finding.message).collect()
}

fn names(roles: &[RoleName]) -> Vec<String> {
    let mut names: Vec<String> = roles
        .iter()
        .map(|role| match &role.client {
            Some(client) => format!("{client}/{}", role.name),
            None => role.name.clone(),
        })
        .collect();
    names.sort();
    names
}

fn mapper_names(mappers: &[ProtocolMapper]) -> Vec<&str> {
    mappers.iter().map(|mapper| &*mapper.name).collect()
}

/// `{ restricted, roles, mappers, scopes: { name: { optional, mappers, roles } } }`.
fn seen(found: &TokenConfiguration) -> Value {
    let scopes: BTreeMap<&str, Value> = found
        .scopes
        .iter()
        .map(|scope| {
            let seen = json!({
                "optional": scope.optional,
                "mappers": mapper_names(&scope.mappers),
                "roles": names(&scope.roles),
            });
            (&*scope.name, seen)
        })
        .collect();
    json!({
        "restricted": found.restricted,
        "roles": names(&found.roles),
        "mappers": mapper_names(&found.mappers),
        "scopes": scopes,
    })
}

async fn tokens_of(stores: &ImportStores, org_id: Uuid, name: &str) -> Value {
    let id = stores.keycloak.hekatekey_client_id(org_id, name).await;
    let id = id.unwrap().expect("the client was imported");
    seen(
        &stores
            .keycloak
            .token_configuration(org_id, &id)
            .await
            .unwrap(),
    )
}

/// The realm's scopes for new clients, by name.
async fn defaults(stores: &ImportStores, org_id: Uuid) -> BTreeMap<String, bool> {
    let scopes = stores.keycloak.client_scopes(org_id).await.unwrap();
    let defaults = stores.keycloak.realm_default_scopes(org_id).await.unwrap();
    let name = |id: Uuid| {
        let scope = scopes.iter().find(|scope| scope.scope_id == id);
        scope.expect("a scope of the realm").name.clone()
    };
    let defaults = defaults.into_iter();
    defaults
        .map(|(id, optional)| (name(id), optional))
        .collect()
}

/// A realm's clients come with their own mappers, scopes, full scope flag and
/// role scope mappings, and so do its client scopes. What names something that
/// is not there is reported.
pub async fn a_realm_comes_with_what_its_tokens_are_made_from(stores: &ImportStores) {
    let summary = import(stores, &plan_of(&realm()), &plain()).await;
    let org_id = summary.org_id;
    assert!(summary.client_scopes >= 5, "{}", summary.client_scopes);
    assert_eq!(
        told(&summary, "client-scopes"),
        ["client scope \"absent\" is not in the realm"]
    );
    assert_eq!(
        told(&summary, "client:web"),
        ["client scope \"gone\" is not in the realm"]
    );
    let lost = told(&summary, "client-scope:lost");
    assert_eq!(
        lost,
        ["scope mapping of roles that are not imported left out: \"nobody\"; with no role left, \
          the scope is for every user"]
    );
    let gate = told(&summary, "client-scope:gate");
    assert!(gate[0].starts_with("is also an API scope of the deployment's catalog"));

    let profile = json!({ "optional": false, "mappers": ["username"], "roles": [] });
    let gate = json!({
        "optional": true, "mappers": ["floor", "level"], "roles": ["reader", "writer"]
    });
    let web = json!({
        "restricted": true,
        "roles": ["api/call", "reader"],
        "mappers": ["dept", "site"],
        "scopes": { "profile": profile, "gate": gate },
    });
    let open = json!({
        "restricted": false, "roles": [], "mappers": [], "scopes": { "profile": profile },
    });
    assert_eq!(tokens_of(stores, org_id, "web").await, web);
    assert_eq!(tokens_of(stores, org_id, "open").await, open);
    let expected = [("gate".to_string(), true), ("profile".to_string(), false)];
    assert_eq!(
        defaults(stores, org_id).await,
        BTreeMap::from(expected.clone())
    );
    // The built-in scopes the export lacks, with their mappers.
    let scopes = stores.keycloak.client_scopes(org_id).await.unwrap();
    let email = scopes.iter().find(|scope| scope.name == "email").unwrap();
    let container = MapperContainer::Scope(email.scope_id);
    let mappers = stores.keycloak.protocol_mappers(org_id, &container).await;
    assert!(!mappers.unwrap().is_empty());

    // Again: the same, and the mappers keep their ids.
    let all = stores.keycloak.all_protocol_mappers(org_id).await.unwrap();
    let again = import(stores, &plan_of(&realm()), &plain()).await;
    assert_eq!(again.org_id, org_id);
    assert_eq!(tokens_of(stores, org_id, "web").await, web);
    assert_eq!(tokens_of(stores, org_id, "open").await, open);
    assert_eq!(defaults(stores, org_id).await, BTreeMap::from(expected));
    let mut now = stores.keycloak.all_protocol_mappers(org_id).await.unwrap();
    for (container, mappers) in &all {
        assert_eq!(now.remove(container).as_ref(), Some(mappers));
    }
    assert!(now.is_empty(), "{now:?}");
}

/// A client that was open is as restricted as the new export says, with none
/// of its former mappers, scopes and mappings; so is a client scope.
pub async fn a_client_imported_again_has_only_what_the_export_gives(stores: &ImportStores) {
    let mut first = realm();
    first["clients"][0]["fullScopeAllowed"] = true.into();
    first["clients"][0]["protocolMappers"] = json!([mapper("dept"), mapper("old")]);
    first["clients"][0]["defaultClientScopes"] = json!(["profile", "lost", "gate"]);
    first["clients"][0]["optionalClientScopes"] = json!([]);
    first["defaultDefaultClientScopes"] = json!(["lost", "gate"]);
    first["defaultOptionalClientScopes"] = json!([]);
    first["scopeMappings"] = json!([
        { "client": "web", "roles": ["auditor", "reader"] },
        { "clientScope": "gate", "roles": ["auditor"] },
        { "clientScope": "lost", "roles": ["auditor"] },
    ]);
    let org_id = import(stores, &plan_of(&first), &plain()).await.org_id;
    let web = tokens_of(stores, org_id, "web").await;
    assert_eq!(web["restricted"], false);
    assert_eq!(web["scopes"]["gate"]["roles"], json!(["auditor"]));

    import(stores, &plan_of(&realm()), &plain()).await;
    let web = tokens_of(stores, org_id, "web").await;
    let expected = json!({
        "restricted": true,
        "roles": ["api/call", "reader"],
        "mappers": ["dept", "site"],
        "scopes": {
            "profile": { "optional": false, "mappers": ["username"], "roles": [] },
            "gate": {
                "optional": true, "mappers": ["floor", "level"], "roles": ["reader", "writer"]
            },
        },
    });
    assert_eq!(web, expected);
    let expected = [("gate".to_string(), true), ("profile".to_string(), false)];
    assert_eq!(defaults(stores, org_id).await, BTreeMap::from(expected));

    // Without any mapping: it is still restricted, to its own roles.
    let mut last = realm();
    last["scopeMappings"] = json!([]);
    last["clientScopeMappings"] = json!({});
    import(stores, &plan_of(&last), &plain()).await;
    let web = tokens_of(stores, org_id, "web").await;
    assert_eq!(
        (&web["restricted"], &web["roles"]),
        (&true.into(), &json!([]))
    );
    assert_eq!(web["scopes"]["gate"]["roles"], json!([]));
}

fn new_scope(name: &str, optional: Option<bool>, mappers: &[&str]) -> NewScope {
    let mappers = mappers
        .iter()
        .map(|name| ProtocolMapper::parse(&mapper(name)));
    NewScope {
        name: name.to_string(),
        representation: json!({ "attributes": { "include.in.token.scope": "true" } }),
        optional,
        mappers: mappers.collect::<Result<_, _>>().unwrap(),
    }
}

/// A realm created whole has the client scopes it names, with their mappers
/// and mappings, and no built-in one, also after the first time it is asked.
pub async fn a_new_realm_has_its_own_scopes_only(stores: &ImportStores) {
    let mut realm = realm();
    realm["clients"][0]["defaultClientScopes"] = json!(["profile"]);
    realm["scopeMappings"].as_array_mut().unwrap().pop();
    let mut plan = plan_of(&realm);
    plan.client_scopes.clear();
    plan.default_client_scopes = None;
    plan.scopes = Some(vec![
        new_scope("profile", Some(false), &["username"]),
        new_scope("gate", Some(true), &["level"]),
    ]);
    let org_id = Uuid::now_v7();
    let mut run = plain();
    run.new_realm = Some(NewRealm {
        org_id,
        created_by: None,
        settings: json!({}),
        mail_server: None,
        tokens_not_before: None,
        enabled: true,
        document: json!({}),
    });
    import(stores, &plan, &run).await;

    let builtins = hekatekey_identity::client_scope::builtins();
    stores
        .keycloak
        .seed_client_scopes(org_id, &builtins)
        .await
        .unwrap();
    let scopes = stores.keycloak.client_scopes(org_id).await.unwrap();
    let scopes: Vec<&str> = scopes.iter().map(|scope| &*scope.name).collect();
    assert_eq!(scopes, ["gate", "profile"]);
    let web = tokens_of(stores, org_id, "web").await;
    let expected = json!({
        "restricted": true,
        "roles": ["api/call", "reader"],
        "mappers": ["dept", "site"],
        "scopes": {
            "profile": { "optional": false, "mappers": ["username"], "roles": [] },
            "gate": { "optional": true, "mappers": ["level"], "roles": ["reader", "writer"] },
        },
    });
    assert_eq!(web, expected);
    let expected = [("gate".to_string(), true), ("profile".to_string(), false)];
    assert_eq!(defaults(stores, org_id).await, BTreeMap::from(expected));
}

/// A client a partial import adds, or puts in the place of another, has its
/// mappers, scopes and restriction. One restricted has only its own roles: a
/// partial import brings no scope mappings.
pub async fn a_client_put_in_a_realm_is_restricted_as_it_was(stores: &ImportStores) {
    let mut before = realm();
    before["clients"][0]["fullScopeAllowed"] = true.into();
    let org_id = import(stores, &plan_of(&before), &plain()).await.org_id;
    let old = stores.keycloak.hekatekey_client_id(org_id, "web").await;

    let mut wanted = realm();
    for field in [
        "roles",
        "clientScopes",
        "scopeMappings",
        "clientScopeMappings",
    ] {
        wanted.as_object_mut().unwrap().remove(field);
    }
    wanted["clients"][0]["defaultClientScopes"] = json!(["profile"]);
    let mut added = wanted["clients"][0].clone();
    added["clientId"] = "added".into();
    wanted["clients"] = json!([wanted["clients"][0], added]);
    let mut run = plain();
    run.partial = Some(PartialRun {
        org_id,
        actor: None,
        limited: false,
        operator: true,
        replaced: Replaced {
            clients: vec![old.unwrap().unwrap()],
            ..Replaced::default()
        },
    });
    import(stores, &plan_of(&wanted), &run).await;
    let expected = json!({
        "restricted": true,
        "roles": [],
        "mappers": ["dept", "site"],
        "scopes": {
            "profile": { "optional": false, "mappers": ["username"], "roles": [] },
            "gate": {
                "optional": true, "mappers": ["floor", "level"], "roles": ["reader", "writer"]
            },
        },
    });
    for name in ["web", "added"] {
        assert_eq!(tokens_of(stores, org_id, name).await, expected, "{name}");
    }
}
