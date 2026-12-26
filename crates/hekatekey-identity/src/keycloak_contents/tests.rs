use super::*;
use crate::keycloak_realm::REALM_COLLECTIONS;
use crate::oauth_client::RegistrationPolicy;

fn stock_realm() -> Map<String, Value> {
    let text = include_str!("stock-26.8.4.json").replace("{realm}", "bakery");
    serde_json::from_str(&text).unwrap()
}

fn read_body(body: Value) -> Result<Contents, Refused> {
    let body = body.as_object().unwrap();
    read(body, "bakery", &RegistrationPolicy::default(), false)
}

fn refused(body: Value) -> Refused {
    read_body(body).err().expect("refused")
}

#[test]
fn what_every_realm_has_is_left_out() {
    let mut realm = stock_realm();
    realm.insert("id".into(), json!("its-own"));
    let contents = read_body(Value::Object(realm)).ok().unwrap();
    assert!(contents.clients.is_empty() && contents.saml_clients.is_empty());
    assert!(contents.roles.is_empty() && contents.users.is_empty());
    assert!(contents.scopes.iter().any(|scope| scope.name == "profile"));
    for left_out in [
        "authenticationFlows",
        "clients.account",
        "defaultRole",
        "id",
    ] {
        assert!(contents.left_out.contains(left_out), "{left_out}");
    }
}

/// An item is not stock because it has the name, or says it is built in.
#[test]
fn a_changed_built_in_is_refused() {
    type Change = fn(&mut Map<String, Value>);
    let changes: [(&str, Change); 9] = [
        ("authenticationFlows: browser", |realm| {
            realm["authenticationFlows"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|flow| flow["alias"] == "browser")
                .unwrap()["authenticationExecutions"][0]["requirement"] = json!("DISABLED");
        }),
        ("authenticationFlows: mine", |realm| {
            let flows = realm["authenticationFlows"].as_array_mut().unwrap();
            flows.push(json!({ "alias": "mine", "builtIn": true }));
        }),
        ("requiredActions", |realm| {
            realm["requiredActions"][0]["defaultAction"] = json!(true);
        }),
        ("clientScopes", |realm| {
            realm["clientScopes"][0]["description"] = json!("changed");
        }),
        ("clients", |realm| {
            realm["clients"][0]["enabled"] = json!(false);
        }),
        ("roles", |realm| {
            realm["roles"]["realm"][0]["description"] = json!("changed");
        }),
        ("components", |realm| {
            let kind = "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy";
            realm["components"][kind][0]["config"] = json!({ "max-clients": ["3"] });
        }),
        ("scopeMappings", |realm| {
            realm.insert(
                "scopeMappings".into(),
                json!([{ "clientScope": "offline_access", "roles": ["chief"] }]),
            );
        }),
        ("defaultRole", |realm| {
            realm["defaultRole"]["description"] = json!("changed");
        }),
    ];
    for (item, change) in changes {
        let mut realm = stock_realm();
        change(&mut realm);
        let refused = refused(Value::Object(realm));
        assert_eq!(refused.unsupported.len(), 1, "{item}: {refused:?}");
        assert!(refused.unsupported[0].starts_with(item), "{refused:?}");
        assert!(refused.invalid.is_empty(), "{refused:?}");
    }
}

/// No collection of a realm goes by unseen.
#[test]
fn every_collection_is_read_or_refused() {
    let read = [
        "clientScopes",
        "clients",
        "components",
        "defaultDefaultClientScopes",
        "defaultOptionalClientScopes",
        "groups",
        "identityProviders",
        "roles",
        "users",
    ];
    for name in REALM_COLLECTIONS.iter().filter(|name| !read.contains(name)) {
        let refused = refused(json!({ *name: [{ "name": "x" }] }));
        assert_eq!(refused.unsupported.len(), 1, "{name}: {refused:?}");
    }
}

#[test]
fn each_unsupported_part_is_named_without_its_value() {
    let user = |part: Value| {
        let mut user = json!({ "username": "ada" });
        user.as_object_mut()
            .unwrap()
            .extend(part.as_object().unwrap().clone());
        json!({ "users": [user] })
    };
    let client = |part: Value| {
        let mut client = json!({ "clientId": "shop", "redirectUris": ["https://shop.example/cb"] });
        client
            .as_object_mut()
            .unwrap()
            .extend(part.as_object().unwrap().clone());
        json!({ "clients": [client] })
    };
    let cases = [
        (
            json!({ "identityProviders": [{ "alias": "up", "providerId": "saml",
                "config": { "forceAuthn": "true" } }] }),
            "forceAuthn",
        ),
        (
            json!({ "identityProviders": [{ "alias": "up", "providerId": "oidc",
                "firstBrokerLoginFlowAlias": "hidden" }] }),
            "a flow of its own",
        ),
        (
            json!({ "identityProviderMappers": [{ "name": "hidden" }] }),
            "identityProviderMappers",
        ),
        (json!({ "defaultGroups": ["/hidden"] }), "defaultGroups"),
        (
            json!({ "clientPolicies": { "policies": [{ "name": "hidden" }] } }),
            "clientPolicies",
        ),
        (
            json!({ "components": { STORAGE_PROVIDER: [{ "name": "hidden" }] } }),
            "user federation",
        ),
        (
            json!({ "clientScopes": [{ "name": "own", "protocol": "openid-connect",
                "protocolMappers": [{ "name": "hidden" }] }] }),
            "protocolMappers",
        ),
        (
            user(json!({ "requiredActions": ["hidden"] })),
            "requiredActions",
        ),
        (
            user(json!({ "federationLink": "hidden" })),
            "federationLink",
        ),
        (
            user(json!({ "federatedIdentities": [{ "userId": "hidden" }] })),
            "federatedIdentities",
        ),
        (
            user(json!({ "clientConsents": [{ "clientId": "hidden" }] })),
            "clientConsents",
        ),
        (
            user(
                json!({ "credentials": [{ "type": "password", "value": "hidden",
                "temporary": true }] }),
            ),
            "temporary",
        ),
        (
            user(json!({ "credentials": [{ "type": "webauthn", "secretData": "hidden" }] })),
            "credentials other than",
        ),
        (
            user(json!({ "credentials": [{ "type": "password", "secretData": "hidden" }] })),
            "password hash",
        ),
        (
            client(json!({ "fullScopeAllowed": false })),
            "fullScopeAllowed",
        ),
        (
            client(json!({ "authorizationServicesEnabled": true })),
            "authorizationServicesEnabled",
        ),
        (
            client(json!({ "protocolMappers": [{ "name": "hidden" }] })),
            "protocolMappers",
        ),
        (
            client(json!({ "authenticationFlowBindingOverrides": { "browser": "hidden" } })),
            "authenticationFlowBindingOverrides",
        ),
        (
            client(json!({ "attributes": { "minimum.acr.value": "hidden" } })),
            "minimum.acr.value",
        ),
    ];
    for (body, named) in cases {
        let refused = refused(body);
        assert_eq!(refused.unsupported.len(), 1, "{named}: {refused:?}");
        assert!(refused.unsupported[0].contains(named), "{refused:?}");
        assert!(refused.invalid.is_empty(), "{named}: {refused:?}");
        assert!(!format!("{refused:?}").contains("hidden"), "{refused:?}");
    }
}

#[test]
fn what_makes_no_sense_is_invalid() {
    let cases = [
        (
            json!({ "users": [{ "username": "ada", "groups": ["/nowhere"] }] }),
            "/nowhere",
        ),
        (
            json!({ "users": [{ "username": "ada", "clientRoles": { "shop": ["seller"] } }] }),
            "no such client",
        ),
        (
            json!({ "users": [{ "username": "ada", "shoeSize": 38 }] }),
            "shoeSize",
        ),
        (
            json!({ "users": [{ "email": "ada@example.com" }] }),
            "User name",
        ),
        (
            json!({ "roles": { "realm": [{ "name": "a", "composites": { "realm": ["b"] } }] } }),
            "no such role",
        ),
        (
            json!({ "roles": { "realm": [
                { "name": "a", "composites": { "realm": ["b"] } },
                { "name": "b", "composites": { "realm": ["c"] } },
                { "name": "c", "composites": { "realm": ["b"] } } ] } }),
            "cycle",
        ),
        (
            json!({ "roles": { "client": { "shop": [{ "name": "seller" }] } } }),
            "not in the representation",
        ),
        (json!({ "users": { "username": "ada" } }), "a list"),
        (
            json!({ "users": [{ "username": "service-account-shop",
                "serviceAccountClientId": "shop" }] }),
            "not the service account",
        ),
    ];
    for (body, named) in cases {
        let refused = refused(body);
        assert!(!refused.invalid.is_empty(), "{named}");
        assert!(refused.invalid[0].contains(named), "{named}: {refused:?}");
    }
}

#[test]
fn two_items_cannot_share_a_name() {
    for body in [
        json!({ "users": [{ "username": "ada" }, { "username": "ADA" }] }),
        json!({ "users": [{ "username": "a", "email": "ada@example.com" },
            { "username": "b", "email": "Ada@example.com" }] }),
        json!({ "groups": [{ "name": "staff" }, { "name": "staff" }] }),
        json!({ "roles": { "realm": [{ "name": "a" }, { "name": "a" }] } }),
        json!({ "roles": { "realm": [{ "name": "owner" }] } }),
        json!({ "clients": [{ "clientId": "till", "publicClient": true },
            { "clientId": "till", "publicClient": true }] }),
        json!({ "clients": [{ "clientId": "shop", "serviceAccountsEnabled": true,
            "standardFlowEnabled": false }], "users": [{ "username": "service-account-shop" }] }),
    ] {
        let refused = refused(body.clone());
        assert_eq!(refused.conflicts.len(), 1, "{body}: {refused:?}");
    }
}

#[test]
fn a_provider_has_what_its_route_reads_and_the_rest_is_told() {
    let provider = json!({ "alias": "up", "providerId": "oidc", "storeToken": true,
        "config": { "clientId": "x", "clientSecret": "**********", "syncMode": "FORCE",
            "pkceEnabled": "false", "clientAuthMethod": "client_secret_post" } });
    let contents = read_body(json!({ "identityProviders": [provider] }))
        .ok()
        .unwrap();
    assert_eq!(contents.identity_providers[0].alias, "up");
    let told: Vec<&str> = contents.left_out.iter().map(String::as_str).collect();
    let up = "identityProviders up";
    let secret = format!("{up}: clientSecret (masked: set it again)");
    let mode = format!("{up}: config.syncMode");
    assert_eq!(told, [&secret, &mode, "identityProviders.storeToken"]);
}

/// As in Keycloak, a mapping makes the role it names.
#[test]
fn a_role_only_a_mapping_names_is_made() {
    let body = json!({
        "groups": [{ "name": "staff", "realmRoles": ["baker"], "attributes": { "floor": ["2"] } }],
        "users": [{ "username": "ada", "enabled": true, "groups": ["/staff"],
            "realmRoles": ["default-roles-bakery", "baker"],
            "clientRoles": { "realm-management": ["view-users"] } }]
    });
    let contents = read_body(body).ok().unwrap();
    assert_eq!(contents.roles.len(), 1);
    assert_eq!(contents.roles[0].name, "baker");
    assert_eq!(contents.groups[0].attributes["floor"], ["2"]);
    let user = &contents.users[0].user;
    assert_eq!(user.realm_roles, ["baker"]);
    assert_eq!(user.client_roles["realm-management"], ["view-users"]);
    let built_in = "users: roles default-roles-bakery";
    assert!(
        contents.left_out.contains(built_in),
        "{:?}",
        contents.left_out
    );
}

#[test]
fn a_masked_secret_is_not_the_secret() {
    let client = |secret: &str| {
        let shop = json!({ "clientId": "shop", "secret": secret,
            "redirectUris": ["https://shop.example/*"],
            "defaultClientScopes": ["profile", "gone"], "optionalClientScopes": ["phone"] });
        let mut contents = read_body(json!({ "clients": [shop] })).ok().unwrap();
        (contents.clients.remove(0), contents.left_out)
    };
    let (kept, left_out) = client("not-a-real-secret");
    assert_eq!(kept.secret.unwrap().as_str(), "not-a-real-secret");
    let scopes = kept.scopes.unwrap();
    assert_eq!(
        (scopes.default, scopes.optional),
        (vec!["profile".into()], vec!["phone".into()])
    );
    assert!(left_out.contains("clients.shop.defaultClientScopes.gone"));
    let wildcard = "clients.shop.redirectUris (a wildcard";
    assert!(left_out.iter().any(|item| item.starts_with(wildcard)));
    let (masked, left_out) = client("**********");
    assert!(masked.secret.is_none());
    assert!(left_out
        .iter()
        .any(|item| item.starts_with("clients.shop.secret")));
}

#[test]
fn a_realm_has_a_limit() {
    let users: Vec<Value> = (0..=MAX_SECRETS)
        .map(|n| json!({ "username": format!("u{n}"), "credentials": [{ "value": "x" }] }))
        .collect();
    let refused = refused(json!({ "users": users }));
    assert_eq!(refused.invalid.len(), 1);
    assert!(refused.invalid[0].contains("hekatekey import"));
}

#[test]
fn a_message_says_no_value() {
    let message = r#"redirect "https://a.example/\"x" is not "exact""#;
    assert_eq!(without_values(message), r#"redirect "..." is not "...""#);
}
