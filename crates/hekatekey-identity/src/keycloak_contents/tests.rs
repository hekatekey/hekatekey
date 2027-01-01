use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use sha2::{Digest, Sha512};

use super::*;
use crate::keycloak_import::PlannedScopeMapping;
use crate::keycloak_realm::REALM_COLLECTIONS;
use crate::keycloak_representation::scope_mapping::ScopeOwner;
use crate::oauth_client::RegistrationPolicy;

fn stock_realm() -> Map<String, Value> {
    let text = include_str!("stock-26.8.4.json").replace("{realm}", "bakery");
    serde_json::from_str(&text).unwrap()
}

fn read_body(body: Value) -> Result<Contents, Refused> {
    let mut body = body.as_object().cloned().unwrap();
    // As the route does before it.
    type_fields(Kind::Realm, &mut body).unwrap();
    let rules = Rules {
        realm: "bakery",
        registration: &RegistrationPolicy::default(),
        fapi: false,
        email_as_username: false,
    };
    read(&body, rules)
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
    let unsupported_changes: [(&str, Change); 4] = [
        ("requiredActions", |realm| {
            realm["requiredActions"][0]["defaultAction"] = json!(true);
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
    ];
    for (item, change) in unsupported_changes {
        let mut realm = stock_realm();
        change(&mut realm);
        let refused = refused(Value::Object(realm));
        assert_eq!(refused.unsupported.len(), 1, "{item}: {refused:?}");
        assert!(refused.unsupported[0].starts_with(item), "{refused:?}");
        assert!(refused.invalid.is_empty(), "{refused:?}");
    }
    let invalid_flow_changes: [(&str, Change); 2] = [
        ("authenticationFlows", |realm| {
            realm["authenticationFlows"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|flow| flow["alias"] == "browser")
                .unwrap()["authenticationExecutions"][0]["requirement"] = json!("DISABLED");
        }),
        ("authenticationFlows", |realm| {
            let flows = realm["authenticationFlows"].as_array_mut().unwrap();
            flows.push(json!({ "alias": "mine", "builtIn": true }));
        }),
    ];
    for (item, change) in invalid_flow_changes {
        let mut realm = stock_realm();
        change(&mut realm);
        let refused = refused(Value::Object(realm));
        assert_eq!(refused.invalid.len(), 1, "{item}: {refused:?}");
        assert!(refused.invalid[0].starts_with(item), "{refused:?}");
    }
}

/// A new AMR config on the stock forms flow is still Keycloak's own flow.
#[test]
fn an_amr_reference_on_a_stock_flow_is_accepted() {
    let mut realm = stock_realm();
    realm["authenticatorConfig"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "alias": "password-amr",
            "config": {
                "default.reference.value": "password",
                "default.reference.maxAge": "120"
            }
        }));
    let forms = realm["authenticationFlows"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|flow| flow["alias"] == "forms")
        .unwrap();
    forms["authenticationExecutions"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|execution| execution["authenticator"] == "auth-username-password-form")
        .unwrap()["authenticatorConfig"] = json!("password-amr");
    let contents = read_body(Value::Object(realm)).expect("an AMR link stays stock");
    assert!(contents.left_out.contains("authenticationFlows"));
    assert!(contents.left_out.contains("authenticatorConfig"));
}

/// Another key on that config is not an AMR-only reference and cannot modify a stock flow.
#[test]
fn an_amr_config_with_another_key_is_refused() {
    let mut realm = stock_realm();
    realm["authenticatorConfig"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "alias": "password-amr",
            "config": {
                "default.reference.value": "password",
                "default.reference.maxAge": "120",
                "other": "no"
            }
        }));
    let forms = realm["authenticationFlows"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|flow| flow["alias"] == "forms")
        .unwrap();
    forms["authenticationExecutions"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|execution| execution["authenticator"] == "auth-username-password-form")
        .unwrap()["authenticatorConfig"] = json!("password-amr");
    let refused = refused(Value::Object(realm));
    assert_eq!(refused.invalid.len(), 1, "{refused:?}");
    assert!(
        refused.invalid[0].starts_with("authenticationFlows"),
        "{refused:?}"
    );
}

/// No collection of a realm goes by unseen.
#[test]
fn every_collection_is_read_or_refused() {
    let read = [
        "authenticationFlows",
        "authenticatorConfig",
        "clientScopes",
        "clients",
        "components",
        "defaultDefaultClientScopes",
        "defaultGroups",
        "defaultOptionalClientScopes",
        "defaultRole",
        "groups",
        "identityProviders",
        "identityProviderMappers",
        "organizations",
        "roles",
        "scopeMappings",
        "clientScopeMappings",
        "users",
    ];
    for name in REALM_COLLECTIONS.iter().filter(|name| !read.contains(name)) {
        let refused = refused(json!({ *name: [{ "name": "x" }] }));
        assert_eq!(refused.unsupported.len(), 1, "{name}: {refused:?}");
    }
}

/// The `secretData` of one unused recovery code.
fn recovery_codes() -> String {
    let hash = STANDARD.encode(Sha512::digest(b"ABCDEFGH1234"));
    json!({ "codes": [{ "number": 1, "encodedHashedValue": hash }] }).to_string()
}

#[test]
fn passkeys_and_recovery_codes_are_kept() {
    use crate::webauthn::{encode_cose_public_key, CosePublicKey};
    let key = encode_cose_public_key(&CosePublicKey::Es256 {
        x: [1; 32],
        y: [2; 32],
    });
    let passkey = |id: &[u8], kind: &str| {
        json!({ "type": kind, "userLabel": "Phone", "secretData": "{}",
            "credentialData": json!({ "credentialId": STANDARD.encode(id), "counter": 3,
                "credentialPublicKey": URL_SAFE_NO_PAD.encode(&key) }).to_string() })
    };
    let codes = json!({ "type": "recovery-authn-codes", "secretData": recovery_codes(),
        "credentialData": json!({ "algorithm": "SHA-512", "total": 12 }).to_string() });
    let ada = json!({ "username": "ada", "credentials": [
        passkey(b"one", "webauthn"), passkey(b"two", "webauthn-passwordless"), codes ] });
    let read = read_body(json!({ "users": [ada] })).expect("read");
    let user = &read.users[0].user;
    assert_eq!(user.passkeys.len(), 2);
    assert_eq!(
        (user.passkeys[0].label.as_str(), user.passkeys[0].sign_count),
        ("Phone", 3)
    );
    assert_eq!(user.recovery_code_hashes.len(), 1);

    let one =
        |name: &str| json!({ "username": name, "credentials": [passkey(b"one", "webauthn")] });
    let twice = refused(json!({ "users": [one("ada"), one("bob")] }));
    assert_eq!(twice.conflicts.len(), 1, "{twice:?}");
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
            json!({ "clientPolicies": { "policies": [{ "name": "hidden" }] } }),
            "clientPolicies",
        ),
        (
            json!({ "components": { STORAGE_PROVIDER: [{ "name": "hidden" }] } }),
            "user federation",
        ),
        (
            user(json!({ "federationLink": "hidden" })),
            "federationLink",
        ),
        (
            user(json!({ "credentials": [{ "type": "hidden", "secretData": "hidden" }] })),
            "credentials other than",
        ),
        (
            user(json!({ "credentials": [{ "type": "webauthn", "credentialData": "hidden" }] })),
            "a passkey that cannot be verified",
        ),
        (
            user(json!({ "credentials": [{ "type": "recovery-authn-codes",
                "secretData": "hidden" }] })),
            "recovery codes that cannot be verified",
        ),
        (
            user(json!({ "credentials": [{ "type": "recovery-authn-codes",
                "secretData": recovery_codes(), "credentialData": "{}" }] })),
            "recovery codes without",
        ),
        (
            user(json!({ "credentials": [{ "type": "password", "secretData": "hidden" }] })),
            "password hash",
        ),
        (
            client(json!({ "authenticationFlowBindingOverrides": { "browser": "hidden" } })),
            "authenticationFlowBindingOverrides",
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
    let told = contents.left_out.told();
    let up = "identityProviders up";
    let secret = format!("{up}: clientSecret (masked: set it again)");
    let pkce = format!("{up}: config.pkceEnabled");
    assert_eq!(told, [secret, pkce]);

    // What SAML has no place for, and what nobody knows the effect of.
    let saml = json!({ "alias": "corp", "providerId": "saml", "storeToken": true,
        "config": { "syncMode": "IMPORT", "validateSignature": "false" } });
    let contents = read_body(json!({ "identityProviders": [saml] }))
        .ok()
        .unwrap();
    let corp = "identityProviders corp";
    let signature = format!("{corp}: config.validateSignature");
    let told = contents.left_out.told();
    let token = format!("{corp}: storeToken");
    assert_eq!(told, [signature, token]);
    let refused = refused(
        json!({ "identityProviders": [{ "alias": "up", "providerId": "oidc",
        "config": { "clientId": "x", "somethingNew": "hidden" } }] }),
    );
    assert_eq!(refused.unsupported, [format!("{up}: config.somethingNew")]);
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
    let told = left_out.told();
    assert!(told.iter().any(|item| item.starts_with(wildcard)));
    let (masked, left_out) = client("**********");
    assert!(masked.secret.is_none());
    assert!(left_out
        .told()
        .iter()
        .any(|item| item.starts_with("clients.shop.secret")));
}

/// What a realm asks of whoever signs in is refused when it is not asked
/// here; what lets more in, or only looks different, is told.
#[test]
fn a_realm_that_asks_for_more_than_this_server_does_is_refused() {
    for (field, value) in [
        ("sslRequired", json!("ALL")),
        ("requiredCredentials", json!(["password", "hidden"])),
        ("otpPolicyType", json!("hotp")),
        ("otpPolicyAlgorithm", json!("HmacSHA512")),
        ("otpPolicyDigits", json!(8)),
        ("otpPolicyPeriod", json!("15")),
        ("otpPolicyLookAheadWindow", json!(0)),
        (
            "webAuthnPolicyUserVerificationRequirement",
            json!("required"),
        ),
        ("webAuthnPolicyAcceptableAaguids", json!(["hidden"])),
        (
            "webAuthnPolicyPasswordlessAcceptableAaguids",
            json!(["hidden"]),
        ),
        (
            "webAuthnPolicyAuthenticatorAttachment",
            json!("cross-platform"),
        ),
        (
            "webAuthnPolicyPasswordlessAuthenticatorAttachment",
            json!("platform"),
        ),
    ] {
        let refused = refused(json!({ field: value }));
        assert_eq!(refused.unsupported.len(), 1, "{field}: {refused:?}");
        assert!(refused.unsupported[0].contains(field), "{refused:?}");
        assert!(!format!("{refused:?}").contains("hidden"), "{refused:?}");
    }
    let told = read_body(json!({
        "resetPasswordAllowed": false, "editUsernameAllowed": true,
        "otpPolicyLookAheadWindow": 3, "otpPolicyPeriod": 60,
        "webAuthnPolicyPasswordlessUserVerificationRequirement": "required",
        "sslRequired": "none",
        "attributes": {
            "acr.loa.map": "{\"gold\":2}",
            "acr.uri.map": "{\"gold\":\"https://example.test/gold\"}",
            "frontendUrl": "https://id.example"
        }
    }));
    let told = told.ok().unwrap().left_out;
    assert!(!told.contains("resetPasswordAllowed"), "{told:?}");
    assert!(!told.contains("editUsernameAllowed"), "{told:?}");
    assert!(!told.contains("attributes.acr.loa.map"), "{told:?}");
    for field in [
        "otpPolicyLookAheadWindow",
        "otpPolicyPeriod",
        "sslRequired",
        "attributes.acr.uri.map",
    ] {
        assert!(told.contains(field), "{field}: {told:?}");
    }
    assert!(!told.contains("attributes.frontendUrl"), "{told:?}");
    assert!(!told.contains("attributes.acr.loa.map"), "{told:?}");
}

#[test]
fn a_switch_written_as_text_is_the_switch() {
    let contents = read_body(json!({
        "clients": [{ "clientId": "till", "enabled": "false", "publicClient": "true",
            "consentRequired": "true", "fullScopeAllowed": "true",
            "redirectUris": ["https://till.example/cb"] }],
        "users": [{ "username": "ada", "enabled": "false" }]
    }));
    let contents = contents.ok().unwrap();
    let till = &contents.clients[0];
    assert!(!till.enabled && !till.parts.policy.first_party);
    assert_eq!(till.parts.extras["fullScopeAllowed"], json!(true));
    assert!(!contents.users[0].user.enabled);
    for (body, named) in [
        (
            json!({ "users": [{ "username": "ada", "enabled": "hidden" }] }),
            "users ada: enabled",
        ),
        (
            json!({ "groups": [{ "name": "a", "subGroups": [{ "name": "b",
                "subGroupCount": "hidden" }] }] }),
            "groups b: subGroupCount",
        ),
        (
            json!({ "roles": { "client": { "till": [{ "name": "a", "composite": 1 }] } } }),
            "roles of till a: composite",
        ),
    ] {
        let refused = refused(body);
        assert!(refused.invalid[0].starts_with(named), "{refused:?}");
        assert!(!format!("{refused:?}").contains("hidden"), "{refused:?}");
    }
}

#[test]
fn a_part_of_another_shape_is_refused() {
    for body in [
        json!({ "attributes": ["x"] }),
        json!({ "components": [] }),
        json!({ "components": { "org.keycloak.keys.KeyProvider": "x" } }),
        json!({ "components": { "org.keycloak.keys.KeyProvider": ["x"] } }),
        json!({ "components": { USER_PROFILE_PROVIDER: [{ "config": "x" }] } }),
        json!({ "components": { USER_PROFILE_PROVIDER: [
            { "config": { USER_PROFILE_CONFIG: "{}" } }] } }),
        json!({ "roles": { "client": [] , "realm": [] } }),
        json!({ "clients": [{ "clientId": "till", "publicClient": true, "attributes": "x" }] }),
        json!({ "identityProviders": [{ "alias": "up", "providerId": "oidc", "config": "x" }] }),
    ] {
        let refused = refused(body.clone());
        assert!(!refused.invalid.is_empty(), "{body}: {refused:?}");
    }
}

#[test]
fn a_user_goes_by_the_email_where_the_realm_says_so() {
    let body = json!({
        "clients": [{ "clientId": "shop", "serviceAccountsEnabled": true,
            "standardFlowEnabled": false }],
        "users": [{ "username": "ada", "email": "Ada@example.com" },
            { "username": "service-account-shop", "serviceAccountClientId": "shop" }]
    });
    let rules = Rules {
        realm: "bakery",
        registration: &RegistrationPolicy::default(),
        fapi: false,
        email_as_username: true,
    };
    let contents = read(body.as_object().unwrap(), rules).ok().unwrap();
    assert_eq!(contents.users[0].user.username, "ada@example.com");
    assert_eq!(contents.service_accounts.len(), 1);
    let nameless = json!({ "users": [{ "username": "ada" }] });
    let refused = read(nameless.as_object().unwrap(), rules).err().unwrap();
    assert!(refused.invalid[0].contains("User name"), "{refused:?}");
}

/// The id this server derives from the id of a client is not for a user.
#[test]
fn the_subject_of_a_client_is_not_kept_for_a_user() {
    let id = crate::oauth_client::client_subject_uuid("bakery-shop");
    let body = json!({ "users": [{ "username": "ada", "id": id }] });
    let contents = read_body(body).ok().unwrap();
    assert!(contents.users[0].user.account_id().is_none());
    let told = contents.left_out.told();
    assert!(told[0].starts_with("users.id") && !told[0].contains("ada"));
}

#[test]
fn what_is_left_out_is_counted_and_cut() {
    let users: Vec<Value> = (0..3)
        .map(|n| json!({ "username": format!("u{n}"), "createdTimestamp": 1 }))
        .collect();
    let long = "x".repeat(500);
    let clients = json!([{ "clientId": "till", "publicClient": true,
        "redirectUris": ["https://till.example/cb"],
        "defaultClientScopes": [long] }]);
    let read = read_body(json!({ "users": users, "clients": clients }));
    let told = read.ok().unwrap().left_out.told();
    assert_eq!(told[1], "users.createdTimestamp (3 times)");
    assert!(told[0].len() < 200 && told[0].ends_with("..."), "{told:?}");

    let names: Vec<String> = (0..300).map(|n| format!("s{n}")).collect();
    let clients = json!([{ "clientId": "till", "publicClient": true,
        "redirectUris": ["https://till.example/cb"],
        "defaultClientScopes": names }]);
    let told = read_body(json!({ "clients": clients })).ok().unwrap();
    let told = told.left_out.told();
    assert_eq!(told.len(), 201);
    assert_eq!(told[200], "and 100 more");
}

/// Counted before anything is read: the refusal is the only one.
#[test]
fn a_realm_has_a_limit() {
    let users = |most: usize, user: fn(usize) -> Value| {
        let users: Vec<Value> = (0..=most).map(user).collect();
        json!({ "users": users })
    };
    let groups: Vec<Value> = (0..MAX_ITEMS).map(|_| json!({ "name": "same" })).collect();
    let roles: Vec<String> = (0..=MAX_LINKS).map(|n| format!("r{n}")).collect();
    let hashed = json!({ "type": "password", "secretData": "{}" });
    let hashed: Vec<Value> = (0..=MAX_LINKS).map(|_| hashed.clone()).collect();
    for body in [
        users(MAX_ITEMS, |_| json!({ "username": "same" })),
        users(
            MAX_SECRETS,
            |_| json!({ "username": "same", "credentials": [{ "value": "x" }] }),
        ),
        json!({ "groups": [{ "name": "one", "subGroups": groups }] }),
        json!({ "users": [{ "username": "ada", "realmRoles": roles }] }),
        json!({ "users": [{ "username": "ada", "credentials": hashed }] }),
        json!({ "groups": [{ "name": "one", "clientRoles": { "shop": roles } }] }),
        json!({ "roles": { "realm": [{ "name": "one", "composites": { "realm": roles } }] } }),
        json!({ "clients": [{ "clientId": "shop", "optionalClientScopes": roles }] }),
    ] {
        let refused = refused(body);
        assert_eq!(refused.invalid.len(), 1);
        assert!(refused.invalid[0].contains("hekatekey import-keycloak"));
    }
}

mod partial_import {
    use uuid::Uuid;

    use super::super::partial::*;
    use super::*;

    const ID: fn(u128) -> Uuid = Uuid::from_u128;

    fn known() -> Known {
        let client = |id, protocol, service_account| KnownClient {
            id: ID(id),
            protocol,
            service_account,
        };
        let shop = client(1, KnownProtocol::OpenId("wsc_shop".into()), Some(ID(2)));
        let wiki = client(3, KnownProtocol::Saml(ID(4)), None);
        let role = |client: Option<&str>, name: &str| (client.map(String::from), name.to_string());
        Known {
            scopes: ["profile".to_string()].into(),
            clients: [("shop".to_string(), shop), ("wiki".to_string(), wiki)].into(),
            roles: [
                (role(None, "baker"), ID(5)),
                (role(None, "owner"), ID(6)),
                (role(Some("shop"), "seller"), ID(7)),
            ]
            .into(),
            groups: [
                ("/staff".to_string(), ID(8)),
                ("/staff/night".to_string(), ID(9)),
            ]
            .into(),
            users: vec![KnownUser {
                id: ID(10),
                username: "ada".into(),
                email: Some("ada@example.test".into()),
            }],
            providers: [("hub".to_string(), ID(11))].into(),
            organizations: Vec::new(),
            provider_mappers: BTreeMap::new(),
        }
    }

    fn import(body: Value, operator: bool) -> Result<Partial, Refused> {
        let rules = Rules {
            realm: "bakery",
            registration: &RegistrationPolicy::default(),
            fapi: false,
            email_as_username: false,
        };
        read_partial(body.as_object().unwrap(), rules, &known(), operator)
    }

    fn refused(body: Value) -> Refused {
        import(body, true).err().expect("refused")
    }

    fn told(partial: &Partial) -> Vec<String> {
        let items = partial.items.iter();
        items
            .map(|item| format!("{} {}", item.action.as_str(), item.name))
            .collect()
    }

    fn client(id: &str) -> Value {
        json!({ "clientId": id, "redirectUris": ["https://shop.example.test/cb"] })
    }

    /// Everything there is, and one more of some.
    fn body(policy: &str) -> Value {
        json!({
            "ifResourceExists": policy,
            "clients": [client("shop"), client("till")],
            "roles": { "realm": [{ "name": "baker" }], "client": { "shop": [{ "name": "seller" }] } },
            "groups": [{ "name": "staff" }],
            "users": [{ "username": "Ada" }, { "username": "bia" }]
        })
    }

    #[test]
    fn the_policy_decides_about_what_is_there() {
        let conflicts = refused(body("FAIL")).conflicts;
        assert_eq!(conflicts.len(), 5, "{conflicts:?}");

        let partial = import(body("SKIP"), true).ok().unwrap();
        assert_eq!(partial.replaced, Default::default());
        let clients = partial.contents.clients.iter();
        assert_eq!(clients.map(|c| &c.client_id).collect::<Vec<_>>(), ["till"]);
        assert_eq!(partial.contents.users.len(), 1);
        assert!(partial.contents.roles.is_empty() && partial.contents.groups.is_empty());
        assert_eq!(
            told(&partial),
            [
                "SKIPPED shop",
                "ADDED till",
                "SKIPPED baker",
                "SKIPPED shop-->seller",
                "SKIPPED staff",
                "SKIPPED ada",
                "ADDED bia"
            ]
        );

        let partial = import(body("OVERWRITE"), true).ok().unwrap();
        let replaced = &partial.replaced;
        assert_eq!(replaced.clients, ["wsc_shop"]);
        // The client's role goes with it.
        assert_eq!(replaced.roles, [ID(5)]);
        assert_eq!(replaced.groups, [ID(8)]);
        assert_eq!(replaced.users, [ID(10)]);
        assert_eq!(partial.contents.roles.len(), 2);
    }

    /// An item may name what stays, not what goes and does not come back.
    #[test]
    fn what_is_named_is_in_the_realm_or_the_file() {
        let user = |more: Value| {
            let mut user = json!({ "username": "bia" });
            user.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            user
        };
        let held = json!({ "realmRoles": ["baker"], "clientRoles": { "shop": ["seller"] },
            "groups": ["/staff/night"] });
        assert!(import(json!({ "users": [user(held)] }), false).is_ok());

        let replaced = json!({ "ifResourceExists": "OVERWRITE", "groups": [{ "name": "staff" }],
            "clients": [client("shop")],
            "users": [user(json!({ "groups": ["/staff/night"] }))] });
        assert_eq!(refused(replaced).invalid.len(), 1);
        // A role that went with its client is made again, as Keycloak does
        // for one that a user holds.
        let mut replaced = json!({ "ifResourceExists": "OVERWRITE",
            "clients": [client("shop")] });
        replaced["users"] = json!([user(json!({ "clientRoles": { "shop": ["seller"] } }))]);
        let partial = import(replaced, true).ok().unwrap();
        assert_eq!(partial.contents.roles[0].name, "seller");

        // Membership is not given by a role mapping.
        let owner = json!({ "users": [user(json!({ "realmRoles": ["owner"] }))] });
        assert!(!refused(owner).unsupported.is_empty());
    }

    #[test]
    fn only_an_operator_keeps_the_ids_of_the_file() {
        let body = json!({ "ifResourceExists": "OVERWRITE", "users": [
            { "id": ID(10), "username": "ada" }, { "id": ID(99), "username": "bia" }] });
        let ids = |operator| {
            let partial = import(body.clone(), operator).ok().unwrap();
            let users = partial.contents.users.into_iter();
            users
                .map(|new| new.user.keycloak_id)
                .collect::<Vec<Option<String>>>()
        };
        let [ada, bia] = [10, 99].map(|id| Some(ID(id).to_string()));
        assert_eq!(ids(true), [ada.clone(), bia]);
        assert_eq!(ids(false), [ada, None]);
    }

    /// Another way to an account or a client that is there finds it too.
    #[test]
    fn the_same_account_is_found_by_its_address_too() {
        let by_email = json!({ "users": [{ "username": "zoe", "email": "ADA@example.test" }] });
        assert_eq!(refused(by_email).conflicts.len(), 1);
        for account in [
            json!({ "username": "service-account-shop" }),
            json!({ "username": "service-account-shop", "serviceAccountClientId": "shop" }),
        ] {
            let body = json!({ "ifResourceExists": "OVERWRITE", "users": [account] });
            assert!(!refused(body).unsupported.is_empty());
        }
    }

    #[test]
    fn what_keycloak_has_of_its_own_and_other_fields_are_left_out() {
        let body = json!({ "clients": [{ "clientId": "realm-management" },
                { "clientId": "account", "secret": "x" }],
            "roles": { "client": { "account": [{ "name": "view-profile" }] } },
            "verifyEmail": true });
        let partial = import(body, true).ok().unwrap();
        assert!(partial.items.is_empty() && partial.contents.clients.is_empty());
        for left_out in ["clients.account", "roles.account", "verifyEmail"] {
            assert!(partial.contents.left_out.contains(left_out), "{left_out}");
        }
        let bad_mapper = json!({
            "identityProviderMappers": [{
                "name": "x",
                "identityProviderAlias": "missing-idp",
                "identityProviderMapper": "oidc-role-idp-mapper",
            }]
        });
        assert!(!refused(bad_mapper).invalid.is_empty());
        let nowhere = json!({ "roles": { "client": { "nowhere": [{ "name": "x" }] } } });
        assert!(!refused(nowhere).invalid.is_empty());
    }

    #[test]
    fn built_in_clients_never_accept_new_roles_or_grant_broker_read_token() {
        let mut state = known();
        state.clients.insert(
            "realm-management".into(),
            KnownClient {
                id: ID(30),
                protocol: KnownProtocol::OpenId("wsc_rm".into()),
                service_account: None,
            },
        );
        state.clients.insert(
            "broker".into(),
            KnownClient {
                id: ID(31),
                protocol: KnownProtocol::OpenId("wsc_broker".into()),
                service_account: None,
            },
        );
        state
            .roles
            .insert((Some("broker".into()), "read-token".into()), ID(32));

        let rules = Rules {
            realm: "bakery",
            registration: &RegistrationPolicy::default(),
            fapi: false,
            email_as_username: false,
        };
        let injected = json!({
            "users": [{
                "username": "bia",
                "clientRoles": {
                    "realm-management": ["injected"],
                    "broker": ["read-token", "injected"]
                }
            }]
        });
        let err = read_partial(injected.as_object().unwrap(), rules, &state, true)
            .err()
            .expect("injected built-in roles must be refused");
        assert_eq!(err.unsupported.len(), 2, "{err:?}");

        let read_token_only = json!({
            "users": [{
                "username": "bia",
                "clientRoles": { "broker": ["read-token"] }
            }]
        });
        let partial = read_partial(read_token_only.as_object().unwrap(), rules, &state, true)
            .ok()
            .unwrap();
        assert!(partial.contents.roles.is_empty());
        assert!(!partial.contents.users[0]
            .user
            .client_roles
            .contains_key("broker"));
    }

    #[test]
    fn top_level_group_path_must_match_name() {
        let mismatched = json!({
            "ifResourceExists": "OVERWRITE",
            "groups": [{ "name": "ops", "path": "/staff" }]
        });
        let err = refused(mismatched);
        assert_eq!(err.invalid.len(), 1, "{err:?}");

        let matched = json!({
            "ifResourceExists": "OVERWRITE",
            "groups": [{ "name": "staff", "path": "/staff" }]
        });
        let partial = import(matched, true).ok().unwrap();
        assert_eq!(partial.replaced.groups, [ID(8)]);
    }

    #[test]
    fn replaced_account_ids_belong_only_to_their_own_identity() {
        let mut state = known();
        state.clients.insert(
            "till".into(),
            KnownClient {
                id: ID(20),
                protocol: KnownProtocol::OpenId("wsc_till".into()),
                service_account: Some(ID(21)),
            },
        );
        let rules = Rules {
            realm: "bakery",
            registration: &RegistrationPolicy::default(),
            fapi: false,
            email_as_username: false,
        };
        let body = json!({
            "ifResourceExists": "OVERWRITE",
            "clients": [
                { "clientId": "shop", "serviceAccountsEnabled": true, "redirectUris": ["https://shop.example.test/cb"] },
                { "clientId": "till", "serviceAccountsEnabled": true, "redirectUris": ["https://till.example.test/cb"] }
            ],
            "users": [
                { "id": ID(10), "username": "ada" },
                { "id": ID(10), "username": "bia" },
                { "id": ID(21), "username": "service-account-shop", "serviceAccountClientId": "shop" },
                { "id": ID(21), "username": "service-account-till", "serviceAccountClientId": "till" }
            ]
        });
        let partial = read_partial(body.as_object().unwrap(), rules, &state, false)
            .ok()
            .unwrap();
        let user_ids: Vec<(&str, Option<&str>)> = partial
            .contents
            .users
            .iter()
            .map(|u| (u.user.username.as_str(), u.user.keycloak_id.as_deref()))
            .collect();
        let ada_id = ID(10).to_string();
        assert_eq!(user_ids, [("ada", Some(ada_id.as_str())), ("bia", None)]);

        let sa_ids: Vec<(&str, Option<&str>)> = partial
            .contents
            .service_accounts
            .iter()
            .map(|a| (a.client.as_str(), a.keycloak_id.as_deref()))
            .collect();
        let till_sa = ID(21).to_string();
        assert_eq!(sa_ids, [("shop", None), ("till", Some(till_sa.as_str()))]);
    }

    #[test]
    fn uppercase_provider_alias_is_normalized() {
        let body = json!({
            "ifResourceExists": "OVERWRITE",
            "identityProviders": [{
                "alias": "Hub",
                "providerId": "oidc",
                "enabled": true,
                "config": {
                    "clientId": "acme",
                    "clientSecret": "secret",
                    "issuer": "https://hub.test",
                    "authorizationUrl": "https://hub.test/auth",
                    "tokenUrl": "https://hub.test/token",
                    "jwksUrl": "https://hub.test/keys",
                    "useJwksUrl": "true"
                }
            }]
        });
        let partial = import(body, true).ok().unwrap();
        assert_eq!(partial.replaced.providers, [ID(11)]);
        assert_eq!(partial.items.len(), 1);
        assert_eq!(partial.items[0].name, "hub");
    }
}

#[test]
fn mappers_and_scope_mappings_are_read_as_their_routes_do() {
    let mapper = |name: &str| {
        json!({ "name": name, "protocol": "openid-connect",
                "protocolMapper": "oidc-hardcoded-claim-mapper",
                "config": { "claim.name": "plan", "claim.value": "gold",
                            "access.token.claim": "true" } })
    };
    let realm = json!({
        "clientScopes": [
            { "name": "billing", "protocolMappers": [mapper("plan")] },
            { "name": "offline_access", "protocol": "openid-connect" },
        ],
        "clients": [
            { "clientId": "shop", "redirectUris": ["https://shop.example/cb"],
              "fullScopeAllowed": false, "protocolMappers": [mapper("own")] },
            { "clientId": "asks", "redirectUris": ["https://asks.example/cb"],
              "consentRequired": true },
        ],
        "roles": { "realm": [{ "name": "payer" }], "client": { "shop": [{ "name": "till" }] } },
        "scopeMappings": [
            { "clientScope": "offline_access", "roles": ["offline_access"] },
            { "clientScope": "billing", "roles": ["payer", "owner"] },
        ],
        "clientScopeMappings": {
            "shop": [{ "client": "asks", "roles": ["till"] }],
            "realm-management": [{ "client": "shop", "roles": ["view-users"] }],
            "account": [{ "client": "account-console", "roles": ["manage-account"] }],
        },
    });
    let contents = read_body(realm.clone()).ok().unwrap();
    assert_eq!(contents.scopes[0].mappers[0].name, "plan");
    assert_eq!(contents.clients[0].mappers[0].name, "own");
    for client in &contents.clients {
        assert_eq!(client.parts.extras["fullScopeAllowed"], json!(false));
    }
    let of = |name: &str| {
        let mut all = contents.scope_mappings.iter();
        let owner = |mapping: &&PlannedScopeMapping| match &mapping.scope.owner {
            ScopeOwner::Client(id) | ScopeOwner::ClientScope(id) => id == name,
        };
        all.find(owner).unwrap()
    };
    assert_eq!(of("billing").scope.realm_roles, ["payer"]);
    assert_eq!(of("billing").membership, [crate::role::Role::Owner]);
    assert_eq!(of("asks").scope.client_roles["shop"], ["till"]);
    assert_eq!(
        of("shop").scope.client_roles["realm-management"],
        ["view-users"]
    );
    assert!(contents.left_out.contains("scopeMappings.account-console"));

    type Change = fn(&mut Value);
    let wrong: [Change; 7] = [
        |realm| realm["scopeMappings"][1]["roles"] = json!(["nobody's"]),
        |realm| realm["scopeMappings"][1]["clientScope"] = json!("gone"),
        |realm| realm["clientScopeMappings"]["shop"][0]["client"] = json!("gone"),
        |realm| realm["clientScopeMappings"]["shop"][0]["roles"] = json!(["gone"]),
        |realm| realm["scopeMappings"] = json!([1]),
        |realm| realm["clients"][0]["protocolMappers"] = json!([{ "name": "hidden" }]),
        |realm| {
            realm["clientScopes"][0]["protocolMappers"][0]["config"]["claim.name"] = json!("sub");
            realm["scopeMappings"] = json!([]);
        },
    ];
    for change in wrong {
        let mut realm = realm.clone();
        change(&mut realm);
        let refused = refused(realm);
        assert_eq!(refused.invalid.len(), 1, "{refused:?}");
        assert!(!format!("{refused:?}").contains("hidden"), "{refused:?}");
    }
}

#[test]
fn organizations_are_read_and_validated() {
    let realm = json!({
        "users": [
            { "username": "alice", "email": "alice@acme.example", "enabled": true }
        ],
        "identityProviders": [
            {
                "alias": "corp-oidc",
                "providerId": "oidc",
                "enabled": true,
                "config": {
                    "authorizationUrl": "https://idp.example/auth",
                    "tokenUrl": "https://idp.example/token",
                    "clientId": "hekate",
                    "clientSecret": "secret-value"
                }
            }
        ],
        "organizations": [
            {
                "name": "Acme Corp",
                "alias": "acme-corp",
                "enabled": true,
                "description": "Primary tenant",
                "redirectUrl": "https://acme.example/home",
                "domains": [
                    { "name": "ACME.Example", "verified": true }
                ],
                "attributes": { "tier": ["enterprise"] },
                "members": [
                    { "username": "alice" }
                ],
                "identityProviders": [
                    { "alias": "corp-oidc" }
                ]
            }
        ]
    });
    let contents = read_body(realm.clone()).ok().unwrap();
    assert_eq!(contents.organizations.len(), 1);
    let org = &contents.organizations[0];
    assert_eq!(org.name, "Acme Corp");
    assert_eq!(org.alias, "acme-corp");
    assert_eq!(org.domains.len(), 1);
    assert_eq!(org.domains[0].name, "acme.example");
    assert!(org.domains[0].verified);
    assert_eq!(org.members.len(), 1);
    assert_eq!(org.members[0].username.as_deref(), Some("alice"));
    assert_eq!(org.identity_providers, ["corp-oidc"]);

    type Change = fn(&mut Value);
    let wrong: [Change; 10] = [
        |r| r["organizations"][0]["name"] = json!(""),
        |r| r["organizations"][0]["domains"] = json!("not-an-array"),
        |r| r["organizations"][0]["domains"][0]["name"] = json!("https://bad.example/path"),
        |r| r["organizations"][0]["members"][0]["username"] = json!("ghost"),
        |r| r["organizations"][0]["identityProviders"][0]["alias"] = json!("missing-idp"),
        |r| r["organizations"][0]["attributes"] = json!({ "": ["v"] }),
        |r| r["organizations"][0]["attributes"] = json!({ "k".repeat(256): ["v"] }),
        |r| r["organizations"][0]["attributes"] = json!({ "k": ["v".repeat(4_001)] }),
        |r| {
            let mut attrs = serde_json::Map::new();
            for i in 0..101 {
                attrs.insert(format!("k{i}"), json!(["v"]));
            }
            r["organizations"][0]["attributes"] = Value::Object(attrs);
        },
        |r| {
            let vals: Vec<Value> = (0..101).map(|i| json!(format!("v{i}"))).collect();
            r["organizations"][0]["attributes"] = json!({ "many": vals });
        },
    ];
    for change in wrong {
        let mut bad = realm.clone();
        change(&mut bad);
        let refused = refused(bad);
        assert!(
            !refused.invalid.is_empty(),
            "expected invalid organization to be refused: {refused:?}"
        );
    }
}

#[test]
fn partial_import_handles_organization_conflicts() {
    use super::partial::{read_partial, KnownOrganization};
    use uuid::Uuid;

    let existing_id = Uuid::from_u128(42);
    let body = json!({
        "ifResourceExists": "SKIP",
        "organizations": [
            {
                "name": "Existing Org",
                "alias": "existing-org",
                "domains": [{ "name": "existing.example", "verified": true }]
            },
            {
                "name": "Fresh Org",
                "alias": "fresh-org",
                "domains": [{ "name": "fresh.example", "verified": false }]
            }
        ]
    });
    let mut existing = super::partial::Known {
        scopes: Default::default(),
        clients: Default::default(),
        roles: Default::default(),
        groups: Default::default(),
        users: Vec::new(),
        providers: Default::default(),
        organizations: Vec::new(),
        provider_mappers: Default::default(),
    };
    existing.organizations.push(KnownOrganization {
        id: existing_id,
        name: "Existing Org".into(),
        alias: "existing-org".into(),
    });

    let rules = Rules {
        realm: "bakery",
        registration: &RegistrationPolicy::default(),
        fapi: false,
        email_as_username: false,
    };

    // SKIP leaves existing untouched and adds only Fresh Org
    let map = body.as_object().cloned().unwrap();
    let skipped = read_partial(&map, rules, &existing, true).ok().unwrap();
    assert_eq!(skipped.contents.organizations.len(), 1);
    assert_eq!(skipped.contents.organizations[0].alias, "fresh-org");
    assert!(skipped.replaced_organizations.is_empty());

    // FAIL rejects duplicate
    let mut fail_map = body.as_object().cloned().unwrap();
    fail_map.insert("ifResourceExists".into(), json!("FAIL"));
    let err = read_partial(&fail_map, rules, &existing, true)
        .err()
        .unwrap();
    assert_eq!(err.conflicts.len(), 1, "{err:?}");

    // OVERWRITE records existing org id for replacement and imports both
    let mut overwrite_map = body.as_object().cloned().unwrap();
    overwrite_map.insert("ifResourceExists".into(), json!("OVERWRITE"));
    let overwritten = read_partial(&overwrite_map, rules, &existing, true)
        .ok()
        .unwrap();
    assert_eq!(overwritten.contents.organizations.len(), 2);
    assert_eq!(overwritten.replaced_organizations, [existing_id]);
}
