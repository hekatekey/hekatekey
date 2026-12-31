//! Portable end-to-end tests for Keycloak P0 SAML protocol mappers, realm login
//! switches (`resetPasswordAllowed` and `editUsernameAllowed`), and clearing
//! brute-force lockouts when re-enabling a user via `PUT /users/{id}`.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use hekatekey_identity::saml::NAMEID_FORMAT_EMAIL;
use hekatekey_server::testing::oidc::{
    register, web_client, Authorize, Browser, Landing, PASSWORD,
};
use hekatekey_server::testing::realm::world;
use hekatekey_server::testing::saml::{SamlRealm, Sp, CLIENTS};
use hekatekey_server::testing::scim::send;
use reqwest::Method;
use serde_json::{json, Value};

const WITHOUT_EFFECT: &str = "hekatekey-without-effect";
const REDIRECT_URI: &str = "https://app.example.test/callback";

/// Decode the Base64 `SAMLResponse` form value from a SAML HTTP-POST binding page.
fn decode_saml_response_xml(page: &hekatekey_server::testing::oidc::Page) -> String {
    let encoded = page
        .attr("input[name=SAMLResponse]", "value")
        .expect("SAMLResponse hidden input");
    let raw = STANDARD.decode(encoded).expect("valid base64 SAMLResponse");
    String::from_utf8(raw).expect("valid UTF-8 SAMLResponse XML")
}

/// Complete an IdP-bound SAML sign-in as `(login_name, password)` and return
/// both the HTML POST form page (carrying the raw `SAMLResponse`) and the
/// original `AuthnRequest` id.
async fn saml_sign_in_page(
    realm: &SamlRealm,
    sp: &Sp,
    login_name: &str,
    password: &str,
) -> (hekatekey_server::testing::oidc::Page, String) {
    let browser = Browser::new(&realm.app);
    let (id, xml) = sp.authn(&realm.app, Utc::now(), NAMEID_FORMAT_EMAIL);
    let url = sp.redirect(&realm.app, &xml, Some("relay-state-1"));
    let login = browser.open(&url).await.page();
    let landed = browser.login(&login, login_name, password).await.page();
    (landed, id)
}

#[tokio::test(flavor = "multi_thread")]
async fn saml_attribute_and_role_mappers_execute_with_xml_escaping_and_role_renames() {
    let Some(realm) = SamlRealm::new("kc_saml_mappers_p0").await else {
        return;
    };

    // Create a realm user with custom attributes, first/last name, and roles.
    let created_user = realm
        .call(
            "POST",
            "/admin/realms/acme/users",
            json!({
                "username": "clara",
                "email": "clara@acme.test",
                "firstName": "Clara",
                "lastName": "O'Malley & <Co>",
                "enabled": true,
                "attributes": {
                    "department": ["R&D <Core>", "Sec\"Ops\" '1'"],
                    "costCenter": ["CC-42"]
                },
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            }),
        )
        .await;
    assert_eq!(created_user.status, 201, "{}", created_user.text);
    let user_id = created_user
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Create a realm role (`editor`) and assign it to Clara.
    let realm_role_resp = realm
        .call(
            "POST",
            "/admin/realms/acme/roles",
            json!({ "name": "editor" }),
        )
        .await;
    assert_eq!(realm_role_resp.status, 201, "{}", realm_role_resp.text);
    let editor_role = realm
        .call("GET", "/admin/realms/acme/roles/editor", json!({}))
        .await
        .body;
    let assign_realm = realm
        .call(
            "POST",
            &format!("/admin/realms/acme/users/{user_id}/role-mappings/realm"),
            json!([editor_role]),
        )
        .await;
    assert_eq!(assign_realm.status, 204, "{}", assign_realm.text);

    // Create the SAML SP client with all 6 mapper types (plus XML-special characters
    // in names, friendly names, and values) and `single = true` on the role list.
    let sp = Sp::new("sp-mappers");
    let mut sp_body = sp.client(json!({
        "saml.assertion.signature": "true",
        "saml_name_id_format": "email"
    }));
    sp_body["protocolMappers"] = json!([
        {
            "name": "attr-dept",
            "protocol": "saml",
            "protocolMapper": "saml-user-attribute-mapper",
            "config": {
                "user.attribute": "department",
                "attribute.name": "urn:example:dept&unit",
                "friendly.name": "Dept <Name>",
                "attribute.nameformat": "URI Reference"
            }
        },
        {
            "name": "prop-email",
            "protocol": "saml",
            "protocolMapper": "saml-user-property-mapper",
            "config": {
                "user.attribute": "email",
                "attribute.name": "mail",
                "friendly.name": "Email",
                "attribute.nameformat": "Basic"
            }
        },
        {
            "name": "prop-username",
            "protocol": "saml",
            "protocolMapper": "saml-user-property-mapper",
            "config": {
                "user.attribute": "username",
                "attribute.name": "uid",
                "attribute.nameformat": "Unspecified"
            }
        },
        {
            "name": "prop-first",
            "protocol": "saml",
            "protocolMapper": "saml-user-property-mapper",
            "config": {
                "user.attribute": "firstName",
                "attribute.name": "givenName",
                "attribute.nameformat": "Basic"
            }
        },
        {
            "name": "prop-last",
            "protocol": "saml",
            "protocolMapper": "saml-user-property-mapper",
            "config": {
                "user.attribute": "lastName",
                "attribute.name": "sn",
                "attribute.nameformat": "Basic"
            }
        },
        {
            "name": "hardcoded-tag",
            "protocol": "saml",
            "protocolMapper": "saml-hardcode-attribute-mapper",
            "config": {
                "attribute.name": "tenant",
                "friendly.name": "Tenant \"ID\"",
                "attribute.value": "acme & <prod> 'v1'",
                "attribute.nameformat": "Basic"
            }
        },
        {
            "name": "hardcoded-role",
            "protocol": "saml",
            "protocolMapper": "saml-hardcode-role-mapper",
            "config": {
                "role": "static-saml-role"
            }
        },
        {
            "name": "rename-editor",
            "protocol": "saml",
            "protocolMapper": "saml-role-name-mapper",
            "config": {
                "role": "editor",
                "new.role.name": "urn:app:role:editor&lead"
            }
        },
        {
            "name": "rename-billing",
            "protocol": "saml",
            "protocolMapper": "saml-role-name-mapper",
            "config": {
                "role": format!("{}.billing", sp.entity_id),
                "new.role.name": "finance-approver"
            }
        },
        {
            "name": "roles-single",
            "protocol": "saml",
            "protocolMapper": "saml-role-list-mapper",
            "config": {
                "attribute.name": "CustomRoles",
                "friendly.name": "Roles",
                "attribute.nameformat": "Basic",
                "single": "true"
            }
        }
    ]);
    let sp_path = realm.client(sp_body).await;
    let sp_uuid = sp_path.rsplit('/').next().unwrap().to_string();

    // Add a SAML client role (`billing`) and assign it to Clara so we also test
    // `clientId.roleName` renaming in `saml-role-name-mapper`.
    let client_role_resp = realm
        .call(
            "POST",
            &format!("{CLIENTS}/{sp_uuid}/roles"),
            json!({ "name": "billing" }),
        )
        .await;
    assert_eq!(client_role_resp.status, 201, "{}", client_role_resp.text);
    let billing_role = realm
        .call(
            "GET",
            &format!("{CLIENTS}/{sp_uuid}/roles/billing"),
            json!({}),
        )
        .await
        .body;
    let assign_client = realm
        .call(
            "POST",
            &format!("/admin/realms/acme/users/{user_id}/role-mappings/clients/{sp_uuid}"),
            json!([billing_role]),
        )
        .await;
    assert_eq!(assign_client.status, 204, "{}", assign_client.text);

    // Execute SAML sign-in and validate BOTH cryptographic signature AND raw XML.
    let (page, req_id) = saml_sign_in_page(&realm, &sp, "clara", PASSWORD).await;
    let xml = decode_saml_response_xml(&page);
    let assertion = realm.assertion(&page, &sp, Some(&req_id)).await;

    // 1. User attribute mapper (URI Reference format, friendly name, XML escaping).
    assert_eq!(
        assertion.attributes.get("urn:example:dept&unit"),
        Some(&vec![
            "R&D <Core>".to_string(),
            "Sec\"Ops\" '1'".to_string()
        ])
    );
    assert!(
        xml.contains("Name=\"urn:example:dept&amp;unit\""),
        "expected XML-escaped attribute Name: {xml}"
    );
    assert!(
        xml.contains("NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:uri\""),
        "expected URI Reference NameFormat: {xml}"
    );
    assert!(
        xml.contains("FriendlyName=\"Dept &lt;Name&gt;\""),
        "expected XML-escaped FriendlyName: {xml}"
    );
    assert!(
        xml.contains("<saml:AttributeValue>R&amp;D &lt;Core&gt;</saml:AttributeValue>"),
        "expected XML-escaped AttributeValue: {xml}"
    );

    // 2. User property mapper (email, username, firstName, lastName + Unspecified format).
    assert_eq!(
        assertion.attributes.get("mail"),
        Some(&vec!["clara@acme.test".to_string()])
    );
    assert_eq!(
        assertion.attributes.get("uid"),
        Some(&vec!["clara".to_string()])
    );
    assert!(
        xml.contains(
            "Name=\"uid\" NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified\""
        ),
        "expected Unspecified NameFormat on uid: {xml}"
    );
    assert_eq!(
        assertion.attributes.get("givenName"),
        Some(&vec!["Clara".to_string()])
    );
    assert_eq!(
        assertion.attributes.get("sn"),
        Some(&vec!["O'Malley & <Co>".to_string()])
    );

    // 3. Hardcoded attribute mapper with XML escaping in FriendlyName and value.
    assert_eq!(
        assertion.attributes.get("tenant"),
        Some(&vec!["acme & <prod> 'v1'".to_string()])
    );
    assert!(
        xml.contains("FriendlyName=\"Tenant &quot;ID&quot;\""),
        "expected XML-escaped FriendlyName quotes: {xml}"
    );
    assert!(
        xml.contains(
            "<saml:AttributeValue>acme &amp; &lt;prod&gt; &apos;v1&apos;</saml:AttributeValue>"
        ),
        "expected XML-escaped hardcoded AttributeValue: {xml}"
    );

    // 4. Role list mapper (`single = true`), role-name renames, and hardcoded role.
    let roles = assertion
        .attributes
        .get("CustomRoles")
        .expect("CustomRoles attribute");
    assert!(
        roles.contains(&"static-saml-role".to_string()),
        "hardcoded role missing: {roles:?}"
    );
    assert!(
        roles.contains(&"urn:app:role:editor&lead".to_string()),
        "renamed realm role missing: {roles:?}"
    );
    assert!(
        !roles.contains(&"editor".to_string()),
        "original realm role should be renamed: {roles:?}"
    );
    assert!(
        roles.contains(&"finance-approver".to_string()),
        "renamed client role missing: {roles:?}"
    );
    assert!(
        !roles.contains(&"billing".to_string()),
        "original client role should be renamed: {roles:?}"
    );
    // `single = true` => exactly ONE `<saml:Attribute Name="CustomRoles"` element.
    assert_eq!(
        xml.matches("Name=\"CustomRoles\"").count(),
        1,
        "single=true must emit one Attribute element: {xml}"
    );
    // Explicit role-list mapper overrides default `Role` emission (no duplicate `Role`).
    assert_eq!(
        xml.matches("Name=\"Role\"").count(),
        0,
        "should not emit duplicate default Role attributes: {xml}"
    );

    // 5. Switch role-list mapper to `single = false` with default attribute name (`Role`)
    // and verify the `-hardcoded-` aliases also work cleanly.
    realm
        .put(
            &sp_path,
            json!({
                "protocolMappers": [
                    {
                        "name": "hardcoded-attr-alias",
                        "protocol": "saml",
                        "protocolMapper": "saml-hardcoded-attribute-mapper",
                        "config": {
                            "attribute.name": "tier",
                            "attribute.value": "gold"
                        }
                    },
                    {
                        "name": "hardcoded-role-alias",
                        "protocol": "saml",
                        "protocolMapper": "saml-hardcoded-role-mapper",
                        "config": {
                            "role": "alias-role"
                        }
                    },
                    {
                        "name": "roles-multi",
                        "protocol": "saml",
                        "protocolMapper": "saml-role-list-mapper",
                        "config": {
                            "single": "false"
                        }
                    }
                ]
            }),
        )
        .await;

    let (page_multi, req_id_multi) = saml_sign_in_page(&realm, &sp, "clara", PASSWORD).await;
    let xml_multi = decode_saml_response_xml(&page_multi);
    let assertion_multi = realm.assertion(&page_multi, &sp, Some(&req_id_multi)).await;

    assert_eq!(
        assertion_multi.attributes.get("tier"),
        Some(&vec!["gold".to_string()])
    );
    let multi_roles = assertion_multi
        .attributes
        .get("Role")
        .expect("default Role attribute");
    assert!(
        multi_roles.contains(&"alias-role".to_string()),
        "alias hardcoded role missing: {multi_roles:?}"
    );
    // `single = false` => one `<saml:Attribute Name="Role">` element per role.
    assert_eq!(
        xml_multi.matches("Name=\"Role\"").count(),
        multi_roles.len(),
        "single=false must emit one Attribute element per role: {xml_multi}"
    );

    realm.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reset_password_allowed_blocks_requests_hides_link_and_has_real_effect() {
    let Some(world) = world("kc_reset_switch").await else {
        return;
    };
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "dana",
                "email": "dana@acme.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);

    let initial = world.admin(Method::GET, "", Value::Null).await;
    assert_eq!(initial.status, 200, "{}", initial.text);
    assert_eq!(initial.body["resetPasswordAllowed"], json!(true));
    assert_eq!(initial.header(WITHOUT_EFFECT), None);

    // Disable `resetPasswordAllowed`: must NOT appear in `Hekatekey-Without-Effect`.
    let updated = world.set(json!({ "resetPasswordAllowed": false })).await;
    assert_eq!(updated.status, 204, "{}", updated.text);
    assert_eq!(
        updated.header(WITHOUT_EFFECT),
        None,
        "resetPasswordAllowed must not be reported as without effect"
    );
    let after = world.admin(Method::GET, "", Value::Null).await;
    assert_eq!(after.body["resetPasswordAllowed"], json!(false));
    assert_eq!(after.header(WITHOUT_EFFECT), None);

    // Hosted login page hides `#forgot-password` and `/login/reset-password` refuses.
    let browser = Browser::new(&world.app);
    let (landing, _) = world.authorize(&browser, "openid").await;
    let login = landing.page();
    assert!(
        !login.has("#forgot-password"),
        "forgot password link should be hidden: {}",
        login.body
    );
    let interaction = login
        .attr("input[name=interaction]", "value")
        .expect("interaction input");
    let reset_page = browser
        .get(&format!("/login/reset-password?interaction={interaction}"))
        .await;
    assert!(reset_page.has("#reset-not-allowed"), "{}", reset_page.body);

    // Direct API request scoped to the realm is rejected with HTTP 403.
    let refused = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/forgot"))
            .json(&json!({
                "email": "dana@acme.test",
                "organizationId": world.owner.org
            })),
    )
    .await;
    assert_eq!(refused.status, 403, "{}", refused.text);

    // Re-enabling restores both the login link and API requests.
    let reenabled = world.set(json!({ "resetPasswordAllowed": true })).await;
    assert_eq!(reenabled.status, 204, "{}", reenabled.text);
    assert_eq!(reenabled.header(WITHOUT_EFFECT), None);
    let (landing, _) = world.authorize(&browser, "openid").await;
    assert!(landing.page().has("#forgot-password"));
    let allowed = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/forgot"))
            .json(&json!({
                "email": "dana@acme.test",
                "organizationId": world.owner.org
            })),
    )
    .await;
    assert_eq!(allowed.status, 202, "{}", allowed.text);

    world.done().await;
}

/// Obtain a user access token for `/realms/acme/account` via authorization code flow.
async fn user_account_token(
    world: &hekatekey_server::testing::realm::World,
    client_id: &str,
    client_secret: &str,
    username: &str,
    password: &str,
) -> String {
    let browser = Browser::new(&world.app);
    let request = Authorize::new(client_id, REDIRECT_URI).set("scope", "openid profile email");
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let landing = browser.login(&login, username, password).await;
    let landing = match landing {
        Landing::Page(page) if page.has("button#consent-approve") => browser.approve(&page).await,
        other => other,
    };
    let code = landing.param("code").expect("authorization code");
    let token_resp = send(
        reqwest::Client::new()
            .post(world.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(client_id, Some(client_secret))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", request.verifier.as_deref().unwrap()),
            ]),
    )
    .await;
    assert_eq!(token_resp.status, 200, "{}", token_resp.text);
    token_resp.body["access_token"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn edit_username_allowed_governs_account_and_profile_updates_with_uniqueness() {
    let Some(world) = world("kc_edit_username_switch").await else {
        return;
    };
    let (client_id, client_secret) =
        register(&world.app, &world.owner, web_client(REDIRECT_URI)).await;
    let client_secret = client_secret.unwrap();

    // Create two users: Alice (will attempt username changes) and Bob (collision target).
    for (username, email, first, last) in [
        ("alice", "alice@acme.test", "Alice", "Smith"),
        ("bob", "bob@acme.test", "Bob", "Jones"),
    ] {
        let created = world
            .admin(
                Method::POST,
                "/users",
                json!({
                    "username": username,
                    "email": email,
                    "firstName": first,
                    "lastName": last,
                    "enabled": true,
                    "credentials": [{ "type": "password", "value": PASSWORD }]
                }),
            )
            .await;
        assert_eq!(created.status, 201, "{}", created.text);
    }

    // Default: `editUsernameAllowed` is false.
    let initial = world.admin(Method::GET, "", Value::Null).await;
    assert_eq!(initial.body["editUsernameAllowed"], json!(false));

    let token = user_account_token(&world, &client_id, &client_secret, "alice", PASSWORD).await;
    let http = reqwest::Client::new();
    let account_url = world.app.url("/realms/acme/account");

    let profile = send(
        http.get(&account_url)
            .bearer_auth(&token)
            .header("accept", "application/json"),
    )
    .await;
    assert_eq!(profile.status, 200, "{}", profile.text);
    assert_eq!(profile.body["username"], "alice");
    let username_meta = profile.body["userProfileMetadata"]["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "username")
        .expect("username metadata");
    assert_eq!(username_meta["readOnly"], json!(true));

    // When `editUsernameAllowed` is false, changing username is refused (400 read-only).
    let blocked = send(http.post(&account_url).bearer_auth(&token).json(&json!({
        "username": "alice-new",
        "email": "alice@acme.test",
        "firstName": "Alice",
        "lastName": "Smith"
    })))
    .await;
    assert_eq!(blocked.status, 400, "{}", blocked.text);
    assert_eq!(blocked.body["field"], "username");
    assert_eq!(
        blocked.body["errorMessage"],
        "error-user-attribute-read-only"
    );

    // Sending the unchanged username alongside a profile update succeeds.
    let unchanged = send(http.post(&account_url).bearer_auth(&token).json(&json!({
        "username": "alice",
        "email": "alice@acme.test",
        "firstName": "Alicia",
        "lastName": "Smith"
    })))
    .await;
    assert_eq!(unchanged.status, 204, "{}", unchanged.text);

    // Enable `editUsernameAllowed`: must NOT appear in `Hekatekey-Without-Effect`.
    let enabled = world.set(json!({ "editUsernameAllowed": true })).await;
    assert_eq!(enabled.status, 204, "{}", enabled.text);
    assert_eq!(
        enabled.header(WITHOUT_EFFECT),
        None,
        "editUsernameAllowed must not be reported as without effect"
    );
    let after = world.admin(Method::GET, "", Value::Null).await;
    assert_eq!(after.body["editUsernameAllowed"], json!(true));
    assert_eq!(after.header(WITHOUT_EFFECT), None);

    // Metadata now reports `username.readOnly == false`.
    let profile = send(
        http.get(&account_url)
            .bearer_auth(&token)
            .header("accept", "application/json"),
    )
    .await;
    let username_meta = profile.body["userProfileMetadata"]["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "username")
        .expect("username metadata");
    assert_eq!(username_meta["readOnly"], json!(false));

    // Colliding with another user's username in the realm is rejected with 409 Conflict.
    let collision = send(http.post(&account_url).bearer_auth(&token).json(&json!({
        "username": "bob",
        "email": "alice@acme.test",
        "firstName": "Alicia",
        "lastName": "Smith"
    })))
    .await;
    assert_eq!(collision.status, 409, "{}", collision.text);

    // Updating to a unique username succeeds and persists.
    let renamed = send(http.post(&account_url).bearer_auth(&token).json(&json!({
        "username": "alicia.prime",
        "email": "alice@acme.test",
        "firstName": "Alicia",
        "lastName": "Smith"
    })))
    .await;
    assert_eq!(renamed.status, 204, "{}", renamed.text);

    let after_rename = send(
        http.get(&account_url)
            .bearer_auth(&token)
            .header("accept", "application/json"),
    )
    .await;
    assert_eq!(after_rename.status, 200, "{}", after_rename.text);
    assert_eq!(after_rename.body["username"], "alicia.prime");

    // The user can sign in with the newly updated username.
    let new_token =
        user_account_token(&world, &client_id, &client_secret, "alicia.prime", PASSWORD).await;
    assert!(!new_token.is_empty());

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn put_user_enabled_true_clears_active_brute_force_lockout() {
    let Some(world) = world("kc_enable_clears_lockout").await else {
        return;
    };
    world
        .set(json!({
            "bruteForceProtected": true,
            "failureFactor": 2,
            "waitIncrementSeconds": 600
        }))
        .await;

    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "charlie",
                "email": "charlie@acme.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let user_id = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Trigger 2 failed password logins to lock out Charlie in the realm.
    let browser = Browser::new(&world.app);
    for _ in 0..2 {
        let (landing, _) = world.authorize(&browser, "openid").await;
        let login = landing.page();
        let failed = browser
            .login(&login, "charlie", "wrong-password-123!")
            .await;
        assert!(matches!(failed, Landing::Page(_)));
    }

    let bf_path = format!("/attack-detection/brute-force/users/{user_id}");
    let locked = world.admin(Method::GET, &bf_path, Value::Null).await;
    assert_eq!(locked.status, 200, "{}", locked.text);
    assert_eq!(locked.body["disabled"], json!(true), "{}", locked.text);
    assert_eq!(locked.body["numFailures"], json!(2), "{}", locked.text);

    // Even with the right password, Charlie is locked out before admin action.
    let (landing, _) = world.authorize(&browser, "openid").await;
    let blocked_login = browser.login(&landing.page(), "charlie", PASSWORD).await;
    assert!(
        matches!(blocked_login, Landing::Page(_)),
        "locked user must not sign in before lockout is cleared"
    );

    // Admin re-enables user via `PUT /users/{id}` with `enabled: true` -> clears lockout!
    let reenable = world
        .admin(
            Method::PUT,
            &format!("/users/{user_id}"),
            json!({ "enabled": true }),
        )
        .await;
    assert_eq!(reenable.status, 204, "{}", reenable.text);

    let cleared = world.admin(Method::GET, &bf_path, Value::Null).await;
    assert_eq!(cleared.status, 200, "{}", cleared.text);
    assert_eq!(cleared.body["disabled"], json!(false), "{}", cleared.text);
    assert_eq!(cleared.body["numFailures"], json!(0), "{}", cleared.text);
    assert_eq!(
        cleared.body["failedLoginNotBefore"],
        json!(0),
        "{}",
        cleared.text
    );

    // Charlie can immediately sign in again with the valid password.
    let (landing, _) = world.authorize(&browser, "openid").await;
    let signed_in = browser.login(&landing.page(), "charlie", PASSWORD).await;
    assert!(
        signed_in.param("code").is_some(),
        "unlocked user should sign in cleanly"
    );

    world.done().await;
}
