//! Portable end-to-end tests for Keycloak P0 Federation parity:
//! - SAML `saml-user-session-note-mapper` with custom `attribute.name`,
//!   `friendly.name`, `attribute.nameformat`, and XML escaping;
//! - Admin API `/clients/{id}/protocol-mappers/*` CRUD for SAML clients
//!   (including duplicate conflict, invalid mapper refusal, and cross-realm
//!   isolation);
//! - Organization identity-first sign-in with `identityProviderAlias`,
//!   org-level and per-link `autoRedirect`, and `requiresUserMembership`
//!   (including cross-realm isolation);
//! - Admin API `identity-provider/instances` for `instagram` preset plus
//!   bounded non-restrictive `config` round-tripping (no permanent Terraform
//!   diff) while continuing to refuse restrictive settings and never storing
//!   credential-like unknown keys.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::saml::NAMEID_FORMAT_EMAIL;
use hekatekey_server::testing::oidc::{signup, Authorize, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, world_reaching, REDIRECT};
use hekatekey_server::testing::saml::{SamlRealm, Sp, CLIENTS};
use hekatekey_server::testing::scim::{bearer, send};
use hekatekey_server::testing::tls::{Route, TestHttps};
use reqwest::Method;
use serde_json::{json, Value};

const WITHOUT_EFFECT: &str = "hekatekey-without-effect";

fn decode_saml_response_xml(page: &hekatekey_server::testing::oidc::Page) -> String {
    let encoded = page
        .attr("input[name=SAMLResponse]", "value")
        .expect("SAMLResponse hidden input");
    let raw = STANDARD.decode(encoded).expect("valid base64 SAMLResponse");
    String::from_utf8(raw).expect("valid UTF-8 SAMLResponse XML")
}

#[tokio::test(flavor = "multi_thread")]
async fn saml_user_session_note_mapper_and_client_protocol_mappers_crud() {
    let Some(realm) = SamlRealm::new("kc_fed_p0_saml").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    // Create a realm user for SAML sign-in.
    let created_user = realm
        .call(
            "POST",
            "/admin/realms/acme/users",
            json!({
                "username": "nora",
                "email": "nora@acme.test",
                "firstName": "Nora",
                "lastName": "Vance",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            }),
        )
        .await;
    assert_eq!(created_user.status, 201, "{}", created_user.text);

    // Create a SAML SP client without inline mappers; attach mappers through
    // the dedicated `/clients/{id}/protocol-mappers/*` Admin API routes.
    let sp = Sp::new("sp-session-notes");
    let sp_body = sp.client(json!({
        "saml.assertion.signature": "true",
        "saml_name_id_format": "email"
    }));
    let sp_path = realm.client(sp_body).await;
    let sp_uuid = sp_path.rsplit('/').next().unwrap().to_string();
    let mappers_base = format!("{CLIENTS}/{sp_uuid}/protocol-mappers");

    // 1. Starts empty.
    let initial = realm
        .call("GET", &format!("{mappers_base}/models"), json!({}))
        .await;
    assert_eq!(initial.status, 200, "{}", initial.text);
    assert_eq!(initial.body, json!([]));

    // 2. Create a single `saml-user-session-note-mapper` via POST /models.
    let created = realm
        .call(
            "POST",
            &format!("{mappers_base}/models"),
            json!({
                "name": "note-client-id",
                "protocol": "saml",
                "protocolMapper": "saml-user-session-note-mapper",
                "config": {
                    "user.session.note": "clientId",
                    "attribute.name": "urn:example:client&id",
                    "friendly.name": "Client <ID>",
                    "attribute.nameformat": "URI Reference"
                }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let client_note_id = created
        .header("location")
        .expect("Location header on created SAML mapper")
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // 3. Duplicate mapper name returns 409 Conflict; unsupported mapper returns 400.
    let dup = realm
        .call(
            "POST",
            &format!("{mappers_base}/models"),
            json!({
                "name": "note-client-id",
                "protocol": "saml",
                "protocolMapper": "saml-user-session-note-mapper",
                "config": {
                    "user.session.note": "clientId",
                    "attribute.name": "dup"
                }
            }),
        )
        .await;
    assert_eq!(dup.status, 409, "{}", dup.text);

    let bad_mapper = realm
        .call(
            "POST",
            &format!("{mappers_base}/models"),
            json!({
                "name": "bad",
                "protocol": "saml",
                "protocolMapper": "saml-nonexistent-mapper",
                "config": {}
            }),
        )
        .await;
    assert_eq!(bad_mapper.status, 400, "{}", bad_mapper.text);

    // 4. Batch-add multiple session note mappers via POST /add-models.
    let batch = realm
        .call(
            "POST",
            &format!("{mappers_base}/add-models"),
            json!([
                {
                    "name": "note-session-id",
                    "protocol": "saml",
                    "protocolMapper": "saml-user-session-note-mapper",
                    "config": {
                        "user.session.note": "sessionId",
                        "attribute.name": "session_id",
                        "friendly.name": "Session \"ID\"",
                        "attribute.nameformat": "Basic"
                    }
                },
                {
                    "name": "note-org-id",
                    "protocol": "saml",
                    "protocolMapper": "saml-user-session-note-mapper",
                    "config": {
                        "user.session.note": "organizationId",
                        "attribute.name": "org_id",
                        "attribute.nameformat": "Basic"
                    }
                },
                {
                    "name": "note-auth-time",
                    "protocol": "saml",
                    "protocolMapper": "saml-user-session-note-mapper",
                    "config": {
                        "user.session.note": "authTime",
                        "attribute.name": "auth_time",
                        "attribute.nameformat": "Basic"
                    }
                },
                {
                    "name": "note-temp-delete",
                    "protocol": "saml",
                    "protocolMapper": "saml-user-session-note-mapper",
                    "config": {
                        "user.session.note": "amr",
                        "attribute.name": "temp_amr",
                        "attribute.nameformat": "Basic"
                    }
                }
            ]),
        )
        .await;
    assert_eq!(batch.status, 204, "{}", batch.text);

    // 5. Protocol filtering: `/protocol/saml` returns 5, `/protocol/openid-connect` returns 0.
    let by_saml = realm
        .call("GET", &format!("{mappers_base}/protocol/saml"), json!({}))
        .await;
    assert_eq!(by_saml.status, 200, "{}", by_saml.text);
    let saml_list = by_saml.body.as_array().unwrap();
    assert_eq!(saml_list.len(), 5, "{}", by_saml.text);

    let by_oidc = realm
        .call(
            "GET",
            &format!("{mappers_base}/protocol/openid-connect"),
            json!({}),
        )
        .await;
    assert_eq!(by_oidc.status, 200, "{}", by_oidc.text);
    assert_eq!(by_oidc.body, json!([]));

    // 6. GET / PUT / DELETE individual mapper by id.
    let fetched = realm
        .call(
            "GET",
            &format!("{mappers_base}/models/{client_note_id}"),
            json!({}),
        )
        .await;
    assert_eq!(fetched.status, 200, "{}", fetched.text);
    assert_eq!(fetched.body["name"], "note-client-id");

    let updated = realm
        .call(
            "PUT",
            &format!("{mappers_base}/models/{client_note_id}"),
            json!({
                "id": client_note_id,
                "name": "note-client-id",
                "protocol": "saml",
                "protocolMapper": "saml-user-session-note-mapper",
                "config": {
                    "user.session.note": "clientId",
                    "attribute.name": "urn:example:client&id",
                    "friendly.name": "Client <Updated>",
                    "attribute.nameformat": "URI Reference"
                }
            }),
        )
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);

    let after_update = realm
        .call(
            "GET",
            &format!("{mappers_base}/models/{client_note_id}"),
            json!({}),
        )
        .await;
    assert_eq!(
        after_update.body["config"]["friendly.name"],
        "Client <Updated>"
    );

    let temp_id = saml_list
        .iter()
        .find(|m| m["name"] == "note-temp-delete")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let deleted = realm
        .call(
            "DELETE",
            &format!("{mappers_base}/models/{temp_id}"),
            json!({}),
        )
        .await;
    assert_eq!(deleted.status, 204, "{}", deleted.text);
    let deleted_again = realm
        .call(
            "DELETE",
            &format!("{mappers_base}/models/{temp_id}"),
            json!({}),
        )
        .await;
    assert_eq!(deleted_again.status, 404, "{}", deleted_again.text);

    // 7. Cross-realm isolation: another realm's owner cannot access acme's SAML client mappers.
    let other_owner = signup(&realm.app, "owner@other-saml.test", "OtherSaml").await;
    let slug_resp = send(
        other_owner
            .api
            .put(realm.app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "other-saml-realm" })),
    )
    .await;
    assert_eq!(slug_resp.status, 200, "{}", slug_resp.text);
    let other_tok = send(other_owner.api.post(realm.app.url("/auth/token"))).await;
    let other_api = bearer(other_tok.body["access_token"].as_str().unwrap());
    let cross = send(other_api.get(realm.app.url(&format!(
        "/admin/realms/other-saml-realm/clients/{sp_uuid}/protocol-mappers/models"
    ))))
    .await;
    assert_eq!(cross.status, 404, "{}", cross.text);

    // 8. Execute SAML sign-in and verify signed assertion + XML escaping of session notes.
    let browser = Browser::new(&realm.app);
    let (req_id, xml_req) = sp.authn(&realm.app, Utc::now(), NAMEID_FORMAT_EMAIL);
    let url = sp.redirect(&realm.app, &xml_req, Some("relay-note-1"));
    let login = browser.open(&url).await.page();
    let page = browser.login(&login, "nora", PASSWORD).await.page();
    let raw_xml = decode_saml_response_xml(&page);
    let assertion = realm.assertion(&page, &sp, Some(&req_id)).await;

    assert_eq!(
        assertion
            .attributes
            .get("urn:example:client&id")
            .map(Vec::as_slice),
        Some(&[sp.entity_id.clone()][..]),
        "raw XML: {raw_xml}"
    );
    let session_vals = assertion
        .attributes
        .get("session_id")
        .expect("session_id attribute");
    assert_eq!(session_vals.len(), 1);
    assert!(
        uuid::Uuid::parse_str(&session_vals[0]).is_ok(),
        "session_id should be a UUID: {:?}",
        session_vals
    );
    let org_vals = assertion
        .attributes
        .get("org_id")
        .expect("org_id attribute");
    assert_eq!(org_vals.len(), 1);
    assert!(
        uuid::Uuid::parse_str(&org_vals[0]).is_ok(),
        "org_id should be a UUID: {:?}",
        org_vals
    );
    let auth_time_vals = assertion
        .attributes
        .get("auth_time")
        .expect("auth_time attribute");
    assert_eq!(auth_time_vals.len(), 1);
    assert!(
        auth_time_vals[0].parse::<i64>().is_ok(),
        "auth_time should be numeric epoch seconds: {:?}",
        auth_time_vals
    );
    assert!(
        !assertion.attributes.contains_key("temp_amr"),
        "deleted mapper must not be emitted"
    );
    // Verify XML escaping of attribute names and friendly names.
    assert!(
        raw_xml.contains(r#"Name="urn:example:client&amp;id""#),
        "raw XML: {raw_xml}"
    );
    assert!(
        raw_xml.contains(r#"FriendlyName="Client &lt;Updated&gt;""#),
        "raw XML: {raw_xml}"
    );
    assert!(
        raw_xml.contains(r#"FriendlyName="Session &quot;ID&quot;""#),
        "raw XML: {raw_xml}"
    );

    realm.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn organization_identity_first_alias_auto_redirect_and_requires_membership() {
    let up = TestHttps::start().await;
    let Some(world) = world_reaching("kc_fed_p0_org_routing", json!({}), Some(&up)).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let jwk = key.public_jwk("k1").unwrap();
    up.set("/jwks", Route::json(&json!({ "keys": [jwk] })));

    // Create two enabled OIDC providers.
    for alias in ["idp-first", "idp-preferred"] {
        let resp = world
            .admin(
                Method::POST,
                "/identity-provider/instances",
                json!({
                    "alias": alias,
                    "displayName": format!("Provider {alias}"),
                    "providerId": "oidc",
                    "enabled": true,
                    "config": {
                        "issuer": up.url(""),
                        "authorizationUrl": up.url(&format!("/{alias}/authorize")),
                        "tokenUrl": up.url("/token"),
                        "jwksUrl": up.url("/jwks"),
                        "clientId": "org-client",
                        "clientSecret": "org-secret",
                        "defaultScope": "openid email"
                    }
                }),
            )
            .await;
        assert_eq!(resp.status, 201, "{alias}: {}", resp.text);
    }

    // 1. Organization with explicit `identityProviderAlias` choosing the second linked IdP.
    let alias_org = world
        .admin(
            Method::POST,
            "/organizations",
            json!({
                "name": "AliasCorp",
                "enabled": true,
                "identityProviderAlias": "idp-preferred",
                "domains": [{ "name": "alias.example.test", "verified": true }]
            }),
        )
        .await;
    assert_eq!(alias_org.status, 201, "{}", alias_org.text);
    let alias_org_id = alias_org.body["id"].as_str().unwrap().to_string();
    assert_eq!(alias_org.body["identityProviderAlias"], "idp-preferred");
    for alias in ["idp-first", "idp-preferred"] {
        let linked = world
            .admin(
                Method::POST,
                &format!("/organizations/{alias_org_id}/identity-providers"),
                json!({ "alias": alias }),
            )
            .await;
        assert_eq!(linked.status, 201, "{}", linked.text);
    }

    let auth_with_hint = |hint: &str| {
        Authorize::new("web", REDIRECT)
            .set("scope", "openid")
            .set("login_hint", hint)
            .url(&world.app.url("/realms/acme"))
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?")
    };

    let browser = Browser::new(&world.app);
    let first = browser
        .get(&auth_with_hint("alice@alias.example.test"))
        .await;
    assert_eq!(first.status, 303, "{}", first.body);
    let loc = first.location().unwrap();
    assert!(
        loc.contains("/broker/idp-preferred/login"),
        "expected redirect to idp-preferred, got {loc}"
    );

    // 2. Organization with `autoRedirect: false` + catch-all `ANY` org must NOT redirect.
    let any_org = world
        .admin(
            Method::POST,
            "/organizations",
            json!({
                "name": "AnyFallback",
                "enabled": true,
                "domains": [{ "name": "ANY", "verified": true }]
            }),
        )
        .await;
    assert_eq!(any_org.status, 201, "{}", any_org.text);
    let any_org_id = any_org.body["id"].as_str().unwrap().to_string();
    let link_any = world
        .admin(
            Method::POST,
            &format!("/organizations/{any_org_id}/identity-providers"),
            json!({ "alias": "idp-preferred" }),
        )
        .await;
    assert_eq!(link_any.status, 201, "{}", link_any.text);

    let manual_org = world
        .admin(
            Method::POST,
            "/organizations",
            json!({
                "name": "ManualCorp",
                "enabled": true,
                "autoRedirect": false,
                "domains": [{ "name": "manual.example.test", "verified": true }]
            }),
        )
        .await;
    assert_eq!(manual_org.status, 201, "{}", manual_org.text);
    let manual_org_id = manual_org.body["id"].as_str().unwrap().to_string();
    assert_eq!(manual_org.body["autoRedirect"], false);
    let link_manual = world
        .admin(
            Method::POST,
            &format!("/organizations/{manual_org_id}/identity-providers"),
            json!({ "alias": "idp-first" }),
        )
        .await;
    assert_eq!(link_manual.status, 201, "{}", link_manual.text);

    let manual_hop = browser
        .get(&auth_with_hint("bob@manual.example.test"))
        .await;
    assert_eq!(manual_hop.status, 303, "{}", manual_hop.body);
    assert!(
        manual_hop
            .location()
            .unwrap()
            .contains("/login?interaction="),
        "autoRedirect=false must land on local /login, got {:?}",
        manual_hop.location()
    );

    // 3. Per-provider link `autoRedirect: false` skips the first link and picks the second.
    let per_link_org = world
        .admin(
            Method::POST,
            "/organizations",
            json!({
                "name": "PerLinkCorp",
                "enabled": true,
                "domains": [{ "name": "perlink.example.test", "verified": true }]
            }),
        )
        .await;
    assert_eq!(per_link_org.status, 201, "{}", per_link_org.text);
    let per_link_id = per_link_org.body["id"].as_str().unwrap().to_string();
    let link_off = world
        .admin(
            Method::POST,
            &format!("/organizations/{per_link_id}/identity-providers"),
            json!({
                "alias": "idp-first",
                "config": { "org.keycloak.organization.broker.redirect": "false" }
            }),
        )
        .await;
    assert_eq!(link_off.status, 201, "{}", link_off.text);
    assert_eq!(link_off.body["autoRedirect"], false);
    let link_on = world
        .admin(
            Method::POST,
            &format!("/organizations/{per_link_id}/identity-providers"),
            json!({ "alias": "idp-preferred" }),
        )
        .await;
    assert_eq!(link_on.status, 201, "{}", link_on.text);

    let per_link_resp = browser
        .get(&auth_with_hint("carol@perlink.example.test"))
        .await;
    assert_eq!(per_link_resp.status, 303, "{}", per_link_resp.body);
    assert!(
        per_link_resp
            .location()
            .unwrap()
            .contains("/broker/idp-preferred/login"),
        "expected redirect to idp-preferred, got {:?}",
        per_link_resp.location()
    );

    // 4. `requiresUserMembership: true`: only active org members redirect; non-members
    //    and users from other realms do NOT redirect and receive no membership leak.
    let members_org = world
        .admin(
            Method::POST,
            "/organizations",
            json!({
                "name": "MembersOnly",
                "enabled": true,
                "requiresUserMembership": true,
                "domains": [{ "name": "members.example.test", "verified": true }]
            }),
        )
        .await;
    assert_eq!(members_org.status, 201, "{}", members_org.text);
    let members_org_id = members_org.body["id"].as_str().unwrap().to_string();
    assert_eq!(members_org.body["requiresUserMembership"], true);
    let link_members = world
        .admin(
            Method::POST,
            &format!("/organizations/{members_org_id}/identity-providers"),
            json!({ "alias": "idp-first" }),
        )
        .await;
    assert_eq!(link_members.status, 201, "{}", link_members.text);

    let create_user = |username: &str, email: &str| {
        world.admin(
            Method::POST,
            "/users",
            json!({
                "username": username,
                "email": email,
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            }),
        )
    };
    let member_resp = create_user("member-user", "member@members.example.test").await;
    assert_eq!(member_resp.status, 201, "{}", member_resp.text);
    let member_uid = member_resp
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let outsider_resp = create_user("outsider-user", "outsider@members.example.test").await;
    assert_eq!(outsider_resp.status, 201, "{}", outsider_resp.text);

    let add_member = world
        .admin(
            Method::POST,
            &format!("/organizations/{members_org_id}/members"),
            json!(member_uid),
        )
        .await;
    assert_eq!(add_member.status, 201, "{}", add_member.text);

    // Create a second realm with a user sharing the same domain to confirm strict realm isolation.
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    let root_api = bearer(token.body["access_token"].as_str().unwrap());
    let second_realm = send(
        root_api
            .post(world.app.url("/admin/realms"))
            .json(&json!({ "realm": "other-org-realm", "enabled": true })),
    )
    .await;
    assert_eq!(second_realm.status, 201, "{}", second_realm.text);
    let cross_user = send(
        root_api
            .post(world.app.url("/admin/realms/other-org-realm/users"))
            .json(&json!({
                "username": "cross-user",
                "email": "cross@members.example.test",
                "enabled": true,
                "emailVerified": true
            })),
    )
    .await;
    assert_eq!(cross_user.status, 201, "{}", cross_user.text);

    // Member redirects to idp-first.
    let member_redirect = browser
        .get(&auth_with_hint("member@members.example.test"))
        .await;
    assert_eq!(member_redirect.status, 303, "{}", member_redirect.body);
    assert!(
        member_redirect
            .location()
            .unwrap()
            .contains("/broker/idp-first/login"),
        "member must redirect to idp-first, got {:?}",
        member_redirect.location()
    );

    // Outsider in the same realm does NOT redirect (lands on /login).
    let outsider_hop = browser
        .get(&auth_with_hint("outsider@members.example.test"))
        .await;
    assert_eq!(outsider_hop.status, 303, "{}", outsider_hop.body);
    assert!(
        outsider_hop
            .location()
            .unwrap()
            .contains("/login?interaction="),
        "non-member must not redirect to org IdP, got {:?}",
        outsider_hop.location()
    );

    // User in another realm does NOT redirect.
    let cross_hop = browser
        .get(&auth_with_hint("cross@members.example.test"))
        .await;
    assert_eq!(cross_hop.status, 303, "{}", cross_hop.body);
    assert!(
        cross_hop
            .location()
            .unwrap()
            .contains("/login?interaction="),
        "other-realm user must not redirect to org IdP, got {:?}",
        cross_hop.location()
    );

    // Hosted /login SSO discovery respects requiresUserMembership too.
    let login_page = browser.get(&outsider_hop.location().unwrap()).await;
    let csrf = login_page.attr("input[name=csrf]", "value").unwrap();
    let interaction = login_page.attr("input[name=interaction]", "value").unwrap();
    let outsider_discover = browser
        .post_form(
            "/realms/acme/login",
            &[
                ("csrf".into(), csrf),
                ("interaction".into(), interaction),
                ("email".into(), "outsider@members.example.test".into()),
                ("discover".into(), "1".into()),
            ],
        )
        .await;
    assert_eq!(outsider_discover.status, 303, "{}", outsider_discover.body);
    assert!(
        !outsider_discover
            .location()
            .unwrap()
            .contains("/broker/idp-first/login"),
        "non-member SSO discover must not redirect to org IdP"
    );

    let (fresh_landing, _) = world.authorize(&browser, "openid").await;
    let fresh_login = fresh_landing.page();
    let fresh_csrf = fresh_login.attr("input[name=csrf]", "value").unwrap();
    let fresh_interaction = fresh_login
        .attr("input[name=interaction]", "value")
        .unwrap();
    let member_discover = browser
        .post_form(
            "/realms/acme/login",
            &[
                ("csrf".into(), fresh_csrf),
                ("interaction".into(), fresh_interaction),
                ("email".into(), "member@members.example.test".into()),
                ("discover".into(), "1".into()),
            ],
        )
        .await;
    assert_eq!(member_discover.status, 303, "{}", member_discover.body);
    assert!(
        member_discover
            .location()
            .unwrap()
            .contains("/broker/idp-first/login"),
        "member SSO discover must redirect to idp-first, got {:?}",
        member_discover.location()
    );

    world.done().await;
}

#[tokio::test]
async fn identity_provider_instagram_preset_and_terraform_extra_config_roundtrip() {
    let Some(world) = world("kc_fed_p0_instagram").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    // 1. Create an Instagram social provider with non-restrictive Terraform metadata
    //    keys and a credential-like unknown key (which must not be stored).
    let created = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "instagram",
                "displayName": "Instagram",
                "providerId": "instagram",
                "enabled": true,
                "config": {
                    "clientId": "ig-app-id",
                    "clientSecret": "ig-app-secret",
                    "guiOrder": "3",
                    "loginHint": "true",
                    "disableUserInfo": "false",
                    "customSecret": "must-never-be-stored-in-metadata"
                }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let without_effect = created.header(WITHOUT_EFFECT).unwrap_or_default();
    assert!(
        without_effect.contains("config.guiOrder") && without_effect.contains("config.loginHint"),
        "expected X-Hekatekey-Without-Effect to name extra keys, got: {without_effect}"
    );

    // 2. GET round-trips official Instagram endpoints, default scopes, and non-restrictive
    //    metadata keys while excluding the credential-like unknown key.
    let fetched = world
        .admin(
            Method::GET,
            "/identity-provider/instances/instagram",
            Value::Null,
        )
        .await;
    assert_eq!(fetched.status, 200, "{}", fetched.text);
    assert_eq!(fetched.body["providerId"], "instagram");
    assert_eq!(
        fetched.body["config"]["issuer"],
        "https://api.instagram.com"
    );
    assert_eq!(
        fetched.body["config"]["authorizationUrl"],
        "https://api.instagram.com/oauth/authorize"
    );
    assert_eq!(
        fetched.body["config"]["tokenUrl"],
        "https://api.instagram.com/oauth/access_token"
    );
    assert_eq!(
        fetched.body["config"]["userInfoUrl"],
        "https://graph.instagram.com/me?fields=id,username,account_type"
    );
    assert_eq!(fetched.body["config"]["defaultScope"], "user_profile");
    assert_eq!(fetched.body["config"]["guiOrder"], "3");
    assert_eq!(fetched.body["config"]["loginHint"], "true");
    assert_eq!(fetched.body["config"]["disableUserInfo"], "false");
    assert!(
        fetched.body["config"].get("customSecret").is_none(),
        "credential-like unknown key must never be persisted: {}",
        fetched.text
    );

    // 3. PUT replaces extra_config cleanly so Terraform removals/updates converge.
    let mut updated_body = fetched.body.clone();
    updated_body["config"]["guiOrder"] = json!("5");
    updated_body["config"]
        .as_object_mut()
        .unwrap()
        .remove("loginHint");
    let put = world
        .admin(
            Method::PUT,
            "/identity-provider/instances/instagram",
            updated_body,
        )
        .await;
    assert_eq!(put.status, 204, "{}", put.text);
    let after_put = world
        .admin(
            Method::GET,
            "/identity-provider/instances/instagram",
            Value::Null,
        )
        .await;
    assert_eq!(after_put.status, 200, "{}", after_put.text);
    assert_eq!(after_put.body["config"]["guiOrder"], "5");
    assert!(after_put.body["config"].get("loginHint").is_none());

    // 4. Restrictive unknown config keys are still strictly refused (400).
    for (key, value) in [
        ("hostedDomains", "corp.example.test"),
        ("kc.org.domain", "corp.example.test"),
        ("customFilter", ".*"),
    ] {
        let refused = world
            .admin(
                Method::POST,
                "/identity-provider/instances",
                json!({
                    "alias": format!("ig-bad-{key}").replace('.', "-"),
                    "providerId": "instagram",
                    "config": {
                        "clientId": "ig-app-id",
                        "clientSecret": "ig-app-secret",
                        key: value
                    }
                }),
            )
            .await;
        assert_eq!(
            refused.status, 400,
            "restrictive key {key} must be refused: {}",
            refused.text
        );
    }

    // 5. Delete succeeds.
    let deleted = world
        .admin(
            Method::DELETE,
            "/identity-provider/instances/instagram",
            Value::Null,
        )
        .await;
    assert_eq!(deleted.status, 204, "{}", deleted.text);

    world.done().await;
}
