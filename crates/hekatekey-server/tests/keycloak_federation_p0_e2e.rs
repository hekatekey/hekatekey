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

use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::saml::NAMEID_FORMAT_EMAIL;
use hekatekey_server::testing::oauth::now;
use hekatekey_server::testing::oidc::{
    query_params, signup, Authorize, Browser, Landing, PASSWORD,
};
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

    // 3. Duplicate mapper name OR colliding mapper id returns 409 Conflict;
    //    unsupported mapper returns 400.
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

    let dup_id = realm
        .call(
            "POST",
            &format!("{mappers_base}/models"),
            json!({
                "id": client_note_id,
                "name": "different-name-same-id",
                "protocol": "saml",
                "protocolMapper": "saml-user-session-note-mapper",
                "config": {
                    "user.session.note": "clientId",
                    "attribute.name": "dup_id"
                }
            }),
        )
        .await;
    assert_eq!(dup_id.status, 409, "{}", dup_id.text);

    let shared_batch_id = uuid::Uuid::now_v7().to_string();
    let dup_batch_id = realm
        .call(
            "POST",
            &format!("{mappers_base}/add-models"),
            json!([
                {
                    "id": shared_batch_id,
                    "name": "batch-a",
                    "protocol": "saml",
                    "protocolMapper": "saml-user-session-note-mapper",
                    "config": { "user.session.note": "clientId", "attribute.name": "a" }
                },
                {
                    "id": shared_batch_id,
                    "name": "batch-b",
                    "protocol": "saml",
                    "protocolMapper": "saml-user-session-note-mapper",
                    "config": { "user.session.note": "sessionId", "attribute.name": "b" }
                }
            ]),
        )
        .await;
    assert_eq!(dup_batch_id.status, 409, "{}", dup_batch_id.text);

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

    // Create two enabled OIDC providers (trustEmail enabled on idp-first so
    // an active organization member completes broker login seamlessly).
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
                    "trustEmail": true,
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

    // Member, non-member, unknown email, and other-realm user MUST all receive
    // the exact same first HTTP response (303 redirect to idp-first) during
    // discovery so `requiresUserMembership` never leaks membership status.
    for email in [
        "member@members.example.test",
        "outsider@members.example.test",
        "unknown@members.example.test",
        "cross@members.example.test",
    ] {
        let hop = browser.get(&auth_with_hint(email)).await;
        assert_eq!(hop.status, 303, "{email}: {}", hop.body);
        assert!(
            hop.location().unwrap().contains("/broker/idp-first/login"),
            "{email} must receive identical redirect to idp-first, got {:?}",
            hop.location()
        );
    }

    // Hosted /login SSO discovery also returns identical redirect for member and non-member.
    for email in [
        "outsider@members.example.test",
        "member@members.example.test",
    ] {
        let (landing, _) = world.authorize(&browser, "openid").await;
        let login = landing.page();
        let csrf = login.attr("input[name=csrf]", "value").unwrap();
        let interaction = login.attr("input[name=interaction]", "value").unwrap();
        let discover = browser
            .post_form(
                "/realms/acme/login",
                &[
                    ("csrf".into(), csrf),
                    ("interaction".into(), interaction),
                    ("email".into(), email.into()),
                    ("discover".into(), "1".into()),
                ],
            )
            .await;
        assert_eq!(discover.status, 303, "{email}: {}", discover.body);
        assert!(
            discover
                .location()
                .unwrap()
                .contains("/broker/idp-first/login"),
            "{email} SSO discover must redirect identically to idp-first, got {:?}",
            discover.location()
        );
    }

    // Post-authentication enforcement: complete the upstream IdP callback for
    // member, non-member, unknown email, and cross-realm user.
    let finish_broker_callback = |sub: &str, email: &str| {
        let up = &up;
        let key = &key;
        let auth_url = auth_with_hint(email);
        let app = &world.app;
        let sub = sub.to_string();
        let email = email.to_string();
        async move {
            let b = Browser::new(app);
            let hop1 = b.get(&auth_url).await;
            assert_eq!(hop1.status, 303, "{}", hop1.body);
            let hop2 = b.get(&hop1.location().unwrap()).await;
            assert_eq!(hop2.status, 303, "{}", hop2.body);
            let up_url = hop2.location().unwrap();
            let asked: HashMap<String, String> = query_params(&up_url).into_iter().collect();
            let id_token = key
                .sign(
                    &json!({ "kid": "k1" }),
                    &json!({
                        "iss": up.url(""),
                        "aud": "org-client",
                        "sub": sub,
                        "email": email,
                        "email_verified": true,
                        "nonce": asked["nonce"],
                        "iat": now(),
                        "exp": now() + 300,
                    }),
                )
                .unwrap();
            up.set(
                "/token",
                Route::json(&json!({ "access_token": "at", "id_token": id_token })),
            );
            let cb = format!(
                "{}?code=auth-code&state={}",
                asked["redirect_uri"], asked["state"]
            );
            let resp = b.get(&cb).await;
            (b, resp)
        }
    };

    // Active organization member completes broker sign-in and receives an OAuth code.
    let (member_browser, mut member_page) =
        finish_broker_callback("sub-member", "member@members.example.test").await;
    let mut got_code = false;
    for _ in 0..6 {
        if member_page.status == 303 {
            let next = member_page.location().unwrap();
            if next.starts_with(REDIRECT) {
                let params: HashMap<String, String> = query_params(&next).into_iter().collect();
                assert!(params.contains_key("code"), "redirect without code: {next}");
                got_code = true;
                break;
            }
            member_page = member_browser.get(&next).await;
            continue;
        }
        if member_page.has("button#consent-approve") {
            match member_browser.approve(&member_page).await {
                Landing::Page(next) => {
                    member_page = next;
                    continue;
                }
                other => {
                    assert!(other.param("code").is_some());
                    got_code = true;
                    break;
                }
            }
        }
        panic!(
            "unexpected status {} for member: {}",
            member_page.status, member_page.body
        );
    }
    assert!(got_code, "active organization member must complete sign-in");

    // Non-member, unknown email, and cross-realm user are all refused fail-closed
    // with the identical generic 403 error and zero JIT account creation.
    let (_, outsider_resp) =
        finish_broker_callback("sub-outsider", "outsider@members.example.test").await;
    assert_eq!(outsider_resp.status, 403, "{}", outsider_resp.body);

    let (_, unknown_resp) =
        finish_broker_callback("sub-unknown", "unknown@members.example.test").await;
    assert_eq!(unknown_resp.status, 403, "{}", unknown_resp.body);
    assert_eq!(
        outsider_resp.body, unknown_resp.body,
        "non-member and unknown user must receive identical refusal body"
    );

    let (_, cross_resp) = finish_broker_callback("sub-cross", "cross@members.example.test").await;
    assert_eq!(cross_resp.status, 403, "{}", cross_resp.body);
    assert_eq!(outsider_resp.body, cross_resp.body);

    // Confirm unknown user was NOT JIT-provisioned in the realm.
    let unknown_lookup = world
        .admin(
            Method::GET,
            "/users?email=unknown@members.example.test&exact=true",
            Value::Null,
        )
        .await;
    assert_eq!(unknown_lookup.status, 200, "{}", unknown_lookup.text);
    assert_eq!(
        unknown_lookup.body,
        json!([]),
        "refused non-member must not be JIT-provisioned"
    );

    // Direct / non-interactive broker login (without an OAuth interaction) MUST
    // ALSO reject non-members with 403 BEFORE account::resolve (zero JIT creation).
    let direct_browser = Browser::new(&world.app);
    let direct_start = direct_browser
        .get(&world.app.url("/realms/acme/broker/idp-first/login"))
        .await;
    assert_eq!(direct_start.status, 303, "{}", direct_start.body);
    let direct_up = direct_start.location().unwrap();
    let direct_asked: HashMap<String, String> = query_params(&direct_up).into_iter().collect();
    let direct_id_token = key
        .sign(
            &json!({ "kid": "k1" }),
            &json!({
                "iss": up.url(""),
                "aud": "org-client",
                "sub": "sub-direct-unknown",
                "email": "direct-unknown@members.example.test",
                "email_verified": true,
                "nonce": direct_asked["nonce"],
                "iat": now(),
                "exp": now() + 300,
            }),
        )
        .unwrap();
    up.set(
        "/token",
        Route::json(&json!({ "access_token": "at", "id_token": direct_id_token })),
    );
    let direct_cb = format!(
        "{}?code=auth-code&state={}",
        direct_asked["redirect_uri"], direct_asked["state"]
    );
    let direct_resp = direct_browser.get(&direct_cb).await;
    assert_eq!(direct_resp.status, 403, "{}", direct_resp.body);
    assert_eq!(direct_resp.body, outsider_resp.body);
    let direct_lookup = world
        .admin(
            Method::GET,
            "/users?email=direct-unknown@members.example.test&exact=true",
            Value::Null,
        )
        .await;
    assert_eq!(direct_lookup.status, 200, "{}", direct_lookup.text);
    assert_eq!(
        direct_lookup.body,
        json!([]),
        "direct non-interactive refusal must not JIT-provision any user"
    );

    world.done().await;
}

#[tokio::test]
async fn identity_provider_instagram_preset_and_terraform_extra_config_roundtrip() {
    let Some(world) = world("kc_fed_p0_instagram").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    // 1. Create an Instagram social provider with allowlisted non-restrictive
    //    Terraform metadata keys.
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
                    "disableUserInfo": "false"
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

    // 2. GET round-trips official Instagram endpoints, default scopes, and
    //    allowlisted non-restrictive metadata keys.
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

    // 4. Restrictive AND credential-like unknown config keys are strictly refused (400)
    //    and never persisted or echoed.
    for (key, value) in [
        ("hostedDomains", "corp.example.test"),
        ("kc.org.domain", "corp.example.test"),
        ("customFilter", ".*"),
        ("apiKey", "sk-live-test-value"),
        ("authToken", "tok-test-value"),
        ("accessToken", "acc-test-value"),
        ("credential", "cred-test-value"),
        ("passwd", "pass-test-value"),
        ("customSecret", "sec-test-value"),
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
            "disallowed key {key} must be refused: {}",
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
