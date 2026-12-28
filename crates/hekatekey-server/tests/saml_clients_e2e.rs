//! SAML clients of a Keycloak realm: the Admin API that manages them, what
//! the realm's endpoint asserts to them, and what it refuses.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{Duration, Utc};
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use hekatekey_identity::saml::{
    encode_post_binding, encode_redirect_binding, NAMEID_FORMAT_EMAIL, NAMEID_FORMAT_PERSISTENT,
    NAMEID_FORMAT_TRANSIENT, NAMEID_FORMAT_UNSPECIFIED,
};
use hekatekey_server::testing::oauth::{add_member, user_id};
use hekatekey_server::testing::oidc::{Browser, PASSWORD};
use hekatekey_server::testing::saml::{posted, signer, SamlRealm, Sp, CLIENTS, ENDPOINT};
use hekatekey_server::testing::scim::{provision, send};
use hekatekey_server::testing::Stored as _;
use serde_json::{json, Value};

macro_rules! realm {
    ($label:expr) => {
        match SamlRealm::new($label).await {
            Some(realm) => realm,
            None => return,
        }
    };
}

// ── the Admin API ────────────────────────────────────────────────────────

#[tokio::test]
async fn a_saml_client_is_managed_like_any_other() {
    let realm = realm!("saml_admin_crud");
    let sp = Sp::new("sp");
    let body = sp.client(json!({
        "saml_name_id_format": "email", "saml.assertion.signature": "true",
        "saml_idp_initiated_sso_url_name": "sp",
    }));
    let path = realm.client(body.clone()).await;
    let read = realm.call("GET", &path, json!({})).await.body;
    assert_eq!(read["clientId"], sp.entity_id.as_str());
    assert_eq!(read["protocol"], "saml");
    assert_eq!(path, format!("{CLIENTS}/{}", read["id"].as_str().unwrap()));
    for (name, value) in body["attributes"].as_object().unwrap() {
        assert_eq!(&read["attributes"][name], value, "{name}");
    }
    assert_eq!(read["attributes"]["saml.client.signature"], "true");

    // Listed with the OAuth clients, and found by its clientId.
    let list = realm.call("GET", CLIENTS, json!({})).await.body;
    let protocols: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["protocol"].as_str().unwrap())
        .collect();
    assert!(protocols.contains(&"saml") && protocols.contains(&"openid-connect"));
    let search = |query: &str| format!("{CLIENTS}?clientId={query}");
    for (query, found) in [("https://sp.test", 1), ("SP.te&search=true", 1), ("sp", 0)] {
        let list = realm.call("GET", &search(query), json!({})).await.body;
        assert_eq!(list.as_array().unwrap().len(), found, "{query}");
    }

    // An update changes what it names; sending back what was read, nothing.
    realm.put(&path, json!({ "enabled": false })).await;
    realm.put(&path, read.clone()).await;
    assert_eq!(realm.call("GET", &path, json!({})).await.body, read);
    let changed = json!({ "attributes": { "saml_name_id_format": "persistent" } });
    realm.put(&path, changed).await;
    let changed = realm.call("GET", &path, json!({})).await.body;
    assert_eq!(changed["attributes"]["saml_name_id_format"], "persistent");
    assert_eq!(
        changed["attributes"]["saml_assertion_consumer_url_post"],
        sp.acs()
    );

    // A clientId names one client, whatever its protocol.
    let again = realm.call("POST", CLIENTS, body.clone()).await;
    assert_eq!(again.status, 409, "{}", again.text);
    let oidc = |id: &str| json!({ "clientId": id, "redirectUris": ["https://app.test/cb"] });
    realm.client(oidc("app")).await;
    let mut taken = body.clone();
    taken["clientId"] = "app".into();
    let conflict = realm.call("POST", CLIENTS, taken).await;
    assert_eq!(conflict.status, 409, "{}", conflict.text);
    let plain = json!({ "clientId": "plain", "protocol": "saml", "adminUrl": "https://p.test" });
    realm.client(plain).await;
    assert_eq!(realm.call("POST", CLIENTS, oidc("plain")).await.status, 409);
    let mut same_name = Sp::new("other").client(json!({}));
    same_name["attributes"]["saml_idp_initiated_sso_url_name"] = "sp".into();
    assert_eq!(realm.call("POST", CLIENTS, same_name).await.status, 409);

    // It has no secret, and its protocol is for life.
    let secret = format!("{path}/client-secret");
    assert_eq!(realm.call("GET", &secret, json!({})).await.status, 400);
    assert_eq!(realm.call("POST", &secret, json!({})).await.status, 400);
    let oidc = json!({ "protocol": "openid-connect" });
    assert_eq!(realm.call("PUT", &path, oidc).await.status, 501);

    assert_eq!(realm.call("DELETE", &path, json!({})).await.status, 204);
    assert_eq!(realm.call("GET", &path, json!({})).await.status, 404);
    let events = realm.call("GET", "/admin/realms/acme/admin-events", json!({}));
    let events = events.await.body;
    let resource = path.trim_start_matches("/admin/realms/acme/");
    let mut done: Vec<&str> = events
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["resourcePath"] == resource)
        .map(|e| e["operationType"].as_str().unwrap())
        .collect();
    done.dedup();
    assert_eq!(done, ["DELETE", "UPDATE", "CREATE"]);
    realm.finish().await;
}

#[tokio::test]
async fn a_saml_setting_without_effect_is_refused() {
    let realm = realm!("saml_admin_refused");
    let sp = Sp::new("sp");
    let refused = |patch: Value| {
        let mut body = sp.client(json!({}));
        for (name, value) in patch.as_object().unwrap() {
            if name == "attributes" {
                for (name, value) in value.as_object().unwrap() {
                    body["attributes"][name] = value.clone();
                }
            } else {
                body[name] = value.clone();
            }
        }
        body
    };
    let attribute = |name: &str, value: &str| json!({ "attributes": { name: value } });
    for (patch, about) in [
        (attribute("saml.encrypt", "true"), "saml.encrypt"),
        (attribute("saml.artifact.binding", "true"), "artifact"),
        (attribute("saml.allow.ecp.flow", "true"), "ecp"),
        (attribute("made.up", "x"), "made.up"),
        (
            attribute("saml.signature.algorithm", "RSA_SHA1"),
            "RSA_SHA256",
        ),
        (
            attribute(
                "saml_signature_canonicalization_method",
                "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
            ),
            "canonicalization",
        ),
        (
            attribute("saml_name_id_format", "kerberos"),
            "saml_name_id_format",
        ),
        (
            attribute("saml_assertion_consumer_url_post", "javascript:alert(1)"),
            "saml_assertion_consumer_url_post",
        ),
        (
            attribute("saml.signing.certificate", "nonsense"),
            "certificate",
        ),
        (
            attribute("saml_idp_initiated_sso_url_name", "a/b"),
            "url_name",
        ),
        (
            attribute("saml_idp_initiated_sso_relay_state", &"x".repeat(2049)),
            "2048",
        ),
        (
            json!({ "attributes": {
                "saml.server.signature": "false", "saml.assertion.signature": "false"
            } }),
            "always signed",
        ),
        (json!({ "redirectUris": ["https://sp.test/*"] }), "wildcard"),
        (json!({ "consentRequired": true }), "consentRequired"),
        (json!({ "protocolMappers": [{ "name": "phone" }] }), "phone"),
        (json!({ "clientId": " " }), "clientId"),
    ] {
        let answer = realm.call("POST", CLIENTS, refused(patch.clone())).await;
        assert_eq!(answer.status, 400, "{patch}: {}", answer.text);
        assert!(answer.text.contains(about), "{patch}: {}", answer.text);
    }
    // Nothing was stored; and an update is held to the same.
    let list = realm.call("GET", CLIENTS, json!({})).await.text;
    assert!(!list.contains("sp.test"), "{list}");
    let path = realm.client(sp.client(json!({}))).await;
    let update = attribute("saml.encrypt", "true");
    assert_eq!(realm.call("PUT", &path, update).await.status, 400);
    realm.finish().await;
}

#[tokio::test]
async fn a_saml_client_has_a_certificate_and_roles() {
    let realm = realm!("saml_admin_certificate");
    let sp = Sp::new("sp");
    let without = json!({ "saml.signing.certificate": "" });
    let path = realm.client(sp.client(without)).await;
    let certificate = format!("{path}/certificates/saml.signing");
    let read = || realm.call("GET", &certificate, json!({}));
    assert_eq!(read().await.body, json!({}));

    let upload = |format: &str, file: &str| {
        let boundary = "----form";
        let field = |name: &str, value: &str| {
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
        };
        let body = format!(
            "{}{}--{boundary}--\r\n",
            field("keystoreFormat", format),
            field("file", file)
        );
        let url = realm.app.url(&format!("{certificate}/upload-certificate"));
        let kind = format!("multipart/form-data; boundary={boundary}");
        send(
            reqwest::Client::new()
                .post(url)
                .bearer_auth(&realm.token)
                .header("content-type", kind)
                .body(body),
        )
    };
    let body = json!({ "certificate": cert_pem_to_base64_body(sp.key.cert_pem()).unwrap() });
    let uploaded = upload("Certificate PEM", sp.key.cert_pem()).await;
    assert_eq!((uploaded.status, &uploaded.body), (200, &body));
    assert_eq!(read().await.body, body);
    assert_eq!(upload("Certificate PEM", "no").await.status, 400);
    assert_eq!(upload("JKS", "no").await.status, 501);
    // The Service Provider signs with it.
    realm.sign_in(&Browser::new(&realm.app), &sp).await;

    // A new pair: the private key is in the answer only.
    let generate = format!("{certificate}/generate");
    let made = realm.call("POST", &generate, json!({})).await;
    assert_eq!(made.header("cache-control").as_deref(), Some("no-store"));
    assert_eq!(made.status, 200, "{}", made.text);
    let private = made.body["privateKey"].as_str().unwrap();
    assert!(STANDARD.decode(private).unwrap().len() > 1000);
    let now = read().await.body;
    assert_eq!(now, json!({ "certificate": made.body["certificate"] }));
    assert_ne!(now, body);
    let other = format!("{path}/certificates/saml.encryption");
    assert_eq!(realm.call("GET", &other, json!({})).await.status, 501);
    let keystore = format!("{certificate}/download");
    assert_eq!(realm.call("POST", &keystore, json!({})).await.status, 501);
    assert_eq!(
        upload("Certificate PEM", sp.key.cert_pem()).await.status,
        200
    );

    // Client roles, given to a user, are in the assertion with the realm's.
    let role = json!({ "name": "editor" });
    let roles = format!("{path}/roles");
    assert_eq!(realm.call("POST", &roles, role).await.status, 201);
    let role = json!({ "name": "auditor" });
    let of_realm = "/admin/realms/acme/roles";
    assert_eq!(realm.call("POST", of_realm, role).await.status, 201);
    let client = path.rsplit('/').next().unwrap();
    let mappings = format!(
        "/admin/realms/acme/users/{}/role-mappings",
        realm.owner.user_id
    );
    for (role, to) in [
        (
            format!("{roles}/editor"),
            format!("{mappings}/clients/{client}"),
        ),
        (format!("{of_realm}/auditor"), format!("{mappings}/realm")),
    ] {
        let role = realm.call("GET", &role, json!({})).await.body;
        let given = realm.call("POST", &to, json!([role])).await;
        assert_eq!(given.status, 204, "{}", given.text);
    }
    let all = realm.call("GET", &mappings, json!({})).await.body;
    let of_client = &all["clientMappings"][&sp.entity_id];
    assert_eq!(of_client["mappings"][0]["name"], "editor", "{all}");
    let assertion = realm.sign_in(&Browser::new(&realm.app), &sp).await;
    assert_eq!(
        assertion.attributes["Role"],
        [
            "auditor",
            "default-roles-acme",
            "editor",
            "offline_access",
            "owner",
            "uma_authorization"
        ]
    );
    // Without the scope whose mapper writes them, there are none.
    realm.put(&path, json!({ "defaultClientScopes": [] })).await;
    let assertion = realm.sign_in(&Browser::new(&realm.app), &sp).await;
    assert!(assertion.attributes.is_empty(), "{assertion:?}");

    // The roles go with the client.
    assert_eq!(realm.call("DELETE", &path, json!({})).await.status, 204);
    let all = realm.call("GET", &mappings, json!({})).await.body;
    assert_eq!(all.get("clientMappings"), None);
    realm.finish().await;
}

/// The two APIs manage the same clients, under one set of names.
#[tokio::test]
async fn a_native_client_keeps_its_rules_and_its_name() {
    let realm = realm!("saml_admin_native");
    let app = &realm.app;
    let sp = Sp::new("sp");
    let clients = app.url("/organizations/current/saml/clients");
    let native = |entity_id: &str, certificate: Option<&str>| {
        json!({
            "entityId": entity_id, "acsUrl": sp.acs(), "signResponse": true,
            "signAssertion": true, "enabled": true, "spX509CertPem": certificate,
        })
    };
    let create = async |entity_id: &str| {
        send(
            realm
                .owner
                .api
                .post(&clients)
                .json(&native(entity_id, None)),
        )
        .await
    };
    let created = create(&sp.entity_id).await;
    assert_eq!(created.status, 201, "{}", created.text);

    // Read, sent back unchanged, and then given a certificate.
    let shown = realm
        .call(
            "GET",
            &format!("{CLIENTS}?clientId={}", sp.entity_id),
            json!({}),
        )
        .await
        .body[0]
        .clone();
    assert_eq!(shown["attributes"]["saml.client.signature"], "false");
    let path = format!("{CLIENTS}/{}", shown["id"].as_str().unwrap());
    realm.put(&path, shown).await;
    let update = format!("{clients}/{}", created.body["id"].as_str().unwrap());
    let certified = native(&sp.entity_id, Some(sp.key.cert_pem()));
    let updated = send(realm.owner.api.put(update).json(&certified)).await;
    assert_eq!(updated.status, 200, "{}", updated.text);
    let (_, xml) = sp.authn(app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let unsigned = encode_redirect_binding(&app.url(ENDPOINT), &xml, None).unwrap();
    let browser = Browser::new(app);
    assert_eq!(browser.get(&unsigned).await.status, 400);

    // A name is one client's, whatever its protocol, and `*` is nobody's.
    let web = json!({ "clientId": "web", "redirectUris": ["https://web.test/cb"] });
    assert_eq!(realm.call("POST", CLIENTS, web).await.status, 201);
    for taken in ["web", "realm-management", "*"] {
        let refused = create(taken).await;
        assert_eq!(refused.status, 400, "{taken}: {}", refused.text);
    }
    let mut any = sp.client(json!({}));
    any["clientId"] = "*".into();
    assert_eq!(realm.call("POST", CLIENTS, any).await.status, 400);
    assert_eq!(create("portal").await.status, 201);
    let same = json!({ "clientId": "portal", "redirectUris": ["https://web.test/cb"] });
    let refused = realm.call("POST", CLIENTS, same).await;
    assert_eq!(refused.status, 409, "{}", refused.text);
    realm.finish().await;
}

#[tokio::test]
async fn a_narrow_administrator_gets_no_private_key() {
    let realm = realm!("saml_admin_narrow");
    let sp = Sp::new("sp");
    let path = realm.client(sp.client(json!({}))).await;
    let built_in = realm
        .call(
            "GET",
            &format!("{CLIENTS}?clientId=realm-management"),
            json!({}),
        )
        .await;
    let built_in = built_in.body[0]["id"].as_str().unwrap().to_string();
    let caller = async |email: &str, role: &str| {
        let (http, me) = add_member(&realm.app, &realm.owner.api, email, "member").await;
        let role = format!("{CLIENTS}/{built_in}/roles/{role}");
        let role = realm.call("GET", &role, json!({})).await.body;
        let to = format!(
            "/admin/realms/acme/users/{}/role-mappings/clients/{built_in}",
            user_id(&me)
        );
        assert_eq!(realm.call("POST", &to, json!([role])).await.status, 204);
        let token = send(http.post(realm.app.url("/auth/token"))).await;
        token.body["access_token"].as_str().unwrap().to_string()
    };
    let manager = caller("manager@acme.test", "manage-clients").await;
    let viewer = caller("viewer@acme.test", "view-clients").await;
    let certificate = format!("{path}/certificates/saml.signing");
    let other = Sp::new("other").client(json!({}));
    for (method, url, body, by_manager, by_viewer) in [
        ("GET", path.clone(), json!({}), 200, 200),
        ("GET", certificate.clone(), json!({}), 200, 200),
        ("PUT", path.clone(), json!({ "name": "SP" }), 204, 403),
        ("POST", CLIENTS.to_string(), other, 201, 403),
        (
            "POST",
            format!("{certificate}/generate"),
            json!({}),
            403,
            403,
        ),
        (
            "POST",
            format!("{certificate}/download"),
            json!({}),
            403,
            403,
        ),
        (
            "POST",
            format!("{certificate}/generate-and-download"),
            json!({}),
            403,
            403,
        ),
        (
            "POST",
            format!("{certificate}/upload-certificate"),
            json!({}),
            // Reaches the handler, which wants a form.
            400,
            403,
        ),
        ("DELETE", path.clone(), json!({}), 204, 403),
    ] {
        for (token, expected) in [(&viewer, by_viewer), (&manager, by_manager)] {
            let request = reqwest::Client::new()
                .request(method.parse().unwrap(), realm.app.url(&url))
                .bearer_auth(token)
                .json(&body);
            let answer = send(request).await;
            assert_eq!(answer.status, expected, "{method} {url}: {}", answer.text);
        }
    }
    realm.finish().await;
}

// ── what is asserted ─────────────────────────────────────────────────────

#[tokio::test]
async fn name_ids_have_the_format_asked_for() {
    let realm = realm!("saml_name_ids");
    let (sp, other) = (Sp::new("sp"), Sp::new("other"));
    let path = realm.client(sp.client(json!({}))).await;
    realm.client(other.client(json!({}))).await;
    let browser = Browser::new(&realm.app);
    let ask = async |sp: &Sp, format: &str| {
        let assertion = realm.sign_in_as(&browser, sp, format).await;
        (assertion.name_id, assertion.name_id_format.unwrap())
    };
    let email = realm.owner.email.clone();
    let username = (email.clone(), NAMEID_FORMAT_UNSPECIFIED.to_string());
    assert_eq!(ask(&sp, NAMEID_FORMAT_UNSPECIFIED).await, username);
    let by_email = (email.clone(), NAMEID_FORMAT_EMAIL.to_string());
    assert_eq!(ask(&sp, NAMEID_FORMAT_EMAIL).await, by_email);

    // A transient one is new each time, a persistent one never, and it is
    // another at each client.
    let first = ask(&sp, NAMEID_FORMAT_TRANSIENT).await;
    let second = ask(&sp, NAMEID_FORMAT_TRANSIENT).await;
    assert_eq!(first.1, NAMEID_FORMAT_TRANSIENT);
    assert_ne!(first.0, second.0);
    let persistent = ask(&sp, NAMEID_FORMAT_PERSISTENT).await;
    assert_eq!(persistent.1, NAMEID_FORMAT_PERSISTENT);
    assert_eq!(ask(&sp, NAMEID_FORMAT_PERSISTENT).await, persistent);
    assert_ne!(ask(&other, NAMEID_FORMAT_PERSISTENT).await, persistent);
    for value in [&first.0, &persistent.0] {
        assert!(!value.contains(&realm.owner.user_id) && !value.contains(&email));
    }

    // The client's own format, when it does not take the request's.
    let forced = json!({ "attributes": {
        "saml_name_id_format": "persistent", "saml_force_name_id_format": "true"
    } });
    realm.put(&path, forced).await;
    assert_eq!(ask(&sp, NAMEID_FORMAT_EMAIL).await, persistent);
    realm
        .put(
            &path,
            json!({ "attributes": { "saml_force_name_id_format": "false" } }),
        )
        .await;
    let kerberos = "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos";
    let (_, xml) = sp.authn(&realm.app, Utc::now(), kerberos);
    let page = browser.get(&sp.redirect(&realm.app, &xml, None)).await;
    assert_eq!(page.status, 400, "{}", page.body);
    realm.finish().await;
}

#[tokio::test]
async fn a_member_without_an_email_is_known_by_user_name() {
    let realm = realm!("saml_no_email");
    let sp = Sp::new("sp");
    realm.client(sp.client(json!({}))).await;
    provision(&realm.app, &realm.owner, "grace", None).await;
    let browser = Browser::new(&realm.app);
    let (id, xml) = sp.authn(&realm.app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let login = browser.open(&sp.redirect(&realm.app, &xml, None)).await;
    let page = browser.login(&login.page(), "grace", PASSWORD).await.page();
    assert_eq!(
        realm.assertion(&page, &sp, Some(&id)).await.name_id,
        "grace"
    );

    // There is no email to give, and nothing else is passed off as one.
    let (_, xml) = sp.authn(&realm.app, Utc::now(), NAMEID_FORMAT_EMAIL);
    let page = browser
        .open(&sp.redirect(&realm.app, &xml, None))
        .await
        .page();
    let answer = posted(&page, "SAMLResponse");
    assert!(answer.contains("status:InvalidNameIDPolicy"), "{answer}");
    assert!(!answer.contains("Assertion"), "{answer}");
    realm.finish().await;
}

/// The name is the one the member has now, wherever it was given.
#[tokio::test]
async fn a_name_id_is_the_members_present_user_name() {
    let realm = realm!("saml_user_names");
    let sp = Sp::new("sp");
    let path = realm.client(sp.client(json!({}))).await;
    let users = "/admin/realms/acme/users";
    let ada = json!({
        "username": "ada", "email": "ada@acme.test", "enabled": true, "emailVerified": true,
    });
    assert_eq!(realm.call("POST", users, ada).await.status, 201);
    let export = json!({
        "realm": "acme",
        "users": [{
            "username": "bob", "email": "bob@acme.test", "enabled": true, "emailVerified": true,
        }],
    });
    let export = parse_realm_export(export.to_string().as_bytes()).unwrap();
    let plan = plan_import(&export, &ImportOptions::default(), &mut || "s".to_string());
    let (policy, run) = (
        hekatekey_identity::oauth_client::RegistrationPolicy::default(),
        ImportRun::new(TotpSeeds::AsTheyCame),
    );
    let importer = realm.db.storage().keycloak_importer.unwrap();
    importer.import(&plan, &policy, &run).await.unwrap();

    let persistent = format!("saml.persistent.name.id.for.{}", sp.entity_id);
    for (name, renamed) in [("ada", "countess"), ("bob", "robert")] {
        let found = realm
            .call(
                "GET",
                &format!("{users}?username={name}&exact=true"),
                json!({}),
            )
            .await;
        let user = format!("{users}/{}", found.body[0]["id"].as_str().unwrap());
        let password = json!({ "type": "password", "value": PASSWORD, "temporary": false });
        realm.put(&format!("{user}/reset-password"), password).await;
        let name_id = async |email: &str, format: &str| {
            let browser = Browser::new(&realm.app);
            let (id, xml) = sp.authn(&realm.app, Utc::now(), format);
            let login = browser.open(&sp.redirect(&realm.app, &xml, None)).await;
            let page = browser.login(&login.page(), email, PASSWORD).await.page();
            realm.assertion(&page, &sp, Some(&id)).await.name_id
        };
        let email = format!("{name}@acme.test");
        assert_eq!(name_id(&email, NAMEID_FORMAT_UNSPECIFIED).await, name);
        realm.put(&user, json!({ "username": renamed })).await;
        assert_eq!(name_id(&email, NAMEID_FORMAT_UNSPECIFIED).await, renamed);

        // An update that says nothing of the persistent one keeps it.
        let known = name_id(&email, NAMEID_FORMAT_PERSISTENT).await;
        let attributes = json!({ "attributes": { "team": ["blue"] } });
        realm.put(&user, attributes).await;
        let shown = realm.call("GET", &user, json!({})).await.body;
        assert_eq!(shown["attributes"]["team"], json!(["blue"]));
        assert_eq!(shown["attributes"][&persistent], json!([known]));
        assert_eq!(name_id(&email, NAMEID_FORMAT_PERSISTENT).await, known);
        let given = json!({ "attributes": { &persistent: ["G-given"] } });
        realm.put(&user, given).await;
        assert_eq!(name_id(&email, NAMEID_FORMAT_PERSISTENT).await, "G-given");
    }
    assert_eq!(realm.call("DELETE", &path, json!({})).await.status, 204);
    realm.finish().await;
}

#[tokio::test]
async fn an_assertion_says_what_its_client_is_set_to() {
    let realm = realm!("saml_assertion_settings");
    let sp = Sp::new("sp");
    let path = realm.client(sp.client(json!({}))).await;
    let browser = Browser::new(&realm.app);
    realm.sign_in(&browser, &sp).await;
    let xml = async || {
        let (_, request) = sp.authn(&realm.app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
        let url = sp.redirect(&realm.app, &request, None);
        posted(&browser.open(&url).await.page(), "SAMLResponse")
    };
    let usual = xml().await;
    assert!(usual.contains("AuthnStatement") && !usual.contains("OneTimeUse"));
    assert_eq!(usual.matches("<ds:Signature ").count(), 1, "{usual}");
    let settings = json!({ "attributes": {
        "saml.authnstatement": "false", "saml.onetimeuse.condition": "true",
        "saml.assertion.lifespan": "90", "saml.assertion.signature": "true",
    } });
    realm.put(&path, settings).await;
    let set = xml().await;
    assert!(!set.contains("AuthnStatement") && set.contains("OneTimeUse"));
    assert_eq!(set.matches("<ds:Signature ").count(), 2, "{set}");
    let assertion = realm.sign_in(&browser, &sp).await;
    let left = assertion.not_on_or_after - Utc::now();
    assert!(left <= Duration::seconds(90), "{left}");
    realm.finish().await;
}

#[tokio::test]
async fn a_sign_in_can_start_at_the_identity_provider() {
    let realm = realm!("saml_idp_initiated");
    let sp = Sp::new("sp");
    let named = json!({
        "saml_idp_initiated_sso_url_name": "sp",
        "saml_idp_initiated_sso_relay_state": "home",
    });
    let path = realm.client(sp.client(named)).await;
    let browser = Browser::new(&realm.app);
    let start = format!("{ENDPOINT}/clients/sp");

    let login = browser.open(&start).await.page();
    assert!(login.has("input[name=password]"), "{}", login.body);
    let landing = browser.login(&login, &realm.owner.email, PASSWORD).await;
    let page = landing.page();
    let assertion = realm.assertion(&page, &sp, None).await;
    assert_eq!(assertion.name_id, realm.owner.email);
    assert_eq!(assertion.in_response_to, None);
    let relay = |page: &hekatekey_server::testing::oidc::Page| {
        page.attr("input[name=RelayState]", "value").unwrap()
    };
    assert_eq!(relay(&page), "home");
    // The caller's RelayState goes to the Service Provider, which decides
    // what it means: the browser is sent nowhere else.
    let elsewhere = format!("{start}?RelayState=https%3A%2F%2Felsewhere.test");
    let page = browser.open(&elsewhere).await.page();
    assert_eq!(page.attr("form", "action"), Some(sp.acs()));
    assert_eq!(relay(&page), "https://elsewhere.test");

    let status = async |url: &str| browser.get(url).await.status;
    let long = format!("{start}?RelayState={}", "x".repeat(2049));
    assert_eq!(status(&long).await, 400);
    assert_eq!(status(&format!("{ENDPOINT}/clients/none")).await, 400);
    realm.put(&path, json!({ "enabled": false })).await;
    assert_eq!(status(&start).await, 400);
    realm.finish().await;
}

// ── what is refused ──────────────────────────────────────────────────────

#[tokio::test]
async fn the_endpoint_refuses_a_request_it_cannot_trust() {
    let realm = realm!("saml_request_refusals");
    let app = &realm.app;
    let sp = Sp::new("sp");
    let path = realm.client(sp.client(json!({}))).await;
    let browser = Browser::new(app);
    realm.sign_in(&browser, &sp).await;
    let fresh = || sp.authn(app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let get = async |case: &str, url: String, expected: u16| {
        let page = browser.get(&url).await;
        assert_eq!(page.status, expected, "{case}: {}", page.body);
        assert!(expected == 200 || !page.has("input[name=SAMLResponse]"));
    };
    let post = async |case: &str, fields: Vec<(String, String)>, expected: u16| {
        let page = browser.post_form(ENDPOINT, &fields).await;
        assert_eq!(page.status, expected, "{case}: {}", page.body);
    };

    let (id, xml) = fresh();
    let url = sp.redirect(app, &xml, Some("state"));
    get("signed", url.clone(), 200).await;
    get("answered before", url.clone(), 400).await;
    let again = browser.post_form(ENDPOINT, &sp.post(&id, &xml)).await;
    let again = browser.follow(again).await.page();
    assert_eq!(again.status, 400, "by the other binding: {}", again.body);

    // Signatures.
    let here = app.url(ENDPOINT);
    let (id, xml) = fresh();
    let unsigned = encode_redirect_binding(&here, &xml, None).unwrap();
    get("unsigned", unsigned, 400).await;
    let plain = vec![("SAMLRequest".to_string(), encode_post_binding(&xml))];
    post("unsigned form", plain, 400).await;
    let stranger = Sp {
        entity_id: sp.entity_id.clone(),
        key: signer("stranger"),
    };
    get("another key", stranger.redirect(app, &xml, None), 400).await;
    post("another key in a form", stranger.post(&id, &xml), 400).await;
    let url = sp.redirect(app, &xml, Some("state"));
    let changed = url.replace("RelayState=state", "RelayState=other");
    get("another RelayState", changed, 400).await;
    let sha1 = url.replace("ecdsa-sha256", "ecdsa-sha1");
    assert_ne!(sha1, url);
    get("SHA-1", sha1, 400).await;
    // The signature covers the algorithm's name, so these are good but for
    // that name.
    let encode = |raw: &str| form_urlencoded::byte_serialize(raw.as_bytes()).collect::<String>();
    let named = |algorithm: &str| {
        let unsigned = encode_redirect_binding(&here, &fresh().1, None).unwrap();
        let signed = format!("{unsigned}&SigAlg={}", encode(algorithm));
        let query = signed.split_once('?').unwrap().1;
        let signature = STANDARD.encode(sp.key.sign_bytes(query.as_bytes()).unwrap());
        format!("{signed}&Signature={}", encode(&signature))
    };
    get("SHA-256", named(sp.key.algorithm().uri()), 200).await;
    for algorithm in [
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1",
    ] {
        get(algorithm, named(algorithm), 400).await;
    }
    let (_, second) = fresh();
    let second = encode_redirect_binding(&here, &second, None).unwrap();
    let (_, second) = second.split_once('?').unwrap();
    get("two messages", format!("{url}&{second}"), 400).await;
    let mut both = sp.post(&id, &xml);
    both.push(("SAMLResponse".into(), both[0].1.clone()));
    post("a request and a response", both, 400).await;

    // The signature is on another element than the one read.
    let signed = posted_xml(&sp.post(&id, &xml));
    let forged = xml.replace(&id, "_forged");
    let wrapped = forged.replace(
        "</samlp:AuthnRequest>",
        &format!("<samlp:Extensions>{signed}</samlp:Extensions></samlp:AuthnRequest>"),
    );
    assert_ne!(wrapped, forged, "{xml}");
    let form = |xml: &str| vec![("SAMLRequest".to_string(), encode_post_binding(xml))];
    post("wrapped", form(&wrapped), 400).await;
    let doctype = format!("<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/hosts\">]>{signed}");
    post("a DTD", form(&doctype), 400).await;

    // Time, place and reply.
    for (case, minutes) in [("stale", -11), ("of the future", 6)] {
        let at = Utc::now() + Duration::minutes(minutes);
        let (_, xml) = sp.authn(app, at, NAMEID_FORMAT_UNSPECIFIED);
        get(case, sp.redirect(app, &xml, None), 400).await;
    }
    let edits = [
        ("another Destination", here.clone(), format!("{here}/x")),
        (
            "no Destination",
            format!(" Destination=\"{here}\""),
            String::new(),
        ),
        ("another ACS", sp.acs(), "https://evil.test/acs".into()),
        (
            "an ACS it begins with",
            sp.acs(),
            format!("{}/..", sp.acs()),
        ),
        (
            "the artifact binding",
            "bindings:HTTP-POST".into(),
            "bindings:HTTP-Artifact".into(),
        ),
    ];
    for (case, from, to) in edits {
        let (_, xml) = fresh();
        let edited = xml.replace(&from, &to);
        assert_ne!(edited, xml, "{case}");
        get(case, sp.redirect(app, &edited, None), 400).await;
    }
    let long = "x".repeat(2049);
    let (_, xml) = fresh();
    get(
        "a long RelayState",
        sp.redirect(app, &xml, Some(&long)),
        400,
    )
    .await;

    // Any URL registered is one to answer at, and only as registered.
    let second = json!({ "rootUrl": "https://sp.test", "redirectUris": ["/second"] });
    realm.put(&path, second).await;
    let (_, xml) = fresh();
    let xml = xml.replace(&sp.acs(), "https://sp.test/second");
    let page = browser.get(&sp.redirect(app, &xml, None)).await;
    let action = page.attr("form", "action");
    assert_eq!(action.as_deref(), Some("https://sp.test/second"));

    // Signatures demanded before there is a certificate refuse everything;
    // not demanded, they are not looked at.
    let off = json!({ "attributes": { "saml.signing.certificate": "" } });
    realm.put(&path, off).await;
    let (_, xml) = fresh();
    get("no certificate", sp.redirect(app, &xml, None), 400).await;
    let off = json!({ "attributes": { "saml.client.signature": "false" } });
    realm.put(&path, off).await;
    let unsigned = encode_redirect_binding(&here, &xml, None).unwrap();
    get("not demanded", unsigned, 200).await;
    realm.finish().await;
}

fn posted_xml(fields: &[(String, String)]) -> String {
    String::from_utf8(STANDARD.decode(&fields[0].1).unwrap()).unwrap()
}
