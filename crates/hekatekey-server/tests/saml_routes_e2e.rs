//! The SAML 2.0 routes beyond a successful sign-in: administration, and what
//! the assertion consumer service and the identity provider refuse.

use chrono::{Duration, Utc};
use hekatekey_identity::saml::{
    build_authn_request, build_self_signed_cert, build_signed_saml_response, encode_post_binding,
    encode_redirect_binding, generate_idp_metadata, parse_authn_request_post,
    parse_authn_request_redirect, AuthnRequestParams, SamlResponseBuildParams,
    SamlSigningAlgorithm, SamlXmlSigner, AUTHN_CONTEXT_PASSWORD_PROTECTED, NAMEID_FORMAT_EMAIL,
    NAMEID_FORMAT_PERSISTENT,
};
use hekatekey_identity::signing_key::{
    generate_signing_key_for, open_private_key, KeyEncryptionKey, KeyEncryptionKeyRing,
    SigningAlgorithm,
};
use hekatekey_server::testing::oauth::{add_member, call};
use hekatekey_server::testing::oidc::{signup, Browser, Page, User};
use hekatekey_server::testing::scim::provision;
use hekatekey_server::testing::{isolated_pool, spawn, App};
use serde_json::{json, Value};

const IDP: &str = "https://idp.corp.test";
const PROVIDERS: &str = "/organizations/current/saml/providers";
const CLIENTS: &str = "/organizations/current/saml/clients";

fn signer(cn: &str) -> SamlXmlSigner {
    let kek = KeyEncryptionKey::from_bytes(&[0x42; 32]).unwrap();
    let key = generate_signing_key_for(SigningAlgorithm::Es256, &kek).unwrap();
    let pkcs8 = open_private_key(
        &KeyEncryptionKeyRing::new(kek),
        &key.kid,
        &key.sealed_private,
    )
    .unwrap();
    let cert =
        build_self_signed_cert(&pkcs8, SigningAlgorithm::Es256, cn, Utc::now(), &key.kid).unwrap();
    SamlXmlSigner::from_pkcs8_and_cert(SamlSigningAlgorithm::EcdsaSha256, &pkcs8, &cert).unwrap()
}

/// `base` with `patch`'s members over it (`null` removes one).
fn with(base: &Value, patch: Value) -> Value {
    let mut body = base.clone();
    for (name, value) in patch.as_object().unwrap() {
        if value.is_null() {
            body.as_object_mut().unwrap().remove(name);
        } else {
            body[name] = value.clone();
        }
    }
    body
}

/// Create, read, change and delete at `path`: by the owner, by a member, and
/// by another organization's owner.
async fn crud(
    app: &App,
    owner: &User,
    path: &str,
    create: Value,
    update: Value,
    invalid: Vec<Value>,
    changed: (&str, &str),
) {
    let stranger = signup(app, "stranger@elsewhere.test", "Elsewhere").await;
    let (member, _) = add_member(app, &owner.api, "member@acme.test", "member").await;

    let (status, _, created) = call(owner.api.post(app.url(path)).json(&create)).await;
    assert_eq!(status, 201, "{created}");
    let one = app.url(&format!("{path}/{}", created["id"].as_str().unwrap()));
    let missing = app.url(&format!("{path}/{}", uuid::Uuid::new_v4()));

    for (case, body) in invalid.iter().enumerate() {
        let (status, _, answer) = call(owner.api.post(app.url(path)).json(body)).await;
        assert_eq!(status, 400, "create {case}: {answer}");
    }
    let (status, _, answer) = call(owner.api.post(app.url(path)).json(&create)).await;
    assert_eq!(status, 400, "a second one with the same name: {answer}");

    let (status, _, listed) = call(owner.api.get(app.url(path))).await;
    assert_eq!((status, listed.as_array().unwrap().len()), (200, 1));
    let (status, _, read) = call(owner.api.get(&one)).await;
    assert_eq!((status, &read), (200, &created));

    // Members manage nothing; another organization sees nothing.
    for (who, client, expected) in [("member", &member, 403), ("stranger", &stranger.api, 404)] {
        for (verb, request) in [
            ("get", client.get(&one)),
            ("put", client.put(&one).json(&update)),
            ("delete", client.delete(&one)),
        ] {
            assert_eq!(call(request).await.0, expected, "{who} {verb}");
        }
    }
    assert_eq!(call(member.get(app.url(path))).await.0, 403);
    let refused = call(member.post(app.url(path)).json(&create)).await;
    assert_eq!(refused.0, 403);
    let (_, _, listed) = call(stranger.api.get(app.url(path))).await;
    assert_eq!(listed, json!([]));

    let (status, _, updated) = call(owner.api.put(&one).json(&update)).await;
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated[changed.0], changed.1);
    assert_eq!(updated["enabled"], false);
    assert_eq!(call(owner.api.put(&missing).json(&update)).await.0, 404);

    assert_eq!(call(owner.api.get(&missing)).await.0, 404);
    assert_eq!(call(owner.api.delete(&missing)).await.0, 404);
    assert_eq!(call(owner.api.delete(&one)).await.0, 204);
    assert_eq!(call(owner.api.get(&one)).await.0, 404);
}

async fn assert_audited(app: &App, owner: &User, expected: &[&str]) {
    let events = app.url("/organizations/current/audit-events");
    let (_, _, body) = call(owner.api.get(events)).await;
    let types: Vec<&str> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["eventType"].as_str())
        .collect();
    for event in expected {
        assert!(types.contains(event), "{event} is not in {types:?}");
    }
}

#[tokio::test]
async fn owners_manage_identity_providers() {
    let Some((pool, db)) = isolated_pool("saml_admin_idp").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let owner = signup(&app, "owner@acme.test", "Acme").await;
    let certificate = signer("idp");
    let provider = json!({
        "alias": "corp",
        "displayName": "Corp",
        "entityId": IDP,
        "ssoUrl": format!("{IDP}/sso"),
        "x509CertsPem": [certificate.cert_pem()],
        "nameIdFormat": NAMEID_FORMAT_PERSISTENT,
    });
    let invalid = [
        json!({ "alias": "not an alias!" }),
        json!({ "alias": "other", "displayName": " " }),
        json!({ "alias": "other", "displayName": "x".repeat(121) }),
        json!({ "alias": "other", "entityId": null }),
        json!({ "alias": "other", "ssoUrl": null }),
        json!({ "alias": "other", "x509CertsPem": null }),
        json!({ "alias": "other", "ssoUrl": "javascript:alert(1)" }),
        json!({ "alias": "other", "x509CertsPem": ["not a certificate"] }),
        json!({ "alias": "other", "x509CertsPem": [] }),
        json!({ "alias": "other", "x509CertsPem": [format!("{0}\n{0}", certificate.cert_pem())] }),
        json!({ "alias": "other", "metadataXml": "<not-metadata/>" }),
    ];
    crud(
        &app,
        &owner,
        PROVIDERS,
        provider.clone(),
        with(
            &provider,
            json!({ "alias": null, "displayName": "Corp SSO", "enabled": false }),
        ),
        invalid.map(|patch| with(&provider, patch)).to_vec(),
        ("displayName", "Corp SSO"),
    )
    .await;
    assert_audited(
        &app,
        &owner,
        &[
            "saml_provider_created",
            "saml_provider_updated",
            "saml_provider_deleted",
        ],
    )
    .await;
    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn owners_manage_service_providers() {
    let Some((pool, db)) = isolated_pool("saml_admin_sp").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let owner = signup(&app, "owner@acme.test", "Acme").await;
    let client = json!({
        "entityId": "https://sp.corp.test/metadata",
        "acsUrl": "https://sp.corp.test/acs",
        "sloUrl": "https://sp.corp.test/slo",
        "spX509CertPem": signer("sp").cert_pem(),
        "nameIdFormat": NAMEID_FORMAT_PERSISTENT,
    });
    let other = "https://other.corp.test";
    let invalid = [
        json!({ "entityId": " " }),
        json!({ "entityId": other, "acsUrl": "ftp://sp.corp.test/acs" }),
        json!({ "entityId": other, "sloUrl": "not a url" }),
        json!({ "entityId": other, "spX509CertPem": "not a certificate" }),
        json!({ "entityId": other, "signResponse": false, "signAssertion": false }),
    ];
    crud(
        &app,
        &owner,
        CLIENTS,
        client.clone(),
        with(
            &client,
            json!({ "acsUrl": "https://sp.corp.test/acs2", "sloUrl": null, "enabled": false }),
        ),
        invalid.map(|patch| with(&client, patch)).to_vec(),
        ("acsUrl", "https://sp.corp.test/acs2"),
    )
    .await;

    // An entity id names one service provider.
    let (_, _, first) = call(owner.api.post(app.url(CLIENTS)).json(&client)).await;
    let second = with(&client, json!({ "entityId": other }));
    let (_, _, second) = call(owner.api.post(app.url(CLIENTS)).json(&second)).await;
    assert_ne!(first["id"], second["id"]);
    let path = format!("{CLIENTS}/{}", second["id"].as_str().unwrap());
    let (status, _, answer) = call(owner.api.put(app.url(&path)).json(&client)).await;
    assert_eq!(status, 400, "{answer}");

    assert_audited(
        &app,
        &owner,
        &[
            "saml_client_created",
            "saml_client_updated",
            "saml_client_deleted",
        ],
    )
    .await;
    pool.close().await;
    db.cleanup().await;
}

// ── the assertion consumer service ───────────────────────────────────────

/// What the identity provider says about the user.
struct Says<'a> {
    name_id: &'a str,
    email: Option<&'a str>,
    given_name: Option<&'a str>,
    surname: Option<&'a str>,
    groups: &'a [String],
}

impl<'a> Says<'a> {
    fn email(email: &'a str) -> Self {
        Says {
            name_id: email,
            email: Some(email),
            given_name: None,
            surname: None,
            groups: &[],
        }
    }
}

struct Corp {
    app: App,
    owner: User,
    signer: SamlXmlSigner,
    provider: String,
}

impl Corp {
    async fn new(pool: &sqlx::PgPool) -> Self {
        let app = spawn(pool, json!({})).await;
        let owner = signup(&app, "owner@acme.test", "Acme").await;
        let signer = signer("idp");
        let mut corp = Corp {
            app,
            owner,
            signer,
            provider: String::new(),
        };
        let mut body = corp.settings(true, true);
        body["alias"] = json!("corp");
        let request = corp.owner.api.post(corp.app.url(PROVIDERS)).json(&body);
        let (status, _, created) = call(request).await;
        assert_eq!(status, 201, "{created}");
        corp.provider = created["id"].as_str().unwrap().to_string();
        corp
    }

    fn settings(&self, enabled: bool, jit: bool) -> Value {
        json!({
            "displayName": "Corp",
            "entityId": IDP,
            "ssoUrl": format!("{IDP}/sso"),
            "x509CertsPem": [self.signer.cert_pem()],
            "enabled": enabled,
            "jitProvisioning": jit,
        })
    }

    async fn configure(&self, enabled: bool, jit: bool) {
        let one = self.app.url(&format!("{PROVIDERS}/{}", self.provider));
        let request = self.owner.api.put(one).json(&self.settings(enabled, jit));
        assert_eq!(call(request).await.0, 200);
    }

    fn path(&self, tail: &str) -> String {
        format!("/saml/{}/corp/{tail}", self.owner.org)
    }

    /// Start a sign-in in `browser`: the request's id.
    async fn start(&self, browser: &Browser) -> String {
        let page = browser.get(&self.path("login")).await;
        assert_eq!(page.status, 303, "{}", page.body);
        let location = url::Url::parse(&page.location().unwrap()).unwrap();
        let (_, request) = location
            .query_pairs()
            .find(|(name, _)| name == "SAMLRequest")
            .unwrap();
        parse_authn_request_redirect(&request).unwrap().id
    }

    fn response(&self, request: Option<&str>, says: &Says<'_>) -> String {
        self.signed_by(&self.signer, request, says)
    }

    fn signed_by(&self, signer: &SamlXmlSigner, request: Option<&str>, says: &Says<'_>) -> String {
        let base = format!("{}/saml/{}", self.app.base, self.owner.org);
        build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: IDP,
                sp_entity_id: &format!("{base}/metadata"),
                acs_url: &format!("{base}/corp/acs"),
                in_response_to: request,
                name_id: says.name_id,
                name_id_format: NAMEID_FORMAT_EMAIL,
                session_index: "_s",
                email: says.email,
                given_name: says.given_name,
                surname: says.surname,
                display_name: None,
                groups: says.groups,
                sign_response: true,
                sign_assertion: true,
                now: Utc::now(),
                authn_instant: Utc::now(),
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            signer,
        )
        .unwrap()
        .base64
    }

    async fn post(&self, browser: &Browser, response: String, relay: &str) -> Page {
        let fields = [
            ("SAMLResponse".to_string(), response),
            ("RelayState".to_string(), relay.to_string()),
        ];
        browser.post_form(&self.path("acs"), &fields).await
    }

    /// A whole sign-in in a new browser.
    async fn sign_in(&self, says: &Says<'_>) -> (Browser, Page) {
        let browser = Browser::new(&self.app);
        let request = self.start(&browser).await;
        let page = self
            .post(&browser, self.response(Some(&request), says), "/")
            .await;
        (browser, page)
    }
}

#[tokio::test]
async fn a_sign_in_provisions_and_links() {
    let Some((pool, db)) = isolated_pool("saml_acs").await else {
        return;
    };
    let corp = Corp::new(&pool).await;

    // A new user, named by the assertion. Its groups are nobody's here.
    let groups = ["Engineering".to_string()];
    let ada = Says {
        name_id: "ada",
        email: Some("Ada@Acme.test"),
        given_name: Some("Ada"),
        surname: Some("Lovelace"),
        groups: &groups,
    };
    let (browser, page) = corp.sign_in(&ada).await;
    assert_eq!((page.status, page.location().as_deref()), (303, Some("/")));
    let me = browser.get("/auth/me").await.json();
    assert_eq!(me["user"]["email"], "ada@acme.test");
    assert_eq!(me["user"]["displayName"], "Ada Lovelace");

    // Known by name from then on, whatever the email.
    let again = Says {
        name_id: "ada",
        email: None,
        given_name: None,
        surname: None,
        groups: &groups,
    };
    let (browser, page) = corp.sign_in(&again).await;
    assert_eq!(page.status, 303);
    assert_eq!(browser.get("/auth/me").await.json()["user"], me["user"]);
    let groups: Vec<String> = sqlx::query_scalar("SELECT name FROM hekatekey_groups")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(groups.is_empty(), "{groups:?}");

    // Either half of a name is a name.
    for (email, given_name, surname, name) in [
        ("grace@acme.test", Some("Grace"), None, "Grace"),
        ("hopper@acme.test", None, Some("Hopper"), "Hopper"),
    ] {
        let says = Says {
            given_name,
            surname,
            ..Says::email(email)
        };
        let (browser, page) = corp.sign_in(&says).await;
        assert_eq!(page.status, 303);
        let me = browser.get("/auth/me").await.json();
        assert_eq!(me["user"]["displayName"], name);
    }

    // An email that is another member's user name makes no second person.
    provision(
        &corp.app,
        &corp.owner,
        "taken@acme.test",
        Some("other@acme.test"),
    )
    .await;
    let (browser, page) = corp.sign_in(&Says::email("taken@acme.test")).await;
    assert_eq!(page.status, 409, "{}", page.body);
    assert_eq!(browser.get("/auth/me").await.status, 401);

    // A member who existed before is linked only once that is turned on, with
    // provisioning off too.
    add_member(&corp.app, &corp.owner.api, "bob@acme.test", "member").await;
    let (_, page) = corp.sign_in(&Says::email("bob@acme.test")).await;
    assert_eq!(page.status, 403);
    let linking = with(&corp.settings(true, false), json!({ "linkByEmail": true }));
    let one = corp.app.url(&format!("{PROVIDERS}/{}", corp.provider));
    let (status, _, view) = call(corp.owner.api.put(one).json(&linking)).await;
    assert_eq!((status, &view["linkByEmail"]), (200, &json!(true)));
    let (_, page) = corp.sign_in(&Says::email("bob@acme.test")).await;
    assert_eq!(page.status, 303);
    // The link stays once made.
    corp.configure(true, false).await;
    let (_, page) = corp.sign_in(&Says::email("bob@acme.test")).await;
    assert_eq!(page.status, 303);

    pool.close().await;
    db.cleanup().await;
}

/// Nobody without credentials here is asked to change them, and who has
/// something to do is told so on a page.
#[tokio::test]
async fn the_actions_of_a_realm_meet_a_provider_sign_in() {
    let Some((pool, db)) = isolated_pool("saml_actions").await else {
        return;
    };
    let corp = Corp::new(&pool).await;
    let default = async |action: &str| {
        let path = format!(
            "/admin/realms/{}/authentication/required-actions/{action}",
            corp.owner.org
        );
        let body = json!({ "enabled": true, "defaultAction": true });
        let request = corp.owner.api.put(corp.app.url(&path)).json(&body);
        let (status, _, body) = call(request).await;
        assert_eq!(status, 204, "{body}");
    };
    default("CONFIGURE_TOTP").await;
    let (browser, page) = corp.sign_in(&Says::email("ada@acme.test")).await;
    assert_eq!(page.status, 303, "{}", page.body);
    assert_eq!(browser.get("/auth/me").await.status, 200);
    assert_audited(&corp.app, &corp.owner, &["required_actions_not_asked"]).await;

    default("TERMS_AND_CONDITIONS").await;
    let (browser, page) = corp.sign_in(&Says::email("bob@acme.test")).await;
    assert_eq!(page.status, 400, "{}", page.body);
    assert!(page.has("#error"), "{}", page.body);
    assert_eq!(browser.get("/auth/me").await.status, 401);
    assert_audited(&corp.app, &corp.owner, &["saml_login_failed"]).await;
    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn an_identity_provider_changing_keys_signs_with_either() {
    let Some((pool, db)) = isolated_pool("saml_acs_two_certs").await else {
        return;
    };
    let corp = Corp::new(&pool).await;
    let (next, stranger) = (signer("next"), signer("stranger"));
    let metadata = |certificates: &[&str]| {
        generate_idp_metadata(IDP, &format!("{IDP}/sso"), None, false, certificates).unwrap()
    };
    let import = |xml: String| {
        let one = corp.app.url(&format!("{PROVIDERS}/{}", corp.provider));
        let body = json!({ "displayName": "Corp", "metadataXml": xml });
        let request = corp.owner.api.put(one).json(&body);
        async move {
            let (status, _, provider) = call(request).await;
            assert_eq!(status, 200, "{provider}");
            provider["x509CertsPem"].as_array().unwrap().len()
        }
    };
    let sign_in = |signer| {
        let corp = &corp;
        async move {
            let browser = Browser::new(&corp.app);
            let request = corp.start(&browser).await;
            let ada = Says::email("ada@acme.test");
            // Each response carries its own certificate, which counts for nothing.
            let response = corp.signed_by(signer, Some(&request), &ada);
            corp.post(&browser, response, "/").await.status
        }
    };
    assert_eq!(sign_in(&next).await, 400, "the next key is unknown yet");

    // Both at once, one of them not saying what it is for.
    let both = metadata(&[corp.signer.cert_pem(), next.cert_pem()]);
    let both = both.replacen(" use=\"signing\"", "", 1);
    assert_eq!(import(both).await, 2);
    assert_eq!(sign_in(&corp.signer).await, 303);
    assert_eq!(sign_in(&next).await, 303);
    assert_eq!(sign_in(&stranger).await, 400);

    assert_eq!(import(metadata(&[next.cert_pem()])).await, 1);
    assert_eq!(sign_in(&corp.signer).await, 400);
    assert_eq!(sign_in(&next).await, 303);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn the_assertion_consumer_service_refuses() {
    let Some((pool, db)) = isolated_pool("saml_acs_refusals").await else {
        return;
    };
    let corp = Corp::new(&pool).await;
    let ada = Says::email("ada@acme.test");
    let browser = Browser::new(&corp.app);
    let request = corp.start(&browser).await;

    // Unreadable, signed by someone else, or answering no request.
    for (case, response) in [
        ("empty", String::new()),
        ("not base64", "%%%".to_string()),
        (
            "another key",
            corp.signed_by(&signer("another"), Some(&request), &ada),
        ),
        ("unsolicited", corp.response(None, &ada)),
        ("another request", corp.response(Some("_other"), &ada)),
    ] {
        let page = corp.post(&browser, response, "/").await;
        assert_eq!(page.status, 400, "{case}: {}", page.body);
        assert!(!page.headers.contains_key("set-cookie"), "{case}");
    }

    // The request expired.
    sqlx::query("UPDATE hekatekey_saml_auth_requests SET expires_at = now() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    let page = corp
        .post(&browser, corp.response(Some(&request), &ada), "/")
        .await;
    assert_eq!(page.status, 400, "{}", page.body);

    // A destination on another site is dropped.
    for relay in [
        "https://elsewhere.test/",
        "//elsewhere.test",
        "/\\elsewhere.test",
    ] {
        let request = corp.start(&browser).await;
        let page = corp
            .post(&browser, corp.response(Some(&request), &ada), relay)
            .await;
        assert_eq!(page.status, 303, "{}", page.body);
        assert_eq!(page.location().as_deref(), Some("/"), "{relay}");
    }

    // Nobody to sign in as: no email, or provisioning is off.
    let nameless = Says {
        name_id: "opaque",
        email: None,
        ..Says::email("")
    };
    assert_eq!(corp.sign_in(&nameless).await.1.status, 400);
    corp.configure(true, false).await;
    let unknown = Says::email("unknown@acme.test");
    assert_eq!(corp.sign_in(&unknown).await.1.status, 403);

    // The account was disabled.
    sqlx::query("UPDATE hekatekey_memberships SET status = 'suspended' WHERE role = 'member'")
        .execute(&pool)
        .await
        .unwrap();
    let (_, page) = corp.sign_in(&ada).await;
    assert_eq!(page.status, 403, "{}", page.body);

    // The provider was disabled, or never existed.
    let request = corp.start(&browser).await;
    corp.configure(false, true).await;
    let late = corp.response(Some(&request), &ada);
    assert_eq!(corp.post(&browser, late, "/").await.status, 404);
    assert_eq!(browser.get(&corp.path("login")).await.status, 404);
    let nowhere = format!("/saml/{}/corp/login", uuid::Uuid::new_v4());
    assert_eq!(browser.get(&nowhere).await.status, 404);
    assert_eq!(browser.get("/saml/no-such-org/metadata").await.status, 404);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn a_sign_in_can_start_with_a_posted_form() {
    let Some((pool, db)) = isolated_pool("saml_login_post").await else {
        return;
    };
    let corp = Corp::new(&pool).await;
    let browser = Browser::new(&corp.app);
    let page = browser
        .get(&corp.path("login?binding=post&relay_state=/reports"))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(
        page.attr("form", "action"),
        Some(format!("{IDP}/sso")),
        "{}",
        page.body
    );
    let request = page.attr("input[name=SAMLRequest]", "value").unwrap();
    let request = parse_authn_request_post(&request).unwrap().id;
    let relay = page.attr("input[name=RelayState]", "value").unwrap();
    let response = corp.response(Some(&request), &Says::email("ada@acme.test"));
    let done = corp.post(&browser, response, &relay).await;
    assert_eq!(done.location().as_deref(), Some("/reports"));

    // Without an alias, the metadata describes the organization.
    let metadata = browser
        .get(&format!("/saml/{}/metadata", corp.owner.org))
        .await;
    assert_eq!(metadata.status, 200);
    assert!(metadata.body.contains("SPSSODescriptor"));

    pool.close().await;
    db.cleanup().await;
}

// ── the identity provider ────────────────────────────────────────────────

const SP: &str = "https://sp.corp.test/metadata";
const SP_ACS: &str = "https://sp.corp.test/acs";

/// An AuthnRequest of `issuer` to `destination`, answered at `acs_url`.
fn authn_request(issuer: &str, destination: &str, acs_url: &str) -> String {
    build_authn_request(&AuthnRequestParams {
        id: "_request",
        issue_instant: Utc::now(),
        destination,
        acs_url,
        sp_entity_id: issuer,
        name_id_format: NAMEID_FORMAT_EMAIL,
        force_authn: false,
    })
}

fn logout_request(issuer: &str) -> String {
    format!(
        "<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
         xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_{}\" Version=\"2.0\" \
         IssueInstant=\"{}\"><saml:Issuer>{issuer}</saml:Issuer>\
         <saml:NameID>owner@acme.test</saml:NameID></samlp:LogoutRequest>",
        uuid::Uuid::new_v4().simple(),
        Utc::now().format("%Y-%m-%dT%H:%M:%SZ")
    )
}

#[tokio::test]
async fn the_identity_provider_answers_only_registered_service_providers() {
    let Some((pool, db)) = isolated_pool("saml_idp_refusals").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let owner = signup(&app, "owner@acme.test", "Acme").await;
    let slug = owner
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }));
    assert_eq!(call(slug).await.0, 200);
    let client = json!({ "entityId": SP, "acsUrl": SP_ACS });
    let (status, _, created) = call(owner.api.post(app.url(CLIENTS)).json(&client)).await;
    assert_eq!(status, 201, "{created}");
    let browser = Browser::new(&app);
    let form = |request: &str| {
        [
            ("SAMLRequest".to_string(), encode_post_binding(request)),
            ("RelayState".to_string(), "/x".to_string()),
        ]
    };

    // The organization's endpoint and its realm's, by either binding.
    for endpoint in ["/saml/acme/idp/sso", "/realms/acme/protocol/saml"] {
        let here = app.url(endpoint);
        for (case, request, status) in [
            ("registered", authn_request(SP, &here, SP_ACS), 303),
            (
                "unknown",
                authn_request("https://no.test", &here, SP_ACS),
                400,
            ),
            (
                "another ACS",
                authn_request(SP, &here, "https://no.test"),
                400,
            ),
            (
                "another endpoint",
                authn_request(SP, "https://no.test", SP_ACS),
                400,
            ),
            ("not a request", "<other/>".to_string(), 400),
        ] {
            let url = encode_redirect_binding(&here, &request, Some("/x")).unwrap();
            let page = browser.get(&url).await;
            assert_eq!(page.status, status, "{endpoint} GET {case}: {}", page.body);
            let page = browser.post_form(endpoint, &form(&request)).await;
            assert_eq!(page.status, status, "{endpoint} POST {case}: {}", page.body);
        }
        assert_eq!(browser.get(endpoint).await.status, 400);
        let nothing = [("RelayState".to_string(), "/x".to_string())];
        let page = browser.post_form(endpoint, &nothing).await;
        assert!([400, 422].contains(&page.status), "{}", page.body);
    }

    // Logout answers where the service provider registered, or not at all.
    let slo = "/saml/acme/idp/slo";
    let send = async |request: String| browser.post_form(slo, &form(&request)).await;
    assert_eq!(send(logout_request("https://no.test")).await.status, 400);
    assert_eq!(send("<other/>".to_string()).await.status, 400);
    assert_eq!(send(logout_request(SP)).await.status, 400, "no sloUrl");
    let one = format!("{CLIENTS}/{}", created["id"].as_str().unwrap());
    let update = |enabled: bool| {
        let body = json!({
            "entityId": SP, "acsUrl": SP_ACS, "sloUrl": "https://sp.corp.test/slo", "enabled": enabled
        });
        owner.api.put(app.url(&one)).json(&body)
    };
    assert_eq!(call(update(true)).await.0, 200);
    // The form brought no session cookie: the browser is asked back for it.
    let page = send(logout_request(SP)).await;
    assert_eq!(page.status, 303, "{}", page.body);
    let page = browser.get(&page.location().unwrap()).await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(
        page.attr("form", "action").as_deref(),
        Some("https://sp.corp.test/slo")
    );
    assert!(page.attr("input[name=SAMLResponse]", "value").is_some());

    // A disabled one gets neither.
    assert_eq!(call(update(false)).await.0, 200);
    assert_eq!(send(logout_request(SP)).await.status, 400);
    let sso = app.url("/saml/acme/idp/sso");
    let request = authn_request(SP, &sso, SP_ACS);
    let page = browser
        .post_form("/saml/acme/idp/sso", &form(&request))
        .await;
    assert_eq!(page.status, 400);

    pool.close().await;
    db.cleanup().await;
}
