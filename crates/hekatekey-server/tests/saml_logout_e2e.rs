//! SAML single logout: one Service Provider, an OpenID Connect client or an
//! administrator ends a session, and every Service Provider that signed the
//! user in through it is told, by the browser or from server to server.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{Duration, Utc};
use hekatekey_identity::saml::idp::{verify_message_signature, ReceivedRequest};
use hekatekey_identity::saml::logout::{
    parse_logout_request_xml, parse_logout_response_xml, SamlMessage,
};
use hekatekey_identity::saml::xmldsig::extract_public_key_from_pem;
use hekatekey_identity::saml::{encode_redirect_binding, NAMEID_FORMAT_TRANSIENT};
use hekatekey_server::testing::oidc::{
    query_params, register, web_client, Authorize, Browser, Page,
};
use hekatekey_server::testing::saml::{posted, signer, SamlRealm, Sp, ENDPOINT};
use hekatekey_server::testing::tls::{Route, TestHttps};
use serde_json::{json, Value};

macro_rules! realm {
    ($label:expr, $settings:expr) => {
        match SamlRealm::new($label, $settings).await {
            Some(realm) => realm,
            None => return,
        }
    };
    ($label:expr) => {
        realm!($label, json!({}))
    };
}

/// A form with a signed message.
fn form(message: &SamlMessage, sp: &Sp, field: &str) -> Vec<(String, String)> {
    vec![(field.into(), message.post(&sp.key).unwrap())]
}

/// The URL a redirect sends the browser to, with its message.
fn redirected(page: &Page) -> (String, Vec<(String, String)>) {
    assert_eq!(page.status, 303, "{}", page.body);
    let url = page.location().unwrap();
    (url.clone(), query_params(&url))
}

fn param(params: &[(String, String)], name: &str) -> Option<String> {
    params
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}

/// The logout request `page` posts to `sp`: its id.
fn asked(page: &Page, sp: &Sp, name_id: &str) -> String {
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(page.attr("form", "action"), Some(sp.slo()), "{}", page.body);
    let request = parse_logout_request_xml(&posted(page, "SAMLRequest")).unwrap();
    assert_eq!(request.name_id, name_id);
    assert_eq!(request.destination, Some(sp.slo()));
    request.id
}

/// The logout response `page` posts to `sp`: whether it succeeded.
fn answered(page: &Page, sp: &Sp, request: &str) -> bool {
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(page.attr("form", "action"), Some(sp.slo()), "{}", page.body);
    let response = parse_logout_response_xml(&posted(page, "SAMLResponse")).unwrap();
    assert_eq!(response.in_response_to, request);
    response.success
}

/// Settings that let the worker reach `server`.
fn reaching(server: &TestHttps) -> Value {
    json!({ "logout": { "backchannel": {
        "trustedCertificates": [server.ca_pem], "allowedPrivateHosts": ["localhost"]
    } } })
}

#[tokio::test]
async fn a_logout_takes_the_browser_to_every_service_provider() {
    let realm = realm!("saml_slo_chain");
    let app = &realm.app;
    let (a, b, c) = (Sp::new("a"), Sp::new("b"), Sp::new("c"));
    let to = "https://c.test/slo-redirect";
    let by_redirect = json!({
        "saml.force.post.binding": "false", "saml_single_logout_service_url_redirect": to
    });
    realm.client(a.client(json!({}))).await;
    realm.client(b.client(json!({}))).await;
    realm.client(c.client(by_redirect)).await;
    let browser = Browser::new(app);
    let mine = realm.sign_in(&browser, &a).await;
    let at_b = realm.sign_in(&browser, &b).await;
    let at_c = realm
        .sign_in_as(&browser, &c, NAMEID_FORMAT_TRANSIENT)
        .await;

    let index = mine.session_index.unwrap();
    let logout = a.logout_request(app, &mine.name_id, &index);
    let url = logout
        .redirect(&app.url(ENDPOINT), Some("bye"), &a.key)
        .unwrap();
    let page = browser.get(&url).await;
    // The session is over already, and so is the cookie.
    assert!(!realm.signed_in(&browser).await);
    let cookies = page.headers.get_all("set-cookie");
    assert!(cookies.iter().count() > 0);
    // The rest of the way is allowed by the page's policy.
    let policy = page.headers["content-security-policy"].to_str().unwrap();
    for origin in ["https://b.test", "https://c.test", "https://a.test"] {
        assert!(policy.contains(origin), "{policy}");
    }

    let id = asked(&page, &b, &at_b.name_id);
    let response = b.logout_response(app, &id, false);
    let page = browser
        .post_form(ENDPOINT, &form(&response, &b, "SAMLResponse"))
        .await;
    let (url, params) = redirected(&page);
    assert!(url.starts_with(&format!("{to}?SAMLRequest=")), "{url}");
    assert!(param(&params, "Signature").is_some());
    let query = url.split_once('?').unwrap().1;
    let request = param(&params, "SAMLRequest").unwrap();
    let request = ReceivedRequest::Redirect { query }.xml(&request).unwrap();
    let request = parse_logout_request_xml(&request).unwrap();
    assert_eq!(request.name_id, at_c.name_id, "the one it was given");

    // C did not manage: A learns that it is not everywhere.
    let response = c.logout_response(app, &request.id, true);
    let answer = response.redirect(&app.url(ENDPOINT), None, &c.key).unwrap();
    let page = browser.get(&answer).await;
    assert!(!answered(&page, &a, &logout.id));
    let relay = page.attr("input[name=RelayState]", "value");
    assert_eq!(relay.as_deref(), Some("bye"));
    assert!(posted(&page, "SAMLResponse").contains("PartialLogout"));

    // Everyone was told: the worker has nothing left.
    let due = "UPDATE hekatekey_saml_session_participants SET next_attempt_at = now()";
    sqlx::query(due).execute(&realm.pool).await.unwrap();
    let report = app.state.run_logout_worker_once().await.unwrap();
    assert_eq!((report.delivered, report.failures), (0, 0));
    realm.finish().await;
}

#[tokio::test]
async fn a_logout_response_counts_once_and_from_whom_was_asked() {
    let realm = realm!("saml_slo_responses");
    let app = &realm.app;
    let (a, b) = (Sp::new("a"), Sp::new("b"));
    realm.client(a.client(json!({}))).await;
    realm.client(b.client(json!({}))).await;
    let browser = Browser::new(app);
    let mine = realm.sign_in(&browser, &a).await;
    let at_b = realm.sign_in(&browser, &b).await;
    let logout = a.logout_request(app, &mine.name_id, &mine.session_index.unwrap());
    let page = browser
        .post_form(ENDPOINT, &form(&logout, &a, "SAMLRequest"))
        .await;
    let id = asked(&page, &b, &at_b.name_id);

    let send = async |case: &str, sp: &Sp, message: &SamlMessage| {
        let page = browser
            .post_form(ENDPOINT, &form(message, sp, "SAMLResponse"))
            .await;
        assert_eq!(page.status, 400, "{case}: {}", page.body);
        assert!(!page.has("form"), "{case}");
    };
    let mallory = Sp {
        entity_id: b.entity_id.clone(),
        key: signer("mallory"),
    };
    let good = || b.logout_response(app, &id, false);
    send("another key", &mallory, &good()).await;
    send("another issuer", &a, &a.logout_response(app, &id, false)).await;
    let nobody = format!("_{}", uuid::Uuid::new_v4().simple());
    let other = b.logout_response(app, &nobody, false);
    send("another request", &b, &other).await;
    let mut elsewhere = good();
    elsewhere.xml = elsewhere.xml.replace(ENDPOINT, "/elsewhere");
    send("another Destination", &b, &elsewhere).await;
    let mut old = good();
    let year = Utc::now().format("IssueInstant=\"%Y").to_string();
    old.xml = old.xml.replace(&year, "IssueInstant=\"2001");
    send("stale", &b, &old).await;
    let unsigned = vec![("SAMLResponse".to_string(), STANDARD.encode(&good().xml))];
    let page = browser.post_form(ENDPOINT, &unsigned).await;
    assert_eq!(page.status, 400, "unsigned: {}", page.body);
    // The step is no page of this server's to go on from.
    let step = uuid::Uuid::parse_str(id.trim_start_matches('_')).unwrap();
    for url in ["/saml/logout/continue?step=", "/oauth/logout?request="] {
        assert_eq!(browser.get(&format!("{url}{step}")).await.status, 400);
    }

    let response = good();
    let page = browser
        .post_form(ENDPOINT, &form(&response, &b, "SAMLResponse"))
        .await;
    assert!(answered(&page, &a, &logout.id));
    send("the same again", &b, &response).await;
    realm.finish().await;
}

#[tokio::test]
async fn a_logout_request_ends_only_sessions_its_sender_signed_in_to() {
    let realm = realm!("saml_slo_requests");
    let app = &realm.app;
    let (a, b) = (Sp::new("a"), Sp::new("b"));
    let path = realm.client(a.client(json!({}))).await;
    realm.client(b.client(json!({}))).await;
    let browser = Browser::new(app);
    let mine = realm.sign_in(&browser, &a).await;
    let (name, index) = (mine.name_id.clone(), mine.session_index.unwrap());
    let send = async |sp: &Sp, message: &SamlMessage| {
        let url = message.redirect(&app.url(ENDPOINT), None, &sp.key).unwrap();
        browser.get(&url).await
    };

    // Refused, and nothing ends.
    let mallory = Sp {
        entity_id: a.entity_id.clone(),
        key: signer("mallory"),
    };
    let request = a.logout_request(app, &name, &index);
    assert_eq!(send(&mallory, &request).await.status, 400);
    let unsigned = vec![("SAMLRequest".to_string(), STANDARD.encode(&request.xml))];
    let page = browser.post_form(ENDPOINT, &unsigned).await;
    assert_eq!(page.status, 400, "{}", page.body);
    for minutes in [-16, 6] {
        let at = Utc::now() + Duration::minutes(minutes);
        let request = a.logout_request_at(app, &name, &index, at);
        assert_eq!(send(&a, &request).await.status, 400, "{minutes}");
    }
    let mut elsewhere = a.logout_request(app, &name, &index);
    elsewhere.xml = elsewhere.xml.replace(ENDPOINT, "/elsewhere");
    assert_eq!(send(&a, &elsewhere).await.status, 400);
    assert!(realm.signed_in(&browser).await);

    // Answered, and nothing ends: B never signed the user in; nor is a
    // session anyone's to name without its index.
    let request = b.logout_request(app, &name, &index);
    assert!(answered(&send(&b, &request).await, &b, &request.id));
    let request = a.logout_request(app, &name, "_another");
    assert!(answered(&send(&a, &request).await, &a, &request.id));
    assert!(realm.signed_in(&browser).await);
    // The same request does not count twice.
    assert_eq!(send(&a, &request).await.status, 400);

    // Without a signature only the index, known to who signed the user in,
    // ends the session, and only in its browser.
    let off = json!({ "attributes": { "saml.client.signature": "false" } });
    realm.put(&path, off).await;
    let here = Browser::new(app);
    let request = a.logout_request(app, &name, &index);
    let to = app.url(ENDPOINT);
    let unsigned = encode_redirect_binding(&to, &request.xml, None).unwrap();
    assert!(answered(&here.get(&unsigned).await, &a, &request.id));
    assert!(realm.signed_in(&browser).await);
    let on = json!({ "attributes": { "saml.client.signature": "true" } });
    realm.put(&path, on).await;

    // Signed, it needs no browser of the user's: the form of another site
    // brings no cookie.
    let request = a.logout_request(app, &name, &index);
    let page = here
        .post_form(ENDPOINT, &form(&request, &a, "SAMLRequest"))
        .await;
    assert!(answered(&page, &a, &request.id));
    assert!(!realm.signed_in(&browser).await);

    // By the user's own identifier, in their browser, once it is back with
    // its cookie.
    let mine = realm.sign_in(&browser, &a).await;
    let mut request = a.logout_request(app, &mine.name_id, "x");
    let of_session = "<samlp:SessionIndex>x</samlp:SessionIndex>";
    assert!(request.xml.contains(of_session));
    request.xml = request.xml.replace(of_session, "");
    let page = here
        .post_form(ENDPOINT, &form(&request, &a, "SAMLRequest"))
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    assert!(realm.signed_in(&browser).await);
    let page = browser.get(&page.location().unwrap()).await;
    assert!(answered(&page, &a, &request.id));
    assert!(!realm.signed_in(&browser).await);

    // Nowhere to answer: refused before anything ends.
    let none = json!({ "attributes": { "saml_single_logout_service_url_post": "" } });
    let mine = realm.sign_in(&browser, &a).await;
    realm.put(&path, none).await;
    let request = a.logout_request(app, &name, &mine.session_index.unwrap());
    assert_eq!(send(&a, &request).await.status, 400);
    assert!(realm.signed_in(&browser).await);
    realm.finish().await;
}

#[tokio::test]
async fn an_openid_connect_logout_reaches_the_service_providers() {
    let realm = realm!("saml_slo_oidc");
    let app = &realm.app;
    let sp = Sp::new("sp");
    realm.client(sp.client(json!({}))).await;
    let (cb, bye) = (
        "https://app.example.test/cb",
        "https://app.example.test/bye",
    );
    for frames in [false, true] {
        let mut metadata = web_client(cb);
        metadata["post_logout_redirect_uris"] = json!([bye]);
        if frames {
            metadata["frontchannel_logout_uri"] = "https://app.example.test/front".into();
        }
        let (client, _) = register(app, &realm.owner, metadata).await;
        let browser = Browser::new(app);
        let at_sp = realm.sign_in(&browser, &sp).await;
        let request = Authorize::new(&client, cb);
        let mut landing = browser.open(&request.url(&app.base)).await;
        if landing.param("code").is_none() {
            landing = browser.approve(&landing.page()).await;
        }
        assert!(landing.param("code").is_some());

        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", client.as_str()),
                ("post_logout_redirect_uri", bye),
                ("state", "s"),
            ])
            .finish();
        let confirm = browser.get(&format!("/oauth/logout?{query}")).await;
        let mut page = browser
            .submit(&confirm, &[], Some(("decision", "confirm")))
            .await
            .page();
        assert!(!realm.signed_in(&browser).await);
        if frames {
            // The frames load, then their page goes on to the chain.
            let body = page.body.replace("&#x2f;", "/").replace("&#x3d;", "=");
            assert!(body.contains("https://app.example.test/front"), "{body}");
            let at = body.find("/saml/logout/continue?step=").unwrap();
            let step: String = body[at..].chars().take(27 + 36).collect();
            page = browser.get(&step).await;
            assert_eq!(browser.get(&step).await.status, 400, "once");
        }
        let id = asked(&page, &sp, &at_sp.name_id);
        let response = sp.logout_response(app, &id, false);
        let page = browser
            .post_form(ENDPOINT, &form(&response, &sp, "SAMLResponse"))
            .await;
        assert_eq!(redirected(&page).0, format!("{bye}?state=s"));
    }
    realm.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_ends_without_a_browser_is_told_by_the_server() {
    let server = TestHttps::start().await;
    let realm = realm!("saml_slo_backchannel", reaching(&server));
    let app = &realm.app;
    let (soap, posts, front) = (Sp::new("soap"), Sp::new("posts"), Sp::new("front"));
    let url = |path: &str| json!({ "saml_single_logout_service_url_soap": server.url(path) });
    let mut client = soap.client(url("/soap"));
    client["frontchannelLogout"] = false.into();
    realm.client(client).await;
    let mut client = posts.client(json!({
        "saml_single_logout_service_url_post": server.url("/post")
    }));
    client["frontchannelLogout"] = false.into();
    realm.client(client).await;
    realm.client(front.client(url("/front"))).await;

    let answer = |sp: Sp, base: String, good: bool| {
        move |body: &[u8]| {
            let request = std::str::from_utf8(body).unwrap();
            let id = request.split(" ID=\"").nth(1).unwrap();
            let id = id.split('"').next().unwrap();
            let to = if good { id } else { "_another" };
            let response = hekatekey_identity::saml::logout::build_logout_response(
                &sp.entity_id,
                &base,
                to,
                false,
                Utc::now(),
            );
            Route::text(&response.soap(&sp.key).unwrap(), "text/xml")
        }
    };
    server.on("/soap", answer(soap.clone(), app.base.clone(), true));
    server.on("/front", answer(front.clone(), app.base.clone(), true));
    server.set("/post", Route::text("busy", "text/plain").status(503));

    let browser = Browser::new(app);
    let at_soap = realm.sign_in(&browser, &soap).await;
    realm.sign_in(&browser, &posts).await;
    realm.sign_in(&browser, &front).await;
    let worker = || app.state.run_logout_worker_once();
    worker().await.unwrap();
    assert_eq!(server.requests("/soap").len(), 0, "while the session lives");

    // An administrator signs the user out: nobody has a browser to use.
    let logout = format!("/admin/realms/acme/users/{}/logout", realm.owner.user_id);
    assert_eq!(realm.call("POST", &logout, json!({})).await.status, 204);
    let report = worker().await.unwrap();
    assert_eq!((report.delivered, report.failures), (2, 1));
    let (head, body) = server.requests("/soap").remove(0);
    assert!(head.to_ascii_lowercase().contains("soapaction:"), "{head}");
    let body = String::from_utf8(body).unwrap();
    let start = body.find("<samlp:LogoutRequest").unwrap();
    let end = body.find("</soap:Body>").unwrap();
    let request = parse_logout_request_xml(&body[start..end]).unwrap();
    assert_eq!(request.name_id, at_soap.name_id);
    assert_eq!(request.session_indexes, [at_soap.session_index.unwrap()]);
    // Signed by the realm's key.
    let key = realm.descriptor().await.x509_certs_pem.remove(0);
    let key = extract_public_key_from_pem(&key).unwrap();
    let signed = STANDARD.encode(&body[start..end]);
    let received = ReceivedRequest::Post {
        saml_request: &signed,
    };
    verify_message_signature(received, "SAMLRequest", &key).unwrap();

    // The one that was busy is told again, later.
    worker().await.unwrap();
    assert_eq!(server.requests("/post").len(), 1);
    let due = async || {
        sqlx::query("UPDATE hekatekey_saml_session_participants SET next_attempt_at = now()")
            .execute(&realm.pool)
            .await
            .unwrap();
    };
    due().await;
    server.set("/post", Route::text("", "text/plain").status(302));
    assert_eq!(worker().await.unwrap().delivered, 1);
    let (_, body) = server.requests("/post").remove(1);
    let fields: Vec<(String, String)> = form_urlencoded::parse(&body).into_owned().collect();
    let request = STANDARD.decode(param(&fields, "SAMLRequest").unwrap());
    parse_logout_request_xml(&String::from_utf8(request.unwrap()).unwrap()).unwrap();

    // An answer to another request does not count, and is not asked for
    // again.
    server.on("/soap", answer(soap.clone(), app.base.clone(), false));
    let browser = Browser::new(app);
    let mine = realm.sign_in(&browser, &soap).await;
    let at_front = realm.sign_in(&browser, &front).await;
    let logout = soap.logout_request(app, &mine.name_id, &mine.session_index.unwrap());
    // SOAP's own logout request needs a POST or redirect URL to answer at.
    let page = browser
        .post_form(ENDPOINT, &form(&logout, &soap, "SAMLRequest"))
        .await;
    // The browser is on its way to the other one, and gives up. The worker
    // waits for it, then does it.
    asked(&page, &front, &at_front.name_id);
    worker().await.unwrap();
    assert_eq!(server.requests("/front").len(), 1, "from before");
    assert_eq!(server.requests("/soap").len(), 1, "it asked itself");

    let browser = Browser::new(app);
    realm.sign_in(&browser, &soap).await;
    browser.post_form("/auth/logout", &[]).await;
    let report = worker().await.unwrap();
    assert_eq!((report.delivered, report.failures), (0, 1));
    due().await;
    worker().await.unwrap();
    assert_eq!(server.requests("/soap").len(), 2);
    realm.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_that_does_not_arrive_is_replaced_by_the_server() {
    let server = TestHttps::start().await;
    let realm = realm!("saml_slo_abandoned", reaching(&server));
    let app = &realm.app;
    let sps = [Sp::new("a"), Sp::new("b"), Sp::new("c")];
    server.set("/front", Route::text("no", "text/plain").status(500));
    for sp in &sps {
        let soap = json!({ "saml_single_logout_service_url_soap": server.url("/front") });
        realm.client(sp.client(soap)).await;
    }
    let browser = Browser::new(app);
    let mine = realm.sign_in(&browser, &sps[0]).await;
    let next = realm.sign_in(&browser, &sps[1]).await;
    realm.sign_in(&browser, &sps[2]).await;
    let logout = sps[0].logout_request(app, &mine.name_id, &mine.session_index.unwrap());
    let page = browser
        .post_form(ENDPOINT, &form(&logout, &sps[0], "SAMLRequest"))
        .await;
    asked(&page, &sps[1], &next.name_id);
    let worker = || app.state.run_logout_worker_once();
    worker().await.unwrap();
    assert_eq!(server.requests("/front").len(), 0, "the browser has time");
    sqlx::query("UPDATE hekatekey_saml_session_participants SET next_attempt_at = now()")
        .execute(&realm.pool)
        .await
        .unwrap();
    worker().await.unwrap();
    let told = server.requests("/front");
    assert_eq!(told.len(), 1, "the one the browser never reached");
    realm.finish().await;
}
