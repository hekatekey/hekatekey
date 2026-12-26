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
    parse_logout_request_xml, parse_logout_response_xml, LogoutStatus, SamlMessage,
};
use hekatekey_identity::saml::xmldsig::extract_public_key_from_pem;
use hekatekey_identity::saml::{
    encode_redirect_binding, ValidatedSamlAssertion, NAMEID_FORMAT_TRANSIENT,
    NAMEID_FORMAT_UNSPECIFIED,
};
use hekatekey_server::testing::oidc::{
    query_params, register, web_client, Authorize, Browser, Page, PASSWORD,
};
use hekatekey_server::testing::saml::{posted, signer, SamlRealm, Sp, ENDPOINT};
use hekatekey_server::testing::scim::{provision, send};
use hekatekey_server::testing::tls::{Route, TestHttps};
use hekatekey_server::HekatekeyState;
use serde_json::json;

macro_rules! realm {
    ($label:expr, $server:expr) => {
        match SamlRealm::reaching($label, $server).await {
            Some(realm) => realm,
            None => return,
        }
    };
    ($label:expr) => {
        realm!($label, None)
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

/// `page` tells `sp` that its session stays open.
fn denied(page: &Page, sp: &Sp, request: &str) {
    assert!(!answered(page, sp, request));
    let answer = posted(page, "SAMLResponse");
    assert!(answer.contains("status:RequestDenied"), "{answer}");
}

/// Make every logout request due.
async fn due(realm: &SamlRealm) {
    sqlx::query("UPDATE hekatekey_saml_session_participants SET next_attempt_at = now()")
        .execute(&realm.pool)
        .await
        .unwrap();
}

/// `sp`'s client, told by POST at `path` of `server` when nobody has a
/// browser.
fn told_at(sp: &Sp, server: &TestHttps, path: &str) -> serde_json::Value {
    server.set(path, Route::text("", "text/plain"));
    sp.client(json!({ "saml_single_logout_service_url_post": server.url(path) }))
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

    // Nothing ends, and the answer says so: B never signed the user in; nor
    // is a session anyone's to name without its index.
    let request = b.logout_request(app, &name, &index);
    denied(&send(&b, &request).await, &b, &request.id);
    let request = a.logout_request(app, &name, "_another");
    denied(&send(&a, &request).await, &a, &request.id);
    assert!(realm.signed_in(&browser).await);
    // From another browser it is known by the name alone.
    let nameless = |index: &str| {
        let mut request = a.logout_request(app, &name, "x");
        let element = "<samlp:SessionIndex>x</samlp:SessionIndex>";
        assert!(request.xml.contains(element));
        request.xml = request.xml.replace(element, index);
        request
    };
    let away = nameless("");
    let url = away.redirect(&app.url(ENDPOINT), None, &a.key).unwrap();
    denied(&Browser::new(app).get(&url).await, &a, &away.id);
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
    denied(&here.get(&unsigned).await, &a, &request.id);
    assert!(realm.signed_in(&browser).await);
    let unnamed = nameless("");
    let unsigned = encode_redirect_binding(&to, &unnamed.xml, None).unwrap();
    denied(&browser.get(&unsigned).await, &a, &unnamed.id);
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
    // Over is over, however often it is asked for.
    let request = a.logout_request(app, &name, &index);
    assert!(answered(&send(&a, &request).await, &a, &request.id));
    let request = nameless("");
    assert!(answered(&send(&a, &request).await, &a, &request.id));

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
    let realm = realm!("saml_slo_backchannel", Some(&server));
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
                LogoutStatus::Success,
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

    provision(app, &realm.owner, "leaver", None).await;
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
    due(&realm).await;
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
    due(&realm).await;
    assert_eq!(worker().await.unwrap().delivered, 1);
    assert_eq!(
        server.requests("/front").len(),
        2,
        "the browser never came back"
    );
    assert_eq!(server.requests("/soap").len(), 1);

    let browser = Browser::new(app);
    realm.sign_in(&browser, &soap).await;
    browser.post_form("/auth/logout", &[]).await;
    let report = worker().await.unwrap();
    assert_eq!((report.delivered, report.failures), (0, 1));
    due(&realm).await;
    worker().await.unwrap();
    assert_eq!(server.requests("/soap").len(), 2);

    // A session deleted with its account has ended too.
    server.on("/soap", answer(soap.clone(), app.base.clone(), true));
    let browser = Browser::new(app);
    let (id, xml) = soap.authn(app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let login = browser.open(&soap.redirect(app, &xml, None)).await;
    let page = browser
        .login(&login.page(), "leaver", PASSWORD)
        .await
        .page();
    realm.assertion(&page, &soap, Some(&id)).await;
    let gone = "DELETE FROM hekatekey_users WHERE user_id IN \
                (SELECT user_id FROM hekatekey_scim_users WHERE user_name = 'leaver')";
    let gone = sqlx::query(gone).execute(&realm.pool).await.unwrap();
    assert_eq!(gone.rows_affected(), 1);
    assert_eq!(worker().await.unwrap().delivered, 1);
    let (_, body) = server.requests("/soap").remove(2);
    assert!(String::from_utf8(body).unwrap().contains(">leaver<"));
    realm.finish().await;
}

/// Sign in at `sp` again, by password whatever the browser has.
async fn sign_in_anew(realm: &SamlRealm, browser: &Browser, sp: &Sp) -> ValidatedSamlAssertion {
    let (id, xml) = sp.authn(&realm.app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let xml = xml.replace(
        "<samlp:AuthnRequest ",
        "<samlp:AuthnRequest ForceAuthn=\"true\" ",
    );
    let login = browser.open(&sp.redirect(&realm.app, &xml, None)).await;
    let login = login.page();
    assert!(login.has("input[name=password]"), "{}", login.body);
    let page = browser.login(&login, &realm.owner.email, PASSWORD).await;
    realm.assertion(&page.page(), sp, Some(&id)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_in_again_is_no_logout() {
    let server = TestHttps::start().await;
    let realm = realm!("saml_slo_again", Some(&server));
    let app = &realm.app;
    let (a, b) = (Sp::new("a"), Sp::new("b"));
    realm.client(told_at(&a, &server, "/a")).await;
    realm.client(told_at(&b, &server, "/b")).await;
    let worker = async || {
        due(&realm).await;
        let report = app.state.run_logout_worker_once().await.unwrap();
        (report.delivered, report.failures)
    };
    let browser = Browser::new(app);
    let at_a = realm.sign_in(&browser, &a).await.session_index.unwrap();
    let at_b = realm.sign_in(&browser, &b).await.session_index.unwrap();
    assert_ne!(at_a, at_b, "an index is one Service Provider's own");

    // By another Service Provider, then by the same one.
    let again = sign_in_anew(&realm, &browser, &b).await.session_index;
    assert_ne!(again, Some(at_b));
    assert_eq!(worker().await, (0, 0));
    sign_in_anew(&realm, &browser, &b).await;
    assert_eq!(worker().await, (0, 0));

    // A still knows the session as it did, and ends it for both.
    let logout = a.logout_request(app, &realm.owner.email, &at_a);
    let page = Browser::new(app)
        .post_form(ENDPOINT, &form(&logout, &a, "SAMLRequest"))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(page.attr("form", "action"), Some(server.url("/b")));
    assert!(!realm.signed_in(&browser).await);

    // Somebody else in the same browser: the first one is signed out.
    let browser = Browser::new(app);
    realm.sign_in(&browser, &a).await;
    provision(app, &realm.owner, "grace", None).await;
    let (id, xml) = b.authn(app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let xml = xml.replace(
        "<samlp:AuthnRequest ",
        "<samlp:AuthnRequest ForceAuthn=\"true\" ",
    );
    let login = browser.open(&b.redirect(app, &xml, None)).await.page();
    let page = browser.login(&login, "grace", PASSWORD).await.page();
    let theirs = realm.assertion(&page, &b, Some(&id)).await;
    assert_eq!(theirs.name_id, "grace");
    let before = server.requests("/a").len();
    worker().await;
    assert_eq!(server.requests("/a").len(), before + 1);
    realm.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_to_another_realm_is_no_logout() {
    let server = TestHttps::start().await;
    let realm = realm!("saml_slo_realms", Some(&server));
    let app = &realm.app;
    let (a, b) = (Sp::new("a"), Sp::new("b"));
    realm.client(told_at(&a, &server, "/a")).await;
    // The same person has another organization, with a client of its own.
    let api = &realm.owner.api;
    let beta = send(
        api.post(app.url("/organizations"))
            .json(&json!({ "name": "Beta" })),
    )
    .await;
    assert_eq!(beta.status, 201, "{}", beta.text);
    let slug = app.url("/organizations/current/slug");
    let named = send(api.put(slug).json(&json!({ "slug": "beta" }))).await;
    assert_eq!(named.status, 200, "{}", named.text);
    let client = json!({
        "entityId": b.entity_id, "acsUrl": b.acs(), "signResponse": true,
        "signAssertion": true, "enabled": true,
    });
    let clients = app.url("/organizations/current/saml/clients");
    let created = send(api.post(clients).json(&client)).await;
    assert_eq!(created.status, 201, "{}", created.text);

    let browser = Browser::new(app);
    realm.sign_in(&browser, &a).await;
    let sso = "/saml/beta/idp/sso";
    let (_, xml) = b.authn(app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let xml = xml.replace(ENDPOINT, sso);
    let url = encode_redirect_binding(&app.url(sso), &xml, None).unwrap();
    let mut page = browser.open(&url).await.page();
    if page.has("input[name=password]") {
        let landing = browser.login(&page, &realm.owner.email, PASSWORD).await;
        page = landing.page();
    }
    assert_eq!(page.attr("form", "action"), Some(b.acs()), "{}", page.body);

    due(&realm).await;
    let report = app.state.run_logout_worker_once().await.unwrap();
    assert_eq!((report.delivered, report.failures), (0, 0));
    assert_eq!(server.requests("/a").len(), 0);
    realm.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn service_providers_are_told_without_a_global_issuer() {
    let server = TestHttps::start().await;
    let realm = realm!("saml_slo_public_url", Some(&server));
    let app = &realm.app;
    let sp = Sp::new("sp");
    let client = told_at(&sp, &server, "/sp");
    let api = &realm.owner.api;
    let native = json!({
        "entityId": sp.entity_id, "acsUrl": sp.acs(), "signResponse": true,
        "sloUrl": client["attributes"]["saml_single_logout_service_url_post"],
        "signAssertion": true, "enabled": true,
    });
    let clients = app.url("/organizations/current/saml/clients");
    let created = send(api.post(clients).json(&native)).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let browser = Browser::new(app);
    let sso = "/saml/acme/idp/sso";
    let (_, xml) = sp.authn(app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let url = encode_redirect_binding(&app.url(sso), &xml.replace(ENDPOINT, sso), None).unwrap();
    let login = browser.open(&url).await.page();
    let landing = browser.login(&login, &realm.owner.email, PASSWORD).await;
    let page = landing.page();
    assert_eq!(page.attr("form", "action"), Some(sp.acs()), "{}", page.body);
    let settings = json!({ "issuer": null, "publicUrl": null });
    let settings = hekatekey_server::testing::merged_settings(&app.base, &settings);
    hekatekey_server::testing::store_settings(&realm.pool, &settings).await;
    app.state.reload_settings().await.unwrap();
    let settings = app
        .state
        .settings()
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));
    assert!(settings.global().issuer.is_none());

    browser.post_form("/auth/logout", &[]).await;
    let report = app.state.run_logout_worker_once().await.unwrap();
    assert_eq!((report.delivered, report.failures), (1, 0));
    assert_eq!(server.requests("/sp").len(), 1);
    realm.finish().await;
}

/// Somebody signed out while the server could not sign is signed out, and
/// the Service Providers are told once it can.
#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_server_tells_the_service_providers_later() {
    let server = TestHttps::start().await;
    let realm = realm!("saml_slo_sealed", Some(&server));
    let app = &realm.app;
    let sp = Sp::new("sp");
    realm.client(told_at(&sp, &server, "/sp")).await;
    // Another process over the same storage, still without its key.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sealed_base = format!("http://{}", listener.local_addr().unwrap());
    let sealed = HekatekeyState::with_storage(hekatekey_postgres::storage(realm.pool.clone()));
    let sealed = hekatekey_server::testing::serve(sealed, listener, sealed_base);

    // A Service Provider that asks is not answered, and nothing ends.
    let browser = Browser::new(app);
    let mine = realm.sign_in(&browser, &sp).await;
    let request = sp.logout_request(app, &mine.name_id, &mine.session_index.unwrap());
    let url = request.redirect(&app.url(ENDPOINT), None, &sp.key).unwrap();
    let page = browser.get(&url.replace(&app.base, &sealed.base)).await;
    assert_eq!(page.status, 503, "{}", page.body);
    assert!(realm.signed_in(&browser).await);
    // It can ask again.
    let page = browser.get(&url).await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(page.attr("form", "action"), Some(server.url("/sp")));
    let response = parse_logout_response_xml(&posted(&page, "SAMLResponse")).unwrap();
    assert!(response.success);

    // The user can leave all the same.
    let mut browser = Browser::new(app);
    realm.sign_in(&browser, &sp).await;
    browser.base = sealed.base.clone();
    let confirm = browser.get("/oauth/logout").await;
    let done = browser
        .submit(&confirm, &[], Some(("decision", "confirm")))
        .await
        .page();
    assert_eq!(done.status, 200, "{}", done.body);
    assert!(!done.has("input[name=SAMLRequest]"), "{}", done.body);
    assert!(!realm.signed_in(&browser).await);
    let sealed_pass = sealed.state.run_logout_worker_once().await.unwrap();
    assert_eq!((sealed_pass.delivered, sealed_pass.failures), (0, 0));
    let report = app.state.run_logout_worker_once().await.unwrap();
    assert_eq!((report.delivered, report.failures), (1, 0));
    assert_eq!(server.requests("/sp").len(), 1);
    realm.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_that_does_not_arrive_is_replaced_by_the_server() {
    let server = TestHttps::start().await;
    let realm = realm!("saml_slo_abandoned", Some(&server));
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
    due(&realm).await;
    worker().await.unwrap();
    // Being sent there is not being told: only B's own answer would be.
    let told = server.requests("/front");
    assert_eq!(told.len(), 2, "both the browser never came back from");
    realm.finish().await;
}

/// An error in storage ends nothing, and is not a logout.
#[tokio::test]
async fn a_session_that_could_not_be_ended_is_not_reported_ended() {
    let realm = realm!("saml_slo_error");
    let app = &realm.app;
    let sp = Sp::new("sp");
    realm.client(sp.client(json!({}))).await;
    let browser = Browser::new(app);
    let mine = realm.sign_in(&browser, &sp).await;
    let index = mine.session_index.unwrap();
    let ask = async || {
        let request = sp.logout_request(app, &mine.name_id, &index);
        let url = request.redirect(&app.url(ENDPOINT), None, &sp.key).unwrap();
        (browser.get(&url).await, request.id)
    };
    sqlx::raw_sql(
        "CREATE FUNCTION no_logout() RETURNS trigger LANGUAGE plpgsql \
         AS $$ BEGIN RAISE EXCEPTION 'read only'; END $$; \
         CREATE TRIGGER no_logout BEFORE UPDATE OF revoked_at ON hekatekey_sessions \
         FOR EACH ROW EXECUTE FUNCTION no_logout()",
    )
    .execute(&realm.pool)
    .await
    .unwrap();
    let (page, _) = ask().await;
    assert_eq!(page.status, 500, "{}", page.body);
    assert!(!page.has("input[name=SAMLResponse]"));
    let confirm = browser.get("/oauth/logout").await;
    let page = browser
        .submit(&confirm, &[], Some(("decision", "confirm")))
        .await
        .page();
    assert_eq!(page.status, 500, "{}", page.body);
    assert!(realm.signed_in(&browser).await);

    sqlx::raw_sql("DROP TRIGGER no_logout ON hekatekey_sessions")
        .execute(&realm.pool)
        .await
        .unwrap();
    let (page, id) = ask().await;
    assert!(answered(&page, &sp, &id));
    assert!(!realm.signed_in(&browser).await);
    realm.finish().await;
}

#[tokio::test]
async fn a_redirect_only_client_is_not_counted_as_told() {
    let realm = realm!("saml_slo_redirect_only");
    let app = &realm.app;
    let (sp, silent) = (Sp::new("sp"), Sp::new("silent"));
    let client = |sp: &Sp, redirect: &str| {
        sp.client(json!({
            "saml_single_logout_service_url_post": "",
            "saml_single_logout_service_url_redirect": redirect,
        }))
    };
    realm.client(client(&sp, "https://sp.test/slo")).await;
    realm.client(client(&silent, "")).await;
    let browser = Browser::new(app);
    realm.sign_in(&browser, &sp).await;
    realm.sign_in(&browser, &silent).await;
    browser.post_form("/auth/logout", &[]).await;
    let report = app.state.run_logout_worker_once().await.unwrap();
    assert_eq!((report.delivered, report.failures), (0, 1));
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT last_error FROM hekatekey_saml_session_participants WHERE last_error IS NOT NULL",
    )
    .fetch_all(&realm.pool)
    .await
    .unwrap();
    assert_eq!(reasons.len(), 1);
    assert!(reasons[0].contains("redirect"), "{reasons:?}");
    realm.finish().await;
}

/// A session past its idle limit signs nobody in, but the Service Providers
/// it signed the user in to still belong to it.
#[tokio::test(flavor = "multi_thread")]
async fn an_idle_session_still_reaches_its_service_providers() {
    let server = TestHttps::start().await;
    let realm = realm!("saml_slo_idle", Some(&server));
    let app = &realm.app;
    let (a, b) = (Sp::new("a"), Sp::new("b"));
    realm.client(told_at(&a, &server, "/a")).await;
    realm.client(told_at(&b, &server, "/b")).await;
    let idle = async || {
        sqlx::query("UPDATE hekatekey_sessions SET idle_expires_at = now() - interval '1 second'")
            .execute(&realm.pool)
            .await
            .unwrap();
    };

    // Asked by one of them, the other is told.
    let browser = Browser::new(app);
    let at_a = realm.sign_in(&browser, &a).await.session_index.unwrap();
    realm.sign_in(&browser, &b).await;
    idle().await;
    assert!(!realm.signed_in(&browser).await);
    due(&realm).await;
    let report = app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(report.delivered, 0, "running out is no logout");
    let logout = a.logout_request(app, &realm.owner.email, &at_a);
    let page = Browser::new(app)
        .post_form(ENDPOINT, &form(&logout, &a, "SAMLRequest"))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(page.attr("form", "action"), Some(server.url("/b")));

    // Asked by the user.
    let browser = Browser::new(app);
    realm.sign_in(&browser, &a).await;
    idle().await;
    let confirm = browser.get("/oauth/logout").await;
    let page = browser.submit(&confirm, &[], Some(("decision", "confirm")));
    let page = page.await.page();
    assert_eq!(page.attr("form", "action"), Some(server.url("/a")));

    // Signing in again takes its place.
    let browser = Browser::new(app);
    let at_a = realm.sign_in(&browser, &a).await.session_index.unwrap();
    idle().await;
    sign_in_anew(&realm, &browser, &b).await;
    assert!(realm.signed_in(&browser).await);
    let logout = a.logout_request(app, &realm.owner.email, &at_a);
    let page = Browser::new(app)
        .post_form(ENDPOINT, &form(&logout, &a, "SAMLRequest"))
        .await;
    assert_eq!(page.attr("form", "action"), Some(server.url("/b")));
    assert!(!realm.signed_in(&browser).await);
    realm.finish().await;
}
