//! Outbound connections as the operator configures them: private
//! certificate authorities, private destinations and proxies, against local
//! TLS servers whose CA is generated per test. The binary's side
//! (`[outbound]` in `hekatekey.toml`, PostgreSQL) is in
//! `crates/hekatekey/tests/cli.rs`.

use hekatekey_server::testing;

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use hekatekey_identity::jose::{test_rsa_pkcs8, JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::mailer::{EmailMessage, Mailer};
use hekatekey_identity::ssrf::PrivateHosts;
use hekatekey_identity::storage::SettingsScope;
use hekatekey_server::clients::fetch::{FetchError, FetchLimits, Fetcher, SafeFetcher};
use hekatekey_server::outbound::{Outbound, OutboundConfig, ProxyMappings};
use hekatekey_server::settings::GlobalSettings;
use hekatekey_server::smtp::{parse_sender, SmtpConfig, SmtpMailer, SmtpTls};
use serde_json::{json, Value};
use testing::oidc::{make_operator, signup};
use testing::smtp::{Relay, SmtpRelay};
use testing::tls::{outbound, Route, TestHttps, TestProxy};
use testing::{database, spawn, spawn_with_outbound, Stored as _};

async fn get(outbound: Arc<Outbound>, url: &str) -> Result<u16, FetchError> {
    let limits = FetchLimits {
        max_bytes: 4096,
        timeout: Duration::from_secs(10),
    };
    SafeFetcher::new(outbound)
        .get(url, limits)
        .await
        .map(|response| response.status)
}

fn configured(ca_der: &[u8], private_hosts: &[&str], proxies: &[String]) -> Arc<Outbound> {
    let config = OutboundConfig {
        trusted_cas: vec![ca_der.to_vec().into()],
        private_hosts: PrivateHosts::parse(private_hosts).unwrap(),
        proxies: ProxyMappings::parse(proxies).unwrap(),
        allow_plaintext_ldap: false,
    };
    Arc::new(Outbound::new(config).unwrap())
}

#[tokio::test]
async fn a_private_ca_and_a_private_host_are_two_separate_decisions() {
    let server = TestHttps::start().await;
    server.set("/", Route::json(&json!({})));
    let url = server.url("/");
    let stranger = TestHttps::start().await;

    assert_eq!(
        get(outbound(&server.ca_der, &["localhost"]), &url).await,
        Ok(200)
    );
    // The address allowed, the certificate authority not trusted.
    assert_eq!(
        get(outbound(&stranger.ca_der, &["localhost"]), &url).await,
        Err(FetchError::Connect)
    );
    // Trusted, but not allowed: by default, or because the entries name
    // something else.
    for entries in [&[][..], &["idp.corp", "10.0.0.0/8", "169.254.169.254"]] {
        let refusing = outbound(&server.ca_der, entries);
        assert_eq!(
            get(refusing.clone(), &url).await,
            Err(FetchError::ForbiddenAddress)
        );
        assert!(refusing.check(&url).await.is_err());
    }
    // Allowed by network, whatever the name.
    let by_network = outbound(&server.ca_der, &["127.0.0.0/8", "::1"]);
    assert_eq!(get(by_network.clone(), &url).await, Ok(200));
    assert!(by_network.check(&url).await.is_ok());
    assert_eq!(server.hits("/"), 2);
}

#[tokio::test]
async fn no_broad_entry_opens_the_metadata_address() {
    let open = outbound(
        &TestHttps::start().await.ca_der,
        &["0.0.0.0/0", "::/0", "localhost"],
    );
    for url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[fe80::1]/",
        "https://0.0.0.0/",
    ] {
        assert_eq!(
            get(open.clone(), url).await,
            Err(FetchError::ForbiddenAddress),
            "{url}"
        );
    }
}

#[tokio::test]
async fn a_proxy_serves_the_hosts_mapped_to_it() {
    // A public-looking name only the proxy can resolve.
    let partner = TestHttps::start_for(&["idp.partner.test"], false).await;
    partner.set("/", Route::json(&json!({})));
    let proxy = TestProxy::start(Some(partner.port)).await;
    let mappings = [
        r"localhost;NO_PROXY".to_string(),
        format!(".*;http://hekate:p%40ss@127.0.0.1:{}", proxy.port),
    ];
    let through = configured(&partner.ca_der, &[], &mappings);
    assert_eq!(get(through, "https://idp.partner.test/").await, Ok(200));
    let heads = proxy.heads();
    assert_eq!(heads.len(), 1);
    assert!(
        heads[0].starts_with("CONNECT idp.partner.test:443 "),
        "{}",
        heads[0]
    );
    // `hekate:p@ss`, decoded from the URL.
    assert!(
        heads[0].contains("Basic aGVrYXRlOnBAc3M=\r\n"),
        "{}",
        heads[0]
    );
    // The certificate is still checked end to end, inside the tunnel.
    let stranger = TestHttps::start().await;
    let untrusting = configured(&stranger.ca_der, &[], &mappings);
    assert_eq!(
        get(untrusting, "https://idp.partner.test/").await,
        Err(FetchError::Connect)
    );

    // NO_PROXY: direct, and so under the address check.
    let local = TestHttps::start().await;
    local.set("/", Route::json(&json!({})));
    let before = proxy.heads().len();
    let rooted = format!("https://localhost.:{}/", local.port);
    assert_eq!(
        get(configured(&local.ca_der, &[], &mappings), &rooted).await,
        Err(FetchError::ForbiddenAddress)
    );
    assert_eq!(
        get(
            configured(&local.ca_der, &["localhost"], &mappings),
            &local.url("/")
        )
        .await,
        Ok(200)
    );
    assert_eq!(
        get(configured(&local.ca_der, &[], &mappings), &local.url("/")).await,
        Err(FetchError::ForbiddenAddress)
    );
    assert_eq!(proxy.heads().len(), before);
}

/// The proxy, on the operator's own network, needs no entry; a URL another
/// party chose gains nothing from the proxy being there.
#[tokio::test]
async fn a_proxy_is_no_way_around_the_address_check() {
    let server = TestHttps::start_for(&["localhost", "idp.corp.internal"], false).await;
    server.set("/", Route::json(&json!({})));
    let proxy = TestProxy::start(Some(server.port)).await;
    let mappings = [format!(".*;http://127.0.0.1:{}", proxy.port)];
    let closed = configured(&server.ca_der, &[], &mappings);
    for url in [
        "https://127.0.0.1/",
        "https://10.0.0.1/",
        "https://169.254.169.254/",
        "https://localhost/",
        "https://metadata.google.internal/",
        "https://idp.corp.internal/",
        "https://intranet/",
    ] {
        assert_eq!(
            get(closed.clone(), url).await,
            Err(FetchError::ForbiddenAddress),
            "{url}"
        );
        assert!(closed.check(url).await.is_err(), "{url}");
    }
    // The proxy's own address, asked for directly.
    let own = format!("https://127.0.0.1:{}/", proxy.port);
    assert_eq!(
        get(closed.clone(), &own).await,
        Err(FetchError::ForbiddenAddress)
    );
    assert!(proxy.heads().is_empty(), "nothing reached the proxy");

    let open = configured(
        &server.ca_der,
        &["localhost", "idp.corp.internal"],
        &mappings,
    );
    for url in ["https://localhost/", "https://idp.corp.internal/"] {
        assert_eq!(get(open.clone(), url).await, Ok(200), "{url}");
    }
    assert_eq!(proxy.heads().len(), 2);
}

/// `private_key_jwt` with a `jwks_uri` on the private network: rejected at
/// registration time unless the operator allows that private host, while cloud
/// metadata endpoints remain rejected even when a private host is allowed.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_jwks_uri_works_only_when_the_operator_allows_it() {
    const ISSUER: &str = "https://issuer.example.test";
    for (label, private_hosts, allowed) in [
        ("outbound_jwks_ok", vec!["localhost"], true),
        ("outbound_jwks_no", vec!["other.corp"], false),
    ] {
        let Some(db) = database(label).await else {
            return;
        };
        let web = TestHttps::start().await;
        let key = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &test_rsa_pkcs8()).unwrap();
        web.set(
            "/jwks",
            Route::json(&json!({"keys": [key.public_jwk("k1").unwrap()]})),
        );
        let app = spawn_with_outbound(
            &db,
            json!({ "issuer": ISSUER }),
            outbound(&web.ca_der, &private_hosts),
        )
        .await;
        let owner = reqwest::Client::builder()
            .cookie_store(true)
            .build()
            .unwrap();
        let me: Value = owner
            .post(app.url("/auth/signup"))
            .json(&json!({ "email": "ada@example.com",
                "password": "correct horse battery staple", "organizationName": "Acme" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let org = me["organization"]["organizationId"].as_str().unwrap();
        let register_resp = owner
            .post(app.url(&format!("/admin/organizations/{org}/clients")))
            .json(&json!({
                "grant_types": ["client_credentials"], "response_types": [],
                "scope": "reports:read", "token_endpoint_auth_method": "private_key_jwt",
                "jwks_uri": web.url("/jwks"),
            }))
            .send()
            .await
            .unwrap();
        let reg_status = register_resp.status().as_u16();
        let created: Value = register_resp.json().await.unwrap();
        if !allowed {
            assert_eq!(reg_status, 400, "{label}: {created}");
            assert_eq!(created["error"], "invalid_client_metadata", "{created}");
            assert_eq!(web.hits("/jwks"), 0);
            db.cleanup().await;
            continue;
        }
        assert_eq!(reg_status, 201, "{label}: {created}");
        let client_id = created["clientId"].as_str().expect("a client");
        let now = Utc::now().timestamp();
        let assertion = key
            .sign(
                &json!({"alg": "RS256", "kid": "k1", "typ": "JWT"}),
                &json!({"iss": client_id, "sub": client_id, "aud": ISSUER, "iat": now,
                        "exp": now + 60, "jti": uuid::Uuid::new_v4().to_string()}),
            )
            .unwrap();
        let response = reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .form(&[
                ("grant_type", "client_credentials"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &assertion),
            ])
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = response.text().await.unwrap();
        assert_eq!(status, 200, "{label}: {body}");
        assert_eq!(web.hits("/jwks"), 1);

        // Cloud metadata endpoints stay blocked even when `localhost` is allowed.
        for metadata_url in [
            "https://169.254.169.254/latest/meta-data/",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://168.63.129.16/metadata",
        ] {
            let blocked = owner
                .post(app.url(&format!("/admin/organizations/{org}/clients")))
                .json(&json!({
                    "grant_types": ["client_credentials"], "response_types": [],
                    "scope": "reports:read", "token_endpoint_auth_method": "private_key_jwt",
                    "jwks_uri": metadata_url,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                blocked.status().as_u16(),
                400,
                "metadata URL {metadata_url} must always be rejected"
            );
        }
        db.cleanup().await;
    }
}

/// Nothing a running server stores widens what it reaches: the settings
/// have no such field, and refuse one that tries.
#[test]
fn the_stored_settings_cannot_widen_what_is_reached() {
    for document in [
        json!({"outbound": {"allowed_private_hosts": ["localhost"]}}),
        json!({"ssf": {"push": {"allowedPrivateHosts": ["localhost"]}}}),
        json!({"logout": {"backchannel": {"allowedPrivateHosts": ["localhost"]}}}),
        json!({"ciba": {"notification": {"trustedCertificates": []}}}),
    ] {
        let error = serde_json::from_value::<GlobalSettings>(document).unwrap_err();
        assert!(error.to_string().contains("unknown field"), "{error}");
    }
}

/// A document another version stored, with fields this one does not know:
/// the server keeps answering, and only what is submitted is refused.
#[tokio::test(flavor = "multi_thread")]
async fn stored_settings_of_another_version_do_not_stop_the_server() {
    let Some(db) = database("settings_unknown").await else {
        return;
    };
    let app = spawn(&db, json!({"sessionTtlHours": 5})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    make_operator(&app, &user).await;
    let settings = app.url("/admin/settings");
    let of_organization = app.url(&format!("/admin/organizations/{}/settings", user.org));
    let get = |url: String| {
        let api = user.api.clone();
        async move {
            let response = api.get(url).send().await.unwrap();
            let status = response.status().as_u16();
            (status, response.json::<Value>().await.unwrap_or_default())
        }
    };

    let stored = db.storage().settings;
    let global = stored.get(SettingsScope::Global).await.unwrap();
    let mut later = global.unwrap().document;
    later["later"] = json!(1);
    later["logout"] = json!({ "backchannel": {
        "maxAttempts": 3, "allowedPrivateHosts": ["rp.corp"]
    } });
    let put = async |scope, document| {
        stored.put(scope, &document, None).await.unwrap();
    };
    put(SettingsScope::Global, later).await;
    let own = SettingsScope::Organization(user.org.parse().unwrap());
    put(own, json!({ "accessTokenTtlSeconds": 120, "later": {} })).await;
    app.state.reload_settings().await.unwrap();

    let (status, view) = get(settings.clone()).await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["settings"]["sessionTtlHours"], 5);
    assert_eq!(view["settings"]["logout"]["backchannel"]["maxAttempts"], 3);
    let (status, view) = get(of_organization.clone()).await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["overrides"]["accessTokenTtlSeconds"], 120);

    // Changing the theme submits the theme only.
    let theme = user
        .api
        .put(app.url("/admin/ui/global/theme"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(theme.status(), 200);

    for url in [&settings, &of_organization] {
        let refused = user.api.put(url).json(&json!({"later": 1}));
        assert_eq!(refused.send().await.unwrap().status(), 400);
    }

    // A known field with an invalid value is still an error.
    put(SettingsScope::Global, json!({ "signup": 3 })).await;
    assert!(app.state.reload_settings().await.is_err());
    db.cleanup().await;
}

#[tokio::test]
async fn email_goes_to_a_relay_with_a_private_ca_once_it_is_trusted() {
    let relay = SmtpRelay::start().await;
    let mailer = |trusted_cas| {
        SmtpMailer::new(SmtpConfig {
            host: "localhost".into(),
            addresses: None,
            port: relay.port,
            from: parse_sender("no-reply@example.com").unwrap(),
            reply_to: None,
            envelope_from: None,
            username: None,
            password: None,
            tls: SmtpTls::Wrapper,
            timeout: Duration::from_secs(5),
            trusted_cas,
        })
        .unwrap()
    };
    let message = EmailMessage {
        to: "ada@example.com".into(),
        subject: "Hello".into(),
        text_body: "from the relay test".into(),
        html_body: None,
    };
    assert!(mailer(vec![]).send(&message).await.is_err());
    assert!(relay.messages().is_empty());
    mailer(vec![relay.ca_der.clone().into()])
        .send(&message)
        .await
        .unwrap();
    let kept = relay.messages();
    assert_eq!(kept.len(), 1);
    assert!(kept[0].contains("from the relay test"), "{}", kept[0]);
}

/// A server that accepts the connection and then says nothing does not keep
/// a send, or its connection, waiting.
#[tokio::test]
async fn a_silent_relay_is_given_up_on() {
    for tls in [SmtpTls::None, SmtpTls::StartTls, SmtpTls::Wrapper] {
        let relay = SmtpRelay::start_as(Relay::Silent, &["localhost"]).await;
        let mailer = SmtpMailer::new(SmtpConfig {
            host: "localhost".into(),
            addresses: None,
            port: relay.port,
            from: parse_sender("no-reply@example.com").unwrap(),
            reply_to: None,
            envelope_from: None,
            username: None,
            password: None,
            tls,
            timeout: Duration::from_millis(300),
            trusted_cas: vec![relay.ca_der.clone().into()],
        })
        .unwrap();
        let message = EmailMessage {
            to: "ada@example.com".into(),
            subject: "Hello".into(),
            text_body: "hello".into(),
            html_body: None,
        };
        let sent = tokio::time::timeout(Duration::from_secs(60), mailer.send(&message));
        let refused = sent.await.expect("an end").unwrap_err();
        assert!(refused.to_string().contains("not done within"), "{refused}");
        // The connection is closed with it.
        tokio::time::timeout(Duration::from_secs(60), async {
            while relay.connections() != (1, 1) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("no connection left");
    }
}
