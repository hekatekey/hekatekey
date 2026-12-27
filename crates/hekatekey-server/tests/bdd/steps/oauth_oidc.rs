//! Executable BDD steps for Domain 3 (OAuth 2.1, PKCE S256, RFC 9207, Code
//! Replay Revocation, Refresh Reuse Detection, Introspection Isolation,
//! Revocation, OIDC Discovery, ML-DSA + Classical JWKS, Resource Indicators,
//! and Dynamic Client Registration).

use hekatekey_identity::audit::{AuditEventType, AuditQuery};
use hekatekey_server::testing::{oauth, oidc};
use reqwest::header::{CACHE_CONTROL, LOCATION, PRAGMA};
use serde_json::json;

use crate::bdd::runner::StepRegistry;
use crate::bdd::world::{BddWorld, RegisteredClient, DEFAULT_PASS};

pub fn register(reg: &mut StepRegistry<BddWorld>) {
    // ── Backgrounds ───────────────────────────────────────────────────────

    reg.given(
        r#"^an initialized and unsealed Hekatekey server with issuer "[^"]+"$"#,
        |w, _| {
            Box::pin(async move {
                w.settings_patch = json!({});
                w.start_unsealed().await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^(?:an? )?organization "([^"]+)" with active user "([^"]+)" and (?:an )?OAuth client "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let org = args[0].clone();
                let email = args[1].clone();
                let cname = args[2].clone();
                w.ensure_user(&email, &org, DEFAULT_PASS).await;
                let origin = format!("https://app.{}.test", org.to_ascii_lowercase());
                let redirect = format!("{origin}/cb");
                let oid = w.orgs[&org].clone();
                let client = w.users[&email].client.clone();
                let mut metadata = oidc::web_client(&redirect);
                metadata["client_uri"] = json!(origin);
                let (st, _, created) = oauth::call(
                    client
                        .post(w.app().url(&format!("/admin/organizations/{oid}/clients")))
                        .header("sec-fetch-site", "same-origin")
                        .json(&metadata),
                )
                .await;
                if st != 201 {
                    return Err(format!("register client {cname}: {st} {created}"));
                }
                w.clients.insert(
                    cname,
                    RegisteredClient {
                        client_id: created["clientId"].as_str().unwrap().to_string(),
                        client_secret: created["clientSecret"].as_str().map(str::to_string),
                        redirect_uri: redirect,
                        org_id: oid,
                        rat: None,
                    },
                );
                Ok(())
            })
        },
    );

    reg.given(
        r#"^organizations "([^"]+)" and "([^"]+)" with registered OAuth clients and API keys$"#,
        |w, args| {
            Box::pin(async move {
                let org_a = args[0].clone();
                let org_b = args[1].clone();
                w.ensure_user("owner-a@acme.test", &org_a, DEFAULT_PASS)
                    .await;
                w.ensure_user("owner-b@globex.test", &org_b, DEFAULT_PASS)
                    .await;
                for (name, owner, org, origin) in [
                    (
                        "web-app",
                        "owner-a@acme.test",
                        &org_a,
                        "https://app.acme.test",
                    ),
                    (
                        "other-app",
                        "owner-a@acme.test",
                        &org_a,
                        "https://other.acme.test",
                    ),
                    (
                        "globex-app",
                        "owner-b@globex.test",
                        &org_b,
                        "https://app.globex.test",
                    ),
                ] {
                    let redirect = format!("{origin}/cb");
                    let oid = w.orgs[org].clone();
                    let client = w.users[owner].client.clone();
                    let mut metadata = oidc::web_client(&redirect);
                    metadata["client_uri"] = json!(origin);
                    metadata["grant_types"] = json!([
                        "authorization_code",
                        "refresh_token",
                        "urn:ietf:params:oauth:grant-type:token-exchange"
                    ]);
                    let (st, _, created) = oauth::call(
                        client
                            .post(w.app().url(&format!("/admin/organizations/{oid}/clients")))
                            .header("sec-fetch-site", "same-origin")
                            .json(&metadata),
                    )
                    .await;
                    if st != 201 {
                        return Err(format!("create client {name}: {st} {created}"));
                    }
                    w.clients.insert(
                        name.into(),
                        RegisteredClient {
                            client_id: created["clientId"].as_str().unwrap().to_string(),
                            client_secret: created["clientSecret"].as_str().map(str::to_string),
                            redirect_uri: redirect,
                            org_id: oid,
                            rat: None,
                        },
                    );
                }
                Ok(())
            })
        },
    );

    reg.given(r#"^organizations "([^"]+)" and "([^"]+)"$"#, |w, args| {
        Box::pin(async move {
            w.ensure_user("owner-a@acme.test", &args[0], DEFAULT_PASS)
                .await;
            w.ensure_user("owner-b@globex.test", &args[1], DEFAULT_PASS)
                .await;
            Ok(())
        })
    });

    // ── Auth Code + PKCE S256 + RFC 9207 ──────────────────────────────────

    reg.when(
        r#"^"([^"]+)" initiates GET "/oauth/authorize" with response_type "code", PKCE S256 challenge, state "([^"]+)", nonce "([^"]+)", and scope "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let c = &w.clients[&args[0]];
                let auth = oidc::Authorize::new(&c.client_id, &c.redirect_uri)
                    .set("state", &args[1])
                    .set("nonce", &args[2])
                    .set("scope", &args[3]);
                let verifier = auth.verifier.clone().unwrap();
                let url = auth.url(&w.app().base);
                w.strings.insert("pkce_verifier".into(), verifier);
                w.strings.insert("authorize_url".into(), url);
                w.strings.insert("active_client".into(), args[0].clone());
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" signs in and approves consent on the hosted pages$"#,
        |w, args| {
            Box::pin(async move {
                let email = args[0].clone();
                let password = w.users[&email].password.clone();
                let url = w.strings["authorize_url"].clone();
                let browser = oidc::Browser::new(w.app());
                let login_page = browser.open(&url).await.page();
                let after_login = browser.login(&login_page, &email, &password).await;
                let consent_page = after_login.page();
                // Submit consent directly without auto-following so we inspect the exact 303 response headers.
                let html = consent_page.html();
                let form = html
                    .select(&scraper::Selector::parse("form").unwrap())
                    .next()
                    .ok_or("missing consent form")?;
                let action = form
                    .value()
                    .attr("action")
                    .unwrap_or(&consent_page.url)
                    .to_string();
                let mut data: Vec<(String, String)> = form
                    .select(&scraper::Selector::parse("input[type=hidden]").unwrap())
                    .filter_map(|i| {
                        Some((
                            i.value().attr("name")?.to_string(),
                            i.value().attr("value").unwrap_or_default().to_string(),
                        ))
                    })
                    .collect();
                data.push(("decision".into(), "approve".into()));
                let after_consent = browser.post_form(&action, &data).await;
                let loc = after_consent.location().ok_or("consent did not redirect")?;
                let final_resp = if loc.starts_with('/') || loc.starts_with(&w.app().base) {
                    browser.get(&loc).await
                } else {
                    after_consent
                };
                w.record_response(
                    final_resp.status,
                    final_resp.headers.clone(),
                    final_resp.body.clone(),
                );
                let client_loc = final_resp
                    .location()
                    .ok_or("authorization did not redirect to client")?;
                let params = oidc::query_params(&client_loc);
                if let Some((_, code)) = params.iter().find(|(k, _)| k == "code") {
                    w.strings.insert("auth_code".into(), code.clone());
                }
                w.last_landing = Some(oidc::Landing::Client {
                    url: client_loc,
                    params,
                });
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the server should redirect with 303 See Other to "([^"]+)"'s exact registered redirect_uri$"#,
        |w, args| {
            Box::pin(async move {
                if w.last_status != 303 {
                    return Err(format!("expected 303 See Other, got {}", w.last_status));
                }
                let expected_base = &w.clients[&args[0]].redirect_uri;
                let (url, _) = w
                    .last_landing
                    .clone()
                    .ok_or("missing landing")?
                    .client();
                if !url.starts_with(expected_base) {
                    return Err(format!(
                        "redirect '{url}' does not start with '{expected_base}'"
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the redirect should include query parameters "code", "state=([^"]+)", and "iss=[^"]+"$"#,
        |w, args| {
            Box::pin(async move {
                let landing = w.last_landing.as_ref().ok_or("missing landing")?;
                let code = landing.param("code").unwrap_or_default();
                let state = landing.param("state").unwrap_or_default();
                let iss = landing.param("iss").unwrap_or_default();
                if code.is_empty() || state != args[0] || iss != w.app().base {
                    return Err(format!(
                        "unexpected redirect params: code='{code}' state='{state}' iss='{iss}' (expected iss '{}')",
                        w.app().base
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should carry "Cache-Control: no-store" and "Pragma: no-cache"$"#,
        |w, _| {
            Box::pin(async move {
                let cc = w
                    .last_headers
                    .get(CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let pragma = w
                    .last_headers
                    .get(PRAGMA)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !cc.contains("no-store") || !pragma.contains("no-cache") {
                    return Err(format!(
                        "missing no-store/no-cache headers: Cache-Control='{cc}', Pragma='{pragma}'"
                    ));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" exchanges the code at POST "/oauth/token" with the matching PKCE code_verifier$"#,
        |w, args| {
            Box::pin(async move {
                let c = &w.clients[&args[0]];
                let code = w.strings["auth_code"].clone();
                let verifier = w.strings["pkce_verifier"].clone();
                let (status, headers, body) = oidc::exchange(
                    w.app(),
                    &c.client_id,
                    c.client_secret.as_deref(),
                    &code,
                    &c.redirect_uri,
                    Some(&verifier),
                    &[],
                )
                .await;
                w.record_response(status, headers, body.to_string());
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should contain an RFC 9068 access token \(typ "at\+jwt"\) and an ID token with nonce "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let at = w.last_body["access_token"]
                    .as_str()
                    .ok_or("missing access_token")?;
                let idt = w.last_body["id_token"]
                    .as_str()
                    .ok_or("missing id_token")?;
                let (at_hdr, _) = oidc::decode_jwt(at);
                let idt_claims = oidc::verify_with_jwks(w.app(), idt).await;
                if at_hdr["typ"].as_str() != Some("at+jwt") {
                    return Err(format!("expected typ at+jwt, got {:?}", at_hdr["typ"]));
                }
                if idt_claims["nonce"].as_str() != Some(args[0].as_str()) {
                    return Err(format!(
                        "expected nonce '{}', got {:?}",
                        args[0], idt_claims["nonce"]
                    ));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a browser requests GET "/oauth/authorize" with an unknown client_id$"#,
        |w, _| {
            Box::pin(async move {
                let url = oidc::Authorize::new("wsc_unknown_client", "https://app.acme.test/cb")
                    .url(&w.app().base);
                let page = oidc::Browser::new(w.app()).get(&url).await;
                w.record_response(page.status, page.headers, page.body);
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a browser requests GET "/oauth/authorize" for "([^"]+)" with an unregistered redirect_uri "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let cid = w.clients[&args[0]].client_id.clone();
                let url = oidc::Authorize::new(&cid, &args[1]).url(&w.app().base);
                let page = oidc::Browser::new(w.app()).get(&url).await;
                w.record_response(page.status, page.headers, page.body);
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a browser requests GET "/oauth/authorize" for a confidential web client with a non-loopback plain HTTP redirect_uri$"#,
        |w, _| {
            Box::pin(async move {
                let cid = w.clients["web-app"].client_id.clone();
                let url =
                    oidc::Authorize::new(&cid, "http://insecure.acme.test/cb").url(&w.app().base);
                let page = oidc::Browser::new(w.app()).get(&url).await;
                w.record_response(page.status, page.headers, page.body);
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should be an HTML error page with status 400 and no Location header$"#,
        |w, _| {
            Box::pin(async move {
                if w.last_status != 400 {
                    return Err(format!("expected 400 error page, got {}", w.last_status));
                }
                if w.last_headers.contains_key(LOCATION) {
                    return Err(
                        "unverified authorize request must never send Location header".into(),
                    );
                }
                if !w.last_text.contains("<html") && !w.last_text.contains("<!DOCTYPE") {
                    return Err("expected HTML error page body".into());
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" sends GET "/oauth/authorize" with code_challenge "([^"]*)" and code_challenge_method "([^"]*)"$"#,
        |w, args| {
            Box::pin(async move {
                let c = &w.clients[&args[0]];
                let mut auth = oidc::Authorize::new(&c.client_id, &c.redirect_uri)
                    .remove("code_challenge")
                    .remove("code_challenge_method");
                if !args[1].is_empty() {
                    auth = auth.set("code_challenge", &args[1]);
                }
                if !args[2].is_empty() {
                    auth = auth.set("code_challenge_method", &args[2]);
                }
                let landing = oidc::Browser::new(w.app()).open(&auth.url(&w.app().base)).await;
                w.last_landing = Some(landing);
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the server should redirect with error "([^"]+)" and RFC 9207 "iss"$"#,
        |w, args| {
            Box::pin(async move {
                let landing = w.last_landing.as_ref().ok_or("missing landing")?;
                let err = landing.param("error").unwrap_or_default();
                let iss = landing.param("iss").unwrap_or_default();
                if err != args[0] || iss != w.app().base {
                    return Err(format!(
                        "expected error='{}' iss='{}', got error='{err}' iss='{iss}'",
                        args[0],
                        w.app().base
                    ));
                }
                Ok(())
            })
        },
    );

    // ── Code Replay Revocation & Refresh Reuse Detection ──────────────────

    reg.given(
        r#"^"([^"]+)" has redeemed authorization code C1 for access token AT1 and refresh token RT1$"#,
        |w, args| {
            Box::pin(async move {
                let cname = args[0].clone();
                let (code, at, rt) =
                    complete_auth_code_flow(w, &cname, "alice@acme.test", "openid offline_access")
                        .await?;
                w.strings.insert("C1".into(), code);
                w.strings.insert("AT1".into(), at);
                w.strings.insert("RT1".into(), rt);
                w.strings.insert("active_client".into(), cname);
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" presents authorization code C1 a second time at POST "/oauth/token"$"#,
        |w, args| {
            Box::pin(async move {
                let c = &w.clients[&args[0]];
                let code = w.strings["C1"].clone();
                let verifier = w.strings["pkce_verifier"].clone();
                let (st, hdrs, body) = oidc::exchange(
                    w.app(),
                    &c.client_id,
                    c.client_secret.as_deref(),
                    &code,
                    &c.redirect_uri,
                    Some(&verifier),
                    &[],
                )
                .await;
                w.record_response(st, hdrs, body.to_string());
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response status should be (\d+) with error "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let expected: u16 = args[0].parse().unwrap();
                let err = w.last_body["error"].as_str().unwrap_or("");
                if w.last_status != expected || err != args[1] {
                    return Err(format!(
                        "expected {expected} error='{}', got {} body={}",
                        args[1], w.last_status, w.last_text
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^introspecting (AT1|AT2|AT_OWN|AT_DELEGATED) should immediately report "active": false$"#,
        |w, args| {
            Box::pin(async move {
                let tok = w.strings[&args[0]].clone();
                let body = if let Some((cid, secret)) = w.api_keys.get("acme_introspector") {
                    oauth::introspect(w.app(), cid, secret, &tok).await
                } else if let Some(c) = w.clients.get("web-app") {
                    oauth::introspect(
                        w.app(),
                        &c.client_id,
                        c.client_secret.as_deref().unwrap(),
                        &tok,
                    )
                    .await
                } else {
                    let owner = w.users["owner@acme.test"].client.clone();
                    let (cid, key) =
                        oauth::create_api_key(w.app(), &owner, json!(["tickets:read"])).await;
                    oauth::introspect(w.app(), &cid, &oauth::secret_of(&key), &tok).await
                };
                if body["active"].as_bool() != Some(false) {
                    return Err(format!("expected {} inactive, got {body}", args[0]));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^presenting (?:the newer refresh token )?(RT1|RT2) (?:at POST "/oauth/token" )?should (?:now also )?fail with "invalid_grant"$"#,
        |w, args| {
            Box::pin(async move {
                let c = &w.clients["web-app"];
                let rt = w.strings[&args[0]].clone();
                let (st, _, body) = oauth::token_request(
                    w.app(),
                    &[("grant_type", "refresh_token"), ("refresh_token", &rt)],
                    Some((&c.client_id, c.client_secret.as_deref().unwrap())),
                    None,
                )
                .await;
                if st != 400 || body["error"].as_str() != Some("invalid_grant") {
                    return Err(format!(
                        "expected {} refresh invalid_grant, got {st} {body}",
                        args[0]
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^an? "([^"]+)" audit event should be recorded$"#,
        |w, args| {
            Box::pin(async move {
                let event_type = match args[0].as_str() {
                    "authorization_code_replayed" => AuditEventType::AuthorizationCodeReplayed,
                    "refresh_reuse_detected" => AuditEventType::RefreshReuseDetected,
                    "agent_disabled" => AuditEventType::AgentDisabled,
                    "server_unsealed" => AuditEventType::ServerUnsealed,
                    other => return Err(format!("unmapped audit event type '{other}'")),
                };
                let events = w
                    .app()
                    .state
                    .storage()
                    .audit
                    .list(&AuditQuery {
                        event_type: Some(event_type),
                        limit: Some(50),
                        ..AuditQuery::default()
                    })
                    .await
                    .map_err(|e| format!("audit query failed: {e}"))?;
                if events.events.is_empty() {
                    return Err(format!("expected audit event '{}', found none", args[0]));
                }
                Ok(())
            })
        },
    );

    // ── Session Tokens, Refresh Reuse, Introspection Isolation, Revocation ─

    reg.given(
        r#"^a signed-in user "([^"]+)" with a browser session cookie$"#,
        |w, args| {
            Box::pin(async move {
                w.ensure_user(&args[0], "Acme", DEFAULT_PASS).await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" submits same-origin POST "/auth/token"$"#,
        |w, args| {
            Box::pin(async move {
                let client = w.users[&args[0]].client.clone();
                let url = w.app().url("/auth/token");
                w.send(client.post(url).header("sec-fetch-site", "same-origin"))
                    .await;
                if let Some(at) = w.last_body["access_token"].as_str() {
                    w.strings.insert("session_at".into(), at.to_string());
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response status should be (\d+) with "Cache-Control: ([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let expected: u16 = args[0].parse().unwrap();
                let cc = w
                    .last_headers
                    .get(CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if w.last_status != expected || !cc.contains(&args[1]) {
                    return Err(format!(
                        "expected {expected} Cache-Control containing '{}', got {} Cache-Control='{cc}'",
                        args[1], w.last_status
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should return a JWT access token and a "wsr_" refresh token for "hekatekey-session"$"#,
        |w, _| {
            Box::pin(async move {
                let at = w.last_body["access_token"].as_str().unwrap_or("");
                let rt = w.last_body["refresh_token"].as_str().unwrap_or("");
                let (_, claims) = oidc::decode_jwt(at);
                if !rt.starts_with("wsr_")
                    || claims["client_id"].as_str() != Some("hekatekey-session")
                {
                    return Err(format!("unexpected session tokens: {claims}, rt={rt}"));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^POST "/auth/token" is called using that access token as Bearer instead of a session cookie$"#,
        |w, _| {
            Box::pin(async move {
                let at = w.strings["session_at"].clone();
                let url = w.app().url("/auth/token");
                w.send(reqwest::Client::new().post(url).bearer_auth(at))
                    .await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^"([^"]+)" rotated refresh token RT1 to RT2 and obtained access token AT2$"#,
        |w, args| {
            Box::pin(async move {
                let cname = args[0].clone();
                let (_, _, rt1) = complete_auth_code_flow(
                    w,
                    &cname,
                    "owner-a@acme.test",
                    "openid offline_access",
                )
                .await?;
                let c = &w.clients[&cname];
                let (st, _, body) = oauth::token_request(
                    w.app(),
                    &[("grant_type", "refresh_token"), ("refresh_token", &rt1)],
                    Some((&c.client_id, c.client_secret.as_deref().unwrap())),
                    None,
                )
                .await;
                if st != 200 {
                    return Err(format!("initial refresh failed: {st} {body}"));
                }
                w.strings.insert("RT1".into(), rt1);
                w.strings
                    .insert("RT2".into(), body["refresh_token"].as_str().unwrap().into());
                w.strings
                    .insert("AT2".into(), body["access_token"].as_str().unwrap().into());
                Ok(())
            })
        },
    );

    reg.when(
        r#"^an attacker or client replays the already-used refresh token RT1 at POST "/oauth/token"$"#,
        |w, _| {
            Box::pin(async move {
                let c = &w.clients["web-app"];
                let rt1 = w.strings["RT1"].clone();
                let (st, hdrs, body) = oauth::token_request(
                    w.app(),
                    &[("grant_type", "refresh_token"), ("refresh_token", &rt1)],
                    Some((&c.client_id, c.client_secret.as_deref().unwrap())),
                    None,
                )
                .await;
                w.record_response(st, hdrs, body.to_string());
                Ok(())
            })
        },
    );

    reg.given(
        r#"^an active access token AT_ACME issued in "Acme" for resource "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let res = args[0].clone();
                let owner = w.users["owner-a@acme.test"].client.clone();
                // Register api-a and api-b resources in Acme.
                for r in [&res, &"https://api-b.acme.test".to_string()] {
                    let (st, _, b) = oauth::call(
                        owner
                            .post(w.app().url("/organizations/current/resources"))
                            .header("sec-fetch-site", "same-origin")
                            .json(&json!({ "resource": r, "name": r })),
                    )
                    .await;
                    if st != 201 && st != 200 {
                        return Err(format!("register resource {r}: {st} {b}"));
                    }
                }
                let (cid, key) =
                    oauth::create_api_key(w.app(), &owner, json!(["reports:read"])).await;
                let (st, _, tok) = oauth::token_request(
                    w.app(),
                    &[
                        ("grant_type", "client_credentials"),
                        ("scope", "reports:read"),
                        ("resource", &res),
                    ],
                    Some((&cid, &oauth::secret_of(&key))),
                    None,
                )
                .await;
                if st != 200 {
                    return Err(format!("mint AT_ACME failed: {st} {tok}"));
                }
                let at = tok["access_token"].as_str().unwrap().to_string();
                w.strings.insert("AT_ACME".into(), at);
                Ok(())
            })
        },
    );

    reg.given(
        r#"^an active access token AT_GLOBEX issued in "Globex"$"#,
        |w, _| {
            Box::pin(async move {
                let owner = w.users["owner-b@globex.test"].client.clone();
                let (cid, key) =
                    oauth::create_api_key(w.app(), &owner, json!(["reports:read"])).await;
                let (st, _, tok) = oauth::token_request(
                    w.app(),
                    &[
                        ("grant_type", "client_credentials"),
                        ("scope", "reports:read"),
                    ],
                    Some((&cid, &oauth::secret_of(&key))),
                    None,
                )
                .await;
                if st != 200 {
                    return Err(format!("mint AT_GLOBEX failed: {st} {tok}"));
                }
                w.strings.insert(
                    "AT_GLOBEX".into(),
                    tok["access_token"].as_str().unwrap().to_string(),
                );
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a public client or CIMD client calls POST "/oauth/introspect"$"#,
        |w, _| {
            Box::pin(async move {
                let owner = w.users["owner-a@acme.test"].client.clone();
                let oid = w.orgs["Acme"].clone();
                let (st, _, pub_client) = oauth::call(
                    owner
                        .post(w.app().url(&format!("/admin/organizations/{oid}/clients")))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({
                            "client_name": "Public SPA",
                            "redirect_uris": ["https://spa.acme.test/cb"],
                            "token_endpoint_auth_method": "none",
                            "grant_types": ["authorization_code"],
                            "response_types": ["code"]
                        })),
                )
                .await;
                if st != 201 {
                    return Err(format!("create public client: {st} {pub_client}"));
                }
                let pub_id = pub_client["clientId"].as_str().unwrap();
                let tok = w.strings["AT_ACME"].clone();
                let url = w.app().url("/oauth/introspect");
                w.send(
                    reqwest::Client::new()
                        .post(url)
                        .form(&[("client_id", pub_id), ("token", tok.as_str())]),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a confidential client of "Acme" introspects AT_GLOBEX$"#,
        |w, _| {
            Box::pin(async move {
                let c = &w.clients["web-app"];
                let tok = w.strings["AT_GLOBEX"].clone();
                let url = w.app().url("/oauth/introspect");
                w.send(
                    reqwest::Client::new()
                        .post(url)
                        .basic_auth(&c.client_id, c.client_secret.as_deref())
                        .form(&[("token", tok.as_str())]),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a resource-bound API key for "([^"]+)" in "Acme" introspects AT_ACME$"#,
        |w, args| {
            Box::pin(async move {
                let res = args[0].clone();
                let owner = w.users["owner-a@acme.test"].client.clone();
                let (cid, key) =
                    oauth::create_api_key(w.app(), &owner, json!(["reports:read"])).await;
                let (st, _, b) = oauth::call(
                    owner
                        .put(w.app().url(&format!(
                            "/organizations/current/api-keys/{cid}/token-settings"
                        )))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "resource": res })),
                )
                .await;
                if st != 200 {
                    return Err(format!("bind api key resource: {st} {b}"));
                }
                let tok = w.strings["AT_ACME"].clone();
                let url = w.app().url("/oauth/introspect");
                w.send(
                    reqwest::Client::new()
                        .post(url)
                        .basic_auth(&cid, Some(oauth::secret_of(&key)))
                        .form(&[("token", tok.as_str())]),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response status should be 200 with "active": (true|false)$"#,
        |w, args| {
            Box::pin(async move {
                let expected = args[0] == "true";
                if w.last_status != 200 || w.last_body["active"].as_bool() != Some(expected) {
                    return Err(format!(
                        "expected 200 active={expected}, got {} {}",
                        w.last_status, w.last_text
                    ));
                }
                Ok(())
            })
        },
    );

    reg.given(
        r#"^confidential client "([^"]+)" holds access token AT1, a token-exchange child token AT_CHILD, and refresh token RT1$"#,
        |w, args| {
            Box::pin(async move {
                let cname = args[0].clone();
                let (_, at1, rt1) = complete_auth_code_flow(
                    w,
                    &cname,
                    "owner-a@acme.test",
                    "openid reports:read offline_access",
                )
                .await?;
                let c = &w.clients[&cname];
                let (st, _, exch) = oauth::token_request(
                    w.app(),
                    &[
                        ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
                        ("subject_token", &at1),
                        ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token"),
                        ("scope", "reports:read"),
                    ],
                    Some((&c.client_id, c.client_secret.as_deref().unwrap())),
                    None,
                )
                .await;
                if st != 200 {
                    return Err(format!("token exchange AT_CHILD failed: {st} {exch}"));
                }
                w.strings.insert("AT1".into(), at1);
                w.strings.insert(
                    "AT_CHILD".into(),
                    exch["access_token"].as_str().unwrap().into(),
                );
                w.strings.insert("RT1".into(), rt1);
                Ok(())
            })
        },
    );

    reg.when(
        r#"^another client "([^"]+)" attempts to revoke RT1 at POST "/oauth/revoke"$"#,
        |w, args| {
            Box::pin(async move {
                let c = &w.clients[&args[0]];
                let rt1 = w.strings["RT1"].clone();
                let url = w.app().url("/oauth/revoke");
                w.send(
                    reqwest::Client::new()
                        .post(url)
                        .basic_auth(&c.client_id, c.client_secret.as_deref())
                        .form(&[("token", rt1.as_str())]),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.then(r#"^RT1 should remain active$"#, |w, _| {
        Box::pin(async move {
            let c = &w.clients["web-app"];
            let rt1 = w.strings["RT1"].clone();
            let body = oauth::introspect(
                w.app(),
                &c.client_id,
                c.client_secret.as_deref().unwrap(),
                &rt1,
            )
            .await;
            if body["active"].as_bool() != Some(true) {
                return Err(format!("expected RT1 active, got {body}"));
            }
            Ok(())
        })
    });

    reg.when(
        r#"^"([^"]+)" revokes (AT1|RT1) at POST "/oauth/revoke"$"#,
        |w, args| {
            Box::pin(async move {
                let c = &w.clients[&args[0]];
                let tok = w.strings[&args[1]].clone();
                let url = w.app().url("/oauth/revoke");
                w.send(
                    reqwest::Client::new()
                        .post(url)
                        .basic_auth(&c.client_id, c.client_secret.as_deref())
                        .form(&[("token", tok.as_str())]),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^introspecting both AT1 and its descendant AT_CHILD should report "active": false$"#,
        |w, _| {
            Box::pin(async move {
                let c = &w.clients["web-app"];
                for k in ["AT1", "AT_CHILD"] {
                    let tok = w.strings[k].clone();
                    let body = oauth::introspect(
                        w.app(),
                        &c.client_id,
                        c.client_secret.as_deref().unwrap(),
                        &tok,
                    )
                    .await;
                    if body["active"].as_bool() != Some(false) {
                        return Err(format!(
                            "expected {k} inactive after revocation, got {body}"
                        ));
                    }
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^refreshing RT1 should fail with "invalid_grant"$"#,
        |w, _| {
            Box::pin(async move {
                let c = &w.clients["web-app"];
                let rt1 = w.strings["RT1"].clone();
                let (st, _, body) = oauth::token_request(
                    w.app(),
                    &[("grant_type", "refresh_token"), ("refresh_token", &rt1)],
                    Some((&c.client_id, c.client_secret.as_deref().unwrap())),
                    None,
                )
                .await;
                if st != 400 || body["error"].as_str() != Some("invalid_grant") {
                    return Err(format!("expected invalid_grant, got {st} {body}"));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^an unauthenticated caller sends invalid client credentials to POST "/oauth/revoke"$"#,
        |w, _| {
            Box::pin(async move {
                let url = w.app().url("/oauth/revoke");
                w.send(
                    reqwest::Client::new()
                        .post(url)
                        .basic_auth("wsc_bad", Some("wrong-secret"))
                        .form(&[("token", "anything")]),
                )
                .await;
                Ok(())
            })
        },
    );

    // ── Discovery & JWKS ──────────────────────────────────────────────────

    reg.when(
        r#"^an unauthenticated client calls GET "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let mut path = args[0].clone();
                if path.contains("{token}") {
                    let tok = w.strings["invitation_token"].clone();
                    path = path.replace("{token}", &tok);
                }
                let url = w.app().url(&path);
                w.send(reqwest::Client::new().get(url)).await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the document should advertise "issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "introspection_endpoint", "revocation_endpoint", "pushed_authorization_request_endpoint", "end_session_endpoint", and "authorization_response_iss_parameter_supported": true$"#,
        |w, _| {
            Box::pin(async move {
                for key in [
                    "issuer",
                    "authorization_endpoint",
                    "token_endpoint",
                    "jwks_uri",
                    "userinfo_endpoint",
                    "introspection_endpoint",
                    "revocation_endpoint",
                    "pushed_authorization_request_endpoint",
                    "end_session_endpoint",
                ] {
                    if w.last_body[key].as_str().is_none() {
                        return Err(format!("discovery missing string field '{key}': {}", w.last_body));
                    }
                }
                if w.last_body["authorization_response_iss_parameter_supported"].as_bool()
                    != Some(true)
                {
                    return Err("authorization_response_iss_parameter_supported must be true".into());
                }
                w.tokens.insert("oidc_discovery".into(), w.last_body.clone());
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response status should be 200 with matching metadata$"#,
        |w, _| {
            Box::pin(async move {
                if w.last_status != 200 {
                    return Err(format!("expected 200, got {}", w.last_status));
                }
                let prev = &w.tokens["oidc_discovery"];
                if w.last_body["issuer"] != prev["issuer"]
                    || w.last_body["token_endpoint"] != prev["token_endpoint"]
                {
                    return Err("OAuth AS metadata does not match OIDC discovery".into());
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^empty optional arrays should be omitted from the JSON document$"#,
        |w, _| {
            Box::pin(async move {
                let obj = w.last_body.as_object().ok_or("not a JSON object")?;
                for (k, v) in obj {
                    if let Some(arr) = v.as_array() {
                        if arr.is_empty() {
                            return Err(format!("empty array '{k}' should be omitted"));
                        }
                    }
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the JWK Set should contain active public keys for "ML-DSA-65" \(kty "AKP"\), "ML-DSA-87" \(kty "AKP"\), "ES256", "PS256", and "RS256"$"#,
        |w, _| {
            Box::pin(async move {
                let keys = w.last_body["keys"].as_array().ok_or("missing keys array")?;
                for (alg, kty) in [
                    ("ML-DSA-65", "AKP"),
                    ("ML-DSA-87", "AKP"),
                    ("ES256", "EC"),
                    ("PS256", "RSA"),
                    ("RS256", "RSA"),
                ] {
                    let found = keys.iter().any(|k| {
                        k["alg"].as_str() == Some(alg) && k["kty"].as_str() == Some(kty)
                    });
                    if !found {
                        return Err(format!("JWKS missing alg={alg} kty={kty}: {keys:?}"));
                    }
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^no JWK should contain private key parameters$"#,
        |w, _| {
            Box::pin(async move {
                let keys = w.last_body["keys"].as_array().ok_or("missing keys array")?;
                for k in keys {
                    for priv_field in ["d", "p", "q", "dp", "dq", "qi", "priv", "k"] {
                        if k.get(priv_field).is_some() {
                            return Err(format!("JWK leaked private member '{priv_field}'"));
                        }
                    }
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^every "kid" should match its RFC 7638 JWK thumbprint$"#,
        |w, _| {
            Box::pin(async move {
                let keys = w.last_body["keys"].as_array().ok_or("missing keys array")?;
                if keys.is_empty() {
                    return Err("JWKS keys array is empty".into());
                }
                for k in keys {
                    let jwk: hekatekey_identity::signing_key::Jwk =
                        serde_json::from_value(k.clone())
                            .map_err(|e| format!("deserialize JWK failed: {e} ({k})"))?;
                    let computed = hekatekey_identity::signing_key::thumbprint(&jwk)
                        .ok_or_else(|| format!("unsupported JWK type for thumbprint: {k}"))?;
                    if jwk.kid != computed {
                        return Err(format!(
                            "JWK kid `{}` does not match RFC 7638 thumbprint `{computed}` for alg={}",
                            jwk.kid, jwk.alg
                        ));
                    }
                }
                w.tokens
                    .insert("jwks_before_seal".into(), w.last_body["keys"].clone());
                Ok(())
            })
        },
    );

    reg.given(r#"^the server is restarted in sealed state$"#, |w, _| {
        Box::pin(async move {
            w.restart_sealed().await;
            Ok(())
        })
    });

    reg.then(
        r#"^the response status should still be 200 serving the previously published public keys$"#,
        |w, _| {
            Box::pin(async move {
                if w.last_status != 200 {
                    return Err(format!(
                        "expected 200 JWKS while sealed, got {}",
                        w.last_status
                    ));
                }
                let keys = w.last_body["keys"].as_array().ok_or("missing keys")?;
                if keys.len() < 5 {
                    return Err(format!(
                        "expected >=5 keys while sealed, got {}",
                        keys.len()
                    ));
                }
                let before = w
                    .tokens
                    .get("jwks_before_seal")
                    .ok_or("missing pre-restart JWKS snapshot")?;
                if &w.last_body["keys"] != before {
                    return Err(format!(
                        "sealed JWKS differed from pre-restart JWKS:\nbefore: {before}\nafter:  {}",
                        w.last_body["keys"]
                    ));
                }
                Ok(())
            })
        },
    );

    // ── Resource Indicators & DCR ─────────────────────────────────────────

    reg.given(
        r#"^a platform operator registers global resource "([^"]+)" via POST "/admin/resources" and lists GET "/admin/resources"$"#,
        |w, args| {
            Box::pin(async move {
                w.ensure_user("op@platform.test", "Platform", DEFAULT_PASS)
                    .await;
                w.grant_operator("op@platform.test").await;
                let op = w.users["op@platform.test"].client.clone();
                let (st, _, b) = oauth::call(
                    op.post(w.app().url("/admin/resources"))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "resource": args[0], "name": "Global API" })),
                )
                .await;
                if st != 201 {
                    return Err(format!("register global resource failed: {st} {b}"));
                }
                let (st, _, list) = oauth::call(op.get(w.app().url("/admin/resources"))).await;
                if st != 200
                    || !list
                        .as_array()
                        .is_some_and(|a| a.iter().any(|r| r["resource"].as_str() == Some(&args[0])))
                {
                    return Err(format!("list global resources failed: {st} {list}"));
                }
                Ok(())
            })
        },
    );

    reg.given(
        r#"^an admin of "([^"]+)" registers resource "([^"]+)" via POST "/organizations/current/resources"$"#,
        |w, args| {
            Box::pin(async move {
                let owner = w.users["owner-a@acme.test"].client.clone();
                let (st, _, b) = oauth::call(
                    owner
                        .post(w.app().url("/organizations/current/resources"))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "resource": args[1], "name": "Acme API" })),
                )
                .await;
                if st != 201 {
                    return Err(format!("register org resource failed: {st} {b}"));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a regular organization Owner \(non-operator\) attempts POST or DELETE "/admin/resources"$"#,
        |w, _| {
            Box::pin(async move {
                let owner = w.users["owner-a@acme.test"].client.clone();
                let post_url = w.app().url("/admin/resources");
                let (post_st, _, post_body) = oauth::call(
                    owner
                        .post(post_url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "resource": "https://unauth.acme.test", "name": "Unauth" })),
                )
                .await;
                if post_st != 403 {
                    return Err(format!(
                        "expected POST /admin/resources by non-operator to fail with 403, got {post_st} {post_body}"
                    ));
                }
                let delete_url = w
                    .app()
                    .url("/admin/resources?resource=https%3A%2F%2Fglobal.acme.test%2Fapi");
                w.send(owner.delete(delete_url).header("sec-fetch-site", "same-origin"))
                    .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a client of "Acme" requests a token with resource "([^"]+)" or "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let owner = w.users["owner-a@acme.test"].client.clone();
                let (cid, key) =
                    oauth::create_api_key(w.app(), &owner, json!(["reports:read"])).await;
                let secret = oauth::secret_of(&key);
                let mut issued = Vec::new();
                for res in [&args[0], &args[1]] {
                    let (st, hdrs, tok) = oauth::token_request(
                        w.app(),
                        &[
                            ("grant_type", "client_credentials"),
                            ("scope", "reports:read"),
                            ("resource", res.as_str()),
                        ],
                        Some((&cid, &secret)),
                        None,
                    )
                    .await;
                    if st != 200 {
                        return Err(format!("resource token for {res} failed: {st} {tok}"));
                    }
                    let access_token = tok["access_token"]
                        .as_str()
                        .ok_or("missing access_token")?
                        .to_string();
                    issued.push(json!({ "resource": res, "accessToken": access_token }));
                    w.record_response(st, hdrs, tok.to_string());
                }
                w.tokens.insert("resource_tokens".into(), json!(issued));
                w.strings.insert("acme_key_cid".into(), cid);
                w.strings.insert("acme_key_secret".into(), secret);
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the issued access token "aud" claim should match the requested resource$"#,
        |w, _| {
            Box::pin(async move {
                let issued = w
                    .tokens
                    .get("resource_tokens")
                    .and_then(|v| v.as_array())
                    .ok_or("no issued resource tokens recorded")?;
                if issued.is_empty() {
                    return Err("issued resource tokens list is empty".into());
                }
                for entry in issued {
                    let expected = entry["resource"].as_str().ok_or("missing resource")?;
                    let token = entry["accessToken"].as_str().ok_or("missing accessToken")?;
                    let claims = oauth::claims_of(token);
                    if claims["aud"].as_str() != Some(expected) {
                        return Err(format!(
                            "expected aud '{expected}', got {:?}",
                            claims["aud"]
                        ));
                    }
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a client of "Globex" requests a token with resource "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let owner = w.users["owner-b@globex.test"].client.clone();
                let (cid, key) =
                    oauth::create_api_key(w.app(), &owner, json!(["reports:read"])).await;
                let (st, hdrs, tok) = oauth::token_request(
                    w.app(),
                    &[
                        ("grant_type", "client_credentials"),
                        ("scope", "reports:read"),
                        ("resource", &args[0]),
                    ],
                    Some((&cid, &oauth::secret_of(&key))),
                    None,
                )
                .await;
                w.record_response(st, hdrs, tok.to_string());
                Ok(())
            })
        },
    );

    reg.when(
        r#"^an admin attempts to register a resource URL containing a fragment "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let owner = w.users["owner-a@acme.test"].client.clone();
                let url = w.app().url("/organizations/current/resources");
                w.send(
                    owner
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "resource": args[0], "name": "Bad" })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^the platform operator deletes "([^"]+)" via DELETE "/admin/resources"$"#,
        |w, args| {
            Box::pin(async move {
                let op = w.users["op@platform.test"].client.clone();
                let url = w.app().url("/admin/resources");
                w.send(
                    op.delete(url)
                        .query(&[("resource", args[0].as_str())])
                        .header("sec-fetch-site", "same-origin"),
                )
                .await;
                if w.last_status != 204 {
                    return Err(format!("delete global resource: {}", w.last_status));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^subsequent token requests targeting "([^"]+)" should fail with 400 "invalid_target"$"#,
        |w, args| {
            Box::pin(async move {
                let cid = w.strings["acme_key_cid"].clone();
                let secret = w.strings["acme_key_secret"].clone();
                let (st, _, body) = oauth::token_request(
                    w.app(),
                    &[
                        ("grant_type", "client_credentials"),
                        ("scope", "reports:read"),
                        ("resource", &args[0]),
                    ],
                    Some((&cid, &secret)),
                    None,
                )
                .await;
                if st != 400 || body["error"].as_str() != Some("invalid_target") {
                    return Err(format!("expected 400 invalid_target, got {st} {body}"));
                }
                Ok(())
            })
        },
    );

    // ── Dynamic Client Registration (RFC 7591 & RFC 7592) ─────────────────

    reg.given(
        r#"^deployment registration policy is "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                w.update_global_settings(json!({
                    "clients": { "registration": { "policy": args[0] } }
                }))
                .await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^an admin of "Acme" mints an initial access token at POST "/admin/organizations/\{Acme_id\}/initial-access-tokens"$"#,
        |w, _| {
            Box::pin(async move {
                let owner = w.users["owner-a@acme.test"].client.clone();
                let oid = w.orgs["Acme"].clone();
                let (st, _, b) = oauth::call(
                    owner
                        .post(w.app().url(&format!("/admin/organizations/{oid}/initial-access-tokens")))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "maxUses": 2 })),
                )
                .await;
                if st != 201 {
                    return Err(format!("mint IAT failed: {st} {b}"));
                }
                w.strings
                    .insert("iat".into(), b["token"].as_str().unwrap().into());
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a client submits POST "/oauth/register" with that initial access token$"#,
        |w, _| {
            Box::pin(async move {
                let iat = w.strings["iat"].clone();
                let url = w.app().url("/oauth/register");
                w.send(
                    reqwest::Client::new()
                        .post(url)
                        .bearer_auth(iat)
                        .json(&json!({
                            "client_name": "Dynamic App",
                            "redirect_uris": ["https://dyn.acme.test/cb"],
                            "grant_types": ["authorization_code"],
                            "response_types": ["code"]
                        })),
                )
                .await;
                if w.last_status == 201 {
                    w.strings.insert(
                        "dcr_client_id".into(),
                        w.last_body["client_id"].as_str().unwrap().into(),
                    );
                    w.strings.insert(
                        "dcr_rat".into(),
                        w.last_body["registration_access_token"]
                            .as_str()
                            .unwrap()
                            .into(),
                    );
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response status should be 201 with "client_id", "registration_access_token", "registration_client_uri", and "Cache-Control: no-store"$"#,
        |w, _| {
            Box::pin(async move {
                let cc = w
                    .last_headers
                    .get(CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if w.last_status != 201
                    || w.last_body["client_id"].as_str().is_none()
                    || w.last_body["registration_access_token"].as_str().is_none()
                    || w.last_body["registration_client_uri"].as_str().is_none()
                    || !cc.contains("no-store")
                {
                    return Err(format!(
                        "unexpected DCR 201: {} cc='{cc}' body={}",
                        w.last_status, w.last_body
                    ));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^the client reads GET "/oauth/register/\{client_id\}" with its registration access token$"#,
        |w, _| {
            Box::pin(async move {
                let cid = w.strings["dcr_client_id"].clone();
                let rat = w.strings["dcr_rat"].clone();
                let url = w.app().url(&format!("/oauth/register/{cid}"));
                w.send(reqwest::Client::new().get(url).bearer_auth(rat))
                    .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^the client updates PUT "/oauth/register/\{client_id\}" with updated client_name$"#,
        |w, _| {
            Box::pin(async move {
                let cid = w.strings["dcr_client_id"].clone();
                let rat = w.strings["dcr_rat"].clone();
                let url = w.app().url(&format!("/oauth/register/{cid}"));
                w.send(
                    reqwest::Client::new()
                        .put(url)
                        .bearer_auth(rat)
                        .json(&json!({
                            "client_id": cid,
                            "client_name": "Dynamic App Renamed",
                            "redirect_uris": ["https://dyn.acme.test/cb"],
                            "grant_types": ["authorization_code"],
                            "response_types": ["code"]
                        })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^the client calls DELETE "/oauth/register/\{client_id\}"$"#,
        |w, _| {
            Box::pin(async move {
                let cid = w.strings["dcr_client_id"].clone();
                let rat = w.strings["dcr_rat"].clone();
                let url = w.app().url(&format!("/oauth/register/{cid}"));
                w.send(reqwest::Client::new().delete(url).bearer_auth(rat))
                    .await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^subsequent GET "/oauth/register/\{client_id\}" should return 401$"#,
        |w, _| {
            Box::pin(async move {
                let cid = w.strings["dcr_client_id"].clone();
                let rat = w.strings["dcr_rat"].clone();
                let url = w.app().url(&format!("/oauth/register/{cid}"));
                w.send(reqwest::Client::new().get(url).bearer_auth(rat))
                    .await;
                if w.last_status != 401 {
                    return Err(format!("expected 401 after delete, got {}", w.last_status));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^an admin lists GET "/admin/organizations/\{Acme_id\}/initial-access-tokens" and revokes an unused token via DELETE "/admin/organizations/\{Acme_id\}/initial-access-tokens/\{token_id\}"$"#,
        |w, _| {
            Box::pin(async move {
                let owner = w.users["owner-a@acme.test"].client.clone();
                let oid = w.orgs["Acme"].clone();
                let (st, _, created) = oauth::call(
                    owner
                        .post(w.app().url(&format!("/admin/organizations/{oid}/initial-access-tokens")))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "maxUses": 1 })),
                )
                .await;
                if st != 201 {
                    return Err(format!("create unused IAT: {st} {created}"));
                }
                let tid = created["tokenId"].as_str().unwrap().to_string();
                w.strings
                    .insert("revoked_iat".into(), created["token"].as_str().unwrap().into());
                let (st_l, _, list) = oauth::call(
                    owner.get(
                        w.app()
                            .url(&format!("/admin/organizations/{oid}/initial-access-tokens")),
                    ),
                )
                .await;
                if st_l != 200 || list.as_array().is_none_or(|a| a.is_empty()) {
                    return Err(format!("list IATs failed: {st_l} {list}"));
                }
                let (st_d, _, _) = oauth::call(
                    owner
                        .delete(w.app().url(&format!(
                            "/admin/organizations/{oid}/initial-access-tokens/{tid}"
                        )))
                        .header("sec-fetch-site", "same-origin"),
                )
                .await;
                if st_d != 204 {
                    return Err(format!("revoke IAT failed: {st_d}"));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^calling POST "/oauth/register" with the revoked initial access token should fail with status 401$"#,
        |w, _| {
            Box::pin(async move {
                let iat = w.strings["revoked_iat"].clone();
                let url = w.app().url("/oauth/register");
                w.send(
                    reqwest::Client::new()
                        .post(url)
                        .bearer_auth(iat)
                        .json(&json!({
                            "client_name": "Should Fail",
                            "redirect_uris": ["https://fail.acme.test/cb"]
                        })),
                )
                .await;
                if w.last_status != 401 {
                    return Err(format!("expected 401 for revoked IAT, got {}", w.last_status));
                }
                Ok(())
            })
        },
    );
}

async fn complete_auth_code_flow(
    w: &mut BddWorld,
    client_name: &str,
    email: &str,
    scope: &str,
) -> Result<(String, String, String), String> {
    let c = &w.clients[client_name];
    let cid = c.client_id.clone();
    let secret = c.client_secret.clone();
    let redirect = c.redirect_uri.clone();
    let password = w.users[email].password.clone();

    let auth = oidc::Authorize::new(&cid, &redirect).set("scope", scope);
    let verifier = auth.verifier.clone().unwrap();
    w.strings.insert("pkce_verifier".into(), verifier.clone());

    let browser = oidc::Browser::new(w.app());
    let login_page = browser.open(&auth.url(&w.app().base)).await.page();
    let consent_page = browser.login(&login_page, email, &password).await.page();
    let landing = browser.approve(&consent_page).await;
    let code = landing
        .param("code")
        .ok_or_else(|| format!("missing code in authorize landing: {landing:?}"))?;

    let (st, _, tok) = oidc::exchange(
        w.app(),
        &cid,
        secret.as_deref(),
        &code,
        &redirect,
        Some(&verifier),
        &[],
    )
    .await;
    if st != 200 {
        return Err(format!("code exchange failed: {st} {tok}"));
    }
    let at = tok["access_token"].as_str().unwrap().to_string();
    let rt = tok["refresh_token"].as_str().unwrap_or("").to_string();
    Ok((code, at, rt))
}
