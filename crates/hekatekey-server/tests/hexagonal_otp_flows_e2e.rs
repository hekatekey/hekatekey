//! End-to-end tests for Phase 2 of the hexagonal OTP architecture:
//!
//! 1. Headless passwordless Email, WhatsApp (live `MetaWhatsAppOtpAdapter`
//!    against a local mock Meta Graph API server), and Telegram (live
//!    `TelegramOtpAdapter` in Gateway mode against a local mock Telegram
//!    Gateway API server) -> OIDC authorization code -> real verified JWT +
//!    `/oauth/userinfo` (`amr` contains `"otp"`, `phone_number` &
//!    `phone_number_verified: true`).
//! 2. Strict anti-enumeration across non-existent email, unverified email,
//!    unverified phone, and disabled accounts.
//! 3. Brute-force 5-attempt burn, single-use replay rejection, per-interaction
//!    rate limiting, and non-bypass of enrolled TOTP & mandatory realm MFA
//!    (`CONFIGURE_TOTP`).
//! 4. Hosted OIDC login pages (`/oauth/login/otp` + `/oauth/login/otp/verify`)
//!    under `script-src 'none'` CSP with localized channel labels (`Email`,
//!    `SMS`, `WhatsApp`, `Telegram`).
//! 5. Secondary MFA via OTP (`telegram`, `email`, `whatsapp`) alongside TOTP
//!    (both Headless & Hosted) elevating sessions to LoA 2 (`amr` includes
//!    `"pwd"`, `"otp"`, `"mfa"`), plus same-channel reuse prevention.
//! 6. Self-service phone verification (`/auth/profile/phone/send-code` +
//!    `/auth/profile/phone/verify-code` supporting `sms`, `whatsapp`,
//!    `telegram`) with `409 Conflict` duplicate guard, per-`jti` 5-attempt
//!    burn, atomic `jwt_replay` consumption, and immediate Telegram/WhatsApp
//!    login enablement.
//! 7. Concurrency regression tests (`tokio::join!`) proving strict atomic
//!    single-use consumption and strict 5-attempt lockout under parallel
//!    verification requests.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::extract::State as AxumState;
use axum::http::{HeaderMap as AxumHeaderMap, StatusCode as AxumStatusCode, Uri as AxumUri};
use axum::routing::post as axum_post;
use axum::{Json as AxumJson, Router as AxumRouter};
use hekatekey_core::Error;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::otp_channel::{OtpChannel, OtpDelivery, OtpPurpose, OtpSender};
use hekatekey_server::otp_adapters::meta_whatsapp::{
    MetaWhatsAppConfig, MetaWhatsAppOtpAdapter, DEFAULT_META_GRAPH_API_VERSION,
    DEFAULT_META_WHATSAPP_TIMEOUT,
};
use hekatekey_server::otp_adapters::telegram::{
    TelegramConfig, TelegramMode, TelegramOtpAdapter, DEFAULT_TELEGRAM_TIMEOUT,
};
use hekatekey_server::otp_adapters::CompositeOtpSender;
use hekatekey_server::outbound::Outbound;
use hekatekey_server::testing::oidc::{
    exchange, make_operator, register, set_policy, signup, verify_with_jwks, web_client, Authorize,
    Browser, Landing, Page, PASSWORD,
};
use hekatekey_server::testing::scim::send;
use hekatekey_server::testing::{self, Stored};
use scraper::Selector;
use serde_json::{json, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

const REDIRECT_URI: &str = "https://app.example.test/callback";
const HEADLESS_ORIGIN: &str = "https://app.example.test";
const HEADLESS_LOGIN_URI: &str = "https://app.example.test/login";

#[derive(Clone, Debug)]
struct CapturedOtp {
    channel: OtpChannel,
    recipient: String,
    code: String,
    purpose: OtpPurpose,
}

#[derive(Default)]
struct RecordingOtpSender {
    channels: Vec<OtpChannel>,
    deliveries: Mutex<Vec<CapturedOtp>>,
}

impl RecordingOtpSender {
    fn for_channels(channels: Vec<OtpChannel>) -> Arc<Self> {
        Arc::new(Self {
            channels,
            deliveries: Mutex::new(Vec::new()),
        })
    }

    fn all_channels() -> Arc<Self> {
        Self::for_channels(vec![
            OtpChannel::Email,
            OtpChannel::Sms,
            OtpChannel::WhatsApp,
            OtpChannel::Telegram,
        ])
    }

    fn take_last(&self) -> Option<CapturedOtp> {
        self.deliveries.lock().unwrap().pop()
    }

    fn count(&self) -> usize {
        self.deliveries.lock().unwrap().len()
    }

    fn clear(&self) {
        self.deliveries.lock().unwrap().clear();
    }
}

#[async_trait]
impl OtpSender for RecordingOtpSender {
    async fn send(&self, delivery: &OtpDelivery) -> Result<(), Error> {
        if !self.channels.contains(&delivery.channel) {
            return Err(Error::bad_request("unsupported test OTP channel"));
        }
        self.deliveries.lock().unwrap().push(CapturedOtp {
            channel: delivery.channel,
            recipient: delivery.recipient.clone(),
            code: delivery.code.clone(),
            purpose: delivery.purpose,
        });
        Ok(())
    }

    fn supports(&self, channel: OtpChannel) -> bool {
        self.channels.contains(&channel)
    }
}

#[derive(Default)]
struct MockWireCapture {
    requests: Mutex<Vec<(String, String, Value)>>,
}

impl MockWireCapture {
    fn last_request(&self) -> Option<(String, String, Value)> {
        self.requests.lock().unwrap().last().cloned()
    }
}

async fn start_mock_meta_whatsapp() -> (String, Arc<MockWireCapture>) {
    let cap = Arc::new(MockWireCapture::default());
    let app = AxumRouter::new()
        .route(
            "/{version}/{phone_id}/messages",
            axum_post(
                |AxumState(cap): AxumState<Arc<MockWireCapture>>,
                 uri: AxumUri,
                 headers: AxumHeaderMap,
                 AxumJson(body): AxumJson<Value>| async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    cap.requests
                        .lock()
                        .unwrap()
                        .push((uri.path().to_string(), auth, body));
                    (
                        AxumStatusCode::OK,
                        AxumJson(json!({ "messages": [{ "id": "wamid.e2e001" }] })),
                    )
                },
            ),
        )
        .with_state(cap.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), cap)
}

async fn start_mock_telegram_gateway() -> (String, Arc<MockWireCapture>) {
    let cap = Arc::new(MockWireCapture::default());
    let app = AxumRouter::new()
        .route(
            "/sendVerificationMessage",
            axum_post(
                |AxumState(cap): AxumState<Arc<MockWireCapture>>,
                 uri: AxumUri,
                 headers: AxumHeaderMap,
                 AxumJson(body): AxumJson<Value>| async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    cap.requests
                        .lock()
                        .unwrap()
                        .push((uri.path().to_string(), auth, body));
                    (
                        AxumStatusCode::OK,
                        AxumJson(json!({ "ok": true, "result": { "request_id": "tg_e2e_001" } })),
                    )
                },
            ),
        )
        .with_state(cap.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), cap)
}

/// Start a headless OIDC interaction and return `(interaction_id, browser, authorize_req)`.
async fn start_headless_interaction_with(
    app: &testing::App,
    auth: Authorize,
) -> (String, Browser, Authorize) {
    let browser = Browser::new(app);
    let landing = browser.open(&auth.url(&app.base)).await;
    let (url, params) = landing.client();
    assert!(
        url.starts_with(HEADLESS_LOGIN_URI),
        "expected redirect to headlessLoginUri, got {url}"
    );
    let id = params
        .iter()
        .find(|(k, _)| k == "interaction")
        .map(|(_, v)| v.clone())
        .expect("interaction query param");
    (id, browser, auth)
}

async fn start_headless_interaction(
    app: &testing::App,
    client_id: &str,
    scope: &str,
) -> (String, Browser, Authorize) {
    let auth = Authorize::new(client_id, REDIRECT_URI).set("scope", scope);
    start_headless_interaction_with(app, auth).await
}

async fn exchange_ok(
    app: &testing::App,
    client_id: &str,
    client_secret: Option<&str>,
    code: &str,
    redirect_uri: &str,
    verifier: Option<&str>,
) -> Value {
    let (status, _, body) = exchange(
        app,
        client_id,
        client_secret,
        code,
        redirect_uri,
        verifier,
        &[],
    )
    .await;
    assert_eq!(status, 200, "token exchange failed: {body}");
    body
}

async fn submit_form(
    browser: &Browser,
    page: &Page,
    selector: &str,
    fields: &[(&str, &str)],
) -> Landing {
    let (action, mut data) = {
        let html = page.html();
        let form = html
            .select(&Selector::parse(selector).unwrap())
            .next()
            .unwrap_or_else(|| panic!("no form matching `{selector}` on {}", page.url));
        let action = form.value().attr("action").unwrap_or(&page.url).to_string();
        let data: Vec<(String, String)> = form
            .select(&Selector::parse("input[type=hidden]").unwrap())
            .filter_map(|input| {
                Some((
                    input.value().attr("name")?.to_string(),
                    input.value().attr("value").unwrap_or_default().to_string(),
                ))
            })
            .collect();
        (action, data)
    };
    for (name, value) in fields {
        data.retain(|(k, _)| k != name);
        data.push((name.to_string(), value.to_string()));
    }
    let response = browser.post_form(&action, &data).await;
    browser.follow(response).await
}

async fn finish_headless_code(browser: &Browser, step_json: &Value) -> String {
    assert_eq!(step_json["step"], "complete", "{step_json}");
    let resume = step_json["redirectTo"]
        .as_str()
        .expect("redirectTo resume URL");
    let landing = browser.open(resume).await;
    landing.param("code").expect("OIDC authorization code")
}

async fn enroll_totp(app: &testing::App, user_api: &reqwest::Client) -> String {
    let start = send(
        user_api
            .post(app.url("/auth/mfa/enroll"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(start.status, 200, "{}", start.text);
    let secret = start.body["secret"].as_str().unwrap().to_string();
    let code = generate_current_totp_code(&secret, chrono::Utc::now()).unwrap();
    let confirm = send(
        user_api
            .post(app.url("/auth/mfa/confirm"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "code": code })),
    )
    .await;
    assert_eq!(confirm.status, 200, "{}", confirm.text);
    secret
}

#[tokio::test(flavor = "multi_thread")]
async fn headless_passwordless_email_meta_whatsapp_and_telegram_gateway_e2e() {
    let Some(db) = testing::database("hex_otp_headless").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let (meta_base, meta_cap) = start_mock_meta_whatsapp().await;
    let (tg_base, tg_cap) = start_mock_telegram_gateway().await;
    let email_sms_recorder =
        RecordingOtpSender::for_channels(vec![OtpChannel::Email, OtpChannel::Sms]);

    let meta_adapter = Arc::new(
        MetaWhatsAppOtpAdapter::new(
            MetaWhatsAppConfig {
                phone_number_id: "123456789012345".into(),
                access_token: Zeroizing::new("EAA_e2e_meta_secret_token".into()),
                template_name: "auth_otp_code".into(),
                template_language: "en_US".into(),
                include_button_param: true,
                api_version: DEFAULT_META_GRAPH_API_VERSION.into(),
                api_base_url: meta_base,
                timeout: DEFAULT_META_WHATSAPP_TIMEOUT,
            },
            Arc::new(Outbound::default()),
        )
        .unwrap(),
    );

    let telegram_adapter = Arc::new(
        TelegramOtpAdapter::new(
            TelegramConfig {
                mode: TelegramMode::Gateway,
                token: Zeroizing::new("tg_e2e_gateway_secret_token".into()),
                api_base_url: Some(tg_base),
                timeout: DEFAULT_TELEGRAM_TIMEOUT,
            },
            Arc::new(Outbound::default()),
        )
        .unwrap(),
    );

    let composite = Arc::new(
        CompositeOtpSender::new()
            .with_adapter(email_sms_recorder.clone())
            .with_adapter(meta_adapter)
            .with_adapter(telegram_adapter),
    );

    let app = testing::spawn_with_routes(
        &db,
        json!({}),
        |s| s.with_otp_sender(composite),
        Default::default(),
    )
    .await;

    let alice = signup(&app, "alice-otp@example.test", "Acme").await;
    make_operator(&app, &alice).await;
    let alice_uid = Uuid::parse_str(&alice.user_id).unwrap();

    // Mark Alice's email and phone verified.
    db.storage()
        .oidc
        .set_email_verified(alice_uid, true)
        .await
        .unwrap();
    let phone = "+5511999991234";
    let verify_phone = send(
        alice
            .api
            .put(app.url(&format!("/admin/users/{}/profile", alice.user_id)))
            .json(&json!({ "phoneNumber": phone, "phoneNumberVerified": true })),
    )
    .await;
    assert_eq!(verify_phone.status, 200, "{}", verify_phone.text);

    let (client_id, client_secret) = register(&app, &alice, web_client(REDIRECT_URI)).await;
    set_policy(
        &app,
        &alice,
        &client_id,
        json!({
            "firstParty": true,
            "headlessLoginUri": HEADLESS_LOGIN_URI,
            "headlessOrigins": [HEADLESS_ORIGIN]
        }),
    )
    .await;

    // 1. CORS preflight on `/oauth/interactions/{id}/otp/send`.
    let (id, browser, auth) = start_headless_interaction(&app, &client_id, "openid email").await;
    let preflight = browser
        .http
        .request(
            reqwest::Method::OPTIONS,
            app.url(&format!("/oauth/interactions/{id}/otp/send")),
        )
        .header("origin", HEADLESS_ORIGIN)
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), 204);
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some(HEADLESS_ORIGIN)
    );

    // 2. Describe step=login exposes all 4 channels: email, sms, whatsapp, telegram.
    let desc: Value = browser
        .http
        .get(app.url(&format!("/oauth/interactions/{id}")))
        .header("origin", HEADLESS_ORIGIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(desc["step"], "login");
    assert_eq!(
        desc["otpChannels"],
        json!(["email", "sms", "whatsapp", "telegram"])
    );
    let csrf = desc["csrf"].as_str().unwrap().to_string();

    // 3. Headless Passwordless Email OTP -> OIDC code -> real verified JWT (`amr: ["otp"]`).
    let send_res: Value = browser
        .http
        .post(app.url(&format!("/oauth/interactions/{id}/otp/send")))
        .header("origin", HEADLESS_ORIGIN)
        .json(&json!({
            "csrf": csrf,
            "channel": "email",
            "identifier": "alice-otp@example.test"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(send_res["step"], "otp_verify");
    assert_eq!(send_res["channel"], "email");
    assert_ne!(send_res["recipient"], "alice-otp@example.test");

    let sent_email = email_sms_recorder
        .take_last()
        .expect("email OTP should have been sent");
    assert_eq!(sent_email.channel, OtpChannel::Email);
    assert_eq!(sent_email.recipient, "alice-otp@example.test");
    assert_eq!(sent_email.purpose, OtpPurpose::Login);

    let verify_res: Value = browser
        .http
        .post(app.url(&format!("/oauth/interactions/{id}/otp/verify")))
        .header("origin", HEADLESS_ORIGIN)
        .json(&json!({
            "csrf": csrf,
            "code": sent_email.code
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = finish_headless_code(&browser, &verify_res).await;
    let tokens = exchange_ok(
        &app,
        &client_id,
        client_secret.as_deref(),
        &code,
        REDIRECT_URI,
        auth.verifier.as_deref(),
    )
    .await;
    let id_claims = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert!(id_claims["amr"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "otp"));

    // 4. Headless Passwordless WhatsApp OTP via live `MetaWhatsAppOtpAdapter`
    //    -> JWT + `/oauth/userinfo` with `phone_number` + `phone_number_verified: true`.
    let phone_claims_param = r#"{"id_token":{"phone_number":null,"phone_number_verified":null}}"#;
    let (id_wa, browser_wa, auth_wa) = start_headless_interaction_with(
        &app,
        Authorize::new(&client_id, REDIRECT_URI)
            .set("scope", "openid phone")
            .set("claims", phone_claims_param),
    )
    .await;
    let desc_wa: Value = browser_wa
        .http
        .get(app.url(&format!("/interaction/{id_wa}")))
        .header("origin", HEADLESS_ORIGIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let csrf_wa = desc_wa["csrf"].as_str().unwrap().to_string();

    let wa_send = browser_wa
        .http
        .post(app.url(&format!("/interaction/{id_wa}/otp/send")))
        .header("origin", HEADLESS_ORIGIN)
        .json(&json!({
            "csrf": csrf_wa,
            "channel": "whatsapp",
            "identifier": "+55 11 99999-1234"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wa_send.status(), 200);
    let wa_json: Value = wa_send.json().await.unwrap();
    assert_eq!(wa_json["step"], "otp_verify");
    assert_eq!(wa_json["channel"], "whatsapp");

    // Verify official Meta Graph API wire request.
    let (meta_path, meta_auth, meta_body) = meta_cap
        .last_request()
        .expect("Meta WhatsApp mock should have received POST");
    assert_eq!(meta_path, "/v22.0/123456789012345/messages");
    assert_eq!(meta_auth, "Bearer EAA_e2e_meta_secret_token");
    assert_eq!(meta_body["messaging_product"], "whatsapp");
    assert_eq!(meta_body["to"], "5511999991234");
    assert_eq!(meta_body["template"]["name"], "auth_otp_code");
    let wa_code = meta_body["template"]["components"][0]["parameters"][0]["text"]
        .as_str()
        .expect("6-digit OTP code in Meta template body parameter")
        .to_string();

    let wa_verify: Value = browser_wa
        .http
        .post(app.url(&format!("/interaction/{id_wa}/otp/verify")))
        .header("origin", HEADLESS_ORIGIN)
        .json(&json!({ "csrf": csrf_wa, "code": wa_code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code_wa = finish_headless_code(&browser_wa, &wa_verify).await;
    let tokens_wa = exchange_ok(
        &app,
        &client_id,
        client_secret.as_deref(),
        &code_wa,
        REDIRECT_URI,
        auth_wa.verifier.as_deref(),
    )
    .await;
    let id_claims_wa = verify_with_jwks(&app, tokens_wa["id_token"].as_str().unwrap()).await;
    assert_eq!(id_claims_wa["phone_number"], phone);
    assert_eq!(id_claims_wa["phone_number_verified"], true);
    assert!(id_claims_wa["amr"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "otp"));

    let userinfo: Value = reqwest::Client::new()
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(tokens_wa["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(userinfo["phone_number"], phone);
    assert_eq!(userinfo["phone_number_verified"], true);

    // 5. Headless Passwordless Telegram OTP via live `TelegramOtpAdapter` (Gateway mode)
    //    -> official `/sendVerificationMessage` -> real verified JWT!
    let (id_tg, browser_tg, auth_tg) = start_headless_interaction_with(
        &app,
        Authorize::new(&client_id, REDIRECT_URI)
            .set("scope", "openid phone")
            .set("claims", phone_claims_param),
    )
    .await;
    let desc_tg: Value = browser_tg
        .http
        .get(app.url(&format!("/interaction/{id_tg}")))
        .header("origin", HEADLESS_ORIGIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let csrf_tg = desc_tg["csrf"].as_str().unwrap().to_string();

    let tg_send = browser_tg
        .http
        .post(app.url(&format!("/interaction/{id_tg}/otp/send")))
        .header("origin", HEADLESS_ORIGIN)
        .json(&json!({
            "csrf": csrf_tg,
            "channel": "telegram",
            "identifier": phone
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tg_send.status(), 200);
    let (tg_path, tg_auth, tg_body) = tg_cap
        .last_request()
        .expect("Telegram Gateway mock should have received POST");
    assert_eq!(tg_path, "/sendVerificationMessage");
    assert_eq!(tg_auth, "Bearer tg_e2e_gateway_secret_token");
    assert_eq!(tg_body["phone_number"], phone);
    assert_eq!(tg_body["ttl"], 300);
    let tg_code = tg_body["code"].as_str().unwrap().to_string();

    let tg_verify: Value = browser_tg
        .http
        .post(app.url(&format!("/interaction/{id_tg}/otp/verify")))
        .header("origin", HEADLESS_ORIGIN)
        .json(&json!({ "csrf": csrf_tg, "code": tg_code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code_tg = finish_headless_code(&browser_tg, &tg_verify).await;
    let tokens_tg = exchange_ok(
        &app,
        &client_id,
        client_secret.as_deref(),
        &code_tg,
        REDIRECT_URI,
        auth_tg.verifier.as_deref(),
    )
    .await;
    let id_claims_tg = verify_with_jwks(&app, tokens_tg["id_token"].as_str().unwrap()).await;
    assert_eq!(id_claims_tg["phone_number"], phone);
    assert_eq!(id_claims_tg["phone_number_verified"], true);
    assert!(id_claims_tg["amr"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "otp"));

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn anti_enumeration_brute_force_rate_limit_and_mfa_non_bypass_e2e() {
    let Some(db) = testing::database("hex_otp_hardening").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let recorder = RecordingOtpSender::all_channels();
    let app = testing::spawn_with_routes(
        &db,
        json!({}),
        |s| s.with_otp_sender(recorder.clone()),
        Default::default(),
    )
    .await;

    let op = signup(&app, "op-otp@example.test", "SecOrg").await;
    make_operator(&app, &op).await;
    let op_uid = Uuid::parse_str(&op.user_id).unwrap();
    db.storage()
        .oidc
        .set_email_verified(op_uid, true)
        .await
        .unwrap();

    // Unverified user with an unverified phone number.
    let unverified = signup(&app, "unverified@example.test", "SecOrg2").await;
    let set_unv_phone = send(
        unverified
            .api
            .put(app.url("/auth/profile"))
            .json(&json!({ "phoneNumber": "+5511988887777" })),
    )
    .await;
    assert_eq!(set_unv_phone.status, 200);

    // Disabled user with verified email.
    let disabled = signup(&app, "disabled-otp@example.test", "SecOrg3").await;
    let disabled_uid = Uuid::parse_str(&disabled.user_id).unwrap();
    db.storage()
        .oidc
        .set_email_verified(disabled_uid, true)
        .await
        .unwrap();
    let disable_res = send(
        op.api
            .post(app.url(&format!("/admin/users/{}/disable", disabled.user_id)))
            .json(&json!({})),
    )
    .await;
    assert!(
        disable_res.status == 200 || disable_res.status == 204,
        "{}",
        disable_res.text
    );

    let (client_id, client_secret) = register(&app, &op, web_client(REDIRECT_URI)).await;
    set_policy(
        &app,
        &op,
        &client_id,
        json!({
            "firstParty": true,
            "allOrganizations": true,
            "headlessLoginUri": HEADLESS_LOGIN_URI,
            "headlessOrigins": [HEADLESS_ORIGIN]
        }),
    )
    .await;

    // 1. Strict anti-enumeration: non-existent email, unverified email,
    //    unverified phone (sms & telegram), disabled user.
    for (channel, identifier) in [
        ("email", "nobody@example.test"),
        ("email", "unverified@example.test"),
        ("sms", "+5511988887777"),
        ("telegram", "+5511988887777"),
        ("email", "disabled-otp@example.test"),
    ] {
        recorder.clear();
        let (id, browser, _) = start_headless_interaction(&app, &client_id, "openid").await;
        let desc: Value = browser
            .http
            .get(app.url(&format!("/interaction/{id}")))
            .header("origin", HEADLESS_ORIGIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let csrf = desc["csrf"].as_str().unwrap().to_string();
        let res = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/send")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({ "csrf": csrf, "channel": channel, "identifier": identifier }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200, "anti-enumeration must return 200");
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["step"], "otp_verify");
        assert_eq!(body["channel"], channel);
        assert_eq!(
            recorder.count(),
            0,
            "no OTP should be sent for ineligible identifier {identifier}"
        );
        let verify = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/verify")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({ "csrf": csrf, "code": "000000" }))
            .send()
            .await
            .unwrap();
        assert_eq!(verify.status(), 400);
    }

    // 2. Five wrong attempts burn the challenge so the valid code on attempt 6 fails.
    {
        recorder.clear();
        let (id, browser, _) = start_headless_interaction(&app, &client_id, "openid").await;
        let desc: Value = browser
            .http
            .get(app.url(&format!("/interaction/{id}")))
            .header("origin", HEADLESS_ORIGIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let csrf = desc["csrf"].as_str().unwrap().to_string();
        let send_r = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/send")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({
                "csrf": csrf,
                "channel": "email",
                "identifier": "op-otp@example.test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(send_r.status(), 200);
        let real_code = recorder.take_last().unwrap().code;
        let wrong_code = if real_code == "000000" {
            "111111"
        } else {
            "000000"
        };
        for _ in 0..5 {
            let bad = browser
                .http
                .post(app.url(&format!("/interaction/{id}/otp/verify")))
                .header("origin", HEADLESS_ORIGIN)
                .json(&json!({ "csrf": csrf, "code": wrong_code }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad.status(), 400);
        }
        let sixth = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/verify")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({ "csrf": csrf, "code": real_code }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            sixth.status(),
            400,
            "burned challenge must reject real code"
        );
    }

    // 3. Per-interaction send rate limit (>5 sends on one interaction returns 429).
    {
        let (id, browser, _) = start_headless_interaction(&app, &client_id, "openid").await;
        let desc: Value = browser
            .http
            .get(app.url(&format!("/interaction/{id}")))
            .header("origin", HEADLESS_ORIGIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let csrf = desc["csrf"].as_str().unwrap().to_string();
        for attempt in 1..=5 {
            let r = browser
                .http
                .post(app.url(&format!("/interaction/{id}/otp/send")))
                .header("origin", HEADLESS_ORIGIN)
                .json(&json!({
                    "csrf": csrf,
                    "channel": "email",
                    "identifier": format!("rl-{attempt}@example.test")
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
        }
        let over = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/send")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({
                "csrf": csrf,
                "channel": "email",
                "identifier": "rl-6@example.test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(over.status(), 429, "6th send on same interaction must 429");
    }

    // 4. Enrolled TOTP is NEVER bypassed by passwordless Email OTP login;
    //    same-channel reuse is blocked; consumed OTP cannot be replayed.
    {
        let totp_user = signup(&app, "totp-otp@example.test", "MfaOrg").await;
        let totp_uid = Uuid::parse_str(&totp_user.user_id).unwrap();
        db.storage()
            .oidc
            .set_email_verified(totp_uid, true)
            .await
            .unwrap();
        let totp_secret = enroll_totp(&app, &totp_user.api).await;

        recorder.clear();
        let (id, browser, auth) = start_headless_interaction(&app, &client_id, "openid").await;
        let desc: Value = browser
            .http
            .get(app.url(&format!("/interaction/{id}")))
            .header("origin", HEADLESS_ORIGIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let csrf = desc["csrf"].as_str().unwrap().to_string();

        let send_r = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/send")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({
                "csrf": csrf,
                "channel": "email",
                "identifier": "totp-otp@example.test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(send_r.status(), 200);
        let otp_code = recorder.take_last().unwrap().code;

        let after_otp: Value = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/verify")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({ "csrf": csrf, "code": otp_code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            after_otp["step"], "mfa",
            "OTP login must not bypass enrolled TOTP: {after_otp}"
        );
        let methods = after_otp["mfaMethods"].as_array().unwrap();
        assert!(methods.iter().any(|m| m == "totp"));
        assert!(
            !methods.iter().any(|m| m == "email"),
            "primary OTP channel must not be offered as 2nd factor: {after_otp}"
        );
        let reuse_try = browser
            .http
            .post(app.url(&format!("/interaction/{id}/mfa/otp/send")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({ "csrf": csrf, "channel": "email" }))
            .send()
            .await
            .unwrap();
        assert_eq!(reuse_try.status(), 400);

        let replay = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/verify")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({ "csrf": csrf, "code": otp_code }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), 400);

        let totp_code = generate_current_totp_code(
            &totp_secret,
            chrono::Utc::now() + chrono::Duration::seconds(30),
        )
        .unwrap();
        let done: Value = browser
            .http
            .post(app.url(&format!("/interaction/{id}/mfa")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({ "csrf": csrf, "code": totp_code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = finish_headless_code(&browser, &done).await;
        let tokens = exchange_ok(
            &app,
            &client_id,
            client_secret.as_deref(),
            &code,
            REDIRECT_URI,
            auth.verifier.as_deref(),
        )
        .await;
        let claims = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
        let amr = claims["amr"].as_array().unwrap();
        assert!(amr.iter().any(|v| v == "otp"), "{claims}");
        assert!(amr.iter().any(|v| v == "mfa"), "{claims}");
        assert_eq!(claims["acr"], "urn:hekatekey:acr:2fa");
    }

    // 5. Mandatory `CONFIGURE_TOTP` required action is NEVER bypassed by OTP login.
    {
        let pending_mfa_user = signup(&app, "must-enroll-mfa@example.test", "MustMfaOrg").await;
        let uid = Uuid::parse_str(&pending_mfa_user.user_id).unwrap();
        let org_id = Uuid::parse_str(&pending_mfa_user.org).unwrap();
        db.storage()
            .oidc
            .set_email_verified(uid, true)
            .await
            .unwrap();
        let storage = db.storage();
        let ra_store = storage
            .required_actions
            .as_ref()
            .expect("required_actions store");
        let existing = ra_store.realm_actions(org_id).await.unwrap();
        let mut updated = existing.clone();
        updated.push(hekatekey_identity::required_actions::RealmAction {
            action: hekatekey_identity::required_actions::RequiredAction::ConfigureTotp,
            enabled: true,
            default_action: false,
            priority: 10,
            name: "Configure OTP".to_string(),
        });
        assert!(ra_store
            .set_realm_actions(org_id, &existing, &updated)
            .await
            .unwrap());
        ra_store
            .change_demanded(
                org_id,
                uid,
                &[hekatekey_identity::required_actions::RequiredAction::ConfigureTotp],
                &[],
            )
            .await
            .unwrap();

        recorder.clear();
        let (id, browser, _) = start_headless_interaction(&app, &client_id, "openid").await;
        let desc: Value = browser
            .http
            .get(app.url(&format!("/interaction/{id}")))
            .header("origin", HEADLESS_ORIGIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let csrf = desc["csrf"].as_str().unwrap().to_string();

        let send_r = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/send")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({
                "csrf": csrf,
                "channel": "email",
                "identifier": "must-enroll-mfa@example.test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(send_r.status(), 200);
        let otp_code = recorder.take_last().unwrap().code;

        let after_otp: Value = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/verify")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({ "csrf": csrf, "code": otp_code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let resume = after_otp["redirectTo"].as_str().expect("resume URL");
        let landing = browser.open(resume).await;
        let action_page = landing.page();
        assert_eq!(action_page.status, 200);
        assert!(
            action_page.url.contains("/login/action"),
            "OTP login must enforce CONFIGURE_TOTP action instead of issuing a code: {}",
            action_page.url
        );
    }

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hosted_otp_login_and_secondary_otp_mfa_e2e() {
    let Some(db) = testing::database("hex_otp_hosted_mfa").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let recorder = RecordingOtpSender::all_channels();
    let app = testing::spawn_with_routes(
        &db,
        json!({}),
        |s| s.with_otp_sender(recorder.clone()),
        Default::default(),
    )
    .await;

    let bob = signup(&app, "bob-hosted@example.test", "HostedOrg").await;
    make_operator(&app, &bob).await;
    let bob_uid = Uuid::parse_str(&bob.user_id).unwrap();
    db.storage()
        .oidc
        .set_email_verified(bob_uid, true)
        .await
        .unwrap();
    let phone = "+5511966665555";
    let set_phone = send(
        bob.api
            .put(app.url(&format!("/admin/users/{}/profile", bob.user_id)))
            .json(&json!({ "phoneNumber": phone, "phoneNumberVerified": true })),
    )
    .await;
    assert_eq!(set_phone.status, 200);

    let (hosted_cid, hosted_secret) = register(&app, &bob, web_client(REDIRECT_URI)).await;
    set_policy(&app, &bob, &hosted_cid, json!({ "firstParty": true })).await;

    // 1. Hosted `/oauth/login/otp` + `/oauth/login/otp/verify` under `script-src 'none'` CSP
    //    renders all 4 channels including Telegram.
    {
        recorder.clear();
        let browser = Browser::new(&app);
        let auth = Authorize::new(&hosted_cid, REDIRECT_URI).set("scope", "openid email");
        let login_page = browser.open(&auth.url(&app.base)).await.page();
        assert_eq!(login_page.status, 200);
        let otp_link = login_page
            .attr("a[href*='/oauth/login/otp']", "href")
            .expect("login page should offer one-time code sign-in link");

        let otp_page = browser.open(&otp_link).await.page();
        assert_eq!(otp_page.status, 200);
        let csp = otp_page
            .headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            csp.contains("script-src 'none'"),
            "hosted OTP login page must enforce script-src 'none', got: {csp}"
        );
        assert!(
            otp_page.has("option[value='telegram']"),
            "hosted OTP page must include Telegram channel option"
        );
        assert!(otp_page.body.contains("Telegram"));

        let after_send = submit_form(
            &browser,
            &otp_page,
            "form[action$='/oauth/login/otp']",
            &[("channel", "telegram"), ("identifier", phone)],
        )
        .await
        .page();
        assert_eq!(after_send.status, 200);
        assert!(after_send.has("form[action$='/oauth/login/otp/verify']"));

        let code_sent = recorder.take_last().expect("hosted Telegram OTP delivered");
        assert_eq!(code_sent.channel, OtpChannel::Telegram);
        assert_eq!(code_sent.recipient, phone);

        let landing = submit_form(
            &browser,
            &after_send,
            "form[action$='/oauth/login/otp/verify']",
            &[("code", &code_sent.code)],
        )
        .await;
        let auth_code = landing.param("code").expect("OIDC authorization code");
        let tokens = exchange_ok(
            &app,
            &hosted_cid,
            hosted_secret.as_deref(),
            &auth_code,
            REDIRECT_URI,
            auth.verifier.as_deref(),
        )
        .await;
        let claims = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
        assert!(claims["amr"].as_array().unwrap().iter().any(|v| v == "otp"));
    }

    // 2. Enroll TOTP on Bob so password login enters `Step::SecondFactor`,
    //    then complete 2FA via **Telegram OTP** (Headless) and **Email OTP** (Hosted)!
    let _totp_secret = enroll_totp(&app, &bob.api).await;

    // 2a. Headless Secondary MFA via Telegram OTP -> LoA 2 (`amr: ["pwd", "otp", "mfa"]`).
    {
        let (hl_cid, hl_secret) = register(&app, &bob, web_client(REDIRECT_URI)).await;
        set_policy(
            &app,
            &bob,
            &hl_cid,
            json!({
                "firstParty": true,
                "headlessLoginUri": HEADLESS_LOGIN_URI,
                "headlessOrigins": [HEADLESS_ORIGIN]
            }),
        )
        .await;

        recorder.clear();
        let (id, browser, auth) = start_headless_interaction(&app, &hl_cid, "openid").await;
        let desc: Value = browser
            .http
            .get(app.url(&format!("/oauth/interactions/{id}")))
            .header("origin", HEADLESS_ORIGIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let csrf = desc["csrf"].as_str().unwrap().to_string();

        let after_pw: Value = browser
            .http
            .post(app.url(&format!("/oauth/interactions/{id}/login")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({
                "csrf": csrf,
                "email": "bob-hosted@example.test",
                "password": PASSWORD
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_pw["step"], "mfa");
        let mfa_methods = after_pw["mfaMethods"].as_array().unwrap();
        for expected in ["totp", "email", "sms", "whatsapp", "telegram"] {
            assert!(
                mfa_methods.iter().any(|m| m == expected),
                "expected {expected} in mfaMethods: {after_pw}"
            );
        }

        let send_mfa: Value = browser
            .http
            .post(app.url(&format!("/oauth/interactions/{id}/mfa/otp/send")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({ "csrf": csrf, "channel": "telegram" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(send_mfa["step"], "mfa");
        assert_eq!(send_mfa["otpPending"]["channel"], "telegram");

        let mfa_otp = recorder.take_last().expect("Telegram MFA OTP sent");
        assert_eq!(mfa_otp.channel, OtpChannel::Telegram);
        assert_eq!(mfa_otp.purpose, OtpPurpose::SecondFactor);

        let done: Value = browser
            .http
            .post(app.url(&format!("/oauth/interactions/{id}/mfa")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({
                "csrf": csrf,
                "channel": "telegram",
                "code": mfa_otp.code
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = finish_headless_code(&browser, &done).await;
        let tokens = exchange_ok(
            &app,
            &hl_cid,
            hl_secret.as_deref(),
            &code,
            REDIRECT_URI,
            auth.verifier.as_deref(),
        )
        .await;
        let claims = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
        assert_eq!(claims["acr"], "urn:hekatekey:acr:2fa");
        let amr = claims["amr"].as_array().unwrap();
        assert!(amr.iter().any(|v| v == "pwd"), "{claims}");
        assert!(amr.iter().any(|v| v == "otp"), "{claims}");
        assert!(amr.iter().any(|v| v == "mfa"), "{claims}");
    }

    // 2b. Hosted Secondary MFA via Email OTP -> LoA 2.
    {
        recorder.clear();
        let browser = Browser::new(&app);
        let auth = Authorize::new(&hosted_cid, REDIRECT_URI)
            .set("scope", "openid")
            .set("prompt", "login");
        let login_page = browser.open(&auth.url(&app.base)).await.page();
        let mfa_page = browser
            .login(&login_page, "bob-hosted@example.test", PASSWORD)
            .await
            .page();
        assert_eq!(mfa_page.status, 200);
        assert!(mfa_page.has("form[action$='/oauth/mfa/otp/send']"));
        assert!(mfa_page.has("#mfa-otp-send-telegram"));

        let after_send = submit_form(
            &browser,
            &mfa_page,
            "form[action$='/oauth/mfa/otp/send']",
            &[("channel", "email")],
        )
        .await
        .page();
        assert_eq!(after_send.status, 200);
        let email_mfa = recorder.take_last().expect("Email MFA OTP sent");
        assert_eq!(email_mfa.channel, OtpChannel::Email);
        assert_eq!(email_mfa.purpose, OtpPurpose::SecondFactor);

        let landing = submit_form(
            &browser,
            &after_send,
            "form[action$='/login/mfa']",
            &[("code", &email_mfa.code)],
        )
        .await;
        let auth_code = match landing {
            Landing::Client { ref params, .. } => params
                .iter()
                .find(|(k, _)| k == "code")
                .map(|(_, v)| v.clone())
                .expect("code"),
            Landing::Page(p) => panic!("expected client redirect, got {} {}", p.status, p.url),
        };
        let tokens = exchange_ok(
            &app,
            &hosted_cid,
            hosted_secret.as_deref(),
            &auth_code,
            REDIRECT_URI,
            auth.verifier.as_deref(),
        )
        .await;
        let claims = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
        assert_eq!(claims["acr"], "urn:hekatekey:acr:2fa");
        let amr = claims["amr"].as_array().unwrap();
        assert!(amr.iter().any(|v| v == "pwd"), "{claims}");
        assert!(amr.iter().any(|v| v == "otp"), "{claims}");
        assert!(amr.iter().any(|v| v == "mfa"), "{claims}");
    }

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn self_service_phone_verification_and_replay_duplicate_guards_e2e() {
    let Some(db) = testing::database("hex_otp_phone_verify").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let recorder = RecordingOtpSender::all_channels();
    let app = testing::spawn_with_routes(
        &db,
        json!({}),
        |s| s.with_otp_sender(recorder.clone()),
        Default::default(),
    )
    .await;

    let carol = signup(&app, "carol-phone@example.test", "PhoneOrg").await;
    make_operator(&app, &carol).await;
    let dave = signup(&app, "dave-phone@example.test", "PhoneOrg2").await;

    let phone = "+5511977776666";

    // 1. Reject `channel: "email"` and invalid E.164 format.
    let bad_channel = send(
        carol
            .api
            .post(app.url("/auth/profile/phone/send-code"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "channel": "email", "phoneNumber": phone })),
    )
    .await;
    assert_eq!(bad_channel.status, 400, "{}", bad_channel.text);

    let bad_phone = send(
        carol
            .api
            .post(app.url("/auth/profile/phone/send-code"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "channel": "telegram", "phoneNumber": "11977776666" })),
    )
    .await;
    assert_eq!(bad_phone.status, 400, "{}", bad_phone.text);

    // 2. Five failed attempts burn the verification token (6th attempt with real code -> 429).
    recorder.clear();
    let send1 = send(
        carol
            .api
            .post(app.url("/auth/profile/phone/send-code"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "channel": "whatsapp", "phoneNumber": phone })),
    )
    .await;
    assert_eq!(send1.status, 200, "{}", send1.text);
    let token1 = send1.body["verificationToken"]
        .as_str()
        .unwrap()
        .to_string();
    let code1 = recorder.take_last().unwrap().code;
    let wrong = if code1 == "000000" {
        "111111"
    } else {
        "000000"
    };
    for _ in 0..5 {
        let bad = send(
            carol
                .api
                .post(app.url("/auth/profile/phone/verify-code"))
                .header("sec-fetch-site", "same-origin")
                .json(&json!({ "verificationToken": token1, "code": wrong })),
        )
        .await;
        assert_eq!(bad.status, 400, "{}", bad.text);
    }
    let burned = send(
        carol
            .api
            .post(app.url("/auth/profile/phone/verify-code"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "verificationToken": token1, "code": code1 })),
    )
    .await;
    assert_eq!(burned.status, 429, "{}", burned.text);

    // 3. Cross-user token theft blocked (Dave cannot redeem Carol's verificationToken);
    //    verify via Telegram channel!
    recorder.clear();
    let send2 = send(
        carol
            .api
            .post(app.url("/auth/profile/phone/send-code"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "channel": "telegram", "phoneNumber": phone })),
    )
    .await;
    assert_eq!(send2.status, 200, "{}", send2.text);
    let token2 = send2.body["verificationToken"]
        .as_str()
        .unwrap()
        .to_string();
    let sent2 = recorder.take_last().unwrap();
    assert_eq!(sent2.purpose, OtpPurpose::VerifyPhone);
    assert_eq!(sent2.channel, OtpChannel::Telegram);

    let stolen = send(
        dave.api
            .post(app.url("/auth/profile/phone/verify-code"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "verificationToken": token2, "code": sent2.code })),
    )
    .await;
    assert_eq!(stolen.status, 400, "{}", stolen.text);

    // 4. Carol verifies her own phone via Telegram -> `phoneNumberVerified: true`!
    let verified = send(
        carol
            .api
            .post(app.url("/auth/profile/phone/verify-code"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "verificationToken": token2, "code": sent2.code })),
    )
    .await;
    assert_eq!(verified.status, 200, "{}", verified.text);
    assert_eq!(verified.body["phoneNumber"], phone);
    assert_eq!(verified.body["phoneNumberVerified"], true);

    // 5. Atomic `jwt_replay` guard: replaying `token2` is refused (400).
    let replay = send(
        carol
            .api
            .post(app.url("/auth/profile/phone/verify-code"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "verificationToken": token2, "code": sent2.code })),
    )
    .await;
    assert_eq!(replay.status, 400, "{}", replay.text);

    // 6. Duplicate guard: Dave requesting verification for Carol's verified phone gets 409 Conflict.
    let dup = send(
        dave.api
            .post(app.url("/auth/profile/phone/send-code"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "channel": "telegram", "phoneNumber": phone })),
    )
    .await;
    assert_eq!(dup.status, 409, "{}", dup.text);

    // 7. Immediately after self-service verification, Carol can log in passwordlessly via Telegram
    //    and receives `phone_number` + `phone_number_verified: true` in ID token!
    let (cid, csec) = register(&app, &carol, web_client(REDIRECT_URI)).await;
    set_policy(
        &app,
        &carol,
        &cid,
        json!({
            "firstParty": true,
            "headlessLoginUri": HEADLESS_LOGIN_URI,
            "headlessOrigins": [HEADLESS_ORIGIN]
        }),
    )
    .await;

    recorder.clear();
    let phone_claims_param = r#"{"id_token":{"phone_number":null,"phone_number_verified":null}}"#;
    let (id, browser, auth) = start_headless_interaction_with(
        &app,
        Authorize::new(&cid, REDIRECT_URI)
            .set("scope", "openid phone")
            .set("claims", phone_claims_param),
    )
    .await;
    let desc: Value = browser
        .http
        .get(app.url(&format!("/interaction/{id}")))
        .header("origin", HEADLESS_ORIGIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let csrf = desc["csrf"].as_str().unwrap().to_string();

    let send_login = browser
        .http
        .post(app.url(&format!("/interaction/{id}/otp/send")))
        .header("origin", HEADLESS_ORIGIN)
        .json(&json!({ "csrf": csrf, "channel": "telegram", "identifier": phone }))
        .send()
        .await
        .unwrap();
    assert_eq!(send_login.status(), 200);
    let login_otp = recorder.take_last().unwrap().code;
    let done: Value = browser
        .http
        .post(app.url(&format!("/interaction/{id}/otp/verify")))
        .header("origin", HEADLESS_ORIGIN)
        .json(&json!({ "csrf": csrf, "code": login_otp }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let auth_code = finish_headless_code(&browser, &done).await;
    let tokens = exchange_ok(
        &app,
        &cid,
        csec.as_deref(),
        &auth_code,
        REDIRECT_URI,
        auth.verifier.as_deref(),
    )
    .await;
    let claims = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["phone_number"], phone);
    assert_eq!(claims["phone_number_verified"], true);

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_otp_verify_enforces_single_use_and_attempt_cap_e2e() {
    let Some(db) = testing::database("hex_otp_concurrency").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let recorder = RecordingOtpSender::all_channels();
    let app = testing::spawn_with_routes(
        &db,
        json!({}),
        |s| s.with_otp_sender(recorder.clone()),
        Default::default(),
    )
    .await;

    let eve = signup(&app, "eve-race@example.test", "RaceOrg").await;
    make_operator(&app, &eve).await;
    let eve_uid = Uuid::parse_str(&eve.user_id).unwrap();
    db.storage()
        .oidc
        .set_email_verified(eve_uid, true)
        .await
        .unwrap();

    let (client_id, _) = register(&app, &eve, web_client(REDIRECT_URI)).await;
    set_policy(
        &app,
        &eve,
        &client_id,
        json!({
            "firstParty": true,
            "headlessLoginUri": HEADLESS_LOGIN_URI,
            "headlessOrigins": [HEADLESS_ORIGIN]
        }),
    )
    .await;

    // A. 6 parallel `POST /interaction/{id}/otp/verify` requests with the SAME
    //    valid 6-digit code -> EXACTLY ONE succeeds (200) and all 5 racers fail (400)!
    {
        recorder.clear();
        let (id, browser, _) = start_headless_interaction(&app, &client_id, "openid").await;
        let desc: Value = browser
            .http
            .get(app.url(&format!("/interaction/{id}")))
            .header("origin", HEADLESS_ORIGIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let csrf = desc["csrf"].as_str().unwrap().to_string();

        let send_r = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/send")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({
                "csrf": csrf,
                "channel": "email",
                "identifier": "eve-race@example.test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(send_r.status(), 200);
        let valid_code = recorder.take_last().unwrap().code;

        let url = app.url(&format!("/interaction/{id}/otp/verify"));
        let make_req = || {
            browser
                .http
                .post(&url)
                .header("origin", HEADLESS_ORIGIN)
                .json(&json!({ "csrf": csrf, "code": valid_code }))
                .send()
        };
        let (r1, r2, r3, r4, r5, r6) = tokio::join!(
            make_req(),
            make_req(),
            make_req(),
            make_req(),
            make_req(),
            make_req()
        );
        let statuses: Vec<u16> = [r1, r2, r3, r4, r5, r6]
            .into_iter()
            .map(|r| r.unwrap().status().as_u16())
            .collect();
        let ok_count = statuses.iter().filter(|&&s| s == 200).count();
        let err_count = statuses.iter().filter(|&&s| s == 400).count();
        assert_eq!(
            ok_count, 1,
            "strict single-use: expected exactly 1 success under parallel race, got {statuses:?}"
        );
        assert_eq!(err_count, 5, "expected 5 refusals, got {statuses:?}");
    }

    // B. 5 parallel wrong-code guesses MUST burn the challenge so a subsequent
    //    valid-code verify still fails (cannot bypass the 5-attempt cap via concurrency).
    {
        recorder.clear();
        let (id, browser, _) = start_headless_interaction(&app, &client_id, "openid").await;
        let desc: Value = browser
            .http
            .get(app.url(&format!("/interaction/{id}")))
            .header("origin", HEADLESS_ORIGIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let csrf = desc["csrf"].as_str().unwrap().to_string();

        let send_r = browser
            .http
            .post(app.url(&format!("/interaction/{id}/otp/send")))
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({
                "csrf": csrf,
                "channel": "email",
                "identifier": "eve-race@example.test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(send_r.status(), 200);
        let valid_code = recorder.take_last().unwrap().code;
        let wrong_code = if valid_code == "000000" {
            "111111"
        } else {
            "000000"
        };

        let url = app.url(&format!("/interaction/{id}/otp/verify"));
        let make_wrong = || {
            browser
                .http
                .post(&url)
                .header("origin", HEADLESS_ORIGIN)
                .json(&json!({ "csrf": csrf, "code": wrong_code }))
                .send()
        };
        let (w1, w2, w3, w4, w5) = tokio::join!(
            make_wrong(),
            make_wrong(),
            make_wrong(),
            make_wrong(),
            make_wrong()
        );
        for r in [w1, w2, w3, w4, w5] {
            assert_eq!(r.unwrap().status().as_u16(), 400);
        }

        let after_burn = browser
            .http
            .post(&url)
            .header("origin", HEADLESS_ORIGIN)
            .json(&json!({ "csrf": csrf, "code": valid_code }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            after_burn.status().as_u16(),
            400,
            "5 parallel wrong attempts must burn the challenge"
        );
    }

    // C. 4 parallel `POST /auth/profile/phone/verify-code` requests with the SAME
    //    valid token + code -> EXACTLY ONE succeeds (200) and all 3 racers fail (400)!
    {
        recorder.clear();
        let phone = "+5511955554444";
        let send_r = send(
            eve.api
                .post(app.url("/auth/profile/phone/send-code"))
                .header("sec-fetch-site", "same-origin")
                .json(&json!({ "channel": "telegram", "phoneNumber": phone })),
        )
        .await;
        assert_eq!(send_r.status, 200, "{}", send_r.text);
        let token = send_r.body["verificationToken"]
            .as_str()
            .unwrap()
            .to_string();
        let code = recorder.take_last().unwrap().code;

        let url = app.url("/auth/profile/phone/verify-code");
        let make_verify = || {
            eve.api
                .post(&url)
                .header("sec-fetch-site", "same-origin")
                .json(&json!({ "verificationToken": token, "code": code }))
                .send()
        };
        let (p1, p2, p3, p4) =
            tokio::join!(make_verify(), make_verify(), make_verify(), make_verify());
        let statuses: Vec<u16> = [p1, p2, p3, p4]
            .into_iter()
            .map(|r| r.unwrap().status().as_u16())
            .collect();
        assert_eq!(
            statuses.iter().filter(|&&s| s == 200).count(),
            1,
            "atomic jwt_replay must allow exactly 1 phone verification: {statuses:?}"
        );
        assert_eq!(
            statuses.iter().filter(|&&s| s == 400).count(),
            3,
            "concurrent duplicate phone verifies must return 400: {statuses:?}"
        );
    }

    db.cleanup().await;
}
