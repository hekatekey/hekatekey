//! Helpers for the device, CIBA and rich-authorization tests.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::mailer::{EmailMessage, Mailer};
use serde_json::{json, Value};

use super::oauth::call;
use super::App;

pub const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const CIBA_GRANT: &str = "urn:openid:params:grant-type:ciba";
pub const PAYMENT: &str = "https://hekatekey.dev/rar/payment-initiation";

/// The settings patch registering the example payment type (and, with
/// `ciba`, turning CIBA on).
pub fn settings(ciba: bool) -> Value {
    json!({
        "authorizationDetails": {
            "types": [serde_json::to_value(
                hekatekey_identity::authorization_details::example_payment_type()
            ).unwrap()]
        },
        "ciba": { "enabled": ciba },
    })
}

/// A payment the example type accepts.
pub fn payment(amount: &str) -> Value {
    json!({
        "type": PAYMENT,
        "actions": ["initiate", "status"],
        "instructedAmount": {"currency": "BRL", "amount": amount},
        "creditorName": "Supplier Y",
        "creditorAccount": {"iban": "BR1500000000000000000000000"},
    })
}

/// POST a form to `path`, optionally with HTTP Basic.
pub async fn post_form(
    app: &App,
    path: &str,
    form: &[(&str, &str)],
    basic: Option<(&str, &str)>,
) -> (u16, reqwest::header::HeaderMap, Value) {
    let mut request = reqwest::Client::new().post(app.url(path)).form(form);
    if let Some((id, secret)) = basic {
        request = request.basic_auth(id, Some(secret));
    }
    call(request).await
}

/// Collects every email sent.
#[derive(Default)]
pub struct CapturingMailer {
    pub sent: Mutex<Vec<EmailMessage>>,
}

#[async_trait]
impl Mailer for CapturingMailer {
    async fn send(&self, message: &EmailMessage) -> Result<(), Error> {
        self.sent.lock().unwrap().push(message.clone());
        Ok(())
    }
}

impl CapturingMailer {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The last approval link mailed to `to`, waiting for the background
    /// send.
    pub async fn approve_link(&self, to: &str) -> String {
        for _ in 0..100 {
            let found = self
                .sent
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|m| m.to == to && m.text_body.contains("/approve/"))
                .map(|m| m.text_body.clone());
            if let Some(body) = found {
                return body
                    .split_whitespace()
                    .find(|word| word.contains("/approve/"))
                    .unwrap()
                    .to_string();
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("no approval email to {to}");
    }
}

/// A server like `super::spawn`'s, with every email delivered to `mailer`
/// and the state adjusted by `customize` (notifiers, senders).
pub async fn spawn_custom(
    pool: &sqlx::PgPool,
    patch: Value,
    mailer: Arc<dyn Mailer>,
    customize: impl FnOnce(crate::HekatekeyState) -> crate::HekatekeyState,
) -> App {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut settings = super::default_test_settings();
    settings["issuer"] = Value::String(base.clone());
    for (key, value) in patch.as_object().unwrap() {
        settings[key] = value.clone();
    }
    super::store_settings(pool, &settings).await;
    let state = customize(
        crate::HekatekeyState::with_storage(hekatekey_postgres::storage(pool.clone()))
            .with_mailer(mailer),
    );
    state.install_root_key(&hekatekey_identity::seal::RootKey::generate());
    super::serve(state, listener, base)
}
