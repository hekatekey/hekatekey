//! Real-server `BddWorld` for executing Gherkin scenarios end-to-end against
//! an isolated Hekatekey HTTP server and scratch database (`testing::database`).

use std::collections::HashMap;
use std::sync::Arc;

use hekatekey_identity::mailer::{EmailMessage, Mailer};
use hekatekey_identity::seal::{PassphraseKdfParams, RootKey, SealedRootKey};
use hekatekey_server::outbound::Outbound;
use hekatekey_server::setup::{self, InitRequest};
use hekatekey_server::testing::{self, oauth, oidc, App, Stored, TestDb};
use hekatekey_server::HekatekeyState;
use reqwest::header::HeaderMap;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use uuid::Uuid;

pub const DEFAULT_PASS: &str = "CorrectHorse#99!";
pub const UNSEAL_PASSPHRASE: &str = "bdd-test-unseal-passphrase-2026";

#[derive(Default)]
pub struct CapturingMailer {
    pub sent: Mutex<Vec<EmailMessage>>,
}

#[async_trait::async_trait]
impl Mailer for CapturingMailer {
    async fn send(&self, message: &EmailMessage) -> Result<(), hekatekey_core::Error> {
        self.sent.lock().await.push(message.clone());
        Ok(())
    }
}

#[allow(dead_code)]
pub struct UserSession {
    pub email: String,
    pub password: String,
    pub user_id: String,
    pub org_id: String,
    pub client: reqwest::Client,
    pub totp_secret: Option<String>,
    pub backup_codes: Vec<String>,
}

#[allow(dead_code)]
pub struct RegisteredClient {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub org_id: String,
    pub rat: Option<String>,
}

pub struct BddWorld {
    pub label: String,
    pub db: Option<TestDb>,
    pub sealed_db: Option<TestDb>,
    pub app: Option<App>,
    pub metrics_base: Option<String>,
    pub metrics_task: Option<tokio::task::JoinHandle<()>>,
    pub capture_https: Option<testing::tls::TestHttps>,
    pub mailer: Arc<CapturingMailer>,
    pub root_key: RootKey,
    pub sealed_root_key: Option<SealedRootKey>,
    pub ml_kem_seed: Option<[u8; 64]>,
    pub settings_patch: Value,

    pub users: HashMap<String, UserSession>,
    pub last_user: Option<String>,
    pub orgs: HashMap<String, String>,
    pub clients: HashMap<String, RegisteredClient>,
    pub api_keys: HashMap<String, (String, String)>,
    pub tokens: HashMap<String, Value>,
    pub strings: HashMap<String, String>,
    pub dpop_keys: HashMap<String, oauth::DpopKey>,

    pub last_status: u16,
    pub last_headers: HeaderMap,
    pub last_body: Value,
    pub last_text: String,
    pub last_landing: Option<oidc::Landing>,
}

impl BddWorld {
    pub async fn new(label: &str) -> Option<Self> {
        std::env::var_os("HEKATEKEY_TEST_DATABASE_URL")?;
        Some(Self {
            label: label.to_string(),
            db: None,
            sealed_db: None,
            app: None,
            metrics_base: None,
            metrics_task: None,
            capture_https: None,
            mailer: Arc::new(CapturingMailer::default()),
            root_key: RootKey::generate(),
            sealed_root_key: None,
            ml_kem_seed: None,
            settings_patch: json!({}),
            users: HashMap::new(),
            last_user: None,
            orgs: HashMap::new(),
            clients: HashMap::new(),
            api_keys: HashMap::new(),
            tokens: HashMap::new(),
            strings: HashMap::new(),
            dpop_keys: HashMap::new(),
            last_status: 0,
            last_headers: HeaderMap::new(),
            last_body: Value::Null,
            last_text: String::new(),
            last_landing: None,
        })
    }

    pub async fn ensure_db(&mut self) -> &TestDb {
        if self.db.is_none() {
            let db = testing::database(&self.label)
                .await
                .expect("scratch database");
            self.db = Some(db);
        }
        self.db.as_ref().expect("db initialized")
    }

    pub async fn cleanup(self) {
        if let Some(handle) = self.metrics_task {
            handle.abort();
        }
        if let Some(sdb) = self.sealed_db {
            sdb.cleanup().await;
        }
        if let Some(db) = self.db {
            db.cleanup().await;
        }
    }

    pub async fn start_metrics_listener(&mut self) {
        if self.metrics_base.is_some() {
            return;
        }
        let state = self.app().state.clone();
        let metrics_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind metrics port");
        let metrics_addr = metrics_listener.local_addr().expect("metrics addr");
        let metrics_router = hekatekey_server::metrics_router(state);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(metrics_listener, metrics_router).await;
        });
        self.metrics_base = Some(format!("http://{metrics_addr}"));
        self.metrics_task = Some(handle);
    }

    pub async fn start_unsealed(&mut self) {
        self.start_server(true).await;
    }

    pub async fn start_unsealed_with_outbound(&mut self, outbound: Arc<Outbound>) {
        self.ensure_db().await;
        let db = self.db.as_ref().expect("db initialized");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind outbound server listener");
        let base = format!("http://{}", listener.local_addr().expect("local addr"));
        testing::store_settings(db, &testing::merged_settings(&base, &self.settings_patch)).await;
        let state = HekatekeyState::with_storage(db.storage())
            .with_mailer(self.mailer.clone())
            .with_outbound(outbound);
        let root = RootKey::from_bytes(self.root_key.as_bytes()).expect("32-byte root key");
        state.install_root_key(&root);
        let app = testing::serve(state, listener, base);
        self.app = Some(app);
    }

    pub async fn start_sealed(&mut self) {
        let sdb_label = format!("{}_sealed", self.label);
        let sdb = testing::empty_database(&sdb_label)
            .await
            .expect("empty scratch db for sealed server");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind sealed listener");
        let base = format!("http://{}", listener.local_addr().expect("local addr"));
        let req = InitRequest {
            operator_email: "ops@acme.test".to_string(),
            operator_password: DEFAULT_PASS.to_string(),
            operator_display_name: Some("Platform Operator".to_string()),
            organization_name: "Platform".to_string(),
            organization_id: None,
            settings: json!({ "issuer": base }),
            unseal_passphrase: UNSEAL_PASSPHRASE.to_string(),
            kdf: PassphraseKdfParams::insecure_for_tests(),
            provisioning: Default::default(),
        };
        setup::initialize(&sdb.storage(), req)
            .await
            .expect("init sealed database");
        let state = HekatekeyState::with_storage(sdb.storage());
        let app = testing::serve(state, listener, base);

        let client = oauth::browser();
        let (st, _, me) = oauth::call(
            client
                .post(app.url("/auth/login"))
                .header("sec-fetch-site", "same-origin")
                .json(&json!({ "email": "ops@acme.test", "password": DEFAULT_PASS })),
        )
        .await;
        assert_eq!(st, 200, "login initialized operator: {me}");
        self.users.insert(
            "operator".to_string(),
            UserSession {
                email: "ops@acme.test".to_string(),
                password: DEFAULT_PASS.to_string(),
                user_id: oauth::user_id(&me),
                org_id: oauth::org_id(&me),
                client,
                totp_secret: None,
                backup_codes: Vec::new(),
            },
        );
        self.last_user = Some("operator".to_string());
        self.app = Some(app);
        self.sealed_db = Some(sdb);
    }

    pub async fn restart_sealed(&mut self) {
        let storage = self.app().state.storage().as_ref().clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind restarted sealed listener");
        let base = format!("http://{}", listener.local_addr().expect("local addr"));
        let state = HekatekeyState::with_storage(storage);
        let app = testing::serve(state, listener, base);
        self.app = Some(app);
    }

    async fn start_server(&mut self, unsealed: bool) {
        self.ensure_db().await;
        let root = if unsealed {
            Some(RootKey::from_bytes(self.root_key.as_bytes()).expect("32-byte root key"))
        } else {
            None
        };
        let db = self.db.as_ref().expect("db initialized");
        let app = testing::spawn_with(
            db,
            self.settings_patch.clone(),
            Some(self.mailer.clone()),
            root,
        )
        .await;
        self.app = Some(app);
    }

    pub fn app(&self) -> &App {
        self.app
            .as_ref()
            .expect("Hekatekey server must be started in Given step")
    }

    pub async fn update_global_settings(&mut self, patch: Value) {
        if let (Some(base_obj), Some(patch_obj)) =
            (self.settings_patch.as_object_mut(), patch.as_object())
        {
            for (k, v) in patch_obj {
                base_obj.insert(k.clone(), v.clone());
            }
        }
        let merged = testing::merged_settings(&self.app().base, &self.settings_patch);
        let db = self.db.as_ref().expect("db initialized");
        testing::store_settings(db, &merged).await;
        self.app()
            .state
            .reload_settings()
            .await
            .expect("reload settings");
    }

    pub fn record_response(&mut self, status: u16, headers: HeaderMap, text: String) {
        self.last_status = status;
        self.last_headers = headers;
        self.last_body = serde_json::from_str(&text).unwrap_or(Value::Null);
        self.last_text = text;
    }

    pub async fn send(&mut self, req: reqwest::RequestBuilder) {
        let resp = req.send().await.expect("HTTP request failed");
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let text = resp.text().await.expect("HTTP response body");
        self.record_response(status, headers, text);
    }

    pub async fn ensure_user(&mut self, email: &str, org_name: &str, password: &str) {
        if self.users.contains_key(email) {
            return;
        }
        let client = oauth::browser();
        let (status, headers, me) = oauth::call(
            client
                .post(self.app().url("/auth/signup"))
                .header("sec-fetch-site", "same-origin")
                .json(&json!({
                    "email": email,
                    "password": password,
                    "displayName": email.split('@').next().unwrap_or("User"),
                    "organizationName": org_name,
                })),
        )
        .await;
        assert_eq!(status, 201, "ensure_user signup {email}: {me}");
        if let Some(tok) = oauth::session_from(&headers) {
            self.strings.insert(
                "last_session_cookie".into(),
                format!("hekatekey_session={tok}"),
            );
        }
        let uid = oauth::user_id(&me);
        let oid = oauth::org_id(&me);
        self.orgs.insert(org_name.to_string(), oid.clone());
        self.users.insert(
            email.to_string(),
            UserSession {
                email: email.to_string(),
                password: password.to_string(),
                user_id: uid,
                org_id: oid,
                client,
                totp_secret: None,
                backup_codes: Vec::new(),
            },
        );
        self.last_user = Some(email.to_string());
    }

    pub async fn invite_member(
        &mut self,
        inviter_email: &str,
        member_email: &str,
        role: &str,
        org_name: &str,
    ) {
        let inviter = self
            .users
            .get(inviter_email)
            .unwrap_or_else(|| panic!("unknown inviter {inviter_email}"))
            .client
            .clone();
        let (status, _, inv) = oauth::call(
            inviter
                .post(self.app().url("/organizations/current/invitations"))
                .header("sec-fetch-site", "same-origin")
                .json(&json!({ "email": member_email, "role": role })),
        )
        .await;
        assert_eq!(status, 201, "invite {member_email}: {inv}");
        let token = inv["token"].as_str().unwrap().to_string();

        if let Some(existing) = self.users.get(member_email) {
            let client = existing.client.clone();
            let (status, _, me) = oauth::call(
                client
                    .post(self.app().url(&format!("/invitations/{token}/accept")))
                    .header("sec-fetch-site", "same-origin")
                    .json(&json!({})),
            )
            .await;
            assert_eq!(status, 200, "accept existing {member_email}: {me}");
            let oid = oauth::org_id(&me);
            self.orgs.insert(org_name.to_string(), oid);
            return;
        }

        let client = oauth::browser();
        let (status, _, me) = oauth::call(
            client
                .post(self.app().url(&format!("/invitations/{token}/accept")))
                .header("sec-fetch-site", "same-origin")
                .json(&json!({
                    "password": DEFAULT_PASS,
                    "displayName": member_email.split('@').next().unwrap_or("Member"),
                })),
        )
        .await;
        assert_eq!(status, 200, "accept new {member_email}: {me}");
        let uid = oauth::user_id(&me);
        let oid = oauth::org_id(&me);
        self.orgs.insert(org_name.to_string(), oid.clone());
        self.users.insert(
            member_email.to_string(),
            UserSession {
                email: member_email.to_string(),
                password: DEFAULT_PASS.to_string(),
                user_id: uid,
                org_id: oid,
                client,
                totp_secret: None,
                backup_codes: Vec::new(),
            },
        );
    }

    pub async fn grant_operator(&self, email: &str) {
        let uid = Uuid::parse_str(&self.users[email].user_id).expect("valid uuid");
        self.app()
            .state
            .storage()
            .admin
            .grant_platform_admin(uid)
            .await
            .expect("grant platform admin");
    }

    pub fn json_path<'a>(&'a self, path: &str) -> Option<&'a Value> {
        let mut current = &self.last_body;
        for part in path.split('.') {
            current = current.get(part)?;
        }
        Some(current)
    }
}
