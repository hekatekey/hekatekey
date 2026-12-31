//! A Keycloak realm for the end-to-end tests of what its settings do.

use std::sync::Arc;

use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::mailer::Mailer;
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::session::Session;
use reqwest::Method;
use serde_json::{json, Value};

use super::oidc::*;
use super::scim::{bearer, send, Resp};
use super::tls::TestHttps;
use super::{database, spawn_with, spawn_with_outbound, App, Stored as _, TestDb};

pub const REDIRECT: &str = "https://app.example.test/callback";

/// The realm `acme`: its owner, who also operates the platform, and a
/// confidential client without a consent page.
pub struct World {
    pub app: App,
    /// For the test files that still use SQL.
    pub pool: sqlx::PgPool,
    pub db: TestDb,
    pub owner: User,
    /// The client's representation id.
    pub client: String,
}

pub async fn world(label: &str) -> Option<World> {
    world_with(label, json!({})).await
}

/// [`world`] in a deployment with `settings`.
pub async fn world_with(label: &str, settings: Value) -> Option<World> {
    world_mailing(label, settings, None).await
}

/// [`world_with`] whose mail goes to `mailer`.
pub async fn world_mailing(
    label: &str,
    settings: Value,
    mailer: Option<Arc<dyn Mailer>>,
) -> Option<World> {
    let db = database(label).await?;
    let app = spawn_with(&db, settings, mailer, Some(RootKey::generate())).await;
    Some(world_on(app, db.pool(), db).await)
}

/// [`world_with`] in a deployment that connects to `server`, if any.
pub async fn world_reaching(
    label: &str,
    settings: Value,
    server: Option<&TestHttps>,
) -> Option<World> {
    let Some(server) = server else {
        return world_with(label, settings).await;
    };
    let db = database(label).await?;
    let app = spawn_with_outbound(&db, settings, server.outbound()).await;
    Some(world_on(app, db.pool(), db).await)
}

/// The same on a server of the test's own.
pub async fn world_on(app: App, pool: sqlx::PgPool, db: TestDb) -> World {
    let owner = signup(&app, "owner@example.com", "Acme").await;
    let slug = owner
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }));
    assert_eq!(send(slug).await.status, 200);
    make_operator(&app, &owner).await;
    let mut world = World {
        app,
        pool,
        db,
        owner,
        client: String::new(),
    };
    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "web", "secret": "web-secret", "redirectUris": [REDIRECT],
                "attributes": { "acme.owner": "ops" }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    assert_eq!(created.header("hekatekey-without-effect"), None);
    let location = created.header("location").unwrap();
    world.client = location.rsplit('/').next().unwrap().to_string();
    world
}

impl World {
    pub async fn admin(&self, method: Method, path: &str, body: Value) -> Resp {
        let token = send(self.owner.api.post(self.app.url("/auth/token"))).await;
        assert_eq!(token.status, 200, "{}", token.text);
        let api = bearer(token.body["access_token"].as_str().unwrap());
        let url = self.app.url(&format!("/admin/realms/acme{path}"));
        send(api.request(method, url).json(&body)).await
    }

    pub async fn realm(&self) -> Value {
        self.admin(Method::GET, "", Value::Null).await.body
    }

    /// What the audit log says the last update of an organization changed.
    pub async fn last_changes(&self) -> Value {
        let updated = Some(AuditEventType::OrganizationUpdated);
        self.db.audited(updated).await[0].metadata["changes"].clone()
    }

    /// The owner's sessions that are still open.
    pub async fn sessions(&self) -> Vec<Session> {
        let owner = self.owner.user_id.parse().unwrap();
        let sessions = self.db.storage().sessions;
        sessions.list_active_sessions_for_user(owner).await.unwrap()
    }

    pub async fn newest_session(&self) -> Session {
        let open = self.sessions().await.into_iter();
        open.max_by_key(|open| open.created_at).unwrap()
    }

    /// Make the sign-in of `session` that long ago.
    pub async fn signed_in_ago(&self, session: &Session, ago: Duration) {
        let (id, oidc) = (session.session_id, self.db.storage().oidc);
        let amr = oidc.session_authentication(id).await.unwrap().unwrap().amr;
        let then = Utc::now() - ago;
        oidc.set_session_authentication(id, then, &amr)
            .await
            .unwrap();
        let mut session = session.clone();
        session.proved_at = then;
        self.db.set_session_times(&session).await;
    }

    pub async fn set(&self, settings: Value) -> Resp {
        let done = self.admin(Method::PUT, "", settings).await;
        assert_eq!(done.status, 204, "{}", done.text);
        done
    }

    pub async fn set_client(&self, body: Value) -> Resp {
        let path = format!("/clients/{}", self.client);
        self.admin(Method::PUT, &path, body).await
    }

    pub async fn authorize(&self, browser: &Browser, scope: &str) -> (Landing, Authorize) {
        let request = Authorize::new("web", REDIRECT).set("scope", scope);
        let url = request
            .url(&self.app.url("/realms/acme"))
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        (browser.open(&url).await, request)
    }

    pub async fn token(&self, form: &[(&str, &str)]) -> Resp {
        self.token_as(Some(("web", "web-secret")), form).await
    }

    /// The token endpoint, as `client` or with no HTTP authentication.
    pub async fn token_as(&self, client: Option<(&str, &str)>, form: &[(&str, &str)]) -> Resp {
        let url = self.app.url("/realms/acme/protocol/openid-connect/token");
        let mut request = reqwest::Client::new().post(url);
        if let Some((id, secret)) = client {
            request = request.basic_auth(id, Some(secret));
        }
        send(request.form(form)).await
    }

    pub async fn redeem(&self, landing: &Landing, request: &Authorize) -> Value {
        let code = landing.param("code").expect("a code");
        let tokens = self
            .token(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", request.verifier.as_deref().unwrap()),
            ])
            .await;
        assert_eq!(tokens.status, 200, "{}", tokens.text);
        tokens.body
    }

    /// Sign in with `browser`; the token response.
    pub async fn sign_in(&self, browser: &Browser, scope: &str) -> Value {
        let (login, request) = self.authorize(browser, scope).await;
        let landing = browser
            .login(&login.page(), "owner@example.com", PASSWORD)
            .await;
        self.redeem(&landing, &request).await
    }

    pub async fn refresh(&self, tokens: &Value) -> Resp {
        let token = tokens["refresh_token"].as_str().unwrap();
        self.token(&[("grant_type", "refresh_token"), ("refresh_token", token)])
            .await
    }

    /// Run `sql`: tests move time by editing what is stored.
    pub async fn sql(&self, sql: impl AsRef<str>) {
        sqlx::query(sql.as_ref()).execute(&self.pool).await.unwrap();
    }

    pub async fn number(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }

    /// Sign `claims` with this realm's key. `typ` is the JOSE header type.
    pub async fn sign(&self, typ: Option<&str>, claims: &Value) -> String {
        let org = self.owner.org.parse().unwrap();
        let settings = self.app.state.org_settings(org).await.unwrap();
        self.app
            .state
            .tokens
            .sign(settings.tokens.signing_algorithm, typ, claims)
            .await
            .unwrap()
    }

    pub async fn done(self) {
        self.db.cleanup().await;
    }
}
