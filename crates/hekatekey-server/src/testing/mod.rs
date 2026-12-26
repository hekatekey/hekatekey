//! Shared harness for the HTTP end-to-end tests (feature `test-support`):
//! a scratch database per test, and a real server on an ephemeral port.
//!
//! Tests need `HEKATEKEY_TEST_DATABASE_URL` pointing at a Postgres the
//! current user may `CREATE DATABASE` on (it is used only to create and drop
//! the scratch databases); without it every test is skipped, not failed.
//! Only tests read that variable — the server itself never reads the
//! environment.
//!
//! Besides the Hekatekey API, the harness mounts three routes an
//! application would own, behind Hekatekey's authentication middleware, so
//! the tests can show what a caller is allowed to do:
//!
//! - `GET /whoami` — the resolved principal (401 without one).
//! - `GET /reports` — needs the `reports:read` scope.
//! - `POST /reports` — needs the `reports:write` scope.
//!
//! The default settings register those two scopes and map every role to
//! both, except `viewer`, which only reads.

pub mod grants;
pub mod ldap;
pub mod oauth;
pub mod oidc;
pub mod realm;
pub mod saml;
pub mod scim;
pub mod smtp;
pub mod tls;

use std::str::FromStr;
use std::sync::Arc;

use crate::{ApiError, HekatekeyState, Principal};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use hekatekey_identity::mailer::Mailer;
use hekatekey_identity::seal::RootKey;
use hekatekey_postgres::{PgSettingsStore, SettingsScope};
use serde_json::{json, Value};
use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use uuid::Uuid;

pub struct TestDb {
    admin_opts: PgConnectOptions,
    db_name: String,
}

impl TestDb {
    pub async fn cleanup(self) {
        let Ok(mut admin_conn) = self.admin_opts.connect().await else {
            return;
        };
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
            self.db_name
        ))
        .execute(&mut admin_conn)
        .await;
    }
}

/// The scratch databases' server, from `HEKATEKEY_TEST_DATABASE_URL`.
fn base_options() -> Option<PgConnectOptions> {
    let base_url = std::env::var("HEKATEKEY_TEST_DATABASE_URL").ok()?;
    Some(PgConnectOptions::from_str(&base_url).expect("valid HEKATEKEY_TEST_DATABASE_URL"))
}

/// A fresh, empty database, not migrated.
pub async fn empty_database(label: &str) -> Option<(PgConnectOptions, TestDb)> {
    let opts = base_options()?;
    let admin_opts = opts.clone().database("postgres");
    let db_name = format!("hekatekey_test_{label}_{}", Uuid::new_v4().simple());
    let mut admin_conn = admin_opts
        .clone()
        .connect()
        .await
        .expect("connect to the admin database to create a scratch db");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");
    Some((
        opts.database(&db_name),
        TestDb {
            admin_opts,
            db_name,
        },
    ))
}

/// A fresh, migrated database.
pub async fn isolated_pool(label: &str) -> Option<(sqlx::PgPool, TestDb)> {
    let (opts, db) = empty_database(label).await?;
    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(20),
        opts,
    )
    .await
    .expect("connect + migrate scratch database");
    Some((pool, db))
}

pub struct App {
    pub base: String,
    pub state: HekatekeyState,
}

impl App {
    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }
}

/// The settings every test starts from (before its own patch).
pub fn default_test_settings() -> Value {
    json!({
        // The product default is invite-only; the tests sign people up.
        "signup": "open",
        "scopeCatalog": ["reports:read", "reports:write"],
        "roleScopes": {
            "owner": ["reports:read", "reports:write"],
            "admin": ["reports:read", "reports:write"],
            "member": ["reports:read", "reports:write"],
            "viewer": ["reports:read"]
        }
    })
}

/// `default_test_settings()` with `patch`'s top-level keys replacing
/// its own. `issuer` defaults to the server's own URL.
pub fn merged_settings(base: &str, patch: &Value) -> Value {
    let mut settings = default_test_settings();
    settings["issuer"] = Value::String(base.to_string());
    if let Some(patch) = patch.as_object() {
        for (key, value) in patch {
            settings[key] = value.clone();
        }
    }
    settings
}

/// Store `settings` as the global document, validated like a PUT would.
///
/// `tokens.resources` (a list of resource indicators) is test shorthand
/// for registering them globally in the resource registry — the settings
/// themselves no longer hold resources.
pub async fn store_settings(pool: &sqlx::PgPool, settings: &Value) {
    let mut settings = settings.clone();
    let resources = settings
        .get_mut("tokens")
        .and_then(Value::as_object_mut)
        .and_then(|tokens| tokens.remove("resources"));
    let parsed = crate::settings::parse_global(&settings)
        .unwrap_or_else(|e| panic!("test settings are invalid: {e}"));
    PgSettingsStore::new(pool.clone())
        .put(
            SettingsScope::Global,
            &serde_json::to_value(parsed).unwrap(),
            None,
        )
        .await
        .expect("store settings");
    for resource in resources
        .as_ref()
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        register_resource(pool, resource, None).await;
    }
}

/// Register `resource` in the registry: globally, or for `org`.
async fn register_resource(pool: &sqlx::PgPool, resource: &str, org: Option<Uuid>) {
    use hekatekey_identity::authorization::{ResourceServer, ResourceStore as _};
    let _ = hekatekey_postgres::PgAuthorizationStore::new(pool.clone())
        .create_resource(&ResourceServer {
            resource: resource.to_string(),
            org_id: org,
            name: resource.chars().take(120).collect(),
            created_at: chrono::Utc::now(),
        })
        .await;
}

/// A server over `pool` with the default test settings plus `patch`,
/// unsealed with a random root key.
pub async fn spawn(pool: &sqlx::PgPool, patch: Value) -> App {
    spawn_with(pool, patch, None, Some(RootKey::generate())).await
}

/// Like [`spawn`], with every email delivered to `mailer`.
pub async fn spawn_with_mailer(pool: &sqlx::PgPool, patch: Value, mailer: Arc<dyn Mailer>) -> App {
    spawn_with(pool, patch, Some(mailer), Some(RootKey::generate())).await
}

/// The general form: `root` unseals the server (`None`: sealed). Several
/// servers over one database must share a root key to open each other's
/// signing keys.
pub async fn spawn_with(
    pool: &sqlx::PgPool,
    patch: Value,
    mailer: Option<Arc<dyn Mailer>>,
    root: Option<RootKey>,
) -> App {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    let base = format!("http://{addr}");
    store_settings(pool, &merged_settings(&base, &patch)).await;

    let mut state = HekatekeyState::with_storage(hekatekey_postgres::storage(pool.clone()));
    if let Some(mailer) = mailer {
        state = state.with_mailer(mailer);
    }
    if let Some(root) = root {
        state.install_root_key(&root);
    }
    serve(state, listener, base)
}

/// Like [`spawn`], fetching client-supplied URLs with `fetcher` (see
/// [`tls::TestHttps::fetcher`]).
pub async fn spawn_with_fetcher(
    pool: &sqlx::PgPool,
    patch: Value,
    fetcher: Arc<dyn crate::clients::fetch::Fetcher>,
) -> App {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    let base = format!("http://{addr}");
    store_settings(pool, &merged_settings(&base, &patch)).await;
    let state = HekatekeyState::with_storage(hekatekey_postgres::storage(pool.clone()))
        .with_fetcher(fetcher);
    state.install_root_key(&RootKey::generate());
    serve(state, listener, base)
}

/// Like [`spawn`], opening connections to other servers as `outbound` says
/// (see [`tls::outbound`]).
pub async fn spawn_with_outbound(
    pool: &sqlx::PgPool,
    patch: Value,
    outbound: Arc<crate::outbound::Outbound>,
) -> App {
    let customize = |state: HekatekeyState| state.with_outbound(outbound);
    spawn_with_routes(pool, patch, customize, Default::default()).await
}

/// A server over `pool` with the default test settings plus `patch`, its
/// state adjusted by `customize` (before it is unsealed with a random root
/// key, so a [`crate::RootKeyConsumer`] registered there is unsealed too),
/// and `extra` routes in its public API.
pub async fn spawn_with_routes(
    pool: &sqlx::PgPool,
    patch: Value,
    customize: impl FnOnce(HekatekeyState) -> HekatekeyState,
    extra: utoipa_axum::router::OpenApiRouter<HekatekeyState>,
) -> App {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let base = format!("http://{}", listener.local_addr().expect("local_addr"));
    store_settings(pool, &merged_settings(&base, &patch)).await;
    let state = customize(HekatekeyState::with_storage(hekatekey_postgres::storage(
        pool.clone(),
    )));
    state.install_root_key(&RootKey::generate());
    serve_app(router_with(state.clone(), extra), listener);
    App { base, state }
}

fn serve_app(app: Router, listener: tokio::net::TcpListener) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .expect("server error");
    });
}

/// Serve `state` (plus the application routes) on `listener`.
pub fn serve(state: HekatekeyState, listener: tokio::net::TcpListener, base: String) -> App {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let app = router(state.clone());
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .expect("server error");
    });
    App { base, state }
}

/// Hekatekey's router plus the application routes described in the module
/// doc comment.
pub fn router(state: HekatekeyState) -> Router {
    router_with(state, Default::default())
}

/// [`router`] with `extra` routes in the API (see [`crate::router_with`]).
pub fn router_with(
    state: HekatekeyState,
    extra: utoipa_axum::router::OpenApiRouter<HekatekeyState>,
) -> Router {
    let application = Router::new()
        .route("/whoami", get(whoami).post(whoami))
        .route("/reports", get(read_reports).post(write_report))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::middleware,
        ))
        .with_state(state.clone());
    crate::router_with(state, extra).merge(application)
}

async fn whoami(principal: Principal) -> Json<Value> {
    Json(match &principal {
        Principal::User {
            user_id,
            org_id,
            role,
            ..
        } => json!({
            "kind": "user",
            "userId": user_id,
            "orgId": org_id,
            "role": role.as_str(),
            "scopes": principal.scopes(),
        }),
        Principal::ApiKey {
            client_id, org_id, ..
        } => json!({
            "kind": "apiKey",
            "clientId": client_id,
            "orgId": org_id,
            "scopes": principal.scopes(),
        }),
        Principal::Agent {
            agent_id,
            org_id,
            sponsor_user_id,
            ..
        } => json!({
            "kind": "agent",
            "agentId": agent_id,
            "orgId": org_id,
            "sponsorUserId": sponsor_user_id,
            "scopes": principal.scopes(),
        }),
    })
}

async fn read_reports(principal: Principal) -> Result<Json<Value>, ApiError> {
    principal.require_scope("reports:read")?;
    Ok(Json(json!({ "orgId": principal.org_id(), "reports": [] })))
}

async fn write_report(principal: Principal) -> Result<(StatusCode, Json<Value>), ApiError> {
    principal.require_scope("reports:write")?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "orgId": principal.org_id(), "reportId": Uuid::now_v7() })),
    ))
}

/// Hold every place for work on whole resource servers until this is
/// dropped.
pub async fn hold_authorization_work() -> impl Sized {
    crate::keycloak::admin::hold_authorization_work().await
}
