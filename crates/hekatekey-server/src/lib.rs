//! Hekatekey's HTTP API, as a library.
//!
//! [`router`] builds the whole API — sign-up and sign-in, organizations,
//! members, invitations, API keys, MFA, password reset, sessions and user
//! administration, OAuth 2.0 tokens (discovery, JWKS, token endpoint,
//! introspection, revocation), the audit log, SCIM 2.0 provisioning per
//! organization ([`scim`]), and the platform-operator settings and unseal
//! routes — over a [`HekatekeyState`]. The `hekatekey`
//! binary serves it; tests build it directly.
//!
//! Applications integrate over HTTP, not by linking this crate: they send
//! users here to sign in, obtain access tokens, and verify those tokens
//! against the published JWKS (or ask the introspection endpoint). An
//! access token carries `sub`, `org_id`, `client_id`, `aud`, `scope` and,
//! for a user, `role` — see `hekatekey_identity::token`.
//!
//! Configuration is never read from the environment: every setting lives
//! in the database ([`settings`]), and the key that protects signing keys is
//! sealed until an operator unseals the process ([`HekatekeyState::unseal`]).
//!
//! Serve the router with `into_make_service_with_connect_info::<SocketAddr>()`:
//! rate limits, audit events and session records take the client address
//! from the TCP peer (see [`auth::client_ip`]).

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod auth;
pub mod broker;
pub mod clients;
pub mod console;
pub mod cors;
pub mod fapi;
pub mod keycloak;
mod ldap;
pub mod logout;
pub mod mtls;
pub mod oauth;
pub mod otp_adapters;
pub mod outbound;
pub mod saml;
pub mod scim;
pub mod settings;
pub mod setup;
pub mod smtp;
pub mod ssf;
pub mod state;
pub mod telemetry;
#[cfg(feature = "test-support")]
#[allow(clippy::unwrap_used)]
pub mod testing;
pub mod ui;

use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::Serialize;
use tower_http::timeout::TimeoutLayer;
use utoipa::{OpenApi, ToSchema};
use utoipa_axum::router::{OpenApiRouter, UtoipaMethodRouter};

pub use auth::{authenticate, middleware, CurrentUser, Principal, VerifiedToken};
pub use state::{HekatekeyState, RootKeyConsumer, UnsealError};

/// Largest request body accepted. Every route here takes a small JSON or
/// form body; nothing legitimate comes close.
const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

/// Global per-request wall-clock timeout applied across the HTTP router.
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// OpenAPI metadata — the paths and schemas come from each handler's
/// `#[utoipa::path(...)]` attribute, collected by `routes!(...)` in
/// [`api_routes`].
#[derive(OpenApi)]
#[openapi(
    modifiers(&SecurityAddon),
    info(
        title = "Hekatekey",
        description = "Hekatekey identity server: accounts, organizations, API keys, MFA, OAuth 2.0 access and refresh tokens, administration.",
        version = env!("CARGO_PKG_VERSION"),
        license(name = "Apache-2.0", identifier = "Apache-2.0")
    ),
    tags(
        (name = "auth", description = "Sign up, sign in and out, the current user, passwords, MFA and your own sessions"),
        (name = "organizations", description = "The current organization: settings, members, invitations and API keys"),
        (name = "admin", description = "Session and member administration for owners and admins, and account/organization suspension for platform operators"),
        (name = "tokens", description = "OAuth 2.0 access and refresh tokens, introspection, revocation, discovery, the JWKS, and signing-key rotation"),
        (name = "clients", description = "OAuth / OpenID Connect clients: dynamic registration and management (RFC 7591, RFC 7592), and the administrators' client API"),
        (name = "settings", description = "Deployment settings, per-organization overrides, and unsealing — platform operators only"),
        (name = "oauth", description = "The OAuth 2.0 authorization server and OpenID Provider: the authorization endpoint and its hosted pages, the headless interaction API, UserInfo, and the client and resource registries"),
        (name = "ui", description = "Customizing the hosted pages: themes, custom stylesheets, template overrides and assets"),
        (name = "scim", description = "SCIM provisioning tokens. The SCIM 2.0 protocol itself is served at /scim/v2/{org_id} and described by its own discovery endpoints (RFC 7644 §4)"),
        (name = "shared-signals", description = "OpenID Shared Signals Framework 1.0 transmitter: metadata, SET keys, the Stream Management API, poll delivery (RFC 8936), and stream and key administration"),
        (name = "broker", description = "Upstream OIDC Identity Brokering & Social Login: per-organization provider configuration and browser login/callback flows"),
        (name = "saml", description = "SAML 2.0 Web SSO: Service Provider (enterprise SSO broker), Identity Provider (signed assertions & metadata), and organization admin CRUD"),
    )
)]
struct ApiDoc;

/// The name the spec gives the session-cookie scheme.
pub const SESSION_SECURITY_SCHEME: &str = "session";
/// The name the spec gives the bearer scheme (API key or access token).
pub const BEARER_SECURITY_SCHEME: &str = "bearer";

/// States how a caller authenticates: authentication is applied by a
/// middleware layer ([`auth::middleware`]) utoipa cannot see. Operations
/// that need no caller clear the requirement with `security(())` on their
/// own annotation.
struct SecurityAddon;

impl utoipa::Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{
            ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme,
        };
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            SESSION_SECURITY_SCHEME,
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                auth::SESSION_COOKIE,
                "Set by `POST /auth/login` and `POST /auth/signup`. Opaque, \
                 `HttpOnly` and `SameSite=Lax`; a browser sends it on its own. \
                 Cookie-authenticated writes must be same-origin.",
            ))),
        );
        components.add_security_scheme(
            BEARER_SECURITY_SCHEME,
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("wsk_<org>_<client>_<secret> or an access token (JWT)")
                    .description(Some(
                        "An API key minted at `POST /organizations/current/api-keys` \
                         (shown once), or an access token from `/oauth/token` or \
                         `/auth/token`.",
                    ))
                    .build(),
            ),
        );
        openapi.security = Some(vec![
            SecurityRequirement::new(SESSION_SECURITY_SCHEME, Vec::<String>::new()),
            SecurityRequirement::new(BEARER_SECURITY_SCHEME, Vec::<String>::new()),
        ]);
    }
}

/// A future that lives on the heap, for what many handlers await: an
/// unoptimized build keeps a copy of every future a function awaits in that
/// function's stack frame.
pub(crate) type Boxed<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// `utoipa_axum::routes!` in a closure: what it makes on the way stays out of
/// the stack frame of the function that lists the routes.
macro_rules! routes {
    ($($handler:tt)*) => {
        (|| utoipa_axum::routes!($($handler)*))()
    };
}

/// A router that is changed in place. `OpenApiRouter` is moved by each route
/// it gets, and an unoptimized build keeps all those copies on the stack.
pub(crate) struct Routes(pub(crate) OpenApiRouter<HekatekeyState>);

impl Routes {
    fn change(
        &mut self,
        add: impl FnOnce(OpenApiRouter<HekatekeyState>) -> OpenApiRouter<HekatekeyState>,
    ) -> &mut Self {
        self.0 = add(std::mem::take(&mut self.0));
        self
    }

    pub(crate) fn route(
        &mut self,
        path: &str,
        method: axum::routing::MethodRouter<HekatekeyState>,
    ) -> &mut Self {
        self.change(|router| router.route(path, method))
    }

    fn routes(&mut self, routes: UtoipaMethodRouter<HekatekeyState>) -> &mut Self {
        self.change(|router| router.routes(routes))
    }

    fn merge(&mut self, other: OpenApiRouter<HekatekeyState>) -> &mut Self {
        self.change(|router| router.merge(other))
    }
}

/// Every route, with the OpenAPI document they generate. The only route
/// list: [`router`] and [`openapi_spec`] both use it.
fn api_routes() -> OpenApiRouter<HekatekeyState> {
    use auth::{
        admin_routes, agent_routes, audit_routes, dpop, mfa_routes, password_reset_routes,
        routes as account, settings_routes, token_routes, webauthn_routes,
    };
    let mut api = Routes(OpenApiRouter::with_openapi(ApiDoc::openapi()));
    api.routes(routes!(account::auth_options))
        .routes(routes!(account::signup))
        .routes(routes!(account::login))
        .routes(routes!(account::logout))
        .routes(routes!(account::me))
        .routes(routes!(account::switch_organization))
        .routes(routes!(account::change_password))
        .routes(routes!(password_reset_routes::forgot_password))
        .routes(routes!(password_reset_routes::reset_password))
        .routes(routes!(account::create_organization))
        .routes(routes!(account::update_current_organization))
        .routes(routes!(account::list_members))
        .routes(routes!(account::change_member_role))
        .routes(routes!(account::remove_member))
        .routes(routes!(account::leave_organization))
        .routes(routes!(account::transfer_ownership))
        .routes(routes!(account::list_invitations))
        .routes(routes!(account::create_invitation))
        .routes(routes!(account::revoke_invitation))
        .routes(routes!(account::preview_invitation))
        .routes(routes!(account::accept_invitation))
        .routes(routes!(account::list_api_keys))
        .routes(routes!(account::create_api_key))
        .routes(routes!(account::revoke_api_key))
        .routes(routes!(
            broker::admin::list_identity_providers,
            broker::admin::create_identity_provider
        ))
        .routes(routes!(
            broker::admin::get_identity_provider,
            broker::admin::update_identity_provider,
            broker::admin::delete_identity_provider
        ))
        .routes(routes!(broker::flow::broker_login))
        .routes(routes!(
            broker::flow::broker_callback,
            broker::flow::broker_callback_form
        ))
        .routes(routes!(dpop::put_api_key_token_settings))
        .routes(routes!(
            agent_routes::create_agent,
            agent_routes::list_agents
        ))
        .routes(routes!(agent_routes::get_agent))
        .routes(routes!(agent_routes::rotate_agent_keys))
        .routes(routes!(agent_routes::disable_agent))
        .routes(routes!(admin_routes::list_my_sessions))
        .routes(routes!(admin_routes::revoke_my_session))
        .routes(routes!(admin_routes::revoke_other_sessions))
        .routes(routes!(admin_routes::list_org_users))
        .routes(routes!(admin_routes::suspend_member))
        .routes(routes!(admin_routes::reactivate_member))
        .routes(routes!(admin_routes::sign_out_member))
        .routes(routes!(admin_routes::remove_org_member))
        .routes(routes!(admin_routes::list_org_sessions))
        .routes(routes!(admin_routes::revoke_org_session))
        .routes(routes!(admin_routes::disable_user))
        .routes(routes!(admin_routes::enable_user))
        .routes(routes!(admin_routes::suspend_organization))
        .routes(routes!(admin_routes::reactivate_organization))
        .routes(routes!(token_routes::oauth_authorization_server))
        // RFC 8414 §3 path insertion; outside the OpenAPI document because
        // its path depends on the configured issuer.
        .route(
            "/.well-known/oauth-authorization-server/{*issuer_path}",
            axum::routing::get(token_routes::oauth_authorization_server_for_issuer_path),
        )
        .routes(routes!(token_routes::jwks))
        .routes(routes!(token_routes::session_token))
        .routes(routes!(token_routes::token_endpoint))
        .routes(routes!(token_routes::introspect))
        .routes(routes!(token_routes::revoke))
        .routes(routes!(token_routes::list_signing_keys))
        .routes(routes!(token_routes::rotate_signing_keys))
        .routes(routes!(saml::signing_keys::list_saml_signing_keys))
        .routes(routes!(saml::signing_keys::prepare_saml_signing_key))
        .routes(routes!(saml::signing_keys::activate_saml_signing_key))
        .routes(routes!(saml::signing_keys::retire_saml_signing_key))
        .routes(routes!(mfa_routes::start_webauthn_mfa))
        .routes(routes!(mfa_routes::verify_mfa))
        .routes(routes!(mfa_routes::mfa_status))
        .routes(routes!(mfa_routes::enroll_mfa))
        .routes(routes!(mfa_routes::confirm_mfa))
        .routes(routes!(mfa_routes::disable_mfa))
        .routes(routes!(mfa_routes::regenerate_backup_codes))
        .routes(routes!(webauthn_routes::register_passkey_start))
        .routes(routes!(webauthn_routes::register_passkey_finish))
        .routes(routes!(webauthn_routes::list_passkeys))
        .routes(routes!(webauthn_routes::delete_passkey))
        .routes(routes!(webauthn_routes::login_passkey_start))
        .routes(routes!(webauthn_routes::login_passkey_finish))
        .routes(routes!(audit_routes::list_audit_events))
        .routes(routes!(
            settings_routes::get_settings,
            settings_routes::put_settings
        ))
        .routes(routes!(
            settings_routes::get_organization_settings,
            settings_routes::put_organization_settings,
            settings_routes::delete_organization_settings
        ))
        .routes(routes!(settings_routes::seal_status))
        .routes(routes!(settings_routes::unseal))
        .routes(routes!(clients::registration::register_client))
        .routes(routes!(
            clients::registration::read_client,
            clients::registration::update_client,
            clients::registration::delete_client
        ))
        // CORS preflights for the two registration paths.
        .route(
            "/oauth/register",
            axum::routing::options(clients::registration::registration_preflight),
        )
        .route(
            "/oauth/register/{client_id}",
            axum::routing::options(clients::registration::registration_preflight),
        )
        .routes(routes!(
            clients::admin::list_clients,
            clients::admin::create_client
        ))
        .routes(routes!(
            clients::admin::get_client,
            clients::admin::update_client,
            clients::admin::delete_client
        ))
        .routes(routes!(clients::admin::rotate_client_secret))
        .routes(routes!(
            clients::admin::list_initial_access_tokens,
            clients::admin::create_initial_access_token
        ))
        .routes(routes!(clients::admin::revoke_initial_access_token))
        .routes(routes!(
            scim::tokens::list_scim_tokens,
            scim::tokens::create_scim_token
        ))
        .routes(routes!(scim::tokens::revoke_scim_token))
        .routes(routes!(ssf::routes::ssf_configuration))
        // SSF 1.0 §7.2.1 path insertion; outside the OpenAPI document
        // because its path depends on the configured issuer.
        .route(
            "/.well-known/ssf-configuration/{*issuer_path}",
            axum::routing::get(ssf::routes::ssf_configuration_for_issuer_path),
        )
        .routes(routes!(ssf::routes::ssf_jwks))
        .routes(routes!(
            ssf::routes::create_stream,
            ssf::routes::read_streams,
            ssf::routes::update_stream,
            ssf::routes::replace_stream,
            ssf::routes::delete_stream
        ))
        .routes(routes!(
            ssf::routes::read_status,
            ssf::routes::update_status
        ))
        .routes(routes!(ssf::routes::add_subject))
        .routes(routes!(ssf::routes::remove_subject))
        .routes(routes!(ssf::routes::verify))
        .routes(routes!(ssf::routes::poll))
        .routes(routes!(ssf::routes::admin_list_streams))
        .routes(routes!(ssf::routes::admin_set_stream_status))
        .routes(routes!(ssf::routes::list_set_keys))
        .routes(routes!(ssf::routes::rotate_set_key))
        .routes(routes!(
            saml::admin::list_saml_providers,
            saml::admin::create_saml_provider
        ))
        .routes(routes!(
            saml::admin::get_saml_provider,
            saml::admin::update_saml_provider,
            saml::admin::delete_saml_provider
        ))
        .routes(routes!(saml::admin::refresh_saml_provider_metadata))
        .routes(routes!(
            saml::admin::list_saml_clients,
            saml::admin::create_saml_client
        ))
        .routes(routes!(
            saml::admin::get_saml_client,
            saml::admin::update_saml_client,
            saml::admin::delete_saml_client
        ))
        .routes(routes!(
            saml::admin::get_own_saml_signing_key,
            saml::admin::delete_own_saml_signing_key
        ))
        .routes(routes!(saml::sp_routes::sp_metadata))
        .routes(routes!(saml::sp_routes::sp_login))
        .routes(routes!(saml::sp_routes::sp_acs))
        .routes(routes!(saml::idp_routes::idp_metadata))
        .routes(routes!(
            saml::idp_routes::idp_sso_get,
            saml::idp_routes::idp_sso_post
        ))
        .routes(routes!(
            saml::idp_routes::idp_slo_get,
            saml::idp_routes::idp_slo_post
        ))
        .routes(routes!(saml::logout::continue_logout))
        .merge(oauth_routes());
    api.0
}

/// The OAuth / OpenID Connect provider's routes and the hosted UI's.
fn oauth_routes() -> OpenApiRouter<HekatekeyState> {
    use oauth::{
        authorize, ciba, device, discovery, headless, pages, par, profile, resources, userinfo,
    };
    use ui::admin as ui_admin;
    let mut oauth = Routes(OpenApiRouter::new());
    oauth
        .routes(routes!(discovery::openid_configuration))
        .route(
            "/.well-known/openid-configuration/{*issuer_path}",
            axum::routing::get(discovery::openid_configuration_for_issuer_path),
        )
        .routes(routes!(authorize::authorize_get, authorize::authorize_post))
        .routes(routes!(authorize::authorize_resume))
        .routes(routes!(par::pushed_authorization_request))
        .routes(routes!(pages::login_page, pages::login_submit))
        .routes(routes!(pages::register_page, pages::register_submit))
        .routes(routes!(pages::mfa_page, pages::mfa_submit))
        .routes(routes!(pages::mfa_otp_send))
        .routes(routes!(pages::otp_login_page, pages::otp_login_send))
        .routes(routes!(pages::otp_login_verify))
        .route(
            "/login/otp",
            axum::routing::get(pages::otp_login_page).post(pages::otp_login_send),
        )
        .route(
            "/login/x509",
            axum::routing::get(pages::x509_login_page).post(pages::x509_login_submit),
        )
        .route(
            "/login/otp/verify",
            axum::routing::post(pages::otp_login_verify),
        )
        .route(
            "/login/mfa/otp/send",
            axum::routing::post(pages::mfa_otp_send),
        )
        .routes(routes!(
            broker::first_login::review_page,
            broker::first_login::review_submit
        ))
        .routes(routes!(
            broker::first_login::confirm_link_page,
            broker::first_login::confirm_link_submit
        ))
        .routes(routes!(
            broker::first_login::verify_link_page,
            broker::first_login::verify_link_submit
        ))
        .routes(routes!(
            pages::organization_page,
            pages::organization_submit
        ))
        .routes(routes!(pages::consent_page, pages::consent_submit))
        .routes(routes!(
            ui::required_action::action_page,
            ui::required_action::action_submit
        ))
        .routes(routes!(
            ui::reset_password::reset_password_page,
            ui::reset_password::reset_password_submit
        ))
        .routes(routes!(ui::update_email::page))
        .routes(routes!(ui::update_email::confirm))
        .routes(routes!(device::device_authorization))
        .routes(routes!(device::device_page, device::device_submit))
        .route("/device/status", axum::routing::get(device::device_status))
        .routes(routes!(ciba::backchannel_authentication))
        .routes(routes!(ciba::approve_page, ciba::approve_submit))
        .routes(routes!(ciba::list_approvals))
        .routes(routes!(ciba::decide_approval))
        .routes(routes!(
            crate::logout::endpoint::logout_get,
            crate::logout::endpoint::logout_post
        ))
        .routes(routes!(crate::logout::endpoint::logout_confirm))
        .routes(routes!(crate::logout::session::check_session_iframe))
        .routes(routes!(crate::logout::session::check_session_origins))
        .routes(routes!(headless::get_interaction))
        .routes(routes!(headless::post_step))
        .routes(routes!(headless::post_otp_send))
        .routes(routes!(headless::post_otp_verify))
        .routes(routes!(headless::post_mfa_otp_send))
        .route(
            "/interaction/{id}",
            axum::routing::options(headless::preflight),
        )
        .route(
            "/interaction/{id}/{step}",
            axum::routing::options(headless::preflight_step),
        )
        .route(
            "/interaction/{id}/otp/send",
            axum::routing::options(headless::preflight),
        )
        .route(
            "/interaction/{id}/otp/verify",
            axum::routing::options(headless::preflight),
        )
        .route(
            "/interaction/{id}/mfa/otp/send",
            axum::routing::options(headless::preflight),
        )
        .route(
            "/oauth/interactions/{id}",
            axum::routing::get(headless::get_interaction).options(headless::preflight),
        )
        .route(
            "/oauth/interactions/{id}/{step}",
            axum::routing::post(headless::post_step).options(headless::preflight_step),
        )
        .route(
            "/oauth/interactions/{id}/otp/send",
            axum::routing::post(headless::post_otp_send).options(headless::preflight),
        )
        .route(
            "/oauth/interactions/{id}/otp/verify",
            axum::routing::post(headless::post_otp_verify).options(headless::preflight),
        )
        .route(
            "/oauth/interactions/{id}/mfa/otp/send",
            axum::routing::post(headless::post_mfa_otp_send).options(headless::preflight),
        )
        .routes(routes!(userinfo::userinfo_get, userinfo::userinfo_post))
        .routes(routes!(profile::get_profile, profile::put_profile))
        .routes(routes!(profile::send_phone_verification_code))
        .routes(routes!(profile::verify_phone_verification_code))
        .routes(routes!(profile::admin_put_profile))
        .routes(routes!(
            resources::admin_create_resource,
            resources::admin_list_resources,
            resources::admin_delete_resource
        ))
        .routes(routes!(
            resources::org_create_resource,
            resources::org_list_resources,
            resources::org_delete_resource
        ))
        .routes(routes!(
            resources::get_client_policy,
            resources::put_client_policy
        ))
        .routes(routes!(resources::put_organization_slug))
        .routes(routes!(ui_admin::overview))
        .routes(routes!(ui_admin::put_theme))
        .routes(routes!(
            ui_admin::get_css,
            ui_admin::put_css,
            ui_admin::reset_css
        ))
        .routes(routes!(ui_admin::css_versions))
        .routes(routes!(ui_admin::restore_css))
        .routes(routes!(
            ui_admin::get_template,
            ui_admin::put_template,
            ui_admin::reset_template
        ))
        .routes(routes!(ui_admin::template_versions))
        .routes(routes!(ui_admin::restore_template))
        .routes(routes!(ui_admin::preview))
        .routes(routes!(ui_admin::upload_asset, ui_admin::list_assets))
        .routes(routes!(ui_admin::delete_asset))
        .route(
            "/ui/hekatekey.css",
            axum::routing::get(ui::render::base_stylesheet),
        )
        .route(
            "/ui/theme.css",
            axum::routing::get(ui::render::theme_stylesheet),
        )
        .route("/ui/assets/{id}", axum::routing::get(ui::render::asset));
    oauth.0
}

/// The OpenAPI document for the whole API. Needs no state and opens no
/// connection.
pub fn openapi_spec() -> utoipa::openapi::OpenApi {
    openapi_spec_with(OpenApiRouter::new())
}

/// The OpenAPI document of the API with `extra` routes (see
/// [`router_with`]).
pub fn openapi_spec_with(extra: OpenApiRouter<HekatekeyState>) -> utoipa::openapi::OpenApi {
    api_routes()
        .merge(keycloak::admin::router())
        .merge(extra)
        .split_for_parts()
        .1
}

/// The API over `state`, with authentication applied to every route, the
/// OpenAPI document at `/openapi.json`, and a request body limit.
pub fn router(state: HekatekeyState) -> Router {
    router_with(state, OpenApiRouter::new())
}

/// [`router`] plus `extra`: routes of another component embedded in this
/// same process and API, behind the same authentication middleware and body
/// limit, and merged into the same OpenAPI document.
pub fn router_with(state: HekatekeyState, extra: OpenApiRouter<HekatekeyState>) -> Router {
    let mut routes = api_routes();
    // Only on a backend that stores what these routes serve.
    let with_keycloak = state.storage.keycloak.is_some();
    if with_keycloak {
        routes = routes.merge(keycloak::admin::router());
    }
    let (api, openapi) = routes
        .merge(extra)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::middleware,
        ))
        .split_for_parts();
    // SCIM authenticates itself and answers in its own error format, so it
    // sits outside the authentication middleware. The built-in Admin Console
    // serves static assets at `/console` and authenticates its API calls via
    // the session cookie. The Keycloak-compatible realm routes
    // (`/realms/{realm}/…`, see [`keycloak`]) are served by this same router.
    let api = api.merge(scim::router()).merge(console::router()).route(
        "/openapi.json",
        axum::routing::get(move || {
            let openapi = openapi.clone();
            async move { Json(openapi) }
        }),
    );
    let api = api
        // Path-appended metadata for an issuer with a path, else 404.
        .fallback(oauth::discovery::fallback)
        // Propagate Axum's normalized `MatchedPath` to the outer telemetry
        // middleware across `cors::middleware` and `keycloak::wrap`.
        .layer(axum::middleware::from_fn(telemetry::capture_matched_path))
        // CORS for the metadata, the JWKS and the endpoints browser-based
        // clients call; outside the routes so preflights reach it (see `cors`).
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            cors::middleware,
        ))
        .with_state(state.clone());
    let router = if with_keycloak {
        keycloak::wrap(state.clone(), api)
    } else {
        api
    };
    router
        // Global request timeout outside `keycloak::wrap` and `cors::middleware`
        // so no stalled handler or slow body read on `/realms/{realm}/...` can
        // tie up a connection indefinitely.
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            HTTP_REQUEST_TIMEOUT,
        ))
        // Observability outside `TimeoutLayer`, `keycloak::wrap`, and
        // `cors::middleware`: X-Request-Id, W3C traceparent extraction,
        // structured request span, and Prometheus HTTP metrics.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            telemetry::middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state,
            default_security_headers,
        ))
}

/// Dedicated router for Prometheus / OpenMetrics scraping (`GET /metrics`).
///
/// Bind this only on a separate, non-public listener (for example
/// `hekatekey serve --metrics-bind 127.0.0.1:9090`), never on the public
/// application listener.
pub fn metrics_router(state: HekatekeyState) -> Router {
    Router::new()
        .route("/metrics", axum::routing::get(telemetry::metrics_handler))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            HTTP_REQUEST_TIMEOUT,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            default_security_headers,
        ))
        .with_state(state)
}

const DEFAULT_HSTS: &str = "max-age=31536000; includeSubDomains";

fn is_https_url(url: Option<&str>) -> bool {
    url.is_some_and(|raw| raw.trim().to_ascii_lowercase().starts_with("https://"))
}

async fn default_security_headers(
    axum::extract::State(state): axum::extract::State<HekatekeyState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = Box::pin(next.run(req)).await;
    response
        .headers_mut()
        .entry(axum::http::header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(axum::http::HeaderValue::from_static("nosniff"));
    let https_configured = state.global_settings().await.ok().is_some_and(|settings| {
        is_https_url(settings.issuer.as_deref())
            || is_https_url(settings.auth.public_url.as_deref())
    });
    if https_configured {
        response
            .headers_mut()
            .entry(axum::http::header::STRICT_TRANSPORT_SECURITY)
            .or_insert(axum::http::HeaderValue::from_static(DEFAULT_HSTS));
    }
    response
}

// ── error envelope ───────────────────────────────────────────────────────

/// The JSON body of every error response (OAuth endpoints use RFC 6749's
/// shape instead).
#[derive(Serialize, ToSchema)]
pub struct ErrorResponse {
    pub error: String,
    /// What a client can act on. `sign_in_again` (403): the user is signed in,
    /// but this needs a new sign-in, after which the same request is accepted.
    /// `joined_action_required` (403): the user joined the organization, which
    /// asks something of them before the first sign-in to it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// [`ErrorResponse::code`] where the session proves no longer enough who its
/// user is.
pub(crate) const SIGN_IN_AGAIN: &str = "sign_in_again";

/// [`ErrorResponse::code`] of an accepted invitation that starts no session
/// yet.
pub(crate) const JOINED_ACTION_REQUIRED: &str = "joined_action_required";

/// The realm every `WWW-Authenticate` challenge names.
pub const REALM: &str = "hekatekey";

/// An error response: a status, a message for [`ErrorResponse::error`], and
/// for authentication failures the RFC 6750 `WWW-Authenticate` challenge.
///
/// Every 401 carries a `Bearer` challenge (RFC 6750 §3, and RFC 9110 §15.5.2
/// requires one on any 401): plain `Bearer realm="hekatekey"` when no
/// credential was presented, with `error="invalid_token"` when one was
/// presented and did not verify ([`ApiError::invalid_token`]). A scope
/// failure is a 403 with `error="insufficient_scope"` and the scope needed
/// ([`ApiError::insufficient_scope`]).
#[derive(Debug, Default)]
struct ApiErrorExtra {
    headers: Option<axum::http::HeaderMap>,
    policy_params: Vec<String>,
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
    challenge: Option<String>,
    code: Option<&'static str>,
    extra: Option<Box<ApiErrorExtra>>,
}

/// Escape a value for a quoted-string auth-param (RFC 9110 §5.6.4).
fn quoted(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .flat_map(|c| match c {
            '"' | '\\' => vec!['\\', c],
            c => vec![c],
        })
        .collect()
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        ApiError {
            status,
            message: message.into(),
            challenge: None,
            code: None,
            extra: None,
        }
    }

    /// 400 Bad Request carrying a Keycloak password policy message key and
    /// positional parameters alongside the human-readable description.
    pub(crate) fn password_policy(
        message: impl Into<String>,
        key: &'static str,
        params: Vec<String>,
    ) -> Self {
        ApiError {
            code: Some(key),
            extra: Some(Box::new(ApiErrorExtra {
                headers: None,
                policy_params: params,
            })),
            ..ApiError::new(StatusCode::BAD_REQUEST, message)
        }
    }

    /// With `headers` in the response.
    pub(crate) fn with_headers(mut self, headers: axum::http::HeaderMap) -> Self {
        let extra = self.extra.get_or_insert_with(Default::default);
        extra.headers = Some(headers);
        self
    }

    /// 403 with [`SIGN_IN_AGAIN`].
    pub(crate) fn sign_in_again(message: impl Into<String>) -> Self {
        ApiError {
            code: Some(SIGN_IN_AGAIN),
            ..ApiError::new(StatusCode::FORBIDDEN, message)
        }
    }

    /// 401 for a request that presented no credential.
    pub fn unauthorized() -> Self {
        ApiError::new(StatusCode::UNAUTHORIZED, "authentication required")
    }

    /// 401 for a presented credential (API key or access token) that is
    /// malformed, unknown, expired or revoked. Deliberately one description
    /// for all of them: the caller learns nothing about which.
    pub fn invalid_token() -> Self {
        let mut error = ApiError::new(
            StatusCode::UNAUTHORIZED,
            "the credential is invalid, expired or revoked",
        );
        error.challenge = Some(format!(
            "Bearer realm=\"{REALM}\", error=\"invalid_token\", \
             error_description=\"the credential is invalid, expired or revoked\""
        ));
        error
    }

    /// 401 `invalid_token` with a specific description (still nothing a
    /// caller could use to probe a token's validity).
    pub fn invalid_token_described(description: &str) -> Self {
        let mut error = ApiError::new(StatusCode::UNAUTHORIZED, description.to_string());
        error.challenge = Some(format!(
            "Bearer realm=\"{REALM}\", error=\"invalid_token\", error_description=\"{}\"",
            quoted(description)
        ));
        error
    }

    /// 401 with a `DPoP` challenge (RFC 9449 §7.1) carrying `error`.
    pub fn dpop_challenge(error: &str, description: &str) -> Self {
        let mut api_error = ApiError::new(StatusCode::UNAUTHORIZED, description.to_string());
        api_error.challenge = Some(format!(
            "DPoP realm=\"{REALM}\", error=\"{}\", error_description=\"{}\"",
            quoted(error),
            quoted(description)
        ));
        api_error
    }

    /// 403 for a credential that lacks `scope`.
    pub fn insufficient_scope(scope: &str) -> Self {
        let mut error = ApiError::new(
            StatusCode::FORBIDDEN,
            format!("this credential lacks the `{scope}` scope"),
        );
        error.challenge = Some(format!(
            "Bearer realm=\"{REALM}\", error=\"insufficient_scope\", scope=\"{}\"",
            quoted(scope)
        ));
        error
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn code(&self) -> Option<&'static str> {
        self.code
    }

    pub fn policy_params(&self) -> &[String] {
        self.extra
            .as_deref()
            .map_or(&[], |extra| extra.policy_params.as_slice())
    }

    pub(crate) fn take_headers(&mut self) -> Option<axum::http::HeaderMap> {
        self.extra.as_deref_mut().and_then(|e| e.headers.take())
    }

    /// The `WWW-Authenticate` value this error answers with, if any.
    pub fn challenge(&self) -> Option<String> {
        match (&self.challenge, self.status) {
            (Some(challenge), _) => Some(challenge.clone()),
            (None, StatusCode::UNAUTHORIZED) => Some(format!("Bearer realm=\"{REALM}\"")),
            (None, _) => None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let challenge = self.challenge();
        let mut response = (
            self.status,
            Json(ErrorResponse {
                error: self.message,
                code: self.code.map(str::to_string),
            }),
        )
            .into_response();
        if let Some(extra) = self.extra {
            if let Some(headers) = extra.headers {
                response.headers_mut().extend(headers);
            }
        }
        if let Some(value) = challenge.and_then(|v| axum::http::HeaderValue::from_str(&v).ok()) {
            response
                .headers_mut()
                .insert(axum::http::header::WWW_AUTHENTICATE, value);
        }
        response
    }
}

/// Wraps an internal failure for a client response: logs the full detail
/// server-side and returns a generic message. Table names, SQL fragments
/// and connection details must never reach a response body.
pub(crate) fn internal_error(context: &str, e: impl std::fmt::Display) -> ApiError {
    tracing::error!(error = %e, "{context}");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("internal error: {context}"),
    )
}

#[cfg(test)]
mod security_header_tests {
    use super::is_https_url;

    #[test]
    fn https_url_detection_matches_only_https_origins() {
        assert!(is_https_url(Some("https://auth.example.com")));
        assert!(is_https_url(Some("  HTTPS://auth.example.com/prefix ")));
        assert!(!is_https_url(Some("http://127.0.0.1:8080")));
        assert!(!is_https_url(Some("http://localhost:8080")));
        assert!(!is_https_url(Some("")));
        assert!(!is_https_url(None));
    }
}
