//! `GET|POST /oauth/authorize`: validating an authorization request, the
//! flow that decides what the user still has to do, and issuing the code.
//!
//! # Validation order
//!
//! 1. `client_id` must name an active client, and `redirect_uri` must match
//!    one it registered (exactly; a loopback IP literal at any port; omitted
//!    only when it registered exactly one). A failure here is shown on an
//!    error page — the browser is never sent to an unverified URI
//!    (RFC 6749 §4.1.2.1, OAuth 2.1 §4.1.2.1).
//! 2. A request object (`request`, or `request_uri` when the client
//!    registered it) is verified, and then only its parameters are used
//!    (RFC 9101 §5; `client_id` must agree with the query's).
//! 3. Everything else — `response_type` (`code`, or `none` with no token), `response_mode`
//!    (`query`, `form_post`), repeated parameters, `scope`, PKCE, `prompt`,
//!    `max_age`, `claims`, `id_token_hint`, `resource`, `organization` — is
//!    answered at the redirect URI with `error`, `state` and `iss`
//!    (RFC 9207).
//!
//! # PKCE
//!
//! `S256` only. Required from every client, whether or not the request
//! carries a `nonce`. A confidential client whose policy says
//! `requirePkce: false` may omit it on OpenID Connect requests (OpenID
//! Connect Core has no PKCE). A `code_challenge_method` other
//! than `S256`, or a challenge that is not 43–128 unreserved characters,
//! is `invalid_request`.
//!
//! # The `organization` parameter (vendor extension)
//!
//! `organization=<id or slug>` asks for a session in that organization: a
//! member signs in straight into it, anyone else sees the organization
//! picker with an explanation (or, with `prompt=none`, `login_required`).
//! The chosen organization is the tokens' `org_id`. A client registered to
//! one organization only ever gets that one. Requests arriving on an
//! organization's custom domain behave as if they named it.

use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{Query, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization::{
    generate_authorization_code, hash_authorization_code, is_valid_pkce_value,
    validate_resource_indicator, AuthorizationCode, PKCE_METHOD_S256,
};
use hekatekey_identity::client::is_valid_scope_name;
use hekatekey_identity::oauth_client::{
    ClientType, OAuthClient, GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN,
};
use hekatekey_identity::oidc::{
    acr_for, acr_values_want_two_factor, asking_for_auth_time, essential_acr_met, issued_acr,
    loa_of_acr, loa_of_amr, parse_acr_loa_map, verify_id_token_hint, ClaimsRequest, OPENID_SCOPES,
};
use hekatekey_identity::required_actions::RequiredAction;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::interaction::{self, BrowserSession, Interaction};
use super::params::Params;
use super::resources::ClientPolicy;
use crate::auth::evidence::{Evidence, Held};
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::required_actions::demands;
use crate::auth::routes::{try_start_session, SignedIn};
use crate::auth::token_routes::{member_in_good_standing, token_config, within_role, TokenConfig};
use crate::auth::HekatekeyState;
use crate::ui::i18n::Locale;
use crate::ui::required_action;
use crate::ApiError;

// ── the validated request ────────────────────────────────────────────────

/// Where the authorization response goes, and how: in the clear (RFC
/// 6749 query, OAuth 2.0 Multiple Response Types `fragment`, OAuth 2.0
/// Form Post) or as one signed JWT in `response` (JARM: `query.jwt` —
/// which `jwt` means for `response_type=code` — `fragment.jwt` and
/// `form_post.jwt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    Query,
    Fragment,
    FormPost,
    QueryJwt,
    FragmentJwt,
    FormPostJwt,
}

impl ResponseMode {
    /// A `response_mode` value. `fragment` is keycloak-js's default
    /// (`responseMode: 'fragment'`), which Keycloak accepts for
    /// `response_type=code` too (`OIDCResponseMode.java`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "query" => Some(ResponseMode::Query),
            "fragment" => Some(ResponseMode::Fragment),
            "form_post" => Some(ResponseMode::FormPost),
            "jwt" | "query.jwt" => Some(ResponseMode::QueryJwt),
            "fragment.jwt" => Some(ResponseMode::FragmentJwt),
            "form_post.jwt" => Some(ResponseMode::FormPostJwt),
            _ => None,
        }
    }

    /// Whether the response is a signed JWT (JARM).
    pub fn is_jwt(self) -> bool {
        matches!(
            self,
            ResponseMode::QueryJwt | ResponseMode::FragmentJwt | ResponseMode::FormPostJwt
        )
    }
}

/// `prompt` values (OpenID Connect Core §3.1.2.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompt {
    pub none: bool,
    pub login: bool,
    pub consent: bool,
    pub select_account: bool,
}

/// The `organization` a request asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedOrganization {
    /// As sent (an id or a slug), or the custom domain it came from.
    pub raw: String,
    /// `None` when it names no organization.
    pub org_id: Option<Uuid>,
}

/// An authorization request that passed validation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub client_id: String,
    /// `redirect_uri` exactly as sent (`None` when omitted).
    pub redirect_uri: Option<String>,
    /// Where the response goes.
    pub effective_redirect_uri: String,
    pub response_mode: ResponseMode,
    pub state: Option<String>,
    /// Requested scope tokens, sorted and unique.
    pub scopes: Vec<String>,
    pub openid: bool,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Prompt,
    pub max_age: Option<i64>,
    /// `sub` of a verified `id_token_hint`: the user as this client sees them.
    pub id_token_hint_sub: Option<String>,
    pub login_hint: Option<String>,
    pub ui_locales: Vec<String>,
    pub claims_locales: Vec<String>,
    pub acr_values: Vec<String>,
    pub display: Option<String>,
    /// The `claims` request, parsed.
    pub claims: Option<Value>,
    pub resources: Vec<String>,
    pub organization: Option<RequestedOrganization>,
    /// RFC 9449 §10: the DPoP key the code will be bound to.
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    /// RFC 9396: the request's authorization details, validated.
    #[serde(default)]
    pub authorization_details: Option<Value>,
    /// Set when this interaction approves a device (RFC 8628): its outcome
    /// goes to the device, which polls for it, not to a redirect URI.
    #[serde(default)]
    pub device: Option<super::device::DeviceBinding>,
    /// Set when this interaction signs the user in to decide a backchannel
    /// request (CIBA): it ends on that request's approval page.
    #[serde(default)]
    pub approval: Option<Uuid>,
    /// Set when a SAML Service Provider asked for this sign-in: its outcome
    /// is a SAML response, and the client is the Service Provider.
    #[serde(default)]
    pub saml: Option<crate::saml::sign_in::SamlSignIn>,
    /// The pushed request (RFC 9126) this request came from, by the hash
    /// of its `request_uri`: consumed when the code is issued.
    #[serde(default)]
    pub pushed_request: Option<String>,
    /// Whether the authorization request was sent as a signed request object
    /// (JAR, RFC 9101), directly or via PAR.
    #[serde(default)]
    pub signed_request: bool,
    /// The FAPI 2.0 profile the client was held to when the request was
    /// validated.
    #[serde(default)]
    pub fapi_profile: crate::fapi::FapiProfile,
    /// Keycloak's application-initiated action (`kc_action`, read under a
    /// realm only): the required action to run once the user is signed in
    /// (see `crate::ui::required_action`).
    #[serde(default)]
    pub kc_action: Option<String>,
    /// Upstream Identity Provider hint (`kc_idp_hint` or `idp_hint`): when
    /// login is required and an enabled broker provider matches this alias,
    /// redirect directly to it.
    #[serde(default)]
    pub idp_hint: Option<String>,
    /// `response_type=none` (OAuth 2.0 Multiple Response Types): the user
    /// signs in and the redirect carries no code and no token. Implicit and
    /// hybrid types, which would put a token in the front channel, stay
    /// refused. Missing on an interaction stored before this field means a
    /// code is issued.
    #[serde(default)]
    pub response_type_none: bool,
    /// Extra authorization parameters (`additionalReqParams`). A session-note
    /// mapper reads each as `client_request_param_<name>`. Absent on an
    /// interaction stored before this field.
    #[serde(default)]
    pub additional_params: BTreeMap<String, String>,
}

impl AuthorizationRequest {
    pub fn claims_request(&self) -> ClaimsRequest {
        self.claims
            .as_ref()
            .and_then(|value| ClaimsRequest::from_value(value).ok())
            .unwrap_or_default()
    }

    /// Essential `acr` names, then the names used to choose the issued claim.
    /// `defaults` is the client's `default.acr.values`. A request that names
    /// no `acr_values` already carries those defaults, and Keycloak adds them
    /// only when neither the parameter nor the claims name one, so a claims
    /// list on top of the defaults replaces them.
    fn acr_selection(&self, defaults: &[String]) -> (Vec<String>, Vec<String>) {
        let claims = self.claims_request();
        let claim_values = claims
            .id_token_acr()
            .map(|entry| entry.requested_strings())
            .unwrap_or_default();
        let essential = if claims
            .id_token_acr()
            .is_some_and(|entry| entry.is_essential())
        {
            claim_values.clone()
        } else {
            Vec::new()
        };
        let requested = if claim_values.is_empty() {
            self.acr_values.clone()
        } else if self.acr_values == defaults {
            claim_values
        } else {
            let mut combined = self.acr_values.clone();
            combined.extend(claim_values);
            combined
        };
        (essential, requested)
    }

    fn wants_two_factor(&self, map: &[(String, i32)], defaults: &[String]) -> bool {
        let (_, requested) = self.acr_selection(defaults);
        acr_values_want_two_factor(&requested, map)
    }
}

// ── errors ───────────────────────────────────────────────────────────────

/// An error answered at the client's redirect URI.
#[derive(Clone, Debug)]
pub(crate) struct ClientError {
    pub redirect_uri: String,
    pub mode: ResponseMode,
    pub state: Option<String>,
    pub error: &'static str,
    pub description: String,
    pub client_id: String,
}

/// Why an authorization request cannot proceed.
pub(crate) enum Rejection {
    /// Shown on the error page (the client or redirect URI is not
    /// verified). `description_key` is a UI string key.
    Page {
        code: &'static str,
        description_key: &'static str,
    },
    /// Sent to the client.
    Client(ClientError),
    /// A device authorization ended without approval (RFC 8628): the
    /// device learns `error` by polling, the browser sees the outcome page.
    Device {
        device_code_hash: String,
        error: &'static str,
    },
    /// A SAML sign-in ended without an assertion: the Service Provider is
    /// told why in a signed response.
    Saml {
        sign_in: Box<crate::saml::sign_in::SamlSignIn>,
        refusal: crate::saml::sign_in::Refusal,
    },
    /// Our fault.
    Server(ApiError),
}

impl From<ApiError> for Rejection {
    fn from(e: ApiError) -> Self {
        Rejection::Server(e)
    }
}

/// RFC 6749 §4.1.2.1: `error_description` is limited to %x20-21 / %x23-5B
/// / %x5D-7E — printable ASCII without `"` and `\`.
pub(crate) fn sanitize_description(raw: &str) -> String {
    raw.chars()
        .filter(|c| matches!(*c as u32, 0x20..=0x21 | 0x23..=0x5B | 0x5D..=0x7E))
        .take(300)
        .collect()
}

struct RequestTarget {
    redirect_uri: String,
    mode: ResponseMode,
    state: Option<String>,
    client_id: String,
}

impl RequestTarget {
    fn error(&self, error: &'static str, description: impl Into<String>) -> Rejection {
        Rejection::Client(ClientError {
            redirect_uri: self.redirect_uri.clone(),
            mode: self.mode,
            state: self.state.clone(),
            error,
            description: description.into(),
            client_id: self.client_id.clone(),
        })
    }
}

fn page(code: &'static str, description_key: &'static str) -> Rejection {
    Rejection::Page {
        code,
        description_key,
    }
}

mod additional;
mod parse;
#[allow(unused_imports)]
pub use parse::*;
mod flow;
#[allow(unused_imports)]
pub use flow::*;
mod handlers;
#[allow(unused_imports)]
pub use handlers::*;
#[cfg(test)]
mod tests;
