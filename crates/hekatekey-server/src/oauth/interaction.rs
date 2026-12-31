//! An authorization in progress between `/oauth/authorize` and the redirect
//! back to the client: the validated request plus what the user has done
//! so far (signed in, passed the second factor, picked an organization,
//! consented).
//!
//! **Bound to one browser.** `/oauth/authorize` gives the browser a random
//! binding cookie (`hekatekey_browser`, `HttpOnly`, `SameSite=Lax`), and an
//! interaction stores only the SHA-256 of it; every page load and form post
//! presents the cookie and is matched against the hash in the same query
//! that loads the interaction. An interaction id alone — in a log, a
//! referrer, a shared link — therefore opens nothing, and nobody can start
//! a sign-in in their browser and have someone else finish it in theirs
//! (login CSRF).
//!
//! **CSRF.** Each interaction has its own random token, rendered into every
//! form and compared in constant time on every post, on top of the cookie
//! binding.

use std::collections::BTreeMap;

use axum::http::{header, HeaderMap, HeaderValue};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use hekatekey_identity::authorization::constant_time_eq;
use hekatekey_identity::otp_channel::{OtpChallenge, OtpChannel};
use hekatekey_identity::required_actions::RequiredAction;
use hekatekey_identity::role::MemberStatus;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::authorize::AuthorizationRequest;
use crate::auth::evidence::{Evidence, Held};
use crate::auth::routes::SignedIn;
use crate::auth::{cookie_session_id, cookie_value, HekatekeyState};
use crate::ApiError;

/// The browser-binding cookie.
pub const BROWSER_COOKIE: &str = "hekatekey_browser";

pub(crate) fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn sha256_hex(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A user who authenticated within this interaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authenticated {
    pub user_id: Uuid,
    pub auth_time: DateTime<Utc>,
    pub amr: Vec<String>,
    /// The organization whose identity provider vouched for the user, and
    /// the only one this sign-in holds in. `None` for a direct sign-in.
    #[serde(default)]
    pub federated_org: Option<Uuid>,
    /// The account as it was then. Without it the sign-in is not finished.
    #[serde(default)]
    pub evidence: Option<Evidence>,
    /// When the primary factor was a passwordless OTP sign-in, the channel
    /// used (so a subsequent step-up transition excludes the entire factor
    /// class from secondary MFA).
    #[serde(default)]
    pub primary_otp_channel: Option<OtpChannel>,
    /// Unix seconds when each authenticator form completed, keyed by the
    /// Keycloak provider id. Empty when this sign-in has one clock.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub execution_times: BTreeMap<String, i64>,
}

/// A primary factor that checked out, waiting for the second factor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSecondFactor {
    pub user_id: Uuid,
    /// SHA-256 of the MFA challenge token (the token never leaves the
    /// server).
    pub challenge_hash: String,
    /// See [`Authenticated::federated_org`].
    #[serde(default)]
    pub federated_org: Option<Uuid>,
    /// See [`Authenticated::evidence`].
    #[serde(default)]
    pub evidence: Option<Evidence>,
    /// Primary AMR established before MFA (`None` defaults to `"pwd"`;
    /// `"otp"` for passwordless OTP primary login).
    #[serde(default)]
    pub primary_amr: Option<String>,
    /// When the primary factor was an OTP login, the channel used (must not
    /// be reused as the second factor).
    #[serde(default)]
    pub primary_otp_channel: Option<OtpChannel>,
    /// When the password form completed. The OTP form completes later.
    #[serde(default)]
    pub completed_at: Option<DateTime<Utc>>,
}

/// Which first-broker-login step is awaiting user input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingBrokerKind {
    /// Review and confirm profile fields before creating a new federated user.
    ReviewProfile,
    /// Confirm linking the federated subject to an existing local account by
    /// authenticating with the existing account's credentials.
    ConfirmLink,
}

/// A verified upstream broker login waiting for first-broker-login user action
/// (`idp-review-profile` or `idp-confirm-link`) inside a browser-bound
/// interaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBrokerLogin {
    pub kind: PendingBrokerKind,
    pub org_id: Uuid,
    pub provider_id: Uuid,
    pub provider_version: DateTime<Utc>,
    pub provider_alias: String,
    pub provider_name: String,
    pub issuer: String,
    pub protocol: crate::broker::account::Protocol,
    pub subject: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    pub auth_time: DateTime<Utc>,
    /// Existing local member awaiting ownership verification (`ConfirmLink`).
    #[serde(default)]
    pub existing_user_id: Option<Uuid>,
    /// Verified upstream claims preserved for post-login IdP mappers.
    #[serde(default)]
    pub raw_claims: serde_json::Map<String, serde_json::Value>,
    /// Upstream token response sealed under the root key when `storeTokens` is
    /// enabled on the provider (never stored in plaintext).
    #[serde(default)]
    pub sealed_tokens: Option<SealedTokenEnvelope>,
}

/// Serializable envelope mirroring [`hekatekey_identity::signing_key::SealedPrivateKey`]
/// for temporary sealed token storage inside an interaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedTokenEnvelope {
    pub kek_id: String,
    pub wrapped_dek: Vec<u8>,
    pub dek_nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
}

impl From<hekatekey_identity::signing_key::SealedPrivateKey> for SealedTokenEnvelope {
    fn from(k: hekatekey_identity::signing_key::SealedPrivateKey) -> Self {
        Self {
            kek_id: k.kek_id,
            wrapped_dek: k.wrapped_dek,
            dek_nonce: k.dek_nonce,
            ciphertext: k.ciphertext,
            nonce: k.nonce,
        }
    }
}

impl SealedTokenEnvelope {
    pub fn to_sealed_key(&self) -> hekatekey_identity::signing_key::SealedPrivateKey {
        hekatekey_identity::signing_key::SealedPrivateKey {
            kek_id: self.kek_id.clone(),
            wrapped_dek: self.wrapped_dek.clone(),
            dek_nonce: self.dek_nonce.clone(),
            ciphertext: self.ciphertext.clone(),
            nonce: self.nonce.clone(),
        }
    }
}

/// Verified X.509 certificate metadata carried across an interaction so the
/// single `LoginSucceeded` audit event emitted at session establishment
/// includes certificate thumbprint, subject, issuer, and serial number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct X509AuditMeta {
    pub cert_thumbprint: String,
    pub subject_dn: String,
    pub issuer_dn: String,
    pub serial_hex: String,
}

/// A verified X.509 client certificate authentication awaiting user confirmation
/// on the `login-x509-info` page (`auth-x509-client-username-form`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingX509Confirm {
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub cert_thumbprint: String,
    pub subject_dn: String,
    pub issuer_dn: String,
    pub serial_hex: String,
    pub extracted_identity: String,
    pub display_identity: String,
    pub auth_time: DateTime<Utc>,
}

/// What the interaction has established so far. Stored as JSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InteractionState {
    pub request: AuthorizationRequest,
    pub csrf: String,
    /// The language the user picked on a page (`lang=`), over negotiation.
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub authenticated: Option<Authenticated>,
    #[serde(default)]
    pub pending_second_factor: Option<PendingSecondFactor>,
    #[serde(default)]
    pub pending_broker: Option<PendingBrokerLogin>,
    #[serde(default)]
    pub pending_x509: Option<PendingX509Confirm>,
    /// Certificate metadata from an X.509 primary authentication, consumed
    /// once when the session is established.
    #[serde(default)]
    pub x509_audit: Option<X509AuditMeta>,
    /// The organization the user picked on the picker.
    #[serde(default)]
    pub organization_id: Option<Uuid>,
    /// A session this interaction established for the chosen organization.
    #[serde(default)]
    pub session_id: Option<Uuid>,
    /// The user approved the consent screen in this interaction.
    #[serde(default)]
    pub consented: bool,
    /// The scopes the consent screen showed: approving approves these.
    #[serde(default)]
    pub offered_scopes: Option<Vec<String>>,
    /// The user declined the consent screen: the client gets
    /// `access_denied`.
    #[serde(default)]
    pub denied: bool,
    /// The organization's directory accepted the password and wants a new
    /// one first: there is no session until it has one.
    #[serde(default)]
    pub must_change_password: bool,
    /// Its sign-in ended before it was finished: only a new one counts, not
    /// a session the browser has.
    #[serde(default)]
    pub signs_in_again: bool,
    /// What was typed as the sign-in name last (to re-fill it after an error).
    #[serde(default)]
    pub login_name: Option<String>,
    /// The user asked to be remembered.
    #[serde(default)]
    pub remember_me: bool,
    /// A string key of the error to show on the next render.
    #[serde(default)]
    pub flash: Option<String>,
    /// The outcome of the request's `kc_action` (`success`, `cancelled`,
    /// `error`), returned to the client as `kc_action_status`.
    #[serde(default)]
    pub kc_action_status: Option<String>,
    /// The code the user was mailed to prove an address.
    #[serde(default)]
    pub email_code: Option<EmailCode>,
    /// Active multi-channel OTP challenge (salted SHA-256 digest only; never
    /// stores the plaintext code) for passwordless login or second-factor MFA.
    #[serde(default)]
    pub otp_challenge: Option<OtpChallenge>,
    /// The action whose page was opened from a session, and that session: it
    /// was recent enough then, and is for as long as the page takes.
    #[serde(default)]
    pub action_opened: Option<(RequiredAction, Uuid)>,
}

/// A mailed code, for the interaction it was asked in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailCode {
    pub address: String,
    /// SHA-256 of the code.
    pub hash: String,
    pub expires_at: DateTime<Utc>,
}

impl InteractionState {
    /// Nobody has signed in yet.
    fn new(request: AuthorizationRequest, csrf: String) -> Self {
        InteractionState {
            request,
            csrf,
            locale: None,
            authenticated: None,
            pending_second_factor: None,
            pending_broker: None,
            pending_x509: None,
            x509_audit: None,
            signs_in_again: false,
            must_change_password: false,
            organization_id: None,
            session_id: None,
            consented: false,
            offered_scopes: None,
            denied: false,
            login_name: None,
            remember_me: false,
            flash: None,
            kc_action_status: None,
            action_opened: None,
            email_code: None,
            otp_challenge: None,
        }
    }

    /// Nobody is signed in any more, or somebody else will be: only what does
    /// not depend on who it was stays.
    pub(crate) fn forget_sign_in(&mut self) {
        let old = self.clone();
        *self = InteractionState {
            locale: old.locale,
            login_name: old.login_name,
            remember_me: old.remember_me,
            flash: old.flash,
            ..InteractionState::new(old.request, old.csrf)
        };
    }
}

/// A loaded interaction.
#[derive(Clone, Debug)]
pub struct Interaction {
    pub id: Uuid,
    pub state: InteractionState,
    /// When the sign-in started. Keycloak's user-action clock counts from
    /// this, not from when its page was opened.
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl Interaction {
    /// Whether `presented` is this interaction's CSRF token.
    pub fn csrf_matches(&self, presented: &str) -> bool {
        constant_time_eq(self.state.csrf.as_bytes(), presented.as_bytes())
    }
}

/// The browser's binding secret, and a `Set-Cookie` when it had none.
pub(crate) fn browser_binding(headers: &HeaderMap, secure: bool) -> (String, Option<HeaderValue>) {
    if let Some(existing) = cookie_value(headers, BROWSER_COOKIE).filter(|v| v.len() == 43) {
        return (existing.to_string(), None);
    }
    let secret = random_token();
    let cookie = format!(
        "{BROWSER_COOKIE}={secret}; Path=/; HttpOnly; SameSite=Lax{}",
        if secure { "; Secure" } else { "" }
    );
    (secret, HeaderValue::from_str(&cookie).ok())
}

/// Store a new interaction for `request`, bound to `browser_secret`.
pub(crate) async fn create(
    state: &HekatekeyState,
    browser_secret: &str,
    request: AuthorizationRequest,
    ttl: chrono::Duration,
) -> Result<Interaction, ApiError> {
    let id = Uuid::new_v4();
    let interaction_state = InteractionState::new(request, random_token());
    let created_at = Utc::now();
    let expires_at = created_at + ttl;
    let document = serde_json::to_value(&interaction_state)
        .map_err(|e| crate::internal_error("storing an interaction", e))?;
    state
        .provider
        .oidc
        .create_interaction(
            id,
            &sha256_hex(browser_secret),
            &interaction_state.request.client_id,
            &document,
            expires_at,
        )
        .await
        .map_err(|e| crate::internal_error("storing an interaction", e))?;
    Ok(Interaction {
        id,
        state: interaction_state,
        created_at,
        expires_at,
    })
}

/// The open interaction `id` of the browser presenting `headers`' binding
/// cookie. `None` for unknown, expired, completed, or another browser's, and
/// for a SAML sign-in to another organization than the realm being served.
pub(crate) async fn load(
    state: &HekatekeyState,
    id: Uuid,
    headers: &HeaderMap,
) -> Result<Option<Interaction>, ApiError> {
    let Some(secret) = cookie_value(headers, BROWSER_COOKIE) else {
        return Ok(None);
    };
    let found = load_bound(state, id, Some(&sha256_hex(secret))).await?;
    Ok(found.filter(|interaction| {
        let saml = interaction.state.request.saml.as_ref();
        saml.zip(crate::keycloak::current())
            .is_none_or(|(sign_in, realm)| realm.org_id == sign_in.org_id)
    }))
}

/// Load by id, checking the binding when `browser_hash` is given.
pub(crate) async fn load_bound(
    state: &HekatekeyState,
    id: Uuid,
    browser_hash: Option<&str>,
) -> Result<Option<Interaction>, ApiError> {
    let Some(row) = state
        .provider
        .oidc
        .open_interaction(id, browser_hash, Utc::now())
        .await
        .map_err(|e| crate::internal_error("loading an interaction", e))?
    else {
        return Ok(None);
    };
    let interaction_state: InteractionState = serde_json::from_value(row.state)
        .map_err(|e| crate::internal_error("reading an interaction", e))?;
    Ok(Some(Interaction {
        id: row.interaction_id,
        state: interaction_state,
        created_at: row.created_at,
        expires_at: row.expires_at,
    }))
}

/// Persist `interaction`'s state.
pub(crate) async fn save(
    state: &HekatekeyState,
    interaction: &Interaction,
) -> Result<(), ApiError> {
    let document = serde_json::to_value(&interaction.state)
        .map_err(|e| crate::internal_error("storing an interaction", e))?;
    state
        .provider
        .oidc
        .update_interaction(interaction.id, &document)
        .await
        .map_err(|e| crate::internal_error("storing an interaction", e))?;
    Ok(())
}

/// The browser's signed-in session, when it is still good: active, its
/// user an active member of its organization, nothing disabled or
/// suspended.
#[derive(Clone, Debug)]
pub struct BrowserSession {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub auth_time: DateTime<Utc>,
    pub amr: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub remember_me: bool,
    pub proof: Held,
    /// The address of the browser that signed in, for session notes.
    pub ip_address: Option<String>,
    /// Notes recorded on the user session (an identity provider's alias and
    /// the upstream username). Client id and address are added at issue time.
    pub notes: BTreeMap<String, String>,
}

impl BrowserSession {
    /// For a session that is to start from this one.
    pub(crate) fn signed_in(&self) -> SignedIn {
        SignedIn {
            auth_time: self.auth_time,
            amr: self.amr.clone(),
            remember_me: self.remember_me,
            proof: self.proof,
        }
    }
}

pub(crate) async fn browser_session(
    state: &HekatekeyState,
    headers: &HeaderMap,
) -> Result<Option<BrowserSession>, ApiError> {
    let Some(session_id) = cookie_session_id(headers) else {
        return Ok(None);
    };
    session_by_id(state, session_id).await
}

/// [`session_to_end`] for the browser's session.
pub(crate) async fn browser_session_to_end(
    state: &HekatekeyState,
    headers: &HeaderMap,
) -> Result<Option<BrowserSession>, ApiError> {
    let Some(session_id) = cookie_session_id(headers) else {
        return Ok(None);
    };
    session_to_end(state, session_id).await
}

/// [`browser_session`] for a known session id. Reading it uses it: its idle
/// limit starts over.
pub(crate) async fn session_by_id(
    state: &HekatekeyState,
    session_id: Uuid,
) -> Result<Option<BrowserSession>, ApiError> {
    find_session(state, session_id, false).await
}

/// [`session_by_id`], also of a session past its limits: whoever signed the
/// user in through it was not told, and is when the user signs out.
pub(crate) async fn session_to_end(
    state: &HekatekeyState,
    session_id: Uuid,
) -> Result<Option<BrowserSession>, ApiError> {
    find_session(state, session_id, true).await
}

async fn find_session(
    state: &HekatekeyState,
    session_id: Uuid,
    past_its_limits: bool,
) -> Result<Option<BrowserSession>, ApiError> {
    let Ok(session) = state.sessions.get_session(session_id).await else {
        return Ok(None);
    };
    let now = Utc::now();
    let settings = state.org_settings(session.org_id).await?;
    let rule = settings.tokens.sessions.rule();
    let life = session.life();
    let active = life.is_active(&rule, now);
    if !active && (!past_its_limits || life.revoked_at.is_some()) {
        return Ok(None);
    }
    let active_member = state
        .orgs
        .get_membership(session.org_id, session.user_id)
        .await
        .is_ok_and(|membership| membership.status == MemberStatus::Active);
    if !active_member || crate::auth::admin_routes::session_blocked(state, &session).await? {
        return Ok(None);
    }
    if active {
        crate::auth::session_used(state, session_id, &life, &rule, now).await;
    }
    let authentication = state
        .provider
        .oidc
        .session_authentication(session_id)
        .await
        .map_err(|e| crate::internal_error("reading the session", e))?;
    let (auth_time, amr) = authentication
        .map(|a| (a.auth_time, a.amr))
        .unwrap_or((session.created_at, vec!["pwd".to_string()]));
    Ok(Some(BrowserSession {
        session_id,
        user_id: session.user_id,
        org_id: session.org_id,
        auth_time,
        amr,
        expires_at: life.ends_at(&rule),
        remember_me: session.remember_me,
        proof: Held::by_session(&session),
        ip_address: session.ip_address,
        notes: session.notes,
    }))
}

/// `Set-Cookie` values `response` should carry.
pub(crate) fn with_cookies(
    mut response: axum::response::Response,
    cookies: Vec<HeaderValue>,
) -> axum::response::Response {
    for cookie in cookies {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_browser_without_a_binding_gets_one() {
        let (secret, cookie) = browser_binding(&HeaderMap::new(), true);
        assert_eq!(secret.len(), 43);
        let cookie = cookie.unwrap();
        let text = cookie.to_str().unwrap();
        assert!(text.starts_with(&format!("{BROWSER_COOKIE}={secret}")));
        assert!(
            text.contains("HttpOnly") && text.contains("SameSite=Lax") && text.contains("Secure")
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{BROWSER_COOKIE}={secret}")).unwrap(),
        );
        let (again, cookie) = browser_binding(&headers, true);
        assert_eq!(again, secret);
        assert!(cookie.is_none());
    }

    #[test]
    fn tokens_are_random_and_hashes_are_stable() {
        assert_ne!(random_token(), random_token());
        assert_eq!(sha256_hex("a"), sha256_hex("a"));
        assert_eq!(sha256_hex("a").len(), 64);
    }
}
