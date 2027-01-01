//! Limits of a session an organization's own identity provider vouched for
//! (SAML 2.0, a brokered OpenID Provider or an LDAP directory).
//!
//! **One organization.** An organization's owners and admins choose its
//! identity provider, so what that provider says about a user holds in that
//! organization only. Accounts are shared between organizations: a federated
//! session therefore never moves to another organization, and never changes
//! how the account signs in. For either, the user signs in directly.
//!
//! **One browser.** A federated sign-in ends in the browser that started it.
//! Starting one sets a short-lived cookie named after the request, and the
//! answer is accepted only with that cookie, so nobody can sign another
//! person in to an account of their choosing (login CSRF).

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use hekatekey_identity::role::Role;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{cookie_value, CurrentUser, HekatekeyState};
use crate::ApiError;

/// The `amr` value of every federated session.
pub(crate) const AMR_FEDERATED: &str = "fed";

/// The `amr` value of a session opened through Keycloak admin impersonation.
pub(crate) const AMR_IMPERSONATION: &str = "imp";

/// Mark a sign-in with a password a directory verified.
pub(crate) fn vouched_by_directory(mut amr: Vec<String>) -> Vec<String> {
    amr.push(AMR_FEDERATED.to_string());
    amr
}

/// Whether these are [`vouched_by_directory`]'s: no other identity
/// provider's sign-in has a password.
pub(crate) fn is_by_directory(amr: &[String]) -> bool {
    is_federated(amr) && amr.iter().any(|method| method == "pwd")
}

/// Whether these authentication methods are an identity provider's word.
pub(crate) fn is_federated(amr: &[String]) -> bool {
    amr.iter().any(|method| method == AMR_FEDERATED)
}

/// Whether these authentication methods come from admin impersonation.
pub(crate) fn is_impersonated(amr: &[String]) -> bool {
    amr.iter().any(|method| method == AMR_IMPERSONATION)
}

/// Whether these authentication methods come from a non-direct (federated or
/// impersonated) session that must stay pinned to its organization and never
/// exercise direct-sign-in or elevated account privileges.
pub(crate) fn is_restricted(amr: &[String]) -> bool {
    is_federated(amr) || is_impersonated(amr)
}

/// Whether session `session_id` was started by an identity provider.
pub(crate) async fn is_federated_session(
    state: &HekatekeyState,
    session_id: Uuid,
) -> Result<bool, ApiError> {
    Ok(state
        .provider
        .oidc
        .session_authentication(session_id)
        .await
        .map_err(|e| crate::internal_error("reading the session's authentication", e))?
        .is_some_and(|authentication| is_federated(&authentication.amr)))
}

/// Whether session `session_id` was opened through admin impersonation.
pub(crate) async fn is_impersonated_session(
    state: &HekatekeyState,
    session_id: Uuid,
) -> Result<bool, ApiError> {
    Ok(state
        .provider
        .oidc
        .session_authentication(session_id)
        .await
        .map_err(|e| crate::internal_error("reading the session's authentication", e))?
        .is_some_and(|authentication| is_impersonated(&authentication.amr)))
}

/// Whether session `session_id` is federated or impersonated ([`is_restricted`]).
pub(crate) async fn is_restricted_session(
    state: &HekatekeyState,
    session_id: Uuid,
) -> Result<bool, ApiError> {
    Ok(state
        .provider
        .oidc
        .session_authentication(session_id)
        .await
        .map_err(|e| crate::internal_error("reading the session's authentication", e))?
        .is_some_and(|authentication| is_restricted(&authentication.amr)))
}

/// `403` for a federated or impersonated session: the operation reaches beyond
/// the organization whose identity provider vouched for the user, or changes
/// account-wide credentials/security state.
pub(crate) async fn require_direct_sign_in(
    state: &HekatekeyState,
    user: &CurrentUser,
) -> Result<(), ApiError> {
    if is_impersonated_session(state, user.session_id).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "an impersonated session cannot perform this action",
        ));
    }
    if is_federated_session(state, user.session_id).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "you signed in through your organization's identity provider; sign in directly to do this",
        ));
    }
    Ok(())
}

/// `403` for a federated session about to change how the account signs in
/// everywhere, unless the account is the directory's own: it signs in with
/// the password of this organization's directory, belongs to no other
/// organization and does not operate the deployment, so there is nobody else
/// to protect from the directory.
pub(crate) async fn require_own_second_factor(
    state: &HekatekeyState,
    user: &CurrentUser,
) -> Result<(), ApiError> {
    if is_impersonated_session(state, user.session_id).await? {
        return require_direct_sign_in(state, user).await;
    }
    if is_directorys_session(state, user).await? {
        let organizations = state
            .orgs
            .list_organizations_for_user(user.user_id)
            .await
            .map_err(|e| crate::internal_error("listing the account's organizations", e))?;
        let only_here = organizations.iter().all(|org| org.org_id == user.org_id);
        let admin = &state.storage.admin;
        let operates = admin.is_platform_admin(user.user_id).await;
        if only_here
            && !operates.map_err(|e| crate::internal_error("checking platform operator", e))?
        {
            return Ok(());
        }
    }
    require_direct_sign_in(state, user).await
}

/// `403` for a federated session about to change the account's password,
/// unless it is kept in this organization's directory, or was and the account
/// is the directory's own ([`require_own_second_factor`]).
pub(crate) async fn require_own_password(
    state: &HekatekeyState,
    user: &CurrentUser,
) -> Result<(), ApiError> {
    if is_impersonated_session(state, user.session_id).await? {
        return require_direct_sign_in(state, user).await;
    }
    use crate::ldap::password::{keeper, Keeper};
    if !is_directorys_session(state, user).await? {
        return require_direct_sign_in(state, user).await;
    }
    if !matches!(keeper(state, user.user_id).await?, Keeper::Here) {
        return Ok(());
    }
    // A direct sign-in is not open to them: say what is.
    let refused = |e: ApiError| match e.status() {
        StatusCode::FORBIDDEN => ApiError::new(
            StatusCode::FORBIDDEN,
            "you signed in through your organization's directory, and this account is not its \
             alone; reset the password by email or ask an administrator",
        ),
        _ => e,
    };
    let own = require_own_second_factor(state, user).await;
    own.map_err(refused)
}

/// Whether the user signed in with the password of the directory their
/// account comes from, in the organization of that directory.
async fn is_directorys_session(
    state: &HekatekeyState,
    user: &CurrentUser,
) -> Result<bool, ApiError> {
    let by_directory = state
        .provider
        .oidc
        .session_authentication(user.session_id)
        .await
        .map_err(|e| crate::internal_error("reading the session's authentication", e))?
        .is_some_and(|authentication| is_by_directory(&authentication.amr));
    if !by_directory {
        return Ok(false);
    }
    let link = crate::ldap::password::link_of(state, user.user_id)
        .await
        .map_err(|e| crate::internal_error("reading the account's directory", e))?;
    Ok(link.is_some_and(|link| link.org_id == user.org_id))
}

/// The role a member with `role` acts with in `session_id`: an impersonated
/// session always acts as a plain member, and an owner whom an identity
/// provider vouched for acts as an admin, who chose the provider.
pub(crate) async fn acting_role(
    state: &HekatekeyState,
    role: Role,
    session_id: Uuid,
) -> Result<Role, ApiError> {
    if is_impersonated_session(state, session_id).await? {
        return Ok(Role::Member);
    }
    if role == Role::Owner && is_federated_session(state, session_id).await? {
        return Ok(Role::Admin);
    }
    Ok(role)
}

/// Whether the user operates the whole deployment in this session. Never in a
/// federated or impersonated one.
pub(crate) async fn is_operator(
    state: &HekatekeyState,
    user_id: Uuid,
    session_id: Uuid,
) -> Result<bool, ApiError> {
    let operator = state
        .storage
        .admin
        .is_platform_admin(user_id)
        .await
        .map_err(|e| crate::internal_error("checking platform operator", e))?;
    Ok(operator
        && !is_impersonated_session(state, session_id).await?
        && !is_federated_session(state, session_id).await?)
}

/// The protocol a [`binding_cookie`] belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FederatedFlow {
    /// The answer is a top-level `GET`, which carries `SameSite=Lax` cookies.
    Oidc,
    /// The same, for a provider that answers as SAML's do (Apple).
    OidcPost,
    /// The answer is a cross-site `POST`, which carries only `SameSite=None`
    /// cookies.
    Saml,
}

/// `__Host-` keeps a sibling subdomain from planting the cookie; browsers
/// accept the prefix only with `Secure`.
fn binding_name(flow: FederatedFlow, request: &str, secure: bool) -> String {
    let prefix = if secure { "__Host-" } else { "" };
    let digest: String = Sha256::digest(request.as_bytes())[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    match flow {
        FederatedFlow::Oidc | FederatedFlow::OidcPost => format!("{prefix}hekatekey_oidc_{digest}"),
        FederatedFlow::Saml => format!("{prefix}hekatekey_saml_{digest}"),
    }
}

fn set_cookie(flow: FederatedFlow, request: &str, max_age: i64, secure: bool) -> HeaderValue {
    // Browsers accept `SameSite=None` only with `Secure`. Without it (plain
    // HTTP, development only) the attribute is left out, and the browser's
    // default applies.
    let attributes = match (flow, secure) {
        (FederatedFlow::Oidc, true) => "; SameSite=Lax; Secure",
        (FederatedFlow::Oidc, false) => "; SameSite=Lax",
        (FederatedFlow::Saml | FederatedFlow::OidcPost, true) => "; SameSite=None; Secure",
        (FederatedFlow::Saml | FederatedFlow::OidcPost, false) => "",
    };
    HeaderValue::from_str(&format!(
        "{}=1; Path=/; HttpOnly; Max-Age={max_age}{attributes}",
        binding_name(flow, request, secure)
    ))
    .expect("cookie is ASCII")
}

/// `Set-Cookie` binding `request` (the `state` or `AuthnRequest` id) to this
/// browser for `ttl`.
pub(crate) fn binding_cookie(
    flow: FederatedFlow,
    request: &str,
    ttl: chrono::Duration,
    secure: bool,
) -> HeaderValue {
    set_cookie(flow, request, ttl.num_seconds().max(0), secure)
}

/// `Set-Cookie` removing the binding of an answered `request`.
pub(crate) fn clear_binding_cookie(
    flow: FederatedFlow,
    request: &str,
    secure: bool,
) -> HeaderValue {
    set_cookie(flow, request, 0, secure)
}

/// Whether this browser started `request`.
pub(crate) fn started_here(
    headers: &HeaderMap,
    flow: FederatedFlow,
    request: &str,
    secure: bool,
) -> bool {
    cookie_value(headers, &binding_name(flow, request, secure)) == Some("1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;

    fn sent_back(cookie: &HeaderValue) -> HeaderMap {
        let pair = cookie.to_str().unwrap().split(';').next().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(pair).unwrap());
        headers
    }

    #[test]
    fn a_request_is_answered_only_in_the_browser_that_started_it() {
        for flow in [FederatedFlow::Oidc, FederatedFlow::Saml] {
            let cookie = binding_cookie(flow, "request-1", chrono::Duration::minutes(10), true);
            let headers = sent_back(&cookie);
            assert!(started_here(&headers, flow, "request-1", true));
            assert!(!started_here(&headers, flow, "request-2", true));
            assert!(!started_here(&HeaderMap::new(), flow, "request-1", true));
        }
    }

    #[test]
    fn a_binding_belongs_to_one_protocol() {
        let cookie = binding_cookie(
            FederatedFlow::Oidc,
            "request-1",
            chrono::Duration::minutes(10),
            true,
        );
        assert!(!started_here(
            &sent_back(&cookie),
            FederatedFlow::Saml,
            "request-1",
            true
        ));
    }

    #[test]
    fn only_the_binding_of_a_post_crosses_sites_and_only_when_secure() {
        let ttl = chrono::Duration::minutes(10);
        let text = |flow, secure| {
            binding_cookie(flow, "r", ttl, secure)
                .to_str()
                .unwrap()
                .to_string()
        };
        for flow in [FederatedFlow::Saml, FederatedFlow::OidcPost] {
            assert!(text(flow, true).ends_with("SameSite=None; Secure"));
            assert!(!text(flow, false).contains("SameSite"));
        }
        assert!(text(FederatedFlow::Oidc, true).ends_with("SameSite=Lax; Secure"));
        assert!(text(FederatedFlow::Oidc, false).contains("HttpOnly; Max-Age=600"));
        assert!(text(FederatedFlow::Oidc, true).starts_with("__Host-"));
        assert!(!text(FederatedFlow::Oidc, false).starts_with("__Host-"));
    }

    #[test]
    fn federated_sessions_are_known_by_their_methods() {
        assert!(is_federated(&["fed".to_string(), "saml".to_string()]));
        assert!(!is_federated(&["pwd".to_string(), "otp".to_string()]));
        assert!(!is_federated(&[]));
        assert!(is_impersonated(&["imp".to_string()]));
        assert!(!is_impersonated(&["fed".to_string()]));
        assert!(is_restricted(&["fed".to_string()]));
        assert!(is_restricted(&["imp".to_string()]));
        assert!(!is_restricted(&["pwd".to_string(), "otp".to_string()]));
    }
}
