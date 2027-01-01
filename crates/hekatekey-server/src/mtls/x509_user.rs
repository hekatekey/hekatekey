//! X.509 user certificate authentication (`auth-x509-client-username-form` and
//! `direct-grant-auth-x509-username`).
//!
//! Shared between the hosted browser login flow and the realm direct-grant
//! token endpoint so both enforce the exact same security invariants:
//!
//! - Certificate MUST come from a verified TLS handshake or a `trustedProxies`
//!   forwarded header while `mtls.enabled` is true.
//! - Chain validation against configured trust anchors, validity window,
//!   Key Usage, Extended Key Usage, and Certificate Policies are enforced
//!   before any user lookup.
//! - User lookup is strictly scoped to active members of the target
//!   organization/realm (zero cross-realm account confusion; ambiguous custom
//!   attribute matches fail closed).
//! - Disabled accounts, locked-out accounts, and suspended organizations are
//!   refused, and every success or failure emits a structured audit event with
//!   certificate thumbprint and subject/issuer metadata.

use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::mtls::{
    ClientCertificate, X509AuthError, X509UserAuthConfig, X509UserMapper,
};
use hekatekey_identity::org_store::User;
use hekatekey_identity::role::MemberStatus;
use hekatekey_identity::scim::precis::user_name_key;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::evidence::Evidence;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::sign_in_name;
use crate::{ApiError, HekatekeyState};

/// Outcome of verifying a presented X.509 client certificate for a realm user.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedX509User {
    pub user: User,
    pub extracted_identity: String,
    pub cert_thumbprint: String,
    pub subject_dn: String,
    pub issuer_dn: String,
    pub serial_hex: String,
    pub evidence: Evidence,
}

/// Why X.509 user certificate authentication failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum X509UserFailure {
    /// Deployment mTLS is disabled or no verified client certificate was presented.
    NoCertificate,
    /// Certificate failed validity window, trust-anchor chain, key usage, EKU,
    /// or certificate policy validation.
    InvalidCertificate,
    /// Certificate lacked the configured identity field or did not match the regex.
    IdentityExtractionFailed,
    /// No unique active member in the target realm matched the extracted identity.
    UserNotFound,
    /// The matched user is disabled, locked out, or their organization is suspended.
    AccountBlocked,
}

impl X509UserFailure {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::NoCertificate => "no_certificate",
            Self::InvalidCertificate => "invalid_certificate",
            Self::IdentityExtractionFailed => "identity_extraction_failed",
            Self::UserNotFound => "user_not_found",
            Self::AccountBlocked => "account_blocked",
        }
    }

    pub(crate) fn i18n_key(self) -> &'static str {
        match self {
            Self::NoCertificate => "x509.error.no_certificate",
            Self::InvalidCertificate => "x509.error.invalid_certificate",
            Self::IdentityExtractionFailed | Self::UserNotFound => "x509.error.user_not_found",
            Self::AccountBlocked => "login.error.account",
        }
    }
}

/// RFC 8176 AMR values for an X.509 client certificate authentication (with
/// optional second factor). Never emits `"pwd"`.
pub(crate) fn amr_for_x509(second_factor: Option<&str>) -> Vec<String> {
    let mut amr = vec!["x509".to_string(), "hwk".to_string()];
    match second_factor {
        Some("totp" | "otp" | "email_otp" | "sms_otp" | "whatsapp_otp" | "telegram_otp") => {
            amr.push("otp".to_string());
            amr.push("mfa".to_string());
        }
        Some(_) => {
            amr.push("mfa".to_string());
        }
        None => {}
    }
    amr
}

/// Authenticate a realm member in `org_id` from a verified [`ClientCertificate`].
///
/// If `expected_username` is provided (e.g. a direct-grant request supplying
/// `username` alongside the client certificate), the resolved user must also
/// match `expected_username` within `org_id`.
pub(crate) async fn verify_user_certificate(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    org_id: Uuid,
    certificate: Option<&ClientCertificate>,
    config: &X509UserAuthConfig,
    expected_username: Option<&str>,
    client_id: Option<&str>,
) -> Result<Result<VerifiedX509User, X509UserFailure>, ApiError> {
    let settings = state.global_settings().await?;
    if !settings.tokens.mtls.enabled {
        record_failure(
            state,
            client_ctx,
            org_id,
            None,
            None,
            X509UserFailure::NoCertificate,
            client_id,
        )
        .await;
        return Ok(Err(X509UserFailure::NoCertificate));
    }
    let Some(cert) = certificate else {
        record_failure(
            state,
            client_ctx,
            org_id,
            None,
            None,
            X509UserFailure::NoCertificate,
            client_id,
        )
        .await;
        return Ok(Err(X509UserFailure::NoCertificate));
    };

    let anchors = settings
        .tokens
        .mtls
        .trust_anchors
        .union(state.client_cas.as_ref());
    let now = u64::try_from(Utc::now().timestamp()).unwrap_or_default();
    if let Err(err) = config.validate_certificate(cert, &anchors, now) {
        tracing::debug!(error = %err, org = %org_id, x5t = %cert.thumbprint(), "X.509 user certificate validation failed");
        record_failure(
            state,
            client_ctx,
            org_id,
            Some(cert),
            None,
            X509UserFailure::InvalidCertificate,
            client_id,
        )
        .await;
        return Ok(Err(X509UserFailure::InvalidCertificate));
    }

    let extracted = match config.extract_identity(cert) {
        Ok(id) => id,
        Err(err) => {
            let failure = match err {
                X509AuthError::MissingIdentitySource
                | X509AuthError::RegexNoMatch
                | X509AuthError::InvalidConfig(_) => X509UserFailure::IdentityExtractionFailed,
                _ => X509UserFailure::InvalidCertificate,
            };
            tracing::debug!(error = %err, org = %org_id, x5t = %cert.thumbprint(), "X.509 user identity extraction failed");
            record_failure(
                state,
                client_ctx,
                org_id,
                Some(cert),
                None,
                failure,
                client_id,
            )
            .await;
            return Ok(Err(failure));
        }
    };

    let Some(user) = resolve_member(state, org_id, &config.user_mapper, &extracted).await? else {
        record_failure(
            state,
            client_ctx,
            org_id,
            Some(cert),
            None,
            X509UserFailure::UserNotFound,
            client_id,
        )
        .await;
        return Ok(Err(X509UserFailure::UserNotFound));
    };

    if let Some(hint) = expected_username.map(str::trim).filter(|s| !s.is_empty()) {
        let matched_hint = sign_in_name::resolve(state, Some(org_id), hint)
            .await?
            .is_some_and(|u| u.user_id == user.user_id);
        if !matched_hint {
            record_failure(
                state,
                client_ctx,
                org_id,
                Some(cert),
                Some(user.user_id),
                X509UserFailure::UserNotFound,
                client_id,
            )
            .await;
            return Ok(Err(X509UserFailure::UserNotFound));
        }
    }

    // Enforce active membership in the target realm (zero cross-realm confusion).
    let active_member = match state.orgs.get_membership(org_id, user.user_id).await {
        Ok(m) => m.status == MemberStatus::Active,
        Err(Error::NotFound { .. }) => false,
        Err(e) => return Err(crate::internal_error("reading membership for X.509", e)),
    };
    if !active_member {
        record_failure(
            state,
            client_ctx,
            org_id,
            Some(cert),
            Some(user.user_id),
            X509UserFailure::UserNotFound,
            client_id,
        )
        .await;
        return Ok(Err(X509UserFailure::UserNotFound));
    }

    if crate::auth::admin_routes::user_disabled(state, user.user_id).await?
        || login_hardening::is_account_locked(state, user.user_id, Some(org_id)).await?
    {
        record_failure(
            state,
            client_ctx,
            org_id,
            Some(cert),
            Some(user.user_id),
            X509UserFailure::AccountBlocked,
            client_id,
        )
        .await;
        return Ok(Err(X509UserFailure::AccountBlocked));
    }

    let eligible =
        crate::oauth::authorize::eligible_organizations(state, user.user_id, Some(org_id)).await?;
    if eligible.is_empty() {
        record_failure(
            state,
            client_ctx,
            org_id,
            Some(cert),
            Some(user.user_id),
            X509UserFailure::AccountBlocked,
            client_id,
        )
        .await;
        return Ok(Err(X509UserFailure::AccountBlocked));
    }

    let evidence = Evidence::of(state, user.user_id).await?;
    Ok(Ok(VerifiedX509User {
        user,
        extracted_identity: extracted,
        cert_thumbprint: cert.thumbprint().to_string(),
        subject_dn: cert.subject().to_string(),
        issuer_dn: cert.issuer().to_string(),
        serial_hex: cert.serial_number_hex(),
        evidence,
    }))
}

/// Record a successful X.509 user certificate authentication in the audit log.
pub(crate) async fn record_success(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    org_id: Uuid,
    verified: &VerifiedX509User,
    client_id: Option<&str>,
) {
    let meta = crate::oauth::interaction::X509AuditMeta {
        cert_thumbprint: verified.cert_thumbprint.clone(),
        subject_dn: verified.subject_dn.clone(),
        issuer_dn: verified.issuer_dn.clone(),
        serial_hex: verified.serial_hex.clone(),
    };
    record_success_meta(
        state,
        client_ctx,
        org_id,
        verified.user.user_id,
        &meta,
        client_id,
    )
    .await;
}

/// Record a successful X.509 user certificate authentication from stored
/// certificate metadata once the full login (including any second factor) has
/// completed.
pub(crate) async fn record_success_meta(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    org_id: Uuid,
    user_id: Uuid,
    x509: &crate::oauth::interaction::X509AuditMeta,
    client_id: Option<&str>,
) {
    let mut meta = json!({
        "method": "x509",
        "x5t#S256": x509.cert_thumbprint,
        "subject": x509.subject_dn,
        "issuer": x509.issuer_dn,
        "serial": x509.serial_hex,
    });
    if let Some(cid) = client_id {
        meta["clientId"] = json!(cid);
    }
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::LoginSucceeded)
            .org(org_id)
            .actor_user(user_id)
            .metadata(meta),
    )
    .await;
}

async fn record_failure(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    org_id: Uuid,
    cert: Option<&ClientCertificate>,
    target_user: Option<Uuid>,
    failure: X509UserFailure,
    client_id: Option<&str>,
) {
    let mut meta = json!({
        "method": "x509",
        "reason": failure.reason(),
    });
    if let Some(c) = cert {
        meta["x5t#S256"] = json!(c.thumbprint());
        meta["subject"] = json!(c.subject().to_string());
        meta["issuer"] = json!(c.issuer().to_string());
    }
    if let Some(cid) = client_id {
        meta["clientId"] = json!(cid);
    }
    let mut event = client_ctx
        .event(AuditEventType::LoginFailed)
        .org(org_id)
        .metadata(meta);
    if let Some(uid) = target_user {
        event = event.target_user(uid);
    }
    login_hardening::record(state, event).await;
}

async fn resolve_member(
    state: &HekatekeyState,
    org_id: Uuid,
    mapper: &X509UserMapper,
    extracted: &str,
) -> Result<Option<User>, ApiError> {
    match mapper {
        X509UserMapper::UsernameOrEmail => {
            sign_in_name::resolve(state, Some(org_id), extracted).await
        }
        X509UserMapper::Email => {
            let lower = extracted.trim().to_lowercase();
            match state.orgs.get_user_by_email(&lower).await {
                Ok(user) => Ok(Some(user)),
                Err(Error::NotFound { .. }) => Ok(None),
                Err(e) => Err(crate::internal_error("looking up user by email", e)),
            }
        }
        X509UserMapper::Username => {
            let Some(key) = user_name_key(extracted.trim()) else {
                return Ok(None);
            };
            let Some(user_id) = state
                .storage
                .scim
                .member_named(org_id, &key, false)
                .await
                .map_err(|e| crate::internal_error("looking up user by username", e))?
            else {
                return Ok(None);
            };
            match state.orgs.get_user(user_id).await {
                Ok(user) => Ok(Some(user)),
                Err(Error::NotFound { .. }) => Ok(None),
                Err(e) => Err(crate::internal_error("loading user", e)),
            }
        }
        X509UserMapper::CustomAttribute(attr_name) => {
            let Some(keycloak) = state.storage.keycloak.as_deref() else {
                return Ok(None);
            };
            let members = state
                .orgs
                .list_members(org_id)
                .await
                .map_err(|e| crate::internal_error("listing realm members for X.509", e))?;
            let active_ids: Vec<Uuid> = members
                .into_iter()
                .filter(|m| m.status == MemberStatus::Active)
                .map(|m| m.user_id)
                .collect();
            let mut matched_user_id: Option<Uuid> = None;
            for chunk in active_ids.chunks(200) {
                let attrs_map = keycloak
                    .user_attributes(org_id, chunk)
                    .await
                    .map_err(|e| crate::internal_error("reading user attributes for X.509", e))?;
                for (uid, doc) in attrs_map {
                    if attribute_matches(&doc, attr_name, extracted) {
                        if matched_user_id.is_some() {
                            // Fail closed on ambiguous custom-attribute matches.
                            tracing::warn!(
                                org = %org_id,
                                attribute = %attr_name,
                                "ambiguous X.509 custom attribute match; refusing login"
                            );
                            return Ok(None);
                        }
                        matched_user_id = Some(uid);
                    }
                }
            }
            let Some(uid) = matched_user_id else {
                return Ok(None);
            };
            match state.orgs.get_user(uid).await {
                Ok(user) => Ok(Some(user)),
                Err(Error::NotFound { .. }) => Ok(None),
                Err(e) => Err(crate::internal_error("loading user", e)),
            }
        }
    }
}

fn attribute_matches(doc: &Value, attr_name: &str, expected: &str) -> bool {
    let Some(val) = doc.get(attr_name) else {
        return false;
    };
    match val {
        Value::String(s) => s == expected,
        Value::Array(items) => items
            .iter()
            .any(|item| item.as_str().is_some_and(|s| s == expected)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amr_for_x509_never_forges_pwd() {
        let single = amr_for_x509(None);
        assert_eq!(single, vec!["x509", "hwk"]);
        assert!(!single.iter().any(|m| m == "pwd"));

        let with_webauthn = amr_for_x509(Some("webauthn"));
        assert_eq!(with_webauthn, vec!["x509", "hwk", "mfa"]);
        assert!(!with_webauthn.iter().any(|m| m == "pwd"));

        let with_totp = amr_for_x509(Some("totp"));
        assert_eq!(with_totp, vec!["x509", "hwk", "otp", "mfa"]);
        assert!(!with_totp.iter().any(|m| m == "pwd"));
    }
}
