use super::*;

// ── what the server supports ─────────────────────────────────────────────

/// What this deployment supports, against which metadata is validated.
/// Built by the server from what is implemented and configured.
#[derive(Clone, Debug)]
pub struct RegistrationPolicy {
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub auth_methods: Vec<TokenEndpointAuthMethod>,
    /// For `private_key_jwt` / `client_secret_jwt`.
    pub auth_signing_algs: Vec<JwsAlgorithm>,
    /// For `id_token_signed_response_alg` and `userinfo_signed_response_alg`.
    pub id_token_algs: Vec<String>,
    pub request_object_algs: Vec<JwsAlgorithm>,
    pub subject_types: Vec<SubjectType>,
    /// Scope names a client may register; others are dropped (RFC 7591
    /// §2: the server may substitute) and the kept set is echoed.
    pub known_scopes: Vec<String>,
    /// RFC 7591 §5 / OpenID Connect Registration §9.1 (SHOULD): `logo_uri`,
    /// `client_uri`, `policy_uri` and `tos_uri` must be on the host of a
    /// registered redirect URI.
    pub display_uris_on_redirect_host: bool,
    /// RFC 7591 §5: public clients (`none`) may register.
    pub allow_public_clients: bool,
    /// CIBA Core §4: `push` may be registered as the
    /// `backchannel_token_delivery_mode` (FAPI-CIBA §5.2.2 allows only
    /// `poll` and `ping`).
    pub allow_backchannel_push: bool,
    /// Keycloak's realm CIBA policy names the delivery mode when the client
    /// attribute is blank. Dynamic registration still requires the mode.
    pub realm_supplies_ciba_delivery_mode: bool,
}

impl Default for RegistrationPolicy {
    fn default() -> Self {
        RegistrationPolicy {
            grant_types: vec![
                GRANT_AUTHORIZATION_CODE.to_string(),
                GRANT_REFRESH_TOKEN.to_string(),
                GRANT_CLIENT_CREDENTIALS.to_string(),
                GRANT_JWT_BEARER.to_string(),
            ],
            response_types: vec!["code".to_string()],
            auth_methods: TokenEndpointAuthMethod::ALL.to_vec(),
            auth_signing_algs: JwsAlgorithm::ALL.to_vec(),
            id_token_algs: vec!["RS256".to_string(), "ES256".to_string()],
            request_object_algs: JwsAlgorithm::ALL.to_vec(),
            subject_types: vec![SubjectType::Public, SubjectType::Pairwise],
            known_scopes: Vec::new(),
            display_uris_on_redirect_host: true,
            allow_public_clients: true,
            allow_backchannel_push: true,
            realm_supplies_ciba_delivery_mode: false,
        }
    }
}

// ── URI rules ────────────────────────────────────────────────────────────

/// The host of an `http` loopback redirect: `localhost`, `127.0.0.1` (or
/// anything in 127/8) or `[::1]`.
pub(super) fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Whether `url` is an http URL naming a loopback IP literal (not
/// `localhost`) — the only redirects whose port may vary at request time
/// (RFC 8252 §7.3).
pub(super) fn is_loopback_ip_literal(url: &url::Url) -> bool {
    url.scheme() == "http"
        && match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        }
}

/// Schemes never accepted anywhere a URI is registered.
pub(super) const FORBIDDEN_SCHEMES: [&str; 5] = ["javascript", "data", "vbscript", "file", "about"];

/// OIDC and Keycloak response parameter names. A redirect URI that already
/// carries one duplicates it when this server appends the response (HTTP
/// parameter pollution, CVE-2026-9689). Keycloak 26.8.4 refuses these.
/// `allow.oidc.params.in.redirect.uris` does not turn the check off: that
/// opt-out is deprecated and removed in Keycloak 27.
const OIDC_RESPONSE_PARAMS: &[&str] = &[
    "code",
    "id_token",
    "access_token",
    "token_type",
    "expires_in",
    "state",
    "iss",
    "error",
    "error_description",
    "session_state",
    "response",
    "kc_action",
    "kc_action_status",
];

fn component_carries_oidc_response_param(raw: &str) -> bool {
    // Parse as a query so percent-decoding matches Keycloak's
    // `UriUtils.decodeQueryString` (one decode, names compared ignoring case).
    let probe = format!("https://redirect.invalid/?{raw}");
    url::Url::parse(&probe).is_ok_and(|url| {
        url.query_pairs().any(|(name, _)| {
            OIDC_RESPONSE_PARAMS
                .iter()
                .any(|param| name.eq_ignore_ascii_case(param))
        })
    })
}

/// Whether `raw` already has an OIDC response parameter in its query or its
/// fragment. A value this server cannot parse is left to the other checks.
pub fn redirect_uri_carries_oidc_response_param(raw: &str) -> bool {
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    url.query()
        .is_some_and(component_carries_oidc_response_param)
        || url
            .fragment()
            .is_some_and(component_carries_oidc_response_param)
}

/// An absolute URL without a fragment.
pub(super) fn parse_absolute(raw: &str) -> Option<url::Url> {
    if raw.contains('#') || raw.trim() != raw || raw.is_empty() {
        return None;
    }
    // `scheme:///path` has an empty authority; the URL parser would
    // quietly take the first path segment as the host.
    if raw
        .split_once("://")
        .is_some_and(|(_, rest)| rest.starts_with('/'))
    {
        return None;
    }
    let url = url::Url::parse(raw).ok()?;
    (!FORBIDDEN_SCHEMES.contains(&url.scheme())).then_some(url)
}

/// Validate one redirect URI for `application_type` (RFC 6749 §3.1.2,
/// RFC 7591 §5, OpenID Connect Registration §2, RFC 8252 §7):
///
/// - absolute, no fragment, not a script/data/file scheme;
/// - `web`: `https`, or `http` on a loopback host;
/// - `native`: a private-use scheme containing a period (reverse domain
///   name, RFC 8252 §8.4), or `http` on a loopback host. Native apps with a
///   claimed `https` redirect register as `web` public clients.
pub fn validate_redirect_uri(raw: &str, app: ApplicationType) -> Result<(), String> {
    let url = parse_absolute(raw)
        .ok_or_else(|| format!("{raw:?} must be an absolute URI without a fragment"))?;
    let scheme = url.scheme();
    let ok = match app {
        ApplicationType::Web => {
            (scheme == "https" && url.host().is_some())
                || (scheme == "http" && is_loopback_host(&url))
        }
        ApplicationType::Native => {
            (scheme == "http" && is_loopback_host(&url))
                || (scheme != "http" && scheme != "https" && scheme.contains('.'))
        }
    };
    if ok && redirect_uri_carries_oidc_response_param(raw) {
        Err(format!(
            "{raw:?} must not contain an OIDC response parameter in the query or the fragment"
        ))
    } else if ok {
        Ok(())
    } else if app == ApplicationType::Web {
        Err(format!(
            "{raw:?}: a web client's redirect URI must use https (http only on a loopback host)"
        ))
    } else {
        Err(format!(
            "{raw:?}: a native client's redirect URI must use a reverse-domain private-use scheme \
             or http on a loopback host"
        ))
    }
}

/// An absolute `https` URL without a fragment (`jwks_uri`,
/// `sector_identifier_uri`, `request_uris`, `initiate_login_uri`).
pub fn is_https_url(raw: &str) -> bool {
    parse_absolute(raw).is_some_and(|url| url.scheme() == "https" && url.host().is_some())
}

/// An absolute `https` URL, or `http` on a loopback host, without a
/// fragment (display URIs and logout endpoints).
pub(super) fn is_web_url(raw: &str) -> bool {
    parse_absolute(raw).is_some_and(|url| {
        (url.scheme() == "https" && url.host().is_some())
            || (url.scheme() == "http" && is_loopback_host(&url))
    })
}

pub(super) fn host_of(raw: &str) -> Option<String> {
    url::Url::parse(raw)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
}

// ── validation ───────────────────────────────────────────────────────────

/// RFC 8705 client metadata:
///
/// - `tls_client_auth` needs exactly one of `tls_client_auth_subject_dn`,
///   `tls_client_auth_san_dns`, `_san_uri`, `_san_ip`, `_san_email`
///   (§2.1.2), each well-formed (a DN in RFC 4514 form, a DNS name, an
///   absolute URI, an IP address, an email address); no other method may
///   register them (they would mean nothing).
/// - `self_signed_tls_client_auth` needs `jwks` or `jwks_uri` (§2.2.2);
///   inline keys must carry the client's certificate in `x5c`.
pub(super) fn validate_mtls_metadata(
    metadata: &ClientMetadata,
    method: TokenEndpointAuthMethod,
) -> Result<(), RegistrationError> {
    let subjects = metadata.tls_client_auth_values();
    let allow_regex = metadata.tls_client_auth_subject_dn_regex.unwrap_or(false);
    if method == TokenEndpointAuthMethod::TlsClientAuth {
        let [(name, value)] = subjects.as_slice() else {
            return Err(RegistrationError::metadata(
                "tls_client_auth needs exactly one of tls_client_auth_subject_dn, \
                 tls_client_auth_san_dns, tls_client_auth_san_uri, tls_client_auth_san_ip \
                 and tls_client_auth_san_email",
            ));
        };
        if allow_regex {
            if *name != "tls_client_auth_subject_dn" {
                return Err(RegistrationError::metadata(
                    "tls_client_auth_subject_dn_regex requires tls_client_auth_subject_dn",
                ));
            }
            crate::mtls::ClientX509Policy {
                subject_dn: (*value).to_string(),
                allow_regex: true,
                issuer_dn: metadata.tls_client_auth_issuer_dn.clone(),
            }
            .validate()
            .map_err(RegistrationError::metadata)?;
        } else {
            crate::mtls::TlsClientAuthSubject::parse(name, value)
                .map_err(RegistrationError::metadata)?;
            if let Some(issuer_dn) = metadata.tls_client_auth_issuer_dn.as_deref() {
                let parsed =
                    crate::mtls::DistinguishedName::parse(issuer_dn.trim()).map_err(|e| {
                        RegistrationError::metadata(format!("tls_client_auth_issuer_dn: {e}"))
                    })?;
                if parsed.is_empty() {
                    return Err(RegistrationError::metadata(
                        "tls_client_auth_issuer_dn must name at least one attribute",
                    ));
                }
            }
        }
    } else {
        if let Some((name, _)) = subjects.first() {
            return Err(RegistrationError::metadata(format!(
                "{name} is only meaningful with token_endpoint_auth_method tls_client_auth"
            )));
        }
        if allow_regex {
            return Err(RegistrationError::metadata(
                "tls_client_auth_subject_dn_regex is only meaningful with token_endpoint_auth_method tls_client_auth",
            ));
        }
        if metadata.tls_client_auth_issuer_dn.is_some() {
            return Err(RegistrationError::metadata(
                "tls_client_auth_issuer_dn is only meaningful with token_endpoint_auth_method tls_client_auth",
            ));
        }
    }
    if method == TokenEndpointAuthMethod::SelfSignedTlsClientAuth {
        if metadata.jwks.is_none() && metadata.jwks_uri.is_none() {
            return Err(RegistrationError::metadata(
                "self_signed_tls_client_auth needs jwks or jwks_uri with the client's certificates",
            ));
        }
        if let Some(jwks) = &metadata.jwks {
            let keys = parse_public_jwk_set(jwks)
                .map_err(|e| RegistrationError::metadata(format!("jwks: {e}")))?;
            let certificates = crate::mtls::registered_certificates(&keys);
            if certificates.is_empty() {
                return Err(RegistrationError::metadata(
                    "self_signed_tls_client_auth: no key in jwks carries its certificate in x5c",
                ));
            }
            for der in certificates {
                crate::mtls::ClientCertificate::parse(vec![der]).map_err(|e| {
                    RegistrationError::metadata(format!("jwks: an x5c certificate: {e}"))
                })?;
            }
        }
    }
    Ok(())
}

/// CIBA Core §4 and RFC 9396 §10 client metadata:
///
/// - a client registered for the CIBA grant must name its
///   `backchannel_token_delivery_mode`, unless the policy lets the realm
///   supply it; a `poll` or `ping` client must hold
///   the CIBA grant; `ping` and `push` need an `https`
///   `backchannel_client_notification_endpoint`;
/// - CIBA needs client authentication: a public client cannot use it;
/// - `backchannel_authentication_request_signing_alg` is an asymmetric
///   algorithm (§7.1.1: never `none` or an HMAC) the policy accepts for
///   request objects;
/// - `push` only where the policy allows it (not under FAPI-CIBA);
/// - `backchannel_user_code_parameter: true` is refused (user codes are
///   not supported, and `backchannel_user_code_parameter_supported` is
///   false);
/// - a pairwise `poll`/`ping` client without redirect URIs or a
///   `sector_identifier_uri` needs a `jwks_uri`, whose host is its sector
///   (§4);
/// - `authorization_details_types` is a list of non-empty strings.
pub(super) fn validate_grant_extension_metadata(
    metadata: &ClientMetadata,
    method: TokenEndpointAuthMethod,
    policy: &RegistrationPolicy,
) -> Result<(), RegistrationError> {
    use crate::backchannel::{DeliveryMode, GRANT_CIBA};
    let ciba_grant = metadata.grant_types().iter().any(|g| g == GRANT_CIBA);
    let mode = match metadata.backchannel_token_delivery_mode.as_deref() {
        None => None,
        Some(raw) => Some(DeliveryMode::parse(raw).ok_or_else(|| {
            RegistrationError::metadata(format!(
                "backchannel_token_delivery_mode {raw:?} must be poll, ping or push"
            ))
        })?),
    };
    if ciba_grant && mode.is_none() && !policy.realm_supplies_ciba_delivery_mode {
        return Err(RegistrationError::metadata(
            "the CIBA grant type needs backchannel_token_delivery_mode",
        ));
    }
    if ciba_grant && mode.is_none() && method == TokenEndpointAuthMethod::None {
        return Err(RegistrationError::metadata(
            "CIBA needs client authentication: a public client cannot use it",
        ));
    }
    if let Some(mode) = mode {
        if mode != DeliveryMode::Push && !ciba_grant {
            return Err(RegistrationError::metadata(format!(
                "backchannel_token_delivery_mode {} needs the {GRANT_CIBA} grant type",
                mode.as_str()
            )));
        }
        if method == TokenEndpointAuthMethod::None {
            return Err(RegistrationError::metadata(
                "CIBA needs client authentication: a public client cannot use it",
            ));
        }
        if mode == DeliveryMode::Push && !policy.allow_backchannel_push {
            return Err(RegistrationError::metadata(
                "backchannel_token_delivery_mode push is not allowed here (poll or ping)",
            ));
        }
        if mode == DeliveryMode::Push
            && (metadata.requires_dpop() || metadata.requires_certificate_bound_tokens())
        {
            return Err(RegistrationError::metadata(
                "backchannel_token_delivery_mode push cannot be combined with sender-constrained access tokens",
            ));
        }
        match (
            &metadata.backchannel_client_notification_endpoint,
            mode.notifies(),
        ) {
            (None, true) => {
                return Err(RegistrationError::metadata(format!(
                "backchannel_token_delivery_mode {} needs backchannel_client_notification_endpoint",
                mode.as_str()
            )))
            }
            (Some(endpoint), _) if !is_https_url(endpoint) => {
                return Err(RegistrationError::metadata(
                    "backchannel_client_notification_endpoint must be an https URL",
                ))
            }
            _ => {}
        }
        if metadata.subject_type() == SubjectType::Pairwise
            && mode != DeliveryMode::Push
            && metadata.redirect_uris.is_empty()
            && metadata.sector_identifier_uri.is_none()
            && metadata.jwks_uri.is_none()
        {
            return Err(RegistrationError::metadata(
                "a pairwise poll or ping CIBA client needs a jwks_uri (its host is the sector identifier)",
            ));
        }
    } else if metadata.backchannel_client_notification_endpoint.is_some()
        && !policy.realm_supplies_ciba_delivery_mode
    {
        return Err(RegistrationError::metadata(
            "backchannel_client_notification_endpoint needs backchannel_token_delivery_mode",
        ));
    }
    if let Some(alg) = &metadata.backchannel_authentication_request_signing_alg {
        let asymmetric = JwsAlgorithm::parse(alg).is_some_and(|parsed| {
            !parsed.is_symmetric() && policy.request_object_algs.contains(&parsed)
        });
        if !asymmetric {
            return Err(RegistrationError::metadata(format!(
                "backchannel_authentication_request_signing_alg {alg:?} must be an asymmetric algorithm this server accepts"
            )));
        }
    }
    if metadata.backchannel_user_code_parameter == Some(true) {
        return Err(RegistrationError::metadata(
            "backchannel_user_code_parameter is not supported by this server",
        ));
    }
    if let Some(types) = &metadata.authorization_details_types {
        if types.iter().any(|t| t.trim().is_empty() || t.len() > 256) {
            return Err(RegistrationError::metadata(
                "authorization_details_types must be non-empty strings",
            ));
        }
    }
    Ok(())
}

/// CIBA Core §4: the host a pairwise CIBA client's subjects are computed
/// for when it has neither redirect URIs nor a `sector_identifier_uri` —
/// its `jwks_uri` (poll, ping) or its notification endpoint (push).
pub fn ciba_sector_uri(metadata: &ClientMetadata) -> Option<&str> {
    use crate::backchannel::DeliveryMode;
    match metadata
        .backchannel_token_delivery_mode
        .as_deref()
        .and_then(DeliveryMode::parse)?
    {
        DeliveryMode::Push => metadata.backchannel_client_notification_endpoint.as_deref(),
        _ => metadata.jwks_uri.as_deref(),
    }
}

/// Validate `metadata` against `policy`, returning it with every default
/// the specifications prescribe filled in (so the response echoes them,
/// RFC 7591 §3.2.1):
///
/// - `token_endpoint_auth_method`: `client_secret_basic` (RFC 7591 §2);
/// - `grant_types`: `["authorization_code"]`, `response_types`:
///   `["code"]` (RFC 7591 §2, OpenID Connect Registration §2);
/// - `application_type`: `web`; `subject_type`: `public`;
///   `id_token_signed_response_alg`: `RS256` (OpenID Connect Registration
///   §2) when the policy offers it.
///
/// `redirect_uris` is never substituted. Unknown scopes are dropped (the
/// kept ones are echoed); everything else invalid is refused.
pub fn validate_metadata(
    mut metadata: ClientMetadata,
    policy: &RegistrationPolicy,
) -> Result<ClientMetadata, RegistrationError> {
    // A client never chooses its own secret, and a registration response's
    // server-assigned members are not metadata.
    let method = validate_client_auth_and_signing_alg(&mut metadata, policy)?;
    let (grant_types, response_types) =
        validate_grant_and_response_types(&mut metadata, method, policy)?;
    validate_redirect_uris(&mut metadata, &grant_types)?;
    validate_client_keys(&metadata, method, policy)?;
    validate_subject_type(&mut metadata, policy)?;
    validate_response_signing_algs(&mut metadata, &response_types, policy)?;
    validate_encryption_algs(&metadata)?;
    validate_request_objects(&metadata, policy)?;
    validate_token_and_logout_uris(&metadata)?;
    validate_localized_strings_and_profile(&mut metadata, policy)?;
    Ok(metadata)
}

fn validate_client_auth_and_signing_alg(
    metadata: &mut ClientMetadata,
    policy: &RegistrationPolicy,
) -> Result<TokenEndpointAuthMethod, RegistrationError> {
    let method_raw = metadata
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_else(|| "client_secret_basic".to_string());
    let method = TokenEndpointAuthMethod::parse(&method_raw).ok_or_else(|| {
        RegistrationError::metadata(format!(
            "token_endpoint_auth_method {method_raw:?} is not supported"
        ))
    })?;
    if !policy.auth_methods.contains(&method) {
        return Err(RegistrationError::metadata(format!(
            "token_endpoint_auth_method {method_raw:?} is not allowed here"
        )));
    }
    if method == TokenEndpointAuthMethod::None && !policy.allow_public_clients {
        return Err(RegistrationError::metadata(
            "public clients (token_endpoint_auth_method none) may not register here",
        ));
    }
    metadata.token_endpoint_auth_method = Some(method.as_str().to_string());

    if let Some(alg) = &metadata.token_endpoint_auth_signing_alg {
        if alg == "none" {
            return Err(RegistrationError::metadata(
                "token_endpoint_auth_signing_alg must not be none",
            ));
        }
        let parsed = JwsAlgorithm::parse(alg)
            .filter(|parsed| policy.auth_signing_algs.contains(parsed))
            .ok_or_else(|| {
                RegistrationError::metadata(format!(
                    "token_endpoint_auth_signing_alg {alg:?} is not supported"
                ))
            })?;
        let fits = match method {
            TokenEndpointAuthMethod::ClientSecretJwt => parsed.is_symmetric(),
            TokenEndpointAuthMethod::PrivateKeyJwt => !parsed.is_symmetric(),
            _ => true,
        };
        if !fits {
            return Err(RegistrationError::metadata(format!(
                "token_endpoint_auth_signing_alg {alg} does not fit {}",
                method.as_str()
            )));
        }
    }
    if let Some(max_exp) = metadata.token_endpoint_auth_signing_max_exp {
        if !(1..=MAX_ASSERTION_MAX_EXP_SECONDS).contains(&max_exp) {
            return Err(RegistrationError::metadata(format!(
                "token_endpoint_auth_signing_max_exp must be between 1 and {MAX_ASSERTION_MAX_EXP_SECONDS} seconds"
            )));
        }
    }
    Ok(method)
}

fn validate_grant_and_response_types(
    metadata: &mut ClientMetadata,
    method: TokenEndpointAuthMethod,
    policy: &RegistrationPolicy,
) -> Result<(Vec<String>, Vec<String>), RegistrationError> {
    let grant_types = metadata.grant_types();
    let response_types = metadata.response_types();
    for grant in &grant_types {
        if !policy.grant_types.contains(grant) {
            return Err(RegistrationError::metadata(format!(
                "grant type {grant:?} is not supported"
            )));
        }
    }
    for response_type in &response_types {
        if !policy.response_types.contains(response_type) {
            return Err(RegistrationError::metadata(format!(
                "response type {response_type:?} is not supported"
            )));
        }
    }
    let has = |grant: &str| grant_types.iter().any(|g| g == grant);
    for response_type in &response_types {
        let parts: Vec<&str> = response_type.split(' ').collect();
        if parts.contains(&"code") && !has(GRANT_AUTHORIZATION_CODE) {
            return Err(RegistrationError::metadata(
                "response type code needs the authorization_code grant type",
            ));
        }
        if (parts.contains(&"token") || parts.contains(&"id_token")) && !has(GRANT_IMPLICIT) {
            return Err(RegistrationError::metadata(format!(
                "response type {response_type:?} needs the implicit grant type"
            )));
        }
    }
    if has(GRANT_AUTHORIZATION_CODE)
        && !response_types
            .iter()
            .any(|r| r.split(' ').any(|part| part == "code"))
    {
        return Err(RegistrationError::metadata(
            "the authorization_code grant type needs the code response type",
        ));
    }
    if has(GRANT_CLIENT_CREDENTIALS) && method == TokenEndpointAuthMethod::None {
        return Err(RegistrationError::metadata(
            "a public client cannot use the client_credentials grant",
        ));
    }
    if has(GRANT_JWT_BEARER) && method == TokenEndpointAuthMethod::None {
        return Err(RegistrationError::metadata(
            "a public client cannot use the jwt-bearer grant",
        ));
    }
    metadata.grant_types = Some(grant_types.clone());
    metadata.response_types = Some(response_types.clone());
    Ok((grant_types, response_types))
}

fn validate_redirect_uris(
    metadata: &mut ClientMetadata,
    grant_types: &[String],
) -> Result<(), RegistrationError> {
    let app_raw = metadata
        .application_type
        .clone()
        .unwrap_or_else(|| "web".to_string());
    let app = ApplicationType::parse(&app_raw).ok_or_else(|| {
        RegistrationError::metadata(format!("application_type {app_raw:?} is not supported"))
    })?;
    metadata.application_type = Some(app.as_str().to_string());

    let redirect_based = grant_types
        .iter()
        .any(|grant| REDIRECT_GRANTS.contains(&grant.as_str()));
    if redirect_based && metadata.redirect_uris.is_empty() {
        return Err(RegistrationError::redirect(
            "redirect_uris is required for the authorization_code grant",
        ));
    }
    let has_implicit = grant_types.iter().any(|g| g == GRANT_IMPLICIT);
    for uri in &metadata.redirect_uris {
        validate_redirect_uri(uri, app).map_err(RegistrationError::redirect)?;
        if has_implicit && app == ApplicationType::Web {
            // OpenID Connect Registration §2: implicit web clients use https
            // and never localhost.
            let url = url::Url::parse(uri).ok();
            if url
                .as_ref()
                .is_none_or(|u| u.scheme() != "https" || is_loopback_host(u))
            {
                return Err(RegistrationError::redirect(format!(
                    "{uri:?}: an implicit web client's redirect URI must be https and not localhost"
                )));
            }
        }
    }
    for uri in metadata.post_logout_redirect_uris.iter().flatten() {
        validate_redirect_uri(uri, app)
            .map_err(|e| RegistrationError::metadata(format!("post_logout_redirect_uris: {e}")))?;
    }
    Ok(())
}

fn validate_client_keys(
    metadata: &ClientMetadata,
    method: TokenEndpointAuthMethod,
    policy: &RegistrationPolicy,
) -> Result<(), RegistrationError> {
    if metadata.jwks.is_some() && metadata.jwks_uri.is_some() {
        return Err(RegistrationError::metadata(
            "jwks and jwks_uri must not both be registered",
        ));
    }
    if let Some(jwks) = &metadata.jwks {
        parse_public_jwk_set(jwks)
            .map_err(|e| RegistrationError::metadata(format!("jwks: {e}")))?;
    }
    if let Some(uri) = &metadata.jwks_uri {
        if !is_https_url(uri) {
            return Err(RegistrationError::metadata("jwks_uri must be an https URL"));
        }
    }
    let certificate = metadata
        .jwt_credential_certificate
        .as_deref()
        .is_some_and(|pem| crate::saml::jwk_from_certificate_pem(pem).is_ok());
    let public_key = metadata
        .jwt_credential_public_key
        .as_deref()
        .is_some_and(|pem| crate::saml::jwk_from_public_key_pem(pem).is_ok());
    if method == TokenEndpointAuthMethod::PrivateKeyJwt
        && metadata.jwks.is_none()
        && metadata.jwks_uri.is_none()
        && !(certificate || public_key)
    {
        let why = if metadata.jwt_credential_certificate.is_some()
            && metadata.jwt_credential_public_key.is_some()
        {
            "jwt.credential.certificate and jwt.credential.public.key must not both be set"
        } else if metadata.jwt_credential_certificate.is_some() {
            "jwt.credential.certificate is not an RSA or P-256 X.509 certificate"
        } else if metadata.jwt_credential_public_key.is_some() {
            "jwt.credential.public.key is not an RSA or P-256 SubjectPublicKeyInfo"
        } else {
            "private_key_jwt needs jwks, jwks_uri, jwt.credential.certificate, \
             or jwt.credential.public.key"
        };
        return Err(RegistrationError::metadata(why));
    }
    if method == TokenEndpointAuthMethod::PrivateKeyJwt
        && metadata.jwks.is_none()
        && metadata.jwks_uri.is_none()
        && metadata.jwt_credential_certificate.is_some()
        && metadata.jwt_credential_public_key.is_some()
    {
        return Err(RegistrationError::metadata(
            "jwt.credential.certificate and jwt.credential.public.key must not both be set",
        ));
    }
    validate_mtls_metadata(metadata, method)?;
    validate_grant_extension_metadata(metadata, method, policy)
}

fn validate_subject_type(
    metadata: &mut ClientMetadata,
    policy: &RegistrationPolicy,
) -> Result<(), RegistrationError> {
    let subject_raw = metadata
        .subject_type
        .clone()
        .unwrap_or_else(|| "public".to_string());
    let subject = SubjectType::parse(&subject_raw)
        .filter(|s| policy.subject_types.contains(s))
        .ok_or_else(|| {
            RegistrationError::metadata(format!("subject_type {subject_raw:?} is not supported"))
        })?;
    metadata.subject_type = Some(subject.as_str().to_string());

    if let Some(uri) = &metadata.sector_identifier_uri {
        if !is_https_url(uri) {
            return Err(RegistrationError::metadata(
                "sector_identifier_uri must be an https URL",
            ));
        }
    } else if subject == SubjectType::Pairwise {
        let mut hosts: Vec<String> = metadata
            .redirect_uris
            .iter()
            .filter_map(|uri| host_of(uri))
            .collect();
        hosts.sort();
        hosts.dedup();
        if hosts.len() > 1 {
            return Err(RegistrationError::metadata(
                "a pairwise client whose redirect URIs span several hosts needs a \
                 sector_identifier_uri",
            ));
        }
    }
    Ok(())
}

fn validate_response_signing_algs(
    metadata: &mut ClientMetadata,
    response_types: &[String],
    policy: &RegistrationPolicy,
) -> Result<(), RegistrationError> {
    let signing_alg = |name: &str, value: &Option<String>| -> Result<(), RegistrationError> {
        match value {
            Some(alg) if !policy.id_token_algs.contains(alg) => Err(RegistrationError::metadata(
                format!("{name} {alg:?} is not supported"),
            )),
            _ => Ok(()),
        }
    };
    match &metadata.id_token_signed_response_alg {
        // OpenID Connect Registration §2 names RS256 as the default; this
        // server deliberately registers the policy's first algorithm instead
        // (the deployment's response default, ML-DSA-65 unless changed), and
        // echoes it so the client knows what it will receive. RS256, ES256
        // and PS256 are not in that policy.
        None => {
            if let Some(first) = policy.id_token_algs.first() {
                metadata.id_token_signed_response_alg = Some(first.clone());
            }
        }
        Some(alg) if alg == "none" => {
            let front_channel_id_token = response_types
                .iter()
                .any(|r| r.split(' ').any(|part| part == "id_token"));
            if front_channel_id_token || !policy.id_token_algs.iter().any(|a| a == "none") {
                return Err(RegistrationError::metadata(
                    "id_token_signed_response_alg none is not allowed",
                ));
            }
        }
        other => signing_alg("id_token_signed_response_alg", other)?,
    }
    if metadata.access_token_signed_response_alg.as_deref() == Some("none") {
        return Err(RegistrationError::metadata(
            "access_token_signed_response_alg must not be none",
        ));
    }
    signing_alg(
        "access_token_signed_response_alg",
        &metadata.access_token_signed_response_alg,
    )?;
    signing_alg(
        "userinfo_signed_response_alg",
        &metadata.userinfo_signed_response_alg,
    )?;
    if metadata.authorization_signed_response_alg.as_deref() == Some("none") {
        return Err(RegistrationError::metadata(
            "authorization_signed_response_alg must not be none (JARM §3)",
        ));
    }
    signing_alg(
        "authorization_signed_response_alg",
        &metadata.authorization_signed_response_alg,
    )?;
    signing_alg(
        "introspection_signed_response_alg",
        &metadata.introspection_signed_response_alg,
    )?;
    for mode in metadata.response_modes.iter().flatten() {
        if !RESPONSE_MODES.contains(&mode.as_str()) {
            return Err(RegistrationError::metadata(format!(
                "response_modes: {mode:?} is not supported"
            )));
        }
    }
    Ok(())
}

fn validate_encryption_algs(metadata: &ClientMetadata) -> Result<(), RegistrationError> {
    for (alg_name, alg, enc_name, enc) in [
        (
            "id_token_encrypted_response_alg",
            &metadata.id_token_encrypted_response_alg,
            "id_token_encrypted_response_enc",
            &metadata.id_token_encrypted_response_enc,
        ),
        (
            "userinfo_encrypted_response_alg",
            &metadata.userinfo_encrypted_response_alg,
            "userinfo_encrypted_response_enc",
            &metadata.userinfo_encrypted_response_enc,
        ),
        (
            "request_object_encryption_alg",
            &metadata.request_object_encryption_alg,
            "request_object_encryption_enc",
            &metadata.request_object_encryption_enc,
        ),
        (
            "authorization_encrypted_response_alg",
            &metadata.authorization_encrypted_response_alg,
            "authorization_encrypted_response_enc",
            &metadata.authorization_encrypted_response_enc,
        ),
        (
            "introspection_encrypted_response_alg",
            &metadata.introspection_encrypted_response_alg,
            "introspection_encrypted_response_enc",
            &metadata.introspection_encrypted_response_enc,
        ),
    ] {
        if enc.is_some() && alg.is_none() {
            return Err(RegistrationError::metadata(format!(
                "{enc_name} requires {alg_name}"
            )));
        }
        if alg.is_some() {
            return Err(RegistrationError::metadata(format!(
                "{alg_name}: encryption is not supported by this server"
            )));
        }
    }
    Ok(())
}

fn validate_request_objects(
    metadata: &ClientMetadata,
    policy: &RegistrationPolicy,
) -> Result<(), RegistrationError> {
    if let Some(alg) = &metadata.request_object_signing_alg {
        if JwsAlgorithm::parse(alg)
            .filter(|parsed| policy.request_object_algs.contains(parsed))
            .is_none()
        {
            return Err(RegistrationError::metadata(format!(
                "request_object_signing_alg {alg:?} is not supported (request objects must be signed)"
            )));
        }
    }
    for uri in metadata.request_uris.iter().flatten() {
        // A fragment is allowed on a request URI (it versions the content,
        // OpenID Connect Core §6.2); the rest must be https.
        let base = uri.split('#').next().unwrap_or_default();
        if !is_https_url(base) {
            return Err(RegistrationError::metadata(format!(
                "request_uris: {uri:?} must be an https URL"
            )));
        }
    }
    Ok(())
}

fn validate_token_and_logout_uris(metadata: &ClientMetadata) -> Result<(), RegistrationError> {
    if let Some(age) = metadata.default_max_age {
        if age < 0 {
            return Err(RegistrationError::metadata(
                "default_max_age must not be negative",
            ));
        }
    }
    if let Some(uri) = &metadata.initiate_login_uri {
        if !is_https_url(uri) {
            return Err(RegistrationError::metadata(
                "initiate_login_uri must be an https URL",
            ));
        }
    }
    for (name, value) in [
        ("backchannel_logout_uri", &metadata.backchannel_logout_uri),
        ("frontchannel_logout_uri", &metadata.frontchannel_logout_uri),
    ] {
        if let Some(uri) = value {
            if !is_web_url(uri) {
                return Err(RegistrationError::metadata(format!(
                    "{name} must be an absolute https URL without a fragment"
                )));
            }
        }
    }
    // Front-Channel Logout §2: on the origin of a registered redirect URI.
    if let Some(uri) = &metadata.frontchannel_logout_uri {
        crate::logout::validate_frontchannel_logout_uri(uri, &metadata.redirect_uris)
            .map_err(|e| RegistrationError::metadata(format!("frontchannel_logout_uri {e}")))?;
    }
    Ok(())
}

fn validate_localized_strings_and_profile(
    metadata: &mut ClientMetadata,
    policy: &RegistrationPolicy,
) -> Result<(), RegistrationError> {
    let redirect_hosts: Vec<String> = metadata
        .redirect_uris
        .iter()
        .filter_map(|uri| host_of(uri))
        .collect();
    let display: Vec<(String, String)> = [
        ("client_uri", &metadata.client_uri),
        ("logo_uri", &metadata.logo_uri),
        ("policy_uri", &metadata.policy_uri),
        ("tos_uri", &metadata.tos_uri),
    ]
    .into_iter()
    .filter_map(|(name, value)| value.clone().map(|v| (name.to_string(), v)))
    .chain(
        metadata
            .localized
            .iter()
            .filter(|(key, _)| !key.starts_with("client_name#"))
            .map(|(key, value)| (key.clone(), value.clone())),
    )
    .collect();
    for (name, uri) in &display {
        if !is_web_url(uri) {
            return Err(RegistrationError::metadata(format!(
                "{name} must be an absolute https URL"
            )));
        }
        if policy.display_uris_on_redirect_host
            && !redirect_hosts.is_empty()
            && !host_of(uri).is_some_and(|host| redirect_hosts.contains(&host))
        {
            return Err(RegistrationError::metadata(format!(
                "{name} must be on the host of a registered redirect URI"
            )));
        }
    }
    for contact in metadata.contacts.iter().flatten() {
        if contact.trim().is_empty() || contact.len() > 320 {
            return Err(RegistrationError::metadata(
                "contacts must be non-empty strings",
            ));
        }
    }
    if let Some(name) = &metadata.client_name {
        if name.chars().count() > 200 {
            return Err(RegistrationError::metadata("client_name is too long"));
        }
    }
    if let Some(scope) = &metadata.scope {
        let kept: Vec<&str> = scope
            .split(' ')
            .filter(|s| !s.is_empty())
            .filter(|s| policy.known_scopes.iter().any(|known| known == s))
            .collect();
        metadata.scope = (!kept.is_empty()).then(|| kept.join(" "));
    }
    Ok(())
}

/// OpenID Connect Registration §5: the JSON array fetched from
/// `sector_identifier_uri` must list every registered redirect URI.
pub fn check_sector_identifier(
    redirect_uris: &[String],
    document: &Value,
) -> Result<(), RegistrationError> {
    let listed: Vec<&str> = document
        .as_array()
        .ok_or_else(|| {
            RegistrationError::metadata("sector_identifier_uri must serve a JSON array of URIs")
        })?
        .iter()
        .map(|v| v.as_str())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            RegistrationError::metadata("sector_identifier_uri must serve a JSON array of URIs")
        })?;
    match redirect_uris
        .iter()
        .find(|uri| !listed.contains(&uri.as_str()))
    {
        Some(missing) => Err(RegistrationError::redirect(format!(
            "{missing:?} is not listed at sector_identifier_uri"
        ))),
        None => Ok(()),
    }
}
