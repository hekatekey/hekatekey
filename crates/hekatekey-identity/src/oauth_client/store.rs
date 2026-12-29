use super::*;

// ── the client ───────────────────────────────────────────────────────────

/// Where a client's metadata comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientSource {
    /// Created by an administrator.
    Admin,
    /// Registered through `POST /oauth/register` (RFC 7591).
    Dynamic,
    /// A client ID metadata document fetched from `client_id` itself
    /// (see [`crate::cimd`]); not stored, cached.
    MetadataDocument,
}

/// A registered client, as the endpoints use it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthClient {
    /// `wsc_...`, or the document URL for a client ID metadata document.
    pub client_id: String,
    /// The owning organization. `None` for a metadata-document client,
    /// which belongs to no organization (its policy is per organization,
    /// see [`crate::cimd::DomainPolicy`]).
    pub org_id: Option<Uuid>,
    /// Validated metadata, with defaults filled in.
    pub metadata: ClientMetadata,
    pub source: ClientSource,
    /// A disabled client keeps its registration and can do nothing with it.
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Whether a secret was issued.
    pub has_secret: bool,
    /// When the secret stops working (`None`: never).
    pub secret_expires_at: Option<DateTime<Utc>>,
    /// Last successful authentication or use (drives expiry of abandoned
    /// dynamic registrations).
    pub last_used_at: Option<DateTime<Utc>>,
}

/// The URIs a `sector_identifier_uri` document must list (OpenID Connect
/// Registration §5, CIBA Core §4): the redirect URIs, and a CIBA client's
/// `jwks_uri` (poll, ping) or notification endpoint (push).
pub fn sector_identifier_uris(metadata: &ClientMetadata) -> Vec<String> {
    let mut uris = metadata.redirect_uris.clone();
    if let Some(uri) = ciba_sector_uri(metadata) {
        uris.push(uri.to_string());
    }
    uris
}

/// `jwt.credential.kid` names the one key from a certificate or a public
/// key. Keycloak sets it in `ClientPublicKeyLoader.getSignatureValidationKey`,
/// and derives one from the key bytes when the attribute is absent.
fn stamp_credential_kid(mut jwk: serde_json::Value, kid: Option<&str>) -> serde_json::Value {
    if let Some(kid) = kid.filter(|kid| !kid.is_empty()) {
        if let Some(object) = jwk.as_object_mut() {
            object.insert(
                "kid".to_string(),
                serde_json::Value::String(kid.to_string()),
            );
        }
    }
    jwk
}

impl OAuthClient {
    /// CIBA Core §4: how this client gets backchannel results, when it
    /// registered for them.
    pub fn backchannel_delivery_mode(&self) -> Option<crate::backchannel::DeliveryMode> {
        self.metadata
            .backchannel_token_delivery_mode
            .as_deref()
            .and_then(crate::backchannel::DeliveryMode::parse)
    }

    /// RFC 9396 §10: the authorization details types this client
    /// registered (`None`: it did not restrict itself).
    pub fn authorization_details_types(&self) -> Option<&[String]> {
        self.metadata.authorization_details_types.as_deref()
    }

    pub fn auth_method(&self) -> TokenEndpointAuthMethod {
        self.metadata.auth_method()
    }

    /// RFC 6749 §2.1.
    pub fn client_type(&self) -> ClientType {
        if self.auth_method() == TokenEndpointAuthMethod::None {
            ClientType::Public
        } else {
            ClientType::Confidential
        }
    }

    pub fn application_type(&self) -> ApplicationType {
        self.metadata.application_type()
    }

    pub fn subject_type(&self) -> SubjectType {
        self.metadata.subject_type()
    }

    pub fn allows_grant(&self, grant_type: &str) -> bool {
        self.metadata.grant_types().iter().any(|g| g == grant_type)
    }

    pub fn allows_response_type(&self, response_type: &str) -> bool {
        self.metadata
            .response_types()
            .iter()
            .any(|r| r == response_type)
    }

    /// The public keys registered inline (`jwks`); `None` when the client
    /// has none or uses `jwks_uri`.
    pub fn inline_jwks(&self) -> Option<JwkSet> {
        self.metadata
            .jwks
            .as_ref()
            .and_then(|jwks| parse_public_jwk_set(jwks).ok())
    }

    /// The public key in `jwt.credential.certificate`, when it is a
    /// certificate this server can verify with. Absent, or not a
    /// certificate, is no key: authentication then fails.
    pub fn certificate_keys(&self) -> Option<JwkSet> {
        let pem = self.metadata.jwt_credential_certificate.as_deref()?;
        let jwk = crate::saml::jwk_from_certificate_pem(pem).ok()?;
        let kid = self.credential_kid(crate::saml::key_id_from_certificate_pem(pem).ok());
        parse_public_jwk_set(&serde_json::json!({
            "keys": [stamp_credential_kid(jwk, kid.as_deref())]
        }))
        .ok()
    }

    /// The public key in `jwt.credential.public.key`, when it is a
    /// SubjectPublicKeyInfo this server can verify with.
    pub fn public_key_keys(&self) -> Option<JwkSet> {
        let pem = self.metadata.jwt_credential_public_key.as_deref()?;
        let jwk = crate::saml::jwk_from_public_key_pem(pem).ok()?;
        let kid = self.credential_kid(crate::saml::key_id_from_public_key_pem(pem).ok());
        parse_public_jwk_set(&serde_json::json!({
            "keys": [stamp_credential_kid(jwk, kid.as_deref())]
        }))
        .ok()
    }

    /// The attribute wins. Otherwise the kid is the one derived from the key.
    fn credential_kid(&self, derived: Option<String>) -> Option<String> {
        self.metadata
            .jwt_credential_kid
            .as_deref()
            .filter(|kid| !kid.is_empty())
            .map(str::to_string)
            .or(derived)
    }

    /// The certificate, or the public key when the certificate is absent.
    /// Both set is no key: Keycloak refuses that pair.
    pub fn credential_keys(&self) -> Option<JwkSet> {
        match (
            self.metadata.jwt_credential_certificate.is_some(),
            self.metadata.jwt_credential_public_key.is_some(),
        ) {
            (true, false) => self.certificate_keys(),
            (false, true) => self.public_key_keys(),
            _ => None,
        }
    }

    /// Whether `redirect_uri` is registered for this client: an exact
    /// string comparison, code point by code point, with no normalization
    /// (RFC 6749 §3.1.2.3, OpenID Connect Registration §2 and §6) — except
    /// that for a native client's `http` loopback IP literal redirect any
    /// port is accepted (RFC 8252 §7.3).
    pub fn redirect_uri_matches(&self, redirect_uri: &str) -> bool {
        if redirect_uri_carries_oidc_response_param(redirect_uri) {
            return false;
        }
        if self
            .metadata
            .redirect_uris
            .iter()
            .any(|registered| registered == redirect_uri)
        {
            return true;
        }
        if self.application_type() != ApplicationType::Native {
            return false;
        }
        let Some(presented) = url::Url::parse(redirect_uri)
            .ok()
            .filter(is_loopback_ip_literal)
        else {
            return false;
        };
        self.metadata.redirect_uris.iter().any(|registered| {
            url::Url::parse(registered)
                .ok()
                .filter(is_loopback_ip_literal)
                .is_some_and(|mut registered| {
                    let _ = registered.set_port(presented.port());
                    registered.as_str() == redirect_uri
                })
        })
    }

    /// Whether `uri` is a registered post-logout redirect URI (exact).
    pub fn post_logout_redirect_uri_matches(&self, uri: &str) -> bool {
        if redirect_uri_carries_oidc_response_param(uri) {
            return false;
        }
        self.metadata
            .post_logout_redirect_uris
            .iter()
            .flatten()
            .any(|registered| registered == uri)
    }

    /// Whether `request_uri` may be fetched for this client: it must equal
    /// a registered `request_uris` entry, ignoring the fragment (OpenID
    /// Connect Core §6.2, used as this server's per-client allowlist).
    pub fn request_uri_allowed(&self, request_uri: &str) -> bool {
        let base = request_uri.split('#').next().unwrap_or_default();
        self.metadata
            .request_uris
            .iter()
            .flatten()
            .any(|registered| registered.split('#').next() == Some(base))
    }

    /// The algorithm this client's request objects must be signed with,
    /// when it registered one.
    pub fn request_object_alg(&self) -> Option<JwsAlgorithm> {
        self.metadata
            .request_object_signing_alg
            .as_deref()
            .and_then(JwsAlgorithm::parse)
    }

    /// The algorithm this client's authentication JWTs must use, when it
    /// registered one.
    pub fn auth_signing_alg(&self) -> Option<JwsAlgorithm> {
        self.metadata
            .token_endpoint_auth_signing_alg
            .as_deref()
            .and_then(JwsAlgorithm::parse)
    }

    /// OpenID Connect Registration §2 `require_auth_time`: whether ID
    /// tokens for this client must carry `auth_time`, whatever the request
    /// asked for.
    pub fn requires_auth_time(&self) -> bool {
        self.metadata.require_auth_time.unwrap_or(false)
    }

    /// The `max_age` in force for a request: the request's own, else the
    /// client's `default_max_age` (OpenID Connect Registration §2).
    pub fn effective_max_age(&self, requested: Option<i64>) -> Option<i64> {
        requested.or(self.metadata.default_max_age)
    }

    /// Whether the End-User must actively re-authenticate: the last
    /// authentication at `auth_time` is older than the effective `max_age`
    /// (OpenID Connect Core §3.1.2.1, Registration §2 `default_max_age`).
    pub fn needs_reauthentication(
        &self,
        auth_time: DateTime<Utc>,
        requested_max_age: Option<i64>,
        now: DateTime<Utc>,
    ) -> bool {
        self.effective_max_age(requested_max_age)
            .is_some_and(|max_age| now - auth_time > Duration::seconds(max_age))
    }

    /// Whether an ID token for this client must include `auth_time`: the
    /// client requires it, or a `max_age` is in force (OpenID Connect Core
    /// §2, §3.1.2.1).
    pub fn id_token_needs_auth_time(&self, requested_max_age: Option<i64>) -> bool {
        self.requires_auth_time() || self.effective_max_age(requested_max_age).is_some()
    }

    /// The `acr_values` to request when the authorization request names
    /// none: the client's `default_acr_values`.
    pub fn effective_acr_values(&self, requested: Option<&[String]>) -> Vec<String> {
        match requested {
            Some(values) if !values.is_empty() => values.to_vec(),
            _ => self.metadata.default_acr_values.clone().unwrap_or_default(),
        }
    }

    /// The name to show, in `language` when registered, else untagged,
    /// else the raw client id (RFC 7591 §2 `client_name`).
    pub fn display_name(&self, language: Option<&str>) -> String {
        self.metadata
            .localized_value("client_name", language)
            .map(str::to_string)
            .unwrap_or_else(|| self.client_id.clone())
    }

    /// Whether the secret has expired at `now`. The column is the
    /// registration lifetime. `client.secret.expiration.time` is epoch
    /// seconds and, as in Keycloak, expires only when it is above zero and
    /// strictly before `now`.
    pub fn secret_expired(&self, now: DateTime<Utc>) -> bool {
        self.secret_expires_at.is_some_and(|at| at <= now)
            || self
                .metadata
                .secret_expiration_time
                .is_some_and(|seconds| seconds > 0 && seconds < now.timestamp())
    }

    /// The Argon2id hash of the rotated secret when Keycloak would compare
    /// it: both the hash and a creation time are set, and the expiration is
    /// present and not strictly before `now`. A missing expiration is expired.
    /// The same second is still valid.
    pub fn rotated_secret_hash(&self, now: DateTime<Utc>) -> Option<&str> {
        let hash = self
            .metadata
            .secret_rotated_hash
            .as_deref()
            .filter(|hash| !hash.is_empty())?;
        if self.metadata.secret_rotated_creation_time.is_none() {
            return None;
        }
        self.metadata
            .secret_rotated_expiration_time
            .is_some_and(|seconds| seconds >= now.timestamp())
            .then_some(hash)
    }
}

// ── storage ──────────────────────────────────────────────────────────────

/// What storage needs to create a client. Secrets are passed hashed
/// ([`crate::client::hash_client_secret`]) and, for `client_secret_jwt`,
/// also as the plaintext the store seals.
pub struct NewOAuthClient {
    pub client_id: String,
    pub org_id: Uuid,
    pub metadata: ClientMetadata,
    pub source: ClientSource,
    pub secret_hash: Option<String>,
    /// The secret itself, sealed under the key-encryption key — only for a
    /// `client_secret_jwt` client, which needs it to check HMACs.
    pub sealed_secret: Option<SealedPrivateKey>,
    pub secret_expires_at: Option<DateTime<Utc>>,
    pub registration_token_hash: Option<String>,
    pub created_by: Option<Uuid>,
}

/// Storage for [`OAuthClient`]s. Every lookup that names an organization
/// reports a client of another organization exactly like a missing one.
#[async_trait]
pub trait OAuthClientStore: Send + Sync {
    async fn create(&self, client: NewOAuthClient) -> Result<OAuthClient, Error>;

    /// Any organization's client — for the token endpoint, where the
    /// client id arrives before any organization is known.
    async fn get(&self, client_id: &str) -> Result<Option<OAuthClient>, Error>;

    async fn get_in_org(&self, org_id: Uuid, client_id: &str) -> Result<OAuthClient, Error>;

    async fn list(&self, org_id: Uuid) -> Result<Vec<OAuthClient>, Error>;

    /// Replace the metadata (RFC 7592 §2.2: replace, never merge). A client
    /// with authorization services keeps metadata that allows them
    /// ([`ClientMetadata::can_be_resource_server`]), also when they are
    /// turned on at the same time: anything else is a validation error.
    async fn update_metadata(
        &self,
        client_id: &str,
        metadata: &ClientMetadata,
    ) -> Result<OAuthClient, Error>;

    async fn set_enabled(&self, client_id: &str, enabled: bool) -> Result<(), Error>;

    /// Replace the secret (hash, sealed copy for `client_secret_jwt`, and
    /// expiry). `None` removes the secret altogether.
    async fn set_secret(
        &self,
        client_id: &str,
        secret: Option<(&str, Option<&SealedPrivateKey>)>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(), Error>;

    /// The Argon2id secret hash, for verification only. `None` for a
    /// client without a secret. Never returned from an API or logged.
    async fn secret_hash(&self, client_id: &str) -> Result<Option<String>, Error>;

    /// The sealed secret of a `client_secret_jwt` client.
    async fn sealed_secret(&self, client_id: &str) -> Result<Option<SealedPrivateKey>, Error>;

    /// Replace the registration access token hash (RFC 7592 rotation).
    async fn set_registration_token(&self, client_id: &str, token_hash: &str) -> Result<(), Error>;

    /// The client a registration access token (by hash) was issued to.
    async fn find_by_registration_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<OAuthClient>, Error>;

    /// Delete the client and everything bound to it.
    async fn delete(&self, client_id: &str) -> Result<bool, Error>;

    /// Record a successful use.
    async fn touch(&self, client_id: &str) -> Result<(), Error>;

    /// Delete dynamically registered clients never used, or unused since
    /// `unused_since`. Returns how many.
    async fn purge_abandoned(&self, unused_since: DateTime<Utc>) -> Result<u64, Error>;
}
