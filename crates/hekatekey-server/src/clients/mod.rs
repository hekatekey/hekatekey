//! OAuth 2.0 / OpenID Connect clients over HTTP: registration (RFC 7591,
//! RFC 7592, OpenID Connect Dynamic Client Registration), client ID
//! metadata documents, client authentication (RFC 6749 §2.3, RFC 7523),
//! request objects (RFC 9101), the JWT-bearer authorization grant
//! (RFC 7523 §2.1, with the ID-JAG profile), pairwise subjects and the
//! administrators' client API.
//!
//! # Seams for the rest of the server
//!
//! Everything another endpoint needs goes through [`OAuthClients`] (on
//! [`HekatekeyState`]) and these functions:
//!
//! - [`lookup_client`] — a registered client (`wsc_...`) or a metadata
//!   document client (`https://...`), for the authorization endpoint.
//! - [`authenticator::authenticate`] — client authentication at the token,
//!   introspection, revocation and pushed authorization request endpoints,
//!   every method (`client_secret_basic`, `client_secret_post`,
//!   `client_secret_jwt`, `private_key_jwt`, `none`, and the RFC 8705
//!   `tls_client_auth` and `self_signed_tls_client_auth`).
//! - [`request_object::verify_authorization_request`] — JAR for the
//!   authorization endpoint (`request` and `request_uri`).
//! - [`OAuthClients::subject_resolver`] — the `sub` a client sees.
//! - [`jwt_bearer`] — the grant, called by the token endpoint.

pub mod admin;
pub mod authenticator;
pub mod cimd;
pub mod fetch;
pub mod jwt_bearer;
pub mod keys;
pub mod registration;
pub mod request_object;
pub(crate) mod secret_cache;
pub mod settings;

use std::sync::Arc;

use hekatekey_core::Error;
use hekatekey_identity::cimd::{is_metadata_document_client_id, CimdError};
use hekatekey_identity::jose::{JwkSet, JwsAlgorithm};
use hekatekey_identity::oauth_client::{
    looks_like_client_id, ClientSource, OAuthClient, RegistrationPolicy, SubjectType,
    GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_JWT_BEARER, GRANT_PASSWORD,
    GRANT_REFRESH_TOKEN,
};
use hekatekey_identity::storage::{
    FederatedIdentityStore, InitialAccessTokenStore, JwtReplayStore, OAuthClientStorage, Storage,
    SubjectSaltStore,
};
use hekatekey_identity::subject::SubjectResolver;
use uuid::Uuid;

use crate::settings::EffectiveSettings;
use crate::state::HekatekeyState;
use fetch::{Fetcher, SafeFetcher};
use keys::{KeysError, RemoteKeySets};

/// Grant types a client may register. Extend when another grant lands.
pub const SUPPORTED_GRANT_TYPES: [&str; 5] = [
    GRANT_AUTHORIZATION_CODE,
    GRANT_REFRESH_TOKEN,
    GRANT_CLIENT_CREDENTIALS,
    GRANT_JWT_BEARER,
    hekatekey_identity::delegation::TOKEN_EXCHANGE_GRANT,
];

/// Response types a client may register.
pub const SUPPORTED_RESPONSE_TYPES: [&str; 1] = ["code"];

/// `id_token_signed_response_alg` / `userinfo_signed_response_alg` /
/// `authorization_signed_response_alg` / `introspection_signed_response_alg`
/// values. Post-quantum first, then classical algorithms for relying parties
/// whose JOSE library cannot verify ML-DSA yet.
pub const SUPPORTED_ID_TOKEN_ALGS: [&str; 5] =
    ["ML-DSA-65", "ML-DSA-87", "ES256", "PS256", "RS256"];

/// OpenID Connect scopes (and `organizations`) a client may register
/// besides the deployment's scope catalog.
pub const OIDC_SCOPES: [&str; 7] = hekatekey_identity::oidc::OPENID_SCOPES;

/// Clients: stores, the fetcher, caches and the subject resolver. One per
/// process, on [`HekatekeyState`].
pub struct OAuthClients {
    pub(crate) store: Arc<dyn OAuthClientStorage>,
    pub(crate) initial_tokens: Arc<dyn InitialAccessTokenStore>,
    pub(crate) replay: Arc<dyn JwtReplayStore>,
    pub(crate) federation: Arc<dyn FederatedIdentityStore>,
    salts: Arc<dyn SubjectSaltStore>,
    pub(crate) fetcher: Arc<dyn Fetcher>,
    pub(crate) documents: cimd::CimdResolver,
    pub(crate) remote_keys: RemoteKeySets,
    subject: tokio::sync::OnceCell<Arc<SubjectResolver>>,
    /// When abandoned registrations were last swept by this process.
    pub(crate) last_purge: std::sync::Mutex<Option<std::time::Instant>>,
    /// Client secrets that recently verified (see `secret_cache`).
    pub(crate) verified_secrets: secret_cache::VerifiedSecrets,
}

impl OAuthClients {
    /// The same over any backend.
    pub fn with_storage(storage: &Storage) -> Self {
        OAuthClients {
            store: storage.oauth_clients.clone(),
            initial_tokens: storage.initial_access_tokens.clone(),
            replay: storage.jwt_replay.clone(),
            federation: storage.federated_identities.clone(),
            salts: storage.subject_salt.clone(),
            fetcher: Arc::new(SafeFetcher::new(Arc::default())),
            documents: cimd::CimdResolver::default(),
            remote_keys: RemoteKeySets::default(),
            subject: tokio::sync::OnceCell::new(),
            last_purge: std::sync::Mutex::new(None),
            verified_secrets: secret_cache::VerifiedSecrets::default(),
        }
    }

    /// Replace the fetcher (tests; a deployment with its own egress path).
    pub fn with_fetcher(mut self, fetcher: Arc<dyn Fetcher>) -> Self {
        self.fetcher = fetcher;
        self
    }

    /// The subject resolver, with the deployment's pairwise salt (created
    /// on first use).
    pub async fn subject_resolver(&self) -> Result<Arc<SubjectResolver>, Error> {
        self.subject
            .get_or_try_init(|| async {
                let fresh = random_bytes(32);
                let salt = self.salts.get_or_create(&fresh).await?;
                Ok::<_, Error>(Arc::new(SubjectResolver::new(&salt)))
            })
            .await
            .cloned()
    }

    /// A client's public keys: `jwks` as registered, or fetched from its
    /// `jwks_uri` (`force`: refetch, throttled — for key rotation), or the
    /// certificate in `jwt.credential.certificate`, or
    /// `jwt.credential.public.key` when the certificate is absent.
    /// `None` when it registered none of them, or both of those two.
    pub async fn client_keys(
        &self,
        client: &OAuthClient,
        force: bool,
        settings: &EffectiveSettings,
    ) -> Result<Option<Arc<JwkSet>>, KeysError> {
        if let Some(keys) = client.inline_jwks() {
            return Ok(Some(Arc::new(keys)));
        }
        if let Some(uri) = &client.metadata.jwks_uri {
            return self
                .remote_keys
                .get(
                    self.fetcher.as_ref(),
                    uri,
                    force,
                    settings.clients.jwks_fetch_timeout,
                )
                .await
                .map(Some);
        }
        Ok(client.credential_keys().map(Arc::new))
    }
}

pub(crate) fn random_bytes(n: usize) -> Vec<u8> {
    use rand_core::{OsRng, RngCore};
    let mut bytes = vec![0u8; n];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// SHA-256, hex — how registration and initial access tokens are stored.
pub(crate) fn token_hash(token: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The validation policy registrations are checked against, from the
/// settings in force. Under a FAPI profile (`crate::fapi`) only
/// `private_key_jwt` and the mTLS methods, and no public clients. Signed
/// responses stay ML-DSA-65 or ML-DSA-87. Client assertions and request
/// objects still use PS256, ES256 or EdDSA.
pub fn registration_policy(settings: &EffectiveSettings) -> RegistrationPolicy {
    let mut policy = base_registration_policy(settings);
    if settings.fapi_profile.is_fapi() {
        policy
            .auth_methods
            .retain(|method| crate::fapi::is_fapi_auth_method(*method));
        policy
            .auth_signing_algs
            .retain(|alg| crate::fapi::is_fapi_algorithm(*alg));
        policy
            .request_object_algs
            .retain(|alg| crate::fapi::is_fapi_algorithm(*alg));
        policy.id_token_algs = vec!["PS256".to_string(), "ES256".to_string()];
        policy.allow_public_clients = false;
        // FAPI-CIBA §5.2.2: poll and ping only (push tokens would not be
        // sender-constrained).
        policy.allow_backchannel_push = false;
    }
    if settings.tokens.pqc_only {
        // Under strict PQC-only mode, asymmetric client auth, request objects,
        // and server-signed responses must use post-quantum algorithms
        // (ML-DSA-65 / ML-DSA-87). Symmetric HMAC methods for client_secret_jwt
        // remain allowed on `auth_signing_algs`.
        policy
            .auth_signing_algs
            .retain(|alg| alg.is_post_quantum() || alg.is_symmetric());
        policy
            .request_object_algs
            .retain(|alg| alg.is_post_quantum());
        policy.id_token_algs.retain(|alg| {
            hekatekey_identity::signing_key::SigningAlgorithm::parse(alg)
                .is_some_and(hekatekey_identity::signing_key::SigningAlgorithm::is_post_quantum)
        });
    }
    policy
}

/// What an administrator may register: also the password grant, which a
/// client cannot give itself.
pub fn administrator_policy(settings: &EffectiveSettings) -> RegistrationPolicy {
    let mut policy = registration_policy(settings);
    if !settings.fapi_profile.is_fapi() {
        policy.grant_types.push(GRANT_PASSWORD.to_string());
    }
    // A blank client delivery mode uses the realm's CIBA policy. A client
    // registering itself still has to name the mode.
    policy.realm_supplies_ciba_delivery_mode = true;
    policy
}

/// Scopes that administer an organization. Only its administrators give them
/// to a client.
const ADMINISTRATIVE_SCOPES: [&str; 4] = [
    crate::keycloak::admin::ADMIN_SCOPE,
    crate::scim::auth::SCIM_SCOPE,
    hekatekey_identity::ssf::SCOPE_MANAGE,
    hekatekey_identity::ssf::SCOPE_READ,
];

pub(crate) fn is_administrative_scope(scope: &str) -> bool {
    ADMINISTRATIVE_SCOPES.contains(&scope)
}

/// [`registration_policy`] for metadata that comes from the client itself
/// (dynamic registration, metadata documents): without the
/// [`ADMINISTRATIVE_SCOPES`] and the password grant, except what an
/// administrator already gave it.
pub(crate) fn self_registration_policy(
    settings: &EffectiveSettings,
    existing: Option<&hekatekey_identity::oauth_client::ClientMetadata>,
) -> RegistrationPolicy {
    let held = existing
        .and_then(|metadata| metadata.scope.as_deref())
        .unwrap_or_default();
    let mut policy = registration_policy(settings);
    policy
        .known_scopes
        .retain(|scope| !is_administrative_scope(scope) || held.split(' ').any(|s| s == scope));
    let granted = existing.and_then(|metadata| metadata.grant_types.as_deref());
    if granted.is_some_and(|granted| granted.iter().any(|grant| grant == GRANT_PASSWORD)) {
        policy.grant_types.push(GRANT_PASSWORD.to_string());
    }
    policy
}

fn base_registration_policy(settings: &EffectiveSettings) -> RegistrationPolicy {
    let mut known_scopes: Vec<String> = settings.scope_catalog.scopes().to_stored();
    known_scopes.extend(OIDC_SCOPES.iter().map(|s| s.to_string()));
    let mut grant_types: Vec<String> = SUPPORTED_GRANT_TYPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    if settings.grants.device_enabled {
        grant_types.push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    }
    if settings.grants.ciba_enabled {
        grant_types.push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());
    }
    RegistrationPolicy {
        grant_types,
        response_types: SUPPORTED_RESPONSE_TYPES
            .iter()
            .map(|s| s.to_string())
            .collect(),
        // The mTLS methods (RFC 8705) only while mutual TLS is enabled.
        auth_methods: hekatekey_identity::oauth_client::TokenEndpointAuthMethod::ALL
            .into_iter()
            .filter(|method| settings.tokens.mtls.enabled || !method.uses_mtls())
            .collect(),
        auth_signing_algs: JwsAlgorithm::ALL.to_vec(),
        // The deployment's default first: what a client that registers no
        // `id_token_signed_response_alg` gets.
        id_token_algs: {
            let default = settings.tokens.response_signing_algorithm.as_str();
            std::iter::once(default)
                .chain(
                    SUPPORTED_ID_TOKEN_ALGS
                        .into_iter()
                        .filter(|a| *a != default),
                )
                .map(str::to_string)
                .collect()
        },
        request_object_algs: JwsAlgorithm::ALL.to_vec(),
        subject_types: vec![SubjectType::Public, SubjectType::Pairwise],
        known_scopes,
        display_uris_on_redirect_host: settings.clients.display_uris_on_redirect_host,
        allow_public_clients: settings.clients.allow_public_clients,
        allow_backchannel_push: true,
        realm_supplies_ciba_delivery_mode: false,
    }
}

/// Why [`lookup_client`] found nothing usable.
#[derive(Debug, thiserror::Error)]
pub enum ClientLookupError {
    /// No such client (or not in the organization asked for).
    #[error("unknown client")]
    Unknown,
    /// The client is registered and disabled.
    #[error("the client is disabled")]
    Disabled,
    /// A metadata document client that could not be used.
    #[error(transparent)]
    MetadataDocument(#[from] CimdError),
    #[error("internal error: {0}")]
    Server(String),
}

/// The client `client_id` names:
///
/// - under a Keycloak realm, the `clientId` of one of the realm's clients
///   ([`crate::keycloak::client_ids`]);
/// - `wsc_...` — a registered client; with `org_id`, only one of that
///   organization (another organization's reads as unknown);
/// - `https://...` — a client ID metadata document, fetched and cached, under
///   the domain policy of `org_id` (or the global one);
/// - anything else — unknown.
///
/// A disabled client is an error of its own.
pub async fn lookup_client(
    state: &HekatekeyState,
    client_id: &str,
    org_id: Option<Uuid>,
) -> Result<OAuthClient, ClientLookupError> {
    usable(lookup(state, client_id, org_id, false).await?).map(|(client, _)| client)
}

/// [`lookup_client`] in any organization, disabled clients included: for
/// those who manage a client, and to tell it of a logout.
pub(crate) async fn lookup_client_even_disabled(
    state: &HekatekeyState,
    client_id: &str,
) -> Result<OAuthClient, ClientLookupError> {
    lookup(state, client_id, None, false)
        .await
        .map(|(client, _)| client)
}

/// The `sub` `client` sees for `user_id`: how it names the user to this
/// server too, in an `id_token_hint` or a requested `sub`.
pub(crate) async fn subject_seen_by(
    state: &HekatekeyState,
    client: &OAuthClient,
    user_id: Uuid,
) -> Result<String, crate::ApiError> {
    let subjects = state
        .oauth
        .subject_resolver()
        .await
        .map_err(|e| crate::internal_error("subject identifiers", e))?;
    Ok(subjects.subject_for(client, user_id))
}

type Found = (OAuthClient, Option<String>);

fn usable(found: Found) -> Result<Found, ClientLookupError> {
    if found.0.enabled {
        Ok(found)
    } else {
        Err(ClientLookupError::Disabled)
    }
}

/// [`lookup_client`] in any organization, with the client's stored secret
/// hash read in the same statement (`None` for a client without a secret,
/// and for a metadata document client) — what the token endpoint's client
/// authentication needs.
pub(crate) async fn lookup_client_with_secret_hash(
    state: &HekatekeyState,
    client_id: &str,
) -> Result<(OAuthClient, Option<String>), ClientLookupError> {
    usable(lookup(state, client_id, None, true).await?)
}

/// Whether `client` is allowed by `org_id`'s metadata document domain policy.
/// Registered clients are always allowed; metadata document clients are checked
/// against `org_settings(org_id).clients.metadata_document_domains`.
pub(crate) async fn metadata_document_permitted_for_org(
    state: &HekatekeyState,
    client: &OAuthClient,
    org_id: Uuid,
) -> Result<bool, crate::ApiError> {
    if client.source != ClientSource::MetadataDocument {
        return Ok(true);
    }
    let settings = state.org_settings(org_id).await?;
    let Ok(url) = hekatekey_identity::cimd::parse_client_id_url(&client.client_id) else {
        return Ok(false);
    };
    Ok(settings
        .clients
        .metadata_document_domains
        .permits(&url.host))
}

async fn lookup(
    state: &HekatekeyState,
    client_id: &str,
    org_id: Option<Uuid>,
    with_secret_hash: bool,
) -> Result<(OAuthClient, Option<String>), ClientLookupError> {
    let effective_org = org_id.or_else(|| crate::keycloak::current().map(|realm| realm.org_id));
    let settings = match effective_org {
        Some(org) => state.org_settings(org).await,
        None => state.global_settings().await,
    }
    .map_err(|e| ClientLookupError::Server(e.message().to_string()))?;
    let resolved = crate::keycloak::client_ids::resolve(client_id)
        .await
        .map_err(|e| ClientLookupError::Server(e.to_string()))?;
    let client_id = resolved.as_deref().unwrap_or(client_id);
    if looks_like_client_id(client_id) {
        let store = &state.oauth.store;
        let found = if with_secret_hash {
            store.get_with_secret_hash(client_id).await
        } else {
            store
                .get(client_id)
                .await
                .map(|client| client.map(|client| (client, None)))
        };
        let (client, secret_hash) = found
            .map_err(|e| ClientLookupError::Server(e.to_string()))?
            .ok_or(ClientLookupError::Unknown)?;
        if org_id.is_some_and(|org| client.org_id != Some(org)) {
            return Err(ClientLookupError::Unknown);
        }
        return Ok((client, secret_hash));
    }
    if is_metadata_document_client_id(client_id) {
        let policy = self_registration_policy(&settings, None);
        let client = state
            .oauth
            .documents
            .resolve(
                state.oauth.fetcher.as_ref(),
                &settings.clients,
                &policy,
                &settings.clients.metadata_document_domains,
                client_id,
            )
            .await?;
        return Ok((client, None));
    }
    Err(ClientLookupError::Unknown)
}
