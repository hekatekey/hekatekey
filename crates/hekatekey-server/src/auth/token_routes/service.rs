use super::*;
use hekatekey_identity::oauth_client::{client_subject_uuid, GRANT_CLIENT_CREDENTIALS};
use hekatekey_identity::oidc::OPENID_SCOPES;

// ── the service ──────────────────────────────────────────────────────────

#[derive(Default)]
pub(super) struct KeyCache {
    signers: std::collections::HashMap<SigningAlgorithm, (Arc<dyn TokenSigner>, Instant)>,
    jwks: Option<(Arc<Jwks>, usize, Instant)>,
    last_forced_refresh: Option<Instant>,
}

/// Mints, verifies and rotates. One per process, shared through
/// [`HekatekeyState`]. Holds the key-encryption key once the process is
/// unsealed.
pub struct TokenService {
    keys: Arc<dyn SigningKeyStore>,
    pub(crate) refresh: Arc<dyn RefreshTokenStorage>,
    cache: Mutex<KeyCache>,
    keks: RwLock<Option<Arc<KeyEncryptionKeyRing>>>,
    /// Held while a signing key is generated.
    generating: Turn,
    /// Held while a rotation request runs.
    pub(crate) rotating: Turn,
    /// Held while a passphrase is tried.
    pub(crate) unsealing: Turn,
}

/// What only one task at a time does. Owned by whatever does it, which can
/// outlive the request that asked for it.
type Turn = Arc<tokio::sync::Mutex<()>>;

pub(super) fn fresh(loaded: Instant) -> bool {
    loaded.elapsed().as_secs() < KEY_CACHE_SECONDS as u64
}

/// A new key for `alg`, made in the caller's `turn` and off the async
/// threads: an RSA key takes a good part of a second to find.
async fn generate(
    turn: tokio::sync::OwnedMutexGuard<()>,
    alg: SigningAlgorithm,
    keks: &Arc<KeyEncryptionKeyRing>,
) -> Result<NewSigningKey, Error> {
    let keks = keks.clone();
    tokio::task::spawn_blocking(move || {
        let _turn = turn;
        generate_signing_key_for(alg, &keks.current)
    })
    .await
    .map_err(|e| Error::Internal(format!("generating a signing key: {e}")))?
}

pub(super) fn sealed_error() -> Error {
    Error::Internal("this server is sealed: unseal it before minting tokens".to_string())
}

impl TokenService {
    /// A sealed service: it verifies, but mints nothing until
    /// [`Self::install_keys`].
    /// The same over any backend.
    pub fn with_storage(storage: &Storage) -> Self {
        TokenService {
            keys: storage.signing_keys.clone(),
            refresh: storage.refresh_tokens.clone(),
            cache: Mutex::new(KeyCache::default()),
            keks: RwLock::new(None),
            generating: Turn::default(),
            rotating: Turn::default(),
            unsealing: Turn::default(),
        }
    }

    /// Unseal: from now on signing keys are opened and sealed under `ring`.
    pub fn install_keys(&self, ring: KeyEncryptionKeyRing) {
        *self.keks.write().expect("kek lock") = Some(Arc::new(ring));
        *self.cache.lock().expect("key cache lock") = KeyCache::default();
    }

    pub fn is_sealed(&self) -> bool {
        self.keks.read().expect("kek lock").is_none()
    }

    pub(super) fn keks(&self) -> Result<Arc<KeyEncryptionKeyRing>, Error> {
        self.keks
            .read()
            .expect("kek lock")
            .clone()
            .ok_or_else(sealed_error)
    }

    /// Rotate every algorithm's key: publish the next keys now, to sign once
    /// every cached key set has expired (see [`super::rotation`]). A rotation
    /// already under way is left as it is. Returns the new keys.
    pub async fn rotate_signing_keys(
        &self,
        config: &TokenConfig,
    ) -> Result<Vec<SigningKey>, Error> {
        let keks = self.keks()?;
        // A key that is due gives its place to a new one.
        self.activate_due_keys(config).await?;
        let mut published = Vec::new();
        for alg in SigningAlgorithm::ALL {
            let turn = self.generating.clone().lock_owned().await;
            let known = self.keys.list_keys().await?;
            let next = |key: &&SigningKey| key.alg == alg && key.state == SigningKeyState::Next;
            if let Some(pending) = known.iter().find(next) {
                published.push(pending.clone());
                continue;
            }
            let candidate = generate(turn, alg, &keks).await?;
            let now = Utc::now();
            let activate_after = now + config.activation_delay();
            published.push(
                self.keys
                    .publish_next(candidate, now, activate_after)
                    .await?,
            );
        }
        self.forget_keys();
        Ok(published)
    }

    /// Replace every algorithm's key at once, for keys that must not sign any
    /// more. Other instances stop signing with the old ones within
    /// [`KEY_CACHE_SECONDS`]; a client that cached the key set refuses the
    /// new tokens until it fetches it again.
    pub async fn replace_signing_keys(
        &self,
        config: &TokenConfig,
    ) -> Result<Vec<SigningKey>, Error> {
        let keks = self.keks()?;
        let mut replaced = Vec::new();
        for alg in SigningAlgorithm::ALL {
            let turn = self.generating.clone().lock_owned().await;
            let new_key = generate(turn, alg, &keks).await?;
            let rotated = self.keys.rotate(new_key, Utc::now(), config.retire_delay());
            replaced.push(rotated.await?);
        }
        self.forget_keys();
        Ok(replaced)
    }

    /// Switch to the published keys whose time has come. Needs no private
    /// key, so it works while sealed. Returns the keys that sign from now on.
    pub async fn activate_due_keys(&self, config: &TokenConfig) -> Result<Vec<SigningKey>, Error> {
        let now = Utc::now();
        let mut activated = Vec::new();
        for key in self.keys.list_keys().await? {
            if is_due(&key, now) {
                let switched = self.keys.activate_next(key.alg, now, config.retire_delay());
                activated.extend(switched.await?);
            }
        }
        if !activated.is_empty() {
            self.forget_keys();
        }
        Ok(activated)
    }

    /// Retire the keys whose last token has expired. Returns how many.
    pub async fn retire_expired_keys(&self) -> Result<u64, Error> {
        self.keys.retire_expired(Utc::now()).await
    }

    fn forget_keys(&self) {
        *self.cache.lock().expect("key cache lock") = KeyCache::default();
    }

    pub async fn list_signing_keys(&self) -> Result<Vec<SigningKey>, Error> {
        self.keys.list_keys().await
    }

    /// Seal `secret` under the key-encryption key, bound to `label` — for
    /// client secrets that must stay recoverable (see `crate::clients`).
    /// Fails while sealed.
    pub(crate) fn seal_secret(
        &self,
        label: &str,
        secret: &[u8],
    ) -> Result<SealedPrivateKey, Error> {
        seal_private_key(&self.keks()?.current, label, secret)
    }

    /// Open what [`Self::seal_secret`] sealed. Fails while sealed.
    pub(crate) fn open_secret(
        &self,
        label: &str,
        sealed: &SealedPrivateKey,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
        open_private_key(self.keks()?.as_ref(), label, sealed)
    }

    /// The signer for new tokens under `alg`, bootstrapping that
    /// algorithm's first key on a fresh deployment. Fails while sealed.
    pub(crate) async fn signer(
        &self,
        alg: SigningAlgorithm,
    ) -> Result<Arc<dyn TokenSigner>, Error> {
        let keks = self.keks()?;
        if let Some((signer, loaded)) = self.cache.lock().expect("key cache lock").signers.get(&alg)
        {
            if fresh(*loaded) {
                return Ok(signer.clone());
            }
        }
        let material = match self.keys.active_key_material(alg).await? {
            Some(material) => material,
            None => {
                let turn = self.generating.clone().lock_owned().await;
                // Whoever had the turn before may have made it.
                if self.keys.active_key_material(alg).await?.is_none() {
                    let candidate = generate(turn, alg, &keks).await?;
                    self.keys.ensure_active(candidate).await?;
                }
                self.keys.active_key_material(alg).await?.ok_or_else(|| {
                    Error::Internal("no active signing key after bootstrap".to_string())
                })?
            }
        };
        let (key, sealed) = material;
        let signer = open_signer(&keks, &key, &sealed)?;
        let mut cache = self.cache.lock().expect("key cache lock");
        cache.signers.insert(alg, (signer.clone(), Instant::now()));
        // A newly bootstrapped or rotated key must be verifiable here at
        // once, not after the JWKS cache expires.
        if cache
            .jwks
            .as_ref()
            .is_some_and(|(jwks, _, _)| jwks.find(&key.kid).is_none())
        {
            cache.jwks = None;
        }
        Ok(signer)
    }

    /// The published key set.
    pub async fn jwks(&self) -> Result<Arc<Jwks>, Error> {
        self.load_jwks(false).await.map(|(jwks, _)| jwks)
    }

    /// The published key set together with how many leading entries are
    /// `Active` (the rest are `Next` or `Retiring`).
    pub(crate) async fn jwks_with_active_count(&self) -> Result<(Arc<Jwks>, usize), Error> {
        self.load_jwks(false).await
    }

    async fn load_jwks(&self, force: bool) -> Result<(Arc<Jwks>, usize), Error> {
        {
            let mut cache = self.cache.lock().expect("key cache lock");
            if let Some((jwks, active_count, loaded)) = &cache.jwks {
                let throttled = cache
                    .last_forced_refresh
                    .is_some_and(|at| at.elapsed().as_secs() < FORCED_REFRESH_MIN_INTERVAL_SECONDS);
                if fresh(*loaded) && (!force || throttled) {
                    return Ok((jwks.clone(), *active_count));
                }
            }
            if force {
                cache.last_forced_refresh = Some(Instant::now());
            }
        }
        let keys = self.keys.list_keys().await?;
        let active_count = keys
            .iter()
            .filter(|key| key.state == hekatekey_identity::signing_key::SigningKeyState::Active)
            .count();
        let jwks = Arc::new(publishable_jwks(&keys, Utc::now()));
        self.cache.lock().expect("key cache lock").jwks =
            Some((jwks.clone(), active_count, Instant::now()));
        Ok((jwks, active_count))
    }

    /// Offline verification against this deployment's own key set,
    /// refetching once on an unknown `kid`. Revocation is NOT checked here
    /// — see [`principal_from_presented_token`] and the introspection route.
    pub async fn verify(
        &self,
        config: &TokenConfig,
        token: &str,
    ) -> Result<AccessTokenClaims, TokenVerifyError> {
        let jwks = self.jwks().await?;
        let claims = match verify_access_token(token, &jwks, &config.verify_options()) {
            Err(TokenError::UnknownKey(_)) => {
                let (jwks, _) = self.load_jwks(true).await?;
                verify_access_token(token, &jwks, &config.verify_options())?
            }
            other => other?,
        };
        with_hekatekey_client_id(claims).await
    }

    /// Mint a token for `grant`, signed under `alg`, with the claims of
    /// `extras` added.
    pub(crate) async fn mint_with(
        &self,
        alg: SigningAlgorithm,
        grant: AccessTokenGrant,
        extras: ClaimExtras,
    ) -> Result<(String, AccessTokenClaims), Error> {
        self.mint_with_downscoped(alg, grant, extras, false).await
    }

    /// Like [`Self::mint_with`], marking the token as downscoped when
    /// `downscoped` is true.
    pub(crate) async fn mint_with_downscoped(
        &self,
        alg: SigningAlgorithm,
        grant: AccessTokenGrant,
        extras: ClaimExtras,
        downscoped: bool,
    ) -> Result<(String, AccessTokenClaims), Error> {
        let signer = self.signer(alg).await?;
        let authorization = extras.authorization;
        let mut claims = AccessTokenClaims::new(grant, Utc::now());
        claims.cnf = Confirmation::of(extras.cnf_jkt, extras.cnf_x5t);
        claims.act = extras.act;
        claims.may_act = extras.may_act;
        claims.agent_id = extras.agent_id;
        claims.authorization_details = extras.authorization_details;
        claims.downscoped = downscoped;
        if let Some(audience) = extras.audience {
            claims.aud = audience;
        }
        if let Some(realm) = crate::keycloak::current() {
            crate::keycloak::claims::enrich_access_token(&realm, &mut claims, alg, extras.realm)
                .await?;
        }
        if let Some(authorization) = authorization {
            claims
                .extra
                .insert("authorization".to_string(), authorization);
        }
        // The token names the client as the client knows itself; the claims
        // returned keep Hekatekey's id, as `verify` gives them back.
        let client_id = crate::keycloak::client_ids::claim(&claims.client_id).await?;
        let signed = AccessTokenClaims {
            client_id,
            ..claims.clone()
        };
        let token = mint_access_token(signer.as_ref(), &signed).await?;
        Ok((token, claims))
    }

    /// Sign any claims set as a JWS under `alg` (ID tokens, signed UserInfo).
    pub(crate) async fn sign<T: Serialize + Sync>(
        &self,
        alg: SigningAlgorithm,
        typ: Option<&str>,
        claims: &T,
    ) -> Result<String, Error> {
        let signer = self.signer(alg).await?;
        sign_jws(signer.as_ref(), typ, claims).await
    }

    /// [`Self::verify`] with the token's own audience accepted rather than
    /// only the default one — for introspection, revocation and token
    /// exchange, which see tokens issued for every resource (the settings'
    /// resources and the per-organization registry alike). The signature,
    /// issuer and times are still checked: only this deployment's keys
    /// sign, so any audience it signed is one it issues for.
    pub(crate) async fn verify_any_audience(
        &self,
        config: &TokenConfig,
        token: &str,
    ) -> Result<AccessTokenClaims, TokenVerifyError> {
        match self.verify(config, token).await {
            Err(TokenVerifyError::Token(TokenError::WrongAudience)) => {}
            other => return other,
        }
        let audiences: Vec<String> = token
            .split('.')
            .nth(1)
            .and_then(|payload| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(payload)
                    .ok()
            })
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .map(|payload| match &payload["aud"] {
                serde_json::Value::String(one) => vec![one.clone()],
                serde_json::Value::Array(many) => many
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect(),
                _ => Vec::new(),
            })
            .unwrap_or_default();
        let jwks = self.jwks().await?;
        if audiences.is_empty() {
            let mut options = config.verify_options();
            options.skip_audience = true;
            let claims = verify_access_token(token, &jwks, &options)?;
            return with_hekatekey_client_id(claims).await;
        }
        for audience in audiences {
            let mut options = config.verify_options();
            options.audience = audience;
            if let Ok(claims) = verify_access_token(token, &jwks, &options) {
                return with_hekatekey_client_id(claims).await;
            }
        }
        Err(TokenVerifyError::Token(TokenError::WrongAudience))
    }

    pub(crate) fn refresh_store(&self) -> &dyn RefreshTokenStorage {
        self.refresh.as_ref()
    }
}

/// The claims of a verified token with `client_id` as Hekatekey's own id (a
/// token of a Keycloak realm carries the `clientId`).
async fn with_hekatekey_client_id(
    mut claims: AccessTokenClaims,
) -> Result<AccessTokenClaims, TokenVerifyError> {
    claims.client_id = crate::keycloak::client_ids::from_claim(&claims.client_id)
        .await?
        .ok_or(TokenError::UnknownClient)?;
    Ok(claims)
}

impl TokenConfig {
    pub(crate) fn verify_options(&self) -> VerifyOptions {
        let mut options = VerifyOptions::new(&self.issuer, self.audience());
        options.leeway = self.clock_leeway();
        options.pqc_only = self.settings.pqc_only;
        options
    }

    /// A token for a member of `org_id`, from refresh family `family_id`,
    /// which ends at `ends_at`.
    pub(crate) fn user_grant(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        scopes: ScopeSet,
        role: Role,
        family_id: Uuid,
        ends_at: DateTime<Utc>,
    ) -> AccessTokenGrant {
        AccessTokenGrant {
            issuer: self.issuer.clone(),
            audience: self.audience(),
            kind: TokenSubjectKind::User,
            subject: user_id,
            org_id,
            scopes,
            client_id: FIRST_PARTY_CLIENT_ID.to_string(),
            role: Some(role),
            family_id: Some(family_id),
            ttl: TokenConfig::within(self.access_token_ttl(), ends_at),
            more_audiences: Vec::new(),
            auth_time: None,
            acr: None,
            amr: None,
        }
    }

    /// A token for service-account client `client_id` of `org_id`.
    pub(crate) fn client_grant(
        &self,
        client_id: Uuid,
        org_id: Uuid,
        scopes: ScopeSet,
    ) -> AccessTokenGrant {
        AccessTokenGrant {
            issuer: self.issuer.clone(),
            audience: self.audience(),
            kind: TokenSubjectKind::Client,
            subject: client_id,
            org_id,
            scopes,
            client_id: client_id.to_string(),
            role: None,
            family_id: None,
            ttl: self.access_token_ttl(),
            more_audiences: Vec::new(),
            auth_time: None,
            acr: None,
            amr: None,
        }
    }

    /// The algorithm access tokens are signed with.
    pub(crate) fn access_token_alg(&self) -> SigningAlgorithm {
        self.settings.signing_algorithm
    }

    pub(crate) fn endpoint_url(&self, path: &str) -> String {
        self.endpoint(path)
    }
}

/// Why [`TokenService::verify`] refused: the token, or the server.
#[derive(Debug)]
pub enum TokenVerifyError {
    Token(TokenError),
    Server(Error),
}

impl From<TokenError> for TokenVerifyError {
    fn from(e: TokenError) -> Self {
        TokenVerifyError::Token(e)
    }
}

impl From<Error> for TokenVerifyError {
    fn from(e: Error) -> Self {
        TokenVerifyError::Server(e)
    }
}

// ── configuration per request ────────────────────────────────────────────

/// The token configuration in force for `org_id` (`None`: the global one),
/// or `None` when tokens are not configured (no issuer).
pub(crate) async fn token_config(
    auth: &HekatekeyState,
    org_id: Option<Uuid>,
) -> Result<Option<TokenConfig>, ApiError> {
    // Under a Keycloak-compatible realm route the realm's organization is
    // the only one in play, and its issuer is the realm's.
    let realm = crate::keycloak::current();
    if let (Some(realm), Some(org_id)) = (&realm, org_id) {
        if realm.org_id != org_id {
            return Err(crate::keycloak::other_realm());
        }
    }
    let org_id = org_id.or(realm.as_ref().map(|realm| realm.org_id));
    let settings = match org_id {
        Some(org_id) => auth.org_settings(org_id).await?,
        None => auth.global_settings().await?,
    };
    Ok(settings.issuer.as_deref().map(|issuer| {
        // `Realm::load` already folded an accepted `frontendUrl` into
        // `realm.issuer`. Recomputing from the deployment issuer would
        // publish discovery and access tokens on a different host.
        let issuer = match &realm {
            Some(realm) => realm.issuer.clone(),
            None => issuer.to_string(),
        };
        TokenConfig::new(&issuer).with_settings(settings.tokens.clone())
    }))
}

pub(super) fn not_configured() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "access tokens are not configured on this deployment: set the `issuer` or `publicUrl` setting"
            .to_string(),
    )
}

pub(super) fn sealed() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "this server is sealed; an operator must unseal it before tokens can be issued".to_string(),
    )
}

/// The global configuration, 404 when tokens are not configured. Works
/// while sealed.
pub(crate) async fn configured(auth: &HekatekeyState) -> Result<TokenConfig, ApiError> {
    token_config(auth, None).await?.ok_or_else(not_configured)
}

/// [`configured`], and 503 while sealed — for the routes that mint.
pub(super) async fn unsealed(
    auth: &HekatekeyState,
    org_id: Option<Uuid>,
) -> Result<TokenConfig, ApiError> {
    let config = token_config(auth, org_id)
        .await?
        .ok_or_else(not_configured)?;
    if auth.tokens.is_sealed() {
        return Err(sealed());
    }
    Ok(config)
}

/// The configuration for `org_id`, for a grant that already knows its
/// organization.
pub(crate) async fn org_config(
    auth: &HekatekeyState,
    org_id: Uuid,
) -> Result<TokenConfig, OAuthError> {
    token_config(auth, Some(org_id))
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?
        .ok_or_else(|| OAuthError::server("loading settings", "tokens not configured"))
}

/// What a member with `role` in `org_id` may do — the same rule a cookie
/// session gets, so a token never grants more than the session it came
/// from.
pub(crate) async fn role_scopes(
    auth: &HekatekeyState,
    org_id: Uuid,
    role: Role,
) -> Result<ScopeSet, ApiError> {
    Ok(auth.org_settings(org_id).await?.scopes_for_role(role))
}

/// `scopes` without the API scopes `role` does not hold in `org_id`: the
/// OpenID Connect ones and a realm's client scopes say what a client learns
/// about the user, and any member may release them. Which client scopes are
/// for the user is judged with each token (`TokenConfiguration::applied`).
/// What the role lacks is left out rather than refused, as Keycloak does with
/// a client scope whose roles the user lacks
/// (`DefaultClientSessionContext.isClientScopePermittedForUser`).
pub(crate) async fn within_role(
    auth: &HekatekeyState,
    org_id: Uuid,
    role: Option<Role>,
    scopes: &[String],
) -> Result<Vec<String>, ApiError> {
    let settings = auth.org_settings(org_id).await?;
    let held = role.map_or_else(ScopeSet::empty, |role| settings.scopes_for_role(role));
    let api = settings.scope_catalog.scopes();
    Ok(scopes
        .iter()
        .filter(|scope| !is_api_scope(api, scope) || held.allows(scope))
        .cloned()
        .collect())
}

/// Whether `scope` is one of the organization's API, whose catalog is `api`,
/// and not one that releases claims.
fn is_api_scope(api: &ScopeSet, scope: &str) -> bool {
    !OPENID_SCOPES.contains(&scope) && api.allows(scope)
}

// ── resolving a bearer access token (called by the middleware) ───────────

/// The principal an access token speaks for, with every issuer-side check
/// (see the module doc comment). Any failure is a 401 — a caller learns
/// nothing about WHY, the same as a wrong API key. Only tokens for the
/// default audience are accepted here: a token issued for another resource
/// is refused at this server's own API (RFC 8707 audience restriction).
///
/// A request's access token as this server's own API receives it: under
/// `Bearer`, or under `DPoP` with the request's proof (`method`, `path`
/// and headers). A DPoP-bound token is accepted only under `DPoP` with a
/// valid proof signed by its key (RFC 9449 §7); an unbound one only under
/// `Bearer`. A certificate-bound token (`cnf.x5t#S256`) is accepted only
/// from a request presenting that TLS client certificate (RFC 8705 §3),
/// whatever the scheme — and a certificate never replaces a DPoP proof,
/// nor a proof a certificate.
pub(crate) async fn principal_of_any_audience(
    auth: &HekatekeyState,
    token: &str,
    dpop: Option<(&str, &str, &HeaderMap)>,
    certificate: &PresentedCertificate,
) -> Result<ResolvedToken, ApiError> {
    let resolved = resolve_access_token(auth, token, AudienceRule::Any).await?;
    check_binding(auth, &resolved.claims, token, dpop, certificate).await?;
    Ok(resolved)
}

pub(crate) async fn principal_from_presented_token(
    auth: &HekatekeyState,
    token: &str,
    dpop: Option<(&str, &str, &HeaderMap)>,
    certificate: &PresentedCertificate,
) -> Result<ResolvedToken, ApiError> {
    let resolved = resolve_access_token(auth, token, AudienceRule::Default).await?;
    check_binding(auth, &resolved.claims, token, dpop, certificate).await?;
    Ok(resolved)
}

/// [`principal_from_presented_token`] at UserInfo. The `openid` scope is what
/// lets a client read it, whatever resource its token is for; an agent's
/// token is only for what it was granted.
pub(crate) async fn principal_at_userinfo(
    auth: &HekatekeyState,
    config: &TokenConfig,
    token: &str,
    dpop: Option<(&str, &str, &HeaderMap)>,
    certificate: &PresentedCertificate,
) -> Result<ResolvedToken, ApiError> {
    let resolved = resolve_access_token(auth, token, AudienceRule::Any).await?;
    let claims = &resolved.claims;
    let agents = claims.act.is_some() || claims.agent_id.is_some() || claims.may_act.is_some();
    if agents && !claims.aud.contains(&config.audience()) {
        return Err(ApiError::invalid_token());
    }
    check_binding(auth, claims, token, dpop, certificate).await?;
    Ok(resolved)
}

/// [`principal_from_presented_token`] for a client's own token issued under
/// `realm` (`{issuer}/realms/{realm}`) and presented outside it: at the
/// Keycloak Admin API, whose clients get their token from their realm. A
/// user's token stays inside the realm that issued it.
pub(crate) async fn client_from_realm_token(
    auth: &HekatekeyState,
    realm: crate::keycloak::Realm,
    token: &str,
    dpop: Option<(&str, &str, &HeaderMap)>,
    certificate: &PresentedCertificate,
) -> Result<ResolvedToken, ApiError> {
    let org_id = realm.org_id;
    let resolved = crate::keycloak::scoped(
        realm.clone(),
        resolve_access_token(auth, token, AudienceRule::Any),
    )
    .await?;
    if resolved.claims.kind != TokenSubjectKind::Client
        || resolved.claims.org_id != org_id
        || resolved.claims.downscoped
    {
        return Err(ApiError::invalid_token());
    }
    let Some(config) = crate::keycloak::scoped(realm, token_config(auth, Some(org_id))).await?
    else {
        return Err(ApiError::invalid_token());
    };
    let aud = &resolved.claims.aud;
    let azp = resolved
        .claims
        .extra
        .get("azp")
        .and_then(serde_json::Value::as_str);
    if !aud.is_general(&config.audience(), azp) && !aud.contains("realm-management") {
        return Err(ApiError::invalid_token());
    }
    check_binding(auth, &resolved.claims, token, dpop, certificate).await?;
    Ok(resolved)
}

/// The proof of possession a bound token needs (the TLS client certificate
/// or the DPoP key it names), and that an unbound one came with none.
async fn check_binding(
    auth: &HekatekeyState,
    claims: &AccessTokenClaims,
    token: &str,
    dpop: Option<(&str, &str, &HeaderMap)>,
    certificate: &PresentedCertificate,
) -> Result<(), ApiError> {
    if let Some(x5t) = claims.bound_x5t() {
        if !certificate
            .thumbprint()
            .is_some_and(|presented| thumbprints_match(presented, x5t))
        {
            let description = "this access token is bound to a TLS client certificate: \
                               present it over mutual TLS with that certificate";
            return Err(if dpop.is_some() {
                ApiError::dpop_challenge("invalid_token", description)
            } else {
                ApiError::invalid_token_described(description)
            });
        }
    }
    let bound = claims.bound_jkt();
    let Some((method, path, headers)) = dpop else {
        if bound.is_some() {
            return Err(ApiError::invalid_token_described(
                "this access token is DPoP-bound: present it with the DPoP scheme and a proof",
            ));
        }
        return Ok(());
    };
    let Some(bound) = bound else {
        return Err(ApiError::dpop_challenge(
            "invalid_token",
            "this access token is not DPoP-bound: present it with the Bearer scheme",
        ));
    };
    let Some(config) = token_config(auth, None).await? else {
        return Err(ApiError::invalid_token());
    };
    auth.dpop
        .verify(
            &config,
            headers,
            method,
            path,
            Some(token),
            ProofSite::Resource { bound_to: bound },
        )
        .await
        .map_err(|e| match e {
            hekatekey_resource::dpop::DpopError::Unavailable => {
                internal_error("verifying a DPoP proof", e)
            }
            hekatekey_resource::dpop::DpopError::KeyMismatch => ApiError::dpop_challenge(
                "invalid_token",
                "the DPoP proof is not signed by the key this token is bound to",
            ),
            other => ApiError::dpop_challenge("invalid_dpop_proof", &other.to_string()),
        })?
        .ok_or_else(|| {
            ApiError::dpop_challenge("invalid_dpop_proof", "a DPoP proof is required")
        })?;
    Ok(())
}

/// For a user token issued to an OAuth client rather than to the user's own
/// session (the authorization-code, JWT-bearer or token-exchange grants),
/// through which somebody else acts or may act, or for only part of what the
/// user signed in to: that client's id (see
/// [`super::super::DelegatedToken`]).
pub(crate) fn delegated_client(resolved: &ResolvedToken) -> Option<String> {
    let ResolvedToken {
        principal, claims, ..
    } = resolved;
    match principal {
        Principal::User { .. }
            if claims.client_id != FIRST_PARTY_CLIENT_ID
                || claims.act.is_some()
                || claims.agent_id.is_some()
                || claims.may_act.is_some()
                || resolved.is_partial =>
        {
            Some(claims.client_id.clone())
        }
        _ => None,
    }
}

/// Which audiences [`resolve_access_token`] accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AudienceRule {
    /// Only the default audience: this server's own API.
    Default,
    /// Any audience this deployment issues for (introspection, exchange).
    Any,
}

/// An access token that verified and whose principal is live.
#[derive(Debug)]
pub(crate) struct ResolvedToken {
    pub(crate) principal: Principal,
    pub(crate) claims: AccessTokenClaims,
    /// The token's refresh family (its `sid`), read to check it is live —
    /// for a caller that needs more of it, such as the grant context.
    pub(crate) family: Option<RefreshFamily>,
    /// Whether it carries less than its grant and the user's role allow: it
    /// was exchanged for less (RFC 8693).
    pub(crate) is_partial: bool,
}

/// Verify `token` and check that everything it speaks for is still live:
/// the principal, and every agent in its delegation chain.
pub(crate) async fn resolve_access_token(
    auth: &HekatekeyState,
    token: &str,
    rule: AudienceRule,
) -> Result<ResolvedToken, ApiError> {
    let service = &auth.tokens;
    let Some(config) = token_config(auth, None).await? else {
        return Err(ApiError::invalid_token());
    };
    let verified = match rule {
        AudienceRule::Default => service.verify(&config, token).await,
        AudienceRule::Any => service.verify_any_audience(&config, token).await,
    };
    let claims = match verified {
        Ok(claims) => claims,
        Err(TokenVerifyError::Token(e)) => {
            tracing::debug!(error = %e, "access token refused");
            return Err(ApiError::invalid_token());
        }
        Err(TokenVerifyError::Server(e)) => return Err(internal_error("verifying a token", e)),
    };
    let Live {
        principal,
        family,
        is_partial,
    } = live_principal(auth, &claims).await?;
    // A token never has more than it says, nor than the user is now.
    let mut claims = claims;
    if let Principal::User { role, .. } = &principal {
        claims.role = claims.role.map(|said| said.lesser(*role));
    }
    // Disabled accounts, suspended memberships and suspended organizations
    // stop their tokens at once, as they stop sessions and API keys, and an
    // organization can refuse its tokens by age. A user principal is only
    // ever resolved through `member_standing`, which has just checked all
    // four.
    match &principal {
        Principal::User { .. } => {}
        Principal::ApiKey { .. } | Principal::Agent { .. } => {
            let access = auth
                .storage
                .admin
                .access_state(None, principal.org_id())
                .await
                .map_err(|e| internal_error("checking account access", e))?;
            if access.is_blocked() || access.is_stale(issued_at(claims.iat)) {
                return Err(ApiError::invalid_token());
            }
        }
    }
    Ok(ResolvedToken {
        principal,
        claims,
        family,
        is_partial,
    })
}

/// The moment an `iat` names. One no clock can name is older than any.
pub(crate) fn issued_at(iat: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(iat, 0).unwrap_or(DateTime::<Utc>::MIN_UTC)
}

/// The OAuth client's `notBefore`, in epoch seconds. `0` when the client
/// has none, is not an OAuth client, or this deployment has no Keycloak
/// store. The first-party session client is not an OAuth client.
pub(crate) async fn client_not_before(
    auth: &HekatekeyState,
    client_id: &str,
) -> Result<i64, ApiError> {
    if !hekatekey_identity::oauth_client::looks_like_client_id(client_id) {
        return Ok(0);
    }
    let Some(store) = auth.storage.keycloak.as_deref() else {
        return Ok(0);
    };
    let stored = store
        .client_extras(client_id)
        .await
        .map_err(|e| internal_error("reading a client's notBefore", e))?;
    Ok(match stored {
        Some(serde_json::Value::Object(map)) => {
            hekatekey_identity::keycloak_representation::client::not_before_seconds(&map)
        }
        _ => 0,
    })
}

/// A user's `notBefore`, in epoch seconds. `0` when they have none, or this
/// deployment has no Keycloak store.
pub(crate) async fn user_not_before(
    auth: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<i64, ApiError> {
    let Some(store) = auth.storage.keycloak.as_deref() else {
        return Ok(0);
    };
    let stored = store
        .user_not_before(org_id, &[user_id])
        .await
        .map_err(|e| internal_error("reading a user's notBefore", e))?;
    Ok(stored.get(&user_id).copied().unwrap_or(0))
}

/// Whether a user may act in an organization, and with tokens from when.
pub(crate) struct Standing {
    /// Their role, when they are an active, unsuspended member of an
    /// unsuspended organization with an enabled account.
    pub(crate) role: Option<Role>,
    access: AccessState,
}

impl Standing {
    /// Whether the organization refuses tokens from `issued_at`.
    pub(crate) fn is_stale(&self, issued_at: DateTime<Utc>) -> bool {
        self.access.is_stale(issued_at)
    }

    /// The role a token from `issued_at` still speaks with.
    pub(crate) fn role_for_token(&self, issued_at: DateTime<Utc>) -> Option<Role> {
        self.role.filter(|_| !self.is_stale(issued_at))
    }
}

pub(crate) async fn member_standing(
    auth: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Standing, ApiError> {
    let (membership, access) = auth
        .storage
        .admin
        .member_standing(org_id, user_id)
        .await
        .map_err(|e| internal_error("checking account access", e))?;
    let role = membership
        .filter(|membership| membership.status == MemberStatus::Active && !access.is_blocked())
        .map(|membership| membership.role);
    Ok(Standing { role, access })
}

/// [`Standing::role`], for a caller that holds no token of the user's.
pub(crate) async fn member_in_good_standing(
    auth: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<Role>, ApiError> {
    Ok(member_standing(auth, org_id, user_id).await?.role)
}

/// Agent `agent_id` of `org_id`, when it is active and its sponsor is a
/// member in good standing — the condition for any token of the agent, its
/// own or delegated through it, to be honored. Its `allowed_scopes` are those
/// it may hold now: of the ones it is registered with, an agent sponsored by
/// a member who does not manage the organization has what that member's role
/// holds.
pub(crate) async fn live_agent(
    auth: &HekatekeyState,
    org_id: Uuid,
    agent_id: Uuid,
) -> Result<Option<hekatekey_identity::agent::Agent>, ApiError> {
    let mut agent = match auth.agents.get_agent(org_id, agent_id).await {
        Ok(agent) => agent,
        Err(e) if e.status_code() == 404 => return Ok(None),
        Err(e) => return Err(internal_error("agent lookup", e)),
    };
    if !agent.is_active(Utc::now()) {
        return Ok(None);
    }
    let Some(sponsor) = member_in_good_standing(auth, org_id, agent.sponsor_user_id).await? else {
        return Ok(None);
    };
    if !sponsor.can_manage() {
        let held = role_scopes(auth, org_id, sponsor).await?;
        let mut allowed = agent.allowed_scopes.to_stored();
        allowed.retain(|scope| OPENID_SCOPES.contains(&scope.as_str()) || held.allows(scope));
        agent.allowed_scopes = ScopeSet::from_stored(&allowed);
    }
    Ok(Some(agent))
}

/// `scopes` without the API scopes of `org_id` that `agent` may not hold now
/// (`None`: an agent that is no longer live, which holds none).
pub(crate) async fn within_live_agent(
    auth: &HekatekeyState,
    org_id: Uuid,
    agent: Option<&hekatekey_identity::agent::Agent>,
    mut scopes: Vec<String>,
) -> Result<Vec<String>, ApiError> {
    let settings = auth.org_settings(org_id).await?;
    let api = settings.scope_catalog.scopes();
    scopes.retain(|scope| {
        !is_api_scope(api, scope) || agent.is_some_and(|agent| agent.allowed_scopes.allows(scope))
    });
    Ok(scopes)
}

/// `scopes` without the API scopes agent `agent_id` may not hold now, when a
/// grant is through an agent; an agent that is no longer live holds none.
pub(crate) async fn within_agent(
    auth: &HekatekeyState,
    org_id: Uuid,
    agent_id: Option<Uuid>,
    scopes: Vec<String>,
) -> Result<Vec<String>, ApiError> {
    let Some(agent_id) = agent_id else {
        return Ok(scopes);
    };
    let agent = live_agent(auth, org_id, agent_id).await?;
    within_live_agent(auth, org_id, agent.as_ref(), scopes).await
}

/// What a token's claims stand for now.
pub(super) struct Live {
    principal: Principal,
    family: Option<RefreshFamily>,
    is_partial: bool,
}

impl Live {
    /// One of no user, so of no grant.
    fn alone(principal: Principal) -> Self {
        Live {
            principal,
            family: None,
            is_partial: false,
        }
    }
}

/// `claims.sub` names `local`: it is that id, or the pairwise `sub` a mapper
/// of the scopes this token was issued with writes for it.
async fn subject_is_this_user(
    auth: &HekatekeyState,
    claims: &AccessTokenClaims,
    local: Uuid,
) -> Result<bool, ApiError> {
    if claims.sub == local.to_string() {
        return Ok(true);
    }
    let configuration = match auth
        .keycloak()
        .token_configuration(claims.org_id, &claims.client_id)
        .await
    {
        Ok(configuration) => configuration,
        Err(e) if e.is_not_found() => return Ok(false),
        Err(e) => return Err(internal_error("token client configuration", e)),
    };
    let issued = crate::keycloak::claims::applied_scopes(claims);
    let mut mappers: Vec<_> = configuration
        .named(&issued)
        .flat_map(|scope| scope.mappers.clone())
        .collect();
    mappers.extend(configuration.mappers);
    let client = hekatekey_identity::protocol_mapper::TokenClient {
        client_id: configuration.client_id,
        redirect_uris: configuration.redirect_uris,
        ..Default::default()
    };
    Ok(hekatekey_identity::protocol_mapper::accepts_pairwise_sub(
        &mappers,
        &client,
        &local.to_string(),
        &claims.sub,
    ))
}

/// The refresh family of `claims`. A realm access token keeps it in
/// `grant_id` and uses `sid` for the user session. Any other token still
/// keeps the family in `sid`.
pub(crate) fn refresh_family_id(claims: &AccessTokenClaims) -> Option<Uuid> {
    claims
        .extra
        .get("grant_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok())
        .or(claims.sid)
}

pub(super) async fn live_principal(
    auth: &HekatekeyState,
    claims: &AccessTokenClaims,
) -> Result<Live, ApiError> {
    let service = &auth.tokens;
    let jti = Uuid::parse_str(&claims.jti).map_err(|_| ApiError::invalid_token())?;
    let subject = claims.subject_uuid().ok_or_else(ApiError::invalid_token)?;
    if service
        .refresh
        .is_denied(jti)
        .await
        .map_err(|e| internal_error("access token denylist", e))?
    {
        return Err(ApiError::invalid_token());
    }
    // The client's clock, beside the realm's (checked with the principal).
    // The same second is accepted.
    let client_clock = client_not_before(auth, &claims.client_id).await?;
    if hekatekey_identity::keycloak_representation::client::issued_before(client_clock, claims.iat)
    {
        return Err(ApiError::invalid_token());
    }
    // The kill switch of any agent in the chain ends the token, which holds no
    // more than each of them may now.
    let mut held = claims.scopes();
    if let Some(act) = &claims.act {
        for actor in act.chain() {
            if actor.kind == Some(TokenSubjectKind::Agent) {
                let agent_id =
                    Uuid::parse_str(&actor.sub).map_err(|_| ApiError::invalid_token())?;
                let agent = live_agent(auth, claims.org_id, agent_id)
                    .await?
                    .ok_or_else(ApiError::invalid_token)?;
                held = held.intersect(&agent.allowed_scopes);
            }
        }
    }
    match claims.kind {
        TokenSubjectKind::User => {
            let family = match refresh_family_id(claims) {
                Some(family_id) => {
                    let status = service
                        .refresh
                        .family_status(family_id)
                        .await
                        .map_err(|e| internal_error("token family lookup", e))?
                        .ok_or_else(ApiError::invalid_token)?;
                    let settings = auth.org_settings(status.family.org_id).await?;
                    let live =
                        is_family_live(&status, &settings.tokens.sessions.rule(), Utc::now());
                    let family = status.family;
                    if !live || family.org_id != claims.org_id {
                        return Err(ApiError::invalid_token());
                    }
                    // `sub` is the user id, or the pairwise value this client's
                    // mappers write for that id. A UUID that is neither is
                    // another account.
                    if !subject_is_this_user(auth, claims, family.user_id).await? {
                        return Err(ApiError::invalid_token());
                    }
                    // The user's clock, beside the realm's and the client's.
                    // The same second is accepted. Issuance itself does not
                    // check it: a future clock still signs the user in.
                    let user_clock = user_not_before(auth, family.org_id, family.user_id).await?;
                    if hekatekey_identity::keycloak_representation::client::issued_before(
                        user_clock, claims.iat,
                    ) {
                        return Err(ApiError::invalid_token());
                    }
                    family
                }
                // Every user token belongs to a grant.
                None => return Err(ApiError::invalid_token()),
            };
            let org_id = family.org_id;
            if hekatekey_identity::oauth_client::looks_like_client_id(&claims.client_id) {
                let client = auth
                    .oauth
                    .store
                    .get(&claims.client_id)
                    .await
                    .map_err(|e| internal_error("token client lookup", e))?;
                if client.is_none_or(|client| !client.enabled) {
                    return Err(ApiError::invalid_token());
                }
            }
            let role = member_standing(auth, org_id, family.user_id)
                .await?
                .role_for_token(issued_at(claims.iat))
                .ok_or_else(ApiError::invalid_token)?;
            // The role as of now, not as of issue: a demotion applies to
            // live tokens immediately on this server, and the scopes are
            // never more than both the token and the role allow.
            let role_allowed = role_scopes(auth, org_id, role).await?;
            let scopes = held.intersect(&role_allowed);
            Ok(Live {
                is_partial: claims.downscoped
                    || !family.scopes.intersect(&role_allowed).is_subset_of(&scopes),
                principal: Principal::User {
                    user_id: family.user_id,
                    org_id,
                    role,
                    session_id: family.session_id,
                    scopes,
                },
                family: Some(family),
            })
        }
        TokenSubjectKind::Client
            if hekatekey_identity::oauth_client::looks_like_client_id(&claims.client_id) =>
        {
            // A client-credentials token of an OAuth client: the client
            // must still exist in the token's organization, enabled and with
            // the grant, and never holds more than it is registered for.
            let client = match auth
                .oauth
                .store
                .get_in_org(claims.org_id, &claims.client_id)
                .await
            {
                Ok(client) => client,
                Err(e) if e.is_not_found() => return Err(ApiError::invalid_token()),
                Err(e) => return Err(internal_error("token client lookup", e)),
            };
            if !client.enabled || !client.allows_grant(GRANT_CLIENT_CREDENTIALS) {
                return Err(ApiError::invalid_token());
            }
            let expected = match auth.storage.keycloak.as_deref() {
                None => client_subject_uuid(&client.client_id),
                // Disabling the service account ends its tokens at once,
                // and one made anew is not the one an older token is of.
                Some(store) => {
                    store
                        .client_service_account(&client.client_id)
                        .await
                        .map_err(|e| internal_error("reading a service account", e))?
                        .filter(|a| a.enabled && a.created_at.timestamp() <= claims.iat)
                        .ok_or_else(ApiError::invalid_token)?
                        .user_id
                }
            };
            if subject != expected {
                return Err(ApiError::invalid_token());
            }
            Ok(Live::alone(Principal::ApiKey {
                client_id: subject,
                org_id: claims.org_id,
                scopes: held.intersect(&crate::clients::jwt_bearer::registered_scopes(&client)),
            }))
        }
        TokenSubjectKind::Client => {
            let client = match auth.clients.get_client(claims.org_id, subject).await {
                Ok(client) => client,
                Err(e) if e.status_code() == 404 => return Err(ApiError::invalid_token()),
                Err(e) => return Err(internal_error("token client lookup", e)),
            };
            if client.revoked_at.is_some() {
                return Err(ApiError::invalid_token());
            }
            Ok(Live::alone(Principal::ApiKey {
                client_id: client.client_id,
                org_id: client.org_id,
                scopes: held.intersect(&client.scopes),
            }))
        }
        TokenSubjectKind::Agent => {
            let agent = live_agent(auth, claims.org_id, subject)
                .await?
                .ok_or_else(ApiError::invalid_token)?;
            Ok(Live::alone(Principal::Agent {
                agent_id: agent.agent_id,
                org_id: agent.org_id,
                sponsor_user_id: agent.sponsor_user_id,
                scopes: held.intersect(&agent.allowed_scopes),
            }))
        }
    }
}
