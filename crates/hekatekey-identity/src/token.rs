//! Short-lived, self-contained access tokens: JWTs (RFC 7519) in the JWT
//! access-token profile's shape (RFC 9068 — `typ: at+jwt`), signed ES256 or
//! RS256 by a [`crate::signing_key::TokenSigner`], plus the verifier any
//! service can run against the published JWKS without calling back to the
//! issuer. [`sign_jws`] and [`verify_jws`] are the shared JWS layer the ID
//! tokens of [`crate::oidc`] use too.
//!
//! This is the token-minting layer [`crate::session`]'s doc comment says a
//! host may put in front of the server-side session. It sits ALONGSIDE the
//! session and the API key, it does not replace either: a browser keeps its
//! session cookie; an access token is what that session (or a service
//! account, through the client-credentials grant) hands to something that
//! cannot hold a cookie or should not see a long-lived secret.
//!
//! # Claims
//!
//! [`AccessTokenClaims`]: the registered claims (`iss`, `sub`, `aud`,
//! `exp`, `iat`, `nbf`, `jti`), plus `org_id` (the organization — every token is
//! for exactly one organization, never "any"), `scope` (space-separated,
//! RFC 8693 §4.2 / RFC 9068 §2.2.3 spelling, see
//! [`crate::client::Scope`]), `client_id`, and for a user token `role` and
//! `sid` — the refresh-token FAMILY id, never the session id: the session
//! id is itself a bearer credential (it is the cookie's value), and a
//! token's payload is readable by anyone holding it.
//!
//! # Verification
//!
//! [`verify_access_token`] checks, in order: size bound; exactly three
//! segments; a header that is strict JSON with unique member names, whose
//! `alg` is on the allowlist
//! ([`crate::signing_key::SigningAlgorithm::parse`] — `none`/`HS256`/
//! anything else rejected before any key is looked at), that carries no
//! `crit` (no JWS extension is understood here, so any critical one is
//! refused, RFC 7515 §4.1.11) and whose `typ` is `at+jwt` (or
//! `application/at+jwt`, RFC 7515 §4.1.9); a `kid` present in the supplied JWKS (absent -> a distinct
//! [`TokenError::UnknownKey`], so a caller knows to refetch the JWKS once
//! and retry); the signature; then `iss`, `aud`, `exp`/`nbf`/`iat` with a
//! small leeway. Signature before claims: nothing in an unverified payload
//! is trusted, or even parsed as claims.
//!
//! What it does NOT check is whether the token was revoked — a
//! self-contained token cannot know that. A resource server that must honor
//! revocation before `exp` asks the issuer (introspection, RFC 7662); one
//! that can live with up to one access-token lifetime of staleness does
//! not. See the crate README ("Access tokens") for which the reference
//! server does.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::client::ScopeSet;
use crate::role::Role;
use crate::signing_key::{Jwks, SigningAlgorithm, TokenSigner};
use hekatekey_core::Error;

/// The JWS `typ` of an access token (RFC 9068 §2.1). Checked on
/// verification so an ID token or any other JWT signed by the same key can
/// never be replayed as an access token.
pub const ACCESS_TOKEN_TYP: &str = "at+jwt";

/// The longest token this server signs and any verifier reads: refusing
/// bigger input before base64-decoding it keeps a verifier from allocating
/// and hashing megabytes per request. An ML-DSA-87 signature (6 KiB encoded)
/// next to the longest `authorization_details` (22 KiB encoded) fits.
pub const MAX_TOKEN_BYTES: usize = crate::jose::MAX_JWS_BYTES;

/// Default clock-skew tolerance on `exp`/`nbf`/`iat`.
pub const DEFAULT_LEEWAY_SECONDS: i64 = 30;

/// Who a token speaks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenSubjectKind {
    /// A signed-in member; `sub` is their user id.
    User,
    /// A service account (client-credentials grant); `sub` is the client
    /// id.
    Client,
    /// An AI agent or other automated principal owned by a human sponsor
    /// (see `crate::agent`); `sub` is the agent id.
    Agent,
}

impl TokenSubjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TokenSubjectKind::User => "user",
            TokenSubjectKind::Client => "client",
            TokenSubjectKind::Agent => "agent",
        }
    }
}

/// `cnf` (RFC 7800) of a sender-constrained token: the RFC 7638 thumbprint
/// of the DPoP key it is bound to (RFC 9449 §6.1), and/or the SHA-256
/// thumbprint of the TLS client certificate it is bound to (RFC 8705
/// §3.1). Each binding present must be proven, each by its own mechanism:
/// a certificate never stands in for a DPoP proof, nor the reverse.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jkt: Option<String>,
    #[serde(rename = "x5t#S256", default, skip_serializing_if = "Option::is_none")]
    pub x5t_s256: Option<String>,
}

impl Confirmation {
    /// A `cnf` with the given bindings; `None` when there are none.
    pub fn of(jkt: Option<String>, x5t_s256: Option<String>) -> Option<Self> {
        (jkt.is_some() || x5t_s256.is_some()).then_some(Confirmation { jkt, x5t_s256 })
    }
}

/// `act` (RFC 8693 §4.1): who is acting for the subject — and, nested, who
/// acted before them. Only the outermost actor is the current one; the
/// nested ones are history, never a basis for an access decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorClaim {
    /// The actor's id (an agent, client or user id).
    pub sub: String,
    /// What kind of principal `sub` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<TokenSubjectKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActorClaim>>,
}

impl ActorClaim {
    /// This actor and every prior one, current first.
    pub fn chain(&self) -> Vec<&ActorClaim> {
        let mut out = vec![self];
        let mut next = self.act.as_deref();
        while let Some(actor) = next {
            out.push(actor);
            next = actor.act.as_deref();
        }
        out
    }

    /// How many actors the chain holds.
    pub fn depth(&self) -> usize {
        self.chain().len()
    }
}

/// `may_act` (RFC 8693 §4.4): the party the subject authorized to act for
/// it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MayAct {
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<TokenSubjectKind>,
    /// Where it may act: the audience of the token the subject handed over,
    /// when that was not the deployment as a whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
}

/// `aud` may be one string or an array (RFC 7519 §4.1.3); this crate mints
/// the single-string form and accepts both. An empty audience is omitted
/// from the token: Keycloak leaves `aud` out when no audience mapper adds one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Default for Audience {
    fn default() -> Self {
        Audience::Many(Vec::new())
    }
}

impl Audience {
    pub fn is_empty(&self) -> bool {
        match self {
            Audience::One(aud) => aud.is_empty(),
            Audience::Many(auds) => auds.is_empty(),
        }
    }

    pub fn contains(&self, wanted: &str) -> bool {
        match self {
            Audience::One(aud) => aud == wanted,
            Audience::Many(auds) => auds.iter().any(|aud| aud == wanted),
        }
    }

    /// Whether `wanted` is all of it: a token for the default audience alone
    /// is for the deployment as a whole, one that names a resource besides
    /// is for what it names.
    pub fn is_only(&self, wanted: &str) -> bool {
        match self {
            Audience::One(aud) => aud == wanted,
            Audience::Many(auds) => !auds.is_empty() && auds.iter().all(|aud| aud == wanted),
        }
    }

    /// Whether this audience is for the deployment as a whole: every entry is
    /// the default audience, the issuing client (`azp`), or `"account"`.
    /// Naming none of them is the same. Keycloak omits the issuer from
    /// `aud`; a realm token that names no other resource is still for the realm.
    pub fn is_general(&self, default_audience: &str, azp: Option<&str>) -> bool {
        let compat = |aud: &str| {
            aud == default_audience || azp.is_some_and(|client| aud == client || aud == "account")
        };
        match self {
            Audience::One(aud) => aud.is_empty() || compat(aud),
            Audience::Many(auds) => auds.iter().all(|aud| compat(aud)),
        }
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// The payload of an access token. Field names are the wire names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    /// The user id or client id (see [`Self::kind`]), as a UUID string.
    pub sub: String,
    /// Absent when no audience was granted. A missing claim reads back as empty.
    #[serde(default, skip_serializing_if = "Audience::is_empty")]
    pub aud: Audience,
    pub exp: i64,
    pub iat: i64,
    pub nbf: i64,
    /// Unique per token (UUIDv4) — what the revocation endpoint's denylist
    /// keys on.
    pub jti: String,
    /// The organization this token acts within.
    pub org_id: Uuid,
    /// Space-separated scope names (`invoices:read reports`), sorted.
    pub scope: String,
    /// RFC 9068 §2.2 — the client the token was issued to. For a token
    /// obtained from a first-party session this is
    /// [`FIRST_PARTY_CLIENT_ID`].
    pub client_id: String,
    pub kind: TokenSubjectKind,
    /// A user token's role in [`Self::org_id`] at the moment of issue.
    /// Informational for a resource server; a server that authorizes on it
    /// accepts up to one token lifetime of staleness after a role change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    /// A user token's refresh-token family (see [`crate::refresh`]) — lets
    /// the issuer find, and revoke, every token of one sign-in at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<Uuid>,
    /// When the user last actively authenticated (RFC 9068 §2.2.1), for a
    /// token from the authorization-code grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    /// Authentication context class (RFC 9068 §2.2.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Authentication methods (RFC 8176 values, RFC 9068 §2.2.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
    /// RFC 9449 §6.1: the DPoP key this token is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
    /// RFC 8693 §4.1: the delegation chain, when someone acts for `sub`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    /// RFC 8693 §4.4: who `sub` authorized to act for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub may_act: Option<MayAct>,
    /// The agent this token speaks for or through: the subject of an agent
    /// token, or the current actor of a delegated token when that actor is
    /// an agent. Lets a resource tell automated traffic apart without
    /// walking `act`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    /// RFC 9396 §9.1: the authorization details the token was granted for
    /// (those for its audience), when the grant carried any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_details: Option<serde_json::Value>,
    /// Whether this token was minted through RFC 8693 downscoping; stays
    /// immutable even if the holder's role or role scopes later change.
    #[serde(default, skip_serializing_if = "is_false")]
    pub downscoped: bool,
    /// Further claims a profile of this server adds (the Keycloak-compatible
    /// realm routes add `typ`, `azp`, `preferred_username`, `realm_access`
    /// and `resource_access`). Empty for a plain Hekatekey token.
    #[serde(flatten, default)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// `client_id` of a token minted for a first-party signed-in session, not
/// for a registered client.
pub const FIRST_PARTY_CLIENT_ID: &str = "hekatekey-session";

impl AccessTokenClaims {
    /// The scopes in [`Self::scope`]. Malformed names grant nothing, the
    /// same rule [`ScopeSet::from_stored`] applies.
    pub fn scopes(&self) -> ScopeSet {
        ScopeSet::from_stored(&self.scope.split_ascii_whitespace().collect::<Vec<_>>())
    }

    pub fn subject_uuid(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.sub).ok()
    }

    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        DateTime::from_timestamp(self.exp, 0)
    }
}

/// The space-separated spelling of `scopes`, sorted.
pub fn scope_string(scopes: &ScopeSet) -> String {
    scopes.to_stored().join(" ")
}

/// Parse a space-separated scope request strictly: a malformed name is an
/// error (`None`), not silently dropped — see
/// [`crate::client::Scope::parse`].
pub fn parse_scope_string(raw: &str) -> Option<ScopeSet> {
    ScopeSet::parse(&raw.split_ascii_whitespace().collect::<Vec<_>>()).ok()
}

/// Whether every scope in `requested` is also in `granted`.
pub fn is_subset(requested: &ScopeSet, granted: &ScopeSet) -> bool {
    requested.is_subset_of(granted)
}

/// What a caller decides about a token before minting it; the timing and
/// id claims are filled in by [`AccessTokenClaims::new`].
#[derive(Clone, Debug)]
pub struct AccessTokenGrant {
    pub issuer: String,
    pub audience: String,
    pub kind: TokenSubjectKind,
    pub subject: Uuid,
    pub org_id: Uuid,
    pub scopes: ScopeSet,
    pub client_id: String,
    pub role: Option<Role>,
    pub family_id: Option<Uuid>,
    pub ttl: Duration,
    /// Further audiences besides [`Self::audience`] (RFC 8707: one per
    /// requested resource). Empty: `aud` is the single string.
    pub more_audiences: Vec<String>,
    pub auth_time: Option<i64>,
    pub acr: Option<String>,
    pub amr: Option<Vec<String>>,
}

impl AccessTokenClaims {
    /// Claims for `grant`, issued at `now`, with a fresh random `jti`.
    pub fn new(grant: AccessTokenGrant, now: DateTime<Utc>) -> Self {
        let iat = now.timestamp();
        let aud = if grant.more_audiences.is_empty() {
            Audience::One(grant.audience)
        } else {
            let mut all = vec![grant.audience];
            for extra in grant.more_audiences {
                if !all.contains(&extra) {
                    all.push(extra);
                }
            }
            Audience::Many(all)
        };
        AccessTokenClaims {
            iss: grant.issuer,
            sub: grant.subject.to_string(),
            aud,
            exp: iat + grant.ttl.num_seconds(),
            iat,
            nbf: iat,
            jti: Uuid::new_v4().to_string(),
            org_id: grant.org_id,
            scope: scope_string(&grant.scopes),
            client_id: grant.client_id,
            kind: grant.kind,
            role: grant.role,
            sid: grant.family_id,
            auth_time: grant.auth_time,
            acr: grant.acr,
            amr: grant.amr,
            cnf: None,
            act: None,
            may_act: None,
            agent_id: None,
            authorization_details: None,
            downscoped: false,
            extra: serde_json::Map::new(),
        }
    }

    /// The DPoP key thumbprint this token is bound to, if any.
    pub fn bound_jkt(&self) -> Option<&str> {
        self.cnf.as_ref().and_then(|cnf| cnf.jkt.as_deref())
    }

    /// The `x5t#S256` of the TLS client certificate this token is bound
    /// to, if any (RFC 8705 §3.1).
    pub fn bound_x5t(&self) -> Option<&str> {
        self.cnf.as_ref().and_then(|cnf| cnf.x5t_s256.as_deref())
    }
}

/// A JOSE header as this crate writes and reads it. Deserializing refuses
/// duplicate member names for the members it knows (serde's derive does),
/// ignores unknown non-critical ones (RFC 7515 §4), and keeps `crit` so it
/// can be refused.
#[derive(Serialize, Deserialize)]
struct Header {
    alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    crit: Option<serde_json::Value>,
}

/// Sign `claims` with `signer` into a compact JWS whose header carries the
/// signer's `alg` and `kid` and, when given, `typ`. The one place this
/// crate produces a JWS: access tokens, ID tokens and signed UserInfo
/// responses all go through it.
#[tracing::instrument(skip_all, name = "identity.token.sign_jws", fields(alg = %signer.alg().as_str()))]
pub async fn sign_jws<T: Serialize>(
    signer: &dyn TokenSigner,
    typ: Option<&str>,
    claims: &T,
) -> Result<String, Error> {
    let header = Header {
        alg: signer.alg().as_str().to_string(),
        typ: typ.map(str::to_string),
        kid: Some(signer.kid().to_string()),
        crit: None,
    };
    let signing_input = format!("{}.{}", encode_json(&header)?, encode_json(claims)?);
    let signature = signer.sign(signing_input.as_bytes()).await?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

/// Sign `claims` with `signer` into a compact JWS, unless it would be longer
/// than any verifier reads ([`MAX_TOKEN_BYTES`]).
pub async fn mint_access_token(
    signer: &dyn TokenSigner,
    claims: &AccessTokenClaims,
) -> Result<String, Error> {
    let token = sign_jws(signer, Some(ACCESS_TOKEN_TYP), claims).await?;
    if token.len() > MAX_TOKEN_BYTES {
        return Err(Error::Internal(format!(
            "an access token of {} bytes would be refused: the limit is {MAX_TOKEN_BYTES}",
            token.len()
        )));
    }
    Ok(token)
}

/// How many bytes of further claims fit in a token signed under `alg` that
/// says `claims` already, for it to stay within [`MAX_TOKEN_BYTES`].
pub fn claim_budget<T: Serialize>(alg: SigningAlgorithm, claims: &T) -> Result<usize, Error> {
    /// The header, whatever its `kid`, and the claims written after the
    /// budget is taken.
    const RESERVED: usize = 512;
    let encoded = |bytes: usize| (bytes * 4).div_ceil(3);
    let taken = serde_json::to_vec(claims)
        .map_err(|e| Error::Internal(format!("encoding claims: {e}")))?
        .len();
    let payload = MAX_TOKEN_BYTES.saturating_sub(encoded(alg.signature_bytes())) / 4 * 3;
    Ok(payload.saturating_sub(taken + RESERVED))
}

/// Whether a JOSE `typ` value names `expected` (a media type without the
/// `application/` prefix). RFC 7515 §4.1.9: a value without `/` means
/// `application/<value>`; media types compare case-insensitively.
pub fn typ_matches(typ: &str, expected: &str) -> bool {
    let typ = typ.to_ascii_lowercase();
    let typ = typ.strip_prefix("application/").unwrap_or(&typ);
    typ == expected.to_ascii_lowercase()
}

/// A JWS whose signature verified against a key of the supplied JWKS.
#[derive(Clone, Debug)]
pub struct VerifiedJws {
    pub alg: SigningAlgorithm,
    pub kid: String,
    pub typ: Option<String>,
    /// The decoded payload, not yet parsed as claims.
    pub payload: Vec<u8>,
}

/// Verify a compact JWS against `jwks`: size bound, three segments, a
/// strict-JSON header with an allowed `alg`, no `crit`, a `kid` naming a key
/// of `jwks` published for that same `alg`, and the signature. Claims are
/// the caller's business — nothing in the payload is interpreted here.
#[tracing::instrument(skip_all, name = "identity.token.verify_jws")]
pub fn verify_jws(token: &str, jwks: &Jwks) -> Result<VerifiedJws, TokenError> {
    verify_jws_with_pqc(token, jwks, false)
}

/// Like [`verify_jws`], rejecting classical signature algorithms when
/// `pqc_only` is `true` (only NIST FIPS 204 `ML-DSA-65` and `ML-DSA-87` are
/// accepted).
#[tracing::instrument(skip_all, name = "identity.token.verify_jws_with_pqc")]
pub fn verify_jws_with_pqc(
    token: &str,
    jwks: &Jwks,
    pqc_only: bool,
) -> Result<VerifiedJws, TokenError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(TokenError::Malformed);
    }
    let mut segments = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Err(TokenError::Malformed);
    };
    let header: Header = decode_json(header_b64)?;
    let alg = SigningAlgorithm::parse(&header.alg).ok_or(TokenError::AlgorithmNotAllowed)?;
    if pqc_only && !alg.is_post_quantum() {
        return Err(TokenError::AlgorithmNotAllowed);
    }
    if header.crit.is_some() {
        return Err(TokenError::Malformed);
    }
    let kid = header.kid.ok_or(TokenError::Malformed)?;
    let jwk = jwks
        .find(&kid)
        .ok_or_else(|| TokenError::UnknownKey(kid.clone()))?;
    // The key's own algorithm must be the header's: a key published for
    // one algorithm is never used to check a signature under another.
    if SigningAlgorithm::parse(&jwk.alg) != Some(alg) {
        return Err(TokenError::AlgorithmNotAllowed);
    }
    let signature = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| TokenError::Malformed)?;
    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    if !jwk.verify(alg, &token.as_bytes()[..signing_input_len], &signature) {
        return Err(TokenError::BadSignature);
    }
    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| TokenError::Malformed)?;
    Ok(VerifiedJws {
        alg,
        kid,
        typ: header.typ,
        payload,
    })
}

fn encode_json<T: Serialize>(value: &T) -> Result<String, Error> {
    serde_json::to_vec(value)
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|e| Error::Internal(format!("serializing a token: {e}")))
}

/// Why a token was refused. Deliberately coarse on the wire (a resource
/// server answers 401 for all of them); the variants exist for logs and
/// for [`Self::UnknownKey`]'s refetch-and-retry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("malformed token")]
    Malformed,
    #[error("token algorithm not allowed")]
    AlgorithmNotAllowed,
    #[error("not an access token")]
    WrongType,
    #[error("no published key with kid {0}")]
    UnknownKey(String),
    #[error("bad signature")]
    BadSignature,
    #[error("wrong issuer")]
    WrongIssuer,
    #[error("wrong audience")]
    WrongAudience,
    #[error("token expired")]
    Expired,
    #[error("token not yet valid")]
    NotYetValid,
    #[error("issued to a client that no longer exists")]
    UnknownClient,
}

/// What a verifier expects of a token.
#[derive(Clone, Debug)]
pub struct VerifyOptions {
    pub issuer: String,
    pub audience: String,
    pub leeway: Duration,
    pub now: DateTime<Utc>,
    /// When true, only post-quantum signature algorithms (`ML-DSA-65`,
    /// `ML-DSA-87`) are accepted.
    pub pqc_only: bool,
    /// Accept the token whatever `aud` it carries, including none.
    pub skip_audience: bool,
}

impl VerifyOptions {
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        VerifyOptions {
            issuer: issuer.into(),
            audience: audience.into(),
            leeway: Duration::seconds(DEFAULT_LEEWAY_SECONDS),
            now: Utc::now(),
            pqc_only: false,
            skip_audience: false,
        }
    }
}

/// Verify an access token against `jwks`. See the module doc comment for
/// exactly what is and is not checked.
#[tracing::instrument(skip_all, name = "identity.token.verify_access_token")]
pub fn verify_access_token(
    token: &str,
    jwks: &Jwks,
    options: &VerifyOptions,
) -> Result<AccessTokenClaims, TokenError> {
    // The type is checked from the header before the signature, so an ID
    // token signed by the same key is refused as "not an access token".
    let header_b64 = token.split('.').next().unwrap_or_default();
    if token.len() <= MAX_TOKEN_BYTES && token.split('.').count() == 3 {
        let header: Header = decode_json(header_b64)?;
        let Some(alg) = SigningAlgorithm::parse(&header.alg) else {
            return Err(TokenError::AlgorithmNotAllowed);
        };
        if options.pqc_only && !alg.is_post_quantum() {
            return Err(TokenError::AlgorithmNotAllowed);
        }
        if !header
            .typ
            .as_deref()
            .is_some_and(|typ| typ_matches(typ, ACCESS_TOKEN_TYP))
        {
            return Err(TokenError::WrongType);
        }
    }
    let verified = verify_jws(token, jwks)?;
    let claims: AccessTokenClaims =
        serde_json::from_slice(&verified.payload).map_err(|_| TokenError::Malformed)?;
    if claims.iss != options.issuer {
        return Err(TokenError::WrongIssuer);
    }
    if !options.skip_audience && !claims.aud.contains(&options.audience) {
        return Err(TokenError::WrongAudience);
    }
    let now = options.now.timestamp();
    let leeway = options.leeway.num_seconds();
    if claims.exp <= now - leeway {
        return Err(TokenError::Expired);
    }
    if claims.nbf > now + leeway || claims.iat > now + leeway {
        return Err(TokenError::NotYetValid);
    }
    Ok(claims)
}

fn decode_json<T: serde::de::DeserializeOwned>(segment: &str) -> Result<T, TokenError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| TokenError::Malformed)?;
    serde_json::from_slice(&bytes).map_err(|_| TokenError::Malformed)
}

/// Whether `raw` has the shape of a compact JWS (three dot-separated
/// segments). A cheap routing test for a caller that accepts several kinds
/// of bearer credential — not a validity check.
pub fn looks_like_jwt(raw: &str) -> bool {
    raw.len() <= MAX_TOKEN_BYTES && raw.split('.').count() == 3
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing_key::{
        generate_signing_key_for, open_signer, publishable_jwks, KeyEncryptionKey,
        KeyEncryptionKeyRing, SigningKey, SigningKeyState,
    };

    const ISS: &str = "https://id.example.test";

    struct Fixture {
        signer: std::sync::Arc<dyn TokenSigner>,
        jwks: Jwks,
    }

    fn fixture() -> Fixture {
        fixture_for(SigningAlgorithm::Es256)
    }

    fn fixture_for(alg: SigningAlgorithm) -> Fixture {
        let kek = KeyEncryptionKey::from_bytes(&[5u8; 32]).unwrap();
        let new = generate_signing_key_for(alg, &kek).unwrap();
        let ring = KeyEncryptionKeyRing::new(kek);
        let key = SigningKey {
            kid: new.kid.clone(),
            alg: new.alg,
            state: SigningKeyState::Active,
            public_jwk: new.public_jwk,
            created_at: Utc::now(),
            activated_at: Some(Utc::now()),
            activate_after: None,
            retire_after: None,
            retired_at: None,
        };
        let signer = open_signer(&ring, &key, &new.sealed_private).unwrap();
        Fixture {
            signer,
            jwks: publishable_jwks(&[key], Utc::now()),
        }
    }

    fn grant() -> AccessTokenGrant {
        AccessTokenGrant {
            issuer: ISS.to_string(),
            audience: ISS.to_string(),
            kind: TokenSubjectKind::User,
            subject: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            scopes: ScopeSet::parse(&["read", "run"]).unwrap(),
            client_id: FIRST_PARTY_CLIENT_ID.to_string(),
            role: Some(Role::Member),
            family_id: Some(Uuid::now_v7()),
            ttl: Duration::minutes(10),
            more_audiences: Vec::new(),
            auth_time: None,
            acr: None,
            amr: None,
        }
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn mint(fixture: &Fixture, claims: &AccessTokenClaims) -> String {
        block_on(mint_access_token(fixture.signer.as_ref(), claims)).unwrap()
    }

    fn b64(value: &serde_json::Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn a_minted_token_verifies_and_round_trips_its_claims() {
        let fixture = fixture();
        let claims = AccessTokenClaims::new(grant(), Utc::now());
        let token = mint(&fixture, &claims);
        assert!(looks_like_jwt(&token));
        let verified =
            verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)).unwrap();
        assert_eq!(verified, claims);
        assert_eq!(
            verified.scopes(),
            ScopeSet::parse(&["read", "run"]).unwrap()
        );
        assert_eq!(verified.scope, "read run");
        assert_eq!(verified.exp - verified.iat, 600);
    }

    // req: oauth-2.1-7.4-b
    #[test]
    fn the_payload_never_carries_a_session_id() {
        // `sid` is the refresh family, which is not a credential. Nothing
        // else in the claims set is a session id either — checked by shape.
        let claims = AccessTokenClaims::new(grant(), Utc::now());
        let json = serde_json::to_value(&claims).unwrap();
        let keys: Vec<&String> = json.as_object().unwrap().keys().collect();
        for key in keys {
            assert!(
                [
                    "iss",
                    "sub",
                    "aud",
                    "exp",
                    "iat",
                    "nbf",
                    "jti",
                    "org_id",
                    "scope",
                    "client_id",
                    "kind",
                    "role",
                    "sid",
                    "auth_time",
                    "acr",
                    "amr"
                ]
                .contains(&key.as_str()),
                "unexpected claim {key}"
            );
        }
    }

    // req: rfc9068-4-h, rfc9068-4-i, rfc7519-4.1.3-a, rfc7519-7.3-a
    #[test]
    fn issuer_and_audience_must_match() {
        let fixture = fixture();
        let token = mint(&fixture, &AccessTokenClaims::new(grant(), Utc::now()));
        assert_eq!(
            verify_access_token(&token, &fixture.jwks, &VerifyOptions::new("https://x", ISS)),
            Err(TokenError::WrongIssuer)
        );
        assert_eq!(
            verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, "other-api")),
            Err(TokenError::WrongAudience)
        );
    }

    // req: rfc9068-4-m, rfc7519-4.1.4-a, rfc7519-4.1.4-b, rfc7519-4.1.5-a, rfc7519-4.1.5-b
    // req: rfc6750-5.2-f, rfc7662-4-b, rfc7662-4-c
    #[test]
    fn expiry_and_not_before_are_checked_with_a_small_leeway() {
        let fixture = fixture();
        let issued = Utc::now() - Duration::minutes(10) - Duration::seconds(10);
        let token = mint(&fixture, &AccessTokenClaims::new(grant(), issued));
        // Expired 10s ago: inside the 30s leeway.
        assert!(verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)).is_ok());
        let mut strict = VerifyOptions::new(ISS, ISS);
        strict.leeway = Duration::zero();
        assert_eq!(
            verify_access_token(&token, &fixture.jwks, &strict),
            Err(TokenError::Expired)
        );

        let future = mint(
            &fixture,
            &AccessTokenClaims::new(grant(), Utc::now() + Duration::minutes(5)),
        );
        assert_eq!(
            verify_access_token(&future, &fixture.jwks, &VerifyOptions::new(ISS, ISS)),
            Err(TokenError::NotYetValid)
        );
    }

    #[test]
    fn every_token_minted_is_short_enough_to_verify() {
        use crate::authorization_details::MAX_PARAMETER_BYTES;
        let fixture = fixture_for(SigningAlgorithm::MlDsa87);
        let with_details = |bytes: usize| {
            let mut claims = AccessTokenClaims::new(grant(), Utc::now());
            claims.authorization_details =
                Some(serde_json::json!([{ "type": "x", "note": "a".repeat(bytes) }]));
            claims
        };
        let token = mint(&fixture, &with_details(MAX_PARAMETER_BYTES));
        assert!(looks_like_jwt(&token));
        verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)).unwrap();
        let too_long = with_details(MAX_TOKEN_BYTES);
        assert!(block_on(mint_access_token(fixture.signer.as_ref(), &too_long)).is_err());
    }

    #[test]
    fn an_unknown_kid_is_distinguishable_so_the_caller_can_refetch() {
        let fixture = fixture();
        let token = mint(&fixture, &AccessTokenClaims::new(grant(), Utc::now()));
        let other = self::fixture();
        assert!(matches!(
            verify_access_token(&token, &other.jwks, &VerifyOptions::new(ISS, ISS)),
            Err(TokenError::UnknownKey(_))
        ));
    }

    // req: rfc9068-4-k, rfc9068-2.1-c, rfc7518-3.6-b, rfc7518-3.6-c, rfc7518-3.6-d
    #[test]
    fn alg_none_and_hmac_are_refused_before_any_key_is_consulted() {
        let fixture = fixture();
        let claims = AccessTokenClaims::new(grant(), Utc::now());
        let payload = b64(&serde_json::to_value(&claims).unwrap());
        for alg in ["none", "HS256", "PS256", "es256"] {
            let header = b64(&serde_json::json!({
                "alg": alg, "typ": "at+jwt", "kid": fixture.signer.kid()
            }));
            let token = format!("{header}.{payload}.");
            assert_eq!(
                verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)),
                Err(TokenError::AlgorithmNotAllowed),
                "{alg}"
            );
        }
    }

    // req: rfc7515-5.2-a, rfc9068-4-j, oauth-2.1-1.4.2-c, oauth-2.1-1.4-b, rfc6749-10.3-c
    // req: rfc6750-5.2-b, rfc7662-4-e
    #[test]
    fn a_tampered_payload_fails_the_signature() {
        let fixture = fixture();
        let token = mint(&fixture, &AccessTokenClaims::new(grant(), Utc::now()));
        let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
        let mut claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&parts[1]).unwrap()).unwrap();
        claims["scope"] = "read run author".into();
        parts[1] = b64(&claims);
        let forged = parts.join(".");
        assert_eq!(
            verify_access_token(&forged, &fixture.jwks, &VerifyOptions::new(ISS, ISS)),
            Err(TokenError::BadSignature)
        );
    }

    #[test]
    fn a_jwt_that_is_not_an_access_token_is_refused() {
        let fixture = fixture();
        let claims = AccessTokenClaims::new(grant(), Utc::now());
        let header = Header {
            alg: "ES256".to_string(),
            typ: Some("JWT".to_string()),
            kid: Some(fixture.signer.kid().to_string()),
            crit: None,
        };
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let signature = block_on(fixture.signer.sign(signing_input.as_bytes())).unwrap();
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));
        assert_eq!(
            verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)),
            Err(TokenError::WrongType)
        );
    }

    #[test]
    fn garbage_and_oversized_input_is_malformed_not_a_panic() {
        let fixture = fixture();
        let options = VerifyOptions::new(ISS, ISS);
        for token in ["", "a.b", "a.b.c.d", "!!!.###.$$$", "e30.e30.e30"] {
            assert!(verify_access_token(token, &fixture.jwks, &options).is_err());
        }
        let huge = "a".repeat(MAX_TOKEN_BYTES + 1);
        assert_eq!(
            verify_access_token(&huge, &fixture.jwks, &options),
            Err(TokenError::Malformed)
        );
    }

    fn signed_with(fixture: &Fixture, header: serde_json::Value, payload: &[u8]) -> String {
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let signature = block_on(fixture.signer.sign(signing_input.as_bytes())).unwrap();
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn claims_json() -> Vec<u8> {
        serde_json::to_vec(&AccessTokenClaims::new(grant(), Utc::now())).unwrap()
    }

    // req: rfc7515-4.1.11-d, rfc7519-7.2-a
    #[test]
    fn a_critical_header_extension_is_refused() {
        let fixture = fixture();
        let token = signed_with(
            &fixture,
            serde_json::json!({"alg": "ES256", "typ": "at+jwt", "kid": fixture.signer.kid(),
                "crit": ["exp"], "exp": 1}),
            &claims_json(),
        );
        assert_eq!(
            verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)),
            Err(TokenError::Malformed)
        );
    }

    // req: rfc7515-4.1.9-b, rfc9068-4-f, rfc7515-4-c
    #[test]
    fn the_typ_may_carry_the_application_prefix_and_unknown_headers_are_ignored() {
        let fixture = fixture();
        let token = signed_with(
            &fixture,
            serde_json::json!({"alg": "ES256", "typ": "application/at+JWT",
                "kid": fixture.signer.kid(), "x-unknown": true}),
            &claims_json(),
        );
        assert!(verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)).is_ok());
        let token = signed_with(
            &fixture,
            serde_json::json!({"alg": "ES256", "typ": "jwt", "kid": fixture.signer.kid()}),
            &claims_json(),
        );
        assert_eq!(
            verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)),
            Err(TokenError::WrongType)
        );
    }

    // req: rfc7515-4-b, rfc7515-10.12-a, rfc7515-10.12-b, rfc7515-4.1.1-a, rfc7515-5.2-b, rfc7519-4-b
    #[test]
    fn duplicate_members_trailing_data_and_a_missing_alg_are_malformed() {
        let fixture = fixture();
        let kid = fixture.signer.kid().to_string();
        let raw_header = format!(r#"{{"alg":"ES256","alg":"ES256","typ":"at+jwt","kid":"{kid}"}}"#);
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(raw_header.as_bytes()),
            URL_SAFE_NO_PAD.encode(claims_json())
        );
        let signature = block_on(fixture.signer.sign(signing_input.as_bytes())).unwrap();
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));
        assert!(verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)).is_err());

        let mut trailing = claims_json();
        trailing.extend_from_slice(b"ABCD");
        let token = signed_with(
            &fixture,
            serde_json::json!({"alg": "ES256", "typ": "at+jwt", "kid": kid}),
            &trailing,
        );
        assert_eq!(
            verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)),
            Err(TokenError::Malformed)
        );

        let mut duplicate_claim = claims_json();
        duplicate_claim.pop();
        duplicate_claim.extend_from_slice(br#","iss":"https://evil.example"}"#);
        let token = signed_with(
            &fixture,
            serde_json::json!({"alg": "ES256", "typ": "at+jwt", "kid": kid}),
            &duplicate_claim,
        );
        assert!(verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)).is_err());

        let token = signed_with(
            &fixture,
            serde_json::json!({"typ": "at+jwt", "kid": kid}),
            &claims_json(),
        );
        assert!(verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)).is_err());
    }

    // req: rfc7515-4.1.4-b, rfc7515-4.1.4-a, rfc9068-4-l, rfc7515-5.3-a
    #[test]
    fn kids_match_case_sensitively() {
        let fixture = fixture();
        let token = mint(&fixture, &AccessTokenClaims::new(grant(), Utc::now()));
        let mut jwks = fixture.jwks.clone();
        jwks.keys[0].kid = jwks.keys[0].kid.to_ascii_uppercase();
        if jwks.keys[0].kid != fixture.signer.kid() {
            assert!(matches!(
                verify_access_token(&token, &jwks, &VerifyOptions::new(ISS, ISS)),
                Err(TokenError::UnknownKey(_))
            ));
        }
    }

    // req: rfc9068-2.1-d, rfc9068-2.1-a, rfc9068-2.1-e, rfc9068-4-j, rfc7515-5.1-a, rfc7515-10.6-a
    #[test]
    fn rs256_access_tokens_verify_against_the_published_rsa_key() {
        use crate::signing_key::{
            generate_signing_key_for, LocalRs256Signer, SigningKey, SigningKeyState,
        };
        let kek = crate::signing_key::KeyEncryptionKey::from_bytes(&[6u8; 32]).unwrap();
        let new = generate_signing_key_for(SigningAlgorithm::Rs256, &kek).unwrap();
        let ring = crate::signing_key::KeyEncryptionKeyRing::new(kek);
        let signer = LocalRs256Signer::open(&ring, &new.kid, &new.sealed_private).unwrap();
        let jwks = publishable_jwks(
            &[SigningKey {
                kid: new.kid.clone(),
                alg: SigningAlgorithm::Rs256,
                state: SigningKeyState::Active,
                public_jwk: new.public_jwk.clone(),
                created_at: Utc::now(),
                activated_at: Some(Utc::now()),
                activate_after: None,
                retire_after: None,
                retired_at: None,
            }],
            Utc::now(),
        );
        let claims = AccessTokenClaims::new(grant(), Utc::now());
        let token = block_on(mint_access_token(&signer, &claims)).unwrap();
        let header: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(token.split('.').next().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["typ"], "at+jwt");
        assert_eq!(header["kid"], new.kid.as_str());
        assert_eq!(
            verify_access_token(&token, &jwks, &VerifyOptions::new(ISS, ISS)).unwrap(),
            claims
        );
    }

    // req: rfc9068-2.2-a, rfc9068-2.2-b, rfc9068-2.2-c, rfc9068-2.2-d, rfc9068-2.2-g, rfc9068-2.2-h, rfc9068-2.2-i, rfc7519-4.1.4-c, rfc7519-4.1.5-c, rfc7519-4.1.6-a, rfc7519-4.1.7-a, rfc7519-4-a
    #[test]
    fn every_required_claim_is_present_and_numeric_dates_are_numbers() {
        let claims = AccessTokenClaims::new(grant(), Utc::now());
        let json = serde_json::to_value(&claims).unwrap();
        for claim in ["iss", "exp", "aud", "sub", "client_id", "iat", "jti"] {
            assert!(json.get(claim).is_some(), "{claim}");
        }
        for claim in ["exp", "iat", "nbf"] {
            assert!(json[claim].is_i64(), "{claim}");
        }
        let other = AccessTokenClaims::new(grant(), Utc::now());
        assert_ne!(claims.jti, other.jti, "jti is random per token");
        assert_eq!(Uuid::parse_str(&claims.jti).unwrap().get_version_num(), 4);
    }

    // req: rfc7519-4-c, rfc7515-6-a
    #[test]
    fn unknown_claims_are_ignored_and_keys_named_in_the_header_are_not_trusted() {
        let fixture = fixture();
        let mut claims = serde_json::to_value(AccessTokenClaims::new(grant(), Utc::now())).unwrap();
        claims["x-extension"] = serde_json::json!({ "anything": [1, 2] });
        let token = signed_with(
            &fixture,
            serde_json::json!({"alg": "ES256", "typ": "at+jwt", "kid": fixture.signer.kid()}),
            &serde_json::to_vec(&claims).unwrap(),
        );
        assert!(verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)).is_ok());
        // A token signed by an attacker's key that it embeds (`jwk`) or
        // points to (`jku`, `x5u`) is judged only against the published
        // key set.
        let attacker = self::fixture();
        let attacker_jwk = serde_json::to_value(&attacker.jwks.keys[0]).unwrap();
        let token = signed_with(
            &attacker,
            serde_json::json!({"alg": "ES256", "typ": "at+jwt", "kid": fixture.signer.kid(),
                               "jwk": attacker_jwk, "jku": "https://evil.example/jwks"}),
            &serde_json::to_vec(&claims).unwrap(),
        );
        assert_eq!(
            verify_access_token(&token, &fixture.jwks, &VerifyOptions::new(ISS, ISS)),
            Err(TokenError::BadSignature)
        );
    }

    // req: rfc7515-4-a, rfc7515-4.1.11-a, rfc7515-4.1.11-b, rfc7515-4.1.11-c, rfc7519-7.1-a, rfc7519-2-a
    #[test]
    fn emitted_tokens_are_compact_jws_with_unique_members_and_no_crit() {
        let fixture = fixture();
        let token = mint(&fixture, &AccessTokenClaims::new(grant(), Utc::now()));
        assert_eq!(token.split('.').count(), 3);
        let header_text = String::from_utf8(
            URL_SAFE_NO_PAD
                .decode(token.split('.').next().unwrap())
                .unwrap(),
        )
        .unwrap();
        let header: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&header_text).unwrap();
        assert!(!header.contains_key("crit"));
        assert_eq!(header_text.matches("\"alg\"").count(), 1);
        let payload = String::from_utf8(
            URL_SAFE_NO_PAD
                .decode(token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        for name in ["iss", "sub", "aud", "exp", "iat", "jti"] {
            assert_eq!(
                payload.matches(&format!("\"{name}\":")).count(),
                1,
                "{name}"
            );
        }
        // StringOrURI values: the issuer is a URL; ids carry no colon.
        let claims: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert!(claims["iss"].as_str().unwrap().starts_with("https://"));
        assert!(!claims["sub"].as_str().unwrap().contains(':'));
    }

    // req: rfc8707-2-a, rfc9068-5-a
    #[test]
    fn several_audiences_make_an_array_without_duplicates() {
        let mut grant = grant();
        grant.audience = "https://api.one.example".to_string();
        grant.more_audiences = vec![
            "https://api.two.example".to_string(),
            "https://api.one.example".to_string(),
        ];
        let claims = AccessTokenClaims::new(grant, Utc::now());
        assert_eq!(
            claims.aud,
            Audience::Many(vec![
                "https://api.one.example".to_string(),
                "https://api.two.example".to_string()
            ])
        );
        assert!(claims.aud.contains("https://api.two.example"));
        assert!(!claims.aud.contains("https://api.three.example"));
    }

    #[test]
    fn audience_may_be_an_array() {
        let aud: Audience = serde_json::from_str(r#"["a","b"]"#).unwrap();
        assert!(aud.contains("b"));
        assert!(!aud.contains("c"));
    }

    #[test]
    fn scope_strings_parse_strictly_and_compare_as_sets() {
        let read_run = ScopeSet::parse(&["read", "run"]).unwrap();
        assert_eq!(parse_scope_string("run read"), Some(read_run.clone()));
        assert_eq!(parse_scope_string("read Admin"), None);
        assert_eq!(parse_scope_string(""), Some(ScopeSet::empty()));
        assert!(is_subset(&ScopeSet::parse(&["read"]).unwrap(), &read_run));
        let full = ScopeSet::parse(&["author", "read", "run"]).unwrap();
        assert!(!is_subset(&full, &read_run));
    }

    // req: rfc8705-3.1-a
    #[test]
    fn a_certificate_binding_is_cnf_x5t_s256() {
        let cnf = Confirmation::of(None, Some("thumb".into())).unwrap();
        assert_eq!(
            serde_json::to_value(&cnf).unwrap(),
            serde_json::json!({ "x5t#S256": "thumb" })
        );
        let both = Confirmation::of(Some("jkt".into()), Some("thumb".into())).unwrap();
        assert_eq!(
            serde_json::to_value(&both).unwrap(),
            serde_json::json!({ "jkt": "jkt", "x5t#S256": "thumb" })
        );
        assert_eq!(Confirmation::of(None, None), None);
        let parsed: Confirmation =
            serde_json::from_value(serde_json::json!({ "jkt": "k" })).unwrap();
        assert_eq!(parsed.jkt.as_deref(), Some("k"));
        assert_eq!(parsed.x5t_s256, None);
    }
}
