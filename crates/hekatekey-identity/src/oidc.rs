//! OpenID Connect: ID tokens, the standard claims and the `claims` request
//! parameter. Pure types and functions; signing goes through
//! [`crate::token::sign_jws`], verification through
//! [`crate::token::verify_jws`].
//!
//! # ID tokens
//!
//! [`IdTokenClaims`] carries `iss`, `sub`, `aud` (the client id), `exp`,
//! `iat`, `auth_time` (always — OpenID Connect Core makes it mandatory when
//! `max_age` was requested, and it costs nothing otherwise), `nonce` when the
//! request had one, `acr` and `amr` (RFC 8176 values), `azp` (the client id),
//! `at_hash`/`c_hash` when an access token/code is issued alongside, and
//! `sid`, the session's public reference (never the session id, which is a
//! bearer credential) for logout. The header's `typ` is `JWT`, so an ID
//! token can never pass as an access token (`at+jwt`) and vice versa.
//!
//! # Subject identifiers
//!
//! `sub` comes from [`crate::subject::SubjectResolver`]: the user's UUID
//! (public) or a pairwise identifier per sector.
//!
//! # Claims
//!
//! [`UserProfile`] holds the standard claims (§5.1). [`claims_for`] picks
//! what a response carries: the claims of each granted scope (`profile`,
//! `email`, `address`, `phone`, §5.4), plus those the `claims` request
//! parameter asked for individually ([`ClaimsRequest`], §5.5), and only
//! claims that have a value.

use std::collections::BTreeMap;

use crate::signing_key::{Jwks, SigningAlgorithm};
use crate::token::{typ_matches, verify_jws, Audience, TokenError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The ID token's JWS `typ`.
pub const ID_TOKEN_TYP: &str = "JWT";

/// Scope values any client may request: OpenID Connect's (§5.4, §11) and
/// [`ORGANIZATIONS`].
pub const OPENID_SCOPES: [&str; 7] = [
    "openid",
    "profile",
    "email",
    "address",
    "phone",
    "offline_access",
    ORGANIZATIONS,
];

/// `claims` asking for `auth_time` in the ID token too: a request with
/// `max_age` does (OpenID Connect Core §3.1.2.1), whatever a realm's mappers
/// say.
pub fn asking_for_auth_time(claims: Option<Value>) -> Value {
    let mut claims = claims.unwrap_or_else(|| json!({}));
    if let Some(claims) = claims.as_object_mut() {
        let id_token = claims.entry("id_token").or_insert(Value::Null);
        if id_token.is_null() {
            *id_token = json!({});
        }
        if let Some(id_token) = id_token.as_object_mut() {
            id_token
                .entry("auth_time")
                .or_insert_with(|| json!({ "essential": true }));
        }
    }
    claims
}

/// The `organizations` scope, and the claim of the same name it releases:
/// the organizations the user may use the client in — active memberships
/// only, and only the client's own organization for a client registered to
/// one — as `[{"id", "name", "role"}]`. A relying party that serves several
/// organizations offers the list as an organization switcher and sends the
/// chosen `id` back as the `organization` authorization parameter.
///
/// Like every scope-released claim it is in the UserInfo response; the ID
/// token carries it when the `claims` request parameter asks for it there
/// (§5.5). The claim is informational: the organization a token acts in is
/// its `org_id`.
pub const ORGANIZATIONS: &str = "organizations";

/// One entry of the [`ORGANIZATIONS`] claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationClaim {
    pub id: uuid::Uuid,
    pub name: String,
    pub role: String,
}

/// Whether a response must carry the [`ORGANIZATIONS`] claim: the scope was
/// granted (`scopes`, UserInfo only — pass `&[]` for an ID token), or the
/// `claims` request member for this response names it.
pub fn wants_organizations(
    scopes: &[String],
    requested: Option<&BTreeMap<String, Option<ClaimRequest>>>,
) -> bool {
    scopes.iter().any(|scope| scope == ORGANIZATIONS)
        || requested.is_some_and(|member| member.contains_key(ORGANIZATIONS))
}

/// The [`ORGANIZATIONS`] claim's value, ordered by name (then id), so the
/// same memberships always produce the same claim.
pub fn organizations_claim(mut organizations: Vec<OrganizationClaim>) -> Value {
    organizations.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.id.cmp(&b.id))
    });
    serde_json::to_value(organizations).unwrap_or(Value::Array(Vec::new()))
}

/// `acr` for a sign-in with one factor (a password).
pub const ACR_ONE_FACTOR: &str = "urn:hekatekey:acr:1fa";
/// `acr` for a sign-in with a password and a second factor.
pub const ACR_TWO_FACTOR: &str = "urn:hekatekey:acr:2fa";
/// Every `acr` this server can assert, weakest first.
pub const ACR_VALUES: [&str; 2] = [ACR_ONE_FACTOR, ACR_TWO_FACTOR];

/// RFC 8176 `amr` for a sign-in: `pwd`, plus `otp` and `mfa` for a TOTP
/// code, `hwk` and `mfa` for a WebAuthn passkey second factor, or `mfa` for
/// a backup code (a second factor, but not a one-time password in RFC 8176's
/// sense).
pub fn amr_for(second_factor: Option<&str>) -> Vec<String> {
    let mut amr = vec!["pwd".to_string()];
    match second_factor {
        Some("totp") => {
            amr.push("otp".to_string());
            amr.push("mfa".to_string());
        }
        Some("passkey") | Some("webauthn") => {
            amr.push("hwk".to_string());
            amr.push("mfa".to_string());
        }
        Some(_) => amr.push("mfa".to_string()),
        None => {}
    }
    amr
}

/// RFC 8176 `amr` for a passwordless WebAuthn / passkey sign-in: `hwk`
/// (hardware/cryptographic proof-of-possession key), plus `user` and `mfa`
/// when user verification (`UV`) succeeded (phishing-resistant multi-factor
/// authentication, earning [`ACR_TWO_FACTOR`]).
pub fn amr_for_passkey(user_verified: bool) -> Vec<String> {
    if user_verified {
        vec!["hwk".to_string(), "user".to_string(), "mfa".to_string()]
    } else {
        vec!["hwk".to_string()]
    }
}

/// The `acr` an `amr` earns.
pub fn acr_for(amr: &[String]) -> &'static str {
    if amr.iter().any(|method| method == "mfa") {
        ACR_TWO_FACTOR
    } else {
        ACR_ONE_FACTOR
    }
}

/// How strong an `acr` is (its index in [`ACR_VALUES`]); `None` for a value
/// this server does not assert.
pub fn acr_level(acr: &str) -> Option<usize> {
    ACR_VALUES.iter().position(|value| *value == acr)
}

/// The level of authentication an `amr` reached: `2` when it contains `mfa`,
/// otherwise `1`.
pub fn loa_of_amr(amr: &[String]) -> i32 {
    if amr.iter().any(|method| method == "mfa") {
        2
    } else {
        1
    }
}

/// Keycloak's `acr.loa.map` (`AcrUtils.parseAcrLoaMap`): a JSON object of
/// names to integers, in the order the text names them. An empty string,
/// invalid JSON, a non-object, or any value that is not an integer drops
/// the whole map. Duplicate keys keep the first position and the last value.
pub fn parse_acr_loa_map(raw: Option<&str>) -> Vec<(String, i32)> {
    let Some(raw) = raw.filter(|text| !text.is_empty()) else {
        return Vec::new();
    };
    let Ok(Value::Object(parsed)) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let mut values = Vec::with_capacity(parsed.len());
    for (key, value) in &parsed {
        let Some(loa) = value.as_i64().and_then(|loa| i32::try_from(loa).ok()) else {
            return Vec::new();
        };
        values.push((key.clone(), loa));
    }
    if values.is_empty() {
        return Vec::new();
    }
    let by_name: BTreeMap<&str, i32> = values
        .iter()
        .map(|(key, loa)| (key.as_str(), *loa))
        .collect();
    let mut out = Vec::with_capacity(values.len());
    if let Some(order) = json_object_keys(raw) {
        for key in order {
            if let Some(loa) = by_name.get(key.as_str()).copied() {
                out.push((key, loa));
            }
        }
    }
    if out.len() != values.len() {
        for (key, loa) in values {
            if !out.iter().any(|(name, _)| name == &key) {
                out.push((key, loa));
            }
        }
    }
    out
}

/// The client's map when it has any entry, otherwise the realm's
/// (`AcrUtils.getAcrLoaMap`).
pub fn effective_acr_loa_map(
    client: &[(String, i32)],
    realm: &[(String, i32)],
) -> Vec<(String, i32)> {
    if client.is_empty() {
        realm.to_vec()
    } else {
        client.to_vec()
    }
}

/// The level `acr` names: its map entry, or `Integer.parseInt` (no trim;
/// `01` and `+1` parse, ` 1` does not).
pub fn loa_of_acr(acr: &str, map: &[(String, i32)]) -> Option<i32> {
    map.iter()
        .find(|(name, _)| name == acr)
        .map(|(_, loa)| *loa)
        .or_else(|| acr.parse().ok())
}

/// Keycloak's `mapLoaToAcr`. `None` when the map or `requested` is empty.
/// Otherwise the requested name whose level is the highest that `loa` still
/// reaches. Equal levels keep the earlier name. A name missing from the map
/// is read as an integer; anything else is skipped.
pub fn map_loa_to_acr(loa: i32, map: &[(String, i32)], requested: &[String]) -> Option<String> {
    if map.is_empty() || requested.is_empty() {
        return None;
    }
    let mut chosen: Option<(&str, i32)> = None;
    for acr_value in requested {
        let Some(mapped) = loa_of_acr(acr_value, map) else {
            continue;
        };
        let max_loa = chosen.map(|(_, level)| level).unwrap_or(-1);
        if mapped > max_loa && loa >= mapped {
            chosen = Some((acr_value, mapped));
        }
    }
    chosen.map(|(name, _)| name.to_string())
}

/// The `acr` claim to issue. With no map this stays [`ACR_TWO_FACTOR`] or
/// [`ACR_ONE_FACTOR`], so a deployment that never set a map keeps the URN
/// existing clients and FAPI already check. With a map: the essential names,
/// then the requested names, then every map key, then the level as text
/// (`AcrProtocolMapper.getAcr`, without `enforceMinimumAcr`).
pub fn issued_acr(
    loa: i32,
    map: &[(String, i32)],
    essential: &[String],
    requested: &[String],
) -> String {
    if map.is_empty() {
        return (if loa >= 2 {
            ACR_TWO_FACTOR
        } else {
            ACR_ONE_FACTOR
        })
        .to_string();
    }
    if let Some(acr) = map_loa_to_acr(loa, map, essential) {
        return acr;
    }
    if let Some(acr) = map_loa_to_acr(loa, map, requested) {
        return acr;
    }
    let keys: Vec<String> = map.iter().map(|(name, _)| name.clone()).collect();
    map_loa_to_acr(loa, map, &keys).unwrap_or_else(|| loa.to_string())
}

/// Whether an essential `acr` was reached. An empty `essential` list always
/// passes. With no map the achieved URN has to be one of the names, which is
/// what FAPI checks. With a map, the names have to resolve to a level the
/// sign-in reached.
pub fn essential_acr_met(
    loa: i32,
    map: &[(String, i32)],
    essential: &[String],
    achieved_urn: &str,
) -> bool {
    if essential.is_empty() {
        return true;
    }
    if map.is_empty() {
        return essential.iter().any(|value| value == achieved_urn);
    }
    map_loa_to_acr(loa, map, essential).is_some()
}

/// Whether every requested name asks for a second factor: the two-factor URN,
/// or a level (from the map, or parsed as an integer) of 2 or more. An
/// unknown name does not.
pub fn acr_values_want_two_factor(values: &[String], map: &[(String, i32)]) -> bool {
    !values.is_empty()
        && values.iter().all(|value| {
            value == ACR_TWO_FACTOR || loa_of_acr(value, map).is_some_and(|level| level >= 2)
        })
}

/// Keys of a JSON object, first occurrence, in the order the text writes them.
/// `serde_json`'s map is sorted, and the workspace keeps `preserve_order` off.
fn json_object_keys(raw: &str) -> Option<Vec<String>> {
    let bytes = raw.as_bytes();
    let mut i = skip_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    let mut keys = Vec::new();
    loop {
        i = skip_ws(bytes, i);
        if bytes.get(i) == Some(&b'}') {
            let end = skip_ws(bytes, i + 1);
            return (end == bytes.len()).then_some(keys);
        }
        if !keys.is_empty() {
            if bytes.get(i) != Some(&b',') {
                return None;
            }
            i = skip_ws(bytes, i + 1);
        }
        let (key, next) = parse_json_string(bytes, i)?;
        i = skip_ws(bytes, next);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i = skip_ws(bytes, i + 1);
        let mut stream = serde_json::Deserializer::from_slice(&bytes[i..]).into_iter::<Value>();
        match stream.next() {
            Some(Ok(_)) => i += stream.byte_offset(),
            _ => return None,
        }
        if !keys.iter().any(|seen| seen == &key) {
            keys.push(key);
        }
    }
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn parse_json_string(bytes: &[u8], i: usize) -> Option<(String, usize)> {
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    let mut i = i + 1;
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                i += 1;
                match *bytes.get(i)? {
                    b'"' | b'\\' | b'/' => out.push(bytes[i] as char),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(bytes.get(i + 1..i + 5)?).ok()?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        out.push(char::from_u32(code)?);
                        i += 4;
                    }
                    _ => return None,
                }
                i += 1;
            }
            _ => {
                let rest = std::str::from_utf8(bytes.get(i..)?).ok()?;
                let ch = rest.chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    None
}

/// `at_hash` / `c_hash` / `rt_hash` (§3.1.3.6, §3.3.2.11): base64url of
/// the left half of the hash of the ASCII value, the hash being the one the
/// ID token's `alg` uses. SHA-256 for ES256, RS256 and PS256. ML-DSA signs
/// the whole message and names no hash, so the ML-DSA algorithms follow the
/// OpenID Connect Token Hash Algorithm Implementer's Guide 1.0 (draft 00,
/// 2026-09-04, Table 1): SHAKE256 with 64 bytes of output, whose left 32
/// bytes are encoded. A relying party that hard-codes SHA-256 for every
/// `alg` will reject these values; it must use that table.
pub fn half_hash(alg: SigningAlgorithm, value: &str) -> String {
    match alg {
        SigningAlgorithm::Es256 | SigningAlgorithm::Rs256 | SigningAlgorithm::Ps256 => {
            let digest = Sha256::digest(value.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2])
        }
        SigningAlgorithm::MlDsa65 | SigningAlgorithm::MlDsa87 => {
            use shake::{ExtendableOutput, Update};
            let mut out = [0u8; 64];
            let mut shake = shake::Shake256::default();
            shake.update(value.as_bytes());
            shake.finalize_xof_into(&mut out);
            URL_SAFE_NO_PAD.encode(&out[..32])
        }
    }
}

/// A postal address (§5.1.1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Address {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub street_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

impl Address {
    pub fn is_empty(&self) -> bool {
        *self == Address::default()
    }
}

/// The standard claims a user may have (§5.1), besides `sub`. Every field
/// is optional; an absent claim is simply not returned.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub middle_name: Option<String>,
    pub nickname: Option<String>,
    pub preferred_username: Option<String>,
    pub profile: Option<String>,
    pub picture: Option<String>,
    pub website: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub gender: Option<String>,
    /// `YYYY-MM-DD`, `0000-MM-DD` or `YYYY`.
    pub birthdate: Option<String>,
    /// IANA time zone, e.g. `America/Sao_Paulo`.
    pub zoneinfo: Option<String>,
    /// BCP 47, e.g. `pt-BR`.
    pub locale: Option<String>,
    /// E.164 when verified.
    pub phone_number: Option<String>,
    pub phone_number_verified: Option<bool>,
    pub address: Option<Address>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// Claim names each scope value requests (§5.4).
pub fn claims_of_scope(scope: &str) -> &'static [&'static str] {
    match scope {
        "profile" => &[
            "name",
            "family_name",
            "given_name",
            "middle_name",
            "nickname",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at",
        ],
        "email" => &["email", "email_verified"],
        "address" => &["address"],
        "phone" => &["phone_number", "phone_number_verified"],
        _ => &[],
    }
}

impl UserProfile {
    /// The value of standard claim `name`, if the user has it.
    pub fn claim(&self, name: &str) -> Option<Value> {
        let string = |value: &Option<String>| value.clone().map(Value::String);
        match name {
            "name" => string(&self.name),
            "given_name" => string(&self.given_name),
            "family_name" => string(&self.family_name),
            "middle_name" => string(&self.middle_name),
            "nickname" => string(&self.nickname),
            "preferred_username" => string(&self.preferred_username),
            "profile" => string(&self.profile),
            "picture" => string(&self.picture),
            "website" => string(&self.website),
            "email" => string(&self.email),
            "email_verified" => self.email_verified.map(Value::Bool),
            "gender" => string(&self.gender),
            "birthdate" => string(&self.birthdate),
            "zoneinfo" => string(&self.zoneinfo),
            "locale" => string(&self.locale),
            "phone_number" => string(&self.phone_number),
            "phone_number_verified" => self.phone_number_verified.map(Value::Bool),
            "address" => self
                .address
                .as_ref()
                .filter(|address| !address.is_empty())
                .and_then(|address| serde_json::to_value(address).ok()),
            "updated_at" => self.updated_at.map(|at| Value::from(at.timestamp())),
            _ => None,
        }
    }
}

/// One entry of a `claims` request (§5.5.1): `null`, or an object with
/// `essential`, `value` and/or `values`. Unknown members are ignored.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ClaimRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub essential: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<Value>>,
}

impl ClaimRequest {
    pub fn is_essential(&self) -> bool {
        self.essential == Some(true)
    }

    /// The string values this entry asks for (`value` and `values`).
    pub fn requested_strings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(Value::String(value)) = &self.value {
            out.push(value.clone());
        }
        for value in self.values.iter().flatten() {
            if let Value::String(value) = value {
                out.push(value.clone());
            }
        }
        out
    }
}

/// The `claims` request parameter (§5.5): which claims to return in the
/// UserInfo response and in the ID token. Members other than `userinfo` and
/// `id_token` are ignored.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ClaimsRequest {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub userinfo: BTreeMap<String, Option<ClaimRequest>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub id_token: BTreeMap<String, Option<ClaimRequest>>,
}

/// Why a `claims` parameter was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the claims parameter must be a JSON object with object members userinfo and id_token")]
pub struct ClaimsRequestError;

impl ClaimsRequest {
    /// Parse the parameter's JSON text.
    pub fn parse(raw: &str) -> Result<Self, ClaimsRequestError> {
        let value: Value = serde_json::from_str(raw).map_err(|_| ClaimsRequestError)?;
        Self::from_value(&value)
    }

    pub fn from_value(value: &Value) -> Result<Self, ClaimsRequestError> {
        let object = value.as_object().ok_or(ClaimsRequestError)?;
        let member =
            |name: &str| -> Result<BTreeMap<String, Option<ClaimRequest>>, ClaimsRequestError> {
                match object.get(name) {
                    None | Some(Value::Null) => Ok(BTreeMap::new()),
                    Some(Value::Object(entries)) => entries
                        .iter()
                        .map(|(claim, entry)| {
                            let parsed = match entry {
                                Value::Null => None,
                                Value::Object(_) => Some(
                                    serde_json::from_value::<ClaimRequest>(entry.clone())
                                        .map_err(|_| ClaimsRequestError)?,
                                ),
                                _ => return Err(ClaimsRequestError),
                            };
                            Ok((claim.clone(), parsed))
                        })
                        .collect(),
                    Some(_) => Err(ClaimsRequestError),
                }
            };
        Ok(ClaimsRequest {
            userinfo: member("userinfo")?,
            id_token: member("id_token")?,
        })
    }

    /// The `acr` entry of the ID-token member, if any.
    pub fn id_token_acr(&self) -> Option<&ClaimRequest> {
        self.id_token.get("acr").and_then(Option::as_ref)
    }

    /// The `sub` values requested in either member (§5.5.1: a request for a
    /// specific `sub` must only succeed for that user).
    pub fn requested_subjects(&self) -> Vec<String> {
        self.userinfo
            .get("sub")
            .into_iter()
            .chain(self.id_token.get("sub"))
            .flatten()
            .flat_map(ClaimRequest::requested_strings)
            .collect()
    }
}

/// The standard claims (never `sub`) to release: every claim of each scope
/// in `scopes`, plus every claim named in `requested` (a `claims` member),
/// that the profile has a value for.
pub fn claims_for(
    profile: &UserProfile,
    scopes: &[String],
    requested: Option<&BTreeMap<String, Option<ClaimRequest>>>,
) -> Map<String, Value> {
    let mut out = Map::new();
    let by_scope = scopes
        .iter()
        .flat_map(|scope| claims_of_scope(scope).iter().copied());
    let by_request = requested
        .into_iter()
        .flat_map(|member| member.keys().map(String::as_str));
    for name in by_scope.chain(by_request) {
        if out.contains_key(name) {
            continue;
        }
        if let Some(value) = profile.claim(name) {
            out.insert(name.to_string(), value);
        }
    }
    out
}

/// The payload of an ID token. `extra` carries the standard claims a
/// `claims` request asked to have in the ID token itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: i64,
    pub iat: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// What an ID token says, before its timing claims are filled in.
#[derive(Clone, Debug)]
pub struct IdTokenGrant {
    pub issuer: String,
    pub subject: String,
    pub client_id: String,
    pub auth_time: DateTime<Utc>,
    pub nonce: Option<String>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
    pub sid: Option<String>,
    pub access_token: Option<String>,
    pub code: Option<String>,
    pub alg: SigningAlgorithm,
    pub ttl: chrono::Duration,
    pub extra: Map<String, Value>,
}

impl IdTokenClaims {
    /// Claims for `grant` issued at `now`.
    pub fn new(grant: IdTokenGrant, now: DateTime<Utc>) -> Self {
        let iat = now.timestamp();
        let mut extra = grant.extra;
        // Registered claims always come from the grant, never from `extra`.
        for reserved in [
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "acr",
            "amr",
            "azp",
            "at_hash",
            "c_hash",
            "sid",
        ] {
            extra.remove(reserved);
        }
        IdTokenClaims {
            iss: grant.issuer,
            sub: grant.subject,
            aud: Audience::One(grant.client_id.clone()),
            exp: iat + grant.ttl.num_seconds(),
            iat,
            auth_time: Some(grant.auth_time.timestamp()),
            nonce: grant.nonce,
            acr: grant.acr,
            amr: (!grant.amr.is_empty()).then_some(grant.amr),
            azp: Some(grant.client_id),
            at_hash: grant
                .access_token
                .as_deref()
                .map(|token| half_hash(grant.alg, token)),
            c_hash: grant.code.as_deref().map(|code| half_hash(grant.alg, code)),
            sid: grant.sid,
            extra,
        }
    }
}

/// Verify an `id_token_hint` (§3.1.2.1): an ID token this issuer signed
/// with one of the published keys. Its expiry is NOT checked — a hint is
/// usually an old ID token — and neither is its audience (the caller
/// compares it with the requesting client).
pub fn verify_id_token_hint(
    token: &str,
    jwks: &Jwks,
    issuer: &str,
) -> Result<IdTokenClaims, TokenError> {
    let verified = verify_jws(token, jwks)?;
    if let Some(typ) = &verified.typ {
        if !typ_matches(typ, ID_TOKEN_TYP) {
            return Err(TokenError::WrongType);
        }
    }
    let claims: IdTokenClaims =
        serde_json::from_slice(&verified.payload).map_err(|_| TokenError::Malformed)?;
    if claims.iss != issuer {
        return Err(TokenError::WrongIssuer);
    }
    Ok(claims)
}

/// Whether `raw` is a syntactically valid e-mail addr-spec for the `email`
/// claim (RFC 5322 dot-atom local part; the domain has a dot).
pub fn is_valid_email_claim(raw: &str) -> bool {
    let Some((local, domain)) = raw.rsplit_once('@') else {
        return false;
    };
    let atom = |part: &str| {
        !part.is_empty()
            && part.split('.').all(|piece| {
                !piece.is_empty()
                    && piece
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+/=?^_`{|}~-".contains(c))
            })
    };
    atom(local)
        && domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Whether `raw` is an E.164 number (`+` then 1–15 digits), optionally with
/// an RFC 3966 extension (`;ext=123`).
pub fn is_e164(raw: &str) -> bool {
    let (number, extension) = match raw.split_once(";ext=") {
        Some((number, extension)) => (number, Some(extension)),
        None => (raw, None),
    };
    let digits = number.strip_prefix('+').unwrap_or_default();
    (1..=15).contains(&digits.len())
        && digits.chars().all(|c| c.is_ascii_digit())
        && extension.is_none_or(|ext| !ext.is_empty() && ext.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn profile() -> UserProfile {
        UserProfile {
            name: Some("Ada Lovelace".to_string()),
            given_name: Some("Ada".to_string()),
            family_name: Some("Lovelace".to_string()),
            email: Some("ada@example.com".to_string()),
            email_verified: Some(true),
            phone_number: Some("+5511999990000".to_string()),
            phone_number_verified: Some(true),
            address: Some(Address {
                country: Some("BR".to_string()),
                ..Address::default()
            }),
            locale: Some("pt-BR".to_string()),
            updated_at: DateTime::from_timestamp(1_700_000_000, 0),
            ..UserProfile::default()
        }
    }

    #[test]
    fn scopes_release_their_claims_and_only_those_with_values() {
        let claims = claims_for(
            &profile(),
            &["openid".to_string(), "email".to_string()],
            None,
        );
        assert_eq!(claims.len(), 2);
        assert_eq!(claims["email"], "ada@example.com");
        assert_eq!(claims["email_verified"], true);
        let claims = claims_for(&profile(), &["profile".to_string()], None);
        assert_eq!(claims["name"], "Ada Lovelace");
        assert_eq!(claims["updated_at"], 1_700_000_000);
        assert!(claims.get("nickname").is_none(), "no value, not returned");
        assert!(claims.get("email").is_none());
        let claims = claims_for(
            &profile(),
            &["address".to_string(), "phone".to_string()],
            None,
        );
        assert_eq!(claims["address"]["country"], "BR");
        assert_eq!(claims["phone_number"], "+5511999990000");
    }

    // req: oidc-core-5.5-d, oidc-core-5.5.1-c, oidc-core-5.5.1-a
    #[test]
    fn a_claims_request_adds_individual_claims_and_ignores_unknown_members() {
        let request = ClaimsRequest::parse(
            r#"{"userinfo":{"name":{"essential":true,"x":1},"nickname":null,"unknown_claim":null},
                "id_token":{"acr":{"values":["urn:hekatekey:acr:2fa"]}},"other":{}}"#,
        )
        .unwrap();
        assert!(request.userinfo["name"].as_ref().unwrap().is_essential());
        let claims = claims_for(&profile(), &[], Some(&request.userinfo));
        assert_eq!(claims.len(), 1, "only claims that have a value: {claims:?}");
        assert_eq!(claims["name"], "Ada Lovelace");
        assert_eq!(
            request.id_token_acr().unwrap().requested_strings(),
            vec!["urn:hekatekey:acr:2fa"]
        );
        assert!(ClaimsRequest::parse("[]").is_err());
        assert!(ClaimsRequest::parse(r#"{"userinfo":[]}"#).is_err());
        assert!(ClaimsRequest::parse(r#"{"userinfo":{"name":true}}"#).is_err());
        assert!(ClaimsRequest::parse("not json").is_err());
    }

    // req: oidc-core-3.2.2.9-a, oidc-core-3.3.2.10-a
    #[test]
    fn at_hash_and_c_hash_are_the_left_half_of_sha256() {
        // OpenID Connect Core §A.3 example access token.
        assert_eq!(
            half_hash(
                SigningAlgorithm::Rs256,
                "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"
            ),
            "77QmUPtjPfzWtF2AnpK9RQ"
        );
        // §A.4 example code.
        assert_eq!(
            half_hash(
                SigningAlgorithm::Es256,
                "Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk"
            ),
            "LDktKdoQak3Pk0cnXxCltA"
        );
    }

    // req: oidc-core-2-b, oidc-core-2-c, oidc-core-2-d, oidc-core-2-e, oidc-core-2-g, oidc-core-2-h, oidc-core-2-j, oidc-core-2-s, oidc-core-2-i, rfc7519-4.1.2-a, oidc-core-5.7-a
    #[test]
    fn an_id_token_carries_every_required_claim() {
        let user = Uuid::now_v7();
        let now = Utc::now();
        let claims = IdTokenClaims::new(
            IdTokenGrant {
                issuer: "https://id.example.com".to_string(),
                subject: user.to_string(),
                client_id: "app".to_string(),
                auth_time: now - chrono::Duration::minutes(3),
                nonce: Some("n-0S6_WzA2Mj".to_string()),
                acr: Some(ACR_ONE_FACTOR.to_string()),
                amr: amr_for(None),
                sid: Some("sess-ref".to_string()),
                access_token: Some("token".to_string()),
                code: None,
                alg: SigningAlgorithm::Rs256,
                ttl: chrono::Duration::minutes(5),
                extra: Map::from_iter([
                    ("name".to_string(), Value::from("Ada")),
                    ("iss".to_string(), Value::from("https://evil.example")),
                ]),
            },
            now,
        );
        let json = serde_json::to_value(&claims).unwrap();
        assert_eq!(json["iss"], "https://id.example.com");
        assert_eq!(json["sub"], user.to_string());
        assert!(json["sub"].as_str().unwrap().len() <= 255);
        assert_eq!(json["aud"], "app");
        assert_eq!(json["azp"], "app");
        assert_eq!(json["nonce"], "n-0S6_WzA2Mj");
        assert!(json["exp"].as_i64().unwrap() > json["iat"].as_i64().unwrap());
        assert_eq!(
            json["auth_time"],
            (now - chrono::Duration::minutes(3)).timestamp()
        );
        assert_eq!(json["amr"], serde_json::json!(["pwd"]));
        assert_eq!(json["name"], "Ada");
        assert!(json.get("c_hash").is_none());
        assert_eq!(json["at_hash"], half_hash(SigningAlgorithm::Rs256, "token"));
    }

    #[test]
    fn amr_and_acr_follow_the_factors_used() {
        assert_eq!(amr_for(None), vec!["pwd"]);
        assert_eq!(amr_for(Some("totp")), vec!["pwd", "otp", "mfa"]);
        assert_eq!(amr_for(Some("backup_code")), vec!["pwd", "mfa"]);
        assert_eq!(acr_for(&amr_for(None)), ACR_ONE_FACTOR);
        assert_eq!(acr_for(&amr_for(Some("totp"))), ACR_TWO_FACTOR);
        assert!(acr_level(ACR_TWO_FACTOR) > acr_level(ACR_ONE_FACTOR));
        assert_eq!(acr_level("urn:other"), None);
    }

    #[test]
    fn an_acr_loa_map_keeps_json_order_and_drops_a_bad_value() {
        let tied = parse_acr_loa_map(Some(r#"{"b":1,"a":1}"#));
        assert_eq!(tied, vec![("b".to_string(), 1), ("a".to_string(), 1)]);
        assert_eq!(issued_acr(1, &tied, &[], &[]), "b");
        let spaced = parse_acr_loa_map(Some("{\"b\": 1, \"a\": 1}"));
        assert_eq!(spaced, tied);
        let replaced = parse_acr_loa_map(Some(r#"{"b":1,"b":2}"#));
        assert_eq!(replaced, vec![("b".to_string(), 2)]);

        assert!(parse_acr_loa_map(Some(r#"{"silver":1,"gold":1.5}"#)).is_empty());
        assert!(parse_acr_loa_map(Some(r#"{"silver":1,"gold":true}"#)).is_empty());
        assert!(parse_acr_loa_map(Some(r#"{"a":2147483648}"#)).is_empty());
        assert!(parse_acr_loa_map(Some("not-json")).is_empty());
        assert!(parse_acr_loa_map(Some("{}")).is_empty());
        assert!(parse_acr_loa_map(None).is_empty());
        assert!(parse_acr_loa_map(Some("")).is_empty());

        let realm = parse_acr_loa_map(Some(r#"{"silver":1,"gold":2}"#));
        assert_eq!(effective_acr_loa_map(&[], &realm), realm);
        let client = parse_acr_loa_map(Some(r#"{"bronze":1}"#));
        assert_eq!(effective_acr_loa_map(&client, &realm), client);
        assert_eq!(effective_acr_loa_map(&[], &realm), realm);

        assert_eq!(issued_acr(1, &[], &[], &[]), ACR_ONE_FACTOR);
        assert_eq!(issued_acr(2, &[], &[], &[]), ACR_TWO_FACTOR);
        assert_eq!(loa_of_acr("01", &[]), Some(1));
        assert_eq!(loa_of_acr("+1", &[]), Some(1));
        assert_eq!(loa_of_acr(" 1", &[]), None);
        assert_eq!(issued_acr(1, &realm, &[], &["1".to_string()]), "1");
        assert_eq!(issued_acr(1, &realm, &[], &[]), "silver");
        assert_eq!(issued_acr(2, &realm, &[], &[]), "gold");
        assert_eq!(
            issued_acr(1, &realm, &["silver".to_string()], &[]),
            "silver"
        );
        assert!(!essential_acr_met(
            1,
            &realm,
            &["gold".to_string()],
            ACR_ONE_FACTOR
        ));
        assert!(essential_acr_met(
            1,
            &[],
            &[ACR_ONE_FACTOR.to_string()],
            ACR_ONE_FACTOR
        ));
        assert!(!essential_acr_met(
            1,
            &[],
            &["silver".to_string()],
            ACR_ONE_FACTOR
        ));
        assert!(acr_values_want_two_factor(&["2".to_string()], &[]));
        assert!(acr_values_want_two_factor(
            &[ACR_TWO_FACTOR.to_string()],
            &[]
        ));
        assert!(!acr_values_want_two_factor(&["1".to_string()], &realm));
        assert!(acr_values_want_two_factor(&["gold".to_string()], &realm));
        assert!(!acr_values_want_two_factor(&["silver".to_string()], &realm));
        assert_eq!(loa_of_amr(&amr_for(None)), 1);
        assert_eq!(loa_of_amr(&amr_for(Some("totp"))), 2);
    }

    // req: oidc-core-5.1-a, oidc-core-5.1-h
    #[test]
    fn email_and_phone_claims_are_validated() {
        assert!(is_valid_email_claim("conformance@hekatekey.test"));
        assert!(is_valid_email_claim("a.b+c@sub.example.com"));
        assert!(!is_valid_email_claim("no-at.example.com"));
        assert!(!is_valid_email_claim("a..b@example.com"));
        assert!(!is_valid_email_claim("a@localhost"));
        assert!(is_e164("+5511999990000"));
        assert!(is_e164("+15551234567;ext=12"));
        assert!(!is_e164("5511999990000"));
        assert!(!is_e164("+55 11 99999"));
        assert!(!is_e164("+1234567890123456"));
    }

    #[test]
    fn requested_subjects_come_from_either_member() {
        let request = ClaimsRequest::parse(
            r#"{"id_token":{"sub":{"value":"u1"}},"userinfo":{"sub":{"values":["u2"]}}}"#,
        )
        .unwrap();
        let mut subjects = request.requested_subjects();
        subjects.sort();
        assert_eq!(subjects, vec!["u1", "u2"]);
    }

    // req: oidc-core-5.4-a, oidc-core-5.5-d
    #[test]
    fn the_organizations_claim_follows_its_scope_or_a_claims_request() {
        let scopes = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(
            OPENID_SCOPES.contains(&ORGANIZATIONS),
            "any client may ask for it"
        );
        assert!(wants_organizations(
            &scopes(&["openid", "organizations"]),
            None
        ));
        assert!(!wants_organizations(&scopes(&["openid", "profile"]), None));
        let request =
            ClaimsRequest::parse(r#"{"id_token":{"organizations":null},"userinfo":{"name":null}}"#)
                .unwrap();
        assert!(wants_organizations(&[], Some(&request.id_token)));
        assert!(!wants_organizations(&[], Some(&request.userinfo)));
        // Scope-released claims are not in the ID token by themselves.
        assert!(!wants_organizations(&[], None));
    }

    #[test]
    fn the_organizations_claim_is_ordered_and_names_id_name_and_role() {
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        let claim = organizations_claim(vec![
            OrganizationClaim {
                id: b,
                name: "zeta".into(),
                role: "viewer".into(),
            },
            OrganizationClaim {
                id: a,
                name: "Acme".into(),
                role: "owner".into(),
            },
        ]);
        assert_eq!(
            claim,
            serde_json::json!([
                {"id": a.to_string(), "name": "Acme", "role": "owner"},
                {"id": b.to_string(), "name": "zeta", "role": "viewer"},
            ])
        );
        assert_eq!(organizations_claim(Vec::new()), serde_json::json!([]));
    }

    #[test]
    fn ml_dsa_half_hash_matches_the_openid_token_hash_guide_example() {
        // OpenID Connect Token Hash Algorithm Implementer's Guide 1.0, Table 2.
        let token = "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL";
        for alg in [SigningAlgorithm::MlDsa65, SigningAlgorithm::MlDsa87] {
            assert_eq!(
                half_hash(alg, token),
                "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I"
            );
        }
        assert_ne!(
            half_hash(SigningAlgorithm::Es256, token),
            half_hash(SigningAlgorithm::MlDsa65, token)
        );
    }
}
