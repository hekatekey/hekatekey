//! The `urn:ietf:params:oauth:grant-type:uma-ticket` grant: what a client
//! may do for somebody with the resources of a resource server
//! (`PermissionGrantType`, `AuthorizationTokenService`).
//!
//! Who asks is an access token of the realm, checked as every other use of
//! one is: the bearer of the request, the `subject_token` of a client that
//! authenticates, or, with neither, that client itself. A bound token needs
//! its key or certificate, one for another resource is refused, and so is
//! an agent's or a delegated one.
//!
//! The answer is a requesting party token: an access token of the same
//! sign-in, for the resource server only, that ends no later than the token
//! it came from and is revoked with it. There is no refresh token: the
//! permissions in it are as of now, and are asked for again.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization_services::evaluate::{
    Budget, Decision, Evaluator, Questions, TooMuch,
};
use hekatekey_identity::authorization_services::uma::{permission_json, NewTicket, Wanted};
use hekatekey_identity::authorization_services::{MAX_RESOURCES, MAX_WORK};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::oauth_client::TokenEndpointAuthMethod;
use hekatekey_identity::oidc::OPENID_SCOPES;
use hekatekey_identity::token::{
    parse_scope_string, AccessTokenClaims, AccessTokenGrant, Audience, TokenSubjectKind,
};
use hekatekey_resource::dpop::VerifiedProof;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::*;
use crate::auth::login_hardening::{record, ClientContext};
use crate::auth::token_routes::{
    no_store, org_config, resolve_access_token, token_type_of, AudienceRule, ClaimExtras,
    OAuthError, TokenConfig, TokenRequest,
};
use crate::auth::Principal;
use crate::clients::authenticator::{
    authenticate, AuthEndpoint, AuthenticatedClient, PresentedCredentials,
};
use crate::clients::jwt_bearer::{check_possession, client_auth_error, own_token};

/// How a `claim_token` holds claims: a JSON object, base64url.
const CLAIMS_FORMAT: &str = "urn:ietf:params:oauth:token-type:jwt";

fn refused(status: StatusCode, error: &'static str, why: impl Into<String>) -> OAuthError {
    OAuthError::new(status, error, why)
}

impl Repeatable for OAuthError {
    fn is_changed(&self) -> bool {
        self.description() == CHANGED
    }
}

fn failed(context: &'static str) -> impl Fn(KcError) -> OAuthError {
    move |e| {
        if e.is_changed() {
            // Answered only when it goes on changing.
            refused(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                CHANGED,
            )
        } else if e.status().is_client_error() {
            OAuthError::invalid_request(e.message.clone())
        } else {
            OAuthError::server(context, &e.message)
        }
    }
}

/// A flag of the form: only `true` is true, as in Keycloak.
fn flag(value: Option<&str>, default: bool) -> bool {
    value.map_or(default, |value| value.eq_ignore_ascii_case("true"))
}

fn too_much(limit: TooMuch) -> OAuthError {
    OAuthError::invalid_request(limit.to_string())
}

/// The longest `permissions` of a token, in bytes.
const MAX_PERMISSIONS: usize = 1 << 20;

/// What is asked for.
struct Wish<'a> {
    request: &'a TokenRequest,
    identity: &'a Identity,
    wanted: &'a [Wanted],
    /// What an RPT had.
    upgraded: &'a [Wanted],
    limit: Option<usize>,
}

/// The token that asks, and the client it was issued to.
struct Asking {
    claims: AccessTokenClaims,
    /// What the token can do now.
    scopes: ScopeSet,
    role: Option<hekatekey_identity::role::Role>,
    /// The client the token was issued to.
    client: AuthenticatedClient,
    /// The client that authenticated, if any did.
    authenticated: Option<AuthenticatedClient>,
    /// Made for this request: it is nobody's to revoke.
    own: bool,
}

pub(crate) async fn grant(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    headers: &HeaderMap,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    let (Some(realm), Some(_)) = (
        crate::keycloak::current(),
        state.storage.authorization_services.as_deref(),
    ) else {
        return Err(refused(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "the uma-ticket grant is of a realm with Authorization Services",
        ));
    };
    let config = org_config(state, realm.org_id).await?;
    let mode = match request.response_mode.as_deref() {
        None => None,
        Some(mode @ ("decision" | "permissions")) => Some(mode),
        Some(_) => return Err(OAuthError::invalid_request("Invalid response_mode")),
    };
    let asking = who_asks(state, client_ctx, headers, request, proof, &realm).await?;
    if mode.is_none() {
        if let Some(client) = &asking.authenticated {
            if client.client.client_id != asking.client.client.client_id {
                return Err(OAuthError::unauthorized_client(
                    "the subject_token was issued to another client: ask with response_mode \
                     decision or permissions",
                ));
            }
        }
    }

    // ── what is asked for, and of whom ──
    let ticket = match request.ticket.as_deref() {
        None => None,
        Some(_) if !request.permission.is_empty() => {
            return Err(OAuthError::invalid_request(
                "permission cannot be combined with ticket: the ticket says what is asked for",
            ))
        }
        Some(ticket) => Some(read_ticket(state, &config, ticket).await?.ok_or_else(|| {
            refused(
                StatusCode::FORBIDDEN,
                "invalid_ticket",
                "Ticket verification failed",
            )
        })?),
    };
    let resource_server = resource_server(state, &realm, request, ticket.as_ref()).await?;
    let name = published(&resource_server.client_id).await?;
    // As in token exchange: a token for a resource stays with it.
    let aud = &asking.claims.aud;
    if !aud.contains(&config.audience()) && !aud.contains(&name) {
        return Err(OAuthError::invalid_target(
            "the token is for another resource server",
        ));
    }
    let mut pushed = pushed_claims(request, asking.authenticated.as_ref())?;
    let mut wanted: Vec<Wanted> = Vec::new();
    if let Some(ticket) = &ticket {
        wanted = Wanted::listed(ticket.get("permissions").unwrap_or(&Value::Null));
        for (name, values) in claims_of(ticket.get("claims")).unwrap_or_default() {
            pushed.entry(name).or_insert(values);
        }
    }
    let context =
        (pushed.iter()).map(|(name, values)| (name, values.iter().map(String::len).sum()));
    evaluation::is_small(context).map_err(OAuthError::invalid_request)?;
    if wanted.len() + request.permission.len() > evaluation::MAX_NAMED {
        return Err(too_much(TooMuch));
    }
    for text in &request.permission {
        wanted.push(Wanted::parse(text).ok_or_else(|| {
            OAuthError::invalid_request(format!("permission [{text}] names nothing"))
        })?);
    }
    let more: BTreeSet<String> = (request.scope.as_deref().and_then(parse_scope_string))
        .into_iter()
        .flat_map(|scopes| scopes.to_stored())
        .collect();
    let named = (wanted.iter()).map(|wanted| wanted.scopes.len() + more.len());
    if named.sum::<usize>() > evaluation::MAX_SCOPES {
        return Err(too_much(TooMuch));
    }
    for wanted in &mut wanted {
        wanted.scopes.extend(more.iter().cloned());
    }
    let limit = match request.response_permissions_limit.as_deref() {
        None => None,
        Some(text) => Some(text.parse::<usize>().map_err(|_| {
            OAuthError::invalid_request("response_permissions_limit must be a number")
        })?),
    };
    let upgraded = match request.rpt.as_deref() {
        None => Vec::new(),
        Some(rpt) => earlier(state, rpt, &asking, &name).await?,
    };

    // ── the decision ──
    let identity = Identity::of(&asking.claims, &resource_server.client_id)
        .ok_or_else(|| OAuthError::invalid_grant("Invalid bearer token"))?;
    let mut attributes: BTreeMap<String, Vec<String>> = (pushed.iter())
        // The server's own attributes are never a client's to say.
        .filter(|(name, _)| !name.starts_with("kc."))
        .map(|(name, values)| (name.clone(), values.clone()))
        .collect();
    if let Some(address) = client_ctx.ip_string() {
        attributes.insert("kc.client.network.ip_address".into(), vec![address]);
    }
    attributes.insert("kc.realm.name".into(), vec![realm.name.clone()]);
    let wish = Wish {
        request,
        identity: &identity,
        wanted: &wanted,
        upgraded: &upgraded,
        limit,
    };
    let moment = Moment::default();
    let (server, caller, questions, asked) = while_changing(|| async {
        let client = resource_server.clone();
        let mut server = (Server::deciding(state, &realm, client, &moment).await)
            .map_err(failed("reading a resource server"))?
            .ok_or_else(|| OAuthError::invalid_request("Client does not support permissions"))?;
        let (questions, asked) = questions(state, &server, &wish).await?;
        let about = questions.resources.iter().map(|r| r.id).collect();
        (server.share(state, about, Some(identity.subject)).await)
            .map_err(failed("reading what was shared"))?;
        (server.learn(state).await).map_err(failed("reading the realm"))?;
        let mut caller = caller(state, &server, &asking.claims, &identity)
            .await
            .map_err(failed("reading who asks"))?;
        caller.attributes = attributes.clone();
        Ok::<_, OAuthError>((server, caller, questions, asked))
    })
    .await?;
    let submits = ticket.is_some() && flag(request.submit_request.as_deref(), true);
    let shown = Shown {
        limit,
        most: match mode {
            Some("decision") => None,
            Some(_) => Some(evaluation::MAX_ANSWER),
            None => Some(MAX_PERMISSIONS),
        },
        with_name: flag(request.response_include_resource_name.as_deref(), true),
        claims: pushed,
    };
    let client_id = resource_server.client_id.clone();
    let renews = request.rpt.is_some();
    let decided = evaluation::off_thread(move || {
        let budget = Budget::default();
        let (settings, groups) = (&server.settings, &server.directory.groups);
        let evaluator = Evaluator::new(settings, groups, &caller, &budget);
        let decisions = evaluator.decide(&questions).map_err(too_much)?;
        // An RPT is made better by all that is asked for, or stays as it is.
        let refused = renews && lacks(&questions, &asked, &decisions, &budget).map_err(too_much)?;
        let missing = match submits {
            true => to_ask(&questions, &decisions, &identity)?,
            false => Vec::new(),
        };
        let permissions = shown.permissions(settings, &questions, &decisions)?;
        Ok::<_, OAuthError>((permissions, missing, refused))
    });
    let (permissions, missing, refused_one) = decided
        .await
        .map_err(|e| OAuthError::server("a decision", e))??;
    if !missing.is_empty() {
        // Leave with the owners what was asked of them and is not granted.
        let store = store(state).map_err(failed("keeping permission tickets"))?;
        (store.add_tickets(&client_id, &missing).await)
            .map_err(|e| OAuthError::server("keeping permission tickets", e))?;
    }
    let Some(permissions) = permissions.filter(|_| !refused_one) else {
        return Err(refused(
            StatusCode::FORBIDDEN,
            "access_denied",
            if submits {
                "request_submitted"
            } else {
                "not_authorized"
            },
        ));
    };
    match mode {
        Some("decision") => return Ok(answer(json!({ "result": true }))),
        Some(_) => return Ok(answer(Value::Array(permissions))),
        None => {}
    }
    issue(
        state,
        client_ctx,
        &config,
        proof,
        asking,
        name,
        permissions,
        renews,
    )
    .await
}

/// How what is granted is said.
struct Shown {
    limit: Option<usize>,
    /// In bytes; `None`: only whether anything is.
    most: Option<usize>,
    with_name: bool,
    claims: BTreeMap<String, Vec<String>>,
}

impl Shown {
    /// `None`: nothing is granted.
    fn permissions(
        &self,
        settings: &Settings,
        questions: &Questions,
        decisions: &[Decision],
    ) -> Result<Option<Vec<Value>>, OAuthError> {
        let mut granted = (decisions.iter())
            .filter(|decision| decision.permitted)
            .take(self.limit.unwrap_or(usize::MAX))
            .peekable();
        if granted.peek().is_none() {
            return Ok(None);
        }
        let Some(mut left) = self.most else {
            return Ok(Some(Vec::new()));
        };
        let names: HashMap<Uuid, &str> = (settings.scopes.iter())
            .map(|scope| (scope.id, scope.name.as_str()))
            .collect();
        // Every permission repeats the claims.
        let claims: usize = (self.claims.iter())
            .map(|(name, values)| name.len() + values.iter().map(|v| v.len() + 3).sum::<usize>())
            .sum();
        let mut permissions = Vec::new();
        for decision in granted {
            let resource = decision.resource.map(|place| &questions.resources[place]);
            let scopes: Vec<&str> = (decision.scopes.iter())
                .filter_map(|id| names.get(id).copied())
                .collect();
            let size = claims
                + resource.map_or(0, |resource| 60 + resource.name.len())
                + scopes.iter().map(|scope| scope.len() + 3).sum::<usize>();
            left = left.checked_sub(size).ok_or_else(|| {
                OAuthError::invalid_request(
                    "The permissions are too many for one answer: ask for fewer, or set \
                     response_permissions_limit",
                )
            })?;
            permissions.push(permission_json(
                resource,
                &scopes,
                self.with_name,
                &self.claims,
            ));
        }
        Ok(Some(permissions))
    }
}

fn answer(body: Value) -> Response {
    let mut response = Json(body).into_response();
    no_store(&mut response);
    response
}

/// The access token under `Authorization`, whatever its scheme: a bound one
/// needs its proof either way.
fn presented_token(headers: &HeaderMap) -> Option<&str> {
    let (scheme, token) = (headers.get(header::AUTHORIZATION)?.to_str().ok()?).split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("dpop"))
        .then_some(token.trim())
}

async fn who_asks(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    headers: &HeaderMap,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
    realm: &crate::keycloak::Realm,
) -> Result<Asking, OAuthError> {
    let credentials = PresentedCredentials::from_request(
        headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
        request.client_assertion_type.as_deref(),
        request.client_assertion.as_deref(),
    )
    .map_err(client_auth_error)?
    .with_certificate(request.client_certificate.clone());
    let bearer = presented_token(headers);
    let proves = request.client_secret.is_some() || request.client_assertion.is_some();
    let authenticated = if bearer.is_none() || proves {
        let client = authenticate(state, &credentials, AuthEndpoint::Token)
            .await
            .map_err(client_auth_error)?;
        check_possession(&client, proof)?;
        if client.client.org_id != Some(realm.org_id) {
            return Err(OAuthError::unauthorized_client(
                "this client belongs to another realm",
            ));
        }
        if crate::auth::agent_routes::agent_for_client(state, &client.client)
            .await?
            .is_some()
        {
            return Err(OAuthError::unauthorized_client(
                "an agent obtains tokens with client_credentials and token exchange only",
            ));
        }
        Some(client)
    } else {
        None
    };
    let Some(token) = bearer.or(request.subject_token.as_deref()) else {
        // The client asks for itself.
        let client = authenticated.expect("a request without a token authenticated its client");
        if !(client.client).allows_grant(hekatekey_identity::oauth_client::GRANT_CLIENT_CREDENTIALS)
        {
            return Err(OAuthError::unauthorized_client(
                "without a token, the client asks as its service account, and it has none",
            ));
        }
        let (_, claims) = own_token(state, client_ctx, &client, None, &[], proof).await?;
        return Ok(Asking {
            scopes: claims.scopes(),
            claims,
            role: None,
            client: client.clone(),
            authenticated: Some(client),
            own: true,
        });
    };

    let invalid = |why: &str| {
        OAuthError::invalid_grant(match bearer {
            Some(_) => format!("Invalid bearer token{why}"),
            None => format!("Invalid subject_token{why}"),
        })
    };
    let resolved = resolve_access_token(state, token, AudienceRule::Any)
        .await
        .map_err(|e| match e.status() {
            StatusCode::UNAUTHORIZED => invalid(""),
            _ => OAuthError::server("reading an access token", e.message()),
        })?;
    let claims = resolved.claims;
    if claims.org_id != realm.org_id {
        return Err(invalid(""));
    }
    if claims.kind == TokenSubjectKind::Agent
        || claims.act.is_some()
        || claims.agent_id.is_some()
        || claims.may_act.is_some()
    {
        return Err(invalid(
            ": an agent's or a delegated token asks for nothing here",
        ));
    }
    hekatekey_resource::dpop::check_bound_key(claims.bound_jkt(), proof).map_err(|_| {
        OAuthError::dpop_required("the token is DPoP-bound: send a DPoP proof signed by its key")
    })?;
    if let Some(x5t) = claims.bound_x5t() {
        let presented = request.client_certificate.as_deref();
        if !presented.is_some_and(|presented| {
            hekatekey_identity::mtls::thumbprints_match(presented.thumbprint(), x5t)
        }) {
            return Err(invalid(
                ": it is bound to a TLS client certificate, which the request must present",
            ));
        }
    }
    let same =
        (authenticated.as_ref()).is_some_and(|client| client.client.client_id == claims.client_id);
    let client = if same {
        authenticated.clone().expect("the same client")
    } else {
        let client = (state.oauth.store.get(&claims.client_id).await)
            .map_err(|e| OAuthError::server("loading a client", e))?
            .filter(|client| client.enabled && client.org_id == Some(realm.org_id))
            .ok_or_else(|| invalid(""))?;
        let (profile, lifetimes) = crate::fapi::profile_and_lifetimes(state, &client)
            .await
            .map_err(|e| OAuthError::server("loading the client's profile", e.message()))?;
        let client = AuthenticatedClient {
            client,
            method: TokenEndpointAuthMethod::None,
            certificate: request.client_certificate.clone(),
            profile,
            lifetimes,
        };
        if authenticated.is_none() {
            // The bearer stands for its client only as far as the client's
            // registration lets a request without authentication.
            if client.profile.is_fapi() {
                return Err(OAuthError::invalid_client(false));
            }
            check_possession(&client, proof)?;
        }
        client
    };
    let (scopes, role) = match resolved.principal {
        // OpenID Connect's are of no role, and stay.
        Principal::User { scopes, role, .. } => {
            let kept = (claims.scopes().to_stored().into_iter())
                .filter(|scope| scopes.allows(scope) || OPENID_SCOPES.contains(&scope.as_str()));
            (ScopeSet::from_stored(&kept.collect::<Vec<_>>()), Some(role))
        }
        Principal::ApiKey { .. } => (claims.scopes(), None),
        Principal::Agent { .. } => return Err(invalid("")),
    };
    Ok(Asking {
        claims,
        scopes,
        role,
        client,
        authenticated,
        own: false,
    })
}

/// The client whose resources are asked for: the one `audience` names, or
/// the one that made the ticket.
async fn resource_server(
    state: &HekatekeyState,
    realm: &crate::keycloak::Realm,
    request: &TokenRequest,
    ticket: Option<&Map<String, Value>>,
) -> Result<OAuthClient, OAuthError> {
    let of_ticket = (ticket.and_then(|ticket| ticket.get("azp"))).and_then(Value::as_str);
    let name = match (&request.audience[..], of_ticket) {
        ([], Some(name)) => name,
        ([name], None) => name,
        ([name], Some(of_ticket)) if name == of_ticket => name,
        ([_], Some(_)) => {
            return Err(OAuthError::invalid_request(
                "the ticket is of another resource server than audience",
            ))
        }
        ([], None) => {
            return Err(OAuthError::invalid_request(
                "audience is required: the client id of a resource server",
            ))
        }
        _ => {
            return Err(OAuthError::invalid_request(
                "one audience can be asked for at a time",
            ))
        }
    };
    let id = (crate::keycloak::client_ids::resolve(name).await)
        .map_err(|e| OAuthError::server("client lookup", e))?
        .unwrap_or_else(|| name.to_string());
    let client = (state.oauth.store.get(&id).await)
        .map_err(|e| OAuthError::server("client lookup", e))?
        .filter(|client| client.org_id == Some(realm.org_id))
        .ok_or_else(|| {
            OAuthError::invalid_request(format!("Unknown resource server id: [{name}]"))
        })?;
    if !client.enabled {
        return Err(OAuthError::invalid_request(format!(
            "Resource server client is disabled: [{name}]"
        )));
    }
    Ok(client)
}

async fn published(client_id: &str) -> Result<String, OAuthError> {
    (crate::keycloak::client_ids::published(client_id).await)
        .map_err(|e| OAuthError::server("client lookup", e))
}

/// The claims a client says of the request, for policies on the attributes
/// of a request. Only a client that proves who it is may.
fn pushed_claims(
    request: &TokenRequest,
    client: Option<&AuthenticatedClient>,
) -> Result<BTreeMap<String, Vec<String>>, OAuthError> {
    let Some(token) = request.claim_token.as_deref() else {
        return Ok(BTreeMap::new());
    };
    match request.claim_token_format.as_deref() {
        Some(CLAIMS_FORMAT) => {}
        format => {
            return Err(OAuthError::invalid_request(format!(
                "Claim token format [{}] not supported",
                format.unwrap_or("http://openid.net/specs/openid-connect-core-1_0.html#IDToken")
            )))
        }
    }
    if client.is_none_or(|client| client.method == TokenEndpointAuthMethod::None) {
        return Err(refused(
            StatusCode::FORBIDDEN,
            "invalid_grant",
            "Public clients are not allowed to send claims",
        ));
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.trim_end_matches('='))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|claims| claims_of(Some(&claims)))
        .ok_or_else(|| OAuthError::invalid_request("Invalid claims"))
}

/// Claims as Keycloak takes them: names, each with a list of strings.
pub(super) fn claims_of(claims: Option<&Value>) -> Option<BTreeMap<String, Vec<String>>> {
    let mut found = BTreeMap::new();
    for (name, values) in claims?.as_object()? {
        let values: Option<Vec<String>> = (values.as_array()?.iter())
            .map(|value| value.as_str().map(str::to_string))
            .collect();
        found.insert(name.clone(), values?);
    }
    Some(found)
}

/// The permissions of an RPT the same client got for the same subject, from
/// the same resource server.
async fn earlier(
    state: &HekatekeyState,
    rpt: &str,
    asking: &Asking,
    server: &str,
) -> Result<Vec<Wanted>, OAuthError> {
    let invalid = |why| refused(StatusCode::FORBIDDEN, "invalid_rpt", why);
    let resolved = resolve_access_token(state, rpt, AudienceRule::Any)
        .await
        .map_err(|e| match e.status() {
            StatusCode::UNAUTHORIZED => invalid("The RPT is not valid"),
            _ => OAuthError::server("reading an RPT", e.message()),
        })?;
    let claims = resolved.claims;
    if claims.sub != asking.claims.sub
        || claims.org_id != asking.claims.org_id
        || claims.client_id != asking.claims.client_id
        || !claims.aud.contains(server)
    {
        return Err(invalid(
            "The RPT is of another client, user or resource server",
        ));
    }
    let permissions = claims
        .extra
        .get("authorization")
        .and_then(|a| a.get("permissions"));
    Ok(Wanted::listed(permissions.unwrap_or(&Value::Null)))
}

/// The sets of scopes a question is wanted with; `None` when it is only what
/// an RPT had.
type Wants = Option<Vec<usize>>;

/// Whether something that is wanted is not granted.
fn lacks(
    questions: &Questions,
    wanted: &[Wants],
    decisions: &[Decision],
    budget: &Budget,
) -> Result<bool, TooMuch> {
    for one in budget.each(wanted.iter().zip(decisions)) {
        let (Some(sets), decision) = one? else {
            continue;
        };
        if !decision.permitted {
            return Ok(true);
        }
        for set in budget.each(sets) {
            for scope in budget.each(&questions.scopes[*set?]) {
                if !decision.scopes.contains(scope?) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Asks once about each resource, with all the scopes it is asked for with.
struct Asker<'a> {
    reader: evaluation::Reader<'a>,
    asked: Vec<Wants>,
    /// The question about the resource at a place.
    at: HashMap<usize, usize>,
}

impl Asker<'_> {
    async fn read(&mut self, query: ResourceQuery) -> Result<Vec<usize>, OAuthError> {
        (self.reader.read(query).await).map_err(failed("reading resources"))
    }

    async fn search(&mut self, query: ResourceQuery) -> Result<Vec<usize>, OAuthError> {
        (self.reader.search(query).await).map_err(failed("reading resources"))
    }

    fn ask(&mut self, places: &[usize], scopes: usize, asked: bool) -> Result<(), OAuthError> {
        let questions = &mut self.reader.questions;
        for place in places {
            let at = if let Some(at) = self.at.get(place) {
                questions.ask_too(*at, scopes).map_err(too_much)?
            } else {
                let at = questions.ask(Some(*place), scopes).map_err(too_much)?;
                self.at.insert(*place, at);
                self.asked.push(None);
                at
            };
            if asked {
                self.asked[at].get_or_insert_default().push(scopes);
            }
        }
        Ok(())
    }
}

/// What to decide: what is wanted and what an RPT had, or everything the
/// caller could have (`Permissions.all`); and whether it is wanted, not only
/// had.
async fn questions(
    state: &HekatekeyState,
    server: &Server,
    wish: &Wish<'_>,
) -> Result<(Questions, Vec<Wants>), OAuthError> {
    let Wish {
        request,
        identity,
        wanted,
        upgraded,
        limit,
    } = *wish;
    let mut asker = Asker {
        reader: evaluation::Reader::new(state, server),
        asked: Vec::new(),
        at: HashMap::new(),
    };
    let own = Some(identity.owns).filter(|owner| *owner != Owner::Server);
    if wanted.is_empty() && upgraded.is_empty() {
        let all = asker.reader.set(BTreeSet::new());
        let mut found: Vec<(usize, usize)> = Vec::new();
        for owner in [Some(Owner::Server), own].into_iter().flatten() {
            let query = ResourceQuery {
                owner: Some(owner),
                ..ResourceQuery::default()
            };
            found.extend(asker.read(query).await?.into_iter().map(|at| (at, all)));
        }
        let given = (server.given_to(state, identity.subject).await)
            .map_err(failed("reading what was shared"))?;
        if !given.is_empty() {
            let query = ResourceQuery {
                ids: Some(given.keys().copied().collect()),
                ..ResourceQuery::default()
            };
            for place in asker.read(query).await? {
                let id = asker.reader.questions.resources[place].id;
                let scopes = given.get(&id).cloned().unwrap_or_default();
                found.push((place, asker.reader.set(scopes)));
            }
        }
        found.truncate(limit.unwrap_or(usize::MAX));
        for (place, scopes) in found {
            asker.ask(&[place], scopes, false)?;
        }
        return finish(asker).await;
    }

    let by_uri = match request.permission_resource_format.as_deref() {
        None | Some("id") => false,
        Some("uri") => true,
        Some(_) => {
            return Err(OAuthError::invalid_request(
                "permission_resource_format must be id or uri",
            ))
        }
    };
    // Every id and name at once: one request can hold many.
    let names: BTreeSet<&str> = (wanted.iter().chain(upgraded))
        .filter_map(|wanted| wanted.resource.as_deref())
        .filter(|name| !name.starts_with("resource-type"))
        .collect();
    let mut called: HashMap<&str, Vec<usize>> = HashMap::new();
    if !names.is_empty() {
        let mentioned: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let given = (server.given_to(state, identity.subject).await)
            .map_err(failed("reading what was shared"))?;
        let mentioned = |owner: Option<Owner>, ids: Option<Vec<Uuid>>| ResourceQuery {
            mentioned: Some(mentioned.clone()),
            owner,
            ids,
            ..ResourceQuery::default()
        };
        let mut queries = vec![mentioned(None, None)];
        queries.extend(own.map(|own| mentioned(Some(own), None)));
        if !given.is_empty() {
            queries.push(mentioned(None, Some(given.keys().copied().collect())));
        }
        let mut seen = HashSet::new();
        for query in queries {
            for place in asker.read(query).await? {
                if !seen.insert(place) {
                    continue;
                }
                let resource = &asker.reader.questions.resources[place];
                for text in BTreeSet::from([resource.id.to_string(), resource.name.clone()]) {
                    if let Some(name) = names.get(text.as_str()) {
                        called.entry(name).or_default().push(place);
                    }
                }
            }
        }
    }
    let scope_ids: HashMap<&str, Uuid> = (server.settings.scopes.iter())
        .map(|scope| (scope.name.as_str(), scope.id))
        .collect();
    // Of a type, at a URI and with a scope: read once each.
    let mut of_kind: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut at_uri: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut having: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut patterns: Option<Patterns> = None;
    let of_permission = wanted.iter().map(|wanted| (wanted, true));
    for (wanted, asked) in of_permission.chain(upgraded.iter().map(|wanted| (wanted, false))) {
        let scopes: BTreeSet<Uuid> = (wanted.scopes.iter())
            .filter_map(|name| scope_ids.get(name.as_str()).copied())
            .collect();
        if scopes.is_empty() && !wanted.scopes.is_empty() {
            if !asked {
                continue;
            }
            return Err(OAuthError::invalid_scope(format!(
                "One of the given scopes {:?} is invalid",
                wanted.scopes
            )));
        }
        let set = asker.reader.set(scopes.clone());
        let Some(name) = wanted.resource.as_deref() else {
            if let Entry::Vacant(new) = having.entry(set) {
                let query = ResourceQuery {
                    any_scope: Some(scopes.iter().copied().collect()),
                    ..ResourceQuery::default()
                };
                let places = asker.search(query).await?;
                new.insert(places);
            }
            let places = &having[&set];
            if places.is_empty() {
                for scope in scopes {
                    let alone = asker.reader.set(BTreeSet::from([scope]));
                    (asker.reader.questions.ask(None, alone)).map_err(too_much)?;
                    asker.asked.push(asked.then(|| vec![alone]));
                }
            } else {
                asker.ask(places, set, asked)?;
            }
            continue;
        };
        if let Some((prefix, kind)) =
            (name.split_once(':')).filter(|(prefix, _)| prefix.starts_with("resource-type"))
        {
            if !of_kind.contains_key(kind) {
                let query = ResourceQuery {
                    kinds: Some(vec![kind.to_string()]),
                    ..ResourceQuery::default()
                };
                of_kind.insert(kind, asker.search(query).await?);
            }
            let resources = &asker.reader.questions.resources;
            let matching: Vec<usize> = (of_kind[kind].iter().copied())
                .filter(|place| {
                    let owner = resources[*place].owner;
                    match prefix {
                        "resource-type" => owner == Owner::Server,
                        "resource-type-instance" => owner != Owner::Server,
                        "resource-type-owner" => owner == identity.owns,
                        _ => prefix == "resource-type-any",
                    }
                })
                .collect();
            asker.ask(&matching, set, asked)?;
            continue;
        }
        let matching = if by_uri && asked {
            if !at_uri.contains_key(name) {
                let query = ResourceQuery {
                    uri: Some(name.to_string()),
                    ..ResourceQuery::default()
                };
                let mut same = asker.search(query).await?;
                let matching = request.permission_resource_matching_uri.as_deref();
                if same.is_empty() && flag(matching, false) {
                    if patterns.is_none() {
                        patterns = Some(Patterns::read(state, server).await?);
                    }
                    if let Some(id) = patterns.as_mut().map_or(Ok(None), |all| all.best(name))? {
                        let query = ResourceQuery {
                            ids: Some(vec![id]),
                            ..ResourceQuery::default()
                        };
                        same = asker.read(query).await?;
                    }
                }
                at_uri.insert(name, same);
            }
            at_uri.get(name)
        } else {
            called.get(name)
        };
        let matching = matching.map_or(&[][..], Vec::as_slice);
        if matching.is_empty() && asked {
            return Err(refused(
                StatusCode::BAD_REQUEST,
                "invalid_resource",
                match by_uri {
                    true => format!("Resource with uri [{name}] does not exist."),
                    false => format!("Resource with id [{name}] does not exist."),
                },
            ));
        }
        asker.ask(matching, set, asked)?;
    }
    finish(asker).await
}

async fn finish(asker: Asker<'_>) -> Result<(Questions, Vec<Wants>), OAuthError> {
    let questions = (asker.reader.finish().await).map_err(failed("reading resources"))?;
    Ok((questions, asker.asked))
}

/// The resource server's own URIs, to find the one that fits best.
struct Patterns {
    uris: Vec<(String, Uuid)>,
    /// How many comparisons there can still be.
    left: usize,
}

impl Patterns {
    async fn read(state: &HekatekeyState, server: &Server) -> Result<Self, OAuthError> {
        let query = ResourceQuery {
            owner: Some(Owner::Server),
            with_uris: true,
            max: Some(MAX_RESOURCES as i64 + 1),
            ..ResourceQuery::default()
        };
        let found = (server.find(state, &query).await).map_err(failed("reading resources"))?;
        if found.len() > MAX_RESOURCES {
            return Err(too_much(TooMuch));
        }
        let uris = (found.into_iter())
            .flat_map(|resource| {
                let id = resource.id;
                resource.uris.into_iter().map(move |uri| (uri, id))
            })
            .collect();
        Ok(Self {
            uris,
            left: MAX_WORK,
        })
    }

    fn best(&mut self, target: &str) -> Result<Option<Uuid>, OAuthError> {
        self.left = (self.left.checked_sub(self.uris.len())).ok_or_else(|| too_much(TooMuch))?;
        let best = uri::best_match(self.uris.iter().map(|(uri, _)| uri.as_str()), target);
        let of = best.and_then(|best| self.uris.iter().find(|(uri, _)| uri == best));
        Ok(of.map(|(_, id)| *id))
    }
}

/// What the owners are asked for: what was, and is not granted.
fn to_ask(
    questions: &Questions,
    decisions: &[Decision],
    identity: &Identity,
) -> Result<Vec<NewTicket>, OAuthError> {
    let mut tickets = Vec::new();
    for decision in decisions {
        let resource = decision.resource.map(|place| &questions.resources[place]);
        let Some(resource) = resource.filter(|resource| {
            resource.owner_managed_access
                && resource.owner != Owner::Server
                && resource.owner != identity.owns
        }) else {
            continue;
        };
        let new = |scope| NewTicket {
            resource: resource.id,
            scope,
            requester: identity.subject,
            granted: false,
        };
        if !resource.scopes.is_empty() {
            let missing = decision.asked.difference(&decision.scopes);
            tickets.extend(missing.map(|scope| new(Some(*scope))));
        } else if !decision.permitted {
            tickets.push(new(None));
        }
        if tickets.len() > MAX_RESOURCES {
            return Err(too_much(TooMuch));
        }
    }
    Ok(tickets)
}

#[allow(clippy::too_many_arguments)]
async fn issue(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    config: &TokenConfig,
    proof: Option<&VerifiedProof>,
    asking: Asking,
    server: String,
    permissions: Vec<Value>,
    upgraded: bool,
) -> Result<Response, OAuthError> {
    let Asking {
        claims: from,
        scopes,
        role,
        client,
        own,
        ..
    } = asking;
    let left = Duration::seconds(from.exp - Utc::now().timestamp());
    let subject = (from.subject_uuid()).ok_or_else(|| OAuthError::server("sub", "not a uuid"))?;
    let mut realm_claims = match from.kind {
        TokenSubjectKind::User => Map::new(),
        _ => {
            crate::keycloak::claims::service_account_claims(&from.client_id, client_ctx.ip_string())
                .await
                .map_err(|e| OAuthError::server("the service account's claims", e))?
        }
    };
    realm_claims.insert(
        "authorization".into(),
        json!({ "permissions": permissions }),
    );
    let (token, claims) = state
        .tokens
        .mint_with(
            config.access_token_alg(),
            AccessTokenGrant {
                issuer: config.issuer.clone(),
                audience: config.audience(),
                kind: from.kind,
                subject,
                org_id: from.org_id,
                scopes,
                client_id: from.client_id.clone(),
                role,
                family_id: from.sid,
                ttl: config.access_token_ttl_for(&client.lifetimes).min(left),
                more_audiences: Vec::new(),
                auth_time: from.auth_time,
                acr: from.acr.clone(),
                amr: from.amr.clone(),
            },
            ClaimExtras {
                cnf_jkt: proof.map(|proof| proof.jkt.clone()),
                cnf_x5t: client
                    .certificate_binding_with(proof.is_some())
                    .or_else(|| from.bound_x5t().map(str::to_string)),
                audience: Some(Audience::One(server.clone())),
                realm_claims,
                authorization_details: from.authorization_details.clone(),
                ..ClaimExtras::default()
            },
        )
        .await
        .map_err(|e| OAuthError::server("minting an access token", e))?;
    let jti = Uuid::parse_str(&claims.jti).map_err(|e| OAuthError::server("jti", e))?;
    let expires_at = (claims.expires_at())
        .ok_or_else(|| OAuthError::server("minting an access token", "bad exp"))?;
    let parent = (!own).then(|| Uuid::parse_str(&from.jti).ok()).flatten();
    state
        .dpop
        .bindings()
        .record_lineage(jti, claims.org_id, parent, from.sid, expires_at)
        .await
        .map_err(|e| OAuthError::server("recording token lineage", e))?;
    let mut event = client_ctx
        .event(AuditEventType::TokenIssued)
        .org(claims.org_id)
        .metadata(json!({
            "grant": "uma-ticket",
            "clientId": claims.client_id,
            "audience": server,
            "jti": claims.jti,
            "parentJti": parent,
        }));
    if claims.kind == TokenSubjectKind::User {
        event = event.actor_user(subject);
    }
    record(state, event).await;
    Ok(answer(json!({
        "upgraded": upgraded,
        "access_token": token,
        "token_type": token_type_of(&claims),
        "expires_in": claims.exp - claims.iat,
        "scope": claims.scope,
    })))
}
