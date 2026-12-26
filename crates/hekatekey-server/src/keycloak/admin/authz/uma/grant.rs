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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization_services::evaluate::{Decision, Evaluator, Request, TooMuch};
use hekatekey_identity::authorization_services::uma::{permission_json, NewTicket, Wanted};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::oauth_client::TokenEndpointAuthMethod;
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

/// What is asked for.
struct Question<'a> {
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
    let question = Question {
        request,
        identity: &identity,
        wanted: &wanted,
        upgraded: &upgraded,
        limit,
    };
    let moment = Moment::default();
    let (server, caller, requests) = while_changing(|| async {
        let client = resource_server.clone();
        let mut server = (Server::deciding(state, &realm, client, &moment).await)
            .map_err(failed("reading a resource server"))?
            .ok_or_else(|| OAuthError::invalid_request("Client does not support permissions"))?;
        let mut caller = caller(state, &server, &asking.claims, &identity)
            .await
            .map_err(failed("reading who asks"))?;
        caller.attributes = attributes.clone();
        let requests = requests(state, &server, &question).await?;
        let about: Vec<Uuid> = (requests.iter())
            .filter_map(|(request, _)| Some(request.resource.as_ref()?.id))
            .collect();
        (server.share(state, about).await).map_err(failed("reading what was shared"))?;
        Ok::<_, OAuthError>((server, caller, requests))
    })
    .await?;
    // At the limits it would hold up what else this thread serves.
    let decision = tokio::task::spawn_blocking(move || {
        let (requests, asked): (Vec<Request>, Vec<bool>) = requests.into_iter().unzip();
        let evaluator = Evaluator::new(&server.settings, &server.directory.groups, &caller);
        let decisions = evaluator.decide(&requests).map_err(too_much)?;
        // An RPT is made better by all that is asked for, or stays as it is.
        let refused = (asked.iter().zip(&decisions)).any(|(asked, one)| *asked && !one.permitted);
        let decided: Vec<(Request, Decision)> = requests.into_iter().zip(decisions).collect();
        Ok::<_, OAuthError>((server, decided, refused))
    });
    let (server, decided, refused_one) = decision
        .await
        .map_err(|e| OAuthError::server("a decision", e))??;
    let worse = request.rpt.is_some() && refused_one;

    let submitted = ticket.is_some() && flag(request.submit_request.as_deref(), true);
    if submitted {
        ask_owners(state, &server, &identity, &decided).await?;
    }
    let granted: Vec<&(Request, Decision)> = (decided.iter())
        .filter(|(_, decision)| decision.permitted)
        .take(limit.unwrap_or(usize::MAX))
        .collect();
    if granted.is_empty() || worse {
        return Err(refused(
            StatusCode::FORBIDDEN,
            "access_denied",
            if submitted {
                "request_submitted"
            } else {
                "not_authorized"
            },
        ));
    }
    if mode == Some("decision") {
        return Ok(answer(json!({ "result": true })));
    }
    let with_name = flag(request.response_include_resource_name.as_deref(), true);
    let permissions: Vec<Value> = (granted.into_iter())
        .map(|(request, decision)| {
            permission_json(request, decision, &server.settings, with_name, &pushed)
        })
        .collect();
    if mode == Some("permissions") {
        return Ok(answer(Value::Array(permissions)));
    }
    issue(
        state,
        client_ctx,
        &config,
        proof,
        asking,
        name,
        permissions,
        request.rpt.is_some(),
    )
    .await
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
        Principal::User { scopes, role, .. } => (scopes, Some(role)),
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

/// What to decide: what is wanted and what an RPT had, or everything the
/// caller could have (`Permissions.all`); and whether it is wanted, not only
/// had.
async fn requests(
    state: &HekatekeyState,
    server: &Server,
    question: &Question<'_>,
) -> Result<Vec<(Request, bool)>, OAuthError> {
    let Question {
        request,
        identity,
        wanted,
        upgraded,
        limit,
    } = *question;
    let find = |query: ResourceQuery| async move {
        (server.find(state, &query).await).map_err(failed("reading resources"))
    };
    let mut found: Vec<(Resource, BTreeSet<Uuid>, bool)> = Vec::new();
    let mut requests: Vec<(Request, bool)> = Vec::new();
    if wanted.is_empty() && upgraded.is_empty() {
        let mut owners = vec![Owner::Server];
        if identity.owns != Owner::Server {
            owners.push(identity.owns);
        }
        for owner in owners {
            let query = ResourceQuery {
                owner: Some(owner),
                ..ResourceQuery::default()
            };
            found.extend(
                find(query)
                    .await?
                    .into_iter()
                    .map(|r| (r, BTreeSet::new(), false)),
            );
        }
        let given = (server.given_to(state, identity.subject).await)
            .map_err(failed("reading what was shared"))?;
        let query = ResourceQuery {
            ids: Some(given.keys().copied().collect()),
            ..ResourceQuery::default()
        };
        if !given.is_empty() {
            for resource in find(query).await? {
                let scopes = given.get(&resource.id).cloned().unwrap_or_default();
                found.push((resource, scopes, false));
            }
        }
        found.truncate(limit.unwrap_or(usize::MAX));
    }

    // Every id and name at once: one request can hold many.
    let by_uri = match request.permission_resource_format.as_deref() {
        None => false,
        Some("uri") => true,
        Some("id") => false,
        Some(_) => {
            return Err(OAuthError::invalid_request(
                "permission_resource_format must be id or uri",
            ))
        }
    };
    let names: HashSet<String> = (wanted.iter().chain(upgraded))
        .filter_map(|wanted| wanted.resource.clone())
        .filter(|name| !name.starts_with("resource-type"))
        .collect();
    let mut named: Vec<Resource> = Vec::new();
    if !names.is_empty() {
        named = find(ResourceQuery {
            mentioned: Some(names.iter().cloned().collect()),
            ..ResourceQuery::default()
        })
        .await?;
        let owned = ResourceQuery {
            owner: Some(identity.owns),
            ..ResourceQuery::default()
        };
        let mut of_others = Vec::new();
        if identity.owns != Owner::Server {
            of_others.extend(find(owned).await?);
        }
        let given = (server.given_to(state, identity.subject).await)
            .map_err(failed("reading what was shared"))?;
        if !given.is_empty() {
            of_others.extend(
                find(ResourceQuery {
                    ids: Some(given.keys().copied().collect()),
                    ..ResourceQuery::default()
                })
                .await?,
            );
        }
        let mut known: HashSet<Uuid> = named.iter().map(|resource| resource.id).collect();
        for resource in of_others {
            if names.contains(&resource.name) && known.insert(resource.id) {
                named.push(resource);
            }
        }
    }
    let mut called: HashMap<String, Vec<&Resource>> = HashMap::new();
    for resource in &named {
        for text in BTreeSet::from([resource.id.to_string(), resource.name.clone()]) {
            called.entry(text).or_default().push(resource);
        }
    }
    let scope_ids: HashMap<&str, Uuid> = (server.settings.scopes.iter())
        .map(|scope| (scope.name.as_str(), scope.id))
        .collect();
    let of_permission = wanted.iter().map(|wanted| (wanted, false));
    for (wanted, earlier) in of_permission.chain(upgraded.iter().map(|wanted| (wanted, true))) {
        if found.len() + requests.len() > MAX_WORK {
            return Err(too_much(TooMuch));
        }
        let scopes: BTreeSet<Uuid> = (wanted.scopes.iter())
            .filter_map(|name| scope_ids.get(name.as_str()).copied())
            .collect();
        if scopes.is_empty() && !wanted.scopes.is_empty() {
            if earlier {
                continue;
            }
            return Err(OAuthError::invalid_scope(format!(
                "One of the given scopes {:?} is invalid",
                wanted.scopes
            )));
        }
        let Some(name) = &wanted.resource else {
            let having = find(ResourceQuery {
                any_scope: Some(scopes.iter().copied().collect()),
                ..ResourceQuery::default()
            })
            .await?;
            if having.is_empty() {
                requests.extend(
                    scopes
                        .iter()
                        .map(|scope| (Request::for_scope(*scope), !earlier)),
                );
            }
            found.extend(having.into_iter().map(|r| (r, scopes.clone(), !earlier)));
            continue;
        };
        let matching: Vec<Resource> = if let Some((prefix, kind)) =
            (name.split_once(':')).filter(|(prefix, _)| prefix.starts_with("resource-type"))
        {
            let of_kind = ResourceQuery {
                kind: Some(kind.to_string()),
                ..ResourceQuery::default()
            };
            let of_kind = find(of_kind).await?;
            of_kind
                .into_iter()
                .filter(|resource| match prefix {
                    "resource-type" => resource.owner == Owner::Server,
                    "resource-type-instance" => resource.owner != Owner::Server,
                    "resource-type-owner" => resource.owner == identity.owns,
                    _ => prefix == "resource-type-any",
                })
                .collect()
        } else if by_uri && !earlier {
            let same = ResourceQuery {
                uri: Some(name.clone()),
                ..ResourceQuery::default()
            };
            let mut same = find(same).await?;
            let matching = request.permission_resource_matching_uri.as_deref();
            if same.is_empty() && flag(matching, false) {
                let best = server.by_pattern(state, name).await;
                same.extend(best.map_err(failed("reading resources"))?);
            }
            same
        } else {
            (called.get(name).into_iter().flatten())
                .map(|resource| (*resource).clone())
                .collect()
        };
        if matching.is_empty() && !earlier && !name.starts_with("resource-type") {
            return Err(refused(
                StatusCode::BAD_REQUEST,
                "invalid_resource",
                match by_uri {
                    true => format!("Resource with uri [{name}] does not exist."),
                    false => format!("Resource with id [{name}] does not exist."),
                },
            ));
        }
        found.extend(matching.into_iter().map(|r| (r, scopes.clone(), !earlier)));
    }

    let resources: Vec<Resource> = found
        .iter()
        .map(|(resource, ..)| resource.clone())
        .collect();
    let known = (server.with_types(state, resources).await).map_err(failed("reading resources"))?;
    let asked: Vec<bool> = found.iter().map(|(.., asked)| *asked).collect();
    let found = found
        .into_iter()
        .map(|(resource, scopes, _)| (resource, scopes));
    let found = Request::for_resources(found.collect(), &known).map_err(too_much)?;
    // Asked for twice, a resource is decided on once.
    let mut at: HashMap<Uuid, usize> = HashMap::new();
    for (request, asked) in found.into_iter().zip(asked) {
        let id = request
            .resource
            .as_ref()
            .map(|resource| resource.id)
            .unwrap_or_default();
        match at.get(&id) {
            Some(at) => {
                let (known, was_asked) = &mut requests[*at];
                known.scopes.extend(request.scopes);
                *was_asked |= asked;
            }
            None => {
                at.insert(id, requests.len());
                requests.push((request, asked));
            }
        }
    }
    Ok(requests)
}

/// Leave with the owners what was asked of them and is not granted.
async fn ask_owners(
    state: &HekatekeyState,
    server: &Server,
    identity: &Identity,
    decided: &[(Request, Decision)],
) -> Result<(), OAuthError> {
    let mut tickets = Vec::new();
    for (request, decision) in decided {
        let Some(resource) = (request.resource.as_ref()).filter(|resource| {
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
        if resource.scopes.is_empty() {
            if !decision.permitted {
                tickets.push(new(None));
            }
        } else {
            tickets.extend(
                request
                    .scopes
                    .difference(&decision.scopes)
                    .map(|scope| new(Some(*scope))),
            );
        }
    }
    if tickets.is_empty() {
        return Ok(());
    }
    let store = store(state).map_err(failed("keeping permission tickets"))?;
    (store.add_tickets(&server.client.client_id, &tickets).await)
        .map_err(|e| OAuthError::server("keeping permission tickets", e))?;
    Ok(())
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
