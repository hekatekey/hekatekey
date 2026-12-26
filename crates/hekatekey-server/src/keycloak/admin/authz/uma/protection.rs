//! The Protection API, `/realms/{realm}/authz/protection`: a resource
//! server, or a member through it, registers resources, asks for permission
//! tickets and says what is shared (`services/.../authorization/protection`).
//!
//! The access token names the resource server: the client it was issued to.
//! Its own service account speaks for it; anybody else needs its
//! `uma_protection` role for resources and tickets, and reaches only what
//! is their own.

use std::collections::{HashMap, HashSet};

use axum::body::to_bytes;
use axum::extract::{FromRequestParts, Request};
use axum::http::{header, HeaderValue, Method};
use hekatekey_identity::authorization_services::representation::shared_policy_json;
use hekatekey_identity::authorization_services::uma::{
    owner_id, ticket_json, NewTicket, ShareQuery, Ticket, PROTECTION_ROLE,
};

use super::*;
use crate::auth::login_hardening::{record, ClientContext};
use crate::auth::token_routes::{principal_from_presented_token, token_config};

/// Largest JSON body read here.
const MAX_BODY: usize = 1024 * 1024;

/// What Keycloak answers here with: `error` and `error_description`.
fn error(status: StatusCode, error: &str, description: impl Into<String>) -> KcError {
    let body = json!({ "error": error, "error_description": description.into() });
    KcError::raw((status, Json(body)).into_response())
}

fn invalid(description: impl Into<String>) -> KcError {
    error(StatusCode::BAD_REQUEST, "invalid_request", description)
}

/// One request: the resource server and who uses it.
struct Protection<'a> {
    state: &'a HekatekeyState,
    server: Server,
    identity: Identity,
    claims: AccessTokenClaims,
    client: ClientContext,
}

/// Serve `/realms/{realm}/authz/protection{tail}`.
pub(crate) async fn handle(
    state: &HekatekeyState,
    realm: &crate::keycloak::Realm,
    tail: &str,
    request: Request,
) -> Response {
    let mut response =
        (serve(state, realm, tail, request).await).unwrap_or_else(IntoResponse::into_response);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

async fn serve(
    state: &HekatekeyState,
    realm: &crate::keycloak::Realm,
    tail: &str,
    request: Request,
) -> KcResult<Response> {
    let (mut parts, body) = request.into_parts();
    let claims = authenticate(state, realm, tail, &parts).await?;
    let client = ClientContext::from_request_parts(&mut parts, state)
        .await
        .map_err(|e| KcError::raw(e.into_response()))?;
    let query = parts.uri.query().unwrap_or_default().to_string();
    let bytes = to_bytes(body, MAX_BODY)
        .await
        .map_err(|_| KcError::new(StatusCode::PAYLOAD_TOO_LARGE, "body too large"))?;
    let json = || -> KcResult<Value> {
        serde_json::from_slice(&bytes).map_err(|_| invalid("a JSON body is expected"))
    };
    let segments: Vec<&str> = tail.trim_matches('/').split('/').collect();
    let method = &parts.method;
    // The token and its proof are looked at once; the rest starts again when
    // the resource server changed meanwhile. A change is made to it as it is
    // now, so only what reads goes on from what was read before.
    let seen = Moment::default();
    consistently(|| async {
        let moment = if method == Method::GET {
            seen.clone()
        } else {
            Moment::default()
        };
        let (claims, client) = (claims.clone(), client.clone());
        let protection = Protection::open(state, realm, claims, client, &moment).await?;
        protection.answer(method, &segments, &query, &json).await
    })
    .await
}

impl Protection<'_> {
    async fn answer(
        mut self,
        method: &Method,
        segments: &[&str],
        query: &str,
        json: &(dyn Fn() -> KcResult<Value> + Send + Sync),
    ) -> KcResult<Response> {
        match (method, segments) {
            (_, ["resource_set", ..]) => {
                self.needs_role()?;
                if !(self.server.settings.server).allow_remote_resource_management {
                    return Err(error(
                        StatusCode::BAD_REQUEST,
                        "not_supported",
                        "Remote management is disabled.",
                    ));
                }
                match (method, &segments[1..]) {
                    (&Method::POST, []) => self.create_resource(json()?).await,
                    (&Method::GET, []) => self.resources(query).await,
                    (&Method::GET, [id]) => self.resource(id).await,
                    (&Method::PUT, [id]) => self.update_resource(id, json()?).await,
                    (&Method::DELETE, [id]) => self.delete_resource(id).await,
                    _ => Err(KcError::not_found("HTTP 404 Not Found")),
                }
            }
            (&Method::POST, ["permission"]) => self.permission(json()?).await,
            (_, ["permission", "ticket", rest @ ..]) => {
                self.needs_role()?;
                match (method, rest) {
                    (&Method::POST, []) => self.create_ticket(json()?).await,
                    (&Method::PUT, []) => self.update_ticket(json()?).await,
                    (&Method::GET, []) => self.tickets(query, false).await,
                    (&Method::GET, ["count"]) => self.tickets(query, true).await,
                    (&Method::DELETE, [id]) => self.delete_ticket(id).await,
                    _ => Err(KcError::not_found("HTTP 404 Not Found")),
                }
            }
            (&Method::GET, ["uma-policy"]) => self.policies(query).await,
            (&Method::POST, ["uma-policy", id]) => self.create_policy(id, json()?).await,
            (&Method::GET, ["uma-policy", id]) => self.policy(id).await,
            (&Method::PUT, ["uma-policy", id]) => self.update_policy(id, json()?).await,
            (&Method::DELETE, ["uma-policy", id]) => self.delete_policy(id).await,
            _ => Err(KcError::not_found("HTTP 404 Not Found")),
        }
    }
}

/// The claims of the request's access token: one of the realm, for the
/// realm itself, with the proof it needs, and nobody's delegate.
async fn authenticate(
    state: &HekatekeyState,
    realm: &crate::keycloak::Realm,
    tail: &str,
    parts: &axum::http::request::Parts,
) -> KcResult<AccessTokenClaims> {
    let missing = || {
        let mut response = (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "invalid_bearer_token",
                "error_description": "Could not obtain bearer access_token from request.",
            })),
        )
            .into_response();
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"hekatekey\""),
        );
        KcError::raw(response)
    };
    let (scheme, token) = (parts.headers.get(header::AUTHORIZATION))
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .ok_or_else(missing)?;
    let dpop = scheme.eq_ignore_ascii_case("dpop");
    if !dpop && !scheme.eq_ignore_ascii_case("bearer") {
        return Err(missing());
    }
    let certificate = crate::mtls::presented_certificate(state, &parts.extensions, &parts.headers)
        .await
        .map_err(|e| KcError::raw(e.into_response()))?;
    let path = format!("/authz/protection{tail}");
    let dpop = dpop.then_some((parts.method.as_str(), path.as_str(), &parts.headers));
    let claims = principal_from_presented_token(state, token.trim(), dpop, &certificate)
        .await
        .map_err(|e| KcError::raw(e.into_response()))?
        .claims;
    if claims.org_id != realm.org_id {
        return Err(missing());
    }
    if claims.act.is_some() || claims.agent_id.is_some() || claims.may_act.is_some() {
        return Err(error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "Delegated or agent tokens are not allowed to access this service",
        ));
    }
    Ok(claims)
}

/// The value of a query parameter, when it has one.
fn param(query: &str, name: &str) -> Option<String> {
    form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.is_empty())
}

fn number(query: &str, name: &str) -> KcResult<Option<i64>> {
    (param(query, name))
        .map(|value| {
            value
                .parse()
                .map_err(|_| invalid(format!("{name} must be a number")))
        })
        .transpose()
}

fn truth(query: &str, name: &str) -> Option<bool> {
    param(query, name).map(|value| value.eq_ignore_ascii_case("true"))
}

impl<'a> Protection<'a> {
    async fn open(
        state: &'a HekatekeyState,
        realm: &crate::keycloak::Realm,
        claims: AccessTokenClaims,
        client: ClientContext,
        moment: &Moment,
    ) -> KcResult<Self> {
        let no_server = || {
            error(
                StatusCode::FORBIDDEN,
                "invalid_clientId",
                "The client of the token is not registered as a resource server.",
            )
        };
        let realm = Realm {
            org_id: realm.org_id,
            name: realm.name.clone(),
        };
        let found = (state.oauth.store.get(&claims.client_id).await)
            .map_err(db("client lookup"))?
            .filter(|client| client.enabled && client.org_id == Some(realm.org_id))
            .ok_or_else(no_server)?;
        let identity = Identity::of(&claims, &found.client_id).ok_or_else(no_server)?;
        let server = open(state, realm, found, moment)
            .await?
            .ok_or_else(no_server)?;
        Ok(Self {
            state,
            server,
            identity,
            claims,
            client,
        })
    }

    /// Whether the resource server itself asks.
    fn is_server(&self) -> bool {
        self.identity.owns == Owner::Server
    }

    fn needs_role(&self) -> KcResult<()> {
        let own = self.server.directory.name_of(&self.server.client.client_id);
        let holds = own
            .and_then(|own| {
                (self
                    .claims
                    .extra
                    .get("resource_access")?
                    .get(own)?
                    .get("roles")?)
                .as_array()
            })
            .is_some_and(|roles| roles.iter().any(|role| role == PROTECTION_ROLE));
        if self.is_server() || holds {
            return Ok(());
        }
        Err(error(
            StatusCode::FORBIDDEN,
            "invalid_scope",
            "Requires uma_protection scope.",
        ))
    }

    fn client_id(&self) -> String {
        self.server.client.client_id.clone()
    }

    async fn log(&self, operation: &str, kind: &str, path: String) {
        let mut event = (self.client)
            .event(AuditEventType::AuthorizationServicesUpdated)
            .org(self.server.realm.org_id)
            .metadata(json!({
                "clientId": self.server.client.client_id,
                "operation": operation,
                "kind": kind,
                "path": path,
                "subject": self.identity.subject,
            }));
        if let TokenSubjectKind::User = self.claims.kind {
            event = event.actor_user(self.identity.subject);
        }
        record(self.state, event).await;
    }

    // ── resources ────────────────────────────────────────────────────────

    /// The resource, when it is the caller's to manage.
    async fn managed(&self, raw: &str) -> KcResult<Resource> {
        let missing = || error(StatusCode::NOT_FOUND, "not_found", "Resource not found");
        let id = Uuid::parse_str(raw).map_err(|_| missing())?;
        let resource = (self.found(id).await?).ok_or_else(missing)?;
        if !self.is_server() && resource.owner != self.identity.owns {
            return Err(error(
                StatusCode::FORBIDDEN,
                "forbidden",
                "You don't have permission to manage this resource",
            ));
        }
        Ok(resource)
    }

    async fn found(&self, id: Uuid) -> KcResult<Option<Resource>> {
        let query = ResourceQuery {
            ids: Some(vec![id]),
            ..ResourceQuery::default()
        };
        Ok(self.server.find(self.state, &query).await?.pop())
    }

    async fn shown(&mut self, resource: &Resource) -> KcResult<Value> {
        (self.server)
            .know(self.state, owners(std::slice::from_ref(resource)))
            .await?;
        let mut value = resource_json(
            resource,
            &self.server.settings,
            &self.server.directory,
            true,
        );
        // UMA's names, beside Keycloak's.
        value["resource_scopes"] = value["scopes"].clone();
        Ok(value)
    }

    /// A representation whose owner, if it says one, is the caller.
    fn owned(&self, body: Value) -> KcResult<Map<String, Value>> {
        let mut body = object(body)?;
        let given = match body.get("owner") {
            None | Some(Value::Null) => None,
            Some(Value::Object(owner)) => owner.get("id").or(owner.get("name")).cloned(),
            Some(owner) => Some(owner.clone()),
        };
        let own = owner_id(
            self.identity.owns,
            &self.server.settings,
            &self.server.directory,
        );
        let names: Vec<Value> = [
            own.map(|id| json!(id)),
            self.claims.extra.get("preferred_username").cloned(),
            Some(json!(self.server.client.client_id)),
            (self.server.directory.name_of(&self.server.client.client_id)).map(|n| json!(n)),
        ]
        .into_iter()
        .flatten()
        .take(if self.is_server() { 4 } else { 2 })
        .collect();
        if given.is_some_and(|given| !given.is_null() && !names.contains(&given)) {
            return Err(invalid("A resource is registered for whoever registers it"));
        }
        body.insert("owner".into(), json!({ "id": own }));
        Ok(body)
    }

    async fn create_resource(&mut self, body: Value) -> KcResult<Response> {
        let body = self.owned(body)?;
        if ["_id", "id"]
            .iter()
            .any(|id| body.get(*id).is_some_and(|id| !id.is_null()))
        {
            return Err(invalid(
                "Resource identifier must not be provided when creating a resource.",
            ));
        }
        let client_id = self.client_id();
        let value = Value::Object(body.clone());
        let mut draft = self.server.draft(self.state, &value, Vec::new()).await?;
        let created = draft.create_resource(&body).map_err(refused)?;
        commit(self.state, &client_id, &draft).await?;
        let (settings, resource) = (
            draft.settings.clone(),
            draft.resources.iter().find(|r| r.id == created).cloned(),
        );
        self.server.settings = settings;
        let resource = resource.ok_or_else(|| KcError::internal("a new resource", "not kept"))?;
        self.log("CREATE", "resource", format!("/resource/{created}"))
            .await;
        let shown = self.shown(&resource).await?;
        Ok((StatusCode::CREATED, Json(shown)).into_response())
    }

    async fn resource(&mut self, id: &str) -> KcResult<Response> {
        let resource = self.managed(id).await?;
        Ok(Json(self.shown(&resource).await?).into_response())
    }

    async fn update_resource(&mut self, id: &str, body: Value) -> KcResult<Response> {
        let resource = self.managed(id).await?;
        let target = resource.id;
        let client_id = self.client_id();
        // The draft refuses another owner than the one it has.
        let body = object(body)?;
        let value = Value::Object(body.clone());
        let mut draft = (self.server)
            .draft(self.state, &value, vec![resource])
            .await?;
        draft.update_resource(&body, target).map_err(refused)?;
        commit(self.state, &client_id, &draft).await?;
        self.log("UPDATE", "resource", format!("/resource/{target}"))
            .await;
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    async fn delete_resource(&mut self, id: &str) -> KcResult<Response> {
        let id = self.managed(id).await?.id;
        let settings = self.server.settings.clone();
        let mut draft = Draft::new(settings, Vec::new(), &self.server.directory);
        draft.delete_resource(id);
        commit(self.state, &self.server.client.client_id, &draft).await?;
        self.log("DELETE", "resource", format!("/resource/{id}"))
            .await;
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    async fn resources(&mut self, query: &str) -> KcResult<Response> {
        let owner = if self.is_server() {
            param(query, "owner")
        } else {
            let own = self.identity.subject;
            // A member finds only their own, whatever they ask for.
            Some(own.to_string())
        };
        let filter = ResourceFilter {
            id: param(query, "_id"),
            name: param(query, "name"),
            exact_name: truth(query, "exactName"),
            uri: param(query, "uri"),
            matching_uri: truth(query, "matchingUri"),
            owner,
            kind: param(query, "type"),
            scope: param(query, "scope"),
            deep: None,
            first: number(query, "first")?,
            max: number(query, "max")?,
        };
        let found = filtered(self.state, &mut self.server, &filter).await?;
        if truth(query, "deep") != Some(true) {
            let ids: Vec<Uuid> = found.iter().map(|resource| resource.id).collect();
            return Ok(Json(ids).into_response());
        }
        self.server.know(self.state, owners(&found)).await?;
        let (settings, directory) = (&self.server.settings, &self.server.directory);
        let shown: Vec<Value> = (found.iter())
            .map(|resource| resource_json(resource, settings, directory, true))
            .collect();
        Ok(Json(shown).into_response())
    }

    // ── permission tickets for the grant ─────────────────────────────────

    /// A ticket, signed, for what a request to the resource server lacked
    /// (`AbstractPermissionService.create`).
    async fn permission(&self, body: Value) -> KcResult<Response> {
        let asked = match body {
            Value::Array(asked) => asked,
            asked => vec![asked],
        };
        if asked.is_empty() {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "invalid_permission_request",
                "Invalid permission request.",
            ));
        }
        // Indexed: a request can name many.
        let scope_ids: HashMap<&str, Uuid> = (self.server.settings.scopes.iter())
            .map(|scope| (scope.name.as_str(), scope.id))
            .collect();
        let known_scope = |name: &str| {
            let id = scope_ids.get(name).copied();
            id.ok_or_else(|| invalid_scope(name))
        };
        // Of each: the resources, the scopes, and which answer they are.
        let mut about: Vec<(Vec<Resource>, BTreeSet<String>)> = Vec::new();
        let mut claims = Map::new();
        let mut names_left = evaluation::MAX_SCOPES;
        if asked.len() > evaluation::MAX_NAMED {
            return Err(invalid("Too many permissions are asked for at once"));
        }
        for asked in &asked {
            let asked = object(asked.clone())?;
            let text = |name: &str| asked.get(name).and_then(Value::as_str);
            let mut scopes: BTreeSet<String> = BTreeSet::new();
            for field in ["resource_scopes", "scopes"] {
                for scope in asked
                    .get(field)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    names_left = (names_left.checked_sub(1))
                        .ok_or_else(|| invalid("Too many scopes are asked for at once"))?;
                    let name = scope.as_str().or_else(|| scope.get("name")?.as_str());
                    scopes.insert(name.unwrap_or_default().to_string());
                }
            }
            if let Some(more) = asked.get("claims").filter(|claims| !claims.is_null()) {
                if grant::claims_of(Some(more)).is_none() {
                    return Err(invalid("claims must be lists of strings"));
                }
                claims.extend(more.as_object().cloned().unwrap_or_default());
            }
            let resource = text("resource_id").or(text("resource_set_id"));
            let Some(resource) = resource else {
                if scopes.is_empty() {
                    return Err(error(
                        StatusCode::BAD_REQUEST,
                        "invalid_resource_id",
                        "Resource id or name not provided.",
                    ));
                }
                for scope in &scopes {
                    known_scope(scope)?;
                }
                about.push((Vec::new(), scopes));
                continue;
            };
            let found = self.resources_named(resource).await?;
            if found.is_empty() {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid_resource_id",
                    format!("Resource set with id [{resource}] does not exists in this server."),
                ));
            }
            about.push((found, scopes));
        }
        // What the resource server's own of a type have, one of a user of that
        // type has too.
        let kinds: BTreeSet<&str> = (about.iter())
            .flat_map(|(resources, _)| resources)
            .filter(|resource| resource.owner != Owner::Server)
            .filter_map(|resource| resource.kind.as_deref())
            .collect();
        let mut typed: HashMap<String, HashSet<Uuid>> = HashMap::new();
        if !kinds.is_empty() {
            let query = ResourceQuery {
                kinds: Some(kinds.iter().map(|kind| kind.to_string()).collect()),
                owner: Some(Owner::Server),
                ..ResourceQuery::default()
            };
            let mut left = MAX_RESOURCES;
            for resource in self.server.some(self.state, query, &mut left).await? {
                let kind = resource.kind.unwrap_or_default();
                typed.entry(kind).or_default().extend(resource.scopes);
            }
        }
        let mut permissions = Vec::new();
        for (resources, scopes) in &about {
            if resources.is_empty() {
                permissions.push(json!({ "scopes": scopes }));
            }
            for resource in resources {
                let own: HashSet<&Uuid> = resource.scopes.iter().collect();
                let typed = (resource.kind.as_deref())
                    .filter(|_| resource.owner != Owner::Server)
                    .and_then(|kind| typed.get(kind));
                for scope in scopes {
                    let id = known_scope(scope)?;
                    if !own.contains(&id) && !typed.is_some_and(|typed| typed.contains(&id)) {
                        return Err(invalid_scope(scope));
                    }
                }
                permissions.push(json!({ "rsid": resource.id, "scopes": scopes }));
            }
        }
        let said = claims.iter().map(|(name, values)| {
            let values = values.as_array().into_iter().flatten();
            (name, values.filter_map(Value::as_str).map(str::len).sum())
        });
        evaluation::is_small(said).map_err(invalid)?;
        let config = token_config(self.state, Some(self.server.realm.org_id))
            .await
            .map_err(|e| KcError::raw(e.into_response()))?
            .ok_or_else(|| KcError::internal("signing a permission ticket", "no issuer"))?;
        let mut ticket = json!({
            "typ": TICKET_TYP,
            "jti": Uuid::new_v4(),
            "iss": config.issuer,
            "aud": config.issuer,
            "azp": self.server.directory.name_of(&self.server.client.client_id),
            "sub": self.claims.sub,
            "iat": Utc::now().timestamp(),
            "exp": self.claims.exp,
            "permissions": permissions,
        });
        if !claims.is_empty() {
            ticket["claims"] = claims.into();
        }
        let ticket = (self.state.tokens)
            .sign(config.access_token_alg(), Some("JWT"), &ticket)
            .await
            .map_err(|e| KcError::internal("signing a permission ticket", e))?;
        Ok((StatusCode::CREATED, Json(json!({ "ticket": ticket }))).into_response())
    }

    /// By id; or by name, the caller's own and the resource server's.
    async fn resources_named(&self, text: &str) -> KcResult<Vec<Resource>> {
        if let Ok(id) = Uuid::parse_str(text) {
            if let Some(found) = self.found(id).await? {
                return Ok(vec![found]);
            }
        }
        let mut found = Vec::new();
        for owner in BTreeSet::from([self.identity.owns, Owner::Server]) {
            let query = ResourceQuery {
                name: Some(text.to_string()),
                owner: Some(owner),
                ..ResourceQuery::default()
            };
            let named = self.server.find(self.state, &query).await?;
            found.extend(named.into_iter().filter(|resource| resource.name == text));
        }
        Ok(found)
    }

    // ── what was asked of an owner, and answered ─────────────────────────

    async fn ticket(&self, id: &str) -> KcResult<Ticket> {
        let missing = || invalid("invalid_ticket");
        let id = Uuid::parse_str(id).map_err(|_| missing())?;
        let query = TicketQuery {
            id: Some(id),
            ..TicketQuery::default()
        };
        let mut found = (store(self.state)?.tickets(&self.client_id(), &query).await)
            .map_err(db("reading permission tickets"))?;
        found.pop().ok_or_else(missing)
    }

    fn not_theirs(what: &str, by: &str) -> KcError {
        error(
            StatusCode::FORBIDDEN,
            "not_authorised",
            format!("permissions for [{what}] can be {by}"),
        )
    }

    async fn create_ticket(&mut self, body: Value) -> KcResult<Response> {
        let body = object(body)?;
        let text = |name: &str| (body.get(name)).and_then(Value::as_str).map(str::to_string);
        let refuse = |why: &str| Err(error(StatusCode::BAD_REQUEST, "invalid_permission", why));
        if text("id").is_some() {
            return refuse("created permissions should not have id");
        }
        let Some(named) = text("resource") else {
            return refuse("created permissions should have resource");
        };
        let Some(scope) = text("scopeName").or(text("scope")) else {
            return refuse("created permissions should have scope or scopeName");
        };
        let Some(requester) = text("requester").or(text("requesterName")) else {
            return refuse("created permissions should have requester or requesterName");
        };
        let resource = match Uuid::parse_str(&named) {
            Ok(id) => self.found(id).await?,
            Err(_) => None,
        };
        let Some(resource) = resource else {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "invalid_resource_id",
                format!("Resource set with id [{named}] does not exists in this server."),
            ));
        };
        if !self.is_server() && resource.owner != self.identity.owns {
            return Err(Self::not_theirs(
                &named,
                "only created by the owner or by the resource server itself",
            ));
        }
        if !resource.owner_managed_access {
            return refuse(
                "permission can only be created for resources with user-managed access enabled",
            );
        }
        self.server
            .know(self.state, vec![requester.clone()])
            .await?;
        let Some(requester) = self.server.directory.user(&requester) else {
            return refuse("Requester does not exists in this server as user.");
        };
        let known = (self.server.settings.scopes.iter())
            .find(|known| known.name == scope || known.id.to_string() == scope);
        let Some(known) = known else {
            return Err(invalid_scope(&scope));
        };
        if !resource.scopes.contains(&known.id) {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "invalid_resource_id",
                format!(
                    "Resource set with id [{named}] does not have Scope [{}]",
                    known.name
                ),
            ));
        }
        let new = NewTicket {
            resource: resource.id,
            scope: Some(known.id),
            requester,
            granted: body.get("granted") == Some(&Value::Bool(true)),
        };
        let added = (store(self.state)?
            .add_tickets(&self.client_id(), &[new])
            .await)
            .map_err(db("keeping a permission ticket"))?;
        let Some(id) = added.first() else {
            return refuse("Permission already exists");
        };
        self.log("CREATE", "ticket", format!("/permission/ticket/{id}"))
            .await;
        let ticket = self.ticket(&id.to_string()).await?;
        let (settings, directory) = (&self.server.settings, &self.server.directory);
        Ok(Json(ticket_json(&ticket, settings, directory, None)).into_response())
    }

    async fn update_ticket(&self, body: Value) -> KcResult<Response> {
        let body = object(body)?;
        let id = body.get("id").and_then(Value::as_str);
        let ticket = self.ticket(id.unwrap_or_default()).await?;
        if !self.is_server() && ticket.owner != self.identity.owns {
            return Err(Self::not_theirs(
                &ticket.resource.to_string(),
                "updated only by the owner or by the resource server",
            ));
        }
        let granted = body.get("granted") == Some(&Value::Bool(true));
        (store(self.state)?
            .grant_ticket(&self.client_id(), ticket.id, granted)
            .await)
            .map_err(db("writing a permission ticket"))?;
        self.log(
            "UPDATE",
            "ticket",
            format!("/permission/ticket/{}", ticket.id),
        )
        .await;
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    async fn delete_ticket(&self, id: &str) -> KcResult<Response> {
        let ticket = self.ticket(id).await?;
        if !self.is_server()
            && ticket.owner != self.identity.owns
            && ticket.requester != self.identity.subject
        {
            return Err(Self::not_theirs(
                &ticket.resource.to_string(),
                "deleted only by the owner, the requester, or the resource server",
            ));
        }
        (store(self.state)?
            .delete_ticket(&self.client_id(), ticket.id)
            .await)
            .map_err(db("removing a permission ticket"))?;
        self.log(
            "DELETE",
            "ticket",
            format!("/permission/ticket/{}", ticket.id),
        )
        .await;
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    /// A member sees the tickets they made and those about their own
    /// resources. (Keycloak shows anybody all of them.)
    async fn tickets(&mut self, query: &str, count: bool) -> KcResult<Response> {
        let mut filter = TicketQuery {
            granted: truth(query, "granted"),
            ..TicketQuery::default()
        };
        let none = || match count {
            true => Json(json!(0)).into_response(),
            false => Json(json!([])).into_response(),
        };
        if let Some(id) = param(query, "resourceId") {
            match Uuid::parse_str(&id) {
                Ok(id) => filter.resources = Some(vec![id]),
                Err(_) => return Ok(none()),
            }
        }
        if let Some(text) = param(query, "scopeId") {
            let known = (self.server.settings.scopes.iter())
                .find(|scope| scope.id.to_string() == text || scope.name == text);
            match known {
                Some(scope) => filter.scope = Some(scope.id),
                None => return Ok(none()),
            }
        }
        for name in ["owner", "requester"] {
            let Some(text) = param(query, name) else {
                continue;
            };
            self.server.know(self.state, vec![text.clone()]).await?;
            let user = self.server.directory.user(&text);
            let own = (self.server.directory.client(&text))
                .is_some_and(|client| client.client_id == self.server.client.client_id);
            match (name, user) {
                ("owner", _) if own => filter.owner = Some(Owner::Server),
                ("owner", Some(user)) => filter.owner = Some(Owner::User(user)),
                (_, Some(user)) => filter.requester = Some(user),
                _ => return Ok(none()),
            }
        }
        let client_id = self.client_id();
        let mut found = (store(self.state)?.tickets(&client_id, &filter).await)
            .map_err(db("reading permission tickets"))?;
        if !self.is_server() {
            found.retain(|ticket| {
                ticket.owner == self.identity.owns || ticket.requester == self.identity.subject
            });
        }
        if count {
            return Ok(Json(json!(found.len())).into_response());
        }
        let first = number(query, "first")?;
        let max = number(query, "max")?;
        let found: Vec<Ticket> = page(found, first, max.or(Some(DEFAULT_MAX)));
        let mut names: BTreeMap<Uuid, String> = BTreeMap::new();
        if truth(query, "returnNames") == Some(true) {
            let about = ResourceQuery {
                ids: Some(found.iter().map(|ticket| ticket.resource).collect()),
                ..ResourceQuery::default()
            };
            let resources = self.server.find(self.state, &about).await?;
            let mut users = owners(&resources);
            users.extend(found.iter().map(|ticket| ticket.requester.to_string()));
            self.server.know(self.state, users).await?;
            names.extend(resources.into_iter().map(|r| (r.id, r.name)));
        }
        let (settings, directory) = (&self.server.settings, &self.server.directory);
        let shown: Vec<Value> = (found.iter())
            .map(|ticket| {
                let name = names.get(&ticket.resource).map(String::as_str);
                ticket_json(ticket, settings, directory, name)
            })
            .collect();
        Ok(Json(shown).into_response())
    }

    // ── an owner's own permissions ───────────────────────────────────────

    /// The caller's resource `raw`, when they may say who else has it.
    async fn shareable(&self, raw: &str) -> KcResult<Resource> {
        let found = match Uuid::parse_str(raw) {
            Ok(id) => self.found(id).await?,
            Err(_) => None,
        };
        let Some(resource) = found else {
            return Err(invalid(format!("Resource [{raw}] cannot be found")));
        };
        if resource.owner != self.identity.owns {
            return Err(invalid(format!(
                "Only resource owner can access policies for resource [{raw}]"
            )));
        }
        if !resource.owner_managed_access {
            return Err(invalid(
                "Only resources with owner managed accessed can have policies",
            ));
        }
        if !(self.server.settings.server).allow_remote_resource_management {
            return Err(error(
                StatusCode::FORBIDDEN,
                "request_not_supported",
                "Remote Resource Management not enabled on the resource server",
            ));
        }
        Ok(resource)
    }

    async fn shares(&self, query: &ShareQuery) -> KcResult<Vec<Policy>> {
        (store(self.state)?.shares(&self.client_id(), query).await)
            .map_err(db("reading what owners share"))
    }

    /// The caller's permission `raw` and the resource it shares.
    async fn shared(&self, raw: &str) -> KcResult<(Policy, Resource)> {
        let policy = match Uuid::parse_str(raw) {
            Ok(id) => {
                let query = ShareQuery {
                    id: Some(id),
                    ..ShareQuery::default()
                };
                self.shares(&query).await?.pop()
            }
            Err(_) => None,
        };
        let missing = || {
            error(
                StatusCode::NOT_FOUND,
                "invalid_request",
                format!("Policy with [{raw}] does not exist"),
            )
        };
        let policy = policy.ok_or_else(missing)?;
        let resource = policy.resources.first().ok_or_else(missing)?.to_string();
        Ok((policy, self.shareable(&resource).await?))
    }

    async fn policy_shown(&mut self, policy: &Policy) -> KcResult<Value> {
        let mut only = self.server.settings.clone();
        only.policies = vec![policy.clone()];
        (self.server)
            .know(self.state, users_of_policies(&only))
            .await?;
        let mut value = shared_policy_json(policy, &self.server.settings, &self.server.directory);
        value["owner"] = json!(owner_id(
            self.identity.owns,
            &self.server.settings,
            &self.server.directory
        ));
        Ok(value)
    }

    async fn policy(&mut self, id: &str) -> KcResult<Response> {
        let (policy, _) = self.shared(id).await?;
        Ok(Json(self.policy_shown(&policy).await?).into_response())
    }

    async fn write_policy(
        &mut self,
        body: Value,
        resource: Resource,
        target: Option<Uuid>,
    ) -> KcResult<Policy> {
        let mut body = object(body)?;
        // What an answer shows can be sent back; nobody else can be named.
        let own = owner_id(
            self.identity.owns,
            &self.server.settings,
            &self.server.directory,
        );
        if let Some(owner) = body.remove("owner").filter(|owner| !owner.is_null()) {
            if owner != json!(own) {
                return Err(invalid("The owner of a permission is the resource's"));
            }
        }
        let value = Value::Object(body.clone());
        let client_id = self.client_id();
        let others = ShareQuery {
            resources: Some(vec![resource.id]),
            ..ShareQuery::default()
        };
        let others = self.shares(&others).await?;
        self.server.settings.policies.extend(others);
        let mut draft = (self.server)
            .draft(self.state, &value, vec![resource.clone()])
            .await?;
        let id = (draft.share(&body, &resource, target)).map_err(refused)?;
        commit(self.state, &client_id, &draft).await?;
        let written = draft.settings.policy(id).cloned();
        written.ok_or_else(|| KcError::internal("a permission", "not kept"))
    }

    async fn create_policy(&mut self, resource: &str, body: Value) -> KcResult<Response> {
        let resource = self.shareable(resource).await?;
        let policy = self.write_policy(body, resource, None).await?;
        self.log("CREATE", "policy", format!("/permission/{}", policy.id))
            .await;
        Ok(Json(self.policy_shown(&policy).await?).into_response())
    }

    async fn update_policy(&mut self, id: &str, body: Value) -> KcResult<Response> {
        let (policy, resource) = self.shared(id).await?;
        self.write_policy(body, resource, Some(policy.id)).await?;
        self.log("UPDATE", "policy", format!("/permission/{}", policy.id))
            .await;
        Ok(StatusCode::CREATED.into_response())
    }

    async fn delete_policy(&mut self, id: &str) -> KcResult<Response> {
        let (policy, _) = self.shared(id).await?;
        let settings = self.server.settings.clone();
        let mut draft = Draft::new(settings, Vec::new(), &self.server.directory);
        draft.delete_policy(policy.id).map_err(refused)?;
        commit(self.state, &self.server.client.client_id, &draft).await?;
        self.log("DELETE", "policy", format!("/permission/{}", policy.id))
            .await;
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    async fn policies(&mut self, query: &str) -> KcResult<Response> {
        let own = ShareQuery {
            owner: Some(self.identity.owns),
            ..ShareQuery::default()
        };
        let mut found = self.shares(&own).await?;
        if let Some(text) = param(query, "resource") {
            let about: BTreeSet<Uuid> = found.iter().flat_map(|p| p.resources.clone()).collect();
            let named = ResourceQuery {
                ids: Some(about.into_iter().collect()),
                brief: true,
                ..ResourceQuery::default()
            };
            let mut named = self.server.find(self.state, &named).await?;
            named.retain(|resource| resource.id.to_string() == text || like(&text, &resource.name));
            let named: HashSet<Uuid> = named.iter().map(|resource| resource.id).collect();
            found.retain(|policy| policy.resources.iter().any(|id| named.contains(id)));
        }
        if let Some(name) = param(query, "name") {
            found.retain(|policy| like(&name, &policy.name));
        }
        if let Some(text) = param(query, "scope") {
            let named: HashSet<Uuid> = (self.server.settings.scopes.iter())
                .filter(|scope| scope.id.to_string() == text || like(&text, &scope.name))
                .map(|scope| scope.id)
                .collect();
            found.retain(|policy| policy.scopes.iter().any(|id| named.contains(id)));
        }
        let max = number(query, "max")?.or(Some(DEFAULT_MAX));
        let mut shown = Vec::new();
        for policy in page(found, number(query, "first")?, max) {
            shown.push(self.policy_shown(&policy).await?);
        }
        Ok(Json(shown).into_response())
    }
}

fn invalid_scope(name: &str) -> KcError {
    error(
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        format!("Scope [{name}] is invalid"),
    )
}
