//! User-Managed Access 2.0 at a realm: the uma-ticket grant ([`grant`]),
//! the Protection API ([`protection`]) and what both need.

use std::collections::{BTreeMap, BTreeSet};

use chrono::Utc;
use hekatekey_identity::authorization_services::evaluate::Caller;
use hekatekey_identity::authorization_services::uma::{shared, ShareQuery, TicketQuery};
use hekatekey_identity::authorization_services::MAX_SHARES;
use hekatekey_identity::keycloak_storage::RoleHolder;
use hekatekey_identity::token::{AccessTokenClaims, TokenSubjectKind};

use super::evaluation::groups_of;
use super::*;
use crate::auth::token_routes::{OAuthError, TokenConfig};

pub(crate) mod grant;
pub(crate) mod protection;

/// The `typ` of a permission ticket: no other token of the realm has it.
const TICKET_TYP: &str = "permission-ticket";

/// Who a token of the realm speaks for, to one resource server.
#[derive(Clone, Copy, Debug)]
struct Identity {
    /// The member, or the service account of a client.
    subject: Uuid,
    /// Whose resources are theirs: a resource server's own account owns
    /// what the resource server does.
    owns: Owner,
}

impl Identity {
    /// `None` for a token of neither a member nor an OAuth client.
    fn of(claims: &AccessTokenClaims, server: &str) -> Option<Self> {
        let subject = claims.subject_uuid()?;
        let owns = match claims.kind {
            TokenSubjectKind::User => Owner::User(subject),
            TokenSubjectKind::Client
                if hekatekey_identity::oauth_client::looks_like_client_id(&claims.client_id) =>
            {
                if claims.client_id == server {
                    Owner::Server
                } else {
                    Owner::User(subject)
                }
            }
            _ => return None,
        };
        Some(Self { subject, owns })
    }
}

impl Server {
    /// The resource server alone; `None`: `client` is none.
    async fn deciding(
        state: &HekatekeyState,
        realm: &crate::keycloak::Realm,
        client: OAuthClient,
        moment: &Moment,
    ) -> KcResult<Option<Self>> {
        let Some(settings) = settings_at(state, &client, moment).await? else {
            return Ok(None);
        };
        let realm = Realm {
            org_id: realm.org_id,
            name: realm.name.clone(),
        };
        let directory = Directory {
            clients: vec![named_client(state, &realm, &client.client_id).await?],
            ..Directory::default()
        };
        Ok(Some(Server {
            realm,
            client,
            settings,
            directory,
            moment: moment.clone(),
        }))
    }

    /// As much of the realm as the policies speak of.
    async fn learn(&mut self, state: &HekatekeyState) -> KcResult<()> {
        let (settings, realm) = (&self.settings, &self.realm);
        let names = |found: fn(&Target) -> bool| {
            (settings.policies.iter())
                .flat_map(|policy| &policy.references)
                .any(|reference| reference.target.as_ref().is_some_and(found))
        };
        let directory = &mut self.directory;
        if names(|target| matches!(target, Target::Role(_) | Target::MembershipRole(_))) {
            let ids = ClientIds::load(state, realm).await?;
            directory.roles = roles(realm, &ids, all_stored(state, realm.org_id).await?);
        }
        if names(|target| matches!(target, Target::Group(_))) {
            directory.groups = groups(state, realm).await?;
        }
        if names(|target| matches!(target, Target::ClientScope(_))) {
            directory.client_scopes = client_scopes(state, realm).await?;
        }
        Ok(())
    }

    /// Count what the owners of these resources share among the policies, to
    /// ask what `requester` has of it.
    pub(super) async fn share(
        &mut self,
        state: &HekatekeyState,
        resources: Vec<Uuid>,
        requester: Option<Uuid>,
    ) -> KcResult<()> {
        if resources.is_empty() {
            return Ok(());
        }
        let client = &self.client.client_id;
        let query = ShareQuery {
            resources: Some(resources.clone()),
            max: Some(MAX_SHARES as i64 + 1),
            ..ShareQuery::default()
        };
        let mut given = (store(state)?.shares(client, &query).await)
            .map_err(db("reading what owners share"))?;
        let query = TicketQuery {
            resources: Some(resources),
            granted: Some(true),
            apart: Some(requester.unwrap_or_default()),
            max: Some(MAX_SHARES as i64 + 1),
            ..TicketQuery::default()
        };
        let tickets = (store(state)?.tickets(client, &query).await)
            .map_err(db("reading permission tickets"))?;
        if given.len() > MAX_SHARES || tickets.len() > MAX_SHARES {
            return Err(evaluation::too_much(TooMuch));
        }
        given.extend(shared(&tickets));
        self.settings.policies.extend(given);
        Ok(())
    }

    /// The scopes of others' resources that `requester` was given.
    async fn given_to(
        &self,
        state: &HekatekeyState,
        requester: Uuid,
    ) -> KcResult<BTreeMap<Uuid, BTreeSet<Uuid>>> {
        let query = TicketQuery {
            requester: Some(requester),
            granted: Some(true),
            max: Some(MAX_SHARES as i64 + 1),
            ..TicketQuery::default()
        };
        let tickets = (store(state)?.tickets(&self.client.client_id, &query).await)
            .map_err(db("reading permission tickets"))?;
        if tickets.len() > MAX_SHARES {
            return Err(evaluation::too_much(TooMuch));
        }
        let mut given: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        for ticket in tickets {
            given
                .entry(ticket.resource)
                .or_default()
                .extend(ticket.scope);
        }
        Ok(given)
    }
}

async fn named_client(
    state: &HekatekeyState,
    realm: &Realm,
    client_id: &str,
) -> KcResult<NamedClient> {
    let name = (state.keycloak())
        .keycloak_client_id(realm.org_id, client_id)
        .await?;
    Ok(NamedClient {
        id: client_uuid(client_id),
        name: name.unwrap_or_else(|| client_id.to_string()),
        client_id: client_id.to_string(),
    })
}

/// Whoever `claims` speaks for, as policies see them: what the token says,
/// and what they hold now only where a policy asks for that.
async fn caller(
    state: &HekatekeyState,
    server: &Server,
    claims: &AccessTokenClaims,
    identity: &Identity,
) -> KcResult<Caller> {
    let org_id = server.realm.org_id;
    let org = state.orgs.get_organization(org_id).await?;
    let Ok(Value::Object(said)) = serde_json::to_value(claims) else {
        return Err(KcError::internal("the claims of a token", "not an object"));
    };
    let kinds: BTreeSet<&str> = (server.settings.policies.iter())
        .map(|policy| policy.kind.as_str())
        .collect();
    let account = claims.kind == TokenSubjectKind::Client;
    let subject = identity.subject;
    let mut caller = Caller {
        subject: Some(subject),
        owns: Some(identity.owns),
        client: Some(claims.client_id.clone()),
        roles: server.directory.roles_in(&said),
        now: local_time(Utc::now(), &org.timezone),
        ..Caller::default()
    };
    if kinds.contains(PolicyKind::Role.as_str()) {
        let held = state.keycloak().effective_roles(org_id, subject).await?;
        caller.stored_roles = held.into_iter().map(Target::Role).collect();
        caller
            .stored_roles
            .extend(claims.role.map(Target::MembershipRole));
    }
    if kinds.contains(PolicyKind::Group.as_str()) || kinds.contains(PolicyKind::Uma.as_str()) {
        caller.groups = groups_of(state, org_id, subject, account).await?;
    }
    let scopes = claims.scopes();
    caller.client_scopes = (server.directory.client_scopes.iter())
        .filter(|(_, name)| scopes.allows(name))
        .map(|(id, _)| *id)
        .collect();
    caller.claims = said;
    Ok(caller)
}

/// The role of `client` that opens its Protection API, held by its own
/// service account (`RepresentationToModel.createResourceServer`).
pub(super) async fn give_protection_role(
    state: &HekatekeyState,
    org_id: Uuid,
    client: &str,
) -> KcResult<()> {
    let name = hekatekey_identity::authorization_services::uma::PROTECTION_ROLE;
    let keycloak = state.keycloak();
    let role = hekatekey_identity::keycloak_storage::KeycloakRole {
        role_id: Uuid::new_v4(),
        client_id: Some(client.to_string()),
        name: name.to_string(),
        description: None,
        attributes: json!({}),
    };
    // `false`: it has one already.
    keycloak.create_role(org_id, &role).await?;
    let role = (keycloak.all_roles(org_id).await?.into_iter())
        .find(|role| role.client_id.as_deref() == Some(client) && role.name == name);
    if let (Some(role), Some(account)) = (role, keycloak.client_service_account(client).await?) {
        let holder = RoleHolder::ServiceAccount(account.user_id);
        keycloak
            .set_role_mapping(org_id, holder, role.role_id, true)
            .await?;
    }
    Ok(())
}

/// The claims of a permission ticket of this realm that is still good.
async fn read_ticket(
    state: &HekatekeyState,
    config: &TokenConfig,
    ticket: &str,
) -> Result<Option<Map<String, Value>>, OAuthError> {
    let jwks = (state.tokens.jwks().await)
        .map_err(|e| OAuthError::server("reading a permission ticket", e))?;
    let Ok(verified) = hekatekey_identity::token::verify_jws(ticket, &jwks) else {
        return Ok(None);
    };
    let Ok(claims) = serde_json::from_slice::<Map<String, Value>>(&verified.payload) else {
        return Ok(None);
    };
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let time = |name: &str| claims.get(name).and_then(Value::as_i64);
    let now = Utc::now().timestamp();
    let good = text("typ") == Some(TICKET_TYP)
        && text("iss") == Some(&config.issuer)
        && text("aud") == Some(&config.issuer)
        && time("exp").is_some_and(|exp| exp > now);
    Ok(good.then_some(claims))
}
