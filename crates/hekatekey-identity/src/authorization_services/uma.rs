//! User-Managed Access (UMA 2.0): what the owner of a resource shares with
//! others, and what somebody asks for.
//!
//! An owner shares through a permission of their own ([`PolicyKind::Uma`]),
//! or by granting a [`Ticket`]: a scope of the resource somebody asked for.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};
use uuid::Uuid;

use super::representation::Directory;
use super::{Logic, Owner, Policy, PolicyKind, Reference, Resource, Settings, Strategy, Target};

/// The grant that answers with what is permitted.
pub const GRANT_UMA_TICKET: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";

/// The role of a resource server's client that lets a user use its
/// Protection API.
pub const PROTECTION_ROLE: &str = "uma_protection";

/// One scope of a resource (the whole of it, when it has none) that
/// `requester` asked its owner for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub id: Uuid,
    pub resource: Uuid,
    /// `None`: the resource had no scopes.
    pub scope: Option<Uuid>,
    /// The resource's.
    pub owner: Owner,
    /// A member, or the service account of a client.
    pub requester: Uuid,
    pub granted: bool,
}

/// A ticket to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewTicket {
    pub resource: Uuid,
    pub scope: Option<Uuid>,
    pub requester: Uuid,
    pub granted: bool,
}

/// Which tickets to read. Every condition given must hold; the answer is in
/// the order they were made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TicketQuery {
    pub id: Option<Uuid>,
    pub resources: Option<Vec<Uuid>>,
    pub scope: Option<Uuid>,
    pub owner: Option<Owner>,
    pub requester: Option<Uuid>,
    pub granted: Option<bool>,
    /// Of those of everybody but this requester, only one for each resource
    /// and scope: enough to know that others were given it.
    pub apart: Option<Uuid>,
    pub max: Option<i64>,
}

/// Which permissions of owners to read. Every condition given must hold; the
/// answer is in the order of their names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShareQuery {
    pub id: Option<Uuid>,
    pub resources: Option<Vec<Uuid>>,
    /// The resource's.
    pub owner: Option<Owner>,
    pub max: Option<i64>,
}

/// The owners' permissions that granted tickets are: one for each resource
/// and requester (`UserManagedPermissionUtil`).
pub fn shared(tickets: &[Ticket]) -> Vec<Policy> {
    let mut found: BTreeMap<(Uuid, Uuid), Policy> = BTreeMap::new();
    for ticket in tickets.iter().filter(|ticket| ticket.granted) {
        let policy = found
            .entry((ticket.resource, ticket.requester))
            .or_insert_with(|| Policy {
                id: ticket.id,
                name: ticket.id.to_string(),
                description: None,
                kind: PolicyKind::Uma,
                logic: Logic::Positive,
                strategy: Strategy::Unanimous,
                resource_type: None,
                references: vec![Reference {
                    target: Some(Target::User(ticket.requester)),
                    id: ticket.requester.to_string(),
                    flag: false,
                }],
                settings: BTreeMap::new(),
                resources: vec![ticket.resource],
                scopes: Vec::new(),
                policies: Vec::new(),
            });
        policy.scopes.extend(ticket.scope);
    }
    found.into_values().collect()
}

/// One permission a client asks for: a resource, by id or name, some of its
/// scopes, or scopes of any resource.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    pub resource: Option<String>,
    pub scopes: BTreeSet<String>,
}

impl Wanted {
    /// A `permission` parameter: `resource#scope1,scope2`, either part
    /// being optional. `None`: it names nothing.
    pub fn parse(text: &str) -> Option<Self> {
        let (resource, scopes) = text.split_once('#').unwrap_or((text, ""));
        let resource = resource.trim();
        let wanted = Self {
            resource: (!resource.is_empty()).then(|| resource.to_string()),
            scopes: scopes
                .split(',')
                .map(str::trim)
                .filter(|scope| !scope.is_empty())
                .map(str::to_string)
                .collect(),
        };
        (wanted != Self::default()).then_some(wanted)
    }

    /// The `permissions` of a permission ticket or of an RPT.
    pub fn listed(permissions: &Value) -> Vec<Self> {
        (permissions.as_array().into_iter().flatten())
            .map(|permission| Self {
                resource: (permission.get("rsid"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                scopes: (permission.get("scopes").and_then(Value::as_array))
                    .into_iter()
                    .flatten()
                    .filter_map(|scope| scope.as_str().map(str::to_string))
                    .collect(),
            })
            .filter(|wanted| *wanted != Self::default())
            .collect()
    }
}

/// A granted permission as a token and the token endpoint show it.
pub fn permission_json(
    resource: Option<&Resource>,
    scopes: &[&str],
    with_name: bool,
    claims: &BTreeMap<String, Vec<String>>,
) -> Value {
    let mut permission = json!({});
    if let Some(resource) = resource {
        permission["rsid"] = json!(resource.id);
        if with_name {
            permission["rsname"] = json!(resource.name);
        }
    }
    if !scopes.is_empty() {
        permission["scopes"] = json!(scopes);
    }
    if !claims.is_empty() {
        permission["claims"] = json!(claims);
    }
    permission
}

/// The id Keycloak shows for an owner: the resource server is its client.
pub fn owner_id(owner: Owner, settings: &Settings, directory: &Directory) -> Option<Uuid> {
    match owner {
        Owner::User(id) => Some(id),
        Owner::Server => (directory.clients.iter())
            .find(|client| client.client_id == settings.server.client_id)
            .map(|client| client.id),
    }
}

/// A `PermissionTicketRepresentation`; `resource_name`: with the names of
/// what it is about.
pub fn ticket_json(
    ticket: &Ticket,
    settings: &Settings,
    directory: &Directory,
    resource_name: Option<&str>,
) -> Value {
    let mut value = json!({
        "id": ticket.id,
        "owner": owner_id(ticket.owner, settings, directory),
        "resource": ticket.resource,
        "requester": ticket.requester,
        "granted": ticket.granted,
    });
    if let Some(scope) = ticket.scope {
        value["scope"] = json!(scope);
    }
    if let Some(name) = resource_name {
        value["resourceName"] = json!(name);
        value["requesterName"] = json!(directory.username(ticket.requester));
        value["ownerName"] = match ticket.owner {
            Owner::User(id) => json!(directory.username(id)),
            Owner::Server => json!(directory.name_of(&settings.server.client_id)),
        };
        if let Some(scope) = ticket.scope.and_then(|id| settings.scope(id)) {
            value["scopeName"] = json!(scope.name);
        }
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_permission_parameter_names_a_resource_scopes_or_both() {
        let wanted = |resource: Option<&str>, scopes: &[&str]| {
            Some(Wanted {
                resource: resource.map(str::to_string),
                scopes: scopes.iter().map(|s| s.to_string()).collect(),
            })
        };
        assert_eq!(Wanted::parse("album"), wanted(Some("album"), &[]));
        assert_eq!(
            Wanted::parse("album#view, delete"),
            wanted(Some("album"), &["view", "delete"])
        );
        assert_eq!(Wanted::parse("#view"), wanted(None, &["view"]));
        assert_eq!(Wanted::parse("album#"), wanted(Some("album"), &[]));
        for nothing in ["", " ", "#", "#,"] {
            assert_eq!(Wanted::parse(nothing), None, "{nothing:?}");
        }
    }

    #[test]
    fn granted_tickets_are_one_permission_for_each_resource_and_requester() {
        let ticket = |id, resource, scope, requester, granted| Ticket {
            id: Uuid::from_u128(id),
            resource: Uuid::from_u128(resource),
            scope: Some(Uuid::from_u128(scope)),
            owner: Owner::User(Uuid::from_u128(9)),
            requester: Uuid::from_u128(requester),
            granted,
        };
        let found = shared(&[
            ticket(1, 10, 20, 30, true),
            ticket(2, 10, 21, 30, true),
            ticket(3, 10, 22, 30, false),
            ticket(4, 10, 20, 31, true),
        ]);
        let scopes: Vec<usize> = found.iter().map(|policy| policy.scopes.len()).collect();
        assert_eq!(scopes, [2, 1], "a ticket not granted shares nothing");
    }
}
