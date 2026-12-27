//! The Authorization Services of a client in a realm import, inside the
//! importer's transaction: all of them, or none and why.

use std::collections::HashSet;

use hekatekey_core::Error;
use hekatekey_identity::authorization_services::evaluate::GroupNode;
use hekatekey_identity::authorization_services::representation::{
    mentioned_query, mentioned_users, typed_query, Directory, Draft, NamedClient, NamedRole,
};
use hekatekey_identity::authorization_services::{
    Applied, ResourceServer, Target, NEEDS_CONFIDENTIAL,
};
use hekatekey_identity::keycloak_representation::client::client_uuid;
use serde_json::Value;
use sqlx::{Acquire, PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::authorization_services_store::{apply, enable, resources, settings};

fn db_err(e: sqlx::Error) -> Error {
    Error::Internal(format!("authorization services import: {e}"))
}

/// Make `client_id` a resource server with the `exported` settings, over
/// those of an earlier import. `Some`: nothing was written, for this
/// reason.
pub(crate) async fn import(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    client_id: &str,
    exported: &Value,
) -> Result<Option<String>, Error> {
    let mut attempt = tx.begin().await.map_err(db_err)?;
    match enable(&mut attempt, org_id, &ResourceServer::new(client_id)).await {
        Err(Error::Validation { .. }) => return Ok(Some(NEEDS_CONFIDENTIAL.into())),
        enabled => enabled?,
    };
    let users = mentioned_users(exported);
    let directory = directory(&mut attempt, org_id, &users).await?;
    let Some(current) = settings(&mut attempt, client_id).await? else {
        return Ok(Some("the client does not exist".into()));
    };
    let mut known = match mentioned_query(exported, &directory.users_named(&users)) {
        Some(query) => resources(&mut attempt, client_id, &query).await?,
        None => Vec::new(),
    };
    if let Some(query) = typed_query(&known, Some((exported, &directory, client_id))) {
        known.extend(resources(&mut attempt, client_id, &query).await?);
    }
    let mut seen = HashSet::new();
    known.retain(|resource| seen.insert(resource.id));
    let revision = current.revision;
    let mut draft = Draft::new(current, known, &directory);
    if let Err(refusal) = draft.import(exported) {
        return Ok(Some(refusal.message));
    }
    match apply(&mut attempt, client_id, revision, &draft.changes).await? {
        Applied::Done => {
            attempt.commit().await.map_err(db_err)?;
            Ok(None)
        }
        Applied::Conflict => Ok(Some("an id is another resource server's already".into())),
        Applied::Missing => Ok(Some("it refers to something that does not exist".into())),
        Applied::Stale => Ok(Some("it was changed at the same time".into())),
        Applied::InUse => Ok(Some("a policy it removes is applied by another".into())),
    }
}

/// What the realm has by now. Its membership roles are left out: a realm
/// role of the export with such a name is not one of them.
async fn directory(
    conn: &mut PgConnection,
    org_id: Uuid,
    users: &[String],
) -> Result<Directory, Error> {
    let clients: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT c.client_id, k.keycloak_client_id FROM hekatekey_oauth_clients c \
         LEFT JOIN hekatekey_keycloak_clients k USING (client_id) WHERE c.org_id = $1",
    )
    .bind(org_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let clients: Vec<NamedClient> = clients
        .into_iter()
        .map(|(client_id, name)| NamedClient {
            id: client_uuid(&client_id),
            name: name.unwrap_or_else(|| client_id.clone()),
            client_id,
        })
        .collect();
    let roles: Vec<(Uuid, Option<String>, String)> = sqlx::query_as(
        "SELECT role_id, client_id, name FROM hekatekey_keycloak_roles WHERE org_id = $1",
    )
    .bind(org_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let roles = (roles.into_iter())
        .filter_map(|(id, client_id, name)| {
            let client = match client_id {
                None => None,
                // Of a SAML client, whose roles no access token has.
                Some(id) => Some(clients.iter().find(|c| c.client_id == id)?.name.clone()),
            };
            Some(NamedRole {
                target: Target::Role(id),
                id,
                client,
                name,
            })
        })
        .collect();
    let groups: Vec<(Uuid, Option<Uuid>, String, String)> = sqlx::query_as(
        "WITH RECURSIVE paths AS ( \
             SELECT group_id, parent_group_id, name, '/' || name AS path FROM hekatekey_groups \
             WHERE org_id = $1 AND parent_group_id IS NULL \
             UNION ALL \
             SELECT g.group_id, g.parent_group_id, g.name, paths.path || '/' || g.name \
             FROM hekatekey_groups g JOIN paths ON g.parent_group_id = paths.group_id \
         ) SELECT group_id, parent_group_id, name, path FROM paths",
    )
    .bind(org_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let client_scopes = sqlx::query_as(
        "SELECT scope_id, name FROM hekatekey_keycloak_client_scopes WHERE org_id = $1",
    )
    .bind(org_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let names: Vec<String> = users.iter().map(|user| user.to_lowercase()).collect();
    let users = sqlx::query_as(
        "SELECT user_id, user_name FROM hekatekey_scim_users \
         WHERE org_id = $1 AND (lower(user_name) = ANY($2) OR user_id::text = ANY($2)) \
         UNION \
         SELECT user_id, username FROM hekatekey_keycloak_service_accounts \
         WHERE org_id = $1 AND (lower(username) = ANY($2) OR user_id::text = ANY($2))",
    )
    .bind(org_id)
    .bind(&names)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    Ok(Directory {
        roles,
        clients,
        groups: (groups.into_iter())
            .map(|(id, parent, name, path)| GroupNode {
                id,
                parent,
                name,
                path,
            })
            .collect(),
        client_scopes,
        users,
    })
}
