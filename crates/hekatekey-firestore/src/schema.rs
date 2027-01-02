//! Collections and indexes, created in numbered steps.
//!
//! They are created before anything is written, because creating one inside of
//! a transaction conflicts with every other transaction that does.

use std::collections::HashMap;
use std::time::Duration;

use bson::{doc, Bson, Document};
use chrono::Utc;
use firestore::{
    FirestoreConsistencySelector, FirestoreDocument, FirestoreTransactionOps,
    FirestoreWritePrecondition,
};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::otp_channel::normalize_e164;

use crate::db::{
    build_write, db_error, decode_native_document, document_id, encode_native_fields,
    is_contention, Db,
};
use crate::error::DbError;
use crate::lease::{Lease, LEASES};
use crate::store::{
    AGENTS, AUDIT_EVENTS, AUTHORIZATION_CODES, AUTHZ_POLICIES, AUTHZ_RESOURCES, AUTHZ_SCOPES,
    AUTHZ_SERVERS, BACKCHANNEL_LOGOUTS, BACKCHANNEL_REQUESTS, BROKER_LINKS, BROKER_STATES, CLIENTS,
    CLIENT_FAMILY_EPOCHS, CLIENT_SCOPES, CLIENT_SCOPE_LINKS, CONSENTS, CREDENTIALS, DEPLOYMENT,
    DEVICE_AUTHORIZATIONS, DIRECTORY_COMPONENTS, DIRECTORY_GROUPS, DIRECTORY_SYNC, DIRECTORY_USERS,
    EPHEMERAL, FEDERATED_IDENTITIES, GROUPS, GROUP_MEMBERS, IDENTITY_PROVIDERS,
    INITIAL_ACCESS_TOKENS, INSTALLATION, INVITATIONS, JWT_REPLAY, KEYCLOAK_ROLES,
    KEYCLOAK_ROLE_COMPOSITES, KEYCLOAK_ROLE_MAPPINGS, LOCKOUTS, LOGOUT_PARTICIPANTS, MEMBERSHIPS,
    MEMBER_REQUIRED_ACTIONS, MFA, MFA_CHALLENGES, OAUTH_CLIENTS, OAUTH_CLIENT_POLICIES,
    OAUTH_CLIENT_SECRETS, ORGANIZATIONS, PASSWORD_RESETS, PLATFORM_ADMINS, PROTOCOL_MAPPERS,
    PUSHED_REQUESTS, RATE_LIMITS, REALM_DEFAULT_SCOPES, REALM_REQUIRED_ACTIONS, REALM_SETTINGS,
    REFRESH_FAMILIES, REFRESH_TOKENS, RESOURCES, REVOKED_ACCESS_TOKENS, SAML_ASSERTIONS,
    SAML_IDENTITY_PROVIDERS, SAML_LINKS, SAML_REALM_KEYS, SAML_REQUESTS, SAML_SERVICE_PROVIDERS,
    SAML_SIGNING_KEYS, SCIM_TOKENS, SCIM_USERS, SCOPE_MAPPINGS, SEAL, SECURITY_EVENTS,
    SERVICE_ACCOUNTS, SERVICE_ACCOUNT_GROUPS, SESSIONS, SESSION_ACTIVITY, SETTINGS, SIGNING_KEYS,
    SIGNING_KEY_SECRETS, SSF_DELIVERIES, SSF_SIGNING_KEYS, SSF_STREAMS, SSF_STREAM_SUBJECTS,
    SSF_STREAM_SUBJECT_KEYS, TOKEN_LINEAGE, UI_ASSETS, UI_CUSTOMIZATIONS, UI_VERSIONS, USERS,
    USER_ATTRIBUTES, USER_NOT_BEFORE, WEBAUTHN_CHALLENGES, WEBAUTHN_CREDENTIALS,
};
use crate::transaction;
use crate::tx::LOCKS;
use crate::tx::{chunk_ids, MAX_ATTEMPTS, MAX_WRITE_BATCH};
use crate::unique::UNIQUE;
use crate::value::{uuid, Fields};
use crate::work::WORK;

const SCHEMA: &str = "schema";
const LEASE: &str = "migrate";

/// Longer than creating one index takes, which on Firestore is about a minute.
const LEASE_DURATION: Duration = Duration::from_secs(300);

/// What one version adds.
struct Step {
    collections: &'static [&'static str],
    indexes: &'static [Index],
}

struct Index {
    collection: &'static str,
    /// Fields, each ascending (1) or descending (-1), retained as schema metadata.
    _keys: &'static [(&'static str, i32)],
}

const fn index(collection: &'static str, keys: &'static [(&'static str, i32)]) -> Index {
    Index {
        collection,
        _keys: keys,
    }
}

const TTL: &str = "ttl";

/// A step is only ever appended, and must be safe to run twice.
const STEPS: &[Step] = &[
    Step {
        collections: &[UNIQUE, LOCKS, LEASES],
        indexes: &[],
    },
    Step {
        collections: &[
            WORK,
            ORGANIZATIONS,
            USERS,
            MEMBERSHIPS,
            GROUPS,
            GROUP_MEMBERS,
            LOCKOUTS,
            RATE_LIMITS,
            AUDIT_EVENTS,
        ],
        indexes: &[
            index(WORK, &[("due", 1)]),
            index(MEMBERSHIPS, &[("org_id", 1), ("role", 1)]),
            index(MEMBERSHIPS, &[("user_id", 1)]),
            index(GROUPS, &[("org_id", 1)]),
            index(GROUP_MEMBERS, &[("group_id", 1)]),
            index(GROUP_MEMBERS, &[("user_id", 1), ("org_id", 1)]),
            index(LOCKOUTS, &[("user_id", 1)]),
            index(LOCKOUTS, &[("org_id", 1)]),
            index(RATE_LIMITS, &[(TTL, 1)]),
            index(AUDIT_EVENTS, &[("created_at", -1), ("_id", -1)]),
            index(
                AUDIT_EVENTS,
                &[("org_id", 1), ("created_at", -1), ("_id", -1)],
            ),
            index(
                AUDIT_EVENTS,
                &[("actor_user_id", 1), ("created_at", -1), ("_id", -1)],
            ),
            index(
                AUDIT_EVENTS,
                &[("target_user_id", 1), ("created_at", -1), ("_id", -1)],
            ),
        ],
    },
    Step {
        collections: &[CREDENTIALS, INVITATIONS, PASSWORD_RESETS],
        indexes: &[
            index(GROUP_MEMBERS, &[("org_id", 1)]),
            index(INVITATIONS, &[("invitation_id", 1)]),
            index(INVITATIONS, &[("org_id", 1)]),
            index(INVITATIONS, &[("invited_by", 1)]),
            index(PASSWORD_RESETS, &[("reset_id", 1)]),
            index(PASSWORD_RESETS, &[("user_id", 1), ("created_at", 1)]),
            index(PASSWORD_RESETS, &[(TTL, 1)]),
        ],
    },
    Step {
        collections: &[MFA, MFA_CHALLENGES],
        indexes: &[
            index(MFA, &[("org_id", 1)]),
            index(MFA_CHALLENGES, &[("challenge_id", 1)]),
            index(MFA_CHALLENGES, &[("org_id", 1)]),
            index(MFA_CHALLENGES, &[("user_id", 1)]),
            index(MFA_CHALLENGES, &[(TTL, 1)]),
        ],
    },
    Step {
        collections: &[
            CLIENTS,
            OAUTH_CLIENTS,
            OAUTH_CLIENT_SECRETS,
            AGENTS,
            INITIAL_ACCESS_TOKENS,
        ],
        indexes: &[
            index(CLIENTS, &[("org_id", 1)]),
            index(OAUTH_CLIENTS, &[("org_id", 1)]),
            index(OAUTH_CLIENTS, &[("source", 1), ("idle_since", 1)]),
            index(AGENTS, &[("agent_id", 1)]),
            index(AGENTS, &[("org_id", 1)]),
            index(AGENTS, &[("sponsor_user_id", 1)]),
            index(INITIAL_ACCESS_TOKENS, &[("token_id", 1)]),
            index(INITIAL_ACCESS_TOKENS, &[("org_id", 1)]),
        ],
    },
    Step {
        collections: &[
            SIGNING_KEYS,
            SIGNING_KEY_SECRETS,
            AUTHORIZATION_CODES,
            CONSENTS,
            RESOURCES,
            PUSHED_REQUESTS,
            DEVICE_AUTHORIZATIONS,
            BACKCHANNEL_REQUESTS,
        ],
        indexes: &[
            index(UNIQUE, &[(TTL, 1)]),
            index(AUTHORIZATION_CODES, &[("org_id", 1)]),
            index(AUTHORIZATION_CODES, &[("user_id", 1)]),
            index(AUTHORIZATION_CODES, &[(TTL, 1)]),
            index(CONSENTS, &[("org_id", 1)]),
            index(CONSENTS, &[("user_id", 1)]),
            index(RESOURCES, &[("org_id", 1)]),
            index(PUSHED_REQUESTS, &[(TTL, 1)]),
            index(DEVICE_AUTHORIZATIONS, &[("org_id", 1)]),
            index(DEVICE_AUTHORIZATIONS, &[(TTL, 1)]),
            index(BACKCHANNEL_REQUESTS, &[("org_id", 1)]),
            index(
                BACKCHANNEL_REQUESTS,
                &[("user_id", 1), ("created_at", -1), ("approval_id", -1)],
            ),
            index(
                BACKCHANNEL_REQUESTS,
                &[("delivery_status", 1), ("delivery_next_attempt_at", 1)],
            ),
            index(BACKCHANNEL_REQUESTS, &[(TTL, 1)]),
        ],
    },
    Step {
        collections: &[
            SETTINGS,
            SEAL,
            INSTALLATION,
            PLATFORM_ADMINS,
            OAUTH_CLIENT_POLICIES,
            UI_ASSETS,
            UI_CUSTOMIZATIONS,
            UI_VERSIONS,
        ],
        indexes: &[
            index(UI_ASSETS, &[("scope", 1)]),
            index(UI_CUSTOMIZATIONS, &[("scope", 1)]),
            index(UI_VERSIONS, &[("customization", 1)]),
            index(UI_VERSIONS, &[("scope", 1)]),
        ],
    },
    Step {
        collections: &[
            SAML_IDENTITY_PROVIDERS,
            SAML_SERVICE_PROVIDERS,
            SAML_REQUESTS,
            SAML_ASSERTIONS,
            SAML_SIGNING_KEYS,
            SAML_REALM_KEYS,
            USER_ATTRIBUTES,
        ],
        indexes: &[
            index(SAML_IDENTITY_PROVIDERS, &[("org_id", 1)]),
            index(SAML_SERVICE_PROVIDERS, &[("org_id", 1)]),
            index(SAML_REQUESTS, &[(TTL, 1)]),
            index(SAML_ASSERTIONS, &[(TTL, 1)]),
            index(USER_ATTRIBUTES, &[("org_id", 1)]),
            index(USER_ATTRIBUTES, &[("user_id", 1)]),
        ],
    },
    Step {
        collections: &[
            IDENTITY_PROVIDERS,
            BROKER_STATES,
            BROKER_LINKS,
            SAML_LINKS,
            FEDERATED_IDENTITIES,
        ],
        indexes: &[
            index(IDENTITY_PROVIDERS, &[("org_id", 1)]),
            index(BROKER_STATES, &[(TTL, 1)]),
            index(BROKER_STATES, &[("org_id", 1)]),
            index(BROKER_LINKS, &[("link_id", 1)]),
            index(BROKER_LINKS, &[("epoch", 1)]),
            index(BROKER_LINKS, &[("token.epoch", 1)]),
            index(BROKER_LINKS, &[("org_id", 1), ("user_id", 1)]),
            index(BROKER_LINKS, &[("user_id", 1)]),
            index(SAML_LINKS, &[("epoch", 1)]),
            index(SAML_LINKS, &[("org_id", 1), ("user_id", 1)]),
            index(SAML_LINKS, &[("user_id", 1)]),
            index(FEDERATED_IDENTITIES, &[("org_id", 1), ("user_id", 1)]),
            index(FEDERATED_IDENTITIES, &[("user_id", 1)]),
        ],
    },
    Step {
        collections: &[WEBAUTHN_CREDENTIALS, WEBAUTHN_CHALLENGES],
        indexes: &[
            index(WEBAUTHN_CREDENTIALS, &[("user_id", 1)]),
            index(WEBAUTHN_CHALLENGES, &[(TTL, 1)]),
            index(WEBAUTHN_CHALLENGES, &[("id", 1)]),
            index(WEBAUTHN_CHALLENGES, &[("org_id", 1)]),
            index(WEBAUTHN_CHALLENGES, &[("user_id", 1)]),
        ],
    },
    Step {
        collections: &[JWT_REPLAY, DEPLOYMENT, EPHEMERAL, SESSIONS],
        indexes: &[
            index(JWT_REPLAY, &[(TTL, 1)]),
            index(EPHEMERAL, &[(TTL, 1)]),
            index(OAUTH_CLIENTS, &[("redirect_origins", 1)]),
            index(OAUTH_CLIENT_POLICIES, &[("web_origins", 1)]),
        ],
    },
    Step {
        collections: &[SCIM_USERS, SCIM_TOKENS],
        indexes: &[
            index(SCIM_USERS, &[("org_id", 1), ("doc_email_lower", 1)]),
            index(SCIM_USERS, &[("user_id", 1)]),
            index(SCIM_TOKENS, &[("org_id", 1), ("token_id", 1)]),
            index(SCIM_TOKENS, &[("token_id", 1)]),
        ],
    },
    Step {
        collections: &[
            REALM_SETTINGS,
            CLIENT_SCOPES,
            REALM_DEFAULT_SCOPES,
            CLIENT_SCOPE_LINKS,
            KEYCLOAK_ROLES,
            KEYCLOAK_ROLE_COMPOSITES,
            KEYCLOAK_ROLE_MAPPINGS,
            SERVICE_ACCOUNTS,
            SERVICE_ACCOUNT_GROUPS,
        ],
        indexes: &[
            index(CLIENT_SCOPES, &[("org_id", 1)]),
            index(REALM_DEFAULT_SCOPES, &[("org_id", 1)]),
            index(REALM_DEFAULT_SCOPES, &[("scope_id", 1)]),
            index(CLIENT_SCOPE_LINKS, &[("org_id", 1), ("client_id", 1)]),
            index(CLIENT_SCOPE_LINKS, &[("scope_id", 1)]),
            index(KEYCLOAK_ROLES, &[("org_id", 1), ("client_id", 1)]),
            index(KEYCLOAK_ROLE_COMPOSITES, &[("org_id", 1)]),
            index(KEYCLOAK_ROLE_COMPOSITES, &[("parent_id", 1)]),
            index(KEYCLOAK_ROLE_COMPOSITES, &[("child_id", 1)]),
            index(KEYCLOAK_ROLE_MAPPINGS, &[("org_id", 1), ("holder_id", 1)]),
            index(KEYCLOAK_ROLE_MAPPINGS, &[("org_id", 1), ("role_id", 1)]),
            index(KEYCLOAK_ROLE_MAPPINGS, &[("holder_id", 1)]),
            index(SERVICE_ACCOUNTS, &[("org_id", 1)]),
            index(SERVICE_ACCOUNT_GROUPS, &[("org_id", 1), ("user_id", 1)]),
            index(SERVICE_ACCOUNT_GROUPS, &[("group_id", 1)]),
        ],
    },
    Step {
        collections: &[SESSION_ACTIVITY],
        indexes: &[
            index(SESSIONS, &[("org_id", 1), ("user_id", 1)]),
            index(SESSIONS, &[("user_id", 1)]),
            index(SESSIONS, &[(TTL, 1)]),
            index(SESSION_ACTIVITY, &[("org_id", 1)]),
            index(SESSION_ACTIVITY, &[("user_id", 1)]),
        ],
    },
    Step {
        collections: &[
            REFRESH_FAMILIES,
            REFRESH_TOKENS,
            CLIENT_FAMILY_EPOCHS,
            REVOKED_ACCESS_TOKENS,
            TOKEN_LINEAGE,
        ],
        indexes: &[
            index(REFRESH_FAMILIES, &[("org_id", 1), ("user_id", 1)]),
            index(REFRESH_FAMILIES, &[("user_id", 1)]),
            index(REFRESH_FAMILIES, &[("session_id", 1)]),
            index(REFRESH_FAMILIES, &[("client_id", 1)]),
            index(REFRESH_FAMILIES, &[(TTL, 1)]),
            index(REFRESH_TOKENS, &[("org_id", 1)]),
            index(REFRESH_TOKENS, &[("user_id", 1)]),
            index(REFRESH_TOKENS, &[(TTL, 1)]),
            index(REVOKED_ACCESS_TOKENS, &[("org_id", 1)]),
            index(REVOKED_ACCESS_TOKENS, &[(TTL, 1)]),
            index(TOKEN_LINEAGE, &[("parent_jti", 1)]),
            index(TOKEN_LINEAGE, &[("org_id", 1)]),
            index(TOKEN_LINEAGE, &[(TTL, 1)]),
        ],
    },
    Step {
        collections: &[LOGOUT_PARTICIPANTS, BACKCHANNEL_LOGOUTS],
        indexes: &[
            index(
                LOGOUT_PARTICIPANTS,
                &[("session_id", 1), ("protocol", 1), ("created_at", 1)],
            ),
            index(
                LOGOUT_PARTICIPANTS,
                &[
                    ("protocol", 1),
                    ("ended", 1),
                    ("handled", 1),
                    ("next_attempt_at", 1),
                    ("created_at", 1),
                ],
            ),
            index(LOGOUT_PARTICIPANTS, &[("id", 1)]),
            index(
                LOGOUT_PARTICIPANTS,
                &[("org_id", 1), ("sp_id", 1), ("session_index", 1)],
            ),
            index(
                LOGOUT_PARTICIPANTS,
                &[("org_id", 1), ("sp_id", 1), ("name_id", 1)],
            ),
            index(LOGOUT_PARTICIPANTS, &[("user_id", 1)]),
            index(
                LOGOUT_PARTICIPANTS,
                &[("protocol", 1), ("handled", 1), ("finished_at", 1)],
            ),
            index(
                LOGOUT_PARTICIPANTS,
                &[("protocol", 1), ("ended", 1), ("session_expires_at", 1)],
            ),
            index(
                BACKCHANNEL_LOGOUTS,
                &[("status", 1), ("next_attempt_at", 1)],
            ),
            index(BACKCHANNEL_LOGOUTS, &[("status", 1), ("finished_at", 1)]),
            index(BACKCHANNEL_LOGOUTS, &[("session_id", 1)]),
            index(BACKCHANNEL_LOGOUTS, &[("org_id", 1)]),
            index(EPHEMERAL, &[("kind", 1), (TTL, 1)]),
        ],
    },
    Step {
        collections: &[
            SECURITY_EVENTS,
            SSF_STREAMS,
            SSF_STREAM_SUBJECTS,
            SSF_DELIVERIES,
            SSF_SIGNING_KEYS,
        ],
        indexes: &[
            index(SECURITY_EVENTS, &[("processed", 1), ("seq", 1)]),
            index(SECURITY_EVENTS, &[("processed", 1), ("processed_at", 1)]),
            index(SSF_STREAMS, &[("org_id", 1), ("receiver_id", 1)]),
            index(SSF_STREAMS, &[("delivery_method", 1), ("status", 1)]),
            index(SSF_STREAM_SUBJECTS, &[("stream_id", 1)]),
            index(
                SSF_DELIVERIES,
                &[("stream_id", 1), ("status", 1), ("signed", 1), ("_id", 1)],
            ),
            index(SSF_DELIVERIES, &[("stream_id", 1), ("jti", 1)]),
            index(SSF_DELIVERIES, &[("stream_id", 1), ("event_id", 1)]),
            index(SSF_DELIVERIES, &[("status", 1), ("signed", 1), ("_id", 1)]),
            index(SSF_DELIVERIES, &[("status", 1), ("created_at", 1)]),
            index(SSF_SIGNING_KEYS, &[("state", 1)]),
        ],
    },
    Step {
        collections: &[REALM_REQUIRED_ACTIONS, MEMBER_REQUIRED_ACTIONS],
        indexes: &[
            index(MEMBER_REQUIRED_ACTIONS, &[("org_id", 1)]),
            index(
                MEMBER_REQUIRED_ACTIONS,
                &[("user_id", 1), ("has_demanded_by_someone", 1)],
            ),
        ],
    },
    Step {
        collections: &[SSF_STREAM_SUBJECT_KEYS],
        indexes: &[index(
            SSF_STREAM_SUBJECT_KEYS,
            &[("stream_id", 1), ("match_key", 1)],
        )],
    },
    Step {
        collections: &[
            DIRECTORY_COMPONENTS,
            DIRECTORY_SYNC,
            DIRECTORY_USERS,
            DIRECTORY_GROUPS,
        ],
        indexes: &[
            index(
                DIRECTORY_COMPONENTS,
                &[("org_id", 1), ("name", 1), ("component_id", 1)],
            ),
            index(DIRECTORY_COMPONENTS, &[("org_id", 1), ("parent_id", 1)]),
            index(
                DIRECTORY_COMPONENTS,
                &[("provider_type", 1), ("org_id", 1), ("component_id", 1)],
            ),
            index(
                GROUPS,
                &[("org_id", 1), ("name", 1), ("parent_group_id", 1)],
            ),
            index(DIRECTORY_SYNC, &[("org_id", 1)]),
            index(
                DIRECTORY_USERS,
                &[("org_id", 1), ("component_id", 1), ("external_id", 1)],
            ),
            index(
                DIRECTORY_USERS,
                &[
                    ("org_id", 1),
                    ("component_id", 1),
                    ("checked_at", 1),
                    ("external_id", 1),
                ],
            ),
            index(
                DIRECTORY_USERS,
                &[
                    ("org_id", 1),
                    ("component_id", 1),
                    ("refreshed_at", 1),
                    ("external_id", 1),
                ],
            ),
            index(
                DIRECTORY_USERS,
                &[("org_id", 1), ("component_id", 1), ("gone_since", 1)],
            ),
            index(
                DIRECTORY_GROUPS,
                &[("org_id", 1), ("component_id", 1), ("group_id", 1)],
            ),
        ],
    },
    Step {
        collections: &[AUTHZ_SERVERS, AUTHZ_SCOPES, AUTHZ_RESOURCES, AUTHZ_POLICIES],
        indexes: &[
            index(AUTHZ_SERVERS, &[("org_id", 1)]),
            index(AUTHZ_SCOPES, &[("client_id", 1), ("server_instance_id", 1)]),
            index(AUTHZ_SCOPES, &[("entity_id", 1)]),
            index(
                AUTHZ_RESOURCES,
                &[("client_id", 1), ("server_instance_id", 1)],
            ),
            index(AUTHZ_RESOURCES, &[("entity_id", 1)]),
            index(
                AUTHZ_POLICIES,
                &[("client_id", 1), ("server_instance_id", 1)],
            ),
            index(AUTHZ_POLICIES, &[("entity_id", 1)]),
            index(AUTHZ_SCOPES, &[("org_id", 1)]),
            index(AUTHZ_RESOURCES, &[("org_id", 1)]),
            index(AUTHZ_POLICIES, &[("org_id", 1)]),
        ],
    },
    Step {
        collections: &[PROTOCOL_MAPPERS, SCOPE_MAPPINGS],
        indexes: &[
            index(PROTOCOL_MAPPERS, &[("org_id", 1), ("container", 1)]),
            index(SCOPE_MAPPINGS, &[("org_id", 1), ("container", 1)]),
            index(SCOPE_MAPPINGS, &[("org_id", 1), ("role_id", 1)]),
        ],
    },
    // What a client left behind, for an import that replaces it.
    Step {
        collections: &[],
        indexes: &[
            index(AUTHORIZATION_CODES, &[("client_id", 1)]),
            index(CONSENTS, &[("client_id", 1)]),
            index(PUSHED_REQUESTS, &[("client_id", 1)]),
            index(DEVICE_AUTHORIZATIONS, &[("client_id", 1)]),
            index(BACKCHANNEL_REQUESTS, &[("client_id", 1)]),
            index(LOGOUT_PARTICIPANTS, &[("client_id", 1)]),
        ],
    },
    // The sessions of a realm, each query in the order of an index. Those of
    // one user are few, and use that of the user.
    Step {
        collections: &[],
        indexes: &[
            index(SESSIONS, &[("org_id", 1), ("created_at", -1), ("_id", 1)]),
            index(
                REFRESH_FAMILIES,
                &[
                    ("org_id", 1),
                    ("offline", 1),
                    ("created_at", -1),
                    ("session_id", 1),
                    ("_id", 1),
                ],
            ),
            index(
                REFRESH_FAMILIES,
                &[
                    ("org_id", 1),
                    ("offline", 1),
                    ("client_id", 1),
                    ("session_id", 1),
                ],
            ),
            index(REFRESH_TOKENS, &[("family_id", 1), ("used_at", 1)]),
        ],
    },
    // Native Firestore promoted-field & TimestampValue `ttl` backfill (schema v25),
    // plus Shared Signals push head lookup metadata.
    Step {
        collections: &[],
        indexes: &[
            index(
                SSF_DELIVERIES,
                &[("stream_id", 1), ("status", 1), ("_id", 1)],
            ),
            index(
                SSF_DELIVERIES,
                &[("stream_id", 1), ("status", 1), ("control", 1), ("_id", 1)],
            ),
        ],
    },
    Step {
        collections: &[],
        indexes: &[index(USERS, &[("verified_phone_number", 1)])],
    },
    // A user's notBefore, beside their attributes so replacing those does
    // not clear the clock.
    Step {
        collections: &[USER_NOT_BEFORE],
        indexes: &[],
    },
    // Member, account and organization deletes filter on these fields.
    Step {
        collections: &[],
        indexes: &[
            index(USER_NOT_BEFORE, &[("org_id", 1)]),
            index(USER_NOT_BEFORE, &[("user_id", 1)]),
        ],
    },
    // Each account's authenticator apps in one field of its second factors.
    Step {
        collections: &[],
        indexes: &[],
    },
];

/// The version this binary brings a database to.
pub const VERSION: i64 = STEPS.len() as i64;

/// Every collection name in the schema, including collections without a
/// secondary index (Firestore lists a collection only once it holds a document
/// or an index).
pub fn all_collections() -> Vec<&'static str> {
    let mut names = vec![SCHEMA];
    for step in STEPS {
        for name in step.collections {
            if !names.contains(name) {
                names.push(*name);
            }
        }
        for index in step.indexes {
            if !names.contains(&index.collection) {
                names.push(index.collection);
            }
        }
    }
    names
}

/// The version of the database: 0 when it was never migrated.
pub async fn version(db: &Db) -> Result<i64, Error> {
    match db.read(SCHEMA, doc! { "_id": SCHEMA }).await? {
        Some(stored) => stored
            .get_i64("version")
            .map_err(|e| Error::Database(format!("the schema version: {e}"))),
        None => Ok(0),
    }
}

/// Bring the database up to [`VERSION`]. Idempotent, and safe to run from
/// several processes at once. A database that a newer binary migrated is
/// refused.
pub async fn migrate(db: &Db) -> Result<(), Error> {
    while !is_current(version(db).await?)? {
        if let Some(lease) = Lease::acquire(db, LEASE, LEASE_DURATION, Utc::now()).await? {
            let heartbeat = LeaseHeartbeat::start(&lease);
            let result = run(db, &lease).await;
            drop(heartbeat);
            lease.release().await?;
            return result;
        }
        // Another instance is migrating. It keeps the lease only while it makes
        // progress, so this ends.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(())
}

/// Renews the migration lease on a timer as well as after each index, so one
/// index build or batch slower than `LEASE_DURATION` never loses the lease.
struct LeaseHeartbeat(tokio::task::JoinHandle<()>);

impl LeaseHeartbeat {
    fn start(lease: &Lease) -> Self {
        let lease = lease.clone();
        let task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                interval.tick().await;
                match lease.renew(Utc::now()).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => tracing::warn!(error = %e, "renewing migration lease failed"),
                }
            }
        });
        Self(task)
    }
}

impl Drop for LeaseHeartbeat {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn is_current(stored: i64) -> Result<bool, Error> {
    if stored > VERSION {
        return Err(Error::Database(format!(
            "the database has schema version {stored}, and this binary knows up to {VERSION}: \
             run a newer Hekatekey"
        )));
    }
    Ok(stored == VERSION)
}

/// Returns `true` when migrating an existing database (`stored > 0`) that may
/// contain pre-upgrade documents needing backfill passes.
///
/// A brand-new empty database (`stored == 0`) has no pre-existing collections
/// or documents to scan, avoiding ~160 sequential collection-listing RPCs on
/// cold bootstrap.
pub(crate) fn should_run_backfill(stored: i64) -> bool {
    stored > 0
}

/// Returns the collections to scan during promoted-field backfill for a
/// database currently at schema version `stored`.
pub(crate) fn collections_to_backfill(stored: i64) -> Vec<&'static str> {
    if !should_run_backfill(stored) {
        return Vec::new();
    }
    all_collections()
        .into_iter()
        .filter(|&collection| collection != LEASES && collection != SCHEMA)
        .collect()
}

async fn run(db: &Db, lease: &Lease) -> Result<(), Error> {
    // Another instance may have finished before this one had the lease.
    let stored = version(db).await?;
    if is_current(stored)? {
        return Ok(());
    }
    keep(lease).await?;
    if should_run_backfill(stored) {
        backfill_promoted_fields(db, lease, stored).await?;
        keep(lease).await?;
        crate::store::ssf::index_existing_subject_keys(db).await?;
        keep(lease).await?;
        backfill_verified_phones(db, lease).await?;
        keep(lease).await?;
        crate::store::mfa::keep_devices(db).await?;
    }
    // Schema backfill, subject-key indexing, verified-phone sentinel backfill
    // and the move of authenticator apps are idempotent, so an older database reaches the current
    // version cleanly.
    db.collection::<Document>(SCHEMA)
        .update_one(
            doc! { "_id": SCHEMA },
            doc! { "$max": { "version": VERSION } },
        )
        .upsert(true)
        .await
        .map_err(db_error)?;
    tracing::info!(version = VERSION, stored, "applied native Firestore schema");
    Ok(())
}

/// Returns `Some(_id)` when `raw` does not yet carry the current promoted
/// native Firestore fields (such as a schema v24 payload-only document).
pub(crate) fn needs_backfill(raw: &FirestoreDocument) -> Result<Option<Bson>, DbError> {
    let document = decode_native_document(raw)?;
    let expected = encode_native_fields(&document)?;
    if raw.fields == expected {
        return Ok(None);
    }
    Ok(document.get("_id").cloned())
}

/// Idempotently backfill promoted top-level Firestore fields (`ttl` as
/// `TimestampValue`, scalar/UUID filter fields, and origin arrays) onto
/// existing documents in bounded `< 400`-write transactions.
async fn backfill_promoted_fields(db: &Db, lease: &Lease, stored: i64) -> Result<(), Error> {
    let mut rewritten_total = 0_u64;
    for collection in collections_to_backfill(stored) {
        keep(lease).await?;
        let raw_docs = db.list_raw_native(collection).await.map_err(db_error)?;
        let mut stale_ids = Vec::new();
        for raw in &raw_docs {
            if let Some(id) = needs_backfill(raw).map_err(db_error)? {
                stale_ids.push(id);
            }
        }
        if stale_ids.is_empty() {
            continue;
        }
        for chunk in chunk_ids(&stale_ids, MAX_WRITE_BATCH) {
            keep(lease).await?;
            rewritten_total += backfill_chunk(db, collection, chunk)
                .await
                .map_err(db_error)?;
        }
    }
    if rewritten_total > 0 {
        tracing::info!(
            documents = rewritten_total,
            "backfilled promoted native Firestore fields"
        );
    }
    Ok(())
}

async fn backfill_chunk(db: &Db, collection: &str, chunk: &[Bson]) -> Result<u64, DbError> {
    let native_collection = db.native_collection(collection);
    for attempt in 1..=MAX_ATTEMPTS {
        let mut transaction = db.native().begin_transaction().await?;
        let transaction_db =
            db.native()
                .clone_with_consistency_selector(FirestoreConsistencySelector::Transaction(
                    transaction.transaction_id().clone(),
                ));
        let transaction_db = Db::new(transaction_db).with_namespace(db.namespace());
        let documents_path = transaction.get_documents_path().clone();

        let prep: Result<u64, DbError> = async {
            let mut writes = 0_u64;
            for id in chunk {
                let Some(raw) = transaction_db.get_native_raw(collection, id).await? else {
                    continue;
                };
                if needs_backfill(&raw)?.is_none() {
                    continue;
                }
                let current = decode_native_document(&raw)?;
                let write = build_write(
                    &documents_path,
                    native_collection.as_str(),
                    &document_id(id)?,
                    &current,
                    Some(FirestoreWritePrecondition::Exists(true)),
                )?;
                transaction.add(write)?;
                writes += 1;
            }
            Ok(writes)
        }
        .await;
        let writes = match prep {
            Ok(0) => {
                transaction.rollback().await.ok();
                return Ok(0);
            }
            Ok(writes) => writes,
            Err(error) => {
                transaction.rollback().await.ok();
                if is_contention(&error) {
                    crate::tx::backoff(attempt).await;
                    continue;
                }
                return Err(error);
            }
        };
        match transaction.commit().await {
            Ok(_) => return Ok(writes),
            Err(error) => {
                let error: DbError = error.into();
                if is_contention(&error) {
                    crate::tx::backoff(attempt).await;
                    continue;
                }
                return Err(error);
            }
        }
    }
    Err(DbError::Contention)
}

async fn keep(lease: &Lease) -> Result<(), Error> {
    if lease.renew(Utc::now()).await? {
        return Ok(());
    }
    Err(Error::Database(
        "the migration took longer than its lease and another instance took over".into(),
    ))
}

#[derive(Debug, Default, PartialEq)]
struct VerifiedPhoneBackfillPlan {
    /// `(user_id, scanned_profile_phone)` whose `phone_number_verified` must be
    /// cleared fail-closed if unchanged inside the transaction.
    clear_verified: Vec<(uuid::Uuid, Option<String>)>,
    /// `(user_id, stale_vphone)` unverified users holding a stale `verified_phone_number`.
    unset_stale: Vec<(uuid::Uuid, String)>,
    /// `(user_id, scanned_profile_phone, canonical)` unique verified users needing
    /// canonical `verified_phone_number` and sentinel ensured.
    ensure_canonical: Vec<(uuid::Uuid, Option<String>, String)>,
}

fn extract_phone_fields(doc: &Document) -> (bool, Option<String>, Option<String>) {
    let existing_vphone = doc
        .get_str("verified_phone_number")
        .ok()
        .map(str::to_string);
    let parsed_profile: Option<serde_json::Value> = doc
        .get_str("profile")
        .ok()
        .and_then(|s| serde_json::from_str(s).ok());
    let verified = parsed_profile
        .as_ref()
        .and_then(|v| v.get("phone_number_verified"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let profile_phone = parsed_profile
        .as_ref()
        .and_then(|v| v.get("phone_number"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    (verified, profile_phone, existing_vphone)
}

fn rewrite_profile_json(
    raw: Option<&str>,
    verified: bool,
    canonical_phone: Option<&str>,
) -> Option<String> {
    let raw = raw?;
    let mut val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object_mut()?;
    obj.insert(
        "phone_number_verified".to_string(),
        serde_json::Value::Bool(verified),
    );
    if let Some(phone) = canonical_phone {
        obj.insert(
            "phone_number".to_string(),
            serde_json::Value::String(phone.to_string()),
        );
    }
    serde_json::to_string(&val).ok()
}

struct PhoneCandidate {
    user_id: uuid::Uuid,
    profile_phone: Option<String>,
}

fn plan_verified_phone_backfill(docs: &[Document]) -> VerifiedPhoneBackfillPlan {
    let mut plan = VerifiedPhoneBackfillPlan::default();
    let mut by_canonical: HashMap<String, Vec<PhoneCandidate>> = HashMap::new();

    for doc in docs {
        let Ok(user_id) = doc.uuid("_id") else {
            continue;
        };
        let (verified, profile_phone, existing_vphone) = extract_phone_fields(doc);

        if verified {
            let raw = profile_phone.as_deref().or(existing_vphone.as_deref());
            match raw.and_then(|s| normalize_e164(s).ok()) {
                Some(canonical) => {
                    by_canonical
                        .entry(canonical)
                        .or_default()
                        .push(PhoneCandidate {
                            user_id,
                            profile_phone,
                        });
                }
                None => {
                    plan.clear_verified.push((user_id, profile_phone));
                }
            }
        } else if let Some(stale) = existing_vphone {
            plan.unset_stale.push((user_id, stale));
        }
    }

    for (canonical, owners) in by_canonical {
        if owners.len() > 1 {
            for candidate in owners {
                plan.clear_verified
                    .push((candidate.user_id, candidate.profile_phone));
            }
        } else if let Some(candidate) = owners.into_iter().next() {
            plan.ensure_canonical
                .push((candidate.user_id, candidate.profile_phone, canonical));
        }
    }

    plan
}

/// Idempotently backfill canonical `verified_phone_number` fields and atomic
/// `verified_phone` uniqueness sentinels on pre-upgrade Firestore `USERS`
/// documents, clearing duplicates and malformed verified phones fail-closed on
/// every conflicting account.
async fn backfill_verified_phones(db: &Db, lease: &Lease) -> Result<(), Error> {
    let users = db.collection::<Document>(USERS);
    let docs: Vec<Document> = users
        .find(doc! {})
        .await
        .map_err(db_error)?
        .try_collect()
        .await
        .map_err(db_error)?;
    if docs.is_empty() {
        return Ok(());
    }

    let plan = plan_verified_phone_backfill(&docs);
    for (idx, (user_id, expected_phone)) in plan.clear_verified.iter().enumerate() {
        if idx % 50 == 0 {
            keep(lease).await?;
        }
        let uid = *user_id;
        let owner = uid.to_string();
        transaction!(db, |tx| {
            let Some(current) = tx.find(USERS, doc! { "_id": uuid(uid) }).await? else {
                return Ok(());
            };
            let (cur_verified, cur_phone, cur_vphone) = extract_phone_fields(&current);
            if !cur_verified || cur_phone != *expected_phone {
                // Profile phone changed concurrently after the pre-tx scan;
                // do not clobber the newer state or touch its sentinel.
                return Ok(());
            }
            if let Some(old) = cur_vphone.as_deref() {
                let parts = [old];
                let claim = crate::store::oidc::verified_phone_value(&parts);
                if claim.owner_in(tx).await?.as_deref() == Some(owner.as_str()) {
                    claim.release(tx, &owner).await?;
                }
            }
            let rewritten = rewrite_profile_json(current.get_str("profile").ok(), false, None);
            let mut update = doc! {
                "$unset": { "verified_phone_number": "" },
                "$inc": { "rev": 1_i64 },
            };
            if let Some(profile_json) = rewritten {
                update.insert("$set", doc! { "profile": profile_json });
            }
            tx.update(USERS, uuid(uid), update).await?;
            Ok(())
        })?;
    }

    for (idx, (user_id, stale)) in plan.unset_stale.iter().enumerate() {
        if idx % 50 == 0 {
            keep(lease).await?;
        }
        let uid = *user_id;
        let owner = uid.to_string();
        transaction!(db, |tx| {
            let Some(current) = tx.find(USERS, doc! { "_id": uuid(uid) }).await? else {
                return Ok(());
            };
            let (cur_verified, _, cur_vphone) = extract_phone_fields(&current);
            if cur_verified || cur_vphone.as_deref() != Some(stale.as_str()) {
                return Ok(());
            }
            let parts = [stale.as_str()];
            let claim = crate::store::oidc::verified_phone_value(&parts);
            if claim.owner_in(tx).await?.as_deref() == Some(owner.as_str()) {
                claim.release(tx, &owner).await?;
            }
            tx.update(
                USERS,
                uuid(uid),
                doc! {
                    "$unset": { "verified_phone_number": "" },
                    "$inc": { "rev": 1_i64 },
                },
            )
            .await?;
            Ok(())
        })?;
    }

    let mut backfilled = 0_usize;
    let mut cleared_race = 0_usize;
    for (idx, (user_id, expected_phone, canonical)) in plan.ensure_canonical.iter().enumerate() {
        if idx % 50 == 0 {
            keep(lease).await?;
        }
        let uid = *user_id;
        let owner = uid.to_string();
        let mut did_backfill = false;
        let mut did_clear = false;
        transaction!(db, |tx| {
            did_backfill = false;
            did_clear = false;
            let Some(current) = tx.find(USERS, doc! { "_id": uuid(uid) }).await? else {
                return Ok(());
            };
            let (cur_verified, cur_phone, cur_vphone) = extract_phone_fields(&current);
            if !cur_verified || cur_phone != *expected_phone {
                // Profile phone changed concurrently after the pre-tx scan;
                // skip without touching the newer profile or sentinel.
                return Ok(());
            }
            if let Some(old) = cur_vphone.as_deref() {
                if old != canonical {
                    let old_parts = [old];
                    let old_claim = crate::store::oidc::verified_phone_value(&old_parts);
                    if old_claim.owner_in(tx).await?.as_deref() == Some(owner.as_str()) {
                        old_claim.release(tx, &owner).await?;
                    }
                }
            }
            let canon_parts = [canonical.as_str()];
            let claim = crate::store::oidc::verified_phone_value(&canon_parts);
            match claim.owner_in(tx).await? {
                Some(existing) if existing == owner => {}
                Some(_) => {
                    // Another account already owns this verified phone sentinel:
                    // fail closed by clearing verification on this account.
                    let cleared_json =
                        rewrite_profile_json(current.get_str("profile").ok(), false, None);
                    let mut update = doc! {
                        "$unset": { "verified_phone_number": "" },
                        "$inc": { "rev": 1_i64 },
                    };
                    if let Some(profile_json) = cleared_json {
                        update.insert("$set", doc! { "profile": profile_json });
                    }
                    tx.update(USERS, uuid(uid), update).await?;
                    did_clear = true;
                    return Ok(());
                }
                None => {
                    claim
                        .claim(tx, &owner, || {
                            Error::Conflict(
                                "this phone number is already verified on another account"
                                    .to_string(),
                            )
                        })
                        .await?;
                    did_backfill = true;
                }
            }
            let rewritten = if cur_phone.as_deref() != Some(canonical.as_str()) {
                rewrite_profile_json(current.get_str("profile").ok(), true, Some(canonical))
            } else {
                None
            };
            let needs_user_write =
                cur_vphone.as_deref() != Some(canonical.as_str()) || rewritten.is_some();
            if needs_user_write {
                let mut set_doc = doc! { "verified_phone_number": canonical };
                if let Some(profile_json) = rewritten {
                    set_doc.insert("profile", profile_json);
                }
                tx.update(
                    USERS,
                    uuid(uid),
                    doc! {
                        "$set": set_doc,
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await?;
                did_backfill = true;
            }
            Ok(())
        })?;
        if did_backfill {
            backfilled += 1;
        }
        if did_clear {
            cleared_race += 1;
        }
    }

    if !plan.clear_verified.is_empty() || cleared_race > 0 {
        tracing::warn!(
            count = plan.clear_verified.len() + cleared_race,
            "cleared phone_number_verified on accounts with duplicate or invalid verified phones during Firestore schema migration"
        );
    }
    if backfilled > 0 {
        tracing::info!(
            count = backfilled,
            "backfilled canonical verified_phone_number and sentinels on Firestore user documents"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use bson::{doc, Bson};
    use chrono::{TimeZone, Utc};
    use firestore::gcloud_sdk::google::firestore::v1::value::ValueType;
    use firestore::gcloud_sdk::google::firestore::v1::Value as ProtoValue;
    use firestore::FirestoreDocument;
    use uuid::Uuid;

    use super::{collections_to_backfill, needs_backfill, should_run_backfill, VERSION};
    use crate::db::{decode_native_document, encode_document, encode_native_fields};
    use crate::lease::LEASES;
    use crate::store::USERS;

    #[test]
    fn schema_version_includes_promoted_field_backfill_step() {
        assert_eq!(VERSION, 28);
    }

    #[test]
    fn cold_bootstrap_skips_empty_collection_backfill_while_upgrades_run_it() {
        assert!(!should_run_backfill(0));
        assert!(collections_to_backfill(0).is_empty());

        for upgraded_from in [1_i64, 24, 27] {
            assert!(should_run_backfill(upgraded_from));
            let collections = collections_to_backfill(upgraded_from);
            assert!(
                collections.contains(&USERS),
                "existing database upgrade from v{upgraded_from} must backfill user documents"
            );
            assert!(
                !collections.contains(&LEASES) && !collections.contains(&super::SCHEMA),
                "meta collections are excluded from document backfill"
            );
            assert!(
                collections.len() > 50,
                "expected all non-meta collections to be scheduled on upgrade"
            );
        }
    }

    #[test]
    fn verified_phone_backfill_deduplicates_fail_closed_and_canonicalizes() {
        let dup_a = Uuid::new_v4();
        let dup_b = Uuid::new_v4();
        let bad_ext = Uuid::new_v4();
        let stale = Uuid::new_v4();
        let unique_legacy = Uuid::new_v4();
        let docs = vec![
            doc! {
                "_id": crate::value::uuid(dup_a),
                "profile": r#"{"phone_number":"+55 (11) 99999-1234","phone_number_verified":true,"given_name":"Ada"}"#,
            },
            doc! {
                "_id": crate::value::uuid(dup_b),
                "profile": r#"{"phone_number":"+5511999991234","phone_number_verified":true}"#,
            },
            doc! {
                "_id": crate::value::uuid(bad_ext),
                "profile": r#"{"phone_number":"+15551234567;ext=1","phone_number_verified":true}"#,
            },
            doc! {
                "_id": crate::value::uuid(stale),
                "profile": r#"{"phone_number":"+15550001111","phone_number_verified":false}"#,
                "verified_phone_number": "+15550001111",
            },
            doc! {
                "_id": crate::value::uuid(unique_legacy),
                "profile": r#"{"phone_number":"+1 (555) 222-3333","phone_number_verified":true}"#,
            },
        ];

        let plan = super::plan_verified_phone_backfill(&docs);
        assert_eq!(plan.clear_verified.len(), 3);
        let cleared: Vec<Uuid> = plan.clear_verified.iter().map(|(id, _)| *id).collect();
        assert!(cleared.contains(&dup_a));
        assert!(cleared.contains(&dup_b));
        assert!(cleared.contains(&bad_ext));
        assert_eq!(plan.unset_stale, vec![(stale, "+15550001111".to_string())]);
        assert_eq!(plan.ensure_canonical.len(), 1);
        assert_eq!(plan.ensure_canonical[0].0, unique_legacy);
        assert_eq!(plan.ensure_canonical[0].2, "+15552223333");
    }

    #[test]
    fn backfill_detects_legacy_v24_docs_and_preserves_payload_losslessly() {
        let org_id = Uuid::new_v4();
        let ttl = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
        let doc_bson = doc! {
            "_id": "legacy-token-1",
            "org_id": crate::value::uuid(org_id),
            "ttl": crate::value::date(ttl),
            "expires_at": ttl.timestamp_micros(),
            "nested": { "k": 42_i32 },
        };

        // Legacy v24 document has ONLY `payload`.
        let mut legacy_fields = HashMap::new();
        legacy_fields.insert(
            "payload".to_string(),
            ProtoValue {
                value_type: Some(ValueType::StringValue(encode_document(&doc_bson).unwrap())),
            },
        );
        let legacy_raw = FirestoreDocument {
            name: "projects/p/databases/d/documents/jwt_replay/legacy-token-1".into(),
            fields: legacy_fields,
            create_time: None,
            update_time: None,
        };
        assert_eq!(
            needs_backfill(&legacy_raw).unwrap(),
            Some(Bson::String("legacy-token-1".into()))
        );

        // After backfill, `fields` carry promoted `ttl` TimestampValue + `org_id` + `payload`,
        // `needs_backfill` returns None, and BSON decoding is byte-for-byte identical.
        let backfilled_raw = FirestoreDocument {
            name: legacy_raw.name.clone(),
            fields: encode_native_fields(&doc_bson).unwrap(),
            create_time: None,
            update_time: None,
        };
        assert_eq!(needs_backfill(&backfilled_raw).unwrap(), None);
        assert_eq!(decode_native_document(&backfilled_raw).unwrap(), doc_bson);
        assert!(matches!(
            backfilled_raw
                .fields
                .get("ttl")
                .and_then(|v| v.value_type.as_ref()),
            Some(ValueType::TimestampValue(ts)) if ts.seconds == ttl.timestamp()
        ));
    }
}
