//! Collections and indexes, created in numbered steps.
//!
//! They are created before anything is written, because creating one inside of
//! a transaction conflicts with every other transaction that does.

use std::collections::HashMap;
use std::time::Duration;

use chrono::Utc;
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::otp_channel::normalize_e164;
use mongodb::bson::{doc, Bson, Document};
use mongodb::error::ErrorKind;
use mongodb::options::IndexOptions;
use mongodb::IndexModel;

use crate::db::{db_error, is_contention, Db};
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
use crate::tx::LOCKS;
use crate::unique::UNIQUE;
use crate::work::WORK;

const SCHEMA: &str = "schema";
const LEASE: &str = "migrate";

/// Longer than creating one index takes, which on Firestore is about a minute.
const LEASE_DURATION: Duration = Duration::from_secs(300);

/// Maximum number of indexes created concurrently within one schema step on
/// load-balanced endpoints (Firestore): eight builds finish in about a minute
/// together and contend far less on the index catalog than sixteen.
const MAX_CONCURRENT_INDEXES: usize = 8;

/// What one version adds.
struct Step {
    collections: &'static [&'static str],
    indexes: &'static [Index],
}

struct Index {
    collection: &'static str,
    /// Fields, each ascending (1) or descending (-1).
    keys: &'static [(&'static str, i32)],
    /// Whether the indexed field stores BSON arrays (Firestore Enterprise
    /// requires explicit `multikey: true` at index creation time).
    multikey: bool,
    /// Whether this single-field index enforces uniqueness across documents
    /// whose field holds a string value (`partialFilterExpression: { f: { $type: "string" } }`).
    unique_string: bool,
}

const fn index(collection: &'static str, keys: &'static [(&'static str, i32)]) -> Index {
    Index {
        collection,
        keys,
        multikey: false,
        unique_string: false,
    }
}

const fn unique_string_index(
    collection: &'static str,
    keys: &'static [(&'static str, i32)],
) -> Index {
    Index {
        collection,
        keys,
        multikey: false,
        unique_string: true,
    }
}

const fn multikey_index(collection: &'static str, keys: &'static [(&'static str, i32)]) -> Index {
    Index {
        collection,
        keys,
        multikey: true,
        unique_string: false,
    }
}

/// The field a document expires by. An index on it alone deletes the document
/// some time after that date.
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
            multikey_index(OAUTH_CLIENTS, &[("redirect_origins", 1)]),
            multikey_index(OAUTH_CLIENT_POLICIES, &[("web_origins", 1)]),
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
    // Shared Signals push head lookups sorted by `_id` without filtering on `signed`.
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
    // Unique verified E.164 phone number lookup on users (partial on string values).
    Step {
        collections: &[],
        indexes: &[unique_string_index(USERS, &[("verified_phone_number", 1)])],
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
    // Each account's authenticator apps in one field of its second factors
    // ([`OTP_DEVICES`]).
    Step {
        collections: &[],
        indexes: &[],
    },
];

/// The step that moves the one secret an account had.
const OTP_DEVICES: i64 = 29;

/// The version this binary brings a database to.
pub const VERSION: i64 = STEPS.len() as i64;

/// Every collection name in the schema, including collections without a
/// secondary index (Firestore lists a collection only once it holds a document
/// or an index).
pub fn all_collections() -> Vec<&'static str> {
    let mut names = Vec::new();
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

async fn run(db: &Db, lease: &Lease) -> Result<(), Error> {
    // Another instance may have finished before this one had the lease.
    let stored = version(db).await?;
    is_current(stored)?;
    for (next, step) in (1_i64..).zip(STEPS) {
        if next <= stored {
            continue;
        }
        keep(lease).await?;
        for collection in step.collections {
            create(db, collection).await?;
        }
        let creates_verified_phone_unique = step.indexes.iter().any(|idx| {
            idx.collection == USERS
                && idx.unique_string
                && idx
                    .keys
                    .first()
                    .is_some_and(|(field, _)| *field == "verified_phone_number")
        });
        if creates_verified_phone_unique {
            keep(lease).await?;
            backfill_verified_phones(db, lease).await?;
        }
        if db.is_load_balanced() {
            // Managed load-balanced endpoints (such as Firestore Enterprise)
            // execute each single-index creation remotely, so bounded
            // concurrency cuts migration time substantially.
            let mut creating = tokio::task::JoinSet::new();
            let mut remaining = step.indexes.iter();
            for idx in remaining.by_ref().take(MAX_CONCURRENT_INDEXES) {
                let db = db.clone();
                creating.spawn(async move { create_index(&db, idx).await });
            }
            while let Some(joined) = creating.join_next().await {
                joined
                    .map_err(|e| Error::Internal(format!("index creation task failed: {e}")))??;
                keep(lease).await?;
                if let Some(idx) = remaining.next() {
                    let db = db.clone();
                    creating.spawn(async move { create_index(&db, idx).await });
                }
            }
        } else {
            // Standard MongoDB servers contend on the catalog lock when many
            // concurrent createIndexes commands hit the same server; batching
            // indexes per collection sequentially avoids lock contention.
            let mut by_collection: Vec<(&'static str, Vec<&Index>)> = Vec::new();
            for idx in step.indexes {
                if let Some((_, list)) = by_collection
                    .iter_mut()
                    .find(|(name, _)| *name == idx.collection)
                {
                    list.push(idx);
                } else {
                    by_collection.push((idx.collection, vec![idx]));
                }
            }
            for (collection, indexes) in by_collection {
                create_collection_indexes(db, collection, &indexes).await?;
                keep(lease).await?;
            }
        }
        if step.collections.contains(&SSF_STREAM_SUBJECT_KEYS) {
            keep(lease).await?;
            crate::store::ssf::index_existing_subject_keys(db).await?;
        }
        if next == OTP_DEVICES {
            keep(lease).await?;
            crate::store::mfa::keep_devices(db).await?;
        }
        // `$max`: a slow instance never takes the version back.
        db.collection::<Document>(SCHEMA)
            .update_one(doc! { "_id": SCHEMA }, doc! { "$max": { "version": next } })
            .upsert(true)
            .await
            .map_err(db_error)?;
        tracing::info!(version = next, "applied schema step");
    }
    Ok(())
}

async fn keep(lease: &Lease) -> Result<(), Error> {
    if lease.renew(Utc::now()).await? {
        return Ok(());
    }
    Err(Error::Database(
        "the migration took longer than its lease and another instance took over".into(),
    ))
}

fn index_keys_doc(index: &Index) -> Document {
    index
        .keys
        .iter()
        .map(|(field, order)| (field.to_string(), Bson::Int32(*order)))
        .collect()
}

fn default_index_name(index: &Index) -> String {
    index
        .keys
        .iter()
        .map(|(field, order)| format!("{field}_{order}"))
        .collect::<Vec<_>>()
        .join("_")
}

fn index_model(index: &Index) -> IndexModel {
    let keys = index_keys_doc(index);
    let expires = matches!(index.keys, [(TTL, _)]);
    let partial = if index.unique_string {
        index
            .keys
            .first()
            .map(|(field, _)| doc! { *field: { "$type": "string" } })
    } else {
        None
    };
    let options = IndexOptions::builder()
        .expire_after(expires.then_some(Duration::ZERO))
        .unique(index.unique_string.then_some(true))
        .partial_filter_expression(partial)
        .build();
    IndexModel::builder().keys(keys).options(options).build()
}

async fn create_collection_indexes(
    db: &Db,
    collection: &str,
    indexes: &[&Index],
) -> Result<(), Error> {
    const INDEX_ALREADY_EXISTS: i32 = 68;
    let models: Vec<IndexModel> = indexes.iter().map(|idx| index_model(idx)).collect();
    match db
        .collection::<Document>(collection)
        .create_indexes(models)
        .await
    {
        Ok(_) => Ok(()),
        Err(e)
            if matches!(
                e.kind.as_ref(),
                ErrorKind::Command(c) if c.code == INDEX_ALREADY_EXISTS
            ) =>
        {
            for idx in indexes {
                create_index(db, idx).await?;
            }
            Ok(())
        }
        Err(e) => Err(db_error(e)),
    }
}

async fn create_index(db: &Db, index: &Index) -> Result<(), Error> {
    const INDEX_ALREADY_EXISTS: i32 = 68;
    const MAX_INDEX_TRIES: u32 = 12;
    for attempt in 1..=MAX_INDEX_TRIES {
        let result = if db.is_load_balanced() && index.multikey {
            db.database()
                .run_command(doc! {
                    "createIndexes": index.collection,
                    "indexes": [
                        doc! {
                            "key": index_keys_doc(index),
                            "name": default_index_name(index),
                            "multikey": true,
                        }
                    ],
                })
                .await
                .map(|_| ())
        } else {
            db.collection::<Document>(index.collection)
                .create_index(index_model(index))
                .await
                .map(|_| ())
        };
        match result {
            Ok(_) => return Ok(()),
            Err(e)
                if matches!(
                    e.kind.as_ref(),
                    ErrorKind::Command(c) if c.code == INDEX_ALREADY_EXISTS
                ) =>
            {
                return Ok(());
            }
            Err(e) if is_transient_index_error(&e) && attempt < MAX_INDEX_TRIES => {
                tracing::debug!(
                    collection = index.collection,
                    attempt,
                    "transient index build contention; retrying createIndexes"
                );
                crate::tx::backoff(attempt.saturating_add(3)).await;
            }
            Err(e) => return Err(db_error(e)),
        }
    }
    Err(Error::Database(format!(
        "index creation on {} did not finish after {MAX_INDEX_TRIES} attempts",
        index.collection
    )))
}

fn is_transient_index_error(error: &mongodb::error::Error) -> bool {
    is_contention(error)
        || matches!(
            error.kind.as_ref(),
            ErrorKind::Command(c) if c.code == 262
        )
        || matches!(
            error.kind.as_ref(),
            ErrorKind::Io(_) | ErrorKind::ConnectionPoolCleared { .. }
        )
}

async fn create(db: &Db, collection: &str) -> Result<(), Error> {
    const NAMESPACE_EXISTS: i32 = 48;
    match db.database().create_collection(collection).await {
        Err(e) if matches!(e.kind.as_ref(), ErrorKind::Command(c) if c.code == NAMESPACE_EXISTS) => {
            Ok(())
        }
        result => result.map_err(db_error),
    }
}

#[derive(Debug, Default, PartialEq)]
struct VerifiedPhoneBackfillPlan {
    /// `(id, scanned_profile, rewritten_profile)` whose `profile.phone_number_verified`
    /// must be cleared to `false` and `verified_phone_number` unset (malformed
    /// or duplicate verified phone).
    clear_verified: Vec<(Bson, Option<String>, Option<String>)>,
    /// `(id, scanned_profile)` unverified users still holding a stale `verified_phone_number`.
    unset_stale: Vec<(Bson, Option<String>)>,
    /// `(id, scanned_profile, canonical, rewritten_profile)` unique valid verified
    /// users needing canonical `verified_phone_number` and `profile` written.
    set_canonical: Vec<(Bson, Option<String>, String, Option<String>)>,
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
    id: Bson,
    raw_profile: Option<String>,
    profile_phone: Option<String>,
    existing_vphone: Option<String>,
}

fn plan_verified_phone_backfill(docs: &[Document]) -> VerifiedPhoneBackfillPlan {
    let mut plan = VerifiedPhoneBackfillPlan::default();
    let mut by_canonical: HashMap<String, Vec<PhoneCandidate>> = HashMap::new();

    for doc in docs {
        let Some(id) = doc.get("_id").cloned() else {
            continue;
        };
        let existing_vphone = doc
            .get_str("verified_phone_number")
            .ok()
            .map(str::to_string);
        let raw_profile = doc.get_str("profile").ok().map(str::to_string);
        let parsed_profile: Option<serde_json::Value> = raw_profile
            .as_deref()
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

        if verified {
            let raw = profile_phone.as_deref().or(existing_vphone.as_deref());
            match raw.and_then(|s| normalize_e164(s).ok()) {
                Some(canonical) => {
                    by_canonical
                        .entry(canonical)
                        .or_default()
                        .push(PhoneCandidate {
                            id,
                            raw_profile,
                            profile_phone,
                            existing_vphone,
                        });
                }
                None => {
                    let rewritten = rewrite_profile_json(raw_profile.as_deref(), false, None);
                    plan.clear_verified.push((id, raw_profile, rewritten));
                }
            }
        } else if existing_vphone.is_some() {
            plan.unset_stale.push((id, raw_profile));
        }
    }

    for (canonical, owners) in by_canonical {
        if owners.len() > 1 {
            for candidate in owners {
                let rewritten = rewrite_profile_json(candidate.raw_profile.as_deref(), false, None);
                plan.clear_verified
                    .push((candidate.id, candidate.raw_profile, rewritten));
            }
        } else if let Some(candidate) = owners.into_iter().next() {
            if candidate.existing_vphone.as_deref() != Some(canonical.as_str())
                || candidate.profile_phone.as_deref() != Some(canonical.as_str())
            {
                let rewritten = if candidate.profile_phone.as_deref() != Some(canonical.as_str()) {
                    rewrite_profile_json(candidate.raw_profile.as_deref(), true, Some(&canonical))
                } else {
                    None
                };
                plan.set_canonical.push((
                    candidate.id,
                    candidate.raw_profile,
                    canonical,
                    rewritten,
                ));
            }
        }
    }

    plan
}

fn cas_profile_filter(id: &Bson, scanned_profile: Option<&str>) -> Document {
    match scanned_profile {
        Some(profile) => doc! { "_id": id, "profile": profile },
        None => doc! { "_id": id, "profile": { "$exists": false } },
    }
}

/// Idempotently backfill `verified_phone_number` on pre-upgrade MongoDB user
/// documents before creating the unique partial index, clearing duplicates and
/// malformed verified phones fail-closed on every conflicting account.
///
/// Every `update_one` is compare-and-swapped against the exact scanned
/// `profile` string so a concurrent `set_user_profile` is never overwritten by
/// a stale snapshot; if any write misses due to a concurrent update, the scan
/// re-runs before index creation.
async fn backfill_verified_phones(db: &Db, lease: &Lease) -> Result<(), Error> {
    const MAX_PASSES: usize = 5;
    let users = db.collection::<Document>(USERS);
    let mut total_cleared = 0_usize;
    let mut total_backfilled = 0_usize;

    for pass in 1..=MAX_PASSES {
        keep(lease).await?;
        let cursor = users
            .find(doc! {
                "$or": [
                    { "profile": { "$type": "string" } },
                    { "verified_phone_number": { "$type": "string" } },
                ]
            })
            .await
            .map_err(db_error)?;
        let docs: Vec<Document> = cursor.try_collect().await.map_err(db_error)?;
        if docs.is_empty() {
            return Ok(());
        }

        let plan = plan_verified_phone_backfill(&docs);
        if plan.clear_verified.is_empty()
            && plan.unset_stale.is_empty()
            && plan.set_canonical.is_empty()
        {
            break;
        }

        let mut had_concurrent_change = false;
        for (idx, (id, scanned_profile, rewritten_profile)) in
            plan.clear_verified.iter().enumerate()
        {
            if idx % 100 == 0 {
                keep(lease).await?;
            }
            let mut update = doc! {
                "$unset": { "verified_phone_number": "" },
                "$inc": { "rev": 1_i64 },
            };
            if let Some(profile_json) = rewritten_profile {
                update.insert("$set", doc! { "profile": profile_json });
            }
            let res = users
                .update_one(cas_profile_filter(id, scanned_profile.as_deref()), update)
                .await
                .map_err(db_error)?;
            if res.matched_count == 0 {
                had_concurrent_change = true;
            } else {
                total_cleared += 1;
            }
        }
        for (idx, (id, scanned_profile)) in plan.unset_stale.iter().enumerate() {
            if idx % 100 == 0 {
                keep(lease).await?;
            }
            let res = users
                .update_one(
                    cas_profile_filter(id, scanned_profile.as_deref()),
                    doc! {
                        "$unset": { "verified_phone_number": "" },
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await
                .map_err(db_error)?;
            if res.matched_count == 0 {
                had_concurrent_change = true;
            }
        }
        for (idx, (id, scanned_profile, canonical, rewritten_profile)) in
            plan.set_canonical.iter().enumerate()
        {
            if idx % 100 == 0 {
                keep(lease).await?;
            }
            let mut set_doc = doc! { "verified_phone_number": canonical };
            if let Some(profile_json) = rewritten_profile {
                set_doc.insert("profile", profile_json);
            }
            let res = users
                .update_one(
                    cas_profile_filter(id, scanned_profile.as_deref()),
                    doc! {
                        "$set": set_doc,
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await
                .map_err(db_error)?;
            if res.matched_count == 0 {
                had_concurrent_change = true;
            } else {
                total_backfilled += 1;
            }
        }

        if !had_concurrent_change {
            break;
        }
        if pass == MAX_PASSES {
            return Err(Error::Database(
                "MongoDB verified phone backfill could not settle due to concurrent profile updates"
                    .to_string(),
            ));
        }
    }

    if total_cleared > 0 {
        tracing::warn!(
            count = total_cleared,
            "cleared phone_number_verified on accounts with duplicate or invalid verified phones during MongoDB schema migration"
        );
    }
    if total_backfilled > 0 {
        tracing::info!(
            count = total_backfilled,
            "backfilled canonical verified_phone_number on MongoDB user documents"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_phone_backfill_deduplicates_fail_closed_and_canonicalizes() {
        let docs = vec![
            doc! {
                "_id": "dup-a",
                "profile": r#"{"phone_number":"+55 (11) 99999-1234","phone_number_verified":true,"given_name":"Ada"}"#,
            },
            doc! {
                "_id": "dup-b",
                "profile": r#"{"phone_number":"+5511999991234","phone_number_verified":true}"#,
                "verified_phone_number": "+5511999991234",
            },
            doc! {
                "_id": "bad-ext",
                "profile": r#"{"phone_number":"+15551234567;ext=1","phone_number_verified":true}"#,
            },
            doc! {
                "_id": "stale",
                "profile": r#"{"phone_number":"+15550001111","phone_number_verified":false}"#,
                "verified_phone_number": "+15550001111",
            },
            doc! {
                "_id": "unique-legacy",
                "profile": r#"{"phone_number":"+1 (555) 222-3333","phone_number_verified":true,"given_name":"Grace"}"#,
            },
            doc! {
                "_id": "already-clean",
                "profile": r#"{"phone_number":"+15554445555","phone_number_verified":true}"#,
                "verified_phone_number": "+15554445555",
            },
        ];

        let plan = plan_verified_phone_backfill(&docs);
        assert_eq!(plan.clear_verified.len(), 3);
        let cleared_ids: Vec<&Bson> = plan.clear_verified.iter().map(|(id, _, _)| id).collect();
        assert!(cleared_ids.contains(&&Bson::String("dup-a".into())));
        assert!(cleared_ids.contains(&&Bson::String("dup-b".into())));
        assert!(cleared_ids.contains(&&Bson::String("bad-ext".into())));
        // Preserves unrelated profile claims when clearing phone_number_verified.
        let dup_a_profile: serde_json::Value = serde_json::from_str(
            plan.clear_verified
                .iter()
                .find(|(id, _, _)| id == &Bson::String("dup-a".into()))
                .unwrap()
                .2
                .as_deref()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(dup_a_profile["phone_number_verified"], false);
        assert_eq!(dup_a_profile["given_name"], "Ada");

        assert_eq!(plan.unset_stale.len(), 1);
        assert_eq!(plan.unset_stale[0].0, Bson::String("stale".into()));
        assert_eq!(plan.set_canonical.len(), 1);
        assert_eq!(
            plan.set_canonical[0].0,
            Bson::String("unique-legacy".into())
        );
        assert_eq!(plan.set_canonical[0].2, "+15552223333");
        let uniq_profile: serde_json::Value =
            serde_json::from_str(plan.set_canonical[0].3.as_deref().unwrap()).unwrap();
        assert_eq!(uniq_profile["phone_number"], "+15552223333");
        assert_eq!(uniq_profile["phone_number_verified"], true);
        assert_eq!(uniq_profile["given_name"], "Grace");
    }
}
