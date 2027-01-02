//! Schema for every table this crate owns. Idempotent (`CREATE TABLE IF NOT
//! EXISTS`, `ADD COLUMN IF NOT EXISTS`) so [`migrate`] is safe to call on
//! every process start, not just once. Every table and index is prefixed
//! `hekatekey_`, so the schema can share a database with other applications
//! without colliding.

use std::collections::HashMap;
use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};

use crate::{keycloak_service_account_store, member_names, refresh_token_store, saml_store};

pub const MIGRATIONS: &str = r#"
CREATE TABLE IF NOT EXISTS hekatekey_organizations (
    org_id      UUID        PRIMARY KEY,
    name        TEXT        NOT NULL,
    -- IANA tz database name — validated by
    -- hekatekey_identity::org_store::validate_timezone before every write,
    -- never trust this column's presence alone as proof of validity if
    -- something outside PgOrganizationStore ever writes here directly.
    timezone    TEXT        NOT NULL DEFAULT 'UTC',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A platform operator suspended the organization: no member and no API
    -- key can act in it.
    suspended_at TIMESTAMPTZ
);

-- Profile-only: no password/credential column ever belongs here — see
-- hekatekey-identity's org_store module doc comment for why authentication
-- is entirely a host concern.
CREATE TABLE IF NOT EXISTS hekatekey_users (
    user_id       UUID        PRIMARY KEY,
    email         TEXT        NOT NULL,
    display_name  TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A platform operator disabled this account: it cannot sign in or act
    -- in any organization.
    disabled_at   TIMESTAMPTZ
);

-- One case-insensitive email per user — `upsert_user` looks up existing
-- rows by (user_id) only, but a unique index on email still catches two
-- user_ids being minted for the same real person.
CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_users_email_idx
    ON hekatekey_users (lower(email));

-- One row per (org, user): a user's role/status within ONE organization.
-- The same user_id can have a row in many organizations' membership sets
-- (each its own row here) — there is no single "the user's role", only
-- "the user's role IN THIS org".
CREATE TABLE IF NOT EXISTS hekatekey_memberships (
    org_id      UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    user_id     UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    role        TEXT        NOT NULL,
    status      TEXT        NOT NULL,
    invited_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    joined_at   TIMESTAMPTZ,
    -- An owner or admin suspended this one membership: the user cannot act
    -- in this organization, other memberships are untouched. Kept apart
    -- from status (pending/active) so invitation lifecycle and suspension
    -- never overwrite each other.
    suspended_at TIMESTAMPTZ,
    PRIMARY KEY (org_id, user_id)
);

-- `list_organizations_for_user`'s access path — without this it's a full
-- scan of every membership row in the database for every lookup.
CREATE INDEX IF NOT EXISTS hekatekey_memberships_user_id_idx
    ON hekatekey_memberships (user_id);

-- An organization's active owners, few among its members: partial, so it
-- stays small as other membership rows accumulate.
CREATE INDEX IF NOT EXISTS hekatekey_memberships_active_owners_idx
    ON hekatekey_memberships (org_id)
    WHERE role = 'owner' AND status = 'active';

-- Runtime-editable role -> permission overrides. A row here for a given
-- role WINS over hekatekey_identity::permission::seed_permissions_for_role's
-- static fallback; a role with no row here resolves through the seed
-- instead — see PgPermissionCatalog::resolve.
CREATE TABLE IF NOT EXISTS hekatekey_role_permissions (
    role         TEXT        PRIMARY KEY,
    permissions  TEXT[]      NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Hierarchical sub-groups within an organization — see hekatekey-identity's
-- group module doc comment. parent_group_id references THIS table, and
-- PgGroupStore::create_group verifies a supplied parent belongs to the
-- same org_id before inserting (the FK alone can't express "belongs to the
-- same org" — that's an application-level check backed by an org_id-scoped
-- SELECT, see group_store.rs).
CREATE TABLE IF NOT EXISTS hekatekey_groups (
    group_id         UUID        PRIMARY KEY,
    org_id           UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    name             TEXT        NOT NULL,
    parent_group_id  UUID        REFERENCES hekatekey_groups (group_id) ON DELETE CASCADE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS hekatekey_groups_org_id_idx
    ON hekatekey_groups (org_id);

CREATE INDEX IF NOT EXISTS hekatekey_groups_parent_group_id_idx
    ON hekatekey_groups (parent_group_id);

-- Group membership. org_id is deliberately duplicated here (rather than
-- requiring a join through hekatekey_groups to know it) precisely
-- so every PgGroupStore query can put `WHERE org_id = $1` directly in its
-- own WHERE clause instead of trusting a join to enforce the org boundary
-- — see the hekatekey-identity group module's doc comment on why that
-- discipline matters.
CREATE TABLE IF NOT EXISTS hekatekey_group_members (
    org_id    UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    group_id  UUID        NOT NULL REFERENCES hekatekey_groups (group_id) ON DELETE CASCADE,
    user_id   UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    added_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX IF NOT EXISTS hekatekey_group_members_user_id_idx
    ON hekatekey_group_members (user_id);

CREATE INDEX IF NOT EXISTS hekatekey_group_members_org_id_idx
    ON hekatekey_group_members (org_id);

-- Password credentials — deliberately its own table, never a column on
-- hekatekey_users. See hekatekey-identity's credential module doc
-- comment for the trust boundary this separation protects: a query that
-- lists/joins user profile data (e.g. a member-list endpoint) can never
-- accidentally SELECT a password hash along with it, because the hash
-- simply isn't in that table.
CREATE TABLE IF NOT EXISTS hekatekey_credentials (
    user_id        UUID        PRIMARY KEY REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    password_hash  TEXT        NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Server-side session registry — see hekatekey-identity's session module doc
-- comment. session_id is a hash of the client's token, which is not stored.
CREATE TABLE IF NOT EXISTS hekatekey_sessions (
    session_id    UUID        PRIMARY KEY,
    user_id       UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    org_id        UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ,
    ip_address    TEXT,
    user_agent    TEXT
);

-- list_active_sessions_for_user's access path.
CREATE INDEX IF NOT EXISTS hekatekey_sessions_user_id_idx
    ON hekatekey_sessions (user_id);

-- Machine-to-machine service accounts ("Clients") — see hekatekey-identity's
-- client module doc comment. Its own table, same separation-of-concern
-- reasoning hekatekey_credentials follows: a client secret hash
-- must never live alongside org/name metadata a listing query casually
-- SELECTs *.
CREATE TABLE IF NOT EXISTS hekatekey_clients (
    client_id           UUID        PRIMARY KEY,
    org_id              UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    name                TEXT        NOT NULL,
    secret_hash         TEXT        NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    secret_rotated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at          TIMESTAMPTZ,
    -- What the key may do: names from the deployment's scope catalog at the
    -- time the key was minted (see hekatekey-identity's client::ScopeSet).
    scopes              TEXT[]      NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS hekatekey_clients_org_id_idx
    ON hekatekey_clients (org_id);


-- TOTP MFA enrollment — deliberately its OWN table, never a column on
-- hekatekey_users/hekatekey_credentials, same
-- separation-of-concern discipline hekatekey_credentials/
-- hekatekey_clients follow. Unlike those two, secret_base32 is
-- stored RETRIEVABLE, not hashed, because checking a code needs it: it is
-- encrypted under a key derived from the root key (hekatekey-identity's
-- totp_seed module). A seed imported from another server is sealed at the
-- next unseal.
-- One row per user (PRIMARY KEY user_id): MFA is user-global, never
-- org-scoped, the same as a password credential — org_id below is audit
-- context only (the org active when enrollment was initiated, mirroring
-- hekatekey_sessions.org_id), never a query filter.
CREATE TABLE IF NOT EXISTS hekatekey_mfa (
    user_id                 UUID        PRIMARY KEY REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    org_id                  UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    secret_base32           TEXT        NOT NULL,
    confirmed_at            TIMESTAMPTZ,
    -- The last RFC 6238 time-step counter accepted by PgMfaStore's
    -- confirm_totp_enrollment/verify_totp_code — see hekatekey-identity's
    -- mfa module doc comment ("Replay prevention"). NULL until the first
    -- code is ever accepted.
    last_accepted_counter   BIGINT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Single-use TOTP backup codes — hashed (never plaintext), a separate table
-- from hekatekey_mfa itself so a query reading the TOTP secret row
-- never also drags along the whole backup-code set. References
-- hekatekey_mfa (not hekatekey_users) so disabling TOTP
-- (deleting the hekatekey_mfa row) cascades into deleting every
-- backup code for that user in the same statement — see
-- PgMfaStore::disable_totp.
CREATE TABLE IF NOT EXISTS hekatekey_mfa_backup_codes (
    code_id     UUID        PRIMARY KEY,
    user_id     UUID        NOT NULL REFERENCES hekatekey_mfa (user_id) ON DELETE CASCADE,
    code_hash   TEXT        NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS hekatekey_mfa_backup_codes_user_id_idx
    ON hekatekey_mfa_backup_codes (user_id);

-- Email invitations to an organization — see hekatekey-identity's invitation
-- module doc comment. token_hash is the SHA-256 of the single-use token
-- (never the token itself). Expiry is derived from expires_at at read time
-- and at acceptance, so no sweeper is needed.
CREATE TABLE IF NOT EXISTS hekatekey_invitations (
    invitation_id  UUID        PRIMARY KEY,
    org_id         UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    email          TEXT        NOT NULL,
    role           TEXT        NOT NULL,
    invited_by     UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    token_hash     TEXT        NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    accepted_at    TIMESTAMPTZ,
    revoked_at     TIMESTAMPTZ
);

-- get_invitation_by_token_hash's access path, and a guarantee that one
-- token can never resolve to two invitations.
CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_invitations_token_hash_idx
    ON hekatekey_invitations (token_hash);

-- list_open_invitations's access path.
CREATE INDEX IF NOT EXISTS hekatekey_invitations_org_id_idx
    ON hekatekey_invitations (org_id);

-- ── Session and user administration ──────────────────────────────────────
-- See hekatekey-identity's admin module. The disabled_at / suspended_at
-- columns above are the blocking state (NULL = not blocked).

-- Platform operators (SuperAdmin in every organization). Rows are written
-- by `hekatekey init` and operator tooling only, never by a route an end
-- user reaches.
CREATE TABLE IF NOT EXISTS hekatekey_platform_admins (
    user_id     UUID        PRIMARY KEY REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Organization-scoped session listing and revocation (PgAdminStore) and
-- the per-member last sign-in/last seen lookups.
CREATE INDEX IF NOT EXISTS hekatekey_sessions_org_user_idx
    ON hekatekey_sessions (org_id, user_id);
-- ── Password reset (appended block) ─────────────────────────────────────
-- Self-service password reset tokens, see hekatekey-identity's
-- password_reset module doc comment. token_hash is the SHA-256 of the
-- single-use token (never the token itself). User-global like
-- hekatekey_credentials: a password belongs to the user, not to one
-- of their organizations, so there is no org_id here. Expiry is derived from
-- expires_at at read time and when the token is redeemed, so no sweeper is
-- needed. Rows are kept after use: the per-account request cap counts them.
CREATE TABLE IF NOT EXISTS hekatekey_password_resets (
    reset_id       UUID        PRIMARY KEY,
    user_id        UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    token_hash     TEXT        NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    used_at        TIMESTAMPTZ,
    superseded_at  TIMESTAMPTZ
);

-- get_password_reset_by_token_hash's access path, and a guarantee that one
-- token can never resolve to two resets.
CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_password_resets_token_hash_idx
    ON hekatekey_password_resets (token_hash);

-- count_password_resets_since's access path (the per-account request cap).
CREATE INDEX IF NOT EXISTS hekatekey_password_resets_user_created_idx
    ON hekatekey_password_resets (user_id, created_at);

-- Backstop for create_password_reset's supersede-then-insert: at most one
-- unused, unsuperseded reset per user, whatever a caller does.
CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_password_resets_one_pending_idx
    ON hekatekey_password_resets (user_id)
    WHERE used_at IS NULL AND superseded_at IS NULL;
-- ══ Tokens: access-token signing keys, refresh-token families, and the ══
-- ══ access-token denylist — see hekatekey-identity's signing_key,       ══
-- ══ refresh and token modules.                                          ══

-- Deployment-wide signing keys (one issuer, one key set — no org_id, see
-- hekatekey-identity's SigningKeyStore doc comment). The private half is
-- ENCRYPTED (per-key AES-256-GCM data key wrapped under the deployment's
-- signing-keys master key, both bound to kid as AAD) and the sealed columns
-- are NULLed the moment a key leaves 'active': a retiring key only verifies,
-- which needs nothing but public_jwk. A 'next' key is published but signs
-- nothing before activate_after.
CREATE TABLE IF NOT EXISTS hekatekey_signing_keys (
    kid                 TEXT        PRIMARY KEY,
    alg                 TEXT        NOT NULL,
    state               TEXT        NOT NULL,
    public_jwk          JSONB       NOT NULL,
    kek_id              TEXT,
    wrapped_dek         BYTEA,
    dek_nonce           BYTEA,
    private_ciphertext  BYTEA,
    private_nonce       BYTEA,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    activate_after      TIMESTAMPTZ,
    activated_at        TIMESTAMPTZ,
    retire_after        TIMESTAMPTZ,
    retired_at          TIMESTAMPTZ
);

-- One row per sign-in that asked for tokens. session_id cascades: deleting
-- a session row deletes its families; revoking one (the usual case) makes
-- every exchange of its families fail, which the exchange records as
-- revoked_reason = 'session_ended'.
CREATE TABLE IF NOT EXISTS hekatekey_refresh_families (
    family_id            UUID        PRIMARY KEY,
    org_id               UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    user_id              UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    session_id           UUID        NOT NULL REFERENCES hekatekey_sessions (session_id) ON DELETE CASCADE,
    scopes               TEXT[]      NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    absolute_expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at           TIMESTAMPTZ,
    revoked_reason       TEXT
);

CREATE INDEX IF NOT EXISTS hekatekey_refresh_families_session_id_idx
    ON hekatekey_refresh_families (session_id);

CREATE INDEX IF NOT EXISTS hekatekey_refresh_families_org_user_idx
    ON hekatekey_refresh_families (org_id, user_id);

-- Every refresh token ever issued, by SHA-256 (never the token). A used
-- token stays (used_at set) — that row is what makes a replay detectable.
-- The lookup by token_hash is the one unscoped read: the token is the
-- credential and names no organization; its family's org_id is the tenant.
CREATE TABLE IF NOT EXISTS hekatekey_refresh_tokens (
    token_hash       TEXT        PRIMARY KEY,
    family_id        UUID        NOT NULL REFERENCES hekatekey_refresh_families (family_id) ON DELETE CASCADE,
    generation       INTEGER     NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    idle_expires_at  TIMESTAMPTZ NOT NULL,
    used_at          TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_refresh_tokens_family_id_idx
    ON hekatekey_refresh_tokens (family_id);

-- Access tokens revoked before their exp (RFC 7009), by jti, kept only
-- until that exp — afterwards the token is dead anyway and the row is
-- purged.
CREATE TABLE IF NOT EXISTS hekatekey_revoked_access_tokens (
    jti         UUID        PRIMARY KEY,
    org_id      UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS hekatekey_revoked_access_tokens_expires_at_idx
    ON hekatekey_revoked_access_tokens (expires_at);
-- ── OAuth / OpenID Connect clients ─────────────────────────────────────
-- Everything below belongs to oauth_client_store.rs. Distinct from
-- hekatekey_clients (organization API keys), which is untouched.

-- One row per registered client (created by an administrator or through
-- dynamic registration, RFC 7591). metadata is the validated client
-- metadata document (hekatekey-identity's oauth_client::ClientMetadata), the
-- single source of truth for everything the client registered; nothing
-- secret is in it. Client ID metadata documents are fetched, not stored.
CREATE TABLE IF NOT EXISTS hekatekey_oauth_clients (
    client_id     TEXT        PRIMARY KEY,
    org_id        UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    source        TEXT        NOT NULL,
    metadata      JSONB       NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by    UUID,
    last_used_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_oauth_clients_org_id_idx
    ON hekatekey_oauth_clients (org_id);

-- The expiry sweep's access path: dynamically registered clients by use.
CREATE INDEX IF NOT EXISTS hekatekey_oauth_clients_dynamic_idx
    ON hekatekey_oauth_clients (coalesce(last_used_at, created_at))
    WHERE source = 'dynamic';

-- A client's secret, apart from its metadata (the same separation
-- hekatekey_credentials keeps from hekatekey_users): the Argon2id hash, and
-- only for client_secret_jwt clients, which must check HMACs with the
-- secret itself, the secret sealed under the key-encryption key (the
-- signing-key envelope, see hekatekey-identity's signing_key module).
CREATE TABLE IF NOT EXISTS hekatekey_oauth_client_secrets (
    client_id           TEXT        PRIMARY KEY REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    secret_hash         TEXT        NOT NULL,
    sealed_kek_id       TEXT,
    sealed_wrapped_dek  BYTEA,
    sealed_dek_nonce    BYTEA,
    sealed_ciphertext   BYTEA,
    sealed_nonce        BYTEA,
    expires_at          TIMESTAMPTZ,
    rotated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- RFC 7592 registration access tokens, by SHA-256. One per client:
-- rotation replaces it, so an old token stops working at once.
CREATE TABLE IF NOT EXISTS hekatekey_oauth_registration_tokens (
    token_hash  TEXT        PRIMARY KEY,
    client_id   TEXT        NOT NULL UNIQUE REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- RFC 7591 section 3 initial access tokens, by SHA-256: minted by an
-- organization's owners/admins, each authorizing registrations into that
-- organization until it expires, is used up or revoked.
CREATE TABLE IF NOT EXISTS hekatekey_initial_access_tokens (
    token_id    UUID        PRIMARY KEY,
    token_hash  TEXT        NOT NULL UNIQUE,
    org_id      UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    created_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    max_uses    INTEGER,
    uses        INTEGER     NOT NULL DEFAULT 0,
    revoked_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_initial_access_tokens_org_idx
    ON hekatekey_initial_access_tokens (org_id);

-- JWT identifiers already accepted (client assertions, authorization
-- grants, request objects), kept until the JWT's own exp so a replay is
-- refused. namespace separates issuers: 'client:<client_id>',
-- 'grant:<issuer>', 'request:<client_id>'.
CREATE TABLE IF NOT EXISTS hekatekey_jwt_replay (
    namespace   TEXT        NOT NULL,
    jti         TEXT        NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (namespace, jti)
);

CREATE INDEX IF NOT EXISTS hekatekey_jwt_replay_expires_at_idx
    ON hekatekey_jwt_replay (expires_at);

-- Accounts linked to a trusted assertion issuer's subject (RFC 7523 JWT
-- authorization grants), per organization.
CREATE TABLE IF NOT EXISTS hekatekey_federated_identities (
    org_id      UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    issuer      TEXT        NOT NULL,
    subject     TEXT        NOT NULL,
    user_id     UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, issuer, subject)
);

-- The deployment's pairwise subject salt (OpenID Connect Core section 8.1):
-- one row, created on first use. Changing it changes every pairwise sub.
CREATE TABLE IF NOT EXISTS hekatekey_subject_salt (
    id          SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    salt        BYTEA       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── Login hardening: lockout, rate limits, MFA challenges, audit ──────────
-- Everything below belongs to lockout_store.rs, rate_limit_store.rs,
-- mfa_challenge_store.rs and audit_store.rs.

-- Per-account failed sign-in state — see hekatekey-identity's lockout
-- module. One row per user that has ever failed, deleted on a successful
-- sign-in (PgLockoutStore::clear). User-global like the password it
-- protects, so no org_id.
CREATE TABLE IF NOT EXISTS hekatekey_login_lockouts (
    user_id          UUID        PRIMARY KEY REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    failed_attempts  INTEGER     NOT NULL DEFAULT 0,
    last_failed_at   TIMESTAMPTZ,
    locked_until     TIMESTAMPTZ,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Fixed-window request counters keyed by an arbitrary string (e.g.
-- 'login:203.0.113.7') — see hekatekey-identity's rate_limit module. One row
-- per (key, window) and one atomic upsert per request. expires_at is the
-- window's end, what PgRateLimitStore::purge_expired sweeps by.
CREATE TABLE IF NOT EXISTS hekatekey_rate_limits (
    bucket_key    TEXT        NOT NULL,
    window_start  TIMESTAMPTZ NOT NULL,
    hits          INTEGER     NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (bucket_key, window_start)
);

CREATE INDEX IF NOT EXISTS hekatekey_rate_limits_expires_at_idx
    ON hekatekey_rate_limits (expires_at);

-- The step between a passed password check and a passed second factor —
-- see hekatekey-identity's mfa_challenge module. token_hash is the SHA-256
-- of the single-use token handed to the client (never the token itself).
CREATE TABLE IF NOT EXISTS hekatekey_mfa_challenges (
    challenge_id     UUID        PRIMARY KEY,
    token_hash       TEXT        NOT NULL,
    user_id          UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    org_id           UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    failed_attempts  INTEGER     NOT NULL DEFAULT 0,
    consumed_at      TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_mfa_challenges_token_hash_idx
    ON hekatekey_mfa_challenges (token_hash);

CREATE INDEX IF NOT EXISTS hekatekey_mfa_challenges_expires_at_idx
    ON hekatekey_mfa_challenges (expires_at);

-- Append-only security audit trail — see hekatekey-identity's audit module.
-- Deliberately NO foreign keys: an audit row must outlive the user,
-- organization or API key it names (deleting an account must not delete
-- the record of what that account did). org_id is NULL for events that
-- happened outside any organization (e.g. a failed sign-in for an unknown
-- email), and such rows never match an org filter.
CREATE TABLE IF NOT EXISTS hekatekey_audit_events (
    event_id         UUID        PRIMARY KEY,
    event_type       TEXT        NOT NULL,
    org_id           UUID,
    actor_user_id    UUID,
    actor_client_id  UUID,
    target_user_id   UUID,
    ip               TEXT,
    user_agent       TEXT,
    metadata         JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL,
    recorded_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The org admin listing's access path (newest first, keyset-paginated).
CREATE INDEX IF NOT EXISTS hekatekey_audit_events_org_idx
    ON hekatekey_audit_events (org_id, created_at DESC, event_id DESC);

CREATE INDEX IF NOT EXISTS hekatekey_audit_events_actor_user_idx
    ON hekatekey_audit_events (actor_user_id, created_at DESC)
    WHERE actor_user_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS hekatekey_audit_events_target_user_idx
    ON hekatekey_audit_events (target_user_id, created_at DESC)
    WHERE target_user_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS hekatekey_audit_events_created_at_idx
    ON hekatekey_audit_events (created_at DESC, event_id DESC);

-- Append-only at the database level too: an UPDATE of an audit row is
-- silently turned into nothing, whoever issues it. (A rule rather than a
-- trigger because a plpgsql body needs semicolons, which this file's
-- statement splitter cannot carry.) Deletion stays possible on purpose:
-- retention is an operator's job, see the audit module doc comment.
CREATE OR REPLACE RULE hekatekey_audit_events_no_update AS
    ON UPDATE TO hekatekey_audit_events DO INSTEAD NOTHING;

-- ── Deployment settings ────────────────────────────────────────────────
-- Every runtime setting lives here, never in the environment: one global
-- row (id = 'global', org_id NULL) and at most one override row per
-- organization (id = 'org:<uuid>'). `document` is the JSON form of
-- hekatekey-server's settings types, validated before every write; see
-- docs/configuration.md. `version` increments on every write so a cache
-- can tell a stale copy.
CREATE TABLE IF NOT EXISTS hekatekey_settings (
    id          TEXT        PRIMARY KEY,
    org_id      UUID        UNIQUE REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    document    JSONB       NOT NULL,
    version     BIGINT      NOT NULL DEFAULT 1,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by  UUID,
    CONSTRAINT hekatekey_settings_id_matches_scope CHECK (
        (id = 'global' AND org_id IS NULL)
        OR (org_id IS NOT NULL AND id = 'org:' || org_id::text)
    )
);

-- ── The sealed root key ────────────────────────────────────────────────
-- Exactly one row. The root key that encrypts every signing key is stored
-- only WRAPPED: under a key derived from the operator's unseal passphrase
-- (provider = 'passphrase': Argon2id over `salt` with `params`) or, later,
-- under an external KMS key. `verifier` lets a wrong passphrase be told
-- apart from a corrupted row. Nothing here opens without the passphrase.
CREATE TABLE IF NOT EXISTS hekatekey_seal (
    id           SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    provider     TEXT        NOT NULL,
    params       JSONB       NOT NULL,
    salt         BYTEA       NOT NULL,
    nonce        BYTEA       NOT NULL,
    wrapped_key  BYTEA       NOT NULL,
    verifier     BYTEA       NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── Installation marker ────────────────────────────────────────────────
-- Written by `hekatekey init`, in the same transaction as the first
-- operator, organization, settings and seal. `hekatekey serve` refuses to
-- start without it; `hekatekey init` refuses to run with it.
CREATE TABLE IF NOT EXISTS hekatekey_installation (
    id              SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    initialized_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    schema_version  INTEGER     NOT NULL
);

-- ══ OAuth 2.0 / OpenID Connect provider ═════════════════════════════════
-- See hekatekey-identity's oauth_client, authorization and oidc modules.

-- One active signing key PER ALGORITHM (ES256 and RS256 rotate
-- independently), replacing the single-active-key index above.
DROP INDEX IF EXISTS hekatekey_signing_keys_one_active_idx;

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_signing_keys_one_active_per_alg_idx
    ON hekatekey_signing_keys (alg)
    WHERE state = 'active';

ALTER TABLE hekatekey_signing_keys ADD COLUMN IF NOT EXISTS activate_after TIMESTAMPTZ;
ALTER TABLE hekatekey_signing_keys DROP CONSTRAINT IF EXISTS hekatekey_signing_keys_state_check;
ALTER TABLE hekatekey_signing_keys ADD CONSTRAINT hekatekey_signing_keys_state_check
    CHECK (state IN ('next', 'active', 'retiring', 'retired'));

-- And at most one key per algorithm waiting to become it.
CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_signing_keys_one_next_per_alg_idx
    ON hekatekey_signing_keys (alg)
    WHERE state = 'next';

-- The provider's own policy for a client, set only by platform operators
-- (never through dynamic registration): first party (no consent screen),
-- the PKCE relaxation for confidential OpenID Connect clients, whether it
-- serves every organization's members or only its own, and headless
-- sign-in. A client without a row has the defaults. No foreign key: a
-- client ID metadata document client is not stored but may have a policy.
CREATE TABLE IF NOT EXISTS hekatekey_oauth_client_policies (
    client_id           TEXT        PRIMARY KEY,
    first_party         BOOLEAN     NOT NULL DEFAULT false,
    require_pkce        BOOLEAN     NOT NULL DEFAULT true,
    all_organizations   BOOLEAN     NOT NULL DEFAULT false,
    headless_login_uri  TEXT,
    headless_origins    TEXT[]      NOT NULL DEFAULT '{}',
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by          UUID
);

-- Authorization codes, by SHA-256 (never the code). `grant` is the rest of
-- hekatekey_identity::authorization::AuthorizationCode as JSON. No FK on
-- client_id: a client may be resolved without being stored (metadata
-- documents). A consumed row stays until it expires, so a replay is
-- recognised and can revoke what the first redemption produced.
CREATE TABLE IF NOT EXISTS hekatekey_authorization_codes (
    code_hash                TEXT        PRIMARY KEY,
    client_id                TEXT        NOT NULL,
    org_id                   UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    user_id                  UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    session_id               UUID        NOT NULL,
    grant_data               JSONB       NOT NULL,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at               TIMESTAMPTZ NOT NULL,
    consumed_at              TIMESTAMPTZ,
    family_id                UUID,
    access_token_jti         UUID,
    access_token_expires_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_authorization_codes_expires_at_idx
    ON hekatekey_authorization_codes (expires_at);

-- When a consumed code was presented again.
ALTER TABLE hekatekey_authorization_codes
    ADD COLUMN IF NOT EXISTS replayed_at TIMESTAMPTZ;

-- What a user granted a client within one organization (incremental: the
-- scopes only ever grow until the grant is revoked).
CREATE TABLE IF NOT EXISTS hekatekey_consents (
    user_id     UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    client_id   TEXT        NOT NULL,
    org_id      UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    scopes      TEXT[]      NOT NULL,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, client_id, org_id)
);

-- RFC 8707 resource registry: APIs tokens may be issued for, globally
-- (org_id NULL) or for one organization.
CREATE TABLE IF NOT EXISTS hekatekey_resources (
    resource_id  UUID        PRIMARY KEY,
    resource     TEXT        NOT NULL,
    org_id       UUID        REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    name         TEXT        NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_resources_scope_idx
    ON hekatekey_resources (resource, COALESCE(org_id, '00000000-0000-0000-0000-000000000000'::uuid));

-- One browser-bound authorization interaction (the hosted pages' state
-- between /oauth/authorize and the redirect back). `state` is the server's
-- typed interaction document as JSON; browser_hash is the SHA-256 of the
-- binding cookie that started it.
CREATE TABLE IF NOT EXISTS hekatekey_interactions (
    interaction_id  UUID        PRIMARY KEY,
    browser_hash    TEXT        NOT NULL,
    client_id       TEXT        NOT NULL,
    state           JSONB       NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    completed_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_interactions_expires_at_idx
    ON hekatekey_interactions (expires_at);

-- Refresh families of the authorization-code grant: the client they were
-- issued to, offline access, and the grant context an ID token is rebuilt
-- from on refresh.
ALTER TABLE hekatekey_refresh_families
    ADD COLUMN IF NOT EXISTS client_id TEXT NOT NULL DEFAULT 'hekatekey-session';

ALTER TABLE hekatekey_refresh_families
    ADD COLUMN IF NOT EXISTS offline BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE hekatekey_refresh_families
    ADD COLUMN IF NOT EXISTS context JSONB;

-- How a session was authenticated: auth_time and RFC 8176 amr. NULL
-- auth_time reads as created_at (sessions from before this column).
ALTER TABLE hekatekey_sessions
    ADD COLUMN IF NOT EXISTS auth_time TIMESTAMPTZ;

ALTER TABLE hekatekey_sessions
    ADD COLUMN IF NOT EXISTS amr TEXT[];

-- Notes a session-note mapper reads (identity provider, and anything a
-- sign-in records here). Empty for a session from before this column.
ALTER TABLE hekatekey_sessions
    ADD COLUMN IF NOT EXISTS notes JSONB NOT NULL DEFAULT '{}'::jsonb;

-- The OpenID Connect standard claims of a user (hekatekey_identity::oidc::
-- UserProfile minus name/email, which are display_name/email above).
ALTER TABLE hekatekey_users
    ADD COLUMN IF NOT EXISTS profile JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE hekatekey_users
    ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT false;

-- An organization's short, URL-safe handle (the `organization` request
-- parameter accepts it as well as the id).
ALTER TABLE hekatekey_organizations
    ADD COLUMN IF NOT EXISTS slug TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_organizations_slug_idx
    ON hekatekey_organizations (lower(slug))
    WHERE slug IS NOT NULL;

-- ── Hosted UI customization ────────────────────────────────────────────
-- Assets (logos, fonts, background images) served from this origin, custom
-- stylesheets and template overrides, per organization or global
-- (scope = 'global' or 'org:<uuid>'). Stylesheets and templates are
-- versioned: at most one version per (scope[, page]) is active, and older
-- versions can be restored.
CREATE TABLE IF NOT EXISTS hekatekey_ui_assets (
    asset_id      UUID        PRIMARY KEY,
    scope         TEXT        NOT NULL,
    kind          TEXT        NOT NULL,
    content_type  TEXT        NOT NULL,
    sha256        TEXT        NOT NULL,
    bytes         BYTEA       NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by    UUID
);

CREATE INDEX IF NOT EXISTS hekatekey_ui_assets_scope_idx
    ON hekatekey_ui_assets (scope);

CREATE TABLE IF NOT EXISTS hekatekey_ui_stylesheets (
    scope       TEXT        NOT NULL,
    version     INTEGER     NOT NULL,
    css         TEXT        NOT NULL,
    active      BOOLEAN     NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by  UUID,
    PRIMARY KEY (scope, version)
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_ui_stylesheets_active_idx
    ON hekatekey_ui_stylesheets (scope)
    WHERE active;

CREATE TABLE IF NOT EXISTS hekatekey_ui_templates (
    scope       TEXT        NOT NULL,
    page        TEXT        NOT NULL,
    version     INTEGER     NOT NULL,
    source      TEXT        NOT NULL,
    active      BOOLEAN     NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by  UUID,
    PRIMARY KEY (scope, page, version)
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_ui_templates_active_idx
    ON hekatekey_ui_templates (scope, page)
    WHERE active;
-- ── SCIM provisioning (appended block) ──────────────────────────────────
-- See hekatekey-identity's scim::store module doc comment for the model:
-- a SCIM User is one organization's view of one of its members, so its
-- rows hang off hekatekey_memberships and disappear with the membership.

-- Per-organization provisioning bearer tokens, by SHA-256 (never the
-- token). provisioning_domain scopes the externalId values the token sees.
CREATE TABLE IF NOT EXISTS hekatekey_scim_tokens (
    token_id             UUID        PRIMARY KEY,
    org_id               UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    token_hash           TEXT        NOT NULL UNIQUE,
    name                 TEXT        NOT NULL,
    provisioning_domain  TEXT        NOT NULL,
    read_only            BOOLEAN     NOT NULL DEFAULT false,
    created_by           UUID,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at           TIMESTAMPTZ NOT NULL,
    last_used_at         TIMESTAMPTZ,
    revoked_at           TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_scim_tokens_org_idx
    ON hekatekey_scim_tokens (org_id);

-- The provisioned part of a User: userName (unique per organization under
-- its PRECIS key), the other stored attributes, and whether this
-- organization's SCIM created the account. revision guards
-- read-modify-write.
CREATE TABLE IF NOT EXISTS hekatekey_scim_users (
    org_id         UUID        NOT NULL,
    user_id        UUID        NOT NULL,
    user_name      TEXT        NOT NULL,
    user_name_key  TEXT        NOT NULL,
    document       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    owns_account   BOOLEAN     NOT NULL DEFAULT false,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    revision       BIGINT      NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id, user_id),
    FOREIGN KEY (org_id, user_id)
        REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_scim_users_user_name_idx
    ON hekatekey_scim_users (org_id, user_name_key);

-- externalId per (organization, provisioning domain, resource).
CREATE TABLE IF NOT EXISTS hekatekey_scim_user_external_ids (
    org_id       UUID        NOT NULL,
    domain       TEXT        NOT NULL,
    user_id      UUID        NOT NULL,
    external_id  TEXT        NOT NULL,
    PRIMARY KEY (org_id, domain, user_id),
    FOREIGN KEY (org_id, user_id)
        REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE
);

-- SCIM bookkeeping of a group (the group itself is hekatekey_groups).
CREATE TABLE IF NOT EXISTS hekatekey_scim_groups (
    group_id    UUID        PRIMARY KEY REFERENCES hekatekey_groups (group_id) ON DELETE CASCADE,
    org_id      UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revision    BIGINT      NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS hekatekey_scim_group_external_ids (
    org_id       UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    domain       TEXT        NOT NULL,
    group_id     UUID        NOT NULL REFERENCES hekatekey_groups (group_id) ON DELETE CASCADE,
    external_id  TEXT        NOT NULL,
    PRIMARY KEY (org_id, domain, group_id)
);

-- ── Mutual TLS (RFC 8705) ───────────────────────────────────────────────
-- A refresh family bound to a TLS client certificate (RFC 8705 §4, public
-- clients): the base64url SHA-256 of the certificate (x5t#S256). Every
-- refresh must then be made over mutual TLS with that certificate.
ALTER TABLE hekatekey_refresh_families
    ADD COLUMN IF NOT EXISTS tls_x5t_s256 TEXT;

-- ── Pruner indexes for lifecycle tables ─────────────────────────────────
CREATE INDEX IF NOT EXISTS hekatekey_password_resets_expires_at_idx
    ON hekatekey_password_resets (expires_at);

CREATE INDEX IF NOT EXISTS hekatekey_invitations_expires_at_idx
    ON hekatekey_invitations (expires_at);

CREATE INDEX IF NOT EXISTS hekatekey_invitations_revoked_at_idx
    ON hekatekey_invitations (revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS hekatekey_invitations_accepted_at_idx
    ON hekatekey_invitations (accepted_at)
    WHERE accepted_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS hekatekey_refresh_families_absolute_expires_at_idx
    ON hekatekey_refresh_families (absolute_expires_at);

CREATE INDEX IF NOT EXISTS hekatekey_refresh_families_revoked_at_idx
    ON hekatekey_refresh_families (revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS hekatekey_refresh_families_created_at_idx
    ON hekatekey_refresh_families (created_at);

CREATE INDEX IF NOT EXISTS hekatekey_sessions_expires_at_idx
    ON hekatekey_sessions (expires_at);

CREATE INDEX IF NOT EXISTS hekatekey_sessions_revoked_at_idx
    ON hekatekey_sessions (revoked_at)
    WHERE revoked_at IS NOT NULL;
"#;

/// The schema version `hekatekey init` records. Bump when a migration needs
/// to know which shape it is upgrading from.
pub const SCHEMA_VERSION: i32 = 1;

/// Arbitrary but stable key for the migration advisory lock (`HEKATEKEY` in
/// ASCII), so another application's migrations sharing the database never
/// contend for it.
const MIGRATION_LOCK_KEY: i64 = 0x5749_4E44_534F_434B;

/// DDL for the versioned migration tracking table. Prefixed `hekatekey_` like
/// every other table this crate owns so shared databases never collide.
const SCHEMA_MIGRATIONS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS hekatekey_schema_migrations (
    version          TEXT        PRIMARY KEY,
    description      TEXT        NOT NULL,
    checksum_sha256  TEXT        NOT NULL,
    applied_at       TIMESTAMPTZ NOT NULL DEFAULT now()
)
"#;

/// A single logical DDL migration bundle applied in order by [`migrate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    pub version: &'static str,
    pub description: &'static str,
    pub sql: &'static str,
}

/// One recorded migration row from `hekatekey_schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedMigration {
    pub version: String,
    pub description: String,
    pub checksum_sha256: String,
    pub applied_at: DateTime<Utc>,
}

const AUTHORIZATION_SERVICES: &str = "0031_authorization_services";
const MFA_ORG_ID_SET_NULL: &str = "0032_mfa_org_id_set_null";

const MFA_ORG_ID_SET_NULL_SQL: &str = r#"
ALTER TABLE hekatekey_mfa
    ALTER COLUMN org_id DROP NOT NULL;

ALTER TABLE hekatekey_mfa
    DROP CONSTRAINT IF EXISTS hekatekey_mfa_org_id_fkey;

ALTER TABLE hekatekey_mfa
    ADD CONSTRAINT hekatekey_mfa_org_id_fkey
    FOREIGN KEY (org_id) REFERENCES hekatekey_organizations (org_id) ON DELETE SET NULL
"#;

/// Ordered registry of every schema migration bundle owned by this crate.
pub const ALL_MIGRATIONS: &[Migration] = &[
    Migration {
        version: "0001_core",
        description:
            "Core organizations, users, sessions, tokens, OAuth/OIDC, SCIM, settings and seal",
        sql: MIGRATIONS,
    },
    Migration {
        version: "0002_delegation",
        description: "Agent delegation and human approval tables",
        sql: crate::schema_delegation::MIGRATIONS,
    },
    Migration {
        version: "0003_ssf",
        description: "Shared Signals Framework (SSF) streams, subjects and delivery queue",
        sql: crate::ssf_store::MIGRATIONS,
    },
    Migration {
        version: "0004_par",
        description: "OAuth 2.0 Pushed Authorization Requests (RFC 9126)",
        sql: crate::par_store::MIGRATIONS,
    },
    Migration {
        version: "0005_fapi",
        description: "FAPI 2.0 token binding and client security settings",
        sql: crate::schema_fapi::MIGRATIONS,
    },
    Migration {
        version: "0006_logout",
        description: "OpenID Connect back-channel and front-channel logout",
        sql: crate::logout_store::MIGRATIONS,
    },
    Migration {
        version: "0007_grants",
        description: "Device Authorization (RFC 8628) and CIBA backchannel grants",
        sql: crate::grant_store::MIGRATIONS,
    },
    Migration {
        version: "0008_keycloak",
        description: "Keycloak compatibility realm and client metadata",
        sql: crate::keycloak_store::MIGRATIONS,
    },
    Migration {
        version: "0009_keycloak_admin",
        description: "Keycloak Admin API parity tables",
        sql: crate::keycloak_admin_store::MIGRATIONS,
    },
    Migration {
        version: "0010_webauthn",
        description: "WebAuthn / FIDO2 passkey credentials and ceremonies",
        sql: crate::webauthn_store::MIGRATIONS,
    },
    Migration {
        version: "0011_broker",
        description: "OIDC upstream identity brokering providers and federated links",
        sql: crate::broker_store::MIGRATIONS,
    },
    Migration {
        version: "0012_saml",
        description: "SAML 2.0 Web SSO Service Provider and Identity Provider tables",
        sql: saml_store::MIGRATIONS,
    },
    Migration {
        version: "0013_client_enabled",
        description: "OAuth clients that can be disabled",
        sql: crate::oauth_client_store::MIGRATIONS,
    },
    Migration {
        version: "0014_logout_realm",
        description: "The Keycloak realm a session signed in under, for its Logout Tokens",
        sql: crate::logout_store::REALM_MIGRATIONS,
    },
    Migration {
        version: "0015_not_before",
        description: "Tokens and sessions of an organization refused by age",
        sql: "ALTER TABLE hekatekey_organizations \
              ADD COLUMN IF NOT EXISTS tokens_not_before TIMESTAMPTZ",
    },
    Migration {
        version: "0016_saml_signing_keys",
        description: "SAML signing keys and several certificates per SAML identity provider",
        sql: saml_store::SIGNING_KEY_MIGRATIONS,
    },
    Migration {
        version: "0017_keycloak_service_accounts",
        description: "Keycloak service accounts, their roles and groups",
        sql: crate::keycloak_service_account_store::MIGRATIONS,
    },
    Migration {
        version: member_names::VERSION,
        description: "Accounts without an email, and one table for members' user names",
        sql: member_names::MIGRATIONS,
    },
    Migration {
        version: "0019_saml_clients",
        description: "Keycloak's SAML clients: settings, roles, sessions and a realm's own key",
        sql: saml_store::CLIENT_MIGRATIONS,
    },
    Migration {
        version: "0020_session_lifetimes",
        description: "Idle limit and remember-me of sessions, and per-client lifetimes",
        sql: crate::session_store::LIFETIME_MIGRATIONS,
    },
    Migration {
        version: "0021_realm_policies",
        description: "Previous passwords, and permanent account locks",
        sql: crate::credential_store::REALM_POLICY_MIGRATIONS,
    },
    Migration {
        version: "0022_ldap",
        description: "LDAP directories, the members imported from them and their synchronization",
        sql: crate::directory_store::MIGRATIONS,
    },
    Migration {
        version: crate::keycloak_admin_store::MAIL_VERSION,
        description: "The sealed password of a realm's mail server",
        sql: crate::keycloak_admin_store::MAIL_MIGRATIONS,
    },
    Migration {
        version: crate::settings_store::DOMAIN_VERSION,
        description: "One organization for each custom domain",
        sql: crate::settings_store::DOMAIN_MIGRATIONS,
    },
    Migration {
        version: saml_store::PROVIDER_VERSION,
        description:
            "SAML identity providers: settings, metadata URL, and the sign-in they are for",
        sql: saml_store::PROVIDER_MIGRATIONS,
    },
    Migration {
        version: "0026_memberships",
        description: "Group memberships and provider links that end with the membership",
        sql: crate::memberships::MIGRATIONS,
    },
    Migration {
        version: "0027_identity_providers",
        description: "Identity providers: settings, one default, and the tokens they issue",
        sql: crate::broker_store::SETTINGS_MIGRATIONS,
    },
    Migration {
        version: "0028_live_refresh_families",
        description: "Finding the live refresh families of a user or a client",
        sql: refresh_token_store::LIVE_FAMILY_MIGRATIONS,
    },
    Migration {
        version: "0029_sign_ins",
        description:
            "When sign-ins in progress ended, and whom a password reset link was mailed to",
        sql: crate::session_store::SIGN_IN_MIGRATIONS,
    },
    Migration {
        version: "0030_required_actions",
        description: "What members must do before signing in, and the actions each realm uses",
        sql: crate::required_action_store::MIGRATIONS,
    },
    Migration {
        version: AUTHORIZATION_SERVICES,
        description: "Keycloak Authorization Services: resources, scopes, policies and permissions",
        sql: crate::authorization_services_store::MIGRATIONS,
    },
    Migration {
        version: MFA_ORG_ID_SET_NULL,
        description: "Preserve account-level TOTP when the enrolling organization is deleted",
        sql: MFA_ORG_ID_SET_NULL_SQL,
    },
    Migration {
        version: crate::ssf_store::SUBJECT_KEY_VERSION,
        description: "Lookup keys of Shared Signals stream subjects",
        sql: crate::ssf_store::SUBJECT_KEY_MIGRATIONS,
    },
    Migration {
        version: "0034_ssf_streams",
        description: "Shared Signals streams an administrator stopped",
        sql: crate::ssf_store::STOPPED_MIGRATIONS,
    },
    Migration {
        version: "0035_first_password_links",
        description: "Links an administrator sends for a first password",
        sql: crate::password_reset_store::FIRST_PASSWORD_MIGRATIONS,
    },
    Migration {
        version: "0036_member_verified_emails",
        description: "The address a member proved in an organization",
        sql: crate::required_action_store::VERIFIED_EMAIL_MIGRATIONS,
    },
    Migration {
        version: "0037_keycloak_protocol_mappers",
        description: "Keycloak protocol mappers of client scopes and clients",
        sql: crate::keycloak_mapper_store::MIGRATIONS,
    },
    Migration {
        version: "0038_keycloak_scope_mappings",
        description: "Keycloak role scope mappings of client scopes and clients",
        sql: crate::keycloak_scope_mapping_store::MIGRATIONS,
    },
    Migration {
        version: "0039_keycloak_default_roles",
        description: "Who the default role of a realm was taken from",
        sql: crate::keycloak_default_role_store::MIGRATIONS,
    },
    Migration {
        version: VERIFIED_PHONE_UNIQUE_VERSION,
        description: "At most one account per verified E.164 phone number",
        sql: "CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_users_verified_phone_idx \
              ON hekatekey_users ((profile->>'phone_number')) \
              WHERE profile->>'phone_number_verified' = 'true' \
                AND profile->>'phone_number' IS NOT NULL",
    },
    Migration {
        version: "0041_webauthn_passwordless",
        description: "Which passkeys sign in without a password",
        sql: crate::webauthn_store::PASSWORDLESS_MIGRATION,
    },
    Migration {
        version: "0042_mfa_first_factor",
        description: "What the first step of a sign-in waiting for its second was",
        sql: crate::mfa_challenge_store::FIRST_FACTOR_MIGRATION,
    },
    Migration {
        version: "0043_otp_devices",
        description: "Several authenticator apps per user, each with its own parameters",
        sql: crate::mfa_store::OTP_DEVICES_MIGRATION,
    },
];

const VERIFIED_PHONE_UNIQUE_VERSION: &str = "0040_verified_phone_unique";

/// Compute the lowercase hex SHA-256 digest of a migration SQL bundle.
pub fn checksum_sha256(sql: &str) -> String {
    let digest = Sha256::digest(sql.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// List every recorded migration in `hekatekey_schema_migrations`, ordered by
/// `version` ascending.
pub async fn applied_migrations(pool: &PgPool) -> Result<Vec<AppliedMigration>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT version, description, checksum_sha256, applied_at \
         FROM hekatekey_schema_migrations \
         ORDER BY version ASC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| AppliedMigration {
            version: row.get("version"),
            description: row.get("description"),
            checksum_sha256: row.get("checksum_sha256"),
            applied_at: row.get("applied_at"),
        })
        .collect())
}

/// Run every versioned migration bundle in [`ALL_MIGRATIONS`] and record its
/// SHA-256 checksum in `hekatekey_schema_migrations`. Safe to call repeatedly,
/// including concurrently from multiple processes at once — an advisory lock
/// serializes callers around the DDL (a fresh database with several instances
/// starting at once is the case this matters for). Everything runs in one
/// transaction that holds the lock: it ends with the transaction, also behind
/// a pooler that hands each transaction another connection, and a failure
/// leaves the schema as it was. Warm restarts skip bundles whose recorded
/// checksum already matches. A database a newer version migrated is an error,
/// and stays as it was.
pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(MIGRATION_LOCK_KEY)
        .execute(&mut *tx)
        .await?;
    run_statements(&mut tx).await?;
    tx.commit().await
}

/// An error when a recorded migration is newer than every one of
/// [`ALL_MIGRATIONS`]: this version would put its older statements over a
/// schema it does not know. Keycloak refuses to start then, too
/// (`DefaultMigrationManager.java:168`).
fn refuse_newer<'a>(recorded: impl Iterator<Item = &'a String>) -> Result<(), sqlx::Error> {
    let number = |version: &str| version.split('_').next()?.parse::<usize>().ok();
    let newest = recorded.max_by_key(|version| number(version));
    match newest {
        Some(version) if number(version) > Some(ALL_MIGRATIONS.len()) => {
            Err(sqlx::Error::Configuration(
                format!(
                    "a newer version of Hekatekey migrated this database (to {version}); \
                     run that version or a later one"
                )
                .into(),
            ))
        }
        _ => Ok(()),
    }
}

async fn run_statements(conn: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA_MIGRATIONS_DDL)
        .execute(&mut *conn)
        .await?;

    let existing_rows =
        sqlx::query("SELECT version, checksum_sha256 FROM hekatekey_schema_migrations")
            .fetch_all(&mut *conn)
            .await?;
    let mut recorded: HashMap<String, String> = HashMap::with_capacity(existing_rows.len());
    for row in existing_rows {
        let version: String = row.get("version");
        let checksum: String = row.get("checksum_sha256");
        recorded.insert(version, checksum);
    }

    refuse_newer(recorded.keys())?;

    // Strip full-line `--` comments before splitting on `;`: a `;` inside a
    // comment would otherwise split a statement in two. No statement may
    // contain a `;` inside a string literal or a `$$` body for the same
    // reason.
    for migration in ALL_MIGRATIONS {
        let checksum = checksum_sha256(migration.sql);
        if recorded
            .get(migration.version)
            .is_some_and(|stored| stored == &checksum)
        {
            tracing::debug!(
                version = migration.version,
                "schema migration already applied with matching checksum; skipping"
            );
            continue;
        }

        if migration.version == VERIFIED_PHONE_UNIQUE_VERSION {
            prepare_verified_phone_unique(&mut *conn).await?;
        }

        let without_comments: String = migration
            .sql
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        for statement in without_comments.split(';') {
            let statement = statement.trim();
            if statement.is_empty() {
                continue;
            }
            sqlx::query(statement).execute(&mut *conn).await?;
        }
        if migration.version == saml_store::PROVIDER_VERSION {
            if !recorded.contains_key(migration.version) {
                for (org, issuer) in saml_store::ambiguous_links(&mut *conn).await? {
                    tracing::warn!(
                        %org,
                        issuer,
                        "a SAML identity provider and a trusted JWT grant issuer have the same \
                         name: their linked accounts stay with the SAML provider, and the issuer \
                         links its subjects again"
                    );
                }
                saml_store::separate_links(&mut *conn).await?;
            }
            for (org, alias) in crate::broker_store::duplicated_aliases(&mut *conn).await? {
                tracing::warn!(
                    %org,
                    alias,
                    "an OpenID Connect and a SAML identity provider have the same alias: \
                     neither can be used on the sign-in page until one is disabled or deleted"
                );
            }
        }
        if migration.version == member_names::VERSION {
            for note in member_names::move_imported_names(&mut *conn).await? {
                tracing::warn!("{note}");
            }
        }
        if migration.version == crate::keycloak_admin_store::MAIL_VERSION {
            for note in crate::keycloak_admin_store::settle_realm_documents(&mut *conn).await? {
                tracing::warn!("{note}");
            }
        }
        if migration.version == crate::ssf_store::SUBJECT_KEY_VERSION {
            crate::ssf_store::index_existing_subject_keys(&mut *conn).await?;
        }
        if migration.version == crate::settings_store::DOMAIN_VERSION {
            for note in crate::settings_store::mark_shared_domains(&mut *conn).await? {
                tracing::warn!("{note}");
            }
        }

        if migration.version == AUTHORIZATION_SERVICES {
            // Realms that already have their admin roles get the new ones.
            keycloak_service_account_store::complete_admin_roles(&mut *conn).await?;
        }

        sqlx::query(
            "INSERT INTO hekatekey_schema_migrations (version, description, checksum_sha256, applied_at) \
             VALUES ($1, $2, $3, now()) \
             ON CONFLICT (version) DO UPDATE \
             SET description = EXCLUDED.description, \
                 checksum_sha256 = EXCLUDED.checksum_sha256, \
                 applied_at = now()",
        )
        .bind(migration.version)
        .bind(migration.description)
        .bind(&checksum)
        .execute(&mut *conn)
        .await?;
        tracing::info!(
            version = migration.version,
            description = migration.description,
            "applied schema migration"
        );
    }

    // Idempotent data backfill: if a legacy `tokens.resources` setting document
    // was restored or written after `0005_fapi` was already recorded, promote
    // its entries into `hekatekey_resources` and strip the obsolete key.
    backfill_legacy_resources(conn).await?;
    // Idempotently add any newly introduced built-in `realm-management` roles
    // and composites to existing realms that already have `realm-management`.
    keycloak_service_account_store::complete_admin_roles(conn).await?;
    Ok(())
}

/// Prepare legacy `hekatekey_users.profile` rows before creating the unique
/// verified-phone index in `0040_verified_phone_unique`:
/// - Canonicalize valid verified E.164 phone numbers so index keys agree with
///   runtime lookup (`normalize_e164`).
/// - Clear `phone_number_verified = false` on any row with a missing or
///   non-canonicalizable phone number (e.g. `;ext=` suffix or malformed string).
/// - Fail-closed deduplicate: when two or more accounts share the same
///   canonical verified phone number, clear `phone_number_verified = false` on
///   **all** conflicting accounts rather than silently picking a winner.
async fn prepare_verified_phone_unique(conn: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    let rows: Vec<(uuid::Uuid, Option<String>)> = sqlx::query_as(
        "SELECT user_id, profile->>'phone_number' \
         FROM hekatekey_users \
         WHERE profile->>'phone_number_verified' = 'true'",
    )
    .fetch_all(&mut *conn)
    .await?;

    let mut invalid_rows: Vec<(uuid::Uuid, Option<String>)> = Vec::new();
    let mut by_canonical: HashMap<String, Vec<(uuid::Uuid, String)>> = HashMap::new();
    for (user_id, raw_phone) in rows {
        match raw_phone.as_deref().and_then(|raw| {
            hekatekey_identity::otp_channel::normalize_e164(raw)
                .ok()
                .map(|c| (c, raw.to_string()))
        }) {
            Some((canonical, original)) => {
                by_canonical
                    .entry(canonical)
                    .or_default()
                    .push((user_id, original));
            }
            None => invalid_rows.push((user_id, raw_phone)),
        }
    }

    let mut duplicate_rows: Vec<(uuid::Uuid, Option<String>)> = Vec::new();
    let mut to_canonicalize: Vec<(uuid::Uuid, String, String)> = Vec::new();
    for (canonical, owners) in by_canonical {
        if owners.len() > 1 {
            for (user_id, original) in owners {
                duplicate_rows.push((user_id, Some(original)));
            }
        } else if let Some((user_id, original)) = owners.into_iter().next() {
            if original != canonical {
                to_canonicalize.push((user_id, original, canonical));
            }
        }
    }

    for (user_id, scanned_phone) in invalid_rows.iter().chain(duplicate_rows.iter()) {
        sqlx::query(
            "UPDATE hekatekey_users \
             SET profile = jsonb_set(COALESCE(profile, '{}'::jsonb), '{phone_number_verified}', 'false'::jsonb, true) \
             WHERE user_id = $1 \
               AND (profile->>'phone_number') IS NOT DISTINCT FROM $2 \
               AND profile->>'phone_number_verified' = 'true'",
        )
        .bind(user_id)
        .bind(scanned_phone.as_deref())
        .execute(&mut *conn)
        .await?;
    }
    for (user_id, original, canonical) in &to_canonicalize {
        sqlx::query(
            "UPDATE hekatekey_users \
             SET profile = jsonb_set(COALESCE(profile, '{}'::jsonb), '{phone_number}', to_jsonb($3::text), true) \
             WHERE user_id = $1 \
               AND (profile->>'phone_number') IS NOT DISTINCT FROM $2 \
               AND profile->>'phone_number_verified' = 'true'",
        )
        .bind(user_id)
        .bind(original)
        .bind(canonical)
        .execute(&mut *conn)
        .await?;
    }

    if !invalid_rows.is_empty() {
        tracing::warn!(
            count = invalid_rows.len(),
            "cleared phone_number_verified on accounts with non-E.164 or missing phone numbers during migration 0040"
        );
    }
    if !duplicate_rows.is_empty() {
        tracing::warn!(
            count = duplicate_rows.len(),
            "cleared phone_number_verified on accounts sharing duplicate verified phone numbers during migration 0040; affected users must re-verify"
        );
    }
    if !to_canonicalize.is_empty() {
        tracing::info!(
            count = to_canonicalize.len(),
            "canonicalized verified E.164 phone numbers during migration 0040"
        );
    }
    Ok(())
}

async fn backfill_legacy_resources(conn: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    let has_legacy: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
             SELECT 1 FROM hekatekey_settings \
             WHERE id = 'global' \
               AND jsonb_typeof(document -> 'tokens') = 'object' \
               AND (document -> 'tokens') ? 'resources' \
         )",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !has_legacy {
        return Ok(());
    }

    sqlx::query(
        "INSERT INTO hekatekey_resources (resource_id, resource, org_id, name, created_at) \
         SELECT gen_random_uuid(), entry.value, NULL, left(entry.value, 120), now() \
         FROM hekatekey_settings AS s \
         CROSS JOIN LATERAL jsonb_array_elements_text( \
             CASE WHEN jsonb_typeof(s.document -> 'tokens' -> 'resources') = 'array' \
                  THEN s.document -> 'tokens' -> 'resources' \
                  ELSE '[]'::jsonb END \
         ) AS entry(value) \
         WHERE s.id = 'global' \
         ON CONFLICT DO NOTHING",
    )
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "UPDATE hekatekey_settings \
         SET document = document #- '{tokens,resources}', version = version + 1, updated_at = now() \
         WHERE id = 'global' AND jsonb_typeof(document -> 'tokens') = 'object' \
           AND (document -> 'tokens') ? 'resources'",
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;
    use sqlx::Connection;
    use uuid::Uuid;

    /// As `migrate`: in one transaction.
    async fn run_statements(conn: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
        let mut tx = conn.begin().await?;
        super::run_statements(&mut tx).await?;
        tx.commit().await
    }

    #[test]
    fn migration_registry_has_unique_ordered_versions_with_sha256_checksums() {
        // Numbered in the order they run, without a gap or a repeat.
        for (index, migration) in ALL_MIGRATIONS.iter().enumerate() {
            let number = format!("{:04}_", index + 1);
            assert!(
                migration.version.starts_with(&number),
                "{}",
                migration.version
            );
        }
        for migration in ALL_MIGRATIONS {
            assert!(!migration.description.is_empty());
            assert!(!migration.sql.trim().is_empty());
            let sum = checksum_sha256(migration.sql);
            assert_eq!(sum.len(), 64);
            assert!(sum.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        }
    }

    /// An organization keeps the session lifetime it had set in hours, and
    /// one already set in seconds wins.
    #[tokio::test]
    async fn an_organizations_session_hours_become_its_longest_session() {
        let Ok(base_url) = std::env::var("HEKATEKEY_TEST_DATABASE_URL") else {
            return;
        };
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&base_url)
            .await
            .unwrap();
        let schema_name = format!("ws_ttl_{}", Uuid::new_v4().simple());
        let mut conn = pool.acquire().await.unwrap();
        for sql in [
            format!("CREATE SCHEMA {schema_name}"),
            format!("SET search_path TO {schema_name}"),
        ] {
            sqlx::query(&sql).execute(&mut *conn).await.unwrap();
        }
        run_statements(&mut conn).await.unwrap();
        let documents = [
            (
                r#"{"sessionTtlHours": 8, "issuer": "https://a.test"}"#,
                r#"{"sessions": {"maxSeconds": 28800}, "issuer": "https://a.test"}"#,
            ),
            (
                r#"{"sessionTtlHours": 1, "sessions": {"idleSeconds": 60}}"#,
                r#"{"sessions": {"idleSeconds": 60, "maxSeconds": 3600}}"#,
            ),
            (
                r#"{"sessionTtlHours": 2, "sessions": {"maxSeconds": 60}}"#,
                r#"{"sessions": {"maxSeconds": 60}}"#,
            ),
            (r#"{"sessionTtlHours": null}"#, "{}"),
        ];
        let mut organizations = Vec::new();
        for (before, _) in documents {
            let org = Uuid::new_v4();
            organizations.push(org);
            sqlx::query("INSERT INTO hekatekey_organizations (org_id, name) VALUES ($1, 'Acme')")
                .bind(org)
                .execute(&mut *conn)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO hekatekey_settings (id, org_id, document) \
                 VALUES ('org:' || $1::text, $1, $2::jsonb)",
            )
            .bind(org)
            .bind(before)
            .execute(&mut *conn)
            .await
            .unwrap();
        }
        for _ in 0..2 {
            sqlx::query(
                "UPDATE hekatekey_schema_migrations SET checksum_sha256 = 'stale' \
                 WHERE version LIKE '%_session_lifetimes'",
            )
            .execute(&mut *conn)
            .await
            .unwrap();
            run_statements(&mut conn).await.unwrap();
            for (org, (_, after)) in organizations.iter().zip(documents) {
                let same: bool = sqlx::query_scalar(
                    "SELECT document = $2::jsonb AND version <= 2 \
                     FROM hekatekey_settings WHERE org_id = $1",
                )
                .bind(org)
                .bind(after)
                .fetch_one(&mut *conn)
                .await
                .unwrap();
                assert!(same, "{after}");
            }
        }
        sqlx::query(&format!("DROP SCHEMA {schema_name} CASCADE"))
            .execute(&pool)
            .await
            .unwrap();
    }

    /// What realms had kept without effect: the mail server and the
    /// headers are forgotten, the languages become a setting, and an operator is told of each.
    #[tokio::test]
    async fn what_a_realm_had_kept_is_settled_once() {
        use crate::keycloak_admin_store::{realm_mail_server, settle_realm_documents};
        use serde_json::{json, Value};

        let Ok(base_url) = std::env::var("HEKATEKEY_TEST_DATABASE_URL") else {
            return;
        };
        let schema_name = format!("ws_realms_{}", Uuid::new_v4().simple());
        let path = format!("SET search_path TO {schema_name}");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .after_connect(move |conn, _| {
                let path = path.clone();
                Box::pin(async move { sqlx::query(&path).execute(conn).await.map(|_| ()) })
            })
            .connect(&base_url)
            .await
            .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        sqlx::query(&format!("CREATE SCHEMA {schema_name}"))
            .execute(&mut *conn)
            .await
            .unwrap();
        run_statements(&mut conn).await.unwrap();

        const FORGOTTEN: &str = "smtpServer";
        const APPLIED: &str = "takes effect";
        const HEADERS: &str = "\"xRobotsTag\":\"none\"";
        const INVALID: &str = "not valid";
        let smtp = json!({ "host": "m", "from": "a@b.test" });
        let mut login = smtp.clone();
        login["auth"] = json!("true");
        login["user"] = json!("u");
        let mut in_clear = login.clone();
        in_clear["password"] = json!("in-the-clear");
        let mut masked = login.clone();
        masked["password"] = json!("**********");
        // The document, the settings before and after, what is told.
        type Case = (Value, Option<Value>, Option<Value>, &'static [&'static str]);
        let cases: Vec<Case> = vec![
            (json!({ "smtpServer": smtp }), None, None, &[FORGOTTEN]),
            (json!({ "smtpServer": login }), None, None, &[FORGOTTEN]),
            (json!({ "smtpServer": in_clear }), None, None, &[FORGOTTEN]),
            (json!({ "smtpServer": masked }), None, None, &[FORGOTTEN]),
            (
                json!({ "smtpServer": { "host": "m" } }),
                None,
                None,
                &[FORGOTTEN],
            ),
            (json!({ "smtpServer": {} }), None, None, &[]),
            (
                json!({ "smtpServer": { "host": "", "ssl": "false" } }),
                None,
                None,
                &[],
            ),
            (
                json!({
                    "browserSecurityHeaders": { "xRobotsTag": "none", "xFrameOptions": "DENY" },
                    "internationalizationEnabled": true, "supportedLocales": ["pt-BR"],
                    "defaultLocale": "pt-BR"
                }),
                Some(json!({ "issuer": "https://a.test", "languages": null })),
                Some(json!({
                    "issuer": "https://a.test",
                    "languages": { "enabled": true, "supported": ["pt-BR"], "default": "pt-BR" }
                })),
                &[HEADERS, APPLIED],
            ),
            (
                json!({ "internationalizationEnabled": false, "supportedLocales": ["en"] }),
                None,
                Some(json!({
                    "languages": { "enabled": false, "supported": ["en"] }
                })),
                &[APPLIED],
            ),
            // Settings of its own stay.
            (
                json!({ "supportedLocales": ["en"] }),
                Some(json!({ "languages": { "enabled": false } })),
                Some(json!({ "languages": { "enabled": false } })),
                &["settings have languages"],
            ),
            (
                json!({ "browserSecurityHeaders": { "xRobotsTag": "none" } }),
                Some(json!({ "securityHeaders": { "referrerPolicy": "" } })),
                Some(json!({ "securityHeaders": { "referrerPolicy": "" } })),
                &[HEADERS],
            ),
            // What a write would refuse.
            (
                json!({ "browserSecurityHeaders": { "xFrameOptions": "ALLOWALL" } }),
                None,
                None,
                &["ALLOWALL"],
            ),
            (
                json!({ "browserSecurityHeaders": "none" }),
                None,
                None,
                &["browserSecurityHeaders"],
            ),
            (json!({ "defaultLocale": "a b" }), None, None, &[INVALID]),
            // What every realm read and written back had, and the deployment's.
            (
                json!({ "internationalizationEnabled": false, "supportedLocales": [] }),
                None,
                None,
                &[],
            ),
            (
                json!({ "browserSecurityHeaders": { "referrerPolicy": "no-referrer" } }),
                None,
                None,
                &[],
            ),
            (json!({}), None, None, &[]),
        ];
        let mut organizations = Vec::new();
        for (realm, settings, ..) in &cases {
            let org = Uuid::now_v7();
            organizations.push(org);
            sqlx::query("INSERT INTO hekatekey_organizations (org_id, name) VALUES ($1, 'Acme')")
                .bind(org)
                .execute(&mut *conn)
                .await
                .unwrap();
            let mut realm = realm.clone();
            realm["displayNameHtml"] = json!("<b>Acme</b>");
            sqlx::query(
                "INSERT INTO hekatekey_keycloak_realms (org_id, representation) VALUES ($1, $2)",
            )
            .bind(org)
            .bind(realm)
            .execute(&mut *conn)
            .await
            .unwrap();
            if let Some(settings) = settings {
                sqlx::query(
                    "INSERT INTO hekatekey_settings (id, org_id, document) \
                     VALUES ('org:' || $1::text, $1, $2)",
                )
                .bind(org)
                .bind(settings)
                .execute(&mut *conn)
                .await
                .unwrap();
            }
        }
        let notes = settle_realm_documents(&mut conn).await.unwrap();
        for (org, (realm, _, _, told)) in organizations.iter().zip(&cases) {
            let of_it: Vec<&String> = notes
                .iter()
                .filter(|note| note.contains(&org.to_string()))
                .collect();
            assert_eq!(of_it.len(), told.len(), "{realm}: {of_it:?}");
            for (note, told) in of_it.iter().zip(*told) {
                assert!(note.contains(told), "{realm}: {note}");
            }
        }
        assert!(!notes.concat().contains("in-the-clear"));
        // Again, alone and with the migration, changes nothing.
        assert!(settle_realm_documents(&mut conn).await.unwrap().is_empty());
        sqlx::query(
            "UPDATE hekatekey_schema_migrations SET checksum_sha256 = 'stale' \
             WHERE version LIKE '%_realm_mail'",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        run_statements(&mut conn).await.unwrap();
        for (org, (realm, before, after, _)) in organizations.iter().zip(&cases) {
            let kept: Value = sqlx::query_scalar(
                "SELECT representation FROM hekatekey_keycloak_realms WHERE org_id = $1",
            )
            .bind(org)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
            assert_eq!(kept, json!({ "displayNameHtml": "<b>Acme</b>" }), "{realm}");
            let settings: Option<(Value, i64)> = sqlx::query_as(
                "SELECT document, version FROM hekatekey_settings WHERE org_id = $1",
            )
            .bind(org)
            .fetch_optional(&mut *conn)
            .await
            .unwrap();
            let changed = before.is_some() && before != after;
            let expected = after.clone().map(|after| (after, 1 + i64::from(changed)));
            assert_eq!(settings, expected, "{realm}");
            assert!(realm_mail_server(&pool, *org).await.unwrap().is_none());
        }
        drop(conn);
        sqlx::query(&format!("DROP SCHEMA {schema_name} CASCADE"))
            .execute(&pool)
            .await
            .unwrap();
    }

    /// Regression test for issue #19: re-running `migrate` on an existing
    /// database that already holds two active signing keys (one per algorithm,
    /// e.g. ES256 and RS256) must succeed instead of failing on the legacy
    /// single-active-key unique index.
    #[tokio::test]
    async fn migrate_is_idempotent_with_multiple_active_algorithms() {
        let Ok(base_url) = std::env::var("HEKATEKEY_TEST_DATABASE_URL") else {
            return;
        };
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&base_url)
            .await
            .expect("connect test database");
        let schema_name = format!("ws_issue19_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema_name}"))
            .execute(&pool)
            .await
            .expect("create scratch schema");
        let mut conn = pool.acquire().await.expect("acquire");
        sqlx::query(&format!("SET search_path TO {schema_name}"))
            .execute(&mut *conn)
            .await
            .expect("set search_path");

        run_statements(&mut conn)
            .await
            .expect("initial migrate succeeds");

        for (kid, alg) in [("k-es256", "ES256"), ("k-rs256", "RS256")] {
            sqlx::query(
                "INSERT INTO hekatekey_signing_keys (kid, alg, state, public_jwk) \
                 VALUES ($1, $2, 'active', '{}'::jsonb)",
            )
            .bind(kid)
            .bind(alg)
            .execute(&mut *conn)
            .await
            .expect("insert active key");
        }

        // Second migrate (warm restart with matching checksum) skips cleanly.
        run_statements(&mut conn)
            .await
            .expect("second migrate with ES256 + RS256 active keys must succeed");

        // Simulating a pre-1.0 additive schema update on 0001_core must also
        // re-execute idempotently without tripping the active-key unique index.
        sqlx::query(
            "UPDATE hekatekey_schema_migrations SET checksum_sha256 = 'stale' WHERE version = '0001_core'",
        )
        .execute(&mut *conn)
        .await
        .expect("mark 0001_core stale");
        run_statements(&mut conn)
            .await
            .expect("re-running 0001_core with ES256 + RS256 active keys must succeed");

        let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS {schema_name} CASCADE"))
            .execute(&pool)
            .await;
    }

    /// Upgrading a pre-0040 PostgreSQL database that has duplicate, malformed,
    /// or non-canonical verified phone numbers must succeed: duplicates and
    /// malformed values have `phone_number_verified` cleared fail-closed on
    /// every affected account, while unique formatted E.164 numbers are
    /// canonicalized before creating the unique index.
    #[tokio::test]
    async fn migration_0040_deduplicates_and_canonicalizes_legacy_verified_phones() {
        let Ok(base_url) = std::env::var("HEKATEKEY_TEST_DATABASE_URL") else {
            return;
        };
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&base_url)
            .await
            .expect("connect test database");
        let schema_name = format!("ws_mig0040_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema_name}"))
            .execute(&pool)
            .await
            .expect("create scratch schema");
        let mut conn = pool.acquire().await.expect("acquire");
        sqlx::query(&format!("SET search_path TO {schema_name}"))
            .execute(&mut *conn)
            .await
            .expect("set search_path");

        run_statements(&mut conn)
            .await
            .expect("initial migrate succeeds");

        // Roll back only 0040's index and migration record to simulate v0.7.0.
        sqlx::query("DROP INDEX IF EXISTS hekatekey_users_verified_phone_idx")
            .execute(&mut *conn)
            .await
            .expect("drop index");
        sqlx::query("DELETE FROM hekatekey_schema_migrations WHERE version = $1")
            .bind(VERIFIED_PHONE_UNIQUE_VERSION)
            .execute(&mut *conn)
            .await
            .expect("delete migration row");

        let dup_a = Uuid::now_v7();
        let dup_b = Uuid::now_v7();
        let bad_ext = Uuid::now_v7();
        let unique_fmt = Uuid::now_v7();

        for (id, email, phone) in [
            (dup_a, "dupa@example.test", "+55 (11) 99999-1234"),
            (dup_b, "dupb@example.test", "+5511999991234"),
            (bad_ext, "badext@example.test", "+15551234567;ext=99"),
            (unique_fmt, "uniq@example.test", "+1 (555) 123-4567"),
        ] {
            let profile = serde_json::json!({
                "phone_number": phone,
                "phone_number_verified": true,
            });
            sqlx::query(
                "INSERT INTO hekatekey_users (user_id, email, profile) VALUES ($1, $2, $3)",
            )
            .bind(id)
            .bind(email)
            .bind(profile)
            .execute(&mut *conn)
            .await
            .expect("insert legacy user");
        }

        // Re-running migration 0040 must succeed despite duplicate/malformed legacy rows.
        run_statements(&mut conn)
            .await
            .expect("migration 0040 succeeds on legacy duplicate/malformed data");

        for id in [dup_a, dup_b, bad_ext] {
            let verified: Option<bool> = sqlx::query_scalar(
                "SELECT (profile->>'phone_number_verified')::boolean FROM hekatekey_users WHERE user_id = $1",
            )
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .expect("read verified flag");
            assert_eq!(verified, Some(false), "expected fail-closed clear for {id}");
        }

        let (phone, verified): (Option<String>, Option<bool>) = sqlx::query_as(
            "SELECT profile->>'phone_number', (profile->>'phone_number_verified')::boolean \
             FROM hekatekey_users WHERE user_id = $1",
        )
        .bind(unique_fmt)
        .fetch_one(&mut *conn)
        .await
        .expect("read canonicalized user");
        assert_eq!(phone.as_deref(), Some("+15551234567"));
        assert_eq!(verified, Some(true));

        let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS {schema_name} CASCADE"))
            .execute(&pool)
            .await;
    }
}
