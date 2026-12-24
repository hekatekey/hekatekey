//! Schema for token binding (DPoP), agents and token exchange — kept apart
//! from [`crate::schema::MIGRATIONS`] and run right after it, by the same
//! idempotent statement runner. Same rules: `IF NOT EXISTS` everywhere,
//! every name prefixed `hekatekey_`, no `;` inside a statement or comment.

pub const MIGRATIONS: &str = r#"
-- ── DPoP and client-assertion replay ───────────────────────────────────
-- One row per DPoP proof (key 'dpop:' || hash of thumbprint and jti) or
-- client assertion ('assertion:' || hash of issuer and jti) accepted,
-- kept until the proof could no longer be accepted anyway. A second
-- insert of the same key while the row is live is a replay.
CREATE TABLE IF NOT EXISTS hekatekey_seen_jtis (
    seen_key    TEXT        PRIMARY KEY,
    expires_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS hekatekey_seen_jtis_expires_at_idx
    ON hekatekey_seen_jtis (expires_at);

-- An API key's client may be required to use DPoP (RFC 9449 §5.2,
-- dpop_bound_access_tokens), and may be the protected resource named by
-- resource_uri: introspection then reports a token issued for that
-- resource active to this client only.
ALTER TABLE hekatekey_clients
    ADD COLUMN IF NOT EXISTS dpop_bound_access_tokens BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE hekatekey_clients
    ADD COLUMN IF NOT EXISTS resource_uri TEXT;

-- A refresh family bound to a DPoP key (RFC 9449 §5): every refresh must
-- then prove possession of the key with this RFC 7638 thumbprint.
ALTER TABLE hekatekey_refresh_families
    ADD COLUMN IF NOT EXISTS dpop_jkt TEXT;

-- ── Agents ───────────────────────────────────────────────────────────────
-- See hekatekey-identity's agent module. An agent is an OAuth client
-- (client_id, registered for private_key_jwt) plus this row: its sponsor,
-- purpose, ceilings, expiry and kill switch. Deleting the client or the
-- sponsor's account deletes the agent.
CREATE TABLE IF NOT EXISTS hekatekey_agents (
    agent_id           UUID        PRIMARY KEY,
    client_id          TEXT        NOT NULL UNIQUE REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE,
    org_id             UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    sponsor_user_id    UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    name               TEXT        NOT NULL,
    description        TEXT        NOT NULL DEFAULT '',
    allowed_scopes     TEXT[]      NOT NULL DEFAULT '{}',
    allowed_resources  TEXT[]      NOT NULL DEFAULT '{}',
    may_act_for        TEXT        NOT NULL DEFAULT 'sponsor'
        CHECK (may_act_for IN ('none', 'sponsor', 'members')),
    created_by         UUID        NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ,
    disabled_at        TIMESTAMPTZ,
    disabled_reason    TEXT
);

CREATE INDEX IF NOT EXISTS hekatekey_agents_org_idx
    ON hekatekey_agents (org_id, created_at DESC);

CREATE INDEX IF NOT EXISTS hekatekey_agents_sponsor_idx
    ON hekatekey_agents (sponsor_user_id);

-- ── Token lineage ────────────────────────────────────────────────────────
-- Every token issued by token exchange, by jti, with the jti of the access
-- token it was exchanged from (parent_jti, NULL when the subject was a
-- refresh token) and the refresh family at the root of its chain. Revoking
-- a parent revokes its descendants (a recursive walk down parent_jti);
-- revoking or ending the family ends them all. Rows are kept until the
-- token's exp.
CREATE TABLE IF NOT EXISTS hekatekey_token_lineage (
    jti          UUID        PRIMARY KEY,
    org_id       UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    parent_jti   UUID,
    family_id    UUID,
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS hekatekey_token_lineage_parent_idx
    ON hekatekey_token_lineage (parent_jti)
    WHERE parent_jti IS NOT NULL;

CREATE INDEX IF NOT EXISTS hekatekey_token_lineage_expires_at_idx
    ON hekatekey_token_lineage (expires_at)
"#;
