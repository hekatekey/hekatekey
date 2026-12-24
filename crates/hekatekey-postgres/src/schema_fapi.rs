//! Schema changes of the FAPI 2.0 wave (pushed authorization requests have
//! their own, in `par_store`). Run by `schema::migrate` after the core
//! schema; idempotent like the rest.

/// See the module doc comment.
pub const MIGRATIONS: &str = r#"
-- One resource registry (RFC 8707). The `tokens.resources` setting (a
-- deployment-wide list, before the registry existed) becomes global
-- entries of hekatekey_resources, named after themselves, and leaves the
-- settings document, whose schema no longer knows it. Safe to run again:
-- both statements find nothing left to do.
INSERT INTO hekatekey_resources (resource_id, resource, org_id, name, created_at)
SELECT gen_random_uuid(), entry.value, NULL, left(entry.value, 120), now()
FROM hekatekey_settings AS s
CROSS JOIN LATERAL jsonb_array_elements_text(
    CASE WHEN jsonb_typeof(s.document -> 'tokens' -> 'resources') = 'array'
         THEN s.document -> 'tokens' -> 'resources'
         ELSE '[]'::jsonb END
) AS entry(value)
WHERE s.id = 'global'
ON CONFLICT DO NOTHING;

UPDATE hekatekey_settings
SET document = document #- '{tokens,resources}', version = version + 1, updated_at = now()
WHERE id = 'global' AND jsonb_typeof(document -> 'tokens') = 'object'
  AND (document -> 'tokens') ? 'resources';

-- A client's FAPI 2.0 profile (operator policy): 'fapi2-security' or
-- 'fapi2-message-signing'; NULL follows its organization.
ALTER TABLE hekatekey_oauth_client_policies
    ADD COLUMN IF NOT EXISTS fapi_profile TEXT;

-- Origins (besides those of its redirect URIs) a browser-based client may
-- call the token, PAR, UserInfo, introspection and revocation endpoints
-- from (CORS).
ALTER TABLE hekatekey_oauth_client_policies
    ADD COLUMN IF NOT EXISTS web_origins TEXT[] NOT NULL DEFAULT '{}';
"#;
