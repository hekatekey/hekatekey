# Black-box security and PQC probe

`probe.py` tests a running Hekatekey deployment over HTTP. The same command
works against a local server or an AWS Lambda Function URL; it has no storage
or AWS SDK dependency. Python 3.11+ and `cryptography` 51+ are required for
independent ML-DSA, ECDSA and RSA signature verification.

```sh
python3 -m venv /tmp/hekatekey-probe-venv
/tmp/hekatekey-probe-venv/bin/pip install -r interop/security-probe/requirements.txt
/tmp/hekatekey-probe-venv/bin/python interop/security-probe/probe.py \
  --base-url http://127.0.0.1:8080 \
  --realm interop \
  --admin-username ops@example.com \
  --admin-password 'operator password' \
  --client-id wsc_... \
  --client-secret 'client secret' \
  --report /tmp/hekatekey-probe.json
```

For a Lambda Function URL, change only `--base-url`, the realm and the test
credentials. `--insecure` is available for a local self-signed certificate.
Use a disposable deployment: the probe exercises hostile requests and a
bounded invalid-client burst. It restores an existing client's signing
configuration and deletes every fixture it creates.

If `--client-id` is omitted, the probe creates a temporary confidential
client using `--redirect-uri` (default `https://app.example.test/callback`).
The test user defaults to the admin credentials. For Hekatekey, the operator
password grant must be enabled as `keycloakAdmin.passwordGrant = true` so the
probe can obtain its Admin REST token through `admin-cli`.

## Coverage

- OIDC discovery order, AKP JWKS shape and FIPS 204 key/signature lengths;
  authorization-code issuance and independent cryptographic verification for
  ML-DSA-65, ML-DSA-87, ES256 and RS256; `at_hash` and `c_hash` using SHAKE256
  for ML-DSA and SHA-256 for the classical algorithms. `c_hash` is validated
  when present and accepted as optional when `response_type=code`.
- `alg: none`, HS256/public-key confusion, expired and forged tokens, `kid`
  traversal, tampered and truncated signatures, and ambiguous Authorization
  headers.
- PKCE absence/downgrade, malicious redirect URIs, state handling,
  authorization-code replay and refresh-token replay.
- Security headers, hostile Host and X-Forwarded-For headers (including
  `obs-text` and duplicate fields), private/link-local SSRF destinations in
  JWKS, CIBA webhook, IdP discovery and CIMD, cross-realm IDOR, SAML XXE/XML
  bombs, unbounded Admin pagination, path traversal and rate limiting.
- SAML XSW1-XSW8, comment injection, Recipient/Audience/InResponseTo
  mismatch, replay, Redirect DEFLATE bombs and canonicalization depth limits.
- SCIM filter bounds, cross-organization access, PATCH confusion, read-only
  tokens and attempts to provision or promote Owner/Platform Operator.
- Agent `private_key_jwt`, DPoP replay and claim binding, scope/resource
  ceilings, different-actor delegation depth and kill-switch revocation.
- PAR theft/replay, JAR signature/claim/SSRF attacks, Device Flow polling and
  user-code throttling, logout redirects and cross-site logout attempts.
- Hosted template injection, SVG active content, CSS imports, login CSRF,
  return-to/referrer redirects and login/reset account enumeration.
- Strict `tokens.pqcOnly` mode: classical algorithm and FAPI conflict refusal,
  ML-DSA-only discovery, classical client and realm signing rejection, and
  ML-DSA-65 token issuance and `SHAKE256` `at_hash` verification.
- Step-up authentication (`acr_values` / `acr.loa.map`): malformed and
  intrinsic LoA downgrade refusal, client LoA downgrade prevention under
  `prompt=none`, and `unmet_authentication_requirements` on unachievable LoA.
- RP-initiated logout over `POST`: `application/json` rejection, unregistered
  `post_logout_redirect_uri` refusal, unsigned and cross-realm `id_token_hint`
  rejection, valid redirect with `state`, and post-logout session invalidation.
- Social/OIDC broker presets (`amazon`, `tiktok`, `discord`, `govbr`, `slack`,
  `mercadolivre`): canonical Gov.br issuer, TikTok `client_key` and PKCE
  `S256`, missing/tampered/cross-realm callback `state` rejection, alias
  traversal refusal, and private discovery/endpoint SSRF checks.
- Realm login switches (`registrationAllowed`, `resetPasswordAllowed`,
  `editUsernameAllowed`), organization domain validation and cross-realm
  isolation, unverified vs. verified identity-first routing, IdP mapper cleanup
  on delete, and user/group attribute size bounds.
- SAML certificate validation, unsigned assertion refusal on ACS, metadata
  descriptor validation, and XML escaping of special characters in mapped SAML
  attributes.

Results are `PASS`, `FAIL` or `WARN`. `WARN` marks an unexercised or
inconclusive check; `FAIL` is a reproduced contract/security failure. Human
results go to stderr. JSON goes to stdout, or to `--report`, and includes each
expectation, observation and HTTP status. Exit status is 0 only with no FAIL,
1 when any check fails and 2 for a probe/setup error. Credentials and tokens
are never included in the report.

## Local baseline

On 2026-12-31, against patched `main` at `e76a4046`, the complete 232-check
probe passed with **223 PASS, 0 FAIL and 9 WARN** on both PostgreSQL and
DynamoDB Local. The warnings are the nine CIBA webhook SSRF checks that stop
before URL validation when CIBA is unavailable. DynamoDB was initialized with
`--create-table`. A configured temporary SAML IdP allowed the XXE and XML-bomb
payloads to reach the parser; both were rejected with HTTP 400. Sensitive
response fields are recursively replaced by `[REDACTED]` in JSON reports.

`cargo fmt --check`, Python syntax checks, `git diff --check` and
`gitleaks protect --staged` pass on this delivery.
