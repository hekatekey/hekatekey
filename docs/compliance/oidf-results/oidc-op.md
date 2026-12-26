# OpenID conformance: OpenID Provider (config, basic, form_post)

Suite `5.3.1` (revision `440eec8`), run locally with
`conformance/docker-compose.yml` against `hekatekey serve` behind
`https://hekatekey.test` (`conformance/oidc-setup.sh`, then
`conformance/oidc-run.sh`), on `main` at
`cc4f3cd` (version 0.2.1 and what `main` gained since). Date: 2026-12-25.

Static clients (`client_secret_basic`, and `client_secret_post` for its
module), server metadata from discovery.

| Plan | Modules | PASSED | WARNING, key type only | WARNING, other | REVIEW | SKIPPED | FAILED |
|---|---|---|---|---|---|---|---|
| `oidcc-config-certification-test-plan` | 1 | 0 | 1 | 0 | 0 | 0 | 0 |
| `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]` | 35 | 0 | 29 | 1 | 3 | 2 | 0 |
| `oidcc-formpost-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]` | 35 | 0 | 29 | 1 | 3 | 2 | 0 |

71 module runs, none failed.

## Not PASSED, and why

- **WARNING, key type only**: `WarnOnUnusableJwksKeys`. Hekatekey's JWKS
  publishes ML-DSA keys (`kty` `AKP`) next to the classical ones, and the
  suite does not know that key type yet, so a module that reads the JWKS and
  has nothing else to report ends in WARNING. No other condition of these
  modules warned.
- **WARNING, other** `oidcc-server` (both plans):
  `EnsureIdTokenDoesNotContainNonRequestedClaims` — ID tokens carry
  `org_id`, the organization the grant acts in. It is a Hekatekey claim
  (as in access tokens) that token exchange needs to accept an ID token as
  a subject token (`docs/integration.md`).
- **REVIEW** `oidcc-prompt-login`, `oidcc-max-age-1` (the login page
  shown a second time) and `oidcc-ensure-registered-redirect-uri` (the
  error page for an unregistered redirect URI), both plans: these modules
  need a screenshot of what the user saw. `conformance/review-uploader.py`
  captured the corresponding hekatekey page with headless Chrome and
  uploaded it so the unattended run could finish; every automated check in
  these modules passed. A certification submission needs a person to review
  the screenshots.
- **SKIPPED** `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported`
  and `oidcc-ensure-request-object-with-redirect-uri` (both plans):
  "'none' is not listed in request_object_signing_alg_values_supported".
  Hekatekey accepts only signed request objects (RFC 9101, OpenID Connect
  Core §6.1 allows refusing unsigned ones), so the suite skips them.

## Harness notes

- The configuration lists the non-standard metadata members hekatekey
  publishes (`organization_parameter_supported`,
  `access_token_signing_alg_values_supported`,
  `authorization_grant_profiles_supported`) in
  `server.allow_unexpected_metadata_fields`; without it the config plan
  reports a WARNING naming them.
- The static clients have the operator-only client policy
  `requirePkce: false`: OpenID Connect Core has no PKCE and the suite's
  basic clients send none. Without it hekatekey accepts them only when the
  request carries a `nonce` (OAuth 2.1 §7.5.1.1), which
  `oidcc-ensure-request-without-nonce-succeeds-for-code-flow` omits.
- The browser automation ends a flow on hekatekey's error page (`#error`)
  or on the suite's callback; the callback match is anchored to the suite's
  host so an authorization URL carrying `redirect_uri=.../callback` is not
  mistaken for it.
