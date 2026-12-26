# OpenID conformance: OpenID Provider logout and session management

Suite `5.3.1` (revision `440eec8`), run locally with
`conformance/docker-compose.yml` against `hekatekey serve` behind
`https://hekatekey.test` (`conformance/oidc-setup.sh`, then
`conformance/oidc-logout-run.sh`), on `main` at
`cc4f3cd` (version 0.2.1 and what `main` gained since). Date: 2026-12-25.

Static clients (`client_secret_basic`), server metadata from discovery,
`response_type=code`. Each plan uses its own client: the RP-initiated and
session management plans a client with the suite's `post_logout_redirect`
URI, the front-channel plan one that also registers the suite's
`frontchannel_logout` URI, the back-channel plan one that registers a
`backchannel_logout_uri` (see below).

| Plan | Modules | PASSED | WARNING, key type only | WARNING, other | REVIEW | SKIPPED | FAILED |
|---|---|---|---|---|---|---|---|
| `oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]` | 11 | 1 | 2 | 0 | 8 | 0 | 0 |
| `oidcc-frontchannel-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]` | 2 | 1 | 1 | 0 | 0 | 0 | 0 |
| `oidcc-backchannel-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]` | 2 | 1 | 1 | 0 | 0 | 0 | 0 |
| `oidcc-session-management-certification-test-plan[response_type=code][client_registration=static_client]` | 2 | 1 | 1 | 0 | 0 | 0 | 0 |

17 module runs, none failed.

## Not PASSED, and why

- **WARNING, key type only**: `WarnOnUnusableJwksKeys`. Hekatekey's JWKS
  publishes ML-DSA keys (`kty` `AKP`) next to the classical ones, and the
  suite does not know that key type yet, so a module that reads the JWKS and
  has nothing else to report ends in WARNING. No other condition of these
  modules warned.
- **REVIEW** `oidcc-rp-initiated-logout-bad-post-logout-redirect-uri`,
  `-query-added-to-post-logout-redirect-uri`, `-no-id-token-hint`,
  `-modified-id-token-hint` (alg `none`), `-bad-id-token-hint` (signed by
  the suite), `-no-params`, `-no-post-logout-redirect-uri`, `-only-state`:
  these modules check that the OP does *not* redirect back (it did not:
  every one would have failed on a call to `post_logout_redirect`) and ask
  for a screenshot of the page the user saw — the signed-out page, which
  says why the user was not sent back when the request could not be
  verified. `conformance/review-uploader.py` captured the same hekatekey
  page (the module's end-session request from a browser without a
  session) and uploaded it so the unattended run could finish. A
  certification submission needs a person to review them.

## Harness notes

- The suite's browser confirms the sign-out question (`button#logout-confirm`)
  and waits for the post-logout redirect; for the session management
  module it also waits on the suite's `session_verify` pages while its RP
  iframe asks hekatekey's `check_session_iframe` (`unchanged` before, `changed`
  after the sign-out) — `configs/oidcc-static.json`'s `browser` section.
- The back-channel logout endpoint the suite serves is behind its nginx,
  whose certificate names no host, so a client that verifies TLS cannot
  reach it. The back-channel client registers
  `https://localhost:9443/test/a/<alias>/backchannel_logout` instead:
  docker-compose's `ssf-push-relay` (Caddy, internal CA) forwards it to the
  suite. The seed trusts that CA in `logout.backchannel.trustedCertificates`
  and allows the `localhost` host in `logout.backchannel.allowedPrivateHosts`
  — the operator settings a deployment uses for RPs on its own network.
  The suite saw the Logout Token over TLS 1.3 and validated its signature,
  `iss`, `aud`, `iat`, `jti`, `events`, `sub` and `sid` (matching the ID
  token's) and the absence of `nonce`.
