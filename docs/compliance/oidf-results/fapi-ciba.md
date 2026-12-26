# OpenID conformance: FAPI-CIBA OP (poll and ping)

Suite `5.3.1` (revision `440eec8`), run locally with
`conformance/docker-compose.yml` against `hekatekey serve` behind
`https://hekatekey-ciba.test` (`conformance/ciba-setup.sh`, with
`CIBA_MODE=ping` for the ping plan, then `conformance/run.sh`), on `main` at
`cc4f3cd` (version 0.2.1 and what `main` gained since). Date: 2026-12-25.

Static clients, `private_key_jwt` (ES256) client authentication, signed
authentication requests (ES256), certificate-bound access tokens over
mutual TLS (the TLS front forwards the client certificate), ES256 ID
tokens, profile `plain_fapi`. The suite's `automated_ciba_approval_url`
is `conformance/ciba-approver.py`, which approves or declines as the
conformance user through the inbox API (`/auth/approvals`) — no
hekatekey-side test hook.

| Plan | Modules | PASSED | WARNING, key type only | WARNING, other | REVIEW | SKIPPED | FAILED |
|---|---|---|---|---|---|---|---|
| `fapi-ciba-id1-test-plan[client_auth_type=private_key_jwt][fapi_ciba_profile=plain_fapi][ciba_mode=poll][client_registration=static_client]` | 35 | 1 | 31 | 0 | 0 | 3 | 0 |
| `fapi-ciba-id1-test-plan[client_auth_type=private_key_jwt][fapi_ciba_profile=plain_fapi][ciba_mode=ping][client_registration=static_client]` | 40 | 1 | 36 | 0 | 0 | 3 | 0 |

75 module runs, none failed. The ping plan adds the five notification
endpoint modules (a response with a body, 401, 403, 401 with no retry, a
redirect that must not be followed).

## Not PASSED, and why

- **WARNING, key type only**: `WarnOnUnusableJwksKeys`. Hekatekey's JWKS
  publishes ML-DSA keys (`kty` `AKP`) next to the classical ones, and the
  suite does not know that key type yet, so a module that reads the JWKS and
  has nothing else to report ends in WARNING. No other condition of these
  modules warned.
- **SKIPPED** `fapi-ciba-id1-ensure-request-object-signature-algorithm-is-RS256-fails`,
  `fapi-ciba-id1-ensure-client-assertion-signature-algorithm-in-token-endpoint-request-is-RS256-fails`
  and `fapi-ciba-id1-ensure-client-assertion-signature-algorithm-in-backchannel-authorization-request-is-RS256-fails`
  (both plans): the clients' keys are EC (ES256), so the suite cannot sign
  with RS256 to try. Hekatekey refuses an algorithm other than the one a
  client registered (`backchannel_authentication_request_signing_alg`,
  `token_endpoint_auth_signing_alg`), which the "signature algorithm is
  bad" and "none" modules show.

## What the runs needed, and what was fixed on the way

The first run (26/34) found, besides harness settings:

- `error_description` values carried characters outside `%x20-21 /
  %x23-5B / %x5D-7E` (a quoted algorithm name). Every OAuth error response
  now strips them (RFC 6749 §5.2, CIBA Core §13).
- A request object valid from more than 60 minutes ago, or for more than
  60 minutes after its `nbf`, is refused (FAPI-CIBA §5.2.2).
- UserInfo, which the plan uses as its resource endpoint, answers with the
  request's `x-fapi-interaction-id` (or a fresh UUID), as a FAPI resource
  does (FAPI 1 Part 1 §6.2.1).

Deployment settings the plan checks, set by `ciba-setup.sh` and the front:

- TLS: FAPI 1 allows four TLS 1.2 cipher suites, all RSA; the front's
  certificate is ECDSA, so it speaks TLS 1.3 only
  (`configs/Caddyfile.ciba`). TLS is the deployment's proxy's, not
  hekatekey's.
- Ping notifications reach the suite through `ssf-push-relay`
  (`https://localhost:9443`); `ciba.notification.allowedPrivateHosts` and
  `ciba.notification.trustedCertificates` admit that host and its CA. By
  default hekatekey calls only public `https` endpoints with Web PKI
  certificates.
- `acr_value` `urn:hekatekey:acr:1fa` for the second client, which the suite
  sends as `acr_values`.
