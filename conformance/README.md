# OpenID conformance runs

`docker-compose.yml` runs the OpenID Foundation conformance suite locally
(`https://localhost:8443`) with Caddy fronts that give hekatekey processes on
the host the names the suite talks to:

| Name inside the network | Host port | Used by |
|---|---|---|
| `https://hekatekey.test` | 8080 (`HEKATEKEY_PORT`) | the OpenID Connect OP plans |
| `https://hekatekey-ssf.test` | 8081 (`HEKATEKEY_SSF_PORT`) | the Shared Signals transmitter plans (`ssf-setup.sh`, `ssf-run.sh`) |
| `https://hekatekey-ciba.test` | 8082 (`HEKATEKEY_CIBA_PORT`) | the FAPI-CIBA plan (`ciba-setup.sh`); mutual TLS, and the CIBA approval simulator under `/ciba-sim/` (port 8093, `CIBA_APPROVER_PORT`) |
| `https://hekatekey-fapi.test` | 8083 (`HEKATEKEY_FAPI_PORT`), `/api/*` 8084 (`HEKATEKEY_FAPI_API_PORT`) | the FAPI 2.0 plans (`fapi-setup.sh`, `fapi-run.sh`) |

Caddy terminates TLS with its internal CA and forwards to the host, so the
hekatekey under test is configured the way it would be behind any TLS proxy:
`issuer` `https://hekatekey.test`, `secureCookies`, and the proxy's
addresses in `trustedProxies`.

The setup scripts create their databases with `createdb` on the server of
the `PG*` variables; hekatekey, which reads no environment variable, gets
`POSTGRES_URL` (default `postgres://localhost`) with the database's name
appended. `SUITE_TAG` picks the suite's images (default `latest`) and
`SUITE_REF` the commit its runner scripts come from; record both with the
results.

## OpenID Connect OP plans

```sh
docker compose -f conformance/docker-compose.yml up -d
cargo build -p hekatekey
HEKATEKEY_BIN=target/debug/hekatekey conformance/oidc-setup.sh
conformance/oidc-run.sh
```

`oidc-setup.sh` (re)creates the database `hekatekey_oidc_conformance`
(`OIDC_DATABASE`), initializes it from a seed and starts hekatekey in the
background (log and pid in `.cache/oidc/`). It then:

- fills in every standard claim of the conformance user
  `conformance@hekatekey.test` (password `Conformance-Passw0rd!` — the
  suite's browser automation types it, see `configs/oidcc-static.json`);
- registers the three static clients the plans use (two
  `client_secret_basic`, one `client_secret_post`) for the suite's callback
  `https://localhost.emobix.co.uk:8443/test/a/hekatekey/callback`, and gives
  each the operator-only client policy `requirePkce: false` (OpenID Connect
  Core has no PKCE; the suite's clients send none);
- raises the sign-in, lockout and OAuth rate limits (the suite signs in
  hundreds of times from one address);
- writes `.cache/oidc/oidcc-static.json`: `configs/oidcc-static.json` with
  the generated client ids and secrets.

`oidc-run.sh` runs the three plans through `run.sh`:

- `oidcc-config-certification-test-plan`
- `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`
- `oidcc-formpost-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`

A few modules wait for a screenshot of what the user saw (the second login
page of `oidcc-prompt-login` and `oidcc-max-age-1`, the error page of
`oidcc-ensure-registered-redirect-uri`). `review-uploader.py`, started by
`oidc-run.sh`, answers them: it captures the same hekatekey page with
headless Chrome (a fresh browser on the host, which reaches
`https://hekatekey.test` through the front's port 9444) and uploads it, so
the module finishes with **REVIEW** instead of being interrupted by the next
one. A certification submission needs a person to look at those; the
automated screenshots are for local runs.

`run.sh` prints one line per module and the failures' messages, and exits
non-zero if a module failed. Summaries of runs are committed under
`docs/compliance/oidf-results/`.

### Expected non-PASSED results

- **WARNING** `WarnOnUnusableJwksKeys`, in every plan whose modules read
  hekatekey's JWKS: it publishes ML-DSA keys (`kty` `AKP`) next to the
  classical ones, and the suite does not know that key type yet. A module
  with nothing else to report ends in WARNING because of it.
- **REVIEW**: the screenshot modules above.
- **WARNING** `EnsureIdTokenDoesNotContainNonRequestedClaims`: ID tokens
  carry `org_id`, the organization the grant acts in (a Hekatekey claim that
  token exchange relies on; see `docs/integration.md`).
- **SKIPPED** request-object modules the static-client plans cannot run
  (`request_object_signing_alg_values_supported` lists only signed
  algorithms, so unsigned request objects are refused as allowed).

`configs/oidcc-static.json` lists the non-standard metadata hekatekey
publishes (`organization_parameter_supported`,
`access_token_signing_alg_values_supported`,
`authorization_grant_profiles_supported`) in
`server.allow_unexpected_metadata_fields`, so they are not reported.

## FAPI-CIBA plan

```sh
docker compose -f conformance/docker-compose.yml up -d
cargo build -p hekatekey
HEKATEKEY_BIN=target/debug/hekatekey conformance/ciba-setup.sh   # CIBA_MODE=ping for ping mode
conformance/run.sh 'fapi-ciba-id1-test-plan[client_auth_type=private_key_jwt][fapi_ciba_profile=plain_fapi][ciba_mode=poll][client_registration=static_client]' \
  conformance/.cache/ciba/fapi-ciba.json
```

`ciba-setup.sh` (needs Python's `cryptography`; `PYTHON=` picks the
interpreter) starts a hekatekey with CIBA and mutual TLS on behind
`https://hekatekey-ciba.test` — a Caddy front (`configs/Caddyfile.ciba`)
that asks for client certificates, forwards them in `X-Client-Cert`, and
speaks TLS 1.3 only (FAPI 1 allows four TLS 1.2 suites, all RSA; the front's
certificate is ECDSA). It registers two `private_key_jwt` clients with keys
and TLS client certificates it generates, signed authentication requests,
certificate-bound tokens and ES256 ID tokens, and writes the suite
configuration with them. The suite's `automated_ciba_approval_url` points
at `ciba-approver.py`, which approves or declines the newest pending request
as the conformance user through the inbox API (`/auth/approvals`) — the
person on the phone. With `CIBA_MODE=ping` the clients are notified at the
suite's endpoint through `ssf-push-relay` (`https://localhost:9443`), whose
host and CA the `ciba.notification` settings allow.

The plan's resource endpoint is hekatekey's UserInfo (called over mutual TLS
with the certificate-bound token). Results are in
`docs/compliance/oidf-results/fapi-ciba.md`.

## FAPI 2.0 plans

```sh
docker compose -f conformance/docker-compose.yml up -d
cargo build -p hekatekey && cargo build -p hekatekey-resource --example protected_api
HEKATEKEY_BIN=target/debug/hekatekey PROTECTED_API_BIN=target/debug/examples/protected_api \
  conformance/fapi-setup.sh
conformance/fapi-run.sh            # or some variants: fapi-run.sh sp-pkj-dpop ms-pkj-dpop
```

`hekatekey-fapi.test` is a Caddy front (`caddy/hekatekey-fapi.Caddyfile`)
that terminates TLS 1.2/1.3, requests (never requires) TLS client
certificates and forwards them to hekatekey in `X-Client-Cert`; `/api/*`
goes to the `protected_api` example of `hekatekey-resource`, the protected
resource of the plans without OpenID Connect (with OpenID Connect the
suite calls UserInfo).

`fapi-setup.sh` (re)creates the database `hekatekey_fapi_conformance`
(`FAPI_DATABASE`) with the whole deployment under `fapiProfile:
fapi2-security`, mutual TLS on, DPoP limited to PS256/ES256/EdDSA, and the
conformance user of the OpenID Connect plans; generates keys and
self-signed TLS certificates for each client (`fapi-keys.py`: a PS256
signing key, so the suite can also try RS256 and see it refused, and a
P-256 certificate registered in the client's `x5c`); registers pairs of
clients — `private_key_jwt` or `self_signed_tls_client_auth`; under
`fapi2-message-signing` by client policy for the Message Signing plan; or
with `require_signed_request_object` for signed requests without JARM —
and writes one configuration per pair to `.cache/fapi/<set>.json` (and
`<set>-plain.json` for the plans without OpenID Connect).

`fapi-run.sh` runs one plan per variant (`plain_fapi` profile throughout):

| Name | Plan | Variant |
|---|---|---|
| `sp-pkj-dpop`, `sp-pkj-mtls`, `sp-mtls-dpop`, `sp-mtls-mtls` | Security Profile | OpenID Connect; client authentication `private_key_jwt` / `mtls` × sender constraint `dpop` / `mtls` |
| `sp-…-plain` | Security Profile | the same four, plain OAuth |
| `ms-pkj-dpop`, `ms-mtls-mtls` | Message Signing | signed requests and JARM |
| `ms-jar-only` | Message Signing | signed requests, plain responses |
| `ms-jarm-only` | Message Signing | unsigned requests (PAR), JARM |

Configuration overrides handle the modules that need the browser to do
something else: `user-rejects-authentication` presses Deny on the consent
page (a FAPI client is asked for consent on every authorization), and
`par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` visits
the login page once without signing in. `review-uploader.py` answers the
screenshot requests of the error-page modules (`--delay 45`, so a module
that ends with a callback is never turned into REVIEW).

Expected non-PASSED results:

- **WARNING** `EnsureIdTokenDoesNotContainNonRequestedClaims` /
  `CheckForUnexpectedClaimsInIdToken`: ID tokens carry `org_id` (see above)
  and `sid`.
- **REVIEW** `par-attempt-to-use-request_uri-for-different-client`: another
  client's `request_uri` gets the error page, never a redirect.
## Logout and session management plans

```sh
conformance/oidc-logout-run.sh      # after oidc-setup.sh
```

runs, with the clients `oidc-setup.sh` registers for them:

- `oidcc-rp-initiated-logout-certification-test-plan` (`oidcc-static.json`:
  the first client has the suite's `post_logout_redirect` URI);
- `oidcc-frontchannel-rp-initiated-logout-certification-test-plan`
  (`oidcc-frontchannel.json`: a client with the suite's
  `frontchannel_logout` URI);
- `oidcc-backchannel-rp-initiated-logout-certification-test-plan`
  (`oidcc-backchannel.json`: a client whose `backchannel_logout_uri` is
  `https://localhost:9443/...`, docker-compose's `ssf-push-relay` in front
  of the suite, whose own certificate names no host; the seed trusts the
  relay's CA and the `localhost` host in the `logout.backchannel` settings);
- `oidcc-session-management-certification-test-plan` (`oidcc-static.json`).

All four with `[response_type=code][client_registration=static_client]`.
The RP-initiated modules that must not be redirected back end in
**REVIEW**: `review-uploader.py` uploads the signed-out page hekatekey shows
for each module's request. `OIDC_ALIAS` (default `hekatekey`) and
`OIDC_DATABASE` let a run use its own suite alias and database.

## Shared Signals plans

See the comments in `ssf-setup.sh` and `ssf-run.sh`.
