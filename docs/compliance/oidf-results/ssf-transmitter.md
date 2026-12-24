# OpenID conformance: Shared Signals transmitter

Suite `5.3.1` (revision `4bfcdf8`), run locally with
`conformance/docker-compose.yml` against `hekatekey serve` behind
`https://hekatekey-ssf.test` (`conformance/ssf-setup.sh`, then
`conformance/ssf-run.sh`), on `feat/shared-signals` after merging `main`
(token binding, agents, SCIM). Date: 2026-09-26.

Both SSF transmitter plans are **alpha** in the suite (not part of the
certification program yet); every module of every variant run passed,
none with warnings.

| Plan | Delivery | Receiver authentication | Modules | Result |
|---|---|---|---|---|
| `openid-ssf-transmitter-test-plan` | push | static (API key as bearer) | 18 | 18 PASSED |
| `openid-ssf-transmitter-test-plan` | poll | static (API key as bearer) | 19 | 19 PASSED |
| `openid-ssf-transmitter-caep-test-plan` | push | static (API key as bearer) | 12 | 12 PASSED |
| `openid-ssf-transmitter-caep-test-plan` | poll | static (API key as bearer) | 13 | 13 PASSED |
| `openid-ssf-transmitter-caep-test-plan` | push | dynamic (client credentials, client_secret_post) | 12 | 12 PASSED |
| `openid-ssf-transmitter-caep-test-plan` | poll | dynamic (client credentials, client_secret_post) | 13 | 13 PASSED |

87 module runs, 87 passed.

## Harness notes

- **Push through a relay.** The suite's receiver endpoint sits behind its
  nginx, whose certificate is self-signed for `CN=localhost` with no
  subjectAltName; a transmitter that verifies TLS (RFC 8417 §5.1, and
  hekatekey has no setting to turn verification off) cannot connect to it.
  The config's `ssf.receiver.base_url_override` points push deliveries at
  `https://localhost:9443/test/a/hekatekey-ssf/ssf-push`, served by
  docker-compose's `ssf-push-relay` (Caddy, internal CA) and forwarded to
  the suite. hekatekey trusts the relay's CA through
  `ssf.push.trustedCertificates` and may reach `localhost` through
  `ssf.push.allowedPrivateHosts` — the two settings a deployment uses for
  a receiver on its own network.
- **CAEP events.** `openid-ssf-transmitter-stream-caep-interop` waits for
  the transmitter to deliver every CAEP type in `events_delivered`
  (session-revoked and credential-change: hekatekey does not produce
  device-compliance-change and does not advertise it). The module asks an
  operator to trigger them; `conformance/ssf-caep-trigger.py` does, for
  every verified stream: two sign-ins of a member account, a password
  change from the second session (credential-change, and session-revoked
  for the first) and a sign-out (session-revoked). The logs show both event
  types validated against CAEP 1.0 for push and poll.
- **Sign-in rate limit.** The trigger signs the member in for every
  verified stream; the harness seed raises `rateLimit.maxRequests` so a
  full run from one address stays under it.
- **Receiver credentials.** Static runs use an API key with `ssf.manage`
  and `ssf.read` as the bearer token; dynamic runs get a token from
  `/oauth/token` with the client-credentials grant (the CAEP
  interoperability profile's way), discovering it through
  `/.well-known/oauth-authorization-server`.

## Modules

### `openid-ssf-transmitter-test-plan` — push, static (API key as bearer) (plan `MiKhdhBNOgyCc`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=static`, `ssf_auth_mode=static`, `ssf_delivery_mode=push`, `ssf_profile=default`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED (finished) |
| `openid-ssf-stream-control-happy-path` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-control-error-update-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-update-stream-with-invalid-body` | PASSED (finished) |
| `openid-ssf-stream-control-error-update-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-body` | PASSED (finished) |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-replace-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-subject-control` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-push` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-error-push-no-auth` | PASSED (finished) |

### `openid-ssf-transmitter-test-plan` — poll, static (API key as bearer) (plan `l0tHgGqC634af`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=static`, `ssf_auth_mode=static`, `ssf_delivery_mode=poll`, `ssf_profile=default`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED (finished) |
| `openid-ssf-stream-control-happy-path` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-control-error-update-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-update-stream-with-invalid-body` | PASSED (finished) |
| `openid-ssf-stream-control-error-update-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-body` | PASSED (finished) |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-replace-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-subject-control` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-poll-only` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-poll-and-ack` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-ack-only` | PASSED (finished) |

### `openid-ssf-transmitter-caep-test-plan` — push, static (API key as bearer) (plan `Ccpz8zCNi1ZOH`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=static`, `ssf_auth_mode=static`, `ssf_delivery_mode=push`, `ssf_profile=caep_interop`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED (finished) |
| `openid-ssf-stream-control-happy-path` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-push` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-error-push-no-auth` | PASSED (finished) |
| `openid-ssf-transmitter-stream-caep-interop` | PASSED (finished) |

### `openid-ssf-transmitter-caep-test-plan` — poll, static (API key as bearer) (plan `E9vGekemJKWqm`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=static`, `ssf_auth_mode=static`, `ssf_delivery_mode=poll`, `ssf_profile=caep_interop`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED (finished) |
| `openid-ssf-stream-control-happy-path` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-poll-only` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-poll-and-ack` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-ack-only` | PASSED (finished) |
| `openid-ssf-transmitter-stream-caep-interop` | PASSED (finished) |

### `openid-ssf-transmitter-caep-test-plan` — push, dynamic (client credentials, client_secret_post) (plan `byoJTT9qdZ2KF`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=discovery`, `ssf_auth_mode=dynamic`, `ssf_delivery_mode=push`, `ssf_profile=caep_interop`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED (finished) |
| `openid-ssf-stream-control-happy-path` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-push` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-error-push-no-auth` | PASSED (finished) |
| `openid-ssf-transmitter-stream-caep-interop` | PASSED (finished) |

### `openid-ssf-transmitter-caep-test-plan` — poll, dynamic (client credentials, client_secret_post) (plan `NAi16Ixz4wgNV`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=discovery`, `ssf_auth_mode=dynamic`, `ssf_delivery_mode=poll`, `ssf_profile=caep_interop`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED (finished) |
| `openid-ssf-stream-control-happy-path` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED (finished) |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-poll-only` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-poll-and-ack` | PASSED (finished) |
| `openid-ssf-transmitter-stream-verification-ack-only` | PASSED (finished) |
| `openid-ssf-transmitter-stream-caep-interop` | PASSED (finished) |
