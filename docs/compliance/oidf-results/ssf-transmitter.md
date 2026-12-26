# OpenID conformance: Shared Signals transmitter

Suite `5.3.1` (revision `440eec8`), run locally with
`conformance/docker-compose.yml` against `hekatekey serve` behind
`https://hekatekey-ssf.test` (`conformance/ssf-setup.sh`, then
`conformance/ssf-run.sh`), on `main` at
`cc4f3cd` (version 0.2.1 and what `main` gained since). Date: 2026-12-25.

Both SSF transmitter plans are **alpha** in the suite (not part of the
certification program yet); every module of every variant run passed,
none with warnings.

| Plan | Delivery | Receiver authentication | Modules | Result |
|---|---|---|---|---|
| `openid-ssf-transmitter-test-plan` | push | static (API key as bearer) | 18 | 18 PASSED |
| `openid-ssf-transmitter-test-plan` | poll | static (API key as bearer) | 19 | 19 PASSED |
| `openid-ssf-transmitter-caep-test-plan` | push | static (API key as bearer) | 12 | 12 PASSED |
| `openid-ssf-transmitter-caep-test-plan` | poll | static (API key as bearer) | 13 | 13 PASSED |
| `openid-ssf-transmitter-test-plan` | push | dynamic (client credentials, client_secret_post) | 18 | 18 PASSED |
| `openid-ssf-transmitter-test-plan` | poll | dynamic (client credentials, client_secret_post) | 19 | 19 PASSED |
| `openid-ssf-transmitter-caep-test-plan` | push | dynamic (client credentials, client_secret_post) | 12 | 12 PASSED |
| `openid-ssf-transmitter-caep-test-plan` | poll | dynamic (client credentials, client_secret_post) | 13 | 13 PASSED |

124 module runs, 124 passed.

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

### `openid-ssf-transmitter-test-plan` — push, static (API key as bearer) (plan `zd99LEq84DtYL`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=static`, `ssf_auth_mode=static`, `ssf_delivery_mode=push`, `ssf_profile=default`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED |
| `openid-ssf-stream-control-happy-path` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-update-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-update-stream-with-invalid-body` | PASSED |
| `openid-ssf-stream-control-error-update-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-body` | PASSED |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-replace-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED |
| `openid-ssf-stream-subject-control` | PASSED |
| `openid-ssf-transmitter-stream-verification-push` | PASSED |
| `openid-ssf-transmitter-stream-verification-error-push-no-auth` | PASSED |

### `openid-ssf-transmitter-test-plan` — poll, static (API key as bearer) (plan `ONogXU7dga5wU`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=static`, `ssf_auth_mode=static`, `ssf_delivery_mode=poll`, `ssf_profile=default`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED |
| `openid-ssf-stream-control-happy-path` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-update-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-update-stream-with-invalid-body` | PASSED |
| `openid-ssf-stream-control-error-update-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-body` | PASSED |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-replace-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED |
| `openid-ssf-stream-subject-control` | PASSED |
| `openid-ssf-transmitter-stream-verification-poll-only` | PASSED |
| `openid-ssf-transmitter-stream-verification-poll-and-ack` | PASSED |
| `openid-ssf-transmitter-stream-verification-ack-only` | PASSED |

### `openid-ssf-transmitter-caep-test-plan` — push, static (API key as bearer) (plan `5jPP6y5LZk5Ys`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=static`, `ssf_auth_mode=static`, `ssf_delivery_mode=push`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED |
| `openid-ssf-stream-control-happy-path` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED |
| `openid-ssf-transmitter-stream-verification-push` | PASSED |
| `openid-ssf-transmitter-stream-verification-error-push-no-auth` | PASSED |
| `openid-ssf-transmitter-stream-caep-interop` | PASSED |

### `openid-ssf-transmitter-caep-test-plan` — poll, static (API key as bearer) (plan `VyiFTzhedvmb0`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=static`, `ssf_auth_mode=static`, `ssf_delivery_mode=poll`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED |
| `openid-ssf-stream-control-happy-path` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED |
| `openid-ssf-transmitter-stream-verification-poll-only` | PASSED |
| `openid-ssf-transmitter-stream-verification-poll-and-ack` | PASSED |
| `openid-ssf-transmitter-stream-verification-ack-only` | PASSED |
| `openid-ssf-transmitter-stream-caep-interop` | PASSED |

### `openid-ssf-transmitter-test-plan` — push, dynamic (client credentials, client_secret_post) (plan `yoUj9sHoRtU0d`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=discovery`, `ssf_auth_mode=dynamic`, `ssf_delivery_mode=push`, `ssf_profile=default`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED |
| `openid-ssf-stream-control-happy-path` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-update-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-update-stream-with-invalid-body` | PASSED |
| `openid-ssf-stream-control-error-update-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-body` | PASSED |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-replace-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED |
| `openid-ssf-stream-subject-control` | PASSED |
| `openid-ssf-transmitter-stream-verification-push` | PASSED |
| `openid-ssf-transmitter-stream-verification-error-push-no-auth` | PASSED |

### `openid-ssf-transmitter-test-plan` — poll, dynamic (client credentials, client_secret_post) (plan `wQ07GskiF76oc`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=discovery`, `ssf_auth_mode=dynamic`, `ssf_delivery_mode=poll`, `ssf_profile=default`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED |
| `openid-ssf-stream-control-happy-path` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-update-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-update-stream-with-invalid-body` | PASSED |
| `openid-ssf-stream-control-error-update-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-body` | PASSED |
| `openid-ssf-stream-control-error-replace-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-replace-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED |
| `openid-ssf-stream-subject-control` | PASSED |
| `openid-ssf-transmitter-stream-verification-poll-only` | PASSED |
| `openid-ssf-transmitter-stream-verification-poll-and-ack` | PASSED |
| `openid-ssf-transmitter-stream-verification-ack-only` | PASSED |

### `openid-ssf-transmitter-caep-test-plan` — push, dynamic (client credentials, client_secret_post) (plan `AkFHKSEqUji4R`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=discovery`, `ssf_auth_mode=dynamic`, `ssf_delivery_mode=push`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED |
| `openid-ssf-stream-control-happy-path` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED |
| `openid-ssf-transmitter-stream-verification-push` | PASSED |
| `openid-ssf-transmitter-stream-verification-error-push-no-auth` | PASSED |
| `openid-ssf-transmitter-stream-caep-interop` | PASSED |

### `openid-ssf-transmitter-caep-test-plan` — poll, dynamic (client credentials, client_secret_post) (plan `l7UBg0XGPojFf`)

Variant: `client_auth_type=client_secret_post`, `client_registration=static_client`, `server_metadata=discovery`, `ssf_auth_mode=dynamic`, `ssf_delivery_mode=poll`, `ssf_server_metadata=discovery`

| Module | Result |
|---|---|
| `openid-ssf-transmitter-metadata` | PASSED |
| `openid-ssf-stream-control-happy-path` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-broken-input` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-create-stream-with-duplicate-config` | PASSED |
| `openid-ssf-stream-control-error-read-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-read-unknown-stream` | PASSED |
| `openid-ssf-stream-control-error-delete-stream-with-invalid-token` | PASSED |
| `openid-ssf-stream-control-error-delete-unknown-stream` | PASSED |
| `openid-ssf-transmitter-stream-verification-poll-only` | PASSED |
| `openid-ssf-transmitter-stream-verification-poll-and-ack` | PASSED |
| `openid-ssf-transmitter-stream-verification-ack-only` | PASSED |
| `openid-ssf-transmitter-stream-caep-interop` | PASSED |
