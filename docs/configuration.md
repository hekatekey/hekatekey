# Configuration

HekateKey's standalone `hekatekey` CLI reads **no environment variables** at
runtime (the serverless `hekatekey-lambda` binary reads `HEKATEKEY_*`
environment variables instead; see [AWS Lambda Web Functions](#aws-lambda-web-functions-hekatekey-lambda)).
Everything else the server needs lives in the database (`hekatekey_settings`)
and is changed through the platform-operator API. The only inputs from outside
the database are:

| Input | How | Notes |
|---|---|---|
| Database connection | `--database-url <url>` or `database_url` in `hekatekey.toml` | `--config <path>` points at another file. The flag wins over the file. The scheme of the URL chooses the storage backend: `postgres://` (`postgresql://`), `mongodb://` (`mongodb+srv://`), `dynamodb://` (Amazon DynamoDB single-table adapter), or `firestore://` (Google Cloud Firestore Native `firestore://<project>/<database>`, plus Firestore Enterprise with MongoDB compatibility via `*.firestore.goog`). |
| SMTP mailer | `[smtp]` in `hekatekey.toml` | Optional built-in SMTP mailer (STARTTLS, implicit TLS via `aws-lc-rs`, or plain local relay). |
| Hexagonal OTP delivery | `[otp]` in `hekatekey.toml` | Optional passwordless, MFA, and phone-verification OTP channels: Email (via `[smtp]`), Official Meta WhatsApp Cloud API (`[otp.whatsapp]`), Official Telegram Gateway / Bot API (`[otp.telegram]`), and HMAC-SHA256 Signed Webhook (`[otp.webhook]`). |
| Connections to other servers | `[outbound]` in `hekatekey.toml` | Optional: private certificate authorities, private hosts and proxies. See [Outbound connections](#outbound-connections). |
| Listen address | `hekatekey serve --bind <addr:port>` | Default `127.0.0.1:8080`. On `SIGINT`/`SIGTERM`, the server drains connections (up to 20 seconds on both HTTP and TLS listeners) and background workers under a single 30-second shutdown budget (below the Helm chart's 45-second `terminationGracePeriodSeconds`), aborting any worker still running at the deadline with a warning naming it. |
| Metrics listener | `hekatekey serve --metrics-bind <addr:port>` or `telemetry.metrics_bind` in `hekatekey.toml` | Optional dedicated plain-HTTP listener serving only `GET /metrics`. Off by default; never served on `--bind`. The flag wins over the file, and the address must differ from `--bind`. |
| TLS | `hekatekey serve --tls-cert <pem> --tls-key <pem> [--tls-client-ca <pem>] [--tls-pqc-only]` | Terminate TLS 1.3 (AWS-LC with post-quantum hybrid `X25519MLKEM768` key exchange) in HekateKey itself, requesting (never requiring) client certificates for mutual TLS; `--tls-client-ca` adds CAs for `tls_client_auth`; `--tls-pqc-only` restricts TLS 1.3 key exchange strictly to `X25519MLKEM768` (rejecting classical-only handshakes). Without these flags HekateKey speaks HTTP to a TLS-terminating proxy. See [mtls.md](mtls.md). |
| Unseal passphrase & ML-KEM-768 seed | `--unseal-passphrase-file <path>` (plus optional `--unseal-ml-kem-seed-file <path>`), or `POST /admin/unseal` | See [Sealing](#sealing). Supplying `--unseal-ml-kem-seed-file` enables FIPS 203 hybrid ML-KEM-768 + Argon2id root-key sealing. |
| Initial data | `hekatekey init --seed <file>` or interactive prompts | Only at initialization. Add `--create-table` for DynamoDB. |
| Logging | `--log-level`, `--log-format text\|json` | Defaults `info`, `text`. |

## The configuration file

`hekatekey.toml` (in the working directory, or `--config <path>`) holds only
what cannot live in the database: how to reach the storage backend, the optional
SMTP relay, optional `[otp]` delivery channels, how connections to other servers
are made, and optional telemetry. Any other key is refused, and so is an unknown
key inside a section.

```toml
database_url = "postgres://hekatekey@db.internal/hekatekey?sslmode=verify-full"

[smtp]                                 # optional; without it, no email is delivered
host = "smtp.example.com"
port = 587
from = "Hekatekey <auth@example.com>"
tls = "starttls"                       # "starttls" | "tls" | "none"
username = "smtp-user"
password_file = "smtp-password"        # relative to this file
timeout_seconds = 30                   # default; for a whole send, not only for connecting

[otp]                                  # optional; hexagonal OTP delivery (v0.8.0)
email_enabled = true                   # sends OTP codes via [smtp] when configured

[otp.whatsapp]                         # Official Meta WhatsApp Cloud API (direct HTTPS, zero intermediaries)
phone_number_id = "123456789012345"    # WhatsApp Business Phone Number ID from Meta Developer Portal
access_token_file = "wa-token"         # permanent System User token (relative to this file)
template_name = "hekatekey_auth_code"  # approved Meta Authentication template
template_language = "en_US"            # e.g. "en_US", "pt_BR"
include_button_param = true            # optional; default true (passes code to URL/copy-code button param)
api_version = "v22.0"                  # Meta Graph API version
timeout_seconds = 10                   # default

[otp.telegram]                         # Official Telegram Gateway API (phone OTP) or Bot API (chat_id)
mode = "gateway"                       # "gateway" (https://gatewayapi.telegram.org) | "bot" (https://api.telegram.org)
token_file = "telegram-token"          # Telegram Gateway API token or BotFather token
timeout_seconds = 10                   # default

[otp.webhook]                          # optional; generic HMAC-SHA256 signed HTTPS webhook
url = "https://notify.example.com/otp"
signing_secret_file = "otp-webhook-secret"  # used for X-Hekatekey-Signature: sha256=<hex>
channels = ["sms"]                     # channels routed to this webhook ("sms", "whatsapp", "telegram", "email")
timeout_seconds = 10                   # default

[telemetry]                            # optional
otlp_endpoint = "https://otel.example.com/v1/traces"  # OTLP/HTTP; without it, no trace is exported
service_name = "hekatekey"             # default
sample_ratio = 1.0                     # default; 0.0 to 1.0
metrics_bind = "127.0.0.1:9090"        # optional; dedicated GET /metrics listener (off by default)

[outbound]                             # optional; see "Outbound connections"
trusted_ca_paths = ["corporate-ca.pem", "ca.d"]           # relative to this file
allowed_private_hosts = ["idp.corp.example", "10.20.0.0/16"]
proxy_mappings = ['.*\.corp\.example;NO_PROXY', '.*;http://proxy.corp.example:3128']
allow_plaintext_ldap = false           # default
```

### Setting up Official Meta WhatsApp Cloud API (`[otp.whatsapp]`)

HekateKey calls Meta's official Graph API
(`https://graph.facebook.com/{api_version}/{phone_number_id}/messages`) directly
over `rustls` + `aws-lc-rs` with zero third-party aggregators:

1. In the Meta Developer Portal, attach a WhatsApp Business Account and create a
   permanent **System User** access token with the `whatsapp_business_messaging`
   permission. Store the token in a `0600` file referenced by
   `access_token_file`.
2. In WhatsApp Manager, create an **Authentication** category template (for
   example `hekatekey_auth_code`) with a one-time passcode body placeholder
   (`{{1}}`) and optional copy-code button, and wait for Meta approval.
3. Configure `phone_number_id`, `access_token_file`, `template_name`, and
   `template_language` under `[otp.whatsapp]` (or via `HEKATEKEY_OTP_WHATSAPP_*`
   on AWS Lambda). HekateKey validates phone numbers in E.164 format and never
   logs OTP codes or tokens.

### Setting up Official Telegram Gateway API & Bot API (`[otp.telegram]`)

- **Gateway mode (`mode = "gateway"`):** Uses Telegram's official
  [Gateway API](https://core.telegram.org/gateway) (`POST /sendVerificationMessage`)
  to deliver OTP codes directly to a user's verified E.164 phone number inside
  Telegram without SMS carrier charges.
- **Bot mode (`mode = "bot"`):** Uses Telegram's official Bot API
  (`POST /bot<token>/sendMessage`) when users have linked a Telegram `chat_id`.

### Signed OTP Webhook (`[otp.webhook]`)

When `[otp.webhook]` is configured, HekateKey sends a JSON `POST` payload
(`{"channel", "recipient", "code", "purpose", "ttlSeconds", "locale", "realm"}`)
signed with `X-Hekatekey-Timestamp` and `X-Hekatekey-Signature: sha256=<hmac-hex>`
computed over `<timestamp>.<raw-body>` using `signing_secret_file` (or `signing_secret_env` / `signing_secret`), subject to the
outbound SSRF guard.

The binary also clears libpq's `PG*` variables (`PGHOST`, `PGPASSWORD`, …) at start, so the driver cannot fill in what the URL leaves out: put host, user, password, database and `sslmode` in the URL.

### Amazon DynamoDB URLs (`dynamodb://`)

HekateKey ships a full single-table Amazon DynamoDB adapter
(`crates/hekatekey-dynamodb`, see [dynamodb-design.md](dynamodb-design.md)) usable
both from the `hekatekey` CLI and from `hekatekey-lambda`:

```toml
# AWS DynamoDB (uses standard AWS SDK credential chain — IAM role / EC2 / ECS / Lambda):
database_url = "dynamodb://hekatekey-prod?region=us-east-1"

# Local development against DynamoDB Local:
# database_url = "dynamodb://hekatekey_dev?region=us-east-1&endpoint_url=http%3A%2F%2F127.0.0.1%3A8000"
```

Pass `--create-table` to `hekatekey init` (or `HEKATEKEY_CREATE_TABLE=true` in
`hekatekey-lambda`) to create the single table, its GSIs, and TTL attribute
automatically on first boot.

### Google Cloud Firestore Native URLs (`firestore://`)

HekateKey ships a native Google Cloud Firestore adapter
(`crates/hekatekey-firestore`) built 100% on pure `rustls` + `aws-lc-rs` (zero
OpenSSL) with Application Default Credentials (`adc`) or GCE/Cloud Run metadata
server authentication (`metadata`):

```toml
# Google Cloud Firestore Native (default database "(default)"):
database_url = "firestore://my-gcp-project/(default)"

# Named Firestore Native database with explicit auth mode:
# database_url = "firestore://my-gcp-project/hekatekey-prod?firestoreAuth=metadata"
```

### MongoDB and Firestore Enterprise database URLs

Both MongoDB and Firestore Enterprise (with MongoDB compatibility enabled)
share the `hekatekey-mongodb` storage backend (`docs/mongodb-design.md`).

- Standard MongoDB: `mongodb://host/db?replicaSet=rs0` or
  `mongodb+srv://host/db`. The URL path must name a database.
- Firestore Enterprise: the URL path must be the **Firestore database ID**
  (Firestore rejects any other database name). Hekatekey recognizes a Firestore
  URL by its `*.firestore.goog` host, by the `firestore://` alias scheme
  (rewritten to `mongodb://`), or by `firestoreCompatibility=true` in the query.

```toml
# Local development against Firestore, IAM via Application Default Credentials:
database_url = "mongodb://<uid>.us-central1.firestore.goog:443/hekatekey-dev-mongo?loadBalanced=true&tls=true&retryWrites=false&firestoreAuth=adc"

# Equivalent alias (custom parameters are stripped before the driver parses the URL):
# database_url = "firestore://<uid>.us-central1.firestore.goog:443/hekatekey-dev-mongo?firestoreAuth=adc"

# On Cloud Run / Compute Engine (runtime service account from metadata server):
# database_url = "mongodb://<uid>.us-central1.firestore.goog:443/hekatekey-prod?loadBalanced=true&tls=true&retryWrites=false&firestoreAuth=metadata"
```

Rules and behavior for Firestore URLs:

- `loadBalanced=true` and `tls=true` are always enforced (added if absent);
  `loadBalanced=false`, `tls=false`/`ssl=false`, `directConnection=true`,
  `retryWrites=true`, `w` other than `majority`, and `mongodb+srv://` on a
  Firestore host are refused at startup with an error that never includes the
  URL or userinfo.
- Without URL credentials, Hekatekey authenticates with `MONGODB-OIDC` using the
  MongoDB 3.11 machine OIDC callback (`authSource=$external`, no password or
  username stored in configuration). Each new driver login gets a fresh Google
  OAuth 2.0 access token for scope `https://www.googleapis.com/auth/datastore`,
  cached in memory only until 60 s before expiry inside a token-only mutex;
  when the server rejects an expired cached token on a new connection, the
  driver calls the callback again and gets a fresh token.
- `firestoreAuth` (alias `authSourceMode`) selects where tokens come from:
  - `adc` (default): Google Application Default Credentials, from
    `GOOGLE_APPLICATION_CREDENTIALS` (if set), else
    `$CLOUDSDK_CONFIG/application_default_credentials.json` (if `CLOUDSDK_CONFIG`
    is set), else `~/.config/gcloud/application_default_credentials.json`.
    Supports `type: "authorized_user"` (`refresh_token` exchanged at
    `https://oauth2.googleapis.com/token`) and `type: "service_account"`
    (RS256 JWT-bearer assertion signed in memory with `aws-lc-rs`).
  - `metadata`: fetches an OAuth 2.0 access token from the GCE / Cloud Run
    metadata server
    (`http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`
    with `Metadata-Flavor: Google`, never through a proxy, 5 s timeout).
- On Firestore, index builds take about a minute per batch; migration creates
  up to 8 indexes concurrently per step on Firestore, renews the migration lease after each
  index, and also renews it on a 30 s background timer while migrating.
- The first `hekatekey init` runs the numbered schema migration before sealing
  the root key and writing the initial operator, organization, resources and
  clients from `--seed`; later `hekatekey serve` starts skip already-applied
  schema steps and unseal from the shared Firestore seal slot.

## Outbound connections

Hekatekey connects to other servers for client metadata documents,
`jwks_uri`, `request_uri`, `sector_identifier_uri`, trusted issuers'
`jwksUri`, identity providers, LDAP directories, Shared Signals push, CIBA notifications and
back-channel logout, and also for email, the breached-password check, the
telemetry collector and PostgreSQL. The `[outbound]` section says how. It is
read when the process starts, on every instance; it is not a setting, so no
API can show or change it, and no administrator of a realm or an
organization can widen it.

| Key | Default | Meaning |
|---|---|---|
| `trusted_ca_paths` | `[]` | PEM files, or directories searched with their subdirectories for `.pem`, `.crt` and `.cer` files, holding certificate authorities trusted **besides** the public Web PKI roots. A relative path is relative to `hekatekey.toml`. A path without a certificate stops the start. PKCS#12 and JKS files are not read. |
| `allowed_private_hosts` | `[]` | Host names (exact, no wildcard), IP addresses and networks in CIDR notation that URLs chosen by other parties may reach although they are not public. |
| `proxy_mappings` | `[]` | `<host pattern>;<proxy URL>` or `<host pattern>;NO_PROXY`, as Keycloak's `spi-connections-http-client-default-proxy-mappings`. The pattern is a regular expression matched against the whole host name, ignoring case; the first match wins, and a host no pattern matches is reached directly. The proxy URL is `http://` or `https://`, with `user:password@` (percent-encoded) when the proxy asks for it. |
| `allow_plaintext_ldap` | `false` | Whether an organization's [LDAP directory](ldap.md) may be reached by `ldap://` without StartTLS. The passwords of the people who sign in, and the bind password, then cross the network in the clear. |

The certificate and the host name are always checked; no key turns that
off. The proxy variables of the environment (`HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY`, `NO_PROXY`) are ignored.

What applies to which connection:

| Connection | `trusted_ca_paths` | `proxy_mappings` | Private addresses |
|---|---|---|---|
| URLs chosen by other parties (those listed first above, but for LDAP) | yes | yes | refused unless in `allowed_private_hosts`; `https` only, no redirects |
| LDAP directories | yes | no | refused unless in `allowed_private_hosts`; `ldaps` or StartTLS only, unless `allow_plaintext_ldap`; no referrals |
| Breached-password check, telemetry collector | yes | yes | allowed: the operator chose the URL |
| SMTP relay of `[smtp]` | yes | no | allowed |
| Mail server of an organization | yes | no | refused unless in `allowed_private_hosts` |
| PostgreSQL | yes, added to the URL's own `sslrootcert`; the URL's `sslmode` decides whether the certificate is checked (`verify-ca`, `verify-full`) | no | allowed |

### Upgrading: the fields that moved here

Six settings were replaced by this section. Their stored values are **not**
carried over: they are ignored, with a warning in the log that names the
key to use, and can still be read in the `hekatekey_settings` table until
the settings are next saved.

| Stored setting, no longer used | Key in `[outbound]` |
|---|---|
| `ssf.push.trustedCertificates`, `logout.backchannel.trustedCertificates`, `ciba.notification.trustedCertificates` | `trusted_ca_paths`: write the PEM certificates to files |
| `ssf.push.allowedPrivateHosts`, `logout.backchannel.allowedPrivateHosts`, `ciba.notification.allowedPrivateHosts` | `allowed_private_hosts` |

**The new keys reach further than the old settings.** A host that was
allowed for one feature, say back-channel logout, is now open to every URL
an organization or a client chooses: identity providers, `jwks_uri`,
`request_uri`, push receivers and the rest. Before you copy a host over,
check that it is safe to be reached by all of them, and prefer one exact
host name to a network. The same goes for a certificate authority: it is
trusted on every connection.

### Private addresses

A direct connection to a URL another party chose resolves the name once,
checks **every** address it gives, and connects to one of the addresses
checked. Loopback, private, link-local and every other special-use address,
IPv4 and IPv6, is refused unless `allowed_private_hosts` has the host name,
the address, or a network that contains it.

Link-local addresses, the metadata addresses of the cloud providers, and
unspecified, multicast and reserved addresses are stricter: only an entry
that is that very address opens them. A host name that resolves to one, or a
network that contains one (`0.0.0.0/0`, `169.254.0.0/16`), does not.

### Through a proxy

With a proxy, it is the proxy that resolves the name and connects, so
Hekatekey cannot check the address that is reached. It refuses what it can
before asking the proxy:

- an IP address in the URL is checked as above;
- a name that resolves on this machine is checked as above;
- a name that does not resolve here goes to the proxy, unless it can only be
  private (a single label, or under `.localhost`, `.local`, `.internal` or
  `.home.arpa`) and `allowed_private_hosts` does not name it.

The rest is up to the proxy: **a proxy that serves Hekatekey should itself
refuse private and metadata destinations.** The proxy's own address needs no
entry in `allowed_private_hosts`, and having one mapped does not let a URL
reach it.

## How settings are stored

- **One global document** (`id = 'global'`) holds every setting below.
- **At most one override document per organization** (`id = 'org:<uuid>'`)
  may override the settings marked *organization* in the tables below. An
  absent field follows the global value. Deleting the organization deletes
  its overrides.
- Every write is validated in full first; all problems are reported in one
  400 response and nothing is stored. Unknown fields are refused (a typo is
  an error, not a silently ignored key).
- Each document has a `version` that increments on every write, plus
  `updatedAt` and `updatedBy` (the operator's user id).
- Every server keeps the parsed settings in memory and re-reads them at most
  every **10 seconds**, and immediately after a write it handled itself. A
  change made through one instance reaches the others within that interval.
- A **stored** document may come from another version of Hekatekey. A field
  this version does not know is ignored, and the log warns once with its
  path (never its value) until the server restarts; the next time that
  document is saved, the field is gone. A field it does know with an
  invalid value is an error, never a silent fallback to defaults: requests
  needing settings answer 500 and `hekatekey serve` refuses to start.

## API

All routes need a signed-in **platform operator** (created by
`hekatekey init`). Owners of organizations are not operators.

| Route | Purpose |
|---|---|
| `GET /admin/settings` | The global settings with every default filled in, plus `version`, `updatedAt`, `updatedBy`. |
| `PUT /admin/settings` | Replace the global document. Omitted fields take their default. |
| `GET /admin/organizations/{id}/settings` | One organization's overrides (`version` 0 when there are none). |
| `PUT /admin/organizations/{id}/settings` | Replace one organization's overrides. |
| `DELETE /admin/organizations/{id}/settings` | Remove them; the organization follows the global settings again. |
| `GET /admin/seal` | Whether this process is sealed, and the seal provider. |
| `POST /admin/unseal` | Unseal this process with `{"passphrase": "..."}`. |

Field names are camelCase JSON. URLs (`publicUrl`, `issuer`) are stored
normalized: trimmed, without a trailing slash.

## Settings reference

### Accounts and sessions

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `publicUrl` | URL or `null` | `null` | global | Absolute `http(s)` URL of the web application people use, without a user name or password. Password-reset and invitation emails link here (`/reset-password?token=…`, `/invite/{token}`); links are never built from request headers. `null`: those emails are not sent (the invitation token is still returned to the inviter, to hand over). Accepting an invitation does not verify the address; a password reset by email does. |
| `signup` | string | `"invite-only"` | global | `open` (anyone may create an account and organization), `first-account-only` (only while no account exists — after `hekatekey init` this means invitation only), `invite-only` (accounts are created only by accepting an invitation). An identity provider on the internet should not let strangers create organizations; opt into `open` deliberately. |
| `mailer` | string | `"log"` | global | `log` writes each email to the log (recipient redacted at `info`, full body only at `debug`); `none` drops them. Neither delivers. With an `[smtp]` section in `hekatekey.toml`, email goes through that relay and this setting is not used; without one, the server warns at start. A host can also plug in a provider through the library (`HekatekeyState::with_mailer`). |
| `secureCookies` | bool | `false` | global | Add `Secure` to the session cookie. Turn on whenever the server is reached over HTTPS. |
| `sessionTtlHours` | integer 1–8760 | `168` | global | Lifetime of a sign-in session. An organization has `sessions.maxSeconds` instead. |
| `sessionIdleTimeoutSeconds` | integer 60–31536000 or `null` | `null` | global | A session unused this long ends. `null`: only its lifetime ends it. An organization has `sessions.idleSeconds`. |
| `userLinkTtlSeconds` | integer 60–86400 | `3600` | **organization** only | How long the link of a password reset asked for on the organization's own pages is good. On the deployment's pages, the shortest among the account's organizations. |
| `adminLinkTtlSeconds` | integer 60–86400 | `3600` | **organization** only | The same for one an administrator sent (`execute-actions-email`, whose `lifespan` wins). |
| `userActionTtlSeconds` | integer 60–3600 | `300` | **organization** only | How long a required action at `/login/action` stays open after the sign-in started. A longer value does not outlive the sign-in (`interactionTtlSeconds`). |
| `loginWithEmailAllowed` | bool | `true` | **organization** only | Whether members may sign in to this organization with their email besides their user name. `false`: the user name only (a member who was never given one keeps signing in with the email, which is then the user name). Only where the organization is known: its realm endpoints and its own clients. Also changed by the realm's Admin API. |
| `registrationEmailAsUsername` | bool | `false` | **organization** only | The realm Admin and Account APIs take the email as the user name: a `username` sent is not used, and a user without an email is refused. The name changes only together with the email of the account itself, so not for an account the organization did not create or shares with another one. |

#### Session lifetimes of an organization

`sessions` in an organization's settings; the realm's Admin API changes the
same values under Keycloak's names. All are seconds, from 1 to 315360000 (ten
years), and what is absent follows the deployment. An idle that neither the
organization nor the deployment sets is 1800 seconds, Keycloak's default, and
the refresh token uses that idle.

| Field | Keycloak | Meaning |
|---|---|---|
| `idleSeconds` | `ssoSessionIdleTimeout` | A session unused this long ends. Absent, when the deployment idle is also absent: 1800 seconds. |
| `maxSeconds` | `ssoSessionMaxLifespan` | A session ends this long after the sign-in. |
| `rememberMe` | `rememberMe` | `true`: the sign-in page asks, and a session not to be remembered ends with the browser window. `false`: all do. Absent: nobody is asked and the cookie stays as long as the session. |
| `rememberMeIdleSeconds`, `rememberMeMaxSeconds` | `ssoSessionIdleTimeoutRememberMe`, `ssoSessionMaxLifespanRememberMe` | Those of a remembered session, when longer. |
| `clientIdleSeconds`, `clientMaxSeconds` | `clientSessionIdleTimeout`, `clientSessionMaxLifespan` | Refresh tokens in a session. `0`: as the session's, which is also what they are when only the session's is set. |
| `offlineIdleSeconds` | `offlineSessionIdleTimeout` | An `offline_access` token unused this long ends. |
| `offlineMaxEnabled`, `offlineMaxSeconds` | `offlineSessionMaxLifespanEnabled`, `offlineSessionMaxLifespan` | Its lifetime. `false`: none, which here is ten years. |
| `clientOfflineIdleSeconds`, `clientOfflineMaxSeconds` | `clientOfflineSessionIdleTimeout`, `clientOfflineSessionMaxLifespan` | Those of one client's offline access, within the above. |

The deployment's refresh tokens have `tokens.refreshIdleTimeoutSeconds` and
`tokens.refreshAbsoluteLifetimeSeconds`, offline or not. A client can have
lifetimes of its own: `lifetimes` in its policy (`accessTokenSeconds`,
`sessionIdleSeconds`, `sessionMaxSeconds`, `offlineSessionIdleSeconds`,
`offlineSessionMaxSeconds`), or Keycloak's `access.token.lifespan` and
`client.session.*` attributes, where `-1` or `0` sets none and an
`access.token.lifespan` of `-1` is the longest the deployment gives. Its session
limits cannot be set above its realm's; its access tokens may last longer than
its realm's, never longer than the deployment's. No access token nor online
refresh token outlives its session.

Using a session is stored at most every 5 minutes or tenth of its idle limit,
whichever is shorter, so one can end that much before the limit. A shorter limit
holds at once for sessions and refresh tokens that are already running, and a
session that was to be remembered ends when its organization stops allowing it.
A longer one is for the next sign-in.

A session that runs out tells no client: that is no logout. Signing out of it, or
signing in again in its place, still reaches the clients it signed the user in to.

A session that enters another organization counts that organization's lifetime
from when the person signed in: once it is over, they sign in again. A sign-in
through an identity provider counts from here, however long ago the person signed
in there.

Over the Admin API a value equal to the deployment's is not stored as the
organization's own (a representation read and written back would otherwise fix
all of them), so it follows the deployment when that changes. Set it here to fix
it.

A sign-in that names no organization (`POST /auth/login`, passkeys, a client
of every organization outside a realm) takes the email only: user names belong
to one organization. An account without an email signs in only where its
organization is known.

### Brute-force protection

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `lockout.maxFailures` | integer 1–100 | `5` | global | Failed sign-ins (password or second factor) within the window that lock the account. A locked account answers exactly like a wrong password. |
| `lockout.windowSeconds` | integer 60–86400 | `1800` | global | How far back failures are counted. |
| `lockout.lockSeconds` | integer 60–86400 | `900` | global | How long a lock lasts. |
| `rateLimit.maxRequests` | integer 1–100000 | `30` | global | Requests per client address per window on each sign-in endpoint (sign-up, login, MFA verification, password change and reset, unseal), and, for the password grant, per user name of each confidential client or per address of a public one. Over the limit: 429 with `Retry-After`. If the limiter's storage fails, requests are refused (503), never let through. |
| `rateLimit.windowSeconds` | integer 1–86400 | `300` | global | The window. The same limit applies to `POST /auth/password/forgot`. One reset link is good for 10 tries. |
| `passwordGrantRateLimit.maxRequests` / `.windowSeconds` | integers 1–1000000 / 1–86400 | `600` / `60` | global | Password grants of one confidential client per window, whoever they are for. Over it, or over `rateLimit` for one user name: 429 `temporarily_unavailable` with `Retry-After`. |
| `trustedProxies` | list of CIDR / addresses | `[]` | global | This deployment's own reverse proxies. Empty: the TCP peer address is always the client. When the peer is in this list, `X-Forwarded-For` is read from the right, skipping trusted hops; the first untrusted entry is the client. Never list networks untrusted parties can connect from. |

An organization can have its own rule: `bruteForce` in its settings, set with
the realm's Admin API or by a platform operator. Failures at
the organization are then counted apart, under its rule, and lock the account
there only. The organization's administrators see and clear that count. An
account of several organizations is also under `lockout`, counted over all of
them, and a sign-in needs both to allow it; one of a single organization is
under that organization's rule only. A sign-in that names no organization is
checked at the one it lands in. Rate limiting is global.

Requests for the same account are checked one after the other within a server
process, so `failureFactor` is exact there; with several, each of the others
may check one more password at the same time.

| `bruteForce` field | Keycloak | Default | Meaning |
|---|---|---|---|
| `protected` | `bruteForceProtected` | `true` | `false`: failures are not counted. |
| `failureFactor` | same | `30` | Failures that start a lock. |
| `strategy` | `bruteForceStrategy` | `MULTIPLE` | `MULTIPLE`: the wait grows each time the failures reach a multiple of `failureFactor`. `LINEAR`: at each failure from there on. |
| `waitIncrementSeconds` | same | `60` | How much it grows by. |
| `maxFailureWaitSeconds` | same | `900` | The longest wait. |
| `maxDeltaTimeSeconds` | same | `43200` | Without failures for this long, they are forgotten. |
| `quickLoginCheckMilliseconds`, `minimumQuickLoginWaitSeconds` | `quickLoginCheckMilliSeconds`, `minimumQuickLoginWaitSeconds` | `1000`, `60` | Two failures closer than the first lock the account for the second. `0`: not checked. |
| `permanentLockout`, `maxTemporaryLockouts` | same | `false`, `0` | Lock for good, after so many temporary locks. An administrator ends it (`attack-detection`); a new password does not. |
| `maxSecondaryAuthFailures` | same | `0` | Wrong second factors that lock for good. `0`: they count as any failure. |

### One-time codes

An organization decides how the codes of its authenticator apps are:
`otpPolicy` in its settings, set with the realm's Admin API or by a platform
operator. A device keeps the type, algorithm, digits, period and counter it was
added with, wherever its user signs in; the window and the reuse of codes are
those of the organization the user signs in to, each time. While that is not
known yet, they are the strictest of the user's organizations.

| `otpPolicy` field | Keycloak | Default | Meaning |
|---|---|---|---|
| `type` | `otpPolicyType` | `totp` | `totp`: codes by time. `hotp`: codes by counter. |
| `algorithm` | `otpPolicyAlgorithm` | `HmacSHA1` | `HmacSHA1`, `HmacSHA256` or `HmacSHA512`. Many apps know only the first. |
| `digits` | `otpPolicyDigits` | `6` | `6` or `8`. |
| `period` | `otpPolicyPeriod` | `30` | Seconds a `totp` code lasts, 1 to 120. |
| `initialCounter` | `otpPolicyInitialCounter` | `0` | The first counter of a `hotp` device. |
| `lookAheadWindow` | `otpPolicyLookAheadWindow` | `1` | How many codes around the expected one are right (before and after for `totp`, after for `hotp`), 0 to 50. |
| `codeReusable` | `otpPolicyCodeReusable`, or the attribute `realmReusableOtpCode` | `false` | `true`: a `totp` code may be used again while it lasts. A `hotp` code never is. |

### Password policy

Applied when a password is set: sign-up, change, reset, SCIM and the Admin
APIs. Imported hashes are kept as they are.

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `passwordPolicy.minLength` | integer 8–128 | `8` | global | Minimum length, in characters. |
| `passwordPolicy.minLengthWithoutMfa` | integer 8–128 or `null` | `null` | global | A stricter minimum for accounts without a second factor (NIST SP 800-63B-4 asks for 15). `null`: `minLength` for everyone. |
| `passwordPolicy.maxLength` | integer 64–1024 | `128` | global | Maximum length, in characters. |
| `passwordPolicy.blockCommonPasswords` | boolean | `true` | global | Refuse passwords of the built-in list of common breached ones. |
| `passwordPolicy.hibpCheckEnabled` | boolean | `false` | global | Also ask the Have I Been Pwned range API, which sees only the first five characters of the password's SHA-1. |

An organization adds rules with `passwordPolicy` in its settings, Keycloak's
policy string (`length(12) and digits(1) and notUsername`), set with the
realm's Admin API or by a platform operator. The deployment's policy always
applies, then the rules of every organization the account belongs to. Someone
signing up with a new organization has the deployment's only.

| Rule | Meaning |
|---|---|
| `length(n)`, `maxLength(n)` | Number of characters. |
| `digits(n)`, `lowerCase(n)`, `upperCase(n)`, `specialChars(n)` | At least so many of each. |
| `notUsername`, `notContainsUsername`, `notEmail` | Compared without regard to case. |
| `regexPattern(p)` | The whole password matches. No look-around or back-references. |
| `passwordHistory(n)` | Not the current password nor the ones before it, `n` in all, up to 24. |
| `passwordAge(days)` | Not a password set in the last days, up to 24 of them. |
| `forceExpiredPasswordChange(days)` | An older password is changed before it starts a session, on the hosted page, by someone who used it less than `maxAuthAge` ago; otherwise they sign in again first. Where there is no page (`POST /auth/login`, the password grant, the approval inbox) the answer is a refusal. Open sessions and their refresh tokens go on, until an application asks for authorization again; `POST /auth/token`, which opens new tokens for such a session, answers 403 until the password is changed. A sign-in through an identity provider or with a passkey is not affected. |
| `maxAuthAge(seconds)` | How recent the sign-in must be to change the password on the hosted page. `300` if not said. |
| `passwordBlacklist(file)` | The built-in list of common passwords. The file is not read. |
| `hashAlgorithm`, `hashIterations`, `recoveryCodesWarningThreshold` | Accepted, without effect. |

Earlier passwords are kept, hashed, only while a rule looks back at them.

Rules no password can meet together with the deployment's policy or with
another organization that has members in common are stored, and reported in the
`Hekatekey-Without-Effect` header and the log.

### Pages of an organization

`securityHeaders` in the organization settings replaces headers of the
organization's hosted pages. It is Keycloak's `browserSecurityHeaders`, which
the Admin API reads and writes; there, a header left out stays as it is. In
the settings, a header left out is the deployment's. An empty one is not sent.

| Field | Header | Deployment's |
|---|---|---|
| `xFrameOptions` | `X-Frame-Options`: `DENY` or `SAMEORIGIN` | `DENY` |
| `contentSecurityPolicy` | `Content-Security-Policy` | `frame-ancestors 'none'` |
| `contentSecurityPolicyReportOnly` | `Content-Security-Policy-Report-Only` | not sent |
| `xContentTypeOptions` | `X-Content-Type-Options` | `nosniff` |
| `xRobotsTag` | `X-Robots-Tag` | not sent |
| `strictTransportSecurity` | `Strict-Transport-Security` | not sent |
| `referrerPolicy` | `Referrer-Policy` | `no-referrer` |

`contentSecurityPolicy` decides with `frame-ancestors` who may put a page in a
frame. Its other directives are sent as a second policy next to the page's own
(`default-src 'self'; script-src 'none'; …`), so they can forbid more, never
allow more. They do not stop a page's own script or frames: the pages that
answer an application with a form or sign out of applications in frames get
these added to the policy. To let another origin frame the sign-in page, name
it in `frame-ancestors` and empty `xFrameOptions`. `xFrameOptions` alone lets
nobody in, because browsers follow `frame-ancestors`; the
`Hekatekey-Without-Effect` header then names it.

`xContentTypeOptions`, `xRobotsTag`, `strictTransportSecurity` and
`referrerPolicy` are also on every other answer under the organization's
`/realms/{slug}`. The console and the SAML pages that post by themselves keep
their own headers.

`languages` in the organization settings (Keycloak's
`internationalizationEnabled`, `supportedLocales`, `defaultLocale`) says which
languages the pages under `/realms/{slug}` come in:

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false`: English only. |
| `supported` | `["en", "pt-BR"]` | Language tags. The pages are written in English and Portuguese; other tags are kept without effect. |
| `default` | none | For a browser that asks for none of them; without it, English. |

Outside the realm's URLs a page follows the browser. Emails are in English.

### Mail of an organization

An organization can send as itself, through its own mail server: its realm's
`smtpServer`, written by a platform operator at `PUT /admin/realms/{slug}`.
Invitations, password reset links and approval requests then go through it;
without one, through the deployment's (`[smtp]` or `mailer`).

| Member | Meaning |
|---|---|
| `host`, `port` | The server. Without `port`: 465 with `ssl`, else 25. |
| `ssl`, `starttls` | TLS from the first byte, or required before anything is sent. Neither: in clear. |
| `auth`, `user`, `password` | Sign in with a user name and a password. Without `auth: true` the other two are not kept. |
| `from`, `fromDisplayName` | The sender (`from` is required). |
| `replyTo`, `replyToDisplayName` | Where answers go. |
| `envelopeFrom` | The return path, when it is not `from`; `<>` for none. |
| `timeout` | Milliseconds, 1 to 60000 (default 30000), for the whole send: finding the server, connecting, and its answer to the message. |

- The password is sealed (see [Sealing](#sealing)) and reads as `**********`.
  Written back, that keeps it, unless `host`, `port`, `user`, `ssl` or
  `starttls` changes: then the password has to be written again.
- Other members (`authType: token`, `connectionTimeout`, …) are refused or
  named in the `Hekatekey-Without-Effect` header.
- The server is reached like any URL other parties choose: a private address
  has to be in `allowed_private_hosts`. A server that cannot be used is an
  error in the log; the mail is not sent through the deployment's instead.
- A password reset link opens the account in every organization it belongs to.
  For an account of several organizations, or of a platform operator, it goes
  through the deployment's server, never through one of theirs.
- `execute-actions-email` with `UPDATE_PASSWORD` also gives a first password, to
  a user of this organization alone who has no other way in: no passkey, no
  identity provider, no directory. Never to a platform operator. That is asked
  again when the link is used. "Forgot password" gives none.
- An account gets up to three password reset emails an hour. One the mail server
  did not take counts too, unless the server could not even be looked for: a
  forbidden address, a name that does not resolve.
- A new password is written to the audit log as the change
  `smtpServer.password`, without its value.

### Upgrading: the mail server, headers and languages of a realm

Before migration `0023_realm_mail` a realm kept its `smtpServer`,
`browserSecurityHeaders`, `internationalizationEnabled`, `supportedLocales`
and `defaultLocale` without acting on them. The migration settles what is
there, with a warning in the log for each realm:

- **`smtpServer` is forgotten**, because until then every administrator of the
  realm could write it. A platform operator writes it again. If it had a
  password, change that password at the mail server too: it was stored in clear,
  and backups of the database still have it.
- **`browserSecurityHeaders` is forgotten** for the same reason. The warning
  has the values, for a platform operator to write again those that are wanted.
- **Languages take effect**: they become `languages` in the organization's
  settings, unless it has these already. The warning has the values. What a
  write would refuse is left out, and named with the reason.
- `internationalizationEnabled: false` alone is not carried over: a realm that
  was read and written back had it without anyone asking for it.

### When a sign-in is asked for once more

Some events end what the account's sign-ins proved: a changed password, a
second factor added or removed, a passkey removed, new backup codes, signing
out of the other devices. The browser it was done in stays signed in, and its
applications go on. Before that session can lead to another one, its user signs
in once more: to switch to or create an organization, accept an invitation, or
approve a device or a decoupled request (CIBA). The same before it changes how
the account signs in: a password, an authenticator or a passkey from the page an
application opens (`kc_action`), a passkey, or the email of the account. An
authenticator that was being added when it happened is added again.

- On the hosted pages the sign-in page appears, and what was asked for is there
  after it. A change made in the middle of a sign-in does not interrupt it.
- The page of a `kc_action` also wants a sign-in of the last five minutes when it
  opens; how long the user then takes at it does not matter.
- The JSON routes answer 403 with `"code": "sign_in_again"`, always the same.
  The request is accepted after a new sign-in; an invitation stays open. A
  session older than the other organization allows gets the same answer, and one
  that is not recent enough to change passkeys.

### Upgrading: sign-ins in progress

Stop every instance of the earlier version before migration `0029_sign_ins`:
beside the new one, it writes sessions and second factor challenges without
what a sign-in now has to prove. The migration forgets the challenges that wait
for a code and the reset links that are open, so whoever is at one of these
starts again. Sessions go on.

### Passkeys (WebAuthn)

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `webauthn.rpId` | domain or `null` | `null` (→ host of `issuer` or `publicUrl`) | global | The Relying Party ID passkeys are bound to. Changing it makes the existing ones unusable. |
| `webauthn.rpName` | string, 1–120 chars | `"Hekatekey"` | global | The name authenticators show. |
| `webauthn.allowedOrigins` | list of origins | `[]` | global | Origins accepted besides those of `issuer` and `publicUrl`. |
| `webauthn.challengeTtlSeconds` | integer 30–600 | `300` | global | How long a registration or sign-in ceremony may take. |
| `webauthn.requireUserVerification` | boolean | `false` | global | Require a biometric or PIN check by the authenticator. |

### Keycloak Admin API

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `keycloakAdmin.passwordGrant` | boolean | `false` | global | Accept the password grant at the `master` realm with `client_id=admin-cli`, for platform operators only: how Keycloak's admin tools sign in. OAuth 2.1 removes that grant. |

### Multi-factor authentication

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `mfa.challengeTtlSeconds` | integer 30–1800 | `300` | global, **organization** (`mfaChallengeTtlSeconds`) | How long a sign-in waits for its second factor. |
| `mfa.totpIssuer` | string, 1–64 chars, no `:` | `"Hekatekey"` | global | The name authenticator apps show above the account. |

### Tokens and signing keys

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `issuer` | URL or `null` | `null` (→ `publicUrl`) | global | `iss` of every token and the base of every URL in the metadata document: the absolute URL this server's API is reached at, including any path prefix. It must be `https` (plain `http` only on a loopback host, for development) and have no user name, password, query or fragment: every endpoint URL the metadata publishes is built from it (RFC 8414 §2, RFC 7009 §2). The same applies to `publicUrl` when it stands in for a missing `issuer`. With neither `issuer` nor `publicUrl` the token routes answer 404. When it has a path (`https://id.example.com/tenant`), the RFC 8414 metadata is also served at `/.well-known/oauth-authorization-server/tenant`. |
| `tokens.audience` | string or `null` | `null` (→ issuer) | global | `aud` of every access token. |
| `tokens.accessTokenTtlSeconds` | integer 60–3600 | `600` | global, **organization** (`accessTokenTtlSeconds`) | Access-token lifetime. An organization may shorten it, never lengthen it: a longer override is capped at the global value, because signing keys are retired on the global lifetime's schedule. |
| `tokens.refreshIdleTimeoutSeconds` | integer 300–31536000 | `1209600` (14 days) | global, **organization** (`sessions`) | A refresh token unused this long expires. |
| `tokens.refreshAbsoluteLifetimeSeconds` | integer ≥ idle timeout, ≤ 31536000 | `2592000` (30 days) | global, **organization** (`sessions`) | Hard limit of a refresh-token family; never past the session it came from. |
| `tokens.signingAlgorithm` | string | `"ML-DSA-65"` | global, **organization** (`signingAlgorithm`) | `ML-DSA-65`, `ML-DSA-87`, `ES256`, `RS256` or `PS256`: the algorithm access tokens are signed with. A key for each always exists and is published in the JWKS (the organization's active key is listed first). On an organization, setting `signingAlgorithm` also sets its default for signed responses unless `responseSigningAlgorithm` is set; through the Keycloak Admin API it is exposed as the realm's `defaultSignatureAlgorithm`. |
| `tokens.responseSigningAlgorithm` | string | `"ML-DSA-65"` | global, **organization** (`responseSigningAlgorithm`) | Same values: the algorithm of ID tokens, JARM responses, back-channel logout tokens and JWT introspection responses for a client that registered none, and what a newly registered client gets as `id_token_signed_response_alg`. On an organization, omitting it follows the organization's `signingAlgorithm` when set, otherwise the global value. A client whose library cannot verify ML-DSA registers `ES256`, `PS256` or `RS256` (OpenID Connect Registration and RFC 9701 name RS256 as the default; HekateKey deliberately does not). FAPI 2.0 clients always get PS256 or ES256. |
| `tokens.pqcOnly` | boolean | `false` | global | **Strict PQC-Only mode.** When `true`, discovery advertises only `ML-DSA-65` and `ML-DSA-87` for token and response signing, client registrations requesting classical algorithms (`ES256`/`PS256`/`RS256`) are refused (`400`), and `tokens.signingAlgorithm` / `tokens.responseSigningAlgorithm` must be post-quantum. Combine with `hekatekey serve --tls-pqc-only` to also require `X25519MLKEM768` on TLS 1.3 connections. |
| `tokens.keyRetireGraceSeconds` | integer 0–86400 | `90` | global | How much longer than the access-token lifetime a rotated-out key stays in the JWKS. A safe floor (lifetime + key cache + clock leeway) always applies. A rotation publishes the new key before it signs: see [Rotating signing keys](#rotating-signing-keys). |
| `tokens.clockLeewaySeconds` | integer 0–300 | `30` | global | Clock-skew tolerance on `exp`/`nbf`/`iat`. |
| `tokens.keyAdminOrg` | UUID or `null` | `null` | global | Owners of this organization may list and rotate signing keys, the SAML ones included, besides platform operators; neither through an identity provider's sign-in. |
| `tokens.resources` | — | — | — | Removed: resources live in the resource registry (see [Resources](#resources-rfc-8707)). A stored list is moved into the registry as global entries when the server migrates its schema; a settings document naming it is refused. |

### Rotating signing keys

`POST /auth/signing-keys/rotate` replaces the key of every algorithm, in two
steps:

1. The new keys are published in `/.well-known/jwks.json` with the state
   `next`. They sign nothing yet: other instances keep the key set they loaded
   for up to 60 seconds and clients for up to 300, and a client must not meet a
   token whose `kid` it cannot find.
2. At `activateAfter` (those times plus `tokens.clockLeewaySeconds`) a
   background task of `hekatekey serve` makes them `active`. The previous keys
   become `retiring`: they sign nothing, and stay published until every token
   they signed has expired.

Another rotation before `activateAfter` changes nothing. If no instance is
running at that time, the previous keys keep signing until one is.

For keys that must stop signing now, use
`POST /auth/signing-keys/rotate?immediate=true`. Clients that cached the key
set refuse new tokens until they fetch it again. While 10 replaced keys of one
algorithm still verify tokens, the answer is `409`. Both forms share the
per-address sign-in rate limit, and a concurrent rotation request answers
`429` while another rotation is under way.

Upgrade every instance before the first rotation: earlier versions do not know
the state `next` and fail to load a key set that has one.

### Rolling over the SAML signing key

SAML responses are signed with an RSA key of their own, made on first use and
the same for every organization, realm and instance.
`POST /auth/signing-keys/rotate` does not touch it: Service Providers keep the
certificate, or the metadata they read, for days, and only an operator can know
when all of them have a new one. The certificate is valid for ten years and is
stored as it was made, so it never changes by itself.

A deployment that signed SAML responses before it had this key signed them with
its RS256 token key. Its certificate changes once, with the upgrade: give every
Service Provider the new one, from the metadata.

The same administrators as for the token keys replace it in three steps:

1. `POST /auth/saml-signing-keys/prepare` makes the next key. The identity
   provider metadata (`/saml/{org}/idp/metadata` and
   `/realms/{realm}/protocol/saml/descriptor`) now has two signing
   `KeyDescriptor`s, the current one first; the next key signs nothing. The
   answer has its `kid` and `certificatePem`, for the Service Providers that
   take a certificate by hand.
2. `POST /auth/saml-signing-keys/{kid}/activate`, once every Service Provider
   trusts the new certificate. All instances sign with it from that moment, and
   one that does not trust it refuses sign-ins. The previous key is `retiring`:
   its private half is destroyed, so there is no way back to it, and its
   certificate stays in the metadata.
3. `POST /auth/saml-signing-keys/{kid}/retire` with the previous `kid` takes
   that certificate out of the metadata.

`GET /auth/saml-signing-keys` lists every key and its state. A repeated request
changes nothing. A key that was not prepared cannot be activated and the key
that signs cannot be retired (`409`); a prepared key that is not wanted can.
Each change is an audit event of the administrator's organization:
`saml_signing_key_prepared`, `saml_signing_key_activated` and
`saml_signing_key_retired`. For a key that must stop signing now, take the three
steps in a row; Service Providers refuse sign-ins until they have the new
certificate.

A realm imported from Keycloak with `--unseal-passphrase-file` has a key of its
own, and the steps above do not change what it signs with. Its metadata has the
certificate of that key first and the deployment's after it. When every Service
Provider of the organization trusts the deployment's certificate, an owner or
administrator gives the imported key up with
`DELETE /organizations/current/saml/signing-key`; `GET` shows its certificate.

A Service Provider may say how its users sign in (`RequestedAuthnContext`). Two
factors are asked for with `https://refeds.org/profile/mfa`,
`http://schemas.microsoft.com/claims/multipleauthn` or `urn:hekatekey:acr:2fa`;
one with the SAML classes `Password`, `PasswordProtectedTransport` and
`unspecified` or `urn:hekatekey:acr:1fa`. The first class listed that is one of
these decides, and the assertion names it. When there is none, or the user
cannot sign in that way, the answer is `NoAuthnContext`.

In the other direction, a SAML identity provider of an organization
(`/organizations/current/saml/providers`) has a list of certificates,
`x509CertsPem`, at most ten, and a response signed by any of them is accepted.
Importing `metadataXml` keeps every certificate marked for signing or not marked
at all, and is read once.

With `metadataUrl` in its place, the server reads the metadata itself, over
HTTPS and under the rules of [outbound connections](#private-addresses), and
again when the document's `cacheDuration` says so (between five minutes and a
day; an hour without it), and in any case five minutes before its
`validUntil`. Being served by that address does not make a new
certificate or a new sign-on URL trusted: either is taken only from a document
signed by a certificate the provider already uses, or by
`metadataCertificatePem` when there is one. Any other change is left out and
recorded as `saml_metadata_refused`. Once a document was signed that way, an
unsigned one is not taken at all, not even its `validUntil`; one signed only in
part says what is in that part, whatever surrounds it. After checking it, an
administrator takes it with `POST /organizations/current/saml/providers/{id}/metadata`. Once the
document's `validUntil` has passed and no newer one could be read, nobody signs
in through the provider.

Register this server at the provider with the document at
`/saml/{organization}/metadata?alias={alias}`. The organization can be named by
its id or its slug in any of these URLs, but the entity id and the assertion
consumer URL in the metadata and in requests always have the id,
`/saml/{id}/metadata` and `/saml/{id}/{alias}/acs`, so that they stay the same
when the slug changes. A provider that knew the organization by its slug must be
given the new names.

When the application asks for a new sign-in (`prompt=login`, `max_age`, a
service provider's `ForceAuthn`), the request to the provider has `ForceAuthn`,
and an answer with an older `AuthnInstant` is refused. `auth_time` is that
`AuthnInstant`; an assertion without one is refused. The session here lasts from
now on, however old the sign-in at the provider is. The provider's `NameID` is
taken as an email only when its format is `emailAddress`. An account that is
locked here does not come in through the provider, whether the provider speaks
SAML or OpenID Connect. Where a sign-in through a provider stops at a page
first, such as a required action, only a permanent lock ends it there: a
temporary one comes from guesses at a password that this sign-in does not use.
A sign-in with a password is ended by either.

An alias is one provider's, OpenID Connect or SAML. Where an earlier version
allowed the same alias for both, the upgrade warns in the log, and the sign-in
page answers `409` for it until one is disabled or deleted.

What the provider may do beyond that is off until turned on:

| Field | Meaning |
|---|---|
| `linkByEmail` | Sign in to the member who has the email the provider asserts. SAML does not say whether an email was verified. A platform operator's account is never linked by email. |
| `allowIdpInitiated` | Accept a response to no request of this server, as from an application portal. Without it, a response is accepted only in the browser that started the sign-in. |
| `principalType` | What tells the provider's users apart: the `subject`'s `NameID`, or the `attribute` or `friendly_attribute` whose `Name` or `FriendlyName` is `principalAttribute`. With a transient `nameIdFormat` it is one of the last two. The attribute must be one that never changes, that no two users share and that they cannot edit; an assertion without it, with a blank or very long one or with several values, is refused. A change unlinks every account of the provider, as a new entity id does: each is linked again at its next sign-in, by the rules for a new user. |
| `groupMappings` | Pairs of `value`, a group the provider names, and `groupId`, a group here. Each sign-in puts the user in the mapped groups that are asserted and takes them out of the others. No other group is touched or made, and a group with a role that administers the realm cannot be mapped. |

### Identity providers

An owner or administrator of an organization adds OpenID Connect and OAuth 2.0
providers at `/organizations/current/identity-providers`, or through the
Keycloak Admin API (`/admin/realms/{realm}/identity-provider/instances`).
`providerPreset` says which, and fills in the endpoints and scopes:

| `providerPreset` | Keycloak's `providerId` | An email counts as verified when |
|---|---|---|
| `google`, `linkedin`, `apple`, `govbr`, `slack`, `generic_oidc` | `google`, `linkedin-openid-connect`, none, `govbr`, `slack`, `oidc` | the ID token has `email_verified` |
| `microsoft` | `microsoft` | the ID token has `xms_edov`, an optional claim to add to the application there |
| `github` | `github` | the account's list of emails marks it verified, on github.com |
| `gitlab` | `gitlab` | the account has a `confirmed_at`, on gitlab.com |
| `bitbucket` | `bitbucket` | the account's list of emails marks it confirmed |
| `x` | `twitter` | X sends it (`confirmed_email`) |
| `discord` | `discord` | the profile has `verified: true` |
| `paypal` | `paypal` | the profile has `email_verified` |
| `facebook`, `amazon`, `mercadolivre` | `facebook`, `amazon`, `mercadolivre` | never |
| `openshift`, `stack_overflow`, `tiktok` | `openshift-v4`, `stackoverflow`, `tiktok` | they send no email |
| `generic_oauth2` | `oauth2` | the profile has `email_verified`, unless `claims.email` names another claim |

A GitHub Enterprise Server or a GitLab of one's own may not confirm emails at
all, so theirs count as verified only with the setting `confirmsEmails`.

A Microsoft user is known by the `tid` and `oid` of the ID token, the same for
every application, and is refused without them. A link that an earlier version
made by `sub` is rewritten the next time its user signs in, or removed when the
user has one by the new name, with an audit event (`broker_identity_renamed`)
either way. Work and school and
personal accounts follow the same rules; a personal account has not been tried
with the real service.

Only a verified email links to an account that exists, and only with
`linkByVerifiedEmail`. Someone who comes without an email from Facebook, X,
OpenShift, Stack Overflow or TikTok gets an account of this organization alone,
known by the user name there, or by `{alias}.{id}` when that is taken.

X here is OAuth 2.0: the consumer key and secret that Keycloak's `twitter` used
do not work, and the application needs an OAuth 2.0 client id and secret. Its
address of return, as for all of them, is `/auth/broker/{org}/{alias}/callback`
or `/realms/{realm}/broker/{alias}/endpoint`, whichever the sign-in started at.

`settings` has the rest. A setting that means nothing to the provider is
refused, and so is a name this server does not know. In the Admin API only an
owner or admin adds a provider that links by email, changes who answers for a
provider's users, asks it for more (`defaultScope`, `offlineAccess`) or gives
its tokens to more: it may sign them in. `realm-admin` adds one that does not
link by email; `manage-identity-providers` alone does the rest. That API refuses an
unknown `config` name that sounds like a restriction (a domain, a tenant, a
filter) and names the others in the `Hekatekey-Without-Effect` header.

| Setting | Meaning |
|---|---|
| `clientAuth` | How this server authenticates at the token endpoint: `client_secret_post` (the default; `client_secret_basic` for X and Gov.br), `client_secret_basic`, `client_secret_basic_unencoded` or `client_secret_jwt`. `private_key_jwt` is refused: it needs a key of the organization's own, which there is not yet. |
| `clientAssertionAlg`, `clientAssertionAudience` | For `client_secret_jwt` only: the algorithm (`HS256` by default) and the `aud` (the token endpoint by default). |
| `teamId`, `keyId` | Apple. With them `clientSecret` is the key's `.p8` file, and each request carries a secret signed with it that lasts a minute. Without them it is the JWT itself, which somebody has to renew. |
| `tenantId` | Microsoft: a directory's id or domain, `common` (the default), `organizations` or `consumers`. A token's issuer must be the directory it says it is from, and that directory one the tenant allows. |
| `hostedDomain` | Google: Workspace domains, comma-separated, or `*` for any. Everybody else is refused. |
| `offlineAccess` | Google: ask for a refresh token. |
| `claims` | `generic_oauth2`: the claim, or path (`profile.email`), with the `subject`, `username`, `name`, `givenName`, `familyName` and `email`. |
| `claimFilter` | `{"name", "value"}`: only users who have the claim, with a value that the regular expression matches whole. |
| `baseUrl`, `apiUrl` | The address of a GitHub Enterprise Server, a GitLab or an OpenShift; `apiUrl` is GitHub's, `{baseUrl}/api/v3` unless given. |
| `confirmsEmails` | GitHub Enterprise Server and a GitLab of one's own: the installation confirms the emails of its accounts. |
| `sandbox` | PayPal (sandbox) and Gov.br (staging `https://sso.staging.acesso.gov.br/`, which is also selected when `issuerUrl` names the staging issuer). |
| `requestKey` | Stack Overflow, which requires it. |
| `profileFields` | Facebook: more fields to ask for. |
| `storeTokens` | Keep the tokens the provider issues, sealed under the root key. |
| `grantReadToken` | Give the users this provider creates the role that reads them. |
| `tokenReaders` | The `clientId`s of the applications that may read them; none by default. A name stays here when its client is deleted, and a client made with it later is a reader too: take it out. |
| `shareRefreshToken` | Give those applications the refresh token too. |
| `defaultProvider` | A sign-in goes straight to this provider, at most one of the organization's. Whoever comes back without having signed in gets the page, and so does a request with an empty `kc_idp_hint`. |
| `hideOnLogin` | Leave it out of the sign-in page. `kc_idp_hint` still names it. |

The client secret must be entered again when the kind of provider, the token
endpoint, the client id or the way of authenticating changes.

When the server that says who the users are changes, their links are removed,
and do not come back with the old configuration: each user is linked, or
created, as at a first sign-in. The audit event of the change
(`identity_provider_updated`) says how many went, in `linksDropped`. A slash at
the end of the issuer makes no other server: with `discover` the issuer stays
as the provider's document writes it, and without it as given, which must be
the one in its tokens. A sign-in under way during a change may be told to start
again.

With `storeTokens`, an application reads what the provider issued for its user at
`GET /realms/{realm}/broker/{alias}/token`, with an access token that has the
role `read-token` of the client `broker`, issued to one of the `tokenReaders`.
The refresh token is left out unless `shareRefreshToken` is on, and each read is
in the audit log. An access token about to end is refreshed first, once however
many ask; when that fails, the next try is ten seconds later. Turning the setting off deletes them, and so does a new token
endpoint or client id.

When the user cancels at the provider or it fails, the browser returns to the
sign-in page with a message. Signing out here does not sign out there.

#### New and recent sign-ins

`auth_time` of a user who came in through one of these providers is the one in
the provider's ID token, or the time of the sign-in here when it does not say.

When the application asks for a new sign-in (`prompt=login`, `max_age=0`, an
action of the user's such as a new password) or a recent one (`max_age`), the
provider must say when it was. The answer is refused when `auth_time` is
missing, or earlier than what was asked: than the moment the user was sent to
the provider for a new sign-in, or than `max_age` ago. One minute of difference
between the clocks is accepted.

| `providerPreset` | A new or recent sign-in |
|---|---|
| `generic_oidc`, `govbr` | Asked with `prompt=login` and `max_age=0`, or with the application's `max_age`. A provider that is sent a `max_age` must return `auth_time` (OpenID Connect Core, section 2). |
| `microsoft` | Asked the same way. Add `auth_time` to the ID token in the app registration, where it is an [optional claim](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference). |
| `google` | Asked for `auth_time` with the `claims` parameter. Google returns it only to an app that is in production and verified, with [session age claims](https://developers.google.com/identity/siwg/security-bundle) turned on. Nothing asks Google for a new sign-in: with a Google session already open, `prompt=login` is refused, and `max_age` is accepted while that session is recent enough. |
| `apple`, `slack` | Accepted when the ID token has a recent enough `auth_time`. Neither documents a way to ask for a new sign-in. |
| `linkedin`, `github`, `gitlab`, `bitbucket`, `x`, `paypal`, `facebook`, `openshift`, `stack_overflow`, `amazon`, `tiktok`, `discord`, `mercadolivre`, `generic_oauth2` | Not available: LinkedIn's ID token does not say when the user signed in, and the others are OAuth 2.0, which has no way to. The user is not sent there and gets an error; as `defaultProvider` it is passed over and the sign-in page opens. |

### DPoP (sender-constrained tokens)

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `dpop.signingAlgValues` | list | every asymmetric algorithm: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `EdDSA`, `ML-DSA-65`, `ML-DSA-87` | global | Algorithms accepted on DPoP proofs (RFC 9449); advertised as `dpop_signing_alg_values_supported`. Asymmetric only — `none` and HMAC are not accepted values. (Client assertions, including agents', follow the client's registration; see the OAuth client settings.) |
| `dpop.requireNonce` | bool | `false` | global | Require a server-provided nonce in every DPoP proof at the token endpoint. A proof without one (or with a stale one) is answered `400 use_dpop_nonce` with the nonce to use in `DPoP-Nonce`; every token-endpoint response carries a fresh one while this is on. Nonces are derived from the root key, so every unsealed instance accepts every other's. |
| `dpop.nonceRotationSeconds` | integer 10–3600 | `120` | global | How often the nonce changes; a nonce is accepted for one to two periods. |
| `dpop.proofMaxAgeSeconds` | integer 5–300 | `60` | global | How old a proof's `iat` may be. A proof is also single-use: its `jti` is remembered (in `hekatekey_seen_jtis`) for that long. |

A request to `POST /oauth/token` or `POST /auth/token` with a valid `DPoP`
proof gets a DPoP-bound access token (`token_type: DPoP`, `cnf.jkt`); a
refresh family issued or refreshed with a proof is bound to that key, and
every later refresh must prove it. An OAuth client is required to use DPoP
by registering `dpop_bound_access_tokens: true` (RFC 9449 §5.2 client
metadata); an API key with
`PUT /organizations/current/api-keys/{id}/token-settings`
(`{"dpopBoundAccessTokens": true}`); agents' clients have it on by default.

### Mutual TLS (RFC 8705)

See [mtls.md](mtls.md) for the deployments (behind a proxy, or with
`hekatekey serve --tls-cert`) and client registration.

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `mtls.enabled` | bool | `false` | global | Offer `tls_client_auth` and `self_signed_tls_client_auth` (registration and metadata) and certificate-bound access tokens, and read client certificates at all. |
| `mtls.clientCertificateHeader` | header name or `null` | `null` | global | The header the deployment's TLS-terminating proxy forwards the client certificate in (`X-Client-Cert`, `Client-Cert`, `x-forwarded-client-cert`, …). Read only from a peer in `trustedProxies` — from anyone else it is ignored — and from such a peer only it counts. `null`: certificates come only from TLS hekatekey terminates itself. |
| `mtls.clientCertificateHeaderFormat` | string | `"pem"` | global | `pem` (PEM, URL-encoded or not, or bare base64 DER), `rfc9440` (`:base64:`) or `xfcc` (Envoy). |
| `mtls.trustedCaCertificates` | list of PEM strings | `[]` | global | Certificate authorities `tls_client_auth` certificates must chain to (together with `--tls-client-ca`). An issuing intermediate may be listed on its own. At most 100 entries; each must parse. |
| `mtls.bindSessionTokens` | bool | `false` | global | Bind the tokens `POST /auth/token` issues to the TLS client certificate the request presents, when it presents one: the access token carries `cnf.x5t#S256` and every refresh must present the same certificate (RFC 8705 §4). |
| `fapiProfile` | string | `"none"` | global, **organization** | The FAPI 2.0 profile clients are held to: `none`, `fapi2-security` (FAPI 2.0 Security Profile) or `fapi2-message-signing` (plus signed requests and responses). An organization's value applies to its clients when it is stricter than the global one; a client's policy can raise it further. See [FAPI 2.0](#fapi-20). |
| `mtlsBaseUrl` | URL or `null` | `null` | global | Where clients reach the token, introspection and revocation endpoints with mutual TLS when that is another host than the issuer; published as `mtls_endpoint_aliases`. Same rules as `issuer` (https, no query or fragment). Needs `mtls.enabled`. |

An OAuth client registers `tls_client_certificate_bound_access_tokens:
true` (RFC 8705 §3.4) to have every access token bound to its certificate
(`cnf.x5t#S256`); its token requests must then come over mutual TLS.

### Token exchange and agents

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `tokenExchange.enabled` | bool | `true` | global, **organization** (`tokenExchangeEnabled`) | Offer the RFC 8693 token-exchange grant. |
| `tokenExchange.allowImpersonation` | bool | `false` | global, **organization** (`allowImpersonation`) | Allow an exchange that issues a token for another subject without recording the caller in `act`. Delegation (with `act`) does not need this. |
| `tokenExchange.maxDelegationDepth` | integer 1–10 | `3` | global | Longest chain of actors (`act` nesting) a token may carry: user → agent → sub-agent → … |
| `tokenExchange.acceptRefreshTokens` | bool | `false` | global | Accept refresh tokens as `subject_token`. |

Who an agent may act for is set per agent when it is registered
(`mayActFor`: `none`, `sponsor` or `members`), and a subject token's
`may_act` claim, when present, must also name the agent. Owners and admins
register agents with any scope of the catalog, for any sponsor. Other members,
except viewers, register agents that they sponsor themselves, with the scopes
of their own role (`roleScopes`) and without `members`. An agent introspects
only the tokens issued to it or that name it as audience.

An agent whose sponsor is an owner or an admin holds the scopes it is
registered with. One sponsored by any other member, whoever registered it,
holds those of them that the sponsor's role holds now: a change of role
applies to what it is issued, exchanges and asks a person to approve, and to
the tokens it already has, its own and those delegated through it, as this
server and introspection read them. The registered scopes do not change, so
they are back with the role. While the sponsor is suspended or disabled, and
once they have left the organization, the agent is issued nothing and its
tokens are inactive.

### Device authorization, CIBA and rich authorization requests

The Device Authorization Grant (RFC 8628), Client-Initiated Backchannel
Authentication (CIBA Core 1.0) and the types of `authorization_details`
(RFC 9396) accepted. See [human-approval.md](human-approval.md) for an
agent asking a person to approve a payment with the three together.

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `deviceAuthorization.enabled` | bool | `true` | global | Offer the device grant: `POST /oauth/device_authorization`, the `/device` page, and the grant type in metadata (`device_authorization_endpoint`) and registration. Only clients registered for `urn:ietf:params:oauth:grant-type:device_code` use it. |
| `deviceAuthorization.codeTtlSeconds` | integer 60–3600 | `600` | global, **organization** (`deviceCodeTtlSeconds`) | Lifetime of a device code and its user code. |
| `deviceAuthorization.intervalSeconds` | integer 1–60 | `5` | global, **organization** (`deviceIntervalSeconds`) | Seconds a device waits between polls; polling faster answers `slow_down` and adds 5 seconds for good. |
| `deviceAuthorization.userCodeRateLimit.maxRequests` / `.windowSeconds` | integers 1–1000 / 1–86400 | `10` / `300` | global | Codes one client address may submit on `/device` per window (found or not); over it, 429. User codes are 8 characters of `BCDFGHJKLMNPQRSTVWXZ` (34.5 bits); with this limit, guessing a live one is infeasible (RFC 8628 §5.1). |
| `ciba.enabled` | bool | `false` | global | Offer CIBA: `POST /oauth/bc-authorize`, the `/approve/{id}` page, the inbox (`GET /auth/approvals`, `POST /auth/approvals/{id}`), and the grant type and `backchannel_*` metadata. Off by default: it lets clients make this server contact users. |
| `ciba.defaultExpirySeconds` | integer 30–3600 | `300` | global | Lifetime of a request without `requested_expiry`. |
| `ciba.maxExpirySeconds` | integer ≥ default, ≤ 86400 | `1800` | global | The longest `requested_expiry` honored; longer ones are shortened (the response's `expires_in` says by how much). |
| `ciba.intervalSeconds` | integer 1–60 | `5` | global | `interval` for poll and ping clients. |
| `ciba.notifyByEmail` | bool | `true` | global | Email the user a link to the approval page (through the mailer, like password resets). A host plugs in other notifiers — a push to its own app — with `HekatekeyState::with_approval_notifier`; the inbox API works either way. |
| `ciba.notification.timeoutMs` | integer 100–30000 | `5000` | global | Timeout of a ping or push callback to a client. Callbacks go only to the `https` endpoint the client registered, with its certificate verified, never follow redirects and never reach a private or special-use address unless its host is allowed below. |
| `authorizationDetails.types` | list | `[]` | global | The `authorization_details` types every organization accepts (see below). Advertised as `authorization_details_types_supported`. |

Organizations add their own types with `authorizationDetailsTypes` in their
document; a type named in both uses the organization's.

Each type is:

| Field | Meaning |
|---|---|
| `type` | The `type` value entries carry (a URI is recommended for types shared across deployments, RFC 9396 §2.1). |
| `name`, `description` | What people see: "Payment". |
| `schema` | A JSON Schema every entry must satisfy. Supported keywords: `type`, `properties`, `required`, `additionalProperties`, `items`, `minItems`, `maxItems`, `uniqueItems`, `enum`, `const`, `minLength`, `maxLength`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, and the annotations `title`, `description`, `$comment`, `examples`, `default`, `$schema`. Any other keyword (`pattern`, `format`, `$ref`, ...) is refused when the type is stored — a constraint that would silently not be enforced is worse than none. At the top level of an entry, a field the schema does not declare is refused unless it says `"additionalProperties": true`; `type` and the common fields (`locations`, `actions`, `datatypes`, `identifier`, `privileges`) are always allowed. |
| `locations` | The resource servers the type is for: added to a granted entry that names none, and used to give each access token only the entries for its audience. |
| `display.title` | A one-line summary template over the entry (minijinja, sandboxed, with the [statements and filters of a page](ui-customization.md#template-overrides)): `Pay {{ instructedAmount.currency }} {{ instructedAmount.amount }} to {{ creditorName }}`. Rendered as plain text; the pages escape it. |
| `display.fields` | `[{label, pointer}]`: values shown under the title, by JSON Pointer (`/creditorAccount/iban`). Without a display definition, an entry is shown as its flattened fields. |

A request with an unknown type, an entry that fails its schema, or a type
the client did not register (when it registered
`authorization_details_types`) is `invalid_authorization_details`.

### OAuth endpoint rate limit

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `oauthRateLimit.maxRequests` | integer 1–1000000 | `1200` | global | Requests per client address per window on each of `POST /oauth/token`, `/oauth/introspect` and `/oauth/revoke`, and API keys presented to any route that this process has not seen valid in the last five minutes. Over the limit: 429 with `Retry-After`; if the limiter's storage fails, 503. Separate from, and much higher than, the sign-in limit, because machines call these endpoints. |
| `oauthRateLimit.windowSeconds` | integer 1–86400 | `60` | global | The window. |

### OpenID Provider and hosted pages

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `oauth.authorizationCodeTtlSeconds` | integer 10–600 | `60` | global, **organization** (`authorizationCodeTtlSeconds`) | Lifetime of an authorization code. Codes are single-use; a second presentation revokes everything the first one produced. |
| `oauth.interactionTtlSeconds` | integer 60–3600 | `900` | global, **organization** (`interactionTtlSeconds`) | How long a sign-in started at `/oauth/authorize` may take (login, second factor, organization choice, consent). |
| `oauth.idTokenTtlSeconds` | integer 60–86400 | `3600` | global | Lifetime of an ID token. |
| `oauth.pushedRequestTtlSeconds` | integer 10–599 | `60` | global | Lifetime of a pushed authorization request's `request_uri` (`expires_in` of `POST /oauth/par`, RFC 9126). It only has to cover the redirect to `/oauth/authorize`: once the browser arrives, the sign-in has `oauth.interactionTtlSeconds`. A `request_uri` authorizes once. |
| `oauth.requirePushedAuthorizationRequests` | boolean | `false` | global | Refuse every authorization request that does not come through `POST /oauth/par` (published as `require_pushed_authorization_requests`). A client can require it for itself with the `require_pushed_authorization_requests` metadata. |
| `oauth.allowLoopbackHttpRedirects` | boolean | `false` | global | **Development only.** Web clients may receive authorization responses at the `http` redirect URIs on a loopback host (`localhost`, `127.0.0.1`, `[::1]`) that registration accepts — an application running on the developer's machine. Off, plain `http` is used only for a native app's loopback redirect (RFC 9700 §2.6, RFC 8252 §7.3). Never enable it on a server other machines reach. |
| `theme` | object | `{}` | global, **organization** | The hosted pages' look: name, logos, colors, font, layout, footer links, text overrides. An organization's theme is laid over the global one field by field. See [ui-customization.md](ui-customization.md). |
| `customDomain` | host name or `null` | `null` | **organization** only | Requests whose `Host` is this name are this organization's: its theme, and its organization preselected at sign-in (as if the request named `organization`). TLS and routing for the name are the reverse proxy's job, and the proxy must pass the original `Host`. The issuer does not change. A name is one organization's; see [below](#a-custom-domain-several-organizations-have) for a database that had it twice. |

What only the provider decides about a client — never the client itself,
so dynamic registration cannot set it — is the **client policy**, managed
by platform operators at `GET|PUT /admin/oauth-clients/{client_id}/policy`:

| Field | Default | Meaning |
|---|---|---|
| `firstParty` | `false` | A client the deployment operates itself: no consent screen (except under `prompt=consent`). |
| `requirePkce` | `true` | `false` lets a *confidential* client make OpenID Connect requests without PKCE (OpenID Connect Core has no PKCE; certification test clients need this). Public clients always need PKCE. A client made through the Keycloak Admin API starts with `false`, and `pkce.code.challenge.method: S256` makes it `true`. |
| `allOrganizations` | `false` | Members of any organization may authorize the client (they choose, or the `organization` parameter names, which one). Otherwise only members of the client's own organization. |
| `headlessLoginUri` | `null` | First-party clients only: sign-in is sent here to the client's own UI, which drives the headless interaction API (see [integration.md](integration.md#headless-sign-in)). |
| `headlessOrigins` | `[]` | Origins allowed to call the headless API from a browser (CORS). |
| `webOrigins` | `[]` | Origins (`https://host[:port]`, `http` only on loopback) a browser-based client may call the token, PAR, device authorization, UserInfo, introspection and revocation endpoints and Keycloak's Account and Admin APIs from (CORS), besides the origins of its `http(s)` redirect URIs. |
| `fapiProfile` | `null` | Hold this client to a FAPI 2.0 profile (`fapi2-security` or `fapi2-message-signing`, see [FAPI 2.0](#fapi-20)) whatever its organization's. It can raise the client's profile, never lower the organization's or deployment's. |

Resources (RFC 8707 resource indicators, which become the access token's
`aud`) are registered globally by operators (`/admin/resources`) or per
organization by its owners and admins (`/organizations/current/resources`).

### A custom domain several organizations have

A write that gives an organization the `customDomain` of another is answered
with 400, also when both are written at the same time. Names are compared as
the `Host` header is: without the port and the final dot, in any case.

Before migration `0024_custom_domains` two writes at the same time could leave
one name in two organizations. The migration does not choose between them and
changes no settings: it logs a warning with the name and the organizations.
Until an operator removes it from all but one,

- a request on that name is no organization's, as on a name nobody has;
- these organizations' other settings can be changed as before, and nobody
  else can take the name.

The one that is left then has it, without a restart.

### Logout

OpenID Connect RP-Initiated, Front-Channel and Back-Channel Logout (see
[integration.md](integration.md#signing-out-openid-connect-logout)).
Global only.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `logout.skipConfirmationWithIdTokenHint` | bool | `false` | Sign out at the end-session endpoint without asking when the request carries a valid `id_token_hint` for the browser's own session and user (and a matching `logout_hint`, if any). Otherwise the user always confirms. A realm's own logout endpoint (`/realms/{realm}/protocol/openid-connect/logout`) never asks for such a hint, as in Keycloak. |
| `logout.revokeOfflineTokens` | bool | `false` | Also revoke the ended session's `offline_access` refresh tokens at the end-session endpoint. Other refresh tokens always end with their session. |
| `logout.requestTtlSeconds` | integer 60–3600 | `600` | How long the sign-out question waits for an answer. |
| `logout.backchannel.timeoutMs` | integer 100–60000 | `5000` | Timeout of one back-channel logout request, response included. |
| `logout.backchannel.maxAttempts` | integer 1–50 | `5` | Attempts per logout (exponential backoff from 2 s) when the RP does not answer, or answers 5xx or 429. A 400, or any other status, is final. |
| `logout.backchannel.tokenTtlSeconds` | integer 30–600 | `120` | Lifetime of a Logout Token (signed anew at each attempt). |

Back-channel logout requests are sent over `https` only, never following
redirects, to the hosts [Outbound connections](#outbound-connections)
allows. Every instance runs the delivery worker;
a session ended through any instance is noticed within two seconds.

### Scopes

| Field | Type | Default | Scope | Meaning |
|---|---|---|---|---|
| `scopeCatalog` | list of scope names | `[]` | global | The scopes API keys may be minted with, and what the metadata document lists as `scopes_supported`. Empty: no key can carry any scope. |
| `roleScopes` | map role → list of scope names | `{}` | global | Scopes a signed-in member holds by role (`owner`, `admin`, `member`, `viewer`); every name must be in `scopeCatalog`. A role without an entry holds none. It limits every token issued for a member, those of applications included (see below). Changing it applies to every session on its next request and to every token at its next issue or refresh; this server's own API and introspection apply it to live tokens at once. |

An application gets a member's token with a scope of the catalog only while
the member's role holds it, whatever the grant. With the authorization code,
device, CIBA and password grants a scope the member lacks is left out, not
refused, as in Keycloak: the consent and approval pages do not offer it, and
the `scope` of the token response names what was issued. The grant keeps what
the member approved, and each refresh applies the role the member has by then.
The JWT bearer and token exchange grants issue what the member holds when no
`scope` is asked for, and refuse one the member lacks with `invalid_scope`.
Introspection answers with the scopes a token has now, in the signed answer
too.
The OpenID scopes (`openid`, `profile`, `email`, `address`, `phone`,
`offline_access`, `organizations`) need no entry, and neither do the scopes of
API keys and `client_credentials` clients, which are their own.

A scope name is 1–64 characters of `a-z`, `0-9`, `:`, `.`, `_`, `-`.
Hekatekey attaches no meaning to scopes: it validates them, checks them
against the catalog when a key is minted, and carries them into tokens.
What a scope allows is up to the resource server that receives the token.

Removing a scope from the catalog stops it from being granted to new keys;
keys that already hold it keep it until they are revoked.

### OAuth clients

OAuth 2.0 / OpenID Connect clients (distinct from API keys): dynamic
registration (`POST /oauth/register`, RFC 7591/7592), client ID metadata
documents (`https://` client ids), request objects (RFC 9101) and client
assertions (RFC 7523). Global fields live under `clients`; the fields marked
*organization* are overridden by the organization document fields named in
the last table.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `clients.registration.policy` | string | `"initial-access-token"` | `open` (anyone may register, into `openRegistrationOrganization`), `initial-access-token` (only with a token an owner or admin minted at `POST /admin/organizations/{id}/initial-access-tokens`), or `disabled`. **Organization** (`registrationPolicy`). |
| `clients.registration.openRegistrationOrganization` | UUID or `null` | `null` | Where registrations without an initial access token land. `null`: open registration is refused whatever the policy. That organization's own policy must be `open`. |
| `clients.registration.allowPublicClients` | bool | `true` | Whether clients with `token_endpoint_auth_method: none` may register. |
| `clients.registration.displayUrisOnRedirectHost` | bool | `true` | `logo_uri`, `client_uri`, `policy_uri` and `tos_uri` must be on the host of a registered redirect URI (RFC 7591 §5). |
| `clients.registration.secretTtlSeconds` | integer, 0 or 3600–315360000 | `0` | Lifetime of issued client secrets (`client_secret_expires_at`); `0`: they never expire. |
| `clients.registration.abandonedAfterDays` | integer 0–3650 | `90` | Dynamically registered clients unused this long are deleted (checked at most hourly, on registration); `0`: never. Clients created by administrators are never deleted this way. |
| `clients.registration.initialAccessTokenTtlSeconds` | integer 300–31536000 | `86400` | Default lifetime of an initial access token. |
| `clients.registration.rateLimit.maxRequests` / `.windowSeconds` | integers | `20` / `3600` | Registrations per client address per window; over it, 429 with `Retry-After`. Fails closed like the sign-in limit. |
| `clients.registration.requireSoftwareStatement` | bool | `false` | Refuse registrations without a software statement from a trusted issuer (`unapproved_software_statement`). |
| `clients.registration.softwareStatementIssuers` | list of `{issuer, jwks}` | `[]` | Parties whose software statements are trusted; their values override the JSON body (RFC 7591 §2.3). A statement from anyone else is `unapproved_software_statement`. |
| `clients.metadataDocuments.enabled` | bool | `false` | Accept `https://` client ids and fetch their metadata documents (draft-ietf-oauth-client-id-metadata-document). Off by default: it makes the server fetch URLs chosen by anyone. Advertised as `client_id_metadata_document_supported`. |
| `clients.metadataDocuments.allowedDomains` | list of host patterns | `[]` | Hosts documents are accepted from: `app.example.com` or `*.example.com` (subdomains only). Empty: any host not denied. **Organization** (`metadataDocumentAllowedDomains`). |
| `clients.metadataDocuments.deniedDomains` | list of host patterns | `[]` | Hosts never accepted; wins over the allow list. **Organization** (`metadataDocumentDeniedDomains`). |
| `clients.metadataDocuments.cacheMinSeconds` / `cacheMaxSeconds` / `cacheDefaultSeconds` | integers | `60` / `86400` / `900` | A valid document is reused as long as its `Cache-Control: max-age` says, clamped to these bounds (`cacheDefaultSeconds` without `max-age`); `no-store`/`no-cache` documents are not kept. Errors and invalid documents are never cached. |
| `clients.metadataDocuments.maxDocumentBytes` | integer 512–65536 | `5120` | Larger documents are refused. |
| `clients.metadataDocuments.fetchTimeoutMs` | integer 100–30000 | `5000` | Timeout of one fetch (also used for `sector_identifier_uri`). |
| `clients.requestObjects.byValue` / `byReference` | bool | `true` / `true` | Accept `request` / `request_uri` (advertised as `request_parameter_supported` / `request_uri_parameter_supported`). A `request_uri` is fetched only when it is registered in the client's `request_uris`. |
| `clients.requestObjects.requireSigned` | bool | `false` | Every authorization request must be a signed request object (`require_signed_request_object`). A client can also require it for itself with the client metadata of the same name. |
| `clients.requestObjects.requireAudience` | bool | `false` | Refuse request objects without an `aud` naming the issuer (an `aud` that names something else is always refused). |
| `clients.requestObjects.rejectReplayedJti` | bool | `true` | Refuse a request object whose `jti` was already used by the same client. `exp` is required only under the FAPI profiles. Without `exp` the `jti` is remembered for `clients.assertions.maxLifetimeSeconds`. One without a `jti` can be used until it expires; the FAPI profiles require `nbf` and `exp`, at most 60 minutes apart, and leave `jti` to the client, as FAPI 2.0 Message Signing §5.3.1 does. |
| `clients.requestObjects.fetchTimeoutMs` / `maxBytes` | integers | `5000` / `65536` | Bounds on fetching a `request_uri`. |
| `clients.assertions.maxLifetimeSeconds` | integer 60–86400 | `3600` | How far in the future a client assertion's, JWT grant's, or request object's `exp` may be; bounds how long a used `jti` is remembered. |
| `clients.assertions.jwksFetchTimeoutMs` | integer 100–30000 | `5000` | Timeout of fetching a client's or trusted issuer's `jwks_uri`. |

Organization document fields for clients:

| Field | Type | Meaning |
|---|---|---|
| `registrationPolicy` | string | Overrides `clients.registration.policy` for registrations into this organization. |
| `metadataDocumentAllowedDomains`, `metadataDocumentDeniedDomains` | lists | Replace the global lists when this organization is involved. |
| `authorizationDetailsTypes` | list | RFC 9396 types this organization accepts besides the global ones (same shape as `authorizationDetails.types`). |
| `jwtBearerIssuers` | list | Issuers whose JWT authorization grants (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, RFC 7523) this organization's clients may exchange for a member's access token. Each entry: `issuer` (the exact `iss`), exactly one of `jwks` (a JWK Set) and `jwksUri` (https), `algorithms` (default: every asymmetric one), `linkByEmail` (default `true`: an unknown `sub` is linked to the active member with the assertion's `email` when `email_verified` is `true`; a platform operator is never linked nor signed in, and a locked account gets no token), `allowedClients` (default: any client of the organization registered for the grant), `idJag` (default `true`: accept Identity Assertion JWT Authorization Grants, `typ: oauth-id-jag+jwt`, which must name the presenting client). The assertion's own `scope`, when it has one, is the most its token gets: a request for more is `invalid_scope`. |

Clients also register, for the grants above: `grant_types` with
`urn:ietf:params:oauth:grant-type:device_code` (a device client needs no
redirect URI: register `"response_types": []`) or
`urn:openid:params:grant-type:ciba`; for CIBA, `backchannel_token_delivery_mode`
(`poll`, `ping` or `push`), `backchannel_client_notification_endpoint`
(`https`, required for ping and push),
`backchannel_authentication_request_signing_alg` (an asymmetric algorithm;
registering it makes signed authentication requests mandatory) — CIBA needs
client authentication, so a public client cannot use it, and
`backchannel_user_code_parameter` is not supported; and
`authorization_details_types` (RFC 9396 §10) to restrict the types it may
ask for. A pairwise poll or ping CIBA client without redirect URIs needs a
`jwks_uri`, whose host is its sector (CIBA §4).

Every URL a client supplies (metadata documents, `jwks_uri`, `request_uri`,
`sector_identifier_uri`, trusted issuers' `jwksUri`) is fetched over `https`
only, never following redirects, and never to a loopback, private,
link-local or cloud-metadata address unless the operator allows it in
`hekatekey.toml`: see [Outbound connections](#outbound-connections).

### SCIM provisioning

Global only. See [scim.md](scim.md) for the protocol and the model.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `scim.maxResults` | integer 1–1000 | `200` | Most resources one list or search response returns (`/ServiceProviderConfig` `filter.maxResults`). |
| `scim.maxFilterResults` | integer 1–1000000 | `10000` | A filtered or server-root query matching more resources is refused with `400 tooMany`. |
| `scim.bulk.maxOperations` | integer 0–1000 | `100` | Most operations in one `/Bulk` request; `0` turns bulk off (advertised as `bulk.supported: false`, requests answer 501). |
| `scim.bulk.maxPayloadBytes` | integer 1024–10485760 | `1048576` | Largest `/Bulk` body; beyond it, or beyond `maxOperations`, 413 naming the limit. |
| `scim.tokenMaxLifetimeDays` | integer 1–3650 | `366` | Default and longest lifetime of a SCIM token (`POST /admin/organizations/{id}/scim-tokens`, `expiresInDays`). |

To let access tokens and API keys provision (besides SCIM tokens), add the
`scim` scope to `scopeCatalog` and give it to the owner and admin roles in
`roleScopes` (a user's token also needs one of those roles).

### Shared Signals

The OpenID Shared Signals transmitter (SSF 1.0, CAEP 1.0, RISC 1.0) — see
[shared-signals.md](shared-signals.md). Deployment-wide; no organization
overrides.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `ssf.enabled` | bool | `false` | Serve `/.well-known/ssf-configuration`, the SET key set and the Stream Management API, and deliver security events. Requires an `https` issuer (`issuer`, or `publicUrl`). While `false`, events are not recorded at all. |
| `ssf.defaultSubjects` | string | `"ALL"` | `ALL`: a stream carries events about every account of its organization, except subjects the receiver removed. `NONE`: only about subjects the receiver added. Advertised as `default_subjects`. |
| `ssf.subjectFormat` | string | `"iss_sub"` | How SETs name an account: `iss_sub` (the issuer and the user id — the `sub` of its tokens), `email`, or `complex` (user as `iss_sub`, plus the session's public reference and the organization id when the event has them). |
| `ssf.minVerificationIntervalSeconds` | integer 0–3600 | `10` | Least time between two verification requests on one stream; sooner ones answer 429 with `Retry-After`. Advertised as each stream's `min_verification_interval`. |
| `ssf.maxStreamsPerReceiver` | integer 1–100 | `5` | Streams one receiver credential may hold; one more answers 409. |
| `ssf.maxSubjectsPerStream` | integer 1–100000 | `10000` | Subjects one stream may name, added and removed ones together; one more answers 409. |
| `ssf.push.timeoutMs` | integer 100–60000 | `10000` | Timeout of one push attempt, response included. |
| `ssf.push.maxAttempts` | integer 1–100 | `10` | Attempts per SET (exponential backoff from 2 s, up to 10 min between attempts) before it is given up. |
| `ssf.poll.maxEvents` | integer 1–1000 | `100` | Most SETs one poll returns, whatever `maxEvents` asks. |
| `ssf.poll.maxWaitSeconds` | integer 0–25 | `20` | How long a poll with `"returnImmediately": false` waits for a SET before answering empty. |

Receivers authenticate with a client of their organization holding the
`ssf.manage` or `ssf.read` scope: add both to `scopeCatalog` so API keys
and OAuth clients can be granted them.

## Sealing

The keys that encrypt every signing key and every TOTP seed are derived from
a 32-byte **root key** generated at `hekatekey init`. The root key is stored only wrapped
under a key derived from the operator's **unseal passphrase** (Argon2id,
64 MiB, 3 passes, random salt); the salt, the wrapped key and a verifier
are in `hekatekey_seal`, the passphrase is nowhere.

A server starts **sealed**: sign-in, sessions, API keys, the metadata
document, the JWKS, introspection and revocation work, but minting tokens
(`POST /auth/token`, `POST /oauth/token`), rotating signing keys, preparing a
SAML signing key, signing SAML responses, the SAML identity provider metadata,
enrolling in TOTP and checking a TOTP code answer **503** until it is unsealed, with `--unseal-passphrase-file` at start or
`POST /admin/unseal` by a platform operator. Every instance is unsealed
separately. A wrong passphrase is refused (403); unseal attempts share the
per-address sign-in rate limit, and an instance makes one at a time (429 while
another is under way). An instance that is already unsealed answers 204 and
tries nothing.

The passphrase cannot be recovered. Losing it means issuing no more tokens
from the existing signing keys; re-initializing is the only way back.

The seal goes through a `KeyProvider` trait (`hekatekey_identity::seal`).
Both the `hekatekey` CLI and `hekatekey-lambda` support:

- **`PassphraseKeyProvider`** (default): Argon2id + AES-256-GCM.
- **`HybridMlKem768KeyProvider` (FIPS 203)**: combines an `ML-KEM-768` shared
  secret (from a 64-byte seed) with the Argon2id passphrase key using
  domain-separated SHA-256 before wrapping the root key in AES-256-GCM. Enable
  it via `--unseal-ml-kem-seed-file <path>` (or `unseal_ml_kem_seed_file` in
  `seed.toml`) in the CLI, or `HEKATEKEY_ROOT_KEY_PROVIDER` set to `hybrid-ml-kem-768` +
  `HEKATEKEY_ML_KEM_SEED_HEX` in `hekatekey-lambda`.

## AWS Lambda Web Functions (`hekatekey-lambda`)

Because AWS Lambda functions do not accept CLI flags or local config files,
`crates/hekatekey-lambda` reads its bootstrap configuration from `HEKATEKEY_*`
environment variables (all secret values are held in `Zeroizing` buffers and
never logged). See [deploy/aws-lambda/README.md](../deploy/aws-lambda/README.md)
and [deploy/aws-lambda/template.yaml](../deploy/aws-lambda/template.yaml) for
the ready-to-deploy ARM64 SAM/CloudFormation template.

| Environment variable | Required | Default / Values | Notes |
|---|---|---|---|
| `HEKATEKEY_DATABASE_URL` | yes | `dynamodb://<table>?region=<r>` | Storage URL (DynamoDB recommended for scale-to-zero Lambda). |
| `HEKATEKEY_ROOT_KEY_PASSPHRASE` | yes | secret | Passphrase used to seal/unseal the root key. Store via AWS Secrets Manager / SSM SecureString. |
| `HEKATEKEY_ROOT_KEY_PROVIDER` | no | `passphrase` \| `hybrid-ml-kem-768` | Selects Argon2id or FIPS 203 hybrid ML-KEM-768 + Argon2id root-key sealing. |
| `HEKATEKEY_ML_KEM_SEED_HEX` (or `HEKATEKEY_ML_KEM_SEED`) | when hybrid | 64-byte hex or base64 seed | Required when `HEKATEKEY_ROOT_KEY_PROVIDER` is `hybrid-ml-kem-768`. |
| `HEKATEKEY_ISSUER` / `HEKATEKEY_PUBLIC_URL` | with `AUTO_INIT` | `https://<fn-url>` | Public HTTPS Function URL or custom domain; emits `Strict-Transport-Security: max-age=31536000; includeSubDomains`. |
| `HEKATEKEY_AUTO_INIT` | no | `false` | When `true`, performs idempotent first-boot initialization on an empty DynamoDB table. |
| `HEKATEKEY_CREATE_TABLE` | no | `false` | When `true`, creates the DynamoDB table and GSIs if absent. |
| `HEKATEKEY_BOOTSTRAP_ADMIN_EMAIL` / `HEKATEKEY_BOOTSTRAP_ADMIN_PASSWORD` / `HEKATEKEY_BOOTSTRAP_ORG_NAME` | with `AUTO_INIT` | — | Initial platform operator & organization (used only when uninitialized). |
| `HEKATEKEY_SIGNING_ALGORITHM` | no | `ML-DSA-65` | `ML-DSA-65`, `ML-DSA-87`, `ES256`, `PS256`, or `RS256`. |
| `HEKATEKEY_SECURE_COOKIES` | no | `true` on `https://` | Overrides `secureCookies` setting. |
| `HEKATEKEY_TRUSTED_PROXIES` | no | empty | Comma-separated CIDRs/IPs. Lambda Function URLs, API Gateway, and ALB verified client IPs are extracted automatically from `RequestContext`. |
| `HEKATEKEY_ALLOWED_PRIVATE_HOSTS` | no | empty | Comma-separated outbound allowlist (IMDS `169.254.169.254`, `fd00:ec2::254`, ECS metadata, and `AWS_LAMBDA_RUNTIME_API` are always blocked). |
| `HEKATEKEY_LOG_LEVEL` | no | `info` | Structured JSON tracing filter for CloudWatch Logs. |
| `HEKATEKEY_SMTP_HOST`, `HEKATEKEY_SMTP_PORT`, `HEKATEKEY_SMTP_FROM`, `HEKATEKEY_SMTP_TLS`, `HEKATEKEY_SMTP_USERNAME`, `HEKATEKEY_SMTP_PASSWORD` | no | — | Outbound SMTP relay for email invitations, password resets, and Email OTP. |
| `HEKATEKEY_OTP_EMAIL_ENABLED` | no | `false` | Enable Email OTP channel over `HEKATEKEY_SMTP_*`. |
| `HEKATEKEY_OTP_WHATSAPP_PHONE_NUMBER_ID`, `HEKATEKEY_OTP_WHATSAPP_ACCESS_TOKEN`, `HEKATEKEY_OTP_WHATSAPP_TEMPLATE_NAME`, `HEKATEKEY_OTP_WHATSAPP_TEMPLATE_LANGUAGE`, `HEKATEKEY_OTP_WHATSAPP_API_VERSION` | no | `v22.0` | Official Meta WhatsApp Cloud API OTP delivery. |
| `HEKATEKEY_OTP_TELEGRAM_MODE`, `HEKATEKEY_OTP_TELEGRAM_TOKEN` | no | `gateway` | Official Telegram Gateway API (`gateway`) or Bot API (`bot`) OTP delivery. |
| `HEKATEKEY_OTP_WEBHOOK_URL`, `HEKATEKEY_OTP_WEBHOOK_SIGNING_SECRET`, `HEKATEKEY_OTP_WEBHOOK_CHANNELS` | no | — | Generic HMAC-SHA256 signed OTP delivery webhook (`CHANNELS` is comma-separated, e.g. `sms`). |

## Per-API-key token settings

Owners and admins set, per API key, with
`PUT /organizations/current/api-keys/{id}/token-settings`:

| Field | Meaning |
|---|---|
| `dpopBoundAccessTokens` | Refuse token requests from this key's client without a DPoP proof (`400 invalid_dpop_proof`). |
| `resource` | The registered resource this key belongs to. Introspection with a key bound to a resource reports only tokens issued for that resource as active; tokens for the default audience alone are visible to keys without a configured `resource`. |

## Not configurable yet

- A cloud KMS or Vault key provider.
- Rotating the root key or changing the unseal passphrase.
- Per-organization MFA enforcement.
- Encrypted request objects, ID tokens or UserInfo responses (JWE).

## Resources (RFC 8707)

The APIs and MCP servers tokens can be issued for are kept in one
registry, used by every grant (`client_credentials` for OAuth clients and
API keys, the authorization-code grant, refresh, the JWT-bearer grant,
token exchange, agents, API-key token settings). A `resource` (or, in
token exchange, `audience`) must name the default audience or a
registered resource available to the organization the token is for; the
token carries it as `aud`, and only that resource accepts it.

- Platform operators register global resources (every organization's
  tokens may name them) or any organization's:
  `POST|GET|DELETE /admin/resources` (`organizationId` to scope one).
- Owners and admins register their own organization's:
  `POST|GET|DELETE /organizations/current/resources`.
- A resource indicator is an absolute `https` URL without a fragment
  (`http` only on a loopback host, for development), at most 512
  characters. The global ones are advertised as `protected_resources` in
  the metadata document.

## FAPI 2.0

`fapiProfile` (global, per organization, and per client in its policy)
holds clients to the [FAPI 2.0 Security
Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)
(`fapi2-security`) or to it plus [FAPI 2.0 Message
Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html)
(`fapi2-message-signing`). A client gets the strictest of the three
values. What changes for such a client:

| | `fapi2-security` | `fapi2-message-signing` |
|---|---|---|
| Client authentication | `private_key_jwt` (PS256, ES256 or EdDSA; `aud` the issuer, as a string), `tls_client_auth` or `self_signed_tls_client_auth` — at every endpoint | same |
| Authorization requests | only a `request_uri` from `POST /oauth/par`; the push must carry `redirect_uri`; PKCE `S256` always | the push must be a signed request object (`aud` the issuer, `nbf` at most 60 minutes old, `exp` at most 60 minutes after it, PS256/ES256/EdDSA) |
| Authorization responses | `iss` in every response | JARM only (`jwt`, `query.jwt`, `form_post.jwt`) |
| Access tokens | sender-constrained: a DPoP proof (PS256, ES256, EdDSA) or mutual TLS at every token request; bound to the proof's key, else to the TLS certificate | same |
| Codes | at most 60 seconds, whatever `oauth.authorizationCodeTtlSeconds` says | same |
| Consent | asked on every authorization (a remembered grant is not reused), unless the client is first party | same |
| Refresh tokens | not rotated: a refresh returns the same refresh token | same |
| Signed JWTs | ID tokens, signed UserInfo, JARM and JWT introspection with ML-DSA-65 or ML-DSA-87: the client's registered one when it is one of those, otherwise the response default | same |
| Clock skew | JWTs `iat`/`nbf` up to 10 s ahead accepted, over 60 s refused (`tokens.clockLeewaySeconds` held to 10–60 s) | same |

Registration into a deployment or organization under a FAPI profile
refuses other authentication methods and public clients. Signed responses
are ML-DSA-65 or ML-DSA-87. Client authentication, request objects and
DPoP proofs still use PS256, ES256 or EdDSA. ID tokens default to the
response signing algorithm (ML-DSA-65 unless the realm chose ML-DSA-87).
A deployment whose global profile is FAPI advertises only those inbound
algorithms and the two post-quantum response algorithms, and
`require_pushed_authorization_requests: true`.

The TLS requirements (TLS 1.2+, BCP 195 cipher suites, HSTS) are the
proxy's; see [compliance/fapi2-gap.md](compliance/fapi2-gap.md).

