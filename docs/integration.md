# Integrating an application

Hekatekey is an OAuth 2.1 authorization server and OpenID Connect Provider.
This page is for people connecting an application to it. Server settings
are in [configuration.md](configuration.md); the hosted pages' look is in
[ui-customization.md](ui-customization.md).

## Discovery

With the issuer `https://id.example.com` (the `issuer` setting), the
metadata is served at:

| Document | URL |
|---|---|
| OpenID Connect Discovery | `https://id.example.com/.well-known/openid-configuration` |
| RFC 8414 | `https://id.example.com/.well-known/oauth-authorization-server` |
| JWKS | the metadata's `jwks_uri` |

When the issuer has a path (`https://id.example.com/tenant`), both
documents are served at all three places clients look for them: the path
appended (`/tenant/.well-known/openid-configuration`, OpenID Connect), the
path inserted (`/.well-known/openid-configuration/tenant`, RFC 8414 and the
MCP authorization spec), and the same two forms for
`oauth-authorization-server`. Every form returns the same document.

## The authorization code flow

What is supported, in short:

- `response_type=code` only (no implicit or hybrid flows), `response_mode`
  `query` or `form_post` — or, JWT-secured (JARM), `jwt` / `query.jwt` or
  `form_post.jwt`: the response is then one JWT in `response`, signed with
  the client's `authorization_signed_response_alg` (`ML-DSA-65` by default,
  or `ML-DSA-87`, `PS256`, `ES256`, `RS256`), carrying `iss`, `aud` (your client id), `exp` and
  the usual `code`/`state` or `error` parameters. Verify it against the
  JWKS before reading anything in it. A client may restrict itself to some
  modes with the `response_modes` metadata.
- PKCE with `S256` is required; the client policy `requirePkce` in
  [configuration.md](configuration.md) can lift it for a confidential
  client. `plain` is never accepted.
- Redirect URIs are compared exactly; a loopback IP literal
  (`http://127.0.0.1/cb`, `http://[::1]/cb`) matches at any port (RFC 8252).
  An unregistered redirect URI is never redirected to: the browser sees an
  error page.
- Every response to the redirect URI, success or error, carries `iss`
  (RFC 9207). Check it.
- OpenID Connect parameters: `nonce`, `prompt` (`none`, `login`, `consent`,
  `select_account`), `max_age`, `id_token_hint`, `login_hint`,
  `ui_locales`, `claims_locales`, `acr_values`, `display`, `claims`, and
  request objects (`request`, `request_uri`; RFC 9101: when present, only
  the object's parameters are used).
- Pushed authorization requests (RFC 9126): `POST /oauth/par` takes the
  authorization request's parameters (or a signed `request` object) with
  the client's authentication, exactly as the token endpoint would, and
  answers `201` with a `request_uri` (`urn:ietf:params:oauth:request_uri:…`)
  and `expires_in`. Send the browser to
  `/oauth/authorize?client_id=…&request_uri=…`: only the pushed parameters
  apply, the `request_uri` works for that client only and authorizes once.
  A DPoP proof on the push (or `dpop_jkt`) binds the code to the key.
  Pushing can be required per client (`require_pushed_authorization_requests`
  metadata) or for the whole server (`oauth.requirePushedAuthorizationRequests`).
- ID tokens are signed with the client's `id_token_signed_response_alg`
  (`ML-DSA-65` by default, or `ML-DSA-87`, `PS256`, `ES256`, `RS256`; the
  deployment sets the default with `tokens.responseSigningAlgorithm`). A
  library that cannot verify ML-DSA needs one of the classical ones
  registered for its client. Access tokens are RFC 9068 JWTs
  (`typ: at+jwt`).
- Codes live 60 seconds by default, are single-use, and bound to the
  client, redirect URI and PKCE verifier. Presenting a code twice revokes
  the tokens issued from it.
- Refresh tokens rotate; presenting a rotated-out one revokes the family.
  `offline_access` makes a refresh token outlive the browser session;
  without it, signing out ends the grant.
- DPoP (RFC 9449): send `dpop_jkt` (the thumbprint of your DPoP key) on
  the authorization request and the code is redeemable only with a proof
  by that key; a proof at the token endpoint binds the access token
  (`token_type: DPoP`, `cnf.jkt`) and the refresh family. Present a bound
  token to UserInfo as `Authorization: DPoP <token>` with a proof.
- ID tokens carry `org_id`, the organization the grant acts in. A client
  may exchange its own ID token for an access token (RFC 8693,
  `subject_token_type=urn:ietf:params:oauth:token-type:id_token`) when it
  is registered for the token-exchange grant.
- Access tokens of the code grant carry `auth_time`, `acr` and `amr`, and
  introspection reports `auth_time` and `acr` (RFC 9470 §6). In a Keycloak
  realm, the client's mappers decide.

The token endpoint is `POST /oauth/token` (rate limited per client
address), UserInfo is `GET|POST /oauth/userinfo`.

Browser-based clients may call the token, PAR, device authorization, UserInfo,
introspection and revocation endpoints cross-origin (CORS) from the origin of any of their
`http(s)` redirect URIs, and from the `webOrigins` of their client policy;
the metadata documents and the JWKS answer every origin. The answer is
readable only by the calling client's origins (no cookies are involved), but
any page can read why UserInfo refused an access token;
the authorization endpoint never answers CORS — send the browser there.
Keycloak's Account API (`/realms/{realm}/account`) and Admin API
(`/admin/realms`) answer the same origins, by the client the access token was
issued to. Send the token in `Authorization`: the Admin API allows no
credentials (`credentials: 'include'`) from another origin.

## Signing out (OpenID Connect logout)

Hekatekey implements RP-Initiated Logout 1.0, Front-Channel Logout 1.0 and
Back-Channel Logout 1.0. The OP session is the browser's Hekatekey session;
its `sid` is in every ID token issued through it.

**Sending the user to sign out.** Redirect the browser (or POST a form) to
the metadata's `end_session_endpoint` (`/oauth/logout`) with:

| Parameter | |
|---|---|
| `id_token_hint` | An ID token you received (expired is fine). Identifies you and the session. Recommended. |
| `client_id` | Your client id — required to be sent back when you send no `id_token_hint`; must be the hint's audience when both are sent. |
| `post_logout_redirect_uri` | One of your registered `post_logout_redirect_uris`, exactly. |
| `state` | Returned unchanged on the redirect back. |
| `logout_hint` | The account's email or, for a client of one organization, user name, as a hint. |
| `ui_locales` | The page language. |

The user is asked to confirm (an operator may let a valid `id_token_hint`
for the browser's own session skip the question:
`logout.skipConfirmationWithIdTokenHint`; a Keycloak realm's endpoint always
does), the session ends, every RP of
the session is notified (below), and the browser goes back to your
`post_logout_redirect_uri` with only `state` added. Hekatekey never redirects
when it cannot verify the request — an `id_token_hint` that does not
verify, a `client_id` that is not the hint's audience, no client at all, or
a URI you did not register (a different query counts): the user sees the
signed-out page instead, told why. A browser without a session is not
asked anything.

**Being told a session ended.** Register either or both:

- `backchannel_logout_uri` (https): Hekatekey `POST`s
  `logout_token=<JWT>` (`application/x-www-form-urlencoded`) there when
  the session ends — whatever ended it: this endpoint, `POST /auth/logout`,
  an administrator, a disabled or suspended account, a password change or
  reset, SCIM deactivation. The Logout Token is typed `logout+jwt`, signed
  like your ID tokens, and carries `iss`, `aud`, `iat`, `exp` (two minutes),
  `jti`, `events` with `http://schemas.openid.net/event/backchannel-logout`,
  and both `sub` (as you know it, pairwise included) and `sid`. Answer 200
  or 204; failures that may be temporary (no answer, 5xx, 429) are retried
  with backoff, a 400 is final. Validate it as Back-Channel Logout §2.6
  says (and reject a token with a `nonce`).
- `frontchannel_logout_uri` (on the origin of one of your redirect URIs):
  the page after RP-initiated logout loads it in an iframe with `iss` and
  `sid` added to its query, then continues to the post-logout redirect.

Refresh tokens of the session stop working when it ends; `offline_access`
ones survive unless the operator set `logout.revokeOfflineTokens`. They do
end when an administrator signs the user out of the organization, suspends or
removes them, or signs everyone out.

**Watching the session from the browser (Session Management 1.0).** Every
successful authentication response to an `https` (or loopback) redirect URI
carries `session_state`. Frame the metadata's `check_session_iframe`
(`/oauth/check_session`) and `postMessage` it `client_id + " " +
session_state` from your redirect URI's origin: it answers `unchanged`,
`changed` (sign in again, with `prompt=none` to try silently) or `error`
(a malformed message, or an origin that is not one of your redirect
URIs'). The OP's state lives in the `hekatekey_opbs` cookie, which the
iframe reads in your site's context; browsers that block third-party
cookies make it always answer `changed`, so prefer back-channel logout
where you can.

## Choosing the organization: the `organization` parameter

A person may belong to several organizations. Tokens act in exactly one,
carried in the access token's `org_id` claim. By default a client serves
only its own organization's members; with the client policy
`allOrganizations` it serves members of any organization, who pick one on
the organization page after signing in.

`organization=<id or slug>` (a Hekatekey extension, advertised as
`organization_parameter_supported: true`) asks for that organization:

- a member of it signs in straight into it, without the picker;
- anyone else sees the picker with an explanation — or, under
  `prompt=none`, the client gets `login_required`;
- for a client that serves one organization only, naming another is an
  error at the redirect URI.

A browser already signed in to another organization gets a new session
in the named one (the previous session ends, and its relying parties are
told, as at any sign-out).

**Listing them: the `organizations` scope.** To offer an organization
switcher, request the `organizations` scope (any client may). UserInfo then
carries an `organizations` claim with the organizations the user may use
your client in — active memberships in organizations that are not
suspended, and only your own organization if your client serves one:

```json
"organizations": [
  {"id": "0191b4f2-…", "name": "Acme", "role": "owner"},
  {"id": "0191b4f3-…", "name": "Ops", "role": "viewer"}
]
```

Ask for it in the ID token too with the `claims` parameter,
`{"id_token": {"organizations": null}}`. Send the chosen `id` back as
`organization`. The list is a snapshot for display; authorize on the
token's `org_id` and `role`.

The slug is set by an owner at `PUT /organizations/current/slug` with
`{"slug": "acme"}` (1–255 characters of `A-Z`, `a-z`, `0-9`, `-`, `_` and
`.`, starting with a letter, a digit or `_`; not a UUID, nor `master`;
`null` removes it). Two slugs cannot differ in case only. `organization=`
takes it in any case; in `/realms/{slug}` it is written as it was set.

A request arriving on an organization's **custom domain** (the organization
setting `customDomain`) behaves as if it named that organization, and the
pages wear its theme. A name is one organization's. Hekatekey does not
terminate TLS: point the name at the reverse proxy, give the proxy a
certificate for it, and have the proxy pass the original `Host` header. The
issuer, and so `iss` in tokens and responses, stays the configured one.

## Resources (RFC 8707)

A `resource` parameter (at the authorization or the token endpoint) must
name an API registered for the token's organization, or globally. It
becomes the access token's `aud`. Register one:

```http
POST /organizations/current/resources
{"resource": "https://api.example.com", "name": "Example API"}
```

(owners and admins; operators use `/admin/resources` with an optional
`organizationId`). A token request may narrow the resources the
authorization granted, never add to them (`invalid_target`). Without a
`resource`, the audience is the `tokens.audience` setting (the issuer by
default). A token for a resource is for that resource alone; UserInfo takes it
too when it has the `openid` scope.

## Headless sign-in

A **first-party** application may render the sign-in UI itself instead of
using the hosted pages. It is off by default and only for clients an
operator marked `firstParty` and gave a `headlessLoginUri` in the client
policy: a third party must never see the user's password.

1. The application starts an ordinary authorization request. Hekatekey
   sends the browser to `headlessLoginUri?interaction=<id>` instead of the
   hosted login page.
2. The application reads the interaction with `GET /interaction/{id}`
   (the current step, what it needs, and a CSRF token) and posts each step
   as JSON: `POST /interaction/{id}/login` `{email, password, csrf}` (`email`
   carries the user name too, when the state's `signInWith` is `username` or
   `username_or_email`),
   `/mfa` `{code, csrf}`, `/organization` `{organizationId, csrf}`,
   `/consent` `{decision: "approve" | "deny", csrf}`. Each answer is the
   new state; a refused step says why.
3. When the state is `complete`, the application navigates the browser to
   the returned `redirectTo`. Hekatekey establishes its own session there
   and sends the code to the redirect URI as usual.

Security constraints:

- Browser calls are accepted only from the policy's `headlessOrigins`
  (CORS without credentials); any other `Origin` is refused. Calls without
  an `Origin` (a backend proxying for the browser) are accepted.
- The API never sets cookies. Finishing the flow needs the browser that
  started it: `redirectTo` checks the binding cookie set at
  `/oauth/authorize`, so a sign-in driven elsewhere cannot be completed in
  someone else's browser.
- Rate limits, account lockout, second factors and audit events are the
  same as on the hosted pages.

## Tokens for third-party clients

Access tokens issued to OAuth clients carry `client_id`. Hekatekey's own API
accepts them on routes that serve any authenticated principal (such as
`/whoami`), and answers 403 on the routes that need the person's own
session: account, organization and administration management.

## Devices and backchannel approval

- **A device without a browser** (a TV, a CLI): register a client for
  `urn:ietf:params:oauth:grant-type:device_code` (public or confidential,
  `"response_types": []`), `POST /oauth/device_authorization` with its
  `client_id` and `scope`, show the `user_code` and `verification_uri` (or
  a QR code of `verification_uri_complete`), and poll `/oauth/token` with
  `grant_type=urn:ietf:params:oauth:grant-type:device_code` every
  `interval` seconds until it answers with tokens (RFC 8628).
- **Asking a user to approve from elsewhere** (a call center, a kiosk, an
  AI agent): enable `ciba`, register a confidential client for
  `urn:openid:params:grant-type:ciba` with a
  `backchannel_token_delivery_mode`, `POST /oauth/bc-authorize` with
  `login_hint` and a `binding_message`, and poll (or be pinged, or pushed
  the tokens). Users approve on `/approve/{id}` or in your app through
  `GET /auth/approvals` / `POST /auth/approvals/{id}`. Agents need no extra
  registration. See [human-approval.md](human-approval.md).
- **Asking for something specific**: send `authorization_details`
  (RFC 9396) of a type registered in the settings; the user sees it on the
  consent or approval page, and the token carries it.

## Passwordless & Secondary MFA OTP (`v0.8.0`)

When hexagonal OTP channels are configured in `hekatekey.toml` (`[otp]` with
`email_enabled`, `[otp.whatsapp]`, `[otp.telegram]`, or `[otp.webhook]`) or via
`HEKATEKEY_OTP_*` on AWS Lambda, both hosted pages and first-party Headless
OIDC Interaction flows support one-time codes across `email`, `whatsapp`,
`telegram`, and webhook-backed `sms` channels alongside TOTP and WebAuthn
Passkeys:

1. **Request a one-time code** during an active headless interaction:

   ```http
   POST /interaction/{id}/otp/send
   Content-Type: application/json

   {
     "channel": "whatsapp",
     "identifier": "+5511999998888",
     "csrf": "<interaction-csrf>"
   }
   ```

   Supported channels: `email` (via `[smtp]`), `whatsapp` (Official Meta
   WhatsApp Cloud API `Authentication` template), `telegram` (Official Telegram
   Gateway API or Bot API), and `sms` (delivered via `[otp.webhook]`).
   Responses never reveal whether an account exists and enforce per-address and
   per-recipient rate limits.

2. **Verify the code** to complete passwordless sign-in or satisfy a secondary
   MFA step (alongside TOTP `/mfa` and Passkeys):

   ```http
   POST /interaction/{id}/otp/verify
   Content-Type: application/json

   {
     "channel": "whatsapp",
     "code": "482913",
     "csrf": "<interaction-csrf>"
   }
   ```

   Codes are single-use, hashed at rest, and expire after `[otp].ttl_seconds`
   (default 300 s). Once the interaction state becomes `complete`, navigate the
   browser to `redirectTo` as in standard headless sign-in.

## Self-service phone verification (`scope=openid phone`)

Authenticated users can attach and verify an E.164 phone number through
self-service endpoints (or the Hosted Account Console at
`/realms/{realm}/account`):

```http
POST /auth/profile/phone/send-code
Content-Type: application/json

{
  "phoneNumber": "+5511999998888",
  "channel": "whatsapp"
}
```

```http
POST /auth/profile/phone/verify-code
Content-Type: application/json

{
  "code": "482913"
}
```

Once verified, OIDC clients requesting `scope=openid phone` receive standard
`phone_number` and `phone_number_verified: true` claims in ID tokens and
UserInfo responses.

## Deploying on AWS Lambda Web Functions

HekateKey ships a native ARM64 AWS Lambda Web Functions binary
(`crates/hekatekey-lambda`, runtime `provided.al2023`, zero OpenSSL, max
`GLIBC_2.34`) and an AWS SAM / CloudFormation template in
[deploy/aws-lambda/](../deploy/aws-lambda/README.md):

```sh
# 1. Cross-compile stripped ARM64 `bootstrap` binary (using Zig):
./deploy/aws-lambda/build-arm64.sh

# 2. Deploy Function URL (HTTPS-only, HSTS) + single-table DynamoDB via SAM:
sam deploy --template-file deploy/aws-lambda/template.yaml --guided
```

Key serverless properties:
- **Zero sidecar / zero API Gateway required:** `hekatekey-lambda` wraps
  `hekatekey-server`'s Axum router directly over AWS Lambda Function URLs,
  preserving multi-value `Set-Cookie` headers for OIDC/Keycloak browser flows
  and extracting the AWS-verified client IP from `RequestContext` (Function
  URL, API Gateway v1/v2, and ALB).
- **Post-quantum root-key sealing:** set
  `HEKATEKEY_ROOT_KEY_PROVIDER` to `hybrid-ml-kem-768` and provide
  `HEKATEKEY_ML_KEM_SEED_HEX` (stored via AWS Secrets Manager / SSM
  SecureString).
- **Automatic HSTS & SSRF guard:** HTTPS responses emit
  `Strict-Transport-Security: max-age=31536000; includeSubDomains`, and
  outbound requests always block IMDS (`169.254.169.254`, `fd00:ec2::254`),
  ECS metadata, and `AWS_LAMBDA_RUNTIME_API`.

## Deploying on Google Cloud Run + Firestore Native

HekateKey's native Google Cloud Firestore adapter (`crates/hekatekey-firestore`)
runs 100% over pure `rustls` + `aws-lc-rs` with zero OpenSSL dependencies and
zero database passwords when deployed on Cloud Run:

```toml
# hekatekey.toml mounted as a Cloud Run secret volume
database_url = "firestore://my-gcp-project/(default)?firestoreAuth=metadata"
```

```sh
# Initialize once (or from a Cloud Run Job with mounted passphrase/seed):
hekatekey init --config /etc/hekatekey/hekatekey.toml --seed /etc/hekatekey/seed.toml

# Run on Cloud Run (bind $PORT, unseal via mounted Secret Manager files):
hekatekey serve \
  --config /etc/hekatekey/hekatekey.toml \
  --bind "0.0.0.0:${PORT:-8080}" \
  --unseal-passphrase-file /run/secrets/unseal-passphrase \
  --unseal-ml-kem-seed-file /run/secrets/ml-kem-seed \
  --log-format json
```

Grant the Cloud Run runtime service account `roles/datastore.user` on the
Firestore database; HekateKey fetches and caches OAuth 2.0 access tokens
directly from the GCE/Cloud Run metadata server.
