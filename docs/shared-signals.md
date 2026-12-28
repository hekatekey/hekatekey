# Shared Signals (SSF, CAEP, RISC)

Hekatekey is an **OpenID Shared Signals Framework 1.0 transmitter**. When
something happens to an account, a session or a credential — someone signs
out, a password changes, an administrator suspends a member, a platform
operator disables an account — Hekatekey tells the applications that asked,
as signed **Security Event Tokens** (SETs, RFC 8417) carrying **CAEP 1.0**
and **RISC 1.0** events, delivered by **push** (RFC 8935) or **poll**
(RFC 8936).

A *receiver* is any application of an organization that wants those events:
a SaaS product the organization uses, its security tooling, an agent
platform that must stop an agent when its sponsor loses access. It creates
a *stream* with the Stream Management API and gets the events about its
organization's accounts on it.

- [For operators: turning it on](#for-operators-turning-it-on)
- [For receivers: subscribing](#for-receivers-subscribing)
- [What is sent](#what-is-sent)
- [Delivery guarantees](#delivery-guarantees)
- [Security properties](#security-properties)
- [For developers: emitting events](#for-developers-emitting-events)
- [What is not implemented](#what-is-not-implemented)

## For operators: turning it on

The transmitter is off by default. It needs an `https` issuer (the `issuer`
setting, or `publicUrl`): every endpoint URL it publishes, and the `iss` of
every SET, is under the issuer.

```sh
curl -X PUT https://id.example.com/admin/settings -b "$OPERATOR_COOKIE" \
  -H 'content-type: application/json' -d '{
    "issuer": "https://id.example.com",
    "scopeCatalog": ["ssf.manage", "ssf.read"],
    "ssf": { "enabled": true }
  }'
```

Every setting is under `ssf` — see [configuration.md](configuration.md#shared-signals).
The ones that matter most:

| Setting | Default | Why you would change it |
|---|---|---|
| `ssf.defaultSubjects` | `ALL` | `NONE` makes a stream carry nothing until the receiver adds subjects. |
| `ssf.subjectFormat` | `iss_sub` | `email` for receivers that key accounts by email; `complex` to name the session and the organization too. |

A receiver on your own network, or one whose certificate a private CA
issued, is allowed in `hekatekey.toml`: see
[Outbound connections](configuration.md#outbound-connections).

The delivery worker runs inside every `hekatekey serve` process; several
instances share the work safely. SETs are signed with the transmitter's own
RS256 key, generated on first use and kept sealed like the token signing
keys — so, like token issuance, **delivery waits while a process is
sealed**. Events emitted meanwhile are kept and delivered after unsealing.

### Giving a receiver access

A receiver authenticates with a client of the organization whose events it
wants, holding the scope `ssf.manage` (create, change, delete streams,
subjects, verification — and everything `ssf.read` allows) or `ssf.read`
(read configuration and status, poll):

- an **API key** (`POST /organizations/current/api-keys` with
  `"scopes": ["ssf.manage", "ssf.read"]`), used directly as
  `Authorization: Bearer wsk_…`; or
- an **OAuth client** (or an API key's client) using the
  **client-credentials grant** at `/oauth/token` with
  `scope=ssf.manage ssf.read` — the CAEP interoperability profile's way,
  and the better one: the receiver keeps its secret and sends only
  short-lived access tokens.

A stream belongs to the credential that created it. Another receiver —
even of the same organization — gets 404 for it.

Agents (`hekatekey_identity::agent`) and signed-in people are not
receivers: their credentials get 403 at the Stream Management API.
Subscribing to an organization's security events is an integration's
decision, made by an owner or admin who creates the receiver's client; an
agent acting for a user must not be able to watch the organization's
accounts.

### Watching and controlling streams

Owners and admins of an organization (and platform operators):

- `GET /admin/organizations/{org_id}/ssf/streams` — the organization's
  streams: receiver, delivery method and endpoint, event types, status,
  last verification.
- `POST /admin/organizations/{org_id}/ssf/streams/{stream_id}/status` with
  `{"status": "paused" | "disabled" | "enabled", "reason": "..."}` — the
  transmitter pausing or disabling a misbehaving receiver's stream. The
  receiver is told with a stream-updated event, sent even though the new
  status stops the stream. Only an administrator resumes a stream an
  administrator stopped: until then the receiver's `POST /ssf/status`
  answers 403. The receiver can still create another stream; to stop a
  receiver altogether, revoke its credential.

Platform operators rotate the SET key with
`POST /admin/ssf/signing-keys/rotate` (list with `GET /admin/ssf/signing-keys`).
The old key stays in the key set for seven days, because SETs are signed
when they are queued and a poll receiver may fetch one days later.

## For receivers: subscribing

Everything starts at the transmitter metadata:

```sh
curl https://id.example.com/.well-known/ssf-configuration
```

```json
{
  "spec_version": "1_0",
  "issuer": "https://id.example.com",
  "jwks_uri": "https://id.example.com/ssf/jwks.json",
  "delivery_methods_supported": ["urn:ietf:rfc:8935", "urn:ietf:rfc:8936"],
  "configuration_endpoint": "https://id.example.com/ssf/streams",
  "status_endpoint": "https://id.example.com/ssf/status",
  "add_subject_endpoint": "https://id.example.com/ssf/subjects/add",
  "remove_subject_endpoint": "https://id.example.com/ssf/subjects/remove",
  "verification_endpoint": "https://id.example.com/ssf/verify",
  "authorization_schemes": [{ "spec_urn": "urn:ietf:rfc:6749" }],
  "default_subjects": "ALL"
}
```

For an issuer with a path (`https://id.example.com/tenant`) the document is
at `https://id.example.com/.well-known/ssf-configuration/tenant` (SSF §7.2).

### 1. Get a token

```sh
TOKEN=$(curl -s https://id.example.com/oauth/token \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d grant_type=client_credentials -d 'scope=ssf.manage ssf.read' | jq -r .access_token)
```

### 2. Create a stream

Push — Hekatekey POSTs every SET to your endpoint, with your
`authorization_header` as the `Authorization` header:

```sh
curl https://id.example.com/ssf/streams -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{
    "events_requested": [
      "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
      "https://schemas.openid.net/secevent/caep/event-type/credential-change",
      "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
    ],
    "delivery": {
      "method": "urn:ietf:rfc:8935",
      "endpoint_url": "https://receiver.example.com/ssf/events",
      "authorization_header": "Bearer <a secret your endpoint checks>"
    },
    "description": "Acme SaaS"
  }'
```

Poll — leave `delivery` out (or send `{"method": "urn:ietf:rfc:8936"}`); the
answer's `delivery.endpoint_url` is your stream's own poll endpoint:

```json
{
  "stream_id": "3f1c…",
  "iss": "https://id.example.com",
  "aud": "<your client id>",
  "events_supported": ["…every event type Hekatekey sends…"],
  "events_requested": ["…what you asked for…"],
  "events_delivered": ["…the intersection: what this stream carries…"],
  "delivery": {
    "method": "urn:ietf:rfc:8936",
    "endpoint_url": "https://id.example.com/ssf/poll/3f1c…"
  },
  "min_verification_interval": 10
}
```

Event types Hekatekey does not send are accepted in `events_requested` and
simply never delivered. `aud` is your client id; it never changes. The
`authorization_header` is stored sealed and never returned.

The rest of the API is SSF 1.0 §8.1 as written: `GET /ssf/streams`
(`?stream_id=` for one, none for all of yours), `PATCH` (change what you
name), `PUT` (replace everything you supply), `DELETE ?stream_id=`,
`GET`/`POST /ssf/status` (`enabled`, `paused` — events are held — or
`disabled` — events are dropped; 403 while an administrator has the
stream stopped), and `POST /ssf/subjects/add|remove` (409 beyond
`ssf.maxSubjectsPerStream`).

A removed subject keeps its place in that count, since it says what the stream
leaves out. A receiver whose subjects come and go for long enough reaches the
limit: raise `ssf.maxSubjectsPerStream`, or replace the stream with a new one.

A stream an administrator stopped before the version that tells their stops
from the receiver's counts as stopped by the receiver, who may resume it. Stop
it again after the upgrade to hold it.

### 3. Verify the stream

```sh
curl https://id.example.com/ssf/verify -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"stream_id": "3f1c…", "state": "abc"}'
```

A verification SET arrives on the stream with `"state": "abc"` echoed and
`sub_id` `{"format": "opaque", "id": "<stream_id>"}`. Requests closer
together than `min_verification_interval` get 429 with `Retry-After`.

### 4. Receive

**Push**: answer `202 Accepted`. Answer `400` with an RFC 8935 error body
(`{"err": "invalid_key", "description": "…"}`) to refuse one SET for good.
Anything else (5xx, timeouts, 429 — `Retry-After` is honored) is retried
with exponential backoff (2 s, 4 s, 8 s, … up to 10 minutes) until
`ssf.push.maxAttempts`; the same SET, byte for byte, every time.

**Poll** (`POST` to your `endpoint_url`, same bearer token):

```json
{ "maxEvents": 10, "returnImmediately": false, "ack": ["<jti>", "…"],
  "setErrs": { "<jti>": { "err": "invalid_key", "description": "…" } } }
```

The answer is `{"sets": {"<jti>": "<SET>"}, "moreAvailable": true}`. SETs
you do not acknowledge come back in the next poll. `ack` and `setErrs`
together name at most 1000 SETs; more is a `400`. With
`"returnImmediately": false` an empty poll waits up to
`ssf.poll.maxWaitSeconds` for a SET.

**Validate every SET** against the `jwks_uri` keys: `alg` RS256, `typ`
`secevent+jwt`, `iss` the issuer, `aud` your client id. Deduplicate by
`jti` — delivery is at least once. SETs have no `sub` and no `exp`; the
subject is in `sub_id`.

### Okta-, Entra- or Apple-style receivers

Enterprise receivers built on SSF 1.0 and the CAEP interoperability
profile — the kind identity providers, device-management and threat
platforms ship — configure a transmitter from exactly the pieces above.
Their console fields vary (check the vendor's documentation); what they ask
for maps like this:

- **Transmitter / issuer URL**: the issuer (`https://id.example.com`); they
  fetch `/.well-known/ssf-configuration` themselves.
- **Authentication**: a client id and secret for the client-credentials
  grant, with scopes `ssf.manage ssf.read` — create an OAuth client (or an
  API key) in the organization whose accounts the receiver should hear
  about. A receiver that only takes a static bearer token can use an API
  key with those scopes.
- **Subject format**: they match accounts by `iss_sub` (the `sub` Hekatekey
  puts in tokens) or by `email`; set `ssf.subjectFormat` to what the
  receiver expects. The CAEP interoperability profile accepts both.
- **Events**: at least `session-revoked` and `credential-change`, the two
  every CAEP receiver consumes.

The receiver then creates its own stream, verifies it, and — for push — hands
Hekatekey its endpoint and the `authorization_header` to present.

## What is sent

| Event type | Sent when | Organizations told |
|---|---|---|
| CAEP [`session-revoked`](https://openid.net/specs/openid-caep-1_0-final.html#section-3.1) | a user signs out or ends one of their sessions; an owner/admin ends a session or signs a member out; a member is suspended, removed or leaves; the password is changed (the other sessions) or reset (all); a platform operator disables the account; the organization is suspended, or a realm administrator signs everyone out (subject: the organization); a refresh token is reused (the grant is revoked, `initiating_entity: policy`) or revoked by its application (RFC 7009); an access token is revoked together with tokens exchanged from it (a delegation ended); switching organization ends the previous session; a new sign-in at the authorization endpoint (e.g. `prompt=login`) replaces the browser's session; SCIM deactivates, deletes or sets the password of a member; an agent's kill switch or the deletion of its client (subject: the agent) | the session's (or the member's, or the agent's) organization; every organization of the account when it is account-wide |
| CAEP [`session-established`](https://openid.net/specs/openid-caep-1_0-final.html#section-3.6) | sign-in (with `amr` `["pwd"]`, or `["pwd", "otp", "mfa"]` after a TOTP code; also with a passkey, on a device, through an identity provider or CIBA), also on the hosted pages of the authorization endpoint; sign-up, accepting an invitation | the session's organization |
| CAEP [`credential-change`](https://openid.net/specs/openid-caep-1_0-final.html#section-3.3) | password changed, reset or set through SCIM (`password`, `update`); authenticator app enrolled (`app`, `create`) or removed (`app`, `delete`); a passkey added or removed | every organization of the account |
| CAEP [`assurance-level-change`](https://openid.net/specs/openid-caep-1_0-final.html#section-3.4) | authenticator app enrolled (`NIST-AAL` `nist-aal1` → `nist-aal2`, `increase`) or removed (`decrease`) | every organization of the account |
| CAEP [`token-claims-change`](https://openid.net/specs/openid-caep-1_0-final.html#section-3.2) | a member's role changes, also by ownership transfer or SCIM (`{"claims": {"role": "admin"}}`) | that organization |
| RISC [`account-disabled`](https://openid.net/specs/openid-risc-1_0-final.html#section-2.2) | a platform operator disables the account (every organization); an owner/admin suspends the member, or SCIM deactivates it (that organization); an agent's kill switch (subject: the agent). An agent stops with its sponsor: the sponsor's active agents get this event and `session-revoked` too | as said |
| RISC [`account-enabled`](https://openid.net/specs/openid-risc-1_0-final.html#section-2.3) | the account is re-enabled; the membership is reactivated (also by SCIM); so do the active agents the member sponsors | as said |
| RISC [`account-purged`](https://openid.net/specs/openid-risc-1_0-final.html#section-2.4) | a member is removed from, or leaves, the organization, or SCIM deletes it (with the account, when the organization owned it) — for that organization's receivers the account is gone; an agent's client is deleted (subject: the agent) | that organization |
| RISC [`identifier-changed`](https://openid.net/specs/openid-risc-1_0-final.html#section-2.6) | the account's email changes (today: through SCIM). The subject names the old email, `new-value` the new one | every organization of the account |
| SSF `verification` | the receiver asks (`POST /ssf/verify`) | the stream |
| SSF `stream-updated` | an administrator pauses, disables or re-enables the stream | the stream |

Every CAEP event carries `event_timestamp` (when it happened, not when it
was sent), `initiating_entity` (`user`, `admin`, `policy`) and a
`reason_admin` in English. Every SET carries `txn`: the id of the underlying
event, shared by every SET (on every stream) about it.

**Subjects** (`sub_id`, RFC 9493):

- `iss_sub` (default): `{"format": "iss_sub", "iss": "<issuer>", "sub": "<user id>"}`.
- `email`: `{"format": "email", "email": "<address at the time of the event>"}`.
  An account without an email is named as `iss_sub`.
- `complex`: `{"format": "complex", "user": <iss_sub>, "session": {"format": "opaque", "id": "<session ref>"}, "tenant": {"format": "opaque", "id": "<organization id>"}}`
  — `session` when the event is about one session (it is the session's
  public reference, the same one the session admin API shows — never the
  session id), `tenant` when it happened in one organization.
- An agent has no email: it is always named by the `sub` of its tokens,
  `{"format": "iss_sub", "iss": "<issuer>", "sub": "<agent id>"}` (as the
  `application` member, with `tenant`, in the `complex` format).
- An organization-wide event (a suspended organization) is always complex:
  `{"format": "complex", "tenant": {"format": "opaque", "id": "<organization id>"}}`.

**Which accounts a stream hears about**: with `default_subjects` `ALL`,
every account of the receiver's organization except subjects the receiver
removed; with `NONE`, only subjects it added. A subject can be added in any
format — email, `iss_sub`, an opaque user id, `aliases`, or a complex
subject (`user` plus `tenant`, say) — and matches whatever format the SETs
use. Adding an unknown account succeeds and tells nothing about whether it
exists. A stream carries events that happen after it was created, never a
backlog from before.

## Delivery guarantees

- **Durable and at least once.** Emitting an event writes it to an outbox
  in Postgres. The worker turns each outbox row into one queued SET per
  stream that wants it, exactly once (in the transaction that marks the row
  done). A SET leaves the queue only when a push receiver answers 202 or a
  poll receiver acknowledges it; a retried SET is byte-identical, so
  receivers deduplicate by `jti`.
- **In order per stream.** A push stream sends its oldest SET first and
  nothing behind it until that one is delivered or given up on; a poll
  returns oldest first.
- **Paused holds, disabled drops.** A paused stream keeps its queue and
  delivers it in order when enabled again; a disabled stream holds nothing
  (its queue is dropped the moment it is disabled). A stream-updated
  announcement is always sent.
- **Given up after `ssf.push.maxAttempts`** (default 10: about 17 minutes of
  backoff). The failure is logged and kept for a week; the stream moves on.
- **Kept for 30 days.** A SET nobody collects — a poll stream nobody
  polls, a stream left paused — is dropped 30 days after it was queued.
- **Latency.** The worker wakes on every event emitted in its own process,
  and otherwise looks every 2 seconds.
- **Emission is best effort only in one window**: the event is written
  right after the change it describes commits, not in the same
  transaction. A crash between the two loses that one event (logged at
  `error` if the write fails).

## Security properties

- SETs are signed RS256 with keys only this transmitter uses, never with
  the access-token keys, and typed `secevent+jwt`: no SET can be replayed as
  an access token or an ID token, and no token as a SET.
- A receiver only ever gets events about its own organization, and only on
  its own streams; stream ids cannot be probed (404, never 403).
- The push client verifies the receiver's TLS certificate (no setting turns
  that off), follows no redirects, and never connects to a private, loopback,
  link-local or metadata address the operator did not allow in
  `[outbound]` (see
  [Outbound connections](configuration.md#outbound-connections), also for
  what a proxy changes).
- The push `authorization_header` is sealed at rest under the
  key-encryption key and never returned by the API or logged.
- No SET carries a credential: sessions are named by their public
  reference, never by the session id.

## For developers: emitting events

A feature that detects something a receiver should hear about calls one
function — nothing about streams, formats or signing:

```rust
use hekatekey_identity::security_event::{
    EventSubject, InitiatingEntity, SecurityEvent, SecurityEventKind,
};

state
    .emit_security_event(
        SecurityEvent::new(
            SecurityEventKind::AccountDisabled { reason: None },
            EventSubject::user(user_id, email).in_org(org_id),
            vec![org_id], // who may learn about it: an allow list
        )
        .initiated_by(InitiatingEntity::Admin)
        .reason_admin("en", "Deprovisioned by SCIM"),
    )
    .await;
```

`hekatekey_server::ssf::events` has ready-made helpers for the common cases
(`session_revoked`, `sessions_revoked`, `credential_changed`,
`account_disabled`, `account_purged`, …). A new *kind* of event is a variant
of `SecurityEventKind` plus its URI and payload; add its URI to
`EMITTED_EVENT_TYPES` in the change that starts emitting it, or no stream
will ever deliver it. `credential-compromise` is defined but not
advertised: nothing built in detects it.

A host embedding the server can take every event itself with
`HekatekeyState::with_event_sink` (the one event seam: SCIM, agents and
token revocation publish through it too).

## What is not implemented

- **Receiving** signals (Hekatekey as an SSF receiver, revoking sessions when
  a customer's IdP says so).
- `device-compliance-change` and `risk-level-change` (no device inventory,
  no risk engine), `session-presented` (it would be one event per request).
- `inactivity_timeout` (streams never expire), `critical_subject_members`,
  the legacy `/.well-known/risc-configuration`.
- Encrypted SETs (JWE); SETs are signed, and travel over TLS only.
- Pairwise subjects in SETs: `iss_sub` uses the account's public id.
- Choosing the subject format per stream (it is deployment-wide).
