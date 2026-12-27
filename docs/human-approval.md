# Human approval for agents: CIBA + rich authorization requests

An AI agent should not be trusted with standing permission to pay
suppliers. It should ask, each time, and a person should see exactly what
is being asked — "pay R$ 500.00 to Supplier Y" — and approve it from
wherever they are. The agent then gets a token for that one thing: bound
to its key, naming it as the actor, carrying the approved payment and
nothing more.

Hekatekey builds this from three standards:

- **CIBA** (OpenID Connect Client-Initiated Backchannel Authentication
  Core 1.0): the agent asks through the back channel; the person approves
  on another device; the agent polls for the result.
- **RAR** (RFC 9396, rich authorization requests): the request carries
  `authorization_details` — structured, validated against a schema the
  deployment registered, shown to the person in words, and carried into the
  token.
- **DPoP** (RFC 9449) and **token exchange's `act` claim** (RFC 8693): the
  token only works with the agent's key, and says who acts for whom.

## 1. Register the type of thing that can be approved

Types are part of the settings (see
[configuration.md](configuration.md#device-authorization-ciba-and-rich-authorization-requests)),
globally or per organization. A payment, with a schema and how to show it:

```json
{
  "ciba": { "enabled": true },
  "authorizationDetails": {
    "types": [{
      "type": "https://hekatekey.dev/rar/payment-initiation",
      "name": "Payment",
      "description": "A single payment an agent may make on your behalf",
      "schema": {
        "type": "object",
        "required": ["instructedAmount", "creditorName"],
        "properties": {
          "instructedAmount": {
            "type": "object",
            "required": ["currency", "amount"],
            "additionalProperties": false,
            "properties": {
              "currency": { "type": "string", "minLength": 3, "maxLength": 3 },
              "amount": { "type": "string", "minLength": 1, "maxLength": 20 }
            }
          },
          "creditorName": { "type": "string", "minLength": 1, "maxLength": 140 },
          "creditorAccount": {
            "type": "object",
            "additionalProperties": false,
            "properties": { "iban": { "type": "string", "maxLength": 34 } }
          },
          "remittanceInformation": { "type": "string", "maxLength": 140 }
        }
      },
      "locations": ["https://payments.acme.example"],
      "display": {
        "title": "Pay {{ instructedAmount.currency }} {{ instructedAmount.amount }} to {{ creditorName }}",
        "fields": [
          { "label": "Account", "pointer": "/creditorAccount/iban" },
          { "label": "Reference", "pointer": "/remittanceInformation" }
        ]
      }
    }]
  }
}
```

`PUT /admin/settings` with this (an operator), or put the type in one
organization's `authorizationDetailsTypes`. A schema using a keyword the
validator does not enforce is refused when stored; an entry with a field
the schema does not declare is refused when requested.

`payments:initiate`, the scope of the example, must be in `scopeCatalog`, and in
`roleScopes` for the roles that may approve payments: a token never has a scope
that the role of the person approving does not hold.

## 2. Register the agent

An owner, admin or member registers an agent they sponsor, with its public
key and its ceiling, which for a member is their own role's scopes, then and later (see [configuration.md](configuration.md#token-exchange-and-agents)):

```http
POST /organizations/current/agents
Content-Type: application/json

{
  "name": "Payments bot",
  "description": "pays approved supplier invoices",
  "scopes": ["payments:initiate"],
  "resources": ["https://payments.acme.example"],
  "mayActFor": "sponsor",
  "jwks": { "keys": [ { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } ] }
}
```

The agent is an OAuth client (`clientId` in the response) that
authenticates with `private_key_jwt` and whose tokens are DPoP-bound. It
needs no CIBA registration: an agent may use CIBA in poll mode, but only
for the people its `mayActFor` covers — here, its sponsor.

## 3. The agent asks

```http
POST /oauth/bc-authorize
Content-Type: application/x-www-form-urlencoded

client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
&client_assertion=eyJhbGciOiJFUzI1NiJ9...   (iss = sub = clientId, aud = the issuer)
&scope=openid payments:initiate
&login_hint=ada@acme.example
&binding_message=PAY-4821
&resource=https://payments.acme.example
&authorization_details=[{"type":"https://hekatekey.dev/rar/payment-initiation",
    "actions":["initiate"],
    "instructedAmount":{"currency":"BRL","amount":"500.00"},
    "creditorName":"Supplier Y",
    "creditorAccount":{"iban":"BR1500000000000000000000000"}}]
```

```json
{ "auth_req_id": "4pZ...", "expires_in": 300, "interval": 5 }
```

Hekatekey checks, before anything reaches the person: the agent is live
(not disabled or expired, its sponsor still a member), may act for Ada,
asks for scopes and resources within its ceiling (an agent limited to
resources must name one), and the payment matches
the registered schema. Otherwise the agent gets an error (`access_denied`,
`invalid_scope`, `invalid_target`, `invalid_authorization_details`, ...)
and Ada is never bothered. The request is audited
(`authorization_requested`, with the agent and the payment).

A client that must prove the request itself (FAPI-CIBA) registers
`backchannel_authentication_request_signing_alg` and sends the same
parameters inside a signed `request` JWT (`aud` the issuer, `iss` the
client, `exp`, `iat`, `nbf`, `jti`).

## 4. The person learns of it

- **Email** (by default, `ciba.notifyByEmail`): "Payments bot (an
  agent) is asking for your approval … Pay BRL 500.00 to
  Supplier Y … Review it here: https://id.acme.example/approve/…". The
  link names the request, not a credential: the page still requires
  signing in as Ada.
- **Your own app**: plug an `ApprovalNotifier` into the server
  (`HekatekeyState::with_approval_notifier`) — a push notification, a
  chat message — and/or have your first-party app read the inbox:

  ```http
  GET /auth/approvals            (Ada's own session or first-party token)
  ```
  ```json
  [{
    "id": "0b7c…", "clientName": "Payments bot", "agentName": "Payments bot",
    "bindingMessage": "PAY-4821", "scopes": ["openid", "payments:initiate"],
    "authorizationDetails": [ { "type": "https://hekatekey.dev/rar/payment-initiation", "…": "…" } ],
    "described": [ { "name": "Payment", "title": "Pay BRL 500.00 to Supplier Y",
                     "fields": [ { "label": "Account", "value": "BR15…" } ] } ],
    "stepUpRequired": false,
    "approveUrl": "https://id.acme.example/approve/0b7c…",
    "expiresAt": "…"
  }]
  ```

  and decide with `POST /auth/approvals/{id}` `{"decision": "approve"}`.
  Only Ada's own session can decide — a token issued to an application
  (the agent's delegated token included) is refused, so an agent can
  never approve its own request. When the request asks for a stronger
  sign-in (`acr_values=urn:hekatekey:acr:2fa`) than the session has, or the
  session [needs a new one](configuration.md#when-a-sign-in-is-asked-for-once-more),
  `stepUpRequired` is true and approval happens on the page: deciding here
  answers 403 with `"code": "sign_in_again"`.

## 5. The approval page

`/approve/{id}` signs Ada in first when needed (password, second factor if
`acr_values` asks for one and she has one) and then shows who asks (the
client, and the agent with its purpose), the binding message to compare
with what the agent shows, the payment in words, and the scopes, with
**Approve** and **Decline**. The scopes are those that Ada's role and the
agent hold at that moment, and approving is for the ones the page shows: if
they changed since it was opened, nothing is decided and the page is shown
again. The inbox API has no such check: an approval there is for the scopes
held when it is made. See the screenshots `41-approve.png` and
`43-approve-dark.png` from the browser tests
([testing.md](testing.md#the-hosted-pages-in-a-browser)).

Approving starts a session for the grant (announced to Shared Signals
receivers as CAEP `session-established`) and is audited
(`authorization_granted`, with the channel — page or inbox — the agent and
the payment).

## 6. The agent gets its token

```http
POST /oauth/token
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs...   (a proof by the agent's key)
Content-Type: application/x-www-form-urlencoded

grant_type=urn:openid:params:grant-type:ciba
&auth_req_id=4pZ...
&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
&client_assertion=eyJ...
```

Before Ada decides: `authorization_pending` (and `slow_down` when polling
faster than `interval`); declined: `access_denied`; too late:
`expired_token`. Once approved:

```json
{
  "access_token": "eyJ...",
  "token_type": "DPoP",
  "expires_in": 600,
  "id_token": "eyJ...",
  "scope": "openid payments:initiate",
  "authorization_details": [{
    "type": "https://hekatekey.dev/rar/payment-initiation",
    "actions": ["initiate"],
    "instructedAmount": { "currency": "BRL", "amount": "500.00" },
    "creditorName": "Supplier Y",
    "creditorAccount": { "iban": "BR1500000000000000000000000" },
    "locations": ["https://payments.acme.example"]
  }]
}
```

The access token (RFC 9068) carries:

| Claim | Value |
|---|---|
| `sub` | Ada |
| `act` | `{"sub": "<agent id>", "kind": "agent"}` — the agent acts for her |
| `agent_id` | the agent |
| `cnf.jkt` | the agent's key: the token is useless without a DPoP proof by it |
| `aud` | `https://payments.acme.example` (and this server's own audience, for UserInfo, because `openid` was asked) |
| `scope` | `openid payments:initiate` (within the agent's ceiling) |
| `authorization_details` | the approved payment — only the entries whose `locations` include this token's audience |

The token is single-use in the sense that matters: the `auth_req_id` gives
tokens once; there is no refresh token for an agent; the token lives as
long as the access-token lifetime. A token request may narrow the details
(fewer `actions`), never widen them (`invalid_authorization_details`).

## 7. What the payment API checks

With [`hekatekey-resource`](../crates/hekatekey-resource/README.md) (or by
hand against the JWKS or introspection, which returns
`authorization_details` too):

1. The token verifies, is for this API (`aud`), is not revoked, and the
   request carries a DPoP proof by `cnf.jkt`.
2. `authorization_details` contains an entry of the payment type whose
   `instructedAmount` and `creditorAccount` are exactly those of the
   payment being made — not "some payment".
3. `act.sub` / `agent_id` for the audit trail on its side.

Pulling the agent's kill switch (`POST
/organizations/current/agents/{id}/disable`) ends every token issued
through it at once; so does Ada leaving the organization, or ending the
grant's session from her session list.

## The same without an agent

Any confidential client registered for the CIBA grant uses the same
endpoint (with `ping` or `push` delivery if it prefers not to poll). A
device without a keyboard uses the device grant instead
(`POST /oauth/device_authorization`, the person types the code at
`/device`), and may send the same `authorization_details`.
