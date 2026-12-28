# MongoDB storage backend: design

Status: `ports::storage` fills every store of `Storage`, and each passes the
same storage contract as on PostgreSQL. What the contract does not cover is
tested on PostgreSQL alone where a server test still uses SQL (section 8), and
there is no benchmark yet. Section 9 lists the steps.
Issues: #137 (MongoDB), #138 (Firestore through its MongoDB compatibility).

`crates/hekatekey-mongodb` builds a `hekatekey_identity::storage::Storage`, as
`hekatekey_postgres::storage` does. The server does not change. This document
says how each guarantee PostgreSQL gives is kept. Where the reasoning is that
of [dynamodb-design.md](dynamodb-design.md), it is referenced, not repeated.

## 1. Common subset

One crate serves both MongoDB and Firestore, so it uses only what both have.

| Feature | MongoDB | Firestore | Here |
|---|---|---|---|
| Multi-document transactions | replica set or sharded cluster | yes, optimistic by default | required; a standalone server is refused at start |
| Retryable writes | yes | no | not used: `retryWrites=false` is always set |
| Unique index on an optional field | partial index | no partial index | not used: section 3 |
| Changing `expireAfterSeconds` | `collMod` | no | not needed: `expireAfterSeconds` is always 0 |
| Read concern `linearizable` | outside transactions | yes | reads that authorize: section 5 |
| `_id` | any type but an array | string, integer, binary, object and a few more | string or binary UUID |
| Document size | 16 MiB | 16 MiB | no value is split |
| Nesting depth | 100 | 20 | documents from callers are stored as JSON text |
| Transaction lifetime | 60 s by default | 270 s, 60 s idle | long work is split: section 6 |

Sources: Firestore's [behavior differences](https://docs.cloud.google.com/firestore/mongodb-compatibility/docs/behavior-differences)
and [quotas](https://docs.cloud.google.com/firestore/mongodb-compatibility/quotas);
MongoDB's [production considerations](https://www.mongodb.com/docs/manual/core/transactions-production-consideration/)
for transactions.

### Tried on Firestore

The foundation of this crate ran unchanged on a Firestore Enterprise database,
on 2026-12-26 (#138), from a machine far from it:

| Tried | Result |
|---|---|
| Rust driver, signed in with a Google access token | connects; `hello` answers as a sharded cluster |
| Six transactions on one counter at once, the first creates it | all counted, in 11 runs |
| Five claims of one unique value at once | one wins, four are told it is taken |
| Two transactions that decide from one set | both commit without a lock document; with it, one is refused |
| Reads with `linearizable` | accepted, and as fast as with `majority` from there |
| A lease asked for four times at once | one holder |
| A TTL index with `expireAfterSeconds: 0` | an expired document was gone within minutes |
| Creating an index, on an almost empty collection | 45 to 75 s each, one after the other |
| A unique index on a field some documents lack | refused: a missing field counts as a value |
| `commitTransaction` sent again after it succeeded | error 112, without a label |

Two of these matter to the design:

- **A lost commit answer.** On MongoDB the repeated commit succeeds. Firestore
  answers that the transaction is gone, so the caller gets an error although the
  transaction was applied. It is never applied twice.
- **Slow indexes.** `migrate` renews its lease after each index, not only after
  each step, and an instance that waits does so for as long as the lease is
  being renewed.

Load-balanced connections omit `j: true` (section 7). Later additions on this
branch: `MONGODB-OIDC` machine-callback IAM auth with Google OAuth 2.0 access
tokens from ADC or the Cloud Run metadata server (`connect.rs`, `firestore.rs`),
retries on Firestore's code 112 `Aborted` catalog contention during `createIndexes`
and lease acquisition, and a 30 s migration lease heartbeat during slow index
batches.

## 2. Documents

The layout is document-oriented within the MongoDB + Firestore common subset
rather than a 1:1 mirror of PostgreSQL tables. Every collection and every
index has a real cost: creating an index on Firestore Enterprise takes 45 to
75 s (section 1), every secondary index amplifies writes on both backends, and
WiredTiger opens file descriptors per collection and index. At the same time,
unbounded sets (group members, sessions, refresh tokens, role mappings, audit
events) are never embedded arrays, so no document approaches the 16 MiB limit
or becomes a write bottleneck.

### Consolidation rules

1. **Bounded 1:1 extensions live inside their owner document**, with
   **fail-closed inclusion projections** (one canonical field list per
   collection) and **partial updates only** (`$set`/`$unset`, never
   `replace_one` on profile edits):
   - `oauth_clients` holds `registration_token_hash`, `keycloak_client_id` and
     `extras`. Its secret is apart, in `oauth_client_secrets` (`secret_hash` and
     the `sealed` secret, by client id), so no read of a client returns it.
     Updates of a profile are `$set`/`$unset` only. `oauth_client_policies`
     stays apart because a CIMD client may have a policy without being stored.
   - `realm_settings` (`_id = uuid(org_id)`, zero secondary indexes) holds each
     organization's 1:1 Keycloak realm fields (`realm_document`, `mail_server`
     with its sealed password, and `user_profile_config`). Keeping it separate
     from `organizations` adds zero Firestore index migration cost, keeps
     `organizations` small for the reads that ask whether one is there, and
     avoids write conflicts between realm settings edits and transactions that
     touch `organizations` (`authz_rev` / credential writes).
     Reads of `realm_settings` that do not need the mail password use an
     inclusion projection.
   - `refresh_families` embeds the DPoP key or mTLS certificate of its tokens
     (`dpop_jkt`, `tls_x5t_s256`), saving a collection and a round trip on every
     refresh rotation.
   - `mfa` embeds unused backup codes (at most 255), and `credentials` embeds
     the previous password hashes kept by policy; both stay separate from
     `users` so account profile queries never touch password hashes or TOTP
     seeds.
   - `signing_key_secrets` stays a tiny zero-secondary-index slot collection
     (`active:<alg>`, `next:<alg>`, `active:saml`, `next:saml`) so `_id`
     uniqueness enforces at most one active and one next key per algorithm.
   - **No unbounded arrays:** `client_scope_links`, `realm_default_scopes`,
     `keycloak_role_composites`, `keycloak_role_mappings`, and
     `service_account_groups` remain their own collections because neither
     PostgreSQL nor the storage contract caps their size today (and a default
     scope can belong to every client of a realm, making fan-out deletes unsafe
     under transaction limits). They are only candidates for embedding if an
     explicit shared bound and concurrency contract are added across all
     backends.
2. **Some collections of the same shape are one**, with a prefixed `_id` and a
   `kind`:
   - `ephemeral` holds sign-in interactions, pending logout confirmations and
     the ids of clients deleted a moment ago. Every read and use of the first two
     checks `kind` as well as `_id`, so that one can never stand for another.
   - `jwt_replay` holds the `jti` and proof keys already used. It has only `_id`
     and `ttl`: it is written most (`private_key_jwt`, DPoP, JAR).
   - The others keep a collection each: links to external accounts
     (`broker_federated_identities`, `saml_federated_identities`,
     `federated_identities`), requests and challenges (`pushed_requests`,
     `broker_auth_states`, `mfa_challenges`, `webauthn_challenges`,
     `saml_requests`, `saml_assertions`) and the records of the deployment
     (`schema`, `installation`, `seal`, and `deployment` with the subject salt).
     Joining them would save indexes, and needs a migration.
   - `logout_participants` has the OpenID Connect and the SAML clients of a
     session (`protocol`: `"oidc"` or `"saml"`), under one index for the worker.
     So whoever asks for the clients of one protocol filters by it.
   - `realm_required_actions` and `member_required_actions` store realm
     required-action policy and per-member pending actions; reads that decide
     sign-in flow run under `linearizable` / `of_one_moment!`.
   - `directory_components`, `directory_users`, `directory_groups`, and
     `directory_sync` store LDAP user-federation components, mappers, links,
     group markers, and sync state; `directory_users` links carry `org_id` and
     respect last-owner guards on suspension/deletion.
   - `authz_servers`, `authz_scopes`, `authz_resources`, and `authz_policies`
     store Keycloak Authorization Services state. Child documents are keyed by
     generation (`_id = "{server_instance_id}:{entity_id}"`) with an indexed
     `entity_id` field and `instance_id` target tags on references/owners so
     recreating a deleted client, role, group, scope, or member under the same
     ID never resurrects stale references. Deltas exceeding `MAX_TX_WRITES`
     (400 writes) stage a new generation copy-on-write in <= 400-document
     batches and swap atomically on `authz_servers.{instance_id, revision}`,
     leaving `Job::AuthzServer` to clean up the previous generation.
   - `MongoKeycloakImporter` (`store/keycloak_import.rs` and `partial.rs`)
     applies full, idempotent, `new_realm`, `partial`, and `dry_run` imports
     under a per-slug lock (`keycloak_import:<hash>`), planned in memory and
     written in one transaction or several (section 4, "Large writes").
3. **No redundant single-field indexes:** whenever a collection has a compound
   index whose leading field is `org_id` (such as `(org_id, 1, user_id, 1)` on
   `group_members` or `(org_id, 1, role, 1)` on `memberships`), no separate
   `(org_id, 1)` index is added: both MongoDB and Firestore satisfy leading
   prefix queries from the compound index.
4. **Secrets are not read by the way:** `realm_settings`, which has the password
   of the mail server, is read with inclusion projections defined in one place,
   and the lists of assets leave out `bytes`.

### Keys and types

- `_id` is the primary key: a UUID as binary subtype 4, a hash or `client_id`
  as a string. A composite key is one string, its parts joined by `:`, with
  outside strings as base64url SHA-256, so that no value can imitate another.
- Instants that decide something are integers in epoch microseconds, the
  resolution PostgreSQL keeps. A BSON date has only milliseconds.
- `ttl` is a BSON date and exists only for the TTL index.
- Emails, slugs and names are compared through a normalized field written by
  Rust. Collations are not used.

## 3. Uniqueness

A primary key is unique by itself, and so is a composite one (a membership, a
federated identity, a rate limit window). Every other unique value is a
document in the collection `unique`, whose `_id` is `<kind>:<hash>` and which
holds its owner. The hash is SHA-256 of the value's parts, each preceded by its
length, so parts cannot run into each other, the size is fixed and no email is
readable in a key. The document is inserted in the transaction that writes the
owner, and replaced in the transaction that changes the value. A duplicate key
error on it names the broken rule.

This replaces all unique indexes. An optional value, such as the email of an
account that has none, simply has no document, so no partial index is needed.

| Area | Unique value |
|---|---|
| Accounts | email, across the deployment |
| Organizations | slug; custom domain |
| Members | user name per organization, one for SCIM and Keycloak |
| Client names | per organization, one kind for OAuth client ids, Keycloak client ids and SAML entity ids |
| Identity providers | alias per organization, one kind for OpenID Connect and SAML; one default provider per organization |
| Credentials found by hash | SCIM token, registration token |
| WebAuthn | credential id |
| Grants | device user code; CIBA approval id |
| SAML clients | name in the URL of an IdP-initiated sign-in, per organization |
| Signing keys | one active and one next for SAML; one active for security events |
| Shared signals | event id; delivery `jti`; stream and event |
| Keycloak | role name per organization and client; client scope name per organization; service account per client, and its user name per organization |
| Directories | LDAP external identity link per `(org_id, component_id, external_id)` |

Names that span two tables on PostgreSQL, where a lock and a query keep them
apart, are one kind here. A client whose ids are the same string takes it once.
PostgreSQL also lets the Keycloak id of one client be the OAuth id of another;
here the second one is refused. The names of the built-in clients are refused
before.

These are composite primary keys instead: a lockout, by account and organization
or none; a participant of a SAML session, by session and client; the settings
of an organization; an agent, by its client; a consent, by account, organization
and client; a resource server, by organization or none and URI; the private half
of a token or SAML signing key, by algorithm or `saml` and whether it is the
active or the next one. A registration token is a field of
its client, so that a rotation replaces it. A stylesheet, by scope, and a
template, by scope and page, have one document that says which version is active
and which is the last: so one is active at most, and each number is given once.

An invitation, a password reset, an MFA challenge, a WebAuthn challenge, an initial access token, an authorization code, a pushed request,
a device authorization and a CIBA request have the hash of their token, which
never changes, so one read finds them. A password reset has no unique value for
"one pending": the transaction that creates one increments `rev` on the account
and ends the others.

An account linked to an external subject is named after the subject and what
vouches for it. For the issuer of an assertion that is the organization and the
issuer. For an identity provider it is the `epoch` of its subjects, a random id
on the provider. A change after which a subject may be another person gives the
provider another `epoch`: every link of the former one ends in that one write,
however many there are. A job deletes them (section 6). The tokens kept on a
link have an epoch in the same way, for a change that ends them and not the
link. Every write tied to a read of the provider (`ProviderVersion`) also
increments `rev` on the provider document, so it conflicts with any concurrent
update or deletion of the provider — including changes that keep `epoch` (such
as disabling it or rotating its certificates) — and retries against the new
`updated_at`.

The `unique` document of a user code or an approval id has the `ttl` of its
owner, and no one releases it before. A code that expired is therefore taken a
little longer, and the caller draws another one.

Values are normalized as the code compares them today:

| Value | Normalized by |
|---|---|
| Email | lowercase |
| User name | `user_name_key` |
| Slug, provider alias | lowercase |
| Custom domain | `custom_domain::host_name` |
| Device user code | `normalize_user_code` |
| Anything else | nothing: compared exactly |

The name of a group is not unique: two parents may each have a child of the same
name, and only SCIM refuses a second one. Section 4 has the lock for it.

### Finding by a unique value

`linearizable` holds only for a read by `_id`, and most credentials are found by
something else. So every such lookup has two steps:

1. Read the `unique` document by its `_id`, for the owner.
2. Read the owner by its `_id`, with `linearizable`, and check that it still has
   the value.

The second step decides, so the first needs no more than `majority`. If it was
out of date, the lookup finds nothing, and never something revoked. One function
does both, and the stores have no other way to look up by such a value.

A store added later brings its unique values into this table, and a contract
scenario that writes each of them twice.

### Names and emails

A user name may not be the email of another account of the deployment. Names
and emails are different kinds above, so neither insertion would notice the
other. Both transactions therefore also increment `rev` on one document per
string, `login:<hash>`, before checking. The string is normalized with
`user_name_key` for both, or two spellings of one letter would not meet; an
email that cannot be a user name needs no such document. Taking a name and
taking the same string as an email then conflict, whichever organizations they
are in.

An account without an email belongs to one organization. The transaction that
adds a member checks this after locking the account (section 4).

## 4. Transactions and locks

Transactions run with read concern `snapshot` and write concern `majority`.
Snapshot isolation allows *write skew*: two transactions read the same set,
each changes a different document, and both commit. A group could be deleted
because it has no children while a child is added to it.

**Rule: a transaction that decides from what it read must write to it.** When
the decision depends on one document, the transaction updates that document,
if only its revision `rev`. When it depends on a set, it increments `rev` on
the document that owns the set. The second transaction then conflicts, runs
again and sees the first one's result.

| PostgreSQL | Here |
|---|---|
| Row lock on a code, device, CIBA request or consent | a transaction that reads it and writes to it, if only `rev` |
| Row locks on a refresh token and its family | `rev` of the family |
| Row lock on a lockout | `rev` of the lockout |
| Row lock on an account (password reset, joining an organization, a sign-in linked to a directory) | `rev` of the account |
| Row lock on a membership | `rev` of the membership, also when the transaction leaves it as it was |
| Row lock on an identity provider (`ProviderVersion`) | `rev` of the provider (leaves `updated_at` unchanged, conflicts with updates and deletions) |
| Row lock on a password | `rev` of the account |
| Advisory lock on an organization's client names, provider aliases | none: one kind in `unique` |
| Advisory lock on an organization's group names; advisory lock per organization (SCIM, user names) | `authz_rev` of the organization, which every write to a membership, a group or a member of a group changes (section 5) |
| Advisory lock for the installation, token signing keys, SAML keys, security event keys, a template | `rev` of a lock document of that name |
| Advisory lock per slug (Keycloak import) | `rev` of a lock document of that slug |
| Advisory lock per receiver (limit of its event streams) | `rev` of a lock document of that receiver |
| Advisory lock for migrations and pruning | a lease with an owner and an expiry |
| `FOR UPDATE SKIP LOCKED` (outbox, deliveries, logouts) | a lease taken with `findOneAndUpdate` |

The rule of the last owner is checked in the transaction that ends or lowers an
ownership. It reads all owners and changes one, and conflicts with every other
such change through `authz_rev`. Suspending a member has to do the same, also
when their account is disabled: enabling an account does not touch the
organization.

A lease does not stop a slow owner whose lease ran out, so migrations are
idempotent, pruning only deletes what is expired, and a delivery may be sent
twice. PostgreSQL also sends again after a crash; receivers deduplicate by
`jti`.

### Large writes

A Keycloak import can write far more than the 500 documents that Firestore
allows in a transaction. `plan.rs` runs the body of the transaction against a
copy in memory: it reads the database, sees its own writes and writes nothing.
A dry run and an import that is refused end there. The result, one write for
each document, is then applied in batches of at most 400 documents and 8 MiB.
Each batch is a transaction that first compares every document it changes or
marks (`touch`, `lock`) with what the plan read, or with what the previous batch
left: with the rule above, that is what a transaction would have checked. If one
differs, the import is planned again, at most 8 times, and then answers with
`Error::Conflict`.

What fits in one batch is atomic. Otherwise:

- **A new realm** is all or nothing. The batches write it without its
  organization, so that nothing in it can be used, and the last one adds the
  organization. The first one leaves `Job::Import`, each other one puts it off,
  and the last one deletes it. If a batch fails, the job deletes what was
  written, also the accounts the import created, and then releases the slug. If
  the instance ends, the pruner does that ten minutes after the last batch.
  Until then the name reads as taken.
- **Into a realm that exists**, each client, role, group, user or service
  account is written whole, and so is what ends the sign-ins it changes. Every
  batch changes `authz_rev`, and does not take effect if anyone else did. What
  is written about an owner comes last, when the new owners are there. When the
  import fails between two batches, the first ones stay, and running it again
  does the rest. PostgreSQL would have written nothing.
  What clients may put in tokens is written in this order: each client with its
  mappers and its full scope flag, without the client scopes and role scope
  mappings it loses; the roles, without the composites they lose; each client
  scope with its mappers and mappings; and only then what is added to clients
  and roles. So between two batches no client has more than it had or than the
  export gives it. A client scope without a mapping is for every user:
  its last old mapping goes in the batch that writes the first new one.
- **A partial import** writes all it replaces, except users, in one batch, and
  each user it replaces in one batch. If it fails after that, it answers with
  `Error::Conflict` and says that a part was written. Consents, codes, sessions
  and tokens of what is replaced go before, when there are too many of them for
  that batch. When more than 200 members lose something, their sign-ins are
  ended in the batches right after.
- **The authorization settings of a client** are seen all at once: more than 300
  changes are written as a new generation.

An item that alone needs more than 400 writes, such as the replacement of
hundreds of clients in one request, is refused before anything is written.

### Single-document atomic operations

Multi-document transactions (`startTransaction` / `commitTransaction`) are used
whenever an operation spans multiple documents, creates or rotates a credential
under a live parent (requiring `tx.touch` on the parent — see section 5), or
checks another collection atomically. A single-document atomic write
(`insert_one`, `update_one`, or `find_one_and_update`, ACID on both MongoDB and
Firestore) is used **only** when the operation either has no live parent to
check or strictly revokes / records consumption:

- **No live parent to check:** `create_pushed_request` (`insert_one`),
  `jwt_replay::record` (`insert_one` / conditional `update_one` on expiry),
  `rate_limit::hit` (`find_one_and_update` upsert), and
  `WebAuthnStore::consume_challenge` / `consume_challenge_by_value` when
  neither `org_id` nor `user_id` is set (conditional `find_one_and_update`
  filtering by `_id`, `kind`, `consumed_at: null`, and `expires_at > now`).
- **Strictly revoking or recording consumption/usage:**
  `AuthorizationCodeStore::record_issued` (`find_one_and_update` with
  `ReturnDocument::Before`), `mfa_challenge::{consume,record_failed_attempt}`,
  `mfa::{verify_totp_code,consume_backup_code}`, `client::revoke`,
  `agent::disable`, `initial_access_token::revoke`, and `oauth_client::touch`.
- **Creating or rotating credentials under a parent (`set_secret`,
  `rotate_client_secret`, `create_client`, `create_agent`, etc.):** must run in
  a transaction that touches the parent (`tx.touch(ORGANIZATIONS, ...)` or
  `tx.touch(USERS, ...)`) so no credential can be created or rotated after the
  parent is deleted, preserving the safety of parallel authorizing reads.

### Retries

- `TransientTransactionError`: the whole transaction runs again, from its first
  read, with jittered backoff, at most 8 times. Then `Error::Database`.
- `UnknownTransactionCommitResult`: only the commit is repeated, at most 4
  times and for about 15 s. The transaction is not run again, because it may
  have been applied. If no commit reached the server, it keeps the documents
  locked until it gives the transaction up, after 60 s by default.
- A single write outside a transaction is not repeated when its answer is
  lost. The caller gets an error, as when a PostgreSQL connection drops.
- A duplicate key in `unique`, or on the primary key of something the caller
  creates, is an answer and is not retried. On a document that a transaction
  creates only because it was missing (a first lockout, a lock document, a rate
  limit window), it means another transaction created it first: this one runs
  again and finds it. Otherwise the second of two simultaneous wrong passwords
  would be an error, or would not be counted. Each such write is marked in the
  code; the default is not to retry.
- `ON CONFLICT DO NOTHING` has no equivalent inside a transaction: a duplicate
  key ends it. Default client scopes, the built-in client's roles, the subject
  salt, the first settings and memberships that may exist are read first, and
  inserted as missing. So are the first settings that `SettingsStore::replace`
  writes: of two at once, the second runs again, finds them, and answers that
  the version is another.
- A failed condition is an answer, never retried.

Random values (tokens, ids) are generated before the first attempt, so a
repeated transaction writes the same ones.

## 5. Revocation

A revocation is acknowledged only after a majority has it. A read must then see
it from any instance.

Read preference `primary` is not enough. MongoDB documents that a former
primary, cut off by a network partition, may [for a moment still believe it is
the primary](https://www.mongodb.com/docs/manual/reference/read-concern-linearizable/)
and answer from old data. Read concern `majority` does not exclude this.

**Decision:** reads that authorize a request use read concern `linearizable`,
by `_id`, with a time limit. If no majority answers in time, the request fails.

| Read | Read concern |
|---|---|
| Session, all of it: also how and when it signed in | `linearizable` |
| Invitation, password reset | `linearizable` |
| Refresh family, with its key and certificate; denied access token | `linearizable` |
| Any account signing in or acting: enabled, password hash, second factor, passkeys, required actions, and when its sign-ins in progress ended | `linearizable` |
| Lockout | `linearizable` |
| Membership, organization, and its `tokens_not_before` | `linearizable` |
| Agent, and its sponsor's account and membership | `linearizable` |
| Client: enabled, its secrets, token settings and policy | `linearizable` |
| Consent; device or CIBA request shown or looked up | `linearizable` |
| API key, SCIM token, initial access token, registration token | `linearizable` |
| Roles that allow administration: platform administrators, realm and client roles, groups, service accounts | below |
| Identity provider and SAML client: enabled, addresses, certificates | `linearizable` |
| Account linked to an external subject | `linearizable` |
| Event stream, before each poll or delivery | `linearizable` |
| Code, refresh token, challenge, pushed request; a poll, a decision and the use of a device or CIBA request | none of its own: the write that consumes it needs a majority |
| Resource server, settings, signing keys, hosted pages | `majority`: most are cached by the server, see below |
| Lists for administration | `majority` |

`linearizable` costs a round trip to the other members on each of these reads.
The benchmark is to report it separately. It is not available inside a
transaction, so a transaction that only reads never authorizes anything by itself.

To avoid multiplying latency on the hot path (especially on remote Firestore or
multi-AZ replica sets):

- **Parallel parent checks:** whenever the caller already supplies `org_id`
  and/or `user_id` (such as `get_client`, `get_consent`, `get_membership`,
  `get_group`, `of_org`, or `tokens.get`), the `linearizable` reads of the
  target document and its parent(s) (projected to `{ "_id": 1 }` on liveness
  checks) may run concurrently (`try_join!`) in one round trip **if and only
  if** every write that creates or rotates a credential on the target conflicts
  with parent deletion (`tx.touch` on the parent in the same transaction). Under
  that invariant: (1) any parent deletion finished before the read starts is
  seen by the `linearizable` parent read, and (2) for a concurrent parent
  deletion, any child state observed by the read was committed before the
  parent was deleted, so there was a real instant during the call at which both
  parent and child were live. Where a child write does not touch its parent,
  parent liveness is read after the child or the child write is hardened to
  touch the parent first.
- **Re-verifying ownership after two-step lookups:** whenever a lookup first
  queries a secondary index or `unique` with `majority` and then re-reads by
  `_id` with `linearizable` (such as `Unique::find`, `get_agent`, or
  `tokens.get`), it must re-check on the linearizable document that the unique
  value and owner (`org_id`, `user_id`, `provider_id`) still match.

### Roles

The roles of a caller come from many documents: groups and their parents,
composite roles, service accounts. `linearizable` promises nothing about a
query over them. Instead, the organization has an `authz_rev`:

1. One transaction reads `authz_rev` and everything the roles come from, and
   commits. All of it is from one moment.
2. `authz_rev` is read again, with `linearizable`. If it is the same, nothing
   changed since, and the roles are current. If not, start again, at most 5
   times; then the request fails.

`authz_rev` is a new random value at every change, not a counter: a change that
was lost in a failover and another one after it cannot look the same.

It changes in the transaction of every write to a role, a composite, a mapping
of roles to a member, group or service account, a group's parent or members, a
service account or a membership. This includes deletions that remove any of
these, the import, and an OAuth client that loses the `client_credentials`
grant. `add_composite`, `remove_composite` and `set_service_account_group` are
not given the organization, and read it first. A write in bulk, such as a SCIM
request with many members, changes it once.

Platform administrators are one document per account, read with `linearizable`.

The passkeys of an account are listed the same way, with a `passkeys_rev` on the
account: whether it has one decides what a sign-in asks for.

### Lists of sessions

`KeycloakStore` lists and counts the sessions of a realm, online and offline, by
user, client or reference. PostgreSQL decides in SQL which of them still last.
Here a session or a family may be ended by a counter on another document, with
nothing written to it yet, so a filter alone would list what has ended. Each
query therefore:

1. reads what may last, by organization, in the order of an index: newest first
   for a list, by client and session for a count;
2. takes 30 at a time and reads the accounts, sessions, clients and tokens they
   depend on, by `_id` or an index;
3. decides with the functions of the domain that also accept a token
   (`SessionLife::is_active`, `is_refresh_token_active`);
4. stops when the page is full.

An offline session comes where its oldest usable family does, so it is listed
when that one is read, and what its other families say is read then. No more
than a page and one batch is in memory. A count reads every session of the
organization that may last, and so does a list that finds few: a reference is a
hash, and no index has it. The reads are `majority`, one after another, so
a session that ends meanwhile may still be listed.

### Caches in the server

No read concern reaches a value the server already holds. This is the same on
every backend:

| Cached | For at most | Effect |
|---|---|---|
| Settings | 10 s | a changed policy applies late on other instances |
| Signing keys | 60 s | a retired key is accepted that much longer by other instances |
| Verified client secret | 300 s | none on revocation: it is used only if the stored hash, read for that request, is unchanged |

### Revoking many things

The sign-ins in progress of an account end by a time, `sign_ins_since` on the
account. Removing its password or second factor, or replacing its backup codes,
writes it in the same transaction, and never earlier than the last one. The step
that adds the sessions compares it when one is created, and has the same time
for each membership, which outlives it. No session is exempt from it, so there
is nothing to order between the times of an account and of its memberships.

Revoking many things at once (all sessions of a user, all tokens of a client)
is `updateMany` in one transaction, as in PostgreSQL. A session created by a
sign-in at the same moment could be missed by it. So creating a session
increments nothing, but copies the revocation counter of its account and
organization, and revoking increments that counter: a session with an old
counter is revoked. The reasoning and the list of counters are those of
dynamodb-design.md, section 5, and one more: `offline_family_epoch` on the
session, for `revoke_offline_families`. Disabling an agent is one write, however
many tokens it has.

A session revoked only by its counter has no `revoked_at`, and the logout of its
clients would never be sent. So every such revocation also leaves a `work`
document, and the pruner marks what the first pass missed ten minutes later, as
in section 6. Whatever marks or deletes a session also marks its OpenID Connect
and SAML clients as ended, in the same transaction. The workers that send the
logouts then find them in one collection, without joining the sessions, and
lease each with `findOneAndUpdate`.

## 6. Deletes and expiry

There are no foreign keys. Deleting an organization, account or client:

1. One transaction deletes the parent, releases its `unique` documents and adds
   a `work` document. The parent now reads as not found. Its id cannot be used
   again until the `work` document is gone.
2. The children are deleted in batches of 30 (`work::BATCH = 30`, staying
   within Firestore Enterprise's 30-element `$in` filter limit and 500-write
   transaction cap), normally in the same call. If it is interrupted, the pruner
   continues from the `work` document. Each batch is a transaction that also
   writes that document, found by its `nonce`: a batch that comes late, when
   the document is gone and the id may be used again, deletes nothing.
   Dedicated jobs handle deleted organizations, accounts, groups, identity
   provider epochs, revoked session/family sweeps, SAML logout participants,
   LDAP directory components (`Job::DirectoryComponent`), and disabled/replaced
   authorization server generations (`Job::AuthzServer`), and new realms whose
   import did not end (`Job::Import`).

A `work` document that fails is tried again ten minutes later, behind the
others, so that failing ones do not hold up the rest.

A read of a child that can grant access therefore also reads its parent.

A child can be created while its parent is being deleted, after the last batch.
Creating one does not touch the parent, because all sign-ins to an organization
would then conflict with each other. Instead the `work` document stays, and the
pruner deletes the children once more ten minutes later, which is longer than
any transaction can last. Until then such a child grants nothing.

Memberships and groups are the exception: creating one changes the
organization's `authz_rev`, and so conflicts with the deletion.

Children with documents in `unique` (a client, an identity provider, a role, a
token) release them in the transaction that deletes their batch. A service
account is also deleted when its client loses the `client_credentials` grant,
and must release its client and its user name then too, or the grant could not
be given back.

### Clocks

Expiry is always compared with the clock of the instance. PostgreSQL uses the
clock of the database in some queries and that of the instance in others.
Instances must be synchronized (NTP). An expiry can be off by the difference
between two instances. Revocation uses counters and does not depend on clocks,
and leases last at least 60 s, much longer than the expected difference.

TTL indexes only clean up, and late. Every read compares `expires_at` itself.

## 7. Installation and versions

`Installer::migrate` creates the indexes and runs numbered, idempotent steps
under a lease; the number of the last one is stored. On load-balanced
connections (such as Firestore Enterprise), indexes are created sequentially and
the migration lease is renewed after each index; on standard MongoDB replica
sets, indexes within a step are created in bounded concurrent batches (up to 16
at a time) for fast startup and test setup. A binary older than the stored
number refuses to start. `STEPS` is append-only: a database keeps the number of
the last one it has, and an earlier one that changed would never run on it.
`Installer::initialize` is one transaction that
inserts the installation document first: of two concurrent runs, one conflicts
there, runs again, finds it and reports that the deployment is already
initialized.

The URL is `mongodb://` or `mongodb+srv://` and must name a database. A URL
that sets `retryWrites`, `readPreference`, `readConcernLevel`, `w` or `journal`
to anything but what this backend uses is refused, because the guarantees above
depend on them. The certificate
authorities configured for outbound connections are trusted here too.

Firestore Enterprise (MongoDB compatibility) URLs use `mongodb://` with a
`*.firestore.goog` host, the `firestore://` alias scheme, or
`firestoreCompatibility=true`. The URL path must be the Firestore database ID
(other database names are refused by Firestore itself). `loadBalanced=true` and
`tls=true` are forced on; `loadBalanced=false`, `tls=false` and
`directConnection=true` are refused. Without URL credentials the client uses
`MONGODB-OIDC` with a custom machine callback (`firestoreAuth=adc` default, or
`firestoreAuth=metadata` for the Cloud Run metadata server) that supplies fresh
Google OAuth 2.0 access tokens; see `docs/configuration.md` and
`docs/firestore-status.md`. Migration renews its lease on a 30 s timer as well
as after every index so a slow Firestore index batch never outlives the lease.

## 8. Tests

- Every scenario of `hekatekey-storage-contract`, each on a database of its
  own. The contract does not cover every store yet. It is extended first, and
  PostgreSQL must pass the new scenarios before MongoDB is written against them.
- `HEKATEKEY_TEST_MONGODB_URL` names a replica set. Without it the tests are
  skipped locally and fail in CI.
- Injected faults: a write conflict, a lost commit answer, a delete and a
  revocation interrupted halfway. An election between a revocation and the next
  read is not tested: the replica set of the tests has one member.
- Two transactions that create the same missing document at once: both count.
- A child created during the deletion of its parent grants nothing and is gone
  after the second pass.
- A test records the commands sent and fails if a read listed as
  `linearizable` in section 5 is sent with another read concern.
- The HTTP end-to-end tests of `hekatekey-server` run on MongoDB via
  `crates/hekatekey-server/src/testing/mongodb.rs` whenever
  `HEKATEKEY_TEST_DATABASE_URL` uses the `mongodb://` or `mongodb+srv://`
  scheme, except the files listed in `STILL_SQL` of `testing/database.rs`. They
  read or change tables themselves, and are skipped: what only they cover over
  HTTP is not tested on MongoDB.
- A test asks the server to explain the lists of sessions, and fails if one
  scans a collection or sorts in memory.

## 9. Steps

Each is one pull request and leaves the main branch working.

1. Done: crate, connection, transactions with retries, `unique`, leases,
   `migrate`.
2. Done: accounts, organizations, groups, sessions, second factor, lockout,
   rate limits, audit, passwords and resets, invitations, sign-up, TOTP and
   challenges, passkeys and challenges, admin operations.
3. Done: API keys, OAuth clients with credentials, initial access tokens,
   agents, token signing keys, authorization codes, consent, resource servers,
   pushed requests, devices, CIBA, refresh tokens with embedded `token_binding`,
   `initialize`.
4. Done: OpenID Connect (`OidcStore`, `JwtReplayStore`, `SubjectSaltStore`),
   back-channel & front-channel logout (`logout_participants`), settings, hosted
   pages, external identity providers, SAML providers/clients/keys/sessions,
   SCIM users/groups/tokens, and shared signals (`SsfStore`).
5. Done: every store of `Storage`, and `mongodb://` / `mongodb+srv://` wiring
   without PostgreSQL — `KeycloakStore`, `MongoRequiredActionStore`,
   `MongoDirectoryStore`, `MongoAuthorizationServicesStore` (with copy-on-write
   generation staging for >400-write deltas), `MongoKeycloakImporter` (full,
   idempotent, `new_realm`, `partial`, `dry_run`, in bounded transactions, and
   `seal_stored_seeds`),
   batched index creation for standard MongoDB, and the `hekatekey-server`
   MongoDB `TestBackend` harness (`testing/mongodb.rs`).
6. Not done: benchmark against PostgreSQL, with its method, in `performance.md`.

## 10. Limitations

- An import of more than 400 documents into a realm that exists is not atomic
  (section 4, "Large writes").
- Two backends hold no data in common. There is no migration from PostgreSQL.
- Emails are lowercased by Rust, not by the database's `lower()`. For some
  non-ASCII addresses the two differ.
- Reading the sessions of a realm by client costs a pass over those that may
  still last (section 5, "Lists of sessions").
- Without a majority of the members, nobody can sign in or use a session.
