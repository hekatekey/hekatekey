# DynamoDB storage backend: design

Status: accepted; steps 1 to 3 of section 13 are done ([#48](https://github.com/hekatekey/hekatekey/issues/48)).
The other stores, the command line and `work` are not implemented yet.

An optional `hekatekey-dynamodb` crate stores everything `hekatekey-postgres`
stores in one Amazon DynamoDB table, so a deployment on AWS Lambda has no
connection pool to exhaust and costs nothing for compute while idle.
PostgreSQL stays the default and the reference implementation.

**Goals**

- The same observable behavior as PostgreSQL for every storage trait:
  atomicity, single use, uniqueness, tenant isolation, error shapes.
- Revocation that is complete when the call returns, however many sessions,
  families or tokens it covers.
- The same end-to-end tests run against both backends.

**Non-goals**

- Migrating an existing PostgreSQL deployment to DynamoDB.
- Tables created by an earlier version. No release has had this backend, so
  what an earlier build wrote (sessions, challenges, reset links) is not read:
  create the table again.
- Global tables. Transactions and conditional writes are only atomic within
  one Region, so single-use codes and refresh rotation would not hold with
  writes in two Regions.
- DAX. It serves eventually consistent reads, which would delay revocation.

## 1. What a backend provides

`hekatekey-server` contains no SQL and does not depend on a database driver.
It works on `hekatekey_identity::storage::Storage`: one trait object per store,
the installer (`install::Installer`: schema and first-time initialization), the
health probe and the pruner. `HekatekeyState::with_storage` takes any `Storage`.

A backend crate builds that bundle, as `hekatekey_postgres::storage` does. The
traits have no default methods, so a server starts on a backend only when every
store is there. The `hekatekey` binary opens the backend in `src/backend.rs`,
chosen by the scheme of `database_url`.

### Keycloak compatibility

The Keycloak-compatible Admin API is relational in nature (composite roles,
client-scope links, realm documents) and holds most of the direct SQL. It gets
two ports of its own: `KeycloakStore`, and `KeycloakImporter` for
`hekatekey import-keycloak`.

In `Storage` both are optional. PostgreSQL and MongoDB (including Firestore
Enterprise MongoDB compatibility) provide them. The DynamoDB backend implements
them incrementally (section 13); until wired into `Storage`, its Keycloak routes
are not mounted and `hekatekey import-keycloak` refuses a DynamoDB target with
an explicit error. Everything else in the API is served.

`DirectoryStore` (LDAP directories and the members imported from them) is
optional too, and only PostgreSQL provides it: elsewhere, `components` are
empty and creating one is refused.

## 2. Table layout

**Decision: one table, two sparse GSIs.** Transactions and conditional writes
work the same across tables, so several tables would be correct too. One table
is chosen because it is one thing to create, back up, encrypt and grant access
to, and because a member's role, suspension and account state can be fetched
with one `BatchGetItem`.

Keys are the strings `pk` and `sk`. Other attributes used across item types:
`t` (item type), `v` (revision for optimistic locking), `ttl` (epoch seconds).
Timestamps used in decisions are numbers in epoch microseconds, the resolution
PostgreSQL keeps.

**Rule 1: indexes never decide anything.** GSIs are eventually consistent.
Lookups that affect authentication, uniqueness or revocation use *pointer
items* in the base table, written in the same transaction as the item they
point to, and read with `ConsistentRead`. The GSIs only help workers and
operators find candidates, which are then re-checked on the base item.

**Rule 2: outside strings are hashed in keys.** A resource URI, metadata
document URL, external id or user name can exceed the sort key's 1,024 bytes,
or contain `#`. They enter keys as base64url SHA-256, with the original kept
as an attribute. UUIDs and values already hashed are used as they are.

**Rule 3: organization scope is part of the key** wherever the trait takes an
`org_id`, or is checked on the item read, so another organization's id behaves
as not found.

### Identity

| Item | `pk` | `sk` |
|---|---|---|
| Organization | `ORG#<org>` | `META` |
| Membership (role, status, suspension) | `ORG#<org>` | `MEMBER#<user>` |
| Activity (last sign-in, last seen, session epoch) | `ORG#<org>` | `ACTIVITY#<user>` |
| Group | `ORG#<org>` | `GROUP#<group>` |
| Group member / its reverse | `ORG#<org>` | `GM#<group>#<user>` / `UG#<user>#<group>` |
| Invitation (+ pointer by token hash, + `ORG#` pointer) | `INVITE#<id>` | `META` |
| User profile and disabled flag | `USER#<user>` | `META` |
| Password hash | `USER#<user>` | `CREDENTIAL` |
| Authenticator apps, as one value so that a change of any is a compare-and-set (+ pointer in the `ORG#` it was made in) / unused backup codes | `USER#<user>` | `MFA` / `MFACODES` |
| Lockout | `USER#<user>` | `LOCKOUT` |
| Platform admin | `USER#<user>` | `PLATFORM` |
| Organizations of a user | `USER#<user>` | `ORG#<org>` |
| Password reset (+ pointer by token hash, + `USER#` pointer) | `RESET#<id>` | `META` |
| The newest password reset, the only one that can be pending | `USER#<user>` | `LATESTRESET` |
| Consent (+ `ORG#` pointer) | `USER#<user>` | `CONSENT#<org>#<h(client)>` |
| Federated identity / its reverse | `ORG#<org>` | `FEDERATED#<h(issuer, subject)>` / `UF#<user>#<h(issuer, subject)>` |

Password hashes and TOTP secrets are separate items, so no profile query can
return them.

### Sessions, OAuth and OpenID Connect

| Item | `pk` | `sk` | TTL |
|---|---|---|---|
| Session | `SESSION#<id>` | `META` | yes |
| Session pointers | `USER#<user>` and `ORG#<org>` | `SESSION#<id>` and `SESSION#<user>#<id>` | yes |
| Clients granted in a session | `SESSION#<id>` | `CLIENT#<h(client)>` | yes |
| Refresh family | `FAMILY#<id>` | `META` | yes |
| Family pointers | `SESSION#<id>` and `CLIENTFAMILIES#<h(client)>#<shard>` | `FAMILY#<id>` | yes |
| Epoch of a client's families | `CLIENTFAMILIES#<h(client)>` | `META` | |
| Refresh token | `RT#<hash>` | `META` | yes |
| Denied access token | `DENY#<jti>` | `META` | yes |
| Token lineage | `LINEAGE#<parent jti>` | `<jti>` | yes |
| Authorization code | `CODE#<hash>` | `META` | yes |
| Pushed request | `PAR#<hash>` | `META` | yes |
| Device authorization (+ user code sentinel) | `DEVICE#<hash>` | `META` | yes |
| CIBA request (+ approval pointer, + `USER#` pointer) | `CIBA#<hash>` | `META` | yes |
| MFA challenge (+ pointer by token hash) | `MFACH#<id>` | `META` | yes |
| Interaction, logout request | `INTERACTION#<id>`, `LOGOUT#<id>` | `META` | yes |
| JWT / DPoP replay marker | `SEEN#<h(namespace, jti)>` | `META` | yes |
| Rate limit window | `RL#<h(key)>` | `<window start>` | yes |
| API key client (+ `ORG#` pointer) | `APIKEY#<id>` | `META` | |
| OAuth client (+ `ORG#` pointer, + pointer by registration token) | `CLIENT#<h(id)>` | `META`, `SECRET`, `AGENT`, `POLICY` | |
| Initial access token (+ pointer by hash) | `ORG#<org>` | `IAT#<id>` | |
| Agent (+ pointer by client) | `ORG#<org>` | `AGENT#<id>` | |
| Resource server (+ pointer in `ORG#` or `RESOURCES`) | `RESOURCE#<h(uri)>` | `GLOBAL` or `ORG#<org>` | |
| Signing key, public / active key per algorithm, the only one with a private half / revision | `KEYS` | `KEY#<kid>` / `ACTIVE#<alg>` / `META` | |

### Provisioning, events and deployment

| Item | `pk` | `sk` |
|---|---|---|
| SCIM user / group record | `ORG#<org>` | `SCIMUSER#<user>` / `SCIMGROUP#<group>` |
| SCIM external id | `ORG#<org>` | `SCIMEXT#<h(domain)>#<kind>#<id>` |
| SCIM write lock (a revision) | `ORG#<org>` | `SCIMLOCK` |
| SCIM token (+ pointer by hash) | `ORG#<org>` | `SCIMTOKEN#<id>` |
| SSF stream, subject, delivery | `STREAM#<id>` | `META`, `SUBJECT#<h>`, `D#<seq>` |
| Pointer from a delivery's `seq` or `jti` | `DSEQ#<seq>`, `DJTI#<jti>` | `META` |
| Security event outbox | `EVENT#<uuidv7>` | `META` |
| Audit event | `AUDIT#<org or none>#<shard>` | `<time>#<event id>` |
| Settings, seal, pairwise salt, installation marker | `DEPLOYMENT` | `SETTINGS#<scope>`, `SEAL`, `SALT`, `INSTALLED` |
| There is an account | `DEPLOYMENT` | `ACCOUNTS` |
| Unfinished cascade | `WORK#<uuidv7>` | `META` |
| Asset, stylesheet, template | `UI#<scope>` | `ASSET#<id>`, `CSS#<version>`, `TPL#<page>#<version>` |
| Asset bytes | `ASSET#<id>` | `CHUNK#<n>` |

### GSIs

| Index | Items | Used by |
|---|---|---|
| `work` (`wpk` = queue and shard, `wsk` = due time) | outbox events, pending deliveries, back-channel logouts, unfinished cascades | background workers |
| `scan` (`spk` = kind and shard, `ssk` = time) | organizations, dynamic clients by last use, audit events by shard | installation-wide listings and sweeps |

Two of the default quota of 20. Both are sparse: an item leaves the `work`
index when its queue attributes are removed.

### Item size

The limit is 400 KB per item. The values that matter:

| Value | Largest | Handling |
|---|---|---|
| ML-DSA-87 signing key | public key 2,592 bytes, plus the sealed private half | one item per key; a JWKS is assembled on read, never stored as one item |
| Client metadata with inline JWKS | 64 KiB of keys | one item |
| Template, stylesheet | 64 KiB | one item per version |
| Font, image | 2 MiB, 1 MiB | 256 KiB chunks; the `ASSET#` record is written last, so a partial upload is never visible |
| SCIM user document | request body of 1 MiB | **limitation:** over 350 KB is refused with `413`; PostgreSQL accepts it |
| Group members | unbounded | one item per member |

## 3. Uniqueness

A unique value is a sentinel item, `UNIQ#<kind>#<value>`, holding its owner's
id. It is put with `attribute_not_exists(pk)` in the same `TransactWriteItems`
as the owner. Changing the value deletes the old sentinel (on condition that it
still names this owner) and puts the new one, in one transaction.

| Constraint | Sentinel value |
|---|---|
| Account email, **across the deployment** | lowercased email; none for an account without one |
| Organization slug | lowercased slug |
| SCIM `userName` per organization | organization and PRECIS key |
| SCIM group name per organization | organization and lowercased name |
| Custom domain | host name |
| Device user code | user code; may be replaced a day after it expired, when PostgreSQL deletes the row |

One correction to the issue's list: email is unique across the deployment, not
per organization. An account is global and may belong to many organizations.
One without an email belongs to exactly one: the write that adds a member
checks that, and moves the account's revision, so two of them cannot both pass.

`customDomain` lives in the organization's settings document, not in a column.
Today the settings route checks it against the cached settings, so two
concurrent writes can both take one domain, on PostgreSQL too. Here the
settings write carries the sentinel in the same transaction, which closes that
race. Fixing it for PostgreSQL is a separate change.

`client_id`, token hashes and `kid` need no sentinel. They are the primary key.

PostgreSQL compares emails with its own `lower()`, and this backend uses
Rust's Unicode lowercasing. They can differ for some non-ASCII addresses,
depending on the database's collation.

A failed transaction reports one cancellation reason per action, in order.
That order maps a failure back to "email already registered" as opposed to
"already a member", so callers see today's errors.

**Limitation:** removing a member also deletes their group memberships and
provider links. Up to 48 of them go in the transaction that ends the
membership. With more, the first ones go in transactions before it: if the
removal is interrupted, the caller gets an error, the member stays with part of
their groups, and removing them again finishes it. The last-owner rule is
checked before the first of them, so the last owner loses nothing, and again in
the last. An owner whose removal is refused only there, because the other owners
left in between, also stays with part of their groups.

## 4. Concurrency

DynamoDB has no row locks. PostgreSQL's `SELECT ... FOR UPDATE` and advisory
locks become one of:

- **One conditional update**, when one item decides: consuming a code, a
  challenge or a pushed request; approving a device or CIBA request; disabling
  an agent; leasing a delivery.
- **Read, decide, write if unchanged**, when the rule lives in Rust
  (`evaluate_refresh`, `register_failure`, `plan_rotation`): the write is
  conditional on `v`, and a lost race re-reads and decides again.
- **A shared revision item**, for rules over a whole set: `SCIMLOCK` per
  organization, `KEYS` for rotation, one per receiver for the stream limit.

`TransactionConflict` is retried with jittered backoff. The SDK does not retry
a cancelled transaction, so the crate does, at most 8 times, then returns
`Error::Database`. A failed condition is never blindly retried.

One cancellation can report a conflict on one action and a failed condition on
another. DynamoDB Local never does this; the real service did, when requests
changed one user's email at the same time. The failed condition may only be an
effect of the transaction it conflicted with, so this counts as a conflict:
which rule was broken is read from an answer without one.

### Refresh token rotation

1. Read the token, then its family and session, all strongly consistent.
2. Run `evaluate_refresh`, the same function PostgreSQL uses.
3. To rotate, in one transaction:
   - mark the presented token used, if it is unused;
   - put the new token, if absent;
   - check that the family is not revoked;
   - put the audit event.
4. If a condition failed, start again from 1. The loser of a race now reads a
   used token, and `evaluate_refresh` reports reuse and revokes the family.

If the response to step 3 is lost, the SDK sends the transaction again with the
same `ClientRequestToken`, and DynamoDB answers as it did the first time
instead of finding the token used. Without this, a network timeout would sign
the user out. Other changes that happen once, such as consuming a code, are
one-action transactions for the same reason.

The session is not a condition of step 3. If it ends meanwhile, the result is
that of a refresh just before it ended: the new token is refused when used,
and an access token carrying `sid` is not accepted.

## 5. Revocation and the kill switch

`TransactWriteItems` takes 100 actions, but revocation must not depend on how
many things it covers. **Decision: revocation writes one gate that every use
of a credential reads.** Fan-out only does bookkeeping afterwards.

This is mostly how the server works already. `live_principal` re-reads state on
each use and does not trust the token alone:

| Action | Gate (one item) | Takes effect because |
|---|---|---|
| Disable an agent | `disabled_at` on the agent | `live_agent` reads it for the subject and for every agent in the `act` chain |
| Remove or suspend the sponsor | the membership | `live_agent` calls `member_in_good_standing` for the sponsor |
| Disable the sponsor's account | the user | same |
| Suspend an organization | the organization | same, and `access_blocked` |
| Revoke a refresh family | the family | checked on refresh and on every access token carrying `sid` |
| Revoke a session | the session | a family is live only while its session is |

An agent with a million live tokens is disabled by one conditional
`UpdateItem`. This holds only with strongly consistent reads, so every read in
this table uses `ConsistentRead`, and a test checks the requests to keep it so.

Resource servers that validate tokens offline, without introspection, accept a
token until its `exp`. That is equally true with PostgreSQL.

### Operations that cover many items

Where PostgreSQL updates many rows, this backend adds a counter to the parent:

| Operation | Gate |
|---|---|
| Revoke all sessions of a user | `session_epoch` on the user |
| ... of a user in an organization | `session_epoch` on the activity item |
| ... of an organization | `session_epoch` on the organization |
| Revoke a session's families | `family_epoch` on the session; offline families ignore it |
| Revoke a user's families | `family_epoch` on the user, with the session whose families stay, if any, and the epoch it is kept from; offline families too |
| ... of a user in an organization | `family_epoch` on the activity item; offline families too |
| ... of an organization | `family_epoch` on the organization; offline families too |
| Revoke a client's families | `family_epoch` on an item of its own: a client known by its metadata document has no other |

A session stores the three epochs, read just before it is created. `get_session`
reads the parents and reports the session as revoked if an epoch has moved. So
a session created during a revocation is born revoked, and creating one does not
check its organization in the transaction: that check would make the sign-ins
to one organization conflict with each other. The marks of its user and
membership (next paragraphs) and the date of the password are checked in it: a
sign-in that has ended starts no session. Counters are used and not
timestamps, because Lambda instances' clocks differ.

An organization keeps an owner who can act: active, not suspended, account not
disabled. A change that ends or lowers an ownership reads all owners and writes
one, so its transaction also adds to `owners_rev` on the organization, on
condition that it has not moved since the read. Of two owners who leave at
once, one starts again and is refused. It does so also for an owner whose
account is disabled, since the account may be enabled before the change is
written. Other changes to members, and enabling or disabling an account, do not
touch the counter.

The epoch of a user in an organization is not on the membership. A session can
exist without one, and removing and adding a member again would reset it and
revive revoked sessions.

The sign-ins in progress of a user are ended by a time, `sign_ins_since` on the
user, the membership, the activity item or the organization, because there is
nothing of theirs to walk. The write is conditional on the time it read, and
the new time is later than that one whatever the instance's clock says: a mark
never goes back, and of two events at once each is told of the other.

The database has no clock to give, so the time a sign-in began and the time of
an event may come from two instances, and their clocks have to agree (NTP).
What a difference between them can still do:

- A sign-in that began, by a clock that is ahead, less than the difference
  before an event of an instance that is behind can still be finished. That is
  the difference in clocks and no more, normally milliseconds.
- A sign-in that begins after an event of an instance that is ahead may be
  refused once, and works when it begins again after the difference.

A replaced password does not depend on it: a sign-in, a second factor challenge
and a reset link each keep the date of the password they saw, which has to be
the same at the end. PostgreSQL gives one clock for all, and there too a mark
never goes back if that clock does.

After the gate, the same call walks the pointers and stamps `revoked_at` on
each item. This gives the count the trait returns, and queues back-channel
logouts. The gate's transaction also writes a `work` item, removed when the
walk ends, so a worker finishes a walk that was interrupted.

**Cost:** `get_session` becomes two dependent round trips: the session, then a
`BatchGetItem` of its parents.

`revoke_descendants` (RFC 8693 lineage) walks `LINEAGE#` before returning, as
PostgreSQL's recursive query does. On both backends, a token whose exchange is
recorded while its parent is being revoked can be missed by the walk.

### Cascading deletes

There are no foreign keys. Deleting an organization, user or client:

1. In one transaction: replaces the item with a tombstone, releases its
   sentinels, and adds a `work` item. The parent now reads as not found.
2. Deletes the children in batches, in the same call when it can. A worker
   finishes whatever is left.

An OAuth client has few children (secret, registration token, agent), so it is
deleted with them in one transaction, without a tombstone.

Until step 2 ends, children can exist without a parent. So a read of a child
whose parent matters also reads the parent, and listings drop entries whose
parent is gone. A sign-in that read an organization just before its deletion
can leave its session, which no read finds and which expires, and one activity
item. Audit events are never deleted, as today.

## 6. SCIM

### Filters

The server already evaluates SCIM filters **in memory on every backend**:
`ScimStore::list_users` returns the organization's users, and
`hekatekey-identity` filters, sorts and pages them (`scim/list.rs`). No filter
is translated to SQL today, and none will be translated to a DynamoDB filter
expression. Both backends therefore support the same filters.

| Expression | Supported | How it is read |
|---|---|---|
| `GET /Users/{id}`, `GET /Groups/{id}` | yes | point reads |
| `userName eq`, `externalId eq`, `id eq`, `displayName eq` on groups, alone or joined by `and` | yes | point reads through sentinels and pointers (below) |
| `eq` on any other attribute | yes | whole organization |
| `ne co sw ew gt ge lt le pr` | yes | whole organization |
| `or`, `not`, grouping, `emails[type eq "work"]` | yes | whole organization |
| `sortBy`, `startIndex`, `count` | yes | whole organization, then sorted and cut |
| More than `scim.maxFilterResults` matches | refused, `tooMany` | as today |

Reading the whole organization is a set of paginated, strongly consistent
queries. As an estimate, 10,000 users at 1 KB each is about 10 MB: 10
sequential pages and 2,560 read units. An identity provider that looks up
each user by `userName` before updating would repeat that per user, so
equality needs a shortcut. `ScimStore` gains `find_users` and `find_groups`,
which take an equality hint and by default return the full list. The complete
filter is still applied to whatever they return, so a hint can only narrow the
candidates, never change the answer.

**Limitations:** paging has no snapshot (also true today, since each page is a
new query), and cost grows with the organization, not with the page.

### Writes

Each write reads `SCIMLOCK`, checks the rules, and commits conditionally on
its revision, so writes to one organization are serialized as they are by the
advisory lock. A `userName` also must not equal the account email of any other
member; that is a point read of the email sentinel.

A group change that does not fit in one transaction is staged. The new member
items are written under a new `members_rev`, then one transaction moves the
group to that revision, then the old items are deleted. Readers ignore members
whose revision is not the group's, so they see the old list or the new one,
never a mixture.

## 7. TTL

One attribute, `ttl`, on the items marked in section 2. DynamoDB deletes
expired items "within a few days", so **TTL is garbage collection, never
expiry**:

- Every read compares the real expiry to the current time.
- "Insert if absent" on an expiring item also accepts an expired one:
  `attribute_not_exists(pk) OR expires_at <= :now`.
- Listings and counts filter out expired items.

`ttl` is set later than the expiry when the item is still evidence:

| Item | `ttl` |
|---|---|
| Refresh token and family | the family's absolute expiry + 1 day. A used token must remain for as long as its replay must be recognized |
| Authorization code | expiry + 1 day, so that a replay still revokes what the first use produced |
| Session | expiry + 30 days, or later if one of its offline families lives longer |
| Password reset | expiry + 1 day, at least the window of the per-account request limit |
| Denied token, replay marker, lineage | the token's own expiry + 1 hour |
| Rate limit window, lockout | window end + 1 hour; 30 days after the last failure and never before `locked_until` |
| Everything else marked | expiry + 1 day |

TTL deletion of a session is not a logout: back-channel logout is queued only
by a revocation. The `purge_*` methods return 0.

## 8. Events, audit and workers

**Audit.** Events go to one of 8 partitions per organization, chosen from the
event id. A partition key takes about 1,000 writes per second, and issuing a
token is an audited event, so one partition would cap an organization's token
rate. A listing queries the 8 partitions and merges them by time. Filters by
user or event type run on what was read, so a rare match in a long history
reads many pages; `since` and `until` bound it. Listing across organizations
goes through the `scan` index and can lag by a moment.

**Delivery order.** `SsfStore` identifies deliveries by an increasing integer.
A counter item allocates them during fan-out, which is background work. Emitting
an event uses a UUIDv7 key instead, so the request path has no global counter.

**Lambda.** `serve` runs the Shared Signals and logout workers as background
tasks. Lambda freezes an instance between requests, so there they would run
only by luck. A new command, `hekatekey work --once`, runs one pass of each
worker plus unfinished cascades, for a scheduled invocation. Without a
schedule, revocation is still immediate, but events and logout notifications
are late.

## 9. Command line and configuration

```sh
hekatekey init  --database-url 'dynamodb://hekatekey?region=us-east-1' --create-table
hekatekey serve --database-url 'dynamodb://hekatekey?region=us-east-1'
```

- The scheme of the URL chooses the backend. For `dynamodb://` the host is the
  table; `region` and `endpoint_url` are query parameters. There is one database
  setting, so naming two databases is impossible.
- `--create-table` creates the table (on-demand, point-in-time recovery,
  deletion protection, TTL). Without it, `init` expects a table made by the
  operator's own tooling and checks its keys, indexes and TTL. `serve` never
  creates or alters a table, so it needs no such permission.
- `init` writes the seal and settings first, provisions in batches, and writes
  the `INSTALLED` marker last. A seed can exceed 100 items, so unlike with
  PostgreSQL this is not one transaction: `serve` refuses a table without the
  marker, and a repeated `init` resumes only when an `INSTALLING` item shows
  that the earlier run was its own.
- The backend is a Cargo feature, `dynamodb`, off by default in the library
  crates so that PostgreSQL users do not compile the AWS SDK.

**An exception to a rule.** Hekatekey reads nothing from environment
variables. Lambda and ECS deliver AWS credentials through them, so with
`dynamodb://` the SDK's standard credential and region chain applies.
Endpoint and table are still only read from flags and the file.

Minimum permissions for `serve`, on the table and its indexes: `GetItem`,
`BatchGetItem`, `Query`, `PutItem`, `UpdateItem`, `DeleteItem`,
`BatchWriteItem`, `ConditionCheckItem`, `DescribeTable`. No `Scan`.

## 10. Testing

- **Shared contract suite.** The scenarios of `hekatekey-postgres/tests` move
  to functions generic over the traits, called by both backends. Two separate
  suites would drift apart.
- **HTTP end-to-end.** `hekatekey_server::testing` takes the storage from the
  test, so the agent, RFC 8693, CIBA, refresh reuse, kill switch and sponsor
  offboarding tests run on both.
- **DynamoDB Local** runs as a CI service container. Each test uses its own
  table. As with `HEKATEKEY_TEST_DATABASE_URL`, tests skip when the endpoint
  is not configured; CI fails if it is missing.
- **What DynamoDB Local cannot show.** It never throws
  `TransactionConflictException`, and its reads nearly always look strongly
  consistent. So conflicts, throttling and lost responses are injected by
  a scripted endpoint, and a request recorder asserts `ConsistentRead` on every read
  that section 5 depends on. Expiry is tested by moving the clock past
  `expires_at` with the item still present.
- **Boundaries:** revoking 250 sessions, disabling an agent with 250 tokens,
  a group of 250 members, deleting an organization of 250 members, each also
  interrupted halfway.

Before the backend is called production-ready, the suite must also pass once
against a real table.

## 11. Performance expectations

The issue mentions 1–5 ms latency. That is per DynamoDB call. A request makes
several, some depending on earlier ones: introspecting an agent's token reads
the denylist, the agent, and then the sponsor's standing. Hence independent
reads run concurrently, and `member_standing` is one `BatchGetItem`. No figure
will be published before it is measured with the existing benchmark.

Strongly consistent reads cost twice as much as eventually consistent ones,
and transactional writes twice as much as plain ones. Both are accepted: the
guarantees above need them.

## 12. Alternatives considered

| Alternative | Why not |
|---|---|
| One table per store | equally correct, but dozens of tables to create, grant and back up, with no benefit to the access patterns |
| GSIs for lookups by email, token hash or client | eventually consistent: a new account might not be found, and a unique check could pass twice |
| Asynchronous fan-out for revocation, without gates | leaves a window in which revoked credentials work |
| Revocation by timestamp | wrong when instances' clocks differ |
| Translating SCIM filters to filter expressions | they are applied after the read, so save no cost, and could not reproduce `caseExact` and Unicode rules |
| RDS Proxy with the PostgreSQL backend | no new code, and the right answer for many deployments; but it does not scale to zero |

## 13. Delivery

Each step is a pull request that leaves `main` working.

1. **Storage ports** (section 1), PostgreSQL only, no behavior change. Done.
2. **Crate foundation:** keys, item codec, transactions with retries,
   sentinels, table creation, test harness, CI container.
3. **Core identity:** organizations, users, credentials, groups, invitations,
   MFA, lockout, rate limits, sessions, administration, audit.
4. **OAuth and agents:** clients, keys, codes, consent, PAR, device, CIBA,
   refresh, lineage, agents, kill switch.
5. **SCIM and Shared Signals.**
6. **Server and command line:** the stores only the server uses (OpenID Connect
   interactions and policies, logout, hosted UI, settings, seal), `Storage` for
   DynamoDB, `init`, `serve`,
   `work --once`, end-to-end tests on both backends, operator documentation.
7. **Keycloak on DynamoDB:** its item types (roles, composites, scopes, realm
   documents), `KeycloakStore`, and `import-keycloak`.

Steps 2 to 5 do not depend on step 1 for the 27 existing traits.
