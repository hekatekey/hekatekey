# MongoDB storage backend: design

Status: being built. Step 1 of section 9 is implemented. Issues: #137 (MongoDB),
#138 (Firestore through its MongoDB compatibility).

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

Not verified yet, and the subject of the spike in #138: that the Rust driver
connects to Firestore, that repeating `commitTransaction` there is safe, and
that TTL and unique indexes can be created through the driver.

## 2. Documents

One collection per PostgreSQL table, with the same name without the
`hekatekey_` prefix. The stores stay comparable line by line, and a value that
is unbounded (group members, sessions, tokens) is never an array.

Tables that only extend one row are merged into it when they are always read
with it: an OAuth client holds its policy, a SCIM user its external ids.
Password hashes, TOTP secrets and client secrets keep collections of their own,
so no profile query can return them.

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
| Organizations | slug; custom domain; the settings document of an organization |
| Members | user name per organization, for SCIM and for Keycloak; SCIM group name per organization |
| Credentials found by hash | invitation, password reset, MFA challenge, WebAuthn challenge, SCIM token, initial access token, registration token |
| WebAuthn | credential id |
| Pending work | one password reset per account |
| Grants | device user code; CIBA approval id |
| Agents | one per client |
| Resource servers | organization, or none, and URI |
| Identity providers | alias per organization; provider and external subject |
| SAML | alias and entity id of a provider, each per organization |
| Signing keys | one active and one next: per algorithm for tokens, one pair for SAML; one active for security events |
| Shared signals | event id; delivery `jti`; stream and event |
| Hosted pages | one active template per scope and page; one active stylesheet per scope |
| Keycloak | client; role name per organization and client; client scope name per organization; service account per client, and its user name per organization |

The custom domain is compared as `custom_domain::host_name` normalizes it, as
on PostgreSQL. The transaction that writes the settings takes it.

A store added later brings its unique values into this table, and a contract
scenario that writes each of them twice.

### Names and emails

A user name may not be the email of another account of the deployment. Names
and emails are different kinds above, so neither insertion would notice the
other. Both transactions therefore also increment `rev` on one document per
string, `login:<hash of the normalized string>`, before checking. Taking a name
and taking the same string as an email then conflict, whichever organizations
they are in.

An account without an email belongs to one organization. The transaction that
adds a member checks this after locking the account (section 4).

## 4. Transactions and locks

Transactions run with read concern `snapshot` and write concern `majority`.
Snapshot isolation allows *write skew*: two transactions read the same set,
each changes a different document, and both commit. Two owners could leave an
organization at the same time this way.

**Rule: a transaction that decides from what it read must write to it.** When
the decision depends on one document, the transaction updates that document,
if only its revision `rev`. When it depends on a set, it increments `rev` on
the document that owns the set. The second transaction then conflicts, runs
again and sees the first one's result.

| PostgreSQL | Here |
|---|---|
| Row lock on a device, CIBA request or consent | one conditional `findOneAndUpdate`, or `rev` when the rule is in Rust |
| Row locks on a refresh token and its family | `rev` of the family |
| Row lock on a lockout | `rev` of the lockout |
| Row lock on an account or membership | `rev` of the account, or of the organization for the last-owner rule |
| Advisory lock per organization (SCIM, user names) | `rev` of the organization's lock document |
| Advisory lock for the installation, token signing keys, SAML keys, security event keys, a template | `rev` of a lock document of that name |
| Advisory lock per slug (Keycloak import) | `rev` of a lock document of that slug |
| Advisory lock per receiver (limit of its event streams) | `rev` of a lock document of that receiver |
| Advisory lock for migrations and pruning | a lease with an owner and an expiry |
| `FOR UPDATE SKIP LOCKED` (outbox, deliveries, logouts) | a lease taken with `findOneAndUpdate` |

A lease does not stop a slow owner whose lease ran out, so migrations are
idempotent, pruning only deletes what is expired, and a delivery may be sent
twice. PostgreSQL also sends again after a crash; receivers deduplicate by
`jti`.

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
| Session, refresh family, denied access token | `linearizable` |
| Any account signing in or acting: enabled, password hash, second factor, passkeys | `linearizable` |
| Membership, organization, and its `tokens_not_before` | `linearizable` |
| Agent, and its sponsor's account and membership | `linearizable` |
| Client: enabled, and the hashes of its secrets | `linearizable` |
| API key, SCIM token, initial access token, registration token | `linearizable` |
| Roles that allow administration: platform administrators, realm and client roles, groups, service accounts | `linearizable` |
| Identity provider, SAML provider: enabled | `linearizable` |
| Code, refresh token, challenge, pushed request | none of its own: the write that consumes it needs a majority |
| Resource server, settings, signing keys, hosted pages | `majority`: most are cached by the server, see below |
| Lists for administration | `majority` |

`linearizable` promises this only for a read of one document by a unique value.
So the roles of a caller are not decided from a query over many documents
alone. Every change of roles, groups or their members increments `authz_rev` on
the organization, in the same transaction. A reader reads it with
`linearizable` before and after collecting the roles, and starts again if it
moved. Platform administrators are one document per account.

`linearizable` costs a round trip to the other members on each of these reads.
The benchmark reports it separately. `linearizable` is not available inside a
transaction, so a transaction that only reads never authorizes anything.

### Caches in the server

No read concern reaches a value the server already holds. This is the same on
every backend:

| Cached | For at most | Effect |
|---|---|---|
| Settings | 10 s | a changed policy applies late on other instances |
| Signing keys | 60 s | a retired key is accepted that much longer by other instances |
| Verified client secret | 300 s | none on revocation: it is used only if the stored hash, read for that request, is unchanged |

### Revoking many things

Revoking many things at once (all sessions of a user, all tokens of a client)
is `updateMany` in one transaction, as in PostgreSQL. A session created by a
sign-in at the same moment could be missed by it. So creating a session
increments nothing, but copies the revocation counter of its account and
organization, and revoking increments that counter: a session with an old
counter is revoked. The reasoning and the list of counters are those of
dynamodb-design.md, section 5. Disabling an agent is one write, however many
tokens it has.

## 6. Deletes and expiry

There are no foreign keys. Deleting an organization, account or client:

1. One transaction marks the parent as deleted, releases its `unique`
   documents and adds a `work` document. The parent now reads as not found.
2. The children are deleted in batches of 500, normally in the same call. If it
   is interrupted, the pruner continues from the `work` document.

A read of a child that can grant access therefore also reads its parent.

A child can be created while its parent is being deleted, after the last batch.
Creating one does not touch the parent, because all sign-ins to an organization
would then conflict with each other. Instead the `work` document stays, and the
pruner deletes the children once more ten minutes later, which is longer than
any transaction can last. Until then such a child grants nothing.

Children with documents in `unique` (a client, an identity provider, a role, a
token) release them in the transaction that deletes their batch.

### Clocks

Expiry is always compared with the clock of the instance. PostgreSQL uses the
clock of the database in some queries and that of the instance in others.
Instances must be synchronized (NTP). An expiry can be off by the difference
between two instances. Revocation uses counters and does not depend on clocks,
and leases last at least 60 s, much longer than the expected difference.

TTL indexes only clean up, and late. Every read compares `expires_at` itself.

## 7. Installation and versions

`Installer::migrate` creates the indexes and runs numbered, idempotent steps
under a lease; the number of the last one is stored. A binary older than the
stored number refuses to start. `Installer::initialize` is one transaction that
inserts the installation document: of two concurrent runs, one gets a duplicate
key and reports that the deployment is already initialized.

The URL is `mongodb://` or `mongodb+srv://` and must name a database. A URL
that sets `retryWrites`, `readPreference`, `readConcernLevel`, `w` or `journal`
to anything but what this backend uses is refused, because the guarantees above
depend on them. The certificate
authorities configured for outbound connections are trusted here too.

## 8. Tests

- Every scenario of `hekatekey-storage-contract`, each on a database of its
  own. The contract does not cover every store yet. It is extended first, and
  PostgreSQL must pass the new scenarios before MongoDB is written against them.
- `HEKATEKEY_TEST_MONGODB_URL` names a replica set. Without it the tests are
  skipped locally and fail in CI.
- Injected faults: a write conflict, a lost commit answer, an election between
  a revocation and the next read, a delete interrupted halfway.
- Two transactions that create the same missing document at once: both count.
- A child created during the deletion of its parent grants nothing and is gone
  after the second pass.
- A test records the commands sent and fails if a read listed as
  `linearizable` in section 5 is sent with another read concern.
- The HTTP end-to-end tests, run on MongoDB.

## 9. Steps

Each is one pull request and leaves the main branch working.

1. Done: crate, connection, transactions with retries, `unique`, leases,
   `migrate`.
2. Accounts, organizations, groups, sessions, second factor, lockout, audit.
3. OAuth clients, codes, refresh tokens, agents, CIBA, devices, signing keys;
   `initialize`, which writes accounts and clients.
4. OpenID Connect, logout, settings, hosted pages, SAML, SCIM, shared signals.
5. Keycloak API and import. `hekatekey init` and `serve` accept the URL from
   step 4 on, without the Keycloak routes until this one.
6. Benchmark against PostgreSQL, with its method, in `performance.md`.

The Firestore spike (#138) comes after step 1, before the stores are written.

## 10. Limitations

- LDAP: `directories` is `None` until step 5.
- Two backends hold no data in common. There is no migration from PostgreSQL.
- Emails are lowercased by Rust, not by the database's `lower()`. For some
  non-ASCII addresses the two differ.
- Without a majority of the members, nobody can sign in or use a session.
