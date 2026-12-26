# MongoDB storage backend: design

Status: proposed. Nothing here is implemented yet. Issues: #137 (MongoDB),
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

A primary key is unique by itself. Every other unique value is a document in
the collection `unique`, whose `_id` is `<kind>:<value>` and which holds its
owner. It is inserted in the transaction that writes the owner, and replaced in
the transaction that changes the value. A duplicate key error on it names the
broken rule.

This replaces all unique indexes. An optional value, such as the email of an
account that has none, simply has no document, so no partial index is needed.

| Rule | Value |
|---|---|
| Account email, across the deployment | normalized email |
| Organization slug | normalized slug |
| SCIM and Keycloak user name | organization and normalized name |
| SCIM group name | organization and normalized name |
| Custom domain | host name |
| Token hash of an invitation, password reset, MFA challenge, SCIM token or initial access token | hash |
| Resource server | organization, or none, and URI |
| One pending password reset per account | account |
| One active and one next signing key per algorithm | state and algorithm |
| One active template per page, one active stylesheet | scope and page |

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
| Row lock on a code, device, CIBA request or consent | one conditional `findOneAndUpdate`, or `rev` when the rule is in Rust |
| Row locks on a refresh token and its family | `rev` of the family |
| Row lock on a lockout | `rev` of the lockout |
| Row lock on an account or membership | `rev` of the account, or of the organization for the last-owner rule |
| Advisory lock per organization (SCIM, user names) | `rev` of the organization's lock document |
| Advisory lock for the installation, signing keys, SAML keys, a template | `rev` of a lock document of that name |
| Advisory lock for migrations and pruning | a lease with an owner and an expiry |
| `FOR UPDATE SKIP LOCKED` (outbox, deliveries, logouts) | a lease taken with `findOneAndUpdate` |

A lease does not stop a slow owner whose lease ran out, so migrations are
idempotent, pruning only deletes what is expired, and a delivery may be sent
twice. PostgreSQL also sends again after a crash; receivers deduplicate by
`jti`.

### Retries

- `TransientTransactionError`: the whole transaction runs again, from its first
  read, with jittered backoff, at most 8 times. Then `Error::Database`.
- `UnknownTransactionCommitResult`: only the commit is repeated. The
  transaction is not run again, because it may have been applied.
- A single write outside a transaction is not repeated when its answer is
  lost. The caller gets an error, as when a PostgreSQL connection drops.
- A duplicate key or a failed condition is an answer, never retried.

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
| Agent, sponsor's membership and account, organization | `linearizable` |
| Code, refresh token, challenge, pushed request | none of its own: the write that consumes it needs a majority |
| Client, resource server, settings, signing keys | `majority`; the server caches some of them already |
| Lists for administration | `majority` |

`linearizable` costs a round trip to the other members on each of these reads.
The benchmark reports it separately. `linearizable` is not available inside a
transaction, so a transaction that only reads never authorizes anything.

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

TTL indexes only clean up, and late. Every read compares `expires_at` itself.

## 7. Installation and versions

`Installer::migrate` creates the indexes and runs numbered, idempotent steps
under a lease; the number of the last one is stored. A binary older than the
stored number refuses to start. `Installer::initialize` is one transaction that
inserts the installation document: of two concurrent runs, one gets a duplicate
key and reports that the deployment is already initialized.

The URL is `mongodb://` or `mongodb+srv://` and must name a database. A URL
that sets `retryWrites`, `readPreference`, `readConcernLevel` or `w` is
refused, because the guarantees above depend on them. The certificate
authorities configured for outbound connections are trusted here too.

## 8. Tests

- Every scenario of `hekatekey-storage-contract`, each on a database of its
  own. The contract does not cover every store yet. It is extended first, and
  PostgreSQL must pass the new scenarios before MongoDB is written against them.
- `HEKATEKEY_TEST_MONGODB_URL` names a replica set. Without it the tests are
  skipped locally and fail in CI.
- Injected faults: a write conflict, a lost commit answer, an election between
  a revocation and the next read, a delete interrupted halfway.
- A test records the commands sent and fails if a read listed as
  `linearizable` in section 5 is sent with another read concern.
- The HTTP end-to-end tests, run on MongoDB.

## 9. Steps

Each is one pull request and leaves the main branch working.

1. Crate, connection, transactions with retries, `unique`, leases, installer.
2. Accounts, organizations, groups, sessions, second factor, lockout, audit.
3. OAuth clients, codes, refresh tokens, agents, CIBA, devices, signing keys.
4. OpenID Connect, logout, settings, hosted pages, SAML, SCIM, shared signals.
5. Keycloak API and import. `hekatekey init` and `serve` accept the URL from
   step 4 on, without the Keycloak routes until this one.
6. Benchmark against PostgreSQL, with its method, in `performance.md`.

The Firestore spike (#138) comes after step 1, before the stores are written.

## 10. Limitations

- Two backends hold no data in common. There is no migration from PostgreSQL.
- Emails are lowercased by Rust, not by the database's `lower()`. For some
  non-ASCII addresses the two differ.
- Without a majority of the members, nobody can sign in or use a session.
