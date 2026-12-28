# LDAP and Active Directory

An organization (a realm) can have LDAP directories. Its users then sign in
with the directory's user name and password. A user becomes a member at the
first sign-in, or when the directory is synchronized, and stops being let in
when the directory no longer has the user or disabled the account.

Directories are managed as in Keycloak, through the `components` of the Admin
API, so Terraform's `keycloak_ldap_user_federation` and its mappers use the
same fields. There is no console screen yet. What is missing compared with
Keycloak is in the [parity matrix](keycloak-parity/federation.md). They need
the PostgreSQL backend.

```sh
curl -X POST https://auth.example.com/admin/realms/acme/components \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{
    "name": "corp", "providerId": "ldap",
    "providerType": "org.keycloak.storage.UserStorageProvider",
    "config": {
      "vendor": ["ad"], "editMode": ["READ_ONLY"],
      "connectionUrl": ["ldaps://dc1.corp.example ldaps://dc2.corp.example"],
      "bindDn": ["CN=hekatekey,OU=Services,DC=corp,DC=example"],
      "bindCredential": ["..."],
      "usersDn": ["OU=People,DC=corp,DC=example"],
      "userObjectClasses": ["person, organizationalPerson, user"],
      "usernameLDAPAttribute": ["sAMAccountName"],
      "rdnLDAPAttribute": ["cn"], "uuidLDAPAttribute": ["objectGUID"],
      "fullSyncPeriod": ["86400"], "changedSyncPeriod": ["900"]
    } }'
```

A setting that does nothing here is refused with 400 and the reason, rather
than stored. `POST /admin/realms/{realm}/testLDAPConnection` tries a
connection before it is saved.

## Who may set one up

**Whoever answers for a directory can sign in as any of its users.** So only
a full administrator of the realm (`realm-admin`, or an owner or
administrator of the organization) adds or deletes one, or changes what its
mappers give its users. Where it points and who its users are is changed by
an owner or administrator of the organization only: they may be among those
users. With `manage-realm` alone, only its schedule, priority, page size, timeouts and pooling can be
changed.

- The bind password is encrypted under the root key and never shown. It has
  to be entered again when `connectionUrl`, `bindDn` or StartTLS changes.
- A user is known by the directory's stable identifier
  (`uuidLDAPAttribute`), never by name or email. An account that was in
  Hekatekey before is never linked to an entry with the same name or email:
  that entry cannot sign in until one of the two is renamed.
- An email a directory states is the organization's word, not the account's
  (see [Emails](#emails)). `trustEmail` changes that for the whole
  deployment, so only a platform operator sets it, even on a directory that is
  turned off, or changes a directory that has it or its mappers. Anyone who may
  change the directory turns off that setting, or the directory.
- Mappers never give a group or a role that administers the realm or the
  organization.
- A sign-in through a directory holds in its organization only, and never as
  a platform operator.

## The connection

`ldaps://`, or `ldap://` with `startTls`. The certificate and the host name
are always checked, against the public roots and `trusted_ca_paths`. The
host must be public or named in `allowed_private_hosts`, as any address an
organization chooses, and `ldap://` without StartTLS works only with
`allow_plaintext_ldap`. These are keys of `[outbound]` in `hekatekey.toml`,
which only the operator of the server edits: see
[configuration.md](configuration.md#outbound-connections). Proxies are not
used. Referrals are never followed.

Several URLs, separated by spaces, are tried in order. `connectionTimeout`
and `readTimeout` are in milliseconds, by default 5,000 and 10,000, and at
most 60,000.

## Signing in

A member who is not from a directory signs in with the password kept in
Hekatekey, which is never sent to a directory. Any other name is searched
for, and the password tried on the entry found if there is exactly one.
Lockout and rate limits are the same as for local passwords, and the answer
to a wrong password does not say whether the name exists.

**When a directory does not answer**, everyone in the organization whose
sign-in fails gets an error that says so; local members still sign in. The
last password known is not used instead. Sessions go on. With several
directories this holds as soon as one of them is down: the users of the
others sign in with the right password, but with a wrong one, or an unknown
name, they are told that a directory cannot be reached.

To keep unknown and known names alike, the same number of searches and binds
is made for both, in every directory. The directory's log therefore shows failed binds of names
that do not exist, made of random characters.

A right password that does not lead to a sign-in, because the account must
change it first, is disabled, or has the name of another member, is recorded
as `login_failed` with the reason, and does not count towards the lockout.

The password grant (`directAccessGrantsEnabled`) asks the directory in the
same way. With a password that has to be changed it answers `Account is not
fully set up`, and with a directory that is down
`temporarily_unavailable`.

A second factor is kept in Hekatekey, and works with a directory's password
as with any other.

### When a name is somebody else's

An entry created again under the name of someone who left has another
identifier, so it is another person: it is not linked to the old account and
cannot sign in while that account has the name. Each attempt, and each
synchronization, records `directory_name_conflict`. Once a check has found
that the old one is gone, a full administrator frees the name:

`POST /admin/realms/{realm}/user-storage/{id}/members/{user}/release-name`

The former member is renamed to `former-<id>`, loses the email and stays
suspended. The new entry comes in as a new member.

## Emails

An account has one email in the whole deployment, and a directory can state
any address. The one it states is therefore kept in the organization only,
where it can be signed in with and is shown in the user list. The account
itself has none: the address stays free for its owner, and is not used to
sign in outside the organization.

The organization's applications get it in the `email` claim, with
`email_verified: false`, and in SAML assertions. Links to reset a password
and notices are sent to it. It is not used while another member has the same
address.

A realm with `verifyEmail` asks for a code sent to that address before the first
sign-in, and again when the directory states another one. That proves it in this
organization only, whose applications then get `email_verified: true`.

With `trustEmail` it becomes the account's email, verified, unless another
account has it. A realm import always leaves `trustEmail` off and reports it.

## Passwords

| `editMode` | A password changed here |
|---|---|
| `READ_ONLY` | is refused: people change it in the directory |
| `WRITABLE` | is written to the directory, and kept nowhere else |
| `UNSYNCED` | is kept here, and from then on is the only one that works here |

With Active Directory, passwords can be written only over TLS, by an account
allowed to reset them. With the `msad-user-account-control-mapper`, a user
whose password expired or must be changed chooses a new one while signing in,
in `WRITABLE` mode; in the other modes the sign-in is refused.

A directory may accept a new password and refuse the change of the account's
control attributes that follows: that is a changed password, with a warning
in the log. If the connection breaks before the directory confirms, nobody
knows which password holds: the user is signed out everywhere, and the answer
says so. A reset link is spent once the directory accepted the password or
may have; after a refusal it can be used again.

The deployment's password rules hold for every password set here, and the
realm's `passwordPolicy` for those kept here. One written to a directory
follows the realm's rules only with `validatePasswordPolicy`, and never those
about its history or age, which the directory keeps.

Only passwords are written to a directory, never names, attributes, groups or
roles. The name and the email of a user of a `READ_ONLY` or `WRITABLE`
directory are changed there, also by the user.

## Synchronization

`fullSyncPeriod` and `changedSyncPeriod` are in seconds, `-1` for never. A
user who cannot be read, or whose groups cannot, is counted as failed and the
others go on. A full or changed synchronization is done by one server of a
deployment at a time.

Whatever the periods, two things happen about every 10 minutes:

- **The check** looks up the members already here. One who is gone, disabled,
  expired (Active Directory's `accountExpires`) or no longer matches `usersDn` and
  `customUserSearchFilter` is suspended, and their sessions and refresh
  tokens end. One who comes back is let in again, with the same account,
  unless an administrator suspended them as well. It uses no mapper and runs
  also while users are being read, so it does not depend on either.
- **The refresh** brings their names, attributes, groups and roles up to date.

Both take up to 5 minutes at a time and go on in the next run, so in a large
or slow directory they can take longer than 10 minutes to reach everyone.

### When many are missing at once

That is more often a changed setting or permission than people leaving. If at
least `removalGuardMinimum` members (10 by default) and more than
`removalGuardPercent` of them (25 by default) are missing in one check,
counting those that went within the last hour, none of the missing is
suspended: the check fails, `directory_removals_held` is recorded, and
**they keep their sessions** until the directory shows them again or a full
administrator confirms it:

`POST /admin/realms/{realm}/user-storage/{id}/confirm-removals`

That suspends as many as were held, or fewer; if more are missing by then it
is held again. Disabled accounts are suspended in any case. With 100 percent
nobody is ever held. If `usersDn` itself cannot be read, nobody is taken for
gone.

### Seeing that it works

`GET /admin/realms/{realm}/user-storage/{id}/status` answers with the last
success and failure of each kind of run, the age of the last successful check
in seconds (`check.ageSeconds`), and the removals held. The aggregated metrics
`hekatekey_directories{status="ok"|"stale"}` and
`hekatekey_directory_last_check_timestamp_seconds` report the count of healthy
versus overdue enabled directories and the oldest successful member check
timestamp across them (without exposing organization or directory IDs). Alert on
`hekatekey_directories{status="stale"} > 0` or the age of the oldest check:
while it grows, who left still has access. The log warns after 30 minutes, and
once an hour from then on.

### Groups

A group mapper creates a group the first time under its path, and uses the
oldest one of that name when there are several. With
`preserve.group.inheritance` a group that is new in the directory is created
by a synchronization, not by a sign-in: its members get it with the next one.

`drop.non.existing.groups.during.sync` deletes groups the directory no longer
has. Unlike Keycloak, which deletes every group below the mapper's path, only
groups the mapper created are deleted, none that administers the realm, and
none when the directory returns no group at all.

### Removing a directory

Deleting a directory, or `remove-imported-users`, deletes its users from the
organization, except its owners. `unlink-users` keeps them as members of
Hekatekey's own, without a password.

## A password changed in the directory

A sign-in that is waiting at a page (a second factor, an organization, consent)
is not finished once the account's password was changed or reset through
Hekatekey, and a reset link sent before is no longer good. A password changed
in the directory by other means is not known here: until the next check of the
password, a sign-in in progress goes on, as sessions do. Sign the user out to
end both.

## Limits

`maxUsers`, `removalGuardMinimum` and `removalGuardPercent` are settings of
the directory that Keycloak does not have.

| | |
|---|---|
| Users of a directory (`maxUsers`, up to 1,000,000) | 100,000 by default |
| Time for reading them | 1 hour |
| Directories of an organization synchronized at once by a server | 2 |
| Entries in one page | 1,000 |
| Values of an attribute, and the length of one | 200 values, 4,096 bytes |
| Groups or roles read by a mapper | 10,000 |
| Groups or roles of a user | 1,000 |
| Depth of groups in groups | 16 |
