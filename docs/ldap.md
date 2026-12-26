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
administrator of the organization) adds or deletes one, or changes where it
points, who its users are or what its mappers give them. With `manage-realm`
alone, only its schedule, priority, page size, timeouts and pooling can be
changed.

- The bind password is encrypted under the root key and never shown. It has
  to be entered again when `connectionUrl`, `bindDn` or StartTLS changes.
- A user is known by the directory's stable identifier
  (`uuidLDAPAttribute`), never by name or email. An account that was in
  Hekatekey before is never linked to an entry with the same name or email:
  that entry cannot sign in until one of the two is renamed. An email another
  account has is left out of the imported one.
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
last password known is not used instead. Sessions go on.

To keep unknown and known names alike, the same number of searches and binds
is made for both. The directory's log therefore shows failed binds of names
that do not exist, made of random characters.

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

Only passwords are written to a directory, never names, attributes, groups or
roles. The name and the email of a user of a `READ_ONLY` or `WRITABLE`
directory are changed there.

## Synchronization

`fullSyncPeriod` and `changedSyncPeriod` are in seconds, `-1` for never. One
server of a deployment does it at a time. Besides that, imported users are
looked up every 10 minutes, whatever the periods: one who is gone, disabled
or no longer matches `usersDn` and `customUserSearchFilter` is suspended, and
their sessions and refresh tokens end. One who comes back is let in again,
with the same account.

If the bind account loses the right to read the users while it can still read
`usersDn`, they all look gone and are suspended until it is given back.

Deleting a directory, or `remove-imported-users`, deletes its users from the
organization, except its owners. `unlink-users` keeps them as members of
Hekatekey's own, without a password.

## Limits

| | |
|---|---|
| Entries in one page | 1,000 |
| Values of an attribute, and the length of one | 200 values, 4,096 bytes |
| Groups or roles read by a mapper | 10,000 |
| Groups or roles of a user | 1,000 |
| Depth of groups in groups | 16 |
