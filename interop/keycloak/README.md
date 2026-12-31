# Keycloak client interop

Proof that an application configured for Keycloak works against Hekatekey by
changing only the host: Keycloak's own client software, configured exactly
as for Keycloak (`{host}/realms/{realm}`), is run against a real `hekatekey`
binary and, side by side, against a real Keycloak, and what each saw is
diffed.

A Keycloak realm is a Hekatekey organization, named by its slug. See
`crates/hekatekey-server/src/keycloak/mod.rs` for the endpoint mapping and
`keycloak/claims.rs` for the claim shapes.

## What runs

| Client | What it does |
|---|---|
| `python_client.py`: python-keycloak `KeycloakOpenID(server_url, realm_name, client_id, client_secret_key)` | `well_known()`, `auth_url()` + sign-in through the hosted login (code + PKCE), `token()`, `userinfo()`, `introspect()`, `certs()`, `decode_token(validate=True)` for the access and ID tokens, `public_key()` (parsed as DER), `refresh_token()`, `logout(refresh_token)`, and a refresh after logout must fail |
| `node_client.mjs`: openid-client v6 | `discovery(issuer = {host}/realms/{realm})`, code + PKCE with state, nonce, RFC 9207 `iss` and ID token validated by the library, `fetchUserInfo`, `tokenIntrospection`, `refreshTokenGrant`, `tokenRevocation`, `buildEndSessionUrl` |
| `node_client.mjs`: a resource server | jose `jwtVerify(access_token, createRemoteJWKSet(certs), { issuer })` |
| `node_client.mjs`: keycloak-js logic | endpoint URLs built from `url` + `realm` without discovery, `jwtDecode` of the access, ID **and refresh** tokens (as keycloak-js does), `hasRealmRole`, `hasResourceRole`, `sessionId` from `sid`, `updateToken()`'s refresh request |

`browser.py` and the `signIn` function in `node_client.mjs` are scripted
browsers: they fill the first form with a password field (Keycloak's
`username`, Hekatekey's `email`) and approve a consent page if one appears.

`diff.py` compares the discovery documents, token responses, the access,
ID and refresh token claim sets, UserInfo, introspection, the JWKS key
types and the HTTP status of the URLs keycloak-js builds.

## Run it

Needs `psql`, Python 3, Node 20+, Docker, and a PostgreSQL server where the
user may `CREATE DATABASE` (the script creates and drops a `kc1_*` database).

```sh
# A real Keycloak, side by side (any recent version; the diff was made with 26.8):
docker run -d --name kc-oidc-interop -p 18081:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:latest start-dev

cargo build -p hekatekey
interop/keycloak/run.sh --database-url postgres://postgres:postgres@127.0.0.1:55432/postgres

# Hekatekey only:
interop/keycloak/run.sh --database-url ... --no-keycloak

docker rm -f kc-oidc-interop
```

`run.sh` installs python-keycloak in a throwaway venv and openid-client,
jose and jwt-decode with npm, all in a scratch directory under `$TMPDIR`
(printed at the end, with every report and `diff.md`); nothing is written
to the repository. It exits non-zero if any client check fails.

The Keycloak side is configured by `setup_keycloak.py` through the Admin
REST API (realm, user, confidential client with an audience mapper: Keycloak
26 introspects a token only for a client in its audience); the Hekatekey side
by `setup_hekatekey.py` (`hekatekey init`, `hekatekey serve`, the organization's
slug, a confidential first-party client). Pass
`--keycloak-admin-password-grant` to that setup script when the fixture also
needs Admin REST credentials for `security-probe/probe.py`.

## Results

[The 2026-12-31 Keycloak 26.8.4 result](results-keycloak-26.8.4.md) records
28/28 passing client checks on each target and all 58 representation
differences.
