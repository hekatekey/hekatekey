#!/usr/bin/env python3
"""Configure a benchmark target and write the k6 configuration.

  setup.py hekatekey --base http://127.0.0.1:18085 --out bench/out/hekatekey.json
  setup.py keycloak --base http://127.0.0.1:18084 --out bench/out/keycloak.json

The passwords are the local run's fixed ones unless BENCH_USER_PASSWORD and
KC_ADMIN_PASSWORD say otherwise (bench/aws generates them on the target host).

Both targets get the same shape: one confidential client (client secret,
HTTP Basic) allowed authorization_code + PKCE, refresh_token and
client_credentials, redirecting to REDIRECT_URI, and one user with a
password. Tokens are signed with ES256 on both (Hekatekey: settings seed;
Keycloak: a P-256 key provider and the realm default signature algorithm).
The k6 scripts reach the server at http://127.0.0.1:8080 from inside its
network namespace; this script reaches it through the published port.
Standard library only.
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

REDIRECT_URI = "https://app.example.test/callback"
USER_EMAIL = "bench@example.com"
USER_PASSWORD = os.environ.get("BENCH_USER_PASSWORD", "bench operator password 1")
KC_ADMIN_PASSWORD = os.environ.get("KC_ADMIN_PASSWORD", "admin")
INTERNAL = "http://127.0.0.1:8080"


class Http:
    def __init__(self, base: str):
        self.base = base
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.headers: dict[str, str] = {}

    def __call__(self, method: str, path: str, *, json_body=None, form=None, expect=(200, 201, 204)):
        headers = dict(self.headers)
        data = None
        if json_body is not None:
            data, headers["content-type"] = json.dumps(json_body).encode(), "application/json"
        elif form is not None:
            data, headers["content-type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=60) as r:
                status, body, resp_headers = r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            status, body, resp_headers = e.code, e.read(), e.headers
        if status not in expect:
            raise SystemExit(f"{method} {path}: {status} {body[:400]!r}")
        return status, (json.loads(body) if body and body[:1] in b"{[" else None), resp_headers


def hekatekey(base: str) -> dict:
    op = Http(base)
    op("POST", "/auth/login", json_body={"email": USER_EMAIL, "password": USER_PASSWORD})
    _, me, _ = op("GET", "/auth/me")
    org = me["organization"]["organizationId"]
    _, client, _ = op(
        "POST",
        f"/admin/organizations/{org}/clients",
        json_body={
            "client_name": "Bench",
            "redirect_uris": [REDIRECT_URI],
            "grant_types": ["authorization_code", "refresh_token", "client_credentials"],
            "response_types": ["code"],
            "scope": "openid profile email offline_access",
        },
    )
    return {
        "target": "hekatekey",
        "base": INTERNAL,
        "discovery": "/.well-known/openid-configuration",
        "jwks": "/.well-known/jwks.json",
        "authorize": "/oauth/authorize",
        "token": "/oauth/token",
        "introspect": "/oauth/introspect",
        "userinfo": "/oauth/userinfo",
        "client_id": client["clientId"],
        "client_secret": client["clientSecret"],
        "scope": "openid profile email offline_access",
        "cc_scope": "",
    }


def keycloak(base: str) -> dict:
    admin = Http(base)
    _, tok, _ = admin(
        "POST",
        "/realms/master/protocol/openid-connect/token",
        form={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": KC_ADMIN_PASSWORD},
    )
    admin.headers["authorization"] = f"Bearer {tok['access_token']}"
    admin("DELETE", "/admin/realms/bench", expect=(204, 404))
    admin(
        "POST",
        "/admin/realms",
        json_body={
            "realm": "bench",
            "enabled": True,
            "sslRequired": "none",
            "defaultSignatureAlgorithm": "ES256",
            "accessTokenLifespan": 3600,
        },
    )
    _, realm, _ = admin("GET", "/admin/realms/bench")
    admin(
        "POST",
        "/admin/realms/bench/components",
        json_body={
            "name": "ecdsa-p256",
            "providerId": "ecdsa-generated",
            "providerType": "org.keycloak.keys.KeyProvider",
            "parentId": realm["id"],
            "config": {"priority": ["200"], "ecdsaEllipticCurveKey": ["P-256"], "active": ["true"], "enabled": ["true"]},
        },
    )
    secret = secrets.token_urlsafe(32)
    admin(
        "POST",
        "/admin/realms/bench/clients",
        json_body={
            "clientId": "bench",
            "enabled": True,
            "publicClient": False,
            "clientAuthenticatorType": "client-secret",
            "secret": secret,
            "standardFlowEnabled": True,
            "serviceAccountsEnabled": True,
            "directAccessGrantsEnabled": False,
            "redirectUris": [REDIRECT_URI],
            "fullScopeAllowed": False,
            "attributes": {"pkce.code.challenge.method": "S256"},
            # Keycloak introspects a token only for a client in its audience.
            "protocolMappers": [
                {
                    "name": "audience",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "config": {"included.client.audience": "bench", "access.token.claim": "true", "introspection.token.claim": "true"},
                }
            ],
        },
    )
    admin(
        "POST",
        "/admin/realms/bench/users",
        json_body={
            "username": "bench",
            "email": USER_EMAIL,
            "firstName": "Bench",
            "lastName": "User",
            "emailVerified": True,
            "enabled": True,
            "credentials": [{"type": "password", "value": USER_PASSWORD, "temporary": False}],
        },
    )
    return {
        "target": "keycloak",
        "base": INTERNAL,
        "discovery": "/realms/bench/.well-known/openid-configuration",
        "jwks": "/realms/bench/protocol/openid-connect/certs",
        "authorize": "/realms/bench/protocol/openid-connect/auth",
        "token": "/realms/bench/protocol/openid-connect/token",
        "introspect": "/realms/bench/protocol/openid-connect/token/introspect",
        "userinfo": "/realms/bench/protocol/openid-connect/userinfo",
        "client_id": "bench",
        "client_secret": secret,
        "scope": "openid profile email",
        "cc_scope": "",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", choices=["hekatekey", "keycloak"])
    ap.add_argument("--base", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    config = hekatekey(args.base) if args.target == "hekatekey" else keycloak(args.base)
    config.update({"redirect_uri": REDIRECT_URI, "username": USER_EMAIL, "password": USER_PASSWORD})
    with open(args.out, "w") as f:
        json.dump(config, f, indent=2)
    print(f"{args.target}: client {config['client_id']} -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
