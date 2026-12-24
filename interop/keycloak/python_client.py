#!/usr/bin/env python3
"""python-keycloak's KeycloakOpenID against a target (Hekatekey or
Keycloak), configured exactly as for Keycloak: server URL, realm name,
client id and secret. Signs in with the authorization code flow + PKCE
through the hosted login, then: token, userinfo, introspect, certs,
decode_token (signature checked against the certs), refresh_token, logout.

Prints PASS/FAIL per step and writes everything it saw (documents, token
responses, claim sets) to --report for diff.py.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import sys
import traceback
import urllib.parse
from pathlib import Path

from keycloak import KeycloakOpenID

sys.path.insert(0, str(Path(__file__).resolve().parent))
from browser import sign_in  # noqa: E402

results: list[tuple[bool, str]] = []


def check(ok, name: str, detail: str = "") -> bool:
    results.append((bool(ok), name))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""), flush=True)
    return bool(ok)


def claims(token: str) -> dict:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True)
    ap.add_argument("--report", required=True)
    args = ap.parse_args()
    t = json.loads(Path(args.target).read_text())
    report: dict = {"target": t["name"]}
    print(f"\n== python-keycloak against {t['name']} ({t['base']}/realms/{t['realm']})")

    kc = KeycloakOpenID(
        server_url=t["base"] + "/",
        realm_name=t["realm"],
        client_id=t["client_id"],
        client_secret_key=t["client_secret"],
    )
    try:
        wk = kc.well_known()
        report["discovery"] = wk
        check(wk["issuer"] == f"{t['base']}/realms/{t['realm']}", "well_known(): issuer is the realm", wk["issuer"])

        verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state = secrets.token_urlsafe(12)
        auth_url = kc.auth_url(
            redirect_uri=t["redirect_uri"],
            scope="openid profile email",
            state=state,
            nonce=secrets.token_urlsafe(12),
            code_challenge=challenge,
            code_challenge_method="S256",
        )
        # python-keycloak leaves the query unencoded (`scope=openid profile
        # email`); a browser percent-encodes what it may not send.
        auth_url = urllib.parse.quote(auth_url, safe=":/?&=%#+")
        landing = sign_in(auth_url, t["username"], t["password"], t["redirect_uri"])
        params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(landing).query))
        report["authorization_response"] = sorted(params)
        check(params.get("state") == state and "code" in params, "auth_url(): signed in, code returned")

        token = kc.token(
            grant_type="authorization_code",
            code=params["code"],
            redirect_uri=t["redirect_uri"],
            code_verifier=verifier,
        )
        report["token_response"] = {k: type(v).__name__ for k, v in token.items()}
        report["access_token"] = claims(token["access_token"])
        report["id_token"] = claims(token["id_token"])
        report["refresh_token"] = claims(token["refresh_token"]) if token["refresh_token"].count(".") == 2 else None
        report["access_token_header"] = json.loads(
            base64.urlsafe_b64decode(token["access_token"].split(".")[0] + "==")
        )
        check(token.get("token_type", "").lower() == "bearer", "token(): authorization_code grant", token.get("token_type"))

        userinfo = kc.userinfo(token["access_token"])
        report["userinfo"] = userinfo
        check(userinfo.get("preferred_username") == t["username"], "userinfo(): preferred_username")

        introspection = kc.introspect(token["access_token"])
        report["introspection"] = introspection
        check(introspection.get("active") is True, "introspect(): active")

        certs = kc.certs()
        report["certs"] = sorted({f"{k.get('kty')}/{k.get('alg')}" for k in certs["keys"]})
        check(bool(certs["keys"]), "certs(): JWKS", ", ".join(report["certs"]))

        decoded = kc.decode_token(token["access_token"], validate=True)
        check(decoded.get("sub") == report["access_token"]["sub"], "decode_token(validate=True): signature verifies")
        decoded_id = kc.decode_token(token["id_token"], validate=True)
        check(decoded_id.get("typ") == "ID", "decode_token(id_token): typ ID")

        try:
            public_key = kc.public_key()
            from cryptography.hazmat.primitives.serialization import load_der_public_key

            load_der_public_key(base64.b64decode(public_key))
            check(True, "public_key(): realm RSA key parses")
        except Exception as e:  # noqa: BLE001
            check(False, "public_key(): realm RSA key parses", repr(e))

        refreshed = kc.refresh_token(token["refresh_token"])
        check("access_token" in refreshed, "refresh_token(): new tokens")
        report["refreshed_token_response"] = sorted(refreshed)

        kc.logout(refreshed["refresh_token"])
        check(True, "logout(refresh_token)")
        try:
            kc.refresh_token(refreshed["refresh_token"])
            check(False, "after logout the refresh token is dead")
        except Exception:  # noqa: BLE001
            check(True, "after logout the refresh token is dead")
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        check(False, "unexpected error", repr(e))

    Path(args.report).write_text(json.dumps(report, indent=2, sort_keys=True, default=str))
    failed = [name for ok, name in results if not ok]
    print(f"  {len(results) - len(failed)}/{len(results)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
