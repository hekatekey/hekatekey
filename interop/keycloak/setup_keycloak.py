#!/usr/bin/env python3
"""Configure a running Keycloak (start-dev, admin/admin) like
setup_hekatekey.py configures Hekatekey: realm --realm, user ops@example.com
(username = email, verified, first and last name so no required action
interrupts the sign-in), and a confidential client with the standard flow,
no consent, the same redirect URI, and itself in its tokens' audience
(Keycloak 26 introspects only for a client in the audience). Writes the target description to --out.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Api, REDIRECT_URI, USER_EMAIL, USER_PASSWORD  # noqa: E402

CLIENT_ID = "interop-app"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", default="http://127.0.0.1:18081")
    ap.add_argument("--realm", default="interop")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    anonymous = Api(args.url)
    for _ in range(180):
        try:
            status, token = anonymous.call(
                "POST",
                "/realms/master/protocol/openid-connect/token",
                form={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "admin"},
            )
            if status == 200:
                break
        except Exception:  # noqa: BLE001
            pass
        time.sleep(1)
    else:
        raise SystemExit(f"Keycloak at {args.url} did not answer")
    admin = Api(args.url, bearer=token["access_token"])
    admin.call("DELETE", f"/admin/realms/{args.realm}")
    status, body = admin.call("POST", "/admin/realms", {"realm": args.realm, "enabled": True})
    assert status == 201, (status, body)
    status, body = admin.call(
        "POST",
        f"/admin/realms/{args.realm}/users",
        {
            "username": USER_EMAIL,
            "email": USER_EMAIL,
            "emailVerified": True,
            "firstName": "Ops",
            "lastName": "Interop",
            "enabled": True,
            "credentials": [{"type": "password", "value": USER_PASSWORD, "temporary": False}],
        },
    )
    assert status == 201, (status, body)
    status, body = admin.call(
        "POST",
        f"/admin/realms/{args.realm}/clients",
        {
            "clientId": CLIENT_ID,
            "protocol": "openid-connect",
            "publicClient": False,
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "consentRequired": False,
            "redirectUris": [REDIRECT_URI],
            # Keycloak 26 introspects a token only for a client in its
            # audience: the usual audience mapper.
            "protocolMappers": [
                {
                    "name": "audience",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "config": {
                        "included.client.audience": CLIENT_ID,
                        "access.token.claim": "true",
                        "introspection.token.claim": "true",
                    },
                }
            ],
        },
    )
    assert status == 201, (status, body)
    status, clients = admin.call("GET", f"/admin/realms/{args.realm}/clients?clientId={CLIENT_ID}")
    status, secret = admin.call("GET", f"/admin/realms/{args.realm}/clients/{clients[0]['id']}/client-secret")
    Path(args.out).write_text(
        json.dumps(
            {
                "name": "keycloak",
                "base": args.url,
                "realm": args.realm,
                "client_id": CLIENT_ID,
                "client_secret": secret["value"],
                "username": USER_EMAIL,
                "password": USER_PASSWORD,
                "redirect_uri": REDIRECT_URI,
            },
            indent=2,
        )
    )
    print(f"keycloak at {args.url}, realm {args.realm}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
