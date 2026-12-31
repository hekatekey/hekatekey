#!/usr/bin/env python3
"""Start a real `hekatekey` binary with a realm the interop clients use.

Creates a scratch database (`kc1_<random>`) on the PostgreSQL server at
--database-url, runs `hekatekey init` (operator ops@example.com, its
organization), `hekatekey serve`, gives the organization the slug --realm
(the Keycloak realm name), registers a confidential client and makes it
first-party (no consent page, like a Keycloak client without "consent
required"). Writes the target description (JSON) to --out and the server's
pid and scratch database to --out + ".state" for teardown.py.
"""

from __future__ import annotations

import argparse
import json
import secrets
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Api, REDIRECT_URI, USER_EMAIL, USER_PASSWORD  # noqa: E402

PASSPHRASE = "interop unseal passphrase 1"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--database-url", required=True, help="admin URL of a PostgreSQL server")
    ap.add_argument("--binary", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--realm", default="interop")
    ap.add_argument("--out", required=True)
    ap.add_argument("--keycloak-admin-password-grant", action="store_true")
    args = ap.parse_args()

    args.binary = str(Path(args.binary).resolve())
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    db_name = f"kc1_{secrets.token_hex(4)}"
    parsed = urllib.parse.urlsplit(args.database_url)
    db_url = urllib.parse.urlunsplit(parsed._replace(path=f"/{db_name}"))
    subprocess.run(["psql", args.database_url, "-qc", f"CREATE DATABASE {db_name}"], check=True)
    port = free_port()
    base = f"http://127.0.0.1:{port}"

    (workdir / "passphrase").write_text(PASSPHRASE + "\n")
    (workdir / "password").write_text(USER_PASSWORD + "\n")
    (workdir / "hekatekey.toml").write_text(f'database_url = "{db_url}"\n')
    (workdir / "seed.toml").write_text(
        'unseal_passphrase_file = "passphrase"\n\n'
        f'[operator]\nemail = "{USER_EMAIL}"\npassword_file = "password"\n\n'
        '[organization]\nname = "Interop"\n\n'
        f'[settings]\nissuer = "{base}"\n'
        + ("keycloakAdmin = { passwordGrant = true }\n" if args.keycloak_admin_password_grant else "")
    )
    subprocess.run([args.binary, "init", "--seed", "seed.toml"], cwd=workdir, check=True, capture_output=True)
    log = (workdir / "serve.log").open("wb")
    proc = subprocess.Popen(
        [args.binary, "serve", "--bind", f"127.0.0.1:{port}", "--unseal-passphrase-file", "passphrase"],
        cwd=workdir,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    Path(args.out + ".state").write_text(
        json.dumps({"pid": proc.pid, "database": db_name, "database_url": args.database_url})
    )
    for _ in range(300):
        try:
            with urllib.request.urlopen(f"{base}/healthz", timeout=1):
                break
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    else:
        raise SystemExit(f"hekatekey did not start; see {workdir / 'serve.log'}")

    api = Api(base)
    status, _ = api.call("POST", "/auth/login", {"email": USER_EMAIL, "password": USER_PASSWORD})
    assert status == 200, status
    status, me = api.call("GET", "/auth/me")
    org = me["organization"]["organizationId"]
    status, body = api.call(
        "PUT", "/auth/profile", {"name": "Ops Interop", "givenName": "Ops", "familyName": "Interop"}
    )
    assert status == 200, (status, body)
    status, body = api.call("PUT", "/organizations/current/slug", {"slug": args.realm})
    assert status == 200, (status, body)
    status, client = api.call(
        "POST",
        f"/admin/organizations/{org}/clients",
        {
            "client_name": "Interop App",
            "redirect_uris": [REDIRECT_URI],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "openid profile email offline_access",
        },
    )
    assert status == 201, (status, client)
    status, body = api.call(
        "PUT", f"/admin/oauth-clients/{client['clientId']}/policy", {"firstParty": True}
    )
    assert status == 200, (status, body)
    Path(args.out).write_text(
        json.dumps(
            {
                "name": "hekatekey",
                "base": base,
                "realm": args.realm,
                "client_id": client["clientId"],
                "client_secret": client["clientSecret"],
                "username": USER_EMAIL,
                "password": USER_PASSWORD,
                "redirect_uri": REDIRECT_URI,
            },
            indent=2,
        )
    )
    print(f"hekatekey at {base}, realm {args.realm}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
