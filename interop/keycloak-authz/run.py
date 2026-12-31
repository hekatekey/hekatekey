#!/usr/bin/env python3
"""Run Keycloak UMA 2.0 & Authorization Services client interop tests
against a freshly initialized local HekateKey instance.

Suites executed by authz_clients_check.mjs:
  - L64: keycloak-js/authz & real `keycloak-connect` Express `enforcer()`
  - L65: Java `AuthzClient` wire-protocol contract (protection + authorization)
  - L66: Policy Enforcer (paths, methods, enforcement-mode, lazy-load-paths,
         http-method-as-scope, UMA WWW-Authenticate challenge)

Usage:
  interop/keycloak-authz/run.py \\
      --database-url dynamodb://kc_authz?region=us-east-1&endpoint_url=http%3A%2F%2F127.0.0.1%3A58000 \\
      [--binary target/debug/hekatekey] [--report authz-report.json]
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OPERATOR_EMAIL = "ops@authz-interop.example.test"
OPERATOR_PASSWORD = "operator-authz-password-2026"
PASSPHRASE = "correct horse battery staple authz"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def is_dynamodb(url: str) -> bool:
    return urllib.parse.urlsplit(url).scheme.lower() == "dynamodb"


def scratch_database_url(url: str) -> tuple[str, str]:
    name = f"kca_{secrets.token_hex(4)}"
    parsed = urllib.parse.urlsplit(url)
    if is_dynamodb(url):
        if parsed.hostname:
            return urllib.parse.urlunsplit(parsed._replace(netloc=name)), name
        raise ValueError("DynamoDB URL must name a table in host (dynamodb://<table>?region=...)")
    return urllib.parse.urlunsplit(parsed._replace(path=f"/{name}")), name


def drop_database(admin_url: str, db_url: str, db_name: str) -> None:
    if not is_dynamodb(db_url):
        subprocess.run(
            ["psql", admin_url, "-v", "ON_ERROR_STOP=1", "-qc", f"DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"],
            check=False,
            capture_output=True,
        )
        return
    parsed = urllib.parse.urlsplit(db_url)
    query = urllib.parse.parse_qs(parsed.query)
    cmd = ["aws", "dynamodb", "delete-table", "--table-name", db_name]
    if query.get("region"):
        cmd += ["--region", query["region"][-1]]
    if query.get("endpoint_url"):
        cmd += ["--endpoint-url", query["endpoint_url"][-1]]
    subprocess.run(cmd, check=False, capture_output=True)


def wait_ready(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/readyz", timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"HekateKey did not become ready at {url}/readyz within {timeout}s")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run Keycloak Authz / UMA 2.0 client interop suite against HekateKey")
    ap.add_argument("--database-url", required=True, help="PostgreSQL or DynamoDB URL")
    ap.add_argument("--binary", default="target/debug/hekatekey", help="Path to hekatekey binary")
    ap.add_argument("--bind", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    ap.add_argument("--report", default="", help="Optional path to save JSON report")
    ap.add_argument("--also-kcadm", action="store_true", help="Also run interop/keycloak-admin/kcadm_check.sh")
    ap.add_argument("--kcadm-report", default="", help="Optional path to save kcadm JSON report")
    args = ap.parse_args()

    binary = Path(args.binary).resolve()
    if not binary.exists():
        print(f"error: binary not found: {binary}", file=sys.stderr)
        return 2

    db_url, db_name = scratch_database_url(args.database_url)
    if not is_dynamodb(args.database_url):
        subprocess.run(
            ["psql", args.database_url, "-v", "ON_ERROR_STOP=1", "-qc", f"CREATE DATABASE {db_name}"],
            check=True,
        )

    work = Path(tempfile.mkdtemp(prefix="hekatekey-authz-interop-"))
    proc: subprocess.Popen | None = None
    log_f = None
    try:
        port = free_port()
        # Use 127.0.0.1 for local HTTP; if also running Dockerized kcadm, bind 0.0.0.0.
        bind_host = "0.0.0.0" if args.also_kcadm else args.bind
        base_url = f"http://127.0.0.1:{port}"

        pass_file = work / "passphrase.txt"
        pass_file.write_text(PASSPHRASE + "\n")

        seed_file = work / "seed.toml"
        seed_file.write_text(
            f"""[operator]
email = "{OPERATOR_EMAIL}"
password = "{OPERATOR_PASSWORD}"
display_name = "Authz Interop Operator"

[organization]
name = "Authz Interop Org"

[settings]
issuer = "{base_url}"
publicUrl = "{base_url}"
secureCookies = false

[settings.keycloakAdmin]
passwordGrant = true
"""
        )

        init_cmd = [
            str(binary),
            "init",
            "--database-url",
            db_url,
            "--unseal-passphrase-file",
            str(pass_file),
            "--seed",
            str(seed_file),
        ]
        if is_dynamodb(db_url):
            init_cmd.append("--create-table")
        subprocess.run(init_cmd, check=True)

        log_path = work / "hekatekey.log"
        log_f = log_path.open("w")
        proc = subprocess.Popen(
            [
                str(binary),
                "serve",
                "--database-url",
                db_url,
                "--bind",
                f"{bind_host}:{port}",
                "--unseal-passphrase-file",
                str(pass_file),
            ],
            stdout=log_f,
            stderr=subprocess.STDOUT,
        )
        wait_ready(base_url)

        # Install npm deps into scratch directory so the repo stays clean.
        node_dir = work / "node"
        node_dir.mkdir()
        shutil.copy2(HERE / "package.json", node_dir / "package.json")
        shutil.copy2(HERE / "authz_clients_check.mjs", node_dir / "authz_clients_check.mjs")
        subprocess.run(["npm", "install", "--no-audit", "--no-fund", "--silent"], cwd=node_dir, check=True)

        realm = f"authz-{secrets.token_hex(4)}"
        report_path = args.report or str(work / "authz-report.json")
        print(f"=== Keycloak Authorization Services Clients Interop ({base_url}, realm={realm}) ===", flush=True)
        res = subprocess.run(
            ["node", str(node_dir / "authz_clients_check.mjs"), base_url, OPERATOR_EMAIL, OPERATOR_PASSWORD, realm, report_path],
            cwd=node_dir,
        )
        rc = res.returncode

        if args.also_kcadm:
            kcadm_script = HERE.parent / "keycloak-admin" / "kcadm_check.sh"
            kcadm_realm = f"kcadm-{secrets.token_hex(4)}"
            kcadm_report = args.kcadm_report or str(work / "kcadm-report.json")
            print(f"=== Official Keycloak kcadm.sh Interop ({base_url}, realm={kcadm_realm}) ===", flush=True)
            kres = subprocess.run(
                [str(kcadm_script), base_url, OPERATOR_EMAIL, OPERATOR_PASSWORD, kcadm_realm, kcadm_report],
            )
            if kres.returncode != 0:
                rc = kres.returncode

        if rc != 0:
            print("=== HekateKey server log tail ===", file=sys.stderr)
            print("\n".join(log_path.read_text().splitlines()[-40:]), file=sys.stderr)
        return rc
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if log_f is not None:
            log_f.close()
        drop_database(args.database_url, db_url, db_name)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
