#!/usr/bin/env python3
"""Run the official Java org.keycloak:keycloak-admin-client suite against HekateKey.

Usage:
  interop/keycloak-admin/java-admin-client/run.py \\
      --database-url postgres://user:pass@host:port/postgres \\
      [--binary target/debug/hekatekey] [--report /tmp/java-admin-report.json]

  # Or against an already-running server:
  interop/keycloak-admin/java-admin-client/run.py \\
      --base-url http://127.0.0.1:8080 --username ops@example.com --password '...'

For PostgreSQL, the database URL must allow CREATE DATABASE. For DynamoDB,
the script uses a unique scratch table (prefix kcj_) and --create-table.
Gradle build output is written into a temporary directory so the working tree
stays clean.
"""

from __future__ import annotations

import argparse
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
OPERATOR_EMAIL = "ops@example.com"
OPERATOR_PASSWORD = "operator-password-" + secrets.token_hex(6)
PASSPHRASE = "passphrase-" + secrets.token_hex(12)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def is_dynamodb(url: str) -> bool:
    return urllib.parse.urlsplit(url).scheme.lower() == "dynamodb"


def psql(admin_url: str, sql: str) -> None:
    subprocess.run(
        ["psql", admin_url, "-v", "ON_ERROR_STOP=1", "-qc", sql],
        check=True,
        capture_output=True,
    )


def scratch_database_url(url: str) -> tuple[str, str]:
    name = f"kcj_{secrets.token_hex(4)}"
    parsed = urllib.parse.urlsplit(url)
    if is_dynamodb(url):
        if not parsed.hostname:
            raise ValueError("the DynamoDB URL must name a table in its host")
        return urllib.parse.urlunsplit(parsed._replace(netloc=name)), name
    return urllib.parse.urlunsplit(parsed._replace(path=f"/{name}")), name


def drop_database(admin_url: str, db_url: str, db_name: str) -> None:
    if not is_dynamodb(db_url):
        psql(admin_url, f"DROP DATABASE IF EXISTS {db_name} WITH (FORCE)")
        return
    parsed = urllib.parse.urlsplit(db_url)
    query = urllib.parse.parse_qs(parsed.query)
    command = ["aws", "dynamodb", "delete-table", "--table-name", db_name]
    if query.get("region"):
        command += ["--region", query["region"][-1]]
    if query.get("endpoint_url"):
        command += ["--endpoint-url", query["endpoint_url"][-1]]
    result = run(command)
    if result.returncode and "ResourceNotFoundException" not in result.stderr:
        print(
            f"warning: could not drop DynamoDB table {db_name}: {result.stderr[-500:]}",
            file=sys.stderr,
        )


def start_hekatekey(
    binary: str, workdir: Path, db_url: str, port: int
) -> subprocess.Popen:
    base = f"http://127.0.0.1:{port}"
    (workdir / "passphrase").write_text(PASSPHRASE + "\n")
    (workdir / "password").write_text(OPERATOR_PASSWORD + "\n")
    (workdir / "hekatekey.toml").write_text(f'database_url = "{db_url}"\n')
    (workdir / "seed.toml").write_text(
        'unseal_passphrase_file = "passphrase"\n\n'
        f'[operator]\nemail = "{OPERATOR_EMAIL}"\npassword_file = "password"\n\n'
        '[organization]\nname = "Platform"\n\n'
        f'[settings]\nissuer = "{base}"\n'
        "keycloakAdmin = { passwordGrant = true }\n"
    )
    init_cmd = [binary, "init", "--seed", "seed.toml"]
    if is_dynamodb(db_url):
        init_cmd.append("--create-table")
    init = run(init_cmd, cwd=workdir)
    if init.returncode:
        sys.exit(f"hekatekey init failed: {init.stdout[-400:]}{init.stderr[-500:]}")

    log = (workdir / "serve.log").open("wb")
    env = {"PATH": os.environ.get("PATH", "")}
    if is_dynamodb(db_url):
        env.update(
            {k: v for k, v in os.environ.items() if k.startswith("AWS_")}
        )
    proc = subprocess.Popen(
        [
            binary,
            "serve",
            "--bind",
            f"127.0.0.1:{port}",
            "--unseal-passphrase-file",
            "passphrase",
        ],
        cwd=workdir,
        stdout=log,
        stderr=subprocess.STDOUT,
        env=env,
    )
    for _ in range(150):
        try:
            with urllib.request.urlopen(f"{base}/healthz", timeout=1) as r:
                if r.status == 200:
                    return proc
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    proc.kill()
    sys.exit(f"hekatekey did not start; see {workdir / 'serve.log'}")


def run_gradle(
    base_url: str,
    username: str,
    password: str,
    realm: str,
    report: str | None,
) -> int:
    gradle = shutil.which("gradle")
    if not gradle:
        sys.exit("gradle not found on PATH")
    stage = Path(tempfile.mkdtemp(prefix="kc-java-admin-build-"))
    try:
        proj = stage / "project"
        shutil.copytree(
            HERE,
            proj,
            ignore=shutil.ignore_patterns(".gradle", "build", "__pycache__"),
        )
        args_list = [base_url, username, password, realm]
        if report:
            args_list.append(str(Path(report).resolve()))
        cli_args = " ".join(args_list)
        cmd = [
            gradle,
            "--no-daemon",
            "--console=plain",
            "-q",
            "run",
            f"--args={cli_args}",
        ]
        res = subprocess.run(cmd, cwd=proj)
        return res.returncode
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--database-url", help="PostgreSQL or DynamoDB URL")
    ap.add_argument("--binary", default="target/debug/hekatekey")
    ap.add_argument("--base-url", help="Use an already-running server URL")
    ap.add_argument("--username", default=OPERATOR_EMAIL)
    ap.add_argument("--password", default=OPERATOR_PASSWORD)
    ap.add_argument("--realm", default=f"java-{secrets.token_hex(4)}")
    ap.add_argument("--report", help="Optional path to write JSON report")
    args = ap.parse_args()

    if args.base_url:
        return run_gradle(
            args.base_url, args.username, args.password, args.realm, args.report
        )

    if not args.database_url:
        sys.exit("either --database-url or --base-url is required")

    binary = str(Path(args.binary).resolve())
    workdir = Path(tempfile.mkdtemp(prefix="kc-java-admin-srv-"))
    db_url, db_name = scratch_database_url(args.database_url)
    if not is_dynamodb(db_url):
        psql(args.database_url, f"CREATE DATABASE {db_name}")

    proc = None
    try:
        port = free_port()
        proc = start_hekatekey(binary, workdir, db_url, port)
        base_url = f"http://127.0.0.1:{port}"
        return run_gradle(
            base_url, OPERATOR_EMAIL, OPERATOR_PASSWORD, args.realm, args.report
        )
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        drop_database(args.database_url, db_url, db_name)
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
