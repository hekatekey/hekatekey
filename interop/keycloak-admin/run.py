#!/usr/bin/env python3
"""Run Keycloak's own admin tools against Hekatekey (and, for comparison,
against a real Keycloak), then diff what they read back.

Tools:
  - @keycloak/keycloak-admin-client (npm), driven by admin-client.mjs;
  - python-keycloak's KeycloakAdmin (PyPI), driven by python_keycloak_check.py;
  - the keycloak/keycloak Terraform provider: apply terraform/main.tf, a
    second plan that must be empty, destroy.

Usage:
  interop/keycloak-admin/run.py --database-url postgres://user:pass@host:port/postgres \\
      [--binary target/debug/hekatekey] [--keycloak-url http://127.0.0.1:18083] \\
      [--no-keycloak] [--no-terraform]

For PostgreSQL, the database URL must allow CREATE DATABASE. For DynamoDB,
the script uses a unique scratch table and --create-table. Both are removed
at the end (prefix kc3_). The tools are installed into a temporary directory
(npm, a venv); nothing is installed globally. A real Keycloak to compare
with can be started with:

  docker run -d --name kc-admin-interop -p 18083:8080 \\
      -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \\
      quay.io/keycloak/keycloak:latest start-dev

Exit status 0 only if every tool passed against Hekatekey (and against
Keycloak, when it is compared).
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
OPERATOR_EMAIL = "ops@example.com"
OPERATOR_PASSWORD = "operator password 1"
PASSPHRASE = "correct horse battery staple"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def psql(admin_url: str, sql: str) -> None:
    subprocess.run(["psql", admin_url, "-v", "ON_ERROR_STOP=1", "-qc", sql], check=True, capture_output=True)


def is_dynamodb(url: str) -> bool:
    return urllib.parse.urlsplit(url).scheme.lower() == "dynamodb"


def scratch_database_url(url: str) -> tuple[str, str]:
    name = f"kc3_{secrets.token_hex(4)}"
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
        print(f"warning: could not drop DynamoDB table {db_name}: {result.stderr[-500:]}", file=sys.stderr)


def install_tools(tools: Path, terraform: bool) -> None:
    node = tools / "node"
    node.mkdir(parents=True, exist_ok=True)
    if not (node / "node_modules" / "@keycloak" / "keycloak-admin-client").exists():
        print("installing @keycloak/keycloak-admin-client ...", flush=True)
        run(["npm", "init", "-y"], cwd=node)
        r = run(["npm", "install", "--no-audit", "--no-fund", "@keycloak/keycloak-admin-client"], cwd=node)
        if r.returncode:
            sys.exit(f"npm install failed: {r.stderr[-500:]}")
    shutil.copy(HERE / "admin-client.mjs", node / "admin-client.mjs")
    venv = tools / "venv"
    if not (venv / "bin" / "python").exists():
        print("installing python-keycloak ...", flush=True)
        run([sys.executable, "-m", "venv", str(venv)])
        r = run([str(venv / "bin" / "pip"), "install", "-q", "python-keycloak"])
        if r.returncode:
            sys.exit(f"pip install failed: {r.stderr[-500:]}")
    if terraform:
        tf = tools / "terraform"
        tf.mkdir(exist_ok=True)
        shutil.copy(HERE / "terraform" / "main.tf", tf / "main.tf")
        if not (tf / ".terraform").exists():
            print("terraform init ...", flush=True)
            r = run(["terraform", "init", "-no-color"], cwd=tf)
            if r.returncode:
                sys.exit(f"terraform init failed: {r.stderr[-500:]}")


def start_hekatekey(binary: str, workdir: Path, db_url: str, port: int) -> subprocess.Popen:
    base = f"http://127.0.0.1:{port}"
    (workdir / "passphrase").write_text(PASSPHRASE + "\n")
    (workdir / "password").write_text(OPERATOR_PASSWORD + "\n")
    (workdir / "hekatekey.toml").write_text(f'database_url = "{db_url}"\n')
    (workdir / "seed.toml").write_text(
        'unseal_passphrase_file = "passphrase"\n\n'
        f'[operator]\nemail = "{OPERATOR_EMAIL}"\npassword_file = "password"\n\n'
        '[organization]\nname = "Platform"\n\n'
        f'[settings]\nissuer = "{base}"\n'
        # The admin-cli password grant is off by default (OAuth 2.1).
        "keycloakAdmin = { passwordGrant = true }\n"
    )
    init_command = [binary, "init", "--seed", "seed.toml"]
    if is_dynamodb(db_url):
        init_command.append("--create-table")
    init = run(init_command, cwd=workdir)
    if init.returncode:
        sys.exit(f"hekatekey init failed: {init.stderr[-500:]}")
    log = (workdir / "serve.log").open("wb")
    env = {"PATH": os.environ.get("PATH", "")}
    if is_dynamodb(db_url):
        env.update({key: value for key, value in os.environ.items() if key.startswith("AWS_")})
    proc = subprocess.Popen(
        [binary, "serve", "--bind", f"127.0.0.1:{port}", "--unseal-passphrase-file", "passphrase"],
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


def run_tools(name: str, base: str, user: str, password: str, tools: Path, out: Path, terraform: bool, tag: str) -> dict:
    summary: dict = {}
    print(f"\n== {name}: @keycloak/keycloak-admin-client", flush=True)
    r = subprocess.run(["node", "admin-client.mjs", base, user, password, f"node-{tag}", str(out / f"{name}-node.json")], cwd=tools / "node")
    summary["keycloak-admin-client"] = r.returncode == 0
    print(f"\n== {name}: python-keycloak KeycloakAdmin", flush=True)
    r = subprocess.run([str(tools / "venv" / "bin" / "python"), str(HERE / "python_keycloak_check.py"), base, user, password, f"py-{tag}", str(out / f"{name}-py.json")])
    summary["python-keycloak"] = r.returncode == 0
    if terraform:
        print(f"\n== {name}: terraform keycloak/keycloak provider", flush=True)
        tf = tools / "terraform"
        for state in tf.glob("terraform.tfstate*"):
            state.unlink()
        args = ["-no-color", "-var", f"url={base}", "-var", f"username={user}", "-var", f"password={password}", "-var", f"realm=tf-{tag}"]
        apply = run(["terraform", "apply", "-auto-approve", *args], cwd=tf)
        ok_apply = apply.returncode == 0
        print(f"  [{'PASS' if ok_apply else 'FAIL'}] terraform apply" + ("" if ok_apply else f"\n{apply.stdout[-1500:]}{apply.stderr[-1500:]}"))
        plan = run(["terraform", "plan", "-detailed-exitcode", *args], cwd=tf)
        ok_plan = plan.returncode == 0
        print(f"  [{'PASS' if ok_plan else 'FAIL'}] terraform plan after apply is empty" + ("" if ok_plan else f"\n{plan.stdout[-2500:]}"))
        destroy = run(["terraform", "destroy", "-auto-approve", *args], cwd=tf)
        ok_destroy = destroy.returncode == 0
        print(f"  [{'PASS' if ok_destroy else 'FAIL'}] terraform destroy" + ("" if ok_destroy else f"\n{destroy.stdout[-1500:]}"))
        summary["terraform"] = ok_apply and ok_plan and ok_destroy
    return summary


IGNORED = {"id", "containerId", "createdTimestamp", "parentId", "secret"}


def diff(out: Path) -> list[str]:
    lines: list[str] = []
    for kind, key in (("node", "readBack"), ("py", "representations")):
        try:
            ws = json.loads((out / f"hekatekey-{kind}.json").read_text()).get(key, {})
            kc = json.loads((out / f"keycloak-{kind}.json").read_text()).get(key, {})
        except FileNotFoundError:
            continue
        for name in sorted(set(ws) | set(kc)):
            a, b = ws.get(name) or {}, kc.get(name) or {}
            if not isinstance(a, dict) or not isinstance(b, dict):
                continue
            missing = sorted(set(b) - set(a) - IGNORED)
            if missing:
                lines.append(f"{kind}/{name}: only Keycloak has {', '.join(missing)}")
            for field in sorted((set(a) & set(b)) - IGNORED):
                if a[field] != b[field] and not isinstance(a[field], (list, dict)):
                    lines.append(f"{kind}/{name}.{field}: hekatekey={json.dumps(a[field])} keycloak={json.dumps(b[field])}")
    return lines


def keycloak_up(url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{url}/realms/master", timeout=3) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001
        return False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--database-url", required=True)
    ap.add_argument("--binary", default="target/debug/hekatekey")
    ap.add_argument("--keycloak-url", default="http://127.0.0.1:18083")
    ap.add_argument("--keycloak-user", default="admin")
    ap.add_argument("--keycloak-password", default="admin")
    ap.add_argument("--no-keycloak", action="store_true", help="do not compare with a real Keycloak")
    ap.add_argument("--no-terraform", action="store_true")
    ap.add_argument("--tools", help="directory to install the tools in (default: a temporary one)")
    args = ap.parse_args()
    terraform = not args.no_terraform and shutil.which("terraform") is not None
    binary = str(Path(args.binary).resolve())
    tools = Path(args.tools) if args.tools else Path(tempfile.mkdtemp(prefix="kc-admin-tools-"))
    install_tools(tools, terraform)
    out = Path(tempfile.mkdtemp(prefix="kc-admin-out-"))
    workdir = Path(tempfile.mkdtemp(prefix="kc-admin-hekatekey-"))
    db_url, db_name = scratch_database_url(args.database_url)
    if not is_dynamodb(db_url):
        psql(args.database_url, f"CREATE DATABASE {db_name}")
    proc = None
    summaries: dict = {}
    try:
        port = free_port()
        proc = start_hekatekey(binary, workdir, db_url, port)
        # The same realm names on both servers, so their representations
        # compare field by field.
        tag = secrets.token_hex(3)
        summaries["hekatekey"] = run_tools("hekatekey", f"http://127.0.0.1:{port}", OPERATOR_EMAIL, OPERATOR_PASSWORD, tools, out, terraform, tag)
        if not args.no_keycloak:
            if keycloak_up(args.keycloak_url):
                summaries["keycloak"] = run_tools("keycloak", args.keycloak_url, args.keycloak_user, args.keycloak_password, tools, out, terraform, tag)
            else:
                print(f"\nno Keycloak at {args.keycloak_url}: comparison skipped")
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=10)
        drop_database(args.database_url, db_url, db_name)
    print("\n== Summary")
    for target, summary in summaries.items():
        for tool, ok in summary.items():
            print(f"  [{'PASS' if ok else 'FAIL'}] {target}: {tool}")
    if "keycloak" in summaries:
        print("\n== Representation differences (Hekatekey vs Keycloak, ids and timestamps ignored)")
        for line in diff(out) or ["none"]:
            print(f"  {line}")
    print(f"\noutputs in {out}")
    return 0 if all(all(s.values()) for s in summaries.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
