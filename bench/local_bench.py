#!/usr/bin/env python3
"""Reproducible native HTTP & post-quantum signing benchmark for HekateKey.

Standard-library Python 3 only (no k6 or external packages required).

Examples:
  # Benchmark a local release binary against PostgreSQL (ES256, RS256, ML-DSA-65, ML-DSA-87)
  python3 bench/local_bench.py \
    --binary target/release/hekatekey \
    --database-url postgres://postgres:bench@127.0.0.1:15432/bench \
    --concurrency 1,16,64 \
    --duration 10

  # Benchmark against the Cloud Firestore Emulator
  FIRESTORE_EMULATOR_HOST=127.0.0.1:8085 python3 bench/local_bench.py \
    --binary target/release/hekatekey \
    --database-url 'firestore://bench-project/(default)' \
    --concurrency 1,8 \
    --duration 10 \
    --algorithms ES256,ML-DSA-65

  # Benchmark read-only discovery/JWKS/health endpoints of an already running server
  python3 bench/local_bench.py \
    --external-url https://auth.example.com \
    --concurrency 1,8 \
    --requests-per-worker 25
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import html.parser
import http.client
import http.cookiejar
import json
import os
import re
import secrets
import shutil
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REDIRECT_URI = "https://app.example.test/callback"
USER_EMAIL = "bench@example.com"
USER_PASSWORD = "bench-operator-password-1"
UNSEAL_PASSPHRASE = "bench-unseal-passphrase-1"
REALM_SLUG = "bench"


def percentile(values: list[float], p: float) -> float:
    if not values:
        return float("nan")
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((p / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def read_rss_mib(pid: int) -> float:
    """Return resident set size in MiB via ps (works on macOS and Linux)."""
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        return int(out) / 1024.0 if out else float("nan")
    except Exception:
        return float("nan")


def decode_jwt_header(token: str) -> dict:
    seg = token.split(".", 1)[0]
    pad = "=" * ((4 - len(seg) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(seg + pad))


class _FormParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = dict(attrs)
        if tag == "form":
            self._current = {"action": attr.get("action") or "", "fields": [], "buttons": []}
            self.forms.append(self._current)
        elif self._current is not None and tag == "input":
            self._current["fields"].append(
                {
                    "name": attr.get("name") or "",
                    "type": (attr.get("type") or "text").lower(),
                    "value": attr.get("value") or "",
                }
            )
        elif self._current is not None and tag == "button":
            self._current["buttons"].append(
                {
                    "name": attr.get("name") or "",
                    "value": attr.get("value") or "",
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SessionClient:
    """Minimal cookie-aware HTTP client for setup and PKCE authorization flows."""

    def __init__(self, base: str) -> None:
        self.base = base.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            _NoRedirect(),
        )
        self.headers: dict[str, str] = {}

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        json_body=None,
        form: dict[str, str] | None = None,
        extra_headers: dict[str, str] | None = None,
        expect: tuple[int, ...] | None = (200, 201, 204),
    ) -> tuple[int, bytes, http.client.HTTPMessage, str]:
        url = path_or_url if path_or_url.startswith("http") else self.base + path_or_url
        headers = dict(self.headers)
        if extra_headers:
            headers.update(extra_headers)
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["content-type"] = "application/json"
        elif form is not None:
            data = urllib.parse.urlencode(form).encode("utf-8")
            headers["content-type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=60) as resp:
                status, body, resp_headers = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            status, body, resp_headers = exc.code, exc.read(), exc.headers
        if expect is not None and status not in expect:
            raise RuntimeError(f"{method} {url}: unexpected HTTP {status}: {body[:400]!r}")
        return status, body, resp_headers, url

    def json(self, method: str, path: str, **kwargs):
        status, body, headers, _ = self.request(method, path, **kwargs)
        return status, (json.loads(body) if body else None), headers


def _follow_until_callback(
    client: SessionClient,
    status: int,
    body: bytes,
    headers: http.client.HTTPMessage,
    current_url: str,
) -> tuple[int, bytes, http.client.HTTPMessage, str]:
    for _ in range(20):
        if status < 300 or status >= 400:
            return status, body, headers, current_url
        loc = headers.get("Location") or headers.get("location") or ""
        next_url = urllib.parse.urljoin(current_url, loc)
        if next_url.startswith(REDIRECT_URI):
            return status, body, headers, current_url
        status, body, headers, current_url = client.request("GET", next_url, expect=None)
    raise RuntimeError("too many redirects during authorization flow")


def _submit_form(
    client: SessionClient,
    html_text: str,
    page_url: str,
    fields: dict[str, str],
    button: tuple[str, str] | None = None,
) -> tuple[int, bytes, http.client.HTTPMessage, str]:
    parser = _FormParser()
    parser.feed(html_text)
    chosen = None
    for form in parser.forms:
        names = {f["name"] for f in form["fields"]} | {b["name"] for b in form["buttons"]}
        if any(k in names for k in fields) or (button and button[0] in names):
            chosen = form
            break
    if chosen is None:
        raise RuntimeError(f"no matching HTML form on {page_url}")
    payload: dict[str, str] = {}
    for field in chosen["fields"]:
        if field["type"] == "hidden" and field["name"]:
            payload[field["name"]] = field["value"]
    payload.update(fields)
    if button:
        payload[button[0]] = button[1]
    action = urllib.parse.urljoin(page_url, chosen["action"] or page_url)
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(page_url))
    status, body, headers, url = client.request(
        "POST",
        action,
        form=payload,
        extra_headers={"sec-fetch-site": "same-origin", "origin": origin},
        expect=None,
    )
    return _follow_until_callback(client, status, body, headers, url)


def obtain_user_access_token(
    base: str,
    authorize_path: str,
    token_path: str,
    client_id: str,
    client_secret: str,
) -> str:
    """Execute a complete OAuth 2.1 authorization_code + PKCE S256 login flow."""
    browser = SessionClient(base)
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    state = secrets.token_urlsafe(12)
    query = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "scope": "openid profile email offline_access",
            "state": state,
            "nonce": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    status, body, headers, url = browser.request("GET", f"{authorize_path}?{query}", expect=None)
    status, body, headers, url = _follow_until_callback(browser, status, body, headers, url)
    html_text = body.decode("utf-8", errors="replace")
    if status != 200:
        raise RuntimeError(f"expected login page (200), got {status} at {url}")

    # Identifier-first or single-step login page handling
    if 'name="password"' not in html_text:
        user_field = "email" if 'name="email"' in html_text else "username"
        status, body, headers, url = _submit_form(browser, html_text, url, {user_field: USER_EMAIL})
        html_text = body.decode("utf-8", errors="replace")

    user_field = "email" if 'name="email"' in html_text else "username"
    login_fields = {"password": USER_PASSWORD}
    if f'name="{user_field}"' in html_text:
        login_fields[user_field] = USER_EMAIL
    status, body, headers, url = _submit_form(browser, html_text, url, login_fields)
    html_text = body.decode("utf-8", errors="replace")

    if status == 200 and 'name="decision"' in html_text:
        status, body, headers, url = _submit_form(
            browser, html_text, url, {}, button=("decision", "approve")
        )

    loc = headers.get("Location") or headers.get("location") or ""
    match = re.search(r"[?&]code=([^&]+)", loc)
    if not match:
        raise RuntimeError(f"authorization code not found in redirect {loc!r} (status {status})")
    code = urllib.parse.unquote(match.group(1))

    basic = base64.b64encode(
        f"{urllib.parse.quote(client_id, safe='')}:{urllib.parse.quote(client_secret, safe='')}".encode()
    ).decode("ascii")
    _, tok_body, _, _ = browser.request(
        "POST",
        token_path,
        form={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        },
        extra_headers={"authorization": f"Basic {basic}"},
        expect=(200,),
    )
    tok = json.loads(tok_body)
    return tok["access_token"]


def _make_conn(scheme: str, host: str, port: int, ssl_ctx: ssl.SSLContext | None):
    if scheme == "https":
        return http.client.HTTPSConnection(host, port, context=ssl_ctx, timeout=15)
    return http.client.HTTPConnection(host, port, timeout=15)


def _worker_shard(args_tuple: tuple) -> tuple[list[float], int]:
    """Run a shard of keep-alive worker threads inside its own process to avoid GIL contention."""
    (
        scheme,
        host,
        port,
        method,
        path,
        req_headers,
        body,
        expect_substring,
        threads,
        phase_duration,
        per_worker,
    ) = args_tuple
    ssl_ctx = ssl.create_default_context() if scheme == "https" else None
    deadline = time.perf_counter() + phase_duration if phase_duration is not None else None

    def one_thread(_: int) -> tuple[list[float], int]:
        lats: list[float] = []
        errs = 0
        conn = _make_conn(scheme, host, port, ssl_ctx)
        count = 0
        try:
            while True:
                if deadline is not None and time.perf_counter() >= deadline:
                    break
                if per_worker is not None and count >= per_worker:
                    break
                count += 1
                t0 = time.perf_counter()
                try:
                    conn.request(method, path, body=body, headers=req_headers)
                    resp = conn.getresponse()
                    resp_body = resp.read()
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    ok = resp.status == 200 and (
                        expect_substring is None or expect_substring in resp_body
                    )
                    if ok:
                        lats.append(dt_ms)
                    else:
                        errs += 1
                except Exception:
                    errs += 1
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = _make_conn(scheme, host, port, ssl_ctx)
        finally:
            try:
                conn.close()
            except Exception:
                pass
        return lats, errs

    if threads <= 1:
        return one_thread(0)

    all_lats: list[float] = []
    total_errs = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        for lats, errs in pool.map(one_thread, range(threads)):
            all_lats.extend(lats)
            total_errs += errs
    return all_lats, total_errs


def run_http_benchmark(
    *,
    base_url: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    concurrency: int,
    duration_s: float | None = None,
    warmup_s: float = 0.0,
    requests_per_worker: int | None = None,
    expect_substring: bytes | None = None,
    server_pid: int | None = None,
) -> dict:
    parsed = urllib.parse.urlsplit(base_url)
    scheme = parsed.scheme
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    req_headers = {"Connection": "keep-alive"}
    if headers:
        req_headers.update(headers)

    # Shard across up to 4 worker processes for high concurrency to avoid CPython GIL limits.
    num_procs = min(4, concurrency) if concurrency >= 4 and scheme == "http" else 1
    base_threads, rem = divmod(concurrency, num_procs)
    proc_pool = (
        concurrent.futures.ProcessPoolExecutor(max_workers=num_procs) if num_procs > 1 else None
    )

    def execute_phase(phase_duration: float | None, per_worker: int | None, sample_rss: bool):
        stop_event = threading.Event()
        rss_samples: list[float] = []

        def rss_loop() -> None:
            while not stop_event.is_set():
                if server_pid is not None:
                    val = read_rss_mib(server_pid)
                    if val == val:  # not NaN
                        rss_samples.append(val)
                stop_event.wait(0.25)

        sampler_thread = None
        if sample_rss and server_pid is not None:
            sampler_thread = threading.Thread(target=rss_loop, daemon=True)
            sampler_thread.start()

        shard_args = [
            (
                scheme,
                host,
                port,
                method,
                path,
                req_headers,
                body,
                expect_substring,
                base_threads + (1 if i < rem else 0),
                phase_duration,
                per_worker,
            )
            for i in range(num_procs)
        ]

        t_start = time.perf_counter()
        all_lats: list[float] = []
        total_errs = 0
        if proc_pool is None:
            all_lats, total_errs = _worker_shard(shard_args[0])
        else:
            for lats, errs in proc_pool.map(_worker_shard, shard_args):
                all_lats.extend(lats)
                total_errs += errs
        elapsed = time.perf_counter() - t_start

        stop_event.set()
        if sampler_thread is not None:
            sampler_thread.join(timeout=2)

        return all_lats, total_errs, elapsed, rss_samples

    try:
        if warmup_s > 0:
            execute_phase(warmup_s, None, False)
        elif requests_per_worker is not None:
            execute_phase(None, 2, False)

        lats, errs, elapsed, rss_samples = execute_phase(duration_s, requests_per_worker, True)
    finally:
        if proc_pool is not None:
            proc_pool.shutdown(wait=True)
    rps = len(lats) / elapsed if elapsed > 0 else 0.0
    return {
        "concurrency": concurrency,
        "requests": len(lats),
        "errors": errs,
        "elapsed_s": round(elapsed, 3),
        "rps": round(rps, 1),
        "min_ms": round(min(lats), 2) if lats else float("nan"),
        "p50_ms": round(percentile(lats, 50), 2),
        "p95_ms": round(percentile(lats, 95), 2),
        "p99_ms": round(percentile(lats, 99), 2),
        "max_ms": round(max(lats), 2) if lats else float("nan"),
        "rss_peak_mib": round(max(rss_samples), 1) if rss_samples else None,
    }


def wait_ready(url: str, timeout_s: float = 60.0) -> None:
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status == 200:
                    return
        except Exception:
            pass
        time.sleep(0.02)
    raise TimeoutError(f"timed out waiting for {url}")


def start_hekatekey(
    binary: Path,
    database_url: str,
    bind: str,
    passphrase_file: Path,
    log_level: str,
    max_connections: int,
) -> subprocess.Popen:
    cmd = [
        str(binary),
        "serve",
        "--database-url",
        database_url,
        "--bind",
        bind,
        "--unseal-passphrase-file",
        str(passphrase_file),
        "--log-level",
        log_level,
        "--max-connections",
        str(max_connections),
    ]
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop_process(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def benchmark_external(args: argparse.Namespace) -> dict:
    levels = [int(x) for x in args.concurrency.split(",") if x.strip()]
    endpoints = [
        ("healthz", "GET", "/healthz", None),
        ("discovery", "GET", "/.well-known/openid-configuration", b"issuer"),
        ("jwks", "GET", "/.well-known/jwks.json", b"keys"),
    ]
    rows = []
    for name, method, path, substr in endpoints:
        for conc in levels:
            res = run_http_benchmark(
                base_url=args.external_url,
                method=method,
                path=path,
                concurrency=conc,
                duration_s=None if args.requests_per_worker else args.duration,
                warmup_s=0.0 if args.requests_per_worker else args.warmup,
                requests_per_worker=args.requests_per_worker,
                expect_substring=substr,
            )
            res["scenario"] = name
            rows.append(res)
            print(
                f"{name:14s} conc={conc:2d} req={res['requests']:5d} err={res['errors']} "
                f"p50={res['p50_ms']:7.2f}ms p95={res['p95_ms']:7.2f}ms "
                f"p99={res['p99_ms']:7.2f}ms rps={res['rps']:8.1f}"
            )
    return {"mode": "external", "results": rows}


def benchmark_local(args: argparse.Namespace) -> dict:
    binary = Path(args.binary).resolve()
    if not binary.is_file():
        raise SystemExit(f"binary not found: {binary}")
    binary_mib = round(binary.stat().st_size / (1024 * 1024), 2)
    base_url = f"http://{args.bind}"
    levels = [int(x) for x in args.concurrency.split(",") if x.strip()]
    algorithms = [x.strip() for x in args.algorithms.split(",") if x.strip()]

    tmpdir = Path(tempfile.mkdtemp(prefix="hkbench-"))
    proc: subprocess.Popen | None = None
    try:
        passphrase_file = tmpdir / "passphrase.txt"
        password_file = tmpdir / "password.txt"
        seed_file = tmpdir / "seed.toml"
        passphrase_file.write_text(UNSEAL_PASSPHRASE + "\n")
        password_file.write_text(USER_PASSWORD + "\n")
        seed_file.write_text(
            f"""unseal_passphrase_file = "{passphrase_file}"

[operator]
email = "{USER_EMAIL}"
password_file = "{password_file}"

[organization]
name = "Bench"

[settings]
issuer = "{base_url}"
secureCookies = false

[settings.tokens]
signingAlgorithm = "ES256"
accessTokenTtlSeconds = 3600

[settings.rateLimit]
maxRequests = 100000
windowSeconds = 1

[settings.oauthRateLimit]
maxRequests = 1000000
windowSeconds = 1
"""
        )

        # Initialize database
        t_init0 = time.perf_counter()
        init_res = subprocess.run(
            [
                str(binary),
                "init",
                "--database-url",
                args.database_url,
                "--seed",
                str(seed_file),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if init_res.returncode != 0:
            raise RuntimeError(f"hekatekey init failed ({init_res.returncode}): {init_res.stderr}")
        init_s = round(time.perf_counter() - t_init0, 3)

        # Measure cold starts (process spawn -> /readyz 200)
        cold_starts: list[float] = []
        idle_rss_samples: list[float] = []
        for _ in range(args.coldstarts):
            t0 = time.perf_counter()
            proc = start_hekatekey(
                binary, args.database_url, args.bind, passphrase_file, args.log_level, args.max_connections
            )
            wait_ready(f"{base_url}/readyz")
            cold_starts.append(round(time.perf_counter() - t0, 3))
            time.sleep(0.5)
            idle_rss_samples.append(round(read_rss_mib(proc.pid), 1))
            stop_process(proc)
            proc = None

        # Start server for load benchmarks
        proc = start_hekatekey(
            binary, args.database_url, args.bind, passphrase_file, args.log_level, args.max_connections
        )
        wait_ready(f"{base_url}/readyz")
        time.sleep(0.5)
        idle_rss_mib = round(read_rss_mib(proc.pid), 1)

        # Configure realm slug and confidential OAuth client
        op = SessionClient(base_url)
        op.json("POST", "/auth/login", json_body={"email": USER_EMAIL, "password": USER_PASSWORD})
        _, me, _ = op.json("GET", "/auth/me")
        org_id = me["organization"]["organizationId"]
        op.json("PUT", "/organizations/current/slug", json_body={"slug": REALM_SLUG})
        _, client, _ = op.json(
            "POST",
            f"/admin/organizations/{org_id}/clients",
            json_body={
                "client_name": "Bench",
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code", "refresh_token", "client_credentials"],
                "response_types": ["code"],
                "scope": "openid profile email offline_access",
            },
        )
        client_id = client["clientId"]
        client_secret = client["clientSecret"]
        basic = base64.b64encode(
            f"{urllib.parse.quote(client_id, safe='')}:{urllib.parse.quote(client_secret, safe='')}".encode()
        ).decode("ascii")

        # Obtain root-scoped token (for /oauth/introspect) and realm-scoped token (for /realms/{realm}/.../userinfo)
        root_access_token = obtain_user_access_token(
            base_url, "/oauth/authorize", "/oauth/token", client_id, client_secret
        )
        realm_access_token = obtain_user_access_token(
            base_url,
            f"/realms/{REALM_SLUG}/protocol/openid-connect/auth",
            f"/realms/{REALM_SLUG}/protocol/openid-connect/token",
            client_id,
            client_secret,
        )

        # Sanity-check introspect & realm userinfo
        _, intro_resp, _ = op.json(
            "POST",
            "/oauth/introspect",
            form={"token": root_access_token},
            extra_headers={"authorization": f"Basic {basic}"},
        )
        if not intro_resp.get("active"):
            raise RuntimeError(f"introspection sanity check failed: {intro_resp}")
        _, ui_resp, _ = op.json(
            "GET",
            f"/realms/{REALM_SLUG}/protocol/openid-connect/userinfo",
            extra_headers={"authorization": f"Bearer {realm_access_token}"},
        )
        if "sub" not in ui_resp:
            raise RuntimeError(f"realm userinfo sanity check failed: {ui_resp}")

        print(
            f"INFO binary={binary_mib} MiB init={init_s}s "
            f"coldstart_median={statistics.median(cold_starts):.3f}s ({cold_starts}) "
            f"idle_rss={idle_rss_mib} MiB"
        )

        endpoint_results = []
        endpoint_specs = [
            ("healthz", "GET", "/healthz", None, None, None),
            ("discovery", "GET", "/.well-known/openid-configuration", None, None, b"issuer"),
            ("jwks", "GET", "/.well-known/jwks.json", None, None, b"keys"),
            (
                "introspect",
                "POST",
                "/oauth/introspect",
                {
                    "authorization": f"Basic {basic}",
                    "content-type": "application/x-www-form-urlencoded",
                },
                urllib.parse.urlencode({"token": root_access_token}).encode("ascii"),
                b'"active":true',
            ),
            (
                "realm_userinfo",
                "GET",
                f"/realms/{REALM_SLUG}/protocol/openid-connect/userinfo",
                {"authorization": f"Bearer {realm_access_token}"},
                None,
                b'"sub"',
            ),
        ]

        for name, method, path, hdrs, body, substr in endpoint_specs:
            for conc in levels:
                res = run_http_benchmark(
                    base_url=base_url,
                    method=method,
                    path=path,
                    headers=hdrs,
                    body=body,
                    concurrency=conc,
                    duration_s=args.duration,
                    warmup_s=args.warmup,
                    expect_substring=substr,
                    server_pid=proc.pid,
                )
                res["scenario"] = name
                endpoint_results.append(res)
                print(
                    f"ENDPOINT {name:16s} conc={conc:2d} req={res['requests']:7d} err={res['errors']} "
                    f"p50={res['p50_ms']:6.2f}ms p95={res['p95_ms']:6.2f}ms p99={res['p99_ms']:6.2f}ms "
                    f"rps={res['rps']:9.1f} rss_peak={res['rss_peak_mib']} MiB"
                )

        # Signing algorithm matrix: client_credentials across ES256, RS256, ML-DSA-65, ML-DSA-87
        pqc_results = []
        cc_body = urllib.parse.urlencode({"grant_type": "client_credentials"}).encode("ascii")
        cc_headers = {
            "authorization": f"Basic {basic}",
            "content-type": "application/x-www-form-urlencoded",
        }
        for alg in algorithms:
            _, view, _ = op.json("GET", "/admin/settings")
            settings = view["settings"]
            settings["tokens"]["signingAlgorithm"] = alg
            op.json("PUT", "/admin/settings", json_body=settings)

            # Verify token header alg and capture signed JWT byte size
            _, sample_tok, _ = op.json(
                "POST",
                "/oauth/token",
                form={"grant_type": "client_credentials"},
                extra_headers={"authorization": f"Basic {basic}"},
            )
            access_jwt = sample_tok["access_token"]
            hdr = decode_jwt_header(access_jwt)
            if hdr.get("alg") != alg:
                raise RuntimeError(f"expected alg={alg}, got {hdr}")
            jwt_bytes = len(access_jwt)

            for conc in levels:
                res = run_http_benchmark(
                    base_url=base_url,
                    method="POST",
                    path="/oauth/token",
                    headers=cc_headers,
                    body=cc_body,
                    concurrency=conc,
                    duration_s=args.duration,
                    warmup_s=args.warmup,
                    expect_substring=b'"access_token"',
                    server_pid=proc.pid,
                )
                res["algorithm"] = alg
                res["jwt_bytes"] = jwt_bytes
                pqc_results.append(res)
                print(
                    f"SIGNING  {alg:16s} conc={conc:2d} req={res['requests']:7d} err={res['errors']} "
                    f"jwt={jwt_bytes:4d}B p50={res['p50_ms']:6.2f}ms p95={res['p95_ms']:6.2f}ms "
                    f"p99={res['p99_ms']:6.2f}ms rps={res['rps']:9.1f} rss_peak={res['rss_peak_mib']} MiB"
                )

        peak_rss = max(
            [idle_rss_mib]
            + [r["rss_peak_mib"] for r in endpoint_results + pqc_results if r["rss_peak_mib"] is not None]
        )
        return {
            "mode": "local",
            "binary_mib": binary_mib,
            "init_s": init_s,
            "cold_starts_s": cold_starts,
            "cold_start_median_s": round(statistics.median(cold_starts), 3),
            "idle_rss_mib": idle_rss_mib,
            "peak_rss_mib": round(peak_rss, 1),
            "endpoints": endpoint_results,
            "signing_algorithms": pqc_results,
        }
    finally:
        stop_process(proc)
        shutil.rmtree(tmpdir, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--binary", help="Path to release hekatekey binary (local mode)")
    ap.add_argument("--database-url", help="Storage URL: postgres://... or firestore://... (local mode)")
    ap.add_argument("--external-url", help="Benchmark an already-running HTTP/HTTPS base URL")
    ap.add_argument("--bind", default="127.0.0.1:18086")
    ap.add_argument("--algorithms", default="ES256,RS256,ML-DSA-65,ML-DSA-87")
    ap.add_argument("--concurrency", default="1,16,64")
    ap.add_argument("--duration", type=float, default=10.0)
    ap.add_argument("--warmup", type=float, default=2.0)
    ap.add_argument("--requests-per-worker", type=int, default=None)
    ap.add_argument("--coldstarts", type=int, default=5)
    ap.add_argument("--log-level", default="info")
    ap.add_argument("--max-connections", type=int, default=20)
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args()

    if args.external_url:
        summary = benchmark_external(args)
    else:
        if not args.binary or not args.database_url:
            ap.error("--binary and --database-url are required unless --external-url is set")
        summary = benchmark_local(args)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
