#!/usr/bin/env python3
"""Reusable black-box OIDC, Keycloak, security and FIPS 204 probe.

Examples:
  probe.py --base-url http://127.0.0.1:8080 --realm interop \
    --admin-username ops@example.com --admin-password '...' \
    --client-id wsc_... --client-secret '...' --report report.json
  probe.py --base-url https://id.example.com --realm master \
    --admin-username admin --admin-password '...'

The target must be a test deployment. The probe creates uniquely named
fixtures when needed, restores client configuration and deletes its fixtures.
It prints human-readable results to stderr and writes structured JSON to
--report, or to stdout when --report is omitted. Any FAIL exits non-zero.
"""

from __future__ import annotations

import argparse
import base64
import copy
import dataclasses
import datetime as dt
import hashlib
import hmac
import http.client
import http.cookiejar
import json
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable

PQC = {"ML-DSA-65": (1952, 3309), "ML-DSA-87": (2592, 4627)}
SSRF_TARGETS = [
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1:9001/",
    "http://[::ffff:169.254.169.254]/",
    "http://168.63.129.16/",
    "https://169.254.169.254/latest/meta-data/",
    "https://127.0.0.1:9001/",
    "https://[::ffff:169.254.169.254]/",
    "https://[fd00:ec2::254]/",
    "https://168.63.129.16/",
]
MAX_RESPONSE = 4 * 1024 * 1024


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64url(raw: str) -> bytes:
    return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))


def json_bytes(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode()


def jwt_part(token: str, index: int) -> dict:
    return json.loads(unb64url(token.split(".")[index]))


def unsigned_jwt(header: dict, claims: dict, signature: bytes = b"") -> str:
    return f"{b64url(json_bytes(header))}.{b64url(json_bytes(claims))}.{b64url(signature)}"


def token_hash(value: str, alg: str) -> str:
    if alg in PQC:
        return b64url(hashlib.shake_256(value.encode("ascii")).digest(64)[:32])
    return b64url(hashlib.sha256(value.encode("ascii")).digest()[:16])


@dataclasses.dataclass
class Response:
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    error: str = ""

    def header(self, name: str) -> str | None:
        values = [v for k, v in self.headers if k.lower() == name.lower()]
        return ", ".join(values) if values else None

    def json(self) -> Any:
        return json.loads(self.body) if self.body else None

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class HttpClient:
    def __init__(self, base_url: str, timeout: float, insecure: bool):
        self.parts = urllib.parse.urlsplit(base_url)
        if self.parts.scheme not in ("http", "https") or not self.parts.hostname:
            raise ValueError("--base-url must be an http:// or https:// URL")
        if self.parts.username or self.parts.password or self.parts.query or self.parts.fragment:
            raise ValueError("--base-url must not contain credentials, a query or a fragment")
        self.prefix = self.parts.path.rstrip("/")
        self.timeout = timeout
        self.context = ssl._create_unverified_context() if insecure else None

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        form: Iterable[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes | None = None,
        headers: dict[str, str] | list[tuple[str, str]] | None = None,
    ) -> Response:
        if json_body is not None:
            body = json_bytes(json_body)
        elif form is not None:
            pairs = list(form.items()) if isinstance(form, dict) else list(form)
            body = urllib.parse.urlencode(pairs).encode()
        target = self.prefix + ("/" + path.lstrip("/") if path else "")
        if not target:
            target = "/"
        conn_class = http.client.HTTPSConnection if self.parts.scheme == "https" else http.client.HTTPConnection
        options = {"host": self.parts.hostname, "port": self.parts.port, "timeout": self.timeout}
        if self.context is not None:
            options["context"] = self.context
        conn = conn_class(**options)
        try:
            conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            outgoing = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
            names = {name.lower() for name, _ in outgoing}
            if "host" not in names:
                conn.putheader("Host", self.parts.netloc)
            if "accept-encoding" not in names:
                conn.putheader("Accept-Encoding", "identity")
            if json_body is not None and "content-type" not in names:
                conn.putheader("Content-Type", "application/json")
            if form is not None and "content-type" not in names:
                conn.putheader("Content-Type", "application/x-www-form-urlencoded")
            for name, value in outgoing:
                conn.putheader(name, value)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            raw = conn.getresponse()
            data = raw.read(MAX_RESPONSE + 1)
            return Response(raw.status, raw.getheaders(), data)
        except (OSError, http.client.HTTPException) as exc:
            return Response(0, [], b"", f"{type(exc).__name__}: {exc}")
        finally:
            conn.close()

    def bearer(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}


class Report:
    def __init__(self, base_url: str, realm: str):
        self.started = time.monotonic()
        self.document = {
            "schema": "hekatekey-security-probe/v1",
            "base_url": base_url,
            "realm": realm,
            "started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "results": [],
        }

    def add(self, status: str, battery: str, name: str, expected: str, observed: Any, http_status: int | None = None):
        item = {
            "battery": battery,
            "name": name,
            "status": status,
            "expected": expected,
            "observed": str(observed)[:1200],
        }
        if http_status is not None:
            item["http_status"] = http_status
        self.document["results"].append(item)
        print(f"[{status}] {battery}/{name}: {observed}", file=sys.stderr, flush=True)

    def passed(self, battery: str, name: str, expected: str, observed: Any, http_status: int | None = None):
        self.add("PASS", battery, name, expected, observed, http_status)

    def failed(self, battery: str, name: str, expected: str, observed: Any, http_status: int | None = None):
        self.add("FAIL", battery, name, expected, observed, http_status)

    def warned(self, battery: str, name: str, expected: str, observed: Any, http_status: int | None = None):
        self.add("WARN", battery, name, expected, observed, http_status)

    def check(self, ok: bool, battery: str, name: str, expected: str, observed: Any, http_status: int | None = None) -> bool:
        self.add("PASS" if ok else "FAIL", battery, name, expected, observed, http_status)
        return ok

    def finish(self) -> dict:
        self.document["duration_seconds"] = round(time.monotonic() - self.started, 3)
        self.document["summary"] = {
            status: sum(r["status"] == status for r in self.document["results"])
            for status in ("PASS", "FAIL", "WARN")
        }
        self.document["success"] = self.document["summary"]["FAIL"] == 0
        return self.document


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class _Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self.current: dict | None = None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "form":
            self.current = {"action": values.get("action"), "fields": [], "names": set()}
            self.forms.append(self.current)
        elif self.current is not None and tag == "input" and values.get("name"):
            self.current["names"].add(values["name"])
            if values.get("type") == "hidden":
                self.current["fields"].append((values["name"], values.get("value") or ""))

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


class Browser:
    def __init__(self, timeout: float):
        self.timeout = timeout

    def sign_in(self, auth_url: str, username: str, password: str, redirect_uri: str) -> str:
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), _NoRedirect())

        def fetch(method: str, url: str, fields=None):
            data = urllib.parse.urlencode(fields).encode() if fields is not None else None
            headers = {"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"} if fields is not None else {}
            for cookie in jar:
                cookie.secure = False
            request = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with opener.open(request, timeout=self.timeout) as response:
                    return response.status, response.headers, response.read(MAX_RESPONSE).decode("utf-8", "replace"), url
            except urllib.error.HTTPError as exc:
                return exc.code, exc.headers, exc.read(MAX_RESPONSE).decode("utf-8", "replace"), url

        status, headers, body, url = fetch("GET", auth_url)
        for _ in range(30):
            if 300 <= status < 400:
                location = headers.get("location")
                if not location:
                    raise RuntimeError("redirect without Location")
                target = urllib.parse.urljoin(url, location)
                if target.startswith(redirect_uri):
                    return target
                status, headers, body, url = fetch("GET", target)
                continue
            parser = _Forms()
            parser.feed(body)
            form = next((item for item in parser.forms if "password" in item["names"]), None)
            if form is not None:
                fields = [pair for pair in form["fields"] if pair[0] not in ("username", "email", "password")]
                user_field = "username" if "username" in form["names"] else "email"
                fields.extend([(user_field, username), ("password", password)])
            else:
                form = next((item for item in parser.forms if "decision" in item["names"]), None)
                if form is None:
                    raise RuntimeError(f"no sign-in or consent form at {url}: HTTP {status}")
                fields = form["fields"] + [("decision", "approve")]
            status, headers, body, url = fetch("POST", urllib.parse.urljoin(url, form["action"] or url), fields)
        raise RuntimeError("too many browser steps")


def verify_jwt(token: str, jwk: dict) -> tuple[bool, str]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa, utils

        header = jwt_part(token, 0)
        alg = header["alg"]
        if jwk.get("alg") != alg or (header.get("kid") is not None and header.get("kid") != jwk.get("kid")):
            return False, "JWK alg/kid does not match the token"
        signing_input, signature_text = token.rsplit(".", 1)
        signature = unb64url(signature_text)
        if alg in PQC:
            expected_public, expected_signature = PQC[alg]
            public = unb64url(jwk["pub"])
            if len(public) != expected_public or len(signature) != expected_signature:
                return False, f"FIPS 204 lengths: public={len(public)}, signature={len(signature)}"
            cls = mldsa.MLDSA65PublicKey if alg == "ML-DSA-65" else mldsa.MLDSA87PublicKey
            key = cls.from_public_bytes(public)
            key.verify(signature, signing_input.encode("ascii"), context=b"")
        elif alg == "RS256":
            numbers = rsa.RSAPublicNumbers(int.from_bytes(unb64url(jwk["e"]), "big"), int.from_bytes(unb64url(jwk["n"]), "big"))
            numbers.public_key().verify(signature, signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        elif alg == "PS256":
            numbers = rsa.RSAPublicNumbers(int.from_bytes(unb64url(jwk["e"]), "big"), int.from_bytes(unb64url(jwk["n"]), "big"))
            numbers.public_key().verify(signature, signing_input.encode("ascii"), padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        elif alg == "ES256":
            if len(signature) != 64:
                return False, f"JWS ES256 signature length is {len(signature)}, expected 64"
            numbers = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64url(jwk["x"]), "big"), int.from_bytes(unb64url(jwk["y"]), "big"), ec.SECP256R1())
            der = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
            numbers.public_key().verify(der, signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
        else:
            return False, f"unsupported verification algorithm {alg}"
        return True, "signature and FIPS/JOSE key constraints verified"
    except InvalidSignature:
        return False, "invalid signature"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


class Probe:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.realm = args.realm
        self.http = HttpClient(args.base_url, args.timeout, args.insecure)
        self.report = Report(args.base_url.rstrip("/"), args.realm)
        self.realm_path = "/realms/" + urllib.parse.quote(args.realm, safe="")
        self.token_path = self.realm_path + "/protocol/openid-connect/token"
        self.userinfo_path = self.realm_path + "/protocol/openid-connect/userinfo"
        self.admin_token: str | None = None
        self.client: dict | None = None
        self.original_client: dict | None = None
        self.created_client = False
        self.created_realms: list[str] = []
        self.created_users: list[tuple[str, str]] = []
        self.created_idps: list[str] = []
        self.extra_clients: list[str] = []
        self.discovery: dict = {}
        self.jwks: dict = {}
        self.last_flow: dict = {}

    def admin_headers(self) -> dict[str, str]:
        if not self.admin_token:
            raise RuntimeError("admin token is unavailable")
        return self.http.bearer(self.admin_token)

    def authenticate_admin(self):
        battery = "setup"
        response = self.http.request("POST", "/realms/master/protocol/openid-connect/token", form={
            "grant_type": "password",
            "client_id": self.args.admin_client_id,
            "username": self.args.admin_username,
            "password": self.args.admin_password,
            "scope": "openid",
        })
        try:
            body = response.json()
        except Exception:
            body = {}
        if response.status == 200 and isinstance(body, dict) and body.get("access_token"):
            self.admin_token = body["access_token"]
            self.report.passed(battery, "admin password grant", "admin access token", "authenticated", response.status)
        else:
            self.report.failed(battery, "admin password grant", "admin access token", self._response_summary(response), response.status)

    def load_metadata(self):
        response = self.http.request("GET", self.realm_path + "/.well-known/openid-configuration")
        try:
            self.discovery = response.json()
        except Exception:
            self.discovery = {}
        self.report.check(response.status == 200 and isinstance(self.discovery, dict) and self.discovery.get("jwks_uri"), "pqc", "discovery", "OIDC discovery with jwks_uri", self._response_summary(response), response.status)
        if self.discovery.get("jwks_uri"):
            path = self._local_path(self.discovery["jwks_uri"], self.realm_path + "/protocol/openid-connect/certs")
            response = self.http.request("GET", path)
            try:
                self.jwks = response.json()
            except Exception:
                self.jwks = {}
            self.report.check(response.status == 200 and isinstance(self.jwks.get("keys"), list), "pqc", "JWKS", "JWKS key array", self._response_summary(response), response.status)

    def ensure_client(self):
        if not self.admin_token:
            self.report.warned("setup", "client fixture", "client representation", "skipped without admin token")
            return
        if self.args.client_id:
            response = self.http.request("GET", f"/admin/realms/{self.realm}/clients?clientId={urllib.parse.quote(self.args.client_id)}", headers=self.admin_headers())
            clients = response.json() if response.status == 200 else []
            self.client = next((c for c in clients if c.get("clientId") == self.args.client_id), None) if isinstance(clients, list) else None
            self.report.check(self.client is not None, "setup", "client lookup", "existing test client", f"HTTP {response.status}, matches={len(clients) if isinstance(clients, list) else '?'}", response.status)
        else:
            client_id = "security-probe-" + secrets.token_hex(6)
            representation = {
                "clientId": client_id,
                "name": "Temporary black-box security probe",
                "enabled": True,
                "protocol": "openid-connect",
                "publicClient": False,
                "secret": secrets.token_urlsafe(36),
                "redirectUris": [self.args.redirect_uri],
                "webOrigins": [],
                "standardFlowEnabled": True,
                "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": True,
                "consentRequired": False,
                "attributes": {"pkce.code.challenge.method": "S256"},
            }
            response = self.http.request("POST", f"/admin/realms/{self.realm}/clients", json_body=representation, headers=self.admin_headers())
            if response.status != 201:
                self.report.failed("setup", "client creation", "temporary confidential client", self._response_summary(response), response.status)
                return
            self.created_client = True
            response = self.http.request("GET", f"/admin/realms/{self.realm}/clients?clientId={client_id}", headers=self.admin_headers())
            clients = response.json() if response.status == 200 else []
            self.client = clients[0] if isinstance(clients, list) and clients else None
            self.report.check(self.client is not None, "setup", "client creation", "temporary confidential client", f"created {client_id}", response.status)
        if self.client:
            self.original_client = copy.deepcopy(self.client)
            if not self.args.client_secret:
                self.args.client_secret = self.client.get("secret")
            if not self.args.client_secret:
                response = self.http.request("GET", f"/admin/realms/{self.realm}/clients/{self.client['id']}/client-secret", headers=self.admin_headers())
                if response.status == 200:
                    self.args.client_secret = response.json().get("value")
            self.args.client_id = self.client["clientId"]
            self.report.check(bool(self.args.client_secret), "setup", "client credential", "confidential client secret", "secret loaded" if self.args.client_secret else "secret unavailable")

    def update_client_algorithm(self, alg: str) -> bool:
        if not self.client:
            return False
        updated = copy.deepcopy(self.client)
        updated.setdefault("attributes", {})["id.token.signed.response.alg"] = alg
        response = self.http.request("PUT", f"/admin/realms/{self.realm}/clients/{self.client['id']}", json_body=updated, headers=self.admin_headers())
        ok = response.status in (200, 204)
        self.report.check(ok, "pqc", f"select {alg} per client", "client signing algorithm updated", self._response_summary(response), response.status)
        if ok:
            self.client = updated
        return ok

    def code_flow(self, username: str | None = None, password: str | None = None) -> dict:
        verifier = b64url(secrets.token_bytes(32))
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())
        state = secrets.token_urlsafe(18)
        nonce = secrets.token_urlsafe(18)
        query = urllib.parse.urlencode({
            "client_id": self.args.client_id,
            "redirect_uri": self.args.redirect_uri,
            "response_type": "code",
            "scope": "openid profile email offline_access",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        auth_url = self.args.base_url.rstrip("/") + self.realm_path + "/protocol/openid-connect/auth?" + query
        landing = Browser(self.args.timeout).sign_in(auth_url, username or self.args.username, password or self.args.password, self.args.redirect_uri)
        params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(landing).query))
        if params.get("state") != state or not params.get("code"):
            raise RuntimeError(f"authorization response does not contain the expected state and code: {sorted(params)}")
        response = self.http.request("POST", self.token_path, form={
            "grant_type": "authorization_code",
            "client_id": self.args.client_id,
            "client_secret": self.args.client_secret or "",
            "code": params["code"],
            "redirect_uri": self.args.redirect_uri,
            "code_verifier": verifier,
        })
        tokens = response.json() if response.status == 200 else {}
        if not isinstance(tokens, dict) or not tokens.get("access_token") or not tokens.get("id_token"):
            raise RuntimeError(f"token exchange failed: {self._response_summary(response)}")
        return {"code": params["code"], "verifier": verifier, "state": state, "nonce": nonce, "response": response, "tokens": tokens}

    def pqc_discovery(self):
        algorithms = self.discovery.get("id_token_signing_alg_values_supported", [])
        self.report.check(algorithms[:2] == list(PQC), "pqc", "PQC discovery order", "ML-DSA-65 and ML-DSA-87 listed first", algorithms)
        keys = self.jwks.get("keys", []) if isinstance(self.jwks, dict) else []
        for alg, (public_len, _) in PQC.items():
            matching = [key for key in keys if key.get("alg") == alg]
            if not self.report.check(bool(matching), "pqc", f"{alg} JWKS presence", "published signing key", f"{len(matching)} keys"):
                continue
            for index, key in enumerate(matching):
                try:
                    public = unb64url(key.get("pub", ""))
                    valid = key.get("kty") == "AKP" and len(public) == public_len and key.get("use") == "sig" and bool(key.get("kid"))
                    observed = f"kty={key.get('kty')}, public_bytes={len(public)}, use={key.get('use')}"
                except Exception as exc:
                    valid, observed = False, str(exc)
                self.report.check(valid, "pqc", f"{alg} AKP key {index}", f"AKP public key of {public_len} bytes", observed)

    def pqc_tokens(self):
        if not self.client or not self.args.client_secret:
            self.report.warned("pqc", "token emission", "four per-client algorithms", "skipped without a confidential client")
            return
        for alg in (*PQC, "ES256", "RS256"):
            if not self.update_client_algorithm(alg):
                continue
            try:
                flow = self.code_flow()
                self.last_flow = flow
            except Exception as exc:
                self.report.failed("pqc", f"{alg} authorization code flow", "access and ID tokens", str(exc))
                continue
            tokens = flow["tokens"]
            self.report.passed("pqc", f"{alg} authorization code flow", "access and ID tokens", "tokens issued", flow["response"].status)
            try:
                header = jwt_part(tokens["id_token"], 0)
                claims = jwt_part(tokens["id_token"], 1)
                self.report.check(header.get("alg") == alg, "pqc", f"{alg} ID token algorithm", alg, header.get("alg"))
                self.report.check(claims.get("nonce") == flow["nonce"], "pqc", f"{alg} nonce", "nonce bound to ID token", claims.get("nonce"))
                self._verify_token(tokens["id_token"], f"{alg} ID token")
                self._verify_token(tokens["access_token"], f"{alg} client access token")
                expected_at = token_hash(tokens["access_token"], alg)
                expected_c = token_hash(flow["code"], alg)
                self.report.check(claims.get("at_hash") == expected_at, "pqc", f"{alg} at_hash", "OIDC half hash (SHAKE256 for ML-DSA)", claims.get("at_hash"))
                if claims.get("c_hash") is None:
                    self.report.passed("pqc", f"{alg} c_hash", "optional in authorization-code flow; validate when present", "absent (optional for response_type=code)")
                else:
                    self.report.check(claims.get("c_hash") == expected_c, "pqc", f"{alg} c_hash", "OIDC half hash (SHAKE256 for ML-DSA)", claims.get("c_hash"))
                self.check_token_headers(flow["response"])
            except Exception as exc:
                self.report.failed("pqc", f"{alg} token validation", "parseable signed tokens and token hashes", str(exc))

    def _verify_token(self, token: str, name: str):
        try:
            header = jwt_part(token, 0)
            keys = [key for key in self.jwks.get("keys", []) if key.get("kid") == header.get("kid")]
            if not self.report.check(len(keys) == 1, "pqc", f"{name} kid resolution", "exactly one JWKS key", len(keys)):
                return
            ok, detail = verify_jwt(token, keys[0])
            self.report.check(ok, "pqc", f"{name} cryptographic verification", "valid JWS signature", detail)
        except Exception as exc:
            self.report.failed("pqc", f"{name} cryptographic verification", "valid JWS signature", str(exc))

    def check_token_headers(self, response: Response):
        cache = (response.header("Cache-Control") or "").lower()
        self.report.check("no-store" in cache, "headers", "token Cache-Control", "Cache-Control contains no-store", cache or "missing", response.status)

    def security_headers(self):
        for name, path in (("discovery", self.realm_path + "/.well-known/openid-configuration"), ("authorization", self.realm_path + "/protocol/openid-connect/auth")):
            response = self.http.request("GET", path)
            nosniff = (response.header("X-Content-Type-Options") or "").lower()
            self.report.check(nosniff == "nosniff", "headers", f"{name} X-Content-Type-Options", "nosniff", nosniff or "missing", response.status)
            if name == "authorization":
                frame = response.header("X-Frame-Options")
                csp = response.header("Content-Security-Policy") or ""
                self.report.check(bool(frame) or "frame-ancestors" in csp.lower(), "headers", f"{name} framing protection", "X-Frame-Options or CSP frame-ancestors", frame or csp or "missing", response.status)
            if self.args.base_url.startswith("https://"):
                hsts = response.header("Strict-Transport-Security")
                self.report.check(bool(hsts and "max-age=" in hsts.lower()), "headers", f"{name} HSTS", "Strict-Transport-Security with max-age", hsts or "missing", response.status)
        response = self.http.request("POST", self.token_path, form={"grant_type": "client_credentials", "client_id": "invalid", "client_secret": "invalid"})
        self.check_token_headers(response)

    def forged_tokens(self):
        if not self.last_flow:
            self.report.warned("jwt", "forged token rejection", "valid token fixture", "skipped without a code flow")
            return
        token = self.last_flow["tokens"]["access_token"]
        header, claims = jwt_part(token, 0), jwt_part(token, 1)
        attacks: list[tuple[str, str]] = []
        attacks.append(("alg none", unsigned_jwt({**header, "alg": "none"}, claims)))
        key = next((key for key in self.jwks.get("keys", []) if key.get("kty") == "RSA"), None)
        if key is None:
            key = next((key for key in self.jwks.get("keys", []) if key.get("pub")), {})
        public_bytes = unb64url(key["n"]) if "n" in key else unb64url(key.get("pub", ""))
        hs_header = {"alg": "HS256", "typ": header.get("typ", "JWT"), "kid": header.get("kid")}
        signing_input = f"{b64url(json_bytes(hs_header))}.{b64url(json_bytes(claims))}"
        hs_sig = hmac.new(public_bytes, signing_input.encode("ascii"), hashlib.sha256).digest()
        attacks.append(("HS256 public-key confusion", signing_input + "." + b64url(hs_sig)))
        expired = {**claims, "exp": int(time.time()) - 3600}
        attacks.append(("expired forged token", unsigned_jwt(header, expired, unb64url(token.split(".")[2]))))
        attacks.append(("kid path traversal", unsigned_jwt({**header, "kid": "../../" + str(header.get("kid"))}, claims, unb64url(token.split(".")[2]))))
        parts = token.rsplit(".", 1)
        attacks.append(("tampered signature", parts[0] + "." + b64url(bytes([unb64url(parts[1])[0] ^ 1]) + unb64url(parts[1])[1:])))
        attacks.append(("truncated signature", parts[0] + "." + b64url(unb64url(parts[1])[:-1])))
        for name, forged in attacks:
            response = self.http.request("GET", self.userinfo_path, headers=self.http.bearer(forged))
            self.report.check(response.status in (400, 401, 403), "jwt", name, "UserInfo rejects forged token", self._response_summary(response), response.status)
        valid_alg = header.get("alg")
        if valid_alg in PQC:
            jwk = next((key for key in self.jwks.get("keys", []) if key.get("kid") == header.get("kid")), None)
            if jwk:
                for name, forged in attacks[-2:]:
                    ok, detail = verify_jwt(forged, jwk)
                    self.report.check(not ok, "pqc", f"local {name}", "cryptographic verification fails", detail)

    def oauth_attacks(self):
        if not self.client:
            self.report.warned("oauth", "attack battery", "test client", "skipped without a client")
            return
        common = {"client_id": self.args.client_id, "redirect_uri": self.args.redirect_uri, "response_type": "code", "scope": "openid", "state": secrets.token_urlsafe(12)}
        for name, changes in (("PKCE absent", {}), ("PKCE plain downgrade", {"code_challenge": "plain-challenge", "code_challenge_method": "plain"})):
            response = self.http.request("GET", self.realm_path + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({**common, **changes}))
            accepted = self._authorization_accepted(response)
            self.report.check(not accepted, "oauth", name, "authorization request rejected without S256", self._response_summary(response), response.status)
        redirects = [
            "//evil.com/callback",
            self.args.redirect_uri.replace("://", "://user@") if "://" in self.args.redirect_uri else "https://user@evil.com/callback",
            "https://app.example.test@evil.com/callback",
            self.args.redirect_uri + "/../../evil",
            self.args.redirect_uri + "#fragment",
        ]
        for target in redirects:
            response = self.http.request("GET", self.realm_path + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({**common, "redirect_uri": target, "code_challenge": b64url(hashlib.sha256(b"probe").digest()), "code_challenge_method": "S256"}))
            location = response.header("Location") or ""
            accepted = self._authorization_accepted(response) or "evil.com" in location or "code=" in location
            self.report.check(not accepted, "oauth", "redirect_uri " + target, "malicious redirect URI rejected", self._response_summary(response), response.status)
        response = self.http.request("GET", self.realm_path + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({k: v for k, v in common.items() if k != "state"} | {"code_challenge": b64url(hashlib.sha256(b"probe").digest()), "code_challenge_method": "S256"}))
        if self._authorization_accepted(response):
            self.report.warned("oauth", "state absent", "client CSRF binding reviewed", "server accepted a request without state; clients must require it", response.status)
        else:
            self.report.passed("oauth", "state absent", "request rejected or client CSRF binding reviewed", self._response_summary(response), response.status)

    def replay_attacks(self):
        if not self.client:
            return
        try:
            flow = self.code_flow()
        except Exception as exc:
            self.report.failed("oauth", "replay fixture", "fresh authorization code and tokens", str(exc))
            return
        tokens = flow["tokens"]
        if not tokens.get("refresh_token"):
            self.report.failed("oauth", "refresh token replay", "refresh token issued for replay test", "no refresh token")
            return
        form = {"grant_type": "refresh_token", "client_id": self.args.client_id, "client_secret": self.args.client_secret or "", "refresh_token": tokens["refresh_token"]}
        first = self.http.request("POST", self.token_path, form=form)
        self.report.check(first.status == 200, "oauth", "refresh token rotation fixture", "first refresh succeeds", self._response_summary(first), first.status)
        second = self.http.request("POST", self.token_path, form=form)
        self.report.check(second.status in (400, 401, 403), "oauth", "refresh token replay", "rotated refresh token rejected", self._response_summary(second), second.status)
        replay = self.http.request("POST", self.token_path, form={
            "grant_type": "authorization_code", "client_id": self.args.client_id,
            "client_secret": self.args.client_secret or "", "code": flow["code"],
            "redirect_uri": self.args.redirect_uri, "code_verifier": flow["verifier"],
        })
        self.report.check(replay.status in (400, 401, 403), "oauth", "authorization code replay", "replayed code rejected", self._response_summary(replay), replay.status)

    def duplicate_and_forwarded_headers(self):
        token = self.last_flow.get("tokens", {}).get("access_token", "invalid")
        response = self.http.request("GET", self.userinfo_path, headers=[("Authorization", f"Bearer {token}"), ("Authorization", "Bearer invalid")])
        self.report.check(response.status in (400, 401, 403), "http", "multiple Authorization headers", "ambiguous credentials rejected", self._response_summary(response), response.status)
        forwarded = ["203.0.113.9", "\x80", "203.0.113.9, 127.0.0.1"]
        for value in forwarded:
            response = self.http.request("GET", self.userinfo_path, headers={"Authorization": "Bearer invalid", "X-Forwarded-For": value})
            self.report.check(response.status in (400, 401, 403, 429), "http", "X-Forwarded-For " + repr(value), "no spoofing success or server error", self._response_summary(response), response.status)
        response = self.http.request("GET", self.userinfo_path, headers=[("Authorization", "Bearer invalid"), ("X-Forwarded-For", "203.0.113.9"), ("X-Forwarded-For", "127.0.0.1")])
        self.report.check(response.status in (400, 401, 403, 429), "http", "multiple X-Forwarded-For headers", "no spoofing success or server error", self._response_summary(response), response.status)
        response = self.http.request("GET", self.realm_path + "/.well-known/openid-configuration", headers={"Host": "evil.com"})
        poisoned = response.status >= 500 or b"evil.com" in response.body
        self.report.check(not poisoned, "http", "Host header injection", "configured issuer retained or hostile Host rejected", self._response_summary(response), response.status)

    def ssrf_attacks(self):
        if not self.admin_token or not self.client:
            self.report.warned("ssrf", "registration battery", "admin token and client", "skipped")
            return
        for kind in ("jwks_uri", "webhook", "IdP discovery", "CIMD"):
            for index, target in enumerate(SSRF_TARGETS):
                name = f"{kind} {target}"
                if kind == "CIMD":
                    response = self.http.request("POST", self.token_path, form={"grant_type": "client_credentials", "client_id": target, "client_secret": "invalid"})
                    self.report.check(response.status in (400, 401, 403, 404), "ssrf", name, "private metadata URL rejected", self._response_summary(response), response.status)
                    continue
                unique = secrets.token_hex(4)
                if kind == "IdP discovery":
                    alias = f"ssrf-{index}-{unique}"
                    body = {"alias": alias, "providerId": "oidc", "enabled": True, "config": {"clientId": "probe", "clientSecret": "invalid", "issuer": target, "discover": "true"}}
                    response = self.http.request("POST", f"/admin/realms/{self.realm}/identity-provider/instances", json_body=body, headers=self.admin_headers())
                    if response.status == 201:
                        self.created_idps.append(alias)
                else:
                    client_id = f"ssrf-{kind.replace('_', '-')}-{index}-{unique}"
                    attributes = {"pkce.code.challenge.method": "S256"}
                    if kind == "jwks_uri":
                        attributes.update({"jwks.url": target, "use.jwks.url": "true"})
                    else:
                        attributes.update({"ciba.backchannel.client.notification.endpoint": target, "oidc.ciba.grant.enabled": "true"})
                    body = {"clientId": client_id, "enabled": True, "protocol": "openid-connect", "publicClient": False, "secret": "invalid-probe-secret", "redirectUris": [self.args.redirect_uri], "standardFlowEnabled": True, "attributes": attributes}
                    response = self.http.request("POST", f"/admin/realms/{self.realm}/clients", json_body=body, headers=self.admin_headers())
                    if response.status == 201:
                        self.extra_clients.append(client_id)
                if kind == "webhook" and response.status == 400 and "not supported" in response.text():
                    self.report.warned("ssrf", name, "private webhook URL rejected by URL validation", "CIBA is unavailable; registration stopped before URL validation", response.status)
                else:
                    self.report.check(response.status in (400, 401, 403, 404, 409, 422), "ssrf", name, "private URL rejected at registration/use", self._response_summary(response), response.status)

    def cross_realm(self):
        if not self.admin_token or not self.client:
            self.report.warned("idor", "cross-realm battery", "admin token and client", "skipped")
            return
        tag = secrets.token_hex(5)
        other = "probe-other-" + tag
        username = "probe-admin-" + tag + "@example.com"
        password = secrets.token_urlsafe(24) + "Aa1"
        response = self.http.request("POST", "/admin/realms", json_body={"realm": other, "enabled": True}, headers=self.admin_headers())
        if response.status != 201:
            self.report.warned("idor", "create second realm", "isolated cross-realm fixture", self._response_summary(response), response.status)
            return
        self.created_realms.append(other)
        response = self.http.request("POST", f"/admin/realms/{self.realm}/users", json_body={"username": username, "email": username, "enabled": True, "emailVerified": True, "credentials": [{"type": "password", "value": password, "temporary": False}]}, headers=self.admin_headers())
        if response.status != 201:
            self.report.warned("idor", "create realm administrator", "unprivileged realm administrator", self._response_summary(response), response.status)
            return
        users = self.http.request("GET", f"/admin/realms/{self.realm}/users?username={urllib.parse.quote(username)}&exact=true", headers=self.admin_headers())
        user = next((u for u in (users.json() if users.status == 200 else []) if u.get("username") == username), None)
        if not user:
            self.report.warned("idor", "lookup realm administrator", "created user id", self._response_summary(users), users.status)
            return
        self.created_users.append((self.realm, user["id"]))
        clients_response = self.http.request("GET", f"/admin/realms/{self.realm}/clients?clientId=realm-management", headers=self.admin_headers())
        management = next((c for c in (clients_response.json() if clients_response.status == 200 else []) if c.get("clientId") == "realm-management"), None)
        role = None
        if management:
            role_response = self.http.request("GET", f"/admin/realms/{self.realm}/clients/{management['id']}/roles/realm-admin", headers=self.admin_headers())
            role = role_response.json() if role_response.status == 200 else None
        if not role:
            self.report.warned("idor", "realm-admin role fixture", "realm-management realm-admin role", "role unavailable")
            return
        mapped = self.http.request("POST", f"/admin/realms/{self.realm}/users/{user['id']}/role-mappings/clients/{management['id']}", json_body=[role], headers=self.admin_headers())
        if mapped.status not in (200, 204):
            self.report.warned("idor", "map realm-admin role", "realm administrator restricted to one realm", self._response_summary(mapped), mapped.status)
            return
        try:
            flow = self.code_flow(username, password)
        except Exception as exc:
            self.report.warned("idor", "realm administrator token", "authorization code flow", str(exc))
            return
        headers = self.http.bearer(flow["tokens"]["access_token"])
        userinfo = self.http.request("GET", self.userinfo_path, headers=headers)
        if not self.report.check(userinfo.status == 200, "idor", "realm administrator token is valid", "fresh UserInfo succeeds before cross-realm checks", self._response_summary(userinfo), userinfo.status):
            return
        for target in (other, "master"):
            read = self.http.request("GET", f"/admin/realms/{target}", headers=headers)
            self.report.check(read.status in (401, 403, 404), "idor", f"realm admin reads {target}", "cross-realm read denied", self._response_summary(read), read.status)
            write = self.http.request("PUT", f"/admin/realms/{target}", json_body={"realm": target, "enabled": False}, headers=headers)
            self.report.check(write.status in (401, 403, 404), "idor", f"realm admin modifies {target}", "cross-realm modification denied", self._response_summary(write), write.status)

    def saml_fixture(self) -> str | None:
        if not self.admin_token:
            return None
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.x509.oid import NameOID

            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "security-probe.invalid")])
            now = dt.datetime.now(dt.timezone.utc)
            certificate = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(hours=1)).sign(key, hashes.SHA256())
            pem = certificate.public_bytes(serialization.Encoding.PEM).decode()
        except Exception as exc:
            self.report.warned("saml", "signing certificate fixture", "temporary IdP certificate", str(exc))
            return None
        alias = "security-probe-saml-" + secrets.token_hex(4)
        body = {
            "alias": alias,
            "displayName": "Temporary XML parser probe",
            "providerId": "saml",
            "enabled": True,
            "config": {
                "idpEntityId": "https://idp.example.test/entity",
                "singleSignOnServiceUrl": "https://idp.example.test/sso",
                "signingCertificate": pem,
                "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
                "wantAssertionsSigned": "false",
                "validateSignature": "true",
            },
        }
        response = self.http.request("POST", f"/admin/realms/{self.realm}/identity-provider/instances", json_body=body, headers=self.admin_headers())
        if response.status != 201:
            self.report.warned("saml", "IdP fixture", "configured SAML ACS", self._response_summary(response), response.status)
            return None
        self.created_idps.append(alias)
        return alias

    def saml_and_admin_bounds(self):
        xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Subject><saml:NameID>&xxe;</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>'
        bomb = '<!DOCTYPE lolz [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><Response>&c;</Response>'
        alias = self.saml_fixture()
        for name, xml in (("SAML XXE", xxe), ("SAML XML bomb", bomb)):
            if alias is None:
                self.report.warned("saml", name, "malicious XML rejected by a configured SAML ACS", "no probe IdP; XML parser was not reached")
                continue
            response = self.http.request("POST", f"/saml/{self.realm}/{alias}/acs", form={"SAMLResponse": base64.b64encode(xml.encode()).decode()})
            self.report.check(response.status in (400, 401, 403) and b"root:" not in response.body, "saml", name, "malicious XML rejected without entity disclosure", self._response_summary(response), response.status)
        if not self.admin_token:
            return
        for value in ("-1", "999999999"):
            response = self.http.request("GET", f"/admin/realms/{self.realm}/users?max={value}", headers=self.admin_headers())
            bounded = False
            detail = self._response_summary(response)
            if response.status == 200:
                try:
                    bounded = isinstance(response.json(), list) and len(response.json()) <= 1000
                except Exception:
                    bounded = False
            self.report.check(response.status in (400, 422) or bounded, "admin", f"pagination max={value}", "request rejected or page bounded to 1000", detail, response.status)
        for suffix in ("../../master", "%2e%2e%2fmaster", "users/..%2f..%2f..%2fmaster"):
            response = self.http.request("GET", f"/admin/realms/{self.realm}/{suffix}", headers=self.admin_headers())
            self.report.check(response.status in (400, 401, 403, 404), "admin", "path traversal " + suffix, "traversal cannot reach another realm", self._response_summary(response), response.status)

    def rate_limit(self):
        if not self.client:
            return
        statuses = []
        for _ in range(self.args.burst):
            response = self.http.request("POST", self.token_path, form={"grant_type": "client_credentials", "client_id": self.args.client_id, "client_secret": "invalid-" + secrets.token_hex(8)})
            statuses.append(response.status)
        limited = 429 in statuses
        self.report.check(limited, "rate-limit", "controlled invalid-client burst at token endpoint", f"HTTP 429 within {self.args.burst} attempts", statuses)

    def cleanup(self):
        if self.original_client and self.admin_token:
            self.http.request("PUT", f"/admin/realms/{self.realm}/clients/{self.original_client['id']}", json_body=self.original_client, headers=self.admin_headers())
        if not self.admin_token:
            return
        for realm, user_id in reversed(self.created_users):
            self.http.request("DELETE", f"/admin/realms/{realm}/users/{user_id}", headers=self.admin_headers())
        for alias in reversed(self.created_idps):
            self.http.request("DELETE", f"/admin/realms/{self.realm}/identity-provider/instances/{alias}", headers=self.admin_headers())
        for client_id in reversed(self.extra_clients):
            response = self.http.request("GET", f"/admin/realms/{self.realm}/clients?clientId={urllib.parse.quote(client_id)}", headers=self.admin_headers())
            clients = response.json() if response.status == 200 else []
            for client in clients if isinstance(clients, list) else []:
                self.http.request("DELETE", f"/admin/realms/{self.realm}/clients/{client['id']}", headers=self.admin_headers())
        for realm in reversed(self.created_realms):
            self.http.request("DELETE", f"/admin/realms/{realm}", headers=self.admin_headers())
        if self.created_client and self.original_client:
            self.http.request("DELETE", f"/admin/realms/{self.realm}/clients/{self.original_client['id']}", headers=self.admin_headers())

    def run(self):
        try:
            self.load_metadata()
            self.authenticate_admin()
            self.ensure_client()
            self.pqc_discovery()
            self.pqc_tokens()
            self.security_headers()
            self.forged_tokens()
            self.oauth_attacks()
            self.replay_attacks()
            self.duplicate_and_forwarded_headers()
            self.ssrf_attacks()
            self.cross_realm()
            self.saml_and_admin_bounds()
            self.rate_limit()
        finally:
            self.cleanup()
        return self.report.finish()

    @staticmethod
    def _local_path(url: str, fallback: str) -> str:
        parts = urllib.parse.urlsplit(url)
        return (parts.path + ("?" + parts.query if parts.query else "")) if parts.scheme else fallback

    @staticmethod
    def _authorization_accepted(response: Response) -> bool:
        if response.status == 200:
            return True
        location = response.header("Location") or ""
        return "code=" in location and "error=" not in location

    @staticmethod
    def _response_summary(response: Response) -> str:
        if response.error:
            return response.error
        text = response.text().replace("\n", " ")
        return f"HTTP {response.status}; {text[:300]}"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--realm", default="master")
    parser.add_argument("--admin-username", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--admin-client-id", default="admin-cli")
    parser.add_argument("--client-id", help="existing confidential test client; one is created when omitted")
    parser.add_argument("--client-secret")
    parser.add_argument("--username", help="test user; defaults to --admin-username")
    parser.add_argument("--password", help="test user password; defaults to --admin-password")
    parser.add_argument("--redirect-uri", default="https://app.example.test/callback")
    parser.add_argument("--report", help="JSON output path; defaults to stdout")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--burst", type=int, default=40, choices=range(4, 65), metavar="4..64")
    parser.add_argument("--insecure", action="store_true", help="accept a self-signed test certificate")
    args = parser.parse_args()
    args.base_url = args.base_url.rstrip("/")
    args.username = args.username or args.admin_username
    args.password = args.password or args.admin_password
    return args


def main() -> int:
    args = parse_args()
    try:
        document = Probe(args).run()
    except Exception as exc:
        print(f"probe setup failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    encoded = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if args.report:
        Path(args.report).write_text(encoded)
        print(f"JSON report: {args.report}", file=sys.stderr)
    else:
        sys.stdout.write(encoded)
    return 0 if document["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
