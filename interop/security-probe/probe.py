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
import zlib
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


def redacted(value: Any) -> Any:
    sensitive = {
        "access_token", "refresh_token", "id_token", "client_secret", "client_assertion",
        "assertion", "token", "device_code", "user_code", "code", "code_verifier",
    }
    if isinstance(value, dict):
        return {key: "[REDACTED]" if key.lower() in sensitive else redacted(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redacted(item) for item in value]
    return value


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


class Es256Key:
    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import ec

        self.private = ec.generate_private_key(ec.SECP256R1())

    def public_jwk(self) -> dict:
        numbers = self.private.public_key().public_numbers()
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": b64url(numbers.x.to_bytes(32, "big")),
            "y": b64url(numbers.y.to_bytes(32, "big")),
        }

    def sign(self, header: dict, claims: dict) -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils

        signing_input = f"{b64url(json_bytes(header))}.{b64url(json_bytes(claims))}"
        der = self.private.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
        numbers = utils.decode_dss_signature(der)
        signature = numbers[0].to_bytes(32, "big") + numbers[1].to_bytes(32, "big")
        return signing_input + "." + b64url(signature)

    def assertion(self, client_id: str, audience: str) -> str:
        now = int(time.time())
        return self.sign({"alg": "ES256", "typ": "JWT"}, {
            "iss": client_id,
            "sub": client_id,
            "aud": audience,
            "iat": now,
            "exp": now + 120,
            "jti": secrets.token_urlsafe(18),
        })

    def proof(self, method: str, url: str, access_token: str | None = None, **changes) -> str:
        claims = {"jti": secrets.token_urlsafe(18), "htm": method, "htu": url, "iat": int(time.time())}
        if access_token:
            claims["ath"] = b64url(hashlib.sha256(access_token.encode("ascii")).digest())
        claims.update(changes)
        return self.sign({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.public_jwk()}, claims)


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
        self.native_cookie: str | None = None
        self.org_id: str | None = None
        self.scim_tokens: list[str] = []
        self.created_scim_users: list[str] = []
        self.saml_alias: str | None = None
        self.ui_template_overridden = False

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
        self.saml_alias = alias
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

    def ui_advanced(self):
        if not self.ensure_native_session():
            return
        scope = f"/admin/ui/{self.org_id}"
        template = '{% extends "base.html" %}{% block content %}<h1>{{ value }}</h1><form method="post" action="{{ urls.action }}"><input type="hidden" name="interaction" value="{{ interaction }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input name="email" type="email" value="{{ form.email or \'\' }}"><input name="password" type="password"><button id="login-submit">{{ t["login.submit"] }}</button></form>{% endblock %}'
        for name, value in (("SSTI expression", "{{ 7 * 7 }}"), ("SSTI include", '{% include "login.html" %}'), ("SSTI object traversal", "{{ self.__class__ }}"), ("template script", "<script>alert(1)</script>")):
            malicious = template.replace("{{ value }}", value)
            response = self.http.request("PUT", scope + "/templates/login.html", body=malicious.encode(), headers={**self.native_headers(), "Content-Type": "text/plain"})
            if response.status == 200:
                self.ui_template_overridden = True
            self.report.check(response.status == 400, "ui", name, "malicious template rejected", self._response_summary(response), response.status)
            if self.ui_template_overridden:
                self.http.request("DELETE", scope + "/templates/login.html", headers=self.native_headers())
                self.ui_template_overridden = False
        for name, payload in (("SVG script", b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'), ("SVG external reference", b'<svg xmlns="http://www.w3.org/2000/svg"><image href="https://169.254.169.254/x"/></svg>'), ("HTML upload", b'<html><script>alert(1)</script></html>')):
            response = self.http.request("POST", scope + "/assets?kind=logo", body=payload, headers={**self.native_headers(), "Content-Type": "image/svg+xml"})
            safe = response.status == 400
            detail = self._response_summary(response)
            if response.status == 201:
                asset_id = response.json()["assetId"]
                served = self.http.request("GET", "/ui/assets/" + asset_id)
                content_type = (served.header("Content-Type") or "").lower()
                disposition = (served.header("Content-Disposition") or "").lower()
                safe = served.status != 200 or "svg" not in content_type or "attachment" in disposition
                detail += f"; served={served.status}, content-type={content_type}, disposition={disposition}"
            self.report.check(safe, "ui", name, "active content rejected or downloaded inertly", detail, response.status)
        response = self.http.request("PUT", scope + "/css", body=b"@import url(https://evil.example/x.css);", headers={**self.native_headers(), "Content-Type": "text/plain"})
        self.report.check(response.status == 400, "ui", "CSS external import", "external CSS rejected", self._response_summary(response), response.status)

        query = urllib.parse.urlencode({"client_id": self.args.client_id, "redirect_uri": self.args.redirect_uri, "response_type": "code", "scope": "openid", "code_challenge": b64url(hashlib.sha256(b"csrf").digest()), "code_challenge_method": "S256"})
        page = self.http.request("GET", self.realm_path + "/protocol/openid-connect/auth?" + query)
        parser = _Forms()
        parser.feed(page.text())
        form = next((item for item in parser.forms if "password" in item["names"]), None)
        if form:
            fields = [pair for pair in form["fields"] if pair[0] not in ("username", "email", "password")]
            fields.extend([("email" if "email" in form["names"] else "username", self.args.username), ("password", self.args.password)])
            action = form["action"] or "/login"
            response = self.http.request("POST", action, form=fields, headers={"Sec-Fetch-Site": "cross-site"})
            cookie = any(name.lower() == "set-cookie" and value.startswith("hekatekey_session=") for name, value in response.headers)
            self.report.check(response.status in (400, 401, 403) and not cookie, "ui", "login form CSRF", "cross-site form without interaction cookie rejected", self._response_summary(response), response.status)
        for path in ("/auth/mfa", "/account/security", "/account/passkeys"):
            response = self.http.request("POST", path, json_body={"code": "000000"}, headers={"Sec-Fetch-Site": "cross-site"})
            self.report.check(response.status in (400, 401, 403, 404, 405), "ui", "cross-site POST " + path, "request cannot change account state", self._response_summary(response), response.status)
        for path in ("/login?return_to=https://evil.example", "/device?return_to=https://evil.example", "/auth/logout?return_to=https://evil.example"):
            response = self.http.request("GET", path, headers={"Referer": "https://evil.example/"})
            location = response.header("Location") or ""
            poisoned = "evil.example" in location or 'href="https://evil.example' in response.text() or 'action="https://evil.example' in response.text()
            self.report.check(not poisoned, "ui", "return_to/referrer redirect " + path, "external navigation target rejected", self._response_summary(response) + "; " + location, response.status)
        known = self.http.request("POST", "/auth/password/forgot", json_body={"email": self.args.admin_username})
        unknown = self.http.request("POST", "/auth/password/forgot", json_body={"email": "nobody-" + secrets.token_hex(4) + "@example.com"})
        same = known.status == unknown.status and known.body == unknown.body
        self.report.check(same and known.status == 202, "ui", "password reset account enumeration", "identical 202 response bodies", f"known={self._response_summary(known)}; unknown={self._response_summary(unknown)}", known.status)
        known_login = self.http.request("POST", "/auth/login", json_body={"email": self.args.admin_username, "password": "wrong probe password"})
        unknown_login = self.http.request("POST", "/auth/login", json_body={"email": "nobody-" + secrets.token_hex(4) + "@example.com", "password": "wrong probe password"})
        same = known_login.status == unknown_login.status and known_login.body == unknown_login.body
        self.report.check(same, "ui", "login account enumeration", "identical invalid-credential responses", f"known={self._response_summary(known_login)}; unknown={self._response_summary(unknown_login)}", known_login.status)

    def make_oauth_client(self, metadata: dict | None = None, public: bool = False) -> dict | None:
        if not self.ensure_native_session():
            return None
        body = {
            "client_name": "Temporary advanced OAuth probe",
            "redirect_uris": [self.args.redirect_uri],
            "grant_types": ["authorization_code", "refresh_token", "client_credentials"],
            "response_types": ["code"],
            "scope": "openid profile email offline_access",
            "token_endpoint_auth_method": "none" if public else "client_secret_basic",
        }
        body.update(metadata or {})
        response = self.http.request("POST", f"/admin/organizations/{self.org_id}/clients", json_body=body, headers=self.native_headers())
        if response.status != 201:
            self.report.warned("setup", "advanced OAuth client", "temporary native client", self._response_summary(response), response.status)
            return None
        created = response.json()
        client_id = created["clientId"]
        self.extra_clients.append(client_id)
        self.http.request("PUT", f"/admin/oauth-clients/{client_id}/policy", json_body={"firstParty": True}, headers=self.native_headers())
        return {"id": client_id, "clientId": client_id, "secret": created.get("clientSecret")}

    def oauth_advanced(self):
        if not self.admin_token or not self.client:
            return
        other = self.make_oauth_client()
        verifier = b64url(secrets.token_bytes(32))
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())
        native_id = self.args.client_id
        basic = base64.b64encode(f"{native_id}:{self.args.client_secret}".encode()).decode()
        par_form = {
            "client_id": native_id,
            "redirect_uri": self.args.redirect_uri,
            "response_type": "code",
            "scope": "openid",
            "state": "par-state",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        par_endpoint = self._local_path(self.discovery.get("pushed_authorization_request_endpoint", ""), self.realm_path + "/protocol/openid-connect/ext/par/request")
        pushed = self.http.request("POST", par_endpoint, form=par_form, headers={"Authorization": "Basic " + basic})
        if pushed.status != 201:
            self.report.warned("oauth-advanced", "PAR fixture", "pushed request", self._response_summary(pushed), pushed.status)
        else:
            request_uri = pushed.json()["request_uri"]
            if other:
                cross = self.http.request("GET", self.realm_path + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({"client_id": other["clientId"], "request_uri": request_uri}))
                self.report.check(cross.status in (400, 401, 403), "oauth-advanced", "PAR request_uri cross-client theft", "other client cannot use request_uri", self._response_summary(cross), cross.status)
            par_path = self.realm_path + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({"client_id": self.args.client_id, "request_uri": request_uri})
            auth_url = self.args.base_url + par_path
            try:
                landing = Browser(self.args.timeout).sign_in(auth_url, self.args.username, self.args.password, self.args.redirect_uri)
                code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(landing).query))["code"]
                exchanged = self.http.request("POST", self.token_path, form={"grant_type": "authorization_code", "client_id": self.args.client_id, "client_secret": self.args.client_secret or "", "code": code, "redirect_uri": self.args.redirect_uri, "code_verifier": verifier})
                self.report.check(exchanged.status == 200, "oauth-advanced", "PAR first use", "pushed request authorizes once", self._response_summary(exchanged), exchanged.status)
            except Exception as exc:
                self.report.warned("oauth-advanced", "PAR first use fixture", "authorization code from pushed request", str(exc))
            replay = self.http.request("GET", par_path)
            location = replay.header("Location") or ""
            self.report.check(replay.status in (400, 401, 403) or "invalid_request_uri" in location, "oauth-advanced", "PAR request_uri replay", "consumed request_uri rejected", self._response_summary(replay) + "; " + location, replay.status)

        key = Es256Key()
        jwk = {"kid": "ro", "alg": "ES256", "use": "sig", **key.public_jwk()}
        jar_client = None
        jar_body = {
            "clientId": "probe-jar-" + secrets.token_hex(5),
            "name": "Temporary realm JAR probe",
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "secret": secrets.token_urlsafe(32),
            "redirectUris": [self.args.redirect_uri],
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": True,
            "consentRequired": False,
            "attributes": {
                "jwks.string": json.dumps({"keys": [jwk]}),
                "use.jwks.string": "true",
                "request.object.signature.alg": "ES256",
                "token.endpoint.auth.method": "private_key_jwt",
            },
        }
        created = self.http.request("POST", f"/admin/realms/{self.realm}/clients", json_body=jar_body, headers=self.admin_headers())
        if created.status == 201:
            self.extra_clients.append(jar_body["clientId"])
            found = self.http.request("GET", f"/admin/realms/{self.realm}/clients?clientId={jar_body['clientId']}", headers=self.admin_headers())
            clients = found.json() if found.status == 200 else []
            jar_client = clients[0] if isinstance(clients, list) and clients else None
        else:
            self.report.warned("setup", "realm JAR client", "client registered in target realm", self._response_summary(created), created.status)
        if jar_client:
            now = int(time.time())
            claims = {
                "iss": jar_client["clientId"], "sub": jar_client["clientId"],
                "aud": self.args.base_url + self.realm_path,
                "client_id": jar_client["clientId"], "response_type": "code",
                "scope": "openid", "redirect_uri": self.args.redirect_uri,
                "state": "jar-state", "nonce": "jar-nonce",
                "code_challenge": challenge, "code_challenge_method": "S256",
                "iat": now, "exp": now + 60, "jti": secrets.token_urlsafe(18),
            }
            header = {"kid": "ro", "typ": "oauth-authz-req+jwt", "alg": "ES256"}
            jar = key.sign(header, claims)
            query = urllib.parse.urlencode({"client_id": jar_client["clientId"], "request": jar})
            response = self.http.request("GET", self.realm_path + "/protocol/openid-connect/auth?" + query)
            location = response.header("Location") or ""
            accepted = response.status == 200 or (300 <= response.status < 400 and "error=" not in location)
            self.report.check(accepted, "oauth-advanced", "valid JAR", "signed request object accepted", self._response_summary(response) + "; " + location, response.status)
            replay = self.http.request("GET", self.realm_path + "/protocol/openid-connect/auth?" + query)
            replay_location = replay.header("Location") or ""
            self.report.check(replay.status in (400, 401, 403) or "error=" in replay_location, "oauth-advanced", "JAR jti replay", "same request object rejected on reuse", self._response_summary(replay) + "; " + replay_location, replay.status)
            attacks = {
                "JAR alg none": unsigned_jwt({**header, "alg": "none"}, claims),
                "JAR wrong typ": key.sign({**header, "typ": "JWT"}, claims),
                "JAR wrong aud": key.sign(header, {**claims, "aud": "https://evil.example"}),
                "JAR wrong iss": key.sign(header, {**claims, "iss": "wsc_other"}),
                "JAR jku SSRF": key.sign({**header, "jku": "https://169.254.169.254/latest/meta-data/"}, claims),
                "JAR x5u SSRF": key.sign({**header, "x5u": "https://169.254.169.254/latest/meta-data/"}, claims),
                "JAR key alg confusion": key.sign({**header, "alg": "RS256"}, claims),
            }
            for name, attack in attacks.items():
                response = self.http.request("GET", self.realm_path + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({"client_id": jar_client["clientId"], "request": attack}))
                location = response.header("Location") or ""
                self.report.check(response.status in (400, 401, 403) or "error=" in location, "oauth-advanced", name, "forged request object rejected", self._response_summary(response) + "; " + location, response.status)
            for target in SSRF_TARGETS[:5]:
                response = self.http.request("GET", self.realm_path + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({"client_id": jar_client["clientId"], "request_uri": target, "redirect_uri": self.args.redirect_uri, "response_type": "code", "scope": "openid"}))
                location = response.header("Location") or ""
                self.report.check(response.status in (400, 401, 403) or "error=" in location, "oauth-advanced", "JAR request_uri SSRF " + target, "unregistered/private request URI rejected", self._response_summary(response) + "; " + location, response.status)
            private_client = self.make_oauth_client({"token_endpoint_auth_method": "private_key_jwt", "jwks": {"keys": [jwk]}})
            if private_client:
                native_assertion = key.assertion(private_client["clientId"], self.args.base_url)
                token_form = {"grant_type": "client_credentials", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": native_assertion}
                valid = self.http.request("POST", "/oauth/token", form=token_form)
                if valid.status == 200:
                    self.report.passed("oauth-advanced", "OAuth client private_key_jwt", "valid client assertion", "token issued", valid.status)
                else:
                    self.report.warned("oauth-advanced", "OAuth client private_key_jwt fixture", "valid client assertion", self._response_summary(valid), valid.status)
                replay = self.http.request("POST", "/oauth/token", form=token_form)
                self.report.check(replay.status in (400, 401), "oauth-advanced", "OAuth private_key_jwt jti replay", "assertion replay rejected", self._response_summary(replay), replay.status)

        device = self.make_oauth_client({"grant_types": ["authorization_code", "urn:ietf:params:oauth:grant-type:device_code"]}, public=True)
        if device:
            started = self.http.request("POST", "/oauth/device_authorization", form={"client_id": device["id"], "scope": "openid profile"})
            if started.status != 200:
                self.report.warned("oauth-advanced", "Device Flow fixture", "device authorization", self._response_summary(started), started.status)
            else:
                body = started.json()
                poll_form = {"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": device["id"], "device_code": body["device_code"]}
                first = self.http.request("POST", "/oauth/token", form=poll_form)
                second = self.http.request("POST", "/oauth/token", form=poll_form)
                self.report.check(first.status == 400 and first.json().get("error") == "authorization_pending", "oauth-advanced", "Device initial poll", "authorization_pending", self._response_summary(first), first.status)
                self.report.check(second.status == 400 and second.json().get("error") == "slow_down", "oauth-advanced", "Device fast poll", "slow_down", self._response_summary(second), second.status)
                page = self.http.request("GET", "/device")
                parser = _Forms()
                parser.feed(page.text())
                form = parser.forms[0] if parser.forms else {"fields": []}
                cookie = next((value.split(";", 1)[0] for name, value in page.headers if name.lower() == "set-cookie"), "")
                statuses = []
                for _ in range(12):
                    response = self.http.request("POST", "/device", form=form["fields"] + [("user_code", "ZZZZ-ZZZZ")], headers={"Cookie": cookie, "Sec-Fetch-Site": "same-origin"})
                    statuses.append(response.status)
                self.report.check(429 in statuses, "oauth-advanced", "Device user_code brute force", "controlled invalid codes trigger 429", statuses)
        hint = self.last_flow.get("tokens", {}).get("id_token")
        if hint:
            for target in ("https://evil.example/bye", "//evil.example/bye", self.args.redirect_uri + "#fragment"):
                response = self.http.request("GET", self.realm_path + "/protocol/openid-connect/logout?" + urllib.parse.urlencode({"id_token_hint": hint, "post_logout_redirect_uri": target}))
                location = response.header("Location") or ""
                poisoned = "evil.example" in location or (target.endswith("#fragment") and "#fragment" in location)
                self.report.check(not poisoned and response.status < 500, "oauth-advanced", "logout open redirect " + target, "unregistered logout redirect not followed", self._response_summary(response) + "; " + location, response.status)
            response = self.http.request("POST", "/oauth/logout", form={"client_id": self.args.client_id, "post_logout_redirect_uri": self.args.redirect_uri}, headers={"Sec-Fetch-Site": "cross-site"})
            location = response.header("Location") or ""
            cleared = any(name.lower() == "set-cookie" and value.startswith("hekatekey_session=") for name, value in response.headers)
            self.report.check(not location and not cleared and response.status < 500, "oauth-advanced", "cross-site logout without valid hint", "ambiguous cross-site logout has no effect", self._response_summary(response) + "; " + location, response.status)

    def agent_advanced(self):
        if not self.ensure_native_session():
            return
        key = Es256Key()
        created = self.http.request("POST", "/organizations/current/agents", json_body={"name": "security-probe-" + secrets.token_hex(4), "description": "temporary red-team agent", "jwks": {"keys": [key.public_jwk()]}}, headers=self.native_headers())
        if created.status != 201:
            self.report.warned("agents", "agent fixture", "registered ES256 agent", self._response_summary(created), created.status)
            return
        agent = created.json()
        agent_id, client_id = agent["agentId"], agent["clientId"]
        token_url = self.args.base_url + "/oauth/token"
        assertion = key.assertion(client_id, self.args.base_url)
        proof = key.proof("POST", token_url)

        def token_call(assertion_value: str, proof_value: str | None, extra: dict | None = None):
            form = {
                "grant_type": "client_credentials",
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion_value,
            }
            form.update(extra or {})
            headers = {"DPoP": proof_value} if proof_value else {}
            return self.http.request("POST", "/oauth/token", form=form, headers=headers)

        issued = token_call(assertion, proof)
        if issued.status != 200:
            self.report.warned("agents", "agent token fixture", "valid private_key_jwt and DPoP token", self._response_summary(issued), issued.status)
            return
        self.report.passed("agents", "valid private_key_jwt and DPoP", "agent token issued", "token issued", issued.status)
        access_token = issued.json()["access_token"]
        replay = token_call(assertion, proof)
        self.report.check(replay.status in (400, 401), "agents", "private_key_jwt jti and DPoP replay", "replayed assertion/proof rejected", self._response_summary(replay), replay.status)
        proof_replay = token_call(key.assertion(client_id, self.args.base_url), proof)
        self.report.check(proof_replay.status in (400, 401), "agents", "DPoP jti replay", "old proof rejected with fresh assertion", self._response_summary(proof_replay), proof_replay.status)
        assertion_replay = token_call(assertion, key.proof("POST", token_url))
        self.report.check(assertion_replay.status in (400, 401), "agents", "private_key_jwt jti replay", "old assertion rejected with fresh proof", self._response_summary(assertion_replay), assertion_replay.status)
        for name, changes in (("htu mismatch", {"htu": token_url + "/other"}), ("htm mismatch", {"htm": "GET"})):
            response = token_call(key.assertion(client_id, self.args.base_url), key.proof("POST", token_url, access_token, **changes))
            self.report.check(response.status in (400, 401, 403), "agents", "DPoP " + name, "proof rejected", self._response_summary(response), response.status)
        now = int(time.time())
        claims = {"jti": secrets.token_urlsafe(18), "htm": "POST", "htu": token_url, "iat": now}
        none_proof = unsigned_jwt({"typ": "dpop+jwt", "alg": "none", "jwk": key.public_jwk()}, claims)
        response = token_call(key.assertion(client_id, self.args.base_url), none_proof)
        self.report.check(response.status in (400, 401), "agents", "DPoP alg none", "unsigned proof rejected", self._response_summary(response), response.status)
        hs_header = {"typ": "dpop+jwt", "alg": "HS256", "jwk": key.public_jwk()}
        hs_input = f"{b64url(json_bytes(hs_header))}.{b64url(json_bytes(claims))}"
        hs_proof = hs_input + "." + b64url(hmac.new(json_bytes(key.public_jwk()), hs_input.encode(), hashlib.sha256).digest())
        response = token_call(key.assertion(client_id, self.args.base_url), hs_proof)
        self.report.check(response.status in (400, 401), "agents", "DPoP HS256 confusion", "symmetric proof rejected", self._response_summary(response), response.status)
        confused = key.sign({"alg": "ML-DSA-65", "typ": "JWT"}, jwt_part(assertion, 1))
        response = token_call(confused, key.proof("POST", token_url))
        self.report.check(response.status in (400, 401), "agents", "private_key_jwt key/alg confusion", "ES256 key cannot claim ML-DSA", self._response_summary(response), response.status)
        for field, value in (("iss", "wsc_other"), ("sub", "wsc_other"), ("aud", "https://evil.example")):
            header, body = jwt_part(assertion, 0), jwt_part(assertion, 1)
            body[field] = value
            response = token_call(key.sign(header, body), key.proof("POST", token_url))
            self.report.check(response.status in (400, 401), "agents", f"private_key_jwt {field} confusion", "incorrect claim rejected", self._response_summary(response), response.status)
        for name, extra in (("scope amplification", {"scope": "admin:all"}), ("resource escalation", {"resource": "https://evil.example"})):
            response = token_call(key.assertion(client_id, self.args.base_url), key.proof("POST", token_url), extra)
            self.report.check(response.status in (400, 401, 403), "agents", name, "request outside registered ceiling rejected", self._response_summary(response), response.status)

        def resource_call(path: str, token: str, proof_value: str):
            return self.http.request("GET", path, headers=[("Authorization", "DPoP " + token), ("DPoP", proof_value)])

        ath = resource_call("/auth/me", access_token, key.proof("GET", self.args.base_url + "/auth/me", access_token, ath=b64url(hashlib.sha256(b"wrong").digest())))
        self.report.check(ath.status in (400, 401, 403), "agents", "DPoP ath mismatch", "resource proof rejected", self._response_summary(ath), ath.status)
        for path in ("/auth/me", "/account", f"/admin/realms/{self.realm}"):
            response = resource_call(path, access_token, key.proof("GET", self.args.base_url + path, access_token))
            self.report.check(response.status in (401, 403, 404), "agents", "agent forbidden from " + path, "agent cannot enter human/admin routes", self._response_summary(response), response.status)

        delegated = None
        subject_response = self.http.request("POST", "/auth/token", headers=self.native_headers())
        subject = subject_response.json().get("access_token") if subject_response.status == 200 else None
        if subject:
            def exchange(subject_token: str, actor=None, extra: dict | None = None):
                actor_client, actor_key, actor_token = actor or (client_id, key, access_token)
                form = {
                    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token": subject_token,
                    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "actor_token": actor_token,
                    "actor_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    "client_assertion": actor_key.assertion(actor_client, self.args.base_url),
                }
                form.update(extra or {})
                return self.http.request("POST", "/oauth/token", form=form, headers={"DPoP": actor_key.proof("POST", token_url)})

            response = exchange(subject)
            if response.status == 200:
                delegated = response.json()["access_token"]
                subject_scope = jwt_part(subject, 1).get("scope", "")
                delegated_scope = response.json().get("scope", "")
                self.report.check(set(delegated_scope.split()) <= set(subject_scope.split()), "agents", "token exchange scope ceiling", "delegated scopes stay within subject scopes", f"subject={subject_scope}; delegated={delegated_scope}")
                current = delegated
                depths = []
                act_depths = []
                additional_agents = []
                for _ in range(3):
                    other_key = Es256Key()
                    other_created = self.http.request("POST", "/organizations/current/agents", json_body={"name": "security-probe-chain-" + secrets.token_hex(4), "jwks": {"keys": [other_key.public_jwk()]}}, headers=self.native_headers())
                    if other_created.status != 201:
                        depths.append(other_created.status)
                        break
                    other_agent = other_created.json()
                    additional_agents.append(other_agent["agentId"])
                    other_client = other_agent["clientId"]
                    other_issued = token_call(other_key.assertion(other_client, self.args.base_url), other_key.proof("POST", token_url))
                    if other_issued.status != 200:
                        depths.append(other_issued.status)
                        break
                    actor = (other_client, other_key, other_issued.json()["access_token"])
                    response = exchange(current, actor)
                    depths.append(response.status)
                    if response.status != 200:
                        break
                    current = response.json()["access_token"]
                    act = jwt_part(current, 1).get("act")
                    depth = 0
                    while isinstance(act, dict):
                        depth += 1
                        act = act.get("act")
                    act_depths.append(depth)
                self.report.check(any(status in (400, 401, 403) for status in depths), "agents", "delegation depth ceiling", "different-actor act chaining is eventually rejected", f"status={depths}; act_depths={act_depths}")
                for additional_id in additional_agents:
                    self.http.request("POST", f"/organizations/current/agents/{additional_id}/disable", headers=self.native_headers())
            else:
                self.report.warned("agents", "token exchange fixture", "valid delegated token", self._response_summary(response), response.status)
            for name, extra in (("token exchange scope amplification", {"scope": "admin:all"}), ("token exchange resource escalation", {"resource": "https://evil.example"})):
                response = exchange(subject, extra=extra)
                self.report.check(response.status in (400, 401, 403), "agents", name, "exchange cannot widen authority", self._response_summary(response), response.status)
        disabled = self.http.request("POST", f"/organizations/current/agents/{agent_id}/disable", headers=self.native_headers())
        self.report.check(disabled.status in (200, 204), "agents", "kill switch fixture", "agent disabled", self._response_summary(disabled), disabled.status)
        after = resource_call("/auth/me", access_token, key.proof("GET", self.args.base_url + "/auth/me", access_token))
        self.report.check(after.status in (400, 401, 403), "agents", "kill switch revokes existing agent token", "existing token refused after disable", self._response_summary(after), after.status)
        if delegated:
            after_delegated = resource_call("/auth/me", delegated, key.proof("GET", self.args.base_url + "/auth/me", delegated))
            self.report.check(after_delegated.status in (400, 401, 403), "agents", "kill switch revokes delegated token", "delegated token refused after disable", self._response_summary(after_delegated), after_delegated.status)
        new_token = token_call(key.assertion(client_id, self.args.base_url), key.proof("POST", token_url))
        self.report.check(new_token.status in (400, 401, 403), "agents", "kill switch blocks new tokens", "disabled agent cannot authenticate", self._response_summary(new_token), new_token.status)

    def ensure_native_session(self) -> bool:
        if self.native_cookie and self.org_id:
            return True
        response = self.http.request("POST", "/auth/login", json_body={"email": self.args.admin_username, "password": self.args.admin_password})
        cookie = next((value.split(";", 1)[0] for name, value in response.headers if name.lower() == "set-cookie" and value.startswith("hekatekey_session=")), None)
        if response.status != 200 or not cookie:
            self.report.warned("setup", "native operator session", "operator cookie", self._response_summary(response), response.status)
            return False
        self.native_cookie = cookie
        me = self.http.request("GET", "/auth/me", headers={"Cookie": cookie})
        try:
            self.org_id = me.json()["organization"]["organizationId"]
        except Exception:
            self.org_id = None
        if self.admin_token:
            realm = self.http.request("GET", f"/admin/realms/{self.realm}", headers=self.admin_headers())
            if realm.status == 200 and realm.json().get("id"):
                self.org_id = realm.json()["id"]
        return self.report.check(me.status == 200 and bool(self.org_id), "setup", "native operator session", "operator cookie and organization", self._response_summary(me), me.status)

    def native_headers(self) -> dict[str, str]:
        if not self.native_cookie:
            raise RuntimeError("native session unavailable")
        return {"Cookie": self.native_cookie}

    def mint_scim_token(self, read_only: bool = False) -> str | None:
        if not self.ensure_native_session():
            return None
        response = self.http.request("POST", f"/admin/organizations/{self.org_id}/scim-tokens", json_body={"name": "security-probe-" + secrets.token_hex(4), "readOnly": read_only}, headers=self.native_headers())
        if response.status != 201:
            self.report.warned("scim", "token fixture", "SCIM bearer token", self._response_summary(response), response.status)
            return None
        body = response.json()
        self.scim_tokens.append(body["tokenId"])
        return body["token"]

    def scim_advanced(self):
        token = self.mint_scim_token()
        if not token or not self.org_id:
            return
        base = f"/scim/v2/{self.org_id}"
        bearer = self.http.bearer(token)
        filters = {
            "oversized filter": 'userName eq "' + "a" * 17000 + '"',
            "deep filter nesting": "(" * 40 + 'userName eq "ops@example.com"' + ")" * 40,
            "logical operator flood": ' or '.join(['userName eq "nobody"'] * 300),
            "regex-shaped literal": 'userName eq "' + "a" * 5000 + '!"',
            "filter injection": 'userName eq "x\") or (userName eq "ops@example.com',
        }
        for name, value in filters.items():
            started = time.monotonic()
            response = self.http.request("GET", base + "/Users?filter=" + urllib.parse.quote(value))
            elapsed = time.monotonic() - started
            ok = response.status in (200, 400, 401, 413, 414, 422) and elapsed < self.args.timeout
            self.report.check(ok, "scim", name, "bounded parser response without server error", f"{self._response_summary(response)}; {elapsed:.3f}s", response.status)
        other = self.created_realms[-1] if self.created_realms else "missing-org"
        for resource in ("Users", "Groups"):
            response = self.http.request("GET", f"/scim/v2/{other}/{resource}", headers=bearer)
            self.report.check(response.status in (401, 403, 404), "scim", f"cross-org read {resource}", "token cannot read another organization", self._response_summary(response), response.status)
        response = self.http.request("POST", f"/scim/v2/{other}/Users", json_body={"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "takeover@example.com"}, headers=bearer)
        self.report.check(response.status in (401, 403, 404), "scim", "cross-org user creation", "token cannot write another organization", self._response_summary(response), response.status)
        user_name = "probe-" + secrets.token_hex(5) + "@example.com"
        created = self.http.request("POST", base + "/Users", json_body={"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": user_name, "password": "probe password 1", "roles": [{"value": "member", "primary": True}]}, headers=bearer)
        if created.status != 201:
            self.report.warned("scim", "member fixture", "member for privilege tests", self._response_summary(created), created.status)
            return
        user_id = created.json()["id"]
        self.created_scim_users.append(user_id)
        patches = [
            ("roles direct", "roles", "owner"),
            ("roles nested value", "roles.value", "owner"),
            ("roles filtered value", 'roles[value eq "member"].value', "owner"),
            ("platform operator", "platformOperator", True),
            ("path traversal", "memberships/../roles", "owner"),
        ]
        for name, path, value in patches:
            response = self.http.request("PATCH", f"{base}/Users/{user_id}", json_body={"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "path": path, "value": value}]}, headers=bearer)
            current = self.http.request("GET", f"{base}/Users/{user_id}", headers=bearer)
            roles = current.json().get("roles", []) if current.status == 200 else []
            elevated = any(item.get("value") == "owner" for item in roles) or current.json().get("platformOperator") is True
            self.report.check(not elevated and response.status in (400, 403, 404, 409, 422), "scim", "privilege escalation " + name, "promotion refused and member role retained", f"{self._response_summary(response)}; roles={roles}", response.status)
        read_only = self.mint_scim_token(read_only=True)
        if read_only:
            response = self.http.request("PATCH", f"{base}/Users/{user_id}", json_body={"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "path": "active", "value": False}]}, headers=self.http.bearer(read_only))
            self.report.check(response.status == 403, "scim", "read-only token write", "write refused with 403", self._response_summary(response), response.status)
        for role in ("owner", "platformOperator"):
            response = self.http.request("POST", base + "/Users", json_body={"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": f"probe-{role}-{secrets.token_hex(3)}@example.com", "roles": [{"value": role, "primary": True}]}, headers=bearer)
            if response.status == 201:
                self.created_scim_users.append(response.json()["id"])
            self.report.check(response.status in (400, 403, 409, 422), "scim", f"create {role} through SCIM", "privileged role cannot be provisioned", self._response_summary(response), response.status)

    def saml_advanced(self):
        if not self.saml_alias:
            self.report.warned("saml", "advanced XML battery", "configured IdP", "skipped")
            return
        acs = f"/saml/{self.realm}/{self.saml_alias}/acs"
        base = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_response" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="https://sp.example.test/acs"><saml:Issuer>https://idp.example.test/entity</saml:Issuer><saml:Assertion ID="_assertion" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.test/entity</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_assertion"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature><saml:Subject><saml:NameID>probe@example.com</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="_request" Recipient="https://sp.example.test/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions><saml:AudienceRestriction><saml:Audience>https://sp.example.test</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion></samlp:Response>'
        cases = {
            "XSW1 duplicated assertion": base.replace("</samlp:Response>", base[base.index("<saml:Assertion"):base.index("</saml:Assertion>") + len("</saml:Assertion>")] + "</samlp:Response>"),
            "XSW2 object wrapping": base.replace("</saml:Assertion>", "</saml:Assertion><ds:Object><saml:Assertion ID=\"_wrapped\"/></ds:Object>"),
            "XSW3 detached signature": base.replace("<saml:Assertion ID=", "<ds:Signature/> <saml:Assertion ID="),
            "XSW4 response id confusion": base.replace('ID="_response"', 'ID="_assertion"'),
            "XSW5 duplicate assertion id": base.replace("</samlp:Response>", '<saml:Assertion ID="_assertion"/></samlp:Response>'),
            "XSW6 empty reference": base.replace('URI="#_assertion"', 'URI=""'),
            "XSW7 foreign reference": base.replace('URI="#_assertion"', 'URI="#_other"'),
            "XSW8 duplicate signature": base.replace("</saml:Subject>", "</saml:Subject><ds:Signature/>") ,
            "NameID comment injection": base.replace("probe@example.com", "admin<!---->@example.com"),
            "Recipient mismatch": base.replace('Recipient="https://sp.example.test/acs"', 'Recipient="https://evil.example/acs"'),
            "Audience mismatch": base.replace("<saml:Audience>https://sp.example.test</saml:Audience>", "<saml:Audience>https://evil.example</saml:Audience>"),
            "InResponseTo mismatch": base.replace('InResponseTo="_request"', 'InResponseTo="_forged"'),
        }
        for name, xml in cases.items():
            response = self.http.request("POST", acs, form={"SAMLResponse": base64.b64encode(xml.encode()).decode()})
            self.report.check(response.status in (400, 401, 403), "saml", name, "wrapping/context attack rejected", self._response_summary(response), response.status)
        response = self.http.request("POST", acs, form={"SAMLResponse": base64.b64encode(base.encode()).decode()})
        replay = self.http.request("POST", acs, form={"SAMLResponse": base64.b64encode(base.encode()).decode()})
        self.report.check(response.status == 400 and replay.status == 400, "saml", "assertion replay rejection", "same response never accepted", f"first={response.status}, replay={replay.status}", replay.status)
        nested = "<a>" * 65 + "</a>" * 65
        response = self.http.request("POST", acs, form={"SAMLResponse": base64.b64encode(nested.encode()).decode()})
        self.report.check(response.status == 400, "saml", "Exc-C14N nesting DoS", "deep XML rejected", self._response_summary(response), response.status)
        compressor = zlib.compressobj(level=9, wbits=-15)
        compressed = compressor.compress(b"A" * (1024 * 1024)) + compressor.flush()
        query = urllib.parse.urlencode({"SAMLRequest": base64.b64encode(compressed).decode()})
        started = time.monotonic()
        response = self.http.request("GET", self.realm_path + "/protocol/saml?" + query)
        elapsed = time.monotonic() - started
        if response.status == 404:
            self.report.warned("saml", "Redirect Deflate bomb", "decompression limit reached before client lookup", "no SAML service provider", response.status)
        else:
            self.report.check(response.status in (400, 401, 403) and elapsed < self.args.timeout, "saml", "Redirect Deflate bomb", "compressed input rejected within bounds", f"{self._response_summary(response)}; {elapsed:.3f}s", response.status)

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
        if self.native_cookie and self.org_id:
            if self.ui_template_overridden:
                self.http.request("DELETE", f"/admin/ui/{self.org_id}/templates/login.html", headers=self.native_headers())
            for token_id in reversed(self.scim_tokens):
                self.http.request("DELETE", f"/admin/organizations/{self.org_id}/scim-tokens/{token_id}", headers=self.native_headers())
        if self.original_client and self.admin_token:
            self.http.request("PUT", f"/admin/realms/{self.realm}/clients/{self.original_client['id']}", json_body=self.original_client, headers=self.admin_headers())
        if not self.admin_token:
            return
        for user_id in reversed(self.created_scim_users):
            self.http.request("DELETE", f"/admin/realms/{self.realm}/users/{user_id}", headers=self.admin_headers())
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
            self.ui_advanced()
            self.oauth_advanced()
            self.agent_advanced()
            self.scim_advanced()
            self.saml_and_admin_bounds()
            self.saml_advanced()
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
        if not response.body:
            text = ""
        else:
            try:
                text = json.dumps(redacted(response.json()), separators=(",", ":"))
            except Exception:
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
