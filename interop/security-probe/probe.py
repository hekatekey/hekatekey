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
import xml.etree.ElementTree as ET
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
    def __init__(self, timeout: float, insecure: bool = False):
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        handlers: list[Any] = [urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect()]
        if insecure:
            handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        self.opener = urllib.request.build_opener(*handlers)

    def fetch(self, method: str, url: str, fields=None, extra_headers: dict[str, str] | None = None):
        data = urllib.parse.urlencode(fields).encode() if fields is not None else None
        headers = (
            {"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"}
            if fields is not None
            else {}
        )
        if extra_headers:
            headers.update(extra_headers)
        for cookie in self.jar:
            cookie.secure = False
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return response.status, response.headers, response.read(MAX_RESPONSE).decode("utf-8", "replace"), url
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read(MAX_RESPONSE).decode("utf-8", "replace"), url

    def sign_in(self, auth_url: str, username: str, password: str, redirect_uri: str) -> str:
        status, headers, body, url = self.fetch("GET", auth_url)
        for _ in range(30):
            if 300 <= status < 400:
                location = headers.get("location")
                if not location:
                    raise RuntimeError("redirect without Location")
                target = urllib.parse.urljoin(url, location)
                if target.startswith(redirect_uri):
                    return target
                status, headers, body, url = self.fetch("GET", target)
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
            status, headers, body, url = self.fetch("POST", urllib.parse.urljoin(url, form["action"] or url), fields)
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
        self.original_global_settings: dict | None = None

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

    def _create_temp_realm(self, prefix: str) -> tuple[str, str] | None:
        if not self.admin_token:
            return None
        name = f"{prefix}-{secrets.token_hex(4)}"
        created = self.http.request(
            "POST",
            "/admin/realms",
            json_body={"realm": name, "enabled": True},
            headers=self.admin_headers(),
        )
        if created.status != 201:
            return None
        self.created_realms.append(name)
        info = self.http.request("GET", f"/admin/realms/{name}", headers=self.admin_headers())
        org_id = info.json().get("id") if info.status == 200 else None
        if not org_id:
            return None
        return name, org_id

    def _create_realm_user(
        self,
        realm: str,
        username: str,
        email: str,
        password: str,
        extra: dict | None = None,
    ) -> str | None:
        body: dict[str, Any] = {
            "username": username,
            "email": email,
            "enabled": True,
            "emailVerified": True,
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        }
        if extra:
            body.update(extra)
        created = self.http.request("POST", f"/admin/realms/{realm}/users", json_body=body, headers=self.admin_headers())
        if created.status != 201:
            return None
        location = created.header("Location") or ""
        if location:
            return location.rstrip("/").rsplit("/", 1)[-1]
        listed = self.http.request(
            "GET",
            f"/admin/realms/{realm}/users?username={urllib.parse.quote(username)}&exact=true",
            headers=self.admin_headers(),
        )
        users = listed.json() if listed.status == 200 else []
        return users[0]["id"] if isinstance(users, list) and users else None

    def _create_realm_client(
        self,
        realm: str,
        client_id: str,
        secret: str,
        attributes: dict | None = None,
        extra: dict | None = None,
    ) -> dict | None:
        attrs = {"pkce.code.challenge.method": "S256"}
        if attributes:
            attrs.update(attributes)
        body: dict[str, Any] = {
            "clientId": client_id,
            "name": "Temporary probe client",
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "secret": secret,
            "redirectUris": [self.args.redirect_uri],
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "consentRequired": False,
            "attributes": attrs,
        }
        if extra:
            body.update(extra)
        created = self.http.request("POST", f"/admin/realms/{realm}/clients", json_body=body, headers=self.admin_headers())
        if created.status != 201:
            return None
        listed = self.http.request(
            "GET",
            f"/admin/realms/{realm}/clients?clientId={urllib.parse.quote(client_id)}",
            headers=self.admin_headers(),
        )
        clients = listed.json() if listed.status == 200 else []
        return clients[0] if isinstance(clients, list) and clients else None

    def _realm_code_flow(
        self,
        realm: str,
        client_id: str,
        client_secret: str,
        username: str,
        password: str,
        extra_params: dict[str, str] | None = None,
        browser: Browser | None = None,
    ) -> dict:
        realm_path = "/realms/" + urllib.parse.quote(realm, safe="")
        verifier = b64url(secrets.token_bytes(32))
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())
        state = secrets.token_urlsafe(18)
        nonce = secrets.token_urlsafe(18)
        params: dict[str, str] = {
            "client_id": client_id,
            "redirect_uri": self.args.redirect_uri,
            "response_type": "code",
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if extra_params:
            params.update(extra_params)
        auth_url = self.args.base_url + realm_path + "/protocol/openid-connect/auth?" + urllib.parse.urlencode(params)
        session = browser or Browser(self.args.timeout, self.args.insecure)
        landing = session.sign_in(auth_url, username, password, self.args.redirect_uri)
        returned = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(landing).query))
        if returned.get("state") != state or not returned.get("code"):
            raise RuntimeError(f"missing code/state in callback: {sorted(returned)}")
        response = self.http.request(
            "POST",
            realm_path + "/protocol/openid-connect/token",
            form={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "client_secret": client_secret,
                "code": returned["code"],
                "redirect_uri": self.args.redirect_uri,
                "code_verifier": verifier,
            },
        )
        tokens = response.json() if response.status == 200 else {}
        if not isinstance(tokens, dict) or not tokens.get("access_token") or not tokens.get("id_token"):
            raise RuntimeError(f"token exchange failed: {self._response_summary(response)}")
        return {"code": returned["code"], "verifier": verifier, "state": state, "nonce": nonce, "response": response, "tokens": tokens, "browser": session}

    def pqc_only_strict(self):
        battery = "pqc-only"
        if not self.admin_token or not self.ensure_native_session():
            self.report.warned(battery, "strict PQC-only suite", "operator session", "skipped without operator session")
            return
        current = self.http.request("GET", "/admin/settings", headers=self.native_headers())
        if current.status != 200 or not isinstance(current.json(), dict) or not isinstance(current.json().get("settings"), dict):
            self.report.warned(battery, "read global settings", "deployment settings", self._response_summary(current), current.status)
            return
        original = current.json()["settings"]
        realm_info = self._create_temp_realm("probe-pqc")
        if not realm_info:
            self.report.warned(battery, "temporary realm fixture", "isolated realm", "could not create temporary realm")
            return
        tmp_realm, _ = realm_info
        tmp_user = f"pqc-{secrets.token_hex(4)}@example.test"
        tmp_pass = secrets.token_urlsafe(20) + "Aa1!"
        tmp_secret = secrets.token_urlsafe(32)
        if not self._create_realm_user(tmp_realm, tmp_user, tmp_user, tmp_pass):
            self.report.warned(battery, "temporary user fixture", "realm user", "could not create user")
            return
        tmp_client = self._create_realm_client(
            tmp_realm,
            "pqc-only-client",
            tmp_secret,
            attributes={"id.token.signed.response.alg": "ML-DSA-65"},
        )
        if not tmp_client:
            self.report.warned(battery, "temporary client fixture", "realm client", "could not create client")
            return

        bad_alg = copy.deepcopy(original)
        bad_alg.setdefault("tokens", {})["pqcOnly"] = True
        bad_alg["tokens"]["signingAlgorithm"] = "ES256"
        res_bad_alg = self.http.request("PUT", "/admin/settings", json_body=bad_alg, headers=self.native_headers())
        self.report.check(res_bad_alg.status == 400, battery, "reject classical signingAlgorithm under pqcOnly", "HTTP 400", self._response_summary(res_bad_alg), res_bad_alg.status)

        bad_fapi = copy.deepcopy(original)
        bad_fapi.setdefault("tokens", {})["pqcOnly"] = True
        bad_fapi["tokens"]["signingAlgorithm"] = "ML-DSA-65"
        bad_fapi["tokens"]["responseSigningAlgorithm"] = "ML-DSA-65"
        bad_fapi["fapiProfile"] = "fapi2-security"
        res_bad_fapi = self.http.request("PUT", "/admin/settings", json_body=bad_fapi, headers=self.native_headers())
        self.report.check(res_bad_fapi.status == 400, battery, "reject FAPI 2.0 combined with pqcOnly", "HTTP 400", self._response_summary(res_bad_fapi), res_bad_fapi.status)

        strict = copy.deepcopy(original)
        strict.setdefault("tokens", {})["pqcOnly"] = True
        strict["tokens"]["signingAlgorithm"] = "ML-DSA-65"
        strict["tokens"]["responseSigningAlgorithm"] = "ML-DSA-65"
        self.original_global_settings = original
        try:
            enabled = self.http.request("PUT", "/admin/settings", json_body=strict, headers=self.native_headers())
            if not self.report.check(enabled.status == 200, battery, "enable tokens.pqcOnly", "HTTP 200", self._response_summary(enabled), enabled.status):
                return
            disc_resp = self.http.request("GET", f"/realms/{tmp_realm}/.well-known/openid-configuration")
            disc = disc_resp.json() if disc_resp.status == 200 else {}
            id_algs = disc.get("id_token_signing_alg_values_supported", []) if isinstance(disc, dict) else []
            only_pqc = bool(id_algs) and set(id_algs) <= set(PQC) and not (set(id_algs) & {"RS256", "ES256", "PS256"})
            self.report.check(only_pqc, battery, "discovery advertises only ML-DSA", "only ML-DSA-65/ML-DSA-87", id_algs, disc_resp.status)

            for classical in ("ES256", "RS256"):
                client_resp = self.http.request(
                    "POST",
                    f"/admin/realms/{tmp_realm}/clients",
                    json_body={
                        "clientId": f"bad-{classical.lower()}-{secrets.token_hex(3)}",
                        "enabled": True,
                        "protocol": "openid-connect",
                        "publicClient": False,
                        "secret": secrets.token_urlsafe(24),
                        "redirectUris": [self.args.redirect_uri],
                        "standardFlowEnabled": True,
                        "attributes": {"id.token.signed.response.alg": classical},
                    },
                    headers=self.admin_headers(),
                )
                self.report.check(client_resp.status == 400, battery, f"reject {classical} client registration", "HTTP 400 under pqcOnly", self._response_summary(client_resp), client_resp.status)

            bad_realm_alg = self.http.request(
                "PUT",
                f"/admin/realms/{tmp_realm}",
                json_body={"defaultSignatureAlgorithm": "RS256"},
                headers=self.admin_headers(),
            )
            self.report.check(bad_realm_alg.status == 400, battery, "reject classical realm defaultSignatureAlgorithm", "HTTP 400 under pqcOnly", self._response_summary(bad_realm_alg), bad_realm_alg.status)

            jwks_resp = self.http.request("GET", f"/realms/{tmp_realm}/protocol/openid-connect/certs")
            tmp_jwks = jwks_resp.json() if jwks_resp.status == 200 else {}
            try:
                flow = self._realm_code_flow(tmp_realm, "pqc-only-client", tmp_secret, tmp_user, tmp_pass)
                id_tok = flow["tokens"]["id_token"]
                acc_tok = flow["tokens"]["access_token"]
                hdr = jwt_part(id_tok, 0)
                claims = jwt_part(id_tok, 1)
                jwk = next((k for k in tmp_jwks.get("keys", []) if k.get("kid") == hdr.get("kid")), None)
                sig_ok, sig_detail = verify_jwt(id_tok, jwk) if jwk else (False, "kid not found in realm JWKS")
                at_ok = claims.get("at_hash") == token_hash(acc_tok, "ML-DSA-65")
                self.report.check(
                    hdr.get("alg") == "ML-DSA-65" and sig_ok and at_ok,
                    battery,
                    "ML-DSA-65 token issuance and verification under pqcOnly",
                    "valid ML-DSA-65 ID token and SHAKE256 at_hash",
                    f"alg={hdr.get('alg')}, sig={sig_detail}, at_hash_ok={at_ok}",
                    flow["response"].status,
                )
            except Exception as exc:
                self.report.failed(battery, "ML-DSA-65 token issuance and verification under pqcOnly", "valid ML-DSA-65 flow", str(exc))
        finally:
            restored = self.http.request("PUT", "/admin/settings", json_body=original, headers=self.native_headers())
            if restored.status == 200:
                self.original_global_settings = None

    def step_up_authentication(self):
        battery = "step-up"
        realm_info = self._create_temp_realm("probe-stepup")
        if not realm_info:
            self.report.warned(battery, "step-up fixture", "temporary realm", "skipped without admin access")
            return
        tmp_realm, _ = realm_info
        tmp_user = f"stepup-{secrets.token_hex(4)}@example.test"
        tmp_pass = secrets.token_urlsafe(20) + "Aa1!"
        tmp_secret = secrets.token_urlsafe(32)
        if not self._create_realm_user(tmp_realm, tmp_user, tmp_user, tmp_pass):
            self.report.warned(battery, "step-up user fixture", "realm user", "could not create user")
            return
        tmp_client = self._create_realm_client(tmp_realm, "stepup-client", tmp_secret)
        if not tmp_client:
            self.report.warned(battery, "step-up client fixture", "realm client", "could not create client")
            return

        for label, bad_map in (
            ("malformed acr.loa.map", "not-json"),
            ("intrinsic LoA downgrade", '{"urn:hekatekey:acr:2fa":1}'),
            ("numeric LoA downgrade", '{"2":1}'),
        ):
            res = self.http.request(
                "PUT",
                f"/admin/realms/{tmp_realm}",
                json_body={"attributes": {"acr.loa.map": bad_map}},
                headers=self.admin_headers(),
            )
            self.report.check(res.status == 400, battery, label, "HTTP 400", self._response_summary(res), res.status)

        configured = self.http.request(
            "PUT",
            f"/admin/realms/{tmp_realm}",
            json_body={"attributes": {"acr.loa.map": '{"silver":1,"gold":2,"platinum":3}'}},
            headers=self.admin_headers(),
        )
        without_effect = configured.header("Hekatekey-Without-Effect")
        self.report.check(
            configured.status in (200, 204) and without_effect is None,
            battery,
            "configure realm acr.loa.map",
            "HTTP 204 without Hekatekey-Without-Effect",
            f"HTTP {configured.status}; without-effect={without_effect}",
            configured.status,
        )

        # Client attempts to downgrade realm's gold (LoA 2) to LoA 1.
        client_update = copy.deepcopy(tmp_client)
        client_update.setdefault("attributes", {})["acr.loa.map"] = '{"gold":1}'
        client_put = self.http.request(
            "PUT",
            f"/admin/realms/{tmp_realm}/clients/{tmp_client['id']}",
            json_body=client_update,
            headers=self.admin_headers(),
        )
        self.report.check(
            client_put.status in (200, 204),
            battery,
            "configure client acr.loa.map override",
            "HTTP 200/204",
            self._response_summary(client_put),
            client_put.status,
        )

        browser = Browser(self.args.timeout, self.args.insecure)
        try:
            flow = self._realm_code_flow(
                tmp_realm,
                "stepup-client",
                tmp_secret,
                tmp_user,
                tmp_pass,
                extra_params={"acr_values": "silver"},
                browser=browser,
            )
            claims = jwt_part(flow["tokens"]["id_token"], 1)
            self.report.check(claims.get("acr") == "silver", battery, "LoA 1 login emits mapped silver acr", "acr == silver", claims.get("acr"), flow["response"].status)
        except Exception as exc:
            self.report.failed(battery, "LoA 1 login emits mapped silver acr", "silver acr", str(exc))
            return

        def silent_check(extra: dict[str, str]) -> tuple[int, dict[str, str], str]:
            verifier = b64url(secrets.token_bytes(32))
            challenge = b64url(hashlib.sha256(verifier.encode()).digest())
            q = {
                "client_id": "stepup-client",
                "redirect_uri": self.args.redirect_uri,
                "response_type": "code",
                "scope": "openid",
                "state": secrets.token_urlsafe(12),
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
            q.update(extra)
            url = self.args.base_url + f"/realms/{tmp_realm}/protocol/openid-connect/auth?" + urllib.parse.urlencode(q)
            status, headers, _, _ = browser.fetch("GET", url)
            loc = headers.get("location") or ""
            return status, dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(loc).query)), loc

        status, params, loc = silent_check({"prompt": "none", "acr_values": "gold"})
        no_downgrade = "code" not in params and params.get("error") in ("interaction_required", "login_required", "unmet_authentication_requirements")
        self.report.check(
            no_downgrade,
            battery,
            "prompt=none enforces LoA 2 despite client downgrade attempt",
            "interaction_required without code",
            f"status={status}, error={params.get('error')}, has_code={'code' in params}",
            status,
        )

        status2, params2, _ = silent_check({
            "claims": json.dumps({"id_token": {"acr": {"essential": True, "value": "platinum"}}}, separators=(",", ":")),
        })
        self.report.check(
            "code" not in params2 and params2.get("error") == "unmet_authentication_requirements",
            battery,
            "unachievable essential LoA 3 rejected",
            "error=unmet_authentication_requirements",
            f"status={status2}, error={params2.get('error')}",
            status2,
        )

    def rp_initiated_logout_post(self):
        battery = "logout-post"
        realm_info = self._create_temp_realm("probe-logout")
        if not realm_info:
            self.report.warned(battery, "logout POST fixture", "temporary realm", "skipped without admin access")
            return
        tmp_realm, _ = realm_info
        post_logout_uri = "https://app.example.test/logged-out"
        tmp_user = f"logout-{secrets.token_hex(4)}@example.test"
        tmp_pass = secrets.token_urlsafe(20) + "Aa1!"
        tmp_secret = secrets.token_urlsafe(32)
        if not self._create_realm_user(tmp_realm, tmp_user, tmp_user, tmp_pass):
            self.report.warned(battery, "logout user fixture", "realm user", "could not create user")
            return
        tmp_client = self._create_realm_client(
            tmp_realm,
            "logout-client",
            tmp_secret,
            attributes={"post.logout.redirect.uris": post_logout_uri},
        )
        if not tmp_client:
            self.report.warned(battery, "logout client fixture", "realm client", "could not create client")
            return

        browser = Browser(self.args.timeout, self.args.insecure)
        try:
            flow = self._realm_code_flow(tmp_realm, "logout-client", tmp_secret, tmp_user, tmp_pass, browser=browser)
        except Exception as exc:
            self.report.failed(battery, "logout session fixture", "active session and ID token", str(exc))
            return
        id_token = flow["tokens"]["id_token"]
        logout_path = f"/realms/{tmp_realm}/protocol/openid-connect/logout"
        logout_url = self.args.base_url + logout_path

        bad_ct = self.http.request("POST", logout_path, json_body={"id_token_hint": id_token})
        self.report.check(bad_ct.status == 400, battery, "POST logout rejects application/json", "HTTP 400", self._response_summary(bad_ct), bad_ct.status)

        st_unreg, hdr_unreg, _, _ = browser.fetch(
            "POST",
            logout_url,
            fields=[("id_token_hint", id_token), ("post_logout_redirect_uri", "https://untrusted.example.invalid/out"), ("state", "s0")],
        )
        loc_unreg = hdr_unreg.get("location") or ""
        self.report.check(
            st_unreg in (200, 400) and "untrusted.example.invalid" not in loc_unreg,
            battery,
            "POST logout refuses unregistered post_logout_redirect_uri",
            "confirmation or 400 without external redirect",
            f"status={st_unreg}, location={loc_unreg}",
            st_unreg,
        )

        unsigned_hint = unsigned_jwt({"alg": "none", "typ": "JWT"}, jwt_part(id_token, 1))
        st_unsigned, hdr_unsigned, _, _ = browser.fetch(
            "POST",
            logout_url,
            fields=[("id_token_hint", unsigned_hint), ("post_logout_redirect_uri", post_logout_uri), ("state", "s1")],
        )
        loc_unsigned = hdr_unsigned.get("location") or ""
        self.report.check(
            st_unsigned in (200, 400) and not loc_unsigned.startswith(post_logout_uri),
            battery,
            "POST logout rejects unsigned id_token_hint",
            "no silent redirect on invalid hint",
            f"status={st_unsigned}, location={loc_unsigned}",
            st_unsigned,
        )

        other_hint = self.last_flow.get("tokens", {}).get("id_token")
        if other_hint:
            st_cross, hdr_cross, _, _ = browser.fetch(
                "POST",
                logout_url,
                fields=[("id_token_hint", other_hint), ("post_logout_redirect_uri", post_logout_uri), ("state", "s2")],
            )
            loc_cross = hdr_cross.get("location") or ""
            self.report.check(
                st_cross in (200, 400) and not loc_cross.startswith(post_logout_uri),
                battery,
                "POST logout rejects cross-realm id_token_hint",
                "no silent redirect for another realm's ID token",
                f"status={st_cross}, location={loc_cross}",
                st_cross,
            )
        else:
            self.report.warned(battery, "POST logout rejects cross-realm id_token_hint", "cross-realm ID token fixture", "no token from primary realm")

        st_ok, hdr_ok, _, _ = browser.fetch(
            "POST",
            logout_url,
            fields=[
                ("id_token_hint", id_token),
                ("client_id", "logout-client"),
                ("post_logout_redirect_uri", post_logout_uri),
                ("state", "post-ok"),
            ],
        )
        loc_ok = hdr_ok.get("location") or ""
        self.report.check(
            st_ok == 303 and loc_ok == f"{post_logout_uri}?state=post-ok",
            battery,
            "valid POST logout redirects with state",
            f"303 -> {post_logout_uri}?state=post-ok",
            f"status={st_ok}, location={loc_ok}",
            st_ok,
        )

        verifier = b64url(secrets.token_bytes(32))
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())
        check_url = self.args.base_url + f"/realms/{tmp_realm}/protocol/openid-connect/auth?" + urllib.parse.urlencode({
            "client_id": "logout-client",
            "redirect_uri": self.args.redirect_uri,
            "response_type": "code",
            "scope": "openid",
            "prompt": "none",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        st_after, hdr_after, _, _ = browser.fetch("GET", check_url)
        params_after = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(hdr_after.get("location") or "").query))
        self.report.check(
            "code" not in params_after and params_after.get("error") == "login_required",
            battery,
            "POST logout invalidates browser session",
            "prompt=none returns login_required",
            f"status={st_after}, error={params_after.get('error')}",
            st_after,
        )

    def broker_social_presets(self):
        battery = "broker-presets"
        realm_info = self._create_temp_realm("probe-broker")
        if not realm_info:
            self.report.warned(battery, "broker preset fixture", "temporary realm", "skipped without admin access")
            return
        tmp_realm, _ = realm_info
        tmp_secret = secrets.token_urlsafe(32)
        if not self._create_realm_client(tmp_realm, "broker-client", tmp_secret):
            self.report.warned(battery, "broker client fixture", "realm client", "could not create client")
            return

        # 1. Gov.br canonical trailing-slash issuer and preset registration.
        gov_alias = "govbr-probe"
        gov_res = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/identity-provider/instances",
            json_body={
                "alias": gov_alias,
                "providerId": "govbr",
                "enabled": True,
                "config": {"clientId": "gov-app", "clientSecret": "gov-secret-value"},
            },
            headers=self.admin_headers(),
        )
        gov_get = self.http.request("GET", f"/admin/realms/{tmp_realm}/identity-provider/instances/{gov_alias}", headers=self.admin_headers())
        gov_issuer = gov_get.json().get("config", {}).get("issuer") if gov_get.status == 200 else None
        self.report.check(
            gov_res.status == 201 and gov_issuer == "https://sso.acesso.gov.br/",
            battery,
            "Gov.br preset uses canonical trailing-slash issuer",
            "HTTP 201 and issuer == https://sso.acesso.gov.br/",
            f"create={gov_res.status}, issuer={gov_issuer}",
            gov_res.status,
        )

        # Register the remaining native social presets to confirm schema parity.
        for preset_id in ("amazon", "discord", "slack", "mercadolivre"):
            p_res = self.http.request(
                "POST",
                f"/admin/realms/{tmp_realm}/identity-provider/instances",
                json_body={
                    "alias": f"{preset_id}-probe",
                    "providerId": preset_id,
                    "enabled": True,
                    "config": {"clientId": f"{preset_id}-app", "clientSecret": f"{preset_id}-secret-val"},
                },
                headers=self.admin_headers(),
            )
            self.report.check(p_res.status == 201, battery, f"{preset_id} preset registration", "HTTP 201", self._response_summary(p_res), p_res.status)

        # 2. TikTok authorize redirect uses client_key + PKCE S256.
        tk_alias = "tiktok-probe"
        tk_res = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/identity-provider/instances",
            json_body={
                "alias": tk_alias,
                "providerId": "tiktok",
                "enabled": True,
                "config": {"clientId": "tk-app-key", "clientSecret": "tk-secret-value"},
            },
            headers=self.admin_headers(),
        )
        captured_state: str | None = None
        if tk_res.status != 201:
            self.report.failed(battery, "TikTok preset registration", "HTTP 201", self._response_summary(tk_res), tk_res.status)
        else:
            browser = Browser(self.args.timeout, self.args.insecure)
            challenge = b64url(hashlib.sha256(secrets.token_bytes(32)).digest())
            auth_url = self.args.base_url + f"/realms/{tmp_realm}/protocol/openid-connect/auth?" + urllib.parse.urlencode({
                "client_id": "broker-client",
                "redirect_uri": self.args.redirect_uri,
                "response_type": "code",
                "scope": "openid",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            })
            st_page, hdr_page, body_page, cur_url = browser.fetch("GET", auth_url)
            if 300 <= st_page < 400 and hdr_page.get("location"):
                st_page, hdr_page, body_page, cur_url = browser.fetch("GET", urllib.parse.urljoin(cur_url, hdr_page.get("location")))
            parser = _Forms()
            parser.feed(body_page)
            interaction = next((v for f in parser.forms for k, v in f["fields"] if k == "interaction"), "")
            login_url = self.args.base_url + f"/realms/{tmp_realm}/broker/{tk_alias}/login?interaction=" + urllib.parse.quote(interaction)
            st_tk, hdr_tk, _, _ = browser.fetch("GET", login_url)
            tk_loc = hdr_tk.get("location") or ""
            tk_params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(tk_loc).query))
            captured_state = tk_params.get("state")
            ok_tk = (
                st_tk == 303
                and tk_loc.startswith("https://www.tiktok.com/v2/auth/authorize/")
                and tk_params.get("client_key") == "tk-app-key"
                and "client_id" not in tk_params
                and tk_params.get("code_challenge_method") == "S256"
                and bool(captured_state)
            )
            self.report.check(
                ok_tk,
                battery,
                "TikTok redirect uses client_key and PKCE S256",
                "303 to TikTok authorize with client_key, S256, state",
                f"status={st_tk}, keys={sorted(tk_params.keys())}",
                st_tk,
            )

        # 3. Missing state on callback rejected.
        no_state = self.http.request("GET", f"/realms/{tmp_realm}/broker/{tk_alias}/endpoint?code=sample-code")
        no_cookie = not any(k.lower() == "set-cookie" and "hekatekey_session=" in v for k, v in no_state.headers)
        self.report.check(no_state.status in (400, 401, 403) and no_cookie, battery, "callback rejects missing state", "4xx without session cookie", self._response_summary(no_state), no_state.status)

        # 4. Tampered state on callback rejected.
        bad_state = self.http.request("GET", f"/realms/{tmp_realm}/broker/{tk_alias}/endpoint?code=sample-code&state=invalid-state-value")
        no_cookie2 = not any(k.lower() == "set-cookie" and "hekatekey_session=" in v for k, v in bad_state.headers)
        self.report.check(bad_state.status in (400, 401, 403) and no_cookie2, battery, "callback rejects invalid state", "4xx without session cookie", self._response_summary(bad_state), bad_state.status)

        # 5. Cross-realm callback isolation using real state minted in temp realm.
        if captured_state:
            cross_cb = self.http.request(
                "GET",
                f"/realms/{self.realm}/broker/{tk_alias}/endpoint?" + urllib.parse.urlencode({"code": "sample-code", "state": captured_state}),
            )
            no_cookie3 = not any(k.lower() == "set-cookie" and "hekatekey_session=" in v for k, v in cross_cb.headers)
            self.report.check(cross_cb.status in (400, 401, 403, 404) and no_cookie3, battery, "callback enforces cross-realm isolation", "4xx without session cookie", self._response_summary(cross_cb), cross_cb.status)
        else:
            self.report.warned(battery, "callback enforces cross-realm isolation", "real state from TikTok redirect", "state unavailable")

        # 6. Path traversal and invalid alias rejected.
        trav = self.http.request("GET", f"/realms/{tmp_realm}/broker/..%2f..%2fmaster/endpoint?code=a&state=b")
        bad_alias = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/identity-provider/instances",
            json_body={
                "alias": "../invalid",
                "providerId": "slack",
                "enabled": True,
                "config": {"clientId": "c", "clientSecret": "s"},
            },
            headers=self.admin_headers(),
        )
        self.report.check(
            trav.status in (400, 403, 404) and bad_alias.status in (400, 403, 422),
            battery,
            "reject invalid alias and path traversal",
            "4xx on traversal endpoint and invalid alias registration",
            f"endpoint={trav.status}, register={bad_alias.status}",
            bad_alias.status,
        )

        # 7. Private discoveryUrl / issuer SSRF blocked at registration.
        ssrf_disc = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/identity-provider/instances",
            json_body={
                "alias": "ssrf-govbr",
                "providerId": "govbr",
                "enabled": True,
                "config": {
                    "issuer": "https://169.254.169.254/latest/meta-data/",
                    "discover": "true",
                    "clientId": "c",
                    "clientSecret": "s",
                },
            },
            headers=self.admin_headers(),
        )
        self.report.check(ssrf_disc.status == 400, battery, "reject private discovery issuer on preset", "HTTP 400", self._response_summary(ssrf_disc), ssrf_disc.status)

        # 8. Non-HTTPS / private authorizationUrl & tokenUrl rejected before redirect/fetch.
        ssrf_http = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/identity-provider/instances",
            json_body={
                "alias": "ssrf-http",
                "providerId": "oidc",
                "enabled": True,
                "config": {
                    "issuer": "https://idp.example.test",
                    "authorizationUrl": "http://169.254.169.254/authorize",
                    "tokenUrl": "http://127.0.0.1:9001/token",
                    "jwksUrl": "https://idp.example.test/jwks",
                    "clientId": "c",
                    "clientSecret": "s",
                },
            },
            headers=self.admin_headers(),
        )
        ssrf_https = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/identity-provider/instances",
            json_body={
                "alias": "ssrf-https",
                "providerId": "oidc",
                "enabled": True,
                "config": {
                    "issuer": "https://169.254.169.254",
                    "authorizationUrl": "https://169.254.169.254/authorize",
                    "tokenUrl": "https://169.254.169.254/token",
                    "jwksUrl": "https://169.254.169.254/jwks",
                    "clientId": "c",
                    "clientSecret": "s",
                },
            },
            headers=self.admin_headers(),
        )
        https_safe = ssrf_https.status == 400
        if ssrf_https.status == 201:
            # Verify runtime SSRF check refuses redirect/connection before hitting metadata IP.
            b_ssrf = Browser(self.args.timeout, self.args.insecure)
            st_r, hdr_r, _, _ = b_ssrf.fetch("GET", self.args.base_url + f"/realms/{tmp_realm}/broker/ssrf-https/login")
            loc_r = hdr_r.get("location") or ""
            https_safe = st_r in (400, 403) and "169.254.169.254" not in loc_r
        self.report.check(
            ssrf_http.status == 400 and https_safe,
            battery,
            "block private authorizationUrl and tokenUrl destinations",
            "HTTP 400 at registration or login start without redirect to metadata IP",
            f"http={ssrf_http.status}, https_reg={ssrf_https.status}, https_safe={https_safe}",
            ssrf_http.status,
        )

    def realm_switches_orgs_and_mappers(self):
        battery = "realm-switches"
        realm_info = self._create_temp_realm("probe-switches")
        if not realm_info:
            self.report.warned(battery, "realm switches fixture", "temporary realm", "skipped without admin access")
            return
        tmp_realm, tmp_org_id = realm_info
        tmp_pass = secrets.token_urlsafe(20) + "Aa1!"
        tmp_secret = secrets.token_urlsafe(32)
        if not self._create_realm_user(tmp_realm, "alice", "alice@switches.example.test", tmp_pass):
            self.report.warned(battery, "realm switches user fixture", "realm user", "could not create user")
            return
        if not self._create_realm_client(tmp_realm, "switches-client", tmp_secret):
            self.report.warned(battery, "realm switches client fixture", "realm client", "could not create client")
            return

        # 1. registrationAllowed=false blocks prompt=create self-registration.
        self.http.request("PUT", f"/admin/realms/{tmp_realm}", json_body={"registrationAllowed": False}, headers=self.admin_headers())
        challenge = b64url(hashlib.sha256(secrets.token_bytes(32)).digest())
        reg_resp = self.http.request(
            "GET",
            f"/realms/{tmp_realm}/protocol/openid-connect/auth?" + urllib.parse.urlencode({
                "client_id": "switches-client",
                "redirect_uri": self.args.redirect_uri,
                "response_type": "code",
                "scope": "openid",
                "prompt": "create",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }),
        )
        self.report.check(
            reg_resp.status == 400 and "code=" not in (reg_resp.header("Location") or ""),
            battery,
            "registrationAllowed=false blocks prompt=create",
            "HTTP 400 without registration form or code",
            self._response_summary(reg_resp),
            reg_resp.status,
        )

        # 2. resetPasswordAllowed=false hides forgot link and blocks forgot-password API.
        rp_set = self.http.request("PUT", f"/admin/realms/{tmp_realm}", json_body={"resetPasswordAllowed": False}, headers=self.admin_headers())
        rp_we = rp_set.header("Hekatekey-Without-Effect")
        login_page = self.http.request(
            "GET",
            f"/realms/{tmp_realm}/protocol/openid-connect/auth?" + urllib.parse.urlencode({
                "client_id": "switches-client",
                "redirect_uri": self.args.redirect_uri,
                "response_type": "code",
                "scope": "openid",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }),
        )
        forgot_api = self.http.request(
            "POST",
            "/auth/password/forgot",
            json_body={"email": "alice@switches.example.test", "organizationId": tmp_org_id},
        )
        self.report.check(
            rp_set.status in (200, 204)
            and rp_we is None
            and "#forgot-password" not in login_page.text()
            and 'id="forgot-password"' not in login_page.text()
            and forgot_api.status == 403,
            battery,
            "resetPasswordAllowed=false hides link and blocks reset API",
            "no Without-Effect header, forgot link hidden, API returns 403",
            f"set={rp_set.status}, we={rp_we}, api={forgot_api.status}",
            forgot_api.status,
        )

        # 3. editUsernameAllowed=false prevents self-service username modification.
        self.http.request("PUT", f"/admin/realms/{tmp_realm}", json_body={"editUsernameAllowed": False}, headers=self.admin_headers())
        try:
            u_flow = self._realm_code_flow(tmp_realm, "switches-client", tmp_secret, "alice", tmp_pass)
            u_tok = u_flow["tokens"]["access_token"]
            edit_resp = self.http.request(
                "POST",
                f"/realms/{tmp_realm}/account",
                json_body={"username": "alice-renamed", "email": "alice@switches.example.test", "firstName": "Alice", "lastName": "Test"},
                headers=self.http.bearer(u_tok),
            )
            self.report.check(
                edit_resp.status == 400 and "read-only" in edit_resp.text(),
                battery,
                "editUsernameAllowed=false rejects username change",
                "HTTP 400 error-user-attribute-read-only",
                self._response_summary(edit_resp),
                edit_resp.status,
            )
        except Exception as exc:
            self.report.failed(battery, "editUsernameAllowed=false rejects username change", "account token flow", str(exc))

        # 4. Malformed organization domain pattern rejected.
        bad_org = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/organizations",
            json_body={"name": "InvalidDomainOrg", "domains": [{"name": "*.*.bad.test", "verified": True}]},
            headers=self.admin_headers(),
        )
        self.report.check(bad_org.status == 400, battery, "reject malformed organization domain pattern", "HTTP 400", self._response_summary(bad_org), bad_org.status)

        # Create IdP and organizations (one unverified, one verified) for routing + isolation + mapper cleanup checks.
        idp_body = {
            "alias": "corp-idp",
            "providerId": "oidc",
            "enabled": True,
            "config": {
                "issuer": "https://corp-idp.example.test",
                "authorizationUrl": "https://corp-idp.example.test/authorize",
                "tokenUrl": "https://corp-idp.example.test/token",
                "jwksUrl": "https://corp-idp.example.test/jwks",
                "clientId": "corp-client",
                "clientSecret": "corp-secret-val",
            },
        }
        self.http.request("POST", f"/admin/realms/{tmp_realm}/identity-provider/instances", json_body=idp_body, headers=self.admin_headers())

        unverified_org = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/organizations",
            json_body={"name": "UnverifiedOrg", "enabled": True, "domains": [{"name": "unverified.probe.test", "verified": False}]},
            headers=self.admin_headers(),
        )
        verified_org = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/organizations",
            json_body={"name": "VerifiedOrg", "enabled": True, "domains": [{"name": "verified.probe.test", "verified": True}]},
            headers=self.admin_headers(),
        )
        unv_id = unverified_org.json().get("id") if unverified_org.status == 201 else None
        ver_id = verified_org.json().get("id") if verified_org.status == 201 else None

        # 5. Cross-realm organization isolation.
        if ver_id:
            cross_org = self.http.request("GET", f"/admin/realms/{self.realm}/organizations/{ver_id}", headers=self.admin_headers())
            self.report.check(cross_org.status in (403, 404), battery, "organizations are isolated across realms", "HTTP 404 from another realm", self._response_summary(cross_org), cross_org.status)
        else:
            self.report.failed(battery, "organizations are isolated across realms", "created organization", self._response_summary(verified_org), verified_org.status)

        if unv_id and ver_id:
            for oid in (unv_id, ver_id):
                self.http.request(
                    "POST",
                    f"/admin/realms/{tmp_realm}/organizations/{oid}/identity-providers",
                    json_body={"alias": "corp-idp"},
                    headers=self.admin_headers(),
                )
            b_org = Browser(self.args.timeout, self.args.insecure)
            auth_u = self.args.base_url + f"/realms/{tmp_realm}/protocol/openid-connect/auth?" + urllib.parse.urlencode({
                "client_id": "switches-client",
                "redirect_uri": self.args.redirect_uri,
                "response_type": "code",
                "scope": "openid",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            })
            st_l, hdr_l, body_l, cur_l = b_org.fetch("GET", auth_u)
            if 300 <= st_l < 400 and hdr_l.get("location"):
                st_l, hdr_l, body_l, cur_l = b_org.fetch("GET", urllib.parse.urljoin(cur_l, hdr_l.get("location")))
            p_org = _Forms()
            p_org.feed(body_l)
            hidden = {k: v for f in p_org.forms for k, v in f["fields"]}
            action_url = self.args.base_url + f"/realms/{tmp_realm}/login"

            # 6. Unverified domain must NOT route identity-first.
            st_unv, hdr_unv, _, _ = b_org.fetch(
                "POST",
                action_url,
                fields=[
                    ("interaction", hidden.get("interaction", "")),
                    ("csrf", hidden.get("csrf", "")),
                    ("email", "carol@unverified.probe.test"),
                    ("discover", "1"),
                ],
            )
            loc_unv = hdr_unv.get("location") or ""
            self.report.check(
                "/broker/" not in loc_unv and (st_unv == 200 or (st_unv == 303 and "/login" in loc_unv)),
                battery,
                "unverified organization domain does not trigger identity-first routing",
                "stays on local login without redirecting to broker",
                f"status={st_unv}, location={loc_unv}",
                st_unv,
            )

            # 7. Verified domain routes identity-first to linked IdP with login_hint.
            st_ver, hdr_ver, _, _ = b_org.fetch(
                "POST",
                action_url,
                fields=[
                    ("interaction", hidden.get("interaction", "")),
                    ("csrf", hidden.get("csrf", "")),
                    ("email", "alice@verified.probe.test"),
                    ("discover", "1"),
                ],
            )
            loc_ver = hdr_ver.get("location") or ""
            self.report.check(
                st_ver == 303 and "/broker/corp-idp/login" in loc_ver and "login_hint=alice%40verified.probe.test" in loc_ver,
                battery,
                "verified organization domain routes identity-first safely",
                "303 -> /broker/corp-idp/login with login_hint",
                f"status={st_ver}, location={loc_ver}",
                st_ver,
            )

        # 8. Deleting IdP purges its mappers.
        m_add = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/identity-provider/instances/corp-idp/mappers",
            json_body={
                "name": "tag-mapper",
                "identityProviderAlias": "corp-idp",
                "identityProviderMapper": "hardcoded-attribute-idp-mapper",
                "config": {"attribute": "tier", "attribute.value": "gold", "syncMode": "INHERIT"},
            },
            headers=self.admin_headers(),
        )
        m_del = self.http.request("DELETE", f"/admin/realms/{tmp_realm}/identity-provider/instances/corp-idp", headers=self.admin_headers())
        m_recreate = self.http.request("POST", f"/admin/realms/{tmp_realm}/identity-provider/instances", json_body=idp_body, headers=self.admin_headers())
        m_after = self.http.request("GET", f"/admin/realms/{tmp_realm}/identity-provider/instances/corp-idp/mappers", headers=self.admin_headers())
        m_list = m_after.json() if m_after.status == 200 else None
        self.report.check(
            m_add.status == 201 and m_del.status == 204 and m_recreate.status == 201 and m_list == [],
            battery,
            "deleting IdP purges attached mappers",
            "recreated IdP has zero stale mappers",
            f"add={m_add.status}, del={m_del.status}, recreate={m_recreate.status}, remaining={m_list}",
            m_after.status,
        )

        # 9. Oversized user and group attribute values rejected cleanly without 5xx.
        oversized = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/users",
            json_body={
                "username": "huge-attr-user",
                "email": "huge@switches.example.test",
                "enabled": True,
                "attributes": {"bio": ["x" * 100000]},
            },
            headers=self.admin_headers(),
        )
        self.report.check(
            oversized.status in (400, 413, 422),
            battery,
            "oversized user attribute rejected",
            "HTTP 400/413/422 without server error",
            self._response_summary(oversized),
            oversized.status,
        )
        oversized_group = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/groups",
            json_body={
                "name": "huge-attr-group",
                "attributes": {"bio": ["x" * 100000]},
            },
            headers=self.admin_headers(),
        )
        self.report.check(
            oversized_group.status in (400, 413, 422),
            battery,
            "oversized group attribute rejected",
            "HTTP 400/413/422 without server error",
            self._response_summary(oversized_group),
            oversized_group.status,
        )

        # 10. Reserved saml.persistent.name.id.for.<unconfigured> attribute rejected on users and groups.
        reserved_user = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/users",
            json_body={
                "username": "reserved-attr-user",
                "email": "reserved@switches.example.test",
                "enabled": True,
                "attributes": {"saml.persistent.name.id.for.https://unconfigured.example.invalid": ["G-1"]},
            },
            headers=self.admin_headers(),
        )
        alice_list = self.http.request(
            "GET",
            f"/admin/realms/{tmp_realm}/users?username=alice&exact=true",
            headers=self.admin_headers(),
        )
        alice_id = alice_list.json()[0]["id"] if alice_list.status == 200 and alice_list.json() else None
        reserved_put = (
            self.http.request(
                "PUT",
                f"/admin/realms/{tmp_realm}/users/{alice_id}",
                json_body={"attributes": {"saml.persistent.name.id.for.https://unconfigured.example.invalid": ["G-2"]}},
                headers=self.admin_headers(),
            )
            if alice_id
            else Response(0, [], b"", "alice lookup failed")
        )
        reserved_group = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/groups",
            json_body={
                "name": "reserved-attr-group",
                "attributes": {"saml.persistent.name.id.for.https://unconfigured.example.invalid": ["G-3"]},
            },
            headers=self.admin_headers(),
        )
        self.report.check(
            reserved_user.status == 400 and reserved_put.status == 400 and reserved_group.status == 400,
            battery,
            "reserved SAML persistent NameID attribute rejected for unconfigured SPs and groups",
            "HTTP 400 on POST user, PUT user, and POST group",
            f"post_user={reserved_user.status}, put_user={reserved_put.status}, post_group={reserved_group.status}",
            reserved_put.status,
        )

    def saml_hardening(self):
        battery = "saml-hardening"
        realm_info = self._create_temp_realm("probe-saml")
        if not realm_info:
            self.report.warned(battery, "SAML hardening fixture", "temporary realm", "skipped without admin access")
            return
        tmp_realm, _ = realm_info

        # 1. Invalid signingCertificate PEM rejected at SAML IdP registration.
        bad_pem = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/identity-provider/instances",
            json_body={
                "alias": "bad-cert-saml",
                "providerId": "saml",
                "enabled": True,
                "config": {
                    "idpEntityId": "https://idp.example.test/entity",
                    "singleSignOnServiceUrl": "https://idp.example.test/sso",
                    "signingCertificate": "NOT-A-VALID-PEM-CERT",
                },
            },
            headers=self.admin_headers(),
        )
        self.report.check(bad_pem.status == 400, battery, "reject invalid PEM signingCertificate", "HTTP 400", self._response_summary(bad_pem), bad_pem.status)

        # 2. Unsigned SAML assertion rejected by ACS when wantAssertionsSigned=true.
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID

            sp_key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sp-probe.example.test")])
            now = dt.datetime.now(dt.timezone.utc)
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(subject)
                .public_key(sp_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=5))
                .not_valid_after(now + dt.timedelta(hours=2))
                .sign(sp_key, hashes.SHA256())
            )
            cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
            cert_body = "".join(line for line in cert_pem.splitlines() if not line.startswith("-----"))
        except Exception as exc:
            self.report.warned(battery, "SAML crypto fixture", "ECDSA test certificate", str(exc))
            return

        strict_idp = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/identity-provider/instances",
            json_body={
                "alias": "strict-saml",
                "providerId": "saml",
                "enabled": True,
                "config": {
                    "idpEntityId": "https://strict-idp.example.test/entity",
                    "singleSignOnServiceUrl": "https://strict-idp.example.test/sso",
                    "signingCertificate": cert_pem,
                    "wantAssertionsSigned": "true",
                    "validateSignature": "true",
                },
            },
            headers=self.admin_headers(),
        )
        if strict_idp.status == 201:
            unsigned_xml = (
                '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0" '
                'IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://strict-idp.example.test/entity</saml:Issuer>'
                '<saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">'
                '<saml:Issuer>https://strict-idp.example.test/entity</saml:Issuer>'
                '<saml:Subject><saml:NameID>user@example.test</saml:NameID></saml:Subject>'
                "</saml:Assertion></samlp:Response>"
            )
            acs_resp = self.http.request(
                "POST",
                f"/saml/{tmp_realm}/strict-saml/acs",
                form={"SAMLResponse": base64.b64encode(unsigned_xml.encode()).decode()},
            )
            self.report.check(acs_resp.status in (400, 401, 403), battery, "ACS rejects unsigned SAML assertion", "HTTP 400/401/403", self._response_summary(acs_resp), acs_resp.status)
        else:
            self.report.warned(battery, "ACS rejects unsigned SAML assertion", "strict SAML IdP fixture", self._response_summary(strict_idp), strict_idp.status)

        # 3. SAML IdP metadata descriptor returns valid XML with X509Certificate.
        meta_resp = self.http.request("GET", f"/realms/{tmp_realm}/protocol/saml/descriptor")
        meta_ok = False
        if meta_resp.status == 200:
            try:
                root = ET.fromstring(meta_resp.body)
                meta_ok = "EntityDescriptor" in root.tag and b"X509Certificate" in meta_resp.body
            except ET.ParseError:
                meta_ok = False
        self.report.check(meta_ok, battery, "SAML descriptor returns valid XML with X509Certificate", "HTTP 200 valid EntityDescriptor", f"HTTP {meta_resp.status}; bytes={len(meta_resp.body)}", meta_resp.status)

        # 4. SAML attribute mappers safely XML-escape special characters in user attributes.
        tmp_pass = secrets.token_urlsafe(20) + "Aa1!"
        special_dept = "R&D <Core> \"Ops\" '1'"
        special_last = "O'Malley & <Co>"
        if not self._create_realm_user(
            tmp_realm,
            "clara",
            "clara@saml.example.test",
            tmp_pass,
            extra={
                "firstName": "Clara",
                "lastName": special_last,
                "attributes": {"department": [special_dept]},
            },
        ):
            self.report.warned(battery, "SAML XML escaping user fixture", "user with XML characters", "could not create user")
            return
        sp_entity = f"https://sp-{secrets.token_hex(4)}.example.test"
        sp_acs = f"{sp_entity}/acs"
        sp_res = self.http.request(
            "POST",
            f"/admin/realms/{tmp_realm}/clients",
            json_body={
                "clientId": sp_entity,
                "protocol": "saml",
                "enabled": True,
                "attributes": {
                    "saml.signing.certificate": cert_body,
                    "saml_assertion_consumer_url_post": sp_acs,
                    "saml.assertion.signature": "true",
                    "saml_name_id_format": "email",
                },
                "protocolMappers": [
                    {
                        "name": "attr-dept",
                        "protocol": "saml",
                        "protocolMapper": "saml-user-attribute-mapper",
                        "config": {
                            "user.attribute": "department",
                            "attribute.name": "department",
                            "attribute.nameformat": "Basic",
                        },
                    },
                    {
                        "name": "prop-last",
                        "protocol": "saml",
                        "protocolMapper": "saml-user-property-mapper",
                        "config": {
                            "user.attribute": "lastName",
                            "attribute.name": "sn",
                            "attribute.nameformat": "Basic",
                        },
                    },
                ],
            },
            headers=self.admin_headers(),
        )
        if sp_res.status != 201:
            self.report.warned(battery, "SAML XML escaping SP fixture", "SAML SP client", self._response_summary(sp_res), sp_res.status)
            return
        try:
            dest = f"{self.args.base_url}/realms/{tmp_realm}/protocol/saml"
            issue_instant = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            authn_xml = (
                f'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
                f'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
                f'ID="_req_{secrets.token_hex(8)}" Version="2.0" IssueInstant="{issue_instant}" '
                f'Destination="{dest}" AssertionConsumerServiceURL="{sp_acs}" '
                f'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
                f"<saml:Issuer>{sp_entity}</saml:Issuer>"
                f'<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>'
                f"</samlp:AuthnRequest>"
            )
            comp = zlib.compressobj(level=9, wbits=-15)
            deflated = comp.compress(authn_xml.encode("utf-8")) + comp.flush()
            sig_alg = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
            query_to_sign = (
                "SAMLRequest=" + urllib.parse.quote(base64.b64encode(deflated).decode(), safe="")
                + "&RelayState=xml-escape-check"
                + "&SigAlg=" + urllib.parse.quote(sig_alg, safe="")
            )
            from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

            der_sig = sp_key.sign(query_to_sign.encode("ascii"), ec.ECDSA(hashes.SHA256()))
            r_val, s_val = asym_utils.decode_dss_signature(der_sig)
            sig = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
            full_url = f"{dest}?{query_to_sign}&Signature=" + urllib.parse.quote(base64.b64encode(sig).decode(), safe="")
            b_saml = Browser(self.args.timeout, self.args.insecure)
            st_s, hdr_s, body_s, url_s = b_saml.fetch("GET", full_url)
            for _ in range(10):
                if 300 <= st_s < 400 and hdr_s.get("location"):
                    st_s, hdr_s, body_s, url_s = b_saml.fetch("GET", urllib.parse.urljoin(url_s, hdr_s.get("location")))
                    continue
                p_s = _Forms()
                p_s.feed(body_s)
                if any("SAMLResponse" in f["names"] for f in p_s.forms):
                    break
                l_form = next((f for f in p_s.forms if "password" in f["names"]), None)
                if l_form is None:
                    break
                fields = [pair for pair in l_form["fields"] if pair[0] not in ("username", "email", "password")]
                user_field = "username" if "username" in l_form["names"] else "email"
                fields.extend([(user_field, "clara@saml.example.test"), ("password", tmp_pass)])
                st_s, hdr_s, body_s, url_s = b_saml.fetch("POST", urllib.parse.urljoin(url_s, l_form["action"] or url_s), fields)
            p_final = _Forms()
            p_final.feed(body_s)
            saml_b64 = next((v for f in p_final.forms for k, v in f["fields"] if k == "SAMLResponse"), None)
            if not saml_b64:
                self.report.failed(battery, "SAML attribute XML escaping", "signed SAMLResponse with escaped attributes", f"no SAMLResponse form (HTTP {st_s})")
            else:
                raw_xml = base64.b64decode(saml_b64).decode("utf-8")
                parsed = ET.fromstring(raw_xml)
                values = [elem.text for elem in parsed.iter() if elem.tag.endswith("AttributeValue")]
                escaped_in_raw = "<Core>" not in raw_xml and "<Co>" not in raw_xml
                values_preserved = special_dept in values and special_last in values
                self.report.check(
                    escaped_in_raw and values_preserved,
                    battery,
                    "SAML attribute XML escaping",
                    "valid XML with escaped special characters preserved on parse",
                    f"escaped_in_raw={escaped_in_raw}, values_preserved={values_preserved}",
                    st_s,
                )
        except Exception as exc:
            self.report.failed(battery, "SAML attribute XML escaping", "valid escaped SAMLResponse XML", str(exc))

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
        if self.original_global_settings and self.native_cookie:
            self.http.request("PUT", "/admin/settings", json_body=self.original_global_settings, headers=self.native_headers())
            self.original_global_settings = None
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
            self.pqc_only_strict()
            self.step_up_authentication()
            self.rp_initiated_logout_post()
            self.broker_social_presets()
            self.realm_switches_orgs_and_mappers()
            self.saml_hardening()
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
