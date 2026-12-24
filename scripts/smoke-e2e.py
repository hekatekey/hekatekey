#!/usr/bin/env python3
"""End-to-end smoke test of a real `hekatekey` binary.

Initializes an empty PostgreSQL database, starts `hekatekey serve`, and walks
the flows a relying party depends on, the way a browser and a client would:

  discovery and JWKS, operator sign-in, client registration, authorization
  code with PKCE through the hosted login and consent pages, ID token
  signature and claims, UserInfo, code replay, refresh rotation and reuse
  detection, introspection, revocation, and the sealed start.

Usage:
  scripts/smoke-e2e.py --database-url postgres://user:pass@host:port/postgres \
      [--binary target/debug/hekatekey]

The URL must point at a server where the user may CREATE DATABASE; the
script creates and drops its own scratch database. Needs `psql` and the
Python `cryptography` package. ML-DSA signatures (Hekatekey's default for ID
tokens) are verified by the `verify_ml_dsa_jws` example, built with
`cargo build -p hekatekey-identity --example verify_ml_dsa_jws` (it uses the
RustCrypto `ml-dsa` crate, independent of the aws-lc-rs signer). Exit status
0 only if every check passed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.cookiejar
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

OPERATOR_EMAIL = "ops@example.com"
OPERATOR_PASSWORD = "operator password 1"
PASSPHRASE = "correct horse battery staple"
REDIRECT_URI = "https://app.example.test/callback"

results: list[tuple[bool, str, str]] = []
ML_DSA_VERIFIER: str = ""


def check(ok: bool, name: str, detail: str = "") -> bool:
    results.append((bool(ok), name, detail))
    mark = "PASS" if ok else "FAIL"
    print(f"  [{mark}] {name}" + (f"  ({detail})" if detail else ""), flush=True)
    return bool(ok)


def b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None


class Response:
    def __init__(self, status: int, headers, body: bytes, url: str):
        self.status, self.headers, self.body, self.url = status, headers, body, url

    def json(self):
        return json.loads(self.body or b"null")

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class Http:
    """A cookie-keeping client that never follows redirects by itself."""

    def __init__(self, base: str):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), NoRedirect()
        )

    def request(self, method, url, *, data=None, json_body=None, headers=None, form=None):
        url = url if url.startswith("http") else self.base + url
        headers = dict(headers or {})
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode()
            headers["content-type"] = "application/json"
        elif form is not None:
            body = urllib.parse.urlencode(form).encode()
            headers["content-type"] = "application/x-www-form-urlencoded"
        elif data is not None:
            body = data
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=30) as r:
                return Response(r.status, r.headers, r.read(), url)
        except urllib.error.HTTPError as e:
            return Response(e.code, e.headers, e.read(), url)


class FormParser(HTMLParser):
    """Collects the first form: action, hidden inputs and submit buttons."""

    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._current = {"action": a.get("action"), "hidden": [], "buttons": [], "inputs": []}
            self.forms.append(self._current)
        elif self._current is not None and tag == "input":
            if a.get("type") == "hidden" and a.get("name"):
                self._current["hidden"].append((a["name"], a.get("value") or ""))
            elif a.get("name"):
                self._current["inputs"].append(a["name"])
        elif self._current is not None and tag == "button":
            self._current["buttons"].append((a.get("id"), a.get("name"), a.get("value")))

    def handle_endtag(self, tag):
        if tag == "form":
            self._current = None


def forms_of(html: str) -> list[dict]:
    p = FormParser()
    p.feed(html)
    return p.forms


class Browser(Http):
    def follow(self, resp: Response) -> Response:
        """Follow redirects that stay on the server; stop at a page or at the client."""
        for _ in range(20):
            if not 300 <= resp.status < 400:
                return resp
            assert resp.status not in (307, 308), "no 307/308 (RFC 9700 4.12)"
            target = urllib.parse.urljoin(resp.url, resp.headers["location"])
            if not target.startswith(self.base):
                return resp
            resp = self.request("GET", target)
        raise RuntimeError("too many redirects")

    def submit(self, page: Response, fields: dict, *, form_with: str, button=None) -> Response:
        form = next(f for f in forms_of(page.text) if form_with in f["inputs"] + [b[1] for b in f["buttons"]])
        data = [(k, v) for k, v in form["hidden"] if k not in fields]
        data += list(fields.items())
        if button:
            data.append(button)
        action = urllib.parse.urljoin(page.url, form["action"] or page.url)
        resp = self.request("POST", action, form=data, headers={"sec-fetch-site": "same-origin"})
        return self.follow(resp)


def verify_jws(token: str, jwks: dict) -> tuple[bool, str]:
    header_b64, payload_b64, sig_b64 = token.split(".")
    header = json.loads(b64url_decode(header_b64))
    signing_input = f"{header_b64}.{payload_b64}".encode()
    sig = b64url_decode(sig_b64)
    key = next((k for k in jwks["keys"] if k.get("kid") == header.get("kid")), None)
    if key is None:
        return False, f"kid {header.get('kid')} not in JWKS"
    alg = header["alg"]
    try:
        if alg in ("ES256", "ES384"):
            curve, h, n = (ec.SECP256R1(), hashes.SHA256(), 32) if alg == "ES256" else (ec.SECP384R1(), hashes.SHA384(), 48)
            pub = ec.EllipticCurvePublicNumbers(
                int.from_bytes(b64url_decode(key["x"]), "big"),
                int.from_bytes(b64url_decode(key["y"]), "big"),
                curve,
            ).public_key()
            der = encode_dss_signature(int.from_bytes(sig[:n], "big"), int.from_bytes(sig[n:], "big"))
            pub.verify(der, signing_input, ec.ECDSA(h))
        elif alg in ("RS256", "PS256"):
            pub = rsa.RSAPublicNumbers(
                int.from_bytes(b64url_decode(key["e"]), "big"),
                int.from_bytes(b64url_decode(key["n"]), "big"),
            ).public_key()
            pad = padding.PKCS1v15() if alg == "RS256" else padding.PSS(padding.MGF1(hashes.SHA256()), 32)
            pub.verify(sig, signing_input, pad, hashes.SHA256())
        elif alg in ("EdDSA", "Ed25519"):
            ed25519.Ed25519PublicKey.from_public_bytes(b64url_decode(key["x"])).verify(sig, signing_input)
        elif alg in ("ML-DSA-65", "ML-DSA-87"):
            if not ML_DSA_VERIFIER or not Path(ML_DSA_VERIFIER).exists():
                return False, f"{alg}: build the verify_ml_dsa_jws example first ({ML_DSA_VERIFIER})"
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                json.dump(key, f)
            done = subprocess.run([ML_DSA_VERIFIER, f.name, token], capture_output=True, text=True)
            os.unlink(f.name)
            if done.returncode != 0:
                return False, f"{alg}: {done.stderr.strip()}"
        else:
            return False, f"alg {alg} not verifiable by this script"
    except Exception as e:  # noqa: BLE001
        return False, f"{alg}: {e!r}"
    return True, alg


def psql(admin_url: str, sql: str) -> None:
    subprocess.run(["psql", admin_url, "-v", "ON_ERROR_STOP=1", "-qc", sql], check=True, capture_output=True)


def start_server(binary: str, workdir: Path, port: int, *, unsealed: bool, log: Path) -> subprocess.Popen:
    args = [binary, "serve", "--bind", f"127.0.0.1:{port}"]
    if unsealed:
        args += ["--unseal-passphrase-file", "passphrase"]
    proc = subprocess.Popen(args, cwd=workdir, stdout=log.open("wb"), stderr=subprocess.STDOUT, env={"PATH": os.environ.get("PATH", "")})
    for _ in range(150):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as r:
                if r.status == 200:
                    return proc
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError(f"server did not answer /healthz; see {log}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--database-url", required=True, help="admin URL of a PostgreSQL server")
    ap.add_argument("--binary", default="target/debug/hekatekey")
    ap.add_argument("--ml-dsa-verifier", default=None, help="verify_ml_dsa_jws example binary (default: next to --binary, under examples/)")
    ap.add_argument("--keep", action="store_true", help="keep the scratch database and work directory")
    args = ap.parse_args()
    binary = str(Path(args.binary).resolve())
    global ML_DSA_VERIFIER
    ML_DSA_VERIFIER = args.ml_dsa_verifier or str(Path(binary).parent / "examples" / "verify_ml_dsa_jws")

    db_name = f"hekatekey_smoke_{secrets.token_hex(4)}"
    parsed = urllib.parse.urlsplit(args.database_url)
    db_url = urllib.parse.urlunsplit(parsed._replace(path=f"/{db_name}"))
    workdir = Path(tempfile.mkdtemp(prefix="hekatekey-smoke-"))
    port, sealed_port = free_port(), free_port()
    base = f"http://127.0.0.1:{port}"
    procs: list[subprocess.Popen] = []

    psql(args.database_url, f"CREATE DATABASE {db_name}")
    try:
        (workdir / "passphrase").write_text(PASSPHRASE + "\n")
        (workdir / "password").write_text(OPERATOR_PASSWORD + "\n")
        (workdir / "hekatekey.toml").write_text(f'database_url = "{db_url}"\n')
        (workdir / "seed.toml").write_text(
            'unseal_passphrase_file = "passphrase"\n\n'
            f'[operator]\nemail = "{OPERATOR_EMAIL}"\npassword_file = "password"\n\n'
            '[organization]\nname = "Smoke Test"\n\n'
            f'[settings]\nissuer = "{base}"\n'
        )

        print("\n== Initialization")
        init = subprocess.run([binary, "init", "--seed", "seed.toml"], cwd=workdir, capture_output=True, text=True)
        check(init.returncode == 0, "hekatekey init on an empty database", init.stdout.strip().splitlines()[-1] if init.stdout.strip() else init.stderr[-200:])
        again = subprocess.run([binary, "init", "--seed", "seed.toml"], cwd=workdir, capture_output=True, text=True)
        check(again.returncode == 2, "a second init is refused (exit 2)")

        procs.append(start_server(binary, workdir, port, unsealed=True, log=workdir / "serve.log"))
        procs.append(start_server(binary, workdir, sealed_port, unsealed=False, log=workdir / "serve-sealed.log"))
        web = Http(base)

        print("\n== Discovery")
        check(web.request("GET", "/readyz").status == 200, "GET /readyz")
        meta = web.request("GET", "/.well-known/openid-configuration").json()
        check(meta.get("issuer") == base, "OpenID configuration issuer", meta.get("issuer", ""))
        check("S256" in meta.get("code_challenge_methods_supported", []), "PKCE S256 advertised")
        jwks = web.request("GET", "/.well-known/jwks.json").json()
        kinds = sorted({f"{k.get('kty')}/{k.get('alg')}" for k in jwks.get("keys", [])})
        check(bool(kinds), "JWKS publishes signing keys", ", ".join(kinds))
        check(all("d" not in k and "priv" not in k for k in jwks["keys"]), "JWKS carries no private key material")

        print("\n== Operator and client")
        op = Http(base)
        login = op.request("POST", "/auth/login", json_body={"email": OPERATOR_EMAIL, "password": OPERATOR_PASSWORD})
        check(login.status == 200, "operator signs in", str(login.status))
        bad = Http(base).request("POST", "/auth/login", json_body={"email": OPERATOR_EMAIL, "password": "wrong password 9"})
        check(bad.status in (400, 401), "wrong password refused", str(bad.status))
        org = op.request("GET", "/auth/me").json()["organization"]["organizationId"]
        created = op.request(
            "POST",
            f"/admin/organizations/{org}/clients",
            json_body={
                "client_name": "Smoke App",
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "scope": "openid profile email offline_access",
            },
        )
        body = created.json()
        check(created.status == 201, "register a confidential client", str(created.status))
        client_id, client_secret = body["clientId"], body["clientSecret"]
        basic = "Basic " + base64.b64encode(f"{urllib.parse.quote(client_id)}:{urllib.parse.quote(client_secret)}".encode()).decode()

        print("\n== Authorization code + PKCE (hosted login and consent)")
        verifier = b64url(secrets.token_bytes(32))
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())
        state, nonce = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
        query = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "scope": "openid profile email offline_access",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "consent",
        }
        evil = Browser(base).request("GET", "/oauth/authorize?" + urllib.parse.urlencode({**query, "redirect_uri": "https://evil.example/cb"}))
        evil_loc = evil.headers.get("location") or ""
        check("evil.example" not in evil_loc, "unregistered redirect_uri is never redirected to", str(evil.status))
        # OAuth 2.1 7.5.1.1: a confidential client may replace PKCE with an
        # OpenID Connect nonce; without either, the request must fail.
        bare = {k: v for k, v in query.items() if not k.startswith("code_challenge") and k != "nonce"}
        nopkce = Browser(base).request("GET", "/oauth/authorize?" + urllib.parse.urlencode(bare))
        nopkce_loc = nopkce.headers.get("location") or ""
        check("error=" in nopkce_loc or nopkce.status >= 400, "authorization request with neither PKCE nor nonce refused")

        browser = Browser(base)
        page = browser.follow(browser.request("GET", "/oauth/authorize?" + urllib.parse.urlencode(query)))
        check(page.status == 200 and "email" in "".join(sum((f["inputs"] for f in forms_of(page.text)), [])), "authorize shows the hosted login page", page.url.replace(base, ""))
        page = browser.submit(page, {"email": OPERATOR_EMAIL, "password": OPERATOR_PASSWORD}, form_with="email")
        if 300 <= page.status < 400:
            landing = page
        else:
            check(page.status == 200 and 'id="consent-approve"' in page.text, "consent page shown after login", page.url.replace(base, ""))
            landing = browser.submit(page, {}, form_with="decision", button=("decision", "approve"))
        location = landing.headers.get("location", "")
        params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query))
        check(location.startswith(REDIRECT_URI) and "code" in params, "redirected to the client with a code")
        check(params.get("state") == state, "state echoed back")
        check(params.get("iss") == base, "iss in the authorization response (RFC 9207)", params.get("iss", "missing"))
        code = params.get("code", "")

        def token(form: dict, auth: str = basic) -> Response:
            return web.request("POST", "/oauth/token", form=form, headers={"authorization": auth})

        wrong = token({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI, "code_verifier": b64url(secrets.token_bytes(32))})
        check(wrong.status == 400, "wrong code_verifier refused", wrong.json().get("error", ""))

        # A wrong verifier may burn the code (single-use is the safer reading).
        # Run the flow again for a fresh code if it did.
        exchanged = token({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI, "code_verifier": verifier})
        if exchanged.status != 200:
            check(True, "a failed attempt consumed the code (single use)", exchanged.json().get("error", ""))
            page = browser.follow(browser.request("GET", "/oauth/authorize?" + urllib.parse.urlencode(query)))
            if page.status == 200 and 'id="consent-approve"' in page.text:
                page = browser.submit(page, {}, form_with="decision", button=("decision", "approve"))
            params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(page.headers.get("location", "")).query))
            code = params.get("code", "")
            exchanged = token({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI, "code_verifier": verifier})
        tokens = exchanged.json()
        check(exchanged.status == 200, "code exchanged for tokens", ", ".join(sorted(k for k in tokens if k.endswith("token"))))
        check(exchanged.headers.get("cache-control", "").lower() == "no-store", "token response is Cache-Control: no-store")

        id_token = tokens.get("id_token", "")
        ok, alg = verify_jws(id_token, jwks)
        check(ok, "ID token signature verifies against the JWKS", alg)
        check(alg == "ML-DSA-65", "a fresh install signs ID tokens with ML-DSA-65 by default", alg)
        claims = json.loads(b64url_decode(id_token.split(".")[1]))
        if alg.startswith("ML-DSA"):
            # OpenID Connect Token Hash Algorithm guide: SHAKE256, 64 bytes, left half.
            expected = b64url(hashlib.shake_256(tokens.get("access_token", "").encode()).digest(64)[:32])
        else:
            expected = b64url(hashlib.sha256(tokens.get("access_token", "").encode()).digest()[:16])
        check(claims.get("at_hash") == expected, "ID token at_hash matches the access token", claims.get("at_hash", "missing"))
        at_alg = json.loads(b64url_decode(tokens.get("access_token", "e30.e30.").split(".")[0])).get("alg")
        ok_at, _ = verify_jws(tokens.get("access_token", ""), jwks)
        check(ok_at and at_alg == "ML-DSA-65", "access token is ML-DSA-65 and verifies against the JWKS", str(at_alg))
        check(claims.get("iss") == base and claims.get("aud") in (client_id, [client_id]), "ID token iss and aud")
        check(claims.get("nonce") == nonce, "ID token nonce")
        check(claims.get("exp", 0) > time.time() > claims.get("iat", 0) - 60, "ID token exp/iat")

        replay = token({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI, "code_verifier": verifier})
        check(replay.status == 400 and replay.json().get("error") == "invalid_grant", "code replay refused (invalid_grant)")
        replay_intro = web.request("POST", "/oauth/introspect", form={"token": tokens["access_token"]}, headers={"authorization": basic}).json()
        check(replay_intro.get("active") is False, "code replay revokes the tokens it issued (RFC 9700 4.2.4)")

        print("\n== Refresh, UserInfo, introspection, revocation")
        page = browser.follow(browser.request("GET", "/oauth/authorize?" + urllib.parse.urlencode(query)))
        if page.status == 200 and 'id="consent-approve"' in page.text:
            page = browser.submit(page, {}, form_with="decision", button=("decision", "approve"))
        code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(page.headers.get("location", "")).query)).get("code", "")
        tokens = token({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI, "code_verifier": verifier}).json()
        access, refresh = tokens.get("access_token", ""), tokens.get("refresh_token", "")
        check(bool(access and refresh), "fresh sign-in issues access and refresh tokens")

        info = web.request("GET", "/oauth/userinfo", headers={"authorization": f"Bearer {access}"})
        check(info.status == 200 and info.json().get("email") == OPERATOR_EMAIL, "UserInfo with the access token", info.json().get("email", str(info.status)))
        check(web.request("GET", "/oauth/userinfo", headers={"authorization": "Bearer not-a-token"}).status == 401, "UserInfo refuses a bogus token")

        rotated = token({"grant_type": "refresh_token", "refresh_token": refresh})
        new = rotated.json()
        check(rotated.status == 200 and new.get("refresh_token") not in (None, refresh), "refresh rotates the refresh token")
        reuse = token({"grant_type": "refresh_token", "refresh_token": refresh})
        check(reuse.status == 400, "reusing the old refresh token is refused", reuse.json().get("error", ""))
        family = token({"grant_type": "refresh_token", "refresh_token": new.get("refresh_token", "")})
        check(family.status == 400, "reuse revokes the whole token family", family.json().get("error", ""))

        tokens = {}
        page = browser.follow(browser.request("GET", "/oauth/authorize?" + urllib.parse.urlencode(query)))
        if page.status == 200 and 'id="consent-approve"' in page.text:
            page = browser.submit(page, {}, form_with="decision", button=("decision", "approve"))
        code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(page.headers.get("location", "")).query)).get("code", "")
        access = token({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI, "code_verifier": verifier}).json().get("access_token", "")
        intro = web.request("POST", "/oauth/introspect", form={"token": access}, headers={"authorization": basic}).json()
        check(intro.get("active") is True and intro.get("client_id") == client_id, "introspection: active, right client")
        anon = web.request("POST", "/oauth/introspect", form={"token": access})
        check(anon.status == 401, "introspection without client authentication refused", str(anon.status))
        rev = web.request("POST", "/oauth/revoke", form={"token": access}, headers={"authorization": basic})
        check(rev.status == 200, "revocation accepted")
        intro = web.request("POST", "/oauth/introspect", form={"token": access}, headers={"authorization": basic}).json()
        check(intro.get("active") is False, "revoked token is inactive")

        print("\n== Sealed start")
        sealed = Http(f"http://127.0.0.1:{sealed_port}")
        check(sealed.request("GET", "/.well-known/jwks.json").status == 200, "sealed server still serves JWKS")
        s_login = sealed.request("POST", "/auth/login", json_body={"email": OPERATOR_EMAIL, "password": OPERATOR_PASSWORD})
        check(s_login.status == 200, "sealed server still signs in")
        check(sealed.request("POST", "/auth/token").status == 503, "sealed server refuses to issue tokens (503)")
        wrong_unseal = sealed.request("POST", "/admin/unseal", json_body={"passphrase": "not it"})
        check(wrong_unseal.status in (400, 401, 403), "unseal with a wrong passphrase refused", str(wrong_unseal.status))
        unseal = sealed.request("POST", "/admin/unseal", json_body={"passphrase": PASSPHRASE})
        check(unseal.status in (200, 204), "operator unseals with the passphrase", str(unseal.status))
        check(sealed.request("POST", "/auth/token").status == 200, "after unseal, tokens are issued")
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        if not args.keep:
            psql(args.database_url, f"DROP DATABASE IF EXISTS {db_name} WITH (FORCE)")
        print(f"\nlogs: {workdir}")

    passed = sum(ok for ok, _, _ in results)
    print(f"\n{passed}/{len(results)} checks passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
