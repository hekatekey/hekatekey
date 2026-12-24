#!/usr/bin/env python3
"""Automated CIBA approval for the FAPI-CIBA conformance plan.

The suite calls `automated_ciba_approval_url` (POST, with `auth_req_id` and
`action` = allow | deny) right after each backchannel authentication
request, in place of a person on a phone. This simulator is that person:
signed in as the conformance user, it decides the newest pending request in
the user's inbox (`GET /auth/approvals`, `POST /auth/approvals/{id}`) — the
same API a first-party app uses. The suite runs one module at a time, so the
newest pending request is the one it just made; `auth_req_id` never reaches
the user's side, by design.

    ciba-approver.py <hekatekey base URL> <email> <password-file> <port>

Test tooling only: it holds the conformance user's session.
"""

import http.server
import json
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE, EMAIL, PASSWORD_FILE, PORT = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
PASSWORD = pathlib.Path(PASSWORD_FILE).read_text().strip()
session = {"cookie": None}


def call(method, path, body=None):
    headers = {"content-type": "application/json", "sec-fetch-site": "same-origin"}
    if session["cookie"]:
        headers["cookie"] = session["cookie"]
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read()
            cookies = response.headers.get_all("set-cookie") or []
            return response.status, (json.loads(raw) if raw else None), cookies
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw), []
        except ValueError:
            return e.code, raw.decode(errors="replace"), []


def sign_in():
    session["cookie"] = None
    status, body, cookies = call("POST", "/auth/login", {"email": EMAIL, "password": PASSWORD})
    if status != 200:
        raise SystemExit(f"sign-in failed: {status} {body}")
    for cookie in cookies:
        if cookie.startswith("hekatekey_session="):
            session["cookie"] = cookie.split(";", 1)[0]
    if not session["cookie"]:
        raise SystemExit("no session cookie")


def decide(action):
    decision = "approve" if action == "allow" else "deny"
    for attempt in range(20):
        status, pending, _ = call("GET", "/auth/approvals")
        if status == 401:
            sign_in()
            continue
        if status == 200 and pending:
            newest = pending[0]
            status, outcome, _ = call("POST", f"/auth/approvals/{newest['id']}", {"decision": decision})
            return status, {"approval": newest["id"], "decision": decision, "outcome": outcome}
        time.sleep(0.25)
    return 404, {"error": "no pending request for the conformance user"}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        action = (query.get("action") or ["allow"])[0]
        status, body = decide(action)
        payload = json.dumps(body).encode()
        self.send_response(200 if status == 200 else 502)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
        sys.stderr.write(f"approver: {action} -> {status} {body}\n")

    do_GET = do_POST

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    sign_in()
    http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
