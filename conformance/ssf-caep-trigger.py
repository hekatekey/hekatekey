#!/usr/bin/env python3
"""Trigger CAEP events for the conformance suite's CAEP interop test.

openid-ssf-transmitter-stream-caep-interop creates a stream, verifies it,
then waits up to 60 seconds for the transmitter to deliver every CAEP event
type in events_delivered ("please trigger these events on the transmitter
now"). This script is the person doing that: it watches the organization's
streams (as the platform operator set up by ssf-setup.sh), and once a stream
has been verified it signs the member account in twice, changes its password
from the second session (credential-change, and session-revoked for the
first session) and signs out (session-revoked) — once per stream.

Runs until interrupted. Usage: ssf-caep-trigger.py [--once]
"""

import http.cookiejar
import json
import pathlib
import secrets
import sys
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
WORK = HERE / ".cache" / "ssf"
BASE = "http://127.0.0.1:8081"


def client():
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
    )


def call(opener, method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(BASE + path, data=data, method=method)
    request.add_header("content-type", "application/json")
    with opener.open(request, timeout=30) as response:
        raw = response.read()
        return response.status, (json.loads(raw) if raw else None)


def login(email, password):
    opener = client()
    call(opener, "POST", "/auth/login", {"email": email, "password": password})
    return opener


def trigger(stream_id):
    password_file = WORK / "member-password.txt"
    password = password_file.read_text().strip()
    first = login("member@hekatekey-ssf.test", password)
    second = login("member@hekatekey-ssf.test", password)
    new_password = secrets.token_urlsafe(24)
    call(second, "POST", "/auth/password",
         {"currentPassword": password, "newPassword": new_password})
    password_file.write_text(new_password + "\n")
    call(second, "POST", "/auth/logout")
    del first
    print(f"triggered session-revoked and credential-change for stream {stream_id}", flush=True)


def main():
    operator_password = (WORK / "operator-password.txt").read_text().strip()
    operator = login("operator@hekatekey-ssf.test", operator_password)
    org = json.loads((WORK / "operator-me.json").read_text())["organization"]["organizationId"]
    done = set()
    while True:
        try:
            _, streams = call(operator, "GET", f"/admin/organizations/{org}/ssf/streams")
            for stream in streams:
                if stream["streamId"] in done or not stream.get("lastVerificationAt"):
                    continue
                if any(t.endswith("/session-revoked") for t in stream["eventsDelivered"]):
                    trigger(stream["streamId"])
                done.add(stream["streamId"])
        except Exception as e:  # keep watching; the next pass retries
            print(f"trigger pass failed: {e}", file=sys.stderr, flush=True)
        if "--once" in sys.argv:
            return
        time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
