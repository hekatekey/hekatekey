#!/usr/bin/env python3
"""Upload the screenshots the OP plans ask for, so an unattended run ends.

A few OP test modules (oidcc-prompt-login, oidcc-max-age-1,
oidcc-ensure-registered-redirect-uri, ...) stop in WAITING until someone
uploads a screenshot of what the user saw: the second login page, or the
error page. The suite's run-test-plan.py gives up on them after four minutes
and the next module interrupts them.

This helper watches the running modules and, for every unfilled image
placeholder, captures the corresponding hekatekey page with headless Chrome
straight from the hekatekey on the host (a fresh browser, so it shows the
same page a user is shown in that situation, not the suite's own session)
and uploads it. The module then finishes with REVIEW, which is what a
certification submission needs a human to confirm; these automated
screenshots are for local runs only.

    conformance/review-uploader.py <oidcc-static.json> [--hekatekey https://hekatekey.test]
                                   [--alias-prefix hekatekey-fapi]

With --alias-prefix only the modules of configurations whose alias starts
with it are answered (several runs can share one suite). With --delay a
placeholder is answered only after it stayed unfilled that many seconds —
for modules that end either with a screenshot or with a callback, so the
callback wins when there is one.
"""
import argparse
import base64
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

SUITE = "https://localhost:8443"
CHROME = os.environ.get(
    "CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
)
# Modules whose screenshot is of the login page shown a second time; the
# RP-initiated logout modules want the page shown after the end-session
# request (see logout_url); every other placeholder is an error page.
LOGIN_PAGE_MODULES = {"oidcc-prompt-login", "oidcc-max-age-1"}
LOGOUT_PREFIX = "oidcc-rp-initiated-logout"

context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE


def api(path, data=None, content_type="application/json"):
    request = urllib.request.Request(SUITE + path, data=data)
    if data is not None:
        request.add_header("Content-Type", content_type)
    with urllib.request.urlopen(request, context=context, timeout=30) as response:
        body = response.read()
    return json.loads(body) if body else None


def screenshot(url):
    """Headless Chrome writes the screenshot and then may linger (its
    updater); wait for the file, then stop the process."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "page.png")
        chrome = subprocess.Popen(
            [
                CHROME,
                "--headless=new",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                "--hide-scrollbars",
                # The issuer, a name only docker-compose's network
                # resolves: hekatekey-tls's port on the host.
                "--host-resolver-rules=MAP hekatekey.test 127.0.0.1:9444",
                "--ignore-certificate-errors",
                f"--user-data-dir={tmp}/profile",
                "--window-size=900,1000",
                f"--screenshot={path}",
                url,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.time() + 60
            size = -1
            while time.time() < deadline:
                if os.path.exists(path) and os.path.getsize(path) == size and size > 0:
                    break
                size = os.path.getsize(path) if os.path.exists(path) else -1
                time.sleep(0.5)
            else:
                raise RuntimeError("Chrome took no screenshot")
        finally:
            chrome.kill()
            chrome.wait()
        with open(path, "rb") as f:
            return "data:image/png;base64," + base64.b64encode(f.read()).decode()


def logout_url(hekatekey, config, module):
    """The end-session request of `module`, sent by a browser without a
    session: the page it shows (the signed-out page, telling why the user
    is not sent back when the request could not be verified) is what the
    module asks a screenshot of."""
    suite = "https://localhost.emobix.co.uk:8443/test/a/{}".format(config["alias"])
    client = config["client"]["client_id"]
    registered = suite + "/post_logout_redirect"
    params = {
        "oidcc-rp-initiated-logout-bad-post-logout-redirect-uri": {
            "client_id": client,
            "post_logout_redirect_uri": suite + "/not_registered",
        },
        "oidcc-rp-initiated-logout-query-added-to-post-logout-redirect-uri": {
            "client_id": client,
            "post_logout_redirect_uri": registered + "?query_added=1",
        },
        "oidcc-rp-initiated-logout-no-id-token-hint": {"post_logout_redirect_uri": registered},
        "oidcc-rp-initiated-logout-modified-id-token-hint": {
            "id_token_hint": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.",
            "post_logout_redirect_uri": registered,
        },
        "oidcc-rp-initiated-logout-bad-id-token-hint": {
            "id_token_hint": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl",
            "post_logout_redirect_uri": registered,
        },
    }.get(module, {})
    return hekatekey + "/oauth/logout?" + urllib.parse.urlencode(params)


def page_url(hekatekey, config, module):
    if module.startswith(LOGOUT_PREFIX):
        return logout_url(hekatekey, config, module)
    client = config["client"]["client_id"]
    callback = "https://localhost.emobix.co.uk:8443/test/a/{}/callback".format(config["alias"])
    params = {
        "client_id": client,
        "response_type": "code",
        "scope": "openid",
        "nonce": "review",
        "state": "review",
        "redirect_uri": callback,
    }
    if module not in LOGIN_PAGE_MODULES:
        params["redirect_uri"] = "https://unregistered.example/callback"
    return hekatekey + "/oauth/authorize?" + urllib.parse.urlencode(params)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("config")
    parser.add_argument("--hekatekey", default="https://hekatekey.test")
    parser.add_argument("--alias-prefix", default=None)
    parser.add_argument("--delay", type=float, default=0)
    args = parser.parse_args()
    config = json.load(open(args.config))
    done = set()
    first_seen = {}
    while True:
        try:
            running = api("/api/runner/running") or []
        except Exception as e:  # the suite restarting, etc.
            print(f"review-uploader: {e}", file=sys.stderr)
            time.sleep(5)
            continue
        for test_id in running:
            if test_id in done:
                continue
            try:
                info = api(f"/api/info/{test_id}")
                if info.get("status") in ("FINISHED", "INTERRUPTED"):
                    done.add(test_id)
                    continue
                if info.get("status") != "WAITING":
                    continue
                if args.alias_prefix and not str(info.get("alias") or "").startswith(
                    args.alias_prefix
                ):
                    done.add(test_id)
                    continue
                images = api(f"/api/log/{test_id}/images") or []
                pending = [i for i in images if i.get("upload") and not i.get("img")]
                for placeholder in pending:
                    seen = first_seen.setdefault((test_id, placeholder["upload"]), time.time())
                    if time.time() - seen < args.delay:
                        continue
                    module = info.get("testName", "")
                    image = screenshot(page_url(args.hekatekey, config, module))
                    api(
                        f"/api/log/{test_id}/images/{placeholder['upload']}",
                        data=image.encode(),
                        content_type="text/plain",
                    )
                    print(f"review-uploader: {module} ({test_id}): uploaded", flush=True)
            except Exception as e:
                print(f"review-uploader: {test_id}: {e}", file=sys.stderr)
        time.sleep(3)


if __name__ == "__main__":
    main()
