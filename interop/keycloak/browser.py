"""A scripted browser for the interop clients: keeps cookies, follows the
server's redirects, fills the first sign-in form it meets (Keycloak's
`username`/`password`, Hekatekey's `email`/`password`) and approves a consent
page, until the server redirects to the client's redirect URI.

Standard library only, so it runs in any venv.
"""

from __future__ import annotations

import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class _Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._form = {"action": a.get("action"), "fields": [], "names": set(), "buttons": []}
            self.forms.append(self._form)
        elif self._form is not None and tag == "input" and a.get("name"):
            self._form["names"].add(a["name"])
            if a.get("type") == "hidden":
                self._form["fields"].append((a["name"], a.get("value") or ""))
        elif self._form is not None and tag == "button" and a.get("name"):
            self._form["buttons"].append((a["name"], a.get("value") or ""))

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def sign_in(auth_url: str, username: str, password: str, redirect_uri: str) -> str:
    """Open `auth_url`, sign in, consent; the URL the server redirected the
    browser to at `redirect_uri` (with the authorization response)."""
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), _NoRedirect())

    def fetch(method: str, url: str, form=None):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        headers = {}
        if form is not None:
            # What a browser sends on a same-origin form post.
            headers = {"content-type": "application/x-www-form-urlencoded", "sec-fetch-site": "same-origin"}
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        # A test browser on a loopback http origin: send the `Secure`
        # cookies a server sets there too (a real browser treats
        # http://127.0.0.1 as a secure context).
        for cookie in jar:
            cookie.secure = False
        try:
            with opener.open(request, timeout=30) as response:
                return response.status, response.headers, response.read().decode("utf-8", "replace"), url
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode("utf-8", "replace"), url

    status, headers, body, url = fetch("GET", auth_url)
    for _ in range(30):
        if 300 <= status < 400:
            target = urllib.parse.urljoin(url, headers["location"])
            if target.startswith(redirect_uri):
                return target
            status, headers, body, url = fetch("GET", target)
            continue
        parser = _Forms()
        parser.feed(body)
        form = next((f for f in parser.forms if "password" in f["names"]), None)
        if form is not None:
            fields = [kv for kv in form["fields"] if kv[0] not in ("username", "email", "password")]
            user_field = "username" if "username" in form["names"] else "email"
            fields += [(user_field, username), ("password", password)]
        else:
            form = next((f for f in parser.forms if any(n == "decision" for n, _ in f["buttons"])), None)
            if form is None:
                raise RuntimeError(f"no sign-in or consent form at {url} ({status}): {body[:400]}")
            fields = form["fields"] + [("decision", "approve")]
        action = urllib.parse.urljoin(url, form["action"] or url)
        status, headers, body, url = fetch("POST", action, fields)
    raise RuntimeError("too many steps")
