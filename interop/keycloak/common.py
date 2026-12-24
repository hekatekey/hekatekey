"""Shared constants and a small JSON client (standard library only)."""

from __future__ import annotations

import http.cookiejar
import json
import urllib.error
import urllib.request

USER_EMAIL = "ops@example.com"
USER_PASSWORD = "interop password 1"
REDIRECT_URI = "https://app.example.test/callback"


class Api:
    """JSON over HTTP with a cookie jar."""

    def __init__(self, base: str, bearer: str | None = None):
        self.base = base
        self.bearer = bearer
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )

    def call(self, method: str, path: str, body=None, form=None):
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["content-type"] = "application/json"
        elif form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["content-type"] = "application/x-www-form-urlencoded"
        if self.bearer:
            headers["authorization"] = f"Bearer {self.bearer}"
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=30) as response:
                raw = response.read()
                return response.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, raw.decode("utf-8", "replace")


import urllib.parse  # noqa: E402  (used by Api.call)
