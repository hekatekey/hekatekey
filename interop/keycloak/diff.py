#!/usr/bin/env python3
"""Compare what the interop clients saw from Hekatekey and from Keycloak:
the discovery documents, the token responses, the claim sets of the
access, ID and refresh tokens, UserInfo, introspection, and the URLs
keycloak-js builds. Prints a Markdown report of every difference a client
could notice (names present on one side only, values of a different JSON
type, list values one side lacks).

Usage: diff.py <reports-dir>   (reads {hekatekey,keycloak}-{python,node}.json)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def kind(value) -> str:
    return type(value).__name__


def compare_objects(title: str, ws: dict | None, kc: dict | None, rows: list, lists: bool = False) -> None:
    ws, kc = ws or {}, kc or {}
    for key in sorted(set(ws) | set(kc)):
        if key not in ws:
            rows.append((title, key, "missing", f"`{json.dumps(kc[key])[:80]}`"))
        elif key not in kc:
            rows.append((title, key, f"`{json.dumps(ws[key])[:80]}`", "missing"))
        elif kind(ws[key]) != kind(kc[key]):
            rows.append((title, key, f"{kind(ws[key])} `{json.dumps(ws[key])[:60]}`", f"{kind(kc[key])} `{json.dumps(kc[key])[:60]}`"))
        elif lists and isinstance(kc[key], list):
            lacking = [v for v in kc[key] if v not in ws[key]]
            extra = [v for v in ws[key] if v not in kc[key]]
            if lacking or extra:
                rows.append((title, key, f"+{extra}" if extra else "", f"+{lacking}" if lacking else ""))


def main() -> int:
    directory = Path(sys.argv[1])
    load = lambda name: json.loads((directory / name).read_text()) if (directory / name).exists() else {}  # noqa: E731
    wp, kp = load("hekatekey-python.json"), load("keycloak-python.json")
    wn, kn = load("hekatekey-node.json"), load("keycloak-node.json")
    rows: list = []
    compare_objects("discovery", wp.get("discovery"), kp.get("discovery"), rows, lists=True)
    compare_objects("token response", wp.get("token_response"), kp.get("token_response"), rows)
    compare_objects("access token header", wp.get("access_token_header"), kp.get("access_token_header"), rows)
    for token in ("access_token", "id_token", "refresh_token"):
        compare_objects(token.replace("_", " ") + " claims", wp.get(token), kp.get(token), rows)
    compare_objects("userinfo", wp.get("userinfo"), kp.get("userinfo"), rows)
    compare_objects("introspection", wp.get("introspection"), kp.get("introspection"), rows)
    ws_urls, kc_urls = wn.get("keycloak_js_urls") or {}, kn.get("keycloak_js_urls") or {}
    for name in sorted(set(ws_urls) | set(kc_urls)):
        if ws_urls.get(name) != kc_urls.get(name):
            rows.append(("keycloak-js URLs (HTTP status, no credentials)", name, str(ws_urls.get(name)), str(kc_urls.get(name))))
    if wp.get("certs") != kp.get("certs"):
        rows.append(("certs", "key types", ", ".join(wp.get("certs", [])), ", ".join(kp.get("certs", []))))
    for name in ("alg", "typ"):
        a, b = (wp.get("access_token_header") or {}).get(name), (kp.get("access_token_header") or {}).get(name)
        if a != b:
            rows.append(("access token header", f"{name} (value)", f"`{a}`", f"`{b}`"))
    # Same value expected (not only same name) for these.
    for token, claim in (("access_token", "typ"), ("id_token", "typ"), ("refresh_token", "typ")):
        a, b = (wp.get(token) or {}).get(claim), (kp.get(token) or {}).get(claim)
        if a != b:
            rows.append((token.replace("_", " ") + " claims", f"{claim} (value)", f"`{a}`", f"`{b}`"))

    print("| Where | Name | Hekatekey | Keycloak |")
    print("|---|---|---|---|")
    for where, name, ws, kc in rows:
        print(f"| {where} | `{name}` | {ws} | {kc} |")
    print(f"\n{len(rows)} differences")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
