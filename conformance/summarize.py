#!/usr/bin/env python3
"""Summarize OpenID conformance-suite plan results and fail on any failure.

Usage: summarize.py <suite-base-url> <plan-id> [<plan-id> ...]

Prints one line per test module (result, name, variant) and, for every module
that did not pass, the failing conditions. Exits non-zero when any module
finished with FAILED, or did not finish at all. WARNING and REVIEW results are
reported but do not fail the run: certification accepts them, with review.
"""

import json
import ssl
import sys
import urllib.request

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def get(base, path):
    with urllib.request.urlopen(base.rstrip("/") + path, context=CTX, timeout=30) as response:
        return json.load(response)


def main(base, plan_ids):
    failed = 0
    total = 0
    for plan_id in plan_ids:
        plan = get(base, f"/api/plan/{plan_id}")
        print(f"== {plan.get('planName')} [{plan_id}]")
        for module in plan.get("modules", []):
            for instance in module.get("instances", []):
                total += 1
                info = get(base, f"/api/info/{instance}")
                status, result = info.get("status"), info.get("result")
                variant = ",".join(f"{k}={v}" for k, v in (info.get("variant") or {}).items())
                ok = status == "FINISHED" and result in ("PASSED", "WARNING", "REVIEW", "SKIPPED")
                print(f"  {result or status:8} {module['testModule']} [{variant}]")
                if not ok:
                    failed += 1
                    for entry in get(base, f"/api/log/{instance}"):
                        if entry.get("result") == "FAILURE":
                            print(f"      FAILURE {entry.get('src')}: {(entry.get('msg') or '')[:200]}")
    print(f"\n{total - failed}/{total} modules passed or passed with warnings")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2:]))
