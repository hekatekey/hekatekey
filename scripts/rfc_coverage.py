#!/usr/bin/env python3
"""Normative-requirement coverage for hekatekey.

Joins three inputs:
  * docs/compliance/catalog/*.yaml  - every normative requirement (id, spec, level, ...)
  * docs/compliance/claims.yaml     - which specs hekatekey claims, and per-requirement
                                      waivers (not applicable / excluded, with a reason)
  * the test sources                - a test covers a requirement when a comment
                                      `// req: <id>[, <id>...]` sits in the lines right
                                      above its `#[test]` / `#[tokio::test]` attribute,
                                      or inside its body

and, optionally, a JUnit report (cargo nextest --profile ci) to know which of those
tests passed.

Exit status is non-zero when a claimed spec has a testable MUST-class requirement
(MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT) that is neither covered by a passing
test nor waived, or when a test references an id that is not in the catalog.
SHOULD-class and MAY-class gaps are reported, not failed.

Usage:
  rfc_coverage.py [--root .] [--junit target/nextest/ci/junit.xml] [--markdown out.md]
"""

import argparse
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

import yaml

MUST_CLASS = {"MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT"}
SHOULD_CLASS = {"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED"}
REQ_RE = re.compile(r"//\s*req:\s*([A-Za-z0-9.,:_\- ]+)")
ATTR_OR_COMMENT_RE = re.compile(r"^\s*(//|#\[|$)")
TEST_ATTR_RE = re.compile(r"#\[(?:tokio::)?test\b")
FN_RE = re.compile(r"\bfn\s+([a-zA-Z0-9_]+)")


def load_catalog(root):
    requirements = {}
    for path in sorted((root / "docs/compliance/catalog").glob("*.yaml")):
        if path.name == "index.yaml":
            continue
        doc = yaml.safe_load(path.read_text())
        for req in doc.get("requirements", []):
            requirements[req["id"]] = {**req, "file": path.stem}
    return requirements


def precedes_test(lines, index):
    """Whether the comment at `index` is part of the header of the next test:
    only comments, attributes or blank lines lie between it and a test
    attribute."""
    for line in lines[index + 1:]:
        if TEST_ATTR_RE.search(line):
            return True
        if not ATTR_OR_COMMENT_RE.search(line):
            return False
    return False


def scan_tests(root):
    """Map requirement id -> set of test function names that claim to cover it."""
    covered = {}
    for path in root.glob("crates/**/*.rs"):
        lines = path.read_text(errors="replace").splitlines()
        # A `req:` comment above a test attribute belongs to the test that
        # follows; one inside a test body belongs to that test. "Inside" runs
        # from the test's `fn` line to the next test attribute, which is
        # coarse but never attributes an id to a non-test function first.
        pending = []
        current = None
        awaiting_fn = False
        for index, line in enumerate(lines):
            match = REQ_RE.search(line)
            if match:
                ids = [i for i in re.split(r"[,\s]+", match.group(1)) if i]
                if current and not awaiting_fn and not precedes_test(lines, index):
                    for i in ids:
                        covered.setdefault(i, set()).add(current)
                else:
                    pending.extend(ids)
                continue
            if TEST_ATTR_RE.search(line):
                awaiting_fn = True
                current = None
                continue
            fn = FN_RE.search(line)
            if fn and awaiting_fn:
                current = fn.group(1)
                awaiting_fn = False
                for i in pending:
                    covered.setdefault(i, set()).add(current)
                pending = []
    return covered


def load_junit(path):
    if not path:
        return None
    passed = set()
    for case in ET.parse(path).getroot().iter("testcase"):
        if case.find("failure") is None and case.find("error") is None and case.find("skipped") is None:
            passed.add(case.get("name").split("::")[-1])
    return passed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--junit")
    parser.add_argument("--markdown")
    args = parser.parse_args()
    root = pathlib.Path(args.root)

    catalog = load_catalog(root)
    claims = yaml.safe_load((root / "docs/compliance/claims.yaml").read_text())
    claimed_specs = set(claims.get("claimed_specs", []))
    waivers = claims.get("waivers", {}) or {}
    covered = scan_tests(root)
    passed = load_junit(args.junit)

    unknown = sorted(i for i in covered if i not in catalog)
    rows = {}
    failures = []
    for rid, req in catalog.items():
        spec = req["file"]
        if spec not in claimed_specs:
            continue
        tests = covered.get(rid, set())
        ok_tests = tests if passed is None else {t for t in tests if t in passed}
        if rid in waivers:
            state = "waived"
        elif not req.get("testable", True):
            state = "deployment"
        elif ok_tests:
            state = "covered"
        elif tests:
            state = "failing"
        else:
            state = "missing"
        rows.setdefault(spec, []).append((rid, req["level"], state, sorted(tests)))
        if req["level"] in MUST_CLASS and state in ("missing", "failing"):
            failures.append((rid, req["level"], state, req["requirement"]))

    out = ["# Normative requirement coverage", ""]
    out.append("| Spec | MUST-class covered | SHOULD-class covered | Waived | Missing MUST |")
    out.append("|---|---|---|---|---|")
    for spec in sorted(rows):
        entries = rows[spec]
        must = [e for e in entries if e[1] in MUST_CLASS and e[2] != "deployment"]
        should = [e for e in entries if e[1] in SHOULD_CLASS and e[2] != "deployment"]
        cov = lambda es: sum(1 for e in es if e[2] in ("covered", "waived"))
        out.append(
            f"| {spec} | {cov(must)}/{len(must)} | {cov(should)}/{len(should)} | "
            f"{sum(1 for e in entries if e[2] == 'waived')} | "
            f"{sum(1 for e in must if e[2] in ('missing', 'failing'))} |"
        )
    if failures:
        out += ["", "## Uncovered MUST-class requirements", ""]
        out += [f"- `{rid}` ({level}, {state}): {text}" for rid, level, state, text in failures]
    if unknown:
        out += ["", "## Tests referencing unknown ids", ""] + [f"- `{i}`" for i in unknown]
    report = "\n".join(out) + "\n"
    print(report)
    if args.markdown:
        pathlib.Path(args.markdown).write_text(report)
    return 1 if failures or unknown else 0


if __name__ == "__main__":
    sys.exit(main())
