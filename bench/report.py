#!/usr/bin/env python3
"""Turn bench/out/results into Markdown tables.

  report.py bench/out/results [--duration 20]

For request scenarios the latency is k6's http_req_duration of the measured
scenario (setup() sign-ins excluded); for `authcode` it is the duration of a
whole flow (iteration_duration) and the throughput is flows per second.
Throughput = completed requests (or flows) / measured duration. CPU is the
mean and peak of `docker stats` samples taken during the run (100% = one
core); memory is the peak sample.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from pathlib import Path

SCENARIOS = ["discovery", "jwks", "client_credentials", "introspection", "refresh", "userinfo", "authcode", "bad_secret"]
UNITS = {"B": 1 / 2**20, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024}


def mib(text: str) -> float:
    m = re.match(r"([\d.]+)\s*([KMG]?i?B)", text.strip())
    return float(m.group(1)) * UNITS[m.group(2)] if m else float("nan")


def stats_file(path: Path) -> tuple[float, float, float]:
    cpu, mem = [], []
    if path.exists():
        for line in path.read_text().splitlines():
            parts = line.split(" ", 1)
            if len(parts) == 2 and parts[0].endswith("%"):
                cpu.append(float(parts[0][:-1]))
                mem.append(mib(parts[1].split("/")[0]))
    if not cpu:
        return float("nan"), float("nan"), float("nan")
    return statistics.mean(cpu), max(cpu), max(mem)


def row(target_dir: Path, scenario: str, vus: str, duration: float) -> dict | None:
    f = target_dir / f"{scenario}-{vus}.json"
    crashed = target_dir / f"{scenario}-{vus}.crashed"
    if not f.exists():
        return {"crashed": crashed.read_text().strip()} if crashed.exists() else None
    m = json.loads(f.read_text())["metrics"]
    if scenario == "authcode":
        lat = m["iteration_duration{scenario:load}"]
        count = m["checks{scenario:load}"]["passes"]
        errors = m["checks{scenario:load}"]["fails"]
    else:
        lat = m["http_req_duration{scenario:load}"]
        count = m["http_reqs{scenario:load}"]["count"]
        errors = m["checks{scenario:load}"]["fails"]
    cpu_avg, cpu_max, mem = stats_file(target_dir / f"{scenario}-{vus}.stats")
    return {
        "crashed": crashed.read_text().strip() if crashed.exists() else "",
        "p50": lat["med"], "p95": lat["p(95)"], "p99": lat["p(99)"],
        "rps": count / duration, "errors": errors, "cpu": cpu_avg, "cpu_max": cpu_max, "mem": mem,
    }


def first_line(path: Path) -> str:
    return path.read_text().strip().splitlines()[0] if path.exists() else "n/a"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("results", type=Path)
    ap.add_argument("--duration", type=float, default=20.0)
    args = ap.parse_args()
    targets = [d for d in sorted(args.results.iterdir()) if d.is_dir()]
    levels = sorted({int(p.stem.rsplit("-", 1)[1]) for d in targets for p in d.glob("*-*.json")})

    print("| scenario | VUs | target | p50 ms | p95 ms | p99 ms | req/s | errors | CPU avg % | CPU peak % | mem peak MiB |")
    print("|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for scenario in SCENARIOS:
        for vus in levels:
            for d in targets:
                r = row(d, scenario, str(vus), args.duration)
                if r is None:
                    continue
                if "p50" not in r:
                    print(f"| {scenario} | {vus} | {d.name} | {r['crashed']} |||||||| ")
                    continue
                note = " (server died: see .crashed)" if r["crashed"] else ""
                print(
                    f"| {scenario} | {vus} | {d.name} | {r['p50']:.2f} | {r['p95']:.2f} | {r['p99']:.2f} | "
                    f"{r['rps']:.0f} | {r['errors']}{note} | {r['cpu']:.0f} | {r['cpu_max']:.0f} | {r['mem']:.0f} |"
                )
    print()
    print("| target | cold start s (runs) | RSS after cold start | RSS idle before load | RSS after load |")
    print("|---|---|---|---|---|")
    for d in targets:
        cold = (d / "coldstart.txt").read_text().split() if (d / "coldstart.txt").exists() else []
        cold_s = f"median {statistics.median(map(float, cold)):.2f} ({', '.join(cold)})" if cold else "n/a"
        cold_mem = (d / "coldstart-memory.txt").read_text().split("\n") if (d / "coldstart-memory.txt").exists() else []
        cm = [mib(x.split("/")[0]) for x in cold_mem if x.strip()]
        cm_s = f"{statistics.median(cm):.0f} MiB" if cm else "n/a"
        print(
            f"| {d.name} | {cold_s} | {cm_s} | {first_line(d / 'idle-memory.txt').split('/')[0].strip()} | "
            f"{first_line(d / 'steady-memory.txt').split('/')[0].strip()} |"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
