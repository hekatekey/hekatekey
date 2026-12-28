#!/usr/bin/env python3
"""Turn a results directory into Markdown tables.

  report.py bench/out/results [--duration 20]
  report.py bench/aws/results/<run-id>

For request scenarios the latency is k6's http_req_duration of the measured
scenario (setup() sign-ins excluded); for `authcode` it is the duration of a
whole flow (iteration_duration) and the throughput is flows per second.
Throughput = completed requests (or flows) / measured duration. CPU is the
mean and peak of `docker stats` samples taken during the run (100% = one
core); memory is the peak sample.

A run of bench/run.sh leaves one .stats file per scenario. A run of
bench/aws samples the target host without stopping (stats.log), so a
scenario's samples are the ones inside its window from runs.tsv; there
"loadgen CPU" is the load generator's own busy share (100 - idle, vmstat)
in the same window, to show whether k6 was the limit.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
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


def windows(target_dir: Path) -> dict[tuple[str, str], tuple[float, float]]:
    out = {}
    f = target_dir / "runs.tsv"
    if f.exists():
        for line in f.read_text().splitlines():
            scenario, vus, start, end = line.split("\t")
            out[(scenario, vus)] = (float(start), float(end))
    return out


def window_stats(target_dir: Path, window: tuple[float, float]) -> tuple[float, float, float]:
    cpu, mem = [], []
    f = target_dir / "stats.log"
    if f.exists():
        for line in f.read_text().splitlines():
            parts = line.split(" ", 2)
            if len(parts) == 3 and parts[1].endswith("%") and window[0] <= float(parts[0]) <= window[1]:
                cpu.append(float(parts[1][:-1]))
                mem.append(mib(parts[2].split("/")[0]))
    if not cpu:
        return float("nan"), float("nan"), float("nan")
    return statistics.mean(cpu), max(cpu), max(mem)


def loadgen_cpu(target_dir: Path, window: tuple[float, float]) -> float:
    busy, idle = [], None
    f = target_dir / "loadgen-vmstat.log"
    if f.exists():
        for line in f.read_text().splitlines():
            cols = line.split()
            if "id" in cols:
                idle = cols.index("id")
            elif idle is not None and cols and cols[0].isdigit():
                at = datetime.datetime.strptime(" ".join(cols[-2:]), "%Y-%m-%d %H:%M:%S")
                if window[0] + 1 <= at.replace(tzinfo=datetime.timezone.utc).timestamp() <= window[1]:
                    busy.append(100 - float(cols[idle]))
    return statistics.mean(busy) if busy else float("nan")


def number(value: float) -> str:
    return "n/a" if math.isnan(value) else f"{value:.0f}"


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
    window = windows(target_dir).get((scenario, vus))
    if window:
        cpu_avg, cpu_max, mem = window_stats(target_dir, window)
    else:
        cpu_avg, cpu_max, mem = stats_file(target_dir / f"{scenario}-{vus}.stats")
    return {
        "crashed": crashed.read_text().strip() if crashed.exists() else "",
        "p50": lat["med"], "p95": lat["p(95)"], "p99": lat["p(99)"],
        "rps": count / duration, "errors": errors, "cpu": cpu_avg, "cpu_max": cpu_max, "mem": mem,
        "loadgen": loadgen_cpu(target_dir, window) if window else float("nan"),
    }


def first_line(path: Path) -> str:
    lines = path.read_text().strip().splitlines() if path.exists() else []
    return lines[0] if lines else "n/a"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("results", type=Path)
    ap.add_argument("--duration", type=float, default=20.0)
    args = ap.parse_args()
    targets = [d for d in sorted(args.results.iterdir()) if d.is_dir()]
    levels = sorted({int(p.stem.rsplit("-", 1)[1]) for d in targets for p in d.glob("*-*.json")})

    print("| scenario | VUs | target | p50 ms | p95 ms | p99 ms | req/s | errors | CPU avg % | CPU peak % | mem peak MiB | loadgen CPU % |")
    print("|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for scenario in SCENARIOS:
        for vus in levels:
            for d in targets:
                r = row(d, scenario, str(vus), args.duration)
                if r is None:
                    continue
                if "p50" not in r:
                    print(f"| {scenario} | {vus} | {d.name} | {r['crashed']} ||||||||| ")
                    continue
                note = " (server died: see .crashed)" if r["crashed"] else ""
                print(
                    f"| {scenario} | {vus} | {d.name} | {r['p50']:.2f} | {r['p95']:.2f} | {r['p99']:.2f} | "
                    f"{r['rps']:.0f} | {r['errors']}{note} | {number(r['cpu'])} | {number(r['cpu_max'])} | {number(r['mem'])} | {number(r['loadgen'])} |"
                )
    print()
    print("| target | cold start s (runs) | RSS after cold start | RSS idle before load | RSS after load | server state after load |")
    print("|---|---|---|---|---|---|")
    for d in targets:
        cold = (d / "coldstart.txt").read_text().split() if (d / "coldstart.txt").exists() else []
        cold_s = f"median {statistics.median(map(float, cold)):.2f} ({', '.join(cold)})" if cold else "n/a"
        cold_mem = (d / "coldstart-memory.txt").read_text().split("\n") if (d / "coldstart-memory.txt").exists() else []
        cm = [mib(x.split("/")[0]) for x in cold_mem if x.strip()]
        cm_s = f"{statistics.median(cm):.0f} MiB" if cm else "n/a"
        print(
            f"| {d.name} | {cold_s} | {cm_s} | {first_line(d / 'idle-memory.txt').split(' / ')[0].strip()} | "
            f"{first_line(d / 'steady-memory.txt').split(' / ')[0].strip()} | {first_line(d / 'server-state.txt')} |"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
