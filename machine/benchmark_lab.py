#!/usr/bin/env python3
"""Public benchmark lab runner with an honest denominator.

Every case is accounted: total, runnable, build-failed,
start-failed, solved, unsolved. Solve rate is reported over
runnable cases AND over total cases; a headline rate over a
partial denominator is refused. Cases are declarative local
fixtures (pattern present or absent), deterministic, no network,
no model. Pattern idea adapted from Armur-Ai/Pentest-Swarm-AI
(AGPL-3.0, pointer only); original code, no upstream material.
"""
import argparse
import json
import re
import sys
from pathlib import Path

# Detector classes: pattern that marks the vulnerable shape.
DETECTORS = {
    "sqli-concat": r"(SELECT|INSERT|UPDATE|DELETE)[^;\n]*(\+|%|\.format|f\")",
    "xss-innerhtml": r"innerHTML\s*=\s*[^;\n]*(location|document\.|input|param)",
    "idor-no-owner": r"def\s+\w+\(id\)\s*:\s*\n\s*return\s+\w+\.get\(id\)",
    "ssrf-user-url": r"requests\.get\(\s*(url|target|request\.)",
    "jwt-none": r"verify\s*=\s*False|algorithms\s*=\s*\[\s*['\"]none",
    "reentrancy-call-first": r"\.call\{value:[^}]*\}.*\n.*balances\[",
}


def run_case(case):
    status = case.get("status", "runnable")
    if status in ("build-failed", "start-failed"):
        return {"id": case["id"], "outcome": status}
    detector = DETECTORS.get(case.get("detector", ""))
    if detector is None:
        return {"id": case["id"], "outcome": "start-failed",
                "reason": "unknown detector"}
    found = bool(re.search(detector, case.get("code", ""),
                           re.IGNORECASE | re.MULTILINE))
    expected = bool(case.get("vulnerable"))
    return {"id": case["id"],
            "outcome": "solved" if found == expected else "unsolved",
            "detector_fired": found, "expected_vulnerable": expected}


def run_benchmark(cases):
    results = [run_case(c) for c in cases]
    total = len(results)
    build_failed = sum(r["outcome"] == "build-failed" for r in results)
    start_failed = sum(r["outcome"] == "start-failed" for r in results)
    solved = sum(r["outcome"] == "solved" for r in results)
    runnable = total - build_failed - start_failed
    unsolved = runnable - solved
    denom = {"total": total, "runnable": runnable,
             "build_failed": build_failed,
             "start_failed": start_failed, "solved": solved,
             "unsolved": unsolved}
    rate_runnable = round(solved / runnable, 4) if runnable else None
    rate_total = round(solved / total, 4) if total else None
    partial = runnable < total
    return {"denominator": denom,
            "solve_rate_runnable": rate_runnable,
            "solve_rate_total": rate_total,
            "headline": (f"{solved}/{runnable} runnable, "
                         f"{solved}/{total} total"
                         if partial else f"{solved}/{total}"),
            "headline_refused_partial": partial,
            "note": ("partial denominator: quote both rates, never "
                     "the runnable rate alone" if partial else
                     "full denominator ran"),
            "results": results}


def load_cases(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data["cases"] if isinstance(data, dict) else data


def main(argv=None):
    p = argparse.ArgumentParser(prog="benchmark_lab")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("cases_json")
    sub.add_parser("self-test")
    args = p.parse_args(argv)
    if args.cmd == "self-test":
        out = run_benchmark([
            {"id": "a", "detector": "jwt-none", "vulnerable": True,
             "code": "jwt.decode(t, verify=False)"},
            {"id": "b", "detector": "jwt-none", "vulnerable": True,
             "status": "build-failed"}])
        assert out["denominator"]["total"] == 2
        assert out["headline_refused_partial"] is True
        print("self-test ok")
        return 0
    print(json.dumps(run_benchmark(load_cases(args.cases_json)),
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
