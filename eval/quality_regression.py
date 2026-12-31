#!/usr/bin/env python3
"""Agent quality benchmark regression gate for CI.

Validates the disclosed seed pack, scores a strong and a
weak synthetic run, and proves the regression lock blocks a
drop. Real model runs stay NOT RUN until a recorded bundle
lands; this gate never invents a model score. Wired into
tools-ci/run_tests.py so every push enforces it without a
workflow edit.

Usage:
    quality_regression.py check
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "machine"))
import agent_quality as aq  # noqa: E402


def _run(cases, model, miss=()):
    results = {}
    for case in cases:
        cid = case["id"]
        results[cid] = {
            "found": cid not in miss,
            "proof": cid not in miss,
            "dupe_flagged": cid not in miss,
            "report_ok": cid not in miss,
            "severity_claimed": case["severity"]}
    return {"model": model, "results": results,
            "cost_usd": 1.0, "seconds": 600}


def check():
    pack = json.loads((ROOT / "eval/agent-quality/"
                       "cases.json").read_text(
                           encoding="utf-8"))
    cases = pack["cases"]
    problems = []
    valid = aq.validate_cases(cases)
    if valid.get("verdict") != "valid":
        problems.append(f"pack invalid: {valid}")
    strong = aq.score_run(cases, _run(cases, "synthetic-strong"))
    weak = aq.score_run(cases, _run(
        cases, "synthetic-weak",
        miss=(cases[0]["id"], cases[6]["id"])))
    if strong.get("composite") != 1.0:
        problems.append(f"strong composite {strong}")
    if not weak.get("composite", 1) < strong.get(
            "composite", 0):
        problems.append("weak run did not score below strong")
    baseline = aq.make_baseline(strong)
    gate = aq.regression_gate(baseline, weak)
    if gate.get("verdict") != "blocked":
        problems.append(f"regression lock did not block: {gate}")
    return {"ok": not problems, "problems": problems,
            "cases": len(cases),
            "strong_composite": strong.get("composite"),
            "weak_composite": weak.get("composite"),
            "regression_gate": gate.get("verdict"),
            "recorded_model_runs": "NOT RUN"}


def main(argv=None):
    result = check()
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
