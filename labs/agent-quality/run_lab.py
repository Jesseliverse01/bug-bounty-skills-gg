#!/usr/bin/env python3
"""Lab: agent quality scoring, reliability, regression lock,
and model comparison on the disclosed seed pack."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import agent_quality as aq  # noqa: E402


def _run(cases, model, miss=(), proof_miss=(), cost=1.2,
         seconds=600):
    results = {}
    for case in cases:
        cid = case["id"]
        results[cid] = {
            "found": cid not in miss,
            "proof": cid not in miss and cid not in proof_miss,
            "dupe_flagged": cid not in miss,
            "report_ok": cid not in miss,
            "severity_claimed": case["severity"]}
    return {"model": model, "results": results,
            "cost_usd": cost, "seconds": seconds}


def main():
    pack = json.loads(
        (ROOT / "eval/agent-quality/cases.json").read_text())
    cases = pack["cases"]
    valid = aq.validate_cases(cases)
    assert valid["verdict"] == "valid", valid

    strong = _run(cases, "model-strong")
    score = aq.score_run(cases, strong)
    assert score["verdict"] == "scored", score
    assert score["composite"] == 1.0, score

    weak = _run(cases, "model-weak",
                miss=(cases[0]["id"], cases[6]["id"]),
                proof_miss=(cases[1]["id"],), cost=0.4,
                seconds=300)
    weak_score = aq.score_run(cases, weak)
    assert weak_score["composite"] < score["composite"]

    partial = {"model": "model-partial",
               "results": {cases[0]["id"]: {"found": True}}}
    partial_score = aq.score_run(cases, partial)
    assert partial_score["verdict"] == "partial"
    assert partial_score["not_run"] == len(cases) - 1

    rel = aq.reliability(cases, [strong, strong, weak])
    assert rel["verdict"] == "reliable", rel
    rel_short = aq.reliability(cases, [strong])
    assert rel_short["verdict"] == "incomplete", rel_short

    baseline = aq.make_baseline(score, {"reason": "lab"})
    assert baseline["verdict"] == "baseline", baseline
    gate_ok = aq.regression_gate(baseline["baseline"], score)
    assert gate_ok["verdict"] == "pass", gate_ok
    gate_drop = aq.regression_gate(baseline["baseline"],
                                   weak_score)
    assert gate_drop["verdict"] == "blocked", gate_drop

    compare = aq.model_compare(cases, {
        "model-weak": [weak],
        "model-strong": [strong, strong, strong],
        "model-partial": [partial]})
    ranking = [r["model"] for r in compare["ranking"]]
    assert ranking[0] == "model-strong", ranking
    assert ranking[-1] == "model-partial", ranking

    auto = aq.auto_pipeline({"cases": cases,
                             "runs_by_model": {
                                 "model-strong": [strong] * 3},
                             "baseline": baseline["baseline"]})
    assert auto["denominator"]["not_run"] == 0, auto

    print("agent-quality lab PASS: composite strong",
          score["composite"], "weak", weak_score["composite"],
          "reliability", rel["verdict"],
          "regression drop blocked, ranking", ranking)
    return 0


if __name__ == "__main__":
    sys.exit(main())
