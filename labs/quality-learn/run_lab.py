#!/usr/bin/env python3
"""Lab: the quality loop learns from benchmark runs.

A strong recorded run freezes the baseline. A weak run three
times teaches proof-lane gap lessons, blocks on the regression
gate, and promotes the recurring gap as a BENCHMARK.md
proposal. Recall ranks proof first because proof is the weak
lane. Pending and partial runs stay out of the denominator.
Ledger is a throwaway file outside the repo.
"""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import agent_quality as aq  # noqa: E402
import quality_learn as ql  # noqa: E402


def _run(cases, model, miss=(), proof_miss=()):
    return {"model": model, "results": {c["id"]: {
        "found": c["id"] not in miss,
        "proof": c["id"] not in miss
        and c["id"] not in proof_miss,
        "dupe_flagged": c["id"] not in miss,
        "report_ok": c["id"] not in miss,
        "severity_claimed": c["severity"]} for c in cases}}


def main():
    pack = json.loads(
        (ROOT / "eval/agent-quality/cases.json").read_text())
    cases = pack["cases"]
    strong = _run(cases, "model-strong")
    baseline = aq.make_baseline(
        aq.score_run(cases, strong))["baseline"]
    weak = _run(cases, "model-weak",
                proof_miss=tuple(c["id"] for c in cases[:6]))
    with tempfile.TemporaryDirectory() as d:
        ledger = str(Path(d) / "quality-ledger.jsonl")
        ql.record_run(ledger, score={"verdict": "pending",
                                     "model": "model-weak"})
        ql.record_run(ledger, cases,
                      {"model": "model-weak", "results": {}})
        out = None
        for _ in range(3):
            out = ql.record_run(ledger, cases, weak,
                                baseline=baseline,
                                context="proof benchmark")
        assert out["gate"]["verdict"] == "blocked", out["gate"]
        signals = {x["signal"] for x in out["lessons"]}
        assert "proof-below-bar" in signals, signals
        assert "regression-blocked" in signals, signals
        rec = ql.recall(ledger, "next hunt")
        assert rec["lessons"][0]["lane"] == "proof", rec
        prop = ql.promote(ledger)
        assert prop["proposals"], prop
        assert any(p["target"] == "BENCHMARK.md"
                   for p in prop["proposals"]), prop
        st = ql.stats(ledger)
        assert st["scored_denominator"] == 3, st
        assert st["pending_excluded"] == 1, st
        assert st["partial_excluded"] == 1, st
        assert st["gate_blocks"] == 3, st
        print("quality-learn lab PASS:",
              len(rec["lessons"]), "lessons recalled, proof",
              "weakness", rec["lane_weakness"]["proof"], ",",
              len(prop["proposals"]), "proposals, scored",
              st["scored_denominator"], "of", st["runs"],
              "runs, gate blocks", st["gate_blocks"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
