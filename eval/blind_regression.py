#!/usr/bin/env python3
"""Blind benchmark regression gate for CI.

Runs the shipped keyword baseline over the anonymized blind pack
and fails when detection drops below the recorded baseline or
false positives rise above it. Also fails when the pack leaks a
label field or drifts from the answer key, because a leaking pack
makes every score after it meaningless.

Wired into tools-ci/run_tests.py, so the existing CI validate job
enforces it on every push without a workflow edit. A skill or
heuristic change that quietly makes discrimination worse turns CI
red here instead of being discovered on a real target.

Usage:
    blind_regression.py check
    blind_regression.py self-test
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import blind_pack  # noqa: E402
import vuln_safe_runner as runner  # noqa: E402


def check(pack_doc=None, key_doc=None, predict=None):
    pack_doc = pack_doc or json.loads(
        blind_pack.PACK_CASES.read_text(encoding="utf-8"))
    key_doc = key_doc or json.loads(
        blind_pack.ANSWER_KEY.read_text(encoding="utf-8"))
    predict = predict or runner.baseline_predict
    problems = blind_pack.pack_problems(pack_doc, key_doc)
    cases = pack_doc["cases"] if isinstance(pack_doc, dict) \
        else pack_doc
    predictions = {c["id"]: predict(c["code"]) for c in cases}
    score = blind_pack.score_predictions(key_doc["key"], predictions)
    baseline = blind_pack.BASELINE
    regressions = []
    if score["detection_rate"] < baseline["detection_rate"]:
        regressions.append(
            f"detection {score['detection_rate']} below baseline "
            f"{baseline['detection_rate']}")
    if score["false_positive_rate"] > baseline["false_positive_rate"]:
        regressions.append(
            f"false positives {score['false_positive_rate']} above "
            f"baseline {baseline['false_positive_rate']}")
    return {"ok": not problems and not regressions,
            "pack_problems": problems,
            "regressions": regressions,
            "score": score, "baseline": baseline}


def self_test():
    good = check()
    bad = check(predict=lambda _code: "safe")
    checks = [
        ("shipped baseline passes its own gate", good["ok"]),
        ("all-safe detector fails the gate", not bad["ok"]
         and bad["regressions"]),
    ]
    for label, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}")
    print(f"self-test: {sum(p for _, p in checks)}/{len(checks)} PASS")
    return 0 if all(p for _, p in checks) else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["self-test"]:
        return self_test()
    if argv[:1] in (["check"], []):
        result = check()
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
