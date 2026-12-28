#!/usr/bin/env python3
"""Multi-model peer review: disagreement is the signal.

Two or more models score the same finding independently. This
module does not call any model; it compares structured verdicts
the caller collected, because model choice and spend belong to the
hunt owner. Agreement ships. Disagreement on validity or a severity
gap of two bands or more routes the finding to manual review
instead of letting one confident model carry it.

Verdict shape:
    {"model": "name", "valid": true, "severity": "high",
     "confidence": 0.8, "reason": "..."}

Usage:
    multi_model_review.py compare verdicts.json
    multi_model_review.py self-test
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

SEVERITIES = ("info", "low", "medium", "high", "critical")


def _clean(verdict):
    if not isinstance(verdict, dict):
        raise ValueError("each verdict must be an object")
    severity = str(verdict.get("severity") or "").lower()
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of "
                         f"{', '.join(SEVERITIES)}")
    if not isinstance(verdict.get("valid"), bool):
        raise ValueError("verdict.valid must be true or false")
    confidence = verdict.get("confidence", 0.5)
    if not isinstance(confidence, (int, float)) \
            or not 0 <= confidence <= 1:
        raise ValueError("confidence must be between 0 and 1")
    return {"model": str(verdict.get("model") or "unnamed"),
            "valid": verdict["valid"], "severity": severity,
            "confidence": float(confidence),
            "reason": str(verdict.get("reason") or "")}


def compare(verdicts):
    if not isinstance(verdicts, list) or len(verdicts) < 2:
        raise ValueError("need at least two model verdicts")
    clean = [_clean(v) for v in verdicts]
    valid_votes = [v for v in clean if v["valid"]]
    validity_split = 0 < len(valid_votes) < len(clean)
    bands = [SEVERITIES.index(v["severity"]) for v in clean]
    severity_gap = max(bands) - min(bands)
    # Confidence-weighted severity among valid votes; ties go low,
    # because overclaiming is the expensive error at triage.
    if valid_votes:
        weighted = sum(SEVERITIES.index(v["severity"])
                       * v["confidence"] for v in valid_votes)
        weight = sum(v["confidence"] for v in valid_votes) or 1.0
        consensus = SEVERITIES[int(weighted / weight + 1e-9)]
    else:
        consensus = "info"
    manual = validity_split or severity_gap >= 2
    reasons = []
    if validity_split:
        reasons.append("models split on validity")
    if severity_gap >= 2:
        reasons.append(f"severity gap of {severity_gap} bands")
    return {
        "models": [v["model"] for v in clean],
        "valid_votes": len(valid_votes), "total_votes": len(clean),
        "validity_split": validity_split,
        "severity_gap_bands": severity_gap,
        "consensus_severity": consensus,
        "decision": ("manual_review" if manual
                     else "ship" if valid_votes else "kill"),
        "reasons": reasons or ["models agree"],
        "verdicts": clean,
    }


def self_test():
    agree = compare([
        {"model": "a", "valid": True, "severity": "high",
         "confidence": 0.9},
        {"model": "b", "valid": True, "severity": "high",
         "confidence": 0.7}])
    split = compare([
        {"model": "a", "valid": True, "severity": "critical",
         "confidence": 0.9},
        {"model": "b", "valid": False, "severity": "low",
         "confidence": 0.6}])
    kill = compare([
        {"model": "a", "valid": False, "severity": "info"},
        {"model": "b", "valid": False, "severity": "low"}])
    checks = [
        ("agreement ships", agree["decision"] == "ship"
         and agree["consensus_severity"] == "high"),
        ("split goes manual", split["decision"] == "manual_review"),
        ("unanimous invalid kills", kill["decision"] == "kill"),
    ]
    for label, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}")
    print(f"self-test: {sum(p for _, p in checks)}/{len(checks)} PASS")
    return 0 if all(p for _, p in checks) else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["self-test"]:
        return self_test()
    if len(argv) == 2 and argv[0] == "compare":
        try:
            doc = json.loads(Path(argv[1]).read_text())
            verdicts = doc["verdicts"] if isinstance(doc, dict) else doc
            result = compare(verdicts)
        except (OSError, ValueError, KeyError,
                json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 1 if result["decision"] == "manual_review" else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
