#!/usr/bin/env python3
"""Judge rubric as advisor, never as the truth gate.

A multi-axis quality score gives the owner a signal before a
draft goes anywhere: impact, reproduction, evidence, clarity,
and duplicate risk. The score is deterministic from recorded
fields, it lands in the receipt as advice, and it decides
nothing. The deterministic proof harness, attack confirmed
and control inert in both rounds, stays the only gate that
opens draft. Claimed severity passes through verbatim.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

AXES = ("impact", "repro", "evidence", "clarity",
        "dupe_safety")


def _axis(value):
    if isinstance(value, (int, float)):
        return max(0.0, min(5.0, float(value)))
    if isinstance(value, str) and value.strip():
        return 3.0
    if isinstance(value, (list, dict)) and value:
        return 4.0
    return 0.0


def score(bundle):
    """Advisory multi-axis score from recorded fields only."""
    bundle = bundle or {}
    finding = bundle.get("finding") or bundle
    axes = {
        "impact": _axis(finding.get("impact")),
        "repro": _axis(finding.get("repro_steps")
                       or finding.get("repro")),
        "evidence": _axis(finding.get("evidence")
                          or finding.get("affected")),
        "clarity": _axis(finding.get("summary")
                         or finding.get("description")),
    }
    dupe = str(finding.get("dupe_verdict") or "").lower()
    axes["dupe_safety"] = {
        "clear": 5.0, "novel": 5.0, "incomplete": 2.0,
        "duplicate-likely": 0.0}.get(dupe, 2.0)
    total = round(sum(axes.values()) / len(axes), 3)
    band = ("strong" if total >= 4 else
            "workable" if total >= 2.5 else "thin")
    return {"verdict": "advisory",
            "axes": axes, "score": total, "band": band,
            "advisory_only": True,
            "is_gate": False,
            "gate": "deterministic proof harness "
                    "(attack/control, both rounds)",
            "claimed_severity": finding.get("severity"),
            "severity": finding.get("severity"),
            "severity_preserved": True,
            "caps_applied": "none; independent researcher",
            "advice": ("draft reads ready for owner review"
                       if band == "strong" else
                       "strengthen thin axes before draft; "
                       "proof gate still decides"),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True)
    args = parser.parse_args(argv)
    with open(args.bundle, encoding="utf-8") as handle:
        bundle = json.load(handle)
    print(json.dumps(score(bundle), indent=2, sort_keys=True,
                     default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
