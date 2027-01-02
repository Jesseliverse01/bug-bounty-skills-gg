#!/usr/bin/env python3
"""Conservative metalearner: learn late, learn from evidence.

Strategy and autonomy decisions wait for at least thirty
observations per group, ranked by the Wilson lower bound so a
lucky streak cannot outrank a proven record. Below the floor
the learner reports insufficient evidence and changes nothing.
It feeds evidence into loop readiness; it never promotes an
autonomy level itself. Promotion stays with the governance
rules and the owner.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

MIN_OBSERVATIONS = 30
Z_95 = 1.96


def wilson_lower(successes, total, z=Z_95):
    """Wilson score lower bound for a binomial proportion."""
    if total <= 0:
        return 0.0
    successes = max(0, min(successes, total))
    p = successes / total
    denom = 1 + z * z / total
    centre = p + z * z / (2 * total)
    margin = z * math.sqrt(
        p * (1 - p) / total + z * z / (4 * total * total))
    return round(max(0.0, (centre - margin) / denom), 6)


def learn(bundle):
    """Rank strategies only where evidence clears the floor."""
    bundle = bundle or {}
    observations = bundle.get("observations") or []
    floor = int(bundle.get("min_observations")
                or MIN_OBSERVATIONS)
    groups = {}
    for obs in observations:
        if not isinstance(obs, dict):
            continue
        name = str(obs.get("strategy") or obs.get("lane")
                   or "default")
        bucket = groups.setdefault(
            name, {"strategy": name, "total": 0,
                   "successes": 0})
        bucket["total"] += 1
        if obs.get("success") or obs.get("verdict") in (
                "confirmed", "verified", "done"):
            bucket["successes"] += 1
    ranked = []
    insufficient = []
    for bucket in groups.values():
        bucket["rate"] = round(
            bucket["successes"] / bucket["total"], 6) \
            if bucket["total"] else 0.0
        bucket["wilson_lower"] = wilson_lower(
            bucket["successes"], bucket["total"])
        if bucket["total"] >= floor:
            ranked.append(bucket)
        else:
            insufficient.append(bucket)
    ranked.sort(key=lambda b: b["wilson_lower"], reverse=True)
    recommendation = None
    if ranked:
        best = ranked[0]
        recommendation = {
            "strategy": best["strategy"],
            "wilson_lower": best["wilson_lower"],
            "observations": best["total"],
            "action": "prefer for next hunt; owner and "
                      "governance still decide"}
    return {"verdict": "learned" if ranked
            else "insufficient-evidence",
            "min_observations": floor,
            "ranked": ranked,
            "insufficient": insufficient,
            "recommendation": recommendation,
            "changes_applied": "none; evidence only",
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def level_evidence(bundle):
    """Evidence for L1/L2/L3, never an auto-promotion."""
    bundle = bundle or {}
    result = learn(bundle)
    total = sum(g["total"] for g in
                result["ranked"] + result["insufficient"])
    successes = sum(g["successes"] for g in
                    result["ranked"] + result["insufficient"])
    return {"verdict": result["verdict"],
            "observations": total,
            "successes": successes,
            "wilson_lower": wilson_lower(successes, total),
            "evidence_floor_met": total >= result[
                "min_observations"],
            "ranked": result["ranked"],
            "promotion": "governance-and-owner-only; "
                         "metalearner never auto-promotes",
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "learn", "evidence"])
    parser.add_argument("--bundle", required=True)
    args = parser.parse_args(argv)
    with open(args.bundle, encoding="utf-8") as handle:
        bundle = json.load(handle)
    fn = learn if args.command == "learn" else level_evidence
    print(json.dumps(fn(bundle), indent=2, sort_keys=True,
                     default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
