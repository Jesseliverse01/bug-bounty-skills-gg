#!/usr/bin/env python3
"""Program trust scorer: will this bounty program actually pay?

Scores the program, not the bug. Platform programs have a referee:
triage states are visible, duplicates cite the earlier report, and a
mediation path exists when the project disagrees. A small self-hosted
program has none of that by default. The project is judge, jury, and
payer, and the cheapest way out of a valid report is closing it as a
duplicate of a report nobody can see.

Feed it the signals you verified, not the ones the program page
claims. Unknown signals earn a quarter of their weight and land on
the missing-evidence list, so an unresearched program cannot score
like a researched one.

Usage:
    python3 machine/program_trust.py score signals.json
    python3 machine/program_trust.py example
    python3 machine/program_trust.py self-test

Signal values are documented in
skills/curated/program-trust-scoring/SKILL.md. The fee gate from
contest-platform-playbook still wins over any score: a program that
charges the hunter is skipped no matter how trustworthy it looks.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# weight, then value -> fraction of the weight earned.
# "unknown" is handled separately: quarter credit, listed as missing.
RUBRIC = {
    "referee": (18, {
        "platform_mediation": 1.0,
        "independent": 0.8,
        "none": 0.0,
    }),
    "payout_history": (18, {
        "public_verified": 1.0,
        "public_claimed": 0.5,
        "none": 0.0,
    }),
    "escrow": (14, {
        "platform_held": 1.0,
        "onchain_escrow": 0.9,
        "none": 0.0,
    }),
    "dup_close_pattern": (14, {
        "transparent": 1.0,
        "normal": 0.7,
        "opaque": 0.25,
        "abusive": 0.0,
    }),
    "reward_table": (10, {
        "clear_ranges": 1.0,
        "vague_up_to": 0.4,
        "missing": 0.0,
    }),
    "response_behavior": (8, {
        "published_sla_met": 1.0,
        "responsive": 0.8,
        "slow": 0.4,
        "silent": 0.0,
    }),
    "triager_identity": (6, {
        "named_team": 1.0,
        "named_individual": 0.7,
        "anonymous": 0.0,
    }),
    "safe_harbor": (6, {
        "clear": 1.0,
        "vague": 0.4,
        "missing": 0.0,
    }),
    # program_age_months is numeric, scored in _age_points.
}
AGE_WEIGHT = 6
UNKNOWN_CREDIT = 0.25
KYC_UPFRONT_PENALTY = 5


def _age_points(months):
    if months is None:
        return AGE_WEIGHT * UNKNOWN_CREDIT, True
    if months >= 24:
        return float(AGE_WEIGHT), False
    if months >= 12:
        return AGE_WEIGHT * 0.75, False
    if months >= 6:
        return AGE_WEIGHT * 0.5, False
    if months >= 3:
        return AGE_WEIGHT * 0.3, False
    return AGE_WEIGHT * 0.1, False


def score_program(signals: dict) -> dict:
    """Score one program from verified signals. Returns a plain dict."""
    if not isinstance(signals, dict):
        raise ValueError("signals must be a JSON object")
    hosting = signals.get("hosting", "unknown")
    if hosting not in ("platform", "self_hosted", "unknown"):
        raise ValueError(f"bad hosting value: {hosting!r}")

    breakdown = {}
    missing = []
    total = 0.0
    for name, (weight, values) in RUBRIC.items():
        value = signals.get(name, "unknown")
        if value == "unknown":
            points = weight * UNKNOWN_CREDIT
            missing.append(name)
        elif value in values:
            points = weight * values[value]
        else:
            raise ValueError(
                f"bad {name} value: {value!r} "
                f"(expected one of {sorted(values)} or 'unknown')")
        breakdown[name] = round(points, 2)
        total += points

    age_points, age_missing = _age_points(signals.get("program_age_months"))
    breakdown["program_age"] = round(age_points, 2)
    total += age_points
    if age_missing:
        missing.append("program_age_months")

    flags = []
    fee = signals.get("fee", "unknown")
    if fee not in ("none", "fee", "unknown"):
        raise ValueError(f"bad fee value: {fee!r}")
    if fee == "fee":
        flags.append("fee_gate: program charges the hunter, skip "
                     "regardless of score")
    elif fee == "unknown":
        missing.append("fee")

    kyc = signals.get("kyc", "unknown")
    if kyc not in ("none", "payout_only", "upfront", "unknown"):
        raise ValueError(f"bad kyc value: {kyc!r}")
    if kyc == "upfront":
        total -= KYC_UPFRONT_PENALTY
        flags.append("kyc_upfront: identity demanded before any "
                     "report is even triaged")
    elif kyc == "unknown":
        missing.append("kyc")

    if signals.get("dup_close_pattern") == "abusive":
        flags.append("dup_close_abuse: valid reports closed as "
                     "duplicates without a citable earlier report")
    if signals.get("response_behavior") == "silent":
        flags.append("silent_triage: reports get no answer at all")
    if hosting == "self_hosted":
        if signals.get("referee") in ("none", "unknown", None):
            flags.append("self_hosted_no_referee: the project judges "
                         "its own reports, no appeal path")
        if (signals.get("payout_history") in ("none", "unknown", None)
                and signals.get("escrow") in ("none", "unknown", None)):
            flags.append("self_hosted_unproven_payer: no verified "
                         "payout and no escrow behind the reward table")
        if signals.get("triager_identity") == "anonymous":
            flags.append("anonymous_triager: nobody named stands "
                         "behind a close decision")

    total = max(0.0, min(100.0, total))
    if fee == "fee":
        band = "skip_fee_gate"
        recommendation = ("Skip. The fee gate from "
                          "contest-platform-playbook overrides trust.")
    elif total >= 75:
        band = "trusted"
        recommendation = ("Hunt at full depth. Expected value is "
                          "close to the reward table.")
    elif total >= 55:
        band = "proceed_eyes_open"
        recommendation = ("Hunt, but discount the reward table and "
                          "keep timestamped proof of submission.")
    elif total >= 35:
        band = "high_risk_timebox"
        recommendation = ("Timebox hard. Only bugs that fall out "
                          "cheaply; no deep multi-day chains.")
    else:
        band = "skip"
        recommendation = ("Skip. The likely outcome of a valid "
                          "report is a duplicate close or silence.")

    return {
        "score": round(total, 1),
        "band": band,
        "hosting": hosting,
        "breakdown": breakdown,
        "flags": flags,
        "missing_evidence": missing,
        "recommendation": recommendation,
    }


EXAMPLES = {
    "platform_program": {
        "hosting": "platform",
        "referee": "platform_mediation",
        "payout_history": "public_verified",
        "escrow": "platform_held",
        "dup_close_pattern": "transparent",
        "reward_table": "clear_ranges",
        "response_behavior": "published_sla_met",
        "triager_identity": "named_team",
        "safe_harbor": "clear",
        "program_age_months": 36,
        "fee": "none",
        "kyc": "payout_only",
    },
    "large_self_hosted": {
        "hosting": "self_hosted",
        "referee": "none",
        "payout_history": "public_verified",
        "escrow": "onchain_escrow",
        "dup_close_pattern": "normal",
        "reward_table": "clear_ranges",
        "response_behavior": "responsive",
        "triager_identity": "named_team",
        "safe_harbor": "clear",
        "program_age_months": 30,
        "fee": "none",
        "kyc": "payout_only",
    },
    "small_self_hosted": {
        "hosting": "self_hosted",
        "referee": "none",
        "payout_history": "none",
        "escrow": "none",
        "dup_close_pattern": "opaque",
        "reward_table": "vague_up_to",
        "response_behavior": "slow",
        "triager_identity": "anonymous",
        "safe_harbor": "vague",
        "program_age_months": 2,
        "fee": "none",
        "kyc": "unknown",
    },
}


def self_test() -> int:
    results = {name: score_program(sig) for name, sig in EXAMPLES.items()}
    for name, result in results.items():
        print(f"{name}: {result['score']} {result['band']}")
    assert results["platform_program"]["band"] == "trusted"
    assert results["large_self_hosted"]["score"] >= 55
    assert results["small_self_hosted"]["band"] in (
        "high_risk_timebox", "skip")
    print("self-test PASS")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    command = argv[0]
    if command == "self-test":
        return self_test()
    if command == "example":
        print(json.dumps(
            {name: score_program(sig) for name, sig in EXAMPLES.items()},
            indent=2))
        return 0
    if command == "score" and len(argv) == 2:
        raw = Path(argv[1]).read_text(encoding="utf-8")
        print(json.dumps(score_program(json.loads(raw)), indent=2))
        return 0
    print("usage: program_trust.py score <signals.json> | example | "
          "self-test", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
