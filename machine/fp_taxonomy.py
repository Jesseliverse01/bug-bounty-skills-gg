#!/usr/bin/env python3
"""False-positive taxonomy: every FP becomes a validation rule.

A false positive that only gets deleted teaches nothing. Classify
why it fired, count repeats, and when a cause repeats past the
threshold, emit a concrete validation-gate rule for it. The rule
text is a proposal for the hunt owner to adopt, not an automatic
edit to the gate.

Causes:
    reflection_without_execution  reflected, never ran
    auth_boundary_misread         own account, no boundary crossed
    intended_behavior             documented or by-design behavior
    stale_surface                 endpoint or code no longer live
    test_fixture                  seed, mock, or test-only data
    scanner_pattern_match         pattern fired, context safe
    duplicate_root_cause          same root cause, second symptom
    impact_overclaim              real bug, impact inflated
    environment_artifact          lab or proxy artifact, not target

Usage:
    fp_taxonomy.py classify finding.json
    fp_taxonomy.py rules fps.jsonl [--threshold 3]
    fp_taxonomy.py self-test
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

CAUSES = {
    "reflection_without_execution": (
        ("reflected", "reflection", "not executed", "no execution",
         "escaped", "encoded output"),
        "require browser execution evidence for XSS-class claims, "
        "reflection alone blocks at the gate"),
    "auth_boundary_misread": (
        ("own account", "own data", "self only", "no boundary",
         "same user"),
        "require a second-account victim read for IDOR-class "
        "claims before validation passes"),
    "intended_behavior": (
        ("by design", "intended", "documented behavior",
         "expected behavior"),
        "check program docs and known-issues before validation; "
        "cite the doc line or drop the claim"),
    "stale_surface": (
        ("deprecated", "removed", "no longer", "dead endpoint",
         "404 now"),
        "re-probe the surface at validation time; stale evidence "
        "older than the hunt start blocks"),
    "test_fixture": (
        ("test data", "seed", "mock", "fixture", "staging only"),
        "require production-surface evidence; test and seed data "
        "cannot carry impact"),
    "scanner_pattern_match": (
        ("scanner", "pattern match", "false positive from tool",
         "nuclei", "semgrep"),
        "scanner output is a hypothesis, never evidence; require "
        "manual reproduction in the record"),
    "duplicate_root_cause": (
        ("same root cause", "same bug", "duplicate of"),
        "run dupe_predict against open findings in the same hunt; "
        "same root cause merges into one report"),
    "impact_overclaim": (
        ("overclaim", "impact inflated", "speculative impact",
         "could theoretically"),
        "impact_quantification must match demonstrated impact; "
        "speculative wording downgrades or blocks"),
    "environment_artifact": (
        ("lab artifact", "proxy artifact", "local only",
         "my environment"),
        "reproduce outside the lab setup before validation; "
        "environment-only effects block"),
}
DEFAULT_THRESHOLD = 3


def classify(finding):
    """Best-cause guess from the finding text, with the evidence."""
    text = " ".join(str(finding.get(k) or "") for k in
                    ("title", "note", "reason", "triage_note",
                     "description")).lower()
    hits = []
    for cause, (needles, _rule) in CAUSES.items():
        matched = [n for n in needles if n in text]
        if matched:
            hits.append((len(matched), cause, matched))
    if not hits:
        return {"cause": "unclassified", "matched": [],
                "rule": None}
    hits.sort(reverse=True)
    cause = hits[0][1]
    return {"cause": cause, "matched": hits[0][2],
            "rule": CAUSES[cause][1]}


def propose_rules(entries, threshold=DEFAULT_THRESHOLD):
    """Causes repeated past threshold become gate-rule proposals."""
    counts = {}
    for entry in entries:
        cause = entry.get("cause") or classify(entry)["cause"]
        if cause in CAUSES:
            counts[cause] = counts.get(cause, 0) + 1
    proposals = []
    for cause, count in sorted(counts.items(),
                               key=lambda kv: -kv[1]):
        if count >= threshold:
            proposals.append({"cause": cause, "count": count,
                              "proposed_rule": CAUSES[cause][1]})
    return {"counts": counts, "threshold": threshold,
            "proposals": proposals}


def self_test():
    fp = {"title": "Reflected input in search",
          "triage_note": "reflected but escaped, no execution"}
    entries = [{"cause": "scanner_pattern_match"}] * 3 \
        + [{"cause": "stale_surface"}]
    result = propose_rules(entries)
    checks = [
        ("classifies reflection FP",
         classify(fp)["cause"] == "reflection_without_execution"),
        ("repeat cause proposes rule",
         len(result["proposals"]) == 1
         and result["proposals"][0]["cause"]
         == "scanner_pattern_match"),
        ("single FP proposes nothing",
         propose_rules(entries[:1])["proposals"] == []),
        ("unknown text unclassified",
         classify({"title": "something odd"})["cause"]
         == "unclassified"),
    ]
    for label, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}")
    print(f"self-test: {sum(p for _, p in checks)}/{len(checks)} PASS")
    return 0 if all(p for _, p in checks) else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["self-test"]:
        return self_test()
    try:
        if len(argv) == 2 and argv[0] == "classify":
            doc = json.loads(Path(argv[1]).read_text())
            print(json.dumps(classify(doc), indent=2))
            return 0
        if len(argv) >= 2 and argv[0] == "rules":
            threshold = DEFAULT_THRESHOLD
            if "--threshold" in argv:
                threshold = int(argv[argv.index("--threshold") + 1])
            entries = [json.loads(line) for line in
                       Path(argv[1]).read_text().splitlines()
                       if line.strip()]
            print(json.dumps(propose_rules(entries, threshold),
                             indent=2))
            return 0
    except (OSError, ValueError, IndexError,
            json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
