#!/usr/bin/env python3
"""Outcome ledger: triage results feed back into hypothesis ranking.

Every closed report is one line of JSONL: what class it was, what
the program said, what it paid. The ledger turns that history into
a per-class weight, so classes that keep dying as duplicates sink
and classes that keep getting accepted rise. Without this loop the
machine ranks every hunt like it is the first one.

Weights use Bayesian smoothing (a prior of 2 accepted / 2 not), so
one lucky or unlucky report cannot swing a class. The multiplier is
clamped to 0.7-1.3: history nudges the ranking, it never vetoes a
hypothesis on its own. Duplicate rate drags separately, because a
class can be real and still be crowded.

Usage:
    outcome_ledger.py record ledger.jsonl --class idor \
        --verdict duplicate --program example --severity high
    outcome_ledger.py weights ledger.jsonl
    outcome_ledger.py apply ledger.jsonl hypotheses.json
    outcome_ledger.py self-test
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def _redact(text):
    try:
        import stitch
        return stitch.redact_text(text)
    except Exception:
        return text


VERDICTS = ("accepted", "paid", "duplicate", "informative",
            "rejected", "not_applicable")
POSITIVE = ("accepted", "paid")
PRIOR_POS, PRIOR_NEG = 2.0, 2.0
MIN_MULT, MAX_MULT = 0.7, 1.3


def validate_outcome(entry):
    if not isinstance(entry, dict):
        raise ValueError("outcome must be a JSON object")
    cls = str(entry.get("class") or "").strip()
    verdict = str(entry.get("verdict") or "").strip().lower()
    if not cls:
        raise ValueError("outcome needs a class")
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {', '.join(VERDICTS)}")
    payout = entry.get("payout_usd", 0)
    if not isinstance(payout, (int, float)) or payout < 0:
        raise ValueError("payout_usd must be a non-negative number")
    return {"class": cls, "verdict": verdict,
            "program": str(entry.get("program") or ""),
            "severity": str(entry.get("severity") or "").lower(),
            "payout_usd": float(payout),
            "hypothesis_score": entry.get("hypothesis_score"),
            "hunt_id": str(entry.get("hunt_id") or ""),
            "note": _redact(str(entry.get("note") or ""))}


def record(path, entry):
    clean = validate_outcome(entry)
    import stitch
    stitch.append_jsonl(path, clean)
    return clean


def load(path):
    p = Path(path)
    if not p.is_file():
        return []
    entries = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            entries.append(validate_outcome(json.loads(line)))
    return entries


def class_weights(entries):
    """Per-class multiplier plus the counts behind it."""
    stats = {}
    for e in entries:
        s = stats.setdefault(e["class"], {"n": 0, "positive": 0,
                                          "duplicate": 0,
                                          "payout_usd": 0.0})
        s["n"] += 1
        s["positive"] += e["verdict"] in POSITIVE
        s["duplicate"] += e["verdict"] == "duplicate"
        s["payout_usd"] += e["payout_usd"]
    weights = {}
    for cls, s in sorted(stats.items()):
        rate = (s["positive"] + PRIOR_POS) / (
            s["n"] + PRIOR_POS + PRIOR_NEG)
        dupe_rate = s["duplicate"] / s["n"]
        mult = 0.7 + 0.6 * rate - 0.15 * dupe_rate
        weights[cls] = {
            **s,
            "acceptance_rate_smoothed": round(rate, 4),
            "duplicate_rate": round(dupe_rate, 4),
            "multiplier": round(max(MIN_MULT, min(MAX_MULT, mult)), 4),
        }
    return weights


def apply_to_hypotheses(hypotheses, entries):
    """Adjust scores in place order; returns re-ranked list."""
    weights = class_weights(entries)
    adjusted = []
    for hyp in hypotheses:
        hyp = dict(hyp)
        w = weights.get(hyp.get("class"))
        mult = w["multiplier"] if w else 1.0
        base = float(hyp.get("score") or 0)
        hyp["score_before_outcomes"] = base
        hyp["outcome_multiplier"] = mult
        hyp["score"] = round(max(0.0, min(100.0, base * mult)), 2)
        if w:
            hyp["outcome_evidence"] = (
                f"{w['positive']}/{w['n']} accepted, "
                f"{w['duplicate']} duplicate in ledger")
        adjusted.append(hyp)
    adjusted.sort(key=lambda h: (-h["score"], str(h.get("id", ""))))
    for rank, hyp in enumerate(adjusted, 1):
        hyp["rank"] = rank
    return adjusted


def summary(entries):
    weights = class_weights(entries)
    return {"outcomes": len(entries),
            "paid_usd": round(sum(e["payout_usd"] for e in entries), 2),
            "classes": weights}


def self_test():
    entries = ([{"class": "idor", "verdict": "duplicate"}] * 6
               + [{"class": "idor", "verdict": "accepted"}]
               + [{"class": "reentrancy", "verdict": "paid",
                   "payout_usd": 5000}] * 4)
    entries = [validate_outcome(e) for e in entries]
    w = class_weights(entries)
    hyps = [{"id": "a", "class": "idor", "score": 80},
            {"id": "b", "class": "reentrancy", "score": 70},
            {"id": "c", "class": "unknown-class", "score": 60}]
    ranked = apply_to_hypotheses(hyps, entries)
    checks = [
        ("crowded class sinks", w["idor"]["multiplier"] < 1.0),
        ("paying class rises", w["reentrancy"]["multiplier"] > 1.0),
        ("multiplier clamped",
         all(MIN_MULT <= v["multiplier"] <= MAX_MULT
             for v in w.values())),
        ("re-rank puts paying class first", ranked[0]["id"] == "b"),
        ("unseen class untouched",
         [h for h in ranked if h["id"] == "c"][0]["score"] == 60),
    ]
    for label, ok in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
    print(f"self-test: {sum(ok for _, ok in checks)}/{len(checks)} PASS")
    return 0 if all(ok for _, ok in checks) else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        return 2
    cmd, rest = argv[0], argv[1:]
    try:
        if cmd == "self-test":
            return self_test()
        if cmd == "record" and rest:
            entry = {}
            it = iter(rest[1:])
            for flag in it:
                key = flag.lstrip("-").replace("-", "_")
                entry[key] = next(it)
            if "payout_usd" in entry:
                entry["payout_usd"] = float(entry["payout_usd"])
            print(json.dumps(record(rest[0], entry), indent=2))
            return 0
        if cmd == "weights" and rest:
            print(json.dumps(summary(load(rest[0])), indent=2))
            return 0
        if cmd == "apply" and len(rest) == 2:
            doc = json.loads(Path(rest[1]).read_text(encoding="utf-8"))
            hyps = doc["hypotheses"] if isinstance(doc, dict) else doc
            print(json.dumps(
                apply_to_hypotheses(hyps, load(rest[0])), indent=2))
            return 0
    except (ValueError, KeyError, StopIteration,
            json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
