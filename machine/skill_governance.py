#!/usr/bin/env python3
"""Skill corpus governance: audit, merge, strengthen, TDD gate.

Own-written patterns over hunter-supplied skill records. The
corpus is large enough that duplicate, stale, and oversized
skills cost recall precision and context. Nothing here edits,
merges, archives, or deletes a skill: every output is a
proposal the owner merges by hand. A new skill ships only
after its pressure scenarios pass; unrun scenarios stay
NOT RUN in the denominator, never clean.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
STALE_DAYS = 180
OVERSIZED_BYTES = 30000
OVERSIZED_LINES = 600
OVERLAP = 0.8
MIN_SCENARIOS = 3


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _reject(reason):
    return {"verdict": "rejected", "reason": reason,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _norm(text):
    return " ".join(re.findall(r"[a-z0-9]+", str(text).lower()))


def _set(row, key):
    return {_norm(v) for v in (row or {}).get(key) or [] if _norm(v)}


def _jaccard(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _skills(bundle):
    rows = []
    for row in (bundle or {}).get("skills") or []:
        row = row or {}
        name = str(row.get("name") or "").strip()
        if name:
            rows.append((name, row))
    return rows


def audit_corpus(bundle):
    """Audit skill records; proposals only, nothing auto-edited."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    skills = _skills(bundle)
    if not skills:
        return {"verdict": "incomplete", "reason": "empty corpus",
                "denominator": 0, "findings": 0,
                "proof": "NOT RUN"}
    issues = []
    for name, row in skills:
        if not _norm(row.get("description")):
            issues.append({"skill": name, "issue": "no-description"})
        if not _set(row, "triggers"):
            issues.append({"skill": name, "issue": "no-trigger"})
        if int(row.get("bytes") or 0) > OVERSIZED_BYTES or int(
                row.get("lines") or 0) > OVERSIZED_LINES:
            issues.append({"skill": name, "issue": "oversized",
                           "action": "split into references"})
        age = row.get("stale_days")
        if age is not None and int(age) > STALE_DAYS:
            issues.append({"skill": name, "issue": "stale",
                           "stale_days": int(age)})
        for linked in row.get("linked_missing") or []:
            issues.append({"skill": name, "issue": "linked-gap",
                           "linked": str(linked)})
    pairs = []
    for i, (name_a, row_a) in enumerate(skills):
        for name_b, row_b in skills[i + 1:]:
            desc_a = _norm(row_a.get("description"))
            if desc_a and desc_a == _norm(row_b.get("description")):
                pairs.append({"skills": [name_a, name_b],
                              "kind": "duplicate-description",
                              "overlap": 1.0})
                continue
            kw = _jaccard(_set(row_a, "keywords"),
                          _set(row_b, "keywords"))
            sec = _jaccard(_set(row_a, "sections"),
                           _set(row_b, "sections"))
            if kw >= OVERLAP or sec >= OVERLAP:
                pairs.append({
                    "skills": [name_a, name_b],
                    "kind": "keyword-overlap" if kw >= sec
                    else "section-overlap",
                    "overlap": round(max(kw, sec), 3)})
    return {"verdict": "audited", "denominator": len(skills),
            "issues": issues, "duplicate_pairs": pairs,
            "clean": len(skills) - len({i["skill"]
                                         for i in issues}),
            "findings": 0, "proof": "NOT RUN",
            "checkpoint": _hash([n for n, _ in skills])}


def merge_proposals(bundle):
    """Turn duplicate pairs into owner-merge proposals."""
    bundle = bundle or {}
    audit = audit_corpus(bundle)
    if audit["verdict"] != "audited":
        return audit
    by_name = dict(_skills(bundle))
    proposals = []
    for pair in audit["duplicate_pairs"]:
        a, b = pair["skills"]
        size_a = int(by_name[a].get("bytes") or 0)
        size_b = int(by_name[b].get("bytes") or 0)
        keep, archive = (a, b) if size_a >= size_b else (b, a)
        proposals.append({
            "keep": keep, "archive_candidate": archive,
            "kind": pair["kind"], "overlap": pair["overlap"],
            "action": "owner merges unique sections into keep, "
                      "then archives the other by hand",
            "auto": False})
    return {"verdict": "proposed", "proposals": proposals,
            "denominator": audit["denominator"],
            "findings": 0, "proof": "NOT RUN"}


def strengthen_proposals(bundle):
    """Pitfalls from real sessions become strengthen proposals."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    known = {name for name, _ in _skills(bundle)}
    proposals, dropped = [], []
    for row in bundle.get("pitfalls") or []:
        row = row or {}
        skill = str(row.get("skill") or "").strip()
        pitfall = str(row.get("pitfall") or "").strip()
        if not skill or not pitfall or (known and skill
                                        not in known):
            dropped.append({"skill": skill,
                            "reason": "unknown skill or empty"})
            continue
        proposals.append({
            "skill": skill, "pitfall": pitfall,
            "add": ["pitfall note",
                    str(row.get("verification")
                        or "verification step"),
                    str(row.get("trigger")
                        or "trigger condition")],
            "seen": int(row.get("seen") or 1),
            "action": "owner merges into the skill by hand",
            "auto": False})
    proposals.sort(key=lambda p: -p["seen"])
    return {"verdict": "proposed", "proposals": proposals,
            "dropped": dropped, "findings": 0,
            "proof": "NOT RUN"}


def tdd_gate(bundle):
    """A new skill ships only after pressure scenarios pass."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    cand = bundle.get("candidate") or {}
    name = str(cand.get("name") or "").strip()
    scenarios = cand.get("pressure_scenarios") or []
    blockers = []
    if not name:
        blockers.append("candidate name required")
    if not _norm(cand.get("description")):
        blockers.append("description with trigger required")
    if not _set(cand, "triggers"):
        blockers.append("trigger condition required")
    if int(cand.get("bytes") or 0) > OVERSIZED_BYTES:
        blockers.append("oversized; split into references")
    desc = _norm(cand.get("description"))
    for other, row in _skills(bundle):
        if desc and desc == _norm(row.get("description")):
            blockers.append("duplicate description of " + other)
    ran = [s for s in scenarios if (s or {}).get("passed")
           is not None]
    failed = [str((s or {}).get("prompt") or "")
              for s in ran if not s.get("passed")]
    if len(scenarios) < MIN_SCENARIOS:
        blockers.append("at least %d pressure scenarios"
                        % MIN_SCENARIOS)
    if failed:
        blockers.append("failed scenarios: " + "; ".join(failed))
    if blockers:
        verdict = "blocked"
    elif len(ran) < len(scenarios):
        verdict = "not-run"
    else:
        verdict = "deploy-ready"
    return {"verdict": verdict, "candidate": name,
            "blockers": blockers,
            "scenarios": len(scenarios), "ran": len(ran),
            "denominator": len(scenarios),
            "proof": "NOT RUN" if verdict != "deploy-ready"
            else "recorded",
            "findings": 0, "auto": False}


def auto_pipeline(bundle):
    bundle = bundle or {}
    return {"audit": audit_corpus(bundle),
            "merge": merge_proposals(bundle),
            "strengthen": strengthen_proposals(bundle),
            "tdd": tdd_gate(bundle),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=(
        "audit", "merge", "strengthen", "tdd", "auto"))
    parser.add_argument("--bundle", default="-")
    args = parser.parse_args(argv)
    raw = sys.stdin.read() if args.bundle == "-" else open(
        args.bundle).read()
    bundle = json.loads(raw or "{}")
    fn = {"audit": audit_corpus, "merge": merge_proposals,
          "strengthen": strengthen_proposals, "tdd": tdd_gate,
          "auto": auto_pipeline}[args.command]
    print(json.dumps(fn(bundle), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
