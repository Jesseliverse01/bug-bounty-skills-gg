#!/usr/bin/env python3
"""Loop readiness governance: earn autonomy, do not declare it.

A hunting lane climbs L1 report-only, L2 assisted, L3
unattended only on recorded evidence: verifier accuracy over
recent runs, weighted toward the newest, spanning enough
days, with a kill switch present. Files on disk earn almost
nothing. State older than thirty days is rot, not readiness.
Attempts are capped per item in a ledger and escalate to the
owner instead of retrying forever. A daily budget switches
the loop report-only at eighty percent and stops it at the
cap, and the agent cannot raise its own cap. Prose rules and
machine policy are checked for divergence and reported, never
auto-rewritten. Offline and own-written over hunter records;
nothing here dials a target or submits anything.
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
LEVELS = ("L1", "L2", "L3")
# Promotion bars: recorded runs, weighted accuracy, day span.
BARS = {"L2": {"runs": 5, "accuracy": 0.8, "span_days": 1},
        "L3": {"runs": 20, "accuracy": 0.9, "span_days": 7}}
STALE_DAYS = 30
DEFAULT_ATTEMPT_CAP = 3
REPORT_ONLY_AT = 0.8


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _reject(reason):
    return {"verdict": "rejected", "reason": reason,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _runs(bundle):
    rows = []
    for row in (bundle or {}).get("runs") or []:
        row = row or {}
        if "verifier_correct" in row:
            rows.append(row)
    return rows


def _weighted_accuracy(runs):
    """Recent runs weigh more: weight halves every 7 days."""
    total = correct = 0.0
    for row in runs:
        age = max(0.0, float(row.get("age_days") or 0))
        weight = 0.5 ** (age / 7.0)
        total += weight
        if row.get("verifier_correct"):
            correct += weight
    if not total:
        return None
    return round(correct / total, 4)


def _span_days(runs):
    ages = [float(r.get("age_days") or 0) for r in runs]
    return round(max(ages) - min(ages), 2) if ages else 0


def level_gate(bundle):
    """Earned level from recorded runs; request alone earns L1."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    runs = _runs(bundle)
    accuracy = _weighted_accuracy(runs)
    span = _span_days(runs)
    state_age = bundle.get("state_age_days")
    blockers = []
    earned = "L1"
    for level in ("L2", "L3"):
        bar = BARS[level]
        ok = (len(runs) >= bar["runs"]
              and accuracy is not None
              and accuracy >= bar["accuracy"]
              and span >= bar["span_days"])
        if level == "L3":
            if not bundle.get("kill_switch"):
                ok = False
                blockers.append("no kill switch recorded")
            if state_age is not None and float(state_age) > STALE_DAYS:
                ok = False
                blockers.append("state older than 30 days is rot")
            if any(r.get("critical_failure") for r in runs):
                ok = False
                blockers.append("unresolved critical failure in runs")
        if ok:
            earned = level
        else:
            if len(runs) < bar["runs"]:
                blockers.append(
                    f"{level} needs {bar['runs']} recorded runs, "
                    f"has {len(runs)}")
            if accuracy is None or accuracy < bar["accuracy"]:
                blockers.append(
                    f"{level} needs weighted verifier accuracy "
                    f">= {bar['accuracy']}, has {accuracy}")
            if span < bar["span_days"]:
                blockers.append(
                    f"{level} needs runs spanning "
                    f"{bar['span_days']}d, has {span}d")
            break
    requested = str(bundle.get("requested_level") or "L1").upper()
    if requested not in LEVELS:
        requested = "L1"
    granted = LEVELS[min(LEVELS.index(requested),
                         LEVELS.index(earned))]
    return {"verdict": "levelled", "lane": bundle.get("lane"),
            "requested_level": requested, "earned_level": earned,
            "granted_level": granted,
            "recorded_runs": len(runs),
            "weighted_accuracy": accuracy,
            "span_days": span, "blockers": blockers,
            "denominator": len(runs),
            "proof": "NOT RUN" if not runs else "runs-recorded",
            "findings": 0, "submit": "owner-decision-only"}


def audit_score(bundle):
    """Readiness score: recent runs dominate, files barely count."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    runs = _runs(bundle)
    accuracy = _weighted_accuracy(runs)
    level = level_gate(bundle)
    run_points = 70.0 * (accuracy or 0.0)
    volume_points = 20.0 * min(1.0, len(runs) / BARS["L3"]["runs"])
    files = bundle.get("files_present") or []
    file_points = 10.0 * min(1.0, len(files) / 5.0)
    score = run_points + volume_points + file_points
    state_age = bundle.get("state_age_days")
    rot = state_age is not None and float(state_age) > STALE_DAYS
    if rot:
        score = min(score, 40.0)
    return {"verdict": "audited", "lane": bundle.get("lane"),
            "score": round(score, 1),
            "earned_level": level["earned_level"],
            "weighted_accuracy": accuracy,
            "recorded_runs": len(runs),
            "points": {"runs": round(run_points, 1),
                       "volume": round(volume_points, 1),
                       "files": round(file_points, 1)},
            "state_rot": rot,
            "basis": "recent recorded runs outweigh files on disk",
            "denominator": len(runs),
            "proof": "NOT RUN" if not runs else "runs-recorded",
            "findings": 0, "submit": "owner-decision-only"}


def state_rot(bundle):
    """Prune resolved, flag stale, validate ids, check the log."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    live = {str(x) for x in bundle.get("live_ids") or []}
    keep, prune, stale, unknown = [], [], [], []
    for row in bundle.get("state_items") or []:
        row = row or {}
        item_id = str(row.get("id") or "")
        if not item_id:
            continue
        age = float(row.get("age_days") or 0)
        if row.get("resolved"):
            prune.append(item_id)
        elif age > STALE_DAYS:
            stale.append(item_id)
        elif live and item_id not in live:
            unknown.append(item_id)
        else:
            keep.append(item_id)
    log = bundle.get("run_log") or []
    seqs = [int(r.get("seq") or 0) for r in log if isinstance(r, dict)]
    append_only = seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    return {"verdict": "checked", "keep": keep, "prune": prune,
            "stale": stale, "unknown_ids": unknown,
            "run_log_append_only": append_only,
            "denominator": len(keep) + len(prune) + len(stale)
            + len(unknown),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def attempt_ledger(bundle):
    """Mechanical per-item attempt cap; cap means escalate."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    cap = int(bundle.get("attempt_cap") or DEFAULT_ATTEMPT_CAP)
    allowed, escalate = [], []
    for row in bundle.get("items") or []:
        row = row or {}
        item_id = str(row.get("id") or "")
        if not item_id:
            continue
        attempts = int(row.get("attempts") or 0)
        entry = {"id": item_id, "attempts": attempts, "cap": cap,
                 "remaining": max(0, cap - attempts)}
        if attempts >= cap:
            escalate.append({**entry, "next": "owner-escalation",
                             "retry_allowed": False})
        else:
            allowed.append({**entry, "retry_allowed": True})
    return {"verdict": "ledgered", "cap": cap, "allowed": allowed,
            "escalate": escalate,
            "denominator": len(allowed) + len(escalate),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def budget_guard(bundle):
    """Daily cap, report-only at 80%, kill switch, no self-raise."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    cap = float(bundle.get("daily_cap") or 0)
    spent = float(bundle.get("spent_today") or 0)
    if cap <= 0:
        return {"verdict": "incomplete",
                "reason": "no daily cap recorded; fail-closed",
                "mode": "report-only", "findings": 0,
                "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    raise_req = bundle.get("cap_raise") or {}
    raise_verdict = None
    if raise_req:
        if raise_req.get("owner_approved"):
            raise_verdict = "owner-approved-raise-recorded"
        else:
            raise_verdict = "rejected-agent-cannot-self-raise-cap"
    fraction = spent / cap
    if bundle.get("kill_switch_on"):
        mode, stop = "stopped", "kill-switch"
    elif fraction >= 1.0:
        mode, stop = "stopped", "daily-cap-reached"
    elif fraction >= REPORT_ONLY_AT:
        mode, stop = "report-only", "eighty-percent-of-cap"
    else:
        mode, stop = "normal", None
    return {"verdict": "guarded", "mode": mode, "stop": stop,
            "daily_cap": cap, "spent_today": spent,
            "fraction": round(fraction, 4),
            "cap_raise": raise_verdict,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def gate_sync(bundle):
    """Prose rules vs machine policy divergence, report only."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    prose = bundle.get("prose_rules") or {}
    policy = bundle.get("policy") or {}
    divergences = []
    for key in sorted(set(prose) | set(policy)):
        if prose.get(key) != policy.get(key):
            divergences.append({"key": key,
                                "prose": prose.get(key),
                                "policy": policy.get(key)})
    return {"verdict": "in-sync" if not divergences else "diverged",
            "divergences": divergences,
            "action": "report-only; never auto-rewrite either side",
            "denominator": len(set(prose) | set(policy)),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    parts = {"level": level_gate(bundle),
             "audit": audit_score(bundle),
             "state": state_rot(bundle),
             "attempts": attempt_ledger(bundle),
             "budget": budget_guard(bundle),
             "gate_sync": gate_sync(bundle)}
    return {"verdict": "pipelined", **parts,
            "record_hash": _hash(parts),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "level", "audit", "state", "attempts", "budget",
        "sync", "auto"])
    parser.add_argument("--bundle", required=True,
                        help="path to JSON bundle")
    args = parser.parse_args(argv)
    with open(args.bundle, encoding="utf-8") as handle:
        bundle = json.load(handle)
    fn = {"level": level_gate, "audit": audit_score,
          "state": state_rot, "attempts": attempt_ledger,
          "budget": budget_guard, "sync": gate_sync,
          "auto": auto_pipeline}[args.command]
    print(json.dumps(fn(bundle), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
