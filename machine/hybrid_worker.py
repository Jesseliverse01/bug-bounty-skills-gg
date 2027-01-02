#!/usr/bin/env python3
"""Hybrid worker: autonomous loop, machine gates as hard stops.

The loop drives the recorded nine-stage pipeline on its own,
stage by stage, and writes every step into a hash-chained run
record it can stop and resume from. Autonomy is not declared
here. The granted level comes from loop_readiness: L1 stays
report-only, L2 runs assisted and stops for the owner before
draft, L3 runs unattended through draft. Draft is the end.
There is no submit stage and none gets added.

Gates sit inside the loop, not beside it. Empty scope refuses
before anything runs. The dupe check runs before hunt work and
again before draft; a likely duplicate stops the loop to pivot,
an empty corpus stays incomplete instead of reading clean. The
evidence stage needs the proof harness confirmed twice, attack
confirmed and control inert in both rounds, before draft can
open. The severity gate flags missing evidence beside the
claim; claimed severity stays verbatim, never overwritten,
never capped by a firm or platform table. CAPTCHA, phone, KYC,
and payment stop for the owner. Budget caps on steps, wall
time, tokens, and cost stop the loop and report; the worker
cannot raise its own cap.

Model tiering is by env var name only. Cheap slot carries
recon and swarm volume, strong slot carries verification and
proof judgement. Values never enter the record, only whether
the name is configured. Stage outcomes come from recorded
results or an injected executor; with neither, a stage is
NOT RUN and the loop stops there instead of inventing work.
Nothing here dials a target or submits anything.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import budget_governor  # noqa: E402
import hunt_value  # noqa: E402
import judge_rubric  # noqa: E402
import loop_readiness  # noqa: E402
import proof_harness  # noqa: E402
import receipts as receipts_mod  # noqa: E402

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
STAGES = hunt_value.PIPELINE_STAGES
CHEAP_STAGES = ("precheck", "bug-map", "hypothesis",
                "external-tools", "hunt")
OWNER_STOPS = ("captcha", "phone", "kyc", "payment")
TIER_ENV = {"cheap": "VULNEXGG_MODEL_CHEAP",
            "strong": "VULNEXGG_MODEL_STRONG"}
DEFAULT_CAPS = {"max_steps": 60, "max_wall_seconds": 14400,
                "max_tokens": 2_000_000, "max_cost": 50.0}
SEVERITY_EVIDENCE = ("impact", "repro_steps", "affected")


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _reject(reason):
    return {"verdict": "rejected", "reason": reason,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def tier_for(stage):
    """Cheap slot for volume, strong slot for judgement."""
    tier = "cheap" if stage in CHEAP_STAGES else "strong"
    env_name = TIER_ENV[tier]
    return {"tier": tier, "env_name": env_name,
            "configured": bool(os.environ.get(env_name))}


def severity_gate(finding):
    """Flag missing evidence beside the claim, never rewrite it."""
    finding = finding or {}
    claimed = finding.get("severity")
    flags = []
    if not claimed:
        flags.append("no claimed severity recorded")
    for field in SEVERITY_EVIDENCE:
        if not finding.get(field):
            flags.append(f"evidence missing: {field}")
    return {"verdict": "flagged" if flags else "clear",
            "claimed_severity": claimed,
            "severity": claimed, "severity_preserved": True,
            "flags": flags,
            "action": ("ask for evidence beside the claim"
                       if flags else "proceed"),
            "caps_applied": "none; independent researcher"}


def proof_gate(proof):
    """Verified only when both rounds confirm attack, inert control."""
    proof = proof or {}
    rounds = proof.get("rounds") or []
    if len(rounds) < 2:
        return {"verdict": "incomplete", "status": "NOT RUN",
                "proof": "NOT RUN",
                "reason": "two attack/control rounds required; "
                          f"has {len(rounds)}"}
    graded = [proof_harness.dual_run(r) for r in rounds[:2]]
    ok = all(g.get("verdict") == "confirmed" for g in graded)
    return {"verdict": "verified" if ok else "refuted",
            "proof": "dual-run-twice" if ok else "NOT RUN",
            "rounds": [g.get("verdict") for g in graded],
            "claimed_severity": proof.get("severity"),
            "severity_preserved": True}


def _caps(bundle):
    caps = {**DEFAULT_CAPS, **(bundle.get("caps") or {})}
    for name, value in caps.items():
        if not isinstance(value, (int, float)) or value <= 0:
            raise ValueError(f"cap {name} must be positive")
    return caps


def plan(bundle):
    """Loop plan under earned autonomy; empty scope refuses."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    scope = [str(h) for h in bundle.get("scope_hosts") or []]
    if not scope:
        return {"verdict": "refused", "mode": "stopped",
                "reason": "empty scope; fail-closed before "
                          "any stage runs",
                "findings": 0, "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    if "submit" in (bundle.get("stage_results") or {}):
        return _reject("no submit stage exists; the loop "
                       "stops at draft")
    try:
        caps = _caps(bundle)
    except ValueError as exc:
        return _reject(str(exc))
    level = loop_readiness.level_gate(bundle)
    granted = level["granted_level"]
    mode = {"L1": "report-only", "L2": "assisted",
            "L3": "unattended"}[granted]
    return {"verdict": "planned", "lane": bundle.get("lane"),
            "scope_hosts": scope, "mode": mode,
            "granted_level": granted,
            "earned_level": level["earned_level"],
            "level_blockers": level["blockers"],
            "caps": caps,
            "stages": [{"stage": s, **tier_for(s)}
                       for s in STAGES],
            "owner_checkpoint": ("before draft" if mode
                                 == "assisted" else None),
            "stops_at": "draft", "findings": 0,
            "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _entry(state, stage, decision, detail, usage=None):
    usage = usage or {}
    row = {"seq": len(state["entries"]) + 1, "stage": stage,
           "decision": decision, "detail": str(detail)[:500],
           **tier_for(stage),
           "usage": {"tokens": float(usage.get("tokens") or 0),
                     "cost": float(usage.get("cost") or 0),
                     "seconds": float(usage.get("seconds")
                                      or 0)},
           "prev": state["entries"][-1]["hash"]
           if state["entries"] else "genesis"}
    row["hash"] = _hash(row)[:16]
    state["entries"].append(row)
    book = receipts_mod.ReceiptBook(state.get("receipts"))
    book.add(receipts_mod.make_receipt(
        state.get("run_id") or "hybrid-run",
        f"{state.get('run_id') or 'hybrid-run'}:{row['seq']}",
        stage, decision, detail, usage=row["usage"]))
    state["receipts"] = book.to_dict()["receipts"]
    for key in ("tokens", "cost", "seconds"):
        state["usage"][key] += row["usage"][key]
    state["steps"] += 1
    return row


def _chain_ok(entries):
    prev = "genesis"
    for row in entries:
        body = {k: v for k, v in row.items() if k != "hash"}
        if row.get("prev") != prev or _hash(body)[:16] != row.get("hash"):
            return False
        prev = row["hash"]
    return True


def _budget_stop(state, caps):
    if state["steps"] >= caps["max_steps"]:
        return "max steps reached"
    if state["usage"]["seconds"] >= caps["max_wall_seconds"]:
        return "wall time cap reached"
    if state["usage"]["tokens"] >= caps["max_tokens"]:
        return "token cap reached"
    if state["usage"]["cost"] >= caps["max_cost"]:
        return "cost cap reached"
    return None


def _fresh_state(bundle, planned):
    run_id = bundle.get("run_id") or "hybrid-" + _hash(
        {"lane": bundle.get("lane"),
         "scope": planned["scope_hosts"]})[:12]
    return {"run_id": run_id, "receipts": [],
            "lane": bundle.get("lane"),
            "scope_hosts": planned["scope_hosts"],
            "mode": planned["mode"],
            "granted_level": planned["granted_level"],
            "caps": planned["caps"], "completed": [],
            "entries": [], "steps": 0,
            "usage": {"tokens": 0.0, "cost": 0.0,
                      "seconds": 0.0},
            "status": "running", "stop_reason": None,
            "proof": "NOT RUN", "draft_ready": False}


def run(bundle, executor=None, now=None):
    """Drive the loop; gates stop it, budget stops it, owner stops it.

    Stage outcomes come from bundle stage_results or an injected
    executor(stage, state) returning a result dict. A result
    carries status done/blocked, optional usage, and an optional
    owner_stop naming captcha, phone, kyc, or payment. Resume by
    passing a previous state back in bundle["state"]; the hash
    chain is verified before anything continues.
    """
    bundle = bundle or {}
    planned = plan(bundle)
    if planned["verdict"] != "planned":
        return planned
    state = bundle.get("state")
    if state:
        if not _chain_ok(state.get("entries") or []):
            return _reject("run record hash chain broken; "
                           "refusing to resume")
        state = json.loads(json.dumps(state))
        state["status"] = "running"
        state["stop_reason"] = None
    else:
        state = _fresh_state(bundle, planned)
    caps = planned["caps"]
    results = bundle.get("stage_results") or {}
    started = (now or time.time)()

    def stop(reason, status="stopped"):
        state["status"] = status
        state["stop_reason"] = reason
        return _report(state, planned)

    if bundle.get("kill_switch_on"):
        _entry(state, state["completed"][-1]
               if state["completed"] else STAGES[0],
               "stop", "kill switch on")
        return stop("kill switch on")
    if planned["mode"] == "report-only":
        for stage in STAGES:
            if stage not in state["completed"]:
                _entry(state, stage, "report-only",
                       "L1 report-only; stage planned, "
                       "NOT RUN")
        return stop("L1 report-only; autonomy is earned "
                    "from recorded runs", status="report-only")

    for stage in STAGES:
        if stage in state["completed"]:
            continue
        spent = _budget_stop(state, caps)
        if spent:
            _entry(state, stage, "stop", spent)
            return stop(spent + "; budget exhausted, "
                        "checkpoint written in state")
        if stage == "draft" and planned["mode"] == "assisted" \
                and not bundle.get("owner_approved_draft"):
            _entry(state, stage, "owner-checkpoint",
                   "L2 assisted stops before draft")
            return stop("L2 assisted: owner checkpoint "
                        "before draft",
                        status="awaiting-owner")
        gate = _stage_gate(stage, bundle, state)
        if gate is not None:
            decision, reason = gate
            _entry(state, stage, decision, reason)
            return stop(reason, status="gate-stopped")
        result = results.get(stage)
        if result is None and executor is not None:
            result = executor(stage, state)
        if not isinstance(result, dict):
            _entry(state, stage, "not-run",
                   "no recorded result and no executor; "
                   "NOT RUN, never invented")
            return stop(f"stage {stage} NOT RUN",
                        status="incomplete")
        owner_stop = str(result.get("owner_stop") or "").lower()
        if owner_stop in OWNER_STOPS:
            _entry(state, stage, "owner-stop",
                   f"{owner_stop} stops for the owner",
                   result.get("usage"))
            return stop(f"{owner_stop} hard stop for owner",
                        status="awaiting-owner")
        if result.get("status") not in ("done", "pass",
                                        "recorded"):
            _entry(state, stage, "blocked",
                   result.get("detail") or "stage blocked",
                   result.get("usage"))
            return stop(f"stage {stage} blocked: "
                        f"{result.get('detail') or 'no detail'}",
                        status="gate-stopped")
        _entry(state, stage, "done",
               result.get("detail") or "recorded",
               result.get("usage"))
        state["completed"].append(stage)
        if stage == "evidence":
            state["proof"] = "dual-run-twice"
        if stage == "draft":
            state["draft_ready"] = True
    state["wall_seconds"] = round((now or time.time)()
                                  - started, 3)
    state["status"] = "draft-ready"
    return _report(state, planned)


def _stage_gate(stage, bundle, state):
    """Hard stops evaluated before a stage may run."""
    if stage in ("precheck", "dupe-post"):
        candidate = bundle.get("candidate")
        if candidate is None:
            return ("gate-stop",
                    f"{stage}: no candidate recorded; dupe "
                    "check cannot read clean")
        dupe = hunt_value.semantic_dupe(
            candidate, bundle.get("corpus"))
        if dupe["verdict"] == "duplicate-likely":
            return ("gate-stop",
                    f"{stage}: duplicate-likely root cause; "
                    "pivot or differentiate before work")
        if dupe["verdict"] == "incomplete":
            return ("gate-stop",
                    f"{stage}: empty dupe corpus means "
                    "incomplete, not clean")
        state.setdefault("dupe", {})[stage] = dupe["verdict"]
    if stage == "evidence":
        gate = proof_gate(bundle.get("proof"))
        if gate["verdict"] != "verified":
            return ("gate-stop",
                    "evidence: proof not verified; attack "
                    "confirmed and control inert twice "
                    f"required ({gate['verdict']})")
    if stage == "peer-review":
        gate = severity_gate(bundle.get("finding"))
        state["severity_gate"] = gate
        state["judge_advisory"] = judge_rubric.score(
            {"finding": bundle.get("finding") or {}})
        if gate["verdict"] == "flagged":
            return ("gate-stop",
                    "peer-review: severity gate flagged, "
                    "ask for evidence beside the claim; "
                    "claimed severity preserved verbatim: "
                    + "; ".join(gate["flags"]))
    if stage == "draft" and state.get("proof") != "dual-run-twice":
        return ("gate-stop",
                "draft: proof not verified; draft gate "
                "stays closed")
    return None


def _report(state, planned):
    governor = budget_governor.check(
        {"tokens": planned["caps"]["max_tokens"],
         "minutes": planned["caps"]["max_wall_seconds"] / 60},
        {"tokens": state["usage"]["tokens"],
         "minutes": state["usage"]["seconds"] / 60})
    pipeline = hunt_value.recorded_pipeline({"stages": {
        s: {"status": "done"} for s in state["completed"]}})
    return {"verdict": state["status"], "lane": state["lane"],
            "mode": state["mode"],
            "granted_level": state["granted_level"],
            "completed": list(state["completed"]),
            "stop_reason": state["stop_reason"],
            "steps": state["steps"], "usage": state["usage"],
            "budget_state": governor["state"],
            "proof": state["proof"],
            "draft_ready": state["draft_ready"],
            "pipeline": pipeline,
            "entries": state["entries"],
            "receipts": state.get("receipts") or [],
            "judge_advisory": state.get("judge_advisory"),
            "lineage": state.get("lineage"),
            "state": state, "findings": 0,
            "submit": "owner-decision-only"}


def status(state):
    """Summarise a recorded run without continuing it."""
    state = state or {}
    entries = state.get("entries") or []
    return {"verdict": state.get("status") or "unknown",
            "lane": state.get("lane"),
            "mode": state.get("mode"),
            "granted_level": state.get("granted_level"),
            "completed": state.get("completed") or [],
            "remaining": [s for s in STAGES
                          if s not in
                          (state.get("completed") or [])],
            "steps": state.get("steps") or 0,
            "usage": state.get("usage"),
            "chain_ok": _chain_ok(entries),
            "receipts": len(state.get("receipts") or []),
            "proof": state.get("proof") or "NOT RUN",
            "draft_ready": bool(state.get("draft_ready")),
            "stop_reason": state.get("stop_reason"),
            "findings": 0, "submit": "owner-decision-only"}


def save_state(state, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2),
                    encoding="utf-8")
    return {"ok": True, "path": str(path),
            "entries": len(state.get("entries") or [])}


def load_state(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def auto_pipeline(bundle):
    """Plan plus one loop pass over recorded results."""
    bundle = bundle or {}
    planned = plan(bundle)
    if planned["verdict"] != "planned":
        return planned
    return {"verdict": "pipelined", "plan": planned,
            "run": run(bundle), "findings": 0,
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "plan", "run", "status", "auto"])
    parser.add_argument("--bundle", required=True,
                        help="path to JSON bundle")
    parser.add_argument("--state-out",
                        help="write resumable state here")
    args = parser.parse_args(argv)
    with open(args.bundle, encoding="utf-8") as handle:
        bundle = json.load(handle)
    if args.command == "status":
        out = status(bundle.get("state") or bundle)
    else:
        fn = {"plan": plan, "run": run,
              "auto": auto_pipeline}[args.command]
        out = fn(bundle)
    if args.state_out and isinstance(out.get("state"), dict):
        save_state(out["state"], args.state_out)
    print(json.dumps(out, indent=2, sort_keys=True,
                     default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
