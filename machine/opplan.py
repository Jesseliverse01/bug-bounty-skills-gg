#!/usr/bin/env python3
"""OPPLAN, fresh-context dispatch, model tiers, defend loop.

Patterns adapted from BitterSecurity/Decepticon (Apache-2.0):
operator-approved rules of engagement and an operations plan
before work starts, one fresh context per objective so lanes do
not leak into each other, model-tier routing so cheap work runs
on cheap models, and an attack, defend, verify loop that closes
a finding with its fix. The C2, lateral movement, and heavy
platform stack were not taken. This file plans and records; it
fires no requests.

Usage:
  opplan.py plan --target URL --scope scope.txt --out opplan.json
  opplan.py dispatch opplan.json
  opplan.py defend finding.json
"""
import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scopeguard import Scope  # noqa: E402

MODEL_TIERS = {
    "eco": {"use": "recon triage, dedupe, formatting, lint",
            "rule": "deterministic code first, small model second"},
    "standard": {"use": "hypothesis ranking, lane execution",
                 "rule": "default hunting tier"},
    "max": {"use": "peer review, severity calls, report writing",
            "rule": "strongest model, fewest calls"},
}
LANE_TIER = {"recon": "eco", "exposure": "eco", "jsast": "eco",
             "idor": "standard", "xss": "standard",
             "graphql": "standard", "race": "standard",
             "deep-crawl": "standard", "formal": "max",
             "peer-review": "max", "report": "max"}


def _attribution(handle):
    """Attribution discipline: identifiable, never impersonating.

    Defender catalogs match fixed framework markers; a bounty
    hunter sends the opposite, a named researcher header where
    the program allows it, checked by self_fingerprint.
    """
    from self_fingerprint import attribution_headers, check_headers
    headers = attribution_headers(handle)
    verdict = check_headers(headers)
    return {"headers": headers,
            "self_fingerprint_verdict": verdict["verdict"],
            "rule": "send on every lane where the program allows "
                    "it; a handle only, never a credential"}


def build_opplan(target, scope_file, goal="", lanes=None,
                 rate_per_sec=5, researcher_header="",
                 researcher_handle=""):
    scope = Scope.from_file(scope_file)
    decision = scope.check(target)
    if not decision.allowed:
        return {"ok": False,
                "reason": f"target out of scope: {decision.reason}"}
    lanes = list(lanes or LANE_TIER)
    objectives = []
    for lane in lanes:
        objectives.append({
            "id": hashlib.sha256(
                f"{target}|{lane}".encode()).hexdigest()[:12],
            "lane": lane,
            "tier": LANE_TIER.get(lane, "standard"),
            "fresh_context": True,
            "kill_criteria": "two clean passes or budget spent",
            "status": "pending"})
    plan = {
        "opplan_version": 1,
        "created_at": int(time.time()),
        "target": target,
        "goal": goal or "find payable Critical or High bugs",
        "roe": {
            "scope_file": str(scope_file),
            "rate_per_sec": rate_per_sec,
            "researcher_header": researcher_header,
            "attribution": _attribution(researcher_handle),
            "stop_on_429": "honor Retry-After, then stop lane",
            "mutating": "human approval before first write",
            "submit": "owner only, no code path",
            "spend": "owner only, no code path",
        },
        "objectives": objectives,
        "model_tiers": MODEL_TIERS,
    }
    plan["opplan_sha256"] = hashlib.sha256(json.dumps(
        plan, sort_keys=True).encode()).hexdigest()
    return {"ok": True, "opplan": plan}


def _roe_core(plan):
    """The parts an approval actually binds: target, RoE, lanes."""
    return {"target": plan.get("target"),
            "goal": plan.get("goal"),
            "roe": plan.get("roe"),
            "objectives": [
                {"id": o.get("id"), "lane": o.get("lane")}
                for o in plan.get("objectives", [])]}


def sign_roe(plan, approver):
    """Hash-lock an approved OPPLAN (s-b-repo/openhack pattern).

    Approval binds the exact RoE core. Any later edit to target,
    scope, rate, or lanes changes the hash and verify_roe blocks
    execution until the owner approves the new text.
    """
    if not str(approver).strip():
        return {"ok": False, "reason": "approver required"}
    digest = hashlib.sha256(json.dumps(
        _roe_core(plan), sort_keys=True).encode()).hexdigest()
    plan["roe_signature"] = {"approver": approver,
                             "signed_at": int(time.time()),
                             "roe_sha256": digest}
    return {"ok": True, "roe_sha256": digest, "approver": approver}


def verify_roe(plan):
    signature = plan.get("roe_signature") or {}
    expected = signature.get("roe_sha256")
    if not expected:
        return {"ok": False, "reason": "OPPLAN has no signed RoE; "
                                       "owner approval required"}
    digest = hashlib.sha256(json.dumps(
        _roe_core(plan), sort_keys=True).encode()).hexdigest()
    if digest != expected:
        return {"ok": False,
                "reason": "RoE changed after approval; execution "
                          "blocked until re-approved",
                "signed_sha256": expected, "current_sha256": digest}
    return {"ok": True, "approver": signature.get("approver"),
            "roe_sha256": digest}


def dispatch_packets(plan):
    """One self-contained packet per objective, fresh context."""
    if plan.get("roe_signature"):
        check = verify_roe(plan)
        if not check["ok"]:
            return check
    packets = []
    for obj in plan["objectives"]:
        packets.append({
            "objective_id": obj["id"],
            "lane": obj["lane"],
            "tier": obj["tier"],
            "context": {
                "target": plan["target"],
                "goal": plan["goal"],
                "roe": plan["roe"],
                "kill_criteria": obj["kill_criteria"],
            },
            "context_isolation":
                "no facts from other objectives; report facts "
                "back to the attack graph, not sideways",
        })
    return {"ok": True, "packets": packets}


def defend_loop(finding):
    """Attack, defend, verify record for one candidate."""
    title = str(finding.get("title", "")).strip()
    if not title:
        return {"ok": False, "reason": "finding needs a title"}
    return {"ok": True, "loop": {
        "attack": {"title": title,
                   "impact": finding.get("impact", ""),
                   "negative_control":
                       finding.get("negative_control", "")},
        "defend": {
            "fix": finding.get("fix",
                               "owner writes the fix; record it "
                               "here before retest"),
            "regression_test":
                "the proof capsule recipe becomes the "
                "regression test"},
        "verify": {
            "method": "replay the proof capsule after the fix; "
                      "oracle must stop hitting while the "
                      "control stays inert",
            "status": "pending"},
    }}


def changed_verdicts(before, after):
    """Only cases whose verdict changed, 0security eval pattern.

    before/after: {case_id: verdict}. Returns changed rows plus
    counts, so a prompt or model change is judged on what moved,
    not on re-reading every case.
    """
    changed = []
    for case in sorted(set(before) | set(after)):
        old, new = before.get(case), after.get(case)
        if old != new:
            changed.append({"case": case, "before": old,
                            "after": new})
    return {"ok": True, "changed": changed,
            "changed_count": len(changed),
            "total": len(set(before) | set(after))}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--target", required=True)
    p.add_argument("--scope", required=True)
    p.add_argument("--goal", default="")
    p.add_argument("--out")
    p = sub.add_parser("dispatch")
    p.add_argument("plan")
    p = sub.add_parser("defend")
    p.add_argument("finding")
    args = parser.parse_args(argv)
    if args.cmd == "plan":
        result = build_opplan(args.target, args.scope, args.goal)
        if result["ok"] and args.out:
            Path(args.out).write_text(
                json.dumps(result["opplan"], indent=2))
            result = {"ok": True, "out": args.out,
                      "objectives":
                          len(result["opplan"]["objectives"])}
    elif args.cmd == "dispatch":
        plan = json.loads(Path(args.plan).read_text())
        result = dispatch_packets(plan)
    else:
        finding = json.loads(Path(args.finding).read_text())
        result = defend_loop(finding)
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
