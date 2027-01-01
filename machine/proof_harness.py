#!/usr/bin/env python3
"""Proof harness patterns, own-written from OpenHack comparison.

Benefit: fewer false positives reach a draft. A lead must pass
review, fresh replay, and a dual-run where attack succeeds and
the nearest legitimate control fails. Authorization gets a fixed
two-account pass. Egress, consent, marker, checkpoint, spend,
time, and coverage are recorded fail-closed.

Stdlib only. Nothing dials, executes a PoC, starts Docker, or
submits. Operator/harness records are graded; missing is NOT RUN.
Claimed severity stays verbatim.
"""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path
from urllib.parse import urlsplit
sys.path.insert(0, str(Path(__file__).resolve().parent))
SECRET = re.compile(r"(?i)(bearer\s+\S{8,}|cookie\s*[:=]\s*\S+|sk-[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{8,})")
HOST = re.compile(r"^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+$")

def _h(obj): return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()
def _base(r): return {"severity": (r or {}).get("severity"), "claimed_severity": (r or {}).get("severity"), "severity_preserved": True}
def _secret(obj): return bool(SECRET.search(json.dumps(obj, default=str)))

def dual_run(record):
    r = record or {}; out = {**_base(r), "gate": "dual-run"}
    if _secret(r): return {**out, "verdict": "rejected", "reason": "secret value in record"}
    attack, control = r.get("attack") or {}, r.get("control") or {}
    if not attack or not control: return {**out, "verdict": "incomplete", "status": "NOT RUN", "proof": "NOT RUN", "reason": "attack and control runs required"}
    checks = {
        "same_script": bool(r.get("script_hash")) and attack.get("script_hash") == r.get("script_hash") == control.get("script_hash"),
        "harness_ran": attack.get("runner") == "harness" and control.get("runner") == "harness",
        "attack_confirmed": attack.get("marker") == "POC-CONFIRMED" and attack.get("exit_code") == 0,
        "control_failed": control.get("marker") != "POC-CONFIRMED" and control.get("exit_code") not in (0, None),
        "control_legitimate": bool(control.get("legitimate_request")),
        "output_hashed": all(len(str(x.get("output_hash") or "")) == 64 for x in (attack, control)),
    }
    ok = all(checks.values())
    return {**out, "verdict": "confirmed" if ok else "refuted", "proof": "dual-run" if ok else "NOT RUN", "checks": checks, "record_hash": _h(r)}

def replay(record):
    r = record or {}; out = {**_base(r), "gate": "independent-replay"}
    steps = r.get("steps") or []
    if not steps or not r.get("result"): return {**out, "verdict": "incomplete", "status": "NOT RUN", "reason": "written steps and replay result required"}
    checks = {"fresh_agent": r.get("fresh_context") is True, "no_tester_memory": r.get("tester_memory") is False,
              "steps_only": r.get("input") == "written-steps", "evidence_hashed": len(str(r.get("evidence_hash") or "")) == 64}
    if not all(checks.values()): return {**out, "verdict": "inconclusive", "checks": checks}
    verdict = {"confirmed": "confirmed", "not-reproduced": "not-reproduced"}.get(r["result"], "inconclusive")
    return {**out, "verdict": verdict, "checks": checks, "steps_hash": _h(steps)}

def review(bundle):
    b = bundle or {}; claims = b.get("claims") or []
    if not claims: return {"verdict": "incomplete", "status": "NOT RUN", "kept": [], "dropped": [], "denominator": 0}
    kept, dropped, seen = [], [], {}
    for c in claims:
        key = _h([c.get("class"), c.get("sink"), c.get("precondition")])
        if key in seen: dropped.append({**c, "drop_reason": "duplicate of kept claim"}); continue
        if not c.get("evidence_hash") or not c.get("impact"): dropped.append({**c, "drop_reason": "evidence or impact unsupported"}); continue
        seen[key] = c; kept.append({**c, "claimed_severity": c.get("severity"), "severity_preserved": True})
    return {"verdict": "reviewed", "kept": kept, "dropped": dropped, "denominator": len(claims), "reviewer_tools": False}

def authz_pass(bundle):
    b = bundle or {}; routes = b.get("routes") or []; accounts = b.get("accounts") or []
    tenants = {a.get("tenant") for a in accounts if a.get("own_test_account")}
    if len(accounts) < 2 or len(tenants) < 2 or not routes:
        return {"verdict": "incomplete", "status": "NOT RUN", "reason": "two own accounts, different tenants, routes required", "matrix": []}
    matrix = []
    for route in routes:
        for method in route.get("methods") or ["GET"]:
            for actor in ("owner", "other-tenant", "anonymous"):
                matrix.append({"route": route.get("path"), "method": method, "actor": actor, "expected": "allow" if actor == "owner" else "deny", "status": "NOT RUN"})
    done = [x for x in matrix if (b.get("results") or {}).get(f"{x['method']} {x['route']} {x['actor']}")]
    for x in matrix:
        got = (b.get("results") or {}).get(f"{x['method']} {x['route']} {x['actor']}")
        if got: x.update(status="recorded", observed=got, ok=(got == x["expected"]))
    return {"verdict": "planned" if len(done) < len(matrix) else "recorded", "matrix": matrix, "denominator": len(matrix), "recorded": len(done), "not_run": len(matrix)-len(done)}

def egress_plan(bundle):
    b = bundle or {}; scope = [str(x).lower() for x in b.get("scope_hosts") or []]
    if not scope or any(not HOST.match(x) for x in scope):
        return {"verdict": "rejected", "reason": "named valid scope hosts required; empty scope refuses"}
    rate = float(b.get("rate_per_s") or 0)
    if rate <= 0 or rate > 20: return {"verdict": "rejected", "reason": "pacing rate_per_s must be 0-20"}
    return {"verdict": "planned", "status": "NOT RUN", "scope_hosts": scope, "only_exit": "egress-proxy", "default": "deny", "rate_per_s": rate, "proxy_log_required": True, "log_fields": ["ts", "host", "method", "status", "engagement_id", "request_hash"]}

def consent(bundle):
    b = bundle or {}; target = str(b.get("target") or ""); eid = str(b.get("engagement_id") or "")
    checks = {"target_named_twice": bool(target) and b.get("consent_1_target") == target and b.get("consent_2_target") == target,
              "checkboxes_checked": b.get("consent_1_checked") is True and b.get("consent_2_checked") is True,
              "engagement_id": bool(re.fullmatch(r"[A-Za-z0-9_-]{6,64}", eid)),
              "marker_installed": b.get("marker_installed") is True}
    ok = all(checks.values())
    return {"verdict": "approved" if ok else "blocked", "checks": checks, "header": f"X-Vulnexgg-Engagement: {eid}" if eid else None, "fail_closed": True}

def checkpoint(bundle):
    b = bundle or {}; stages = b.get("stages") or []
    spend, limit = float(b.get("spend_usd") or 0), float(b.get("spend_limit_usd") or 0)
    elapsed, tlimit = float(b.get("elapsed_s") or 0), float(b.get("time_limit_s") or 0)
    if not stages or limit <= 0 or tlimit <= 0: return {"verdict": "rejected", "reason": "stages and positive spend/time limits required"}
    done = [s for s in stages if s.get("status") == "done"]
    return {"verdict": "stop" if spend >= limit or elapsed >= tlimit else "resume", "coverage": f"{len(done)}/{len(stages)}", "not_run": len(stages)-len(done), "spend_usd": spend, "spend_limit_usd": limit, "elapsed_s": elapsed, "time_limit_s": tlimit, "checkpoint_hash": _h(b)}

def auto_pipeline(bundle):
    b = bundle or {}
    parts = {"consent": consent(b.get("consent")), "egress": egress_plan(b.get("egress")), "review": review(b.get("review")), "authz": authz_pass(b.get("authz")), "replay": replay(b.get("replay")), "dual_run": dual_run(b.get("dual_run")), "checkpoint": checkpoint(b.get("checkpoint"))}
    confirmed = parts["dual_run"].get("verdict") == "confirmed" and parts["replay"].get("verdict") == "confirmed" and parts["consent"].get("verdict") == "approved"
    return {"verdict": "proof-confirmed" if confirmed else "lead", "proof": "dual-run+replay" if confirmed else "NOT RUN", "findings": 1 if confirmed else 0, "parts": parts, "submit": "owner-decision-only"}

FUNCS = {"dual-run": dual_run, "replay": replay, "review": review, "authz": authz_pass, "egress": egress_plan, "consent": consent, "checkpoint": checkpoint, "auto": auto_pipeline}
def main(argv=None):
    p = argparse.ArgumentParser(); p.add_argument("cmd", choices=FUNCS); p.add_argument("file", nargs="?"); a = p.parse_args(argv)
    data = json.loads(Path(a.file).read_text()) if a.file else {}
    print(json.dumps(FUNCS[a.cmd](data), indent=2, sort_keys=True)); return 0
if __name__ == "__main__": raise SystemExit(main())
