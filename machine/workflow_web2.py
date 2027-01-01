#!/usr/bin/env python3
"""Workflow, orchestration, autonomous and Web2 gap lane.

One deterministic seam over the existing graph, orchestrator, proof
harness and web-critical lanes. It plans a gated executor round,
builds a two-account authorization matrix (BOLA and BFLA), orders
stateful API operations into chains, traces offline taint from
source to sink, plans sibling-ID and out-of-band checks, and grades
attack versus negative-control records.

Own-written patterns only. Nothing here dials a target, sends a
request, runs a tool, starts a server, solves a challenge, or
submits a report. Scope is fail-closed, credentials are env var
names only, output is a lead until proof decides, claimed severity
stays verbatim, and submit remains the owner's decision.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
HOST = re.compile(r"^[a-z0-9.-]+$")
STAGES = ("recon", "hypothesis", "hunt", "proof", "review", "draft")
ACTORS = ("owner", "other", "admin", "anonymous")
SOURCES = {
    "request-input": r"\b(request|req)\.(args|form|json|params|query|body)\b",
    "path-param": r"\b(path_params|route\.params|params\[)",
    "header-input": r"\b(headers\.get|request\.headers)\b",
    "cookie-input": r"\b(cookies\.get|request\.cookies)\b",
}
SINKS = {
    "command": (r"\b(os\.system|subprocess\.(call|Popen|run)"
                r"|child_process\.exec|shell_exec)\s*\(", "rce"),
    "sql": (r"\b(execute|raw|query)\s*\([^)]*(\+|%|format|f[\"'])",
            "sqli"),
    "template": (r"\b(render_template_string|jinja2\.Template)\s*\(",
                 "ssti"),
    "fetch": (r"\b(requests\.(get|post)|urlopen|fetch|axios\.get)"
              r"\s*\(", "ssrf"),
    "file": (r"\b(open|readFile|send_file)\s*\(", "lfi"),
    "redirect": (r"\b(redirect|Location)\s*[(=:]", "open-redirect"),
    "deserialize": (r"\b(pickle\.loads|yaml\.load|unserialize)\s*\(",
                    "deserialization"),
}
GUARDS = re.compile(
    r"(?i)\b(allowlist|whitelist|validate|sanitize|escape|"
    r"parameteriz|prepared|authorize|permission|owner_check|"
    r"is_admin|login_required)\b")


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _scope(bundle):
    hosts = [str(h).strip().lower().removeprefix("*.")
             for h in (bundle or {}).get("scope_hosts") or []]
    hosts = [h for h in hosts if h and HOST.match(h)]
    return hosts


def _reject(reason):
    return {"verdict": "rejected", "reason": reason,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def workflow_plan(bundle, now=None):
    """Gated executor round: assign, lease, stop, checkpoint."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; env var names only")
    if "submit" in (bundle.get("stages") or []):
        return _reject("no submit stage exists; submit is the "
                       "owner's decision")
    hosts = _scope(bundle)
    if not hosts:
        return _reject("scope_hosts required and fail-closed")
    workers, seen = [], set()
    for row in bundle.get("workers") or []:
        wid = str((row or {}).get("id") or "")
        if not wid or wid in seen:
            return _reject("worker ids required and unique")
        seen.add(wid)
        workers.append({
            "id": wid,
            "lanes": [str(x).lower() for x in row.get("lanes") or []],
            "capacity": max(1, int(row.get("capacity", 1))),
            "load": max(0, int(row.get("load", 0))),
        })
    if not workers:
        return _reject("at least one named worker required")
    policy = bundle.get("policy") or {}
    budget = bundle.get("budget") or {}
    stops = []
    if float(budget.get("spend_usd", 0)) >= float(
            budget.get("spend_limit_usd", 0) or 0) > 0:
        stops.append("spend budget exhausted")
    if float(budget.get("elapsed_s", 0)) >= float(
            budget.get("time_limit_s", 0) or 0) > 0:
        stops.append("time budget exhausted")
    if int(policy.get("round", 0)) >= int(policy.get("max_rounds", 50)):
        stops.append("max rounds reached")
    if int(policy.get("no_progress_rounds", 0)) >= int(
            policy.get("no_progress_limit", 3)):
        stops.append("no progress limit reached")
    intents = []
    for row in bundle.get("intents") or []:
        host = str((row or {}).get("host") or "").lower()
        if host and not any(host == h or host.endswith("." + h)
                            for h in hosts):
            continue
        score = (float(row.get("value", 0.5))
                 + float(row.get("confidence", 0.5))
                 + float(row.get("novelty", 0.0))
                 - float(row.get("cost", 0.0))
                 - float(row.get("risk", 0.0)))
        intents.append({**row, "score": round(score, 4)})
    intents.sort(key=lambda r: -r["score"])
    assignments, blocked = [], []
    lease_s = max(30, int(policy.get("lease_s", 900)))
    for intent in intents:
        if stops:
            blocked.append({"id": intent.get("id"),
                            "reason": stops[0]})
            continue
        if intent.get("mutating") and not intent.get(
                "owner_approval_recorded"):
            blocked.append({"id": intent.get("id"),
                            "reason": "mutating work needs recorded "
                                      "owner approval"})
            continue
        lane = str(intent.get("lane") or "").lower()
        free = [w for w in workers
                if w["load"] < w["capacity"]
                and (not w["lanes"] or lane in w["lanes"])]
        if not free:
            blocked.append({"id": intent.get("id"),
                            "reason": "no worker capacity for lane"})
            continue
        worker = min(free, key=lambda w: w["load"])
        worker["load"] += 1
        assignments.append({
            "id": intent.get("id"), "worker": worker["id"],
            "lane": lane, "stage": intent.get("stage", "hunt"),
            "severity": intent.get("severity"),
            "lease_s": lease_s, "heartbeat_s": max(10, lease_s // 3),
            "checkpoint": _hash({"id": intent.get("id"),
                                 "worker": worker["id"]})[:16],
        })
    return {"verdict": "planned" if assignments else "waiting",
            "scope_hosts": hosts, "stages": list(STAGES),
            "assignments": assignments, "blocked": blocked,
            "stops": stops, "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def authz_matrix(bundle):
    """BOLA/BFLA matrix over own accounts; records grade later."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; env var names only")
    if not _scope(bundle):
        return _reject("scope_hosts required and fail-closed")
    accounts = bundle.get("accounts") or {}
    for actor in ("owner", "other"):
        ref = str(accounts.get(actor) or "")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", ref):
            return _reject(f"{actor} account must be an env var name")
    rows, denominator = [], 0
    for route in bundle.get("routes") or []:
        method = str(route.get("method", "GET")).upper()
        path = str(route.get("path") or "")
        if not path.startswith("/"):
            continue
        kind = ("bfla" if route.get("admin_only")
                else "bola" if "{id}" in path or route.get("object")
                else "authz")
        for actor in ACTORS:
            expected = ("allow" if actor == "owner"
                        or (actor == "admin" and kind == "bfla")
                        else "deny")
            denominator += 1
            rows.append({"method": method, "path": path,
                         "kind": kind, "actor": actor,
                         "expected": expected,
                         "observed": route.get("observed", {}).get(
                             actor) if isinstance(
                                 route.get("observed"), dict) else None})
    graded = [r for r in rows if r["observed"] in ("allow", "deny")]
    violations = [r for r in graded
                  if r["expected"] == "deny"
                  and r["observed"] == "allow"]
    return {"verdict": "matrix", "rows": rows,
            "denominator": denominator,
            "graded": len(graded),
            "not_run": denominator - len(graded),
            "violations": violations,
            "leads": len(violations), "findings": 0,
            "proof": "NOT RUN" if not graded else "record-graded",
            "severity": bundle.get("severity"),
            "submit": "owner-decision-only"}


def stateful_chain(bundle):
    """Order API operations by produces/consumes; flag cycles."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle")
    ops = {}
    for row in bundle.get("operations") or []:
        oid = str((row or {}).get("id") or "")
        if not oid or oid in ops:
            return _reject("operation ids required and unique")
        ops[oid] = {"id": oid,
                    "produces": list(row.get("produces") or []),
                    "consumes": list(row.get("consumes") or []),
                    "mutating": bool(row.get("mutating"))}
    if not ops:
        return _reject("at least one operation required")
    produced, order, pending = set(), [], dict(ops)
    while pending:
        ready = [oid for oid, op in pending.items()
                 if set(op["consumes"]) <= produced]
        if not ready:
            return {"verdict": "cycle-or-missing-producer",
                    "pending": sorted(pending),
                    "missing": sorted({c for op in pending.values()
                                       for c in op["consumes"]}
                                      - produced),
                    "findings": 0, "proof": "NOT RUN"}
        for oid in sorted(ready):
            order.append(oid)
            produced.update(pending.pop(oid)["produces"])
    chains = [{"step": i + 1, "operation": oid,
               "mutating": ops[oid]["mutating"]}
              for i, oid in enumerate(order)]
    return {"verdict": "chained", "chain": chains,
            "denominator": len(ops), "not_run": len(ops),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def taint_scan(bundle):
    """Offline source-to-sink scan over supplied source text."""
    bundle = bundle or {}
    files = bundle.get("files") or {}
    if not files:
        return {"verdict": "not-run", "leads": [],
                "denominator": 0, "not_run": 0, "findings": 0,
                "proof": "NOT RUN"}
    leads = []
    for name, text in files.items():
        lines = str(text).splitlines()
        sources = [(i + 1, kind) for i, line in enumerate(lines)
                   for kind, pat in SOURCES.items()
                   if re.search(pat, line)]
        for i, line in enumerate(lines):
            for sink, (pat, bug) in SINKS.items():
                if not re.search(pat, line):
                    continue
                near = [s for s in sources if abs(s[0] - (i + 1)) <= 12]
                guarded = bool(GUARDS.search(
                    "\n".join(lines[max(0, i - 6):i + 1])))
                leads.append({
                    "file": name, "line": i + 1, "sink": sink,
                    "bug_home": bug,
                    "sources_nearby": near,
                    "guard_nearby": guarded,
                    "confidence": ("medium" if near and not guarded
                                   else "low"),
                    "proof_needed": "attack record plus inert "
                                    "negative control",
                })
    return {"verdict": "scanned", "leads": leads,
            "denominator": len(files), "not_run": 0,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def sibling_plan(bundle):
    """Sibling object ids around an own-account object."""
    bundle = bundle or {}
    if not _scope(bundle):
        return _reject("scope_hosts required and fail-closed")
    raw = str(bundle.get("object_id") or "")
    variants = []
    if raw.isdigit():
        value = int(raw)
        variants = [str(value + d) for d in (-2, -1, 1, 2)
                    if value + d >= 0]
        kind = "sequential"
    elif re.fullmatch(r"[0-9a-fA-F-]{36}", raw):
        kind = "uuid"
        variants = ["other-account-object-id"]
    else:
        kind = "opaque"
        variants = ["other-account-object-id"]
    return {"verdict": "planned", "kind": kind,
            "own_object": raw, "siblings": variants,
            "actors": ["other", "anonymous"],
            "expected": "deny", "denominator": len(variants) * 2,
            "not_run": len(variants) * 2, "findings": 0,
            "proof": "NOT RUN", "severity": bundle.get("severity"),
            "submit": "owner-decision-only"}


def oob_plan(bundle):
    """Out-of-band canary plan; token stored only as a hash."""
    bundle = bundle or {}
    if not _scope(bundle):
        return _reject("scope_hosts required and fail-closed")
    token = str(bundle.get("canary_token") or "")
    if len(token) < 16:
        return _reject("canary_token of 16+ chars required; "
                       "only its hash is kept")
    return {"verdict": "planned",
            "canary_sha256": _hash(token),
            "bug_home": bundle.get("bug_home", "ssrf"),
            "callback_expected_from": _scope(bundle),
            "control": "inert token must not call back",
            "denominator": 2, "not_run": 2, "findings": 0,
            "proof": "NOT RUN", "severity": bundle.get("severity"),
            "submit": "owner-decision-only"}


def control_grade(bundle):
    """Attack must succeed and the inert control must fail."""
    bundle = bundle or {}
    attack = bundle.get("attack") or {}
    control = bundle.get("control") or {}
    severity = bundle.get("severity")
    if not attack.get("output_sha256") or not control.get(
            "output_sha256"):
        return {"verdict": "not-run", "findings": 0,
                "proof": "NOT RUN", "severity": severity,
                "denominator": 2, "not_run": 2}
    if attack.get("result") == "success" and control.get(
            "result") == "fail":
        verdict = "lead-confirmed"
    elif attack.get("result") == "fail":
        verdict = "refuted"
    else:
        verdict = "inconclusive-control"
    return {"verdict": verdict, "findings": 0,
            "proof": "record-graded", "severity": severity,
            "denominator": 2, "not_run": 0,
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    return {"verdict": "auto",
            "workflow": workflow_plan(bundle),
            "authz": authz_matrix(bundle),
            "chain": stateful_chain(bundle) if bundle.get(
                "operations") else {"verdict": "not-run",
                                    "proof": "NOT RUN"},
            "taint": taint_scan(bundle),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _self_test():
    bundle = {
        "scope_hosts": ["api.example.com"],
        "workers": [{"id": "w1", "lanes": ["authz"], "capacity": 1}],
        "intents": [{"id": "i1", "host": "api.example.com",
                     "lane": "authz", "severity": "High"}],
        "accounts": {"owner": "OWNER_TOKEN", "other": "OTHER_TOKEN"},
        "routes": [{"method": "GET", "path": "/users/{id}",
                    "observed": {"other": "allow"}}],
        "operations": [{"id": "login", "produces": ["token"]},
                       {"id": "read", "consumes": ["token"]}],
        "files": {"app.py": "x = request.args['q']\n"
                            "os.system(x)\n"},
    }
    out = auto_pipeline(bundle)
    assert out["workflow"]["assignments"]
    assert out["authz"]["violations"]
    assert out["chain"]["verdict"] == "chained"
    assert out["taint"]["leads"]
    print("workflow_web2 self-test PASS")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "plan", "authz", "chain", "taint", "sibling", "oob",
        "control", "auto", "self-test"])
    parser.add_argument("bundle", nargs="?")
    args = parser.parse_args(argv)
    if args.command == "self-test":
        return _self_test()
    bundle = {}
    if args.bundle:
        bundle = json.loads(Path(args.bundle).read_text())
    fn = {"plan": workflow_plan, "authz": authz_matrix,
          "chain": stateful_chain, "taint": taint_scan,
          "sibling": sibling_plan, "oob": oob_plan,
          "control": control_grade, "auto": auto_pipeline}
    print(json.dumps(fn[args.command](bundle), indent=2,
                     default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
