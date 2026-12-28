#!/usr/bin/env python3
"""Whitebox run state machine with enforced coverage decisions.

Pattern adapted from hadriansecurity/openhack (MIT): a
source-guided audit moves through recon items, routing units,
scenarios, results, candidates, and triage, and the state lives
in one file so a run resumes from disk, not from chat memory.
The part worth enforcing is the coverage decision: every
routing unit paired with every assigned expert must be covered
by a scenario or carry a written skip reason. The validator
rejects a backlog with holes, so silence cannot pass as done.

This module records and checks. It reads no target source and
fires no requests.
"""
import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

PHASES = ["recon", "routing", "scenarios", "results",
          "candidates", "triage", "done"]


def _id(*parts):
    return hashlib.sha256(
        "|".join(str(p) for p in parts).encode()).hexdigest()[:12]


def init_run(target, experts=None):
    return {"ok": True, "run": {
        "whitebox_version": 1,
        "created_at": int(time.time()),
        "target": target,
        "phase": "recon",
        "experts": list(experts or []),
        "recon_items": [],
        "routing_units": [],
        "scenarios": [],
        "results": [],
        "candidates": [],
        "triage": [],
        "approvals": [],
    }}


def add_recon(run, item):
    row = {"id": _id(run["target"], "recon", item),
           "item": item, "status": "open"}
    if row not in run["recon_items"]:
        run["recon_items"].append(row)
    return {"ok": True, "recon_item": row}


def add_routing_unit(run, unit, experts=None):
    row = {"id": _id(run["target"], "unit", unit),
           "unit": unit,
           "experts": list(experts or run["experts"])}
    if not row["experts"]:
        return {"ok": False,
                "reason": "routing unit needs at least one expert"}
    if row not in run["routing_units"]:
        run["routing_units"].append(row)
    return {"ok": True, "routing_unit": row}


def add_scenario(run, unit_id, expert, title, skip_reason=""):
    units = {u["id"]: u for u in run["routing_units"]}
    if unit_id not in units:
        return {"ok": False, "reason": f"unknown routing unit {unit_id}"}
    if expert not in units[unit_id]["experts"]:
        return {"ok": False,
                "reason": f"expert {expert} not assigned to unit"}
    if not title.strip() and not skip_reason.strip():
        return {"ok": False,
                "reason": "scenario needs a title or a skip reason"}
    row = {"id": _id(unit_id, expert, title or skip_reason),
           "unit_id": unit_id, "expert": expert,
           "title": title, "skip_reason": skip_reason,
           "status": "skipped" if skip_reason else "pending"}
    if row not in run["scenarios"]:
        run["scenarios"].append(row)
    return {"ok": True, "scenario": row}


def coverage_decisions(run):
    """Every unit x expert pair: covered, skipped, or a hole."""
    covered, holes = [], []
    for unit in run["routing_units"]:
        for expert in unit["experts"]:
            rows = [s for s in run["scenarios"]
                    if s["unit_id"] == unit["id"]
                    and s["expert"] == expert]
            if rows:
                covered.append({"unit": unit["unit"],
                                "expert": expert,
                                "scenarios": len(rows),
                                "skipped": sum(
                                    1 for s in rows
                                    if s["status"] == "skipped")})
            else:
                holes.append({"unit": unit["unit"],
                              "expert": expert,
                              "unit_id": unit["id"]})
    return {"ok": not holes, "covered": covered, "holes": holes,
            "hole_count": len(holes),
            "rule": "every routing unit and expert pair needs a "
                    "scenario or a written skip reason"}


def record_result(run, scenario_id, outcome, note=""):
    rows = {s["id"]: s for s in run["scenarios"]}
    if scenario_id not in rows:
        return {"ok": False, "reason": "unknown scenario"}
    if outcome not in ("clean", "candidate", "blocked"):
        return {"ok": False,
                "reason": "outcome must be clean, candidate, blocked"}
    rows[scenario_id]["status"] = outcome
    row = {"scenario_id": scenario_id, "outcome": outcome,
           "note": note, "at": int(time.time())}
    run["results"].append(row)
    if outcome == "candidate":
        run["candidates"].append({
            "id": _id(scenario_id, note), "scenario_id": scenario_id,
            "note": note, "status": "awaiting-triage"})
    return {"ok": True, "result": row}


def triage_candidate(run, candidate_id, verdict, note=""):
    rows = {c["id"]: c for c in run["candidates"]}
    if candidate_id not in rows:
        return {"ok": False, "reason": "unknown candidate"}
    if verdict not in ("finding", "rejected", "needs-proof"):
        return {"ok": False, "reason": "bad triage verdict"}
    rows[candidate_id]["status"] = verdict
    row = {"candidate_id": candidate_id, "verdict": verdict,
           "note": note, "at": int(time.time())}
    run["triage"].append(row)
    return {"ok": True, "triage": row}


def advance(run, approver=""):
    """Move one phase. Human approval recorded per transition."""
    phase = run["phase"]
    if phase == "done":
        return {"ok": False, "reason": "run already done"}
    if phase == "scenarios":
        check = coverage_decisions(run)
        if not check["ok"]:
            return {"ok": False,
                    "reason": "coverage holes block advance",
                    "holes": check["holes"]}
    if phase == "results":
        pending = [s for s in run["scenarios"]
                   if s["status"] == "pending"]
        if pending:
            return {"ok": False,
                    "reason": f"{len(pending)} scenarios still pending"}
    if phase == "candidates":
        open_rows = [c for c in run["candidates"]
                     if c["status"] == "awaiting-triage"]
        if open_rows:
            return {"ok": False,
                    "reason": "candidates awaiting triage"}
    nxt = PHASES[PHASES.index(phase) + 1]
    run["approvals"].append({"from": phase, "to": nxt,
                             "approver": approver or "operator",
                             "at": int(time.time())})
    run["phase"] = nxt
    return {"ok": True, "phase": nxt}


def save_run(run, path):
    Path(path).write_text(json.dumps(run, indent=2))
    return {"ok": True, "path": str(path), "phase": run["phase"]}


def load_run(path):
    return json.loads(Path(path).read_text())


def status(run):
    check = coverage_decisions(run)
    return {"ok": True, "target": run["target"],
            "phase": run["phase"],
            "recon_items": len(run["recon_items"]),
            "routing_units": len(run["routing_units"]),
            "scenarios": len(run["scenarios"]),
            "candidates": len(run["candidates"]),
            "coverage_holes": check["hole_count"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init")
    p.add_argument("--target", required=True)
    p.add_argument("--experts", default="")
    p.add_argument("--out", required=True)
    p = sub.add_parser("status")
    p.add_argument("run")
    p = sub.add_parser("coverage")
    p.add_argument("run")
    p = sub.add_parser("advance")
    p.add_argument("run")
    p.add_argument("--approver", default="")
    args = parser.parse_args(argv)
    if args.cmd == "init":
        experts = [e for e in args.experts.split(",") if e]
        result = init_run(args.target, experts)
        save_run(result["run"], args.out)
        result = status(result["run"])
    else:
        run = load_run(args.run)
        if args.cmd == "status":
            result = status(run)
        elif args.cmd == "coverage":
            result = coverage_decisions(run)
        else:
            result = advance(run, args.approver)
            if result["ok"]:
                save_run(run, args.run)
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
