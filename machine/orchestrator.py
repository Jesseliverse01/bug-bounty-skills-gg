#!/usr/bin/env python3
"""Orchestration scheduler over the autonomous graph.

The graph is the map; this is the dispatcher. Each tick reclaims
expired leases, checks hard stop conditions, and assigns frontier
intents to workers by lane, home, capacity, and current load.
Worker outcomes are ingested back into the graph, leads enter a
proof queue graded by the proof harness (review, fresh replay,
dual-run), and every round is recorded against the hunt pipeline
stages with NOT RUN kept in the denominator.

Own-written. Nothing here dials a target, runs a tool, starts a
server, or submits a report. Execution stays with the operator's
workers under scope, sandbox, and approval gates; output is a
lead until proof decides, claimed severity stays verbatim, and
submit remains the owner's decision. Stdlib only, time injectable.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import autonomous_graph as ag  # noqa: E402
import hunt_value  # noqa: E402
import proof_harness  # noqa: E402

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
PROOF_GATES = ("review", "replay", "dual-run")


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _workers(raw):
    workers, seen = [], set()
    for row in raw or []:
        wid = str((row or {}).get("id") or "")
        if not wid or wid in seen:
            return None, "worker ids required and unique"
        seen.add(wid)
        workers.append({
            "id": wid,
            "lanes": [str(x).lower() for x in row.get("lanes") or []],
            "homes": [str(x).lower() for x in row.get("homes") or []],
            "capacity": max(1, int(row.get("capacity", 1))),
            "model": row.get("model"),
        })
    if not workers:
        return None, "at least one named worker required"
    return workers, None


def plan(bundle, now=None):
    """Build graph + worker roster + policy; fail closed."""
    bundle = bundle or {}
    now = int(time.time() if now is None else now)
    if _secret(bundle):
        return {"verdict": "rejected", "reason": "secret value in bundle"}
    if "submit" in (bundle.get("stages") or {}):
        return {"verdict": "rejected",
                "reason": "no submit stage exists; submit is the "
                          "owner's decision"}
    workers, err = _workers(bundle.get("workers"))
    if err:
        return {"verdict": "rejected", "reason": err}
    built = ag.build_graph(bundle, now=now)
    if built["verdict"] != "built":
        return {**built, "proof": "NOT RUN", "findings": 0}
    graph = built["state"]
    raw = bundle.get("policy") or {}
    capacity = sum(w["capacity"] for w in workers)
    lease_s = max(30, int(raw.get("lease_s", 900)))
    policy = {
        "max_parallel": max(1, min(
            int(raw.get("max_parallel", capacity)), capacity)),
        "lease_s": lease_s,
        "heartbeat_s": max(10, min(
            int(raw.get("heartbeat_s", lease_s // 3)), lease_s - 1)),
        "max_rounds": max(1, int(raw.get("max_rounds", 50))),
        "no_progress_limit": max(1, int(
            raw.get("no_progress_limit", 3))),
        "coverage_target_pct": max(0.0, min(100.0, float(
            raw.get("coverage_target_pct", 100.0)))),
        "allow_parallel_asset": bool(raw.get("allow_parallel_asset")),
        "proof_gates": list(PROOF_GATES),
    }
    for key in ("spend_limit_usd", "time_limit_s"):
        if raw.get(key):
            graph["budget"][key] = float(raw[key])
    orch = {"version": 1, "graph": graph, "workers": workers,
            "policy": policy, "round": 0, "no_progress_rounds": 0,
            "proof_queue": [], "history": [], "stopped": None,
            "created_at": now,
            "submit": "owner-decision-only"}
    return {"verdict": "planned", "orch": orch,
            "rejected": built["rejected"],
            "coverage": ag.coverage(graph),
            "frontier": ag.frontier({"state": graph}, now=now)["frontier"],
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _orch(bundle):
    bundle = bundle or {}
    orch = bundle.get("orch") or bundle
    if not isinstance(orch, dict) or not orch.get("graph"):
        return None
    return copy.deepcopy(orch)


def _loads(orch):
    loads = {w["id"]: 0 for w in orch["workers"]}
    for intent in orch["graph"]["intents"].values():
        claim = intent.get("claim") or {}
        if intent["status"] == "claimed" and \
                claim.get("worker") in loads:
            loads[claim["worker"]] += 1
    return loads


def _budget_stop(graph):
    budget = graph["budget"]
    if budget["spend_limit_usd"] > 0 and \
            budget["spend_usd"] >= budget["spend_limit_usd"]:
        return "spend budget exhausted"
    if budget["time_limit_s"] > 0 and \
            budget["elapsed_s"] >= budget["time_limit_s"]:
        return "time budget exhausted"
    return None


def _stop_reason(orch, ranked):
    if orch.get("stopped"):
        return orch["stopped"]
    reason = _budget_stop(orch["graph"])
    if reason:
        return reason
    if orch["round"] >= orch["policy"]["max_rounds"]:
        return "max rounds reached"
    if orch["no_progress_rounds"] >= \
            orch["policy"]["no_progress_limit"]:
        return "no progress limit reached"
    cov = ag.coverage(orch["graph"])
    if cov["coverage_pct"] >= orch["policy"]["coverage_target_pct"] \
            and cov["denominator"]:
        return "coverage target reached"
    claimed = cov["intent_counts"].get("claimed", 0)
    if not ranked["frontier"] and not claimed:
        if ranked["blocked"]:
            return "frontier blocked only"
        return "frontier complete"
    return None


def tick(bundle, now=None):
    """One scheduler round: reclaim, stop-check, assign workers."""
    now = int(time.time() if now is None else now)
    orch = _orch(bundle)
    if orch is None:
        return {"verdict": "incomplete", "status": "NOT RUN",
                "reason": "planned orchestration state required"}
    ranked = ag.frontier({"state": orch["graph"]}, now=now)
    orch["graph"] = ranked["state"]
    reason = _stop_reason(orch, ranked)
    if reason:
        orch["stopped"] = reason
        return {"verdict": "stopped", "orch": orch, "reason": reason,
                "assignments": [], "reclaimed": ranked["reclaimed"],
                "coverage": ag.coverage(orch["graph"]),
                "blocked": ranked["blocked"],
                "findings": 0, "proof": "NOT RUN"}
    loads = _loads(orch)
    active = sum(loads.values())
    room = orch["policy"]["max_parallel"] - active
    assignments = []
    if room > 0 and ranked["frontier"]:
        roster = sorted(orch["workers"],
                        key=lambda w: (loads[w["id"]], w["id"]))
        for worker in roster:
            if room <= 0:
                break
            free = worker["capacity"] - loads[worker["id"]]
            if free <= 0:
                continue
            result = ag.claim({
                "state": orch["graph"], "worker": worker,
                "limit": min(free, room),
                "lease_s": orch["policy"]["lease_s"],
                "allow_parallel_asset":
                    orch["policy"]["allow_parallel_asset"]}, now=now)
            orch["graph"] = result["state"]
            for row in result["claimed"]:
                assignments.append({
                    **row,
                    "heartbeat_due_at": now +
                    orch["policy"]["heartbeat_s"],
                    "model": worker.get("model")})
                loads[worker["id"]] += 1
                room -= 1
    orch["round"] += 1
    verdict = "dispatched" if assignments else "waiting"
    orch["history"].append({
        "round": orch["round"], "at": now, "verdict": verdict,
        "assigned": [a["id"] for a in assignments],
        "reclaimed": ranked["reclaimed"],
        "coverage": ag.coverage(orch["graph"])["coverage"]})
    reclaimed = ranked["reclaimed"]
    ranked = ag.frontier({"state": orch["graph"]}, now=now)
    return {"verdict": verdict, "orch": orch,
            "assignments": assignments,
            "reclaimed": reclaimed,
            "frontier": ranked["frontier"],
            "blocked": ranked["blocked"],
            "loads": loads,
            "coverage": ag.coverage(orch["graph"]),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def ingest(bundle, now=None):
    """Ingest worker outcomes; leads enter the proof queue."""
    bundle = bundle or {}
    now = int(time.time() if now is None else now)
    if _secret(bundle):
        return {"verdict": "rejected",
                "reason": "secret value in record"}
    orch = _orch(bundle)
    if orch is None:
        return {"verdict": "incomplete", "status": "NOT RUN",
                "reason": "planned orchestration state required"}
    before = ag.coverage(orch["graph"])["intent_counts"].get("done", 0)
    recorded, rejected, queued = [], [], []
    for outcome in bundle.get("outcomes") or []:
        result = ag.complete({"state": orch["graph"], **outcome},
                             now=now)
        if result["verdict"] != "recorded":
            rejected.append({"intent": outcome.get("intent"),
                             "reason": result.get("reason")})
            continue
        orch["graph"] = result["state"]
        recorded.append(outcome.get("intent"))
        lead = result.get("lead")
        if lead:
            entry = {"lead_id": f"lead-{len(orch['proof_queue']) + 1}",
                     **lead,
                     "gates": {g: "NOT RUN" for g in PROOF_GATES},
                     "proof_status": "queued", "queued_at": now}
            orch["proof_queue"].append(entry)
            queued.append(entry["lead_id"])
    after = ag.coverage(orch["graph"])["intent_counts"].get("done", 0)
    if recorded and after > before:
        orch["no_progress_rounds"] = 0
    elif recorded:
        orch["no_progress_rounds"] += 1
    reason = _budget_stop(orch["graph"])
    if reason:
        orch["stopped"] = reason
    return {"verdict": "ingested" if recorded else "empty",
            "orch": orch, "recorded": recorded,
            "rejected": rejected, "proof_queued": queued,
            "coverage": ag.coverage(orch["graph"]),
            "stopped": orch["stopped"],
            "findings": 0, "proof": "NOT RUN"}


def proof_ingest(bundle, now=None):
    """Grade proof records for one queued lead, gate by gate."""
    bundle = bundle or {}
    now = int(time.time() if now is None else now)
    if _secret(bundle):
        return {"verdict": "rejected",
                "reason": "secret value in record"}
    orch = _orch(bundle)
    if orch is None:
        return {"verdict": "incomplete", "status": "NOT RUN",
                "reason": "planned orchestration state required"}
    entry = next((e for e in orch["proof_queue"]
                  if e["lead_id"] == bundle.get("lead_id")
                  or e["intent"] == bundle.get("intent")), None)
    if entry is None:
        return {"verdict": "rejected", "orch": orch,
                "reason": "lead not in proof queue"}
    grades = {}
    if bundle.get("review"):
        out = proof_harness.review(bundle["review"])
        grades["review"] = out["verdict"]
        entry["gates"]["review"] = (
            "kept" if out.get("kept") else out["verdict"])
    if bundle.get("replay"):
        out = proof_harness.replay(bundle["replay"])
        grades["replay"] = out["verdict"]
        entry["gates"]["replay"] = out["verdict"]
    if bundle.get("dual"):
        record = dict(bundle["dual"])
        record.setdefault("severity", entry["claimed_severity"])
        out = proof_harness.dual_run(record)
        grades["dual-run"] = out["verdict"]
        entry["gates"]["dual-run"] = out["verdict"]
    gates = entry["gates"]
    if gates["dual-run"] == "confirmed" and \
            gates["replay"] == "confirmed":
        entry["proof_status"] = "proven"
        entry["proof"] = "dual-run+replay"
    elif gates["dual-run"] == "refuted" or \
            gates["replay"] == "not-reproduced":
        entry["proof_status"] = "refuted"
        entry["proof"] = "NOT RUN"
    elif any(v != "NOT RUN" for v in gates.values()):
        entry["proof_status"] = "inconclusive"
    entry["graded_at"] = now
    entry["severity_preserved"] = True
    proven = sum(1 for e in orch["proof_queue"]
                 if e["proof_status"] == "proven")
    return {"verdict": entry["proof_status"], "orch": orch,
            "lead": entry, "grades": grades,
            "proven_leads": proven,
            "proof_denominator": len(orch["proof_queue"]),
            "findings": 0,
            "next": "evidence verifier or fork proof, then draft; "
                    "submit is the owner's decision"}


def status(bundle, now=None):
    """One-page orchestration status with pipeline stages."""
    now = int(time.time() if now is None else now)
    orch = _orch(bundle)
    if orch is None:
        return {"verdict": "incomplete", "status": "NOT RUN",
                "reason": "planned orchestration state required"}
    ranked = ag.frontier({"state": orch["graph"]}, now=now)
    orch["graph"] = ranked["state"]
    cov = ag.coverage(orch["graph"])
    budget = orch["graph"]["budget"]
    counts = cov["intent_counts"]
    proven = sum(1 for e in orch["proof_queue"]
                 if e["proof_status"] == "proven")
    stages = {
        "precheck": {"status": "recorded",
                     "detail": "named scope and graph built"},
        "bug-map": {"status": "recorded",
                    "detail": "intent homes mapped"},
        "hypothesis": {"status": "recorded",
                       "detail": f"{len(orch['graph']['intents'])} "
                                 "intents"},
        "hunt": ({"status": "recorded",
                  "detail": f"done {counts.get('done', 0)} "
                            f"claimed {counts.get('claimed', 0)}"}
                 if counts.get("done") or counts.get("claimed")
                 else None),
        "proof": ({"status": "recorded",
                   "detail": f"proven leads {proven}/"
                             f"{len(orch['proof_queue'])}"}
                  if proven else None),
    }
    stages = {k: v for k, v in stages.items() if v}
    pipeline = hunt_value.recorded_pipeline({"stages": stages})
    return {"verdict": "mapped", "orch": orch,
            "round": orch["round"], "stopped": orch["stopped"],
            "coverage": cov, "loads": _loads(orch),
            "frontier": ranked["frontier"],
            "blocked": ranked["blocked"],
            "reclaimed": ranked["reclaimed"],
            "budget": {**budget,
                       "spend_remaining_usd": (
                           max(0.0, budget["spend_limit_usd"]
                               - budget["spend_usd"])
                           if budget["spend_limit_usd"] else None),
                       "time_remaining_s": (
                           max(0.0, budget["time_limit_s"]
                               - budget["elapsed_s"])
                           if budget["time_limit_s"] else None)},
            "proof_queue": orch["proof_queue"],
            "proven_leads": proven,
            "pipeline": pipeline,
            "findings": 0,
            "proof": "dual-run+replay" if proven else "NOT RUN",
            "submit": "owner-decision-only"}


def run(bundle, now=None):
    """Deterministic recorded replay of scripted worker outcomes.

    Outcomes are keyed by intent id; each round ticks, then
    ingests the scripted outcome for every assignment. This
    replays records, it does not dial or execute anything.
    """
    bundle = bundle or {}
    now = int(time.time() if now is None else now)
    planned = plan(bundle, now=now)
    if planned["verdict"] != "planned":
        return planned
    orch = planned["orch"]
    script = bundle.get("script") or {}
    rounds = []
    step = max(1, int(bundle.get("round_step_s", 60)))
    while True:
        ticked = tick({"orch": orch}, now=now)
        orch = ticked["orch"]
        rounds.append({"round": orch["round"],
                       "verdict": ticked["verdict"],
                       "assigned": [a["id"] for a in
                                    ticked["assignments"]]})
        if ticked["verdict"] == "stopped":
            break
        outcomes = []
        for row in ticked["assignments"]:
            spec = script.get(row["id"]) or {}
            outcomes.append({
                "intent": row["id"], "worker": row["worker"],
                "token": row["token"],
                "outcome": spec.get("outcome", "no-lead"),
                "severity": spec.get("severity"),
                "title": spec.get("title"),
                "evidence_hash": spec.get("evidence_hash"),
                "facts": spec.get("facts") or [],
                "spend_usd": spec.get("spend_usd", 0),
                "elapsed_s": spec.get("elapsed_s", step)})
        if outcomes:
            ingested = ingest({"orch": orch, "outcomes": outcomes},
                              now=now)
            orch = ingested["orch"]
        now += step
        if orch["round"] > orch["policy"]["max_rounds"] + 1:
            break
    final = status({"orch": orch}, now=now)
    return {"verdict": "stopped", "orch": orch, "rounds": rounds,
            "reason": orch["stopped"] or final["stopped"],
            "coverage": final["coverage"],
            "proof_queue": orch["proof_queue"],
            "pipeline": final["pipeline"],
            "findings": 0, "proof": final["proof"],
            "submit": "owner-decision-only"}


def checkpoint(bundle, now=None):
    orch = _orch(bundle)
    if orch is None:
        return {"verdict": "incomplete", "status": "NOT RUN",
                "reason": "planned orchestration state required"}
    graph_cp = ag.checkpoint({"state": orch["graph"]}, now=now)
    if graph_cp["verdict"] == "rejected":
        return graph_cp
    return {"verdict": graph_cp["verdict"], "orch": orch,
            "coverage": graph_cp["coverage"],
            "remaining": graph_cp["remaining"],
            "checkpoint_hash": _hash({
                "orch": orch,
                "graph_checkpoint": graph_cp["checkpoint_hash"]}),
            "submit": "owner-decision-only"}


def auto_pipeline(bundle, now=None):
    """Plan, tick once, and map status in one breath."""
    now = int(time.time() if now is None else now)
    planned = plan(bundle, now=now)
    if planned["verdict"] != "planned":
        return planned
    ticked = tick({"orch": planned["orch"]}, now=now)
    mapped = status({"orch": ticked["orch"]}, now=now)
    return {"verdict": ticked["verdict"], "orch": ticked["orch"],
            "assignments": ticked["assignments"],
            "coverage": mapped["coverage"],
            "frontier": mapped["frontier"],
            "blocked": mapped["blocked"],
            "pipeline": mapped["pipeline"],
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


FUNCS = {"plan": plan, "tick": tick, "ingest": ingest,
         "proof": proof_ingest, "status": status, "run": run,
         "checkpoint": checkpoint, "auto": auto_pipeline}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("cmd", choices=FUNCS)
    parser.add_argument("file", nargs="?")
    args = parser.parse_args(argv)
    data = json.loads(Path(args.file).read_text()) if args.file else {}
    print(json.dumps(FUNCS[args.cmd](data), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
