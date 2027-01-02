#!/usr/bin/env python3
"""Spore swarm: decompose, harvest in parallel, recompose.

A hunt objective splits into independent fragments that can be
worked and proven one by one. Fragments run with bounded
concurrency. A blocked fragment splits smaller and retries
inside the same gates, bounded by depth and rounds, instead of
dying at the first wall. Recomposition only opens above a
completeness threshold; below it the run stops incomplete and
says so. Nothing here invents a fragment result: outcomes come
from recorded results or an injected executor, else NOT RUN.

Batch goals share one budget across targets with per-goal
accounting. When the shared budget is spent, remaining goals
stay NOT RUN in the denominator.
"""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import swarm_topology  # noqa: E402

DEFAULT_THRESHOLD = 0.7
DEFAULT_MAX_ROUNDS = 3
DEFAULT_MAX_DEPTH = 2
DEFAULT_CONCURRENCY = 4
MAX_CONCURRENCY = 8


def decompose(bundle):
    """Split an objective into independent spore fragments."""
    bundle = bundle or {}
    objective = str(bundle.get("objective") or "").strip()
    raw = bundle.get("fragments")
    if raw is None:
        parts = [p.strip() for p in
                 objective.replace(";", "\n").splitlines()
                 if p.strip()]
        raw = [{"title": p} for p in parts[1:]] or \
            [{"title": objective}] if objective else []
    spores = []
    seen = set()
    for index, item in enumerate(raw):
        if isinstance(item, str):
            item = {"title": item}
        title = str(item.get("title") or "").strip()
        if not title:
            continue
        spore_id = str(item.get("id") or f"spore-{index + 1}")
        if spore_id in seen:
            return {"verdict": "rejected",
                    "reason": f"duplicate spore id {spore_id}",
                    "findings": 0, "proof": "NOT RUN",
                    "submit": "owner-decision-only"}
        seen.add(spore_id)
        weight = float(item["weight"]) if item.get("weight") is not None else 1.0
        if weight <= 0:
            return {"verdict": "rejected",
                    "reason": "spore weight must be positive",
                    "findings": 0, "proof": "NOT RUN",
                    "submit": "owner-decision-only"}
        spores.append({"id": spore_id, "title": title,
                       "weight": weight, "depth": 0,
                       "parent": None, "status": "pending",
                       "detail": "", "cost": 0.0, "calls": 0})
    if not spores:
        return {"verdict": "refused",
                "reason": "no fragments; empty objective "
                          "fail-closed",
                "findings": 0, "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    return {"verdict": "decomposed", "objective": objective,
            "spores": spores, "count": len(spores),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _result_for(spore, results, executor):
    recorded = (results or {}).get(spore["id"])
    if recorded is not None:
        return recorded
    if executor is not None:
        return executor(dict(spore))
    return None


def _branch(spore, result, max_depth):
    """Split a blocked spore smaller, bounded by depth."""
    if spore["depth"] >= max_depth:
        return []
    children = result.get("subfragments") or \
        result.get("split_into") or []
    out = []
    for index, item in enumerate(children):
        if isinstance(item, str):
            item = {"title": item}
        title = str(item.get("title") or "").strip()
        if not title:
            continue
        out.append({
            "id": str(item.get("id") or
                      f"{spore['id']}.{index + 1}"),
            "title": title,
            "weight": float(item.get("weight") or
                            spore["weight"] / max(len(children), 1)),
            "depth": spore["depth"] + 1,
            "parent": spore["id"], "status": "pending",
            "detail": "", "cost": 0.0, "calls": 0})
    return out


def run_swarm(bundle, executor=None):
    """Harvest fragments in parallel; recompose above threshold."""
    bundle = bundle or {}
    planned = decompose(bundle)
    if planned["verdict"] != "decomposed":
        return planned
    threshold = float(bundle.get("threshold")
                      or DEFAULT_THRESHOLD)
    if not 0 < threshold <= 1:
        return {"verdict": "rejected",
                "reason": "threshold must be in (0, 1]",
                "findings": 0, "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    max_rounds = int(bundle.get("max_rounds")
                     or DEFAULT_MAX_ROUNDS)
    max_depth = int(bundle.get("max_depth")
                    if bundle.get("max_depth") is not None
                    else DEFAULT_MAX_DEPTH)
    concurrency = max(1, min(MAX_CONCURRENCY, int(
        bundle.get("max_concurrency") or DEFAULT_CONCURRENCY)))
    budget = bundle.get("budget") or {}
    max_calls = budget.get("max_calls")
    max_cost = budget.get("max_cost")
    results = bundle.get("results") or {}
    spores = planned["spores"]
    total_weight = sum(s["weight"] for s in spores)
    calls = 0
    cost = 0.0
    rounds_run = 0
    branched = []

    for round_no in range(1, max_rounds + 1):
        pending = [s for s in spores
                   if s["status"] in ("pending", "blocked")]
        if not pending:
            break
        rounds_run = round_no
        runnable = []
        for spore in pending:
            if max_calls is not None and calls >= max_calls:
                spore["status"] = "not-run"
                spore["detail"] = "shared call budget spent"
                continue
            if max_cost is not None and cost >= max_cost:
                spore["status"] = "not-run"
                spore["detail"] = "shared cost budget spent"
                continue
            runnable.append(spore)
            calls += 1
        if not runnable:
            break
        with ThreadPoolExecutor(
                max_workers=concurrency) as pool:
            outcomes = list(pool.map(
                lambda s: _result_for(s, results, executor),
                runnable))
        new_spores = []
        for spore, result in zip(runnable, outcomes, strict=True):
            spore["calls"] += 1
            if not isinstance(result, dict):
                spore["status"] = "not-run"
                spore["detail"] = ("no recorded result and no "
                                   "executor; NOT RUN")
                continue
            spore["cost"] += float(result.get("cost") or 0)
            cost += float(result.get("cost") or 0)
            status = str(result.get("status") or "").lower()
            if status in ("done", "pass", "recorded",
                          "verified"):
                spore["status"] = "done"
                spore["detail"] = str(
                    result.get("detail") or "recorded")[:500]
                spore["proof"] = result.get("proof") or "NOT RUN"
            elif status == "blocked":
                children = _branch(spore, result, max_depth)
                if children:
                    spore["status"] = "branched"
                    spore["detail"] = str(
                        result.get("detail") or "blocked; "
                        "split smaller")[:500]
                    branched.append(spore["id"])
                    new_spores.extend(children)
                else:
                    spore["status"] = "blocked"
                    spore["detail"] = str(
                        result.get("detail") or "blocked")[:500]
            else:
                spore["status"] = "blocked"
                spore["detail"] = str(
                    result.get("detail") or
                    f"unknown status {status or 'empty'}")[:500]
        spores.extend(new_spores)

    leaves = [s for s in spores if s["status"] != "branched"]
    done_weight = sum(s["weight"] for s in leaves
                      if s["status"] == "done")
    leaf_weight = sum(s["weight"] for s in leaves) or total_weight
    completeness = round(done_weight / leaf_weight, 4) \
        if leaf_weight else 0.0
    topology = None
    partitioned = False
    if bundle.get("topology"):
        topology = swarm_topology.analyze(bundle["topology"])
        partitioned = not topology["recompose_allowed"]
    recomposed = completeness >= threshold and not partitioned
    return {"verdict": "recomposed" if recomposed
            else "incomplete",
            "topology": topology,
            "objective": planned["objective"],
            "completeness": completeness,
            "threshold": threshold,
            "rounds_run": rounds_run,
            "max_rounds": max_rounds,
            "branched": branched,
            "spores": spores,
            "done": [s["id"] for s in leaves
                     if s["status"] == "done"],
            "incomplete": [s["id"] for s in leaves
                           if s["status"] != "done"],
            "usage": {"calls": calls, "cost": round(cost, 6)},
            "reason": None if recomposed else
            ("swarm partitioned; recompose stays closed "
             "until the graph rejoins or the owner decides"
             if partitioned else
             "completeness below threshold; recompose stays "
             "closed, nothing fabricated"),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def batch_goals(bundle, executor=None):
    """Many targets, one shared budget, per-goal accounting."""
    bundle = bundle or {}
    goals = bundle.get("goals") or []
    if not goals:
        return {"verdict": "refused",
                "reason": "no goals; fail-closed",
                "findings": 0, "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    budget = dict(bundle.get("budget") or {})
    max_calls = budget.get("max_calls")
    max_cost = budget.get("max_cost")
    spent_calls = 0
    spent_cost = 0.0
    rows = []
    for index, goal in enumerate(goals):
        if isinstance(goal, str):
            goal = {"objective": goal}
        name = str(goal.get("name") or
                   goal.get("objective") or f"goal-{index + 1}")
        remaining_calls = None if max_calls is None else \
            max(0, max_calls - spent_calls)
        remaining_cost = None if max_cost is None else \
            max(0.0, max_cost - spent_cost)
        if remaining_calls == 0 or remaining_cost == 0:
            rows.append({"goal": name, "verdict": "not-run",
                         "reason": "shared budget spent",
                         "usage": {"calls": 0, "cost": 0.0}})
            continue
        sub = {**goal,
               "budget": {"max_calls": remaining_calls,
                          "max_cost": remaining_cost}}
        result = run_swarm(sub, executor=executor)
        usage = result.get("usage") or {"calls": 0, "cost": 0.0}
        spent_calls += usage["calls"]
        spent_cost += usage["cost"]
        rows.append({"goal": name,
                     "verdict": result["verdict"],
                     "completeness":
                     result.get("completeness"),
                     "usage": usage,
                     "incomplete": result.get("incomplete")})
    return {"verdict": "batched", "goals": rows,
            "shared_budget": {"max_calls": max_calls,
                              "max_cost": max_cost},
            "spent": {"calls": spent_calls,
                      "cost": round(spent_cost, 6)},
            "remaining": {
                "calls": None if max_calls is None else
                max_calls - spent_calls,
                "cost": None if max_cost is None else
                round(max_cost - spent_cost, 6)},
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "decompose", "run", "batch"])
    parser.add_argument("--bundle", required=True)
    args = parser.parse_args(argv)
    with open(args.bundle, encoding="utf-8") as handle:
        bundle = json.load(handle)
    fn = {"decompose": decompose, "run": run_swarm,
          "batch": batch_goals}[args.command]
    print(json.dumps(fn(bundle), indent=2, sort_keys=True,
                     default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
