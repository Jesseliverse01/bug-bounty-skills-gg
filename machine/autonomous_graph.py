#!/usr/bin/env python3
"""Autonomous hunt workflow: dual graph, frontier, worker claims.

Own-written workflow shapes from the ARTEX comparison. The asset
graph records what exists and how assets relate. The exploration
graph records intents, dependencies, claims, outcomes, and facts
that expand the frontier. Workers claim intents under a lease;
expired leases return to the frontier instead of stranding work.

vulnexgg gates stay in charge: named scope is mandatory, empty
scope refuses, mutating or intrusive intents need recorded owner
approval, output is a lead with proof NOT RUN, claimed severity
stays verbatim, coverage keeps NOT RUN in the denominator, and
submit remains the owner's decision. Nothing here dials a target,
runs a tool, starts a server, or submits a report.

Stdlib only. State is one JSON-shaped dict; every transition is
hash-chained so a checkpoint can prove what happened before a
resume. Time is injectable for deterministic tests.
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
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
HOST = re.compile(r"^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+$")
VALUE = {"critical": 100, "high": 75, "medium": 45, "low": 20,
         "info": 5}
TERMINAL = {"done", "blocked", "retired"}


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _host(asset):
    raw = str(asset.get("host") or asset.get("target")
              or asset.get("url") or "").strip().lower()
    if "://" in raw:
        return urlsplit(raw).hostname or ""
    return raw.split("/")[0].split(":")[0]


def _in_scope(host, scope):
    for entry in scope:
        if entry.startswith("*."):
            suffix = entry[2:]
            if host == suffix or host.endswith("." + suffix):
                return True
        elif host == entry:
            return True
    return False


def _event(state, kind, detail, now):
    prev = state["events"][-1]["hash"] if state["events"] else "0" * 64
    row = {"seq": len(state["events"]) + 1, "kind": kind,
           "at": now, "detail": detail, "prev": prev}
    row["hash"] = _hash(row)
    state["events"].append(row)
    return row


def _intent(raw, assets):
    lane = str(raw.get("lane") or "recon").lower()
    home = str(raw.get("home") or raw.get("bug_home") or lane).lower()
    value = str(raw.get("value_at_risk") or raw.get("severity")
                or "medium").lower()
    return {
        "id": str(raw.get("id") or ""),
        "asset": str(raw.get("asset") or ""),
        "lane": lane,
        "home": home,
        "title": str(raw.get("title") or raw.get("id") or "intent"),
        "value_at_risk": value if value in VALUE else "medium",
        "claimed_severity": raw.get("severity"),
        "severity_preserved": True,
        "confidence": max(0.0, min(1.0, float(
            raw.get("confidence", 0.5)))),
        "novelty": max(0.0, min(1.0, float(raw.get("novelty", 0.5)))),
        "chain_potential": max(0.0, min(1.0, float(
            raw.get("chain_potential", 0.0)))),
        "cost": max(0.0, float(raw.get("cost", 1.0))),
        "risk": max(0.0, min(1.0, float(raw.get("risk", 0.0)))),
        "depends_on": [str(x) for x in raw.get("depends_on") or []],
        "mutating": bool(raw.get("mutating")),
        "intrusive": bool(raw.get("intrusive")),
        "owner_approval": bool(raw.get("owner_approval")),
        "status": "pending",
        "attempts": 0,
        "claim": None,
        "outcome": None,
        "proof": "NOT RUN",
        "asset_known": str(raw.get("asset") or "") in assets,
    }


def _has_cycle(intents):
    graph = {i["id"]: i["depends_on"] for i in intents}
    visiting, visited = set(), set()

    def walk(node):
        if node in visiting:
            return True
        if node in visited or node not in graph:
            return False
        visiting.add(node)
        found = any(walk(dep) for dep in graph[node])
        visiting.discard(node)
        visited.add(node)
        return found

    return any(walk(node) for node in graph)


def build_graph(bundle, now=None):
    """Build asset + exploration graphs, fail closed on scope."""
    bundle = bundle or {}
    now = int(time.time() if now is None else now)
    if _secret(bundle):
        return {"verdict": "rejected", "reason": "secret value in bundle"}
    scope = [str(x).strip().lower()
             for x in bundle.get("scope_hosts") or []]
    if not scope or any(not HOST.match(x) for x in scope):
        return {"verdict": "rejected",
                "reason": "named valid scope hosts required; "
                          "empty scope refuses"}
    assets, rejected = {}, []
    for raw in bundle.get("assets") or []:
        asset_id = str(raw.get("id") or "")
        host = _host(raw)
        if not asset_id or asset_id in assets:
            rejected.append({"id": asset_id, "reason": "missing or "
                             "duplicate asset id"})
            continue
        if host and not _in_scope(host, scope):
            rejected.append({"id": asset_id, "host": host,
                             "reason": "asset host outside scope"})
            continue
        assets[asset_id] = {
            "id": asset_id, "host": host,
            "kind": str(raw.get("kind") or "asset"),
            "name": str(raw.get("name") or asset_id),
            "parent": str(raw.get("parent") or ""),
            "signals": [str(x) for x in raw.get("signals") or []],
        }
    if not assets:
        return {"verdict": "rejected", "reason": "no in-scope assets",
                "rejected": rejected}
    intents, seen = [], set()
    for raw in bundle.get("intents") or []:
        intent = _intent(raw, assets)
        if not intent["id"] or intent["id"] in seen:
            rejected.append({"id": intent["id"],
                             "reason": "missing or duplicate intent id"})
            continue
        if not intent["asset_known"]:
            rejected.append({"id": intent["id"],
                             "reason": "intent asset unknown or "
                                       "outside scope"})
            continue
        seen.add(intent["id"])
        intents.append(intent)
    if not intents:
        return {"verdict": "rejected", "reason": "no valid intents",
                "rejected": rejected}
    unknown_deps = sorted({dep for i in intents
                           for dep in i["depends_on"] if dep not in seen})
    if unknown_deps:
        return {"verdict": "rejected",
                "reason": "unknown intent dependencies",
                "unknown_dependencies": unknown_deps}
    if _has_cycle(intents):
        return {"verdict": "rejected",
                "reason": "intent dependency cycle"}
    budget = bundle.get("budget") or {}
    state = {
        "version": 1,
        "engagement_id": str(bundle.get("engagement_id") or "hunt"),
        "scope_hosts": scope,
        "assets": assets,
        "intents": {i["id"]: i for i in intents},
        "facts": [],
        "leads": [],
        "events": [],
        "budget": {
            "max_claims": max(1, int(budget.get("max_claims", 4))),
            "max_attempts": max(1, int(budget.get("max_attempts", 3))),
            "spend_limit_usd": float(budget.get("spend_limit_usd", 0)),
            "spend_usd": float(budget.get("spend_usd", 0)),
            "time_limit_s": float(budget.get("time_limit_s", 0)),
            "elapsed_s": float(budget.get("elapsed_s", 0)),
        },
        "created_at": now,
        "submit": "owner-decision-only",
    }
    _event(state, "graph-built",
           {"assets": len(assets), "intents": len(intents),
            "rejected": len(rejected)}, now)
    return {"verdict": "built", "state": state, "rejected": rejected,
            "asset_graph": asset_graph(state),
            "exploration_graph": exploration_graph(state)}


def asset_graph(state):
    nodes = [{"id": a["id"], "kind": a["kind"], "host": a["host"]}
             for a in state["assets"].values()]
    edges = [{"from": a["parent"], "to": a["id"], "rel": "contains"}
             for a in state["assets"].values()
             if a["parent"] in state["assets"]]
    return {"nodes": nodes, "edges": edges}


def exploration_graph(state):
    nodes = [{"id": i["id"], "asset": i["asset"], "lane": i["lane"],
              "home": i["home"], "status": i["status"]}
             for i in state["intents"].values()]
    edges = []
    for intent in state["intents"].values():
        edges.append({"from": intent["id"], "to": intent["asset"],
                      "rel": "targets"})
        edges += [{"from": dep, "to": intent["id"], "rel": "unlocks"}
                  for dep in intent["depends_on"]]
    return {"nodes": nodes, "edges": edges}


def _reclaim_expired(state, now):
    reclaimed = []
    for intent in state["intents"].values():
        claim = intent.get("claim") or {}
        if intent["status"] == "claimed" and \
                float(claim.get("expires_at", 0)) <= now:
            intent["status"] = "pending"
            intent["claim"] = None
            reclaimed.append(intent["id"])
    if reclaimed:
        _event(state, "leases-reclaimed", {"intents": reclaimed}, now)
    return reclaimed


def _score(state, intent):
    covered = {(i["asset"], i["home"])
               for i in state["intents"].values()
               if i["status"] == "done"}
    gap = 0 if (intent["asset"], intent["home"]) in covered else 18
    score = VALUE[intent["value_at_risk"]]
    score += gap
    score += 20 * intent["confidence"]
    score += 15 * intent["novelty"]
    score += 20 * intent["chain_potential"]
    score -= min(25.0, 5 * intent["cost"])
    score -= 20 * intent["risk"]
    score -= 8 * intent["attempts"]
    return round(score, 3)


def frontier(bundle, now=None):
    """Rank claimable intents; blocked work stays visible."""
    state = copy.deepcopy((bundle or {}).get("state") or bundle or {})
    if not state.get("intents"):
        return {"verdict": "incomplete", "status": "NOT RUN",
                "reason": "built graph state required", "frontier": []}
    now = int(time.time() if now is None else now)
    reclaimed = _reclaim_expired(state, now)
    budget = state["budget"]
    budget_stop = (
        (budget["spend_limit_usd"] > 0
         and budget["spend_usd"] >= budget["spend_limit_usd"])
        or (budget["time_limit_s"] > 0
            and budget["elapsed_s"] >= budget["time_limit_s"]))
    ready, blocked = [], []
    for intent in state["intents"].values():
        if intent["status"] != "pending":
            continue
        deps_done = all(state["intents"][dep]["status"] == "done"
                        for dep in intent["depends_on"])
        approval = not (intent["mutating"] or intent["intrusive"]) \
            or intent["owner_approval"]
        row = {"id": intent["id"], "asset": intent["asset"],
               "lane": intent["lane"], "home": intent["home"],
               "score": _score(state, intent),
               "value_at_risk": intent["value_at_risk"],
               "claimed_severity": intent["claimed_severity"],
               "severity_preserved": True, "proof": "NOT RUN"}
        if budget_stop:
            blocked.append({**row, "reason": "budget exhausted"})
        elif not deps_done:
            blocked.append({**row, "reason": "dependencies not done"})
        elif not approval:
            blocked.append({**row,
                            "reason": "owner approval required"})
        elif intent["attempts"] >= budget["max_attempts"]:
            blocked.append({**row, "reason": "attempt budget spent"})
        else:
            ready.append(row)
    ready.sort(key=lambda r: (-r["score"], r["id"]))
    blocked.sort(key=lambda r: (-r["score"], r["id"]))
    return {"verdict": "ranked", "state": state, "frontier": ready,
            "blocked": blocked, "reclaimed": reclaimed,
            "denominator": len(state["intents"])}


def claim(bundle, now=None):
    """Claim frontier intents for one worker under a lease."""
    bundle = bundle or {}
    now = int(time.time() if now is None else now)
    ranked = frontier(bundle, now=now)
    if ranked["verdict"] != "ranked":
        return ranked
    state = ranked["state"]
    worker = bundle.get("worker") or {}
    worker_id = str(worker.get("id") or "")
    if not worker_id:
        return {"verdict": "rejected", "reason": "worker id required",
                "state": state}
    lanes = {str(x).lower() for x in worker.get("lanes") or []}
    homes = {str(x).lower() for x in worker.get("homes") or []}
    limit = max(1, min(int(bundle.get("limit", 1)),
                       state["budget"]["max_claims"]))
    lease_s = max(30, int(bundle.get("lease_s", 900)))
    active_assets = {i["asset"] for i in state["intents"].values()
                     if i["status"] == "claimed"}
    claimed = []
    for row in ranked["frontier"]:
        if len(claimed) >= limit:
            break
        if lanes and row["lane"] not in lanes:
            continue
        if homes and row["home"] not in homes:
            continue
        if row["asset"] in active_assets and \
                not bundle.get("allow_parallel_asset"):
            continue
        intent = state["intents"][row["id"]]
        token = _hash([state["engagement_id"], row["id"], worker_id,
                       now, intent["attempts"]])[:32]
        intent["status"] = "claimed"
        intent["attempts"] += 1
        intent["claim"] = {"worker": worker_id, "token": token,
                           "claimed_at": now,
                           "heartbeat_at": now,
                           "expires_at": now + lease_s}
        active_assets.add(row["asset"])
        claimed.append({**row, "worker": worker_id, "token": token,
                        "expires_at": now + lease_s,
                        "packet": {
                            "intent": row["id"],
                            "asset": state["assets"][row["asset"]],
                            "scope_hosts": state["scope_hosts"],
                            "lane": row["lane"], "home": row["home"],
                            "proof": "NOT RUN",
                            "output": "lead only; evidence verifier "
                                      "or fork proof decides",
                            "submit": "owner-decision-only"}})
    if claimed:
        _event(state, "intents-claimed",
               {"worker": worker_id,
                "intents": [c["id"] for c in claimed]}, now)
    return {"verdict": "claimed" if claimed else "empty",
            "state": state, "claimed": claimed,
            "frontier": ranked["frontier"],
            "blocked": ranked["blocked"]}


def heartbeat(bundle, now=None):
    bundle = bundle or {}
    state = copy.deepcopy(bundle.get("state") or {})
    now = int(time.time() if now is None else now)
    intent = (state.get("intents") or {}).get(bundle.get("intent"))
    claim_row = (intent or {}).get("claim") or {}
    if not intent or intent["status"] != "claimed" or \
            claim_row.get("worker") != bundle.get("worker") or \
            claim_row.get("token") != bundle.get("token"):
        return {"verdict": "rejected",
                "reason": "lease holder and token required",
                "state": state}
    lease_s = max(30, int(bundle.get("lease_s", 900)))
    claim_row["heartbeat_at"] = now
    claim_row["expires_at"] = now + lease_s
    _event(state, "heartbeat", {"intent": intent["id"],
                                "worker": bundle["worker"]}, now)
    return {"verdict": "renewed", "state": state,
            "expires_at": claim_row["expires_at"]}


def _expand(state, facts, now):
    added_assets, added_intents, rejected = [], [], []
    for fact in facts or []:
        if _secret(fact):
            rejected.append({"reason": "secret value in fact"})
            continue
        for raw in fact.get("assets") or []:
            asset_id = str(raw.get("id") or "")
            host = _host(raw)
            if not asset_id or asset_id in state["assets"]:
                continue
            if host and not _in_scope(host, state["scope_hosts"]):
                rejected.append({"id": asset_id,
                                 "reason": "asset outside scope"})
                continue
            state["assets"][asset_id] = {
                "id": asset_id, "host": host,
                "kind": str(raw.get("kind") or "asset"),
                "name": str(raw.get("name") or asset_id),
                "parent": str(raw.get("parent") or ""),
                "signals": [str(x) for x in raw.get("signals") or []]}
            added_assets.append(asset_id)
        for raw in fact.get("intents") or []:
            intent = _intent(raw, state["assets"])
            key = (intent["asset"], intent["lane"], intent["home"])
            duplicate = any(
                (i["asset"], i["lane"], i["home"]) == key
                and i["status"] not in TERMINAL
                for i in state["intents"].values())
            if not intent["id"] or intent["id"] in state["intents"] \
                    or not intent["asset_known"] or duplicate:
                rejected.append({"id": intent["id"],
                                 "reason": "duplicate, unknown asset, "
                                           "or live semantic twin"})
                continue
            if any(dep not in state["intents"]
                   for dep in intent["depends_on"]):
                rejected.append({"id": intent["id"],
                                 "reason": "unknown dependency"})
                continue
            state["intents"][intent["id"]] = intent
            added_intents.append(intent["id"])
    if added_assets or added_intents:
        _event(state, "frontier-expanded",
               {"assets": added_assets, "intents": added_intents}, now)
    return {"added_assets": added_assets,
            "added_intents": added_intents, "rejected": rejected}


def complete(bundle, now=None):
    """Record one worker outcome and expand from its facts."""
    bundle = bundle or {}
    if _secret(bundle):
        return {"verdict": "rejected", "reason": "secret value in record"}
    state = copy.deepcopy(bundle.get("state") or {})
    now = int(time.time() if now is None else now)
    intent = (state.get("intents") or {}).get(bundle.get("intent"))
    claim_row = (intent or {}).get("claim") or {}
    if not intent or intent["status"] != "claimed" or \
            claim_row.get("worker") != bundle.get("worker") or \
            claim_row.get("token") != bundle.get("token"):
        return {"verdict": "rejected",
                "reason": "lease holder and token required",
                "state": state}
    outcome = str(bundle.get("outcome") or "no-lead").lower()
    if outcome not in {"lead", "no-lead", "blocked", "failed"}:
        return {"verdict": "rejected", "reason": "unknown outcome",
                "state": state}
    intent["claim"] = None
    intent["outcome"] = outcome
    intent["proof"] = "NOT RUN"
    if outcome == "failed" and \
            intent["attempts"] < state["budget"]["max_attempts"]:
        intent["status"] = "pending"
    elif outcome == "blocked":
        intent["status"] = "blocked"
    else:
        intent["status"] = "done"
    lead = None
    if outcome == "lead":
        lead = {"intent": intent["id"], "asset": intent["asset"],
                "lane": intent["lane"], "home": intent["home"],
                "title": str(bundle.get("title") or intent["title"]),
                "claimed_severity": bundle.get(
                    "severity", intent["claimed_severity"]),
                "severity_preserved": True,
                "evidence_hash": bundle.get("evidence_hash"),
                "proof": "NOT RUN", "finding": False,
                "next": "evidence verifier or fork proof, then "
                        "dual-run and fresh replay"}
        state["leads"].append(lead)
    facts = bundle.get("facts") or []
    state["facts"].extend(facts)
    expansion = _expand(state, facts, now)
    spend = float(bundle.get("spend_usd") or 0)
    elapsed = float(bundle.get("elapsed_s") or 0)
    state["budget"]["spend_usd"] += max(0.0, spend)
    state["budget"]["elapsed_s"] += max(0.0, elapsed)
    _event(state, "intent-completed",
           {"intent": intent["id"], "outcome": outcome,
            "worker": bundle["worker"]}, now)
    return {"verdict": "recorded", "state": state, "lead": lead,
            "expansion": expansion, "coverage": coverage(state),
            "findings": 0, "proof": "NOT RUN"}


def coverage(state):
    state = (state or {}).get("state") or state or {}
    intents = list((state.get("intents") or {}).values())
    if not intents:
        return {"verdict": "incomplete", "status": "NOT RUN",
                "denominator": 0, "coverage": "0/0"}
    cells = {}
    for intent in intents:
        key = f"{intent['asset']}|{intent['home']}"
        cell = cells.setdefault(key, {"asset": intent["asset"],
                                      "home": intent["home"],
                                      "status": "NOT RUN",
                                      "intents": []})
        cell["intents"].append(intent["id"])
        if intent["status"] == "done":
            cell["status"] = "covered"
        elif intent["status"] == "claimed" \
                and cell["status"] != "covered":
            cell["status"] = "claimed"
        elif intent["status"] == "blocked" \
                and cell["status"] == "NOT RUN":
            cell["status"] = "blocked"
    covered = sum(1 for c in cells.values()
                  if c["status"] == "covered")
    counts = {}
    for intent in intents:
        counts[intent["status"]] = counts.get(intent["status"], 0) + 1
    return {"verdict": "mapped", "cells": sorted(
                cells.values(), key=lambda c: (c["asset"], c["home"])),
            "coverage": f"{covered}/{len(cells)}",
            "coverage_pct": round(100 * covered / len(cells), 2),
            "denominator": len(cells), "not_run": len(cells) - covered,
            "intent_counts": counts,
            "leads": len(state.get("leads") or []), "findings": 0,
            "proof": "NOT RUN"}


def checkpoint(bundle, now=None):
    state = copy.deepcopy((bundle or {}).get("state") or bundle or {})
    if not state.get("events"):
        return {"verdict": "incomplete", "status": "NOT RUN",
                "reason": "built graph state required"}
    prev = "0" * 64
    for row in state["events"]:
        body = {k: row[k] for k in ("seq", "kind", "at", "detail",
                                    "prev")}
        if row["prev"] != prev or row["hash"] != _hash(body):
            return {"verdict": "rejected",
                    "reason": "event hash chain broken",
                    "seq": row.get("seq")}
        prev = row["hash"]
    cov = coverage(state)
    remaining = [i["id"] for i in state["intents"].values()
                 if i["status"] not in TERMINAL]
    return {"verdict": "resume" if remaining else "complete",
            "state": state, "coverage": cov,
            "remaining": remaining, "events": len(state["events"]),
            "checkpoint_hash": _hash({"state": state, "prev": prev}),
            "submit": "owner-decision-only"}


def auto_pipeline(bundle, now=None):
    """Build, rank, claim for named workers, map coverage."""
    bundle = bundle or {}
    now = int(time.time() if now is None else now)
    built = build_graph(bundle, now=now)
    if built["verdict"] != "built":
        return {**built, "proof": "NOT RUN", "findings": 0}
    state = built["state"]
    claims = []
    for worker in bundle.get("workers") or []:
        result = claim({"state": state, "worker": worker,
                        "limit": worker.get("limit", 1),
                        "lease_s": bundle.get("lease_s", 900),
                        "allow_parallel_asset": bundle.get(
                            "allow_parallel_asset")}, now=now)
        state = result["state"]
        claims.extend(result["claimed"])
    ranked = frontier({"state": state}, now=now)
    return {"verdict": "dispatched" if claims else "planned",
            "state": state, "claimed": claims,
            "frontier": ranked["frontier"],
            "blocked": ranked["blocked"],
            "coverage": coverage(state),
            "asset_graph": asset_graph(state),
            "exploration_graph": exploration_graph(state),
            "checkpoint": checkpoint({"state": state}, now=now),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


FUNCS = {"graph": build_graph, "frontier": frontier, "claim": claim,
         "heartbeat": heartbeat, "complete": complete,
         "coverage": coverage, "checkpoint": checkpoint,
         "auto": auto_pipeline}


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
