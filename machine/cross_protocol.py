#!/usr/bin/env python3
"""Cross-protocol chain modeling. Own-written, stdlib only.

Nodes are protocols or contracts with roles; edges are trust
assumptions between them. A path from an attacker entry to a
value sink is only complete when every precondition on its
edges is satisfied by supplied facts. One missing precondition
makes the path incomplete, not proven, and the missing piece
is named so the hunter knows what to go verify. Output is
hypotheses for the auditor trio with severity_basis attached;
claimed severity passes through untouched.

Graph extraction is hunter-supplied for now. Auto-extraction
from source or bytecode is future work and is not claimed.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ROLES = {"amm", "lending", "oracle", "vault", "flashloan",
         "token", "bridge", "governance", "attacker", "sink",
         "other"}
EDGE_PRECONDITIONS = {
    "reads_price_from": ["price_source_writable"],
    "accepts_collateral": ["collateral_value_inflatable"],
    "holds": [],
    "can_flash_borrow": ["flash_liquidity_available"],
    "delegatecall_to": ["implementation_attacker_influenced"],
    "upgradeable_by": ["upgrade_key_compromisable"],
    "mints": ["mint_authority_reachable"],
    "bridges_to": ["message_verification_weak"],
}


def _paths(edges, entry, sink, max_depth=6):
    adjacency = {}
    for edge in edges:
        adjacency.setdefault(edge["from"], []).append(edge)
    found = []

    def walk(node, trail, seen):
        if len(trail) > max_depth:
            return
        if node == sink and trail:
            found.append(list(trail))
            return
        for edge in adjacency.get(node, []):
            nxt = edge["to"]
            if nxt in seen and nxt != sink:
                continue
            walk(nxt, trail + [edge], seen | {nxt})

    walk(entry, [], {entry})
    return found


def model(spec=None):
    spec = spec or {}
    nodes = {str(n.get("id")): n for n in (spec.get("nodes") or [])
             if n.get("id")}
    edges = []
    for edge in spec.get("edges") or []:
        if edge.get("from") in nodes and edge.get("to") in nodes:
            edges.append({"from": edge["from"], "to": edge["to"],
                          "type": str(edge.get("type") or "holds"),
                          "preconditions": list(
                              edge.get("preconditions")
                              or EDGE_PRECONDITIONS.get(
                                  edge.get("type"), []))})
    entry = str(spec.get("entry") or "attacker")
    sink = str(spec.get("sink") or "sink")
    facts = set(spec.get("facts") or [])
    result = {"lane": "cross_protocol",
              "claimed_severity": spec.get("claimed_severity"),
              "severity_basis": spec.get("severity_basis"),
              "nodes": len(nodes), "edges": len(edges)}
    if entry not in nodes or sink not in nodes:
        result.update({"verdict": "NOT RUN",
                       "reason": "entry and sink nodes required",
                       "paths": []})
        return result
    paths = []
    for trail in _paths(edges, entry, sink,
                        int(spec.get("max_depth", 6))):
        needed = sorted({p for e in trail
                         for p in e["preconditions"]})
        missing = [p for p in needed if p not in facts]
        paths.append({
            "route": [entry] + [e["to"] for e in trail],
            "edge_types": [e["type"] for e in trail],
            "preconditions": needed,
            "missing": missing,
            "complete": not missing,
            "score": round(1.0 / (1 + len(needed) + len(missing)),
                           4)})
    paths.sort(key=lambda p: (not p["complete"], -p["score"]))
    result["paths"] = paths
    complete = [p for p in paths if p["complete"]]
    if complete:
        result["verdict"] = "candidate"
        result["reason"] = ("%d complete cross-protocol path(s); "
                            "preconditions all supplied, proof "
                            "still needs a fork PoC" % len(complete))
    elif paths:
        result["verdict"] = "incomplete"
        result["reason"] = ("paths exist but preconditions are "
                            "missing; verify: %s"
                            % ", ".join(sorted(
                                {m for p in paths
                                 for m in p["missing"]})))
    else:
        result["verdict"] = "no_signal"
        result["reason"] = "no route from entry to sink in graph"
    result["hypotheses"] = [{
        "route": p["route"], "complete": p["complete"],
        "missing": p["missing"],
        "severity_basis": spec.get("severity_basis"),
        "claimed_severity": spec.get("claimed_severity")}
        for p in paths]
    return result


def fixture(with_flashloan=True):
    """Cream-shaped lab: lending reads AMM spot, accepts the LP
    token as collateral, flash liquidity funds the skew. Drop
    the flash loan edge and the same graph goes incomplete."""
    edges = [
        {"from": "amm", "to": "lending",
         "type": "reads_price_from"},
        {"from": "lending", "to": "sink",
         "type": "accepts_collateral"},
    ]
    facts = ["price_source_writable",
             "collateral_value_inflatable"]
    if with_flashloan:
        edges.insert(0, {"from": "attacker", "to": "flash",
                         "type": "can_flash_borrow"})
        edges.insert(1, {"from": "flash", "to": "amm",
                         "type": "holds"})
        facts.append("flash_liquidity_available")
    else:
        # No capital source: the attacker can reach the AMM but
        # cannot fund a skew, so the precondition stays missing.
        edges.insert(0, {"from": "attacker", "to": "amm",
                         "type": "can_flash_borrow"})
    return model({
        "nodes": [{"id": "attacker", "role": "attacker"},
                  {"id": "amm", "role": "amm"},
                  {"id": "flash", "role": "flashloan"},
                  {"id": "lending", "role": "lending"},
                  {"id": "sink", "role": "sink"}],
        "edges": edges, "entry": "attacker", "sink": "sink",
        "facts": facts,
        "claimed_severity": "High",
        "severity_basis": "cross-protocol oracle and collateral "
                          "chain, fork PoC still required"})


def auto_pipeline(bundle=None):
    bundle = bundle or {}
    return model(bundle.get("cross_protocol") or bundle)


def main(argv=None):
    import json
    spec = json.loads(argv[0]) if argv else None
    print(json.dumps(model(spec) if spec else fixture(),
                     indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
