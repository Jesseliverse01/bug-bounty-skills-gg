#!/usr/bin/env python3
"""Swarm topology: know when the swarm has split in two.

Fragments and workers form a graph. When a link dies the
graph can partition: two groups, each seeing half the hunt,
each tempted to recompose as if it were whole. This module
detects partitions, names the bridge links whose loss would
split the graph, and plans bounded reconnection or handoff.
A partitioned swarm does not recompose as complete; it
escalates to the owner with the split written down.

Planning and state only. This module opens no connection
and moves no traffic; transports belong to the lanes that
own them.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

MAX_RECONNECT_ATTEMPTS = 3


def _graph(bundle):
    nodes = [str(n) for n in bundle.get("nodes") or []]
    edges = []
    for raw in bundle.get("edges") or []:
        if isinstance(raw, (list, tuple)) and len(raw) == 2:
            a, b = str(raw[0]), str(raw[1])
            if a != b:
                edges.append((a, b))
                for node in (a, b):
                    if node not in nodes:
                        nodes.append(node)
    adjacency = {node: set() for node in nodes}
    for a, b in edges:
        adjacency[a].add(b)
        adjacency[b].add(a)
    return nodes, edges, adjacency


def _components(nodes, adjacency, skip_edge=None):
    seen, parts = set(), []
    for start in nodes:
        if start in seen:
            continue
        stack, part = [start], []
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            part.append(node)
            for nxt in adjacency[node]:
                if skip_edge and {node, nxt} == set(skip_edge):
                    continue
                if nxt not in seen:
                    stack.append(nxt)
        parts.append(sorted(part))
    return parts


def analyze(bundle):
    """Partition, bridge, and recompose verdict for a graph.

    Bundle: nodes, edges ([a, b] pairs), attempts already
    spent reconnecting (bounded, then escalate).
    """
    bundle = bundle or {}
    nodes, edges, adjacency = _graph(bundle)
    if not nodes:
        return {"verdict": "empty", "findings": 0,
                "proof": "NOT RUN",
                "reason": "no nodes supplied; topology is "
                          "NOT RUN, not healthy",
                "submit": "owner-decision-only"}
    parts = _components(nodes, adjacency)
    partitioned = len(parts) > 1
    bridges = []
    for edge in edges:
        if len(_components(nodes, adjacency,
                           skip_edge=edge)) > len(parts):
            bridges.append(list(edge))
    attempts = int(bundle.get("attempts") or 0)
    if not partitioned:
        plan = {"action": "none",
                "detail": "graph is connected"}
    elif attempts >= MAX_RECONNECT_ATTEMPTS:
        plan = {"action": "escalate-owner",
                "detail": f"{attempts} reconnect attempts "
                          "spent; the owner decides, the "
                          "swarm does not loop"}
    else:
        plan = {"action": "reconnect",
                "attempt": attempts + 1,
                "max_attempts": MAX_RECONNECT_ATTEMPTS,
                "detail": "rejoin the smallest partition "
                          "first, hand its fragments to the "
                          "largest partition if the link "
                          "stays dead"}
    return {
        "verdict": "partitioned" if partitioned
        else "connected",
        "nodes": nodes,
        "partitions": parts,
        "partition_count": len(parts),
        "bridges": bridges,
        "recompose_allowed": not partitioned,
        "recompose_note": (
            "partitioned swarm cannot recompose as complete; "
            "completeness from one side is not the whole hunt"
            if partitioned else
            "connected; recompose still needs the "
            "completeness threshold"),
        "recovery_plan": plan,
        "findings": 0, "proof": "NOT RUN",
        "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    return analyze(bundle)


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("analyze", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    print(json.dumps(auto_pipeline(_load(args.bundle)),
                     indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
