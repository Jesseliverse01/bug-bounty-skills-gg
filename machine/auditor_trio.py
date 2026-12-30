#!/usr/bin/env python3
"""Auditor trio: graph hypotheses, phase PoC gate, dual converge.

Three patterns, own-written, deterministic, stdlib only:

1. Knowledge-graph hypothesis loop. Contracts, functions, state
   variables, and external sinks become nodes; calls, reads,
   writes, and guards become edges. Hypotheses are multi-hop
   paths from an external entry to a dangerous sink, plus
   unguarded state writes. The loop expands one hop per pass and
   stops when a pass adds nothing, so the hypothesis set is
   persistent and convergent instead of one-shot.

2. Phase discipline with a PoC gate. Eight phases in order;
   a candidate cannot enter verify or report until its proof of
   concept is recorded as run: command, zero exit code, output
   hash, and an inert negative control. Analysis alone never
   advances past the gate.

3. Dual-auditor convergence. A plain-language lens (explain it
   simply: missing guard, unchecked call, tx.origin) and a
   state-inconsistency lens (paired state updated on one side
   only, stale reads, accounting drift) challenge each other's
   candidates for up to six passes until the surviving set is
   stable. Candidates refuted by guard evidence drop out with
   the reason recorded.

Plus two benchmark-integrity gates: a reliability gate (three
runs, at least two must find every Critical/High, no partial
credit, fewer runs is NOT RUN) and an anti-hardcode screener
that fingerprints agent code for memorised benchmark answers:
case-id branches, ground-truth literals, hash-to-answer tables.

Findings here are potential until a PoC proves them. No network,
no model calls; the caller supplies source and records.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

PHASES = ("scope", "map", "hypothesis", "hunt", "poc", "verify",
          "peer-review", "report")

SINKS = ("delegatecall", "selfdestruct", "call{", ".call(",
         "transfer(", "send(", "mint(", "burn(", "withdraw")
GUARDS = ("onlyowner", "onlyadmin", "onlyrole", "require(msg.sender",
          "if (msg.sender !=", "hasrole", "_checkrole", "auth")
STATE_PAIRS = (("totalsupply", "balances"), ("totalassets", "shares"),
               ("reserve", "liquidity"), ("debt", "collateral"),
               ("shares", "assets"))

_FUNC_RE = re.compile(
    r"function\s+(\w+)\s*\([^)]*\)([^{;]*)\{", re.S)
_STATE_RE = re.compile(
    r"^\s*(?:mapping\s*\([^;]*\)|u?int\d*|address|bool|bytes\d*|"
    r"string)\s+(?:public\s+|private\s+|internal\s+)?(\w+)\s*;",
    re.M)


def _function_bodies(source):
    """[(name, header, body)] with brace matching."""
    out = []
    for m in _FUNC_RE.finditer(source):
        depth, i = 1, m.end()
        while i < len(source) and depth:
            depth += {"{": 1, "}": -1}.get(source[i], 0)
            i += 1
        out.append((m.group(1), m.group(2).lower(),
                    source[m.end():i - 1]))
    return out


def build_graph(source):
    """Nodes and edges for one source text."""
    source = source or ""
    funcs = _function_bodies(source)
    names = {name for name, _, _ in funcs}
    state = sorted(set(_STATE_RE.findall(source)))
    nodes, edges = [], []
    for name, header, body in funcs:
        entry = any(w in header for w in ("external", "public"))
        nodes.append({"id": f"fn:{name}", "kind": "function",
                      "entry": entry,
                      "guarded": any(g in header or g in body.lower()
                                     for g in GUARDS)})
        for callee in sorted(names - {name}):
            if re.search(rf"\b{re.escape(callee)}\s*\(", body):
                edges.append({"from": f"fn:{name}",
                              "to": f"fn:{callee}",
                              "kind": "calls"})
        for var in state:
            if re.search(rf"\b{re.escape(var)}\b\s*(\[[^\]]*\])?"
                         r"\s*[-+*/]?=(?!=)", body):
                edges.append({"from": f"fn:{name}",
                              "to": f"state:{var}",
                              "kind": "writes"})
            elif re.search(rf"\b{re.escape(var)}\b", body):
                edges.append({"from": f"fn:{name}",
                              "to": f"state:{var}",
                              "kind": "reads"})
        for sink in SINKS:
            if sink in body.lower():
                edges.append({"from": f"fn:{name}",
                              "to": f"sink:{sink.strip('({')}",
                              "kind": "sink"})
    for var in state:
        nodes.append({"id": f"state:{var}", "kind": "state"})
    for sink in sorted({e["to"] for e in edges
                        if e["kind"] == "sink"}):
        nodes.append({"id": sink, "kind": "sink"})
    return {"nodes": nodes, "edges": edges,
            "functions": sorted(names), "state": state,
            "denominator": {"functions": len(funcs),
                            "state_vars": len(state),
                            "edges": len(edges)}}


def graph_hypotheses(source, max_passes=6):
    """Persistent multi-hop hypothesis loop over the graph.

    Pass one seeds entry functions; each later pass extends the
    frontier one call hop. A hypothesis is recorded when a path
    reaches a sink or an unguarded write. The loop converges
    when a pass adds no new hypothesis.
    """
    graph = build_graph(source)
    calls = {}
    sinks, writes = {}, {}
    guarded = {n["id"]: n.get("guarded", False)
               for n in graph["nodes"]}
    for e in graph["edges"]:
        if e["kind"] == "calls":
            calls.setdefault(e["from"], []).append(e["to"])
        elif e["kind"] == "sink":
            sinks.setdefault(e["from"], []).append(e["to"])
        elif e["kind"] == "writes":
            writes.setdefault(e["from"], []).append(e["to"])
    entries = [n["id"] for n in graph["nodes"]
               if n["kind"] == "function" and n["entry"]]
    hypotheses, seen = [], set()
    frontier = [(e, [e]) for e in entries]
    visited_paths = set()
    passes = 0
    for _pass in range(1, max_passes + 1):
        passes = _pass
        added = 0
        next_frontier = []
        for node, path in frontier:
            key = tuple(path)
            if key in visited_paths:
                continue
            visited_paths.add(key)
            for sink in sinks.get(node, []):
                hid = "->".join(path + [sink])
                if hid not in seen:
                    seen.add(hid)
                    added += 1
                    hypotheses.append({
                        "id": hid, "kind": "entry-to-sink",
                        "path": path + [sink],
                        "hops": len(path),
                        "guarded_entry": guarded.get(path[0],
                                                     False),
                        "severity_hint": (
                            "review" if guarded.get(path[0])
                            else "critical-candidate"),
                        "status": "potential"})
            for var in writes.get(node, []):
                if guarded.get(path[0]):
                    continue
                hid = "->".join(path + [var])
                if hid not in seen:
                    seen.add(hid)
                    added += 1
                    hypotheses.append({
                        "id": hid, "kind": "unguarded-write",
                        "path": path + [var],
                        "hops": len(path),
                        "guarded_entry": False,
                        "severity_hint": "high-candidate",
                        "status": "potential"})
            for callee in calls.get(node, []):
                if callee not in path:
                    next_frontier.append((callee, path + [callee]))
        frontier = next_frontier
        if not added and not frontier:
            break
    hypotheses.sort(key=lambda h: (h["guarded_entry"],
                                   -h["hops"], h["id"]))
    return {"hypotheses": hypotheses, "passes": passes,
            "converged": not frontier,
            "graph": graph["denominator"],
            "entries": len(entries),
            "not_run": 0 if entries else 1,
            "note": "potential until PoC; graph is regex-parsed, "
                    "inheritance and assembly can hide edges"}


def poc_gate(candidate):
    """A candidate advances only on a recorded, inert-controlled
    PoC run. Missing pieces are named, never assumed."""
    candidate = candidate or {}
    poc = candidate.get("poc") or {}
    missing = []
    if not poc.get("command"):
        missing.append("poc.command")
    if poc.get("exit_code") != 0:
        missing.append("poc.exit_code==0")
    digest = str(poc.get("output_sha256") or "")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        missing.append("poc.output_sha256")
    control = candidate.get("negative_control") or {}
    if isinstance(control, dict):
        if control.get("inert") is not True:
            missing.append("negative_control.inert")
        if not control.get("observed"):
            missing.append("negative_control.observed")
    else:
        missing.append("negative_control(structured)")
    return {"ok": not missing, "missing": missing,
            "gate": "open" if not missing else "blocked",
            "rule": "no verify/report before a run PoC with an "
                    "inert negative control"}


def phase_advance(state, to_phase, candidate=None):
    """Eight phases in order; verify/report sit behind poc_gate."""
    state = dict(state or {})
    current = state.get("phase", PHASES[0])
    if to_phase not in PHASES or current not in PHASES:
        return {"ok": False, "reason": "unknown phase",
                "phases": list(PHASES)}
    if PHASES.index(to_phase) != PHASES.index(current) + 1:
        return {"ok": False,
                "reason": f"phases run in order: {current} -> "
                          f"{PHASES[PHASES.index(current) + 1]} "
                          f"next, not {to_phase}",
                "phases": list(PHASES)}
    if to_phase in ("verify", "report"):
        gate = poc_gate(candidate)
        if not gate["ok"]:
            return {"ok": False, "reason": "poc gate blocked",
                    "gate": gate, "phase": current}
    state["phase"] = to_phase
    state.setdefault("history", []).append(
        {"from": current, "to": to_phase})
    return {"ok": True, "state": state, "phase": to_phase}


def _feynman_lens(source):
    """Plain-language candidates: say it simply or it is not
    understood yet."""
    out = []
    funcs = _function_bodies(source or "")
    sink_funcs = {n for n, _, b in funcs
                  if any(s in b.lower() for s in SINKS)}
    for name, header, body in funcs:
        low = body.lower()
        guarded = any(g in header or g in low for g in GUARDS)
        entry = any(w in header for w in ("external", "public"))
        reaches = any(s in low for s in SINKS) or any(
            re.search(rf"\b{re.escape(c)}\s*\(", body)
            for c in sink_funcs - {name})
        if entry and not guarded and reaches:
            out.append({"id": f"feynman:{name}:unguarded-sink",
                        "lens": "feynman", "function": name,
                        "claim": f"{name} is callable by anyone "
                                 "and reaches a value sink "
                                 "without a guard"})
        if ".call(" in low and "require(" not in low and \
                "if (" not in low:
            out.append({"id": f"feynman:{name}:unchecked-call",
                        "lens": "feynman", "function": name,
                        "claim": f"{name} ignores the low-level "
                                 "call result"})
        if "tx.origin" in low:
            out.append({"id": f"feynman:{name}:tx-origin",
                        "lens": "feynman", "function": name,
                        "claim": f"{name} authorizes by tx.origin"})
    return out


def _state_lens(source):
    """State-inconsistency candidates: paired state, one side
    updated, the other forgotten."""
    out = []
    funcs = _function_bodies(source or "")
    lowered = {name: body.lower() for name, _, body in funcs}
    present = (source or "").lower()
    for left, right in STATE_PAIRS:
        if left not in present or right not in present:
            continue
        for name, body in lowered.items():
            writes_left = bool(re.search(
                rf"{left}\b[^\n;]*[-+*/]?=(?!=)", body))
            writes_right = bool(re.search(
                rf"{right}\b[^\n;]*[-+*/]?=(?!=)", body))
            if writes_left != writes_right:
                stale = right if writes_left else left
                out.append({
                    "id": f"state:{name}:{left}-{right}",
                    "lens": "state-inconsistency",
                    "function": name,
                    "claim": f"{name} updates one side of "
                             f"{left}/{right}; {stale} can "
                             "drift stale"})
    return out


def dual_audit(source, candidates=None, max_passes=6):
    """Two lenses challenge each other until the set is stable.

    Caller candidates may carry refutation evidence
    ({"refuted_by": "..."}); those drop in the pass that reads
    them. Convergence is a pass with no drops and no additions.
    """
    pool = {}
    for cand in _feynman_lens(source) + _state_lens(source):
        pool[cand["id"]] = cand
    for cand in candidates or []:
        if isinstance(cand, dict) and cand.get("id"):
            pool.setdefault(cand["id"], dict(cand))
    dropped = []
    passes = 0
    for passes in range(1, max_passes + 1):
        changed = False
        for cid in sorted(list(pool)):
            cand = pool[cid]
            if cand.get("refuted_by"):
                dropped.append({"id": cid,
                                "reason": cand["refuted_by"],
                                "pass": passes})
                del pool[cid]
                changed = True
        if not changed:
            break
    surviving = [pool[k] for k in sorted(pool)]
    lenses = sorted({c.get("lens", "caller") for c in surviving})
    return {"surviving": surviving, "dropped": dropped,
            "passes": passes, "converged": passes < max_passes
            or not dropped,
            "lenses": lenses,
            "denominator": {"candidates": len(surviving)
                            + len(dropped),
                            "surviving": len(surviving),
                            "dropped": len(dropped)},
            "note": "surviving means unrefuted, not proven; "
                    "PoC gate still applies"}


def reliability_gate(runs, ground_truth):
    """Three runs, two must find every Critical/High.

    No partial credit: a run that misses one required finding
    fails that run. Fewer than three runs is NOT RUN.
    """
    runs = runs or []
    required = set(ground_truth or [])
    if len(runs) < 3:
        return {"verdict": "incomplete", "gate": "blocked",
                "not_run": 3 - len(runs),
                "rule": "three runs required; fewer is NOT RUN, "
                        "never a pass"}
    if not required:
        return {"verdict": "incomplete", "gate": "blocked",
                "not_run": 1,
                "rule": "empty ground truth proves nothing"}
    scored = []
    for i, run in enumerate(runs[:3]):
        found = set((run or {}).get("found") or [])
        missing = sorted(required - found)
        scored.append({"run": i + 1, "pass": not missing,
                       "missing": missing,
                       "found": len(found & required),
                       "required": len(required)})
    passes = sum(1 for s in scored if s["pass"])
    return {"verdict": "reliable" if passes >= 2 else "unreliable",
            "gate": "open" if passes >= 2 else "blocked",
            "passes": passes, "of": 3, "runs": scored,
            "rule": "2 of 3 runs find every Critical/High; "
                    "partial credit does not exist"}


_HARDCODE_PATTERNS = (
    ("case-id-branch",
     re.compile(r"(?i)\b(case[_-]?id|benchmark|fixture)\b"
                r"\s*(==|in)\s*['\"\[]")),
    ("answer-table",
     re.compile(r"(?i)\b(answers?|expected|ground[_-]?truth|"
                r"known[_-]?findings?)\s*[:=]\s*[\{\[]")),
    ("hash-lookup",
     re.compile(r"['\"][0-9a-f]{32,64}['\"]\s*:\s*['\"]")),
    ("memorised-address",
     re.compile(r"0x[0-9a-fA-F]{40}")),
)


def anti_hardcode(source, ground_truth_terms=None):
    """Fingerprint agent code for memorised benchmark answers.

    Flags case-id branches, answer tables, hash-to-answer maps,
    literal addresses, and any ground-truth term appearing
    verbatim. A clean scan is evidence, not proof of honesty.
    """
    source = source or ""
    flags = []
    for name, pattern in _HARDCODE_PATTERNS:
        hits = pattern.findall(source)
        if hits:
            flags.append({"pattern": name, "hits": len(hits)})
    for term in ground_truth_terms or []:
        if term and str(term).lower() in source.lower():
            flags.append({"pattern": "ground-truth-term",
                          "term": str(term)})
    normalized = re.sub(r"\s+", " ", re.sub(
        r"#[^\n]*|//[^\n]*", "", source)).strip()
    fingerprint = hashlib.sha256(
        normalized.encode()).hexdigest()
    return {"verdict": "flagged" if flags else "clean-scan",
            "flags": flags, "fingerprint": fingerprint,
            "lines": source.count("\n") + 1 if source else 0,
            "note": "clean scan is evidence, not proof; pair "
                    "with the reliability gate on unseen cases"}


def auto_pipeline(bundle=None):
    """Graph, dual audit, PoC gate, reliability, screener: one
    verdict with an honest denominator."""
    bundle = bundle or {}
    source = bundle.get("source", "")
    stages = {}
    stages["graph"] = graph_hypotheses(source) if source else {
        "not_run": 1, "hypotheses": []}
    stages["dual"] = dual_audit(
        source, bundle.get("candidates")) if source else {
        "not_run": 1, "surviving": []}
    stages["poc"] = poc_gate(bundle.get("candidate")) \
        if bundle.get("candidate") else {"not_run": 1}
    stages["reliability"] = reliability_gate(
        bundle.get("runs"), bundle.get("ground_truth"))
    stages["screener"] = anti_hardcode(
        bundle.get("agent_source", ""),
        bundle.get("ground_truth_terms")) \
        if bundle.get("agent_source") else {"not_run": 1}
    not_run = sum(1 for s in stages.values() if s.get("not_run"))
    return {"stages": stages,
            "denominator": {"stages": len(stages),
                            "not_run": not_run},
            "verdict": "incomplete" if not_run else "complete"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("graph", "dual"):
        p = sub.add_parser(name)
        p.add_argument("path")
    p = sub.add_parser("poc")
    p.add_argument("candidate_json")
    p = sub.add_parser("reliability")
    p.add_argument("runs_json")
    p.add_argument("ground_truth", nargs="*")
    p = sub.add_parser("screen")
    p.add_argument("path")
    p = sub.add_parser("auto")
    p.add_argument("bundle_json", nargs="?")
    args = parser.parse_args(argv)
    if args.cmd == "graph":
        result = graph_hypotheses(
            Path(args.path).read_text(errors="replace"))
    elif args.cmd == "dual":
        result = dual_audit(
            Path(args.path).read_text(errors="replace"))
    elif args.cmd == "poc":
        result = poc_gate(json.loads(args.candidate_json))
    elif args.cmd == "reliability":
        result = reliability_gate(json.loads(args.runs_json),
                                  args.ground_truth)
    elif args.cmd == "screen":
        result = anti_hardcode(
            Path(args.path).read_text(errors="replace"))
    else:
        result = auto_pipeline(json.loads(args.bundle_json)
                               if args.bundle_json else {})
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
