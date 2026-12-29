#!/usr/bin/env python3
"""Smart-contract triage profiler, deterministic, no ML.

Scope with dozens of contracts needs an audit order, not a
vulnerability score. This profiler ranks contracts by how much
dangerous surface is reachable, using only signals that can be
explained line by line:

- bytecode: Shannon entropy (obfuscation signal on unverified
  contracts), size, and dangerous-opcode frequency from a real
  disassembly that skips PUSH immediates, so a DELEGATECALL byte
  inside push data never counts.
- source keywords: delegatecall, selfdestruct, tx.origin,
  unchecked, inline assembly, ecrecover, and friends, counted
  with weights.
- graph reachability: functions are nodes, internal calls are
  edges, external/public functions are entries, functions that
  touch a sink (delegatecall, selfdestruct, low-level call,
  tx.origin) are sinks. Multi-hop BFS distance from entry to
  sink is the signal: a sink one hop from an unauthenticated
  entry deserves eyes before a sink only reachable internally.

The output is a triage signal for hypothesis ranking, never a
finding. A high score says audit this first; it does not say
the contract is vulnerable, and a low score does not say it is
clean. Stages that could not run (no bytecode, no source) are
NOT RUN in the denominator, never silently zero.

Feature ideas own-written after ahlashkari/SCsVulLyzer
(GPL-3.0, pointer only) and graph idea after Javad19/HOGAT
(no license, pointer only); no code, text, dataset, or model
taken, and no ML dependency. Stdlib only, no network.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import Counter, deque
from pathlib import Path

SKIP_DIRS = {"node_modules", "lib", "artifacts", "cache", ".git",
             "out", "broadcast"}

# Dangerous opcodes worth counting. PUSH1..PUSH32 (0x60..0x7f)
# carry immediates the disassembler skips.
OPCODES = {
    0xF1: "CALL", 0xF2: "CALLCODE", 0xF4: "DELEGATECALL",
    0xFA: "STATICCALL", 0xF0: "CREATE", 0xF5: "CREATE2",
    0xFF: "SELFDESTRUCT", 0x55: "SSTORE", 0x54: "SLOAD",
    0x32: "ORIGIN", 0x3A: "GASPRICE", 0x42: "TIMESTAMP",
    0x41: "COINBASE", 0x44: "PREVRANDAO", 0x40: "BLOCKHASH",
}
OPCODE_WEIGHTS = {"DELEGATECALL": 6, "SELFDESTRUCT": 6,
                  "CALLCODE": 5, "CALL": 3, "CREATE2": 3,
                  "CREATE": 2, "ORIGIN": 4, "STATICCALL": 1,
                  "SSTORE": 1, "TIMESTAMP": 1, "PREVRANDAO": 2,
                  "BLOCKHASH": 2, "COINBASE": 1, "GASPRICE": 1,
                  "SLOAD": 0}

KEYWORDS = [
    ("delegatecall", r"delegatecall", 6),
    ("selfdestruct", r"selfdestruct", 6),
    ("tx.origin", r"tx\.origin", 5),
    ("assembly", r"\bassembly\b", 4),
    ("unchecked", r"\bunchecked\s*\{", 3),
    ("low-level-call", r"\.call\s*[\{(]", 3),
    ("ecrecover", r"ecrecover", 3),
    ("create2", r"create2|CREATE2", 3),
    ("block.timestamp", r"block\.timestamp", 1),
    ("blockhash", r"blockhash", 2),
    ("msg.value", r"msg\.value", 1),
    ("transferFrom", r"transferFrom", 1),
    ("approve", r"\bapprove\s*\(", 1),
    ("onlyOwner", r"onlyOwner|onlyAdmin|onlyRole", -2),
]

SINKS = [
    ("delegatecall", r"delegatecall"),
    ("selfdestruct", r"selfdestruct"),
    ("low-level-call", r"\.call\s*[\{(]"),
    ("tx.origin", r"tx\.origin"),
    ("assembly", r"\bassembly\b"),
]

FUNC_RE = re.compile(
    r"function\s+(\w+)\s*\(([^)]*)\)([^{;]*)\{", re.S)


def shannon_entropy(data: bytes) -> float:
    """Bits per byte, 0..8. High entropy on bytecode suggests
    packed or obfuscated code worth a manual look."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total)
                for c in counts.values())


def disassemble_opcodes(code: bytes) -> Counter:
    """Count opcodes, skipping PUSH immediates so data bytes
    are never mistaken for instructions."""
    counts: Counter = Counter()
    i = 0
    while i < len(code):
        op = code[i]
        counts[op] += 1
        if 0x60 <= op <= 0x7F:  # PUSH1..PUSH32
            i += 1 + (op - 0x5F)
        else:
            i += 1
    return counts


def profile_bytecode(bytecode_hex: str) -> dict:
    text = (bytecode_hex or "").strip()
    if text.startswith(("0x", "0X")):
        text = text[2:]
    if not text:
        return {"status": "NOT RUN", "reason": "no bytecode"}
    try:
        code = bytes.fromhex(text)
    except ValueError:
        return {"status": "NOT RUN",
                "reason": "bytecode is not valid hex"}
    counts = disassemble_opcodes(code)
    found = {}
    weighted = 0
    for op, name in OPCODES.items():
        n = counts.get(op, 0)
        if n:
            found[name] = n
            weighted += OPCODE_WEIGHTS.get(name, 0) * min(n, 5)
    entropy = shannon_entropy(code)
    # Entropy above ~7.2 on real bytecode is unusual; compiled
    # contracts sit lower because of repeated patterns.
    entropy_points = 0
    if entropy >= 7.5:
        entropy_points = 12
    elif entropy >= 7.2:
        entropy_points = 7
    elif entropy >= 6.8:
        entropy_points = 3
    size_points = 5 if len(code) > 20000 else (
        2 if len(code) > 8000 else 0)
    return {
        "status": "RUN",
        "size_bytes": len(code),
        "entropy_bits_per_byte": round(entropy, 3),
        "dangerous_opcodes": found,
        "points": {"opcode": min(weighted, 30),
                   "entropy": entropy_points,
                   "size": size_points},
    }


def profile_keywords(source: str) -> dict:
    if not source:
        return {"status": "NOT RUN", "reason": "no source"}
    found = {}
    points = 0
    for name, pattern, weight in KEYWORDS:
        n = len(re.findall(pattern, source))
        if n:
            found[name] = n
            points += weight * min(n, 4)
    return {"status": "RUN", "keywords": found,
            "points": {"keyword": max(0, min(points, 30))}}


def _function_bodies(source: str):
    """Yield (name, modifiers_text, body) with brace matching."""
    for match in FUNC_RE.finditer(source):
        name, _params, modifiers = match.groups()
        depth = 1
        i = match.end()
        while i < len(source) and depth:
            if source[i] == "{":
                depth += 1
            elif source[i] == "}":
                depth -= 1
            i += 1
        yield name, modifiers, source[match.end():i - 1]


def profile_graph(source: str) -> dict:
    if not source:
        return {"status": "NOT RUN", "reason": "no source"}
    functions = {}
    entries = []
    sinks = {}
    for name, modifiers, body in _function_bodies(source):
        functions[name] = body
        if re.search(r"\b(external|public)\b", modifiers):
            entries.append(name)
        hits = [label for label, pat in SINKS
                if re.search(pat, body)]
        if hits:
            sinks[name] = hits
    if not functions:
        return {"status": "NOT RUN",
                "reason": "no functions parsed from source"}
    edges = {name: [other for other in functions
                    if other != name
                    and re.search(r"\b" + re.escape(other)
                                  + r"\s*\(", body)]
             for name, body in functions.items()}
    # Multi-hop BFS from every entry; distance 0 means the
    # entry itself touches the sink.
    distance = {}
    queue = deque()
    for entry in entries:
        distance[entry] = 0
        queue.append(entry)
    while queue:
        node = queue.popleft()
        for nxt in edges.get(node, []):
            if nxt not in distance:
                distance[nxt] = distance[node] + 1
                queue.append(nxt)
    reachable = []
    unreachable = []
    for name, hits in sinks.items():
        if name in distance:
            reachable.append({"function": name, "sinks": hits,
                              "hops_from_entry": distance[name]})
        else:
            unreachable.append({"function": name, "sinks": hits})
    reachable.sort(key=lambda r: r["hops_from_entry"])
    points = 0
    for item in reachable:
        hops = item["hops_from_entry"]
        points += 12 if hops == 0 else 8 if hops == 1 else 4
    return {
        "status": "RUN",
        "functions": len(functions),
        "entries": sorted(entries),
        "reachable_sinks": reachable,
        "unreachable_sinks": unreachable,
        "points": {"graph": min(points, 28)},
    }


def _band(score: int) -> str:
    if score >= 55:
        return "audit-first"
    if score >= 32:
        return "audit"
    if score >= 14:
        return "later"
    return "low-signal"


def profile_contract(source: str = "", bytecode_hex: str = "",
                     name: str = "") -> dict:
    """One contract, itemised points, honest denominator."""
    stages = {
        "bytecode": profile_bytecode(bytecode_hex),
        "keyword": profile_keywords(source),
        "graph": profile_graph(source),
    }
    points = {}
    for stage in stages.values():
        points.update(stage.get("points", {}))
    score = min(100, sum(points.values()))
    not_run = [name_ for name_, stage in stages.items()
               if stage["status"] == "NOT RUN"]
    # Hypothesis signal: bounded multiplier, same clamp family
    # as the outcome ledger, so a profiler can nudge ranking
    # and never dominate it.
    multiplier = round(0.7 + 0.6 * (score / 100), 3)
    return {
        "name": name or "unnamed",
        "score": score,
        "band": _band(score),
        "points": points,
        "stages": stages,
        "denominator": {
            "stages_run": [n for n, s in stages.items()
                           if s["status"] == "RUN"],
            "stages_not_run": not_run,
            "note": "NOT RUN stages add no points and prove "
                    "nothing; score is a triage signal, "
                    "never a finding",
        },
        "hypothesis_signal": {
            "multiplier": multiplier,
            "reasons": [f"{k} points {v}"
                        for k, v in sorted(points.items())
                        if v],
        },
    }


def rank_contracts(contracts) -> dict:
    """Rank a scope list: [{name, source, bytecode}]."""
    ranked = [profile_contract(c.get("source", ""),
                               c.get("bytecode", ""),
                               c.get("name", ""))
              for c in contracts or []]
    ranked.sort(key=lambda r: -r["score"])
    for i, item in enumerate(ranked, 1):
        item["audit_order"] = i
    return {"ranked": ranked, "total": len(ranked),
            "note": "audit order only; score is not a "
                    "vulnerability verdict"}


def profile_path(path: str) -> dict:
    """Profile every .sol file under a tree, rank the files."""
    root = Path(path)
    files = ([root] if root.is_file() else
             sorted(p for p in root.rglob("*.sol")
                    if not SKIP_DIRS & set(p.parts)))
    contracts = []
    for file in files:
        try:
            source = file.read_text(errors="replace")
        except OSError:
            source = ""
        contracts.append({"name": str(file), "source": source})
    result = rank_contracts(contracts)
    result["path"] = str(path)
    result["files"] = len(files)
    return result


def auto_pipeline(path: str = "", contracts=None) -> dict:
    """Profiler stages into one verdict with denominator."""
    if contracts:
        result = rank_contracts(contracts)
        stages = ["rank"]
    elif path:
        result = profile_path(path)
        stages = ["profile-path", "rank"]
    else:
        return {"verdict": "incomplete",
                "denominator": {"stages_run": [],
                                "stages_not_run": ["profile"],
                                "reason": "no path or contracts"}}
    top = result["ranked"][0] if result["ranked"] else None
    return {
        "verdict": "ranked" if top else "incomplete",
        "audit_first": top["name"] if top else None,
        "result": result,
        "denominator": {"stages_run": stages,
                        "stages_not_run": [] if top
                        else ["rank"]},
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("profile")
    p.add_argument("path")
    p = sub.add_parser("rank")
    p.add_argument("contracts_json")
    p = sub.add_parser("bytecode")
    p.add_argument("hex")
    p = sub.add_parser("auto")
    p.add_argument("path", nargs="?", default="")
    args = parser.parse_args(argv)
    if args.cmd == "profile":
        out = profile_path(args.path)
    elif args.cmd == "rank":
        out = rank_contracts(
            json.loads(Path(args.contracts_json).read_text()))
    elif args.cmd == "bytecode":
        out = profile_bytecode(args.hex)
    else:
        out = auto_pipeline(args.path)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
