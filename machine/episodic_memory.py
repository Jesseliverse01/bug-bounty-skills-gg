#!/usr/bin/env python3
"""Episodic per-target memory across hunts.

Pattern adapted from hindsightai/hindsight (MIT, idea only,
writing original): an agent that remembers episodes, not just
documents. Knowledge RAG answers what a technique is; this answers
what happened last time on this target: which surface was mapped,
which hypotheses died, which decisions were made and why.

One JSONL file per target. Episodes are append-only. Recall
summarizes surface, dead ends, open threads, and outcome-ledger
weights so the next hunt starts where the last one stopped instead
of re-mapping from zero.

Usage:
    episodic_memory.py record mem.jsonl --target example.com \
        --kind surface --text "SSO login, rate limit 2/s"
    episodic_memory.py recall mem.jsonl [--ledger outcomes.jsonl]
    episodic_memory.py self-test
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

KINDS = ("surface", "hypothesis", "dead_end", "decision",
         "finding", "open_thread", "note")


def record(path, target, kind, text, meta=None, ts=None, hunt_id=""):
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    if not str(target).strip() or not str(text).strip():
        raise ValueError("episode needs target and text")
    import stitch
    entry = {"ts": ts or int(time.time()), "target": str(target),
             "kind": kind, "text": stitch.redact_text(str(text)),
             "hunt_id": str(hunt_id or (meta or {}).get("hunt_id", "")),
             "meta": stitch.redact_obj(meta or {})}
    stitch.append_jsonl(path, entry)
    return entry


def load(path):
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text().splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def recall(path, target=None, ledger=None, hunt_id=None):
    episodes = load(path)
    if target:
        episodes = [e for e in episodes if e["target"] == target]
    if hunt_id:
        episodes = [e for e in episodes
                    if e.get("hunt_id") == hunt_id]
    by_kind = {}
    for ep in episodes:
        by_kind.setdefault(ep["kind"], []).append(ep["text"])
    result = {
        "target": target or (episodes[-1]["target"] if episodes else None),
        "episodes": len(episodes),
        "surface": by_kind.get("surface", []),
        "dead_ends": by_kind.get("dead_end", []),
        "decisions": by_kind.get("decision", []),
        "open_threads": by_kind.get("open_thread", []),
        "findings": by_kind.get("finding", []),
        "last_ts": episodes[-1]["ts"] if episodes else None,
        "do_not_repeat": by_kind.get("dead_end", []),
    }
    if ledger:
        import outcome_ledger
        result["outcome_weights"] = outcome_ledger.summary(
            outcome_ledger.load(ledger))
    return result


def self_test():
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        mem = str(Path(tmp) / "mem.jsonl")
        record(mem, "example.com", "surface", "SSO login, 2 req/s",
               ts=1)
        record(mem, "example.com", "dead_end", "IDOR on /orders clean",
               ts=2)
        record(mem, "example.com", "open_thread", "race on coupon",
               ts=3)
        record(mem, "other.com", "surface", "unrelated", ts=4)
        got = recall(mem, "example.com")
        assert got["episodes"] == 3
        assert got["do_not_repeat"] == ["IDOR on /orders clean"]
        assert got["open_threads"] == ["race on coupon"]
    return {"ok": True, "episodes": 3}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("path")
    rec.add_argument("--target", required=True)
    rec.add_argument("--kind", required=True, choices=KINDS)
    rec.add_argument("--text", required=True)
    got = sub.add_parser("recall")
    got.add_argument("path")
    got.add_argument("--target")
    got.add_argument("--ledger")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        print(json.dumps(self_test()))
    elif args.cmd == "record":
        print(json.dumps(record(args.path, args.target,
                                args.kind, args.text)))
    else:
        print(json.dumps(recall(args.path, args.target,
                                args.ledger), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
