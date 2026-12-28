#!/usr/bin/env python3
"""Approval gate and task replay for consequential actions.

Pattern adapted from NVIDIA/NOCA (Apache-2.0, idea only, writing
original): computer-use agents that ask before acting and can
replay what they did. Here the gate covers mutating requests,
submissions, and spend: an action is requested with a hash of its
exact payload, a human approves or denies that hash, and execution
checks the approval still matches. Approving one payload never
approves a changed one.

The replay log records every executed step with its approval id,
so a hunt can be re-run dry (plan only) or audited after the fact.
Replay never re-executes on its own; it emits the plan.

Usage:
    approval_replay.py request gate.json --action submit \
        --payload '{"title": "x"}'
    approval_replay.py decide gate.json <id> --approve
    approval_replay.py check gate.json <id> --payload '{"title": "x"}'
    approval_replay.py replay log.jsonl
    approval_replay.py self-test
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import uuid
from pathlib import Path

DEFAULT_TTL = 3600


def payload_hash(payload):
    raw = json.dumps(payload, sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest()


def _load(path):
    p = Path(path)
    if p.exists():
        return json.loads(p.read_text())
    return {"requests": {}}


def _save(path, state):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, indent=2))


def request(path, action, payload, ttl=DEFAULT_TTL, now=None):
    state = _load(path)
    rid = uuid.uuid4().hex[:12]
    entry = {"id": rid, "action": action, "payload": payload,
             "hash": payload_hash(payload), "status": "pending",
             "requested_at": now or int(time.time()), "ttl": ttl,
             "decided_at": None, "decided_by": None}
    state["requests"][rid] = entry
    _save(path, state)
    return entry


def decide(path, rid, approve, by="owner", now=None):
    state = _load(path)
    entry = state["requests"].get(rid)
    if entry is None:
        raise ValueError(f"unknown request {rid}")
    if entry["status"] != "pending":
        raise ValueError(f"request {rid} already {entry['status']}")
    entry["status"] = "approved" if approve else "denied"
    entry["decided_at"] = now or int(time.time())
    entry["decided_by"] = by
    _save(path, state)
    return entry


def check(path, rid, payload, now=None):
    """Fail closed: only an approved, unexpired, hash-matching
    request may execute."""
    state = _load(path)
    entry = state["requests"].get(rid)
    if entry is None:
        return {"ok": False, "reason": "unknown request"}
    if entry["status"] != "approved":
        return {"ok": False, "reason": f"status is {entry['status']}"}
    if payload_hash(payload) != entry["hash"]:
        return {"ok": False, "reason": "payload changed since approval"}
    age = (now or int(time.time())) - entry["requested_at"]
    if age > entry["ttl"]:
        return {"ok": False, "reason": "approval expired"}
    return {"ok": True, "action": entry["action"], "id": rid}


def log_step(path, approval_id, action, detail=None, ts=None):
    entry = {"ts": ts or int(time.time()), "approval_id": approval_id,
             "action": action, "detail": detail or {}}
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return entry


def replay(path):
    """Dry-run plan from the log. Emits steps, executes nothing."""
    p = Path(path)
    steps = []
    if p.exists():
        for line in p.read_text().splitlines():
            if line.strip():
                steps.append(json.loads(line))
    return {"steps": len(steps), "dry_run": True,
            "plan": [{"action": s["action"],
                      "approval_id": s["approval_id"],
                      "detail": s["detail"]} for s in steps]}


def self_test():
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        gate = str(Path(tmp) / "gate.json")
        log = str(Path(tmp) / "log.jsonl")
        req = request(gate, "submit", {"title": "x"}, now=100)
        assert not check(gate, req["id"], {"title": "x"}, now=101)["ok"]
        decide(gate, req["id"], True, now=102)
        assert check(gate, req["id"], {"title": "x"}, now=103)["ok"]
        assert not check(gate, req["id"], {"title": "y"}, now=103)["ok"]
        assert not check(gate, req["id"], {"title": "x"},
                         now=100 + DEFAULT_TTL + 1)["ok"]
        log_step(log, req["id"], "submit", {"title": "x"}, ts=104)
        plan = replay(log)
        assert plan["steps"] == 1 and plan["dry_run"]
    return {"ok": True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    req = sub.add_parser("request")
    req.add_argument("path")
    req.add_argument("--action", required=True)
    req.add_argument("--payload", required=True)
    dec = sub.add_parser("decide")
    dec.add_argument("path")
    dec.add_argument("id")
    dec.add_argument("--approve", action="store_true")
    chk = sub.add_parser("check")
    chk.add_argument("path")
    chk.add_argument("id")
    chk.add_argument("--payload", required=True)
    rep = sub.add_parser("replay")
    rep.add_argument("path")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        print(json.dumps(self_test()))
    elif args.cmd == "request":
        print(json.dumps(request(args.path, args.action,
                                 json.loads(args.payload))))
    elif args.cmd == "decide":
        print(json.dumps(decide(args.path, args.id, args.approve)))
    elif args.cmd == "check":
        result = check(args.path, args.id, json.loads(args.payload))
        print(json.dumps(result))
        return 0 if result["ok"] else 1
    else:
        print(json.dumps(replay(args.path), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
