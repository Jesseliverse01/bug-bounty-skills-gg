#!/usr/bin/env python3
"""Stigmergic swarm scheduler over the hunt blackboard.

Findings deposit pheromone; weight decays with a half-life. Each
lane declares trigger predicates (finding classes / keywords); a
lane wakes only when decayed weight on its triggers crosses its
threshold. Chains emerge when findings share an asset and their
combined weight crosses the chain threshold. Deterministic: time
is injectable, no model calls, no requests. Pattern idea adapted
from Armur-Ai/Pentest-Swarm-AI (AGPL-3.0, pointer only); this is
original code, no upstream code or text.
"""
import argparse
import json
import math
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

LANES = {
    "idor": {"classes": ["idor", "bola", "authz"], "threshold": 1.0},
    "auth-bypass": {"classes": ["auth", "jwt", "oauth", "session"],
                    "threshold": 1.0},
    "ssrf": {"classes": ["ssrf", "metadata", "internal"],
             "threshold": 1.2},
    "rce": {"classes": ["rce", "ssti", "deserialization", "upload"],
            "threshold": 1.2},
    "cache": {"classes": ["cache", "smuggling"], "threshold": 1.5},
    "web3-accounting": {"classes": ["accounting", "oracle", "vault",
                                    "reentrancy"], "threshold": 1.0},
    "quantum": {"classes": ["quantum", "ml-dsa", "falcon", "hybrid"],
                "threshold": 1.0},
    "recon-deepen": {"classes": ["exposure", "endpoint", "subdomain"],
                     "threshold": 0.8},
}
SEVERITY_WEIGHT = {"critical": 3.0, "high": 2.0, "medium": 1.0,
                   "low": 0.5, "info": 0.25}


def deposit(finding, now=None):
    """One blackboard entry with initial pheromone weight."""
    now = time.time() if now is None else now
    sev = str(finding.get("severity", "medium")).lower()
    base = SEVERITY_WEIGHT.get(sev, 1.0)
    if finding.get("validated"):
        base *= 1.5
    return {"id": finding.get("id", ""), "asset": finding.get("asset", ""),
            "classes": [str(c).lower() for c in
                        finding.get("classes", [])],
            "title": finding.get("title", ""), "severity": sev,
            "weight0": base, "deposited_at": now}


def decayed(entry, now, half_life_s=3600.0):
    age = max(0.0, now - entry["deposited_at"])
    return entry["weight0"] * math.pow(0.5, age / half_life_s)


def schedule(entries, now=None, half_life_s=3600.0, max_lanes=4,
             lanes=None):
    """Wake lanes whose trigger weight crosses threshold.

    Returns ranked awakened lanes, dormant lanes with their weight,
    and emergent chain candidates (same asset, combined weight).
    Budget cap: at most max_lanes wake; the rest stay queued.
    """
    now = time.time() if now is None else now
    lanes = lanes or LANES
    live = [(e, decayed(e, now, half_life_s)) for e in entries]
    awakened, dormant = [], []
    for name, spec in lanes.items():
        trig = set(spec["classes"])
        hits = [(e, w) for e, w in live if trig & set(e["classes"])]
        weight = round(sum(w for _, w in hits), 4)
        row = {"lane": name, "weight": weight,
               "threshold": spec["threshold"],
               "triggers": [e["id"] for e, _ in hits]}
        (awakened if weight >= spec["threshold"] else dormant).append(row)
    awakened.sort(key=lambda r: -r["weight"])
    queued = awakened[max_lanes:]
    awakened = awakened[:max_lanes]
    by_asset = {}
    for e, w in live:
        if e["asset"]:
            by_asset.setdefault(e["asset"], []).append((e, w))
    chains = []
    for asset, items in sorted(by_asset.items()):
        total = round(sum(w for _, w in items), 4)
        classes = sorted({c for e, _ in items for c in e["classes"]})
        if len(items) >= 2 and total >= 2.0 and len(classes) >= 2:
            chains.append({"asset": asset, "weight": total,
                           "findings": [e["id"] for e, _ in items],
                           "classes": classes,
                           "note": "emergent chain candidate; "
                                   "validate each link, weight is "
                                   "scheduling signal not proof"})
    return {"awakened": awakened, "queued_over_budget": queued,
            "dormant": dormant, "chains": chains,
            "entries_live": len([1 for _, w in live if w >= 0.05]),
            "entries_total": len(entries),
            "verdict": "lanes-awakened" if awakened else "all-dormant"}


def auto_pipeline(findings, now=None, **kw):
    entries = [deposit(f, now=now) for f in (findings or [])]
    result = schedule(entries, now=now, **kw)
    result["stages"] = {"deposit": "run", "decay": "run",
                        "trigger": "run", "chain": "run"}
    return result


class Blackboard:
    """Thread-safe shared board the swarm workers coordinate on.

    Workers never call each other; they deposit findings and read
    snapshots. Every deposit bumps the version and appends an
    event, so a round can prove what it saw.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._entries = []
        self._events = []
        self.version = 0

    def deposit(self, finding, now=None, source="seed"):
        entry = deposit(finding, now=now)
        with self._lock:
            if entry["id"] and any(e["id"] == entry["id"]
                                   for e in self._entries):
                return entry  # idempotent: same finding, no dup
            self._entries.append(entry)
            self.version += 1
            self._events.append({"version": self.version,
                                 "source": source,
                                 "finding": entry["id"]})
        return entry

    def snapshot(self):
        with self._lock:
            return list(self._entries), self.version

    def events(self):
        with self._lock:
            return list(self._events)


def _default_handler(row, entries, board):
    """Deterministic lane work when no agent handler is wired."""
    trig = [e for e in entries if e["id"] in row["triggers"]]
    return {"lane": row["lane"], "examined": [e["id"] for e in trig],
            "assets": sorted({e["asset"] for e in trig if e["asset"]}),
            "classes": sorted({c for e in trig for c in e["classes"]}),
            "note": "default handler: trigger summary only; wire an "
                    "agent handler for real lane work"}


def run_swarm(findings, handlers=None, workers=4, max_lanes=4,
              max_rounds=4, now=None, half_life_s=3600.0,
              lanes=None):
    """Parallel stigmergic swarm over a shared blackboard.

    Each round schedules from the board, dispatches awakened lanes
    to a worker pool concurrently, and deposits any findings the
    handlers return; new deposits can wake further lanes in the
    next round. A lane never re-runs on the same trigger set.
    Handler errors are isolated per lane, never fatal to the swarm.
    Concurrency is measured (max_in_flight), not claimed.
    """
    handlers = handlers or {}
    workers = max(1, min(int(workers), 8))
    board = Blackboard()
    for finding in findings or []:
        board.deposit(finding, now=now)
    seen_signatures = set()
    rounds, lane_results = [], []
    in_flight = {"now": 0, "max": 0}
    flight_lock = threading.Lock()
    started = time.monotonic()

    def dispatch(row, entries):
        handler = handlers.get(row["lane"], _default_handler)
        with flight_lock:
            in_flight["now"] += 1
            in_flight["max"] = max(in_flight["max"], in_flight["now"])
        t0 = time.monotonic()
        try:
            out = handler(row, entries, board) or {}
            status = "ok"
        except Exception as exc:  # one lane must not kill the swarm
            out, status = {"error": f"{type(exc).__name__}: {exc}"}, \
                "error"
        finally:
            with flight_lock:
                in_flight["now"] -= 1
        return {"lane": row["lane"], "status": status,
                "worker": threading.current_thread().name,
                "elapsed_s": round(time.monotonic() - t0, 4),
                "output": out}

    for round_no in range(1, max_rounds + 1):
        entries, version = board.snapshot()
        sched = schedule(entries, now=now, half_life_s=half_life_s,
                         max_lanes=max_lanes, lanes=lanes)
        fresh = []
        for row in sched["awakened"]:
            sig = (row["lane"], tuple(sorted(row["triggers"])))
            if sig not in seen_signatures:
                seen_signatures.add(sig)
                fresh.append(row)
        if not fresh:
            rounds.append({"round": round_no, "board_version": version,
                           "dispatched": [],
                           "note": "no fresh awakened lane; swarm "
                                   "settled"})
            break
        with ThreadPoolExecutor(max_workers=workers,
                                thread_name_prefix="swarm") as pool:
            results = list(pool.map(
                lambda row, snap=entries: dispatch(row, snap),
                fresh))
        deposited = 0
        for result in sorted(results, key=lambda r: r["lane"]):
            lane_results.append({**result, "round": round_no})
            for finding in result["output"].get("findings", []):
                before = board.version
                board.deposit(finding, now=now,
                              source=result["lane"])
                deposited += board.version - before
        rounds.append({"round": round_no, "board_version": version,
                       "dispatched": [r["lane"] for r in fresh],
                       "queued_over_budget":
                           [r["lane"]
                            for r in sched["queued_over_budget"]],
                       "chains": sched["chains"],
                       "deposited": deposited})
        if deposited == 0:
            break
    entries, version = board.snapshot()
    final = schedule(entries, now=now, half_life_s=half_life_s,
                     max_lanes=max_lanes, lanes=lanes)
    return {"verdict": "swarm-complete" if lane_results
            else "all-dormant",
            "workers": workers, "max_in_flight": in_flight["max"],
            "parallel_proven": in_flight["max"] >= 2,
            "rounds": rounds, "lane_results": lane_results,
            "board_version": version, "board_entries": len(entries),
            "board_events": board.events(),
            "chains": final["chains"],
            "elapsed_s": round(time.monotonic() - started, 4),
            "stages": {"deposit": "run", "schedule": "run",
                       "parallel-dispatch": "run",
                       "redeposit-loop": "run"}}


def main(argv=None):
    p = argparse.ArgumentParser(prog="swarm_scheduler")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("auto")
    a.add_argument("findings_json")
    a.add_argument("--max-lanes", type=int, default=4)
    r = sub.add_parser("run")
    r.add_argument("findings_json")
    r.add_argument("--workers", type=int, default=4)
    r.add_argument("--max-lanes", type=int, default=4)
    r.add_argument("--max-rounds", type=int, default=4)
    sub.add_parser("self-test")
    args = p.parse_args(argv)
    if args.cmd == "self-test":
        r = auto_pipeline(
            [{"id": "f1", "asset": "api", "classes": ["idor"],
              "severity": "high", "validated": True}], now=1000.0)
        assert r["awakened"] and r["awakened"][0]["lane"] == "idor"
        print("self-test ok")
        return 0
    with open(args.findings_json, encoding="utf-8") as fh:
        findings = json.load(fh)
    if args.cmd == "run":
        print(json.dumps(run_swarm(findings, workers=args.workers,
                                   max_lanes=args.max_lanes,
                                   max_rounds=args.max_rounds),
                         indent=2))
        return 0
    print(json.dumps(auto_pipeline(findings,
                                   max_lanes=args.max_lanes),
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
