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
import time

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


def main(argv=None):
    p = argparse.ArgumentParser(prog="swarm_scheduler")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("auto")
    a.add_argument("findings_json")
    a.add_argument("--max-lanes", type=int, default=4)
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
    print(json.dumps(auto_pipeline(findings,
                                   max_lanes=args.max_lanes),
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
