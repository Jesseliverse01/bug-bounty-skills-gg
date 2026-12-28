#!/usr/bin/env python3
"""Budget governor: caps a hunt can actually feel.

Token, time, request, and parallel-lane caps in one place. The
governor never kills work silently. It reports three states per
budget: ok, warn (80% spent, degrade gracefully: fewer lanes,
cheaper model tier, narrower surface), and spent (stop opening new
work, finish what is in flight, write the checkpoint).

Resource caps are sized for a small VPS: the default lane cap keeps
parallel recon from eating the whole box while the agent itself
still needs memory to think.

Usage:
    budget_governor.py check budget.json usage.json
    budget_governor.py self-test

budget.json: {"tokens": 2000000, "minutes": 480, "requests": 5000,
              "parallel_lanes": 3, "memory_mb": 4096}
usage.json:  {"tokens": 900000, "minutes": 120, "requests": 800,
              "parallel_lanes": 2, "memory_mb": 1500}
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

DEFAULT_BUDGET = {"tokens": 2_000_000, "minutes": 480,
                  "requests": 5_000, "parallel_lanes": 3,
                  "memory_mb": 4096}
WARN_AT = 0.8
DEGRADE = {
    "tokens": "drop to a cheaper model tier and stop re-reading "
              "unchanged files",
    "minutes": "timebox the current lane, skip optional surface",
    "requests": "slow the rate, batch probes, cache responses",
    "parallel_lanes": "queue new lanes instead of opening them",
    "memory_mb": "close finished lanes before opening new ones",
}


def check(budget, usage):
    budget = {**DEFAULT_BUDGET, **(budget or {})}
    usage = usage or {}
    rows = {}
    worst = "ok"
    for name, cap in budget.items():
        if not isinstance(cap, (int, float)) or cap <= 0:
            raise ValueError(f"budget {name} must be positive")
        used = float(usage.get(name) or 0)
        if used < 0:
            raise ValueError(f"usage {name} must not be negative")
        ratio = used / cap
        state = ("spent" if ratio >= 1.0
                 else "warn" if ratio >= WARN_AT else "ok")
        if state == "spent" or (state == "warn" and worst == "ok"):
            worst = state
        rows[name] = {"cap": cap, "used": used,
                      "ratio": round(ratio, 4), "state": state,
                      "remaining": max(0.0, cap - used)}
    actions = []
    for name, row in rows.items():
        if row["state"] == "warn":
            actions.append(f"{name} at {row['ratio']:.0%}: "
                           + DEGRADE.get(name, "degrade gracefully"))
        elif row["state"] == "spent":
            actions.append(f"{name} spent: stop opening new work, "
                           "finish in flight, write checkpoint")
    return {"state": worst, "budgets": rows, "actions": actions,
            "may_open_new_lane": (
                rows["parallel_lanes"]["used"]
                < rows["parallel_lanes"]["cap"]
                and worst != "spent")}


def self_test():
    ok = check({}, {"tokens": 100})
    warn = check({}, {"tokens": 1_700_000})
    spent = check({}, {"requests": 5_000})
    lanes = check({}, {"parallel_lanes": 3})
    checks = [
        ("light usage ok", ok["state"] == "ok"
         and ok["may_open_new_lane"]),
        ("80% warns with degrade action", warn["state"] == "warn"
         and bool(warn["actions"])),
        ("cap reached is spent", spent["state"] == "spent"
         and not spent["may_open_new_lane"]),
        ("lane cap blocks new lane", not lanes["may_open_new_lane"]),
    ]
    for label, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}")
    print(f"self-test: {sum(p for _, p in checks)}/{len(checks)} PASS")
    return 0 if all(p for _, p in checks) else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["self-test"]:
        return self_test()
    if len(argv) == 3 and argv[0] == "check":
        try:
            budget = json.loads(Path(argv[1]).read_text())
            usage = json.loads(Path(argv[2]).read_text())
            result = check(budget, usage)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 1 if result["state"] == "spent" else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
