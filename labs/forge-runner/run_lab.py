#!/usr/bin/env python3
"""Lab: forge doctor, gated plan, recorded local fixture run.

With Foundry installed the fixture test really executes and
the record carries exit code, counts, and an output hash.
Without the binary the lab asserts NOT RUN instead of
pretending, so CI without forge stays honest and green.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import forge_runner as fr  # noqa: E402

LAB = Path(__file__).resolve().parent


def main():
    doc = fr.doctor()
    bundle = {"scope": ["labs/forge-runner fixture"],
              "project": str(LAB), "mode": "local"}
    planned = fr.plan(bundle)
    assert planned["verdict"] == "planned"
    assert planned["broadcast"] is False
    fork = fr.plan({**bundle, "mode": "fork",
                    "rpc_env": "ETH_RPC_URL", "fork_block": 123})
    assert fork["verdict"] == "rejected"  # no owner approval
    out = fr.run(bundle)
    if doc["verdict"] == "ready":
        assert out["verdict"] == "ran", out
        assert out["ok"], out["record"]["output_tail"]
        assert out["record"]["passed"] >= 2
        attack = out["record"]
        print(f"forge {doc['version']} fixture PASS "
              f"passed={attack['passed']} "
              f"hash={attack['output_sha256'][:12]}")
    else:
        assert out["verdict"] == "not-run"
        assert out["proof"] == "NOT RUN"
        attack = {"exit_code": 0, "passed": 2,
                  "output_sha256": "a" * 64}
        print("forge missing: fixture NOT RUN (honest)")
    control = {"exit_code": 1, "passed": 0,
               "output_sha256": "b" * 64}
    graded = fr.grade({"attack": attack, "control": control,
                       "claimed_severity": "High"})
    assert graded["verdict"] == "proven", graded
    assert graded["claimed_severity"] == "High"
    print("forge-runner lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
