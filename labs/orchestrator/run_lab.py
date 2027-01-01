#!/usr/bin/env python3
"""Lab: orchestration scheduler fixtures, no target dialed."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import orchestrator as orch  # noqa: E402


def main():
    bundle = {
        "scope_hosts": ["example.com"],
        "assets": [{"id": "api", "host": "example.com"}],
        "intents": [
            {"id": "authz", "asset": "api", "lane": "idor",
             "home": "authz", "severity": "High",
             "value_at_risk": "high"},
            {"id": "race", "asset": "api", "lane": "race",
             "home": "race", "mutating": True,
             "depends_on": ["authz"]},
        ],
        "workers": [{"id": "worker-1", "capacity": 2}],
        "script": {"authz": {"outcome": "lead",
                             "severity": "High",
                             "evidence_hash": "a" * 64}},
    }
    out = orch.run(bundle, now=100)
    assert out["verdict"] == "stopped", out
    assert out["reason"] == "frontier blocked only"
    assert len(out["proof_queue"]) == 1
    assert out["proof_queue"][0]["gates"]["dual-run"] == "NOT RUN"
    assert out["findings"] == 0
    assert orch.plan({}, now=100)["verdict"] == "rejected"
    print("orchestrator lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
