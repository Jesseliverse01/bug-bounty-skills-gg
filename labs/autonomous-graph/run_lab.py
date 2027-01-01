#!/usr/bin/env python3
"""Lab: autonomous graph fixtures, no target dialed."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import autonomous_graph as ag  # noqa: E402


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
        "workers": [{"id": "worker-1"}],
    }
    out = ag.auto_pipeline(bundle, now=100)
    assert out["verdict"] == "dispatched"
    assert out["claimed"][0]["id"] == "authz"
    assert out["blocked"][0]["id"] == "race"
    assert out["coverage"]["coverage"] == "0/2"
    assert out["proof"] == "NOT RUN" and out["findings"] == 0
    assert ag.build_graph({})["verdict"] == "rejected"
    print("autonomous-graph lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
