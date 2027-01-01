#!/usr/bin/env python3
"""Lab: skill corpus governance, proposals only, no auto-edit."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import skill_governance as sg  # noqa: E402


def main():
    bundle = {
        "skills": [
            {"name": "idor-hunt",
             "description": "Hunt IDOR bugs",
             "triggers": ["object id"], "bytes": 9000},
            {"name": "bola-hunt",
             "description": "Hunt IDOR bugs",
             "triggers": ["object id"], "bytes": 4000,
             "stale_days": 400},
        ],
        "candidate": {
            "name": "race-hunt",
            "description": "Hunt race conditions",
            "triggers": ["parallel request"], "bytes": 5000,
            "pressure_scenarios": [
                {"prompt": "coupon", "passed": True},
                {"prompt": "balance", "passed": True},
                {"prompt": "limit", "passed": True},
            ],
        },
    }
    out = sg.auto_pipeline(bundle)
    assert out["audit"]["duplicate_pairs"]
    assert out["merge"]["proposals"][0]["auto"] is False
    assert out["tdd"]["verdict"] == "deploy-ready"
    assert out["findings"] == 0
    print("skill-governance lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
