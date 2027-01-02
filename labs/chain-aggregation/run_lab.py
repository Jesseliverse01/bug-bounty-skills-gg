#!/usr/bin/env python3
"""Lab: hold the draft, chain two mediums into one Critical."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import chain_aggregation as ca  # noqa: E402


def main():
    bundle = {
        "scope": ["app.example.com"],
        "leads": [
            {"id": "ssrf", "host": "app.example.com",
             "bug_home": "ssrf", "claimed_severity": "Medium",
             "trust_boundary": "tenant",
             "provides": ["internal-read"]},
            {"id": "idor", "host": "app.example.com",
             "bug_home": "idor", "claimed_severity": "Medium",
             "trust_boundary": "tenant",
             "requires": ["internal-read"]},
        ],
        "rounds": [{"probes": 3, "assembled": [
            {"leads": ["ssrf", "idor"]}]}],
        "chain": {"leads": ["ssrf", "idor"],
                  "reaches": ["account-takeover"]},
    }
    bare = {"scope": bundle["scope"], "leads": bundle["leads"],
            "lead": "ssrf"}
    assert ca.draft_gate(bare)["draft_allowed"] is False
    out = ca.auto_pipeline(bundle)
    assert out["aggregate"]["assessed_severity"] == "Critical"
    assert out["draft_gates"]["ssrf"]["verdict"] == "chain-draft"
    assert out["findings"] == 0
    print("chain-aggregation lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
