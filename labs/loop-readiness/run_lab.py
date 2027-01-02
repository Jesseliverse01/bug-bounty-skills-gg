#!/usr/bin/env python3
"""Lab: a lane earns L3 on recorded runs, files alone stay L1."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import loop_readiness as lr  # noqa: E402


def main():
    proven = {
        "lane": "web2-authz", "requested_level": "L3",
        "runs": [{"verifier_correct": True, "age_days": i % 10}
                 for i in range(24)],
        "kill_switch": True, "state_age_days": 1,
        "daily_cap": 1000, "spent_today": 850,
        "items": [{"id": "x", "attempts": 3}],
    }
    out = lr.auto_pipeline(proven)
    assert out["level"]["granted_level"] == "L3"
    assert out["budget"]["mode"] == "report-only"
    assert out["attempts"]["escalate"][0]["id"] == "x"
    files_only = lr.level_gate(
        {"requested_level": "L3",
         "files_present": ["AGENTS.md", "QUALITY.md"]})
    assert files_only["granted_level"] == "L1"
    print("loop-readiness lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
