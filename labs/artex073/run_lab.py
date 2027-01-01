#!/usr/bin/env python3
"""Lab: ARTEX 0.7.3 pattern fixtures, no target dialed."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import artex073  # noqa: E402


def main():
    out = artex073.auto_pipeline({
        "finding": {"title": "IDOR", "claimed_severity": "High"},
        "capabilities": ["auth"],
        "chains": [{"id": "c1", "requires": ["auth", "admin"],
                    "value": 9}],
        "hypotheses": [
            {"id": "h1", "expected_value": 9, "evidence": 8},
            {"id": "h2", "expected_value": 2, "evidence": 1}],
        "tools": [{"name": "alpha", "description": "does alpha",
                   "schema": {"required": ["x"],
                              "properties": {"x": {"type": "string"}}}}],
    })
    assert out["poc_bundle"]["proof"] == "NOT RUN"
    assert out["gap_chains"]["near_miss"][0]["missing"] == "admin"
    assert out["tournament"]["ranking"][0]["id"] == "h1"
    assert out["deferred_schema"]["executed"] is False
    assert out["findings"] == 0
    print("artex073 lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
