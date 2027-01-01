#!/usr/bin/env python3
"""Lab: bundle runner end-to-end on a pure local fixture.

Attack and control are local computation only, no network. The
attack prints the oracle marker, the control stays inert, both run
twice, and the record lands in the bundle manifest.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import bundle_runner  # noqa: E402


def main():
    out = bundle_runner.bundle_run({
        "finding": {"title": "Lab fixture", "claimed_severity": "High"},
        "poc": {"name": "poc.py",
                "content": "print('POC-CONFIRMED delta=100')\n"},
        "control": {"name": "control.py",
                    "content": "import sys\n"
                               "print('POC-NOT-CONFIRMED')\n"
                               "sys.exit(1)\n"},
        "scope": {"hosts": ["127.0.0.1"]},
        "engagement": {"id": "lab-engagement-1",
                       "marker_installed": True},
    })
    assert out["verdict"] == "verified", out
    assert out["manifest"]["state"] == "verified"
    grade = bundle_runner.bundle_verify_record(
        {"manifest": out["manifest"]})
    assert grade["verdict"] == "verified", grade
    print("bundle-runner lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
