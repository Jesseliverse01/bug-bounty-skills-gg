#!/usr/bin/env python3
"""Lab: recon delta fixtures, no target dialed."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import recon_delta as rd  # noqa: E402


def main():
    bundle = {
        "scope_hosts": ["example.com"],
        "candidates": [{"host": "api.example.com", "path": "/pay",
                        "signals": ["payment"]}],
        "signals": ["object-id-in-url"],
        "claimed_usd": 100,
    }
    out = rd.auto_pipeline(bundle)
    assert out["recon"]["ranked"]
    assert out["vuln"]["rows"][0]["bug_home"] == "bola"
    assert out["funds"]["verdict"] == "unmeasured"
    assert out["findings"] == 0
    print("recon-delta lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
