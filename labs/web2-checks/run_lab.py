#!/usr/bin/env python3
"""Lab: gated Web2 checks and HAR extraction, no target dialed."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import web2_checks as wc  # noqa: E402


def main():
    bundle = {
        "scope_hosts": ["example.com"],
        "endpoints": [{"host": "api.example.com", "path": "/x",
                       "signals": ["origin-reflection"]}],
        "checks": ["cors-origin"],
        "har": {"log": {"entries": [
            {"request": {"method": "GET",
                         "url": "https://api.example.com/u/7"
                                "?page=1"}}]}},
        "check": "cors-origin",
    }
    out = wc.auto_pipeline(bundle)
    assert out["catalog"]["plan"]
    assert out["har"]["endpoints"][0]["path"] == "/u/{id}"
    assert out["grade"]["verdict"] == "not-run"
    assert out["findings"] == 0
    print("web2-checks lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
