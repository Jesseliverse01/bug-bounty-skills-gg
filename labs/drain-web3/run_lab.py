#!/usr/bin/env python3
"""Lab: Web3 drain taxonomy and canary fixtures, no chain dialed."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import drain_web3 as drain  # noqa: E402

ADDR = "0x" + "11" * 20


def main():
    out = drain.auto_pipeline({
        "contracts": [ADDR],
        "surface": {"text": "erc4626 vault donation share inflation",
                    "value_at_risk": "critical"},
        "canary": {"contracts": [ADDR], "contract": ADDR,
                   "pinned_block": 19000000,
                   "output_hash": "b" * 64,
                   "class": "share-inflation",
                   "severity": "Critical",
                   "attack_delta": 5, "control_delta": 0}})
    assert out["top_class"] == "share-inflation", out
    assert out["canary"]["verdict"] == "confirmed", out
    assert out["findings"] == 0
    assert drain.taxonomy({})["status"] == "NOT RUN"
    assert drain.invariant_plan({})["verdict"] == "rejected"
    print("drain-web3 lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
