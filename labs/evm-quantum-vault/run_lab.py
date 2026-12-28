#!/usr/bin/env python3
"""Lab: EVM quantum vault spec audit, vulnerable vs safe twin."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                       / "machine"))
import evm_quantum as eq  # noqa: E402


def main():
    ex = eq.example()
    vuln = eq.audit(ex["vulnerable"])
    safe = eq.audit(ex["safe"])
    result = {
        "vulnerable_verdict": vuln["verdict"],
        "vulnerable_failed": [f["check"] for f in vuln["failed"]],
        "safe_verdict": safe["verdict"],
        "denominator": safe["denominator"],
        "ok": vuln["verdict"] == "fail"
        and safe["verdict"] == "pass",
    }
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
