#!/usr/bin/env python3
"""Lab: profiler ranks Vault before Token; SC-CI template is
pinned; normalizer gates on severity with NOT RUN honest."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                       / "machine"))
import sc_ci  # noqa: E402
import sc_profiler  # noqa: E402

HERE = Path(__file__).resolve().parent


def main() -> int:
    ranked = sc_profiler.profile_path(str(HERE / "contracts"))
    names = [Path(r["name"]).name for r in ranked["ranked"]]
    assert names[0] == "Vault.sol", names
    vault = ranked["ranked"][0]
    assert vault["stages"]["graph"]["reachable_sinks"], vault
    assert "bytecode" in vault["denominator"]["stages_not_run"]

    workflow = sc_ci.render_workflow()
    check = sc_ci.check_workflow(workflow)
    assert check["verdict"] == "pinned", check
    assert "slither.sarif" in workflow
    assert "--seed" in workflow

    reports = {
        "slither": {"results": {"detectors": [{
            "check": "controlled-delegatecall", "impact": "High",
            "confidence": "Medium",
            "description": "delegatecall to user input",
            "elements": [{"source_mapping": {
                "filename_relative": "contracts/Vault.sol",
                "lines": [6]}}]}]}},
        "echidna": {"tests": [{"name": "echidna_balance",
                               "status": "passed"}]},
    }
    normalized = sc_ci.normalize_reports(reports, "medium")
    assert normalized["verdict"] == "fail", normalized
    assert normalized["denominator"]["analyzers_not_run"] == \
        ["mythril"]
    print(json.dumps({
        "audit_order": names,
        "vault_score": vault["score"],
        "vault_band": vault["band"],
        "workflow_pins": check["verdict"],
        "normalized_verdict": normalized["verdict"],
        "not_run": normalized["denominator"]
        ["analyzers_not_run"],
    }, indent=2))
    print("LAB PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
