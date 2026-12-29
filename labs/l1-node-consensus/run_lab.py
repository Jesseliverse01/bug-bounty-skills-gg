#!/usr/bin/env python3
"""Lab: weak L1 spec lights critical lanes, hardened spec is
clean, differential ranks new consensus code first, fuzz seed
cases are deterministic, and an empty bundle stays incomplete."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                       / "machine"))
import l1_node_audit as l1  # noqa: E402


def main() -> int:
    weak = l1.audit_spec({"observations": {
        "utxo_spent_check_atomic": False,
        "zkpow_binds_header_and_work": False,
        "zkpow_verifier_failure_rejects": False,
        "xmss_index_never_reused": False,
        "p2p_length_capped_before_alloc": False,
    }})
    assert weak["verdict"] == "critical-surface", weak
    assert {"utxo", "zk-pow", "xmss", "p2p"} <= set(
        weak["lanes_with_findings"]), weak
    assert weak["denominator"]["checks_not_run"], weak

    hardened = l1.audit_spec({"observations": {
        key: True for _id, _lane, key, _bad, _band, _why
        in l1.CHECKS}})
    assert hardened["verdict"] == "no-gaps-seen", hardened
    assert hardened["denominator"]["checks_not_run"] == []

    empty = l1.auto_pipeline({})
    assert empty["verdict"] == "incomplete", empty
    assert empty["denominator"]["stages_run"] == 0, empty

    diff = l1.differential(
        {"chain/utxo.go": "same", "wire/msg.go": "old",
         "README.md": "same"},
        {"chain/utxo.go": "same", "wire/msg.go": "new",
         "zkpow/verify.go": "fresh", "README.md": "same"})
    assert diff["inherited"] == ["README.md",
                                  "chain/utxo.go"], diff
    assert "zkpow/verify.go" in diff["audit_priority"], diff
    assert "wire/msg.go" in diff["audit_priority"], diff

    scan = l1.scan_text(
        "package peer\nimport \"C\"\nfunc f() { panic(\"x\") }\n"
        "// xmss index and plonky2 fri verifier\n", "peer.go")
    assert {"ffi", "p2p", "xmss", "zk-pow"} <= set(
        scan["lanes"]), scan

    cases_a = l1.fuzz_cases("lab", 12)
    cases_b = l1.fuzz_cases("lab", 12)
    assert cases_a == cases_b
    kinds = {c["kind"] for c in cases_a["cases"]}
    assert "lying-length" in kinds, kinds

    harness = l1.harness_plan({})
    assert harness["status"] == "NOT RUN", harness
    assert "regtest" in harness["network"], harness

    print(json.dumps({
        "weak_verdict": weak["verdict"],
        "weak_lanes": weak["lanes_with_findings"],
        "hardened_verdict": hardened["verdict"],
        "audit_priority": diff["audit_priority"],
        "scan_lanes": scan["lanes"],
        "fuzz_cases": len(cases_a["cases"]),
        "harness": harness["status"],
    }, indent=2))
    print("LAB PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
