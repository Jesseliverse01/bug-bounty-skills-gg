"""Decision-tree routing: order, denominator, resolution gate."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sc_decision_tree as tree  # noqa: E402

LAB = Path(__file__).resolve().parents[2] / "labs" / "sc-decision-tree"



class ScDecisionTreeTest(unittest.TestCase):
    def test_lab_vault_lights_all_seven_in_order(self):
        result = tree.auto_pipeline(str(LAB / "Vault.sol"))
        assert result["verdict"] == "checklist-ready"
        assert result["detected_surfaces"] == tree.SURFACE_IDS
        assert result["checklist"]["denominator"]["checks_total"] == 26
        assert all(c["status"] == "NOT RUN"
                   for c in result["checklist"]["checks"])
        assert "sc-audit-orchestrator" in result["routed_skills"]


    def test_clean_counter_is_not_detected_not_absent(self):
        result = tree.auto_pipeline(str(LAB / "Counter.sol"))
        assert result["verdict"] == "no-surface-detected"
        assert result["checklist"]["checks"] == []
        for surface in result["checklist"]["surfaces"]:
            assert surface["status"] == "not-detected"
            assert "not proven absent" in surface["note"]


    def test_missing_path_is_incomplete(self):
        result = tree.auto_pipeline(str(LAB / "nope"))
        assert result["verdict"] == "incomplete"
        assert result["checklist"]["files_scanned"] == 0


    def test_apply_results_gate(self):
        checklist = tree.scan_source(str(LAB / "Vault.sol"))
        results = {c["id"]: {"status": "pass"}
                   for c in checklist["checks"]}
        results["proxy-initializer-once"] = {"status": "fail"}
        results["defi-spot-price"] = {
            "status": "na", "note": "no pool price read anywhere"}
        outcome = tree.apply_results(checklist, results)
        assert outcome["complete"] is True
        assert outcome["failed"] == ["proxy-initializer-once"]


    def test_na_without_reason_and_unknown_id_block_completion(self):
        checklist = tree.scan_source(str(LAB / "Vault.sol"))
        results = {c["id"]: {"status": "pass"}
                   for c in checklist["checks"]}
        results["sig-nonce"] = {"status": "na"}
        results["bogus-check"] = {"status": "pass"}
        outcome = tree.apply_results(checklist, results)
        assert outcome["complete"] is False
        assert outcome["unresolved"] == ["sig-nonce"]
        assert outcome["unknown_ids"] == ["bogus-check"]


    def test_self_test(self):
        assert tree.self_test()["ok"] is True


if __name__ == '__main__':
    unittest.main()
