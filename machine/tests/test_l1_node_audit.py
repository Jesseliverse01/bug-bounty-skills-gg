"""Tests for l1_node_audit. Stdlib unittest."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l1_node_audit as l1  # noqa: E402
import mcp_server  # noqa: E402
import stitch  # noqa: E402


class AuditSpecTest(unittest.TestCase):
    def test_weak_spec_critical_surface(self):
        result = l1.audit_spec({"observations": {
            "utxo_spent_check_atomic": False,
            "xmss_state_written_before_sign": False}})
        self.assertEqual(result["verdict"],
                         "critical-surface")
        self.assertTrue(all(
            f["level"] == "potential"
            for f in result["findings"]))
        self.assertEqual(
            result["denominator"]["checks_run"], 2)

    def test_missing_is_not_run_never_pass(self):
        result = l1.audit_spec({})
        self.assertEqual(result["verdict"], "incomplete")
        self.assertEqual(
            len(result["denominator"]["checks_not_run"]),
            len(l1.CHECKS))

    def test_hardened_spec_clean(self):
        obs = {key: True for _i, _l, key, _b, _band, _w
               in l1.CHECKS}
        result = l1.audit_spec({"observations": obs})
        self.assertEqual(result["verdict"], "no-gaps-seen")
        self.assertEqual(result["findings"], [])

    def test_partial_clean_labelled_partial(self):
        result = l1.audit_spec({"observations": {
            "p2p_checksum_verified": True}})
        self.assertEqual(result["verdict"],
                         "no-gaps-seen-partial")


class ScanDiffTest(unittest.TestCase):
    def test_scan_signals(self):
        scan = l1.scan_text(
            "import \"C\"\n// taproot schnorr, neutrino "
            "cfilter, mempool\n", "node.go")
        self.assertTrue(
            {"ffi", "script", "spv", "mempool"}
            <= set(scan["lanes"]))

    def test_scan_missing_path_not_run(self):
        result = l1.scan_path("/nonexistent-l1-path")
        self.assertEqual(result["status"], "NOT RUN")

    def test_differential_classification(self):
        diff = l1.differential(
            {"chain/block.go": "a", "docs.md": "b",
             "gone.go": "c"},
            {"chain/block.go": "a2", "docs.md": "b",
             "xmss/sign.go": "d"})
        self.assertEqual(diff["inherited"], ["docs.md"])
        self.assertEqual(diff["modified"],
                         ["chain/block.go"])
        self.assertEqual(diff["new"], ["xmss/sign.go"])
        self.assertEqual(diff["removed"], ["gone.go"])
        self.assertIn("xmss/sign.go",
                      diff["audit_priority"])

    def test_differential_empty_not_run(self):
        self.assertEqual(l1.differential({}, {})["status"],
                         "NOT RUN")


class HarnessFuzzTest(unittest.TestCase):
    def test_fuzz_deterministic_and_bounded(self):
        a = l1.fuzz_cases("seed", 24)
        b = l1.fuzz_cases("seed", 24)
        self.assertEqual(a, b)
        lying = [c for c in a["cases"]
                 if c["kind"] == "lying-length"]
        self.assertTrue(lying)
        self.assertEqual(lying[0]["declared_length"],
                         0xFFFFFFFF)

    def test_harness_not_run_without_binary(self):
        plan = l1.harness_plan({})
        self.assertEqual(plan["status"], "NOT RUN")
        self.assertEqual(plan["denominator"]["executed"], 0)
        self.assertIn("regtest", plan["network"])

    def test_auto_empty_incomplete(self):
        result = l1.auto_pipeline({})
        self.assertEqual(result["verdict"], "incomplete")
        self.assertEqual(
            result["denominator"]["stages_run"], 0)

    def test_auto_with_spec_runs_audit(self):
        result = l1.auto_pipeline({"spec": {"observations": {
            "zkpow_binds_header_and_work": False}}})
        self.assertEqual(result["verdict"],
                         "critical-surface")
        self.assertIn("harness",
                      result["denominator"]
                      ["stages_not_run"])


class WiringTest(unittest.TestCase):
    def test_mcp_registered_no_submit(self):
        for name in ("l1_audit", "l1_scan", "l1_diff",
                     "l1_auto"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 238)
        self.assertFalse(any("submit" in name
                             for name in mcp_server.TOOLS))

    def test_lane_registry_and_router(self):
        self.assertIn("l1_node_audit", stitch.LANE_REGISTRY)
        routed = stitch.route_skills(
            "hunt", "bitcoin utxo taproot xmss plonky2 node "
                    "consensus")
        names = [r["name"] for r in routed["routed"]]
        self.assertIn("l1-node-consensus-audit", names)


if __name__ == "__main__":
    unittest.main()
