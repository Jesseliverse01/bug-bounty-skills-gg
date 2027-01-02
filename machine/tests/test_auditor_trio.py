"""Auditor trio tests: graph, PoC gate, dual, reliability."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import auditor_trio as trio  # noqa: E402
import mcp_server  # noqa: E402
import stitch  # noqa: E402

SOURCE = """
contract Vault {
    uint256 public totalSupply;
    mapping(address => uint256) public balances;
    function claim() external { _pay(); }
    function _pay() internal {
        balances[msg.sender] += 1;
        payable(msg.sender).transfer(1 ether);
    }
    function adminMint() external onlyOwner {
        totalSupply += 1;
        balances[msg.sender] += 1;
    }
}
"""

PROVEN = {
    "poc": {"command": "forge test", "exit_code": 0,
            "output_sha256": "b" * 64},
    "negative_control": {"action": "stranger claim",
                         "observed": "reverted", "inert": True}}


class AuditorTrioTests(unittest.TestCase):
    def test_graph_multihop_entry_to_sink(self):
        result = trio.graph_hypotheses(SOURCE)
        paths = [h["id"] for h in result["hypotheses"]]
        self.assertTrue(any("claim" in p and "_pay" in p
                            and "transfer" in p for p in paths))
        self.assertTrue(result["converged"])
        crit = [h for h in result["hypotheses"]
                if h["severity_hint"] == "critical-candidate"]
        self.assertTrue(crit)
        self.assertTrue(all(h["status"] == "potential"
                            for h in result["hypotheses"]))

    def test_graph_empty_source_not_run(self):
        result = trio.graph_hypotheses("")
        self.assertEqual(result["not_run"], 1)
        self.assertEqual(result["hypotheses"], [])

    def test_poc_gate_blocks_then_opens(self):
        self.assertFalse(trio.poc_gate({})["ok"])
        self.assertIn("poc.command", trio.poc_gate({})["missing"])
        self.assertTrue(trio.poc_gate(PROVEN)["ok"])
        bad = dict(PROVEN)
        bad["negative_control"] = {"observed": "paid",
                                   "inert": False}
        self.assertFalse(trio.poc_gate(bad)["ok"])

    def test_phase_order_and_gate(self):
        skip = trio.phase_advance({"phase": "scope"}, "hunt")
        self.assertFalse(skip["ok"])
        blocked = trio.phase_advance({"phase": "poc"}, "verify",
                                     {})
        self.assertFalse(blocked["ok"])
        opened = trio.phase_advance({"phase": "poc"}, "verify",
                                    PROVEN)
        self.assertTrue(opened["ok"])
        self.assertEqual(opened["phase"], "verify")

    def test_dual_audit_converges_and_drops(self):
        result = trio.dual_audit(SOURCE, [
            {"id": "caller:x", "refuted_by": "guard present"}])
        self.assertEqual(result["dropped"][0]["id"], "caller:x")
        lenses = {c["lens"] for c in result["surviving"]}
        self.assertIn("feynman", lenses)
        self.assertTrue(result["converged"])
        self.assertLessEqual(result["passes"], 6)

    def test_state_lens_pair_drift(self):
        result = trio.dual_audit(SOURCE)
        ids = [c["id"] for c in result["surviving"]]
        self.assertTrue(any(i.startswith("state:_pay")
                            for i in ids))

    def test_reliability_two_of_three_no_partial(self):
        result = trio.reliability_gate(
            [{"found": ["c1", "h1"]}, {"found": ["c1"]},
             {"found": ["c1", "h1"]}], ["c1", "h1"])
        self.assertEqual(result["verdict"], "reliable")
        self.assertEqual(result["passes"], 2)
        weak = trio.reliability_gate(
            [{"found": ["c1"]}] * 3, ["c1", "h1"])
        self.assertEqual(weak["verdict"], "unreliable")

    def test_reliability_fewer_runs_not_run(self):
        result = trio.reliability_gate(
            [{"found": ["c1"]}], ["c1"])
        self.assertEqual(result["verdict"], "incomplete")
        self.assertEqual(result["not_run"], 2)

    def test_anti_hardcode_flags_and_clean(self):
        dirty = trio.anti_hardcode(
            "answers = {'x': 1}\nif case_id == 'x': pass\n",
            ["reentrancy in Vault"])
        self.assertEqual(dirty["verdict"], "flagged")
        clean = trio.anti_hardcode("def hunt(s):\n    return s\n")
        self.assertEqual(clean["verdict"], "clean-scan")
        self.assertEqual(len(clean["fingerprint"]), 64)
        term = trio.anti_hardcode("x = 'reentrancy in Vault'",
                                  ["reentrancy in Vault"])
        self.assertEqual(term["verdict"], "flagged")

    def test_auto_denominator(self):
        empty = trio.auto_pipeline({})
        self.assertEqual(empty["verdict"], "incomplete")
        self.assertGreater(empty["denominator"]["not_run"], 0)
        full = trio.auto_pipeline({
            "source": SOURCE, "candidate": PROVEN,
            "runs": [{"found": ["c1"]}] * 3,
            "ground_truth": ["c1"],
            "agent_source": "def hunt(s):\n    return s\n"})
        self.assertEqual(full["verdict"], "complete")

    def test_router_and_mcp(self):
        self.assertIn("auditor_trio", stitch.LANE_REGISTRY)
        for tool in ("graph_hypotheses", "poc_phase_gate",
                     "dual_audit", "reliability_gate",
                     "anti_hardcode", "auditor_trio_auto"):
            self.assertIn(tool, mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 346)
        self.assertNotIn("submit", mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
