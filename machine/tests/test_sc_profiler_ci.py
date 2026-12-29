"""Tests for sc_profiler and sc_ci. Stdlib unittest."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sc_ci  # noqa: E402
import sc_profiler  # noqa: E402

VAULT = """
contract Vault {
    address public impl;
    function exec(bytes calldata data) external {
        (bool ok, ) = impl.delegatecall(data);
        require(ok);
    }
    function helper() internal { selfdestruct(payable(msg.sender)); }
    function go() external { helper(); }
}
"""
TOKEN = """
contract Token {
    mapping(address => uint256) public balanceOf;
    function transfer(address to, uint256 amount) external
        returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
"""


class ProfilerTests(unittest.TestCase):
    def test_push_immediates_never_count_as_opcodes(self):
        # PUSH2 0xf4ff then STOP: delegatecall/selfdestruct
        # bytes are data, not instructions.
        result = sc_profiler.profile_bytecode("0x61f4ff00")
        self.assertEqual(result["dangerous_opcodes"], {})

    def test_real_opcodes_counted(self):
        result = sc_profiler.profile_bytecode("0xf4ff00")
        self.assertEqual(
            result["dangerous_opcodes"],
            {"DELEGATECALL": 1, "SELFDESTRUCT": 1})

    def test_entropy_high_on_random_like_bytes(self):
        code = bytes(range(256)) * 4
        self.assertGreater(
            sc_profiler.shannon_entropy(code), 7.9)
        self.assertEqual(
            sc_profiler.shannon_entropy(b"\x00" * 100), 0.0)

    def test_invalid_bytecode_not_run(self):
        result = sc_profiler.profile_bytecode("0xzz")
        self.assertEqual(result["status"], "NOT RUN")

    def test_graph_entry_sink_distance(self):
        graph = sc_profiler.profile_graph(VAULT)
        sinks = {s["function"]: s["hops_from_entry"]
                 for s in graph["reachable_sinks"]}
        self.assertEqual(sinks["exec"], 0)
        self.assertEqual(sinks["helper"], 1)

    def test_unreachable_sink_labelled(self):
        source = VAULT.replace("function go() external "
                               "{ helper(); }", "")
        graph = sc_profiler.profile_graph(source)
        names = [s["function"]
                 for s in graph["unreachable_sinks"]]
        self.assertIn("helper", names)

    def test_rank_vault_before_token(self):
        result = sc_profiler.rank_contracts([
            {"name": "Token", "source": TOKEN},
            {"name": "Vault", "source": VAULT}])
        self.assertEqual(result["ranked"][0]["name"], "Vault")
        self.assertEqual(result["ranked"][0]["audit_order"], 1)

    def test_denominator_not_run_honest(self):
        profile = sc_profiler.profile_contract(source=TOKEN)
        self.assertIn("bytecode",
                      profile["denominator"]["stages_not_run"])
        self.assertIn("never a finding",
                      profile["denominator"]["note"])

    def test_hypothesis_signal_bounded(self):
        profile = sc_profiler.profile_contract(source=VAULT)
        mult = profile["hypothesis_signal"]["multiplier"]
        self.assertGreaterEqual(mult, 0.7)
        self.assertLessEqual(mult, 1.3)

    def test_auto_incomplete_without_input(self):
        self.assertEqual(sc_profiler.auto_pipeline()
                         ["verdict"], "incomplete")


class ScCiTests(unittest.TestCase):
    def test_rendered_workflow_is_pinned(self):
        workflow = sc_ci.render_workflow()
        check = sc_ci.check_workflow(workflow)
        self.assertEqual(check["verdict"], "pinned")
        self.assertIn("slither.sarif", workflow)
        self.assertIn("--fail-medium", workflow)
        self.assertIn("--seed 424242", workflow)
        self.assertIn("contents: read", workflow)

    def test_unpinned_floating_tag_flagged(self):
        check = sc_ci.check_workflow(
            "steps:\n  - uses: actions/checkout@v4\n")
        self.assertEqual(check["verdict"], "unpinned")

    def test_sha_pin_accepted(self):
        sha = "a" * 40
        check = sc_ci.check_workflow(
            f"steps:\n  - uses: actions/checkout@{sha}\n")
        self.assertEqual(check["verdict"], "pinned")

    def test_normalize_gate_and_not_run(self):
        reports = {"slither": {"results": {"detectors": [{
            "check": "reentrancy-eth", "impact": "High",
            "confidence": "Medium", "description": "x",
            "elements": [{"source_mapping": {
                "filename_relative": "V.sol",
                "lines": [3]}}]}]}}}
        out = sc_ci.normalize_reports(reports, "medium")
        self.assertEqual(out["verdict"], "fail")
        self.assertEqual(
            out["denominator"]["analyzers_not_run"],
            ["echidna", "mythril"])

    def test_normalize_dedupes_and_passes_low(self):
        det = {"check": "naming-convention",
               "impact": "Informational", "confidence": "High",
               "description": "x",
               "elements": [{"source_mapping": {
                   "filename_relative": "V.sol",
                   "lines": [1]}}]}
        reports = {"slither": {"results": {
            "detectors": [det, dict(det)]}}}
        out = sc_ci.normalize_reports(reports, "medium")
        self.assertEqual(out["verdict"], "pass")
        self.assertEqual(len(out["findings"]), 1)

    def test_normalize_no_reports_incomplete(self):
        out = sc_ci.normalize_reports({})
        self.assertEqual(out["verdict"], "incomplete")

    def test_echidna_text_failure(self):
        out = sc_ci.normalize_reports(
            {"echidna": "echidna_balance: failed\n"})
        self.assertEqual(out["verdict"], "fail")
        self.assertEqual(out["findings"][0]["analyzer"],
                         "echidna")

    def test_auto_template_ready(self):
        out = sc_ci.auto_pipeline()
        self.assertEqual(out["verdict"], "template-ready")
        self.assertIn("normalize",
                      out["denominator"]["stages_not_run"])


if __name__ == "__main__":
    unittest.main()
