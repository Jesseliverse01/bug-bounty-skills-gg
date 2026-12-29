"""Tests for quantum recall automation and the system layer."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import quantum_recall as qr  # noqa: E402
import quantum_system as qs  # noqa: E402
import stitch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "labs/quantum-recall/fixtures"


class RecallTest(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(
            qr.classify_target("0x" + "ab" * 20)["kind"],
            "address")
        self.assertEqual(
            qr.classify_target("owner/repo")["kind"], "repo")
        self.assertEqual(
            qr.classify_target(str(FIXTURES))["kind"], "path")
        with self.assertRaises(ValueError):
            qr.classify_target("not a target !!")

    def test_vulnerable_fixture_fails_with_denominator(self):
        result = qr.run_audit(str(FIXTURES / "vulnerable"))
        self.assertEqual(result["verdict"], "fail")
        self.assertIn("precompile_assumption", result["failed"])
        self.assertIn("/", result["denominator"])
        self.assertFalse(result["tx_sent"])
        self.assertFalse(result["submitted"])

    def test_safe_fixture_not_fail(self):
        result = qr.run_audit(str(FIXTURES / "safe"))
        self.assertNotEqual(result["verdict"], "fail")
        self.assertTrue(result["not_run"])

    def test_recall_records_and_remembers(self):
        with tempfile.TemporaryDirectory() as tmp:
            mem = str(Path(tmp) / "mem.jsonl")
            first = qr.run_audit(str(FIXTURES / "vulnerable"),
                                 episodic_path=mem)
            second = qr.run_audit(str(FIXTURES / "vulnerable"),
                                  episodic_path=mem)
            self.assertEqual(first["recall_before"]["episodes"], 0)
            self.assertEqual(second["recall_before"]["episodes"], 2)
            self.assertIn("Quantum recall audit",
                          qr.render_markdown(second))

    def test_address_fetch_mocked_and_offline(self):
        metadata = json.dumps({"sources": {"V.sol": {
            "content": (FIXTURES / "safe" / "Vault.sol")
            .read_text()}}, "output": {"abi": [
                {"type": "function", "name": "verify"}]}}).encode()
        got = qr.run_audit("0x" + "22" * 20, chain="hyperevm",
                           fetcher=lambda url: metadata)
        self.assertTrue(got["origin"].startswith("sourcify"))
        self.assertEqual(got["abi_functions"], ["verify"])
        offline = qr.run_audit(
            "0x" + "33" * 20, chain=999,
            fetcher=lambda url: (_ for _ in ()).throw(
                LookupError("offline")))
        self.assertEqual(offline["verdict"], "incomplete")
        self.assertIn("source-fetch", offline["not_run"])

    def test_repo_fetch_mocked(self):
        tree = json.dumps({"tree": [
            {"type": "blob", "path": "src/Vault.sol"},
            {"type": "blob", "path": "README.md"}]}).encode()
        source = (FIXTURES / "safe" / "Vault.sol").read_bytes()

        def fetcher(url):
            return tree if "api.github.com" in url else source

        result = qr.run_audit("owner/vault", fetcher=fetcher)
        self.assertEqual(result["origin"], "github:owner/vault")
        self.assertNotEqual(result["verdict"], "fail")

    def test_self_test_and_cli(self):
        self.assertTrue(qr.self_test()["ok"])
        self.assertEqual(qr.main(["self-test"]), 0)
        with tempfile.TemporaryDirectory() as tmp:
            out = str(Path(tmp) / "report.md")
            code = qr.main(["audit", str(FIXTURES / "safe"),
                            "--out", out])
            self.assertEqual(code, 0)
            self.assertIn("Verdict", Path(out).read_text())


class SystemTest(unittest.TestCase):
    def test_stages_in_order_and_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            mem = str(Path(tmp) / "mem.jsonl")
            state = str(Path(tmp) / "state.json")
            result = qs.run_system(
                str(FIXTURES / "vulnerable"), episodic_path=mem,
                state_path=state)
            self.assertEqual(result["verdict"], "fail")
            self.assertEqual(result["lane"], "evm")
            self.assertEqual(list(result["stages"]), list(qs.STAGES))
            self.assertTrue(result["next_plan"])
            self.assertTrue(result["repeat_check"]["ok"])
            self.assertTrue(result["gates"]["honesty"]
                            ["report_ready"])
            status = qs.status(state)
            self.assertTrue(status["checkpoint_verified"]["ok"])
            self.assertFalse(status["heartbeat"]["stale"])

    def test_stage_order_enforced(self):
        system = qs.QuantumSystem(str(FIXTURES / "safe"))
        with self.assertRaises(RuntimeError):
            system._advance("fetch", "done")

    def test_budget_spent_blocks_mutate(self):
        result = qs.run_system(str(FIXTURES / "safe"),
                               budget={"requests": 1})
        self.assertIn("mutation-sweep", result["not_run"])
        self.assertEqual(result["gates"]["budget"]["state"],
                         "spent")

    def test_routing_solana_and_generic(self):
        with tempfile.TemporaryDirectory() as tmp:
            prog = Path(tmp) / "prog.rs"
            prog.write_text("// pinocchio solana ML-DSA-44 vault")
            self.assertEqual(qs.run_system(str(prog))["lane"],
                             "solana")
            note = Path(tmp) / "note.py"
            note.write_text("# ML-KEM-768 hybrid service")
            self.assertEqual(qs.run_system(str(note))["lane"],
                             "generic")

    def test_dupe_gate_with_docs(self):
        docs = [{"id": "d1", "source": "test",
                 "title": "RIP-7212 vault",
                 "text": "evm quantum vault precompile_assumption "
                         "hybrid_both_legs"}]
        result = qs.run_system(str(FIXTURES / "vulnerable"),
                               dupe_docs=docs)
        self.assertIsNotNone(result["gates"]["dupe"])
        self.assertEqual(result["gates"]["dupe"]["corpus_size"], 1)

    def test_self_test_and_cli(self):
        self.assertTrue(qs.self_test()["ok"])
        self.assertEqual(qs.main(["self-test"]), 0)
        self.assertEqual(
            qs.main(["run", str(FIXTURES / "safe")]), 0)


class WiringTest(unittest.TestCase):
    def test_lane_registry_has_quantum_system(self):
        self.assertIn("quantum_system", stitch.LANE_REGISTRY)
        self.assertIn("quantum_recall", stitch.LANE_REGISTRY)

    def test_mcp_tools_present_no_submit(self):
        import mcp_server
        for name in ("quantum_recall_audit", "quantum_system_run",
                     "quantum_system_status"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertNotIn("submit", mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 117)


if __name__ == "__main__":
    unittest.main()
