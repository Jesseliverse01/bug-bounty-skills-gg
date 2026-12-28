"""Tests for the EVM quantum vault extension."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import evm_quantum as eq  # noqa: E402
import stitch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


class AuditTest(unittest.TestCase):
    def test_vulnerable_fails_many(self):
        result = eq.audit(eq.example()["vulnerable"])
        self.assertEqual(result["verdict"], "fail")
        self.assertGreaterEqual(len(result["failed"]), 8)

    def test_safe_passes(self):
        result = eq.audit(eq.example()["safe"])
        self.assertEqual(result["verdict"], "pass")
        self.assertEqual(result["not_run"], [])

    def test_empty_is_incomplete_not_pass(self):
        result = eq.audit({})
        self.assertEqual(result["verdict"], "incomplete")
        self.assertTrue(result["not_run"])

    def test_rip7212_is_not_pq(self):
        result = eq.audit({"verifier": "precompile",
                           "precompile": "RIP-7212"})
        self.assertIn("precompile_assumption",
                      [f["check"] for f in result["failed"]])

    def test_draft_precompile_assumption_fails(self):
        result = eq.audit({"verifier": "precompile",
                           "precompile": "EIP-8051"})
        self.assertEqual(result["failed"][0]["check"],
                         "precompile_assumption")

    def test_self_test_and_cli(self):
        self.assertTrue(eq.self_test()["ok"])
        self.assertEqual(eq.main(["self-test"]), 0)
        self.assertEqual(eq.main(["example"]), 0)
        self.assertEqual(eq.main(["audit", "{}"]), 0)
        self.assertEqual(eq.main([]), 0)


class WiringTest(unittest.TestCase):
    def test_router_lifts_evm_quantum(self):
        routed = stitch.route_skills(
            "hunt", "evm quantum vault falcon hyperEVM")
        names = [r["name"] for r in routed["routed"]]
        self.assertIn("evm-quantum-vault-audit", names[:5])

    def test_skill_exists_and_preset_refs_resolve(self):
        skill = (ROOT / "skills/curated/evm-quantum-vault-audit"
                 / "SKILL.md")
        self.assertTrue(skill.exists())
        self.assertTrue(stitch.validate_preset_refs()["ok"])


if __name__ == "__main__":
    unittest.main()
