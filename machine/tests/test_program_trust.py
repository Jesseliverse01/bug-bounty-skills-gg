"""Tests for machine/program_trust.py."""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "program_trust", ROOT / "machine" / "program_trust.py")
program_trust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(program_trust)
score = program_trust.score_program


class Bands(unittest.TestCase):
    def test_platform_program_trusted(self):
        result = score(program_trust.EXAMPLES["platform_program"])
        self.assertEqual(result["band"], "trusted")
        self.assertGreaterEqual(result["score"], 90)
        self.assertEqual(result["flags"], [])

    def test_large_self_hosted_proceeds(self):
        result = score(program_trust.EXAMPLES["large_self_hosted"])
        self.assertIn(result["band"],
                      ("trusted", "proceed_eyes_open"))
        self.assertTrue(any("no_referee" in f for f in result["flags"]))

    def test_small_self_hosted_flagged(self):
        result = score(program_trust.EXAMPLES["small_self_hosted"])
        self.assertIn(result["band"], ("high_risk_timebox", "skip"))
        joined = " ".join(result["flags"])
        self.assertIn("unproven_payer", joined)
        self.assertIn("anonymous_triager", joined)


class GatesAndUnknowns(unittest.TestCase):
    def test_fee_gate_overrides_score(self):
        signals = dict(program_trust.EXAMPLES["platform_program"])
        signals["fee"] = "fee"
        result = score(signals)
        self.assertEqual(result["band"], "skip_fee_gate")
        self.assertTrue(any("fee_gate" in f for f in result["flags"]))

    def test_unknowns_listed_and_discounted(self):
        result = score({"hosting": "self_hosted"})
        self.assertLess(result["score"], 35)
        self.assertIn("referee", result["missing_evidence"])
        self.assertIn("payout_history", result["missing_evidence"])
        self.assertIn("fee", result["missing_evidence"])

    def test_kyc_upfront_penalty(self):
        base = dict(program_trust.EXAMPLES["large_self_hosted"])
        upfront = dict(base, kyc="upfront")
        self.assertLess(score(upfront)["score"], score(base)["score"])
        self.assertTrue(
            any("kyc_upfront" in f for f in score(upfront)["flags"]))

    def test_bad_value_rejected(self):
        with self.assertRaises(ValueError):
            score({"referee": "trust_me_bro"})

    def test_dup_abuse_flag(self):
        signals = dict(program_trust.EXAMPLES["small_self_hosted"])
        signals["dup_close_pattern"] = "abusive"
        result = score(signals)
        self.assertTrue(any("dup_close_abuse" in f
                            for f in result["flags"]))


class Cli(unittest.TestCase):
    def test_score_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "signals.json"
            path.write_text(json.dumps(
                program_trust.EXAMPLES["platform_program"]))
            out = subprocess.run(
                [sys.executable, str(ROOT / "machine" / "program_trust.py"),
                 "score", str(path)],
                capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(out.stdout)["band"], "trusted")

    def test_self_test_cli(self):
        out = subprocess.run(
            [sys.executable, str(ROOT / "machine" / "program_trust.py"),
             "self-test"], capture_output=True, text=True, check=True)
        self.assertIn("PASS", out.stdout)


if __name__ == "__main__":
    unittest.main()
