"""Workflow loop upgrades: outcome feedback, trust gate, budget,
checkpoint, multi-model review, blind regression, FP taxonomy,
submission tracker."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
sys.path.insert(0, str(ROOT / "eval"))

import budget_governor  # noqa: E402
import checkpoint  # noqa: E402
import fp_taxonomy  # noqa: E402
import hunt  # noqa: E402
import mcp_server  # noqa: E402
import multi_model_review  # noqa: E402
import outcome_ledger  # noqa: E402
import program_trust  # noqa: E402
import submission_tracker  # noqa: E402
import blind_regression  # noqa: E402


class OutcomeLedgerTests(unittest.TestCase):
    def test_weights_and_rerank(self):
        entries = [outcome_ledger.validate_outcome(e) for e in
                   [{"class": "idor", "verdict": "duplicate"}] * 6
                   + [{"class": "reentrancy", "verdict": "paid",
                       "payout_usd": 1000}] * 4]
        weights = outcome_ledger.class_weights(entries)
        self.assertLess(weights["idor"]["multiplier"], 1.0)
        self.assertGreater(weights["reentrancy"]["multiplier"], 1.0)
        ranked = outcome_ledger.apply_to_hypotheses(
            [{"id": "a", "class": "idor", "score": 80},
             {"id": "b", "class": "reentrancy", "score": 70}],
            entries)
        self.assertEqual(ranked[0]["id"], "b")

    def test_record_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.jsonl"
            outcome_ledger.record(
                path, {"class": "xss", "verdict": "accepted"})
            self.assertEqual(len(outcome_ledger.load(path)), 1)

    def test_bad_verdict_refused(self):
        with self.assertRaises(ValueError):
            outcome_ledger.validate_outcome(
                {"class": "xss", "verdict": "maybe"})


class TrustGateTests(unittest.TestCase):
    def test_low_trust_blocks_scope(self):
        signals = program_trust.EXAMPLES["small_self_hosted"]
        state = hunt.new_state("example.test",
                               platform="self-hosted",
                               fee_status="free",
                               trust_signals=signals)
        self.assertIsNotNone(hunt.trust_gate_problem(state))

    def test_decision_clears_gate(self):
        signals = program_trust.EXAMPLES["small_self_hosted"]
        state = hunt.new_state(
            "example.test", platform="self-hosted",
            fee_status="free", trust_signals=signals,
            trust_decision="owner accepts the risk")
        self.assertIsNone(hunt.trust_gate_problem(state))

    def test_self_hosted_without_signals_blocks(self):
        state = hunt.new_state("example.test",
                               platform="self-hosted",
                               fee_status="free")
        self.assertIsNotNone(hunt.trust_gate_problem(state))

    def test_platform_without_signals_passes(self):
        state = hunt.new_state("example.test", platform="bugcrowd")
        self.assertIsNone(hunt.trust_gate_problem(state))


class BudgetTests(unittest.TestCase):
    def test_states(self):
        self.assertEqual(
            budget_governor.check({}, {"tokens": 1})["state"], "ok")
        self.assertEqual(
            budget_governor.check(
                {}, {"tokens": 1_700_000})["state"], "warn")
        spent = budget_governor.check({}, {"requests": 5000})
        self.assertEqual(spent["state"], "spent")
        self.assertFalse(spent["may_open_new_lane"])


class CheckpointTests(unittest.TestCase):
    def test_verify_and_tamper(self):
        state = {"hunt_id": "h", "current_phase": "hunt",
                 "phases": {"scope": {"status": "done",
                                      "artifacts": ["scope.md"]}}}
        cp = checkpoint.make_checkpoint(state)
        self.assertTrue(checkpoint.verify(cp)["ok"])
        cp["state"]["current_phase"] = "report"
        self.assertFalse(checkpoint.verify(cp)["ok"])

    def test_resume_plan_flags_missing(self):
        state = {"hunt_id": "h", "current_phase": "hunt",
                 "phases": {"scope": {"status": "done",
                                      "artifacts": ["nope.md"]}}}
        plan = checkpoint.resume_plan(
            checkpoint.make_checkpoint(state),
            base_dir="/nonexistent")
        self.assertEqual(plan["redo_phases"], ["scope"])


class MultiModelTests(unittest.TestCase):
    def test_decisions(self):
        ship = multi_model_review.compare([
            {"model": "a", "valid": True, "severity": "high"},
            {"model": "b", "valid": True, "severity": "medium"}])
        self.assertEqual(ship["decision"], "ship")
        split = multi_model_review.compare([
            {"model": "a", "valid": True, "severity": "critical"},
            {"model": "b", "valid": False, "severity": "low"}])
        self.assertEqual(split["decision"], "manual_review")


class BlindRegressionTests(unittest.TestCase):
    def test_baseline_passes(self):
        self.assertTrue(blind_regression.check()["ok"])

    def test_regression_fails(self):
        result = blind_regression.check(
            predict=lambda _code: "safe")
        self.assertFalse(result["ok"])


class FpTaxonomyTests(unittest.TestCase):
    def test_classify_and_rules(self):
        result = fp_taxonomy.classify(
            {"triage_note": "own account only, no boundary"})
        self.assertEqual(result["cause"], "auth_boundary_misread")
        rules = fp_taxonomy.propose_rules(
            [{"cause": "stale_surface"}] * 3)
        self.assertEqual(len(rules["proposals"]), 1)


class SubmissionTrackerTests(unittest.TestCase):
    def test_due_and_no_auto_submit(self):
        entries = submission_tracker.add([], {
            "program": "example", "report_id": "9",
            "submitted": "2026-12-01"})
        due = submission_tracker.due(entries, today="2026-12-28")
        self.assertEqual(due[0]["action"], "follow_up")
        source = (ROOT / "machine"
                  / "submission_tracker.py").read_text()
        self.assertNotIn("requests.post", source)
        self.assertNotIn("urllib", source)


class McpWiringTests(unittest.TestCase):
    def test_new_tools_present(self):
        for name in ("outcome_record", "outcome_weights",
                     "program_trust_score", "budget_check",
                     "checkpoint_verify", "multi_model_review",
                     "fp_classify", "fp_rules", "submission_due"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertNotIn("submit", mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
