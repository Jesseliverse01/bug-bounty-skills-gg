#!/usr/bin/env python3
"""Regression: the severity gate never overwrites claimed severity.

An accounting invariant_violation claimed High once came back Low
because the gate's keyword read missed the impact and its matrix
capped the claim. Claimed severity is the hunter's call; the gate
flags evidence gaps beside it, it does not rewrite it.
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import peer_review  # noqa: E402
from scopeguard import Scope  # noqa: E402


class SeverityPreservedTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope.from_text("*.example.test\n")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def finding(self, **over):
        base = {
            "title": "invariant_violation in vault accounting",
            "target": "https://api.example.test/vault",
            "author": "hunter-a",
            "reproduced_by": "hunter-b",
            "independent_reproduction": True,
            "reproduction": ["deposit", "withdraw", "check totals"],
            "negative_control": {
                "action": "same flow on the patched accounting path",
                "expected": "totals unchanged",
                "observed": "totals unchanged; invariant held",
                "inert": True},
            "reproduction_record": {
                "command": "python3 poc.py", "exit_code": 0,
                "output_sha256": "a" * 64},
            "evidence": ["evidence.txt"],
            "dupe_checked": True,
            "dupe_risk": "low",
            "dupe_check": {
                "top_score": 0.2, "band": "weak-overlap",
                "neighbours": [{"id": "known", "score": 0.2}],
                "differentiated_root_cause": "share price accounting "
                    "invariant, not the fee rounding report"},
            "impact": "accounting invariant violation: total assets "
                      "no longer cover total shares, bad debt "
                      "accrues to remaining depositors",
            "impact_quantification": {
                "funds_at_risk": 250000, "users_affected": 400,
                "privilege_gained": "user", "persistence": "persistent"},
            "severity": "high",
            "severity_basis": "funds at risk, program impact table",
            "mitigations_considered": "withdrawal cap exists but the "
                                      "invariant breaks below it",
            "fee_status": "free",
        }
        base.update(over)
        (self.work / "evidence.txt").write_text("poc output\n")
        return base

    def test_invariant_violation_high_stays_high(self):
        result = peer_review.review_finding(
            self.finding(), self.scope, self.work)
        self.assertEqual(result["severity"], "high")
        self.assertEqual(result["claimed_severity"], "high")
        self.assertTrue(result["severity_preserved"])
        self.assertIn("high (claimed, preserved",
                      result["suggested_severity"])
        self.assertNotIn("low", result["suggested_severity"])

    def test_matrix_mismatch_warns_never_caps(self):
        result = peer_review.review_finding(
            self.finding(impact_level="low",
                         likelihood_level="low"),
            self.scope, self.work)
        self.assertEqual(result["severity"], "high")
        self.assertEqual(result["matrix_tier"], "informational")
        matrix = [c for c in result["checks"]
                  if c["check"] == "severity-matrix"][0]
        self.assertEqual(matrix["verdict"], "warn")
        self.assertIn("preserved", matrix["detail"])

    def test_thin_evidence_rejects_without_downgrade(self):
        weak = self.finding(
            impact="own account metadata shown back",
            impact_quantification={"funds_at_risk": 0,
                                   "users_affected": 1,
                                   "privilege_gained": "own-account",
                                   "persistence": "none"})
        result = peer_review.review_finding(weak, self.scope,
                                            self.work)
        self.assertEqual(result["verdict"], "REJECT")
        self.assertEqual(result["severity"], "high")
        details = " ".join(c["detail"] for c in result["checks"])
        self.assertNotIn("downgrade the claim", details)
        self.assertIn("preserved", details)

    def test_suggested_never_below_claimed(self):
        for claimed in ("critical", "high", "medium", "low"):
            suggestion = peer_review.suggested_severity(
                {"severity": claimed, "impact": "a banner"})
            self.assertTrue(suggestion.startswith(claimed), suggestion)


if __name__ == "__main__":
    unittest.main()
