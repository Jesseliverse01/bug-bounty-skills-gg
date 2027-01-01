#!/usr/bin/env python3
"""Tests for the ARTEX-class methodology lane (stdlib only, no panel)."""
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "machine"))

import artex_lane  # noqa: E402


class FactProvenanceTest(unittest.TestCase):
    def test_inference_cannot_be_observed(self):
        s = {}
        r = artex_lane.record_fact(s, "admin exists", "inference", "observed")
        self.assertFalse(r["ok"])
        self.assertIn("cannot be confidence=observed", r["reason"])

    def test_bad_source_rejected(self):
        s = {}
        r = artex_lane.record_fact(s, "x", "vibes", "observed")
        self.assertFalse(r["ok"])

    def test_observed_fact_is_verified(self):
        s = {}
        r = artex_lane.record_fact(s, "GET /admin -> 200", "tool_output",
                                   "observed", goal="g1", verified=True)
        self.assertTrue(r["ok"])
        self.assertTrue(r["fact"]["verified"])

    def test_duplicate_is_deduped(self):
        s = {}
        a = artex_lane.record_fact(s, "same", "tool_output", "observed")
        b = artex_lane.record_fact(s, "same", "tool_output", "observed")
        self.assertTrue(a["ok"])
        self.assertTrue(b["duplicate"])
        self.assertEqual(a["id"], b["id"])


class GoalProofTest(unittest.TestCase):
    def setUp(self):
        self.s = {}
        artex_lane.add_goal(self.s, "g1")
        artex_lane.add_goal(self.s, "g2")

    def test_unknown_goal(self):
        self.assertFalse(artex_lane.prove_goal(self.s, "nope")["ok"])

    def test_inference_does_not_prove(self):
        artex_lane.record_fact(self.s, "maybe vulnerable", "inference",
                               "inferred", goal="g2")
        self.assertFalse(artex_lane.prove_goal(self.s, "g2")["ok"])

    def test_verified_fact_proves(self):
        artex_lane.record_fact(self.s, "idor confirmed", "tool_output",
                               "observed", goal="g1", verified=True)
        self.assertTrue(artex_lane.prove_goal(self.s, "g1")["ok"])
        self.assertEqual(artex_lane.goal_status(self.s)["met"], 1)

    def test_unverified_observed_does_not_prove(self):
        artex_lane.record_fact(self.s, "saw it once", "tool_output",
                               "observed", goal="g1")
        self.assertFalse(artex_lane.prove_goal(self.s, "g1")["ok"])


class CapabilityTest(unittest.TestCase):
    def test_bare_intent_blocked_in_strict(self):
        s = {}
        r = artex_lane.check_intent(s, "i1", strict=True)
        self.assertFalse(r["allowed"])
        self.assertIn("shadow capability ledger", r["reason"])

    def test_bare_intent_warned_when_not_strict(self):
        s = {}
        r = artex_lane.check_intent(s, "i1", strict=False)
        self.assertTrue(r["allowed"])
        self.assertIn("warning", r)

    def test_declared_intent_allowed(self):
        s = {}
        artex_lane.declare_capability(s, "i1", "admin access",
                                      evidence="200 on /admin", verified=True)
        self.assertTrue(artex_lane.check_intent(s, "i1", strict=True)["allowed"])

    def test_bad_confidence_rejected(self):
        s = {}
        r = artex_lane.declare_capability(s, "i2", "x", confidence="maybe")
        self.assertFalse(r["ok"])


class FrontierTest(unittest.TestCase):
    def test_uncovered_cells_only(self):
        f = artex_lane.frontier(["https://a.test"], ["https://a.test GET"])
        self.assertEqual(f["total"], 4)
        self.assertNotIn("GET", [c["method"] for c in f["cells"]])

    def test_all_covered(self):
        f = artex_lane.frontier(["https://a.test"],
                                ["https://a.test GET", "https://a.test POST",
                                 "https://a.test PUT", "https://a.test PATCH",
                                 "https://a.test DELETE"])
        self.assertEqual(f["total"], 0)

    def test_multiple_assets(self):
        f = artex_lane.frontier(["https://a.test", "https://b.test"], [])
        self.assertEqual(f["total"], 10)


class BudgetTest(unittest.TestCase):
    def test_token_budget_stops(self):
        r = artex_lane.budget_check({}, "lane", 100, 50)
        self.assertTrue(r["stop"])
        self.assertIn("stop and write back", r["reason"])

    def test_under_budget_continues(self):
        r = artex_lane.budget_check({}, "lane", 10, 100)
        self.assertFalse(r["stop"])

    def test_turn_budget_stops(self):
        r = artex_lane.budget_check({}, "lane", 0, 0, turns_used=5, max_turns=5)
        self.assertTrue(r["stop"])


class McpWiringTest(unittest.TestCase):
    def test_tools_registered(self):
        import subprocess
        msg = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
        out = subprocess.run(
            [sys.executable, str(REPO / "machine" / "mcp_server.py")],
            input=msg, capture_output=True, text=True, timeout=60,
        ).stdout
        import json
        tools = [t["name"] for t in json.loads(out)["result"]["tools"]]
        for name in ("artex_lane_fact", "artex_lane_goal", "artex_lane_status",
                     "artex_lane_capability", "artex_lane_check_intent",
                     "artex_lane_frontier", "artex_lane_budget",
                     "artex_exec_run", "artex_apk_surface",
                     "artex_evidence_zip"):
            self.assertIn(name, tools)


class ExecTest(unittest.TestCase):
    def test_run_returns_status(self):
        import artex_exec
        r = artex_exec.run([sys.executable, "-c", "import sys; sys.exit(3)"])
        self.assertEqual(r["returncode"], 3)
        self.assertFalse(r["timed_out"])

    def test_timeout_is_not_clean(self):
        import artex_exec
        r = artex_exec.run([sys.executable, "-c", "import time; time.sleep(30)"],
                           timeout=1, grace=1)
        self.assertTrue(r["timed_out"])
        self.assertEqual(r["returncode"], artex_exec.TIMEOUT_EXIT)

    def test_missing_command_fails(self):
        import artex_exec
        r = artex_exec.run(["/nonexistent/cmd_xyz"])
        self.assertFalse(r["ok"])
        self.assertIn("not found", r["reason"])


class ApkSurfaceTest(unittest.TestCase):
    def test_string_pool_roundtrip(self):
        import artex_apk
        known = ["com.example.app", "android.permission.INTERNET"]
        blob = artex_apk._build_axml_fixture(known)
        self.assertEqual(artex_apk._read_string_pool(blob), known)

    def test_surface_refuses_non_apk(self):
        import artex_apk
        import tempfile
        import os
        fd, p = tempfile.mkstemp(suffix=".apk")
        os.write(fd, b"not a zip"); os.close(fd)
        try:
            r = artex_apk.surface(p)
            self.assertFalse(r["ok"])
        finally:
            os.unlink(p)


class EvidenceZipTest(unittest.TestCase):
    def test_valid_zip_ok(self):
        import artex_lane
        import tempfile
        import os
        import zipfile
        fd, p = tempfile.mkstemp(suffix=".zip")
        os.close(fd)
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("a.txt", "hello")
        try:
            r = artex_lane.verify_evidence_zip(p)
            self.assertTrue(r["ok"])
            self.assertEqual(r["entries"], 1)
        finally:
            os.unlink(p)

    def test_sha_mismatch_fails(self):
        import artex_lane
        import tempfile
        import os
        import zipfile
        fd, p = tempfile.mkstemp(suffix=".zip")
        os.close(fd)
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("a.txt", "hello")
        try:
            r = artex_lane.verify_evidence_zip(p, expected_sha256="0" * 64)
            self.assertFalse(r["ok"])
        finally:
            os.unlink(p)


if __name__ == "__main__":
    unittest.main()
