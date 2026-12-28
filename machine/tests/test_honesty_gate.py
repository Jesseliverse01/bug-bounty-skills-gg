#!/usr/bin/env python3
"""Tests for the coverage honesty gate.

The gate exists so a report cannot claim coverage without a
denominator. These tests pin the blocking cases: no planned
lanes, an unlabeled lane, a NOT RUN with no reason, and a
report_ready claim the lanes do not support.
Run: python3 -m unittest machine.tests.test_honesty_gate
"""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

MACHINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(MACHINE))

import honesty_gate as gate  # noqa: E402

GOOD = {
    "planned_lanes": ["auth", "idor", "ssrf", "race"],
    "lanes": [
        {"name": "auth", "status": "run",
         "evidence": ["packets/auth.jsonl"]},
        {"name": "idor", "status": "run",
         "reason": "two-account replay done, negative control "
                   "stayed inert"},
        {"name": "ssrf", "status": "partial",
         "reason": "webhook fetch tested, metadata path untested"},
        {"name": "race", "status": "not-run",
         "reason": "no funded test account for coupon redeem"},
    ],
}


class GateTests(unittest.TestCase):
    def test_fully_labeled_manifest_is_ready(self):
        result = gate.check(GOOD)
        self.assertTrue(result["report_ready"])
        self.assertEqual(result["denominator"], 4)
        self.assertEqual(result["coverage"], "3/4")
        self.assertEqual(result["run"], 2)
        self.assertEqual(result["partial"], 1)
        self.assertEqual(result["not_run"], 1)
        self.assertEqual(result["unlabeled"], 0)
        self.assertEqual(result["problems"], [])
        labels = {lane["name"]: lane["label"]
                  for lane in result["lanes"]}
        self.assertEqual(labels["race"], "NOT RUN")
        self.assertEqual(labels["ssrf"], "PARTIAL")

    def test_missing_denominator_blocks(self):
        result = gate.check({"lanes": [
            {"name": "auth", "status": "run",
             "evidence": ["a.jsonl"]}]})
        self.assertFalse(result["report_ready"])
        self.assertEqual(result["denominator"], 0)
        self.assertTrue(any("denominator" in p
                            for p in result["problems"]))

    def test_empty_plan_blocks(self):
        result = gate.check({"planned_lanes": [], "lanes": []})
        self.assertFalse(result["report_ready"])

    def test_unlabeled_planned_lane_blocks(self):
        data = {"planned_lanes": ["auth", "idor"],
                "lanes": [{"name": "auth", "status": "run",
                           "evidence": ["a.jsonl"]}]}
        result = gate.check(data)
        self.assertFalse(result["report_ready"])
        self.assertEqual(result["unlabeled"], 1)
        self.assertTrue(any("idor" in p and "no label" in p
                            for p in result["problems"]))

    def test_not_run_without_reason_blocks(self):
        data = {"planned_lanes": ["idor"],
                "lanes": [{"name": "idor", "status": "not-run"}]}
        result = gate.check(data)
        self.assertFalse(result["report_ready"])
        self.assertTrue(any("NOT RUN with no reason" in p
                            for p in result["problems"]))

    def test_partial_without_reason_blocks(self):
        data = {"planned_lanes": ["ssrf"],
                "lanes": [{"name": "ssrf", "status": "partial"}]}
        self.assertFalse(gate.check(data)["report_ready"])

    def test_run_without_reason_or_evidence_blocks(self):
        data = {"planned_lanes": ["auth"],
                "lanes": [{"name": "auth", "status": "run"}]}
        result = gate.check(data)
        self.assertFalse(result["report_ready"])
        self.assertTrue(any("no reason, note, or evidence" in p
                            for p in result["problems"]))

    def test_pending_is_a_plan_not_a_label(self):
        data = {"planned_lanes": ["auth"],
                "lanes": [{"name": "auth", "status": "pending",
                           "reason": "will do tomorrow"}]}
        result = gate.check(data)
        self.assertFalse(result["report_ready"])
        self.assertEqual(result["unlabeled"], 1)

    def test_unknown_status_blocks(self):
        data = {"planned_lanes": ["auth"],
                "lanes": [{"name": "auth", "status": "vibes",
                           "reason": "felt covered"}]}
        result = gate.check(data)
        self.assertFalse(result["report_ready"])
        self.assertTrue(any("unrecognised status" in p
                            for p in result["problems"]))

    def test_duplicate_plan_and_result_block(self):
        data = {"planned_lanes": ["auth", "Auth"],
                "lanes": [{"name": "auth", "status": "run",
                           "evidence": ["a"]},
                          {"name": "auth", "status": "not-run",
                           "reason": "changed my mind"}]}
        result = gate.check(data)
        self.assertFalse(result["report_ready"])
        self.assertTrue(any("duplicates" in p
                            for p in result["problems"]))
        self.assertTrue(any("more than one result" in p
                            for p in result["problems"]))

    def test_unplanned_result_warns_without_inflating(self):
        data = json.loads(json.dumps(GOOD))
        data["lanes"].append(
            {"name": "graphql", "status": "run",
             "evidence": ["g.jsonl"]})
        result = gate.check(data)
        self.assertTrue(result["report_ready"])
        self.assertEqual(result["coverage"], "3/4")
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn("graphql", result["warnings"][0])

    def test_false_report_ready_claim_blocks(self):
        data = {"planned_lanes": ["auth"], "report_ready": True,
                "lanes": []}
        result = gate.check(data)
        self.assertFalse(result["report_ready"])
        self.assertTrue(any("claims report_ready" in p
                            for p in result["problems"]))

    def test_name_matching_ignores_case_and_dashes(self):
        data = {"planned_lanes": ["Auth Bypass", "object-idor"],
                "lanes": [
                    {"name": "auth_bypass", "status": "covered",
                     "note": "replay done"},
                    {"name": "Object IDOR", "status": "uncovered",
                     "note": "no second account"}]}
        result = gate.check(data)
        self.assertTrue(result["report_ready"], result["problems"])
        self.assertEqual(result["coverage"], "1/2")

    def test_hunt_state_coverage_ledger_shape(self):
        # hunt.py state: coverage ledger with area/status/note, and
        # the plan supplied by the caller, since hunt.py itself
        # records no planned-lane list.
        state = {
            "tool": "hunt.py", "target": "app.example.test",
            "coverage": [
                {"area": "invoice API", "status": "covered",
                 "note": "idor replay done", "phase": "hunt"},
                {"area": "webhook fetch", "status": "uncovered",
                 "note": "needs a public callback host",
                 "phase": "hunt"},
                {"area": "coupon redeem", "status": "partial",
                 "note": "single-thread only", "phase": "hunt"},
            ],
        }
        result = gate.check(
            state,
            planned_override=["invoice API", "webhook fetch",
                              "coupon redeem"])
        self.assertTrue(result["report_ready"], result["problems"])
        self.assertEqual(result["coverage"], "2/3")

    def test_hunt_state_without_plan_blocks(self):
        state = {"tool": "hunt.py", "coverage": [
            {"area": "invoice API", "status": "covered",
             "note": "done"}]}
        result = gate.check(state)
        self.assertFalse(result["report_ready"])
        self.assertTrue(any("denominator" in p
                            for p in result["problems"]))

    def test_plan_under_nested_plan_key_and_dict_lanes(self):
        data = {"plan": {"lanes": ["auth", "idor"]},
                "lanes": {"auth": {"status": "done",
                                   "evidence": "a.jsonl"},
                          "idor": "skipped"}}
        result = gate.check(data)
        # idor skipped with no reason still blocks.
        self.assertFalse(result["report_ready"])
        self.assertEqual(result["denominator"], 2)
        self.assertEqual(result["not_run"], 1)

    def test_input_is_not_mutated(self):
        data = json.loads(json.dumps(GOOD))
        before = json.dumps(data, sort_keys=True)
        gate.check(data)
        self.assertEqual(json.dumps(data, sort_keys=True), before)

    def test_render_shows_not_run_label_and_denominator(self):
        text = gate.render(gate.check(GOOD))
        self.assertIn("REPORT READY", text)
        self.assertIn("coverage 3/4", text)
        self.assertIn("NOT RUN: race", text)
        blocked = gate.render(gate.check({"planned_lanes": ["x"],
                                          "lanes": []}))
        self.assertIn("NOT REPORT READY", blocked)
        self.assertIn("BLOCKED:", blocked)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = gate.main(argv)
        return code, out.getvalue(), err.getvalue()

    def write(self, name, payload):
        path = self.dir / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_check_ready_exits_0(self):
        path = self.write("manifest.json", GOOD)
        code, out, _ = self.run_cli(["check", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("REPORT READY", out)

    def test_check_blocked_exits_1(self):
        path = self.write("manifest.json",
                          {"planned_lanes": ["auth"], "lanes": []})
        code, out, _ = self.run_cli(["check", str(path), "--json"])
        self.assertEqual(code, 1)
        result = json.loads(out)
        self.assertFalse(result["report_ready"])
        self.assertEqual(result["denominator"], 1)

    def test_check_with_planned_flag(self):
        path = self.write("state.json", {"coverage": [
            {"area": "auth", "status": "covered", "note": "done"},
            {"area": "idor", "status": "uncovered",
             "note": "no second account"}]})
        code, out, _ = self.run_cli(
            ["check", str(path), "--planned", "auth,idor"])
        self.assertEqual(code, 0)
        self.assertIn("coverage 1/2", out)

    def test_check_with_planned_file(self):
        path = self.write("state.json", {"coverage": [
            {"area": "auth", "status": "covered", "note": "done"}]})
        lanes = self.dir / "lanes.txt"
        lanes.write_text("# planned\nauth\nidor\n", encoding="utf-8")
        code, out, _ = self.run_cli(
            ["check", str(path), "--planned-file", str(lanes)])
        self.assertEqual(code, 1)
        self.assertIn("idor", out)

    def test_bad_input_exits_2(self):
        code, _out, err = self.run_cli(
            ["check", str(self.dir / "missing.json")])
        self.assertEqual(code, 2)
        self.assertIn("bad input", err)

    def test_template_passes_its_own_gate(self):
        code, out, _ = self.run_cli(["template"])
        self.assertEqual(code, 0)
        result = gate.check(json.loads(out))
        self.assertTrue(result["report_ready"], result["problems"])


if __name__ == "__main__":
    unittest.main()
