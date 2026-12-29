"""Independent reproduction gate and source-bound resume."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import checkpoint as checkpoint_mod  # noqa: E402
import hunt  # noqa: E402
import mcp_server  # noqa: E402
import repro_gate  # noqa: E402

GOOD = {"finder": "agent-a", "reproducer": "agent-b",
        "fresh_context": True,
        "attack_run": {"exit_code": 0, "effect_observed": True,
                       "output_sha256": "a" * 64},
        "control_run": {"exit_code": 0, "effect_observed": False,
                        "output_sha256": "b" * 64},
        "poc_sha256": "c" * 64}


class EvaluateTest(unittest.TestCase):
    def test_confirmed(self):
        result = repro_gate.evaluate(GOOD)
        self.assertEqual(result["verdict"], "confirmed")
        self.assertEqual(result["denominator"]["checks_not_run"], 0)

    def test_self_rerun_refused(self):
        result = repro_gate.evaluate(dict(GOOD, reproducer="Agent-A"))
        self.assertEqual(result["verdict"], "not-confirmed")
        self.assertIn("independent-reproducer", result["failed"])

    def test_anchored_reproducer_refused(self):
        result = repro_gate.evaluate(dict(GOOD, fresh_context=False))
        self.assertEqual(result["verdict"], "not-confirmed")
        self.assertIn("fresh-context", result["failed"])

    def test_missing_evidence_incomplete(self):
        result = repro_gate.evaluate({"finder": "agent-a"})
        self.assertEqual(result["verdict"], "incomplete")
        self.assertGreater(result["denominator"]["checks_not_run"], 0)

    def test_control_showing_effect_refused(self):
        bad = json.loads(json.dumps(GOOD))
        bad["control_run"]["effect_observed"] = True
        result = repro_gate.evaluate(bad)
        self.assertEqual(result["verdict"], "not-confirmed")
        self.assertIn("control-run", result["failed"])


class DualRunTest(unittest.TestCase):
    def test_harness_dual_run_confirms(self):
        record = {"finder": "agent-a", "reproducer": "agent-b",
                  "fresh_context": True,
                  "command": ["python3", "poc.py"],
                  "negative_control_command":
                      ["python3", "control.py"],
                  "expected": {"exit_code": 0},
                  "files": {"poc.py": "print('EFFECT')\n",
                            "control.py": "print('inert')\n"}}
        result = repro_gate.dual_run(record)
        self.assertEqual(result["verdict"], "confirmed")
        self.assertEqual(result["harness"]["verdict"], "PASS")


class ResumeTest(unittest.TestCase):
    def test_changed_source_invalidates_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "a.sol").write_text("contract A {}")
            record = repro_gate.source_fingerprint(src)
            record["partial"] = True
            ok = repro_gate.resume_verdict(record, src)
            self.assertEqual(ok["verdict"], "resume-ok")
            self.assertEqual(ok["label"], "partial")
            self.assertIn("not evidence", ok["note"])
            (src / "a.sol").write_text("contract A { uint x; }")
            moved = repro_gate.resume_verdict(record, src)
            self.assertEqual(moved["verdict"], "invalid")
            self.assertIn("source changed", moved["reason"])

    def test_unbound_record_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = repro_gate.resume_verdict({"partial": True}, tmp)
            self.assertEqual(result["verdict"], "invalid")

    def test_checkpoint_binds_source_and_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "a.py").write_text("x = 1\n")
            state = {"hunt_id": "h1", "current_phase": "hunt",
                     "status": "active",
                     "phases": {"hunt": {"status": "active",
                                         "artifacts": []}}}
            cp = checkpoint_mod.make_checkpoint(state,
                                                source_path=src)
            self.assertTrue(cp["partial"])
            self.assertIn("source_sha256", cp)
            plan = checkpoint_mod.resume_plan(cp, tmp,
                                              source_path=src)
            self.assertTrue(plan["ok"])
            self.assertEqual(plan["label"], "partial")
            (src / "a.py").write_text("x = 2\n")
            refused = checkpoint_mod.resume_plan(cp, tmp,
                                                 source_path=src)
            self.assertFalse(refused["ok"])
            self.assertIn("source changed", refused["reason"])


class HuntGateTest(unittest.TestCase):
    def _state_at_peer_review(self):
        state = hunt.new_state("example.com",
                               planned_lanes=["idor"])
        hunt.record_dedup(state, "",
                          skip_reason="self-hosted, no corpus")
        state["lane_results"] = {"idor": {"status": "RUN",
                                          "reason": "idor.py ran"}}
        state["current_phase"] = "peer-review"
        return state

    def test_report_blocked_until_repro_confirmed(self):
        state = self._state_at_peer_review()
        with self.assertRaises(hunt.GateRefusal) as ctx:
            hunt.advance(state, to="report")
        self.assertIn("independent reproduction", str(ctx.exception))
        hunt.record_repro(state, GOOD)
        hunt.advance(state, to="report", artifacts=[str(Path(__file__))])
        self.assertEqual(state["current_phase"], "report")

    def test_skip_reason_recorded(self):
        state = self._state_at_peer_review()
        hunt.record_repro(state, skip_reason="vendor confirmed "
                                             "in writing")
        self.assertIsNone(hunt.repro_problem(state))

    def test_mcp_tools_registered_no_submit(self):
        for name in ("repro_evaluate", "repro_dual_run",
                     "source_fingerprint", "resume_verdict"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertNotIn("submit", mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
