import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import loop_readiness as lr
import mcp_server

GOOD_RUNS = [{"verifier_correct": True, "age_days": i % 10}
             for i in range(24)]
BUNDLE = {
    "lane": "web2-authz",
    "requested_level": "L3",
    "runs": GOOD_RUNS,
    "kill_switch": True,
    "state_age_days": 2,
    "files_present": ["AGENTS.md", "QUALITY.md"],
    "state_items": [
        {"id": "a", "age_days": 1},
        {"id": "b", "age_days": 3, "resolved": True},
        {"id": "c", "age_days": 45},
        {"id": "ghost", "age_days": 1},
    ],
    "live_ids": ["a", "b", "c"],
    "run_log": [{"seq": 1}, {"seq": 2}, {"seq": 3}],
    "items": [{"id": "x", "attempts": 1},
              {"id": "y", "attempts": 3}],
    "daily_cap": 1000, "spent_today": 850,
    "prose_rules": {"submit": "owner", "cap": 1000},
    "policy": {"submit": "owner", "cap": 500},
}


class LoopReadinessTests(unittest.TestCase):
    def test_earned_l3_and_unproven_stays_l1(self):
        out = lr.level_gate(BUNDLE)
        self.assertEqual(out["earned_level"], "L3")
        self.assertEqual(out["granted_level"], "L3")
        bare = lr.level_gate({"requested_level": "L3"})
        self.assertEqual(bare["granted_level"], "L1")
        self.assertEqual(bare["proof"], "NOT RUN")
        no_kill = copy.deepcopy(BUNDLE)
        no_kill["kill_switch"] = False
        self.assertEqual(lr.level_gate(no_kill)["earned_level"],
                         "L2")

    def test_audit_weights_runs_over_files_and_rot_caps(self):
        out = lr.audit_score(BUNDLE)
        self.assertGreater(out["points"]["runs"],
                           out["points"]["files"])
        files_only = lr.audit_score(
            {"files_present": ["a", "b", "c", "d", "e"]})
        self.assertLessEqual(files_only["score"], 10.0)
        rot = copy.deepcopy(BUNDLE)
        rot["state_age_days"] = 45
        self.assertTrue(lr.audit_score(rot)["state_rot"])
        self.assertLessEqual(lr.audit_score(rot)["score"], 40.0)

    def test_state_rot_and_attempt_cap(self):
        out = lr.state_rot(BUNDLE)
        self.assertEqual(out["keep"], ["a"])
        self.assertEqual(out["prune"], ["b"])
        self.assertEqual(out["stale"], ["c"])
        self.assertEqual(out["unknown_ids"], ["ghost"])
        self.assertTrue(out["run_log_append_only"])
        ledger = lr.attempt_ledger(BUNDLE)
        self.assertEqual([e["id"] for e in ledger["escalate"]],
                         ["y"])
        self.assertFalse(ledger["escalate"][0]["retry_allowed"])

    def test_budget_modes_and_no_self_raise(self):
        self.assertEqual(lr.budget_guard(BUNDLE)["mode"],
                         "report-only")
        over = {**BUNDLE, "spent_today": 1000}
        self.assertEqual(lr.budget_guard(over)["mode"], "stopped")
        killed = {**BUNDLE, "spent_today": 0,
                  "kill_switch_on": True}
        self.assertEqual(lr.budget_guard(killed)["stop"],
                         "kill-switch")
        raise_req = {**BUNDLE, "cap_raise": {"to": 2000}}
        self.assertIn("cannot-self-raise",
                      lr.budget_guard(raise_req)["cap_raise"])
        self.assertEqual(lr.budget_guard({})["mode"],
                         "report-only")

    def test_gate_sync_reports_only(self):
        out = lr.gate_sync(BUNDLE)
        self.assertEqual(out["verdict"], "diverged")
        self.assertEqual(out["divergences"][0]["key"], "cap")
        same = lr.gate_sync({"prose_rules": {"a": 1},
                             "policy": {"a": 1}})
        self.assertEqual(same["verdict"], "in-sync")

    def test_auto_and_mcp_count(self):
        out = lr.auto_pipeline(BUNDLE)
        self.assertEqual(out["verdict"], "pipelined")
        self.assertEqual(out["findings"], 0)
        self.assertEqual(len(mcp_server.TOOLS), 339)


if __name__ == "__main__":
    unittest.main()
