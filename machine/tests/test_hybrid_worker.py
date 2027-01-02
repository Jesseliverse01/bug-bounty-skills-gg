import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hybrid_worker as hw
import mcp_server

GOOD_RUNS = [{"verifier_correct": True, "age_days": i % 10}
             for i in range(24)]


def _round(attack_marker="POC-CONFIRMED", attack_exit=0,
           control_marker="INERT", control_exit=1):
    digest = hashlib.sha256(b"out").hexdigest()
    return {"severity": "High", "script_hash": "abc",
            "attack": {"script_hash": "abc", "runner": "harness",
                       "marker": attack_marker,
                       "exit_code": attack_exit,
                       "output_hash": digest},
            "control": {"script_hash": "abc",
                        "runner": "harness",
                        "marker": control_marker,
                        "exit_code": control_exit,
                        "legitimate_request": True,
                        "output_hash": digest}}


def bundle(level="L3", **over):
    data = {
        "lane": "web2-authz",
        "scope_hosts": ["app.example.test"],
        "requested_level": level,
        "runs": GOOD_RUNS,
        "kill_switch": True,
        "state_age_days": 2,
        "candidate": {"title": "idor invoice tenant",
                      "bug_class": "idor"},
        "corpus": [{"title": "xss reflected search",
                    "bug_class": "xss"}],
        "proof": {"severity": "High",
                  "rounds": [_round(), _round()]},
        "finding": {"severity": "High",
                    "impact": "cross-tenant invoice read",
                    "repro_steps": ["login A", "fetch B invoice"],
                    "affected": "GET /invoices/{id}"},
        "stage_results": {s: {"status": "done",
                              "detail": f"{s} recorded",
                              "usage": {"tokens": 1000,
                                        "cost": 0.01,
                                        "seconds": 5}}
                          for s in hw.STAGES},
    }
    data.update(over)
    return data


class HybridWorkerTests(unittest.TestCase):
    def test_empty_scope_refuses_and_submit_rejected(self):
        out = hw.plan({"requested_level": "L3"})
        self.assertEqual(out["verdict"], "refused")
        self.assertEqual(out["mode"], "stopped")
        bad = bundle(stage_results={"submit": {"status": "done"}})
        self.assertEqual(hw.plan(bad)["verdict"], "rejected")
        secret = bundle(candidate={"title": "api_key=abc123"})
        self.assertEqual(hw.plan(secret)["verdict"], "rejected")
        cap = bundle(caps={"max_steps": 0})
        self.assertEqual(hw.plan(cap)["verdict"], "rejected")

    def test_l3_loop_runs_all_nine_stages_to_draft(self):
        out = hw.run(bundle())
        self.assertEqual(out["verdict"], "draft-ready")
        self.assertEqual(out["completed"], list(hw.STAGES))
        self.assertTrue(out["draft_ready"])
        self.assertEqual(out["proof"], "dual-run-twice")
        self.assertEqual(out["pipeline"]["not_run"], 0)
        self.assertEqual(out["submit"], "owner-decision-only")
        self.assertEqual(len(out["entries"]), 9)
        self.assertTrue(hw.status(out["state"])["chain_ok"])
        tiers = {e["stage"]: e["tier"] for e in out["entries"]}
        self.assertEqual(tiers["hunt"], "cheap")
        self.assertEqual(tiers["evidence"], "strong")
        self.assertEqual(tiers["peer-review"], "strong")

    def test_l1_report_only_never_executes(self):
        out = hw.run(bundle(runs=[], requested_level="L3"))
        self.assertEqual(out["verdict"], "report-only")
        self.assertEqual(out["granted_level"], "L1")
        self.assertEqual(out["completed"], [])
        self.assertTrue(all(e["decision"] == "report-only"
                            for e in out["entries"]))

    def test_l2_stops_before_draft_then_resumes(self):
        data = bundle(level="L2")
        out = hw.run(data)
        self.assertEqual(out["verdict"], "awaiting-owner")
        self.assertNotIn("draft", out["completed"])
        resumed = hw.run({**data, "state": out["state"],
                          "owner_approved_draft": True})
        self.assertEqual(resumed["verdict"], "draft-ready")
        self.assertEqual(resumed["completed"], list(hw.STAGES))

    def test_dupe_gate_hard_stops(self):
        dupe = bundle(corpus=[{"title": "idor invoice tenant",
                               "bug_class": "idor"}])
        out = hw.run(dupe)
        self.assertEqual(out["verdict"], "gate-stopped")
        self.assertEqual(out["completed"], [])
        empty = hw.run(bundle(corpus=[]))
        self.assertEqual(empty["verdict"], "gate-stopped")
        self.assertIn("incomplete", empty["stop_reason"])
        none = hw.run(bundle(candidate=None))
        self.assertEqual(none["verdict"], "gate-stopped")

    def test_proof_gate_needs_both_rounds(self):
        one = bundle(proof={"severity": "High",
                            "rounds": [_round()]})
        out = hw.run(one)
        self.assertEqual(out["verdict"], "gate-stopped")
        self.assertIn("evidence", out["stop_reason"])
        bad_control = bundle(proof={
            "severity": "High",
            "rounds": [_round(), _round(
                control_marker="POC-CONFIRMED",
                control_exit=0)]})
        out = hw.run(bad_control)
        self.assertEqual(out["verdict"], "gate-stopped")
        self.assertFalse(out["draft_ready"])

    def test_severity_gate_flags_never_overwrites(self):
        gate = hw.severity_gate({"severity": "Critical"})
        self.assertEqual(gate["verdict"], "flagged")
        self.assertEqual(gate["claimed_severity"], "Critical")
        self.assertEqual(gate["severity"], "Critical")
        self.assertTrue(gate["severity_preserved"])
        thin = bundle(finding={"severity": "High",
                               "impact": "x"})
        out = hw.run(thin)
        self.assertEqual(out["verdict"], "gate-stopped")
        self.assertIn("preserved verbatim", out["stop_reason"])
        self.assertEqual(
            out["state"]["severity_gate"]["severity"], "High")

    def test_budget_caps_stop_and_report(self):
        steps = hw.run(bundle(caps={"max_steps": 3}))
        self.assertEqual(steps["verdict"], "stopped")
        self.assertIn("max steps", steps["stop_reason"])
        tokens = hw.run(bundle(caps={"max_tokens": 2500}))
        self.assertIn("token cap", tokens["stop_reason"])
        cost = hw.run(bundle(caps={"max_cost": 0.025}))
        self.assertIn("cost cap", cost["stop_reason"])
        wall = hw.run(bundle(caps={"max_wall_seconds": 12}))
        self.assertIn("wall time", wall["stop_reason"])
        self.assertEqual(wall["budget_state"], "spent")

    def test_owner_stops_and_blocked_and_not_run(self):
        for blocker in ("captcha", "phone", "kyc", "payment"):
            results = {s: {"status": "done"} for s in hw.STAGES}
            results["hunt"] = {"status": "done",
                               "owner_stop": blocker}
            out = hw.run(bundle(stage_results=results))
            self.assertEqual(out["verdict"], "awaiting-owner")
            self.assertIn(blocker, out["stop_reason"])
        results = {s: {"status": "done"} for s in hw.STAGES}
        results["hunt"] = {"status": "blocked",
                           "detail": "surface dead"}
        out = hw.run(bundle(stage_results=results))
        self.assertEqual(out["verdict"], "gate-stopped")
        missing = hw.run(bundle(stage_results={}))
        self.assertEqual(missing["verdict"], "incomplete")
        self.assertIn("NOT RUN", missing["stop_reason"])

    def test_executor_and_resume_and_tamper_refusal(self):
        seen = []

        def executor(stage, state):
            seen.append(stage)
            return {"status": "done", "detail": "fixture",
                    "usage": {"tokens": 10}}

        out = hw.run(bundle(stage_results={}),
                     executor=executor)
        self.assertEqual(out["verdict"], "draft-ready")
        self.assertEqual(seen, list(hw.STAGES))
        partial = hw.run(bundle(caps={"max_steps": 2}))
        resumed = hw.run({**bundle(), "state": partial["state"]})
        self.assertEqual(resumed["verdict"], "draft-ready")
        tampered = copy.deepcopy(partial["state"])
        tampered["entries"][0]["detail"] = "rewritten"
        refused = hw.run({**bundle(), "state": tampered})
        self.assertEqual(refused["verdict"], "rejected")

    def test_kill_switch_and_tier_env_names_only(self):
        out = hw.run(bundle(kill_switch_on=True))
        self.assertEqual(out["verdict"], "stopped")
        self.assertIn("kill switch", out["stop_reason"])
        with mock.patch.dict(os.environ,
                             {"VULNEXGG_MODEL_CHEAP": "x"}):
            tier = hw.tier_for("hunt")
        self.assertEqual(tier["env_name"],
                         "VULNEXGG_MODEL_CHEAP")
        self.assertTrue(tier["configured"])
        self.assertNotIn("x", json.dumps(tier))

    def test_state_file_roundtrip_and_cli_and_auto(self):
        out = hw.run(bundle(caps={"max_steps": 2}))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            saved = hw.save_state(out["state"], path)
            self.assertTrue(saved["ok"])
            loaded = hw.load_state(path)
            self.assertEqual(hw.status(loaded)["steps"],
                             out["steps"])
            bundle_path = Path(tmp) / "bundle.json"
            bundle_path.write_text(json.dumps(bundle()))
            self.assertEqual(
                hw.main(["plan", "--bundle", str(bundle_path)]),
                0)
            self.assertEqual(
                hw.main(["run", "--bundle", str(bundle_path),
                         "--state-out", str(path)]), 0)
            self.assertEqual(
                hw.main(["status", "--bundle",
                         str(bundle_path)]), 0)
        auto = hw.auto_pipeline(bundle())
        self.assertEqual(auto["verdict"], "pipelined")
        self.assertEqual(auto["run"]["verdict"], "draft-ready")
        refused = hw.auto_pipeline({})
        self.assertEqual(refused["verdict"], "refused")

    def test_mcp_tools_registered_no_submit(self):
        for name in ("hybrid_plan", "hybrid_run",
                     "hybrid_status", "hybrid_auto"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertNotIn("hybrid_submit", mcp_server.TOOLS)
        result = mcp_server.TOOLS["hybrid_plan"][0](
            {"bundle": bundle()})
        self.assertEqual(result["verdict"], "planned")


if __name__ == "__main__":
    unittest.main()
