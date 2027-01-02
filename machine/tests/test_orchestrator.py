import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_server
import orchestrator as orch

BUNDLE = {
    "engagement_id": "eng-orch",
    "scope_hosts": ["*.example.com"],
    "assets": [
        {"id": "api", "host": "api.example.com", "kind": "api"},
        {"id": "vault", "host": "app.example.com", "kind": "vault"},
    ],
    "intents": [
        {"id": "authz", "asset": "api", "lane": "idor",
         "home": "authz", "severity": "High",
         "value_at_risk": "high", "confidence": 0.9},
        {"id": "vault-math", "asset": "vault", "lane": "formal",
         "home": "accounting", "severity": "Critical",
         "value_at_risk": "critical", "confidence": 0.8,
         "chain_potential": 0.7},
        {"id": "race", "asset": "api", "lane": "race",
         "home": "race", "value_at_risk": "high",
         "mutating": True, "depends_on": ["authz"]},
    ],
    "budget": {"max_claims": 3, "max_attempts": 2,
               "spend_limit_usd": 10, "time_limit_s": 600},
    "workers": [
        {"id": "w-web", "lanes": ["idor", "race"], "capacity": 1},
        {"id": "w-formal", "lanes": ["formal"], "capacity": 1},
    ],
    "policy": {"lease_s": 300, "max_rounds": 10},
}

HASH = "a" * 64


def planned():
    out = orch.plan(copy.deepcopy(BUNDLE), now=100)
    assert out["verdict"] == "planned", out
    return out["orch"]


class OrchestratorTests(unittest.TestCase):
    def test_plan_fail_closed(self):
        self.assertEqual(orch.plan({}, now=100)["verdict"], "rejected")
        bad = copy.deepcopy(BUNDLE)
        bad["workers"] = [{"id": "w"}, {"id": "w"}]
        self.assertIn("unique", orch.plan(bad, now=100)["reason"])
        bad = copy.deepcopy(BUNDLE)
        bad["stages"] = {"submit": {}}
        self.assertIn("submit", orch.plan(bad, now=100)["reason"])

    def test_tick_assigns_by_lane_capacity_load(self):
        out = orch.tick({"orch": planned()}, now=100)
        self.assertEqual(out["verdict"], "dispatched")
        got = {a["id"]: a["worker"] for a in out["assignments"]}
        self.assertEqual(got, {"authz": "w-web",
                               "vault-math": "w-formal"})
        self.assertTrue(all(a["heartbeat_due_at"] > 100
                            for a in out["assignments"]))
        again = orch.tick({"orch": out["orch"]}, now=110)
        self.assertEqual(again["verdict"], "waiting")
        self.assertEqual(again["assignments"], [])

    def test_lease_expiry_reclaim_and_reassign(self):
        out = orch.tick({"orch": planned()}, now=100)
        later = orch.tick({"orch": out["orch"]}, now=401)
        self.assertEqual(sorted(later["reclaimed"]),
                         ["authz", "vault-math"])
        self.assertEqual(later["verdict"], "dispatched")
        self.assertEqual(len(later["assignments"]), 2)

    def test_ingest_lead_proof_queue_and_proven(self):
        out = orch.tick({"orch": planned()}, now=100)
        row = next(a for a in out["assignments"]
                   if a["id"] == "vault-math")
        ing = orch.ingest({"orch": out["orch"], "outcomes": [{
            "intent": "vault-math", "worker": row["worker"],
            "token": row["token"], "outcome": "lead",
            "severity": "Critical", "evidence_hash": HASH,
            "spend_usd": 1.5, "elapsed_s": 60}]}, now=160)
        self.assertEqual(ing["verdict"], "ingested")
        self.assertEqual(ing["proof_queued"], ["lead-1"])
        entry = ing["orch"]["proof_queue"][0]
        self.assertEqual(entry["claimed_severity"], "Critical")
        self.assertEqual(entry["gates"]["dual-run"], "NOT RUN")
        dual = {"script_hash": HASH,
                "attack": {"script_hash": HASH, "runner": "harness",
                           "marker": "POC-CONFIRMED", "exit_code": 0,
                           "output_hash": HASH},
                "control": {"script_hash": HASH, "runner": "harness",
                            "marker": "NO", "exit_code": 1,
                            "legitimate_request": True,
                            "output_hash": HASH}}
        replay = {"steps": ["call withdraw twice"],
                  "result": "confirmed", "fresh_context": True,
                  "tester_memory": False, "input": "written-steps",
                  "evidence_hash": HASH}
        graded = orch.proof_ingest(
            {"orch": ing["orch"], "lead_id": "lead-1",
             "dual": dual, "replay": replay}, now=200)
        self.assertEqual(graded["verdict"], "proven")
        self.assertEqual(graded["proven_leads"], 1)
        self.assertEqual(graded["lead"]["claimed_severity"],
                         "Critical")
        self.assertEqual(graded["findings"], 0)

    def test_proof_refuted_and_unknown_lead(self):
        out = orch.tick({"orch": planned()}, now=100)
        row = out["assignments"][0]
        ing = orch.ingest({"orch": out["orch"], "outcomes": [{
            "intent": row["id"], "worker": row["worker"],
            "token": row["token"], "outcome": "lead"}]}, now=160)
        bad = orch.proof_ingest({"orch": ing["orch"],
                                 "lead_id": "lead-99"}, now=170)
        self.assertEqual(bad["verdict"], "rejected")
        graded = orch.proof_ingest(
            {"orch": ing["orch"], "lead_id": "lead-1",
             "replay": {"steps": ["x"], "result": "not-reproduced",
                        "fresh_context": True,
                        "tester_memory": False,
                        "input": "written-steps",
                        "evidence_hash": HASH}}, now=180)
        self.assertEqual(graded["verdict"], "refuted")

    def test_budget_stop_and_status_pipeline(self):
        bundle = copy.deepcopy(BUNDLE)
        bundle["policy"]["spend_limit_usd"] = 1
        state = orch.plan(bundle, now=100)["orch"]
        out = orch.tick({"orch": state}, now=100)
        row = out["assignments"][0]
        ing = orch.ingest({"orch": out["orch"], "outcomes": [{
            "intent": row["id"], "worker": row["worker"],
            "token": row["token"], "outcome": "no-lead",
            "spend_usd": 2}]}, now=160)
        self.assertEqual(ing["stopped"], "spend budget exhausted")
        stopped = orch.tick({"orch": ing["orch"]}, now=170)
        self.assertEqual(stopped["verdict"], "stopped")
        mapped = orch.status({"orch": ing["orch"]}, now=170)
        self.assertEqual(mapped["budget"]["spend_remaining_usd"], 0)
        stages = {s["stage"]: s["status"]
                  for s in mapped["pipeline"]["stages"]}
        self.assertEqual(stages["hunt"], "done")
        self.assertEqual(stages["draft"], "NOT RUN")
        self.assertNotIn("submit", stages)

    def test_run_replay_until_blocked_only(self):
        bundle = copy.deepcopy(BUNDLE)
        bundle["script"] = {
            "authz": {"outcome": "lead", "severity": "High",
                      "evidence_hash": HASH},
            "vault-math": {"outcome": "no-lead"},
        }
        out = orch.run(bundle, now=100)
        self.assertEqual(out["verdict"], "stopped")
        self.assertEqual(out["reason"], "frontier blocked only")
        self.assertEqual(len(out["proof_queue"]), 1)
        self.assertEqual(out["coverage"]["coverage"], "2/3")
        self.assertEqual(out["findings"], 0)

    def test_checkpoint_and_auto_and_mcp_count(self):
        out = orch.auto_pipeline(copy.deepcopy(BUNDLE), now=100)
        self.assertEqual(out["verdict"], "dispatched")
        cp = orch.checkpoint({"orch": out["orch"]}, now=110)
        self.assertEqual(cp["verdict"], "resume")
        self.assertEqual(len(cp["checkpoint_hash"]), 64)
        self.assertEqual(len(mcp_server.TOOLS), 346)
        self.assertNotIn("orch_submit", mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
