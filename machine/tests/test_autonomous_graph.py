import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import autonomous_graph as ag
import mcp_server

BUNDLE = {
    "engagement_id": "eng-1",
    "scope_hosts": ["*.example.com"],
    "assets": [
        {"id": "api", "host": "api.example.com", "kind": "api"},
        {"id": "vault", "host": "app.example.com", "kind": "vault",
         "parent": "api"},
        {"id": "evil", "host": "evil.test", "kind": "api"},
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
}


class AutonomousGraphTests(unittest.TestCase):
    def built(self):
        out = ag.build_graph(copy.deepcopy(BUNDLE), now=100)
        self.assertEqual(out["verdict"], "built")
        return out

    def test_scope_fail_closed_and_dual_graph(self):
        self.assertEqual(ag.build_graph({})["verdict"], "rejected")
        out = self.built()
        self.assertEqual(len(out["asset_graph"]["nodes"]), 2)
        self.assertEqual(out["rejected"][0]["id"], "evil")
        rels = {e["rel"] for e in out["exploration_graph"]["edges"]}
        self.assertEqual(rels, {"targets", "unlocks"})
        bad = copy.deepcopy(BUNDLE)
        bad["intents"][0]["depends_on"] = ["race"]
        self.assertIn("cycle", ag.build_graph(bad)["reason"])

    def test_frontier_blocks_dependency_and_approval(self):
        out = ag.frontier({"state": self.built()["state"]}, now=100)
        self.assertEqual([r["id"] for r in out["frontier"]],
                         ["vault-math", "authz"])
        self.assertEqual(out["blocked"][0]["id"], "race")
        self.assertEqual(out["frontier"][0]["claimed_severity"],
                         "Critical")
        self.assertEqual(out["frontier"][0]["proof"], "NOT RUN")

    def test_claim_lease_heartbeat_expiry_and_asset_conflict(self):
        state = self.built()["state"]
        got = ag.claim({"state": state, "worker": {"id": "w1"},
                        "limit": 3, "lease_s": 60}, now=100)
        self.assertEqual([c["id"] for c in got["claimed"]],
                         ["vault-math", "authz"])
        again = ag.claim({"state": got["state"],
                          "worker": {"id": "w2"}}, now=110)
        self.assertEqual(again["verdict"], "empty")
        first = got["claimed"][0]
        beat = ag.heartbeat({"state": got["state"],
                             "intent": first["id"], "worker": "w1",
                             "token": first["token"],
                             "lease_s": 60}, now=150)
        self.assertEqual(beat["verdict"], "renewed")
        ranked = ag.frontier({"state": beat["state"]}, now=161)
        self.assertEqual(ranked["reclaimed"], ["authz"])

    def test_complete_lead_expands_frontier_coverage_checkpoint(self):
        got = ag.claim({"state": self.built()["state"],
                        "worker": {"id": "w1", "lanes": ["idor"]}},
                       now=100)
        claim = got["claimed"][0]
        done = ag.complete({
            "state": got["state"], "intent": "authz", "worker": "w1",
            "token": claim["token"], "outcome": "lead",
            "severity": "High", "evidence_hash": "a" * 64,
            "spend_usd": 1, "elapsed_s": 20,
            "facts": [{"assets": [{"id": "admin",
                                   "host": "admin.example.com"}],
                       "intents": [{"id": "admin-authz",
                                    "asset": "admin", "lane": "idor",
                                    "home": "authz",
                                    "value_at_risk": "critical"}]}]},
            now=120)
        self.assertEqual(done["verdict"], "recorded")
        self.assertEqual(done["findings"], 0)
        self.assertEqual(done["lead"]["proof"], "NOT RUN")
        self.assertEqual(done["expansion"]["added_intents"],
                         ["admin-authz"])
        self.assertEqual(done["coverage"]["coverage"], "1/4")
        self.assertEqual(done["coverage"]["not_run"], 3)
        point = ag.checkpoint({"state": done["state"]})
        self.assertEqual(point["verdict"], "resume")
        broken = copy.deepcopy(done["state"])
        broken["events"][0]["detail"]["assets"] = 99
        self.assertEqual(ag.checkpoint({"state": broken})["verdict"],
                         "rejected")

    def test_failed_retry_blocked_budget_and_secret(self):
        got = ag.claim({"state": self.built()["state"],
                        "worker": {"id": "w1", "lanes": ["idor"]}},
                       now=100)
        claim = got["claimed"][0]
        failed = ag.complete({"state": got["state"], "intent": "authz",
                              "worker": "w1", "token": claim["token"],
                              "outcome": "failed"}, now=110)
        self.assertEqual(failed["state"]["intents"]["authz"]["status"],
                         "pending")
        state = self.built()["state"]
        state["budget"]["spend_usd"] = 10
        ranked = ag.frontier({"state": state}, now=100)
        self.assertEqual(ranked["frontier"], [])
        self.assertTrue(all(r["reason"] == "budget exhausted"
                            for r in ranked["blocked"]))
        self.assertEqual(ag.build_graph(
            {"scope_hosts": ["example.com"],
             "assets": [{"id": "x", "host": "example.com",
                         "name": "api_key=abc123"}],
             "intents": [{"id": "i", "asset": "x"}]})["verdict"],
            "rejected")

    def test_auto_pipeline_and_mcp_count(self):
        bundle = copy.deepcopy(BUNDLE)
        bundle["workers"] = [{"id": "w1", "limit": 1},
                             {"id": "w2", "limit": 1}]
        out = ag.auto_pipeline(bundle, now=100)
        self.assertEqual(out["verdict"], "dispatched")
        self.assertEqual(len(out["claimed"]), 2)
        self.assertEqual(out["coverage"]["denominator"], 3)
        self.assertEqual(out["proof"], "NOT RUN")
        self.assertEqual(len(mcp_server.TOOLS), 339)
        self.assertNotIn("submit", mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
