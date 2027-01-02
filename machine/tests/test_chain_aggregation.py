import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import chain_aggregation as ca
import mcp_server

BUNDLE = {
    "scope": ["app.example.com"],
    "leads": [
        {"id": "ssrf-metadata", "host": "app.example.com",
         "bug_home": "ssrf", "claimed_severity": "Medium",
         "trust_boundary": "tenant",
         "provides": ["internal-read"], "requires": []},
        {"id": "idor-admin", "host": "app.example.com",
         "bug_home": "idor", "claimed_severity": "Medium",
         "trust_boundary": "tenant",
         "provides": ["admin-session"],
         "requires": ["internal-read"]},
        {"id": "xss-profile", "host": "app.example.com",
         "bug_home": "xss", "claimed_severity": "Low",
         "trust_boundary": "browser"},
        {"id": "off-scope", "host": "other.example.net",
         "bug_home": "ssrf", "claimed_severity": "High"},
    ],
    "budget": {"rounds": 2, "probes": 10},
    "rounds": [
        {"probes": 4, "assembled": [
            {"leads": ["ssrf-metadata", "idor-admin"]}],
         "exhausted": ["xss-profile"]},
    ],
    "chain": {"leads": ["ssrf-metadata", "idor-admin"],
              "reaches": ["account-takeover"],
              "proven_links": ["ssrf-metadata"]},
}


class ChainAggregationTests(unittest.TestCase):
    def test_hold_and_pair(self):
        held = ca.hold_leads(copy.deepcopy(BUNDLE))
        self.assertEqual(held["verdict"], "held")
        self.assertFalse(held["draft_allowed"])
        self.assertEqual(len(held["dropped"]), 1)
        self.assertEqual(ca.hold_leads(
            {"leads": BUNDLE["leads"]})["verdict"], "rejected")
        pairs = ca.pair_candidates(copy.deepcopy(BUNDLE))
        self.assertEqual(pairs["pairs"][0]["leads"],
                         ["ssrf-metadata", "idor-admin"])
        self.assertIn("a-provides-b-requires",
                      pairs["pairs"][0]["reasons"])
        self.assertEqual(pairs["pairs"][0]["claimed_severities"],
                         ["Medium", "Medium"])

    def test_search_budget_and_gate(self):
        search = ca.chain_search(copy.deepcopy(BUNDLE))
        self.assertEqual(search["stop"], "search-recorded")
        self.assertEqual(search["exhausted"], ["xss-profile"])
        over = copy.deepcopy(BUNDLE)
        over["rounds"] = [{"probes": 99}]
        self.assertEqual(ca.chain_search(over)["stop"],
                         "probe-budget")
        self.assertEqual(ca.chain_search({})["verdict"], "not-run")
        gate = ca.draft_gate({**copy.deepcopy(BUNDLE),
                              "lead": "idor-admin"})
        self.assertEqual(gate["verdict"], "chain-draft")
        gate = ca.draft_gate({**copy.deepcopy(BUNDLE),
                              "lead": "xss-profile"})
        self.assertEqual(gate["verdict"], "standalone-draft")
        bare = {"scope": ["app.example.com"],
                "leads": BUNDLE["leads"], "lead": "idor-admin"}
        self.assertFalse(ca.draft_gate(bare)["draft_allowed"])

    def test_aggregate_impact(self):
        out = ca.aggregate_impact(copy.deepcopy(BUNDLE))
        self.assertEqual(out["assessed_severity"], "Critical")
        self.assertEqual(out["claimed_severities"],
                         {"ssrf-metadata": "Medium",
                          "idor-admin": "Medium"})
        self.assertTrue(out["severity_preserved"])
        self.assertEqual(out["links_missing"], ["idor-admin"])
        self.assertEqual(out["proof"], "NOT RUN")
        weak = copy.deepcopy(BUNDLE)
        weak["chain"]["reaches"] = []
        self.assertEqual(ca.aggregate_impact(weak)["verdict"],
                         "unmeasured")
        self.assertEqual(ca.aggregate_impact({})["verdict"],
                         "incomplete")

    def test_auto_and_mcp(self):
        out = ca.auto_pipeline(copy.deepcopy(BUNDLE))
        self.assertEqual(out["verdict"], "pipelined")
        self.assertTrue(out["draft_gates"]["idor-admin"]
                        ["draft_allowed"])
        self.assertEqual(out["findings"], 0)
        self.assertEqual(len(mcp_server.TOOLS), 341)
        for name in ("chain_hold", "chain_pair", "chain_search",
                     "chain_aggregate", "chain_auto"):
            self.assertIn(name, mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
