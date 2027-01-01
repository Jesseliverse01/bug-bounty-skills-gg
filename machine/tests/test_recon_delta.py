import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_server
import recon_delta as rd

BUNDLE = {
    "scope_hosts": ["example.com"],
    "candidates": [
        {"host": "api.example.com", "path": "/pay",
         "signals": ["payment", "tenant-boundary"],
         "severity": "High"},
        {"host": "old.example.com", "path": "/",
         "signals": ["forgotten-asset"]},
        {"host": "evil.example.net", "signals": ["admin"]},
    ],
    "stats": {"assets_collected": 5000, "assets_analyzed": 0,
              "tools_run": 9, "outputs_read": 0,
              "active_before_passive": True},
    "signals": ["object-id-in-url", "url-fetch-feature", "nope"],
    "severity": "High",
    "checks_done": list(rd.FUNDS_CHECKS),
    "claimed_usd": 1000000,
    "measured_extractable_usd": 400000,
}


class ReconDeltaTests(unittest.TestCase):
    def test_rank_scope_and_warnings(self):
        out = rd.recon_rank(copy.deepcopy(BUNDLE))
        self.assertEqual(out["ranked"][0]["path"], "/pay")
        self.assertEqual(out["ranked"][0]["severity"], "High")
        self.assertEqual(len(out["dropped"]), 1)
        self.assertEqual(len(out["warnings"]), 4)
        self.assertEqual(rd.recon_rank({})["verdict"], "rejected")

    def test_vuln_map(self):
        out = rd.vuln_map(copy.deepcopy(BUNDLE))
        self.assertEqual([r["bug_home"] for r in out["rows"]],
                         ["bola", "ssrf"])
        self.assertEqual(out["unknown_signals"], ["nope"])
        self.assertEqual(out["denominator"], 3)
        self.assertTrue(all(r["fix"] for r in out["rows"]))

    def test_funds_overclaim_and_unmeasured(self):
        out = rd.funds_risk(copy.deepcopy(BUNDLE))
        self.assertTrue(out["overclaim"])
        self.assertEqual(out["reportable_usd"], 400000.0)
        bare = rd.funds_risk({"claimed_usd": 10**9})
        self.assertEqual(bare["verdict"], "unmeasured")
        self.assertIsNone(bare["reportable_usd"])
        self.assertEqual(bare["proof"], "NOT RUN")

    def test_auto_and_mcp(self):
        out = rd.auto_pipeline(copy.deepcopy(BUNDLE))
        self.assertEqual(out["findings"], 0)
        for name in ("recon_rank", "vuln_map", "funds_risk",
                     "recon_delta_auto"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 279)


if __name__ == "__main__":
    unittest.main()
