import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_server
import skill_governance as sg

BUNDLE = {
    "skills": [
        {"name": "idor-hunt", "description": "Hunt IDOR bugs",
         "triggers": ["object id"], "keywords": ["idor", "bola"],
         "sections": ["detect", "proof"], "bytes": 9000,
         "lines": 200, "stale_days": 10},
        {"name": "bola-hunt", "description": "Hunt IDOR bugs",
         "triggers": ["object id"], "keywords": ["idor", "bola"],
         "sections": ["detect", "proof"], "bytes": 4000,
         "lines": 90, "stale_days": 400,
         "linked_missing": ["references/payloads.md"]},
        {"name": "huge", "description": "Everything",
         "bytes": 90000, "lines": 2000},
    ],
    "pitfalls": [
        {"skill": "idor-hunt", "pitfall": "sibling id untested",
         "verification": "two own accounts", "seen": 3},
        {"skill": "ghost", "pitfall": "nope"},
    ],
    "candidate": {
        "name": "race-hunt",
        "description": "Hunt race conditions on state change",
        "triggers": ["parallel request"], "bytes": 5000,
        "pressure_scenarios": [
            {"prompt": "coupon reuse", "passed": True},
            {"prompt": "balance race", "passed": True},
            {"prompt": "limit race", "passed": True},
        ],
    },
}


class SkillGovernanceTests(unittest.TestCase):
    def test_audit(self):
        out = sg.audit_corpus(copy.deepcopy(BUNDLE))
        self.assertEqual(out["denominator"], 3)
        kinds = {i["issue"] for i in out["issues"]}
        self.assertTrue({"stale", "oversized", "linked-gap",
                         "no-trigger"} <= kinds)
        self.assertEqual(len(out["duplicate_pairs"]), 1)
        self.assertEqual(sg.audit_corpus({})["verdict"],
                         "incomplete")

    def test_merge_and_strengthen(self):
        merge = sg.merge_proposals(copy.deepcopy(BUNDLE))
        self.assertEqual(merge["proposals"][0]["keep"],
                         "idor-hunt")
        self.assertFalse(merge["proposals"][0]["auto"])
        strong = sg.strengthen_proposals(copy.deepcopy(BUNDLE))
        self.assertEqual(len(strong["proposals"]), 1)
        self.assertEqual(strong["proposals"][0]["seen"], 3)
        self.assertEqual(len(strong["dropped"]), 1)

    def test_tdd_gate(self):
        out = sg.tdd_gate(copy.deepcopy(BUNDLE))
        self.assertEqual(out["verdict"], "deploy-ready")
        bare = sg.tdd_gate({"candidate": {"name": "x"}})
        self.assertEqual(bare["verdict"], "blocked")
        unrun = copy.deepcopy(BUNDLE)
        unrun["candidate"]["pressure_scenarios"][0] = {
            "prompt": "coupon reuse"}
        self.assertEqual(sg.tdd_gate(unrun)["verdict"],
                         "not-run")

    def test_auto_and_mcp(self):
        out = sg.auto_pipeline(copy.deepcopy(BUNDLE))
        self.assertEqual(out["findings"], 0)
        for name in ("skill_audit", "skill_merge",
                     "skill_strengthen", "skill_tdd",
                     "skill_gov_auto"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 324)


if __name__ == "__main__":
    unittest.main()
