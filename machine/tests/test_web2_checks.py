import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_server
import web2_checks as wc

BUNDLE = {
    "scope_hosts": ["example.com"],
    "endpoints": [
        {"host": "api.example.com", "path": "/users/1",
         "signals": ["object-id-in-url", "origin-reflection"],
         "severity": "High"},
        {"host": "evil.example.net", "path": "/",
         "signals": ["origin-reflection"]},
    ],
    "checks": ["bola-object-id", "cors-origin", "nope"],
    "har": {"log": {"entries": [
        {"request": {"method": "GET",
                     "url": "https://api.example.com/users/42"
                            "?page=2&access_token=abc"}},
        {"request": {"method": "GET",
                     "url": "https://api.example.com/users/43"
                            "?page=3"}},
        {"request": {"method": "GET",
                     "url": "https://other.example.net/x"}},
    ]}},
    "check": "cors-origin", "severity": "High",
    "attack": {"recorded": True, "marker_hit": True},
    "control": {"recorded": True, "marker_hit": False},
}


class Web2ChecksTests(unittest.TestCase):
    def test_catalog_gates_mutating_and_scope(self):
        out = wc.check_catalog(copy.deepcopy(BUNDLE))
        self.assertEqual([p["check"] for p in out["plan"]],
                         ["cors-origin"])
        self.assertEqual(len(out["blocked"]), 1)
        self.assertEqual(len(out["dropped"]), 1)
        self.assertEqual(out["unknown_checks"], ["nope"])
        self.assertTrue(all(p["negative_control"]
                            for p in out["plan"]))
        approved = copy.deepcopy(BUNDLE)
        approved["owner_approved_mutating"] = True
        out2 = wc.check_catalog(approved)
        self.assertEqual(len(out2["plan"]), 2)
        self.assertEqual(out2["plan"][0]["severity"], "High")
        self.assertEqual(wc.check_catalog({})["verdict"],
                         "rejected")

    def test_har_extract_masks_and_shapes(self):
        out = wc.har_extract(copy.deepcopy(BUNDLE))
        self.assertEqual(len(out["endpoints"]), 1)
        row = out["endpoints"][0]
        self.assertEqual(row["path"], "/users/{id}")
        self.assertEqual(row["hits"], 2)
        self.assertIn("page", row["params"])
        self.assertIn("[masked]", row["params"])
        self.assertNotIn("abc", str(out))
        self.assertEqual(out["out_of_scope_entries"], 1)

    def test_control_grade(self):
        out = wc.control_grade(copy.deepcopy(BUNDLE))
        self.assertEqual(out["verdict"], "confirmed-lead")
        self.assertEqual(out["severity"], "High")
        bare = wc.control_grade({"check": "cors-origin"})
        self.assertEqual(bare["verdict"], "not-run")
        self.assertEqual(bare["proof"], "NOT RUN")
        refuted = copy.deepcopy(BUNDLE)
        refuted["control"]["marker_hit"] = True
        self.assertEqual(wc.control_grade(refuted)["verdict"],
                         "refuted")

    def test_auto_and_mcp(self):
        out = wc.auto_pipeline(copy.deepcopy(BUNDLE))
        self.assertEqual(out["findings"], 0)
        for name in ("web2_catalog", "web2_har", "web2_grade",
                     "web2_checks_auto"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 293)


if __name__ == "__main__":
    unittest.main()
