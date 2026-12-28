"""LOLAOFs delta: fingerprint, attribution, blackboard. Loopback."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import autonomous as auto  # noqa: E402
import opplan  # noqa: E402
import self_fingerprint as fp  # noqa: E402


class Fingerprint(unittest.TestCase):
    def test_framework_marker_fails(self):
        r = fp.check_headers({"User-Agent": "ARTEX/0.3 scanner"})
        self.assertEqual(r["verdict"], "fail")
        self.assertFalse(r["ok"])

    def test_marker_cookie_fails(self):
        r = fp.check_headers({"User-Agent": "vulnexgg-probe/1",
                              "Cookie": "artex_token=abc"})
        self.assertEqual(r["verdict"], "fail")

    def test_tool_default_warns(self):
        r = fp.check_headers({"User-Agent": "nuclei/3.0"})
        self.assertEqual(r["verdict"], "warn")

    def test_attributable_clean_ok(self):
        headers = fp.attribution_headers("jesseliverse")
        r = fp.check_headers(headers)
        self.assertEqual(r["verdict"], "ok")
        self.assertTrue(r["attribution_present"])

    def test_bad_handle_dropped(self):
        headers = fp.attribution_headers("bad handle; rm")
        self.assertNotIn("X-Researcher", headers)


class AttributionOpplan(unittest.TestCase):
    def test_opplan_carries_attribution(self):
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope.txt"
            scope.write_text("127.0.0.1\n")
            r = opplan.build_opplan(
                "http://127.0.0.1:8000", str(scope),
                researcher_handle="jesseliverse")
            self.assertTrue(r["ok"], r)
            attr = r["opplan"]["roe"]["attribution"]
            self.assertEqual(attr["headers"]["X-Researcher"],
                             "jesseliverse")
            self.assertEqual(attr["self_fingerprint_verdict"], "ok")


class Blackboard(unittest.TestCase):
    def test_ooda_view(self):
        state = {
            "goal": "g", "requests_made": 3, "budget": {},
            "intents": [
                {"id": "i1", "lane": "idor", "status": "done",
                 "score": 30},
                {"id": "i2", "lane": "xss", "status": "pending",
                 "score": 18},
                {"id": "i3", "lane": "race",
                 "status": "awaiting-approval", "score": 40}],
            "facts": [{"intent": "i1", "fact": "200 with email"}],
            "findings": [{}], "coverage": {"idor": "done"},
            "approvals_pending": ["i3"],
        }
        board = auto.blackboard(state)
        self.assertEqual(board["observe"]["facts"], 1)
        self.assertEqual(board["decide"]["next_intent"], "i3")
        self.assertIn("xss", board["orient"]["coverage_gaps"])
        json.dumps(board)


if __name__ == "__main__":
    unittest.main()
