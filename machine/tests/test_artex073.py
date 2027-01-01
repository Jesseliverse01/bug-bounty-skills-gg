import base64
import io
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import artex073  # noqa: E402

FINDING = {"title": "IDOR on invoice", "claimed_severity": "High",
           "summary": "other tenant reads invoice"}


class BundleTests(unittest.TestCase):
    def test_lead_without_run_record_is_not_run(self):
        out = artex073.poc_bundle({"finding": FINDING})
        self.assertEqual(out["proof"], "NOT RUN")
        self.assertEqual(out["findings"], 0)
        self.assertEqual(out["manifest"]["state"], "lead")
        self.assertEqual(out["manifest"]["claimed_severity"], "High")

    def test_verified_needs_attack_control_and_hash(self):
        run = {"attack_confirmed": True, "control_inert": True,
               "output_hash": "abc"}
        out = artex073.poc_bundle({"finding": FINDING, "run_record": run})
        self.assertEqual(out["manifest"]["state"], "verified")
        partial = artex073.poc_bundle(
            {"finding": FINDING,
             "run_record": {"attack_confirmed": True}})
        self.assertEqual(partial["proof"], "NOT RUN")

    def test_secrets_stripped_and_zip_deterministic(self):
        bundle = {"finding": FINDING, "make_zip": True,
                  "poc": {"name": "poc.py",
                          "content": "Authorization: Bearer abcdefghij"},
                  "evidence": [{"name": "req", "content": "x",
                                "cookie": "session=abc"}]}
        out = artex073.poc_bundle(bundle)
        self.assertNotIn("abcdefghij", out["report_md"])
        self.assertEqual(out["manifest"]["evidence"][0]["record"]["cookie"],
                         "[redacted]")
        raw = base64.b64decode(out["zip_base64"])
        names = zipfile.ZipFile(io.BytesIO(raw)).namelist()
        self.assertEqual(sorted(names), ["manifest.json", "poc.py", "report.md"])
        again = artex073.poc_bundle(bundle)
        self.assertEqual(out["zip_sha256"], again["zip_sha256"])

    def test_missing_title_rejected(self):
        self.assertEqual(artex073.poc_bundle({})["verdict"], "rejected")


class GapTests(unittest.TestCase):
    def test_near_miss_ranked_and_farther_counted(self):
        out = artex073.gap_chains({
            "capabilities": ["auth", "idor"],
            "chains": [
                {"id": "a", "requires": ["auth", "idor", "admin"],
                 "value": 9, "claimed_severity": "Critical"},
                {"id": "b", "requires": ["auth", "ssrf"], "value": 3},
                {"id": "c", "requires": ["auth", "idor"], "value": 5},
                {"id": "d", "requires": ["x", "y"], "value": 99}]})
        self.assertEqual([e["id"] for e in out["near_miss"]], ["a", "b"])
        self.assertEqual(out["near_miss"][0]["missing"], "admin")
        self.assertEqual(out["near_miss"][0]["claimed_severity"],
                         "Critical")
        self.assertEqual(len(out["complete"]), 1)
        self.assertEqual(out["farther_count"], 1)
        self.assertEqual(out["findings"], 0)


class TournamentTests(unittest.TestCase):
    def test_ranking_ties_and_losers_kept(self):
        out = artex073.hypothesis_tournament({"hypotheses": [
            {"id": "strong", "expected_value": 9, "evidence": 8,
             "cost": 2, "dupe_risk": 1},
            {"id": "weak", "expected_value": 2, "evidence": 1,
             "cost": 5, "dupe_risk": 4},
            {"id": "twin-a", "expected_value": 5, "evidence": 5,
             "cost": 1, "dupe_risk": 1},
            {"id": "twin-b", "expected_value": 5, "evidence": 5,
             "cost": 1, "dupe_risk": 1}]})
        self.assertEqual(out["ranking"][0]["id"], "strong")
        self.assertEqual(out["kept"], 4)
        self.assertIn(["twin-a", "twin-b"], out["tie_groups"])

    def test_too_few_rejected(self):
        out = artex073.hypothesis_tournament(
            {"hypotheses": [{"id": "only"}]})
        self.assertEqual(out["verdict"], "rejected")


class SchemaTests(unittest.TestCase):
    def test_stubs_save_bytes_full_on_demand(self):
        big = {"type": "object",
               "properties": {f"field{i}": {"type": "string",
                                            "description": "x" * 80}
                              for i in range(20)},
               "required": ["field0"]}
        out = artex073.deferred_schema({
            "tools": [{"name": "alpha", "description": "does alpha",
                       "schema": big},
                      {"name": "beta", "description": "does beta",
                       "schema": big}],
            "full": ["beta"]})
        self.assertGreater(out["saved_bytes"], 0)
        self.assertGreater(out["saved_percent"], 50)
        self.assertEqual(list(out["full"]), ["beta"])
        self.assertFalse(out["executed"])

    def test_empty_rejected(self):
        self.assertEqual(artex073.deferred_schema({})["verdict"],
                         "rejected")


class AutoTests(unittest.TestCase):
    def test_auto_combines_and_empty_rejects(self):
        out = artex073.auto_pipeline({
            "finding": FINDING,
            "chains": [{"id": "a", "requires": ["admin"]}]})
        self.assertIn("poc_bundle", out)
        self.assertIn("gap_chains", out)
        self.assertEqual(artex073.auto_pipeline({})["verdict"],
                         "rejected")


if __name__ == "__main__":
    unittest.main()
