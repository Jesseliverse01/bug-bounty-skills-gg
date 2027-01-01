"""Bug home map and pre-hunt dupe gate tests."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import bug_map  # noqa: E402
import hunt  # noqa: E402
import mcp_server  # noqa: E402
import stitch  # noqa: E402


class BugMapTests(unittest.TestCase):
    def test_catalog_35_plus_35(self):
        counts = bug_map.catalog()
        self.assertEqual(counts["classic"], 35)
        self.assertEqual(counts["modern"], 35)
        self.assertEqual(counts["total"], 70)
        ids = [b["id"] for b in counts["bugs"]]
        self.assertEqual(len(ids), len(set(ids)))
        for bug in counts["bugs"]:
            self.assertTrue(bug["home"])
            self.assertTrue(bug["signals"])
            self.assertTrue(bug["lane"])

    def test_map_surface_ranks_homes(self):
        mapped = bug_map.map_surface("invoice order api tenant")
        self.assertIn(mapped["mapped"][0]["id"], ("idor", "bola"))
        self.assertEqual(mapped["denominator"], 70)
        self.assertGreater(mapped["not_observed"], 0)

    def test_pre_hunt_skips_known_home(self):
        known = [{"title": "Stored XSS in comments, dupe of #12"}]
        check = bug_map.pre_hunt_check(
            ["xss-stored", "sql-injection"], known)
        self.assertEqual(check["skipped_areas"], ["xss-stored"])
        self.assertEqual(check["hunt_areas"], ["sql-injection"])
        self.assertEqual(check["gate"], "open")

    def test_pre_hunt_skip_all_blocks(self):
        known = [{"title": "IDOR on invoice API"}]
        check = bug_map.pre_hunt_check(["idor"], known)
        self.assertEqual(check["verdict"], "skip-all")
        self.assertEqual(check["gate"], "blocked")

    def test_empty_corpus_incomplete_not_clean(self):
        check = bug_map.pre_hunt_check(["idor"], [])
        self.assertEqual(check["verdict"], "incomplete")
        self.assertEqual(check["denominator"]["not_run"], 1)

    def test_hunt_gate_blocks_before_hunter_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "a.json"
            artifact.write_text("{}")
            state = hunt.new_state("example.test",
                                   planned_lanes=["idor"])
            for _ in range(2):
                hunt.advance(state, artifacts=[str(artifact)],
                             note="zero", base_dir=tmp)
                hunt.add_coverage(state, "idor", "covered", "ran")
            self.assertEqual(state["current_phase"], "hypothesis")
            with self.assertRaises(hunt.GateRefusal) as ctx:
                hunt.advance(state, artifacts=[str(artifact)],
                             base_dir=tmp)
            self.assertIn("pre-hunt", str(ctx.exception))
            hunt.record_pre_hunt(
                state, ["idor", "sql-injection"],
                [{"title": "IDOR on invoice API"}])
            hunt.advance(state, artifacts=[str(artifact)],
                         base_dir=tmp)
            self.assertEqual(state["current_phase"], "hunt")
            report = hunt.render_report(state, tmp)
            self.assertIn("Pre-hunt dupe check", report)
            self.assertIn("skipped known idor", report)

    def test_router_and_mcp(self):
        self.assertIn("bug_map", stitch.LANE_REGISTRY)
        self.assertEqual(
            stitch.LANE_REGISTRY["bug_map"]["phase"], "hypothesis")
        routed = stitch.route_skills("hypothesis", "invoice idor",
                                     limit=15)
        names = [r["name"] for r in routed["routed"]]
        self.assertIn("dupe-check", names)
        for tool in ("bug_catalog", "bug_map_surface",
                     "pre_hunt_check", "bug_map_auto"):
            self.assertIn(tool, mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 275)
        self.assertNotIn("submit", mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
