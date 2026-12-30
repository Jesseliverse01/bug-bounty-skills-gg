import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import humanize_learn as hl  # noqa: E402
import mcp_server  # noqa: E402

BEFORE = ("In today's landscape, this is not just a bug, but a "
          "serious issue. It affects 42 accounts.\n\n"
          "The endpoint returns the other account record.\n\n"
          "Severity is High.\n\n"
          "That is the whole story here today.\n")
AFTER = ("The endpoint returns the other account record. "
         "It affects 42 accounts.\n\n"
         "Severity is High, measured on own test accounts.\n\n"
         "Repro steps and the negative control are below, "
         "with hashes for both runs.\n")


class HumanizeLearnTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.ledger = str(Path(self.dir.name) / "ledger.jsonl")

    def tearDown(self):
        self.dir.cleanup()

    def test_edit_lessons_pattern_cut(self):
        out = hl.edit_lessons(BEFORE, AFTER, "report web2 idor")
        signals = {x["signal"] for x in out["lessons"]}
        self.assertTrue(signals)
        self.assertEqual(out["protected_moved"], [])

    def test_protected_moved_is_warning_not_lesson(self):
        bad = AFTER.replace("42 accounts", "4200 accounts")
        out = hl.edit_lessons(BEFORE, bad)
        self.assertIn("numbers", out["protected_moved"])
        kinds = {x["kind"] for x in out["warnings"]}
        self.assertIn("protected-moved", kinds)

    def test_loop_record_recall_promote(self):
        for _ in range(3):
            hl.record_edit(self.ledger, BEFORE, AFTER,
                           "report web2 idor")
        rec = hl.recall(self.ledger, "report web2 idor")
        self.assertTrue(rec["lessons"])
        self.assertGreaterEqual(rec["lessons"][0]["seen"], 3)
        prop = hl.promote(self.ledger)
        self.assertTrue(prop["proposals"])
        self.assertIn("owner decision",
                      prop["proposals"][0]["merge"])

    def test_outcome_pending_excluded(self):
        hl.record_outcome(self.ledger, AFTER, "pending")
        hl.record_outcome(self.ledger, AFTER, "accepted")
        st = hl.stats(self.ledger)
        self.assertEqual(st["decided_denominator"], 1)
        self.assertEqual(st["pending_excluded"], 1)
        self.assertEqual(st["accepted_of_decided"], 1.0)

    def test_lint_denominator_and_masking(self):
        hl.record_lint(self.ledger, AFTER, "report")
        hl.record_lint(self.ledger, BEFORE, "report")
        st = hl.stats(self.ledger)
        self.assertEqual(st["lint_runs"], 2)
        out = hl.record_edit(
            self.ledger, BEFORE,
            AFTER + "\nContact hunter@example.com via "
                    "https://target.example.com/x\n", "report")
        rows = hl.load_ledger(self.ledger)
        blob = str(rows)
        self.assertNotIn("hunter@example.com", blob)
        self.assertGreaterEqual(out["stored"], 0)

    def test_auto_pipeline_and_mcp(self):
        out = hl.auto_pipeline({
            "ledger": self.ledger, "before": BEFORE,
            "after": AFTER, "draft": AFTER,
            "context": "report web2"})
        self.assertIn("recall", out)
        self.assertIn("promote", out)
        self.assertEqual(len(mcp_server.TOOLS), 175)
        for name in ("humanize_record_edit",
                     "humanize_record_outcome",
                     "humanize_recall", "humanize_auto"):
            self.assertIn(name, mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
