import contextlib
import io
import json
import os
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
        self.assertEqual(len(mcp_server.TOOLS), 180)
        for name in ("humanize_record_edit",
                     "humanize_record_outcome",
                     "humanize_recall", "humanize_auto"):
            self.assertIn(name, mcp_server.TOOLS)

    def test_pattern_added_and_edit_kept(self):
        out = hl.edit_lessons(AFTER, BEFORE, "report")
        kinds = {x["kind"] for x in out["warnings"]}
        self.assertIn("pattern-added", kinds)
        kept = hl.edit_lessons(
            "Clean plain sentence here.\n",
            "Clean plain sentence here, edited.\n")
        self.assertEqual(kept["lessons"][0]["kind"], "edit-kept")
        same = hl.edit_lessons(AFTER, AFTER)
        self.assertEqual(same["lessons"], [])
        self.assertEqual(same["changed_lines"], 0)

    def test_protected_code_quotes_severity_move(self):
        before = 'Run `probe.py` and read "the other record" now. '
        before += "Severity is High.\n"
        after = 'Run `other.py` and read "a different record" now. '
        after += "Severity is Low.\n"
        out = hl.edit_lessons(before, after)
        self.assertEqual(set(out["protected_moved"]),
                         {"code", "quotes", "severity"})

    def test_ledger_refusal_repeat_and_blank_lines(self):
        marker = "-----" + "BEGIN" + " PRIVATE KEY-----"
        out = hl.append_ledger(self.ledger, [
            {"record": "edit", "detail": marker},
            {"record": "edit", "detail": "plain lesson"},
            {"record": "edit", "detail": "plain lesson"},
        ])
        self.assertEqual(out["refused"], 1)
        self.assertEqual(out["stored"], 2)
        self.assertTrue(out["rows"][1]["repeat"])
        with open(self.ledger, "a", encoding="utf-8") as fh:
            fh.write("\n\n")
        self.assertEqual(len(hl.load_ledger(self.ledger)), 2)
        missing = str(Path(self.dir.name) / "nope.jsonl")
        self.assertEqual(hl.load_ledger(missing), [])

    def test_outcomes_all_kinds_and_invalid(self):
        bad = hl.record_outcome(self.ledger, AFTER, "bogus")
        self.assertFalse(bad["ok"])
        gap = hl.record_outcome(self.ledger, AFTER, "needs-info",
                                "repro steps missing", "report")
        self.assertEqual(gap["lessons"][0]["signal"], "needs-info")
        gap2 = hl.record_outcome(self.ledger, AFTER, "needs-info")
        self.assertIn("no feedback", gap2["lessons"][0]["detail"])
        dirty = hl.record_outcome(self.ledger, BEFORE, "paid")
        self.assertEqual(dirty["lessons"], [])
        for outcome in ("duplicate", "closed-known", "rejected",
                        "bounced"):
            out = hl.record_outcome(self.ledger, AFTER, outcome)
            self.assertTrue(out["ok"])
        st = hl.stats(self.ledger)
        self.assertEqual(st["decided_denominator"], 6)
        self.assertEqual(st["outcomes"]["bounced"], 1)
        self.assertIsNotNone(st["lint_clean_of_decided"])

    def test_stats_and_recall_empty(self):
        st = hl.stats(self.ledger)
        self.assertEqual(st["records"], 0)
        self.assertIsNone(st["lint_clean_rate"])
        self.assertIsNone(st["accepted_of_decided"])
        rec = hl.recall(self.ledger, "report web2")
        self.assertEqual(rec["lessons"], [])
        self.assertEqual(hl.promote(self.ledger)["proposals"], [])

    def test_promote_non_pattern_and_recall_limit(self):
        bad = AFTER.replace("42 accounts", "4200 accounts")
        for _ in range(3):
            hl.record_edit(self.ledger, BEFORE, bad, "report web2")
            hl.record_edit(self.ledger, BEFORE, AFTER,
                           "report graphql")
        prop = hl.promote(self.ledger)
        targets = {p["target"] for p in prop["proposals"]}
        self.assertIn("DESIGN.md patterns to cut", targets)
        rec = hl.recall(self.ledger, "report web2 idor", limit=1)
        self.assertEqual(len(rec["lessons"]), 1)
        self.assertGreater(rec["distinct"], 1)

    def test_auto_pipeline_outcome_and_default_ledger(self):
        out = hl.auto_pipeline({
            "ledger": self.ledger, "draft": AFTER,
            "outcome": "accepted", "feedback": "clean",
            "context": "report web2"})
        self.assertTrue(out["outcome"]["ok"])
        self.assertIn("lint", out)
        cwd = os.getcwd()
        os.chdir(self.dir.name)
        try:
            empty = hl.auto_pipeline(None)
        finally:
            os.chdir(cwd)
        self.assertEqual(empty["ledger"], "humanize-ledger.jsonl")
        self.assertEqual(empty["stats"]["records"], 0)

    def test_cli_all_subcommands(self):
        root = Path(self.dir.name)
        before = root / "before.md"
        after = root / "after.md"
        before.write_text(BEFORE, encoding="utf-8")
        after.write_text(AFTER, encoding="utf-8")

        def run(*argv):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = hl.main(list(argv))
            self.assertEqual(code, 0)
            return json.loads(buf.getvalue())

        out = run("record-edit", self.ledger, str(before),
                  str(after), "--context", "report web2 idor")
        self.assertGreater(out["stored"], 0)
        out = run("record-lint", self.ledger, str(after))
        self.assertIn("clean", out)
        out = run("record-outcome", self.ledger, str(after),
                  "needs-info", "thin repro")
        self.assertTrue(out["ok"])
        out = run("record-outcome", self.ledger, str(after),
                  "accepted")
        self.assertTrue(out["ok"])
        out = run("recall", self.ledger, "report", "web2")
        self.assertTrue(out["lessons"])
        out = run("stats", self.ledger)
        self.assertGreater(out["records"], 0)
        out = run("promote", self.ledger)
        self.assertIn("proposals", out)


if __name__ == "__main__":
    unittest.main()
