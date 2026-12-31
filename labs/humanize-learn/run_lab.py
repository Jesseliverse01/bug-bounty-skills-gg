#!/usr/bin/env python3
"""Lab: the humanize loop learns from edits, lint, and outcomes."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "machine"))
import humanize_learn as hl  # noqa: E402

BEFORE = ("In today's landscape, this is not just a bug, but a "
          "serious issue. It affects 42 accounts.\n\n"
          "Severity is High.\n\nThat is the whole story here.\n")
AFTER = ("The endpoint returns the other account record. "
         "It affects 42 accounts.\n\nSeverity is High, measured "
         "on own test accounts.\n\nRepro and the negative "
         "control are below, with hashes for both runs.\n")


def main():
    with tempfile.TemporaryDirectory() as d:
        ledger = str(Path(d) / "ledger.jsonl")
        for _ in range(3):
            hl.record_edit(ledger, BEFORE, AFTER, "report web2")
        hl.record_lint(ledger, AFTER, "report web2")
        hl.record_outcome(ledger, AFTER, "pending")
        hl.record_outcome(ledger, AFTER, "accepted")
        rec = hl.recall(ledger, "report web2")
        prop = hl.promote(ledger)
        st = hl.stats(ledger)
        assert rec["lessons"], "no lessons recalled"
        assert prop["proposals"], "no promotion proposals"
        assert st["decided_denominator"] == 1, st
        assert st["pending_excluded"] == 1, st
        print("humanize-learn lab PASS:",
              len(rec["lessons"]), "lessons recalled,",
              len(prop["proposals"]), "proposals,",
              "lint clean rate", st["lint_clean_rate"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
