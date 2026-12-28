#!/usr/bin/env python3
"""Tests for semantic dupe prediction and its hypothesis wiring.

Dummy data only, no network. The default-corpus test builds the
full index once (dupe index plus repo skill full text); that takes
seconds, which is why hypothesis caches it per process.
Run: python3 -m unittest machine.tests.test_dupe_semantic
"""

import sys
import unittest
from pathlib import Path

MACHINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(MACHINE))

import dupe_predict  # noqa: E402
import hypothesis  # noqa: E402

DOCS = [
    {"id": "known-idor", "title": "idor invoice", "source": "test",
     "text": "idor invoice object id missing authorization "
             "attacker reads victim record"},
    {"id": "known-xss", "title": "stored xss", "source": "test",
     "text": "stored cross site scripting comment moderation "
             "admin renders unescaped html"},
    {"id": "known-vault", "title": "vault shares", "source": "test",
     "text": "vault share inflation donation deposit redeem "
             "exchange rate rounding totalassets"},
]


class SemanticDupeTests(unittest.TestCase):
    def test_paraphrase_matches_root_cause_concept(self):
        result = dupe_predict.predict(
            "broken object level authorization lets one tenant fetch "
            "another tenant billing record", docs=DOCS)
        top = result["neighbours"][0]
        self.assertEqual(top["id"], "known-idor")
        self.assertIn("broken-access-control", top["shared_concepts"])
        self.assertIn("root-cause", top["reason"])
        self.assertGreaterEqual(result["top_score"], 0.35)

    def test_same_vocab_different_root_cause_scores_lower(self):
        dupe = dupe_predict.predict(
            "attacker changes invoice object id, missing authorization, "
            "reads victim record", docs=DOCS)
        cousin = dupe_predict.predict(
            "invoice filename stored xss in admin comment moderation",
            docs=DOCS)
        self.assertEqual(dupe["neighbours"][0]["id"], "known-idor")
        self.assertNotEqual(cousin["neighbours"][0]["id"], "known-idor")

    def test_labeled_eval_floor(self):
        result = dupe_predict.evaluate()
        self.assertGreaterEqual(result["precision"], 0.8)
        self.assertGreaterEqual(result["recall"], 0.8)

    def test_deterministic(self):
        first = dupe_predict.predict("idor invoice victim", docs=DOCS)
        second = dupe_predict.predict("idor invoice victim", docs=DOCS)
        self.assertEqual(first["neighbours"], second["neighbours"])

    def test_default_corpus_full_text(self):
        index = dupe_predict.default_index()
        # 945 index entries plus every repo SKILL.md body.
        self.assertGreater(len(index.docs), 1200)
        result = dupe_predict.predict(
            "stored xss admin comment moderation", index=index, top=3)
        top = result["neighbours"][0]
        self.assertTrue("xss" in top["id"].lower()
                        or "xss" in top["shared_concepts"])
        gibberish = dupe_predict.predict(
            "zzqx wobblefratz quuxinator", index=index, top=3)
        self.assertEqual(gibberish["band"], "likely-novel")

    def test_hypothesis_carries_neighbours_and_reasons(self):
        item = {"id": "S1", "name": "invoice API object id",
                "signals": ["invoice", "object id", "tenant",
                            "missing authorization"],
                "auth": "user", "value_at_risk": 100000}
        ranked = hypothesis.build_hypotheses([item])
        self.assertTrue(ranked)
        top = ranked[0]
        self.assertTrue(top["dupe_neighbours"])
        self.assertTrue(any("semantic neighbour" in reason
                            for reason in top["dupe_reasons"]))

    def test_explicit_dupe_risk_still_wins(self):
        item = {"id": "S2", "name": "invoice API",
                "signals": ["invoice", "object id"],
                "auth": "user", "value_at_risk": 1000,
                "dupe_risk": 1}
        ranked = hypothesis.build_hypotheses([item])
        self.assertEqual(ranked[0]["dupe_risk"], 1)


if __name__ == "__main__":
    unittest.main()
