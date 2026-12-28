"""Blind pack: anonymization, leak checks, scoring, AGENTS.md."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load_blind_pack():
    spec = importlib.util.spec_from_file_location(
        "blind_pack", ROOT / "eval" / "blind_pack.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


blind_pack = _load_blind_pack()


class BlindPackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack = json.loads(
            blind_pack.PACK_CASES.read_text(encoding="utf-8"))
        cls.key_doc = json.loads(
            blind_pack.ANSWER_KEY.read_text(encoding="utf-8"))

    def test_pack_shape_and_no_leaks(self):
        self.assertEqual(
            blind_pack.pack_problems(self.pack, self.key_doc), [])
        raw = blind_pack.PACK_CASES.read_text(encoding="utf-8")
        for leak in ('"vulnerable"', '"pair"', '"class"',
                     '"domain"', "-vuln", "-safe"):
            self.assertNotIn(leak, raw)

    def test_answer_key_is_separate_from_pack(self):
        self.assertNotIn(
            blind_pack.ANSWER_KEY.name,
            [p.name for p in blind_pack.PACK_DIR.iterdir()])
        self.assertEqual(
            blind_pack.ANSWER_KEY.parent, blind_pack.HERE)

    def test_key_matches_held_out_corpus(self):
        held = {c["id"]: c for c in blind_pack.held_out_cases()}
        self.assertEqual(len(held), 46)
        for entry in self.key_doc["key"].values():
            original = held[entry["original_id"]]
            want = "vuln" if original["vulnerable"] else "safe"
            self.assertEqual(entry["label"], want)

    def test_scoring_perfect_and_silent(self):
        key = self.key_doc["key"]
        perfect = {cid: v["label"] for cid, v in key.items()}
        result = blind_pack.score_predictions(key, perfect)
        self.assertEqual(result["accuracy"], 1.0)
        self.assertTrue(result["beats_baseline"])
        silent = blind_pack.score_predictions(key, {})
        self.assertEqual(silent["detection_rate"], 0.0)
        self.assertEqual(silent["missing"], 46)
        self.assertFalse(silent["beats_baseline"])

    def test_scoring_rejects_unknown_ids(self):
        with self.assertRaises(ValueError):
            blind_pack.score_predictions(
                self.key_doc["key"], {"case-999": "vuln"})

    def test_agents_md_points_at_router_and_gates(self):
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for needle in ("bug-bounty-preset-gacor", "machine/hunt.py",
                       "dupe", "Submit is the owner's decision",
                       "eval/blind-pack/"):
            self.assertIn(needle, text)
        self.assertLess(len(text.splitlines()), 90)


if __name__ == "__main__":
    unittest.main()
