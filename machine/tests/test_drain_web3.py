import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import drain_web3 as d  # noqa: E402
import mcp_server  # noqa: E402

ADDR = "0x" + "11" * 20
OTHER = "0x" + "22" * 20


class DrainWeb3(unittest.TestCase):
    def test_catalog_all_and_one(self):
        out = d.catalog()
        self.assertEqual(out["denominator"], 12)
        self.assertEqual(out["findings"], 0)
        one = d.catalog({"class": "bridge-message"})
        self.assertEqual(one["classes"][0]["id"], "bridge-message")
        self.assertEqual(d.catalog({"class": "nope"})["verdict"],
                         "rejected")

    def test_taxonomy_classifies_and_fingerprints(self):
        out = d.taxonomy({"records": [
            {"id": "a", "title": "ERC4626 vault donation share inflation",
             "sink": "deposit", "severity": "Critical"},
            {"id": "b", "title": "bridge merkle root unlock mint",
             "sink": "unlock"},
            {"id": "c", "title": "unrelated typo"}]})
        self.assertEqual(out["records"][0]["class"], "share-inflation")
        self.assertEqual(out["records"][0]["claimed_severity"],
                         "Critical")
        self.assertEqual(out["records"][1]["class"], "bridge-message")
        self.assertEqual(out["unclassified"], 1)
        self.assertEqual(len(out["records"][0]["fingerprint"]), 16)

    def test_taxonomy_empty_incomplete_not_clean(self):
        out = d.taxonomy({})
        self.assertEqual(out["status"], "NOT RUN")
        self.assertIn("not clean", out["reason"])

    def test_invariant_plan_scope_fail_closed(self):
        self.assertEqual(d.invariant_plan({})["verdict"], "rejected")
        self.assertEqual(
            d.invariant_plan({"contracts": ["vault"]})["verdict"],
            "rejected")
        out = d.invariant_plan({
            "contracts": [ADDR], "chain": "ethereum",
            "surface": {"text": "erc4626 vault donation rounding",
                        "value_at_risk": "critical"}})
        self.assertEqual(out["verdict"], "planned")
        self.assertIn("share-inflation", out["classes"])
        self.assertTrue(all(p["status"] == "NOT RUN"
                            for p in out["properties"]))
        self.assertIn("forge", out["runners"]["foundry"])

    def test_invariant_plan_explicit_classes(self):
        out = d.invariant_plan({"contracts": [ADDR],
                                "classes": ["reentrancy"]})
        self.assertEqual(out["classes"], ["reentrancy"])
        self.assertEqual(out["denominator"], 3)

    def test_checklists_denominator(self):
        for kind in ("reentrancy", "bridge", "weird-token",
                     "oracle-flash"):
            out = d.checklist({"kind": kind})
            self.assertEqual(out["verdict"], "mapped", kind)
            self.assertEqual(out["not_run"], out["denominator"])
        done = d.checklist({"kind": "bridge",
                            "done": [d.BRIDGE_CHECKS[0]]})
        self.assertEqual(done["recorded"], 1)
        self.assertEqual(d.checklist({"kind": "nope"})["verdict"],
                         "rejected")

    def test_fixture_plan(self):
        out = d.fixture_plan({"contracts": [ADDR]})
        self.assertEqual(out["denominator"], len(d.WEIRD_FIXTURES))
        one = d.fixture_plan({"fixtures": ["fee-on-transfer"]})
        self.assertEqual(one["denominator"], 1)
        self.assertEqual(
            d.fixture_plan({"fixtures": ["nope"]})["verdict"],
            "rejected")
        self.assertEqual(
            d.fixture_plan({"contracts": ["x"]})["verdict"],
            "rejected")

    def test_canary_confirmed_refuted_incomplete(self):
        base = {"contracts": [ADDR], "contract": ADDR,
                "pinned_block": 123, "output_hash": "a" * 64,
                "class": "share-inflation", "severity": "Critical"}
        ok = d.canary({**base, "attack_delta": 10,
                       "control_delta": 0})
        self.assertEqual(ok["verdict"], "confirmed")
        self.assertEqual(ok["claimed_severity"], "Critical")
        bad = d.canary({**base, "attack_delta": 0,
                        "control_delta": 0})
        self.assertEqual(bad["verdict"], "refuted")
        miss = d.canary({"contract": ADDR})
        self.assertEqual(miss["status"], "NOT RUN")
        self.assertIn("pinned_block", miss["missing"])
        outside = d.canary({**base, "contract": OTHER,
                            "attack_delta": 1, "control_delta": 0})
        self.assertEqual(outside["verdict"], "rejected")

    def test_rank_value_boost(self):
        out = d.rank({"surface": {
            "text": "flash loan oracle spot price borrow",
            "value_at_risk": "high"}})
        self.assertEqual(out["ranked"][0]["id"], "oracle-flash")
        self.assertGreater(out["matched"], 0)

    def test_secret_rejected_everywhere(self):
        bad = {"note": "api_key=abc123456789"}
        for fn in (d.catalog, d.taxonomy, d.invariant_plan,
                   d.checklist, d.fixture_plan, d.rank,
                   d.auto_pipeline):
            self.assertEqual(fn(bad)["verdict"], "rejected", fn)
        self.assertEqual(d.canary(bad)["verdict"], "rejected")

    def test_auto_pipeline(self):
        out = d.auto_pipeline({
            "contracts": [ADDR],
            "surface": {"text": "erc777 callback withdraw reentrancy",
                        "value_at_risk": "critical"}})
        self.assertEqual(out["verdict"], "mapped")
        self.assertEqual(out["canary"]["status"], "NOT RUN")
        self.assertEqual(out["findings"], 0)

    def test_cli_and_mcp(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "in.json"
            path.write_text(json.dumps({"class": "reentrancy"}))
            self.assertEqual(d.main(["catalog", str(path)]), 0)
        self.assertEqual(len(mcp_server.TOOLS), 333)
        for name in ("drain_catalog", "drain_taxonomy",
                     "drain_invariant", "drain_checklist",
                     "drain_fixture", "drain_canary", "drain_rank",
                     "drain_auto"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertNotIn("submit", mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
