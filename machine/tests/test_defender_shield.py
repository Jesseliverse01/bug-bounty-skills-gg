import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import defender_shield as ds  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "labs" / "defender-shield"


class DefenderShieldTest(unittest.TestCase):
    def test_flagged_exchange_fails(self):
        ex = json.loads((LAB / "exchange-flagged.json").read_text())
        out = ds.check_traffic(ex)
        assert out["verdict"] == "fail"
        codes = {f["code"] for f in out["findings"]}
        assert "framework-marker" in codes
        assert "probe-burst" in codes

    def test_clean_exchange_ok(self):
        ex = json.loads((LAB / "exchange-clean.json").read_text())
        assert ds.check_traffic(ex)["verdict"] == "ok"

    def test_decoys_flagged_and_redacted(self):
        out = ds.scan_decoys((LAB / "recon.txt").read_text())
        assert out["count"] >= 3
        assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(out)
        assert all(h["action"] == "record-only-do-not-touch"
                   for h in out["decoy_suspects"])

    def test_rules_render_both_formats(self):
        spec = json.loads((LAB / "finding.json").read_text())
        out = ds.detection_rules(spec)
        assert "cs-uri-stem" in out["sigma"]
        assert "http_uri" in out["suricata"]
        assert out["checks_not_run"] == 0

    def test_rules_missing_fields_not_run(self):
        out = ds.detection_rules({"title": "x"})
        assert out["checks_not_run"] == 2

    def test_auto_pipeline_verdicts(self):
        assert ds.auto_pipeline()["verdict"] == "incomplete"
        bundle = {
            "exchange": json.loads(
                (LAB / "exchange-clean.json").read_text()),
            "recon_text": "nothing planted here",
            "finding": json.loads(
                (LAB / "finding.json").read_text()),
        }
        out = ds.auto_pipeline(bundle)
        assert out["verdict"] == "shield-ready"
        assert out["denominator"]["stages_run"] == 3

    def test_self_test(self):
        assert ds.self_test()["ok"]


if __name__ == "__main__":
    unittest.main()
