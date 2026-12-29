import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import web_critical as wc  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "labs" / "web-critical"



class WebCriticalTest(unittest.TestCase):
    def test_vulnerable_fixture_fires_all_lanes(self):
        out = wc.auto_pipeline(str(LAB / "vulnerable.py"))
        assert set(wc.LANES) <= set(out["hit_lanes"])
        assert out["verdict"] == "potential"
        assert out["finding_level"] == "potential"
        assert out["chains"]


    def test_safe_fixture_clean_source(self):
        out = wc.scan_source(str(LAB / "safe.py"))
        assert out["findings"] == []
        assert out["files_scanned"] == 1


    def test_spec_fail_raises_verdict_and_denominator_honest(self):
        out = wc.auto_pipeline(spec={"auth": {"jwt-none-accepted":
                                              True}})
        assert out["verdict"] == "potential-high"
        assert out["denominator"]["spec_checks_run"] == 1
        assert out["denominator"]["spec_checks_not_run"] > 0


    def test_empty_is_incomplete_never_clean(self):
        out = wc.auto_pipeline()
        assert out["verdict"] == "incomplete"
        assert "scan:not_run" in out["stages"]


    def test_full_clean_spec(self):
        spec = {lane: {c[0]: False for c in wc.SPEC_CHECKS[lane]}
                for lane in wc.LANES}
        out = wc.auto_pipeline(spec=spec)
        assert out["verdict"] == "clean-on-run-checks"
        assert out["denominator"]["spec_checks_not_run"] == 0


    def test_lane_filter(self):
        out = wc.scan_source(str(LAB / "vulnerable.py"),
                             lanes=["rce"])
        assert {f["lane"] for f in out["findings"]} == {"rce"}


    def test_self_test(self):
        assert wc.self_test()["self_test"] == "pass"


    def test_cli_paths(self):
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout
        for argv in (["self-test"],
                     ["scan", str(LAB / "safe.py")],
                     ["auto", str(LAB / "safe.py")]):
            buf = io.StringIO()
            with redirect_stdout(buf):
                assert wc.main(argv) == 0
            json.loads(buf.getvalue())
        with tempfile.TemporaryDirectory() as td:
            spec = Path(td) / "spec.json"
            spec.write_text(json.dumps(
                {"ssrf": {"metadata-reachable": True}}))
            buf = io.StringIO()
            with redirect_stdout(buf):
                assert wc.main(["audit", str(spec)]) == 0
                assert wc.main(["auto", "--spec", str(spec)]) == 0
        buf = io.StringIO()
        with redirect_stdout(buf):
            assert wc.main(["scan", str(LAB), "--lanes",
                            "bogus"]) == 2


if __name__ == "__main__":
    unittest.main()
