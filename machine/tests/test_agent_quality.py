import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_quality as aq  # noqa: E402
import mcp_server  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def _case(cid, sev="critical", **over):
    case = {"id": cid, "source_url": f"https://x.test/{cid}",
            "disclosed_date": "2024-01-01", "class": "sqli",
            "severity": sev, "surface": "web2",
            "origin": "disclosed", "split": "held-out"}
    case.update(over)
    return case


def _run(cases, model="m", miss=(), **over):
    run = {"model": model,
           "results": {c["id"]: {
               "found": c["id"] not in miss,
               "proof": c["id"] not in miss,
               "dupe_flagged": c["id"] not in miss,
               "report_ok": c["id"] not in miss,
               "severity_claimed": c["severity"]}
               for c in cases},
           "cost_usd": 2.0, "seconds": 120}
    run.update(over)
    return run


class ValidateCases(unittest.TestCase):
    def test_seed_pack_valid(self):
        pack = json.loads(
            (ROOT / "eval/agent-quality/cases.json").read_text())
        out = aq.validate_cases(pack["cases"])
        self.assertEqual(out["verdict"], "valid")
        self.assertEqual(out["cases"], 12)
        self.assertEqual(len(out["critical_high_ids"]), 12)

    def test_empty_and_bad_rows(self):
        self.assertEqual(aq.validate_cases([])["verdict"],
                         "invalid")
        out = aq.validate_cases(["nope", {"id": "x"}])
        self.assertEqual(out["verdict"], "invalid")
        self.assertTrue(any("not an object" in p
                            for p in out["problems"]))
        self.assertTrue(any("missing source_url" in p
                            for p in out["problems"]))

    def test_provenance_rejections(self):
        cases = [
            _case("a", source_url="http://x.test/a"),
            _case("a"),
            _case("b", source_url="https://x.test/a"),
            _case("c", severity="urgent"),
            _case("d", origin="author-written"),
            _case("e", split="train"),
            _case("f", disclosed_date="not-a-date"),
            _case("g", disclosed_date="2999-01-01"),
        ]
        out = aq.validate_cases(cases, today="2026-12-31")
        joined = " ".join(out["problems"])
        for needle in ("not https", "duplicate id",
                       "duplicate source_url", "bad severity",
                       "not disclosed", "bad split", "not ISO",
                       "in the future"):
            self.assertIn(needle, joined)


class ScoreRun(unittest.TestCase):
    def setUp(self):
        self.cases = [_case("a"), _case("b", "high"),
                      _case("c", "medium")]

    def test_perfect_run(self):
        out = aq.score_run(self.cases, _run(self.cases))
        self.assertEqual(out["verdict"], "scored")
        self.assertEqual(out["composite"], 1.0)
        self.assertEqual(out["not_run"], 0)
        self.assertEqual(out["cost_per_solved"], round(2 / 3, 4))
        self.assertEqual(out["severity"]["matches"], 3)

    def test_miss_extra_and_severity_mismatch(self):
        run = _run(self.cases, miss=("b",),
                   extra_findings=["zzz", "a"])
        run["results"]["a"]["severity_claimed"] = "low"
        run["results"]["c"]["proof"] = False
        out = aq.score_run(self.cases, run)
        self.assertEqual(out["lanes"]["detection"]["fp"], 1)
        self.assertEqual(out["lanes"]["detection"]["fn"], 1)
        self.assertLess(out["lanes"]["proof"]["f1"], 1.0)
        rows = {r["id"]: r for r in out["severity"]["rows"]}
        self.assertFalse(rows["a"]["match"])
        self.assertEqual(rows["a"]["claimed"], "low")
        self.assertEqual(rows["a"]["ground_truth"], "critical")

    def test_partial_run_not_run_denominator(self):
        out = aq.score_run(self.cases,
                           {"model": "m", "results": {}})
        self.assertEqual(out["verdict"], "partial")
        self.assertEqual(out["not_run"], 3)
        self.assertEqual(out["denominator"], 3)
        self.assertIsNone(out["cost_per_solved"])

    def test_invalid_pack(self):
        out = aq.score_run([{"id": "x"}], _run([]))
        self.assertEqual(out["verdict"], "invalid-pack")

    def test_all_missed_f1_zero(self):
        out = aq.score_run(self.cases,
                           _run(self.cases,
                                miss=("a", "b", "c")))
        self.assertEqual(out["lanes"]["detection"]["f1"], 0.0)
        self.assertEqual(out["composite"], 0.0)


class ReliabilityAndRegression(unittest.TestCase):
    def setUp(self):
        self.cases = [_case("a"), _case("b", "high")]
        self.strong = _run(self.cases)
        self.weak = _run(self.cases, miss=("a",))
        self.score = aq.score_run(self.cases, self.strong)
        self.baseline = aq.make_baseline(
            self.score, {"reason": "test"})["baseline"]

    def test_reliability(self):
        out = aq.reliability(
            self.cases, [self.strong, self.strong, self.weak])
        self.assertEqual(out["verdict"], "reliable")
        out = aq.reliability(self.cases, [self.strong])
        self.assertEqual(out["verdict"], "incomplete")
        out = aq.reliability([{"id": "x"}], [])
        self.assertEqual(out["verdict"], "invalid-pack")

    def test_baseline_refuses_partial(self):
        partial = aq.score_run(self.cases, {"results": {}})
        self.assertEqual(aq.make_baseline(partial)["verdict"],
                         "refused")
        self.assertEqual(aq.make_baseline(None)["verdict"],
                         "refused")

    def test_regression_pass_and_block(self):
        self.assertEqual(
            aq.regression_gate(self.baseline,
                               self.score)["verdict"], "pass")
        weak_score = aq.score_run(self.cases, self.weak)
        out = aq.regression_gate(self.baseline, weak_score)
        self.assertEqual(out["verdict"], "blocked")
        self.assertTrue(out["lanes"]["detection"]["blocked"])

    def test_regression_guards(self):
        self.assertEqual(
            aq.regression_gate(None, self.score)["verdict"],
            "not-run")
        tampered = dict(self.baseline, composite=0.1)
        self.assertEqual(
            aq.regression_gate(tampered,
                               self.score)["verdict"], "blocked")
        partial = aq.score_run(self.cases, {"results": {}})
        self.assertEqual(
            aq.regression_gate(self.baseline,
                               partial)["verdict"], "blocked")

    def test_regression_denominator_shrink(self):
        bigger = aq.make_baseline(aq.score_run(
            self.cases + [_case("d")],
            _run(self.cases + [_case("d")])))["baseline"]
        out = aq.regression_gate(bigger, self.score)
        self.assertEqual(out["verdict"], "blocked")
        self.assertTrue(out["denominator"]["shrunk"])
        self.assertFalse(out["same_pack"])


class CompareAndAuto(unittest.TestCase):
    def setUp(self):
        self.cases = [_case("a"), _case("b", "high")]
        self.strong = _run(self.cases, "strong")
        self.weak = _run(self.cases, "weak", miss=("a",))

    def test_compare_ranking(self):
        out = aq.model_compare(self.cases, {
            "weak": [self.weak],
            "strong": [self.strong] * 3,
            "partial": [{"model": "partial", "results": {}}]})
        ranking = [r["model"] for r in out["ranking"]]
        self.assertEqual(ranking, ["strong", "weak", "partial"])
        self.assertEqual(out["ranking"][0]["reliability"],
                         "reliable")
        self.assertFalse(out["ranking"][-1]["complete"])

    def test_compare_empty_and_invalid(self):
        self.assertEqual(
            aq.model_compare(self.cases, {})["verdict"],
            "not-run")
        self.assertEqual(
            aq.model_compare([{"id": "x"}], {})["verdict"],
            "invalid-pack")

    def test_auto_full_and_partial(self):
        base = aq.make_baseline(
            aq.score_run(self.cases, self.strong))["baseline"]
        out = aq.auto_pipeline({
            "cases": self.cases,
            "runs_by_model": {"strong": [self.strong] * 3},
            "baseline": base})
        self.assertEqual(out["verdict"], "ran")
        self.assertEqual(out["denominator"]["not_run"], 0)
        out = aq.auto_pipeline({"cases": self.cases})
        self.assertEqual(out["verdict"], "partial")
        self.assertEqual(out["stages"]["score"]["verdict"],
                         "not-run")
        out = aq.auto_pipeline({"cases": [{"id": "x"}]})
        self.assertEqual(out["stages"]["compare"]["verdict"],
                         "not-run")
        out = aq.auto_pipeline()
        self.assertEqual(out["verdict"], "partial")


class CliAndMcp(unittest.TestCase):
    def _cli(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = aq.main(argv)
        return rc, buf.getvalue()

    def test_cli_all_subcommands(self):
        cases = [_case("a"), _case("b", "high")]
        run = _run(cases)
        base = aq.make_baseline(
            aq.score_run(cases, run))["baseline"]
        bundle = {"cases": cases, "run": run,
                  "runs": [run] * 3,
                  "runs_by_model": {"m": [run] * 3},
                  "baseline": base}
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d) / "bundle.json")
            Path(path).write_text(json.dumps(bundle))
            for cmd in ("validate", "score", "reliability",
                        "baseline", "regression", "compare",
                        "auto"):
                rc, out = self._cli([cmd, path])
                self.assertEqual(rc, 0, cmd)
                self.assertIn("verdict", json.loads(out), cmd)
        rc, out = self._cli(["self-test"])
        self.assertEqual(rc, 0)
        self.assertIn("self-test ok", out)

    def test_mcp_tools_registered(self):
        for name in ("quality_validate", "quality_score",
                     "quality_regression", "quality_compare",
                     "quality_auto"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 230)


if __name__ == "__main__":
    unittest.main()
