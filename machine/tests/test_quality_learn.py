import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_quality as aq  # noqa: E402
import humanize_learn as hl  # noqa: E402
import mcp_server  # noqa: E402
import quality_learn as ql  # noqa: E402
import stitch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def _case(cid, sev="critical"):
    return {"id": cid, "source_url": f"https://x.test/{cid}",
            "disclosed_date": "2024-01-01", "class": "sqli",
            "severity": sev, "surface": "web2",
            "origin": "disclosed", "split": "held-out"}


def _run(cases, model="m", miss=(), proof_miss=(), **over):
    run = {"model": model,
           "results": {c["id"]: {
               "found": c["id"] not in miss,
               "proof": c["id"] not in miss
               and c["id"] not in proof_miss,
               "dupe_flagged": c["id"] not in miss,
               "report_ok": c["id"] not in miss,
               "severity_claimed": c["severity"]}
               for c in cases},
           "cost_usd": 1.0, "seconds": 60}
    run.update(over)
    return run


class QualityLearnTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.ledger = str(Path(self.dir.name) / "ledger.jsonl")
        self.cases = [_case("a"), _case("b", "high"),
                      _case("c", "high"), _case("d", "medium")]

    def tearDown(self):
        self.dir.cleanup()

    def test_weak_lane_gap_and_recall_by_weakness(self):
        weak = _run(self.cases, proof_miss=("a", "b", "c"))
        out = ql.record_run(self.ledger, self.cases, weak,
                            context="proof web2")
        self.assertTrue(out["ok"])
        signals = {x["signal"] for x in out["lessons"]}
        self.assertIn("proof-below-bar", signals)
        rec = ql.recall(self.ledger, "next hunt")
        self.assertEqual(rec["weakness_source"],
                         "latest-scored-run")
        self.assertEqual(rec["lessons"][0]["lane"], "proof")
        self.assertGreater(rec["lane_weakness"]["proof"], 0.5)

    def test_clean_sweep_and_weakest_lane(self):
        out = ql.record_run(self.ledger, self.cases,
                            _run(self.cases))
        signals = {x["signal"] for x in out["lessons"]}
        self.assertIn("all-lanes-clean", signals)
        score = aq.score_run(
            self.cases, _run(self.cases, proof_miss=("a",)))
        lessons = ql.lessons_from_score(score)
        self.assertIn("proof-weakest",
                      {x["signal"] for x in lessons})

    def test_baseline_drop_win_and_gate_block(self):
        strong = aq.score_run(self.cases, _run(self.cases))
        baseline = aq.make_baseline(strong)["baseline"]
        weak = _run(self.cases, miss=("a", "b"))
        out = ql.record_run(self.ledger, self.cases, weak,
                            baseline=baseline)
        signals = {x["signal"] for x in out["lessons"]}
        self.assertIn("detection-regression", signals)
        self.assertIn("composite-regression", signals)
        self.assertIn("regression-blocked", signals)
        self.assertEqual(out["gate"]["verdict"], "blocked")
        st = ql.stats(self.ledger)
        self.assertEqual(st["gate_blocks"], 1)

        weak_score = aq.score_run(self.cases, weak)
        low_base = aq.make_baseline(weak_score)["baseline"]
        out = ql.record_run(self.ledger, self.cases,
                            _run(self.cases), baseline=low_base)
        signals = {x["signal"] for x in out["lessons"]}
        self.assertIn("detection-improved", signals)
        self.assertIn("composite-improved", signals)
        self.assertIn("regression-pass", signals)
        self.assertEqual(ql.stats(self.ledger)["gate_passes"], 1)

    def test_record_regression_standalone(self):
        strong = aq.score_run(self.cases, _run(self.cases))
        baseline = aq.make_baseline(strong)["baseline"]
        weak_score = aq.score_run(
            self.cases, _run(self.cases, miss=("a",)))
        out = ql.record_regression(self.ledger, baseline,
                                   weak_score)
        self.assertEqual(out["gate"]["verdict"], "blocked")
        self.assertEqual(out["lessons"][0]["signal"],
                         "regression-blocked")
        out = ql.record_regression(self.ledger, None, None)
        self.assertEqual(out["lessons"][0]["signal"],
                         "gate-not-run")
        self.assertEqual(ql.lessons_from_gate(None), [])

    def test_pending_partial_not_run_excluded(self):
        ql.record_run(self.ledger,
                      score={"verdict": "pending",
                             "model": "m"})
        ql.record_run(self.ledger)
        partial = {"model": "m",
                   "results": {"a": {"found": True}}}
        out = ql.record_run(self.ledger, self.cases, partial)
        self.assertIn("partial-run",
                      {x["signal"] for x in out["lessons"]})
        ql.record_run(self.ledger, self.cases,
                      _run(self.cases))
        st = ql.stats(self.ledger)
        self.assertEqual(st["scored_denominator"], 1)
        self.assertEqual(st["partial_excluded"], 1)
        self.assertEqual(st["pending_excluded"], 1)
        self.assertEqual(st["not_run_excluded"], 1)
        self.assertEqual(st["composite_latest"], 1.0)
        self.assertEqual(ql.lessons_from_score(
            {"verdict": "pending"}), [])
        self.assertEqual(ql.lessons_from_score(
            {"verdict": "invalid-pack"}), [])

    def test_severity_verbatim_and_false_positives(self):
        run = _run(self.cases, extra_findings=["zzz"])
        run["results"]["a"]["severity_claimed"] = "Low-ish"
        out = ql.record_run(self.ledger, self.cases, run)
        by_signal = {x["signal"]: x for x in out["lessons"]}
        self.assertIn("severity-mismatch", by_signal)
        self.assertIn("'Low-ish'",
                      by_signal["severity-mismatch"]["detail"])
        self.assertIn("detection-false-positives", by_signal)
        rows = hl.load_ledger(self.ledger)
        run_row = [r for r in rows
                   if r["record"] == "quality-run"][0]
        claimed = {r["id"]: r["claimed"]
                   for r in run_row["severity"]["rows"]}
        self.assertEqual(claimed["a"], "Low-ish")
        st = ql.stats(self.ledger)
        self.assertEqual(st["severity_of"], 4)
        self.assertEqual(st["severity_matches"], 3)

    def test_masking_refusal_and_repo_guard(self):
        marker = "-----" + "BEGIN" + " PRIVATE KEY-----"
        out = ql.record_run(
            self.ledger, self.cases,
            _run(self.cases, proof_miss=("a", "b", "c")),
            context="mail hunter@example.com " + marker)
        self.assertGreaterEqual(out["refused"], 1)
        blob = Path(self.ledger).read_text()
        self.assertNotIn("hunter@example.com", blob)
        self.assertNotIn("PRIVATE KEY", blob)
        inside = str(ROOT / "quality-ledger.jsonl")
        out = ql.record_run(inside, self.cases,
                            _run(self.cases))
        self.assertFalse(out["ok"])
        self.assertIn("outside the repo", out["error"])
        self.assertFalse(Path(inside).exists())
        out = ql.record_regression(inside, None, None)
        self.assertFalse(out["ok"])

    def test_invalid_pack_stores_nothing(self):
        out = ql.record_run(self.ledger, [{"id": "x"}],
                            _run([]))
        self.assertFalse(out["ok"])
        self.assertEqual(out["verdict"], "invalid-pack")
        self.assertEqual(hl.load_ledger(self.ledger), [])

    def test_promote_recurring_to_proposals(self):
        weak = _run(self.cases, proof_miss=("a", "b", "c"))
        for _ in range(3):
            ql.record_run(self.ledger, self.cases, weak)
        prop = ql.promote(self.ledger)
        self.assertTrue(prop["proposals"])
        targets = {p["target"] for p in prop["proposals"]}
        self.assertIn("BENCHMARK.md", targets)
        self.assertIn("owner decision",
                      prop["proposals"][0]["merge"])
        self.assertGreaterEqual(prop["proposals"][0]["seen"], 3)

        report_weak = _run(self.cases)
        for row in report_weak["results"].values():
            row["report_ok"] = False
        ledger2 = str(Path(self.dir.name) / "l2.jsonl")
        for _ in range(3):
            ql.record_run(ledger2, self.cases, report_weak)
        targets = {p["target"]
                   for p in ql.promote(ledger2)["proposals"]}
        self.assertIn("DESIGN.md", targets)

    def test_recall_provided_lanes_and_empty(self):
        rec = ql.recall(self.ledger, "proof")
        self.assertEqual(rec["lessons"], [])
        self.assertEqual(rec["weakness_source"], "none")
        ql.record_run(self.ledger, self.cases,
                      _run(self.cases, proof_miss=("a", "b")))
        rec = ql.recall(self.ledger, "dupe",
                        lanes={"dupe": 0.1, "proof": 0.9})
        self.assertEqual(rec["weakness_source"], "provided")
        self.assertAlmostEqual(rec["lane_weakness"]["dupe"], 0.9)
        rec = ql.recall(self.ledger, "", lanes=["proof"])
        self.assertEqual(rec["lane_weakness"], {"proof": 1.0})

    def test_auto_pipeline_paths(self):
        out = ql.auto_pipeline({"ledger": self.ledger})
        self.assertEqual(out["record"]["verdict"], "not-run")
        self.assertEqual(out["stats"]["runs"], 0)
        out = ql.auto_pipeline({
            "ledger": self.ledger, "cases": self.cases,
            "run": _run(self.cases, proof_miss=("a", "b", "c")),
            "context": "proof web2"})
        self.assertTrue(out["record"]["ok"])
        self.assertTrue(out["recall"]["lessons"])
        strong = aq.score_run(self.cases, _run(self.cases))
        baseline = aq.make_baseline(strong)["baseline"]
        weak_score = aq.score_run(
            self.cases, _run(self.cases, miss=("a",)))
        out = ql.auto_pipeline({
            "ledger": self.ledger, "baseline": baseline,
            "current": weak_score})
        self.assertEqual(out["record"]["gate"]["verdict"],
                         "blocked")

    def test_cli_all_subcommands(self):
        strong = aq.score_run(self.cases, _run(self.cases))
        baseline = aq.make_baseline(strong)["baseline"]
        bundle = {"cases": self.cases,
                  "run": _run(self.cases,
                              proof_miss=("a", "b", "c")),
                  "baseline": baseline,
                  "current": aq.score_run(
                      self.cases,
                      _run(self.cases, miss=("a",))),
                  "context": "proof web2"}
        path = str(Path(self.dir.name) / "bundle.json")
        Path(path).write_text(json.dumps(bundle))

        def cli(argv):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ql.main(argv)
            return rc, buf.getvalue()

        rc, out = cli(["record", self.ledger, path])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["ok"])
        rc, out = cli(["record-gate", self.ledger, path,
                       "--context", "gate"])
        self.assertEqual(json.loads(out)["gate"]["verdict"],
                         "blocked")
        rc, out = cli(["recall", self.ledger, "proof",
                       "--lane", "proof", "--limit", "3"])
        self.assertTrue(json.loads(out)["lessons"])
        rc, out = cli(["stats", self.ledger])
        self.assertEqual(json.loads(out)["scored_denominator"],
                         1)
        rc, out = cli(["promote", self.ledger])
        self.assertIn("proposals", json.loads(out))
        rc, out = cli(["self-test"])
        self.assertEqual(rc, 0)
        self.assertIn("self-test ok", out)

    def test_mcp_and_stitch_wiring(self):
        for name in ("quality_learn_record",
                     "quality_learn_recall",
                     "quality_learn_promote",
                     "quality_learn_auto"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 307)
        self.assertIn("quality_learn",
                      stitch.lanes_for_phase("peer-review"))
        self.assertEqual(
            stitch.LANE_REGISTRY["quality_learn"]["module"],
            "machine/quality_learn.py")

    def test_gate_and_baseline_edge_shapes(self):
        gate = {"verdict": "blocked", "reason": "proof fell",
                "lanes": {"proof": {"blocked": True},
                          "dupe": {"blocked": False},
                          "report": "flat"}}
        lessons = ql.lessons_from_gate(gate, "ctx")
        self.assertEqual(lessons[0]["lane"], "proof")
        self.assertIn("proof fell", lessons[0]["detail"])
        score = {"verdict": "scored", "composite": None,
                 "denominator": 4, "not_run": 0,
                 "lanes": {lane: {"f1": 1.0}
                           for lane in ql.LANES}}
        baseline = {"lanes": {"proof": None}, "composite": 0.5}
        signals = {x["signal"] for x in
                   ql.lessons_from_score(score, baseline)}
        self.assertIn("all-lanes-clean", signals)
        self.assertNotIn("composite-regression", signals)
        baseline = {"lanes": {}, "composite": None}
        ql.lessons_from_score(score, baseline)

    def test_mcp_tools_callable_and_stitch_cli(self):
        record = mcp_server.TOOLS["quality_learn_record"][0]
        out = record({"ledger": self.ledger,
                      "cases": self.cases,
                      "run": _run(self.cases)})
        self.assertTrue(out["ok"])
        recall = mcp_server.TOOLS["quality_learn_recall"][0]
        self.assertTrue(recall({"ledger": self.ledger,
                                "context": "proof"})["lessons"])
        promote = mcp_server.TOOLS["quality_learn_promote"][0]
        self.assertIn("proposals",
                      promote({"ledger": self.ledger}))
        auto = mcp_server.TOOLS["quality_learn_auto"][0]
        self.assertIn("stats", auto({"bundle": {
            "ledger": self.ledger}}))
        self.assertTrue(stitch.self_test()["ok"])
        for argv in (["lanes"], ["quality"],
                     ["validate-preset"], ["self-test"],
                     ["route", "--phase", "hunt",
                      "--surface", "solidity vault",
                      "--limit", "3"]):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(stitch.main(argv), 0, argv)
            self.assertTrue(buf.getvalue().strip(), argv)
        summary = stitch.quality_summary()
        self.assertEqual(summary["thin"] + summary["standard"]
                         + summary["deep"], summary["skills"])
        self.assertGreater(summary["skills"], 600)


if __name__ == "__main__":
    unittest.main()
