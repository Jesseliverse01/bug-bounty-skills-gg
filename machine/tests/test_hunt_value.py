import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bug_map  # noqa: E402
import egress_guard  # noqa: E402
import hunt_value as hv  # noqa: E402
import repro_gate  # noqa: E402
import scopeguard  # noqa: E402


class ToolLaneTests(unittest.TestCase):
    def test_catalog_lanes_and_licenses(self):
        self.assertEqual(hv.tool_catalog()["count"], 13)
        self.assertEqual(hv.tool_catalog("web2")["count"], 8)
        self.assertEqual(hv.tool_catalog("web3")["count"], 5)
        names = {t["name"] for t in hv.tool_catalog()["tools"]}
        self.assertTrue({"nuclei", "foundry", "slither",
                         "echidna", "heimdall"} <= names)
        for tool in hv.tool_catalog()["tools"]:
            self.assertTrue(tool["repo"].startswith(
                "https://github.com/"))
            self.assertEqual(tool["status"], "lead-source")

    def test_plan_scope_fail_closed(self):
        plan = hv.tool_plan("httpx", "https://app.example.com",
                            ["app.example.com"])
        self.assertTrue(plan["ok"])
        self.assertFalse(plan["shell"])
        self.assertIn("https://app.example.com", plan["argv"])
        self.assertFalse(hv.tool_plan(
            "httpx", "https://app.example.com")["ok"])
        self.assertFalse(hv.tool_plan(
            "httpx", "https://other.example.com",
            ["app.example.com"])["ok"])
        self.assertFalse(hv.tool_plan("nope", "x", ["x"])["ok"])
        self.assertFalse(hv.tool_plan("nuclei", "",
                                      ["a.example.com"])["ok"])

    def test_plan_web3_and_subprocess_only(self):
        plan = hv.tool_plan("slither", "contracts/Vault.sol")
        self.assertTrue(plan["ok"])
        self.assertTrue(plan["subprocess_only"])
        self.assertEqual(plan["license"], "AGPL-3.0")
        sub = hv.tool_plan("subfinder", "example.com",
                           ["example.com"])
        self.assertIn("example.com", sub["argv"])

    def test_normalize_shapes_and_severity_verbatim(self):
        out = hv.normalize_leads("nuclei", json.dumps(
            {"template-id": "t1", "matched-at": "https://a/b",
             "info": {"name": "Thing",
                      "severity": "High"}}) + "\nnot json\n")
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["findings"], 0)
        self.assertEqual(out["leads"][0]["claimed_severity"],
                         "High")
        self.assertEqual(out["leads"][0]["next_gate"],
                         "evidence verifier canary")
        web3 = hv.normalize_leads("slither", {"results": [
            {"check": "reentrancy", "impact": "High"}]})
        self.assertEqual(web3["leads"][0]["next_gate"],
                         "fork proof record")
        self.assertFalse(hv.normalize_leads("nope", [])["ok"])
        self.assertEqual(hv.normalize_leads(
            "httpx", ["host-a", 42])["count"], 1)
        self.assertEqual(hv.normalize_leads(
            "httpx", None)["count"], 0)


class SemanticDupeTests(unittest.TestCase):
    def test_reworded_root_cause_matches(self):
        out = hv.semantic_dupe(
            {"title": "Unauthenticated attacker drains vault "
                      "balance, missing-check on withdraw"},
            [{"title": "Anyone can withdraw vault funds, "
                       "unchecked withdrawal"},
             {"title": "Reflected XSS in search parameter"}])
        self.assertIn(out["verdict"],
                      ("duplicate-likely", "differentiate"))
        self.assertFalse(out["auto_skip"])
        self.assertGreater(out["matches"][0]["score"],
                           out["matches"][1]["score"])

    def test_empty_corpus_incomplete_not_clean(self):
        out = hv.semantic_dupe({"title": "SSRF in webhook"}, [])
        self.assertEqual(out["verdict"], "incomplete")
        self.assertEqual(out["corpus_size"], 0)

    def test_distinct_and_fingerprint_stable(self):
        cand = {"title": "Oracle price manipulation drains pool"}
        fp1 = hv.root_cause_fingerprint(cand)
        fp2 = hv.root_cause_fingerprint(dict(cand))
        self.assertEqual(fp1["signature"], fp2["signature"])
        self.assertIn("oracle", fp1["classes"])
        out = hv.semantic_dupe(cand, [
            {"title": "Clickjacking on settings page frame"}])
        self.assertEqual(out["verdict"], "distinct")


class CompactionGraphTests(unittest.TestCase):
    def test_compaction_pins_and_counts_dropped(self):
        events = [
            {"kind": "scope", "text": "scope a.example.com"},
            {"kind": "decision", "text": "hunt authz first"},
            {"kind": "severity", "text": "claimed High verbatim"},
            {"kind": "note", "text": "browser lane NOT RUN"},
            {"kind": "note", "text": "y" * 900},
            {"kind": "note", "text": "critical proof canary"},
            {"kind": "bogus", "text": ""},
            "not-a-dict",
        ]
        out = hv.compact_context(events, budget_chars=300)
        self.assertEqual(out["pinned_count"], 4)
        self.assertEqual(out["total_events"], 7)
        self.assertGreaterEqual(out["dropped_count"], 1)
        pinned_text = " ".join(e["text"] for e in out["pinned"])
        self.assertIn("claimed High verbatim", pinned_text)
        self.assertIn("NOT RUN", pinned_text)

    def test_graph_one_page(self):
        out = hv.surface_graph({
            "hosts": ["a.example.com"],
            "endpoints": [{"url": "https://a.example.com/x"}]
                         + [f"https://a.example.com/{i}"
                            for i in range(25)],
            "lanes_tried": ["nuclei"],
            "lanes_open": ["dalfox", "ffuf"],
            "leads": [{"title": "lead one",
                       "status": "lead-unverified"},
                      "lead two"],
            "decisions": ["authz home first"]})
        self.assertEqual(out["endpoints"], 26)
        self.assertIn("counted not hidden", out["page"])
        self.assertIn("authz home first", out["page"])
        empty = hv.surface_graph(None)
        self.assertIn("NOT RUN", empty["page"])


class PipelineRoutingTests(unittest.TestCase):
    def test_pipeline_denominator_and_no_submit(self):
        out = hv.recorded_pipeline({"stages": {
            "precheck": {"status": "done", "detail": "ok"},
            "hunt": {"status": "blocked"},
            "draft": {"status": "done"}}})
        self.assertEqual(out["done"], 3)
        self.assertEqual(out["not_run"], 6)
        self.assertFalse(out["complete"])
        self.assertEqual(out["stops_at"], "draft")
        self.assertFalse(hv.recorded_pipeline(
            {"stages": {"submit": {"status": "done"}}})["ok"])
        full = hv.recorded_pipeline({"stages": {
            s: {"status": "done"} for s in hv.PIPELINE_STAGES}})
        self.assertTrue(full["complete"])

    def test_ledger_chain_and_repo_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = str(Path(tmp) / "stages.jsonl")
            self.assertTrue(hv.record_stage(
                ledger, "precheck", "done", "corpus")["ok"])
            self.assertTrue(hv.record_stage(
                ledger, "draft", "done")["ok"])
            verified = hv.verify_ledger(ledger)
            self.assertTrue(verified["ok"])
            self.assertEqual(verified["records"], 2)
            self.assertFalse(hv.record_stage(
                ledger, "submit", "done")["ok"])
            path = Path(ledger)
            path.write_text(path.read_text().replace(
                "corpus", "tampered"))
            self.assertFalse(hv.verify_ledger(ledger)["ok"])
        self.assertFalse(hv.record_stage(
            str(hv.REPO_ROOT / "x.jsonl"), "draft",
            "done")["ok"])
        self.assertFalse(hv.verify_ledger(
            "/nonexistent-dir-xyz/stages.jsonl")["ok"])

    def test_model_routing_measured_beats_default(self):
        route = hv.model_route("swarm")
        self.assertEqual(route["basis"], "default-unmeasured")
        self.assertIn("qwen", route["model"])
        measured = hv.model_route(
            "brain", {"model-a": 0.5, "model-b": 0.9,
                      "junk": "x"})
        self.assertEqual(measured["model"], "model-b")
        self.assertFalse(hv.model_route("nope")["ok"])
        for lane in hv.MODEL_ROUTES:
            self.assertTrue(hv.model_route(lane)["ok"])

    def test_auto_pipeline_not_run_honest(self):
        out = hv.auto_pipeline({})
        self.assertEqual(out["plan"]["status"], "NOT RUN")
        self.assertEqual(out["dupe"]["status"], "NOT RUN")
        self.assertEqual(out["pipeline"]["not_run"], 9)
        filled = hv.auto_pipeline({
            "tool": "nuclei", "target": "https://a.example.com",
            "scope_hosts": ["a.example.com"],
            "candidate": {"title": "SSRF webhook"},
            "corpus": [], "events": [], "surface": {}})
        self.assertTrue(filled["plan"]["ok"])
        self.assertEqual(filled["dupe"]["verdict"],
                         "incomplete")


class CliTests(unittest.TestCase):
    def _run(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = hv.main(argv)
        return code, json.loads(buf.getvalue())

    def test_cli_all_commands(self):
        code, out = self._run(["tools", "--lane", "web2"])
        self.assertEqual((code, out["count"]), (0, 8))
        code, out = self._run(
            ["plan", "nuclei", "https://a.example.com",
             "--scope", "a.example.com"])
        self.assertTrue(out["ok"])
        code, out = self._run(["route", "brain"])
        self.assertEqual(out["basis"], "default-unmeasured")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "rec.json").write_text(
                '{"title": "lead", "severity": "Low"}\n')
            code, out = self._run(
                ["normalize", "httpx", str(tmp / "rec.json")])
            self.assertEqual(out["count"], 1)
            (tmp / "cand.json").write_text(json.dumps(
                {"title": "SSRF in webhook endpoint"}))
            (tmp / "corpus.json").write_text(json.dumps(
                [{"title": "SSRF via webhook parameter"}]))
            code, out = self._run(
                ["dupe", str(tmp / "cand.json"),
                 str(tmp / "corpus.json")])
            self.assertIn("verdict", out)
            (tmp / "events.json").write_text(json.dumps(
                [{"kind": "scope", "text": "a.example.com"}]))
            code, out = self._run(
                ["compact", str(tmp / "events.json"),
                 "--budget", "100"])
            self.assertEqual(out["pinned_count"], 1)
            (tmp / "surface.json").write_text(json.dumps(
                {"hosts": ["a.example.com"]}))
            code, out = self._run(
                ["graph", str(tmp / "surface.json")])
            self.assertEqual(out["hosts"], 1)
            (tmp / "bundle.json").write_text(json.dumps(
                {"stages": {"draft": {"status": "done"}}}))
            code, out = self._run(
                ["pipeline", str(tmp / "bundle.json")])
            self.assertEqual(out["done"], 1)
            ledger = str(tmp / "stages.jsonl")
            code, out = self._run(
                ["record", ledger, "draft", "done"])
            self.assertTrue(out["ok"])
            code, out = self._run(["verify-ledger", ledger])
            self.assertEqual(out["records"], 1)
            (tmp / "scores.json").write_text(json.dumps(
                {"model-a": 0.9}))
            code, out = self._run(
                ["route", "brain", "--scores",
                 str(tmp / "scores.json")])
            self.assertEqual(out["model"], "model-a")
            code, out = self._run(["auto"])
            self.assertEqual(out["pipeline"]["not_run"], 9)


class CoverageBoostTests(unittest.TestCase):
    """Thin modules from the quality gap list get real tests."""

    def test_egress_dial_plan_paths(self):
        rules = scopeguard.Scope.from_text("app.example.com")
        ok = egress_guard.dial_plan(
            "app.example.com", rules,
            resolver=lambda h: ["93.184.216.34"])
        self.assertEqual(ok["verdict"], "dial-pinned")
        self.assertEqual(ok["kernel_jail"], "NOT RUN")
        refused = egress_guard.dial_plan(
            "other.example.com", rules,
            resolver=lambda h: ["93.184.216.34"])
        self.assertEqual(refused["verdict"], "refused")
        empty = egress_guard.dial_plan(
            "app.example.com", rules, resolver=lambda h: [])
        self.assertEqual(empty["stage"], "resolve")
        boom = egress_guard.dial_plan(
            "app.example.com", rules,
            resolver=lambda h: (_ for _ in ()).throw(
                OSError("dns down")))
        self.assertEqual(boom["verdict"], "refused")
        calls = {"n": 0}

        def rebinding(host):
            calls["n"] += 1
            return ["93.184.216.34"] if calls["n"] == 1 \
                else ["93.184.216.35"]

        rebound = egress_guard.dial_plan(
            "app.example.com", rules, resolver=rebinding)
        self.assertEqual(rebound["stage"], "rebinding")
        special = egress_guard.dial_plan(
            "app.example.com", rules,
            resolver=lambda h: ["127.0.0.1"])
        self.assertEqual(special["verdict"], "refused")

    def test_repro_gate_paths(self):
        good = {
            "finder": "agent-a", "reproducer": "agent-b",
            "fresh_context": True,
            "attack_run": {"exit_code": 0,
                           "effect_observed": True,
                           "output_sha256": "a" * 64},
            "control_run": {"exit_code": 0,
                            "effect_observed": False,
                            "output_sha256": "b" * 64},
            "poc_sha256": "c" * 64}
        verdict = repro_gate.evaluate(good)
        self.assertIn(verdict["verdict"],
                      ("confirmed", "pass", "reproduced"))
        same = dict(good, reproducer="agent-a")
        self.assertNotEqual(
            repro_gate.evaluate(same)["verdict"],
            verdict["verdict"])
        empty = repro_gate.evaluate({})
        self.assertIn(empty["verdict"],
                      ("incomplete", "not-run", "not-confirmed"))
        with self.assertRaises(ValueError):
            repro_gate.evaluate("nope")
        auto = repro_gate.auto_pipeline(finding=good)
        self.assertIsInstance(auto, dict)

    def test_bug_map_paths(self):
        catalog = bug_map.catalog()
        self.assertEqual(catalog["classic"], 35)
        self.assertEqual(catalog["modern"], 35)
        mapped = bug_map.map_surface(
            "login session cookie jwt token auth endpoint")
        self.assertEqual(mapped["denominator"], 70)
        self.assertGreater(mapped["homes_with_signal"], 0)
        empty = bug_map.pre_hunt_check(["idor"], [])
        self.assertEqual(empty["verdict"], "incomplete")
        known = bug_map.pre_hunt_check(
            ["idor"], [{"title": "idor broken access control "
                                 "on account endpoint"}])
        self.assertIn(known["areas"][0]["verdict"],
                      ("skip-known", "hunt-differentiate",
                       "hunt"))
        auto = bug_map.auto_pipeline(
            {"surface": "graphql endpoint introspection",
             "known_records": []})
        self.assertIn("map", auto)


if __name__ == "__main__":
    unittest.main()
