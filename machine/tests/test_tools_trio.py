"""Tests for har_client, episodic_memory, approval_replay and
the three bug fixes found by the coverage push."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import approval_replay  # noqa: E402
import episodic_memory  # noqa: E402
import har_client  # noqa: E402
from ai_slop_lint import lint  # noqa: E402
from human_report import build  # noqa: E402
from jsast import analyze  # noqa: E402
from privacy_gateway import PrivacyGateway, tokenize_text  # noqa: E402


class HarClientTest(unittest.TestCase):
    def test_plan_and_generate(self):
        result = har_client.plan(har_client.SAMPLE_HAR)
        self.assertEqual(result["plan"]["endpoints"], 3)
        self.assertEqual(len(result["plan"]["idor"]), 2)
        self.assertEqual(len(result["plan"]["auth_matrix"]), 3)
        code = har_client.generate_client(result["endpoints"])
        compile(code, "client.py", "exec")
        self.assertNotIn("Bearer x", code)
        self.assertIn("limit: int", code)
        self.assertIn("qty: int", code)

    def test_template_ids(self):
        path, ids = har_client.template_path(
            "/users/42/orders/550e8400-e29b-41d4-a716-446655440000")
        self.assertEqual(path, "/users/{id}/orders/{id2}")
        self.assertEqual(ids, ["id", "id2"])

    def test_self_test_and_cli(self):
        self.assertTrue(har_client.self_test()["ok"])
        with tempfile.TemporaryDirectory() as tmp:
            har = Path(tmp) / "c.har"
            har.write_text(json.dumps(har_client.SAMPLE_HAR))
            out = Path(tmp) / "client.py"
            self.assertEqual(har_client.main(
                ["generate", str(har), "--out", str(out)]), 0)
            self.assertIn("class ApiClient", out.read_text())
            self.assertEqual(har_client.main(["plan", str(har)]), 0)
            self.assertEqual(har_client.main(["self-test"]), 0)


class EpisodicMemoryTest(unittest.TestCase):
    def test_record_recall(self):
        with tempfile.TemporaryDirectory() as tmp:
            mem = str(Path(tmp) / "mem.jsonl")
            episodic_memory.record(mem, "a.com", "surface", "SSO", ts=1)
            episodic_memory.record(mem, "a.com", "dead_end", "IDOR clean",
                                   ts=2)
            got = episodic_memory.recall(mem, "a.com")
            self.assertEqual(got["episodes"], 2)
            self.assertEqual(got["do_not_repeat"], ["IDOR clean"])
            with self.assertRaises(ValueError):
                episodic_memory.record(mem, "a.com", "bogus", "x")
            self.assertEqual(episodic_memory.main(
                ["record", mem, "--target", "a.com", "--kind", "note",
                 "--text", "hi"]), 0)
            self.assertEqual(episodic_memory.main(
                ["recall", mem, "--target", "a.com"]), 0)
            self.assertEqual(episodic_memory.main(["self-test"]), 0)

    def test_recall_with_ledger(self):
        import outcome_ledger
        with tempfile.TemporaryDirectory() as tmp:
            mem = str(Path(tmp) / "mem.jsonl")
            ledger = str(Path(tmp) / "out.jsonl")
            episodic_memory.record(mem, "a.com", "surface", "SSO", ts=1)
            outcome_ledger.record(ledger, {"class": "idor",
                                           "verdict": "paid"})
            got = episodic_memory.recall(mem, "a.com", ledger)
            self.assertIn("outcome_weights", got)


class ApprovalReplayTest(unittest.TestCase):
    def test_gate_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            gate = str(Path(tmp) / "gate.json")
            req = approval_replay.request(gate, "submit",
                                          {"t": 1}, now=100)
            self.assertFalse(approval_replay.check(
                gate, req["id"], {"t": 1}, now=101)["ok"])
            approval_replay.decide(gate, req["id"], True, now=102)
            self.assertTrue(approval_replay.check(
                gate, req["id"], {"t": 1}, now=103)["ok"])
            self.assertFalse(approval_replay.check(
                gate, req["id"], {"t": 2}, now=103)["ok"])
            with self.assertRaises(ValueError):
                approval_replay.decide(gate, req["id"], True)
            with self.assertRaises(ValueError):
                approval_replay.decide(gate, "nope", True)
            self.assertFalse(approval_replay.check(
                gate, "nope", {}, now=1)["ok"])

    def test_replay_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            gate = str(Path(tmp) / "gate.json")
            log = str(Path(tmp) / "log.jsonl")
            approval_replay.log_step(log, "abc", "submit", {"t": 1}, ts=1)
            plan = approval_replay.replay(log)
            self.assertEqual(plan["steps"], 1)
            self.assertTrue(plan["dry_run"])
            self.assertEqual(approval_replay.main(["self-test"]), 0)
            self.assertEqual(approval_replay.main(
                ["request", gate, "--action", "submit",
                 "--payload", '{"t": 1}']), 0)
            rid = next(iter(json.loads(
                Path(gate).read_text())["requests"]))
            self.assertEqual(approval_replay.main(
                ["decide", gate, rid, "--approve"]), 0)
            self.assertEqual(approval_replay.main(
                ["check", gate, rid, "--payload", '{"t": 1}']), 0)
            self.assertEqual(approval_replay.main(
                ["check", gate, rid, "--payload", '{"t": 9}']), 1)
            self.assertEqual(approval_replay.main(["replay", log]), 0)


class BugFixTest(unittest.TestCase):
    def test_privacy_token_numbering(self):
        result = tokenize_text("a@x.com b@y.com a@x.com")
        self.assertEqual(result["text"],
                         "<email-1> <email-2> <email-1>")
        gw = PrivacyGateway(result["mapping"])
        self.assertEqual(gw.rehydrate(result["text"]),
                         "a@x.com b@y.com a@x.com")

    def test_jsast_jquery_call_sites(self):
        sites = analyze("$.get('/api/users'); $.post('/api/orders');"
                        " $.ajax('/api/me')")["call_sites"]
        vias = {s["via"]: s["method"] for s in sites}
        self.assertEqual(vias, {"$.get": "GET", "$.post": "POST",
                                "$.ajax": "GET"})

    def test_human_report_passes_own_lint(self):
        text = build({"title": "T", "target": "x", "summary": "s",
                      "impact": "i", "steps": ["a", "b"],
                      "negative_control": "c",
                      "severity_basis": "High because data leaks."})
        self.assertEqual(lint(text), [])


if __name__ == "__main__":
    unittest.main()
