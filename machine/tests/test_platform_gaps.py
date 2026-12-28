"""Lab tests: dashboard, packet recorder, human report + slop lint,
knowledge RAG, CLI. Local only, no live target."""
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ai_slop_lint
import dashboard
import human_report
import knowledge_rag
import packet_recorder

FINDING = {
    "title": "Invoice download returns other users' invoices",
    "target": "app.example.test",
    "summary": "Changing the invoice id in the download URL returns "
               "invoices that belong to other accounts. I confirmed "
               "this with two test accounts I control.",
    "impact": "Any signed-in user can read billing names, addresses, "
              "and amounts for every invoice in the system.",
    "steps": ["Sign in as attacker and open invoice 1001.",
              "Request /invoices/1002/download with the same session.",
              "The response contains the victim invoice PDF."],
    "negative_control": "Requesting invoice 999999 returns 404, and "
                        "the same request signed out returns 401.",
    "evidence": ["packets.jsonl step 3", "screenshot.png"],
    "severity_basis": "Cross-account billing data exposure for all "
                      "users, per the program impact table.",
}


class TestLintAndReport(unittest.TestCase):
    def test_report_clean_all_langs(self):
        for lang in ("en", "id", "zh"):
            text = human_report.build(FINDING, lang)
            self.assertEqual(ai_slop_lint.lint(text), [], lang)

    def test_lint_catches_slop(self):
        bad = ("In today's fast-paced world, this is not just a bug, "
               "but a pivotal landscape — a testament to robust design.\n"
               "- **Impact:** everything\nHope this helps!")
        rules = {f["rule"] for f in ai_slop_lint.lint(bad)}
        self.assertTrue({"not-x-but-y", "em-dash", "bold-label",
                         "staged-opener", "chatbot-residue"} <= rules)


class TestDashboard(unittest.TestCase):
    def test_render(self):
        with TemporaryDirectory() as td:
            td = Path(td)
            (td / "state.json").write_text(json.dumps(
                {"target": "app.example.test", "phase": "hunt",
                 "coverage": [{"area": "invoice API", "status": "done"}]}))
            (td / "queue.json").write_text(json.dumps({"jobs": [
                {"id": "job-1", "target": "app.example.test",
                 "status": "validated", "stages_done": ["scope"]}]}))
            (td / "findings.json").write_text(json.dumps(
                [{"title": FINDING["title"], "status": "draft",
                  "severity": "High"}]))
            ev = td / "evidence"
            ev.mkdir()
            (ev / "screenshot.png").write_bytes(b"png")
            data = dashboard.collect(str(td / "state.json"),
                                     str(td / "queue.json"),
                                     str(td / "findings.json"), str(ev))
            page = dashboard.render(data)
            for needle in ("app.example.test", "invoice API", "job-1",
                           "screenshot.png", "validated"):
                self.assertIn(needle, page)


class TestPacketRecorder(unittest.TestCase):
    def test_record_redact_verify(self):
        class Lab(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = b'{"invoice": 1002, "owner": "victim"}'
                self.send_response(200)
                self.send_header("Set-Cookie", "session=sekrit")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        lab = ThreadingHTTPServer(("127.0.0.1", 0), Lab)
        threading.Thread(target=lab.serve_forever, daemon=True).start()
        with TemporaryDirectory() as td:
            out = str(Path(td) / "packets.jsonl")
            rec = packet_recorder.Recorder(out, ["127.0.0.1"], "F-1")
            proxy = ThreadingHTTPServer(
                ("127.0.0.1", 0), packet_recorder.make_handler(rec))
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            import http.client
            conn = http.client.HTTPConnection("127.0.0.1",
                                              proxy.server_port, timeout=10)
            conn.request("GET",
                         f"http://127.0.0.1:{lab.server_port}/invoices/1002",
                         headers={"Authorization": "Bearer sekrit-token"})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
            conn.close()
            raw = Path(out).read_text()
            self.assertNotIn("sekrit", raw)
            self.assertIn("[REDACTED]", raw)
            self.assertIn('"finding": "F-1"', raw)
            self.assertTrue(packet_recorder.verify(out)["ok"])
            # Tamper breaks the chain.
            Path(out).write_text(raw.replace("victim", "attacker"))
            self.assertFalse(packet_recorder.verify(out)["ok"])
            proxy.shutdown()
            proxy.server_close()
        lab.shutdown()
        lab.server_close()

    def test_refuses_without_confirmation(self):
        self.assertEqual(packet_recorder.main(
            ["serve", "--out", "/tmp/x.jsonl"]), 2)


class TestRag(unittest.TestCase):
    def test_build_and_query(self):
        root = Path(__file__).resolve().parents[2]
        index = knowledge_rag.build(root)
        self.assertGreater(index["count"], 500)
        hits = knowledge_rag.query(index, "invoice idor download other user")
        self.assertTrue(hits)
        hits2 = knowledge_rag.query(
            index, "vault share accounting desync lending")
        self.assertTrue(any("lending" in h["id"] or "vault" in h["id"]
                            or "desync" in h["title"] for h in hits2),
                        hits2)


if __name__ == "__main__":
    unittest.main()
