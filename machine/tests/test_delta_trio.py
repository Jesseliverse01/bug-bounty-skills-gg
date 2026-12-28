"""Lab proof for proof capsule, OPPLAN, changed verdicts."""
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import opplan  # noqa: E402
import proof_capsule as pc  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/admin":
            body = b"secret-marker"
            self.send_response(200)
        else:
            body = b"denied"
            self.send_response(403)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TrioTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.scope = Path(cls.tmp.name) / "scope.txt"
        cls.scope.write_text("127.0.0.1\n")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def recipe(self):
        base = f"http://127.0.0.1:{self.port}"
        return {"oracle": "body_marker",
                "exploit": {"url": base + "/admin"},
                "control": {"url": base + "/denied"},
                "expect": {"marker": "secret-marker"}}

    def test_oracle_verified(self):
        result = pc.oracle_verify(self.recipe(), self.scope)
        self.assertTrue(result["verified"])
        self.assertEqual(result["successes"], 2)

    def test_oracle_not_verified_when_control_matches(self):
        recipe = self.recipe()
        recipe["control"] = recipe["exploit"]
        result = pc.oracle_verify(recipe, self.scope)
        self.assertFalse(result["verified"])

    def test_capsule_replay_and_tamper(self):
        out = Path(self.tmp.name) / "capsule.json"
        finding = {"title": "admin open", "target": "127.0.0.1",
                   "impact": "data", "negative_control": "403",
                   "reproduction": ["a", "b"], "evidence": []}
        built = pc.build_capsule(finding, self.recipe(),
                                 self.scope, out)
        self.assertTrue(built["verified"])
        replay = pc.replay_capsule(out, self.scope)
        self.assertTrue(replay["verified"])
        data = json.loads(out.read_text())
        data["finding"]["title"] = "tampered"
        out.write_text(json.dumps(data))
        self.assertFalse(
            pc.replay_capsule(out, self.scope)["ok"])

    def test_out_of_scope_refused(self):
        recipe = self.recipe()
        recipe["exploit"] = {"url": "http://example.com/admin"}
        with self.assertRaises(ValueError):
            pc.oracle_verify(recipe, self.scope)

    def test_opplan_dispatch_defend(self):
        base = f"http://127.0.0.1:{self.port}"
        result = opplan.build_opplan(base, self.scope)
        self.assertTrue(result["ok"])
        packets = opplan.dispatch_packets(result["opplan"])
        self.assertEqual(len(packets["packets"]),
                         len(result["opplan"]["objectives"]))
        self.assertTrue(all(
            p["tier"] in opplan.MODEL_TIERS
            for p in packets["packets"]))
        loop = opplan.defend_loop(
            {"title": "x", "impact": "y",
             "negative_control": "z"})
        self.assertTrue(loop["ok"])
        self.assertIn("replay", loop["loop"]["verify"]["method"])

    def test_opplan_out_of_scope(self):
        result = opplan.build_opplan("http://example.com",
                                     self.scope)
        self.assertFalse(result["ok"])

    def test_changed_verdicts(self):
        result = opplan.changed_verdicts(
            {"a": "pass", "b": "fail", "c": "pass"},
            {"a": "pass", "b": "pass", "c": "pass"})
        self.assertEqual(result["changed_count"], 1)
        self.assertEqual(result["changed"][0]["case"], "b")


if __name__ == "__main__":
    unittest.main()
