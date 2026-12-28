#!/usr/bin/env python3
"""Autonomous engine lab proof. Loopback sandbox only, no live target.

Dupe prediction is stubbed here for speed; the real corpus path is
covered by test_dupe_semantic and the auto machine tests.
"""
import json
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

MACHINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(MACHINE))
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "sandbox_lab", MACHINE / "sandbox" / "lab.py")
lab = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lab)
import auto_machine as am  # noqa: E402
import autonomous as auto  # noqa: E402
import mcp_server  # noqa: E402


class LabRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), lab.Handler)
        threading.Thread(target=cls.server.serve_forever,
                         daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls._dupe = am.dupe_predict
        am.dupe_predict = lambda q, top=5: {"ok": True, "dupe": {
            "top_score": 0.2, "band": "weak-overlap",
            "neighbours": [{"id": "known-pattern"}]}}

    @classmethod
    def tearDownClass(cls):
        am.dupe_predict = cls._dupe
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.scope = self.tmp / "scope.txt"
        self.scope.write_text("127.0.0.1\n")
        self.state = self.tmp / "auto.json"

    def test_out_of_scope_fails_closed(self):
        result = auto.init(self.state, "https://evil.example.test",
                           self.scope)
        self.assertFalse(result["ok"])

    def test_planner_ranks_value_first(self):
        intents = auto.plan_intents(auto.default_surface(self.base))
        self.assertEqual(intents[0]["lane"], "formal")
        self.assertGreaterEqual(intents[0]["score"],
                                intents[-1]["score"])

    def test_full_loop_lab(self):
        init = auto.init(self.state, self.base, self.scope)
        self.assertTrue(init["ok"])
        self.assertEqual(init["invariants"], 3)
        result = auto.run(self.state)
        self.assertTrue(result["ok"])
        statuses = {i[1]: i[2] for i in result["intents"]}
        self.assertEqual(statuses["race"], "awaiting-approval")
        self.assertEqual(statuses["idor"], "done")
        self.assertEqual(statuses["xss"], "done")
        self.assertTrue(result["findings"])
        self.assertTrue(all(f[2] == "validated"
                            for f in result["findings"]))
        self.assertTrue(result["validation"]["ok"])
        self.assertTrue(result["packets"]["ok"])
        self.assertGreater(result["packets"]["records"], 5)
        state = json.loads(self.state.read_text())
        self.assertTrue(state["threat_model"]["trust_boundaries"])
        self.assertTrue((Path(state["workdir"]) /
                         "dashboard.html").exists())
        for lang in ("en", "id", "zh"):
            rep = auto.report(self.state, lang)
            self.assertTrue(rep["ok"], rep)
            self.assertEqual(rep["reports"][0]["lint"], "clean")
        # resume does not redo finished intents or revalidate
        again = auto.run(self.state)
        self.assertEqual(again["requests_made"],
                         result["requests_made"])

    def test_mcp_auto_pentest_tool(self):
        names = [t["name"] for t in mcp_server.tool_list()]
        self.assertIn("auto_pentest", names)
        reply = mcp_server.handle({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "auto_pentest",
                       "arguments": {"action": "init",
                                     "state": str(self.state),
                                     "target": self.base,
                                     "scope_file": str(self.scope)}}})
        self.assertFalse(reply["result"]["isError"])
        payload = json.loads(reply["result"]["content"][0]["text"])
        self.assertTrue(payload["ok"])


if __name__ == "__main__":
    unittest.main()
