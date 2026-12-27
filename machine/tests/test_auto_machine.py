#!/usr/bin/env python3
"""Auto machine tests: MCP protocol, daemon queue/resume, dispatch,
auto validation, provision stops. Lab only, no live target."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MACHINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(MACHINE))
import auto_machine as am  # noqa: E402
import daemon  # noqa: E402
import mcp_server  # noqa: E402


class Lab(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.scope = self.tmp / "scope.txt"
        self.scope.write_text("lab.example.test\n127.0.0.1\n")
        self.surface = self.tmp / "surface.json"
        self.surface.write_text(json.dumps({"assets": [
            {"id": "inv", "name": "invoice export object id",
             "kind": "endpoint", "target": "https://lab.example.test/invoices/1",
             "auth": "user", "value_at_risk": "high",
             "signals": ["idor", "tenant"]},
            {"id": "js", "name": "javascript bundle endpoint",
             "kind": "javascript", "signals": ["javascript"]},
        ]}))
        self.evidence = self.tmp / "evidence.txt"
        self.evidence.write_text("attacker read victim invoice 200")
        self.findings = self.tmp / "findings.json"
        self.findings.write_text(json.dumps({"findings": [{
            "title": "IDOR invoice export reads other tenant invoice",
            "target": "https://lab.example.test/invoices/1",
            "reproduction": ["login as attacker", "GET victim invoice id"],
            "negative_control": "own invoice 200, logged out 401 denied",
            "evidence": [str(self.evidence)],
            "dupe_checked": True,
            "dupe_note": "dupe_predict corpus checked",
            "impact": "private data of other users victim invoice read",
            "severity": "defer to triage",
        }]}))


class TestMcp(Lab):
    def test_initialize_tools_call(self):
        init = mcp_server.handle({"jsonrpc": "2.0", "id": 1,
                                  "method": "initialize"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "vulnexgg")
        tools = mcp_server.handle({"jsonrpc": "2.0", "id": 2,
                                   "method": "tools/list"})
        names = [t["name"] for t in tools["result"]["tools"]]
        for expected in ("scope_check", "hunt_init", "dupe_predict",
                         "validation_gate", "peer_review",
                         "auto_validate", "auto_provision"):
            self.assertIn(expected, names)
        self.assertNotIn("submit", names)
        call = mcp_server.handle({"jsonrpc": "2.0", "id": 3,
                                  "method": "tools/call",
                                  "params": {"name": "scope_check",
                                             "arguments": {
                                                 "target": "evil.test",
                                                 "scope_file": str(self.scope)}}})
        result = json.loads(call["result"]["content"][0]["text"])
        self.assertFalse(result["in_scope"])

    def test_stdio_roundtrip(self):
        proc = subprocess.run(
            [sys.executable, str(MACHINE / "mcp_server.py")],
            input=json.dumps({"jsonrpc": "2.0", "id": 1,
                              "method": "tools/list"}) + "\n",
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("dupe_predict", proc.stdout)


class TestDaemon(Lab):
    def test_queue_resume_dispatch_validate(self):
        queue = {"jobs": []}
        job = daemon.enqueue(queue, {
            "target": "lab.example.test", "scope_file": str(self.scope),
            "surface": str(self.surface), "findings": str(self.findings),
            "workdir": str(self.tmp / "run"), "lab": True})
        daemon.run_job(job)
        self.assertIn(job["status"], ("validated", "blocked-validation"))
        self.assertEqual(job["stages_done"], daemon.STAGES)
        self.assertTrue(job["dispatch"]["dispatched"])
        # Resume: finished stages are not repeated.
        before = list(job["stages_done"])
        daemon.run_job(job)
        self.assertEqual(job["stages_done"], before)

    def test_out_of_scope_blocked(self):
        job = {"target": "evil.test", "scope_file": str(self.scope),
               "surface": str(self.surface),
               "workdir": str(self.tmp / "run2"), "stages_done": [],
               "status": "queued", "id": "x"}
        daemon.run_job(job)
        self.assertEqual(job["status"], "blocked-scope")


class TestProvisionStops(Lab):
    def test_no_config_stops(self):
        result = am.auto_provision(None, str(self.scope),
                                   "lab.example.test")
        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "config")

    def test_program_disallows_stops(self):
        config = self.tmp / "provision.json"
        config.write_text(json.dumps(
            {"program_allows_test_accounts": False}))
        result = am.auto_provision(str(config), str(self.scope),
                                   "lab.example.test")
        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "program")


if __name__ == "__main__":
    unittest.main()
