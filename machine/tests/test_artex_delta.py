#!/usr/bin/env python3
"""ARTEX delta lab proof. Loopback only."""
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import artex_delta as d  # noqa: E402
import mcp_server  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"owner-data" if self.headers.get("X-Identity") == "victim" else b"denied"
        code = 200 if body == b"owner-data" else 403
        self.send_response(code); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a):
        pass


class Delta(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_ingest_all_tools(self):
        nmap = d.ingest_scan("nmap", '<nmaprun><host><address addr="127.0.0.1"/>'
                             '<ports><port protocol="tcp" portid="80">'
                             '<state state="open"/><service name="http"/>'
                             '</port></ports></host></nmaprun>')
        self.assertEqual(nmap["counts"]["assets"], 1)
        nuclei = d.ingest_scan("nuclei", json.dumps(
            {"template-id": "exposure", "matched-at": "https://a.test/.env",
             "info": {"severity": "high", "name": "env exposed"}}))
        self.assertTrue(nuclei["findings"][0]["fingerprint"])
        httpx = d.ingest_scan("httpx", json.dumps(
            {"url": "https://a.test", "status_code": 200, "title": "A"}))
        ffuf = d.ingest_scan("ffuf", json.dumps({"results": [
            {"url": "https://a.test/admin", "status": 200, "length": 10}]}))
        self.assertEqual(httpx["counts"]["assets"] + ffuf["counts"]["assets"], 2)

    def test_har_roundtrip_redacts(self):
        har = d.har_export([{"method": "GET", "url": "https://a.test/x",
                             "headers": {"Authorization": "Bearer secret123"},
                             "status": 200, "response_body": "ok"}])
        text = json.dumps(har)
        self.assertNotIn("secret123", text)
        back = d.har_import(text)
        self.assertEqual(back["count"], 1)

    def test_repeater_identity_and_scope(self):
        tmp = Path(tempfile.mkdtemp())
        scope = tmp / "scope.txt"; scope.write_text("127.0.0.1\n")
        ex = {"method": "GET", "url": f"{self.base}/api/items/1",
              "headers": {"X-Identity": "attacker"}, "status": 403,
              "response_body": "denied"}
        swapped = d.repeater(ex, scope, identity_headers={"X-Identity": "victim"})
        self.assertEqual((swapped["status"], swapped["differs_from_recorded"]),
                         (200, True))
        out = d.repeater({**ex, "url": "https://evil.test/"}, scope)
        self.assertFalse(out["ok"])

    def test_auth_matrix_and_triage(self):
        m = d.auth_matrix([
            {"identity": "victim", "method": "GET",
             "url": "https://a.test/api/items/1", "status": 200},
            {"identity": "anon", "method": "GET",
             "url": "https://a.test/api/items/2", "status": 200}])
        self.assertTrue(m["flags"])
        f = [{"class": "idor", "host": "a.test", "url": "https://a.test/i/1",
              "root_cause": "missing owner check", "negative_control": True},
             {"class": "idor", "host": "b.test", "url": "https://b.test/i/9",
              "root_cause": "missing owner check"}]
        t = d.finding_triage(f, rejected=[{"fingerprint": d.fingerprint(f[0])}])
        self.assertEqual(t["systemic"][0]["instances"], 2)
        self.assertTrue(t["findings"][0]["previously_rejected"])

    def test_frontier_governor_retest_checkpoint(self):
        fr = d.coverage_frontier(
            [{"url": "https://a.test/api/admin", "status": 200}],
            [{"url": "https://a.test/api/admin", "method": "GET"}])
        self.assertGreater(fr["total"], 0)
        tmp = Path(tempfile.mkdtemp()) / "noise.json"
        gov = d.NoiseGovernor(tmp, per_host_per_minute=1)
        self.assertTrue(gov.allow("a.test", now=1000)["ok"])
        self.assertFalse(gov.allow("a.test", now=1000)["ok"])
        self.assertIn("fresh attacker", d.clean_room_retest(
            {"class": "idor"})["requirements"][0])
        cp = d.checkpoint({"token": "abc", "x": 1})
        self.assertNotIn("abc", json.dumps(cp["state"]))

    def test_mcp_tools_registered(self):
        names = {t["name"] for t in mcp_server.tool_list()}
        self.assertTrue({"ingest_scan", "repeater", "auth_matrix",
                         "finding_triage", "coverage_frontier"} <= names)


if __name__ == "__main__":
    unittest.main()
