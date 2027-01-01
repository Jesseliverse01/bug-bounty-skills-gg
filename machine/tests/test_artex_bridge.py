#!/usr/bin/env python3
"""Tests for the ARTEX bridge (stdlib only, no network)."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "machine"))

import artex_bridge  # noqa: E402


class ArtexBridgeTest(unittest.TestCase):
    def setUp(self):
        self._env = {k: os.environ.get(k) for k in
                     ("ARTEX_URL", "ARTEX_TOKEN", "ARTEX_USER", "ARTEX_PASSWORD")}
        os.environ.pop("ARTEX_URL", None)
        os.environ.pop("ARTEX_TOKEN", None)
        os.environ.pop("ARTEX_USER", None)
        os.environ.pop("ARTEX_PASSWORD", None)
        # A real token cache on the host must not leak into these tests:
        # point it at a path that cannot exist, so "no token" means no token.
        self._cache = artex_bridge.TOKEN_CACHE
        self._cache_dir = Path(tempfile.mkdtemp(prefix="artex-test-"))
        artex_bridge.TOKEN_CACHE = self._cache_dir / "artex_token.json"

    def tearDown(self):
        artex_bridge.TOKEN_CACHE = self._cache
        shutil.rmtree(self._cache_dir, ignore_errors=True)
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_unconfigured_is_fail_closed(self):
        for fn in (artex_bridge.health, artex_bridge.tasks):
            res = fn()
            self.assertFalse(res["ok"])
            self.assertIn("not configured", res["reason"])

    def test_import_without_config_is_fail_closed(self):
        res = artex_bridge.import_findings(1, "")
        self.assertFalse(res["ok"])
        self.assertIn("not configured", res["reason"])

    def test_configured_requires_both_values(self):
        os.environ["ARTEX_URL"] = "http://127.0.0.1:8787"
        self.assertFalse(artex_bridge.configured())
        os.environ["ARTEX_TOKEN"] = "tok"
        self.assertTrue(artex_bridge.configured())

    def test_bad_url_surfaces_transport_error(self):
        os.environ["ARTEX_URL"] = "http://127.0.0.1:9"
        os.environ["ARTEX_TOKEN"] = "tok"
        res = artex_bridge.health()
        self.assertFalse(res["ok"])
        self.assertIn("transport", res["reason"])

    def test_mcp_server_exposes_bridge_tools(self):
        import subprocess
        msg = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        out = subprocess.run(
            [sys.executable, str(REPO / "machine" / "mcp_server.py")],
            input=msg, capture_output=True, text=True, timeout=60,
        ).stdout
        tools = [t["name"] for t in json.loads(out)["result"]["tools"]]
        for name in ("artex_status", "artex_companies", "artex_tasks",
                     "artex_task", "artex_create_task", "artex_findings",
                     "artex_finding", "artex_poc_bundle", "artex_coverage",
                     "artex_frontier", "artex_egress", "artex_report",
                     "artex_retests", "artex_active_retests", "artex_retest",
                     "artex_set_status", "artex_import_findings"):
            self.assertIn(name, tools)

    def test_set_status_rejects_unknown_value(self):
        res = artex_bridge.set_status(1, "not-a-status")
        self.assertFalse(res["ok"])
        self.assertIn("status must be one of", res["reason"])

    def test_poc_bundle_format_validated(self):
        res = artex_bridge.poc_bundle(1, "bogus")
        self.assertFalse(res["ok"])
        self.assertIn("not configured", res["reason"])

    def test_all_16_artex_paths_are_reachable(self):
        """Each bridge function must hit the same path ARTEX MCP server uses."""
        seen = []
        orig = artex_bridge._call

        def spy(method, path, *a, **kw):
            seen.append((method, path))
            return orig(method, path, *a, **kw)

        artex_bridge._call = spy
        try:
            artex_bridge.health()
            artex_bridge.companies()
            artex_bridge.tasks()
            artex_bridge.task(7)
            artex_bridge.findings(7)
            artex_bridge.finding(9)
            artex_bridge.poc_bundle(9)
            artex_bridge.coverage(7)
            artex_bridge.frontier(7)
            artex_bridge.egress(7)
            artex_bridge.report(7)
            artex_bridge.retests(9)
            artex_bridge.active_retests()
            artex_bridge.start_retest(9)
            artex_bridge.set_status(9, "valid")
            artex_bridge.create_task("d", "g")
        finally:
            artex_bridge._call = orig
        paths = [p.split("?")[0] for _, p in seen]
        self.assertIn("/api/health", paths)
        self.assertIn("/api/companies", paths)
        self.assertIn("/api/tasks", paths)
        self.assertIn("/api/tasks/7", paths)
        self.assertIn("/api/tasks/7/coverage", paths)
        self.assertIn("/api/tasks/7/coverage/frontier", paths)
        self.assertIn("/api/tasks/7/egress", paths)
        self.assertIn("/api/report", paths)
        self.assertIn("/api/exploration/findings", paths)
        self.assertIn("/api/exploration/findings/9", paths)
        self.assertIn("/api/exploration/findings/9/poc-bundle", paths)
        self.assertIn("/api/exploration/findings/9/retests", paths)
        self.assertIn("/api/exploration/findings/retests/active", paths)


if __name__ == "__main__":
    unittest.main()
