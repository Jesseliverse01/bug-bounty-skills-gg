#!/usr/bin/env python3
"""Tests for the ARTEX bridge (stdlib only, no network)."""
import json
import os
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "machine"))

import artex_bridge  # noqa: E402


class ArtexBridgeTest(unittest.TestCase):
    def setUp(self):
        self._env = {k: os.environ.get(k) for k in ("ARTEX_URL", "ARTEX_TOKEN")}
        os.environ.pop("ARTEX_URL", None)
        os.environ.pop("ARTEX_TOKEN", None)

    def tearDown(self):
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
        for name in ("artex_status", "artex_findings", "artex_import_findings",
                     "artex_retest", "artex_coverage", "artex_frontier"):
            self.assertIn(name, tools)


if __name__ == "__main__":
    unittest.main()
