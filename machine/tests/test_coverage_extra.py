"""Coverage for pure-logic machine modules that had no direct tests:
report rendering, JS mining, API mapping, chain planning, WAF
fingerprinting, and the run_tests coverage gate.
"""

import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))

import apimap  # noqa: E402
import chain_plan  # noqa: E402
import jsmine  # noqa: E402
import origin_waf  # noqa: E402
import report  # noqa: E402


def load_run_tests():
    spec = importlib.util.spec_from_file_location(
        "run_tests", ROOT / "tools-ci" / "run_tests.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ReportTests(unittest.TestCase):
    def test_read_lines_skips_session_and_missing(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "urls.txt").write_text("https://a.test\n\nhttps://b.test\n")
            (td / "session.json").write_text("secret")
            self.assertEqual(len(report.read_lines(td / "urls.txt")), 2)
            self.assertIsNone(report.read_lines(td / "session.json"))
            self.assertIsNone(report.read_lines(td / "missing.txt"))

    def test_build_report_and_code_block(self):
        data = {name: None for name, _title, _limit in report.SOURCES}
        data["urls.txt"] = ["https://a.test"]
        text = report.build_report(Path("/tmp/run"), data)
        self.assertIn("# Hunt Report", text)
        self.assertIn("a.test", text)
        self.assertNotIn("```evil", report.code_block(["```evil"]))


class JsmineTests(unittest.TestCase):
    def test_endpoints_and_redacted_secrets(self):
        js = ('fetch("/api/v2/users/{id}"); const k = '
              '"sk-proj-abcdefghijklmnopqrstuvwxyz012345";')
        endpoints = jsmine.extract_endpoints(js)
        self.assertTrue(any("/api/v2/users" in e for e in endpoints))
        secrets = jsmine.extract_secrets(js, "app.js")
        self.assertTrue(secrets)
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz", " ".join(secrets))


class ApimapTests(unittest.TestCase):
    SPEC = {"openapi": "3.0.0", "paths": {
        "/users/{userId}": {"get": {"parameters": [
            {"name": "userId", "in": "path"}]}},
        "/health": {"get": {}},
    }}

    def test_idor_param(self):
        self.assertTrue(apimap.is_idor_param("userId"))
        self.assertTrue(apimap.is_idor_param("account_uuid"))
        self.assertFalse(apimap.is_idor_param("valid"))
        self.assertFalse(apimap.is_idor_param(""))

    def test_rows_candidates_and_render(self):
        rows = apimap.openapi_rows(self.SPEC)
        self.assertEqual(len(rows), 2)
        candidates = apimap.idor_candidates(rows)
        self.assertTrue(any("userId" in str(c) for c in candidates))
        self.assertIn("userId", apimap.render_csv(rows))
        self.assertIn("/users/", apimap.render_md(rows, candidates))


class ChainPlanTests(unittest.TestCase):
    def test_cvss_and_fingerprint(self):
        score = chain_plan.cvss31(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertGreaterEqual(score["base_score"], 9.0)
        self.assertEqual(score["severity"], "critical")
        fp = chain_plan.fingerprint(
            headers={"Server": "nginx", "X-Powered-By": "Express"},
            content="<html>wp-content</html>", ports=[80, 443])
        self.assertTrue(fp)

    def test_plan_chain_orders_steps(self):
        plan = chain_plan.plan_chain([
            {"id": "exfil", "depends_on": ["access"], "minutes": 10},
            {"id": "access", "depends_on": [], "minutes": 5},
        ])
        names = [s["id"] for s in plan["steps"]]
        self.assertEqual(plan["critical_path_minutes"], 15)
        self.assertLess(names.index("access"), names.index("exfil"))


class OriginWafTests(unittest.TestCase):
    def test_fingerprint_and_rank(self):
        waf = origin_waf.fingerprint_waf(
            {"Server": "cloudflare", "CF-RAY": "abc"}, status=403,
            body="Attention Required")
        self.assertEqual(waf["verdict"], "Cloudflare")
        ranked = origin_waf.rank_candidates([
            {"candidate": "origin.example.com", "source": "dns-history"},
            {"candidate": "origin.example.com", "source": "cert-san"},
            {"candidate": "www.example.com", "source": "dns-history"},
        ])
        self.assertEqual(ranked[0]["candidate"], "origin.example.com")
        self.assertEqual(ranked[0]["score"], 2)


class CoverageGateTests(unittest.TestCase):
    def test_report_failure_propagates(self):
        mod = load_run_tests()
        calls = []

        def fake_run(cmd, cwd=None):
            calls.append(cmd)
            rc = 2 if "report" in cmd else 0
            return mock.Mock(returncode=rc)

        with mock.patch.object(mod.subprocess, "run", fake_run):
            self.assertEqual(mod.main(["--coverage"]), 1)
        self.assertTrue(any("erase" in c for c in calls))

    def test_fail_under_forwarded_and_bad_arg(self):
        mod = load_run_tests()
        seen = []

        def fake_run(cmd, cwd=None):
            seen.append(cmd)
            return mock.Mock(returncode=0)

        with mock.patch.object(mod.subprocess, "run", fake_run):
            self.assertEqual(
                mod.main(["--coverage", "--coverage-fail-under", "99"]), 0)
        self.assertTrue(any("--fail-under=99.0" in c for c in seen))
        self.assertEqual(mod.main(["--coverage-fail-under"]), 2)


if __name__ == "__main__":
    unittest.main()
