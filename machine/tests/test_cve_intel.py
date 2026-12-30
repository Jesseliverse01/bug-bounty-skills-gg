"""Tests for the CVE intel lane."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_plan  # noqa: E402
import cve_intel as ci  # noqa: E402
import daemon as daemon_mod  # noqa: E402
import hunt as hunt_mod  # noqa: E402
import mcp_server  # noqa: E402

TODAY = date(2026, 1, 1)
ROOT = Path(__file__).resolve().parents[2]


def mock_opener(url, data=None):
    if "known_exploited" in url:
        return {"vulnerabilities": [{
            "cveID": "CVE-2024-0001", "dateAdded": "2024-01-01",
            "dueDate": "2024-02-01",
            "knownRansomwareCampaignUse": "Known",
            "vendorProject": "lab", "product": "nginx",
            "requiredAction": "patch"}]}
    if "epss" in url:
        return {"data": [{"cve": "CVE-2024-0001", "epss": "0.9",
                          "percentile": "0.99",
                          "date": "2026-01-01"},
                         {"cve": "bad-row"}]}
    if "osv.dev" in url:
        return {"vulns": [{
            "id": "GHSA-lab-0001", "aliases": ["CVE-2024-0001"],
            "summary": "lab fixture",
            "severity": [{"type": "CVSS_V3",
                          "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/"
                                   "S:U/C:H/I:H/A:H"}],
            "affected": [{"ranges": [{"events": [
                {"introduced": "1.0"}, {"fixed": "1.25.0"}]}]}]}]}
    if "endoflife" in url:
        return [{"cycle": "1.24", "eol": "2025-04-23",
                 "latest": "1.24.0"},
                {"cycle": "1.26", "eol": False}]
    raise ValueError(f"unexpected url {url}")


def failing_opener(url, data=None):
    raise OSError("network down")


class CacheTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(
            os.environ, {"VULNEXGG_CACHE": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_cache_roundtrip_and_freshness(self):
        ci.cache_write("x", {"a": 1}, now=1000.0)
        payload, age, fresh = ci.cache_read("x", ttl=60, now=1030.0)
        self.assertEqual(payload, {"a": 1})
        self.assertTrue(fresh)
        _, _, fresh = ci.cache_read("x", ttl=60, now=2000.0)
        self.assertFalse(fresh)
        self.assertIsNone(ci.cache_read("missing"))

    def test_fetch_cached_live_then_cache(self):
        first = ci.fetch_cached("kev", ci.KEV_URL,
                                opener=mock_opener)
        self.assertEqual(first["source"], "live")
        second = ci.fetch_cached("kev", ci.KEV_URL,
                                 opener=failing_opener)
        self.assertEqual(second["source"], "cache")

    def test_stale_cache_fallback_labelled(self):
        ci.cache_write("kev", {"vulnerabilities": []}, now=0.0)
        got = ci.fetch_cached("kev", ci.KEV_URL,
                              opener=failing_opener, ttl=60,
                              now=100000.0)
        self.assertEqual(got["source"], "stale-cache")
        self.assertIn("fetch_error", got)

    def test_fetch_failure_without_cache_is_hard_error(self):
        with self.assertRaises(ValueError):
            ci.fetch_cached("nope", "https://example.test",
                            opener=failing_opener)


class FetcherTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(
            os.environ, {"VULNEXGG_CACHE": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_kev_index(self):
        got = ci.fetch_kev(opener=mock_opener)
        row = got["index"]["CVE-2024-0001"]
        self.assertTrue(row["kev"])
        self.assertEqual(row["ransomware"], "Known")

    def test_epss_index_skips_bad_rows(self):
        got = ci.fetch_epss(["cve-2024-0001", "not-a-cve"],
                            opener=mock_opener)
        self.assertEqual(got["index"]["CVE-2024-0001"]["epss"], 0.9)
        empty = ci.fetch_epss(["junk"], opener=mock_opener)
        self.assertEqual(empty["index"], {})

    def test_osv_and_eol_fetch(self):
        osv = ci.fetch_osv_package("Debian", "nginx", "1.24.0",
                                   opener=mock_opener)
        self.assertEqual(len(osv["vulns"]), 1)
        eol = ci.fetch_eol("NGINX", opener=mock_opener)
        self.assertEqual(len(eol["cycles"]), 2)


class VersionTest(unittest.TestCase):
    def test_parse_epoch_and_suffix(self):
        parsed = ci.parse_version("1:2.0.1-3ubuntu2")
        self.assertEqual(parsed["core"], [2, 0, 1])
        self.assertTrue(parsed["backport_marker"])

    def test_compare(self):
        self.assertEqual(ci.compare_versions("1.24", "1.24.0"), 0)
        self.assertLess(ci.compare_versions("1.9", "1.10"), 0)
        self.assertGreater(ci.compare_versions("2.0", "1.99"), 0)

    def test_range_ops(self):
        self.assertTrue(ci.version_in_range(
            "1.5", ">=1.0,<2.0")["affected"])
        self.assertFalse(ci.version_in_range(
            "2.0", ">=1.0,<2.0")["affected"])
        self.assertTrue(ci.version_in_range(
            "1.5", "==1.5")["affected"])
        self.assertTrue(ci.version_in_range(
            "1.5", "1.5")["affected"])
        self.assertFalse(ci.version_in_range(
            "1.5", "")["affected"])
        self.assertTrue(ci.version_in_range(
            "1.5", "!=1.4,<=1.5")["affected"])

    def test_backport_confidence(self):
        verdict = ci.version_in_range("3.0.2-0ubuntu1", "<3.0.8")
        self.assertTrue(verdict["affected"])
        self.assertEqual(verdict["confidence"], "medium")
        self.assertIn("backport", verdict["reason"])

    def test_osv_affected_forms(self):
        listed = {"affected": [{"versions": ["1.24.0"]}]}
        self.assertTrue(ci.osv_affected("1.24.0", listed)["affected"])
        ranged = {"affected": [{"ranges": [{"events": [
            {"introduced": "0"}, {"last_affected": "1.24.9"}]}]}]}
        self.assertTrue(ci.osv_affected("1.24.0", ranged)["affected"])
        self.assertFalse(ci.osv_affected("1.25.0", ranged)["affected"])

    def test_resolve_identity(self):
        self.assertEqual(ci.resolve_identity(
            {"cpe": "cpe:2.3:a:nginx"})["confidence"], "high")
        self.assertEqual(ci.resolve_identity(
            {"ecosystem": "PyPI", "package": "django"}
        )["confidence"], "high")
        self.assertEqual(ci.resolve_identity(
            {"product": "nginx"})["confidence"], "medium")
        self.assertEqual(ci.resolve_identity({})["confidence"], "low")


class EolTest(unittest.TestCase):
    def test_statuses(self):
        cycles = [{"cycle": "1.24", "eol": "2025-04-23"},
                  {"cycle": "1.26", "eol": False},
                  {"cycle": "1.28", "eol": True},
                  {"cycle": "2.0", "eol": "2999-01-01"}]
        self.assertEqual(ci.eol_status(
            "nginx", "1.24.0", cycles, today=TODAY)["status"], "eol")
        self.assertEqual(ci.eol_status(
            "nginx", "1.26.1", cycles, today=TODAY)["status"],
            "supported")
        self.assertEqual(ci.eol_status(
            "nginx", "1.28.0", cycles, today=TODAY)["status"], "eol")
        self.assertEqual(ci.eol_status(
            "nginx", "2.0.0", cycles, today=TODAY)["status"],
            "supported")

    def test_unknown_and_bad_cycle_not_run(self):
        self.assertEqual(ci.eol_status(
            "nginx", "9.9", [], today=TODAY)["status"], "not_run")
        self.assertEqual(ci.eol_status(
            "nginx", "1.24.0", [{"cycle": "1.24", "eol": "soon"}],
            today=TODAY)["status"], "not_run")
        self.assertEqual(ci.eol_status(
            "nginx", "1.24.0", [{"cycle": "1.24"}],
            today=TODAY)["status"], "not_run")


class UrgencyTest(unittest.TestCase):
    def test_full_house_capped_and_itemised(self):
        got = ci.urgency(
            {"cve_id": "CVE-2024-0001",
             "kev": {"due_date": "2020-01-01",
                     "ransomware": "Known"},
             "epss": 0.9, "epss_velocity_7d": 0.2,
             "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
                            "C:H/I:H/A:H",
             "exposure": "public", "eol": True}, today=TODAY)
        self.assertEqual(got["score"], 100.0)
        self.assertEqual(got["band"], "critical")
        self.assertIn("kev_due_overdue", got["points"])
        self.assertEqual(got["missing_inputs"], [])

    def test_missing_inputs_named_and_pre_kev(self):
        got = ci.urgency({"cve_id": "CVE-2024-0009", "epss": 0.8,
                          "exposure": "loopback"}, today=TODAY)
        self.assertTrue(got["pre_kev_radar"])
        self.assertIn("cvss", got["missing_inputs"])
        self.assertLess(got["score"], 55)

    def test_exposure_orders_scores(self):
        base = {"cve_id": "CVE-2024-0009", "epss": 0.5,
                "cvss_base": 7.5}
        public = ci.urgency({**base, "exposure": "public"},
                            today=TODAY)
        loopback = ci.urgency({**base, "exposure": "loopback"},
                              today=TODAY)
        self.assertGreater(public["score"], loopback["score"])


class LookupTest(unittest.TestCase):
    def test_offline_labels_not_run(self):
        got = ci.lookup("cve-2024-0001", today=TODAY)
        self.assertEqual(got["cve_id"], "CVE-2024-0001")
        self.assertEqual(got["checks_run"], [])
        self.assertEqual(len(got["checks_not_run"]), 2)

    def test_supplied_indexes_count_as_run(self):
        got = ci.lookup(
            "CVE-2024-0001", today=TODAY,
            kev_index={"CVE-2024-0001": {"due_date": "2020-01-01",
                                         "ransomware": "Known"}},
            epss_index={"CVE-2024-0001": {"epss": 0.9,
                                          "percentile": 0.99}})
        self.assertEqual(sorted(got["checks_run"]), ["epss", "kev"])
        self.assertGreater(got["urgency"]["score"], 55)
        self.assertTrue(got["known_issue_signal"]["kev_listed"])

    def test_bad_id_refused(self):
        with self.assertRaises(ValueError):
            ci.lookup("GHSA-xxxx")

    def test_fetch_failure_is_not_run_not_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ,
                                 {"VULNEXGG_CACHE": tmp}):
                got = ci.lookup("CVE-2024-0001", fetch=True,
                                opener=failing_opener, today=TODAY)
        self.assertIn("kev_fetch_failed", got["checks_not_run"])
        self.assertIn("epss_fetch_failed", got["checks_not_run"])

    def test_dupe_signal_shape(self):
        signal = ci.known_issue_signal(
            {"cve_id": "CVE-2024-0001", "product": "nginx",
             "summary": "smuggling"})
        self.assertTrue(signal["known_issue"])
        self.assertIn("CVE-2024-0001", signal["dupe_query"])


class AuditTest(unittest.TestCase):
    def test_fixture_audit(self):
        inventory = json.loads(
            (ROOT / "labs/cve-intel/fixtures/inventory.json")
            .read_text(encoding="utf-8"))
        audit = ci.audit_inventory(inventory, today=TODAY)
        self.assertEqual(audit["verdict"], "known-vulnerable")
        self.assertEqual(audit["findings"][0]["product"], "nginx")
        self.assertEqual(
            audit["findings"][0]["chain_plan"]["cve_id"],
            "CVE-2024-0001")
        self.assertIn("eol:openssl", audit["checks_not_run"])

    def test_clean_and_incomplete_verdicts(self):
        clean = ci.audit_inventory([{
            "product": "redis", "version": "7.2.4",
            "eol_cycles": [{"cycle": "7.2", "eol": False}],
            "cves": [{"cve_id": "CVE-2024-0003",
                      "affected_range": "<7.0"}]}], today=TODAY)
        self.assertEqual(clean["verdict"], "no-known-issue-found")
        bare = ci.audit_inventory(
            [{"product": "redis", "version": "7.2.4"}], today=TODAY)
        self.assertEqual(bare["verdict"], "incomplete")
        eol_only = ci.audit_inventory([{
            "product": "nginx", "version": "1.24.0",
            "eol_cycles": [{"cycle": "1.24", "eol": "2025-04-23"}],
            "cves": [{"cve_id": "CVE-2024-0003",
                      "affected_range": "<1.0"}]}], today=TODAY)
        self.assertEqual(eol_only["verdict"], "end-of-life")

    def test_bad_inventory_refused(self):
        with self.assertRaises(ValueError):
            ci.audit_inventory("nginx")

    def test_fetch_path_with_mocked_feeds(self):
        inventory = [{"product": "nginx", "package": "nginx",
                      "ecosystem": "Debian", "version": "1.24.0",
                      "exposure": "public"}]
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ,
                                 {"VULNEXGG_CACHE": tmp}):
                audit = ci.audit_inventory(
                    inventory, fetch=True, opener=mock_opener,
                    today=TODAY)
        self.assertEqual(audit["verdict"], "known-vulnerable")
        self.assertIn("kev", audit["checks_run"])
        self.assertIn("osv", audit["checks_run"])
        self.assertEqual(audit["findings"][0]["cve_id"],
                         "CVE-2024-0001")


class WiringTest(unittest.TestCase):
    def test_mcp_tools_registered_no_submit(self):
        for name in ("cve_intel_lookup", "cve_intel_audit",
                     "cve_intel_eol"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertFalse(any("submit" in n
                             for n in mcp_server.TOOLS))
        self.assertEqual(len(mcp_server.TOOLS), 159)

    def test_mcp_lookup_offline(self):
        reply = mcp_server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "cve_intel_lookup",
                       "arguments": {"cve_id": "CVE-2024-0001"}}})
        text = reply["result"]["content"][0]["text"]
        self.assertIn("kev_not_fetched", text)

    def test_chain_plan_intel_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ,
                                 {"VULNEXGG_CACHE": tmp}):
                with mock.patch.object(
                        ci, "fetch_kev",
                        lambda opener=None: {
                            "index": {"CVE-2024-0001": {
                                "kev": True}},
                            "source": "live", "age_seconds": 0}), \
                     mock.patch.object(
                        ci, "fetch_epss",
                        lambda ids, opener=None: {
                            "index": {"CVE-2024-0001": {
                                "epss": 0.9, "percentile": 0.99}},
                            "source": "live", "age_seconds": 0}):
                    out = io.StringIO()
                    with redirect_stdout(out):
                        rc = chain_plan.main(
                            ["cve", "CVE-2024-0001", "--intel"])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["kev"])
        self.assertIn("urgency", payload["intel"])


class AutomationTest(unittest.TestCase):
    def fixture(self):
        return json.loads(
            (ROOT / "labs/cve-intel/fixtures/inventory.json")
            .read_text(encoding="utf-8"))

    def test_refresh_feeds_mocked_and_scheduled(self):
        watch = {"cves": ["CVE-2024-0001"], "products": ["nginx"],
                 "packages": [{"ecosystem": "Debian",
                               "package": "nginx",
                               "version": "1.24.0"}]}
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ,
                                 {"VULNEXGG_CACHE": tmp}):
                got = ci.refresh_feeds(watch, opener=mock_opener,
                                       interval_hours=6,
                                       now=1000.0)
        self.assertTrue(got["ok"])
        self.assertEqual(got["next_refresh_epoch"],
                         1000.0 + 6 * 3600)
        self.assertIn("refresh", got["cron_hint"])
        self.assertTrue(ci.refresh_due(None, now=1000.0))
        self.assertFalse(ci.refresh_due(1000.0, 6, now=2000.0))
        self.assertTrue(ci.refresh_due(1000.0, 6,
                                       now=1000.0 + 6 * 3600))

    def test_refresh_one_dead_feed_does_not_block_others(self):
        def flaky(url, data=None):
            if "epss" in url:
                raise OSError("down")
            return mock_opener(url, data)
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ,
                                 {"VULNEXGG_CACHE": tmp}):
                got = ci.refresh_feeds(
                    {"cves": ["CVE-2024-0001"]}, opener=flaky)
        self.assertFalse(got["ok"])
        self.assertEqual(got["failed"], ["epss"])
        self.assertEqual(got["sources"]["kev"]["status"], "live")

    def test_auto_pipeline_stages_gates_verdict(self):
        pipe = ci.auto_pipeline(self.fixture(), today=TODAY)
        self.assertEqual([s["stage"] for s in pipe["stages"]],
                         ci.WORKFLOW_STAGES)
        self.assertEqual(pipe["verdict"], "known-vulnerable")
        self.assertTrue(pipe["prioritise"])
        gates = {g["gate"]: g["status"] for g in pipe["gates"]}
        self.assertEqual(gates["prioritise"], "raised")
        self.assertEqual(gates["honesty-denominator"], "warn")

    def test_hunt_summary_compact(self):
        summary = ci.hunt_summary(self.fixture(), today=TODAY)
        self.assertEqual(summary["findings"], 2)
        self.assertEqual(summary["top_finding"]["cve_id"],
                         "CVE-2024-0001")
        self.assertTrue(summary["prioritise"])

    def test_hunt_init_stores_summary_and_gates_hypothesis(self):
        state = hunt_mod.new_state(
            "example.test", cve_inventory=self.fixture())
        self.assertEqual(state["cve_intel"]["verdict"],
                         "known-vulnerable")
        self.assertIsNone(hunt_mod.cve_intel_problem(state))
        incomplete = hunt_mod.new_state(
            "example.test",
            cve_inventory=[{"product": "redis",
                            "version": "7.2.4"}])
        self.assertEqual(incomplete["cve_intel"]["verdict"],
                         "incomplete")
        self.assertIn("incomplete",
                      hunt_mod.cve_intel_problem(incomplete))
        bare = hunt_mod.new_state("example.test")
        self.assertIsNone(bare["cve_intel"])
        self.assertIsNone(hunt_mod.cve_intel_problem(bare))

    def test_daemon_stage_runs_and_not_run(self):
        self.assertIn("cve-intel", daemon_mod.STAGES)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scope = root / "scope.txt"
            scope.write_text("lab.example.test\n")
            surface = root / "surface.json"
            surface.write_text(json.dumps({"assets": []}))
            inv = root / "inventory.json"
            inv.write_text(json.dumps(self.fixture()))
            queue = {"jobs": []}
            job = daemon_mod.enqueue(queue, {
                "target": "lab.example.test",
                "scope_file": str(scope),
                "surface": str(surface),
                "cve_inventory": str(inv),
                "workdir": str(root / "run"), "lab": True})
            daemon_mod.run_job(job)
            self.assertIn("cve-intel", job["stages_done"])
            self.assertEqual(job["cve_intel"]["verdict"],
                             "known-vulnerable")
            self.assertTrue(job["cve_intel"]["prioritise"])
            bare = daemon_mod.enqueue(queue, {
                "target": "lab.example.test",
                "scope_file": str(scope),
                "surface": str(surface),
                "workdir": str(root / "run2"), "lab": True})
            daemon_mod.run_job(bare)
            self.assertEqual(bare["cve_intel"]["verdict"],
                             "not_run")


class CliTest(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = ci.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_self_test(self):
        rc, out, _ = self.run_cli(["self-test"])
        self.assertEqual(rc, 0)
        self.assertIn("12/12 PASS", out)

    def test_match_and_eol_offline(self):
        rc, out, _ = self.run_cli(["match", "1.24.0", "<1.25.0"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["affected"])
        rc, out, _ = self.run_cli(["eol", "nginx",
                                   "--version", "1.24.0"])
        self.assertEqual(json.loads(out)["status"], "not_run")

    def test_audit_file_and_bad_input(self):
        rc, out, _ = self.run_cli(
            ["audit", str(ROOT / "labs/cve-intel/fixtures/"
                                 "inventory.json")])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["verdict"],
                         "known-vulnerable")
        rc, _, err = self.run_cli(["lookup", "junk"])
        self.assertEqual(rc, 2)
        self.assertIn("error", err)


if __name__ == "__main__":
    unittest.main()
