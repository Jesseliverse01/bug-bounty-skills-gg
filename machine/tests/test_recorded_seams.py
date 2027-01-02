import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_server
import recorded_seams as rs

HAR = {"log": {"entries": [
    {"request": {"method": "GET",
                 "url": "https://app.example.com/api/users/42"
                        "?token=sekretvalue&page=1",
                 "headers": [
                     {"name": "Authorization",
                      "value": "Bearer sekretvalue"},
                     {"name": "Accept", "value": "application/json"}]},
     "response": {"status": 200}},
    {"request": {"method": "POST",
                 "url": "https://app.example.com/api/orders",
                 "headers": [{"name": "Cookie",
                              "value": "session=sekretvalue"}]},
     "response": {"status": 201}},
    {"request": {"method": "GET",
                 "url": "https://tracker.other.net/pixel",
                 "headers": []},
     "response": {"status": 200}},
    {"request": {"method": "", "url": ""}, "response": {}},
]}}
HAR_BUNDLE = {"scope_hosts": ["example.com"], "own_account": True,
              "captured_at": "2027-01-02T00:00:00Z", "har": HAR}
SANDBOX = {"validated": True, "plan_id": "sbx-1"}


def stub_tool(directory, name="semgrep", body=None):
    path = Path(directory) / name
    path.write_text("#!/bin/sh\n" + (body or
                    'echo \'{"results": []}\'\n'))
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


class HarTests(unittest.TestCase):
    def test_recorded_redacted_and_counted(self):
        out = rs.har_record(HAR_BUNDLE)
        self.assertEqual(out["verdict"], "recorded")
        record = out["record"]
        self.assertEqual(record["entries"], 4)
        self.assertEqual(record["in_scope"], 2)
        self.assertEqual(record["dropped_out_of_scope"], 1)
        self.assertEqual(record["malformed"], 1)
        self.assertGreaterEqual(record["redacted_values"], 3)
        blob = json.dumps(out)
        self.assertNotIn("sekretvalue", blob)
        endpoints = [r["endpoint"] for r in record["endpoints"]]
        self.assertIn(
            "GET app.example.com/api/users/{id}", endpoints)
        self.assertTrue(out["session_hash"])

    def test_gates(self):
        self.assertEqual(rs.har_record({})["verdict"], "rejected")
        no_own = {**HAR_BUNDLE, "own_account": False}
        self.assertEqual(rs.har_record(no_own)["verdict"],
                         "rejected")
        empty = {**HAR_BUNDLE, "har": {"log": {"entries": []}}}
        out = rs.har_record(empty)
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(out["proof"], "NOT RUN")
        bad_shot = {**HAR_BUNDLE, "screenshot_sha256": "nope"}
        self.assertEqual(rs.har_record(bad_shot)["verdict"],
                         "rejected")

    def test_no_in_scope_is_not_run(self):
        bundle = {**HAR_BUNDLE, "scope_hosts": ["elsewhere.test"]}
        out = rs.har_record(bundle)
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(out["dropped_out_of_scope"], 3)


class ToolRunTests(unittest.TestCase):
    def bundle(self, stub, **extra):
        base = {"tool": "semgrep", "target": "labs/fixture",
                "scope_hosts": ["example.com"],
                "sandbox": SANDBOX, "tool_path": stub}
        base.update(extra)
        return base

    def test_local_run_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = rs.tool_run(self.bundle(stub_tool(tmp)))
        self.assertEqual(out["verdict"], "ran")
        self.assertEqual(out["record"]["exit_code"], 0)
        self.assertEqual(out["record"]["jsonl_lines"], 1)
        self.assertTrue(out["record"]["output_sha256"])
        self.assertEqual(out["findings"], 0)
        self.assertTrue(out["leads_only"])

    def test_plan_gate_and_missing_binary(self):
        self.assertEqual(rs.tool_plan({})["verdict"], "rejected")
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "semgrep")
            out = rs.tool_run(self.bundle(missing))
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(out["proof"], "NOT RUN")

    def test_host_execution_needs_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = stub_tool(tmp, name="httpx")
            bundle = {"tool": "httpx",
                      "target": "https://app.example.com",
                      "scope_hosts": ["example.com"],
                      "sandbox": SANDBOX, "tool_path": stub}
            out = rs.tool_run(bundle)
            self.assertEqual(out["verdict"], "rejected")
            out = rs.tool_run({**bundle, "owner_approved": True})
            self.assertEqual(out["verdict"], "ran")

    def test_tool_path_basename_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = stub_tool(tmp, name="evil")
            out = rs.tool_run(self.bundle(stub))
        self.assertEqual(out["verdict"], "rejected")

    def test_secret_refused(self):
        out = rs.tool_run({"tool": "semgrep",
                           "target": "api_key=sekretvalue"})
        self.assertEqual(out["verdict"], "rejected")


class DupeFetchTests(unittest.TestCase):
    def test_plan_never_dials(self):
        out = rs.dupe_fetch({"repos": ["owner/repo"],
                             "token_env": "GITHUB_TOKEN"})
        self.assertEqual(out["verdict"], "planned")
        self.assertEqual(out["proof"], "NOT RUN")
        self.assertIn("api.github.com/repos/owner/repo/issues",
                      out["plan"]["urls"][0])
        self.assertNotIn("sekret", json.dumps(out))

    def test_plan_gates(self):
        self.assertEqual(rs.dupe_fetch({})["verdict"], "rejected")
        self.assertEqual(
            rs.dupe_fetch({"repos": ["noslash"]})["verdict"],
            "rejected")
        self.assertEqual(
            rs.dupe_fetch({"repos": ["o/r"],
                           "token_env": "token value"})["verdict"],
            "rejected")
        self.assertEqual(
            rs.dupe_fetch({"repos": ["o/r"],
                           "execute_fetch": True})["verdict"],
            "rejected")

    def test_fetch_with_fixture_transport(self):
        def transport(url, token_env):
            self.assertEqual(token_env, "GITHUB_TOKEN")
            return [{"number": 7, "title": "reorg rollback broken",
                     "body": "utxo state never restored",
                     "state": "open",
                     "html_url": "https://github.com/o/r/issues/7",
                     "labels": [{"name": "bug"}]},
                    {"number": 8, "title": "fix parser",
                     "pull_request": {"url": "x"},
                     "state": "closed"}]
        out = rs.dupe_fetch(
            {"repos": ["o/r"], "token_env": "GITHUB_TOKEN",
             "execute_fetch": True, "owner_approved": True,
             "fetched_at": "2027-01-02T00:00:00+00:00"},
            transport=transport)
        self.assertEqual(out["verdict"], "fetched")
        self.assertEqual(out["count"], 2)
        kinds = {doc["kind"] for doc in out["corpus"]}
        self.assertEqual(kinds, {"issue", "pr"})
        status = rs.dupe_status(
            {"corpus": out["corpus"],
             "fetched_at": out["fetched_at"],
             "now": "2027-01-03T00:00:00+00:00"})
        self.assertEqual(status["verdict"], "complete")
        self.assertFalse(status["draft_blocked"])

    def test_fetch_failure_and_stale(self):
        def boom(url, token_env):
            raise OSError("down")
        out = rs.dupe_fetch(
            {"repos": ["o/r"], "execute_fetch": True,
             "owner_approved": True}, transport=boom)
        self.assertEqual(out["verdict"], "not-run")
        stale = rs.dupe_status(
            {"corpus": [{"id": "o/r#1"}],
             "fetched_at": "2026-01-01T00:00:00+00:00",
             "now": "2027-01-02T00:00:00+00:00"})
        self.assertEqual(stale["verdict"], "incomplete")
        self.assertTrue(stale["draft_blocked"])
        empty = rs.dupe_status({"corpus": []})
        self.assertEqual(empty["verdict"], "incomplete")


class CoverageTests(unittest.TestCase):
    def test_thin_pass_named(self):
        out = rs.coverage_margin({
            "total_percent": 90.75, "floor": 90,
            "files": {"machine/a.py": {"percent": 61},
                      "machine/b.py": {"percent": 99}}})
        self.assertEqual(out["verdict"], "thin")
        self.assertEqual(out["margin_points"], 0.75)
        self.assertEqual(out["below_count"], 1)
        self.assertEqual(out["below_threshold"][0]["path"],
                         "machine/a.py")

    def test_pass_fail_and_not_run(self):
        self.assertEqual(rs.coverage_margin(
            {"total_percent": 95})["verdict"], "pass")
        self.assertEqual(rs.coverage_margin(
            {"total_percent": 89})["verdict"], "fail")
        out = rs.coverage_margin({})
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(out["proof"], "NOT RUN")
        self.assertEqual(rs.coverage_margin(
            {"total_percent": 101})["verdict"], "rejected")

    def test_coverage_json_shape(self):
        out = rs.coverage_margin({"report": {
            "totals": {"percent_covered": 92.5},
            "files": {"machine/a.py": {
                "summary": {"percent_covered": 80}}}}})
        self.assertEqual(out["verdict"], "pass")
        self.assertEqual(out["files_checked"], 1)
        self.assertEqual(out["below_count"], 1)


class AutoTests(unittest.TestCase):
    def test_auto_denominator(self):
        out = rs.auto_pipeline({
            **HAR_BUNDLE, "repos": ["o/r"],
            "total_percent": 90.5})
        self.assertEqual(out["verdict"], "pipelined")
        self.assertIn("dupe_fetch", out["not_run"])
        self.assertEqual(out["findings"], 0)

    def test_mcp_count(self):
        self.assertEqual(len(mcp_server.TOOLS), 358)
        for name in ("seam_har", "seam_tool_plan", "seam_tool_run",
                     "seam_dupe_fetch", "seam_dupe_status",
                     "seam_coverage", "seam_auto"):
            self.assertIn(name, mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
