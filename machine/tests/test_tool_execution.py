import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tool_execution as te  # noqa: E402

SANDBOX = {"validated": True, "plan_id": "sbx-1"}


def plan(**over):
    req = {"tool": "httpx", "target": "https://app.example.com",
           "scope_hosts": ["example.com"], "sandbox": SANDBOX}
    req.update(over)
    return te.execution_plan(req)


class CatalogDoctorTests(unittest.TestCase):
    def test_catalog_waves_lanes_no_banned_entries(self):
        out = te.catalog()
        self.assertEqual(out["count"], 23)
        self.assertEqual(te.catalog("web2")["count"], 12)
        self.assertEqual(te.catalog("web3")["count"], 5)
        self.assertEqual(te.catalog("code")["count"], 6)
        names = {t["name"] for t in out["tools"]}
        self.assertTrue({"nuclei", "naabu", "semgrep",
                         "trufflehog", "zap"} <= names)
        for banned in ("responder", "evil-winrm", "msfvenom",
                       "hydra", "john", "hashcat"):
            self.assertNotIn(banned, names)
        for tool in out["tools"]:
            self.assertTrue(tool["repo"].startswith(
                "https://github.com/"))
            self.assertEqual(tool["status"], "lead-source")

    def test_doctor_missing_is_not_run(self):
        out = te.doctor({"tools": ["httpx", "nuclei", "nope"],
                         "present": ["httpx"]})
        self.assertEqual(out["ready"], 1)
        self.assertEqual(out["denominator"], 3)
        self.assertEqual(sorted(out["not_run"]),
                         ["nope", "nuclei"])
        missing = [t for t in out["tools"]
                   if t["tool"] == "nuclei"][0]
        self.assertEqual(missing["proof"], "NOT RUN")

    def test_doctor_real_which_path(self):
        out = te.doctor({"tools": ["httpx"]})
        self.assertEqual(out["count"], 1)
        self.assertIn(out["tools"][0]["status"],
                      ("ready", "missing"))


class PlanGateTests(unittest.TestCase):
    def test_plan_ok_subdomain_scope_argv_only(self):
        out = plan()
        self.assertTrue(out["ok"])
        self.assertFalse(out["shell"])
        self.assertEqual(out["argv"][0], "httpx")
        self.assertEqual(out["sandbox_plan_id"], "sbx-1")
        self.assertTrue(out["cache_key"])

    def test_empty_scope_refuses(self):
        self.assertFalse(plan(scope_hosts=[])["ok"])
        self.assertFalse(plan(scope_hosts=None)["ok"])

    def test_out_of_scope_and_unknown_and_no_target(self):
        self.assertFalse(plan(
            target="https://other.test")["ok"])
        self.assertFalse(plan(tool="nope")["ok"])
        self.assertFalse(plan(target="")["ok"])

    def test_shell_string_and_metachars_refused(self):
        self.assertFalse(plan(command="httpx -u x; id")["ok"])
        self.assertFalse(plan(shell=True)["ok"])
        self.assertFalse(plan(
            argv=["httpx", "-u", "x;id"])["ok"])
        self.assertFalse(plan(
            argv=["httpx", "$(id)"])["ok"])
        self.assertFalse(plan(argv="httpx -u x")["ok"])
        self.assertFalse(plan(argv=[])["ok"])
        self.assertFalse(plan(argv=["curl", "x"])["ok"])

    def test_secret_in_argv_refused(self):
        self.assertFalse(plan(argv=[
            "httpx", "-H", "ghp_" + "a" * 30])["ok"])
        self.assertFalse(plan(argv=[
            "httpx", "0x" + "ab" * 32])["ok"])

    def test_sandbox_required_validated(self):
        self.assertFalse(plan(sandbox=None)["ok"])
        self.assertFalse(plan(sandbox={
            "validated": False, "plan_id": "x"})["ok"])
        self.assertFalse(plan(sandbox={
            "validated": True})["ok"])

    def test_intrusive_needs_owner_approval(self):
        req = {"tool": "sqlmap",
               "target": "https://app.example.com/?id=1",
               "scope_hosts": ["example.com"],
               "sandbox": SANDBOX}
        self.assertFalse(te.execution_plan(req)["ok"])
        req["owner_approved"] = True
        out = te.execution_plan(req)
        self.assertTrue(out["ok"])
        self.assertTrue(out["subprocess_only"])

    def test_timeout_and_cap_bounds(self):
        self.assertFalse(plan(timeout_s=0)["ok"])
        self.assertFalse(plan(timeout_s=99999)["ok"])
        self.assertFalse(plan(timeout_s="60")["ok"])
        self.assertFalse(plan(output_cap_bytes=10)["ok"])
        self.assertFalse(plan(
            output_cap_bytes=10 ** 9)["ok"])
        self.assertTrue(plan(timeout_s=60,
                             output_cap_bytes=4096)["ok"])

    def test_code_lane_path_target(self):
        out = te.execution_plan({
            "tool": "semgrep", "target": "src/",
            "scope_hosts": ["example.com"],
            "sandbox": SANDBOX})
        self.assertTrue(out["ok"])
        self.assertEqual(out["lane"], "code")


class CacheRecordCardRankTests(unittest.TestCase):
    def test_cache_key_binds_scope_version_argv(self):
        base = te.cache_key(["example.com"], "httpx", "1.0",
                            ["httpx", "-u", "x"])
        self.assertNotEqual(base, te.cache_key(
            ["other.com"], "httpx", "1.0", ["httpx", "-u", "x"]))
        self.assertNotEqual(base, te.cache_key(
            ["example.com"], "httpx", "2.0",
            ["httpx", "-u", "x"]))
        self.assertNotEqual(base, te.cache_key(
            ["example.com"], "httpx", "1.0",
            ["httpx", "-u", "y"]))

    def test_cache_hit_miss_expired(self):
        key = te.cache_key(["example.com"], "httpx", "1.0",
                           ["httpx"])
        hit = te.cache_lookup({
            "cache_key": key, "now": 1000, "ttl_s": 100,
            "entries": [{"cache_key": key,
                         "created_at": 950}]})
        self.assertTrue(hit["hit"])
        expired = te.cache_lookup({
            "cache_key": key, "now": 2000, "ttl_s": 100,
            "entries": [{"cache_key": key,
                         "created_at": 950},
                        {"cache_key": "other",
                         "created_at": 1990}, "junk"]})
        self.assertFalse(expired["hit"])
        self.assertEqual(expired["expired"], 1)
        miss = te.cache_lookup({
            "scope_hosts": ["example.com"], "tool": "httpx",
            "argv": ["httpx"], "entries": []})
        self.assertFalse(miss["hit"])

    def test_record_truncates_hashes_leads_only(self):
        out = te.process_record({
            "plan": plan(output_cap_bytes=1024),
            "result": {"status": "completed", "exit_code": 0,
                       "duration_s": 1.5,
                       "stdout": "x" * 5000, "stderr": "e"},
            "records": [{"title": "Thing", "severity": "High",
                         "url": "https://app.example.com"}]})
        self.assertTrue(out["ok"])
        self.assertTrue(out["output_truncated"])
        self.assertEqual(len(out["output_preview"]), 1024)
        self.assertEqual(len(out["output_sha256"]), 64)
        self.assertEqual(out["findings"], 0)
        self.assertEqual(out["proof"], "NOT RUN")
        self.assertEqual(out["lead_count"], 1)
        self.assertEqual(out["leads"][0]["claimed_severity"],
                         "High")

    def test_record_refusals_and_statuses(self):
        self.assertFalse(te.process_record({})["ok"])
        self.assertFalse(te.process_record({
            "plan": plan(),
            "result": {"status": "running"}})["ok"])
        for status in ("timeout", "cancelled", "failed"):
            out = te.process_record({
                "plan": plan(), "result": {"status": status}})
            self.assertTrue(out["ok"])
            self.assertEqual(out["lead_count"], 0)

    def test_card_severity_verbatim_proof_not_run(self):
        out = te.evidence_card({
            "title": "IDOR on invoice", "tool": "httpx",
            "target": "https://app.example.com/inv/2",
            "claimed_severity": "High-Medium"})
        card = out["card"]
        self.assertEqual(card["claimed_severity"],
                         "High-Medium")
        self.assertEqual(card["proof"], "NOT RUN")
        self.assertEqual(card["findings"], 0)
        self.assertIn("High-Medium", card["markdown"])
        bare = te.evidence_card(None)["card"]
        self.assertEqual(bare["title"], "untitled lead")

    def test_rank_by_bug_home_lane_passive_first(self):
        out = te.rank_tools({"bug_homes": ["xss"],
                             "lane": "web2"})
        self.assertTrue(out["count"])
        self.assertEqual(out["ranked"][0]["tool"], "dalfox")
        empty = te.rank_tools({})
        self.assertTrue(all(r["score"] == 1
                            for r in empty["ranked"]))

    def test_auto_denominator_not_run(self):
        out = te.auto_pipeline({})
        self.assertEqual(out["denominator"], 5)
        self.assertEqual(sorted(out["not_run"]),
                         ["card", "plan", "record"])
        self.assertEqual(out["findings"], 0)
        full = te.auto_pipeline({
            "present": ["httpx"],
            "request": {"tool": "httpx",
                        "target": "https://app.example.com",
                        "scope_hosts": ["example.com"],
                        "sandbox": SANDBOX},
            "result": {"status": "completed",
                       "stdout": "ok"},
            "lead": {"title": "Thing"}})
        self.assertEqual(full["not_run"], [])
        self.assertTrue(full["stages"]["record"]["ok"])


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = te.main(argv)
        return code, json.loads(buf.getvalue())

    def test_cli_catalog_and_plan(self):
        code, out = self.run_cli(["catalog", "--lane", "code"])
        self.assertEqual(code, 0)
        self.assertEqual(out["count"], 6)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "req.json"
            path.write_text(json.dumps({
                "tool": "httpx",
                "target": "https://app.example.com",
                "scope_hosts": ["example.com"],
                "sandbox": SANDBOX}))
            code, out = self.run_cli(["plan", str(path)])
            self.assertEqual(code, 0)
            self.assertTrue(out["ok"])
            for cmd in ("doctor", "cache", "record", "card",
                        "rank", "auto"):
                code, out = self.run_cli([cmd, str(path)])
                self.assertIn(code, (0, 2))


if __name__ == "__main__":
    unittest.main()
