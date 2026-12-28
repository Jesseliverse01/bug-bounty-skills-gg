"""Whitebox, privacy gateway, signed RoE, sandbox lane. Local."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import attack_path  # noqa: E402
import mcp_server  # noqa: E402
import opplan  # noqa: E402
import privacy_gateway as privacy  # noqa: E402
import sandbox_postexploit as sandbox_lane  # noqa: E402
import whitebox_run as whitebox  # noqa: E402


def make_run():
    run = whitebox.init_run("lab-source", ["auth", "injection"])["run"]
    whitebox.add_recon(run, "routes.py")
    unit = whitebox.add_routing_unit(run, "api/routes")["routing_unit"]
    return run, unit


class Whitebox(unittest.TestCase):
    def test_hole_blocks_advance(self):
        run, unit = make_run()
        whitebox.add_scenario(run, unit["id"], "auth", "session fixation")
        check = whitebox.coverage_decisions(run)
        self.assertFalse(check["ok"])
        self.assertEqual(check["hole_count"], 1)
        run["phase"] = "scenarios"
        self.assertFalse(whitebox.advance(run, "owner")["ok"])

    def test_skip_reason_covers_and_flow_completes(self):
        run, unit = make_run()
        s = whitebox.add_scenario(
            run, unit["id"], "auth", "session fixation")["scenario"]
        whitebox.add_scenario(run, unit["id"], "injection", "",
                              skip_reason="no parser in this unit")
        self.assertTrue(whitebox.coverage_decisions(run)["ok"])
        whitebox.record_result(run, s["id"], "candidate", "fixation")
        cand = run["candidates"][0]
        whitebox.triage_candidate(run, cand["id"], "needs-proof")
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "run.json")
            whitebox.save_run(run, path)
            loaded = whitebox.load_run(path)
        self.assertEqual(whitebox.status(loaded)["coverage_holes"], 0)

    def test_bad_inputs_rejected(self):
        run, unit = make_run()
        self.assertFalse(whitebox.add_scenario(
            run, "nope", "auth", "x")["ok"])
        self.assertFalse(whitebox.add_scenario(
            run, unit["id"], "crypto", "x")["ok"])
        self.assertFalse(whitebox.record_result(
            run, "nope", "clean")["ok"])


class Privacy(unittest.TestCase):
    def test_tokenize_and_rehydrate(self):
        gateway = privacy.PrivacyGateway()
        result = gateway.tokenize(
            "host api.target-example.com at 203.0.113.7 "
            "mail ops@target-example.com key sk-abcdefghijklmnop1234")
        self.assertTrue(result["ok"])
        self.assertNotIn("203.0.113.7", result["text"])
        self.assertNotIn("sk-abcdefghijklmnop1234", result["text"])
        self.assertIn("203.0.113.7",
                      gateway.rehydrate(result["text"]))

    def test_fail_closed_on_private_key(self):
        result = privacy.tokenize_text(
            "-----BEGIN PRIVATE KEY-----\nabc")
        self.assertFalse(result["ok"])

    def test_example_host_kept(self):
        result = privacy.tokenize_text("see example.com docs")
        self.assertTrue(result["ok"])
        self.assertIn("example.com", result["text"])


class AttackPath(unittest.TestCase):
    def test_weakest_link_rules(self):
        steps = [
            {"step": "idor", "evidence": [
                {"kind": "packet", "ref": "pkt-1"}]},
            {"step": "admin", "evidence": []},
        ]
        result = attack_path.label_path(steps)
        self.assertEqual(result["label"], "possible")
        self.assertEqual(result["weakest_links"], ["admin"])
        steps[1]["evidence"] = [{"kind": "fact", "ref": "fact-9"}]
        self.assertEqual(attack_path.label_path(steps)["label"],
                         "evidence-backed")


class SignedRoe(unittest.TestCase):
    def plan(self, tmp):
        scope = Path(tmp) / "scope.txt"
        scope.write_text("example.com\n")
        result = opplan.build_opplan("https://example.com", scope)
        self.assertTrue(result["ok"])
        return result["opplan"]

    def test_tamper_blocks_dispatch_and_mcp(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = self.plan(tmp)
            self.assertFalse(opplan.verify_roe(plan)["ok"])
            opplan.sign_roe(plan, "owner")
            self.assertTrue(opplan.verify_roe(plan)["ok"])
            self.assertTrue(opplan.dispatch_packets(plan)["ok"])
            plan["roe"]["rate_per_sec"] = 500
            self.assertFalse(opplan.verify_roe(plan)["ok"])
            self.assertFalse(opplan.dispatch_packets(plan)["ok"])
            gate = mcp_server.enforce_roe({"_roe_plan": plan})
            self.assertFalse(gate["ok"])
            reply = mcp_server.handle({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "self_learn_review",
                           "arguments": {"_roe_plan": plan}}})
            self.assertTrue(reply["result"]["isError"])

    def test_mcp_roe_file_hook(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = self.plan(tmp)
            opplan.sign_roe(plan, "owner")
            path = Path(tmp) / "opplan.json"
            path.write_text(json.dumps(plan))
            os.environ["VULNEXGG_ROE_FILE"] = str(path)
            try:
                self.assertTrue(mcp_server.enforce_roe({})["ok"])
            finally:
                del os.environ["VULNEXGG_ROE_FILE"]


class SandboxLane(unittest.TestCase):
    def test_lab_fixture_fires_and_clean_quiet(self):
        result = sandbox_lane.lab_fixture()
        self.assertTrue(result["ok"])
        kinds = {f["kind"] for f in result["planted_findings"]}
        self.assertIn("outbound-webhook", kinds)
        self.assertIn("keyboard-hook", kinds)

    def test_scan_tree_persistence_and_perms(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cron.d").mkdir()
            (root / "cron.d" / "job").write_text("echo hi\n")
            loose = root / "loose.sh"
            loose.write_text("echo hi\n")
            loose.chmod(0o666)
            result = sandbox_lane.scan_tree(root)
            kinds = {f["kind"] for f in result["findings"]}
            self.assertIn("persistence-location", kinds)
            self.assertIn("world-writable", kinds)
            clean = root / "clean"
            clean.mkdir()
            (clean / "ok.txt").write_text("hello\n")
            self.assertEqual(
                sandbox_lane.scan_tree(clean)["finding_count"], 0)


class McpTools(unittest.TestCase):
    def test_new_tools_listed(self):
        names = {t["name"] for t in mcp_server.tool_list()}
        for name in ("whitebox_coverage", "privacy_tokenize",
                     "attack_path_label", "roe_verify",
                     "sandbox_scan"):
            self.assertIn(name, names)


if __name__ == "__main__":
    unittest.main()
