import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import forge_runner as fr
import mcp_server

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "labs" / "forge-runner"
BUNDLE = {"scope": ["fixture"], "project": str(LAB),
          "mode": "local"}


def stub_forge(directory, body):
    path = Path(directory) / "forge"
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


class ForgeRunnerTests(unittest.TestCase):
    def test_doctor_missing_is_not_run_with_install(self):
        out = fr.doctor({"forge_path": "/nonexistent/forge"})
        self.assertEqual(out["verdict"], "missing")
        self.assertEqual(out["proof"], "NOT RUN")
        self.assertIn("foundryup", out["install"])

    def test_doctor_stub_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = stub_forge(tmp, 'echo "forge Version: 9.9.9"\n')
            out = fr.doctor({"forge_path": stub})
            self.assertEqual(out["verdict"], "ready")
            self.assertIn("9.9.9", out["version"])

    def test_plan_gates(self):
        self.assertEqual(fr.plan({})["verdict"], "rejected")
        self.assertEqual(
            fr.plan({**BUNDLE, "mode": "broadcast"})["verdict"],
            "rejected")
        self.assertEqual(
            fr.plan({**BUNDLE, "match_test": "x;rm"})["verdict"],
            "rejected")
        local = fr.plan({**BUNDLE, "match_contract": "VaultTest",
                         "match_test": "testDepositWithdraw"})
        self.assertEqual(local["verdict"], "planned")
        self.assertFalse(local["broadcast"])
        self.assertIn("--match-contract", local["argv"])

    def test_fork_plan_needs_env_name_pin_and_approval(self):
        fork = {**BUNDLE, "mode": "fork"}
        self.assertEqual(fr.plan(fork)["verdict"], "rejected")
        fork.update({"rpc_env": "https://rpc.example/key",
                     "fork_block": 123, "owner_approved": True})
        self.assertEqual(fr.plan(fork)["verdict"], "rejected")
        fork["rpc_env"] = "ETH_RPC_URL"
        del fork["owner_approved"]
        self.assertEqual(fr.plan(fork)["verdict"], "rejected")
        fork["owner_approved"] = True
        planned = fr.plan(fork)
        self.assertEqual(planned["verdict"], "planned")
        self.assertIn("$ETH_RPC_URL", planned["argv"])
        self.assertNotIn("rpc.example", str(planned))

    def test_run_records_stub_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = stub_forge(
                tmp,
                'if [ "$1" = "--version" ]; then '
                'echo "forge Version: 9.9.9"; exit 0; fi\n'
                'echo "[PASS] testDepositWithdraw()"\n'
                'echo "[PASS] testOverdrawReverts()"\n')
            out = fr.run({**BUNDLE, "forge_path": stub})
            self.assertEqual(out["verdict"], "ran")
            self.assertTrue(out["ok"])
            self.assertEqual(out["record"]["passed"], 2)
            self.assertEqual(len(out["record"]["output_sha256"]),
                             64)

    def test_run_missing_binary_and_missing_rpc_not_run(self):
        out = fr.run({**BUNDLE, "forge_path": "/nonexistent/f"})
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(out["proof"], "NOT RUN")
        with tempfile.TemporaryDirectory() as tmp:
            stub = stub_forge(tmp, 'echo "forge Version: 9.9.9"\n')
            os.environ.pop("ETH_RPC_URL", None)
            out = fr.run({**BUNDLE, "forge_path": stub,
                          "mode": "fork", "rpc_env": "ETH_RPC_URL",
                          "fork_block": 123,
                          "owner_approved": True})
            self.assertEqual(out["verdict"], "not-run")
            self.assertIn("not set", out["reason"])

    def test_grade_attack_control_and_severity_verbatim(self):
        attack = {"exit_code": 0, "passed": 2,
                  "output_sha256": "a" * 64, "fork_block": 123}
        control = {"exit_code": 1, "passed": 0,
                   "output_sha256": "b" * 64, "fork_block": 123}
        out = fr.grade({"attack": attack, "control": control,
                        "mode": "fork",
                        "claimed_severity": "Critical"})
        self.assertEqual(out["verdict"], "proven")
        self.assertEqual(out["claimed_severity"], "Critical")
        bad = fr.grade({"attack": attack,
                        "control": {**control, "exit_code": 0},
                        "mode": "fork"})
        self.assertEqual(bad["verdict"], "lead")
        self.assertEqual(bad["proof"], "NOT RUN")
        unpinned = fr.grade(
            {"attack": attack,
             "control": {**control, "fork_block": 124},
             "mode": "fork"})
        self.assertEqual(unpinned["verdict"], "lead")

    def test_secret_rejected_and_auto_and_mcp_count(self):
        out = fr.plan({**BUNDLE, "note": "private_key=abc123"})
        self.assertEqual(out["verdict"], "rejected")
        auto = fr.auto_pipeline(BUNDLE)
        self.assertEqual(auto["verdict"], "pipelined")
        self.assertEqual(len(mcp_server.TOOLS), 351)


if __name__ == "__main__":
    unittest.main()
