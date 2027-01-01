import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bundle_runner  # noqa: E402

ATTACK = "print('POC-CONFIRMED delta=100')\n"
CONTROL = "import sys\nprint('POC-NOT-CONFIRMED')\nsys.exit(1)\n"


def bundle(**over):
    base = {
        "finding": {"title": "Lab IDOR", "claimed_severity": "High",
                    "summary": "local fixture"},
        "poc": {"name": "poc.py", "content": ATTACK},
        "control": {"name": "control.py", "content": CONTROL},
        "scope": {"hosts": ["127.0.0.1"]},
        "engagement": {"id": "lab-engagement-1",
                       "marker_installed": True},
    }
    base.update(over)
    return base


class BundleRunTests(unittest.TestCase):
    def test_end_to_end_verified_recorded_run(self):
        out = bundle_runner.bundle_run(bundle())
        self.assertEqual(out["verdict"], "verified")
        self.assertEqual(out["proof"], "recorded")
        self.assertEqual(out["findings"], 1)
        self.assertEqual(out["claimed_severity"], "High")
        self.assertEqual(out["manifest"]["state"], "verified")
        runs = out["run_record"]["runs"]
        self.assertEqual(len(runs), 4)
        self.assertTrue(all(len(r["stdout_sha256"]) == 64
                            for r in runs))
        self.assertEqual(out["run_record"]["proof_harness"],
                         "confirmed")
        grade = bundle_runner.bundle_verify_record(
            {"manifest": out["manifest"]})
        self.assertEqual(grade["verdict"], "verified")

    def test_control_also_confirms_not_verified(self):
        out = bundle_runner.bundle_run(bundle(
            control={"name": "control.py", "content": ATTACK}))
        self.assertEqual(out["verdict"], "lead")
        self.assertEqual(out["proof"], "NOT RUN")
        self.assertEqual(out["findings"], 0)
        self.assertIn("control", out["reason"])

    def test_attack_missing_marker_not_verified(self):
        out = bundle_runner.bundle_run(bundle(
            poc={"name": "poc.py", "content": "print('nothing')\n"}))
        self.assertEqual(out["verdict"], "lead")
        self.assertIn("attack", out["reason"])

    def test_non_loopback_without_approval_not_run(self):
        out = bundle_runner.bundle_run(bundle(
            scope={"hosts": ["api.example.com"]}))
        self.assertEqual(out["verdict"], "planned")
        self.assertEqual(out["proof"], "NOT RUN")
        self.assertFalse(out["executed"])

    def test_non_loopback_with_approval_runs_local_fixture(self):
        out = bundle_runner.bundle_run(bundle(
            scope={"hosts": ["api.example.com"]},
            owner_approval={"approved": True,
                            "target": "api.example.com",
                            "approver": "owner"}))
        self.assertEqual(out["verdict"], "verified")
        self.assertEqual(out["network_posture"], "non-loopback")

    def test_shell_metachar_argv_rejected(self):
        out = bundle_runner.bundle_run(bundle(poc={
            "name": "poc.py", "content": ATTACK,
            "argv": ["python3", "{poc}", "; rm -rf /"]}))
        self.assertEqual(out["verdict"], "rejected")
        self.assertFalse(out["executed"])

    def test_unallowlisted_interpreter_rejected(self):
        out = bundle_runner.bundle_run(bundle(poc={
            "name": "poc.py", "content": ATTACK,
            "argv": ["bash", "{poc}"]}))
        self.assertEqual(out["verdict"], "rejected")

    def test_missing_marker_and_scope_fail_closed(self):
        out = bundle_runner.bundle_run(bundle(
            engagement={"id": "lab-engagement-1",
                        "marker_installed": False}))
        self.assertEqual(out["verdict"], "rejected")
        out = bundle_runner.bundle_run(bundle(scope={"hosts": []}))
        self.assertEqual(out["verdict"], "rejected")

    def test_timeout_handled_not_verified(self):
        slow = "import time\ntime.sleep(5)\nprint('POC-CONFIRMED')\n"
        out = bundle_runner.bundle_run(bundle(
            poc={"name": "poc.py", "content": slow}, timeout_s=1))
        self.assertEqual(out["verdict"], "lead")
        attack = [r for r in out["run_record"]["runs"]
                  if r["kind"] == "attack"]
        self.assertTrue(all(r["timed_out"] for r in attack))

    def test_tampered_manifest_rejected(self):
        out = bundle_runner.bundle_run(bundle())
        manifest = copy.deepcopy(out["manifest"])
        manifest["claimed_severity"] = "Critical"
        grade = bundle_runner.bundle_verify_record(
            {"manifest": manifest})
        self.assertEqual(grade["verdict"], "rejected")
        self.assertEqual(grade["proof"], "NOT RUN")

    def test_missing_title_and_content_rejected(self):
        self.assertEqual(bundle_runner.bundle_run({})["verdict"],
                         "rejected")
        out = bundle_runner.bundle_run(bundle(control={}))
        self.assertEqual(out["verdict"], "rejected")


if __name__ == "__main__":
    unittest.main()
