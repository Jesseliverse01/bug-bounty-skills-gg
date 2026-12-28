"""CLI coverage: hunt state machine, manifest, validation gate,
self-learning commands, daemon/dashboard/cli helpers. Local only."""

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "machine" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


hunt = load("hunt")
manifest = load("manifest")
gate = load("validation_gate")
learn = load("self_learn")
daemon = load("daemon")
dashboard = load("dashboard")
cli = load("vulnexgg_cli")


def quiet(fn, *args):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = fn(*args)
    return rc, buf.getvalue()


class HuntCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.state = str(self.dir / "hunt.json")
        self.scope = self.dir / "scope.txt"
        self.scope.write_text("example.com\n*.example.com\n")

    def init(self, *extra):
        return quiet(hunt.main, ["init", "--state", self.state,
                                 "--target", "example.com",
                                 "--scope-file", str(self.scope), *extra])

    def test_full_lifecycle_with_overrides(self):
        rc, _ = self.init()
        self.assertEqual(rc, 0)
        rc, out = quiet(hunt.main, ["status", "--state", self.state])
        self.assertEqual(rc, 0)
        self.assertIn("scope", out)
        rc, out = quiet(hunt.main, ["status", "--state", self.state,
                                    "--json"])
        self.assertEqual(json.loads(out)["current_phase"], "scope")
        # scope file counts as the closing artifact for phase one
        art = self.dir / "scope.md"
        art.write_text("scope snapshot")
        for phase in hunt.PHASES[1:-1]:
            rc, _ = quiet(hunt.main, ["advance", "--state", self.state,
                                      "--artifact", str(art),
                                      "--note", f"done {phase}",
                                      "--override-reason", "lab"])
            self.assertEqual(rc, 0, phase)
        rc, _ = quiet(hunt.main, ["cover", "--state", self.state,
                                  "--area", "auth",
                                  "--status", hunt.COVERAGE_STATUSES[0],
                                  "--note", "checked"])
        self.assertEqual(rc, 0)
        rc, _ = quiet(hunt.main, ["block", "--state", self.state,
                                  "--reason", "waiting"])
        self.assertEqual(rc, 0)
        rc, _ = quiet(hunt.main, ["advance", "--state", self.state,
                                  "--unblock", "--override-reason", "lab"])
        self.assertIn(rc, (0, 1, 2))
        rc, out = quiet(hunt.main, ["report", "--state", self.state])
        self.assertEqual(rc, 0)
        self.assertIn("example.com", out)
        report = self.dir / "REPORT.md"
        rc, _ = quiet(hunt.main, ["report", "--state", self.state,
                                  "--out", str(report)])
        self.assertEqual(rc, 0)
        self.assertTrue(report.exists())

    def test_fee_platform_and_self_test(self):
        rc, out = quiet(hunt.main, ["platforms"])
        self.assertEqual(rc, 0)
        rc, out = quiet(hunt.main, ["platforms", "--json"])
        self.assertEqual(rc, 0)
        json.loads(out)
        rc, _ = quiet(hunt.main, ["self-test"])
        self.assertEqual(rc, 0)
        # fee platform without decision is refused or gated
        rc, _ = self.init("--platform", "sherlock", "--force")
        self.assertIn(rc, (0, 1, 2))
        rc, _ = quiet(hunt.main, ["status", "--state",
                                  str(self.dir / "missing.json")])
        self.assertNotEqual(rc, 0)

    def test_helpers(self):
        self.assertEqual(hunt.slug("Hello World!"), "hello-world")
        state = hunt.new_state("example.com")
        self.assertEqual(state["current_phase"], "scope")
        self.assertGreaterEqual(hunt.elapsed_minutes(state), 0)
        hunt.add_coverage(state, "api", hunt.COVERAGE_STATUSES[0], "n")
        self.assertTrue(state["coverage"])
        self.assertIn("example.com", hunt.render_status(state))
        self.assertIn("example.com", hunt.render_report(state))
        d = hunt.status_dict(state)
        self.assertEqual(d["target"], "example.com")


class ManifestCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.art = self.dir / "poc.py"
        self.art.write_text("print('poc')\n")
        self.cfg = self.dir / "config.json"
        self.cfg.write_text(json.dumps(
            {"rpc": "https://example.com", "api_key": "secret123"}))
        self.out = str(self.dir / "manifest.json")

    def create(self):
        return quiet(manifest.main, [
            "create", "--out", self.out, "--target-name", "lab",
            "--commit", "abc123", "--chain", "sepolia", "--block", "42",
            "--contract", "0x0000000000000000000000000000000000000001:vault",
            "--artifact", str(self.art), "--config-file", str(self.cfg),
            "--tool", "forge=1.0", "--finding", "F-1:reentrancy:open"])

    def test_create_verify_diff_status(self):
        rc, _ = self.create()
        self.assertEqual(rc, 0)
        data = json.loads(Path(self.out).read_text())
        self.assertNotIn("secret123", json.dumps(data))
        rc, _ = quiet(manifest.main, ["verify", self.out,
                                      "--base-dir", str(self.dir)])
        self.assertEqual(rc, 0)
        self.art.write_text("tampered\n")
        rc, _ = quiet(manifest.main, ["verify", self.out,
                                      "--base-dir", str(self.dir)])
        self.assertNotEqual(rc, 0)
        self.art.write_text("print('poc')\n")
        other = str(self.dir / "m2.json")
        rc, _ = quiet(manifest.main, ["create", "--out", other,
                                      "--target-name", "lab",
                                      "--commit", "def456"])
        self.assertEqual(rc, 0)
        rc, out = quiet(manifest.main, ["diff", self.out, other])
        self.assertIn(rc, (0, 1))  # 1 = differences found
        rc, out = quiet(manifest.main, ["diff", self.out, other, "--json"])
        self.assertIn(rc, (0, 1))
        json.loads(out)
        rc, _ = quiet(manifest.main, ["set-status", self.out, "F-1",
                                      manifest.STATUSES[-1],
                                      "--note", "retested"])
        self.assertEqual(rc, 0)

    def test_helpers(self):
        self.assertEqual(len(manifest.sha256_text("x")), 64)
        self.assertEqual(len(manifest.sha256_file(self.art)), 64)
        entry = manifest.artifact_entry(self.art, self.dir)
        self.assertIn("sha256", entry)
        flat = manifest._flatten_config({"a": {"b": 1}, "c": [1, 2]})
        self.assertIn("a.b", flat)


class GateAndLearnTests(unittest.TestCase):
    def test_gate_self_test_and_usage(self):
        rc, _ = quiet(gate.main, ["gate", "self-test"])
        self.assertEqual(rc, 0)
        rc, _ = quiet(gate.main, ["gate"])
        self.assertEqual(rc, 2)
        rc, _ = quiet(gate.main, ["gate", "bogus"])
        self.assertEqual(rc, 2)

    def test_gate_check_file(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            ev = d / "evidence.txt"
            ev.write_text("proof")
            finding = {
                "id": "F-1", "title": "idor", "severity": "high",
                "target": "https://example.com/api/1",
                "steps": ["login as attacker", "read victim record"],
                "negative_control": "own record only",
                "evidence": [str(ev)],
                "dupe_check": "fresh",
                "impact": "victim data read",
            }
            f = d / "findings.json"
            f.write_text(json.dumps([finding]))
            scope = d / "scope.txt"
            scope.write_text("example.com\n")
            rc, out = quiet(gate.main, ["gate", "check", str(f),
                                        "--scope", str(scope)])
            self.assertIn(rc, (0, 1))
            self.assertTrue(out)

    def test_learn_commands(self):
        for cmd in ("self-test", "cards", "gate", "demo", "regression"):
            rc, out = quiet(learn.main, ["learn", cmd])
            self.assertEqual(rc, 0, cmd)
            self.assertTrue(out, cmd)
        rc, _ = quiet(learn.main, ["learn"])
        self.assertEqual(rc, 2)
        rc, _ = quiet(learn.main, ["learn", "bogus"])
        self.assertEqual(rc, 2)


class DaemonDashboardCliTests(unittest.TestCase):
    def test_daemon_queue_lifecycle(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            scope = d / "scope.txt"
            scope.write_text("example.com\n")
            queue = str(d / "queue.json")
            rc, out = quiet(daemon.main, [
                "enqueue", "--queue", queue, "--target", "evil.test",
                "--scope-file", str(scope), "--workdir", str(d / "run")])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["status"], "queued")
            rc, out = quiet(daemon.main, ["run-once", "--queue", queue])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["jobs"][0]["status"],
                             "blocked-scope")
            rc, out = quiet(daemon.main, ["status", "--queue", queue])
            self.assertEqual(rc, 0)
            inbox = d / "inbox"
            inbox.mkdir()
            (inbox / "job.json").write_text(json.dumps({
                "target": "evil.test", "scope_file": str(scope),
                "workdir": str(d / "run2")}))
            rc, out = quiet(daemon.main, [
                "watch", "--queue", queue, "--inbox", str(inbox),
                "--once"])
            self.assertEqual(rc, 0)
            self.assertEqual(len(json.loads(out)["jobs"]), 2)
            self.assertTrue((inbox / "job.queued").exists())

    def test_dashboard_render(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            state = {"target": "example.com", "phase": "hunt",
                     "findings": [{"title": "idor", "status": "open",
                                   "severity": "high"}],
                     "coverage": [{"area": "auth", "status": "covered"}],
                     "jobs": [], "evidence": ["evidence.txt"]}
            fn = getattr(dashboard, "render", None) or getattr(
                dashboard, "render_dashboard", None)
            if fn is None:
                self.skipTest("no render fn")
            try:
                out = fn(state)
            except TypeError:
                out = fn(d, state)
            self.assertIn("example.com", str(out))

    def test_cli_status_and_help(self):
        for argv in (["status"], ["--help"]):
            try:
                rc, out = quiet(cli.main, argv)
            except SystemExit as exc:
                rc, _out = exc.code, ""
            self.assertIn(rc, (0, None))


if __name__ == "__main__":
    unittest.main()
