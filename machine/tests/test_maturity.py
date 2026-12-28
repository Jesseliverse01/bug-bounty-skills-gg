"""Technical-maturity stack: observability, CLI status, packaging pins."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
sys.path.insert(0, str(ROOT / "tools-ci"))

from observability import EventLog, Metrics  # noqa: E402


class TestObservability(unittest.TestCase):
    def test_event_redacts_and_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = EventLog(Path(tmp) / "events.jsonl")
            log.event("daemon.job", job="j1", status="done", api_key="should-not-appear")
            log.event("daemon.job", job="j2", status="done")
            text = (Path(tmp) / "events.jsonl").read_text()
            self.assertNotIn("should-not-appear", text)
            self.assertIn("[REDACTED]", text)
            status = log.status()
            self.assertEqual(status["metrics"]["event.daemon.job"], 2)
            self.assertEqual(len(status["recent"]), 2)

    def test_metrics_persist(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.json"
            Metrics(path).inc("runs", 3)
            self.assertEqual(Metrics(path).snapshot()["runs"], 3)

    def test_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = EventLog(Path(tmp) / "events.jsonl", max_bytes=300, backups=2)
            for i in range(30):
                log.event("tick", i=i, pad="x" * 40)
            self.assertTrue((Path(tmp) / "events.jsonl.1").exists())


class TestPackagingPins(unittest.TestCase):
    def test_dev_pins_agree(self):
        import audit_deps

        dev = audit_deps.pins(ROOT / "requirements-dev.txt")
        constraints = audit_deps.pins(ROOT / "constraints.txt")
        self.assertTrue(dev)
        for name, version in dev.items():
            self.assertEqual(constraints.get(name), version, name)

    def test_pyproject_metadata(self):
        text = (ROOT / "pyproject.toml").read_text()
        for needle in (
            'name = "vulnexgg"',
            'version = "1.0.0"',
            'requires-python = ">=3.10"',
            "machine.vulnexgg_cli:main",
            "[tool.ruff]",
            "[tool.coverage.run]",
        ):
            self.assertIn(needle, text)

    def test_compat_floor(self):
        import compat_check

        problems = []
        for folder in ("machine", "tools-ci", "release-qa"):
            for path in sorted((ROOT / folder).rglob("*.py")):
                if (
                    ".cache" in path.parts
                    or "tests" in path.parts
                    or path.name == "compat_check.py"
                ):
                    continue
                problems += compat_check.check_file(path)
        self.assertEqual(problems, [])


class TestCliStatus(unittest.TestCase):
    def test_status_command(self):
        import io
        from contextlib import redirect_stdout

        import vulnexgg_cli

        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "events.jsonl"
            EventLog(log).event("boot")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = vulnexgg_cli.main(["status", "--log", str(log)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["metrics"]["event.boot"], 1)


if __name__ == "__main__":
    unittest.main()
