"""Tests for the lightweight Android runtime lab (labs/mobile-proof)."""
import importlib.util
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[2] / "labs" / "mobile-proof" / "tinydroid_lab.py"
spec = importlib.util.spec_from_file_location("tinydroid_lab", LAB)
tinydroid_lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tinydroid_lab)


class DecideRuntime(unittest.TestCase):
    def test_triage_fits_lightweight_lane(self):
        lane, reasons = tinydroid_lab.decide_runtime(
            {"debuggable": True, "ram_budget_mb": 1024})
        self.assertEqual(lane, "tinydroid")
        self.assertTrue(any("run-as" in r for r in reasons))

    def test_play_integrity_forces_device(self):
        lane, _ = tinydroid_lab.decide_runtime(
            {"play_integrity": True, "debuggable": True})
        self.assertEqual(lane, "device")

    def test_production_frida_forces_avd(self):
        lane, _ = tinydroid_lab.decide_runtime(
            {"root_frida": True, "debuggable": False})
        self.assertEqual(lane, "avd")

    def test_newer_android_forces_avd(self):
        lane, _ = tinydroid_lab.decide_runtime({"min_android": 13})
        self.assertEqual(lane, "avd")


class Fixtures(unittest.TestCase):
    def test_debuggable_parsing(self):
        self.assertTrue(tinydroid_lab.manifest_is_debuggable(
            '<application android:debuggable="true">'))
        self.assertFalse(tinydroid_lab.manifest_is_debuggable(
            '<application android:label="prod">'))

    def test_logcat_scan_redacts(self):
        count, samples = tinydroid_lab.scan_logcat(
            ["I/lab: token=abc123secret", "I/lab: clean"])
        self.assertEqual(count, 1)
        self.assertNotIn("abc123secret", samples[0])

    def test_self_test_passes(self):
        self.assertEqual(tinydroid_lab.self_test(), 0)


if __name__ == "__main__":
    unittest.main()
