"""Pentest-Swarm delta: swarm scheduler, benchmark, egress guard."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import benchmark_lab  # noqa: E402
import egress_guard  # noqa: E402
import scopeguard  # noqa: E402
import swarm_scheduler as swarm  # noqa: E402


class SwarmTest(unittest.TestCase):
    def test_validated_high_wakes_lane(self):
        r = swarm.auto_pipeline(
            [{"id": "f1", "asset": "api", "classes": ["idor"],
              "severity": "high", "validated": True}], now=1000.0)
        self.assertEqual(r["awakened"][0]["lane"], "idor")

    def test_decay_puts_lane_dormant(self):
        entries = [swarm.deposit(
            {"id": "f1", "classes": ["idor"], "severity": "high"},
            now=0.0)]
        r = swarm.schedule(entries, now=3600.0 * 6)
        self.assertEqual(r["verdict"], "all-dormant")

    def test_chain_emerges_same_asset(self):
        r = swarm.auto_pipeline([
            {"id": "a", "asset": "api", "classes": ["idor"],
             "severity": "high"},
            {"id": "b", "asset": "api", "classes": ["jwt"],
             "severity": "high"}], now=1000.0)
        self.assertEqual(len(r["chains"]), 1)
        self.assertEqual(r["chains"][0]["asset"], "api")

    def test_budget_cap_queues(self):
        findings = [{"id": str(i), "asset": "x", "classes": [c],
                     "severity": "critical"}
                    for i, c in enumerate(
                        ["idor", "jwt", "ssrf", "rce", "cache"])]
        r = swarm.auto_pipeline(findings, now=1000.0, max_lanes=2)
        self.assertEqual(len(r["awakened"]), 2)
        self.assertTrue(r["queued_over_budget"])


class BenchmarkTest(unittest.TestCase):
    def test_partial_denominator_refuses_headline(self):
        out = benchmark_lab.run_benchmark([
            {"id": "a", "detector": "jwt-none", "vulnerable": True,
             "code": "jwt.decode(t, verify=False)"},
            {"id": "b", "detector": "jwt-none", "vulnerable": True,
             "status": "build-failed"}])
        self.assertEqual(out["solve_rate_runnable"], 1.0)
        self.assertEqual(out["solve_rate_total"], 0.5)
        self.assertTrue(out["headline_refused_partial"])

    def test_lab_cases(self):
        root = Path(__file__).resolve().parents[2]
        cases = benchmark_lab.load_cases(
            root / "labs/swarm-benchmark-egress/cases.json")
        out = benchmark_lab.run_benchmark(cases)
        self.assertEqual(out["denominator"]["total"], 7)
        self.assertEqual(out["denominator"]["solved"], 5)


class EgressTest(unittest.TestCase):
    def setUp(self):
        self.rules = scopeguard.Scope.from_text("example.com\n")

    def test_pinned_dial_plan(self):
        plan = egress_guard.dial_plan(
            "example.com", self.rules,
            resolver=lambda h: ["93.184.216.34"])
        self.assertEqual(plan["verdict"], "dial-pinned")
        self.assertEqual(plan["pinned_ip"], "93.184.216.34")
        self.assertEqual(plan["kernel_jail"], "NOT RUN")

    def test_metadata_refused(self):
        plan = egress_guard.dial_plan(
            "example.com", self.rules,
            resolver=lambda h: ["169.254.169.254"])
        self.assertEqual(plan["verdict"], "refused")
        self.assertEqual(plan["stage"], "special-range")

    def test_rebinding_refused(self):
        answers = iter([["93.184.216.34"], ["93.184.216.35"]])
        plan = egress_guard.dial_plan(
            "example.com", self.rules,
            resolver=lambda h: next(answers))
        self.assertEqual(plan["stage"], "rebinding")

    def test_out_of_scope_host_refused(self):
        plan = egress_guard.dial_plan(
            "evil.com", self.rules,
            resolver=lambda h: ["93.184.216.34"])
        self.assertEqual(plan["stage"], "host-scope")

    def test_private_ip_refused(self):
        plan = egress_guard.dial_plan(
            "example.com", self.rules,
            resolver=lambda h: ["10.0.0.5"])
        self.assertEqual(plan["verdict"], "refused")


if __name__ == "__main__":
    unittest.main()
