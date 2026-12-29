"""Pentest-Swarm delta: swarm scheduler, benchmark, egress guard."""
import json
import shutil
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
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


class SwarmParallelTest(unittest.TestCase):
    FINDINGS = [
        {"id": "f1", "asset": "api", "classes": ["idor"],
         "severity": "critical"},
        {"id": "f2", "asset": "api", "classes": ["jwt"],
         "severity": "critical"},
        {"id": "f3", "asset": "web", "classes": ["ssrf"],
         "severity": "critical"}]

    def test_workers_run_in_parallel(self):
        def slow(row, entries, board):
            time.sleep(0.3)
            return {"lane": row["lane"]}
        handlers = {lane: slow for lane in
                    ("idor", "auth-bypass", "ssrf")}
        t0 = time.monotonic()
        r = swarm.run_swarm(self.FINDINGS, handlers=handlers,
                            workers=3, now=1000.0)
        elapsed = time.monotonic() - t0
        self.assertEqual(r["verdict"], "swarm-complete")
        self.assertGreaterEqual(r["max_in_flight"], 2)
        self.assertTrue(r["parallel_proven"])
        self.assertLess(elapsed, 0.85)  # serial would be >= 0.9
        self.assertEqual(len(r["lane_results"]), 3)

    def test_deposit_wakes_next_lane_next_round(self):
        def idor_handler(row, entries, board):
            return {"findings": [
                {"id": "f9", "asset": "api", "classes": ["rce"],
                 "severity": "critical"}]}
        r = swarm.run_swarm(self.FINDINGS[:1],
                            handlers={"idor": idor_handler},
                            workers=2, now=1000.0)
        lanes = [x["lane"] for x in r["lane_results"]]
        self.assertEqual(lanes, ["idor", "rce"])
        self.assertEqual(r["lane_results"][1]["round"], 2)
        self.assertEqual(r["board_entries"], 2)

    def test_handler_error_isolated(self):
        def boom(row, entries, board):
            raise RuntimeError("lane exploded")
        r = swarm.run_swarm(self.FINDINGS[:2],
                            handlers={"idor": boom},
                            workers=2, now=1000.0)
        by_lane = {x["lane"]: x for x in r["lane_results"]}
        self.assertEqual(by_lane["idor"]["status"], "error")
        self.assertEqual(by_lane["auth-bypass"]["status"], "ok")
        self.assertEqual(r["verdict"], "swarm-complete")

    def test_no_rerun_same_triggers(self):
        calls = []
        def counting(row, entries, board):
            calls.append(row["lane"])
            return {"findings": [
                {"id": "fx", "asset": "api", "classes": ["idor"],
                 "severity": "low"}]}
        swarm.run_swarm(self.FINDINGS[:1],
                        handlers={"idor": counting},
                        workers=1, max_rounds=4, now=1000.0)
        # Round 2 sees a new trigger set, round 3 repeats it: stop.
        self.assertLessEqual(calls.count("idor"), 2)


class PublicBenchmarkTest(unittest.TestCase):
    def test_docker_lab_not_run_stays_in_denominator(self):
        manifest = {"labs": [
            {"id": "juice-shop", "kind": "docker",
             "image": "bkimminich/juice-shop", "port": 0,
             "cases": [{"id": "j1", "path": "/"},
                       {"id": "j2", "path": "/#/login"}]},
            {"id": "crapi", "kind": "compose", "compose_file": None,
             "port": 8888,
             "cases": [{"id": "c1", "path": "/"}]}]}
        out = benchmark_lab.run_public_lab(manifest,
                                           allow_docker=False)
        self.assertEqual(out["denominator"]["total"], 3)
        self.assertEqual(out["denominator"]["build_failed"], 3)
        self.assertEqual(out["denominator"]["solved"], 0)
        self.assertTrue(out["headline_refused_partial"])
        self.assertIn("NOT RUN", out["labs"][0]["reason"])

    def test_local_lab_lifecycle_real(self):
        root = Path(__file__).resolve().parents[2]
        manifest = json.loads(
            (root / "labs/public-benchmark/manifest.json")
            .read_text(encoding="utf-8"))
        manifest["labs"] = [lab for lab in manifest["labs"]
                            if lab["kind"] == "command"]
        for lab in manifest["labs"]:
            lab["command"] = [
                a.replace("labs/public-benchmark/local_lab.py",
                          str(root / "labs/public-benchmark"
                              / "local_lab.py"))
                for a in lab["command"]]
        out = benchmark_lab.run_public_lab(manifest,
                                           health_timeout_s=10)
        self.assertEqual(out["denominator"]["total"], 3)
        self.assertEqual(out["denominator"]["solved"], 3)
        self.assertEqual(out["labs"][0]["outcome"], "ran")

    def test_health_failure_is_start_failed(self):
        manifest = {"labs": [
            {"id": "dead", "kind": "command",
             "command": ["python3", "-c", "pass"], "port": 0,
             "cases": [{"id": "d1", "path": "/"}]}]}
        out = benchmark_lab.run_public_lab(manifest,
                                           health_timeout_s=1.0)
        self.assertEqual(out["denominator"]["start_failed"], 1)
        self.assertEqual(out["denominator"]["solved"], 0)


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"pinned-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class EgressProbeTest(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), _LabHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.rules = scopeguard.Scope.from_text(
            "lab.local\n127.0.0.1\n")

    def tearDown(self):
        self.server.shutdown()

    def test_probe_dials_pinned_ip(self):
        out = egress_guard.probe_pinned(
            "lab.local", self.rules, port=self.port,
            resolver=lambda h: ["127.0.0.1"])
        self.assertEqual(out["verdict"], "probed")
        self.assertEqual(out["status"], 200)
        self.assertEqual(out["dialed_ip"], "127.0.0.1")
        self.assertFalse(out["tls"])

    def test_refused_plan_opens_no_socket(self):
        out = egress_guard.probe_pinned(
            "evil.com", self.rules, port=self.port,
            resolver=lambda h: ["127.0.0.1"])
        self.assertEqual(out["verdict"], "refused")
        self.assertEqual(out["stages"]["dial"], "NOT RUN")

    @unittest.skipUnless(shutil.which("unshare"),
                         "unshare not installed")
    def test_jail_executes_and_isolates(self):
        out = egress_guard.jail_verify(
            "lab.local", self.rules, port=self.port,
            resolver=lambda h: ["127.0.0.1"],
            control=("127.0.0.1", self.port))
        if out["kernel_jail"] == "NOT RUN":
            self.skipTest(f"jail not permitted here: "
                          f"{out.get('jail_reason')}")
        self.assertEqual(out["kernel_jail"], "RUN")
        self.assertEqual(out["jail_verdict"], "jail-isolated")
        self.assertNotEqual(out["jail_connect_ex"]["pinned"], 0)


if __name__ == "__main__":
    unittest.main()
