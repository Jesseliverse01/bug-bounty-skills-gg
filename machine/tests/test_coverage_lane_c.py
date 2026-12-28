#!/usr/bin/env python3
"""Coverage lane C: hunt.py CLI/gates, scopeguard.py endpoint and
rebinding edges, evidence.py packaging, chain_plan.py planning.

Local only: temp dirs, mocked DNS and mocked NVD HTTP. No network.
Run: python3 -m unittest machine.tests.test_coverage_lane_c
  or: python3 machine/tests/test_coverage_lane_c.py
"""

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

MACHINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(MACHINE))

import chain_plan  # noqa: E402
import evidence  # noqa: E402
import hunt  # noqa: E402
import scopeguard  # noqa: E402
from scopeguard import Scope  # noqa: E402

TODAY = datetime.now(timezone(timedelta(hours=7))).date().isoformat()


def capture(fn, *args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = fn(*args)
    return rc, out.getvalue(), err.getvalue()


class TmpCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, text):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path


# ------------------------------------------------------------------ hunt

class HuntGateHelperTests(unittest.TestCase):
    def test_resolve_fee_status_matrix(self):
        self.assertEqual(hunt.resolve_fee_status("", ""), "free")
        self.assertEqual(hunt.resolve_fee_status("sherlock"), "stake")
        self.assertEqual(hunt.resolve_fee_status(" SHERLOCK "), "stake")
        self.assertEqual(hunt.resolve_fee_status("no-such-platform"),
                         "unknown")
        # An explicit verified status beats the platform default.
        self.assertEqual(hunt.resolve_fee_status("sherlock", "Free"),
                         "free")
        with self.assertRaises(ValueError):
            hunt.resolve_fee_status("sherlock", "cheap")

    def test_platform_data_age(self):
        now = datetime.fromisoformat("2027-01-26T12:00:00+07:00")
        self.assertIsNone(hunt.platform_data_age_days(""))
        self.assertIsNone(hunt.platform_data_age_days("not-a-date"))
        self.assertAlmostEqual(
            hunt.platform_data_age_days("2026-12-27", now=now), 30.5,
            places=1)
        aware = hunt.platform_data_age_days("2027-01-25T12:00:00+00:00",
                                           now=now)
        self.assertAlmostEqual(aware, 0.71, places=1)

    def test_fee_gate_stale_and_unparseable(self):
        stale_now = datetime.fromisoformat("2027-03-01T12:00:00+07:00")
        state = hunt.new_state("example.test", platform="bugcrowd",
                               fee_checked_at=TODAY)
        self.assertIsNone(hunt.fee_gate_problem(state))
        problem = hunt.fee_gate_problem(state, now=stale_now)
        self.assertIn("recheck", problem)
        bad = hunt.new_state("example.test", platform="bugcrowd",
                             fee_checked_at="whenever")
        self.assertIn("unparseable", hunt.fee_gate_problem(bad))
        # No platform named: staleness never gates a direct hunt.
        direct = hunt.new_state("example.test",
                                fee_checked_at="2020-01-01")
        self.assertIsNone(hunt.fee_gate_problem(direct, now=stale_now))

    def test_fee_gate_fee_and_unknown_wording(self):
        fee = hunt.new_state("example.test", platform="yeswehack",
                             fee_checked_at=TODAY)
        self.assertIn("charges hunters (fee)",
                      hunt.fee_gate_problem(fee))
        decided = hunt.new_state("example.test", platform="yeswehack",
                                 fee_decision="owner approved credits",
                                 fee_checked_at=TODAY)
        self.assertIsNone(hunt.fee_gate_problem(decided))
        unknown = hunt.new_state("example.test", platform="cantina",
                                 fee_checked_at=TODAY)
        self.assertIn("not proof of $0", hunt.fee_gate_problem(unknown))

    def test_trust_gate_bands(self):
        def state_with(trust, platform="self-hosted"):
            state = hunt.new_state("example.test", platform=platform,
                                   fee_status="free",
                                   fee_checked_at=TODAY)
            state["platform"]["trust"] = trust
            return state

        self.assertIn("no trust score",
                      hunt.trust_gate_problem(state_with({})))
        self.assertIsNone(hunt.trust_gate_problem(
            state_with({}, platform="bugcrowd")))
        self.assertIn("too low", hunt.trust_gate_problem(
            state_with({"score": 80, "band": "skip_fee_gate"})))
        self.assertIn("too low", hunt.trust_gate_problem(
            state_with({"score": 20, "band": "caution"})))
        self.assertIsNone(hunt.trust_gate_problem(
            state_with({"score": 20, "band": "skip",
                        "decision": "owner accepts"})))
        self.assertIsNone(hunt.trust_gate_problem(
            state_with({"score": 90, "band": "hunt"})))

    def test_contest_days_left(self):
        now = datetime.fromisoformat("2027-01-10T12:00:00+07:00")
        plain = hunt.new_state("example.test")
        self.assertIsNone(hunt.contest_days_left(plain, now=now))
        bad = hunt.new_state("example.test", contest_deadline="soon")
        self.assertIsNone(hunt.contest_days_left(bad, now=now))
        future = hunt.new_state("example.test",
                                contest_deadline="2027-01-15")
        self.assertEqual(hunt.contest_days_left(future, now=now), 4.5)
        past = hunt.new_state("example.test",
                              contest_deadline="2027-01-01T00:00:00+07:00")
        self.assertLess(hunt.contest_days_left(past, now=now), 0)

    def test_new_state_validation_and_defaults(self):
        with self.assertRaises(ValueError):
            hunt.new_state("example.test", kyc_status="maybe")
        with self.assertRaises(ValueError):
            hunt.new_state("example.test", fee_status="cheap")
        state = hunt.new_state("Weird Target!!", nsloc="4200",
                               prize_pool=100000)
        self.assertTrue(state["hunt_id"].startswith("weird-target-"))
        self.assertEqual(state["platform"]["nsloc"], 4200)
        self.assertEqual(state["platform"]["prize_pool"], "100000")
        self.assertEqual(state["platform"]["kyc_status"], "none")
        self.assertEqual(hunt.slug("!!!"), "hunt")
        named = hunt.new_state("example.test", platform="bugcrowd",
                               fee_checked_at=TODAY)
        self.assertEqual(named["platform"]["kyc_status"], "submit")
        self.assertIn("no hunter submission fee",
                      named["platform"]["gate_note"])

    def test_elapsed_minutes(self):
        state = hunt.new_state("example.test")
        state["started_epoch"] = 1000.0
        self.assertEqual(hunt.elapsed_minutes(state, now_epoch=4600.0),
                         60.0)
        # A clock before the start never yields negative elapsed time.
        self.assertEqual(hunt.elapsed_minutes(state, now_epoch=500.0),
                         0.0)


class HuntStateTests(TmpCase):
    def scoped_state(self, **kwargs):
        self.write("scope.txt", "*.example.test\n")
        kwargs.setdefault("fee_checked_at", TODAY)
        state = hunt.new_state("example.test", scope_file="scope.txt",
                               **kwargs)
        state["phases"]["scope"]["artifacts"].append("scope.txt")
        return state

    def test_load_state_errors_and_roundtrip(self):
        with self.assertRaises(ValueError):
            hunt.load_state(self.dir / "missing.json")
        bad = self.write("bad.json", "{not json")
        with self.assertRaises(ValueError):
            hunt.load_state(bad)
        other = self.write("other.json", json.dumps({"tool": "nope"}))
        with self.assertRaises(ValueError):
            hunt.load_state(other)
        nested = self.dir / "deep" / "hunt.json"
        hunt.save_state(nested, self.scoped_state())
        loaded = hunt.load_state(nested)
        self.assertEqual(loaded["target"], "example.test")
        checkpoint = hunt.write_phase_checkpoint(nested, loaded)
        self.assertEqual(checkpoint.name, "hunt.checkpoint.json")
        self.assertTrue(checkpoint.is_file())

    def test_missing_criteria_variants(self):
        state = hunt.new_state("example.test")
        missing = hunt.missing_criteria(state, "scope",
                                        base_dir=self.dir)
        self.assertEqual(len(missing), 1)
        art = self.write("scope.md", "pinned")
        self.assertEqual(hunt.missing_criteria(
            state, "scope", extra_artifacts=[str(art)],
            base_dir=self.dir), [])
        # artifact-or-zero: a zero note closes it even when a listed
        # artifact file does not exist on disk.
        self.assertEqual(hunt.missing_criteria(
            state, "hunt", extra_artifacts=["gone.json"],
            note="zero candidates", base_dir=self.dir), [])
        missing = hunt.missing_criteria(state, "hunt",
                                        note="some candidates",
                                        base_dir=self.dir)
        self.assertIn("zero result", missing[0])
        missing = hunt.missing_criteria(state, "recon",
                                        extra_artifacts=[str(art)],
                                        base_dir=self.dir)
        self.assertEqual(len(missing), 1)
        self.assertIn("coverage ledger", missing[0])

    def test_advance_refusals(self):
        state = self.scoped_state()
        with self.assertRaises(hunt.GateRefusal):
            hunt.advance(state, to="scope", base_dir=self.dir)
        with self.assertRaises(ValueError):
            hunt.advance(state, to="lunch", base_dir=self.dir)
        state["current_phase"] = "retest"
        with self.assertRaises(hunt.GateRefusal):
            hunt.advance(state, base_dir=self.dir)
        state["status"] = "completed"
        with self.assertRaises(hunt.GateRefusal):
            hunt.advance(state, to="scope", base_dir=self.dir)

    def test_advance_backwards_resets_later_phases(self):
        state = self.scoped_state()
        hunt.advance(state, base_dir=self.dir)
        self.write("surface.json", "{}")
        hunt.add_coverage(state, "api", "covered")
        hunt.advance(state, artifacts=["surface.json", "surface.json"],
                     note="recon done", base_dir=self.dir)
        self.assertEqual(state["current_phase"], "hypothesis")
        # Duplicate artifact recorded once.
        self.assertEqual(state["phases"]["recon"]["artifacts"],
                         ["surface.json"])
        hunt.advance(state, to="scope", base_dir=self.dir)
        self.assertEqual(state["budgets"]["loops_used"], 1)
        self.assertEqual(state["phases"]["scope"]["status"], "active")
        self.assertEqual(state["phases"]["recon"]["status"], "pending")
        self.assertIsNone(state["phases"]["recon"]["completed_at_wib"])
        self.assertEqual(state["phases"]["hypothesis"]["status"],
                         "pending")

    def test_complete_override_then_success(self):
        state = self.scoped_state()
        state["current_phase"] = "retest"
        with self.assertRaises(hunt.GateRefusal):
            hunt.complete(state, base_dir=self.dir)
        self.assertNotEqual(state["status"], "completed")
        hunt.complete(state, note="retest clean",
                      override_reason="fix verified on staging",
                      base_dir=self.dir)
        self.assertEqual(state["status"], "completed")
        self.assertIsNone(state["blocked"])
        self.assertEqual(state["overrides"][0]["phase"], "retest")
        self.assertIn("fix verified", state["overrides"][0]["reason"])

    def test_block_and_coverage_validation(self):
        state = self.scoped_state()
        with self.assertRaises(ValueError):
            hunt.block(state, "   ")
        hunt.block(state, "waiting on account")
        self.assertEqual(state["blocked"]["phase"], "scope")
        with self.assertRaises(ValueError):
            hunt.add_coverage(state, "api", "done-ish")
        with self.assertRaises(ValueError):
            hunt.add_coverage(state, "  ", "covered")
        first = hunt.add_coverage(state, "Invoice API", "partial", "a")
        again = hunt.add_coverage(state, "invoice api", "covered", "b")
        self.assertIs(first, again)
        self.assertEqual(len(state["coverage"]), 1)
        self.assertEqual(state["coverage"][0]["status"], "covered")
        self.assertEqual(state["coverage"][0]["note"], "b")


class HuntGraphRenderTests(TmpCase):
    def test_load_graph_validation(self):
        empty = hunt.load_graph(self.dir / "missing.json")
        self.assertEqual(empty["goals"], [])
        self.assertEqual(empty["counters"]["fact"], 0)
        not_obj = self.write("g1.json", "[1, 2]")
        with self.assertRaises(ValueError):
            hunt.load_graph(not_obj)
        partial = self.write("g2.json", json.dumps({"goals": []}))
        with self.assertRaises(ValueError):
            hunt.load_graph(partial)
        # Counters default from list lengths when absent.
        full = {key: [] for key in hunt.GRAPH_KINDS.values()}
        full["facts"] = [{"id": "FACT-1"}]
        path = self.write("g3.json", json.dumps(full))
        loaded = hunt.load_graph(path)
        self.assertEqual(loaded["counters"]["fact"], 1)
        self.assertEqual(loaded["counters"]["goal"], 0)

    def test_graph_counts_and_sync_edges(self):
        state = hunt.new_state("example.test")
        self.assertIsNone(hunt.graph_counts(state, self.dir))
        self.assertEqual(hunt.sync_attack_graph(state, self.dir), 0)
        state["attack_graph"] = "graph.json"
        counts = hunt.graph_counts(state, self.dir)
        self.assertEqual(counts, {k: 0 for k in hunt.GRAPH_KINDS.values()})
        self.write("graph.json", "{corrupt")
        self.assertIsNone(hunt.graph_counts(state, self.dir))
        self.assertEqual(hunt.sync_attack_graph(state, self.dir), 0)

    def test_sync_records_skipped_phases_once(self):
        self.write("scope.txt", "*.example.test\n")
        state = hunt.new_state("example.test", scope_file="scope.txt",
                               attack_graph="graph.json",
                               fee_checked_at=TODAY)
        state["phases"]["scope"]["artifacts"].append("scope.txt")
        hunt.advance(state, to="report",
                     override_reason="early draft requested",
                     note="scope pinned", base_dir=self.dir)
        graph = json.loads((self.dir / "graph.json").read_text())
        titles = [f["title"] for f in graph["facts"]]
        self.assertIn("Phase scope: done", titles)
        self.assertIn("Phase recon: skipped-override", titles)
        self.assertEqual(hunt.sync_attack_graph(state, self.dir), 0)
        graph = json.loads((self.dir / "graph.json").read_text())
        self.assertEqual(len(graph["goals"]), 1)
        self.assertEqual(len(graph["intents"]), 1)

    def test_render_status_and_report_branches(self):
        state = hunt.new_state(
            "example.test", platform="guardian-defender",
            fee_decision="owner read the terms", fee_checked_at=TODAY,
            contest_deadline="2099-01-15", prize_pool="100000",
            nsloc=4200, attack_graph="graph.json")
        hunt.add_coverage(state, "invoice API", "covered", "replay done")
        hunt.block(state, "waiting on test account")
        state["overrides"].append(
            {"at_wib": "2026-12-28T00:00:00+07:00", "phase": "scope",
             "reason": "owner call", "waived": ["artifact"]})
        status = hunt.render_status(state, self.dir)
        for needle in ("Platform: guardian-defender",
                       "decision: owner read the terms",
                       "Contest deadline: 2099-01-15",
                       "prize pool 100000", "4200 nSLOC",
                       "Blocked: waiting on test account",
                       "Overrides recorded: 1", "Attack graph:",
                       "Coverage: 1 covered"):
            self.assertIn(needle, status)
        report = hunt.render_report(state, self.dir)
        for needle in ("| invoice API | covered | scope | replay done |",
                       "owner call (waived: artifact)",
                       "## Attack graph", "## History"):
            self.assertIn(needle, report)
        info = hunt.status_dict(state, self.dir)
        self.assertIsNotNone(info["platform"]["contest_days_left"])
        self.assertIsNotNone(info["platform"]["fee_data_age_days"])

    def test_render_empty_coverage_and_completed_gate(self):
        state = hunt.new_state("example.test")
        report = hunt.render_report(state, self.dir)
        self.assertIn("Nothing recorded. That is a gap", report)
        self.assertIn("No overrides", report)
        state["status"] = "completed"
        self.assertEqual(hunt.status_dict(state, self.dir)
                         ["next_gate_missing"], [])


class HuntCliTests(TmpCase):
    def setUp(self):
        super().setUp()
        self.state = str(self.dir / "hunt.json")
        self.scope = self.write("scope.txt", "*.example.test\n")

    def init(self, *extra):
        return capture(hunt.main, ["init", "--state", self.state,
                                   "--target", "example.test",
                                   "--scope-file", str(self.scope),
                                   "--fee-checked-at", TODAY, *extra])

    def test_init_exists_force_and_checkpoint(self):
        rc, out, _ = self.init()
        self.assertEqual(rc, 0)
        self.assertIn("created at phase scope", out)
        self.assertTrue((self.dir / "hunt.checkpoint.json").is_file())
        rc, _, err = self.init()
        self.assertEqual(rc, 2)
        self.assertIn("already exists", err)
        rc, _, _ = self.init("--force")
        self.assertEqual(rc, 0)
        loaded = hunt.load_state(self.state)
        self.assertEqual(loaded["phases"]["scope"]["artifacts"],
                         [str(self.scope)])

    def test_init_unknown_platform_starts_but_fee_refuses(self):
        rc, _, _ = self.init("--platform", "cantina")
        self.assertEqual(rc, 0)
        rc, _, err = self.init("--force", "--platform", "immunefi")
        self.assertEqual(rc, 1)
        self.assertIn("fee decision", err)
        rc, _, _ = self.init("--force", "--platform", "immunefi",
                             "--fee-decision", "owner approved credits")
        self.assertEqual(rc, 0)

    def test_init_trust_signals_paths(self):
        signals = self.write("signals.json", json.dumps({"fee": "fee"}))
        rc, _, err = self.init("--platform", "self-hosted",
                               "--fee-status", "free",
                               "--trust-signals", str(signals))
        self.assertEqual(rc, 1)
        self.assertIn("trust", err)
        rc, _, _ = self.init("--platform", "self-hosted",
                             "--fee-status", "free",
                             "--trust-signals", str(signals),
                             "--trust-decision", "owner accepts risk")
        self.assertEqual(rc, 0)
        bad = self.write("bad-signals.json", "{nope")
        rc, _, err = self.init("--force", "--trust-signals", str(bad))
        self.assertEqual(rc, 2)
        self.assertIn("trust signals unreadable", err)
        bogus = self.write("bogus.json",
                           json.dumps({"hosting": "moon"}))
        rc, _, _ = self.init("--force", "--trust-signals", str(bogus))
        self.assertEqual(rc, 2)

    def test_init_save_failure_is_bad_input(self):
        blocker = self.write("blocker", "a file, not a directory")
        rc, _, err = capture(
            hunt.main, ["init", "--state", str(blocker / "hunt.json"),
                        "--target", "example.test"])
        self.assertEqual(rc, 2)
        self.assertIn("error:", err)

    def test_cli_missing_state_each_command(self):
        missing = str(self.dir / "missing.json")
        for argv in (["status"], ["advance"], ["block", "--reason", "x"],
                     ["complete"], ["cover", "--area", "api",
                                     "--status", "covered"],
                     ["report"]):
            rc, _, err = capture(hunt.main,
                                 [*argv, "--state", missing])
            self.assertEqual(rc, 2, argv)
            self.assertIn("state not found", err)

    def test_cli_gate_refusals_and_unblock(self):
        rc, _, _ = capture(hunt.main, ["init", "--state", self.state,
                                       "--target", "example.test"])
        self.assertEqual(rc, 0)
        # No scope artifact recorded: advance is a gate refusal (1).
        rc, _, err = capture(hunt.main, ["advance", "--state",
                                         self.state])
        self.assertEqual(rc, 1)
        self.assertIn("refused:", err)
        rc, _, err = capture(hunt.main, ["complete", "--state",
                                         self.state])
        self.assertEqual(rc, 1)
        self.assertIn("retest", err)
        rc, out, _ = capture(hunt.main, ["block", "--state", self.state,
                                         "--reason", "waiting"])
        self.assertEqual(rc, 0)
        self.assertIn("blocked in phase scope", out)
        rc, _, _ = capture(hunt.main, ["advance", "--state", self.state,
                                       "--artifact", str(self.scope)])
        self.assertEqual(rc, 1)
        rc, out, _ = capture(hunt.main,
                             ["advance", "--state", self.state,
                              "--unblock",
                              "--artifact", str(self.scope)])
        self.assertEqual(rc, 0)
        self.assertIn("phase: recon", out)

    def test_cli_cover_update_and_status_json(self):
        self.init()
        for area, status in (("Invoice API", "partial"),
                             ("invoice api", "covered")):
            rc, out, _ = capture(hunt.main,
                                 ["cover", "--state", self.state,
                                  "--area", area, "--status", status])
            self.assertEqual(rc, 0)
            self.assertIn("coverage:", out)
        rc, out, _ = capture(hunt.main, ["status", "--state", self.state,
                                         "--json"])
        self.assertEqual(rc, 0)
        info = json.loads(out)
        self.assertEqual(len(info["coverage_ledger"]), 1)
        self.assertEqual(info["coverage"]["covered"], 1)

    def test_cli_platforms_and_self_test(self):
        rc, out, _ = capture(hunt.main, ["platforms"])
        self.assertEqual(rc, 0)
        self.assertIn("sherlock", out)
        self.assertIn("fee=stake", out)
        rc, out, _ = capture(hunt.main, ["platforms", "--json"])
        data = json.loads(out)
        self.assertEqual(data["platforms"]["immunefi"]["fee_status"],
                         "fee")
        rc, out, _ = capture(hunt.main, ["self-test"])
        self.assertEqual(rc, 0)
        self.assertIn("PASS", out)

    def test_cli_argparse_rejects_bad_choices(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                hunt.main(["advance", "--state", self.state,
                           "--to", "lunch"])
            with self.assertRaises(SystemExit):
                hunt.main(["init", "--state", self.state,
                           "--target", "example.test",
                           "--fee-status", "cheap"])
            with self.assertRaises(SystemExit):
                hunt.main([])


# ------------------------------------------------------------ scopeguard

ENDPOINT_SCOPE = ("api.example.com\n"
                  "endpoint: GET https://api.example.com/v1/invoices\n")


class ScopeEndpointTests(unittest.TestCase):
    def test_exact_endpoint_match_is_case_insensitive_method(self):
        scope = Scope.from_text(ENDPOINT_SCOPE)
        decision = scope.check_endpoint(
            "get", "https://api.example.com/v1/invoices")
        self.assertTrue(decision.allowed, decision.reason)
        self.assertIn("exact endpoint rule", decision.reason)

    def test_endpoint_mismatches_deny(self):
        scope = Scope.from_text(ENDPOINT_SCOPE)
        for method, url in (
                ("POST", "https://api.example.com/v1/invoices"),
                ("GET", "https://api.example.com/v1/invoices/1"),
                ("GET", "https://api.example.com/v1/invoice"),
                ("GET", "http://api.example.com/v1/invoices"),
                ("GET", "https://api.example.com:8443/v1/invoices"),
                ("GET", "https://api.example.com/v1/invoices/")):
            decision = scope.check_endpoint(method, url)
            self.assertFalse(decision.allowed, (method, url))
            self.assertIn("no exact endpoint rule", decision.reason)

    def test_endpoint_never_widens_host_scope(self):
        # Endpoint rule alone does not authorize its host.
        only = Scope.from_text(
            "endpoint: GET https://api.example.com/v1/invoices\n")
        self.assertFalse(only.check_endpoint(
            "GET", "https://api.example.com/v1/invoices").allowed)
        # Endpoint for a foreign host does not widen host scope either.
        foreign = Scope.from_text(
            "example.com\n"
            "endpoint: GET https://other.example.net/v1/invoices\n")
        self.assertFalse(foreign.check_endpoint(
            "GET", "https://other.example.net/v1/invoices").allowed)

    def test_host_check_ignores_endpoint_rules(self):
        scope = Scope.from_text(ENDPOINT_SCOPE)
        self.assertTrue(scope.check(
            "https://api.example.com/anything").allowed)

    def test_endpoint_exclusion_wins(self):
        scope = Scope.from_text(
            ENDPOINT_SCOPE
            + "!endpoint: GET https://api.example.com/v1/invoices\n")
        decision = scope.check_endpoint(
            "GET", "https://api.example.com/v1/invoices")
        self.assertFalse(decision.allowed)
        self.assertIn("excluded by endpoint rule", decision.reason)
        # exclude: spelling parses the same way.
        scope = Scope.from_text(
            ENDPOINT_SCOPE
            + "exclude: endpoint: POST https://api.example.com/v1/x\n")
        self.assertFalse(scope.check_endpoint(
            "POST", "https://api.example.com/v1/x").allowed)

    def test_endpoint_with_explicit_port(self):
        scope = Scope.from_text(
            "api.example.com\n"
            "endpoint: GET https://api.example.com:8443/v1/invoices\n")
        self.assertTrue(scope.check_endpoint(
            "GET", "https://api.example.com:8443/v1/invoices").allowed)
        self.assertFalse(scope.check_endpoint(
            "GET", "https://api.example.com/v1/invoices").allowed)

    def test_invalid_endpoint_rules_fail_closed(self):
        for line in ("endpoint: GET",
                     "endpoint: FETCH https://api.example.com/x",
                     "endpoint: GET api.example.com/x",
                     "endpoint: GET https://user@api.example.com/x",
                     "!endpoint:"):
            with self.assertRaises(scopeguard.ScopeError, msg=line):
                Scope.from_text(line + "\n")


class ScopeParseEdgeTests(unittest.TestCase):
    def test_scope_entry_forms(self):
        scope = Scope.from_text(
            "# comment line\n"
            "\n"
            "example.com  # apex, inline comment\n"
            "https://*.example.com/some/path\n"
            "api.example.net:8443\n"
            "static.example.org/assets\n"
            "exclude: admin.example.com\n"
            "!203.0.113.0/25\n"
            "[2001:db8::1]\n")
        self.assertTrue(scope.check("example.com").allowed)
        self.assertTrue(scope.check("deep.sub.example.com").allowed)
        self.assertFalse(scope.check("admin.example.com").allowed)
        self.assertTrue(scope.check("api.example.net").allowed)
        self.assertTrue(scope.check("static.example.org").allowed)
        self.assertFalse(scope.check("203.0.113.10").allowed)
        self.assertTrue(scope.check("2001:db8::1").allowed)
        kinds = {r.kind for r in scope.rules}
        self.assertEqual(kinds, {"exact", "wildcard", "cidr", "ip"})

    def test_invalid_scope_lines_raise_with_lineno(self):
        for text in ("!\n", "exclude:\n", "https:///path\n",
                     "*.localhost\n", "*.foo.localhost\n",
                     "foo.*.example.com\n", "203.0.113.7/24\n",
                     "https://user@example.com/\n",
                     "ftp://example.com/\n", "exam ple.com\n",
                     "a..b.com\n", "under_score.example.com\n"):
            with self.assertRaises(scopeguard.ScopeError, msg=text):
                Scope.from_text(text)
        with self.assertRaises(scopeguard.ScopeError) as ctx:
            Scope.from_text("example.com\nbad_host!.com\n")
        self.assertIn("scope line 2", str(ctx.exception))

    def test_hostname_normalization_edges(self):
        scope = Scope.from_text("*.example.com\nexample.com\n")
        # IDNA name normalizes to punycode and matches the wildcard.
        decision = scope.check("münchen.example.com")
        self.assertTrue(decision.allowed, decision.reason)
        self.assertEqual(decision.normalized,
                         "xn--mnchen-3ya.example.com")
        for target in ("under_score.example.com", "singlelabel",
                       "example.123", "-bad.example.com",
                       "bad-.example.com", "a" * 64 + ".example.com",
                       "%65xample.com", ".example.com",
                       "example.com.."):
            self.assertFalse(scope.check(target).allowed, target)
        long_host = ".".join(["a" * 63] * 4) + ".example.com"
        self.assertFalse(scope.check(long_host).allowed)

    def test_target_url_edges(self):
        scope = Scope.from_text("example.com\n")
        self.assertTrue(scope.check("wss://example.com/socket").allowed)
        self.assertTrue(scope.check("example.com:8443/path").allowed)
        self.assertTrue(scope.check("https://EXAMPLE.com./").allowed)
        for target in (None, "", "   ", "//example.com/path",
                       "ftp://example.com/", "https:///path",
                       "https://example.com:0/",
                       "https://example.com:99999/",
                       "https://example.com:abc/",
                       "https://user:pass@example.com/",
                       "*.example.com", "example.com;id",
                       "https://example.com/../etc",
                       "https://example.com/%2e%2e/etc"):
            self.assertFalse(scope.check(target).allowed, repr(target))

    def test_embedded_foreign_hosts_rejected(self):
        scope = Scope.from_text("example.com\n")
        foreign = (
            "https://example.com/?x=https://evil.com/steal",
            "https://example.com/?x=%2f%2fevil.com%2fsteal",
            "https://example.com/?x=user@evil.com/path",
            "https://example.com/?next=evil.com/path",
            "https://example.com/?redirect_uri=https://evil.com/cb",
            "https://example.com/#https://evil.com",
        )
        for target in foreign:
            decision = scope.check(target)
            self.assertFalse(decision.allowed, target)
            self.assertIn("foreign host", decision.reason)
        same = (
            "https://example.com/?next=https://example.com/home",
            "https://example.com/?next=/dashboard",
            "https://example.com/?q=invoice",
            "https://example.com/#section",
        )
        for target in same:
            self.assertTrue(scope.check(target).allowed, target)

    def test_cidr_target_edges(self):
        scope = Scope.from_text("203.0.113.0/24\n2001:db8::/32\n")
        self.assertTrue(scope.check("203.0.113.128/25").allowed)
        self.assertTrue(scope.check("2001:db8:1::/48").allowed)
        for target in ("203.0.113.7/24",      # host bits set
                       "203.0.113.0/33",      # invalid prefix
                       "203.0.112.0/23",      # wider than scope
                       "2001:db9::/32"):      # outside scope
            self.assertFalse(scope.check(target).allowed, target)

    def test_decision_line_format(self):
        scope = Scope.from_text("example.com\n")
        self.assertTrue(scope.check("example.com").line().startswith(
            "IN-SCOPE example.com:"))
        self.assertTrue(scope.check("evil.com").line().startswith(
            "OUT-OF-SCOPE evil.com:"))


class ScopeSpecialTests(unittest.TestCase):
    def test_metadata_ips_need_exact_rule(self):
        broad = Scope.from_text("0.0.0.0/0\n::/0\n")
        for ip in ("169.254.169.254", "169.254.170.2",
                   "100.100.100.200", "fd00:ec2::254",
                   "127.0.0.1", "169.254.1.1",
                   "224.0.0.1", "0.0.0.0", "255.255.255.255",
                   "fe80::1", "::1", "::"):
            self.assertFalse(broad.check(ip).allowed, ip)
        for ip in ("169.254.169.254", "100.100.100.200",
                   "fd00:ec2::254", "224.0.0.1", "127.0.0.1"):
            exact = Scope.from_text(ip + "\n")
            self.assertTrue(exact.check(ip).allowed, ip)

    def test_localhost_needs_exact_rule(self):
        wild = Scope.from_text("*.example.com\n")
        self.assertFalse(wild.check("localhost").allowed)
        self.assertFalse(wild.check("foo.localhost").allowed)
        exact = Scope.from_text("localhost\nfoo.localhost\n")
        self.assertTrue(exact.check("localhost").allowed)
        self.assertTrue(exact.check("foo.localhost").allowed)
        self.assertFalse(exact.check("bar.localhost").allowed)

    def test_cidr_overlapping_special_range_denied(self):
        scope = Scope.from_text("0.0.0.0/0\n")
        for target in ("127.0.0.0/8", "169.254.0.0/16",
                       "224.0.0.0/4"):
            decision = scope.check(target)
            self.assertFalse(decision.allowed, target)
            self.assertIn("overlaps", decision.reason)
        self.assertTrue(scope.check("203.0.113.0/24").allowed)

    def test_exclusions_only_scope_denies(self):
        scope = Scope.from_text("!example.com\n")
        decision = scope.check("other.example.com")
        self.assertFalse(decision.allowed)
        self.assertIn("empty", decision.reason)


class FakeResolver:
    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def resolve(self, host):
        self.calls.append(host)
        return list(self.answers)


class ScopeResolveTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope.from_text("*.example.com\nexample.com\n")

    def test_public_answer_pinned(self):
        resolver = FakeResolver(["93.184.216.34", "93.184.216.35"])
        pinned, reason = scopeguard.resolve_and_check(
            "app.example.com", self.scope, resolver=resolver)
        self.assertEqual(pinned, "93.184.216.34")
        self.assertIn("resolved public", reason)

    def test_out_of_scope_host_never_resolves(self):
        resolver = FakeResolver(["93.184.216.34"])
        pinned, reason = scopeguard.resolve_and_check(
            "evil.com", self.scope, resolver=resolver)
        self.assertIsNone(pinned)
        self.assertIn("out of scope", reason)
        self.assertEqual(resolver.calls, [])

    def test_rebinding_answers_denied(self):
        for answers in (["127.0.0.1"], ["169.254.169.254"],
                        ["100.100.100.200"], ["10.0.0.5"],
                        ["192.168.1.1"], ["172.16.0.9"],
                        ["93.184.216.34", "10.0.0.5"],  # mixed
                        ["fe80::1"], ["::1"]):
            pinned, reason = scopeguard.resolve_and_check(
                "app.example.com", self.scope,
                resolver=FakeResolver(answers))
            self.assertIsNone(pinned, answers)
            self.assertIn("denied", reason)

    def test_empty_and_invalid_answers_denied(self):
        pinned, reason = scopeguard.resolve_and_check(
            "app.example.com", self.scope, resolver=FakeResolver([]))
        self.assertIsNone(pinned)
        self.assertIn("no answers", reason)
        pinned, reason = scopeguard.resolve_and_check(
            "app.example.com", self.scope,
            resolver=FakeResolver(["not-an-ip"]))
        self.assertIsNone(pinned)
        self.assertIn("invalid IP", reason)

    def test_doc_net_and_ipv6_public_answers_allowed(self):
        pinned, _ = scopeguard.resolve_and_check(
            "app.example.com", self.scope,
            resolver=FakeResolver(["203.0.113.9"]))
        self.assertEqual(pinned, "203.0.113.9")
        pinned, _ = scopeguard.resolve_and_check(
            "app.example.com", self.scope,
            resolver=FakeResolver(["2606:4700:4700::1111"]))
        self.assertEqual(pinned, "2606:4700:4700::1111")

    def test_default_resolver_mocked_dns(self):
        infos = [(2, 1, 6, "", ("93.184.216.34", 0)),
                 (2, 1, 6, "", ("8.8.8.8", 0)),
                 (2, 1, 6, "", ("8.8.8.8", 0))]
        with mock.patch.object(scopeguard.socket, "getaddrinfo",
                               return_value=infos) as gai:
            pinned, reason = scopeguard.resolve_and_check(
                "app.example.com", self.scope)
        gai.assert_called_once_with("app.example.com", None)
        self.assertEqual(pinned, "8.8.8.8")  # sorted, deduplicated
        self.assertIn("93.184.216.34", reason)

    def test_default_resolver_failure_denied(self):
        with mock.patch.object(scopeguard.socket, "getaddrinfo",
                               side_effect=OSError("NXDOMAIN")):
            pinned, reason = scopeguard.resolve_and_check(
                "app.example.com", self.scope)
        self.assertIsNone(pinned)
        self.assertIn("DNS resolution failed", reason)


class ScopeCliTests(TmpCase):
    def setUp(self):
        super().setUp()
        self.scope_file = self.write(
            "scope.txt", ENDPOINT_SCOPE + "!admin.example.com\n")

    def test_check_endpoint_cli(self):
        rc, out, _ = capture(scopeguard.main, [
            "check-endpoint", "https://api.example.com/v1/invoices",
            "--scope", str(self.scope_file)])
        self.assertEqual(rc, 0)
        self.assertIn("IN-SCOPE", out)
        rc, _, err = capture(scopeguard.main, [
            "check-endpoint", "--method", "POST",
            "https://api.example.com/v1/invoices",
            "--scope", str(self.scope_file)])
        self.assertEqual(rc, 3)
        self.assertIn("OUT-OF-SCOPE", err)

    def test_scope_from_environment(self):
        with mock.patch.dict(os.environ,
                             {"SCOPE_FILE": str(self.scope_file)}):
            rc, out, _ = capture(scopeguard.main,
                                 ["check", "api.example.com"])
        self.assertEqual(rc, 0)
        self.assertIn("IN-SCOPE", out)

    def test_no_scope_anywhere_is_config_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            rc, _, err = capture(scopeguard.main,
                                 ["check", "api.example.com"])
        self.assertEqual(rc, 2)
        self.assertIn("no scope file", err)

    def test_cli_argument_errors(self):
        scope = str(self.scope_file)
        # check-list takes exactly one hosts file.
        rc, _, _ = capture(scopeguard.main,
                           ["check-list", "a.txt", "b.txt",
                            "--scope", scope])
        self.assertEqual(rc, 2)
        rc, _, _ = capture(scopeguard.main,
                           ["check-list", str(self.dir / "missing.txt"),
                            "--scope", scope])
        self.assertEqual(rc, 2)
        # No targets at all denies.
        rc, _, err = capture(scopeguard.main, ["check", "--scope", scope])
        self.assertEqual(rc, 3)
        self.assertIn("no targets", err)
        # Invalid scope content is a config error, not a deny.
        bad = self.write("bad-scope.txt", "*.localhost\n")
        rc, _, err = capture(scopeguard.main,
                             ["check", "example.com",
                              "--scope", str(bad)])
        self.assertEqual(rc, 2)
        self.assertIn("scope line 1", err)

    def test_cli_targets_file_combined_with_positional(self):
        hosts = self.write("hosts.txt",
                           "# comment\n\napi.example.com\n")
        rc, out, _ = capture(scopeguard.main, [
            "check", "api.example.com,,", "--targets-file", str(hosts),
            "--scope", str(self.scope_file)])
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("IN-SCOPE"), 2)

    def test_scope_from_file_bad_utf8(self):
        path = self.dir / "scope.bin"
        path.write_bytes(b"example.com\n\xff\xfe\n")
        with self.assertRaises(scopeguard.ScopeError):
            Scope.from_file(path)
        with self.assertRaises(scopeguard.ScopeError):
            Scope.from_file(self.dir / "missing.txt")


# -------------------------------------------------------------- evidence

class EvidenceRedactTests(unittest.TestCase):
    def test_empty_and_plain_text_survive(self):
        self.assertEqual(evidence.redact(""), "")
        self.assertIsNone(evidence.redact(None))
        plain = "GET https://example.com/invoices?id=42 returned 200"
        self.assertEqual(evidence.redact(plain), plain)

    def test_header_and_cookie_redaction(self):
        out = evidence.redact(
            "Authorization: Basic dXNlcjpwYXNzd29yZA==\n"
            "Authorization: Bearer abcdef1234567890\n"
            "bare Bearer abcdef1234567890 token\n"
            "Cookie: session=supersecret; theme=dark; plain\n"
            "Set-Cookie: auth=supersecret; Path=/\n")
        self.assertNotIn("dXNlcjpwYXNzd29yZA", out)
        self.assertNotIn("abcdef1234567890", out)
        self.assertNotIn("supersecret", out)
        self.assertNotIn("dark", out)       # cookie values all masked
        self.assertIn("theme=", out)        # cookie names kept
        self.assertIn("plain", out)         # valueless part kept
        self.assertIn("[REDACTED]", out)

    def test_key_value_and_json_redaction(self):
        out = evidence.redact(
            '{"api_key": "keymaterial123", "note": "keep me"}\n'
            "password=hunter2secret&next=/home\n"
            "client_secret: shhh-secret-value\n"
            "session_id=abc123session\n"
            "token=[REDACTED]\n")
        for secret in ("keymaterial123", "hunter2secret",
                       "shhh-secret-value", "abc123session"):
            self.assertNotIn(secret, out)
        self.assertIn("keep me", out)
        self.assertIn("next=/home", out)
        self.assertIn("token=[REDACTED]", out)  # not double-masked

    def test_well_known_token_shapes(self):
        secrets = [
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_" + "A" * 36,
            "github_pat_" + "B" * 30,
            "sk-" + "c" * 32,
            "xoxb-" + "1234567890-abcdefghij",
            "AIza" + "D" * 35,
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
        ]
        out = evidence.redact("leaked: " + " ".join(secrets))
        for secret in secrets:
            self.assertNotIn(secret, out)
        self.assertEqual(out.count("[REDACTED]"), len(secrets))

    def test_pem_private_key_block(self):
        pem = ("-----BEGIN RSA PRIVATE KEY-----\n"
               "MIIEowIBAAKCAQEAsecretmaterial\n"
               "-----END RSA PRIVATE KEY-----")
        out = evidence.redact(f"key follows\n{pem}\nend")
        self.assertNotIn("secretmaterial", out)
        self.assertIn("key follows", out)
        self.assertIn("end", out)

    def test_slugify(self):
        self.assertEqual(evidence.slugify("Hello, World!"), "hello-world")
        self.assertEqual(evidence.slugify("!!!"), "finding")
        self.assertEqual(evidence.slugify(""), "finding")
        long = evidence.slugify("a " * 40)
        self.assertLessEqual(len(long), 48)
        self.assertFalse(long.endswith("-"))


class EvidenceInputTests(TmpCase):
    def test_run_dir_whitelist_dedupe_and_caps(self):
        run = self.dir / "run"
        run.mkdir()
        (run / "nuclei.txt").write_text(
            "https://example.com/a\n\nhttps://example.com/a\n"
            "plain finding line\n")
        (run / "xss.txt").write_text("https://example.com/a\n")
        (run / "session-cookies.txt").write_text("session=secret\n")
        (run / "notes.md").write_text("not whitelisted\n")
        findings, notes = evidence.findings_from_run_dir(run, 500)
        # Duplicate within one source dropped; same line from another
        # source is a separate finding. Non-whitelisted files ignored.
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0]["url"], "https://example.com/a")
        self.assertIsNone(findings[1]["url"])
        self.assertIn("nuclei.txt: 2 finding(s)", notes)
        self.assertFalse(any("session" in n for n in notes))

    def test_run_dir_finding_cap(self):
        run = self.dir / "run"
        run.mkdir()
        (run / "nuclei.txt").write_text("one\ntwo\nthree\n")
        (run / "xss.txt").write_text("four\n")
        findings, notes = evidence.findings_from_run_dir(run, 2)
        self.assertEqual(len(findings), 2)
        self.assertTrue(any("cap 2 reached" in n for n in notes))

    def test_run_dir_unreadable_file_noted(self):
        run = self.dir / "run"
        run.mkdir()
        (run / "nuclei.txt").write_text("finding\n")
        with mock.patch.object(Path, "read_text",
                               side_effect=OSError(13, "denied")):
            findings, notes = evidence.findings_from_run_dir(run, 500)
        self.assertEqual(findings, [])
        self.assertIn("unreadable (denied)", notes[0])

    def test_run_dir_long_line_truncated(self):
        run = self.dir / "run"
        run.mkdir()
        (run / "blind.txt").write_text("x" * 3000 + "\n")
        findings, _ = evidence.findings_from_run_dir(run, 500)
        self.assertEqual(len(findings[0]["title"]), 120)
        self.assertEqual(len(findings[0]["evidence"]),
                         evidence.MAX_LINE_CHARS)

    def test_json_shapes_and_fallbacks(self):
        path = self.write("findings.json", json.dumps({"results": [
            "string finding",
            42,
            {"name": "named", "severity": 7, "url": 123,
             "description": "desc", "detail": "more",
             "source": "scanner", "remediation": "patch it",
             "cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/"
                                 "S:U/C:H/I:H/A:H", "score": 9.8}},
            {"url": "https://example.com/only-url"},
            {"custom": "field only"},
        ]}))
        findings, notes = evidence.findings_from_json(path, 500)
        self.assertEqual(len(findings), 4)  # non-dict 42 skipped
        self.assertEqual(findings[0]["title"], "string finding")
        self.assertEqual(findings[1]["severity"], "7")
        self.assertEqual(findings[1]["url"], "123")
        self.assertEqual(findings[1]["evidence"], "desc\nmore")
        self.assertEqual(findings[1]["fix"], "patch it")
        self.assertIn("AV:N", findings[1]["cvss_vector"])
        self.assertEqual(findings[2]["title"],
                         "https://example.com/only-url")
        self.assertEqual(findings[3]["title"], "untitled finding")
        self.assertIn("custom", findings[3]["evidence"])
        self.assertIn("4 finding(s)", notes[0])

    def test_json_list_and_cap(self):
        path = self.write("findings.json",
                          json.dumps([{"title": f"f{i}"}
                                      for i in range(5)]))
        findings, notes = evidence.findings_from_json(path, 2)
        self.assertEqual(len(findings), 2)
        self.assertTrue(any("cap 2 reached" in n for n in notes))

    def test_json_errors(self):
        with self.assertRaises(ValueError):
            evidence.findings_from_json(self.dir / "missing.json", 5)
        bad = self.write("bad.json", "{nope")
        with self.assertRaises(ValueError):
            evidence.findings_from_json(bad, 5)
        scalar = self.write("scalar.json", '"just a string"')
        with self.assertRaises(ValueError):
            evidence.findings_from_json(scalar, 5)
        not_list = self.write("notlist.json",
                              json.dumps({"findings": {"a": 1}}))
        with self.assertRaises(ValueError):
            evidence.findings_from_json(not_list, 5)


class EvidencePackTests(TmpCase):
    def finding(self, **overrides):
        base = {"title": "Invoice IDOR token=supersecret",
                "source": "manual", "severity": "High",
                "url": "https://example.com/invoices/1?token=supersecret",
                "evidence": "read victim invoice\n```\ncode fence",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "impact": "cross-account read, api_key=supersecret",
                "fix": "check ownership server-side",
                "steps": [
                    {"action": "swap id | read invoice",
                     "phase": "exploitation",
                     "request": "GET /invoices/2 HTTP/1.1\n"
                                "Authorization: Bearer supersecret",
                     "response": "HTTP/1.1 200 OK\n{\"total\": 42}"},
                    {"action": "map routes", "phase": "recon"},
                    "free-form step",
                    {"action": "odd phase", "phase": "teleport",
                     "request": "GET / HTTP/1.1"},
                ]}
        base.update(overrides)
        return base

    def test_write_pack_bundle_and_hashes(self):
        out = self.dir / "pack"
        stamp = evidence.write_pack([self.finding()], ["note one"],
                                    out, "unit test")
        self.assertIn("Asia/Jakarta", stamp)
        index = json.loads((out / "index.json").read_text())
        self.assertEqual(index["finding_count"], 1)
        self.assertEqual(index["origin"], "unit test")
        row = index["findings"][0]
        self.assertNotIn("supersecret", json.dumps(index))
        self.assertIn("9.8", row["enrichment"]["CVSS"])
        self.assertIn("critical", row["enrichment"]["CVSS"])
        folder = out / row["folder"]
        summary = (folder / "summary.md").read_text()
        self.assertIn("## Kill-chain delivery", summary)
        self.assertIn("swap id / read invoice", summary)
        self.assertIn("` ` `", summary)  # fence escaped
        self.assertNotIn("supersecret", summary)
        self.assertNotIn("supersecret",
                         (folder / "evidence.txt").read_text())
        # Steps sorted by kill-chain phase, recon first.
        phases = [s["phase"] for s in row["steps"]]
        self.assertEqual(phases[0], "recon")
        self.assertEqual(phases.count("exploitation"), 3)
        exploit = next(s for s in row["steps"] if s["step"] == 1)
        packet = folder / exploit["request_file"]
        packet_text = packet.read_text()
        self.assertNotIn("supersecret", packet_text)
        # Hash covers the redacted text without the trailing newline.
        digest = hashlib.sha256(
            packet_text.rstrip("\n").encode()).hexdigest()
        self.assertEqual(exploit["request_sha256"], digest)
        self.assertTrue((folder / exploit["response_file"]).is_file())
        recon = row["steps"][0]
        self.assertIsNone(recon["request_file"])
        index_md = (out / "index.md").read_text()
        self.assertIn("note one", index_md)
        self.assertIn("High", index_md)

    def test_write_pack_defaults_and_bad_vector(self):
        finding = self.finding(severity=None, url=None,
                               cvss_vector="not-a-vector",
                               impact=None, fix=None, steps="nope")
        out = self.dir / "pack"
        evidence.write_pack([finding], [], out, "unit test")
        index = json.loads((out / "index.json").read_text())
        row = index["findings"][0]
        self.assertEqual(row["severity"], "defer to triage")
        self.assertIsNone(row["url"])
        self.assertEqual(row["enrichment"],
                         {"CVSS vector": "not-a-vector"})
        self.assertEqual(row["steps"], [])

    def test_write_pack_empty(self):
        out = self.dir / "pack"
        evidence.write_pack([], [], out, "unit test")
        index = json.loads((out / "index.json").read_text())
        self.assertEqual(index["finding_count"], 0)
        self.assertIn("No findings", (out / "index.md").read_text())

    def test_main_run_dir_and_json(self):
        run = self.dir / "run"
        run.mkdir()
        (run / "nuclei.txt").write_text("https://example.com/a\n")
        out = self.dir / "pack1"
        rc, stdout, _ = capture(evidence.main, [
            "--run-dir", str(run), "--out", str(out)])
        self.assertEqual(rc, 0)
        self.assertIn("1 finding(s)", stdout)
        self.assertTrue((out / "index.md").is_file())
        findings = self.write("findings.json",
                              json.dumps([{"title": "one"}]))
        rc, stdout, _ = capture(evidence.main, [
            "--findings-json", str(findings),
            "--out", str(self.dir / "pack2"), "--max-findings", "5"])
        self.assertEqual(rc, 0)
        self.assertIn("1 finding(s)", stdout)

    def test_main_bad_input_exit_2(self):
        rc, _, err = capture(evidence.main, [
            "--run-dir", str(self.dir / "missing"),
            "--out", str(self.dir / "pack")])
        self.assertEqual(rc, 2)
        self.assertIn("run-dir not found", err)
        rc, _, err = capture(evidence.main, [
            "--findings-json", str(self.dir / "missing.json")])
        self.assertEqual(rc, 2)
        rc, _, err = capture(evidence.main, [
            "--run-dir", str(self.dir), "--max-findings", "0"])
        self.assertEqual(rc, 2)
        self.assertIn("max-findings", err)
        # Output path that is an existing file cannot become a pack.
        blocker = self.write("blocker", "file")
        findings = self.write("findings.json", "[]")
        rc, _, err = capture(evidence.main, [
            "--findings-json", str(findings), "--out", str(blocker)])
        self.assertEqual(rc, 2)
        self.assertIn("cannot write", err)

    def test_parse_args_requires_one_source(self):
        args = evidence.parse_args(["--run-dir", "runs/x"])
        self.assertEqual(args.out, "evidence-out")
        self.assertEqual(args.max_findings, 500)
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                evidence.parse_args([])
            with self.assertRaises(SystemExit):
                evidence.parse_args(["--run-dir", "a",
                                     "--findings-json", "b"])


# ------------------------------------------------------------ chain_plan

CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class ChainCvssTests(unittest.TestCase):
    def test_severity_bands_and_scores(self):
        cases = [
            (CRITICAL, 9.8, "critical"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
             7.5, "high"),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
             6.5, "medium"),
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
             1.6, "low"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
             0.0, "none"),
            # Scope-changed uses the other PR table and impact curve.
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
             6.1, "medium"),
        ]
        for vector, score, severity in cases:
            result = chain_plan.cvss31(vector)
            self.assertEqual(result["base_score"], score, vector)
            self.assertEqual(result["severity"], severity, vector)
            self.assertEqual(result["vector"], vector)

    def test_cvss_subscores_and_case_insensitivity(self):
        result = chain_plan.cvss31(CRITICAL.lower())
        self.assertEqual(result["base_score"], 9.8)
        self.assertGreater(result["exploitability_subscore"], 3.0)
        self.assertGreater(result["impact_subscore"], 5.0)
        self.assertLessEqual(result["exploitability_norm"], 1.0)

    def test_cvss_bad_vectors(self):
        with self.assertRaises(ValueError):
            chain_plan.cvss31("CVSS:3.1/AV:N/AC:L")
        with self.assertRaises(ValueError):
            chain_plan.cvss31("")
        with self.assertRaises(KeyError):
            chain_plan.cvss31(
                "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_round_up(self):
        self.assertEqual(chain_plan._round_up(9.8), 9.8)
        self.assertEqual(chain_plan._round_up(9.81), 9.9)
        self.assertEqual(chain_plan._round_up(0.0), 0.0)


class ChainCveTests(unittest.TestCase):
    def test_enrich_nvd_shape(self):
        record = {
            "id": "CVE-2026-0001",
            "descriptions": [{"lang": "es", "value": "descripcion"},
                             {"lang": "en", "value": "english text"}],
            "metrics": {
                "cvssMetricV30": [{"cvssData": {
                    "vectorString":
                        "CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"}}],
                "cvssMetricV31": [{"cvssData": {
                    "vectorString": CRITICAL}}],
            },
            "references": [
                {"url": "https://vendor.example/advisory/1"},
                {"url": "https://blog.example/writeup"},
                {"url": ""}, {"no_url": True}, "not-a-dict"],
            "kev": True, "epss": 0.5,
        }
        enriched = chain_plan.cve_enrich(record)
        self.assertEqual(enriched["cve_id"], "CVE-2026-0001")
        self.assertEqual(enriched["description"], "english text")
        # v3.1 metrics win over v3.0.
        self.assertEqual(enriched["cvss"]["base_score"], 9.8)
        self.assertEqual(enriched["fix_references"],
                         ["https://vendor.example/advisory/1"])
        self.assertEqual(enriched["fix"], "see fix references")
        self.assertIn("defer to program", enriched["impact"])
        self.assertTrue(enriched["kev"])
        # norm .997 + KEV capped at 1.0, blended with EPSS .5.
        self.assertEqual(enriched["planning_priority"], 0.85)

    def test_enrich_flat_fixture_and_missing_fields(self):
        enriched = chain_plan.cve_enrich({
            "cve_id": "CVE-2026-0002", "description": "flat",
            "vector": CRITICAL, "impact": "rce as service user",
            "fix": "upgrade to 2.0", "epss": "high"})
        self.assertEqual(enriched["impact"], "rce as service user")
        self.assertEqual(enriched["fix"], "upgrade to 2.0")
        # Non-numeric EPSS is ignored, not blended.
        self.assertEqual(enriched["planning_priority"], 0.997)
        bare = chain_plan.cve_enrich({"id": "CVE-2026-0003"})
        self.assertIsNone(bare["cvss"])
        self.assertNotIn("planning_priority", bare)
        self.assertIn("no fix reference", bare["fix"])
        self.assertEqual(bare["references"], [])
        self.assertFalse(bare["kev"])

    def test_fetch_nvd_mocked_http(self):
        payload = json.dumps({"vulnerabilities": [
            {"cve": {"id": "CVE-2026-0001"}}]}).encode()
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = payload
        with mock.patch("urllib.request.urlopen",
                        return_value=response) as urlopen:
            record = chain_plan.fetch_nvd("CVE-2026-0001")
        self.assertEqual(record, {"id": "CVE-2026-0001"})
        request = urlopen.call_args[0][0]
        self.assertIn("cveId=CVE-2026-0001", request.full_url)
        self.assertEqual(urlopen.call_args[1]["timeout"], 30)

    def test_fetch_nvd_empty_result(self):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = \
            b'{"vulnerabilities": []}'
        with mock.patch("urllib.request.urlopen",
                        return_value=response):
            with self.assertRaises(ValueError):
                chain_plan.fetch_nvd("CVE-2026-9999")


class ChainFingerprintTests(unittest.TestCase):
    def test_every_signature_routes(self):
        samples = {
            "wordpress": "wp-includes/js/jquery.js",
            "php": "X-Powered-By: PHP/8.2",
            "nodejs": "connect.sid=s%3Aabc",
            "python": "csrftoken=abc; django admin",
            "java": "JSESSIONID=abc; /app.jsp",
            "aspnet": "X-AspNet-Version: 4.0",
            "react": "_next/static/chunks/main.js",
            "angular": "ng-version=\"17.0\"",
            "graphql": "GraphiQL __schema",
            "api": "content-type: application/json; openapi spec",
        }
        for tech, text in samples.items():
            result = chain_plan.fingerprint(content=text)
            hits = {h["technology"]: h for h in result["technologies"]}
            self.assertIn(tech, hits, text)
            self.assertTrue(hits[tech]["evidence"])
            self.assertTrue(hits[tech]["test_classes"])
            self.assertTrue(hits[tech]["tools"])

    def test_headers_dict_raw_and_none(self):
        by_dict = chain_plan.fingerprint(
            headers={"Server": "Apache", "X-Powered-By": "Express"})
        self.assertIn("nodejs",
                      {h["technology"] for h in by_dict["technologies"]})
        by_raw = chain_plan.fingerprint(
            headers="Server: Tomcat/9\r\nSet-Cookie: JSESSIONID=x")
        self.assertIn("java",
                      {h["technology"] for h in by_raw["technologies"]})
        empty = chain_plan.fingerprint()
        self.assertEqual(empty, {"technologies": [], "services": []})
        none_content = chain_plan.fingerprint(headers=None, content=None,
                                              ports=None)
        self.assertEqual(none_content["technologies"], [])

    def test_port_hints_filter_unknown_ports(self):
        result = chain_plan.fingerprint(ports=[22, 80, 443, 6379, 9999])
        services = {s["port"]: s["service"] for s in result["services"]}
        self.assertEqual(services, {22: "ssh", 6379: "redis"})
        self.assertIn("scope", result["services"][0]["note"])


class ChainPlanTests(unittest.TestCase):
    def test_parallel_branches_critical_path(self):
        plan = chain_plan.plan_chain([
            {"id": "join", "depends_on": ["fast", "slow"],
             "minutes": 5, "success_probability": 1.0,
             "phase": "actions-on-objective"},
            {"id": "fast", "depends_on": ["root"], "minutes": 10,
             "validation_label": "replay_stable", "phase": "delivery"},
            {"id": "slow", "depends_on": ["root"], "minutes": 40,
             "validation_label": "lead", "phase": "exploitation"},
            {"id": "root", "minutes": 20,
             "validation_label": "poc_verified", "phase": "recon"},
        ])
        self.assertEqual([s["id"] for s in plan["steps"]][0], "root")
        self.assertEqual([s["id"] for s in plan["steps"]][-1], "join")
        # Critical path root->slow->join, serial counts every step.
        self.assertEqual(plan["critical_path_minutes"], 65)
        self.assertEqual(plan["serial_minutes"], 75)
        self.assertAlmostEqual(plan["compound_probability"],
                               0.85 * 0.95 * 0.2 * 1.0, places=4)
        self.assertEqual(plan["phases_covered"],
                         ["recon", "delivery", "exploitation",
                          "actions-on-objective"])
        self.assertIn("planning priors", plan["note"])
        join = plan["steps"][-1]
        self.assertEqual(join["earliest_finish_min"], 65)
        self.assertEqual(join["title"], "join")  # title defaults to id

    def test_probability_clamp_and_unknown_tier(self):
        plan = chain_plan.plan_chain([
            {"id": "a", "success_probability": 1.7, "minutes": 1},
            {"id": "b", "success_probability": -0.5, "minutes": 1},
            {"id": "c", "validation_label": "vibes", "minutes": 1},
            {"id": "d", "minutes": 1},
        ])
        probs = {s["id"]: s["success_probability"]
                 for s in plan["steps"]}
        self.assertEqual(probs["a"], 1.0)
        self.assertEqual(probs["b"], 0.0)
        self.assertEqual(probs["c"], 0.4)
        self.assertEqual(probs["d"], 0.4)  # hypothesis default
        self.assertEqual(plan["compound_probability"], 0.0)
        for step in plan["steps"]:
            self.assertEqual(step["phase"], "exploitation")

    def test_empty_and_duplicate_steps(self):
        plan = chain_plan.plan_chain([])
        self.assertEqual(plan["steps"], [])
        self.assertEqual(plan["compound_probability"], 1.0)
        self.assertEqual(plan["critical_path_minutes"], 0)
        self.assertEqual(plan["phases_covered"], [])
        dup = chain_plan.plan_chain([
            {"id": "a", "minutes": 1}, {"id": "a", "minutes": 2}])
        self.assertEqual(len(dup["steps"]), 1)
        self.assertEqual(dup["steps"][0]["minutes"], 2)

    def test_bad_chains_raise(self):
        bad = [
            [{"minutes": 5}],                              # no id
            ["not-a-dict"],
            [{"id": "a", "depends_on": ["ghost"]}],
            [{"id": "a", "phase": "teleport"}],
            [{"id": "a", "depends_on": ["a"]}],            # self cycle
            [{"id": "a", "depends_on": ["b"]},
             {"id": "b", "depends_on": ["c"]},
             {"id": "c", "depends_on": ["a"]}],            # long cycle
        ]
        for steps in bad:
            with self.assertRaises(ValueError, msg=repr(steps)):
                chain_plan.plan_chain(steps)


class ChainCliTests(TmpCase):
    def test_fingerprint_cli(self):
        recon = self.write("recon.json", json.dumps({
            "headers": {"X-Powered-By": "Express"},
            "content": "wp-content/themes/x",
            "ports": [22, 443]}))
        rc, out, _ = capture(chain_plan.main,
                             ["fingerprint", str(recon)])
        self.assertEqual(rc, 0)
        result = json.loads(out)
        techs = {h["technology"] for h in result["technologies"]}
        self.assertEqual(techs, {"wordpress", "nodejs"})
        self.assertEqual(len(result["services"]), 1)

    def test_plan_cli_dict_and_list(self):
        steps = [{"id": "b", "depends_on": ["a"], "minutes": 5},
                 {"id": "a", "minutes": 5}]
        wrapped = self.write("steps.json", json.dumps({"steps": steps}))
        rc, out, _ = capture(chain_plan.main, ["plan", str(wrapped)])
        self.assertEqual(rc, 0)
        self.assertEqual([s["id"] for s in json.loads(out)["steps"]],
                         ["a", "b"])
        bare = self.write("steps2.json", json.dumps(steps))
        rc, out, _ = capture(chain_plan.main, ["plan", str(bare)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["critical_path_minutes"], 10)

    def test_cve_cli_vector_and_missing_args(self):
        rc, out, _ = capture(chain_plan.main, [
            "cve", "CVE-2026-0001", "--vector", CRITICAL])
        self.assertEqual(rc, 0)
        enriched = json.loads(out)
        self.assertEqual(enriched["cvss"]["base_score"], 9.8)
        rc, _, err = capture(chain_plan.main, ["cve", "CVE-2026-0001"])
        self.assertEqual(rc, 2)
        self.assertIn("--vector, --nvd, or --intel", err)
        rc, _, err = capture(chain_plan.main, [
            "cve", "CVE-2026-0001", "--vector", "bogus"])
        self.assertEqual(rc, 2)
        self.assertIn("error:", err)

    def test_cve_cli_nvd_mocked(self):
        record = {"id": "CVE-2026-0001", "cvss_vector": CRITICAL,
                  "description": "from nvd"}
        with mock.patch.object(chain_plan, "fetch_nvd",
                               return_value=record) as fetch:
            rc, out, _ = capture(chain_plan.main,
                                 ["cve", "CVE-2026-0001", "--nvd"])
        fetch.assert_called_once_with("CVE-2026-0001")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["description"], "from nvd")

    def test_cli_bad_input_exit_2(self):
        rc, _, err = capture(chain_plan.main,
                             ["plan", str(self.dir / "missing.json")])
        self.assertEqual(rc, 2)
        self.assertIn("error:", err)
        bad = self.write("bad.json", "{nope")
        rc, _, _ = capture(chain_plan.main, ["fingerprint", str(bad)])
        self.assertEqual(rc, 2)
        cycle = self.write("cycle.json", json.dumps(
            [{"id": "a", "depends_on": ["b"]},
             {"id": "b", "depends_on": ["a"]}]))
        rc, _, err = capture(chain_plan.main, ["plan", str(cycle)])
        self.assertEqual(rc, 2)
        self.assertIn("cycle", err)

    def test_self_test_cli(self):
        rc, out, _ = capture(chain_plan.main, ["self-test"])
        self.assertEqual(rc, 0)
        self.assertIn("PASS", out)
        self.assertNotIn("[FAIL]", out)

    def test_cli_requires_subcommand(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                chain_plan.main([])


class HuntCliLifecycleTests(TmpCase):
    def test_status_report_complete_via_cli(self):
        state_path = str(self.dir / "hunt.json")
        scope = self.write("scope.txt", "*.example.test\n")
        rc, _, _ = capture(hunt.main, [
            "init", "--state", state_path, "--target", "example.test",
            "--scope-file", str(scope), "--fee-checked-at", TODAY])
        self.assertEqual(rc, 0)
        rc, out, _ = capture(hunt.main, ["status", "--state", state_path])
        self.assertEqual(rc, 0)
        self.assertIn("phase: scope", out)
        rc, out, _ = capture(hunt.main, ["report", "--state", state_path])
        self.assertEqual(rc, 0)
        self.assertIn("# Hunt report:", out)
        report = self.dir / "HUNT.md"
        rc, out, _ = capture(hunt.main, [
            "report", "--state", state_path, "--out", str(report)])
        self.assertEqual(rc, 0)
        self.assertIn("report ->", out)
        self.assertTrue(report.is_file())
        # Jump to retest in the state file, then complete via CLI with
        # a real artifact so the artifact is recorded.
        state = hunt.load_state(state_path)
        state["current_phase"] = "retest"
        hunt.save_state(state_path, state)
        rc, _, _ = capture(hunt.main, [
            "record", "--state", state_path,
            "--episodic", str(self.dir / "episodes.jsonl"),
            "--ledger", str(self.dir / "outcomes.jsonl"),
            "--verdict", "informative", "--class", "idor"])
        self.assertEqual(rc, 0)
        rc, out, _ = capture(hunt.main, [
            "complete", "--state", state_path,
            "--artifact", str(report), "--note", "retest clean"])
        self.assertEqual(rc, 0)
        self.assertIn("completed", out)
        loaded = hunt.load_state(state_path)
        self.assertEqual(loaded["status"], "completed")
        self.assertEqual(loaded["phases"]["retest"]["artifacts"],
                         [str(report)])

    def test_cli_save_failures_are_bad_input(self):
        state_path = str(self.dir / "hunt.json")
        scope = self.write("scope.txt", "*.example.test\n")
        capture(hunt.main, ["init", "--state", state_path,
                            "--target", "example.test",
                            "--scope-file", str(scope)])
        commands = [
            ["advance", "--state", state_path],
            ["block", "--state", state_path, "--reason", "x"],
            ["cover", "--state", state_path, "--area", "api",
             "--status", "covered"],
        ]
        for argv in commands:
            with mock.patch.object(hunt, "save_state",
                                   side_effect=OSError("disk full")):
                rc, _, err = capture(hunt.main, argv)
            self.assertEqual(rc, 2, argv)
            self.assertIn("disk full", err)
        # complete needs retest first; move there, then fail its save.
        state = hunt.load_state(state_path)
        state["current_phase"] = "retest"
        hunt.save_state(state_path, state)
        with mock.patch.object(hunt, "save_state",
                               side_effect=OSError("disk full")):
            rc, _, err = capture(hunt.main, [
                "complete", "--state", state_path,
                "--override-reason", "owner call"])
        self.assertEqual(rc, 2)
        self.assertIn("disk full", err)

    def test_advance_waivers_named_in_refusal(self):
        self.write("scope.txt", "*.example.test\n")

        def scoped(**kwargs):
            kwargs.setdefault("fee_checked_at", TODAY)
            state = hunt.new_state("example.test",
                                   scope_file="scope.txt", **kwargs)
            state["phases"]["scope"]["artifacts"].append("scope.txt")
            return state

        # Fee and trust problems both waive scope closing.
        with self.assertRaises(hunt.GateRefusal) as ctx:
            hunt.advance(scoped(platform="cantina"), base_dir=self.dir)
        self.assertIn("unverified", str(ctx.exception))
        with self.assertRaises(hunt.GateRefusal) as ctx:
            hunt.advance(scoped(platform="self-hosted",
                                fee_status="free"), base_dir=self.dir)
        self.assertIn("trust score", str(ctx.exception))
        with self.assertRaises(hunt.GateRefusal) as ctx:
            hunt.advance(scoped(contest_deadline="2020-01-01"),
                         base_dir=self.dir)
        self.assertIn("contest deadline passed", str(ctx.exception))
        # Time budget spent.
        state = scoped(time_budget_minutes=1)
        state["started_epoch"] -= 3600
        with self.assertRaises(hunt.GateRefusal) as ctx:
            hunt.advance(state, base_dir=self.dir)
        self.assertIn("time budget spent", str(ctx.exception))
        # Loop budget spent on the way back.
        state = scoped(max_loops=0)
        hunt.advance(state, base_dir=self.dir)
        with self.assertRaises(hunt.GateRefusal) as ctx:
            hunt.advance(state, to="scope", base_dir=self.dir)
        self.assertIn("loop budget spent", str(ctx.exception))

    def test_render_fee_gate_line_and_graph_counts(self):
        state = hunt.new_state("example.test", platform="cantina",
                               fee_checked_at=TODAY,
                               attack_graph="graph.json")
        self.assertIn("Fee gate:", hunt.render_status(state, self.dir))
        graph = {key: [] for key in hunt.GRAPH_KINDS.values()}
        graph["goals"] = [{"id": "GOAL-1"}]
        graph["facts"] = [{"id": "FACT-1"}, {"id": "FACT-2"}]
        self.write("graph.json", json.dumps(graph))
        counts = hunt.graph_counts(state, self.dir)
        self.assertEqual(counts["goals"], 1)
        self.assertEqual(counts["facts"], 2)


class ScopeRemainingEdgeTests(unittest.TestCase):
    def test_check_many_empty_and_endpoint_without_rules(self):
        scope = Scope.from_text("example.com\n")
        decisions = scope.check_many([])
        self.assertFalse(decisions[0].allowed)
        self.assertIn("empty target list", decisions[0].reason)
        # No endpoint inclusions: host decision stands as-is.
        decision = scope.check_endpoint(
            "GET", "https://example.com/anything")
        self.assertTrue(decision.allowed)

    def test_noncanonical_ip_spellings(self):
        scope = Scope.from_text("127.0.0.1\n")
        for target in ("0x7f000001", "2130706433", "0177.0.0.1",
                       "127.000.0.1", "0x7f.0.0.1"):
            decision = scope.check(target)
            self.assertFalse(decision.allowed, target)
            self.assertIn("non-canonical", decision.reason)
        self.assertTrue(scope.check("127.0.0.1").allowed)

    def test_bracket_and_mapped_ipv6_targets(self):
        scope = Scope.from_text("2001:db8::/32\n")
        self.assertTrue(scope.check("[2001:db8::1]").allowed)
        mapped = Scope.from_text("0.0.0.0/0\n")
        decision = mapped.check("::ffff:169.254.169.254")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.normalized, "169.254.169.254")

    def test_wildcard_empty_and_percent_base(self):
        for text in ("*.\n", "*.%65xample.com\n"):
            with self.assertRaises(scopeguard.ScopeError, msg=text):
                Scope.from_text(text)

    def test_embedded_host_peeling_and_garbage(self):
        scope = Scope.from_text("example.com\n")
        for target in (
                "https://example.com/?x=%252f%252fevil.com%252f",
                "https://example.com/?x=https:///path",
                "https://example.com/?x=https://under_score.com/"):
            decision = scope.check(target)
            self.assertFalse(decision.allowed, target)
            self.assertIn("foreign host", decision.reason)

    def test_cidr_target_vs_host_rule_and_exclusion_overlap(self):
        host_only = Scope.from_text("example.com\n")
        self.assertFalse(host_only.check("203.0.113.0/24").allowed)
        scope = Scope.from_text("203.0.113.0/24\n!203.0.113.128/25\n")
        # Whole /24 overlaps the excluded half: denied.
        decision = scope.check("203.0.113.0/24")
        self.assertFalse(decision.allowed)
        self.assertIn("excluded", decision.reason)
        self.assertTrue(scope.check("203.0.113.0/25").allowed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
