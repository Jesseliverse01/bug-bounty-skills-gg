#!/usr/bin/env python3
"""Tests for hunt.py, hypothesis.py, peer_review.py, manifest.py.

Dummy data only, no network, everything in temp dirs.
Run:  python3 -m unittest discover -s machine/tests -p 'test_hunt*.py'
  or: python3 machine/tests/test_hunt_machine.py
"""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MACHINE = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(MACHINE))

import hunt  # noqa: E402
import hypothesis  # noqa: E402
import manifest  # noqa: E402
import peer_review  # noqa: E402
from scopeguard import Scope  # noqa: E402


def run_cli(script, *args, cwd):
    return subprocess.run([sys.executable, str(MACHINE / script), *args],
                          cwd=cwd, capture_output=True, text=True)


class HypothesisTests(unittest.TestCase):
    def test_web2_fixture_ranking(self):
        surface = hypothesis.load_surface(FIXTURES / "surface-web2.json")
        ranked = hypothesis.build_hypotheses(surface)
        self.assertTrue(ranked)
        self.assertEqual(ranked[0]["surface_id"], "W2-1")
        self.assertEqual(ranked[0]["class"], "broken-access-control")
        scores = [h["score"] for h in ranked]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_web3_fixture_ranking(self):
        surface = hypothesis.load_surface(FIXTURES / "surface-web3.json")
        ranked = hypothesis.build_hypotheses(surface)
        classes = {h["class"] for h in ranked}
        self.assertIn("web3-reentrancy", classes)
        self.assertIn("web3-oracle", classes)
        self.assertIn("web3-signature", classes)
        self.assertEqual(ranked[0]["surface_id"], "W3-1")

    def test_ranking_is_deterministic(self):
        surface = hypothesis.load_surface(FIXTURES / "surface-web2.json")
        first = hypothesis.build_hypotheses(surface)
        second = hypothesis.build_hypotheses(list(reversed(surface)))
        self.assertEqual([h["id"] for h in first],
                         [h["id"] for h in second])
        self.assertEqual([h["score"] for h in first],
                         [h["score"] for h in second])

    def test_every_hypothesis_has_plan_control_kill_routing(self):
        for fixture in ("surface-web2.json", "surface-web3.json"):
            ranked = hypothesis.build_hypotheses(
                hypothesis.load_surface(FIXTURES / fixture))
            for hyp in ranked:
                self.assertGreaterEqual(len(hyp["test_plan"]), 2)
                self.assertTrue(hyp["negative_control"])
                self.assertTrue(hyp["kill_criteria"])
                self.assertTrue(hyp["routing"]["skills"])
                self.assertTrue(hyp["routing"]["tools"])
                self.assertEqual(set(hyp["components"]),
                                 set(hypothesis.WEIGHTS))

    def test_value_and_freshness_move_score(self):
        base = {"id": "A", "name": "invoice", "signals": ["invoice"],
                "auth": "user", "value_at_risk": 100,
                "freshness_days": 200}
        rich_fresh = {**base, "value_at_risk": 5_000_000,
                      "freshness_days": 3}
        low = hypothesis.build_hypotheses([base])[0]["score"]
        high = hypothesis.build_hypotheses([rich_fresh])[0]["score"]
        self.assertGreater(high, low)

    def test_cli_json_and_md(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "h.json"
            r = run_cli("hypothesis.py", "rank",
                        str(FIXTURES / "surface-web3.json"),
                        "--top", "3", "--out", str(out), cwd=tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["count"], 3)
            r = run_cli("hypothesis.py", "rank",
                        str(FIXTURES / "surface-web2.json"),
                        "--format", "md", cwd=tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Negative control", r.stdout)
            self.assertIn("Kill criteria", r.stdout)


    def test_dupe_risk_computed_from_signals(self):
        known = {"id": "K", "name": "vault withdraw",
                 "signals": ["withdraw", "known pattern", "audited",
                             "fork of aave"],
                 "auth": "user", "value_at_risk": 100000}
        fresh = {"id": "F", "name": "vault withdraw new feature",
                 "signals": ["withdraw", "new feature",
                             "custom logic", "recently changed"],
                 "auth": "user", "value_at_risk": 100000}
        known_hyp = hypothesis.build_hypotheses([known])[0]
        fresh_hyp = hypothesis.build_hypotheses([fresh])[0]
        self.assertGreaterEqual(known_hyp["dupe_risk"], 7)
        self.assertIn("before deep work", known_hyp["dupe_action"])
        self.assertLess(fresh_hyp["dupe_risk"], known_hyp["dupe_risk"])
        self.assertGreater(fresh_hyp["score"], known_hyp["score"])
        explicit = hypothesis.build_hypotheses(
            [{**known, "dupe_risk": 1}])[0]
        self.assertEqual(explicit["dupe_risk"], 1)

    def test_new_lane_rules_route_to_new_skills(self):
        surface = [
            {"id": "S1", "name": "anchor vault", "signals": ["solana",
             "anchor", "pda", "cpi"]},
            {"id": "S2", "name": "rollup bridge", "signals": ["rollup",
             "sequencer", "forced inclusion"]},
            {"id": "S3", "name": "v4 pool", "signals": ["uniswap v4",
             "hook", "poolmanager", "delta"]},
            {"id": "S4", "name": "proxy deployment",
             "signals": ["deployment", "initializer", "proxy admin",
                         "timelock"]},
            {"id": "S5", "name": "validator bls",
             "signals": ["consensus", "bls", "validator"]},
        ]
        ranked = hypothesis.build_hypotheses(surface)
        by_class = {h["class"]: h for h in ranked}
        for class_id, skill in (
                ("solana-anchor", "solana-anchor-deep"),
                ("l2-rollup", "l2-rollup-security"),
                ("uniswap-v4-hooks", "uniswap-v4-hooks"),
                ("deployment-config", "deployment-config-audit"),
                ("consensus-crypto", "consensus-crypto-implementation")):
            self.assertIn(class_id, by_class)
            self.assertIn(skill, by_class[class_id]["routing"]["skills"])


class ManifestTests(unittest.TestCase):
    def _manifest(self, work, **overrides):
        artifact = work / "findings.json"
        artifact.write_text('{"findings": []}\n', encoding="utf-8")
        kwargs = dict(target_name="example", commit="abc123", tag="v1",
                      chain="base", block=21000000,
                      contracts=["0xAAA:Vault", "0xbbb:Oracle"],
                      scope_text="*.example.test\n",
                      scope_source="scope.txt",
                      artifacts=[str(artifact)],
                      tools={"nuclei": "3.2.0"},
                      findings=["F-1:Invoice read:open",
                                "F-2:Coupon race:open"],
                      base_dir=work)
        kwargs.update(overrides)
        return manifest.build_manifest(**kwargs)

    def test_create_pins_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            data = self._manifest(work)
            self.assertEqual(data["target"]["commit"], "abc123")
            self.assertEqual(data["target"]["block"], 21000000)
            self.assertEqual([c["address"]
                              for c in data["target"]["contracts"]],
                             ["0xAAA", "0xbbb"])
            self.assertEqual(len(data["scope"]["sha256"]), 64)
            self.assertEqual(len(data["artifacts"][0]["sha256"]), 64)
            self.assertEqual(data["tools"]["nuclei"], "3.2.0")
            self.assertEqual(manifest.verify_manifest(data, work), [])

    def test_verify_catches_tamper_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            data = self._manifest(work)
            (work / "findings.json").write_text("changed\n",
                                                encoding="utf-8")
            problems = manifest.verify_manifest(data, work)
            self.assertTrue(any("hash changed" in p for p in problems))
            (work / "findings.json").unlink()
            problems = manifest.verify_manifest(data, work)
            self.assertTrue(any("missing artifact" in p for p in problems))

    def test_diff_reports_each_kind_of_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            old = self._manifest(work)
            new = self._manifest(work, commit="def456", block=22000000,
                                 scope_text="*.example.test\n"
                                            "*.other.test\n",
                                 tools={"nuclei": "3.3.0",
                                        "httpx": "1.6.0"},
                                 findings=["F-1:Invoice read:fixed",
                                           "F-3:New thing:open"])
            diff = manifest.diff_manifests(old, new)
            self.assertTrue(diff["changed"])
            self.assertEqual(diff["target"]["commit"],
                             {"from": "abc123", "to": "def456"})
            self.assertTrue(diff["scope_changed"])
            self.assertEqual(diff["tools"]["changed"]["nuclei"]["to"],
                             "3.3.0")
            self.assertIn("httpx", diff["tools"]["added"])
            self.assertEqual(diff["findings"]["added"], ["F-3"])
            self.assertEqual(diff["findings"]["removed"], ["F-2"])
            self.assertEqual(diff["findings"]["status_changed"],
                             [{"id": "F-1", "from": "open", "to": "fixed"}])
            same = manifest.diff_manifests(old, old)
            self.assertFalse(same["changed"])

    def test_config_snapshot_redacts_and_diffs(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            config = work / "deployment.json"
            config.write_text(json.dumps({
                "oracle": "0xabc", "collateral_factor": 0.8,
                "api_key": "dummy-secret-value",
                "nested": {"timelock_delay": 86400}}),
                encoding="utf-8")
            old = self._manifest(work, config_files=[str(config)])
            entry = old["config"][0]
            self.assertEqual(entry["keys"]["oracle"], "0xabc")
            self.assertEqual(entry["keys"]["api_key"], "<redacted>")
            self.assertNotIn("dummy-secret-value",
                             json.dumps(old))
            self.assertEqual(manifest.verify_manifest(old, work), [])
            config.write_text(json.dumps({
                "oracle": "0xdef", "collateral_factor": 0.95,
                "api_key": "dummy-secret-value",
                "nested": {"timelock_delay": 0}}),
                encoding="utf-8")
            problems = manifest.verify_manifest(old, work)
            self.assertTrue(any("config hash changed" in p
                                for p in problems))
            new = self._manifest(work, config_files=[str(config)])
            diff = manifest.diff_manifests(old, new)
            self.assertTrue(diff["changed"])
            moved = diff["config"]["keys_changed"]["deployment.json"]
            self.assertEqual(moved["oracle"],
                             {"from": "0xabc", "to": "0xdef"})
            self.assertEqual(moved["nested.timelock_delay"]["to"], 0)
            self.assertIn("config key", manifest.render_diff(diff))

    def test_status_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self._manifest(Path(tmp))
            manifest.set_status(data, "F-1", "fixed", "patched")
            manifest.set_status(data, "F-1", "retest")
            finding = manifest.set_status(data, "F-1", "closed",
                                          "retest clean")
            self.assertEqual(finding["status"], "closed")
            self.assertEqual(len(finding["history"]), 4)
            with self.assertRaises(ValueError):
                manifest.set_status(data, "F-2", "retest")
            with self.assertRaises(ValueError):
                manifest.set_status(data, "F-9", "fixed")
            manifest.set_status(data, "F-1", "open", "regression")
            self.assertEqual(finding["status"], "open")

    def test_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "scope.txt").write_text("*.example.test\n",
                                            encoding="utf-8")
            (work / "evidence.txt").write_text("dummy\n", encoding="utf-8")
            out = work / "manifest.json"
            r = run_cli("manifest.py", "create", "--out", str(out),
                        "--target-name", "example", "--commit", "abc123",
                        "--scope-file", "scope.txt",
                        "--artifact", "evidence.txt",
                        "--tool", "nuclei=3.2.0",
                        "--finding", "F-1:Invoice read:open", cwd=work)
            self.assertEqual(r.returncode, 0, r.stderr)
            r = run_cli("manifest.py", "verify", str(out), cwd=work)
            self.assertEqual(r.returncode, 0, r.stderr)
            r = run_cli("manifest.py", "set-status", str(out), "F-1",
                        "fixed", "--note", "patched", cwd=work)
            self.assertEqual(r.returncode, 0, r.stderr)
            r = run_cli("manifest.py", "diff", str(out), str(out),
                        cwd=work)
            self.assertEqual(r.returncode, 0, r.stdout)
            r = run_cli("manifest.py", "set-status", str(out), "F-1",
                        "closed", cwd=work)
            self.assertEqual(r.returncode, 2)


def strong_finding(work):
    evidence = work / "evidence.txt"
    evidence.write_text("attacker read victim invoice 1002\n",
                        encoding="utf-8")
    digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
    return {
        "title": "Cross-account invoice read (dummy lab)",
        "target": "https://api.example.test/invoices/1002",
        "author": "hunter-a", "reproduced_by": "hunter-b",
        "independent_reproduction": True,
        "reproduction_result": "second account pair, same 200",
        "reproduction": ["login as attacker", "GET /invoices/1002"],
        "negative_control": {
            "action": "GET own invoice list; logged-out foreign GET",
            "expected": "only attacker rows; 401 logged out",
            "observed": "only attacker rows; logged-out 401",
            "inert": True},
        "reproduction_record": {
            "command": "python3 poc.py --invoice 1002",
            "exit_code": 0,
            "output_sha256": hashlib.sha256(
                b"victim invoice 1002 returned\n").hexdigest()},
        "evidence": ["evidence.txt"],
        "evidence_hashes": {"evidence.txt": digest},
        "dupe_checked": True,
        "dupe_note": "dupe-index searched, no match",
        "dupe_risk": "low",
        "dupe_check": {
            "top_score": 0.21, "band": "weak-overlap",
            "neighbours": [{"id": "cbh-hunt-idor", "score": 0.21}],
            "differentiated_root_cause": "missing tenant check on "
                "invoice export, not the profile endpoint"},
        "impact_quantification": {
            "funds_at_risk": 0, "users_affected": 5000,
            "privilege_gained": "user", "persistence": "none"},
        "impact": "victim invoice body returned to attacker account",
        "severity": "high",
        "severity_basis": "other users private data, program table",
        "mitigations_considered": "rate limit exists but one request "
                                  "already returns the full victim "
                                  "record",
        "platform": "hackerone",
        "fee_status": "free",
    }


class PeerReviewTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope.from_text("*.example.test\n")

    def test_strong_finding_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = peer_review.review_finding(
                strong_finding(Path(tmp)), self.scope, tmp)
            self.assertEqual(result["verdict"], "PASS", result["checks"])

    def test_weak_variants_rejected(self):
        variants = {
            "no independent reproduction":
                {"independent_reproduction": False},
            "author reproduces own":
                {"reproduced_by": "hunter-a"},
            "vague control": {"negative_control": "tried stuff, fine"},
            "speculative impact":
                {"impact": "could lead to exposure potentially",
                 "severity": "defer to triage"},
            "severity overclaim":
                {"impact": "own account email address shown back",
                 "severity": "critical"},
            "high dupe risk": {"dupe_risk": "high"},
            "kill-list standalone":
                {"title": "Missing security header on api"},
            "bad evidence hash":
                {"evidence_hashes": {"evidence.txt": "0" * 64}},
            "out of scope": {"target": "https://evil.test/x"},
            "no dupe check": {"dupe_checked": False},
            "fee platform no decision":
                {"fee_status": "stake"},
            "unknown fee": {"fee_status": "unknown"},
            "matrix overclaim":
                {"impact_level": "high", "likelihood_level": "low"},
            "basis without clause": {"severity_basis": "feels high"},
            "mitigations missing": {"mitigations_considered": ""},
            "likely-dupe no difference": {"dupe_check": {
                "top_score": 0.9, "band": "likely-dupe",
                "neighbours": [{"id": "known", "score": 0.9}],
                "differentiated_root_cause": ""}},
            "prose control under high": {
                "negative_control": "own list only shows attacker "
                                    "rows; logged-out returns 401"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            good = strong_finding(Path(tmp))
            for label, change in variants.items():
                with self.subTest(label=label):
                    result = peer_review.review_finding(
                        {**good, **change}, self.scope, tmp)
                    self.assertEqual(result["verdict"], "REJECT",
                                     result["checks"])

    def test_missing_hash_warns_but_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = strong_finding(Path(tmp))
            del good["evidence_hashes"]
            result = peer_review.review_finding(good, self.scope, tmp)
            self.assertEqual(result["verdict"], "PASS")
            warns = [c for c in result["checks"]
                     if c["verdict"] == "warn"]
            self.assertEqual(len(warns), 1)

    def test_cli_and_self_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            good = strong_finding(work)
            (work / "scope.txt").write_text("*.example.test\n",
                                            encoding="utf-8")
            (work / "findings.json").write_text(
                json.dumps({"findings": [good]}), encoding="utf-8")
            r = run_cli("peer_review.py", "check", "findings.json",
                        "--scope", "scope.txt", "--json", cwd=work)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["passed"], 1)
            weak = {**good, "dupe_risk": "high"}
            (work / "findings.json").write_text(
                json.dumps({"findings": [weak]}), encoding="utf-8")
            r = run_cli("peer_review.py", "check", "findings.json",
                        "--scope", "scope.txt", cwd=work)
            self.assertEqual(r.returncode, 1)
            r = run_cli("peer_review.py", "self-test", cwd=work)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("21/21 PASS", r.stdout)


class HuntTests(unittest.TestCase):
    def _state_with_scope(self, work, **kwargs):
        (work / "scope.txt").write_text("*.example.test\n",
                                        encoding="utf-8")
        state = hunt.new_state("example.test", scope_file="scope.txt",
                               **kwargs)
        state["phases"]["scope"]["artifacts"].append("scope.txt")
        return state

    def test_phase_skip_refused_without_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = self._state_with_scope(Path(tmp))
            with self.assertRaises(hunt.GateRefusal):
                hunt.advance(state, to="report", base_dir=tmp)
            self.assertEqual(state["current_phase"], "scope")
            hunt.advance(state, to="report",
                         override_reason="program asked for early draft",
                         base_dir=tmp)
            self.assertEqual(state["current_phase"], "report")
            self.assertEqual(state["phases"]["recon"]["status"],
                             "skipped-override")
            self.assertEqual(len(state["overrides"]), 1)
            self.assertIn("early draft", state["overrides"][0]["reason"])

    def test_advance_without_artifact_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = hunt.new_state("example.test")
            with self.assertRaises(hunt.GateRefusal):
                hunt.advance(state, base_dir=tmp)
            with self.assertRaises(hunt.GateRefusal):
                hunt.advance(state, artifacts=["nope.json"], base_dir=tmp)
            hunt.advance(state, artifacts=["nope.json"],
                         override_reason="scope confirmed in program "
                                         "page, file pending",
                         base_dir=tmp)
            self.assertEqual(state["current_phase"], "recon")
            self.assertEqual(len(state["overrides"]), 1)

    def test_recon_needs_coverage_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            state = self._state_with_scope(work)
            hunt.advance(state, base_dir=tmp)
            (work / "surface.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaises(hunt.GateRefusal):
                hunt.advance(state, artifacts=["surface.json"],
                             base_dir=tmp)
            hunt.add_coverage(state, "invoice API", "covered", "crawled")
            hunt.advance(state, artifacts=["surface.json"], base_dir=tmp)
            self.assertEqual(state["current_phase"], "hypothesis")

    def test_zero_result_note_closes_hunt_phase(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            state = self._state_with_scope(work)
            hunt.advance(state, base_dir=tmp)
            hunt.add_coverage(state, "api", "covered")
            (work / "surface.json").write_text("{}\n", encoding="utf-8")
            hunt.advance(state, artifacts=["surface.json"], base_dir=tmp)
            (work / "hypotheses.json").write_text("{}\n",
                                                  encoding="utf-8")
            hunt.record_pre_hunt(state, skip_reason="dummy hunt")
            hunt.advance(state, artifacts=["hypotheses.json"],
                         base_dir=tmp)
            self.assertEqual(state["current_phase"], "hunt")
            hunt.advance(state, note="zero candidates survived testing",
                         base_dir=tmp)
            self.assertEqual(state["current_phase"], "validate")

    def test_loop_and_time_budgets(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            state = self._state_with_scope(work, max_loops=1,
                                           time_budget_minutes=60)
            hunt.advance(state, base_dir=tmp)
            hunt.advance(state, to="scope", base_dir=tmp)
            self.assertEqual(state["budgets"]["loops_used"], 1)
            hunt.advance(state, base_dir=tmp)
            with self.assertRaises(hunt.GateRefusal):
                hunt.advance(state, to="scope", base_dir=tmp)
            hunt.advance(state, to="scope",
                         override_reason="new surface appeared",
                         base_dir=tmp)
            self.assertEqual(state["budgets"]["loops_used"], 2)
            state["started_epoch"] -= 2 * 3600
            hunt.add_coverage(state, "api", "partial")
            (work / "surface.json").write_text("{}\n", encoding="utf-8")
            # time budget is spent, so even a clean advance is refused
            with self.assertRaises(hunt.GateRefusal):
                hunt.advance(state, base_dir=tmp)
            hunt.advance(state,
                         override_reason="owner extended the window",
                         base_dir=tmp)
            self.assertEqual(state["current_phase"], "recon")

    def test_block_and_unblock(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = self._state_with_scope(Path(tmp))
            hunt.block(state, "waiting on test account")
            with self.assertRaises(hunt.GateRefusal):
                hunt.advance(state, base_dir=tmp)
            hunt.advance(state, unblock=True, base_dir=tmp)
            self.assertEqual(state["current_phase"], "recon")
            self.assertIsNone(state["blocked"])

    def test_fee_gate_blocks_fee_and_unknown_platforms(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            state = self._state_with_scope(work, platform="sherlock")
            self.assertEqual(state["platform"]["fee_status"], "stake")
            with self.assertRaises(hunt.GateRefusal):
                hunt.advance(state, base_dir=tmp)
            decided = self._state_with_scope(
                work, platform="sherlock",
                fee_decision="owner approved the deposit 2026-12-27")
            hunt.advance(decided, base_dir=tmp)
            self.assertEqual(decided["current_phase"], "recon")
            unknown = self._state_with_scope(work, platform="cantina")
            self.assertEqual(unknown["platform"]["fee_status"],
                             "unknown")
            with self.assertRaises(hunt.GateRefusal):
                hunt.advance(unknown, base_dir=tmp)
            free = self._state_with_scope(
                work, platform="guardian-defender")
            hunt.advance(free, base_dir=tmp)
            self.assertEqual(free["current_phase"], "recon")

    def test_fee_gate_cli_refuses_without_decision(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_cli("hunt.py", "init", "--state", "s.json",
                        "--target", "example.test",
                        "--platform", "immunefi", cwd=tmp)
            self.assertEqual(r.returncode, 1)
            self.assertIn("fee decision", r.stderr)
            r = run_cli("hunt.py", "init", "--state", "s.json",
                        "--target", "example.test",
                        "--platform", "codehawks",
                        "--contest-deadline", "2027-01-15",
                        "--prize-pool", "100000", "--nsloc", "4200",
                        cwd=tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            r = run_cli("hunt.py", "status", "--state", "s.json",
                        "--json", cwd=tmp)
            status = json.loads(r.stdout)
            self.assertEqual(status["platform"]["name"], "codehawks")
            self.assertEqual(status["platform"]["nsloc"], 4200)
            self.assertIsNotNone(
                status["platform"]["contest_days_left"])

    def test_contest_deadline_blocks_advance(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            state = self._state_with_scope(
                work, platform="guardian-defender",
                contest_deadline="2020-01-01")
            with self.assertRaises(hunt.GateRefusal):
                hunt.advance(state, base_dir=tmp)
            hunt.advance(state,
                         override_reason="appeals window work",
                         base_dir=tmp)
            self.assertEqual(state["current_phase"], "recon")

    def test_complete_only_from_retest(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = self._state_with_scope(Path(tmp))
            with self.assertRaises(hunt.GateRefusal):
                hunt.complete(state, base_dir=tmp)

    def test_attack_graph_sync_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            state = self._state_with_scope(
                work, attack_graph="graph.json")
            hunt.advance(state, base_dir=tmp)
            hunt.sync_attack_graph(state, tmp)
            hunt.sync_attack_graph(state, tmp)
            graph = json.loads((work / "graph.json").read_text(
                encoding="utf-8"))
            self.assertEqual(len(graph["goals"]), 1)
            self.assertEqual(len(graph["intents"]), 1)
            self.assertEqual(len(graph["facts"]), 1)
            self.assertEqual(graph["facts"][0]["title"],
                             "Phase scope: done")
            counts = hunt.graph_counts(state, tmp)
            self.assertEqual(counts["facts"], 1)


class EndToEndTests(unittest.TestCase):
    def test_full_dummy_hunt_via_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "scope.txt").write_text("*.example.test\n",
                                            encoding="utf-8")
            state = ["--state", "hunt-state.json"]

            def cli(script, *args, expect=0):
                r = run_cli(script, *args, cwd=work)
                self.assertEqual(r.returncode, expect,
                                 f"{script} {args}: {r.stdout} {r.stderr}")
                return r

            cli("hunt.py", "init", *state, "--target", "example.test",
                "--scope-file", "scope.txt",
                "--attack-graph", "graph.json",
                "--planned-lanes", "invoice API,checkout")
            # skipping straight to report must be refused
            cli("hunt.py", "advance", *state, "--to", "report", expect=1)
            cli("hunt.py", "advance", *state, "--note", "scope pinned")

            # recon: surface from the Web2 fixture
            surface = json.loads((FIXTURES / "surface-web2.json")
                                 .read_text(encoding="utf-8"))
            (work / "surface.json").write_text(json.dumps(surface),
                                               encoding="utf-8")
            cli("hunt.py", "cover", *state, "--area", "invoice API",
                "--status", "covered", "--note", "crawl + js mine")
            cli("hunt.py", "cover", *state, "--area", "checkout",
                "--status", "partial", "--note", "payment step untested")
            cli("hunt.py", "advance", *state,
                "--artifact", "surface.json")

            # hypothesis phase uses the real engine output
            cli("hypothesis.py", "rank", "surface.json",
                "--out", "hypotheses.json")
            ranked = json.loads((work / "hypotheses.json").read_text(
                encoding="utf-8"))
            self.assertGreater(ranked["count"], 0)
            cli("hunt.py", "precheck", *state,
                "--skip-reason", "dummy hunt, no known corpus")
            cli("hunt.py", "advance", *state,
                "--artifact", "hypotheses.json")

            # hunt + validate + peer-review on one dummy finding
            finding = strong_finding(work)
            (work / "findings.json").write_text(
                json.dumps({"findings": [finding]}), encoding="utf-8")
            cli("hunt.py", "advance", *state,
                "--artifact", "findings.json",
                "--note", "one candidate")
            cli("validation_gate.py", "check", "findings.json",
                "--scope", "scope.txt")
            cli("hunt.py", "dedup", *state,
                "--skip-reason", "dummy hunt, no platform corpus")
            cli("hunt.py", "advance", *state,
                "--artifact", "findings.json",
                "--note", "gate clean")
            r = cli("peer_review.py", "check", "findings.json",
                    "--scope", "scope.txt", "--json")
            (work / "peer-review.json").write_text(r.stdout,
                                                   encoding="utf-8")
            cli("hunt.py", "repro", *state,
                "--skip-reason", "dummy hunt, no second agent")
            cli("hunt.py", "advance", *state,
                "--artifact", "peer-review.json")

            # report phase, then manifest for retest
            cli("hunt.py", "report", *state, "--out", "HUNT.md")
            cli("hunt.py", "advance", *state, "--artifact", "HUNT.md")
            cli("manifest.py", "create", "--out", "manifest.json",
                "--target-name", "example", "--commit", "abc123",
                "--scope-file", "scope.txt",
                "--artifact", "findings.json",
                "--finding", "F-1:Cross-account invoice read:open")
            cli("manifest.py", "verify", "manifest.json")
            cli("manifest.py", "set-status", "manifest.json", "F-1",
                "fixed", "--note", "patched in abc124")
            cli("manifest.py", "set-status", "manifest.json", "F-1",
                "retest")
            cli("manifest.py", "set-status", "manifest.json", "F-1",
                "closed", "--note", "retest clean")
            cli("hunt.py", "record", *state,
                "--episodic", "episodes.jsonl",
                "--ledger", "outcomes.jsonl",
                "--verdict", "accepted", "--class", "idor",
                "--note", "dummy hunt closed")
            cli("hunt.py", "complete", *state,
                "--artifact", "manifest.json",
                "--note", "retest clean, finding closed")

            r = cli("hunt.py", "status", *state, "--json")
            status = json.loads(r.stdout)
            self.assertEqual(status["status"], "completed")
            self.assertTrue(all(s == "done"
                                for s in status["phases"].values()))
            self.assertEqual(status["coverage"]["covered"], 1)
            self.assertEqual(status["coverage"]["partial"], 1)
            self.assertEqual(status["overrides"], [])
            self.assertGreaterEqual(
                status["attack_graph_counts"]["facts"], 8)
            graph = json.loads((work / "graph.json").read_text(
                encoding="utf-8"))
            self.assertEqual(len(graph["goals"]), 1)
            # the graph store still parses with the original tool
            cli("attack-graph.py", "list", "--store", "graph.json")


if __name__ == "__main__":
    unittest.main(verbosity=2)
